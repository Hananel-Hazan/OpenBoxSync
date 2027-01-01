use crate::db::{DbError, DirtyStagingFile, DirtyStagingState, NewDirtyStagingFile};
use crate::startup::is_path_inside;
use crate::transfers::{format_mtime_ns_rfc3339, metadata_mtime_ns};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

use super::cache::{
    copy_file_atomic, ensure_cache_subdirs, move_file_durable, move_file_with_fallback,
    normalize_rel, scratch_origin_note, scratch_subdir, staging_subdir, write_cache_file_atomic,
    write_cache_file_atomic_with_sync,
};
use super::fetch::{download_remote_to_local_verified, VerifiedRemoteDownloadRequest};
use super::types::{HydrationError, RemoteFileSpec, TempFileCleanupGuard};
use super::HydrationCacheManager;

impl HydrationCacheManager {
    /// Opens an existing cloud file for writing (`O_WRONLY` / `O_RDWR` / `truncate`), materializing
    /// a copy-on-write staging file inside `<cache_dir>/staging/` and locking it in SQLite
    /// (`PendingUpload`) so it can never be evicted until Box confirms upload.
    pub async fn open_writable_existing(
        self: &Arc<Self>,
        spec: &RemoteFileSpec,
        truncate: bool,
    ) -> Result<WritableStagingHandle, HydrationError> {
        let norm_rel = normalize_rel(&spec.rel_path);

        // Phase 1: serialize slow disk materialization per `(sync_root_id, rel_path)` using
        // `staging_key_lock` while holding `write_staging_lock` strictly for short metadata/SQLite
        // critical sections so concurrent opens/writes across unrelated files never block each
        // other on disk copies or truncates.
        let mut downloaded_tmp: Option<TempFileCleanupGuard> = None;
        loop {
            let need_download: Option<(PathBuf, bool)> = {
                let _mig_guard = self.migration_lock.read().await;
                let key_lock = self.staging_key_lock(spec.sync_root_id, &norm_rel);
                let _key_guard = key_lock.lock().await;

                let settings = self.settings.read().await.clone();
                let strict_perms = is_path_inside(&settings.cache_dir, self.app_paths.root());
                let cache_dir_io = settings.cache_dir.clone();
                tokio::task::spawn_blocking(move || {
                    ensure_cache_subdirs(&cache_dir_io, strict_perms)
                })
                .await
                .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
                let stg_dir = staging_subdir(&settings.cache_dir);

                enum ExistingOpenPlan {
                    Done(WritableStagingHandle),
                    CowFork {
                        existing: DirtyStagingFile,
                        actively_uploading: bool,
                    },
                    NotDirty(Option<crate::db::PinnedItem>),
                }

                let existing_plan = {
                    let _stg_guard = self.write_staging_lock.lock().await;
                    let root_id = spec.sync_root_id;
                    let rel_lookup = norm_rel.clone();
                    let row = self
                        .run_store(move |s| s.get_dirty_staging_by_rel_path(root_id, &rel_lookup))
                        .await?;
                    let existing = row.filter(|r| truncate || Path::new(&r.staging_path).exists());
                    if let Some(existing) = existing {
                        let stg_path = PathBuf::from(&existing.staging_path);
                        let actively_uploading = existing.dirty_state
                            == DirtyStagingState::Uploading
                            || self.is_staging_path_uploading(&stg_path);
                        let has_co_open_writers =
                            self.writer_count(spec.sync_root_id, &norm_rel) > 0;
                        if actively_uploading || (truncate && !has_co_open_writers) {
                            ExistingOpenPlan::CowFork {
                                existing,
                                actively_uploading,
                            }
                        } else {
                            // Keep fast in-place truncate / existence check + open + writer
                            // registration strictly inside `write_staging_lock` so concurrent
                            // `rebind_dirty_staging_prefix` / `discard_dirty_staging` / uploads
                            // cannot race against an unreserved `.stg` path.
                            let stg_dir_io = stg_dir.clone();
                            let stg_path_io = stg_path.clone();
                            let (file, file_len, mtime_ns) = tokio::task::spawn_blocking(
                                move || -> io::Result<(fs::File, u64, i64)> {
                                    if !stg_path_io.exists() {
                                        write_cache_file_atomic(
                                            &stg_dir_io,
                                            &stg_path_io,
                                            &[],
                                            strict_perms,
                                        )?;
                                    } else if truncate {
                                        // Truncate in place so any co-open `WritableStagingHandle`
                                        // keeps pointing at the same inode instead of an unlinked orphan.
                                        let f = OpenOptions::new()
                                            .write(true)
                                            .truncate(true)
                                            .open(&stg_path_io)?;
                                        f.sync_data()?;
                                    }
                                    let file = OpenOptions::new()
                                        .read(true)
                                        .write(true)
                                        .open(&stg_path_io)?;
                                    let meta = file.metadata()?;
                                    Ok((file, meta.len(), metadata_mtime_ns(&meta).unwrap_or(0)))
                                },
                            )
                            .await
                            .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
                            let mtime_rfc = format_mtime_ns_rfc3339(mtime_ns);
                            let existing_id = existing.id;
                            let dirty_row = self
                                .run_store(move |s| {
                                    s.update_dirty_staging_metadata(
                                        existing_id,
                                        file_len,
                                        mtime_ns,
                                        mtime_rfc.as_deref(),
                                        DirtyStagingState::PendingUpload,
                                    )
                                })
                                .await?;
                            self.bump_dirty_seq(spec.sync_root_id, &norm_rel);
                            self.increment_writer(spec.sync_root_id, &norm_rel);
                            ExistingOpenPlan::Done(WritableStagingHandle {
                                manager: Arc::clone(self),
                                dirty_id: dirty_row.id,
                                sync_root_id: spec.sync_root_id,
                                rel_path: norm_rel.clone(),
                                staging_path: PathBuf::from(&dirty_row.staging_path),
                                file: Arc::new(Mutex::new(file)),
                                closed: false,
                            })
                        }
                    } else {
                        let pinned = if !truncate && spec.size > 0 && downloaded_tmp.is_none() {
                            let box_id = spec.box_file_id.clone();
                            self.run_store(move |s| s.get_pinned_item_by_box_id(root_id, &box_id))
                                .await?
                        } else {
                            None
                        };
                        ExistingOpenPlan::NotDirty(pinned)
                    }
                };

                let pinned_candidate = match existing_plan {
                    ExistingOpenPlan::Done(handle) => {
                        drop(downloaded_tmp.take());
                        return Ok(handle);
                    }
                    ExistingOpenPlan::CowFork {
                        existing,
                        actively_uploading,
                    } => {
                        // Another writer already materialized a staging file; drop any speculative
                        // download temp file.
                        drop(downloaded_tmp.take());
                        let stg_path = PathBuf::from(&existing.staging_path);

                        // Copy-on-write fork to a fresh `.stg` file outside `write_staging_lock`
                        // so an in-flight `flush_dirty_file()` upload continues reading an
                        // immutable snapshot and an idle `O_TRUNC` never mutates `existing.staging_path`
                        // out-of-lock if a concurrent prefix rename or discard moves/removes it.
                        let new_stg =
                            stg_dir.join(format!("{}_{}.stg", spec.sync_root_id, Uuid::new_v4()));
                        let mut new_guard = TempFileCleanupGuard::new(new_stg.clone());
                        let stg_dir_io = stg_dir.clone();
                        let stg_path_io = stg_path.clone();
                        let new_stg_io = new_stg.clone();
                        let (file_len, mtime_ns) =
                            tokio::task::spawn_blocking(move || -> io::Result<(u64, i64)> {
                                if truncate || !stg_path_io.exists() {
                                    write_cache_file_atomic(
                                        &stg_dir_io,
                                        &new_stg_io,
                                        &[],
                                        strict_perms,
                                    )?;
                                } else {
                                    copy_file_atomic(
                                        &stg_dir_io,
                                        &stg_path_io,
                                        &new_stg_io,
                                        strict_perms,
                                    )?;
                                }
                                let meta = fs::metadata(&new_stg_io)?;
                                Ok((meta.len(), metadata_mtime_ns(&meta).unwrap_or(0)))
                            })
                            .await
                            .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
                        let mtime_rfc = format_mtime_ns_rfc3339(mtime_ns);
                        let new_row = NewDirtyStagingFile {
                            sync_root_id: existing.sync_root_id,
                            rel_path: existing.rel_path,
                            parent_box_id: existing.parent_box_id,
                            box_file_id: existing
                                .box_file_id
                                .or_else(|| Some(spec.box_file_id.clone())),
                            base_etag: existing.base_etag.or_else(|| spec.etag.clone()),
                            base_sha1: existing.base_sha1.or_else(|| spec.sha1.clone()),
                            content_modified_at: mtime_rfc,
                            staging_path: new_stg.to_string_lossy().into_owned(),
                            size: file_len,
                            local_mtime_ns: mtime_ns,
                            dirty_state: DirtyStagingState::PendingUpload,
                            rejection_reason: None,
                            last_error: None,
                        };
                        let (dirty_row, file, unlink_old) = {
                            let _stg_guard = self.write_staging_lock.lock().await;
                            let root_id = spec.sync_root_id;
                            let rel_check = norm_rel.clone();
                            let current = self
                                .run_store(move |s| {
                                    s.get_dirty_staging_by_rel_path(root_id, &rel_check)
                                })
                                .await?;
                            let same_row =
                                current.as_ref().map(|r| (r.id, r.staging_path.as_str()))
                                    == Some((existing.id, existing.staging_path.as_str()));
                            let writer_raced = !actively_uploading
                                && self.writer_count(spec.sync_root_id, &norm_rel) > 0;
                            if !same_row || writer_raced {
                                drop(new_guard);
                                continue;
                            }
                            let row = self
                                .run_store(move |s| s.upsert_dirty_staging_file(&new_row))
                                .await?;
                            let _ = new_guard.take();
                            let open_path = PathBuf::from(&row.staging_path);
                            let file = tokio::task::spawn_blocking(move || {
                                OpenOptions::new().read(true).write(true).open(&open_path)
                            })
                            .await
                            .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
                            let unlink_old = if !actively_uploading
                                && stg_path != new_stg
                                && !self.is_staging_path_uploading(&stg_path)
                            {
                                let old_stg_str = existing.staging_path.clone();
                                let still_ref = self
                                    .run_store(move |s| s.has_dirty_staging_with_path(&old_stg_str))
                                    .await
                                    .unwrap_or(true);
                                (!still_ref).then_some(stg_path.clone())
                            } else {
                                None
                            };
                            self.bump_dirty_seq(spec.sync_root_id, &norm_rel);
                            self.increment_writer(spec.sync_root_id, &norm_rel);
                            (row, file, unlink_old)
                        };
                        if let Some(old_p) = unlink_old {
                            let _ = tokio::task::spawn_blocking(move || {
                                let _ = fs::remove_file(old_p);
                            })
                            .await;
                        }
                        return Ok(WritableStagingHandle {
                            manager: Arc::clone(self),
                            dirty_id: dirty_row.id,
                            sync_root_id: spec.sync_root_id,
                            rel_path: norm_rel,
                            staging_path: PathBuf::from(&dirty_row.staging_path),
                            file: Arc::new(Mutex::new(file)),
                            closed: false,
                        });
                    }
                    ExistingOpenPlan::NotDirty(pinned) => pinned,
                };

                let stg_path =
                    stg_dir.join(format!("{}_{}.stg", spec.sync_root_id, Uuid::new_v4()));
                let mut stg_cleanup_guard = TempFileCleanupGuard::new(stg_path.clone());
                let mut materialized = false;
                if truncate || spec.size == 0 {
                    let stg_dir_io = stg_dir.clone();
                    let stg_path_io = stg_path.clone();
                    tokio::task::spawn_blocking(move || {
                        write_cache_file_atomic(&stg_dir_io, &stg_path_io, &[], strict_perms)
                    })
                    .await
                    .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
                    materialized = true;
                } else if let Some(mut dl_guard) = downloaded_tmp.take() {
                    if let Some(dl_path) = dl_guard.take() {
                        let stg_path_io = stg_path.clone();
                        tokio::task::spawn_blocking(move || {
                            move_file_durable(&dl_path, &stg_path_io, strict_perms)
                        })
                        .await
                        .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
                        materialized = true;
                    }
                } else {
                    if let Some(pin) = pinned_candidate {
                        if pin.hydrated && pin.expected_etag == spec.etag {
                            if let Some(ref p_str) = pin.pinned_path {
                                let p_path = PathBuf::from(p_str);
                                let stg_dir_io = stg_dir.clone();
                                let stg_path_io = stg_path.clone();
                                let copied =
                                    tokio::task::spawn_blocking(move || -> io::Result<bool> {
                                        if p_path.is_file() {
                                            copy_file_atomic(
                                                &stg_dir_io,
                                                &p_path,
                                                &stg_path_io,
                                                strict_perms,
                                            )?;
                                            Ok(true)
                                        } else {
                                            Ok(false)
                                        }
                                    })
                                    .await
                                    .map_err(|e| {
                                        HydrationError::Io(io::Error::other(e.to_string()))
                                    })??;
                                if copied {
                                    materialized = true;
                                }
                            }
                        }
                    }

                    if !materialized
                        && self
                            .try_materialize_from_cached_blocks(
                                spec,
                                &stg_dir,
                                &stg_path,
                                strict_perms,
                            )
                            .await?
                    {
                        materialized = true;
                    }
                }

                if materialized {
                    let stg_path_io = stg_path.clone();
                    let (file_len, mtime_ns) =
                        tokio::task::spawn_blocking(move || -> io::Result<(u64, i64)> {
                            let meta = fs::metadata(&stg_path_io)?;
                            Ok((meta.len(), metadata_mtime_ns(&meta).unwrap_or(0)))
                        })
                        .await
                        .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
                    let mtime_rfc = format_mtime_ns_rfc3339(mtime_ns);
                    let new_row = NewDirtyStagingFile {
                        sync_root_id: spec.sync_root_id,
                        rel_path: norm_rel.clone(),
                        parent_box_id: spec.parent_box_id.clone(),
                        box_file_id: Some(spec.box_file_id.clone()),
                        base_etag: spec.etag.clone(),
                        base_sha1: spec.sha1.clone(),
                        content_modified_at: mtime_rfc,
                        staging_path: stg_path.to_string_lossy().into_owned(),
                        size: file_len,
                        local_mtime_ns: mtime_ns,
                        dirty_state: DirtyStagingState::PendingUpload,
                        rejection_reason: None,
                        last_error: None,
                    };
                    let (dirty_row, file) = {
                        let _stg_guard = self.write_staging_lock.lock().await;
                        let root_id = spec.sync_root_id;
                        let rel_check = norm_rel.clone();
                        let raced = self
                            .run_store(move |s| {
                                s.get_dirty_staging_by_rel_path(root_id, &rel_check)
                            })
                            .await?
                            .filter(|r| truncate || Path::new(&r.staging_path).exists());
                        if raced.is_some() {
                            drop(stg_cleanup_guard);
                            continue;
                        }
                        let row = self
                            .run_store(move |s| s.upsert_dirty_staging_file(&new_row))
                            .await?;
                        let _ = stg_cleanup_guard.take();
                        let open_path = PathBuf::from(&row.staging_path);
                        let file = tokio::task::spawn_blocking(move || {
                            OpenOptions::new().read(true).write(true).open(&open_path)
                        })
                        .await
                        .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
                        self.bump_dirty_seq(spec.sync_root_id, &norm_rel);
                        self.increment_writer(spec.sync_root_id, &norm_rel);
                        (row, file)
                    };
                    return Ok(WritableStagingHandle {
                        manager: Arc::clone(self),
                        dirty_id: dirty_row.id,
                        sync_root_id: spec.sync_root_id,
                        rel_path: norm_rel,
                        staging_path: PathBuf::from(&dirty_row.staging_path),
                        file: Arc::new(Mutex::new(file)),
                        closed: false,
                    });
                }
                let _ = stg_cleanup_guard.take();

                Some((stg_dir, strict_perms))
            };

            let Some((dl_dir, dl_strict_perms)) = need_download else {
                unreachable!("materialized path always returns")
            };
            let dl_tmp = dl_dir.join(format!(".{}_{}.dl.stg", spec.sync_root_id, Uuid::new_v4()));
            let dl_guard = TempFileCleanupGuard::new(dl_tmp.clone());
            download_remote_to_local_verified(
                &self.client,
                &VerifiedRemoteDownloadRequest {
                    box_file_id: &spec.box_file_id,
                    rel_path: &norm_rel,
                    expected_size: spec.size,
                    expected_sha1: spec.sha1.as_deref(),
                    expected_etag: spec.etag.as_deref(),
                    content_modified_at: spec.content_modified_at.as_deref(),
                    dir: &dl_dir,
                    target_path: &dl_tmp,
                    strict_perms: dl_strict_perms,
                },
            )
            .await?;
            downloaded_tmp = Some(dl_guard);
        }
    }

    /// Creates or opens a brand-new writable file inside an `OnlineOnly` folder (`O_CREAT`),
    /// locking it immediately in SQLite (`PendingUpload`) until uploaded to `parent_box_id`.
    pub async fn open_writable_new(
        self: &Arc<Self>,
        sync_root_id: i64,
        parent_box_id: &str,
        rel_path: &str,
        truncate: bool,
    ) -> Result<WritableStagingHandle, HydrationError> {
        self.open_staging(sync_root_id, Some(parent_box_id), rel_path, truncate)
            .await?
            .ok_or_else(|| HydrationError::Io(io::ErrorKind::NotFound.into()))
    }

    /// Opens the copy of `rel_path` that still waits to be uploaded, or returns `None` when there
    /// is none (any more). Unlike [`Self::open_writable_new`] it never starts a new file.
    pub async fn open_writable_unsent(
        self: &Arc<Self>,
        sync_root_id: i64,
        rel_path: &str,
        truncate: bool,
    ) -> Result<Option<WritableStagingHandle>, HydrationError> {
        self.open_staging(sync_root_id, None, rel_path, truncate)
            .await
    }

    /// Opens the staging file of `rel_path`; when there is none, starts an empty one in the Box
    /// folder `create_in`, if given.
    async fn open_staging(
        self: &Arc<Self>,
        sync_root_id: i64,
        create_in: Option<&str>,
        rel_path: &str,
        truncate: bool,
    ) -> Result<Option<WritableStagingHandle>, HydrationError> {
        let norm_rel = normalize_rel(rel_path);
        let _mig_guard = self.migration_lock.read().await;
        let key_lock = self.staging_key_lock(sync_root_id, &norm_rel);
        let _key_guard = key_lock.lock().await;

        let settings = self.settings.read().await.clone();
        let strict_perms = is_path_inside(&settings.cache_dir, self.app_paths.root());
        let cache_dir_io = settings.cache_dir.clone();
        tokio::task::spawn_blocking(move || ensure_cache_subdirs(&cache_dir_io, strict_perms))
            .await
            .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
        let stg_dir = staging_subdir(&settings.cache_dir);

        enum StagingOpenPlan {
            Done(DirtyStagingFile, fs::File),
            CowFork {
                existing: DirtyStagingFile,
                actively_uploading: bool,
            },
            Missing,
        }

        let (dirty_row, file) = loop {
            let plan = {
                let _stg_guard = self.write_staging_lock.lock().await;
                let rel_lookup = norm_rel.clone();
                let row = self
                    .run_store(move |s| s.get_dirty_staging_by_rel_path(sync_root_id, &rel_lookup))
                    .await?;
                if let Some(existing) = row {
                    let stg_path = PathBuf::from(&existing.staging_path);
                    let actively_uploading = existing.dirty_state == DirtyStagingState::Uploading
                        || self.is_staging_path_uploading(&stg_path);
                    let has_co_open_writers = self.writer_count(sync_root_id, &norm_rel) > 0;
                    if actively_uploading || (truncate && !has_co_open_writers) {
                        StagingOpenPlan::CowFork {
                            existing,
                            actively_uploading,
                        }
                    } else {
                        // Keep fast in-place truncate / existence check + open + writer
                        // registration strictly inside `write_staging_lock` so concurrent prefix
                        // renames, discards, or uploads cannot race against an unreserved `.stg`.
                        let stg_dir_io = stg_dir.clone();
                        let stg_path_io = stg_path.clone();
                        let existing_has_box_id = existing.box_file_id.is_some();
                        let (file, file_len, mtime_ns) = tokio::task::spawn_blocking(
                            move || -> io::Result<(fs::File, u64, i64)> {
                                if !stg_path_io.exists() {
                                    if !truncate && existing_has_box_id {
                                        return Err(io::Error::new(
                                            io::ErrorKind::NotFound,
                                            format!(
                                                "missing dirty staging file for existing cloud file: {}",
                                                stg_path_io.display()
                                            ),
                                        ));
                                    }
                                    write_cache_file_atomic(
                                        &stg_dir_io,
                                        &stg_path_io,
                                        &[],
                                        strict_perms,
                                    )?;
                                } else if truncate {
                                    let f = OpenOptions::new()
                                        .write(true)
                                        .truncate(true)
                                        .open(&stg_path_io)?;
                                    f.sync_data()?;
                                }
                                let file = OpenOptions::new()
                                    .read(true)
                                    .write(true)
                                    .open(&stg_path_io)?;
                                let meta = file.metadata()?;
                                Ok((file, meta.len(), metadata_mtime_ns(&meta).unwrap_or(0)))
                            },
                        )
                        .await
                        .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
                        let mtime_rfc = format_mtime_ns_rfc3339(mtime_ns);
                        let existing_id = existing.id;
                        let updated = self
                            .run_store(move |s| {
                                s.update_dirty_staging_metadata(
                                    existing_id,
                                    file_len,
                                    mtime_ns,
                                    mtime_rfc.as_deref(),
                                    DirtyStagingState::PendingUpload,
                                )
                            })
                            .await?;
                        self.bump_dirty_seq(sync_root_id, &norm_rel);
                        self.increment_writer(sync_root_id, &norm_rel);
                        StagingOpenPlan::Done(updated, file)
                    }
                } else {
                    StagingOpenPlan::Missing
                }
            };

            match plan {
                StagingOpenPlan::Done(row, file) => break (row, file),
                StagingOpenPlan::CowFork {
                    existing,
                    actively_uploading,
                } => {
                    let stg_path = PathBuf::from(&existing.staging_path);
                    let new_stg = stg_dir.join(format!("{sync_root_id}_{}.stg", Uuid::new_v4()));
                    let mut new_guard = TempFileCleanupGuard::new(new_stg.clone());
                    let stg_dir_io = stg_dir.clone();
                    let stg_path_io = stg_path.clone();
                    let new_stg_io = new_stg.clone();
                    let existing_has_box_id = existing.box_file_id.is_some();
                    let (file_len, mtime_ns) =
                        tokio::task::spawn_blocking(move || -> io::Result<(u64, i64)> {
                            if truncate {
                                write_cache_file_atomic(
                                    &stg_dir_io,
                                    &new_stg_io,
                                    &[],
                                    strict_perms,
                                )?;
                            } else if !stg_path_io.exists() {
                                if existing_has_box_id {
                                    return Err(io::Error::new(
                                        io::ErrorKind::NotFound,
                                        format!(
                                            "missing dirty staging file for existing cloud file: {}",
                                            stg_path_io.display()
                                        ),
                                    ));
                                }
                                write_cache_file_atomic(
                                    &stg_dir_io,
                                    &new_stg_io,
                                    &[],
                                    strict_perms,
                                )?;
                            } else {
                                copy_file_atomic(
                                    &stg_dir_io,
                                    &stg_path_io,
                                    &new_stg_io,
                                    strict_perms,
                                )?;
                            }
                            let meta = fs::metadata(&new_stg_io)?;
                            Ok((meta.len(), metadata_mtime_ns(&meta).unwrap_or(0)))
                        })
                        .await
                        .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
                    let mtime_rfc = format_mtime_ns_rfc3339(mtime_ns);
                    let new_row = NewDirtyStagingFile {
                        sync_root_id: existing.sync_root_id,
                        rel_path: existing.rel_path,
                        parent_box_id: existing.parent_box_id,
                        box_file_id: existing.box_file_id,
                        base_etag: existing.base_etag,
                        base_sha1: existing.base_sha1,
                        content_modified_at: mtime_rfc,
                        staging_path: new_stg.to_string_lossy().into_owned(),
                        size: file_len,
                        local_mtime_ns: mtime_ns,
                        dirty_state: DirtyStagingState::PendingUpload,
                        rejection_reason: None,
                        last_error: None,
                    };
                    let (row, file, unlink_old) = {
                        let _stg_guard = self.write_staging_lock.lock().await;
                        let rel_check = norm_rel.clone();
                        let cur = self
                            .run_store(move |s| {
                                s.get_dirty_staging_by_rel_path(sync_root_id, &rel_check)
                            })
                            .await?;
                        let same_row = cur.as_ref().map(|r| (r.id, r.staging_path.as_str()))
                            == Some((existing.id, existing.staging_path.as_str()));
                        let writer_raced =
                            !actively_uploading && self.writer_count(sync_root_id, &norm_rel) > 0;
                        if !same_row || writer_raced {
                            drop(new_guard);
                            continue;
                        }
                        let row = self
                            .run_store(move |s| s.upsert_dirty_staging_file(&new_row))
                            .await?;
                        let _ = new_guard.take();
                        let open_path = PathBuf::from(&row.staging_path);
                        let file = tokio::task::spawn_blocking(move || {
                            OpenOptions::new().read(true).write(true).open(&open_path)
                        })
                        .await
                        .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
                        let unlink_old = if !actively_uploading
                            && stg_path != new_stg
                            && !self.is_staging_path_uploading(&stg_path)
                        {
                            let old_stg_str = existing.staging_path.clone();
                            let still_ref = self
                                .run_store(move |s| s.has_dirty_staging_with_path(&old_stg_str))
                                .await
                                .unwrap_or(true);
                            (!still_ref).then_some(stg_path.clone())
                        } else {
                            None
                        };
                        self.bump_dirty_seq(sync_root_id, &norm_rel);
                        self.increment_writer(sync_root_id, &norm_rel);
                        (row, file, unlink_old)
                    };
                    if let Some(old_p) = unlink_old {
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = fs::remove_file(old_p);
                        })
                        .await;
                    }
                    break (row, file);
                }
                StagingOpenPlan::Missing => {
                    let Some(parent_box_id) = create_in else {
                        return Ok(None);
                    };
                    let stg_path = stg_dir.join(format!("{sync_root_id}_{}.stg", Uuid::new_v4()));
                    let mut stg_cleanup_guard = TempFileCleanupGuard::new(stg_path.clone());
                    let stg_dir_io = stg_dir.clone();
                    let stg_path_io = stg_path.clone();
                    let mtime_ns = tokio::task::spawn_blocking(move || -> io::Result<i64> {
                        write_cache_file_atomic(&stg_dir_io, &stg_path_io, &[], strict_perms)?;
                        let meta = fs::metadata(&stg_path_io)?;
                        Ok(metadata_mtime_ns(&meta).unwrap_or(0))
                    })
                    .await
                    .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
                    let mtime_rfc = format_mtime_ns_rfc3339(mtime_ns);
                    let new_row = NewDirtyStagingFile {
                        sync_root_id,
                        rel_path: norm_rel.clone(),
                        parent_box_id: parent_box_id.to_string(),
                        box_file_id: None,
                        base_etag: None,
                        base_sha1: None,
                        content_modified_at: mtime_rfc,
                        staging_path: stg_path.to_string_lossy().into_owned(),
                        size: 0,
                        local_mtime_ns: mtime_ns,
                        dirty_state: DirtyStagingState::PendingUpload,
                        rejection_reason: None,
                        last_error: None,
                    };
                    let _stg_guard = self.write_staging_lock.lock().await;
                    let rel_check = norm_rel.clone();
                    if self
                        .run_store(move |s| {
                            s.get_dirty_staging_by_rel_path(sync_root_id, &rel_check)
                        })
                        .await?
                        .is_some()
                    {
                        drop(stg_cleanup_guard);
                        continue;
                    }
                    let row = self
                        .run_store(move |s| s.upsert_dirty_staging_file(&new_row))
                        .await?;
                    let _ = stg_cleanup_guard.take();
                    let open_path = PathBuf::from(&row.staging_path);
                    let file = tokio::task::spawn_blocking(move || {
                        OpenOptions::new().read(true).write(true).open(&open_path)
                    })
                    .await
                    .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
                    self.bump_dirty_seq(sync_root_id, &norm_rel);
                    self.increment_writer(sync_root_id, &norm_rel);
                    break (row, file);
                }
            }
        };

        Ok(Some(WritableStagingHandle {
            manager: Arc::clone(self),
            dirty_id: dirty_row.id,
            sync_root_id,
            rel_path: norm_rel,
            staging_path: PathBuf::from(&dirty_row.staging_path),
            file: Arc::new(Mutex::new(file)),
            closed: false,
        }))
    }

    /// Allocates and creates an empty `0600` local scratch file inside `<cache_dir>/scratch/`
    /// for `IgnoreFilter`-ignored editor temporary/lock files (`.swp`, `.~lock.*`, `.goutputstream-*`, `*~`),
    /// writing zero rows to SQLite and making zero Box API calls.
    pub async fn create_scratch_file(&self, sync_root_id: i64) -> Result<PathBuf, HydrationError> {
        let _mig_guard = self.migration_lock.read().await;
        let settings = self.settings.read().await.clone();
        let strict_perms = is_path_inside(&settings.cache_dir, self.app_paths.root());
        let cache_dir = settings.cache_dir;
        let scr_path = tokio::task::spawn_blocking(move || -> io::Result<PathBuf> {
            ensure_cache_subdirs(&cache_dir, strict_perms)?;
            let scr_dir = scratch_subdir(&cache_dir);
            let scr_path = scr_dir.join(format!("{sync_root_id}_{}.scr", Uuid::new_v4()));
            // Scratch files do not outlive the program, so there is nothing to make durable. For
            // the exception see `note_scratch_origin`.
            write_cache_file_atomic_with_sync(&scr_dir, &scr_path, &[], strict_perms, false)?;
            Ok(scr_path)
        })
        .await
        .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
        Ok(scr_path)
    }

    /// The scratch file took over the content of `rel_path` and may be the only copy of it. Should
    /// it still be there at the next start, the user gets it back.
    pub async fn note_scratch_origin(&self, scratch_path: &Path, rel_path: &str) {
        let (note, rel_path) = (scratch_origin_note(scratch_path), rel_path.to_string());
        let written = tokio::task::spawn_blocking(move || fs::write(&note, rel_path)).await;
        if !matches!(written, Ok(Ok(()))) {
            tracing::warn!(?written, "could not note where a scratch file comes from");
        }
    }

    pub async fn forget_scratch_origin(&self, scratch_path: &Path) {
        let note = scratch_origin_note(scratch_path);
        let _ = tokio::fs::remove_file(note).await;
    }

    pub async fn remove_scratch_file(&self, scratch_path: &Path) {
        self.forget_scratch_origin(scratch_path).await;
        let _ = tokio::fs::remove_file(scratch_path).await;
    }

    /// Materializes a clean remote file directly into `<cache_dir>/scratch/` in a single copy
    /// (reusing pinned files or cached blocks before falling back to a verified Box download),
    /// with zero `.stg` temp files and zero SQLite `dirty_staging_files` writes.
    pub async fn copy_remote_to_scratch(
        &self,
        spec: &RemoteFileSpec,
    ) -> Result<(PathBuf, u64), HydrationError> {
        let norm_rel = normalize_rel(&spec.rel_path);
        let _mig_guard = self.migration_lock.read().await;
        let settings = self.settings.read().await.clone();
        let strict_perms = is_path_inside(&settings.cache_dir, self.app_paths.root());
        let cache_dir_io = settings.cache_dir.clone();
        tokio::task::spawn_blocking(move || ensure_cache_subdirs(&cache_dir_io, strict_perms))
            .await
            .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;

        let scr_dir = scratch_subdir(&settings.cache_dir);
        let scr_path = scr_dir.join(format!("{}_{}.scr", spec.sync_root_id, Uuid::new_v4()));
        let mut scr_guard = TempFileCleanupGuard::new(scr_path.clone());
        let mut materialized = false;

        if spec.size == 0 {
            let scr_dir_io = scr_dir.clone();
            let scr_path_io = scr_path.clone();
            tokio::task::spawn_blocking(move || {
                write_cache_file_atomic_with_sync(
                    &scr_dir_io,
                    &scr_path_io,
                    &[],
                    strict_perms,
                    false,
                )
            })
            .await
            .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
            materialized = true;
        } else {
            let root_id = spec.sync_root_id;
            let box_id = spec.box_file_id.clone();
            let pinned_candidate = self
                .run_store(move |s| s.get_pinned_item_by_box_id(root_id, &box_id))
                .await?;
            if let Some(pin) = pinned_candidate {
                if pin.hydrated && pin.expected_etag == spec.etag {
                    if let Some(ref p_str) = pin.pinned_path {
                        let p_path = PathBuf::from(p_str);
                        let scr_dir_io = scr_dir.clone();
                        let scr_path_io = scr_path.clone();
                        materialized = tokio::task::spawn_blocking(move || -> io::Result<bool> {
                            if p_path.is_file() {
                                copy_file_atomic(&scr_dir_io, &p_path, &scr_path_io, strict_perms)?;
                                Ok(true)
                            } else {
                                Ok(false)
                            }
                        })
                        .await
                        .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
                    }
                }
            }
            if !materialized
                && self
                    .try_materialize_from_cached_blocks(spec, &scr_dir, &scr_path, strict_perms)
                    .await?
            {
                materialized = true;
            }
        }

        if !materialized {
            download_remote_to_local_verified(
                &self.client,
                &VerifiedRemoteDownloadRequest {
                    box_file_id: &spec.box_file_id,
                    rel_path: &norm_rel,
                    expected_size: spec.size,
                    expected_sha1: spec.sha1.as_deref(),
                    expected_etag: spec.etag.as_deref(),
                    content_modified_at: spec.content_modified_at.as_deref(),
                    dir: &scr_dir,
                    target_path: &scr_path,
                    strict_perms,
                },
            )
            .await?;
        }

        let scr_meta_path = scr_path.clone();
        let len =
            tokio::task::spawn_blocking(move || fs::metadata(&scr_meta_path).map(|m| m.len()))
                .await
                .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
        let _ = scr_guard.take();
        Ok((scr_path, len))
    }

    /// Streams an already-opened local disk file directly into `<cache_dir>/scratch/` in one
    /// off-Tokio pass (preserving `mtime` and `sync_all`), ready for direct adoption via
    /// [`Self::adopt_scratch_into_dirty_staging`].
    pub async fn copy_open_file_to_scratch(
        &self,
        sync_root_id: i64,
        source: Arc<fs::File>,
        mtime: std::time::SystemTime,
    ) -> Result<(PathBuf, u64), HydrationError> {
        let _mig_guard = self.migration_lock.read().await;
        let settings = self.settings.read().await.clone();
        let strict_perms = is_path_inside(&settings.cache_dir, self.app_paths.root());
        let cache_dir = settings.cache_dir;
        tokio::task::spawn_blocking(move || -> io::Result<(PathBuf, u64)> {
            ensure_cache_subdirs(&cache_dir, strict_perms)?;
            let scr_dir = scratch_subdir(&cache_dir);
            let scr_path = scr_dir.join(format!("{sync_root_id}_{}.scr", Uuid::new_v4()));
            let mut scr_guard = TempFileCleanupGuard::new(scr_path.clone());
            let mut dst = {
                let mut opts = OpenOptions::new();
                opts.create_new(true).write(true);
                #[cfg(unix)]
                if strict_perms {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                opts.open(&scr_path)?
            };
            let mut src_reader = source.as_ref();
            src_reader.seek(SeekFrom::Start(0))?;
            let copied = io::copy(&mut src_reader, &mut dst)?;
            let _ = dst.set_modified(mtime);
            dst.sync_all()?;
            let _ = scr_guard.take();
            Ok((scr_path, copied))
        })
        .await
        .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))?
        .map_err(HydrationError::Io)
    }

    /// Promotes a local-only editor scratch file (`scratch_path`) into `<cache_dir>/staging/` and
    /// locks it in SQLite (`PendingUpload`) at `dst_rel_path`. When `target_spec` is `Some`, binds
    /// the staged file to the existing `target_spec.box_file_id` (and `etag`/`sha1`) so editor
    /// `rename(tmp, existing_file)` atomic saves upload as an in-place Box file version rather
    /// than `DELETE` + new file `POST`.
    pub async fn adopt_scratch_into_dirty_staging(
        &self,
        sync_root_id: i64,
        parent_box_id: &str,
        dst_rel_path: &str,
        scratch_path: &Path,
        target_spec: Option<&RemoteFileSpec>,
    ) -> Result<DirtyStagingFile, HydrationError> {
        self.adopt_scratch_into_dirty_staging_replacing(
            sync_root_id,
            parent_box_id,
            dst_rel_path,
            scratch_path,
            target_spec,
            None,
        )
        .await
    }

    /// Variant of [`Self::adopt_scratch_into_dirty_staging`] that carries the dirty-staging row ID
    /// of a local-only destination file being atomically replaced, so if that destination finished
    /// its initial Box upload right before `write_staging_lock` was acquired, its newly assigned
    /// Box file ID is inherited atomically instead of triggering a spurious HTTP 409 name conflict.
    pub async fn adopt_scratch_into_dirty_staging_replacing(
        &self,
        sync_root_id: i64,
        parent_box_id: &str,
        dst_rel_path: &str,
        scratch_path: &Path,
        target_spec: Option<&RemoteFileSpec>,
        replaced_dirty_id: Option<i64>,
    ) -> Result<DirtyStagingFile, HydrationError> {
        let norm_dst = normalize_rel(dst_rel_path);
        let _mig_guard = self.migration_lock.read().await;
        let key_lock = self.staging_key_lock(sync_root_id, &norm_dst);
        let _key_guard = key_lock.lock().await;

        let settings = self.settings.read().await.clone();
        let strict_perms = is_path_inside(&settings.cache_dir, self.app_paths.root());
        let cache_dir_io = settings.cache_dir.clone();
        let stg_dir = staging_subdir(&settings.cache_dir);
        let new_stg_path = stg_dir.join(format!("{sync_root_id}_{}.stg", Uuid::new_v4()));
        let scratch_io = scratch_path.to_path_buf();
        let new_stg_io = new_stg_path.clone();
        let (file_len, mtime_ns) =
            tokio::task::spawn_blocking(move || -> io::Result<(u64, i64)> {
                ensure_cache_subdirs(&cache_dir_io, strict_perms)?;
                move_file_durable(&scratch_io, &new_stg_io, strict_perms)?;
                let meta = match fs::metadata(&new_stg_io) {
                    Ok(m) => m,
                    Err(err) => {
                        let _ = move_file_with_fallback(&new_stg_io, &scratch_io, strict_perms);
                        return Err(err);
                    }
                };
                Ok((meta.len(), metadata_mtime_ns(&meta).unwrap_or(0)))
            })
            .await
            .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
        let mtime_rfc = format_mtime_ns_rfc3339(mtime_ns);

        let (row, unlink_prev) = {
            let _stg_guard = self.write_staging_lock.lock().await;
            let rel_lookup = norm_dst.clone();
            let prev_existing = self
                .run_store(move |s| s.get_dirty_staging_by_rel_path(sync_root_id, &rel_lookup))
                .await?;
            let (box_file_id, base_etag, base_sha1) = if let Some(spec) = target_spec {
                (
                    Some(spec.box_file_id.clone()),
                    spec.etag.clone(),
                    spec.sha1.clone(),
                )
            } else if let Some(prev) = prev_existing.as_ref().filter(|p| p.box_file_id.is_some()) {
                (
                    prev.box_file_id.clone(),
                    prev.base_etag.clone(),
                    prev.base_sha1.clone(),
                )
            } else if let Some(settled) = replaced_dirty_id
                .and_then(|rid| self.lookup_settled_upload_target(sync_root_id, rid))
            {
                (Some(settled.box_file_id), settled.etag, settled.sha1)
            } else {
                (None, None, None)
            };
            let new_row = NewDirtyStagingFile {
                sync_root_id,
                rel_path: norm_dst.clone(),
                parent_box_id: parent_box_id.to_string(),
                box_file_id,
                base_etag,
                base_sha1,
                content_modified_at: mtime_rfc,
                staging_path: new_stg_path.to_string_lossy().into_owned(),
                size: file_len,
                local_mtime_ns: mtime_ns,
                dirty_state: DirtyStagingState::PendingUpload,
                rejection_reason: None,
                last_error: None,
            };
            let row = match self
                .run_store(move |s| s.upsert_dirty_staging_file(&new_row))
                .await
            {
                Ok(row) => row,
                Err(err) => {
                    drop(_stg_guard);
                    // Roll back the moved scratch file so neither the scratch nor the previous
                    // dirty staging file is lost on SQLite/ENOSPC failure.
                    let new_stg_rb = new_stg_path.clone();
                    let scratch_rb = scratch_path.to_path_buf();
                    let _ = tokio::task::spawn_blocking(move || {
                        if move_file_with_fallback(&new_stg_rb, &scratch_rb, strict_perms).is_err()
                        {
                            let _ = fs::remove_file(&new_stg_rb);
                        }
                    })
                    .await;
                    return Err(err);
                }
            };
            let unlink_prev = prev_existing.and_then(|prev| {
                let prev_path = PathBuf::from(&prev.staging_path);
                if prev.dirty_state != DirtyStagingState::Uploading
                    && !self.is_staging_path_uploading(&prev_path)
                    && prev_path != new_stg_path
                {
                    Some(prev_path)
                } else {
                    None
                }
            });
            self.bump_dirty_seq(sync_root_id, &norm_dst);
            (row, unlink_prev)
        };

        if let Some(prev_path) = unlink_prev {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = fs::remove_file(prev_path);
            })
            .await;
        }
        Ok(row)
    }

    /// Atomically rebinds an existing `DirtyStagingFile` at `from_rel_path` onto `to_rel_path`
    /// (and optional `target_spec`), returning `(updated_dirty_row, superseded_src_box_file_id)`.
    /// Used when an application writes a non-ignored temp file and `rename()`s it onto an existing
    /// cloud file so `target_spec.box_file_id` is preserved as a version upload.
    pub async fn rebind_dirty_staging_target(
        &self,
        sync_root_id: i64,
        from_rel_path: &str,
        to_rel_path: &str,
        to_parent_box_id: &str,
        target_spec: Option<&RemoteFileSpec>,
    ) -> Result<(DirtyStagingFile, Option<String>), HydrationError> {
        self.rebind_dirty_staging_target_replacing(
            sync_root_id,
            from_rel_path,
            to_rel_path,
            to_parent_box_id,
            target_spec,
            None,
        )
        .await
    }

    /// Variant of [`Self::rebind_dirty_staging_target`] that carries the dirty-staging row ID of a
    /// local-only destination file being atomically replaced, so if that destination settled its
    /// initial Box upload right before `write_staging_lock` was acquired, the rebound row inherits
    /// its Box file ID atomically instead of hitting HTTP 409.
    pub async fn rebind_dirty_staging_target_replacing(
        &self,
        sync_root_id: i64,
        from_rel_path: &str,
        to_rel_path: &str,
        to_parent_box_id: &str,
        target_spec: Option<&RemoteFileSpec>,
        replaced_dirty_id: Option<i64>,
    ) -> Result<(DirtyStagingFile, Option<String>), HydrationError> {
        let norm_from = normalize_rel(from_rel_path);
        let norm_to = normalize_rel(to_rel_path);
        let _mig_guard = self.migration_lock.read().await;
        let (first_key, second_key) = if norm_from <= norm_to {
            (&norm_from, &norm_to)
        } else {
            (&norm_to, &norm_from)
        };
        let first_lock = self.staging_key_lock(sync_root_id, first_key);
        let _first_guard = first_lock.lock().await;
        let second_lock =
            (first_key != second_key).then(|| self.staging_key_lock(sync_root_id, second_key));
        let _second_guard = match second_lock.as_ref() {
            Some(l) => Some(l.lock().await),
            None => None,
        };

        // Read staging path under short metadata lock, then flush its bytes to disk outside
        // `write_staging_lock` so unrelated files do not stall on fsync.
        let initial_stg_path = {
            let _stg_guard = self.write_staging_lock.lock().await;
            let from_lookup = norm_from.clone();
            let src_dirty = self
                .run_store(move |s| s.get_dirty_staging_by_rel_path(sync_root_id, &from_lookup))
                .await?
                .ok_or_else(|| {
                    HydrationError::Db(DbError::NotFound(format!(
                        "dirty_staging_file root={sync_root_id} rel_path={norm_from}"
                    )))
                })?;
            PathBuf::from(src_dirty.staging_path)
        };

        let mut synced_path = initial_stg_path;
        let (updated, superseded_remote_id, unlink_old) = loop {
            let src_stg = synced_path.clone();
            tokio::task::spawn_blocking(move || {
                match OpenOptions::new().write(true).open(&src_stg) {
                    Ok(f) => f.sync_all(),
                    Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                    Err(err) => Err(err),
                }
            })
            .await
            .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;

            let _stg_guard = self.write_staging_lock.lock().await;
            let from_lookup = norm_from.clone();
            let src_dirty = self
                .run_store(move |s| s.get_dirty_staging_by_rel_path(sync_root_id, &from_lookup))
                .await?
                .ok_or_else(|| {
                    HydrationError::Db(DbError::NotFound(format!(
                        "dirty_staging_file root={sync_root_id} rel_path={norm_from}"
                    )))
                })?;
            let current_stg = PathBuf::from(&src_dirty.staging_path);
            if current_stg != synced_path {
                synced_path = current_stg;
                continue;
            }

            let (new_box_id, new_etag, new_sha1, superseded_remote_id) = match target_spec {
                Some(spec) => {
                    let superseded = src_dirty
                        .box_file_id
                        .clone()
                        .filter(|id| id != &spec.box_file_id);
                    (
                        Some(spec.box_file_id.clone()),
                        spec.etag.clone(),
                        spec.sha1.clone(),
                        superseded,
                    )
                }
                None => {
                    let resolved_dst = if let Some(rid) = replaced_dirty_id {
                        let to_lookup = norm_to.clone();
                        let live_dst = self
                            .run_store(move |s| {
                                s.get_dirty_staging_by_rel_path(sync_root_id, &to_lookup)
                            })
                            .await?;
                        match live_dst {
                            Some(dst_row) if dst_row.id != src_dirty.id => {
                                dst_row.box_file_id.map(|bid| super::SettledUploadTarget {
                                    box_file_id: bid,
                                    etag: dst_row.base_etag,
                                    sha1: dst_row.base_sha1,
                                })
                            }
                            _ => self.lookup_settled_upload_target(sync_root_id, rid),
                        }
                    } else {
                        None
                    };
                    if let Some(dst_target) = resolved_dst {
                        let superseded = src_dirty
                            .box_file_id
                            .clone()
                            .filter(|id| id != &dst_target.box_file_id);
                        (
                            Some(dst_target.box_file_id),
                            dst_target.etag,
                            dst_target.sha1,
                            superseded,
                        )
                    } else {
                        (
                            src_dirty.box_file_id.clone(),
                            src_dirty.base_etag.clone(),
                            src_dirty.base_sha1.clone(),
                            None,
                        )
                    }
                }
            };

            let src_id = src_dirty.id;
            let to_rel_owned = norm_to.clone();
            let to_parent_owned = to_parent_box_id.to_string();
            let (updated, superseded_stg_path) = self
                .run_store(move |s| {
                    s.rebind_dirty_staging_row(
                        src_id,
                        &to_rel_owned,
                        &to_parent_owned,
                        new_box_id.as_deref(),
                        new_etag.as_deref(),
                        new_sha1.as_deref(),
                        DirtyStagingState::PendingUpload,
                    )
                })
                .await?;

            let unlink_old = match superseded_stg_path {
                Some(old_stg) => {
                    let p = PathBuf::from(&old_stg);
                    let still_ref = if self.is_staging_path_uploading(&p) {
                        true
                    } else {
                        self.run_store(move |s| s.has_dirty_staging_with_path(&old_stg))
                            .await
                            .unwrap_or(true)
                    };
                    (!still_ref).then_some(p)
                }
                None => None,
            };
            if norm_from != norm_to {
                self.clear_dirty_seq_if_idle(sync_root_id, &norm_from);
            }
            self.bump_dirty_seq(sync_root_id, &norm_to);
            break (updated, superseded_remote_id, unlink_old);
        };

        if let Some(p) = unlink_old {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = fs::remove_file(p);
            })
            .await;
        }

        Ok((updated, superseded_remote_id))
    }

    /// Atomically rebinds all descendant `dirty_staging_files`, `rejected_uploads`, `pinned_items`,
    /// and `dirty_mutation_seq` entries when a folder is renamed or moved inside an `OnlineOnly`
    /// root, returning `(old_rel, new_rel)` pairs for every rebound dirty staging row.
    pub async fn rebind_dirty_staging_prefix(
        &self,
        sync_root_id: i64,
        old_prefix: &str,
        new_prefix: &str,
    ) -> Result<Vec<(String, String)>, HydrationError> {
        let _mig_guard = self.migration_lock.read().await;
        let _stg_guard = self.write_staging_lock.lock().await;

        let old_p = old_prefix.to_string();
        let new_p = new_prefix.to_string();
        let rebound = self
            .run_store(move |s| {
                let rebound = s.rebind_dirty_staging_prefix(sync_root_id, &old_p, &new_p)?;
                let _ = s.rebind_pinned_items_prefix(sync_root_id, &old_p, &new_p)?;
                Ok(rebound)
            })
            .await?;

        if !rebound.is_empty() {
            let mut seq_map = self
                .dirty_mutation_seq
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (old_rel, new_rel) in &rebound {
                let seq = seq_map
                    .remove(&(sync_root_id, old_rel.clone()))
                    .unwrap_or_else(|| self.next_dirty_seq.fetch_add(1, Ordering::Relaxed));
                seq_map.insert((sync_root_id, new_rel.clone()), seq);
            }
        }

        Ok(rebound)
    }

    /// Safely discards a dirty staging row (e.g. on `FUSE_UNLINK` or rename into an ignored scratch
    /// path) under `migration_lock -> staging_key_lock -> write_staging_lock`, deferring disk
    /// unlink whenever an in-flight `flush_dirty_file()` upload is still reading that `.stg` file.
    pub async fn discard_dirty_staging(
        &self,
        sync_root_id: i64,
        rel_path: &str,
        box_file_id: Option<&str>,
    ) -> Result<Option<DirtyStagingFile>, HydrationError> {
        let norm_rel = normalize_rel(rel_path);
        let (dirty, unlink_path) = {
            let _mig_guard = self.migration_lock.read().await;
            let key_lock = self.staging_key_lock(sync_root_id, &norm_rel);
            let _key_guard = key_lock.lock().await;
            let _stg_guard = self.write_staging_lock.lock().await;

            let rel_lookup = norm_rel.clone();
            let bid_lookup = box_file_id.map(str::to_string);
            let found = self
                .run_store(move |s| {
                    match s.get_dirty_staging_by_rel_path(sync_root_id, &rel_lookup)? {
                        Some(row) => Ok(Some(row)),
                        None => match bid_lookup.as_deref() {
                            Some(bid) => s.get_dirty_staging_by_box_id(sync_root_id, bid),
                            None => Ok(None),
                        },
                    }
                })
                .await?;

            let Some(dirty) = found else {
                let rel_del = norm_rel.clone();
                let _ = self
                    .run_store(move |s| s.delete_rejected_upload(sync_root_id, &rel_del))
                    .await;
                self.clear_dirty_seq_if_idle(sync_root_id, &norm_rel);
                return Ok(None);
            };

            let dirty_id = dirty.id;
            let dirty_rel = dirty.rel_path.clone();
            let rel_del = norm_rel.clone();
            let stg_path_str = dirty.staging_path.clone();
            let still_referenced = self
                .run_store(move |s| {
                    s.discard_dirty_staging_file(dirty_id)?;
                    let _ = s.delete_rejected_upload(sync_root_id, &dirty_rel);
                    let _ = s.delete_rejected_upload(sync_root_id, &rel_del);
                    Ok(s.has_dirty_staging_with_path(&stg_path_str).unwrap_or(true))
                })
                .await?;

            let stg_path = PathBuf::from(&dirty.staging_path);
            let unlink_path = if dirty.dirty_state != DirtyStagingState::Uploading
                && !self.is_staging_path_uploading(&stg_path)
                && !still_referenced
            {
                Some(stg_path)
            } else {
                None
            };
            self.clear_dirty_seq_if_idle(sync_root_id, &dirty.rel_path);
            self.clear_dirty_seq_if_idle(sync_root_id, &norm_rel);
            (dirty, unlink_path)
        };
        if let Some(p) = unlink_path {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = fs::remove_file(p);
            })
            .await;
        }
        self.note_reclaimable_db_change().await;
        Ok(Some(dirty))
    }

    pub fn writer_count_for_path(&self, sync_root_id: i64, rel_path: &str) -> usize {
        self.writer_count(sync_root_id, &normalize_rel(rel_path))
    }

    pub fn has_open_writers_for_root(&self, sync_root_id: i64) -> bool {
        let map = self.open_writers.lock().unwrap_or_else(|e| e.into_inner());
        map.iter()
            .any(|((rid, _), &cnt)| *rid == sync_root_id && cnt > 0)
    }

    pub fn has_open_writers_under_prefix(&self, sync_root_id: i64, rel_path_prefix: &str) -> bool {
        let norm_pfx = normalize_rel(rel_path_prefix);
        if norm_pfx.is_empty() {
            return self.has_open_writers_for_root(sync_root_id);
        }
        let map = self.open_writers.lock().unwrap_or_else(|e| e.into_inner());
        map.iter().any(|((rid, rel), &cnt)| {
            *rid == sync_root_id
                && cnt > 0
                && (rel == &norm_pfx
                    || rel
                        .strip_prefix(&norm_pfx)
                        .is_some_and(|rest| rest.starts_with('/')))
        })
    }
}

/// Active writable handle onto a locked copy-on-write staging file inside `<cache_dir>/staging/`.
/// While open, background upload passes defer uploading this file; dropping or calling
/// [`Self::sync_and_close`] releases the active writer guard while keeping `PendingUpload` locked in SQLite.
pub struct WritableStagingHandle {
    manager: Arc<HydrationCacheManager>,
    dirty_id: i64,
    sync_root_id: i64,
    rel_path: String,
    staging_path: PathBuf,
    file: Arc<Mutex<fs::File>>,
    closed: bool,
}

impl WritableStagingHandle {
    pub fn dirty_id(&self) -> i64 {
        self.dirty_id
    }

    pub fn staging_path(&self) -> &Path {
        &self.staging_path
    }

    pub fn rel_path(&self) -> &str {
        &self.rel_path
    }

    pub fn update_rel_path(&mut self, new_rel_path: &str) {
        let norm_new = normalize_rel(new_rel_path);
        if norm_new != self.rel_path && !self.closed {
            self.manager.increment_writer(self.sync_root_id, &norm_new);
            self.manager
                .decrement_writer(self.sync_root_id, &self.rel_path);
        }
        self.rel_path = norm_new;
    }

    pub fn sync_data(&self) -> Result<(), HydrationError> {
        let f = self.file.lock().unwrap_or_else(|e| e.into_inner());
        f.sync_all()?;
        Ok(())
    }

    pub async fn sync_data_async(&self) -> Result<(), HydrationError> {
        let file = Arc::clone(&self.file);
        tokio::task::spawn_blocking(move || -> io::Result<()> {
            let f = file.lock().unwrap_or_else(|e| e.into_inner());
            f.sync_all()
        })
        .await
        .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
        Ok(())
    }

    /// Queries metadata directly from the open staging file descriptor (POSIX-safe even after
    /// `unlink()` removed the staging path from disk while this handle remains open).
    pub fn metadata(&self) -> Result<fs::Metadata, HydrationError> {
        let f = self.file.lock().unwrap_or_else(|e| e.into_inner());
        Ok(f.metadata()?)
    }

    pub async fn metadata_async(&self) -> Result<fs::Metadata, HydrationError> {
        let file = Arc::clone(&self.file);
        let meta = tokio::task::spawn_blocking(move || -> io::Result<fs::Metadata> {
            let f = file.lock().unwrap_or_else(|e| e.into_inner());
            f.metadata()
        })
        .await
        .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
        Ok(meta)
    }

    pub fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize, HydrationError> {
        let mut f = self.file.lock().unwrap_or_else(|e| e.into_inner());
        f.seek(SeekFrom::Start(offset))?;
        f.write_all(data)?;
        self.manager
            .bump_dirty_seq(self.sync_root_id, &self.rel_path);
        Ok(data.len())
    }

    pub async fn write_at_async(
        &self,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<usize, HydrationError> {
        let file = Arc::clone(&self.file);
        let len = data.len();
        tokio::task::spawn_blocking(move || -> io::Result<()> {
            let mut f = file.lock().unwrap_or_else(|e| e.into_inner());
            f.seek(SeekFrom::Start(offset))?;
            f.write_all(&data)
        })
        .await
        .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
        self.manager
            .bump_dirty_seq(self.sync_root_id, &self.rel_path);
        Ok(len)
    }

    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, HydrationError> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut f = self.file.lock().unwrap_or_else(|e| e.into_inner());
        let len = f.metadata()?.len();
        if offset >= len {
            return Ok(0);
        }
        f.seek(SeekFrom::Start(offset))?;
        let mut total = 0usize;
        while total < buf.len() {
            let n = f.read(&mut buf[total..])?;
            if n == 0 {
                break;
            }
            total += n;
        }
        Ok(total)
    }

    pub async fn read_at_async(&self, offset: u64, want: usize) -> Result<Vec<u8>, HydrationError> {
        if want == 0 {
            return Ok(Vec::new());
        }
        let file = Arc::clone(&self.file);
        let out = tokio::task::spawn_blocking(move || -> io::Result<Vec<u8>> {
            let mut f = file.lock().unwrap_or_else(|e| e.into_inner());
            let len = f.metadata()?.len();
            if offset >= len {
                return Ok(Vec::new());
            }
            f.seek(SeekFrom::Start(offset))?;
            let mut buf = vec![0u8; want.min((len - offset) as usize)];
            let mut total = 0usize;
            while total < buf.len() {
                let n = f.read(&mut buf[total..])?;
                if n == 0 {
                    break;
                }
                total += n;
            }
            buf.truncate(total);
            Ok(buf)
        })
        .await
        .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
        Ok(out)
    }

    pub fn set_len(&self, new_len: u64) -> Result<(), HydrationError> {
        let f = self.file.lock().unwrap_or_else(|e| e.into_inner());
        f.set_len(new_len)?;
        self.manager
            .bump_dirty_seq(self.sync_root_id, &self.rel_path);
        Ok(())
    }

    pub async fn set_len_async(&self, new_len: u64) -> Result<(), HydrationError> {
        let file = Arc::clone(&self.file);
        tokio::task::spawn_blocking(move || -> io::Result<()> {
            let f = file.lock().unwrap_or_else(|e| e.into_inner());
            f.set_len(new_len)
        })
        .await
        .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
        self.manager
            .bump_dirty_seq(self.sync_root_id, &self.rel_path);
        Ok(())
    }

    /// Flushes data to disk, updates `(size, local_mtime_ns)` with `PendingUpload` in SQLite,
    /// and releases the open-writer guard so `flush_dirty_file` can upload to Box.
    pub fn sync_and_close(mut self) -> Result<DirtyStagingFile, HydrationError> {
        let (size, mtime_ns) = {
            let f = self.file.lock().unwrap_or_else(|e| e.into_inner());
            f.sync_all()?;
            let meta = f.metadata()?;
            (meta.len(), metadata_mtime_ns(&meta).unwrap_or(0))
        };
        let mtime_rfc = format_mtime_ns_rfc3339(mtime_ns);
        let updated = self.manager.store.update_dirty_staging_metadata(
            self.dirty_id,
            size,
            mtime_ns,
            mtime_rfc.as_deref(),
            DirtyStagingState::PendingUpload,
        )?;
        self.manager
            .bump_dirty_seq(self.sync_root_id, &self.rel_path);
        self.manager
            .decrement_writer(self.sync_root_id, &self.rel_path);
        self.closed = true;
        Ok(updated)
    }

    /// Async counterpart to [`Self::sync_and_close`] that runs `sync_all`, `metadata`, and the
    /// durable SQLite metadata update off Tokio worker threads.
    pub async fn sync_and_close_async(mut self) -> Result<DirtyStagingFile, HydrationError> {
        let file = Arc::clone(&self.file);
        let store = Arc::clone(&self.manager.store);
        let dirty_id = self.dirty_id;
        let updated =
            tokio::task::spawn_blocking(move || -> Result<DirtyStagingFile, HydrationError> {
                let (size, mtime_ns) = {
                    let f = file.lock().unwrap_or_else(|e| e.into_inner());
                    f.sync_all()?;
                    let meta = f.metadata()?;
                    (meta.len(), metadata_mtime_ns(&meta).unwrap_or(0))
                };
                let mtime_rfc = format_mtime_ns_rfc3339(mtime_ns);
                let updated = store.update_dirty_staging_metadata(
                    dirty_id,
                    size,
                    mtime_ns,
                    mtime_rfc.as_deref(),
                    DirtyStagingState::PendingUpload,
                )?;
                Ok(updated)
            })
            .await
            .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
        self.manager
            .bump_dirty_seq(self.sync_root_id, &self.rel_path);
        self.manager
            .decrement_writer(self.sync_root_id, &self.rel_path);
        self.closed = true;
        Ok(updated)
    }

    /// Releases the open-writer guard on an unlinked staging handle without writing updated
    /// metadata back into `dirty_staging_files` (preventing a stale handle closed after `unlink`
    /// from overwriting a newly recreated file at the same relative path).
    pub fn close_discarded(mut self) {
        self.manager
            .decrement_writer(self.sync_root_id, &self.rel_path);
        self.closed = true;
    }
}

impl Drop for WritableStagingHandle {
    fn drop(&mut self) {
        if !self.closed {
            if let Ok(f) = self.file.lock() {
                let _ = f.sync_data();
                if let Ok(meta) = f.metadata() {
                    let mtime_ns = metadata_mtime_ns(&meta).unwrap_or(0);
                    let mtime_rfc = format_mtime_ns_rfc3339(mtime_ns);
                    let _ = self.manager.store.update_dirty_staging_metadata(
                        self.dirty_id,
                        meta.len(),
                        mtime_ns,
                        mtime_rfc.as_deref(),
                        DirtyStagingState::PendingUpload,
                    );
                }
            }
            self.manager
                .bump_dirty_seq(self.sync_root_id, &self.rel_path);
            self.manager
                .decrement_writer(self.sync_root_id, &self.rel_path);
            self.closed = true;
        }
    }
}
