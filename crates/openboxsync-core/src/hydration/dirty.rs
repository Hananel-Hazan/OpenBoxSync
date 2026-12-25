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

        // Phase 1: check under staging lock whether a dirty staging file already exists or can
        // be materialized locally without network I/O. If a network download is required, release
        // `write_staging_lock` and `migration_lock` during the download so concurrent opens,
        // renames, and atomic saves across other files are never blocked by a slow download.
        let mut downloaded_tmp: Option<TempFileCleanupGuard> = None;
        loop {
            let need_download: Option<(PathBuf, bool)> = {
                let _mig_guard = self.migration_lock.read().await;
                let _stg_guard = self.write_staging_lock.lock().await;

                let settings = self.settings.read().await.clone();
                let strict_perms = is_path_inside(&settings.cache_dir, self.app_paths.root());
                ensure_cache_subdirs(&settings.cache_dir, strict_perms)?;
                let stg_dir = staging_subdir(&settings.cache_dir);

                // An edit whose saved copy is gone from disk cannot be continued. Reads already fall
                // back to the version on Box; start from that version here too, never from an empty
                // file that would then be uploaded over it.
                let existing_dirty = self
                    .store
                    .get_dirty_staging_by_rel_path(spec.sync_root_id, &norm_rel)?
                    .filter(|row| truncate || Path::new(&row.staging_path).exists());

                if let Some(existing) = existing_dirty {
                    // Another writer already materialized a staging file; drop any speculative
                    // download temp file.
                    drop(downloaded_tmp.take());
                    let stg_path = PathBuf::from(&existing.staging_path);
                    let actively_uploading = existing.dirty_state == DirtyStagingState::Uploading
                        || self.is_staging_path_uploading(&stg_path);

                    let dirty_row = if actively_uploading {
                        // Copy-on-write fork to a fresh `.stg` file so an in-flight
                        // `flush_dirty_file()` upload continues reading an immutable snapshot
                        // (zero torn reads, SHA-1 mismatches, or Windows sharing violations).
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
                        let row = self.store.upsert_dirty_staging_file(&NewDirtyStagingFile {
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
                        })?;
                        let _ = new_guard.take();
                        row
                    } else {
                        let stg_dir_io = stg_dir.clone();
                        let stg_path_io = stg_path.clone();
                        let (file_len, mtime_ns) =
                            tokio::task::spawn_blocking(move || -> io::Result<(u64, i64)> {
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
                                let meta = fs::metadata(&stg_path_io)?;
                                Ok((meta.len(), metadata_mtime_ns(&meta).unwrap_or(0)))
                            })
                            .await
                            .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
                        let mtime_rfc = format_mtime_ns_rfc3339(mtime_ns);
                        self.store.update_dirty_staging_metadata(
                            existing.id,
                            file_len,
                            mtime_ns,
                            mtime_rfc.as_deref(),
                            DirtyStagingState::PendingUpload,
                        )?
                    };
                    self.bump_dirty_seq(spec.sync_root_id, &norm_rel);
                    let file = OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(&dirty_row.staging_path)?;
                    self.increment_writer(spec.sync_root_id, &norm_rel);
                    return Ok(WritableStagingHandle {
                        manager: Arc::clone(self),
                        dirty_id: dirty_row.id,
                        sync_root_id: spec.sync_root_id,
                        rel_path: norm_rel,
                        staging_path: PathBuf::from(&dirty_row.staging_path),
                        file: Mutex::new(file),
                        closed: false,
                    });
                }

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
                    if let Some(pin) = self
                        .store
                        .get_pinned_item_by_box_id(spec.sync_root_id, &spec.box_file_id)?
                    {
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
                    let dirty_row = self.store.upsert_dirty_staging_file(&NewDirtyStagingFile {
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
                    })?;
                    let _ = stg_cleanup_guard.take();
                    self.bump_dirty_seq(spec.sync_root_id, &norm_rel);
                    let file = OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(&dirty_row.staging_path)?;
                    self.increment_writer(spec.sync_root_id, &norm_rel);
                    return Ok(WritableStagingHandle {
                        manager: Arc::clone(self),
                        dirty_id: dirty_row.id,
                        sync_root_id: spec.sync_root_id,
                        rel_path: norm_rel,
                        staging_path: PathBuf::from(&dirty_row.staging_path),
                        file: Mutex::new(file),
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
        let _mig_guard = self.migration_lock.read().await;
        let _stg_guard = self.write_staging_lock.lock().await;

        let settings = self.settings.read().await.clone();
        let strict_perms = is_path_inside(&settings.cache_dir, self.app_paths.root());
        ensure_cache_subdirs(&settings.cache_dir, strict_perms)?;

        let norm_rel = normalize_rel(rel_path);
        let stg_dir = staging_subdir(&settings.cache_dir);

        let dirty_row = if let Some(existing) = self
            .store
            .get_dirty_staging_by_rel_path(sync_root_id, &norm_rel)?
        {
            let stg_path = PathBuf::from(&existing.staging_path);
            let actively_uploading = existing.dirty_state == DirtyStagingState::Uploading
                || self.is_staging_path_uploading(&stg_path);

            if actively_uploading {
                let new_stg = stg_dir.join(format!("{sync_root_id}_{}.stg", Uuid::new_v4()));
                let mut new_guard = TempFileCleanupGuard::new(new_stg.clone());
                let stg_dir_io = stg_dir.clone();
                let stg_path_io = stg_path.clone();
                let new_stg_io = new_stg.clone();
                let existing_has_box_id = existing.box_file_id.is_some();
                let (file_len, mtime_ns) =
                    tokio::task::spawn_blocking(move || -> io::Result<(u64, i64)> {
                        if truncate {
                            write_cache_file_atomic(&stg_dir_io, &new_stg_io, &[], strict_perms)?;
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
                            write_cache_file_atomic(&stg_dir_io, &new_stg_io, &[], strict_perms)?;
                        } else {
                            copy_file_atomic(&stg_dir_io, &stg_path_io, &new_stg_io, strict_perms)?;
                        }
                        let meta = fs::metadata(&new_stg_io)?;
                        Ok((meta.len(), metadata_mtime_ns(&meta).unwrap_or(0)))
                    })
                    .await
                    .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
                let mtime_rfc = format_mtime_ns_rfc3339(mtime_ns);
                let row = self.store.upsert_dirty_staging_file(&NewDirtyStagingFile {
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
                })?;
                let _ = new_guard.take();
                row
            } else {
                let stg_dir_io = stg_dir.clone();
                let stg_path_io = stg_path.clone();
                let existing_has_box_id = existing.box_file_id.is_some();
                let (file_len, mtime_ns) =
                    tokio::task::spawn_blocking(move || -> io::Result<(u64, i64)> {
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
                            write_cache_file_atomic(&stg_dir_io, &stg_path_io, &[], strict_perms)?;
                        } else if truncate {
                            let f = OpenOptions::new()
                                .write(true)
                                .truncate(true)
                                .open(&stg_path_io)?;
                            f.sync_data()?;
                        }
                        let meta = fs::metadata(&stg_path_io)?;
                        Ok((meta.len(), metadata_mtime_ns(&meta).unwrap_or(0)))
                    })
                    .await
                    .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
                let mtime_rfc = format_mtime_ns_rfc3339(mtime_ns);
                self.store.update_dirty_staging_metadata(
                    existing.id,
                    file_len,
                    mtime_ns,
                    mtime_rfc.as_deref(),
                    DirtyStagingState::PendingUpload,
                )?
            }
        } else {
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
            let row = self.store.upsert_dirty_staging_file(&NewDirtyStagingFile {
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
            })?;
            let _ = stg_cleanup_guard.take();
            row
        };
        self.bump_dirty_seq(sync_root_id, &norm_rel);

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&dirty_row.staging_path)?;
        self.increment_writer(sync_root_id, &norm_rel);

        Ok(Some(WritableStagingHandle {
            manager: Arc::clone(self),
            dirty_id: dirty_row.id,
            sync_root_id,
            rel_path: norm_rel,
            staging_path: PathBuf::from(&dirty_row.staging_path),
            file: Mutex::new(file),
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
        let _mig_guard = self.migration_lock.read().await;
        let _stg_guard = self.write_staging_lock.lock().await;

        let settings = self.settings.read().await.clone();
        let strict_perms = is_path_inside(&settings.cache_dir, self.app_paths.root());
        ensure_cache_subdirs(&settings.cache_dir, strict_perms)?;

        let norm_dst = normalize_rel(dst_rel_path);
        let stg_dir = staging_subdir(&settings.cache_dir);
        let prev_existing = self
            .store
            .get_dirty_staging_by_rel_path(sync_root_id, &norm_dst)?;

        let new_stg_path = stg_dir.join(format!("{sync_root_id}_{}.stg", Uuid::new_v4()));
        let scratch_io = scratch_path.to_path_buf();
        let new_stg_io = new_stg_path.clone();
        let (file_len, mtime_ns) =
            tokio::task::spawn_blocking(move || -> io::Result<(u64, i64)> {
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
        let row = match self.store.upsert_dirty_staging_file(&NewDirtyStagingFile {
            sync_root_id,
            rel_path: norm_dst.clone(),
            parent_box_id: parent_box_id.to_string(),
            box_file_id: target_spec.map(|s| s.box_file_id.clone()),
            base_etag: target_spec.and_then(|s| s.etag.clone()),
            base_sha1: target_spec.and_then(|s| s.sha1.clone()),
            content_modified_at: mtime_rfc,
            staging_path: new_stg_path.to_string_lossy().into_owned(),
            size: file_len,
            local_mtime_ns: mtime_ns,
            dirty_state: DirtyStagingState::PendingUpload,
            rejection_reason: None,
            last_error: None,
        }) {
            Ok(row) => row,
            Err(err) => {
                // Roll back the moved scratch file so neither the scratch nor the previous dirty
                // staging file is lost on SQLite/ENOSPC failure.
                let new_stg_rb = new_stg_path.clone();
                let scratch_rb = scratch_path.to_path_buf();
                let _ = tokio::task::spawn_blocking(move || {
                    if move_file_with_fallback(&new_stg_rb, &scratch_rb, strict_perms).is_err() {
                        let _ = fs::remove_file(&new_stg_rb);
                    }
                })
                .await;
                return Err(HydrationError::Db(err));
            }
        };

        // Remove the superseded staging file strictly AFTER SQLite commits, and NEVER while
        // `flush_dirty_file()` is actively uploading it.
        if let Some(prev) = prev_existing {
            let prev_path = Path::new(&prev.staging_path);
            if prev.dirty_state != DirtyStagingState::Uploading
                && !self.is_staging_path_uploading(prev_path)
                && prev_path != new_stg_path
                && prev_path.exists()
            {
                let _ = fs::remove_file(prev_path);
            }
        }
        self.bump_dirty_seq(sync_root_id, &norm_dst);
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
        let _mig_guard = self.migration_lock.read().await;
        let _stg_guard = self.write_staging_lock.lock().await;

        let norm_from = normalize_rel(from_rel_path);
        let norm_to = normalize_rel(to_rel_path);

        let src_dirty = self
            .store
            .get_dirty_staging_by_rel_path(sync_root_id, &norm_from)?
            .ok_or_else(|| {
                HydrationError::Db(DbError::NotFound(format!(
                    "dirty_staging_file root={sync_root_id} rel_path={norm_from}"
                )))
            })?;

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
            None => (
                src_dirty.box_file_id.clone(),
                src_dirty.base_etag.clone(),
                src_dirty.base_sha1.clone(),
                None,
            ),
        };

        // The record is about to say that this file replaces the one at `to_rel_path`, so its
        // contents must be on disk first; otherwise a power cut could leave an empty replacement.
        let src_stg = PathBuf::from(&src_dirty.staging_path);
        tokio::task::spawn_blocking(
            move || match OpenOptions::new().write(true).open(&src_stg) {
                Ok(f) => f.sync_all(),
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(err),
            },
        )
        .await
        .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;

        let (updated, superseded_stg_path) = self.store.rebind_dirty_staging_row(
            src_dirty.id,
            &norm_to,
            to_parent_box_id,
            new_box_id.as_deref(),
            new_etag.as_deref(),
            new_sha1.as_deref(),
            DirtyStagingState::PendingUpload,
        )?;

        if let Some(old_stg) = superseded_stg_path {
            let p = Path::new(&old_stg);
            if !self.is_staging_path_uploading(p)
                && !self
                    .store
                    .has_dirty_staging_with_path(&old_stg)
                    .unwrap_or(true)
                && p.exists()
            {
                let _ = fs::remove_file(p);
            }
        }
        if norm_from != norm_to {
            self.clear_dirty_seq_if_idle(sync_root_id, &norm_from);
        }
        self.bump_dirty_seq(sync_root_id, &norm_to);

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

        let rebound =
            self.store
                .rebind_dirty_staging_prefix(sync_root_id, old_prefix, new_prefix)?;
        let _ = self
            .store
            .rebind_pinned_items_prefix(sync_root_id, old_prefix, new_prefix)?;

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
    /// path) under `migration_lock -> write_staging_lock`, deferring disk unlink whenever an
    /// in-flight `flush_dirty_file()` upload is still reading that `.stg` file.
    pub async fn discard_dirty_staging(
        &self,
        sync_root_id: i64,
        rel_path: &str,
        box_file_id: Option<&str>,
    ) -> Result<Option<DirtyStagingFile>, HydrationError> {
        let dirty = {
            let _mig_guard = self.migration_lock.read().await;
            let _stg_guard = self.write_staging_lock.lock().await;

            let norm_rel = normalize_rel(rel_path);
            let found = match self
                .store
                .get_dirty_staging_by_rel_path(sync_root_id, &norm_rel)?
            {
                Some(row) => Some(row),
                None => match box_file_id {
                    Some(bid) => self.store.get_dirty_staging_by_box_id(sync_root_id, bid)?,
                    None => None,
                },
            };

            let Some(dirty) = found else {
                let _ = self.store.delete_rejected_upload(sync_root_id, &norm_rel);
                self.clear_dirty_seq_if_idle(sync_root_id, &norm_rel);
                return Ok(None);
            };

            self.store.discard_dirty_staging_file(dirty.id)?;
            let _ = self
                .store
                .delete_rejected_upload(sync_root_id, &dirty.rel_path);
            let _ = self.store.delete_rejected_upload(sync_root_id, &norm_rel);

            let stg_path = Path::new(&dirty.staging_path);
            if dirty.dirty_state != DirtyStagingState::Uploading
                && !self.is_staging_path_uploading(stg_path)
                && !self
                    .store
                    .has_dirty_staging_with_path(&dirty.staging_path)
                    .unwrap_or(true)
                && stg_path.exists()
            {
                let _ = fs::remove_file(stg_path);
            }
            self.clear_dirty_seq_if_idle(sync_root_id, &dirty.rel_path);
            self.clear_dirty_seq_if_idle(sync_root_id, &norm_rel);
            dirty
        };
        let store = Arc::clone(&self.store);
        let _ = tokio::task::spawn_blocking(move || {
            let _ = store.reclaim_space();
        })
        .await;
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
    file: Mutex<fs::File>,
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

    /// Queries metadata directly from the open staging file descriptor (POSIX-safe even after
    /// `unlink()` removed the staging path from disk while this handle remains open).
    pub fn metadata(&self) -> Result<fs::Metadata, HydrationError> {
        let f = self.file.lock().unwrap_or_else(|e| e.into_inner());
        Ok(f.metadata()?)
    }

    pub fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize, HydrationError> {
        let mut f = self.file.lock().unwrap_or_else(|e| e.into_inner());
        f.seek(SeekFrom::Start(offset))?;
        f.write_all(data)?;
        self.manager
            .bump_dirty_seq(self.sync_root_id, &self.rel_path);
        Ok(data.len())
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

    pub fn set_len(&self, new_len: u64) -> Result<(), HydrationError> {
        let f = self.file.lock().unwrap_or_else(|e| e.into_inner());
        f.set_len(new_len)?;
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
