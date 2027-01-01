use crate::box_api::{BoxApiError, BoxEntry};
use crate::db::{
    ActivityLevel, DbError, DirtyStagingFile, DirtyStagingState, ItemType, NewActivityEntry,
    NewDirtyStagingFile, NewRejectedUpload, UploadRejectionReason,
};
use crate::reconciler::{
    compute_sha1_hex_async, format_conflict_filename, format_readonly_copy_filename, CancelSignal,
    SyncProgressCallback, SyncProgressUpdate,
};
use crate::startup::is_path_inside;
use crate::transfers::{
    format_mtime_ns_rfc3339, metadata_mtime_ns, upload_file_smart, TransferError, UploadOutcome,
    UploadRequest,
};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use super::cache::{
    append_collision_index, move_file_with_fallback, normalize_rel, pinned_subdir, rel_leaf_name,
    sanitize_id,
};
use super::types::{ActiveUploadPathGuard, DirtyFlushOutcome, HydrationError};
use super::HydrationCacheManager;

/// Immutable snapshot of a dirty staging file taken immediately before upload starts.
struct DirtyUploadSnapshot {
    dirty: DirtyStagingFile,
    stg_path: PathBuf,
    disk_size: u64,
    disk_mtime_ns: i64,
    mtime_rfc: Option<String>,
    start_seq: u64,
}

enum PostFinalizeIo {
    None,
    MoveToPin {
        sync_root_id: i64,
        box_file_id: String,
        staging_path: String,
        pin_path: PathBuf,
        strict_perms: bool,
        size: u64,
        sha1: String,
        etag: Option<String>,
    },
    UnlinkIfUnreferenced(String),
}

struct MoveToPinPlan<'a> {
    sync_root_id: i64,
    box_file_id: &'a str,
    staging_path: &'a str,
    pin_path: &'a Path,
    strict_perms: bool,
    size: u64,
    sha1: &'a str,
    etag: Option<&'a str>,
}

fn finalize_move_to_pin_with<F>(
    store: &crate::db::StateStore,
    plan: MoveToPinPlan<'_>,
    move_fn: F,
) -> bool
where
    F: FnOnce(&Path, &Path, bool) -> io::Result<()>,
{
    let stg_path = Path::new(plan.staging_path);
    let moved = match move_fn(stg_path, plan.pin_path, plan.strict_perms) {
        Ok(()) => true,
        Err(err) => {
            tracing::warn!(
                sync_root_id = plan.sync_root_id,
                box_file_id = %plan.box_file_id,
                src = %stg_path.display(),
                dst = %plan.pin_path.display(),
                error = %err,
                "failed to move uploaded staging file into pinned cache; leaving pinned item unhydrated"
            );
            if !store
                .has_dirty_staging_with_path(plan.staging_path)
                .unwrap_or(true)
                && stg_path.exists()
            {
                let _ = fs::remove_file(stg_path);
            }
            false
        }
    };
    let update_res = store.update_pinned_item_hydration(
        plan.sync_root_id,
        plan.box_file_id,
        Some(&plan.pin_path.to_string_lossy()),
        Some(plan.size),
        Some(plan.sha1),
        plan.etag,
        moved,
    );
    if moved && matches!(update_res, Err(DbError::NotFound(_))) {
        let _ = fs::remove_file(plan.pin_path);
    }
    moved
}

/// Unified transactional lifecycle for uploading a closed dirty staging file (`OnlineOnly` on
/// both Linux FUSE and Windows CfApi):
/// 1. `begin`: snapshots row + disk metadata + mutation sequence under lock and marks `Uploading`.
/// 2. `send_move_and_upload`: propagates any `unsent_move`, retries 404 retargets, frees colliding
///    names on Box, and reconciles unrecorded own uploads.
/// 3. `commit` / `fail`: settles SQLite + pins + observer notifications atomically, or triggers
///    shared withdrawn-upload cleanup / read-only copy / rejection / transient rollback.
struct DirtyUploadTxn<'a> {
    mgr: &'a HydrationCacheManager,
    sync_root_id: i64,
    norm_rel: String,
    snapshot: DirtyUploadSnapshot,
    _upload_guard: ActiveUploadPathGuard<'a>,
}

impl<'a> DirtyUploadTxn<'a> {
    async fn begin(
        mgr: &'a HydrationCacheManager,
        sync_root_id: i64,
        rel_path: &str,
    ) -> Result<Option<Self>, HydrationError> {
        let norm_rel = normalize_rel(rel_path);
        let _mig_guard = mgr.migration_lock.read().await;
        let key_lock = mgr.staging_key_lock(sync_root_id, &norm_rel);
        let _key_guard = key_lock.lock().await;
        let _stg_guard = mgr.write_staging_lock.lock().await;
        if mgr.writer_count(sync_root_id, &norm_rel) > 0 {
            return Ok(None);
        }

        let rel_lookup = norm_rel.clone();
        let Some(dirty) = mgr
            .run_store(move |s| s.get_dirty_staging_by_rel_path(sync_root_id, &rel_lookup))
            .await?
        else {
            return Err(HydrationError::Db(DbError::NotFound(format!(
                "dirty_staging_file root={sync_root_id} rel_path={norm_rel}"
            ))));
        };

        let stg_path = PathBuf::from(&dirty.staging_path);
        if dirty.dirty_state == DirtyStagingState::Uploading
            || mgr.is_upload_active_for(
                &stg_path,
                dirty.sync_root_id,
                &norm_rel,
                dirty.box_file_id.as_deref(),
            )
        {
            return Ok(None);
        }

        let stg_path_meta = stg_path.clone();
        let fallback_mtime_ns = dirty.local_mtime_ns;
        let (disk_size, disk_mtime_ns) =
            tokio::task::spawn_blocking(move || -> io::Result<(u64, i64)> {
                let meta = fs::metadata(&stg_path_meta)?;
                Ok((
                    meta.len(),
                    metadata_mtime_ns(&meta).unwrap_or(fallback_mtime_ns),
                ))
            })
            .await
            .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
        let mtime_rfc = format_mtime_ns_rfc3339(disk_mtime_ns);
        let start_seq = mgr.dirty_seq(sync_root_id, &norm_rel);

        let dirty_id = dirty.id;
        mgr.run_store(move |s| {
            s.update_dirty_staging_state(dirty_id, DirtyStagingState::Uploading, None, None)
        })
        .await?;
        let upload_guard = mgr.begin_staging_upload(
            stg_path.clone(),
            dirty.sync_root_id,
            norm_rel.clone(),
            dirty.box_file_id.clone(),
        );
        Ok(Some(Self {
            mgr,
            sync_root_id,
            norm_rel,
            snapshot: DirtyUploadSnapshot {
                dirty,
                stg_path,
                disk_size,
                disk_mtime_ns,
                mtime_rfc,
                start_seq,
            },
            _upload_guard: upload_guard,
        }))
    }

    async fn send_move_and_upload(&mut self) -> Result<UploadOutcome, TransferError> {
        let mut upload_res = self.mgr.send_edit(&mut self.snapshot).await;
        if let Err(TransferError::Api(BoxApiError::NotFound(_))) = upload_res {
            upload_res = match self.mgr.find_new_place_for_edit(&mut self.snapshot).await {
                Ok(()) => self.mgr.send_edit(&mut self.snapshot).await,
                Err(err) => Err(err),
            };
        }
        if self
            .mgr
            .free_name_on_box(&self.snapshot.dirty, &upload_res)
            .await
        {
            upload_res = self.mgr.send_edit(&mut self.snapshot).await;
        }
        if let Some(own) = self
            .mgr
            .own_content_refusing_upload(&self.snapshot, &upload_res)
            .await
        {
            upload_res = match self.mgr.already_uploaded(&self.snapshot, &own).await {
                Some(done) => Ok(done),
                None => {
                    self.mgr
                        .upload_dirty_snapshot(&self.snapshot, Some(&own.id), own.etag.as_deref())
                        .await
                }
            };
        }
        upload_res
    }

    async fn execute(mut self) -> Result<DirtyFlushOutcome, HydrationError> {
        match self.send_move_and_upload().await {
            Ok(up) => {
                let entry = up.entry.clone();
                let observer = self.mgr.upload_observer(self.sync_root_id);
                let parent_box_id = self.snapshot.dirty.parent_box_id.clone();
                let outcome = DirtyFlushOutcome::Uploaded {
                    entry: up.entry.clone(),
                    used_chunked: up.used_chunked,
                    parts_reused: up.parts_reused,
                    parts_uploaded: up.parts_uploaded,
                };
                let finalized = self
                    .mgr
                    .finalize_uploaded_dirty_row(
                        self.snapshot,
                        &self.norm_rel,
                        up,
                        observer.as_deref(),
                    )
                    .await;
                match finalized {
                    Ok((false, _)) => {
                        self.mgr
                            .withdraw_finished_upload(
                                self.sync_root_id,
                                &self.norm_rel,
                                &parent_box_id,
                                &entry,
                            )
                            .await;
                        Ok(outcome)
                    }
                    Ok((true, final_rel_path)) => {
                        if let Some(observer) = &observer {
                            observer.upload_settled(&final_rel_path, &entry).await;
                        }
                        Ok(outcome)
                    }
                    Err(err) => Err(err),
                }
            }
            Err(TransferError::Api(BoxApiError::Forbidden { message, .. })) => {
                self.mgr
                    .handle_forbidden_dirty_upload(self.snapshot, &message)
                    .await
            }
            Err(TransferError::Api(BoxApiError::FileSizeLimitExceeded {
                status, message, ..
            })) => {
                let warn_msg = format!(
                    "Cannot upload '{}': exceeds Box account file size limit (HTTP {status}: {message}). Local staged edits remain locked against eviction.",
                    self.snapshot.dirty.rel_path
                );
                self.mgr
                    .record_dirty_rejection_checked(
                        &self.snapshot,
                        UploadRejectionReason::FileSizeLimitExceeded,
                        &warn_msg,
                    )
                    .await?;
                Ok(DirtyFlushOutcome::Rejected {
                    reason: UploadRejectionReason::FileSizeLimitExceeded,
                    message: warn_msg,
                })
            }
            Err(TransferError::Api(BoxApiError::StorageQuotaExceeded {
                status, message, ..
            })) => {
                let warn_msg = format!(
                    "Cannot upload '{}': Box storage quota is full (HTTP {status}: {message}). Local staged edits remain locked against eviction.",
                    self.snapshot.dirty.rel_path
                );
                self.mgr
                    .record_dirty_rejection_checked(
                        &self.snapshot,
                        UploadRejectionReason::StorageQuotaExceeded,
                        &warn_msg,
                    )
                    .await?;
                Ok(DirtyFlushOutcome::Rejected {
                    reason: UploadRejectionReason::StorageQuotaExceeded,
                    message: warn_msg,
                })
            }
            Err(TransferError::Api(ref api_err @ BoxApiError::Conflict { ref message, .. }))
                if api_err.is_item_name_in_use() =>
            {
                let warn_msg = format!(
                    "Cannot upload '{}': name conflict on Box (HTTP 409: {message}). Local staged edits remain locked against eviction.",
                    self.snapshot.dirty.rel_path
                );
                self.mgr
                    .record_dirty_rejection_checked(
                        &self.snapshot,
                        UploadRejectionReason::NameConflict,
                        &warn_msg,
                    )
                    .await?;
                Ok(DirtyFlushOutcome::Rejected {
                    reason: UploadRejectionReason::NameConflict,
                    message: warn_msg,
                })
            }
            Err(TransferError::Api(BoxApiError::Api {
                status: 400,
                code: Some(ref code),
                ref message,
                ..
            })) if matches!(code.as_str(), "item_name_too_long" | "item_name_invalid") => {
                let warn_msg = format!(
                    "Cannot upload '{}': Box rejected the file name (HTTP 400 {code}: {message}). Local staged edits remain locked against eviction until renamed.",
                    self.snapshot.dirty.rel_path
                );
                self.mgr
                    .record_dirty_rejection_checked(
                        &self.snapshot,
                        UploadRejectionReason::NameConflict,
                        &warn_msg,
                    )
                    .await?;
                Ok(DirtyFlushOutcome::Rejected {
                    reason: UploadRejectionReason::NameConflict,
                    message: warn_msg,
                })
            }
            Err(TransferError::Api(BoxApiError::PreconditionFailed { message, .. })) => {
                self.mgr
                    .handle_precondition_conflict_dirty_upload(self.snapshot, &message)
                    .await
            }
            Err(err) => {
                let err_str = err.to_string();
                self.mgr
                    .finalize_transient_dirty_error(&self.snapshot.dirty, &self.norm_rel, &err_str)
                    .await;
                Err(HydrationError::Transfer(err))
            }
        }
    }
}

/// The Box id of the file that already has the name.
fn file_in_the_way(upload_res: &Result<UploadOutcome, TransferError>) -> Option<&str> {
    match upload_res {
        Err(TransferError::Api(BoxApiError::Conflict { conflicts, .. })) => conflicts
            .iter()
            .find(|c| c.item_type == "file" && !c.id.is_empty())
            .map(|c| c.id.as_str()),
        _ => None,
    }
}

impl HydrationCacheManager {
    /// Uploads a closed dirty staging file to Box (`< 20 MiB` multipart or `>= 20 MiB` `/plan`
    /// chunked delta upload), keeping the staged bytes strictly locked on disk across transient
    /// network failures and preserving a `<stem> (read-only local copy YYYY-MM-DD <host>).<ext>`
    /// file on `403 Forbidden` read-only shared folders.
    pub async fn flush_dirty_file(
        &self,
        sync_root_id: i64,
        rel_path: &str,
    ) -> Result<DirtyFlushOutcome, HydrationError> {
        let Some(txn) = DirtyUploadTxn::begin(self, sync_root_id, rel_path).await? else {
            return Ok(DirtyFlushOutcome::SkippedOpenHandle);
        };
        txn.execute().await
    }

    /// Tells Box the new name or folder of an edited file, if it does not know it yet.
    pub async fn send_move_of_edit(
        &self,
        edit: &mut DirtyStagingFile,
    ) -> Result<Option<BoxEntry>, TransferError> {
        let Some(box_file_id) = edit.box_file_id.clone() else {
            return Ok(None);
        };
        let move_lock = self.edit_move_lock(&box_file_id);
        let _move_guard = move_lock.lock().await;
        if !self.store.has_unsent_move(edit.id)? {
            return Ok(None);
        }
        if let Some(latest) = self.store.get_dirty_staging_by_id(edit.id)? {
            if latest.box_file_id.as_deref() != Some(box_file_id.as_str()) {
                return Ok(None);
            }
            *edit = latest;
        } else {
            return Ok(None);
        }
        let (folder, name) = (&edit.parent_box_id, rel_leaf_name(&edit.rel_path));
        let moved = self
            .client
            .move_or_rename_file(&box_file_id, Some(folder), Some(name), None)
            .await?;
        // The move itself made a new version tag. Other content stays a conflict.
        if let (Some(moved_sha1), Some(base_sha1)) =
            (moved.sha1.as_deref(), edit.base_sha1.as_deref())
        {
            if moved_sha1.eq_ignore_ascii_case(base_sha1) {
                edit.base_etag.clone_from(&moved.etag);
            }
        }
        let edit_snap = edit.clone();
        self.run_store(move |s| s.note_move_sent(&edit_snap))
            .await
            .map_err(|e| TransferError::Io(io::Error::other(e.to_string())))?;
        Ok(Some(moved))
    }

    /// The name of a new file may still belong to a file on Box that was renamed here and whose edit
    /// is not sent yet. Then that rename is sent first. Returns whether the name is free now.
    async fn free_name_on_box(
        &self,
        new_file: &DirtyStagingFile,
        upload_res: &Result<UploadOutcome, TransferError>,
    ) -> bool {
        let Some(box_file_id) = file_in_the_way(upload_res) else {
            return false;
        };
        let owner = self
            .store
            .get_dirty_staging_by_box_id(new_file.sync_root_id, box_file_id);
        match owner {
            Ok(Some(mut owner)) if owner.id != new_file.id => {
                if let Ok(Some(moved)) = self.send_move_of_edit(&mut owner).await {
                    if let Some(observer) = self.upload_observer(owner.sync_root_id) {
                        observer.uploaded(&owner.rel_path, &moved).await;
                    }
                    true
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    async fn send_edit(
        &self,
        snapshot: &mut DirtyUploadSnapshot,
    ) -> Result<UploadOutcome, TransferError> {
        self.send_move_of_edit(&mut snapshot.dirty).await?;
        self.upload_dirty_snapshot(
            snapshot,
            snapshot.dirty.box_file_id.as_deref(),
            snapshot.dirty.base_etag.as_deref(),
        )
        .await
    }

    /// Box no longer has the edited file, its folder, or both. The edit exists only here, so it
    /// goes there as a new file, in a new folder if need be.
    async fn find_new_place_for_edit(
        &self,
        snapshot: &mut DirtyUploadSnapshot,
    ) -> Result<(), TransferError> {
        let dirty = &mut snapshot.dirty;
        if let Some(box_file_id) = dirty.box_file_id.as_deref() {
            match self.client.get_file_info(box_file_id).await {
                Ok(_) => {}
                Err(BoxApiError::NotFound(_)) => {
                    dirty.box_file_id = None;
                    dirty.base_etag = None;
                    dirty.base_sha1 = None;
                }
                Err(err) => return Err(err.into()),
            }
        }
        match self.client.get_folder_info(&dirty.parent_box_id).await {
            Ok(_) => {}
            Err(BoxApiError::NotFound(_)) => {
                let root = self
                    .store
                    .get_sync_root(dirty.sync_root_id)?
                    .ok_or_else(|| BoxApiError::NotFound("folder is no longer synced".into()))?;
                let parent_rel = dirty.rel_path.rsplit_once('/').map_or("", |(p, _)| p);
                dirty.parent_box_id = self
                    .client
                    .ensure_folder_path(&root.box_folder_id, parent_rel)
                    .await?;
            }
            Err(err) => return Err(err.into()),
        }
        tracing::info!(
            rel_path = %dirty.rel_path,
            "the edited file or its folder was deleted on Box; sending the edit as a new file"
        );
        if !self.store.retarget_edit(dirty)? {
            // It was the user who deleted or renamed it here, a moment ago.
            return Err(BoxApiError::NotFound("the file is gone here too".into()).into());
        }
        Ok(())
    }

    async fn upload_dirty_snapshot(
        &self,
        snapshot: &DirtyUploadSnapshot,
        existing_file_id: Option<&str>,
        if_match_etag: Option<&str>,
    ) -> Result<UploadOutcome, TransferError> {
        upload_file_smart(
            &self.client,
            &self.store,
            &UploadRequest {
                sync_root_id: snapshot.dirty.sync_root_id,
                rel_path: &snapshot.dirty.rel_path,
                parent_folder_id: &snapshot.dirty.parent_box_id,
                existing_file_id,
                if_match_etag,
                local_path: &snapshot.stg_path,
                content_modified_at: snapshot.mtime_rfc.as_deref(),
            },
            &self.config.transfer_config,
        )
        .await
    }

    /// When Box refuses an edit because the file there is newer (or already exists), returns that
    /// file if its content is only this computer's own: an upload that was cut off before it was
    /// recorded, or the very content the edit started from. `None` means someone else changed it,
    /// or that Box could not be asked.
    async fn own_content_refusing_upload(
        &self,
        snapshot: &DirtyUploadSnapshot,
        upload_res: &Result<UploadOutcome, TransferError>,
    ) -> Option<BoxEntry> {
        let dirty = &snapshot.dirty;
        let box_file_id = match upload_res {
            Err(TransferError::Api(BoxApiError::PreconditionFailed { .. })) => {
                dirty.box_file_id.as_deref()?
            }
            _ => file_in_the_way(upload_res)?,
        };
        let owner = self
            .store
            .get_dirty_staging_by_box_id(dirty.sync_root_id, box_file_id);
        if matches!(owner, Ok(Some(owner)) if owner.id != dirty.id) {
            return None;
        }
        let remote = self.client.get_file_info(box_file_id).await.ok()?;
        let same_place = remote.name == rel_leaf_name(&dirty.rel_path)
            && remote
                .parent
                .as_ref()
                .is_none_or(|p| p.id == dirty.parent_box_id);
        let sha1 = remote.sha1.as_deref()?;
        let own_content = dirty
            .base_sha1
            .as_deref()
            .is_some_and(|base| base.eq_ignore_ascii_case(sha1))
            || self
                .store
                .is_unconfirmed_upload(dirty.sync_root_id, &dirty.rel_path, sha1)
                .unwrap_or(false);
        (same_place && own_content).then_some(remote)
    }

    /// The upload outcome when Box already holds exactly the staged content.
    async fn already_uploaded(
        &self,
        snapshot: &DirtyUploadSnapshot,
        on_box: &BoxEntry,
    ) -> Option<UploadOutcome> {
        let staged_sha1 = compute_sha1_hex_async(&snapshot.stg_path).await.ok()?;
        on_box
            .sha1
            .as_deref()
            .is_some_and(|sha1| sha1.eq_ignore_ascii_case(&staged_sha1))
            .then(|| UploadOutcome {
                entry: on_box.clone(),
                used_chunked: false,
                resumed_session: false,
                total_parts: 0,
                parts_reused: 0,
                parts_uploaded: 0,
                file_sha1_hex: staged_sha1,
                source_size: snapshot.disk_size,
                source_mtime_ns: Some(snapshot.disk_mtime_ns),
                source_dev: None,
                source_ino: None,
            })
    }

    /// Shared helper settling a dirty row whose `.stg` file still matches the uploaded snapshot
    /// (covering both the exact-path case and an enclosing-folder rename with the same Box target).
    async fn settle_matching_staging_row(
        &self,
        row: DirtyStagingFile,
        stg_path: &Path,
        disk_size: u64,
        disk_mtime_ns: i64,
        mutated_hint: bool,
        up: &UploadOutcome,
    ) -> Result<(PostFinalizeIo, bool), HydrationError> {
        let cur_writers = self.writer_count(row.sync_root_id, &row.rel_path);
        let stg_check = stg_path.to_path_buf();
        let cur_meta = tokio::task::spawn_blocking(move || fs::metadata(&stg_check).ok())
            .await
            .ok()
            .flatten();
        let mutated_during_upload = cur_writers > 0
            || mutated_hint
            || cur_meta.as_ref().is_none_or(|m| {
                m.len() != disk_size
                    || metadata_mtime_ns(m).unwrap_or(disk_mtime_ns) != disk_mtime_ns
            });

        if mutated_during_upload {
            let new_size = cur_meta.as_ref().map(|m| m.len()).unwrap_or(disk_size);
            let new_mtime = cur_meta
                .as_ref()
                .and_then(metadata_mtime_ns)
                .unwrap_or(disk_mtime_ns);
            let new_row = NewDirtyStagingFile {
                sync_root_id: row.sync_root_id,
                rel_path: row.rel_path,
                parent_box_id: row.parent_box_id,
                box_file_id: Some(up.entry.id.clone()),
                base_etag: up.entry.etag.clone(),
                base_sha1: Some(up.file_sha1_hex.clone()),
                content_modified_at: format_mtime_ns_rfc3339(new_mtime),
                staging_path: row.staging_path,
                size: new_size,
                local_mtime_ns: new_mtime,
                dirty_state: DirtyStagingState::PendingUpload,
                rejection_reason: None,
                last_error: None,
            };
            self.run_store(move |s| s.upsert_dirty_staging_file(&new_row))
                .await?;
            return Ok((PostFinalizeIo::None, false));
        }

        let settings = self.settings.read().await.clone();
        let strict_perms = is_path_inside(&settings.cache_dir, self.app_paths.root());
        let del_id = row.id;
        let pin_root_id = row.sync_root_id;
        let pin_box_id = up.entry.id.clone();
        let pin_size = disk_size;
        let pin_sha1 = up.file_sha1_hex.clone();
        let pin_etag = up.entry.etag.clone();
        let is_pinned = self
            .run_store(move |s| {
                s.delete_dirty_staging_file(del_id)?;
                if let Some(pin) = s.get_pinned_item_by_box_id(pin_root_id, &pin_box_id)? {
                    // Mark unhydrated atomically while holding `write_staging_lock` so no reader
                    // can observe an older pinned copy as valid for the newly uploaded version
                    // before `MoveToPin` completes (or if the process exits mid-finalize).
                    let _ = s.update_pinned_item_hydration(
                        pin_root_id,
                        &pin_box_id,
                        pin.pinned_path.as_deref(),
                        Some(pin_size),
                        Some(&pin_sha1),
                        pin_etag.as_deref(),
                        false,
                    );
                    Ok(true)
                } else {
                    Ok(false)
                }
            })
            .await?;
        self.record_settled_upload_target(
            row.sync_root_id,
            row.id,
            super::SettledUploadTarget {
                box_file_id: up.entry.id.clone(),
                etag: up.entry.etag.clone(),
                sha1: Some(up.file_sha1_hex.clone()),
            },
        );
        let post_io = if is_pinned {
            let pin_path = pinned_subdir(&settings.cache_dir).join(format!(
                "{}_{}.pin",
                row.sync_root_id,
                sanitize_id(&up.entry.id)
            ));
            PostFinalizeIo::MoveToPin {
                sync_root_id: row.sync_root_id,
                box_file_id: up.entry.id.clone(),
                staging_path: row.staging_path,
                pin_path,
                strict_perms,
                size: disk_size,
                sha1: up.file_sha1_hex.clone(),
                etag: up.entry.etag.clone(),
            }
        } else {
            PostFinalizeIo::UnlinkIfUnreferenced(row.staging_path)
        };
        self.clear_dirty_seq_if_idle(row.sync_root_id, &row.rel_path);
        Ok((post_io, true))
    }

    /// Finalizes SQLite staging state after an upload completes, notifies `observer.uploaded` with
    /// the final `rel_path` before releasing `write_staging_lock` (only when the upload is still
    /// wanted), and returns `(is_wanted, final_rel_path)`.
    async fn finalize_uploaded_dirty_row(
        &self,
        snapshot: DirtyUploadSnapshot,
        norm_rel: &str,
        up: UploadOutcome,
        observer: Option<&dyn super::UploadObserver>,
    ) -> Result<(bool, String), HydrationError> {
        let DirtyUploadSnapshot {
            dirty,
            stg_path,
            disk_size,
            disk_mtime_ns,
            start_seq,
            ..
        } = snapshot;

        let rej_root = dirty.sync_root_id;
        let rej_rel = dirty.rel_path.clone();
        let _ = self
            .run_store(move |s| s.delete_rejected_upload(rej_root, &rej_rel))
            .await;
        self.evict_read_handles_for_file(&up.entry.id);
        self.invalidate_file_blocks_except_etag(&up.entry.id, up.entry.etag.as_deref());

        let post_io;
        let mut should_reclaim_space = false;
        let mut is_wanted = true;
        let mut final_rel_path = norm_rel.to_string();
        {
            let _mig_guard = self.migration_lock.read().await;
            let _stg_guard = self.write_staging_lock.lock().await;

            let root_id = dirty.sync_root_id;
            let rel_lookup = norm_rel.to_string();
            let dirty_id = dirty.id;
            let (current_by_rel, current_by_id) = self
                .run_store(move |s| {
                    Ok((
                        s.get_dirty_staging_by_rel_path(root_id, &rel_lookup)?,
                        s.get_dirty_staging_by_id(dirty_id)?,
                    ))
                })
                .await?;

            // Another file may have the old name by now.
            let is_renamed = current_by_id.as_ref().is_some_and(|row| {
                row.rel_path != norm_rel
                    && row.box_file_id.is_some()
                    && row.box_file_id == dirty.box_file_id
            });
            match current_by_rel.filter(|_| !is_renamed) {
                Some(cur) if cur.id == dirty.id && cur.staging_path == dirty.staging_path => {
                    if let Some(obs) = observer {
                        obs.uploaded(&final_rel_path, &up.entry).await;
                    }
                    let mutated_hint = self.dirty_seq(dirty.sync_root_id, norm_rel) != start_seq;
                    let (io_plan, reclaim) = self
                        .settle_matching_staging_row(
                            cur,
                            &stg_path,
                            disk_size,
                            disk_mtime_ns,
                            mutated_hint,
                            &up,
                        )
                        .await?;
                    post_io = io_plan;
                    should_reclaim_space = reclaim;
                }
                Some(cur) => {
                    if cur
                        .box_file_id
                        .as_deref()
                        .is_some_and(|id| id != up.entry.id)
                    {
                        is_wanted = !self.is_withdrawn_async(&dirty).await?;
                        if is_wanted {
                            if let Some(obs) = observer {
                                obs.uploaded(&final_rel_path, &up.entry).await;
                            }
                        }
                    } else {
                        if let Some(obs) = observer {
                            obs.uploaded(&final_rel_path, &up.entry).await;
                        }
                        self.retarget_dirty_row_to_uploaded_async(cur, &up).await?;
                    }
                    post_io = PostFinalizeIo::UnlinkIfUnreferenced(dirty.staging_path);
                }
                None => {
                    if let Some(rebound) = current_by_id {
                        let same_box_destination = rebound.parent_box_id == dirty.parent_box_id
                            && rel_leaf_name(&rebound.rel_path) == rel_leaf_name(&dirty.rel_path);
                        if same_box_destination {
                            final_rel_path = rebound.rel_path.clone();
                            if let Some(obs) = observer {
                                obs.uploaded(&final_rel_path, &up.entry).await;
                            }
                            let r_root = rebound.sync_root_id;
                            let r_rel = rebound.rel_path.clone();
                            let _ = self
                                .run_store(move |s| s.delete_rejected_upload(r_root, &r_rel))
                                .await;
                            if rebound.staging_path == dirty.staging_path {
                                let mutated_hint =
                                    rebound.dirty_state != DirtyStagingState::Uploading;
                                let (io_plan, reclaim) = self
                                    .settle_matching_staging_row(
                                        rebound,
                                        &stg_path,
                                        disk_size,
                                        disk_mtime_ns,
                                        mutated_hint,
                                        &up,
                                    )
                                    .await?;
                                post_io = io_plan;
                                should_reclaim_space = reclaim;
                            } else {
                                self.retarget_dirty_row_to_uploaded_async(rebound, &up)
                                    .await?;
                                post_io = PostFinalizeIo::UnlinkIfUnreferenced(dirty.staging_path);
                            }
                        } else {
                            if rebound.box_file_id.as_deref() == Some(up.entry.id.as_str()) {
                                final_rel_path = rebound.rel_path.clone();
                                if let Some(obs) = observer {
                                    obs.uploaded(&final_rel_path, &up.entry).await;
                                }
                                self.retarget_dirty_row_to_uploaded_async(rebound, &up)
                                    .await?;
                            } else {
                                is_wanted = !self.is_withdrawn_async(&dirty).await?;
                                if is_wanted {
                                    if let Some(obs) = observer {
                                        obs.uploaded(&final_rel_path, &up.entry).await;
                                    }
                                }
                            }
                            post_io = PostFinalizeIo::UnlinkIfUnreferenced(dirty.staging_path);
                        }
                    } else {
                        is_wanted = !self.is_withdrawn_async(&dirty).await?;
                        if is_wanted {
                            if let Some(obs) = observer {
                                obs.uploaded(&final_rel_path, &up.entry).await;
                            }
                        }
                        post_io = PostFinalizeIo::UnlinkIfUnreferenced(dirty.staging_path);
                    }
                    self.clear_dirty_seq_if_idle(dirty.sync_root_id, norm_rel);
                }
            }
        }

        match post_io {
            PostFinalizeIo::None => {}
            PostFinalizeIo::MoveToPin {
                sync_root_id,
                box_file_id,
                staging_path,
                pin_path,
                strict_perms,
                size,
                sha1,
                etag,
            } => {
                self.evict_read_handles_for_file(&box_file_id);
                self.evict_read_handle_for_path(&pin_path);
                let store = Arc::clone(&self.store);
                let read_handles = Arc::clone(&self.read_handles);
                let _ = tokio::task::spawn_blocking(move || {
                    finalize_move_to_pin_with(
                        &store,
                        MoveToPinPlan {
                            sync_root_id,
                            box_file_id: &box_file_id,
                            staging_path: &staging_path,
                            pin_path: &pin_path,
                            strict_perms,
                            size,
                            sha1: &sha1,
                            etag: etag.as_deref(),
                        },
                        move_file_with_fallback,
                    );
                    let mut handles = read_handles.lock().unwrap_or_else(|e| e.into_inner());
                    handles.evict_box_file(&box_file_id);
                    handles.evict_path(&pin_path);
                })
                .await;
            }
            PostFinalizeIo::UnlinkIfUnreferenced(stg_path_str) => {
                let store = Arc::clone(&self.store);
                let _ = tokio::task::spawn_blocking(move || {
                    if !store
                        .has_dirty_staging_with_path(&stg_path_str)
                        .unwrap_or(true)
                    {
                        let p = Path::new(&stg_path_str);
                        if p.exists() {
                            let _ = fs::remove_file(p);
                        }
                    }
                })
                .await;
            }
        }

        if should_reclaim_space {
            self.note_reclaimable_db_change().await;
        }

        Ok((is_wanted, final_rel_path))
    }

    async fn is_withdrawn_async(&self, sent: &DirtyStagingFile) -> Result<bool, HydrationError> {
        if sent.box_file_id.is_some() {
            return Ok(false);
        }
        let root_id = sent.sync_root_id;
        let parent_box_id = sent.parent_box_id.clone();
        let rel_path = sent.rel_path.clone();
        self.run_store(move |s| s.is_withdrawn_upload(root_id, &parent_box_id, &rel_path))
            .await
    }

    async fn retarget_dirty_row_to_uploaded_async(
        &self,
        row: DirtyStagingFile,
        up: &UploadOutcome,
    ) -> Result<(), HydrationError> {
        let cur_path = PathBuf::from(&row.staging_path);
        let fallback_size = row.size.max(0) as u64;
        let fallback_mtime = row.local_mtime_ns;
        let (new_size, new_mtime) = tokio::task::spawn_blocking(move || {
            let cur_meta = fs::metadata(&cur_path).ok();
            let sz = cur_meta.as_ref().map(|m| m.len()).unwrap_or(fallback_size);
            let mt = cur_meta
                .as_ref()
                .and_then(metadata_mtime_ns)
                .unwrap_or(fallback_mtime);
            (sz, mt)
        })
        .await
        .unwrap_or((fallback_size, fallback_mtime));
        let row_id = row.id;
        let box_id = up.entry.id.clone();
        let etag = up.entry.etag.clone();
        let sha1 = up.file_sha1_hex.clone();
        let mtime_rfc = format_mtime_ns_rfc3339(new_mtime);
        self.run_store(move |s| {
            s.update_dirty_staging_uploaded_base(
                row_id,
                &box_id,
                etag.as_deref(),
                Some(&sha1),
                new_size,
                new_mtime,
                mtime_rfc.as_deref(),
            )
        })
        .await?;
        Ok(())
    }

    /// Attempts to upload all closed `PendingUpload` dirty staging files across all roots.
    /// Already-`Rejected` or `Conflict` rows are skipped (remaining locked on disk) until modified again.
    pub async fn flush_all_dirty_files(
        &self,
    ) -> Result<Vec<(String, Result<DirtyFlushOutcome, HydrationError>)>, HydrationError> {
        let (results, _) = self.flush_all_dirty_files_with_hooks(None, None).await?;
        Ok(results)
    }

    /// Waits for any currently in-flight background dirty-staging upload tasks to finish
    /// (returning `false` if cancelled while waiting).
    pub async fn wait_for_active_uploads(&self, cancel: Option<&CancelSignal>) -> bool {
        while self.has_active_uploads() {
            if cancel.is_some_and(CancelSignal::is_cancelled) {
                return false;
            }
            let notified = self.upload_done_notify.notified();
            if !self.has_active_uploads() {
                break;
            }
            let _ = tokio::time::timeout(Duration::from_millis(100), notified).await;
        }
        true
    }

    /// Cooperative cancellable variant of `flush_all_dirty_files` used by the daemon operation
    /// coordinator so interactive user commands or shutdown can preempt multi-file FUSE uploads
    /// between files without losing progress. Returns `(completed_results, was_preempted)`.
    pub async fn flush_all_dirty_files_with_hooks(
        &self,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<
        (
            Vec<(String, Result<DirtyFlushOutcome, HydrationError>)>,
            bool,
        ),
        HydrationError,
    > {
        if !self.wait_for_active_uploads(cancel).await {
            return Ok((Vec::new(), true));
        }

        let rows: Vec<DirtyStagingFile> = self
            .store
            .list_all_dirty_staging_files()?
            .into_iter()
            .filter(|r| {
                r.dirty_state == DirtyStagingState::PendingUpload
                    && self.writer_count(r.sync_root_id, &r.rel_path) == 0
            })
            .collect();
        let total = rows.len();
        let mut results = Vec::new();
        for (idx, row) in rows.into_iter().enumerate() {
            if cancel.is_some_and(CancelSignal::is_cancelled) {
                if !results.is_empty() {
                    let _ = self.reclaim_space_if_pending().await;
                }
                return Ok((results, true));
            }
            if !self
                .client
                .wait_for_rate_limit_cooldown_cancellable(cancel)
                .await
            {
                if !results.is_empty() {
                    let _ = self.reclaim_space_if_pending().await;
                }
                return Ok((results, true));
            }
            if let Some(cb) = progress {
                cb(SyncProgressUpdate {
                    detail: format!(
                        "Uploading Online-Only edit ({}/{total}): {}",
                        idx + 1,
                        row.rel_path
                    ),
                    completed: Some(idx + 1),
                    total: Some(total),
                });
            }
            let key = format!("{}:{}", row.sync_root_id, row.rel_path);
            let res = self.flush_dirty_file(row.sync_root_id, &row.rel_path).await;
            results.push((key, res));
        }
        let _ = self.reclaim_space_if_pending().await;
        Ok((results, false))
    }

    async fn finalize_transient_dirty_error(
        &self,
        dirty: &DirtyStagingFile,
        norm_rel: &str,
        err_str: &str,
    ) {
        let _mig_guard = self.migration_lock.read().await;
        let _stg_guard = self.write_staging_lock.lock().await;
        match self.store.get_dirty_staging_by_id(dirty.id) {
            Ok(Some(cur)) if cur.staging_path == dirty.staging_path => {
                // Row still owns `stg_path` (at either the original path or a rebound path after
                // rename/folder-rename): NEVER unlink `stg_path`; reset to `PendingUpload` if
                // still marked `Uploading`.
                if cur.dirty_state == DirtyStagingState::Uploading || cur.rel_path == norm_rel {
                    let _ = self.store.update_dirty_staging_state(
                        cur.id,
                        DirtyStagingState::PendingUpload,
                        None,
                        Some(err_str),
                    );
                }
                if cur.rel_path != norm_rel {
                    self.clear_dirty_seq_if_idle(dirty.sync_root_id, norm_rel);
                }
            }
            Ok(_) => {
                // Row was superseded with a newer staging file or deleted while uploading; remove
                // only our old file if no SQLite row references it.
                self.remove_staging_path_if_unreferenced(&dirty.staging_path);
                if self
                    .store
                    .get_dirty_staging_by_rel_path(dirty.sync_root_id, norm_rel)
                    .ok()
                    .flatten()
                    .is_none()
                {
                    self.clear_dirty_seq_if_idle(dirty.sync_root_id, norm_rel);
                }
            }
            Err(_) => {
                let _ = self.store.update_dirty_staging_state(
                    dirty.id,
                    DirtyStagingState::PendingUpload,
                    None,
                    Some(err_str),
                );
            }
        }
    }

    fn dirty_row_unchanged_under_lock(
        &self,
        snapshot: &DirtyUploadSnapshot,
        cur: &DirtyStagingFile,
    ) -> bool {
        let dirty = &snapshot.dirty;
        if cur.id != dirty.id || cur.staging_path != dirty.staging_path {
            return false;
        }
        if cur.rel_path != dirty.rel_path {
            return false;
        }
        let cur_writers = self.writer_count(dirty.sync_root_id, &dirty.rel_path);
        let cur_seq = self.dirty_seq(dirty.sync_root_id, &dirty.rel_path);
        let cur_meta = fs::metadata(&dirty.staging_path).ok();
        cur_writers == 0
            && cur_seq == snapshot.start_seq
            && cur_meta.as_ref().is_some_and(|m| {
                m.len() == snapshot.disk_size
                    && metadata_mtime_ns(m).unwrap_or(snapshot.disk_mtime_ns)
                        == snapshot.disk_mtime_ns
            })
    }

    fn reset_superseded_uploading_row_under_lock(&self, dirty: &DirtyStagingFile) {
        if let Ok(Some(cur)) = self.store.get_dirty_staging_by_id(dirty.id) {
            if cur.staging_path == dirty.staging_path
                && cur.dirty_state == DirtyStagingState::Uploading
            {
                let _ = self.store.update_dirty_staging_state(
                    cur.id,
                    DirtyStagingState::PendingUpload,
                    None,
                    None,
                );
            }
        }
        self.remove_staging_path_if_unreferenced(&dirty.staging_path);
    }

    async fn handle_forbidden_dirty_upload(
        &self,
        snapshot: DirtyUploadSnapshot,
        message: &str,
    ) -> Result<DirtyFlushOutcome, HydrationError> {
        if let Some(ref box_id) = snapshot.dirty.box_file_id {
            // Confirm Box is reachable before detaching the dirty override from the cloud file.
            let remote_entry = match self.client.get_file_info(box_id).await {
                Ok(entry) => Some(entry),
                Err(BoxApiError::NotFound(_)) => None,
                Err(err) => {
                    let err_str = err.to_string();
                    self.finalize_transient_dirty_error(
                        &snapshot.dirty,
                        &snapshot.dirty.rel_path,
                        &err_str,
                    )
                    .await;
                    return Err(HydrationError::Api(err));
                }
            };

            let _mig_guard = self.migration_lock.read().await;
            let _stg_guard = self.write_staging_lock.lock().await;

            let still_current = self
                .store
                .get_dirty_staging_by_rel_path(
                    snapshot.dirty.sync_root_id,
                    &snapshot.dirty.rel_path,
                )?
                .is_some_and(|cur| self.dirty_row_unchanged_under_lock(&snapshot, &cur));
            if !still_current {
                // Concurrent edit, atomic save, or rename superseded this upload — preserve the
                // newer staging row untouched and drop only our superseded snapshot if unreferenced.
                self.reset_superseded_uploading_row_under_lock(&snapshot.dirty);
                return Ok(DirtyFlushOutcome::SkippedOpenHandle);
            }

            let readonly_rel = self.unique_hydration_readonly_rel_path(
                snapshot.dirty.sync_root_id,
                &snapshot.dirty.rel_path,
            )?;
            let warn_msg = format!(
                "Box file '{}' is read-only (HTTP 403: {message}); preserved local edits as '{readonly_rel}' and restored Box's authoritative version",
                snapshot.dirty.rel_path
            );

            let relocated = self.store.relocate_dirty_staging_as_local_copy(
                snapshot.dirty.id,
                &readonly_rel,
                DirtyStagingState::Rejected,
                Some(UploadRejectionReason::Forbidden),
                Some(&warn_msg),
            )?;
            self.store.upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: snapshot.dirty.sync_root_id,
                rel_path: readonly_rel.clone(),
                item_type: ItemType::File,
                size: snapshot.disk_size,
                mtime_ns: snapshot.disk_mtime_ns,
                reason: UploadRejectionReason::Forbidden,
                message: warn_msg.clone(),
            })?;
            let _ = self
                .store
                .delete_rejected_upload(snapshot.dirty.sync_root_id, &snapshot.dirty.rel_path);
            self.evict_read_handles_for_file(box_id);
            self.invalidate_file_blocks_except_etag(box_id, None);
            self.clear_dirty_seq_if_idle(snapshot.dirty.sync_root_id, &snapshot.dirty.rel_path);

            let _ = self.store.log_activity(&NewActivityEntry {
                level: ActivityLevel::Warn,
                category: "read_only_preserved".to_string(),
                sync_root_id: Some(snapshot.dirty.sync_root_id),
                box_id: Some(box_id.clone()),
                rel_path: Some(snapshot.dirty.rel_path),
                message: warn_msg,
                details_json: None,
            });

            Ok(DirtyFlushOutcome::ReadOnlyPreserved {
                preserved_rel_path: readonly_rel,
                preserved_staging_path: PathBuf::from(&relocated.staging_path),
                remote_entry,
            })
        } else {
            let warn_msg = format!(
                "Cannot create '{}' inside read-only Box folder (HTTP 403: {message}); preserved local file in staging.",
                snapshot.dirty.rel_path
            );
            let applied = self
                .record_dirty_rejection_checked(
                    &snapshot,
                    UploadRejectionReason::Forbidden,
                    &warn_msg,
                )
                .await?;
            if !applied {
                return Ok(DirtyFlushOutcome::SkippedOpenHandle);
            }
            Ok(DirtyFlushOutcome::ReadOnlyPreserved {
                preserved_rel_path: snapshot.dirty.rel_path,
                preserved_staging_path: PathBuf::from(&snapshot.dirty.staging_path),
                remote_entry: None,
            })
        }
    }

    async fn handle_precondition_conflict_dirty_upload(
        &self,
        snapshot: DirtyUploadSnapshot,
        message: &str,
    ) -> Result<DirtyFlushOutcome, HydrationError> {
        if snapshot.disk_size >= self.config.large_conflict_threshold_bytes {
            let warn_msg = format!(
                "Remote Box version changed while '{}' ({} bytes) was edited locally ({message}); paused as large conflict with local staging locked.",
                snapshot.dirty.rel_path, snapshot.disk_size
            );
            let _mig_guard = self.migration_lock.read().await;
            let _stg_guard = self.write_staging_lock.lock().await;
            let still_current = self
                .store
                .get_dirty_staging_by_rel_path(
                    snapshot.dirty.sync_root_id,
                    &snapshot.dirty.rel_path,
                )?
                .is_some_and(|cur| self.dirty_row_unchanged_under_lock(&snapshot, &cur));
            if still_current {
                self.store.update_dirty_staging_state(
                    snapshot.dirty.id,
                    DirtyStagingState::Conflict,
                    None,
                    Some(&warn_msg),
                )?;
            } else {
                self.reset_superseded_uploading_row_under_lock(&snapshot.dirty);
            }
            return Ok(DirtyFlushOutcome::Conflict {
                conflicted_copy_entry: None,
                message: warn_msg,
            });
        }

        // Verify under `migration_lock -> write_staging_lock` that this dirty snapshot is still
        // current before creating any conflict copy on Box (never upload ghost conflict copies for
        // already-superseded, renamed, or unlinked edits).
        {
            let _mig_guard = self.migration_lock.read().await;
            let _stg_guard = self.write_staging_lock.lock().await;
            let still_current = self
                .store
                .get_dirty_staging_by_rel_path(
                    snapshot.dirty.sync_root_id,
                    &snapshot.dirty.rel_path,
                )?
                .is_some_and(|cur| self.dirty_row_unchanged_under_lock(&snapshot, &cur));
            if !still_current {
                self.reset_superseded_uploading_row_under_lock(&snapshot.dirty);
                return Ok(DirtyFlushOutcome::Conflict {
                    conflicted_copy_entry: None,
                    message: format!(
                        "Superseded local version of '{}' conflicted with remote Box change ({message}); skipped stale conflict copy while preserving newer local edits.",
                        snapshot.dirty.rel_path
                    ),
                });
            }
        }

        let base_conflict_rel = self.unique_hydration_conflict_rel_path(
            snapshot.dirty.sync_root_id,
            &snapshot.dirty.rel_path,
        )?;
        let mut conflict_rel = base_conflict_rel.clone();
        let mut last_up_res = Err(TransferError::Io(io::Error::other(
            "conflict upload not attempted",
        )));
        for collision_attempt in 1usize..=8 {
            if collision_attempt > 1 {
                conflict_rel = append_collision_index(&base_conflict_rel, collision_attempt);
            }
            let attempt_res = upload_file_smart(
                &self.client,
                &self.store,
                &UploadRequest {
                    sync_root_id: snapshot.dirty.sync_root_id,
                    rel_path: &conflict_rel,
                    parent_folder_id: &snapshot.dirty.parent_box_id,
                    existing_file_id: None,
                    if_match_etag: None,
                    local_path: &snapshot.stg_path,
                    content_modified_at: snapshot.mtime_rfc.as_deref(),
                },
                &self.config.transfer_config,
            )
            .await;
            match attempt_res {
                Err(TransferError::Api(BoxApiError::Conflict { .. })) if collision_attempt < 8 => {
                    continue;
                }
                other => {
                    last_up_res = other;
                    break;
                }
            }
        }
        match last_up_res {
            Ok(conf_up) => {
                if let Some(ref bid) = snapshot.dirty.box_file_id {
                    self.evict_read_handles_for_file(bid);
                    self.invalidate_file_blocks_except_etag(bid, None);
                }
                let mut should_reclaim_space = false;
                {
                    let _mig_guard = self.migration_lock.read().await;
                    let _stg_guard = self.write_staging_lock.lock().await;
                    let cur_opt = self.store.get_dirty_staging_by_rel_path(
                        snapshot.dirty.sync_root_id,
                        &snapshot.dirty.rel_path,
                    )?;
                    match cur_opt {
                        Some(cur) if self.dirty_row_unchanged_under_lock(&snapshot, &cur) => {
                            self.store.delete_dirty_staging_file(snapshot.dirty.id)?;
                            self.remove_staging_path_if_unreferenced(&snapshot.dirty.staging_path);
                            self.clear_dirty_seq_if_idle(
                                snapshot.dirty.sync_root_id,
                                &snapshot.dirty.rel_path,
                            );
                            should_reclaim_space = true;
                        }
                        Some(cur)
                            if cur.id == snapshot.dirty.id
                                && cur.staging_path == snapshot.dirty.staging_path =>
                        {
                            // User made newer in-place edits while the conflict copy was uploading!
                            // Keep the staging file locked as `PendingUpload` so newer edits are never lost.
                            let _ = self.store.update_dirty_staging_state(
                                snapshot.dirty.id,
                                DirtyStagingState::PendingUpload,
                                None,
                                None,
                            );
                        }
                        Some(_) => {
                            // Superseded by a newer atomic save or COW fork; drop only our old
                            // snapshot if no SQLite row references it.
                            self.remove_staging_path_if_unreferenced(&snapshot.dirty.staging_path);
                        }
                        None => {
                            // Rebound to another path (rename / folder rename) or deleted.
                            // NEVER unlink `stg_path` if `dirty.id` still owns it at a new path!
                            self.reset_superseded_uploading_row_under_lock(&snapshot.dirty);
                            self.clear_dirty_seq_if_idle(
                                snapshot.dirty.sync_root_id,
                                &snapshot.dirty.rel_path,
                            );
                        }
                    }
                }
                if should_reclaim_space {
                    self.note_reclaimable_db_change().await;
                }
                let msg = format!(
                    "Remote version changed on Box; uploaded local edits as '{conflict_rel}' and refreshed '{}'",
                    snapshot.dirty.rel_path
                );
                let _ = self.store.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Warn,
                    category: "conflict_resolved".to_string(),
                    sync_root_id: Some(snapshot.dirty.sync_root_id),
                    box_id: snapshot.dirty.box_file_id,
                    rel_path: Some(snapshot.dirty.rel_path),
                    message: msg.clone(),
                    details_json: None,
                });
                Ok(DirtyFlushOutcome::Conflict {
                    conflicted_copy_entry: Some(conf_up.entry),
                    message: msg,
                })
            }
            Err(err) => {
                let err_str = err.to_string();
                self.finalize_transient_dirty_error(
                    &snapshot.dirty,
                    &snapshot.dirty.rel_path,
                    &err_str,
                )
                .await;
                Err(HydrationError::Transfer(err))
            }
        }
    }

    async fn record_dirty_rejection_checked(
        &self,
        snapshot: &DirtyUploadSnapshot,
        reason: UploadRejectionReason,
        warn_msg: &str,
    ) -> Result<bool, HydrationError> {
        let _mig_guard = self.migration_lock.read().await;
        let _stg_guard = self.write_staging_lock.lock().await;

        let still_current = self
            .store
            .get_dirty_staging_by_rel_path(snapshot.dirty.sync_root_id, &snapshot.dirty.rel_path)?
            .is_some_and(|cur| self.dirty_row_unchanged_under_lock(snapshot, &cur));

        if !still_current {
            self.reset_superseded_uploading_row_under_lock(&snapshot.dirty);
            return Ok(false);
        }

        self.store.update_dirty_staging_state(
            snapshot.dirty.id,
            DirtyStagingState::Rejected,
            Some(reason),
            Some(warn_msg),
        )?;
        self.store.upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: snapshot.dirty.sync_root_id,
            rel_path: snapshot.dirty.rel_path.clone(),
            item_type: ItemType::File,
            size: snapshot.disk_size,
            mtime_ns: snapshot.disk_mtime_ns,
            reason,
            message: warn_msg.to_string(),
        })?;
        let _ = self.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Warn,
            category: "upload_rejected".to_string(),
            sync_root_id: Some(snapshot.dirty.sync_root_id),
            box_id: snapshot.dirty.box_file_id.clone(),
            rel_path: Some(snapshot.dirty.rel_path.clone()),
            message: warn_msg.to_string(),
            details_json: None,
        });
        Ok(true)
    }

    fn unique_hydration_readonly_rel_path(
        &self,
        sync_root_id: i64,
        rel_path: &str,
    ) -> Result<String, HydrationError> {
        let norm = normalize_rel(rel_path);
        let (parent_opt, base_name) = match norm.rsplit_once('/') {
            Some((p, n)) => (Some(p), n),
            None => (None, norm.as_str()),
        };
        let date = self.config.effective_date();
        let host = &self.config.hostname;

        let base_ro = format_readonly_copy_filename(base_name, date, host);
        for idx in 1usize..=10_000 {
            let candidate_name = if idx == 1 {
                base_ro.clone()
            } else {
                append_collision_index(&base_ro, idx)
            };
            let candidate_rel = match parent_opt {
                Some(p) => format!("{p}/{candidate_name}"),
                None => candidate_name,
            };
            let in_dirty = self
                .store
                .get_dirty_staging_by_rel_path(sync_root_id, &candidate_rel)?
                .is_some();
            let in_rejected = self
                .store
                .get_rejected_upload(sync_root_id, &candidate_rel)?
                .is_some();
            if !in_dirty && !in_rejected {
                return Ok(candidate_rel);
            }
        }
        Ok(match parent_opt {
            Some(p) => format!("{p}/{base_ro}"),
            None => base_ro,
        })
    }

    fn unique_hydration_conflict_rel_path(
        &self,
        sync_root_id: i64,
        rel_path: &str,
    ) -> Result<String, HydrationError> {
        let norm = normalize_rel(rel_path);
        let (parent_opt, base_name) = match norm.rsplit_once('/') {
            Some((p, n)) => (Some(p), n),
            None => (None, norm.as_str()),
        };
        let date = self.config.effective_date();
        let host = &self.config.hostname;
        let base_conf = format_conflict_filename(base_name, date, host);

        for idx in 1usize..=10_000 {
            let candidate_name = if idx == 1 {
                base_conf.clone()
            } else {
                append_collision_index(&base_conf, idx)
            };
            let candidate_rel = match parent_opt {
                Some(p) => format!("{p}/{candidate_name}"),
                None => candidate_name,
            };
            if self
                .store
                .get_dirty_staging_by_rel_path(sync_root_id, &candidate_rel)?
                .is_none()
            {
                return Ok(candidate_rel);
            }
        }
        Ok(match parent_opt {
            Some(p) => format!("{p}/{base_conf}"),
            None => base_conf,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{NewPinnedItem, NewSyncRoot, StateStore, SyncMode};
    use tempfile::TempDir;

    fn seed_pinned_root(tmp: &TempDir) -> (StateStore, i64) {
        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "1000".to_string(),
                name: "CloudBox".to_string(),
                sync_mode: SyncMode::OnlineOnly,
                local_path: tmp.path().join("mount").to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "uuid-pin-flush-test".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        (store, root.id)
    }

    #[test]
    fn test_finalize_move_to_pin_failed_overwrite_does_not_mark_stale_pin_hydrated_and_cleans_unreferenced_stg(
    ) {
        let tmp = TempDir::new().unwrap();
        let (store, root_id) = seed_pinned_root(&tmp);
        let pin_dir = tmp.path().join("pinned");
        let stg_dir = tmp.path().join("staging");
        fs::create_dir_all(&pin_dir).unwrap();
        fs::create_dir_all(&stg_dir).unwrap();

        let pin_path = pin_dir.join(format!("{root_id}_f-pin-1.pin"));
        let stale_v1 = b"stale-v1-pinned-bytes";
        fs::write(&pin_path, stale_v1).unwrap();
        store
            .upsert_pinned_item(&NewPinnedItem {
                sync_root_id: root_id,
                box_id: "f-pin-1".to_string(),
                item_type: ItemType::File,
                rel_path: "doc.txt".to_string(),
                pinned_path: Some(pin_path.to_string_lossy().into_owned()),
                expected_size: Some(stale_v1.len() as u64),
                expected_sha1: Some("1111111111111111111111111111111111111111".to_string()),
                expected_etag: Some("1".to_string()),
                hydrated: true,
            })
            .unwrap();

        // 1. Older pinned file ALREADY exists at `pin_path` (`pin_path.is_file() == true`), and
        //    `move_file_with_fallback` fails: must NOT falsely mark hydrated with stale v1 bytes,
        //    and MUST unlink the unreferenced staging file.
        let stg_unref = stg_dir.join("unref.stg");
        let fresh_v2 = b"fresh-v2-uploaded-bytes-longer";
        fs::write(&stg_unref, fresh_v2).unwrap();
        let stg_unref_str = stg_unref.to_string_lossy().into_owned();
        let moved = finalize_move_to_pin_with(
            &store,
            MoveToPinPlan {
                sync_root_id: root_id,
                box_file_id: "f-pin-1",
                staging_path: &stg_unref_str,
                pin_path: &pin_path,
                strict_perms: false,
                size: fresh_v2.len() as u64,
                sha1: "2222222222222222222222222222222222222222",
                etag: Some("2"),
            },
            |_src, _dst, _strict| {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "simulated overwrite failure",
                ))
            },
        );
        assert!(!moved);
        assert!(
            pin_path.is_file(),
            "older stale pin file still exists on disk"
        );
        assert_eq!(fs::read(&pin_path).unwrap(), stale_v1);
        assert!(
            !stg_unref.exists(),
            "unreferenced staging file must be unlinked when MoveToPin fails"
        );
        let pin_row = store
            .get_pinned_item_by_box_id(root_id, "f-pin-1")
            .unwrap()
            .unwrap();
        assert!(
            !pin_row.hydrated,
            "failed MoveToPin must NEVER mark stale older pin file as hydrated"
        );
        assert_eq!(pin_row.expected_etag.as_deref(), Some("2"));
        assert_eq!(pin_row.expected_size, Some(fresh_v2.len() as i64));

        // 2. When the staging path IS still referenced in `dirty_staging_files`, a failed move
        //    must still mark unhydrated AND must NOT unlink the referenced staging file.
        let stg_ref = stg_dir.join("referenced.stg");
        fs::write(&stg_ref, fresh_v2).unwrap();
        let stg_ref_str = stg_ref.to_string_lossy().into_owned();
        store
            .upsert_dirty_staging_file(&NewDirtyStagingFile {
                sync_root_id: root_id,
                rel_path: "doc.txt".to_string(),
                parent_box_id: "1000".to_string(),
                box_file_id: Some("f-pin-1".to_string()),
                base_etag: Some("2".to_string()),
                base_sha1: None,
                content_modified_at: None,
                staging_path: stg_ref_str.clone(),
                size: fresh_v2.len() as u64,
                local_mtime_ns: 100,
                dirty_state: DirtyStagingState::PendingUpload,
                rejection_reason: None,
                last_error: None,
            })
            .unwrap();
        let moved_ref = finalize_move_to_pin_with(
            &store,
            MoveToPinPlan {
                sync_root_id: root_id,
                box_file_id: "f-pin-1",
                staging_path: &stg_ref_str,
                pin_path: &pin_path,
                strict_perms: false,
                size: fresh_v2.len() as u64,
                sha1: "2222222222222222222222222222222222222222",
                etag: Some("2"),
            },
            |_src, _dst, _strict| Err(io::Error::other("simulated move failure")),
        );
        assert!(!moved_ref);
        assert!(
            stg_ref.exists(),
            "referenced staging file must NOT be unlinked when MoveToPin fails"
        );
        assert!(
            !store
                .get_pinned_item_by_box_id(root_id, "f-pin-1")
                .unwrap()
                .unwrap()
                .hydrated
        );

        // 3. When `move_file_with_fallback` succeeds, `hydrated` becomes `true` and `pin_path`
        //    holds the fresh v2 bytes.
        let stg_ok = stg_dir.join("ok.stg");
        fs::write(&stg_ok, fresh_v2).unwrap();
        let stg_ok_str = stg_ok.to_string_lossy().into_owned();
        let moved_ok = finalize_move_to_pin_with(
            &store,
            MoveToPinPlan {
                sync_root_id: root_id,
                box_file_id: "f-pin-1",
                staging_path: &stg_ok_str,
                pin_path: &pin_path,
                strict_perms: false,
                size: fresh_v2.len() as u64,
                sha1: "2222222222222222222222222222222222222222",
                etag: Some("2"),
            },
            move_file_with_fallback,
        );
        assert!(moved_ok);
        assert!(!stg_ok.exists());
        assert_eq!(fs::read(&pin_path).unwrap(), fresh_v2);
        assert!(
            store
                .get_pinned_item_by_box_id(root_id, "f-pin-1")
                .unwrap()
                .unwrap()
                .hydrated
        );
    }
}
