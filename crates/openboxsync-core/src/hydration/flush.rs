use crate::box_api::BoxApiError;
use crate::db::{
    ActivityLevel, DbError, DirtyStagingFile, DirtyStagingState, ItemType, NewActivityEntry,
    NewDirtyStagingFile, NewRejectedUpload, UploadRejectionReason,
};
use crate::reconciler::{
    format_conflict_filename, format_readonly_copy_filename, CancelSignal, SyncProgressCallback,
    SyncProgressUpdate,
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
use super::types::{DirtyFlushOutcome, HydrationError};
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
        let norm_rel = normalize_rel(rel_path);

        // Snapshot staging row, metadata, and mutation generation atomically under the same
        // `migration_lock -> write_staging_lock` lock order used by all staging writers.
        let (snapshot, _upload_guard) = {
            let _mig_guard = self.migration_lock.read().await;
            let _stg_guard = self.write_staging_lock.lock().await;
            if self.writer_count(sync_root_id, &norm_rel) > 0 {
                return Ok(DirtyFlushOutcome::SkippedOpenHandle);
            }

            let Some(dirty) = self
                .store
                .get_dirty_staging_by_rel_path(sync_root_id, &norm_rel)?
            else {
                return Err(HydrationError::Db(DbError::NotFound(format!(
                    "dirty_staging_file root={sync_root_id} rel_path={norm_rel}"
                ))));
            };

            let stg_path = PathBuf::from(&dirty.staging_path);
            if dirty.dirty_state == DirtyStagingState::Uploading
                || self.is_upload_active_for(
                    &stg_path,
                    dirty.sync_root_id,
                    &norm_rel,
                    dirty.box_file_id.as_deref(),
                )
            {
                return Ok(DirtyFlushOutcome::SkippedOpenHandle);
            }

            let meta = fs::metadata(&stg_path)?;
            let disk_size = meta.len();
            let disk_mtime_ns = metadata_mtime_ns(&meta).unwrap_or(dirty.local_mtime_ns);
            let mtime_rfc = format_mtime_ns_rfc3339(disk_mtime_ns);
            let start_seq = self.dirty_seq(sync_root_id, &norm_rel);

            self.store.update_dirty_staging_state(
                dirty.id,
                DirtyStagingState::Uploading,
                None,
                None,
            )?;
            let upload_guard = self.begin_staging_upload(
                stg_path.clone(),
                dirty.sync_root_id,
                norm_rel.clone(),
                dirty.box_file_id.clone(),
            );
            (
                DirtyUploadSnapshot {
                    dirty,
                    stg_path,
                    disk_size,
                    disk_mtime_ns,
                    mtime_rfc,
                    start_seq,
                },
                upload_guard,
            )
        };

        let upload_res = upload_file_smart(
            &self.client,
            &self.store,
            &UploadRequest {
                sync_root_id: snapshot.dirty.sync_root_id,
                rel_path: &snapshot.dirty.rel_path,
                parent_folder_id: &snapshot.dirty.parent_box_id,
                existing_file_id: snapshot.dirty.box_file_id.as_deref(),
                if_match_etag: snapshot.dirty.base_etag.as_deref(),
                local_path: &snapshot.stg_path,
                content_modified_at: snapshot.mtime_rfc.as_deref(),
            },
            &self.config.transfer_config,
        )
        .await;

        match upload_res {
            Ok(up) => {
                self.finalize_uploaded_dirty_row(snapshot, &norm_rel, up)
                    .await
            }
            Err(TransferError::Api(BoxApiError::Forbidden { message, .. })) => {
                self.handle_forbidden_dirty_upload(snapshot, &message).await
            }
            Err(TransferError::Api(BoxApiError::FileSizeLimitExceeded {
                status, message, ..
            })) => {
                let warn_msg = format!(
                    "Cannot upload '{}': exceeds Box account file size limit (HTTP {status}: {message}). Local staged edits remain locked against eviction.",
                    snapshot.dirty.rel_path
                );
                self.record_dirty_rejection_checked(
                    &snapshot,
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
                    snapshot.dirty.rel_path
                );
                self.record_dirty_rejection_checked(
                    &snapshot,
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
                    snapshot.dirty.rel_path
                );
                self.record_dirty_rejection_checked(
                    &snapshot,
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
                    snapshot.dirty.rel_path
                );
                self.record_dirty_rejection_checked(
                    &snapshot,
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
                self.handle_precondition_conflict_dirty_upload(snapshot, &message)
                    .await
            }
            Err(err) => {
                let err_str = err.to_string();
                self.finalize_transient_dirty_error(&snapshot.dirty, &norm_rel, &err_str)
                    .await;
                Err(HydrationError::Transfer(err))
            }
        }
    }

    async fn finalize_uploaded_dirty_row(
        &self,
        snapshot: DirtyUploadSnapshot,
        norm_rel: &str,
        up: UploadOutcome,
    ) -> Result<DirtyFlushOutcome, HydrationError> {
        let DirtyUploadSnapshot {
            dirty,
            stg_path,
            disk_size,
            disk_mtime_ns,
            start_seq,
            ..
        } = snapshot;

        let _ = self
            .store
            .delete_rejected_upload(dirty.sync_root_id, &dirty.rel_path);
        self.invalidate_file_blocks_except_etag(&up.entry.id, up.entry.etag.as_deref());

        // Finalize strictly under `migration_lock -> write_staging_lock` so concurrent
        // opens, writes, renames, folder renames, or atomic-save replacements can NEVER
        // have their live staging file unlinked or SQLite dirty row deleted out from under them.
        let mut should_reclaim_space = false;
        {
            let _mig_guard = self.migration_lock.read().await;
            let _stg_guard = self.write_staging_lock.lock().await;

            let current_by_rel = self
                .store
                .get_dirty_staging_by_rel_path(dirty.sync_root_id, norm_rel)?;
            let current_by_id = self.store.get_dirty_staging_by_id(dirty.id)?;

            match current_by_rel {
                Some(cur) if cur.id == dirty.id && cur.staging_path == dirty.staging_path => {
                    let cur_writers = self.writer_count(dirty.sync_root_id, norm_rel);
                    let cur_seq = self.dirty_seq(dirty.sync_root_id, norm_rel);
                    let cur_meta = fs::metadata(&stg_path).ok();
                    let mutated_during_upload = cur_writers > 0
                        || cur_seq != start_seq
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
                        self.store.upsert_dirty_staging_file(&NewDirtyStagingFile {
                            sync_root_id: dirty.sync_root_id,
                            rel_path: dirty.rel_path,
                            parent_box_id: dirty.parent_box_id,
                            box_file_id: Some(up.entry.id.clone()),
                            base_etag: up.entry.etag.clone(),
                            base_sha1: Some(up.file_sha1_hex.clone()),
                            content_modified_at: format_mtime_ns_rfc3339(new_mtime),
                            staging_path: dirty.staging_path,
                            size: new_size,
                            local_mtime_ns: new_mtime,
                            dirty_state: DirtyStagingState::PendingUpload,
                            rejection_reason: None,
                            last_error: None,
                        })?;
                    } else {
                        let settings = self.settings.read().await.clone();
                        let strict_perms =
                            is_path_inside(&settings.cache_dir, self.app_paths.root());

                        self.store.delete_dirty_staging_file(dirty.id)?;
                        if self
                            .store
                            .get_pinned_item_by_box_id(dirty.sync_root_id, &up.entry.id)?
                            .is_some()
                        {
                            let pin_path = pinned_subdir(&settings.cache_dir).join(format!(
                                "{}_{}.pin",
                                dirty.sync_root_id,
                                sanitize_id(&up.entry.id)
                            ));
                            let stg_io = stg_path.clone();
                            let pin_io = pin_path.clone();
                            let pin_exists = tokio::task::spawn_blocking(move || {
                                let _ = move_file_with_fallback(&stg_io, &pin_io, strict_perms);
                                pin_io.is_file()
                            })
                            .await
                            .unwrap_or(false);
                            let _ = self.store.update_pinned_item_hydration(
                                dirty.sync_root_id,
                                &up.entry.id,
                                Some(&pin_path.to_string_lossy()),
                                Some(disk_size),
                                Some(&up.file_sha1_hex),
                                up.entry.etag.as_deref(),
                                pin_exists,
                            );
                        } else {
                            self.remove_staging_path_if_unreferenced(&dirty.staging_path);
                        }

                        self.clear_dirty_seq_if_idle(dirty.sync_root_id, norm_rel);
                        should_reclaim_space = true;
                    }
                }
                Some(cur) => {
                    // An atomic save (`adopt_scratch_into_dirty_staging`), copy-on-write edit
                    // fork, or rename replaced the staging file at `norm_rel` while our upload
                    // was in flight. Preserve the newer staging file, update its Box target
                    // metadata so the next upload cleanly versions on top of `up.entry`, and
                    // only unlink our old `stg_path` if no SQLite row references it!
                    self.retarget_dirty_row_to_uploaded(cur, &up)?;
                    self.remove_staging_path_if_unreferenced(&dirty.staging_path);
                }
                None => {
                    if let Some(rebound) = current_by_id {
                        // Row `dirty.id` was rebound to another `rel_path` (file rename or
                        // enclosing folder rename) while our upload was in flight.
                        let same_box_destination = rebound.parent_box_id == dirty.parent_box_id
                            && rel_leaf_name(&rebound.rel_path) == rel_leaf_name(&dirty.rel_path);
                        if same_box_destination {
                            // Enclosing folder rename: Box kept the exact same `parent_box_id`
                            // and filename, so `up.entry` landed at the right remote path!
                            let _ = self
                                .store
                                .delete_rejected_upload(rebound.sync_root_id, &rebound.rel_path);
                            if rebound.staging_path == dirty.staging_path {
                                let cur_writers =
                                    self.writer_count(rebound.sync_root_id, &rebound.rel_path);
                                let cur_meta = fs::metadata(&stg_path).ok();
                                let mutated = cur_writers > 0
                                    || rebound.dirty_state != DirtyStagingState::Uploading
                                    || cur_meta.as_ref().is_none_or(|m| {
                                        m.len() != disk_size
                                            || metadata_mtime_ns(m).unwrap_or(disk_mtime_ns)
                                                != disk_mtime_ns
                                    });
                                if mutated {
                                    let new_size =
                                        cur_meta.as_ref().map(|m| m.len()).unwrap_or(disk_size);
                                    let new_mtime = cur_meta
                                        .as_ref()
                                        .and_then(metadata_mtime_ns)
                                        .unwrap_or(disk_mtime_ns);
                                    self.store.upsert_dirty_staging_file(&NewDirtyStagingFile {
                                        sync_root_id: rebound.sync_root_id,
                                        rel_path: rebound.rel_path,
                                        parent_box_id: rebound.parent_box_id,
                                        box_file_id: Some(up.entry.id.clone()),
                                        base_etag: up.entry.etag.clone(),
                                        base_sha1: Some(up.file_sha1_hex.clone()),
                                        content_modified_at: format_mtime_ns_rfc3339(new_mtime),
                                        staging_path: rebound.staging_path,
                                        size: new_size,
                                        local_mtime_ns: new_mtime,
                                        dirty_state: DirtyStagingState::PendingUpload,
                                        rejection_reason: None,
                                        last_error: None,
                                    })?;
                                } else {
                                    let settings = self.settings.read().await.clone();
                                    let strict_perms =
                                        is_path_inside(&settings.cache_dir, self.app_paths.root());
                                    self.store.delete_dirty_staging_file(rebound.id)?;
                                    if self
                                        .store
                                        .get_pinned_item_by_box_id(
                                            rebound.sync_root_id,
                                            &up.entry.id,
                                        )?
                                        .is_some()
                                    {
                                        let pin_path =
                                            pinned_subdir(&settings.cache_dir).join(format!(
                                                "{}_{}.pin",
                                                rebound.sync_root_id,
                                                sanitize_id(&up.entry.id)
                                            ));
                                        let stg_io = stg_path.clone();
                                        let pin_io = pin_path.clone();
                                        let pin_exists = tokio::task::spawn_blocking(move || {
                                            let _ = move_file_with_fallback(
                                                &stg_io,
                                                &pin_io,
                                                strict_perms,
                                            );
                                            pin_io.is_file()
                                        })
                                        .await
                                        .unwrap_or(false);
                                        let _ = self.store.update_pinned_item_hydration(
                                            rebound.sync_root_id,
                                            &up.entry.id,
                                            Some(&pin_path.to_string_lossy()),
                                            Some(disk_size),
                                            Some(&up.file_sha1_hex),
                                            up.entry.etag.as_deref(),
                                            pin_exists,
                                        );
                                    } else {
                                        self.remove_staging_path_if_unreferenced(
                                            &dirty.staging_path,
                                        );
                                    }
                                    self.clear_dirty_seq_if_idle(
                                        rebound.sync_root_id,
                                        &rebound.rel_path,
                                    );
                                    should_reclaim_space = true;
                                }
                            } else {
                                // Rebound row already forked to a newer `.stg` file; update its
                                // Box target metadata and drop only our superseded `stg_path`.
                                self.retarget_dirty_row_to_uploaded(rebound, &up)?;
                                self.remove_staging_path_if_unreferenced(&dirty.staging_path);
                            }
                        } else {
                            // File was renamed/moved to a different filename or folder while
                            // uploading: NEVER unlink `stg_path` if `rebound` still owns it!
                            if rebound.box_file_id.as_deref() == Some(up.entry.id.as_str()) {
                                self.retarget_dirty_row_to_uploaded(rebound, &up)?;
                            }
                            self.remove_staging_path_if_unreferenced(&dirty.staging_path);
                        }
                    } else {
                        // Row was deleted/unlinked while uploading.
                        self.remove_staging_path_if_unreferenced(&dirty.staging_path);
                    }
                    self.clear_dirty_seq_if_idle(dirty.sync_root_id, norm_rel);
                }
            }
        }

        if should_reclaim_space {
            let store = Arc::clone(&self.store);
            let _ = tokio::task::spawn_blocking(move || {
                let _ = store.reclaim_space();
            })
            .await;
        }

        Ok(DirtyFlushOutcome::Uploaded {
            entry: up.entry,
            used_chunked: up.used_chunked,
            parts_reused: up.parts_reused,
            parts_uploaded: up.parts_uploaded,
        })
    }

    fn retarget_dirty_row_to_uploaded(
        &self,
        row: DirtyStagingFile,
        up: &UploadOutcome,
    ) -> Result<(), HydrationError> {
        let cur_path = Path::new(&row.staging_path);
        let cur_meta = fs::metadata(cur_path).ok();
        let new_size = cur_meta
            .as_ref()
            .map(|m| m.len())
            .unwrap_or(row.size.max(0) as u64);
        let new_mtime = cur_meta
            .as_ref()
            .and_then(metadata_mtime_ns)
            .unwrap_or(row.local_mtime_ns);
        self.store.upsert_dirty_staging_file(&NewDirtyStagingFile {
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
        })?;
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
                return Ok((results, true));
            }
            if !self
                .client
                .wait_for_rate_limit_cooldown_cancellable(cancel)
                .await
            {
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
                    let store = Arc::clone(&self.store);
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = store.reclaim_space();
                    })
                    .await;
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
