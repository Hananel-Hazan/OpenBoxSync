use super::context::{
    remote_snapshot_from_entry, tracked_from_box_entry, tracked_from_download,
    TransferActionContext, TransferOutcomeKind,
};
use super::error_policy::record_upload_rejection;
use super::folder_ops::resolve_parent_box_id;
use super::local_moves::rename_with_lock_retry_async;
use super::transfer_ops::{local_mtime_rfc3339, notify_local_write_hook};
use crate::reconciler::*;

pub(super) async fn execute_download_file(
    ctx: &TransferActionContext<'_>,
    remote: Box<RemoteSnapshotEntry>,
) -> Result<TransferOutcomeKind, ReconcileError> {
    notify_local_write_hook(
        ctx.local_write_hook,
        ctx.root_id,
        &remote.rel_path,
        Duration::from_secs(120),
    );
    let target_path = rel_path_to_local_path(ctx.root_dir, &remote.rel_path);
    let dl_res = download_file_resumable(
        ctx.client,
        ctx.store,
        &DownloadRequest {
            sync_root_id: ctx.root_id,
            box_file_id: &remote.box_id,
            rel_path: &remote.rel_path,
            target_path: &target_path,
            expected_etag: remote.etag.as_deref(),
            expected_sha1: remote.sha1.as_deref(),
            expected_size: Some(remote.size),
            content_modified_at: remote.effective_modified_at(),
        },
    )
    .await;
    notify_local_write_hook(
        ctx.local_write_hook,
        ctx.root_id,
        &remote.rel_path,
        Duration::from_millis(600),
    );
    let dl = dl_res?;
    ctx.store.upsert_tracked_item(&tracked_from_download(
        ctx.root_id,
        &remote,
        &dl,
        ctx.trust_inodes,
    ))?;
    Ok(TransferOutcomeKind::Downloaded)
}

pub(super) async fn resolve_small_conflict_transfer(
    ctx: &TransferActionContext<'_>,
    rel_path: &str,
    proposed_conflict_rel_path: &str,
    remote: &RemoteSnapshotEntry,
) -> Result<bool, ReconcileError> {
    let proposed_conflict_path = rel_path_to_local_path(ctx.root_dir, proposed_conflict_rel_path);
    let conflict_rel_owned = if tokio::fs::symlink_metadata(&proposed_conflict_path)
        .await
        .is_err()
        && ctx
            .store
            .get_tracked_item_by_rel_path(ctx.root_id, proposed_conflict_rel_path)
            .ok()
            .flatten()
            .is_none()
    {
        proposed_conflict_rel_path.to_string()
    } else {
        unique_conflict_rel_path(
            ctx.root_dir,
            ctx.store,
            ctx.root_id,
            rel_path,
            ctx.policy.effective_date(),
            &ctx.policy.hostname,
        )
    };
    let conflict_rel_path = conflict_rel_owned.as_str();
    notify_local_write_hook(
        ctx.local_write_hook,
        ctx.root_id,
        rel_path,
        Duration::from_secs(120),
    );
    notify_local_write_hook(
        ctx.local_write_hook,
        ctx.root_id,
        conflict_rel_path,
        Duration::from_millis(800),
    );
    let local_path = rel_path_to_local_path(ctx.root_dir, rel_path);
    let conflict_path = rel_path_to_local_path(ctx.root_dir, conflict_rel_path);
    if let Some(parent) = conflict_path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    rename_with_lock_retry_async(&local_path, &conflict_path).await?;

    let dl_res = download_file_resumable(
        ctx.client,
        ctx.store,
        &DownloadRequest {
            sync_root_id: ctx.root_id,
            box_file_id: &remote.box_id,
            rel_path,
            target_path: &local_path,
            expected_etag: remote.etag.as_deref(),
            expected_sha1: remote.sha1.as_deref(),
            expected_size: Some(remote.size),
            content_modified_at: remote.effective_modified_at(),
        },
    )
    .await;
    notify_local_write_hook(
        ctx.local_write_hook,
        ctx.root_id,
        rel_path,
        Duration::from_millis(600),
    );
    let dl = dl_res?;
    ctx.store.upsert_tracked_item(&tracked_from_download(
        ctx.root_id,
        remote,
        &dl,
        ctx.trust_inodes,
    ))?;
    let _ = ctx.store.delete_rejected_upload(ctx.root_id, rel_path);

    let parent_id = remote.parent_box_id.clone().unwrap_or_else(|| {
        resolve_parent_box_id(conflict_rel_path, ctx.root_box_folder_id, ctx.folder_id_map)
            .unwrap_or_else(|_| ctx.root_box_folder_id.to_string())
    });
    let conflict_mtime_rfc = local_mtime_rfc3339(&conflict_path);
    let up_res = upload_file_smart(
        ctx.client,
        ctx.store,
        &UploadRequest {
            sync_root_id: ctx.root_id,
            rel_path: conflict_rel_path,
            parent_folder_id: &parent_id,
            existing_file_id: None,
            if_match_etag: None,
            local_path: &conflict_path,
            content_modified_at: conflict_mtime_rfc.as_deref(),
        },
        ctx.transfer_config,
    )
    .await;
    let conflict_snap =
        snapshot_single_local_with_inodes(&conflict_path, conflict_rel_path, ctx.trust_inodes).ok();

    match up_res {
        Ok(up) => {
            let _ = ctx
                .store
                .delete_rejected_upload(ctx.root_id, conflict_rel_path);
            let uploaded_snap = LocalSnapshotEntry {
                rel_path: conflict_rel_path.to_string(),
                name: Path::new(conflict_rel_path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(conflict_rel_path)
                    .to_string(),
                item_type: ItemType::File,
                size: up.source_size,
                mtime_ns: up
                    .source_mtime_ns
                    .or_else(|| conflict_snap.as_ref().map(|s| s.mtime_ns))
                    .unwrap_or(0),
                dev: if ctx.trust_inodes {
                    up.source_dev
                } else {
                    None
                },
                ino: if ctx.trust_inodes {
                    up.source_ino
                } else {
                    None
                },
                sha1: Some(up.file_sha1_hex.clone()),
                remote_name: None,
            };
            ctx.store.upsert_tracked_item(&tracked_from_box_entry(
                ctx.root_id,
                &up.entry,
                conflict_rel_path,
                Some(&uploaded_snap),
                Some(up.file_sha1_hex),
                Some(&parent_id),
            ))?;

            let _ = ctx.store.log_activity(&NewActivityEntry {
                level: ActivityLevel::Info,
                category: "conflict_auto_copy".to_string(),
                sync_root_id: Some(ctx.root_id),
                box_id: Some(remote.box_id.clone()),
                rel_path: Some(rel_path.to_string()),
                message: format!("Created conflicted copy `{conflict_rel_path}`"),
                details_json: None,
            });
            Ok(true)
        }
        Err(TransferError::Api(BoxApiError::Forbidden { message, .. })) => {
            let (sz, mt) = conflict_snap
                .as_ref()
                .map(|s| (s.size, s.mtime_ns))
                .unwrap_or((0, 0));
            let warn_msg = format!(
                "Saved conflicted copy '{conflict_rel_path}' locally and restored Box's '{rel_path}', but parent Box folder is read-only (HTTP 403: {message})"
            );
            record_upload_rejection(
                ctx.store,
                ctx.root_id,
                conflict_rel_path,
                ItemType::File,
                sz,
                mt,
                UploadRejectionReason::Forbidden,
                "read_only_preserved",
                &warn_msg,
            )?;
            Ok(false)
        }
        Err(TransferError::Api(BoxApiError::FileSizeLimitExceeded {
            status, message, ..
        })) => {
            let (sz, mt) = conflict_snap
                .as_ref()
                .map(|s| (s.size, s.mtime_ns))
                .unwrap_or((0, 0));
            let warn_msg = format!(
                "Saved conflicted copy '{conflict_rel_path}' locally, but it exceeds Box file size limit (HTTP {status}: {message})"
            );
            record_upload_rejection(
                ctx.store,
                ctx.root_id,
                conflict_rel_path,
                ItemType::File,
                sz,
                mt,
                UploadRejectionReason::FileSizeLimitExceeded,
                "upload_rejected",
                &warn_msg,
            )?;
            Ok(false)
        }
        Err(TransferError::Api(BoxApiError::StorageQuotaExceeded {
            status, message, ..
        })) => {
            let (sz, mt) = conflict_snap
                .as_ref()
                .map(|s| (s.size, s.mtime_ns))
                .unwrap_or((0, 0));
            let warn_msg = format!(
                "Saved conflicted copy '{conflict_rel_path}' locally, but Box storage quota is full (HTTP {status}: {message})"
            );
            record_upload_rejection(
                ctx.store,
                ctx.root_id,
                conflict_rel_path,
                ItemType::File,
                sz,
                mt,
                UploadRejectionReason::StorageQuotaExceeded,
                "upload_rejected",
                &warn_msg,
            )?;
            Ok(false)
        }
        Err(TransferError::Api(ref err @ BoxApiError::Conflict { ref message, .. }))
            if err.is_item_name_in_use() =>
        {
            let (sz, mt) = conflict_snap
                .as_ref()
                .map(|s| (s.size, s.mtime_ns))
                .unwrap_or((0, 0));
            let warn_msg = format!(
                "Saved conflicted copy '{conflict_rel_path}' locally, but name conflicts on Box (HTTP 409: {message})"
            );
            record_upload_rejection(
                ctx.store,
                ctx.root_id,
                conflict_rel_path,
                ItemType::File,
                sz,
                mt,
                UploadRejectionReason::NameConflict,
                "name_conflict",
                &warn_msg,
            )?;
            Ok(false)
        }
        Err(err) => Err(ReconcileError::Transfer(err)),
    }
}

struct LargeConflictKeepBothParams<'a> {
    root: &'a SyncRoot,
    root_dir: &'a Path,
    box_id: &'a str,
    item: &'a TrackedItem,
    local_path: &'a Path,
    remote_entry: &'a BoxEntry,
    parent_id: &'a str,
    trust_inodes: bool,
}

impl SyncEngine {
    async fn resolve_large_conflict_keep_both(
        &self,
        params: LargeConflictKeepBothParams<'_>,
    ) -> Result<TrackedItem, ReconcileError> {
        let LargeConflictKeepBothParams {
            root,
            root_dir,
            box_id,
            item,
            local_path,
            remote_entry,
            parent_id,
            trust_inodes,
        } = params;
        let conflict_rel = unique_conflict_rel_path(
            root_dir,
            &self.store,
            root.id,
            &item.rel_path,
            self.policy.effective_date(),
            &self.policy.hostname,
        );
        self.notify_local_write_path(root.id, &item.rel_path, Duration::from_secs(120));
        self.notify_local_write_path(root.id, &conflict_rel, Duration::from_millis(800));
        let conflict_path = rel_path_to_local_path(root_dir, &conflict_rel);
        if local_path.exists() {
            rename_with_lock_retry_async(local_path, &conflict_path).await?;
        }

        let dl = download_file_resumable(
            &self.client,
            &self.store,
            &DownloadRequest {
                sync_root_id: root.id,
                box_file_id: box_id,
                rel_path: &item.rel_path,
                target_path: local_path,
                expected_etag: remote_entry.etag.as_deref(),
                expected_sha1: remote_entry.sha1.as_deref(),
                expected_size: remote_entry.size,
                content_modified_at: remote_entry.effective_modified_at(),
            },
        )
        .await?;

        if conflict_path.exists() {
            let conflict_mtime_rfc = local_mtime_rfc3339(&conflict_path);
            let up_res = upload_file_smart(
                &self.client,
                &self.store,
                &UploadRequest {
                    sync_root_id: root.id,
                    rel_path: &conflict_rel,
                    parent_folder_id: parent_id,
                    existing_file_id: None,
                    if_match_etag: None,
                    local_path: &conflict_path,
                    content_modified_at: conflict_mtime_rfc.as_deref(),
                },
                &self.transfer_config,
            )
            .await;
            let c_snap =
                snapshot_single_local_with_inodes(&conflict_path, &conflict_rel, trust_inodes).ok();
            match up_res {
                Ok(up) => {
                    let _ = self.store.delete_rejected_upload(root.id, &conflict_rel);
                    self.store.upsert_tracked_item(&tracked_from_box_entry(
                        root.id,
                        &up.entry,
                        &conflict_rel,
                        c_snap.as_ref(),
                        Some(up.file_sha1_hex),
                        Some(parent_id),
                    ))?;
                }
                Err(TransferError::Api(BoxApiError::Forbidden { message, .. })) => {
                    let (sz, mt) = c_snap
                        .as_ref()
                        .map(|s| (s.size, s.mtime_ns))
                        .unwrap_or((0, 0));
                    let warn_msg = format!(
                        "Saved local conflicted copy '{conflict_rel}' locally, but Box folder is read-only (HTTP 403: {message})"
                    );
                    record_upload_rejection(
                        &self.store,
                        root.id,
                        &conflict_rel,
                        ItemType::File,
                        sz,
                        mt,
                        UploadRejectionReason::Forbidden,
                        "upload_rejected",
                        &warn_msg,
                    )?;
                }
                Err(TransferError::Api(BoxApiError::FileSizeLimitExceeded {
                    status,
                    message,
                    ..
                })) => {
                    let (sz, mt) = c_snap
                        .as_ref()
                        .map(|s| (s.size, s.mtime_ns))
                        .unwrap_or((0, 0));
                    let warn_msg = format!(
                        "Saved local conflicted copy '{conflict_rel}' locally, but it exceeds Box file size limit (HTTP {status}: {message})"
                    );
                    record_upload_rejection(
                        &self.store,
                        root.id,
                        &conflict_rel,
                        ItemType::File,
                        sz,
                        mt,
                        UploadRejectionReason::FileSizeLimitExceeded,
                        "upload_rejected",
                        &warn_msg,
                    )?;
                }
                Err(TransferError::Api(BoxApiError::StorageQuotaExceeded {
                    status,
                    message,
                    ..
                })) => {
                    let (sz, mt) = c_snap
                        .as_ref()
                        .map(|s| (s.size, s.mtime_ns))
                        .unwrap_or((0, 0));
                    let warn_msg = format!(
                        "Saved local conflicted copy '{conflict_rel}' locally, but Box storage quota is full (HTTP {status}: {message})"
                    );
                    record_upload_rejection(
                        &self.store,
                        root.id,
                        &conflict_rel,
                        ItemType::File,
                        sz,
                        mt,
                        UploadRejectionReason::StorageQuotaExceeded,
                        "upload_rejected",
                        &warn_msg,
                    )?;
                }
                Err(TransferError::Api(ref err @ BoxApiError::Conflict { ref message, .. }))
                    if err.is_item_name_in_use() =>
                {
                    let (sz, mt) = c_snap
                        .as_ref()
                        .map(|s| (s.size, s.mtime_ns))
                        .unwrap_or((0, 0));
                    let warn_msg = format!(
                        "Saved local conflicted copy '{conflict_rel}' locally, but name conflicts on Box (HTTP 409: {message})"
                    );
                    record_upload_rejection(
                        &self.store,
                        root.id,
                        &conflict_rel,
                        ItemType::File,
                        sz,
                        mt,
                        UploadRejectionReason::NameConflict,
                        "name_conflict",
                        &warn_msg,
                    )?;
                }
                Err(err) => return Err(ReconcileError::Transfer(err)),
            }
        }

        let remote_snap = remote_snapshot_from_entry(
            remote_entry,
            &item.rel_path,
            dl.size,
            Some(dl.sha1_hex.clone()),
        );
        Ok(tracked_from_download(
            root.id,
            &remote_snap,
            &dl,
            trust_inodes,
        ))
    }

    /// Resolves a `ConflictPendingUser` (`>= 500 MB`) item according to the user's decision.
    pub async fn resolve_large_conflict(
        &self,
        root: &SyncRoot,
        box_id: &str,
        choice: ConflictResolutionChoice,
    ) -> Result<TrackedItem, ReconcileError> {
        if root.sync_mode == SyncMode::BackupUploadOnly
            && choice != ConflictResolutionChoice::KeepLocal
        {
            return Err(ReconcileError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "read-only backup roots only allow KeepLocal conflict resolution so local files are never modified",
            )));
        }
        let root_dir = effective_sync_root_path(root).to_path_buf();
        self.verify_sync_root_marker(root, &root_dir)?;
        let trust_inodes = self.root_supports_posix_inodes(&root_dir);

        let item = self
            .store
            .get_tracked_item_by_box_id(box_id)?
            .ok_or_else(|| ReconcileError::TrackedItemNotFound(box_id.to_string()))?;

        let local_path = rel_path_to_local_path(&root_dir, &item.rel_path);
        let remote_entry = self.client.get_file_info(box_id).await?;
        let parent_id = remote_entry
            .parent
            .as_ref()
            .map(|p| p.id.clone())
            .or_else(|| item.parent_box_id.clone())
            .unwrap_or_else(|| root.box_folder_id.clone());

        let updated = match choice {
            ConflictResolutionChoice::KeepLocal => {
                let mtime_rfc = local_mtime_rfc3339(&local_path);
                let up = upload_file_smart(
                    &self.client,
                    &self.store,
                    &UploadRequest {
                        sync_root_id: root.id,
                        rel_path: &item.rel_path,
                        parent_folder_id: &parent_id,
                        existing_file_id: Some(box_id),
                        if_match_etag: remote_entry.etag.as_deref(),
                        local_path: &local_path,
                        content_modified_at: mtime_rfc.as_deref(),
                    },
                    &self.transfer_config,
                )
                .await?;
                let _ = self.store.delete_rejected_upload(root.id, &item.rel_path);
                let local_snap =
                    snapshot_single_local_with_inodes(&local_path, &item.rel_path, trust_inodes)
                        .ok();
                tracked_from_box_entry(
                    root.id,
                    &up.entry,
                    &item.rel_path,
                    local_snap.as_ref(),
                    Some(up.file_sha1_hex),
                    Some(&parent_id),
                )
            }
            ConflictResolutionChoice::KeepBox => {
                self.notify_local_write_path(root.id, &item.rel_path, Duration::from_secs(120));
                let dl = download_file_resumable(
                    &self.client,
                    &self.store,
                    &DownloadRequest {
                        sync_root_id: root.id,
                        box_file_id: box_id,
                        rel_path: &item.rel_path,
                        target_path: &local_path,
                        expected_etag: remote_entry.etag.as_deref(),
                        expected_sha1: remote_entry.sha1.as_deref(),
                        expected_size: remote_entry.size,
                        content_modified_at: remote_entry.effective_modified_at(),
                    },
                )
                .await?;
                self.notify_local_write_path(root.id, &item.rel_path, Duration::from_millis(800));
                let _ = self.store.delete_rejected_upload(root.id, &item.rel_path);
                let remote_snap = remote_snapshot_from_entry(
                    &remote_entry,
                    &item.rel_path,
                    dl.size,
                    Some(dl.sha1_hex.clone()),
                );
                tracked_from_download(root.id, &remote_snap, &dl, trust_inodes)
            }
            ConflictResolutionChoice::KeepBoth => {
                self.resolve_large_conflict_keep_both(LargeConflictKeepBothParams {
                    root,
                    root_dir: &root_dir,
                    box_id,
                    item: &item,
                    local_path: &local_path,
                    remote_entry: &remote_entry,
                    parent_id: &parent_id,
                    trust_inodes,
                })
                .await?
            }
        };

        self.store.upsert_tracked_item(&updated)?;
        Ok(updated)
    }
}
