use super::context::{
    remote_snapshot_from_entry, tracked_from_box_entry, tracked_from_download,
    TransferActionContext, TransferOutcomeKind,
};
use super::error_policy::{log_skipped_transient_upload_error, record_upload_rejection};
use super::folder_ops::resolve_parent_box_id;
use super::own_upload::settle_edit_on_both_sides;
use super::transfer_ops::{
    local_mtime_rfc3339, notify_local_write_hook, snapshot_from_upload_outcome,
};
use crate::reconciler::*;

pub(super) async fn execute_download_file(
    ctx: &TransferActionContext<'_>,
    remote: &RemoteSnapshotEntry,
) -> Result<TransferOutcomeKind, ReconcileError> {
    notify_local_write_hook(
        ctx.local_write_hook,
        ctx.root_id,
        &remote.rel_path,
        Duration::from_secs(120),
    );
    let target_path = rel_path_to_local_path(ctx.root_dir, &remote.rel_path);
    let dl_res = download_file_resumable_with_activity_mode(
        ctx.client,
        ctx.store,
        Some(ctx.store),
        &DownloadRequest {
            sync_root_id: ctx.root_id,
            box_file_id: &remote.box_id,
            rel_path: &remote.rel_path,
            target_path: &target_path,
            expected_etag: remote.etag.as_deref(),
            expected_sha1: remote.sha1.as_deref(),
            expected_size: Some(remote.size),
            content_modified_at: remote.effective_modified_at(),
            replace: ReplacePolicy::OnlySyncedContent,
        },
        false,
    )
    .await;
    notify_local_write_hook(
        ctx.local_write_hook,
        ctx.root_id,
        &remote.rel_path,
        Duration::from_millis(600),
    );
    let (dl, activity) = match dl_res {
        Err(TransferError::LocalTargetChanged { .. }) => {
            return settle_edit_on_both_sides(ctx, &remote.rel_path, remote).await;
        }
        other => other?,
    };
    let tracked = tracked_from_download(ctx.root_id, remote, &dl, ctx.trust_inodes);
    Ok(TransferOutcomeKind::DownloadedBatched {
        tracked: Box::new(tracked),
        activity: Box::new(activity),
    })
}

/// Puts Box's version in place and keeps the local edit beside it as a conflicted copy, which is
/// uploaded too.
pub(super) async fn resolve_small_conflict_transfer(
    ctx: &TransferActionContext<'_>,
    rel_path: &str,
    proposed_conflict_rel_path: &str,
    remote: &RemoteSnapshotEntry,
) -> Result<TransferOutcomeKind, ReconcileError> {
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
            replace: ReplacePolicy::KeepEditAs(conflict_path.clone()),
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
    if !dl.kept_edit {
        return Ok(TransferOutcomeKind::Downloaded);
    }

    let parent_id = remote.parent_box_id.clone().unwrap_or_else(|| {
        resolve_parent_box_id(conflict_rel_path, ctx.root_box_folder_id, ctx.folder_id_map)
            .unwrap_or_else(|_| ctx.root_box_folder_id.to_string())
    });
    let uploaded_copy = upload_conflict_copy(ConflictCopyUpload {
        client: ctx.client,
        store: ctx.store,
        transfer_config: ctx.transfer_config,
        root_id: ctx.root_id,
        rel_path: conflict_rel_path,
        path: &conflict_path,
        parent_id: &parent_id,
        trust_inodes: ctx.trust_inodes,
    })
    .await?;
    if uploaded_copy {
        let _ = ctx.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Info,
            category: "conflict_auto_copy".to_string(),
            sync_root_id: Some(ctx.root_id),
            box_id: Some(remote.box_id.clone()),
            rel_path: Some(rel_path.to_string()),
            message: format!("Created conflicted copy `{conflict_rel_path}`"),
            details_json: None,
        });
    }
    Ok(TransferOutcomeKind::SmallConflictResolved { uploaded_copy })
}

struct ConflictCopyUpload<'a> {
    client: &'a BoxApiClient,
    store: &'a StateStore,
    transfer_config: &'a TransferConfig,
    root_id: i64,
    rel_path: &'a str,
    path: &'a Path,
    parent_id: &'a str,
    trust_inodes: bool,
}

/// Uploads a conflicted copy as a new file. `false` means that Box does not take it, or that it
/// changed meanwhile; it stays on this computer.
async fn upload_conflict_copy(copy: ConflictCopyUpload<'_>) -> Result<bool, ReconcileError> {
    let ConflictCopyUpload {
        client,
        store,
        transfer_config,
        root_id,
        rel_path,
        path,
        parent_id,
        trust_inodes,
    } = copy;
    let mtime_rfc = local_mtime_rfc3339(path);
    let up_res = upload_file_smart(
        client,
        store,
        &UploadRequest {
            sync_root_id: root_id,
            rel_path,
            parent_folder_id: parent_id,
            existing_file_id: None,
            if_match_etag: None,
            local_path: path,
            content_modified_at: mtime_rfc.as_deref(),
        },
        transfer_config,
    )
    .await;
    let snap = snapshot_single_local_with_inodes(path, rel_path, trust_inodes).ok();
    let (reason, category, detail) = match up_res {
        Ok(up) => {
            let _ = store.delete_rejected_upload(root_id, rel_path);
            let uploaded_snap = snap
                .as_ref()
                .map(|snap| snapshot_from_upload_outcome(&up, snap, trust_inodes));
            store.upsert_tracked_item(&tracked_from_box_entry(
                root_id,
                &up.entry,
                rel_path,
                uploaded_snap.as_ref(),
                Some(up.file_sha1_hex),
                Some(parent_id),
            ))?;
            return Ok(true);
        }
        Err(ref err) if err.is_skippable_local_source_error() => {
            log_skipped_transient_upload_error(store, root_id, rel_path, err);
            let _ = store.refresh_skipped_paths_alerts(root_id, Utc::now());
            return Ok(false);
        }
        Err(TransferError::Api(BoxApiError::Forbidden { message, .. })) => (
            UploadRejectionReason::Forbidden,
            "read_only_preserved",
            format!("its Box folder is read-only (HTTP 403: {message})"),
        ),
        Err(TransferError::Api(BoxApiError::FileSizeLimitExceeded {
            status, message, ..
        })) => (
            UploadRejectionReason::FileSizeLimitExceeded,
            "upload_rejected",
            format!("it exceeds Box file size limit (HTTP {status}: {message})"),
        ),
        Err(TransferError::Api(BoxApiError::StorageQuotaExceeded {
            status, message, ..
        })) => (
            UploadRejectionReason::StorageQuotaExceeded,
            "upload_rejected",
            format!("Box storage quota is full (HTTP {status}: {message})"),
        ),
        Err(TransferError::Api(ref err @ BoxApiError::Conflict { ref message, .. }))
            if err.is_item_name_in_use() =>
        {
            (
                UploadRejectionReason::NameConflict,
                "name_conflict",
                format!("its name conflicts on Box (HTTP 409: {message})"),
            )
        }
        Err(err) => return Err(ReconcileError::Transfer(err)),
    };
    let (size, mtime_ns) = snap.map_or((0, 0), |snap| (snap.size, snap.mtime_ns));
    record_upload_rejection(
        store,
        root_id,
        rel_path,
        ItemType::File,
        size,
        mtime_ns,
        reason,
        category,
        &format!("Saved conflicted copy '{rel_path}' on this computer only, because {detail}"),
    )?;
    Ok(false)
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
                replace: ReplacePolicy::KeepEditAs(conflict_path.clone()),
            },
        )
        .await?;

        if dl.kept_edit {
            upload_conflict_copy(ConflictCopyUpload {
                client: &self.client,
                store: &self.store,
                transfer_config: &self.transfer_config,
                root_id: root.id,
                rel_path: &conflict_rel,
                path: &conflict_path,
                parent_id,
                trust_inodes,
            })
            .await?;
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
                        replace: ReplacePolicy::AnyFile,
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
