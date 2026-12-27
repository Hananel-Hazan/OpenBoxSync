use crate::box_api::{BoxApiClient, BoxApiError};
use crate::db::{
    ActivityLevel, ItemType, NewActivityEntry, NewRejectedUpload, StateStore, UploadRejectionReason,
};
use crate::platform::{
    file_identity_for_path, remove_file_with_lock_retry, rename_with_lock_retry,
};
use crate::reconciler::{
    compute_sha1_hex_sync, problem_of_one_path, problem_of_one_transfer, record_upload_rejection,
    remote_snapshot_from_entry, snapshot_single_local_with_inodes, tracked_from_box_entry,
    tracked_from_download, unique_conflict_rel_path, unique_readonly_copy_rel_path,
    unlink_local_path, LocalSnapshotEntry, ReconcilePolicy, RemoteSnapshotEntry,
};
use crate::transfers::{
    download_file_resumable, format_mtime_ns_rfc3339, upload_file_smart, DownloadRequest,
    ReplacePolicy, TransferConfig, TransferError, UploadRequest,
};
use std::fs;
use std::io;
use std::path::Path;
use uuid::Uuid;

use super::helpers::upsert_remote_only_baseline_for_rejected_update;
use super::types::{AdoptionError, ADOPT_DOWNLOAD_STAGE_PREFIX};

pub(super) enum QueuedAdoptTransfer {
    ModifiedUseCloud {
        cur_local_rel: String,
        remote: RemoteSnapshotEntry,
    },
    ModifiedUseLocal {
        parent_id: String,
        local: LocalSnapshotEntry,
        remote: RemoteSnapshotEntry,
    },
    ModifiedKeepBoth {
        cur_local_rel: String,
        parent_id: String,
        remote: RemoteSnapshotEntry,
    },
    UploadNew {
        rel_path: String,
        parent_id: String,
        local: LocalSnapshotEntry,
    },
    DownloadCloud {
        remote: RemoteSnapshotEntry,
    },
}

impl QueuedAdoptTransfer {
    pub(super) fn rel_path(&self) -> &str {
        match self {
            Self::UploadNew { rel_path, .. } => rel_path,
            Self::ModifiedUseLocal { local, .. } => &local.rel_path,
            Self::DownloadCloud { remote }
            | Self::ModifiedUseCloud { remote, .. }
            | Self::ModifiedKeepBoth { remote, .. } => &remote.rel_path,
        }
    }
}

pub(super) enum AdoptTransferResult {
    Uploaded,
    Downloaded,
    KeptBoth {
        uploaded_copy: bool,
    },
    ReadOnlyPreserved,
    UploadRejected,
    AdoptedIdenticalRace,
    /// Only this file could not be read, written or downloaded. The first sync compares it again.
    LeftForFirstSync,
}

pub(super) struct AdoptTransferContext<'a> {
    pub(super) client: &'a BoxApiClient,
    pub(super) store: &'a StateStore,
    pub(super) transfer_cfg: &'a TransferConfig,
    pub(super) policy: &'a ReconcilePolicy,
    pub(super) root_id: i64,
    pub(super) root_dir: &'a Path,
    pub(super) trust_inodes: bool,
}

pub(super) fn should_defer_adopt_transfer_error(err: &AdoptionError) -> bool {
    match err {
        AdoptionError::Transfer(t) => {
            t.is_single_local_file_problem() || problem_of_one_transfer(t).is_some()
        }
        AdoptionError::Io(io_err) => {
            io_err.kind() == io::ErrorKind::NotFound || problem_of_one_path(io_err).is_some()
        }
        _ => false,
    }
}

pub(super) async fn execute_adopt_transfer_job(
    ctx: &AdoptTransferContext<'_>,
    job: QueuedAdoptTransfer,
) -> Result<AdoptTransferResult, AdoptionError> {
    let rel_path = job.rel_path().to_string();
    match run_adopt_transfer_job(ctx, job).await {
        Err(err) if should_defer_adopt_transfer_error(&err) => {
            tracing::warn!(
                root_id = ctx.root_id,
                rel_path,
                error = %err,
                "left one file for the first sync after connecting the folder"
            );
            Ok(AdoptTransferResult::LeftForFirstSync)
        }
        other => other,
    }
}

async fn run_adopt_transfer_job(
    ctx: &AdoptTransferContext<'_>,
    job: QueuedAdoptTransfer,
) -> Result<AdoptTransferResult, AdoptionError> {
    match job {
        QueuedAdoptTransfer::ModifiedUseCloud {
            cur_local_rel,
            remote,
        } => execute_modified_use_cloud(ctx, cur_local_rel, remote).await,
        QueuedAdoptTransfer::ModifiedUseLocal {
            parent_id,
            local,
            remote,
        } => execute_modified_use_local(ctx, parent_id, local, remote).await,
        QueuedAdoptTransfer::ModifiedKeepBoth {
            cur_local_rel,
            parent_id,
            remote,
        } => {
            let uploaded_copy =
                execute_keep_both_transfer(ctx, &cur_local_rel, &parent_id, &remote).await?;
            Ok(AdoptTransferResult::KeptBoth { uploaded_copy })
        }
        QueuedAdoptTransfer::UploadNew {
            rel_path,
            parent_id,
            local,
        } => execute_upload_new(ctx, rel_path, parent_id, local).await,
        QueuedAdoptTransfer::DownloadCloud { remote } => execute_download_cloud(ctx, remote).await,
    }
}

async fn execute_modified_use_cloud(
    ctx: &AdoptTransferContext<'_>,
    cur_local_rel: String,
    remote: RemoteSnapshotEntry,
) -> Result<AdoptTransferResult, AdoptionError> {
    let final_target = ctx.root_dir.join(&remote.rel_path);
    if cur_local_rel != remote.rel_path {
        // Stage download first so an interrupted transfer never deletes `cur_local_rel`,
        // then remove old case-differing entry before renaming into `remote.rel_path`
        // (ensuring exact Box casing on both ext4 and NTFS/exFAT!).
        let parent_dir = final_target.parent().unwrap_or(ctx.root_dir);
        fs::create_dir_all(parent_dir)?;
        let stage_path =
            parent_dir.join(format!("{ADOPT_DOWNLOAD_STAGE_PREFIX}{}", Uuid::new_v4()));
        let dl = download_file_resumable(
            ctx.client,
            ctx.store,
            &DownloadRequest {
                sync_root_id: ctx.root_id,
                box_file_id: &remote.box_id,
                rel_path: &remote.rel_path,
                target_path: &stage_path,
                expected_etag: remote.etag.as_deref(),
                expected_sha1: remote.sha1.as_deref(),
                expected_size: Some(remote.size),
                content_modified_at: remote.effective_modified_at(),
                replace: ReplacePolicy::AnyFile,
            },
        )
        .await?;
        let old_path = ctx.root_dir.join(&cur_local_rel);
        // Guard against silently overwriting a distinct sibling entry on case-sensitive FS
        // (e.g. a case-colliding local file already present at `final_target`).
        if let (Ok(old_meta), Ok(dst_meta)) = (
            fs::symlink_metadata(&old_path),
            fs::symlink_metadata(&final_target),
        ) {
            let is_distinct = match (
                file_identity_for_path(&old_path, Some(&old_meta)),
                file_identity_for_path(&final_target, Some(&dst_meta)),
            ) {
                (Some(a), Some(b)) => a != b,
                _ => false,
            };
            if is_distinct {
                let _ = remove_file_with_lock_retry(&stage_path);
                return Err(AdoptionError::Io(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "refusing to overwrite distinct sibling `{}` while replacing `{cur_local_rel}` with Box version",
                        remote.rel_path
                    ),
                )));
            }
        }
        if let Err(err) = unlink_local_path(&old_path) {
            let _ = remove_file_with_lock_retry(&stage_path);
            return Err(AdoptionError::Io(err));
        }
        if let Err(err) = rename_with_lock_retry(&stage_path, &final_target) {
            let _ = remove_file_with_lock_retry(&stage_path);
            return Err(AdoptionError::Io(err));
        }
        let fresh_snap =
            snapshot_single_local_with_inodes(&final_target, &remote.rel_path, ctx.trust_inodes)
                .ok();
        let mut item = tracked_from_download(ctx.root_id, &remote, &dl, ctx.trust_inodes);
        if let Some(s) = fresh_snap {
            item.local_mtime_ns = Some(s.mtime_ns);
            item.local_dev = s.dev;
            item.local_ino = s.ino;
        }
        ctx.store.upsert_tracked_item(&item)?;
        let _ = ctx
            .store
            .delete_rejected_upload(ctx.root_id, &remote.rel_path);
    } else {
        let dl = download_file_resumable(
            ctx.client,
            ctx.store,
            &DownloadRequest {
                sync_root_id: ctx.root_id,
                box_file_id: &remote.box_id,
                rel_path: &remote.rel_path,
                target_path: &final_target,
                expected_etag: remote.etag.as_deref(),
                expected_sha1: remote.sha1.as_deref(),
                expected_size: Some(remote.size),
                content_modified_at: remote.effective_modified_at(),
                replace: ReplacePolicy::AnyFile,
            },
        )
        .await?;
        ctx.store.upsert_tracked_item(&tracked_from_download(
            ctx.root_id,
            &remote,
            &dl,
            ctx.trust_inodes,
        ))?;
        let _ = ctx
            .store
            .delete_rejected_upload(ctx.root_id, &remote.rel_path);
    }
    Ok(AdoptTransferResult::Downloaded)
}

async fn execute_modified_use_local(
    ctx: &AdoptTransferContext<'_>,
    parent_id: String,
    local: LocalSnapshotEntry,
    remote: RemoteSnapshotEntry,
) -> Result<AdoptTransferResult, AdoptionError> {
    let local_path = ctx.root_dir.join(&remote.rel_path);
    let mtime_rfc = format_mtime_ns_rfc3339(local.mtime_ns);
    let up_res = upload_file_smart(
        ctx.client,
        ctx.store,
        &UploadRequest {
            sync_root_id: ctx.root_id,
            rel_path: &remote.rel_path,
            parent_folder_id: &parent_id,
            existing_file_id: Some(&remote.box_id),
            if_match_etag: remote.etag.as_deref(),
            local_path: &local_path,
            content_modified_at: mtime_rfc.as_deref(),
        },
        ctx.transfer_cfg,
    )
    .await;

    match up_res {
        Ok(up) => {
            let _ = ctx
                .store
                .delete_rejected_upload(ctx.root_id, &remote.rel_path);
            let fresh_local =
                snapshot_single_local_with_inodes(&local_path, &remote.rel_path, ctx.trust_inodes)
                    .unwrap_or(local);
            ctx.store.upsert_tracked_item(&tracked_from_box_entry(
                ctx.root_id,
                &up.entry,
                &remote.rel_path,
                Some(&fresh_local),
                Some(up.file_sha1_hex),
                Some(&parent_id),
            ))?;
            Ok(AdoptTransferResult::Uploaded)
        }
        Err(TransferError::Api(BoxApiError::Forbidden { message, .. })) => {
            // Non-destructive 403 read-only preservation:
            // save local edits as `<stem> (read-only local copy YYYY-MM-DD <host>).<ext>`
            // (recording Forbidden rejection to prevent retry loops) and download Box's copy!
            let remote_entry = ctx.client.get_file_info(&remote.box_id).await.ok();
            let expected_etag = remote_entry
                .as_ref()
                .and_then(|e| e.etag.as_deref())
                .or(remote.etag.as_deref());
            let expected_sha1 = remote_entry
                .as_ref()
                .and_then(|e| e.sha1.as_deref())
                .or(remote.sha1.as_deref());
            let expected_size = remote_entry
                .as_ref()
                .and_then(|e| e.size)
                .or(Some(remote.size));
            let remote_mtime = remote_entry
                .as_ref()
                .and_then(|e| e.effective_modified_at())
                .or_else(|| remote.effective_modified_at());

            let readonly_rel = unique_readonly_copy_rel_path(
                ctx.root_dir,
                &remote.rel_path,
                ctx.policy.effective_date(),
                &ctx.policy.hostname,
            );
            let readonly_path = ctx.root_dir.join(&readonly_rel);
            if local_path.exists() {
                if let Some(parent) = readonly_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                rename_with_lock_retry(&local_path, &readonly_path)?;
                if let Ok(ro_snap) = snapshot_single_local_with_inodes(
                    &readonly_path,
                    &readonly_rel,
                    ctx.trust_inodes,
                ) {
                    ctx.store.upsert_rejected_upload(&NewRejectedUpload {
                        sync_root_id: ctx.root_id,
                        rel_path: readonly_rel.clone(),
                        item_type: ItemType::File,
                        size: ro_snap.size,
                        mtime_ns: ro_snap.mtime_ns,
                        reason: UploadRejectionReason::Forbidden,
                        message: format!(
                            "Saved local version from read-only Box file '{}' during adoption (HTTP 403: {message})",
                            remote.rel_path
                        ),
                    })?;
                }
            }

            let dl = download_file_resumable(
                ctx.client,
                ctx.store,
                &DownloadRequest {
                    sync_root_id: ctx.root_id,
                    box_file_id: &remote.box_id,
                    rel_path: &remote.rel_path,
                    target_path: &local_path,
                    expected_etag,
                    expected_sha1,
                    expected_size,
                    content_modified_at: remote_mtime,
                    replace: ReplacePolicy::OnlySyncedContent,
                },
            )
            .await?;

            let final_remote_snap = match remote_entry {
                Some(ref e) => remote_snapshot_from_entry(
                    e,
                    &remote.rel_path,
                    dl.size,
                    Some(dl.sha1_hex.clone()),
                ),
                None => remote.clone(),
            };
            ctx.store.upsert_tracked_item(&tracked_from_download(
                ctx.root_id,
                &final_remote_snap,
                &dl,
                ctx.trust_inodes,
            ))?;
            let _ = ctx
                .store
                .delete_rejected_upload(ctx.root_id, &remote.rel_path);

            let _ = ctx.store.log_activity(&NewActivityEntry {
                level: ActivityLevel::Warn,
                category: "read_only_preserved".to_string(),
                sync_root_id: Some(ctx.root_id),
                box_id: Some(remote.box_id.clone()),
                rel_path: Some(remote.rel_path.clone()),
                message: format!(
                    "Box file '{}' is read-only (HTTP 403: {message}); saved local copy as '{readonly_rel}' and restored Box's version",
                    remote.rel_path
                ),
                details_json: None,
            });
            Ok(AdoptTransferResult::ReadOnlyPreserved)
        }
        Err(TransferError::Api(BoxApiError::PreconditionFailed { .. })) => {
            // Remote etag raced (or already succeeded during a previously interrupted
            // adoption execution). If Box's live file already has identical size + SHA-1
            // to disk, adopt it cleanly instead of creating a duplicate conflicted copy!
            let fresh_entry = ctx.client.get_file_info(&remote.box_id).await?;
            let fresh_local =
                snapshot_single_local_with_inodes(&local_path, &remote.rel_path, ctx.trust_inodes)
                    .unwrap_or(local);
            let same_content = if fresh_entry.size == Some(fresh_local.size) {
                let hash_path = local_path.clone();
                let local_sha_opt =
                    tokio::task::spawn_blocking(move || compute_sha1_hex_sync(&hash_path).ok())
                        .await
                        .ok()
                        .flatten();
                fresh_entry.sha1.as_deref().is_some_and(|r_sha| {
                    local_sha_opt
                        .as_deref()
                        .is_some_and(|l_sha| l_sha.eq_ignore_ascii_case(r_sha))
                })
            } else {
                false
            };
            if same_content {
                let _ = ctx
                    .store
                    .delete_rejected_upload(ctx.root_id, &remote.rel_path);
                ctx.store.upsert_tracked_item(&tracked_from_box_entry(
                    ctx.root_id,
                    &fresh_entry,
                    &remote.rel_path,
                    Some(&fresh_local),
                    fresh_entry.sha1.clone(),
                    Some(&parent_id),
                ))?;
                return Ok(AdoptTransferResult::AdoptedIdenticalRace);
            }
            let fresh_remote = remote_snapshot_from_entry(
                &fresh_entry,
                &remote.rel_path,
                fresh_entry.size.unwrap_or(remote.size),
                fresh_entry.sha1.clone(),
            );
            let uploaded_copy =
                execute_keep_both_transfer(ctx, &remote.rel_path, &parent_id, &fresh_remote)
                    .await?;
            Ok(AdoptTransferResult::KeptBoth { uploaded_copy })
        }
        Err(TransferError::Api(BoxApiError::FileSizeLimitExceeded {
            status, message, ..
        })) => {
            let snap =
                snapshot_single_local_with_inodes(&local_path, &remote.rel_path, ctx.trust_inodes)
                    .unwrap_or(local);
            // Persist Box's current remote baseline (`local_mtime_ns: None`) alongside the
            // rejection so subsequent reconciles classify this as `UploadFileVersion`
            // (cleanly suppressed until local edits) instead of `ResolveSmallConflict`!
            upsert_remote_only_baseline_for_rejected_update(
                ctx.store,
                ctx.root_id,
                &parent_id,
                &remote,
            )?;
            let warn_msg = format!(
                "Cannot upload local version of '{}' ({} bytes): exceeds Box file size limit (HTTP {status}: {message}). Local file kept untouched.",
                remote.rel_path, snap.size
            );
            record_upload_rejection(
                ctx.store,
                ctx.root_id,
                &remote.rel_path,
                ItemType::File,
                snap.size,
                snap.mtime_ns,
                UploadRejectionReason::FileSizeLimitExceeded,
                "upload_rejected",
                &warn_msg,
            )?;
            Ok(AdoptTransferResult::UploadRejected)
        }
        Err(TransferError::Api(BoxApiError::StorageQuotaExceeded {
            status, message, ..
        })) => {
            let snap =
                snapshot_single_local_with_inodes(&local_path, &remote.rel_path, ctx.trust_inodes)
                    .unwrap_or(local);
            upsert_remote_only_baseline_for_rejected_update(
                ctx.store,
                ctx.root_id,
                &parent_id,
                &remote,
            )?;
            let warn_msg = format!(
                "Cannot upload local version of '{}': Box storage quota full (HTTP {status}: {message}). Local file kept untouched.",
                remote.rel_path
            );
            record_upload_rejection(
                ctx.store,
                ctx.root_id,
                &remote.rel_path,
                ItemType::File,
                snap.size,
                snap.mtime_ns,
                UploadRejectionReason::StorageQuotaExceeded,
                "upload_rejected",
                &warn_msg,
            )?;
            Ok(AdoptTransferResult::UploadRejected)
        }
        Err(err) => Err(AdoptionError::Transfer(err)),
    }
}

async fn execute_upload_new(
    ctx: &AdoptTransferContext<'_>,
    rel_path: String,
    parent_id: String,
    local: LocalSnapshotEntry,
) -> Result<AdoptTransferResult, AdoptionError> {
    let local_path = ctx.root_dir.join(&rel_path);
    let mtime_rfc = format_mtime_ns_rfc3339(local.mtime_ns);
    let up_res = upload_file_smart(
        ctx.client,
        ctx.store,
        &UploadRequest {
            sync_root_id: ctx.root_id,
            rel_path: &rel_path,
            parent_folder_id: &parent_id,
            existing_file_id: None,
            if_match_etag: None,
            local_path: &local_path,
            content_modified_at: mtime_rfc.as_deref(),
        },
        ctx.transfer_cfg,
    )
    .await;

    match up_res {
        Ok(up) => {
            let _ = ctx.store.delete_rejected_upload(ctx.root_id, &rel_path);
            let fresh_local =
                snapshot_single_local_with_inodes(&local_path, &rel_path, ctx.trust_inodes)
                    .unwrap_or(local);
            ctx.store.upsert_tracked_item(&tracked_from_box_entry(
                ctx.root_id,
                &up.entry,
                &rel_path,
                Some(&fresh_local),
                Some(up.file_sha1_hex),
                Some(&parent_id),
            ))?;
            Ok(AdoptTransferResult::Uploaded)
        }
        Err(TransferError::Api(BoxApiError::Forbidden { message, .. })) => {
            let snap = snapshot_single_local_with_inodes(&local_path, &rel_path, ctx.trust_inodes)
                .unwrap_or(local);
            let warn_msg = format!(
                "Cannot upload '{rel_path}': Box folder is read-only (HTTP 403: {message}). Local file kept untouched."
            );
            record_upload_rejection(
                ctx.store,
                ctx.root_id,
                &rel_path,
                ItemType::File,
                snap.size,
                snap.mtime_ns,
                UploadRejectionReason::Forbidden,
                "upload_rejected",
                &warn_msg,
            )?;
            Ok(AdoptTransferResult::UploadRejected)
        }
        Err(TransferError::Api(BoxApiError::FileSizeLimitExceeded {
            status, message, ..
        })) => {
            let snap = snapshot_single_local_with_inodes(&local_path, &rel_path, ctx.trust_inodes)
                .unwrap_or(local);
            let warn_msg = format!(
                "Cannot upload '{rel_path}' ({} bytes): exceeds Box file size limit (HTTP {status}: {message}). Local file kept untouched.",
                snap.size
            );
            record_upload_rejection(
                ctx.store,
                ctx.root_id,
                &rel_path,
                ItemType::File,
                snap.size,
                snap.mtime_ns,
                UploadRejectionReason::FileSizeLimitExceeded,
                "upload_rejected",
                &warn_msg,
            )?;
            Ok(AdoptTransferResult::UploadRejected)
        }
        Err(TransferError::Api(BoxApiError::StorageQuotaExceeded {
            status, message, ..
        })) => {
            let snap = snapshot_single_local_with_inodes(&local_path, &rel_path, ctx.trust_inodes)
                .unwrap_or(local);
            let warn_msg = format!(
                "Cannot upload '{rel_path}': Box storage quota full (HTTP {status}: {message}). Local file kept untouched."
            );
            record_upload_rejection(
                ctx.store,
                ctx.root_id,
                &rel_path,
                ItemType::File,
                snap.size,
                snap.mtime_ns,
                UploadRejectionReason::StorageQuotaExceeded,
                "upload_rejected",
                &warn_msg,
            )?;
            Ok(AdoptTransferResult::UploadRejected)
        }
        Err(TransferError::Api(
            ref api_err @ BoxApiError::Conflict {
                ref conflicts,
                ref message,
                ..
            },
        )) if api_err.is_item_name_in_use() => {
            if let Some(conflict_file) = conflicts
                .iter()
                .find(|c| c.item_type == "file" && !c.id.is_empty())
            {
                if let Ok(remote_entry) = ctx.client.get_file_info(&conflict_file.id).await {
                    if remote_entry.name == local.name && remote_entry.size == Some(local.size) {
                        let hash_path = local_path.clone();
                        let local_sha_opt = tokio::task::spawn_blocking(move || {
                            compute_sha1_hex_sync(&hash_path).ok()
                        })
                        .await
                        .ok()
                        .flatten();
                        let same_content = remote_entry.sha1.as_deref().is_some_and(|r_sha| {
                            local_sha_opt
                                .as_deref()
                                .is_some_and(|l_sha| l_sha.eq_ignore_ascii_case(r_sha))
                        });
                        if same_content {
                            let fresh_local = snapshot_single_local_with_inodes(
                                &local_path,
                                &rel_path,
                                ctx.trust_inodes,
                            )
                            .unwrap_or(local);
                            ctx.store.upsert_tracked_item(&tracked_from_box_entry(
                                ctx.root_id,
                                &remote_entry,
                                &rel_path,
                                Some(&fresh_local),
                                remote_entry.sha1.clone(),
                                Some(&parent_id),
                            ))?;
                            return Ok(AdoptTransferResult::AdoptedIdenticalRace);
                        }
                    }
                }
            }
            let snap = snapshot_single_local_with_inodes(&local_path, &rel_path, ctx.trust_inodes)
                .unwrap_or(local);
            let warn_msg = format!(
                "Cannot upload '{rel_path}': name conflicts on Box (HTTP 409: {message}). Local file kept untouched."
            );
            record_upload_rejection(
                ctx.store,
                ctx.root_id,
                &rel_path,
                ItemType::File,
                snap.size,
                snap.mtime_ns,
                UploadRejectionReason::NameConflict,
                "name_conflict",
                &warn_msg,
            )?;
            Ok(AdoptTransferResult::UploadRejected)
        }
        Err(err) => Err(AdoptionError::Transfer(err)),
    }
}

async fn execute_download_cloud(
    ctx: &AdoptTransferContext<'_>,
    remote: RemoteSnapshotEntry,
) -> Result<AdoptTransferResult, AdoptionError> {
    let target_path = ctx.root_dir.join(&remote.rel_path);
    let dl = download_file_resumable(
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
            replace: ReplacePolicy::OnlySyncedContent,
        },
    )
    .await?;
    ctx.store.upsert_tracked_item(&tracked_from_download(
        ctx.root_id,
        &remote,
        &dl,
        ctx.trust_inodes,
    ))?;
    Ok(AdoptTransferResult::Downloaded)
}

async fn execute_keep_both_transfer(
    ctx: &AdoptTransferContext<'_>,
    cur_local_rel: &str,
    parent_id: &str,
    remote: &RemoteSnapshotEntry,
) -> Result<bool, AdoptionError> {
    let conflict_rel = unique_conflict_rel_path(
        ctx.root_dir,
        ctx.store,
        ctx.root_id,
        &remote.rel_path,
        ctx.policy.effective_date(),
        &ctx.policy.hostname,
    );
    let src_local_path = ctx.root_dir.join(cur_local_rel);
    let conflict_path = ctx.root_dir.join(&conflict_rel);
    if let Some(parent) = conflict_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if src_local_path.exists() {
        rename_with_lock_retry(&src_local_path, &conflict_path)?;
    }

    let target_path = ctx.root_dir.join(&remote.rel_path);
    let dl = download_file_resumable(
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
            replace: ReplacePolicy::OnlySyncedContent,
        },
    )
    .await?;
    ctx.store.upsert_tracked_item(&tracked_from_download(
        ctx.root_id,
        remote,
        &dl,
        ctx.trust_inodes,
    ))?;
    let _ = ctx
        .store
        .delete_rejected_upload(ctx.root_id, &remote.rel_path);

    if !conflict_path.exists() {
        return Ok(false);
    }

    let conflict_mtime_rfc = fs::symlink_metadata(&conflict_path)
        .ok()
        .and_then(|m| crate::transfers::metadata_mtime_ns(&m))
        .and_then(format_mtime_ns_rfc3339);

    let up_res = upload_file_smart(
        ctx.client,
        ctx.store,
        &UploadRequest {
            sync_root_id: ctx.root_id,
            rel_path: &conflict_rel,
            parent_folder_id: parent_id,
            existing_file_id: None,
            if_match_etag: None,
            local_path: &conflict_path,
            content_modified_at: conflict_mtime_rfc.as_deref(),
        },
        ctx.transfer_cfg,
    )
    .await;

    let c_snap =
        snapshot_single_local_with_inodes(&conflict_path, &conflict_rel, ctx.trust_inodes).ok();

    match up_res {
        Ok(up) => {
            let _ = ctx.store.delete_rejected_upload(ctx.root_id, &conflict_rel);
            ctx.store.upsert_tracked_item(&tracked_from_box_entry(
                ctx.root_id,
                &up.entry,
                &conflict_rel,
                c_snap.as_ref(),
                Some(up.file_sha1_hex),
                Some(parent_id),
            ))?;
            Ok(true)
        }
        Err(TransferError::Api(BoxApiError::Forbidden { message, .. })) => {
            let (sz, mt) = c_snap.map(|s| (s.size, s.mtime_ns)).unwrap_or((0, 0));
            record_upload_rejection(
                ctx.store,
                ctx.root_id,
                &conflict_rel,
                ItemType::File,
                sz,
                mt,
                UploadRejectionReason::Forbidden,
                "read_only_preserved",
                &format!(
                    "Saved conflicted copy '{conflict_rel}' locally during adoption, but Box folder is read-only (HTTP 403: {message})"
                ),
            )?;
            Ok(false)
        }
        Err(TransferError::Api(BoxApiError::FileSizeLimitExceeded {
            status, message, ..
        })) => {
            let (sz, mt) = c_snap.map(|s| (s.size, s.mtime_ns)).unwrap_or((0, 0));
            record_upload_rejection(
                ctx.store,
                ctx.root_id,
                &conflict_rel,
                ItemType::File,
                sz,
                mt,
                UploadRejectionReason::FileSizeLimitExceeded,
                "upload_rejected",
                &format!(
                    "Saved conflicted copy '{conflict_rel}' locally, but it exceeds Box file size limit (HTTP {status}: {message})"
                ),
            )?;
            Ok(false)
        }
        Err(TransferError::Api(BoxApiError::StorageQuotaExceeded {
            status, message, ..
        })) => {
            let (sz, mt) = c_snap.map(|s| (s.size, s.mtime_ns)).unwrap_or((0, 0));
            record_upload_rejection(
                ctx.store,
                ctx.root_id,
                &conflict_rel,
                ItemType::File,
                sz,
                mt,
                UploadRejectionReason::StorageQuotaExceeded,
                "upload_rejected",
                &format!(
                    "Saved conflicted copy '{conflict_rel}' locally, but Box storage quota is full (HTTP {status}: {message})"
                ),
            )?;
            Ok(false)
        }
        Err(TransferError::Api(ref api_err @ BoxApiError::Conflict { ref message, .. }))
            if api_err.is_item_name_in_use() =>
        {
            let (sz, mt) = c_snap.map(|s| (s.size, s.mtime_ns)).unwrap_or((0, 0));
            record_upload_rejection(
                ctx.store,
                ctx.root_id,
                &conflict_rel,
                ItemType::File,
                sz,
                mt,
                UploadRejectionReason::NameConflict,
                "name_conflict",
                &format!(
                    "Saved conflicted copy '{conflict_rel}' locally, but name conflicts on Box (HTTP 409: {message})"
                ),
            )?;
            Ok(false)
        }
        Err(err) => Err(AdoptionError::Transfer(err)),
    }
}

#[cfg(test)]
mod defer_io_tests {
    use super::*;

    #[test]
    fn test_should_defer_adopt_transfer_error_defers_single_file_io_and_rejects_fatal() {
        assert!(should_defer_adopt_transfer_error(&AdoptionError::Io(
            io::Error::new(io::ErrorKind::PermissionDenied, "locked file")
        )));
        assert!(should_defer_adopt_transfer_error(&AdoptionError::Io(
            io::Error::new(io::ErrorKind::NotFound, "vanished mid-adoption")
        )));
        assert!(should_defer_adopt_transfer_error(&AdoptionError::Io(
            io::Error::new(io::ErrorKind::AlreadyExists, "sibling clash")
        )));
        // Global/fatal I/O errors must NOT be swallowed silently per file.
        assert!(!should_defer_adopt_transfer_error(&AdoptionError::Io(
            io::Error::new(io::ErrorKind::OutOfMemory, "oom")
        )));
        assert!(!should_defer_adopt_transfer_error(
            &AdoptionError::Cancelled
        ));
    }
}
