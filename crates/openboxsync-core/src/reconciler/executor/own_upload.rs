//! Tells this computer's own unrecorded work apart from other people's changes on Box.

use super::context::{tracked_from_remote_and_local, TransferActionContext, TransferOutcomeKind};
use super::transfer_download::resolve_small_conflict_transfer;
use super::transfer_upload::execute_upload_file_version;
use crate::reconciler::*;

/// Whether what Box holds at `remote` came from this computer: either an upload that was cut off
/// before it was recorded, or the content of the last sync under a newer etag (a rename that was cut
/// off, a new shared link). Uploading over it loses nobody's work.
pub(super) fn is_own_content_on_box(
    store: &StateStore,
    sync_root_id: i64,
    rel_path: &str,
    remote: &RemoteSnapshotEntry,
) -> Result<bool, ReconcileError> {
    let Some(remote_sha1) = remote.sha1.as_deref() else {
        return Ok(false);
    };
    if remote.item_type != ItemType::File || remote.rel_path != rel_path {
        return Ok(false);
    }
    if store.is_unconfirmed_upload(sync_root_id, rel_path, remote_sha1)? {
        return Ok(true);
    }
    Ok(store
        .get_tracked_item_by_box_id(&remote.box_id)?
        .filter(|item| item.rel_path == rel_path)
        .and_then(|item| item.sha1)
        .is_some_and(|last_synced| last_synced.eq_ignore_ascii_case(remote_sha1)))
}

/// Settles an apparent conflict that is only this computer's own earlier work, or returns `None`
/// when someone else changed the file.
pub(super) async fn settle_own_earlier_upload(
    ctx: &TransferActionContext<'_>,
    rel_path: &str,
    remote: &RemoteSnapshotEntry,
) -> Result<Option<TransferOutcomeKind>, ReconcileError> {
    if ctx.root_sync_mode == SyncMode::BackupUploadOnly
        || !is_own_content_on_box(ctx.store, ctx.root_id, rel_path, remote)?
    {
        return Ok(None);
    }
    let local_path = rel_path_to_local_path(ctx.root_dir, rel_path);
    let Ok(local) = snapshot_single_local_with_inodes(&local_path, rel_path, ctx.trust_inodes)
    else {
        return Ok(None);
    };
    if local.item_type != ItemType::File {
        return Ok(None);
    }
    if local.size == remote.size {
        let local_sha1 = compute_sha1_hex_async(&local_path).await?;
        let same_content = remote
            .sha1
            .as_deref()
            .is_some_and(|remote_sha1| remote_sha1.eq_ignore_ascii_case(&local_sha1));
        let unchanged = snapshot_single_local_with_inodes(&local_path, rel_path, ctx.trust_inodes)
            .is_ok_and(|now| now == local);
        if same_content && unchanged {
            ctx.store
                .upsert_tracked_item(&tracked_from_remote_and_local(ctx.root_id, remote, &local))?;
            let _ = ctx.store.delete_rejected_upload(ctx.root_id, rel_path);
            return Ok(Some(TransferOutcomeKind::AdoptedExisting {
                namemap_dirty_parent: None,
            }));
        }
    }
    let outcome = Box::pin(execute_upload_file_version(
        ctx,
        remote.box_id.clone(),
        remote.etag.clone(),
        local,
    ))
    .await?;
    Ok(Some(outcome))
}

/// Decides about a file that was edited here while Box got a newer version of it.
pub(super) async fn settle_edit_on_both_sides(
    ctx: &TransferActionContext<'_>,
    rel_path: &str,
    remote: &RemoteSnapshotEntry,
) -> Result<TransferOutcomeKind, ReconcileError> {
    if let Some(outcome) = settle_own_earlier_upload(ctx, rel_path, remote).await? {
        return Ok(outcome);
    }
    keep_both_versions(ctx, rel_path, remote).await
}

pub(super) async fn keep_both_versions(
    ctx: &TransferActionContext<'_>,
    rel_path: &str,
    remote: &RemoteSnapshotEntry,
) -> Result<TransferOutcomeKind, ReconcileError> {
    let local_path = rel_path_to_local_path(ctx.root_dir, rel_path);
    let local_size = tokio::fs::symlink_metadata(&local_path)
        .await
        .map_or(0, |meta| meta.len());
    if local_size.max(remote.size) >= ctx.policy.large_conflict_threshold_bytes {
        flag_large_conflict(ctx.store, ctx.root_id, rel_path, remote, local_size)?;
        return Ok(TransferOutcomeKind::LargeConflictFlagged);
    }
    let conflict_rel_path =
        format_conflict_rel_path(rel_path, ctx.policy.effective_date(), &ctx.policy.hostname);
    resolve_small_conflict_transfer(ctx, rel_path, &conflict_rel_path, remote).await
}

/// Leaves both versions of a large file as they are until the person chooses one.
pub(super) fn flag_large_conflict(
    store: &StateStore,
    sync_root_id: i64,
    rel_path: &str,
    remote: &RemoteSnapshotEntry,
    local_size: u64,
) -> Result<(), ReconcileError> {
    let existing = store.get_tracked_item_by_box_id(&remote.box_id)?;
    let (parent_box_id, etag, sha1) = existing
        .as_ref()
        .map(|item| {
            (
                item.parent_box_id.clone(),
                item.etag.clone(),
                item.sha1.clone(),
            )
        })
        .unwrap_or_default();
    store.upsert_tracked_item(&TrackedItem {
        box_id: remote.box_id.clone(),
        sync_root_id,
        parent_box_id: remote.parent_box_id.clone().or(parent_box_id),
        item_type: remote.item_type,
        rel_path: rel_path.to_string(),
        name: remote.name.clone(),
        size: remote.size as i64,
        sha1: remote.sha1.clone().or(sha1),
        etag: remote.etag.clone().or(etag),
        remote_modified_at: remote.effective_modified_at().map(str::to_string),
        local_mtime_ns: existing.as_ref().and_then(|item| item.local_mtime_ns),
        local_dev: existing.as_ref().and_then(|item| item.local_dev),
        local_ino: existing.as_ref().and_then(|item| item.local_ino),
        sync_state: SyncState::ConflictPendingUser,
        last_synced_at: existing
            .as_ref()
            .and_then(|item| item.last_synced_at.clone()),
        updated_at: format_utc(Utc::now()),
        remote_name: existing.and_then(|item| item.remote_name),
    })?;
    let _ = store.log_activity(&NewActivityEntry {
        level: ActivityLevel::Warn,
        category: "conflict_pending_user".to_string(),
        sync_root_id: Some(sync_root_id),
        box_id: Some(remote.box_id.clone()),
        rel_path: Some(rel_path.to_string()),
        message: format!(
            "Paused large file conflict (local={local_size} B, remote={} B) for user choice",
            remote.size
        ),
        details_json: None,
    });
    Ok(())
}
