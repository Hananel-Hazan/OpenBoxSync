use super::context::{
    remote_snapshot_from_entry, tracked_from_box_entry, tracked_from_download,
    TransferActionContext, TransferOutcomeKind,
};
use super::error_policy::{
    format_forbidden_upload_reason, log_skipped_transient_upload_error, record_upload_rejection,
};
use super::folder_ops::resolve_transfer_parent_or_skip_vanished;
use super::local_moves::rename_with_lock_retry_async;
use super::namemap_ops::reserved_namemap_conflict_message;
use super::transfer_download::resolve_small_conflict_transfer;
use super::transfer_ops::{notify_local_write_hook, snapshot_from_upload_outcome};
use super::transfer_split::{
    execute_upload_version_for_existing_split, run_split_backup_upload_action,
    ExistingSplitVersionParams, SplitReplaceTarget, SplitUploadParams,
};
use super::transfer_waf::{
    is_box_waf_forbidden_error, retry_reactive_invalid_name_new_file,
    run_waf_gzip_backup_upload_action, WafReplaceTarget, WafUploadParams,
};
use crate::reconciler::planner::parent_rel_of;
use crate::reconciler::*;
use crate::safe_namemap::is_reserved_namemap_filename;
use crate::transfers::upload_file_smart_with_box_name_and_activity_mode;

pub(super) struct UploadRetryInfo<'a> {
    pub(super) parent_id: &'a str,
    pub(super) rel_path: &'a str,
    pub(super) local: LocalSnapshotEntry,
    pub(super) local_path: &'a Path,
    pub(super) mtime_rfc: Option<&'a str>,
    pub(super) split_replace: SplitReplaceTarget<'a>,
    pub(super) action_context: &'a str,
}

struct UploadNewConflictParams<'a> {
    parent_id: String,
    rel_path: String,
    local: LocalSnapshotEntry,
    local_path: &'a Path,
    mtime_rfc: Option<&'a str>,
    code: Option<String>,
    message: String,
    conflicts: Vec<crate::box_api::BoxConflictItem>,
    request_id: Option<String>,
}

pub(super) async fn handle_upload_retry_error(
    ctx: &TransferActionContext<'_>,
    info: UploadRetryInfo<'_>,
    err: TransferError,
) -> Result<TransferOutcomeKind, ReconcileError> {
    let UploadRetryInfo {
        parent_id,
        rel_path,
        local,
        local_path,
        mtime_rfc,
        split_replace,
        action_context,
    } = info;
    match err {
        TransferError::Api(BoxApiError::Forbidden { code, message, .. }) => {
            if ctx.root_sync_mode == SyncMode::BackupUploadOnly
                && ctx.name_policy.is_safe_map()
                && is_box_waf_forbidden_error(code.as_deref(), &message)
            {
                let replace_target = match split_replace {
                    SplitReplaceTarget::OldNormalFile {
                        old_box_id,
                        old_etag,
                    } => WafReplaceTarget::OldNormal {
                        old_box_id,
                        old_etag,
                    },
                    _ => WafReplaceTarget::New,
                };
                return Box::pin(run_waf_gzip_backup_upload_action(
                    ctx,
                    WafUploadParams {
                        parent_id,
                        local: &local,
                        local_path,
                        mtime_rfc,
                        replace_target,
                    },
                ))
                .await;
            }
            let snap = snapshot_single_local_with_inodes(local_path, rel_path, ctx.trust_inodes)
                .unwrap_or(local);
            let detail = format_forbidden_upload_reason(
                code.as_deref(),
                &message,
                "Box folder/file is read-only",
            );
            let warn_msg = format!(
                "Cannot {action_context} '{rel_path}': {detail}. Local file kept untouched."
            );
            record_upload_rejection(
                ctx.store,
                ctx.root_id,
                rel_path,
                ItemType::File,
                snap.size,
                snap.mtime_ns,
                UploadRejectionReason::Forbidden,
                "upload_rejected",
                &warn_msg,
            )?;
            Ok(TransferOutcomeKind::UploadRejected)
        }
        TransferError::Api(BoxApiError::FileSizeLimitExceeded {
            status, message, ..
        }) => {
            if ctx.root_sync_mode == SyncMode::BackupUploadOnly && ctx.oversized_policy.is_split() {
                let reactive_cap = ctx
                    .client
                    .cached_max_upload_size_bytes()
                    .unwrap_or(local.size)
                    .min(local.size.saturating_sub(1).max(1));
                return Box::pin(run_split_backup_upload_action(
                    ctx,
                    SplitUploadParams {
                        parent_id,
                        local: &local,
                        local_path,
                        mtime_rfc,
                        effective_max_upload_size: Some(reactive_cap),
                        replace_target: split_replace,
                    },
                ))
                .await;
            }
            let snap = snapshot_single_local_with_inodes(local_path, rel_path, ctx.trust_inodes)
                .unwrap_or(local);
            let warn_msg = format!(
                "Cannot {action_context} '{rel_path}' ({} bytes): exceeds Box account file size limit (HTTP {status}: {message}). Local file kept untouched.",
                snap.size
            );
            record_upload_rejection(
                ctx.store,
                ctx.root_id,
                rel_path,
                ItemType::File,
                snap.size,
                snap.mtime_ns,
                UploadRejectionReason::FileSizeLimitExceeded,
                "upload_rejected",
                &warn_msg,
            )?;
            Ok(TransferOutcomeKind::UploadRejected)
        }
        TransferError::Api(BoxApiError::StorageQuotaExceeded {
            status, message, ..
        }) => {
            let snap = snapshot_single_local_with_inodes(local_path, rel_path, ctx.trust_inodes)
                .unwrap_or(local);
            let warn_msg = format!(
                "Cannot {action_context} '{rel_path}': Box account storage quota is full (HTTP {status}: {message}). Local file kept untouched."
            );
            record_upload_rejection(
                ctx.store,
                ctx.root_id,
                rel_path,
                ItemType::File,
                snap.size,
                snap.mtime_ns,
                UploadRejectionReason::StorageQuotaExceeded,
                "upload_rejected",
                &warn_msg,
            )?;
            Ok(TransferOutcomeKind::UploadRejected)
        }
        TransferError::Api(BoxApiError::Api {
            status: 400,
            code: Some(ref code),
            ref message,
            ..
        }) if matches!(code.as_str(), "item_name_too_long" | "item_name_invalid") => {
            if ctx.root_sync_mode == SyncMode::BackupUploadOnly
                && ctx.name_policy.is_safe_map()
                && local.remote_name.is_none()
            {
                return Box::pin(retry_reactive_invalid_name_new_file(
                    ctx, parent_id, &local, local_path, mtime_rfc,
                ))
                .await;
            }
            let snap = snapshot_single_local_with_inodes(local_path, rel_path, ctx.trust_inodes)
                .unwrap_or(local);
            let warn_msg = format!(
                "Cannot {action_context} '{rel_path}': Box rejected the file name (HTTP 400 {code}: {message}). Local file kept untouched."
            );
            record_upload_rejection(
                ctx.store,
                ctx.root_id,
                rel_path,
                ItemType::File,
                snap.size,
                snap.mtime_ns,
                UploadRejectionReason::InvalidName,
                "invalid_name",
                &warn_msg,
            )?;
            Ok(TransferOutcomeKind::UploadRejected)
        }
        TransferError::Api(ref api_err @ BoxApiError::Conflict { ref message, .. })
            if api_err.is_item_name_in_use() =>
        {
            let snap = snapshot_single_local_with_inodes(local_path, rel_path, ctx.trust_inodes)
                .unwrap_or(local);
            let warn_msg = format!(
                "Cannot {action_context} '{rel_path}': name conflicts with an existing Box item (HTTP 409: {message}). Local file kept untouched."
            );
            record_upload_rejection(
                ctx.store,
                ctx.root_id,
                rel_path,
                ItemType::File,
                snap.size,
                snap.mtime_ns,
                UploadRejectionReason::NameConflict,
                "name_conflict",
                &warn_msg,
            )?;
            Ok(TransferOutcomeKind::UploadRejected)
        }
        ref err if err.is_skippable_local_source_error() => {
            log_skipped_transient_upload_error(ctx.store, ctx.root_id, rel_path, err);
            Ok(TransferOutcomeKind::SkippedTransientLocal)
        }
        other => Err(ReconcileError::Transfer(other)),
    }
}

async fn handle_upload_new_file_conflict_409(
    ctx: &TransferActionContext<'_>,
    params: UploadNewConflictParams<'_>,
) -> Result<TransferOutcomeKind, ReconcileError> {
    let UploadNewConflictParams {
        parent_id,
        rel_path,
        local,
        local_path,
        mtime_rfc,
        code,
        message,
        conflicts,
        request_id,
    } = params;
    let box_name_override = local
        .remote_name
        .as_deref()
        .filter(|rn| *rn != local.name.as_str());
    let effective_box_name = box_name_override.unwrap_or(&local.name);
    let explicit_name_conflict = code
        .as_deref()
        .is_some_and(|c| c.eq_ignore_ascii_case("item_name_in_use"))
        || !conflicts.is_empty();

    // Check whether an exact-name file raced onto Box vs. a case-only / folder
    // collision. When Box omits `context_info.conflicts` (or returns an empty-body
    // HTTP 409), list `parent_id` once to distinguish a real sibling collision from
    // a transient edge 409 that must be retried rather than quarantined.
    let mut listed_sibling_collision: Option<(String, String)> = None;
    let resolved_remote_file = if let Some(conflict_file) = conflicts
        .iter()
        .find(|c| c.item_type == "file" && !c.id.is_empty())
    {
        Some(ctx.client.get_file_info(&conflict_file.id).await?)
    } else if conflicts.is_empty() {
        if let Ok(items) = ctx.client.list_all_folder_items(&parent_id).await {
            let mut exact_file = None;
            for entry in items {
                let is_active = entry.item_status.as_deref().is_none_or(|s| s == "active");
                if !is_active {
                    continue;
                }
                if entry.item_type == "file" && entry.name == effective_box_name {
                    exact_file = Some(entry);
                    break;
                }
                if listed_sibling_collision.is_none()
                    && entry.name.eq_ignore_ascii_case(effective_box_name)
                {
                    listed_sibling_collision = Some((entry.item_type, entry.name));
                }
            }
            exact_file
        } else {
            None
        }
    } else {
        None
    };

    if let Some(remote_entry) = resolved_remote_file {
        if remote_entry.name == effective_box_name {
            let remote_size = remote_entry.size.unwrap_or(0);
            let same_content = remote_size == local.size
                && match remote_entry.sha1.as_deref() {
                    Some(r_sha) => compute_sha1_hex_async(local_path)
                        .await
                        .ok()
                        .is_some_and(|l_sha| l_sha.eq_ignore_ascii_case(r_sha)),
                    None => false,
                };
            if same_content {
                let _ = ctx.store.delete_rejected_upload(ctx.root_id, &rel_path);
                let mut fresh_local =
                    snapshot_single_local_with_inodes(local_path, &rel_path, ctx.trust_inodes)
                        .unwrap_or_else(|_| local.clone());
                fresh_local.remote_name = local.remote_name.clone();
                let tracked = tracked_from_box_entry(
                    ctx.root_id,
                    &remote_entry,
                    &rel_path,
                    Some(&fresh_local),
                    remote_entry.sha1.clone(),
                    Some(&parent_id),
                );
                let namemap_dirty_parent = tracked
                    .remote_name
                    .is_some()
                    .then(|| (parent_id.clone(), parent_rel_of(&rel_path).to_string()));
                ctx.store.upsert_tracked_item(&tracked)?;
                return Ok(TransferOutcomeKind::AdoptedExisting {
                    namemap_dirty_parent,
                });
            }

            if ctx.root_sync_mode == SyncMode::BackupUploadOnly {
                let retry_res = upload_file_smart_with_box_name_and_activity_mode(
                    ctx.client,
                    ctx.store,
                    Some(ctx.store),
                    &UploadRequest {
                        sync_root_id: ctx.root_id,
                        rel_path: &rel_path,
                        parent_folder_id: &parent_id,
                        existing_file_id: Some(&remote_entry.id),
                        if_match_etag: remote_entry.etag.as_deref(),
                        local_path,
                        content_modified_at: mtime_rfc,
                    },
                    box_name_override,
                    ctx.transfer_config,
                    true,
                )
                .await;
                return match retry_res {
                    Ok((up, _)) => {
                        let _ = ctx.store.delete_rejected_upload(ctx.root_id, &rel_path);
                        let uploaded_snap =
                            snapshot_from_upload_outcome(&up, &local, ctx.trust_inodes);
                        let tracked = tracked_from_box_entry(
                            ctx.root_id,
                            &up.entry,
                            &rel_path,
                            Some(&uploaded_snap),
                            Some(up.file_sha1_hex),
                            Some(&parent_id),
                        );
                        let namemap_dirty_parent = tracked
                            .remote_name
                            .is_some()
                            .then(|| (parent_id.clone(), parent_rel_of(&rel_path).to_string()));
                        ctx.store.upsert_tracked_item(&tracked)?;
                        Ok(TransferOutcomeKind::Uploaded {
                            namemap_dirty_parent,
                        })
                    }
                    Err(err) => {
                        handle_upload_retry_error(
                            ctx,
                            UploadRetryInfo {
                                parent_id: &parent_id,
                                rel_path: &rel_path,
                                local,
                                local_path,
                                mtime_rfc,
                                split_replace: SplitReplaceTarget::OldNormalFile {
                                    old_box_id: &remote_entry.id,
                                    old_etag: remote_entry.etag.as_deref(),
                                },
                                action_context: "upload new version of",
                            },
                            err,
                        )
                        .await
                    }
                };
            }

            let max_size = local.size.max(remote_size);
            if max_size >= ctx.policy.large_conflict_threshold_bytes {
                let item = TrackedItem {
                    box_id: remote_entry.id.clone(),
                    sync_root_id: ctx.root_id,
                    parent_box_id: remote_entry
                        .parent
                        .as_ref()
                        .map(|p| p.id.clone())
                        .or_else(|| Some(parent_id.clone())),
                    item_type: ItemType::File,
                    rel_path: rel_path.clone(),
                    name: remote_entry.name.clone(),
                    size: remote_size as i64,
                    sha1: remote_entry.sha1.clone(),
                    etag: remote_entry.etag.clone(),
                    remote_modified_at: remote_entry.effective_modified_at().map(str::to_string),
                    local_mtime_ns: Some(local.mtime_ns),
                    local_dev: local.dev,
                    local_ino: local.ino,
                    sync_state: SyncState::ConflictPendingUser,
                    last_synced_at: None,
                    updated_at: format_utc(Utc::now()),
                    remote_name: None,
                };
                ctx.store.upsert_tracked_item(&item)?;
                return Ok(TransferOutcomeKind::LargeConflictFlagged);
            }

            let conflict_rel = format_conflict_rel_path(
                &rel_path,
                ctx.policy.effective_date(),
                &ctx.policy.hostname,
            );
            let remote_snap = remote_snapshot_from_entry(
                &remote_entry,
                &rel_path,
                remote_size,
                remote_entry.sha1.clone(),
            );
            let uploaded_copy =
                resolve_small_conflict_transfer(ctx, &rel_path, &conflict_rel, &remote_snap)
                    .await?;
            return Ok(TransferOutcomeKind::SmallConflictResolved { uploaded_copy });
        }
    }

    if !explicit_name_conflict && listed_sibling_collision.is_none() {
        tracing::warn!(
            root_id = ctx.root_id,
            rel_path = %rel_path,
            parent_id = %parent_id,
            message = %message,
            "Box returned HTTP 409 without item_name_in_use or conflicting sibling; treating as retryable error"
        );
        return Err(ReconcileError::Transfer(TransferError::Api(
            BoxApiError::Conflict {
                code,
                message,
                conflicts,
                request_id,
            },
        )));
    }

    let snap =
        snapshot_single_local_with_inodes(local_path, &rel_path, ctx.trust_inodes).unwrap_or(local);
    let warn_msg = if let Some((sib_type, sib_name)) = listed_sibling_collision {
        format!(
            "Cannot upload '{rel_path}': name conflicts with existing Box {sib_type} '{sib_name}' (HTTP 409: {message}). Rename the local file to sync."
        )
    } else {
        format!(
            "Cannot upload '{rel_path}': name conflicts with an existing Box item (HTTP 409: {message}). Rename the local file to sync."
        )
    };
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
    Ok(TransferOutcomeKind::UploadRejected)
}

pub(super) async fn execute_upload_new_file(
    ctx: &TransferActionContext<'_>,
    local: LocalSnapshotEntry,
) -> Result<TransferOutcomeKind, ReconcileError> {
    let rel_path = local.rel_path.clone();
    if ctx.root_sync_mode == SyncMode::BackupUploadOnly
        && ctx.guard_reserved_namemap
        && is_reserved_namemap_filename(&local.name)
    {
        let warn_msg = reserved_namemap_conflict_message(&rel_path);
        record_upload_rejection(
            ctx.store,
            ctx.root_id,
            &rel_path,
            ItemType::File,
            local.size,
            local.mtime_ns,
            UploadRejectionReason::NameConflict,
            "name_conflict",
            &warn_msg,
        )?;
        return Ok(TransferOutcomeKind::UploadRejected);
    }
    let Some(parent_id) = resolve_transfer_parent_or_skip_vanished(
        ctx.store,
        ctx.root_id,
        ctx.root_box_folder_id,
        ctx.root_dir,
        ctx.folder_id_map,
        &rel_path,
    )?
    else {
        return Ok(TransferOutcomeKind::SkippedTransientLocal);
    };
    let local_path = rel_path_to_local_path(ctx.root_dir, &rel_path);
    let mtime_rfc = format_mtime_ns_rfc3339(local.mtime_ns);
    let box_name_override = local
        .remote_name
        .as_deref()
        .filter(|rn| *rn != local.name.as_str());
    if ctx.root_sync_mode == SyncMode::BackupUploadOnly
        && ctx.oversized_policy.is_split()
        && ctx
            .client
            .cached_max_upload_size_bytes()
            .is_some_and(|cap| local.size > cap)
    {
        return Box::pin(run_split_backup_upload_action(
            ctx,
            SplitUploadParams {
                parent_id: &parent_id,
                local: &local,
                local_path: &local_path,
                mtime_rfc: mtime_rfc.as_deref(),
                effective_max_upload_size: ctx.client.cached_max_upload_size_bytes(),
                replace_target: SplitReplaceTarget::None,
            },
        ))
        .await;
    }
    let req = UploadRequest {
        sync_root_id: ctx.root_id,
        rel_path: &rel_path,
        parent_folder_id: &parent_id,
        existing_file_id: None,
        if_match_etag: None,
        local_path: &local_path,
        content_modified_at: mtime_rfc.as_deref(),
    };
    let res = if let Some(override_name) = box_name_override {
        upload_file_smart_with_box_name_and_activity_mode(
            ctx.client,
            ctx.store,
            Some(ctx.store),
            &req,
            Some(override_name),
            ctx.transfer_config,
            false,
        )
        .await
    } else {
        upload_file_smart_with_activity_mode(
            ctx.client,
            ctx.store,
            Some(ctx.store),
            &req,
            ctx.transfer_config,
            false,
        )
        .await
    };

    match res {
        Ok((up, activity)) => {
            if ctx.root_sync_mode == SyncMode::BackupUploadOnly
                && ctx
                    .store
                    .has_split_backups_for_root(ctx.root_id)
                    .unwrap_or(false)
            {
                if let Ok(Some(stale_split)) = ctx
                    .store
                    .get_split_backup_by_rel_path(ctx.root_id, &rel_path)
                {
                    if stale_split.split_folder_box_id != up.entry.id {
                        let _ = ctx
                            .client
                            .delete_folder(&stale_split.split_folder_box_id, true, None)
                            .await;
                        let _ = ctx
                            .store
                            .delete_split_backup_by_rel_path(ctx.root_id, &rel_path);
                    }
                }
            }
            let uploaded_snap = snapshot_from_upload_outcome(&up, &local, ctx.trust_inodes);
            let tracked = tracked_from_box_entry(
                ctx.root_id,
                &up.entry,
                &rel_path,
                Some(&uploaded_snap),
                Some(up.file_sha1_hex),
                Some(&parent_id),
            );
            let namemap_dirty_parent = tracked
                .remote_name
                .is_some()
                .then(|| (parent_id.clone(), parent_rel_of(&rel_path).to_string()));
            let clear_rejected_rel = ctx
                .existing_rejected_file_rels
                .contains(&rel_path)
                .then_some(rel_path);
            Ok(TransferOutcomeKind::UploadedBatched {
                tracked: Box::new(tracked),
                activity: Box::new(activity),
                clear_rejected_rel,
                namemap_dirty_parent,
            })
        }
        Err(TransferError::Api(BoxApiError::Forbidden { code, message, .. })) => {
            if ctx.root_sync_mode == SyncMode::BackupUploadOnly
                && ctx.name_policy.is_safe_map()
                && is_box_waf_forbidden_error(code.as_deref(), &message)
            {
                return Box::pin(run_waf_gzip_backup_upload_action(
                    ctx,
                    WafUploadParams {
                        parent_id: &parent_id,
                        local: &local,
                        local_path: &local_path,
                        mtime_rfc: mtime_rfc.as_deref(),
                        replace_target: WafReplaceTarget::New,
                    },
                ))
                .await;
            }
            let snap = snapshot_single_local_with_inodes(&local_path, &rel_path, ctx.trust_inodes)
                .unwrap_or(local);
            let detail = format_forbidden_upload_reason(
                code.as_deref(),
                &message,
                "Box folder is read-only",
            );
            let warn_msg =
                format!("Cannot upload '{rel_path}': {detail}. Local file kept untouched.");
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
            Ok(TransferOutcomeKind::UploadRejected)
        }
        Err(TransferError::Api(BoxApiError::FileSizeLimitExceeded {
            status, message, ..
        })) => {
            if ctx.root_sync_mode == SyncMode::BackupUploadOnly && ctx.oversized_policy.is_split() {
                let reactive_cap = ctx
                    .client
                    .cached_max_upload_size_bytes()
                    .unwrap_or(local.size)
                    .min(local.size.saturating_sub(1).max(1));
                return Box::pin(run_split_backup_upload_action(
                    ctx,
                    SplitUploadParams {
                        parent_id: &parent_id,
                        local: &local,
                        local_path: &local_path,
                        mtime_rfc: mtime_rfc.as_deref(),
                        effective_max_upload_size: Some(reactive_cap),
                        replace_target: SplitReplaceTarget::None,
                    },
                ))
                .await;
            }
            let snap = snapshot_single_local_with_inodes(&local_path, &rel_path, ctx.trust_inodes)
                .unwrap_or(local);
            let warn_msg = format!(
                "Cannot upload '{rel_path}' ({} bytes): exceeds Box account file size limit (HTTP {status}: {message}). Local file kept untouched.",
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
            Ok(TransferOutcomeKind::UploadRejected)
        }
        Err(TransferError::Api(BoxApiError::StorageQuotaExceeded {
            status, message, ..
        })) => {
            let snap = snapshot_single_local_with_inodes(&local_path, &rel_path, ctx.trust_inodes)
                .unwrap_or(local);
            let warn_msg = format!(
                "Cannot upload '{rel_path}': Box account storage quota is full (HTTP {status}: {message}). Local file kept untouched."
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
            Ok(TransferOutcomeKind::UploadRejected)
        }
        Err(TransferError::Api(BoxApiError::Conflict {
            code,
            message,
            conflicts,
            request_id,
        })) => {
            handle_upload_new_file_conflict_409(
                ctx,
                UploadNewConflictParams {
                    parent_id,
                    rel_path,
                    local,
                    local_path: &local_path,
                    mtime_rfc: mtime_rfc.as_deref(),
                    code,
                    message,
                    conflicts,
                    request_id,
                },
            )
            .await
        }
        Err(TransferError::Api(BoxApiError::Api {
            status: 400,
            code: Some(ref code),
            ref message,
            ..
        })) if matches!(code.as_str(), "item_name_too_long" | "item_name_invalid") => {
            if ctx.root_sync_mode == SyncMode::BackupUploadOnly
                && ctx.name_policy.is_safe_map()
                && box_name_override.is_none()
            {
                return Box::pin(retry_reactive_invalid_name_new_file(
                    ctx,
                    &parent_id,
                    &local,
                    &local_path,
                    mtime_rfc.as_deref(),
                ))
                .await;
            }
            let snap = snapshot_single_local_with_inodes(&local_path, &rel_path, ctx.trust_inodes)
                .unwrap_or(local);
            let warn_msg = format!(
                "Cannot upload '{rel_path}': Box rejected the file name (HTTP 400 {code}: {message}). Rename the local file to sync."
            );
            record_upload_rejection(
                ctx.store,
                ctx.root_id,
                &rel_path,
                ItemType::File,
                snap.size,
                snap.mtime_ns,
                UploadRejectionReason::InvalidName,
                "invalid_name",
                &warn_msg,
            )?;
            Ok(TransferOutcomeKind::UploadRejected)
        }
        Err(ref err) if err.is_skippable_local_source_error() => {
            log_skipped_transient_upload_error(ctx.store, ctx.root_id, &rel_path, err);
            Ok(TransferOutcomeKind::SkippedTransientLocal)
        }
        Err(err) => Err(ReconcileError::Transfer(err)),
    }
}

struct UploadVersionErrorContext<'a> {
    box_id: String,
    parent_id: String,
    rel_path: String,
    local: LocalSnapshotEntry,
    local_path: &'a Path,
    mtime_rfc: Option<&'a str>,
    box_name_override: Option<&'a str>,
}

async fn handle_upload_version_not_found_404(
    ctx: &TransferActionContext<'_>,
    err_ctx: UploadVersionErrorContext<'_>,
) -> Result<TransferOutcomeKind, ReconcileError> {
    let UploadVersionErrorContext {
        box_id,
        parent_id,
        rel_path,
        local,
        local_path,
        mtime_rfc,
        box_name_override,
    } = err_ctx;
    // Remote file was deleted/trashed on Box before our version upload landed:
    // untrack the vanished Box ID and re-upload cleanly as a fresh file.
    let _ = ctx.store.delete_tracked_item(&box_id)?;
    let fresh_res = upload_file_smart_with_box_name_and_activity_mode(
        ctx.client,
        ctx.store,
        Some(ctx.store),
        &UploadRequest {
            sync_root_id: ctx.root_id,
            rel_path: &rel_path,
            parent_folder_id: &parent_id,
            existing_file_id: None,
            if_match_etag: None,
            local_path,
            content_modified_at: mtime_rfc,
        },
        box_name_override,
        ctx.transfer_config,
        true,
    )
    .await;
    match fresh_res {
        Ok((up, _)) => {
            let _ = ctx.store.delete_rejected_upload(ctx.root_id, &rel_path);
            let uploaded_snap = snapshot_from_upload_outcome(&up, &local, ctx.trust_inodes);
            let tracked = tracked_from_box_entry(
                ctx.root_id,
                &up.entry,
                &rel_path,
                Some(&uploaded_snap),
                Some(up.file_sha1_hex),
                Some(&parent_id),
            );
            let namemap_dirty_parent = tracked
                .remote_name
                .is_some()
                .then(|| (parent_id.clone(), parent_rel_of(&rel_path).to_string()));
            ctx.store.upsert_tracked_item(&tracked)?;
            Ok(TransferOutcomeKind::Uploaded {
                namemap_dirty_parent,
            })
        }
        Err(err) => {
            handle_upload_retry_error(
                ctx,
                UploadRetryInfo {
                    parent_id: &parent_id,
                    rel_path: &rel_path,
                    local,
                    local_path,
                    mtime_rfc,
                    split_replace: SplitReplaceTarget::None,
                    action_context: "re-upload after remote deletion",
                },
                err,
            )
            .await
        }
    }
}

async fn handle_upload_version_forbidden_403(
    ctx: &TransferActionContext<'_>,
    err_ctx: UploadVersionErrorContext<'_>,
    old_etag: Option<&str>,
    code: Option<String>,
    message: String,
) -> Result<TransferOutcomeKind, ReconcileError> {
    let UploadVersionErrorContext {
        box_id,
        parent_id,
        rel_path,
        local,
        local_path,
        mtime_rfc,
        ..
    } = err_ctx;
    if ctx.root_sync_mode == SyncMode::BackupUploadOnly {
        if ctx.name_policy.is_safe_map() && is_box_waf_forbidden_error(code.as_deref(), &message) {
            return Box::pin(run_waf_gzip_backup_upload_action(
                ctx,
                WafUploadParams {
                    parent_id: &parent_id,
                    local: &local,
                    local_path,
                    mtime_rfc,
                    replace_target: WafReplaceTarget::OldNormal {
                        old_box_id: &box_id,
                        old_etag,
                    },
                },
            ))
            .await;
        }
        let snap = snapshot_single_local_with_inodes(local_path, &rel_path, ctx.trust_inodes)
            .unwrap_or(local);
        let detail =
            format_forbidden_upload_reason(code.as_deref(), &message, "Box file is read-only");
        let warn_msg = format!(
            "Cannot upload new version of '{rel_path}': {detail}. Local backup file kept untouched."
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
        return Ok(TransferOutcomeKind::UploadRejected);
    }
    // Non-destructive 403 read-only preservation:
    // 1. Fetch authoritative Box metadata first so local_path isn't moved unless Box is reachable.
    // 2. Rename locally edited file -> `<stem> (read-only local copy YYYY-MM-DD <host>).<ext>`
    //    and record a Forbidden upload rejection on the saved copy so future scans do not try
    //    to upload it back into the read-only folder.
    // 3. Re-download Box's authoritative version to `local_path` and mark tracked item Synced.
    let remote_entry = ctx.client.get_file_info(&box_id).await?;
    let readonly_rel = unique_readonly_copy_rel_path(
        ctx.root_dir,
        &rel_path,
        ctx.policy.effective_date(),
        &ctx.policy.hostname,
    );
    notify_local_write_hook(
        ctx.local_write_hook,
        ctx.root_id,
        &rel_path,
        Duration::from_secs(120),
    );
    notify_local_write_hook(
        ctx.local_write_hook,
        ctx.root_id,
        &readonly_rel,
        Duration::from_millis(800),
    );
    let readonly_path = rel_path_to_local_path(ctx.root_dir, &readonly_rel);
    if local_path.exists() {
        if let Some(parent) = readonly_path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        rename_with_lock_retry_async(local_path, &readonly_path).await?;
        if let Ok(ro_snap) =
            snapshot_single_local_with_inodes(&readonly_path, &readonly_rel, ctx.trust_inodes)
        {
            ctx.store.upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: ctx.root_id,
                rel_path: readonly_rel.clone(),
                item_type: ItemType::File,
                size: ro_snap.size,
                mtime_ns: ro_snap.mtime_ns,
                reason: UploadRejectionReason::Forbidden,
                message: format!(
                    "Saved local edits from read-only Box file '{rel_path}' (HTTP 403: {message})"
                ),
            })?;
        }
    }

    let dl = download_file_resumable(
        ctx.client,
        ctx.store,
        &DownloadRequest {
            sync_root_id: ctx.root_id,
            box_file_id: &box_id,
            rel_path: &rel_path,
            target_path: local_path,
            expected_etag: remote_entry.etag.as_deref(),
            expected_sha1: remote_entry.sha1.as_deref(),
            expected_size: remote_entry.size,
            content_modified_at: remote_entry.effective_modified_at(),
        },
    )
    .await?;
    notify_local_write_hook(
        ctx.local_write_hook,
        ctx.root_id,
        &rel_path,
        Duration::from_millis(800),
    );
    let remote_snap =
        remote_snapshot_from_entry(&remote_entry, &rel_path, dl.size, Some(dl.sha1_hex.clone()));
    ctx.store.upsert_tracked_item(&tracked_from_download(
        ctx.root_id,
        &remote_snap,
        &dl,
        ctx.trust_inodes,
    ))?;
    let _ = ctx.store.delete_rejected_upload(ctx.root_id, &rel_path);

    let _ = ctx.store.log_activity(&NewActivityEntry {
        level: ActivityLevel::Warn,
        category: "read_only_preserved".to_string(),
        sync_root_id: Some(ctx.root_id),
        box_id: Some(box_id),
        rel_path: Some(rel_path.clone()),
        message: format!(
            "Box file '{rel_path}' is read-only (HTTP 403: {message}); saved local edits as '{readonly_rel}' and restored Box's version"
        ),
        details_json: None,
    });
    Ok(TransferOutcomeKind::ReadOnlyPreserved)
}

async fn handle_upload_version_precondition_412(
    ctx: &TransferActionContext<'_>,
    err_ctx: UploadVersionErrorContext<'_>,
) -> Result<TransferOutcomeKind, ReconcileError> {
    let UploadVersionErrorContext {
        box_id,
        parent_id,
        rel_path,
        local,
        local_path,
        mtime_rfc,
        box_name_override,
    } = err_ctx;
    // Remote etag raced with our upload: split by 500 MB conflict policy
    // (or overwrite cleanly with authoritative local version in BackupUploadOnly mode).
    let remote_entry = ctx.client.get_file_info(&box_id).await?;
    if ctx.root_sync_mode == SyncMode::BackupUploadOnly {
        let retry_res = upload_file_smart_with_box_name_and_activity_mode(
            ctx.client,
            ctx.store,
            Some(ctx.store),
            &UploadRequest {
                sync_root_id: ctx.root_id,
                rel_path: &rel_path,
                parent_folder_id: &parent_id,
                existing_file_id: Some(&box_id),
                if_match_etag: remote_entry.etag.as_deref(),
                local_path,
                content_modified_at: mtime_rfc,
            },
            box_name_override,
            ctx.transfer_config,
            true,
        )
        .await;
        return match retry_res {
            Ok((up, _)) => {
                let _ = ctx.store.delete_rejected_upload(ctx.root_id, &rel_path);
                let uploaded_snap = snapshot_from_upload_outcome(&up, &local, ctx.trust_inodes);
                let tracked = tracked_from_box_entry(
                    ctx.root_id,
                    &up.entry,
                    &rel_path,
                    Some(&uploaded_snap),
                    Some(up.file_sha1_hex),
                    Some(&parent_id),
                );
                let namemap_dirty_parent = tracked
                    .remote_name
                    .is_some()
                    .then(|| (parent_id.clone(), parent_rel_of(&rel_path).to_string()));
                ctx.store.upsert_tracked_item(&tracked)?;
                Ok(TransferOutcomeKind::Uploaded {
                    namemap_dirty_parent,
                })
            }
            Err(err) => {
                handle_upload_retry_error(
                    ctx,
                    UploadRetryInfo {
                        parent_id: &parent_id,
                        rel_path: &rel_path,
                        local,
                        local_path,
                        mtime_rfc,
                        split_replace: SplitReplaceTarget::OldNormalFile {
                            old_box_id: &box_id,
                            old_etag: remote_entry.etag.as_deref(),
                        },
                        action_context: "upload new version of",
                    },
                    err,
                )
                .await
            }
        };
    }
    let remote_size = remote_entry.size.unwrap_or(0);
    let max_size = local.size.max(remote_size);
    if max_size >= ctx.policy.large_conflict_threshold_bytes {
        let item = TrackedItem {
            box_id: box_id.clone(),
            sync_root_id: ctx.root_id,
            parent_box_id: remote_entry.parent.as_ref().map(|p| p.id.clone()),
            item_type: ItemType::File,
            rel_path: rel_path.clone(),
            name: remote_entry.name.clone(),
            size: remote_size as i64,
            sha1: remote_entry.sha1.clone(),
            etag: remote_entry.etag.clone(),
            remote_modified_at: remote_entry.effective_modified_at().map(str::to_string),
            local_mtime_ns: Some(local.mtime_ns),
            local_dev: local.dev,
            local_ino: local.ino,
            sync_state: SyncState::ConflictPendingUser,
            last_synced_at: None,
            updated_at: format_utc(Utc::now()),
            remote_name: None,
        };
        ctx.store.upsert_tracked_item(&item)?;
        Ok(TransferOutcomeKind::LargeConflictFlagged)
    } else {
        let conflict_rel =
            format_conflict_rel_path(&rel_path, ctx.policy.effective_date(), &ctx.policy.hostname);
        let remote_snap = remote_snapshot_from_entry(
            &remote_entry,
            &rel_path,
            remote_size,
            remote_entry.sha1.clone(),
        );
        let uploaded_copy =
            resolve_small_conflict_transfer(ctx, &rel_path, &conflict_rel, &remote_snap).await?;
        Ok(TransferOutcomeKind::SmallConflictResolved { uploaded_copy })
    }
}

pub(super) async fn execute_upload_file_version(
    ctx: &TransferActionContext<'_>,
    box_id: String,
    etag: Option<String>,
    mut local: LocalSnapshotEntry,
) -> Result<TransferOutcomeKind, ReconcileError> {
    let rel_path = local.rel_path.clone();
    if ctx.root_sync_mode == SyncMode::BackupUploadOnly
        && ctx.guard_reserved_namemap
        && is_reserved_namemap_filename(&local.name)
    {
        let warn_msg = reserved_namemap_conflict_message(&rel_path);
        record_upload_rejection(
            ctx.store,
            ctx.root_id,
            &rel_path,
            ItemType::File,
            local.size,
            local.mtime_ns,
            UploadRejectionReason::NameConflict,
            "name_conflict",
            &warn_msg,
        )?;
        return Ok(TransferOutcomeKind::UploadRejected);
    }
    let Some(parent_id) = resolve_transfer_parent_or_skip_vanished(
        ctx.store,
        ctx.root_id,
        ctx.root_box_folder_id,
        ctx.root_dir,
        ctx.folder_id_map,
        &rel_path,
    )?
    else {
        return Ok(TransferOutcomeKind::SkippedTransientLocal);
    };
    if ctx.root_sync_mode == SyncMode::BackupUploadOnly
        && (ctx.name_policy.is_safe_map()
            || ctx
                .store
                .has_mapped_names_for_root(ctx.root_id)
                .unwrap_or(false))
    {
        let db_remote_name = ctx
            .store
            .get_tracked_item_by_box_id(&box_id)?
            .and_then(|t| t.remote_name);
        local.remote_name = db_remote_name.or(local.remote_name);
    }
    let box_name_override = local
        .remote_name
        .as_deref()
        .filter(|rn| *rn != local.name.as_str());
    let effective_box_name = box_name_override.unwrap_or(&local.name);
    let local_path = rel_path_to_local_path(ctx.root_dir, &rel_path);
    let mtime_rfc = format_mtime_ns_rfc3339(local.mtime_ns);
    let existing_split = if ctx.root_sync_mode == SyncMode::BackupUploadOnly
        && ctx
            .store
            .has_split_backups_for_root(ctx.root_id)
            .unwrap_or(false)
    {
        ctx.store.get_split_backup_by_folder_id(&box_id)?
    } else {
        None
    };

    // Subcase A: editing a previously split-backed-up file.
    if existing_split.is_some() {
        let override_owned = box_name_override.map(str::to_string);
        let eff_owned = effective_box_name.to_string();
        return execute_upload_version_for_existing_split(
            ctx,
            ExistingSplitVersionParams {
                box_id,
                parent_id,
                rel_path,
                local,
                local_path: &local_path,
                mtime_rfc: mtime_rfc.as_deref(),
                box_name_override: override_owned.as_deref(),
                effective_box_name: &eff_owned,
            },
        )
        .await;
    }

    // Subcase A2: editing an already gzip-wrapped WAF backup file — always upload a new gzipped
    // version to the existing `.obs-waf-*.gz` Box file even if `SafeMap` was later toggled off so
    // raw plaintext is never written under a `.gz` Box filename.
    if ctx.root_sync_mode == SyncMode::BackupUploadOnly
        && ctx
            .store
            .has_wrapped_backups_for_root(ctx.root_id)
            .unwrap_or(false)
        && ctx.store.get_wrapped_backup_by_box_id(&box_id)?.is_some()
    {
        let eff_owned = effective_box_name.to_string();
        return Box::pin(run_waf_gzip_backup_upload_action(
            ctx,
            WafUploadParams {
                parent_id: &parent_id,
                local: &local,
                local_path: &local_path,
                mtime_rfc: mtime_rfc.as_deref(),
                replace_target: WafReplaceTarget::ExistingWrapped {
                    box_id: &box_id,
                    etag: etag.as_deref(),
                    remote_name: &eff_owned,
                },
            },
        ))
        .await;
    }

    // Subcase B (proactive): previously normal file grew past Box's cached single-file limit.
    if ctx.root_sync_mode == SyncMode::BackupUploadOnly
        && ctx.oversized_policy.is_split()
        && ctx
            .client
            .cached_max_upload_size_bytes()
            .is_some_and(|cap| local.size > cap)
    {
        return Box::pin(run_split_backup_upload_action(
            ctx,
            SplitUploadParams {
                parent_id: &parent_id,
                local: &local,
                local_path: &local_path,
                mtime_rfc: mtime_rfc.as_deref(),
                effective_max_upload_size: ctx.client.cached_max_upload_size_bytes(),
                replace_target: SplitReplaceTarget::OldNormalFile {
                    old_box_id: &box_id,
                    old_etag: etag.as_deref(),
                },
            },
        ))
        .await;
    }

    let res = upload_file_smart_with_box_name_and_activity_mode(
        ctx.client,
        ctx.store,
        Some(ctx.store),
        &UploadRequest {
            sync_root_id: ctx.root_id,
            rel_path: &rel_path,
            parent_folder_id: &parent_id,
            existing_file_id: Some(&box_id),
            if_match_etag: etag.as_deref(),
            local_path: &local_path,
            content_modified_at: mtime_rfc.as_deref(),
        },
        box_name_override,
        ctx.transfer_config,
        false,
    )
    .await;

    match res {
        Ok((up, activity)) => {
            if ctx.root_sync_mode == SyncMode::BackupUploadOnly
                && ctx
                    .store
                    .has_split_backups_for_root(ctx.root_id)
                    .unwrap_or(false)
            {
                if let Ok(Some(stale_split)) = ctx
                    .store
                    .get_split_backup_by_rel_path(ctx.root_id, &rel_path)
                {
                    if stale_split.split_folder_box_id != up.entry.id {
                        let _ = ctx
                            .client
                            .delete_folder(&stale_split.split_folder_box_id, true, None)
                            .await;
                        let _ = ctx
                            .store
                            .delete_split_backup_by_rel_path(ctx.root_id, &rel_path);
                    }
                }
            }
            let uploaded_snap = snapshot_from_upload_outcome(&up, &local, ctx.trust_inodes);
            let tracked = tracked_from_box_entry(
                ctx.root_id,
                &up.entry,
                &rel_path,
                Some(&uploaded_snap),
                Some(up.file_sha1_hex),
                Some(&parent_id),
            );
            let clear_rejected_rel = ctx
                .existing_rejected_file_rels
                .contains(&rel_path)
                .then_some(rel_path);
            Ok(TransferOutcomeKind::UploadedBatched {
                tracked: Box::new(tracked),
                activity: Box::new(activity),
                clear_rejected_rel,
                namemap_dirty_parent: None,
            })
        }
        Err(TransferError::Api(BoxApiError::NotFound(_))) => {
            let override_owned = box_name_override.map(str::to_string);
            handle_upload_version_not_found_404(
                ctx,
                UploadVersionErrorContext {
                    box_id,
                    parent_id,
                    rel_path,
                    local,
                    local_path: &local_path,
                    mtime_rfc: mtime_rfc.as_deref(),
                    box_name_override: override_owned.as_deref(),
                },
            )
            .await
        }
        Err(TransferError::Api(BoxApiError::Forbidden { code, message, .. })) => {
            handle_upload_version_forbidden_403(
                ctx,
                UploadVersionErrorContext {
                    box_id,
                    parent_id,
                    rel_path,
                    local,
                    local_path: &local_path,
                    mtime_rfc: mtime_rfc.as_deref(),
                    box_name_override: None,
                },
                etag.as_deref(),
                code,
                message,
            )
            .await
        }
        Err(TransferError::Api(BoxApiError::FileSizeLimitExceeded {
            status, message, ..
        })) => {
            if ctx.root_sync_mode == SyncMode::BackupUploadOnly && ctx.oversized_policy.is_split() {
                let reactive_cap = ctx
                    .client
                    .cached_max_upload_size_bytes()
                    .unwrap_or(local.size)
                    .min(local.size.saturating_sub(1).max(1));
                return Box::pin(run_split_backup_upload_action(
                    ctx,
                    SplitUploadParams {
                        parent_id: &parent_id,
                        local: &local,
                        local_path: &local_path,
                        mtime_rfc: mtime_rfc.as_deref(),
                        effective_max_upload_size: Some(reactive_cap),
                        replace_target: SplitReplaceTarget::OldNormalFile {
                            old_box_id: &box_id,
                            old_etag: etag.as_deref(),
                        },
                    },
                ))
                .await;
            }
            let snap = snapshot_single_local_with_inodes(&local_path, &rel_path, ctx.trust_inodes)
                .unwrap_or(local);
            let warn_msg = format!(
                "Cannot upload new version of '{rel_path}' ({} bytes): exceeds Box account file size limit (HTTP {status}: {message}). Local edits kept untouched.",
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
            Ok(TransferOutcomeKind::UploadRejected)
        }
        Err(TransferError::Api(BoxApiError::StorageQuotaExceeded {
            status, message, ..
        })) => {
            let snap = snapshot_single_local_with_inodes(&local_path, &rel_path, ctx.trust_inodes)
                .unwrap_or(local);
            let warn_msg = format!(
                "Cannot upload new version of '{rel_path}': Box account storage quota is full (HTTP {status}: {message}). Local edits kept untouched."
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
            Ok(TransferOutcomeKind::UploadRejected)
        }
        Err(TransferError::Api(BoxApiError::Api {
            status: 400,
            code: Some(ref code),
            ref message,
            ..
        })) if matches!(code.as_str(), "item_name_too_long" | "item_name_invalid") => {
            let snap = snapshot_single_local_with_inodes(&local_path, &rel_path, ctx.trust_inodes)
                .unwrap_or(local);
            let warn_msg = format!(
                "Cannot upload new version of '{rel_path}': Box rejected the file name (HTTP 400 {code}: {message}). Local edits kept untouched."
            );
            record_upload_rejection(
                ctx.store,
                ctx.root_id,
                &rel_path,
                ItemType::File,
                snap.size,
                snap.mtime_ns,
                UploadRejectionReason::InvalidName,
                "invalid_name",
                &warn_msg,
            )?;
            Ok(TransferOutcomeKind::UploadRejected)
        }
        Err(TransferError::Api(BoxApiError::PreconditionFailed { .. })) => {
            let override_owned = box_name_override.map(str::to_string);
            handle_upload_version_precondition_412(
                ctx,
                UploadVersionErrorContext {
                    box_id,
                    parent_id,
                    rel_path,
                    local,
                    local_path: &local_path,
                    mtime_rfc: mtime_rfc.as_deref(),
                    box_name_override: override_owned.as_deref(),
                },
            )
            .await
        }
        Err(ref err) if err.is_skippable_local_source_error() => {
            log_skipped_transient_upload_error(ctx.store, ctx.root_id, &rel_path, err);
            Ok(TransferOutcomeKind::SkippedTransientLocal)
        }
        Err(err) => Err(ReconcileError::Transfer(err)),
    }
}
