use super::context::{tracked_from_box_entry, TransferActionContext, TransferOutcomeKind};
use super::error_policy::{
    format_forbidden_upload_reason, log_skipped_transient_upload_error, record_upload_rejection,
    split_backup_error_to_reconcile_error,
};
use super::transfer_ops::snapshot_from_upload_outcome;
use super::transfer_upload::{handle_upload_retry_error, UploadRetryInfo};
use crate::reconciler::planner::parent_rel_of;
use crate::reconciler::*;
use crate::split_backup::{
    upload_split_backup, SplitBackupError, SplitBackupUploadOutcome, SplitBackupUploadRequest,
};
use crate::transfers::upload_file_smart_with_box_name_and_activity_mode;

pub(super) enum SplitReplaceTarget<'a> {
    None,
    ExistingSplitFolder {
        old_box_id: &'a str,
    },
    OldNormalFile {
        old_box_id: &'a str,
        old_etag: Option<&'a str>,
    },
}

pub(super) struct SplitUploadParams<'a> {
    pub(super) parent_id: &'a str,
    pub(super) local: &'a LocalSnapshotEntry,
    pub(super) local_path: &'a Path,
    pub(super) mtime_rfc: Option<&'a str>,
    pub(super) effective_max_upload_size: Option<u64>,
    pub(super) replace_target: SplitReplaceTarget<'a>,
}

pub(super) struct ExistingSplitVersionParams<'a> {
    pub(super) box_id: String,
    pub(super) parent_id: String,
    pub(super) rel_path: String,
    pub(super) local: LocalSnapshotEntry,
    pub(super) local_path: &'a Path,
    pub(super) mtime_rfc: Option<&'a str>,
    pub(super) box_name_override: Option<&'a str>,
    pub(super) effective_box_name: &'a str,
}

pub(super) async fn run_split_backup_upload_action(
    ctx: &TransferActionContext<'_>,
    params: SplitUploadParams<'_>,
) -> Result<TransferOutcomeKind, ReconcileError> {
    let SplitUploadParams {
        parent_id,
        local,
        local_path,
        mtime_rfc,
        effective_max_upload_size,
        replace_target,
    } = params;
    let rel_path = local.rel_path.as_str();
    let effective_remote_name = local
        .remote_name
        .as_deref()
        .filter(|rn| *rn != local.name.as_str());
    let effective_box_name = effective_remote_name.unwrap_or(&local.name);
    let req = SplitBackupUploadRequest {
        sync_root_id: ctx.root_id,
        rel_path,
        parent_folder_id: parent_id,
        effective_box_name,
        original_name: &local.name,
        local_path,
        trust_inodes: ctx.trust_inodes,
        policy: ctx.oversized_policy,
        effective_max_upload_size,
        content_modified_at: mtime_rfc,
        cancel: ctx.cancel,
        yield_probe: ctx.yield_probe,
    };

    match Box::pin(upload_split_backup(
        ctx.client,
        ctx.store,
        &req,
        ctx.transfer_config,
    ))
    .await
    {
        Ok(SplitBackupUploadOutcome::Committed {
            mut tracked,
            activity,
            split_folder_box_id,
            ..
        }) => {
            tracked.remote_name = effective_remote_name.map(str::to_string);
            match replace_target {
                SplitReplaceTarget::None => {}
                SplitReplaceTarget::ExistingSplitFolder { old_box_id } => {
                    if split_folder_box_id != old_box_id {
                        let _ = ctx.store.delete_tracked_item(old_box_id)?;
                    }
                }
                SplitReplaceTarget::OldNormalFile {
                    old_box_id,
                    old_etag,
                } => {
                    let del_res = match ctx.client.delete_file(old_box_id, old_etag).await {
                        Err(BoxApiError::PreconditionFailed { .. }) => {
                            ctx.client.delete_file(old_box_id, None).await
                        }
                        other => other,
                    };
                    match del_res {
                        Ok(()) | Err(BoxApiError::NotFound(_)) => {}
                        Err(BoxApiError::Forbidden { message, .. }) => {
                            tracing::warn!(
                                root_id = ctx.root_id,
                                rel_path,
                                old_box_id,
                                message = %message,
                                "committed split backup replacement, but Box refused to trash previous normal file (HTTP 403)"
                            );
                        }
                        Err(err) => return Err(ReconcileError::Api(err)),
                    }
                    let _ = ctx.store.delete_tracked_item(old_box_id)?;
                }
            }
            let namemap_dirty_parent = tracked
                .remote_name
                .is_some()
                .then(|| (parent_id.to_string(), parent_rel_of(rel_path).to_string()));
            let clear_rejected_rel = ctx
                .existing_rejected_file_rels
                .contains(rel_path)
                .then(|| rel_path.to_string());
            Ok(TransferOutcomeKind::UploadedBatched {
                tracked,
                activity,
                clear_rejected_rel,
                namemap_dirty_parent,
            })
        }
        Ok(SplitBackupUploadOutcome::YieldedBetweenParts { .. }) => {
            Ok(TransferOutcomeKind::YieldedSplitBackup)
        }
        Ok(SplitBackupUploadOutcome::NameConflict { message }) => {
            let snap = snapshot_single_local_with_inodes(local_path, rel_path, ctx.trust_inodes)
                .unwrap_or_else(|_| local.clone());
            record_upload_rejection(
                ctx.store,
                ctx.root_id,
                rel_path,
                ItemType::File,
                snap.size,
                snap.mtime_ns,
                UploadRejectionReason::NameConflict,
                "name_conflict",
                &message,
            )?;
            Ok(TransferOutcomeKind::UploadRejected)
        }
        Err(
            SplitBackupError::Api(BoxApiError::FileSizeLimitExceeded {
                status, message, ..
            })
            | SplitBackupError::Transfer(TransferError::Api(BoxApiError::FileSizeLimitExceeded {
                status,
                message,
                ..
            })),
        ) => {
            let snap = snapshot_single_local_with_inodes(local_path, rel_path, ctx.trust_inodes)
                .unwrap_or_else(|_| local.clone());
            let warn_msg = format!(
                "Cannot split-upload '{rel_path}' ({} bytes): exceeds Box single-file upload limit even after splitting (HTTP {status}: {message}). Local file kept untouched.",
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
        Err(SplitBackupError::InvalidPartSize(message)) => {
            let snap = snapshot_single_local_with_inodes(local_path, rel_path, ctx.trust_inodes)
                .unwrap_or_else(|_| local.clone());
            let warn_msg = format!(
                "Cannot split-upload '{rel_path}' ({} bytes): {message}. Local file kept untouched.",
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
        Err(
            SplitBackupError::Api(BoxApiError::StorageQuotaExceeded {
                status, message, ..
            })
            | SplitBackupError::Transfer(TransferError::Api(BoxApiError::StorageQuotaExceeded {
                status,
                message,
                ..
            })),
        ) => {
            let snap = snapshot_single_local_with_inodes(local_path, rel_path, ctx.trust_inodes)
                .unwrap_or_else(|_| local.clone());
            let warn_msg = format!(
                "Cannot split-upload '{rel_path}': Box account storage quota is full (HTTP {status}: {message}). Local file kept untouched."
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
        Err(
            SplitBackupError::Api(BoxApiError::Forbidden { code, message, .. })
            | SplitBackupError::Transfer(TransferError::Api(BoxApiError::Forbidden {
                code,
                message,
                ..
            })),
        ) => {
            let snap = snapshot_single_local_with_inodes(local_path, rel_path, ctx.trust_inodes)
                .unwrap_or_else(|_| local.clone());
            let detail = format_forbidden_upload_reason(
                code.as_deref(),
                &message,
                "Box folder is read-only",
            );
            let warn_msg =
                format!("Cannot split-upload '{rel_path}': {detail}. Local file kept untouched.");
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
        Err(
            SplitBackupError::Api(BoxApiError::Api {
                status: 400,
                code: Some(ref code),
                ref message,
                ..
            })
            | SplitBackupError::Transfer(TransferError::Api(BoxApiError::Api {
                status: 400,
                code: Some(ref code),
                ref message,
                ..
            })),
        ) if matches!(code.as_str(), "item_name_too_long" | "item_name_invalid") => {
            let snap = snapshot_single_local_with_inodes(local_path, rel_path, ctx.trust_inodes)
                .unwrap_or_else(|_| local.clone());
            let warn_msg = format!(
                "Cannot split-upload '{rel_path}': Box rejected the folder or file name (HTTP 400 {code}: {message}). Rename the local file to sync."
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
        Err(
            SplitBackupError::Cancelled
            | SplitBackupError::Api(BoxApiError::Cancelled)
            | SplitBackupError::Transfer(TransferError::Api(BoxApiError::Cancelled)),
        ) => Err(ReconcileError::Cancelled),
        Err(SplitBackupError::Transfer(ref t)) if t.is_skippable_local_source_error() => {
            log_skipped_transient_upload_error(ctx.store, ctx.root_id, rel_path, t);
            Ok(TransferOutcomeKind::SkippedTransientLocal)
        }
        Err(ref err) if err.is_skippable_local_source_error() => {
            let msg =
                format!("Skipped split-uploading '{rel_path}': transient local file error ({err})");
            tracing::warn!(root_id = ctx.root_id, rel_path, error = %err, "{msg}");
            let _ = ctx.store.log_activity(&NewActivityEntry {
                level: ActivityLevel::Warn,
                category: "upload_skipped_local".to_string(),
                sync_root_id: Some(ctx.root_id),
                box_id: None,
                rel_path: Some(rel_path.to_string()),
                message: msg,
                details_json: None,
            });
            Ok(TransferOutcomeKind::SkippedTransientLocal)
        }
        Err(err) => Err(split_backup_error_to_reconcile_error(err)),
    }
}

async fn handle_shrunk_split_replacement_conflict_409(
    ctx: &TransferActionContext<'_>,
    params: ExistingSplitVersionParams<'_>,
    conflicts: Vec<crate::box_api::BoxConflictItem>,
    message: String,
) -> Result<TransferOutcomeKind, ReconcileError> {
    let ExistingSplitVersionParams {
        box_id,
        parent_id,
        rel_path,
        local,
        local_path,
        mtime_rfc,
        box_name_override,
        effective_box_name,
    } = params;
    // Recover cleanly if a prior shrunk replacement already landed on Box
    // before the old split folder was trashed (e.g., crash or transient
    // delete_folder failure).
    let resolved_remote_file = if let Some(conflict_file) = conflicts
        .iter()
        .find(|c| c.item_type == "file" && !c.id.is_empty())
    {
        ctx.client.get_file_info(&conflict_file.id).await.ok()
    } else if let Ok(items) = ctx.client.list_all_folder_items(&parent_id).await {
        items.into_iter().find(|e| {
            e.item_status.as_deref().is_none_or(|s| s == "active")
                && e.item_type == "file"
                && e.name == effective_box_name
        })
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
                match ctx.client.delete_folder(&box_id, true, None).await {
                    Ok(()) | Err(BoxApiError::NotFound(_)) => {}
                    Err(BoxApiError::Forbidden { message, .. }) => {
                        tracing::warn!(
                            root_id = ctx.root_id,
                            rel_path = %rel_path,
                            split_folder_box_id = %box_id,
                            message = %message,
                            "adopted shrunk replacement file, but Box refused to trash previous split backup folder (HTTP 403)"
                        );
                    }
                    Err(err) => return Err(ReconcileError::Api(err)),
                }
                let _ = ctx.store.delete_tracked_item(&box_id)?;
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

            let overwrite_res = upload_file_smart_with_box_name_and_activity_mode(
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
                DurabilityMode::None,
            )
            .await;
            return match overwrite_res {
                Ok((up, _)) => {
                    match ctx.client.delete_folder(&box_id, true, None).await {
                        Ok(()) | Err(BoxApiError::NotFound(_)) => {}
                        Err(BoxApiError::Forbidden { message, .. }) => {
                            tracing::warn!(
                                root_id = ctx.root_id,
                                rel_path = %rel_path,
                                split_folder_box_id = %box_id,
                                message = %message,
                                "overwrote shrunk replacement file, but Box refused to trash previous split backup folder (HTTP 403)"
                            );
                        }
                        Err(err) => return Err(ReconcileError::Api(err)),
                    }
                    let _ = ctx.store.delete_tracked_item(&box_id)?;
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
                            split_replace: SplitReplaceTarget::ExistingSplitFolder {
                                old_box_id: &box_id,
                            },
                            action_context: "upload shrunk replacement for",
                        },
                        err,
                    )
                    .await
                }
            };
        }
    }

    let snap =
        snapshot_single_local_with_inodes(local_path, &rel_path, ctx.trust_inodes).unwrap_or(local);
    let warn_msg = format!(
        "Cannot upload shrunk replacement for '{rel_path}': name conflicts with an existing Box item (HTTP 409: {message}). Previous split backup and local file kept untouched."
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
    Ok(TransferOutcomeKind::UploadRejected)
}

pub(super) async fn execute_upload_version_for_existing_split(
    ctx: &TransferActionContext<'_>,
    params: ExistingSplitVersionParams<'_>,
) -> Result<TransferOutcomeKind, ReconcileError> {
    if ctx
        .client
        .cached_max_upload_size_bytes()
        .is_none_or(|cap| params.local.size <= cap)
    {
        let normal_res = upload_file_smart_with_box_name_and_activity_mode(
            ctx.client,
            ctx.store,
            Some(ctx.store),
            &UploadRequest {
                sync_root_id: ctx.root_id,
                rel_path: &params.rel_path,
                parent_folder_id: &params.parent_id,
                existing_file_id: None,
                if_match_etag: None,
                local_path: params.local_path,
                content_modified_at: params.mtime_rfc,
            },
            params.box_name_override,
            ctx.transfer_config,
            false,
            DurabilityMode::None,
        )
        .await;
        return match normal_res {
            Ok((up, activity)) => {
                match ctx.client.delete_folder(&params.box_id, true, None).await {
                    Ok(()) | Err(BoxApiError::NotFound(_)) => {}
                    Err(BoxApiError::Forbidden { message, .. }) => {
                        tracing::warn!(
                            root_id = ctx.root_id,
                            rel_path = %params.rel_path,
                            split_folder_box_id = %params.box_id,
                            message = %message,
                            "uploaded shrunk normal replacement file, but Box refused to trash previous split backup folder (HTTP 403)"
                        );
                    }
                    Err(err) => return Err(ReconcileError::Api(err)),
                }
                let _ = ctx.store.delete_tracked_item(&params.box_id)?;
                let uploaded_snap =
                    snapshot_from_upload_outcome(&up, &params.local, ctx.trust_inodes);
                let tracked = tracked_from_box_entry(
                    ctx.root_id,
                    &up.entry,
                    &params.rel_path,
                    Some(&uploaded_snap),
                    Some(up.file_sha1_hex),
                    Some(&params.parent_id),
                );
                let namemap_dirty_parent = tracked.remote_name.is_some().then(|| {
                    (
                        params.parent_id.clone(),
                        parent_rel_of(&params.rel_path).to_string(),
                    )
                });
                let clear_rejected_rel = ctx
                    .existing_rejected_file_rels
                    .contains(&params.rel_path)
                    .then_some(params.rel_path);
                Ok(TransferOutcomeKind::UploadedBatched {
                    tracked: Box::new(tracked),
                    activity: Box::new(activity),
                    clear_rejected_rel,
                    namemap_dirty_parent,
                })
            }
            Err(TransferError::Api(BoxApiError::FileSizeLimitExceeded {
                status, message, ..
            })) => {
                if ctx.oversized_policy.is_split() {
                    let reactive_cap = ctx
                        .client
                        .cached_max_upload_size_bytes()
                        .unwrap_or(params.local.size)
                        .min(params.local.size.saturating_sub(1).max(1));
                    return Box::pin(run_split_backup_upload_action(
                        ctx,
                        SplitUploadParams {
                            parent_id: &params.parent_id,
                            local: &params.local,
                            local_path: params.local_path,
                            mtime_rfc: params.mtime_rfc,
                            effective_max_upload_size: Some(reactive_cap),
                            replace_target: SplitReplaceTarget::ExistingSplitFolder {
                                old_box_id: &params.box_id,
                            },
                        },
                    ))
                    .await;
                }
                let snap = snapshot_single_local_with_inodes(
                    params.local_path,
                    &params.rel_path,
                    ctx.trust_inodes,
                )
                .unwrap_or(params.local);
                let warn_msg = format!(
                    "Cannot upload new version of '{}' ({} bytes): exceeds Box single-file limit (HTTP {status}: {message}) and oversized-file splitting is disabled. Previous split backup and local file kept untouched.",
                    params.rel_path, snap.size
                );
                record_upload_rejection(
                    ctx.store,
                    ctx.root_id,
                    &params.rel_path,
                    ItemType::File,
                    snap.size,
                    snap.mtime_ns,
                    UploadRejectionReason::FileSizeLimitExceeded,
                    "upload_rejected",
                    &warn_msg,
                )?;
                Ok(TransferOutcomeKind::UploadRejected)
            }
            Err(TransferError::Api(BoxApiError::Forbidden { code, message, .. })) => {
                let snap = snapshot_single_local_with_inodes(
                    params.local_path,
                    &params.rel_path,
                    ctx.trust_inodes,
                )
                .unwrap_or(params.local);
                let detail = format_forbidden_upload_reason(
                    code.as_deref(),
                    &message,
                    "Box folder is read-only",
                );
                let warn_msg = format!(
                    "Cannot upload shrunk replacement for '{}': {detail}. Previous split backup and local file kept untouched.",
                    params.rel_path
                );
                record_upload_rejection(
                    ctx.store,
                    ctx.root_id,
                    &params.rel_path,
                    ItemType::File,
                    snap.size,
                    snap.mtime_ns,
                    UploadRejectionReason::Forbidden,
                    "upload_rejected",
                    &warn_msg,
                )?;
                Ok(TransferOutcomeKind::UploadRejected)
            }
            Err(TransferError::Api(BoxApiError::StorageQuotaExceeded {
                status, message, ..
            })) => {
                let snap = snapshot_single_local_with_inodes(
                    params.local_path,
                    &params.rel_path,
                    ctx.trust_inodes,
                )
                .unwrap_or(params.local);
                let warn_msg = format!(
                    "Cannot upload shrunk replacement for '{}': Box account storage quota is full (HTTP {status}: {message}). Previous split backup and local file kept untouched.",
                    params.rel_path
                );
                record_upload_rejection(
                    ctx.store,
                    ctx.root_id,
                    &params.rel_path,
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
                conflicts, message, ..
            })) => {
                handle_shrunk_split_replacement_conflict_409(ctx, params, conflicts, message).await
            }
            Err(TransferError::Api(BoxApiError::Api {
                status: 400,
                code: Some(ref code),
                ref message,
                ..
            })) if matches!(code.as_str(), "item_name_too_long" | "item_name_invalid") => {
                let snap = snapshot_single_local_with_inodes(
                    params.local_path,
                    &params.rel_path,
                    ctx.trust_inodes,
                )
                .unwrap_or(params.local);
                let warn_msg = format!(
                    "Cannot upload shrunk replacement for '{}': Box rejected the file name (HTTP 400 {code}: {message}).",
                    params.rel_path
                );
                record_upload_rejection(
                    ctx.store,
                    ctx.root_id,
                    &params.rel_path,
                    ItemType::File,
                    snap.size,
                    snap.mtime_ns,
                    UploadRejectionReason::NameConflict,
                    "name_conflict",
                    &warn_msg,
                )?;
                Ok(TransferOutcomeKind::UploadRejected)
            }
            Err(ref err) if err.is_skippable_local_source_error() => {
                log_skipped_transient_upload_error(ctx.store, ctx.root_id, &params.rel_path, err);
                Ok(TransferOutcomeKind::SkippedTransientLocal)
            }
            Err(err) => Err(ReconcileError::Transfer(err)),
        };
    }

    if ctx.oversized_policy.is_split() {
        return Box::pin(run_split_backup_upload_action(
            ctx,
            SplitUploadParams {
                parent_id: &params.parent_id,
                local: &params.local,
                local_path: params.local_path,
                mtime_rfc: params.mtime_rfc,
                effective_max_upload_size: ctx.client.cached_max_upload_size_bytes(),
                replace_target: SplitReplaceTarget::ExistingSplitFolder {
                    old_box_id: &params.box_id,
                },
            },
        ))
        .await;
    }

    let snap =
        snapshot_single_local_with_inodes(params.local_path, &params.rel_path, ctx.trust_inodes)
            .unwrap_or(params.local);
    let warn_msg = format!(
        "Cannot update previously split-backed-up file '{}' ({} bytes) while oversized-file splitting is disabled; previous split backup on Box and local file kept untouched.",
        params.rel_path, snap.size
    );
    record_upload_rejection(
        ctx.store,
        ctx.root_id,
        &params.rel_path,
        ItemType::File,
        snap.size,
        snap.mtime_ns,
        UploadRejectionReason::FileSizeLimitExceeded,
        "upload_rejected",
        &warn_msg,
    )?;
    Ok(TransferOutcomeKind::UploadRejected)
}
