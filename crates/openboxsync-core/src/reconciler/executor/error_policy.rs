use crate::reconciler::planner::{is_equal_or_under_any_prefix, normalize_local_rel_path};
use crate::reconciler::*;
use crate::split_backup::SplitBackupError;

/// Case-insensitive path prefix check (`rel_path == p` or `rel_path` is a strict descendant of `p`)
/// against a set of already-lowercased normalized relative path prefixes.
pub(in crate::reconciler) fn is_equal_or_under_any_prefix_ci(
    rel_path: &str,
    prefixes_lower: &HashSet<String>,
) -> bool {
    if prefixes_lower.is_empty() {
        return false;
    }
    let norm_lower = normalize_local_rel_path(rel_path).to_ascii_lowercase();
    if norm_lower.is_empty() {
        return false;
    }
    if prefixes_lower.contains(&norm_lower) {
        return true;
    }
    let mut cur = norm_lower.as_str();
    while let Some((parent, _)) = cur.rsplit_once('/') {
        if prefixes_lower.contains(parent) {
            return true;
        }
        cur = parent;
    }
    false
}

pub(in crate::reconciler) fn is_folder_not_empty_error(err: &BoxApiError) -> bool {
    matches!(
        err,
        BoxApiError::Api {
            status: 400,
            code: Some(code),
            ..
        } if code.eq_ignore_ascii_case("folder_not_empty")
    )
}

pub(super) fn format_forbidden_upload_reason(
    code: Option<&str>,
    message: &str,
    default_label: &str,
) -> String {
    if code == Some(crate::box_api::BOX_EDGE_WAF_BLOCKED_CODE) {
        message.to_string()
    } else {
        format!("{default_label} (HTTP 403: {message})")
    }
}

pub(super) fn split_backup_error_to_reconcile_error(err: SplitBackupError) -> ReconcileError {
    match err {
        SplitBackupError::Cancelled
        | SplitBackupError::Api(BoxApiError::Cancelled)
        | SplitBackupError::Transfer(TransferError::Api(BoxApiError::Cancelled)) => {
            ReconcileError::Cancelled
        }
        SplitBackupError::Api(e) => ReconcileError::Api(e),
        SplitBackupError::Transfer(e) => ReconcileError::Transfer(e),
        SplitBackupError::Db(e) => ReconcileError::Db(e),
        SplitBackupError::Io(e) => ReconcileError::Io(e),
        SplitBackupError::InvalidManifest(msg)
        | SplitBackupError::ChecksumMismatch(msg)
        | SplitBackupError::InvalidPartSize(msg) => ReconcileError::Io(io::Error::other(msg)),
    }
}

pub(in crate::reconciler) fn log_skipped_transient_upload_error(
    store: &StateStore,
    root_id: i64,
    rel_path: &str,
    err: &TransferError,
) {
    let not_readable = match err {
        TransferError::Io(err) if TransferError::is_unreadable_file(err) => {
            Some((SkipProblem::of(err), why_not_readable(err)))
        }
        _ => None,
    };
    let (level, reason_desc) = match err {
        _ if not_readable.is_some() => (ActivityLevel::Warn, "it cannot be read now"),
        TransferError::LocalFileChangedDuringTransfer { .. } => (
            ActivityLevel::Warn,
            "modified while uploading; will retry on next scan",
        ),
        TransferError::Io(io_err) => match io_err.kind() {
            io::ErrorKind::NotFound => (
                ActivityLevel::Info,
                "removed or moved before upload started",
            ),
            io::ErrorKind::UnexpectedEof => (
                ActivityLevel::Warn,
                "modified or truncated while reading; will retry on next scan",
            ),
            _ => (ActivityLevel::Warn, "no longer a regular readable file"),
        },
        _ => (ActivityLevel::Warn, "transient local file error"),
    };
    let is_changing_live_file = matches!(err, TransferError::LocalFileChangedDuringTransfer { .. })
        || matches!(
            err,
            TransferError::Io(io_err) if io_err.kind() == io::ErrorKind::UnexpectedEof
        );
    let problem = match not_readable {
        Some(problem) => Some(problem),
        None if is_changing_live_file => Some((SkipProblem::Changing, reason_desc.to_string())),
        None => None,
    };
    if let Some((problem, reason)) = problem {
        let _ = store.note_skipped_path_deferred(root_id, rel_path, problem, &reason, Utc::now());
    }
    let msg = format!("Skipped uploading '{rel_path}': {reason_desc} ({err})");
    if level == ActivityLevel::Warn {
        tracing::warn!(root_id, rel_path, error = %err, "{msg}");
    } else {
        tracing::info!(root_id, rel_path, error = %err, "{msg}");
    }
    let _ = store.log_activity(&NewActivityEntry {
        level,
        category: "upload_skipped_local".to_string(),
        sync_root_id: Some(root_id),
        box_id: None,
        rel_path: Some(rel_path.to_string()),
        message: msg,
        details_json: None,
    });
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn record_upload_rejection(
    store: &StateStore,
    sync_root_id: i64,
    rel_path: &str,
    item_type: ItemType,
    size: u64,
    mtime_ns: i64,
    reason: UploadRejectionReason,
    activity_category: &str,
    message: &str,
) -> Result<(), ReconcileError> {
    store.upsert_rejected_upload(&NewRejectedUpload {
        sync_root_id,
        rel_path: rel_path.to_string(),
        item_type,
        size,
        mtime_ns,
        reason,
        message: message.to_string(),
    })?;
    let _ = store.log_activity(&NewActivityEntry {
        level: ActivityLevel::Warn,
        category: activity_category.to_string(),
        sync_root_id: Some(sync_root_id),
        box_id: None,
        rel_path: Some(rel_path.to_string()),
        message: message.to_string(),
        details_json: None,
    });
    Ok(())
}

pub(in crate::reconciler) fn transform_actions_for_backup_upload_only(
    store: &StateStore,
    root_id: i64,
    root_dir: &Path,
    trust_inodes: bool,
    has_mapped_names: bool,
    actions: Vec<SyncAction>,
) -> Vec<SyncAction> {
    let attach_existing_remote_name = |mut snap: LocalSnapshotEntry| -> LocalSnapshotEntry {
        if has_mapped_names && snap.remote_name.is_none() {
            snap.remote_name = store
                .get_tracked_item_remote_name_by_rel_path(root_id, &snap.rel_path)
                .ok()
                .flatten();
        }
        snap
    };
    let mut out = Vec::with_capacity(actions.len());
    for action in actions {
        match action {
            SyncAction::CreateLocalFolder { .. } => {
                // One-way local -> Box backup never creates remote-only folders on local disk.
            }
            SyncAction::LocalMoveRename {
                box_id,
                from_rel_path,
                item_type,
                ..
            } => {
                out.push(SyncAction::UntrackItem { box_id });
                let local_path = rel_path_to_local_path(root_dir, &from_rel_path);
                if let Ok(snap) =
                    snapshot_single_local_with_inodes(&local_path, &from_rel_path, trust_inodes)
                {
                    let snap = attach_existing_remote_name(snap);
                    match snap.item_type {
                        ItemType::Folder if item_type == ItemType::Folder => {
                            out.push(SyncAction::CreateRemoteFolder {
                                local: Box::new(snap),
                            });
                        }
                        ItemType::File if item_type == ItemType::File => {
                            out.push(SyncAction::UploadNewFile {
                                local: Box::new(snap),
                            });
                        }
                        _ => {}
                    }
                }
            }
            SyncAction::DownloadFile { remote } => {
                let local_path = rel_path_to_local_path(root_dir, &remote.rel_path);
                if let Ok(snap) =
                    snapshot_single_local_with_inodes(&local_path, &remote.rel_path, trust_inodes)
                {
                    if snap.item_type == ItemType::File {
                        let snap = attach_existing_remote_name(snap);
                        out.push(SyncAction::UploadFileVersion {
                            box_id: remote.box_id,
                            etag: remote.etag,
                            local: Box::new(snap),
                        });
                    }
                }
            }
            SyncAction::ResolveSmallConflict {
                box_id,
                rel_path,
                remote,
                ..
            }
            | SyncAction::SettleOwnUpload {
                box_id,
                rel_path,
                remote,
                ..
            }
            | SyncAction::FlagLargeConflict {
                box_id,
                rel_path,
                remote,
                ..
            } => {
                let local_path = rel_path_to_local_path(root_dir, &rel_path);
                if let Ok(snap) =
                    snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                {
                    if snap.item_type == ItemType::File {
                        let snap = attach_existing_remote_name(snap);
                        out.push(SyncAction::UploadFileVersion {
                            box_id,
                            etag: remote.etag,
                            local: Box::new(snap),
                        });
                    }
                } else {
                    out.push(SyncAction::UntrackItem { box_id });
                }
            }
            SyncAction::DeleteLocal {
                box_id, rel_path, ..
            } => {
                out.push(SyncAction::UntrackItem { box_id });
                let local_path = rel_path_to_local_path(root_dir, &rel_path);
                if let Ok(snap) =
                    snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                {
                    let snap = attach_existing_remote_name(snap);
                    match snap.item_type {
                        ItemType::Folder => out.push(SyncAction::CreateRemoteFolder {
                            local: Box::new(snap),
                        }),
                        ItemType::File => out.push(SyncAction::UploadNewFile {
                            local: Box::new(snap),
                        }),
                    }
                }
            }
            other => out.push(other),
        }
    }
    out
}

impl SyncEngine {
    pub(in crate::reconciler) fn sync_scan_warnings(
        &self,
        sync_root_id: i64,
        existing_rejected: &[RejectedUpload],
        collisions: &[CaseCollisionWarning],
        invalid_names: &[InvalidNameWarning],
    ) -> Result<usize, ReconcileError> {
        let active_case_paths: HashSet<&str> = collisions
            .iter()
            .map(|c| c.skipped_rel_path.as_str())
            .collect();
        let active_invalid_paths: HashSet<&str> = invalid_names
            .iter()
            .map(|c| c.skipped_rel_path.as_str())
            .collect();

        let mut stale_paths: Vec<String> = Vec::new();
        let mut existing_case_by_path: HashMap<&str, &RejectedUpload> = HashMap::new();
        let mut existing_invalid_by_path: HashMap<&str, &RejectedUpload> = HashMap::new();
        for rej in existing_rejected {
            match rej.reason {
                UploadRejectionReason::CaseCollision => {
                    if !active_case_paths.contains(rej.rel_path.as_str()) {
                        stale_paths.push(rej.rel_path.clone());
                    } else {
                        existing_case_by_path.insert(rej.rel_path.as_str(), rej);
                    }
                }
                UploadRejectionReason::InvalidName => {
                    if !active_invalid_paths.contains(rej.rel_path.as_str()) {
                        stale_paths.push(rej.rel_path.clone());
                    } else {
                        existing_invalid_by_path.insert(rej.rel_path.as_str(), rej);
                    }
                }
                _ => {}
            }
        }
        if !stale_paths.is_empty() {
            let _ = self
                .store
                .bulk_delete_rejected_uploads(sync_root_id, &stale_paths);
        }

        let mut new_rejections: Vec<NewRejectedUpload> = Vec::new();
        let mut new_activities: Vec<(&'static str, String, String)> = Vec::new();
        for col in collisions {
            let already_logged = existing_case_by_path
                .get(col.skipped_rel_path.as_str())
                .is_some_and(|r| r.matches_local(col.item_type, col.size, col.mtime_ns));
            if already_logged {
                continue;
            }
            let msg = format!(
                "Skipped '{}' because sibling '{}' differs only in letter case (Box folders are case-insensitive)",
                col.skipped_rel_path, col.kept_rel_path
            );
            new_rejections.push(NewRejectedUpload {
                sync_root_id,
                rel_path: col.skipped_rel_path.clone(),
                item_type: col.item_type,
                size: col.size,
                mtime_ns: col.mtime_ns,
                reason: UploadRejectionReason::CaseCollision,
                message: msg.clone(),
            });
            new_activities.push(("case_collision", col.skipped_rel_path.clone(), msg));
        }
        for inv in invalid_names {
            let already_logged = existing_invalid_by_path
                .get(inv.skipped_rel_path.as_str())
                .is_some_and(|r| r.matches_local(inv.item_type, inv.size, inv.mtime_ns));
            if already_logged {
                continue;
            }
            let msg = format!(
                "Skipped '{}' because its name is unsupported by Box ({})",
                inv.skipped_rel_path, inv.reason
            );
            new_rejections.push(NewRejectedUpload {
                sync_root_id,
                rel_path: inv.skipped_rel_path.clone(),
                item_type: inv.item_type,
                size: inv.size,
                mtime_ns: inv.mtime_ns,
                reason: UploadRejectionReason::InvalidName,
                message: msg.clone(),
            });
            new_activities.push(("invalid_name", inv.skipped_rel_path.clone(), msg));
        }

        if !new_rejections.is_empty() {
            self.store.bulk_upsert_rejected_uploads(&new_rejections)?;
            for (category, rel_path, msg) in new_activities {
                let _ = self.store.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Warn,
                    category: category.to_string(),
                    sync_root_id: Some(sync_root_id),
                    box_id: None,
                    rel_path: Some(rel_path),
                    message: msg,
                    details_json: None,
                });
            }
        }

        Ok(collisions.len())
    }

    pub(in crate::reconciler) fn filter_unchanged_rejected_actions(
        &self,
        sync_root_id: i64,
        local_entries: &[LocalSnapshotEntry],
        existing_rejected: &[RejectedUpload],
        actions: Vec<SyncAction>,
    ) -> Result<Vec<SyncAction>, ReconcileError> {
        if existing_rejected.is_empty() {
            return Ok(actions);
        }

        let local_by_rel: HashMap<&str, &LocalSnapshotEntry> = local_entries
            .iter()
            .map(|l| (l.rel_path.as_str(), l))
            .collect();

        let mut suppressed_files: HashSet<String> = HashSet::new();
        let mut suppressed_folder_prefixes: Vec<String> = Vec::new();
        let mut cleared_paths: Vec<String> = Vec::new();

        for rej in existing_rejected {
            if matches!(
                rej.reason,
                UploadRejectionReason::CaseCollision | UploadRejectionReason::InvalidName
            ) {
                continue;
            }
            match local_by_rel.get(rej.rel_path.as_str()) {
                None => {
                    cleared_paths.push(rej.rel_path.clone());
                }
                Some(local) if rej.matches_local(local.item_type, local.size, local.mtime_ns) => {
                    if rej.item_type == ItemType::Folder {
                        suppressed_folder_prefixes.push(rej.rel_path.clone());
                    } else {
                        suppressed_files.insert(rej.rel_path.clone());
                    }
                }
                Some(_) => {
                    // Local file changed size or mtime since rejection: clear rejection and allow retry!
                    cleared_paths.push(rej.rel_path.clone());
                }
            }
        }
        if !cleared_paths.is_empty() {
            self.store
                .bulk_delete_rejected_uploads(sync_root_id, &cleared_paths)?;
        }

        if suppressed_files.is_empty() && suppressed_folder_prefixes.is_empty() {
            return Ok(actions);
        }

        let filtered = actions
            .into_iter()
            .filter(|action| match action {
                SyncAction::CreateRemoteFolder { local } => {
                    !is_equal_or_under_any_prefix(&local.rel_path, &suppressed_folder_prefixes)
                }
                SyncAction::UploadNewFile { local } => {
                    !suppressed_files.contains(&local.rel_path)
                        && !is_equal_or_under_any_prefix(
                            &local.rel_path,
                            &suppressed_folder_prefixes,
                        )
                }
                SyncAction::UploadFileVersion { local, .. } => {
                    !suppressed_files.contains(&local.rel_path)
                }
                _ => true,
            })
            .collect();

        Ok(filtered)
    }
}
