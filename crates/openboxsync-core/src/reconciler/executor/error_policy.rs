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

/// Returns `(code, message)` when Box rejected an item name with HTTP 400 `item_name_invalid` or
/// `item_name_too_long`.
pub(super) fn is_box_invalid_name_error(err: &BoxApiError) -> Option<(&str, &str)> {
    match err {
        BoxApiError::Api {
            status: 400,
            code: Some(code),
            message,
            ..
        } if matches!(code.as_str(), "item_name_too_long" | "item_name_invalid") => {
            Some((code.as_str(), message.as_str()))
        }
        _ => None,
    }
}

/// Declarative per-call upload failure policy unifying all normal, retry, WAF-wrapped,
/// reactive-SafeMap, and split-backup upload error paths.
#[derive(Debug, Clone, Copy)]
pub(super) struct UploadPolicy {
    pub(super) allow_waf_wrap: bool,
    pub(super) allow_split: bool,
    pub(super) allow_reactive_safe_map: bool,
    pub(super) reject_409_name_conflict: bool,
    pub(super) invalid_name_reason: UploadRejectionReason,
    pub(super) invalid_name_category: &'static str,
    pub(super) action_context: &'static str,
    pub(super) readonly_label: &'static str,
    pub(super) untouched_suffix: &'static str,
    pub(super) post_wrap_waf_forbidden: bool,
    pub(super) invalid_name_hint: &'static str,
    pub(super) size_override_label: Option<u64>,
}

impl UploadPolicy {
    pub(super) fn new_file() -> Self {
        Self {
            allow_waf_wrap: true,
            allow_split: true,
            allow_reactive_safe_map: true,
            reject_409_name_conflict: false,
            invalid_name_reason: UploadRejectionReason::InvalidName,
            invalid_name_category: "invalid_name",
            action_context: "upload",
            readonly_label: "Box folder is read-only",
            untouched_suffix: "Local file kept untouched.",
            post_wrap_waf_forbidden: false,
            invalid_name_hint: "Rename the local file to sync.",
            size_override_label: None,
        }
    }

    pub(super) fn file_version() -> Self {
        Self {
            allow_waf_wrap: true,
            allow_split: true,
            allow_reactive_safe_map: false,
            reject_409_name_conflict: false,
            invalid_name_reason: UploadRejectionReason::InvalidName,
            invalid_name_category: "invalid_name",
            action_context: "upload new version of",
            readonly_label: "Box file is read-only",
            untouched_suffix: "Local edits kept untouched.",
            post_wrap_waf_forbidden: false,
            invalid_name_hint: "Local edits kept untouched.",
            size_override_label: None,
        }
    }

    pub(super) fn retry_upload(action_context: &'static str) -> Self {
        Self {
            allow_waf_wrap: true,
            allow_split: true,
            allow_reactive_safe_map: true,
            reject_409_name_conflict: true,
            invalid_name_reason: UploadRejectionReason::InvalidName,
            invalid_name_category: "invalid_name",
            action_context,
            readonly_label: "Box folder/file is read-only",
            untouched_suffix: "Local file kept untouched.",
            post_wrap_waf_forbidden: false,
            invalid_name_hint: "Local file kept untouched.",
            size_override_label: None,
        }
    }

    pub(super) fn waf_wrapped(compressed_size: u64) -> Self {
        Self {
            allow_waf_wrap: false,
            allow_split: false,
            allow_reactive_safe_map: false,
            reject_409_name_conflict: true,
            invalid_name_reason: UploadRejectionReason::InvalidName,
            invalid_name_category: "invalid_name",
            action_context: "upload gzip-wrapped",
            readonly_label: "Box folder is read-only",
            untouched_suffix: "Local file kept untouched.",
            post_wrap_waf_forbidden: true,
            invalid_name_hint: "Local file kept untouched.",
            size_override_label: Some(compressed_size),
        }
    }

    pub(super) fn reactive_safe_map() -> Self {
        Self {
            allow_waf_wrap: true,
            allow_split: false,
            allow_reactive_safe_map: false,
            reject_409_name_conflict: false,
            invalid_name_reason: UploadRejectionReason::InvalidName,
            invalid_name_category: "invalid_name",
            action_context: "upload",
            readonly_label: "Box folder is read-only",
            untouched_suffix: "Local file kept untouched.",
            post_wrap_waf_forbidden: false,
            invalid_name_hint: "Local file kept untouched.",
            size_override_label: None,
        }
    }

    pub(super) fn shrunk_split_replacement() -> Self {
        Self {
            allow_waf_wrap: false,
            allow_split: false,
            allow_reactive_safe_map: false,
            reject_409_name_conflict: false,
            invalid_name_reason: UploadRejectionReason::NameConflict,
            invalid_name_category: "name_conflict",
            action_context: "upload shrunk replacement for",
            readonly_label: "Box folder is read-only",
            untouched_suffix: "Previous split backup and local file kept untouched.",
            post_wrap_waf_forbidden: false,
            invalid_name_hint: "",
            size_override_label: None,
        }
    }

    pub(super) fn split_backup() -> Self {
        Self {
            allow_waf_wrap: false,
            allow_split: false,
            allow_reactive_safe_map: false,
            reject_409_name_conflict: false,
            invalid_name_reason: UploadRejectionReason::NameConflict,
            invalid_name_category: "name_conflict",
            action_context: "split-upload",
            readonly_label: "Box folder is read-only",
            untouched_suffix: "Local file kept untouched.",
            post_wrap_waf_forbidden: false,
            invalid_name_hint: "Rename the local file to sync.",
            size_override_label: None,
        }
    }
}

pub(super) enum UploadFailureDecision {
    RetryWithWafWrap,
    RetryWithSplit {
        reactive_cap: u64,
    },
    RetryWithReactiveSafeMap,
    Rejected {
        reason: UploadRejectionReason,
        category: &'static str,
        message: String,
    },
    SkippedTransientLocal(TransferError),
    Cancelled,
    Propagate(ReconcileError),
}

/// Single authoritative classifier mapping any Box/local `TransferError` under an [`UploadPolicy`]
/// into either a fallback upload strategy (WAF gzip wrap, split backup, reactive SafeMap),
/// a recorded user-facing upload rejection, a skippable local error, cancellation, or propagation.
#[allow(clippy::too_many_arguments)]
pub(super) fn classify_upload_failure(
    sync_mode: SyncMode,
    name_policy: crate::safe_namemap::IncompatibleNamePolicy,
    oversized_policy: crate::split_backup::OversizedFilePolicy,
    cached_max_upload_size: Option<u64>,
    policy: &UploadPolicy,
    rel_path: &str,
    local_size: u64,
    has_remote_name: bool,
    err: TransferError,
) -> UploadFailureDecision {
    let is_backup = sync_mode == SyncMode::BackupUploadOnly;
    let action = policy.action_context;
    let untouched = policy.untouched_suffix;
    match err {
        TransferError::Api(BoxApiError::Cancelled) => UploadFailureDecision::Cancelled,
        TransferError::Api(BoxApiError::Forbidden { code, message, .. }) => {
            let is_waf = super::transfer_waf::is_box_waf_forbidden_error(code.as_deref(), &message);
            if policy.allow_waf_wrap && is_backup && name_policy.is_safe_map() && is_waf {
                return UploadFailureDecision::RetryWithWafWrap;
            }
            let detail = if policy.post_wrap_waf_forbidden && is_waf {
                crate::box_api::BOX_EDGE_WAF_BLOCKED_AFTER_WRAP_MESSAGE.to_string()
            } else {
                format_forbidden_upload_reason(code.as_deref(), &message, policy.readonly_label)
            };
            UploadFailureDecision::Rejected {
                reason: UploadRejectionReason::Forbidden,
                category: "upload_rejected",
                message: format!("Cannot {action} '{rel_path}': {detail}. {untouched}"),
            }
        }
        TransferError::Api(BoxApiError::FileSizeLimitExceeded {
            status, message, ..
        }) => {
            if policy.allow_split && is_backup && oversized_policy.is_split() {
                let reactive_cap = cached_max_upload_size
                    .unwrap_or(local_size)
                    .min(local_size.saturating_sub(1).max(1));
                return UploadFailureDecision::RetryWithSplit { reactive_cap };
            }
            let shown_size = policy.size_override_label.unwrap_or(local_size);
            let size_qual = if policy.size_override_label.is_some() {
                " bytes compressed"
            } else {
                " bytes"
            };
            UploadFailureDecision::Rejected {
                reason: UploadRejectionReason::FileSizeLimitExceeded,
                category: "upload_rejected",
                message: format!(
                    "Cannot {action} '{rel_path}' ({shown_size}{size_qual}): exceeds Box account file size limit (HTTP {status}: {message}). {untouched}"
                ),
            }
        }
        TransferError::Api(BoxApiError::StorageQuotaExceeded {
            status, message, ..
        }) => UploadFailureDecision::Rejected {
            reason: UploadRejectionReason::StorageQuotaExceeded,
            category: "upload_rejected",
            message: format!(
                "Cannot {action} '{rel_path}': Box account storage quota is full (HTTP {status}: {message}). {untouched}"
            ),
        },
        TransferError::Api(ref api_err) if is_box_invalid_name_error(api_err).is_some() => {
            let (code, message) = is_box_invalid_name_error(api_err).expect("checked is_some");
            if policy.allow_reactive_safe_map
                && is_backup
                && name_policy.is_safe_map()
                && !has_remote_name
            {
                return UploadFailureDecision::RetryWithReactiveSafeMap;
            }
            let suffix = if policy.invalid_name_hint.is_empty() {
                String::new()
            } else {
                format!(" {}", policy.invalid_name_hint)
            };
            UploadFailureDecision::Rejected {
                reason: policy.invalid_name_reason,
                category: policy.invalid_name_category,
                message: format!(
                    "Cannot {action} '{rel_path}': Box rejected the file name (HTTP 400 {code}: {message}).{suffix}"
                ),
            }
        }
        TransferError::Api(ref api_err @ BoxApiError::Conflict { ref message, .. })
            if policy.reject_409_name_conflict && api_err.is_item_name_in_use() =>
        {
            UploadFailureDecision::Rejected {
                reason: UploadRejectionReason::NameConflict,
                category: "name_conflict",
                message: format!(
                    "Cannot {action} '{rel_path}': name conflicts with an existing Box item (HTTP 409: {message}). {untouched}"
                ),
            }
        }
        err if err.is_skippable_local_source_error() => {
            UploadFailureDecision::SkippedTransientLocal(err)
        }
        other => UploadFailureDecision::Propagate(ReconcileError::Transfer(other)),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record_classified_rejection(
    store: &StateStore,
    root_id: i64,
    rel_path: &str,
    local_path: &Path,
    local: &LocalSnapshotEntry,
    trust_inodes: bool,
    reason: UploadRejectionReason,
    category: &str,
    message: &str,
) -> Result<super::context::TransferOutcomeKind, ReconcileError> {
    let snap = snapshot_single_local_with_inodes(local_path, rel_path, trust_inodes)
        .unwrap_or_else(|_| local.clone());
    record_upload_rejection(
        store,
        root_id,
        rel_path,
        ItemType::File,
        snap.size,
        snap.mtime_ns,
        reason,
        category,
        message,
    )?;
    Ok(super::context::TransferOutcomeKind::UploadRejected)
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
