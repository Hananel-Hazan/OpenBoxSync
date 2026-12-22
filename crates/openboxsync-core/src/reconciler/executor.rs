use super::planner::{is_equal_or_under_any_prefix, is_strict_descendant_of, parent_rel_of};
use super::scanner::{check_windows_incompatible_remote_path, ignore_for_rel_prefix};
use super::*;
use crate::split_backup::{
    split_folder_name_for, update_split_backup_manifest_after_rename, upload_split_backup,
    OversizedFilePolicy, SplitBackupError, SplitBackupUploadOutcome, SplitBackupUploadRequest,
};

#[derive(Debug, Clone, Copy)]
pub(super) enum FolderMapScope<'a> {
    AllForRoot,
    None,
    PrefixAndAncestors(&'a str),
    MultiplePrefixes(&'a [String]),
    AncestorsOnly(&'a str),
}

#[derive(Debug, Clone, Copy)]
pub(super) enum RejectedScope<'a> {
    Prefix(&'a str),
    MultiplePrefixes(&'a [String]),
    DirectChildrenOf(&'a str),
}

pub(super) const UPLOAD_DB_BATCH_MAX_ITEMS: usize = 128;
pub(super) const UPLOAD_DB_BATCH_FLUSH_INTERVAL: Duration = Duration::from_secs(10);
pub(super) const UPLOAD_LAST_SYNC_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
pub(super) const UPLOAD_HEARTBEAT_LOG_INTERVAL: Duration = Duration::from_secs(300);
pub(super) const UPLOAD_HEARTBEAT_LOG_ITEMS: usize = 2_000;

struct UploadDbFlushBatch {
    items: Vec<TrackedItem>,
    activities: Vec<NewActivityEntry>,
    clear_rejected: Vec<String>,
    last_sync_at_utc: Option<String>,
}

/// Self-contained heavy-lane (`>= 20 MiB`) upload descriptor deferred from a streaming backup slice
/// so fast-lane (`< 20 MiB`) files and directory scans advance across slices without stalling at a
/// per-slice barrier while heavy workers stream multi-gigabyte uploads concurrently.
pub(super) struct DeferredHeavyUploadTask {
    pub(super) action: SyncAction,
    pub(super) folder_map: Arc<HashMap<String, String>>,
    pub(super) rejected_file_rels: Arc<HashSet<String>>,
}

#[derive(Default)]
pub(super) struct DeferredHeavySliceSink {
    pub(super) tasks: Vec<DeferredHeavyUploadTask>,
}

/// Case-insensitive path prefix check (`rel_path == p` or `rel_path` is a strict descendant of `p`)
/// against a set of already-lowercased normalized relative path prefixes.
pub(super) fn is_equal_or_under_any_prefix_ci(
    rel_path: &str,
    prefixes_lower: &HashSet<String>,
) -> bool {
    if prefixes_lower.is_empty() {
        return false;
    }
    let norm_lower = normalize_rel_path(rel_path).to_ascii_lowercase();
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

enum ParentBoxResolution {
    Found(String),
    VanishedLocal,
    RejectedParent {
        ancestor_prefix: String,
        reason: UploadRejectionReason,
    },
}

struct FolderAndMoveExecState {
    folder_id_map: HashMap<String, String>,
    rejected_folder_prefixes: Vec<(String, UploadRejectionReason, String)>,
    skipped_vanished_folder_prefixes: Vec<String>,
    blocked_replacement_paths_lower: HashSet<String>,
    existing_rejected_folder_rels: HashSet<String>,
    moved_folder_prefixes: Vec<(String, String)>,
    batch_relocated_prefixes: Vec<(String, String)>,
    reverted_403_folder_prefixes: Vec<(String, String)>,
    recovered_403_box_ids: HashSet<String>,
    actions_executed: usize,
    downloads: usize,
    remote_move_count: usize,
    local_move_count: usize,
    read_only_preserved: usize,
    read_only_restored: usize,
    uploads_rejected: usize,
    completed_create_remote: usize,
    total_create_remote: usize,
    completed_remote_moves: usize,
    total_remote_moves: usize,
}

/// Computes the current Box-side relative path of a pending folder move's source after any
/// enclosing ancestor folders have already moved in this batch.
fn effective_pending_move_source_lower(
    from_rel_path: &str,
    moved_folder_prefixes: &[(String, String)],
) -> String {
    for (from_pfx, to_pfx) in moved_folder_prefixes.iter().rev() {
        if let Some(tail) = from_rel_path
            .strip_prefix(from_pfx)
            .and_then(|s| s.strip_prefix('/'))
        {
            return format!("{to_pfx}/{tail}").to_ascii_lowercase();
        }
    }
    from_rel_path.to_ascii_lowercase()
}

/// Returns `true` when a pending move was already relocated along with an enclosing ancestor
/// folder in `moved_folder_prefixes` and only needs local metadata/`folder_id_map` bookkeeping.
fn is_move_relocated_with_ancestor(
    from_rel_path: &str,
    to_rel_path: &str,
    moved_folder_prefixes: &[(String, String)],
) -> bool {
    moved_folder_prefixes.iter().any(|(from_pfx, to_pfx)| {
        from_rel_path
            .strip_prefix(from_pfx)
            .and_then(|s| s.strip_prefix('/'))
            .is_some_and(|tail| to_rel_path == format!("{to_pfx}/{tail}"))
    })
}

async fn create_or_adopt_remote_folder(
    client: &BoxApiClient,
    parent_id: &str,
    name: &str,
) -> Result<BoxEntry, BoxApiError> {
    match client.create_folder(parent_id, name).await {
        Ok(entry) => Ok(entry),
        Err(BoxApiError::Conflict {
            code,
            message,
            conflicts,
            request_id,
        }) => {
            if let Some(exact_folder) = conflicts.iter().find(|c| {
                c.item_type == "folder" && !c.id.is_empty() && c.name.as_deref() == Some(name)
            }) {
                client.get_folder_info(&exact_folder.id).await
            } else if conflicts.is_empty() {
                if let Ok(items) = client.list_all_folder_items(parent_id).await {
                    let mut case_or_type_sibling: Option<BoxEntry> = None;
                    for entry in items {
                        let is_active = entry.item_status.as_deref().is_none_or(|s| s == "active");
                        if !is_active {
                            continue;
                        }
                        if entry.item_type == "folder" && entry.name == name {
                            return Ok(entry);
                        }
                        if case_or_type_sibling.is_none() && entry.name.eq_ignore_ascii_case(name) {
                            case_or_type_sibling = Some(entry);
                        }
                    }
                    if let Some(sib) = case_or_type_sibling {
                        return Err(BoxApiError::Conflict {
                            code: Some("item_name_in_use".to_string()),
                            message,
                            conflicts: vec![crate::box_api::BoxConflictItem {
                                id: sib.id,
                                item_type: sib.item_type,
                                name: Some(sib.name),
                            }],
                            request_id,
                        });
                    }
                }
                Err(BoxApiError::Conflict {
                    code,
                    message,
                    conflicts,
                    request_id,
                })
            } else {
                Err(BoxApiError::Conflict {
                    code,
                    message,
                    conflicts,
                    request_id,
                })
            }
        }
        Err(err) => Err(err),
    }
}

#[allow(clippy::too_many_arguments)]
async fn resolve_or_heal_parent_box_id(
    client: &BoxApiClient,
    store: &StateStore,
    root_id: i64,
    root_box_folder_id: &str,
    root_dir: &Path,
    rel_path: &str,
    trust_inodes: bool,
    folder_id_map: &mut HashMap<String, String>,
    skipped_vanished_folder_prefixes: &mut Vec<String>,
    rejected_folder_prefixes: &mut Vec<(String, UploadRejectionReason, String)>,
    blocked_replacement_paths_lower: &HashSet<String>,
    uploads_rejected: &mut usize,
    cancel: Option<&CancelSignal>,
) -> Result<ParentBoxResolution, ReconcileError> {
    let missing_parent = match resolve_parent_box_id(rel_path, root_box_folder_id, folder_id_map) {
        Ok(parent_id) => return Ok(ParentBoxResolution::Found(parent_id)),
        Err(ReconcileError::MissingParentFolder(mp)) => mp,
        Err(other) => return Err(other),
    };

    check_cancelled(cancel)?;
    if is_equal_or_under_any_prefix(&missing_parent, skipped_vanished_folder_prefixes) {
        return Ok(ParentBoxResolution::VanishedLocal);
    }
    if let Some((anc_pfx, anc_reason, _)) = rejected_folder_prefixes
        .iter()
        .find(|(pfx, _, _)| missing_parent == *pfx || is_strict_descendant_of(&missing_parent, pfx))
    {
        return Ok(ParentBoxResolution::RejectedParent {
            ancestor_prefix: anc_pfx.clone(),
            reason: *anc_reason,
        });
    }
    if is_equal_or_under_any_prefix_ci(&missing_parent, blocked_replacement_paths_lower) {
        return Ok(ParentBoxResolution::RejectedParent {
            ancestor_prefix: missing_parent,
            reason: UploadRejectionReason::Forbidden,
        });
    }

    let item_os = to_os_fs_path(&rel_path_to_local_path(root_dir, rel_path));
    let parent_os = to_os_fs_path(&rel_path_to_local_path(root_dir, &missing_parent));
    let item_vanished = matches!(
        fs::symlink_metadata(&item_os),
        Err(ref e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory)
    );
    let parent_missing_or_not_dir = match fs::symlink_metadata(&parent_os) {
        Ok(m) => !m.is_dir() || m.file_type().is_symlink(),
        Err(ref e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            true
        }
        Err(_) => false,
    };
    if item_vanished || parent_missing_or_not_dir {
        if parent_missing_or_not_dir {
            skipped_vanished_folder_prefixes.push(missing_parent.clone());
        }
        let msg = if parent_missing_or_not_dir {
            format!(
                "Skipped '{rel_path}' because local parent folder '{missing_parent}' was removed or changed type before sync"
            )
        } else {
            format!("Skipped '{rel_path}' because local path was removed before sync")
        };
        tracing::info!(root_id, rel_path, missing_parent = %missing_parent, "{msg}");
        let _ = store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Info,
            category: "upload_skipped_local".to_string(),
            sync_root_id: Some(root_id),
            box_id: None,
            rel_path: Some(rel_path.to_string()),
            message: msg,
            details_json: None,
        });
        return Ok(ParentBoxResolution::VanishedLocal);
    }

    // Local ancestors exist on disk: lazily hydrate from SQLite or heal missing ancestor folders
    // on Box shallowest-first so concurrent local directory churn never aborts the root.
    let norm = normalize_rel_path(rel_path);
    let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    if parts.len() <= 1 {
        return Ok(ParentBoxResolution::Found(root_box_folder_id.to_string()));
    }
    let mut current_parent = root_box_folder_id.to_string();
    let mut accum = String::new();
    for segment in &parts[..parts.len() - 1] {
        check_cancelled(cancel)?;
        accum = if accum.is_empty() {
            (*segment).to_string()
        } else {
            format!("{accum}/{segment}")
        };
        if let Some(existing_id) = folder_id_map.get(&accum) {
            current_parent = existing_id.clone();
            continue;
        }
        if is_equal_or_under_any_prefix(&accum, skipped_vanished_folder_prefixes) {
            return Ok(ParentBoxResolution::VanishedLocal);
        }
        if let Some((anc_pfx, anc_reason, _)) = rejected_folder_prefixes
            .iter()
            .find(|(pfx, _, _)| accum == *pfx || is_strict_descendant_of(&accum, pfx))
        {
            return Ok(ParentBoxResolution::RejectedParent {
                ancestor_prefix: anc_pfx.clone(),
                reason: *anc_reason,
            });
        }
        if is_equal_or_under_any_prefix_ci(&accum, blocked_replacement_paths_lower) {
            return Ok(ParentBoxResolution::RejectedParent {
                ancestor_prefix: accum,
                reason: UploadRejectionReason::Forbidden,
            });
        }
        if let Some(tracked) = store.get_tracked_item_by_rel_path(root_id, &accum)? {
            if tracked.item_type == ItemType::Folder {
                folder_id_map.insert(accum.clone(), tracked.box_id.clone());
                current_parent = tracked.box_id;
                continue;
            }
        }

        let anc_local = rel_path_to_local_path(root_dir, &accum);
        let anc_os = to_os_fs_path(&anc_local);
        let anc_meta = match fs::symlink_metadata(&anc_os) {
            Ok(m) if m.is_dir() && !m.file_type().is_symlink() => m,
            Ok(_) => {
                skipped_vanished_folder_prefixes.push(accum.clone());
                let msg = format!(
                    "Skipped healing folder '{accum}' because local path is no longer a directory"
                );
                let _ = store.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Info,
                    category: "upload_skipped_local".to_string(),
                    sync_root_id: Some(root_id),
                    box_id: None,
                    rel_path: Some(accum),
                    message: msg,
                    details_json: None,
                });
                return Ok(ParentBoxResolution::VanishedLocal);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                skipped_vanished_folder_prefixes.push(accum.clone());
                let msg = format!(
                    "Skipped healing folder '{accum}' because local directory was removed before sync"
                );
                let _ = store.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Info,
                    category: "upload_skipped_local".to_string(),
                    sync_root_id: Some(root_id),
                    box_id: None,
                    rel_path: Some(accum),
                    message: msg,
                    details_json: None,
                });
                return Ok(ParentBoxResolution::VanishedLocal);
            }
            Err(e) => return Err(ReconcileError::Io(e)),
        };
        let anc_mtime_ns = metadata_mtime_ns(&anc_meta).unwrap_or(0);

        let created = match await_cancellable_api(
            cancel,
            create_or_adopt_remote_folder(client, &current_parent, segment),
        )
        .await
        {
            Ok(entry) => {
                if store.has_split_backups_for_root(root_id).unwrap_or(false) {
                    if let Some(split_rec) = store.get_split_backup_by_folder_id(&entry.id)? {
                        let warn_msg = format!(
                            "Cannot create folder '{accum}': name collides with OpenBoxSync split backup folder for '{}'. Rename or move the local folder to sync.",
                            split_rec.rel_path
                        );
                        record_upload_rejection(
                            store,
                            root_id,
                            &accum,
                            ItemType::Folder,
                            0,
                            anc_mtime_ns,
                            UploadRejectionReason::NameConflict,
                            "name_conflict",
                            &warn_msg,
                        )?;
                        rejected_folder_prefixes.push((
                            accum.clone(),
                            UploadRejectionReason::NameConflict,
                            warn_msg,
                        ));
                        *uploads_rejected += 1;
                        return Ok(ParentBoxResolution::RejectedParent {
                            ancestor_prefix: accum,
                            reason: UploadRejectionReason::NameConflict,
                        });
                    }
                }
                entry
            }
            Err(ReconcileError::Api(BoxApiError::Forbidden { message, .. })) => {
                let warn_msg = format!(
                    "Cannot create folder '{accum}': Box parent folder is read-only (HTTP 403: {message}). Local folder kept untouched."
                );
                record_upload_rejection(
                    store,
                    root_id,
                    &accum,
                    ItemType::Folder,
                    0,
                    anc_mtime_ns,
                    UploadRejectionReason::Forbidden,
                    "upload_rejected",
                    &warn_msg,
                )?;
                rejected_folder_prefixes.push((
                    accum.clone(),
                    UploadRejectionReason::Forbidden,
                    warn_msg,
                ));
                *uploads_rejected += 1;
                return Ok(ParentBoxResolution::RejectedParent {
                    ancestor_prefix: accum,
                    reason: UploadRejectionReason::Forbidden,
                });
            }
            Err(ReconcileError::Api(BoxApiError::StorageQuotaExceeded {
                status, message, ..
            })) => {
                let warn_msg = format!(
                    "Cannot create folder '{accum}': Box storage quota is full (HTTP {status}: {message}). Local folder kept untouched."
                );
                record_upload_rejection(
                    store,
                    root_id,
                    &accum,
                    ItemType::Folder,
                    0,
                    anc_mtime_ns,
                    UploadRejectionReason::StorageQuotaExceeded,
                    "upload_rejected",
                    &warn_msg,
                )?;
                rejected_folder_prefixes.push((
                    accum.clone(),
                    UploadRejectionReason::StorageQuotaExceeded,
                    warn_msg,
                ));
                *uploads_rejected += 1;
                return Ok(ParentBoxResolution::RejectedParent {
                    ancestor_prefix: accum,
                    reason: UploadRejectionReason::StorageQuotaExceeded,
                });
            }
            Err(ReconcileError::Api(ref err @ BoxApiError::Conflict { ref message, .. }))
                if err.is_item_name_in_use() =>
            {
                let warn_msg = format!(
                    "Cannot create folder '{accum}': name conflicts with an existing item on Box (HTTP 409: {message}). Rename the local folder to sync."
                );
                record_upload_rejection(
                    store,
                    root_id,
                    &accum,
                    ItemType::Folder,
                    0,
                    anc_mtime_ns,
                    UploadRejectionReason::NameConflict,
                    "name_conflict",
                    &warn_msg,
                )?;
                rejected_folder_prefixes.push((
                    accum.clone(),
                    UploadRejectionReason::NameConflict,
                    warn_msg,
                ));
                *uploads_rejected += 1;
                return Ok(ParentBoxResolution::RejectedParent {
                    ancestor_prefix: accum,
                    reason: UploadRejectionReason::NameConflict,
                });
            }
            Err(ReconcileError::Api(BoxApiError::Api {
                status: 400,
                code: Some(ref code),
                ref message,
                ..
            })) if matches!(code.as_str(), "item_name_too_long" | "item_name_invalid") => {
                let warn_msg = format!(
                    "Cannot create folder '{accum}': Box rejected the folder name (HTTP 400 {code}: {message}). Rename the local folder to sync."
                );
                record_upload_rejection(
                    store,
                    root_id,
                    &accum,
                    ItemType::Folder,
                    0,
                    anc_mtime_ns,
                    UploadRejectionReason::NameConflict,
                    "name_conflict",
                    &warn_msg,
                )?;
                rejected_folder_prefixes.push((
                    accum.clone(),
                    UploadRejectionReason::NameConflict,
                    warn_msg,
                ));
                *uploads_rejected += 1;
                return Ok(ParentBoxResolution::RejectedParent {
                    ancestor_prefix: accum,
                    reason: UploadRejectionReason::NameConflict,
                });
            }
            Err(err) => return Err(err),
        };

        let local_snap = snapshot_single_local_with_inodes(&anc_local, &accum, trust_inodes).ok();
        store.upsert_tracked_item(&tracked_from_box_entry(
            root_id,
            &created,
            &accum,
            local_snap.as_ref(),
            None,
            Some(&current_parent),
        ))?;
        folder_id_map.insert(accum.clone(), created.id.clone());
        current_parent = created.id;
    }

    Ok(ParentBoxResolution::Found(current_parent))
}

fn resolve_transfer_parent_or_skip_vanished(
    store: &StateStore,
    root_id: i64,
    root_box_folder_id: &str,
    root_dir: &Path,
    folder_id_map: &HashMap<String, String>,
    rel_path: &str,
) -> Result<Option<String>, ReconcileError> {
    match resolve_parent_box_id(rel_path, root_box_folder_id, folder_id_map) {
        Ok(id) => Ok(Some(id)),
        Err(ReconcileError::MissingParentFolder(missing_parent)) => {
            if let Ok(Some(tracked)) = store.get_tracked_item_by_rel_path(root_id, &missing_parent)
            {
                if tracked.item_type == ItemType::Folder {
                    return Ok(Some(tracked.box_id));
                }
            }
            let local_os = to_os_fs_path(&rel_path_to_local_path(root_dir, rel_path));
            let parent_os = to_os_fs_path(&rel_path_to_local_path(root_dir, &missing_parent));
            let item_vanished = matches!(
                fs::symlink_metadata(&local_os),
                Err(ref e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    )
            );
            let parent_vanished = match fs::symlink_metadata(&parent_os) {
                Ok(m) => !m.is_dir() || m.file_type().is_symlink(),
                Err(ref e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    true
                }
                Err(_) => false,
            };
            if item_vanished || parent_vanished {
                let msg = format!(
                    "Skipped uploading '{rel_path}': local file or parent folder '{missing_parent}' vanished before upload"
                );
                tracing::info!(
                    root_id,
                    rel_path,
                    missing_parent = %missing_parent,
                    "{msg}"
                );
                let _ = store.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Info,
                    category: "upload_skipped_local".to_string(),
                    sync_root_id: Some(root_id),
                    box_id: None,
                    rel_path: Some(rel_path.to_string()),
                    message: msg,
                    details_json: None,
                });
                return Ok(None);
            }
            Err(ReconcileError::MissingParentFolder(missing_parent))
        }
        Err(err) => Err(err),
    }
}

impl SyncEngine {
    pub(super) fn sync_scan_warnings(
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

    pub(super) fn filter_unchanged_rejected_actions(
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

    pub(super) async fn execute_plan(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        trust_inodes: bool,
        case_collisions_skipped: usize,
        actions: Vec<SyncAction>,
    ) -> Result<SyncRunReport, ReconcileError> {
        self.execute_plan_with_hooks(
            root,
            root_dir,
            trust_inodes,
            case_collisions_skipped,
            actions,
            None,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn execute_plan_with_hooks(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        trust_inodes: bool,
        case_collisions_skipped: usize,
        actions: Vec<SyncAction>,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        self.execute_plan_with_hooks_scoped(
            root,
            root_dir,
            trust_inodes,
            case_collisions_skipped,
            actions,
            FolderMapScope::AllForRoot,
            cancel,
            progress,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn execute_plan_with_hooks_scoped(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        trust_inodes: bool,
        case_collisions_skipped: usize,
        actions: Vec<SyncAction>,
        folder_map_scope: FolderMapScope<'_>,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        self.execute_plan_with_hooks_scoped_and_heavy_sink(
            root,
            root_dir,
            trust_inodes,
            case_collisions_skipped,
            actions,
            folder_map_scope,
            None,
            None,
            cancel,
            progress,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn execute_plan_with_hooks_scoped_and_heavy_sink(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        trust_inodes: bool,
        case_collisions_skipped: usize,
        actions: Vec<SyncAction>,
        folder_map_scope: FolderMapScope<'_>,
        deferred_heavy_sink: Option<&mut DeferredHeavySliceSink>,
        yield_probe: Option<&BackupYieldProbe>,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        // Heap-allocate the large reconciler executor state machine so deep sync call chains
        // never blow 2 MiB debug-test or 1 MiB Windows thread stacks.
        Box::pin(self.execute_plan_with_hooks_scoped_and_heavy_sink_inner(
            root,
            root_dir,
            trust_inodes,
            case_collisions_skipped,
            actions,
            folder_map_scope,
            deferred_heavy_sink,
            yield_probe,
            cancel,
            progress,
        ))
        .await
    }

    async fn delete_remote_item_or_split_backup(
        &self,
        root: &SyncRoot,
        box_id: &str,
        item_type: ItemType,
        etag: Option<&str>,
    ) -> Result<Result<(), BoxApiError>, ReconcileError> {
        match item_type {
            ItemType::File => {
                if root.sync_mode == SyncMode::BackupUploadOnly
                    && self
                        .store
                        .has_split_backups_for_root(root.id)
                        .unwrap_or(false)
                {
                    if let Some(split_rec) = self.store.get_split_backup_by_folder_id(box_id)? {
                        return Ok(self
                            .client
                            .delete_folder(&split_rec.split_folder_box_id, true, None)
                            .await);
                    }
                }
                Ok(self.client.delete_file(box_id, etag).await)
            }
            ItemType::Folder => Ok(self.client.delete_folder(box_id, true, etag).await),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_plan_with_hooks_scoped_and_heavy_sink_inner(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        trust_inodes: bool,
        case_collisions_skipped: usize,
        actions: Vec<SyncAction>,
        folder_map_scope: FolderMapScope<'_>,
        deferred_heavy_sink: Option<&mut DeferredHeavySliceSink>,
        yield_probe: Option<&BackupYieldProbe>,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        check_cancelled(cancel)?;
        let oversized_policy = if root.sync_mode == SyncMode::BackupUploadOnly {
            self.store
                .get_root_oversized_file_policy(root.id)
                .unwrap_or_default()
        } else {
            OversizedFilePolicy::Skip
        };
        let actions = if root.sync_mode == SyncMode::BackupUploadOnly {
            transform_actions_for_backup_upload_only(root_dir, trust_inodes, actions)
        } else {
            actions
        };
        let mut folder_id_map: HashMap<String, String> = HashMap::new();
        match folder_map_scope {
            FolderMapScope::None => {}
            FolderMapScope::AncestorsOnly(dir_rel) => {
                for item in self.store.list_tracked_ancestor_folders(root.id, dir_rel)? {
                    folder_id_map.insert(item.rel_path, item.box_id);
                }
            }
            FolderMapScope::PrefixAndAncestors(prefix) => {
                for item in self.store.list_tracked_folders_by_prefix(root.id, prefix)? {
                    folder_id_map.insert(item.rel_path, item.box_id);
                }
            }
            FolderMapScope::MultiplePrefixes(prefixes) => {
                for prefix in prefixes {
                    for item in self.store.list_tracked_folders_by_prefix(root.id, prefix)? {
                        folder_id_map.insert(item.rel_path, item.box_id);
                    }
                }
            }
            FolderMapScope::AllForRoot => {
                for item in self.store.list_tracked_folders_for_root(root.id)? {
                    folder_id_map.insert(item.rel_path, item.box_id);
                }
            }
        }

        let mut untracks = Vec::new();
        let mut create_local_folders = Vec::new();
        let mut local_moves = Vec::new();
        let mut create_remote_folders = Vec::new();
        let mut remote_moves = Vec::new();
        let mut adopts = Vec::new();
        let mut large_conflicts = Vec::new();
        let mut transfers = Vec::new();
        let mut delete_locals = Vec::new();
        let mut delete_remotes = Vec::new();

        for action in actions {
            match action {
                SyncAction::UntrackItem { box_id } => untracks.push(box_id),
                SyncAction::CreateLocalFolder { remote } => create_local_folders.push(remote),
                a @ SyncAction::LocalMoveRename { .. } => local_moves.push(a),
                a @ SyncAction::CreateRemoteFolder { .. } => create_remote_folders.push(a),
                a @ SyncAction::RemoteMoveRename { .. } => remote_moves.push(a),
                a @ SyncAction::AdoptExisting { .. } => adopts.push(a),
                a @ SyncAction::FlagLargeConflict { .. } => large_conflicts.push(a),
                a @ (SyncAction::UploadNewFile { .. }
                | SyncAction::UploadFileVersion { .. }
                | SyncAction::DownloadFile { .. }
                | SyncAction::ResolveSmallConflict { .. }) => transfers.push(a),
                a @ SyncAction::DeleteLocal { .. } => delete_locals.push(a),
                a @ SyncAction::DeleteRemote { .. } => delete_remotes.push(a),
            }
        }

        // Only allocate `non_delete_rel_paths` when `delete_remotes` actually contains folder
        // delete candidates (saves hundreds of thousands of cloned path Strings during large
        // initial syncs and all `BackupUploadOnly` passes where `delete_remotes` is empty).
        let mut non_delete_rel_paths: Vec<String> = Vec::new();
        if delete_remotes.iter().any(|a| {
            matches!(
                a,
                SyncAction::DeleteRemote {
                    item_type: ItemType::Folder,
                    ..
                }
            )
        }) {
            for remote in &create_local_folders {
                non_delete_rel_paths.push(remote.rel_path.clone());
            }
            for a in &local_moves {
                if let SyncAction::LocalMoveRename {
                    from_rel_path,
                    to_rel_path,
                    ..
                } = a
                {
                    non_delete_rel_paths.push(from_rel_path.clone());
                    non_delete_rel_paths.push(to_rel_path.clone());
                }
            }
            for a in &create_remote_folders {
                if let SyncAction::CreateRemoteFolder { local } = a {
                    non_delete_rel_paths.push(local.rel_path.clone());
                }
            }
            for a in &remote_moves {
                if let SyncAction::RemoteMoveRename {
                    from_rel_path,
                    to_rel_path,
                    ..
                } = a
                {
                    non_delete_rel_paths.push(from_rel_path.clone());
                    non_delete_rel_paths.push(to_rel_path.clone());
                }
            }
            for a in &adopts {
                if let SyncAction::AdoptExisting { local, .. } = a {
                    non_delete_rel_paths.push(local.rel_path.clone());
                }
            }
            for a in &large_conflicts {
                if let SyncAction::FlagLargeConflict { rel_path, .. } = a {
                    non_delete_rel_paths.push(rel_path.clone());
                }
            }
            for a in &transfers {
                match a {
                    SyncAction::UploadNewFile { local }
                    | SyncAction::UploadFileVersion { local, .. } => {
                        non_delete_rel_paths.push(local.rel_path.clone());
                    }
                    SyncAction::ResolveSmallConflict { rel_path, .. } => {
                        non_delete_rel_paths.push(rel_path.clone());
                    }
                    SyncAction::DownloadFile { remote } => {
                        non_delete_rel_paths.push(remote.rel_path.clone());
                    }
                    _ => {}
                }
            }
            for a in &delete_locals {
                if let SyncAction::DeleteLocal { rel_path, .. } = a {
                    non_delete_rel_paths.push(rel_path.clone());
                }
            }
        }

        let mut actions_executed = 0usize;
        let mut uploads = 0usize;
        let mut downloads = 0usize;
        let mut remote_move_count = 0usize;
        let mut local_move_count = 0usize;
        let mut remote_delete_count = 0usize;
        let mut local_delete_count = 0usize;
        let mut small_conflicts_resolved = 0usize;
        let mut large_conflicts_flagged = 0usize;
        let mut read_only_preserved = 0usize;
        let mut read_only_restored = 0usize;
        let mut uploads_rejected = 0usize;

        if !untracks.is_empty() {
            let untrack_set: HashSet<&str> = untracks.iter().map(String::as_str).collect();
            folder_id_map.retain(|_, fid| !untrack_set.contains(fid.as_str()));
            actions_executed += self.store.bulk_delete_tracked_items(&untracks)?;
        }

        create_local_folders.sort_by_key(|r| path_depth(&r.rel_path));
        let mut pending_local_folder_batch: Vec<TrackedItem> =
            Vec::with_capacity(FOLDER_CREATE_DB_BATCH_SIZE);
        for remote in create_local_folders {
            if cancel.is_some_and(CancelSignal::is_cancelled) {
                if !pending_local_folder_batch.is_empty() {
                    self.store
                        .bulk_upsert_tracked_items(&pending_local_folder_batch)?;
                }
                return Err(ReconcileError::Cancelled);
            }
            if check_windows_incompatible_remote_path(
                &self.store,
                root.id,
                &remote.box_id,
                &remote.rel_path,
                self.enforce_windows_filename_rules,
            ) {
                continue;
            }
            self.notify_local_write_path(root.id, &remote.rel_path, Duration::from_millis(800));
            let local_path = rel_path_to_local_path(root_dir, &remote.rel_path);
            if let Err(err) = fs::create_dir_all(&local_path) {
                if !pending_local_folder_batch.is_empty() {
                    let _ = self
                        .store
                        .bulk_upsert_tracked_items(&pending_local_folder_batch);
                }
                return Err(ReconcileError::Io(err));
            }
            folder_id_map.insert(remote.rel_path.clone(), remote.box_id.clone());
            pending_local_folder_batch.push(tracked_from_remote_and_path(
                &remote,
                root.id,
                &local_path,
                trust_inodes,
            )?);
            actions_executed += 1;
            if pending_local_folder_batch.len() >= FOLDER_CREATE_DB_BATCH_SIZE {
                self.store
                    .bulk_upsert_tracked_items(&pending_local_folder_batch)?;
                pending_local_folder_batch.clear();
            }
        }
        if !pending_local_folder_batch.is_empty() {
            self.store
                .bulk_upsert_tracked_items(&pending_local_folder_batch)?;
        }

        local_moves.sort_by_key(|a| match a {
            SyncAction::LocalMoveRename { from_rel_path, .. } => path_depth(from_rel_path),
            _ => 0,
        });
        for mv in local_moves {
            check_cancelled(cancel)?;
            if let SyncAction::LocalMoveRename {
                box_id,
                from_rel_path,
                to_rel_path,
                item_type,
                remote,
                also_download,
            } = mv
            {
                if check_windows_incompatible_remote_path(
                    &self.store,
                    root.id,
                    &box_id,
                    &to_rel_path,
                    self.enforce_windows_filename_rules,
                ) {
                    continue;
                }
                self.notify_local_write_path(root.id, &from_rel_path, Duration::from_millis(800));
                self.notify_local_write_path(root.id, &to_rel_path, Duration::from_secs(30));
                let src = rel_path_to_local_path(root_dir, &from_rel_path);
                let dst = rel_path_to_local_path(root_dir, &to_rel_path);
                let mut effective_also_download = also_download;
                if src.exists() {
                    if let Some(parent) = dst.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    rename_with_lock_retry(&src, &dst)?;
                    local_move_count += 1;
                } else if !dst.exists() {
                    if item_type == ItemType::Folder {
                        fs::create_dir_all(&dst)?;
                    } else {
                        effective_also_download = true;
                    }
                }
                if item_type == ItemType::Folder {
                    folder_id_map.remove(&from_rel_path);
                    folder_id_map.insert(to_rel_path.clone(), box_id.clone());
                }
                if effective_also_download && item_type == ItemType::File {
                    let dl = download_file_resumable(
                        &self.client,
                        &self.store,
                        &DownloadRequest {
                            sync_root_id: root.id,
                            box_file_id: &remote.box_id,
                            rel_path: &to_rel_path,
                            target_path: &dst,
                            expected_etag: remote.etag.as_deref(),
                            expected_sha1: remote.sha1.as_deref(),
                            expected_size: Some(remote.size),
                            content_modified_at: remote.effective_modified_at(),
                        },
                    )
                    .await?;
                    self.store.upsert_tracked_item(&tracked_from_download(
                        root.id,
                        &remote,
                        &dl,
                        trust_inodes,
                    ))?;
                    self.notify_local_write_path(root.id, &to_rel_path, Duration::from_millis(800));
                    downloads += 1;
                } else {
                    self.notify_local_write_path(root.id, &to_rel_path, Duration::from_millis(800));
                    self.store
                        .upsert_tracked_item(&tracked_from_remote_and_path(
                            &remote,
                            root.id,
                            &dst,
                            trust_inodes,
                        )?)?;
                }
                actions_executed += 1;
            }
        }

        // Partition any type-replacement or case-only replacement remote deletes (where a tracked
        // File was replaced locally by a Folder, a tracked Folder was replaced by a File, or a
        // case-collision winner like `report.pdf` was deleted so `Report.pdf` can upload) so the
        // old remote Box item is removed BEFORE creating the replacement folder or uploading the
        // replacement file. Skip allocating the lowercase target set completely when
        // `delete_remotes` is empty (initial syncs and all `BackupUploadOnly` passes).
        let mut pre_replacement_deletes = Vec::new();
        if !delete_remotes.is_empty() {
            let mut replacement_target_rels_lower: HashSet<String> = HashSet::new();
            for a in &create_remote_folders {
                if let SyncAction::CreateRemoteFolder { local } = a {
                    replacement_target_rels_lower.insert(local.rel_path.to_ascii_lowercase());
                }
            }
            for a in &transfers {
                if let SyncAction::UploadNewFile { local } = a {
                    replacement_target_rels_lower.insert(local.rel_path.to_ascii_lowercase());
                }
            }
            let mut replacement_folder_prefixes: Vec<String> = Vec::new();
            for a in &delete_remotes {
                if let SyncAction::DeleteRemote {
                    rel_path,
                    item_type: ItemType::Folder,
                    ..
                } = a
                {
                    if replacement_target_rels_lower.contains(&rel_path.to_ascii_lowercase()) {
                        replacement_folder_prefixes.push(rel_path.clone());
                    }
                }
            }
            let mut deferred_delete_remotes = Vec::with_capacity(delete_remotes.len());
            for a in delete_remotes {
                let is_pre = match &a {
                    SyncAction::DeleteRemote { rel_path, .. } => {
                        replacement_target_rels_lower.contains(&rel_path.to_ascii_lowercase())
                            || is_equal_or_under_any_prefix(rel_path, &replacement_folder_prefixes)
                    }
                    _ => false,
                };
                if is_pre {
                    pre_replacement_deletes.push(a);
                } else {
                    deferred_delete_remotes.push(a);
                }
            }
            delete_remotes = deferred_delete_remotes;
        }

        let mut rejected_folder_prefixes: Vec<(String, UploadRejectionReason, String)> = Vec::new();
        let mut blocked_replacement_paths_lower: HashSet<String> = HashSet::new();

        if !pre_replacement_deletes.is_empty() {
            check_cancelled(cancel)?;
            self.verify_sync_root_marker(root, root_dir)?;
            pre_replacement_deletes.sort_by(|a, b| match (a, b) {
                (
                    SyncAction::DeleteRemote { rel_path: pa, .. },
                    SyncAction::DeleteRemote { rel_path: pb, .. },
                ) => path_depth(pb).cmp(&path_depth(pa)).then_with(|| pb.cmp(pa)),
                _ => std::cmp::Ordering::Equal,
            });
            for action in pre_replacement_deletes {
                check_cancelled(cancel)?;
                if let SyncAction::DeleteRemote {
                    box_id,
                    rel_path,
                    item_type,
                    etag,
                } = action
                {
                    let res = self
                        .delete_remote_item_or_split_backup(
                            root,
                            &box_id,
                            item_type,
                            etag.as_deref(),
                        )
                        .await?;
                    match res {
                        Ok(()) | Err(BoxApiError::NotFound(_)) => {
                            if item_type == ItemType::Folder {
                                folder_id_map.remove(&rel_path);
                            }
                            self.store.delete_tracked_item(&box_id)?;
                            remote_delete_count += 1;
                            actions_executed += 1;
                        }
                        Err(BoxApiError::Forbidden { message, .. }) => {
                            let warn_msg = format!(
                                "Cannot replace read-only Box item '{rel_path}' (HTTP 403: {message}); local replacement skipped"
                            );
                            let _ = record_upload_rejection(
                                &self.store,
                                root.id,
                                &rel_path,
                                item_type,
                                0,
                                0,
                                UploadRejectionReason::Forbidden,
                                "upload_rejected",
                                &warn_msg,
                            );
                            blocked_replacement_paths_lower.insert(rel_path.to_ascii_lowercase());
                            rejected_folder_prefixes.push((
                                rel_path,
                                UploadRejectionReason::Forbidden,
                                warn_msg,
                            ));
                            uploads_rejected += 1;
                        }
                        Err(err) => return Err(ReconcileError::Api(err)),
                    }
                }
            }
        }

        let existing_rejected_folder_rels: HashSet<String> = if !create_remote_folders.is_empty() {
            self.store
                .list_rejected_uploads_for_root(root.id)?
                .into_iter()
                .filter(|r| r.item_type == ItemType::Folder)
                .map(|r| r.rel_path)
                .collect()
        } else {
            HashSet::new()
        };

        let mut folder_move_state = FolderAndMoveExecState {
            folder_id_map,
            rejected_folder_prefixes,
            skipped_vanished_folder_prefixes: Vec::new(),
            blocked_replacement_paths_lower,
            existing_rejected_folder_rels,
            moved_folder_prefixes: Vec::new(),
            batch_relocated_prefixes: Vec::new(),
            reverted_403_folder_prefixes: Vec::new(),
            recovered_403_box_ids: HashSet::new(),
            actions_executed,
            downloads,
            remote_move_count,
            local_move_count,
            read_only_preserved,
            read_only_restored,
            uploads_rejected,
            completed_create_remote: 0,
            total_create_remote: create_remote_folders.len(),
            completed_remote_moves: 0,
            total_remote_moves: remote_moves.len(),
        };

        // Partition `remote_moves` into folder moves (scheduled jointly with `CreateRemoteFolder`
        // via a dependency-driven topological wave loop) and file moves (executed once every folder
        // move and subfolder creation has populated `folder_id_map`).
        let mut pending_folder_moves: Vec<SyncAction> = Vec::new();
        let mut file_moves: Vec<SyncAction> = Vec::new();
        for action in remote_moves {
            match &action {
                SyncAction::RemoteMoveRename {
                    item_type: ItemType::Folder,
                    ..
                } => pending_folder_moves.push(action),
                _ => file_moves.push(action),
            }
        }
        order_remote_moves(&mut pending_folder_moves);

        let mut pending_folder_creates: Vec<(String, String, LocalSnapshotEntry)> =
            Vec::with_capacity(create_remote_folders.len());
        for action in create_remote_folders {
            if let SyncAction::CreateRemoteFolder { local } = action {
                let local = *local;
                let rel_path = local.rel_path.clone();
                let name = local.name.clone();
                pending_folder_creates.push((rel_path, name, local));
            }
        }
        pending_folder_creates.sort_by(|a, b| {
            path_depth(&a.0)
                .cmp(&path_depth(&b.0))
                .then_with(|| a.0.cmp(&b.0))
        });

        // Kahn-style topological wave scheduler across folder moves and folder creates:
        // A folder op is ready in the current wave iff:
        //   (a) its destination parent is already resolved in `folder_id_map` (or is the root), AND
        //   (b) no other still-pending folder move still occupies `target_rel_path` on Box.
        // This handles arbitrary multi-level move/create/vacate chains (e.g. `mkdir -p x/y &&
        // mv a x/y/a && mkdir -p a/new_sub`) without premature adoption or `MissingParentFolder`.
        while !pending_folder_moves.is_empty() || !pending_folder_creates.is_empty() {
            check_cancelled(cancel)?;

            // Collect Box-side source paths still occupied by pending non-ancestor-relocated moves.
            let mut occupied_move_sources_lower: HashMap<String, usize> =
                HashMap::with_capacity(pending_folder_moves.len());
            for mv in &pending_folder_moves {
                if let SyncAction::RemoteMoveRename {
                    from_rel_path,
                    to_rel_path,
                    ..
                } = mv
                {
                    if !is_move_relocated_with_ancestor(
                        from_rel_path,
                        to_rel_path,
                        &folder_move_state.moved_folder_prefixes,
                    ) {
                        let eff_src = effective_pending_move_source_lower(
                            from_rel_path,
                            &folder_move_state.moved_folder_prefixes,
                        );
                        *occupied_move_sources_lower.entry(eff_src).or_insert(0) += 1;
                    }
                }
            }

            // 1. Extract all ready folder moves in this wave.
            let mut ready_moves: Vec<SyncAction> = Vec::new();
            let mut deferred_moves: Vec<SyncAction> =
                Vec::with_capacity(pending_folder_moves.len());
            for mv in pending_folder_moves.drain(..) {
                let is_ready = match &mv {
                    SyncAction::RemoteMoveRename {
                        from_rel_path,
                        to_rel_path,
                        ..
                    } => {
                        if is_move_relocated_with_ancestor(
                            from_rel_path,
                            to_rel_path,
                            &folder_move_state.moved_folder_prefixes,
                        ) {
                            true
                        } else {
                            let parent_ready = resolve_parent_box_id(
                                to_rel_path,
                                &root.box_folder_id,
                                &folder_move_state.folder_id_map,
                            )
                            .is_ok();
                            if !parent_ready {
                                false
                            } else {
                                let eff_src = effective_pending_move_source_lower(
                                    from_rel_path,
                                    &folder_move_state.moved_folder_prefixes,
                                );
                                let dst_lower = to_rel_path.to_ascii_lowercase();
                                let blockers = occupied_move_sources_lower
                                    .get(&dst_lower)
                                    .copied()
                                    .unwrap_or(0);
                                let self_blocks = usize::from(eff_src == dst_lower);
                                blockers <= self_blocks
                            }
                        }
                    }
                    _ => true,
                };
                if is_ready {
                    ready_moves.push(mv);
                } else {
                    deferred_moves.push(mv);
                }
            }
            pending_folder_moves = deferred_moves;

            if !ready_moves.is_empty() {
                order_remote_moves(&mut ready_moves);
                for mv in ready_moves {
                    check_cancelled(cancel)?;
                    Box::pin(self.execute_remote_move_action(
                        root,
                        root_dir,
                        trust_inodes,
                        &mut folder_move_state,
                        mv,
                        cancel,
                        progress,
                    ))
                    .await?;
                }
                continue;
            }

            // 2. No folder move is ready right now: extract all ready folder creates (preserving
            //    full level concurrency across independent folders).
            let mut ready_creates: Vec<(String, String, LocalSnapshotEntry)> = Vec::new();
            let mut deferred_creates: Vec<(String, String, LocalSnapshotEntry)> =
                Vec::with_capacity(pending_folder_creates.len());
            for item in pending_folder_creates.drain(..) {
                let dst_lower = item.0.to_ascii_lowercase();
                let parent_ready = resolve_parent_box_id(
                    &item.0,
                    &root.box_folder_id,
                    &folder_move_state.folder_id_map,
                )
                .is_ok();
                let vacated = !occupied_move_sources_lower.contains_key(&dst_lower);
                if parent_ready && vacated {
                    ready_creates.push(item);
                } else {
                    deferred_creates.push(item);
                }
            }
            pending_folder_creates = deferred_creates;

            if !ready_creates.is_empty() {
                Box::pin(self.execute_create_remote_folders_batch(
                    root,
                    root_dir,
                    trust_inodes,
                    &mut folder_move_state,
                    ready_creates,
                    cancel,
                    progress,
                ))
                .await?;
                continue;
            }

            // 3. Zero-progress fallback (cyclic rename swap or missing/vanished parent that needs
            //    `resolve_or_heal_parent_box_id`): pop the single shallowest remaining item to
            //    guarantee strict termination.
            let next_move_depth = pending_folder_moves.first().and_then(|a| match a {
                SyncAction::RemoteMoveRename { to_rel_path, .. } => Some(path_depth(to_rel_path)),
                _ => None,
            });
            let next_create_depth = pending_folder_creates
                .first()
                .map(|(rel, _, _)| path_depth(rel));
            let pick_move = match (next_move_depth, next_create_depth) {
                (Some(md), Some(cd)) => md <= cd,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => break,
            };
            if pick_move {
                let mv = pending_folder_moves.remove(0);
                Box::pin(self.execute_remote_move_action(
                    root,
                    root_dir,
                    trust_inodes,
                    &mut folder_move_state,
                    mv,
                    cancel,
                    progress,
                ))
                .await?;
            } else {
                let cr = pending_folder_creates.remove(0);
                Box::pin(self.execute_create_remote_folders_batch(
                    root,
                    root_dir,
                    trust_inodes,
                    &mut folder_move_state,
                    vec![cr],
                    cancel,
                    progress,
                ))
                .await?;
            }
        }

        order_remote_moves(&mut file_moves);
        for mv in file_moves {
            check_cancelled(cancel)?;
            Box::pin(self.execute_remote_move_action(
                root,
                root_dir,
                trust_inodes,
                &mut folder_move_state,
                mv,
                cancel,
                progress,
            ))
            .await?;
        }

        let FolderAndMoveExecState {
            mut folder_id_map,
            mut rejected_folder_prefixes,
            mut skipped_vanished_folder_prefixes,
            blocked_replacement_paths_lower,
            reverted_403_folder_prefixes,
            recovered_403_box_ids,
            actions_executed: fm_actions_executed,
            downloads: fm_downloads,
            remote_move_count: fm_remote_move_count,
            local_move_count: fm_local_move_count,
            read_only_preserved: fm_read_only_preserved,
            read_only_restored: fm_read_only_restored,
            uploads_rejected: fm_uploads_rejected,
            ..
        } = folder_move_state;
        actions_executed = fm_actions_executed;
        downloads = fm_downloads;
        remote_move_count = fm_remote_move_count;
        local_move_count = fm_local_move_count;
        read_only_preserved = fm_read_only_preserved;
        read_only_restored = fm_read_only_restored;
        uploads_rejected = fm_uploads_rejected;

        if !adopts.is_empty() {
            let mut adopt_batch: Vec<TrackedItem> = Vec::with_capacity(adopts.len());
            for action in adopts {
                if let SyncAction::AdoptExisting { remote, local } = action {
                    if remote.item_type == ItemType::Folder {
                        folder_id_map.insert(remote.rel_path.clone(), remote.box_id.clone());
                    }
                    adopt_batch.push(tracked_from_remote_and_local(root.id, &remote, &local));
                    actions_executed += 1;
                }
            }
            if !adopt_batch.is_empty() {
                self.store.bulk_upsert_tracked_items(&adopt_batch)?;
            }
        }

        for action in large_conflicts {
            if let SyncAction::FlagLargeConflict {
                box_id,
                rel_path,
                remote,
                local_size,
            } = action
            {
                let existing = self.store.get_tracked_item_by_box_id(&box_id)?;
                let mut item = existing.unwrap_or_else(|| TrackedItem {
                    box_id: box_id.clone(),
                    sync_root_id: root.id,
                    parent_box_id: remote.parent_box_id.clone(),
                    item_type: remote.item_type,
                    rel_path: rel_path.clone(),
                    name: remote.name.clone(),
                    size: remote.size as i64,
                    sha1: remote.sha1.clone(),
                    etag: remote.etag.clone(),
                    remote_modified_at: remote.effective_modified_at().map(str::to_string),
                    local_mtime_ns: None,
                    local_dev: None,
                    local_ino: None,
                    sync_state: SyncState::ConflictPendingUser,
                    last_synced_at: None,
                    updated_at: format_utc(Utc::now()),
                });
                item.sync_state = SyncState::ConflictPendingUser;
                item.etag = remote.etag.clone().or(item.etag);
                item.sha1 = remote.sha1.clone().or(item.sha1);
                item.updated_at = format_utc(Utc::now());
                self.store.upsert_tracked_item(&item)?;
                let _ = self.store.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Warn,
                    category: "conflict_pending_user".to_string(),
                    sync_root_id: Some(root.id),
                    box_id: Some(box_id),
                    rel_path: Some(rel_path),
                    message: format!(
                        "Paused large file conflict (local={local_size} B, remote={} B) for user choice",
                        remote.size
                    ),
                    details_json: None,
                });
                large_conflicts_flagged += 1;
                actions_executed += 1;
            }
        }

        // Reconcile queued file transfers with any 403 folder-move reverts, rejected parent folders,
        // or vanished/untracked local parents (healing existing parents lazily before spawning workers).
        let mut runnable_transfers = Vec::with_capacity(transfers.len());
        let mut skipped_transfer_rejections: Vec<NewRejectedUpload> = Vec::new();
        for mut action in transfers {
            match &mut action {
                SyncAction::UploadFileVersion { box_id, local, .. } => {
                    if recovered_403_box_ids.contains(box_id) {
                        continue;
                    }
                    if is_equal_or_under_any_prefix(
                        &local.rel_path,
                        &skipped_vanished_folder_prefixes,
                    ) || is_equal_or_under_any_prefix_ci(
                        &local.rel_path,
                        &blocked_replacement_paths_lower,
                    ) {
                        continue;
                    }
                    if let Some((from_pfx, to_pfx)) = reverted_403_folder_prefixes
                        .iter()
                        .find(|(_, to_pfx)| is_strict_descendant_of(&local.rel_path, to_pfx))
                    {
                        if let Some(tail) = local
                            .rel_path
                            .strip_prefix(to_pfx)
                            .and_then(|s| s.strip_prefix('/'))
                        {
                            local.rel_path = format!("{from_pfx}/{tail}");
                        }
                    }
                    if let Some((anc_pfx, anc_reason, _)) = rejected_folder_prefixes
                        .iter()
                        .find(|(pfx, _, _)| is_strict_descendant_of(&local.rel_path, pfx))
                    {
                        let msg = format!(
                            "Skipped uploading new version of '{}' because parent folder '{anc_pfx}' was rejected ({})",
                            local.rel_path,
                            anc_reason.short_label()
                        );
                        skipped_transfer_rejections.push(NewRejectedUpload {
                            sync_root_id: root.id,
                            rel_path: local.rel_path.clone(),
                            item_type: ItemType::File,
                            size: local.size,
                            mtime_ns: local.mtime_ns,
                            reason: *anc_reason,
                            message: msg,
                        });
                        uploads_rejected += 1;
                        continue;
                    }
                    match resolve_or_heal_parent_box_id(
                        &self.client,
                        &self.store,
                        root.id,
                        &root.box_folder_id,
                        root_dir,
                        &local.rel_path,
                        trust_inodes,
                        &mut folder_id_map,
                        &mut skipped_vanished_folder_prefixes,
                        &mut rejected_folder_prefixes,
                        &blocked_replacement_paths_lower,
                        &mut uploads_rejected,
                        cancel,
                    )
                    .await?
                    {
                        ParentBoxResolution::Found(_) => {}
                        ParentBoxResolution::VanishedLocal => continue,
                        ParentBoxResolution::RejectedParent {
                            ancestor_prefix,
                            reason,
                        } => {
                            let msg = format!(
                                "Skipped uploading new version of '{}' because parent folder '{ancestor_prefix}' was rejected ({})",
                                local.rel_path,
                                reason.short_label()
                            );
                            skipped_transfer_rejections.push(NewRejectedUpload {
                                sync_root_id: root.id,
                                rel_path: local.rel_path.clone(),
                                item_type: ItemType::File,
                                size: local.size,
                                mtime_ns: local.mtime_ns,
                                reason,
                                message: msg,
                            });
                            uploads_rejected += 1;
                            continue;
                        }
                    }
                }
                SyncAction::UploadNewFile { local } => {
                    if is_equal_or_under_any_prefix_ci(
                        &local.rel_path,
                        &blocked_replacement_paths_lower,
                    ) || is_equal_or_under_any_prefix(
                        &local.rel_path,
                        &skipped_vanished_folder_prefixes,
                    ) {
                        continue;
                    }
                    if let Some((from_pfx, to_pfx)) = reverted_403_folder_prefixes
                        .iter()
                        .find(|(_, to_pfx)| is_strict_descendant_of(&local.rel_path, to_pfx))
                    {
                        if let Some(tail) = local
                            .rel_path
                            .strip_prefix(to_pfx)
                            .and_then(|s| s.strip_prefix('/'))
                        {
                            local.rel_path = format!("{from_pfx}/{tail}");
                        }
                    }
                    if let Some((anc_pfx, anc_reason, _)) = rejected_folder_prefixes
                        .iter()
                        .find(|(pfx, _, _)| is_strict_descendant_of(&local.rel_path, pfx))
                    {
                        let msg = format!(
                            "Skipped uploading '{}' because parent folder '{anc_pfx}' was rejected ({})",
                            local.rel_path,
                            anc_reason.short_label()
                        );
                        skipped_transfer_rejections.push(NewRejectedUpload {
                            sync_root_id: root.id,
                            rel_path: local.rel_path.clone(),
                            item_type: ItemType::File,
                            size: local.size,
                            mtime_ns: local.mtime_ns,
                            reason: *anc_reason,
                            message: msg,
                        });
                        uploads_rejected += 1;
                        continue;
                    }
                    match resolve_or_heal_parent_box_id(
                        &self.client,
                        &self.store,
                        root.id,
                        &root.box_folder_id,
                        root_dir,
                        &local.rel_path,
                        trust_inodes,
                        &mut folder_id_map,
                        &mut skipped_vanished_folder_prefixes,
                        &mut rejected_folder_prefixes,
                        &blocked_replacement_paths_lower,
                        &mut uploads_rejected,
                        cancel,
                    )
                    .await?
                    {
                        ParentBoxResolution::Found(_) => {}
                        ParentBoxResolution::VanishedLocal => continue,
                        ParentBoxResolution::RejectedParent {
                            ancestor_prefix,
                            reason,
                        } => {
                            let msg = format!(
                                "Skipped uploading '{}' because parent folder '{ancestor_prefix}' was rejected ({})",
                                local.rel_path,
                                reason.short_label()
                            );
                            skipped_transfer_rejections.push(NewRejectedUpload {
                                sync_root_id: root.id,
                                rel_path: local.rel_path.clone(),
                                item_type: ItemType::File,
                                size: local.size,
                                mtime_ns: local.mtime_ns,
                                reason,
                                message: msg,
                            });
                            uploads_rejected += 1;
                            continue;
                        }
                    }
                }
                SyncAction::DownloadFile { ref remote }
                    if check_windows_incompatible_remote_path(
                        &self.store,
                        root.id,
                        &remote.box_id,
                        &remote.rel_path,
                        self.enforce_windows_filename_rules,
                    ) =>
                {
                    continue;
                }
                _ => {}
            }
            runnable_transfers.push(action);
        }
        if !skipped_transfer_rejections.is_empty() {
            self.store
                .bulk_upsert_rejected_uploads(&skipped_transfer_rejections)?;
        }
        drop(skipped_transfer_rejections);
        drop(blocked_replacement_paths_lower);
        drop(skipped_vanished_folder_prefixes);
        drop(rejected_folder_prefixes);
        drop(reverted_403_folder_prefixes);
        drop(recovered_403_box_ids);
        drop(untracks);
        trim_allocator_heap();

        // Execute file transfers via Two-Lane Executor using lazy on-demand future construction
        // and streaming result tallying so multi-million-file syncs keep at most O(workers)
        // futures in RAM instead of pre-allocating gigabytes of unpolled async state machines.
        let shared_folder_map = Arc::new(folder_id_map);
        let shared_root_box_folder_id: Arc<str> = Arc::from(root.box_folder_id.as_str());
        let shared_root_dir: Arc<Path> = Arc::from(root_dir);
        let shared_transfer_cfg = Arc::new(self.transfer_config.clone());
        let shared_policy = Arc::new(self.policy.clone());
        let root_id = root.id;
        let root_sync_mode = root.sync_mode;

        let existing_rejected_file_rels: Arc<HashSet<String>> =
            Arc::new(if self.store.has_rejected_uploads_for_root(root.id)? {
                match folder_map_scope {
                    FolderMapScope::None => self
                        .store
                        .list_rejected_uploads_for_root(root.id)?
                        .into_iter()
                        .filter(|r| {
                            r.item_type == ItemType::File && parent_rel_of(&r.rel_path).is_empty()
                        })
                        .map(|r| r.rel_path)
                        .collect(),
                    FolderMapScope::AncestorsOnly(dir_rel) => self
                        .store
                        .list_rejected_uploads_by_prefix(root.id, dir_rel)?
                        .into_iter()
                        .filter(|r| {
                            r.item_type == ItemType::File && parent_rel_of(&r.rel_path) == dir_rel
                        })
                        .map(|r| r.rel_path)
                        .collect(),
                    FolderMapScope::PrefixAndAncestors(prefix) => self
                        .store
                        .list_rejected_uploads_by_prefix(root.id, prefix)?
                        .into_iter()
                        .filter(|r| r.item_type == ItemType::File)
                        .map(|r| r.rel_path)
                        .collect(),
                    FolderMapScope::MultiplePrefixes(prefixes) => {
                        let mut out = HashSet::new();
                        for prefix in prefixes {
                            for r in self
                                .store
                                .list_rejected_uploads_by_prefix(root.id, prefix)?
                            {
                                if r.item_type == ItemType::File {
                                    out.insert(r.rel_path);
                                }
                            }
                        }
                        out
                    }
                    FolderMapScope::AllForRoot => self
                        .store
                        .list_rejected_uploads_for_root(root.id)?
                        .into_iter()
                        .filter(|r| r.item_type == ItemType::File)
                        .map(|r| r.rel_path)
                        .collect(),
                }
            } else {
                HashSet::new()
            });

        let cached_max_upload_size =
            if root_sync_mode == SyncMode::BackupUploadOnly && oversized_policy.is_split() {
                self.client.cached_max_upload_size_bytes()
            } else {
                None
            };
        let upload_lane_for_size = |size: u64| -> TransferLane {
            if oversized_policy.is_split() && cached_max_upload_size.is_some_and(|c| size > c) {
                TransferLane::Heavy
            } else {
                self.executor.lane_for_size(size)
            }
        };

        let can_defer_heavy = delete_locals.is_empty() && delete_remotes.is_empty();
        let mut lane_items: Vec<(TransferLane, SyncAction)> =
            Vec::with_capacity(runnable_transfers.len());
        match deferred_heavy_sink {
            Some(sink) if can_defer_heavy => {
                for action in runnable_transfers {
                    let lane = match &action {
                        SyncAction::UploadNewFile { local, .. }
                        | SyncAction::UploadFileVersion { local, .. } => {
                            upload_lane_for_size(local.size)
                        }
                        SyncAction::DownloadFile { remote } => {
                            self.executor.lane_for_size(remote.size)
                        }
                        SyncAction::ResolveSmallConflict { remote, .. } => {
                            self.executor.lane_for_size(remote.size)
                        }
                        _ => TransferLane::Fast,
                    };
                    if lane == TransferLane::Heavy
                        && matches!(
                            action,
                            SyncAction::UploadNewFile { .. } | SyncAction::UploadFileVersion { .. }
                        )
                    {
                        sink.tasks.push(DeferredHeavyUploadTask {
                            action,
                            folder_map: Arc::clone(&shared_folder_map),
                            rejected_file_rels: Arc::clone(&existing_rejected_file_rels),
                        });
                    } else {
                        lane_items.push((lane, action));
                    }
                }
            }
            _ => {
                for action in runnable_transfers {
                    let lane = match &action {
                        SyncAction::UploadNewFile { local, .. }
                        | SyncAction::UploadFileVersion { local, .. } => {
                            upload_lane_for_size(local.size)
                        }
                        SyncAction::DownloadFile { remote } => {
                            self.executor.lane_for_size(remote.size)
                        }
                        SyncAction::ResolveSmallConflict { remote, .. } => {
                            self.executor.lane_for_size(remote.size)
                        }
                        _ => TransferLane::Fast,
                    };
                    lane_items.push((lane, action));
                }
            }
        }

        let total_transfers = lane_items.len();
        let completed_transfers = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let batch_cancel = CancelSignal::new();
        let schedule_cancel = CancelSignal::new();
        let _cancel_forwarder = cancel.map(|ext| {
            if ext.is_cancelled() {
                batch_cancel.cancel();
                schedule_cancel.cancel();
                AbortHandleOnDrop(None)
            } else {
                let ext_c = ext.clone();
                let bc_c = batch_cancel.clone();
                let sc_c = schedule_cancel.clone();
                AbortHandleOnDrop(Some(tokio::spawn(async move {
                    ext_c.cancelled().await;
                    bc_c.cancel();
                    sc_c.cancel();
                })))
            }
        });

        let mut saw_external_cancel = false;
        let mut saw_split_yield = false;
        let mut first_fatal_err: Option<ReconcileError> = None;
        let mut consecutive_outage_errors = 0usize;
        let mut streamed_results = 0usize;
        let mut pending_upload_items: Vec<TrackedItem> =
            Vec::with_capacity(UPLOAD_DB_BATCH_MAX_ITEMS);
        let mut pending_upload_activities: Vec<NewActivityEntry> =
            Vec::with_capacity(UPLOAD_DB_BATCH_MAX_ITEMS);
        let mut pending_clear_rejected: Vec<String> = Vec::new();
        let batch_started_at = std::time::Instant::now();
        let mut last_upload_flush = batch_started_at;
        let mut last_sync_meta_refresh: Option<std::time::Instant> = None;
        let mut last_heartbeat_log = batch_started_at;
        let mut uploads_at_last_heartbeat = 0usize;
        let immediate_flush_mode = total_transfers <= 4;

        // Offload SQLite upload-tracking batches to a dedicated blocking writer so WAL checkpoints
        // on multi-hundred-thousand-row databases never stall Tokio's async upload loop, while
        // piggybacking throttled `last_sync_at` updates into the same atomic transaction.
        let (db_flush_tx, mut db_flush_rx) = tokio::sync::mpsc::channel::<UploadDbFlushBatch>(2);
        let db_writer_store = Arc::clone(&self.store);
        let db_writer_root_id = root.id;
        let db_writer_cancel = batch_cancel.clone();
        let db_writer_schedule_cancel = schedule_cancel.clone();
        let db_writer = tokio::spawn(async move {
            let mut first_db_err: Option<DbError> = None;
            while let Some(batch) = db_flush_rx.recv().await {
                if first_db_err.is_some() {
                    continue;
                }
                let st = Arc::clone(&db_writer_store);
                let commit_res = tokio::task::spawn_blocking(move || {
                    st.bulk_record_uploaded_items_with_last_sync(
                        &batch.items,
                        &batch.activities,
                        batch.last_sync_at_utc.as_deref(),
                    )?;
                    if !batch.clear_rejected.is_empty() {
                        let _ = st
                            .bulk_delete_rejected_uploads(db_writer_root_id, &batch.clear_rejected);
                    }
                    Ok::<(), DbError>(())
                })
                .await;
                match commit_res {
                    Ok(Ok(())) => {}
                    Ok(Err(db_err)) => {
                        first_db_err = Some(db_err);
                        db_writer_cancel.cancel();
                        db_writer_schedule_cancel.cancel();
                    }
                    Err(join_err) => {
                        first_db_err = Some(DbError::Io(io::Error::other(join_err.to_string())));
                        db_writer_cancel.cancel();
                        db_writer_schedule_cancel.cancel();
                    }
                }
            }
            first_db_err
        });

        self.executor
            .execute_all_lazy_streaming_cancellable(
                lane_items,
                |action| {
                    let action_label = match &action {
                        SyncAction::UploadNewFile { local }
                        | SyncAction::UploadFileVersion { local, .. } => {
                            format!("Uploading {}", local.rel_path)
                        }
                        SyncAction::DownloadFile { remote } => {
                            format!("Downloading {}", remote.rel_path)
                        }
                        SyncAction::ResolveSmallConflict { rel_path, .. } => {
                            format!("Resolving {rel_path}")
                        }
                        _ => "Syncing file".to_string(),
                    };

                    let client = self.client.clone();
                    let store = Arc::clone(&self.store);
                    let transfer_cfg = Arc::clone(&shared_transfer_cfg);
                    let policy = Arc::clone(&shared_policy);
                    let root_box_folder_id = Arc::clone(&shared_root_box_folder_id);
                    let root_dir_c = Arc::clone(&shared_root_dir);
                    let folder_map_snapshot = Arc::clone(&shared_folder_map);
                    let rejected_file_rels = Arc::clone(&existing_rejected_file_rels);
                    let cancel_c = batch_cancel.clone();
                    let yield_probe_c = yield_probe.cloned();
                    let progress_c = progress.cloned();
                    let done_ctr = Arc::clone(&completed_transfers);
                    let local_write_hook = self.local_write_hook.clone();

                    async move {
                        if cancel_c.is_cancelled() {
                            return Err(ReconcileError::Cancelled);
                        }
                        if yield_probe_c.as_ref().is_some_and(BackupYieldProbe::did_yield) {
                            return Ok(TransferOutcomeKind::YieldedSplitBackup);
                        }
                        let out = execute_single_transfer_action(
                            &client,
                            &store,
                            &transfer_cfg,
                            &policy,
                            root_id,
                            root_sync_mode,
                            &root_box_folder_id,
                            &root_dir_c,
                            &folder_map_snapshot,
                            &rejected_file_rels,
                            trust_inodes,
                            local_write_hook.as_ref(),
                            oversized_policy,
                            Some(&cancel_c),
                            yield_probe_c.as_ref(),
                            action,
                        )
                        .await;
                        let done_now = done_ctr.fetch_add(1, Ordering::Relaxed) + 1;
                        emit_progress(
                            progress_c.as_ref(),
                            format!("{action_label} ({done_now}/{total_transfers})"),
                            Some(done_now),
                            Some(total_transfers),
                        );
                        out
                    }
                },
                Some(&schedule_cancel),
                || ReconcileError::Cancelled,
                |res| {
                    streamed_results += 1;
                    if streamed_results.is_multiple_of(8_192) {
                        trim_allocator_heap();
                    }
                    match res {
                        Err(err) if is_api_cancelled_error(&err) => {
                            if !matches!(err, ReconcileError::Cancelled)
                                || cancel.is_some_and(CancelSignal::is_cancelled)
                            {
                                saw_external_cancel = true;
                                batch_cancel.cancel();
                                schedule_cancel.cancel();
                            }
                        }
                        Err(err) => {
                            if is_immediate_batch_abort_error(&err) {
                                tracing::warn!(
                                    root = %root.name,
                                    error = %err,
                                    "aborting remaining transfer batch early after non-recoverable auth/database/safety error"
                                );
                                batch_cancel.cancel();
                                schedule_cancel.cancel();
                            } else if is_outage_streak_error(&err) {
                                consecutive_outage_errors += 1;
                                if consecutive_outage_errors
                                    >= CONSECUTIVE_OUTAGE_ERRORS_ABORT_THRESHOLD
                                {
                                    tracing::warn!(
                                        root = %root.name,
                                        consecutive_errors = consecutive_outage_errors,
                                        error = %err,
                                        "aborting remaining transfer batch early after consecutive network/server failures"
                                    );
                                    batch_cancel.cancel();
                                    schedule_cancel.cancel();
                                }
                            }
                            if first_fatal_err.is_none() {
                                first_fatal_err = Some(err);
                            }
                        }
                        Ok(kind) => {
                            consecutive_outage_errors = 0;
                            match kind {
                                TransferOutcomeKind::Uploaded => {
                                    uploads += 1;
                                    actions_executed += 1;
                                }
                                TransferOutcomeKind::UploadedBatched {
                                    tracked,
                                    activity,
                                    clear_rejected_rel,
                                } => {
                                    uploads += 1;
                                    actions_executed += 1;
                                    pending_upload_items.push(*tracked);
                                    pending_upload_activities.push(*activity);
                                    if let Some(rej_rel) = clear_rejected_rel {
                                        pending_clear_rejected.push(rej_rel);
                                    }
                                    if immediate_flush_mode
                                        || pending_upload_items.len() >= UPLOAD_DB_BATCH_MAX_ITEMS
                                        || last_upload_flush.elapsed()
                                            >= UPLOAD_DB_BATCH_FLUSH_INTERVAL
                                    {
                                        let should_refresh_last_sync =
                                            last_sync_meta_refresh.is_none_or(|t| {
                                                t.elapsed() >= UPLOAD_LAST_SYNC_REFRESH_INTERVAL
                                            });
                                        let refresh_ts = should_refresh_last_sync.then(|| {
                                            Utc::now()
                                                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                                        });
                                        let flush_batch = UploadDbFlushBatch {
                                            items: std::mem::take(&mut pending_upload_items),
                                            activities: std::mem::take(
                                                &mut pending_upload_activities,
                                            ),
                                            clear_rejected: std::mem::take(
                                                &mut pending_clear_rejected,
                                            ),
                                            last_sync_at_utc: refresh_ts,
                                        };
                                        match db_flush_tx.try_send(flush_batch) {
                                            Ok(()) => {
                                                let now_flush = std::time::Instant::now();
                                                last_upload_flush = now_flush;
                                                if should_refresh_last_sync {
                                                    last_sync_meta_refresh = Some(now_flush);
                                                }
                                            }
                                            Err(tokio::sync::mpsc::error::TrySendError::Full(
                                                returned,
                                            )) => {
                                                // Background SQLite writer is still busy; retain
                                                // and coalesce into the next flush instead of
                                                // blocking HTTP upload workers.
                                                pending_upload_items = returned.items;
                                                pending_upload_activities = returned.activities;
                                                pending_clear_rejected = returned.clear_rejected;
                                            }
                                            Err(tokio::sync::mpsc::error::TrySendError::Closed(
                                                returned,
                                            )) => {
                                                pending_upload_items = returned.items;
                                                pending_upload_activities = returned.activities;
                                                pending_clear_rejected = returned.clear_rejected;
                                                batch_cancel.cancel();
                                                schedule_cancel.cancel();
                                            }
                                        }
                                    }
                                    let uploads_since_hb =
                                        uploads.saturating_sub(uploads_at_last_heartbeat);
                                    if uploads_since_hb >= UPLOAD_HEARTBEAT_LOG_ITEMS
                                        || (uploads_since_hb > 0
                                            && last_heartbeat_log.elapsed()
                                                >= UPLOAD_HEARTBEAT_LOG_INTERVAL)
                                    {
                                        let elapsed_secs =
                                            last_heartbeat_log.elapsed().as_secs_f64().max(0.001);
                                        let rate = uploads_since_hb as f64 / elapsed_secs;
                                        tracing::info!(
                                            root = %root.name,
                                            batch_uploads = uploads,
                                            batch_total = total_transfers,
                                            files_per_sec = format_args!("{rate:.2}"),
                                            "sync upload progress heartbeat"
                                        );
                                        last_heartbeat_log = std::time::Instant::now();
                                        uploads_at_last_heartbeat = uploads;
                                    }
                                }
                                TransferOutcomeKind::Downloaded => {
                                    downloads += 1;
                                    actions_executed += 1;
                                }
                                TransferOutcomeKind::SmallConflictResolved { uploaded_copy } => {
                                    small_conflicts_resolved += 1;
                                    downloads += 1;
                                    if uploaded_copy {
                                        uploads += 1;
                                    } else {
                                        uploads_rejected += 1;
                                    }
                                    actions_executed += 1;
                                }
                                TransferOutcomeKind::LargeConflictFlagged => {
                                    large_conflicts_flagged += 1;
                                    actions_executed += 1;
                                }
                                TransferOutcomeKind::ReadOnlyPreserved => {
                                    read_only_preserved += 1;
                                    downloads += 1;
                                    actions_executed += 1;
                                }
                                TransferOutcomeKind::UploadRejected => {
                                    uploads_rejected += 1;
                                }
                                TransferOutcomeKind::AdoptedExisting => {
                                    actions_executed += 1;
                                }
                                TransferOutcomeKind::SkippedTransientLocal => {}
                                TransferOutcomeKind::YieldedSplitBackup => {
                                    saw_split_yield = true;
                                    if let Some(p) = yield_probe {
                                        p.mark_yielded();
                                    }
                                    schedule_cancel.cancel();
                                }
                            }
                        }
                    }
                },
            )
            .await;
        drop(_cancel_forwarder);
        // Unconditionally flush any remaining buffered completed uploads to SQLite even when
        // cancelled or aborted so every finished Box upload is durably tracked immediately.
        if !pending_upload_items.is_empty()
            || !pending_upload_activities.is_empty()
            || !pending_clear_rejected.is_empty()
        {
            let refresh_ts = (uploads > 0
                && last_sync_meta_refresh.is_none_or(|t| t.elapsed() >= Duration::from_secs(5)))
            .then(|| Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
            let final_batch = UploadDbFlushBatch {
                items: std::mem::take(&mut pending_upload_items),
                activities: std::mem::take(&mut pending_upload_activities),
                clear_rejected: std::mem::take(&mut pending_clear_rejected),
                last_sync_at_utc: refresh_ts,
            };
            let _ = db_flush_tx.send(final_batch).await;
        }
        drop(db_flush_tx);
        match db_writer.await {
            Ok(Some(db_err)) => {
                if first_fatal_err.is_none() {
                    first_fatal_err = Some(ReconcileError::Db(db_err));
                }
            }
            Ok(None) => {}
            Err(join_err) => {
                if first_fatal_err.is_none() {
                    first_fatal_err =
                        Some(ReconcileError::Io(io::Error::other(join_err.to_string())));
                }
            }
        }
        if saw_external_cancel || cancel.is_some_and(CancelSignal::is_cancelled) {
            return Err(ReconcileError::Cancelled);
        }
        if let Some(err) = first_fatal_err {
            return Err(err);
        }
        if saw_split_yield {
            return Ok(SyncRunReport::Completed {
                actions_executed,
                uploads,
                downloads,
                remote_moves: remote_move_count,
                local_moves: local_move_count,
                remote_deletes: remote_delete_count,
                local_deletes: local_delete_count,
                small_conflicts_resolved,
                large_conflicts_flagged,
                read_only_preserved,
                read_only_restored,
                uploads_rejected,
                case_collisions_skipped,
            });
        }

        // Deletions: deepest paths first so child deletions precede parent folder deletions.
        delete_locals.sort_by(|a, b| match (a, b) {
            (
                SyncAction::DeleteLocal { rel_path: pa, .. },
                SyncAction::DeleteLocal { rel_path: pb, .. },
            ) => path_depth(pb).cmp(&path_depth(pa)).then_with(|| pb.cmp(pa)),
            _ => std::cmp::Ordering::Equal,
        });
        let total_local_deletes = delete_locals.len();
        for (idx, action) in delete_locals.into_iter().enumerate() {
            check_cancelled(cancel)?;
            if let SyncAction::DeleteLocal {
                box_id, rel_path, ..
            } = action
            {
                if total_local_deletes > 1 {
                    emit_progress(
                        progress,
                        format!(
                            "Removing local item ({}/{total_local_deletes}): {rel_path}",
                            idx + 1
                        ),
                        Some(idx + 1),
                        Some(total_local_deletes),
                    );
                }
                self.notify_local_write_path(root.id, &rel_path, Duration::from_millis(800));
                let target = rel_path_to_local_path(root_dir, &rel_path);
                unlink_local_path(&target)?;
                self.store.delete_tracked_item(&box_id)?;
                local_delete_count += 1;
                actions_executed += 1;
            }
        }

        if !delete_remotes.is_empty() {
            check_cancelled(cancel)?;
            // Re-verify .openboxsync-root (or detached backup marker) UUID immediately before propagating any deletions to Box.
            self.verify_sync_root_marker(root, root_dir)?;

            // Recursive folder-delete fast path: when an entire folder tree (`>= 2` descendant
            // items in `delete_remotes`) has zero non-delete actions, zero exclusion rules, zero
            // nested OnlineOnly carve-outs, and 100% of its tracked items are being deleted,
            // send ONE `DELETE /2.0/folders/{id}?recursive=true` call (moving the whole folder
            // cleanly to Box Trash in a single API request instead of N per-file deletes).
            // If Box returns `403 Forbidden`, fall back cleanly to the per-item loop so read-only
            // folder & file restoration runs unchanged.
            let mut protected_prefixes: Vec<String> = Vec::new();
            if let Ok(excls) = self.store.list_exclusion_rules(root.id) {
                for ex in excls {
                    if ex.rule_type == ExclusionRuleType::RelPath {
                        let norm = normalize_rel_path(&ex.pattern);
                        if !norm.is_empty() {
                            protected_prefixes.push(norm);
                        }
                    }
                }
            }
            if let Ok(nested) = self.collect_nested_online_only_rel_prefixes(root, root_dir) {
                protected_prefixes.extend(nested);
            }
            let delete_remote_ids: HashSet<String> = delete_remotes
                .iter()
                .filter_map(|a| match a {
                    SyncAction::DeleteRemote { box_id, .. } => Some(box_id.clone()),
                    _ => None,
                })
                .collect();

            // Collect candidate folder deletes shallowest-first.
            let mut folder_candidates: Vec<(String, String, Option<String>)> = delete_remotes
                .iter()
                .filter_map(|a| match a {
                    SyncAction::DeleteRemote {
                        box_id,
                        rel_path,
                        item_type: ItemType::Folder,
                        etag,
                    } => Some((box_id.clone(), rel_path.clone(), etag.clone())),
                    _ => None,
                })
                .collect();
            folder_candidates.sort_by(|a, b| {
                path_depth(&a.1)
                    .cmp(&path_depth(&b.1))
                    .then_with(|| a.1.cmp(&b.1))
            });

            let mut recursively_deleted_prefixes: Vec<String> = Vec::new();
            for (folder_box_id, folder_rel, folder_etag) in folder_candidates {
                check_cancelled(cancel)?;
                if is_equal_or_under_any_prefix(&folder_rel, &recursively_deleted_prefixes) {
                    continue;
                }
                let prefix_slash = format!("{folder_rel}/");
                let descendant_count = delete_remotes
                    .iter()
                    .filter(|a| match a {
                        SyncAction::DeleteRemote { rel_path, .. } => {
                            rel_path.starts_with(&prefix_slash)
                        }
                        _ => false,
                    })
                    .count();
                if descendant_count < 2 {
                    continue;
                }
                let has_non_delete_under = non_delete_rel_paths
                    .iter()
                    .any(|p| p == &folder_rel || p.starts_with(&prefix_slash));
                if has_non_delete_under {
                    continue;
                }
                let has_protected_under = protected_prefixes
                    .iter()
                    .any(|p| p == &folder_rel || p.starts_with(&prefix_slash));
                if has_protected_under {
                    continue;
                }
                let tracked_under = self
                    .store
                    .list_tracked_items_under_prefix(root.id, &folder_rel)
                    .unwrap_or_default();
                let all_tracked_deleted = tracked_under
                    .iter()
                    .all(|t| delete_remote_ids.contains(&t.box_id));
                if !all_tracked_deleted {
                    continue;
                }

                emit_progress(
                    progress,
                    format!(
                        "Deleting folder on Box ({} items): {folder_rel}",
                        descendant_count + 1
                    ),
                    None,
                    None,
                );
                match self
                    .client
                    .delete_folder(&folder_box_id, true, folder_etag.as_deref())
                    .await
                {
                    Ok(()) | Err(BoxApiError::NotFound(_)) => {
                        let _ = self.store.deselect_subtree(root.id, &folder_rel)?;
                        let _ = self.store.delete_tracked_item(&folder_box_id)?;
                        let item_count = descendant_count + 1;
                        remote_delete_count += item_count;
                        actions_executed += item_count;
                        tracing::info!(
                            root = %root.name,
                            rel_path = %folder_rel,
                            box_id = %folder_box_id,
                            item_count,
                            "moved locally deleted folder to Box Trash"
                        );
                        let _ = self.store.log_activity(&NewActivityEntry {
                            level: ActivityLevel::Info,
                            category: "delete".to_string(),
                            sync_root_id: Some(root.id),
                            box_id: Some(folder_box_id),
                            rel_path: Some(folder_rel.clone()),
                            message: format!(
                                "Moved locally deleted folder '{folder_rel}' ({item_count} items) to Box Trash"
                            ),
                            details_json: None,
                        });
                        recursively_deleted_prefixes.push(folder_rel);
                    }
                    Err(BoxApiError::Forbidden { .. }) => {
                        // Fall through to the per-item loop below so read-only restoration runs cleanly.
                    }
                    Err(err) => return Err(ReconcileError::Api(err)),
                }
            }

            if !recursively_deleted_prefixes.is_empty() {
                delete_remotes.retain(|a| match a {
                    SyncAction::DeleteRemote { rel_path, .. } => {
                        !is_equal_or_under_any_prefix(rel_path, &recursively_deleted_prefixes)
                    }
                    _ => true,
                });
            }

            delete_remotes.sort_by(|a, b| match (a, b) {
                (
                    SyncAction::DeleteRemote { rel_path: pa, .. },
                    SyncAction::DeleteRemote { rel_path: pb, .. },
                ) => path_depth(pb).cmp(&path_depth(pa)).then_with(|| pb.cmp(pa)),
                _ => std::cmp::Ordering::Equal,
            });
            let total_remote_deletes = delete_remotes.len();
            for (idx, action) in delete_remotes.into_iter().enumerate() {
                check_cancelled(cancel)?;
                if let SyncAction::DeleteRemote {
                    box_id,
                    rel_path,
                    item_type,
                    etag,
                } = action
                {
                    emit_progress(
                        progress,
                        format!(
                            "Deleting on Box ({}/{total_remote_deletes}): {rel_path}",
                            idx + 1
                        ),
                        Some(idx + 1),
                        Some(total_remote_deletes),
                    );
                    let res = self
                        .delete_remote_item_or_split_backup(
                            root,
                            &box_id,
                            item_type,
                            etag.as_deref(),
                        )
                        .await?;
                    match res {
                        Ok(()) | Err(BoxApiError::NotFound(_)) => {
                            self.store.delete_tracked_item(&box_id)?;
                            remote_delete_count += 1;
                            actions_executed += 1;
                        }
                        Err(BoxApiError::Forbidden { message, .. }) => {
                            if root.sync_mode == SyncMode::BackupUploadOnly {
                                self.store.delete_tracked_item(&box_id)?;
                                let _ = self.store.log_activity(&NewActivityEntry {
                                    level: ActivityLevel::Warn,
                                    category: "upload_rejected".to_string(),
                                    sync_root_id: Some(root.id),
                                    box_id: Some(box_id),
                                    rel_path: Some(rel_path.clone()),
                                    message: format!(
                                        "Cannot delete '{rel_path}' in read-only Box folder (HTTP 403: {message}); local backup directory left untouched"
                                    ),
                                    details_json: None,
                                });
                                uploads_rejected += 1;
                                continue;
                            }
                            self.notify_local_write_path(
                                root.id,
                                &rel_path,
                                Duration::from_secs(60),
                            );
                            match item_type {
                                ItemType::File => {
                                    let remote_entry = self.client.get_file_info(&box_id).await?;
                                    let target_path = rel_path_to_local_path(root_dir, &rel_path);
                                    if target_path.exists() {
                                        let ro_rel = unique_readonly_copy_rel_path(
                                            root_dir,
                                            &rel_path,
                                            self.policy.effective_date(),
                                            &self.policy.hostname,
                                        );
                                        let ro_path = rel_path_to_local_path(root_dir, &ro_rel);
                                        if let Some(p) = ro_path.parent() {
                                            fs::create_dir_all(p)?;
                                        }
                                        rename_with_lock_retry(&target_path, &ro_path)?;
                                        if let Ok(ro_snap) = snapshot_single_local_with_inodes(
                                            &ro_path,
                                            &ro_rel,
                                            trust_inodes,
                                        ) {
                                            let _ =
                                            self.store.upsert_rejected_upload(&NewRejectedUpload {
                                                sync_root_id: root.id,
                                                rel_path: ro_rel,
                                                item_type: ItemType::File,
                                                size: ro_snap.size,
                                                mtime_ns: ro_snap.mtime_ns,
                                                reason: UploadRejectionReason::Forbidden,
                                                message: format!(
                                                    "Preserved local file before restoring read-only Box file '{rel_path}'"
                                                ),
                                            });
                                        }
                                        read_only_preserved += 1;
                                    }

                                    let dl = download_file_resumable(
                                        &self.client,
                                        &self.store,
                                        &DownloadRequest {
                                            sync_root_id: root.id,
                                            box_file_id: &box_id,
                                            rel_path: &rel_path,
                                            target_path: &target_path,
                                            expected_etag: remote_entry.etag.as_deref(),
                                            expected_sha1: remote_entry.sha1.as_deref(),
                                            expected_size: remote_entry.size,
                                            content_modified_at: remote_entry
                                                .effective_modified_at(),
                                        },
                                    )
                                    .await?;
                                    let remote_snap = remote_snapshot_from_entry(
                                        &remote_entry,
                                        &rel_path,
                                        dl.size,
                                        Some(dl.sha1_hex.clone()),
                                    );
                                    self.store.upsert_tracked_item(&tracked_from_download(
                                        root.id,
                                        &remote_snap,
                                        &dl,
                                        trust_inodes,
                                    ))?;
                                    let _ = self.store.log_activity(&NewActivityEntry {
                                    level: ActivityLevel::Warn,
                                    category: "read_only_restored".to_string(),
                                    sync_root_id: Some(root.id),
                                    box_id: Some(box_id),
                                    rel_path: Some(rel_path.clone()),
                                    message: format!(
                                        "Cannot delete '{rel_path}' in read-only Box folder (HTTP 403: {message}); restored file from Box"
                                    ),
                                    details_json: None,
                                });
                                    downloads += 1;
                                    read_only_restored += 1;
                                    actions_executed += 1;
                                }
                                ItemType::Folder => {
                                    let target_path = rel_path_to_local_path(root_dir, &rel_path);
                                    fs::create_dir_all(&target_path)?;
                                    let snap = snapshot_single_local_with_inodes(
                                        &target_path,
                                        &rel_path,
                                        trust_inodes,
                                    )
                                    .ok();
                                    match self.client.get_folder_info(&box_id).await {
                                        Ok(remote_folder) => {
                                            let fallback_parent = resolve_parent_box_id(
                                                &rel_path,
                                                &root.box_folder_id,
                                                &shared_folder_map,
                                            )
                                            .ok();
                                            self.store.upsert_tracked_item(
                                                &tracked_from_box_entry(
                                                    root.id,
                                                    &remote_folder,
                                                    &rel_path,
                                                    snap.as_ref(),
                                                    None,
                                                    fallback_parent.as_deref(),
                                                ),
                                            )?;
                                        }
                                        Err(BoxApiError::NotFound(_)) => {
                                            self.store.delete_tracked_item(&box_id)?;
                                        }
                                        Err(_) => {
                                            if let Some(mut existing) =
                                                self.store.get_tracked_item_by_box_id(&box_id)?
                                            {
                                                let now = format_utc(Utc::now());
                                                if let Some(ref s) = snap {
                                                    existing.local_mtime_ns = Some(s.mtime_ns);
                                                    existing.local_dev = s.dev;
                                                    existing.local_ino = s.ino;
                                                }
                                                existing.sync_state = SyncState::Synced;
                                                existing.last_synced_at = Some(now.clone());
                                                existing.updated_at = now;
                                                self.store.upsert_tracked_item(&existing)?;
                                            }
                                        }
                                    }
                                    let _ = self.store.log_activity(&NewActivityEntry {
                                    level: ActivityLevel::Warn,
                                    category: "read_only_restored".to_string(),
                                    sync_root_id: Some(root.id),
                                    box_id: Some(box_id),
                                    rel_path: Some(rel_path.clone()),
                                    message: format!(
                                        "Cannot delete folder '{rel_path}' in read-only Box folder (HTTP 403: {message}); restored folder locally"
                                    ),
                                    details_json: None,
                                });
                                    local_move_count += 1;
                                    read_only_restored += 1;
                                    actions_executed += 1;
                                }
                            }
                        }
                        Err(e) => return Err(ReconcileError::Api(e)),
                    }
                }
            }
        }

        Ok(SyncRunReport::Completed {
            actions_executed,
            uploads,
            downloads,
            remote_moves: remote_move_count,
            local_moves: local_move_count,
            remote_deletes: remote_delete_count,
            local_deletes: local_delete_count,
            small_conflicts_resolved,
            large_conflicts_flagged,
            read_only_preserved,
            read_only_restored,
            uploads_rejected,
            case_collisions_skipped,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_create_remote_folders_batch(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        trust_inodes: bool,
        state: &mut FolderAndMoveExecState,
        level_items: Vec<(String, String, LocalSnapshotEntry)>,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<(), ReconcileError> {
        check_cancelled(cancel)?;
        let mut ready_items = Vec::with_capacity(level_items.len());
        let mut skipped_folder_rejections: Vec<NewRejectedUpload> = Vec::new();
        for (rel_path, name, local) in level_items {
            if is_equal_or_under_any_prefix_ci(&rel_path, &state.blocked_replacement_paths_lower) {
                state.completed_create_remote += 1;
                continue;
            }
            if is_equal_or_under_any_prefix(&rel_path, &state.skipped_vanished_folder_prefixes) {
                state.completed_create_remote += 1;
                continue;
            }
            if state
                .reverted_403_folder_prefixes
                .iter()
                .any(|(_, to_pfx)| is_strict_descendant_of(&rel_path, to_pfx))
            {
                state.completed_create_remote += 1;
                continue;
            }
            if let Some((anc_pfx, anc_reason, _)) = state
                .rejected_folder_prefixes
                .iter()
                .find(|(pfx, _, _)| is_strict_descendant_of(&rel_path, pfx))
            {
                let msg = format!(
                    "Skipped creating folder '{rel_path}' because parent folder '{anc_pfx}' was rejected ({})",
                    anc_reason.short_label()
                );
                skipped_folder_rejections.push(NewRejectedUpload {
                    sync_root_id: root.id,
                    rel_path,
                    item_type: ItemType::Folder,
                    size: 0,
                    mtime_ns: local.mtime_ns,
                    reason: *anc_reason,
                    message: msg,
                });
                state.completed_create_remote += 1;
                continue;
            }
            // Skip folders that vanished or ceased to be directories between disk scan
            // and Box folder creation so ephemeral temp directories never create zombie
            // folders on Box or trigger MissingParentFolder on vanished descendants.
            let local_dir_path = to_os_fs_path(&rel_path_to_local_path(root_dir, &rel_path));
            match fs::symlink_metadata(&local_dir_path) {
                Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
                Ok(_) => {
                    state
                        .skipped_vanished_folder_prefixes
                        .push(rel_path.clone());
                    let _ = self.store.log_activity(&NewActivityEntry {
                        level: ActivityLevel::Info,
                        category: "upload_skipped_local".to_string(),
                        sync_root_id: Some(root.id),
                        box_id: None,
                        rel_path: Some(rel_path),
                        message:
                            "Skipped creating folder on Box because local path is no longer a directory"
                                .to_string(),
                        details_json: None,
                    });
                    state.completed_create_remote += 1;
                    continue;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    state
                        .skipped_vanished_folder_prefixes
                        .push(rel_path.clone());
                    let _ = self.store.log_activity(&NewActivityEntry {
                        level: ActivityLevel::Info,
                        category: "upload_skipped_local".to_string(),
                        sync_root_id: Some(root.id),
                        box_id: None,
                        rel_path: Some(rel_path),
                        message:
                            "Skipped creating folder on Box because local directory was removed before sync"
                                .to_string(),
                        details_json: None,
                    });
                    state.completed_create_remote += 1;
                    continue;
                }
                Err(_) => {}
            }

            let parent_id = match resolve_or_heal_parent_box_id(
                &self.client,
                &self.store,
                root.id,
                &root.box_folder_id,
                root_dir,
                &rel_path,
                trust_inodes,
                &mut state.folder_id_map,
                &mut state.skipped_vanished_folder_prefixes,
                &mut state.rejected_folder_prefixes,
                &state.blocked_replacement_paths_lower,
                &mut state.uploads_rejected,
                cancel,
            )
            .await?
            {
                ParentBoxResolution::Found(pid) => pid,
                ParentBoxResolution::VanishedLocal => {
                    state.skipped_vanished_folder_prefixes.push(rel_path);
                    state.completed_create_remote += 1;
                    continue;
                }
                ParentBoxResolution::RejectedParent {
                    ancestor_prefix,
                    reason,
                } => {
                    let msg = format!(
                        "Skipped creating folder '{rel_path}' because parent folder '{ancestor_prefix}' was rejected ({})",
                        reason.short_label()
                    );
                    skipped_folder_rejections.push(NewRejectedUpload {
                        sync_root_id: root.id,
                        rel_path,
                        item_type: ItemType::Folder,
                        size: 0,
                        mtime_ns: local.mtime_ns,
                        reason,
                        message: msg,
                    });
                    state.completed_create_remote += 1;
                    continue;
                }
            };
            ready_items.push((rel_path, name, local, parent_id));
        }
        if !skipped_folder_rejections.is_empty() {
            self.store
                .bulk_upsert_rejected_uploads(&skipped_folder_rejections)?;
        }

        let mut pending_iter = ready_items.into_iter();
        let mut in_flight = FuturesUnordered::new();
        let mut pending_tracked_batch: Vec<TrackedItem> =
            Vec::with_capacity(FOLDER_CREATE_DB_BATCH_SIZE);

        loop {
            let target_conc = self
                .client
                .effective_crawl_concurrency(DEFAULT_REMOTE_FOLDER_CREATE_CONCURRENCY);
            while in_flight.len() < target_conc {
                if cancel.is_some_and(CancelSignal::is_cancelled) {
                    break;
                }
                let Some((rel_path, name, local, parent_id)) = pending_iter.next() else {
                    break;
                };
                let client = self.client.clone();
                in_flight.push(async move {
                    let res = create_or_adopt_remote_folder(&client, &parent_id, &name).await;
                    (rel_path, local, parent_id, res)
                });
            }

            if in_flight.is_empty() {
                break;
            }

            let next_item = if let Some(sig) = cancel {
                tokio::select! {
                    biased;
                    _ = sig.cancelled() => {
                        if !pending_tracked_batch.is_empty() {
                            self.store.bulk_upsert_tracked_items(&pending_tracked_batch)?;
                        }
                        return Err(ReconcileError::Cancelled);
                    }
                    item = in_flight.next() => item,
                }
            } else {
                in_flight.next().await
            };

            let Some((rel_path, local, parent_id, res)) = next_item else {
                break;
            };

            state.completed_create_remote += 1;
            let total_create_remote = state.total_create_remote;
            let completed_create_remote = state.completed_create_remote;
            if total_create_remote > 1
                && (total_create_remote <= 50
                    || completed_create_remote == 1
                    || completed_create_remote.is_multiple_of(10)
                    || completed_create_remote == total_create_remote)
            {
                emit_progress(
                    progress,
                    format!(
                        "Creating folders on Box ({completed_create_remote}/{total_create_remote}): {rel_path}"
                    ),
                    Some(completed_create_remote),
                    Some(total_create_remote),
                );
            }

            match res {
                Ok(entry) => {
                    if root.sync_mode == SyncMode::BackupUploadOnly
                        && self
                            .store
                            .has_split_backups_for_root(root.id)
                            .unwrap_or(false)
                    {
                        if let Some(split_rec) =
                            self.store.get_split_backup_by_folder_id(&entry.id)?
                        {
                            let warn_msg = format!(
                                "Cannot create folder '{rel_path}': name collides with OpenBoxSync split backup folder for '{}'. Rename or move the local folder to sync.",
                                split_rec.rel_path
                            );
                            record_upload_rejection(
                                &self.store,
                                root.id,
                                &rel_path,
                                ItemType::Folder,
                                0,
                                local.mtime_ns,
                                UploadRejectionReason::NameConflict,
                                "name_conflict",
                                &warn_msg,
                            )?;
                            state.rejected_folder_prefixes.push((
                                rel_path,
                                UploadRejectionReason::NameConflict,
                                warn_msg,
                            ));
                            state.uploads_rejected += 1;
                            continue;
                        }
                    }
                    if state.existing_rejected_folder_rels.remove(&rel_path) {
                        let _ = self.store.delete_rejected_upload(root.id, &rel_path);
                    }
                    state
                        .folder_id_map
                        .insert(rel_path.clone(), entry.id.clone());
                    pending_tracked_batch.push(tracked_from_box_entry(
                        root.id,
                        &entry,
                        &rel_path,
                        Some(&local),
                        None,
                        Some(&parent_id),
                    ));
                    state.actions_executed += 1;
                    if pending_tracked_batch.len() >= FOLDER_CREATE_DB_BATCH_SIZE {
                        self.store
                            .bulk_upsert_tracked_items(&pending_tracked_batch)?;
                        pending_tracked_batch.clear();
                    }
                }
                Err(BoxApiError::Forbidden { message, .. }) => {
                    let warn_msg = format!(
                        "Cannot create folder '{rel_path}': Box parent folder is read-only (HTTP 403: {message}). Local folder kept untouched."
                    );
                    record_upload_rejection(
                        &self.store,
                        root.id,
                        &rel_path,
                        ItemType::Folder,
                        0,
                        local.mtime_ns,
                        UploadRejectionReason::Forbidden,
                        "upload_rejected",
                        &warn_msg,
                    )?;
                    state.rejected_folder_prefixes.push((
                        rel_path,
                        UploadRejectionReason::Forbidden,
                        warn_msg,
                    ));
                    state.uploads_rejected += 1;
                }
                Err(BoxApiError::StorageQuotaExceeded {
                    status, message, ..
                }) => {
                    let warn_msg = format!(
                        "Cannot create folder '{rel_path}': Box storage quota is full (HTTP {status}: {message}). Local folder kept untouched."
                    );
                    record_upload_rejection(
                        &self.store,
                        root.id,
                        &rel_path,
                        ItemType::Folder,
                        0,
                        local.mtime_ns,
                        UploadRejectionReason::StorageQuotaExceeded,
                        "upload_rejected",
                        &warn_msg,
                    )?;
                    state.rejected_folder_prefixes.push((
                        rel_path,
                        UploadRejectionReason::StorageQuotaExceeded,
                        warn_msg,
                    ));
                    state.uploads_rejected += 1;
                }
                Err(ref err @ BoxApiError::Conflict { ref message, .. })
                    if err.is_item_name_in_use() =>
                {
                    let warn_msg = format!(
                        "Cannot create folder '{rel_path}': name conflicts with an existing item on Box (HTTP 409: {message}). Rename the local folder to sync."
                    );
                    record_upload_rejection(
                        &self.store,
                        root.id,
                        &rel_path,
                        ItemType::Folder,
                        0,
                        local.mtime_ns,
                        UploadRejectionReason::NameConflict,
                        "name_conflict",
                        &warn_msg,
                    )?;
                    state.rejected_folder_prefixes.push((
                        rel_path,
                        UploadRejectionReason::NameConflict,
                        warn_msg,
                    ));
                    state.uploads_rejected += 1;
                }
                Err(BoxApiError::Api {
                    status: 400,
                    code: Some(ref code),
                    ref message,
                    ..
                }) if matches!(code.as_str(), "item_name_too_long" | "item_name_invalid") => {
                    let warn_msg = format!(
                        "Cannot create folder '{rel_path}': Box rejected the folder name (HTTP 400 {code}: {message}). Rename the local folder to sync."
                    );
                    record_upload_rejection(
                        &self.store,
                        root.id,
                        &rel_path,
                        ItemType::Folder,
                        0,
                        local.mtime_ns,
                        UploadRejectionReason::NameConflict,
                        "name_conflict",
                        &warn_msg,
                    )?;
                    state.rejected_folder_prefixes.push((
                        rel_path,
                        UploadRejectionReason::NameConflict,
                        warn_msg,
                    ));
                    state.uploads_rejected += 1;
                }
                Err(BoxApiError::Cancelled) => {
                    if !pending_tracked_batch.is_empty() {
                        self.store
                            .bulk_upsert_tracked_items(&pending_tracked_batch)?;
                    }
                    return Err(ReconcileError::Cancelled);
                }
                Err(err) => {
                    if !pending_tracked_batch.is_empty() {
                        self.store
                            .bulk_upsert_tracked_items(&pending_tracked_batch)?;
                    }
                    return Err(ReconcileError::Api(err));
                }
            }
        }

        if !pending_tracked_batch.is_empty() {
            self.store
                .bulk_upsert_tracked_items(&pending_tracked_batch)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_remote_move_action(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        trust_inodes: bool,
        state: &mut FolderAndMoveExecState,
        action: SyncAction,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<(), ReconcileError> {
        let SyncAction::RemoteMoveRename {
            box_id,
            from_rel_path,
            to_rel_path,
            new_name,
            item_type,
            etag,
        } = action
        else {
            return Ok(());
        };

        state.completed_remote_moves += 1;
        emit_progress(
            progress,
            format!(
                "Moving on Box ({}/{}): {to_rel_path}",
                state.completed_remote_moves, state.total_remote_moves
            ),
            Some(state.completed_remote_moves),
            Some(state.total_remote_moves),
        );

        let reverted_with_ancestor =
            state
                .reverted_403_folder_prefixes
                .iter()
                .any(|(from_pfx, to_pfx)| {
                    from_rel_path
                        .strip_prefix(from_pfx)
                        .and_then(|s| s.strip_prefix('/'))
                        .is_some_and(|tail| to_rel_path == format!("{to_pfx}/{tail}"))
                });
        if reverted_with_ancestor {
            let restored_path = root_dir.join(&from_rel_path);
            let snap =
                snapshot_single_local_with_inodes(&restored_path, &from_rel_path, trust_inodes)
                    .ok();
            if let Some(mut existing) = self.store.get_tracked_item_by_box_id(&box_id)? {
                let now = format_utc(Utc::now());
                existing.rel_path = from_rel_path.clone();
                if let Some(ref s) = snap {
                    existing.local_mtime_ns = Some(s.mtime_ns);
                    existing.local_dev = s.dev;
                    existing.local_ino = s.ino;
                }
                existing.sync_state = SyncState::Synced;
                existing.last_synced_at = Some(now.clone());
                existing.updated_at = now;
                self.store.upsert_tracked_item(&existing)?;
            }
            return Ok(());
        }

        let moved_with_ancestor = state
            .moved_folder_prefixes
            .iter()
            .any(|(from_pfx, to_pfx)| {
                from_rel_path
                    .strip_prefix(from_pfx)
                    .and_then(|s| s.strip_prefix('/'))
                    .is_some_and(|tail| to_rel_path == format!("{to_pfx}/{tail}"))
            });

        if moved_with_ancestor {
            let already_batch_relocated =
                state
                    .batch_relocated_prefixes
                    .iter()
                    .any(|(from_pfx, to_pfx)| {
                        from_rel_path
                            .strip_prefix(from_pfx)
                            .and_then(|s| s.strip_prefix('/'))
                            .is_some_and(|tail| to_rel_path == format!("{to_pfx}/{tail}"))
                    });
            if item_type == ItemType::Folder {
                state.folder_id_map.remove(&from_rel_path);
                state
                    .folder_id_map
                    .insert(to_rel_path.clone(), box_id.clone());
                state
                    .moved_folder_prefixes
                    .push((from_rel_path.clone(), to_rel_path.clone()));
            }
            if !already_batch_relocated {
                let dst = root_dir.join(&to_rel_path);
                let local_snap =
                    snapshot_single_local_with_inodes(&dst, &to_rel_path, trust_inodes).ok();
                if let Some(mut existing) = self.store.get_tracked_item_by_box_id(&box_id)? {
                    let now = format_utc(Utc::now());
                    existing.rel_path = to_rel_path;
                    existing.name = new_name;
                    if let Some(ref snap) = local_snap {
                        existing.local_mtime_ns = Some(snap.mtime_ns);
                        existing.local_dev = snap.dev;
                        existing.local_ino = snap.ino;
                    }
                    existing.sync_state = SyncState::Synced;
                    existing.last_synced_at = Some(now.clone());
                    existing.updated_at = now;
                    self.store.upsert_tracked_item(&existing)?;
                }
            }
            state.actions_executed += 1;
            return Ok(());
        }

        if is_equal_or_under_any_prefix(&to_rel_path, &state.skipped_vanished_folder_prefixes) {
            if item_type == ItemType::Folder {
                state
                    .skipped_vanished_folder_prefixes
                    .push(to_rel_path.clone());
            }
            return Ok(());
        }
        if is_equal_or_under_any_prefix_ci(&to_rel_path, &state.blocked_replacement_paths_lower) {
            return Ok(());
        }

        let dst = rel_path_to_local_path(root_dir, &to_rel_path);
        let dst_os = to_os_fs_path(&dst);
        let local_dst_vanished_or_wrong_type = match fs::symlink_metadata(&dst_os) {
            Ok(m) => {
                m.file_type().is_symlink()
                    || match item_type {
                        ItemType::Folder => !m.is_dir(),
                        ItemType::File => !m.is_file(),
                    }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                true
            }
            Err(_) => false,
        };
        if local_dst_vanished_or_wrong_type {
            if item_type == ItemType::Folder {
                state
                    .skipped_vanished_folder_prefixes
                    .push(to_rel_path.clone());
            }
            let msg = format!(
                "Skipped moving '{from_rel_path}' -> '{to_rel_path}' on Box because local destination was removed or changed type before sync"
            );
            tracing::info!(
                root_id = root.id,
                from = %from_rel_path,
                to = %to_rel_path,
                "{msg}"
            );
            let _ = self.store.log_activity(&NewActivityEntry {
                level: ActivityLevel::Info,
                category: "upload_skipped_local".to_string(),
                sync_root_id: Some(root.id),
                box_id: Some(box_id),
                rel_path: Some(to_rel_path),
                message: msg,
                details_json: None,
            });
            return Ok(());
        }

        let local_snap = snapshot_single_local_with_inodes(&dst, &to_rel_path, trust_inodes).ok();

        let split_rec_opt = if item_type == ItemType::File
            && root.sync_mode == SyncMode::BackupUploadOnly
            && self
                .store
                .has_split_backups_for_root(root.id)
                .unwrap_or(false)
        {
            self.store.get_split_backup_by_folder_id(&box_id)?
        } else {
            None
        };

        if let Some(split_rec) = split_rec_opt {
            let new_split_folder_name = split_folder_name_for(&new_name);
            let dst_parent_dir = dst.parent().unwrap_or(root_dir);
            if has_local_sibling_ci_async(dst_parent_dir, &new_split_folder_name).await {
                let (sz, mt) = local_snap
                    .as_ref()
                    .map(|s| (s.size, s.mtime_ns))
                    .unwrap_or((split_rec.total_size, 0));
                let warn_msg = format!(
                    "Cannot move/rename split backup '{from_rel_path}' -> '{to_rel_path}': local sibling '{new_split_folder_name}' collides with split folder name. Rename or move the colliding local item to sync."
                );
                record_upload_rejection(
                    &self.store,
                    root.id,
                    &to_rel_path,
                    ItemType::File,
                    sz,
                    mt,
                    UploadRejectionReason::NameConflict,
                    "name_conflict",
                    &warn_msg,
                )?;
                state.recovered_403_box_ids.insert(box_id);
                state.uploads_rejected += 1;
                return Ok(());
            }

            let new_parent_opt: Option<String> = match resolve_or_heal_parent_box_id(
                &self.client,
                &self.store,
                root.id,
                &root.box_folder_id,
                root_dir,
                &to_rel_path,
                trust_inodes,
                &mut state.folder_id_map,
                &mut state.skipped_vanished_folder_prefixes,
                &mut state.rejected_folder_prefixes,
                &state.blocked_replacement_paths_lower,
                &mut state.uploads_rejected,
                cancel,
            )
            .await?
            {
                ParentBoxResolution::Found(pid) => Some(pid),
                ParentBoxResolution::VanishedLocal => return Ok(()),
                ParentBoxResolution::RejectedParent { .. } => None,
            };

            let move_res = match new_parent_opt.as_deref() {
                Some(target_parent_id) => {
                    self.client
                        .move_or_rename_folder(
                            &split_rec.split_folder_box_id,
                            Some(target_parent_id),
                            Some(&new_split_folder_name),
                            None,
                        )
                        .await
                }
                None => Err(BoxApiError::Forbidden {
                    code: Some("parent_folder_rejected".to_string()),
                    message: "destination parent folder is read-only or rejected on Box"
                        .to_string(),
                    request_id: None,
                }),
            };

            match move_res {
                Ok(entry) => {
                    let target_parent_id =
                        new_parent_opt.unwrap_or_else(|| root.box_folder_id.clone());
                    Box::pin(update_split_backup_manifest_after_rename(
                        &self.client,
                        &self.store,
                        &split_rec.split_folder_box_id,
                        &to_rel_path,
                        &target_parent_id,
                        &new_split_folder_name,
                        &new_name,
                    ))
                    .await
                    .map_err(split_backup_error_to_reconcile_error)?;

                    let now = format_utc(Utc::now());
                    let existing_tracked = self.store.get_tracked_item_by_box_id(&box_id)?;
                    let updated_tracked = TrackedItem {
                        box_id: split_rec.split_folder_box_id.clone(),
                        sync_root_id: root.id,
                        parent_box_id: Some(target_parent_id),
                        item_type: ItemType::File,
                        rel_path: to_rel_path.clone(),
                        name: new_name.clone(),
                        size: existing_tracked
                            .as_ref()
                            .map(|t| t.size)
                            .unwrap_or(split_rec.total_size as i64),
                        sha1: existing_tracked
                            .as_ref()
                            .and_then(|t| t.sha1.clone())
                            .or_else(|| split_rec.whole_file_sha1.clone()),
                        etag: entry
                            .etag
                            .clone()
                            .or_else(|| existing_tracked.as_ref().and_then(|t| t.etag.clone())),
                        remote_modified_at: entry
                            .effective_modified_at()
                            .map(str::to_string)
                            .or_else(|| {
                                existing_tracked
                                    .as_ref()
                                    .and_then(|t| t.remote_modified_at.clone())
                            }),
                        local_mtime_ns: existing_tracked
                            .as_ref()
                            .and_then(|t| t.local_mtime_ns)
                            .or_else(|| local_snap.as_ref().map(|s| s.mtime_ns)),
                        local_dev: local_snap
                            .as_ref()
                            .and_then(|s| s.dev)
                            .or_else(|| existing_tracked.as_ref().and_then(|t| t.local_dev)),
                        local_ino: local_snap
                            .as_ref()
                            .and_then(|s| s.ino)
                            .or_else(|| existing_tracked.as_ref().and_then(|t| t.local_ino)),
                        sync_state: SyncState::Synced,
                        last_synced_at: Some(now.clone()),
                        updated_at: now,
                    };
                    self.store.upsert_tracked_item(&updated_tracked)?;
                    state.remote_move_count += 1;
                    state.actions_executed += 1;
                }
                Err(BoxApiError::Conflict { message, .. }) => {
                    let (sz, mt) = local_snap
                        .as_ref()
                        .map(|s| (s.size, s.mtime_ns))
                        .unwrap_or((split_rec.total_size, 0));
                    let warn_msg = format!(
                        "Cannot move/rename split backup '{from_rel_path}' -> '{to_rel_path}': Box folder '{new_split_folder_name}' already exists (HTTP 409: {message})."
                    );
                    record_upload_rejection(
                        &self.store,
                        root.id,
                        &to_rel_path,
                        ItemType::File,
                        sz,
                        mt,
                        UploadRejectionReason::NameConflict,
                        "name_conflict",
                        &warn_msg,
                    )?;
                    state.recovered_403_box_ids.insert(box_id);
                    state.uploads_rejected += 1;
                }
                Err(BoxApiError::Api {
                    status: 400,
                    code: Some(ref code),
                    ref message,
                    ..
                }) if matches!(code.as_str(), "item_name_too_long" | "item_name_invalid") => {
                    let (sz, mt) = local_snap
                        .as_ref()
                        .map(|s| (s.size, s.mtime_ns))
                        .unwrap_or((split_rec.total_size, 0));
                    let warn_msg = format!(
                        "Cannot move/rename split backup '{from_rel_path}' -> '{to_rel_path}': Box rejected folder name '{new_split_folder_name}' (HTTP 400 {code}: {message})."
                    );
                    record_upload_rejection(
                        &self.store,
                        root.id,
                        &to_rel_path,
                        ItemType::File,
                        sz,
                        mt,
                        UploadRejectionReason::NameConflict,
                        "name_conflict",
                        &warn_msg,
                    )?;
                    state.recovered_403_box_ids.insert(box_id);
                    state.uploads_rejected += 1;
                }
                Err(BoxApiError::Forbidden { message, .. }) => {
                    let (sz, mt) = local_snap
                        .as_ref()
                        .map(|s| (s.size, s.mtime_ns))
                        .unwrap_or((split_rec.total_size, 0));
                    let warn_msg = format!(
                        "Cannot move/rename split backup '{from_rel_path}' -> '{to_rel_path}' inside read-only Box folder (HTTP 403: {message}). Local backup directory kept untouched."
                    );
                    record_upload_rejection(
                        &self.store,
                        root.id,
                        &to_rel_path,
                        ItemType::File,
                        sz,
                        mt,
                        UploadRejectionReason::Forbidden,
                        "upload_rejected",
                        &warn_msg,
                    )?;
                    state.recovered_403_box_ids.insert(box_id);
                    state.uploads_rejected += 1;
                }
                Err(BoxApiError::NotFound(_)) => {
                    // Split folder vanished on Box before local rename: untrack cleanly so the
                    // local file re-uploads on the next pass instead of aborting the backup.
                    let _ = self.store.delete_tracked_item(&box_id)?;
                }
                Err(err) => return Err(ReconcileError::Api(err)),
            }
            return Ok(());
        }

        let new_parent_opt: Option<String> = match resolve_or_heal_parent_box_id(
            &self.client,
            &self.store,
            root.id,
            &root.box_folder_id,
            root_dir,
            &to_rel_path,
            trust_inodes,
            &mut state.folder_id_map,
            &mut state.skipped_vanished_folder_prefixes,
            &mut state.rejected_folder_prefixes,
            &state.blocked_replacement_paths_lower,
            &mut state.uploads_rejected,
            cancel,
        )
        .await?
        {
            ParentBoxResolution::Found(pid) => Some(pid),
            ParentBoxResolution::VanishedLocal => {
                if item_type == ItemType::Folder {
                    state.skipped_vanished_folder_prefixes.push(to_rel_path);
                }
                return Ok(());
            }
            ParentBoxResolution::RejectedParent { .. } => None,
        };

        let mut move_res = match new_parent_opt.as_deref() {
            Some(new_parent_id) => match item_type {
                ItemType::File => {
                    self.client
                        .move_or_rename_file(
                            &box_id,
                            Some(new_parent_id),
                            Some(&new_name),
                            etag.as_deref(),
                        )
                        .await
                }
                ItemType::Folder => {
                    self.client
                        .move_or_rename_folder(
                            &box_id,
                            Some(new_parent_id),
                            Some(&new_name),
                            etag.as_deref(),
                        )
                        .await
                }
            },
            None => Err(BoxApiError::Forbidden {
                code: Some("parent_folder_rejected".to_string()),
                message: "destination parent folder is read-only or rejected on Box".to_string(),
                request_id: None,
            }),
        };

        // Box increments a parent folder's `etag` whenever child files are uploaded into
        // it. If `move_or_rename_folder` gets `412 Precondition Failed`, check `get_folder_info`:
        // if the folder's name and parent on Box still match our baseline, retry once with
        // the refreshed `etag`.
        if item_type == ItemType::Folder
            && matches!(move_res, Err(BoxApiError::PreconditionFailed { .. }))
        {
            if let Some(new_parent_id) = new_parent_opt.as_deref() {
                if let Ok(remote_folder) = self.client.get_folder_info(&box_id).await {
                    let is_active = remote_folder
                        .item_status
                        .as_deref()
                        .is_none_or(|s| s == "active");
                    let expected_old_name = Path::new(&from_rel_path)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or(&from_rel_path);
                    let expected_old_parent = resolve_parent_box_id(
                        &from_rel_path,
                        &root.box_folder_id,
                        &state.folder_id_map,
                    )
                    .ok();
                    let same_remote_loc = is_active
                        && remote_folder.name == expected_old_name
                        && expected_old_parent.as_deref().is_none_or(|ep| {
                            remote_folder.parent.as_ref().is_none_or(|rp| rp.id == ep)
                        });
                    if same_remote_loc {
                        move_res = self
                            .client
                            .move_or_rename_folder(
                                &box_id,
                                Some(new_parent_id),
                                Some(&new_name),
                                remote_folder.etag.as_deref(),
                            )
                            .await;
                    }
                }
            }
        }

        match move_res {
            Ok(entry) => {
                let new_parent_id = new_parent_opt.unwrap_or_else(|| root.box_folder_id.clone());
                if item_type == ItemType::Folder {
                    // If an ancestor folder already moved earlier in this pass (`A -> X`),
                    // `folder_id_map` already remapped `"A/B"` to `"X/B"`; resolve the
                    // folder's current key in `folder_id_map` (falling back to `from_rel_path`)
                    // so extracted nested folder moves (`A/B -> P/Q/B`) remap `"X/B/*"` too!
                    let effective_from_rel = state
                        .folder_id_map
                        .iter()
                        .find_map(|(k, v)| (v == &box_id).then(|| k.clone()))
                        .unwrap_or_else(|| from_rel_path.clone());
                    let from_slash = format!("{effective_from_rel}/");
                    let remapped_descendant_folders: Vec<(String, String, String)> = state
                        .folder_id_map
                        .iter()
                        .filter_map(|(k, v)| {
                            k.strip_prefix(&from_slash)
                                .map(|tail| (k.clone(), format!("{to_rel_path}/{tail}"), v.clone()))
                        })
                        .collect();
                    for (old_k, _, _) in &remapped_descendant_folders {
                        state.folder_id_map.remove(old_k);
                    }
                    for (_, new_k, fid) in remapped_descendant_folders {
                        state.folder_id_map.insert(new_k, fid);
                    }
                    state.folder_id_map.remove(&effective_from_rel);
                    state.folder_id_map.remove(&from_rel_path);
                    state
                        .folder_id_map
                        .insert(to_rel_path.clone(), box_id.clone());

                    let mapped_entry = tracked_from_box_entry(
                        root.id,
                        &entry,
                        &to_rel_path,
                        local_snap.as_ref(),
                        None,
                        Some(&new_parent_id),
                    );
                    if self
                        .store
                        .relocate_tracked_folder_subtree(&FolderSubtreeRelocation {
                            sync_root_id: root.id,
                            folder_box_id: &box_id,
                            from_rel_path: &from_rel_path,
                            to_rel_path: &to_rel_path,
                            new_name: &mapped_entry.name,
                            new_parent_box_id: &new_parent_id,
                            etag: mapped_entry.etag.as_deref(),
                            remote_modified_at: mapped_entry.remote_modified_at.as_deref(),
                            local_mtime_ns: mapped_entry.local_mtime_ns,
                            local_dev: mapped_entry.local_dev,
                            local_ino: mapped_entry.local_ino,
                        })
                        .is_ok()
                    {
                        state
                            .batch_relocated_prefixes
                            .push((from_rel_path.clone(), to_rel_path.clone()));
                    } else {
                        self.store.upsert_tracked_item(&mapped_entry)?;
                    }
                    state
                        .moved_folder_prefixes
                        .push((from_rel_path, to_rel_path.clone()));
                } else {
                    self.store.upsert_tracked_item(&tracked_from_box_entry(
                        root.id,
                        &entry,
                        &to_rel_path,
                        local_snap.as_ref(),
                        None,
                        Some(&new_parent_id),
                    ))?;
                }
                state.remote_move_count += 1;
                state.actions_executed += 1;
            }
            Err(BoxApiError::Forbidden { message, .. }) => {
                if root.sync_mode == SyncMode::BackupUploadOnly {
                    let (sz, mt) = local_snap
                        .as_ref()
                        .map(|s| (s.size, s.mtime_ns))
                        .unwrap_or((0, 0));
                    let warn_msg = format!(
                        "Cannot move/rename '{from_rel_path}' -> '{to_rel_path}' inside read-only Box folder (HTTP 403: {message}). Local backup directory kept untouched."
                    );
                    record_upload_rejection(
                        &self.store,
                        root.id,
                        &to_rel_path,
                        item_type,
                        sz,
                        mt,
                        UploadRejectionReason::Forbidden,
                        "upload_rejected",
                        &warn_msg,
                    )?;
                    if item_type == ItemType::Folder {
                        state.rejected_folder_prefixes.push((
                            to_rel_path,
                            UploadRejectionReason::Forbidden,
                            warn_msg,
                        ));
                    }
                    state.uploads_rejected += 1;
                    return Ok(());
                }
                self.notify_local_write_path(root.id, &from_rel_path, Duration::from_millis(800));
                self.notify_local_write_path(root.id, &to_rel_path, Duration::from_millis(800));
                let src = rel_path_to_local_path(root_dir, &from_rel_path);
                match item_type {
                    ItemType::Folder => {
                        if dst.exists() && !src.exists() {
                            if let Some(parent) = src.parent() {
                                fs::create_dir_all(parent)?;
                            }
                            rename_with_lock_retry(&dst, &src)?;
                        } else if !src.exists() {
                            fs::create_dir_all(&src)?;
                        }
                        state
                            .folder_id_map
                            .insert(from_rel_path.clone(), box_id.clone());
                        state
                            .reverted_403_folder_prefixes
                            .push((from_rel_path.clone(), to_rel_path.clone()));
                        let restored_snap =
                            snapshot_single_local_with_inodes(&src, &from_rel_path, trust_inodes)
                                .ok();
                        if let Ok(remote_folder) = self.client.get_folder_info(&box_id).await {
                            let fallback_parent = resolve_parent_box_id(
                                &from_rel_path,
                                &root.box_folder_id,
                                &state.folder_id_map,
                            )
                            .ok();
                            self.store.upsert_tracked_item(&tracked_from_box_entry(
                                root.id,
                                &remote_folder,
                                &from_rel_path,
                                restored_snap.as_ref(),
                                None,
                                fallback_parent.as_deref(),
                            ))?;
                        } else if let Some(mut existing) =
                            self.store.get_tracked_item_by_box_id(&box_id)?
                        {
                            let now = format_utc(Utc::now());
                            existing.rel_path = from_rel_path.clone();
                            if let Some(ref s) = restored_snap {
                                existing.local_mtime_ns = Some(s.mtime_ns);
                                existing.local_dev = s.dev;
                                existing.local_ino = s.ino;
                            }
                            existing.sync_state = SyncState::Synced;
                            existing.last_synced_at = Some(now.clone());
                            existing.updated_at = now;
                            self.store.upsert_tracked_item(&existing)?;
                        }
                        let details = serde_json::json!({
                            "kind": "move_rejected_403",
                            "sync_root_id": root.id,
                            "box_id": box_id,
                            "item_type": "folder",
                            "from_rel_path": from_rel_path,
                            "to_rel_path": to_rel_path,
                            "box_message": message,
                        })
                        .to_string();
                        let _ = self.store.log_activity(&NewActivityEntry {
                            level: ActivityLevel::Warn,
                            category: "read_only_restored".to_string(),
                            sync_root_id: Some(root.id),
                            box_id: Some(box_id),
                            rel_path: Some(from_rel_path.clone()),
                            message: format!(
                                "Cannot move/rename read-only Box folder '{from_rel_path}' -> '{to_rel_path}' (HTTP 403: {message}); restored folder at '{from_rel_path}'"
                            ),
                            details_json: Some(details),
                        });
                        state.local_move_count += 1;
                        state.read_only_restored += 1;
                        state.actions_executed += 1;
                    }
                    ItemType::File => {
                        let remote_entry = self.client.get_file_info(&box_id).await?;
                        let dst_unmodified = dst.exists() && {
                            let size_ok = local_snap
                                .as_ref()
                                .is_some_and(|s| Some(s.size) == remote_entry.size);
                            let sha_ok = match remote_entry.sha1.as_deref() {
                                Some(r_sha) => compute_sha1_hex_sync(&dst)
                                    .ok()
                                    .is_some_and(|l_sha| l_sha.eq_ignore_ascii_case(r_sha)),
                                None => size_ok,
                            };
                            size_ok && sha_ok
                        };

                        self.notify_local_write_path(
                            root.id,
                            &from_rel_path,
                            Duration::from_secs(30),
                        );
                        self.notify_local_write_path(
                            root.id,
                            &to_rel_path,
                            Duration::from_millis(800),
                        );
                        if dst_unmodified && !src.exists() {
                            if let Some(parent) = src.parent() {
                                fs::create_dir_all(parent)?;
                            }
                            rename_with_lock_retry(&dst, &src)?;
                            let restored_snap = snapshot_single_local_with_inodes(
                                &src,
                                &from_rel_path,
                                trust_inodes,
                            )
                            .ok();
                            let fallback_parent = resolve_parent_box_id(
                                &from_rel_path,
                                &root.box_folder_id,
                                &state.folder_id_map,
                            )
                            .ok();
                            self.store.upsert_tracked_item(&tracked_from_box_entry(
                                root.id,
                                &remote_entry,
                                &from_rel_path,
                                restored_snap.as_ref(),
                                None,
                                fallback_parent.as_deref(),
                            ))?;
                            state.local_move_count += 1;
                        } else {
                            if dst.exists()
                                && to_rel_path != from_rel_path
                                && parent_rel_of(&to_rel_path) == parent_rel_of(&from_rel_path)
                            {
                                if let Some(ref snap) = local_snap {
                                    let _ =
                                        self.store.upsert_rejected_upload(&NewRejectedUpload {
                                            sync_root_id: root.id,
                                            rel_path: to_rel_path.clone(),
                                            item_type: ItemType::File,
                                            size: snap.size,
                                            mtime_ns: snap.mtime_ns,
                                            reason: UploadRejectionReason::Forbidden,
                                            message: format!(
                                                "Local copy '{to_rel_path}' kept untouched after read-only move/rename rejection from '{from_rel_path}'"
                                            ),
                                        });
                                }
                            }
                            if src.exists() {
                                let ro_rel = unique_readonly_copy_rel_path(
                                    root_dir,
                                    &from_rel_path,
                                    self.policy.effective_date(),
                                    &self.policy.hostname,
                                );
                                let ro_path = rel_path_to_local_path(root_dir, &ro_rel);
                                if let Some(p) = ro_path.parent() {
                                    fs::create_dir_all(p)?;
                                }
                                rename_with_lock_retry(&src, &ro_path)?;
                                if let Ok(ro_snap) = snapshot_single_local_with_inodes(
                                    &ro_path,
                                    &ro_rel,
                                    trust_inodes,
                                ) {
                                    let _ =
                                        self.store.upsert_rejected_upload(&NewRejectedUpload {
                                            sync_root_id: root.id,
                                            rel_path: ro_rel,
                                            item_type: ItemType::File,
                                            size: ro_snap.size,
                                            mtime_ns: ro_snap.mtime_ns,
                                            reason: UploadRejectionReason::Forbidden,
                                            message: format!(
                                                "Preserved local copy inside read-only Box folder for '{from_rel_path}'"
                                            ),
                                        });
                                }
                                state.read_only_preserved += 1;
                            }

                            let dl = download_file_resumable(
                                &self.client,
                                &self.store,
                                &DownloadRequest {
                                    sync_root_id: root.id,
                                    box_file_id: &box_id,
                                    rel_path: &from_rel_path,
                                    target_path: &src,
                                    expected_etag: remote_entry.etag.as_deref(),
                                    expected_sha1: remote_entry.sha1.as_deref(),
                                    expected_size: remote_entry.size,
                                    content_modified_at: remote_entry.effective_modified_at(),
                                },
                            )
                            .await?;
                            let remote_snap = remote_snapshot_from_entry(
                                &remote_entry,
                                &from_rel_path,
                                dl.size,
                                Some(dl.sha1_hex.clone()),
                            );
                            self.store.upsert_tracked_item(&tracked_from_download(
                                root.id,
                                &remote_snap,
                                &dl,
                                trust_inodes,
                            ))?;
                            state.downloads += 1;
                            state.local_move_count += 1;
                        }

                        state.recovered_403_box_ids.insert(box_id.clone());
                        let details = serde_json::json!({
                            "kind": "move_rejected_403",
                            "sync_root_id": root.id,
                            "box_id": box_id,
                            "item_type": "file",
                            "from_rel_path": from_rel_path,
                            "to_rel_path": to_rel_path,
                            "box_message": message,
                        })
                        .to_string();
                        let _ = self.store.log_activity(&NewActivityEntry {
                            level: ActivityLevel::Warn,
                            category: "read_only_restored".to_string(),
                            sync_root_id: Some(root.id),
                            box_id: Some(box_id),
                            rel_path: Some(from_rel_path.clone()),
                            message: format!(
                                "Cannot move/rename read-only Box file '{from_rel_path}' -> '{to_rel_path}' (HTTP 403: {message}); restored Box version at '{from_rel_path}'"
                            ),
                            details_json: Some(details),
                        });
                        state.read_only_restored += 1;
                        state.actions_executed += 1;
                    }
                }
            }
            Err(err) => return Err(ReconcileError::Api(err)),
        }
        Ok(())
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

        let local_path = root_dir.join(&item.rel_path);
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
                let conflict_rel = unique_conflict_rel_path(
                    &root_dir,
                    &self.store,
                    root.id,
                    &item.rel_path,
                    self.policy.effective_date(),
                    &self.policy.hostname,
                );
                self.notify_local_write_path(root.id, &item.rel_path, Duration::from_secs(120));
                self.notify_local_write_path(root.id, &conflict_rel, Duration::from_millis(800));
                let conflict_path = root_dir.join(&conflict_rel);
                if local_path.exists() {
                    rename_with_lock_retry(&local_path, &conflict_path)?;
                }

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

                if conflict_path.exists() {
                    let conflict_mtime_rfc = local_mtime_rfc3339(&conflict_path);
                    let up_res = upload_file_smart(
                        &self.client,
                        &self.store,
                        &UploadRequest {
                            sync_root_id: root.id,
                            rel_path: &conflict_rel,
                            parent_folder_id: &parent_id,
                            existing_file_id: None,
                            if_match_etag: None,
                            local_path: &conflict_path,
                            content_modified_at: conflict_mtime_rfc.as_deref(),
                        },
                        &self.transfer_config,
                    )
                    .await;
                    let c_snap = snapshot_single_local_with_inodes(
                        &conflict_path,
                        &conflict_rel,
                        trust_inodes,
                    )
                    .ok();
                    match up_res {
                        Ok(up) => {
                            let _ = self.store.delete_rejected_upload(root.id, &conflict_rel);
                            self.store.upsert_tracked_item(&tracked_from_box_entry(
                                root.id,
                                &up.entry,
                                &conflict_rel,
                                c_snap.as_ref(),
                                Some(up.file_sha1_hex),
                                Some(&parent_id),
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
                        Err(TransferError::Api(
                            ref err @ BoxApiError::Conflict { ref message, .. },
                        )) if err.is_item_name_in_use() => {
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
                    &remote_entry,
                    &item.rel_path,
                    dl.size,
                    Some(dl.sha1_hex.clone()),
                );
                tracked_from_download(root.id, &remote_snap, &dl, trust_inodes)
            }
        };

        self.store.upsert_tracked_item(&updated)?;
        Ok(updated)
    }

    /// Strict Dropbox-style folder/file deselect:
    /// checks for unsynced local edits first (`AbortIfDirty` / `UploadDirtyThenRemove` / `DiscardLocalEdits`),
    /// deletes clean local copies directly from Linux disk (never Trash and never touching Box),
    /// records an exclusion rule, removes SQLite rows, and reclaims DB pages via `incremental_vacuum`.
    pub async fn deselect_subtree_strict(
        &self,
        root: &SyncRoot,
        rel_path_prefix: &str,
        dirty_policy: DeselectDirtyPolicy,
    ) -> Result<DeselectReport, ReconcileError> {
        let trimmed = normalize_rel_path(rel_path_prefix);
        if trimmed.is_empty() {
            return Err(ReconcileError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot deselect empty subtree prefix; use deselect_root_strict",
            )));
        }

        let root_dir = effective_sync_root_path(root).to_path_buf();
        self.verify_sync_root_marker(root, &root_dir)?;

        let tracked = self
            .store
            .list_tracked_items_under_prefix(root.id, &trimmed)?;
        let tracked_by_rel: HashMap<&str, &TrackedItem> =
            tracked.iter().map(|t| (t.rel_path.as_str(), t)).collect();
        let mut known_tracked_rels: HashSet<String> =
            tracked.iter().map(|t| t.rel_path.clone()).collect();
        let parent_rel = parent_rel_of(&trimmed);
        let parent_box_id = if parent_rel.is_empty() {
            Some(root.box_folder_id.clone())
        } else {
            self.store
                .get_tracked_item_by_rel_path(root.id, parent_rel)?
                .map(|t| t.box_id)
        };
        if let Some(pid) = parent_box_id {
            for sib in self
                .store
                .list_direct_tracked_children(root.id, &pid, parent_rel)?
            {
                known_tracked_rels.insert(sib.rel_path);
            }
        }

        let target_path = root_dir.join(&trimmed);
        let mut dirty_files: Vec<(String, Option<&TrackedItem>)> = Vec::new();

        if let Ok(meta) = fs::symlink_metadata(&target_path) {
            if meta.is_file() {
                if is_path_dirty_for_deselect(
                    &target_path,
                    &meta,
                    tracked_by_rel.get(trimmed.as_str()).copied(),
                ) {
                    dirty_files.push((
                        trimmed.clone(),
                        tracked_by_rel.get(trimmed.as_str()).copied(),
                    ));
                }
            } else if meta.is_dir() {
                let global_ignore = self.store.load_global_ignore_config()?;
                let exclusions: Vec<_> = self
                    .store
                    .list_exclusion_rules(root.id)?
                    .into_iter()
                    .filter(|r| {
                        !(r.rule_type == ExclusionRuleType::RelPath
                            && normalize_rel_path(&r.pattern) == trimmed)
                    })
                    .collect();
                let ignore = IgnoreFilter::load_from_root_with_global(
                    &root_dir,
                    &global_ignore,
                    &exclusions,
                );
                let scan_out = scan_local_subtree_checked(
                    &root_dir,
                    &trimmed,
                    &ignore,
                    Some(&known_tracked_rels),
                    true,
                )?;
                let mut seen_dirty: HashSet<String> = HashSet::new();
                for l in scan_out.entries {
                    if l.item_type != ItemType::File {
                        continue;
                    }
                    let full_path = root_dir.join(&l.rel_path);
                    let base_opt = tracked_by_rel.get(l.rel_path.as_str()).copied();
                    if is_snapshot_dirty_for_deselect(
                        &full_path,
                        l.size,
                        Some(l.mtime_ns),
                        base_opt,
                    ) && seen_dirty.insert(l.rel_path.clone())
                    {
                        dirty_files.push((l.rel_path, base_opt));
                    }
                }
                for col_rel in collect_case_collision_dirty_files(
                    &root_dir,
                    &ignore,
                    &scan_out.case_collisions,
                )? {
                    if seen_dirty.insert(col_rel.clone()) {
                        let base_opt = tracked_by_rel.get(col_rel.as_str()).copied();
                        dirty_files.push((col_rel, base_opt));
                    }
                }
            }
        }

        if !dirty_files.is_empty() {
            match dirty_policy {
                DeselectDirtyPolicy::AbortIfDirty => {
                    return Err(ReconcileError::DirtyLocalEdits {
                        rel_path_prefix: trimmed,
                        dirty_paths: dirty_files.into_iter().map(|(p, _)| p).collect(),
                    });
                }
                DeselectDirtyPolicy::UploadDirtyThenRemove => {
                    let all_tracked = self.store.list_tracked_items_for_root(root.id)?;
                    self.upload_dirty_files_before_deselect(
                        root,
                        &root_dir,
                        &all_tracked,
                        dirty_files,
                    )
                    .await?;
                }
                DeselectDirtyPolicy::DiscardLocalEdits => {}
            }
        }

        // Record exclusion rule BEFORE unlinking so any concurrent watcher event ignores the path
        // immediately (rolling back only if a newly-added rule fails before unlink).
        let already_had_rel_rule = self.store.list_exclusion_rules(root.id)?.iter().any(|r| {
            r.rule_type == ExclusionRuleType::RelPath && normalize_rel_path(&r.pattern) == trimmed
        });
        if !already_had_rel_rule {
            self.store
                .add_exclusion_rule(root.id, ExclusionRuleType::RelPath, &trimmed)?;
        }

        // Unlink clean local copies directly (never Trash, never Box DELETE, never crossing FUSE mounts,
        // and NEVER unlinking inside read-only BackupUploadOnly roots).
        if root.sync_mode != SyncMode::BackupUploadOnly {
            if let Err(err) = unlink_local_path(&target_path) {
                if !already_had_rel_rule {
                    let _ = self.store.remove_exclusion_rule_by_key(
                        root.id,
                        ExclusionRuleType::RelPath,
                        &trimmed,
                    );
                }
                return Err(err.into());
            }
        }

        let report = self.store.deselect_subtree(root.id, &trimmed)?;
        Ok(report)
    }

    /// Strict Dropbox-style full sync root deselect:
    /// checks for unsynced local edits first (`AbortIfDirty` / `UploadDirtyThenRemove` / `DiscardLocalEdits`),
    /// optionally deletes clean local files directly from Linux disk (never Trash, never touching Box),
    /// removes the `sync_roots` row (cascading `tracked_items`), and runs `PRAGMA incremental_vacuum`.
    pub async fn deselect_root_strict(
        &self,
        root: &SyncRoot,
        dirty_policy: DeselectDirtyPolicy,
        delete_local_files: bool,
    ) -> Result<DeselectReport, ReconcileError> {
        let effective_delete_local =
            delete_local_files && root.sync_mode != SyncMode::BackupUploadOnly;
        let root_dir = effective_sync_root_path(root).to_path_buf();
        if effective_delete_local && root_dir.is_dir() {
            self.verify_sync_root_marker(root, &root_dir)?;

            let tracked = self.store.list_tracked_items_for_root(root.id)?;
            let tracked_by_rel: HashMap<&str, &TrackedItem> =
                tracked.iter().map(|t| (t.rel_path.as_str(), t)).collect();
            let known_tracked_rels: HashSet<String> =
                tracked.iter().map(|t| t.rel_path.clone()).collect();

            let ignore = self.store.load_root_ignore_filter(root.id, &root_dir)?;
            let scan_out =
                scan_local_tree_checked(&root_dir, &ignore, Some(&known_tracked_rels), true)?;
            let mut dirty_files: Vec<(String, Option<&TrackedItem>)> = Vec::new();
            let mut seen_dirty: HashSet<String> = HashSet::new();
            for l in scan_out.entries {
                if l.item_type != ItemType::File {
                    continue;
                }
                let full_path = root_dir.join(&l.rel_path);
                let base_opt = tracked_by_rel.get(l.rel_path.as_str()).copied();
                if is_snapshot_dirty_for_deselect(&full_path, l.size, Some(l.mtime_ns), base_opt)
                    && seen_dirty.insert(l.rel_path.clone())
                {
                    dirty_files.push((l.rel_path, base_opt));
                }
            }
            for col_rel in
                collect_case_collision_dirty_files(&root_dir, &ignore, &scan_out.case_collisions)?
            {
                if seen_dirty.insert(col_rel.clone()) {
                    let base_opt = tracked_by_rel.get(col_rel.as_str()).copied();
                    dirty_files.push((col_rel, base_opt));
                }
            }

            if !dirty_files.is_empty() {
                match dirty_policy {
                    DeselectDirtyPolicy::AbortIfDirty => {
                        return Err(ReconcileError::DirtyLocalEdits {
                            rel_path_prefix: root.name.clone(),
                            dirty_paths: dirty_files.into_iter().map(|(p, _)| p).collect(),
                        });
                    }
                    DeselectDirtyPolicy::UploadDirtyThenRemove => {
                        self.upload_dirty_files_before_deselect(
                            root,
                            &root_dir,
                            &tracked,
                            dirty_files,
                        )
                        .await?;
                    }
                    DeselectDirtyPolicy::DiscardLocalEdits => {}
                }
            }

            if let Ok(meta) = fs::symlink_metadata(&root_dir) {
                if !meta.file_type().is_symlink() && meta.is_dir() {
                    unlink_local_path(&root_dir)?;
                }
            }
        }

        if let Some(sr) = self.store.state_root_dir() {
            remove_detached_backup_marker(&sr, &root.root_marker_uuid);
        }
        Ok(self.store.deselect_sync_root(root.id)?)
    }

    pub(super) fn collect_nested_online_only_rel_prefixes(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
    ) -> Result<Vec<String>, ReconcileError> {
        let mut prefixes = Vec::new();
        let mut seen = HashSet::new();
        let all_roots = self.store.list_sync_roots()?;
        for child in nested_online_only_children(&all_roots, root) {
            if let Some(rel) = relative_subpath_str(root_dir, effective_sync_root_path(&child)) {
                let norm = normalize_rel_path(&rel);
                if !norm.is_empty() && seen.insert(norm.clone()) {
                    prefixes.push(norm);
                }
            }
        }
        if let Ok(mt) = MountTable::from_proc_mountinfo() {
            for mp in mt.virtual_fuse_mount_points() {
                if let Some(rel) = relative_subpath_str(root_dir, &mp) {
                    let norm = normalize_rel_path(&rel);
                    if !norm.is_empty() && seen.insert(norm.clone()) {
                        prefixes.push(norm);
                    }
                }
            }
        }
        Ok(prefixes)
    }

    /// Scans a disk-synced (`ActiveTwoWay` or `LowFreqClone`) root and returns any unsynced local
    /// file paths (non-`Synced` tracked items, modified tracked files, untracked non-ignored files,
    /// `rejected_uploads`, case-colliding files, `LeaveAlone` local items, or non-builtin ignored /
    /// symlink local files that dehydration would otherwise destroy). Active nested `OnlineOnly`
    /// carve-outs are skipped lexically without touching their FUSE mounts.
    pub fn find_dirty_local_paths_for_root(
        &self,
        root: &SyncRoot,
    ) -> Result<Vec<String>, ReconcileError> {
        self.find_dirty_local_paths_for_root_inner(root, true)
    }

    /// Pre-deselect dirty scan for an enclosing disk root (`deselect_sync_root(..., AbortIfDirty)`):
    /// skips active nested `OnlineOnly` mounts lexically while honoring `.boxignore` build rules.
    pub fn find_dirty_local_paths_for_deselect_root(
        &self,
        root: &SyncRoot,
    ) -> Result<Vec<String>, ReconcileError> {
        self.find_dirty_local_paths_for_root_inner(root, false)
    }

    pub(super) fn find_dirty_local_paths_for_root_inner(
        &self,
        root: &SyncRoot,
        protect_non_builtin_ignored: bool,
    ) -> Result<Vec<String>, ReconcileError> {
        let root_dir = effective_sync_root_path(root).to_path_buf();
        if !root_dir.is_dir() {
            return Ok(Vec::new());
        }
        self.verify_sync_root_marker(root, &root_dir)?;

        let nested_online_rels = self.collect_nested_online_only_rel_prefixes(root, &root_dir)?;
        let is_under_nested_online = |rel: &str| -> bool {
            nested_online_rels.iter().any(|p| {
                rel == p.as_str()
                    || rel
                        .strip_prefix(p.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
            })
        };

        let tracked = self.store.list_tracked_items_for_root(root.id)?;
        let tracked_by_rel: HashMap<&str, &TrackedItem> =
            tracked.iter().map(|t| (t.rel_path.as_str(), t)).collect();
        let known_tracked_rels: HashSet<String> =
            tracked.iter().map(|t| t.rel_path.clone()).collect();

        let mut dirty_paths: Vec<String> = Vec::new();
        let mut seen_dirty: HashSet<String> = HashSet::new();

        for t in &tracked {
            if t.sync_state != SyncState::Synced
                && !is_under_nested_online(&t.rel_path)
                && seen_dirty.insert(t.rel_path.clone())
            {
                dirty_paths.push(t.rel_path.clone());
            }
        }

        if protect_non_builtin_ignored {
            for rej in self.store.list_rejected_uploads_by_prefix(root.id, "")? {
                if !is_under_nested_online(&rej.rel_path) && seen_dirty.insert(rej.rel_path.clone())
                {
                    dirty_paths.push(rej.rel_path);
                }
            }
        }

        let mut exclusions = self.store.list_exclusion_rules(root.id)?;
        if protect_non_builtin_ignored {
            for ex in &exclusions {
                if ex.rule_type == ExclusionRuleType::RelPath {
                    let ex_norm = normalize_rel_path(&ex.pattern);
                    if !ex_norm.is_empty()
                        && !is_under_nested_online(&ex_norm)
                        && fs::symlink_metadata(root_dir.join(&ex_norm)).is_ok()
                        && seen_dirty.insert(ex_norm.clone())
                    {
                        dirty_paths.push(ex_norm);
                    }
                }
            }
        }
        // Always ensure active nested OnlineOnly carve-outs are excluded lexically during local scans.
        for nested in &nested_online_rels {
            exclusions.push(crate::db::ExclusionRule {
                id: 0,
                sync_root_id: root.id,
                rule_type: ExclusionRuleType::RelPath,
                pattern: nested.clone(),
                created_at: String::new(),
            });
        }

        let global_ignore = self.store.load_global_ignore_config()?;
        let ignore =
            IgnoreFilter::load_from_root_with_global(&root_dir, &global_ignore, &exclusions);
        let scan_out =
            scan_local_tree_checked(&root_dir, &ignore, Some(&known_tracked_rels), true)?;
        for l in scan_out.entries {
            if l.item_type != ItemType::File {
                continue;
            }
            let full_path = root_dir.join(&l.rel_path);
            let base_opt = tracked_by_rel.get(l.rel_path.as_str()).copied();
            if is_snapshot_dirty_for_deselect(&full_path, l.size, Some(l.mtime_ns), base_opt)
                && seen_dirty.insert(l.rel_path.clone())
            {
                dirty_paths.push(l.rel_path);
            }
        }
        for col_rel in
            collect_case_collision_dirty_files(&root_dir, &ignore, &scan_out.case_collisions)?
        {
            if seen_dirty.insert(col_rel.clone()) {
                dirty_paths.push(col_rel);
            }
        }
        if protect_non_builtin_ignored {
            let glob_exclusions: Vec<_> = exclusions
                .iter()
                .filter(|r| r.rule_type == ExclusionRuleType::Glob)
                .cloned()
                .collect();
            for ignored_rel in collect_non_builtin_ignored_local_paths(
                &root_dir,
                "",
                &nested_online_rels,
                &global_ignore,
                &glob_exclusions,
                true,
            )? {
                if seen_dirty.insert(ignored_rel.clone()) {
                    dirty_paths.push(ignored_rel);
                }
            }
        }

        dirty_paths.sort();
        Ok(dirty_paths)
    }

    /// Dehydrates a clean `ActiveTwoWay` or `LowFreqClone` sync root prior to mounting it as
    /// `OnlineOnly`: verifies `.openboxsync-root` and zero dirty local files, unlinks clean local
    /// files/folders directly from disk (preserving `.openboxsync-root`, `.boxsync-root`, and root
    /// `.boxignore`), and clears `tracked_items` + `transfer_sessions` with `PRAGMA incremental_vacuum`.
    pub fn dehydrate_clean_root_for_online_only(
        &self,
        root: &SyncRoot,
    ) -> Result<DeselectReport, ReconcileError> {
        if root.sync_mode == SyncMode::BackupUploadOnly {
            return Err(ReconcileError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot dehydrate read-only backup source directory to Online-Only",
            )));
        }
        let dirty_paths = self.find_dirty_local_paths_for_root(root)?;
        if !dirty_paths.is_empty() {
            return Err(ReconcileError::DirtyLocalEdits {
                rel_path_prefix: root.name.clone(),
                dirty_paths,
            });
        }

        let root_dir = effective_sync_root_path(root).to_path_buf();
        if root_dir.is_dir() {
            self.verify_sync_root_marker(root, &root_dir)?;
            for entry in fs::read_dir(&root_dir)? {
                let entry = entry?;
                let fname = entry.file_name();
                let fname_str = fname.to_string_lossy();
                if fname_str == crate::startup::ROOT_MARKER_FILENAME
                    || fname_str == crate::startup::LEGACY_ROOT_MARKER_FILENAME
                    || fname_str == BOXIGNORE_FILENAME
                {
                    continue;
                }
                unlink_local_path(&entry.path())?;
            }
        }

        Ok(self.store.clear_tracked_and_sessions_for_root(root.id)?)
    }

    /// Scans a subfolder (`rel_path_prefix`) inside an `ActiveTwoWay` or `LowFreqClone` root and
    /// returns any unsynced local file paths (non-`Synced` tracked items, modified tracked files,
    /// untracked non-ignored files, `rejected_uploads`, case-colliding newcomers, nested
    /// `LeaveAlone` `RelPath`-excluded local items, or non-builtin ignored/symlink files still
    /// present on disk). Active nested `OnlineOnly` carve-outs are skipped lexically without
    /// touching their FUSE mounts.
    pub fn find_dirty_local_paths_for_subtree(
        &self,
        root: &SyncRoot,
        rel_path_prefix: &str,
    ) -> Result<Vec<String>, ReconcileError> {
        self.find_dirty_local_paths_for_subtree_inner(root, rel_path_prefix, true)
    }

    /// Pre-deselect dirty scan for a subtree (`deselect_subtree(..., AbortIfDirty)`): skips active
    /// nested `OnlineOnly` mounts lexically (and returns empty if `rel_path_prefix` itself is an
    /// active `OnlineOnly` mount) while honoring `.boxignore` build rules.
    pub fn find_dirty_local_paths_for_deselect_subtree(
        &self,
        root: &SyncRoot,
        rel_path_prefix: &str,
    ) -> Result<Vec<String>, ReconcileError> {
        self.find_dirty_local_paths_for_subtree_inner(root, rel_path_prefix, false)
    }

    pub(super) fn find_dirty_local_paths_for_subtree_inner(
        &self,
        root: &SyncRoot,
        rel_path_prefix: &str,
        protect_non_builtin_ignored: bool,
    ) -> Result<Vec<String>, ReconcileError> {
        let trimmed = normalize_rel_path(rel_path_prefix);
        if trimmed.is_empty() {
            return Err(ReconcileError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "subtree prefix cannot be empty",
            )));
        }
        let root_dir = effective_sync_root_path(root).to_path_buf();
        if !root_dir.is_dir() {
            return Ok(Vec::new());
        }
        self.verify_sync_root_marker(root, &root_dir)?;

        let nested_online_rels = self.collect_nested_online_only_rel_prefixes(root, &root_dir)?;
        let is_under_nested_online = |rel: &str| -> bool {
            nested_online_rels.iter().any(|p| {
                rel == p.as_str()
                    || rel
                        .strip_prefix(p.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
            })
        };
        // Never issue synchronous VFS calls into an active OnlineOnly FUSE mountpoint itself.
        if is_under_nested_online(&trimmed) {
            return Ok(Vec::new());
        }

        let tracked = self
            .store
            .list_tracked_items_under_prefix(root.id, &trimmed)?;
        let tracked_by_rel: HashMap<&str, &TrackedItem> =
            tracked.iter().map(|t| (t.rel_path.as_str(), t)).collect();
        let mut known_tracked_rels: HashSet<String> =
            tracked.iter().map(|t| t.rel_path.clone()).collect();
        let parent_rel = parent_rel_of(&trimmed);
        let parent_box_id = if parent_rel.is_empty() {
            Some(root.box_folder_id.clone())
        } else {
            self.store
                .get_tracked_item_by_rel_path(root.id, parent_rel)?
                .map(|t| t.box_id)
        };
        if let Some(pid) = parent_box_id {
            for sib in self
                .store
                .list_direct_tracked_children(root.id, &pid, parent_rel)?
            {
                known_tracked_rels.insert(sib.rel_path);
            }
        }

        let mut dirty_paths: Vec<String> = Vec::new();
        let mut seen_dirty: HashSet<String> = HashSet::new();

        for t in &tracked {
            if t.sync_state != SyncState::Synced
                && !is_under_nested_online(&t.rel_path)
                && seen_dirty.insert(t.rel_path.clone())
            {
                dirty_paths.push(t.rel_path.clone());
            }
        }

        if protect_non_builtin_ignored {
            for rej in self
                .store
                .list_rejected_uploads_by_prefix(root.id, &trimmed)?
            {
                if !is_under_nested_online(&rej.rel_path) && seen_dirty.insert(rej.rel_path.clone())
                {
                    dirty_paths.push(rej.rel_path);
                }
            }
        }

        let all_exclusions = self.store.list_exclusion_rules(root.id)?;
        // Any user `LeaveAlone` / `RelPath`-excluded local file strictly inside `trimmed` that
        // still exists on disk (and is NOT an active nested OnlineOnly FUSE mountpoint!) is NOT
        // synced to Box and would be destroyed by dehydration.
        if protect_non_builtin_ignored {
            for ex in &all_exclusions {
                if ex.rule_type == ExclusionRuleType::RelPath {
                    let ex_norm = normalize_rel_path(&ex.pattern);
                    if !is_under_nested_online(&ex_norm)
                        && ex_norm
                            .strip_prefix(&trimmed)
                            .is_some_and(|rest| rest.starts_with('/'))
                        && fs::symlink_metadata(root_dir.join(&ex_norm)).is_ok()
                        && seen_dirty.insert(ex_norm.clone())
                    {
                        dirty_paths.push(ex_norm);
                    }
                }
            }
        }

        let target_path = root_dir.join(&trimmed);
        if let Ok(meta) = fs::symlink_metadata(&target_path) {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                let mut exclusions: Vec<_> = all_exclusions
                    .into_iter()
                    .filter(|r| {
                        !(r.rule_type == ExclusionRuleType::RelPath
                            && normalize_rel_path(&r.pattern) == trimmed)
                    })
                    .collect();
                for nested in &nested_online_rels {
                    exclusions.push(crate::db::ExclusionRule {
                        id: 0,
                        sync_root_id: root.id,
                        rule_type: ExclusionRuleType::RelPath,
                        pattern: nested.clone(),
                        created_at: String::new(),
                    });
                }
                let global_ignore = self.store.load_global_ignore_config()?;
                let ignore = IgnoreFilter::load_from_root_with_global(
                    &root_dir,
                    &global_ignore,
                    &exclusions,
                );
                let scan_out = scan_local_subtree_checked(
                    &root_dir,
                    &trimmed,
                    &ignore,
                    Some(&known_tracked_rels),
                    true,
                )?;
                for l in scan_out.entries {
                    if l.item_type != ItemType::File {
                        continue;
                    }
                    let full_path = root_dir.join(&l.rel_path);
                    let base_opt = tracked_by_rel.get(l.rel_path.as_str()).copied();
                    if is_snapshot_dirty_for_deselect(
                        &full_path,
                        l.size,
                        Some(l.mtime_ns),
                        base_opt,
                    ) && seen_dirty.insert(l.rel_path.clone())
                    {
                        dirty_paths.push(l.rel_path);
                    }
                }
                for col_rel in collect_case_collision_dirty_files(
                    &root_dir,
                    &ignore,
                    &scan_out.case_collisions,
                )? {
                    if seen_dirty.insert(col_rel.clone()) {
                        dirty_paths.push(col_rel);
                    }
                }
                if protect_non_builtin_ignored {
                    let glob_exclusions: Vec<_> = exclusions
                        .iter()
                        .filter(|r| r.rule_type == ExclusionRuleType::Glob)
                        .cloned()
                        .collect();
                    for ignored_rel in collect_non_builtin_ignored_local_paths(
                        &root_dir,
                        &trimmed,
                        &nested_online_rels,
                        &global_ignore,
                        &glob_exclusions,
                        false,
                    )? {
                        if seen_dirty.insert(ignored_rel.clone()) {
                            dirty_paths.push(ignored_rel);
                        }
                    }
                }
            }
        }

        dirty_paths.sort();
        Ok(dirty_paths)
    }

    /// Dehydrates a clean subfolder (`rel_path_prefix`) inside an `ActiveTwoWay` or `LowFreqClone`
    /// parent root prior to mounting a carved-out nested `OnlineOnly` FUSE root at that path:
    /// 1. Re-verifies `.openboxsync-root` and zero dirty local files in `rel_path_prefix`.
    /// 2. Directly unlinks all clean local files/subdirectories inside `root_dir/rel_path_prefix`
    ///    (never Trash, never touching Box, never crossing FUSE mounts), keeping the empty
    ///    directory itself as mountpoint.
    /// 3. Removes `tracked_items`, `transfer_sessions`, and `rejected_uploads` under `rel_path_prefix`
    ///    and reclaims SQLite pages via `PRAGMA incremental_vacuum`.
    pub fn dehydrate_clean_subtree_for_online_only(
        &self,
        root: &SyncRoot,
        rel_path_prefix: &str,
    ) -> Result<DeselectReport, ReconcileError> {
        let trimmed = normalize_rel_path(rel_path_prefix);
        let dirty_paths = self.find_dirty_local_paths_for_subtree(root, &trimmed)?;
        if !dirty_paths.is_empty() {
            return Err(ReconcileError::DirtyLocalEdits {
                rel_path_prefix: trimmed,
                dirty_paths,
            });
        }

        self.dehydrate_verified_clean_subtree_for_online_only(root, &trimmed)
    }

    /// Dehydrates a subtree that the caller has ALREADY verified clean under `sync_lock`
    /// (avoiding a redundant second full-subtree disk scan while still verifying the root marker
    /// and mount-safe unlinking).
    pub fn dehydrate_verified_clean_subtree_for_online_only(
        &self,
        root: &SyncRoot,
        rel_path_prefix: &str,
    ) -> Result<DeselectReport, ReconcileError> {
        if root.sync_mode == SyncMode::BackupUploadOnly {
            return Err(ReconcileError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot dehydrate subfolder inside read-only backup source directory",
            )));
        }
        let trimmed = normalize_rel_path(rel_path_prefix);
        let root_dir = effective_sync_root_path(root).to_path_buf();
        self.verify_sync_root_marker(root, &root_dir)?;
        let target_dir = root_dir.join(&trimmed);
        if target_dir.is_dir() {
            for entry in fs::read_dir(&target_dir)? {
                let entry = entry?;
                unlink_local_path(&entry.path())?;
            }
        } else {
            fs::create_dir_all(&target_dir)?;
        }

        Ok(self.store.deselect_subtree(root.id, &trimmed)?)
    }

    pub(super) async fn upload_dirty_files_before_deselect(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        tracked: &[TrackedItem],
        dirty_files: Vec<(String, Option<&TrackedItem>)>,
    ) -> Result<(), ReconcileError> {
        let trust_inodes = self.root_supports_posix_inodes(root_dir);
        let mut folder_id_map: HashMap<String, String> = HashMap::new();
        for item in tracked {
            if item.item_type == ItemType::Folder {
                folder_id_map.insert(item.rel_path.clone(), item.box_id.clone());
            }
        }
        for (rel, base_opt) in dirty_files {
            let parent_id = ensure_remote_parents_exist(
                &self.client,
                &self.store,
                root.id,
                &root.box_folder_id,
                root_dir,
                &rel,
                trust_inodes,
                &mut folder_id_map,
            )
            .await?;
            let full_path = root_dir.join(&rel);
            let mtime_rfc = local_mtime_rfc3339(&full_path);
            upload_file_smart(
                &self.client,
                &self.store,
                &UploadRequest {
                    sync_root_id: root.id,
                    rel_path: &rel,
                    parent_folder_id: &parent_id,
                    existing_file_id: base_opt.map(|b| b.box_id.as_str()),
                    if_match_etag: base_opt.and_then(|b| b.etag.as_deref()),
                    local_path: &full_path,
                    content_modified_at: mtime_rfc.as_deref(),
                },
                &self.transfer_config,
            )
            .await?;
        }
        Ok(())
    }

    pub(super) fn verify_sync_root_marker(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
    ) -> Result<(), ReconcileError> {
        let state_root = self.store.state_root_dir();
        verify_root_marker_for_sync_root(root, root_dir, state_root.as_deref())
    }
}

pub(super) fn transform_actions_for_backup_upload_only(
    root_dir: &Path,
    trust_inodes: bool,
    actions: Vec<SyncAction>,
) -> Vec<SyncAction> {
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
                let local_path = root_dir.join(&from_rel_path);
                if let Ok(snap) =
                    snapshot_single_local_with_inodes(&local_path, &from_rel_path, trust_inodes)
                {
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
                let local_path = root_dir.join(&remote.rel_path);
                if let Ok(snap) =
                    snapshot_single_local_with_inodes(&local_path, &remote.rel_path, trust_inodes)
                {
                    if snap.item_type == ItemType::File {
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
            | SyncAction::FlagLargeConflict {
                box_id,
                rel_path,
                remote,
                ..
            } => {
                let local_path = root_dir.join(&rel_path);
                if let Ok(snap) =
                    snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                {
                    if snap.item_type == ItemType::File {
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
                let local_path = root_dir.join(&rel_path);
                if let Ok(snap) =
                    snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                {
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

pub(super) enum TransferOutcomeKind {
    Uploaded,
    UploadedBatched {
        tracked: Box<TrackedItem>,
        activity: Box<NewActivityEntry>,
        clear_rejected_rel: Option<String>,
    },
    Downloaded,
    SmallConflictResolved {
        uploaded_copy: bool,
    },
    LargeConflictFlagged,
    ReadOnlyPreserved,
    UploadRejected,
    AdoptedExisting,
    SkippedTransientLocal,
    YieldedSplitBackup,
}

pub(super) fn snapshot_from_upload_outcome(
    up: &UploadOutcome,
    fallback: &LocalSnapshotEntry,
    trust_inodes: bool,
) -> LocalSnapshotEntry {
    LocalSnapshotEntry {
        rel_path: fallback.rel_path.clone(),
        name: fallback.name.clone(),
        item_type: ItemType::File,
        size: up.source_size,
        mtime_ns: up.source_mtime_ns.unwrap_or(fallback.mtime_ns),
        dev: if trust_inodes { up.source_dev } else { None },
        ino: if trust_inodes { up.source_ino } else { None },
        sha1: Some(up.file_sha1_hex.clone()),
    }
}

pub(super) fn log_skipped_transient_upload_error(
    store: &StateStore,
    root_id: i64,
    rel_path: &str,
    err: &TransferError,
) {
    let (level, reason_desc) = match err {
        TransferError::LocalFileChangedDuringTransfer { .. } => (
            ActivityLevel::Warn,
            "modified while uploading; will retry on next scan",
        ),
        TransferError::Io(io_err) => match io_err.kind() {
            io::ErrorKind::NotFound => (
                ActivityLevel::Info,
                "removed or moved before upload started",
            ),
            io::ErrorKind::PermissionDenied => (
                ActivityLevel::Warn,
                "unreadable due to local file permissions",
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
    if is_changing_live_file {
        let _ = store.record_live_file_skip_pass(root_id, rel_path, Utc::now());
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

pub(super) fn notify_local_write_hook(
    hook: Option<&LocalWriteHook>,
    root_id: i64,
    rel_path: &str,
    duration: Duration,
) {
    if let Some(cb) = hook {
        cb(root_id, Some(rel_path), duration);
    }
}

/// Orders `SyncAction::RemoteMoveRename` actions so ancestor folders always precede descendants
/// and moves vacating an occupied path (`mv B C`) precede moves entering that path (`mv A B`).
pub(super) fn order_remote_moves(remote_moves: &mut [SyncAction]) {
    remote_moves.sort_by(|a, b| match (a, b) {
        (
            SyncAction::RemoteMoveRename {
                to_rel_path: ta,
                from_rel_path: fa,
                item_type: ia,
                ..
            },
            SyncAction::RemoteMoveRename {
                to_rel_path: tb,
                from_rel_path: fb,
                item_type: ib,
                ..
            },
        ) => path_depth(ta)
            .cmp(&path_depth(tb))
            .then_with(|| matches!(ia, ItemType::File).cmp(&matches!(ib, ItemType::File)))
            .then_with(|| fa.cmp(fb)),
        _ => std::cmp::Ordering::Equal,
    });

    // Resolve non-cyclic vacancy chains at the same depth (e.g., `B -> C` before `A -> B`).
    let len = remote_moves.len();
    if len <= 1 || len > 512 {
        return;
    }
    for _pass in 0..4 {
        let mut swapped_any = false;
        for i in 0..len {
            let (Some(i_to), Some(i_depth)) = (
                match &remote_moves[i] {
                    SyncAction::RemoteMoveRename { to_rel_path, .. } => Some(to_rel_path.clone()),
                    _ => None,
                },
                match &remote_moves[i] {
                    SyncAction::RemoteMoveRename { to_rel_path, .. } => {
                        Some(path_depth(to_rel_path))
                    }
                    _ => None,
                },
            ) else {
                continue;
            };
            for j in (i + 1)..len {
                let (j_from, j_to, j_depth) = match &remote_moves[j] {
                    SyncAction::RemoteMoveRename {
                        from_rel_path,
                        to_rel_path,
                        ..
                    } => (from_rel_path, to_rel_path, path_depth(to_rel_path)),
                    _ => continue,
                };
                if j_depth != i_depth {
                    break;
                }
                let j_vacates_i_target = i_to == *j_from || is_strict_descendant_of(&i_to, j_from);
                let cycle = *j_to == i_to || is_strict_descendant_of(j_to, &i_to);
                if j_vacates_i_target && !cycle {
                    remote_moves.swap(i, j);
                    swapped_any = true;
                    break;
                }
            }
        }
        if !swapped_any {
            break;
        }
    }
}

fn format_forbidden_upload_reason(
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

async fn has_local_sibling_ci_async(parent_dir: &Path, target_name: &str) -> bool {
    let dir_os = to_os_fs_path(parent_dir);
    let target_owned = target_name.to_string();
    tokio::task::spawn_blocking(move || {
        let Ok(entries) = fs::read_dir(&dir_os) else {
            return false;
        };
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.eq_ignore_ascii_case(&target_owned))
            {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false)
}

fn split_backup_error_to_reconcile_error(err: SplitBackupError) -> ReconcileError {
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

enum SplitReplaceTarget<'a> {
    None,
    ExistingSplitFolder {
        old_box_id: &'a str,
    },
    OldNormalFile {
        old_box_id: &'a str,
        old_etag: Option<&'a str>,
    },
}

#[allow(clippy::too_many_arguments)]
async fn run_split_backup_upload_action(
    client: &BoxApiClient,
    store: &Arc<StateStore>,
    transfer_cfg: &TransferConfig,
    root_id: i64,
    parent_id: &str,
    local: &LocalSnapshotEntry,
    local_path: &Path,
    mtime_rfc: Option<&str>,
    existing_rejected_file_rels: &HashSet<String>,
    trust_inodes: bool,
    oversized_policy: OversizedFilePolicy,
    effective_max_upload_size: Option<u64>,
    cancel: Option<&CancelSignal>,
    yield_probe: Option<&BackupYieldProbe>,
    replace_target: SplitReplaceTarget<'_>,
) -> Result<TransferOutcomeKind, ReconcileError> {
    let rel_path = local.rel_path.as_str();
    let req = SplitBackupUploadRequest {
        sync_root_id: root_id,
        rel_path,
        parent_folder_id: parent_id,
        effective_box_name: &local.name,
        original_name: &local.name,
        local_path,
        trust_inodes,
        policy: oversized_policy,
        effective_max_upload_size,
        content_modified_at: mtime_rfc,
        cancel,
        yield_probe,
    };

    match Box::pin(upload_split_backup(client, store, &req, transfer_cfg)).await {
        Ok(SplitBackupUploadOutcome::Committed {
            tracked,
            activity,
            split_folder_box_id,
            ..
        }) => {
            match replace_target {
                SplitReplaceTarget::None => {}
                SplitReplaceTarget::ExistingSplitFolder { old_box_id } => {
                    if split_folder_box_id != old_box_id {
                        let _ = store.delete_tracked_item(old_box_id)?;
                    }
                }
                SplitReplaceTarget::OldNormalFile {
                    old_box_id,
                    old_etag,
                } => {
                    let del_res = match client.delete_file(old_box_id, old_etag).await {
                        Err(BoxApiError::PreconditionFailed { .. }) => {
                            client.delete_file(old_box_id, None).await
                        }
                        other => other,
                    };
                    match del_res {
                        Ok(()) | Err(BoxApiError::NotFound(_)) => {}
                        Err(BoxApiError::Forbidden { message, .. }) => {
                            tracing::warn!(
                                root_id,
                                rel_path,
                                old_box_id,
                                message = %message,
                                "committed split backup replacement, but Box refused to trash previous normal file (HTTP 403)"
                            );
                        }
                        Err(err) => return Err(ReconcileError::Api(err)),
                    }
                    let _ = store.delete_tracked_item(old_box_id)?;
                }
            }
            let clear_rejected_rel = existing_rejected_file_rels
                .contains(rel_path)
                .then(|| rel_path.to_string());
            Ok(TransferOutcomeKind::UploadedBatched {
                tracked,
                activity,
                clear_rejected_rel,
            })
        }
        Ok(SplitBackupUploadOutcome::YieldedBetweenParts { .. }) => {
            Ok(TransferOutcomeKind::YieldedSplitBackup)
        }
        Ok(SplitBackupUploadOutcome::NameConflict { message }) => {
            let snap = snapshot_single_local_with_inodes(local_path, rel_path, trust_inodes)
                .unwrap_or_else(|_| local.clone());
            record_upload_rejection(
                store,
                root_id,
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
            let snap = snapshot_single_local_with_inodes(local_path, rel_path, trust_inodes)
                .unwrap_or_else(|_| local.clone());
            let warn_msg = format!(
                "Cannot split-upload '{rel_path}' ({} bytes): exceeds Box single-file upload limit even after splitting (HTTP {status}: {message}). Local file kept untouched.",
                snap.size
            );
            record_upload_rejection(
                store,
                root_id,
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
            let snap = snapshot_single_local_with_inodes(local_path, rel_path, trust_inodes)
                .unwrap_or_else(|_| local.clone());
            let warn_msg = format!(
                "Cannot split-upload '{rel_path}' ({} bytes): {message}. Local file kept untouched.",
                snap.size
            );
            record_upload_rejection(
                store,
                root_id,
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
            let snap = snapshot_single_local_with_inodes(local_path, rel_path, trust_inodes)
                .unwrap_or_else(|_| local.clone());
            let warn_msg = format!(
                "Cannot split-upload '{rel_path}': Box account storage quota is full (HTTP {status}: {message}). Local file kept untouched."
            );
            record_upload_rejection(
                store,
                root_id,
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
            let snap = snapshot_single_local_with_inodes(local_path, rel_path, trust_inodes)
                .unwrap_or_else(|_| local.clone());
            let detail = format_forbidden_upload_reason(
                code.as_deref(),
                &message,
                "Box folder is read-only",
            );
            let warn_msg =
                format!("Cannot split-upload '{rel_path}': {detail}. Local file kept untouched.");
            record_upload_rejection(
                store,
                root_id,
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
            let snap = snapshot_single_local_with_inodes(local_path, rel_path, trust_inodes)
                .unwrap_or_else(|_| local.clone());
            let warn_msg = format!(
                "Cannot split-upload '{rel_path}': Box rejected the folder or file name (HTTP 400 {code}: {message}). Rename the local file to sync."
            );
            record_upload_rejection(
                store,
                root_id,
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
            log_skipped_transient_upload_error(store, root_id, rel_path, t);
            Ok(TransferOutcomeKind::SkippedTransientLocal)
        }
        Err(ref err) if err.is_skippable_local_source_error() => {
            let msg =
                format!("Skipped split-uploading '{rel_path}': transient local file error ({err})");
            tracing::warn!(root_id, rel_path, error = %err, "{msg}");
            let _ = store.log_activity(&NewActivityEntry {
                level: ActivityLevel::Warn,
                category: "upload_skipped_local".to_string(),
                sync_root_id: Some(root_id),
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

#[allow(clippy::too_many_arguments)]
pub(super) async fn execute_single_transfer_action(
    client: &BoxApiClient,
    store: &Arc<StateStore>,
    transfer_cfg: &TransferConfig,
    policy: &ReconcilePolicy,
    root_id: i64,
    sync_mode: SyncMode,
    root_box_folder_id: &str,
    root_dir: &Path,
    folder_id_map: &HashMap<String, String>,
    existing_rejected_file_rels: &HashSet<String>,
    trust_inodes: bool,
    local_write_hook: Option<&LocalWriteHook>,
    oversized_policy: OversizedFilePolicy,
    cancel: Option<&CancelSignal>,
    yield_probe: Option<&BackupYieldProbe>,
    action: SyncAction,
) -> Result<TransferOutcomeKind, ReconcileError> {
    match action {
        SyncAction::UploadNewFile { local } => {
            let local = *local;
            let rel_path = local.rel_path.clone();
            let Some(parent_id) = resolve_transfer_parent_or_skip_vanished(
                store,
                root_id,
                root_box_folder_id,
                root_dir,
                folder_id_map,
                &rel_path,
            )?
            else {
                return Ok(TransferOutcomeKind::SkippedTransientLocal);
            };
            let local_path = rel_path_to_local_path(root_dir, &rel_path);
            let mtime_rfc = format_mtime_ns_rfc3339(local.mtime_ns);
            if sync_mode == SyncMode::BackupUploadOnly
                && oversized_policy.is_split()
                && client
                    .cached_max_upload_size_bytes()
                    .is_some_and(|cap| local.size > cap)
            {
                return Box::pin(run_split_backup_upload_action(
                    client,
                    store,
                    transfer_cfg,
                    root_id,
                    &parent_id,
                    &local,
                    &local_path,
                    mtime_rfc.as_deref(),
                    existing_rejected_file_rels,
                    trust_inodes,
                    oversized_policy,
                    client.cached_max_upload_size_bytes(),
                    cancel,
                    yield_probe,
                    SplitReplaceTarget::None,
                ))
                .await;
            }
            let res = upload_file_smart_with_activity_mode(
                client,
                store,
                Some(store),
                &UploadRequest {
                    sync_root_id: root_id,
                    rel_path: &rel_path,
                    parent_folder_id: &parent_id,
                    existing_file_id: None,
                    if_match_etag: None,
                    local_path: &local_path,
                    content_modified_at: mtime_rfc.as_deref(),
                },
                transfer_cfg,
                false,
            )
            .await;

            match res {
                Ok((up, activity)) => {
                    if sync_mode == SyncMode::BackupUploadOnly
                        && store.has_split_backups_for_root(root_id).unwrap_or(false)
                    {
                        if let Ok(Some(stale_split)) =
                            store.get_split_backup_by_rel_path(root_id, &rel_path)
                        {
                            if stale_split.split_folder_box_id != up.entry.id {
                                let _ = client
                                    .delete_folder(&stale_split.split_folder_box_id, true, None)
                                    .await;
                                let _ = store.delete_split_backup_by_rel_path(root_id, &rel_path);
                            }
                        }
                    }
                    let uploaded_snap = snapshot_from_upload_outcome(&up, &local, trust_inodes);
                    let tracked = tracked_from_box_entry(
                        root_id,
                        &up.entry,
                        &rel_path,
                        Some(&uploaded_snap),
                        Some(up.file_sha1_hex),
                        Some(&parent_id),
                    );
                    let clear_rejected_rel = existing_rejected_file_rels
                        .contains(&rel_path)
                        .then_some(rel_path);
                    Ok(TransferOutcomeKind::UploadedBatched {
                        tracked: Box::new(tracked),
                        activity: Box::new(activity),
                        clear_rejected_rel,
                    })
                }
                Err(TransferError::Api(BoxApiError::Forbidden { code, message, .. })) => {
                    let snap =
                        snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                            .unwrap_or(local);
                    let detail = format_forbidden_upload_reason(
                        code.as_deref(),
                        &message,
                        "Box folder is read-only",
                    );
                    let warn_msg =
                        format!("Cannot upload '{rel_path}': {detail}. Local file kept untouched.");
                    record_upload_rejection(
                        store,
                        root_id,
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
                    status,
                    message,
                    ..
                })) => {
                    if sync_mode == SyncMode::BackupUploadOnly && oversized_policy.is_split() {
                        let reactive_cap = client
                            .cached_max_upload_size_bytes()
                            .unwrap_or(local.size)
                            .min(local.size.saturating_sub(1).max(1));
                        return Box::pin(run_split_backup_upload_action(
                            client,
                            store,
                            transfer_cfg,
                            root_id,
                            &parent_id,
                            &local,
                            &local_path,
                            mtime_rfc.as_deref(),
                            existing_rejected_file_rels,
                            trust_inodes,
                            oversized_policy,
                            Some(reactive_cap),
                            cancel,
                            yield_probe,
                            SplitReplaceTarget::None,
                        ))
                        .await;
                    }
                    let snap =
                        snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                            .unwrap_or(local);
                    let warn_msg = format!(
                        "Cannot upload '{rel_path}' ({} bytes): exceeds Box account file size limit (HTTP {status}: {message}). Local file kept untouched.",
                        snap.size
                    );
                    record_upload_rejection(
                        store,
                        root_id,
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
                    status,
                    message,
                    ..
                })) => {
                    let snap =
                        snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                            .unwrap_or(local);
                    let warn_msg = format!(
                        "Cannot upload '{rel_path}': Box account storage quota is full (HTTP {status}: {message}). Local file kept untouched."
                    );
                    record_upload_rejection(
                        store,
                        root_id,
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
                        Some(client.get_file_info(&conflict_file.id).await?)
                    } else if conflicts.is_empty() {
                        if let Ok(items) = client.list_all_folder_items(&parent_id).await {
                            let mut exact_file = None;
                            for entry in items {
                                let is_active =
                                    entry.item_status.as_deref().is_none_or(|s| s == "active");
                                if !is_active {
                                    continue;
                                }
                                if entry.item_type == "file" && entry.name == local.name {
                                    exact_file = Some(entry);
                                    break;
                                }
                                if listed_sibling_collision.is_none()
                                    && entry.name.eq_ignore_ascii_case(&local.name)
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
                        if remote_entry.name == local.name {
                            let remote_size = remote_entry.size.unwrap_or(0);
                            let same_content = remote_size == local.size
                                && match remote_entry.sha1.as_deref() {
                                    Some(r_sha) => compute_sha1_hex_sync(&local_path)
                                        .ok()
                                        .is_some_and(|l_sha| l_sha.eq_ignore_ascii_case(r_sha)),
                                    None => false,
                                };
                            if same_content {
                                let _ = store.delete_rejected_upload(root_id, &rel_path);
                                let fresh_local = snapshot_single_local_with_inodes(
                                    &local_path,
                                    &rel_path,
                                    trust_inodes,
                                )
                                .unwrap_or(local);
                                store.upsert_tracked_item(&tracked_from_box_entry(
                                    root_id,
                                    &remote_entry,
                                    &rel_path,
                                    Some(&fresh_local),
                                    remote_entry.sha1.clone(),
                                    Some(&parent_id),
                                ))?;
                                return Ok(TransferOutcomeKind::AdoptedExisting);
                            }

                            if sync_mode == SyncMode::BackupUploadOnly {
                                let retry_res = upload_file_smart(
                                    client,
                                    store,
                                    &UploadRequest {
                                        sync_root_id: root_id,
                                        rel_path: &rel_path,
                                        parent_folder_id: &parent_id,
                                        existing_file_id: Some(&remote_entry.id),
                                        if_match_etag: remote_entry.etag.as_deref(),
                                        local_path: &local_path,
                                        content_modified_at: mtime_rfc.as_deref(),
                                    },
                                    transfer_cfg,
                                )
                                .await;
                                return match retry_res {
                                    Ok(up) => {
                                        let _ = store.delete_rejected_upload(root_id, &rel_path);
                                        let uploaded_snap =
                                            snapshot_from_upload_outcome(&up, &local, trust_inodes);
                                        store.upsert_tracked_item(&tracked_from_box_entry(
                                            root_id,
                                            &up.entry,
                                            &rel_path,
                                            Some(&uploaded_snap),
                                            Some(up.file_sha1_hex),
                                            Some(&parent_id),
                                        ))?;
                                        Ok(TransferOutcomeKind::Uploaded)
                                    }
                                    Err(TransferError::Api(BoxApiError::Forbidden {
                                        message,
                                        ..
                                    })) => {
                                        let snap = snapshot_single_local_with_inodes(
                                            &local_path,
                                            &rel_path,
                                            trust_inodes,
                                        )
                                        .unwrap_or(local);
                                        let warn_msg = format!(
                                            "Cannot upload new version of '{rel_path}': Box file is read-only (HTTP 403: {message}). Local backup file kept untouched."
                                        );
                                        record_upload_rejection(
                                            store,
                                            root_id,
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
                                    Err(TransferError::Api(
                                        BoxApiError::FileSizeLimitExceeded { .. },
                                    )) if oversized_policy.is_split() => {
                                        let reactive_cap = client
                                            .cached_max_upload_size_bytes()
                                            .unwrap_or(local.size)
                                            .min(local.size.saturating_sub(1).max(1));
                                        Box::pin(run_split_backup_upload_action(
                                            client,
                                            store,
                                            transfer_cfg,
                                            root_id,
                                            &parent_id,
                                            &local,
                                            &local_path,
                                            mtime_rfc.as_deref(),
                                            existing_rejected_file_rels,
                                            trust_inodes,
                                            oversized_policy,
                                            Some(reactive_cap),
                                            cancel,
                                            yield_probe,
                                            SplitReplaceTarget::OldNormalFile {
                                                old_box_id: &remote_entry.id,
                                                old_etag: remote_entry.etag.as_deref(),
                                            },
                                        ))
                                        .await
                                    }
                                    Err(ref err) if err.is_skippable_local_source_error() => {
                                        log_skipped_transient_upload_error(
                                            store, root_id, &rel_path, err,
                                        );
                                        Ok(TransferOutcomeKind::SkippedTransientLocal)
                                    }
                                    Err(err) => Err(ReconcileError::Transfer(err)),
                                };
                            }

                            let max_size = local.size.max(remote_size);
                            if max_size >= policy.large_conflict_threshold_bytes {
                                let item = TrackedItem {
                                    box_id: remote_entry.id.clone(),
                                    sync_root_id: root_id,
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
                                    remote_modified_at: remote_entry
                                        .effective_modified_at()
                                        .map(str::to_string),
                                    local_mtime_ns: Some(local.mtime_ns),
                                    local_dev: local.dev,
                                    local_ino: local.ino,
                                    sync_state: SyncState::ConflictPendingUser,
                                    last_synced_at: None,
                                    updated_at: format_utc(Utc::now()),
                                };
                                store.upsert_tracked_item(&item)?;
                                return Ok(TransferOutcomeKind::LargeConflictFlagged);
                            }

                            let conflict_rel = format_conflict_rel_path(
                                &rel_path,
                                policy.effective_date(),
                                &policy.hostname,
                            );
                            let remote_snap = remote_snapshot_from_entry(
                                &remote_entry,
                                &rel_path,
                                remote_size,
                                remote_entry.sha1.clone(),
                            );
                            let uploaded_copy = resolve_small_conflict_transfer(
                                client,
                                store,
                                transfer_cfg,
                                policy,
                                root_id,
                                root_box_folder_id,
                                root_dir,
                                folder_id_map,
                                trust_inodes,
                                local_write_hook,
                                &rel_path,
                                &conflict_rel,
                                &remote_snap,
                            )
                            .await?;
                            return Ok(TransferOutcomeKind::SmallConflictResolved {
                                uploaded_copy,
                            });
                        }
                    }

                    if !explicit_name_conflict && listed_sibling_collision.is_none() {
                        tracing::warn!(
                            root_id,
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
                        snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                            .unwrap_or(local);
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
                        store,
                        root_id,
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
                Err(TransferError::Api(BoxApiError::Api {
                    status: 400,
                    code: Some(ref code),
                    ref message,
                    ..
                })) if matches!(code.as_str(), "item_name_too_long" | "item_name_invalid") => {
                    let snap =
                        snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                            .unwrap_or(local);
                    let warn_msg = format!(
                        "Cannot upload '{rel_path}': Box rejected the file name (HTTP 400 {code}: {message}). Rename the local file to sync."
                    );
                    record_upload_rejection(
                        store,
                        root_id,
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
                Err(ref err) if err.is_skippable_local_source_error() => {
                    log_skipped_transient_upload_error(store, root_id, &rel_path, err);
                    Ok(TransferOutcomeKind::SkippedTransientLocal)
                }
                Err(err) => Err(ReconcileError::Transfer(err)),
            }
        }
        SyncAction::UploadFileVersion {
            box_id,
            etag,
            local,
        } => {
            let local = *local;
            let rel_path = local.rel_path.clone();
            let Some(parent_id) = resolve_transfer_parent_or_skip_vanished(
                store,
                root_id,
                root_box_folder_id,
                root_dir,
                folder_id_map,
                &rel_path,
            )?
            else {
                return Ok(TransferOutcomeKind::SkippedTransientLocal);
            };
            let local_path = rel_path_to_local_path(root_dir, &rel_path);
            let mtime_rfc = format_mtime_ns_rfc3339(local.mtime_ns);
            let existing_split = if sync_mode == SyncMode::BackupUploadOnly
                && store.has_split_backups_for_root(root_id).unwrap_or(false)
            {
                store.get_split_backup_by_folder_id(&box_id)?
            } else {
                None
            };

            // Subcase A: editing a previously split-backed-up file.
            if existing_split.is_some() {
                if client
                    .cached_max_upload_size_bytes()
                    .is_none_or(|cap| local.size <= cap)
                {
                    let normal_res = upload_file_smart_with_activity_mode(
                        client,
                        store,
                        Some(store),
                        &UploadRequest {
                            sync_root_id: root_id,
                            rel_path: &rel_path,
                            parent_folder_id: &parent_id,
                            existing_file_id: None,
                            if_match_etag: None,
                            local_path: &local_path,
                            content_modified_at: mtime_rfc.as_deref(),
                        },
                        transfer_cfg,
                        false,
                    )
                    .await;
                    return match normal_res {
                        Ok((up, activity)) => {
                            match client.delete_folder(&box_id, true, None).await {
                                Ok(()) | Err(BoxApiError::NotFound(_)) => {}
                                Err(BoxApiError::Forbidden { message, .. }) => {
                                    tracing::warn!(
                                        root_id,
                                        rel_path = %rel_path,
                                        split_folder_box_id = %box_id,
                                        message = %message,
                                        "uploaded shrunk normal replacement file, but Box refused to trash previous split backup folder (HTTP 403)"
                                    );
                                }
                                Err(err) => return Err(ReconcileError::Api(err)),
                            }
                            let _ = store.delete_tracked_item(&box_id)?;
                            let uploaded_snap =
                                snapshot_from_upload_outcome(&up, &local, trust_inodes);
                            let tracked = tracked_from_box_entry(
                                root_id,
                                &up.entry,
                                &rel_path,
                                Some(&uploaded_snap),
                                Some(up.file_sha1_hex),
                                Some(&parent_id),
                            );
                            let clear_rejected_rel = existing_rejected_file_rels
                                .contains(&rel_path)
                                .then_some(rel_path);
                            Ok(TransferOutcomeKind::UploadedBatched {
                                tracked: Box::new(tracked),
                                activity: Box::new(activity),
                                clear_rejected_rel,
                            })
                        }
                        Err(TransferError::Api(BoxApiError::FileSizeLimitExceeded {
                            status,
                            message,
                            ..
                        })) => {
                            if oversized_policy.is_split() {
                                let reactive_cap = client
                                    .cached_max_upload_size_bytes()
                                    .unwrap_or(local.size)
                                    .min(local.size.saturating_sub(1).max(1));
                                return Box::pin(run_split_backup_upload_action(
                                    client,
                                    store,
                                    transfer_cfg,
                                    root_id,
                                    &parent_id,
                                    &local,
                                    &local_path,
                                    mtime_rfc.as_deref(),
                                    existing_rejected_file_rels,
                                    trust_inodes,
                                    oversized_policy,
                                    Some(reactive_cap),
                                    cancel,
                                    yield_probe,
                                    SplitReplaceTarget::ExistingSplitFolder {
                                        old_box_id: &box_id,
                                    },
                                ))
                                .await;
                            }
                            let snap = snapshot_single_local_with_inodes(
                                &local_path,
                                &rel_path,
                                trust_inodes,
                            )
                            .unwrap_or(local);
                            let warn_msg = format!(
                                "Cannot upload new version of '{rel_path}' ({} bytes): exceeds Box single-file limit (HTTP {status}: {message}) and oversized-file splitting is disabled. Previous split backup and local file kept untouched.",
                                snap.size
                            );
                            record_upload_rejection(
                                store,
                                root_id,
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
                        Err(TransferError::Api(BoxApiError::Forbidden {
                            code, message, ..
                        })) => {
                            let snap = snapshot_single_local_with_inodes(
                                &local_path,
                                &rel_path,
                                trust_inodes,
                            )
                            .unwrap_or(local);
                            let detail = format_forbidden_upload_reason(
                                code.as_deref(),
                                &message,
                                "Box folder is read-only",
                            );
                            let warn_msg = format!(
                                "Cannot upload shrunk replacement for '{rel_path}': {detail}. Previous split backup and local file kept untouched."
                            );
                            record_upload_rejection(
                                store,
                                root_id,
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
                        Err(TransferError::Api(BoxApiError::StorageQuotaExceeded {
                            status,
                            message,
                            ..
                        })) => {
                            let snap = snapshot_single_local_with_inodes(
                                &local_path,
                                &rel_path,
                                trust_inodes,
                            )
                            .unwrap_or(local);
                            let warn_msg = format!(
                                "Cannot upload shrunk replacement for '{rel_path}': Box account storage quota is full (HTTP {status}: {message}). Previous split backup and local file kept untouched."
                            );
                            record_upload_rejection(
                                store,
                                root_id,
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
                            conflicts,
                            message,
                            ..
                        })) => {
                            // Recover cleanly if a prior shrunk replacement already landed on Box
                            // before the old split folder was trashed (e.g., crash or transient
                            // delete_folder failure).
                            let resolved_remote_file = if let Some(conflict_file) = conflicts
                                .iter()
                                .find(|c| c.item_type == "file" && !c.id.is_empty())
                            {
                                client.get_file_info(&conflict_file.id).await.ok()
                            } else if let Ok(items) = client.list_all_folder_items(&parent_id).await
                            {
                                items.into_iter().find(|e| {
                                    e.item_status.as_deref().is_none_or(|s| s == "active")
                                        && e.item_type == "file"
                                        && e.name == local.name
                                })
                            } else {
                                None
                            };

                            if let Some(remote_entry) = resolved_remote_file {
                                if remote_entry.name == local.name {
                                    let remote_size = remote_entry.size.unwrap_or(0);
                                    let same_content = remote_size == local.size
                                        && match remote_entry.sha1.as_deref() {
                                            Some(r_sha) => {
                                                compute_sha1_hex_sync(&local_path).ok().is_some_and(
                                                    |l_sha| l_sha.eq_ignore_ascii_case(r_sha),
                                                )
                                            }
                                            None => false,
                                        };
                                    if same_content {
                                        match client.delete_folder(&box_id, true, None).await {
                                            Ok(()) | Err(BoxApiError::NotFound(_)) => {}
                                            Err(BoxApiError::Forbidden { message, .. }) => {
                                                tracing::warn!(
                                                    root_id,
                                                    rel_path = %rel_path,
                                                    split_folder_box_id = %box_id,
                                                    message = %message,
                                                    "adopted shrunk replacement file, but Box refused to trash previous split backup folder (HTTP 403)"
                                                );
                                            }
                                            Err(err) => return Err(ReconcileError::Api(err)),
                                        }
                                        let _ = store.delete_tracked_item(&box_id)?;
                                        let _ = store.delete_rejected_upload(root_id, &rel_path);
                                        let fresh_local = snapshot_single_local_with_inodes(
                                            &local_path,
                                            &rel_path,
                                            trust_inodes,
                                        )
                                        .unwrap_or(local);
                                        store.upsert_tracked_item(&tracked_from_box_entry(
                                            root_id,
                                            &remote_entry,
                                            &rel_path,
                                            Some(&fresh_local),
                                            remote_entry.sha1.clone(),
                                            Some(&parent_id),
                                        ))?;
                                        return Ok(TransferOutcomeKind::AdoptedExisting);
                                    }

                                    let overwrite_res = upload_file_smart(
                                        client,
                                        store,
                                        &UploadRequest {
                                            sync_root_id: root_id,
                                            rel_path: &rel_path,
                                            parent_folder_id: &parent_id,
                                            existing_file_id: Some(&remote_entry.id),
                                            if_match_etag: remote_entry.etag.as_deref(),
                                            local_path: &local_path,
                                            content_modified_at: mtime_rfc.as_deref(),
                                        },
                                        transfer_cfg,
                                    )
                                    .await;
                                    return match overwrite_res {
                                        Ok(up) => {
                                            match client.delete_folder(&box_id, true, None).await {
                                                Ok(()) | Err(BoxApiError::NotFound(_)) => {}
                                                Err(BoxApiError::Forbidden { message, .. }) => {
                                                    tracing::warn!(
                                                        root_id,
                                                        rel_path = %rel_path,
                                                        split_folder_box_id = %box_id,
                                                        message = %message,
                                                        "overwrote shrunk replacement file, but Box refused to trash previous split backup folder (HTTP 403)"
                                                    );
                                                }
                                                Err(err) => return Err(ReconcileError::Api(err)),
                                            }
                                            let _ = store.delete_tracked_item(&box_id)?;
                                            let _ =
                                                store.delete_rejected_upload(root_id, &rel_path);
                                            let uploaded_snap = snapshot_from_upload_outcome(
                                                &up,
                                                &local,
                                                trust_inodes,
                                            );
                                            store.upsert_tracked_item(&tracked_from_box_entry(
                                                root_id,
                                                &up.entry,
                                                &rel_path,
                                                Some(&uploaded_snap),
                                                Some(up.file_sha1_hex),
                                                Some(&parent_id),
                                            ))?;
                                            Ok(TransferOutcomeKind::Uploaded)
                                        }
                                        Err(TransferError::Api(
                                            BoxApiError::FileSizeLimitExceeded { .. },
                                        )) if oversized_policy.is_split() => {
                                            let reactive_cap = client
                                                .cached_max_upload_size_bytes()
                                                .unwrap_or(local.size)
                                                .min(local.size.saturating_sub(1).max(1));
                                            Box::pin(run_split_backup_upload_action(
                                                client,
                                                store,
                                                transfer_cfg,
                                                root_id,
                                                &parent_id,
                                                &local,
                                                &local_path,
                                                mtime_rfc.as_deref(),
                                                existing_rejected_file_rels,
                                                trust_inodes,
                                                oversized_policy,
                                                Some(reactive_cap),
                                                cancel,
                                                yield_probe,
                                                SplitReplaceTarget::ExistingSplitFolder {
                                                    old_box_id: &box_id,
                                                },
                                            ))
                                            .await
                                        }
                                        Err(ref err) if err.is_skippable_local_source_error() => {
                                            log_skipped_transient_upload_error(
                                                store, root_id, &rel_path, err,
                                            );
                                            Ok(TransferOutcomeKind::SkippedTransientLocal)
                                        }
                                        Err(err) => Err(ReconcileError::Transfer(err)),
                                    };
                                }
                            }

                            let snap = snapshot_single_local_with_inodes(
                                &local_path,
                                &rel_path,
                                trust_inodes,
                            )
                            .unwrap_or(local);
                            let warn_msg = format!(
                                "Cannot upload shrunk replacement for '{rel_path}': name conflicts with an existing Box item (HTTP 409: {message}). Previous split backup and local file kept untouched."
                            );
                            record_upload_rejection(
                                store,
                                root_id,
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
                        Err(TransferError::Api(BoxApiError::Api {
                            status: 400,
                            code: Some(ref code),
                            ref message,
                            ..
                        })) if matches!(
                            code.as_str(),
                            "item_name_too_long" | "item_name_invalid"
                        ) =>
                        {
                            let snap = snapshot_single_local_with_inodes(
                                &local_path,
                                &rel_path,
                                trust_inodes,
                            )
                            .unwrap_or(local);
                            let warn_msg = format!(
                                "Cannot upload shrunk replacement for '{rel_path}': Box rejected the file name (HTTP 400 {code}: {message})."
                            );
                            record_upload_rejection(
                                store,
                                root_id,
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
                        Err(ref err) if err.is_skippable_local_source_error() => {
                            log_skipped_transient_upload_error(store, root_id, &rel_path, err);
                            Ok(TransferOutcomeKind::SkippedTransientLocal)
                        }
                        Err(err) => Err(ReconcileError::Transfer(err)),
                    };
                }

                if oversized_policy.is_split() {
                    return Box::pin(run_split_backup_upload_action(
                        client,
                        store,
                        transfer_cfg,
                        root_id,
                        &parent_id,
                        &local,
                        &local_path,
                        mtime_rfc.as_deref(),
                        existing_rejected_file_rels,
                        trust_inodes,
                        oversized_policy,
                        client.cached_max_upload_size_bytes(),
                        cancel,
                        yield_probe,
                        SplitReplaceTarget::ExistingSplitFolder {
                            old_box_id: &box_id,
                        },
                    ))
                    .await;
                }

                let snap = snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                    .unwrap_or(local);
                let warn_msg = format!(
                    "Cannot update previously split-backed-up file '{rel_path}' ({} bytes) while oversized-file splitting is disabled; previous split backup on Box and local file kept untouched.",
                    snap.size
                );
                record_upload_rejection(
                    store,
                    root_id,
                    &rel_path,
                    ItemType::File,
                    snap.size,
                    snap.mtime_ns,
                    UploadRejectionReason::FileSizeLimitExceeded,
                    "upload_rejected",
                    &warn_msg,
                )?;
                return Ok(TransferOutcomeKind::UploadRejected);
            }

            // Subcase B (proactive): previously normal file grew past Box's cached single-file limit.
            if sync_mode == SyncMode::BackupUploadOnly
                && oversized_policy.is_split()
                && client
                    .cached_max_upload_size_bytes()
                    .is_some_and(|cap| local.size > cap)
            {
                return Box::pin(run_split_backup_upload_action(
                    client,
                    store,
                    transfer_cfg,
                    root_id,
                    &parent_id,
                    &local,
                    &local_path,
                    mtime_rfc.as_deref(),
                    existing_rejected_file_rels,
                    trust_inodes,
                    oversized_policy,
                    client.cached_max_upload_size_bytes(),
                    cancel,
                    yield_probe,
                    SplitReplaceTarget::OldNormalFile {
                        old_box_id: &box_id,
                        old_etag: etag.as_deref(),
                    },
                ))
                .await;
            }

            let res = upload_file_smart_with_activity_mode(
                client,
                store,
                Some(store),
                &UploadRequest {
                    sync_root_id: root_id,
                    rel_path: &rel_path,
                    parent_folder_id: &parent_id,
                    existing_file_id: Some(&box_id),
                    if_match_etag: etag.as_deref(),
                    local_path: &local_path,
                    content_modified_at: mtime_rfc.as_deref(),
                },
                transfer_cfg,
                false,
            )
            .await;

            match res {
                Ok((up, activity)) => {
                    if sync_mode == SyncMode::BackupUploadOnly
                        && store.has_split_backups_for_root(root_id).unwrap_or(false)
                    {
                        if let Ok(Some(stale_split)) =
                            store.get_split_backup_by_rel_path(root_id, &rel_path)
                        {
                            if stale_split.split_folder_box_id != up.entry.id {
                                let _ = client
                                    .delete_folder(&stale_split.split_folder_box_id, true, None)
                                    .await;
                                let _ = store.delete_split_backup_by_rel_path(root_id, &rel_path);
                            }
                        }
                    }
                    let uploaded_snap = snapshot_from_upload_outcome(&up, &local, trust_inodes);
                    let tracked = tracked_from_box_entry(
                        root_id,
                        &up.entry,
                        &rel_path,
                        Some(&uploaded_snap),
                        Some(up.file_sha1_hex),
                        Some(&parent_id),
                    );
                    let clear_rejected_rel = existing_rejected_file_rels
                        .contains(&rel_path)
                        .then_some(rel_path);
                    Ok(TransferOutcomeKind::UploadedBatched {
                        tracked: Box::new(tracked),
                        activity: Box::new(activity),
                        clear_rejected_rel,
                    })
                }
                Err(TransferError::Api(BoxApiError::NotFound(_))) => {
                    // Remote file was deleted/trashed on Box before our version upload landed:
                    // untrack the vanished Box ID and re-upload cleanly as a fresh file.
                    let _ = store.delete_tracked_item(&box_id)?;
                    let fresh_res = upload_file_smart(
                        client,
                        store,
                        &UploadRequest {
                            sync_root_id: root_id,
                            rel_path: &rel_path,
                            parent_folder_id: &parent_id,
                            existing_file_id: None,
                            if_match_etag: None,
                            local_path: &local_path,
                            content_modified_at: mtime_rfc.as_deref(),
                        },
                        transfer_cfg,
                    )
                    .await;
                    match fresh_res {
                        Ok(up) => {
                            let _ = store.delete_rejected_upload(root_id, &rel_path);
                            let uploaded_snap =
                                snapshot_from_upload_outcome(&up, &local, trust_inodes);
                            store.upsert_tracked_item(&tracked_from_box_entry(
                                root_id,
                                &up.entry,
                                &rel_path,
                                Some(&uploaded_snap),
                                Some(up.file_sha1_hex),
                                Some(&parent_id),
                            ))?;
                            Ok(TransferOutcomeKind::Uploaded)
                        }
                        Err(TransferError::Api(BoxApiError::Forbidden {
                            code, message, ..
                        })) => {
                            let snap = snapshot_single_local_with_inodes(
                                &local_path,
                                &rel_path,
                                trust_inodes,
                            )
                            .unwrap_or(local);
                            let detail = format_forbidden_upload_reason(
                                code.as_deref(),
                                &message,
                                "Box folder is read-only",
                            );
                            let warn_msg = format!(
                                "Cannot re-upload '{rel_path}' after remote deletion: {detail}. Local file kept untouched."
                            );
                            record_upload_rejection(
                                store,
                                root_id,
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
                            status,
                            message,
                            ..
                        })) => {
                            if sync_mode == SyncMode::BackupUploadOnly
                                && oversized_policy.is_split()
                            {
                                let reactive_cap = client
                                    .cached_max_upload_size_bytes()
                                    .unwrap_or(local.size)
                                    .min(local.size.saturating_sub(1).max(1));
                                return Box::pin(run_split_backup_upload_action(
                                    client,
                                    store,
                                    transfer_cfg,
                                    root_id,
                                    &parent_id,
                                    &local,
                                    &local_path,
                                    mtime_rfc.as_deref(),
                                    existing_rejected_file_rels,
                                    trust_inodes,
                                    oversized_policy,
                                    Some(reactive_cap),
                                    cancel,
                                    yield_probe,
                                    SplitReplaceTarget::None,
                                ))
                                .await;
                            }
                            let snap = snapshot_single_local_with_inodes(
                                &local_path,
                                &rel_path,
                                trust_inodes,
                            )
                            .unwrap_or(local);
                            let warn_msg = format!(
                                "Cannot upload '{rel_path}' ({} bytes): exceeds Box account file size limit (HTTP {status}: {message}). Local file kept untouched.",
                                snap.size
                            );
                            record_upload_rejection(
                                store,
                                root_id,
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
                            status,
                            message,
                            ..
                        })) => {
                            let snap = snapshot_single_local_with_inodes(
                                &local_path,
                                &rel_path,
                                trust_inodes,
                            )
                            .unwrap_or(local);
                            let warn_msg = format!(
                                "Cannot upload '{rel_path}': Box account storage quota is full (HTTP {status}: {message}). Local file kept untouched."
                            );
                            record_upload_rejection(
                                store,
                                root_id,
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
                        Err(ref err) if err.is_skippable_local_source_error() => {
                            log_skipped_transient_upload_error(store, root_id, &rel_path, err);
                            Ok(TransferOutcomeKind::SkippedTransientLocal)
                        }
                        Err(err) => Err(ReconcileError::Transfer(err)),
                    }
                }
                Err(TransferError::Api(BoxApiError::Forbidden { code, message, .. })) => {
                    if sync_mode == SyncMode::BackupUploadOnly {
                        let snap =
                            snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                                .unwrap_or(local);
                        let detail = format_forbidden_upload_reason(
                            code.as_deref(),
                            &message,
                            "Box file is read-only",
                        );
                        let warn_msg = format!(
                            "Cannot upload new version of '{rel_path}': {detail}. Local backup file kept untouched."
                        );
                        record_upload_rejection(
                            store,
                            root_id,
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
                    let remote_entry = client.get_file_info(&box_id).await?;
                    let readonly_rel = unique_readonly_copy_rel_path(
                        root_dir,
                        &rel_path,
                        policy.effective_date(),
                        &policy.hostname,
                    );
                    notify_local_write_hook(
                        local_write_hook,
                        root_id,
                        &rel_path,
                        Duration::from_secs(120),
                    );
                    notify_local_write_hook(
                        local_write_hook,
                        root_id,
                        &readonly_rel,
                        Duration::from_millis(800),
                    );
                    let readonly_path = rel_path_to_local_path(root_dir, &readonly_rel);
                    if local_path.exists() {
                        if let Some(parent) = readonly_path.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        rename_with_lock_retry(&local_path, &readonly_path)?;
                        if let Ok(ro_snap) = snapshot_single_local_with_inodes(
                            &readonly_path,
                            &readonly_rel,
                            trust_inodes,
                        ) {
                            store.upsert_rejected_upload(&NewRejectedUpload {
                                sync_root_id: root_id,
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
                        client,
                        store,
                        &DownloadRequest {
                            sync_root_id: root_id,
                            box_file_id: &box_id,
                            rel_path: &rel_path,
                            target_path: &local_path,
                            expected_etag: remote_entry.etag.as_deref(),
                            expected_sha1: remote_entry.sha1.as_deref(),
                            expected_size: remote_entry.size,
                            content_modified_at: remote_entry.effective_modified_at(),
                        },
                    )
                    .await?;
                    notify_local_write_hook(
                        local_write_hook,
                        root_id,
                        &rel_path,
                        Duration::from_millis(800),
                    );
                    let remote_snap = remote_snapshot_from_entry(
                        &remote_entry,
                        &rel_path,
                        dl.size,
                        Some(dl.sha1_hex.clone()),
                    );
                    store.upsert_tracked_item(&tracked_from_download(
                        root_id,
                        &remote_snap,
                        &dl,
                        trust_inodes,
                    ))?;
                    let _ = store.delete_rejected_upload(root_id, &rel_path);

                    let _ = store.log_activity(&NewActivityEntry {
                        level: ActivityLevel::Warn,
                        category: "read_only_preserved".to_string(),
                        sync_root_id: Some(root_id),
                        box_id: Some(box_id),
                        rel_path: Some(rel_path.clone()),
                        message: format!(
                            "Box file '{rel_path}' is read-only (HTTP 403: {message}); saved local edits as '{readonly_rel}' and restored Box's version"
                        ),
                        details_json: None,
                    });
                    Ok(TransferOutcomeKind::ReadOnlyPreserved)
                }
                Err(TransferError::Api(BoxApiError::FileSizeLimitExceeded {
                    status,
                    message,
                    ..
                })) => {
                    if sync_mode == SyncMode::BackupUploadOnly && oversized_policy.is_split() {
                        let reactive_cap = client
                            .cached_max_upload_size_bytes()
                            .unwrap_or(local.size)
                            .min(local.size.saturating_sub(1).max(1));
                        return Box::pin(run_split_backup_upload_action(
                            client,
                            store,
                            transfer_cfg,
                            root_id,
                            &parent_id,
                            &local,
                            &local_path,
                            mtime_rfc.as_deref(),
                            existing_rejected_file_rels,
                            trust_inodes,
                            oversized_policy,
                            Some(reactive_cap),
                            cancel,
                            yield_probe,
                            SplitReplaceTarget::OldNormalFile {
                                old_box_id: &box_id,
                                old_etag: etag.as_deref(),
                            },
                        ))
                        .await;
                    }
                    let snap =
                        snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                            .unwrap_or(local);
                    let warn_msg = format!(
                        "Cannot upload new version of '{rel_path}' ({} bytes): exceeds Box account file size limit (HTTP {status}: {message}). Local edits kept untouched.",
                        snap.size
                    );
                    record_upload_rejection(
                        store,
                        root_id,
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
                    status,
                    message,
                    ..
                })) => {
                    let snap =
                        snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                            .unwrap_or(local);
                    let warn_msg = format!(
                        "Cannot upload new version of '{rel_path}': Box account storage quota is full (HTTP {status}: {message}). Local edits kept untouched."
                    );
                    record_upload_rejection(
                        store,
                        root_id,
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
                    let snap =
                        snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                            .unwrap_or(local);
                    let warn_msg = format!(
                        "Cannot upload new version of '{rel_path}': Box rejected the file name (HTTP 400 {code}: {message}). Local edits kept untouched."
                    );
                    record_upload_rejection(
                        store,
                        root_id,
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
                Err(TransferError::Api(BoxApiError::PreconditionFailed { .. })) => {
                    // Remote etag raced with our upload: split by 500 MB conflict policy
                    // (or overwrite cleanly with authoritative local version in BackupUploadOnly mode).
                    let remote_entry = client.get_file_info(&box_id).await?;
                    if sync_mode == SyncMode::BackupUploadOnly {
                        let retry_res = upload_file_smart(
                            client,
                            store,
                            &UploadRequest {
                                sync_root_id: root_id,
                                rel_path: &rel_path,
                                parent_folder_id: &parent_id,
                                existing_file_id: Some(&box_id),
                                if_match_etag: remote_entry.etag.as_deref(),
                                local_path: &local_path,
                                content_modified_at: mtime_rfc.as_deref(),
                            },
                            transfer_cfg,
                        )
                        .await;
                        return match retry_res {
                            Ok(up) => {
                                let _ = store.delete_rejected_upload(root_id, &rel_path);
                                let uploaded_snap =
                                    snapshot_from_upload_outcome(&up, &local, trust_inodes);
                                store.upsert_tracked_item(&tracked_from_box_entry(
                                    root_id,
                                    &up.entry,
                                    &rel_path,
                                    Some(&uploaded_snap),
                                    Some(up.file_sha1_hex),
                                    Some(&parent_id),
                                ))?;
                                Ok(TransferOutcomeKind::Uploaded)
                            }
                            Err(TransferError::Api(BoxApiError::Forbidden {
                                code,
                                message,
                                ..
                            })) => {
                                let snap = snapshot_single_local_with_inodes(
                                    &local_path,
                                    &rel_path,
                                    trust_inodes,
                                )
                                .unwrap_or(local);
                                let detail = format_forbidden_upload_reason(
                                    code.as_deref(),
                                    &message,
                                    "Box file is read-only",
                                );
                                let warn_msg = format!(
                                    "Cannot upload new version of '{rel_path}': {detail}. Local backup file kept untouched."
                                );
                                record_upload_rejection(
                                    store,
                                    root_id,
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
                                ..
                            })) if oversized_policy.is_split() => {
                                let reactive_cap = client
                                    .cached_max_upload_size_bytes()
                                    .unwrap_or(local.size)
                                    .min(local.size.saturating_sub(1).max(1));
                                Box::pin(run_split_backup_upload_action(
                                    client,
                                    store,
                                    transfer_cfg,
                                    root_id,
                                    &parent_id,
                                    &local,
                                    &local_path,
                                    mtime_rfc.as_deref(),
                                    existing_rejected_file_rels,
                                    trust_inodes,
                                    oversized_policy,
                                    Some(reactive_cap),
                                    cancel,
                                    yield_probe,
                                    SplitReplaceTarget::OldNormalFile {
                                        old_box_id: &box_id,
                                        old_etag: remote_entry.etag.as_deref(),
                                    },
                                ))
                                .await
                            }
                            Err(ref err) if err.is_skippable_local_source_error() => {
                                log_skipped_transient_upload_error(store, root_id, &rel_path, err);
                                Ok(TransferOutcomeKind::SkippedTransientLocal)
                            }
                            Err(err) => Err(ReconcileError::Transfer(err)),
                        };
                    }
                    let remote_size = remote_entry.size.unwrap_or(0);
                    let max_size = local.size.max(remote_size);
                    if max_size >= policy.large_conflict_threshold_bytes {
                        let item = TrackedItem {
                            box_id: box_id.clone(),
                            sync_root_id: root_id,
                            parent_box_id: remote_entry.parent.as_ref().map(|p| p.id.clone()),
                            item_type: ItemType::File,
                            rel_path: rel_path.clone(),
                            name: remote_entry.name.clone(),
                            size: remote_size as i64,
                            sha1: remote_entry.sha1.clone(),
                            etag: remote_entry.etag.clone(),
                            remote_modified_at: remote_entry
                                .effective_modified_at()
                                .map(str::to_string),
                            local_mtime_ns: Some(local.mtime_ns),
                            local_dev: local.dev,
                            local_ino: local.ino,
                            sync_state: SyncState::ConflictPendingUser,
                            last_synced_at: None,
                            updated_at: format_utc(Utc::now()),
                        };
                        store.upsert_tracked_item(&item)?;
                        Ok(TransferOutcomeKind::LargeConflictFlagged)
                    } else {
                        let conflict_rel = format_conflict_rel_path(
                            &rel_path,
                            policy.effective_date(),
                            &policy.hostname,
                        );
                        let remote_snap = remote_snapshot_from_entry(
                            &remote_entry,
                            &rel_path,
                            remote_size,
                            remote_entry.sha1.clone(),
                        );
                        let uploaded_copy = resolve_small_conflict_transfer(
                            client,
                            store,
                            transfer_cfg,
                            policy,
                            root_id,
                            root_box_folder_id,
                            root_dir,
                            folder_id_map,
                            trust_inodes,
                            local_write_hook,
                            &rel_path,
                            &conflict_rel,
                            &remote_snap,
                        )
                        .await?;
                        Ok(TransferOutcomeKind::SmallConflictResolved { uploaded_copy })
                    }
                }
                Err(ref err) if err.is_skippable_local_source_error() => {
                    log_skipped_transient_upload_error(store, root_id, &rel_path, err);
                    Ok(TransferOutcomeKind::SkippedTransientLocal)
                }
                Err(err) => Err(ReconcileError::Transfer(err)),
            }
        }
        SyncAction::DownloadFile { remote } => {
            notify_local_write_hook(
                local_write_hook,
                root_id,
                &remote.rel_path,
                Duration::from_secs(120),
            );
            let target_path = root_dir.join(&remote.rel_path);
            let dl_res = download_file_resumable(
                client,
                store,
                &DownloadRequest {
                    sync_root_id: root_id,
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
                local_write_hook,
                root_id,
                &remote.rel_path,
                Duration::from_millis(600),
            );
            let dl = dl_res?;
            store.upsert_tracked_item(&tracked_from_download(
                root_id,
                &remote,
                &dl,
                trust_inodes,
            ))?;
            Ok(TransferOutcomeKind::Downloaded)
        }
        SyncAction::ResolveSmallConflict {
            rel_path,
            conflict_rel_path,
            remote,
            ..
        } => {
            let uploaded_copy = resolve_small_conflict_transfer(
                client,
                store,
                transfer_cfg,
                policy,
                root_id,
                root_box_folder_id,
                root_dir,
                folder_id_map,
                trust_inodes,
                local_write_hook,
                &rel_path,
                &conflict_rel_path,
                &remote,
            )
            .await?;
            Ok(TransferOutcomeKind::SmallConflictResolved { uploaded_copy })
        }
        _ => unreachable!("non-transfer action dispatched to transfer lane"),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn resolve_small_conflict_transfer(
    client: &BoxApiClient,
    store: &StateStore,
    transfer_cfg: &TransferConfig,
    policy: &ReconcilePolicy,
    root_id: i64,
    root_box_folder_id: &str,
    root_dir: &Path,
    folder_id_map: &HashMap<String, String>,
    trust_inodes: bool,
    local_write_hook: Option<&LocalWriteHook>,
    rel_path: &str,
    proposed_conflict_rel_path: &str,
    remote: &RemoteSnapshotEntry,
) -> Result<bool, ReconcileError> {
    let conflict_rel_owned = if fs::symlink_metadata(root_dir.join(proposed_conflict_rel_path))
        .is_err()
        && store
            .get_tracked_item_by_rel_path(root_id, proposed_conflict_rel_path)
            .ok()
            .flatten()
            .is_none()
    {
        proposed_conflict_rel_path.to_string()
    } else {
        unique_conflict_rel_path(
            root_dir,
            store,
            root_id,
            rel_path,
            policy.effective_date(),
            &policy.hostname,
        )
    };
    let conflict_rel_path = conflict_rel_owned.as_str();
    notify_local_write_hook(
        local_write_hook,
        root_id,
        rel_path,
        Duration::from_secs(120),
    );
    notify_local_write_hook(
        local_write_hook,
        root_id,
        conflict_rel_path,
        Duration::from_millis(800),
    );
    let local_path = root_dir.join(rel_path);
    let conflict_path = root_dir.join(conflict_rel_path);
    if let Some(parent) = conflict_path.parent() {
        fs::create_dir_all(parent)?;
    }
    rename_with_lock_retry(&local_path, &conflict_path)?;

    let dl_res = download_file_resumable(
        client,
        store,
        &DownloadRequest {
            sync_root_id: root_id,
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
        local_write_hook,
        root_id,
        rel_path,
        Duration::from_millis(600),
    );
    let dl = dl_res?;
    store.upsert_tracked_item(&tracked_from_download(root_id, remote, &dl, trust_inodes))?;
    let _ = store.delete_rejected_upload(root_id, rel_path);

    let parent_id = remote.parent_box_id.clone().unwrap_or_else(|| {
        resolve_parent_box_id(conflict_rel_path, root_box_folder_id, folder_id_map)
            .unwrap_or_else(|_| root_box_folder_id.to_string())
    });
    let conflict_mtime_rfc = local_mtime_rfc3339(&conflict_path);
    let up_res = upload_file_smart(
        client,
        store,
        &UploadRequest {
            sync_root_id: root_id,
            rel_path: conflict_rel_path,
            parent_folder_id: &parent_id,
            existing_file_id: None,
            if_match_etag: None,
            local_path: &conflict_path,
            content_modified_at: conflict_mtime_rfc.as_deref(),
        },
        transfer_cfg,
    )
    .await;
    let conflict_snap =
        snapshot_single_local_with_inodes(&conflict_path, conflict_rel_path, trust_inodes).ok();

    match up_res {
        Ok(up) => {
            let _ = store.delete_rejected_upload(root_id, conflict_rel_path);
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
                dev: if trust_inodes { up.source_dev } else { None },
                ino: if trust_inodes { up.source_ino } else { None },
                sha1: Some(up.file_sha1_hex.clone()),
            };
            store.upsert_tracked_item(&tracked_from_box_entry(
                root_id,
                &up.entry,
                conflict_rel_path,
                Some(&uploaded_snap),
                Some(up.file_sha1_hex),
                Some(&parent_id),
            ))?;

            let _ = store.log_activity(&NewActivityEntry {
                level: ActivityLevel::Info,
                category: "conflict_auto_copy".to_string(),
                sync_root_id: Some(root_id),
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
                store,
                root_id,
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
                store,
                root_id,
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
                store,
                root_id,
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
                store,
                root_id,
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

#[allow(clippy::too_many_arguments)]
pub(crate) async fn ensure_remote_parents_exist(
    client: &BoxApiClient,
    store: &StateStore,
    root_id: i64,
    root_box_folder_id: &str,
    root_dir: &Path,
    rel_path: &str,
    trust_inodes: bool,
    folder_id_map: &mut HashMap<String, String>,
) -> Result<String, ReconcileError> {
    let parts: Vec<&str> = rel_path.split('/').collect();
    if parts.len() <= 1 {
        return Ok(root_box_folder_id.to_string());
    }
    let mut current_parent = root_box_folder_id.to_string();
    let mut accum = String::new();
    for segment in &parts[..parts.len() - 1] {
        accum = if accum.is_empty() {
            (*segment).to_string()
        } else {
            format!("{accum}/{segment}")
        };
        if let Some(existing_id) = folder_id_map.get(&accum) {
            current_parent = existing_id.clone();
            continue;
        }
        let created = create_or_adopt_remote_folder(client, &current_parent, segment)
            .await
            .map_err(ReconcileError::Api)?;
        if store.has_split_backups_for_root(root_id).unwrap_or(false) {
            if let Some(split_rec) = store.get_split_backup_by_folder_id(&created.id)? {
                return Err(ReconcileError::Api(BoxApiError::Conflict {
                    code: Some("item_name_in_use".to_string()),
                    message: format!(
                        "folder '{accum}' collides with OpenBoxSync split backup folder for '{}'",
                        split_rec.rel_path
                    ),
                    conflicts: Vec::new(),
                    request_id: None,
                }));
            }
        }
        let local_snap =
            snapshot_single_local_with_inodes(&root_dir.join(&accum), &accum, trust_inodes).ok();
        store.upsert_tracked_item(&tracked_from_box_entry(
            root_id,
            &created,
            &accum,
            local_snap.as_ref(),
            None,
            Some(&current_parent),
        ))?;
        folder_id_map.insert(accum.clone(), created.id.clone());
        current_parent = created.id;
    }
    Ok(current_parent)
}

pub(crate) fn verify_root_marker(
    root_dir: &Path,
    expected_uuid: &str,
) -> Result<(), ReconcileError> {
    if !root_dir.is_dir() {
        return Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: "sync root directory does not exist".to_string(),
        });
    }
    match read_root_marker(root_dir) {
        Ok(marker) if marker.uuid == expected_uuid => Ok(()),
        Ok(marker) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: format!(
                "root marker UUID mismatch (expected {expected_uuid}, found {})",
                marker.uuid
            ),
        }),
        Err(MarkerError::Missing) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: "root marker (.openboxsync-root / .boxsync-root) is missing".to_string(),
        }),
        Err(MarkerError::Invalid(d)) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: format!("root marker invalid: {d}"),
        }),
        Err(MarkerError::Io(e)) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: e.to_string(),
        }),
    }
}

pub(crate) fn verify_root_marker_for_sync_root(
    root: &SyncRoot,
    root_dir: &Path,
    state_root: Option<&Path>,
) -> Result<(), ReconcileError> {
    if !root_dir.is_dir() {
        return Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: "sync root directory does not exist".to_string(),
        });
    }
    match read_root_marker_for_root(root, root_dir, state_root) {
        Ok(marker) if marker.uuid == root.root_marker_uuid => Ok(()),
        Ok(marker) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: format!(
                "root marker UUID mismatch (expected {}, found {})",
                root.root_marker_uuid, marker.uuid
            ),
        }),
        Err(MarkerError::Missing) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: "root marker (.openboxsync-root or detached backup marker) is missing"
                .to_string(),
        }),
        Err(MarkerError::Invalid(d)) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: format!("root marker invalid: {d}"),
        }),
        Err(MarkerError::Io(e)) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: e.to_string(),
        }),
    }
}

pub(crate) fn resolve_parent_box_id(
    rel_path: &str,
    root_box_folder_id: &str,
    folder_id_map: &HashMap<String, String>,
) -> Result<String, ReconcileError> {
    let norm = normalize_rel_path(rel_path);
    match norm.rsplit_once('/') {
        None => Ok(root_box_folder_id.to_string()),
        Some((parent_rel, _)) => folder_id_map
            .get(parent_rel)
            .cloned()
            .ok_or_else(|| ReconcileError::MissingParentFolder(parent_rel.to_string())),
    }
}

pub(crate) fn path_depth(rel_path: &str) -> usize {
    rel_path.split('/').filter(|s| !s.is_empty()).count()
}

/// Directly unlinks a file or folder from Linux disk (NEVER moves to `$HOME/.local/share/Trash`),
/// strictly refusing to cross into any active virtual FUSE mountpoint (`fuse`, `fuse.*`, `fusectl`)
/// so remote folder deletes/moves can never invoke FUSE `op_unlink` -> Box `DELETE`.
pub fn unlink_local_path(target: &Path) -> io::Result<()> {
    let live_mounts = MountTable::from_proc_mountinfo().ok();
    if live_mounts
        .as_ref()
        .is_some_and(|mt| mt.is_under_virtual_fuse_mount_lexical(target))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to unlink path inside active virtual FUSE mount: {}",
                target.display()
            ),
        ));
    }
    let os_target = to_os_fs_path(target);
    let meta = match fs::symlink_metadata(&os_target) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if meta.is_dir() && !meta.file_type().is_symlink() {
        let root_dev = metadata_device_id(&os_target, &meta);
        remove_dir_mount_safe(&os_target, root_dev, live_mounts.as_ref())
    } else {
        remove_file_with_lock_retry(&os_target)
    }
}

pub(super) fn remove_dir_mount_safe(
    dir: &Path,
    expected_dev: Option<i64>,
    live_mounts: Option<&MountTable>,
) -> io::Result<()> {
    if live_mounts.is_some_and(|mt| mt.is_under_virtual_fuse_mount_lexical(dir)) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to recurse into active virtual FUSE mount during delete: {}",
                dir.display()
            ),
        ));
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let child = to_os_fs_path(&entry.path());
        if live_mounts.is_some_and(|mt| mt.is_under_virtual_fuse_mount_lexical(&child)) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to unlink active virtual FUSE mountpoint: {}",
                    child.display()
                ),
            ));
        }
        let meta = match fs::symlink_metadata(&child) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if meta.is_dir() && !meta.file_type().is_symlink() {
            #[cfg(not(unix))]
            let _ = expected_dev;
            #[cfg(unix)]
            if let Some(root_dev) = expected_dev {
                if metadata_device_id(&child, &meta).is_some_and(|d| d != root_dev) {
                    let fresh_mt = MountTable::from_proc_mountinfo().ok();
                    let mt_ref = fresh_mt.as_ref().or(live_mounts);
                    let is_virtual_fuse_or_unknown = match mt_ref {
                        Some(mt) => {
                            mt.is_under_virtual_fuse_mount_lexical(&child)
                                || mt.fstype_for(&child).is_none_or(is_virtual_fuse_fstype)
                        }
                        None => true,
                    };
                    if is_virtual_fuse_or_unknown {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!(
                                "refusing to cross mount boundary into FUSE mount during delete: {}",
                                child.display()
                            ),
                        ));
                    }
                }
            }
            remove_dir_mount_safe(&child, expected_dev, live_mounts)?;
        } else {
            remove_file_with_lock_retry(&child)?;
        }
    }
    crate::platform::retry_on_lock_io(|| fs::remove_dir(dir))
}

/// Scans `root_dir/rel_prefix` for any local symlinks or non-built-in ignored files (e.g.,
/// `.boxignore`d user files like `.env`, `ExclusionRuleType::Glob` files, or non-UTF-8 files)
/// that would be silently destroyed by `dehydrate_clean_*_for_online_only`. Active nested
/// `OnlineOnly` mountpoints and built-in junk (`desktop.ini`, `thumbs.db`, `.DS_Store`, `~$*`,
/// `.openboxsync-root`, `.boxsync-root`, `*.boxpart`, `.noindex`) are skipped safely.
pub(super) fn collect_non_builtin_ignored_local_paths(
    root_dir: &Path,
    rel_prefix: &str,
    nested_online_rels: &[String],
    global_ignore: &GlobalIgnoreConfig,
    glob_exclusions: &[crate::db::ExclusionRule],
    preserve_root_boxignore: bool,
) -> io::Result<Vec<String>> {
    let start_dir = if rel_prefix.is_empty() {
        root_dir.to_path_buf()
    } else {
        root_dir.join(rel_prefix)
    };
    if !start_dir.is_dir() {
        return Ok(Vec::new());
    }

    // Load global presets/rules, per-root `Glob` exclusion rules, and `.boxignore` from root and any ancestor directories above `rel_prefix`.
    let mut boxignore_only =
        IgnoreFilter::load_from_root_with_global(root_dir, global_ignore, glob_exclusions);
    if !rel_prefix.is_empty() {
        let mut cur_rel = String::new();
        for seg in rel_prefix.split('/').filter(|s| !s.is_empty()) {
            if !cur_rel.is_empty() {
                cur_rel.push('/');
            }
            cur_rel.push_str(seg);
            let sub_bi = root_dir.join(&cur_rel).join(BOXIGNORE_FILENAME);
            if let Ok(content) = fs::read_to_string(&sub_bi) {
                boxignore_only.add_boxignore_file(&cur_rel, &content);
            }
        }
    }

    let is_under_nested_online = |rel: &str| -> bool {
        nested_online_rels.iter().any(|p| {
            rel == p.as_str()
                || rel
                    .strip_prefix(p.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    };

    let mut found = Vec::new();
    let mut stack = vec![(start_dir, rel_prefix.to_string(), boxignore_only)];

    while let Some((dir, cur_rel, mut filter)) = stack.pop() {
        if !cur_rel.is_empty() {
            let sub_bi = dir.join(BOXIGNORE_FILENAME);
            if let Ok(content) = fs::read_to_string(&sub_bi) {
                filter.add_boxignore_file(&cur_rel, &content);
            }
        }
        let rd = match fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => continue,
        };
        for entry in rd {
            let entry = entry?;
            let fname_os = entry.file_name();
            let Some(fname) = fname_os.to_str() else {
                let display_rel = if cur_rel.is_empty() {
                    fname_os.to_string_lossy().into_owned()
                } else {
                    format!("{cur_rel}/{}", fname_os.to_string_lossy())
                };
                found.push(display_rel);
                continue;
            };
            let child_rel = if cur_rel.is_empty() {
                fname.to_string()
            } else {
                format!("{cur_rel}/{fname}")
            };
            if is_under_nested_online(&child_rel) {
                continue;
            }
            if is_builtin_local_ignored_name(fname) {
                continue;
            }
            if preserve_root_boxignore && cur_rel.is_empty() && fname == BOXIGNORE_FILENAME {
                continue;
            }
            let child_path = entry.path();
            let (is_symlink, is_dir) = match entry.file_type() {
                Ok(ft) => (ft.is_symlink(), ft.is_dir()),
                Err(_) => match fs::symlink_metadata(&child_path) {
                    Ok(m) => (m.file_type().is_symlink(), m.is_dir()),
                    Err(_) => continue,
                },
            };
            if is_symlink {
                found.push(child_rel);
                continue;
            }
            if filter.should_ignore_local(&child_rel, is_dir) {
                // Non-builtin ignored file or directory (e.g. `.boxignore`d `.env` or user folder).
                found.push(child_rel);
                continue;
            }
            if is_dir {
                stack.push((child_path, child_rel, filter.clone()));
            }
        }
    }

    Ok(found)
}

pub(crate) fn remote_snapshot_from_entry(
    entry: &BoxEntry,
    rel_path: &str,
    fallback_size: u64,
    fallback_sha1: Option<String>,
) -> RemoteSnapshotEntry {
    RemoteSnapshotEntry {
        box_id: entry.id.clone(),
        parent_box_id: entry.parent.as_ref().map(|p| p.id.clone()),
        rel_path: rel_path.to_string(),
        name: entry.name.clone(),
        item_type: ItemType::File,
        size: entry.size.unwrap_or(fallback_size),
        sha1: entry.sha1.clone().or(fallback_sha1),
        etag: entry.etag.clone(),
        modified_at: entry.modified_at.clone(),
        content_modified_at: entry.content_modified_at.clone(),
    }
}

pub(super) fn local_mtime_rfc3339(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    let mtime_ns = metadata_mtime_ns(&meta)?;
    format_mtime_ns_rfc3339(mtime_ns)
}

pub(super) fn is_path_dirty_for_deselect(
    full_path: &Path,
    meta: &fs::Metadata,
    baseline: Option<&TrackedItem>,
) -> bool {
    is_snapshot_dirty_for_deselect(full_path, meta.len(), metadata_mtime_ns(meta), baseline)
}

pub(super) fn is_snapshot_dirty_for_deselect(
    full_path: &Path,
    size: u64,
    mtime_ns: Option<i64>,
    baseline: Option<&TrackedItem>,
) -> bool {
    let Some(b) = baseline else {
        return true;
    };
    if b.sync_state != SyncState::Synced {
        return true;
    };
    if size as i64 != b.size {
        return true;
    }
    if b.local_mtime_ns == mtime_ns {
        return false;
    }
    if let (Some(b_sha1), Ok(actual_sha1)) = (b.sha1.as_deref(), compute_sha1_hex_sync(full_path)) {
        return !b_sha1.eq_ignore_ascii_case(&actual_sha1);
    }
    true
}

/// Collects all unsynced local files belonging to skipped sibling case-collision entries
/// (both direct colliding files and files nested inside colliding folders) so strict deselect
/// never silently deletes untracked case-colliding newcomers under `AbortIfDirty`.
pub(super) fn collect_case_collision_dirty_files(
    root_dir: &Path,
    base_ignore: &IgnoreFilter,
    collisions: &[CaseCollisionWarning],
) -> Result<Vec<String>, ReconcileError> {
    let mut out = Vec::new();
    for col in collisions {
        match col.item_type {
            ItemType::File => {
                let p = root_dir.join(&col.skipped_rel_path);
                if let Ok(meta) = fs::symlink_metadata(&p) {
                    if !meta.file_type().is_symlink() && meta.is_file() {
                        out.push(col.skipped_rel_path.clone());
                    }
                }
            }
            ItemType::Folder => {
                let start_path = root_dir.join(&col.skipped_rel_path);
                let start_ignore =
                    ignore_for_rel_prefix(root_dir, &col.skipped_rel_path, base_ignore);
                let mut stack = vec![(start_path, col.skipped_rel_path.clone(), start_ignore)];
                while let Some((dir_path, dir_rel, mut dir_ignore)) = stack.pop() {
                    if !dir_rel.is_empty() {
                        if let Ok(content) = fs::read_to_string(dir_path.join(BOXIGNORE_FILENAME)) {
                            dir_ignore.add_boxignore_file(&dir_rel, &content);
                        }
                    }
                    let rd = match fs::read_dir(&dir_path) {
                        Ok(r) => r,
                        Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                        Err(e) => return Err(ReconcileError::Io(e)),
                    };
                    for child_res in rd {
                        let child = child_res?;
                        let file_name = child.file_name();
                        let Some(name) = file_name.to_str() else {
                            continue;
                        };
                        let full = child.path();
                        let meta = match fs::symlink_metadata(&full) {
                            Ok(m) => m,
                            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                            Err(e) => return Err(ReconcileError::Io(e)),
                        };
                        if meta.file_type().is_symlink() {
                            continue;
                        }
                        let is_dir = meta.is_dir();
                        if !is_dir && !meta.is_file() {
                            continue;
                        }
                        let rel = format!("{dir_rel}/{name}");
                        if dir_ignore.should_ignore_local(&rel, is_dir) {
                            continue;
                        }
                        if is_dir {
                            stack.push((full, rel, dir_ignore.clone()));
                        } else {
                            out.push(rel);
                        }
                    }
                }
            }
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

pub(crate) fn tracked_from_remote_and_path(
    remote: &RemoteSnapshotEntry,
    sync_root_id: i64,
    local_path: &Path,
    trust_inodes: bool,
) -> io::Result<TrackedItem> {
    let snap = snapshot_single_local_with_inodes(local_path, &remote.rel_path, trust_inodes).ok();
    Ok(TrackedItem {
        box_id: remote.box_id.clone(),
        sync_root_id,
        parent_box_id: remote.parent_box_id.clone(),
        item_type: remote.item_type,
        rel_path: remote.rel_path.clone(),
        name: remote.name.clone(),
        size: remote.size as i64,
        sha1: remote.sha1.clone(),
        etag: remote.etag.clone(),
        remote_modified_at: remote.effective_modified_at().map(str::to_string),
        local_mtime_ns: snap.as_ref().map(|s| s.mtime_ns),
        local_dev: snap.as_ref().and_then(|s| s.dev),
        local_ino: snap.as_ref().and_then(|s| s.ino),
        sync_state: SyncState::Synced,
        last_synced_at: Some(format_utc(Utc::now())),
        updated_at: format_utc(Utc::now()),
    })
}

pub(crate) fn tracked_from_remote_and_local(
    sync_root_id: i64,
    remote: &RemoteSnapshotEntry,
    local: &LocalSnapshotEntry,
) -> TrackedItem {
    let now = format_utc(Utc::now());
    TrackedItem {
        box_id: remote.box_id.clone(),
        sync_root_id,
        parent_box_id: remote.parent_box_id.clone(),
        item_type: remote.item_type,
        rel_path: remote.rel_path.clone(),
        name: remote.name.clone(),
        size: remote.size as i64,
        sha1: remote.sha1.clone().or_else(|| local.sha1.clone()),
        etag: remote.etag.clone(),
        remote_modified_at: remote.effective_modified_at().map(str::to_string),
        local_mtime_ns: Some(local.mtime_ns),
        local_dev: local.dev,
        local_ino: local.ino,
        sync_state: SyncState::Synced,
        last_synced_at: Some(now.clone()),
        updated_at: now,
    }
}

pub(crate) fn tracked_from_download(
    sync_root_id: i64,
    remote: &RemoteSnapshotEntry,
    dl: &crate::transfers::DownloadOutcome,
    trust_inodes: bool,
) -> TrackedItem {
    let now = format_utc(Utc::now());
    let (local_dev, local_ino) = match (trust_inodes, dl.local_dev, dl.local_ino) {
        (true, Some(d), Some(i)) if i > 0 => (Some(d), Some(i)),
        _ => (None, None),
    };
    TrackedItem {
        box_id: remote.box_id.clone(),
        sync_root_id,
        parent_box_id: remote.parent_box_id.clone(),
        item_type: ItemType::File,
        rel_path: remote.rel_path.clone(),
        name: remote.name.clone(),
        size: dl.size as i64,
        sha1: Some(dl.sha1_hex.clone()),
        etag: remote.etag.clone(),
        remote_modified_at: remote.effective_modified_at().map(str::to_string),
        local_mtime_ns: dl.local_mtime_ns,
        local_dev,
        local_ino,
        sync_state: SyncState::Synced,
        last_synced_at: Some(now.clone()),
        updated_at: now,
    }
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

pub(crate) fn tracked_from_box_entry(
    sync_root_id: i64,
    entry: &BoxEntry,
    rel_path: &str,
    local: Option<&LocalSnapshotEntry>,
    computed_sha1: Option<String>,
    fallback_parent_box_id: Option<&str>,
) -> TrackedItem {
    let now = format_utc(Utc::now());
    let item_type = if entry.item_type == "folder" {
        ItemType::Folder
    } else {
        ItemType::File
    };
    TrackedItem {
        box_id: entry.id.clone(),
        sync_root_id,
        parent_box_id: entry
            .parent
            .as_ref()
            .map(|p| p.id.clone())
            .filter(|id| !id.is_empty())
            .or_else(|| fallback_parent_box_id.map(str::to_string)),
        item_type,
        rel_path: rel_path.to_string(),
        name: entry.name.clone(),
        size: entry.size.or_else(|| local.map(|l| l.size)).unwrap_or(0) as i64,
        sha1: entry
            .sha1
            .clone()
            .or(computed_sha1)
            .or_else(|| local.and_then(|l| l.sha1.clone())),
        etag: entry.etag.clone(),
        remote_modified_at: entry.effective_modified_at().map(str::to_string),
        local_mtime_ns: local.map(|l| l.mtime_ns),
        local_dev: local.and_then(|l| l.dev),
        local_ino: local.and_then(|l| l.ino),
        sync_state: SyncState::Synced,
        last_synced_at: Some(now.clone()),
        updated_at: now,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthError, AuthProvider};
    use crate::box_api::BoxApiConfig;
    use crate::queue::QueueConfig;
    use async_trait::async_trait;
    use tempfile::TempDir;

    struct StaticExecAuth;

    #[async_trait]
    impl AuthProvider for StaticExecAuth {
        fn provider_name(&self) -> &'static str {
            "StaticExecAuth"
        }

        async fn access_token(&self) -> Result<String, AuthError> {
            Ok("tok".to_string())
        }

        async fn force_refresh(&self) -> Result<String, AuthError> {
            Ok("tok".to_string())
        }

        async fn is_authenticated(&self) -> bool {
            true
        }
    }

    fn make_local_folder(rel_path: &str) -> LocalSnapshotEntry {
        let name = rel_path.rsplit('/').next().unwrap_or(rel_path).to_string();
        LocalSnapshotEntry {
            rel_path: rel_path.to_string(),
            name,
            item_type: ItemType::Folder,
            size: 0,
            mtime_ns: 1_700_000_000_000_000_000,
            dev: None,
            ino: None,
            sha1: None,
        }
    }

    fn make_local_file(rel_path: &str, size: u64) -> LocalSnapshotEntry {
        let name = rel_path.rsplit('/').next().unwrap_or(rel_path).to_string();
        LocalSnapshotEntry {
            rel_path: rel_path.to_string(),
            name,
            item_type: ItemType::File,
            size,
            mtime_ns: 1_700_000_000_000_000_000,
            dev: None,
            ino: None,
            sha1: None,
        }
    }

    fn make_engine(server_uri: String, store: Arc<StateStore>) -> SyncEngine {
        let client = BoxApiClient::new(
            Arc::new(StaticExecAuth),
            BoxApiConfig {
                api_base_url: server_uri.clone(),
                upload_base_url: server_uri,
                max_retries: 0,
                base_retry_delay: Duration::from_millis(1),
                request_timeout: Duration::from_secs(5),
            },
        )
        .unwrap();
        SyncEngine::new(
            client,
            store,
            TwoLaneExecutor::new(QueueConfig::default()),
            TransferConfig::default(),
            ReconcilePolicy::default(),
        )
    }

    #[test]
    fn test_is_equal_or_under_any_prefix_ci() {
        let prefixes: HashSet<String> = ["docs/archive".to_string(), "alpha".to_string()]
            .into_iter()
            .collect();
        assert!(is_equal_or_under_any_prefix_ci("Docs/Archive", &prefixes));
        assert!(is_equal_or_under_any_prefix_ci(
            "DOCS/ARCHIVE/2026/report.pdf",
            &prefixes
        ));
        assert!(is_equal_or_under_any_prefix_ci("ALPHA/sub", &prefixes));
        assert!(!is_equal_or_under_any_prefix_ci("docs/archive2", &prefixes));
        assert!(!is_equal_or_under_any_prefix_ci(
            "alphabet/file.txt",
            &prefixes
        ));
        assert!(!is_equal_or_under_any_prefix_ci("", &prefixes));
    }

    #[tokio::test]
    async fn test_topological_folder_move_and_subfolder_create_interleaving() {
        let server = wiremock::MockServer::start().await;
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
        let sync_dir = tmp.path().join("Box");
        fs::create_dir_all(&sync_dir).unwrap();
        let root = crate::startup::initialize_sync_root(
            &store,
            &MountTable::from_mount_points(["/"]),
            "0",
            "Box",
            SyncMode::ActiveTwoWay,
            &sync_dir,
            None,
        )
        .unwrap();

        // Seed two tracked folders `A` (id: f-a) and `C` (id: f-c) at root.
        let now = format_utc(Utc::now());
        for (id, rel) in [("f-a", "A"), ("f-c", "C")] {
            store
                .upsert_tracked_item(&TrackedItem {
                    box_id: id.to_string(),
                    sync_root_id: root.id,
                    parent_box_id: Some("0".to_string()),
                    item_type: ItemType::Folder,
                    rel_path: rel.to_string(),
                    name: rel.to_string(),
                    size: 0,
                    sha1: None,
                    etag: Some("0".to_string()),
                    remote_modified_at: None,
                    local_mtime_ns: None,
                    local_dev: None,
                    local_ino: None,
                    sync_state: SyncState::Synced,
                    last_synced_at: Some(now.clone()),
                    updated_at: now.clone(),
                })
                .unwrap();
        }

        // Local filesystem reflects the post-rename/post-create layout:
        // 1) `A -> B` (depth 1) + `B/new_sub` (depth 2) + `B/new_sub/note.txt`
        // 2) `create X` (depth 1) -> `C -> X/D` (depth 2) -> `create X/D/E` (depth 3) + `X/D/E/f.txt`
        fs::create_dir_all(sync_dir.join("B/new_sub")).unwrap();
        fs::write(sync_dir.join("B/new_sub/note.txt"), b"hello").unwrap();
        fs::create_dir_all(sync_dir.join("X/D/E")).unwrap();
        fs::write(sync_dir.join("X/D/E/f.txt"), b"world").unwrap();

        // Depth 1 move: A -> B
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .and(wiremock::matchers::path("/2.0/folders/f-a"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "id": "f-a", "type": "folder", "name": "B", "etag": "1",
                    "parent": { "id": "0" }
                })),
            )
            .expect(1)
            .mount(&server)
            .await;

        // Depth 1 create: X under root "0"
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/2.0/folders"))
            .and(wiremock::matchers::body_json(serde_json::json!({
                "name": "X",
                "parent": { "id": "0" }
            })))
            .respond_with(
                wiremock::ResponseTemplate::new(201).set_body_json(serde_json::json!({
                    "id": "f-x", "type": "folder", "name": "X", "etag": "0",
                    "parent": { "id": "0" }
                })),
            )
            .expect(1)
            .mount(&server)
            .await;

        // Depth 2 move: C -> X/D (parent must be "f-x")
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .and(wiremock::matchers::path("/2.0/folders/f-c"))
            .and(wiremock::matchers::body_json(serde_json::json!({
                "name": "D",
                "parent": { "id": "f-x" }
            })))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "id": "f-c", "type": "folder", "name": "D", "etag": "1",
                    "parent": { "id": "f-x" }
                })),
            )
            .expect(1)
            .mount(&server)
            .await;

        // Depth 2 create: B/new_sub (parent must be "f-a")
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/2.0/folders"))
            .and(wiremock::matchers::body_json(serde_json::json!({
                "name": "new_sub",
                "parent": { "id": "f-a" }
            })))
            .respond_with(
                wiremock::ResponseTemplate::new(201).set_body_json(serde_json::json!({
                    "id": "f-b-sub", "type": "folder", "name": "new_sub", "etag": "0",
                    "parent": { "id": "f-a" }
                })),
            )
            .expect(1)
            .mount(&server)
            .await;

        // Depth 3 create: X/D/E (parent must be "f-c")
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/2.0/folders"))
            .and(wiremock::matchers::body_json(serde_json::json!({
                "name": "E",
                "parent": { "id": "f-c" }
            })))
            .respond_with(
                wiremock::ResponseTemplate::new(201).set_body_json(serde_json::json!({
                    "id": "f-x-d-e", "type": "folder", "name": "E", "etag": "0",
                    "parent": { "id": "f-c" }
                })),
            )
            .expect(1)
            .mount(&server)
            .await;

        // Direct uploads for both files
        let up_seq = Arc::new(AtomicUsize::new(0));
        let up_seq_c = Arc::clone(&up_seq);
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/api/2.0/files/content"))
            .respond_with(move |_req: &wiremock::Request| {
                let n = up_seq_c.fetch_add(1, Ordering::SeqCst);
                wiremock::ResponseTemplate::new(201).set_body_json(serde_json::json!({
                    "entries": [{
                        "id": format!("file-up-{n}"),
                        "type": "file",
                        "name": if n == 0 { "note.txt" } else { "f.txt" },
                        "size": 5,
                        "etag": "0"
                    }]
                }))
            })
            .expect(2)
            .mount(&server)
            .await;

        let engine = make_engine(server.uri(), Arc::clone(&store));
        let actions = vec![
            SyncAction::CreateRemoteFolder {
                local: Box::new(make_local_folder("B/new_sub")),
            },
            SyncAction::CreateRemoteFolder {
                local: Box::new(make_local_folder("X")),
            },
            SyncAction::CreateRemoteFolder {
                local: Box::new(make_local_folder("X/D/E")),
            },
            SyncAction::RemoteMoveRename {
                box_id: "f-a".to_string(),
                from_rel_path: "A".to_string(),
                to_rel_path: "B".to_string(),
                new_name: "B".to_string(),
                item_type: ItemType::Folder,
                etag: Some("0".to_string()),
            },
            SyncAction::RemoteMoveRename {
                box_id: "f-c".to_string(),
                from_rel_path: "C".to_string(),
                to_rel_path: "X/D".to_string(),
                new_name: "D".to_string(),
                item_type: ItemType::Folder,
                etag: Some("0".to_string()),
            },
            SyncAction::UploadNewFile {
                local: Box::new(make_local_file("B/new_sub/note.txt", 5)),
            },
            SyncAction::UploadNewFile {
                local: Box::new(make_local_file("X/D/E/f.txt", 5)),
            },
        ];

        let report = engine
            .execute_plan(&root, &sync_dir, false, 0, actions)
            .await
            .expect(
                "interleaved folder moves and creates must succeed without MissingParentFolder",
            );
        match report {
            SyncRunReport::Completed {
                uploads,
                remote_moves,
                ..
            } => {
                assert_eq!(remote_moves, 2);
                assert_eq!(uploads, 2);
            }
            other => panic!("unexpected report: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_empty_body_409_upload_without_sibling_is_retryable_not_name_conflict() {
        let server = wiremock::MockServer::start().await;
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
        let sync_dir = tmp.path().join("Box");
        fs::create_dir_all(&sync_dir).unwrap();
        let root = crate::startup::initialize_sync_root(
            &store,
            &MountTable::from_mount_points(["/"]),
            "0",
            "Box",
            SyncMode::BackupUploadOnly,
            &sync_dir,
            None,
        )
        .unwrap();

        fs::write(sync_dir.join("edge.bin"), b"payload").unwrap();

        // Box returns empty-body HTTP 409 on upload and parent listing shows NO conflicting item.
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/api/2.0/files/content"))
            .respond_with(wiremock::ResponseTemplate::new(409).set_body_string(""))
            .expect(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/2.0/folders/0/items"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "entries": [],
                    "total_count": 0
                })),
            )
            .expect(1)
            .mount(&server)
            .await;

        let engine = make_engine(server.uri(), Arc::clone(&store));
        let err = engine
            .execute_plan(
                &root,
                &sync_dir,
                false,
                0,
                vec![SyncAction::UploadNewFile {
                    local: Box::new(make_local_file("edge.bin", 7)),
                }],
            )
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                ReconcileError::Transfer(TransferError::Api(BoxApiError::Conflict { .. }))
            ),
            "empty-body 409 without sibling must return retryable Conflict error, got {err:?}"
        );
        assert!(
            store
                .list_rejected_uploads_for_root(root.id)
                .unwrap()
                .is_empty(),
            "empty-body 409 without conflicting sibling must NOT quarantine file as NameConflict"
        );
    }

    #[tokio::test]
    async fn test_vanished_local_folder_and_move_destination_skip_cleanly() {
        let server = wiremock::MockServer::start().await;
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
        let sync_dir = tmp.path().join("Box");
        fs::create_dir_all(&sync_dir).unwrap();
        let root = crate::startup::initialize_sync_root(
            &store,
            &MountTable::from_mount_points(["/"]),
            "0",
            "Box",
            SyncMode::ActiveTwoWay,
            &sync_dir,
            None,
        )
        .unwrap();

        // Zero HTTP requests should be made when all local targets vanished before execution.
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;

        let engine = make_engine(server.uri(), Arc::clone(&store));
        let actions = vec![
            SyncAction::CreateRemoteFolder {
                local: Box::new(make_local_folder("gone/sub")),
            },
            SyncAction::RemoteMoveRename {
                box_id: "f-old".to_string(),
                from_rel_path: "old".to_string(),
                to_rel_path: "vanished_dst".to_string(),
                new_name: "vanished_dst".to_string(),
                item_type: ItemType::Folder,
                etag: Some("0".to_string()),
            },
            SyncAction::UploadNewFile {
                local: Box::new(make_local_file("gone/sub/file.txt", 12)),
            },
        ];

        let report = engine
            .execute_plan(&root, &sync_dir, false, 0, actions)
            .await
            .expect("vanished local paths must skip cleanly instead of MissingParentFolder");
        assert!(matches!(
            report,
            SyncRunReport::Completed {
                actions_executed: 0,
                uploads: 0,
                remote_moves: 0,
                ..
            }
        ));
    }
}
