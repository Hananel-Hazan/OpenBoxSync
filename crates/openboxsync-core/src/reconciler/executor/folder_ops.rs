use super::blocked_changes::problem_of_one_item;
use super::context::{
    tracked_from_box_entry, tracked_from_remote_and_path, ParentBoxResolution, ReconcileExecCtx,
};
use super::error_policy::{is_equal_or_under_any_prefix_ci, record_upload_rejection};
use super::gone_folders::SendingInto;
use super::namemap_ops::{
    collect_parent_sibling_box_names_lower, reserved_namemap_conflict_message,
    resolve_backup_target_remote_name, BackupRemoteNameLookup,
};
use crate::reconciler::planner::{
    is_equal_or_under_any_prefix, is_strict_descendant_of, normalize_local_rel_path, parent_rel_of,
};
use crate::reconciler::scanner::check_windows_incompatible_remote_path;
use crate::reconciler::*;
use crate::safe_namemap::{encode_safe_box_name, is_reserved_namemap_filename};

pub(crate) fn resolve_parent_box_id(
    rel_path: &str,
    root_box_folder_id: &str,
    folder_id_map: &HashMap<String, String>,
) -> Result<String, ReconcileError> {
    let norm = normalize_local_rel_path(rel_path);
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

pub(super) async fn create_or_adopt_remote_folder(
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

pub(super) fn resolve_transfer_parent_or_skip_vanished(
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
        let local_snap = snapshot_single_local_with_inodes(
            &rel_path_to_local_path(root_dir, &accum),
            &accum,
            trust_inodes,
        )
        .ok();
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

fn record_rejected_folder_creation(
    store: &StateStore,
    ctx: &mut ReconcileExecCtx<'_>,
    rel_path: String,
    mtime_ns: i64,
    reason: UploadRejectionReason,
    category: &str,
    warn_msg: String,
) -> Result<(), ReconcileError> {
    record_upload_rejection(
        store,
        ctx.root.id,
        &rel_path,
        ItemType::Folder,
        0,
        mtime_ns,
        reason,
        category,
        &warn_msg,
    )?;
    ctx.rejected_folder_prefixes
        .push((rel_path, reason, warn_msg));
    ctx.uploads_rejected += 1;
    Ok(())
}

impl SyncEngine {
    async fn heal_single_ancestor_folder(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        current_parent: &str,
        accum: &str,
        segment: &str,
    ) -> Result<ParentBoxResolution, ReconcileError> {
        let root_id = ctx.root.id;
        let anc_local = rel_path_to_local_path(ctx.root_dir, accum);
        let anc_os = to_os_fs_path(&anc_local);
        let anc_meta = match fs::symlink_metadata(&anc_os) {
            Ok(m) if m.is_dir() && !m.file_type().is_symlink() => m,
            Ok(_) => {
                ctx.skipped_vanished_folder_prefixes.push(accum.to_string());
                let msg = format!(
                    "Skipped healing folder '{accum}' because local path is no longer a directory"
                );
                let _ = self.store.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Info,
                    category: "upload_skipped_local".to_string(),
                    sync_root_id: Some(root_id),
                    box_id: None,
                    rel_path: Some(accum.to_string()),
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
                ctx.skipped_vanished_folder_prefixes.push(accum.to_string());
                let msg = format!(
                    "Skipped healing folder '{accum}' because local directory was removed before sync"
                );
                let _ = self.store.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Info,
                    category: "upload_skipped_local".to_string(),
                    sync_root_id: Some(root_id),
                    box_id: None,
                    rel_path: Some(accum.to_string()),
                    message: msg,
                    details_json: None,
                });
                return Ok(ParentBoxResolution::VanishedLocal);
            }
            Err(e) => return Err(ReconcileError::Io(e)),
        };
        let anc_mtime_ns = metadata_mtime_ns(&anc_meta).unwrap_or(0);

        if ctx.guard_reserved_namemap && is_reserved_namemap_filename(segment) {
            let warn_msg = reserved_namemap_conflict_message(accum);
            record_rejected_folder_creation(
                &self.store,
                ctx,
                accum.to_string(),
                anc_mtime_ns,
                UploadRejectionReason::NameConflict,
                "name_conflict",
                warn_msg,
            )?;
            return Ok(ParentBoxResolution::RejectedParent {
                ancestor_prefix: accum.to_string(),
                reason: UploadRejectionReason::NameConflict,
            });
        }

        let anc_parent_rel = parent_rel_of(accum);
        let mut anc_remote_name = if ctx.root.sync_mode == SyncMode::BackupUploadOnly
            && (ctx.name_policy.is_safe_map() || validate_box_item_name(segment).is_err())
        {
            match resolve_backup_target_remote_name(
                &self.store,
                BackupRemoteNameLookup {
                    root_id,
                    root_dir: ctx.root_dir,
                    target_parent_box_id: current_parent,
                    target_parent_rel: anc_parent_rel,
                    local_name: segment,
                    item_type: ItemType::Folder,
                    exclude_box_id: None,
                    existing_local_name: None,
                    existing_remote_name: None,
                    existing_remote_encoding: None,
                    name_policy: ctx.name_policy,
                },
            ) {
                Ok(rn) => rn,
                Err(invalid_reason) => {
                    let warn_msg = format!(
                        "Skipped '{accum}' because its name is unsupported by Box ({invalid_reason})"
                    );
                    record_rejected_folder_creation(
                        &self.store,
                        ctx,
                        accum.to_string(),
                        anc_mtime_ns,
                        UploadRejectionReason::InvalidName,
                        "invalid_name",
                        warn_msg,
                    )?;
                    return Ok(ParentBoxResolution::RejectedParent {
                        ancestor_prefix: accum.to_string(),
                        reason: UploadRejectionReason::InvalidName,
                    });
                }
            }
        } else {
            None
        };
        let effective_box_segment = anc_remote_name.as_deref().unwrap_or(segment);

        let created = match await_cancellable_api(
            ctx.cancel,
            create_or_adopt_remote_folder(&self.client, current_parent, effective_box_segment),
        )
        .await
        {
            Ok(entry) => {
                if self
                    .store
                    .has_split_backups_for_root(root_id)
                    .unwrap_or(false)
                {
                    if let Some(split_rec) = self.store.get_split_backup_by_folder_id(&entry.id)? {
                        let warn_msg = format!(
                            "Cannot create folder '{accum}': name collides with OpenBoxSync split backup folder for '{}'. Rename or move the local folder to sync.",
                            split_rec.rel_path
                        );
                        record_rejected_folder_creation(
                            &self.store,
                            ctx,
                            accum.to_string(),
                            anc_mtime_ns,
                            UploadRejectionReason::NameConflict,
                            "name_conflict",
                            warn_msg,
                        )?;
                        return Ok(ParentBoxResolution::RejectedParent {
                            ancestor_prefix: accum.to_string(),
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
                record_rejected_folder_creation(
                    &self.store,
                    ctx,
                    accum.to_string(),
                    anc_mtime_ns,
                    UploadRejectionReason::Forbidden,
                    "upload_rejected",
                    warn_msg,
                )?;
                return Ok(ParentBoxResolution::RejectedParent {
                    ancestor_prefix: accum.to_string(),
                    reason: UploadRejectionReason::Forbidden,
                });
            }
            Err(ReconcileError::Api(BoxApiError::StorageQuotaExceeded {
                status, message, ..
            })) => {
                let warn_msg = format!(
                    "Cannot create folder '{accum}': Box storage quota is full (HTTP {status}: {message}). Local folder kept untouched."
                );
                record_rejected_folder_creation(
                    &self.store,
                    ctx,
                    accum.to_string(),
                    anc_mtime_ns,
                    UploadRejectionReason::StorageQuotaExceeded,
                    "upload_rejected",
                    warn_msg,
                )?;
                return Ok(ParentBoxResolution::RejectedParent {
                    ancestor_prefix: accum.to_string(),
                    reason: UploadRejectionReason::StorageQuotaExceeded,
                });
            }
            Err(ReconcileError::Api(ref err @ BoxApiError::Conflict { ref message, .. }))
                if err.is_item_name_in_use() =>
            {
                let warn_msg = format!(
                    "Cannot create folder '{accum}': name conflicts with an existing item on Box (HTTP 409: {message}). Rename the local folder to sync."
                );
                record_rejected_folder_creation(
                    &self.store,
                    ctx,
                    accum.to_string(),
                    anc_mtime_ns,
                    UploadRejectionReason::NameConflict,
                    "name_conflict",
                    warn_msg,
                )?;
                return Ok(ParentBoxResolution::RejectedParent {
                    ancestor_prefix: accum.to_string(),
                    reason: UploadRejectionReason::NameConflict,
                });
            }
            Err(ReconcileError::Api(BoxApiError::Api {
                status: 400,
                code: Some(ref code),
                ref message,
                ..
            })) if matches!(code.as_str(), "item_name_too_long" | "item_name_invalid") => {
                if ctx.root.sync_mode == SyncMode::BackupUploadOnly
                    && ctx.name_policy.is_safe_map()
                    && anc_remote_name.is_none()
                {
                    let siblings = collect_parent_sibling_box_names_lower(
                        &self.store,
                        root_id,
                        ctx.root_dir,
                        current_parent,
                        anc_parent_rel,
                        Some(segment),
                        None,
                    );
                    let safe_seg = encode_safe_box_name(segment, ItemType::Folder, &siblings);
                    match await_cancellable_api(
                        ctx.cancel,
                        create_or_adopt_remote_folder(&self.client, current_parent, &safe_seg),
                    )
                    .await
                    {
                        Ok(entry) => {
                            anc_remote_name = Some(safe_seg);
                            entry
                        }
                        Err(ReconcileError::Api(BoxApiError::Api {
                            status: 400,
                            code: Some(ref retry_code),
                            ref message,
                            ..
                        })) if matches!(
                            retry_code.as_str(),
                            "item_name_too_long" | "item_name_invalid"
                        ) =>
                        {
                            let warn_msg = format!(
                                "Cannot create folder '{accum}': Box rejected even the safe-mapped folder name (HTTP 400 {retry_code}: {message}). Rename the local folder to sync."
                            );
                            record_rejected_folder_creation(
                                &self.store,
                                ctx,
                                accum.to_string(),
                                anc_mtime_ns,
                                UploadRejectionReason::InvalidName,
                                "invalid_name",
                                warn_msg,
                            )?;
                            return Ok(ParentBoxResolution::RejectedParent {
                                ancestor_prefix: accum.to_string(),
                                reason: UploadRejectionReason::InvalidName,
                            });
                        }
                        Err(err) => return Err(err),
                    }
                } else {
                    let warn_msg = format!(
                        "Cannot create folder '{accum}': Box rejected the folder name (HTTP 400 {code}: {message}). Rename the local folder to sync."
                    );
                    record_rejected_folder_creation(
                        &self.store,
                        ctx,
                        accum.to_string(),
                        anc_mtime_ns,
                        UploadRejectionReason::InvalidName,
                        "invalid_name",
                        warn_msg,
                    )?;
                    return Ok(ParentBoxResolution::RejectedParent {
                        ancestor_prefix: accum.to_string(),
                        reason: UploadRejectionReason::InvalidName,
                    });
                }
            }
            Err(err) => return Err(err),
        };

        let mut local_snap =
            snapshot_single_local_with_inodes(&anc_local, accum, ctx.trust_inodes).ok();
        if let Some(ref mut snap) = local_snap {
            snap.remote_name = anc_remote_name.clone();
        }
        let tracked = tracked_from_box_entry(
            root_id,
            &created,
            accum,
            local_snap.as_ref(),
            None,
            Some(current_parent),
        );
        if tracked.remote_name.is_some() {
            ctx.dirty_namemap_parents.mark(
                &self.store,
                current_parent.to_string(),
                anc_parent_rel.to_string(),
            );
        }
        self.store.upsert_tracked_item(&tracked)?;
        ctx.folder_id_map
            .insert(accum.to_string(), created.id.clone());
        Ok(ParentBoxResolution::Found(created.id))
    }

    pub(super) async fn resolve_or_heal_parent_box_id(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        rel_path: &str,
    ) -> Result<ParentBoxResolution, ReconcileError> {
        let root_id = ctx.root.id;
        let root_box_folder_id = ctx.root.box_folder_id.as_str();
        let missing_parent =
            match resolve_parent_box_id(rel_path, root_box_folder_id, &ctx.folder_id_map) {
                Ok(parent_id) => return Ok(ParentBoxResolution::Found(parent_id)),
                Err(ReconcileError::MissingParentFolder(mp)) => mp,
                Err(other) => return Err(other),
            };

        check_cancelled(ctx.cancel)?;
        if is_equal_or_under_any_prefix(&missing_parent, &ctx.skipped_vanished_folder_prefixes) {
            return Ok(ParentBoxResolution::VanishedLocal);
        }
        if let Some((anc_pfx, anc_reason, _)) =
            ctx.rejected_folder_prefixes.iter().find(|(pfx, _, _)| {
                missing_parent == *pfx || is_strict_descendant_of(&missing_parent, pfx)
            })
        {
            return Ok(ParentBoxResolution::RejectedParent {
                ancestor_prefix: anc_pfx.clone(),
                reason: *anc_reason,
            });
        }
        if is_equal_or_under_any_prefix_ci(&missing_parent, &ctx.blocked_replacement_paths_lower) {
            return Ok(ParentBoxResolution::RejectedParent {
                ancestor_prefix: missing_parent,
                reason: UploadRejectionReason::Forbidden,
            });
        }

        let item_os = to_os_fs_path(&rel_path_to_local_path(ctx.root_dir, rel_path));
        let parent_os = to_os_fs_path(&rel_path_to_local_path(ctx.root_dir, &missing_parent));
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
                ctx.skipped_vanished_folder_prefixes
                    .push(missing_parent.clone());
            }
            let msg = if parent_missing_or_not_dir {
                format!(
                    "Skipped '{rel_path}' because local parent folder '{missing_parent}' was removed or changed type before sync"
                )
            } else {
                format!("Skipped '{rel_path}' because local path was removed before sync")
            };
            tracing::info!(root_id, rel_path, missing_parent = %missing_parent, "{msg}");
            let _ = self.store.log_activity(&NewActivityEntry {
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
        let norm = normalize_local_rel_path(rel_path);
        let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() <= 1 {
            return Ok(ParentBoxResolution::Found(root_box_folder_id.to_string()));
        }
        let mut current_parent = root_box_folder_id.to_string();
        let mut accum = String::new();
        for segment in &parts[..parts.len() - 1] {
            check_cancelled(ctx.cancel)?;
            accum = if accum.is_empty() {
                (*segment).to_string()
            } else {
                format!("{accum}/{segment}")
            };
            if let Some(existing_id) = ctx.folder_id_map.get(&accum) {
                current_parent = existing_id.clone();
                continue;
            }
            if is_equal_or_under_any_prefix(&accum, &ctx.skipped_vanished_folder_prefixes) {
                return Ok(ParentBoxResolution::VanishedLocal);
            }
            if let Some((anc_pfx, anc_reason, _)) = ctx
                .rejected_folder_prefixes
                .iter()
                .find(|(pfx, _, _)| accum == *pfx || is_strict_descendant_of(&accum, pfx))
            {
                return Ok(ParentBoxResolution::RejectedParent {
                    ancestor_prefix: anc_pfx.clone(),
                    reason: *anc_reason,
                });
            }
            if is_equal_or_under_any_prefix_ci(&accum, &ctx.blocked_replacement_paths_lower) {
                return Ok(ParentBoxResolution::RejectedParent {
                    ancestor_prefix: accum,
                    reason: UploadRejectionReason::Forbidden,
                });
            }
            if let Some(tracked) = self.store.get_tracked_item_by_rel_path(root_id, &accum)? {
                if tracked.item_type == ItemType::Folder {
                    ctx.folder_id_map
                        .insert(accum.clone(), tracked.box_id.clone());
                    current_parent = tracked.box_id;
                    continue;
                }
            }
            match self
                .heal_single_ancestor_folder(ctx, &current_parent, &accum, segment)
                .await?
            {
                ParentBoxResolution::Found(created_id) => current_parent = created_id,
                other => return Ok(other),
            }
        }

        Ok(ParentBoxResolution::Found(current_parent))
    }

    pub(super) fn execute_create_local_folders(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        mut create_local_folders: Vec<RemoteSnapshotEntry>,
    ) -> Result<(), ReconcileError> {
        create_local_folders.sort_by_key(|r| path_depth(&r.rel_path));
        let mut pending_local_folder_batch: Vec<TrackedItem> =
            Vec::with_capacity(FOLDER_CREATE_DB_BATCH_SIZE);
        for remote in create_local_folders {
            if ctx.cancel.is_some_and(CancelSignal::is_cancelled) {
                if !pending_local_folder_batch.is_empty() {
                    self.store
                        .bulk_upsert_tracked_items(&pending_local_folder_batch)?;
                }
                return Err(ReconcileError::Cancelled);
            }
            if check_windows_incompatible_remote_path(
                &self.store,
                ctx.root.id,
                &remote.box_id,
                &remote.rel_path,
                self.enforce_windows_filename_rules,
            ) || is_equal_or_under_any_prefix(&remote.rel_path, &ctx.missing_local_folders)
            {
                continue;
            }
            self.notify_local_write_path(ctx.root.id, &remote.rel_path, Duration::from_millis(800));
            let local_path = rel_path_to_local_path(ctx.root_dir, &remote.rel_path);
            if let Err(err) = fs::create_dir_all(&local_path) {
                let err = ReconcileError::Io(err);
                if let Some(reason) = problem_of_one_item(&err) {
                    self.set_remote_item_aside(ctx, &remote, &remote.rel_path, reason)?;
                    continue;
                }
                if !pending_local_folder_batch.is_empty() {
                    let _ = self
                        .store
                        .bulk_upsert_tracked_items(&pending_local_folder_batch);
                }
                return Err(err);
            }
            ctx.folder_id_map
                .insert(remote.rel_path.clone(), remote.box_id.clone());
            pending_local_folder_batch.push(tracked_from_remote_and_path(
                &remote,
                ctx.root.id,
                &local_path,
                ctx.trust_inodes,
            )?);
            ctx.actions_executed += 1;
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
        Ok(())
    }

    async fn prepare_create_remote_folder_level(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        level_items: Vec<(String, String, LocalSnapshotEntry)>,
    ) -> Result<Vec<(String, String, LocalSnapshotEntry, String)>, ReconcileError> {
        let mut ready_items = Vec::with_capacity(level_items.len());
        let mut skipped_folder_rejections: Vec<NewRejectedUpload> = Vec::new();
        for (rel_path, name, local) in level_items {
            if ctx.guard_reserved_namemap && is_reserved_namemap_filename(&name) {
                let warn_msg = reserved_namemap_conflict_message(&rel_path);
                record_rejected_folder_creation(
                    &self.store,
                    ctx,
                    rel_path,
                    local.mtime_ns,
                    UploadRejectionReason::NameConflict,
                    "name_conflict",
                    warn_msg,
                )?;
                ctx.completed_create_remote += 1;
                continue;
            }
            if is_equal_or_under_any_prefix_ci(&rel_path, &ctx.blocked_replacement_paths_lower) {
                ctx.completed_create_remote += 1;
                continue;
            }
            if is_equal_or_under_any_prefix(&rel_path, &ctx.skipped_vanished_folder_prefixes) {
                ctx.completed_create_remote += 1;
                continue;
            }
            if ctx
                .reverted_403_folder_prefixes
                .iter()
                .any(|(_, to_pfx)| is_strict_descendant_of(&rel_path, to_pfx))
            {
                ctx.completed_create_remote += 1;
                continue;
            }
            if let Some((anc_pfx, anc_reason, _)) = ctx
                .rejected_folder_prefixes
                .iter()
                .find(|(pfx, _, _)| is_strict_descendant_of(&rel_path, pfx))
            {
                let msg = format!(
                    "Skipped creating folder '{rel_path}' because parent folder '{anc_pfx}' was rejected ({})",
                    anc_reason.short_label()
                );
                skipped_folder_rejections.push(NewRejectedUpload {
                    sync_root_id: ctx.root.id,
                    rel_path,
                    item_type: ItemType::Folder,
                    size: 0,
                    mtime_ns: local.mtime_ns,
                    reason: *anc_reason,
                    message: msg,
                });
                ctx.completed_create_remote += 1;
                continue;
            }
            // Skip folders that vanished or ceased to be directories between disk scan
            // and Box folder creation so ephemeral temp directories never create zombie
            // folders on Box or trigger MissingParentFolder on vanished descendants.
            let local_dir_path = to_os_fs_path(&rel_path_to_local_path(ctx.root_dir, &rel_path));
            match fs::symlink_metadata(&local_dir_path) {
                Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
                Ok(_) => {
                    ctx.skipped_vanished_folder_prefixes.push(rel_path.clone());
                    let _ = self.store.log_activity(&NewActivityEntry {
                        level: ActivityLevel::Info,
                        category: "upload_skipped_local".to_string(),
                        sync_root_id: Some(ctx.root.id),
                        box_id: None,
                        rel_path: Some(rel_path),
                        message:
                            "Skipped creating folder on Box because local path is no longer a directory"
                                .to_string(),
                        details_json: None,
                    });
                    ctx.completed_create_remote += 1;
                    continue;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    ctx.skipped_vanished_folder_prefixes.push(rel_path.clone());
                    let _ = self.store.log_activity(&NewActivityEntry {
                        level: ActivityLevel::Info,
                        category: "upload_skipped_local".to_string(),
                        sync_root_id: Some(ctx.root.id),
                        box_id: None,
                        rel_path: Some(rel_path),
                        message:
                            "Skipped creating folder on Box because local directory was removed before sync"
                                .to_string(),
                        details_json: None,
                    });
                    ctx.completed_create_remote += 1;
                    continue;
                }
                Err(_) => {}
            }

            let parent_id = match self.resolve_or_heal_parent_box_id(ctx, &rel_path).await? {
                ParentBoxResolution::Found(pid) => pid,
                ParentBoxResolution::VanishedLocal => {
                    ctx.skipped_vanished_folder_prefixes.push(rel_path);
                    ctx.completed_create_remote += 1;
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
                        sync_root_id: ctx.root.id,
                        rel_path,
                        item_type: ItemType::Folder,
                        size: 0,
                        mtime_ns: local.mtime_ns,
                        reason,
                        message: msg,
                    });
                    ctx.completed_create_remote += 1;
                    continue;
                }
            };
            ready_items.push((rel_path, name, local, parent_id));
        }
        if !skipped_folder_rejections.is_empty() {
            self.store
                .bulk_upsert_rejected_uploads(&skipped_folder_rejections)?;
        }
        Ok(ready_items)
    }

    pub(super) async fn execute_create_remote_folders_batch(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        level_items: Vec<(String, String, LocalSnapshotEntry)>,
    ) -> Result<(), ReconcileError> {
        check_cancelled(ctx.cancel)?;
        let ready_items = self
            .prepare_create_remote_folder_level(ctx, level_items)
            .await?;

        let mut pending_iter = ready_items.into_iter();
        let mut in_flight = FuturesUnordered::new();
        let mut pending_tracked_batch: Vec<TrackedItem> =
            Vec::with_capacity(FOLDER_CREATE_DB_BATCH_SIZE);

        loop {
            let target_conc = self
                .client
                .effective_crawl_concurrency(DEFAULT_REMOTE_FOLDER_CREATE_CONCURRENCY);
            while in_flight.len() < target_conc {
                if ctx.cancel.is_some_and(CancelSignal::is_cancelled) {
                    break;
                }
                let Some((rel_path, name, local, parent_id)) = pending_iter.next() else {
                    break;
                };
                let effective_box_name = local
                    .remote_name
                    .as_deref()
                    .filter(|rn| *rn != name.as_str())
                    .map(str::to_string)
                    .unwrap_or(name);
                let client = self.client.clone();
                in_flight.push(async move {
                    let res =
                        create_or_adopt_remote_folder(&client, &parent_id, &effective_box_name)
                            .await;
                    (rel_path, local, parent_id, res)
                });
            }

            if in_flight.is_empty() {
                break;
            }

            let next_item = if let Some(sig) = ctx.cancel {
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

            ctx.completed_create_remote += 1;
            let total_create_remote = ctx.total_create_remote;
            let completed_create_remote = ctx.completed_create_remote;
            if total_create_remote > 1
                && (total_create_remote <= 50
                    || completed_create_remote == 1
                    || completed_create_remote.is_multiple_of(10)
                    || completed_create_remote == total_create_remote)
            {
                emit_progress(
                    ctx.progress,
                    format!(
                        "Creating folders on Box ({completed_create_remote}/{total_create_remote}): {rel_path}"
                    ),
                    Some(completed_create_remote),
                    Some(total_create_remote),
                );
            }

            match res {
                Ok(entry) => {
                    if ctx.root.sync_mode == SyncMode::BackupUploadOnly
                        && self
                            .store
                            .has_split_backups_for_root(ctx.root.id)
                            .unwrap_or(false)
                    {
                        if let Some(split_rec) =
                            self.store.get_split_backup_by_folder_id(&entry.id)?
                        {
                            let warn_msg = format!(
                                "Cannot create folder '{rel_path}': name collides with OpenBoxSync split backup folder for '{}'. Rename or move the local folder to sync.",
                                split_rec.rel_path
                            );
                            record_rejected_folder_creation(
                                &self.store,
                                ctx,
                                rel_path,
                                local.mtime_ns,
                                UploadRejectionReason::NameConflict,
                                "name_conflict",
                                warn_msg,
                            )?;
                            continue;
                        }
                    }
                    if ctx.existing_rejected_folder_rels.remove(&rel_path) {
                        let _ = self.store.delete_rejected_upload(ctx.root.id, &rel_path);
                    }
                    ctx.folder_id_map.insert(rel_path.clone(), entry.id.clone());
                    let tracked = tracked_from_box_entry(
                        ctx.root.id,
                        &entry,
                        &rel_path,
                        Some(&local),
                        None,
                        Some(&parent_id),
                    );
                    if tracked.remote_name.is_some() {
                        ctx.dirty_namemap_parents.mark(
                            &self.store,
                            parent_id.clone(),
                            parent_rel_of(&rel_path).to_string(),
                        );
                    }
                    pending_tracked_batch.push(tracked);
                    ctx.actions_executed += 1;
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
                    record_rejected_folder_creation(
                        &self.store,
                        ctx,
                        rel_path,
                        local.mtime_ns,
                        UploadRejectionReason::Forbidden,
                        "upload_rejected",
                        warn_msg,
                    )?;
                }
                Err(BoxApiError::StorageQuotaExceeded {
                    status, message, ..
                }) => {
                    let warn_msg = format!(
                        "Cannot create folder '{rel_path}': Box storage quota is full (HTTP {status}: {message}). Local folder kept untouched."
                    );
                    record_rejected_folder_creation(
                        &self.store,
                        ctx,
                        rel_path,
                        local.mtime_ns,
                        UploadRejectionReason::StorageQuotaExceeded,
                        "upload_rejected",
                        warn_msg,
                    )?;
                }
                Err(ref err @ BoxApiError::Conflict { ref message, .. })
                    if err.is_item_name_in_use() =>
                {
                    let warn_msg = format!(
                        "Cannot create folder '{rel_path}': name conflicts with an existing item on Box (HTTP 409: {message}). Rename the local folder to sync."
                    );
                    record_rejected_folder_creation(
                        &self.store,
                        ctx,
                        rel_path,
                        local.mtime_ns,
                        UploadRejectionReason::NameConflict,
                        "name_conflict",
                        warn_msg,
                    )?;
                }
                Err(BoxApiError::Api {
                    status: 400,
                    code: Some(ref code),
                    ref message,
                    ..
                }) if matches!(code.as_str(), "item_name_too_long" | "item_name_invalid") => {
                    if ctx.root.sync_mode == SyncMode::BackupUploadOnly
                        && ctx.name_policy.is_safe_map()
                        && local.remote_name.is_none()
                    {
                        let p_rel = parent_rel_of(&rel_path);
                        let siblings = collect_parent_sibling_box_names_lower(
                            &self.store,
                            ctx.root.id,
                            ctx.root_dir,
                            &parent_id,
                            p_rel,
                            Some(&local.name),
                            None,
                        );
                        let safe_name =
                            encode_safe_box_name(&local.name, ItemType::Folder, &siblings);
                        match await_cancellable_api(
                            ctx.cancel,
                            create_or_adopt_remote_folder(&self.client, &parent_id, &safe_name),
                        )
                        .await
                        {
                            Ok(entry) => {
                                let mut mapped_local = local;
                                mapped_local.remote_name = Some(safe_name);
                                if ctx.existing_rejected_folder_rels.remove(&rel_path) {
                                    let _ =
                                        self.store.delete_rejected_upload(ctx.root.id, &rel_path);
                                }
                                ctx.folder_id_map.insert(rel_path.clone(), entry.id.clone());
                                let tracked = tracked_from_box_entry(
                                    ctx.root.id,
                                    &entry,
                                    &rel_path,
                                    Some(&mapped_local),
                                    None,
                                    Some(&parent_id),
                                );
                                ctx.dirty_namemap_parents.mark(
                                    &self.store,
                                    parent_id.clone(),
                                    p_rel.to_string(),
                                );
                                pending_tracked_batch.push(tracked);
                                ctx.actions_executed += 1;
                                if pending_tracked_batch.len() >= FOLDER_CREATE_DB_BATCH_SIZE {
                                    self.store
                                        .bulk_upsert_tracked_items(&pending_tracked_batch)?;
                                    pending_tracked_batch.clear();
                                }
                            }
                            Err(ReconcileError::Cancelled) => {
                                if !pending_tracked_batch.is_empty() {
                                    self.store
                                        .bulk_upsert_tracked_items(&pending_tracked_batch)?;
                                }
                                return Err(ReconcileError::Cancelled);
                            }
                            Err(ReconcileError::Api(BoxApiError::Api {
                                status: 400,
                                code: Some(ref retry_code),
                                ref message,
                                ..
                            })) if matches!(
                                retry_code.as_str(),
                                "item_name_too_long" | "item_name_invalid"
                            ) =>
                            {
                                let warn_msg = format!(
                                    "Cannot create folder '{rel_path}': Box rejected even the safe-mapped folder name (HTTP 400 {retry_code}: {message}). Rename the local folder to sync."
                                );
                                record_rejected_folder_creation(
                                    &self.store,
                                    ctx,
                                    rel_path,
                                    local.mtime_ns,
                                    UploadRejectionReason::InvalidName,
                                    "invalid_name",
                                    warn_msg,
                                )?;
                            }
                            Err(err) => {
                                if !pending_tracked_batch.is_empty() {
                                    self.store
                                        .bulk_upsert_tracked_items(&pending_tracked_batch)?;
                                }
                                return Err(err);
                            }
                        }
                    } else {
                        let warn_msg = format!(
                            "Cannot create folder '{rel_path}': Box rejected the folder name (HTTP 400 {code}: {message}). Rename the local folder to sync."
                        );
                        record_rejected_folder_creation(
                            &self.store,
                            ctx,
                            rel_path,
                            local.mtime_ns,
                            UploadRejectionReason::InvalidName,
                            "invalid_name",
                            warn_msg,
                        )?;
                    }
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
                    let sending = SendingInto {
                        client: &self.client,
                        store: &self.store,
                        root_id: ctx.root.id,
                        sync_mode: ctx.root.sync_mode,
                        rel_path: &rel_path,
                    };
                    return Err(sending.heal(ReconcileError::Api(err)).await);
                }
            }
        }

        if !pending_tracked_batch.is_empty() {
            self.store
                .bulk_upsert_tracked_items(&pending_tracked_batch)?;
        }
        Ok(())
    }
}
