use super::context::{
    remote_snapshot_from_entry, tracked_from_box_entry, tracked_from_download,
    ProtectedDeleteRules, ReconcileExecCtx,
};
use super::error_policy::{is_folder_not_empty_error, record_upload_rejection};
use super::folder_ops::{path_depth, resolve_parent_box_id};
use super::local_moves::{
    remove_empty_dir_if_possible_async, rename_with_lock_retry_async, unlink_local_path_async,
};
use crate::reconciler::planner::{
    is_equal_or_under_any_prefix, normalize_local_rel_path, parent_rel_of,
};
use crate::reconciler::*;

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

/// Partitions any type-replacement or case-only replacement remote deletes (where a tracked
/// File was replaced locally by a Folder, a tracked Folder was replaced by a File, or a
/// case-collision winner like `report.pdf` was deleted so `Report.pdf` can upload) so the
/// old remote Box item is removed BEFORE creating the replacement folder or uploading the
/// replacement file.
pub(super) fn partition_pre_replacement_deletes(
    delete_remotes: Vec<SyncAction>,
    create_remote_folders: &[SyncAction],
    transfers: &[SyncAction],
) -> (Vec<SyncAction>, Vec<SyncAction>) {
    if delete_remotes.is_empty() {
        return (Vec::new(), delete_remotes);
    }
    let mut replacement_target_rels_lower: HashSet<String> = HashSet::new();
    for a in create_remote_folders {
        if let SyncAction::CreateRemoteFolder { local } = a {
            replacement_target_rels_lower.insert(local.rel_path.to_ascii_lowercase());
        }
    }
    for a in transfers {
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
    let mut pre_replacement_deletes = Vec::new();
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
    (pre_replacement_deletes, deferred_delete_remotes)
}

impl SyncEngine {
    pub(in crate::reconciler) fn collect_protected_delete_rules(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
    ) -> Result<ProtectedDeleteRules, ReconcileError> {
        let mut rules = ProtectedDeleteRules::default();
        for ex in self.store.list_exclusion_rules(root.id)? {
            match ex.rule_type {
                ExclusionRuleType::RelPath => {
                    let norm = normalize_local_rel_path(&ex.pattern);
                    if !norm.is_empty() {
                        rules.rel_prefixes.push(norm);
                    }
                }
                ExclusionRuleType::BoxItemId => {
                    let trimmed = ex.pattern.trim();
                    if !trimmed.is_empty() {
                        rules.box_item_ids.insert(trimmed.to_string());
                    }
                }
                ExclusionRuleType::Glob => {
                    if !ex.pattern.trim().is_empty() {
                        rules.has_glob_exclusions = true;
                    }
                }
            }
        }
        let nested = self.collect_nested_online_only_rel_prefixes(root, root_dir)?;
        rules.rel_prefixes.extend(nested);
        Ok(rules)
    }

    pub(in crate::reconciler) async fn delete_remote_item_or_split_backup(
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
            // Ordinary folder deletes ALWAYS use `recursive = false` so excluded, deselected, or
            // remote-only Box children can never be recursively trashed. (Verified recursive folder
            // trashing is strictly isolated to the exclusion-checked fast path.)
            ItemType::Folder => Ok(self.client.delete_folder(box_id, false, etag).await),
        }
    }

    fn lookup_deleted_mapped_parent(
        &self,
        root: &SyncRoot,
        box_id: &str,
        rel_path: &str,
    ) -> Result<Option<(String, String)>, ReconcileError> {
        if root.sync_mode == SyncMode::BackupUploadOnly
            && self
                .store
                .has_mapped_names_for_root(root.id)
                .unwrap_or(false)
        {
            Ok(self
                .store
                .get_tracked_item_by_box_id(box_id)?
                .filter(|t| t.remote_name.is_some())
                .map(|t| {
                    (
                        t.parent_box_id
                            .unwrap_or_else(|| root.box_folder_id.clone()),
                        parent_rel_of(rel_path).to_string(),
                    )
                }))
        } else {
            Ok(None)
        }
    }

    pub(super) async fn execute_pre_replacement_deletes(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        mut pre_replacement_deletes: Vec<SyncAction>,
    ) -> Result<(), ReconcileError> {
        if pre_replacement_deletes.is_empty() {
            return Ok(());
        }
        check_cancelled(ctx.cancel)?;
        self.verify_sync_root_marker(ctx.root, ctx.root_dir)?;
        pre_replacement_deletes.sort_by(|a, b| match (a, b) {
            (
                SyncAction::DeleteRemote { rel_path: pa, .. },
                SyncAction::DeleteRemote { rel_path: pb, .. },
            ) => path_depth(pb).cmp(&path_depth(pa)).then_with(|| pb.cmp(pa)),
            _ => std::cmp::Ordering::Equal,
        });
        for action in pre_replacement_deletes {
            check_cancelled(ctx.cancel)?;
            if let SyncAction::DeleteRemote {
                box_id,
                rel_path,
                item_type,
                etag,
            } = action
            {
                if item_type == ItemType::Folder
                    && ctx
                        .protected_delete_rules
                        .encloses_or_matches(&rel_path, &box_id)
                {
                    ctx.folder_id_map.remove(&rel_path);
                    self.store.delete_tracked_item(&box_id)?;
                    let warn_msg = format!(
                        "Preserved Box folder '{rel_path}' because it matches or encloses excluded/Online-Only items; local replacement skipped"
                    );
                    let _ = record_upload_rejection(
                        &self.store,
                        ctx.root.id,
                        &rel_path,
                        item_type,
                        0,
                        0,
                        UploadRejectionReason::NameConflict,
                        "name_conflict",
                        &warn_msg,
                    );
                    ctx.blocked_replacement_paths_lower
                        .insert(rel_path.to_ascii_lowercase());
                    ctx.rejected_folder_prefixes.push((
                        rel_path,
                        UploadRejectionReason::NameConflict,
                        warn_msg,
                    ));
                    ctx.uploads_rejected += 1;
                    ctx.actions_executed += 1;
                    continue;
                }
                let deleted_mapped_parent =
                    self.lookup_deleted_mapped_parent(ctx.root, &box_id, &rel_path)?;
                let res = self
                    .delete_remote_item_or_split_backup(
                        ctx.root,
                        &box_id,
                        item_type,
                        etag.as_deref(),
                    )
                    .await?;
                match res {
                    Ok(()) | Err(BoxApiError::NotFound(_)) => {
                        if item_type == ItemType::Folder {
                            ctx.folder_id_map.remove(&rel_path);
                            ctx.deleted_folder_box_ids.insert(box_id.clone());
                            ctx.dirty_namemap_parents
                                .remove_deleted_folder(&self.store, &box_id);
                        }
                        if let Some((pid, prel)) = deleted_mapped_parent {
                            ctx.dirty_namemap_parents.mark(&self.store, pid, prel);
                        }
                        self.store.delete_tracked_item(&box_id)?;
                        ctx.remote_delete_count += 1;
                        ctx.actions_executed += 1;
                    }
                    Err(ref err)
                        if item_type == ItemType::Folder && is_folder_not_empty_error(err) =>
                    {
                        ctx.folder_id_map.remove(&rel_path);
                        self.store.delete_tracked_item(&box_id)?;
                        let warn_msg = format!(
                            "Preserved Box folder '{rel_path}' because it still contains excluded or remote-only items (400 folder_not_empty); local replacement skipped"
                        );
                        let _ = record_upload_rejection(
                            &self.store,
                            ctx.root.id,
                            &rel_path,
                            item_type,
                            0,
                            0,
                            UploadRejectionReason::NameConflict,
                            "name_conflict",
                            &warn_msg,
                        );
                        ctx.blocked_replacement_paths_lower
                            .insert(rel_path.to_ascii_lowercase());
                        ctx.rejected_folder_prefixes.push((
                            rel_path,
                            UploadRejectionReason::NameConflict,
                            warn_msg,
                        ));
                        ctx.uploads_rejected += 1;
                        ctx.actions_executed += 1;
                    }
                    Err(BoxApiError::Forbidden { message, .. }) => {
                        let warn_msg = format!(
                            "Cannot replace read-only Box item '{rel_path}' (HTTP 403: {message}); local replacement skipped"
                        );
                        let _ = record_upload_rejection(
                            &self.store,
                            ctx.root.id,
                            &rel_path,
                            item_type,
                            0,
                            0,
                            UploadRejectionReason::Forbidden,
                            "upload_rejected",
                            &warn_msg,
                        );
                        ctx.blocked_replacement_paths_lower
                            .insert(rel_path.to_ascii_lowercase());
                        ctx.rejected_folder_prefixes.push((
                            rel_path,
                            UploadRejectionReason::Forbidden,
                            warn_msg,
                        ));
                        ctx.uploads_rejected += 1;
                    }
                    Err(err) => return Err(ReconcileError::Api(err)),
                }
            }
        }
        Ok(())
    }

    /// Executes local deletions deepest paths first so child deletions precede parent folder deletions.
    pub(super) async fn execute_local_deletes(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        mut delete_locals: Vec<SyncAction>,
    ) -> Result<(), ReconcileError> {
        delete_locals.sort_by(|a, b| match (a, b) {
            (
                SyncAction::DeleteLocal { rel_path: pa, .. },
                SyncAction::DeleteLocal { rel_path: pb, .. },
            ) => path_depth(pb).cmp(&path_depth(pa)).then_with(|| pb.cmp(pa)),
            _ => std::cmp::Ordering::Equal,
        });
        let total_local_deletes = delete_locals.len();
        for (idx, action) in delete_locals.into_iter().enumerate() {
            check_cancelled(ctx.cancel)?;
            if let SyncAction::DeleteLocal {
                box_id,
                rel_path,
                item_type,
            } = action
            {
                if total_local_deletes > 1 {
                    emit_progress(
                        ctx.progress,
                        format!(
                            "Removing local item ({}/{total_local_deletes}): {rel_path}",
                            idx + 1
                        ),
                        Some(idx + 1),
                        Some(total_local_deletes),
                    );
                }
                self.notify_local_write_path(ctx.root.id, &rel_path, Duration::from_millis(800));
                let target = rel_path_to_local_path(ctx.root_dir, &rel_path);
                if box_id.is_empty() && item_type == ItemType::Folder {
                    remove_empty_dir_if_possible_async(&target).await?;
                } else {
                    unlink_local_path_async(&target).await?;
                }
                if !box_id.is_empty() {
                    if let Some(existing) = self.store.get_tracked_item_by_box_id(&box_id)? {
                        if existing.rel_path == rel_path {
                            self.store.delete_tracked_item(&box_id)?;
                        }
                    }
                }
                ctx.local_delete_count += 1;
                ctx.actions_executed += 1;
            }
        }
        Ok(())
    }

    async fn try_recursive_folder_deletes_fast_path(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        delete_remotes: &mut Vec<SyncAction>,
        non_delete_rel_paths: &[String],
    ) -> Result<(), ReconcileError> {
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
            check_cancelled(ctx.cancel)?;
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
            if ctx
                .protected_delete_rules
                .blocks_recursive_delete_for(&folder_rel, &folder_box_id)
            {
                continue;
            }
            let tracked_under = self
                .store
                .list_tracked_items_under_prefix(ctx.root.id, &folder_rel)?;
            let all_tracked_deleted = tracked_under
                .iter()
                .all(|t| delete_remote_ids.contains(&t.box_id));
            if !all_tracked_deleted {
                continue;
            }

            let deleted_mapped_parent =
                self.lookup_deleted_mapped_parent(ctx.root, &folder_box_id, &folder_rel)?;

            emit_progress(
                ctx.progress,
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
                    ctx.deleted_folder_box_ids.insert(folder_box_id.clone());
                    ctx.dirty_namemap_parents
                        .remove_deleted_folder(&self.store, &folder_box_id);
                    for t in &tracked_under {
                        if t.item_type == ItemType::Folder {
                            ctx.deleted_folder_box_ids.insert(t.box_id.clone());
                            ctx.dirty_namemap_parents
                                .remove_deleted_folder(&self.store, &t.box_id);
                        }
                    }
                    if let Some((pid, prel)) = deleted_mapped_parent {
                        ctx.dirty_namemap_parents.mark(&self.store, pid, prel);
                    }
                    let _ = self.store.deselect_subtree(ctx.root.id, &folder_rel)?;
                    let _ = self.store.delete_tracked_item(&folder_box_id)?;
                    let item_count = descendant_count + 1;
                    ctx.remote_delete_count += item_count;
                    ctx.actions_executed += item_count;
                    tracing::info!(
                        root = %ctx.root.name,
                        rel_path = %folder_rel,
                        box_id = %folder_box_id,
                        item_count,
                        "moved locally deleted folder to Box Trash"
                    );
                    let _ = self.store.log_activity(&NewActivityEntry {
                        level: ActivityLevel::Info,
                        category: "delete".to_string(),
                        sync_root_id: Some(ctx.root.id),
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
        Ok(())
    }

    async fn restore_read_only_deleted_file_403(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        box_id: String,
        rel_path: String,
        message: &str,
    ) -> Result<(), ReconcileError> {
        let remote_entry = self.client.get_file_info(&box_id).await?;
        let target_path = rel_path_to_local_path(ctx.root_dir, &rel_path);
        if target_path.exists() {
            let ro_rel = unique_readonly_copy_rel_path(
                ctx.root_dir,
                &rel_path,
                self.policy.effective_date(),
                &self.policy.hostname,
            );
            let ro_path = rel_path_to_local_path(ctx.root_dir, &ro_rel);
            if let Some(p) = ro_path.parent() {
                tokio::fs::create_dir_all(p).await?;
            }
            rename_with_lock_retry_async(&target_path, &ro_path).await?;
            if let Ok(ro_snap) =
                snapshot_single_local_with_inodes(&ro_path, &ro_rel, ctx.trust_inodes)
            {
                let _ = self.store.upsert_rejected_upload(&NewRejectedUpload {
                    sync_root_id: ctx.root.id,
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
            ctx.read_only_preserved += 1;
        }

        let dl = download_file_resumable(
            &self.client,
            &self.store,
            &DownloadRequest {
                sync_root_id: ctx.root.id,
                box_file_id: &box_id,
                rel_path: &rel_path,
                target_path: &target_path,
                expected_etag: remote_entry.etag.as_deref(),
                expected_sha1: remote_entry.sha1.as_deref(),
                expected_size: remote_entry.size,
                content_modified_at: remote_entry.effective_modified_at(),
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
            ctx.root.id,
            &remote_snap,
            &dl,
            ctx.trust_inodes,
        ))?;
        let _ = self.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Warn,
            category: "read_only_restored".to_string(),
            sync_root_id: Some(ctx.root.id),
            box_id: Some(box_id),
            rel_path: Some(rel_path.clone()),
            message: format!(
                "Cannot delete '{rel_path}' in read-only Box folder (HTTP 403: {message}); restored file from Box"
            ),
            details_json: None,
        });
        ctx.downloads += 1;
        ctx.read_only_restored += 1;
        ctx.actions_executed += 1;
        Ok(())
    }

    async fn restore_read_only_deleted_folder_403(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        box_id: String,
        rel_path: String,
        message: &str,
        shared_folder_map: &HashMap<String, String>,
    ) -> Result<(), ReconcileError> {
        let target_path = rel_path_to_local_path(ctx.root_dir, &rel_path);
        fs::create_dir_all(&target_path)?;
        let snap =
            snapshot_single_local_with_inodes(&target_path, &rel_path, ctx.trust_inodes).ok();
        match self.client.get_folder_info(&box_id).await {
            Ok(remote_folder) => {
                let fallback_parent =
                    resolve_parent_box_id(&rel_path, &ctx.root.box_folder_id, shared_folder_map)
                        .ok();
                self.store.upsert_tracked_item(&tracked_from_box_entry(
                    ctx.root.id,
                    &remote_folder,
                    &rel_path,
                    snap.as_ref(),
                    None,
                    fallback_parent.as_deref(),
                ))?;
            }
            Err(BoxApiError::NotFound(_)) => {
                self.store.delete_tracked_item(&box_id)?;
            }
            Err(_) => {
                if let Some(mut existing) = self.store.get_tracked_item_by_box_id(&box_id)? {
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
            sync_root_id: Some(ctx.root.id),
            box_id: Some(box_id),
            rel_path: Some(rel_path.clone()),
            message: format!(
                "Cannot delete folder '{rel_path}' in read-only Box folder (HTTP 403: {message}); restored folder locally"
            ),
            details_json: None,
        });
        ctx.local_move_count += 1;
        ctx.read_only_restored += 1;
        ctx.actions_executed += 1;
        Ok(())
    }

    pub(super) async fn execute_remote_deletes(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        mut delete_remotes: Vec<SyncAction>,
        non_delete_rel_paths: &[String],
        shared_folder_map: &HashMap<String, String>,
    ) -> Result<(), ReconcileError> {
        if delete_remotes.is_empty() {
            return Ok(());
        }
        check_cancelled(ctx.cancel)?;
        // Re-verify .openboxsync-root (or detached backup marker) UUID immediately before propagating any deletions to Box.
        self.verify_sync_root_marker(ctx.root, ctx.root_dir)?;

        self.try_recursive_folder_deletes_fast_path(ctx, &mut delete_remotes, non_delete_rel_paths)
            .await?;

        delete_remotes.sort_by(|a, b| match (a, b) {
            (
                SyncAction::DeleteRemote { rel_path: pa, .. },
                SyncAction::DeleteRemote { rel_path: pb, .. },
            ) => path_depth(pb).cmp(&path_depth(pa)).then_with(|| pb.cmp(pa)),
            _ => std::cmp::Ordering::Equal,
        });
        let total_remote_deletes = delete_remotes.len();
        for (idx, action) in delete_remotes.into_iter().enumerate() {
            check_cancelled(ctx.cancel)?;
            if let SyncAction::DeleteRemote {
                box_id,
                rel_path,
                item_type,
                etag,
            } = action
            {
                emit_progress(
                    ctx.progress,
                    format!(
                        "Deleting on Box ({}/{total_remote_deletes}): {rel_path}",
                        idx + 1
                    ),
                    Some(idx + 1),
                    Some(total_remote_deletes),
                );
                if item_type == ItemType::Folder
                    && ctx
                        .protected_delete_rules
                        .encloses_or_matches(&rel_path, &box_id)
                {
                    self.store.delete_tracked_item(&box_id)?;
                    tracing::info!(
                        root = %ctx.root.name,
                        rel_path = %rel_path,
                        box_id = %box_id,
                        "preserved Box folder matching or enclosing excluded/Online-Only items; untracked locally"
                    );
                    let _ = self.store.log_activity(&NewActivityEntry {
                        level: ActivityLevel::Info,
                        category: "delete".to_string(),
                        sync_root_id: Some(ctx.root.id),
                        box_id: Some(box_id),
                        rel_path: Some(rel_path.clone()),
                        message: format!(
                            "Preserved Box folder '{rel_path}' because it matches or encloses excluded/Online-Only items"
                        ),
                        details_json: None,
                    });
                    ctx.actions_executed += 1;
                    continue;
                }
                let deleted_mapped_parent =
                    self.lookup_deleted_mapped_parent(ctx.root, &box_id, &rel_path)?;
                let res = self
                    .delete_remote_item_or_split_backup(
                        ctx.root,
                        &box_id,
                        item_type,
                        etag.as_deref(),
                    )
                    .await?;
                match res {
                    Ok(()) | Err(BoxApiError::NotFound(_)) => {
                        if item_type == ItemType::Folder {
                            ctx.deleted_folder_box_ids.insert(box_id.clone());
                            ctx.dirty_namemap_parents
                                .remove_deleted_folder(&self.store, &box_id);
                        }
                        if let Some((pid, prel)) = deleted_mapped_parent {
                            ctx.dirty_namemap_parents.mark(&self.store, pid, prel);
                        }
                        self.store.delete_tracked_item(&box_id)?;
                        ctx.remote_delete_count += 1;
                        ctx.actions_executed += 1;
                    }
                    Err(ref err)
                        if item_type == ItemType::Folder && is_folder_not_empty_error(err) =>
                    {
                        self.store.delete_tracked_item(&box_id)?;
                        tracing::info!(
                            root = %ctx.root.name,
                            rel_path = %rel_path,
                            box_id = %box_id,
                            "Box folder still contains excluded or remote-only items (400 folder_not_empty); untracked locally and preserved on Box"
                        );
                        let _ = self.store.log_activity(&NewActivityEntry {
                            level: ActivityLevel::Info,
                            category: "delete".to_string(),
                            sync_root_id: Some(ctx.root.id),
                            box_id: Some(box_id),
                            rel_path: Some(rel_path.clone()),
                            message: format!(
                                "Preserved Box folder '{rel_path}' because it still contains excluded or remote-only items"
                            ),
                            details_json: None,
                        });
                        ctx.actions_executed += 1;
                    }
                    Err(BoxApiError::Forbidden { message, .. }) => {
                        if ctx.root.sync_mode == SyncMode::BackupUploadOnly {
                            self.store.delete_tracked_item(&box_id)?;
                            let _ = self.store.log_activity(&NewActivityEntry {
                                level: ActivityLevel::Warn,
                                category: "upload_rejected".to_string(),
                                sync_root_id: Some(ctx.root.id),
                                box_id: Some(box_id),
                                rel_path: Some(rel_path.clone()),
                                message: format!(
                                    "Cannot delete '{rel_path}' in read-only Box folder (HTTP 403: {message}); local backup directory left untouched"
                                ),
                                details_json: None,
                            });
                            ctx.uploads_rejected += 1;
                            continue;
                        }
                        self.notify_local_write_path(
                            ctx.root.id,
                            &rel_path,
                            Duration::from_secs(60),
                        );
                        match item_type {
                            ItemType::File => {
                                self.restore_read_only_deleted_file_403(
                                    ctx, box_id, rel_path, &message,
                                )
                                .await?;
                            }
                            ItemType::Folder => {
                                self.restore_read_only_deleted_folder_403(
                                    ctx,
                                    box_id,
                                    rel_path,
                                    &message,
                                    shared_folder_map,
                                )
                                .await?;
                            }
                        }
                    }
                    Err(e) => return Err(ReconcileError::Api(e)),
                }
            }
        }
        Ok(())
    }
}
