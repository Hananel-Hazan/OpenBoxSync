use super::context::{
    remote_snapshot_from_entry, tracked_from_box_entry, tracked_from_download,
    ProtectedDeleteRules, ReconcileExecCtx, UPLOAD_HEARTBEAT_LOG_INTERVAL,
    UPLOAD_HEARTBEAT_LOG_ITEMS,
};
use super::error_policy::{is_folder_not_empty_error, record_upload_rejection};
use super::folder_ops::{path_depth, resolve_parent_box_id};
use crate::reconciler::planner::{
    is_equal_or_under_any_prefix, normalize_local_rel_path, parent_rel_of,
};
use crate::reconciler::*;
use futures_util::stream::{self, StreamExt};

/// Bounded wave size for concurrent Box remote deletes (balances concurrency, SQLite batch commits,
/// progress visibility, and responsive pause/cancel/yield boundaries).
pub(in crate::reconciler) const REMOTE_DELETE_WAVE_SIZE: usize = 64;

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
                    let trimmed = ex.pattern.trim();
                    if !trimmed.is_empty() && !trimmed.starts_with('!') {
                        if let Some(prefix) =
                            crate::ignore::extract_concrete_pattern_prefix(trimmed)
                        {
                            let norm = normalize_local_rel_path(&prefix);
                            if !norm.is_empty() {
                                rules.glob_prefixes.push(norm);
                            } else {
                                rules.has_unanchored_glob_exclusions = true;
                            }
                        } else {
                            rules.has_unanchored_glob_exclusions = true;
                        }
                    }
                }
            }
        }
        let nested = self.collect_nested_online_only_rel_prefixes(root, root_dir)?;
        rules.rel_prefixes.extend(nested);
        Ok(rules)
    }

    pub(in crate::reconciler) fn effective_remote_delete_concurrency(&self) -> usize {
        let cap = self.executor.config().fast_lane_workers.clamp(1, 8);
        self.client.effective_crawl_concurrency(cap)
    }

    pub(in crate::reconciler) async fn delete_remote_item_cancellable(
        &self,
        root: &SyncRoot,
        has_split_backups: bool,
        box_id: &str,
        item_type: ItemType,
        etag: Option<&str>,
        cancel: Option<&CancelSignal>,
    ) -> Result<Result<(), BoxApiError>, ReconcileError> {
        let fut = async {
            match item_type {
                ItemType::File => {
                    if root.sync_mode == SyncMode::BackupUploadOnly && has_split_backups {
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
                // trashing is strictly isolated to the exclusion-checked fast paths.)
                ItemType::Folder => Ok(self.client.delete_folder(box_id, false, etag).await),
            }
        };
        if let Some(sig) = cancel {
            tokio::select! {
                biased;
                _ = sig.cancelled() => Err(ReconcileError::Cancelled),
                res = fut => res,
            }
        } else {
            fut.await
        }
    }

    pub(in crate::reconciler) async fn delete_remote_item_or_split_backup(
        &self,
        root: &SyncRoot,
        box_id: &str,
        item_type: ItemType,
        etag: Option<&str>,
    ) -> Result<Result<(), BoxApiError>, ReconcileError> {
        let has_split_backups = root.sync_mode == SyncMode::BackupUploadOnly
            && self
                .store
                .has_split_backups_for_root(root.id)
                .unwrap_or(false);
        self.delete_remote_item_cancellable(root, has_split_backups, box_id, item_type, etag, None)
            .await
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

    /// Remembers that a copy kept beside a read-only Box file is not to be uploaded.
    pub(super) fn record_read_only_copy(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        path: &Path,
        rel_path: String,
        message: String,
    ) {
        if let Ok(snap) = snapshot_single_local_with_inodes(path, &rel_path, ctx.trust_inodes) {
            let _ = self.store.upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: ctx.root.id,
                rel_path,
                item_type: ItemType::File,
                size: snap.size,
                mtime_ns: snap.mtime_ns,
                reason: UploadRejectionReason::Forbidden,
                message,
            });
        }
        ctx.read_only_preserved += 1;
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
        let ro_rel = unique_readonly_copy_rel_path(
            ctx.root_dir,
            &rel_path,
            self.policy.effective_date(),
            &self.policy.hostname,
        );
        let ro_path = rel_path_to_local_path(ctx.root_dir, &ro_rel);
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
                replace: ReplacePolicy::KeepEditAs(ro_path.clone()),
            },
        )
        .await?;
        if dl.kept_edit {
            self.record_read_only_copy(
                ctx,
                &ro_path,
                ro_rel,
                format!("Preserved local file before restoring read-only Box file '{rel_path}'"),
            );
        }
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

    /// Only what is certainly gone from this computer is deleted on Box. An error if the folder
    /// itself, or its drive, is not the synced one any more.
    async fn keep_what_cannot_be_looked_at(
        &self,
        ctx: &ReconcileExecCtx<'_>,
        delete_remotes: &mut Vec<SyncAction>,
    ) -> Result<(), ReconcileError> {
        let missing_disks = self.missing_disks_now(ctx.root, ctx.root_dir)?;
        let mut kept_for = std::collections::BTreeSet::new();
        delete_remotes.retain(|action| {
            let SyncAction::DeleteRemote { rel_path, .. } = action else {
                return true;
            };
            let mut disks = missing_disks_at(&missing_disks, rel_path).peekable();
            let is_kept = disks.peek().is_some();
            kept_for.extend(disks.cloned());
            !is_kept
        });
        if !kept_for.is_empty() {
            let kept_for: Vec<String> = kept_for.into_iter().collect();
            log_unreadable_scan_prefixes(&self.store, ctx.root.id, &kept_for);
        }
        let root_dir = ctx.root_dir.to_path_buf();
        let rel_paths: Vec<String> = delete_remotes
            .iter()
            .filter_map(|action| match action {
                SyncAction::DeleteRemote { rel_path, .. } => Some(rel_path.clone()),
                _ => None,
            })
            .collect();
        let unknown = tokio::task::spawn_blocking(move || {
            let mut rel_paths = rel_paths;
            rel_paths.retain(|rel_path| unknown_state(&root_dir, rel_path).is_some());
            rel_paths
        })
        .await
        .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))?;
        if !unknown.is_empty() {
            log_unreadable_scan_prefixes(&self.store, ctx.root.id, &unknown);
            delete_remotes.retain(|action| match action {
                SyncAction::DeleteRemote { rel_path, .. } => {
                    !is_equal_or_under_any_prefix(rel_path, &unknown)
                }
                _ => true,
            });
        }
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
        self.keep_what_cannot_be_looked_at(ctx, &mut delete_remotes)
            .await?;

        self.try_recursive_folder_deletes_fast_path(ctx, &mut delete_remotes, non_delete_rel_paths)
            .await?;

        if delete_remotes.is_empty() {
            return Ok(());
        }

        struct RemoteDeleteEntry {
            box_id: String,
            rel_path: String,
            item_type: ItemType,
            etag: Option<String>,
            deleted_mapped_parent: Option<(String, String)>,
        }

        let has_split_backups = ctx.root.sync_mode == SyncMode::BackupUploadOnly
            && self
                .store
                .has_split_backups_for_root(ctx.root.id)
                .unwrap_or(false);

        let mut file_entries: Vec<RemoteDeleteEntry> = Vec::new();
        let mut folders_by_depth: BTreeMap<usize, Vec<RemoteDeleteEntry>> = BTreeMap::new();
        for action in delete_remotes {
            if let SyncAction::DeleteRemote {
                box_id,
                rel_path,
                item_type,
                etag,
            } = action
            {
                let deleted_mapped_parent =
                    self.lookup_deleted_mapped_parent(ctx.root, &box_id, &rel_path)?;
                let entry = RemoteDeleteEntry {
                    box_id,
                    rel_path,
                    item_type,
                    etag,
                    deleted_mapped_parent,
                };
                match item_type {
                    ItemType::File => file_entries.push(entry),
                    ItemType::Folder => {
                        let depth = path_depth(&entry.rel_path);
                        folders_by_depth.entry(depth).or_default().push(entry);
                    }
                }
            }
        }
        file_entries.sort_by(|a, b| {
            path_depth(&b.rel_path)
                .cmp(&path_depth(&a.rel_path))
                .then_with(|| b.rel_path.cmp(&a.rel_path))
        });
        for level in folders_by_depth.values_mut() {
            level.sort_by(|a, b| b.rel_path.cmp(&a.rel_path));
        }

        // Build ordered waves: all files first (mutually independent), then folders strictly
        // deepest-first level by level so sibling folders at the same depth run concurrently while
        // children are always removed before parents.
        let total_remote_deletes =
            file_entries.len() + folders_by_depth.values().map(Vec::len).sum::<usize>();
        let mut ordered_levels: Vec<Vec<RemoteDeleteEntry>> = Vec::new();
        if !file_entries.is_empty() {
            ordered_levels.push(file_entries);
        }
        for (_, level) in folders_by_depth.into_iter().rev() {
            if !level.is_empty() {
                ordered_levels.push(level);
            }
        }

        let mut processed_total = 0usize;
        let mut last_hb_at = std::time::Instant::now();
        let mut hb_deletes_at_last = ctx.remote_delete_count;

        for mut level_entries in ordered_levels {
            while !level_entries.is_empty() {
                check_cancelled(ctx.cancel)?;
                if !self.executor.wait_if_paused_cancellable(ctx.cancel).await {
                    return Err(ReconcileError::Cancelled);
                }
                if ctx.yield_probe.is_some_and(BackupYieldProbe::should_yield) {
                    if let Some(p) = ctx.yield_probe {
                        p.mark_yielded();
                    }
                    tracing::info!(
                        root = %ctx.root.name,
                        processed = processed_total,
                        total = total_remote_deletes,
                        "yielding backup time-slice mid-remote-delete batch so queued sibling roots can sync"
                    );
                    return Ok(());
                }

                let wave_len = level_entries.len().min(REMOTE_DELETE_WAVE_SIZE);
                let wave: Vec<RemoteDeleteEntry> = level_entries.drain(..wave_len).collect();
                let mut api_wave: Vec<RemoteDeleteEntry> = Vec::with_capacity(wave.len());
                let mut protected_untrack_ids: Vec<String> = Vec::new();
                let mut last_wave_rel: Option<String> = None;

                for entry in wave {
                    last_wave_rel = Some(entry.rel_path.clone());
                    if entry.item_type == ItemType::Folder
                        && ctx
                            .protected_delete_rules
                            .encloses_or_matches(&entry.rel_path, &entry.box_id)
                    {
                        protected_untrack_ids.push(entry.box_id.clone());
                        tracing::info!(
                            root = %ctx.root.name,
                            rel_path = %entry.rel_path,
                            box_id = %entry.box_id,
                            "preserved Box folder matching or enclosing excluded/Online-Only items; untracked locally"
                        );
                        let _ = self.store.log_activity(&NewActivityEntry {
                            level: ActivityLevel::Info,
                            category: "delete".to_string(),
                            sync_root_id: Some(ctx.root.id),
                            box_id: Some(entry.box_id),
                            rel_path: Some(entry.rel_path),
                            message: "Preserved Box folder because it matches or encloses excluded/Online-Only items".to_string(),
                            details_json: None,
                        });
                        ctx.actions_executed += 1;
                        processed_total += 1;
                    } else {
                        api_wave.push(entry);
                    }
                }
                if !protected_untrack_ids.is_empty() {
                    self.store
                        .bulk_delete_tracked_items(&protected_untrack_ids)?;
                }

                if !api_wave.is_empty() {
                    let concurrency = self.effective_remote_delete_concurrency();
                    let root_ref = ctx.root;
                    let cancel_ref = ctx.cancel;
                    let outcomes: Vec<_> =
                        stream::iter(api_wave.into_iter().map(|entry| async move {
                            let res = self
                                .delete_remote_item_cancellable(
                                    root_ref,
                                    has_split_backups,
                                    &entry.box_id,
                                    entry.item_type,
                                    entry.etag.as_deref(),
                                    cancel_ref,
                                )
                                .await;
                            (entry, res)
                        }))
                        .buffer_unordered(concurrency)
                        .collect()
                        .await;

                    let mut wave_untrack_ids: Vec<String> = Vec::new();
                    let mut readonly_restores: Vec<(RemoteDeleteEntry, String)> = Vec::new();
                    let mut first_err: Option<ReconcileError> = None;

                    for (entry, call_res) in outcomes {
                        match call_res {
                            Err(err) => {
                                if first_err.is_none() || matches!(err, ReconcileError::Cancelled) {
                                    first_err = Some(err);
                                }
                            }
                            Ok(Ok(())) | Ok(Err(BoxApiError::NotFound(_))) => {
                                if entry.item_type == ItemType::Folder {
                                    ctx.deleted_folder_box_ids.insert(entry.box_id.clone());
                                    ctx.dirty_namemap_parents
                                        .remove_deleted_folder(&self.store, &entry.box_id);
                                }
                                if let Some((pid, prel)) = entry.deleted_mapped_parent {
                                    ctx.dirty_namemap_parents.mark(&self.store, pid, prel);
                                }
                                wave_untrack_ids.push(entry.box_id);
                                ctx.remote_delete_count += 1;
                                ctx.actions_executed += 1;
                                processed_total += 1;
                            }
                            Ok(Err(ref err))
                                if entry.item_type == ItemType::Folder
                                    && is_folder_not_empty_error(err) =>
                            {
                                wave_untrack_ids.push(entry.box_id.clone());
                                tracing::info!(
                                    root = %ctx.root.name,
                                    rel_path = %entry.rel_path,
                                    box_id = %entry.box_id,
                                    "Box folder still contains excluded or remote-only items (400 folder_not_empty); untracked locally and preserved on Box"
                                );
                                let _ = self.store.log_activity(&NewActivityEntry {
                                    level: ActivityLevel::Info,
                                    category: "delete".to_string(),
                                    sync_root_id: Some(ctx.root.id),
                                    box_id: Some(entry.box_id),
                                    rel_path: Some(entry.rel_path.clone()),
                                    message: format!(
                                        "Preserved Box folder '{}' because it still contains excluded or remote-only items",
                                        entry.rel_path
                                    ),
                                    details_json: None,
                                });
                                ctx.actions_executed += 1;
                                processed_total += 1;
                            }
                            Ok(Err(BoxApiError::Forbidden { message, .. })) => {
                                if ctx.root.sync_mode == SyncMode::BackupUploadOnly {
                                    wave_untrack_ids.push(entry.box_id.clone());
                                    let _ = self.store.log_activity(&NewActivityEntry {
                                        level: ActivityLevel::Warn,
                                        category: "upload_rejected".to_string(),
                                        sync_root_id: Some(ctx.root.id),
                                        box_id: Some(entry.box_id),
                                        rel_path: Some(entry.rel_path.clone()),
                                        message: format!(
                                            "Cannot delete '{}' in read-only Box folder (HTTP 403: {message}); local backup directory left untouched",
                                            entry.rel_path
                                        ),
                                        details_json: None,
                                    });
                                    ctx.uploads_rejected += 1;
                                    processed_total += 1;
                                } else {
                                    readonly_restores.push((entry, message));
                                    processed_total += 1;
                                }
                            }
                            Ok(Err(e)) => {
                                if first_err.is_none() {
                                    first_err = Some(ReconcileError::Api(e));
                                }
                            }
                        }
                    }

                    // Always commit completed deletes to SQLite before propagating any error so
                    // already-deleted Box items are never retried on resume.
                    if !wave_untrack_ids.is_empty() {
                        self.store.bulk_delete_tracked_items(&wave_untrack_ids)?;
                    }
                    if let Some(err) = first_err {
                        return Err(err);
                    }
                    for (entry, message) in readonly_restores {
                        check_cancelled(ctx.cancel)?;
                        self.notify_local_write_path(
                            ctx.root.id,
                            &entry.rel_path,
                            Duration::from_secs(60),
                        );
                        match entry.item_type {
                            ItemType::File => {
                                self.restore_read_only_deleted_file_403(
                                    ctx,
                                    entry.box_id,
                                    entry.rel_path,
                                    &message,
                                )
                                .await?;
                            }
                            ItemType::Folder => {
                                self.restore_read_only_deleted_folder_403(
                                    ctx,
                                    entry.box_id,
                                    entry.rel_path,
                                    &message,
                                    shared_folder_map,
                                )
                                .await?;
                            }
                        }
                    }
                }

                if let Some(ref sample_rel) = last_wave_rel {
                    emit_progress(
                        ctx.progress,
                        format!(
                            "Deleting on Box ({processed_total}/{total_remote_deletes}): {sample_rel}"
                        ),
                        Some(processed_total),
                        Some(total_remote_deletes),
                    );
                }
                let deletes_since_hb = ctx.remote_delete_count.saturating_sub(hb_deletes_at_last);
                let hb_elapsed = last_hb_at.elapsed();
                if deletes_since_hb > 0
                    && (deletes_since_hb >= UPLOAD_HEARTBEAT_LOG_ITEMS
                        || hb_elapsed >= UPLOAD_HEARTBEAT_LOG_INTERVAL)
                {
                    let rate = deletes_since_hb as f64 / hb_elapsed.as_secs_f64().max(0.001);
                    tracing::info!(
                        root = %ctx.root.name,
                        deleted = processed_total,
                        total = total_remote_deletes,
                        items_per_sec = format_args!("{rate:.2}"),
                        "remote delete progress heartbeat"
                    );
                    last_hb_at = std::time::Instant::now();
                    hb_deletes_at_last = ctx.remote_delete_count;
                }
            }
        }
        Ok(())
    }
}
