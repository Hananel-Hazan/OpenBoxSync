mod context;
mod delete_ops;
mod deselect_ops;
mod error_policy;
mod folder_ops;
mod local_moves;
mod namemap_ops;
mod remote_move_wave;
mod remote_moves;
#[cfg(test)]
mod tests;
mod transfer_download;
mod transfer_ops;
mod transfer_split;
mod transfer_upload;
mod transfer_waf;

pub(crate) use self::context::{
    remote_snapshot_from_entry, tracked_from_box_entry, tracked_from_download,
    tracked_from_remote_and_local, tracked_from_remote_and_path,
};
pub(in crate::reconciler) use self::context::{
    DeferredHeavySliceSink, DeferredHeavyUploadTask, ExecutePlanRequest, FolderMapScope,
    ProtectedDeleteRules, RejectedScope, TransferActionContext, TransferOutcomeKind,
    UPLOAD_DB_BATCH_FLUSH_INTERVAL, UPLOAD_DB_BATCH_MAX_ITEMS, UPLOAD_HEARTBEAT_LOG_INTERVAL,
    UPLOAD_HEARTBEAT_LOG_ITEMS,
};
pub use self::delete_ops::unlink_local_path;
pub(crate) use self::deselect_ops::verify_root_marker;
#[cfg(test)]
use self::error_policy::is_equal_or_under_any_prefix_ci;
pub(crate) use self::error_policy::record_upload_rejection;
pub(in crate::reconciler) use self::error_policy::{
    is_folder_not_empty_error, transform_actions_for_backup_upload_only,
};
pub(crate) use self::folder_ops::{ensure_remote_parents_exist, path_depth, resolve_parent_box_id};
pub(in crate::reconciler) use self::namemap_ops::{
    flush_dirty_namemap_parents_with_handles, DirtyNameMapTracker,
};
pub(in crate::reconciler) use self::transfer_ops::execute_single_transfer_action;

use self::context::{partition_plan_actions, PartitionedPlanActions, ReconcileExecCtx};
use self::delete_ops::partition_pre_replacement_deletes;
use crate::reconciler::*;
use crate::safe_namemap::IncompatibleNamePolicy;
use crate::split_backup::OversizedFilePolicy;

impl SyncEngine {
    pub(in crate::reconciler) async fn execute_plan(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        trust_inodes: bool,
        case_collisions_skipped: usize,
        actions: Vec<SyncAction>,
    ) -> Result<SyncRunReport, ReconcileError> {
        self.execute_plan_with_request(ExecutePlanRequest {
            root,
            root_dir,
            trust_inodes,
            case_collisions_skipped,
            actions,
            folder_map_scope: FolderMapScope::AllForRoot,
            deferred_heavy_sink: None,
            yield_probe: None,
            cancel: None,
            progress: None,
        })
        .await
    }

    pub(in crate::reconciler) async fn execute_plan_with_request(
        &self,
        req: ExecutePlanRequest<'_>,
    ) -> Result<SyncRunReport, ReconcileError> {
        // Heap-allocate the large reconciler executor state machine so deep sync call chains
        // never blow 2 MiB debug-test or 1 MiB Windows thread stacks.
        Box::pin(self.execute_plan_inner(req)).await
    }

    fn load_initial_folder_id_map(
        &self,
        root_id: i64,
        scope: FolderMapScope<'_>,
    ) -> Result<HashMap<String, String>, ReconcileError> {
        let mut folder_id_map = HashMap::new();
        match scope {
            FolderMapScope::None => {}
            FolderMapScope::AncestorsOnly(dir_rel) => {
                for item in self.store.list_tracked_ancestor_folders(root_id, dir_rel)? {
                    folder_id_map.insert(item.rel_path, item.box_id);
                }
            }
            FolderMapScope::PrefixAndAncestors(prefix) => {
                for item in self.store.list_tracked_folders_by_prefix(root_id, prefix)? {
                    folder_id_map.insert(item.rel_path, item.box_id);
                }
            }
            FolderMapScope::MultiplePrefixes(prefixes) => {
                for prefix in prefixes {
                    for item in self.store.list_tracked_folders_by_prefix(root_id, prefix)? {
                        folder_id_map.insert(item.rel_path, item.box_id);
                    }
                }
            }
            FolderMapScope::AllForRoot => {
                for item in self.store.list_tracked_folders_for_root(root_id)? {
                    folder_id_map.insert(item.rel_path, item.box_id);
                }
            }
        }
        Ok(folder_id_map)
    }

    fn execute_adopts_and_large_conflicts(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        adopts: Vec<SyncAction>,
        large_conflicts: Vec<SyncAction>,
    ) -> Result<(), ReconcileError> {
        if !adopts.is_empty() {
            let mut adopt_batch: Vec<TrackedItem> = Vec::with_capacity(adopts.len());
            for action in adopts {
                if let SyncAction::AdoptExisting { remote, local } = action {
                    if remote.item_type == ItemType::Folder {
                        ctx.folder_id_map
                            .insert(remote.rel_path.clone(), remote.box_id.clone());
                    }
                    adopt_batch.push(tracked_from_remote_and_local(ctx.root.id, &remote, &local));
                    ctx.actions_executed += 1;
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
                    sync_root_id: ctx.root.id,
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
                    remote_name: None,
                });
                item.rel_path = rel_path.clone();
                item.name = remote.name.clone();
                if remote.parent_box_id.is_some() {
                    item.parent_box_id = remote.parent_box_id.clone();
                }
                item.sync_state = SyncState::ConflictPendingUser;
                item.etag = remote.etag.clone().or(item.etag);
                item.sha1 = remote.sha1.clone().or(item.sha1);
                item.updated_at = format_utc(Utc::now());
                self.store.upsert_tracked_item(&item)?;
                let _ = self.store.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Warn,
                    category: "conflict_pending_user".to_string(),
                    sync_root_id: Some(ctx.root.id),
                    box_id: Some(box_id),
                    rel_path: Some(rel_path),
                    message: format!(
                        "Paused large file conflict (local={local_size} B, remote={} B) for user choice",
                        remote.size
                    ),
                    details_json: None,
                });
                ctx.large_conflicts_flagged += 1;
                ctx.actions_executed += 1;
            }
        }
        Ok(())
    }

    async fn flush_remaining_dirty_namemaps(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
    ) -> Result<(), ReconcileError> {
        if !ctx.dirty_namemap_parents.is_empty() {
            for del_fid in &ctx.deleted_folder_box_ids {
                ctx.dirty_namemap_parents
                    .remove_deleted_folder(&self.store, del_fid);
            }
            let dirty_map = ctx.dirty_namemap_parents.take_all();
            ctx.uploads_rejected += self
                .flush_dirty_namemap_parents(ctx.root.id, ctx.root_dir, dirty_map, ctx.cancel)
                .await?;
        }
        Ok(())
    }

    async fn execute_plan_inner(
        &self,
        req: ExecutePlanRequest<'_>,
    ) -> Result<SyncRunReport, ReconcileError> {
        let ExecutePlanRequest {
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
        } = req;
        check_cancelled(cancel)?;
        let oversized_policy = if root.sync_mode == SyncMode::BackupUploadOnly {
            self.store
                .get_root_oversized_file_policy(root.id)
                .unwrap_or_default()
        } else {
            OversizedFilePolicy::Skip
        };
        let name_policy = if root.sync_mode == SyncMode::BackupUploadOnly {
            self.store
                .get_root_incompatible_name_policy(root.id)
                .unwrap_or_default()
        } else {
            IncompatibleNamePolicy::Skip
        };
        let has_mapped_names = root.sync_mode == SyncMode::BackupUploadOnly
            && self
                .store
                .has_mapped_names_for_root(root.id)
                .unwrap_or(false);
        let guard_reserved_namemap = root.sync_mode == SyncMode::BackupUploadOnly
            && (name_policy.is_safe_map() || has_mapped_names);
        let actions = if root.sync_mode == SyncMode::BackupUploadOnly {
            transform_actions_for_backup_upload_only(
                &self.store,
                root.id,
                root_dir,
                trust_inodes,
                has_mapped_names,
                actions,
            )
        } else {
            actions
        };
        let folder_id_map = self.load_initial_folder_id_map(root.id, folder_map_scope)?;

        let PartitionedPlanActions {
            untracks,
            create_local_folders,
            local_moves,
            create_remote_folders,
            remote_moves,
            adopts,
            large_conflicts,
            transfers,
            delete_locals,
            delete_remotes,
            non_delete_rel_paths,
        } = partition_plan_actions(actions);

        let (pre_replacement_deletes, delete_remotes) =
            partition_pre_replacement_deletes(delete_remotes, &create_remote_folders, &transfers);
        let protected_delete_rules =
            if !pre_replacement_deletes.is_empty() || !delete_remotes.is_empty() {
                self.collect_protected_delete_rules(root, root_dir)?
            } else {
                ProtectedDeleteRules::default()
            };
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

        let mut ctx = ReconcileExecCtx {
            root,
            root_dir,
            trust_inodes,
            case_collisions_skipped,
            folder_map_scope,
            oversized_policy,
            name_policy,
            guard_reserved_namemap,
            yield_probe,
            cancel,
            progress,
            folder_id_map,
            rejected_folder_prefixes: Vec::new(),
            skipped_vanished_folder_prefixes: Vec::new(),
            blocked_replacement_paths_lower: HashSet::new(),
            existing_rejected_folder_rels,
            moved_folder_prefixes: Vec::new(),
            batch_relocated_prefixes: Vec::new(),
            reverted_403_folder_prefixes: Vec::new(),
            recovered_403_box_ids: HashSet::new(),
            dirty_namemap_parents: DirtyNameMapTracker::new(root.id),
            deleted_folder_box_ids: HashSet::new(),
            protected_delete_rules,
            actions_executed: 0,
            uploads: 0,
            downloads: 0,
            remote_move_count: 0,
            local_move_count: 0,
            remote_delete_count: 0,
            local_delete_count: 0,
            small_conflicts_resolved: 0,
            large_conflicts_flagged: 0,
            read_only_preserved: 0,
            read_only_restored: 0,
            uploads_rejected: 0,
            completed_create_remote: 0,
            total_create_remote: create_remote_folders.len(),
            completed_remote_moves: 0,
            total_remote_moves: remote_moves.len(),
        };

        if !untracks.is_empty() {
            let untrack_set: HashSet<&str> = untracks.iter().map(String::as_str).collect();
            ctx.folder_id_map
                .retain(|_, fid| !untrack_set.contains(fid.as_str()));
            ctx.actions_executed += self.store.bulk_delete_tracked_items(&untracks)?;
        }
        drop(untracks);

        self.execute_create_local_folders(&mut ctx, create_local_folders)?;
        self.execute_local_moves(&mut ctx, local_moves).await?;
        self.execute_pre_replacement_deletes(&mut ctx, pre_replacement_deletes)
            .await?;

        // Pre-register any `AdoptExisting` folders in `folder_id_map` (e.g. when both sides
        // renamed `dirA -> dirB`) so child folder creates / remote moves immediately resolve `dirB`.
        for action in &adopts {
            if let SyncAction::AdoptExisting { remote, .. } = action {
                if remote.item_type == ItemType::Folder {
                    ctx.folder_id_map.retain(|_, fid| fid != &remote.box_id);
                    ctx.folder_id_map
                        .insert(remote.rel_path.clone(), remote.box_id.clone());
                }
            }
        }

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
        self.execute_folder_moves_and_creates_wave(
            &mut ctx,
            pending_folder_moves,
            create_remote_folders,
        )
        .await?;
        self.execute_file_moves_wave(&mut ctx, file_moves).await?;
        self.execute_adopts_and_large_conflicts(&mut ctx, adopts, large_conflicts)?;

        let runnable_transfers = self.prepare_runnable_transfers(&mut ctx, transfers).await?;
        ctx.blocked_replacement_paths_lower.clear();
        ctx.blocked_replacement_paths_lower.shrink_to_fit();
        ctx.skipped_vanished_folder_prefixes.clear();
        ctx.skipped_vanished_folder_prefixes.shrink_to_fit();
        ctx.rejected_folder_prefixes.clear();
        ctx.rejected_folder_prefixes.shrink_to_fit();
        ctx.reverted_403_folder_prefixes.clear();
        ctx.reverted_403_folder_prefixes.shrink_to_fit();
        ctx.recovered_403_box_ids.clear();
        ctx.recovered_403_box_ids.shrink_to_fit();
        trim_allocator_heap();

        let can_defer_heavy = delete_locals.is_empty() && delete_remotes.is_empty();
        let (saw_split_yield, shared_folder_map) = self
            .execute_transfer_batch(
                &mut ctx,
                runnable_transfers,
                deferred_heavy_sink,
                can_defer_heavy,
            )
            .await?;
        if saw_split_yield {
            self.flush_remaining_dirty_namemaps(&mut ctx).await?;
            return Ok(ctx.into_report());
        }

        self.execute_local_deletes(&mut ctx, delete_locals).await?;
        self.execute_remote_deletes(
            &mut ctx,
            delete_remotes,
            &non_delete_rel_paths,
            &shared_folder_map,
        )
        .await?;
        self.flush_remaining_dirty_namemaps(&mut ctx).await?;

        Ok(ctx.into_report())
    }
}
