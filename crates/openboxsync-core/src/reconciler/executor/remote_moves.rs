use super::context::{
    relocated_file_record, remote_snapshot_from_entry, tracked_from_box_entry,
    tracked_from_download, ParentBoxResolution, ReconcileExecCtx,
};
use super::error_policy::{
    is_box_invalid_name_error, is_equal_or_under_any_prefix_ci, record_upload_rejection,
    split_backup_error_to_reconcile_error,
};
use super::folder_ops::resolve_parent_box_id;
use super::local_moves::{remap_folder_id_map_prefix, rename_with_lock_retry_async};
use super::namemap_ops::{
    encode_reactive_safe_name_cached, reserved_namemap_conflict_message,
    resolve_backup_target_remote_name_async, BackupRemoteNameLookup,
};
use super::transfer_ops::has_local_sibling_ci_async;
use crate::db::{TransferDirection, UnconfirmedMove};
use crate::reconciler::planner::{is_equal_or_under_any_prefix, parent_rel_of};
use crate::reconciler::*;
use crate::safe_namemap::is_reserved_namemap_filename;
use crate::split_backup::{split_folder_name_for, update_split_backup_manifest_after_rename};

struct SplitMoveParams<'a> {
    box_id: String,
    from_rel_path: String,
    to_rel_path: String,
    new_name: String,
    dst: &'a Path,
    local_snap: Option<&'a LocalSnapshotEntry>,
    split_rec: crate::db::SplitBackupRecord,
    existing_tracked_before_move: Option<TrackedItem>,
    old_remote_name: Option<String>,
    old_local_name: Option<String>,
    old_parent_box_id: String,
    old_parent_rel: String,
}

struct RemoteMoveSuccessParams<'a> {
    entry: BoxEntry,
    box_id: String,
    from_rel_path: String,
    to_rel_path: String,
    new_name: String,
    item_type: ItemType,
    new_parent_id: String,
    target_remote_name: Option<String>,
    old_remote_name: Option<String>,
    old_parent_box_id: String,
    old_parent_rel: String,
    local_snap: Option<&'a LocalSnapshotEntry>,
    existing_tracked_before_move: Option<&'a TrackedItem>,
}

struct RemoteMoveForbiddenParams<'a> {
    box_id: String,
    from_rel_path: String,
    to_rel_path: String,
    item_type: ItemType,
    dst: &'a Path,
    local_snap: Option<&'a LocalSnapshotEntry>,
    message: String,
}

struct RemoteMoveRejectionInput<'a> {
    box_id: String,
    to_rel_path: String,
    item_type: ItemType,
    local_snap: Option<&'a LocalSnapshotEntry>,
    reason: UploadRejectionReason,
    category: &'a str,
    warn_msg: String,
}

impl SyncEngine {
    fn record_remote_move_rejection(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        input: RemoteMoveRejectionInput<'_>,
    ) -> Result<(), ReconcileError> {
        let RemoteMoveRejectionInput {
            box_id,
            to_rel_path,
            item_type,
            local_snap,
            reason,
            category,
            warn_msg,
        } = input;
        let (sz, mt) = local_snap.map(|s| (s.size, s.mtime_ns)).unwrap_or((0, 0));
        record_upload_rejection(
            &self.store,
            ctx.root.id,
            &to_rel_path,
            item_type,
            sz,
            mt,
            reason,
            category,
            &warn_msg,
        )?;
        if item_type == ItemType::Folder {
            ctx.rejected_folder_prefixes
                .push((to_rel_path, reason, warn_msg));
        } else {
            ctx.recovered_403_box_ids.insert(box_id);
        }
        ctx.uploads_rejected += 1;
        Ok(())
    }

    fn handle_ancestor_reverted_or_moved_action(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        box_id: &str,
        from_rel_path: &str,
        to_rel_path: &str,
        new_name: &str,
        item_type: ItemType,
    ) -> Result<bool, ReconcileError> {
        let reverted_with_ancestor =
            ctx.reverted_403_folder_prefixes
                .iter()
                .any(|(from_pfx, to_pfx)| {
                    from_rel_path
                        .strip_prefix(from_pfx)
                        .and_then(|s| s.strip_prefix('/'))
                        .is_some_and(|tail| to_rel_path == format!("{to_pfx}/{tail}"))
                });
        if reverted_with_ancestor {
            let restored_path = rel_path_to_local_path(ctx.root_dir, from_rel_path);
            let snap =
                snapshot_single_local_with_inodes(&restored_path, from_rel_path, ctx.trust_inodes)
                    .ok();
            if let Some(mut existing) = self.store.get_tracked_item_by_box_id(box_id)? {
                let now = format_utc(Utc::now());
                existing.rel_path = from_rel_path.to_string();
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
            return Ok(true);
        }

        let moved_with_ancestor = ctx.moved_folder_prefixes.iter().any(|(from_pfx, to_pfx)| {
            from_rel_path
                .strip_prefix(from_pfx)
                .and_then(|s| s.strip_prefix('/'))
                .is_some_and(|tail| to_rel_path == format!("{to_pfx}/{tail}"))
        });
        if !moved_with_ancestor {
            return Ok(false);
        }

        let already_batch_relocated =
            ctx.batch_relocated_prefixes
                .iter()
                .any(|(from_pfx, to_pfx)| {
                    from_rel_path
                        .strip_prefix(from_pfx)
                        .and_then(|s| s.strip_prefix('/'))
                        .is_some_and(|tail| to_rel_path == format!("{to_pfx}/{tail}"))
                });
        if item_type == ItemType::Folder {
            if ctx
                .folder_id_map
                .get(from_rel_path)
                .is_some_and(|id| id == box_id)
            {
                ctx.folder_id_map.remove(from_rel_path);
            }
            ctx.folder_id_map
                .insert(to_rel_path.to_string(), box_id.to_string());
            ctx.moved_folder_prefixes
                .push((from_rel_path.to_string(), to_rel_path.to_string()));
        }
        if !already_batch_relocated {
            let dst = rel_path_to_local_path(ctx.root_dir, to_rel_path);
            let local_snap =
                snapshot_single_local_with_inodes(&dst, to_rel_path, ctx.trust_inodes).ok();
            if let Some(mut existing) = self.store.get_tracked_item_by_box_id(box_id)? {
                let now = format_utc(Utc::now());
                existing.rel_path = to_rel_path.to_string();
                existing.name = new_name.to_string();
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
        ctx.actions_executed += 1;
        Ok(true)
    }

    async fn execute_split_backup_remote_move(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        params: SplitMoveParams<'_>,
    ) -> Result<(), ReconcileError> {
        let SplitMoveParams {
            box_id,
            from_rel_path,
            to_rel_path,
            new_name,
            dst,
            local_snap,
            split_rec,
            existing_tracked_before_move,
            old_remote_name,
            old_local_name,
            old_parent_box_id,
            old_parent_rel,
        } = params;
        let root_id = ctx.root.id;
        let new_parent_opt: Option<String> = match self
            .resolve_or_heal_parent_box_id(ctx, &to_rel_path)
            .await?
        {
            ParentBoxResolution::Found(pid) => Some(pid),
            ParentBoxResolution::VanishedLocal => return Ok(()),
            ParentBoxResolution::RejectedParent { .. } => None,
        };

        let target_parent_rel = parent_rel_of(&to_rel_path);
        let target_remote_name = if let Some(ref target_parent_id) = new_parent_opt {
            match resolve_backup_target_remote_name_async(
                &mut ctx.sibling_name_cache,
                &self.store,
                BackupRemoteNameLookup {
                    root_id,
                    root_dir: ctx.root_dir,
                    target_parent_box_id: target_parent_id,
                    target_parent_rel,
                    local_name: &new_name,
                    item_type: ItemType::File,
                    exclude_box_id: Some(&box_id),
                    existing_local_name: old_local_name.as_deref(),
                    existing_remote_name: old_remote_name.as_deref(),
                    existing_remote_encoding: None,
                    name_policy: ctx.name_policy,
                },
            )
            .await
            {
                Ok(rn) => rn,
                Err(invalid_reason) => {
                    let (sz, mt) = local_snap
                        .map(|s| (s.size, s.mtime_ns))
                        .unwrap_or((split_rec.total_size, 0));
                    let warn_msg = format!(
                        "Skipped moving split backup '{from_rel_path}' -> '{to_rel_path}' because its new name is unsupported by Box ({invalid_reason})"
                    );
                    record_upload_rejection(
                        &self.store,
                        root_id,
                        &to_rel_path,
                        ItemType::File,
                        sz,
                        mt,
                        UploadRejectionReason::InvalidName,
                        "invalid_name",
                        &warn_msg,
                    )?;
                    ctx.recovered_403_box_ids.insert(box_id);
                    ctx.uploads_rejected += 1;
                    return Ok(());
                }
            }
        } else {
            None
        };
        let effective_box_target_name = target_remote_name.as_deref().unwrap_or(&new_name);
        let new_split_folder_name = split_folder_name_for(effective_box_target_name);
        let dst_parent_dir = dst.parent().unwrap_or(ctx.root_dir);
        if has_local_sibling_ci_async(dst_parent_dir, &new_split_folder_name).await {
            let (sz, mt) = local_snap
                .map(|s| (s.size, s.mtime_ns))
                .unwrap_or((split_rec.total_size, 0));
            let warn_msg = format!(
                "Cannot move/rename split backup '{from_rel_path}' -> '{to_rel_path}': local sibling '{new_split_folder_name}' collides with split folder name. Rename or move the colliding local item to sync."
            );
            record_upload_rejection(
                &self.store,
                root_id,
                &to_rel_path,
                ItemType::File,
                sz,
                mt,
                UploadRejectionReason::NameConflict,
                "name_conflict",
                &warn_msg,
            )?;
            ctx.recovered_403_box_ids.insert(box_id);
            ctx.uploads_rejected += 1;
            return Ok(());
        }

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
                message: "destination parent folder is read-only or rejected on Box".to_string(),
                request_id: None,
            }),
        };

        match move_res {
            Ok(entry) => {
                let target_parent_id =
                    new_parent_opt.unwrap_or_else(|| ctx.root.box_folder_id.clone());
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
                let existing_tracked = existing_tracked_before_move;
                let updated_tracked = TrackedItem {
                    box_id: split_rec.split_folder_box_id.clone(),
                    sync_root_id: root_id,
                    parent_box_id: Some(target_parent_id.clone()),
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
                    remote_modified_at: entry.effective_modified_at().map(str::to_string).or_else(
                        || {
                            existing_tracked
                                .as_ref()
                                .and_then(|t| t.remote_modified_at.clone())
                        },
                    ),
                    local_mtime_ns: existing_tracked
                        .as_ref()
                        .and_then(|t| t.local_mtime_ns)
                        .or_else(|| local_snap.map(|s| s.mtime_ns)),
                    local_dev: local_snap
                        .and_then(|s| s.dev)
                        .or_else(|| existing_tracked.as_ref().and_then(|t| t.local_dev)),
                    local_ino: local_snap
                        .and_then(|s| s.ino)
                        .or_else(|| existing_tracked.as_ref().and_then(|t| t.local_ino)),
                    sync_state: SyncState::Synced,
                    last_synced_at: Some(now.clone()),
                    updated_at: now,
                    remote_name: target_remote_name.clone(),
                };
                if old_remote_name.is_some() {
                    ctx.dirty_namemap_parents
                        .mark(&self.store, old_parent_box_id, old_parent_rel);
                }
                if target_remote_name.is_some() {
                    ctx.dirty_namemap_parents.mark(
                        &self.store,
                        target_parent_id,
                        target_parent_rel.to_string(),
                    );
                }
                self.store.upsert_tracked_item(&updated_tracked)?;
                if old_remote_name.is_some() && target_remote_name.is_none() {
                    self.store.refresh_mapped_names_hint();
                }
                ctx.remote_move_count += 1;
                ctx.actions_executed += 1;
            }
            Err(BoxApiError::Conflict { message, .. }) => {
                let (sz, mt) = local_snap
                    .map(|s| (s.size, s.mtime_ns))
                    .unwrap_or((split_rec.total_size, 0));
                let warn_msg = format!(
                    "Cannot move/rename split backup '{from_rel_path}' -> '{to_rel_path}': Box folder '{new_split_folder_name}' already exists (HTTP 409: {message})."
                );
                record_upload_rejection(
                    &self.store,
                    root_id,
                    &to_rel_path,
                    ItemType::File,
                    sz,
                    mt,
                    UploadRejectionReason::NameConflict,
                    "name_conflict",
                    &warn_msg,
                )?;
                ctx.recovered_403_box_ids.insert(box_id);
                ctx.uploads_rejected += 1;
            }
            Err(ref api_err) if is_box_invalid_name_error(api_err).is_some() => {
                let (code, message) = is_box_invalid_name_error(api_err).expect("checked is_some");
                let (sz, mt) = local_snap
                    .map(|s| (s.size, s.mtime_ns))
                    .unwrap_or((split_rec.total_size, 0));
                let warn_msg = format!(
                    "Cannot move/rename split backup '{from_rel_path}' -> '{to_rel_path}': Box rejected folder name '{new_split_folder_name}' (HTTP 400 {code}: {message})."
                );
                record_upload_rejection(
                    &self.store,
                    root_id,
                    &to_rel_path,
                    ItemType::File,
                    sz,
                    mt,
                    UploadRejectionReason::NameConflict,
                    "name_conflict",
                    &warn_msg,
                )?;
                ctx.recovered_403_box_ids.insert(box_id);
                ctx.uploads_rejected += 1;
            }
            Err(BoxApiError::Forbidden { message, .. }) => {
                let (sz, mt) = local_snap
                    .map(|s| (s.size, s.mtime_ns))
                    .unwrap_or((split_rec.total_size, 0));
                let warn_msg = format!(
                    "Cannot move/rename split backup '{from_rel_path}' -> '{to_rel_path}' inside read-only Box folder (HTTP 403: {message}). Local backup directory kept untouched."
                );
                record_upload_rejection(
                    &self.store,
                    root_id,
                    &to_rel_path,
                    ItemType::File,
                    sz,
                    mt,
                    UploadRejectionReason::Forbidden,
                    "upload_rejected",
                    &warn_msg,
                )?;
                ctx.recovered_403_box_ids.insert(box_id);
                ctx.uploads_rejected += 1;
            }
            Err(BoxApiError::NotFound(_)) => {
                // Split folder vanished on Box before local rename: untrack cleanly so the
                // local file re-uploads on the next pass instead of aborting the backup.
                let _ = self.store.delete_tracked_item(&box_id)?;
            }
            Err(err) => return Err(ReconcileError::Api(err)),
        }
        Ok(())
    }

    fn apply_remote_move_success(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        params: RemoteMoveSuccessParams<'_>,
    ) -> Result<(), ReconcileError> {
        let RemoteMoveSuccessParams {
            entry,
            box_id,
            from_rel_path,
            to_rel_path,
            new_name,
            item_type,
            new_parent_id,
            target_remote_name,
            old_remote_name,
            old_parent_box_id,
            old_parent_rel,
            local_snap,
            existing_tracked_before_move,
        } = params;
        ctx.sibling_name_cache.invalidate_parent(&old_parent_box_id);
        ctx.sibling_name_cache.record_allocated_box_name(
            &new_parent_id,
            Some(&box_id),
            target_remote_name.as_deref().unwrap_or(&new_name),
        );
        if old_remote_name.is_some() {
            ctx.dirty_namemap_parents
                .mark(&self.store, old_parent_box_id, old_parent_rel);
        }
        if target_remote_name.is_some() {
            let target_parent_rel = parent_rel_of(&to_rel_path);
            ctx.dirty_namemap_parents.mark(
                &self.store,
                new_parent_id.clone(),
                target_parent_rel.to_string(),
            );
        }
        if item_type == ItemType::Folder {
            // If an ancestor folder already moved earlier in this pass (`A -> X`),
            // `folder_id_map` already remapped `"A/B"` to `"X/B"`; resolve the
            // folder's current key in `folder_id_map` (falling back to `from_rel_path`)
            // so extracted nested folder moves (`A/B -> P/Q/B`) remap `"X/B/*"` too!
            let effective_from_rel = ctx
                .folder_id_map
                .iter()
                .find_map(|(k, v)| (v == &box_id).then(|| k.clone()))
                .unwrap_or_else(|| from_rel_path.clone());
            remap_folder_id_map_prefix(
                &mut ctx.folder_id_map,
                &effective_from_rel,
                &to_rel_path,
                &box_id,
            );
            if ctx
                .folder_id_map
                .get(&from_rel_path)
                .is_some_and(|id| id == &box_id)
            {
                ctx.folder_id_map.remove(&from_rel_path);
            }
            ctx.folder_id_map
                .insert(to_rel_path.clone(), box_id.clone());

            let mut mapped_entry = tracked_from_box_entry(
                ctx.root.id,
                &entry,
                &to_rel_path,
                local_snap,
                None,
                Some(&new_parent_id),
            );
            if target_remote_name.is_some() {
                mapped_entry.name = new_name.clone();
                mapped_entry.remote_name = target_remote_name.clone();
            }
            let db_from_rel = existing_tracked_before_move
                .map(|t| t.rel_path.as_str())
                .unwrap_or(&effective_from_rel);
            if self
                .store
                .relocate_tracked_folder_subtree(&FolderSubtreeRelocation {
                    sync_root_id: ctx.root.id,
                    folder_box_id: &box_id,
                    from_rel_path: db_from_rel,
                    to_rel_path: &to_rel_path,
                    new_name: &mapped_entry.name,
                    new_parent_box_id: &new_parent_id,
                    etag: mapped_entry.etag.as_deref(),
                    remote_modified_at: mapped_entry.remote_modified_at.as_deref(),
                    local_mtime_ns: mapped_entry.local_mtime_ns,
                    local_dev: mapped_entry.local_dev,
                    local_ino: mapped_entry.local_ino,
                    new_remote_name: target_remote_name.as_deref(),
                })
                .is_ok()
            {
                ctx.batch_relocated_prefixes
                    .push((from_rel_path.clone(), to_rel_path.clone()));
            } else {
                self.store.upsert_tracked_item(&mapped_entry)?;
                if old_remote_name.is_some() && target_remote_name.is_none() {
                    self.store.refresh_mapped_names_hint();
                }
            }
            ctx.moved_folder_prefixes.push((from_rel_path, to_rel_path));
        } else {
            let mut tracked = tracked_from_box_entry(
                ctx.root.id,
                &entry,
                &to_rel_path,
                local_snap,
                None,
                Some(&new_parent_id),
            );
            if target_remote_name.is_some() {
                tracked.name = new_name;
                tracked.remote_name = target_remote_name.clone();
            }
            let is_wrapped = ctx.root.sync_mode == SyncMode::BackupUploadOnly
                && self
                    .store
                    .has_wrapped_backups_for_root(ctx.root.id)
                    .unwrap_or(false)
                && self
                    .store
                    .get_wrapped_backup_by_box_id(&tracked.box_id)?
                    .is_some();
            if let Some(last_synced) = self.store.get_tracked_item_by_box_id(&tracked.box_id)? {
                if is_wrapped {
                    // Box holds the compressed file; the record is about the original one.
                    tracked.size = last_synced.size;
                    tracked.sha1 = last_synced.sha1.clone();
                }
                (tracked, _) = relocated_file_record(&last_synced, tracked);
            }
            self.store.upsert_tracked_item(&tracked)?;
            if old_remote_name.is_some() && target_remote_name.is_none() {
                self.store.refresh_mapped_names_hint();
            }
        }
        ctx.remote_move_count += 1;
        ctx.actions_executed += 1;
        Ok(())
    }

    async fn revert_403_folder_move(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        params: RemoteMoveForbiddenParams<'_>,
    ) -> Result<(), ReconcileError> {
        let RemoteMoveForbiddenParams {
            box_id,
            from_rel_path,
            to_rel_path,
            dst,
            message,
            ..
        } = params;
        let src = rel_path_to_local_path(ctx.root_dir, &from_rel_path);
        if dst.exists() && !src.exists() {
            if let Some(parent) = src.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            rename_with_lock_retry_async(dst, &src).await?;
        } else if !src.exists() {
            tokio::fs::create_dir_all(&src).await?;
        }
        ctx.folder_id_map
            .insert(from_rel_path.clone(), box_id.clone());
        ctx.reverted_403_folder_prefixes
            .push((from_rel_path.clone(), to_rel_path.clone()));
        let restored_snap =
            snapshot_single_local_with_inodes(&src, &from_rel_path, ctx.trust_inodes).ok();
        if let Ok(remote_folder) = self.client.get_folder_info(&box_id).await {
            let fallback_parent =
                resolve_parent_box_id(&from_rel_path, &ctx.root.box_folder_id, &ctx.folder_id_map)
                    .ok();
            self.store.upsert_tracked_item(&tracked_from_box_entry(
                ctx.root.id,
                &remote_folder,
                &from_rel_path,
                restored_snap.as_ref(),
                None,
                fallback_parent.as_deref(),
            ))?;
        } else if let Some(mut existing) = self.store.get_tracked_item_by_box_id(&box_id)? {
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
            "sync_root_id": ctx.root.id,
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
            sync_root_id: Some(ctx.root.id),
            box_id: Some(box_id),
            rel_path: Some(from_rel_path.clone()),
            message: format!(
                "Cannot move/rename read-only Box folder '{from_rel_path}' -> '{to_rel_path}' (HTTP 403: {message}); restored folder at '{from_rel_path}'"
            ),
            details_json: Some(details),
        });
        ctx.local_move_count += 1;
        ctx.read_only_restored += 1;
        ctx.actions_executed += 1;
        Ok(())
    }

    async fn revert_403_file_move(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        params: RemoteMoveForbiddenParams<'_>,
    ) -> Result<(), ReconcileError> {
        let RemoteMoveForbiddenParams {
            box_id,
            from_rel_path,
            to_rel_path,
            dst,
            local_snap,
            message,
            ..
        } = params;
        let src = rel_path_to_local_path(ctx.root_dir, &from_rel_path);
        let remote_entry = self.client.get_file_info(&box_id).await?;
        let dst_unmodified = dst.exists() && {
            let size_ok = local_snap.is_some_and(|s| Some(s.size) == remote_entry.size);
            let sha_ok = match remote_entry.sha1.as_deref() {
                Some(r_sha) => compute_sha1_hex_async(dst)
                    .await
                    .ok()
                    .is_some_and(|l_sha| l_sha.eq_ignore_ascii_case(r_sha)),
                None => size_ok,
            };
            size_ok && sha_ok
        };

        self.notify_local_write_path(ctx.root.id, &from_rel_path, Duration::from_secs(30));
        self.notify_local_write_path(ctx.root.id, &to_rel_path, Duration::from_millis(800));
        if dst_unmodified && !src.exists() {
            if let Some(parent) = src.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            rename_with_lock_retry_async(dst, &src).await?;
            let restored_snap =
                snapshot_single_local_with_inodes(&src, &from_rel_path, ctx.trust_inodes).ok();
            let fallback_parent =
                resolve_parent_box_id(&from_rel_path, &ctx.root.box_folder_id, &ctx.folder_id_map)
                    .ok();
            self.store.upsert_tracked_item(&tracked_from_box_entry(
                ctx.root.id,
                &remote_entry,
                &from_rel_path,
                restored_snap.as_ref(),
                None,
                fallback_parent.as_deref(),
            ))?;
            ctx.local_move_count += 1;
        } else {
            if dst.exists()
                && to_rel_path != from_rel_path
                && parent_rel_of(&to_rel_path) == parent_rel_of(&from_rel_path)
            {
                if let Some(snap) = local_snap {
                    let _ = self.store.upsert_rejected_upload(&NewRejectedUpload {
                        sync_root_id: ctx.root.id,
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
            let ro_rel = unique_readonly_copy_rel_path(
                ctx.root_dir,
                &from_rel_path,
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
                    rel_path: &from_rel_path,
                    target_path: &src,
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
                    format!(
                        "Preserved local copy inside read-only Box folder for '{from_rel_path}'"
                    ),
                );
            }
            let remote_snap = remote_snapshot_from_entry(
                &remote_entry,
                &from_rel_path,
                dl.size,
                Some(dl.sha1_hex.clone()),
            );
            self.store.upsert_tracked_item(&tracked_from_download(
                ctx.root.id,
                &remote_snap,
                &dl,
                ctx.trust_inodes,
            ))?;
            ctx.downloads += 1;
            ctx.local_move_count += 1;
        }

        ctx.recovered_403_box_ids.insert(box_id.clone());
        let details = serde_json::json!({
            "kind": "move_rejected_403",
            "sync_root_id": ctx.root.id,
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
            sync_root_id: Some(ctx.root.id),
            box_id: Some(box_id),
            rel_path: Some(from_rel_path.clone()),
            message: format!(
                "Cannot move/rename read-only Box file '{from_rel_path}' -> '{to_rel_path}' (HTTP 403: {message}); restored Box version at '{from_rel_path}'"
            ),
            details_json: Some(details),
        });
        ctx.read_only_restored += 1;
        ctx.actions_executed += 1;
        Ok(())
    }

    async fn handle_remote_move_forbidden_403(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        params: RemoteMoveForbiddenParams<'_>,
    ) -> Result<(), ReconcileError> {
        if ctx.root.sync_mode == SyncMode::BackupUploadOnly {
            let (sz, mt) = params
                .local_snap
                .map(|s| (s.size, s.mtime_ns))
                .unwrap_or((0, 0));
            let warn_msg = format!(
                "Cannot move/rename '{}' -> '{}' inside read-only Box folder (HTTP 403: {}). Local backup directory kept untouched.",
                params.from_rel_path, params.to_rel_path, params.message
            );
            record_upload_rejection(
                &self.store,
                ctx.root.id,
                &params.to_rel_path,
                params.item_type,
                sz,
                mt,
                UploadRejectionReason::Forbidden,
                "upload_rejected",
                &warn_msg,
            )?;
            if params.item_type == ItemType::Folder {
                ctx.rejected_folder_prefixes.push((
                    params.to_rel_path,
                    UploadRejectionReason::Forbidden,
                    warn_msg,
                ));
            }
            ctx.uploads_rejected += 1;
            return Ok(());
        }
        self.notify_local_write_path(
            ctx.root.id,
            &params.from_rel_path,
            Duration::from_millis(800),
        );
        self.notify_local_write_path(ctx.root.id, &params.to_rel_path, Duration::from_millis(800));
        match params.item_type {
            ItemType::Folder => self.revert_403_folder_move(ctx, params).await,
            ItemType::File => self.revert_403_file_move(ctx, params).await,
        }
    }

    pub(super) async fn execute_remote_move_action(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        action: SyncAction,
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

        ctx.completed_remote_moves += 1;
        emit_progress(
            ctx.progress,
            format!(
                "Moving on Box ({}/{}): {to_rel_path}",
                ctx.completed_remote_moves, ctx.total_remote_moves
            ),
            Some(ctx.completed_remote_moves),
            Some(ctx.total_remote_moves),
        );

        if self.handle_ancestor_reverted_or_moved_action(
            ctx,
            &box_id,
            &from_rel_path,
            &to_rel_path,
            &new_name,
            item_type,
        )? {
            return Ok(());
        }

        if is_equal_or_under_any_prefix(&to_rel_path, &ctx.skipped_vanished_folder_prefixes) {
            if item_type == ItemType::Folder {
                ctx.skipped_vanished_folder_prefixes
                    .push(to_rel_path.clone());
            }
            return Ok(());
        }
        if is_equal_or_under_any_prefix_ci(&to_rel_path, &ctx.blocked_replacement_paths_lower) {
            return Ok(());
        }

        let dst = rel_path_to_local_path(ctx.root_dir, &to_rel_path);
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
                ctx.skipped_vanished_folder_prefixes
                    .push(to_rel_path.clone());
            }
            let msg = format!(
                "Skipped moving '{from_rel_path}' -> '{to_rel_path}' on Box because local destination was removed or changed type before sync"
            );
            tracing::info!(
                root_id = ctx.root.id,
                from = %from_rel_path,
                to = %to_rel_path,
                "{msg}"
            );
            let _ = self.store.log_activity(&NewActivityEntry {
                level: ActivityLevel::Info,
                category: "upload_skipped_local".to_string(),
                sync_root_id: Some(ctx.root.id),
                box_id: Some(box_id),
                rel_path: Some(to_rel_path),
                message: msg,
                details_json: None,
            });
            return Ok(());
        }

        let mut local_snap =
            snapshot_single_local_with_inodes(&dst, &to_rel_path, ctx.trust_inodes).ok();

        if ctx.guard_reserved_namemap && is_reserved_namemap_filename(&new_name) {
            let warn_msg = reserved_namemap_conflict_message(&to_rel_path);
            return self.record_remote_move_rejection(
                ctx,
                RemoteMoveRejectionInput {
                    box_id,
                    to_rel_path,
                    item_type,
                    local_snap: local_snap.as_ref(),
                    reason: UploadRejectionReason::NameConflict,
                    category: "name_conflict",
                    warn_msg,
                },
            );
        }

        let split_rec_opt = if item_type == ItemType::File
            && ctx.root.sync_mode == SyncMode::BackupUploadOnly
            && self
                .store
                .has_split_backups_for_root(ctx.root.id)
                .unwrap_or(false)
        {
            self.store.get_split_backup_by_folder_id(&box_id)?
        } else {
            None
        };

        let existing_tracked_before_move = if ctx.root.sync_mode == SyncMode::BackupUploadOnly
            && (ctx.guard_reserved_namemap || split_rec_opt.is_some())
        {
            self.store.get_tracked_item_by_box_id(&box_id)?
        } else {
            None
        };
        let old_remote_name = existing_tracked_before_move
            .as_ref()
            .and_then(|t| t.remote_name.clone());
        let old_local_name = existing_tracked_before_move
            .as_ref()
            .map(|t| t.name.clone());
        let old_parent_rel = parent_rel_of(&from_rel_path).to_string();
        let old_parent_box_id = existing_tracked_before_move
            .as_ref()
            .and_then(|t| t.parent_box_id.clone())
            .or_else(|| {
                resolve_parent_box_id(&from_rel_path, &ctx.root.box_folder_id, &ctx.folder_id_map)
                    .ok()
            })
            .unwrap_or_else(|| ctx.root.box_folder_id.clone());

        if let Some(split_rec) = split_rec_opt {
            return self
                .execute_split_backup_remote_move(
                    ctx,
                    SplitMoveParams {
                        box_id,
                        from_rel_path,
                        to_rel_path,
                        new_name,
                        dst: &dst,
                        local_snap: local_snap.as_ref(),
                        split_rec,
                        existing_tracked_before_move,
                        old_remote_name,
                        old_local_name,
                        old_parent_box_id,
                        old_parent_rel,
                    },
                )
                .await;
        }

        let new_parent_opt: Option<String> = match self
            .resolve_or_heal_parent_box_id(ctx, &to_rel_path)
            .await?
        {
            ParentBoxResolution::Found(pid) => Some(pid),
            ParentBoxResolution::VanishedLocal => {
                if item_type == ItemType::Folder {
                    ctx.skipped_vanished_folder_prefixes.push(to_rel_path);
                }
                return Ok(());
            }
            ParentBoxResolution::RejectedParent { .. } => None,
        };

        let target_parent_rel = parent_rel_of(&to_rel_path);
        let existing_wrapped_encoding = if ctx.root.sync_mode == SyncMode::BackupUploadOnly
            && item_type == ItemType::File
            && self
                .store
                .has_wrapped_backups_for_root(ctx.root.id)
                .unwrap_or(false)
        {
            self.store
                .get_wrapped_backup_by_box_id(&box_id)?
                .map(|w| w.content_encoding)
        } else {
            None
        };
        let target_remote_name = if ctx.root.sync_mode == SyncMode::BackupUploadOnly {
            if let Some(ref target_parent_id) = new_parent_opt {
                match resolve_backup_target_remote_name_async(
                    &mut ctx.sibling_name_cache,
                    &self.store,
                    BackupRemoteNameLookup {
                        root_id: ctx.root.id,
                        root_dir: ctx.root_dir,
                        target_parent_box_id: target_parent_id,
                        target_parent_rel,
                        local_name: &new_name,
                        item_type,
                        exclude_box_id: Some(&box_id),
                        existing_local_name: old_local_name.as_deref(),
                        existing_remote_name: old_remote_name.as_deref(),
                        existing_remote_encoding: existing_wrapped_encoding.as_deref(),
                        name_policy: ctx.name_policy,
                    },
                )
                .await
                {
                    Ok(rn) => rn,
                    Err(invalid_reason) => {
                        let warn_msg = format!(
                            "Skipped moving '{from_rel_path}' -> '{to_rel_path}' because its new name is unsupported by Box ({invalid_reason})"
                        );
                        return self.record_remote_move_rejection(
                            ctx,
                            RemoteMoveRejectionInput {
                                box_id,
                                to_rel_path,
                                item_type,
                                local_snap: local_snap.as_ref(),
                                reason: UploadRejectionReason::InvalidName,
                                category: "invalid_name",
                                warn_msg,
                            },
                        );
                    }
                }
            } else {
                None
            }
        } else {
            None
        };
        let effective_box_target_name = target_remote_name.as_deref().unwrap_or(&new_name);
        if let Some(ref mut snap) = local_snap {
            snap.remote_name = target_remote_name.clone();
        }

        if let Some(new_parent_id) = new_parent_opt.as_deref() {
            self.store.note_unconfirmed_move(&UnconfirmedMove {
                direction: TransferDirection::Upload,
                sync_root_id: ctx.root.id,
                box_id: box_id.clone(),
                item_type,
                from_rel_path: from_rel_path.clone(),
                to_rel_path: to_rel_path.clone(),
                parent_box_id: new_parent_id.to_string(),
                noted_at: Utc::now(),
            })?;
        }
        let noted_box_id = box_id.clone();
        let mut move_res = match new_parent_opt.as_deref() {
            Some(new_parent_id) => match item_type {
                ItemType::File => {
                    self.client
                        .move_or_rename_file(
                            &box_id,
                            Some(new_parent_id),
                            Some(effective_box_target_name),
                            etag.as_deref(),
                        )
                        .await
                }
                ItemType::Folder => {
                    self.client
                        .move_or_rename_folder(
                            &box_id,
                            Some(new_parent_id),
                            Some(effective_box_target_name),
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
                    let expected_old_local_name = from_rel_path
                        .trim_end_matches('/')
                        .rsplit('/')
                        .next()
                        .unwrap_or(&from_rel_path);
                    let expected_old_name = old_remote_name
                        .as_deref()
                        .or_else(|| {
                            existing_tracked_before_move
                                .as_ref()
                                .map(|t| t.name.as_str())
                        })
                        .unwrap_or(expected_old_local_name);
                    let expected_old_parent = resolve_parent_box_id(
                        &from_rel_path,
                        &ctx.root.box_folder_id,
                        &ctx.folder_id_map,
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
                                Some(effective_box_target_name),
                                remote_folder.etag.as_deref(),
                            )
                            .await;
                    }
                }
            }
        }

        match move_res {
            Ok(entry) => {
                let new_parent_id =
                    new_parent_opt.unwrap_or_else(|| ctx.root.box_folder_id.clone());
                self.apply_remote_move_success(
                    ctx,
                    RemoteMoveSuccessParams {
                        entry,
                        box_id,
                        from_rel_path,
                        to_rel_path,
                        new_name,
                        item_type,
                        new_parent_id,
                        target_remote_name,
                        old_remote_name,
                        old_parent_box_id,
                        old_parent_rel,
                        local_snap: local_snap.as_ref(),
                        existing_tracked_before_move: existing_tracked_before_move.as_ref(),
                    },
                )?;
            }
            Err(BoxApiError::Forbidden { message, .. }) => {
                self.handle_remote_move_forbidden_403(
                    ctx,
                    RemoteMoveForbiddenParams {
                        box_id,
                        from_rel_path,
                        to_rel_path,
                        item_type,
                        dst: &dst,
                        local_snap: local_snap.as_ref(),
                        message,
                    },
                )
                .await?;
            }
            Err(ref err @ BoxApiError::Conflict { ref message, .. })
                if err.is_item_name_in_use() =>
            {
                let warn_msg = format!(
                    "Cannot move/rename '{from_rel_path}' -> '{to_rel_path}': target name already exists on Box (HTTP 409: {message})."
                );
                self.record_remote_move_rejection(
                    ctx,
                    RemoteMoveRejectionInput {
                        box_id,
                        to_rel_path,
                        item_type,
                        local_snap: local_snap.as_ref(),
                        reason: UploadRejectionReason::NameConflict,
                        category: "name_conflict",
                        warn_msg,
                    },
                )?;
            }
            Err(ref api_err) if is_box_invalid_name_error(api_err).is_some() => {
                let (code, message) = is_box_invalid_name_error(api_err).expect("checked is_some");
                if ctx.root.sync_mode == SyncMode::BackupUploadOnly
                    && ctx.name_policy.is_safe_map()
                    && target_remote_name.is_none()
                {
                    if let Some(new_parent_id) = new_parent_opt.as_deref() {
                        let safe_target = encode_reactive_safe_name_cached(
                            &mut ctx.sibling_name_cache,
                            &self.store,
                            ctx.root.id,
                            ctx.root_dir,
                            new_parent_id,
                            target_parent_rel,
                            &new_name,
                            item_type,
                            Some(&box_id),
                        )
                        .await;
                        let retry_res = match item_type {
                            ItemType::File => {
                                self.client
                                    .move_or_rename_file(
                                        &box_id,
                                        Some(new_parent_id),
                                        Some(&safe_target),
                                        etag.as_deref(),
                                    )
                                    .await
                            }
                            ItemType::Folder => {
                                self.client
                                    .move_or_rename_folder(
                                        &box_id,
                                        Some(new_parent_id),
                                        Some(&safe_target),
                                        etag.as_deref(),
                                    )
                                    .await
                            }
                        };
                        match retry_res {
                            Ok(entry) => {
                                if let Some(ref mut snap) = local_snap {
                                    snap.remote_name = Some(safe_target.clone());
                                }
                                self.apply_remote_move_success(
                                    ctx,
                                    RemoteMoveSuccessParams {
                                        entry,
                                        box_id,
                                        from_rel_path,
                                        to_rel_path,
                                        new_name,
                                        item_type,
                                        new_parent_id: new_parent_id.to_string(),
                                        target_remote_name: Some(safe_target),
                                        old_remote_name,
                                        old_parent_box_id,
                                        old_parent_rel,
                                        local_snap: local_snap.as_ref(),
                                        existing_tracked_before_move: existing_tracked_before_move
                                            .as_ref(),
                                    },
                                )?;
                                return Ok(());
                            }
                            Err(ref retry_api_err)
                                if is_box_invalid_name_error(retry_api_err).is_some() =>
                            {
                                let (retry_code, message) =
                                    is_box_invalid_name_error(retry_api_err)
                                        .expect("checked is_some");
                                let warn_msg = format!(
                                    "Cannot move/rename '{from_rel_path}' -> '{to_rel_path}': Box rejected even the safe-mapped target name (HTTP 400 {retry_code}: {message})."
                                );
                                self.record_remote_move_rejection(
                                    ctx,
                                    RemoteMoveRejectionInput {
                                        box_id,
                                        to_rel_path,
                                        item_type,
                                        local_snap: local_snap.as_ref(),
                                        reason: UploadRejectionReason::InvalidName,
                                        category: "invalid_name",
                                        warn_msg,
                                    },
                                )?;
                                return Ok(());
                            }
                            Err(err) => return Err(ReconcileError::Api(err)),
                        }
                    }
                }
                let warn_msg = format!(
                    "Cannot move/rename '{from_rel_path}' -> '{to_rel_path}': Box rejected the target name (HTTP 400 {code}: {message})."
                );
                self.record_remote_move_rejection(
                    ctx,
                    RemoteMoveRejectionInput {
                        box_id,
                        to_rel_path,
                        item_type,
                        local_snap: local_snap.as_ref(),
                        reason: UploadRejectionReason::InvalidName,
                        category: "invalid_name",
                        warn_msg,
                    },
                )?;
            }
            Err(BoxApiError::StorageQuotaExceeded {
                status, message, ..
            }) => {
                let warn_msg = format!(
                    "Cannot move/rename '{from_rel_path}' -> '{to_rel_path}': Box storage quota is full (HTTP {status}: {message})."
                );
                self.record_remote_move_rejection(
                    ctx,
                    RemoteMoveRejectionInput {
                        box_id,
                        to_rel_path,
                        item_type,
                        local_snap: local_snap.as_ref(),
                        reason: UploadRejectionReason::StorageQuotaExceeded,
                        category: "upload_rejected",
                        warn_msg,
                    },
                )?;
            }
            Err(BoxApiError::NotFound(_)) => {
                // Item vanished remotely before local move ran: untrack cleanly so the next
                // pass re-uploads or reconciles it without aborting the batch.
                if item_type == ItemType::Folder {
                    ctx.folder_id_map.retain(|_, fid| fid != &box_id);
                }
                if old_remote_name.is_some() {
                    ctx.dirty_namemap_parents
                        .mark(&self.store, old_parent_box_id, old_parent_rel);
                }
                let _ = self.store.delete_tracked_item(&box_id)?;
            }
            Err(err) => return Err(ReconcileError::Api(err)),
        }
        self.store
            .forget_unconfirmed_move(ctx.root.id, &noted_box_id)?;
        Ok(())
    }
}
