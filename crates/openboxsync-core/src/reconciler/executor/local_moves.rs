use super::blocked_changes::problem_of_one_item;
use super::context::{relocated_file_record, tracked_from_remote_and_path, ReconcileExecCtx};
use super::delete_ops::unlink_local_path;
use super::folder_ops::path_depth;
use super::other_disk::move_to_other_disk;
use crate::db::{TransferDirection, UnconfirmedMove};
use crate::reconciler::planner::{
    is_equal_or_under_any_prefix, is_strict_descendant_of, parent_rel_of,
};
use crate::reconciler::scanner::check_windows_incompatible_remote_path;
use crate::reconciler::*;

pub(super) async fn rename_with_lock_retry_async(src: &Path, dst: &Path) -> io::Result<()> {
    let src_owned = to_os_fs_path(src);
    let dst_owned = to_os_fs_path(dst);
    let rename = move || match rename_with_lock_retry(&src_owned, &dst_owned) {
        Err(err) if err.kind() == io::ErrorKind::CrossesDevices => {
            move_to_other_disk(&src_owned, &dst_owned)
        }
        renamed => renamed,
    };
    tokio::task::spawn_blocking(rename)
        .await
        .map_err(|e| io::Error::other(e.to_string()))?
}

pub(super) async fn unlink_local_path_async(target: &Path) -> io::Result<()> {
    let target_owned = target.to_path_buf();
    tokio::task::spawn_blocking(move || unlink_local_path(&target_owned))
        .await
        .map_err(|e| io::Error::other(e.to_string()))?
}

pub(super) fn remove_empty_dir_if_possible(target: &Path) -> io::Result<()> {
    let os_target = to_os_fs_path(target);
    match crate::platform::retry_on_lock_io(|| fs::remove_dir(&os_target)) {
        Err(e)
            if !matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::DirectoryNotEmpty
            ) =>
        {
            Err(e)
        }
        _ => Ok(()),
    }
}

pub(super) fn rewrite_local_moved_path(
    rel_path: &str,
    moved_prefixes: &[(String, String, bool)],
) -> String {
    let mut cur = rel_path.to_string();
    for (from_pfx, to_pfx, is_dir) in moved_prefixes {
        if cur == *from_pfx {
            cur = to_pfx.clone();
        } else if *is_dir {
            if let Some(tail) = cur
                .strip_prefix(from_pfx.as_str())
                .and_then(|s| s.strip_prefix('/'))
            {
                cur = format!("{to_pfx}/{tail}");
            }
        }
    }
    cur
}

pub(super) fn join_parent_rel_and_name(parent_rel: &str, name: &str) -> String {
    if parent_rel.is_empty() {
        name.to_string()
    } else {
        format!("{parent_rel}/{name}")
    }
}

pub(super) fn remap_folder_id_map_prefix(
    folder_id_map: &mut HashMap<String, String>,
    old_prefix: &str,
    new_prefix: &str,
    box_id: &str,
) {
    let from_slash = format!("{old_prefix}/");
    let remapped: Vec<(String, String, String)> = folder_id_map
        .iter()
        .filter_map(|(k, v)| {
            k.strip_prefix(&from_slash)
                .map(|tail| (k.clone(), format!("{new_prefix}/{tail}"), v.clone()))
        })
        .collect();
    for (old_k, _, _) in &remapped {
        folder_id_map.remove(old_k);
    }
    for (_, new_k, fid) in remapped {
        folder_id_map.insert(new_k, fid);
    }
    folder_id_map.remove(old_prefix);
    folder_id_map.insert(new_prefix.to_string(), box_id.to_string());
}

/// Whether something else than `src` itself, seen with another spelling, stands at `dst`.
fn is_other_item(src: &Path, dst: &Path) -> bool {
    let Ok(dst_meta) = fs::symlink_metadata(to_os_fs_path(dst)) else {
        return false;
    };
    let id_of = |path: &Path, meta: Option<&fs::Metadata>| file_identity_for_path(path, meta);
    match (id_of(src, None), id_of(dst, Some(&dst_meta))) {
        (Some(src_id), Some(dst_id)) => src_id != dst_id,
        _ => true,
    }
}

fn partition_ready_local_moves(
    pending_local_moves: &mut Vec<SyncAction>,
    moved_local_prefixes: &[(String, String, bool)],
) -> Vec<SyncAction> {
    let mut occupied_local_srcs_lower: HashMap<String, usize> =
        HashMap::with_capacity(pending_local_moves.len());
    let mut pending_local_folder_targets_lower: Vec<String> = Vec::new();
    for mv in pending_local_moves.iter() {
        if let SyncAction::LocalMoveRename {
            from_rel_path,
            to_rel_path,
            item_type,
            ..
        } = mv
        {
            let eff_src = rewrite_local_moved_path(from_rel_path, moved_local_prefixes);
            if eff_src != *to_rel_path {
                *occupied_local_srcs_lower
                    .entry(eff_src.to_ascii_lowercase())
                    .or_insert(0) += 1;
            }
            if *item_type == ItemType::Folder {
                pending_local_folder_targets_lower.push(to_rel_path.to_ascii_lowercase());
            }
        }
    }

    let mut ready_local_moves = Vec::new();
    let mut deferred_local_moves = Vec::with_capacity(pending_local_moves.len());
    for mv in pending_local_moves.drain(..) {
        let is_ready = match &mv {
            SyncAction::LocalMoveRename {
                from_rel_path,
                to_rel_path,
                ..
            } => {
                let eff_src = rewrite_local_moved_path(from_rel_path, moved_local_prefixes);
                if eff_src == *to_rel_path {
                    true
                } else {
                    let dst_lower = to_rel_path.to_ascii_lowercase();
                    let blocked_by_pending_parent = pending_local_folder_targets_lower
                        .iter()
                        .any(|t| is_strict_descendant_of(&dst_lower, t))
                        || occupied_local_srcs_lower
                            .keys()
                            .any(|s| is_strict_descendant_of(&dst_lower, s));
                    if blocked_by_pending_parent {
                        false
                    } else {
                        let blockers = occupied_local_srcs_lower
                            .get(&dst_lower)
                            .copied()
                            .unwrap_or(0);
                        let self_blocks = usize::from(eff_src.to_ascii_lowercase() == dst_lower);
                        blockers <= self_blocks
                    }
                }
            }
            _ => true,
        };
        if is_ready {
            ready_local_moves.push(mv);
        } else {
            deferred_local_moves.push(mv);
        }
    }
    *pending_local_moves = deferred_local_moves;
    ready_local_moves
}

impl SyncEngine {
    async fn try_break_local_move_cycle(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        pending_local_moves: &[SyncAction],
        moved_local_prefixes: &mut Vec<(String, String, bool)>,
        swapped_local_box_ids: &mut HashSet<String>,
    ) -> Result<bool, ReconcileError> {
        let cycle_idx = pending_local_moves.iter().position(|mv| match mv {
            SyncAction::LocalMoveRename {
                box_id,
                from_rel_path,
                to_rel_path,
                ..
            } => {
                if swapped_local_box_ids.contains(box_id) {
                    return false;
                }
                let eff_src = rewrite_local_moved_path(from_rel_path, moved_local_prefixes);
                let src_path = rel_path_to_local_path(ctx.root_dir, &eff_src);
                eff_src != *to_rel_path && src_path.exists()
            }
            _ => false,
        });
        let Some(idx) = cycle_idx else {
            return Ok(false);
        };
        let SyncAction::LocalMoveRename {
            box_id,
            from_rel_path,
            item_type,
            ..
        } = &pending_local_moves[idx]
        else {
            return Ok(false);
        };
        let eff_src = rewrite_local_moved_path(from_rel_path, moved_local_prefixes);
        let tmp_name = format!(".openboxsync-swap-{}", uuid::Uuid::new_v4().simple());
        let tmp_rel = join_parent_rel_and_name(parent_rel_of(&eff_src), &tmp_name);
        let src_path = rel_path_to_local_path(ctx.root_dir, &eff_src);
        let tmp_path = rel_path_to_local_path(ctx.root_dir, &tmp_rel);
        self.notify_local_write_path(ctx.root.id, &eff_src, Duration::from_millis(800));
        self.notify_local_write_path(ctx.root.id, &tmp_rel, Duration::from_secs(30));
        rename_with_lock_retry_async(&src_path, &tmp_path).await?;
        let is_dir = *item_type == ItemType::Folder;
        moved_local_prefixes.push((eff_src.clone(), tmp_rel.clone(), is_dir));
        swapped_local_box_ids.insert(box_id.clone());
        if is_dir {
            remap_folder_id_map_prefix(&mut ctx.folder_id_map, &eff_src, &tmp_rel, box_id);
            if let Ok(Some(existing)) = self.store.get_tracked_item_by_box_id(box_id) {
                let parent_id = existing
                    .parent_box_id
                    .unwrap_or_else(|| ctx.root.box_folder_id.clone());
                let _ = self
                    .store
                    .relocate_tracked_folder_subtree(&FolderSubtreeRelocation {
                        sync_root_id: ctx.root.id,
                        folder_box_id: box_id,
                        from_rel_path: &existing.rel_path,
                        to_rel_path: &tmp_rel,
                        new_name: &tmp_name,
                        new_parent_box_id: &parent_id,
                        etag: existing.etag.as_deref(),
                        remote_modified_at: existing.remote_modified_at.as_deref(),
                        local_mtime_ns: existing.local_mtime_ns,
                        local_dev: existing.local_dev,
                        local_ino: existing.local_ino,
                        new_remote_name: existing.remote_name.as_deref(),
                    });
            }
        } else if let Ok(Some(mut existing)) = self.store.get_tracked_item_by_box_id(box_id) {
            existing.rel_path = tmp_rel;
            existing.name = tmp_name;
            existing.updated_at = format_utc(Utc::now());
            let _ = self.store.upsert_tracked_item(&existing);
        }
        Ok(true)
    }

    /// Repeats a rename made on Box, or sets it aside if this item cannot be renamed here.
    async fn apply_single_local_move(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        mv: SyncAction,
        moved_local_prefixes: &mut Vec<(String, String, bool)>,
    ) -> Result<(), ReconcileError> {
        let SyncAction::LocalMoveRename {
            remote,
            to_rel_path,
            ..
        } = &mv
        else {
            return Ok(());
        };
        if is_equal_or_under_any_prefix(to_rel_path, &ctx.missing_local_folders) {
            return Ok(());
        }
        let (remote, to_rel_path) = (remote.clone(), to_rel_path.clone());
        match self.try_local_move(ctx, mv, moved_local_prefixes).await {
            Err(ReconcileError::Transfer(err @ TransferError::LocalTargetChanged { .. })) => {
                // Usually it appeared after the comparison, and the next one sees both. Should it
                // still be here then, it is something that a comparison does not look at.
                let is_known = self
                    .store
                    .list_blocked_changes(ctx.root.id)?
                    .iter()
                    .any(|change| change.box_id == remote.box_id);
                let reason = "something else has its name here".to_string();
                self.set_remote_item_aside(ctx, &remote, &to_rel_path, reason)?;
                if is_known {
                    Ok(())
                } else {
                    Err(err.into())
                }
            }
            Err(err) => match problem_of_one_item(&err) {
                Some(reason) => self.set_remote_item_aside(ctx, &remote, &to_rel_path, reason),
                None => Err(err),
            },
            done => done,
        }
    }

    async fn try_local_move(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        mv: SyncAction,
        moved_local_prefixes: &mut Vec<(String, String, bool)>,
    ) -> Result<(), ReconcileError> {
        let SyncAction::LocalMoveRename {
            box_id,
            from_rel_path,
            to_rel_path,
            item_type,
            remote,
            ..
        } = mv
        else {
            return Ok(());
        };
        if check_windows_incompatible_remote_path(
            &self.store,
            ctx.root.id,
            &box_id,
            &to_rel_path,
            self.enforce_windows_filename_rules,
        ) {
            return Ok(());
        }
        let eff_from_rel = rewrite_local_moved_path(&from_rel_path, moved_local_prefixes);
        self.notify_local_write_path(ctx.root.id, &eff_from_rel, Duration::from_millis(800));
        self.notify_local_write_path(ctx.root.id, &to_rel_path, Duration::from_secs(30));
        let src = rel_path_to_local_path(ctx.root_dir, &eff_from_rel);
        let dst = rel_path_to_local_path(ctx.root_dir, &to_rel_path);
        let mut needs_download = false;
        let mut is_renamed = false;
        if eff_from_rel == to_rel_path {
            // Already moved along with an enclosing ancestor folder rename.
            if !dst.exists() {
                if item_type == ItemType::Folder {
                    tokio::fs::create_dir_all(&dst).await?;
                } else {
                    needs_download = true;
                }
            }
        } else if src.exists() {
            if let Some(parent) = dst.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            if is_other_item(&src, &dst) {
                return Err(ReconcileError::Transfer(
                    TransferError::LocalTargetChanged {
                        rel_path: to_rel_path,
                    },
                ));
            }
            self.store.note_unconfirmed_move(&UnconfirmedMove {
                direction: TransferDirection::Download,
                sync_root_id: ctx.root.id,
                box_id: box_id.clone(),
                item_type,
                from_rel_path: eff_from_rel.clone(),
                to_rel_path: to_rel_path.clone(),
                parent_box_id: remote
                    .parent_box_id
                    .clone()
                    .unwrap_or_else(|| ctx.root.box_folder_id.clone()),
                noted_at: Utc::now(),
            })?;
            if let Err(err) = rename_with_lock_retry_async(&src, &dst).await {
                let _ = self.store.forget_unconfirmed_move(ctx.root.id, &box_id);
                return Err(err.into());
            }
            is_renamed = true;
            if item_type == ItemType::Folder {
                moved_local_prefixes.push((eff_from_rel.clone(), to_rel_path.clone(), true));
            }
            ctx.local_move_count += 1;
        } else if !dst.exists() {
            if item_type == ItemType::Folder {
                tokio::fs::create_dir_all(&dst).await?;
            } else {
                needs_download = true;
            }
        }
        if item_type == ItemType::Folder {
            remap_folder_id_map_prefix(
                &mut ctx.folder_id_map,
                &eff_from_rel,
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
        }
        self.notify_local_write_path(ctx.root.id, &to_rel_path, Duration::from_millis(800));
        let last_synced = match item_type {
            ItemType::File => self.store.get_tracked_item_by_box_id(&box_id)?,
            ItemType::Folder => None,
        };
        if item_type == ItemType::File && (needs_download || last_synced.is_none()) {
            ctx.downloads_after_moves.push((*remote).clone());
        }
        if !needs_download {
            let mut tracked =
                tracked_from_remote_and_path(&remote, ctx.root.id, &dst, ctx.trust_inodes)?;
            if let Some(last_synced) = last_synced {
                let is_changed_on_box;
                (tracked, is_changed_on_box) = relocated_file_record(&last_synced, tracked);
                if is_changed_on_box {
                    ctx.downloads_after_moves.push((*remote).clone());
                }
            } else if item_type == ItemType::File {
                // Nobody knows which content this is, so the download has to look.
                tracked.local_mtime_ns = None;
            }
            // A renamed folder took its content along, and that is recorded in the same step.
            let is_recorded = is_renamed
                && item_type == ItemType::Folder
                && self
                    .store
                    .relocate_tracked_folder_subtree(&FolderSubtreeRelocation {
                        sync_root_id: ctx.root.id,
                        folder_box_id: &box_id,
                        from_rel_path: &eff_from_rel,
                        to_rel_path: &to_rel_path,
                        new_name: &tracked.name,
                        new_parent_box_id: tracked
                            .parent_box_id
                            .as_deref()
                            .unwrap_or(&ctx.root.box_folder_id),
                        etag: tracked.etag.as_deref(),
                        remote_modified_at: tracked.remote_modified_at.as_deref(),
                        local_mtime_ns: tracked.local_mtime_ns,
                        local_dev: tracked.local_dev,
                        local_ino: tracked.local_ino,
                        new_remote_name: tracked.remote_name.as_deref(),
                    })
                    .is_ok();
            if !is_recorded {
                self.store.upsert_tracked_item(&tracked)?;
            }
        }
        if is_renamed {
            self.store.forget_unconfirmed_move(ctx.root.id, &box_id)?;
        }
        ctx.actions_executed += 1;
        Ok(())
    }

    pub(super) async fn execute_local_moves(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        mut local_moves: Vec<SyncAction>,
    ) -> Result<(), ReconcileError> {
        local_moves.sort_by(|a, b| match (a, b) {
            (
                SyncAction::LocalMoveRename {
                    from_rel_path: fa,
                    item_type: ia,
                    ..
                },
                SyncAction::LocalMoveRename {
                    from_rel_path: fb,
                    item_type: ib,
                    ..
                },
            ) => path_depth(fa)
                .cmp(&path_depth(fb))
                .then_with(|| matches!(ia, ItemType::File).cmp(&matches!(ib, ItemType::File)))
                .then_with(|| fa.cmp(fb)),
            _ => std::cmp::Ordering::Equal,
        });
        let mut pending_local_moves = local_moves;
        let mut moved_local_prefixes: Vec<(String, String, bool)> = Vec::new();
        let mut swapped_local_box_ids: HashSet<String> = HashSet::new();

        while !pending_local_moves.is_empty() {
            check_cancelled(ctx.cancel)?;
            let mut ready_local_moves =
                partition_ready_local_moves(&mut pending_local_moves, &moved_local_prefixes);

            if ready_local_moves.is_empty() {
                // Detected a 2+ local rename cycle (e.g. `A <-> B` or `A -> B -> C -> A`): break
                // one cycle edge through a temporary sibling name on disk (and SQLite so
                // `UNIQUE(sync_root_id, rel_path)` stays valid during the swap!).
                if self
                    .try_break_local_move_cycle(
                        ctx,
                        &pending_local_moves,
                        &mut moved_local_prefixes,
                        &mut swapped_local_box_ids,
                    )
                    .await?
                {
                    continue;
                }
                // Guaranteed termination fallback if remaining items cannot be cycle-broken.
                ready_local_moves.push(pending_local_moves.remove(0));
            }

            for mv in ready_local_moves {
                check_cancelled(ctx.cancel)?;
                self.apply_single_local_move(ctx, mv, &mut moved_local_prefixes)
                    .await?;
            }
        }
        Ok(())
    }
}
