use super::context::{tracked_from_download, tracked_from_remote_and_path, ReconcileExecCtx};
use super::delete_ops::unlink_local_path;
use super::folder_ops::path_depth;
use crate::reconciler::planner::{is_strict_descendant_of, parent_rel_of};
use crate::reconciler::scanner::check_windows_incompatible_remote_path;
use crate::reconciler::*;

pub(super) async fn rename_with_lock_retry_async(src: &Path, dst: &Path) -> io::Result<()> {
    let src_owned = to_os_fs_path(src);
    let dst_owned = to_os_fs_path(dst);
    tokio::task::spawn_blocking(move || rename_with_lock_retry(&src_owned, &dst_owned))
        .await
        .map_err(|e| io::Error::other(e.to_string()))?
}

pub(super) async fn unlink_local_path_async(target: &Path) -> io::Result<()> {
    let target_owned = target.to_path_buf();
    tokio::task::spawn_blocking(move || unlink_local_path(&target_owned))
        .await
        .map_err(|e| io::Error::other(e.to_string()))?
}

pub(super) async fn remove_empty_dir_if_possible_async(target: &Path) -> io::Result<()> {
    let os_target = to_os_fs_path(target);
    tokio::task::spawn_blocking(move || {
        match crate::platform::retry_on_lock_io(|| fs::remove_dir(&os_target)) {
            Ok(()) => Ok(()),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::DirectoryNotEmpty
                ) =>
            {
                Ok(())
            }
            Err(e) => Err(e),
        }
    })
    .await
    .map_err(|e| io::Error::other(e.to_string()))?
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

    async fn apply_single_local_move(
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
            also_download,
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
        let mut effective_also_download = also_download;
        if eff_from_rel == to_rel_path {
            // Already moved along with an enclosing ancestor folder rename.
            if !dst.exists() {
                if item_type == ItemType::Folder {
                    tokio::fs::create_dir_all(&dst).await?;
                } else {
                    effective_also_download = true;
                }
            }
        } else if src.exists() {
            if let Some(parent) = dst.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            rename_with_lock_retry_async(&src, &dst).await?;
            if item_type == ItemType::Folder {
                moved_local_prefixes.push((eff_from_rel.clone(), to_rel_path.clone(), true));
            }
            ctx.local_move_count += 1;
        } else if !dst.exists() {
            if item_type == ItemType::Folder {
                tokio::fs::create_dir_all(&dst).await?;
            } else {
                effective_also_download = true;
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
        if effective_also_download && item_type == ItemType::File {
            let dl = download_file_resumable(
                &self.client,
                &self.store,
                &DownloadRequest {
                    sync_root_id: ctx.root.id,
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
                ctx.root.id,
                &remote,
                &dl,
                ctx.trust_inodes,
            ))?;
            self.notify_local_write_path(ctx.root.id, &to_rel_path, Duration::from_millis(800));
            ctx.downloads += 1;
        } else {
            self.notify_local_write_path(ctx.root.id, &to_rel_path, Duration::from_millis(800));
            self.store
                .upsert_tracked_item(&tracked_from_remote_and_path(
                    &remote,
                    ctx.root.id,
                    &dst,
                    ctx.trust_inodes,
                )?)?;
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
