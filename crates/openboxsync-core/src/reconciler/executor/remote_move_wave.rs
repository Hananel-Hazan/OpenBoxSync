use super::context::ReconcileExecCtx;
use super::folder_ops::{path_depth, resolve_parent_box_id};
use super::local_moves::{join_parent_rel_and_name, remap_folder_id_map_prefix};
use crate::reconciler::planner::{is_strict_descendant_of, parent_rel_of};
use crate::reconciler::*;
use crate::split_backup::split_folder_name_for;

/// Returns `true` when any slash-delimited strict ancestor prefix of `dst_lower` is still
/// pending as a folder move target or still occupied as a move source (`O(depth)` lookup
/// instead of linearly scanning all pending targets and occupied sources per candidate).
fn has_strict_ancestor_in_targets_or_sources(
    dst_lower: &str,
    pending_folder_targets_lower: &HashSet<String>,
    occupied_move_sources_lower: &HashMap<String, usize>,
) -> bool {
    if pending_folder_targets_lower.is_empty() && occupied_move_sources_lower.is_empty() {
        return false;
    }
    for (idx, byte) in dst_lower.bytes().enumerate() {
        if byte == b'/' {
            let anc = &dst_lower[..idx];
            if pending_folder_targets_lower.contains(anc)
                || occupied_move_sources_lower.contains_key(anc)
            {
                return true;
            }
        }
    }
    false
}

/// Computes the current Box-side relative path of a pending folder move's source after any
/// enclosing ancestor folders have already moved in this batch.
pub(super) fn effective_pending_move_source_lower(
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
pub(super) fn is_move_relocated_with_ancestor(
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

/// Orders `SyncAction::RemoteMoveRename` actions so ancestor folders always precede descendants
/// and moves vacating an occupied path (`mv B C`) precede moves entering that path (`mv A B`).
pub(in crate::reconciler) fn order_remote_moves(remote_moves: &mut [SyncAction]) {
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
            let (Some(i_from), Some(i_to), Some(i_depth)) = (
                match &remote_moves[i] {
                    SyncAction::RemoteMoveRename { from_rel_path, .. } => {
                        Some(from_rel_path.clone())
                    }
                    _ => None,
                },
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
            let i_from_lower = i_from.to_ascii_lowercase();
            let i_to_lower = i_to.to_ascii_lowercase();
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
                let j_from_lower = j_from.to_ascii_lowercase();
                let j_to_lower = j_to.to_ascii_lowercase();
                let j_vacates_i_target = i_to_lower == j_from_lower
                    || is_strict_descendant_of(&i_to_lower, &j_from_lower);
                let cycle = j_to_lower == i_from_lower
                    || is_strict_descendant_of(&j_to_lower, &i_from_lower);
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

impl SyncEngine {
    async fn try_break_remote_folder_move_cycle(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        pending_folder_moves: &mut [SyncAction],
        occupied_move_sources_lower: &HashMap<String, usize>,
        swapped_folder_sources: &mut HashMap<String, String>,
    ) -> bool {
        let cycle_idx = pending_folder_moves.iter().position(|mv| match mv {
            SyncAction::RemoteMoveRename {
                box_id,
                from_rel_path,
                to_rel_path,
                ..
            } => {
                if swapped_folder_sources.contains_key(box_id) {
                    return false;
                }
                let parent_ready =
                    resolve_parent_box_id(to_rel_path, &ctx.root.box_folder_id, &ctx.folder_id_map)
                        .is_ok();
                if !parent_ready {
                    return false;
                }
                let eff_src =
                    effective_pending_move_source_lower(from_rel_path, &ctx.moved_folder_prefixes);
                let dst_lower = to_rel_path.to_ascii_lowercase();
                let blockers = occupied_move_sources_lower
                    .get(&dst_lower)
                    .copied()
                    .unwrap_or(0);
                blockers > usize::from(eff_src == dst_lower)
            }
            _ => false,
        });
        let Some(idx) = cycle_idx else {
            return false;
        };
        let SyncAction::RemoteMoveRename {
            box_id,
            from_rel_path,
            etag,
            ..
        } = &mut pending_folder_moves[idx]
        else {
            return false;
        };
        let cur_key = ctx
            .folder_id_map
            .iter()
            .find_map(|(k, v)| (v == box_id).then(|| k.clone()))
            .unwrap_or_else(|| from_rel_path.clone());
        let tmp_name = format!(".openboxsync-swap-{}", uuid::Uuid::new_v4().simple());
        let tmp_rel = join_parent_rel_and_name(parent_rel_of(&cur_key), &tmp_name);
        let mut tmp_res = self
            .client
            .move_or_rename_folder(box_id, None, Some(&tmp_name), etag.as_deref())
            .await;
        if matches!(tmp_res, Err(BoxApiError::PreconditionFailed { .. })) {
            if let Ok(remote_folder) = self.client.get_folder_info(box_id).await {
                tmp_res = self
                    .client
                    .move_or_rename_folder(
                        box_id,
                        None,
                        Some(&tmp_name),
                        remote_folder.etag.as_deref(),
                    )
                    .await;
            }
        }
        let Ok(tmp_entry) = tmp_res else {
            return false;
        };
        *etag = tmp_entry.etag.clone();
        remap_folder_id_map_prefix(&mut ctx.folder_id_map, &cur_key, &tmp_rel, box_id);
        if let Ok(Some(existing)) = self.store.get_tracked_item_by_box_id(box_id) {
            let parent_id = tmp_entry
                .parent
                .as_ref()
                .map(|p| p.id.clone())
                .or(existing.parent_box_id)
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
                    etag: tmp_entry.etag.as_deref(),
                    remote_modified_at: existing.remote_modified_at.as_deref(),
                    local_mtime_ns: existing.local_mtime_ns,
                    local_dev: existing.local_dev,
                    local_ino: existing.local_ino,
                    new_remote_name: existing.remote_name.as_deref(),
                });
        }
        swapped_folder_sources.insert(box_id.clone(), tmp_rel);
        true
    }

    /// Kahn-style topological wave scheduler across folder moves and folder creates:
    /// A folder op is ready in the current wave iff:
    ///   (a) its destination parent is already resolved in `folder_id_map` (or is the root), AND
    ///   (b) no other still-pending folder move still occupies `target_rel_path` on Box.
    /// This handles arbitrary multi-level move/create/vacate chains and breaks 2+ cyclic swaps
    /// (`A <-> B`) cleanly via a temporary Box name `.openboxsync-swap-<uuid>`.
    pub(super) async fn execute_folder_moves_and_creates_wave(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        mut pending_folder_moves: Vec<SyncAction>,
        create_remote_folders: Vec<SyncAction>,
    ) -> Result<(), ReconcileError> {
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

        let mut swapped_folder_sources: HashMap<String, String> = HashMap::new();
        while !pending_folder_moves.is_empty() || !pending_folder_creates.is_empty() {
            check_cancelled(ctx.cancel)?;

            // Collect Box-side source paths still occupied and destination folder targets still
            // in flight among pending non-ancestor-relocated moves so child moves/creates never
            // execute inside an ancestor folder that is mid-swap or mid-chain.
            let mut occupied_move_sources_lower: HashMap<String, usize> =
                HashMap::with_capacity(pending_folder_moves.len());
            let mut pending_folder_targets_lower: HashSet<String> =
                HashSet::with_capacity(pending_folder_moves.len());
            for mv in &pending_folder_moves {
                if let SyncAction::RemoteMoveRename {
                    box_id,
                    from_rel_path,
                    to_rel_path,
                    ..
                } = mv
                {
                    if !is_move_relocated_with_ancestor(
                        from_rel_path,
                        to_rel_path,
                        &ctx.moved_folder_prefixes,
                    ) {
                        let eff_src = swapped_folder_sources
                            .get(box_id)
                            .map(|s| s.to_ascii_lowercase())
                            .unwrap_or_else(|| {
                                effective_pending_move_source_lower(
                                    from_rel_path,
                                    &ctx.moved_folder_prefixes,
                                )
                            });
                        *occupied_move_sources_lower.entry(eff_src).or_insert(0) += 1;
                        pending_folder_targets_lower.insert(to_rel_path.to_ascii_lowercase());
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
                        box_id,
                        from_rel_path,
                        to_rel_path,
                        ..
                    } => {
                        if is_move_relocated_with_ancestor(
                            from_rel_path,
                            to_rel_path,
                            &ctx.moved_folder_prefixes,
                        ) {
                            true
                        } else {
                            let parent_ready = resolve_parent_box_id(
                                to_rel_path,
                                &ctx.root.box_folder_id,
                                &ctx.folder_id_map,
                            )
                            .is_ok();
                            if !parent_ready {
                                false
                            } else {
                                let eff_src = swapped_folder_sources
                                    .get(box_id)
                                    .map(|s| s.to_ascii_lowercase())
                                    .unwrap_or_else(|| {
                                        effective_pending_move_source_lower(
                                            from_rel_path,
                                            &ctx.moved_folder_prefixes,
                                        )
                                    });
                                let dst_lower = to_rel_path.to_ascii_lowercase();
                                let blocked_by_pending_ancestor =
                                    has_strict_ancestor_in_targets_or_sources(
                                        &dst_lower,
                                        &pending_folder_targets_lower,
                                        &occupied_move_sources_lower,
                                    );
                                if blocked_by_pending_ancestor {
                                    false
                                } else {
                                    let blockers = occupied_move_sources_lower
                                        .get(&dst_lower)
                                        .copied()
                                        .unwrap_or(0);
                                    let self_blocks = usize::from(eff_src == dst_lower);
                                    blockers <= self_blocks
                                }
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
                    check_cancelled(ctx.cancel)?;
                    Box::pin(self.execute_remote_move_action(ctx, mv)).await?;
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
                let parent_ready =
                    resolve_parent_box_id(&item.0, &ctx.root.box_folder_id, &ctx.folder_id_map)
                        .is_ok();
                let vacated = !occupied_move_sources_lower.contains_key(&dst_lower);
                let blocked_by_pending_ancestor = has_strict_ancestor_in_targets_or_sources(
                    &dst_lower,
                    &pending_folder_targets_lower,
                    &occupied_move_sources_lower,
                );
                if parent_ready && vacated && !blocked_by_pending_ancestor {
                    ready_creates.push(item);
                } else {
                    deferred_creates.push(item);
                }
            }
            pending_folder_creates = deferred_creates;

            if !ready_creates.is_empty() {
                Box::pin(self.execute_create_remote_folders_batch(ctx, ready_creates)).await?;
                continue;
            }

            // 3. Cycle-breaker: park one cycle member under `.openboxsync-swap-<uuid>`.
            if self
                .try_break_remote_folder_move_cycle(
                    ctx,
                    &mut pending_folder_moves,
                    &occupied_move_sources_lower,
                    &mut swapped_folder_sources,
                )
                .await
            {
                continue;
            }

            // 4. Zero-progress fallback: pop the single shallowest remaining item to guarantee
            //    strict termination (e.g. missing/vanished parent or temp rename rejected 403).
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
                Box::pin(self.execute_remote_move_action(ctx, mv)).await?;
            } else {
                let cr = pending_folder_creates.remove(0);
                Box::pin(self.execute_create_remote_folders_batch(ctx, vec![cr])).await?;
            }
        }
        Ok(())
    }

    async fn try_break_remote_file_move_cycle(
        &self,
        ctx: &ReconcileExecCtx<'_>,
        pending_file_moves: &mut [SyncAction],
        swapped_file_sources: &mut HashMap<String, String>,
    ) -> Result<bool, ReconcileError> {
        let cycle_idx = pending_file_moves.iter().position(|mv| match mv {
            SyncAction::RemoteMoveRename { box_id, .. } => {
                !swapped_file_sources.contains_key(box_id)
            }
            _ => false,
        });
        let Some(idx) = cycle_idx else {
            return Ok(false);
        };
        let SyncAction::RemoteMoveRename {
            box_id,
            from_rel_path,
            etag,
            ..
        } = &mut pending_file_moves[idx]
        else {
            return Ok(false);
        };
        let tmp_name = format!(".openboxsync-swap-{}", uuid::Uuid::new_v4().simple());
        let cur_eff =
            effective_pending_move_source_lower(from_rel_path, &ctx.moved_folder_prefixes);
        let tmp_rel = join_parent_rel_and_name(parent_rel_of(&cur_eff), &tmp_name);
        let split_opt = if ctx.root.sync_mode == SyncMode::BackupUploadOnly
            && self
                .store
                .has_split_backups_for_root(ctx.root.id)
                .unwrap_or(false)
        {
            self.store.get_split_backup_by_folder_id(box_id)?
        } else {
            None
        };
        let tmp_res = if let Some(split_rec) = split_opt {
            let tmp_split_name = split_folder_name_for(&tmp_name);
            self.client
                .move_or_rename_folder(
                    &split_rec.split_folder_box_id,
                    None,
                    Some(&tmp_split_name),
                    None,
                )
                .await
        } else {
            self.client
                .move_or_rename_file(box_id, None, Some(&tmp_name), etag.as_deref())
                .await
        };
        let Ok(tmp_entry) = tmp_res else {
            return Ok(false);
        };
        *etag = tmp_entry.etag.clone();
        if let Ok(Some(mut existing)) = self.store.get_tracked_item_by_box_id(box_id) {
            existing.rel_path = tmp_rel.clone();
            existing.name = tmp_name;
            existing.etag = tmp_entry.etag.or(existing.etag);
            existing.updated_at = format_utc(Utc::now());
            let _ = self.store.upsert_tracked_item(&existing);
        }
        swapped_file_sources.insert(box_id.clone(), tmp_rel);
        Ok(true)
    }

    /// Vacancy-ordered file move scheduler with 2+ cycle breaking (e.g. `a.txt <-> b.txt`).
    pub(super) async fn execute_file_moves_wave(
        &self,
        ctx: &mut ReconcileExecCtx<'_>,
        mut file_moves: Vec<SyncAction>,
    ) -> Result<(), ReconcileError> {
        order_remote_moves(&mut file_moves);
        let mut pending_file_moves = file_moves;
        let mut swapped_file_sources: HashMap<String, String> = HashMap::new();
        while !pending_file_moves.is_empty() {
            check_cancelled(ctx.cancel)?;
            let mut occupied_file_srcs_lower: HashMap<String, usize> =
                HashMap::with_capacity(pending_file_moves.len());
            for mv in &pending_file_moves {
                if let SyncAction::RemoteMoveRename {
                    box_id,
                    from_rel_path,
                    to_rel_path,
                    ..
                } = mv
                {
                    if !is_move_relocated_with_ancestor(
                        from_rel_path,
                        to_rel_path,
                        &ctx.moved_folder_prefixes,
                    ) {
                        let eff_src = swapped_file_sources
                            .get(box_id)
                            .map(|s| s.to_ascii_lowercase())
                            .unwrap_or_else(|| {
                                effective_pending_move_source_lower(
                                    from_rel_path,
                                    &ctx.moved_folder_prefixes,
                                )
                            });
                        *occupied_file_srcs_lower.entry(eff_src).or_insert(0) += 1;
                    }
                }
            }

            let mut ready_file_moves = Vec::new();
            let mut deferred_file_moves = Vec::with_capacity(pending_file_moves.len());
            for mv in pending_file_moves.drain(..) {
                let is_ready = match &mv {
                    SyncAction::RemoteMoveRename {
                        box_id,
                        from_rel_path,
                        to_rel_path,
                        ..
                    } => {
                        if is_move_relocated_with_ancestor(
                            from_rel_path,
                            to_rel_path,
                            &ctx.moved_folder_prefixes,
                        ) {
                            true
                        } else {
                            let eff_src = swapped_file_sources
                                .get(box_id)
                                .map(|s| s.to_ascii_lowercase())
                                .unwrap_or_else(|| {
                                    effective_pending_move_source_lower(
                                        from_rel_path,
                                        &ctx.moved_folder_prefixes,
                                    )
                                });
                            let dst_lower = to_rel_path.to_ascii_lowercase();
                            let blockers = occupied_file_srcs_lower
                                .get(&dst_lower)
                                .copied()
                                .unwrap_or(0);
                            let self_blocks = usize::from(eff_src == dst_lower);
                            blockers <= self_blocks
                        }
                    }
                    _ => true,
                };
                if is_ready {
                    ready_file_moves.push(mv);
                } else {
                    deferred_file_moves.push(mv);
                }
            }
            pending_file_moves = deferred_file_moves;

            if !ready_file_moves.is_empty() {
                for mv in ready_file_moves {
                    check_cancelled(ctx.cancel)?;
                    Box::pin(self.execute_remote_move_action(ctx, mv)).await?;
                }
                continue;
            }

            if self
                .try_break_remote_file_move_cycle(
                    ctx,
                    &mut pending_file_moves,
                    &mut swapped_file_sources,
                )
                .await?
            {
                continue;
            }

            let mv = pending_file_moves.remove(0);
            Box::pin(self.execute_remote_move_action(ctx, mv)).await?;
        }
        Ok(())
    }
}
