use super::backup_chunked::BackupScanCheckpoint;
use super::executor::FolderMapScope;
use super::scanner::{
    ignore_for_rel_prefix, probe_backup_top_level_units, scan_local_direct_children_checked,
    scan_local_subtree_checked_with_policy_and_lookup_and_progress,
    should_fallback_for_scoped_deletes_async, LocalScanNameConfig,
};
use super::*;
use crate::safe_namemap::is_reserved_namemap_filename;

/// Computes a pure 3-way reconciliation plan between SQLite `baseline`, optional `local` disk snapshot,
/// and `remote` Box snapshot. Enforces move detection, `<500 MB` vs `>=500 MB` conflict handling,
/// and the `>50` local delete circuit breaker.
pub fn reconcile_three_way<F>(
    sync_root_id: i64,
    baseline: &[TrackedItem],
    local: Option<&[LocalSnapshotEntry]>,
    remote: &[RemoteSnapshotEntry],
    policy: &ReconcilePolicy,
    local_sha1_lookup: F,
) -> ReconcileOutcome
where
    F: FnMut(&str) -> Option<String>,
{
    reconcile_three_way_with_inode_policy(
        sync_root_id,
        baseline,
        local,
        remote,
        policy,
        true,
        local_sha1_lookup,
    )
}

/// Pure 3-way reconciliation variant allowing callers to disable `(dev, ino)` move inference
/// (`trust_posix_inodes = false`) on non-POSIX-inode filesystems (`exFAT`, `NTFS`, `FUSE`, `CIFS`),
/// where synthetic inode numbers may change or be recycled across files.
pub fn reconcile_three_way_with_inode_policy<F>(
    sync_root_id: i64,
    baseline: &[TrackedItem],
    local: Option<&[LocalSnapshotEntry]>,
    remote: &[RemoteSnapshotEntry],
    policy: &ReconcilePolicy,
    trust_posix_inodes: bool,
    mut local_sha1_lookup: F,
) -> ReconcileOutcome
where
    F: FnMut(&str) -> Option<String>,
{
    let base_by_box_id: HashMap<&str, &TrackedItem> =
        baseline.iter().map(|b| (b.box_id.as_str(), b)).collect();
    let base_by_rel: HashMap<&str, &TrackedItem> =
        baseline.iter().map(|b| (b.rel_path.as_str(), b)).collect();
    let remote_by_box_id: HashMap<&str, &RemoteSnapshotEntry> =
        remote.iter().map(|r| (r.box_id.as_str(), r)).collect();
    let remote_by_rel: HashMap<&str, &RemoteSnapshotEntry> =
        remote.iter().map(|r| (r.rel_path.as_str(), r)).collect();

    let mut actions = Vec::new();
    let today = policy.effective_date();

    // Remote-only pass (used by LowFreqClone outside its 24h local scan).
    let Some(local_entries) = local else {
        for b in baseline {
            if b.sync_state == SyncState::ConflictPendingUser {
                continue;
            }
            match remote_by_box_id.get(b.box_id.as_str()) {
                None => {
                    actions.push(SyncAction::DeleteLocal {
                        box_id: b.box_id.clone(),
                        rel_path: b.rel_path.clone(),
                        item_type: b.item_type,
                    });
                }
                Some(r) => {
                    if r.rel_path != b.rel_path {
                        let also_download = r.item_type == ItemType::File && remote_changed(b, r);
                        actions.push(SyncAction::LocalMoveRename {
                            box_id: b.box_id.clone(),
                            from_rel_path: b.rel_path.clone(),
                            to_rel_path: r.rel_path.clone(),
                            item_type: r.item_type,
                            remote: Box::new((*r).clone()),
                            also_download,
                        });
                    } else if r.item_type == ItemType::File && remote_changed(b, r) {
                        actions.push(SyncAction::DownloadFile {
                            remote: Box::new((*r).clone()),
                        });
                    }
                }
            }
        }
        for r in remote {
            if !base_by_box_id.contains_key(r.box_id.as_str()) {
                match r.item_type {
                    ItemType::Folder => actions.push(SyncAction::CreateLocalFolder {
                        remote: Box::new(r.clone()),
                    }),
                    ItemType::File => actions.push(SyncAction::DownloadFile {
                        remote: Box::new(r.clone()),
                    }),
                }
            }
        }
        return ReconcileOutcome::Planned { actions };
    };

    let local_by_rel: HashMap<&str, &LocalSnapshotEntry> = local_entries
        .iter()
        .map(|l| (l.rel_path.as_str(), l))
        .collect();

    let mut sha1_cache: HashMap<String, Option<String>> = HashMap::new();
    let mut get_local_sha1 = |l: &LocalSnapshotEntry| -> Option<String> {
        if let Some(ref s) = l.sha1 {
            return Some(s.clone());
        }
        sha1_cache
            .entry(l.rel_path.clone())
            .or_insert_with(|| local_sha1_lookup(&l.rel_path))
            .clone()
    };

    let mut handled_box_ids: HashSet<String> = HashSet::new();
    let mut handled_local_rels: HashSet<String> = HashSet::new();
    let mut handled_remote_rels: HashSet<String> = HashSet::new();

    // 1. Detect Remote Move/Rename (same box_id, remote rel_path changed).
    // Precompute baseline paths that are vacating locally via a clean remote move (enabling
    // chain renames like `B -> C` + `A -> B` and swap cycles `A <-> B` to execute as clean
    // `LocalMoveRename` actions rather than spurious collisions) and all remotely moved source
    // paths (for detecting whether an old local folder duplicate still has non-moved children).
    let mut moved_baseline_rels: HashSet<&str> = HashSet::new();
    let mut clean_move_edges: Vec<(&str, &str)> = Vec::new();
    for b in baseline {
        if b.sync_state == SyncState::ConflictPendingUser {
            continue;
        }
        let Some(r) = remote_by_box_id.get(b.box_id.as_str()) else {
            continue;
        };
        if r.rel_path == b.rel_path {
            continue;
        }
        moved_baseline_rels.insert(b.rel_path.as_str());
    }
    for b in baseline {
        if b.sync_state == SyncState::ConflictPendingUser {
            continue;
        }
        let Some(r) = remote_by_box_id.get(b.box_id.as_str()) else {
            continue;
        };
        if r.rel_path == b.rel_path {
            continue;
        }
        if let Some(l_occ) = local_by_rel.get(b.rel_path.as_str()) {
            let folder_has_non_moved_children = b.item_type == ItemType::Folder && {
                let prefix_slash = format!("{}/", b.rel_path);
                local_entries.iter().any(|cand| {
                    cand.rel_path.starts_with(&prefix_slash)
                        && !moved_baseline_rels.contains(cand.rel_path.as_str())
                })
            };
            if l_occ.item_type == b.item_type
                && !folder_has_non_moved_children
                && (b.item_type != ItemType::File || !is_local_dirty(b, l_occ, &mut get_local_sha1))
            {
                clean_move_edges.push((b.rel_path.as_str(), r.rel_path.as_str()));
            }
        }
    }
    // Fixed-point prune `vacating_local_rels`: a clean remote move only vacates its local source
    // path in this pass if its own destination is either absent locally or also vacating.
    let mut vacating_local_rels: HashSet<&str> =
        clean_move_edges.iter().map(|(src, _)| *src).collect();
    loop {
        let next: HashSet<&str> = vacating_local_rels
            .iter()
            .copied()
            .filter(|src| {
                clean_move_edges.iter().any(|(edge_src, edge_dst)| {
                    edge_src == src
                        && (!local_by_rel.contains_key(*edge_dst)
                            || vacating_local_rels.contains(*edge_dst))
                })
            })
            .collect();
        if next.len() == vacating_local_rels.len() {
            break;
        }
        vacating_local_rels = next;
    }

    for b in baseline {
        if b.sync_state == SyncState::ConflictPendingUser {
            handled_box_ids.insert(b.box_id.clone());
            handled_local_rels.insert(b.rel_path.clone());
            continue;
        }
        let Some(r) = remote_by_box_id.get(b.box_id.as_str()) else {
            continue;
        };
        if r.rel_path == b.rel_path {
            continue;
        }

        // Every `r.rel_path != b.rel_path` item MUST be resolved directly inside Step 1 so it
        // never falls through to Step 3 (where a missing `b.rel_path` would wrongly emit
        // `DeleteRemote` against the moved Box ID or emit conflicting Download + Upload actions).
        handled_box_ids.insert(b.box_id.clone());
        handled_remote_rels.insert(r.rel_path.clone());

        let l_old = local_by_rel.get(b.rel_path.as_str()).copied();
        let dst_vacating = vacating_local_rels.contains(r.rel_path.as_str());
        // If another Step-1 remote move is still transitioning out of `r.rel_path` (e.g., colliding
        // at its own destination or resolving a dirty local edit), defer this move until the next
        // pass so both items never collide on `r.rel_path` in SQLite or on disk.
        if !dst_vacating && moved_baseline_rels.contains(r.rel_path.as_str()) {
            if l_old.is_some() {
                handled_local_rels.insert(b.rel_path.clone());
            }
            continue;
        }
        let l_dst = if dst_vacating {
            None
        } else {
            local_by_rel.get(r.rel_path.as_str()).copied()
        };

        if let Some(l_dst) = l_dst {
            // Destination collision (`r.rel_path` already exists locally and is not vacating, e.g.
            // both sides renamed `dirA -> dirB`, or remote renamed `a.txt -> b.txt` while local
            // also has `b.txt`).
            handled_local_rels.insert(l_dst.rel_path.clone());
            if r.item_type == ItemType::Folder && l_dst.item_type == ItemType::Folder {
                actions.push(SyncAction::AdoptExisting {
                    remote: Box::new((*r).clone()),
                    local: Box::new(l_dst.clone()),
                });
            } else if r.item_type == ItemType::File && l_dst.item_type == ItemType::File {
                let same_content = r.size == l_dst.size
                    && r.sha1.as_deref().is_some_and(|rs| {
                        get_local_sha1(l_dst)
                            .as_deref()
                            .is_some_and(|ls| ls.eq_ignore_ascii_case(rs))
                    });
                if same_content {
                    actions.push(SyncAction::AdoptExisting {
                        remote: Box::new((*r).clone()),
                        local: Box::new(l_dst.clone()),
                    });
                } else if l_dst.size.max(r.size) >= policy.large_conflict_threshold_bytes {
                    actions.push(SyncAction::FlagLargeConflict {
                        box_id: r.box_id.clone(),
                        rel_path: l_dst.rel_path.clone(),
                        remote: Box::new((*r).clone()),
                        local_size: l_dst.size,
                    });
                } else {
                    actions.push(SyncAction::ResolveSmallConflict {
                        box_id: r.box_id.clone(),
                        rel_path: l_dst.rel_path.clone(),
                        conflict_rel_path: format_conflict_rel_path(
                            &l_dst.rel_path,
                            today,
                            &policy.hostname,
                        ),
                        remote: Box::new((*r).clone()),
                    });
                }
            } else {
                actions.push(SyncAction::FlagLargeConflict {
                    box_id: r.box_id.clone(),
                    rel_path: l_dst.rel_path.clone(),
                    remote: Box::new((*r).clone()),
                    local_size: l_dst.size,
                });
            }

            if let Some(l_old) = l_old {
                handled_local_rels.insert(l_old.rel_path.clone());
                if b.item_type == ItemType::Folder && l_old.item_type == ItemType::Folder {
                    let prefix_slash = format!("{}/", b.rel_path);
                    let has_remaining_local_children = local_entries.iter().any(|cand| {
                        cand.rel_path.starts_with(&prefix_slash)
                            && !moved_baseline_rels.contains(cand.rel_path.as_str())
                    });
                    if has_remaining_local_children {
                        actions.push(SyncAction::CreateRemoteFolder {
                            local: Box::new(l_old.clone()),
                        });
                    } else {
                        actions.push(SyncAction::DeleteLocal {
                            box_id: String::new(),
                            rel_path: b.rel_path.clone(),
                            item_type: ItemType::Folder,
                        });
                    }
                } else if b.item_type == ItemType::File && l_old.item_type == ItemType::File {
                    if is_local_dirty(b, l_old, &mut get_local_sha1) {
                        actions.push(SyncAction::UploadNewFile {
                            local: Box::new(l_old.clone()),
                        });
                    } else {
                        actions.push(SyncAction::DeleteLocal {
                            box_id: String::new(),
                            rel_path: b.rel_path.clone(),
                            item_type: ItemType::File,
                        });
                    }
                } else {
                    match l_old.item_type {
                        ItemType::Folder => actions.push(SyncAction::CreateRemoteFolder {
                            local: Box::new(l_old.clone()),
                        }),
                        ItemType::File => actions.push(SyncAction::UploadNewFile {
                            local: Box::new(l_old.clone()),
                        }),
                    }
                }
            }
        } else if let Some(l_old) = l_old {
            handled_local_rels.insert(b.rel_path.clone());
            if l_old.item_type == b.item_type {
                let l_dirty = is_local_dirty(b, l_old, &mut get_local_sha1);
                let r_dirty = remote_changed(b, r);
                if l_dirty && b.item_type == ItemType::File {
                    let size_max = l_old.size.max(r.size);
                    if size_max >= policy.large_conflict_threshold_bytes {
                        actions.push(SyncAction::FlagLargeConflict {
                            box_id: b.box_id.clone(),
                            rel_path: b.rel_path.clone(),
                            remote: Box::new((*r).clone()),
                            local_size: l_old.size,
                        });
                    } else {
                        actions.push(SyncAction::ResolveSmallConflict {
                            box_id: b.box_id.clone(),
                            rel_path: b.rel_path.clone(),
                            conflict_rel_path: format_conflict_rel_path(
                                &b.rel_path,
                                today,
                                &policy.hostname,
                            ),
                            remote: Box::new((*r).clone()),
                        });
                    }
                } else {
                    actions.push(SyncAction::LocalMoveRename {
                        box_id: b.box_id.clone(),
                        from_rel_path: b.rel_path.clone(),
                        to_rel_path: r.rel_path.clone(),
                        item_type: r.item_type,
                        remote: Box::new((*r).clone()),
                        also_download: r.item_type == ItemType::File && r_dirty,
                    });
                }
            } else {
                // Local item at old path was replaced with the opposite kind (File <-> Folder):
                // honor the remote move at `r.rel_path` and upload the new local item at `b.rel_path`.
                match r.item_type {
                    ItemType::Folder => actions.push(SyncAction::CreateLocalFolder {
                        remote: Box::new((*r).clone()),
                    }),
                    ItemType::File => actions.push(SyncAction::DownloadFile {
                        remote: Box::new((*r).clone()),
                    }),
                }
                match l_old.item_type {
                    ItemType::Folder => actions.push(SyncAction::CreateRemoteFolder {
                        local: Box::new(l_old.clone()),
                    }),
                    ItemType::File => actions.push(SyncAction::UploadNewFile {
                        local: Box::new(l_old.clone()),
                    }),
                }
            }
        } else {
            // `b.rel_path` is missing locally AND `r.rel_path` is missing (or vacating) locally:
            // honor the remote move instead of emitting `DeleteRemote` against the moved Box item!
            if dst_vacating && r.item_type == ItemType::Folder {
                actions.push(SyncAction::LocalMoveRename {
                    box_id: b.box_id.clone(),
                    from_rel_path: b.rel_path.clone(),
                    to_rel_path: r.rel_path.clone(),
                    item_type: r.item_type,
                    remote: Box::new((*r).clone()),
                    also_download: false,
                });
            } else {
                match r.item_type {
                    ItemType::Folder => actions.push(SyncAction::CreateLocalFolder {
                        remote: Box::new((*r).clone()),
                    }),
                    ItemType::File => actions.push(SyncAction::DownloadFile {
                        remote: Box::new((*r).clone()),
                    }),
                }
            }
        }
    }

    // 2. Detect Local Move/Rename via (dev, ino) first, then fallback (size, sha1).
    let mut used_new_local: HashSet<String> = HashSet::new();

    // Pass 2a-swap: Detect POSIX `(dev, ino)` in-place rename swaps (`A <-> B`, `A -> B -> C -> A`)
    // and vacancy chains (`A -> B`, `B -> C`) where a moved item lands on a path that was occupied
    // by another baseline item which itself moved away. Fixed-point closure pruning guarantees we
    // never match atomic-save replacements, copies, or overwrites (`mv a b` where `b` was unlinked).
    if trust_posix_inodes {
        let mut undisturbed_dev_ino: HashSet<(i64, i64)> = HashSet::new();
        for b in baseline {
            if let (Some(b_dev), Some(b_ino)) = (b.local_dev, b.local_ino) {
                if b_ino > 0
                    && local_by_rel.get(b.rel_path.as_str()).is_some_and(|l| {
                        l.dev == Some(b_dev) && l.ino == Some(b_ino) && l.item_type == b.item_type
                    })
                {
                    undisturbed_dev_ino.insert((b_dev, b_ino));
                }
            }
        }

        let mut displaced_local_by_dev_ino: HashMap<(i64, i64), Vec<&LocalSnapshotEntry>> =
            HashMap::new();
        for l in local_entries {
            if handled_local_rels.contains(&l.rel_path) {
                continue;
            }
            let (Some(l_dev), Some(l_ino)) = (l.dev, l.ino) else {
                continue;
            };
            if l_ino <= 0 || undisturbed_dev_ino.contains(&(l_dev, l_ino)) {
                continue;
            }
            displaced_local_by_dev_ino
                .entry((l_dev, l_ino))
                .or_default()
                .push(l);
        }

        let mut candidate_moves: HashMap<usize, &LocalSnapshotEntry> = HashMap::new();
        let mut claimed_targets: HashSet<&str> = HashSet::new();
        for (b_idx, b) in baseline.iter().enumerate() {
            if handled_box_ids.contains(&b.box_id) {
                continue;
            }
            if !remote_by_box_id
                .get(b.box_id.as_str())
                .is_some_and(|r| r.rel_path == b.rel_path)
            {
                continue;
            }
            let (Some(b_dev), Some(b_ino)) = (b.local_dev, b.local_ino) else {
                continue;
            };
            if b_ino <= 0 || undisturbed_dev_ino.contains(&(b_dev, b_ino)) {
                continue;
            }
            let is_displaced = local_by_rel.get(b.rel_path.as_str()).is_none_or(|l_cur| {
                l_cur.dev != Some(b_dev)
                    || l_cur.ino != Some(b_ino)
                    || l_cur.item_type != b.item_type
            });
            if !is_displaced {
                continue;
            }
            let Some(bucket) = displaced_local_by_dev_ino.get(&(b_dev, b_ino)) else {
                continue;
            };
            let mut matching = bucket
                .iter()
                .copied()
                .filter(|l| l.item_type == b.item_type && l.rel_path != b.rel_path);
            let Some(target) = matching.next() else {
                continue;
            };
            if matching.next().is_some() || !claimed_targets.insert(target.rel_path.as_str()) {
                continue;
            }
            candidate_moves.insert(b_idx, target);
        }

        if !candidate_moves.is_empty() {
            let base_idx_by_box_id: HashMap<&str, usize> = baseline
                .iter()
                .enumerate()
                .map(|(i, b)| (b.box_id.as_str(), i))
                .collect();
            let mut remote_occupants_lower: HashMap<String, Vec<Option<usize>>> = HashMap::new();
            for r in remote {
                remote_occupants_lower
                    .entry(r.rel_path.to_ascii_lowercase())
                    .or_default()
                    .push(base_idx_by_box_id.get(r.box_id.as_str()).copied());
            }

            loop {
                let mut to_remove: Vec<usize> = Vec::new();
                for (&b_idx, &l_dst) in &candidate_moves {
                    let dst_lower = l_dst.rel_path.to_ascii_lowercase();
                    if let Some(occupants) = remote_occupants_lower.get(&dst_lower) {
                        let blocked = occupants.iter().any(|occ| match occ {
                            None => true,
                            Some(occ_idx) if *occ_idx == b_idx => false,
                            Some(occ_idx) => !candidate_moves.contains_key(occ_idx),
                        });
                        if blocked {
                            to_remove.push(b_idx);
                        }
                    }
                }
                if to_remove.is_empty() {
                    break;
                }
                for b_idx in to_remove {
                    candidate_moves.remove(&b_idx);
                }
            }

            let mut overlapping: Vec<(usize, &LocalSnapshotEntry)> = candidate_moves
                .into_iter()
                .filter(|&(b_idx, l_dst)| {
                    let b = &baseline[b_idx];
                    local_by_rel.contains_key(b.rel_path.as_str())
                        || base_by_rel.contains_key(l_dst.rel_path.as_str())
                        || remote_by_rel.contains_key(l_dst.rel_path.as_str())
                })
                .collect();
            overlapping.sort_by(|(a_idx, _), (b_idx, _)| {
                let a = &baseline[*a_idx];
                let b = &baseline[*b_idx];
                path_depth(&a.rel_path)
                    .cmp(&path_depth(&b.rel_path))
                    .then_with(|| a.rel_path.cmp(&b.rel_path))
            });
            for (b_idx, l) in overlapping {
                let b = &baseline[b_idx];
                emit_local_move_actions(
                    b,
                    l,
                    remote_by_box_id[b.box_id.as_str()],
                    policy,
                    today,
                    &mut get_local_sha1,
                    &mut actions,
                );
                handled_box_ids.insert(b.box_id.clone());
                handled_local_rels.insert(l.rel_path.clone());
                handled_remote_rels.insert(b.rel_path.clone());
                used_new_local.insert(l.rel_path.clone());
            }
        }
    }

    let missing_baseline: Vec<&TrackedItem> = baseline
        .iter()
        .filter(|b| {
            !handled_box_ids.contains(&b.box_id)
                && !local_by_rel.contains_key(b.rel_path.as_str())
                && remote_by_box_id
                    .get(b.box_id.as_str())
                    .is_some_and(|r| r.rel_path == b.rel_path)
        })
        .collect();

    let new_local_candidates: Vec<&LocalSnapshotEntry> = local_entries
        .iter()
        .filter(|l| {
            !handled_local_rels.contains(&l.rel_path)
                && !base_by_rel.contains_key(l.rel_path.as_str())
                && !remote_by_rel.contains_key(l.rel_path.as_str())
        })
        .collect();

    // Pass 2a-folders: Folder subtree move/rename match (works on both POSIX `(dev, ino)` mounts
    // and non-POSIX `fuseblk`/NTFS/exFAT/VeraCrypt mounts where `(dev, ino)` is disabled).
    // Matches missing tracked folders shallowest-first against new local folders via `(dev, ino)`
    // (when trusted) or relative descendant paths + byte sizes + sampled local SHA-1 verification,
    // and pairs all matched descendant folders and files by exact relative path first so duplicate
    // template files in sibling subfolders keep their exact Box IDs.
    let detected_folder_moves = detect_local_folder_subtree_moves(
        baseline,
        local_entries,
        &handled_box_ids,
        &used_new_local,
        |b| {
            remote_by_box_id
                .get(b.box_id.as_str())
                .is_some_and(|r| r.rel_path == b.rel_path)
        },
        |l| {
            !handled_local_rels.contains(&l.rel_path)
                && !remote_by_rel.contains_key(l.rel_path.as_str())
        },
        trust_posix_inodes,
        &mut get_local_sha1,
    );
    if !detected_folder_moves.is_empty() {
        let base_by_id_lookup: HashMap<&str, &TrackedItem> =
            baseline.iter().map(|b| (b.box_id.as_str(), b)).collect();
        for mv in detected_folder_moves {
            let (Some(&b_folder), Some(&l_folder), Some(&r_folder)) = (
                base_by_id_lookup.get(mv.folder_box_id.as_str()),
                local_by_rel.get(mv.to_rel_path.as_str()),
                remote_by_box_id.get(mv.folder_box_id.as_str()),
            ) else {
                continue;
            };
            emit_local_move_actions(
                b_folder,
                l_folder,
                r_folder,
                policy,
                today,
                &mut get_local_sha1,
                &mut actions,
            );
            handled_box_ids.insert(b_folder.box_id.clone());
            handled_local_rels.insert(l_folder.rel_path.clone());
            handled_remote_rels.insert(b_folder.rel_path.clone());
            used_new_local.insert(l_folder.rel_path.clone());

            for (child_box_id, child_local_rel) in mv.matched_descendants {
                let (Some(&b_child), Some(&l_child), Some(&r_child)) = (
                    base_by_id_lookup.get(child_box_id.as_str()),
                    local_by_rel.get(child_local_rel.as_str()),
                    remote_by_box_id.get(child_box_id.as_str()),
                ) else {
                    continue;
                };
                if handled_box_ids.contains(&b_child.box_id)
                    || used_new_local.contains(&l_child.rel_path)
                {
                    continue;
                }
                emit_local_move_actions(
                    b_child,
                    l_child,
                    r_child,
                    policy,
                    today,
                    &mut get_local_sha1,
                    &mut actions,
                );
                handled_box_ids.insert(b_child.box_id.clone());
                handled_local_rels.insert(l_child.rel_path.clone());
                handled_remote_rels.insert(b_child.rel_path.clone());
                used_new_local.insert(l_child.rel_path.clone());
            }
        }
    }

    // Pass 2a: Exact (local_dev, local_ino) match (strictly skipped on non-POSIX-inode mounts
    // such as exFAT/NTFS/FUSE and for invalid `ino <= 0`). Pre-indexed by `(dev, ino)` so large
    // scans with hundreds of thousands of new local entries remain O(1) per missing baseline item.
    if trust_posix_inodes && !missing_baseline.is_empty() {
        let mut new_local_by_dev_ino: HashMap<(i64, i64), Vec<&LocalSnapshotEntry>> =
            HashMap::new();
        for &cand in &new_local_candidates {
            if let (Some(c_dev), Some(c_ino)) = (cand.dev, cand.ino) {
                if c_ino > 0 {
                    new_local_by_dev_ino
                        .entry((c_dev, c_ino))
                        .or_default()
                        .push(cand);
                }
            }
        }
        for b in &missing_baseline {
            if handled_box_ids.contains(&b.box_id) {
                continue;
            }
            let (Some(b_dev), Some(b_ino)) = (b.local_dev, b.local_ino) else {
                continue;
            };
            if b_ino <= 0 {
                continue;
            }
            let Some(bucket) = new_local_by_dev_ino.get(&(b_dev, b_ino)) else {
                continue;
            };
            if let Some(&l) = bucket.iter().find(|cand| {
                !used_new_local.contains(&cand.rel_path) && cand.item_type == b.item_type
            }) {
                emit_local_move_actions(
                    b,
                    l,
                    remote_by_box_id[b.box_id.as_str()],
                    policy,
                    today,
                    &mut get_local_sha1,
                    &mut actions,
                );
                handled_box_ids.insert(b.box_id.clone());
                handled_local_rels.insert(l.rel_path.clone());
                handled_remote_rels.insert(b.rel_path.clone());
                used_new_local.insert(l.rel_path.clone());
            }
        }
    }

    // Pass 2b: Fallback (size, sha1) match for non-empty files whose inode changed.
    // Empty (`0-byte`) files all share the identical empty SHA-1 (`da39a3ee...`), so never pair
    // arbitrary `0-byte` files across unrelated folders by hash alone.
    let mut new_local_files_by_size: HashMap<i64, Vec<&LocalSnapshotEntry>> = HashMap::new();
    for &cand in &new_local_candidates {
        if cand.item_type == ItemType::File && cand.size > 0 {
            new_local_files_by_size
                .entry(cand.size as i64)
                .or_default()
                .push(cand);
        }
    }
    for b in &missing_baseline {
        if handled_box_ids.contains(&b.box_id) || b.item_type != ItemType::File || b.size <= 0 {
            continue;
        }
        let Some(ref b_sha1) = b.sha1 else {
            continue;
        };
        let Some(size_bucket) = new_local_files_by_size.get(&b.size) else {
            continue;
        };
        if let Some(&l) = size_bucket.iter().find(|cand| {
            !used_new_local.contains(&cand.rel_path)
                && get_local_sha1(cand)
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(b_sha1))
        }) {
            emit_local_move_actions(
                b,
                l,
                remote_by_box_id[b.box_id.as_str()],
                policy,
                today,
                &mut get_local_sha1,
                &mut actions,
            );
            handled_box_ids.insert(b.box_id.clone());
            handled_local_rels.insert(l.rel_path.clone());
            handled_remote_rels.insert(b.rel_path.clone());
            used_new_local.insert(l.rel_path.clone());
        }
    }

    // 3. Reconcile remaining baseline entries.
    for b in baseline {
        if handled_box_ids.contains(&b.box_id) {
            continue;
        }
        let r_opt = remote_by_box_id.get(b.box_id.as_str()).copied();
        let l_opt = if handled_local_rels.contains(&b.rel_path) {
            None
        } else {
            local_by_rel.get(b.rel_path.as_str()).copied()
        };

        match (l_opt, r_opt) {
            (None, None) => {
                actions.push(SyncAction::UntrackItem {
                    box_id: b.box_id.clone(),
                });
            }
            (Some(l), None) => {
                handled_local_rels.insert(l.rel_path.clone());
                if b.item_type != l.item_type {
                    // Remote item vanished and local item at this path changed kind (File <-> Folder):
                    // untrack the vanished Box ID and push the new local entry cleanly.
                    actions.push(SyncAction::UntrackItem {
                        box_id: b.box_id.clone(),
                    });
                    match l.item_type {
                        ItemType::Folder => actions.push(SyncAction::CreateRemoteFolder {
                            local: Box::new(l.clone()),
                        }),
                        ItemType::File => actions.push(SyncAction::UploadNewFile {
                            local: Box::new(l.clone()),
                        }),
                    }
                } else if b.item_type == ItemType::File && is_local_dirty(b, l, &mut get_local_sha1)
                {
                    // Untrack the vanished remote Box ID before uploading a fresh copy so
                    // `UNIQUE(sync_root_id, rel_path)` never collides with the deleted Box ID.
                    actions.push(SyncAction::UntrackItem {
                        box_id: b.box_id.clone(),
                    });
                    actions.push(SyncAction::UploadNewFile {
                        local: Box::new(l.clone()),
                    });
                } else {
                    actions.push(SyncAction::DeleteLocal {
                        box_id: b.box_id.clone(),
                        rel_path: b.rel_path.clone(),
                        item_type: b.item_type,
                    });
                }
            }
            (None, Some(r)) => {
                handled_remote_rels.insert(r.rel_path.clone());
                if r.item_type == ItemType::File && remote_changed(b, r) {
                    actions.push(SyncAction::DownloadFile {
                        remote: Box::new(r.clone()),
                    });
                } else {
                    actions.push(SyncAction::DeleteRemote {
                        box_id: b.box_id.clone(),
                        rel_path: b.rel_path.clone(),
                        item_type: b.item_type,
                        etag: r.etag.clone(),
                    });
                }
            }
            (Some(l), Some(r)) => {
                handled_local_rels.insert(l.rel_path.clone());
                handled_remote_rels.insert(r.rel_path.clone());

                if b.item_type != l.item_type {
                    // Local entry was replaced by a different item kind (File <-> Folder) at the same path.
                    let r_dirty = b.item_type == ItemType::File && remote_changed(b, r);
                    if r_dirty {
                        actions.push(SyncAction::FlagLargeConflict {
                            box_id: b.box_id.clone(),
                            rel_path: l.rel_path.clone(),
                            remote: Box::new(r.clone()),
                            local_size: l.size,
                        });
                    } else {
                        actions.push(SyncAction::DeleteRemote {
                            box_id: b.box_id.clone(),
                            rel_path: b.rel_path.clone(),
                            item_type: b.item_type,
                            etag: r.etag.clone(),
                        });
                        match l.item_type {
                            ItemType::Folder => actions.push(SyncAction::CreateRemoteFolder {
                                local: Box::new(l.clone()),
                            }),
                            ItemType::File => actions.push(SyncAction::UploadNewFile {
                                local: Box::new(l.clone()),
                            }),
                        }
                    }
                    continue;
                }

                if b.item_type == ItemType::Folder {
                    continue;
                }

                let l_dirty = is_local_dirty(b, l, &mut get_local_sha1);
                let r_dirty = remote_changed(b, r);
                match (l_dirty, r_dirty) {
                    (false, false) => {}
                    (true, false) => {
                        actions.push(SyncAction::UploadFileVersion {
                            box_id: b.box_id.clone(),
                            etag: r.etag.clone(),
                            local: Box::new(l.clone()),
                        });
                    }
                    (false, true) => {
                        actions.push(SyncAction::DownloadFile {
                            remote: Box::new(r.clone()),
                        });
                    }
                    (true, true) => {
                        let size_max = l.size.max(r.size);
                        if size_max >= policy.large_conflict_threshold_bytes {
                            actions.push(SyncAction::FlagLargeConflict {
                                box_id: b.box_id.clone(),
                                rel_path: l.rel_path.clone(),
                                remote: Box::new(r.clone()),
                                local_size: l.size,
                            });
                        } else {
                            actions.push(SyncAction::ResolveSmallConflict {
                                box_id: b.box_id.clone(),
                                rel_path: l.rel_path.clone(),
                                conflict_rel_path: format_conflict_rel_path(
                                    &l.rel_path,
                                    today,
                                    &policy.hostname,
                                ),
                                remote: Box::new(r.clone()),
                            });
                        }
                    }
                }
            }
        }
    }

    // 4. Reconcile newly created items (present locally and/or remotely, absent from baseline).
    for r in remote {
        if handled_box_ids.contains(&r.box_id)
            || handled_remote_rels.contains(&r.rel_path)
            || base_by_box_id.contains_key(r.box_id.as_str())
        {
            continue;
        }
        if let Some(l) = local_by_rel.get(r.rel_path.as_str()) {
            if handled_local_rels.contains(&l.rel_path) {
                continue;
            }
            handled_local_rels.insert(l.rel_path.clone());
            handled_remote_rels.insert(r.rel_path.clone());

            if r.item_type == ItemType::Folder && l.item_type == ItemType::Folder {
                actions.push(SyncAction::AdoptExisting {
                    remote: Box::new(r.clone()),
                    local: Box::new((*l).clone()),
                });
            } else if r.item_type == ItemType::File && l.item_type == ItemType::File {
                let same_content = r.size == l.size
                    && r.sha1.as_deref().is_some_and(|rs| {
                        get_local_sha1(l)
                            .as_deref()
                            .is_some_and(|ls| ls.eq_ignore_ascii_case(rs))
                    });
                if same_content {
                    actions.push(SyncAction::AdoptExisting {
                        remote: Box::new(r.clone()),
                        local: Box::new((*l).clone()),
                    });
                } else if l.size.max(r.size) >= policy.large_conflict_threshold_bytes {
                    actions.push(SyncAction::FlagLargeConflict {
                        box_id: r.box_id.clone(),
                        rel_path: l.rel_path.clone(),
                        remote: Box::new(r.clone()),
                        local_size: l.size,
                    });
                } else {
                    actions.push(SyncAction::ResolveSmallConflict {
                        box_id: r.box_id.clone(),
                        rel_path: l.rel_path.clone(),
                        conflict_rel_path: format_conflict_rel_path(
                            &l.rel_path,
                            today,
                            &policy.hostname,
                        ),
                        remote: Box::new(r.clone()),
                    });
                }
            } else {
                actions.push(SyncAction::FlagLargeConflict {
                    box_id: r.box_id.clone(),
                    rel_path: l.rel_path.clone(),
                    remote: Box::new(r.clone()),
                    local_size: l.size,
                });
            }
        } else {
            handled_remote_rels.insert(r.rel_path.clone());
            match r.item_type {
                ItemType::Folder => actions.push(SyncAction::CreateLocalFolder {
                    remote: Box::new(r.clone()),
                }),
                ItemType::File => actions.push(SyncAction::DownloadFile {
                    remote: Box::new(r.clone()),
                }),
            }
        }
    }

    for l in local_entries {
        if handled_local_rels.contains(&l.rel_path) || base_by_rel.contains_key(l.rel_path.as_str())
        {
            continue;
        }
        match l.item_type {
            ItemType::Folder => actions.push(SyncAction::CreateRemoteFolder {
                local: Box::new(l.clone()),
            }),
            ItemType::File => actions.push(SyncAction::UploadNewFile {
                local: Box::new(l.clone()),
            }),
        }
    }

    // 5. Mass-delete circuit breaker (`> 50` local file deletions in one batch).
    let deleted_files: Vec<(String, u64)> = actions
        .iter()
        .filter_map(|a| match a {
            SyncAction::DeleteRemote {
                rel_path,
                item_type: ItemType::File,
                ..
            } => {
                let bytes = base_by_rel
                    .get(rel_path.as_str())
                    .map(|b| b.size.max(0) as u64)
                    .or_else(|| remote_by_rel.get(rel_path.as_str()).map(|r| r.size))
                    .unwrap_or(0);
                Some((rel_path.clone(), bytes))
            }
            _ => None,
        })
        .collect();

    if deleted_files.len() > policy.max_local_deletes_per_batch {
        let mut all_deleted_paths: Vec<String> = actions
            .iter()
            .filter_map(|a| match a {
                SyncAction::DeleteRemote { rel_path, .. } => Some(rel_path.clone()),
                _ => None,
            })
            .collect();
        all_deleted_paths.sort();
        let topmost_missing_prefixes =
            coalesce_rel_prefixes(&all_deleted_paths).unwrap_or_default();

        let mut total_bytes = 0u64;
        let mut by_folder: HashMap<String, (usize, u64)> = HashMap::new();
        for (rel_path, sz) in &deleted_files {
            total_bytes = total_bytes.saturating_add(*sz);
            let folder_key = circuit_breaker_folder_group_key(rel_path);
            let entry = by_folder.entry(folder_key).or_insert((0, 0));
            entry.0 += 1;
            entry.1 = entry.1.saturating_add(*sz);
        }
        let mut folder_summaries: Vec<CircuitBreakerFolderSummary> = by_folder
            .into_iter()
            .map(
                |(folder_path, (file_count, folder_bytes))| CircuitBreakerFolderSummary {
                    folder_path,
                    file_count,
                    total_bytes: folder_bytes,
                },
            )
            .collect();
        folder_summaries.sort_by(|a, b| {
            b.file_count
                .cmp(&a.file_count)
                .then_with(|| b.total_bytes.cmp(&a.total_bytes))
                .then_with(|| a.folder_path.cmp(&b.folder_path))
        });
        folder_summaries.truncate(50);

        let sample_paths = deleted_files
            .iter()
            .take(50)
            .map(|(p, _)| p.clone())
            .collect();
        return ReconcileOutcome::CircuitBreakerTripped {
            sync_root_id,
            detected_file_deletes: deleted_files.len(),
            total_bytes,
            limit: policy.max_local_deletes_per_batch,
            topmost_missing_prefixes,
            folder_summaries,
            sample_paths,
        };
    }

    ReconcileOutcome::Planned { actions }
}

pub(super) fn circuit_breaker_folder_group_key_for_dir(dir_rel: &str) -> String {
    let trimmed = dir_rel.trim_matches('/');
    let mut parts = trimmed.split('/').filter(|s| !s.is_empty());
    match (parts.next(), parts.next()) {
        (Some(p1), Some(p2)) => format!("{p1}/{p2}"),
        (Some(p1), None) => p1.to_string(),
        _ => "<root>".to_string(),
    }
}

pub(super) fn circuit_breaker_folder_group_key(rel_path: &str) -> String {
    let trimmed = rel_path.trim_matches('/');
    let Some((parent, _)) = trimmed.rsplit_once('/') else {
        return "<root>".to_string();
    };
    circuit_breaker_folder_group_key_for_dir(parent)
}

#[derive(Debug, Clone)]
pub(super) struct DetectedFolderSubtreeMove {
    pub(super) folder_box_id: String,
    pub(super) from_rel_path: String,
    pub(super) to_rel_path: String,
    /// `(baseline_child_box_id, local_child_rel_path)` pairs for matched descendants.
    pub(super) matched_descendants: Vec<(String, String)>,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn detect_local_folder_subtree_moves<RF, LF, SF>(
    baseline: &[TrackedItem],
    local_entries: &[LocalSnapshotEntry],
    already_handled_box_ids: &HashSet<String>,
    already_used_local_rels: &HashSet<String>,
    remote_filter: RF,
    local_candidate_filter: LF,
    trust_posix_inodes: bool,
    get_local_sha1: &mut SF,
) -> Vec<DetectedFolderSubtreeMove>
where
    RF: Fn(&TrackedItem) -> bool,
    LF: Fn(&LocalSnapshotEntry) -> bool,
    SF: FnMut(&LocalSnapshotEntry) -> Option<String>,
{
    let base_by_rel: HashMap<&str, &TrackedItem> =
        baseline.iter().map(|b| (b.rel_path.as_str(), b)).collect();
    let local_by_rel: HashMap<&str, &LocalSnapshotEntry> = local_entries
        .iter()
        .map(|l| (l.rel_path.as_str(), l))
        .collect();

    let mut missing_folders: Vec<&TrackedItem> = baseline
        .iter()
        .filter(|b| {
            b.item_type == ItemType::Folder
                && b.sync_state != SyncState::ConflictPendingUser
                && !already_handled_box_ids.contains(&b.box_id)
                && !local_by_rel.contains_key(b.rel_path.as_str())
                && remote_filter(b)
        })
        .collect();
    if missing_folders.is_empty() {
        return Vec::new();
    }
    missing_folders.sort_by(|a, b| {
        path_depth(&a.rel_path)
            .cmp(&path_depth(&b.rel_path))
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });

    let new_folders: Vec<&LocalSnapshotEntry> = local_entries
        .iter()
        .filter(|l| {
            l.item_type == ItemType::Folder
                && !already_used_local_rels.contains(&l.rel_path)
                && !base_by_rel.contains_key(l.rel_path.as_str())
                && local_candidate_filter(l)
        })
        .collect();
    if new_folders.is_empty() {
        return Vec::new();
    }

    let mut sorted_baseline: Vec<&TrackedItem> = baseline.iter().collect();
    sorted_baseline.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let mut claimed_box_ids: HashSet<String> = HashSet::new();
    let mut claimed_local_rels: HashSet<String> = HashSet::new();
    let mut detected = Vec::new();

    for b_folder in missing_folders {
        if claimed_box_ids.contains(&b_folder.box_id) {
            continue;
        }
        let from_prefix_slash = format!("{}/", b_folder.rel_path);
        let from_prefix_upper = format!("{}0", b_folder.rel_path);
        let desc_start =
            sorted_baseline.partition_point(|b| b.rel_path.as_str() < from_prefix_slash.as_str());
        let desc_end = desc_start
            + sorted_baseline[desc_start..]
                .partition_point(|b| b.rel_path.as_str() < from_prefix_upper.as_str());
        let mut b_descendants: Vec<&TrackedItem> = sorted_baseline[desc_start..desc_end]
            .iter()
            .copied()
            .filter(|b| {
                !already_handled_box_ids.contains(&b.box_id) && !claimed_box_ids.contains(&b.box_id)
            })
            .collect();
        b_descendants.sort_by(|a, b| {
            path_depth(&a.rel_path)
                .cmp(&path_depth(&b.rel_path))
                .then_with(|| a.rel_path.cmp(&b.rel_path))
        });

        let b_files: Vec<&TrackedItem> = b_descendants
            .iter()
            .copied()
            .filter(|b| b.item_type == ItemType::File)
            .collect();
        let b_subfolders: Vec<&TrackedItem> = b_descendants
            .iter()
            .copied()
            .filter(|b| b.item_type == ItemType::Folder)
            .collect();

        // `(inode_exact, matched_files, matched_subfolders, same_basename)`
        type FolderMoveScore = (bool, usize, usize, bool);
        let mut best_match: Option<(&LocalSnapshotEntry, FolderMoveScore)> = None;

        for &l_folder in &new_folders {
            if claimed_local_rels.contains(&l_folder.rel_path) {
                continue;
            }
            let same_basename = l_folder.name == b_folder.name;

            if trust_posix_inodes {
                if let (Some(b_dev), Some(b_ino)) = (b_folder.local_dev, b_folder.local_ino) {
                    if b_ino != 0 && l_folder.dev == Some(b_dev) && l_folder.ino == Some(b_ino) {
                        best_match =
                            Some((l_folder, (true, usize::MAX, usize::MAX, same_basename)));
                        break;
                    }
                }
            }

            let matched_subfolders = b_subfolders
                .iter()
                .filter(|bf| {
                    let tail = &bf.rel_path[from_prefix_slash.len()..];
                    let cand_rel = format!("{}/{tail}", l_folder.rel_path);
                    !claimed_local_rels.contains(&cand_rel)
                        && local_by_rel
                            .get(cand_rel.as_str())
                            .is_some_and(|lf| lf.item_type == ItemType::Folder)
                })
                .count();

            let candidate_score = if !b_files.is_empty() {
                let mut size_matched: Vec<(&TrackedItem, &LocalSnapshotEntry)> = Vec::new();
                for &bf in &b_files {
                    let tail = &bf.rel_path[from_prefix_slash.len()..];
                    let cand_rel = format!("{}/{tail}", l_folder.rel_path);
                    if claimed_local_rels.contains(&cand_rel) {
                        continue;
                    }
                    if let Some(&lf) = local_by_rel.get(cand_rel.as_str()) {
                        if lf.item_type == ItemType::File && lf.size as i64 == bf.size {
                            size_matched.push((bf, lf));
                        }
                    }
                }
                if size_matched.is_empty() || size_matched.len() * 2 < b_files.len() {
                    continue;
                }

                // Sample up to 3 matched files with recorded SHA-1 (preferring non-empty files)
                // to verify cryptographic content identity without hashing all files in huge trees.
                let non_empty_with_sha: Vec<(&TrackedItem, &LocalSnapshotEntry)> = size_matched
                    .iter()
                    .copied()
                    .filter(|(bf, _)| bf.size > 0 && bf.sha1.is_some())
                    .collect();
                let sha_pool: Vec<(&TrackedItem, &LocalSnapshotEntry)> =
                    if !non_empty_with_sha.is_empty() {
                        non_empty_with_sha
                    } else {
                        size_matched
                            .iter()
                            .copied()
                            .filter(|(bf, _)| bf.sha1.is_some())
                            .collect()
                    };

                if !sha_pool.is_empty() {
                    let len = sha_pool.len();
                    let mut sample_indices = vec![0usize];
                    if len >= 3 {
                        sample_indices.push(len / 2);
                    }
                    if len >= 2 {
                        sample_indices.push(len - 1);
                    }
                    sample_indices.dedup();

                    let mut sha_ok = 0usize;
                    for idx in &sample_indices {
                        let (bf, lf) = sha_pool[*idx];
                        if let (Some(b_sha), Some(l_sha)) =
                            (bf.sha1.as_deref(), get_local_sha1(lf).as_deref())
                        {
                            if l_sha.eq_ignore_ascii_case(b_sha) {
                                sha_ok += 1;
                            }
                        }
                    }
                    let required = if sample_indices.len() <= 2 {
                        sample_indices.len()
                    } else {
                        sample_indices.len() - 1
                    };
                    if sha_ok < required {
                        continue;
                    }
                    if b_files.iter().all(|bf| bf.size == 0)
                        && size_matched.len() < 2
                        && matched_subfolders == 0
                    {
                        continue;
                    }
                } else if size_matched.len() < 2 && matched_subfolders == 0 {
                    continue;
                }

                (false, size_matched.len(), matched_subfolders, same_basename)
            } else if b_subfolders.len() >= 2
                && matched_subfolders >= 2
                && matched_subfolders * 2 >= b_subfolders.len()
            {
                (false, 0, matched_subfolders, same_basename)
            } else {
                continue;
            };

            if best_match
                .as_ref()
                .is_none_or(|(_, best_score)| candidate_score > *best_score)
            {
                best_match = Some((l_folder, candidate_score));
            }
        }

        let Some((chosen_l_folder, _)) = best_match else {
            continue;
        };

        claimed_box_ids.insert(b_folder.box_id.clone());
        claimed_local_rels.insert(chosen_l_folder.rel_path.clone());

        let mut matched_descendants = Vec::new();
        for b_child in b_descendants {
            if !remote_filter(b_child) || b_child.sync_state == SyncState::ConflictPendingUser {
                continue;
            }
            let tail = &b_child.rel_path[from_prefix_slash.len()..];
            let l_child_rel = format!("{}/{tail}", chosen_l_folder.rel_path);
            if claimed_local_rels.contains(&l_child_rel) {
                continue;
            }
            if let Some(&l_child) = local_by_rel.get(l_child_rel.as_str()) {
                if l_child.item_type == b_child.item_type && local_candidate_filter(l_child) {
                    claimed_box_ids.insert(b_child.box_id.clone());
                    claimed_local_rels.insert(l_child_rel.clone());
                    matched_descendants.push((b_child.box_id.clone(), l_child_rel));
                }
            }
        }

        detected.push(DetectedFolderSubtreeMove {
            folder_box_id: b_folder.box_id.clone(),
            from_rel_path: b_folder.rel_path.clone(),
            to_rel_path: chosen_l_folder.rel_path.clone(),
            matched_descendants,
        });
    }

    detected
}

pub(super) fn remote_snapshot_from_tracked(item: &TrackedItem) -> RemoteSnapshotEntry {
    RemoteSnapshotEntry {
        box_id: item.box_id.clone(),
        parent_box_id: item.parent_box_id.clone(),
        rel_path: item.rel_path.clone(),
        name: item.name.clone(),
        item_type: item.item_type,
        size: item.size.max(0) as u64,
        sha1: item.sha1.clone(),
        etag: item.etag.clone(),
        modified_at: item.remote_modified_at.clone(),
        content_modified_at: item.remote_modified_at.clone(),
    }
}

pub(super) fn emit_local_move_actions<F>(
    b: &TrackedItem,
    l: &LocalSnapshotEntry,
    r: &RemoteSnapshotEntry,
    policy: &ReconcilePolicy,
    today: NaiveDate,
    get_local_sha1: &mut F,
    actions: &mut Vec<SyncAction>,
) where
    F: FnMut(&LocalSnapshotEntry) -> Option<String>,
{
    let l_dirty = is_local_dirty(b, l, get_local_sha1);
    let r_dirty = remote_changed(b, r);
    if l_dirty && r_dirty && b.item_type == ItemType::File {
        if l.size.max(r.size) >= policy.large_conflict_threshold_bytes {
            actions.push(SyncAction::FlagLargeConflict {
                box_id: b.box_id.clone(),
                rel_path: l.rel_path.clone(),
                remote: Box::new(r.clone()),
                local_size: l.size,
            });
        } else {
            actions.push(SyncAction::ResolveSmallConflict {
                box_id: b.box_id.clone(),
                rel_path: l.rel_path.clone(),
                conflict_rel_path: format_conflict_rel_path(&l.rel_path, today, &policy.hostname),
                remote: Box::new(r.clone()),
            });
        }
        return;
    }

    actions.push(SyncAction::RemoteMoveRename {
        box_id: b.box_id.clone(),
        from_rel_path: b.rel_path.clone(),
        to_rel_path: l.rel_path.clone(),
        new_name: l.name.clone(),
        item_type: b.item_type,
        etag: r.etag.clone(),
    });

    if l_dirty && b.item_type == ItemType::File {
        actions.push(SyncAction::UploadFileVersion {
            box_id: b.box_id.clone(),
            etag: r.etag.clone(),
            local: Box::new(l.clone()),
        });
    }
}

pub(super) fn is_local_dirty<F>(
    b: &TrackedItem,
    l: &LocalSnapshotEntry,
    get_local_sha1: &mut F,
) -> bool
where
    F: FnMut(&LocalSnapshotEntry) -> Option<String>,
{
    if b.item_type == ItemType::Folder {
        return false;
    }
    if b.size != l.size as i64 {
        return true;
    }
    if b.local_mtime_ns == Some(l.mtime_ns) {
        return false;
    }
    if let (Some(base_sha1), Some(local_sha1)) = (b.sha1.as_deref(), get_local_sha1(l)) {
        return !base_sha1.eq_ignore_ascii_case(&local_sha1);
    }
    true
}

pub(super) fn remote_changed(b: &TrackedItem, r: &RemoteSnapshotEntry) -> bool {
    if b.item_type == ItemType::Folder {
        return b.rel_path != r.rel_path;
    }
    if b.size != r.size as i64 {
        return true;
    }
    if let (Some(be), Some(re)) = (b.etag.as_deref(), r.etag.as_deref()) {
        if be != re {
            return true;
        }
    }
    if let (Some(bs), Some(rs)) = (b.sha1.as_deref(), r.sha1.as_deref()) {
        if !bs.eq_ignore_ascii_case(rs) {
            return true;
        }
    }
    false
}

impl SyncEngine {
    /// Returns the local-scan filename compatibility policy for `root`.
    /// Non-backup roots and clean default `Skip` backup roots return `is_zero_overhead_skip() == true`
    /// in `O(1)` time without touching SQLite `tracked_items`.
    pub(super) fn backup_scan_name_config(&self, root: &SyncRoot) -> LocalScanNameConfig {
        if root.sync_mode != SyncMode::BackupUploadOnly {
            return LocalScanNameConfig::skip_default();
        }
        let policy = self
            .store
            .get_root_incompatible_name_policy(root.id)
            .unwrap_or_default();
        let preserve_tracked_invalid_names = self
            .store
            .has_mapped_names_for_root(root.id)
            .unwrap_or(false);
        LocalScanNameConfig {
            policy,
            preserve_tracked_invalid_names,
        }
    }

    pub(super) async fn untrack_ignored_async(
        &self,
        root_id: i64,
        root_dir: &Path,
        rel_path_prefix: Option<&str>,
        extra_boxignore_dirs: &[String],
    ) -> Result<UntrackIgnoredReport, ReconcileError> {
        let store = Arc::clone(&self.store);
        let root_dir = root_dir.to_path_buf();
        let prefix = rel_path_prefix.map(str::to_string);
        let extra = extra_boxignore_dirs.to_vec();
        tokio::task::spawn_blocking(move || {
            store.untrack_ignored_items_for_root_prefix(
                root_id,
                &root_dir,
                prefix.as_deref(),
                &extra,
            )
        })
        .await
        .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))?
        .map_err(ReconcileError::from)
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub(super) async fn detect_folder_moves_blocking(
        &self,
        root_dir: &Path,
        base_ignore: &IgnoreFilter,
        trust_inodes: bool,
        baseline: Vec<TrackedItem>,
        local_entries: Vec<LocalSnapshotEntry>,
        mut shared_sha1_cache: HashMap<String, Option<String>>,
        cancel: Option<&CancelSignal>,
    ) -> Result<
        (
            Vec<DetectedFolderSubtreeMove>,
            Vec<TrackedItem>,
            Vec<LocalSnapshotEntry>,
            HashMap<String, Option<String>>,
        ),
        ReconcileError,
    > {
        check_cancelled(cancel)?;
        let root_dir = root_dir.to_path_buf();
        let ignore = base_ignore.clone();
        let cancel_bg = cancel.cloned();
        let res = tokio::task::spawn_blocking(move || {
            let empty_set: HashSet<String> = HashSet::new();
            let moves = detect_local_folder_subtree_moves(
                &baseline,
                &local_entries,
                &empty_set,
                &empty_set,
                |b| !ignore.should_ignore_local(&b.rel_path, b.item_type == ItemType::Folder),
                |_| true,
                trust_inodes,
                &mut |l: &LocalSnapshotEntry| {
                    if let Some(ref s) = l.sha1 {
                        return Some(s.clone());
                    }
                    if cancel_bg.as_ref().is_some_and(CancelSignal::is_cancelled) {
                        return None;
                    }
                    shared_sha1_cache
                        .entry(l.rel_path.clone())
                        .or_insert_with(|| {
                            compute_sha1_hex_cancellable(
                                &rel_path_to_local_path(&root_dir, &l.rel_path),
                                || cancel_bg.as_ref().is_some_and(CancelSignal::is_cancelled),
                                |_| {},
                            )
                            .ok()
                            .flatten()
                        })
                        .clone()
                },
            );
            (moves, baseline, local_entries, shared_sha1_cache)
        })
        .await
        .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))?;
        check_cancelled(cancel)?;
        Ok(res)
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub(super) async fn reconcile_three_way_blocking(
        &self,
        root_id: i64,
        root_dir: &Path,
        trust_inodes: bool,
        baseline: Vec<TrackedItem>,
        local_entries: Option<Vec<LocalSnapshotEntry>>,
        remote_entries: Vec<RemoteSnapshotEntry>,
        shared_sha1_cache: HashMap<String, Option<String>>,
        cancel: Option<&CancelSignal>,
    ) -> Result<
        (
            ReconcileOutcome,
            Vec<TrackedItem>,
            Option<Vec<LocalSnapshotEntry>>,
            Vec<RemoteSnapshotEntry>,
        ),
        ReconcileError,
    > {
        self.reconcile_three_way_blocking_with_policy(
            root_id,
            root_dir,
            trust_inodes,
            baseline,
            local_entries,
            remote_entries,
            shared_sha1_cache,
            self.policy.clone(),
            cancel,
        )
        .await
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub(super) async fn reconcile_three_way_blocking_with_policy(
        &self,
        root_id: i64,
        root_dir: &Path,
        trust_inodes: bool,
        baseline: Vec<TrackedItem>,
        local_entries: Option<Vec<LocalSnapshotEntry>>,
        remote_entries: Vec<RemoteSnapshotEntry>,
        mut shared_sha1_cache: HashMap<String, Option<String>>,
        policy: ReconcilePolicy,
        cancel: Option<&CancelSignal>,
    ) -> Result<
        (
            ReconcileOutcome,
            Vec<TrackedItem>,
            Option<Vec<LocalSnapshotEntry>>,
            Vec<RemoteSnapshotEntry>,
        ),
        ReconcileError,
    > {
        check_cancelled(cancel)?;
        let root_dir = root_dir.to_path_buf();
        let cancel_bg = cancel.cloned();
        let res = tokio::task::spawn_blocking(move || {
            let outcome = reconcile_three_way_with_inode_policy(
                root_id,
                &baseline,
                local_entries.as_deref(),
                &remote_entries,
                &policy,
                trust_inodes,
                |rel_path| {
                    if cancel_bg.as_ref().is_some_and(CancelSignal::is_cancelled) {
                        return None;
                    }
                    shared_sha1_cache
                        .entry(rel_path.to_string())
                        .or_insert_with(|| {
                            compute_sha1_hex_cancellable(
                                &rel_path_to_local_path(&root_dir, rel_path),
                                || cancel_bg.as_ref().is_some_and(CancelSignal::is_cancelled),
                                |_| {},
                            )
                            .ok()
                            .flatten()
                        })
                        .clone()
                },
            );
            (outcome, baseline, local_entries, remote_entries)
        })
        .await
        .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))?;
        check_cancelled(cancel)?;
        Ok(res)
    }

    /// Step 3b shared verifier for missing or locally modified tracked files:
    /// - In `BackupUploadOnly`, skips redundant pre-flight `GET /2.0/files/{id}` for locally
    ///   present regular files that already have a tracked `etag` (`UploadFileVersion` enforces
    ///   `If-Match` and self-heals both `412` and `404` without doubling API calls).
    /// - Fetches batched parent folders (`>= 2` changed files per parent) concurrently with
    ///   `O(1)` lookup by `box_id`, then fetches remaining singleton files concurrently.
    /// - Returns `Ok(true)` when `allow_full_fallback` is true and a tracked file was renamed or
    ///   moved remotely on Box (signalling the caller to run full-root reconciliation).
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn verify_changed_tracked_files_step3b(
        &self,
        root: &SyncRoot,
        remaining_files: Vec<&TrackedItem>,
        baseline_by_rel: &HashMap<&str, &TrackedItem>,
        scoped_local: &[LocalSnapshotEntry],
        parent_listing_cache: &mut HashMap<String, Vec<BoxEntry>>,
        remote_by_id: &mut HashMap<String, RemoteSnapshotEntry>,
        allow_full_fallback: bool,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<bool, ReconcileError> {
        if remaining_files.is_empty() {
            return Ok(false);
        }

        let root_has_splits = root.sync_mode == SyncMode::BackupUploadOnly
            && self
                .store
                .has_split_backups_for_root(root.id)
                .unwrap_or(false);

        let present_local_file_rels: HashSet<&str> = if root.sync_mode == SyncMode::BackupUploadOnly
        {
            scoped_local
                .iter()
                .filter(|l| l.item_type == ItemType::File)
                .map(|l| l.rel_path.as_str())
                .collect()
        } else {
            HashSet::new()
        };

        let mut split_files_to_probe: Vec<(&TrackedItem, String)> = Vec::new();
        let mut parent_counts: HashMap<String, usize> = HashMap::new();
        let mut resolved_parents: Vec<(&TrackedItem, Option<String>)> =
            Vec::with_capacity(remaining_files.len());
        for tracked in remaining_files {
            if root.sync_mode == SyncMode::BackupUploadOnly
                && tracked.etag.is_some()
                && tracked.sync_state == SyncState::Synced
                && present_local_file_rels.contains(tracked.rel_path.as_str())
            {
                remote_by_id.insert(
                    tracked.box_id.clone(),
                    remote_snapshot_from_tracked(tracked),
                );
                continue;
            }
            if root_has_splits {
                if let Some(split_rec) =
                    self.store.get_split_backup_by_folder_id(&tracked.box_id)?
                {
                    split_files_to_probe.push((tracked, split_rec.split_folder_box_id));
                    continue;
                }
            }
            let parent_box_id = tracked.parent_box_id.clone().or_else(|| {
                let p_rel = parent_rel_of(&tracked.rel_path);
                if p_rel.is_empty() {
                    Some(root.box_folder_id.clone())
                } else {
                    baseline_by_rel
                        .get(p_rel)
                        .filter(|b| b.item_type == ItemType::Folder)
                        .map(|b| b.box_id.clone())
                }
            });
            if let Some(ref pid) = parent_box_id {
                *parent_counts.entry(pid.clone()).or_insert(0) += 1;
            }
            resolved_parents.push((tracked, parent_box_id));
        }

        if !split_files_to_probe.is_empty() {
            let mut iter = split_files_to_probe.into_iter();
            let mut in_flight = FuturesUnordered::new();

            loop {
                let target_conc = self
                    .client
                    .effective_crawl_concurrency(DEFAULT_REMOTE_CRAWL_CONCURRENCY);
                while in_flight.len() < target_conc {
                    if cancel.is_some_and(CancelSignal::is_cancelled) {
                        break;
                    }
                    let Some((tracked, split_folder_box_id)) = iter.next() else {
                        break;
                    };
                    let client = self.client.clone();
                    in_flight.push(async move {
                        let res = client.get_folder_info(&split_folder_box_id).await;
                        (tracked, res)
                    });
                }
                if in_flight.is_empty() {
                    break;
                }
                let next_split = if let Some(sig) = cancel {
                    tokio::select! {
                        biased;
                        _ = sig.cancelled() => return Err(ReconcileError::Cancelled),
                        item = in_flight.next() => item,
                    }
                } else {
                    in_flight.next().await
                };
                let Some((tracked, res)) = next_split else {
                    break;
                };
                match res {
                    Ok(entry) => {
                        let is_active = entry.item_status.as_deref().is_none_or(|s| s == "active");
                        if is_active {
                            remote_by_id.insert(
                                tracked.box_id.clone(),
                                RemoteSnapshotEntry {
                                    box_id: tracked.box_id.clone(),
                                    parent_box_id: tracked.parent_box_id.clone(),
                                    rel_path: tracked.rel_path.clone(),
                                    name: tracked.name.clone(),
                                    item_type: ItemType::File,
                                    size: tracked.size.max(0) as u64,
                                    sha1: tracked.sha1.clone(),
                                    etag: tracked.etag.clone(),
                                    modified_at: entry
                                        .modified_at
                                        .or_else(|| tracked.remote_modified_at.clone()),
                                    content_modified_at: entry
                                        .content_modified_at
                                        .or_else(|| tracked.remote_modified_at.clone()),
                                },
                            );
                        }
                    }
                    Err(BoxApiError::NotFound(_)) => {}
                    Err(err) => return Err(ReconcileError::Api(err)),
                }
            }
        }

        if resolved_parents.is_empty() {
            return Ok(false);
        }

        // 1. Fetch uncached batched parent folders concurrently (2+ changed files in same parent).
        let mut parents_to_fetch: Vec<String> = Vec::new();
        let mut seen_fetch_parents: HashSet<String> = HashSet::new();
        for (_, pid_opt) in &resolved_parents {
            if let Some(pid) = pid_opt {
                if !parent_listing_cache.contains_key(pid)
                    && parent_counts.get(pid).copied().unwrap_or(0) >= 2
                    && seen_fetch_parents.insert(pid.clone())
                {
                    parents_to_fetch.push(pid.clone());
                }
            }
        }
        drop(seen_fetch_parents);

        if !parents_to_fetch.is_empty() {
            let total_parents = parents_to_fetch.len();
            let mut fetched = 0usize;
            let mut iter = parents_to_fetch.into_iter();
            let mut in_flight = FuturesUnordered::new();

            loop {
                let target_conc = self
                    .client
                    .effective_crawl_concurrency(DEFAULT_REMOTE_CRAWL_CONCURRENCY);
                while in_flight.len() < target_conc {
                    if cancel.is_some_and(CancelSignal::is_cancelled) {
                        break;
                    }
                    let Some(pid) = iter.next() else {
                        break;
                    };
                    let client = self.client.clone();
                    in_flight.push(async move {
                        let res = client.list_all_folder_items(&pid).await;
                        (pid, res)
                    });
                }
                if in_flight.is_empty() {
                    break;
                }
                let next_parent = if let Some(sig) = cancel {
                    tokio::select! {
                        biased;
                        _ = sig.cancelled() => return Err(ReconcileError::Cancelled),
                        item = in_flight.next() => item,
                    }
                } else {
                    in_flight.next().await
                };
                let Some((pid, res)) = next_parent else {
                    break;
                };
                let entries = match res {
                    Ok(list) => list,
                    Err(BoxApiError::NotFound(_)) => Vec::new(),
                    Err(err) => return Err(ReconcileError::Api(err)),
                };
                parent_listing_cache.insert(pid, entries);
                fetched += 1;
                if total_parents > 1
                    && (total_parents <= 25
                        || fetched == 1
                        || fetched.is_multiple_of(10)
                        || fetched == total_parents)
                {
                    emit_progress(
                        progress,
                        format!(
                            "Verifying changed folders in '{}' ({fetched}/{total_parents})",
                            root.name
                        ),
                        Some(fetched),
                        Some(total_parents),
                    );
                }
            }
        }

        // 2. Index cached parent listings by `box_id` for O(1) resolution.
        let mut cached_by_parent_and_id: HashMap<&str, HashMap<&str, &BoxEntry>> = HashMap::new();
        for (_, pid_opt) in &resolved_parents {
            if let Some(pid) = pid_opt.as_deref() {
                if !cached_by_parent_and_id.contains_key(pid) {
                    if let Some((cached_pid, entries)) = parent_listing_cache.get_key_value(pid) {
                        let mut by_id = HashMap::with_capacity(entries.len());
                        for e in entries {
                            by_id.insert(e.id.as_str(), e);
                        }
                        cached_by_parent_and_id.insert(cached_pid.as_str(), by_id);
                    }
                }
            }
        }

        let mut singleton_files: Vec<&TrackedItem> = Vec::new();
        for (tracked, parent_box_id_opt) in resolved_parents {
            if let Some(entry) = parent_box_id_opt
                .as_deref()
                .and_then(|pid| cached_by_parent_and_id.get(pid))
                .and_then(|by_id| by_id.get(tracked.box_id.as_str()))
                .copied()
            {
                let is_active = entry.item_status.as_deref().is_none_or(|s| s == "active");
                if is_active {
                    let expected_box_name = tracked.remote_name.as_deref().unwrap_or(&tracked.name);
                    if entry.name != expected_box_name {
                        if allow_full_fallback {
                            return Ok(true);
                        }
                    } else {
                        remote_by_id.insert(
                            entry.id.clone(),
                            remote_snapshot_from_entry(
                                entry,
                                &tracked.rel_path,
                                entry.size.unwrap_or(0),
                                entry.sha1.clone(),
                            ),
                        );
                    }
                }
                continue;
            }
            singleton_files.push(tracked);
        }
        drop(cached_by_parent_and_id);

        // 3. Verify remaining singleton files concurrently via `GET /2.0/files/{id}`.
        if !singleton_files.is_empty() {
            let total_singletons = singleton_files.len();
            let mut completed = 0usize;
            let mut iter = singleton_files.into_iter();
            let mut in_flight = FuturesUnordered::new();

            loop {
                let target_conc = self
                    .client
                    .effective_crawl_concurrency(DEFAULT_REMOTE_CRAWL_CONCURRENCY);
                while in_flight.len() < target_conc {
                    if cancel.is_some_and(CancelSignal::is_cancelled) {
                        break;
                    }
                    let Some(tracked) = iter.next() else {
                        break;
                    };
                    let client = self.client.clone();
                    let box_id = tracked.box_id.clone();
                    in_flight.push(async move {
                        let res = client.get_file_info(&box_id).await;
                        (tracked, res)
                    });
                }
                if in_flight.is_empty() {
                    break;
                }
                let next_file = if let Some(sig) = cancel {
                    tokio::select! {
                        biased;
                        _ = sig.cancelled() => return Err(ReconcileError::Cancelled),
                        item = in_flight.next() => item,
                    }
                } else {
                    in_flight.next().await
                };
                let Some((tracked, res)) = next_file else {
                    break;
                };
                completed += 1;
                if total_singletons > 1
                    && (completed == 1
                        || completed.is_multiple_of(5)
                        || completed == total_singletons)
                {
                    emit_progress(
                        progress,
                        format!(
                            "Verifying changed file ({completed}/{total_singletons}): {}",
                            tracked.name
                        ),
                        Some(completed),
                        Some(total_singletons),
                    );
                }
                match res {
                    Ok(entry) => {
                        let is_active = entry.item_status.as_deref().is_none_or(|s| s == "active");
                        if is_active {
                            let expected_box_name =
                                tracked.remote_name.as_deref().unwrap_or(&tracked.name);
                            let same_name = entry.name == expected_box_name;
                            let same_parent = match (
                                entry.parent.as_ref().map(|p| p.id.as_str()),
                                tracked.parent_box_id.as_deref(),
                            ) {
                                (Some(ep), Some(tp)) => ep == tp,
                                _ => true,
                            };
                            if !same_name || !same_parent {
                                if allow_full_fallback {
                                    return Ok(true);
                                }
                            } else {
                                remote_by_id.insert(
                                    entry.id.clone(),
                                    remote_snapshot_from_entry(
                                        &entry,
                                        &tracked.rel_path,
                                        entry.size.unwrap_or(0),
                                        entry.sha1.clone(),
                                    ),
                                );
                            }
                        }
                    }
                    Err(BoxApiError::NotFound(_)) => {}
                    Err(err) => return Err(ReconcileError::Api(err)),
                }
            }
        }

        Ok(false)
    }

    /// Runs a reconcile + execute pass for `root`.
    /// When `scan_local` is `false` (e.g., `LowFreqClone` outside its 24h local scan),
    /// remote updates are still applied live without scanning local disk.
    pub async fn reconcile_and_sync_root(
        &self,
        root: &SyncRoot,
        scan_local: bool,
    ) -> Result<SyncRunReport, ReconcileError> {
        self.reconcile_and_sync_root_with_hooks(root, scan_local, None, None)
            .await
    }

    /// Runs a full remote + optional local reconcile pass with cooperative cancellation and live
    /// progress reporting so interactive user operations can preempt long background scans.
    pub async fn reconcile_and_sync_root_with_hooks(
        &self,
        root: &SyncRoot,
        scan_local: bool,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        if root.sync_mode == SyncMode::OnlineOnly {
            return Ok(SyncRunReport::empty_completed());
        }
        check_cancelled(cancel)?;
        let root_dir = effective_sync_root_path(root).to_path_buf();
        self.verify_sync_root_marker(root, &root_dir)?;
        let trust_inodes = self.root_supports_posix_inodes(&root_dir);

        // Untrack any baseline items newly matched by ignore rules / `.boxignore` BEFORE 3-way
        // reconciliation so `LowFreqClone` (`scan_local == false`) never emits `DeleteLocal` on
        // newly-ignored files.
        let _ = self
            .untrack_ignored_async(root.id, &root_dir, None, &[])
            .await?;

        let ignore = self.store.load_root_ignore_filter(root.id, &root_dir)?;

        emit_progress(
            progress,
            format!("Scanning Box folders in '{}'", root.name),
            Some(0),
            None,
        );
        let root_name_for_cb = root.name.clone();
        let remote = fetch_remote_subtrees_concurrent_with_local_boxignores(
            &self.client,
            vec![(root.box_folder_id.clone(), String::new())],
            &ignore,
            Some(&root_dir),
            DEFAULT_REMOTE_CRAWL_CONCURRENCY,
            cancel,
            |_, _| true,
            |p| {
                if p.folders_completed == 0 || p.folders_completed % 5 == 0 {
                    let detail = match p.current_path.as_deref() {
                        Some(cur) if !cur.is_empty() => {
                            format!("Scanning Box ({} folders): {cur}", p.folders_completed)
                        }
                        _ => format!(
                            "Scanning Box folders in '{}' ({} folders)",
                            root_name_for_cb, p.folders_completed
                        ),
                    };
                    emit_progress(
                        progress,
                        detail,
                        Some(p.folders_completed),
                        Some(p.folders_completed + p.folders_queued),
                    );
                }
            },
        )
        .await?;
        check_cancelled(cancel)?;

        let mut baseline = self.store.list_tracked_items_for_root(root.id)?;
        let tracked_rels: HashSet<String> = baseline.iter().map(|b| b.rel_path.clone()).collect();
        let name_cfg = self.backup_scan_name_config(root);
        let tracked_remote_names: Option<HashMap<String, String>> =
            if name_cfg.preserve_tracked_invalid_names {
                Some(
                    baseline
                        .iter()
                        .filter_map(|b| {
                            b.remote_name
                                .as_ref()
                                .map(|rn| (b.rel_path.clone(), rn.clone()))
                        })
                        .collect(),
                )
            } else {
                None
            };
        let recovery_namemap_rejections = self
            .flush_pending_namemap_parents_if_any(root, &root_dir, cancel)
            .await?;

        let (local, case_collisions_skipped, unreadable_prefixes) = if scan_local {
            emit_progress(
                progress,
                format!("Scanning local disk in '{}'", root.name),
                None,
                None,
            );
            let scan_root_dir = root_dir.clone();
            let scan_ignore = ignore.clone();
            let scan_cancel = cancel.cloned();
            let scan_progress = progress.cloned();
            let scan_root_name = root.name.clone();
            let scan_out = tokio::task::spawn_blocking(move || {
                let is_tracked = |rel: &str| tracked_rels.contains(rel);
                let existing_remote = |rel: &str| {
                    tracked_remote_names
                        .as_ref()
                        .and_then(|m| m.get(rel).cloned())
                };
                scan_local_subtree_checked_with_policy_and_lookup_and_progress(
                    &scan_root_dir,
                    "",
                    &scan_ignore,
                    &is_tracked,
                    &existing_remote,
                    name_cfg,
                    trust_inodes,
                    scan_cancel.as_ref(),
                    |p| {
                        if p.dirs_scanned > 0 && p.dirs_scanned % 200 == 0 {
                            emit_progress(
                                scan_progress.as_ref(),
                                format!(
                                    "Scanning local disk in '{}' ({} folders)",
                                    scan_root_name, p.dirs_scanned
                                ),
                                Some(p.dirs_scanned),
                                None,
                            );
                        }
                    },
                )
            })
            .await
            .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))??;
            if !scan_out.unreadable_prefixes.is_empty() {
                log_unreadable_scan_prefixes(&self.store, root.id, &scan_out.unreadable_prefixes);
            } else {
                let _ = self
                    .store
                    .clear_unreadable_scan_dirs_for_root(root.id, Utc::now());
            }
            let existing_rejected = self.store.list_rejected_uploads_for_root(root.id)?;
            let skipped = self.sync_scan_warnings(
                root.id,
                &existing_rejected,
                &scan_out.case_collisions,
                &scan_out.invalid_names,
            )?;
            (
                Some(scan_out.entries),
                skipped,
                scan_out.unreadable_prefixes,
            )
        } else {
            (None, 0, Vec::new())
        };
        check_cancelled(cancel)?;

        let remote =
            if root.sync_mode == SyncMode::BackupUploadOnly && !name_cfg.is_zero_overhead_skip() {
                let base_by_id: HashMap<&str, &TrackedItem> =
                    baseline.iter().map(|b| (b.box_id.as_str(), b)).collect();
                remote
                    .into_iter()
                    .filter(|r| {
                        !(r.item_type == ItemType::File && is_reserved_namemap_filename(&r.name))
                    })
                    .map(|mut r| {
                        if let Some(b) = base_by_id.get(r.box_id.as_str()) {
                            if r.rel_path != b.rel_path {
                                r.rel_path = b.rel_path.clone();
                                r.name = b.name.clone();
                            }
                        }
                        r
                    })
                    .collect()
            } else {
                remote
            };

        let remote = if unreadable_prefixes.is_empty() {
            remote
        } else {
            baseline.retain(|b| !is_equal_or_under_any_prefix(&b.rel_path, &unreadable_prefixes));
            remote
                .into_iter()
                .filter(|r| !is_equal_or_under_any_prefix(&r.rel_path, &unreadable_prefixes))
                .collect()
        };

        let backup_delete_policy = if root.sync_mode == SyncMode::BackupUploadOnly {
            self.store
                .get_root_backup_delete_policy(root.id)
                .unwrap_or_default()
        } else {
            BackupDeletePolicy::MirrorWithGuard
        };
        let remote = if root.sync_mode == SyncMode::BackupUploadOnly
            && backup_delete_policy == BackupDeletePolicy::KeepOnBox
        {
            if let Some(ref local_entries) = local {
                let local_rels: HashSet<&str> =
                    local_entries.iter().map(|l| l.rel_path.as_str()).collect();
                let missing_tracked_ids: HashSet<&str> = baseline
                    .iter()
                    .filter(|b| !local_rels.contains(b.rel_path.as_str()))
                    .map(|b| b.box_id.as_str())
                    .collect();
                remote
                    .into_iter()
                    .filter(|r| !missing_tracked_ids.contains(r.box_id.as_str()))
                    .collect()
            } else {
                remote
            }
        } else {
            remote
        };

        let mut effective_policy = self.policy.clone();
        effective_policy.max_local_deletes_per_batch = self.resolve_root_delete_limit(root);

        let (outcome, baseline, local, remote) = self
            .reconcile_three_way_blocking_with_policy(
                root.id,
                &root_dir,
                trust_inodes,
                baseline,
                local,
                remote,
                HashMap::new(),
                effective_policy,
                cancel,
            )
            .await?;

        match outcome {
            ReconcileOutcome::CircuitBreakerTripped {
                sync_root_id: _,
                detected_file_deletes,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            } => Ok(self.record_circuit_breaker(
                root,
                detected_file_deletes,
                0,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            )),
            ReconcileOutcome::Planned { actions } => {
                let filtered_actions = if let Some(ref local_entries) = local {
                    let rejected = self.store.list_rejected_uploads_for_root(root.id)?;
                    self.filter_unchanged_rejected_actions(
                        root.id,
                        local_entries,
                        &rejected,
                        actions,
                    )?
                } else {
                    actions
                };
                drop(baseline);
                drop(local);
                drop(remote);
                trim_allocator_heap();
                let mut report = self
                    .execute_plan_with_hooks(
                        root,
                        &root_dir,
                        trust_inodes,
                        case_collisions_skipped,
                        filtered_actions,
                        cancel,
                        progress,
                    )
                    .await?;
                if recovery_namemap_rejections > 0 {
                    if let SyncRunReport::Completed {
                        ref mut uploads_rejected,
                        ..
                    } = report
                    {
                        *uploads_rejected += recovery_namemap_rejections;
                    }
                }
                trim_allocator_heap();
                if scan_local {
                    self.store
                        .update_sync_root_last_full_scan(root.id, Utc::now())?;
                }
                Ok(report)
            }
        }
    }

    /// Reconciles local disk changes across `root` by diffing the full local tree against SQLite
    /// `tracked_items` first and querying Box API ONLY for locally added, modified, moved, or
    /// deleted items (never crawling untouched remote Box folders).
    pub async fn reconcile_local_full_disk_diff(
        &self,
        root: &SyncRoot,
    ) -> Result<SyncRunReport, ReconcileError> {
        self.reconcile_local_full_disk_diff_with_hooks(root, None, None)
            .await
    }

    /// Local-first full-disk delta reconciliation with cooperative cancellation and live progress.
    /// Safe on non-POSIX-inode volumes (`fuseblk` / VeraCrypt / exFAT / NTFS): detects moves via
    /// local size + SHA-1 matching and enforces the `>50` mass-delete circuit breaker without ever
    /// issuing a full remote Box folder crawl.
    pub async fn reconcile_local_full_disk_diff_with_hooks(
        &self,
        root: &SyncRoot,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        self.reconcile_local_full_disk_diff_with_yield_hooks(root, None, cancel, progress)
            .await
    }

    pub async fn reconcile_local_full_disk_diff_with_yield_hooks(
        &self,
        root: &SyncRoot,
        yield_probe: Option<&BackupYieldProbe>,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        if root.sync_mode == SyncMode::OnlineOnly {
            return Ok(SyncRunReport::empty_completed());
        }
        check_cancelled(cancel)?;

        let root_dir = effective_sync_root_path(root).to_path_buf();
        self.verify_sync_root_marker(root, &root_dir)?;
        let trust_inodes = self.root_supports_posix_inodes(&root_dir);

        let base_ignore = self.store.load_root_ignore_filter(root.id, &root_dir)?;
        let name_cfg = self.backup_scan_name_config(root);

        // Always use incremental top-level subtree scanning & checkpointing for large
        // `BackupUploadOnly` roots (both initial backups AND subsequent scheduled rescans) with
        // >= 2 top-level folders so multi-terabyte / multi-million-file volumes stay permanently
        // bounded in RAM to one top-level subtree at a time and resume cleanly if interrupted.
        if root.sync_mode == SyncMode::BackupUploadOnly
            && self.backup_subtree_checkpoint_threshold > 0
        {
            let ckpt_key = backup_checkpoint_meta_key(root.id);
            let existing_ckpt: Option<BackupScanCheckpoint> = self
                .store
                .get_meta(&ckpt_key)?
                .and_then(|raw| serde_json::from_str(&raw).ok());
            let has_large_tracked_baseline = self
                .store
                .count_tracked_items_for_root(root.id)
                .unwrap_or(0)
                >= self.backup_subtree_checkpoint_threshold as i64;
            let skip_count_probe = existing_ckpt.is_some() || has_large_tracked_baseline;
            let should_chunk = if skip_count_probe {
                true
            } else {
                let probe_root_dir = root_dir.clone();
                let probe_ignore = base_ignore.clone();
                let probe_cancel = cancel.cloned();
                let threshold = self.backup_subtree_checkpoint_threshold;
                tokio::task::spawn_blocking(move || {
                    probe_backup_top_level_units(
                        &probe_root_dir,
                        &probe_ignore,
                        name_cfg,
                        trust_inodes,
                        threshold,
                        false,
                        probe_cancel.as_ref(),
                    )
                })
                .await
                .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))??
            };

            if should_chunk {
                let preset_gen_key = format!("ignore_preset_gen:{}", root.id);
                let saved_gen = self.store.get_meta(&preset_gen_key)?;
                let mut pre_untracked_actions = 0usize;
                if saved_gen.as_deref() != Some(CURRENT_IGNORE_PRESET_GENERATION) {
                    if self
                        .store
                        .count_tracked_items_for_root(root.id)
                        .unwrap_or(0)
                        > 0
                    {
                        let untrack_rep = self
                            .untrack_ignored_async(root.id, &root_dir, None, &[])
                            .await?;
                        pre_untracked_actions =
                            untrack_rep.untracked_files + untrack_rep.untracked_folders;
                    }
                    let _ = self
                        .store
                        .set_meta(&preset_gen_key, CURRENT_IGNORE_PRESET_GENERATION);
                }
                return self
                    .reconcile_backup_upload_only_chunked_with_hooks(
                        root,
                        &root_dir,
                        trust_inodes,
                        pre_untracked_actions,
                        &base_ignore,
                        existing_ckpt,
                        yield_probe,
                        cancel,
                        progress,
                    )
                    .await;
            }
        }

        // Untrack newly-ignored rows (honoring nested `sub/.boxignore` `!negation` overrides)
        // before diffing SQLite baseline against disk so newly-ignored files never trigger
        // `DeleteRemote` and `!negated` files in `sub/.boxignore` stay tracked.
        let untrack_rep = self
            .untrack_ignored_async(root.id, &root_dir, None, &[])
            .await?;
        let pre_untracked_actions = untrack_rep.untracked_files + untrack_rep.untracked_folders;

        let recovery_namemap_rejections = self
            .flush_pending_namemap_parents_if_any(root, &root_dir, cancel)
            .await?;

        let all_baseline = self.store.list_tracked_items_for_root(root.id)?;
        let tracked_rels: HashSet<String> =
            all_baseline.iter().map(|b| b.rel_path.clone()).collect();
        let tracked_remote_names: Option<HashMap<String, String>> =
            if name_cfg.preserve_tracked_invalid_names {
                Some(
                    all_baseline
                        .iter()
                        .filter_map(|b| {
                            b.remote_name
                                .as_ref()
                                .map(|rn| (b.rel_path.clone(), rn.clone()))
                        })
                        .collect(),
                )
            } else {
                None
            };

        emit_progress(
            progress,
            format!("Checking local changes in '{}'", root.name),
            None,
            None,
        );

        // 1. Scan local disk off Tokio async workers (metadata-only, zero Box API calls).
        let scan_root_dir = root_dir.clone();
        let scan_ignore = base_ignore.clone();
        let scan_cancel = cancel.cloned();
        let scan_progress = progress.cloned();
        let scan_root_name = root.name.clone();
        let scan_out = tokio::task::spawn_blocking(move || {
            let is_tracked = |rel: &str| tracked_rels.contains(rel);
            let existing_remote = |rel: &str| {
                tracked_remote_names
                    .as_ref()
                    .and_then(|m| m.get(rel).cloned())
            };
            scan_local_subtree_checked_with_policy_and_lookup_and_progress(
                &scan_root_dir,
                "",
                &scan_ignore,
                &is_tracked,
                &existing_remote,
                name_cfg,
                trust_inodes,
                scan_cancel.as_ref(),
                |p| {
                    if p.dirs_scanned > 0 && p.dirs_scanned % 250 == 0 {
                        emit_progress(
                            scan_progress.as_ref(),
                            format!(
                                "Checking local changes in '{}' ({} folders)",
                                scan_root_name, p.dirs_scanned
                            ),
                            Some(p.dirs_scanned),
                            None,
                        );
                    }
                },
            )
        })
        .await
        .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))??;
        check_cancelled(cancel)?;

        let existing_rejected = self.store.list_rejected_uploads_for_root(root.id)?;
        let case_collisions_skipped = self.sync_scan_warnings(
            root.id,
            &existing_rejected,
            &scan_out.case_collisions,
            &scan_out.invalid_names,
        )?;
        drop(existing_rejected);
        let unreadable_prefixes = scan_out.unreadable_prefixes;
        if !unreadable_prefixes.is_empty() {
            log_unreadable_scan_prefixes(&self.store, root.id, &unreadable_prefixes);
        }

        let local_entries_all = scan_out.entries;
        let local_by_rel: HashMap<&str, &LocalSnapshotEntry> = local_entries_all
            .iter()
            .map(|e| (e.rel_path.as_str(), e))
            .collect();
        let baseline_by_rel: HashMap<&str, &TrackedItem> = all_baseline
            .iter()
            .map(|b| (b.rel_path.as_str(), b))
            .collect();

        let backup_delete_policy = if root.sync_mode == SyncMode::BackupUploadOnly {
            self.store
                .get_root_backup_delete_policy(root.id)
                .unwrap_or_default()
        } else {
            BackupDeletePolicy::MirrorWithGuard
        };
        let keep_deleted_on_box = root.sync_mode == SyncMode::BackupUploadOnly
            && backup_delete_policy == BackupDeletePolicy::KeepOnBox;

        // 2. Compute exact local-vs-baseline diff in memory (0 Box API calls for unchanged files).
        let mut scoped_baseline_by_id: HashMap<String, TrackedItem> = HashMap::new();
        let mut scoped_local_by_rel: HashMap<String, LocalSnapshotEntry> = HashMap::new();
        let mut missing_folders: Vec<&TrackedItem> = Vec::new();
        let mut missing_or_modified_files: Vec<&TrackedItem> = Vec::new();
        let mut added_local_rels: Vec<String> = Vec::new();

        let mut sub_ignore_cache: HashMap<String, IgnoreFilter> = HashMap::new();
        for base in &all_baseline {
            if !unreadable_prefixes.is_empty()
                && is_equal_or_under_any_prefix(&base.rel_path, &unreadable_prefixes)
            {
                // Preserve tracked items inside unreadable directories (never treat EACCES as delete).
                continue;
            }
            let parent_rel = base.rel_path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
            let eff_ignore = if parent_rel.is_empty() {
                &base_ignore
            } else {
                sub_ignore_cache
                    .entry(parent_rel.to_string())
                    .or_insert_with(|| {
                        ignore_for_rel_prefix(&root_dir, &base.rel_path, &base_ignore)
                    })
            };
            let is_dir_item = base.item_type == ItemType::Folder;
            if eff_ignore.is_box_id_excluded(&base.box_id)
                || eff_ignore.should_ignore_local(&base.rel_path, is_dir_item)
                || (!local_by_rel.contains_key(base.rel_path.as_str())
                    && eff_ignore.skips_detected_python_conda_envs()
                    && eff_ignore.should_ignore_local_with_disk_root(
                        &root_dir,
                        &base.rel_path,
                        is_dir_item,
                    ))
            {
                // Newly ignored by `.boxignore` or exclusion rule: untrack cleanly without
                // fetching remotely (never emit DeleteRemote for ignored items).
                scoped_baseline_by_id.insert(base.box_id.clone(), base.clone());
                continue;
            }
            if let Some(loc) = local_by_rel.get(base.rel_path.as_str()) {
                let unchanged_locally = base.item_type == loc.item_type
                    && matches!(
                        base.sync_state,
                        SyncState::Synced | SyncState::ConflictPendingUser
                    )
                    && (base.item_type == ItemType::Folder
                        || (base.size == loc.size as i64
                            && base.local_mtime_ns == Some(loc.mtime_ns)));
                if !unchanged_locally {
                    scoped_baseline_by_id.insert(base.box_id.clone(), base.clone());
                    scoped_local_by_rel.insert(loc.rel_path.clone(), (*loc).clone());
                    if base.item_type == ItemType::File {
                        missing_or_modified_files.push(base);
                    } else {
                        missing_folders.push(base);
                    }
                }
            } else {
                // Present in SQLite baseline, missing on local disk (deleted or moved locally).
                scoped_baseline_by_id.insert(base.box_id.clone(), base.clone());
                if !keep_deleted_on_box {
                    match base.item_type {
                        ItemType::Folder => missing_folders.push(base),
                        ItemType::File => missing_or_modified_files.push(base),
                    }
                }
            }
        }
        // Release borrows into `local_entries_all` so new local entries can be moved by value
        // without duplicating millions of `LocalSnapshotEntry` records during initial backups.
        drop(local_by_rel);
        drop(sub_ignore_cache);

        for loc in local_entries_all {
            if !baseline_by_rel.contains_key(loc.rel_path.as_str()) {
                added_local_rels.push(loc.rel_path.clone());
                scoped_local_by_rel.insert(loc.rel_path.clone(), loc);
            }
        }

        if scoped_baseline_by_id.is_empty() && scoped_local_by_rel.is_empty() {
            let _ = self.store.delete_meta(&backup_checkpoint_meta_key(root.id));
            self.store
                .update_sync_root_last_full_scan(root.id, Utc::now())?;
            return Ok(SyncRunReport::Completed {
                actions_executed: pre_untracked_actions,
                uploads: 0,
                downloads: 0,
                remote_moves: 0,
                local_moves: 0,
                remote_deletes: 0,
                local_deletes: 0,
                small_conflicts_resolved: 0,
                large_conflicts_flagged: 0,
                read_only_preserved: 0,
                read_only_restored: 0,
                uploads_rejected: recovery_namemap_rejections,
                case_collisions_skipped,
            });
        }

        // 2b. Pre-detect moved/renamed tracked folder subtrees before querying Box API so
        //     renaming or moving a folder with M subfolders + N files never crawls M remote
        //     subfolders or paginates the destination parent folder on Box.
        let shared_sha1_cache: HashMap<String, Option<String>> = HashMap::new();
        let mut scoped_baseline: Vec<TrackedItem> = scoped_baseline_by_id.into_values().collect();
        scoped_baseline.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        let mut scoped_local: Vec<LocalSnapshotEntry> = scoped_local_by_rel.into_values().collect();
        scoped_local.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

        let (pre_folder_moves, scoped_baseline, scoped_local, shared_sha1_cache) = self
            .detect_folder_moves_blocking(
                &root_dir,
                &base_ignore,
                trust_inodes,
                scoped_baseline,
                scoped_local,
                shared_sha1_cache,
                cancel,
            )
            .await?;
        let mut pre_moved_box_ids: HashSet<String> = HashSet::new();
        let mut pre_moved_local_rels: HashSet<String> = HashSet::new();
        for mv in &pre_folder_moves {
            pre_moved_box_ids.insert(mv.folder_box_id.clone());
            pre_moved_local_rels.insert(mv.to_rel_path.clone());
            for (child_box_id, child_local_rel) in &mv.matched_descendants {
                pre_moved_box_ids.insert(child_box_id.clone());
                pre_moved_local_rels.insert(child_local_rel.clone());
            }
        }

        // 3. Verify ONLY the affected items against Box API (O(changed), zero untouched siblings).
        let mut remote_by_id: HashMap<String, RemoteSnapshotEntry> = HashMap::new();
        let mut parent_listing_cache: HashMap<String, Vec<BoxEntry>> = HashMap::new();

        if !pre_moved_box_ids.is_empty() {
            for b in &scoped_baseline {
                if pre_moved_box_ids.contains(&b.box_id) {
                    remote_by_id.insert(b.box_id.clone(), remote_snapshot_from_tracked(b));
                }
            }
        }

        // 3a. Topmost missing/type-changed folders (excluding pre-matched moved folders):
        //     verify folder & fetch strictly that deleted subtree.
        let unmatched_missing_folder_rels: Vec<String> = missing_folders
            .iter()
            .filter(|f| !pre_moved_box_ids.contains(&f.box_id))
            .map(|f| f.rel_path.clone())
            .collect();
        let topmost_missing_folder_rels: Vec<String> =
            coalesce_rel_prefixes(&unmatched_missing_folder_rels).unwrap_or_default();
        let mut covered_folder_prefixes: Vec<String> = Vec::new();

        for (idx, rel) in topmost_missing_folder_rels.iter().enumerate() {
            check_cancelled(cancel)?;
            let Some(tracked) = baseline_by_rel.get(rel.as_str()).copied() else {
                continue;
            };
            emit_progress(
                progress,
                format!(
                    "Checking removed folder ({}/{}): {rel}",
                    idx + 1,
                    topmost_missing_folder_rels.len()
                ),
                Some(idx + 1),
                Some(topmost_missing_folder_rels.len()),
            );
            match await_cancellable_api(cancel, self.client.get_folder_info(&tracked.box_id)).await
            {
                Ok(entry) => {
                    let is_active = entry.item_status.as_deref().is_none_or(|s| s == "active");
                    if is_active {
                        let pfx_ignore = ignore_for_rel_prefix(&root_dir, rel, &base_ignore);
                        remote_by_id.insert(
                            entry.id.clone(),
                            RemoteSnapshotEntry {
                                box_id: entry.id.clone(),
                                parent_box_id: entry
                                    .parent
                                    .as_ref()
                                    .map(|p| p.id.clone())
                                    .or_else(|| tracked.parent_box_id.clone()),
                                rel_path: rel.clone(),
                                name: if tracked.remote_name.is_some() {
                                    tracked.name.clone()
                                } else {
                                    entry.name.clone()
                                },
                                item_type: ItemType::Folder,
                                size: 0,
                                sha1: None,
                                etag: entry.etag.clone(),
                                modified_at: entry.modified_at.clone(),
                                content_modified_at: entry.content_modified_at.clone(),
                            },
                        );
                        let sub_entries = fetch_remote_subtrees_concurrent(
                            &self.client,
                            vec![(tracked.box_id.clone(), rel.clone())],
                            &pfx_ignore,
                            DEFAULT_REMOTE_CRAWL_CONCURRENCY,
                            cancel,
                            |_| {},
                        )
                        .await?;
                        let remap_backup_entries = root.sync_mode == SyncMode::BackupUploadOnly
                            && !name_cfg.is_zero_overhead_skip();
                        let base_by_id: HashMap<&str, &TrackedItem> = if remap_backup_entries {
                            scoped_baseline
                                .iter()
                                .map(|b| (b.box_id.as_str(), b))
                                .collect()
                        } else {
                            HashMap::new()
                        };
                        for mut sub in sub_entries {
                            if remap_backup_entries {
                                if sub.item_type == ItemType::File
                                    && is_reserved_namemap_filename(&sub.name)
                                {
                                    continue;
                                }
                                if let Some(b) = base_by_id.get(sub.box_id.as_str()) {
                                    if sub.rel_path != b.rel_path {
                                        sub.rel_path = b.rel_path.clone();
                                        sub.name = b.name.clone();
                                    }
                                }
                            }
                            remote_by_id.insert(sub.box_id.clone(), sub);
                        }
                    }
                    covered_folder_prefixes.push(rel.clone());
                }
                Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {
                    covered_folder_prefixes.push(rel.clone());
                }
                Err(err) => return Err(err),
            }
        }

        // 3b. Missing or modified tracked files NOT already covered by a fetched missing folder.
        let remaining_files: Vec<&TrackedItem> = missing_or_modified_files
            .into_iter()
            .filter(|f| {
                !pre_moved_box_ids.contains(&f.box_id)
                    && !is_equal_or_under_any_prefix(&f.rel_path, &covered_folder_prefixes)
            })
            .collect();
        let allow_full_fallback = root.sync_mode != SyncMode::BackupUploadOnly;
        if self
            .verify_changed_tracked_files_step3b(
                root,
                remaining_files,
                &baseline_by_rel,
                &scoped_local,
                &mut parent_listing_cache,
                &mut remote_by_id,
                allow_full_fallback,
                cancel,
                progress,
            )
            .await?
        {
            return self
                .reconcile_and_sync_root_with_hooks(root, true, cancel, progress)
                .await;
        }

        // 3c. Topmost newly added local items (excluding pre-matched moved folder subtrees):
        //     check their tracked Box parent folder once (fetched concurrently in adaptive waves
        //     and indexed by lowercase name so large resumes stay O(N)).
        //     Skipped for `BackupUploadOnly` roots: one-way backups never download remote siblings,
        //     and both `create_remote_folders` and `UploadNewFile` already adopt or version-update
        //     any pre-existing Box item on HTTP 409 — avoiding 100,000+ redundant `GET /items`
        //     listings and multi-hour stalls when resuming million-file server backups.
        if root.sync_mode != SyncMode::BackupUploadOnly {
            added_local_rels.retain(|rel| !pre_moved_local_rels.contains(rel));
            added_local_rels.sort();
            let topmost_added_rels: Vec<String> =
                coalesce_rel_prefixes(&added_local_rels).unwrap_or_default();
            drop(added_local_rels);

            let mut added_with_tracked_parent: Vec<(String, String, String, String)> = Vec::new();
            let mut missing_parent_ids_set: HashSet<String> = HashSet::new();
            let mut missing_parent_ids: Vec<String> = Vec::new();
            for rel in topmost_added_rels {
                let (parent_rel, base_name) = match rel.rsplit_once('/') {
                    Some((p, n)) => (p, n),
                    None => ("", rel.as_str()),
                };
                let parent_box_id = if parent_rel.is_empty() {
                    root.box_folder_id.clone()
                } else if let Some(parent_tracked) = baseline_by_rel
                    .get(parent_rel)
                    .copied()
                    .filter(|b| b.item_type == ItemType::Folder)
                {
                    parent_tracked.box_id.clone()
                } else {
                    continue;
                };
                if !parent_listing_cache.contains_key(&parent_box_id)
                    && missing_parent_ids_set.insert(parent_box_id.clone())
                {
                    missing_parent_ids.push(parent_box_id.clone());
                }
                added_with_tracked_parent.push((
                    parent_rel.to_string(),
                    base_name.to_string(),
                    parent_box_id,
                    rel,
                ));
            }
            drop(missing_parent_ids_set);

            if !missing_parent_ids.is_empty() {
                let total_parents = missing_parent_ids.len();
                let mut fetched_parents = 0usize;
                let mut parent_iter = missing_parent_ids.into_iter();
                let mut in_flight = FuturesUnordered::new();

                loop {
                    let target_conc = self
                        .client
                        .effective_crawl_concurrency(DEFAULT_REMOTE_CRAWL_CONCURRENCY);
                    while in_flight.len() < target_conc {
                        if cancel.is_some_and(CancelSignal::is_cancelled) {
                            break;
                        }
                        let Some(pid) = parent_iter.next() else {
                            break;
                        };
                        let client = self.client.clone();
                        in_flight.push(async move {
                            let res = client.list_all_folder_items(&pid).await;
                            (pid, res)
                        });
                    }
                    if in_flight.is_empty() {
                        break;
                    }
                    let next_parent = if let Some(sig) = cancel {
                        tokio::select! {
                            biased;
                            _ = sig.cancelled() => return Err(ReconcileError::Cancelled),
                            item = in_flight.next() => item,
                        }
                    } else {
                        in_flight.next().await
                    };
                    let Some((pid, res)) = next_parent else {
                        break;
                    };
                    let entries = match res {
                        Ok(list) => list,
                        Err(BoxApiError::NotFound(_)) => Vec::new(),
                        Err(err) => return Err(ReconcileError::Api(err)),
                    };
                    parent_listing_cache.insert(pid, entries);
                    fetched_parents += 1;
                    if total_parents > 1
                        && (total_parents <= 25
                            || fetched_parents == 1
                            || fetched_parents.is_multiple_of(25)
                            || fetched_parents == total_parents)
                    {
                        emit_progress(
                            progress,
                            format!(
                                "Checking Box parent folders in '{}' ({fetched_parents}/{total_parents})",
                                root.name
                            ),
                            Some(fetched_parents),
                            Some(total_parents),
                        );
                    }
                }
            }

            // Index active entries per cached parent folder by lowercase name for O(1) lookup.
            let mut parent_active_by_lower: HashMap<&str, HashMap<String, &BoxEntry>> =
                HashMap::with_capacity(parent_listing_cache.len());
            for (pid, entries) in &parent_listing_cache {
                let mut by_name = HashMap::with_capacity(entries.len());
                for e in entries {
                    if e.item_status.as_deref().is_none_or(|s| s == "active") {
                        by_name.entry(e.name.to_ascii_lowercase()).or_insert(e);
                    }
                }
                parent_active_by_lower.insert(pid.as_str(), by_name);
            }

            for (parent_rel, base_name, parent_box_id, rel) in &added_with_tracked_parent {
                check_cancelled(cancel)?;
                if let Some(matched) = parent_active_by_lower
                    .get(parent_box_id.as_str())
                    .and_then(|by_name| by_name.get(&base_name.to_ascii_lowercase()))
                    .copied()
                    .cloned()
                {
                    let pfx_ignore = ignore_for_rel_prefix(&root_dir, rel, &base_ignore);
                    let matched_rel = if parent_rel.is_empty() {
                        matched.name.clone()
                    } else {
                        format!("{parent_rel}/{}", matched.name)
                    };
                    if !pfx_ignore.should_ignore_remote(
                        &matched.id,
                        &matched.item_type,
                        &matched_rel,
                        &matched.name,
                    ) && !remote_by_id.contains_key(&matched.id)
                    {
                        match matched.item_type.as_str() {
                            "file" => {
                                remote_by_id.insert(
                                    matched.id.clone(),
                                    remote_snapshot_from_entry(
                                        &matched,
                                        &matched_rel,
                                        matched.size.unwrap_or(0),
                                        matched.sha1.clone(),
                                    ),
                                );
                            }
                            "folder" => {
                                let matched_id = matched.id.clone();
                                remote_by_id.insert(
                                    matched.id.clone(),
                                    RemoteSnapshotEntry {
                                        box_id: matched.id,
                                        parent_box_id: matched
                                            .parent
                                            .as_ref()
                                            .map(|p| p.id.clone())
                                            .or_else(|| Some(parent_box_id.clone())),
                                        rel_path: matched_rel.clone(),
                                        name: matched.name,
                                        item_type: ItemType::Folder,
                                        size: 0,
                                        sha1: None,
                                        etag: matched.etag,
                                        modified_at: matched.modified_at,
                                        content_modified_at: matched.content_modified_at,
                                    },
                                );
                                let sub_entries = fetch_remote_subtrees_concurrent(
                                    &self.client,
                                    vec![(matched_id, matched_rel)],
                                    &pfx_ignore,
                                    DEFAULT_REMOTE_CRAWL_CONCURRENCY,
                                    cancel,
                                    |_| {},
                                )
                                .await?;
                                for sub in sub_entries {
                                    remote_by_id.insert(sub.box_id.clone(), sub);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            drop(parent_active_by_lower);
            drop(added_with_tracked_parent);
        } else {
            drop(added_local_rels);
        }
        check_cancelled(cancel)?;
        drop(missing_folders);
        drop(baseline_by_rel);
        drop(all_baseline);
        drop(parent_listing_cache);
        drop(pre_folder_moves);
        drop(pre_moved_box_ids);
        drop(pre_moved_local_rels);

        let mut remote_entries: Vec<RemoteSnapshotEntry> = remote_by_id.into_values().collect();
        remote_entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

        // 4. Run 3-way reconcile on the exact changed set (preserving move matching & delete guard).
        let mut effective_policy = self.policy.clone();
        effective_policy.max_local_deletes_per_batch = self.resolve_root_delete_limit(root);
        let (outcome, scoped_baseline, scoped_local_opt, remote_entries) = self
            .reconcile_three_way_blocking_with_policy(
                root.id,
                &root_dir,
                trust_inodes,
                scoped_baseline,
                Some(scoped_local),
                remote_entries,
                shared_sha1_cache,
                effective_policy,
                cancel,
            )
            .await?;
        let scoped_local = scoped_local_opt.unwrap_or_default();
        drop(scoped_baseline);
        drop(remote_entries);

        match outcome {
            ReconcileOutcome::CircuitBreakerTripped {
                sync_root_id: _,
                detected_file_deletes,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            } => Ok(self.record_circuit_breaker(
                root,
                detected_file_deletes,
                0,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            )),
            ReconcileOutcome::Planned { actions } => {
                let rejected = self.store.list_rejected_uploads_for_root(root.id)?;
                let filtered_actions = self.filter_unchanged_rejected_actions(
                    root.id,
                    &scoped_local,
                    &rejected,
                    actions,
                )?;
                drop(scoped_local);
                drop(rejected);
                trim_allocator_heap();
                let mut report = self
                    .execute_plan_with_hooks_scoped_and_heavy_sink(
                        root,
                        &root_dir,
                        trust_inodes,
                        case_collisions_skipped,
                        filtered_actions,
                        FolderMapScope::AllForRoot,
                        None,
                        yield_probe,
                        cancel,
                        progress,
                    )
                    .await?;
                if recovery_namemap_rejections > 0 {
                    if let SyncRunReport::Completed {
                        ref mut uploads_rejected,
                        ..
                    } = report
                    {
                        *uploads_rejected += recovery_namemap_rejections;
                    }
                }
                trim_allocator_heap();
                if !yield_probe.is_some_and(BackupYieldProbe::did_yield) {
                    let _ = self.store.delete_meta(&backup_checkpoint_meta_key(root.id));
                    self.store
                        .update_sync_root_last_full_scan(root.id, Utc::now())?;
                }
                Ok(report)
            }
        }
    }

    /// Handles a strictly tightened `.boxignore` edit (or rule addition) with `0` Box folder-listing
    /// API calls (`GET /folders/*/items`) and `0` local/remote file deletions:
    ///   1. Non-destructively untracks newly ignored rows from SQLite (`PRAGMA incremental_vacuum`).
    ///   2. Syncs ONLY the modified or newly created `.boxignore` file(s) themselves (`GET /files/{id}`
    ///      + `POST /files/{id}/content` if already tracked, or `POST /files/content` if newly created).
    pub async fn sync_boxignore_tightened_only(
        &self,
        root: &SyncRoot,
        boxignore_dirs: &[String],
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<(UntrackIgnoredReport, SyncRunReport), ReconcileError> {
        if root.sync_mode == SyncMode::OnlineOnly {
            return Ok((
                UntrackIgnoredReport {
                    sync_root_id: root.id,
                    ..Default::default()
                },
                SyncRunReport::empty_completed(),
            ));
        }
        check_cancelled(cancel)?;

        let root_dir = effective_sync_root_path(root).to_path_buf();
        self.verify_sync_root_marker(root, &root_dir)?;
        let trust_inodes = self.root_supports_posix_inodes(&root_dir);

        emit_progress(
            progress,
            format!("Applying updated ignore rules in '{}'", root.name),
            None,
            None,
        );

        let store_for_untrack = std::sync::Arc::clone(&self.store);
        let root_id = root.id;
        let untrack_root_dir = root_dir.clone();
        let extra_dirs: Vec<String> = boxignore_dirs.to_vec();
        let untrack_report = tokio::task::spawn_blocking(move || {
            store_for_untrack.untrack_ignored_items_for_root(
                root_id,
                &untrack_root_dir,
                &extra_dirs,
            )
        })
        .await
        .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))??;
        check_cancelled(cancel)?;

        let base_ignore = self.store.load_root_ignore_filter(root.id, &root_dir)?;
        let mut scoped_baseline: Vec<TrackedItem> = Vec::new();
        let mut scoped_local: Vec<LocalSnapshotEntry> = Vec::new();
        let mut remote_entries: Vec<RemoteSnapshotEntry> = Vec::new();
        let mut direct_new_uploads: Vec<SyncAction> = Vec::new();

        let mut unique_dirs: Vec<String> = boxignore_dirs
            .iter()
            .map(|d| normalize_local_rel_path(d))
            .collect();
        unique_dirs.sort();
        unique_dirs.dedup();

        for dir_rel in &unique_dirs {
            check_cancelled(cancel)?;
            let bi_rel = if dir_rel.is_empty() {
                BOXIGNORE_FILENAME.to_string()
            } else {
                format!("{dir_rel}/{BOXIGNORE_FILENAME}")
            };

            let dir_ignore = ignore_for_rel_prefix(&root_dir, dir_rel, &base_ignore);
            if dir_ignore.should_ignore_local(&bi_rel, false) {
                continue;
            }

            let full_bi_path = rel_path_to_local_path(&root_dir, &bi_rel);
            let local_snap_opt = if let Ok(meta) = fs::symlink_metadata(&full_bi_path) {
                if meta.is_file() && !meta.file_type().is_symlink() {
                    snapshot_single_local_with_inodes(&full_bi_path, &bi_rel, trust_inodes).ok()
                } else {
                    None
                }
            } else {
                None
            };

            match (
                self.store.get_tracked_item_by_rel_path(root.id, &bi_rel)?,
                local_snap_opt,
            ) {
                (Some(tracked), Some(loc)) => {
                    let unchanged = tracked.item_type == ItemType::File
                        && matches!(
                            tracked.sync_state,
                            SyncState::Synced | SyncState::ConflictPendingUser
                        )
                        && tracked.size == loc.size as i64
                        && tracked.local_mtime_ns == Some(loc.mtime_ns);
                    if unchanged {
                        continue;
                    }
                    scoped_baseline.push(tracked.clone());
                    scoped_local.push(loc);
                    match await_cancellable_api(cancel, self.client.get_file_info(&tracked.box_id))
                        .await
                    {
                        Ok(entry) => {
                            if entry.item_status.as_deref().is_none_or(|s| s == "active") {
                                remote_entries.push(remote_snapshot_from_entry(
                                    &entry,
                                    &bi_rel,
                                    entry.size.unwrap_or(0),
                                    entry.sha1.clone(),
                                ));
                            }
                        }
                        Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {}
                        Err(err) => return Err(err),
                    }
                }
                (None, Some(loc)) => {
                    // Brand-new `.boxignore` file: upload directly via `POST /files/content`
                    // (`execute_plan_with_hooks` already handles `409 Conflict` if `.boxignore`
                    // already existed remotely, issuing `0` `GET /folders/*/items` calls).
                    direct_new_uploads.push(SyncAction::UploadNewFile {
                        local: Box::new(loc),
                    });
                }
                (Some(tracked), None) => {
                    scoped_baseline.push(tracked.clone());
                    match await_cancellable_api(cancel, self.client.get_file_info(&tracked.box_id))
                        .await
                    {
                        Ok(entry) => {
                            if entry.item_status.as_deref().is_none_or(|s| s == "active") {
                                remote_entries.push(remote_snapshot_from_entry(
                                    &entry,
                                    &bi_rel,
                                    entry.size.unwrap_or(0),
                                    entry.sha1.clone(),
                                ));
                            }
                        }
                        Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {}
                        Err(err) => return Err(err),
                    }
                }
                (None, None) => {}
            }
        }

        if scoped_baseline.is_empty() && direct_new_uploads.is_empty() {
            return Ok((untrack_report, SyncRunReport::empty_completed()));
        }

        let mut planned_actions = direct_new_uploads;
        let mut all_local_for_filter = scoped_local.clone();
        for a in &planned_actions {
            if let SyncAction::UploadNewFile { local } = a {
                all_local_for_filter.push((**local).clone());
            }
        }

        if !scoped_baseline.is_empty() {
            let mut sha1_cache: HashMap<String, Option<String>> = HashMap::new();
            let outcome = reconcile_three_way_with_inode_policy(
                root.id,
                &scoped_baseline,
                Some(&scoped_local),
                &remote_entries,
                &self.policy,
                trust_inodes,
                |rel_path| {
                    sha1_cache
                        .entry(rel_path.to_string())
                        .or_insert_with(|| compute_sha1_hex_sync(&root_dir.join(rel_path)).ok())
                        .clone()
                },
            );
            if let ReconcileOutcome::Planned { actions } = outcome {
                planned_actions.extend(actions);
            }
        }

        let rejected = self.store.list_rejected_uploads_for_root(root.id)?;
        let filtered_actions = self.filter_unchanged_rejected_actions(
            root.id,
            &all_local_for_filter,
            &rejected,
            planned_actions,
        )?;
        let sync_report = self
            .execute_plan_with_hooks(
                root,
                &root_dir,
                trust_inodes,
                0,
                filtered_actions,
                cancel,
                progress,
            )
            .await?;
        Ok((untrack_report, sync_report))
    }

    /// Incrementally reconciles ONLY the specified dirty local relative prefixes inside `root`
    /// without listing or scanning untouched sibling subfolders.
    ///
    /// Enforces a cross-folder move safety guard:
    /// - If a new local item's `(dev, ino)` (or byte size on non-POSIX-inode mounts) matches a
    ///   tracked item outside `dirty_prefixes` whose old path vanished, falls back to full-root
    ///   reconciliation so moves never duplicate-upload.
    /// - Before emitting any `DeleteRemote` for an item missing from a scoped subtree, verifies
    ///   the path does not exist on disk and checks whether its `(dev, ino)` moved anywhere else
    ///   inside `root` (falling back to full-root reconciliation so `mv A/big.bin B/big.bin`
    ///   never triggers a false remote delete).
    pub async fn reconcile_local_subtrees(
        &self,
        root: &SyncRoot,
        dirty_prefixes: &[String],
    ) -> Result<SyncRunReport, ReconcileError> {
        self.reconcile_local_subtrees_with_hooks(root, dirty_prefixes, None, None)
            .await
    }

    /// Scoped local subtree reconciliation with cooperative cancellation and live progress.
    pub async fn reconcile_local_subtrees_with_hooks(
        &self,
        root: &SyncRoot,
        dirty_prefixes: &[String],
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        self.reconcile_local_scoped_with_hooks(root, dirty_prefixes, false, cancel, progress)
            .await
    }

    /// Scoped local reconciliation supporting an optional non-recursive top-level `<sync_root>/`
    /// diff (`shallow_root_scan`) alongside `dirty_prefixes`, so moving files out of `<sync_root>/`
    /// into `<sync_root>/Subfolder` or renaming top-level folders never walks untouched sibling
    /// directory trees.
    pub async fn reconcile_local_scoped_with_hooks(
        &self,
        root: &SyncRoot,
        dirty_prefixes: &[String],
        shallow_root_scan: bool,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        self.reconcile_local_scoped_with_shallow_dirs(
            root,
            dirty_prefixes,
            &[],
            shallow_root_scan,
            cancel,
            progress,
        )
        .await
    }

    /// Scoped local reconciliation supporting non-recursive single-directory checks (`shallow_dirs`
    /// and `shallow_root_scan`) alongside subtree `dirty_prefixes`, offloading all disk walks onto
    /// `spawn_blocking` and pruning unchanged child folder subtrees before querying Box API.
    pub async fn reconcile_local_scoped_with_shallow_dirs(
        &self,
        root: &SyncRoot,
        dirty_prefixes: &[String],
        shallow_dirs: &[String],
        shallow_root_scan: bool,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        if root.sync_mode == SyncMode::OnlineOnly {
            return Ok(SyncRunReport::empty_completed());
        }
        if root.sync_mode == SyncMode::BackupUploadOnly {
            return self
                .reconcile_backup_upload_only_scoped_with_hooks(
                    root,
                    dirty_prefixes,
                    shallow_dirs,
                    shallow_root_scan,
                    cancel,
                    progress,
                )
                .await;
        }
        check_cancelled(cancel)?;
        if dirty_prefixes
            .iter()
            .any(|raw| normalize_local_rel_path(raw).is_empty())
        {
            return self
                .reconcile_local_full_disk_diff_with_hooks(root, cancel, progress)
                .await;
        }

        let mut do_shallow_root = shallow_root_scan;
        let mut norm_shallow_dirs: Vec<String> = Vec::new();
        for raw_dir in shallow_dirs {
            let norm = normalize_local_rel_path(raw_dir);
            if norm.is_empty() {
                do_shallow_root = true;
            } else {
                norm_shallow_dirs.push(norm);
            }
        }
        norm_shallow_dirs.sort();
        norm_shallow_dirs.dedup();

        if !do_shallow_root && norm_shallow_dirs.is_empty() && dirty_prefixes.is_empty() {
            return self
                .reconcile_local_full_disk_diff_with_hooks(root, cancel, progress)
                .await;
        }

        let root_dir = effective_sync_root_path(root).to_path_buf();
        self.verify_sync_root_marker(root, &root_dir)?;
        let trust_inodes = self.root_supports_posix_inodes(&root_dir);

        let base_ignore = self.store.load_root_ignore_filter(root.id, &root_dir)?;

        emit_progress(
            progress,
            format!("Checking local changes in '{}'", root.name),
            None,
            None,
        );

        let mut scoped_collisions: HashMap<String, CaseCollisionWarning> = HashMap::new();
        let mut scoped_invalid_names: HashMap<String, InvalidNameWarning> = HashMap::new();
        let mut scoped_rejected_map: HashMap<String, RejectedUpload> = HashMap::new();
        let mut combined_prefixes: Vec<String> = dirty_prefixes.to_vec();

        // Collect shallow directory targets (`""` for root, plus any non-empty `shallow_dirs` whose
        // folder row is already tracked in SQLite; untracked folders fall back to subtree scan).
        let mut shallow_targets: Vec<(String, Vec<TrackedItem>)> = Vec::new();
        if do_shallow_root {
            let direct_root_baseline =
                self.store
                    .list_direct_tracked_children(root.id, &root.box_folder_id, "")?;
            for rej in self.store.list_rejected_uploads_for_root(root.id)? {
                if parent_rel_of(&rej.rel_path).is_empty() {
                    scoped_rejected_map.insert(rej.rel_path.clone(), rej);
                }
            }
            shallow_targets.push((String::new(), direct_root_baseline));
        }
        for sdir in norm_shallow_dirs {
            match self.store.get_tracked_item_by_rel_path(root.id, &sdir)? {
                Some(tracked_dir) if tracked_dir.item_type == ItemType::Folder => {
                    let direct_base = self.store.list_direct_tracked_children(
                        root.id,
                        &tracked_dir.box_id,
                        &sdir,
                    )?;
                    for rej in self.store.list_rejected_uploads_by_prefix(root.id, &sdir)? {
                        if parent_rel_of(&rej.rel_path) == sdir {
                            scoped_rejected_map.insert(rej.rel_path.clone(), rej);
                        }
                    }
                    shallow_targets.push((sdir, direct_base));
                }
                _ => {
                    combined_prefixes.push(sdir);
                }
            }
        }

        if !shallow_targets.is_empty() {
            type ShallowScanOutcome = (
                Vec<String>,
                Vec<CaseCollisionWarning>,
                Vec<InvalidNameWarning>,
            );
            let shallow_root_dir = root_dir.clone();
            let shallow_base_ignore = base_ignore.clone();
            let (shallow_discovered_prefixes, shallow_cols, shallow_invs) =
                tokio::task::spawn_blocking(
                    move || -> Result<ShallowScanOutcome, ReconcileError> {
                        let mut out_prefixes = Vec::new();
                        let mut out_cols = Vec::new();
                        let mut out_invs = Vec::new();
                        for (dir_rel, direct_baseline) in shallow_targets {
                            if !dir_rel.is_empty()
                                && fs::symlink_metadata(shallow_root_dir.join(&dir_rel)).is_err()
                            {
                                out_prefixes.push(dir_rel);
                                continue;
                            }
                            let mut dir_ignore = ignore_for_rel_prefix(
                                &shallow_root_dir,
                                &dir_rel,
                                &shallow_base_ignore,
                            );
                            if !dir_rel.is_empty() {
                                if let Ok(content) = fs::read_to_string(
                                    shallow_root_dir.join(&dir_rel).join(BOXIGNORE_FILENAME),
                                ) {
                                    dir_ignore.add_boxignore_file(&dir_rel, &content);
                                }
                            }
                            let direct_tracked_rels: HashSet<String> =
                                direct_baseline.iter().map(|b| b.rel_path.clone()).collect();
                            let direct_scan = scan_local_direct_children_checked(
                                &shallow_root_dir,
                                &dir_rel,
                                &dir_ignore,
                                Some(&direct_tracked_rels),
                                trust_inodes,
                            )?;
                            out_cols.extend(direct_scan.case_collisions);
                            out_invs.extend(direct_scan.invalid_names);

                            let direct_local_by_rel: HashMap<&str, &LocalSnapshotEntry> =
                                direct_scan
                                    .entries
                                    .iter()
                                    .map(|l| (l.rel_path.as_str(), l))
                                    .collect();
                            let direct_base_by_rel: HashMap<&str, &TrackedItem> = direct_baseline
                                .iter()
                                .map(|b| (b.rel_path.as_str(), b))
                                .collect();

                            for base in &direct_baseline {
                                if dir_ignore.should_ignore_local(
                                    &base.rel_path,
                                    base.item_type == ItemType::Folder,
                                ) {
                                    out_prefixes.push(base.rel_path.clone());
                                    continue;
                                }
                                match direct_local_by_rel.get(base.rel_path.as_str()) {
                                    None => {
                                        out_prefixes.push(base.rel_path.clone());
                                    }
                                    Some(loc) => {
                                        let unchanged_item = base.item_type == loc.item_type
                                            && matches!(
                                                base.sync_state,
                                                SyncState::Synced | SyncState::ConflictPendingUser
                                            )
                                            && (base.item_type == ItemType::Folder
                                                || (base.size == loc.size as i64
                                                    && base.local_mtime_ns == Some(loc.mtime_ns)));
                                        if !unchanged_item {
                                            out_prefixes.push(base.rel_path.clone());
                                        }
                                    }
                                }
                            }
                            for loc in &direct_scan.entries {
                                if !direct_base_by_rel.contains_key(loc.rel_path.as_str()) {
                                    out_prefixes.push(loc.rel_path.clone());
                                }
                            }
                        }
                        Ok((out_prefixes, out_cols, out_invs))
                    },
                )
                .await
                .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))??;
            check_cancelled(cancel)?;
            combined_prefixes.extend(shallow_discovered_prefixes);
            for col in shallow_cols {
                scoped_collisions.insert(col.skipped_rel_path.clone(), col);
            }
            for inv in shallow_invs {
                scoped_invalid_names.insert(inv.skipped_rel_path.clone(), inv);
            }
        }

        let Some(prefixes) = coalesce_rel_prefixes(&combined_prefixes) else {
            let scoped_existing_rejected: Vec<RejectedUpload> =
                scoped_rejected_map.into_values().collect();
            let scoped_collision_vec: Vec<CaseCollisionWarning> =
                scoped_collisions.into_values().collect();
            let scoped_invalid_vec: Vec<InvalidNameWarning> =
                scoped_invalid_names.into_values().collect();
            let case_collisions_skipped = self.sync_scan_warnings(
                root.id,
                &scoped_existing_rejected,
                &scoped_collision_vec,
                &scoped_invalid_vec,
            )?;
            let mut empty = SyncRunReport::empty_completed();
            if let SyncRunReport::Completed {
                case_collisions_skipped: ref mut skipped_out,
                ..
            } = empty
            {
                *skipped_out = case_collisions_skipped;
            }
            return Ok(empty);
        };

        // 1. Query SQLite baseline ONLY for dirty prefixes (plus direct parent siblings for file prefixes
        //    so tracked-file preference in case-collision checks always knows existing tracked siblings).
        let mut baseline_by_id: HashMap<String, TrackedItem> = HashMap::new();
        let mut known_tracked_rels: HashSet<String> = HashSet::new();
        for pfx in &prefixes {
            for item in self.store.list_tracked_items_by_prefix(root.id, pfx)? {
                known_tracked_rels.insert(item.rel_path.clone());
                baseline_by_id.insert(item.box_id.clone(), item);
            }
            let parent_rel = parent_rel_of(pfx);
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
            for rej in self.store.list_rejected_uploads_by_prefix(root.id, pfx)? {
                scoped_rejected_map.insert(rej.rel_path.clone(), rej);
            }
        }

        // 2. Scan ONLY dirty local prefixes off Tokio async workers (with sibling case-collision detection).
        let scan_root_dir = root_dir.clone();
        let scan_ignore = base_ignore.clone();
        let scan_prefixes = prefixes.clone();
        let scan_cancel = cancel.cloned();
        let scan_out =
            tokio::task::spawn_blocking(move || -> Result<LocalScanOutput, ReconcileError> {
                let mut local_by_rel: HashMap<String, LocalSnapshotEntry> = HashMap::new();
                let mut cols: Vec<CaseCollisionWarning> = Vec::new();
                let mut invs: Vec<InvalidNameWarning> = Vec::new();
                let mut unread: Vec<String> = Vec::new();
                for pfx in &scan_prefixes {
                    check_cancelled(scan_cancel.as_ref())?;
                    let scan_out = scan_local_subtree_checked_with_progress(
                        &scan_root_dir,
                        pfx,
                        &scan_ignore,
                        Some(&known_tracked_rels),
                        trust_inodes,
                        scan_cancel.as_ref(),
                        |_| {},
                    )?;
                    for entry in scan_out.entries {
                        local_by_rel.insert(entry.rel_path.clone(), entry);
                    }
                    cols.extend(scan_out.case_collisions);
                    invs.extend(scan_out.invalid_names);
                    unread.extend(scan_out.unreadable_prefixes);
                }
                let mut entries: Vec<LocalSnapshotEntry> = local_by_rel.into_values().collect();
                entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
                unread.sort();
                unread.dedup();
                Ok(LocalScanOutput {
                    entries,
                    case_collisions: cols,
                    invalid_names: invs,
                    unreadable_prefixes: unread,
                })
            })
            .await
            .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))??;
        let (mut local_entries, subtree_cols, subtree_invs, unreadable_prefixes) = (
            scan_out.entries,
            scan_out.case_collisions,
            scan_out.invalid_names,
            scan_out.unreadable_prefixes,
        );
        check_cancelled(cancel)?;
        if !unreadable_prefixes.is_empty() {
            log_unreadable_scan_prefixes(&self.store, root.id, &unreadable_prefixes);
            baseline_by_id
                .retain(|_, b| !is_equal_or_under_any_prefix(&b.rel_path, &unreadable_prefixes));
        }
        for col in subtree_cols {
            scoped_collisions.insert(col.skipped_rel_path.clone(), col);
        }
        for inv in subtree_invs {
            scoped_invalid_names.insert(inv.skipped_rel_path.clone(), inv);
        }

        // Cross-folder move guard (direction 1): if a new local item inside `dirty_prefixes` has
        // an inode (or, on non-POSIX-inode mounts, non-zero byte size + SHA-1) matching a vanished
        // tracked file outside our scanned prefixes, pull that vanished baseline file directly into
        // the scoped batch so it pairs in O(1) without walking unrelated folders on disk.
        let mut shared_sha1_cache: HashMap<String, Option<String>> = HashMap::new();
        let mut extra_source_files: Vec<TrackedItem> = Vec::new();
        {
            let baseline_rels: HashSet<String> = baseline_by_id
                .values()
                .map(|b| b.rel_path.clone())
                .collect();
            for l in &local_entries {
                if baseline_rels.contains(l.rel_path.as_str()) {
                    continue;
                }
                if trust_inodes {
                    if let (Some(dev), Some(ino)) = (l.dev, l.ino) {
                        if let Some(existing) =
                            self.store.find_tracked_item_by_dev_ino(root.id, dev, ino)?
                        {
                            if !baseline_by_id.contains_key(&existing.box_id)
                                && fs::symlink_metadata(rel_path_to_local_path(
                                    &root_dir,
                                    &existing.rel_path,
                                ))
                                .is_err()
                            {
                                if existing.item_type == ItemType::File
                                    && existing.item_type == l.item_type
                                {
                                    baseline_by_id
                                        .insert(existing.box_id.clone(), existing.clone());
                                    extra_source_files.push(existing);
                                } else {
                                    return self
                                        .reconcile_local_full_disk_diff_with_hooks(
                                            root, cancel, progress,
                                        )
                                        .await;
                                }
                            }
                        }
                    }
                } else if l.item_type == ItemType::File && l.size > 0 {
                    for existing in self
                        .store
                        .list_tracked_files_by_size(root.id, l.size as i64)?
                    {
                        if !baseline_by_id.contains_key(&existing.box_id)
                            && fs::symlink_metadata(rel_path_to_local_path(
                                &root_dir,
                                &existing.rel_path,
                            ))
                            .is_err()
                        {
                            let Some(ref ex_sha) = existing.sha1 else {
                                return self
                                    .reconcile_local_full_disk_diff_with_hooks(
                                        root, cancel, progress,
                                    )
                                    .await;
                            };
                            let l_sha_opt = if let Some(cached) = shared_sha1_cache.get(&l.rel_path)
                            {
                                cached.clone()
                            } else {
                                let local_path = rel_path_to_local_path(&root_dir, &l.rel_path);
                                let computed = compute_sha1_hex_async(&local_path).await.ok();
                                shared_sha1_cache.insert(l.rel_path.clone(), computed.clone());
                                computed
                            };
                            if l_sha_opt
                                .as_deref()
                                .is_some_and(|ls| ls.eq_ignore_ascii_case(ex_sha))
                            {
                                baseline_by_id.insert(existing.box_id.clone(), existing.clone());
                                extra_source_files.push(existing);
                                break;
                            }
                        }
                    }
                }
            }
        }

        let scoped_existing_rejected: Vec<RejectedUpload> =
            scoped_rejected_map.into_values().collect();
        let scoped_collision_vec: Vec<CaseCollisionWarning> =
            scoped_collisions.values().cloned().collect();
        let scoped_invalid_vec: Vec<InvalidNameWarning> =
            scoped_invalid_names.values().cloned().collect();
        let case_collisions_skipped = self.sync_scan_warnings(
            root.id,
            &scoped_existing_rejected,
            &scoped_collision_vec,
            &scoped_invalid_vec,
        )?;

        let mut baseline: Vec<TrackedItem> = baseline_by_id.into_values().collect();
        baseline.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

        // 2a. Prune 100%-unchanged tracked subfolders under `prefixes` BEFORE crawling Box API so
        //     editing a single file inside a large directory never crawls its untouched child trees.
        let mut dirty_ancestor_folders: HashSet<String> = HashSet::new();
        {
            let mark_ancestors = |rel: &str, is_folder: bool, set: &mut HashSet<String>| {
                if is_folder && !rel.is_empty() {
                    set.insert(rel.to_string());
                }
                let mut cur = rel;
                while let Some((parent, _)) = cur.rsplit_once('/') {
                    if parent.is_empty() || !set.insert(parent.to_string()) {
                        break;
                    }
                    cur = parent;
                }
            };

            let local_ref_by_rel: HashMap<&str, &LocalSnapshotEntry> = local_entries
                .iter()
                .map(|l| (l.rel_path.as_str(), l))
                .collect();
            let base_ref_by_rel: HashMap<&str, &TrackedItem> =
                baseline.iter().map(|b| (b.rel_path.as_str(), b)).collect();

            for b in &baseline {
                let is_dirty = base_ignore
                    .should_ignore_local(&b.rel_path, b.item_type == ItemType::Folder)
                    || match local_ref_by_rel.get(b.rel_path.as_str()) {
                        None => true,
                        Some(loc) => {
                            !(b.item_type == loc.item_type
                                && matches!(
                                    b.sync_state,
                                    SyncState::Synced | SyncState::ConflictPendingUser
                                )
                                && (b.item_type == ItemType::Folder
                                    || (b.size == loc.size as i64
                                        && b.local_mtime_ns == Some(loc.mtime_ns))))
                        }
                    };
                if is_dirty {
                    mark_ancestors(
                        &b.rel_path,
                        b.item_type == ItemType::Folder,
                        &mut dirty_ancestor_folders,
                    );
                }
            }
            for l in &local_entries {
                if !base_ref_by_rel.contains_key(l.rel_path.as_str()) {
                    mark_ancestors(
                        &l.rel_path,
                        l.item_type == ItemType::Folder,
                        &mut dirty_ancestor_folders,
                    );
                }
            }
            for col_rel in scoped_collisions.keys() {
                mark_ancestors(col_rel, false, &mut dirty_ancestor_folders);
            }
        }

        let mut clean_unchanged_folder_ids: HashSet<String> = HashSet::new();
        let mut clean_unchanged_folder_rels_raw: Vec<String> = Vec::new();
        for b in &baseline {
            if b.item_type == ItemType::Folder && !dirty_ancestor_folders.contains(&b.rel_path) {
                clean_unchanged_folder_ids.insert(b.box_id.clone());
                clean_unchanged_folder_rels_raw.push(b.rel_path.clone());
            }
        }
        let clean_unchanged_prefixes: Vec<String> =
            coalesce_rel_prefixes(&clean_unchanged_folder_rels_raw).unwrap_or_default();
        if !clean_unchanged_prefixes.is_empty() {
            baseline
                .retain(|b| !is_equal_or_under_any_prefix(&b.rel_path, &clean_unchanged_prefixes));
            local_entries
                .retain(|l| !is_equal_or_under_any_prefix(&l.rel_path, &clean_unchanged_prefixes));
        }
        let clean_unchanged_prefix_set: HashSet<String> =
            clean_unchanged_folder_rels_raw.into_iter().collect();

        // 2b. Pre-detect vanished -> new folder subtree moves before querying Box API so renaming
        //     or moving a folder with M subfolders + N files executes 0 subfolder crawls.
        let (pre_folder_moves, baseline, local_entries, shared_sha1_cache) = self
            .detect_folder_moves_blocking(
                &root_dir,
                &base_ignore,
                trust_inodes,
                baseline,
                local_entries,
                shared_sha1_cache,
                cancel,
            )
            .await?;
        let mut pre_moved_box_ids: HashSet<String> = HashSet::new();
        let mut pre_moved_local_rels: HashSet<String> = HashSet::new();
        let mut pre_moved_from_prefixes: Vec<String> = Vec::new();
        for mv in &pre_folder_moves {
            pre_moved_box_ids.insert(mv.folder_box_id.clone());
            pre_moved_local_rels.insert(mv.to_rel_path.clone());
            pre_moved_from_prefixes.push(mv.from_rel_path.clone());
            for (child_box_id, child_local_rel) in &mv.matched_descendants {
                pre_moved_box_ids.insert(child_box_id.clone());
                pre_moved_local_rels.insert(child_local_rel.clone());
            }
        }

        // 3. Fetch remote Box metadata ONLY for the dirty prefixes (never listing siblings or
        //    clean unchanged child folder subtrees).
        let mut remote_by_id: HashMap<String, RemoteSnapshotEntry> = HashMap::new();
        let mut parent_listing_cache: HashMap<String, Vec<BoxEntry>> = HashMap::new();

        if !pre_moved_box_ids.is_empty() {
            for b in &baseline {
                if pre_moved_box_ids.contains(&b.box_id) {
                    remote_by_id.insert(b.box_id.clone(), remote_snapshot_from_tracked(b));
                }
            }
            // If any tracked item under a moved folder was NOT matched (e.g. deleted before/after
            // the folder rename), verify just that unmatched item individually.
            for b in &baseline {
                if !pre_moved_box_ids.contains(&b.box_id)
                    && is_equal_or_under_any_prefix(&b.rel_path, &pre_moved_from_prefixes)
                {
                    check_cancelled(cancel)?;
                    match b.item_type {
                        ItemType::File => {
                            if let Ok(entry) =
                                await_cancellable_api(cancel, self.client.get_file_info(&b.box_id))
                                    .await
                            {
                                if entry.item_status.as_deref().is_none_or(|s| s == "active") {
                                    remote_by_id.insert(
                                        entry.id.clone(),
                                        remote_snapshot_from_entry(
                                            &entry,
                                            &b.rel_path,
                                            entry.size.unwrap_or(0),
                                            entry.sha1.clone(),
                                        ),
                                    );
                                }
                            }
                        }
                        ItemType::Folder => {
                            if let Ok(entry) = await_cancellable_api(
                                cancel,
                                self.client.get_folder_info(&b.box_id),
                            )
                            .await
                            {
                                if entry.item_status.as_deref().is_none_or(|s| s == "active") {
                                    remote_by_id.insert(
                                        entry.id.clone(),
                                        RemoteSnapshotEntry {
                                            box_id: entry.id,
                                            parent_box_id: entry
                                                .parent
                                                .as_ref()
                                                .map(|p| p.id.clone())
                                                .or_else(|| b.parent_box_id.clone()),
                                            rel_path: b.rel_path.clone(),
                                            name: entry.name,
                                            item_type: ItemType::Folder,
                                            size: 0,
                                            sha1: None,
                                            etag: entry.etag,
                                            modified_at: entry.modified_at,
                                            content_modified_at: entry.content_modified_at,
                                        },
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        for extra_file in &extra_source_files {
            if remote_by_id.contains_key(&extra_file.box_id) {
                continue;
            }
            check_cancelled(cancel)?;
            match await_cancellable_api(cancel, self.client.get_file_info(&extra_file.box_id)).await
            {
                Ok(entry) => {
                    if entry.item_status.as_deref().is_none_or(|s| s == "active") {
                        remote_by_id.insert(
                            entry.id.clone(),
                            remote_snapshot_from_entry(
                                &entry,
                                &extra_file.rel_path,
                                entry.size.unwrap_or(0),
                                entry.sha1.clone(),
                            ),
                        );
                    }
                }
                Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {}
                Err(err) => return Err(err),
            }
        }

        for pfx in &prefixes {
            check_cancelled(cancel)?;
            if pre_moved_local_rels.contains(pfx) || clean_unchanged_prefix_set.contains(pfx) {
                continue;
            }
            let pfx_ignore = ignore_for_rel_prefix(&root_dir, pfx, &base_ignore);
            if let Some(tracked) = self.store.get_tracked_item_by_rel_path(root.id, pfx)? {
                if pre_moved_box_ids.contains(&tracked.box_id)
                    || clean_unchanged_folder_ids.contains(&tracked.box_id)
                {
                    continue;
                }
                if pfx_ignore.is_box_id_excluded(&tracked.box_id)
                    || pfx_ignore.should_ignore_local_with_disk_root(
                        &root_dir,
                        pfx,
                        tracked.item_type == ItemType::Folder,
                    )
                {
                    // Newly ignored item at `pfx`: omit from `remote_by_id` so 3-way reconciliation
                    // emits `UntrackItem` rather than `DeleteRemote`.
                    continue;
                }
                match tracked.item_type {
                    ItemType::Folder => {
                        let children = match fetch_remote_subtrees_concurrent_with_local_boxignores(
                            &self.client,
                            vec![(tracked.box_id.clone(), pfx.clone())],
                            &pfx_ignore,
                            Some(&root_dir),
                            DEFAULT_REMOTE_CRAWL_CONCURRENCY,
                            cancel,
                            |entry, child_rel| {
                                !(clean_unchanged_folder_ids.contains(&entry.id)
                                    && is_equal_or_under_any_prefix(
                                        child_rel,
                                        &clean_unchanged_prefixes,
                                    ))
                            },
                            |_| {},
                        )
                        .await
                        {
                            Ok(c) => c,
                            Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {
                                return self
                                    .reconcile_and_sync_root_with_hooks(
                                        root, true, cancel, progress,
                                    )
                                    .await;
                            }
                            Err(err) => return Err(err),
                        };
                        // If a locally-unchanged pruned subfolder (`clean_unchanged_folder_ids`)
                        // appeared at a renamed/relocated path on Box inside `children`, fall back
                        // to full root reconciliation so `LocalMoveRename` executes cleanly without
                        // downloading a duplicate copy!
                        if children
                            .iter()
                            .any(|c| clean_unchanged_folder_ids.contains(&c.box_id))
                        {
                            return self
                                .reconcile_and_sync_root_with_hooks(root, true, cancel, progress)
                                .await;
                        }
                        remote_by_id.insert(
                            tracked.box_id.clone(),
                            RemoteSnapshotEntry {
                                box_id: tracked.box_id.clone(),
                                parent_box_id: tracked.parent_box_id.clone(),
                                rel_path: tracked.rel_path.clone(),
                                name: tracked.name.clone(),
                                item_type: ItemType::Folder,
                                size: 0,
                                sha1: None,
                                etag: tracked.etag.clone(),
                                modified_at: tracked.remote_modified_at.clone(),
                                content_modified_at: tracked.remote_modified_at.clone(),
                            },
                        );
                        for child in children {
                            remote_by_id.insert(child.box_id.clone(), child);
                        }
                    }
                    ItemType::File => {
                        match await_cancellable_api(
                            cancel,
                            self.client.get_file_info(&tracked.box_id),
                        )
                        .await
                        {
                            Ok(entry) => {
                                let is_active =
                                    entry.item_status.as_deref().is_none_or(|s| s == "active");
                                if is_active {
                                    let expected_box_name =
                                        tracked.remote_name.as_deref().unwrap_or(&tracked.name);
                                    let same_name = entry.name == expected_box_name;
                                    let same_parent = match (
                                        entry.parent.as_ref().map(|p| p.id.as_str()),
                                        tracked.parent_box_id.as_deref(),
                                    ) {
                                        (Some(ep), Some(tp)) => ep == tp,
                                        _ => true,
                                    };
                                    if !same_name || !same_parent {
                                        return self
                                            .reconcile_and_sync_root_with_hooks(
                                                root, true, cancel, progress,
                                            )
                                            .await;
                                    }
                                    remote_by_id.insert(
                                        entry.id.clone(),
                                        remote_snapshot_from_entry(
                                            &entry,
                                            pfx,
                                            entry.size.unwrap_or(0),
                                            entry.sha1.clone(),
                                        ),
                                    );
                                }
                            }
                            Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {}
                            Err(err) => return Err(err),
                        }
                    }
                }
            } else {
                // Brand-new local file or folder at `pfx` (not yet tracked in SQLite).
                let (parent_rel, base_name) = match pfx.rsplit_once('/') {
                    Some((p, n)) => (p, n),
                    None => ("", pfx.as_str()),
                };
                let parent_box_id = if parent_rel.is_empty() {
                    root.box_folder_id.clone()
                } else if let Some(parent_tracked) = self
                    .store
                    .get_tracked_item_by_rel_path(root.id, parent_rel)?
                    .filter(|t| t.item_type == ItemType::Folder)
                {
                    parent_tracked.box_id
                } else {
                    // Ancestor folder itself is untracked locally; fall back to local-first diff
                    // so parents are created cleanly without crawling untouched Box folders.
                    return self
                        .reconcile_local_full_disk_diff_with_hooks(root, cancel, progress)
                        .await;
                };

                if !parent_listing_cache.contains_key(&parent_box_id) {
                    let entries = await_cancellable_api(
                        cancel,
                        self.client.list_all_folder_items(&parent_box_id),
                    )
                    .await?;
                    parent_listing_cache.insert(parent_box_id.clone(), entries);
                }
                if let Some(matched) = parent_listing_cache
                    .get(&parent_box_id)
                    .and_then(|list| {
                        list.iter().find(|e| {
                            e.name == base_name
                                && e.item_status.as_deref().is_none_or(|s| s == "active")
                        })
                    })
                    .cloned()
                {
                    if !pfx_ignore.should_ignore_remote(
                        &matched.id,
                        &matched.item_type,
                        pfx,
                        &matched.name,
                    ) {
                        match matched.item_type.as_str() {
                            "file" => {
                                remote_by_id.insert(
                                    matched.id.clone(),
                                    remote_snapshot_from_entry(
                                        &matched,
                                        pfx,
                                        matched.size.unwrap_or(0),
                                        matched.sha1.clone(),
                                    ),
                                );
                            }
                            "folder" => {
                                let matched_id = matched.id.clone();
                                remote_by_id.insert(
                                    matched.id.clone(),
                                    RemoteSnapshotEntry {
                                        box_id: matched.id,
                                        parent_box_id: matched
                                            .parent
                                            .as_ref()
                                            .map(|p| p.id.clone())
                                            .or(Some(parent_box_id)),
                                        rel_path: pfx.clone(),
                                        name: matched.name,
                                        item_type: ItemType::Folder,
                                        size: 0,
                                        sha1: None,
                                        etag: matched.etag,
                                        modified_at: matched.modified_at,
                                        content_modified_at: matched.content_modified_at,
                                    },
                                );
                                let sub_entries = fetch_remote_subtrees_concurrent(
                                    &self.client,
                                    vec![(matched_id, pfx.clone())],
                                    &pfx_ignore,
                                    DEFAULT_REMOTE_CRAWL_CONCURRENCY,
                                    cancel,
                                    |_| {},
                                )
                                .await?;
                                for sub in sub_entries {
                                    remote_by_id.insert(sub.box_id.clone(), sub);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        check_cancelled(cancel)?;

        let mut remote_entries: Vec<RemoteSnapshotEntry> = remote_by_id.into_values().collect();
        remote_entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

        // 4. Run pure 3-way reconcile on the scoped snapshots.
        let (outcome, baseline, local_entries_opt, _remote_entries) = self
            .reconcile_three_way_blocking(
                root.id,
                &root_dir,
                trust_inodes,
                baseline,
                Some(local_entries),
                remote_entries,
                shared_sha1_cache,
                cancel,
            )
            .await?;
        let local_entries = local_entries_opt.unwrap_or_default();

        match outcome {
            ReconcileOutcome::CircuitBreakerTripped {
                sync_root_id: _,
                detected_file_deletes,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            } => Ok(self.record_circuit_breaker(
                root,
                detected_file_deletes,
                0,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            )),
            ReconcileOutcome::Planned { actions } => {
                // Cross-folder move guard (direction 2): before emitting any DeleteRemote in a
                // scoped pass, check if the path still exists or its `(dev, ino)` moved anywhere
                // else inside `root_dir` (or if on a non-POSIX-inode volume like `fuseblk`/exFAT).
                // Fall back to local-first full-disk delta reconciliation instead of crawling Box!
                if should_fallback_for_scoped_deletes_async(
                    &root_dir,
                    &base_ignore,
                    &baseline,
                    &actions,
                    trust_inodes,
                )
                .await
                {
                    return self
                        .reconcile_local_full_disk_diff_with_hooks(root, cancel, progress)
                        .await;
                }
                let mut refreshed_rejected = Vec::new();
                for pfx in &prefixes {
                    refreshed_rejected
                        .extend(self.store.list_rejected_uploads_by_prefix(root.id, pfx)?);
                }
                let filtered_actions = self.filter_unchanged_rejected_actions(
                    root.id,
                    &local_entries,
                    &refreshed_rejected,
                    actions,
                )?;
                self.execute_plan_with_hooks(
                    root,
                    &root_dir,
                    trust_inodes,
                    case_collisions_skipped,
                    filtered_actions,
                    cancel,
                    progress,
                )
                .await
            }
        }
    }

    /// Reconciles ONLY a single relative file or folder subtree (`rel_path`) inside `root`
    /// against Box without listing or scanning untouched sibling folders (used when re-including
    /// an excluded file/subfolder or restoring a carved-out `OnlineOnly` subfolder locally).
    pub async fn reconcile_subtree_from_box(
        &self,
        root: &SyncRoot,
        rel_path: &str,
        scan_local: bool,
    ) -> Result<SyncRunReport, ReconcileError> {
        if root.sync_mode == SyncMode::OnlineOnly {
            return Ok(SyncRunReport::empty_completed());
        }
        if root.sync_mode == SyncMode::BackupUploadOnly {
            // Invariant: `BackupUploadOnly` roots are strictly one-way local->Box and NEVER
            // download from Box or write/delete on local disk.
            let norm = normalize_local_rel_path(rel_path);
            let pfxs = if norm.is_empty() {
                Vec::new()
            } else {
                vec![norm]
            };
            return self
                .reconcile_backup_upload_only_scoped_with_hooks(root, &pfxs, &[], false, None, None)
                .await;
        }
        let trimmed = normalize_local_rel_path(rel_path);
        if trimmed.is_empty() {
            return self.reconcile_and_sync_root(root, scan_local).await;
        }

        let root_dir = effective_sync_root_path(root).to_path_buf();
        self.verify_sync_root_marker(root, &root_dir)?;
        let trust_inodes = self.root_supports_posix_inodes(&root_dir);

        // Untrack newly-ignored baseline items under `trimmed` first so `LowFreqClone`
        // (`scan_local == false`) never emits `DeleteLocal` when `.boxignore` or exclusion rules
        // exclude tracked rows, without loading untouched sibling subtrees.
        let _ = self
            .untrack_ignored_async(root.id, &root_dir, Some(&trimmed), &[])
            .await?;

        let base_ignore = self.store.load_root_ignore_filter(root.id, &root_dir)?;
        let pfx_ignore = ignore_for_rel_prefix(&root_dir, &trimmed, &base_ignore);

        // 1. Load SQLite baseline strictly under `trimmed`.
        let mut baseline_by_id: HashMap<String, TrackedItem> = HashMap::new();
        let mut known_tracked_rels: HashSet<String> = HashSet::new();
        for item in self.store.list_tracked_items_by_prefix(root.id, &trimmed)? {
            known_tracked_rels.insert(item.rel_path.clone());
            baseline_by_id.insert(item.box_id.clone(), item);
        }

        let (parent_rel, base_name) = match trimmed.rsplit_once('/') {
            Some((p, n)) => (p, n),
            None => ("", trimmed.as_str()),
        };
        if let Some(pid) = if parent_rel.is_empty() {
            Some(root.box_folder_id.clone())
        } else {
            self.store
                .get_tracked_item_by_rel_path(root.id, parent_rel)?
                .map(|t| t.box_id)
        } {
            for sib in self
                .store
                .list_direct_tracked_children(root.id, &pid, parent_rel)?
            {
                known_tracked_rels.insert(sib.rel_path);
            }
        }

        // 2. Optionally scan local disk strictly under `trimmed`.
        let (local_opt, case_collisions_skipped, unreadable_prefixes) = if scan_local {
            let root_dir_scan = root_dir.clone();
            let trimmed_scan = trimmed.clone();
            let base_ignore_scan = base_ignore.clone();
            let known_tracked_scan = known_tracked_rels.clone();
            let scan_out = tokio::task::spawn_blocking(move || {
                scan_local_subtree_checked(
                    &root_dir_scan,
                    &trimmed_scan,
                    &base_ignore_scan,
                    Some(&known_tracked_scan),
                    trust_inodes,
                )
            })
            .await
            .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))??;
            if !scan_out.unreadable_prefixes.is_empty() {
                log_unreadable_scan_prefixes(&self.store, root.id, &scan_out.unreadable_prefixes);
            }
            let existing_rejected = self
                .store
                .list_rejected_uploads_by_prefix(root.id, &trimmed)?;
            let skipped = self.sync_scan_warnings(
                root.id,
                &existing_rejected,
                &scan_out.case_collisions,
                &scan_out.invalid_names,
            )?;
            let mut entries = scan_out.entries;
            entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
            (Some(entries), skipped, scan_out.unreadable_prefixes)
        } else {
            (None, 0, Vec::new())
        };

        // 3. Resolve parent folder ID along `parent_rel` (listing only untracked ancestors, never siblings).
        let mut remote_by_id: HashMap<String, RemoteSnapshotEntry> = HashMap::new();
        let mut cur_parent_id = root.box_folder_id.clone();
        let mut cur_rel = String::new();
        let mut parent_found = true;

        if !parent_rel.is_empty() {
            for seg in parent_rel.split('/').filter(|s| !s.is_empty()) {
                let next_rel = if cur_rel.is_empty() {
                    seg.to_string()
                } else {
                    format!("{cur_rel}/{seg}")
                };
                if let Some(tracked_anc) = self
                    .store
                    .get_tracked_item_by_rel_path(root.id, &next_rel)?
                {
                    if tracked_anc.item_type != ItemType::Folder {
                        parent_found = false;
                        break;
                    }
                    cur_parent_id = tracked_anc.box_id;
                    cur_rel = next_rel;
                    continue;
                }

                let entries = match self.client.list_all_folder_items(&cur_parent_id).await {
                    Ok(list) => list,
                    Err(BoxApiError::NotFound(_)) => {
                        parent_found = false;
                        break;
                    }
                    Err(err) => return Err(ReconcileError::Api(err)),
                };
                let Some(anc_entry) = entries.into_iter().find(|e| {
                    e.item_type == "folder"
                        && e.name == seg
                        && e.item_status.as_deref().is_none_or(|s| s == "active")
                }) else {
                    parent_found = false;
                    break;
                };
                let anc_id = anc_entry.id.clone();
                remote_by_id.insert(
                    anc_id.clone(),
                    RemoteSnapshotEntry {
                        box_id: anc_entry.id,
                        parent_box_id: anc_entry
                            .parent
                            .as_ref()
                            .map(|p| p.id.clone())
                            .or_else(|| Some(cur_parent_id.clone())),
                        rel_path: next_rel.clone(),
                        name: anc_entry.name,
                        item_type: ItemType::Folder,
                        size: 0,
                        sha1: None,
                        etag: anc_entry.etag,
                        modified_at: anc_entry.modified_at,
                        content_modified_at: anc_entry.content_modified_at,
                    },
                );
                cur_parent_id = anc_id;
                cur_rel = next_rel;
            }
        }

        // 4. Fetch remote Box metadata strictly for `trimmed` (1 listing on parent + subtree if folder).
        if parent_found {
            let parent_items = match self.client.list_all_folder_items(&cur_parent_id).await {
                Ok(list) => list,
                Err(BoxApiError::NotFound(_)) => Vec::new(),
                Err(err) => return Err(ReconcileError::Api(err)),
            };
            if let Some(matched) = parent_items.into_iter().find(|e| {
                e.name == base_name && e.item_status.as_deref().is_none_or(|s| s == "active")
            }) {
                if !pfx_ignore.should_ignore_remote(
                    &matched.id,
                    &matched.item_type,
                    &trimmed,
                    &matched.name,
                ) {
                    match matched.item_type.as_str() {
                        "file" => {
                            remote_by_id.insert(
                                matched.id.clone(),
                                remote_snapshot_from_entry(
                                    &matched,
                                    &trimmed,
                                    matched.size.unwrap_or(0),
                                    matched.sha1.clone(),
                                ),
                            );
                        }
                        "folder" => {
                            let matched_id = matched.id.clone();
                            remote_by_id.insert(
                                matched_id.clone(),
                                RemoteSnapshotEntry {
                                    box_id: matched.id,
                                    parent_box_id: matched
                                        .parent
                                        .as_ref()
                                        .map(|p| p.id.clone())
                                        .or_else(|| Some(cur_parent_id.clone())),
                                    rel_path: trimmed.clone(),
                                    name: matched.name,
                                    item_type: ItemType::Folder,
                                    size: 0,
                                    sha1: None,
                                    etag: matched.etag,
                                    modified_at: matched.modified_at,
                                    content_modified_at: matched.content_modified_at,
                                },
                            );
                            let sub_entries = fetch_remote_subtree(
                                &self.client,
                                &matched_id,
                                &trimmed,
                                &pfx_ignore,
                            )
                            .await?;
                            for sub in sub_entries {
                                remote_by_id.insert(sub.box_id.clone(), sub);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        if !parent_found && local_opt.as_ref().is_some_and(|v| !v.is_empty()) {
            // Local files exist under an untracked parent folder missing on Box; let full-root
            // reconciliation create ancestor folders cleanly before uploading.
            return self.reconcile_and_sync_root(root, scan_local).await;
        }

        let mut baseline: Vec<TrackedItem> = baseline_by_id.into_values().collect();
        baseline.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        let mut remote_entries: Vec<RemoteSnapshotEntry> = remote_by_id.into_values().collect();
        remote_entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        if !unreadable_prefixes.is_empty() {
            baseline.retain(|b| !is_equal_or_under_any_prefix(&b.rel_path, &unreadable_prefixes));
            remote_entries
                .retain(|r| !is_equal_or_under_any_prefix(&r.rel_path, &unreadable_prefixes));
        }

        if baseline.is_empty()
            && remote_entries.is_empty()
            && local_opt.as_ref().is_none_or(Vec::is_empty)
        {
            return Ok(SyncRunReport::empty_completed());
        }

        // 5. Reconcile & execute strictly for this subtree.
        let (outcome, _baseline, local_opt, _remote_entries) = self
            .reconcile_three_way_blocking(
                root.id,
                &root_dir,
                trust_inodes,
                baseline,
                local_opt,
                remote_entries,
                HashMap::new(),
                None,
            )
            .await?;

        match outcome {
            ReconcileOutcome::CircuitBreakerTripped {
                sync_root_id: _,
                detected_file_deletes,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            } => Ok(self.record_circuit_breaker(
                root,
                detected_file_deletes,
                0,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            )),
            ReconcileOutcome::Planned { actions } => {
                let filtered_actions = if let Some(ref local_entries) = local_opt {
                    let scoped_rej = self
                        .store
                        .list_rejected_uploads_by_prefix(root.id, &trimmed)?;
                    self.filter_unchanged_rejected_actions(
                        root.id,
                        local_entries,
                        &scoped_rej,
                        actions,
                    )?
                } else {
                    actions
                };
                self.execute_plan(
                    root,
                    &root_dir,
                    trust_inodes,
                    case_collisions_skipped,
                    filtered_actions,
                )
                .await
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_circuit_breaker(
        &self,
        root: &SyncRoot,
        detected_file_deletes: usize,
        already_deleted_before_trip: usize,
        total_bytes: u64,
        limit: usize,
        topmost_missing_prefixes: Vec<String>,
        folder_summaries: Vec<CircuitBreakerFolderSummary>,
        sample_paths: Vec<String>,
    ) -> SyncRunReport {
        let report = CircuitBreakerReport {
            sync_root_id: root.id,
            root_name: root.name.clone(),
            local_root_path: effective_sync_root_path(root).display().to_string(),
            detected_file_deletes,
            already_deleted_before_trip,
            total_bytes,
            limit,
            tripped_at: format_utc(Utc::now()),
            topmost_missing_prefixes,
            folder_summaries,
            sample_paths: sample_paths.clone(),
        };
        let _ = save_circuit_breaker_report(&self.store, &report);
        let _ = self.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Error,
            category: "circuit_breaker".to_string(),
            sync_root_id: Some(root.id),
            box_id: None,
            rel_path: sample_paths.first().cloned(),
            message: format!(
                "Mass local deletion circuit breaker tripped: {detected_file_deletes} file deletes > limit {limit}"
            ),
            details_json: serde_json::to_string(&report).ok(),
        });
        SyncRunReport::CircuitBreakerTripped {
            sync_root_id: root.id,
            detected_file_deletes,
            limit,
            sample_paths,
        }
    }
}

pub(super) fn is_equal_or_under_any_prefix(rel_path: &str, prefixes: &[String]) -> bool {
    prefixes
        .iter()
        .any(|pfx| rel_path == pfx || is_strict_descendant_of(rel_path, pfx))
}

pub(super) fn is_strict_descendant_of(rel_path: &str, prefix: &str) -> bool {
    rel_path
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Platform-aware relative-path normalizer for internal reconciler path-splitting helpers:
/// on Unix/Linux preserves literal backslashes (`\`) inside filenames by splitting strictly on
/// `'/'`; on Windows normalizes both `'/'` and `'\\'`.
#[inline]
pub(super) fn normalize_local_rel_path(raw: &str) -> String {
    #[cfg(not(windows))]
    {
        crate::platform::normalize_posix_rel_path(raw)
    }
    #[cfg(windows)]
    {
        normalize_rel_path(raw)
    }
}

pub(super) fn parent_rel_of(rel_path: &str) -> &str {
    let norm = rel_path.trim_matches('/');
    match norm.rsplit_once('/') {
        Some((parent, _)) => parent,
        None => "",
    }
}

pub(super) fn coalesce_rel_prefixes(prefixes: &[String]) -> Option<Vec<String>> {
    if prefixes.is_empty() {
        return None;
    }
    let mut cleaned = Vec::with_capacity(prefixes.len());
    for raw in prefixes {
        let norm = normalize_local_rel_path(raw);
        if norm.is_empty() {
            return None;
        }
        cleaned.push(norm);
    }
    cleaned.sort();
    cleaned.dedup();
    // Because `cleaned` is lexicographically sorted, every `/`-delimited ancestor prefix `p` of
    // `cand` strictly precedes `cand` (`p < cand`). Checking ancestor prefixes in a `HashSet`
    // runs in O(N * depth) instead of O(N * M), avoiding multi-minute stalls when resuming
    // million-file trees with tens of thousands of topmost untracked children.
    let mut out_set: HashSet<String> = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    for cand in cleaned {
        let mut covered = out_set.contains(cand.as_str());
        if !covered {
            let mut end = cand.len();
            while let Some(slash_idx) = cand[..end].rfind('/') {
                if out_set.contains(&cand[..slash_idx]) {
                    covered = true;
                    break;
                }
                end = slash_idx;
            }
        }
        if !covered {
            out_set.insert(cand.clone());
            out.push(cand);
        }
    }
    Some(out)
}

#[cfg(test)]
mod step1_chain_tests {
    use super::*;

    fn mk_baseline_file(box_id: &str, rel_path: &str, sha1: &str) -> TrackedItem {
        let name = rel_path.rsplit('/').next().unwrap_or(rel_path).to_string();
        TrackedItem {
            box_id: box_id.to_string(),
            sync_root_id: 1,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::File,
            rel_path: rel_path.to_string(),
            name,
            size: 10,
            sha1: Some(sha1.to_string()),
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(1_000_000),
            local_dev: Some(1),
            local_ino: Some(box_id.len() as i64),
            sync_state: SyncState::Synced,
            last_synced_at: None,
            updated_at: "2026-01-01T00:00:00Z".to_string(),
            remote_name: None,
        }
    }

    fn mk_remote_file(box_id: &str, rel_path: &str, sha1: &str) -> RemoteSnapshotEntry {
        let name = rel_path.rsplit('/').next().unwrap_or(rel_path).to_string();
        RemoteSnapshotEntry {
            box_id: box_id.to_string(),
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::File,
            rel_path: rel_path.to_string(),
            name,
            size: 10,
            sha1: Some(sha1.to_string()),
            etag: Some("2".to_string()),
            modified_at: None,
            content_modified_at: None,
        }
    }

    fn mk_local_file(rel_path: &str, ino: i64, sha1: &str) -> LocalSnapshotEntry {
        let name = rel_path.rsplit('/').next().unwrap_or(rel_path).to_string();
        LocalSnapshotEntry {
            rel_path: rel_path.to_string(),
            name,
            item_type: ItemType::File,
            size: 10,
            mtime_ns: 1_000_000,
            sha1: Some(sha1.to_string()),
            dev: Some(1),
            ino: Some(ino),
            remote_name: None,
        }
    }

    #[test]
    fn test_remote_rename_chain_into_occupied_local_path_defers_follower_without_collision() {
        let sha_a = "a".repeat(40);
        let sha_b = "b".repeat(40);
        let sha_c = "c".repeat(40);

        let baseline = vec![
            mk_baseline_file("1", "a.txt", &sha_a),
            mk_baseline_file("2", "b.txt", &sha_b),
        ];
        // Remote moved `b.txt -> c.txt` AND `a.txt -> b.txt`, while local also has untracked `c.txt`.
        let remote = vec![
            mk_remote_file("2", "c.txt", &sha_b),
            mk_remote_file("1", "b.txt", &sha_a),
        ];
        let local = vec![
            mk_local_file("a.txt", 1, &sha_a),
            mk_local_file("b.txt", 2, &sha_b),
            mk_local_file("c.txt", 3, &sha_c),
        ];
        let policy = ReconcilePolicy::default();
        let outcome = reconcile_three_way_with_inode_policy(
            1,
            &baseline,
            Some(&local),
            &remote,
            &policy,
            true,
            |rel| match rel {
                "a.txt" => Some(sha_a.clone()),
                "b.txt" => Some(sha_b.clone()),
                "c.txt" => Some(sha_c.clone()),
                _ => None,
            },
        );
        let ReconcileOutcome::Planned { actions } = outcome else {
            panic!("expected Planned outcome");
        };
        // Pass 1 must resolve `b.txt -> c.txt` cleanly without ALSO moving `a.txt -> b.txt`
        // into the same pass where `DeleteLocal("b.txt")` would delete it or collide in SQLite.
        assert!(
            !actions.iter().any(|a| matches!(
                a,
                SyncAction::LocalMoveRename { from_rel_path, .. } if from_rel_path == "a.txt"
            )),
            "follower move a.txt -> b.txt must defer while b.txt is still transitioning out: {actions:?}"
        );
        assert!(
            actions.iter().any(|a| matches!(
                a,
                SyncAction::ResolveSmallConflict { rel_path, .. } if rel_path == "c.txt"
            )),
            "leader b.txt -> c.txt must resolve collision at c.txt: {actions:?}"
        );
        assert!(
            actions.iter().any(|a| matches!(
                a,
                SyncAction::DeleteLocal { rel_path, .. } if rel_path == "b.txt"
            )),
            "leader b.txt -> c.txt must clean up old clean b.txt so pass 2 can cleanly move a.txt -> b.txt: {actions:?}"
        );
    }
}
