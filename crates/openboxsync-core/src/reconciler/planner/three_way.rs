use super::folder_moves::{detect_local_folder_subtree_moves, FolderMoveDetectParams};
use super::{circuit_breaker_folder_group_key, coalesce_rel_prefixes};
use crate::reconciler::*;

/// Computes a pure 3-way reconciliation plan between SQLite `baseline`, `local_entries` on disk,
/// and `remote` Box snapshot. Enforces move detection, `<500 MB` vs `>=500 MB` conflict handling,
/// and the `>50` local delete circuit breaker.
pub fn reconcile_three_way<F>(
    sync_root_id: i64,
    baseline: &[TrackedItem],
    local_entries: &[LocalSnapshotEntry],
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
        local_entries,
        remote,
        policy,
        true,
        local_sha1_lookup,
    )
}

enum SortedLocalView<'a> {
    Borrowed(&'a [LocalSnapshotEntry]),
    Indexed(Vec<&'a LocalSnapshotEntry>),
}

impl<'a> SortedLocalView<'a> {
    fn from_entries(entries: &'a [LocalSnapshotEntry]) -> Self {
        if entries.windows(2).all(|w| w[0].rel_path <= w[1].rel_path) {
            Self::Borrowed(entries)
        } else {
            let mut sorted: Vec<&'a LocalSnapshotEntry> = entries.iter().collect();
            sorted.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
            Self::Indexed(sorted)
        }
    }

    fn has_non_moved_children(
        &self,
        folder_rel: &str,
        moved_baseline_rels: &HashSet<&str>,
    ) -> bool {
        let prefix_slash = format!("{folder_rel}/");
        let prefix_upper = format!("{folder_rel}0");
        match self {
            Self::Borrowed(slice) => {
                let start = slice.partition_point(|e| e.rel_path.as_str() < prefix_slash.as_str());
                let end = start
                    + slice[start..]
                        .partition_point(|e| e.rel_path.as_str() < prefix_upper.as_str());
                slice[start..end]
                    .iter()
                    .any(|cand| !moved_baseline_rels.contains(cand.rel_path.as_str()))
            }
            Self::Indexed(vec) => {
                let start = vec.partition_point(|e| e.rel_path.as_str() < prefix_slash.as_str());
                let end = start
                    + vec[start..].partition_point(|e| e.rel_path.as_str() < prefix_upper.as_str());
                vec[start..end]
                    .iter()
                    .any(|cand| !moved_baseline_rels.contains(cand.rel_path.as_str()))
            }
        }
    }
}

struct ThreeWayPlanner<'a, F> {
    sync_root_id: i64,
    baseline: &'a [TrackedItem],
    local_entries: &'a [LocalSnapshotEntry],
    remote: &'a [RemoteSnapshotEntry],
    policy: &'a ReconcilePolicy,
    today: NaiveDate,
    trust_posix_inodes: bool,
    base_by_box_id: HashMap<&'a str, &'a TrackedItem>,
    base_by_rel: HashMap<&'a str, &'a TrackedItem>,
    remote_by_box_id: HashMap<&'a str, &'a RemoteSnapshotEntry>,
    remote_by_rel: HashMap<&'a str, &'a RemoteSnapshotEntry>,
    local_by_rel: HashMap<&'a str, &'a LocalSnapshotEntry>,
    sha1_cache: HashMap<String, Option<String>>,
    local_sha1_lookup: F,
    handled_box_ids: HashSet<&'a str>,
    handled_local_rels: HashSet<&'a str>,
    handled_remote_rels: HashSet<&'a str>,
    used_new_local: HashSet<&'a str>,
    actions: Vec<SyncAction>,
}

impl<'a, F> ThreeWayPlanner<'a, F>
where
    F: FnMut(&str) -> Option<String>,
{
    fn get_local_sha1(&mut self, l: &LocalSnapshotEntry) -> Option<String> {
        if let Some(ref s) = l.sha1 {
            return Some(s.clone());
        }
        if let Some(cached) = self.sha1_cache.get(l.rel_path.as_str()) {
            return cached.clone();
        }
        let computed = (self.local_sha1_lookup)(&l.rel_path);
        self.sha1_cache.insert(l.rel_path.clone(), computed.clone());
        computed
    }

    fn is_local_dirty(&mut self, b: &TrackedItem, l: &LocalSnapshotEntry) -> bool {
        let lookup = &mut self.local_sha1_lookup;
        let cache = &mut self.sha1_cache;
        let mut get_sha = |entry: &LocalSnapshotEntry| -> Option<String> {
            if let Some(ref s) = entry.sha1 {
                return Some(s.clone());
            }
            if let Some(cached) = cache.get(entry.rel_path.as_str()) {
                return cached.clone();
            }
            let computed = lookup(&entry.rel_path);
            cache.insert(entry.rel_path.clone(), computed.clone());
            computed
        };
        is_local_dirty(b, l, &mut get_sha)
    }

    fn emit_local_move(
        &mut self,
        b: &TrackedItem,
        l: &LocalSnapshotEntry,
        r: &RemoteSnapshotEntry,
    ) {
        let lookup = &mut self.local_sha1_lookup;
        let cache = &mut self.sha1_cache;
        let mut get_sha = |entry: &LocalSnapshotEntry| -> Option<String> {
            if let Some(ref s) = entry.sha1 {
                return Some(s.clone());
            }
            if let Some(cached) = cache.get(entry.rel_path.as_str()) {
                return cached.clone();
            }
            let computed = lookup(&entry.rel_path);
            cache.insert(entry.rel_path.clone(), computed.clone());
            computed
        };
        emit_local_move_actions(
            b,
            l,
            r,
            self.policy,
            self.today,
            &mut get_sha,
            &mut self.actions,
        );
    }

    fn push_same_path_collision(&mut self, r: &RemoteSnapshotEntry, l: &LocalSnapshotEntry) {
        if r.item_type == ItemType::Folder && l.item_type == ItemType::Folder {
            self.actions.push(SyncAction::AdoptExisting {
                remote: Box::new(r.clone()),
                local: Box::new(l.clone()),
            });
        } else if r.item_type == ItemType::File && l.item_type == ItemType::File {
            let same_content = has_same_content(r, l, &mut |l| self.get_local_sha1(l));
            if same_content {
                self.actions.push(SyncAction::AdoptExisting {
                    remote: Box::new(r.clone()),
                    local: Box::new(l.clone()),
                });
            } else {
                self.actions
                    .push(conflict_action(r, l, self.policy, self.today));
            }
        } else {
            self.actions.push(SyncAction::FlagLargeConflict {
                box_id: r.box_id.clone(),
                rel_path: l.rel_path.clone(),
                remote: Box::new(r.clone()),
                local_size: l.size,
            });
        }
    }

    /// Step 1: Detect Remote Move/Rename (same `box_id`, remote `rel_path` changed).
    fn plan_remote_moves_step1(&mut self) {
        // Precompute baseline paths that are vacating locally via a clean remote move (enabling
        // chain renames like `B -> C` + `A -> B` and swap cycles `A <-> B` to execute as clean
        // `LocalMoveRename` actions rather than spurious collisions) and all remotely moved source
        // paths (for detecting whether an old local folder duplicate still has non-moved children).
        let mut moved_baseline_rels: HashSet<&'a str> = HashSet::new();
        let mut has_conflict_pending = false;
        for b in self.baseline {
            if b.sync_state == SyncState::ConflictPendingUser {
                has_conflict_pending = true;
                continue;
            }
            let Some(r) = self.remote_by_box_id.get(b.box_id.as_str()) else {
                continue;
            };
            if r.rel_path == b.rel_path {
                continue;
            }
            moved_baseline_rels.insert(b.rel_path.as_str());
        }
        if moved_baseline_rels.is_empty() {
            if has_conflict_pending {
                for b in self.baseline {
                    if b.sync_state == SyncState::ConflictPendingUser {
                        self.handled_box_ids.insert(b.box_id.as_str());
                        self.handled_local_rels.insert(b.rel_path.as_str());
                    }
                }
            }
            return;
        }
        self.handled_box_ids.reserve(moved_baseline_rels.len());

        let mut sorted_local: Option<SortedLocalView<'a>> = None;
        let mut clean_move_edges: Vec<(&'a str, &'a str)> = Vec::new();
        for b in self.baseline {
            if b.sync_state == SyncState::ConflictPendingUser {
                continue;
            }
            let Some(&r) = self.remote_by_box_id.get(b.box_id.as_str()) else {
                continue;
            };
            if r.rel_path == b.rel_path {
                continue;
            }
            if let Some(&l_occ) = self.local_by_rel.get(b.rel_path.as_str()) {
                let folder_has_non_moved_children = b.item_type == ItemType::Folder && {
                    let view = sorted_local
                        .get_or_insert_with(|| SortedLocalView::from_entries(self.local_entries));
                    view.has_non_moved_children(&b.rel_path, &moved_baseline_rels)
                };
                if l_occ.item_type == b.item_type && !folder_has_non_moved_children {
                    clean_move_edges.push((b.rel_path.as_str(), r.rel_path.as_str()));
                }
            }
        }
        // O(V + E) fixed-point prune of `vacating_local_rels`: a clean remote move only vacates
        // its local source path in this pass if its own destination is either absent locally or
        // also vacating.
        let vacating_local_rels: HashSet<&'a str> = if clean_move_edges.is_empty() {
            HashSet::new()
        } else {
            let mut out_dests: HashMap<&'a str, Vec<&'a str>> =
                HashMap::with_capacity(clean_move_edges.len());
            let mut reverse_edges: HashMap<&'a str, Vec<&'a str>> =
                HashMap::with_capacity(clean_move_edges.len());
            for &(src, dst) in &clean_move_edges {
                out_dests.entry(src).or_default().push(dst);
                reverse_edges.entry(dst).or_default().push(src);
            }
            let mut vacating: HashSet<&'a str> = out_dests.keys().copied().collect();
            let is_vacating = |src: &'a str, vac: &HashSet<&'a str>| -> bool {
                out_dests.get(src).is_some_and(|dests| {
                    dests
                        .iter()
                        .any(|dst| !self.local_by_rel.contains_key(*dst) || vac.contains(*dst))
                })
            };
            let mut queue: VecDeque<&'a str> = VecDeque::new();
            for &src in out_dests.keys() {
                if !is_vacating(src, &vacating) {
                    vacating.remove(src);
                    queue.push_back(src);
                }
            }
            while let Some(removed) = queue.pop_front() {
                if let Some(preds) = reverse_edges.get(removed) {
                    for &pred in preds {
                        if vacating.contains(pred) && !is_vacating(pred, &vacating) {
                            vacating.remove(pred);
                            queue.push_back(pred);
                        }
                    }
                }
            }
            vacating
        };

        for b in self.baseline {
            if b.sync_state == SyncState::ConflictPendingUser {
                self.handled_box_ids.insert(b.box_id.as_str());
                self.handled_local_rels.insert(b.rel_path.as_str());
                continue;
            }
            let Some(&r) = self.remote_by_box_id.get(b.box_id.as_str()) else {
                continue;
            };
            if r.rel_path == b.rel_path {
                continue;
            }

            // Every `r.rel_path != b.rel_path` item MUST be resolved directly inside Step 1 so it
            // never falls through to Step 3 (where a missing `b.rel_path` would wrongly emit
            // `DeleteRemote` against the moved Box ID or emit conflicting Download + Upload actions).
            self.handled_box_ids.insert(b.box_id.as_str());
            self.handled_remote_rels.insert(r.rel_path.as_str());

            let l_old = self.local_by_rel.get(b.rel_path.as_str()).copied();
            let dst_vacating = vacating_local_rels.contains(r.rel_path.as_str());
            // If another Step-1 remote move is still transitioning out of `r.rel_path` (e.g., colliding
            // at its own destination or resolving a dirty local edit), defer this move until the next
            // pass so both items never collide on `r.rel_path` in SQLite or on disk.
            if !dst_vacating && moved_baseline_rels.contains(r.rel_path.as_str()) {
                if l_old.is_some() {
                    self.handled_local_rels.insert(b.rel_path.as_str());
                }
                continue;
            }
            let l_dst = if dst_vacating {
                None
            } else {
                self.local_by_rel.get(r.rel_path.as_str()).copied()
            };

            if let Some(l_dst) = l_dst {
                // Destination collision (`r.rel_path` already exists locally and is not vacating).
                self.handled_local_rels.insert(l_dst.rel_path.as_str());
                self.push_same_path_collision(r, l_dst);
                if let Some(l_old) = l_old {
                    self.reconcile_old_local_after_move_collision(
                        b,
                        l_old,
                        &moved_baseline_rels,
                        &mut sorted_local,
                    );
                }
            } else if let Some(l_old) = l_old {
                self.handled_local_rels.insert(b.rel_path.as_str());
                if l_old.item_type == b.item_type {
                    // The file follows its new name on Box first. An edit made here then goes on
                    // from there, as if the name had never changed.
                    let r_dirty = r.item_type == ItemType::File && remote_changed(b, r);
                    let l_edited = self.is_local_dirty(b, l_old)
                        && !has_same_content(r, l_old, &mut |l| self.get_local_sha1(l));
                    self.actions.push(SyncAction::LocalMoveRename {
                        box_id: b.box_id.clone(),
                        from_rel_path: b.rel_path.clone(),
                        to_rel_path: r.rel_path.clone(),
                        item_type: r.item_type,
                        remote: Box::new(r.clone()),
                        also_download: r_dirty && !l_edited,
                    });
                    if l_edited {
                        let l_moved = LocalSnapshotEntry {
                            rel_path: r.rel_path.clone(),
                            name: r.name.clone(),
                            ..l_old.clone()
                        };
                        self.actions.push(if r_dirty {
                            conflict_action(r, &l_moved, self.policy, self.today)
                        } else {
                            SyncAction::UploadFileVersion {
                                box_id: b.box_id.clone(),
                                etag: r.etag.clone(),
                                local: Box::new(l_moved),
                            }
                        });
                    }
                } else {
                    // Local item at old path was replaced with the opposite kind (File <-> Folder):
                    // honor the remote move at `r.rel_path` and upload the new local item at `b.rel_path`.
                    match r.item_type {
                        ItemType::Folder => self.actions.push(SyncAction::CreateLocalFolder {
                            remote: Box::new(r.clone()),
                        }),
                        ItemType::File => self.actions.push(SyncAction::DownloadFile {
                            remote: Box::new(r.clone()),
                        }),
                    }
                    match l_old.item_type {
                        ItemType::Folder => self.actions.push(SyncAction::CreateRemoteFolder {
                            local: Box::new(l_old.clone()),
                        }),
                        ItemType::File => self.actions.push(SyncAction::UploadNewFile {
                            local: Box::new(l_old.clone()),
                        }),
                    }
                }
            } else {
                // `b.rel_path` is missing locally AND `r.rel_path` is missing (or vacating) locally:
                // honor the remote move instead of emitting `DeleteRemote` against the moved Box item!
                if dst_vacating && r.item_type == ItemType::Folder {
                    self.actions.push(SyncAction::LocalMoveRename {
                        box_id: b.box_id.clone(),
                        from_rel_path: b.rel_path.clone(),
                        to_rel_path: r.rel_path.clone(),
                        item_type: r.item_type,
                        remote: Box::new(r.clone()),
                        also_download: false,
                    });
                } else {
                    match r.item_type {
                        ItemType::Folder => self.actions.push(SyncAction::CreateLocalFolder {
                            remote: Box::new(r.clone()),
                        }),
                        ItemType::File => self.actions.push(SyncAction::DownloadFile {
                            remote: Box::new(r.clone()),
                        }),
                    }
                }
            }
        }
    }

    fn reconcile_old_local_after_move_collision(
        &mut self,
        b: &TrackedItem,
        l_old: &'a LocalSnapshotEntry,
        moved_baseline_rels: &HashSet<&str>,
        sorted_local: &mut Option<SortedLocalView<'a>>,
    ) {
        self.handled_local_rels.insert(l_old.rel_path.as_str());
        if b.item_type == ItemType::Folder && l_old.item_type == ItemType::Folder {
            let view = sorted_local
                .get_or_insert_with(|| SortedLocalView::from_entries(self.local_entries));
            let has_remaining_local_children =
                view.has_non_moved_children(&b.rel_path, moved_baseline_rels);
            if has_remaining_local_children {
                self.actions.push(SyncAction::CreateRemoteFolder {
                    local: Box::new(l_old.clone()),
                });
            } else {
                self.actions.push(SyncAction::DeleteLocal {
                    box_id: String::new(),
                    rel_path: b.rel_path.clone(),
                    item_type: ItemType::Folder,
                });
            }
        } else if b.item_type == ItemType::File && l_old.item_type == ItemType::File {
            if self.is_local_dirty(b, l_old) {
                self.actions.push(SyncAction::UploadNewFile {
                    local: Box::new(l_old.clone()),
                });
            } else {
                self.actions.push(SyncAction::DeleteLocal {
                    box_id: String::new(),
                    rel_path: b.rel_path.clone(),
                    item_type: ItemType::File,
                });
            }
        } else {
            match l_old.item_type {
                ItemType::Folder => self.actions.push(SyncAction::CreateRemoteFolder {
                    local: Box::new(l_old.clone()),
                }),
                ItemType::File => self.actions.push(SyncAction::UploadNewFile {
                    local: Box::new(l_old.clone()),
                }),
            }
        }
    }

    /// Pass 2a-swap: Detect POSIX `(dev, ino)` in-place rename swaps (`A <-> B`, `A -> B -> C -> A`)
    /// and vacancy chains (`A -> B`, `B -> C`).
    fn detect_posix_swap_moves_step2a(&mut self) {
        if !self.trust_posix_inodes {
            return;
        }
        // Single zero-allocation pre-scan: in steady-state syncs with 0 displaced baseline items,
        // skip allocating `undisturbed_dev_ino` and `displaced_local_by_dev_ino` completely.
        let mut displaced_baseline: Vec<(usize, i64, i64)> = Vec::new();
        for (b_idx, b) in self.baseline.iter().enumerate() {
            if self.handled_box_ids.contains(b.box_id.as_str()) {
                continue;
            }
            let (Some(b_dev), Some(b_ino)) = (b.local_dev, b.local_ino) else {
                continue;
            };
            if b_ino <= 0 {
                continue;
            }
            let is_undisturbed = self.local_by_rel.get(b.rel_path.as_str()).is_some_and(|l| {
                l.dev == Some(b_dev) && l.ino == Some(b_ino) && l.item_type == b.item_type
            });
            if is_undisturbed {
                continue;
            }
            if self
                .remote_by_box_id
                .get(b.box_id.as_str())
                .is_some_and(|r| r.rel_path == b.rel_path)
            {
                displaced_baseline.push((b_idx, b_dev, b_ino));
            }
        }
        if displaced_baseline.is_empty() {
            return;
        }

        // Only track `(dev, ino)` keys that are actually displaced, then exclude any key that is
        // still undisturbed at another baseline path (preserving hardlink safety without an O(N)
        // `undisturbed_dev_ino` allocation).
        let mut candidate_dev_inos: HashSet<(i64, i64)> = displaced_baseline
            .iter()
            .map(|&(_, dev, ino)| (dev, ino))
            .collect();
        for b in self.baseline {
            if let (Some(b_dev), Some(b_ino)) = (b.local_dev, b.local_ino) {
                if b_ino > 0
                    && candidate_dev_inos.contains(&(b_dev, b_ino))
                    && self.local_by_rel.get(b.rel_path.as_str()).is_some_and(|l| {
                        l.dev == Some(b_dev) && l.ino == Some(b_ino) && l.item_type == b.item_type
                    })
                {
                    candidate_dev_inos.remove(&(b_dev, b_ino));
                    if candidate_dev_inos.is_empty() {
                        return;
                    }
                }
            }
        }

        let mut displaced_local_by_dev_ino: HashMap<(i64, i64), Vec<&'a LocalSnapshotEntry>> =
            HashMap::with_capacity(candidate_dev_inos.len());
        for l in self.local_entries {
            if self.handled_local_rels.contains(l.rel_path.as_str()) {
                continue;
            }
            let (Some(l_dev), Some(l_ino)) = (l.dev, l.ino) else {
                continue;
            };
            if l_ino <= 0 || !candidate_dev_inos.contains(&(l_dev, l_ino)) {
                continue;
            }
            displaced_local_by_dev_ino
                .entry((l_dev, l_ino))
                .or_default()
                .push(l);
        }
        if displaced_local_by_dev_ino.is_empty() {
            return;
        }

        let mut candidate_moves: HashMap<usize, &'a LocalSnapshotEntry> = HashMap::new();
        let mut claimed_targets: HashSet<&'a str> = HashSet::new();
        for (b_idx, b_dev, b_ino) in displaced_baseline {
            if !candidate_dev_inos.contains(&(b_dev, b_ino)) {
                continue;
            }
            let b = &self.baseline[b_idx];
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
            if matching.next().is_some() {
                continue;
            }
            // Guard against POSIX inode reuse after atomic-save replacement (`write tmp; rename
            // tmp A` frees `A`'s old inode, and filesystems such as ext4 immediately assign that
            // inode to an unrelated new file `B`). When `A` still holds a file locally and `B` is
            // a brand-new path (not a swap/chain target), only treat `A -> B` as a move if `B`
            // still matches `A`'s baseline content/metadata.
            let is_atomic_save_inode_reuse = b.item_type == ItemType::File
                && !self.base_by_rel.contains_key(target.rel_path.as_str())
                && !self.remote_by_rel.contains_key(target.rel_path.as_str())
                && self
                    .local_by_rel
                    .get(b.rel_path.as_str())
                    .is_some_and(|l_here| l_here.item_type == ItemType::File)
                && self.is_local_dirty(b, target);
            if is_atomic_save_inode_reuse || !claimed_targets.insert(target.rel_path.as_str()) {
                continue;
            }
            candidate_moves.insert(b_idx, target);
        }

        if candidate_moves.is_empty() {
            return;
        }
        let base_idx_by_box_id: HashMap<&str, usize> = self
            .baseline
            .iter()
            .enumerate()
            .map(|(i, b)| (b.box_id.as_str(), i))
            .collect();
        let mut remote_occupants_lower: HashMap<String, Vec<Option<usize>>> = HashMap::new();
        for r in self.remote {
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

        let mut overlapping: Vec<(usize, &'a LocalSnapshotEntry)> = candidate_moves
            .into_iter()
            .filter(|&(b_idx, l_dst)| {
                let b = &self.baseline[b_idx];
                self.local_by_rel.contains_key(b.rel_path.as_str())
                    || self.base_by_rel.contains_key(l_dst.rel_path.as_str())
                    || self.remote_by_rel.contains_key(l_dst.rel_path.as_str())
            })
            .collect();
        overlapping.sort_by(|(a_idx, _), (b_idx, _)| {
            let a = &self.baseline[*a_idx];
            let b = &self.baseline[*b_idx];
            path_depth(&a.rel_path)
                .cmp(&path_depth(&b.rel_path))
                .then_with(|| a.rel_path.cmp(&b.rel_path))
        });
        for (b_idx, l) in overlapping {
            let b = &self.baseline[b_idx];
            let r = self.remote_by_box_id[b.box_id.as_str()];
            self.emit_local_move(b, l, r);
            self.handled_box_ids.insert(b.box_id.as_str());
            self.handled_local_rels.insert(l.rel_path.as_str());
            self.handled_remote_rels.insert(b.rel_path.as_str());
            self.used_new_local.insert(l.rel_path.as_str());
        }
    }

    /// Steps 2a-folders, 2a (inode), and 2b (size + SHA-1) local move/rename detection.
    fn detect_local_moves_step2(&mut self) {
        self.detect_posix_swap_moves_step2a();

        let missing_baseline: Vec<&'a TrackedItem> = self
            .baseline
            .iter()
            .filter(|b| {
                !self.handled_box_ids.contains(b.box_id.as_str())
                    && !self.local_by_rel.contains_key(b.rel_path.as_str())
                    && self
                        .remote_by_box_id
                        .get(b.box_id.as_str())
                        .is_some_and(|r| r.rel_path == b.rel_path)
            })
            .collect();
        if missing_baseline.is_empty() {
            return;
        }

        let new_local_candidates: Vec<&'a LocalSnapshotEntry> = self
            .local_entries
            .iter()
            .filter(|l| {
                !self.handled_local_rels.contains(l.rel_path.as_str())
                    && !self.base_by_rel.contains_key(l.rel_path.as_str())
                    && !self.remote_by_rel.contains_key(l.rel_path.as_str())
            })
            .collect();
        if new_local_candidates.is_empty() {
            return;
        }

        // Pass 2a-folders: Folder subtree move/rename match (skipped when either side has 0 folder candidates).
        let has_missing_folder = missing_baseline.iter().any(|b| {
            b.item_type == ItemType::Folder && b.sync_state != SyncState::ConflictPendingUser
        });
        let has_new_folder = new_local_candidates
            .iter()
            .any(|l| l.item_type == ItemType::Folder);
        let detected_folder_moves = if has_missing_folder && has_new_folder {
            let lookup = &mut self.local_sha1_lookup;
            let cache = &mut self.sha1_cache;
            let mut get_sha = |l: &LocalSnapshotEntry| -> Option<String> {
                if let Some(ref s) = l.sha1 {
                    return Some(s.clone());
                }
                if let Some(cached) = cache.get(l.rel_path.as_str()) {
                    return cached.clone();
                }
                let computed = lookup(&l.rel_path);
                cache.insert(l.rel_path.clone(), computed.clone());
                computed
            };
            detect_local_folder_subtree_moves(
                FolderMoveDetectParams {
                    baseline: self.baseline,
                    local_entries: self.local_entries,
                    already_handled_box_ids: &self.handled_box_ids,
                    already_used_local_rels: &self.used_new_local,
                    trust_posix_inodes: self.trust_posix_inodes,
                },
                |b| {
                    self.remote_by_box_id
                        .get(b.box_id.as_str())
                        .is_some_and(|r| r.rel_path == b.rel_path)
                },
                |l| {
                    !self.handled_local_rels.contains(l.rel_path.as_str())
                        && !self.remote_by_rel.contains_key(l.rel_path.as_str())
                },
                &mut get_sha,
            )
        } else {
            Vec::new()
        };
        if !detected_folder_moves.is_empty() {
            for mv in detected_folder_moves {
                let (Some(&b_folder), Some(&l_folder), Some(&r_folder)) = (
                    self.base_by_box_id.get(mv.folder_box_id.as_str()),
                    self.local_by_rel.get(mv.to_rel_path.as_str()),
                    self.remote_by_box_id.get(mv.folder_box_id.as_str()),
                ) else {
                    continue;
                };
                self.emit_local_move(b_folder, l_folder, r_folder);
                self.handled_box_ids.insert(b_folder.box_id.as_str());
                self.handled_local_rels.insert(l_folder.rel_path.as_str());
                self.handled_remote_rels.insert(b_folder.rel_path.as_str());
                self.used_new_local.insert(l_folder.rel_path.as_str());

                for (child_box_id, child_local_rel) in mv.matched_descendants {
                    let (Some(&b_child), Some(&l_child), Some(&r_child)) = (
                        self.base_by_box_id.get(child_box_id.as_str()),
                        self.local_by_rel.get(child_local_rel.as_str()),
                        self.remote_by_box_id.get(child_box_id.as_str()),
                    ) else {
                        continue;
                    };
                    if self.handled_box_ids.contains(b_child.box_id.as_str())
                        || self.used_new_local.contains(l_child.rel_path.as_str())
                    {
                        continue;
                    }
                    self.emit_local_move(b_child, l_child, r_child);
                    self.handled_box_ids.insert(b_child.box_id.as_str());
                    self.handled_local_rels.insert(l_child.rel_path.as_str());
                    self.handled_remote_rels.insert(b_child.rel_path.as_str());
                    self.used_new_local.insert(l_child.rel_path.as_str());
                }
            }
        }

        // Pass 2a: Exact (local_dev, local_ino) match.
        if self.trust_posix_inodes {
            let mut new_local_by_dev_ino: HashMap<(i64, i64), Vec<&'a LocalSnapshotEntry>> =
                HashMap::new();
            for &cand in &new_local_candidates {
                if self.used_new_local.contains(cand.rel_path.as_str()) {
                    continue;
                }
                if let (Some(c_dev), Some(c_ino)) = (cand.dev, cand.ino) {
                    if c_ino > 0 {
                        new_local_by_dev_ino
                            .entry((c_dev, c_ino))
                            .or_default()
                            .push(cand);
                    }
                }
            }
            if !new_local_by_dev_ino.is_empty() {
                for b in &missing_baseline {
                    if self.handled_box_ids.contains(b.box_id.as_str()) {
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
                        !self.used_new_local.contains(cand.rel_path.as_str())
                            && cand.item_type == b.item_type
                    }) {
                        let r = self.remote_by_box_id[b.box_id.as_str()];
                        self.emit_local_move(b, l, r);
                        self.handled_box_ids.insert(b.box_id.as_str());
                        self.handled_local_rels.insert(l.rel_path.as_str());
                        self.handled_remote_rels.insert(b.rel_path.as_str());
                        self.used_new_local.insert(l.rel_path.as_str());
                    }
                }
            }
        }

        // Pass 2b: Fallback (size, sha1) match for non-empty files whose inode changed.
        let has_remaining_file_missing = missing_baseline.iter().any(|b| {
            !self.handled_box_ids.contains(b.box_id.as_str())
                && b.item_type == ItemType::File
                && b.size > 0
                && b.sha1.is_some()
        });
        if !has_remaining_file_missing {
            return;
        }
        let mut new_local_files_by_size: HashMap<i64, Vec<&'a LocalSnapshotEntry>> = HashMap::new();
        for &cand in &new_local_candidates {
            if cand.item_type == ItemType::File
                && cand.size > 0
                && !self.used_new_local.contains(cand.rel_path.as_str())
            {
                new_local_files_by_size
                    .entry(cand.size as i64)
                    .or_default()
                    .push(cand);
            }
        }
        if new_local_files_by_size.is_empty() {
            return;
        }
        for b in &missing_baseline {
            if self.handled_box_ids.contains(b.box_id.as_str())
                || b.item_type != ItemType::File
                || b.size <= 0
            {
                continue;
            }
            let Some(ref b_sha1) = b.sha1 else {
                continue;
            };
            let Some(size_bucket) = new_local_files_by_size.get(&b.size) else {
                continue;
            };
            let matched_local = size_bucket.iter().copied().find(|cand| {
                !self.used_new_local.contains(cand.rel_path.as_str())
                    && self
                        .get_local_sha1(cand)
                        .as_deref()
                        .is_some_and(|s| s.eq_ignore_ascii_case(b_sha1))
            });
            if let Some(l) = matched_local {
                let r = self.remote_by_box_id[b.box_id.as_str()];
                self.emit_local_move(b, l, r);
                self.handled_box_ids.insert(b.box_id.as_str());
                self.handled_local_rels.insert(l.rel_path.as_str());
                self.handled_remote_rels.insert(b.rel_path.as_str());
                self.used_new_local.insert(l.rel_path.as_str());
            }
        }
    }

    /// Step 3: Reconcile remaining baseline entries.
    fn reconcile_remaining_baseline_step3(&mut self) {
        for b in self.baseline {
            if self.handled_box_ids.contains(b.box_id.as_str()) {
                continue;
            }
            let r_opt = self.remote_by_box_id.get(b.box_id.as_str()).copied();
            let l_opt = if self.handled_local_rels.contains(b.rel_path.as_str()) {
                None
            } else {
                self.local_by_rel.get(b.rel_path.as_str()).copied()
            };

            match (l_opt, r_opt) {
                (None, None) => {
                    self.actions.push(SyncAction::UntrackItem {
                        box_id: b.box_id.clone(),
                    });
                }
                (Some(l), None) => {
                    self.handled_local_rels.insert(l.rel_path.as_str());
                    if b.item_type != l.item_type {
                        self.actions.push(SyncAction::UntrackItem {
                            box_id: b.box_id.clone(),
                        });
                        match l.item_type {
                            ItemType::Folder => self.actions.push(SyncAction::CreateRemoteFolder {
                                local: Box::new(l.clone()),
                            }),
                            ItemType::File => self.actions.push(SyncAction::UploadNewFile {
                                local: Box::new(l.clone()),
                            }),
                        }
                    } else if b.item_type == ItemType::File && self.is_local_dirty(b, l) {
                        self.actions.push(SyncAction::UntrackItem {
                            box_id: b.box_id.clone(),
                        });
                        self.actions.push(SyncAction::UploadNewFile {
                            local: Box::new(l.clone()),
                        });
                    } else {
                        self.actions.push(SyncAction::DeleteLocal {
                            box_id: b.box_id.clone(),
                            rel_path: b.rel_path.clone(),
                            item_type: b.item_type,
                        });
                    }
                }
                (None, Some(r)) => {
                    self.handled_remote_rels.insert(r.rel_path.as_str());
                    if r.item_type == ItemType::File && remote_changed(b, r) {
                        self.actions.push(SyncAction::DownloadFile {
                            remote: Box::new(r.clone()),
                        });
                    } else {
                        self.actions.push(SyncAction::DeleteRemote {
                            box_id: b.box_id.clone(),
                            rel_path: b.rel_path.clone(),
                            item_type: b.item_type,
                            etag: r.etag.clone(),
                        });
                    }
                }
                (Some(l), Some(r)) => {
                    self.handled_local_rels.insert(l.rel_path.as_str());
                    self.handled_remote_rels.insert(r.rel_path.as_str());

                    if b.item_type != l.item_type {
                        let r_dirty = b.item_type == ItemType::File && remote_changed(b, r);
                        if r_dirty {
                            self.actions.push(SyncAction::FlagLargeConflict {
                                box_id: b.box_id.clone(),
                                rel_path: l.rel_path.clone(),
                                remote: Box::new(r.clone()),
                                local_size: l.size,
                            });
                        } else {
                            self.actions.push(SyncAction::DeleteRemote {
                                box_id: b.box_id.clone(),
                                rel_path: b.rel_path.clone(),
                                item_type: b.item_type,
                                etag: r.etag.clone(),
                            });
                            match l.item_type {
                                ItemType::Folder => {
                                    self.actions.push(SyncAction::CreateRemoteFolder {
                                        local: Box::new(l.clone()),
                                    })
                                }
                                ItemType::File => self.actions.push(SyncAction::UploadNewFile {
                                    local: Box::new(l.clone()),
                                }),
                            }
                        }
                        continue;
                    }

                    if b.item_type == ItemType::Folder {
                        continue;
                    }

                    let l_dirty = self.is_local_dirty(b, l);
                    let r_dirty = remote_changed(b, r);
                    match (l_dirty, r_dirty) {
                        (false, false) => {
                            // Something beside the content changed on Box: only the record is old.
                            if is_newer_revision(b, r) && b.remote_name.is_none() {
                                self.actions.push(SyncAction::AdoptExisting {
                                    remote: Box::new(r.clone()),
                                    local: Box::new(l.clone()),
                                });
                            }
                        }
                        (true, false) => {
                            self.actions.push(SyncAction::UploadFileVersion {
                                box_id: b.box_id.clone(),
                                etag: r.etag.clone(),
                                local: Box::new(l.clone()),
                            });
                        }
                        (false, true) => {
                            self.actions.push(SyncAction::DownloadFile {
                                remote: Box::new(r.clone()),
                            });
                        }
                        (true, true) => {
                            let same_content =
                                has_same_content(r, l, &mut |l| self.get_local_sha1(l));
                            self.actions
                                .push(if same_content && b.remote_name.is_none() {
                                    SyncAction::AdoptExisting {
                                        remote: Box::new(r.clone()),
                                        local: Box::new(l.clone()),
                                    }
                                } else {
                                    conflict_action(r, l, self.policy, self.today)
                                });
                        }
                    }
                }
            }
        }
    }

    /// Step 4: Reconcile newly created items (present locally and/or remotely, absent from baseline).
    fn reconcile_newly_created_step4(&mut self) {
        for r in self.remote {
            if self.handled_box_ids.contains(r.box_id.as_str())
                || self.handled_remote_rels.contains(r.rel_path.as_str())
                || self.base_by_box_id.contains_key(r.box_id.as_str())
            {
                continue;
            }
            if let Some(&l) = self.local_by_rel.get(r.rel_path.as_str()) {
                if self.handled_local_rels.contains(l.rel_path.as_str()) {
                    continue;
                }
                self.handled_local_rels.insert(l.rel_path.as_str());
                self.handled_remote_rels.insert(r.rel_path.as_str());
                self.push_same_path_collision(r, l);
            } else {
                self.handled_remote_rels.insert(r.rel_path.as_str());
                match r.item_type {
                    ItemType::Folder => self.actions.push(SyncAction::CreateLocalFolder {
                        remote: Box::new(r.clone()),
                    }),
                    ItemType::File => self.actions.push(SyncAction::DownloadFile {
                        remote: Box::new(r.clone()),
                    }),
                }
            }
        }

        for l in self.local_entries {
            if self.handled_local_rels.contains(l.rel_path.as_str()) {
                continue;
            }
            match l.item_type {
                ItemType::Folder => self.actions.push(SyncAction::CreateRemoteFolder {
                    local: Box::new(l.clone()),
                }),
                ItemType::File => self.actions.push(SyncAction::UploadNewFile {
                    local: Box::new(l.clone()),
                }),
            }
        }
    }

    /// Step 5: Mass-delete circuit breaker (`> 50` local file deletions in one batch).
    fn finalize_outcome(self) -> ReconcileOutcome {
        let deleted_files: Vec<(String, u64)> = self
            .actions
            .iter()
            .filter_map(|a| match a {
                SyncAction::DeleteRemote {
                    rel_path,
                    item_type: ItemType::File,
                    ..
                } => {
                    let bytes = self
                        .base_by_rel
                        .get(rel_path.as_str())
                        .map(|b| b.size.max(0) as u64)
                        .or_else(|| self.remote_by_rel.get(rel_path.as_str()).map(|r| r.size))
                        .unwrap_or(0);
                    Some((rel_path.clone(), bytes))
                }
                _ => None,
            })
            .collect();

        if deleted_files.len() > self.policy.max_local_deletes_per_batch {
            let mut all_deleted_paths: Vec<String> = self
                .actions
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
                sync_root_id: self.sync_root_id,
                detected_file_deletes: deleted_files.len(),
                total_bytes,
                limit: self.policy.max_local_deletes_per_batch,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            };
        }

        ReconcileOutcome::Planned {
            actions: self.actions,
        }
    }
}

/// Pure 3-way reconciliation variant allowing callers to disable `(dev, ino)` move inference
/// (`trust_posix_inodes = false`) on non-POSIX-inode filesystems (`exFAT`, `NTFS`, `FUSE`, `CIFS`),
/// where synthetic inode numbers may change or be recycled across files.
pub fn reconcile_three_way_with_inode_policy<F>(
    sync_root_id: i64,
    baseline: &[TrackedItem],
    local_entries: &[LocalSnapshotEntry],
    remote: &[RemoteSnapshotEntry],
    policy: &ReconcilePolicy,
    trust_posix_inodes: bool,
    local_sha1_lookup: F,
) -> ReconcileOutcome
where
    F: FnMut(&str) -> Option<String>,
{
    let base_by_box_id: HashMap<&str, &TrackedItem> =
        baseline.iter().map(|b| (b.box_id.as_str(), b)).collect();
    let remote_by_box_id: HashMap<&str, &RemoteSnapshotEntry> =
        remote.iter().map(|r| (r.box_id.as_str(), r)).collect();

    let base_by_rel: HashMap<&str, &TrackedItem> =
        baseline.iter().map(|b| (b.rel_path.as_str(), b)).collect();
    let remote_by_rel: HashMap<&str, &RemoteSnapshotEntry> =
        remote.iter().map(|r| (r.rel_path.as_str(), r)).collect();
    let local_by_rel: HashMap<&str, &LocalSnapshotEntry> = local_entries
        .iter()
        .map(|l| (l.rel_path.as_str(), l))
        .collect();

    let mut planner = ThreeWayPlanner {
        sync_root_id,
        baseline,
        local_entries,
        remote,
        policy,
        today: policy.effective_date(),
        trust_posix_inodes,
        base_by_box_id,
        base_by_rel,
        remote_by_box_id,
        remote_by_rel,
        local_by_rel,
        sha1_cache: HashMap::new(),
        local_sha1_lookup,
        handled_box_ids: HashSet::new(),
        handled_local_rels: HashSet::with_capacity(local_entries.len()),
        handled_remote_rels: HashSet::with_capacity(remote.len()),
        used_new_local: HashSet::new(),
        actions: Vec::new(),
    };

    planner.plan_remote_moves_step1();
    planner.detect_local_moves_step2();
    planner.reconcile_remaining_baseline_step3();
    planner.reconcile_newly_created_step4();
    planner.finalize_outcome()
}

pub(in crate::reconciler) fn remote_snapshot_from_tracked(
    item: &TrackedItem,
) -> RemoteSnapshotEntry {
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

pub(in crate::reconciler) fn emit_local_move_actions<F>(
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
    actions.push(SyncAction::RemoteMoveRename {
        box_id: b.box_id.clone(),
        from_rel_path: b.rel_path.clone(),
        to_rel_path: l.rel_path.clone(),
        new_name: l.name.clone(),
        item_type: b.item_type,
        etag: r.etag.clone(),
    });
    if b.item_type != ItemType::File {
        return;
    }

    // Content goes its own way under the new name, as if the name had never changed.
    let r_moved = || RemoteSnapshotEntry {
        rel_path: l.rel_path.clone(),
        name: l.name.clone(),
        parent_box_id: None,
        ..r.clone()
    };
    let l_edited = is_local_dirty(b, l, get_local_sha1) && !has_same_content(r, l, get_local_sha1);
    match (l_edited, remote_changed(b, r)) {
        (false, false) => {}
        (true, false) => actions.push(SyncAction::UploadFileVersion {
            box_id: b.box_id.clone(),
            etag: r.etag.clone(),
            local: Box::new(l.clone()),
        }),
        (false, true) => actions.push(SyncAction::DownloadFile {
            remote: Box::new(r_moved()),
        }),
        (true, true) => actions.push(conflict_action(&r_moved(), l, policy, today)),
    }
}

/// Both sides have a new content for the file at `l.rel_path`.
fn conflict_action(
    r: &RemoteSnapshotEntry,
    l: &LocalSnapshotEntry,
    policy: &ReconcilePolicy,
    today: NaiveDate,
) -> SyncAction {
    if l.size.max(r.size) >= policy.large_conflict_threshold_bytes {
        SyncAction::FlagLargeConflict {
            box_id: r.box_id.clone(),
            rel_path: l.rel_path.clone(),
            remote: Box::new(r.clone()),
            local_size: l.size,
        }
    } else {
        SyncAction::ResolveSmallConflict {
            box_id: r.box_id.clone(),
            rel_path: l.rel_path.clone(),
            conflict_rel_path: format_conflict_rel_path(&l.rel_path, today, &policy.hostname),
            remote: Box::new(r.clone()),
        }
    }
}

fn has_same_content<F>(
    r: &RemoteSnapshotEntry,
    l: &LocalSnapshotEntry,
    get_local_sha1: &mut F,
) -> bool
where
    F: FnMut(&LocalSnapshotEntry) -> Option<String>,
{
    r.item_type == ItemType::File
        && l.item_type == ItemType::File
        && r.size == l.size
        && r.sha1
            .as_deref()
            .is_some_and(|rs| get_local_sha1(l).is_some_and(|ls| ls.eq_ignore_ascii_case(rs)))
}

pub(in crate::reconciler) fn is_local_dirty<F>(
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

/// Whether Box has another content than the last synced one. The etag also changes with a rename, a
/// description or a shared link, so it decides only where a checksum is missing.
pub(in crate::reconciler) fn remote_changed(b: &TrackedItem, r: &RemoteSnapshotEntry) -> bool {
    if b.item_type == ItemType::Folder {
        return b.rel_path != r.rel_path;
    }
    if b.size != r.size as i64 {
        return true;
    }
    match (b.sha1.as_deref(), r.sha1.as_deref()) {
        (Some(bs), Some(rs)) => !bs.eq_ignore_ascii_case(rs),
        _ => is_newer_revision(b, r),
    }
}

/// Whether Box gave the item a new etag since the last sync.
fn is_newer_revision(b: &TrackedItem, r: &RemoteSnapshotEntry) -> bool {
    matches!((b.etag.as_deref(), r.etag.as_deref()), (Some(be), Some(re)) if be != re)
}

#[cfg(test)]
mod sorted_local_view_tests {
    use super::*;

    fn mk_local_entry(rel_path: &str, item_type: ItemType) -> LocalSnapshotEntry {
        let name = rel_path.rsplit('/').next().unwrap_or(rel_path).to_string();
        LocalSnapshotEntry {
            rel_path: rel_path.to_string(),
            name,
            item_type,
            size: 10,
            mtime_ns: 100,
            dev: None,
            ino: None,
            sha1: None,
            remote_name: None,
        }
    }

    #[test]
    fn test_sorted_local_view_handles_sorted_and_unsorted_inputs_and_prefix_boundaries() {
        let sorted = vec![
            mk_local_entry("dir", ItemType::Folder),
            mk_local_entry("dir/a.txt", ItemType::File),
            mk_local_entry("dir2/b.txt", ItemType::File),
        ];
        let unsorted = vec![
            mk_local_entry("dir2/b.txt", ItemType::File),
            mk_local_entry("dir/a.txt", ItemType::File),
            mk_local_entry("dir", ItemType::Folder),
        ];
        let view_sorted = SortedLocalView::from_entries(&sorted);
        assert!(matches!(view_sorted, SortedLocalView::Borrowed(_)));
        let view_unsorted = SortedLocalView::from_entries(&unsorted);
        assert!(matches!(view_unsorted, SortedLocalView::Indexed(_)));

        let moved_only_dir: HashSet<&str> = ["dir"].into_iter().collect();
        let moved_with_child: HashSet<&str> = ["dir", "dir/a.txt"].into_iter().collect();
        for view in [&view_sorted, &view_unsorted] {
            // `dir/a.txt` is non-moved -> true; `dir2/b.txt` must NOT match `dir`.
            assert!(view.has_non_moved_children("dir", &moved_only_dir));
            assert!(!view.has_non_moved_children("dir", &moved_with_child));
            assert!(!view.has_non_moved_children("missing", &moved_only_dir));
        }
    }
}
