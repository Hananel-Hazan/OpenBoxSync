use crate::reconciler::*;
use std::borrow::Borrow;
use std::hash::Hash;

#[derive(Debug, Clone)]
pub(in crate::reconciler) struct DetectedFolderSubtreeMove {
    pub(in crate::reconciler) folder_box_id: String,
    pub(in crate::reconciler) from_rel_path: String,
    pub(in crate::reconciler) to_rel_path: String,
    /// `(baseline_child_box_id, local_child_rel_path)` pairs for matched descendants.
    pub(in crate::reconciler) matched_descendants: Vec<(String, String)>,
}

pub(in crate::reconciler) struct FolderMoveDetectParams<'a, S = String> {
    pub(in crate::reconciler) baseline: &'a [TrackedItem],
    pub(in crate::reconciler) local_entries: &'a [LocalSnapshotEntry],
    pub(in crate::reconciler) already_handled_box_ids: &'a HashSet<S>,
    pub(in crate::reconciler) already_used_local_rels: &'a HashSet<S>,
    pub(in crate::reconciler) trust_posix_inodes: bool,
}

/// `(inode_exact, matched_files, matched_subfolders, same_basename)`
type FolderMoveScore = (bool, usize, usize, bool);

struct FolderMoveScoreContext<'a> {
    b_folder: &'a TrackedItem,
    from_prefix_slash: &'a str,
    b_files: &'a [&'a TrackedItem],
    b_subfolders: &'a [&'a TrackedItem],
    local_by_rel: &'a HashMap<&'a str, &'a LocalSnapshotEntry>,
    claimed_local_rels: &'a HashSet<&'a str>,
    trust_posix_inodes: bool,
}

fn count_matched_subfolders(
    ctx: &FolderMoveScoreContext<'_>,
    cand_rel: &mut String,
    dst_prefix_len: usize,
) -> usize {
    let mut matched = 0usize;
    for &bf in ctx.b_subfolders {
        let tail = &bf.rel_path[ctx.from_prefix_slash.len()..];
        cand_rel.truncate(dst_prefix_len);
        cand_rel.push_str(tail);
        if !ctx.claimed_local_rels.contains(cand_rel.as_str())
            && ctx
                .local_by_rel
                .get(cand_rel.as_str())
                .is_some_and(|lf| lf.item_type == ItemType::Folder)
        {
            matched += 1;
        }
    }
    matched
}

fn score_folder_move_candidate<SF>(
    ctx: &FolderMoveScoreContext<'_>,
    l_folder: &LocalSnapshotEntry,
    get_local_sha1: &mut SF,
) -> Option<FolderMoveScore>
where
    SF: FnMut(&LocalSnapshotEntry) -> Option<String>,
{
    let same_basename = l_folder.name == ctx.b_folder.name;

    if ctx.trust_posix_inodes {
        if let (Some(b_dev), Some(b_ino)) = (ctx.b_folder.local_dev, ctx.b_folder.local_ino) {
            if b_ino != 0 && l_folder.dev == Some(b_dev) && l_folder.ino == Some(b_ino) {
                return Some((true, usize::MAX, usize::MAX, same_basename));
            }
        }
    }

    let mut cand_rel = String::with_capacity(l_folder.rel_path.len() + 64);
    cand_rel.push_str(&l_folder.rel_path);
    cand_rel.push('/');
    let dst_prefix_len = cand_rel.len();

    if !ctx.b_files.is_empty() {
        let total_files = ctx.b_files.len();
        let required_matches = total_files.div_ceil(2);
        let mut size_matched: Vec<(&TrackedItem, &LocalSnapshotEntry)> = Vec::new();
        for (idx, &bf) in ctx.b_files.iter().enumerate() {
            let tail = &bf.rel_path[ctx.from_prefix_slash.len()..];
            cand_rel.truncate(dst_prefix_len);
            cand_rel.push_str(tail);
            if !ctx.claimed_local_rels.contains(cand_rel.as_str()) {
                if let Some(&lf) = ctx.local_by_rel.get(cand_rel.as_str()) {
                    if lf.item_type == ItemType::File && lf.size as i64 == bf.size {
                        size_matched.push((bf, lf));
                    }
                }
            }
            let remaining = total_files - idx - 1;
            if size_matched.len() + remaining < required_matches {
                return None;
            }
        }
        if size_matched.is_empty() || size_matched.len() * 2 < total_files {
            return None;
        }

        // Sample up to 3 matched files with recorded SHA-1 (preferring non-empty files)
        // to verify cryptographic content identity without hashing all files in huge trees.
        let non_empty_with_sha: Vec<(&TrackedItem, &LocalSnapshotEntry)> = size_matched
            .iter()
            .copied()
            .filter(|(bf, _)| bf.size > 0 && bf.sha1.is_some())
            .collect();
        let sha_pool: Vec<(&TrackedItem, &LocalSnapshotEntry)> = if !non_empty_with_sha.is_empty() {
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
                return None;
            }
            let matched_subfolders = count_matched_subfolders(ctx, &mut cand_rel, dst_prefix_len);
            if ctx.b_files.iter().all(|bf| bf.size == 0)
                && size_matched.len() < 2
                && matched_subfolders == 0
            {
                return None;
            }
            Some((false, size_matched.len(), matched_subfolders, same_basename))
        } else {
            let matched_subfolders = count_matched_subfolders(ctx, &mut cand_rel, dst_prefix_len);
            if size_matched.len() < 2 && matched_subfolders == 0 {
                return None;
            }
            Some((false, size_matched.len(), matched_subfolders, same_basename))
        }
    } else if ctx.b_subfolders.len() >= 2 {
        let total_subfolders = ctx.b_subfolders.len();
        let required_matches = total_subfolders.div_ceil(2).max(2);
        let mut matched_subfolders = 0usize;
        for (idx, &bf) in ctx.b_subfolders.iter().enumerate() {
            let tail = &bf.rel_path[ctx.from_prefix_slash.len()..];
            cand_rel.truncate(dst_prefix_len);
            cand_rel.push_str(tail);
            if !ctx.claimed_local_rels.contains(cand_rel.as_str())
                && ctx
                    .local_by_rel
                    .get(cand_rel.as_str())
                    .is_some_and(|lf| lf.item_type == ItemType::Folder)
            {
                matched_subfolders += 1;
            }
            let remaining = total_subfolders - idx - 1;
            if matched_subfolders + remaining < required_matches {
                return None;
            }
        }
        if matched_subfolders >= required_matches {
            Some((false, 0, matched_subfolders, same_basename))
        } else {
            None
        }
    } else {
        None
    }
}

enum SortedBaselineView<'a> {
    Borrowed(&'a [TrackedItem]),
    Indexed(Vec<&'a TrackedItem>),
}

impl<'a> SortedBaselineView<'a> {
    fn from_slice(baseline: &'a [TrackedItem], already_sorted: bool) -> Self {
        if already_sorted {
            Self::Borrowed(baseline)
        } else {
            let mut sorted: Vec<&'a TrackedItem> = baseline.iter().collect();
            sorted.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
            Self::Indexed(sorted)
        }
    }

    fn collect_unclaimed_descendants<S>(
        &self,
        from_prefix_slash: &str,
        from_prefix_upper: &str,
        already_handled_box_ids: &HashSet<S>,
        claimed_box_ids: &HashSet<&str>,
    ) -> Vec<&'a TrackedItem>
    where
        S: Borrow<str> + Eq + Hash,
    {
        match self {
            Self::Borrowed(slice) => {
                let start = slice.partition_point(|b| b.rel_path.as_str() < from_prefix_slash);
                let end = start
                    + slice[start..].partition_point(|b| b.rel_path.as_str() < from_prefix_upper);
                slice[start..end]
                    .iter()
                    .filter(|b| {
                        !already_handled_box_ids.contains(b.box_id.as_str())
                            && !claimed_box_ids.contains(b.box_id.as_str())
                    })
                    .collect()
            }
            Self::Indexed(vec) => {
                let start = vec.partition_point(|b| b.rel_path.as_str() < from_prefix_slash);
                let end = start
                    + vec[start..].partition_point(|b| b.rel_path.as_str() < from_prefix_upper);
                vec[start..end]
                    .iter()
                    .copied()
                    .filter(|b| {
                        !already_handled_box_ids.contains(b.box_id.as_str())
                            && !claimed_box_ids.contains(b.box_id.as_str())
                    })
                    .collect()
            }
        }
    }
}

pub(in crate::reconciler) fn detect_local_folder_subtree_moves<S, RF, LF, SF>(
    params: FolderMoveDetectParams<'_, S>,
    remote_filter: RF,
    local_candidate_filter: LF,
    get_local_sha1: &mut SF,
) -> Vec<DetectedFolderSubtreeMove>
where
    S: Borrow<str> + Eq + Hash,
    RF: Fn(&TrackedItem) -> bool,
    LF: Fn(&LocalSnapshotEntry) -> bool,
    SF: FnMut(&LocalSnapshotEntry) -> Option<String>,
{
    let FolderMoveDetectParams {
        baseline,
        local_entries,
        already_handled_box_ids,
        already_used_local_rels,
        trust_posix_inodes,
    } = params;

    if baseline.is_empty() || local_entries.is_empty() {
        return Vec::new();
    }

    // Fast path for steady-state syncs with 0 moved folders: when inputs are already sorted by
    // `rel_path`, locate missing/new folder candidates via binary search with zero HashMap builds.
    let local_sorted = local_entries
        .windows(2)
        .all(|w| w[0].rel_path <= w[1].rel_path);
    let mut local_by_rel_opt: Option<HashMap<&str, &LocalSnapshotEntry>> = None;

    let mut missing_folders: Vec<&TrackedItem> = if local_sorted {
        baseline
            .iter()
            .filter(|b| {
                b.item_type == ItemType::Folder
                    && b.sync_state != SyncState::ConflictPendingUser
                    && !already_handled_box_ids.contains(b.box_id.as_str())
                    && local_entries
                        .binary_search_by(|l| l.rel_path.as_str().cmp(b.rel_path.as_str()))
                        .is_err()
                    && remote_filter(b)
            })
            .collect()
    } else {
        let local_map = local_by_rel_opt.get_or_insert_with(|| {
            local_entries
                .iter()
                .map(|l| (l.rel_path.as_str(), l))
                .collect()
        });
        baseline
            .iter()
            .filter(|b| {
                b.item_type == ItemType::Folder
                    && b.sync_state != SyncState::ConflictPendingUser
                    && !already_handled_box_ids.contains(b.box_id.as_str())
                    && !local_map.contains_key(b.rel_path.as_str())
                    && remote_filter(b)
            })
            .collect()
    };
    if missing_folders.is_empty() {
        return Vec::new();
    }

    let baseline_sorted = baseline.windows(2).all(|w| w[0].rel_path <= w[1].rel_path);
    let new_folders: Vec<&LocalSnapshotEntry> = if baseline_sorted {
        local_entries
            .iter()
            .filter(|l| {
                l.item_type == ItemType::Folder
                    && !already_used_local_rels.contains(l.rel_path.as_str())
                    && baseline
                        .binary_search_by(|b| b.rel_path.as_str().cmp(l.rel_path.as_str()))
                        .is_err()
                    && local_candidate_filter(l)
            })
            .collect()
    } else {
        let base_by_rel: HashMap<&str, &TrackedItem> =
            baseline.iter().map(|b| (b.rel_path.as_str(), b)).collect();
        local_entries
            .iter()
            .filter(|l| {
                l.item_type == ItemType::Folder
                    && !already_used_local_rels.contains(l.rel_path.as_str())
                    && !base_by_rel.contains_key(l.rel_path.as_str())
                    && local_candidate_filter(l)
            })
            .collect()
    };
    if new_folders.is_empty() {
        return Vec::new();
    }

    missing_folders.sort_by(|a, b| {
        path_depth(&a.rel_path)
            .cmp(&path_depth(&b.rel_path))
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });

    let local_by_rel = local_by_rel_opt.unwrap_or_else(|| {
        local_entries
            .iter()
            .map(|l| (l.rel_path.as_str(), l))
            .collect()
    });

    let new_folders_by_dev_ino: HashMap<(i64, i64), Vec<&LocalSnapshotEntry>> =
        if trust_posix_inodes {
            let mut map: HashMap<(i64, i64), Vec<&LocalSnapshotEntry>> =
                HashMap::with_capacity(new_folders.len());
            for &l_folder in &new_folders {
                if let (Some(l_dev), Some(l_ino)) = (l_folder.dev, l_folder.ino) {
                    if l_ino != 0 {
                        map.entry((l_dev, l_ino)).or_default().push(l_folder);
                    }
                }
            }
            map
        } else {
            HashMap::new()
        };

    let sorted_baseline = SortedBaselineView::from_slice(baseline, baseline_sorted);

    let mut claimed_box_ids: HashSet<&str> = HashSet::new();
    let mut claimed_local_rels: HashSet<&str> = HashSet::new();
    let mut detected = Vec::new();

    for b_folder in missing_folders {
        if claimed_box_ids.contains(b_folder.box_id.as_str()) {
            continue;
        }
        let from_prefix_slash = format!("{}/", b_folder.rel_path);
        let from_prefix_upper = format!("{}0", b_folder.rel_path);
        let mut b_descendants = sorted_baseline.collect_unclaimed_descendants(
            &from_prefix_slash,
            &from_prefix_upper,
            already_handled_box_ids,
            &claimed_box_ids,
        );
        b_descendants.sort_by(|a, b| {
            path_depth(&a.rel_path)
                .cmp(&path_depth(&b.rel_path))
                .then_with(|| a.rel_path.cmp(&b.rel_path))
        });

        // Fast O(1) POSIX `(dev, ino)` match before falling back to content-overlap scoring.
        let exact_inode_match = if trust_posix_inodes {
            match (b_folder.local_dev, b_folder.local_ino) {
                (Some(b_dev), Some(b_ino)) if b_ino != 0 => new_folders_by_dev_ino
                    .get(&(b_dev, b_ino))
                    .and_then(|bucket| {
                        bucket
                            .iter()
                            .copied()
                            .find(|l| !claimed_local_rels.contains(l.rel_path.as_str()))
                    }),
                _ => None,
            }
        } else {
            None
        };

        let chosen_l_folder = if let Some(l_folder) = exact_inode_match {
            l_folder
        } else {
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

            let score_ctx = FolderMoveScoreContext {
                b_folder,
                from_prefix_slash: &from_prefix_slash,
                b_files: &b_files,
                b_subfolders: &b_subfolders,
                local_by_rel: &local_by_rel,
                claimed_local_rels: &claimed_local_rels,
                trust_posix_inodes: false,
            };

            let mut best_match: Option<(&LocalSnapshotEntry, FolderMoveScore)> = None;
            for &l_folder in &new_folders {
                if claimed_local_rels.contains(l_folder.rel_path.as_str()) {
                    continue;
                }
                let Some(candidate_score) =
                    score_folder_move_candidate(&score_ctx, l_folder, get_local_sha1)
                else {
                    continue;
                };
                if best_match
                    .as_ref()
                    .is_none_or(|(_, best_score)| candidate_score > *best_score)
                {
                    best_match = Some((l_folder, candidate_score));
                }
            }

            let Some((chosen, _)) = best_match else {
                continue;
            };
            chosen
        };

        claimed_box_ids.insert(b_folder.box_id.as_str());
        claimed_local_rels.insert(chosen_l_folder.rel_path.as_str());

        let mut matched_descendants = Vec::new();
        for b_child in b_descendants {
            if !remote_filter(b_child) || b_child.sync_state == SyncState::ConflictPendingUser {
                continue;
            }
            let tail = &b_child.rel_path[from_prefix_slash.len()..];
            let l_child_rel = format!("{}/{tail}", chosen_l_folder.rel_path);
            if claimed_local_rels.contains(l_child_rel.as_str()) {
                continue;
            }
            if let Some(&l_child) = local_by_rel.get(l_child_rel.as_str()) {
                if l_child.item_type == b_child.item_type && local_candidate_filter(l_child) {
                    claimed_box_ids.insert(b_child.box_id.as_str());
                    claimed_local_rels.insert(l_child.rel_path.as_str());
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

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_tracked(
        box_id: &str,
        rel_path: &str,
        item_type: ItemType,
        size: i64,
        dev_ino: Option<(i64, i64)>,
    ) -> TrackedItem {
        let name = rel_path.rsplit('/').next().unwrap_or(rel_path).to_string();
        TrackedItem {
            box_id: box_id.to_string(),
            sync_root_id: 1,
            parent_box_id: None,
            item_type,
            rel_path: rel_path.to_string(),
            name,
            size,
            sha1: (item_type == ItemType::File && size > 0).then(|| format!("sha-{box_id}")),
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(100),
            local_dev: dev_ino.map(|(d, _)| d),
            local_ino: dev_ino.map(|(_, i)| i),
            sync_state: SyncState::Synced,
            last_synced_at: None,
            updated_at: String::new(),
            remote_name: None,
        }
    }

    fn mk_local(
        rel_path: &str,
        item_type: ItemType,
        size: u64,
        sha1: Option<&str>,
        dev_ino: Option<(i64, i64)>,
    ) -> LocalSnapshotEntry {
        let name = rel_path.rsplit('/').next().unwrap_or(rel_path).to_string();
        LocalSnapshotEntry {
            rel_path: rel_path.to_string(),
            name,
            item_type,
            size,
            mtime_ns: 100,
            dev: dev_ino.map(|(d, _)| d),
            ino: dev_ino.map(|(_, i)| i),
            sha1: sha1.map(str::to_string),
            remote_name: None,
        }
    }

    #[test]
    fn test_folder_move_inode_index_and_content_overlap_early_exit() {
        let baseline = vec![
            mk_tracked("dir1", "old_a", ItemType::Folder, 0, Some((1, 42))),
            mk_tracked("f1", "old_a/one.txt", ItemType::File, 10, Some((1, 101))),
            mk_tracked("dir2", "old_b", ItemType::Folder, 0, None),
            mk_tracked("b1", "old_b/f1.bin", ItemType::File, 100, None),
            mk_tracked("b2", "old_b/f2.bin", ItemType::File, 200, None),
            mk_tracked("b3", "old_b/f3.bin", ItemType::File, 300, None),
        ];
        // `new_a` matches `old_a` by `(dev, ino)` in O(1); `new_b_bad` only matches 1/3 files
        // (must be rejected early); `new_b_good` matches 2/3 files with matching SHA-1.
        let local = vec![
            mk_local("new_a", ItemType::Folder, 0, None, Some((1, 42))),
            mk_local(
                "new_a/one.txt",
                ItemType::File,
                10,
                Some("sha-f1"),
                Some((1, 101)),
            ),
            mk_local("new_b_bad", ItemType::Folder, 0, None, Some((1, 99))),
            mk_local(
                "new_b_bad/f1.bin",
                ItemType::File,
                100,
                Some("sha-b1"),
                None,
            ),
            mk_local("new_b_good", ItemType::Folder, 0, None, Some((1, 100))),
            mk_local(
                "new_b_good/f1.bin",
                ItemType::File,
                100,
                Some("sha-b1"),
                None,
            ),
            mk_local(
                "new_b_good/f3.bin",
                ItemType::File,
                300,
                Some("sha-b3"),
                None,
            ),
        ];
        let empty: HashSet<&str> = HashSet::new();
        let moves = detect_local_folder_subtree_moves(
            FolderMoveDetectParams {
                baseline: &baseline,
                local_entries: &local,
                already_handled_box_ids: &empty,
                already_used_local_rels: &empty,
                trust_posix_inodes: true,
            },
            |_| true,
            |_| true,
            &mut |l| l.sha1.clone(),
        );
        assert_eq!(moves.len(), 2);
        assert_eq!(moves[0].folder_box_id, "dir1");
        assert_eq!(moves[0].to_rel_path, "new_a");
        assert_eq!(moves[1].folder_box_id, "dir2");
        assert_eq!(moves[1].to_rel_path, "new_b_good");
        assert_eq!(moves[1].matched_descendants.len(), 2);
    }

    #[test]
    fn test_folder_move_zero_move_fast_path_and_sorted_vs_unsorted_equivalence() {
        // 1. Steady-state tree with 0 moved folders (both sorted & unsorted): returns empty.
        let steady_base = vec![
            mk_tracked("d1", "Alpha", ItemType::Folder, 0, Some((1, 10))),
            mk_tracked("f1", "Alpha/a.txt", ItemType::File, 12, Some((1, 11))),
            mk_tracked("d2", "Beta", ItemType::Folder, 0, Some((1, 20))),
            mk_tracked("f2", "Beta/b.txt", ItemType::File, 24, Some((1, 21))),
        ];
        let steady_local = vec![
            mk_local("Alpha", ItemType::Folder, 0, None, Some((1, 10))),
            mk_local(
                "Alpha/a.txt",
                ItemType::File,
                12,
                Some("sha-f1"),
                Some((1, 11)),
            ),
            mk_local("Beta", ItemType::Folder, 0, None, Some((1, 20))),
            mk_local(
                "Beta/b.txt",
                ItemType::File,
                99,
                Some("sha-edited"),
                Some((1, 21)),
            ),
        ];
        let empty_borrowed: HashSet<&str> = HashSet::new();
        let steady_moves = detect_local_folder_subtree_moves(
            FolderMoveDetectParams {
                baseline: &steady_base,
                local_entries: &steady_local,
                already_handled_box_ids: &empty_borrowed,
                already_used_local_rels: &empty_borrowed,
                trust_posix_inodes: true,
            },
            |_| true,
            |_| true,
            &mut |l| l.sha1.clone(),
        );
        assert!(steady_moves.is_empty());

        // 2. Real folder move: sorted fast path and unsorted fallback produce identical results.
        let mut sorted_base = vec![
            mk_tracked("d_keep", "Keep", ItemType::Folder, 0, Some((1, 50))),
            mk_tracked("d_old", "OldDir", ItemType::Folder, 0, Some((1, 60))),
            mk_tracked("f_old", "OldDir/doc.bin", ItemType::File, 40, Some((1, 61))),
        ];
        sorted_base.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        let mut sorted_local = vec![
            mk_local("Keep", ItemType::Folder, 0, None, Some((1, 50))),
            mk_local("RenamedDir", ItemType::Folder, 0, None, Some((1, 60))),
            mk_local(
                "RenamedDir/doc.bin",
                ItemType::File,
                40,
                Some("sha-f_old"),
                Some((1, 61)),
            ),
        ];
        sorted_local.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

        let mut unsorted_base = sorted_base.clone();
        unsorted_base.reverse();
        let mut unsorted_local = sorted_local.clone();
        unsorted_local.reverse();

        let from_sorted = detect_local_folder_subtree_moves(
            FolderMoveDetectParams {
                baseline: &sorted_base,
                local_entries: &sorted_local,
                already_handled_box_ids: &empty_borrowed,
                already_used_local_rels: &empty_borrowed,
                trust_posix_inodes: true,
            },
            |_| true,
            |_| true,
            &mut |l| l.sha1.clone(),
        );
        let from_unsorted = detect_local_folder_subtree_moves(
            FolderMoveDetectParams {
                baseline: &unsorted_base,
                local_entries: &unsorted_local,
                already_handled_box_ids: &empty_borrowed,
                already_used_local_rels: &empty_borrowed,
                trust_posix_inodes: true,
            },
            |_| true,
            |_| true,
            &mut |l| l.sha1.clone(),
        );
        assert_eq!(from_sorted.len(), 1);
        assert_eq!(from_unsorted.len(), 1);
        assert_eq!(from_sorted[0].folder_box_id, from_unsorted[0].folder_box_id);
        assert_eq!(from_sorted[0].from_rel_path, from_unsorted[0].from_rel_path);
        assert_eq!(from_sorted[0].to_rel_path, from_unsorted[0].to_rel_path);
        assert_eq!(
            from_sorted[0].matched_descendants,
            from_unsorted[0].matched_descendants
        );
    }
}
