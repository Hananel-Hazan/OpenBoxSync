#[cfg(test)]
use super::tree::{flatten_mount_inline_rows, flatten_mount_inline_rows_cached};
use super::*;
use crate::state::MountTreeFilter;

fn make_badge(status: PathBadgeStatus, mode: Option<SyncMode>, pinned: bool) -> PathBadgeEntry {
    PathBadgeEntry {
        path: "/tmp/Box/sample.txt".to_string(),
        status,
        pinned,
        sync_mode: mode,
        sync_root_id: Some(1),
        is_dir: false,
        detail: None,
    }
}

#[test]
fn test_local_copy_pinned_online_only_and_fallback_badge_pills() {
    // Locally synced copies in ActiveTwoWay & LowFreqClone show "✔ Local Copy"
    let active_local = make_badge(PathBadgeStatus::Offline, Some(SyncMode::ActiveTwoWay), true);
    let (lbl, tone, tip) = describe_inline_badge_pill(&active_local).unwrap();
    assert_eq!(lbl, "✔ Local Copy");
    assert_eq!(tone, Tone::Success);
    assert!(tip.contains("local copy"));

    let clone_local = make_badge(PathBadgeStatus::Offline, Some(SyncMode::LowFreqClone), true);
    assert_eq!(
        describe_inline_badge_pill(&clone_local).unwrap().0,
        "✔ Local Copy"
    );

    // OnlineOnly distinguishes Pinned Offline vs temporarily Cached vs 0 B Online-Only
    let pinned_oo = make_badge(PathBadgeStatus::Offline, Some(SyncMode::OnlineOnly), true);
    assert_eq!(
        describe_inline_badge_pill(&pinned_oo).unwrap().0,
        "📌 Pinned Offline"
    );

    let cached_oo = make_badge(PathBadgeStatus::Offline, Some(SyncMode::OnlineOnly), false);
    assert_eq!(
        describe_inline_badge_pill(&cached_oo).unwrap().0,
        "✔ Cached"
    );

    let cloud_oo = make_badge(
        PathBadgeStatus::OnlineOnly,
        Some(SyncMode::OnlineOnly),
        false,
    );
    assert_eq!(
        describe_inline_badge_pill(&cloud_oo).unwrap().0,
        "☁ Online-Only"
    );

    // Syncing, Mixed, Error (with custom detail), and Ignored/Untracked suppression
    assert_eq!(
        describe_inline_badge_pill(&make_badge(
            PathBadgeStatus::Syncing,
            Some(SyncMode::ActiveTwoWay),
            true
        ))
        .unwrap()
        .0,
        "↻ Syncing"
    );
    assert_eq!(
        describe_inline_badge_pill(&make_badge(
            PathBadgeStatus::PartialOffline,
            Some(SyncMode::ActiveTwoWay),
            true
        ))
        .unwrap()
        .0,
        "⛅ Mixed"
    );
    let mut err_badge = make_badge(PathBadgeStatus::Error, Some(SyncMode::ActiveTwoWay), true);
    err_badge.detail = Some("Read-only folder".to_string());
    let (err_lbl, err_tone, err_tip) = describe_inline_badge_pill(&err_badge).unwrap();
    assert_eq!(err_lbl, "⚠ Attention");
    assert_eq!(err_tone, Tone::Danger);
    assert_eq!(err_tip, "Read-only folder");

    assert!(describe_inline_badge_pill(&make_badge(
        PathBadgeStatus::Ignored,
        Some(SyncMode::ActiveTwoWay),
        false
    ))
    .is_none());
    assert!(
        describe_inline_badge_pill(&make_badge(PathBadgeStatus::Untracked, None, false)).is_none()
    );

    // Fallback pills for >256-item folders before async badge batch arrives
    assert_eq!(
        describe_fallback_enclosing_sync_pill(SyncMode::ActiveTwoWay).0,
        "✔ Local Copy"
    );
    assert_eq!(
        describe_fallback_enclosing_sync_pill(SyncMode::LowFreqClone).0,
        "✔ Local Copy"
    );
    assert_eq!(
        describe_fallback_enclosing_sync_pill(SyncMode::OnlineOnly).0,
        "☁ Online-Only"
    );
}

#[test]
fn test_flatten_mount_inline_rows_handles_2000_entries_quickly() {
    let tmp = tempfile::TempDir::new().unwrap();
    let paths = openboxsync_core::paths::AppPaths::from_root(tmp.path().join("state"));
    let mut state = UiAppState::new(paths, crate::state::ActiveTab::Folders);
    let root = RootStatusSummary {
        id: 1,
        box_folder_id: "100".to_string(),
        name: "HugeRoot".to_string(),
        sync_mode: SyncMode::ActiveTwoWay,
        effective_path: tmp.path().join("Box/HugeRoot").display().to_string(),
        enabled: true,
        watched_by_inotify: true,
        tracked_items: 2_000,
        last_full_scan_at: None,
        scan_priority: openboxsync_core::db::RootScanPriority::Normal,
        backup_delete_policy: None,
        oversized_file_policy: None,
        incompatible_name_policy: None,
        backup_progress: None,
        excluded_rel_paths: vec!["ExcludedFolder".to_string()],
        excluded_box_ids: Vec::new(),
    };

    let mut entries = Vec::with_capacity(2_000);
    for i in 0..2_000usize {
        entries.push(BoxFolderItemDto {
            id: format!("f_{i}"),
            item_type: if i % 20 == 0 {
                "folder".to_string()
            } else {
                "file".to_string()
            },
            name: format!("item_{i:04}.dat"),
            size: Some(1024),
            modified_at: None,
            selected_root_id: None,
            sync_mode: None,
        });
    }
    state.folder_cache.apply_listing(
        openboxsync_core::ipc::BoxFolderListing {
            folder_id: "100".to_string(),
            entries,
            next_marker: None,
            total_count: Some(2_000),
        },
        false,
    );
    state.expanded_folders.insert("100".to_string());

    let started = std::time::Instant::now();
    let rows = flatten_mount_inline_rows(&state, &root, MountTreeFilter::All, "");
    let elapsed = started.elapsed();

    assert_eq!(rows.len(), 2_000);
    assert!(
        elapsed < std::time::Duration::from_millis(100),
        "flattening 2,000 rows took {elapsed:?}, exceeding 100ms budget"
    );
}

#[test]
fn test_flatten_mount_inline_rows_10k_nested_search_and_local_only_budget_and_cache() {
    use openboxsync_core::ipc::BoxFolderListing;
    use std::collections::HashSet;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    let tmp = tempfile::TempDir::new().unwrap();
    let paths = openboxsync_core::paths::AppPaths::from_root(tmp.path().join("state"));
    let mut state = UiAppState::new(paths, crate::state::ActiveTab::Folders);

    let root_path = tmp.path().join("Box").join("DeepRoot");
    let mut root = RootStatusSummary {
        id: 7,
        box_folder_id: "root_0".to_string(),
        name: "DeepRoot".to_string(),
        sync_mode: SyncMode::ActiveTwoWay,
        effective_path: root_path.display().to_string(),
        enabled: true,
        watched_by_inotify: true,
        tracked_items: 10_000,
        last_full_scan_at: None,
        scan_priority: openboxsync_core::db::RootScanPriority::Normal,
        backup_delete_policy: None,
        oversized_file_policy: None,
        incompatible_name_policy: None,
        backup_progress: None,
        excluded_rel_paths: vec!["d0_9".to_string()],
        excluded_box_ids: Vec::new(),
    };

    // Build a realistic 5-level-deep tree with exactly 10,000 loaded entries:
    // - Depth 0: 10 folders (d0_0..d0_9)                                     =    10
    // - Depth 1: 10 * (10 folders + 39 files)                                =   490
    // - Depth 2: 100 * 5 folders                                             =   500
    // - Depth 3: 500 * (2 folders + 2 files)                                 = 2,000
    // - Depth 4: 1,000 * 7 leaf files (`item_0000.dat` .. `item_6999.dat`)   = 7,000
    // Total = 10,000 entries (1,610 expanded folders + 8,390 files).
    let make_folder = |id: String, name: String| BoxFolderItemDto {
        id,
        item_type: "folder".to_string(),
        name,
        size: None,
        modified_at: None,
        selected_root_id: None,
        sync_mode: None,
    };
    let make_file = |id: String, name: String| BoxFolderItemDto {
        id,
        item_type: "file".to_string(),
        name,
        size: Some(2048),
        modified_at: None,
        selected_root_id: None,
        sync_mode: None,
    };

    let mut total_loaded = 0usize;
    let mut leaf_seq = 0usize;
    let mut lvl1_file_seq = 0usize;
    let mut lvl3_file_seq = 0usize;
    let mut expected_search_ancestors: HashSet<String> = HashSet::new();
    let mut expected_search_files = 0usize;
    let mut pinned_leaf_a_path = String::new();
    let mut pinned_leaf_b_path = String::new();

    state.expanded_folders.insert("root_0".to_string());
    let mut d0_entries = Vec::with_capacity(10);
    for a in 0..10usize {
        let d0_id = format!("d0_{a}");
        let d0_name = format!("d0_{a}");
        d0_entries.push(make_folder(d0_id.clone(), d0_name.clone()));
        total_loaded += 1;
        state.expanded_folders.insert(d0_id.clone());

        let mut d1_entries = Vec::with_capacity(49);
        for b in 0..10usize {
            let d1_id = format!("d1_{a}_{b}");
            let d1_name = format!("d1_{a}_{b}");
            d1_entries.push(make_folder(d1_id.clone(), d1_name.clone()));
            total_loaded += 1;
            state.expanded_folders.insert(d1_id.clone());

            let mut d2_entries = Vec::with_capacity(5);
            for c in 0..5usize {
                let d2_id = format!("d2_{a}_{b}_{c}");
                let d2_name = format!("d2_{a}_{b}_{c}");
                d2_entries.push(make_folder(d2_id.clone(), d2_name.clone()));
                total_loaded += 1;
                state.expanded_folders.insert(d2_id.clone());

                let mut d3_entries = Vec::with_capacity(4);
                for d in 0..2usize {
                    let d3_id = format!("d3_{a}_{b}_{c}_{d}");
                    let d3_name = format!("d3_{a}_{b}_{c}_{d}");
                    d3_entries.push(make_folder(d3_id.clone(), d3_name.clone()));
                    total_loaded += 1;
                    state.expanded_folders.insert(d3_id.clone());

                    let mut d4_entries = Vec::with_capacity(7);
                    for e in 0..7usize {
                        let fname = format!("item_{leaf_seq:04}.dat");
                        let fid = format!("leaf_{leaf_seq}");
                        if fname.contains("item_099") {
                            expected_search_files += 1;
                            expected_search_ancestors.insert(d0_id.clone());
                            expected_search_ancestors.insert(d1_id.clone());
                            expected_search_ancestors.insert(d2_id.clone());
                            expected_search_ancestors.insert(d3_id.clone());
                        }
                        if a == 7 && b == 5 && c == 2 && d == 1 && e == 3 {
                            pinned_leaf_a_path = Path::new(&root.effective_path)
                                .join(&d0_name)
                                .join(&d1_name)
                                .join(&d2_name)
                                .join(&d3_name)
                                .join(&fname)
                                .display()
                                .to_string();
                        }
                        if a == 3 && b == 2 && c == 1 && d == 0 && e == 4 {
                            pinned_leaf_b_path = Path::new(&root.effective_path)
                                .join(&d0_name)
                                .join(&d1_name)
                                .join(&d2_name)
                                .join(&d3_name)
                                .join(&fname)
                                .display()
                                .to_string();
                        }
                        d4_entries.push(make_file(fid, fname));
                        total_loaded += 1;
                        leaf_seq += 1;
                    }
                    state.folder_cache.apply_listing(
                        BoxFolderListing {
                            folder_id: d3_id,
                            entries: d4_entries,
                            next_marker: None,
                            total_count: Some(7),
                        },
                        false,
                    );
                }
                for _ in 0..2usize {
                    d3_entries.push(make_file(
                        format!("l3f_{lvl3_file_seq}"),
                        format!("branch_{lvl3_file_seq:04}.bin"),
                    ));
                    total_loaded += 1;
                    lvl3_file_seq += 1;
                }
                state.folder_cache.apply_listing(
                    BoxFolderListing {
                        folder_id: d2_id,
                        entries: d3_entries,
                        next_marker: None,
                        total_count: Some(4),
                    },
                    false,
                );
            }
            state.folder_cache.apply_listing(
                BoxFolderListing {
                    folder_id: d1_id,
                    entries: d2_entries,
                    next_marker: None,
                    total_count: Some(5),
                },
                false,
            );
        }
        for _ in 0..39usize {
            d1_entries.push(make_file(
                format!("l1f_{lvl1_file_seq}"),
                format!("summary_{lvl1_file_seq:04}.txt"),
            ));
            total_loaded += 1;
            lvl1_file_seq += 1;
        }
        state.folder_cache.apply_listing(
            BoxFolderListing {
                folder_id: d0_id,
                entries: d1_entries,
                next_marker: None,
                total_count: Some(49),
            },
            false,
        );
    }
    state.folder_cache.apply_listing(
        BoxFolderListing {
            folder_id: "root_0".to_string(),
            entries: d0_entries,
            next_marker: None,
            total_count: Some(10),
        },
        false,
    );
    assert_eq!(total_loaded, 10_000);
    assert_eq!(expected_search_files, 10);
    assert!(!pinned_leaf_a_path.is_empty());
    assert!(!pinned_leaf_b_path.is_empty());

    let uncached_budget = Duration::from_millis(250);

    // 1. Uncached MountTreeFilter::All across all 10,000 nested entries.
    let t0 = Instant::now();
    let rows_all = flatten_mount_inline_rows(&state, &root, MountTreeFilter::All, "");
    let dur_all = t0.elapsed();
    assert_eq!(rows_all.len(), 10_000);
    assert!(
        dur_all < uncached_budget,
        "uncached 10k All flatten took {dur_all:?}, exceeding {uncached_budget:?}"
    );

    // 2. Uncached MountTreeFilter::LocalOnly on ActiveTwoWay root (excludes `d0_9` subtree = 1,000 entries).
    let t1 = Instant::now();
    let rows_local = flatten_mount_inline_rows(&state, &root, MountTreeFilter::LocalOnly, "");
    let dur_local = t1.elapsed();
    assert_eq!(rows_local.len(), 9_000);
    assert!(
        dur_local < uncached_budget,
        "uncached 10k LocalOnly flatten took {dur_local:?}, exceeding {uncached_budget:?}"
    );

    // 3. Uncached active search `"item_099"` (must traverse 5 levels & memoize non-matching subtrees).
    let t2 = Instant::now();
    let rows_search = flatten_mount_inline_rows(&state, &root, MountTreeFilter::All, "item_099");
    let dur_search = t2.elapsed();
    let expected_search_total = expected_search_files + expected_search_ancestors.len();
    assert_eq!(rows_search.len(), expected_search_total);
    let matched_files = rows_search
        .iter()
        .filter(|r| match r {
            FlatFolderTreeRow::File { entry, .. } => {
                assert!(entry.name.contains("item_099"));
                true
            }
            _ => false,
        })
        .count();
    assert_eq!(matched_files, 10);
    assert!(
        dur_search < uncached_budget,
        "uncached 10k search flatten took {dur_search:?}, exceeding {uncached_budget:?}"
    );

    // 4. Uncached OnlineOnly + LocalOnly ("Pinned Offline") recursive memoization across all 5 levels.
    let mut online_root = root.clone();
    online_root.id = 8;
    online_root.sync_mode = SyncMode::OnlineOnly;
    state.apply_path_badges(vec![PathBadgeEntry {
        path: pinned_leaf_a_path.clone(),
        status: PathBadgeStatus::Offline,
        pinned: true,
        sync_mode: Some(SyncMode::OnlineOnly),
        sync_root_id: Some(online_root.id),
        is_dir: false,
        detail: None,
    }]);
    let t3 = Instant::now();
    let rows_oo_local =
        flatten_mount_inline_rows(&state, &online_root, MountTreeFilter::LocalOnly, "");
    let dur_oo_local = t3.elapsed();
    assert_eq!(
        rows_oo_local.len(),
        5,
        "expected 4 ancestor folders + 1 pinned depth-4 file"
    );
    assert!(
        dur_oo_local < uncached_budget,
        "uncached 10k OnlineOnly LocalOnly flatten took {dur_oo_local:?}, exceeding {uncached_budget:?}"
    );

    // 5. Cached steady-frame lookups via MountTreeFlattenCache: 0 rebuilds & identical Arc pointer.
    assert_eq!(state.mount_tree_flatten_cache.rebuild_count, 0);
    let first_cached =
        flatten_mount_inline_rows_cached(&mut state, &root, MountTreeFilter::All, "");
    assert_eq!(first_cached.len(), 10_000);
    assert_eq!(state.mount_tree_flatten_cache.rebuild_count, 1);

    let t_cached = Instant::now();
    for _ in 0..100 {
        let hit = flatten_mount_inline_rows_cached(&mut state, &root, MountTreeFilter::All, "");
        assert!(Arc::ptr_eq(&first_cached, &hit));
    }
    let dur_100_hits = t_cached.elapsed();
    assert_eq!(state.mount_tree_flatten_cache.rebuild_count, 1);
    assert!(
        dur_100_hits < Duration::from_millis(50),
        "100 cached flatten hits took {dur_100_hits:?}, exceeding 50ms budget"
    );

    // 6. Immediate invalidation on every state mutation:
    // (a) No-op re-insert of already expanded folder does NOT invalidate.
    assert!(!state.expanded_folders.insert("d0_0".to_string()));
    let still_hit = flatten_mount_inline_rows_cached(&mut state, &root, MountTreeFilter::All, "");
    assert!(Arc::ptr_eq(&first_cached, &still_hit));
    assert_eq!(state.mount_tree_flatten_cache.rebuild_count, 1);

    // (b) Collapsing a folder immediately invalidates and reduces row count.
    assert!(state.expanded_folders.remove("d0_0"));
    let after_collapse =
        flatten_mount_inline_rows_cached(&mut state, &root, MountTreeFilter::All, "");
    assert!(!Arc::ptr_eq(&first_cached, &after_collapse));
    assert_eq!(after_collapse.len(), 9_001);
    assert_eq!(state.mount_tree_flatten_cache.rebuild_count, 2);

    // Restore expansion for remaining checks.
    assert!(state.expanded_folders.insert("d0_0".to_string()));
    let after_reexpand =
        flatten_mount_inline_rows_cached(&mut state, &root, MountTreeFilter::All, "");
    assert_eq!(after_reexpand.len(), 10_000);
    assert_eq!(state.mount_tree_flatten_cache.rebuild_count, 3);

    // (c) Folder listing append immediately invalidates and surfaces the new entry.
    state.folder_cache.apply_listing(
        BoxFolderListing {
            folder_id: "root_0".to_string(),
            entries: vec![make_file("extra_file".to_string(), "extra.txt".to_string())],
            next_marker: None,
            total_count: Some(11),
        },
        true,
    );
    let after_listing =
        flatten_mount_inline_rows_cached(&mut state, &root, MountTreeFilter::All, "");
    assert_eq!(after_listing.len(), 10_001);
    assert_eq!(state.mount_tree_flatten_cache.rebuild_count, 4);

    // (d) Filter switch invalidates immediately.
    let after_filter =
        flatten_mount_inline_rows_cached(&mut state, &root, MountTreeFilter::LocalOnly, "");
    assert_eq!(after_filter.len(), 9_001);
    assert_eq!(state.mount_tree_flatten_cache.rebuild_count, 5);

    // (e) Search change invalidates immediately, and mixed-case query hits the same cached entry.
    let after_search =
        flatten_mount_inline_rows_cached(&mut state, &root, MountTreeFilter::All, "item_099");
    assert_eq!(after_search.len(), expected_search_total);
    assert_eq!(state.mount_tree_flatten_cache.rebuild_count, 6);
    let mixed_case_hit =
        flatten_mount_inline_rows_cached(&mut state, &root, MountTreeFilter::All, "ITEM_099");
    assert!(Arc::ptr_eq(&after_search, &mixed_case_hit));
    assert_eq!(state.mount_tree_flatten_cache.rebuild_count, 6);

    // (f) Root exclusion change invalidates immediately.
    let before_excl_change =
        flatten_mount_inline_rows_cached(&mut state, &root, MountTreeFilter::LocalOnly, "");
    assert_eq!(before_excl_change.len(), 9_001);
    assert_eq!(state.mount_tree_flatten_cache.rebuild_count, 7);
    root.excluded_rel_paths.push("d0_8".to_string());
    let after_excl_change =
        flatten_mount_inline_rows_cached(&mut state, &root, MountTreeFilter::LocalOnly, "");
    assert_eq!(after_excl_change.len(), 8_001);
    assert_eq!(state.mount_tree_flatten_cache.rebuild_count, 8);

    // (g) Badge update in OnlineOnly + LocalOnly invalidates immediately, while identical badge refresh does not.
    let oo_cached_1 =
        flatten_mount_inline_rows_cached(&mut state, &online_root, MountTreeFilter::LocalOnly, "");
    assert_eq!(oo_cached_1.len(), 5);
    assert_eq!(state.mount_tree_flatten_cache.rebuild_count, 9);
    state.apply_path_badges(vec![PathBadgeEntry {
        path: pinned_leaf_a_path,
        status: PathBadgeStatus::Offline,
        pinned: true,
        sync_mode: Some(SyncMode::OnlineOnly),
        sync_root_id: Some(online_root.id),
        is_dir: false,
        detail: None,
    }]);
    let oo_same_badge =
        flatten_mount_inline_rows_cached(&mut state, &online_root, MountTreeFilter::LocalOnly, "");
    assert!(Arc::ptr_eq(&oo_cached_1, &oo_same_badge));
    assert_eq!(state.mount_tree_flatten_cache.rebuild_count, 9);
    state.apply_path_badges(vec![PathBadgeEntry {
        path: pinned_leaf_b_path,
        status: PathBadgeStatus::Offline,
        pinned: true,
        sync_mode: Some(SyncMode::OnlineOnly),
        sync_root_id: Some(online_root.id),
        is_dir: false,
        detail: None,
    }]);
    let oo_cached_2 =
        flatten_mount_inline_rows_cached(&mut state, &online_root, MountTreeFilter::LocalOnly, "");
    assert_eq!(oo_cached_2.len(), 10);
    assert_eq!(state.mount_tree_flatten_cache.rebuild_count, 10);

    eprintln!(
        "10k nested flatten timings: All={:.2}ms LocalOnly={:.2}ms Search={:.2}ms OnlineOnlyLocal={:.2}ms 100xCachedHit={:.3}ms",
        dur_all.as_secs_f64() * 1_000.0,
        dur_local.as_secs_f64() * 1_000.0,
        dur_search.as_secs_f64() * 1_000.0,
        dur_oo_local.as_secs_f64() * 1_000.0,
        dur_100_hits.as_secs_f64() * 1_000.0,
    );
}
