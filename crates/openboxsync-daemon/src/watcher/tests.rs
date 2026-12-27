use super::own_writes::tests::record_as_synced;
use super::*;
use openboxsync_core::db::{ExclusionRuleType, StateStore, SyncMode};
use openboxsync_core::startup::{initialize_sync_root, MountTable};
use tempfile::TempDir;

#[tokio::test]
async fn test_watcher_only_watches_active_two_way_and_debounces_burst_writes() {
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
    let mount_table = MountTable::from_mount_points(["/"]);

    let active_dir = tmp.path().join("ActiveRoot");
    let clone_dir = tmp.path().join("CloneRoot");

    let active_root = initialize_sync_root(
        &store,
        &mount_table,
        "100",
        "Active",
        SyncMode::ActiveTwoWay,
        &active_dir,
        None,
    )
    .unwrap();
    let clone_root = initialize_sync_root(
        &store,
        &mount_table,
        "200",
        "Clone",
        SyncMode::LowFreqClone,
        &clone_dir,
        None,
    )
    .unwrap();

    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut watcher =
        ActiveFolderWatcher::start(Duration::from_millis(120), tx, Arc::clone(&store)).unwrap();
    let roots = store.list_sync_roots().unwrap();
    watcher.sync_roots(&roots).unwrap();

    assert_eq!(watcher.watched_root_ids(), vec![active_root.id]);
    assert!(watcher.is_watching_root(active_root.id));
    assert!(!watcher.is_watching_root(clone_root.id));

    // Writes in LowFreqClone must NOT emit triggers.
    fs::write(clone_dir.join("ignored_by_tier.txt"), b"clone data").unwrap();
    // Ignored temp/lock files in ActiveTwoWay must NOT emit triggers.
    fs::write(active_dir.join("notes.txt.swp"), b"swap").unwrap();
    fs::write(active_dir.join("download.boxpart"), b"part").unwrap();

    tokio::time::sleep(Duration::from_millis(220)).await;
    assert!(rx.try_recv().is_err());

    // Burst writes inside ActiveTwoWay subdirectory must coalesce into ONE trigger.
    let sub = active_dir.join("nested");
    fs::create_dir_all(&sub).unwrap();
    for i in 0..4 {
        fs::write(sub.join(format!("file_{i}.txt")), format!("payload {i}")).unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let trigger = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("expected debounced watch trigger")
        .expect("channel open");
    assert_eq!(trigger.root_id, active_root.id);
    assert!(!trigger.sample_paths.is_empty());
    assert!(!trigger.full_root_scan);
    assert_eq!(trigger.dirty_prefixes, vec!["nested".to_string()]);

    // No second duplicate trigger should immediately follow.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(rx.try_recv().is_err());

    // Self-echo suppression prevents triggers during the suppression window.
    watcher.suppress_root(active_root.id, Duration::from_millis(400));
    fs::write(active_dir.join("self_echo.txt"), b"from daemon").unwrap();
    record_as_synced(&store, active_root.id, &active_dir, "self_echo.txt");
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(rx.try_recv().is_err());

    // Wait past suppression window, then edit `.boxignore` -> must emit targeted `boxignore_dirs`
    // without forcing a deep `full_root_scan` crawl!
    tokio::time::sleep(Duration::from_millis(250)).await;
    fs::write(active_dir.join(".boxignore"), b"*.tmp\n").unwrap();
    let boxignore_trigger = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("expected boxignore trigger")
        .expect("channel open");
    assert!(!boxignore_trigger.full_root_scan);
    assert!(boxignore_trigger.dirty_prefixes.is_empty());
    assert_eq!(boxignore_trigger.boxignore_dirs, vec![String::new()]);

    // Root-level rename must set `shallow_root_scan` without forcing a deep `full_root_scan`.
    let top_a = active_dir.join("top_a.txt");
    let top_b = active_dir.join("top_b.txt");
    fs::write(&top_a, b"move me").unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("expected initial create trigger");
    fs::rename(&top_a, &top_b).unwrap();
    let rename_trigger = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("expected root rename trigger")
        .expect("channel open");
    assert!(rename_trigger.shallow_root_scan);
    assert!(!rename_trigger.full_root_scan);

    watcher.shutdown();
}

#[tokio::test]
async fn test_non_recursive_watcher_dynamically_watches_new_subdirs_and_skips_exclusions() {
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
    let mount_table = MountTable::from_mount_points(["/"]);

    let active_dir = tmp.path().join("ActiveRoot");
    fs::create_dir_all(active_dir.join("Work")).unwrap();
    fs::create_dir_all(active_dir.join("ExcludedDir/Deep")).unwrap();
    fs::create_dir_all(active_dir.join("CarvedOnlineOnly/Sub")).unwrap();

    let active_root = initialize_sync_root(
        &store,
        &mount_table,
        "100",
        "Active",
        SyncMode::ActiveTwoWay,
        &active_dir,
        None,
    )
    .unwrap();
    let _carved_root = initialize_sync_root(
        &store,
        &mount_table,
        "200",
        "CarvedOnlineOnly",
        SyncMode::OnlineOnly,
        &active_dir.join("CarvedOnlineOnly"),
        None,
    )
    .unwrap();

    store
        .add_exclusion_rule(active_root.id, ExclusionRuleType::RelPath, "ExcludedDir")
        .unwrap();
    store
        .add_exclusion_rule(
            active_root.id,
            ExclusionRuleType::RelPath,
            "CarvedOnlineOnly",
        )
        .unwrap();

    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut watcher =
        ActiveFolderWatcher::start(Duration::from_millis(100), tx, Arc::clone(&store)).unwrap();
    let roots = store.list_sync_roots().unwrap();
    let mut ex_map = HashMap::new();
    ex_map.insert(
        active_root.id,
        store.list_exclusion_rules(active_root.id).unwrap(),
    );
    watcher.sync_roots_with_exclusions(&roots, &ex_map).unwrap();

    let watched = watcher.watched_dir_paths(active_root.id);
    let canon_root = openboxsync_core::platform::strip_windows_extended_prefix_path(
        &fs::canonicalize(&active_dir).unwrap(),
    );
    assert!(watched.contains(&canon_root));
    #[cfg(not(windows))]
    assert!(watched.contains(&canon_root.join("Work")));
    assert!(!watched
        .iter()
        .any(|p| p.ends_with("ExcludedDir") || p.ends_with("Deep")));
    assert!(!watched
        .iter()
        .any(|p| p.ends_with("CarvedOnlineOnly") || p.ends_with("Sub")));

    // Writes inside ExcludedDir or CarvedOnlineOnly must produce ZERO triggers.
    fs::write(active_dir.join("ExcludedDir/Deep/ignored.txt"), b"nope").unwrap();
    fs::write(
        active_dir.join("CarvedOnlineOnly/Sub/fuse_like.txt"),
        b"nope",
    )
    .unwrap();
    tokio::time::sleep(Duration::from_millis(220)).await;
    assert!(rx.try_recv().is_err());

    // Dynamically creating a nested real subdirectory attaches NonRecursive watches on Unix
    // (on Windows the single root Recursive watch already monitors all new subdirectories).
    let deep_new = active_dir.join("Work/Dynamic/Leaf");
    fs::create_dir_all(&deep_new).unwrap();
    let _create_trigger = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("expected create trigger")
        .expect("channel open");

    #[cfg(not(windows))]
    {
        // Wait briefly for dynamic_watch_task to register Leaf, then write inside Leaf.
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if watcher
                .watched_dir_paths(active_root.id)
                .contains(&canon_root.join("Work/Dynamic/Leaf"))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(watcher
            .watched_dir_paths(active_root.id)
            .contains(&canon_root.join("Work/Dynamic/Leaf")));
    }

    // Drain any trailing event before writing into Leaf.
    tokio::time::sleep(Duration::from_millis(160)).await;
    while rx.try_recv().is_ok() {}

    fs::write(deep_new.join("hello.txt"), b"dynamic subdir edit").unwrap();
    let leaf_trigger = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("expected leaf edit trigger")
        .expect("channel open");
    assert_eq!(leaf_trigger.root_id, active_root.id);
    assert!(!leaf_trigger.full_root_scan);
    assert_eq!(
        leaf_trigger.dirty_prefixes,
        vec!["Work/Dynamic/Leaf".to_string()]
    );

    // Removing the exclusion rule and re-syncing watcher attaches watches to ExcludedDir/Deep!
    for r in store.list_exclusion_rules(active_root.id).unwrap() {
        if r.pattern == "ExcludedDir" {
            store.remove_exclusion_rule(r.id).unwrap();
        }
    }
    ex_map.insert(
        active_root.id,
        store.list_exclusion_rules(active_root.id).unwrap(),
    );
    watcher.sync_roots_with_exclusions(&roots, &ex_map).unwrap();
    let watched_after = watcher.watched_dir_paths(active_root.id);
    #[cfg(not(windows))]
    {
        assert!(watched_after.contains(&canon_root.join("ExcludedDir")));
        assert!(watched_after.contains(&canon_root.join("ExcludedDir/Deep")));
    }
    assert!(!watched_after
        .iter()
        .any(|p| p.ends_with("CarvedOnlineOnly")));

    // Renaming a watched subdirectory updates per-directory NonRecursive watches cleanly on Unix
    // and succeeds without holding child directory handles on Windows!
    let renamed_dir = active_dir.join("Work/DynamicRenamed");
    fs::rename(active_dir.join("Work/Dynamic"), &renamed_dir).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await;
    #[cfg(not(windows))]
    {
        let rename_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < rename_deadline {
            let paths = watcher.watched_dir_paths(active_root.id);
            if paths.contains(&canon_root.join("Work/DynamicRenamed/Leaf"))
                && !paths.contains(&canon_root.join("Work/Dynamic"))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let paths_after_mv = watcher.watched_dir_paths(active_root.id);
        assert!(paths_after_mv.contains(&canon_root.join("Work/DynamicRenamed/Leaf")));
        assert!(!paths_after_mv.contains(&canon_root.join("Work/Dynamic")));
    }

    tokio::time::sleep(Duration::from_millis(160)).await;
    while rx.try_recv().is_ok() {}
    fs::write(renamed_dir.join("Leaf/after_mv.txt"), b"still watched").unwrap();
    let after_mv_trigger = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("expected edit trigger inside renamed subdir")
        .expect("channel open");
    assert_eq!(
        after_mv_trigger.dirty_prefixes,
        vec!["Work/DynamicRenamed/Leaf".to_string()]
    );

    watcher.shutdown();
}

#[test]
fn test_collect_watchable_dirs_skips_fuse_mount_table_entries() {
    let tmp = TempDir::new().unwrap();
    let root_dir = tmp.path().join("Box");
    let real_sub = root_dir.join("Real");
    let fake_fuse = root_dir.join("FuseMount");
    let fake_fuse_child = fake_fuse.join("InsideFuse");
    fs::create_dir_all(&real_sub).unwrap();
    fs::create_dir_all(&fake_fuse_child).unwrap();

    let mt = MountTable::from_entries([
        (PathBuf::from("/"), Some("ext4".to_string())),
        (fake_fuse.clone(), Some("fuse.openboxsync".to_string())),
    ]);

    let watched = collect_watchable_dirs(
        &root_dir,
        &root_dir,
        None,
        &IgnoreFilter::empty(),
        &[],
        Some(&mt),
    );
    assert!(watched.contains(&normalize_lexical_path(&root_dir)));
    assert!(watched.contains(&normalize_lexical_path(&real_sub)));
    assert!(!watched.contains(&normalize_lexical_path(&fake_fuse)));
    assert!(!watched.contains(&normalize_lexical_path(&fake_fuse_child)));

    // Block-backed `fuseblk` volumes (e.g. NTFS-3G / VeraCrypt) MUST still be watchable,
    // while nested virtual `fuse.openboxsync` carve-outs inside them remain skipped.
    let mt_fuseblk = MountTable::from_entries([
        (PathBuf::from("/"), Some("ext4".to_string())),
        (tmp.path().to_path_buf(), Some("fuseblk".to_string())),
        (fake_fuse.clone(), Some("fuse.openboxsync".to_string())),
    ]);
    let watched_blk = collect_watchable_dirs(
        &root_dir,
        &root_dir,
        None,
        &IgnoreFilter::empty(),
        &[],
        Some(&mt_fuseblk),
    );
    assert!(watched_blk.contains(&normalize_lexical_path(&root_dir)));
    assert!(watched_blk.contains(&normalize_lexical_path(&real_sub)));
    assert!(!watched_blk.contains(&normalize_lexical_path(&fake_fuse)));
    assert!(!watched_blk.contains(&normalize_lexical_path(&fake_fuse_child)));
}

#[test]
fn test_coalesce_dirty_prefixes_and_path_cap_fallback() {
    assert_eq!(
        coalesce_dirty_prefixes([
            "docs/sub/a".to_string(),
            "docs".to_string(),
            "media/photos".to_string(),
            "docs/sub".to_string(),
            "/media/photos/2026/".to_string(),
        ]),
        vec!["docs".to_string(), "media/photos".to_string()]
    );
    // Sibling with shared string prefix (`doc` vs `docs`) must NOT be merged.
    assert_eq!(
        coalesce_dirty_prefixes(["doc".to_string(), "docs".to_string()]),
        vec!["doc".to_string(), "docs".to_string()]
    );
}

#[cfg(not(windows))]
#[tokio::test]
async fn test_incremental_watcher_unwatch_and_watch_subtree_without_touching_siblings() {
    use openboxsync_core::db::ExclusionRuleType;

    let tmp = tempfile::TempDir::new().unwrap();
    let root_dir = tmp.path().join("Box");
    let keep_sub = root_dir.join("Keep/sub1");
    let arch_sub = root_dir.join("Archive/nested");
    fs::create_dir_all(&keep_sub).unwrap();
    fs::create_dir_all(&arch_sub).unwrap();
    fs::write(root_dir.join("top.txt"), b"hello").unwrap();
    fs::write(arch_sub.join("old.bin"), b"data").unwrap();

    let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
    let (tx, _rx) = mpsc::unbounded_channel();
    let mut watcher =
        ActiveFolderWatcher::start(Duration::from_millis(50), tx, Arc::clone(&store)).unwrap();

    let root = SyncRoot {
        id: 1,
        box_folder_id: "0".to_string(),
        name: "Box".to_string(),
        sync_mode: SyncMode::ActiveTwoWay,
        local_path: root_dir.display().to_string(),
        local_override_path: None,
        root_marker_uuid: "u-inc".to_string(),
        expected_mount_point: None,
        expected_device_id: None,
        enabled: true,
        last_full_scan_at: None,
        created_at: String::new(),
        updated_at: String::new(),
    };
    let roots = vec![root];
    watcher
        .sync_roots_with_exclusions(&roots, &HashMap::new())
        .unwrap();

    let canon_root = openboxsync_core::platform::strip_windows_extended_prefix_path(
        &fs::canonicalize(&root_dir).unwrap(),
    );
    let canon_keep_sub = canon_root.join("Keep").join("sub1");
    let canon_arch = canon_root.join("Archive");
    let canon_arch_sub = canon_root.join("Archive").join("nested");

    let before = watcher.watched_dir_paths(1);
    assert!(before.contains(&canon_keep_sub));
    assert!(before.contains(&canon_arch));
    assert!(before.contains(&canon_arch_sub));

    // Incrementally exclude `Archive`: unwatches `Archive` + `Archive/nested`, leaving `Keep/sub1` intact.
    let excl = vec![ExclusionRule {
        id: 10,
        sync_root_id: 1,
        rule_type: ExclusionRuleType::RelPath,
        pattern: "Archive".to_string(),
        created_at: String::new(),
    }];
    let unwatched = watcher.update_root_exclusions_and_unwatch(1, &roots, &excl);
    assert_eq!(unwatched, 2);
    let after_unwatch = watcher.watched_dir_paths(1);
    assert!(after_unwatch.contains(&canon_keep_sub));
    assert!(!after_unwatch.contains(&canon_arch));
    assert!(!after_unwatch.contains(&canon_arch_sub));

    // Incrementally re-include `Archive`: attaches watches strictly under `Archive`.
    let added = watcher.update_root_exclusions_and_watch_subtree(1, &roots, &[], "Archive");
    assert_eq!(added, 2);
    let after_rewatch = watcher.watched_dir_paths(1);
    assert!(after_rewatch.contains(&canon_keep_sub));
    assert!(after_rewatch.contains(&canon_arch));
    assert!(after_rewatch.contains(&canon_arch_sub));

    // Single-file exclusion (`top.txt`) unwatches 0 directories and does not drop root watches.
    let file_excl = vec![ExclusionRule {
        id: 11,
        sync_root_id: 1,
        rule_type: ExclusionRuleType::RelPath,
        pattern: "top.txt".to_string(),
        created_at: String::new(),
    }];
    assert_eq!(
        watcher.update_root_exclusions_and_unwatch(1, &roots, &file_excl),
        0
    );
    assert_eq!(watcher.watched_dir_paths(1), after_rewatch);

    watcher.shutdown();
}

#[tokio::test]
async fn test_watcher_skips_boxignore_directories_and_emits_shallow_dirs() {
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
    let mounts = MountTable::from_mount_points(["/"]);
    let root_dir = tmp.path().join("BoxIgnored");
    fs::create_dir_all(root_dir.join("src/nested")).unwrap();
    fs::create_dir_all(root_dir.join("__pycache__")).unwrap();
    fs::create_dir_all(root_dir.join("build/out")).unwrap();
    fs::write(root_dir.join(".boxignore"), "__pycache__/\nbuild/\n").unwrap();
    fs::write(root_dir.join("src/main.rs"), b"fn main() {}\n").unwrap();

    let root = initialize_sync_root(
        &store,
        &mounts,
        "0",
        "BoxIgnored",
        SyncMode::ActiveTwoWay,
        &root_dir,
        None,
    )
    .unwrap();

    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut watcher =
        ActiveFolderWatcher::start(Duration::from_millis(80), tx, Arc::clone(&store)).unwrap();
    watcher
        .sync_roots_with_exclusions(std::slice::from_ref(&root), &HashMap::new())
        .unwrap();

    let canon_root = openboxsync_core::platform::strip_windows_extended_prefix_path(
        &fs::canonicalize(&root_dir).unwrap(),
    );
    let watched = watcher.watched_dir_paths(root.id);
    assert!(watched.contains(&canon_root));
    #[cfg(not(windows))]
    {
        assert!(watched.contains(&canon_root.join("src")));
        assert!(watched.contains(&canon_root.join("src").join("nested")));
    }
    assert!(
        !watched.contains(&canon_root.join("__pycache__")),
        "__pycache__ excluded via .boxignore must never receive an inotify watch"
    );
    assert!(
        !watched.contains(&canon_root.join("build")),
        "build/ excluded via .boxignore must never receive an inotify watch"
    );
    assert!(!watched.contains(&canon_root.join("build").join("out")));

    // Editing a file inside `.boxignore`d `__pycache__` emits zero triggers.
    fs::write(root_dir.join("__pycache__/mod.cpython-312.pyc"), b"pyc").unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(200), rx.recv())
            .await
            .is_err(),
        "events inside .boxignore directories must not fire watch triggers"
    );

    // Editing a regular file inside `src/` emits `dirty_prefixes == ["src"]` AND `shallow_dirs == ["src"]`.
    fs::write(
        root_dir.join("src/main.rs"),
        b"fn main() { println!(\"hi\"); }\n",
    )
    .unwrap();
    let trig = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("expected WatchTrigger for src/main.rs")
        .unwrap();
    assert_eq!(trig.root_id, root.id);
    assert!(!trig.full_root_scan);
    assert_eq!(trig.dirty_prefixes, vec!["src".to_string()]);
    assert_eq!(trig.shallow_dirs, vec!["src".to_string()]);

    watcher.shutdown();
}

#[tokio::test]
async fn test_coalesce_shallow_vs_deep_prefixes_overflow_and_sub_boxignore_preservation() {
    // 1. Shallow parent `"Projects"` must NEVER swallow shallow child `"Projects/sub"`,
    //    whereas deep `"Projects"` DOES coalesce `"Projects/sub"`.
    let (all_shallow, shallow_only) = coalesce_dirty_and_shallow_prefixes(
        std::iter::empty::<String>(),
        ["Projects".to_string(), "Projects/sub".to_string()],
    );
    assert_eq!(
        all_shallow,
        vec!["Projects".to_string(), "Projects/sub".to_string()]
    );
    assert_eq!(
        shallow_only,
        vec!["Projects".to_string(), "Projects/sub".to_string()]
    );

    let (all_deep, shallow_after_deep) =
        coalesce_dirty_and_shallow_prefixes(["Projects".to_string()], ["Projects/sub".to_string()]);
    assert_eq!(all_deep, vec!["Projects".to_string()]);
    assert!(shallow_after_deep.is_empty());

    // 2. `PendingWatchSummary` must NOT mark an already-tracked sibling subfolder `Syncing`
    //    when only its parent is in `shallow_dirs` or `shallow_root_scan`.
    let summary = PendingWatchSummary {
        prefixes: HashSet::from(["Projects".to_string()]),
        shallow_dirs: HashSet::from(["Projects".to_string()]),
        shallow_root_scan: true,
        full_root_scan: false,
    };
    assert!(summary.overlaps_rel_path("Projects"));
    assert!(summary.overlaps_rel_path_for_tracked_dir("Projects"));
    assert!(summary.overlaps_rel_path("Projects/readme.txt"));
    assert!(!summary.overlaps_rel_path_for_tracked_dir("Projects/UntouchedSub"));
    assert!(!summary.overlaps_rel_path("Projects/UntouchedSub/deep.txt"));
    assert!(!summary.overlaps_rel_path_for_tracked_dir("TopExistingDir"));

    // 3. Pre-existing `sub/.boxignore` is respected on startup, preserved across root
    //    exclusion updates, and 40+ top-level file bursts fold into `shallow_root_scan`
    //    without dropping deep `"Projects/sub"` edits!
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
    let mounts = MountTable::from_mount_points(["/"]);
    let root_dir = tmp.path().join("BoxSubIgnore");
    fs::create_dir_all(root_dir.join("Projects/sub")).unwrap();
    fs::create_dir_all(root_dir.join("Projects/ignored_cache")).unwrap();
    fs::write(root_dir.join("Projects/.boxignore"), "ignored_cache/\n").unwrap();

    let root = initialize_sync_root(
        &store,
        &mounts,
        "0",
        "BoxSubIgnore",
        SyncMode::ActiveTwoWay,
        &root_dir,
        None,
    )
    .unwrap();

    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut watcher =
        ActiveFolderWatcher::start(Duration::from_millis(120), tx, Arc::clone(&store)).unwrap();
    let roots = vec![root.clone()];
    watcher
        .sync_roots_with_exclusions(&roots, &HashMap::new())
        .unwrap();

    let canon_root = openboxsync_core::platform::strip_windows_extended_prefix_path(
        &fs::canonicalize(&root_dir).unwrap(),
    );
    #[cfg(not(windows))]
    assert!(watcher
        .watched_dir_paths(root.id)
        .contains(&canon_root.join("Projects").join("sub")));
    assert!(
        !watcher
            .watched_dir_paths(root.id)
            .contains(&canon_root.join("Projects").join("ignored_cache")),
        "pre-existing Projects/.boxignore must skip watching Projects/ignored_cache"
    );

    // Updating SQLite exclusions must retain cached `Projects/.boxignore` rules!
    watcher.update_root_exclusions_and_unwatch(root.id, &roots, &[]);
    fs::write(root_dir.join("Projects/ignored_cache/skip.bin"), b"x").unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(220), rx.recv())
            .await
            .is_err(),
        "Projects/.boxignore must remain active after update_root_exclusions_and_unwatch"
    );

    // Burst 40 top-level files + edit inside `Projects/sub/spec.md` + `Projects/readme.md`:
    // top-level leaf files fold into `shallow_root_scan = true` while BOTH `Projects` and
    // `Projects/sub` remain in `dirty_prefixes`!
    for i in 0..40 {
        fs::write(root_dir.join(format!("top_{i}.txt")), b"t").unwrap();
    }
    fs::write(root_dir.join("Projects/readme.md"), b"r").unwrap();
    fs::write(root_dir.join("Projects/sub/spec.md"), b"s").unwrap();

    let burst_trig = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("expected burst WatchTrigger")
        .unwrap();
    assert!(!burst_trig.full_root_scan);
    assert!(burst_trig.shallow_root_scan);
    assert!(burst_trig.dirty_prefixes.contains(&"Projects".to_string()));
    assert!(burst_trig
        .dirty_prefixes
        .contains(&"Projects/sub".to_string()));

    watcher.shutdown();
}

#[tokio::test]
async fn test_lazy_inotify_instance_allocated_only_when_active_two_way_roots_exist() {
    let tmp = tempfile::TempDir::new().unwrap();
    let active_dir = tmp.path().join("active");
    let backup_dir = tmp.path().join("backup");
    fs::create_dir_all(&active_dir).unwrap();
    fs::create_dir_all(&backup_dir).unwrap();

    let paths = openboxsync_core::paths::AppPaths::from_root(tmp.path().join("state"));
    paths.ensure_dirs().unwrap();
    let store = Arc::new(openboxsync_core::db::StateStore::open_in_app_paths(&paths).unwrap());
    let mounts = MountTable::from_mount_points(["/"]);
    let backup_root = openboxsync_core::startup::initialize_sync_root(
        &store,
        &mounts,
        "b1",
        "BackupOnly",
        SyncMode::BackupUploadOnly,
        &backup_dir,
        None,
    )
    .unwrap();
    let active_root = openboxsync_core::startup::initialize_sync_root(
        &store,
        &mounts,
        "a1",
        "Active",
        SyncMode::ActiveTwoWay,
        &active_dir,
        None,
    )
    .unwrap();

    let (tx, _rx) = mpsc::unbounded_channel();
    let mut watcher =
        ActiveFolderWatcher::start(Duration::from_millis(80), tx, Arc::clone(&store)).unwrap();
    assert!(
        !watcher.has_live_inotify_instance(),
        "startup before watching ActiveTwoWay roots must hold 0 kernel inotify instances"
    );

    // Syncing only non-inotify roots keeps 0 kernel inotify instances.
    watcher
        .sync_roots(std::slice::from_ref(&backup_root))
        .unwrap();
    assert!(!watcher.has_live_inotify_instance());

    // Adding an ActiveTwoWay root lazily opens 1 kernel inotify instance.
    watcher
        .sync_roots(&[backup_root.clone(), active_root])
        .unwrap();
    assert!(watcher.has_live_inotify_instance());

    // Removing/pausing ActiveTwoWay roots drops the kernel inotify instance back to 0.
    watcher.sync_roots(&[backup_root]).unwrap();
    assert!(!watcher.has_live_inotify_instance());

    watcher.shutdown();
}

#[tokio::test]
async fn test_removing_subdir_with_boxignore_prunes_stale_ignore_cache_rules() {
    let tmp = tempfile::TempDir::new().unwrap();
    let root_dir = tmp.path().join("BoxPruneIgnore");
    fs::create_dir_all(root_dir.join("sub/secret")).unwrap();
    fs::write(root_dir.join("sub/.boxignore"), "secret/\n").unwrap();
    fs::write(root_dir.join("sub/secret/old.txt"), b"ignored").unwrap();

    let paths = openboxsync_core::paths::AppPaths::from_root(tmp.path().join("state"));
    paths.ensure_dirs().unwrap();
    let store = Arc::new(openboxsync_core::db::StateStore::open_in_app_paths(&paths).unwrap());
    let mounts = MountTable::from_mount_points(["/"]);
    let root = openboxsync_core::startup::initialize_sync_root(
        &store,
        &mounts,
        "0",
        "BoxPruneIgnore",
        SyncMode::ActiveTwoWay,
        &root_dir,
        None,
    )
    .unwrap();

    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut watcher =
        ActiveFolderWatcher::start(Duration::from_millis(80), tx, Arc::clone(&store)).unwrap();
    watcher
        .sync_roots_with_exclusions(std::slice::from_ref(&root), &HashMap::new())
        .unwrap();

    // Confirm `sub/secret` starts ignored by `sub/.boxignore`.
    fs::write(root_dir.join("sub/secret/still_ignored.txt"), b"x").unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(220), rx.recv())
            .await
            .is_err(),
        "sub/secret must initially be ignored by sub/.boxignore"
    );

    // Remove `sub/` entirely -> `RefreshAfterRenameOrRemove` must prune `sub` from
    // `boxignore_cache` and rebuild `ignore_filter` from `base_ignore`.
    fs::remove_dir_all(root_dir.join("sub")).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await;
    // Drain any follow-up removal notifications and let dynamic watch refresh finish.
    tokio::time::sleep(Duration::from_millis(150)).await;
    while rx.try_recv().is_ok() {}

    // Recreate `sub/secret/` WITHOUT `.boxignore` and write a file inside it: the watcher
    // must now detect it rather than silently ignoring it via stale cached rules!
    fs::create_dir_all(root_dir.join("sub/secret")).unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    while rx.try_recv().is_ok() {}
    fs::write(root_dir.join("sub/secret/live.txt"), b"visible").unwrap();

    let trig = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("expected watch trigger after stale subdir .boxignore was pruned")
        .unwrap();
    assert!(
        trig.full_root_scan
            || trig
                .dirty_prefixes
                .iter()
                .any(|p| p == "sub" || p == "sub/secret"),
        "expected trigger covering sub/secret, got: {trig:?}"
    );

    watcher.shutdown();
}

/// A watched two-way folder with `Docs/Work/plan.txt`.
struct Watched {
    tmp: TempDir,
    root: SyncRoot,
    watcher: ActiveFolderWatcher,
    triggers: mpsc::UnboundedReceiver<WatchTrigger>,
}

impl Watched {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
        let mounts = MountTable::from_mount_points(["/"]);
        let dir = tmp.path().join("Box");
        fs::create_dir_all(dir.join("Docs/Work")).unwrap();
        fs::write(dir.join("Docs/Work/plan.txt"), b"plan").unwrap();
        let mode = SyncMode::ActiveTwoWay;
        let root = initialize_sync_root(&store, &mounts, "100", "Box", mode, &dir, None).unwrap();
        let (tx, triggers) = mpsc::unbounded_channel();
        let mut watcher = ActiveFolderWatcher::start(Duration::from_millis(50), tx, store).unwrap();
        watcher.sync_roots(std::slice::from_ref(&root)).unwrap();
        Self {
            tmp,
            root,
            watcher,
            triggers,
        }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.tmp.path().join("Box").join(rel)
    }

    async fn is_noticed(&mut self, rel: &str) -> bool {
        tokio::time::sleep(Duration::from_millis(400)).await;
        while self.triggers.try_recv().is_ok() {}
        fs::write(self.path(rel), b"new").unwrap();
        tokio::time::timeout(Duration::from_secs(1), self.triggers.recv())
            .await
            .is_ok()
    }
}

/// `change` is finished before the program gets to look at the first part of it.
fn at_once(watched: &Watched, change: impl FnOnce()) {
    let lock = Arc::clone(&watched.watcher.watch_ops_lock);
    let _busy = lock.lock().unwrap();
    change();
    std::thread::sleep(Duration::from_millis(100));
}

#[tokio::test(flavor = "multi_thread")]
async fn test_a_folder_replaced_at_once_is_still_watched() {
    let mut watched = Watched::new();
    let (docs, work) = (watched.path("Docs"), watched.path("Docs/Work"));
    at_once(&watched, || {
        fs::remove_dir_all(&docs).unwrap();
        fs::create_dir_all(&work).unwrap();
    });
    assert!(
        watched.is_noticed("Docs/new.txt").await,
        "deleted, made again"
    );
    assert!(watched.is_noticed("Docs/Work/new.txt").await, "one below");

    let old = watched.path("Old");
    at_once(&watched, || {
        fs::rename(&docs, &old).unwrap();
        fs::create_dir_all(&work).unwrap();
    });
    for rel in [
        "Docs/a.txt",
        "Docs/Work/a.txt",
        "Old/a.txt",
        "Old/Work/a.txt",
    ] {
        assert!(watched.is_noticed(rel).await, "{rel} after a rename");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_a_root_that_was_away_for_a_moment_is_watched_again() {
    let mut watched = Watched::new();
    let (root, away) = (watched.path(""), watched.tmp.path().join("away"));
    fs::rename(&root, &away).unwrap();
    fs::create_dir_all(watched.path("Docs/Work")).unwrap();
    let roots = std::slice::from_ref(&watched.root);
    watched.watcher.sync_roots(roots).unwrap();
    for rel in ["a.txt", "Docs/a.txt", "Docs/Work/a.txt"] {
        assert!(watched.is_noticed(rel).await, "{rel}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_fast_same_name_folder_swap_from_outside_rebinds_nested_watches() {
    let mut watched = Watched::new();
    let (docs, work) = (watched.path("Docs"), watched.path("Docs/Work"));
    let staging = watched.tmp.path().join("staging_docs");
    fs::create_dir_all(staging.join("Work")).unwrap();
    let old_outside = watched.tmp.path().join("old_docs");

    // Swap `Docs` (including nested `Docs/Work`) with a pre-populated staging directory of
    // the exact same layout while watch processing is held back so both renames complete
    // before the watcher inspects disk.
    at_once(&watched, || {
        fs::rename(&docs, &old_outside).unwrap();
        fs::rename(&staging, &docs).unwrap();
    });

    assert!(work.is_dir());
    assert!(
        watched.is_noticed("Docs/after_swap.txt").await,
        "swapped folder must receive events after same-name replacement"
    );
    assert!(
        watched.is_noticed("Docs/Work/after_swap.txt").await,
        "nested subfolder inside swapped folder must rebind watch via (dev, ino)"
    );
}

#[test]
fn test_dirs_to_watch_skips_unchanged_dirs_and_rebinds_changed_inode() {
    let mut watched = BTreeMap::new();
    watched.insert(PathBuf::from("/root"), Some((1, 100)));
    watched.insert(PathBuf::from("/root/a"), Some((1, 101)));
    watched.insert(PathBuf::from("/root/b"), Some((1, 102)));

    let mut desired = watched.clone();
    // Unchanged sync: zero rebinds, zero adds!
    let (rebind, add) = dirs_to_watch(&desired, &watched);
    assert!(rebind.is_empty());
    assert!(add.is_empty());

    // Swap `/root/a` to a new inode and add `/root/c`:
    desired.insert(PathBuf::from("/root/a"), Some((1, 999)));
    desired.insert(PathBuf::from("/root/c"), Some((1, 103)));
    let (rebind, add) = dirs_to_watch(&desired, &watched);
    #[cfg(not(windows))]
    assert_eq!(rebind, vec![PathBuf::from("/root/a")]);
    #[cfg(windows)]
    assert!(rebind.is_empty());
    assert_eq!(add, vec![PathBuf::from("/root/c")]);
}
