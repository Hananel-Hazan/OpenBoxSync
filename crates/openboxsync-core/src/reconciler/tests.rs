use super::planner::coalesce_rel_prefixes;
use super::*;

fn sample_policy() -> ReconcilePolicy {
    ReconcilePolicy {
        large_conflict_threshold_bytes: DEFAULT_LARGE_CONFLICT_BYTES,
        max_local_deletes_per_batch: 50,
        low_freq_scan_interval: DEFAULT_LOW_FREQ_SCAN_INTERVAL,
        hostname: "thinkpad".to_string(),
        today: NaiveDate::from_ymd_opt(2026, 11, 26),
    }
}

fn base_item(id: &str, rel: &str, size: i64, dev: i64, ino: i64) -> TrackedItem {
    TrackedItem {
        box_id: id.to_string(),
        sync_root_id: 1,
        parent_box_id: Some("0".to_string()),
        item_type: ItemType::File,
        rel_path: rel.to_string(),
        name: Path::new(rel)
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_string(),
        size,
        sha1: Some(format!("{id:0>40}")),
        etag: Some("e1".to_string()),
        remote_modified_at: None,
        local_mtime_ns: Some(1_000),
        local_dev: Some(dev),
        local_ino: Some(ino),
        sync_state: SyncState::Synced,
        last_synced_at: None,
        updated_at: String::new(),
        remote_name: None,
    }
}

#[test]
fn test_format_conflict_filename_with_and_without_extension() {
    let d = NaiveDate::from_ymd_opt(2026, 11, 26).unwrap();
    assert_eq!(
        format_conflict_filename("report.pdf", d, "linux-box"),
        "report (conflicted copy 2026-11-26 linux-box).pdf"
    );
    assert_eq!(
        format_conflict_filename("Makefile", d, "linux box"),
        "Makefile (conflicted copy 2026-11-26 linux-box)"
    );
    assert_eq!(
        format_conflict_rel_path("sub/data.tar.gz", d, "host1"),
        "sub/data.tar (conflicted copy 2026-11-26 host1).gz"
    );
}

#[test]
fn test_conflict_threshold_500mb_split() {
    let policy = sample_policy();
    let small_base = base_item("f1", "small.bin", 100, 1, 10);
    let small_local = LocalSnapshotEntry {
        rel_path: "small.bin".to_string(),
        name: "small.bin".to_string(),
        item_type: ItemType::File,
        size: 120,
        mtime_ns: 2_000,
        dev: Some(1),
        ino: Some(10),
        sha1: None,
        remote_name: None,
    };
    let small_remote = RemoteSnapshotEntry {
        box_id: "f1".to_string(),
        parent_box_id: Some("0".to_string()),
        rel_path: "small.bin".to_string(),
        name: "small.bin".to_string(),
        item_type: ItemType::File,
        size: 130,
        sha1: Some("b".repeat(40)),
        etag: Some("e2".to_string()),
        modified_at: None,
        content_modified_at: None,
    };

    let out_small = reconcile_three_way(
        1,
        &[small_base],
        &[small_local],
        &[small_remote],
        &policy,
        |_| None,
    );
    assert!(matches!(
        out_small,
        ReconcileOutcome::Planned { ref actions }
        if matches!(actions.as_slice(), [SyncAction::ResolveSmallConflict { conflict_rel_path, .. }] if conflict_rel_path == "small (conflicted copy 2026-11-26 thinkpad).bin")
    ));

    let large_base = base_item("f2", "huge.tar", 500 * 1024 * 1024, 1, 20);
    let large_local = LocalSnapshotEntry {
        rel_path: "huge.tar".to_string(),
        name: "huge.tar".to_string(),
        item_type: ItemType::File,
        size: 500 * 1024 * 1024 + 1,
        mtime_ns: 2_000,
        dev: Some(1),
        ino: Some(20),
        sha1: None,
        remote_name: None,
    };
    let large_remote = RemoteSnapshotEntry {
        box_id: "f2".to_string(),
        parent_box_id: Some("0".to_string()),
        rel_path: "huge.tar".to_string(),
        name: "huge.tar".to_string(),
        item_type: ItemType::File,
        size: 500 * 1024 * 1024 + 2,
        sha1: Some("c".repeat(40)),
        etag: Some("e2".to_string()),
        modified_at: None,
        content_modified_at: None,
    };

    let out_large = reconcile_three_way(
        1,
        &[large_base],
        &[large_local],
        &[large_remote],
        &policy,
        |_| None,
    );
    assert!(matches!(
        out_large,
        ReconcileOutcome::Planned { ref actions }
        if matches!(actions.as_slice(), [SyncAction::FlagLargeConflict { box_id, .. }] if box_id == "f2")
    ));
}

#[test]
fn test_mass_delete_circuit_breaker_at_50_vs_51() {
    let policy = sample_policy();
    let make_pair = |n: usize| {
        let base: Vec<_> = (0..n)
            .map(|i| {
                base_item(
                    &format!("f{i}"),
                    &format!("doc_{i}.txt"),
                    10,
                    1,
                    i as i64 + 1,
                )
            })
            .collect();
        let remote: Vec<_> = (0..n)
            .map(|i| RemoteSnapshotEntry {
                box_id: format!("f{i}"),
                parent_box_id: Some("0".to_string()),
                rel_path: format!("doc_{i}.txt"),
                name: format!("doc_{i}.txt"),
                item_type: ItemType::File,
                size: 10,
                sha1: base[i].sha1.clone(),
                etag: Some("e1".to_string()),
                modified_at: None,
                content_modified_at: None,
            })
            .collect();
        (base, remote)
    };

    let (base50, remote50) = make_pair(50);
    let ok50 = reconcile_three_way(1, &base50, &[], &remote50, &policy, |_| None);
    assert!(matches!(ok50, ReconcileOutcome::Planned { ref actions } if actions.len() == 50));

    let (base51, remote51) = make_pair(51);
    let tripped = reconcile_three_way(1, &base51, &[], &remote51, &policy, |_| None);
    assert!(matches!(
        tripped,
        ReconcileOutcome::CircuitBreakerTripped {
            detected_file_deletes: 51,
            limit: 50,
            ..
        }
    ));
}

#[test]
fn test_format_readonly_copy_filename_and_unique_collision_suffix() {
    let d = NaiveDate::from_ymd_opt(2026, 11, 29).unwrap();
    assert_eq!(
        format_readonly_copy_filename("budget.xlsx", d, "thinkpad"),
        "budget (read-only local copy 2026-11-29 thinkpad).xlsx"
    );
    assert_eq!(
        format_readonly_copy_filename("README", d, "lab ws"),
        "README (read-only local copy 2026-11-29 lab-ws)"
    );

    let tmp = tempfile::TempDir::new().unwrap();
    let sub = tmp.path().join("shared");
    fs::create_dir_all(&sub).unwrap();
    let first = unique_readonly_copy_rel_path(tmp.path(), "shared/spec.pdf", d, "host1");
    assert_eq!(
        first,
        "shared/spec (read-only local copy 2026-11-29 host1).pdf"
    );
    fs::write(tmp.path().join(&first), b"v1").unwrap();
    let second = unique_readonly_copy_rel_path(tmp.path(), "shared/spec.pdf", d, "host1");
    assert_eq!(
        second,
        "shared/spec (read-only local copy 2026-11-29 host1 2).pdf"
    );
}

#[test]
fn test_reconcile_three_way_disables_dev_ino_move_on_non_posix_fs_but_keeps_sha1_move() {
    let policy = sample_policy();

    // Scenario:
    // - `alpha.txt` (10 B, sha1 = "a"*40, synthetic dev=42, ino=777) was deleted locally on exFAT,
    //   and exFAT recycled synthetic `(dev=42, ino=777)` onto brand-new `beta.txt` (99 B, sha1 = "b"*40).
    // - `gamma.txt` (25 B, sha1 = "c"*40, synthetic dev=42, ino=100) was moved locally to
    //   `archive/gamma.txt` where exFAT assigned a brand-new synthetic inode `9999`!
    let mut base_alpha = base_item("f-alpha", "alpha.txt", 10, 42, 777);
    base_alpha.sha1 = Some("a".repeat(40));
    let mut base_gamma = base_item("f-gamma", "gamma.txt", 25, 42, 100);
    base_gamma.sha1 = Some("c".repeat(40));

    let remotes = vec![
        RemoteSnapshotEntry {
            box_id: "f-alpha".to_string(),
            parent_box_id: Some("0".to_string()),
            rel_path: "alpha.txt".to_string(),
            name: "alpha.txt".to_string(),
            item_type: ItemType::File,
            size: 10,
            sha1: Some("a".repeat(40)),
            etag: Some("e1".to_string()),
            modified_at: None,
            content_modified_at: None,
        },
        RemoteSnapshotEntry {
            box_id: "f-gamma".to_string(),
            parent_box_id: Some("0".to_string()),
            rel_path: "gamma.txt".to_string(),
            name: "gamma.txt".to_string(),
            item_type: ItemType::File,
            size: 25,
            sha1: Some("c".repeat(40)),
            etag: Some("e1".to_string()),
            modified_at: None,
            content_modified_at: None,
        },
        RemoteSnapshotEntry {
            box_id: "fld-arch".to_string(),
            parent_box_id: Some("0".to_string()),
            rel_path: "archive".to_string(),
            name: "archive".to_string(),
            item_type: ItemType::Folder,
            size: 0,
            sha1: None,
            etag: Some("e1".to_string()),
            modified_at: None,
            content_modified_at: None,
        },
    ];
    let mut base_arch = base_item("fld-arch", "archive", 0, 42, 50);
    base_arch.item_type = ItemType::Folder;
    base_arch.sha1 = None;

    let locals = vec![
        LocalSnapshotEntry {
            rel_path: "archive".to_string(),
            name: "archive".to_string(),
            item_type: ItemType::Folder,
            size: 0,
            mtime_ns: 1_000,
            dev: Some(42),
            ino: Some(50),
            sha1: None,
            remote_name: None,
        },
        LocalSnapshotEntry {
            rel_path: "beta.txt".to_string(),
            name: "beta.txt".to_string(),
            item_type: ItemType::File,
            size: 99,
            mtime_ns: 5_000,
            dev: Some(42),
            ino: Some(777), // Recycled synthetic inode!
            sha1: None,
            remote_name: None,
        },
        LocalSnapshotEntry {
            rel_path: "archive/gamma.txt".to_string(),
            name: "gamma.txt".to_string(),
            item_type: ItemType::File,
            size: 25,
            mtime_ns: 1_000,
            dev: Some(42),
            ino: Some(9999), // Changed synthetic inode on exFAT move!
            sha1: None,
            remote_name: None,
        },
    ];

    let outcome = reconcile_three_way_with_inode_policy(
        1,
        &[base_arch, base_alpha, base_gamma],
        &locals,
        &remotes,
        &policy,
        false, // trust_local_inodes = false (exFAT/NTFS/FUSE)
        |rel| match rel {
            "beta.txt" => Some("b".repeat(40)),
            "archive/gamma.txt" => Some("c".repeat(40)),
            _ => None,
        },
    );

    let ReconcileOutcome::Planned { actions } = outcome else {
        panic!("expected Planned outcome");
    };

    // Must NOT emit a false RemoteMoveRename for `f-alpha` -> `beta.txt`!
    assert!(!actions.iter().any(|a| matches!(
        a,
        SyncAction::RemoteMoveRename { box_id, .. } if box_id == "f-alpha"
    )));
    // Must emit DeleteRemote for `f-alpha` and UploadNewFile for `beta.txt`:
    assert!(actions.iter().any(|a| matches!(
        a,
        SyncAction::DeleteRemote { box_id, rel_path, .. }
            if box_id == "f-alpha" && rel_path == "alpha.txt"
    )));
    assert!(actions.iter().any(|a| matches!(
        a,
        SyncAction::UploadNewFile { local } if local.rel_path == "beta.txt"
    )));
    // And MUST still infer `gamma.txt` -> `archive/gamma.txt` via `(size, sha1)` without re-upload!
    assert!(actions.iter().any(|a| matches!(
            a,
            SyncAction::RemoteMoveRename {
                box_id,
                from_rel_path,
                to_rel_path,
                ..
            } if box_id == "f-gamma" && from_rel_path == "gamma.txt" && to_rel_path == "archive/gamma.txt"
        )));
}

#[test]
fn test_coalesce_rel_prefixes_handles_dash_slash_ordering_and_scales_linearly() {
    // '-' (0x2D) sorts before '/' (0x2F), so `"a-b"` sits between `"a"` and `"a/c"`.
    let tricky = vec![
        "a/c/d.txt".to_string(),
        "a-b/x.txt".to_string(),
        "a".to_string(),
        "a-b".to_string(),
        "a.bak".to_string(),
    ];
    assert_eq!(
        coalesce_rel_prefixes(&tricky),
        Some(vec![
            "a".to_string(),
            "a-b".to_string(),
            "a.bak".to_string()
        ])
    );

    // 50,000 distinct topmost prefixes + 50,000 descendants: old O(N*M) took minutes;
    // HashSet ancestor lookup finishes in well under 2 seconds even in debug builds.
    let mut big = Vec::with_capacity(100_000);
    for i in 0..50_000usize {
        big.push(format!("user/dir_{i:05}"));
        big.push(format!("user/dir_{i:05}/nested/file.dat"));
    }
    let started = std::time::Instant::now();
    let out = coalesce_rel_prefixes(&big).unwrap();
    let elapsed = started.elapsed();
    assert_eq!(out.len(), 50_000);
    assert!(
        elapsed < Duration::from_secs(3),
        "coalesce_rel_prefixes regressed to O(N^2): took {elapsed:?} for 100k paths"
    );
}

#[test]
fn test_daily_scan_is_due_after_a_day_and_when_the_last_one_lies_in_the_future() {
    let now = Utc::now();
    let is_due = |last_scan: Option<DateTime<Utc>>| {
        let root = SyncRoot {
            id: 1,
            box_folder_id: "10".to_string(),
            name: "Archive".to_string(),
            sync_mode: SyncMode::LowFreqClone,
            local_path: "/archive".to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
            last_full_scan_at: last_scan.map(|t| t.to_rfc3339()),
            created_at: String::new(),
            updated_at: String::new(),
        };
        is_low_freq_scan_due(&root, now, &sample_policy())
    };
    assert!(is_due(None));
    assert!(!is_due(Some(now - ChronoDuration::hours(1))));
    assert!(is_due(Some(now - ChronoDuration::hours(25))));
    assert!(!is_due(Some(now + ChronoDuration::minutes(5))));
    assert!(is_due(Some(now + ChronoDuration::days(365))));
}

#[test]
fn test_reconcile_three_way_local_move_and_replacement_at_vacated_path_uploads_replacement() {
    let policy = sample_policy();
    let old_sha = "1".repeat(40);
    let new_sha = "2".repeat(40);
    let base_a = TrackedItem {
        sha1: Some(old_sha.clone()),
        etag: Some("1".to_string()),
        local_mtime_ns: Some(500),
        ..base_item("f-a", "mine/a.bin", 100, 42, 1001)
    };
    let remotes = vec![RemoteSnapshotEntry {
        box_id: "f-a".to_string(),
        parent_box_id: Some("0".to_string()),
        rel_path: "mine/a.bin".to_string(),
        name: "a.bin".to_string(),
        item_type: ItemType::File,
        size: 100,
        sha1: Some(old_sha.clone()),
        etag: Some("1".to_string()),
        modified_at: None,
        content_modified_at: None,
    }];
    // User moved `mine/a.bin` -> `mine/b.bin` (same inode, unchanged content) AND created a brand-
    // new `mine/a.bin` (different inode & content) in the same debounce window.
    let locals = vec![
        LocalSnapshotEntry {
            rel_path: "mine/a.bin".to_string(),
            name: "a.bin".to_string(),
            item_type: ItemType::File,
            size: 250,
            mtime_ns: 900,
            dev: Some(42),
            ino: Some(2002),
            sha1: Some(new_sha),
            remote_name: None,
        },
        LocalSnapshotEntry {
            rel_path: "mine/b.bin".to_string(),
            name: "b.bin".to_string(),
            item_type: ItemType::File,
            size: 100,
            mtime_ns: 500,
            dev: Some(42),
            ino: Some(1001),
            sha1: Some(old_sha),
            remote_name: None,
        },
    ];

    let outcome = reconcile_three_way(1, &[base_a], &locals, &remotes, &policy, |_| None);
    let ReconcileOutcome::Planned { actions } = outcome else {
        panic!("expected Planned outcome");
    };
    assert!(
        actions.iter().any(|a| matches!(
            a,
            SyncAction::RemoteMoveRename {
                box_id,
                from_rel_path,
                to_rel_path,
                ..
            } if box_id == "f-a" && from_rel_path == "mine/a.bin" && to_rel_path == "mine/b.bin"
        )),
        "expected RemoteMoveRename mine/a.bin -> mine/b.bin, got {actions:?}"
    );
    assert!(
        actions.iter().any(|a| matches!(
            a,
            SyncAction::UploadNewFile { local } if local.rel_path == "mine/a.bin" && local.size == 250
        )),
        "replacement file at vacated path mine/a.bin must be uploaded, got {actions:?}"
    );
}

#[test]
fn test_reconcile_three_way_atomic_replace_with_recycled_inode_never_hijacks_box_id() {
    let policy = sample_policy();
    let old_sha = "a".repeat(40);
    let saved_sha = "b".repeat(40);
    let unrelated_sha = "c".repeat(40);
    let base_m12 = TrackedItem {
        sha1: Some(old_sha.clone()),
        etag: Some("3".to_string()),
        local_mtime_ns: Some(500),
        ..base_item("f-m12", "mine/m12.bin", 13_532, 42, 7777)
    };
    let remotes = vec![RemoteSnapshotEntry {
        box_id: "f-m12".to_string(),
        parent_box_id: Some("0".to_string()),
        rel_path: "mine/m12.bin".to_string(),
        name: "m12.bin".to_string(),
        item_type: ItemType::File,
        size: 13_532,
        sha1: Some(old_sha),
        etag: Some("3".to_string()),
        modified_at: None,
        content_modified_at: None,
    }];
    // Atomic save replaced `mine/m12.bin` with a new inode (8888), freeing inode 7777, and the
    // filesystem recycled inode 7777 for a brand-new unrelated file `mine/d2/new-1.bin`.
    let locals = vec![
        LocalSnapshotEntry {
            rel_path: "mine/d2/new-1.bin".to_string(),
            name: "new-1.bin".to_string(),
            item_type: ItemType::File,
            size: 45_000,
            mtime_ns: 910,
            dev: Some(42),
            ino: Some(7777),
            sha1: Some(unrelated_sha),
            remote_name: None,
        },
        LocalSnapshotEntry {
            rel_path: "mine/m12.bin".to_string(),
            name: "m12.bin".to_string(),
            item_type: ItemType::File,
            size: 36_964,
            mtime_ns: 900,
            dev: Some(42),
            ino: Some(8888),
            sha1: Some(saved_sha),
            remote_name: None,
        },
    ];

    let outcome = reconcile_three_way(1, &[base_m12], &locals, &remotes, &policy, |_| None);
    let ReconcileOutcome::Planned { actions } = outcome else {
        panic!("expected Planned outcome");
    };
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, SyncAction::RemoteMoveRename { .. })),
        "recycled inode after atomic save must not hijack Box ID via RemoteMoveRename: {actions:?}"
    );
    assert!(
        actions.iter().any(|a| matches!(
            a,
            SyncAction::UploadFileVersion { box_id, local, .. }
                if box_id == "f-m12" && local.rel_path == "mine/m12.bin" && local.size == 36_964
        )),
        "atomically saved mine/m12.bin must upload a new version of f-m12: {actions:?}"
    );
    assert!(
        actions.iter().any(|a| matches!(
            a,
            SyncAction::UploadNewFile { local }
                if local.rel_path == "mine/d2/new-1.bin" && local.size == 45_000
        )),
        "unrelated file reusing freed inode must upload as a new file: {actions:?}"
    );
}
