#[cfg(test)]
mod fast_root_priority_tests {
    use super::super::super::*;
    use super::super::low_freq::*;
    use super::super::*;
    use openboxsync_core::db::{ItemType, NewSyncRoot, SyncState, TrackedItem};
    use tempfile::TempDir;

    #[test]
    fn test_order_due_low_freq_roots_prioritizes_small_initial_and_explicit_priority() {
        let tmp = TempDir::new().unwrap();
        let store = StateStore::open_in_memory().unwrap();

        let big_home = tmp.path().join("home");
        let big_disk = tmp.path().join("data1");
        let small_etc = tmp.path().join("etc");
        let low_archive = tmp.path().join("archive");
        std::fs::create_dir_all(&big_home).unwrap();
        std::fs::create_dir_all(&big_disk).unwrap();
        std::fs::create_dir_all(&small_etc).unwrap();
        std::fs::create_dir_all(&low_archive).unwrap();

        // Populate `home` and `data1` past a 2,000-entry probe cap while `etc` and `archive`
        // stay small (< 20 entries). Also verify that the default 10,000-entry cap classifies a
        // realistic ~3,600-entry `/etc` root as fast and that startup re-ranking updates stale
        // queued priorities cleanly.
        for idx in 0..2_050usize {
            std::fs::write(big_home.join(format!("h_{idx}.txt")), b"x").unwrap();
            std::fs::write(big_disk.join(format!("d_{idx}.txt")), b"y").unwrap();
        }
        for idx in 0..10usize {
            std::fs::write(small_etc.join(format!("cfg_{idx}.conf")), b"z").unwrap();
            std::fs::write(low_archive.join(format!("old_{idx}.dat")), b"a").unwrap();
        }

        let r_home = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "b-home".to_string(),
                name: "home".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: big_home.to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "u-home".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        let r_disk = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "b-disk".to_string(),
                name: "data1".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: big_disk.to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "u-disk".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        let r_etc = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "b-etc".to_string(),
                name: "etc".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: small_etc.to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "u-etc".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        let r_archive = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "b-arch".to_string(),
                name: "archive".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: low_archive.to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "u-arch".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        // Mark `home` as already partially synced (resuming) and `archive` as explicit Low priority.
        let now = format_utc(Utc::now());
        store
            .upsert_tracked_item(&TrackedItem {
                box_id: "f-1".to_string(),
                sync_root_id: r_home.id,
                parent_box_id: Some("b-home".to_string()),
                item_type: ItemType::File,
                rel_path: "h_0.txt".to_string(),
                name: "h_0.txt".to_string(),
                size: 1,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: Some(now.clone()),
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now,
                remote_name: None,
            })
            .unwrap();
        store
            .set_root_scan_priority(r_archive.id, RootScanPriority::Low)
            .unwrap();

        let ordered = order_due_low_freq_roots_for_enqueue_with_caps(
            &store,
            vec![
                r_disk.clone(),
                r_home.clone(),
                r_archive.clone(),
                r_etc.clone(),
            ],
            2_000,
            Duration::from_secs(5),
        );
        let summary: Vec<(String, i32)> = ordered
            .iter()
            .map(|(r, prio)| (r.name.clone(), *prio))
            .collect();
        // Expected order:
        // 1. `etc` (small uncompleted initial root -> priority 3)
        // 2. `home` (large resuming root with tracked_items=1 -> priority 4)
        // 3. `data1` (large untouched root -> priority 4)
        // 4. `archive` (explicit Low priority -> priority 5)
        assert_eq!(
            summary,
            vec![
                ("etc".to_string(), OP_PRIORITY_HEAVY_BACKGROUND),
                ("home".to_string(), OP_PRIORITY_HEAVY_BACKGROUND_NORMAL),
                ("data1".to_string(), OP_PRIORITY_HEAVY_BACKGROUND_NORMAL),
                ("archive".to_string(), OP_PRIORITY_HEAVY_BACKGROUND_LOW),
            ]
        );

        // Realistic Linux `/etc` (~3,600 entries) is below the default 10,000-entry cap, so
        // the 2,050-entry root counts as fast too. The real time cap would make this depend on how
        // busy the test machine is.
        const { assert!(QUICK_ROOT_PROBE_ENTRY_CAP >= 10_000) };
        let default_ranked = order_due_low_freq_roots_for_enqueue_with_caps(
            &store,
            vec![r_disk.clone()],
            QUICK_ROOT_PROBE_ENTRY_CAP,
            Duration::from_secs(5),
        );
        assert_eq!(default_ranked[0].1, OP_PRIORITY_HEAVY_BACKGROUND);

        // Simulate stale pre-upgrade / interrupted queued ops where `data1` was preempted first,
        // `home` was queued at priority 3, and `etc` was queued last; `resequence_queued_operations_in_order`
        // must claim `etc` first, then `home` (more tracked items), then `data1`!
        let store_arc = Arc::new(store);
        let ops = OperationCoordinator::new(Arc::clone(&store_arc));
        let disk_op = ops
            .enqueue_low_freq_scan_with_priority(
                r_disk.id,
                "data1",
                OP_PRIORITY_HEAVY_BACKGROUND_NORMAL,
            )
            .unwrap();
        store_arc
            .mark_pending_operation_preempted(disk_op.id)
            .unwrap();
        ops.enqueue_low_freq_scan_with_priority(r_home.id, "home", OP_PRIORITY_HEAVY_BACKGROUND)
            .unwrap();
        ops.enqueue_low_freq_scan_with_priority(r_etc.id, "etc", OP_PRIORITY_HEAVY_BACKGROUND)
            .unwrap();
        let ordered_keys: Vec<(String, i32)> = ordered
            .into_iter()
            .map(|(root, prio)| (format!("low_freq_scan:root={}", root.id), prio))
            .collect();
        store_arc
            .resequence_queued_operations_in_order(&ordered_keys)
            .unwrap();

        let claimed_1 = store_arc
            .claim_next_pending_operation(OP_PRIORITY_BACKGROUND_MAX, Utc::now())
            .unwrap()
            .expect("expected etc");
        assert_eq!(claimed_1.sync_root_id, Some(r_etc.id));
        store_arc.complete_pending_operation(claimed_1.id).unwrap();

        let claimed_2 = store_arc
            .claim_next_pending_operation(OP_PRIORITY_BACKGROUND_MAX, Utc::now())
            .unwrap()
            .expect("expected home before data1");
        assert_eq!(claimed_2.sync_root_id, Some(r_home.id));
        store_arc.complete_pending_operation(claimed_2.id).unwrap();

        let claimed_3 = store_arc
            .claim_next_pending_operation(OP_PRIORITY_BACKGROUND_MAX, Utc::now())
            .unwrap()
            .expect("expected data1");
        assert_eq!(claimed_3.sync_root_id, Some(r_disk.id));
        store_arc.complete_pending_operation(claimed_3.id).unwrap();

        // Priority-aware cooperative yielding check:
        // - A High-priority scan (`OP_PRIORITY_HEAVY_BACKGROUND = 3`) must NOT yield for strictly
        //   lower-priority queued siblings (`Normal = 4` / `Low = 5`), avoiding self-yield churn.
        // - Equal-priority siblings (`Normal = 4` vs `Normal = 4`) MUST detect each other and
        //   rotate cleanly round-robin, and a High-priority arrival (`3`) MUST be seen by `4`.
        let op_high = ops
            .enqueue_low_freq_scan_with_priority(r_home.id, "home", OP_PRIORITY_HEAVY_BACKGROUND)
            .unwrap();
        let _op_norm = ops
            .enqueue_low_freq_scan_with_priority(
                r_disk.id,
                "data1",
                OP_PRIORITY_HEAVY_BACKGROUND_NORMAL,
            )
            .unwrap();
        let _op_low = ops
            .enqueue_low_freq_scan_with_priority(
                r_archive.id,
                "archive",
                OP_PRIORITY_HEAVY_BACKGROUND_LOW,
            )
            .unwrap();
        let now = Utc::now();
        let active_high = store_arc
            .claim_next_pending_operation(OP_PRIORITY_BACKGROUND_MAX, now)
            .unwrap()
            .unwrap();
        assert_eq!(active_high.id, op_high.id);
        assert!(
            !store_arc
                .has_other_runnable_pending_operation(active_high.id, active_high.priority, now)
                .unwrap(),
            "High-priority root must not self-yield when only lower-priority siblings are queued"
        );
        // Once another High-priority scan (`etc`) arrives, the running High-priority root yields.
        let op_etc_high = ops
            .enqueue_low_freq_scan_with_priority(r_etc.id, "etc", OP_PRIORITY_HEAVY_BACKGROUND)
            .unwrap();
        assert!(store_arc
            .has_other_runnable_pending_operation(active_high.id, active_high.priority, now)
            .unwrap());
        assert!(store_arc
            .rotate_pending_operation_to_tail(active_high.id)
            .unwrap());
        let next_after_yield = store_arc
            .claim_next_pending_operation(OP_PRIORITY_BACKGROUND_MAX, now)
            .unwrap()
            .unwrap();
        assert_eq!(next_after_yield.id, op_etc_high.id);
    }

    #[test]
    fn test_weighted_fair_backup_scheduler_prevents_low_starvation_and_preserves_urgent_ops() {
        let tmp = TempDir::new().unwrap();
        let store_arc = Arc::new(StateStore::open_in_memory().unwrap());
        let insert_root = |name: &str, box_id: &str| {
            let dir = tmp.path().join(name);
            std::fs::create_dir_all(&dir).unwrap();
            store_arc
                .insert_sync_root(&NewSyncRoot {
                    box_folder_id: box_id.to_string(),
                    name: name.to_string(),
                    sync_mode: SyncMode::BackupUploadOnly,
                    local_path: dir.to_string_lossy().into_owned(),
                    local_override_path: None,
                    root_marker_uuid: format!("u-{name}"),
                    expected_mount_point: None,
                    expected_device_id: None,
                    enabled: true,
                })
                .unwrap()
        };
        let r_norm_a = insert_root("data0", "b-ex0");
        let r_norm_b = insert_root("data2", "b-ex2");
        let r_low = insert_root("data1", "b-ex1");

        let ops = OperationCoordinator::new(Arc::clone(&store_arc));
        let now = Utc::now();

        let op_norm_a = ops
            .enqueue_low_freq_scan_with_priority(
                r_norm_a.id,
                "data0",
                OP_PRIORITY_HEAVY_BACKGROUND_NORMAL,
            )
            .unwrap();
        let op_norm_b = ops
            .enqueue_low_freq_scan_with_priority(
                r_norm_b.id,
                "data2",
                OP_PRIORITY_HEAVY_BACKGROUND_NORMAL,
            )
            .unwrap();
        let op_low = ops
            .enqueue_low_freq_scan_with_priority(
                r_low.id,
                "data1",
                OP_PRIORITY_HEAVY_BACKGROUND_LOW,
            )
            .unwrap();

        let mut fair = FairBackupSchedulerState::default();
        assert_eq!(
            fair.remaining_slices_before_lower_tier_yield(),
            BACKUP_FAIR_STREAK_LIMIT_SLICES
        );

        // 1. Two Normal roots take 3 alternating slices while Low is waiting:
        //    Normal-A (slice 1), Normal-B (slice 2), Normal-A (slice 3) -> grants fair turn to Low!
        let expected_norm_ids = [op_norm_a.id, op_norm_b.id, op_norm_a.id];
        for (idx, expected_id) in expected_norm_ids.into_iter().enumerate() {
            let claimed = fair
                .claim_next(&store_arc, OP_PRIORITY_BACKGROUND_MAX, now)
                .unwrap()
                .expect("expected normal op");
            assert_eq!(
                claimed.sync_root_id,
                Some(if expected_id == op_norm_a.id {
                    r_norm_a.id
                } else {
                    r_norm_b.id
                })
            );
            assert!(!fair.active_op_is_fair_turn);
            assert!(store_arc
                .rotate_pending_operation_to_tail(claimed.id)
                .unwrap());
            let has_lower = store_arc
                .has_other_runnable_pending_operation_in_range(
                    claimed.id,
                    claimed.priority + 1,
                    OP_PRIORITY_BACKGROUND_MAX,
                    now,
                )
                .unwrap();
            assert!(has_lower);
            fair.on_yielded_at_checkpoint(&claimed.op_kind, claimed.priority, has_lower);
            if idx + 1 < BACKUP_FAIR_STREAK_LIMIT_SLICES as usize {
                assert!(fair.pending_lower_tier_min_priority.is_none());
            } else {
                assert_eq!(
                    fair.pending_lower_tier_min_priority,
                    Some(OP_PRIORITY_HEAVY_BACKGROUND_LOW)
                );
            }
        }

        // 2. If an urgent non-heavy op (`RemoteEventsSync`, priority 2) arrives right before the
        //    fair turn, it runs FIRST without dropping the pending fair turn for `Low`!
        let urgent = ops.enqueue_remote_events_sync().unwrap();
        let claimed_urgent = fair
            .claim_next(&store_arc, OP_PRIORITY_BACKGROUND_MAX, now)
            .unwrap()
            .expect("expected urgent remote_events_sync");
        assert_eq!(claimed_urgent.id, urgent.id);
        assert!(!fair.active_op_is_fair_turn);
        assert_eq!(
            fair.pending_lower_tier_min_priority,
            Some(OP_PRIORITY_HEAVY_BACKGROUND_LOW)
        );
        store_arc
            .complete_pending_operation(claimed_urgent.id)
            .unwrap();
        fair.on_op_completed();

        // 3. Next claim grants the bounded 1-slice fairness turn to `Low` (`data1`)!
        let claimed_low = fair
            .claim_next(&store_arc, OP_PRIORITY_BACKGROUND_MAX, now)
            .unwrap()
            .expect("expected Low-priority data1 fair turn");
        assert_eq!(claimed_low.id, op_low.id);
        assert!(fair.active_op_is_fair_turn);
        assert!(fair.pending_lower_tier_min_priority.is_none());
        // After 1 slice, `Low` sees higher-priority `Normal` ops waiting (`priority <= 5`) and
        // yields back cleanly, resetting the streak so `Normal` resumes for another 3 slices.
        assert!(store_arc
            .has_other_runnable_pending_operation(claimed_low.id, claimed_low.priority, now)
            .unwrap());
        assert!(store_arc
            .rotate_pending_operation_to_tail(claimed_low.id)
            .unwrap());
        fair.on_yielded_at_checkpoint(&claimed_low.op_kind, claimed_low.priority, false);
        assert!(!fair.active_op_is_fair_turn);
        assert_eq!(fair.higher_tier_slices_since_lower_turn, 0);

        let resumed_norm = fair
            .claim_next(&store_arc, OP_PRIORITY_BACKGROUND_MAX, now)
            .unwrap()
            .expect("expected Normal root to resume after Low fair slice");
        assert_eq!(resumed_norm.priority, OP_PRIORITY_HEAVY_BACKGROUND_NORMAL);
        store_arc
            .complete_pending_operation(resumed_norm.id)
            .unwrap();

        // 4. Direct solo-tier yield (`on_yielded_for_lower_tier`) also hands next claim to `Low`.
        fair.on_yielded_for_lower_tier(OP_PRIORITY_HEAVY_BACKGROUND_LOW);
        let direct_low = fair
            .claim_next(&store_arc, OP_PRIORITY_BACKGROUND_MAX, now)
            .unwrap()
            .expect("expected direct lower-tier claim");
        assert_eq!(direct_low.sync_root_id, Some(r_low.id));
        assert!(fair.active_op_is_fair_turn);
    }

    #[test]
    fn test_quick_estimate_root_entries_skips_nested_roots_and_fuse_mounts() {
        let tmp = TempDir::new().unwrap();
        let root_dir = tmp.path().join("ParentRoot");
        let regular_sub = root_dir.join("docs");
        let nested_online = root_dir.join("OnlineCarveOut");
        let fuse_sub = root_dir.join("MountedFuse");
        std::fs::create_dir_all(&regular_sub).unwrap();
        std::fs::create_dir_all(&nested_online).unwrap();
        std::fs::create_dir_all(&fuse_sub).unwrap();

        for i in 0..3usize {
            std::fs::write(regular_sub.join(format!("doc_{i}.txt")), b"ok").unwrap();
        }
        // Populate nested root and virtual FUSE mount with many entries that MUST NOT be crawled.
        for i in 0..200usize {
            std::fs::write(nested_online.join(format!("cloud_{i}.bin")), b"c").unwrap();
            std::fs::write(fuse_sub.join(format!("fuse_{i}.bin")), b"f").unwrap();
        }

        let synthetic_mounts = MountTable::from_entries([(
            normalize_lexical_path(&fuse_sub),
            Some("fuse.openboxsync"),
        )]);
        let (hit_cap, count) = quick_estimate_root_entries(
            &root_dir,
            50,
            Duration::from_secs(5),
            Some(&synthetic_mounts),
            std::slice::from_ref(&nested_online),
        );
        assert!(
            !hit_cap,
            "nested sync roots and virtual FUSE mounts must be skipped before counting"
        );
        // Only `docs` directory + 3 files inside `docs` = 4 entries.
        assert_eq!(count, 4);

        // Also verify `order_due_low_freq_roots_for_enqueue_with_caps` automatically skips nested
        // sync roots recorded in SQLite so a small parent root isn't misclassified as large.
        let store = StateStore::open_in_memory().unwrap();
        let parent_root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "b-parent".to_string(),
                name: "ParentRoot".to_string(),
                sync_mode: SyncMode::LowFreqClone,
                local_path: root_dir.to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "u-parent".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        let _child_root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "b-child".to_string(),
                name: "OnlineCarveOut".to_string(),
                sync_mode: SyncMode::OnlineOnly,
                local_path: nested_online.to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "u-child".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        // Remove the synthetic non-root `fuse_sub` files for the store-driven check.
        std::fs::remove_dir_all(&fuse_sub).unwrap();
        let ranked = order_due_low_freq_roots_for_enqueue_with_caps(
            &store,
            vec![parent_root],
            50,
            Duration::from_secs(5),
        );
        assert_eq!(ranked.len(), 1);
        assert_eq!(
            ranked[0].1, OP_PRIORITY_HEAVY_BACKGROUND,
            "small parent root with large nested OnlineOnly child must stay prioritized as small"
        );
    }

    #[test]
    fn test_low_freq_scan_yields_early_at_checkpoint_for_incremental_op_only() {
        let store = StateStore::open_in_memory().unwrap();
        let now = Utc::now();
        let make_root = |name: &str| {
            store
                .insert_sync_root(&NewSyncRoot {
                    box_folder_id: format!("box-{name}"),
                    name: name.to_string(),
                    sync_mode: SyncMode::BackupUploadOnly,
                    local_path: format!("/tmp/{name}"),
                    local_override_path: None,
                    root_marker_uuid: format!("uuid-{name}"),
                    expected_mount_point: None,
                    expected_device_id: None,
                    enabled: true,
                })
                .unwrap()
        };
        let r_big = make_root("big_drive");
        let r_sibling = make_root("sibling_drive");
        let r_home = make_root("home");

        let store_arc = Arc::new(store);
        let ops = OperationCoordinator::new(Arc::clone(&store_arc));
        let op_big = ops
            .enqueue_low_freq_scan_with_priority(
                r_big.id,
                &r_big.name,
                OP_PRIORITY_HEAVY_BACKGROUND_NORMAL,
            )
            .unwrap();
        let _op_sib = ops
            .enqueue_low_freq_scan_with_priority(
                r_sibling.id,
                &r_sibling.name,
                OP_PRIORITY_HEAVY_BACKGROUND_NORMAL,
            )
            .unwrap();
        let yielded_lower = AtomicBool::new(false);
        let slice = Duration::from_secs(45 * 60);

        // Before 45m slice elapses, another equal-tier `LowFreqScan` MUST NOT trigger an early yield.
        assert!(!should_yield_low_freq_scan_at_checkpoint(
            &store_arc,
            op_big.id,
            op_big.priority,
            false,
            Duration::from_secs(60),
            slice,
            false,
            3,
            &yielded_lower,
            now,
        ));

        // Enqueuing a priority-2 deferred targeted retry / incremental `LocalWatchSync` MUST cause
        // the next clean checkpoint boundary to yield immediately even at elapsed=60s!
        let _op_retry = ops
            .enqueue_local_watch_sync_deferred(
                r_home.id,
                vec!["docs/fixed.go".to_string()],
                false,
                Some(&r_home.name),
            )
            .unwrap();
        assert!(should_yield_low_freq_scan_at_checkpoint(
            &store_arc,
            op_big.id,
            op_big.priority,
            false,
            Duration::from_secs(60),
            slice,
            false,
            3,
            &yielded_lower,
            now,
        ));
        assert!(!yielded_lower.load(Ordering::Acquire));
    }

    #[test]
    fn test_caught_up_normal_roots_auto_prioritize_and_self_demote_on_checkpoint_yield() {
        let tmp = TempDir::new().unwrap();
        let store = StateStore::open_in_memory().unwrap();

        let mk_root = |name: &str, file_count: usize| -> SyncRoot {
            let dir = tmp.path().join(name);
            std::fs::create_dir_all(&dir).unwrap();
            for i in 0..file_count {
                std::fs::write(dir.join(format!("f_{i}.dat")), b"x").unwrap();
            }
            store
                .insert_sync_root(&NewSyncRoot {
                    box_folder_id: format!("box-{name}"),
                    name: name.to_string(),
                    sync_mode: SyncMode::BackupUploadOnly,
                    local_path: dir.to_string_lossy().into_owned(),
                    local_override_path: None,
                    root_marker_uuid: format!("uuid-{name}"),
                    expected_mount_point: None,
                    expected_device_id: None,
                    enabled: true,
                })
                .unwrap()
        };

        let r_high = mk_root("pinned_high", 20);
        let r_etc_caught_up = mk_root("etc", 20);
        let r_home_caught_up = mk_root("home", 20);
        let r_home_with_ckpt = mk_root("home_huge_delta", 20);
        let r_big_initial = mk_root("data1", 20);
        let r_low_caught_up = mk_root("archive_low", 20);

        store
            .set_root_scan_priority(r_high.id, RootScanPriority::High)
            .unwrap();
        store
            .set_root_scan_priority(r_low_caught_up.id, RootScanPriority::Low)
            .unwrap();

        let past = Utc::now() - chrono::Duration::days(1);
        for rid in [
            r_high.id,
            r_etc_caught_up.id,
            r_home_caught_up.id,
            r_home_with_ckpt.id,
            r_low_caught_up.id,
        ] {
            store.update_sync_root_last_full_scan(rid, past).unwrap();
        }
        // Seed tracked_items so `etc` (1 tracked) < `home` (3 tracked).
        let now = format_utc(Utc::now());
        let seed_tracked = |root_id: i64, n: usize| {
            for i in 0..n {
                store
                    .upsert_tracked_item(&TrackedItem {
                        box_id: format!("f-{root_id}-{i}"),
                        sync_root_id: root_id,
                        parent_box_id: Some("0".to_string()),
                        item_type: ItemType::File,
                        rel_path: format!("f_{i}.dat"),
                        name: format!("f_{i}.dat"),
                        size: 1,
                        sha1: None,
                        etag: Some("1".to_string()),
                        remote_modified_at: Some(now.clone()),
                        local_mtime_ns: None,
                        local_dev: None,
                        local_ino: None,
                        sync_state: SyncState::Synced,
                        last_synced_at: Some(now.clone()),
                        updated_at: now.clone(),
                        remote_name: None,
                    })
                    .unwrap();
            }
        };
        seed_tracked(r_etc_caught_up.id, 1);
        seed_tracked(r_home_caught_up.id, 3);
        seed_tracked(r_home_with_ckpt.id, 2);
        // Active backup checkpoint on `home_huge_delta` keeps it in the normal bulk tier (4).
        store
            .set_meta(
                &openboxsync_core::reconciler::backup_checkpoint_meta_key(r_home_with_ckpt.id),
                r#"{"completed_units":["a"]}"#,
            )
            .unwrap();

        let refreshed: Vec<SyncRoot> = [
            r_low_caught_up.id,
            r_big_initial.id,
            r_home_with_ckpt.id,
            r_home_caught_up.id,
            r_etc_caught_up.id,
            r_high.id,
        ]
        .into_iter()
        .map(|id| store.get_sync_root(id).unwrap().unwrap())
        .collect();

        // Use entry_cap=5 so `data1` (20 files) is treated as a large unfinished initial drive.
        let ordered = order_due_low_freq_roots_for_enqueue_with_caps(
            &store,
            refreshed,
            5,
            Duration::from_secs(5),
        );
        let summary: Vec<(String, i32)> = ordered
            .iter()
            .map(|(r, prio)| (r.name.clone(), *prio))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("pinned_high".to_string(), OP_PRIORITY_HEAVY_BACKGROUND),
                ("etc".to_string(), OP_PRIORITY_HEAVY_BACKGROUND),
                ("home".to_string(), OP_PRIORITY_HEAVY_BACKGROUND),
                (
                    "home_huge_delta".to_string(),
                    OP_PRIORITY_HEAVY_BACKGROUND_NORMAL
                ),
                ("data1".to_string(), OP_PRIORITY_HEAVY_BACKGROUND_NORMAL),
                ("archive_low".to_string(), OP_PRIORITY_HEAVY_BACKGROUND_LOW),
            ]
        );

        // Self-demotion check: if a promoted `Normal` root (`home`) hits a checkpoint yield and
        // now has an active backup checkpoint, `demoted_yield_priority_for_op` demotes it to
        // `OP_PRIORITY_HEAVY_BACKGROUND_NORMAL` (4) and `rotate_pending_operation_to_tail_with_priority`
        // persists the demotion atomically, while explicit `High` stays at `3`.
        let store_arc = Arc::new(store);
        let ops = OperationCoordinator::new(Arc::clone(&store_arc));
        let op_home = ops
            .enqueue_low_freq_scan_with_priority(
                r_home_caught_up.id,
                "home",
                OP_PRIORITY_HEAVY_BACKGROUND,
            )
            .unwrap();
        let op_high = ops
            .enqueue_low_freq_scan_with_priority(
                r_high.id,
                "pinned_high",
                OP_PRIORITY_HEAVY_BACKGROUND,
            )
            .unwrap();

        // Without checkpoint, neither demotes.
        assert_eq!(demoted_yield_priority_for_op(&store_arc, &op_home), None);
        assert_eq!(demoted_yield_priority_for_op(&store_arc, &op_high), None);

        // Save checkpoints on both -> only the Normal root self-demotes!
        store_arc
            .set_meta(
                &openboxsync_core::reconciler::backup_checkpoint_meta_key(r_home_caught_up.id),
                r#"{"completed_units":["u1"]}"#,
            )
            .unwrap();
        store_arc
            .set_meta(
                &openboxsync_core::reconciler::backup_checkpoint_meta_key(r_high.id),
                r#"{"completed_units":["u1"]}"#,
            )
            .unwrap();
        assert_eq!(
            demoted_yield_priority_for_op(&store_arc, &op_home),
            Some(OP_PRIORITY_HEAVY_BACKGROUND_NORMAL)
        );
        assert_eq!(demoted_yield_priority_for_op(&store_arc, &op_high), None);

        // Atomically rotate `op_home` with demoted priority and verify claimed priority is 4.
        let claimed_home = store_arc
            .claim_next_pending_operation(OP_PRIORITY_BACKGROUND_MAX, Utc::now())
            .unwrap()
            .unwrap();
        assert_eq!(claimed_home.sync_root_id, Some(r_home_caught_up.id));
        assert!(store_arc
            .rotate_pending_operation_to_tail_with_priority(
                claimed_home.id,
                Some(OP_PRIORITY_HEAVY_BACKGROUND_NORMAL),
            )
            .unwrap());

        // `pinned_high` (priority 3) must now be claimed ahead of demoted `home` (priority 4).
        let next_1 = store_arc
            .claim_next_pending_operation(OP_PRIORITY_BACKGROUND_MAX, Utc::now())
            .unwrap()
            .unwrap();
        assert_eq!(next_1.sync_root_id, Some(r_high.id));
        assert_eq!(next_1.priority, OP_PRIORITY_HEAVY_BACKGROUND);
        let next_2 = store_arc
            .claim_next_pending_operation(OP_PRIORITY_BACKGROUND_MAX, Utc::now())
            .unwrap()
            .unwrap();
        assert_eq!(next_2.sync_root_id, Some(r_home_caught_up.id));
        assert_eq!(next_2.priority, OP_PRIORITY_HEAVY_BACKGROUND_NORMAL);

        // Uncompleted small-entry-count drive with an active checkpoint must NOT ping-pong back to
        // priority 3; caught-up `LowFreqClone` stays at priority 4; and an auto-promoted Normal
        // root yields at 1 time-slice (45m) when a priority-4 drive is waiting.
        let small_videos_dir = tmp.path().join("small_videos");
        std::fs::create_dir_all(&small_videos_dir).unwrap();
        std::fs::write(small_videos_dir.join("big.mkv"), b"v").unwrap();
        let r_small_ckpt = store_arc
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "box-small-ckpt".to_string(),
                name: "small_videos".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: small_videos_dir.to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "uuid-small-ckpt".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        store_arc
            .set_meta(
                &openboxsync_core::reconciler::backup_checkpoint_meta_key(r_small_ckpt.id),
                r#"{"completed_units":[]}"#,
            )
            .unwrap();
        let lfc_dir = tmp.path().join("lfc_caught_up");
        std::fs::create_dir_all(&lfc_dir).unwrap();
        let r_lfc = store_arc
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "box-lfc".to_string(),
                name: "lfc_caught_up".to_string(),
                sync_mode: SyncMode::LowFreqClone,
                local_path: lfc_dir.to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "uuid-lfc".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        store_arc
            .update_sync_root_last_full_scan(r_lfc.id, past)
            .unwrap();
        let r_lfc_ref = store_arc.get_sync_root(r_lfc.id).unwrap().unwrap();
        let extra_ranked = order_due_low_freq_roots_for_enqueue_with_caps(
            &store_arc,
            vec![r_small_ckpt.clone(), r_lfc_ref],
            100,
            Duration::from_secs(5),
        );
        for (_, prio) in &extra_ranked {
            assert_eq!(*prio, OP_PRIORITY_HEAVY_BACKGROUND_NORMAL);
        }

        // Mid-run user downgrade to `Low` demotes cleanly on yield.
        let op_downgraded = ops
            .enqueue_low_freq_scan_with_priority(
                r_small_ckpt.id,
                "small_videos",
                OP_PRIORITY_HEAVY_BACKGROUND,
            )
            .unwrap();
        store_arc
            .set_root_scan_priority(r_small_ckpt.id, RootScanPriority::Low)
            .unwrap();
        assert_eq!(
            demoted_yield_priority_for_op(&store_arc, &op_downgraded),
            Some(OP_PRIORITY_HEAVY_BACKGROUND_LOW)
        );

        // Auto-promoted Normal root in tier 3 yields after 1 time-slice when a priority-4 op waits,
        // whereas explicit High does not yield until the lower-tier streak fires.
        let op_waiting_norm = ops
            .enqueue_low_freq_scan_with_priority(
                r_big_initial.id,
                "data1",
                OP_PRIORITY_HEAVY_BACKGROUND_NORMAL,
            )
            .unwrap();
        let _ = op_waiting_norm;
        let yielded_lower = AtomicBool::new(false);
        let slice = Duration::from_secs(45 * 60);
        assert!(should_yield_low_freq_scan_at_checkpoint(
            &store_arc,
            op_downgraded.id,
            OP_PRIORITY_HEAVY_BACKGROUND,
            true,
            slice,
            slice,
            false,
            3,
            &yielded_lower,
            Utc::now(),
        ));
        assert!(!should_yield_low_freq_scan_at_checkpoint(
            &store_arc,
            op_downgraded.id,
            OP_PRIORITY_HEAVY_BACKGROUND,
            false,
            slice,
            slice,
            false,
            3,
            &yielded_lower,
            Utc::now(),
        ));
    }
}

#[cfg(test)]
mod coordinator_and_health_regression_tests {
    use super::super::super::ipc_handlers::IgnoreSyncLock;
    use super::super::super::*;
    use openboxsync_core::db::{
        ItemType, NewRejectedUpload, StateStore, SyncMode, SyncState, TrackedItem,
        UploadRejectionReason,
    };
    use openboxsync_core::ipc::IgnoreRuleMutation;
    use openboxsync_core::paths::AppPaths;
    use openboxsync_core::reconciler::backup_checkpoint_meta_key;
    use openboxsync_core::startup::{initialize_sync_root, MountTable, StartupEnvironment};
    use std::sync::atomic::Ordering;
    use tempfile::tempdir;

    struct DummyAuth;

    #[async_trait::async_trait]
    impl openboxsync_core::auth::AuthProvider for DummyAuth {
        fn provider_name(&self) -> &'static str {
            "dummy"
        }
        async fn access_token(&self) -> Result<String, openboxsync_core::auth::AuthError> {
            Ok("test-token".to_string())
        }
        async fn force_refresh(&self) -> Result<String, openboxsync_core::auth::AuthError> {
            Ok("test-token".to_string())
        }
        async fn is_authenticated(&self) -> bool {
            true
        }
    }

    fn test_mount_table() -> MountTable {
        MountTable::from_entries(vec![(PathBuf::from("/"), Some("ext4".to_string()))])
    }

    fn test_daemon_config(base: &Path, mounts: MountTable) -> DaemonConfig {
        let paths = AppPaths::from_root(base.join("state"));
        paths.ensure_dirs().unwrap();
        let mut env = StartupEnvironment::from_host(paths.clone()).unwrap();
        env.real_user_home =
            openboxsync_core::paths::RealUserHome::from_path(base.join("real-home"));
        env.mount_table = mounts;
        env.machine_id = "test-machine-stage3".to_string();
        let mut cfg = DaemonConfig::new(paths, env);
        cfg.enable_tray = false;
        cfg.enable_notifications = false;
        cfg.enable_background_update_checks = false;
        cfg.use_live_mount_table = false;
        cfg.low_freq_check_interval = Duration::from_secs(3600);
        cfg.event_poll_fallback_interval = Duration::from_secs(3600);
        cfg
    }

    #[tokio::test]
    async fn test_end_waits_if_box_is_back_requires_real_box_response() {
        let dir = tempdir().unwrap();
        let mounts = test_mount_table();
        let root_dir = dir.path().join("docs");
        std::fs::create_dir_all(&root_dir).unwrap();
        let cfg = test_daemon_config(dir.path(), mounts.clone());
        let root_id = {
            let store = StateStore::open_in_app_paths(&cfg.paths).unwrap();
            store.set_initialized(true).unwrap();
            store.set_machine_id("test-machine-stage3").unwrap();
            initialize_sync_root(
                &store,
                &mounts,
                "box_docs",
                "Docs",
                SyncMode::BackupUploadOnly,
                &root_dir,
                None,
            )
            .unwrap()
            .id
        };
        let handle = start_daemon(cfg).await.unwrap();
        let ctrl = Arc::clone(&handle.controller);
        ctrl.pause_sync().await;

        // Queue a pending op with a future backoff (`not_before = now + 10m`).
        let op = ctrl
            .ops
            .enqueue_low_freq_scan_with_priority(
                root_id,
                "Docs",
                OP_PRIORITY_HEAVY_BACKGROUND_NORMAL,
            )
            .unwrap();
        let future_nb = Utc::now() + chrono::Duration::minutes(10);
        ctrl.store
            .requeue_pending_operation_with_backoff(op.id, "offline", future_nb)
            .unwrap();
        ctrl.box_was_unreachable.store(true, Ordering::Release);

        // An op that succeeded WITHOUT talking to Box must NOT clear the flag or wake waits.
        ctrl.end_waits_if_box_is_back(false);
        assert!(ctrl.box_was_unreachable.load(Ordering::Acquire));
        assert!(ctrl
            .store
            .next_pending_operation_not_before(OP_PRIORITY_BACKGROUND_MAX)
            .unwrap()
            .is_some());

        // An op that genuinely received a response from Box clears the flag and wakes waiting ops.
        ctrl.end_waits_if_box_is_back(true);
        assert!(!ctrl.box_was_unreachable.load(Ordering::Acquire));
        let claimed = ctrl
            .store
            .claim_next_pending_operation(OP_PRIORITY_BACKGROUND_MAX, Utc::now())
            .unwrap();
        assert!(
            claimed.is_some(),
            "waiting op must become immediately runnable once reached_box=true"
        );

        handle.shutdown();
        handle.wait().await;
    }

    #[tokio::test]
    async fn test_disconnected_sync_now_user_error_completes_instead_of_retrying_forever() {
        let dir = tempdir().unwrap();
        let mounts = test_mount_table();
        let cfg = test_daemon_config(dir.path(), mounts);
        {
            let store = StateStore::open_in_app_paths(&cfg.paths).unwrap();
            store.set_initialized(true).unwrap();
            store.set_machine_id("test-machine-stage3").unwrap();
        }
        let handle = start_daemon(cfg).await.unwrap();
        let ctrl = Arc::clone(&handle.controller);

        // Enqueue a SyncNow for a non-existent root WITHOUT registering a live IPC waiter
        // (simulating a client that disconnected or a resumed durable op after restart).
        let payload = DurableOpPayload::SyncNow {
            root_id: Some(999_999),
        };
        let queued = ctrl
            .store
            .enqueue_pending_operation(&openboxsync_core::db::NewPendingOperation {
                dedup_key: "sync_now:999999".to_string(),
                op_kind: payload.op_kind().to_string(),
                priority: OP_PRIORITY_INTERACTIVE,
                sync_root_id: None,
                label: "Sync Now".to_string(),
                payload_json: payload.to_json(),
            })
            .unwrap();
        ctrl.ops.wake();

        // Wait up to 3s for the coordinator to execute and complete (delete) the op instead of
        // requeuing it with backoff as a `BackgroundTransientError`.
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let pending = ctrl.store.list_pending_operations(100).unwrap();
            if pending.iter().all(|p| p.id != queued.id) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "disconnected SyncNow with SyncOpError::User must complete instead of requeuing: {pending:?}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        handle.shutdown();
        handle.wait().await;
    }

    #[tokio::test]
    async fn test_recheck_waiting_folders_escalates_global_issues_instead_of_dropping_them() {
        let dir = tempdir().unwrap();
        let mounts = test_mount_table();
        let root_a = dir.path().join("root_a");
        let root_b = dir.path().join("root_b");
        std::fs::create_dir_all(&root_a).unwrap();
        std::fs::create_dir_all(&root_b).unwrap();

        let cfg = test_daemon_config(dir.path(), mounts.clone());
        {
            let store = StateStore::open_in_app_paths(&cfg.paths).unwrap();
            store.set_initialized(true).unwrap();
            store.set_machine_id("test-machine-stage3").unwrap();
            let _a = initialize_sync_root(
                &store,
                &mounts,
                "box_a",
                "Root A",
                SyncMode::ActiveTwoWay,
                &root_a,
                None,
            )
            .unwrap();
            let _b = initialize_sync_root(
                &store,
                &mounts,
                "box_b",
                "Root B",
                SyncMode::ActiveTwoWay,
                &root_b,
                None,
            )
            .unwrap();
            // Break Root B's marker before boot so Root B starts as a waiting folder while
            // Root A stays healthy (daemon phase = Idle).
            std::fs::remove_file(root_b.join(ROOT_MARKER_FILENAME)).unwrap();
        }

        let handle = start_daemon(cfg).await.unwrap();
        let ctrl = Arc::clone(&handle.controller);
        assert_eq!(ctrl.waiting_folder_ids().len(), 1);
        assert_eq!(ctrl.state.lock().await.phase, DaemonPhase::Idle);

        // Now remove Root A's marker too so ZERO healthy roots remain -> validation produces
        // non-empty global `found.issues`. Calling `recheck_waiting_folders` under `sync_lock`
        // must escalate to `PausedNeedsRecovery` instead of silently dropping `found.issues`.
        std::fs::remove_file(root_a.join(ROOT_MARKER_FILENAME)).unwrap();
        {
            let _sync_guard = ctrl.sync_lock.lock().await;
            ctrl.recheck_waiting_folders().await;
        }

        let st = ctrl.state.lock().await;
        assert_eq!(st.phase, DaemonPhase::PausedNeedsRecovery);
        assert!(!st.recovery_issues.is_empty());
        drop(st);

        handle.shutdown();
        handle.wait().await;
    }

    #[tokio::test]
    async fn test_update_ignore_rules_without_sync_lock_defers_tracked_cleanup_safely() {
        let dir = tempdir().unwrap();
        let mounts = test_mount_table();
        let root_dir = dir.path().join("docs");
        std::fs::create_dir_all(&root_dir).unwrap();
        std::fs::write(root_dir.join("notes.tmp"), b"temp").unwrap();

        let mut cfg = test_daemon_config(dir.path(), mounts.clone());
        cfg.auth_override = Some(Arc::new(DummyAuth));
        let root_id = {
            let store = StateStore::open_in_app_paths(&cfg.paths).unwrap();
            store.set_initialized(true).unwrap();
            store.set_machine_id("test-machine-stage3").unwrap();
            let root = initialize_sync_root(
                &store,
                &mounts,
                "box_docs",
                "Docs",
                SyncMode::ActiveTwoWay,
                &root_dir,
                None,
            )
            .unwrap();
            store
                .upsert_tracked_item(&TrackedItem {
                    box_id: "file_tmp_1".to_string(),
                    sync_root_id: root.id,
                    parent_box_id: Some("box_docs".to_string()),
                    item_type: ItemType::File,
                    rel_path: "notes.tmp".to_string(),
                    name: "notes.tmp".to_string(),
                    remote_name: None,
                    size: 4,
                    sha1: None,
                    etag: Some("1".to_string()),
                    remote_modified_at: None,
                    local_mtime_ns: Some(1),
                    local_dev: None,
                    local_ino: None,
                    sync_state: SyncState::Synced,
                    last_synced_at: Some("2026-01-01T00:00:00Z".to_string()),
                    updated_at: "2026-01-01T00:00:00Z".to_string(),
                })
                .unwrap();
            root.id
        };

        let handle = start_daemon(cfg).await.unwrap();
        let ctrl = Arc::clone(&handle.controller);

        // Hold `sync_lock` to simulate an active sync, and call `update_ignore_rules` with
        // `IgnoreSyncLock::NotHeld` (as happens when the 5s timeout fires).
        let sync_guard = ctrl.sync_lock.lock().await;
        let dto = ctrl
            .update_ignore_rules(
                IgnoreRuleMutation::AddRootRule {
                    root_id,
                    pattern: "*.tmp".to_string(),
                },
                IgnoreSyncLock::NotHeld,
            )
            .await
            .unwrap();
        assert_eq!(
            dto.untracked_files, 0,
            "tracked_items must NOT be mutated while sync_lock is not held"
        );
        assert!(
            ctrl.store
                .get_tracked_item_by_rel_path(root_id, "notes.tmp")
                .unwrap()
                .is_some(),
            "tracked row must stay intact until ApplyIgnoreRuleEffects runs under sync_lock"
        );
        let queued = ctrl.store.list_pending_operations(100).unwrap();
        assert!(
            queued
                .iter()
                .any(|op| op.op_kind == "apply_ignore_rule_effects"),
            "deferred ApplyIgnoreRuleEffects op must be queued"
        );

        // Release `sync_lock` so the coordinator executes `ApplyIgnoreRuleEffects` safely.
        drop(sync_guard);
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if ctrl
                .store
                .get_tracked_item_by_rel_path(root_id, "notes.tmp")
                .unwrap()
                .is_none()
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "deferred ApplyIgnoreRuleEffects should untrack notes.tmp once sync_lock releases"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        handle.shutdown();
        handle.wait().await;
    }

    #[tokio::test]
    async fn test_retry_failed_items_invalidates_backup_checkpoint_via_unified_helper() {
        let dir = tempdir().unwrap();
        let mounts = test_mount_table();
        let root_dir = dir.path().join("backup_root");
        std::fs::create_dir_all(&root_dir).unwrap();

        let cfg = test_daemon_config(dir.path(), mounts.clone());
        let root_id = {
            let store = StateStore::open_in_app_paths(&cfg.paths).unwrap();
            store.set_initialized(true).unwrap();
            store.set_machine_id("test-machine-stage3").unwrap();
            let root = initialize_sync_root(
                &store,
                &mounts,
                "box_bkp",
                "Backup",
                SyncMode::BackupUploadOnly,
                &root_dir,
                None,
            )
            .unwrap();
            store
                .set_meta(
                    &backup_checkpoint_meta_key(root.id),
                    r#"{"completed_units":["a_failed","keep_done"],"started_at":"2026-01-01T00:00:00Z"}"#,
                )
                .unwrap();
            store
                .upsert_rejected_upload(&NewRejectedUpload {
                    sync_root_id: root.id,
                    rel_path: "a_failed/doc.pdf".to_string(),
                    item_type: ItemType::File,
                    size: 128,
                    mtime_ns: 1,
                    reason: UploadRejectionReason::StorageQuotaExceeded,
                    message: "quota full".to_string(),
                })
                .unwrap();
            root.id
        };

        let handle = start_daemon(cfg).await.unwrap();
        let ctrl = Arc::clone(&handle.controller);
        // Pause so coordinator doesn't immediately execute the queued retry before we inspect.
        ctrl.pause_sync().await;

        let resp = ctrl
            .handle_retry_failed_items(Some(root_id), Vec::new())
            .await;
        match resp {
            IpcResponse::Ok(IpcPayload::RetryFailedItemsResult {
                retried_items,
                roots_queued,
                ..
            }) => {
                assert_eq!(retried_items, 1);
                assert_eq!(roots_queued, 1);
            }
            other => panic!("unexpected retry response: {other:?}"),
        }

        // Routing through `schedule_cleared_rejection_retries` must selectively invalidate
        // `a_failed` while keeping unrelated completed unit `keep_done` intact!
        let raw_ckpt = ctrl
            .store
            .get_meta(&backup_checkpoint_meta_key(root_id))
            .unwrap()
            .expect("checkpoint should still preserve unrelated completed unit");
        assert!(
            !raw_ckpt.contains("a_failed"),
            "affected unit a_failed must be invalidated from checkpoint: {raw_ckpt}"
        );
        assert!(
            raw_ckpt.contains("keep_done"),
            "unrelated unit keep_done should stay completed: {raw_ckpt}"
        );

        handle.shutdown();
        handle.wait().await;
    }
}
