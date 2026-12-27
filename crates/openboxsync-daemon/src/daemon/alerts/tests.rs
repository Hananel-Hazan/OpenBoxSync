use super::*;
use openboxsync_core::alerts::{
    AlertIncidentKind, AlertIncidentUpdate, ALERT_SNOOZE_UNTIL_CHANGED,
};
use openboxsync_core::db::{
    ItemType, NewRejectedUpload, NewSyncRoot, StateStore, SyncMode, UploadRejectionReason,
};
use openboxsync_core::ignore::IgnorePresetId;
use openboxsync_core::reconciler::backup_checkpoint_meta_key;

#[test]
fn test_backup_sla_overdue_respects_active_checkpoint_and_until_changed_ack_wakes_on_diff() {
    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
    let root_dir = tmp.path().join("data1");
    std::fs::create_dir_all(&root_dir).unwrap();

    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "100".to_string(),
            name: "data1".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            local_path: root_dir.display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-data1".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();

    // Simulate a multi-day initial backup root created 5 days ago (`last_full_scan_at = NULL`)
    // whose `backup_scan_checkpoint` is fresh right now: even when another root is active
    // (or `active_op_label = None`), it must NOT fire `BackupSlaOverdue`.
    let five_days_ago = Utc::now() - chrono::Duration::days(5);
    let ckpt_key = backup_checkpoint_meta_key(root.id);
    store
        .set_meta(&ckpt_key, r#"{"active_unit":"CalciumSignaling"}"#)
        .unwrap();
    let now_plus_10m = Utc::now() + chrono::Duration::minutes(10);
    reconcile_backup_sla_overdue_sync(&store, 86_400, Some("scan 'data0'"), false, now_plus_10m);
    assert!(
        store.list_open_alert_incidents().unwrap().is_empty(),
        "fresh checkpoint progress must prevent false BackupSlaOverdue alerts while yielded"
    );

    // If the checkpoint stops advancing for > 2x scan interval (> 48h), BackupSlaOverdue fires.
    let three_days_later = Utc::now() + chrono::Duration::days(3);
    reconcile_backup_sla_overdue_sync(&store, 86_400, None, false, three_days_later);
    let open_after_stall = store.list_open_alert_incidents().unwrap();
    assert_eq!(open_after_stall.len(), 1);
    assert_eq!(
        open_after_stall[0].kind,
        AlertIncidentKind::BackupSlaOverdue
    );

    // Active syncing label resolves it cleanly.
    reconcile_backup_sla_overdue_sync(
        &store,
        86_400,
        Some("Scheduled local scan of 'data1'"),
        false,
        three_days_later,
    );
    assert!(store.list_open_alert_incidents().unwrap().is_empty());

    // Verify `acknowledge_alert_incident_until_changed` suppresses unchanged updates and
    // wakes immediately when the incident summary/details change.
    let rej_key = AlertIncidentKind::RejectedUploads.root_key(root.id);
    let initial = AlertIncidentUpdate::new(
        rej_key.clone(),
        AlertIncidentKind::RejectedUploads,
        Some(root.id),
        "3 file(s) rejected by Box in 'data1'".to_string(),
        "Examples: [Case Collision] a; b; c".to_string(),
    );
    store
        .upsert_open_alert_incident(&initial, five_days_ago)
        .unwrap();
    let acked = store
        .acknowledge_alert_incident_until_changed(&rej_key, Utc::now())
        .unwrap();
    assert_eq!(
        acked.snoozed_until.as_deref(),
        Some(ALERT_SNOOZE_UNTIL_CHANGED)
    );
    assert!(acked.is_snoozed_at(Utc::now() + chrono::Duration::days(365)));

    // Identical upsert stays acknowledged.
    let still_acked = store
        .upsert_open_alert_incident(&initial, Utc::now())
        .unwrap();
    assert_eq!(
        still_acked.snoozed_until.as_deref(),
        Some(ALERT_SNOOZE_UNTIL_CHANGED)
    );

    // Changed count/examples automatically wakes the incident.
    let changed = AlertIncidentUpdate::new(
        rej_key.clone(),
        AlertIncidentKind::RejectedUploads,
        Some(root.id),
        "4 file(s) rejected by Box in 'data1'".to_string(),
        "Examples: [Case Collision] a; b; c; d".to_string(),
    );
    let woke = store
        .upsert_open_alert_incident(&changed, Utc::now())
        .unwrap();
    assert_eq!(woke.snoozed_until, None);
    assert!(!woke.is_snoozed_at(Utc::now()));

    // Verify `prune_ignored_rejected_uploads_all_roots` drops newly-ignored systemd snap mount
    // units while keeping non-ignored case collisions.
    store
        .set_ignore_preset_enabled(IgnorePresetId::EnvAndSystemCaches, true)
        .unwrap();
    store
        .upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: root.id,
            rel_path: "systemd/system/snap-canonical\\x2dlivepatch-425.mount".to_string(),
            item_type: ItemType::File,
            size: 128,
            mtime_ns: 1,
            reason: UploadRejectionReason::InvalidName,
            message: "invalid name".to_string(),
        })
        .unwrap();
    store
        .upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: root.id,
            rel_path: "alice/videos".to_string(),
            item_type: ItemType::Folder,
            size: 0,
            mtime_ns: 1,
            reason: UploadRejectionReason::CaseCollision,
            message: "case collision".to_string(),
        })
        .unwrap();
    let pruned = store.prune_ignored_rejected_uploads_all_roots().unwrap();
    assert_eq!(pruned, 1);
    let remaining = store.list_rejected_uploads_for_root(root.id).unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].rel_path, "alice/videos");
}

#[test]
fn test_cumulative_streaming_circuit_breaker_stays_active_and_emits_system_mode_alert() {
    use openboxsync_core::alerts::{
        compose_alert_email_message_with_mode, AlertEmailConfig, AlertTransportConfig,
        HttpEmailConfig, HttpEmailProvider,
    };
    use openboxsync_core::db::{BackupDeletePolicy, SyncState, TrackedItem};
    use openboxsync_core::ipc::{
        evaluate_persisted_circuit_breaker, save_circuit_breaker_report,
        CircuitBreakerFolderSummary, CircuitBreakerReport, CircuitBreakerValidity,
    };
    use openboxsync_core::startup::{initialize_sync_root, MountTable};

    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
    let root_dir = tmp.path().join("home");
    std::fs::create_dir_all(&root_dir).unwrap();
    let mounts = MountTable::from_mount_points(["/"]);
    let root = initialize_sync_root(
        &store,
        &mounts,
        "box-home",
        "home",
        SyncMode::BackupUploadOnly,
        &root_dir,
        None,
    )
    .unwrap();

    // Seed 11 missing tracked files under `researcher_a/` simulating a cumulative streaming
    // backup where 45 deletes already succeeded in earlier slices and 11 more tripped `> 50`.
    let now_str = format_utc(Utc::now());
    let mut tracked = Vec::new();
    for i in 0..11usize {
        tracked.push(TrackedItem {
            box_id: format!("f-dh-{i}"),
            sync_root_id: root.id,
            parent_box_id: Some("box-home".to_string()),
            item_type: ItemType::File,
            rel_path: format!("researcher_a/exp_{i:02}.dat"),
            name: format!("exp_{i:02}.dat"),
            size: 1024,
            sha1: None,
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now_str.clone()),
            updated_at: now_str.clone(),
            remote_name: None,
        });
    }
    store.bulk_upsert_tracked_items(&tracked).unwrap();

    let report = CircuitBreakerReport {
        sync_root_id: root.id,
        root_name: "home".to_string(),
        local_root_path: root_dir.display().to_string(),
        detected_file_deletes: 56,
        already_deleted_before_trip: 45,
        total_bytes: 56 * 1024,
        limit: 50,
        tripped_at: now_str.clone(),
        topmost_missing_prefixes: vec!["researcher_a".to_string()],
        folder_summaries: vec![CircuitBreakerFolderSummary {
            folder_path: "researcher_a".to_string(),
            file_count: 11,
            total_bytes: 11 * 1024,
        }],
        sample_paths: vec!["researcher_a/exp_00.dat".to_string()],
    };
    save_circuit_breaker_report(&store, &report).unwrap();

    // 1. Cumulative report MUST stay `StillActive` (never falsely `Stale` because 11 <= 50).
    assert!(matches!(
        evaluate_persisted_circuit_breaker(&store, 50),
        CircuitBreakerValidity::StillActive {
            remaining_missing_files: 6,
            effective_limit: 50,
            ..
        }
    ));

    // 2. Alert reconciliation in `--system` mode MUST open `CircuitBreakerTripped` (NOT
    //    `DaemonError`!) with affected folder names and `--system` recovery guidance.
    let now = Utc::now();
    reconcile_alert_incidents_sync(
        &store,
        DaemonPhase::Error,
        &AuthHealth::Healthy,
        &[],
        Some("Mass deletion circuit breaker tripped (56 deletes > limit 50)"),
        50,
        86_400,
        None,
        true,
        now,
    );
    let open = store.list_open_alert_incidents().unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].kind, AlertIncidentKind::CircuitBreakerTripped);
    assert!(open[0].summary.contains("'home'"));
    assert!(open[0].details.contains("researcher_a"));
    assert!(open[0]
        .details
        .contains("sudo openboxsync --system circuit-breaker status"));
    assert!(open[0]
        .details
        .contains("sudo openboxsync --system roots set-delete-policy"));
    assert!(open[0].details.contains("keep-on-box"));

    // 3. System-mode email body must use `--system` CLI instructions and circuit-breaker hints.
    let cfg = AlertEmailConfig {
        enabled: true,
        recipients: vec!["admin@example.com".to_string()],
        from_address: "alerts@example.com".to_string(),
        from_name: Some("OpenBoxSync".to_string()),
        transport: AlertTransportConfig::HttpApi(HttpEmailConfig {
            provider: HttpEmailProvider::Resend,
            endpoint_url: Some("https://api.resend.com/emails".to_string()),
            api_key: Some("re_test".to_string()),
            auth_header_name: None,
            auth_header_value: None,
        }),
        reminder_interval_secs: 86_400,
        preferred_digest_hour_local: None,
        send_resolved_emails: true,
        weekly_report: openboxsync_core::alerts::WeeklyReportSchedule::default(),
        verified: true,
        verified_at: Some(now_str),
        verified_transport_fingerprint: None,
        recipient_verifications: std::collections::BTreeMap::new(),
        pending_challenges: std::collections::BTreeMap::new(),
    };
    let msg =
        compose_alert_email_message_with_mode(&cfg, "backup-srv-01", &open, false, None, true, now);
    assert!(msg.subject.contains("Mass Deletion Safety Guard Triggered"));
    assert!(msg.body_text.contains("openboxsync --system status"));
    assert!(msg
        .body_text
        .contains("sudo openboxsync --system circuit-breaker status"));
    assert!(msg
        .body_text
        .contains("sudo openboxsync --system alerts incidents"));

    // 4. Raising the root limit past 56 (e.g. `MirrorWithLimit(100)`) or switching to
    //    `KeepOnBox` cleanly marks the cumulative report `Stale`!
    store
        .set_root_backup_delete_policy(root.id, BackupDeletePolicy::MirrorWithLimit(100))
        .unwrap();
    assert!(matches!(
        evaluate_persisted_circuit_breaker(&store, 50),
        CircuitBreakerValidity::Stale { .. }
    ));
    store
        .set_root_backup_delete_policy(root.id, BackupDeletePolicy::KeepOnBox)
        .unwrap();
    assert!(matches!(
        evaluate_persisted_circuit_breaker(&store, 50),
        CircuitBreakerValidity::Stale { .. }
    ));
    store
        .set_root_backup_delete_policy(root.id, BackupDeletePolicy::MirrorUnlimited)
        .unwrap();
    match evaluate_persisted_circuit_breaker(&store, 50) {
        CircuitBreakerValidity::Stale { reason, .. } => {
            assert!(
                reason.contains("unlimited") && !reason.contains("18446744073709551615"),
                "unexpected unlimited stale reason: {reason}"
            );
        }
        other => panic!("expected Stale for MirrorUnlimited, got {other:?}"),
    }

    // 5. `StateStore::shrink_memory` completes cleanly across writer + read WAL pool.
    store.shrink_memory();
}

#[test]
fn test_queued_sibling_suppresses_false_overdue_alert_and_system_hints_render() {
    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
    let d0 = tmp.path().join("data0");
    let d1 = tmp.path().join("data1");
    std::fs::create_dir_all(&d0).unwrap();
    std::fs::create_dir_all(&d1).unwrap();

    let r0 = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "100".to_string(),
            name: "data0".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            local_path: d0.display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-d0".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();
    let r1 = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "101".to_string(),
            name: "data1".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            local_path: d1.display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-d1".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();

    // Queue `data1` behind `data0`.
    store
        .enqueue_or_coalesce_pending_operation(
            &openboxsync_core::db::NewPendingOperation {
                priority: OP_PRIORITY_HEAVY_BACKGROUND_LOW,
                op_kind: "low_freq_scan".to_string(),
                dedup_key: format!("low_freq_scan:root={}", r1.id),
                sync_root_id: Some(r1.id),
                label: "Scheduled local scan of 'data1'".to_string(),
                payload_json: "{}".to_string(),
            },
            |_, inc| {
                (
                    inc.to_string(),
                    "Scheduled local scan of 'data1'".to_string(),
                )
            },
        )
        .unwrap();

    // 3 days later (> 2x 24h interval): while `data0` is actively syncing, queued `data1`
    // must NOT trigger a false-positive `BackupSlaOverdue` alert!
    let three_days_later = Utc::now() + chrono::Duration::days(3);
    reconcile_backup_sla_overdue_sync(
        &store,
        86_400,
        Some("Scheduled local scan of 'data0'"),
        true,
        three_days_later,
    );
    assert!(
        store.list_open_alert_incidents().unwrap().is_empty(),
        "queued sibling drive behind an actively syncing root must not fire BackupSlaOverdue"
    );
    let _ = r0.id;

    // If NO sibling backup is active/fresh (genuine stall), `data1` fires with accurate
    // "never completed yet" wording and `--system` recovery command hints.
    reconcile_backup_sla_overdue_sync(&store, 86_400, None, true, three_days_later);
    let open = store.list_open_alert_incidents().unwrap();
    assert!(open.iter().any(|i| {
        i.incident_key == AlertIncidentKind::BackupSlaOverdue.root_key(r1.id)
            && i.summary.contains("never completed yet")
            && i.details.contains("openboxsync --system status")
            && i.details
                .contains("sudo openboxsync --system scan --root-id")
    }));
}

#[test]
fn test_alert_fingerprint_survives_wording_upgrades_and_repeats_daily_until_acked() {
    use openboxsync_core::alerts::{
        compose_alert_email_message_with_mode, AlertEmailConfig, AlertTransportConfig,
        HttpEmailConfig, HttpEmailProvider,
    };

    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
    let home_dir = tmp.path().join("home");
    std::fs::create_dir_all(&home_dir).unwrap();
    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "200".to_string(),
            name: "home".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            local_path: home_dir.display().to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-home-fp".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();

    // 1. Insert 2 permanent Linux case-collision skips (including one with an embedded newline).
    for path in [
        "alice/.config/gnome-xdg-terminals.list",
        "alice/.config/rstudio/dict\nionaries",
    ] {
        store
            .upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: root.id,
                rel_path: path.to_string(),
                item_type: ItemType::File,
                size: 27,
                mtime_ns: 1,
                reason: UploadRejectionReason::CaseCollision,
                message: "case collision".to_string(),
            })
            .unwrap();
    }
    let t0 = Utc::now();
    reconcile_alert_incidents_sync(
        &store,
        DaemonPhase::Idle,
        &AuthHealth::Healthy,
        &[],
        None,
        50,
        86_400,
        None,
        true,
        t0,
    );
    let open = store.list_open_alert_incidents().unwrap();
    assert_eq!(open.len(), 1);
    assert!(!open[0].auto_quiet_after_initial);
    assert!(open[0].fingerprint.is_some());
    assert_eq!(open[0].snoozed_until, None);
    assert!(
        !open[0].details.contains('\n'),
        "alert incident details must sanitize embedded newlines: {:?}",
        open[0].details
    );

    // Verify email formatting alignment (`Details:` not indented with extra spaces) and
    // always-daily-until-resolved-or-acknowledged footer copy.
    let cfg = AlertEmailConfig {
        enabled: true,
        recipients: vec!["admin@example.com".to_string()],
        from_address: "alerts@example.com".to_string(),
        from_name: Some("OpenBoxSync".to_string()),
        transport: AlertTransportConfig::HttpApi(HttpEmailConfig {
            provider: HttpEmailProvider::Resend,
            endpoint_url: Some("https://api.resend.com/emails".to_string()),
            api_key: Some("re_test".to_string()),
            auth_header_name: None,
            auth_header_value: None,
        }),
        reminder_interval_secs: 86_400,
        preferred_digest_hour_local: None,
        send_resolved_emails: true,
        weekly_report: openboxsync_core::alerts::WeeklyReportSchedule::default(),
        verified: true,
        verified_at: Some(format_utc(t0)),
        verified_transport_fingerprint: None,
        recipient_verifications: std::collections::BTreeMap::new(),
        pending_challenges: std::collections::BTreeMap::new(),
    };
    let msg =
        compose_alert_email_message_with_mode(&cfg, "lab-server", &open, false, None, true, t0);
    assert!(msg
        .body_text
        .contains("\nDetails:     Reasons: Case Collision (2) | Examples:"));
    assert!(!msg.body_text.contains("\n   Details:"));
    assert!(msg
        .body_text
        .contains("until all open issues are resolved or explicitly acknowledged"));
    assert!(!msg.body_text.contains("will not repeat daily"));

    // 2. Delivering the initial alert does NOT auto-quiet; daily reminders continue until
    //    resolved or explicitly acknowledged by the administrator.
    let key = open[0].incident_key.clone();
    let fp = open[0].fingerprint.clone().unwrap();
    store
        .mark_alert_incidents_delivered(
            std::slice::from_ref(&key),
            t0 + chrono::Duration::hours(24),
            t0 + chrono::Duration::minutes(2),
        )
        .unwrap();
    let after_send = store.list_open_alert_incidents().unwrap();
    assert_eq!(
        after_send[0].snoozed_until, None,
        "permanent-skip incident must NOT auto-quiet after initial alert succeeds"
    );

    // 3. Explicit user `--until-changed` acknowledgement survives wording upgrades with the
    //    SAME semantic fingerprint.
    store
        .acknowledge_alert_incident_until_changed(&key, t0 + chrono::Duration::minutes(5))
        .unwrap();
    let reworded = AlertIncidentUpdate::new(
        key.clone(),
        AlertIncidentKind::RejectedUploads,
        Some(root.id),
        "2 skipped file(s) on Box in 'home' (new prose)",
        "Different formatting/order wording",
    )
    .with_fingerprint(fp.clone());
    let stayed_quiet = store
        .upsert_open_alert_incident(&reworded, t0 + chrono::Duration::hours(1))
        .unwrap();
    assert_eq!(
        stayed_quiet.snoozed_until.as_deref(),
        Some(ALERT_SNOOZE_UNTIL_CHANGED),
        "same semantic fingerprint must stay acknowledged across prose/wording upgrades"
    );

    // 4. Adding a 3rd rejected file changes the semantic fingerprint -> wakes immediately!
    store
        .upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: root.id,
            rel_path: "alice/Documents/NewCaseClash.txt".to_string(),
            item_type: ItemType::File,
            size: 100,
            mtime_ns: 2,
            reason: UploadRejectionReason::CaseCollision,
            message: "case collision".to_string(),
        })
        .unwrap();
    reconcile_alert_incidents_sync(
        &store,
        DaemonPhase::Idle,
        &AuthHealth::Healthy,
        &[],
        None,
        50,
        86_400,
        None,
        true,
        t0 + chrono::Duration::hours(2),
    );
    let woke = store.list_open_alert_incidents().unwrap();
    assert_eq!(
        woke[0].snoozed_until, None,
        "adding a new skipped file must change fingerprint and wake incident immediately"
    );
    assert_ne!(woke[0].fingerprint.as_deref(), Some(fp.as_str()));

    // 5. A second reconcile tick during the coalesce window BEFORE the wake-up email is
    //    delivered keeps the incident unsnoozed.
    reconcile_alert_incidents_sync(
        &store,
        DaemonPhase::Idle,
        &AuthHealth::Healthy,
        &[],
        None,
        50,
        86_400,
        None,
        true,
        t0 + chrono::Duration::hours(2) + chrono::Duration::seconds(30),
    );
    let still_unsnoozed = store.list_open_alert_incidents().unwrap();
    assert_eq!(
        still_unsnoozed[0].snoozed_until, None,
        "reconciling again during coalesce window must not swallow the wake-up email"
    );
}

#[test]
fn test_sweep_stale_rejected_uploads_marker_safety_and_daemon_error_flapping_guard() {
    use openboxsync_core::startup::{initialize_sync_root, MountTable};

    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = StateStore::open(&state_root.join("state.sqlite")).unwrap();

    // Fast-path: 0 rows returns 0 immediately.
    assert_eq!(
        sweep_stale_rejected_uploads_sync(&store, &state_root, 200),
        0
    );

    let root_ok_dir = tmp.path().join("root_ok");
    let root_unmounted_dir = tmp.path().join("root_unmounted");
    std::fs::create_dir_all(&root_ok_dir).unwrap();
    std::fs::create_dir_all(&root_unmounted_dir).unwrap();

    let mounts = MountTable::from_mount_points(["/"]);
    let root_ok = initialize_sync_root(
        &store,
        &mounts,
        "box-ok",
        "ok",
        SyncMode::ActiveTwoWay,
        &root_ok_dir,
        None,
    )
    .unwrap();
    let root_unmounted = initialize_sync_root(
        &store,
        &mounts,
        "box-unmounted",
        "unmounted",
        SyncMode::ActiveTwoWay,
        &root_unmounted_dir,
        None,
    )
    .unwrap();
    // Remove `.openboxsync-root` on `root_unmounted` to simulate an unmounted drive mountpoint.
    std::fs::remove_file(root_unmounted_dir.join(ROOT_MARKER_FILENAME)).unwrap();

    // Seed files in `root_ok`:
    // 1. deleted_file.txt (does not exist on disk -> stale)
    // 2. modified_file.txt (size changed on disk -> stale)
    // 3. unchanged_file.txt (exact same size & mtime -> kept)
    // 4. folder_now_file (was Folder, replaced by File -> stale)
    let mod_path = root_ok_dir.join("modified_file.txt");
    let unch_path = root_ok_dir.join("unchanged_file.txt");
    let f2f_path = root_ok_dir.join("folder_now_file");
    std::fs::write(&mod_path, b"new longer content").unwrap();
    std::fs::write(&unch_path, b"same").unwrap();
    std::fs::write(&f2f_path, b"now a file").unwrap();
    let unch_meta = std::fs::symlink_metadata(&unch_path).unwrap();
    let unch_mtime = metadata_mtime_ns(&unch_meta).unwrap_or(0);

    for entry in [
        NewRejectedUpload {
            sync_root_id: root_ok.id,
            rel_path: "deleted_file.txt".to_string(),
            item_type: ItemType::File,
            size: 10,
            mtime_ns: 1,
            reason: UploadRejectionReason::InvalidName,
            message: "invalid".to_string(),
        },
        NewRejectedUpload {
            sync_root_id: root_ok.id,
            rel_path: "modified_file.txt".to_string(),
            item_type: ItemType::File,
            size: 3,
            mtime_ns: 1,
            reason: UploadRejectionReason::FileSizeLimitExceeded,
            message: "too big".to_string(),
        },
        NewRejectedUpload {
            sync_root_id: root_ok.id,
            rel_path: "unchanged_file.txt".to_string(),
            item_type: ItemType::File,
            size: unch_meta.len(),
            mtime_ns: unch_mtime,
            reason: UploadRejectionReason::CaseCollision,
            message: "case collision".to_string(),
        },
        NewRejectedUpload {
            sync_root_id: root_ok.id,
            rel_path: "folder_now_file".to_string(),
            item_type: ItemType::Folder,
            size: 0,
            mtime_ns: 0,
            reason: UploadRejectionReason::CaseCollision,
            message: "folder collision".to_string(),
        },
        NewRejectedUpload {
            sync_root_id: root_unmounted.id,
            rel_path: "missing_on_unmounted.txt".to_string(),
            item_type: ItemType::File,
            size: 50,
            mtime_ns: 1,
            reason: UploadRejectionReason::CaseCollision,
            message: "must NOT be cleared when marker is missing".to_string(),
        },
    ] {
        store.upsert_rejected_upload(&entry).unwrap();
    }

    let cleared = sweep_stale_rejected_uploads_sync(&store, &state_root, 200);
    assert_eq!(cleared, 3);
    let ok_remaining = store.list_rejected_uploads_for_root(root_ok.id).unwrap();
    assert_eq!(ok_remaining.len(), 1);
    assert_eq!(ok_remaining[0].rel_path, "unchanged_file.txt");

    // Remote non-sidecar collision guard: a `NameConflict` row on `.openboxsync-namemap.json`
    // with `size == 0 && mtime_ns == 0` represents a Box-side user file collision (not a local file),
    // so `sweep_stale_rejected_uploads_sync` must NOT clear it on local `NotFound`, whereas a local
    // case-variant `.OPENBOXSYNC-NAMEMAP.JSON` row with non-zero size/mtime DOES clear once removed!
    store
        .upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: root_ok.id,
            rel_path: "sub/.openboxsync-namemap.json".to_string(),
            item_type: ItemType::File,
            size: 0,
            mtime_ns: 0,
            reason: UploadRejectionReason::NameConflict,
            message: "remote Box folder already has non-OpenBoxSync .openboxsync-namemap.json"
                .to_string(),
        })
        .unwrap();
    store
        .upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: root_ok.id,
            rel_path: "sub/.OPENBOXSYNC-NAMEMAP.JSON".to_string(),
            item_type: ItemType::File,
            size: 16,
            mtime_ns: 42,
            reason: UploadRejectionReason::NameConflict,
            message: "local folder already contains .OPENBOXSYNC-NAMEMAP.JSON".to_string(),
        })
        .unwrap();
    let cleared_sidecar = sweep_stale_rejected_uploads_sync(&store, &state_root, 200);
    assert_eq!(cleared_sidecar, 1);
    let ok_after_sidecar = store.list_rejected_uploads_for_root(root_ok.id).unwrap();
    assert!(ok_after_sidecar
        .iter()
        .any(|r| r.rel_path == "sub/.openboxsync-namemap.json"));
    assert!(!ok_after_sidecar
        .iter()
        .any(|r| r.rel_path == "sub/.OPENBOXSYNC-NAMEMAP.JSON"));
    let unmounted_remaining = store
        .list_rejected_uploads_for_root(root_unmounted.id)
        .unwrap();
    assert_eq!(
        unmounted_remaining.len(),
        1,
        "missing root marker must protect all rejected_uploads rows on unmounted drive"
    );

    // DaemonError flapping guard: starting a sync while `last_error` is still set must NOT
    // resolve an open `daemon_error` incident; completing cleanly (`Idle` or `last_error=None`)
    // resolves it.
    let t0 = Utc::now();
    reconcile_alert_incidents_sync(
        &store,
        DaemonPhase::Error,
        &AuthHealth::Healthy,
        &[],
        Some("upstream 503\nservice unavailable"),
        50,
        86_400,
        None,
        false,
        t0,
    );
    let open_err = store
        .list_open_alert_incidents()
        .unwrap()
        .into_iter()
        .find(|i| i.kind == AlertIncidentKind::DaemonError)
        .expect("daemon_error should open");
    assert!(open_err.fingerprint.is_some());
    assert!(!open_err.details.contains('\n'));

    reconcile_alert_incidents_sync(
        &store,
        DaemonPhase::Syncing,
        &AuthHealth::Healthy,
        &[],
        Some("upstream 503\nservice unavailable"),
        50,
        86_400,
        Some("sync"),
        false,
        t0 + chrono::Duration::seconds(5),
    );
    assert!(
        store
            .list_open_alert_incidents()
            .unwrap()
            .iter()
            .any(|i| i.kind == AlertIncidentKind::DaemonError),
        "starting a sync while last_error is still set must not flap daemon_error resolved"
    );

    reconcile_alert_incidents_sync(
        &store,
        DaemonPhase::Idle,
        &AuthHealth::Healthy,
        &[],
        None,
        50,
        86_400,
        None,
        false,
        t0 + chrono::Duration::seconds(10),
    );
    assert!(
        !store
            .list_open_alert_incidents()
            .unwrap()
            .iter()
            .any(|i| i.kind == AlertIncidentKind::DaemonError),
        "returning to Idle cleanly must resolve daemon_error"
    );
}

#[test]
fn test_stale_rejected_sweep_distinguishes_deleted_vs_modified_and_holds_premature_all_clear() {
    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path().join("state");
    let root_a_dir = tmp.path().join("backup_a");
    let root_clean_dir = tmp.path().join("backup_clean");
    std::fs::create_dir_all(&state_root).unwrap();
    std::fs::create_dir_all(&root_a_dir).unwrap();
    std::fs::create_dir_all(&root_clean_dir).unwrap();

    let store = StateStore::open(&state_root.join("state.sqlite")).unwrap();
    let mounts = openboxsync_core::startup::MountTable::from_mount_points(["/"]);
    let root_a = openboxsync_core::startup::initialize_sync_root(
        &store,
        &mounts,
        "box-a",
        "backup_a",
        SyncMode::ActiveTwoWay,
        &root_a_dir,
        None,
    )
    .unwrap();
    let root_clean = openboxsync_core::startup::initialize_sync_root(
        &store,
        &mounts,
        "box-clean",
        "backup_clean",
        SyncMode::ActiveTwoWay,
        &root_clean_dir,
        None,
    )
    .unwrap();

    let del_path = root_a_dir.join("deleted.bin");
    let mod_path = root_a_dir.join("fixed.bin");
    std::fs::write(&del_path, b"old-delete").unwrap();
    std::fs::write(&mod_path, b"old-content-before-fix").unwrap();

    for (rel, sz) in [
        ("deleted.bin", b"old-delete".len() as u64),
        ("fixed.bin", b"old-content-before-fix".len() as u64),
    ] {
        store
            .upsert_rejected_upload(&openboxsync_core::db::NewRejectedUpload {
                sync_root_id: root_a.id,
                rel_path: rel.to_string(),
                item_type: ItemType::File,
                size: sz,
                mtime_ns: 1,
                reason: openboxsync_core::db::UploadRejectionReason::Forbidden,
                message: "Box upload security filter blocked file (HTTP 403)".to_string(),
            })
            .unwrap();
    }

    let t0 = Utc::now();
    reconcile_alert_incidents_sync(
        &store,
        DaemonPhase::Idle,
        &AuthHealth::Healthy,
        &[],
        None,
        50,
        86_400,
        None,
        true,
        t0,
    );
    let rej_key = AlertIncidentKind::RejectedUploads.root_key(root_a.id);
    assert!(store
        .list_open_alert_incidents()
        .unwrap()
        .iter()
        .any(|i| i.incident_key == rej_key));

    // Delete one rejected file and modify/shrink the other on disk.
    std::fs::remove_file(&del_path).unwrap();
    std::fs::write(&mod_path, b"fixed-short").unwrap();

    let cursor = std::sync::atomic::AtomicUsize::new(0);
    let sweep =
        sweep_stale_rejected_uploads_detailed_sync_with_cursor(&store, &state_root, 200, &cursor);
    assert_eq!(sweep.cleared_deleted, 1);
    assert_eq!(
        sweep.cleared_modified_by_root,
        vec![(root_a.id, vec!["fixed.bin".to_string()])]
    );
    assert_eq!(store.count_rejected_uploads().unwrap(), 0);

    // Verify-before-all-clear hold: while targeted retry is pending for `root_a`, its open
    // incident MUST stay open (no premature All Clear), while `root_clean` (which had no open
    // incident) must NOT open a spurious incident even if held.
    let held = HashSet::from([root_a.id, root_clean.id]);
    reconcile_alert_incidents_sync_with_holds(
        &store,
        DaemonPhase::Idle,
        &AuthHealth::Healthy,
        &[],
        None,
        50,
        86_400,
        None,
        true,
        t0 + chrono::Duration::seconds(5),
        &held,
    );
    let open_while_held = store.list_open_alert_incidents().unwrap();
    assert_eq!(open_while_held.len(), 1);
    assert_eq!(open_while_held[0].incident_key, rej_key);

    // Once the targeted retry completes cleanly and releases the hold, the incident resolves!
    reconcile_alert_incidents_sync_with_holds(
        &store,
        DaemonPhase::Idle,
        &AuthHealth::Healthy,
        &[],
        None,
        50,
        86_400,
        None,
        true,
        t0 + chrono::Duration::seconds(10),
        &HashSet::new(),
    );
    assert!(
        store.list_open_alert_incidents().unwrap().is_empty(),
        "releasing the verify-before-all-clear hold with 0 rejections must resolve the incident"
    );
}
