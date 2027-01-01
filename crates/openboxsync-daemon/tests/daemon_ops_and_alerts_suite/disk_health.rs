//! End-to-end integration tests for local disk health warnings, Acknowledge ("until changed")
//! suppression and wake-on-worse, replaced-disk resolution, missing-UDisks2 alert retention,
//! weekly email "Disks" reporting, tray visual state, daily-history retention cap, and privacy
//! (zero raw serial numbers anywhere in SQLite, emails, public status, or diagnostics).

use chrono::{Duration, FixedOffset, TimeZone, Utc};
use openboxsync_core::alerts::{
    build_backup_status_report, compose_alert_email_message_with_mode,
    compose_backup_status_report_email, render_report_html, render_report_plain_text,
    AlertEmailConfig, AlertIncidentKind, AlertIncidentSeverity, AlertIncidentStatus,
    WeeklyReportSchedule,
};
use openboxsync_core::db::retry_issues::SkipProblem;
use openboxsync_core::db::{NewSyncRoot, StateStore, SyncMode};
use openboxsync_core::diagnostics::{export_diagnostic_bundle_zip, DiagnosticBundleOptions};
use openboxsync_core::disk_health::{
    hash_disk_id, AtaSmartAttribute, AtaSmartSnapshot, DiskBusKind, DiskHealthState,
    DiskIoStatCounter, DiskProbeInput, DiskSmartProbe, DISK_HEALTH_DAILY_RETENTION_DAYS,
};
use openboxsync_core::ipc::{DaemonPhase, IpcClient, IpcPayload, IpcRequest, IpcResponse};
use openboxsync_core::paths::{AppPaths, RealUserHome};
use openboxsync_core::service::SystemBackupPublicStatus;
use openboxsync_core::startup::{MountTable, StartupEnvironment};
use openboxsync_daemon::daemon::{start_daemon, DaemonConfig};
use openboxsync_daemon::disk_health::udisks2::pick_udisks2_block_dev_name;
use openboxsync_daemon::disk_health::{
    attribute_disk_faults_to_locations, is_location_unmounted_for_mount_point,
    match_prior_disk_for_unavailable_probe, probe_monitored_local_disks,
    reconcile_disk_health_pass, DiskHealthMonitorState, MonitoredLocation,
};
use openboxsync_daemon::tray::{TraySnapshot, TrayVisualState};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime};
use tempfile::TempDir;

fn ata_attr(
    id: u8,
    name: &str,
    value: i32,
    threshold: i32,
    pretty: i64,
    unit: i32,
) -> AtaSmartAttribute {
    AtaSmartAttribute {
        id,
        name: name.to_string(),
        flags: 0x0032,
        value,
        worst: value,
        threshold,
        pretty,
        pretty_unit: unit,
    }
}

fn failing_toshiba_input(
    raw_serial: &str,
    reallocated: u64,
    pending: u64,
    temp_k: f64,
    poh_hours: u64,
) -> DiskProbeInput {
    DiskProbeInput {
        disk_id: hash_disk_id(&format!("udisks2-serial:TOSHIBA HDWD130:{raw_serial}")),
        display_name: "TOSHIBA HDWD130".to_string(),
        bus_kind: DiskBusKind::Ata,
        is_ssd: Some(false),
        roles: vec!["Synced: data0".to_string()],
        mount_points: vec!["/mnt/data0".to_string()],
        smart: DiskSmartProbe::Ata(AtaSmartSnapshot {
            smart_supported: true,
            smart_enabled: true,
            smart_updated_unix: Some(1_798_265_780),
            smart_failing: false,
            num_attributes_failing: 0,
            num_attributes_failed_in_past: 0,
            num_bad_sectors: (reallocated + pending) as i64,
            power_on_seconds: Some(poh_hours * 3600),
            temperature_kelvin: Some(temp_k),
            selftest_status: Some("success".to_string()),
            attributes: vec![
                ata_attr(5, "reallocated-sector-count", 83, 5, reallocated as i64, 3),
                ata_attr(197, "current-pending-sector", 97, 0, pending as i64, 3),
                ata_attr(198, "offline-uncorrectable", 100, 0, 0, 3),
                ata_attr(199, "udma-crc-error-count", 200, 0, 1, 1),
            ],
        }),
        fs_errors: 0,
        read_fault_files: 0,
        io_delta: None,
    }
}

#[test]
fn test_disk_health_acknowledge_wakes_only_on_worse_and_unavailable_never_closes_alert() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("state"));
    paths.ensure_dirs().unwrap();
    let store = StateStore::open_in_app_paths(&paths).unwrap();

    let secret_serial = "TOSHIBA-RAW-SERIAL-XYZ98765";
    let t0 = Utc.with_ymd_and_hms(2026, 12, 20, 8, 0, 0).unwrap();
    let present: HashSet<String> = ["/mnt/data0".to_string()].into_iter().collect();
    let roles: HashSet<String> = ["Synced: data0".to_string()].into_iter().collect();
    let mut mon = DiskHealthMonitorState::default();

    // 1. First check: failing disk with 690 bad sectors opens 1 critical alert & emits 1 popup.
    let input1 = failing_toshiba_input(secret_serial, 450, 240, 316.0, 55_804);
    let disk_id = input1.disk_id.clone();
    let inc_key = AlertIncidentKind::DiskHealth.disk_key(&disk_id);

    let (snap1, popups1, changed1) =
        reconcile_disk_health_pass(&store, &[input1], &present, &roles, t0, &mut mon);
    assert!(changed1);
    assert_eq!(snap1.failing_count, 1);
    assert_eq!(snap1.unacknowledged_trouble_count, 1);
    assert_eq!(popups1.len(), 1);
    assert_eq!(popups1[0].state, DiskHealthState::Failing);

    let open = store.list_open_alert_incidents().unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].incident_key, inc_key);
    assert_eq!(open[0].severity, AlertIncidentSeverity::Critical);
    assert!(!open[0].is_snoozed_at(t0));

    // 2. Acknowledge ("until changed"): harmless temp/uptime ticks must NOT wake alert or popup!
    store
        .acknowledge_alert_incident_until_changed(&inc_key, t0 + Duration::minutes(5))
        .unwrap();
    let input2 = failing_toshiba_input(secret_serial, 450, 240, 319.0, 55_812);
    let (snap2, popups2, _) = reconcile_disk_health_pass(
        &store,
        &[input2],
        &present,
        &roles,
        t0 + Duration::hours(8),
        &mut mon,
    );
    assert!(
        popups2.is_empty(),
        "acknowledged disk must not pop up again on temp/age ticks"
    );
    assert_eq!(snap2.unacknowledged_trouble_count, 0);
    assert!(snap2.disks[0].acknowledged);

    // Weekly status report MUST always contain Disks part, never say "Healthy", and leak 0 serials!
    let est = FixedOffset::west_opt(5 * 3600).unwrap();
    let report = build_backup_status_report(
        &store,
        "StudentsServer",
        &WeeklyReportSchedule::default(),
        true,
        true,
        &(t0 + Duration::hours(8)).with_timezone(&est),
    )
    .unwrap();
    assert_eq!(report.disks.len(), 1);
    assert_eq!(report.disks[0].bad_sectors, Some(690));
    assert!(report.disks[0].acknowledged);
    let plain = render_report_plain_text(&report, &est);
    let html = render_report_html(&report, &est);
    assert!(plain.contains("Disks:"));
    assert!(plain.contains("TOSHIBA HDWD130"));
    assert!(plain.contains("690"));
    assert!(!plain.contains("Health:           Healthy"));
    assert!(!plain.contains(secret_serial));
    assert!(html.contains(">Disks<"));
    assert!(html.contains("Acknowledged Issues"));
    assert!(!html.contains(secret_serial));

    // 3. Missing UDisks2 ("Cannot be checked"): MUST display Unavailable AND keep alert open!
    let input_unavail = DiskProbeInput {
        disk_id: disk_id.clone(),
        display_name: "TOSHIBA HDWD130".to_string(),
        bus_kind: DiskBusKind::Ata,
        is_ssd: Some(false),
        roles: vec!["Synced: data0".to_string()],
        mount_points: vec!["/mnt/data0".to_string()],
        smart: DiskSmartProbe::Unavailable {
            reason: "UDisks2 service unavailable".to_string(),
        },
        fs_errors: 0,
        read_fault_files: 0,
        io_delta: None,
    };
    let (snap_unavail, popups_unavail, _) = reconcile_disk_health_pass(
        &store,
        &[input_unavail],
        &present,
        &roles,
        t0 + Duration::hours(12),
        &mut mon,
    );
    assert_eq!(snap_unavail.unavailable_count, 1);
    assert_eq!(snap_unavail.healthy_count, 0);
    assert_eq!(snap_unavail.disks[0].state_label, "Cannot be checked");
    assert!(popups_unavail.is_empty());
    let still_open = store.list_open_alert_incidents().unwrap();
    assert_eq!(
        still_open.len(),
        1,
        "missing UDisks2 / Cannot be checked must NEVER close an existing disk alert"
    );

    // 4. Worse reading (690 -> 695 bad sectors): wakes Acknowledge, fires new popup & alert email!
    let input_worse = failing_toshiba_input(secret_serial, 452, 243, 317.0, 55_828);
    let (snap_worse, popups_worse, _) = reconcile_disk_health_pass(
        &store,
        &[input_worse],
        &present,
        &roles,
        t0 + Duration::days(1),
        &mut mon,
    );
    assert_eq!(snap_worse.unacknowledged_trouble_count, 1);
    assert!(!snap_worse.disks[0].acknowledged);
    assert_eq!(
        popups_worse.len(),
        1,
        "worse reading must wake Acknowledge and pop up"
    );
    assert_eq!(snap_worse.disks[0].bad_sectors_delta, Some(5));

    // 5. Physically replaced disk at /mnt/data0 -> resolves old alert cleanly!
    let replacement = DiskProbeInput {
        disk_id: hash_disk_id("udisks2-serial:WDC WD4003FFBX:NEW-DISK-001"),
        display_name: "WDC WD4003FFBX".to_string(),
        bus_kind: DiskBusKind::Ata,
        is_ssd: Some(false),
        roles: vec!["Synced: data0".to_string()],
        mount_points: vec!["/mnt/data0".to_string()],
        smart: DiskSmartProbe::Ata(AtaSmartSnapshot {
            smart_supported: true,
            smart_enabled: true,
            smart_updated_unix: Some(1_798_400_000),
            smart_failing: false,
            num_bad_sectors: 0,
            power_on_seconds: Some(7_200),
            temperature_kelvin: Some(305.0),
            ..Default::default()
        }),
        fs_errors: 0,
        read_fault_files: 0,
        io_delta: None,
    };
    let (snap_rep, popups_rep, _) = reconcile_disk_health_pass(
        &store,
        &[replacement],
        &present,
        &roles,
        t0 + Duration::days(2),
        &mut mon,
    );
    assert!(popups_rep.is_empty());
    assert_eq!(snap_rep.disks.len(), 1);
    assert_eq!(snap_rep.healthy_count, 1);
    assert_eq!(snap_rep.failing_count, 0);
    assert!(
        store.list_open_alert_incidents().unwrap().is_empty(),
        "replacing failing disk must resolve its old alert"
    );
    let all_inc = store.list_alert_incidents(true, 10).unwrap();
    assert_eq!(all_inc[0].status, AlertIncidentStatus::Resolved);

    // 6. Diagnostic bundle includes scrubbed disk_health.json and leaks ZERO raw serials!
    let zip_path = tmp.path().join("diag.zip");
    let diag_rep = export_diagnostic_bundle_zip(
        &paths,
        &store,
        None,
        &zip_path,
        &DiagnosticBundleOptions { include_perf: true },
    )
    .unwrap();
    assert!(diag_rep
        .included_files
        .iter()
        .any(|f| f == "disk_health.json"));
    let mut zip_bytes = Vec::new();
    std::fs::File::open(&zip_path)
        .unwrap()
        .read_to_end(&mut zip_bytes)
        .unwrap();
    let entries =
        openboxsync_core::archive::read_zip_entries(&zip_bytes, 16 * 1024 * 1024).unwrap();
    let disk_health_json = entries
        .iter()
        .find(|(name, _)| name == "disk_health.json")
        .map(|(_, data)| String::from_utf8_lossy(data).into_owned())
        .expect("disk_health.json must be present in diagnostic bundle");
    assert!(disk_health_json.contains("WDC WD4003FFBX"));
    for (name, data) in &entries {
        let text = String::from_utf8_lossy(data);
        assert!(
            !text.contains(secret_serial),
            "{name} leaked raw serial {secret_serial}"
        );
        assert!(
            !text.contains("NEW-DISK-001"),
            "{name} leaked raw serial NEW-DISK-001"
        );
    }
}

#[test]
fn test_daily_history_strictly_capped_at_90_rows_per_disk() {
    let tmp = TempDir::new().unwrap();
    let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
    let start = Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap();
    let present: HashSet<String> = ["/".to_string()].into_iter().collect();
    let roles: HashSet<String> = ["Records".to_string()].into_iter().collect();
    let mut mon = DiskHealthMonitorState::default();

    let input = DiskProbeInput {
        disk_id: hash_disk_id("cap-test-disk"),
        display_name: "Healthy NVMe".to_string(),
        bus_kind: DiskBusKind::Nvme,
        is_ssd: Some(true),
        roles: vec!["Records".to_string()],
        mount_points: vec!["/".to_string()],
        smart: DiskSmartProbe::GenericPredict {
            predict_failure: false,
            temperature_c: Some(40),
        },
        fs_errors: 0,
        read_fault_files: 0,
        io_delta: None,
    };

    for day in 0..105 {
        reconcile_disk_health_pass(
            &store,
            std::slice::from_ref(&input),
            &present,
            &roles,
            start + Duration::days(day),
            &mut mon,
        );
    }

    let hist = store.list_disk_daily_history(&input.disk_id).unwrap();
    assert_eq!(hist.len(), DISK_HEALTH_DAILY_RETENTION_DAYS);
}

#[tokio::test]
async fn test_live_daemon_ipc_get_disk_health_tray_and_public_status_privacy() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("daemon.home"));
    paths.ensure_dirs().unwrap();

    // Seed a failing disk before booting the daemon so IPC, TraySnapshot, and public-status.json
    // all reflect it deterministically without depending on host hardware.
    let secret_serial = "DO-NOT-LEAK-SERIAL-443322";
    {
        let store = StateStore::open_in_app_paths(&paths).unwrap();
        let present: HashSet<String> = ["/mnt/data0".to_string()].into_iter().collect();
        let roles: HashSet<String> = ["Synced: data0".to_string()].into_iter().collect();
        let mut mon = DiskHealthMonitorState::default();
        let input = failing_toshiba_input(secret_serial, 450, 240, 316.0, 55_804);
        reconcile_disk_health_pass(&store, &[input], &present, &roles, Utc::now(), &mut mon);
    }

    let mut cfg = DaemonConfig::new(
        paths.clone(),
        StartupEnvironment {
            app_paths: paths.clone(),
            real_user_home: RealUserHome::from_path(tmp.path().join("home")),
            machine_id: "test-machine-disk-health".to_string(),
            mount_table: MountTable::from_mount_points(["/"]),
            current_exec: None,
            now: Utc::now(),
            now_system: SystemTime::now(),
            stale_boxpart_age: std::time::Duration::from_secs(24 * 3600),
        },
    );
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.headless_mode = true;
    cfg.system_mode = true;
    cfg.enable_background_disk_health_checks = false;

    let handle = start_daemon(cfg).await.unwrap();

    // 1. IPC GetDiskHealth (cached) returns seeded failing disk without serial.
    let resp = IpcClient::send(
        &handle.socket_path,
        &IpcRequest::GetDiskHealth { refresh: false },
    )
    .await
    .unwrap();
    let snap = match resp {
        IpcResponse::Ok(IpcPayload::DiskHealth(s)) => s,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(snap.failing_count, 1);
    assert_eq!(snap.unacknowledged_trouble_count, 1);
    let inc_key = snap.disks[0].incident_key.clone();

    // 2. DaemonStatus -> TraySnapshot shows Attention while unacknowledged, Idle after Ack!
    let mut status = match IpcClient::send(&handle.socket_path, &IpcRequest::Status)
        .await
        .unwrap()
    {
        IpcResponse::Ok(IpcPayload::Status(s)) => s,
        other => panic!("unexpected status: {other:?}"),
    };
    status.phase = DaemonPhase::Idle;
    status.recovery_issues.clear();
    let tray_before = TraySnapshot::from(&status);
    assert_eq!(tray_before.visual_state(), TrayVisualState::Attention);
    assert!(tray_before.status_line().contains("Disk failing"));

    // Public status snapshot must contain disk summary and ZERO raw serials!
    let pub_raw = std::fs::read_to_string(paths.public_status_path()).unwrap();
    assert!(!pub_raw.contains(secret_serial));
    let pub_st = SystemBackupPublicStatus::load_from_path(&paths.public_status_path()).unwrap();
    assert_eq!(
        pub_st.disk_health.as_ref().map(|d| d.failing_count),
        Some(1)
    );

    // Acknowledge via IPC -> TraySnapshot stops nagging (returns to Idle).
    let ack_resp = IpcClient::send(
        &handle.socket_path,
        &IpcRequest::AckAlertIncident {
            incident_key: inc_key,
            snooze_secs: None,
            until_changed: true,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        ack_resp,
        IpcResponse::Ok(IpcPayload::AlertIncidentUpdated { .. })
    ));

    let mut status_after = match IpcClient::send(&handle.socket_path, &IpcRequest::Status)
        .await
        .unwrap()
    {
        IpcResponse::Ok(IpcPayload::Status(s)) => s,
        other => panic!("unexpected status: {other:?}"),
    };
    status_after.phase = DaemonPhase::Idle;
    status_after.recovery_issues.clear();
    let tray_after = TraySnapshot::from(&status_after);
    assert_eq!(tray_after.visual_state(), TrayVisualState::Idle);
    assert_eq!(tray_after.disk_health_unacked_failing, 0);

    handle.shutdown();
}

#[tokio::test]
async fn test_live_local_disk_probe_reads_without_root_or_serials() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("probe.home"));
    paths.ensure_dirs().unwrap();
    let store = StateStore::open_in_app_paths(&paths).unwrap();
    let cache_dir = paths.default_hydration_cache_dir();
    std::fs::create_dir_all(&cache_dir).unwrap();

    let mut mon = DiskHealthMonitorState::default();
    let (inputs, present_mounts, configured_roles) =
        probe_monitored_local_disks(&paths, &store, &cache_dir, &mut mon).await;

    // On a non-tmpfs local filesystem (Linux ext4/xfs/btrfs or Windows NTFS), probing returns
    // privacy-safe hashed IDs and non-empty roles without requiring root/admin; on a tmpfs-only
    // `/tmp` container, inputs may be empty (which is also strictly valid!).
    for inp in &inputs {
        assert!(inp.disk_id.starts_with("disk-"));
        assert_eq!(inp.disk_id.len(), 21);
        assert!(!inp.display_name.is_empty());
        assert!(!inp.roles.is_empty());
    }

    let (snap, _, _) = reconcile_disk_health_pass(
        &store,
        &inputs,
        &present_mounts,
        &configured_roles,
        Utc::now(),
        &mut mon,
    );
    assert_eq!(snap.disks.len(), inputs.len());
}

#[test]
fn test_udisks2_device_precedence_submount_faults_unmounted_guard_and_io_anchor() {
    // 1. UDisks2 `Device` ("/dev/sda") must win over symlink `PreferredDevice` ("/dev/disk/by-id/...").
    assert_eq!(
        pick_udisks2_block_dev_name(
            Some("/dev/sda"),
            Some("/dev/disk/by-id/ata-TOSHIBA_HDWD130_XYZ"),
        ),
        Some("sda".to_string())
    );
    assert_eq!(
        pick_udisks2_block_dev_name(None, Some("/dev/nvme0n1")),
        Some("nvme0n1".to_string())
    );

    // 2. Submount vs parent-root read-fault attribution must NEVER cross-blame sibling disks.
    let locs = vec![
        MonitoredLocation {
            path: PathBuf::from("/mnt/main"),
            role: "Synced: Main".to_string(),
            sync_root_id: Some(1),
            submount_rel_prefix: None,
            parent_root_path: None,
            expected_mount_point: Some(PathBuf::from("/mnt/main")),
            allow_ancestor_fallback: false,
        },
        MonitoredLocation {
            path: PathBuf::from("/mnt/main/subdisk"),
            role: "Synced: Main (subdisk)".to_string(),
            sync_root_id: Some(1),
            submount_rel_prefix: Some("subdisk".to_string()),
            parent_root_path: Some(PathBuf::from("/mnt/main")),
            expected_mount_point: None,
            allow_ancestor_fallback: false,
        },
    ];
    let mut faults = HashMap::new();
    faults.insert(
        1i64,
        vec![
            "top_bad.bin".to_string(),
            "subdisk/inner_bad1.bin".to_string(),
            "subdisk/inner_bad2.bin".to_string(),
            "subdisk/inner_bad3.bin".to_string(),
            "subdisk_other/not_submount.bin".to_string(),
        ],
    );
    let counts = attribute_disk_faults_to_locations(&locs, &faults);
    assert_eq!(
        counts,
        vec![2, 3],
        "parent disk gets 2 faults (top_bad + subdisk_other), submount disk gets 3"
    );

    // 3. Unmounted external root (`/mnt/data0` falling onto `/`) and unmounted submount
    //    falling onto its parent mount must both be detected and skipped.
    assert!(is_location_unmounted_for_mount_point(
        &locs[0],
        Path::new("/"),
        None,
    ));
    assert!(!is_location_unmounted_for_mount_point(
        &locs[0],
        Path::new("/mnt/main"),
        None,
    ));
    assert!(is_location_unmounted_for_mount_point(
        &locs[1],
        Path::new("/mnt/main"),
        Some(Path::new("/mnt/main")),
    ));
    assert!(!is_location_unmounted_for_mount_point(
        &locs[1],
        Path::new("/mnt/main/subdisk"),
        Some(Path::new("/mnt/main")),
    ));

    // 4. Manual refresh (< 60s) and quiet 15m interval (< 200 reads) must preserve I/O anchor.
    let mut mon = DiskHealthMonitorState::default();
    let t0 = Instant::now();
    let c0 = DiskIoStatCounter {
        reads_completed: 1_000,
        read_time_ms: 10_000,
        writes_completed: 100,
        write_time_ms: 1_000,
        io_time_ms: 5_000,
    };
    assert!(mon.record_io_sample("disk-a", c0, t0).is_none());

    // Manual refresh 30s later: returns None and MUST keep t0 anchor intact.
    let c_30s = DiskIoStatCounter {
        reads_completed: 1_050,
        read_time_ms: 10_500,
        ..c0
    };
    assert!(mon
        .record_io_sample("disk-a", c_30s, t0 + std::time::Duration::from_secs(30))
        .is_none());

    // Quiet 15m poll (only 120 reads since t0): returns None and keeps t0 anchor for 30m.
    let c_15m = DiskIoStatCounter {
        reads_completed: 1_120,
        read_time_ms: 11_200,
        ..c0
    };
    assert!(mon
        .record_io_sample("disk-a", c_15m, t0 + std::time::Duration::from_secs(900))
        .is_none());

    // Next 15m poll (250 reads since t0): emits a valid delta instead of being starved!
    let c_30m = DiskIoStatCounter {
        reads_completed: 1_250,
        read_time_ms: 12_500,
        ..c0
    };
    let delta = mon
        .record_io_sample("disk-a", c_30m, t0 + std::time::Duration::from_secs(1800))
        .expect("preserved anchor must yield valid latency delta");
    assert_eq!(delta.reads, 250);
    assert_eq!(delta.read_time_ms, 2_500);
}

#[test]
fn test_udisks2_outage_reuses_prior_id_and_privacy_and_timed_snooze_stay_consistent() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("state"));
    paths.ensure_dirs().unwrap();
    let store = StateStore::open_in_app_paths(&paths).unwrap();

    // Seed a sync root with a sensitive name and submount path to verify privacy scrubbing.
    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "box-123".to_string(),
            name: "SecretClientFolder".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            local_path: "/mnt/data0".to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-secret".to_string(),
            expected_mount_point: Some("/mnt/data0".to_string()),
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();
    let now = Utc.with_ymd_and_hms(2026, 12, 26, 10, 0, 0).unwrap();
    store
        .note_skipped_path_deferred(root.id, "sub/a.bin", SkipProblem::DiskFault, "eio", now)
        .unwrap();
    let fault_map = store.list_disk_fault_paths_by_root().unwrap();
    assert_eq!(
        fault_map.get(&root.id),
        Some(&vec!["sub/a.bin".to_string()])
    );

    let present: HashSet<String> = ["/mnt/data0".to_string()].into_iter().collect();
    let roles: HashSet<String> =
        ["Synced: SecretClientFolder (private/nested/subdisk)".to_string()]
            .into_iter()
            .collect();
    let mut mon = DiskHealthMonitorState::default();

    let mut input = failing_toshiba_input("RAW-SER-123", 450, 240, 316.0, 55_804);
    input.roles = vec!["Synced: SecretClientFolder (private/nested/subdisk)".to_string()];
    let disk_id = input.disk_id.clone();
    let inc_key = AlertIncidentKind::DiskHealth.disk_key(&disk_id);

    let (snap1, _, changed1) =
        reconcile_disk_health_pass(&store, &[input.clone()], &present, &roles, now, &mut mon);
    assert!(changed1);
    assert_eq!(snap1.failing_count, 1);

    // 1. Simulate UDisks2 outage: matching prior record by mount point reuses exact `disk_id`.
    let prior = store.list_disk_health_records(true).unwrap();
    let mps: BTreeSet<String> = ["/mnt/data0".to_string()].into_iter().collect();
    let matched = match_prior_disk_for_unavailable_probe(&mps, &prior).unwrap();
    assert_eq!(matched.0, disk_id);

    // 2. Timed snooze (`--for 7d`): report must show `[snoozed]` and NOT `[OpenBoxSync][Attention]`,
    //    and subsequent unchanged disk probes must return `alerts_changed == false`.
    store
        .snooze_alert_incident(&inc_key, 7 * 86_400, now + Duration::minutes(1))
        .unwrap();
    let (_, popups_snoozed, changed_snoozed) = reconcile_disk_health_pass(
        &store,
        &[input],
        &present,
        &roles,
        now + Duration::minutes(15),
        &mut mon,
    );
    assert!(popups_snoozed.is_empty());
    assert!(
        !changed_snoozed,
        "unchanged snoozed disk must not wake alert dispatcher every 15 minutes"
    );

    let est = FixedOffset::west_opt(5 * 3600).unwrap();
    let report = build_backup_status_report(
        &store,
        "StudentsServer",
        &WeeklyReportSchedule::default(),
        true,
        true,
        &(now + Duration::minutes(15)).with_timezone(&est),
    )
    .unwrap();
    assert!(report.disks[0].snoozed);
    let plain = render_report_plain_text(&report, &est);
    let html = render_report_html(&report, &est);
    assert!(plain.contains("[snoozed]"));
    assert!(html.contains("(snoozed)"));
    let cfg = AlertEmailConfig {
        enabled: true,
        recipients: vec!["admin@example.com".to_string()],
        from_address: "alerts@example.com".to_string(),
        from_name: None,
        transport: openboxsync_core::alerts::AlertTransportConfig::Sendmail(
            openboxsync_core::alerts::SendmailConfig::default(),
        ),
        reminder_interval_secs: 86_400,
        preferred_digest_hour_local: None,
        send_resolved_emails: true,
        weekly_report: WeeklyReportSchedule::default(),
        verified: true,
        verified_at: None,
        verified_transport_fingerprint: None,
        recipient_verifications: std::collections::BTreeMap::new(),
        pending_challenges: std::collections::BTreeMap::new(),
    };
    let report_email = compose_backup_status_report_email(&cfg, &report, &est);
    assert!(
        !report_email.subject.contains("[Attention]"),
        "snoozed disk must not trigger Attention subject, got: {}",
        report_email.subject
    );

    // 3. Alert digest email includes `openboxsync disks` guidance.
    let open_incs = store.list_open_alert_incidents().unwrap();
    let alert_email = compose_alert_email_message_with_mode(
        &cfg,
        "StudentsServer",
        &open_incs,
        false,
        None,
        true,
        now,
    );
    assert!(
        alert_email
            .body_text
            .contains("sudo openboxsync --system disks"),
        "disk alert email should include disk CLI guidance: {}",
        alert_email.body_text
    );

    // 4. Diagnostic bundle MUST anonymize root name & submount path in `disk_health.json`!
    let zip_path = tmp.path().join("diag-privacy.zip");
    export_diagnostic_bundle_zip(
        &paths,
        &store,
        None,
        &zip_path,
        &DiagnosticBundleOptions { include_perf: true },
    )
    .unwrap();
    let mut zip_bytes = Vec::new();
    std::fs::File::open(&zip_path)
        .unwrap()
        .read_to_end(&mut zip_bytes)
        .unwrap();
    let entries =
        openboxsync_core::archive::read_zip_entries(&zip_bytes, 16 * 1024 * 1024).unwrap();
    let disk_health_json = entries
        .iter()
        .find(|(name, _)| name == "disk_health.json")
        .map(|(_, data)| String::from_utf8_lossy(data).into_owned())
        .expect("disk_health.json must be present in diagnostic bundle");
    for (name, data) in &entries {
        let text = String::from_utf8_lossy(data);
        assert!(
            !text.contains("SecretClientFolder"),
            "{name} leaked sync root name: {text}"
        );
        assert!(
            !text.contains("private/nested/subdisk"),
            "{name} leaked submount relative path: {text}"
        );
    }
    assert!(
        disk_health_json.contains("Synced: Root #1 (submount)"),
        "expected anonymized submount role in disk_health.json, got:\n{disk_health_json}"
    );

    // 5. Public status summary strips submount relative path (`private/nested/subdisk`).
    let summary = store.build_disk_health_summary(now).unwrap().unwrap();
    let pub_summary = summary.sanitized_for_public_status();
    let pub_json = serde_json::to_string(&pub_summary).unwrap();
    assert!(!pub_json.contains("private/nested/subdisk"));
    assert!(pub_json.contains("Synced: SecretClientFolder (submount)"));
}

#[tokio::test]
async fn test_disk_health_alerts_once_then_weekly_only_unless_worse_and_heals_legacy_state() {
    use async_trait::async_trait;
    use openboxsync_core::alerts::{
        dispatch_due_alert_emails_with_mode, AlertDeliveryError, AlertDispatchOutcome,
        AlertEmailMessage, AlertEmailTransport, AlertIncidentUpdate,
    };
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct MockMail {
        sent: Mutex<Vec<AlertEmailMessage>>,
    }

    #[async_trait]
    impl AlertEmailTransport for MockMail {
        fn kind_label(&self) -> &'static str {
            "mock"
        }

        async fn send_email(&self, msg: &AlertEmailMessage) -> Result<(), AlertDeliveryError> {
            self.sent.lock().unwrap().push(msg.clone());
            Ok(())
        }
    }

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("state"));
    paths.ensure_dirs().unwrap();
    let store = StateStore::open_in_app_paths(&paths).unwrap();

    let t0 = Utc.with_ymd_and_hms(2026, 12, 28, 2, 28, 0).unwrap();
    let mut cfg = AlertEmailConfig {
        enabled: true,
        recipients: vec!["user@example.com".to_string()],
        from_address: "alerts@example.com".to_string(),
        from_name: Some("OpenBoxSync Alerts".to_string()),
        transport: openboxsync_core::alerts::AlertTransportConfig::Sendmail(
            openboxsync_core::alerts::SendmailConfig::default(),
        ),
        reminder_interval_secs: 86_400,
        preferred_digest_hour_local: None,
        send_resolved_emails: true,
        weekly_report: WeeklyReportSchedule::default(),
        verified: false,
        verified_at: None,
        verified_transport_fingerprint: None,
        recipient_verifications: std::collections::BTreeMap::new(),
        pending_challenges: std::collections::BTreeMap::new(),
    };
    let code = cfg
        .issue_verification_challenge("user@example.com", t0)
        .unwrap();
    cfg.verify_code(Some("user@example.com"), &code, t0)
        .unwrap();

    let present: HashSet<String> = ["/mnt/data0".to_string()].into_iter().collect();
    let roles: HashSet<String> = ["Synced: data0".to_string()].into_iter().collect();
    let mut mon = DiskHealthMonitorState::default();
    let transport = Arc::new(MockMail::default());

    // 1. Failing drive appears -> opens incident and sends ONE novice-friendly immediate email.
    let input1 = failing_toshiba_input("RAW-SER-999", 450, 240, 316.0, 55_860);
    let inc_key = AlertIncidentKind::DiskHealth.disk_key(&input1.disk_id);
    reconcile_disk_health_pass(
        &store,
        std::slice::from_ref(&input1),
        &present,
        &roles,
        t0,
        &mut mon,
    );

    let out1 = dispatch_due_alert_emails_with_mode(
        &store,
        &cfg,
        "LabServer",
        true,
        Some(transport.clone()),
        t0 + Duration::seconds(20),
    )
    .await
    .unwrap();
    assert!(matches!(
        out1,
        AlertDispatchOutcome::SentOpenDigest {
            is_reminder: false,
            ..
        }
    ));
    {
        let sent = transport.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert!(sent[0].body_text.contains("Why you are seeing this:"));
        assert!(sent[0].body_text.contains("What to do next:"));
        assert!(sent[0]
            .body_text
            .contains("will NOT get daily reminder emails"));
    }

    // 2. At +24h and +72h with unchanged readings -> ZERO daily nag emails!
    for hours in [24, 48, 72] {
        reconcile_disk_health_pass(
            &store,
            &[failing_toshiba_input(
                "RAW-SER-999",
                450,
                240,
                317.0,
                55_860 + hours as u64,
            )],
            &present,
            &roles,
            t0 + Duration::hours(hours),
            &mut mon,
        );
        let quiet = dispatch_due_alert_emails_with_mode(
            &store,
            &cfg,
            "LabServer",
            true,
            Some(transport.clone()),
            t0 + Duration::hours(hours) + Duration::minutes(1),
        )
        .await
        .unwrap();
        assert_eq!(
            quiet,
            AlertDispatchOutcome::NothingDue,
            "unchanged disk warning must NOT repeat daily at +{hours}h"
        );
    }
    assert_eq!(transport.sent.lock().unwrap().len(), 1);

    // 3. Weekly status report includes "We already warned you on ..." + plain-English explanation!
    let est = FixedOffset::west_opt(5 * 3600).unwrap();
    let report = build_backup_status_report(
        &store,
        "LabServer",
        &WeeklyReportSchedule::default(),
        true,
        true,
        &(t0 + Duration::days(3)).with_timezone(&est),
    )
    .unwrap();
    let plain = render_report_plain_text(&report, &est);
    let html = render_report_html(&report, &est);
    assert!(plain.contains("We already warned you on"));
    assert!(plain.contains("Why you see this (TOSHIBA HDWD130):"));
    assert!(plain.contains("What to do next (TOSHIBA HDWD130):"));
    assert!(html.contains("Drive Health Explanation: TOSHIBA HDWD130"));
    assert!(html.contains("We already warned you on"));
    assert!(html.contains("Why you are seeing this:"));
    assert!(html.contains("What to do next:"));

    // 4. Drive deteriorates (690 -> 695 bad sectors) -> IMMEDIATELY sends ONE update alert (NOT Daily Reminder)!
    let t_worse = t0 + Duration::days(4);
    reconcile_disk_health_pass(
        &store,
        &[failing_toshiba_input(
            "RAW-SER-999",
            452,
            243,
            318.0,
            55_960,
        )],
        &present,
        &roles,
        t_worse,
        &mut mon,
    );
    let out_worse = dispatch_due_alert_emails_with_mode(
        &store,
        &cfg,
        "LabServer",
        true,
        Some(transport.clone()),
        t_worse + Duration::seconds(20),
    )
    .await
    .unwrap();
    assert!(matches!(
        out_worse,
        AlertDispatchOutcome::SentOpenDigest {
            is_reminder: false,
            ..
        }
    ));
    {
        let sent = transport.sent.lock().unwrap();
        assert_eq!(sent.len(), 2);
        assert!(!sent[1].subject.contains("Daily Reminder"));
        assert!(sent[1].body_text.contains("First warned on"));
        assert!(sent[1].body_text.contains("changed or got worse"));
    }

    // Quiet again 24h after the deterioration update when nothing further changes.
    let quiet_after_update = dispatch_due_alert_emails_with_mode(
        &store,
        &cfg,
        "LabServer",
        true,
        Some(transport.clone()),
        t_worse + Duration::hours(25),
    )
    .await
    .unwrap();
    assert_eq!(quiet_after_update, AlertDispatchOutcome::NothingDue);

    // 5. Unrelated sync error resolves cleanly and sends All Clear even while disk stays quiet open.
    let auth_key = AlertIncidentKind::AuthRequired.global_key();
    let mut auth_upd = AlertIncidentUpdate::new(
        auth_key.clone(),
        AlertIncidentKind::AuthRequired,
        None,
        "Box sign-in expired",
        "Sign in again",
    );
    auth_upd.coalesce_secs_override = Some(0);
    store
        .upsert_open_alert_incident(&auth_upd, t_worse + Duration::hours(26))
        .unwrap();
    let auth_sent = dispatch_due_alert_emails_with_mode(
        &store,
        &cfg,
        "LabServer",
        true,
        Some(transport.clone()),
        t_worse + Duration::hours(26) + Duration::seconds(1),
    )
    .await
    .unwrap();
    assert!(matches!(
        auth_sent,
        AlertDispatchOutcome::SentOpenDigest {
            ref incident_keys,
            ..
        } if incident_keys == &vec![auth_key.clone()]
    ));
    store
        .resolve_alert_incident(&auth_key, t_worse + Duration::hours(27))
        .unwrap();
    let all_clear = dispatch_due_alert_emails_with_mode(
        &store,
        &cfg,
        "LabServer",
        true,
        Some(transport.clone()),
        t_worse + Duration::hours(27) + Duration::seconds(1),
    )
    .await
    .unwrap();
    assert!(matches!(
        all_clear,
        AlertDispatchOutcome::SentResolvedAllClear { .. }
    ));

    // 6. Legacy 24h daily reminder timer migration clears old pre-upgrade `next_notify_at`.
    let legacy_next = (t_worse + Duration::days(3)).to_rfc3339();
    {
        let conn = rusqlite::Connection::open(paths.db_path()).unwrap();
        conn.execute(
            "UPDATE alert_incidents SET next_notify_at = ?1 WHERE incident_key = ?2;",
            rusqlite::params![legacy_next, inc_key],
        )
        .unwrap();
    }
    let cleared = store
        .clear_legacy_disk_health_daily_reminders(t_worse + Duration::hours(28))
        .unwrap();
    assert_eq!(cleared, 1);
    assert_eq!(
        store
            .clear_legacy_disk_health_daily_reminders(t_worse + Duration::hours(28))
            .unwrap(),
        0
    );
    let still_quiet = dispatch_due_alert_emails_with_mode(
        &store,
        &cfg,
        "LabServer",
        true,
        Some(transport.clone()),
        t_worse + Duration::days(5),
    )
    .await
    .unwrap();
    assert_eq!(still_quiet, AlertDispatchOutcome::NothingDue);
}

#[tokio::test]
async fn test_repeated_ssd_pending_sector_flickers_never_cause_email_storm() {
    use async_trait::async_trait;
    use openboxsync_core::alerts::{
        dispatch_due_alert_emails_with_mode, AlertDeliveryError, AlertDispatchOutcome,
        AlertEmailMessage, AlertEmailTransport,
    };
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct MockMail {
        sent: Mutex<Vec<AlertEmailMessage>>,
    }

    #[async_trait]
    impl AlertEmailTransport for MockMail {
        fn kind_label(&self) -> &'static str {
            "mock"
        }

        async fn send_email(&self, msg: &AlertEmailMessage) -> Result<(), AlertDeliveryError> {
            self.sent.lock().unwrap().push(msg.clone());
            Ok(())
        }
    }

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("state"));
    paths.ensure_dirs().unwrap();
    let store = StateStore::open_in_app_paths(&paths).unwrap();

    let t0 = Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap();
    let mut cfg = AlertEmailConfig {
        enabled: true,
        recipients: vec!["user@example.com".to_string()],
        from_address: "alerts@example.com".to_string(),
        from_name: Some("OpenBoxSync Alerts".to_string()),
        transport: openboxsync_core::alerts::AlertTransportConfig::Sendmail(
            openboxsync_core::alerts::SendmailConfig::default(),
        ),
        reminder_interval_secs: 86_400,
        preferred_digest_hour_local: None,
        send_resolved_emails: true,
        weekly_report: WeeklyReportSchedule::default(),
        verified: false,
        verified_at: None,
        verified_transport_fingerprint: None,
        recipient_verifications: std::collections::BTreeMap::new(),
        pending_challenges: std::collections::BTreeMap::new(),
    };
    let code = cfg
        .issue_verification_challenge("user@example.com", t0)
        .unwrap();
    cfg.verify_code(Some("user@example.com"), &code, t0)
        .unwrap();

    let make_worn_ssd = |pending: i64, reallocated: i64, smart_unix: u64| DiskProbeInput {
        disk_id: hash_disk_id("udisks2-serial:CT500MX500SSD4:TEST-SSD-01"),
        display_name: "CT500MX500SSD4".to_string(),
        bus_kind: DiskBusKind::Ata,
        is_ssd: Some(true),
        roles: vec!["Cache".to_string(), "Records".to_string()],
        mount_points: vec!["/".to_string()],
        smart: DiskSmartProbe::Ata(AtaSmartSnapshot {
            smart_supported: true,
            smart_enabled: true,
            smart_updated_unix: Some(smart_unix),
            smart_failing: false,
            num_attributes_failing: 0,
            num_attributes_failed_in_past: 0,
            num_bad_sectors: pending + reallocated,
            power_on_seconds: Some(39_000 * 3600),
            temperature_kelvin: Some(312.0),
            selftest_status: Some("success".to_string()),
            attributes: vec![
                ata_attr(5, "reallocated-sector-count", 100, 10, reallocated, 3),
                ata_attr(197, "current-pending-sector", 100, 0, pending, 3),
                ata_attr(198, "offline-uncorrectable", 100, 0, 0, 3),
                ata_attr(202, "ta-increase-count", -1, 1, 100, 1),
            ],
        }),
        fs_errors: 0,
        read_fault_files: 0,
        io_delta: None,
    };

    let present: HashSet<String> = ["/".to_string()].into_iter().collect();
    let roles: HashSet<String> = ["Cache".to_string(), "Records".to_string()]
        .into_iter()
        .collect();
    let mut mon = DiskHealthMonitorState::default();
    let transport = Arc::new(MockMail::default());
    let mut now = t0;
    let mut smart_unix = 1_798_800_000u64;

    // 1. Initial worn SSD (100% wear, pending=0) sends ONE Watch email.
    reconcile_disk_health_pass(
        &store,
        &[make_worn_ssd(0, 0, smart_unix)],
        &present,
        &roles,
        now,
        &mut mon,
    );
    let out_initial = dispatch_due_alert_emails_with_mode(
        &store,
        &cfg,
        "Workstation",
        true,
        Some(transport.clone()),
        now + Duration::seconds(20),
    )
    .await
    .unwrap();
    assert!(matches!(
        out_initial,
        AlertDispatchOutcome::SentOpenDigest { .. }
    ));
    assert_eq!(transport.sent.lock().unwrap().len(), 1);

    // 2. Six 15-to-60 minute firmware blink episodes (0 -> 1 across 2-4 fresh SMART reads -> 0)
    //    produce ZERO additional emails and ZERO desktop popups!
    for episode in 0..6u64 {
        let polls_at_one = 2 + (episode % 3); // 15m, 30m, 45m across fresh SMART timestamps
        for _ in 0..polls_at_one {
            now += Duration::minutes(15);
            smart_unix += 900;
            let (snap, popups, changed) = reconcile_disk_health_pass(
                &store,
                &[make_worn_ssd(1, 0, smart_unix)],
                &present,
                &roles,
                now,
                &mut mon,
            );
            assert_eq!(snap.watch_count, 1);
            assert_eq!(snap.failing_count, 0);
            assert!(popups.is_empty());
            assert!(!changed);
            let disp = dispatch_due_alert_emails_with_mode(
                &store,
                &cfg,
                "Workstation",
                true,
                Some(transport.clone()),
                now + Duration::seconds(20),
            )
            .await
            .unwrap();
            assert_eq!(disp, AlertDispatchOutcome::NothingDue);
        }
        // Blink clears back to 0.
        now += Duration::minutes(15);
        smart_unix += 900;
        let (snap_clear, popups_clear, _) = reconcile_disk_health_pass(
            &store,
            &[make_worn_ssd(0, 0, smart_unix)],
            &present,
            &roles,
            now,
            &mut mon,
        );
        assert_eq!(snap_clear.watch_count, 1);
        assert_eq!(snap_clear.failing_count, 0);
        assert!(popups_clear.is_empty());
    }
    assert_eq!(
        transport.sent.lock().unwrap().len(),
        1,
        "repeated multi-poll SSD firmware blinks under 2h must emit zero extra emails"
    );

    // 3. Even if pending=1 persists continuously for 2h -> escalates ONCE (email #2).
    now += Duration::minutes(15);
    smart_unix += 900;
    reconcile_disk_health_pass(
        &store,
        &[make_worn_ssd(1, 0, smart_unix)],
        &present,
        &roles,
        now,
        &mut mon,
    );
    now += Duration::hours(2);
    smart_unix += 7200;
    let (snap_confirmed, popups_confirmed, changed_confirmed) = reconcile_disk_health_pass(
        &store,
        &[make_worn_ssd(1, 0, smart_unix)],
        &present,
        &roles,
        now,
        &mut mon,
    );
    assert_eq!(snap_confirmed.failing_count, 1);
    assert_eq!(popups_confirmed.len(), 1);
    assert!(changed_confirmed);
    let out_escalated = dispatch_due_alert_emails_with_mode(
        &store,
        &cfg,
        "Workstation",
        true,
        Some(transport.clone()),
        now + Duration::seconds(20),
    )
    .await
    .unwrap();
    assert!(matches!(
        out_escalated,
        AlertDispatchOutcome::SentOpenDigest { .. }
    ));
    assert_eq!(transport.sent.lock().unwrap().len(), 2);

    // 4. Subsequent 1 -> 0 -> 1 cycles (even lasting >= 2h each!) heal live Watch display cleanly
    //    on 0, yet NEVER re-send email #2 because the monotonic watermark already alerted bad=1!
    for _ in 0..3 {
        now += Duration::minutes(15);
        smart_unix += 900;
        let (snap_watch, popups_watch, changed_watch) = reconcile_disk_health_pass(
            &store,
            &[make_worn_ssd(0, 0, smart_unix)],
            &present,
            &roles,
            now,
            &mut mon,
        );
        assert_eq!(snap_watch.watch_count, 1);
        assert_eq!(snap_watch.failing_count, 0);
        assert!(popups_watch.is_empty());
        assert!(!changed_watch);

        // Return to pending=1 and stay >= 2h.
        now += Duration::minutes(15);
        smart_unix += 900;
        reconcile_disk_health_pass(
            &store,
            &[make_worn_ssd(1, 0, smart_unix)],
            &present,
            &roles,
            now,
            &mut mon,
        );
        now += Duration::hours(2);
        smart_unix += 7200;
        let (snap_again, popups_again, changed_again) = reconcile_disk_health_pass(
            &store,
            &[make_worn_ssd(1, 0, smart_unix)],
            &present,
            &roles,
            now,
            &mut mon,
        );
        assert_eq!(snap_again.failing_count, 1);
        assert!(popups_again.is_empty());
        assert!(!changed_again);
        let disp = dispatch_due_alert_emails_with_mode(
            &store,
            &cfg,
            "Workstation",
            true,
            Some(transport.clone()),
            now + Duration::seconds(20),
        )
        .await
        .unwrap();
        assert_eq!(disp, AlertDispatchOutcome::NothingDue);
    }
    assert_eq!(
        transport.sent.lock().unwrap().len(),
        2,
        "repeated 0 <-> 1 oscillations at the same peak must never re-send alert emails"
    );

    // 5. Genuine deterioration (bad sectors grow from 1 -> 2) wakes alert immediately (email #3)!
    now += Duration::minutes(15);
    smart_unix += 900;
    let (snap_worse, popups_worse, changed_worse) = reconcile_disk_health_pass(
        &store,
        &[make_worn_ssd(2, 0, smart_unix)],
        &present,
        &roles,
        now,
        &mut mon,
    );
    assert_eq!(snap_worse.failing_count, 1);
    assert_eq!(popups_worse.len(), 1);
    assert!(changed_worse);
    let out_worse = dispatch_due_alert_emails_with_mode(
        &store,
        &cfg,
        "Workstation",
        true,
        Some(transport.clone()),
        now + Duration::seconds(20),
    )
    .await
    .unwrap();
    assert!(matches!(
        out_worse,
        AlertDispatchOutcome::SentOpenDigest { .. }
    ));
    assert_eq!(transport.sent.lock().unwrap().len(), 3);
}
