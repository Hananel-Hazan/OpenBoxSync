//! End-to-end integration tests for local disk health warnings, Acknowledge ("until changed")
//! suppression and wake-on-worse, replaced-disk resolution, missing-UDisks2 alert retention,
//! weekly email "Disks" reporting, tray visual state, daily-history retention cap, and privacy
//! (zero raw serial numbers anywhere in SQLite, emails, public status, or diagnostics).

use chrono::{Duration, FixedOffset, TimeZone, Utc};
use openboxsync_core::alerts::{
    build_backup_status_report, render_report_html, render_report_plain_text, AlertIncidentKind,
    AlertIncidentSeverity, AlertIncidentStatus, WeeklyReportSchedule,
};
use openboxsync_core::db::StateStore;
use openboxsync_core::diagnostics::{export_diagnostic_bundle_zip, DiagnosticBundleOptions};
use openboxsync_core::disk_health::{
    hash_disk_id, AtaSmartAttribute, AtaSmartSnapshot, DiskBusKind, DiskHealthState,
    DiskProbeInput, DiskSmartProbe, DISK_HEALTH_DAILY_RETENTION_DAYS,
};
use openboxsync_core::ipc::{DaemonPhase, IpcClient, IpcPayload, IpcRequest, IpcResponse};
use openboxsync_core::paths::{AppPaths, RealUserHome};
use openboxsync_core::service::SystemBackupPublicStatus;
use openboxsync_core::startup::{MountTable, StartupEnvironment};
use openboxsync_daemon::daemon::{start_daemon, DaemonConfig};
use openboxsync_daemon::disk_health::{
    probe_monitored_local_disks, reconcile_disk_health_pass, DiskHealthMonitorState,
};
use openboxsync_daemon::tray::{TraySnapshot, TrayVisualState};
use std::collections::HashSet;
use std::io::Read;
use std::time::SystemTime;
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
    let as_lossy = String::from_utf8_lossy(&zip_bytes);
    assert!(!as_lossy.contains(secret_serial));
    assert!(!as_lossy.contains("NEW-DISK-001"));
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
