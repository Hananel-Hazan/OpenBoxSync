use async_trait::async_trait;
use chrono::Utc;
use openboxsync_core::alerts::{AlertIncidentKind, AlertIncidentUpdate};
use openboxsync_core::auth::{AuthError, AuthProvider};
use openboxsync_core::db::{
    ItemType, NewRejectedUpload, StateStore, SyncMode, SyncState, TrackedItem,
    UploadRejectionReason,
};
use openboxsync_core::disk_health::{
    DiskAlertWatermark, DiskBusKind, DiskDailyHistoryRow, DiskHealthRecord, DiskHealthState,
};
use openboxsync_core::paths::{AppPaths, RealUserHome};
use openboxsync_core::startup::{
    initialize_sync_root, read_host_machine_id, MountTable, StartupEnvironment,
    DEFAULT_STALE_BOXPART_AGE,
};
use openboxsync_daemon::daemon::{start_daemon, DaemonConfig};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tempfile::TempDir;
use tokio::process::Command;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

struct DummyAuth;

#[async_trait]
impl AuthProvider for DummyAuth {
    fn provider_name(&self) -> &'static str {
        "TestBearer"
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        Ok("test-bearer-token".to_string())
    }

    async fn force_refresh(&self) -> Result<String, AuthError> {
        Ok("test-bearer-token-refreshed".to_string())
    }

    async fn is_authenticated(&self) -> bool {
        true
    }
}

fn system_cli_cmd(state_root: &Path, mock_uri: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_openboxsync"));
    cmd.env("DISPLAY", "")
        .env("WAYLAND_DISPLAY", "")
        .env("DBUS_SESSION_BUS_ADDRESS", "")
        .env("OPENBOXSYNC_HEADLESS", "1")
        .arg("--system")
        .arg("--headless")
        .arg("--home")
        .arg(state_root)
        .arg("--api-base-url")
        .arg(mock_uri)
        .arg("--upload-base-url")
        .arg(mock_uri);
    cmd
}

fn parse_prom_metrics(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let key = parts
            .next()
            .unwrap_or_else(|| panic!("invalid metric line: {line}"));
        let val = parts
            .next()
            .unwrap_or_else(|| panic!("missing metric value: {line}"));
        assert!(
            parts.next().is_none(),
            "unexpected extra tokens in metric line: {line}"
        );
        assert!(
            val.parse::<f64>().is_ok(),
            "non-numeric metric value in line: {line}"
        );
        map.insert(key.to_string(), val.to_string());
    }
    map
}

#[tokio::test]
async fn test_system_prometheus_metrics_opt_in_privacy_heartbeat_custom_path_and_shutdown() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("sys-state");
    let fake_home = tmp.path().join("real-home");
    let backup_dir = tmp.path().join("SecretLabArchive");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&backup_dir).unwrap();

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "next_stream_position": "1",
            "entries": []
        })))
        .mount(&server)
        .await;

    let paths = AppPaths::from_root(&state_dir);
    paths.ensure_dirs_for_mode(true).unwrap();
    let machine_id = read_host_machine_id().unwrap_or_else(|_| "test-machine-metrics".to_string());
    let store = StateStore::open_in_app_paths_for_mode(&paths, true).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id(&machine_id).unwrap();

    let host_mt = MountTable::from_proc_mountinfo()
        .unwrap_or_else(|_| MountTable::from_mount_points([tmp.path().to_path_buf()]));
    let root = initialize_sync_root(
        &store,
        &host_mt,
        "box_secret_999",
        "PrivatePayrollBackup",
        SyncMode::BackupUploadOnly,
        &backup_dir,
        None,
    )
    .unwrap();
    let now = Utc::now();
    let now_s = openboxsync_core::db::format_utc(now);
    store.update_sync_root_last_full_scan(root.id, now).unwrap();

    // Seed tracked items: 2 synced files (3000 bytes), 1 conflict_pending_user file (1000 bytes),
    // plus 1 folder (we also insert a live `PendingUpload` row after startup below).
    store
        .bulk_upsert_tracked_items(&[
            TrackedItem {
                box_id: "fld_secret".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("box_secret_999".to_string()),
                item_type: ItemType::Folder,
                rel_path: "Confidential2026".to_string(),
                name: "Confidential2026".to_string(),
                size: 0,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now_s.clone()),
                updated_at: now_s.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "f_1".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("fld_secret".to_string()),
                item_type: ItemType::File,
                rel_path: "Confidential2026/salaries.xlsx".to_string(),
                name: "salaries.xlsx".to_string(),
                size: 2000,
                sha1: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
                etag: Some("1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now_s.clone()),
                updated_at: now_s.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "f_2".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("fld_secret".to_string()),
                item_type: ItemType::File,
                rel_path: "Confidential2026/tax_returns.pdf".to_string(),
                name: "tax_returns.pdf".to_string(),
                size: 1000,
                sha1: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()),
                etag: Some("1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now_s.clone()),
                updated_at: now_s.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "f_4".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("fld_secret".to_string()),
                item_type: ItemType::File,
                rel_path: "Confidential2026/huge_conflict.bin".to_string(),
                name: "huge_conflict.bin".to_string(),
                size: 1000,
                sha1: None,
                etag: None,
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::ConflictPendingUser,
                last_synced_at: None,
                updated_at: now_s.clone(),
                remote_name: None,
            },
        ])
        .unwrap();

    // Seed a rejected upload, an open alert incident, and two monitored disks (1 healthy, 1 watch).
    store
        .upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: root.id,
            rel_path: "Confidential2026/bad_trailing_space ".to_string(),
            item_type: ItemType::File,
            size: 12,
            mtime_ns: 1,
            reason: UploadRejectionReason::InvalidName,
            message: "Box rejects trailing spaces for ceo@secret-corp.example".to_string(),
        })
        .unwrap();
    store
        .upsert_open_alert_incident(
            &AlertIncidentUpdate::new(
                "disk_health:disk-0123456789abcdef",
                AlertIncidentKind::DiskHealth,
                None,
                "Disk watch warning on WDC-SERIAL-SECRET99",
                "Reallocated sectors observed",
            ),
            now,
        )
        .unwrap();
    let day = now.format("%Y-%m-%d").to_string();
    let now_rfc3339 = openboxsync_core::db::format_utc(now);
    store
        .upsert_disk_health_state_and_daily(
            &DiskHealthRecord {
                disk_id: "disk-0000000000000001".to_string(),
                display_name: "NVMe-PrivateModel-XYZ".to_string(),
                bus_kind: DiskBusKind::Nvme,
                is_ssd: Some(true),
                roles: vec!["state".to_string()],
                mount_points: vec!["/".to_string()],
                state: DiskHealthState::Healthy,
                smart_available: true,
                smart_failing: false,
                reallocated_sectors: Some(0),
                pending_sectors: Some(0),
                offline_uncorrectable: Some(0),
                reported_uncorrectable: Some(0),
                media_errors: Some(0),
                bad_sectors_total: Some(0),
                bad_sectors_baseline: Some(0),
                udma_crc_errors: Some(0),
                udma_crc_baseline: Some(0),
                wear_used_pct: Some(2),
                avail_spare_pct: Some(100),
                spare_thresh_pct: Some(10),
                fs_errors: 0,
                fs_errors_baseline: 0,
                read_fault_files: 0,
                temperature_c: Some(36),
                power_on_hours: Some(1000),
                slowness_active: false,
                slowness_detail: None,
                reasons: Vec::new(),
                summary: "Healthy".to_string(),
                watermark: DiskAlertWatermark::default(),
                first_seen_at: now_rfc3339.clone(),
                last_checked_at: now_rfc3339.clone(),
                last_smart_updated_at: Some(now_rfc3339.clone()),
                active: true,
            },
            &DiskDailyHistoryRow {
                disk_id: "disk-0000000000000001".to_string(),
                day_utc: day.clone(),
                ..DiskDailyHistoryRow::default()
            },
        )
        .unwrap();
    store
        .upsert_disk_health_state_and_daily(
            &DiskHealthRecord {
                disk_id: "disk-0123456789abcdef".to_string(),
                display_name: "Seagate-SN-SECRET888".to_string(),
                bus_kind: DiskBusKind::Ata,
                is_ssd: Some(false),
                roles: vec!["backup".to_string()],
                mount_points: vec!["/mnt/backup".to_string()],
                state: DiskHealthState::Watch,
                smart_available: true,
                smart_failing: false,
                reallocated_sectors: Some(12),
                pending_sectors: Some(1),
                offline_uncorrectable: Some(0),
                reported_uncorrectable: Some(0),
                media_errors: Some(0),
                bad_sectors_total: Some(13),
                bad_sectors_baseline: Some(5),
                udma_crc_errors: Some(0),
                udma_crc_baseline: Some(0),
                wear_used_pct: None,
                avail_spare_pct: None,
                spare_thresh_pct: None,
                fs_errors: 0,
                fs_errors_baseline: 0,
                read_fault_files: 0,
                temperature_c: Some(39),
                power_on_hours: Some(20000),
                slowness_active: false,
                slowness_detail: None,
                reasons: Vec::new(),
                summary: "Bad sectors grew".to_string(),
                watermark: DiskAlertWatermark::default(),
                first_seen_at: now_rfc3339.clone(),
                last_checked_at: now_rfc3339.clone(),
                last_smart_updated_at: Some(now_rfc3339),
                active: true,
            },
            &DiskDailyHistoryRow {
                disk_id: "disk-0123456789abcdef".to_string(),
                day_utc: day,
                ..DiskDailyHistoryRow::default()
            },
        )
        .unwrap();
    drop(store);

    let env = StartupEnvironment {
        app_paths: paths.clone(),
        real_user_home: RealUserHome::from_path(&fake_home),
        machine_id,
        mount_table: host_mt,
        current_exec: Some(PathBuf::from(env!("CARGO_BIN_EXE_openboxsync"))),
        now,
        now_system: SystemTime::now(),
        stale_boxpart_age: DEFAULT_STALE_BOXPART_AGE,
    };
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.headless_mode = true;
    cfg.system_mode = true;
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.spawn_ui_on_startup = false;
    cfg.enable_background_update_checks = false;
    cfg.enable_background_disk_health_checks = false;
    cfg.low_freq_check_interval = Duration::from_secs(3600);
    cfg.event_poll_fallback_interval = Duration::from_secs(3600);
    cfg.metrics_heartbeat_interval = Duration::from_millis(250);
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();

    let daemon = start_daemon(cfg).await.unwrap();
    // Insert a live `PendingUpload` item after startup recovery settles so we verify pending counts too.
    {
        let live_store = StateStore::open_in_app_paths_for_mode(&paths, true).unwrap();
        live_store
            .upsert_tracked_item(&TrackedItem {
                box_id: "f_3".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("fld_secret".to_string()),
                item_type: ItemType::File,
                rel_path: "Confidential2026/pending.dat".to_string(),
                name: "pending.dat".to_string(),
                size: 500,
                sha1: None,
                etag: None,
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::PendingUpload,
                last_synced_at: None,
                updated_at: now_s,
                remote_name: None,
            })
            .unwrap();
    }
    let _ = daemon.status().await;

    // 1. Strictly opt-in: `public-status.json` exists, `public-metrics.prom` does NOT.
    assert!(paths.public_status_path().is_file());
    assert!(
        !paths.public_metrics_path().exists(),
        "public-metrics.prom must NOT be created while metrics export is disabled"
    );

    let st_off = system_cli_cmd(&state_dir, &server.uri())
        .args(["metrics", "status", "--json"])
        .output()
        .await
        .unwrap();
    assert!(st_off.status.success());
    let st_off_json: serde_json::Value = serde_json::from_slice(&st_off.stdout).unwrap();
    assert_eq!(st_off_json["enabled"], false);
    assert_eq!(st_off_json["file_exists"], false);

    // 2. Live enable writes `public-metrics.prom` immediately with accurate counts and zero leaks.
    let en_out = system_cli_cmd(&state_dir, &server.uri())
        .args(["metrics", "enable", "--json"])
        .output()
        .await
        .unwrap();
    assert!(
        en_out.status.success(),
        "metrics enable failed: {}",
        String::from_utf8_lossy(&en_out.stderr)
    );
    let en_json: serde_json::Value = serde_json::from_slice(&en_out.stdout).unwrap();
    assert_eq!(en_json["enabled"], true);
    assert_eq!(en_json["file_exists"], true);
    assert!(paths.public_metrics_path().is_file());

    #[cfg(unix)]
    {
        let mode = fs::metadata(paths.public_metrics_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o644, "public-metrics.prom must be 0644");
    }

    let prom_raw = fs::read_to_string(paths.public_metrics_path()).unwrap();
    for forbidden in [
        "PrivatePayrollBackup",
        "SecretLabArchive",
        "Confidential2026",
        "salaries.xlsx",
        "tax_returns.pdf",
        "ceo@secret-corp.example",
        "NVMe-PrivateModel-XYZ",
        "Seagate-SN-SECRET888",
        "WDC-SERIAL-SECRET99",
        "disk-0123456789abcdef",
    ] {
        assert!(
            !prom_raw.contains(forbidden),
            "privacy leak: Prometheus metrics contained forbidden string `{forbidden}`"
        );
    }

    let m = parse_prom_metrics(&prom_raw);
    assert_eq!(m.get("openboxsync_up").map(String::as_str), Some("1"));
    // Conflict pending -> exit_code 5, healthy 0
    assert_eq!(m.get("openboxsync_healthy").map(String::as_str), Some("0"));
    assert_eq!(
        m.get("openboxsync_health_exit_code").map(String::as_str),
        Some("5"),
        "unexpected health_exit_code; full prom:\n{prom_raw}"
    );
    assert_eq!(
        m.get("openboxsync_phase{phase=\"idle\"}")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        m.get("openboxsync_roots{mode=\"backup_upload_only\",enabled=\"true\"}")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        m.get("openboxsync_backed_up_items").map(String::as_str),
        Some("5"),
        "full prom:\n{prom_raw}"
    );
    assert_eq!(
        m.get("openboxsync_backed_up_files").map(String::as_str),
        Some("4")
    );
    assert_eq!(
        m.get("openboxsync_backed_up_bytes").map(String::as_str),
        Some("4500")
    );
    assert_eq!(
        m.get("openboxsync_pending_items{state=\"pending_upload\"}")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        m.get("openboxsync_pending_conflicts").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        m.get("openboxsync_skipped_uploads").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        m.get("openboxsync_skipped_uploads_by_reason{reason=\"invalid_name\"}")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        m.get("openboxsync_open_alerts").map(String::as_str),
        Some("3")
    );
    assert_eq!(
        m.get("openboxsync_open_alerts_by_kind{kind=\"disk_health\"}")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        m.get("openboxsync_open_alerts_by_kind{kind=\"conflict_pending_user\"}")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        m.get("openboxsync_open_alerts_by_kind{kind=\"rejected_uploads\"}")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        m.get("openboxsync_disks_monitored").map(String::as_str),
        Some("2")
    );
    assert_eq!(
        m.get("openboxsync_disks{state=\"healthy\"}")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        m.get("openboxsync_disks{state=\"watch\"}")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        m.get("openboxsync_disks_unacknowledged_trouble")
            .map(String::as_str),
        Some("1")
    );

    // 3. Heartbeat refresh while idle advances `openboxsync_metrics_updated_timestamp_seconds`
    //    WITHOUT rewriting unchanged `public-status.json`.
    let pub_status_mtime_before = fs::metadata(paths.public_status_path())
        .unwrap()
        .modified()
        .unwrap();
    let ts_before: u64 = m["openboxsync_metrics_updated_timestamp_seconds"]
        .parse()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1250)).await;
    let prom_after_hb = fs::read_to_string(paths.public_metrics_path()).unwrap();
    let m_hb = parse_prom_metrics(&prom_after_hb);
    let ts_after: u64 = m_hb["openboxsync_metrics_updated_timestamp_seconds"]
        .parse()
        .unwrap();
    assert!(
        ts_after > ts_before,
        "heartbeat should advance openboxsync_metrics_updated_timestamp_seconds ({ts_before} -> {ts_after})"
    );
    let pub_status_mtime_after = fs::metadata(paths.public_status_path())
        .unwrap()
        .modified()
        .unwrap();
    assert_eq!(
        pub_status_mtime_before, pub_status_mtime_after,
        "idle heartbeat must NOT churn public-status.json"
    );

    // 4. On-demand stdout commands (`metrics show` & `status --metrics`) emit valid exposition text.
    for args in [&["metrics", "show"][..], &["status", "--metrics"][..]] {
        let out = system_cli_cmd(&state_dir, &server.uri())
            .args(args)
            .output()
            .await
            .unwrap();
        assert!(
            out.status.success(),
            "command {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed = parse_prom_metrics(&String::from_utf8_lossy(&out.stdout));
        assert_eq!(parsed.get("openboxsync_up").map(String::as_str), Some("1"));
        assert_eq!(
            parsed
                .get("openboxsync_backed_up_files")
                .map(String::as_str),
            Some("4")
        );
    }

    // 5. Invalid custom paths are rejected; valid custom `.prom` path relocates and cleans old file.
    for bad in [
        "relative/openboxsync.prom".to_string(),
        tmp.path().join("wrong.txt").display().to_string(),
        paths.auth_dir().join("bad.prom").display().to_string(),
    ] {
        let bad_out = system_cli_cmd(&state_dir, &server.uri())
            .args(["metrics", "enable", "--output", &bad])
            .output()
            .await
            .unwrap();
        assert!(
            !bad_out.status.success(),
            "expected invalid metrics path `{bad}` to be rejected"
        );
    }

    let collector_dir = tmp.path().join("textfile-collector");
    fs::create_dir_all(&collector_dir).unwrap();
    let custom_prom = collector_dir.join("openboxsync.prom");
    let move_out = system_cli_cmd(&state_dir, &server.uri())
        .args([
            "metrics",
            "enable",
            "--output",
            custom_prom.to_str().unwrap(),
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        move_out.status.success(),
        "moving metrics output failed: {}",
        String::from_utf8_lossy(&move_out.stderr)
    );
    assert!(custom_prom.is_file());
    assert!(
        !paths.public_metrics_path().exists(),
        "old default public-metrics.prom must be cleaned up when switching to a custom output path"
    );

    // 6. `service install --system --prometheus-metrics --metrics-output <custom> --print-only`
    //    adds the external collector directory to `ReadWritePaths=`.
    let unit_out = system_cli_cmd(&state_dir, &server.uri())
        .args([
            "service",
            "install",
            "--prometheus-metrics",
            "--metrics-output",
            custom_prom.to_str().unwrap(),
            "--print-only",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        unit_out.status.success(),
        "service install --print-only failed: {}",
        String::from_utf8_lossy(&unit_out.stderr)
    );
    let unit_txt = String::from_utf8_lossy(&unit_out.stdout);
    assert!(
        unit_txt.contains("ReadWritePaths=")
            && unit_txt.contains(&collector_dir.display().to_string()),
        "expected ReadWritePaths= to allow custom collector dir:\n{unit_txt}"
    );

    // 7. `config export` / `config import` round-trips Prometheus metrics settings & rejects bad paths.
    let exported_cfg = tmp.path().join("profile.json");
    let exp_out = system_cli_cmd(&state_dir, &server.uri())
        .args(["config", "export", exported_cfg.to_str().unwrap(), "--json"])
        .output()
        .await
        .unwrap();
    assert!(exp_out.status.success());
    let exp_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&exported_cfg).unwrap()).unwrap();
    assert_eq!(exp_json["prometheus_metrics_enabled"], true);
    assert_eq!(
        exp_json["prometheus_metrics_path"],
        custom_prom.display().to_string()
    );

    let mut bad_profile = exp_json.clone();
    bad_profile["prometheus_metrics_path"] = json!("not-absolute.txt");
    let bad_profile_path = tmp.path().join("bad-profile.json");
    fs::write(
        &bad_profile_path,
        serde_json::to_vec_pretty(&bad_profile).unwrap(),
    )
    .unwrap();
    let bad_imp = system_cli_cmd(&state_dir, &server.uri())
        .args([
            "config",
            "import",
            bad_profile_path.to_str().unwrap(),
            "--dry-run",
            "--no-roots",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        !bad_imp.status.success(),
        "config import must reject invalid prometheus_metrics_path"
    );

    // 8. Graceful daemon shutdown writes final `openboxsync_up 0`, `openboxsync_healthy 0`, `exit_code 2`.
    daemon.shutdown();
    daemon.wait().await;

    let stopped_raw = fs::read_to_string(&custom_prom).unwrap();
    let m_stop = parse_prom_metrics(&stopped_raw);
    assert_eq!(m_stop.get("openboxsync_up").map(String::as_str), Some("0"));
    assert_eq!(
        m_stop.get("openboxsync_healthy").map(String::as_str),
        Some("0")
    );
    assert_eq!(
        m_stop
            .get("openboxsync_health_exit_code")
            .map(String::as_str),
        Some("2")
    );

    // 9. Disabling offline cleanly removes the custom `.prom` file with zero leftovers.
    let dis_out = system_cli_cmd(&state_dir, &server.uri())
        .args(["metrics", "disable", "--json"])
        .output()
        .await
        .unwrap();
    assert!(
        dis_out.status.success(),
        "metrics disable failed: {}",
        String::from_utf8_lossy(&dis_out.stderr)
    );
    let dis_json: serde_json::Value = serde_json::from_slice(&dis_out.stdout).unwrap();
    assert_eq!(dis_json["enabled"], false);
    assert_eq!(dis_json["file_exists"], false);
    assert!(
        !custom_prom.exists(),
        "metrics disable must remove the exported .prom file"
    );
}
