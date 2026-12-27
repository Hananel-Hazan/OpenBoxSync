use super::*;
use crate::db::{StateStore, SyncMode};
use crate::disk_health::{DiskBusKind, DiskHealthEntryDto, DiskHealthState, DiskHealthSummaryDto};
use crate::ipc::{DaemonPhase, DaemonStatus, QueueMetricsDto};
use crate::logging::LogFormat;
use crate::paths::{AppPaths, RealUserHome};
use crate::startup::AuthHealth;
use chrono::Utc;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

/// Strict Prometheus / OpenMetrics text-format parser check used in tests to prove every
/// rendered line obeys grammar, type declarations, unique families, and finite values.
fn assert_valid_prometheus_text_format(text: &str) {
    assert!(
        text.ends_with('\n'),
        "Prometheus textfile output must terminate with a trailing LF"
    );
    assert!(
        !text.contains('\r'),
        "Prometheus textfile output must use LF, never CRLF"
    );
    let mut declared_types: BTreeMap<String, String> = BTreeMap::new();
    let mut declared_helps: HashSet<String> = HashSet::new();
    let mut sample_count = 0usize;

    for (idx, line) in text.lines().enumerate() {
        let lineno = idx + 1;
        assert!(!line.trim().is_empty(), "unexpected blank line at {lineno}");
        if let Some(rest) = line.strip_prefix("# HELP ") {
            let (name, desc) = rest
                .split_once(' ')
                .unwrap_or_else(|| panic!("malformed HELP at line {lineno}: {line}"));
            assert!(
                is_valid_metric_name(name),
                "invalid metric name in HELP at line {lineno}: {name}"
            );
            assert!(!desc.is_empty(), "empty HELP description at line {lineno}");
            assert!(
                declared_helps.insert(name.to_string()),
                "duplicate HELP for {name} at line {lineno}"
            );
            continue;
        }
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let (name, kind) = rest
                .split_once(' ')
                .unwrap_or_else(|| panic!("malformed TYPE at line {lineno}: {line}"));
            assert!(
                is_valid_metric_name(name),
                "invalid metric name in TYPE at line {lineno}: {name}"
            );
            assert!(
                matches!(kind, "gauge" | "counter"),
                "unexpected metric TYPE `{kind}` at line {lineno}"
            );
            assert!(
                declared_types
                    .insert(name.to_string(), kind.to_string())
                    .is_none(),
                "duplicate TYPE for {name} at line {lineno}"
            );
            continue;
        }
        assert!(
            !line.starts_with('#'),
            "unexpected comment line at {lineno}: {line}"
        );
        let (metric_part, val_str) = line
            .rsplit_once(' ')
            .unwrap_or_else(|| panic!("missing value separator at line {lineno}: {line}"));
        let parsed: f64 = val_str
            .parse()
            .unwrap_or_else(|e| panic!("invalid numeric value `{val_str}` at line {lineno}: {e}"));
        assert!(
            parsed.is_finite(),
            "non-finite value `{val_str}` at line {lineno}"
        );

        let name = if let Some((n, rest)) = metric_part.split_once('{') {
            let labels = rest
                .strip_suffix('}')
                .unwrap_or_else(|| panic!("unclosed label set at line {lineno}: {line}"));
            for pair in labels.split(',') {
                let (k, v) = pair
                    .split_once('=')
                    .unwrap_or_else(|| panic!("malformed label pair `{pair}` at line {lineno}"));
                assert!(
                    is_valid_label_name(k),
                    "invalid label name `{k}` at line {lineno}"
                );
                assert!(
                    v.starts_with('"') && v.ends_with('"') && v.len() >= 2,
                    "unquoted label value `{v}` at line {lineno}"
                );
            }
            n
        } else {
            metric_part
        };
        assert!(
            is_valid_metric_name(name),
            "invalid sample metric name `{name}` at line {lineno}"
        );
        assert!(
            declared_types.contains_key(name),
            "sample `{name}` at line {lineno} missing preceding # TYPE"
        );
        assert!(
            declared_helps.contains(name),
            "sample `{name}` at line {lineno} missing preceding # HELP"
        );
        sample_count += 1;
    }
    assert!(sample_count >= 25, "expected rich set of health metrics");
}

fn is_valid_metric_name(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_' || first == ':')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
}

fn is_valid_label_name(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[test]
fn test_systemd_unit_escaping_and_zero_leftover_uninstall() {
    let tmp = TempDir::new().unwrap();
    let fake_real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(fake_real_home.path()).unwrap();

    let state_paths = AppPaths::from_root(tmp.path().join("state#dir $1"));
    state_paths.ensure_dirs().unwrap();
    let store = StateStore::open_in_app_paths(&state_paths).unwrap();

    let spec = SystemdServiceSpec {
        exec_path: PathBuf::from("/opt/openboxsync/bin with spaces/openboxsync"),
        state_root: state_paths.root().to_path_buf(),
        log_format: LogFormat::Json,
        max_upload_kbps: Some(2048),
        max_download_kbps: Some(4096),
        enable_watchdog: false,
        watchdog_interval_secs: DEFAULT_WATCHDOG_INTERVAL_SECS,
        prometheus_metrics_path: Some(PathBuf::from(
            "/var/lib/node_exporter/textfile_collector/openboxsync.prom",
        )),
    };
    let installed =
        install_systemd_user_service(&store, &fake_real_home, &spec, false, false).unwrap();
    assert!(installed.unit_installed);
    assert!(installed.enabled_in_state_db);

    let unit_txt = fs::read_to_string(&installed.unit_path).unwrap();
    assert!(unit_txt.contains("\"/opt/openboxsync/bin with spaces/openboxsync\""));
    assert!(unit_txt.contains("$$1"));
    assert!(unit_txt.contains("--headless --log-format json"));
    assert!(unit_txt.contains("--max-upload-kbps 2048"));
    assert!(unit_txt.contains("--max-download-kbps 4096"));

    let sys_unit = render_system_backup_service_unit(&spec);
    assert!(sys_unit.contains("AmbientCapabilities=CAP_DAC_READ_SEARCH"));
    assert!(sys_unit.contains("CapabilityBoundingSet=CAP_DAC_READ_SEARCH"));
    assert!(sys_unit.contains("ProtectHome=read-only"));
    assert!(sys_unit.contains("Environment=MALLOC_ARENA_MAX=2"));
    assert!(sys_unit.contains("Nice=10"));
    assert!(sys_unit.contains("IOSchedulingClass=idle"));
    assert!(sys_unit.contains("--system"));
    assert!(
        sys_unit.contains("\"/var/lib/node_exporter/textfile_collector\""),
        "custom metrics parent directory outside state_root must be added to ReadWritePaths=: {sys_unit}"
    );

    let removed = uninstall_systemd_user_service(
        Some(&store),
        &fake_real_home,
        Some(state_paths.root()),
        false,
    )
    .unwrap();
    assert!(!removed.unit_installed);
    assert!(!removed.enabled_in_state_db);
    assert!(
        fs::read_dir(fake_real_home.path())
            .unwrap()
            .next()
            .is_none(),
        "uninstall must leave zero directories or files in RealUserHome"
    );
}

#[test]
fn test_evaluate_daemon_health_check_distinct_exit_codes() {
    let mut status = DaemonStatus {
        version: Some("0.5.0".to_string()),
        pid: 1234,
        uptime_secs: 60,
        state_root: "/tmp/state".to_string(),
        phase: DaemonPhase::Idle,
        paused: false,
        headless_mode: true,
        system_mode: false,
        autostart_enabled: false,
        desktop_shortcut_enabled: false,
        badges_enabled: false,
        notification_mode: crate::ipc::NotificationMode::default(),
        default_shared_link_access: crate::sharing::SharedLinkAccess::default(),
        allowed_shared_link_access_levels: Vec::new(),
        auth_configured: true,
        auth_health: AuthHealth::Healthy,
        watched_roots_count: 1,
        roots: Vec::new(),
        queue: QueueMetricsDto::default(),
        active_transfers: Vec::new(),
        recent_transfers: Vec::new(),
        active_operation: None,
        queued_operations: Vec::new(),
        queued_operations_total: 0,
        pending_conflicts: 0,
        rejected_uploads_count: 0,
        warnings: Vec::new(),
        recovery_issues: Vec::new(),
        circuit_breaker: None,
        waiting_folders: Vec::new(),
        circuit_breakers: Vec::new(),
        move_rejections: Vec::new(),
        update_status: None,
        transfer_settings: None,
        api_telemetry: None,
        alert_email: None,
        disk_health: None,
        max_upload_size_bytes: None,
        last_sync_at: None,
        last_error: None,
    };

    let ok = evaluate_daemon_health_check(&status);
    assert!(ok.healthy);
    assert_eq!(ok.exit_code, HEALTH_EXIT_OK);

    status.pending_conflicts = 2;
    assert_eq!(
        evaluate_daemon_health_check(&status).exit_code,
        HEALTH_EXIT_CONFLICTS_PENDING
    );

    status.phase = DaemonPhase::PausedNeedsRecovery;
    assert_eq!(
        evaluate_daemon_health_check(&status).exit_code,
        HEALTH_EXIT_RECOVERY_NEEDED
    );

    status.phase = DaemonPhase::AuthRequired;
    assert_eq!(
        evaluate_daemon_health_check(&status).exit_code,
        HEALTH_EXIT_AUTH_REQUIRED
    );
}

#[test]
fn test_public_status_exposes_sanitized_progress_and_telemetry_without_leaking_paths() {
    use crate::box_api::BoxApiTelemetrySnapshot;
    use crate::ipc::{DaemonOperationSummary, RootStatusSummary};

    let status = DaemonStatus {
        version: Some("0.5.9".to_string()),
        pid: 4242,
        uptime_secs: 900,
        state_root: "/var/lib/openboxsync".to_string(),
        phase: DaemonPhase::Syncing,
        paused: false,
        headless_mode: true,
        system_mode: true,
        autostart_enabled: false,
        desktop_shortcut_enabled: false,
        badges_enabled: false,
        notification_mode: crate::ipc::NotificationMode::default(),
        default_shared_link_access: crate::sharing::SharedLinkAccess::default(),
        allowed_shared_link_access_levels: Vec::new(),
        auth_configured: true,
        auth_health: AuthHealth::Healthy,
        watched_roots_count: 0,
        roots: vec![RootStatusSummary {
            id: 1,
            box_folder_id: "box-123".to_string(),
            name: "home".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            effective_path: "/home".to_string(),
            enabled: true,
            watched_by_inotify: false,
            tracked_items: 25_000,
            last_full_scan_at: None,
            scan_priority: crate::db::RootScanPriority::Normal,
            backup_delete_policy: Some("mirror".to_string()),
            oversized_file_policy: Some("skip".to_string()),
            incompatible_name_policy: Some("skip".to_string()),
            backup_progress: None,
            excluded_rel_paths: Vec::new(),
            excluded_box_ids: Vec::new(),
        }],
        queue: QueueMetricsDto {
            fast_in_flight: 4,
            heavy_in_flight: 2,
            ..QueueMetricsDto::default()
        },
        active_transfers: Vec::new(),
        recent_transfers: Vec::new(),
        active_operation: Some(DaemonOperationSummary {
            id: 7,
            op_kind: "low_freq_scan".to_string(),
            priority: 3,
            label: "Scheduled local scan of 'home'".to_string(),
            status: "running".to_string(),
            detail: Some("Uploading alice/private/secret_grant.pdf (2500/90000)".to_string()),
            completed: Some(2500),
            total: Some(90_000),
            attempts: 1,
            last_error: Some("/home/alice/private/secret.txt failed".to_string()),
        }),
        queued_operations: Vec::new(),
        queued_operations_total: 3,
        pending_conflicts: 0,
        rejected_uploads_count: 12,
        warnings: vec![
            "[Invalid Box Name] etc/systemd/system/snap\\x2d1.mount: invalid name".to_string(),
            "[Case Collision] alice/Report.pdf: case collision".to_string(),
            "[read-only] Preserved local edit inalice/private/warn.txt".to_string(),
        ],
        recovery_issues: Vec::new(),
        circuit_breaker: None,
        waiting_folders: Vec::new(),
        circuit_breakers: Vec::new(),
        move_rejections: Vec::new(),
        update_status: None,
        transfer_settings: None,
        api_telemetry: Some(BoxApiTelemetrySnapshot {
            requests_total: 12_345,
            rate_limited_total: 2,
            retries_total: 4,
            upload_bytes_total: 512 * 1024 * 1024,
            upload_pacing_interval_ms: 580,
            upload_pacing_multi_host: true,
        }),
        alert_email: None,
        disk_health: None,
        max_upload_size_bytes: Some(50 * 1024 * 1024 * 1024),
        last_sync_at: None,
        last_error: Some("/home/alice/super_secret".to_string()),
    };

    let mut reason_counts = BTreeMap::new();
    reason_counts.insert("invalid_name".to_string(), 10);
    reason_counts.insert("file_size_limit".to_string(), 2);
    let mut inc_by_kind = BTreeMap::new();
    inc_by_kind.insert("rejected_uploads".to_string(), 2);
    let pub_status = SystemBackupPublicStatus::from_daemon_status(&status)
        .with_backup_telemetry(Some((5, Some(10))), reason_counts)
        .with_public_observability(Some(42 * 1024 * 1024), inc_by_kind);
    assert_eq!(pub_status.active_root.as_deref(), Some("home"));
    assert_eq!(pub_status.active_stage.as_deref(), Some("uploading_files"));
    assert_eq!(pub_status.progress_done, Some(2500));
    assert_eq!(pub_status.progress_total, Some(90_000));
    assert_eq!(pub_status.active_unit_completed, Some(5));
    assert_eq!(pub_status.active_unit_total, Some(10));
    assert_eq!(
        pub_status
            .rejected_uploads_by_reason
            .as_ref()
            .and_then(|m| m.get("invalid_name")),
        Some(&10)
    );
    assert_eq!(pub_status.queued_operations_count, 3);
    assert_eq!(
        pub_status.warnings_count, 1,
        "public status warnings_count must exclude rejected-upload summary lines already tallied in rejected_uploads_count"
    );
    assert_eq!(
        pub_status
            .warning_categories
            .as_ref()
            .and_then(|m| m.get("read_only_folder")),
        Some(&1)
    );
    assert_eq!(pub_status.upload_bytes_total, Some(512 * 1024 * 1024));
    assert_eq!(pub_status.upload_bytes_per_sec, Some(42 * 1024 * 1024));
    assert_eq!(
        pub_status
            .open_alert_incidents_by_kind
            .as_ref()
            .and_then(|m| m.get("rejected_uploads")),
        Some(&2)
    );
    assert_eq!(pub_status.api_requests_total, Some(12_345));
    assert_eq!(pub_status.api_rate_limited_total, Some(2));
    assert_eq!(pub_status.api_retries_total, Some(4));
    assert_eq!(pub_status.upload_pacing_interval_ms, Some(580));
    assert_eq!(pub_status.upload_pacing_multi_host, Some(true));
    assert_eq!(
        pub_status.max_upload_size_bytes,
        Some(50 * 1024 * 1024 * 1024)
    );

    let serialized = serde_json::to_string(&pub_status).unwrap();
    assert!(!serialized.contains("alice"));
    assert!(!serialized.contains("secret"));
    assert!(!serialized.contains("box-123"));
    assert!(!serialized.contains("/home"));

    // Verify circuit breaker summary appears cleanly in public status with ZERO user paths leaked.
    let mut paused_status = status;
    paused_status.phase = DaemonPhase::Error;
    paused_status.paused = true;
    paused_status.circuit_breaker = Some(crate::ipc::CircuitBreakerReport {
        sync_root_id: 1,
        root_name: "home".to_string(),
        local_root_path: "/home".to_string(),
        detected_file_deletes: 563,
        already_deleted_before_trip: 0,
        total_bytes: 3_600_000,
        limit: 50,
        tripped_at: "2026-12-12T19:39:04Z".to_string(),
        topmost_missing_prefixes: vec!["alice/private_project".to_string()],
        folder_summaries: vec![crate::ipc::CircuitBreakerFolderSummary {
            folder_path: "alice/private_project".to_string(),
            file_count: 563,
            total_bytes: 3_600_000,
        }],
        sample_paths: vec!["alice/private_project/secret.txt".to_string()],
    });
    let paused_pub = SystemBackupPublicStatus::from_daemon_status(&paused_status);
    assert_eq!(paused_pub.circuit_breaker_root.as_deref(), Some("home"));
    assert_eq!(paused_pub.circuit_breaker_deletes, Some(563));
    assert_eq!(paused_pub.circuit_breaker_limit, Some(50));
    assert!(paused_pub
        .pause_reason
        .as_deref()
        .is_some_and(|r| r.contains("563") && r.contains("limit 50")));
    let paused_json = serde_json::to_string(&paused_pub).unwrap();
    assert!(!paused_json.contains("alice"));
    assert!(!paused_json.contains("private_project"));
    assert!(!paused_json.contains("secret"));
}

#[test]
fn test_evaluate_public_status_health_check_and_pid_liveness() {
    assert!(crate::platform::is_process_pid_alive(std::process::id()));
    assert!(!crate::platform::is_process_pid_alive(0));

    let base_pub = SystemBackupPublicStatus {
        version: Some("0.5.18".to_string()),
        pid: std::process::id(),
        uptime_secs: 120,
        phase: DaemonPhase::Syncing,
        paused: false,
        roots: Vec::new(),
        fast_in_flight: 2,
        heavy_in_flight: 4,
        pending_conflicts: 0,
        rejected_uploads_count: 0,
        warnings_count: 0,
        active_root: Some("data1".to_string()),
        active_stage: Some("uploading_files".to_string()),
        progress_done: Some(10),
        progress_total: Some(100),
        active_unit_completed: Some(1),
        active_unit_total: Some(9),
        active_unit_name: None,
        active_unit_uploads: None,
        rejected_uploads_by_reason: None,
        queued_operations_count: 2,
        api_requests_total: Some(500),
        api_rate_limited_total: Some(0),
        api_retries_total: Some(0),
        upload_bytes_total: None,
        upload_bytes_per_sec: None,
        upload_pacing_interval_ms: None,
        upload_pacing_multi_host: None,
        warning_categories: None,
        open_alert_incidents_by_kind: None,
        circuit_breaker_root: None,
        circuit_breaker_deletes: None,
        circuit_breaker_limit: None,
        circuit_breaker_paused_roots: Vec::new(),
        waiting_folders: 0,
        pause_reason: None,
        alert_email_verified: None,
        open_alert_incidents: 0,
        unsnoozed_alert_incidents: None,
        disk_health: None,
        max_upload_size_bytes: None,
        backed_up_files_total: None,
        backed_up_bytes_total: None,
        pending_items_by_state: None,
        last_sync_at: Some("2026-12-13T07:43:34Z".to_string()),
        updated_at: "2026-12-13T20:00:00Z".to_string(),
    };

    let ok_verdict = evaluate_public_status_health_check(&base_pub, true);
    assert!(ok_verdict.healthy);
    assert_eq!(ok_verdict.exit_code, HEALTH_EXIT_OK);

    let dead_verdict = evaluate_public_status_health_check(&base_pub, false);
    assert!(!dead_verdict.healthy);
    assert_eq!(dead_verdict.exit_code, HEALTH_EXIT_DAEMON_UNREACHABLE);

    let mut auth_pub = base_pub.clone();
    auth_pub.phase = DaemonPhase::AuthRequired;
    assert_eq!(
        evaluate_public_status_health_check(&auth_pub, true).exit_code,
        HEALTH_EXIT_AUTH_REQUIRED
    );

    let mut cb_pub = base_pub.clone();
    cb_pub.circuit_breaker_root = Some("home".to_string());
    cb_pub.circuit_breaker_deletes = Some(75);
    cb_pub.circuit_breaker_limit = Some(50);
    assert_eq!(
        evaluate_public_status_health_check(&cb_pub, true).exit_code,
        HEALTH_EXIT_RECOVERY_NEEDED
    );

    let mut waiting_pub = base_pub.clone();
    waiting_pub.waiting_folders = 1;
    let waiting = evaluate_public_status_health_check(&waiting_pub, true);
    assert!(!waiting.healthy);
    assert_eq!(waiting.status_code, "folders_waiting");

    let mut conf_pub = base_pub;
    conf_pub.pending_conflicts = 3;
    assert_eq!(
        evaluate_public_status_health_check(&conf_pub, true).exit_code,
        HEALTH_EXIT_CONFLICTS_PENDING
    );

    // Verify persisted `last_sync_at` fallback from `sync_roots.last_full_scan_at` and override via `meta`.
    let tmp = TempDir::new().unwrap();
    let store = StateStore::open_in_memory().unwrap();
    assert_eq!(store.load_persisted_last_sync_at().unwrap(), None);
    let root_dir = tmp.path().join("ex0");
    fs::create_dir_all(&root_dir).unwrap();
    let root = crate::startup::initialize_sync_root(
        &store,
        &crate::startup::MountTable::default(),
        "b0",
        "data0",
        crate::db::SyncMode::BackupUploadOnly,
        &root_dir,
        None,
    )
    .unwrap();
    let scan_ts = chrono::DateTime::parse_from_rfc3339("2026-12-13T07:43:34Z")
        .unwrap()
        .with_timezone(&Utc);
    store
        .update_sync_root_last_full_scan(root.id, scan_ts)
        .unwrap();
    assert_eq!(
        store.load_persisted_last_sync_at().unwrap().as_deref(),
        Some("2026-12-13T07:43:34Z")
    );
    store
        .set_persisted_last_sync_at("2026-12-13T21:00:00Z")
        .unwrap();
    assert_eq!(
        store.load_persisted_last_sync_at().unwrap().as_deref(),
        Some("2026-12-13T21:00:00Z")
    );
}

#[test]
fn test_heal_systemd_user_service_also_updates_watchdog_service_unit() {
    let tmp = TempDir::new().unwrap();
    let real_home = RealUserHome::from_path(tmp.path().join("home"));
    let state_root = tmp.path().join("state");
    fs::create_dir_all(real_home.path()).unwrap();
    fs::create_dir_all(&state_root).unwrap();

    let store = StateStore::open_in_memory().unwrap();
    let old_exec = tmp.path().join("old/OpenBoxSync.AppImage");
    let new_exec = tmp.path().join("new/OpenBoxSync.AppImage");
    let spec = SystemdServiceSpec {
        exec_path: old_exec.clone(),
        state_root: state_root.clone(),
        log_format: LogFormat::Compact,
        max_upload_kbps: None,
        max_download_kbps: None,
        enable_watchdog: true,
        watchdog_interval_secs: DEFAULT_WATCHDOG_INTERVAL_SECS,
        prometheus_metrics_path: None,
    };
    install_systemd_user_service(&store, &real_home, &spec, false, false).unwrap();

    let old_exec_escaped = escape_systemd_exec_arg(&old_exec.to_string_lossy());
    let new_exec_escaped = escape_systemd_exec_arg(&new_exec.to_string_lossy());
    let main_unit = fs::read_to_string(real_home.systemd_user_service_path()).unwrap();
    let wd_unit = fs::read_to_string(real_home.systemd_user_watchdog_service_path()).unwrap();
    assert!(main_unit.contains(&old_exec_escaped));
    assert!(wd_unit.contains(&old_exec_escaped));

    // Healing after binary moved must update BOTH main unit AND watchdog service unit.
    let healed =
        heal_systemd_user_service_if_enabled(&store, &real_home, &new_exec, &state_root).unwrap();
    assert!(healed);
    let main_after = fs::read_to_string(real_home.systemd_user_service_path()).unwrap();
    let wd_after = fs::read_to_string(real_home.systemd_user_watchdog_service_path()).unwrap();
    assert!(main_after.contains(&new_exec_escaped));
    assert!(wd_after.contains(&new_exec_escaped));
    assert!(!wd_after.contains(&old_exec_escaped));

    // Second call with unchanged exec path is an idempotent no-op.
    assert!(
        !heal_systemd_user_service_if_enabled(&store, &real_home, &new_exec, &state_root).unwrap()
    );
}

#[test]
fn test_prometheus_metrics_format_completeness_and_strict_privacy_guarantees() {
    let mut rejected = BTreeMap::new();
    rejected.insert("invalid_name".to_string(), 7);
    rejected.insert("file_size_limit_exceeded".to_string(), 2);
    rejected.insert("/secret/path/injected".to_string(), 1);

    let mut warnings = BTreeMap::new();
    warnings.insert("inotify_limit".to_string(), 1);
    warnings.insert("secret_custom_folder".to_string(), 3);

    let mut alerts = BTreeMap::new();
    alerts.insert("disk_health".to_string(), 1);
    alerts.insert("rejected_uploads".to_string(), 2);
    alerts.insert("user@example.com/private".to_string(), 1);

    let mut pending = BTreeMap::new();
    pending.insert("pending_upload".to_string(), 14);
    pending.insert("pending_download".to_string(), 3);
    pending.insert("error".to_string(), 2);

    let pub_status = SystemBackupPublicStatus {
        version: Some("0.7.10".to_string()),
        pid: 9876,
        uptime_secs: 3600,
        phase: DaemonPhase::Syncing,
        paused: false,
        roots: vec![
            SystemBackupRootSummary {
                name: "SecretLabGrantFolder".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                enabled: true,
                tracked_items: 12_500,
                last_full_scan_at: Some("2026-12-26T10:00:00Z".to_string()),
                scan_priority: crate::db::RootScanPriority::High,
            },
            SystemBackupRootSummary {
                name: "DisabledStudentHome".to_string(),
                sync_mode: SyncMode::LowFreqClone,
                enabled: false,
                tracked_items: 300,
                last_full_scan_at: None,
                scan_priority: crate::db::RootScanPriority::Low,
            },
        ],
        fast_in_flight: 3,
        heavy_in_flight: 1,
        pending_conflicts: 2,
        rejected_uploads_count: 10,
        warnings_count: 4,
        active_root: Some("SecretLabGrantFolder".to_string()),
        active_stage: Some("uploading_files".to_string()),
        progress_done: Some(50),
        progress_total: Some(100),
        active_unit_completed: Some(2),
        active_unit_total: Some(8),
        active_unit_name: Some("researcher_private_dataset".to_string()),
        active_unit_uploads: Some(42),
        rejected_uploads_by_reason: Some(rejected),
        queued_operations_count: 5,
        api_requests_total: Some(40_000),
        api_rate_limited_total: Some(3),
        api_retries_total: Some(9),
        upload_bytes_total: Some(1_073_741_824),
        upload_bytes_per_sec: Some(12_582_912),
        upload_pacing_interval_ms: Some(300),
        upload_pacing_multi_host: Some(true),
        warning_categories: Some(warnings),
        open_alert_incidents_by_kind: Some(alerts),
        circuit_breaker_root: Some("SecretLabGrantFolder".to_string()),
        circuit_breaker_deletes: None,
        circuit_breaker_limit: None,
        circuit_breaker_paused_roots: Vec::new(),
        waiting_folders: 1,
        pause_reason: Some("Waiting on SecretLabGrantFolder".to_string()),
        alert_email_verified: Some(true),
        open_alert_incidents: 4,
        unsnoozed_alert_incidents: Some(3),
        disk_health: Some(DiskHealthSummaryDto {
            monitored_count: 3,
            healthy_count: 1,
            watch_count: 1,
            failing_count: 1,
            unavailable_count: 0,
            unacknowledged_trouble_count: 2,
            worst_state: Some(DiskHealthState::Failing),
            disks: vec![DiskHealthEntryDto {
                disk_id: "disk-0123456789abcdef".to_string(),
                display_name: "TOSHIBA-HDWD130-SN99999".to_string(),
                bus_kind: DiskBusKind::Ata,
                is_ssd: Some(false),
                roles: vec!["Synced: SecretLabGrantFolder".to_string()],
                state: DiskHealthState::Failing,
                state_label: "Failing".to_string(),
                smart_available: true,
                bad_sectors: Some(690),
                bad_sectors_delta: Some(12),
                reallocated_sectors: Some(450),
                pending_sectors: Some(240),
                offline_uncorrectable: Some(0),
                media_errors: None,
                udma_crc_errors: Some(0),
                wear_used_pct: None,
                avail_spare_pct: None,
                spare_thresh_pct: None,
                fs_errors: 0,
                read_fault_files: 0,
                temperature_c: Some(41),
                power_on_hours: Some(55_800),
                slowness_active: false,
                slowness_detail: None,
                reasons: Vec::new(),
                summary: "450 remapped sectors".to_string(),
                incident_key: "disk_health:disk-0123456789abcdef".to_string(),
                acknowledged: false,
                snoozed: false,
                last_checked_at: "2026-12-26T10:00:00Z".to_string(),
            }],
            last_checked_at: Some("2026-12-26T10:00:00Z".to_string()),
        }),
        max_upload_size_bytes: Some(50 * 1024 * 1024 * 1024),
        backed_up_files_total: Some(11_400),
        backed_up_bytes_total: Some(987_654_321_000),
        pending_items_by_state: Some(pending),
        last_sync_at: Some("2026-12-26T10:00:00Z".to_string()),
        updated_at: "2026-12-26T11:00:00Z".to_string(),
    };

    let rendered = render_prometheus_metrics(
        &pub_status,
        PrometheusMetricsSnapshotOptions {
            service_up: true,
            started_at_unix_secs: Some(1_798_279_200),
            recorded_at_unix_secs: 1_798_282_800,
        },
    );
    assert_valid_prometheus_text_format(&rendered);

    // Core health, sync state, totals, pending/skipped/conflicts, alerts, and disk counts match.
    assert!(rendered.contains("openboxsync_info{version=\"0.7.10\"} 1\n"));
    assert!(rendered.contains("openboxsync_up 1\n"));
    assert!(rendered.contains("openboxsync_healthy 0\n")); // waiting_folders == 1
    assert!(rendered.contains("openboxsync_health_exit_code 4\n"));
    assert!(rendered.contains("openboxsync_phase{phase=\"syncing\"} 1\n"));
    assert!(rendered.contains("openboxsync_phase{phase=\"idle\"} 0\n"));
    assert!(
        rendered.contains("openboxsync_roots{mode=\"backup_upload_only\",enabled=\"true\"} 1\n")
    );
    assert!(rendered.contains("openboxsync_roots{mode=\"low_freq_clone\",enabled=\"false\"} 1\n"));
    assert!(rendered.contains("openboxsync_backed_up_items 12800\n"));
    assert!(rendered.contains("openboxsync_backed_up_files 11400\n"));
    assert!(rendered.contains("openboxsync_backed_up_bytes 987654321000\n"));
    assert!(rendered.contains("openboxsync_in_flight_transfers{lane=\"fast\"} 3\n"));
    assert!(rendered.contains("openboxsync_in_flight_transfers{lane=\"heavy\"} 1\n"));
    assert!(rendered.contains("openboxsync_pending_items{state=\"pending_upload\"} 14\n"));
    assert!(rendered.contains("openboxsync_pending_items{state=\"pending_download\"} 3\n"));
    assert!(rendered.contains("openboxsync_pending_items{state=\"error\"} 2\n"));
    assert!(rendered.contains("openboxsync_pending_conflicts 2\n"));
    assert!(rendered.contains("openboxsync_skipped_uploads 10\n"));
    assert!(rendered.contains("openboxsync_skipped_uploads_by_reason{reason=\"invalid_name\"} 7\n"));
    assert!(rendered.contains("openboxsync_skipped_uploads_by_reason{reason=\"other\"} 1\n"));
    assert!(rendered.contains("openboxsync_warnings 4\n"));
    assert!(rendered.contains("openboxsync_warnings_by_category{category=\"other\"} 3\n"));
    assert!(rendered.contains("openboxsync_alert_email_verified 1\n"));
    assert!(rendered.contains("openboxsync_open_alerts 4\n"));
    assert!(rendered.contains("openboxsync_open_alerts_unsnoozed 3\n"));
    assert!(rendered.contains("openboxsync_open_alerts_by_kind{kind=\"disk_health\"} 1\n"));
    assert!(rendered.contains("openboxsync_open_alerts_by_kind{kind=\"other\"} 1\n"));
    assert!(rendered.contains("openboxsync_disks_monitored 3\n"));
    assert!(rendered.contains("openboxsync_disks{state=\"healthy\"} 1\n"));
    assert!(rendered.contains("openboxsync_disks{state=\"watch\"} 1\n"));
    assert!(rendered.contains("openboxsync_disks{state=\"failing\"} 1\n"));
    assert!(rendered.contains("openboxsync_disks{state=\"unavailable\"} 0\n"));
    assert!(rendered.contains("openboxsync_disks_unacknowledged_trouble 2\n"));

    // STRICT PRIVACY CHECK: zero private folder names, root names, file paths, emails, or disk models/serials!
    for forbidden in [
        "SecretLabGrantFolder",
        "DisabledStudentHome",
        "researcher_a",
        "TOSHIBA",
        "HDWD130",
        "SN99999",
        "disk-0123456789abcdef",
        "/secret/path",
        "secret_custom_folder",
        "user@example.com",
    ] {
        assert!(
            !rendered.contains(forbidden),
            "Prometheus metrics output MUST NOT leak `{forbidden}`:\n{rendered}"
        );
    }

    // Stopped daemon snapshot marks `openboxsync_up 0`, `openboxsync_healthy 0`, exit code `2`,
    // and zeroes active transfer lanes.
    let stopped = render_prometheus_metrics(
        &pub_status,
        PrometheusMetricsSnapshotOptions {
            service_up: false,
            started_at_unix_secs: Some(1_798_279_200),
            recorded_at_unix_secs: 1_798_283_000,
        },
    );
    assert_valid_prometheus_text_format(&stopped);
    assert!(stopped.contains("openboxsync_up 0\n"));
    assert!(stopped.contains("openboxsync_healthy 0\n"));
    assert!(stopped.contains("openboxsync_health_exit_code 2\n"));
    assert!(stopped.contains("openboxsync_in_flight_transfers{lane=\"fast\"} 0\n"));
    assert!(stopped.contains("openboxsync_in_flight_transfers{lane=\"heavy\"} 0\n"));
}

#[test]
fn test_prometheus_metrics_path_validation_and_atomic_write_remove() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("state"));
    paths.ensure_dirs_for_mode(true).unwrap();

    // Default resolves to `<state_root>/public-metrics.prom`
    assert_eq!(
        resolve_prometheus_metrics_path(&paths, None),
        paths.public_metrics_path()
    );

    // Reject relative, non-.prom, control-char, and private auth/ subdirectory paths.
    assert!(validate_prometheus_metrics_path(&paths, "relative.prom").is_err());
    let non_prom = tmp.path().join("metrics.txt");
    assert!(validate_prometheus_metrics_path(&paths, &non_prom.to_string_lossy()).is_err());
    let ctrl_prom = tmp.path().join("bad\nname.prom");
    assert!(validate_prometheus_metrics_path(&paths, &ctrl_prom.to_string_lossy()).is_err());
    let inside_auth = paths.auth_dir().join("leak.prom");
    assert!(
        validate_prometheus_metrics_path(&paths, &inside_auth.to_string_lossy()).is_err(),
        "must reject writing metrics inside private auth/ dir"
    );

    // Accept both default `<state_root>/public-metrics.prom` and external `.prom` collector paths.
    let ext_prom = tmp.path().join("collector/openboxsync.prom");
    let validated = validate_prometheus_metrics_path(&paths, &ext_prom.to_string_lossy()).unwrap();
    assert_eq!(validated, ext_prom);

    write_prometheus_metrics_atomic(&validated, "openboxsync_up 1\n").unwrap();
    assert_eq!(
        fs::read_to_string(&validated).unwrap(),
        "openboxsync_up 1\n"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&validated).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o644,
            "public metrics file must be 0644 world-readable"
        );
    }
    assert!(remove_prometheus_metrics_file(&validated).unwrap());
    assert!(!validated.exists());
    assert!(!remove_prometheus_metrics_file(&validated).unwrap());
}
