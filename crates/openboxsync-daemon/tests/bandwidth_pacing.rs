//! Live daemon, IPC, CLI, and config-snapshot integration tests for adaptive bandwidth schedules,
//! metered-network pacing, and battery-aware throttling/auto-pause.

use async_trait::async_trait;
use chrono::{Utc, Weekday};
use openboxsync_core::auth::{AuthError, AuthProvider};
use openboxsync_core::db::StateStore;
use openboxsync_core::ipc::{
    DaemonPhase, IpcClient, IpcPayload, IpcRequest, IpcResponse, TransferSettingsDto,
};
use openboxsync_core::pacing::{
    AdaptivePacingPolicy, BandwidthScheduleRule, PacingConditionAction, ScheduleDays,
    SystemPacingEnvironment,
};
use openboxsync_core::paths::{AppPaths, RealUserHome};
use openboxsync_core::startup::{MountTable, StartupEnvironment, DEFAULT_STALE_BOXPART_AGE};
use openboxsync_daemon::daemon::{start_daemon, DaemonConfig};
use std::process::Command;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime};
use tempfile::TempDir;
use wiremock::MockServer;

struct DummyAuth;

#[async_trait]
impl AuthProvider for DummyAuth {
    fn provider_name(&self) -> &'static str {
        "TestBearer"
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        Ok("test-access-token".to_string())
    }

    async fn force_refresh(&self) -> Result<String, AuthError> {
        Ok("test-access-token-refreshed".to_string())
    }

    async fn is_authenticated(&self) -> bool {
        true
    }
}

fn make_pacing_daemon_config(
    tmp: &TempDir,
    api_base: &str,
    env_override: Arc<StdMutex<Option<SystemPacingEnvironment>>>,
    clock_override: Arc<StdMutex<Option<(Weekday, u16)>>>,
) -> (AppPaths, DaemonConfig) {
    let paths = AppPaths::from_root(tmp.path().join("state"));
    paths.ensure_dirs().unwrap();
    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("test-machine-pacing").unwrap();
    drop(store);

    let real_home_dir = tmp.path().join("home");
    std::fs::create_dir_all(&real_home_dir).unwrap();
    let real_home = RealUserHome::from_path(real_home_dir);
    let env = StartupEnvironment {
        app_paths: paths.clone(),
        real_user_home: real_home,
        machine_id: "test-machine-pacing".to_string(),
        mount_table: MountTable::default(),
        current_exec: Some(tmp.path().join("openboxsync")),
        now: Utc::now(),
        now_system: SystemTime::now(),
        stale_boxpart_age: DEFAULT_STALE_BOXPART_AGE,
    };
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.api_base_url = api_base.to_string();
    cfg.upload_base_url = api_base.to_string();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.use_live_mount_table = false;
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.spawn_ui_on_startup = false;
    cfg.spawn_relaunch_after_shutdown = false;
    cfg.low_freq_check_interval = Duration::from_secs(3600);
    cfg.event_poll_fallback_interval = Duration::from_secs(3600);
    cfg.pacing_env_override = Some(env_override);
    cfg.pacing_clock_override = Some(clock_override);
    cfg.pacing_poll_interval = Duration::from_secs(3600);
    (paths, cfg)
}

#[tokio::test]
async fn test_daemon_live_bandwidth_schedule_transitions_and_scheduled_pause() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let env_ov = Arc::new(StdMutex::new(Some(SystemPacingEnvironment {
        metered_network: Some(false),
        on_battery: Some(false),
        battery_percent: Some(100),
    })));
    // Monday 10:00 local time (inside weekday work hours 08:00-18:00).
    let clock_ov = Arc::new(StdMutex::new(Some((Weekday::Mon, 10 * 60))));

    let (paths, cfg) = make_pacing_daemon_config(
        &tmp,
        &server.uri(),
        Arc::clone(&env_ov),
        Arc::clone(&clock_ov),
    );
    let handle = start_daemon(cfg).await.unwrap();
    let sock = paths.socket_path();

    let policy = AdaptivePacingPolicy {
        schedule_enabled: true,
        schedule_rules: vec![
            BandwidthScheduleRule::preset_work_hours(500, 1000),
            BandwidthScheduleRule::preset_overnight_unlimited(),
            BandwidthScheduleRule {
                label: "Lunch pause".to_string(),
                enabled: true,
                days: ScheduleDays::EveryDay,
                start_minute: 12 * 60,
                end_minute: 13 * 60,
                max_upload_kbps: 0,
                max_download_kbps: 0,
                pause_sync: true,
            },
        ],
        ..AdaptivePacingPolicy::default()
    };

    // Update base limits to 2000/4000 KiB/s + schedules via IPC.
    let resp = IpcClient::send(
        &sock,
        &IpcRequest::UpdateTransferSettings {
            max_upload_kbps: Some(2000),
            max_download_kbps: Some(4000),
            low_freq_scan_interval_secs: None,
            pacing: Some(policy),
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::TransferSettings(dto)) = resp else {
        panic!("expected TransferSettings payload, got {resp:?}");
    };
    assert_eq!(dto.max_upload_kbps, 2000);
    assert_eq!(dto.max_download_kbps, 4000);
    assert_eq!(dto.effective_upload_kbps, 500);
    assert_eq!(dto.effective_download_kbps, 1000);
    assert!(!dto.pacing_auto_paused);
    assert!(
        dto.pacing_active_reason
            .as_deref()
            .is_some_and(|r| r.contains("Work hours")),
        "expected Work hours reason, got {:?}",
        dto.pacing_active_reason
    );
    assert_eq!(handle.effective_bandwidth_limits_kbps(), (500, 1000));

    // Advance to Monday 12:30 -> Lunch pause rule auto-pauses daemon.
    *clock_ov.lock().unwrap() = Some((Weekday::Mon, 12 * 60 + 30));
    handle.evaluate_pacing_now().await;
    let st_lunch = handle.status().await;
    assert!(st_lunch.paused);
    assert_eq!(st_lunch.phase, DaemonPhase::Paused);
    let ts_lunch = st_lunch.transfer_settings.as_ref().unwrap();
    assert!(ts_lunch.pacing_auto_paused);
    assert!(ts_lunch
        .pacing_active_reason
        .as_deref()
        .is_some_and(|r| r.contains("Lunch pause")));

    // Advance to Monday 19:30 -> outside all schedules -> auto-resumes with base 2000/4000 caps.
    *clock_ov.lock().unwrap() = Some((Weekday::Mon, 19 * 60 + 30));
    handle.evaluate_pacing_now().await;
    let st_eve = handle.status().await;
    assert!(!st_eve.paused);
    assert_eq!(st_eve.phase, DaemonPhase::Idle);
    assert_eq!(handle.effective_bandwidth_limits_kbps(), (2000, 4000));
    let ts_eve = st_eve.transfer_settings.as_ref().unwrap();
    assert!(!ts_eve.pacing_auto_paused);
    assert!(ts_eve.pacing_active_reason.is_none());

    // Advance to Tuesday 02:00 -> overnight wrap-around rule lifts caps to unlimited (0/0).
    *clock_ov.lock().unwrap() = Some((Weekday::Tue, 2 * 60));
    handle.evaluate_pacing_now().await;
    assert_eq!(handle.effective_bandwidth_limits_kbps(), (0, 0));
    let st_night = handle.status().await;
    let ts_night = st_night.transfer_settings.as_ref().unwrap();
    assert_eq!(ts_night.effective_upload_kbps, 0);
    assert_eq!(ts_night.effective_download_kbps, 0);
    assert!(ts_night
        .pacing_active_reason
        .as_deref()
        .is_some_and(|r| r.contains("Overnight")));

    handle.shutdown();
    handle.wait().await;
}

#[tokio::test]
async fn test_daemon_metered_network_auto_pause_resume_override_and_manual_pause_safety() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let env_ov = Arc::new(StdMutex::new(Some(SystemPacingEnvironment {
        metered_network: Some(false),
        on_battery: Some(false),
        battery_percent: Some(100),
    })));
    let clock_ov = Arc::new(StdMutex::new(Some((Weekday::Wed, 14 * 60))));

    let (paths, cfg) = make_pacing_daemon_config(
        &tmp,
        &server.uri(),
        Arc::clone(&env_ov),
        Arc::clone(&clock_ov),
    );
    let handle = start_daemon(cfg).await.unwrap();
    let sock = paths.socket_path();

    // Enable pause-on-metered-network.
    let policy = AdaptivePacingPolicy {
        metered_network_action: PacingConditionAction::Pause,
        ..AdaptivePacingPolicy::default()
    };
    let resp = IpcClient::send(
        &sock,
        &IpcRequest::UpdateTransferSettings {
            max_upload_kbps: None,
            max_download_kbps: None,
            low_freq_scan_interval_secs: None,
            pacing: Some(policy),
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        resp,
        IpcResponse::Ok(IpcPayload::TransferSettings(_))
    ));
    assert!(!handle.status().await.paused);

    // Connect to metered hotspot -> auto-pauses background sync.
    *env_ov.lock().unwrap() = Some(SystemPacingEnvironment {
        metered_network: Some(true),
        on_battery: Some(false),
        battery_percent: Some(100),
    });
    handle.evaluate_pacing_now().await;
    let st_metered = handle.status().await;
    assert!(st_metered.paused);
    assert_eq!(st_metered.phase, DaemonPhase::Paused);
    assert!(
        st_metered
            .transfer_settings
            .as_ref()
            .unwrap()
            .pacing_auto_paused
    );

    // Explicit user Resume overrides metered pause while still on the same metered connection.
    let resume_resp = IpcClient::send(&sock, &IpcRequest::Resume).await.unwrap();
    assert!(matches!(
        resume_resp,
        IpcResponse::Ok(IpcPayload::Ack { .. })
    ));
    handle.evaluate_pacing_now().await;
    let st_overridden = handle.status().await;
    assert!(
        !st_overridden.paused,
        "explicit user Resume must keep sync active until metered condition clears"
    );
    assert!(
        !st_overridden
            .transfer_settings
            .as_ref()
            .unwrap()
            .pacing_auto_paused
    );

    // Leave metered network -> clears override; reconnect to metered -> auto-pauses again.
    *env_ov.lock().unwrap() = Some(SystemPacingEnvironment {
        metered_network: Some(false),
        on_battery: Some(false),
        battery_percent: Some(100),
    });
    handle.evaluate_pacing_now().await;
    *env_ov.lock().unwrap() = Some(SystemPacingEnvironment {
        metered_network: Some(true),
        on_battery: Some(false),
        battery_percent: Some(100),
    });
    handle.evaluate_pacing_now().await;
    assert!(handle.status().await.paused);
    assert!(
        handle
            .status()
            .await
            .transfer_settings
            .as_ref()
            .unwrap()
            .pacing_auto_paused
    );

    // Return to unmetered -> auto-resumes cleanly.
    *env_ov.lock().unwrap() = Some(SystemPacingEnvironment {
        metered_network: Some(false),
        on_battery: Some(false),
        battery_percent: Some(100),
    });
    handle.evaluate_pacing_now().await;
    assert!(!handle.status().await.paused);

    // Manual user Pause must NEVER be auto-resumed when metered state toggles back to unmetered!
    let pause_resp = IpcClient::send(&sock, &IpcRequest::Pause).await.unwrap();
    assert!(matches!(
        pause_resp,
        IpcResponse::Ok(IpcPayload::Ack { .. })
    ));
    *env_ov.lock().unwrap() = Some(SystemPacingEnvironment {
        metered_network: Some(true),
        on_battery: Some(false),
        battery_percent: Some(100),
    });
    handle.evaluate_pacing_now().await;
    *env_ov.lock().unwrap() = Some(SystemPacingEnvironment {
        metered_network: Some(false),
        on_battery: Some(false),
        battery_percent: Some(100),
    });
    handle.evaluate_pacing_now().await;
    let st_manual = handle.status().await;
    assert!(
        st_manual.paused,
        "manual user pause must remain paused after metered condition clears"
    );
    assert!(
        !st_manual
            .transfer_settings
            .as_ref()
            .unwrap()
            .pacing_auto_paused
    );

    handle.shutdown();
    handle.wait().await;
}

#[tokio::test]
async fn test_daemon_three_tier_power_ac_battery_low_battery_and_restore() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let env_ov = Arc::new(StdMutex::new(Some(SystemPacingEnvironment {
        metered_network: Some(false),
        on_battery: Some(false),
        battery_percent: Some(90),
    })));
    let clock_ov = Arc::new(StdMutex::new(Some((Weekday::Thu, 15 * 60))));

    let (paths, cfg) = make_pacing_daemon_config(
        &tmp,
        &server.uri(),
        Arc::clone(&env_ov),
        Arc::clone(&clock_ov),
    );
    let handle = start_daemon(cfg).await.unwrap();
    let sock = paths.socket_path();

    // Three distinct laptop power tiers:
    // 1. Plugged in (AC): 5000 / 10000 KiB/s
    // 2. On battery (> 25%): throttled to 1024 / 2048 KiB/s
    // 3. Low battery (<= 25%): auto-paused completely
    let policy = AdaptivePacingPolicy {
        on_battery_action: PacingConditionAction::Throttle,
        on_battery_upload_kbps: 1024,
        on_battery_download_kbps: 2048,
        low_battery_action: PacingConditionAction::Pause,
        low_battery_threshold_pct: 25,
        low_battery_upload_kbps: 256,
        low_battery_download_kbps: 512,
        ..AdaptivePacingPolicy::default()
    };
    let resp = IpcClient::send(
        &sock,
        &IpcRequest::UpdateTransferSettings {
            max_upload_kbps: Some(5000),
            max_download_kbps: Some(10_000),
            low_freq_scan_interval_secs: None,
            pacing: Some(policy),
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        resp,
        IpcResponse::Ok(IpcPayload::TransferSettings(_))
    ));
    // 1. Plugged in -> full AC speed, not paused.
    assert_eq!(handle.effective_bandwidth_limits_kbps(), (5000, 10_000));
    assert!(!handle.status().await.paused);

    // 2. Unplugged at 60% -> normal on-battery throttle (1024/2048), still active (not paused).
    *env_ov.lock().unwrap() = Some(SystemPacingEnvironment {
        metered_network: Some(false),
        on_battery: Some(true),
        battery_percent: Some(60),
    });
    handle.evaluate_pacing_now().await;
    assert_eq!(handle.effective_bandwidth_limits_kbps(), (1024, 2048));
    let st_bat = handle.status().await;
    assert!(!st_bat.paused);
    let ts_bat = st_bat.transfer_settings.as_ref().unwrap();
    assert!(!ts_bat.pacing_auto_paused);
    assert!(ts_bat
        .pacing_active_reason
        .as_deref()
        .is_some_and(|r| r.contains("On battery (60%)")));

    // 3. Battery drops to 20% (<= 25%) -> escalates from throttle to Low-Battery auto-pause!
    *env_ov.lock().unwrap() = Some(SystemPacingEnvironment {
        metered_network: Some(false),
        on_battery: Some(true),
        battery_percent: Some(20),
    });
    handle.evaluate_pacing_now().await;
    let st_low = handle.status().await;
    assert!(st_low.paused);
    assert_eq!(st_low.phase, DaemonPhase::Paused);
    let ts_low = st_low.transfer_settings.as_ref().unwrap();
    assert!(ts_low.pacing_auto_paused);
    assert!(ts_low
        .pacing_active_reason
        .as_deref()
        .is_some_and(|r| r.contains("Low battery (20%)")));

    // 4. Plug back into AC power while still at 20% -> immediately auto-resumes full AC speed!
    *env_ov.lock().unwrap() = Some(SystemPacingEnvironment {
        metered_network: Some(false),
        on_battery: Some(false),
        battery_percent: Some(20),
    });
    handle.evaluate_pacing_now().await;
    let st_ac = handle.status().await;
    assert!(!st_ac.paused);
    assert_eq!(st_ac.phase, DaemonPhase::Idle);
    assert_eq!(handle.effective_bandwidth_limits_kbps(), (5000, 10_000));
    assert!(st_ac
        .transfer_settings
        .as_ref()
        .unwrap()
        .pacing_active_reason
        .is_none());

    handle.shutdown();
    handle.wait().await;
}

#[test]
fn test_cli_bandwidth_schedule_metered_battery_and_config_snapshot_roundtrip() {
    let bin = env!("CARGO_BIN_EXE_openboxsync");
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("cli_state");
    let state_str = state_dir.to_string_lossy().into_owned();

    let run_cli = |args: &[&str]| {
        let out = Command::new(bin)
            .arg("--home")
            .arg(&state_str)
            .args(args)
            .output()
            .expect("spawn openboxsync CLI");
        assert!(
            out.status.success(),
            "CLI {:?} failed:\nstdout={}\nstderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };

    // Configure base AC limits, metered pause, on-battery throttle, and low-battery throttle offline via CLI.
    run_cli(&[
        "bandwidth",
        "set",
        "--max-upload-kbps",
        "2048",
        "--max-download-kbps",
        "4096",
        "--metered",
        "pause",
        "--on-battery",
        "throttle",
        "--on-battery-upload-kbps",
        "800",
        "--on-battery-download-kbps",
        "1600",
        "--low-battery",
        "throttle",
        "--low-battery-pct",
        "25",
        "--low-battery-upload-kbps",
        "300",
        "--low-battery-download-kbps",
        "600",
    ]);

    // Add work-hours preset + custom overnight window.
    run_cli(&["bandwidth", "schedule", "add", "--preset", "work-hours"]);
    run_cli(&[
        "bandwidth",
        "schedule",
        "add",
        "--days",
        "every-day",
        "--start",
        "22:00",
        "--end",
        "06:00",
        "--upload-kbps",
        "0",
        "--download-kbps",
        "0",
        "--label",
        "Overnight",
    ]);

    let status_json = run_cli(&["bandwidth", "status", "--json"]);
    let dto: TransferSettingsDto = serde_json::from_str(&status_json).unwrap();
    assert_eq!(dto.max_upload_kbps, 2048);
    assert_eq!(dto.max_download_kbps, 4096);
    assert_eq!(
        dto.pacing.metered_network_action,
        PacingConditionAction::Pause
    );
    assert_eq!(
        dto.pacing.on_battery_action,
        PacingConditionAction::Throttle
    );
    assert_eq!(dto.pacing.on_battery_upload_kbps, 800);
    assert_eq!(dto.pacing.on_battery_download_kbps, 1600);
    assert_eq!(
        dto.pacing.low_battery_action,
        PacingConditionAction::Throttle
    );
    assert_eq!(dto.pacing.low_battery_threshold_pct, 25);
    assert_eq!(dto.pacing.low_battery_upload_kbps, 300);
    assert_eq!(dto.pacing.low_battery_download_kbps, 600);
    assert!(dto.pacing.schedule_enabled);
    assert_eq!(dto.pacing.schedule_rules.len(), 2);

    // Export config snapshot and import into a brand-new state dir; confirm pacing round-trips!
    let src_paths = AppPaths::from_root(state_dir.clone());
    let src_store = StateStore::open_in_app_paths(&src_paths).unwrap();
    let snap = src_store.export_config_snapshot(&src_paths).unwrap();
    assert_eq!(snap.transfer_settings.pacing, dto.pacing);

    let dst_paths = AppPaths::from_root(tmp.path().join("imported_state"));
    dst_paths.ensure_dirs().unwrap();
    let dst_store = StateStore::open_in_app_paths(&dst_paths).unwrap();
    let report = dst_store
        .validate_and_import_config_snapshot(&dst_paths, &snap, false, false)
        .unwrap();
    assert!(report.valid && report.applied);
    let imported_rt = dst_store.transfer_runtime_settings().unwrap();
    assert_eq!(imported_rt.max_upload_kbps, 2048);
    assert_eq!(imported_rt.max_download_kbps, 4096);
    assert_eq!(imported_rt.pacing, dto.pacing);

    // Remove rule #1 and clear remaining rules via CLI.
    run_cli(&["bandwidth", "schedule", "remove", "1"]);
    let list_after_rm = run_cli(&["bandwidth", "schedule", "list", "--json"]);
    let parsed_list: serde_json::Value = serde_json::from_str(&list_after_rm).unwrap();
    assert_eq!(parsed_list["rules"].as_array().unwrap().len(), 1);
    assert_eq!(parsed_list["rules"][0]["label"], "Overnight");

    run_cli(&["bandwidth", "schedule", "clear"]);
    let list_after_clear = run_cli(&["bandwidth", "schedule", "list", "--json"]);
    let parsed_clear: serde_json::Value = serde_json::from_str(&list_after_clear).unwrap();
    assert!(parsed_clear["rules"].as_array().unwrap().is_empty());
}
