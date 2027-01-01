use crate::common::RecordingNotifier;
use chrono::{Duration as ChronoDuration, NaiveDate, Utc};
use openboxsync_core::db::{StateStore, SyncMode};
use openboxsync_core::ipc::{DaemonPhase, IpcClient, IpcPayload, IpcRequest, IpcResponse};
use openboxsync_core::paths::{AppPaths, RealUserHome};
use openboxsync_core::reconciler::ReconcilePolicy;
use openboxsync_core::startup::{
    initialize_sync_root, MountTable, RecoveryIssue, StartupEnvironment, DEFAULT_STALE_BOXPART_AGE,
};
use openboxsync_daemon::daemon::{start_daemon, DaemonConfig, DaemonError};
use openboxsync_daemon::ipc_server::IpcServerError;
use openboxsync_daemon::notifications::NotificationUrgency;
use openboxsync_test_support::DummyAuth;
use serde_json::json;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn make_test_env(paths: AppPaths, real_home: RealUserHome, machine_id: &str) -> StartupEnvironment {
    StartupEnvironment {
        app_paths: paths,
        real_user_home: real_home,
        machine_id: machine_id.to_string(),
        mount_table: MountTable::from_mount_points(["/"]),
        current_exec: Some(PathBuf::from("/opt/BoxSync-x86_64.AppImage")),
        now: Utc::now(),
        now_system: SystemTime::now(),
        stale_boxpart_age: DEFAULT_STALE_BOXPART_AGE,
    }
}

fn make_test_policy() -> ReconcilePolicy {
    ReconcilePolicy {
        large_conflict_threshold_bytes: 500 * 1024 * 1024,
        max_local_deletes_per_batch: 50,
        low_freq_scan_interval: Duration::from_secs(24 * 60 * 60),
        hostname: "testbox".to_string(),
        today: NaiveDate::from_ymd_opt(2026, 11, 26),
    }
}

#[tokio::test]
async fn test_ipc_socket_permissions_pause_resume_duplicate_guard_and_quit() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-1").unwrap();
    drop(store);

    let env = make_test_env(paths.clone(), real_home.clone(), "machine-1");
    let mut cfg = DaemonConfig::new(paths.clone(), env.clone());
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.auth_override = Some(Arc::new(DummyAuth));

    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();
    assert!(openboxsync_core::ipc::is_socket_alive(&sock).await);

    #[cfg(unix)]
    {
        assert!(sock.exists());
        let mode = fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Ping & Status
    let ping = IpcClient::send(&sock, &IpcRequest::Ping).await.unwrap();
    assert!(matches!(ping, IpcResponse::Ok(IpcPayload::Pong { .. })));

    let status_resp = IpcClient::send(&sock, &IpcRequest::Status).await.unwrap();
    let IpcResponse::Ok(IpcPayload::Status(st)) = status_resp else {
        panic!("expected status payload");
    };
    assert_eq!(st.phase, DaemonPhase::Idle);
    assert!(!st.paused);
    assert_eq!(st.pid, std::process::id());

    // Duplicate daemon startup must fail cleanly with AlreadyRunning
    let mut dup_cfg = DaemonConfig::new(paths.clone(), env);
    dup_cfg.enable_tray = false;
    dup_cfg.enable_notifications = false;
    let dup_res = start_daemon(dup_cfg).await;
    assert!(matches!(
        dup_res,
        Err(DaemonError::IpcServer(IpcServerError::AlreadyRunning(_)))
    ));

    // Pause -> Resume -> Quit
    let pause_resp = IpcClient::send(&sock, &IpcRequest::Pause).await.unwrap();
    let IpcResponse::Ok(IpcPayload::Ack {
        status: paused_st, ..
    }) = pause_resp
    else {
        panic!("expected ack on pause");
    };
    assert!(paused_st.paused);
    assert_eq!(paused_st.phase, DaemonPhase::Paused);

    let resume_resp = IpcClient::send(&sock, &IpcRequest::Resume).await.unwrap();
    let IpcResponse::Ok(IpcPayload::Ack {
        status: resumed_st, ..
    }) = resume_resp
    else {
        panic!("expected ack on resume");
    };
    assert!(!resumed_st.paused);
    assert_eq!(resumed_st.phase, DaemonPhase::Idle);

    let quit_resp = IpcClient::send(&sock, &IpcRequest::Quit).await.unwrap();
    assert!(matches!(quit_resp, IpcResponse::Ok(IpcPayload::Ack { .. })));

    daemon.wait().await;
    assert!(
        !sock.exists(),
        "socket file should be removed on clean shutdown"
    );
}

#[tokio::test]
async fn test_inotify_watches_only_active_two_way_and_debounces_to_wiremock() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/100/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [],
            "total_count": 0
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/200/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [],
            "total_count": 0
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "entries": [{
                "id": "file-uploaded-1",
                "type": "file",
                "name": "draft.txt",
                "size": 12,
                "sha1": "0000000000000000000000000000000000000000",
                "etag": "1",
                "parent": { "id": "100", "type": "folder" },
                "item_status": "active"
            }]
        })))
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-watch").unwrap();

    let active_dir = tmp.path().join("Active");
    let clone_dir = tmp.path().join("Clone");
    let mounts = MountTable::from_mount_points(["/"]);

    let active_root = initialize_sync_root(
        &store,
        &mounts,
        "100",
        "Active",
        SyncMode::ActiveTwoWay,
        &active_dir,
        None,
    )
    .unwrap();
    let clone_root = initialize_sync_root(
        &store,
        &mounts,
        "200",
        "Clone",
        SyncMode::LowFreqClone,
        &clone_dir,
        None,
    )
    .unwrap();
    // Mark Clone root as recently scanned so periodic timer does not auto-scan it yet.
    store
        .update_sync_root_last_full_scan(clone_root.id, Utc::now())
        .unwrap();
    drop(store);

    let env = make_test_env(paths.clone(), real_home, "machine-watch");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.settle_debounce = Duration::from_millis(120);
    cfg.low_freq_check_interval = Duration::from_secs(3600);
    cfg.event_poll_fallback_interval = Duration::from_secs(3600);
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.reconcile_policy = make_test_policy();

    let daemon = start_daemon(cfg).await.unwrap();
    assert_eq!(daemon.watched_root_ids(), vec![active_root.id]);

    // Write ignored files + write into LowFreqClone (must NOT trigger uploads).
    fs::write(active_dir.join("temp.swp"), b"ignored").unwrap();
    fs::write(active_dir.join("part.boxpart"), b"ignored").unwrap();
    fs::write(clone_dir.join("clone_only.txt"), b"wait for scan").unwrap();

    // Burst writes to draft.txt in ActiveTwoWay should coalesce into ONE upload.
    let draft_path = active_dir.join("draft.txt");
    fs::write(&draft_path, b"hello").unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    fs::write(&draft_path, b"hello world!").unwrap();

    // Poll until tracked_items shows draft.txt uploaded.
    let sock = daemon.socket_path.clone();
    let mut uploaded = false;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if let Ok(IpcResponse::Ok(IpcPayload::Status(st))) =
            IpcClient::send(&sock, &IpcRequest::Status).await
        {
            let active_summary = st.roots.iter().find(|r| r.id == active_root.id).unwrap();
            let clone_summary = st.roots.iter().find(|r| r.id == clone_root.id).unwrap();
            assert!(active_summary.watched_by_inotify);
            assert!(!clone_summary.watched_by_inotify);
            if active_summary.tracked_items == 1 {
                assert_eq!(clone_summary.tracked_items, 0);
                uploaded = true;
                break;
            }
        }
    }
    assert!(
        uploaded,
        "debounced inotify upload did not complete in time"
    );

    // Verify only 1 POST /api/2.0/files/content occurred so far.
    let requests = server.received_requests().await.unwrap();
    let upload_posts = requests
        .iter()
        .filter(|r| r.method.as_str() == "POST" && r.url.path() == "/api/2.0/files/content")
        .count();
    assert_eq!(upload_posts, 1, "burst edits should coalesce into 1 upload");

    // Now manual `Scan` on LowFreqClone must pick up `clone_only.txt`.
    let scan_resp = IpcClient::send(
        &sock,
        &IpcRequest::Scan {
            root_id: Some(clone_root.id),
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::Ack {
        status: post_scan, ..
    }) = scan_resp
    else {
        panic!("expected ack on scan");
    };
    let clone_summary = post_scan
        .roots
        .iter()
        .find(|r| r.id == clone_root.id)
        .unwrap();
    assert_eq!(clone_summary.tracked_items, 1);

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test]
async fn test_low_freq_clone_periodic_scheduler_scans_when_due() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/300/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [],
            "total_count": 0
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "entries": [{
                "id": "clone-scheduled-1",
                "type": "file",
                "name": "scheduled.txt",
                "size": 9,
                "sha1": "0000000000000000000000000000000000000000",
                "etag": "1",
                "parent": { "id": "300", "type": "folder" },
                "item_status": "active"
            }]
        })))
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-sched").unwrap();

    let clone_dir = tmp.path().join("ScheduledClone");
    let mounts = MountTable::from_mount_points(["/"]);
    let clone_root = initialize_sync_root(
        &store,
        &mounts,
        "300",
        "ScheduledClone",
        SyncMode::LowFreqClone,
        &clone_dir,
        None,
    )
    .unwrap();
    store
        .update_sync_root_last_full_scan(clone_root.id, Utc::now() - ChronoDuration::hours(25))
        .unwrap();
    fs::write(clone_dir.join("scheduled.txt"), b"scheduled").unwrap();
    drop(store);

    let env = make_test_env(paths.clone(), real_home, "machine-sched");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.low_freq_check_interval = Duration::from_millis(200);
    cfg.event_poll_fallback_interval = Duration::from_secs(3600);
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.reconcile_policy = make_test_policy();

    let daemon = start_daemon(cfg).await.unwrap();
    assert!(daemon.watched_root_ids().is_empty());

    let sock = daemon.socket_path.clone();
    let mut synced = false;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if let Ok(IpcResponse::Ok(IpcPayload::Status(st))) =
            IpcClient::send(&sock, &IpcRequest::Status).await
        {
            if st.roots[0].tracked_items == 1 {
                synced = true;
                break;
            }
        }
    }
    assert!(
        synced,
        "LowFreqClone periodic scan should have uploaded scheduled.txt"
    );

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test]
async fn test_recovery_lock_notifies_blocks_resume_and_exposes_issues() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("old-machine-id").unwrap();
    drop(store);

    let notifier = RecordingNotifier::default();
    let env = make_test_env(paths.clone(), real_home, "new-machine-id");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = true;
    cfg.notifier_override = Some(Arc::new(notifier.clone()));

    let daemon = start_daemon(cfg).await.unwrap();
    let st = daemon.status().await;
    assert_eq!(st.phase, DaemonPhase::PausedNeedsRecovery);
    assert!(st.paused);
    assert!(matches!(
        st.recovery_issues.as_slice(),
        [RecoveryIssue::MachineIdChanged { .. }]
    ));

    let notifs = notifier.snapshot();
    assert_eq!(notifs.len(), 1);
    assert_eq!(notifs[0].2, NotificationUrgency::Critical);
    assert!(notifs[0].0.contains("Recovery"));

    // IPC Resume must be rejected while recovery issues exist
    let resume_resp = IpcClient::send(&daemon.socket_path, &IpcRequest::Resume)
        .await
        .unwrap();
    assert!(matches!(
        resume_resp,
        IpcResponse::Error { code, .. } if code == "recovery_required"
    ));

    daemon.shutdown();
    daemon.wait().await;
}

#[cfg(unix)]
#[tokio::test]
async fn test_set_autostart_over_ipc_is_isolated_to_real_user_home() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-auto").unwrap();
    drop(store);

    let env = make_test_env(paths.clone(), real_home.clone(), "machine-auto");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;

    let daemon = start_daemon(cfg).await.unwrap();
    let desktop_path = real_home.autostart_desktop_path();
    assert!(!desktop_path.exists());

    let enable_resp = IpcClient::send(
        &daemon.socket_path,
        &IpcRequest::SetAutostart { enabled: true },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::Ack { status, .. }) = enable_resp else {
        panic!("expected ack");
    };
    assert!(status.autostart_enabled);
    assert!(desktop_path.is_file());
    let contents = fs::read_to_string(&desktop_path).unwrap();
    assert!(contents.contains("Exec=/opt/BoxSync-x86_64.AppImage\n"));

    let disable_resp = IpcClient::send(
        &daemon.socket_path,
        &IpcRequest::SetAutostart { enabled: false },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::Ack { status, .. }) = disable_resp else {
        panic!("expected ack");
    };
    assert!(!status.autostart_enabled);
    assert!(!desktop_path.exists());

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test]
async fn test_cli_binary_ipc_lifecycle_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("cli-e2e.home");
    let bin = env!("CARGO_BIN_EXE_openboxsync");

    let mut child = Command::new(bin)
        .arg("--home")
        .arg(&home)
        .arg("--no-tray")
        .arg("--no-notifications")
        .spawn()
        .expect("spawn boxsync daemon binary");

    let sock = home.join("run.sock");
    let mut ready = false;
    for _ in 0..50 {
        if openboxsync_core::ipc::is_socket_alive(&sock).await {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "boxsync daemon did not open IPC endpoint in time");

    let status_out = Command::new(bin)
        .arg("--home")
        .arg(&home)
        .args(["status", "--json"])
        .output()
        .unwrap();
    assert!(
        status_out.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let parsed: IpcResponse = serde_json::from_slice(&status_out.stdout).unwrap();
    let IpcResponse::Ok(IpcPayload::Status(st)) = parsed else {
        panic!("unexpected CLI status JSON: {parsed:?}");
    };
    assert_eq!(st.phase, DaemonPhase::NeedsFirstRunSetup);

    let pause_out = Command::new(bin)
        .arg("--home")
        .arg(&home)
        .arg("pause")
        .output()
        .unwrap();
    assert!(pause_out.status.success());

    let resume_out = Command::new(bin)
        .arg("--home")
        .arg(&home)
        .arg("resume")
        .output()
        .unwrap();
    assert!(resume_out.status.success());

    let quit_out = Command::new(bin)
        .arg("--home")
        .arg(&home)
        .arg("quit")
        .output()
        .unwrap();
    assert!(quit_out.status.success());

    let exit_status = child.wait().unwrap();
    assert!(exit_status.success());
    assert!(!sock.exists());

    // Verify legacy BOXSYNC_HOME fallback, OPENBOXSYNC_HOME priority, and unofficial disclaimer in CLI output
    let legacy_home = tmp.path().join("legacy-env.home");
    let hc_legacy = Command::new(bin)
        .env_remove("OPENBOXSYNC_HOME")
        .env("BOXSYNC_HOME", &legacy_home)
        .arg("health-check")
        .output()
        .unwrap();
    assert!(hc_legacy.status.success());
    let hc_stdout = String::from_utf8_lossy(&hc_legacy.stdout);
    assert!(hc_stdout.contains(&legacy_home.display().to_string()));
    assert!(hc_stdout.contains("Unofficial — not affiliated with Box, Inc."));
    assert!(hc_stdout.contains("Provided AS IS without warranty"));
    assert!(legacy_home.join("state.sqlite").is_file());

    let primary_home = tmp.path().join("openboxsync-env.home");
    let hc_primary = Command::new(bin)
        .env("OPENBOXSYNC_HOME", &primary_home)
        .env("BOXSYNC_HOME", &legacy_home)
        .arg("health-check")
        .output()
        .unwrap();
    assert!(hc_primary.status.success());
    let hc_primary_stdout = String::from_utf8_lossy(&hc_primary.stdout);
    assert!(hc_primary_stdout.contains(&primary_home.display().to_string()));
    assert!(primary_home.join("state.sqlite").is_file());
}

#[tokio::test]
async fn test_inotify_subfolder_edit_uses_scoped_reconcile_without_listing_siblings() {
    let server = MockServer::start().await;

    // Root "100" and sibling "fld-b" MUST NOT be listed on a sub_a edit!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/100/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-b/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-a/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [],
            "total_count": 0
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "entries": [{
                "id": "file-scoped-1",
                "type": "file",
                "name": "local.txt",
                "size": 11,
                "sha1": "0000000000000000000000000000000000000000",
                "etag": "1",
                "parent": { "id": "fld-a", "type": "folder" },
                "item_status": "active"
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-scoped").unwrap();

    let active_dir = tmp.path().join("ActiveScoped");
    let mounts = MountTable::from_mount_points(["/"]);
    let active_root = initialize_sync_root(
        &store,
        &mounts,
        "100",
        "ActiveScoped",
        SyncMode::ActiveTwoWay,
        &active_dir,
        None,
    )
    .unwrap();

    let sub_a = active_dir.join("sub_a");
    let sub_b = active_dir.join("sub_b");
    fs::create_dir_all(&sub_a).unwrap();
    fs::create_dir_all(&sub_b).unwrap();
    for (box_id, name) in [("fld-a", "sub_a"), ("fld-b", "sub_b")] {
        store
            .upsert_tracked_item(&openboxsync_core::db::TrackedItem {
                box_id: box_id.to_string(),
                sync_root_id: active_root.id,
                parent_box_id: Some("100".to_string()),
                item_type: openboxsync_core::db::ItemType::Folder,
                rel_path: name.to_string(),
                name: name.to_string(),
                size: 0,
                sha1: None,
                etag: Some("ef1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: openboxsync_core::db::SyncState::Synced,
                last_synced_at: None,
                updated_at: openboxsync_core::db::format_utc(Utc::now()),
                remote_name: None,
            })
            .unwrap();
    }
    // Synced completely before: only then is a start a comparison with the known state.
    store
        .update_sync_root_last_full_scan(active_root.id, Utc::now())
        .unwrap();
    drop(store);

    let env = make_test_env(paths.clone(), real_home, "machine-scoped");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.settle_debounce = Duration::from_millis(120);
    cfg.low_freq_check_interval = Duration::from_secs(3600);
    cfg.event_poll_fallback_interval = Duration::from_secs(3600);
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.reconcile_policy = make_test_policy();

    let daemon = start_daemon(cfg).await.unwrap();

    fs::write(sub_a.join("local.txt"), b"scoped-edit").unwrap();

    let sock = daemon.socket_path.clone();
    let mut synced = false;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if let Ok(IpcResponse::Ok(IpcPayload::Status(st))) =
            IpcClient::send(&sock, &IpcRequest::Status).await
        {
            let summary = st.roots.iter().find(|r| r.id == active_root.id).unwrap();
            if summary.tracked_items == 3 {
                synced = true;
                break;
            }
        }
    }
    assert!(synced, "scoped inotify upload in sub_a did not complete");

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test]
async fn test_daemon_status_surfaces_rejected_uploads_and_readonly_warnings_over_ipc() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "next_stream_position": "10",
            "entries": []
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/100/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [],
            "total_count": 0
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(413).set_body_json(json!({
            "type": "error",
            "status": 413,
            "code": "file_size_limit_exceeded",
            "message": "Exceeds 250 MB Personal Free cap"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-warn").unwrap();

    let active_dir = tmp.path().join("ActiveWarn");
    let mounts = MountTable::from_mount_points(["/"]);
    let active_root = initialize_sync_root(
        &store,
        &mounts,
        "100",
        "ActiveWarn",
        SyncMode::ActiveTwoWay,
        &active_dir,
        None,
    )
    .unwrap();
    drop(store);

    // Create a sibling case collision AND an oversize file before running Scan over IPC:
    fs::write(active_dir.join("movie.mp4"), b"oversize-payload").unwrap();
    fs::write(active_dir.join("Budget.xlsx"), b"first").unwrap();
    fs::write(active_dir.join("budget.xlsx"), b"second").unwrap();

    // Expect 2 POSTs total: `movie.mp4` + one of `Budget.xlsx`/`budget.xlsx` (the other is skipped locally!)
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/100/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [],
            "total_count": 0
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(|req: &wiremock::Request| {
            let body_str = String::from_utf8_lossy(&req.body);
            if body_str.contains("movie.mp4") {
                ResponseTemplate::new(413).set_body_json(json!({
                    "type": "error",
                    "status": 413,
                    "code": "file_size_limit_exceeded",
                    "message": "Exceeds 250 MB Personal Free cap"
                }))
            } else {
                ResponseTemplate::new(507).set_body_json(json!({
                    "type": "error",
                    "status": 507,
                    "code": "storage_limit_exceeded",
                    "message": "Box 10 GB storage quota full"
                }))
            }
        })
        .expect(2)
        .mount(&server)
        .await;

    let env = make_test_env(paths.clone(), real_home, "machine-warn");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.settle_debounce = Duration::from_secs(60);
    cfg.low_freq_check_interval = Duration::from_secs(3600);
    cfg.event_poll_fallback_interval = Duration::from_secs(3600);
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.reconcile_policy = make_test_policy();

    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();

    let scan_resp = IpcClient::send(
        &sock,
        &IpcRequest::Scan {
            root_id: Some(active_root.id),
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::Ack { status, .. }) = scan_resp else {
        panic!("expected Ack from Scan, got {scan_resp:?}");
    };

    // Windows NTFS is case-insensitive so `Budget.xlsx` and `budget.xlsx` share one directory entry;
    // case-sensitive Unix filesystems also surface the 3rd `[Case Collision]` warning.
    #[cfg(windows)]
    let expected_warnings = 2;
    #[cfg(not(windows))]
    let expected_warnings = 3;
    assert_eq!(status.rejected_uploads_count, expected_warnings);
    assert_eq!(status.warnings.len(), expected_warnings);
    assert!(status
        .warnings
        .iter()
        .any(|w| w.contains("[413 File Size Limit]") && w.contains("movie.mp4")));
    assert!(status
        .warnings
        .iter()
        .any(|w| w.contains("[507 Quota Full]")));
    #[cfg(not(windows))]
    assert!(status
        .warnings
        .iter()
        .any(|w| w.contains("[Case Collision]")));

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test]
async fn test_unmounted_drive_waits_calmly_auto_resumes_on_mount_and_handles_runtime_unmount() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    let drive_mount = tmp.path().join("encrypted-drive");
    let sync_dir = drive_mount.join("Box Sync");
    fs::create_dir_all(real_home.path()).unwrap();
    fs::create_dir_all(&sync_dir).unwrap();

    // Initialize the sync root while the encrypted drive is mounted.
    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-mount").unwrap();
    let mounted_table = MountTable::from_entries([
        (PathBuf::from("/"), Some("ext4".to_string())),
        (drive_mount.clone(), Some("fuseblk".to_string())),
    ]);
    let root = initialize_sync_root(
        &store,
        &mounted_table,
        "0",
        "Encrypted Box",
        SyncMode::ActiveTwoWay,
        &sync_dir,
        None,
    )
    .unwrap();
    drop(store);

    // 1. Boot the daemon BEFORE the encrypted drive is mounted -> calm `WaitingForDrive`,
    //    low-urgency notification (NOT Critical), 0 inotify watches.
    let unmounted_table =
        MountTable::from_entries([(PathBuf::from("/"), Some("ext4".to_string()))]);
    let notifier = RecordingNotifier::default();
    let mut env = make_test_env(paths.clone(), real_home, "machine-mount");
    env.mount_table = unmounted_table.clone();

    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = true;
    cfg.notifier_override = Some(Arc::new(notifier.clone()));
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.low_freq_check_interval = Duration::from_secs(3600);
    cfg.event_poll_fallback_interval = Duration::from_secs(3600);

    let daemon = start_daemon(cfg).await.unwrap();
    let st0 = daemon.status().await;
    assert_eq!(st0.phase, DaemonPhase::WaitingForDrive);
    assert!(st0.paused);
    assert_eq!(st0.watched_roots_count, 0);
    assert!(matches!(
        st0.recovery_issues.as_slice(),
        [RecoveryIssue::SyncRootUnmounted { root_id, .. }] if *root_id == root.id
    ));
    let boot_notifs = notifier.snapshot();
    assert_eq!(boot_notifs.len(), 1);
    assert_eq!(boot_notifs[0].2, NotificationUrgency::Low);

    // 2. Drive mounts -> mount monitor wakes and auto-resumes to `Idle` with inotify attached.
    daemon.notify_mount_table_changed(mounted_table.clone());
    let mut resumed = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let st = daemon.status().await;
        if st.phase == DaemonPhase::Idle && !st.paused && st.watched_roots_count == 1 {
            assert!(st.recovery_issues.is_empty());
            resumed = true;
            break;
        }
    }
    assert!(
        resumed,
        "daemon should auto-resume to Idle with inotify watches once drive mounts"
    );

    // 3. Drive is unmounted while running -> daemon pauses cleanly back to `WaitingForDrive`.
    daemon.notify_mount_table_changed(unmounted_table);
    let mut paused_again = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let st = daemon.status().await;
        if st.phase == DaemonPhase::WaitingForDrive && st.paused {
            paused_again = true;
            break;
        }
    }
    assert!(
        paused_again,
        "daemon should transition calmly to WaitingForDrive on runtime unmount"
    );

    // 4. If a wrong/corrupted volume mounts without `.openboxsync-root`, safety check MUST
    //    escalate to `PausedNeedsRecovery` with a Critical notification.
    fs::remove_file(sync_dir.join(".openboxsync-root")).unwrap();
    daemon.notify_mount_table_changed(mounted_table);
    let mut escalated = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let st = daemon.status().await;
        if st.phase == DaemonPhase::PausedNeedsRecovery {
            assert!(matches!(
                st.recovery_issues.as_slice(),
                [RecoveryIssue::RootMarkerMissing { root_id, .. }] if *root_id == root.id
            ));
            escalated = true;
            break;
        }
    }
    assert!(
        escalated,
        "missing root marker after mount must escalate to PausedNeedsRecovery"
    );
    assert!(
        notifier
            .snapshot()
            .iter()
            .any(|n| n.2 == NotificationUrgency::Critical),
        "marker verification failure after mount must raise Critical notification"
    );

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test]
async fn test_live_mount_monitor_stays_alive_while_daemon_wait_is_running() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-live-mt").unwrap();
    drop(store);

    let env = make_test_env(paths.clone(), real_home, "machine-live-mt");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.use_live_mount_table = true;
    cfg.low_freq_check_interval = Duration::from_secs(3600);
    cfg.event_poll_fallback_interval = Duration::from_secs(3600);

    let daemon = start_daemon(cfg).await.unwrap();
    let shutdown_tx = daemon.shutdown_sender();
    let sock = daemon.socket_path.clone();

    // Run `daemon.wait()` concurrently just like `main.rs` does in production.
    let wait_task = tokio::spawn(async move {
        daemon.wait().await;
    });

    tokio::time::sleep(Duration::from_millis(80)).await;
    // Verify the `obs-mount-watch` thread is still alive inside this process while `wait()` runs!
    #[cfg(target_os = "linux")]
    {
        let mut found_mount_thread = false;
        if let Ok(entries) = fs::read_dir("/proc/self/task") {
            for entry in entries.flatten() {
                if let Ok(comm) = fs::read_to_string(entry.path().join("comm")) {
                    if comm.trim() == "obs-mount-watch" {
                        found_mount_thread = true;
                        break;
                    }
                }
            }
        }
        assert!(
            found_mount_thread,
            "obs-mount-watch thread must remain alive while DaemonHandle::wait() is running"
        );
    }

    let ping = IpcClient::send(&sock, &IpcRequest::Ping).await.unwrap();
    assert!(matches!(ping, IpcResponse::Ok(IpcPayload::Pong { .. })));

    let _ = shutdown_tx.send(true);
    wait_task.await.unwrap();
}

#[tokio::test]
async fn test_top_level_cross_folder_moves_use_shallow_scan_and_pair_without_crawling_siblings() {
    use openboxsync_core::db::{format_utc, ItemType, SyncState, TrackedItem};
    use sha1::{Digest as _, Sha1};

    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-shallow-moves").unwrap();
    store.set_event_stream_position("10").unwrap();

    let sync_dir = tmp.path().join("BoxRoot");
    let mounts = MountTable::from_mount_points(["/"]);
    let root = initialize_sync_root(
        &store,
        &mounts,
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &sync_dir,
        None,
    )
    .unwrap();

    let dest_dir = sync_dir.join("Subfolder");
    let sibling_dir = sync_dir.join("HugeUntouchedSibling");
    fs::create_dir_all(&dest_dir).unwrap();
    fs::create_dir_all(&sibling_dir).unwrap();
    fs::write(sibling_dir.join("keep.txt"), b"untouched sibling file").unwrap();

    let now = format_utc(Utc::now());
    let mtime_of = |p: &std::path::Path| {
        openboxsync_core::transfers::metadata_mtime_ns(&fs::symlink_metadata(p).unwrap())
    };
    let dev_ino = |p: &std::path::Path| {
        openboxsync_core::platform::file_identity_for_path(p, None)
            .map(|id| (Some(id.dev), Some(id.ino)))
            .unwrap_or((None, None))
    };

    let (dest_dev, dest_ino) = dev_ino(&dest_dir);
    let (sib_dev, sib_ino) = dev_ino(&sibling_dir);
    let (keep_dev, keep_ino) = dev_ino(&sibling_dir.join("keep.txt"));
    let mut tracked = vec![
        TrackedItem {
            box_id: "fld-dest".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::Folder,
            rel_path: "Subfolder".to_string(),
            name: "Subfolder".to_string(),
            size: 0,
            sha1: None,
            etag: Some("e-dest".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: dest_dev,
            local_ino: dest_ino,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        },
        TrackedItem {
            box_id: "fld-sibling".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::Folder,
            rel_path: "HugeUntouchedSibling".to_string(),
            name: "HugeUntouchedSibling".to_string(),
            size: 0,
            sha1: None,
            etag: Some("e-sib".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: sib_dev,
            local_ino: sib_ino,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        },
        TrackedItem {
            box_id: "f-sib-keep".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("fld-sibling".to_string()),
            item_type: ItemType::File,
            rel_path: "HugeUntouchedSibling/keep.txt".to_string(),
            name: "keep.txt".to_string(),
            size: 22,
            sha1: Some(hex::encode(Sha1::digest(b"untouched sibling file"))),
            etag: Some("e-keep".to_string()),
            remote_modified_at: None,
            local_mtime_ns: mtime_of(&sibling_dir.join("keep.txt")),
            local_dev: keep_dev,
            local_ino: keep_ino,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        },
    ];

    for i in 0..5usize {
        let name = format!("top_{i}.txt");
        let p = sync_dir.join(&name);
        let bytes = format!("top-level-move-payload-{i}");
        fs::write(&p, bytes.as_bytes()).unwrap();
        let (d, ino) = dev_ino(&p);
        tracked.push(TrackedItem {
            box_id: format!("f-top-{i}"),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::File,
            rel_path: name.clone(),
            name,
            size: bytes.len() as i64,
            sha1: Some(hex::encode(Sha1::digest(bytes.as_bytes()))),
            etag: Some(format!("et-{i}")),
            remote_modified_at: None,
            local_mtime_ns: mtime_of(&p),
            local_dev: d,
            local_ino: ino,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        });
    }
    store.bulk_upsert_tracked_items(&tracked).unwrap();
    // Synced completely before: only then is a start a comparison with the known state.
    store
        .update_sync_root_last_full_scan(root.id, Utc::now())
        .unwrap();
    drop(store);

    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "next_stream_position": "10",
            "entries": []
        })))
        .mount(&server)
        .await;
    // Root "0" and untouched sibling folder must NEVER be listed during shallow cross-folder move!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-sibling/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    // Destination `Subfolder` may be queried once to check remote collisions (currently empty on Box).
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-dest/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [],
            "total_count": 0
        })))
        .mount(&server)
        .await;
    // ZERO uploads and ZERO deletes!
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    for i in 0..5usize {
        let box_id = format!("f-top-{i}");
        let expected_name = format!("top_{i}.txt");
        let payload_bytes = format!("top-level-move-payload-{i}");
        let sha1_hex = hex::encode(Sha1::digest(payload_bytes.as_bytes()));
        let size_len = payload_bytes.len();
        let get_id = box_id.clone();
        let get_name = expected_name.clone();
        let get_etag = format!("et-{i}");
        Mock::given(method("GET"))
            .and(path(format!("/2.0/files/{box_id}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": get_id,
                "type": "file",
                "name": get_name,
                "size": size_len,
                "sha1": sha1_hex,
                "etag": get_etag,
                "item_status": "active",
                "parent": { "id": "0", "type": "folder" }
            })))
            .mount(&server)
            .await;

        Mock::given(method("PUT"))
            .and(path(format!("/2.0/files/{box_id}")))
            .respond_with(move |req: &wiremock::Request| {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                assert_eq!(body["parent"]["id"], "fld-dest");
                assert_eq!(body["name"], expected_name);
                ResponseTemplate::new(200).set_body_json(json!({
                    "id": box_id,
                    "type": "file",
                    "name": expected_name,
                    "size": size_len,
                    "etag": "et-moved",
                    "parent": { "id": "fld-dest", "type": "folder" }
                }))
            })
            .expect(1)
            .mount(&server)
            .await;
    }

    let env = make_test_env(paths.clone(), real_home, "machine-shallow-moves");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.settle_debounce = Duration::from_millis(120);
    cfg.low_freq_check_interval = Duration::from_secs(3600);
    cfg.event_poll_fallback_interval = Duration::from_secs(3600);
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.reconcile_policy = make_test_policy();

    let daemon = start_daemon(cfg).await.unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Move all 5 top-level files from `<sync_root>/` into `<sync_root>/Subfolder/`.
    for i in 0..5usize {
        let name = format!("top_{i}.txt");
        fs::rename(sync_dir.join(&name), dest_dir.join(&name)).unwrap();
    }

    let check_store = StateStore::open_in_app_paths(&paths).unwrap();
    let mut all_moved = false;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(80)).await;
        let rows = check_store.list_tracked_items_for_root(root.id).unwrap();
        let moved_count = rows
            .iter()
            .filter(|r| r.rel_path.starts_with("Subfolder/top_"))
            .count();
        if moved_count == 5 {
            all_moved = true;
            break;
        }
    }
    assert!(
        all_moved,
        "all 5 cross-folder moves from root into Subfolder must pair cleanly via PUT /2.0/files/*"
    );

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test]
async fn test_collaborated_403_move_rollback_notifies_suppresses_echo_and_copies_target() {
    use openboxsync_core::db::{format_utc, ItemType, SyncState, TrackedItem};
    use sha1::{Digest as _, Sha1};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-403-move").unwrap();

    let sync_dir = tmp.path().join("BoxRoot");
    let mounts = MountTable::from_mount_points(["/"]);
    let root = initialize_sync_root(
        &store,
        &mounts,
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &sync_dir,
        None,
    )
    .unwrap();

    let shared_dir = sync_dir.join("SharedTeam");
    let archive_dir = sync_dir.join("Archive");
    fs::create_dir_all(&shared_dir).unwrap();
    fs::create_dir_all(&archive_dir).unwrap();
    let shared_file = shared_dir.join("roadmap.pdf");
    let file_bytes = b"shared-collaborated-roadmap-v1";
    fs::write(&shared_file, file_bytes).unwrap();

    let now = format_utc(Utc::now());
    let dev_ino = |p: &std::path::Path| {
        openboxsync_core::platform::file_identity_for_path(p, None)
            .map(|id| (Some(id.dev), Some(id.ino)))
            .unwrap_or((None, None))
    };
    let mtime_ns = openboxsync_core::transfers::metadata_mtime_ns(
        &fs::symlink_metadata(&shared_file).unwrap(),
    );
    let (sh_d, sh_i) = dev_ino(&shared_dir);
    let (ar_d, ar_i) = dev_ino(&archive_dir);
    let (fl_d, fl_i) = dev_ino(&shared_file);

    store
        .bulk_upsert_tracked_items(&[
            TrackedItem {
                box_id: "fld-shared".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: "SharedTeam".to_string(),
                name: "SharedTeam".to_string(),
                size: 0,
                sha1: None,
                etag: Some("e-sh".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: sh_d,
                local_ino: sh_i,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "fld-archive".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: "Archive".to_string(),
                name: "Archive".to_string(),
                size: 0,
                sha1: None,
                etag: Some("e-ar".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: ar_d,
                local_ino: ar_i,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "f-shared-doc".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("fld-shared".to_string()),
                item_type: ItemType::File,
                rel_path: "SharedTeam/roadmap.pdf".to_string(),
                name: "roadmap.pdf".to_string(),
                size: file_bytes.len() as i64,
                sha1: Some(hex::encode(Sha1::digest(file_bytes))),
                etag: Some("e-doc".to_string()),
                remote_modified_at: None,
                local_mtime_ns: mtime_ns,
                local_dev: fl_d,
                local_ino: fl_i,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now,
                remote_name: None,
            },
        ])
        .unwrap();
    // Synced completely before: only then is a start a comparison with the known state.
    store
        .update_sync_root_last_full_scan(root.id, Utc::now())
        .unwrap();
    drop(store);

    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "next_stream_position": "10",
            "entries": []
        })))
        .mount(&server)
        .await;

    let doc_sha1 = hex::encode(Sha1::digest(file_bytes));
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-shared/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [{
                "id": "f-shared-doc",
                "type": "file",
                "name": "roadmap.pdf",
                "size": file_bytes.len(),
                "sha1": doc_sha1,
                "etag": "e-doc",
                "item_status": "active",
                "parent": { "id": "fld-shared", "type": "folder" }
            }],
            "total_count": 1
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-shared-doc"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "f-shared-doc",
            "type": "file",
            "name": "roadmap.pdf",
            "size": file_bytes.len(),
            "sha1": hex::encode(Sha1::digest(file_bytes)),
            "etag": "e-doc",
            "item_status": "active",
            "parent": { "id": "fld-shared", "type": "folder" }
        })))
        .mount(&server)
        .await;

    let archive_list_calls = Arc::new(AtomicUsize::new(0));
    let archive_list_calls_srv = Arc::clone(&archive_list_calls);
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-archive/items"))
        .respond_with(move |_: &wiremock::Request| {
            archive_list_calls_srv.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(200).set_body_json(json!({
                "entries": [],
                "total_count": 0
            }))
        })
        .mount(&server)
        .await;

    let put_move_calls = Arc::new(AtomicUsize::new(0));
    let put_move_calls_srv = Arc::clone(&put_move_calls);
    Mock::given(method("PUT"))
        .and(path("/2.0/files/f-shared-doc"))
        .respond_with(move |_: &wiremock::Request| {
            put_move_calls_srv.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(403).set_body_json(json!({
                "type": "error",
                "status": 403,
                "code": "access_denied_insufficient_permissions",
                "message": "Collaborators cannot move items out of this shared folder"
            }))
        })
        .expect(1)
        .mount(&server)
        .await;

    let notifier = RecordingNotifier::default();
    let env = make_test_env(paths.clone(), real_home, "machine-403-move");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = true;
    cfg.notifier_override = Some(Arc::new(notifier.clone()));
    cfg.settle_debounce = Duration::from_millis(120);
    cfg.low_freq_check_interval = Duration::from_secs(3600);
    cfg.event_poll_fallback_interval = Duration::from_secs(3600);
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.reconcile_policy = make_test_policy();

    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();
    tokio::time::sleep(Duration::from_millis(80)).await;

    // User moves collaborated file `SharedTeam/roadmap.pdf` -> `Archive/roadmap.pdf`.
    fs::rename(
        shared_dir.join("roadmap.pdf"),
        archive_dir.join("roadmap.pdf"),
    )
    .unwrap();

    // Wait for rollback + desktop notification + IPC `move_rejections` notice.
    let mut rejection_activity_id = None;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(80)).await;
        if let Ok(IpcResponse::Ok(IpcPayload::Status(st))) =
            IpcClient::send(&sock, &IpcRequest::Status).await
        {
            if let Some(first) = st.move_rejections.first() {
                rejection_activity_id = Some(first.activity_id);
                assert_eq!(first.from_rel_path, "SharedTeam/roadmap.pdf");
                assert_eq!(first.to_rel_path, "Archive/roadmap.pdf");
                assert_eq!(first.item_type, "file");
                break;
            }
        }
    }
    let activity_id = rejection_activity_id.expect("move_rejections must surface on DaemonStatus");
    assert!(
        shared_dir.join("roadmap.pdf").exists(),
        "403 move must roll back shared file to SharedTeam/roadmap.pdf"
    );
    assert!(!archive_dir.join("roadmap.pdf").exists());

    let notes = notifier.snapshot();
    assert!(
        notes
            .iter()
            .any(|(title, body, _)| title.contains("Shared") && body.contains("roadmap.pdf")),
        "daemon must emit an immediate desktop notification explaining the 403 rollback; got {notes:?}"
    );

    // Wait across 2x settle debounce to verify pre-write suppression prevented any self-echo rescan!
    let calls_after_rollback = archive_list_calls.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(320)).await;
    assert_eq!(
        archive_list_calls.load(Ordering::SeqCst),
        calls_after_rollback,
        "403 local rollback must trigger ZERO follow-up inotify self-echo rescans"
    );
    assert_eq!(put_move_calls.load(Ordering::SeqCst), 1);

    // Now exercise 1-click `CopyRejectedMoveTarget` over IPC -> creates `Archive/roadmap.pdf` locally
    //, uploads it to Box as a separate owned copy, and auto-dismisses the notice!
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "entries": [{
                "id": "f-personal-copy",
                "type": "file",
                "name": "roadmap.pdf",
                "size": file_bytes.len(),
                "sha1": hex::encode(Sha1::digest(file_bytes)),
                "etag": "e-copy-1",
                "parent": { "id": "fld-archive", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let copy_resp = IpcClient::send(&sock, &IpcRequest::CopyRejectedMoveTarget { activity_id })
        .await
        .unwrap();
    match copy_resp {
        IpcResponse::Ok(IpcPayload::Ack { status, .. }) => {
            assert!(
                status.move_rejections.is_empty(),
                "CopyRejectedMoveTarget must dismiss the handled notice"
            );
        }
        other => panic!("expected Ack from CopyRejectedMoveTarget, got {other:?}"),
    }
    assert_eq!(
        fs::read(shared_dir.join("roadmap.pdf")).unwrap(),
        file_bytes
    );
    assert_eq!(
        fs::read(archive_dir.join("roadmap.pdf")).unwrap(),
        file_bytes
    );

    // Wait for the enqueued scoped upload of `Archive/roadmap.pdf` (`f-personal-copy`) to complete.
    let copy_check_store = StateStore::open_in_app_paths(&paths).unwrap();
    let mut uploaded_copy = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if let Some(item) = copy_check_store
            .get_tracked_item_by_box_id("f-personal-copy")
            .unwrap()
        {
            assert_eq!(item.rel_path, "Archive/roadmap.pdf");
            uploaded_copy = true;
            break;
        }
    }
    assert!(
        uploaded_copy,
        "CopyRejectedMoveTarget must upload the personal copy to the target Box folder"
    );

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test]
async fn test_self_update_ipc_rejects_tampered_checksum_and_atomically_swaps_verified_appimage() {
    use openboxsync_core::updater::{sha256_hex, TargetArch, UpdaterConfig};

    fn synthetic_appimage_bytes(arch: TargetArch, payload_tag: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 128];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[8..11].copy_from_slice(b"AI\x02"); // AppImage Type 2 magic
        buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        buf[18..20].copy_from_slice(&arch.elf_e_machine().to_le_bytes());
        buf.extend_from_slice(payload_tag);
        buf
    }

    let arch = TargetArch::current().unwrap();
    let asset_name = arch.expected_asset_name();
    let old_bytes = synthetic_appimage_bytes(arch, b"old-v0.4.4-binary");
    let new_bytes = synthetic_appimage_bytes(arch, b"new-v0.5.0-verified-binary");
    let valid_sha256 = sha256_hex(&new_bytes);

    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let installed_appimage = tmp.path().join(asset_name);
    fs::write(&installed_appimage, &old_bytes).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&installed_appimage, fs::Permissions::from_mode(0o755)).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-self-update").unwrap();
    drop(store);

    // Phase A: Tampered payload (`SHA256SUMS.txt` does NOT match served binary) -> MUST fail,
    // delete temp file, and leave installed `.AppImage` byte-for-byte identical!
    let base_uri = server.uri();
    Mock::given(method("GET"))
        .and(path("/repos/OpenBoxSync/releases/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "tag_name": "v0.5.0",
            "html_url": format!("{base_uri}/releases/tag/v0.5.0"),
            "body": "- O(1) folder moves\n- Verified self-updater",
            "draft": false,
            "prerelease": false,
            "published_at": "2026-12-03T15:00:00Z",
            "assets": [
                {
                    "name": asset_name,
                    "browser_download_url": format!("{base_uri}/download/{asset_name}"),
                    "size": new_bytes.len()
                },
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": format!("{base_uri}/download/SHA256SUMS.txt"),
                    "size": 96
                }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/download/SHA256SUMS.txt"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(format!("{valid_sha256}  {asset_name}\n")),
        )
        .mount(&server)
        .await;
    let mut tampered = new_bytes.clone();
    *tampered.last_mut().unwrap() ^= 0xFF;
    Mock::given(method("GET"))
        .and(path(format!("/download/{asset_name}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(tampered))
        .mount(&server)
        .await;

    let env = make_test_env(paths.clone(), real_home, "machine-self-update");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.low_freq_check_interval = Duration::from_secs(3600);
    cfg.event_poll_fallback_interval = Duration::from_secs(3600);
    cfg.current_version_override = Some("0.4.4".to_string());
    cfg.appimage_path_override = Some(installed_appimage.clone());
    cfg.spawn_relaunch_after_shutdown = false;
    cfg.updater_config = UpdaterConfig {
        release_api_url: format!("{base_uri}/repos/OpenBoxSync/releases/latest"),
        check_interval: Duration::from_secs(48 * 3600),
        request_timeout: Duration::from_secs(10),
        download_timeout: Duration::from_secs(10),
        arch: Some(arch),
        require_appimage_magic: true,
        run_smoke_check_before_swap: false,
    };

    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();

    let check_resp = IpcClient::send(
        &sock,
        &IpcRequest::CheckForUpdates {
            ignore_skipped: true,
        },
    )
    .await
    .unwrap();
    match check_resp {
        IpcResponse::Ok(IpcPayload::UpdateStatus(dto)) => {
            assert!(dto.update_available);
            assert!(dto.can_self_update_in_place);
            assert_eq!(dto.available_release.unwrap().version, "0.5.0");
        }
        other => panic!("expected UpdateStatus, got {other:?}"),
    }

    let tampered_resp = IpcClient::send(
        &sock,
        &IpcRequest::ApplySelfUpdate {
            relaunch_ui: true,
            appimage_path: None,
        },
    )
    .await
    .unwrap();
    match tampered_resp {
        IpcResponse::Error { code, message } => {
            assert_eq!(code, "update_failed");
            assert!(
                message.contains("SHA-256") || message.contains("mismatch"),
                "expected SHA-256 mismatch error, got: {message}"
            );
        }
        other => panic!("tampered AppImage MUST be rejected, got {other:?}"),
    }
    assert_eq!(
        fs::read(&installed_appimage).unwrap(),
        old_bytes,
        "installed AppImage must remain byte-for-byte untouched on checksum mismatch"
    );
    assert!(daemon.pending_self_update_relaunch().is_none());
    let leftover_temps: Vec<_> = fs::read_dir(tmp.path())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains("upgrade-"))
        .collect();
    assert!(
        leftover_temps.is_empty(),
        "temporary download file must be unlinked on checksum failure"
    );

    // Phase B: Serve authentic payload matching `SHA256SUMS.txt` -> atomically swaps `.AppImage`,
    // preserves `0755`, records `pending_self_update_relaunch`, and triggers clean daemon shutdown!
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/repos/OpenBoxSync/releases/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "tag_name": "v0.5.0",
            "html_url": format!("{base_uri}/releases/tag/v0.5.0"),
            "body": "- O(1) folder moves\n- Verified self-updater",
            "draft": false,
            "prerelease": false,
            "published_at": "2026-12-03T15:00:00Z",
            "assets": [
                {
                    "name": asset_name,
                    "browser_download_url": format!("{base_uri}/download/{asset_name}"),
                    "size": new_bytes.len()
                },
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": format!("{base_uri}/download/SHA256SUMS.txt"),
                    "size": 96
                }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/download/SHA256SUMS.txt"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(format!("{valid_sha256}  {asset_name}\n")),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/download/{asset_name}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(new_bytes.clone()))
        .mount(&server)
        .await;

    let ok_resp = IpcClient::send(
        &sock,
        &IpcRequest::ApplySelfUpdate {
            relaunch_ui: true,
            appimage_path: None,
        },
    )
    .await
    .unwrap();
    match ok_resp {
        IpcResponse::Ok(IpcPayload::SelfUpdateApplied {
            old_version,
            new_version,
            restarting_daemon,
            ..
        }) => {
            assert_eq!(old_version, "0.4.4");
            assert_eq!(new_version, "0.5.0");
            assert!(restarting_daemon);
        }
        other => panic!("expected SelfUpdateApplied, got {other:?}"),
    }

    assert_eq!(fs::read(&installed_appimage).unwrap(), new_bytes);
    #[cfg(unix)]
    {
        let mode = fs::metadata(&installed_appimage)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);
    }
    assert_eq!(
        daemon.pending_self_update_relaunch(),
        Some((installed_appimage.clone(), true))
    );

    // `ApplySelfUpdate` schedules clean daemon shutdown automatically; `wait()` completes cleanly!
    tokio::time::timeout(Duration::from_secs(5), daemon.wait())
        .await
        .expect("daemon must shut down cleanly after self-update");
    assert!(
        !sock.exists(),
        "run.sock must be unlinked cleanly before relaunching upgraded AppImage"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_manual_sync_now_syncs_low_freq_clone_and_early_shutdown_signal_cleans_up() {
    let server = MockServer::start().await;
    let payload = b"low-freq-local-note";
    let payload_sha1 = {
        use sha1::{Digest, Sha1};
        let mut h = Sha1::new();
        h.update(payload);
        hex::encode(h.finalize())
    };

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "folder",
            "id": "0",
            "name": "All Files",
            "etag": "1"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 0,
            "entries": []
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "next_stream_position": "500",
            "entries": []
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "entries": [{
                "type": "file",
                "id": "f-lf-1",
                "name": "note.txt",
                "etag": "1",
                "size": payload.len(),
                "sha1": payload_sha1,
                "parent": { "type": "folder", "id": "0", "name": "All Files" },
                "content_modified_at": "2026-12-04T12:00:00Z"
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let lf_dir = tmp.path().join("LowFreqArchive");
    fs::create_dir_all(&lf_dir).unwrap();
    fs::write(lf_dir.join("note.txt"), payload).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("m-lf-sync").unwrap();
    store.set_event_stream_position("500").unwrap();
    let mounts = MountTable::from_mount_points(["/"]);
    let lf_root = initialize_sync_root(
        &store,
        &mounts,
        "0",
        "LowFreqArchive",
        SyncMode::LowFreqClone,
        &lf_dir,
        None,
    )
    .unwrap();
    drop(store);

    let env = make_test_env(paths.clone(), real_home.clone(), "m-lf-sync");
    let mut cfg = DaemonConfig::new(paths.clone(), env.clone());
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.spawn_ui_on_startup = false;
    cfg.low_freq_check_interval = Duration::from_secs(3600);
    cfg.event_poll_fallback_interval = Duration::from_secs(3600);
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(DummyAuth));

    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();

    // Manual `SyncNow` must sync `LowFreqClone` roots rather than skipping them!
    let sync_resp = IpcClient::send(&sock, &IpcRequest::SyncNow { root_id: None })
        .await
        .unwrap();
    assert!(matches!(sync_resp, IpcResponse::Ok(IpcPayload::Ack { .. })));

    let _ = IpcClient::send(&sock, &IpcRequest::Quit).await;
    daemon.wait().await;

    let verify_store = StateStore::open_in_app_paths(&paths).unwrap();
    assert!(
        verify_store
            .get_tracked_item_by_rel_path(lf_root.id, "note.txt")
            .unwrap()
            .is_some(),
        "manual SyncNow must upload local files in LowFreqClone root"
    );
    drop(verify_store);

    // Also verify early external shutdown signal before/during `start_daemon` exits cleanly,
    // records `clean_shutdown`, and removes `run.sock`!
    let (ext_tx, ext_rx) = tokio::sync::watch::channel(true);
    let _ = ext_tx;
    let mut early_cfg = DaemonConfig::new(paths.clone(), env);
    early_cfg.enable_tray = false;
    early_cfg.enable_notifications = false;
    early_cfg.spawn_ui_on_startup = false;
    early_cfg.auth_override = Some(Arc::new(DummyAuth));
    early_cfg.external_shutdown_rx = Some(ext_rx);

    let early_handle = start_daemon(early_cfg).await.unwrap();
    let early_sock = early_handle.socket_path.clone();
    tokio::time::timeout(Duration::from_secs(5), early_handle.wait())
        .await
        .expect("early external shutdown signal must exit start_daemon + wait() promptly");
    assert!(!early_sock.exists(), "early shutdown must remove run.sock");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_online_only_list_unsynced_folders_and_read_only_ipc_and_trailing_space_badge() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/box-online-root/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 2,
            "entries": [
                {
                    "type": "file",
                    "id": "f-onl-1",
                    "name": "doc.pdf",
                    "etag": "1",
                    "size": 100,
                    "parent": { "type": "folder", "id": "box-online-root" }
                },
                {
                    "type": "folder",
                    "id": "fld-skipped-1",
                    "name": "SkippedCloudFolder",
                    "etag": "2",
                    "parent": { "type": "folder", "id": "box-online-root" }
                }
            ]
        })))
        .mount(&server)
        .await;
    // Keep background startup sync on `disk_root` and `/2.0/events` completely clean so
    // `disk_root` never fails with unmocked 404s and flips `"report trailing .txt "` to `Error`
    // before the badge query runs on slower CI runners.
    Mock::given(method("GET"))
        .and(path("/2.0/folders/box-disk-root/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 1,
            "entries": [
                {
                    "type": "file",
                    "id": "f-spaced-1",
                    "name": "report trailing .txt ",
                    "etag": "1",
                    "size": 2,
                    "parent": { "type": "folder", "id": "box-disk-root" }
                }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "chunk_size": 0,
            "next_stream_position": "1",
            "entries": []
        })))
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let online_dir = tmp.path().join("OnlineCloud");
    fs::create_dir_all(&online_dir).unwrap();
    let disk_dir = tmp.path().join("LocalDisk");
    fs::create_dir_all(&disk_dir).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("m-online-unsynced").unwrap();
    let mounts = MountTable::from_mount_points(["/"]);
    let online_root = initialize_sync_root(
        &store,
        &mounts,
        "box-online-root",
        "OnlineCloud",
        SyncMode::OnlineOnly,
        &online_dir,
        None,
    )
    .unwrap();
    store
        .add_exclusion_rule(
            online_root.id,
            openboxsync_core::db::ExclusionRuleType::RelPath,
            "SkippedCloudFolder",
        )
        .unwrap();

    let disk_root = initialize_sync_root(
        &store,
        &mounts,
        "box-disk-root",
        "LocalDisk",
        SyncMode::ActiveTwoWay,
        &disk_dir,
        None,
    )
    .unwrap();

    #[cfg(not(windows))]
    {
        let spaced_name = "report trailing .txt ";
        let spaced_file = disk_dir.join(spaced_name);
        fs::write(&spaced_file, b"ok").unwrap();
        let meta = fs::symlink_metadata(&spaced_file).unwrap();
        let now_s = openboxsync_core::db::format_utc(Utc::now());
        store
            .upsert_tracked_item(&openboxsync_core::db::TrackedItem {
                box_id: "f-spaced-1".to_string(),
                sync_root_id: disk_root.id,
                parent_box_id: Some("box-disk-root".to_string()),
                item_type: openboxsync_core::db::ItemType::File,
                rel_path: spaced_name.to_string(),
                name: spaced_name.to_string(),
                size: 2,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: openboxsync_core::transfers::metadata_mtime_ns(&meta),
                local_dev: None,
                local_ino: None,
                sync_state: openboxsync_core::db::SyncState::Synced,
                last_synced_at: Some(now_s.clone()),
                updated_at: now_s,
                remote_name: None,
            })
            .unwrap();
    }
    #[cfg(windows)]
    let _ = disk_root;
    drop(store);

    let env = make_test_env(paths.clone(), real_home, "m-online-unsynced");
    let mut cfg = DaemonConfig::new(paths, env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.spawn_ui_on_startup = false;
    cfg.low_freq_check_interval = Duration::from_secs(3600);
    cfg.event_poll_fallback_interval = Duration::from_secs(3600);
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(DummyAuth));

    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();

    // 1. Passing a file path inside an `OnlineOnly` root steps up to the parent folder purely via
    //    Box/FUSE metadata (zero VFS `symlink_metadata` calls on the FUSE mountpoint).
    let resp = IpcClient::send(
        &sock,
        &IpcRequest::ListUnsyncedRemoteFolders {
            path: online_dir.join("doc.pdf").to_string_lossy().into_owned(),
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::UnsyncedRemoteFolders(dto)) = resp else {
        panic!("expected UnsyncedRemoteFolders, got {resp:?}");
    };
    assert_eq!(dto.sync_root_id, online_root.id);
    assert_eq!(dto.box_folder_id, "box-online-root");
    assert_eq!(dto.unsynced_folders.len(), 1);
    assert_eq!(dto.unsynced_folders[0].name, "SkippedCloudFolder");

    // 2. Read-only cancel-safe IPC endpoints respond cleanly.
    for req in [
        IpcRequest::GetTransferSettings,
        IpcRequest::GetShareSettings,
        IpcRequest::GetAlertEmailStatus,
        IpcRequest::ListAlertIncidents {
            include_resolved: true,
            limit: 50,
        },
        IpcRequest::GetBackupReport,
        IpcRequest::ExportConfigSnapshot,
        IpcRequest::QueryActivityHistory {
            filter: openboxsync_core::ipc::ActivityHistoryFilter::All,
            search: None,
            limit: 10,
        },
    ] {
        let r = IpcClient::send(&sock, &req).await.unwrap();
        assert!(
            matches!(r, IpcResponse::Ok(_)),
            "expected Ok response for read-only IPC request {req:?}, got {r:?}"
        );
    }

    // 3. On Unix, filenames with trailing spaces keep exact paths in badge queries without trimming.
    #[cfg(not(windows))]
    {
        let spaced_path = disk_dir
            .join("report trailing .txt ")
            .to_string_lossy()
            .into_owned();
        let badge_resp = IpcClient::send(
            &sock,
            &IpcRequest::QueryPathBadges {
                paths: vec![spaced_path.clone()],
            },
        )
        .await
        .unwrap();
        let IpcResponse::Ok(IpcPayload::PathBadges(entries)) = badge_resp else {
            panic!("expected PathBadges, got {badge_resp:?}");
        };
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, spaced_path);
        assert_eq!(
            entries[0].status,
            openboxsync_core::ipc::PathBadgeStatus::Offline
        );
    }

    let _ = IpcClient::send(&sock, &IpcRequest::Quit).await;
    daemon.wait().await;
}
