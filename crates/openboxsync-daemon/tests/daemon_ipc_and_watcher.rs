use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, NaiveDate, Utc};
use openboxsync_core::auth::{AuthError, AuthProvider};
use openboxsync_core::db::{StateStore, SyncMode};
use openboxsync_core::ipc::{DaemonPhase, IpcClient, IpcPayload, IpcRequest, IpcResponse};
use openboxsync_core::paths::{AppPaths, RealUserHome};
use openboxsync_core::reconciler::ReconcilePolicy;
use openboxsync_core::startup::{
    initialize_sync_root, MountTable, RecoveryIssue, StartupEnvironment, DEFAULT_STALE_BOXPART_AGE,
};
use openboxsync_daemon::daemon::{start_daemon, DaemonConfig, DaemonError};
use openboxsync_daemon::ipc_server::IpcServerError;
use openboxsync_daemon::notifications::{NotificationUrgency, Notifier};
use serde_json::json;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tempfile::TempDir;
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

#[derive(Clone, Default)]
struct RecordingNotifier {
    events: Arc<Mutex<Vec<(String, String, NotificationUrgency)>>>,
}

impl RecordingNotifier {
    fn snapshot(&self) -> Vec<(String, String, NotificationUrgency)> {
        self.events.lock().unwrap().clone()
    }
}

#[async_trait]
impl Notifier for RecordingNotifier {
    async fn notify(&self, title: &str, body: &str, urgency: NotificationUrgency) {
        self.events
            .lock()
            .unwrap()
            .push((title.to_string(), body.to_string(), urgency));
    }
}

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
    assert!(sock.exists());

    let mode = fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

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
        if sock.exists() && openboxsync_core::ipc::is_socket_alive(&sock).await {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "boxsync daemon did not open run.sock in time");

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
            })
            .unwrap();
    }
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

    assert_eq!(status.rejected_uploads_count, 3);
    assert_eq!(status.warnings.len(), 3);
    assert!(status
        .warnings
        .iter()
        .any(|w| w.contains("[413 File Size Limit]") && w.contains("movie.mp4")));
    assert!(status
        .warnings
        .iter()
        .any(|w| w.contains("[507 Quota Full]")));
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
