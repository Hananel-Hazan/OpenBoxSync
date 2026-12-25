use async_trait::async_trait;
use chrono::{NaiveDate, Utc};
use openboxsync_core::auth::{AuthError, AuthProvider};
use openboxsync_core::db::{format_utc, ItemType, StateStore, SyncMode, SyncState, TrackedItem};
use openboxsync_core::ipc::{
    ConflictResolutionDto, DaemonPhase, DeselectDirtyPolicyDto, IpcClient, IpcPayload, IpcRequest,
    IpcResponse, RecoveryAction,
};
use openboxsync_core::paths::{AppPaths, RealUserHome};
use openboxsync_core::reconciler::ReconcilePolicy;
use openboxsync_core::startup::{
    initialize_sync_root, read_root_marker, MountTable, RecoveryIssue, StartupEnvironment,
    DEFAULT_STALE_BOXPART_AGE, ROOT_MARKER_FILENAME,
};
use openboxsync_core::transfers::hash_file_parts_streaming;
use openboxsync_daemon::daemon::{start_daemon, DaemonConfig};
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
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
async fn test_lazy_folder_listing_never_stores_unselected_items_in_sqlite() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [
                { "id": "101", "type": "folder", "name": "Research" },
                { "id": "102", "type": "folder", "name": "Archive8GB" },
                { "id": "201", "type": "file", "name": "readme.md", "size": 512 }
            ],
            "next_marker": null,
            "total_count": 3
        })))
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("BoxSync.AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-1").unwrap();
    drop(store);

    let env = make_test_env(paths.clone(), real_home, "machine-1");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.reconcile_policy = make_test_policy();

    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();

    let resp = IpcClient::send(
        &sock,
        &IpcRequest::ListBoxFolder {
            folder_id: "0".to_string(),
            marker: None,
            limit: 100,
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::FolderListing(listing)) = resp else {
        panic!("expected FolderListing, got {resp:?}");
    };
    assert_eq!(listing.entries.len(), 3);
    assert!(listing.entries.iter().all(|e| e.selected_root_id.is_none()));

    // Invariant: unselected remote items must NEVER be stored in SQLite
    let verify_store = StateStore::open_in_app_paths(&paths).unwrap();
    assert_eq!(verify_store.count_tracked_items().unwrap(), 0);
    assert!(verify_store.list_sync_roots().unwrap().is_empty());

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test]
async fn test_setup_upsert_move_and_strict_deselect_with_dirty_guard() {
    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("BoxSync.AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let env = make_test_env(paths.clone(), real_home.clone(), "machine-setup");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(DummyAuth));

    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();

    // 1. SystemInfo returns real user home and isolated state root
    let sys_resp = IpcClient::send(&sock, &IpcRequest::SystemInfo)
        .await
        .unwrap();
    let IpcResponse::Ok(IpcPayload::SystemInfo(sys)) = sys_resp else {
        panic!("expected SystemInfo");
    };
    assert_eq!(sys.real_user_home, real_home.path().display().to_string());
    assert_eq!(
        sys.default_sync_root,
        real_home.default_sync_root().display().to_string()
    );

    // 2. Reject placing sync folder inside .AppImage.home
    let bad_setup = IpcClient::send(
        &sock,
        &IpcRequest::CompleteSetup {
            default_root_path: paths.root().join("Box").display().to_string(),
            enable_autostart: false,
            enable_desktop_shortcut: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(bad_setup, IpcResponse::Error { ref code, .. } if code == "invalid_path"));

    // 3. Complete setup into real user's ~/Box without touching autostart or desktop shortcut
    let good_box = real_home.default_sync_root();
    let ok_setup = IpcClient::send(
        &sock,
        &IpcRequest::CompleteSetup {
            default_root_path: good_box.display().to_string(),
            enable_autostart: false,
            enable_desktop_shortcut: false,
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::Ack { status, .. }) = ok_setup else {
        panic!("expected Ack, got {ok_setup:?}");
    };
    assert_eq!(status.phase, DaemonPhase::Idle);
    assert!(!real_home.autostart_desktop_path().exists());
    assert!(!real_home.application_desktop_path().exists());

    // Toggle opt-in desktop shortcut via IPC and verify lifecycle inside real_home
    let enable_shortcut = IpcClient::send(&sock, &IpcRequest::SetDesktopShortcut { enabled: true })
        .await
        .unwrap();
    let IpcResponse::Ok(IpcPayload::Ack {
        status: st_sc_on, ..
    }) = enable_shortcut
    else {
        panic!("expected Ack on SetDesktopShortcut(true)");
    };
    assert!(st_sc_on.desktop_shortcut_enabled);
    assert!(real_home.application_desktop_path().is_file());

    let disable_shortcut =
        IpcClient::send(&sock, &IpcRequest::SetDesktopShortcut { enabled: false })
            .await
            .unwrap();
    let IpcResponse::Ok(IpcPayload::Ack {
        status: st_sc_off, ..
    }) = disable_shortcut
    else {
        panic!("expected Ack on SetDesktopShortcut(false)");
    };
    assert!(!st_sc_off.desktop_shortcut_enabled);
    assert!(!real_home.application_desktop_path().exists());

    // 4. Select ActiveTwoWay & LowFreqClone roots; only ActiveTwoWay is inotify-watched
    let active_dir = good_box.join("Work");
    let clone_dir = good_box.join("BigData");
    let r_active = IpcClient::send(
        &sock,
        &IpcRequest::UpsertSyncRoot {
            box_folder_id: "501".to_string(),
            name: "Work".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: active_dir.display().to_string(),
            local_override_path: None,
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::RootUpdated {
        root: work_summary,
        status: st1,
    }) = r_active
    else {
        panic!("expected RootUpdated");
    };
    assert!(work_summary.watched_by_inotify);
    assert_eq!(st1.watched_roots_count, 1);

    let r_clone = IpcClient::send(
        &sock,
        &IpcRequest::UpsertSyncRoot {
            box_folder_id: "502".to_string(),
            name: "BigData".to_string(),
            sync_mode: SyncMode::LowFreqClone,
            local_path: clone_dir.display().to_string(),
            local_override_path: None,
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::RootUpdated {
        root: clone_summary,
        status: st2,
    }) = r_clone
    else {
        panic!("expected RootUpdated");
    };
    assert!(!clone_summary.watched_by_inotify);
    assert_eq!(st2.watched_roots_count, 1);

    // 5. Move LowFreqClone root to secondary drive path
    fs::write(clone_dir.join("dataset.bin"), b"unsynced-bytes").unwrap();
    let moved_dir = tmp.path().join("SecondaryDrive/BigData");
    let mv_resp = IpcClient::send(
        &sock,
        &IpcRequest::MoveSyncRoot {
            root_id: clone_summary.id,
            new_path: moved_dir.display().to_string(),
            as_override: true,
            move_existing_files: true,
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::RootUpdated {
        root: moved_summary,
        ..
    }) = mv_resp
    else {
        panic!("expected RootUpdated on move, got {mv_resp:?}");
    };
    assert_eq!(
        moved_summary.effective_path,
        moved_dir.display().to_string()
    );
    assert!(moved_dir.join("dataset.bin").exists());
    assert!(moved_dir.join(ROOT_MARKER_FILENAME).exists());

    // 6. Strict deselect blocks when dirty file exists, then deletes local files on DiscardLocalEdits
    let blocked = IpcClient::send(
        &sock,
        &IpcRequest::DeselectSyncRoot {
            root_id: clone_summary.id,
            dirty_policy: DeselectDirtyPolicyDto::AbortIfDirty,
            delete_local_files: true,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        blocked,
        IpcResponse::Ok(IpcPayload::DirtyFilesBlocked { ref dirty_paths, .. })
        if dirty_paths.iter().any(|p| p == "dataset.bin")
    ));
    assert!(moved_dir.exists());

    let discarded = IpcClient::send(
        &sock,
        &IpcRequest::DeselectSyncRoot {
            root_id: clone_summary.id,
            dirty_policy: DeselectDirtyPolicyDto::DiscardLocalEdits,
            delete_local_files: true,
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::Ack { status: st3, .. }) = discarded else {
        panic!("expected Ack, got {discarded:?}");
    };
    assert!(!moved_dir.exists());
    assert_eq!(st3.roots.len(), 1);

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test]
async fn test_resolve_large_conflict_and_recovery_actions_over_ipc() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("BoxSync.AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    // Simulate copied .AppImage.home from a different machine
    store.set_machine_id("old-machine-id").unwrap();

    let mounts = MountTable::from_mount_points(["/"]);
    let sync_dir = real_home.default_sync_root();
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

    // Remove root marker to trigger a second recovery issue
    fs::remove_file(sync_dir.join(ROOT_MARKER_FILENAME)).unwrap();

    // Seed a large conflict item
    let local_file = sync_dir.join("huge_model.bin");
    let local_bytes = b"resolved-local-payload";
    fs::write(&local_file, local_bytes).unwrap();
    store
        .upsert_tracked_item(&TrackedItem {
            box_id: "f-huge".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::File,
            rel_path: "huge_model.bin".to_string(),
            name: "huge_model.bin".to_string(),
            size: local_bytes.len() as i64,
            sha1: None,
            etag: Some("e1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::ConflictPendingUser,
            last_synced_at: None,
            updated_at: format_utc(Utc::now()),
            remote_name: None,
        })
        .unwrap();
    drop(store);

    let env = make_test_env(paths.clone(), real_home, "new-machine-id");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.reconcile_policy = make_test_policy();

    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();

    let st0_resp = IpcClient::send(&sock, &IpcRequest::Status).await.unwrap();
    let IpcResponse::Ok(IpcPayload::Status(st0)) = st0_resp else {
        panic!("expected Status");
    };
    assert_eq!(st0.phase, DaemonPhase::PausedNeedsRecovery);
    assert_eq!(st0.recovery_issues.len(), 2);
    assert_eq!(st0.pending_conflicts, 1);

    // 1. Accept new machine ID -> 1 recovery issue remains
    let r1 = IpcClient::send(
        &sock,
        &IpcRequest::ApplyRecovery {
            action: RecoveryAction::AcceptNewMachineId,
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::Ack { status: st1, .. }) = r1 else {
        panic!("expected Ack, got {r1:?}");
    };
    assert_eq!(st1.phase, DaemonPhase::PausedNeedsRecovery);
    assert_eq!(st1.recovery_issues.len(), 1);
    assert!(matches!(
        st1.recovery_issues[0],
        RecoveryIssue::RootMarkerMissing { .. }
    ));

    // 2. Recreate root marker -> all recovery checks pass and syncing resumes
    let r2 = IpcClient::send(
        &sock,
        &IpcRequest::ApplyRecovery {
            action: RecoveryAction::RecreateRootMarker { root_id: root.id },
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::Ack { status: st2, .. }) = r2 else {
        panic!("expected Ack, got {r2:?}");
    };
    assert_eq!(st2.phase, DaemonPhase::Idle);
    assert!(!st2.paused);
    assert!(st2.recovery_issues.is_empty());
    assert_eq!(
        read_root_marker(&sync_dir).unwrap().uuid,
        root.root_marker_uuid
    );

    // 3. Resolve the pending large conflict with KeepLocal
    let local_sha1 = hash_file_parts_streaming(&local_file, 8 * 1024 * 1024, 65536)
        .await
        .unwrap()
        .file_sha1_hex;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-huge"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "f-huge",
            "type": "file",
            "name": "huge_model.bin",
            "size": 100,
            "etag": "e2",
            "parent": { "id": "0", "type": "folder" }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/f-huge/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "entries": [{
                "id": "f-huge",
                "type": "file",
                "name": "huge_model.bin",
                "size": local_bytes.len(),
                "sha1": local_sha1,
                "etag": "e3"
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let res_conflict = IpcClient::send(
        &sock,
        &IpcRequest::ResolveConflict {
            box_id: "f-huge".to_string(),
            choice: ConflictResolutionDto::KeepLocal,
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::Ack { status: st3, .. }) = res_conflict else {
        panic!("expected Ack, got {res_conflict:?}");
    };
    assert_eq!(st3.pending_conflicts, 0);

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test]
async fn test_circuit_breaker_clear_and_ui_smoke_dispatch() {
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("BoxSync.AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-cb").unwrap();

    let mounts = MountTable::from_mount_points(["/"]);
    let sync_dir = real_home.default_sync_root();
    let root = initialize_sync_root(
        &store,
        &mounts,
        "0",
        "Box",
        // Not watched, so nothing but the scan requested below looks for missing files.
        SyncMode::LowFreqClone,
        &sync_dir,
        None,
    )
    .unwrap();

    // Seed 51 tracked files locally missing on disk to trip the >50 circuit breaker
    let now = format_utc(Utc::now());
    let mut items = Vec::new();
    for i in 0..51 {
        items.push(TrackedItem {
            box_id: format!("f-cb-{i}"),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::File,
            rel_path: format!("doc_{i}.txt"),
            name: format!("doc_{i}.txt"),
            size: 5,
            sha1: Some("a".repeat(40)),
            etag: Some("e1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(1000),
            local_dev: Some(1),
            local_ino: Some(i as i64 + 1),
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        });
    }
    store.bulk_upsert_tracked_items(&items).unwrap();
    drop(store);

    let remote_entries: Vec<_> = (0..51)
        .map(|i| {
            json!({
                "id": format!("f-cb-{i}"),
                "type": "file",
                "name": format!("doc_{i}.txt"),
                "size": 5,
                "sha1": "a".repeat(40),
                "etag": "e1"
            })
        })
        .collect();
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": remote_entries
        })))
        .mount(&server)
        .await;

    let env = make_test_env(paths.clone(), real_home, "machine-cb");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.reconcile_policy = make_test_policy();

    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();

    let scan_resp = IpcClient::send(
        &sock,
        &IpcRequest::Scan {
            root_id: Some(root.id),
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::Ack {
        status: tripped, ..
    }) = scan_resp
    else {
        panic!("expected Ack, got {scan_resp:?}");
    };
    assert_eq!(tripped.phase, DaemonPhase::Error);
    assert!(tripped.paused);

    let cleared = IpcClient::send(
        &sock,
        &IpcRequest::ApplyRecovery {
            action: RecoveryAction::ClearCircuitBreakerAndResume,
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::Ack {
        status: resumed, ..
    }) = cleared
    else {
        panic!("expected Ack, got {cleared:?}");
    };
    assert_eq!(resumed.phase, DaemonPhase::Idle);
    assert!(!resumed.paused);
    assert!(resumed.last_error.is_none());

    daemon.shutdown();
    daemon.wait().await;

    // Verify `openboxsync --ui --smoke-check` cleanly dispatches to sibling `openboxsync-ui` when built
    let openboxsync_bin = PathBuf::from(env!("CARGO_BIN_EXE_openboxsync"));
    let ui_sibling = openboxsync_bin.parent().unwrap().join("openboxsync-ui");
    if ui_sibling.is_file() {
        let out = std::process::Command::new(&openboxsync_bin)
            .arg("--home")
            .arg(paths.root())
            .arg("--ui")
            .arg("--recovery")
            .arg("--smoke-check")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "openboxsync --ui --smoke-check failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("openboxsync-ui smoke-check ok"));
        assert!(stdout.contains("Recovery"));
    }
}

#[tokio::test]
async fn test_paused_daemon_blocks_inotify_and_keeps_ipc_responsive() {
    let server = MockServer::start().await;
    let on_box = Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
    let listed = Arc::clone(&on_box);
    Mock::given(method("GET"))
        .and(path("/2.0/folders/900/items"))
        .respond_with(move |_: &wiremock::Request| {
            ResponseTemplate::new(200).set_body_json(json!({ "entries": *listed.lock().unwrap() }))
        })
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(move |_: &wiremock::Request| {
            let file = json!({
                "id": "f-resumed-1",
                "type": "file",
                "name": "queued.txt",
                "size": 11,
                "etag": "e1"
            });
            on_box.lock().unwrap().push(file.clone());
            ResponseTemplate::new(201).set_body_json(json!({ "entries": [file] }))
        })
        .expect(1)
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("BoxSync.AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-pause").unwrap();
    let mounts = MountTable::from_mount_points(["/"]);
    let sync_dir = real_home.default_sync_root();
    let root = initialize_sync_root(
        &store,
        &mounts,
        "900",
        "PauseRoot",
        SyncMode::ActiveTwoWay,
        &sync_dir,
        None,
    )
    .unwrap();
    drop(store);

    let env = make_test_env(paths.clone(), real_home, "machine-pause");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.settle_debounce = Duration::from_millis(80);
    cfg.low_freq_check_interval = Duration::from_secs(3600);
    cfg.event_poll_fallback_interval = Duration::from_secs(3600);
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.reconcile_policy = make_test_policy();

    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();

    let pause_resp = IpcClient::send(&sock, &IpcRequest::Pause).await.unwrap();
    assert!(matches!(
        pause_resp,
        IpcResponse::Ok(IpcPayload::Ack { .. })
    ));
    tokio::time::sleep(Duration::from_millis(50)).await;
    let baseline_reqs = server.received_requests().await.unwrap().len();

    // Write while paused -> watcher fires, but daemon must NOT upload or block sync_lock
    fs::write(sync_dir.join("queued.txt"), b"whilepaused").unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;

    let requests_while_paused = server.received_requests().await.unwrap();
    assert_eq!(
        requests_while_paused.len(),
        baseline_reqs,
        "paused daemon must not hit Box API on inotify trigger"
    );

    // IPC Status & Resume must respond promptly (no sync_lock deadlock!)
    let st_resp = tokio::time::timeout(
        Duration::from_secs(1),
        IpcClient::send(&sock, &IpcRequest::Status),
    )
    .await
    .expect("Status must not deadlock while paused")
    .unwrap();
    assert!(matches!(
        st_resp,
        IpcResponse::Ok(IpcPayload::Status(ref s)) if s.paused
    ));

    let res_resp = tokio::time::timeout(
        Duration::from_secs(1),
        IpcClient::send(&sock, &IpcRequest::Resume),
    )
    .await
    .expect("Resume must not deadlock")
    .unwrap();
    assert!(matches!(res_resp, IpcResponse::Ok(IpcPayload::Ack { .. })));

    let sync_resp = IpcClient::send(
        &sock,
        &IpcRequest::SyncNow {
            root_id: Some(root.id),
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::Ack { status, .. }) = sync_resp else {
        panic!("expected Ack, got {sync_resp:?}");
    };
    assert_eq!(status.roots[0].tracked_items, 1);

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test]
async fn test_reload_auth_deselect_subtree_and_malformed_ipc_requests() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/users/me"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "u1",
            "name": "Alex Researcher",
            "login": "alex@example.edu",
            "enterprise": { "id": "ent1", "name": "Example University" }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "0",
            "name": "All Files",
            "item_collection": { "total_count": 0, "entries": [] }
        })))
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("BoxSync.AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-reload").unwrap();
    let mounts = MountTable::from_mount_points(["/"]);
    let sync_dir = real_home.default_sync_root();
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

    let sub_dir = sync_dir.join("Archive");
    fs::create_dir_all(&sub_dir).unwrap();
    let sub_file = sub_dir.join("report.txt");
    fs::write(&sub_file, b"dirty-report").unwrap();
    drop(store);

    let env = make_test_env(paths.clone(), real_home, "machine-reload");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.reconcile_policy = make_test_policy();

    // Start without auth configured -> ReloadAuth returns auth_missing
    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();

    let missing_auth = IpcClient::send(&sock, &IpcRequest::ReloadAuth)
        .await
        .unwrap();
    assert!(matches!(
        missing_auth,
        IpcResponse::Error { ref code, .. } if code == "auth_missing"
    ));

    // Persist OAuth2 client + valid tokens -> ReloadAuth succeeds and configures engine
    openboxsync_core::auth::oauth2::OAuth2ClientConfig::new("cid", "csec", None)
        .save(&paths.oauth_client_path())
        .unwrap();
    openboxsync_core::auth::oauth2::StoredOAuth2Tokens {
        access_token: "live-tok".to_string(),
        refresh_token: "live-ref".to_string(),
        expires_in: 3600,
        obtained_at: Utc::now().timestamp(),
        token_type: "bearer".to_string(),
    }
    .save(&paths.oauth_tokens_path())
    .unwrap();

    let reloaded = IpcClient::send(&sock, &IpcRequest::ReloadAuth)
        .await
        .unwrap();
    let IpcResponse::Ok(IpcPayload::AuthReloaded {
        user_name,
        enterprise,
        status,
        ..
    }) = reloaded
    else {
        panic!("expected AuthReloaded, got {reloaded:?}");
    };
    assert_eq!(user_name.as_deref(), Some("Alex Researcher"));
    assert_eq!(enterprise.as_deref(), Some("Example University"));
    assert!(status.auth_configured);

    // DeselectSubtree blocks on untracked/dirty Archive/report.txt, then uploads & removes on UploadDirtyThenRemove
    let blocked = IpcClient::send(
        &sock,
        &IpcRequest::DeselectSubtree {
            root_id: root.id,
            rel_path_prefix: "Archive".to_string(),
            dirty_policy: DeselectDirtyPolicyDto::AbortIfDirty,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        blocked,
        IpcResponse::Ok(IpcPayload::DirtyFilesBlocked { ref dirty_paths, .. })
        if dirty_paths == &vec!["Archive/report.txt".to_string()]
    ));

    Mock::given(method("POST"))
        .and(path("/2.0/folders"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": "fld-arch",
            "type": "folder",
            "name": "Archive",
            "etag": "e1"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "entries": [{
                "id": "fil-rep",
                "type": "file",
                "name": "report.txt",
                "size": 12,
                "etag": "e1"
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let uploaded_deselect = IpcClient::send(
        &sock,
        &IpcRequest::DeselectSubtree {
            root_id: root.id,
            rel_path_prefix: "Archive".to_string(),
            dirty_policy: DeselectDirtyPolicyDto::UploadDirtyThenRemove,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        uploaded_deselect,
        IpcResponse::Ok(IpcPayload::Ack { .. })
    ));
    assert!(!sub_dir.exists());

    // Malformed JSON sent directly to IPC endpoint returns structured invalid_json error
    use openboxsync_core::platform::{connect_ipc_stream, split_ipc_client_stream};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let stream = connect_ipc_stream(&sock).await.unwrap();
    let (reader, mut writer) = split_ipc_client_stream(stream);
    writer.write_all(b"{not-valid-json\n").await.unwrap();
    writer.flush().await.unwrap();
    let mut line = String::new();
    BufReader::new(reader).read_line(&mut line).await.unwrap();
    let err_resp: IpcResponse = serde_json::from_str(&line).unwrap();
    assert!(matches!(
        err_resp,
        IpcResponse::Error { ref code, .. } if code == "invalid_json"
    ));

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test]
async fn test_daemon_honors_persisted_custom_cloud_endpoints_on_reload_and_folder_listing() {
    use openboxsync_core::auth::oauth2::{OAuth2ClientConfig, StoredOAuth2Tokens};
    use openboxsync_core::auth::{AuthModeConfig, BoxCloudEndpoints, BoxCloudPreset};

    let custom_cloud = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/users/me"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "u-gov-1",
            "name": "GovCloud User",
            "login": "user@agency.gov",
            "enterprise": { "id": "gov1", "name": "Agency FedRAMP" }
        })))
        .expect(1)
        .mount(&custom_cloud)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "0",
            "name": "All Files",
            "item_collection": { "total_count": 1, "entries": [] }
        })))
        .expect(1)
        .mount(&custom_cloud)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [
                { "id": "777", "type": "folder", "name": "MissionData" }
            ],
            "next_marker": null,
            "total_count": 1
        })))
        .expect(1)
        .mount(&custom_cloud)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("OpenBoxSync.AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    // Start daemon WITHOUT CLI api_base_url override (leaves DEFAULT_BOX_API_BASE_URL)
    let env = make_test_env(paths.clone(), real_home, "machine-gov");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.reconcile_policy = make_test_policy();

    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();

    let endpoints = BoxCloudEndpoints {
        authorize_url: format!("{}/oauth2/authorize", custom_cloud.uri()),
        token_url: format!("{}/oauth2/token", custom_cloud.uri()),
        api_base_url: custom_cloud.uri(),
        upload_base_url: custom_cloud.uri(),
    };
    OAuth2ClientConfig::with_endpoints(
        "gov-cid",
        "gov-csec",
        None,
        BoxCloudPreset::Custom,
        endpoints.clone(),
    )
    .save(&paths.oauth_client_path())
    .unwrap();
    AuthModeConfig::native(BoxCloudPreset::Custom, &endpoints)
        .save(&paths.auth_mode_path())
        .unwrap();
    StoredOAuth2Tokens {
        access_token: "gov-access-tok".to_string(),
        refresh_token: "gov-refresh-tok".to_string(),
        expires_in: 3600,
        obtained_at: Utc::now().timestamp(),
        token_type: "bearer".to_string(),
    }
    .save(&paths.oauth_tokens_path())
    .unwrap();

    let reloaded = IpcClient::send(&sock, &IpcRequest::ReloadAuth)
        .await
        .unwrap();
    let IpcResponse::Ok(IpcPayload::AuthReloaded {
        user_name,
        enterprise,
        status,
        ..
    }) = reloaded
    else {
        panic!("expected AuthReloaded against custom cloud server, got {reloaded:?}");
    };
    assert_eq!(user_name.as_deref(), Some("GovCloud User"));
    assert_eq!(enterprise.as_deref(), Some("Agency FedRAMP"));
    assert!(status.auth_configured);

    let listing_resp = IpcClient::send(
        &sock,
        &IpcRequest::ListBoxFolder {
            folder_id: "0".to_string(),
            marker: None,
            limit: 100,
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::FolderListing(listing)) = listing_resp else {
        panic!("expected FolderListing from custom cloud server, got {listing_resp:?}");
    };
    assert_eq!(listing.entries.len(), 1);
    assert_eq!(listing.entries[0].name, "MissionData");

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test]
async fn test_nested_sync_root_rejected_child_auto_excluded_and_accept_new_machine_refreshes_device_id(
) {
    use openboxsync_core::db::ExclusionRuleType;

    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("OpenBoxSync.AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("old-workstation-id").unwrap();

    let mounts = MountTable::from_mount_points(["/"]);
    let box_root_dir = real_home.default_sync_root();
    let root0 = initialize_sync_root(
        &store,
        &mounts,
        "0",
        "All Files",
        SyncMode::ActiveTwoWay,
        &box_root_dir,
        None,
    )
    .unwrap();
    // Simulate stale `expected_device_id` from the old workstation while `.openboxsync-root` UUID matches:
    store
        .update_sync_root_marker(
            root0.id,
            &root0.root_marker_uuid,
            root0.expected_mount_point.as_deref(),
            Some(987_654_321),
        )
        .unwrap();
    drop(store);

    let env = make_test_env(paths.clone(), real_home.clone(), "new-workstation-id");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.reconcile_policy = make_test_policy();

    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();

    // 1. Daemon boots paused due to machine-id mismatch; accepting new machine ID must ALSO refresh
    //    `expected_device_id` on healthy roots so the daemon transitions straight to Idle (not SyncRootUnmounted)!
    let st_paused = match IpcClient::send(&sock, &IpcRequest::Status).await.unwrap() {
        IpcResponse::Ok(IpcPayload::Status(s)) => s,
        other => panic!("unexpected status: {other:?}"),
    };
    assert_eq!(st_paused.phase, DaemonPhase::PausedNeedsRecovery);

    let accepted = IpcClient::send(
        &sock,
        &IpcRequest::ApplyRecovery {
            action: RecoveryAction::AcceptNewMachineId,
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::Ack {
        status: st_ready, ..
    }) = accepted
    else {
        panic!("expected Ack after AcceptNewMachineId, got {accepted:?}");
    };
    assert!(!st_ready.paused);
    assert!(st_ready.recovery_issues.is_empty());

    // 2. Attempting to map child folder `555` nested inside `~/Box/Datasets` MUST be rejected!
    let nested_resp = IpcClient::send(
        &sock,
        &IpcRequest::UpsertSyncRoot {
            box_folder_id: "555".to_string(),
            name: "Datasets".to_string(),
            sync_mode: SyncMode::LowFreqClone,
            local_path: box_root_dir.join("Datasets").to_string_lossy().into_owned(),
            local_override_path: None,
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(nested_resp, IpcResponse::Error { ref code, .. } if code == "invalid_path"),
        "expected nested sync root rejection, got {nested_resp:?}"
    );

    // 3. Mapping child folder `555` to a separate external path succeeds AND automatically adds
    //    `BoxItemId("555")` exclusion to Root "0" so Root "0" never downloads or collides on `555`!
    let ext_datasets = tmp.path().join("mnt/ExternalSSD/Datasets");
    let mapped_resp = IpcClient::send(
        &sock,
        &IpcRequest::UpsertSyncRoot {
            box_folder_id: "555".to_string(),
            name: "Datasets".to_string(),
            sync_mode: SyncMode::LowFreqClone,
            local_path: box_root_dir.join("Datasets").to_string_lossy().into_owned(),
            local_override_path: Some(ext_datasets.to_string_lossy().into_owned()),
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(mapped_resp, IpcResponse::Ok(IpcPayload::RootUpdated { .. })),
        "expected RootUpdated for external mapping, got {mapped_resp:?}"
    );

    let check_store = StateStore::open_in_app_paths(&paths).unwrap();
    let rules = check_store.list_exclusion_rules(root0.id).unwrap();
    assert!(rules
        .iter()
        .any(|r| r.rule_type == ExclusionRuleType::BoxItemId && r.pattern == "555"));

    daemon.shutdown();
    daemon.wait().await;
}

#[cfg(unix)]
#[tokio::test]
async fn test_ui_launcher_auto_starts_background_daemon_and_reuses_running_instance() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("auto-start.home");
    let fake_appdir = tmp.path().join("fake-appdir");
    let fake_bin_dir = fake_appdir.join("usr/bin");
    fs::create_dir_all(&fake_bin_dir).unwrap();

    let openboxsync_bin = PathBuf::from(env!("CARGO_BIN_EXE_openboxsync"));
    std::os::unix::fs::symlink(&openboxsync_bin, fake_bin_dir.join("openboxsync")).unwrap();

    // Lightweight stand-in for `openboxsync-ui` that echoes its CLI arguments and exits cleanly.
    let fake_ui_path = fake_bin_dir.join("openboxsync-ui");
    fs::write(&fake_ui_path, "#!/bin/sh\necho \"FAKE_UI_ARGS:$*\"\n").unwrap();
    fs::set_permissions(&fake_ui_path, fs::Permissions::from_mode(0o755)).unwrap();

    let sock = home.join("run.sock");

    // 1. `--ui --smoke-check` must NOT auto-start a daemon or create `run.sock`.
    let smoke_out = std::process::Command::new(&openboxsync_bin)
        .env_remove("APPIMAGE")
        .env("APPDIR", &fake_appdir)
        .arg("--home")
        .arg(&home)
        .arg("--ui")
        .arg("--folders")
        .arg("--smoke-check")
        .output()
        .unwrap();
    assert!(smoke_out.status.success());
    let smoke_stdout = String::from_utf8_lossy(&smoke_out.stdout);
    assert!(smoke_stdout.contains("--smoke-check"));
    assert!(!smoke_stdout.contains("--daemon-starting"));
    assert!(!sock.exists());

    // 2. Normal `--ui --folders` when no daemon is running auto-starts the detached daemon,
    //    passes `--daemon-starting` to `openboxsync-ui`, and brings up a live `run.sock`.
    let launch1 = std::process::Command::new(&openboxsync_bin)
        .env_remove("APPIMAGE")
        .env("APPDIR", &fake_appdir)
        .arg("--home")
        .arg(&home)
        .arg("--ui")
        .arg("--folders")
        .arg("--no-tray")
        .arg("--no-notifications")
        .output()
        .unwrap();
    assert!(
        launch1.status.success(),
        "first --ui launch failed: {}",
        String::from_utf8_lossy(&launch1.stderr)
    );
    let stdout1 = String::from_utf8_lossy(&launch1.stdout);
    assert!(
        stdout1.contains("--folders") && stdout1.contains("--daemon-starting"),
        "expected auto-started UI launch to pass --folders and --daemon-starting, got: {stdout1}"
    );

    // Wait briefly (in case the daemon is still finishing initialization) and query live status.
    let mut connected_pid = None;
    for _ in 0..60 {
        if let Ok(IpcResponse::Ok(IpcPayload::Status(st))) =
            IpcClient::send(&sock, &IpcRequest::Status).await
        {
            connected_pid = Some(st.pid);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let daemon_pid = connected_pid.expect("auto-started background daemon did not answer Status");

    // 3. A second `--ui --folders` while the daemon is already alive must NOT respawn it or pass `--daemon-starting`.
    let launch2 = std::process::Command::new(&openboxsync_bin)
        .env_remove("APPIMAGE")
        .env("APPDIR", &fake_appdir)
        .arg("--home")
        .arg(&home)
        .arg("--ui")
        .arg("--folders")
        .arg("--no-tray")
        .arg("--no-notifications")
        .output()
        .unwrap();
    assert!(launch2.status.success());
    let stdout2 = String::from_utf8_lossy(&launch2.stdout);
    assert!(stdout2.contains("--folders"));
    assert!(
        !stdout2.contains("--daemon-starting"),
        "running daemon should be reused without --daemon-starting, got: {stdout2}"
    );

    let status2 = IpcClient::send(&sock, &IpcRequest::Status).await.unwrap();
    let IpcResponse::Ok(IpcPayload::Status(st2)) = status2 else {
        panic!("expected Status from reused daemon, got {status2:?}");
    };
    assert_eq!(st2.pid, daemon_pid);

    // 4. Launching bare `openboxsync` (no `--ui`, simulating double-clicking the AppImage directly)
    //    in a graphical desktop session while the daemon is already active deterministically opens
    //    the UI reusing the running daemon instead of failing with AlreadyRunning.
    let launch_bare = std::process::Command::new(&openboxsync_bin)
        .env_remove("APPIMAGE")
        .env("APPDIR", &fake_appdir)
        .env("DISPLAY", ":99")
        .arg("--home")
        .arg(&home)
        .output()
        .unwrap();
    assert!(
        launch_bare.status.success(),
        "bare launch against active daemon should open UI cleanly: {}",
        String::from_utf8_lossy(&launch_bare.stderr)
    );
    let stdout_bare = String::from_utf8_lossy(&launch_bare.stdout);
    assert!(
        stdout_bare.contains("FAKE_UI_ARGS:") && !stdout_bare.contains("--daemon-starting"),
        "expected bare launch to exec openboxsync-ui reusing live daemon, got: {stdout_bare}"
    );

    // Cleanly shut down the detached daemon and verify socket cleanup + clean shutdown marker.
    let quit_resp = IpcClient::send(&sock, &IpcRequest::Quit).await.unwrap();
    assert!(matches!(quit_resp, IpcResponse::Ok(IpcPayload::Ack { .. })));
    for _ in 0..60 {
        if !sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        !sock.exists(),
        "detached daemon should remove run.sock cleanly on Quit"
    );
    let post_store = StateStore::open_in_app_paths(&AppPaths::from_root(&home)).unwrap();
    let prev_run = post_store.inspect_previous_daemon_run().unwrap();
    assert!(
        !prev_run.unclean_shutdown,
        "graceful Quit must mark daemon_run_state = clean_shutdown"
    );
}
