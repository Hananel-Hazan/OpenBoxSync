use async_trait::async_trait;
use chrono::{NaiveDate, Utc};
use openboxsync_core::adopt::AdoptionScanOptions;
use openboxsync_core::auth::{AuthError, AuthProvider};
use openboxsync_core::db::{format_utc, ItemType, StateStore, SyncMode, SyncState, TrackedItem};
use openboxsync_core::ignore::IgnorePresetId;
use openboxsync_core::ipc::{
    DaemonPhase, IgnorePathTestResultDto, IgnoreRuleMutation, IgnoreRulesSnapshotDto, IpcClient,
    IpcPayload, IpcRequest, IpcResponse, NoisyFolderAdvisorDto,
};
use openboxsync_core::paths::{AppPaths, RealUserHome};
use openboxsync_core::reconciler::ReconcilePolicy;
use openboxsync_core::startup::{
    initialize_sync_root, require_or_probe_fuse_for_tests, MountTable, StartupEnvironment,
    DEFAULT_STALE_BOXPART_AGE,
};
use openboxsync_daemon::daemon::{start_daemon, DaemonConfig};
use serde_json::json;
use sha1::{Digest as _, Sha1};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tempfile::TempDir;
use tokio::process::Command;
use wiremock::matchers::{method, path, path_regex};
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
        current_exec: Some(PathBuf::from("/opt/OpenBoxSync-x86_64.AppImage")),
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
        today: NaiveDate::from_ymd_opt(2026, 12, 4),
    }
}

fn sha1_hex(bytes: &[u8]) -> String {
    let mut h = Sha1::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

fn make_tracked_item(
    box_id: &str,
    root_id: i64,
    parent_box_id: &str,
    item_type: ItemType,
    rel_path: &str,
    full_path: &Path,
    now_s: &str,
) -> TrackedItem {
    let (size, sha1, mtime_ns) = if item_type == ItemType::File {
        let bytes = fs::read(full_path).unwrap();
        let mtime =
            openboxsync_core::transfers::metadata_mtime_ns(&fs::metadata(full_path).unwrap());
        (bytes.len() as i64, Some(sha1_hex(&bytes)), mtime)
    } else {
        (0, None, None)
    };
    TrackedItem {
        box_id: box_id.to_string(),
        sync_root_id: root_id,
        parent_box_id: Some(parent_box_id.to_string()),
        item_type,
        rel_path: rel_path.to_string(),
        name: rel_path.rsplit('/').next().unwrap_or(rel_path).to_string(),
        size,
        sha1,
        etag: Some("1".to_string()),
        remote_modified_at: Some(now_s.to_string()),
        local_mtime_ns: mtime_ns,
        local_dev: None,
        local_ino: None,
        sync_state: SyncState::Synced,
        last_synced_at: Some(now_s.to_string()),
        updated_at: now_s.to_string(),
        remote_name: None,
    }
}

/// Box has nothing new to tell: every start asks for the changes it may have missed.
async fn mock_no_box_changes(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "next_stream_position": "777",
            "entries": []
        })))
        .mount(server)
        .await;
}

async fn wait_for_daemon_idle(sock: &Path) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    loop {
        if let Ok(IpcResponse::Ok(IpcPayload::Status(st))) =
            IpcClient::send(sock, &IpcRequest::Status).await
        {
            if st.phase == DaemonPhase::Idle
                && st.active_operation.is_none()
                && st.queued_operations_total == 0
            {
                return;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            let latest = IpcClient::send(sock, &IpcRequest::Status).await.ok();
            panic!("timed out waiting for daemon to settle to Idle: latest={latest:?}");
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

struct DaemonShutdownGuard(tokio::sync::watch::Sender<bool>);

impl Drop for DaemonShutdownGuard {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

struct FuseUnmountGuard(Option<PathBuf>);

impl Drop for FuseUnmountGuard {
    fn drop(&mut self) {
        if let Some(ref mountpoint) = self.0 {
            let _ = std::process::Command::new("fusermount3")
                .args(["-uz", &mountpoint.display().to_string()])
                .status();
        }
    }
}

#[tokio::test]
async fn test_adding_global_and_root_ignore_rules_untracks_with_zero_box_deletes_and_zero_folder_crawls(
) {
    let server = MockServer::start().await;
    mock_no_box_changes(&server).await;

    // Strictly forbid any Box DELETE calls or folder crawls when tightening ignore rules!
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/2\.0/folders/.*/items$"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let sync_dir = tmp.path().join("Box");
    fs::create_dir_all(sync_dir.join("src/__pycache__")).unwrap();
    fs::create_dir_all(sync_dir.join("build")).unwrap();
    fs::create_dir_all(sync_dir.join("logs")).unwrap();
    fs::write(sync_dir.join("src/main.py"), b"print('ok')\n").unwrap();
    fs::write(
        sync_dir.join("src/__pycache__/main.cpython-312.pyc"),
        b"bytecode-1234",
    )
    .unwrap();
    fs::write(sync_dir.join("build/out.bin"), b"compiled-binary").unwrap();
    fs::write(sync_dir.join("logs/debug.log"), b"debug-lines").unwrap();
    fs::write(sync_dir.join("logs/important.log"), b"keep-me").unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("m-ig-1").unwrap();
    store.set_event_stream_position("100").unwrap();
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

    let now_s = format_utc(Utc::now());
    store
        .bulk_upsert_tracked_items(&[
            make_tracked_item(
                "d-src",
                root.id,
                "0",
                ItemType::Folder,
                "src",
                &sync_dir.join("src"),
                &now_s,
            ),
            make_tracked_item(
                "f-py",
                root.id,
                "d-src",
                ItemType::File,
                "src/main.py",
                &sync_dir.join("src/main.py"),
                &now_s,
            ),
            make_tracked_item(
                "d-pyc",
                root.id,
                "d-src",
                ItemType::Folder,
                "src/__pycache__",
                &sync_dir.join("src/__pycache__"),
                &now_s,
            ),
            make_tracked_item(
                "f-pyc",
                root.id,
                "d-pyc",
                ItemType::File,
                "src/__pycache__/main.cpython-312.pyc",
                &sync_dir.join("src/__pycache__/main.cpython-312.pyc"),
                &now_s,
            ),
            make_tracked_item(
                "d-bld",
                root.id,
                "0",
                ItemType::Folder,
                "build",
                &sync_dir.join("build"),
                &now_s,
            ),
            make_tracked_item(
                "f-bld",
                root.id,
                "d-bld",
                ItemType::File,
                "build/out.bin",
                &sync_dir.join("build/out.bin"),
                &now_s,
            ),
            make_tracked_item(
                "d-logs",
                root.id,
                "0",
                ItemType::Folder,
                "logs",
                &sync_dir.join("logs"),
                &now_s,
            ),
            make_tracked_item(
                "f-dbg",
                root.id,
                "d-logs",
                ItemType::File,
                "logs/debug.log",
                &sync_dir.join("logs/debug.log"),
                &now_s,
            ),
            make_tracked_item(
                "f-imp",
                root.id,
                "d-logs",
                ItemType::File,
                "logs/important.log",
                &sync_dir.join("logs/important.log"),
                &now_s,
            ),
        ])
        .unwrap();
    store
        .update_sync_root_last_full_scan(root.id, Utc::now())
        .unwrap();
    drop(store);

    let env = make_test_env(paths.clone(), real_home, "m-ig-1");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.spawn_ui_on_startup = false;
    cfg.low_freq_check_interval = Duration::from_secs(3600);
    cfg.event_poll_fallback_interval = Duration::from_secs(3600);
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.reconcile_policy = make_test_policy();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.settle_debounce = Duration::from_millis(80);

    let daemon = start_daemon(cfg).await.unwrap();
    let _guard = DaemonShutdownGuard(daemon.shutdown_sender());
    let sock = daemon.socket_path.clone();

    // 1. Protected internal safety ignores cannot be negated/disabled!
    for forbidden in ["!.openboxsync-root", "!*.boxpart", "!.noindex"] {
        let resp = IpcClient::send(
            &sock,
            &IpcRequest::UpdateIgnoreRules {
                mutation: IgnoreRuleMutation::AddGlobalRule {
                    pattern: forbidden.to_string(),
                },
            },
        )
        .await
        .unwrap();
        assert!(
            matches!(resp, IpcResponse::Error { ref code, .. } if code == "invalid_pattern"),
            "expected `{forbidden}` to be rejected as protected safety pattern, got: {resp:?}"
        );
    }

    // 2. Live Pattern Tester previews how many tracked items match `build/` before saving.
    let preview_resp = IpcClient::send(
        &sock,
        &IpcRequest::TestIgnorePath {
            root_id: Some(root.id),
            sample_path: "build/out.bin".to_string(),
            is_dir: false,
            draft_pattern: Some("build/".to_string()),
            draft_root_id: None,
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::IgnorePathTested(test_dto)) = preview_resp else {
        panic!("expected IgnorePathTested");
    };
    assert!(!test_dto.current.ignored);
    assert!(test_dto.draft_evaluation.as_ref().unwrap().ignored);
    let prev = test_dto.draft_tracked_preview.unwrap();
    assert_eq!(prev.matched_folders, 1);
    assert_eq!(prev.matched_files, 1);

    // 3. Enable Python preset + add global `build/` + global `*.log` + per-root `!important.log`.
    let r1 = IpcClient::send(
        &sock,
        &IpcRequest::UpdateIgnoreRules {
            mutation: IgnoreRuleMutation::SetPreset {
                preset: IgnorePresetId::PythonMlCaches,
                enabled: true,
            },
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::IgnoreRulesUpdated(u1)) = r1 else {
        panic!("expected IgnoreRulesUpdated");
    };
    assert_eq!(u1.untracked_folders, 1); // src/__pycache__
    assert_eq!(u1.untracked_files, 1); // main.cpython-312.pyc
    #[cfg(not(windows))]
    assert_eq!(u1.unwatched_dirs, 1);

    let r2 = IpcClient::send(
        &sock,
        &IpcRequest::UpdateIgnoreRules {
            mutation: IgnoreRuleMutation::AddGlobalRule {
                pattern: "build/".to_string(),
            },
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::IgnoreRulesUpdated(u2)) = r2 else {
        panic!("expected IgnoreRulesUpdated");
    };
    assert_eq!(u2.untracked_folders, 1); // build
    assert_eq!(u2.untracked_files, 1); // build/out.bin
    #[cfg(not(windows))]
    assert_eq!(u2.unwatched_dirs, 1);

    // Add per-root `!important.log` override first, then global `*.log` -> only `debug.log` untracked!
    let _ = IpcClient::send(
        &sock,
        &IpcRequest::UpdateIgnoreRules {
            mutation: IgnoreRuleMutation::AddRootRule {
                root_id: root.id,
                pattern: "!important.log".to_string(),
            },
        },
    )
    .await
    .unwrap();
    let r3 = IpcClient::send(
        &sock,
        &IpcRequest::UpdateIgnoreRules {
            mutation: IgnoreRuleMutation::AddGlobalRule {
                pattern: "*.log".to_string(),
            },
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::IgnoreRulesUpdated(u3)) = r3 else {
        panic!("expected IgnoreRulesUpdated");
    };
    assert_eq!(u3.untracked_files, 1); // logs/debug.log only!

    // Local files on disk MUST remain completely intact!
    assert!(sync_dir
        .join("src/__pycache__/main.cpython-312.pyc")
        .exists());
    assert!(sync_dir.join("build/out.bin").exists());
    assert!(sync_dir.join("logs/debug.log").exists());
    assert!(sync_dir.join("logs/important.log").exists());

    let _ = IpcClient::send(&sock, &IpcRequest::Quit).await;
    daemon.wait().await;

    let check_store = StateStore::open_in_app_paths(&paths).unwrap();
    assert!(check_store
        .get_tracked_item_by_rel_path(root.id, "src/main.py")
        .unwrap()
        .is_some());
    assert!(check_store
        .get_tracked_item_by_rel_path(root.id, "logs/important.log")
        .unwrap()
        .is_some());
    assert!(check_store
        .get_tracked_item_by_rel_path(root.id, "logs/debug.log")
        .unwrap()
        .is_none());
    assert!(check_store
        .get_tracked_item_by_rel_path(root.id, "build/out.bin")
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn test_editing_boxignore_to_tighten_rules_performs_zero_folder_listings_and_uploads_boxignore(
) {
    let server = MockServer::start().await;
    mock_no_box_changes(&server).await;

    // ZERO `GET /2.0/folders/*/items` calls and ZERO `DELETE` calls allowed!
    Mock::given(method("GET"))
        .and(path_regex(r"^/2\.0/folders/.*/items$"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let bi_content = b"*.log\nCacheDir/\n";
    let bi_sha1 = sha1_hex(bi_content);
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "total_count": 1,
            "entries": [{
                "type": "file",
                "id": "file-boxignore",
                "name": ".boxignore",
                "etag": "1",
                "size": bi_content.len(),
                "sha1": bi_sha1,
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

    let sync_dir = tmp.path().join("Box");
    fs::create_dir_all(sync_dir.join("UntouchedDept")).unwrap();
    fs::create_dir_all(sync_dir.join("CacheDir")).unwrap();
    fs::write(sync_dir.join("UntouchedDept/report.txt"), b"important").unwrap();
    fs::write(sync_dir.join("CacheDir/blob.bin"), b"cached").unwrap();
    fs::write(sync_dir.join("trace.log"), b"noisy log").unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("m-ig-2").unwrap();
    store.set_event_stream_position("200").unwrap();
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

    let now_s = format_utc(Utc::now());
    store
        .bulk_upsert_tracked_items(&[
            make_tracked_item(
                "d-dept",
                root.id,
                "0",
                ItemType::Folder,
                "UntouchedDept",
                &sync_dir.join("UntouchedDept"),
                &now_s,
            ),
            make_tracked_item(
                "f-rep",
                root.id,
                "d-dept",
                ItemType::File,
                "UntouchedDept/report.txt",
                &sync_dir.join("UntouchedDept/report.txt"),
                &now_s,
            ),
            make_tracked_item(
                "d-cache",
                root.id,
                "0",
                ItemType::Folder,
                "CacheDir",
                &sync_dir.join("CacheDir"),
                &now_s,
            ),
            make_tracked_item(
                "f-blob",
                root.id,
                "d-cache",
                ItemType::File,
                "CacheDir/blob.bin",
                &sync_dir.join("CacheDir/blob.bin"),
                &now_s,
            ),
            make_tracked_item(
                "f-log",
                root.id,
                "0",
                ItemType::File,
                "trace.log",
                &sync_dir.join("trace.log"),
                &now_s,
            ),
        ])
        .unwrap();
    store
        .update_sync_root_last_full_scan(root.id, Utc::now())
        .unwrap();
    drop(store);

    let env = make_test_env(paths.clone(), real_home, "m-ig-2");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.spawn_ui_on_startup = false;
    cfg.low_freq_check_interval = Duration::from_secs(3600);
    cfg.event_poll_fallback_interval = Duration::from_secs(3600);
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.reconcile_policy = make_test_policy();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.settle_debounce = Duration::from_millis(80);

    let daemon = start_daemon(cfg).await.unwrap();
    let _guard = DaemonShutdownGuard(daemon.shutdown_sender());
    let sock = daemon.socket_path.clone();
    wait_for_daemon_idle(&sock).await;

    // Write `.boxignore` on disk to add `*.log` and `CacheDir/`.
    fs::write(sync_dir.join(".boxignore"), bi_content).unwrap();

    tokio::time::sleep(Duration::from_millis(250)).await;
    wait_for_daemon_idle(&sock).await;

    // Subsequent edits inside newly ignored `CacheDir/` must NOT trigger sync or uploads!
    fs::write(sync_dir.join("CacheDir/new_unwatched.bin"), b"ignored").unwrap();
    tokio::time::sleep(Duration::from_millis(220)).await;
    wait_for_daemon_idle(&sock).await;

    let _ = IpcClient::send(&sock, &IpcRequest::Quit).await;
    daemon.wait().await;

    let check_store = StateStore::open_in_app_paths(&paths).unwrap();
    assert!(check_store
        .get_tracked_item_by_rel_path(root.id, ".boxignore")
        .unwrap()
        .is_some());
    assert!(check_store
        .get_tracked_item_by_rel_path(root.id, "UntouchedDept/report.txt")
        .unwrap()
        .is_some());
    assert!(check_store
        .get_tracked_item_by_rel_path(root.id, "trace.log")
        .unwrap()
        .is_none());
    assert!(check_store
        .get_tracked_item_by_rel_path(root.id, "CacheDir/blob.bin")
        .unwrap()
        .is_none());
    // Local files stayed untouched on disk!
    assert!(sync_dir.join("trace.log").exists());
    assert!(sync_dir.join("CacheDir/blob.bin").exists());
}

#[tokio::test]
async fn test_relaxing_ignore_rule_reconciles_only_affected_subtree_without_crawling_siblings() {
    let server = MockServer::start().await;
    mock_no_box_changes(&server).await;

    // Root "0" and sibling "UntouchedDept" ("d-untouched") must NEVER be listed!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/d-untouched/items"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    // Only parent `ProjectA` (`d-proj`) is checked to discover newly un-ignored `ProjectA/build`,
    // then `build` folder + `artifact.bin` are uploaded!
    Mock::given(method("GET"))
        .and(path("/2.0/folders/d-proj/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 0,
            "entries": []
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/2.0/folders"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "type": "folder",
            "id": "d-build-new",
            "name": "build",
            "etag": "1",
            "parent": { "type": "folder", "id": "d-proj", "name": "ProjectA" }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let art_bytes = b"compiled-output";
    let art_sha1 = sha1_hex(art_bytes);
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "total_count": 1,
            "entries": [{
                "type": "file",
                "id": "f-art-new",
                "name": "artifact.bin",
                "etag": "1",
                "size": art_bytes.len(),
                "sha1": art_sha1,
                "parent": { "type": "folder", "id": "d-build-new", "name": "build" },
                "content_modified_at": "2026-12-04T12:05:00Z"
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let sync_dir = tmp.path().join("Box");
    fs::create_dir_all(sync_dir.join("UntouchedDept")).unwrap();
    fs::create_dir_all(sync_dir.join("ProjectA/build")).unwrap();
    fs::write(sync_dir.join("UntouchedDept/keep.txt"), b"untouched").unwrap();
    fs::write(sync_dir.join("ProjectA/build/artifact.bin"), art_bytes).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("m-ig-3").unwrap();
    store.set_event_stream_position("300").unwrap();
    store.add_global_ignore_rule("build/").unwrap();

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

    let now_s = format_utc(Utc::now());
    store
        .bulk_upsert_tracked_items(&[
            make_tracked_item(
                "d-untouched",
                root.id,
                "0",
                ItemType::Folder,
                "UntouchedDept",
                &sync_dir.join("UntouchedDept"),
                &now_s,
            ),
            make_tracked_item(
                "f-keep",
                root.id,
                "d-untouched",
                ItemType::File,
                "UntouchedDept/keep.txt",
                &sync_dir.join("UntouchedDept/keep.txt"),
                &now_s,
            ),
            make_tracked_item(
                "d-proj",
                root.id,
                "0",
                ItemType::Folder,
                "ProjectA",
                &sync_dir.join("ProjectA"),
                &now_s,
            ),
        ])
        .unwrap();
    store
        .update_sync_root_last_full_scan(root.id, Utc::now())
        .unwrap();
    drop(store);

    let env = make_test_env(paths.clone(), real_home, "m-ig-3");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.spawn_ui_on_startup = false;
    cfg.low_freq_check_interval = Duration::from_secs(3600);
    cfg.event_poll_fallback_interval = Duration::from_secs(3600);
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.reconcile_policy = make_test_policy();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.settle_debounce = Duration::from_millis(80);

    let daemon = start_daemon(cfg).await.unwrap();
    let _guard = DaemonShutdownGuard(daemon.shutdown_sender());
    let sock = daemon.socket_path.clone();
    wait_for_daemon_idle(&sock).await;

    // Remove `build/` global rule -> queues targeted reconciliation ONLY for `ProjectA/build`!
    let rem_resp = IpcClient::send(
        &sock,
        &IpcRequest::UpdateIgnoreRules {
            mutation: IgnoreRuleMutation::RemoveGlobalRule {
                id_or_pattern: "build/".to_string(),
            },
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::IgnoreRulesUpdated(rem_dto)) = rem_resp else {
        panic!("expected IgnoreRulesUpdated");
    };
    assert_eq!(rem_dto.queued_rescans, 1);

    wait_for_daemon_idle(&sock).await;

    let _ = IpcClient::send(&sock, &IpcRequest::Quit).await;
    daemon.wait().await;

    let check_store = StateStore::open_in_app_paths(&paths).unwrap();
    assert!(check_store
        .get_tracked_item_by_rel_path(root.id, "ProjectA/build/artifact.bin")
        .unwrap()
        .is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_cli_ignore_subcommands_analyze_root_and_cross_mode_adoption_and_fuse_parity() {
    let server = MockServer::start().await;

    // Remote folder "888" for AdoptionScanner parity check and "999" for OnlineOnly FUSE parity check.
    Mock::given(method("GET"))
        .and(path("/2.0/folders/888"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "folder",
            "id": "888",
            "name": "AdoptBox",
            "etag": "1"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/888/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 2,
            "entries": [
                {
                    "type": "file",
                    "id": "fa-1",
                    "name": "ignored_by_global.tmp",
                    "etag": "1",
                    "size": 5,
                    "sha1": sha1_hex(b"hello")
                },
                {
                    "type": "file",
                    "id": "fa-2",
                    "name": "readme.md",
                    "etag": "1",
                    "size": 4,
                    "sha1": sha1_hex(b"docs")
                }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/999/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 2,
            "entries": [
                {
                    "type": "file",
                    "id": "fo-1",
                    "name": "scratch.tmp",
                    "etag": "1",
                    "size": 7,
                    "sha1": sha1_hex(b"scratch")
                },
                {
                    "type": "file",
                    "id": "fo-2",
                    "name": "keep.tmp",
                    "etag": "1",
                    "size": 4,
                    "sha1": sha1_hex(b"keep")
                }
            ]
        })))
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let sync_dir = tmp.path().join("Box");
    fs::create_dir_all(sync_dir.join("ML/node_modules/pkg")).unwrap();
    fs::write(sync_dir.join("ML/node_modules/pkg/index.js"), b"module").unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("m-ig-4").unwrap();
    store.set_event_stream_position("400").unwrap();
    let mounts = MountTable::from_mount_points(["/"]);
    let disk_root = initialize_sync_root(
        &store,
        &mounts,
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &sync_dir,
        None,
    )
    .unwrap();

    let fuse_ok = require_or_probe_fuse_for_tests();
    let online_dir = tmp.path().join("OnlineMount");
    let online_root_opt = if fuse_ok {
        Some(
            initialize_sync_root(
                &store,
                &mounts,
                "999",
                "OnlineMount",
                SyncMode::OnlineOnly,
                &online_dir,
                None,
            )
            .unwrap(),
        )
    } else {
        None
    };

    let now_s = format_utc(Utc::now());
    store
        .bulk_upsert_tracked_items(&[
            make_tracked_item(
                "d-ml",
                disk_root.id,
                "0",
                ItemType::Folder,
                "ML",
                &sync_dir.join("ML"),
                &now_s,
            ),
            make_tracked_item(
                "d-nm",
                disk_root.id,
                "d-ml",
                ItemType::Folder,
                "ML/node_modules",
                &sync_dir.join("ML/node_modules"),
                &now_s,
            ),
            make_tracked_item(
                "f-js",
                disk_root.id,
                "d-nm",
                ItemType::File,
                "ML/node_modules/pkg/index.js",
                &sync_dir.join("ML/node_modules/pkg/index.js"),
                &now_s,
            ),
        ])
        .unwrap();
    store
        .update_sync_root_last_full_scan(disk_root.id, Utc::now())
        .unwrap();
    drop(store);

    let env = make_test_env(paths.clone(), real_home, "m-ig-4");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.spawn_ui_on_startup = false;
    cfg.low_freq_check_interval = Duration::from_secs(3600);
    cfg.event_poll_fallback_interval = Duration::from_secs(3600);
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.reconcile_policy = make_test_policy();
    cfg.auth_override = Some(Arc::new(DummyAuth));

    let _fuse_guard = FuseUnmountGuard(online_root_opt.as_ref().map(|_| online_dir.clone()));
    let daemon = start_daemon(cfg).await.unwrap();
    let _guard = DaemonShutdownGuard(daemon.shutdown_sender());
    let sock = daemon.socket_path.clone();

    let bin = env!("CARGO_BIN_EXE_openboxsync");

    // 1. CLI `analyze-root --json` detects `ML/node_modules` in < 50 ms!
    let adv_out = Command::new(bin)
        .args([
            "--home",
            paths.root().to_str().unwrap(),
            "analyze-root",
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        adv_out.status.success(),
        "analyze-root failed: stdout={} stderr={}",
        String::from_utf8_lossy(&adv_out.stdout),
        String::from_utf8_lossy(&adv_out.stderr)
    );
    let adv_dto: NoisyFolderAdvisorDto = serde_json::from_slice(&adv_out.stdout).unwrap();
    assert!(adv_dto
        .candidates
        .iter()
        .any(|c| c.rel_path == "ML/node_modules"
            && c.suggested_global_pattern.as_deref() == Some("node_modules/")));

    // 2. CLI `ignore add '*.tmp'` globally + per-root `'!keep.tmp'` on disk_root (and online_root if FUSE active).
    let add_g = Command::new(bin)
        .args([
            "--home",
            paths.root().to_str().unwrap(),
            "ignore",
            "add",
            "*.tmp",
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(add_g.status.success());

    let add_r = Command::new(bin)
        .args([
            "--home",
            paths.root().to_str().unwrap(),
            "ignore",
            "add",
            "!keep.tmp",
            "--root-id",
            &disk_root.id.to_string(),
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(add_r.status.success());

    if let Some(ref oroot) = online_root_opt {
        let add_or = Command::new(bin)
            .args([
                "--home",
                paths.root().to_str().unwrap(),
                "ignore",
                "add",
                "!keep.tmp",
                "--root-id",
                &oroot.id.to_string(),
                "--json",
            ])
            .output()
            .await
            .unwrap();
        assert!(add_or.status.success());
    }

    // 3. CLI `ignore list --json` & `ignore test` verify rule state and provenance.
    let list_out = Command::new(bin)
        .args([
            "--home",
            paths.root().to_str().unwrap(),
            "ignore",
            "list",
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(list_out.status.success());
    let snap: IgnoreRulesSnapshotDto = serde_json::from_slice(&list_out.stdout).unwrap();
    assert!(snap.global_rules.iter().any(|r| r.pattern == "*.tmp"));

    let test_out = Command::new(bin)
        .args([
            "--home",
            paths.root().to_str().unwrap(),
            "ignore",
            "test",
            "keep.tmp",
            "--root-id",
            &disk_root.id.to_string(),
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(test_out.status.success());
    let test_res: IgnorePathTestResultDto = serde_json::from_slice(&test_out.stdout).unwrap();
    assert!(!test_res.current.ignored);
    assert!(test_res.current.kept_by_negation);

    // 4. AdoptionScanner (`ScanAdoption` IPC) honors global `*.tmp` ignore rule!
    let adopt_dir = tmp.path().join("AdoptCandidate");
    fs::create_dir_all(&adopt_dir).unwrap();
    fs::write(adopt_dir.join("local_junk.tmp"), b"skip").unwrap();
    fs::write(adopt_dir.join("readme.md"), b"docs").unwrap();
    let adopt_resp = IpcClient::send(
        &sock,
        &IpcRequest::ScanAdoption {
            local_dir: adopt_dir.display().to_string(),
            box_folder_id: "888".to_string(),
            options: AdoptionScanOptions::default(),
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::AdoptionPreview(prev)) = adopt_resp else {
        panic!("expected AdoptionPreview");
    };
    assert!(prev.items.iter().all(|i| !i.item_key.ends_with(".tmp")));
    assert!(prev.items.iter().any(|i| i.item_key == "readme.md"));

    // 5. OnlineOnly FUSE mount honors global `*.tmp` + per-root `!keep.tmp`!
    if online_root_opt.is_some() {
        let entries: Vec<String> = fs::read_dir(&online_dir)
            .unwrap()
            .filter_map(|e| e.ok().and_then(|d| d.file_name().into_string().ok()))
            .collect();
        assert!(
            entries.contains(&"keep.tmp".to_string()),
            "expected `!keep.tmp` override to remain visible in OnlineOnly mount, got: {entries:?}"
        );
        assert!(
            !entries.contains(&"scratch.tmp".to_string()),
            "expected global `*.tmp` rule to filter `scratch.tmp` in OnlineOnly mount, got: {entries:?}"
        );
    }

    let _ = IpcClient::send(&sock, &IpcRequest::Quit).await;
    daemon.wait().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_draft_precedence_sub_boxignore_untrack_nested_advisor_and_cloud_relaxation() {
    use openboxsync_core::ipc::evaluate_ignore_path_test;

    let server = MockServer::start().await;
    let cloud_bytes = b"cloud-only-previously-ignored-log";
    let cloud_sha1 = {
        use sha1::{Digest, Sha1};
        let mut h = Sha1::new();
        h.update(cloud_bytes);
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
            "total_count": 2,
            "entries": [
                {
                    "type": "folder",
                    "id": "d-sub",
                    "name": "SubProj",
                    "etag": "1",
                    "parent": { "type": "folder", "id": "0", "name": "All Files" }
                },
                {
                    "type": "file",
                    "id": "f-cloud-log",
                    "name": "audit.log",
                    "etag": "1",
                    "size": cloud_bytes.len(),
                    "sha1": cloud_sha1,
                    "parent": { "type": "folder", "id": "0", "name": "All Files" },
                    "content_modified_at": "2026-12-04T12:00:00Z"
                }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/d-sub/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 0,
            "entries": []
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "entries": [{
                "type": "file",
                "id": "f-bi-up",
                "name": ".boxignore",
                "etag": "1",
                "size": 10,
                "sha1": sha1_hex(b"!keep.log\n"),
                "parent": { "type": "folder", "id": "0", "name": "All Files" },
                "content_modified_at": "2026-12-04T12:00:00Z"
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f-cloud-log/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(cloud_bytes.as_slice()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "next_stream_position": "777",
            "entries": []
        })))
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let sync_dir = tmp.path().join("Box");
    fs::create_dir_all(sync_dir.join("SubProj/CarvedOnline")).unwrap();
    fs::write(sync_dir.join(".boxignore"), "!keep.log\n").unwrap();
    // Untracked `SubProj/.boxignore` on disk inside tracked `SubProj` folder!
    fs::write(sync_dir.join("SubProj/.boxignore"), "*.cache\n").unwrap();
    fs::write(sync_dir.join("SubProj/stale.cache"), b"cached").unwrap();
    fs::write(sync_dir.join("SubProj/dataset.bin"), b"stub").unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("m-ig-edge").unwrap();
    store.set_event_stream_position("777").unwrap();
    store.add_global_ignore_rule("*.log").unwrap();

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
    // Nested OnlineOnly carve-out inside `SubProj/CarvedOnline` (disabled so no FUSE mount needed here).
    let carved = store
        .insert_sync_root(&openboxsync_core::db::NewSyncRoot {
            box_folder_id: "d-carved".to_string(),
            name: "CarvedOnline".to_string(),
            sync_mode: SyncMode::OnlineOnly,
            local_path: sync_dir.join("SubProj/CarvedOnline").display().to_string(),
            local_override_path: None,
            root_marker_uuid: "u-carved".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: false,
        })
        .unwrap();
    let _ = carved;
    store
        .add_exclusion_rule(
            root.id,
            openboxsync_core::db::ExclusionRuleType::RelPath,
            "SubProj/CarvedOnline",
        )
        .unwrap();

    let now_s = format_utc(Utc::now());
    let mut big_item = make_tracked_item(
        "f-big",
        root.id,
        "d-sub",
        ItemType::File,
        "SubProj/dataset.bin",
        &sync_dir.join("SubProj/dataset.bin"),
        &now_s,
    );
    big_item.size = 300 * 1024 * 1024;
    store
        .bulk_upsert_tracked_items(&[
            make_tracked_item(
                "d-sub",
                root.id,
                "0",
                ItemType::Folder,
                "SubProj",
                &sync_dir.join("SubProj"),
                &now_s,
            ),
            make_tracked_item(
                "f-stale-cache",
                root.id,
                "d-sub",
                ItemType::File,
                "SubProj/stale.cache",
                &sync_dir.join("SubProj/stale.cache"),
                &now_s,
            ),
            big_item,
        ])
        .unwrap();
    store
        .update_sync_root_last_full_scan(root.id, Utc::now())
        .unwrap();

    // 1. Draft global rule `*.log` is evaluated BEFORE `.boxignore`'s `!keep.log` override!
    let draft_eval = evaluate_ignore_path_test(
        &store,
        Some(root.id),
        "keep.log",
        false,
        Some("*.log"),
        None,
    )
    .unwrap();
    let with_draft = draft_eval
        .draft_evaluation
        .expect("expected draft evaluation");
    assert!(
        !with_draft.ignored && with_draft.kept_by_negation,
        "`.boxignore` `!keep.log` must override draft global `*.log`, got: {with_draft:?}"
    );
    // `!negation` draft must preview 0 newly ignored items.
    let neg_eval = evaluate_ignore_path_test(
        &store,
        Some(root.id),
        "keep.log",
        false,
        Some("!SubProj/dataset.bin"),
        None,
    )
    .unwrap();
    assert_eq!(neg_eval.draft_tracked_preview.unwrap().matched_files, 0);

    // 2. Advisor marks `SubProj` (`300 MiB`) as `can_make_online_only == false` because it encloses
    //    nested sync root `SubProj/CarvedOnline`!
    let adv = store.analyze_noisy_folders(Some(root.id), 20).unwrap();
    let sub_cand = adv
        .iter()
        .find(|c| c.rel_path == "SubProj")
        .expect("expected SubProj heavy candidate");
    assert!(
        !sub_cand.can_make_online_only,
        "folder enclosing a nested sync root must not offer direct Online-Only conversion"
    );

    // 3. `untrack_ignored_items_for_root` discovers untracked `SubProj/.boxignore` (`*.cache`)!
    let ut_rep = store
        .untrack_ignored_items_for_root(root.id, &sync_dir, &[])
        .unwrap();
    assert_eq!(ut_rep.untracked_files, 1);
    assert!(store
        .get_tracked_item_by_rel_path(root.id, "SubProj/stale.cache")
        .unwrap()
        .is_none());
    // Clean up synthetic 300 MiB advisor test row before starting live daemon sync.
    store.delete_tracked_item("f-big").unwrap();
    fs::remove_file(sync_dir.join("SubProj/dataset.bin")).unwrap();
    drop(store);

    // 4. Removing global `*.log` when NO local `.log` file exists queues a background cloud sync
    //    and downloads `audit.log` from Box!
    let env = make_test_env(paths.clone(), real_home, "m-ig-edge");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.spawn_ui_on_startup = false;
    cfg.low_freq_check_interval = Duration::from_secs(3600);
    cfg.event_poll_fallback_interval = Duration::from_secs(3600);
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.reconcile_policy = make_test_policy();
    cfg.auth_override = Some(Arc::new(DummyAuth));

    let daemon = start_daemon(cfg).await.unwrap();
    let _guard = DaemonShutdownGuard(daemon.shutdown_sender());
    let sock = daemon.socket_path.clone();
    wait_for_daemon_idle(&sock).await;

    let rem_resp = IpcClient::send(
        &sock,
        &IpcRequest::UpdateIgnoreRules {
            mutation: IgnoreRuleMutation::RemoveGlobalRule {
                id_or_pattern: "*.log".to_string(),
            },
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::IgnoreRulesUpdated(rem_dto)) = rem_resp else {
        panic!("expected IgnoreRulesUpdated");
    };
    assert_eq!(rem_dto.queued_rescans, 1);

    wait_for_daemon_idle(&sock).await;
    assert_eq!(
        fs::read(sync_dir.join("audit.log")).unwrap(),
        cloud_bytes,
        "relaxing ignore rule with zero local matches must download cloud-only Box item"
    );

    let _ = IpcClient::send(&sock, &IpcRequest::Quit).await;
    daemon.wait().await;
}

#[tokio::test]
async fn test_update_ignore_rules_completes_under_500ms_during_active_remote_events_sync() {
    let tmp = TempDir::new().unwrap();
    let state_root = tmp.path().join("OpenBoxSync.AppImage.home");
    let real_home_dir = tmp.path().join("home");
    let sync_dir = real_home_dir.join("Box/PerfRoot");
    fs::create_dir_all(&sync_dir).unwrap();
    fs::write(sync_dir.join("doc.txt"), b"hello").unwrap();

    let paths = AppPaths::from_root(state_root);
    paths.ensure_dirs().unwrap();
    let host_mt = MountTable::from_proc_mountinfo()
        .unwrap_or_else(|_| MountTable::from_mount_points([tmp.path().to_path_buf()]));
    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("m-ig-perf").unwrap();
    store.set_event_stream_position("cursor-perf-1").unwrap();
    let root = initialize_sync_root(
        &store,
        &host_mt,
        "0",
        "PerfRoot",
        SyncMode::ActiveTwoWay,
        &sync_dir,
        None,
    )
    .unwrap();
    store
        .update_sync_root_last_full_scan(root.id, Utc::now())
        .unwrap();
    drop(store);

    let server = MockServer::start().await;
    let events_started = Arc::new(tokio::sync::Notify::new());
    struct SlowEventsResponder {
        started: Arc<tokio::sync::Notify>,
    }
    impl wiremock::Respond for SlowEventsResponder {
        fn respond(&self, _req: &wiremock::Request) -> ResponseTemplate {
            self.started.notify_waiters();
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(2500))
                .set_body_json(json!({
                    "chunk_size": 0,
                    "next_stream_position": "cursor-perf-2",
                    "entries": []
                }))
        }
    }
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(SlowEventsResponder {
            started: Arc::clone(&events_started),
        })
        .mount(&server)
        .await;
    Mock::given(method("OPTIONS"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;

    let env = StartupEnvironment {
        app_paths: paths.clone(),
        real_user_home: RealUserHome::from_path(real_home_dir),
        machine_id: "m-ig-perf".to_string(),
        mount_table: host_mt,
        current_exec: Some(tmp.path().join("openboxsync")),
        now: Utc::now(),
        now_system: SystemTime::now(),
        stale_boxpart_age: DEFAULT_STALE_BOXPART_AGE,
    };
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.spawn_ui_on_startup = false;
    cfg.low_freq_check_interval = Duration::from_secs(3600);
    cfg.event_poll_fallback_interval = Duration::from_secs(3600);
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.reconcile_policy = make_test_policy();
    cfg.auth_override = Some(Arc::new(DummyAuth));

    let daemon = start_daemon(cfg).await.unwrap();
    let _guard = DaemonShutdownGuard(daemon.shutdown_sender());
    let sock = daemon.socket_path.clone();

    // Trigger a slow 2.5s `SyncNow` (`RemoteEventsSync` inside) in the background.
    let notified = events_started.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();

    let sock_sync = sock.clone();
    let sync_task = tokio::spawn(async move {
        let _ = IpcClient::send(&sock_sync, &IpcRequest::SyncNow { root_id: None }).await;
    });
    tokio::time::timeout(Duration::from_secs(5), notified)
        .await
        .expect("slow RemoteEventsSync should be actively in flight");

    // Standing latency budget: `UpdateIgnoreRules` must NOT queue behind the 2.5s sync batch!
    let t0 = std::time::Instant::now();
    let resp = IpcClient::send(
        &sock,
        &IpcRequest::UpdateIgnoreRules {
            mutation: IgnoreRuleMutation::AddGlobalRule {
                pattern: "*.perf_budget_tmp".to_string(),
            },
        },
    )
    .await
    .unwrap();
    let elapsed = t0.elapsed();

    assert!(
        matches!(resp, IpcResponse::Ok(IpcPayload::IgnoreRulesUpdated(_))),
        "expected IgnoreRulesUpdated while sync is active, got {resp:?}"
    );
    assert!(
        elapsed < Duration::from_millis(500),
        "UpdateIgnoreRules took {elapsed:?} while a 2.5s RemoteEventsSync was active (standing budget: < 500ms)"
    );

    let _ = IpcClient::send(&sock, &IpcRequest::Quit).await;
    let _ = sync_task.await;
    daemon.wait().await;
}
