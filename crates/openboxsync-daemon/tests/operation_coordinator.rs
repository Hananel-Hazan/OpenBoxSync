use async_trait::async_trait;
use chrono::{NaiveDate, Utc};
use openboxsync_core::auth::{AuthError, AuthProvider};
use openboxsync_core::db::{
    format_utc, DirtyStagingState, ItemType, NewDirtyStagingFile, NewPendingOperation, StateStore,
    SyncMode, SyncState, TrackedItem, OP_PRIORITY_INCREMENTAL_SYNC, OP_PRIORITY_INTERACTIVE,
};
use openboxsync_core::ipc::{
    DeselectDirtyPolicyDto, IpcClient, IpcPayload, IpcRequest, IpcResponse,
};
use openboxsync_core::paths::{AppPaths, RealUserHome};
use openboxsync_core::reconciler::ReconcilePolicy;
use openboxsync_core::startup::{
    initialize_sync_root, MountTable, StartupEnvironment, DEFAULT_STALE_BOXPART_AGE,
};
use openboxsync_core::transfers::metadata_mtime_ns;
use openboxsync_daemon::daemon::{start_daemon, DaemonConfig};
use openboxsync_daemon::notifications::{NotificationUrgency, Notifier};
use openboxsync_daemon::ops::{DurableOpPayload, OperationCoordinator};
use serde_json::json;
use sha1::{Digest as _, Sha1};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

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

struct NoopTestNotifier;

#[async_trait]
impl Notifier for NoopTestNotifier {
    async fn notify(&self, _title: &str, _body: &str, _urgency: NotificationUrgency) {}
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

fn make_daemon_cfg(paths: AppPaths, env: StartupEnvironment, mock_uri: &str) -> DaemonConfig {
    let mut cfg = DaemonConfig::new(paths, env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.spawn_ui_on_startup = false;
    cfg.settle_debounce = Duration::from_millis(80);
    cfg.low_freq_check_interval = Duration::from_secs(3600);
    cfg.event_poll_fallback_interval = Duration::from_secs(3600);
    cfg.hydration_sweep_interval = Duration::from_millis(100);
    cfg.api_base_url = mock_uri.to_string();
    cfg.upload_base_url = mock_uri.to_string();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.notifier_override = Some(Arc::new(NoopTestNotifier));
    cfg.reconcile_policy = ReconcilePolicy {
        large_conflict_threshold_bytes: 500 * 1024 * 1024,
        max_local_deletes_per_batch: 50,
        low_freq_scan_interval: Duration::from_secs(24 * 60 * 60),
        hostname: "testbox".to_string(),
        today: NaiveDate::from_ymd_opt(2026, 12, 2),
    };
    cfg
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

/// Responds slowly on the first request (simulating a long Box folder crawl), then fast on resume.
struct SlowOnceFolderResponder {
    hits: Arc<AtomicUsize>,
    slow_delay: Duration,
}

impl Respond for SlowOnceFolderResponder {
    fn respond(&self, _request: &Request) -> ResponseTemplate {
        let n = self.hits.fetch_add(1, Ordering::SeqCst);
        let tpl = ResponseTemplate::new(200).set_body_json(json!({ "entries": [] }));
        if n == 0 {
            tpl.set_delay(self.slow_delay)
        } else {
            tpl
        }
    }
}

#[tokio::test]
async fn test_interactive_user_op_preempts_long_background_sync_without_sync_busy() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let root_dir = tmp.path().join("Box");
    fs::create_dir_all(root_dir.join("SkipMe")).unwrap();
    let skip_file = root_dir.join("SkipMe/doc.txt");
    fs::write(&skip_file, b"clean content").unwrap();
    let skip_sha1 = hex::encode(Sha1::digest(b"clean content"));
    let skip_mtime = metadata_mtime_ns(&fs::symlink_metadata(&skip_file).unwrap());

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-preempt").unwrap();
    let mounts = MountTable::from_mount_points(["/"]);
    let root = initialize_sync_root(
        &store,
        &mounts,
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &root_dir,
        None,
    )
    .unwrap();
    let now = format_utc(Utc::now());
    store
        .bulk_upsert_tracked_items(&[
            TrackedItem {
                box_id: "fld-skip".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: "SkipMe".to_string(),
                name: "SkipMe".to_string(),
                size: 0,
                sha1: None,
                etag: Some("e1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "file-skip".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("fld-skip".to_string()),
                item_type: ItemType::File,
                rel_path: "SkipMe/doc.txt".to_string(),
                name: "doc.txt".to_string(),
                size: 13,
                sha1: Some(skip_sha1),
                etag: Some("e2".to_string()),
                remote_modified_at: None,
                local_mtime_ns: skip_mtime,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now,
                remote_name: None,
            },
        ])
        .unwrap();
    drop(store);

    let server = MockServer::start().await;
    let slow_hits = Arc::new(AtomicUsize::new(0));

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [{
                "id": "fld-slow",
                "type": "folder",
                "name": "SlowBranch",
                "etag": "eslow",
                "parent": { "id": "0", "type": "folder" }
            }]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-slow/items"))
        .respond_with(SlowOnceFolderResponder {
            hits: Arc::clone(&slow_hits),
            slow_delay: Duration::from_secs(12),
        })
        .mount(&server)
        .await;

    let env = make_test_env(paths.clone(), real_home, "machine-preempt");
    let cfg = make_daemon_cfg(paths, env, &server.uri());
    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();

    // Start a slow Priority 3 `Scan` that hangs for 12 seconds inside `fld-slow`.
    let sock_scan = sock.clone();
    let scan_task = tokio::spawn(async move {
        IpcClient::send(
            &sock_scan,
            &IpcRequest::Scan {
                root_id: Some(root.id),
            },
        )
        .await
    });

    // Wait until the slow crawl is actively inside `fld-slow`.
    let wait_deadline = Instant::now() + Duration::from_secs(3);
    while slow_hits.load(Ordering::SeqCst) == 0 && Instant::now() < wait_deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        slow_hits.load(Ordering::SeqCst) >= 1,
        "expected background Scan to enter slow folder crawl"
    );

    // Status should expose the active operation cleanly without blocking.
    let st_resp = IpcClient::send(&sock, &IpcRequest::Status).await.unwrap();
    let IpcResponse::Ok(IpcPayload::Status(st)) = st_resp else {
        panic!("expected Status");
    };
    assert!(
        st.active_operation.is_some(),
        "expected active_operation during Scan"
    );

    // Fire Priority 1 interactive `DeselectSubtree`: MUST preempt the 12s crawl in <2s
    // with ZERO `[sync_busy]` errors!
    let t0 = Instant::now();
    let skip_resp = IpcClient::send(
        &sock,
        &IpcRequest::DeselectSubtree {
            root_id: root.id,
            rel_path_prefix: "SkipMe".to_string(),
            dirty_policy: DeselectDirtyPolicyDto::AbortIfDirty,
        },
    )
    .await
    .unwrap();
    let elapsed = t0.elapsed();
    assert!(
        matches!(skip_resp, IpcResponse::Ok(IpcPayload::Ack { .. })),
        "interactive DeselectSubtree must succeed without sync_busy, got: {skip_resp:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "interactive op must preempt 12s crawl quickly (took {elapsed:?})"
    );
    assert!(!root_dir.join("SkipMe").exists());

    // The preempted `Scan` must automatically resume and complete cleanly!
    let scan_res = tokio::time::timeout(Duration::from_secs(5), scan_task)
        .await
        .expect("resumed Scan must finish promptly")
        .unwrap()
        .unwrap();
    assert!(
        matches!(scan_res, IpcResponse::Ok(IpcPayload::Ack { .. })),
        "resumed Scan must complete cleanly, got: {scan_res:?}"
    );
    assert!(
        slow_hits.load(Ordering::SeqCst) >= 2,
        "expected preempted Scan to resume and retry fld-slow"
    );

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test]
async fn test_durable_operation_queue_and_dirty_uploads_survive_daemon_restart() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let disk_dir = tmp.path().join("BoxDisk");
    let online_dir = tmp.path().join("BoxOnline");
    fs::create_dir_all(disk_dir.join("SkipLater")).unwrap();
    fs::create_dir_all(&online_dir).unwrap();

    let skip_file = disk_dir.join("SkipLater/a.txt");
    fs::write(&skip_file, b"skip-clean").unwrap();
    let skip_sha1 = hex::encode(Sha1::digest(b"skip-clean"));
    let skip_mtime = metadata_mtime_ns(&fs::symlink_metadata(&skip_file).unwrap());

    let local_del_file = disk_dir.join("gone_before_restart.txt");
    let staging_file = tmp.path().join("dirty_resume.stg");
    let dirty_bytes = b"edited inside online-only before crash";
    fs::write(&staging_file, dirty_bytes).unwrap();
    let dirty_sha1 = hex::encode(Sha1::digest(dirty_bytes));

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-restart").unwrap();
    store.set_event_stream_position("777").unwrap();
    let mounts = MountTable::from_mount_points(["/"]);
    let disk_root = initialize_sync_root(
        &store,
        &mounts,
        "0",
        "BoxDisk",
        SyncMode::ActiveTwoWay,
        &disk_dir,
        None,
    )
    .unwrap();
    let online_root = initialize_sync_root(
        &store,
        &mounts,
        "200",
        "BoxOnline",
        SyncMode::OnlineOnly,
        &online_dir,
        None,
    )
    .unwrap();

    let now = format_utc(Utc::now());
    store
        .bulk_upsert_tracked_items(&[
            TrackedItem {
                box_id: "fld-sl".to_string(),
                sync_root_id: disk_root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: "SkipLater".to_string(),
                name: "SkipLater".to_string(),
                size: 0,
                sha1: None,
                etag: Some("esl".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "file-sl-a".to_string(),
                sync_root_id: disk_root.id,
                parent_box_id: Some("fld-sl".to_string()),
                item_type: ItemType::File,
                rel_path: "SkipLater/a.txt".to_string(),
                name: "a.txt".to_string(),
                size: 10,
                sha1: Some(skip_sha1),
                etag: Some("esla".to_string()),
                remote_modified_at: None,
                local_mtime_ns: skip_mtime,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            },
            TrackedItem {
                box_id: "file-del-restart".to_string(),
                sync_root_id: disk_root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::File,
                rel_path: "gone_before_restart.txt".to_string(),
                name: "gone_before_restart.txt".to_string(),
                size: 5,
                sha1: Some(hex::encode(Sha1::digest(b"hello"))),
                etag: Some("edelr".to_string()),
                remote_modified_at: None,
                local_mtime_ns: Some(12345),
                local_dev: Some(1),
                local_ino: Some(99999999),
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now,
                remote_name: None,
            },
        ])
        .unwrap();
    assert!(!local_del_file.exists());

    // Simulate an abrupt daemon crash mid-flight:
    // 1. A Priority 1 `DeselectSubtree` left in `running` state
    let p1_op = DurableOpPayload::DeselectSubtree {
        root_id: disk_root.id,
        rel_path_prefix: "SkipLater".to_string(),
        dirty_policy: DeselectDirtyPolicyDto::AbortIfDirty,
    };
    let row_p1 = store
        .enqueue_pending_operation(&NewPendingOperation {
            priority: OP_PRIORITY_INTERACTIVE,
            op_kind: p1_op.op_kind().to_string(),
            dedup_key: "ipc:deselect:crash".to_string(),
            sync_root_id: Some(disk_root.id),
            label: p1_op.default_label(),
            payload_json: p1_op.to_json(),
        })
        .unwrap();
    let _ = store
        .claim_next_pending_operation(OP_PRIORITY_INTERACTIVE, Utc::now())
        .unwrap();
    assert_eq!(row_p1.id, 1);

    // 2. A Priority 2 `LocalWatchSync` for the locally deleted file left `queued`
    let p2_op = DurableOpPayload::LocalWatchSync {
        root_id: disk_root.id,
        dirty_prefixes: vec!["gone_before_restart.txt".to_string()],
        shallow_dirs: Vec::new(),
        boxignore_dirs: Vec::new(),
        shallow_root_scan: false,
        full_root_scan: false,
    };
    store
        .enqueue_pending_operation(&NewPendingOperation {
            priority: OP_PRIORITY_INCREMENTAL_SYNC,
            op_kind: p2_op.op_kind().to_string(),
            dedup_key: format!("local_watch:root={}", disk_root.id),
            sync_root_id: Some(disk_root.id),
            label: p2_op.default_label(),
            payload_json: p2_op.to_json(),
        })
        .unwrap();

    // 3. An Online-Only FUSE dirty edit left stuck in `Uploading` state across the crash!
    store
        .upsert_dirty_staging_file(&NewDirtyStagingFile {
            sync_root_id: online_root.id,
            rel_path: "resume_upload.txt".to_string(),
            parent_box_id: "200".to_string(),
            box_file_id: None,
            base_etag: None,
            base_sha1: None,
            content_modified_at: None,
            staging_path: staging_file.display().to_string(),
            size: dirty_bytes.len() as u64,
            local_mtime_ns: 1,
            dirty_state: DirtyStagingState::Uploading,
            rejection_reason: None,
            last_error: None,
        })
        .unwrap();
    // Synced completely before: only then is a start a comparison with the known state.
    store
        .update_sync_root_last_full_scan(disk_root.id, Utc::now())
        .unwrap();
    drop(store);

    let server = MockServer::start().await;
    mock_no_box_changes(&server).await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/file-del-restart"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "file-del-restart",
            "type": "file",
            "name": "gone_before_restart.txt",
            "size": 5,
            "sha1": hex::encode(Sha1::digest(b"hello")),
            "etag": "edelr",
            "item_status": "active",
            "parent": { "id": "0", "type": "folder" }
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("DELETE"))
        .and(path("/2.0/files/file-del-restart"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "entries": [{
                "id": "file-dirty-uploaded",
                "type": "file",
                "name": "resume_upload.txt",
                "size": dirty_bytes.len(),
                "sha1": dirty_sha1,
                "etag": "e-dirty-1",
                "parent": { "id": "200", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    // Boot fresh daemon -> must automatically recover and execute ALL 3 durable operations!
    let env = make_test_env(paths.clone(), real_home, "machine-restart");
    let cfg = make_daemon_cfg(paths.clone(), env, &server.uri());
    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();

    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        let resp = IpcClient::send(&sock, &IpcRequest::Status).await.unwrap();
        if let IpcResponse::Ok(IpcPayload::Status(st)) = resp {
            if st.active_operation.is_none()
                && st.queued_operations_total == 0
                && !disk_dir.join("SkipLater").exists()
            {
                let check_store = StateStore::open_in_app_paths(&paths).unwrap();
                let del_gone = check_store
                    .get_tracked_item_by_box_id("file-del-restart")
                    .unwrap()
                    .is_none();
                let dirty_gone = check_store
                    .list_all_dirty_staging_files()
                    .unwrap()
                    .is_empty();
                if del_gone && dirty_gone {
                    break;
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "restarted daemon did not finish recovered durable operations in time"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Verify clean shutdown works promptly (< 2s) too.
    let shut_t0 = Instant::now();
    daemon.shutdown();
    daemon.wait().await;
    assert!(
        shut_t0.elapsed() < Duration::from_secs(3),
        "daemon shutdown should complete promptly"
    );
}

#[tokio::test]
async fn test_shutdown_immediately_preempts_active_crawl_and_preserves_queue() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let root_dir = tmp.path().join("Box");
    fs::create_dir_all(&root_dir).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-shut").unwrap();
    let mounts = MountTable::from_mount_points(["/"]);
    let root = initialize_sync_root(
        &store,
        &mounts,
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &root_dir,
        None,
    )
    .unwrap();
    drop(store);

    let server = MockServer::start().await;
    let slow_hits = Arc::new(AtomicUsize::new(0));
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(SlowOnceFolderResponder {
            hits: Arc::clone(&slow_hits),
            slow_delay: Duration::from_secs(15),
        })
        .mount(&server)
        .await;

    let env = make_test_env(paths.clone(), real_home, "machine-shut");
    let cfg = make_daemon_cfg(paths.clone(), env, &server.uri());
    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();

    // Start a 15-second slow Scan in the background.
    let sock_scan = sock.clone();
    let scan_task = tokio::spawn(async move {
        IpcClient::send(
            &sock_scan,
            &IpcRequest::Scan {
                root_id: Some(root.id),
            },
        )
        .await
    });

    let wait_deadline = Instant::now() + Duration::from_secs(3);
    while slow_hits.load(Ordering::SeqCst) == 0 && Instant::now() < wait_deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(slow_hits.load(Ordering::SeqCst) >= 1);

    // Trigger daemon shutdown mid-crawl -> must abort the 15s crawl and exit cleanly in <3s,
    // leaving the interrupted op persisted in SQLite `pending_operations`!
    let shut_t0 = Instant::now();
    daemon.shutdown();
    daemon.wait().await;
    let shut_elapsed = shut_t0.elapsed();
    assert!(
        shut_elapsed < Duration::from_secs(3),
        "shutdown during active crawl must not hang (took {shut_elapsed:?})"
    );
    let _ = scan_task.await;

    let check_store = StateStore::open_in_app_paths(&paths).unwrap();
    let remaining = check_store.list_pending_operations(10).unwrap();
    assert!(
        remaining.iter().any(|op| op.op_kind == "scan_local_now"),
        "interrupted operation must remain persisted across restart: {remaining:?}"
    );
}

#[tokio::test]
async fn test_circuit_breaker_persists_across_restart_and_resolves_via_skip_and_approve() {
    use openboxsync_core::ipc::{
        load_circuit_breaker_report, save_circuit_breaker_report, CircuitBreakerFolderSummary,
        CircuitBreakerReport, DaemonPhase, RecoveryAction,
    };

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    paths.ensure_dirs().unwrap();
    let real_home = tmp.path().join("real-home");
    fs::create_dir_all(&real_home).unwrap();

    let root_dir = tmp.path().join("BoxSync");
    fs::create_dir_all(&root_dir).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-cb").unwrap();
    store.set_event_stream_position("777").unwrap();
    let mounts = MountTable::from_mount_points(["/"]);
    let root = initialize_sync_root(
        &store,
        &mounts,
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &root_dir,
        None,
    )
    .unwrap();

    let now = format_utc(Utc::now());
    let mut tracked = vec![TrackedItem {
        box_id: "fld-bulk".to_string(),
        sync_root_id: root.id,
        parent_box_id: Some("0".to_string()),
        item_type: ItemType::Folder,
        rel_path: "BulkFolder".to_string(),
        name: "BulkFolder".to_string(),
        size: 0,
        sha1: None,
        etag: Some("ebulk".to_string()),
        remote_modified_at: None,
        local_mtime_ns: None,
        local_dev: None,
        local_ino: None,
        sync_state: SyncState::Synced,
        last_synced_at: Some(now.clone()),
        updated_at: now.clone(),
        remote_name: None,
    }];
    let mut remote_entries = Vec::new();
    for i in 0..55usize {
        let name = format!("f{i:02}.txt");
        let sha1 = hex::encode(Sha1::digest(format!("data-{i}").as_bytes()));
        tracked.push(TrackedItem {
            box_id: format!("bf-{i}"),
            sync_root_id: root.id,
            parent_box_id: Some("fld-bulk".to_string()),
            item_type: ItemType::File,
            rel_path: format!("BulkFolder/{name}"),
            name: name.clone(),
            size: 100,
            sha1: Some(sha1.clone()),
            etag: Some(format!("ef-{i}")),
            remote_modified_at: None,
            local_mtime_ns: Some(12345),
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        });
        remote_entries.push(serde_json::json!({
            "id": format!("bf-{i}"),
            "type": "file",
            "name": name,
            "size": 100,
            "sha1": sha1,
            "etag": format!("ef-{i}"),
            "item_status": "active",
            "parent": { "id": "fld-bulk", "type": "folder" }
        }));
    }
    store.bulk_upsert_tracked_items(&tracked).unwrap();

    // Persist an active circuit breaker report simulating a prior daemon pause before restart.
    let persisted_cb = CircuitBreakerReport {
        sync_root_id: root.id,
        root_name: "Box".to_string(),
        local_root_path: root_dir.display().to_string(),
        detected_file_deletes: 55,
        already_deleted_before_trip: 0,
        total_bytes: 5500,
        limit: 50,
        tripped_at: now.clone(),
        topmost_missing_prefixes: vec!["BulkFolder".to_string()],
        folder_summaries: vec![CircuitBreakerFolderSummary {
            folder_path: "BulkFolder".to_string(),
            file_count: 55,
            total_bytes: 5500,
        }],
        sample_paths: vec!["BulkFolder/f00.txt".to_string()],
    };
    save_circuit_breaker_report(&store, &persisted_cb).unwrap();
    // Synced completely before: only then is a start a comparison with the known state.
    store
        .update_sync_root_last_full_scan(root.id, Utc::now())
        .unwrap();
    drop(store);

    let server = MockServer::start().await;
    mock_no_box_changes(&server).await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-bulk"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "fld-bulk",
            "type": "folder",
            "name": "BulkFolder",
            "etag": "ebulk",
            "item_status": "active",
            "parent": { "id": "0", "type": "folder" }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-bulk/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": remote_entries
        })))
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/2.0/folders/fld-bulk"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let env = make_test_env(
        paths.clone(),
        RealUserHome::from_path(real_home),
        "machine-cb",
    );
    let cfg = make_daemon_cfg(paths.clone(), env, &server.uri());
    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();

    // 1. Freshly restarted daemon MUST stay paused in Error phase with the exact persisted report!
    let st = daemon.status().await;
    assert_eq!(st.phase, DaemonPhase::Error);
    assert!(st.paused);
    let cb = st
        .circuit_breaker
        .expect("circuit breaker survives restart");
    assert_eq!(cb.detected_file_deletes, 55);
    assert_eq!(cb.folder_summaries[0].folder_path, "BulkFolder");

    // 2. Confirm & delete via IPC `ApproveCircuitBreakerDeletes` -> executes 1 recursive Box delete,
    //    clears circuit breaker, unpauses, and empties tracked rows for `BulkFolder`!
    let approve_resp = IpcClient::send(
        &sock,
        &IpcRequest::ApplyRecovery {
            action: RecoveryAction::ApproveCircuitBreakerDeletes {
                sync_root_id: root.id,
            },
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(approve_resp, IpcResponse::Ok(IpcPayload::Ack { .. })),
        "unexpected approve resp: {approve_resp:?}"
    );
    let st_after = daemon.status().await;
    assert!(!st_after.paused);
    assert!(st_after.circuit_breaker.is_none());
    // The comparison every start begins with had to wait for this answer and runs now.
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        let st = daemon.status().await;
        if st.phase == DaemonPhase::Idle && st.queued_operations_total == 0 {
            assert!(st.circuit_breaker.is_none());
            break;
        }
        assert!(Instant::now() < deadline, "did not become idle: {st:?}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 3. Test `SkipCircuitBreakerPaths`: re-seed a tripped report for another missing folder,
    //    skip it via IPC -> adds exclusion rule, clears tracked items & report, zero Box deletes!
    {
        let st_db = StateStore::open_in_app_paths(&paths).unwrap();
        st_db
            .upsert_tracked_item(&TrackedItem {
                box_id: "fld-skip-cb".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: "KeepOnBox".to_string(),
                name: "KeepOnBox".to_string(),
                size: 0,
                sha1: None,
                etag: Some("ekob".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            })
            .unwrap();
        save_circuit_breaker_report(
            &st_db,
            &CircuitBreakerReport {
                sync_root_id: root.id,
                root_name: "Box".to_string(),
                local_root_path: root_dir.display().to_string(),
                detected_file_deletes: 60,
                already_deleted_before_trip: 0,
                total_bytes: 6000,
                limit: 50,
                tripped_at: now,
                topmost_missing_prefixes: vec!["KeepOnBox".to_string()],
                folder_summaries: vec![CircuitBreakerFolderSummary {
                    folder_path: "KeepOnBox".to_string(),
                    file_count: 60,
                    total_bytes: 6000,
                }],
                sample_paths: vec!["KeepOnBox/a.txt".to_string()],
            },
        )
        .unwrap();
    }
    let skip_resp = IpcClient::send(
        &sock,
        &IpcRequest::ApplyRecovery {
            action: RecoveryAction::SkipCircuitBreakerPaths {
                sync_root_id: root.id,
            },
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(skip_resp, IpcResponse::Ok(IpcPayload::Ack { .. })),
        "unexpected skip resp: {skip_resp:?}"
    );
    let check_store = StateStore::open_in_app_paths(&paths).unwrap();
    assert!(load_circuit_breaker_report(&check_store).is_none());
    let rules = check_store.list_exclusion_rules(root.id).unwrap();
    assert!(rules.iter().any(|r| r.pattern == "KeepOnBox"));
    assert!(check_store
        .get_tracked_item_by_rel_path(root.id, "KeepOnBox")
        .unwrap()
        .is_none());

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test]
async fn test_unrelated_mount_table_change_does_not_preempt_active_sync() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    paths.ensure_dirs().unwrap();
    let real_home = tmp.path().join("real-home");
    fs::create_dir_all(&real_home).unwrap();

    let root_dir = tmp.path().join("BoxSync");
    fs::create_dir_all(&root_dir).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-mnt-noop").unwrap();
    let mounts = MountTable::from_mount_points(["/"]);
    let root = initialize_sync_root(
        &store,
        &mounts,
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &root_dir,
        None,
    )
    .unwrap();
    // Synced completely before: only then is a start a comparison with the known state.
    store
        .update_sync_root_last_full_scan(root.id, Utc::now())
        .unwrap();
    drop(store);

    let server = MockServer::start().await;
    let scan_hits = Arc::new(AtomicUsize::new(0));
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(SlowOnceFolderResponder {
            hits: Arc::clone(&scan_hits),
            slow_delay: Duration::from_millis(600),
        })
        .mount(&server)
        .await;

    let env = make_test_env(
        paths.clone(),
        RealUserHome::from_path(real_home),
        "machine-mnt-noop",
    );
    let cfg = make_daemon_cfg(paths.clone(), env, &server.uri());
    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();

    let sock_scan = sock.clone();
    let scan_task = tokio::spawn(async move {
        IpcClient::send(
            &sock_scan,
            &IpcRequest::Scan {
                root_id: Some(root.id),
            },
        )
        .await
    });

    let wait_deadline = Instant::now() + Duration::from_secs(3);
    while scan_hits.load(Ordering::SeqCst) == 0 && Instant::now() < wait_deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(scan_hits.load(Ordering::SeqCst), 1);

    // Inject a mount-table update where `/` is still mounted and only an unrelated FUSE mount
    // (such as our own `fuse.openboxsync` or an AppImage) appeared -> MUST NOT preempt the scan!
    let updated_mounts = MountTable::from_entries([
        (PathBuf::from("/"), Some("ext4".to_string())),
        (
            root_dir.join("NestedCloud"),
            Some("fuse.openboxsync".to_string()),
        ),
    ]);
    daemon.notify_mount_table_changed(updated_mounts);

    let resp = scan_task.await.unwrap().unwrap();
    assert!(
        matches!(resp, IpcResponse::Ok(IpcPayload::Ack { .. })),
        "unrelated mount change must not cancel active scan: {resp:?}"
    );
    // Exact 1 call proves the active scan finished uninterrupted instead of cancelling & retrying!
    assert_eq!(scan_hits.load(Ordering::SeqCst), 1);

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test]
async fn test_remote_events_do_not_preempt_active_low_freq_scan_and_no_duplicate_requeue() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    paths.ensure_dirs().unwrap();
    let dir1 = tmp.path().join("backup-home");
    let dir2 = tmp.path().join("backup-disk0");
    fs::create_dir_all(&dir1).unwrap();
    fs::create_dir_all(&dir2).unwrap();
    let store = Arc::new(StateStore::open_in_app_paths(&paths).unwrap());
    let mounts = MountTable::from_mount_points(["/"]);
    let root1 = initialize_sync_root(
        &store,
        &mounts,
        "box-home",
        "home",
        SyncMode::BackupUploadOnly,
        &dir1,
        None,
    )
    .unwrap();
    let root2 = initialize_sync_root(
        &store,
        &mounts,
        "box-disk0",
        "data0",
        SyncMode::BackupUploadOnly,
        &dir2,
        None,
    )
    .unwrap();
    let ops = Arc::new(OperationCoordinator::new(Arc::clone(&store)));

    // 1. Enqueue and begin a Priority 3 `LowFreqScan` on root #1.
    let op1 = ops.enqueue_low_freq_scan(root1.id, "home").unwrap();
    let claimed = store
        .claim_next_pending_operation(3, Utc::now())
        .unwrap()
        .unwrap();
    assert_eq!(claimed.id, op1.id);
    let (cancel, _progress) = ops.begin_active(&claimed);

    assert!(ops.is_low_freq_scan_active(root1.id));
    assert!(!ops.is_low_freq_scan_active(root2.id));

    // 2. While root #1's heavy scan is actively uploading, Box remote events arrive and enqueue
    //    `RemoteEventsSync` (Priority 2). It MUST NOT cancel/preempt the active `LowFreqScan`!
    let ev_op = ops.enqueue_remote_events_sync().unwrap();
    assert_eq!(ev_op.priority, OP_PRIORITY_INCREMENTAL_SYNC);
    assert!(
        !cancel.is_cancelled(),
        "RemoteEventsSync must not preempt an active Priority 3 LowFreqScan on its own upload events"
    );

    // 3. Also queue another Priority 3 root (#2); once root #1 finishes, Priority 2
    //    `RemoteEventsSync` MUST still be claimed ahead of root #2.
    let op2 = ops.enqueue_low_freq_scan(root2.id, "data0").unwrap();
    assert_ne!(op2.id, op1.id);

    // 4. Priority 1 interactive user operations MUST STILL preempt the active `LowFreqScan`.
    assert!(ops.preempt_if_lower_priority_active(
        OP_PRIORITY_INTERACTIVE,
        openboxsync_daemon::ops::PreemptReason::HigherPriority
    ));
    assert!(cancel.is_cancelled());

    let _ = ops.finish_active(claimed.id);
    store.complete_pending_operation(claimed.id).unwrap();
    assert!(!ops.is_low_freq_scan_active(root1.id));

    let next = store
        .claim_next_pending_operation(3, Utc::now())
        .unwrap()
        .unwrap();
    assert_eq!(next.id, ev_op.id);
    assert_eq!(next.op_kind, "remote_events_sync");
}

#[tokio::test]
async fn test_stale_circuit_breaker_auto_clears_across_restart_policy_ignore_and_resume_guards() {
    use openboxsync_core::db::BackupDeletePolicy;
    use openboxsync_core::ipc::{
        load_circuit_breaker_report, save_circuit_breaker_report, CircuitBreakerFolderSummary,
        CircuitBreakerReport, DaemonPhase, IgnoreRuleMutation, RecoveryAction,
    };

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    paths.ensure_dirs().unwrap();
    let real_home = tmp.path().join("real-home");
    fs::create_dir_all(&real_home).unwrap();

    let backup_dir = tmp.path().join("StudentsHome");
    fs::create_dir_all(backup_dir.join("student_a")).unwrap();
    fs::write(backup_dir.join("student_a/keep.txt"), b"keep").unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-stale-cb").unwrap();
    let mounts = MountTable::from_mount_points(["/"]);
    let root = initialize_sync_root(
        &store,
        &mounts,
        "box-home",
        "home",
        SyncMode::BackupUploadOnly,
        &backup_dir,
        None,
    )
    .unwrap();

    let now = format_utc(Utc::now());
    let make_cb = |prefix: &str, count: usize| CircuitBreakerReport {
        sync_root_id: root.id,
        root_name: "home".to_string(),
        local_root_path: backup_dir.display().to_string(),
        detected_file_deletes: count,
        already_deleted_before_trip: 0,
        total_bytes: (count as u64) * 100,
        limit: 50,
        tripped_at: now.clone(),
        topmost_missing_prefixes: vec![prefix.to_string()],
        folder_summaries: vec![CircuitBreakerFolderSummary {
            folder_path: prefix.to_string(),
            file_count: count,
            total_bytes: (count as u64) * 100,
        }],
        sample_paths: vec![format!("{prefix}/f00.txt")],
    };
    let seed_missing_tracked = |db: &StateStore, prefix: &str, id_prefix: &str, count: usize| {
        let mut items = Vec::with_capacity(count + 1);
        items.push(TrackedItem {
            box_id: format!("{id_prefix}-dir"),
            sync_root_id: root.id,
            parent_box_id: Some("box-home".to_string()),
            item_type: ItemType::Folder,
            rel_path: prefix.to_string(),
            name: prefix.rsplit('/').next().unwrap_or(prefix).to_string(),
            size: 0,
            sha1: None,
            etag: Some("ed".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: None,
        });
        for i in 0..count {
            let name = format!("f{i:03}.txt");
            items.push(TrackedItem {
                box_id: format!("{id_prefix}-{i}"),
                sync_root_id: root.id,
                parent_box_id: Some(format!("{id_prefix}-dir")),
                item_type: ItemType::File,
                rel_path: format!("{prefix}/{name}"),
                name,
                size: 100,
                sha1: Some("a".repeat(40)),
                etag: Some("ef".to_string()),
                remote_modified_at: None,
                local_mtime_ns: Some(12345),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
                remote_name: None,
            });
        }
        db.bulk_upsert_tracked_items(&items).unwrap();
    };

    // Scenario A: Stale persisted circuit breaker (missing files were already deleted/untracked
    // before restart) MUST auto-clear on daemon startup instead of trapping the daemon in Error!
    save_circuit_breaker_report(&store, &make_cb("student_a/.claude", 60)).unwrap();
    drop(store);

    let server = MockServer::start().await;
    let env = make_test_env(
        paths.clone(),
        RealUserHome::from_path(&real_home),
        "machine-stale-cb",
    );
    let daemon1 = start_daemon(make_daemon_cfg(paths.clone(), env.clone(), &server.uri()))
        .await
        .unwrap();
    let st1 = daemon1.status().await;
    assert_eq!(st1.phase, DaemonPhase::Idle);
    assert!(!st1.paused);
    assert!(st1.circuit_breaker.is_none());
    daemon1.shutdown();
    daemon1.wait().await;

    // Scenario B: Genuine missing tracked files (55 > 50) MUST stay paused across restart,
    // `Resume` must refuse to bypass it, and `RestoreCircuitBreakerFiles` must reject BackupUploadOnly!
    {
        let db = StateStore::open_in_app_paths(&paths).unwrap();
        seed_missing_tracked(&db, "student_a/ephemeral_batch", "eb", 55);
        save_circuit_breaker_report(&db, &make_cb("student_a/ephemeral_batch", 55)).unwrap();
    }
    let daemon2 = start_daemon(make_daemon_cfg(paths.clone(), env.clone(), &server.uri()))
        .await
        .unwrap();
    let sock2 = daemon2.socket_path.clone();
    let st2 = daemon2.status().await;
    assert_eq!(st2.phase, DaemonPhase::Error);
    assert!(st2.paused);
    assert!(st2.circuit_breaker.is_some());

    let resume_blocked = IpcClient::send(&sock2, &IpcRequest::Resume).await.unwrap();
    assert!(
        matches!(
            &resume_blocked,
            IpcResponse::Error { code, .. } if code == "circuit_breaker_active"
        ),
        "Resume must refuse to bypass an active genuine circuit breaker: {resume_blocked:?}"
    );
    let restore_blocked = IpcClient::send(
        &sock2,
        &IpcRequest::ApplyRecovery {
            action: RecoveryAction::RestoreCircuitBreakerFiles {
                sync_root_id: root.id,
            },
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(
            &restore_blocked,
            IpcResponse::Error { code, .. } if code == "unsupported_mode"
        ),
        "BackupUploadOnly must reject local-disk restore recovery: {restore_blocked:?}"
    );

    // Scenario C1: Raising per-root delete limit above 55 via IPC immediately clears pause & resumes!
    let pol_resp = IpcClient::send(
        &sock2,
        &IpcRequest::SetBackupDeletePolicy {
            root_id: root.id,
            policy: BackupDeletePolicy::MirrorWithLimit(100),
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(pol_resp, IpcResponse::Ok(IpcPayload::Ack { .. })),
        "unexpected policy resp: {pol_resp:?}"
    );
    let st_after_limit = daemon2.status().await;
    assert!(!st_after_limit.paused);
    assert_eq!(st_after_limit.phase, DaemonPhase::Idle);
    assert!(st_after_limit.circuit_breaker.is_none());
    daemon2.shutdown();
    daemon2.wait().await;

    // Scenario C2: Switching to `KeepOnBox` while paused immediately clears pause & resumes!
    {
        let db = StateStore::open_in_app_paths(&paths).unwrap();
        db.set_root_backup_delete_policy(root.id, BackupDeletePolicy::MirrorWithGuard)
            .unwrap();
        save_circuit_breaker_report(&db, &make_cb("student_a/ephemeral_batch", 55)).unwrap();
    }
    let daemon3 = start_daemon(make_daemon_cfg(paths.clone(), env.clone(), &server.uri()))
        .await
        .unwrap();
    let sock3 = daemon3.socket_path.clone();
    assert!(daemon3.status().await.paused);

    let keep_resp = IpcClient::send(
        &sock3,
        &IpcRequest::SetBackupDeletePolicy {
            root_id: root.id,
            policy: BackupDeletePolicy::KeepOnBox,
        },
    )
    .await
    .unwrap();
    assert!(matches!(keep_resp, IpcResponse::Ok(IpcPayload::Ack { .. })));
    let st_after_keep = daemon3.status().await;
    assert!(!st_after_keep.paused);
    assert!(st_after_keep.circuit_breaker.is_none());
    daemon3.shutdown();
    daemon3.wait().await;

    // Scenario D: Adding an ignore rule covering the missing folder untracks it and auto-unpauses!
    {
        let db = StateStore::open_in_app_paths(&paths).unwrap();
        db.set_root_backup_delete_policy(root.id, BackupDeletePolicy::MirrorWithGuard)
            .unwrap();
        save_circuit_breaker_report(&db, &make_cb("student_a/ephemeral_batch", 55)).unwrap();
    }
    let daemon4 = start_daemon(make_daemon_cfg(paths.clone(), env.clone(), &server.uri()))
        .await
        .unwrap();
    let sock4 = daemon4.socket_path.clone();
    assert!(daemon4.status().await.paused);

    let ig_resp = IpcClient::send(
        &sock4,
        &IpcRequest::UpdateIgnoreRules {
            mutation: IgnoreRuleMutation::AddRootRule {
                root_id: root.id,
                pattern: "ephemeral_batch/".to_string(),
            },
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        ig_resp,
        IpcResponse::Ok(IpcPayload::IgnoreRulesUpdated(_))
    ));
    let st_after_ignore = daemon4.status().await;
    assert!(!st_after_ignore.paused);
    assert_eq!(st_after_ignore.phase, DaemonPhase::Idle);
    assert!(st_after_ignore.circuit_breaker.is_none());
    daemon4.shutdown();
    daemon4.wait().await;

    // Scenario E: Missing files reappear on disk -> plain `Resume` auto-clears stale stop and resumes!
    {
        let db = StateStore::open_in_app_paths(&paths).unwrap();
        seed_missing_tracked(&db, "student_a/restored_dir", "rd", 55);
        save_circuit_breaker_report(&db, &make_cb("student_a/restored_dir", 55)).unwrap();
    }
    let daemon5 = start_daemon(make_daemon_cfg(paths.clone(), env.clone(), &server.uri()))
        .await
        .unwrap();
    let sock5 = daemon5.socket_path.clone();
    assert!(daemon5.status().await.paused);

    fs::create_dir_all(backup_dir.join("student_a/restored_dir")).unwrap();
    for i in 0..55usize {
        fs::write(
            backup_dir.join(format!("student_a/restored_dir/f{i:03}.txt")),
            b"back-on-disk",
        )
        .unwrap();
    }
    let resume_ok = IpcClient::send(&sock5, &IpcRequest::Resume).await.unwrap();
    assert!(
        matches!(resume_ok, IpcResponse::Ok(IpcPayload::Ack { .. })),
        "Resume should auto-clear stale circuit breaker once files reappear on disk: {resume_ok:?}"
    );
    let st_after_resume = daemon5.status().await;
    assert!(!st_after_resume.paused);
    assert!(st_after_resume.circuit_breaker.is_none());

    // Scenario F: Removing the root that owns an active circuit breaker clears the report atomically!
    {
        let db = StateStore::open_in_app_paths(&paths).unwrap();
        seed_missing_tracked(&db, "student_a/gone_for_deselect", "gd", 55);
        save_circuit_breaker_report(&db, &make_cb("student_a/gone_for_deselect", 55)).unwrap();
    }
    let rm_resp = IpcClient::send(
        &sock5,
        &IpcRequest::DeselectSyncRoot {
            root_id: root.id,
            dirty_policy: DeselectDirtyPolicyDto::DiscardLocalEdits,
            delete_local_files: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(rm_resp, IpcResponse::Ok(IpcPayload::Ack { .. })));
    let check_db = StateStore::open_in_app_paths(&paths).unwrap();
    assert!(load_circuit_breaker_report(&check_db).is_none());

    daemon5.shutdown();
    daemon5.wait().await;
}

#[tokio::test]
async fn test_per_root_circuit_breaker_isolates_paused_root_while_siblings_sync_and_smart_guard_auto_clears(
) {
    use openboxsync_core::db::BackupDeletePolicy;
    use openboxsync_core::ipc::{
        load_circuit_breaker_report_for_root, load_circuit_breaker_reports,
        save_circuit_breaker_report, CircuitBreakerFolderSummary, CircuitBreakerReport,
        DaemonPhase,
    };
    use openboxsync_core::service::{evaluate_daemon_health_check, HEALTH_EXIT_RECOVERY_NEEDED};

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("OpenBoxSync.AppImage.home"));
    let real_home = tmp.path().join("real-home");
    let home_dir = tmp.path().join("home_root");
    let ex_dir = tmp.path().join("data1_root");
    fs::create_dir_all(&real_home).unwrap();
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&ex_dir).unwrap();
    fs::write(ex_dir.join("new_experiment.txt"), b"hello-from-sibling").unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-per-root-cb").unwrap();

    let mounts = MountTable::from_mount_points(["/"]);
    let home_root = initialize_sync_root(
        &store,
        &mounts,
        "box-home",
        "home",
        SyncMode::BackupUploadOnly,
        &home_dir,
        None,
    )
    .unwrap();
    let ex_root = initialize_sync_root(
        &store,
        &mounts,
        "box-data1",
        "data1",
        SyncMode::BackupUploadOnly,
        &ex_dir,
        None,
    )
    .unwrap();

    // Seed 2,500 tracked files on `home` where 60 files under `student_a/old_run` are missing on
    // disk (exceeding default 50-file guard, while under `smart` 5% of 2,500 = 125!).
    let now_s = format_utc(Utc::now());
    fs::create_dir_all(home_dir.join("student_a/kept")).unwrap();
    let mut rows = Vec::with_capacity(2_500);
    for i in 0..60 {
        rows.push(TrackedItem {
            box_id: format!("miss-{i}"),
            sync_root_id: home_root.id,
            parent_box_id: Some("box-home".to_string()),
            item_type: ItemType::File,
            rel_path: format!("student_a/old_run/f{i:03}.txt"),
            name: format!("f{i:03}.txt"),
            size: 100,
            sha1: Some("a".repeat(40)),
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(1_000),
            local_dev: Some(1),
            local_ino: Some(i as i64 + 1),
            sync_state: SyncState::Synced,
            last_synced_at: Some(now_s.clone()),
            updated_at: now_s.clone(),
            remote_name: None,
        });
    }
    for i in 0..2_440 {
        rows.push(TrackedItem {
            box_id: format!("kept-{i}"),
            sync_root_id: home_root.id,
            parent_box_id: Some("box-home".to_string()),
            item_type: ItemType::File,
            rel_path: format!("student_a/kept/k{i:04}.txt"),
            name: format!("k{i:04}.txt"),
            size: 10,
            sha1: Some("b".repeat(40)),
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(1_000),
            local_dev: Some(1),
            local_ino: Some(10_000 + i as i64),
            sync_state: SyncState::Synced,
            last_synced_at: Some(now_s.clone()),
            updated_at: now_s.clone(),
            remote_name: None,
        });
    }
    store.bulk_upsert_tracked_items(&rows).unwrap();

    let home_cb = CircuitBreakerReport {
        sync_root_id: home_root.id,
        root_name: home_root.name.clone(),
        local_root_path: home_dir.display().to_string(),
        detected_file_deletes: 60,
        already_deleted_before_trip: 0,
        total_bytes: 6_000,
        limit: 50,
        tripped_at: now_s.clone(),
        topmost_missing_prefixes: vec!["student_a/old_run".to_string()],
        folder_summaries: vec![CircuitBreakerFolderSummary {
            folder_path: "student_a/old_run".to_string(),
            file_count: 60,
            total_bytes: 6_000,
        }],
        sample_paths: vec!["student_a/old_run/f000.txt".to_string()],
    };
    save_circuit_breaker_report(&store, &home_cb).unwrap();
    drop(store);

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/box-data1/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "entries": [] })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "entries": [{
                "id": "up-ex-1",
                "type": "file",
                "name": "new_experiment.txt",
                "size": 18,
                "sha1": "0000000000000000000000000000000000000000",
                "etag": "e1",
                "parent": { "id": "box-data1", "type": "folder" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let env = make_test_env(
        paths.clone(),
        RealUserHome::from_path(&real_home),
        "machine-per-root-cb",
    );
    let daemon = start_daemon(make_daemon_cfg(paths.clone(), env, &server.uri()))
        .await
        .unwrap();
    let sock = daemon.socket_path.clone();

    // 1. Multi-root daemon MUST NOT globally pause when `data1` is healthy, while still
    //    surfacing `home` in `circuit_breakers` and flagging health check as `circuit_breaker_tripped`.
    let st = daemon.status().await;
    assert!(!st.paused, "healthy sibling root must keep daemon unpaused");
    assert_ne!(st.phase, DaemonPhase::Error);
    assert_eq!(st.circuit_breakers.len(), 1);
    assert_eq!(st.circuit_breakers[0].sync_root_id, home_root.id);
    let verdict = evaluate_daemon_health_check(&st);
    assert!(!verdict.healthy);
    assert_eq!(verdict.exit_code, HEALTH_EXIT_RECOVERY_NEEDED);
    assert_eq!(verdict.status_code, "circuit_breaker_tripped");

    // 2. Explicit scan on paused `home` is blocked with `circuit_breaker_active`.
    let home_scan = IpcClient::send(
        &sock,
        &IpcRequest::Scan {
            root_id: Some(home_root.id),
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(&home_scan, IpcResponse::Error { code, .. } if code == "circuit_breaker_active"),
        "expected circuit_breaker_active on paused root, got {home_scan:?}"
    );

    // 3. Scanning all roots (`root_id: None`) skips paused `home` and uploads `data1`'s new file!
    let all_scan = IpcClient::send(&sock, &IpcRequest::Scan { root_id: None })
        .await
        .unwrap();
    assert!(
        matches!(all_scan, IpcResponse::Ok(IpcPayload::Ack { .. })),
        "expected healthy sibling scan to succeed, got {all_scan:?}"
    );
    {
        let db = StateStore::open_in_app_paths(&paths).unwrap();
        assert!(
            db.get_tracked_item_by_rel_path(ex_root.id, "new_experiment.txt")
                .unwrap()
                .is_some(),
            "healthy sibling root data1 must have uploaded new_experiment.txt while home was paused"
        );
        assert!(load_circuit_breaker_report_for_root(&db, home_root.id).is_some());
    }

    // 4. Switching `home` to size-aware `smart` guard (5% of 2,500 = 125 >= 60) auto-clears
    //    `home`'s safety pause cleanly!
    let smart_resp = IpcClient::send(
        &sock,
        &IpcRequest::SetBackupDeletePolicy {
            root_id: home_root.id,
            policy: BackupDeletePolicy::smart_default(),
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(smart_resp, IpcResponse::Ok(IpcPayload::Ack { .. })),
        "unexpected smart policy response: {smart_resp:?}"
    );
    let st_after = daemon.status().await;
    assert!(st_after.circuit_breakers.is_empty());
    assert!(st_after.circuit_breaker.is_none());
    {
        let db = StateStore::open_in_app_paths(&paths).unwrap();
        assert!(load_circuit_breaker_reports(&db).is_empty());
    }

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test]
async fn test_restore_circuit_breaker_cancelled_mid_loop_preserves_circuit_breaker() {
    use openboxsync_core::ipc::{
        load_circuit_breaker_report_for_root, save_circuit_breaker_report,
        CircuitBreakerFolderSummary, CircuitBreakerReport, RecoveryAction,
    };

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let root_dir = tmp.path().join("BoxRestoreCancel");
    fs::create_dir_all(&root_dir).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-cb-restore-cancel").unwrap();
    let mounts = MountTable::from_mount_points(["/"]);
    let root = initialize_sync_root(
        &store,
        &mounts,
        "0",
        "BoxRestoreCancel",
        SyncMode::ActiveTwoWay,
        &root_dir,
        None,
    )
    .unwrap();

    // Seed two missing subtrees (`MissingA` with 30 files, `MissingB` with 30 files -> 60 total > 50).
    // Even if `MissingA` completes before cancellation, `MissingB` still has 30 missing files
    // (<= 50 limit!) and MUST keep the circuit breaker intact so a subsequent sync never deletes
    // `MissingB` on Box.
    let now_s = format_utc(Utc::now());
    let mut rows = Vec::new();
    rows.push(TrackedItem {
        box_id: "fld-miss-a".to_string(),
        sync_root_id: root.id,
        parent_box_id: Some("0".to_string()),
        item_type: ItemType::Folder,
        rel_path: "MissingA".to_string(),
        name: "MissingA".to_string(),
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
    });
    rows.push(TrackedItem {
        box_id: "fld-miss-b".to_string(),
        sync_root_id: root.id,
        parent_box_id: Some("0".to_string()),
        item_type: ItemType::Folder,
        rel_path: "MissingB".to_string(),
        name: "MissingB".to_string(),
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
    });
    for i in 0..30usize {
        rows.push(TrackedItem {
            box_id: format!("fa-{i}"),
            sync_root_id: root.id,
            parent_box_id: Some("fld-miss-a".to_string()),
            item_type: ItemType::File,
            rel_path: format!("MissingA/a_{i:02}.txt"),
            name: format!("a_{i:02}.txt"),
            size: 4,
            sha1: Some(hex::encode(Sha1::digest(b"data"))),
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(1_000),
            local_dev: Some(1),
            local_ino: Some(100 + i as i64),
            sync_state: SyncState::Synced,
            last_synced_at: Some(now_s.clone()),
            updated_at: now_s.clone(),
            remote_name: None,
        });
        rows.push(TrackedItem {
            box_id: format!("fb-{i}"),
            sync_root_id: root.id,
            parent_box_id: Some("fld-miss-b".to_string()),
            item_type: ItemType::File,
            rel_path: format!("MissingB/b_{i:02}.txt"),
            name: format!("b_{i:02}.txt"),
            size: 4,
            sha1: Some(hex::encode(Sha1::digest(b"data"))),
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(1_000),
            local_dev: Some(1),
            local_ino: Some(200 + i as i64),
            sync_state: SyncState::Synced,
            last_synced_at: Some(now_s.clone()),
            updated_at: now_s.clone(),
            remote_name: None,
        });
    }
    store.bulk_upsert_tracked_items(&rows).unwrap();

    let cb = CircuitBreakerReport {
        sync_root_id: root.id,
        root_name: root.name.clone(),
        local_root_path: root_dir.display().to_string(),
        detected_file_deletes: 60,
        already_deleted_before_trip: 0,
        total_bytes: 240,
        limit: 50,
        tripped_at: now_s,
        topmost_missing_prefixes: vec!["MissingA".to_string(), "MissingB".to_string()],
        folder_summaries: vec![
            CircuitBreakerFolderSummary {
                folder_path: "MissingA".to_string(),
                file_count: 30,
                total_bytes: 120,
            },
            CircuitBreakerFolderSummary {
                folder_path: "MissingB".to_string(),
                file_count: 30,
                total_bytes: 120,
            },
        ],
        sample_paths: vec![
            "MissingA/a_00.txt".to_string(),
            "MissingB/b_00.txt".to_string(),
        ],
    };
    save_circuit_breaker_report(&store, &cb).unwrap();
    drop(store);

    let server = MockServer::start().await;
    let a_hits = Arc::new(AtomicUsize::new(0));
    let b_hits = Arc::new(AtomicUsize::new(0));

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [
                {
                    "id": "fld-miss-a",
                    "type": "folder",
                    "name": "MissingA",
                    "etag": "1",
                    "parent": { "id": "0", "type": "folder" }
                },
                {
                    "id": "fld-miss-b",
                    "type": "folder",
                    "name": "MissingB",
                    "etag": "1",
                    "parent": { "id": "0", "type": "folder" }
                }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-miss-a/items"))
        .respond_with(SlowOnceFolderResponder {
            hits: Arc::clone(&a_hits),
            slow_delay: Duration::from_millis(350),
        })
        .mount(&server)
        .await;

    let b_hits_c = Arc::clone(&b_hits);
    Mock::given(method("GET"))
        .and(path("/2.0/folders/fld-miss-b/items"))
        .respond_with(move |_req: &Request| {
            b_hits_c.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(200).set_body_json(json!({ "entries": [] }))
        })
        .mount(&server)
        .await;

    let env = make_test_env(paths.clone(), real_home, "machine-cb-restore-cancel");
    let daemon = start_daemon(make_daemon_cfg(paths.clone(), env, &server.uri()))
        .await
        .unwrap();
    let sock = daemon.socket_path.clone();

    let sock_c = sock.clone();
    let restore_task = tokio::spawn(async move {
        IpcClient::send(
            &sock_c,
            &IpcRequest::ApplyRecovery {
                action: RecoveryAction::RestoreCircuitBreakerFiles {
                    sync_root_id: root.id,
                },
            },
        )
        .await
    });

    // Wait until prefix 1 (`MissingA`) is mid-flight, then cancel via daemon shutdown.
    let wait_deadline = Instant::now() + Duration::from_secs(5);
    while a_hits.load(Ordering::SeqCst) == 0 && Instant::now() < wait_deadline {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        a_hits.load(Ordering::SeqCst) >= 1,
        "expected RestoreCircuitBreakerFiles to reach MissingA"
    );

    daemon.shutdown();
    daemon.wait().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), restore_task).await;

    assert_eq!(
        b_hits.load(Ordering::SeqCst),
        0,
        "cancellation mid-restore must stop before processing MissingB"
    );

    let check_store = StateStore::open_in_app_paths(&paths).unwrap();
    let persisted = load_circuit_breaker_report_for_root(&check_store, root.id);
    assert!(
        persisted.is_some(),
        "mid-loop cancellation of RestoreCircuitBreakerFiles must preserve the circuit breaker in SQLite"
    );
}

#[tokio::test]
async fn test_operation_coordinator_submit_and_wait_never_loses_wakeup_or_leaks_waiter() {
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let ops = Arc::new(OperationCoordinator::new(Arc::clone(&store)));

    // 1. Rapid concurrent execution race test: a tight background claimer polls SQLite continuously
    //    (even before `wake()` runs) and immediately resolves each claimed op. Because `submit_and_wait`
    //    inserts the waiter keyed by `dedup_key` BEFORE SQLite commit, zero wakeups can be lost.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_missing_waiter = Arc::new(AtomicUsize::new(0));
    let worker_store = Arc::clone(&store);
    let worker_ops = Arc::clone(&ops);
    let worker_stop = Arc::clone(&stop);
    let worker_missing = Arc::clone(&saw_missing_waiter);
    let worker = tokio::spawn(async move {
        while !worker_stop.load(Ordering::Acquire) {
            if let Ok(Some(op)) =
                worker_store.claim_next_pending_operation(OP_PRIORITY_INTERACTIVE, Utc::now())
            {
                if !worker_ops.has_live_waiter(&op.dedup_key) {
                    worker_missing.fetch_add(1, Ordering::SeqCst);
                }
                let _ = worker_store.complete_pending_operation(op.id);
                worker_ops.resolve_waiter(
                    &op.dedup_key,
                    IpcResponse::Ok(IpcPayload::Pong { pid: op.id as u32 }),
                );
            } else {
                tokio::task::yield_now().await;
            }
        }
    });

    let mut handles = Vec::new();
    for i in 0..80usize {
        let ops_c = Arc::clone(&ops);
        handles.push(tokio::spawn(async move {
            let resp = ops_c
                .submit_and_wait(
                    DurableOpPayload::ApplyRecovery {
                        action: openboxsync_core::ipc::RecoveryAction::Revalidate,
                    },
                    Some(format!("fast-op-{i}")),
                )
                .await;
            matches!(resp, IpcResponse::Ok(IpcPayload::Pong { .. }))
        }));
    }

    for h in handles {
        let ok = tokio::time::timeout(Duration::from_secs(5), h)
            .await
            .expect("submit_and_wait must never hang with a lost wakeup")
            .unwrap();
        assert!(ok, "expected Pong response from rapid worker");
    }

    stop.store(true, Ordering::Release);
    worker.await.unwrap();
    assert_eq!(
        saw_missing_waiter.load(Ordering::SeqCst),
        0,
        "waiter must always be registered before SQLite commit"
    );

    // 2. Dropped future RAII cleanup: cancelling `submit_and_wait` before resolution must remove
    //    the waiter entry immediately so `waiters` never leaks.
    let drop_fut = ops.submit_and_wait(
        DurableOpPayload::ApplyRecovery {
            action: openboxsync_core::ipc::RecoveryAction::Revalidate,
        },
        Some("dropped-waiter-op".to_string()),
    );
    let timed_out = tokio::time::timeout(Duration::from_millis(50), drop_fut).await;
    assert!(timed_out.is_err(), "unresolved op should time out and drop");

    let claimed = store
        .claim_next_pending_operation(OP_PRIORITY_INTERACTIVE, Utc::now())
        .unwrap()
        .expect("dropped submit_and_wait should still persist durable op row");
    assert!(
        !ops.has_live_waiter(&claimed.dedup_key),
        "dropping submit_and_wait future must clean up waiter map entry via RAII guard"
    );
}

#[test]
fn test_failed_work_is_tried_quickly_first_and_then_at_least_hourly() {
    let waits = |one_folder: bool| -> Vec<i64> {
        (1..=14)
            .map(|attempts| {
                let next = OperationCoordinator::compute_retry_not_before(attempts, one_folder);
                ((next - chrono::Utc::now()).num_milliseconds() + 999) / 1000
            })
            .collect()
    };
    assert_eq!(
        waits(true),
        [5, 10, 20, 40, 60, 60, 60, 60, 300, 600, 1200, 2400, 3600, 3600]
    );
    // Changes from Box concern every folder, so they never wait long.
    assert_eq!(waits(false)[..5], [5, 10, 20, 40, 60]);
    assert!(waits(false)[5..].iter().all(|secs| *secs == 60));
}
