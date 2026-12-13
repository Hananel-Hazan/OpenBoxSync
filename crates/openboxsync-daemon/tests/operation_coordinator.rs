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
    drop(store);

    let server = MockServer::start().await;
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
    drop(store);

    let server = MockServer::start().await;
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
    assert_eq!(st_after.phase, DaemonPhase::Idle);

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
            })
            .unwrap();
        save_circuit_breaker_report(
            &st_db,
            &CircuitBreakerReport {
                sync_root_id: root.id,
                root_name: "Box".to_string(),
                local_root_path: root_dir.display().to_string(),
                detected_file_deletes: 60,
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
