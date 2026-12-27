use chrono::{NaiveDate, Utc};
use openboxsync_core::db::{
    DirtyStagingState, ExclusionRuleType, NewDirtyStagingFile, StateStore, SyncMode,
};
use openboxsync_core::hydration::HydrationConfig;
use openboxsync_core::ipc::{
    DaemonPhase, DeselectDirtyPolicyDto, IpcClient, IpcPayload, IpcRequest, IpcResponse,
    PathBadgeStatus,
};
use openboxsync_core::paths::{AppPaths, RealUserHome};
use openboxsync_core::reconciler::ReconcilePolicy;
use openboxsync_core::startup::{
    effective_sync_root_path, initialize_sync_root, require_or_probe_fuse_for_tests, MountTable,
    StartupEnvironment, DEFAULT_STALE_BOXPART_AGE, ROOT_MARKER_FILENAME,
};
use openboxsync_daemon::daemon::{start_daemon, DaemonConfig};
use openboxsync_daemon::fuse_mount::OnlineOnlyMountConfig;
use openboxsync_daemon::notifications::NoopNotifier;
use openboxsync_test_support::{DummyAuth, RangeBytesResponder};
use serde_json::{json, Value};
use sha1::{Digest, Sha1};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tempfile::TempDir;
use tokio::process::Command as TokioCommand;
use wiremock::matchers::{method, path, path_regex, query_param};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

struct DynamicJsonResponder {
    body: Arc<Mutex<Value>>,
    calls: Arc<AtomicUsize>,
}

impl Respond for DynamicJsonResponder {
    fn respond(&self, _request: &Request) -> ResponseTemplate {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let payload = self.body.lock().unwrap().clone();
        ResponseTemplate::new(200).set_body_json(payload)
    }
}

struct SequencedEventsResponder {
    queue: Arc<Mutex<Vec<Value>>>,
    fallback_pos: Arc<Mutex<String>>,
}

impl Respond for SequencedEventsResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let is_now = request
            .url
            .query_pairs()
            .any(|(k, v)| k == "stream_position" && v == "now");
        if is_now {
            let pos = self.fallback_pos.lock().unwrap().clone();
            return ResponseTemplate::new(200).set_body_json(json!({
                "chunk_size": 0,
                "next_stream_position": pos,
                "entries": []
            }));
        }
        let mut q = self.queue.lock().unwrap();
        if !q.is_empty() {
            let next = q.remove(0);
            if let Some(pos) = next.get("next_stream_position").and_then(|v| v.as_str()) {
                *self.fallback_pos.lock().unwrap() = pos.to_string();
            }
            return ResponseTemplate::new(200).set_body_json(next);
        }
        let pos = self.fallback_pos.lock().unwrap().clone();
        ResponseTemplate::new(200).set_body_json(json!({
            "chunk_size": 0,
            "next_stream_position": pos,
            "entries": []
        }))
    }
}

struct RecordingRenameFolderResponder {
    folder_id: String,
    parent_id: Arc<Mutex<String>>,
    current_name: Arc<Mutex<String>>,
    recorded_bodies: Arc<Mutex<Vec<Value>>>,
}

impl Respond for RecordingRenameFolderResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
        self.recorded_bodies.lock().unwrap().push(body.clone());
        if let Some(new_name) = body.get("name").and_then(|v| v.as_str()) {
            *self.current_name.lock().unwrap() = new_name.to_string();
        }
        if let Some(new_pid) = body
            .get("parent")
            .and_then(|p| p.get("id"))
            .and_then(|v| v.as_str())
        {
            *self.parent_id.lock().unwrap() = new_pid.to_string();
        }
        let name = self.current_name.lock().unwrap().clone();
        let pid = self.parent_id.lock().unwrap().clone();
        ResponseTemplate::new(200).set_body_json(json!({
            "id": self.folder_id,
            "type": "folder",
            "name": name,
            "etag": "2",
            "item_status": "active",
            "parent": { "id": pid, "type": "folder" }
        }))
    }
}

fn sha1_hex(bytes: &[u8]) -> String {
    let mut h = Sha1::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn deterministic_bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i % 251) as u8).wrapping_mul(31))
        .collect()
}

fn make_test_env(paths: AppPaths, real_home: RealUserHome, machine_id: &str) -> StartupEnvironment {
    StartupEnvironment {
        app_paths: paths,
        real_user_home: real_home,
        machine_id: machine_id.to_string(),
        mount_table: MountTable::from_proc_mountinfo()
            .unwrap_or_else(|_| MountTable::from_mount_points(["/"])),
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
        hostname: "test-host".to_string(),
        today: Some(NaiveDate::from_ymd_opt(2026, 11, 30).unwrap()),
    }
}

fn make_daemon_config(
    paths: AppPaths,
    env: StartupEnvironment,
    mock_uri: &str,
    settle_ms: u64,
) -> DaemonConfig {
    let mut cfg = DaemonConfig::new(paths, env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.spawn_ui_on_startup = false;
    cfg.settle_debounce = Duration::from_millis(settle_ms);
    cfg.low_freq_check_interval = Duration::from_secs(3600);
    cfg.event_poll_fallback_interval = Duration::from_secs(3600);
    cfg.hydration_sweep_interval = Duration::from_millis(100);
    cfg.api_base_url = mock_uri.to_string();
    cfg.upload_base_url = mock_uri.to_string();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.notifier_override = Some(Arc::new(NoopNotifier));
    cfg.reconcile_policy = make_test_policy();
    cfg.hydration_config = HydrationConfig {
        block_size_bytes: 64 * 1024,
        ..HydrationConfig::default()
    };
    cfg.mount_config = OnlineOnlyMountConfig {
        dir_cache_ttl: Duration::from_secs(60),
        ..OnlineOnlyMountConfig::default()
    };
    cfg.use_live_mount_table = true;
    cfg
}

fn folder_entry(id: &str, name: &str, parent_id: &str) -> Value {
    json!({
        "id": id,
        "type": "folder",
        "name": name,
        "etag": "0",
        "item_status": "active",
        "parent": { "id": parent_id, "type": "folder" }
    })
}

fn file_entry(id: &str, name: &str, parent_id: &str, bytes: &[u8], mtime: &str) -> Value {
    json!({
        "id": id,
        "type": "file",
        "name": name,
        "size": bytes.len(),
        "sha1": sha1_hex(bytes),
        "etag": "0",
        "modified_at": mtime,
        "content_modified_at": mtime,
        "item_status": "active",
        "parent": { "id": parent_id, "type": "folder" }
    })
}

async fn mount_default_events(mock: &MockServer) {
    Mock::given(method("OPTIONS"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(503))
        .mount(mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "chunk_size": 0,
            "next_stream_position": "100",
            "entries": []
        })))
        .mount(mock)
        .await;
}

/// Every start begins with a comparison of the watched folders, which runs in the background.
async fn wait_for_daemon_idle(sock: &Path) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let latest = IpcClient::send(sock, &IpcRequest::Status).await;
        if let Ok(IpcResponse::Ok(IpcPayload::Status(st))) = &latest {
            if st.phase == DaemonPhase::Idle
                && st.active_operation.is_none()
                && st.queued_operations_total == 0
            {
                return;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for the daemon to settle: {latest:?}"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

async fn wait_for_mount(mountpoint: &Path, expect_mounted: bool) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        let is_mounted = MountTable::from_proc_mountinfo()
            .map(|mt| mt.has_openboxsync_fuse_mount_at(mountpoint))
            .unwrap_or(false);
        if is_mounted == expect_mounted {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    false
}

/// 1. Verifies `MakeSubtreeOnlineOnly`:
/// - dirty modified tracked file & nested `LeaveAlone` local-only file both block conversion safely;
/// - clean conversion registers parent `ExclusionRule` (`BoxItemId` + `RelPath`), unlinks clean local
///   copies & vacuums SQLite, mounts `fuse.openboxsync` reporting `st_blocks == 0` with real cloud `st_size`;
/// - sibling native folders remain plain Linux files readable offline even after daemon `Quit`;
/// - restarting the daemon passes `StartupValidator` cleanly and automatically remounts the carve-out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_make_online_only_dirty_block_0b_dehydration_native_sibling_offline_and_restart() {
    if !require_or_probe_fuse_for_tests() {
        eprintln!("skipping FUSE subfolder test: /dev/fuse or fusermount3 unavailable");
        return;
    }

    let tmp = TempDir::new().unwrap();
    let app_paths = AppPaths::from_root(tmp.path().join("OpenBoxSync.AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    app_paths.ensure_dirs().unwrap();

    let box_dir = tmp.path().join("Box");
    let store = StateStore::open_in_app_paths(&app_paths).unwrap();
    store.set_machine_id("subfolders-test-machine").unwrap();
    store.set_initialized(true).unwrap();
    let mounts = MountTable::from_proc_mountinfo().unwrap();
    let parent_root = initialize_sync_root(
        &store,
        &mounts,
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &box_dir,
        None,
    )
    .unwrap();
    drop(store);

    let notes_bytes = b"native offline sibling content\n".to_vec();
    let archive_big = Arc::new(deterministic_bytes(128 * 1024, 0x42));
    let archive_sub = Arc::new(deterministic_bytes(64 * 1024, 0x77));
    let mtime = "2026-10-01T12:00:00Z";

    let mock = MockServer::start().await;
    mount_default_events(&mock).await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [
                folder_entry("100", "Work", "0"),
                folder_entry("200", "Archive", "0")
            ],
            "total_count": 2
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/100/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [file_entry("101", "notes.txt", "100", &notes_bytes, mtime)],
            "total_count": 1
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/200/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [
                file_entry("201", "large_dataset.bin", "200", &archive_big, mtime),
                folder_entry("202", "2025", "200")
            ],
            "total_count": 2
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/202/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [file_entry("203", "report.bin", "202", &archive_sub, mtime)],
            "total_count": 1
        })))
        .mount(&mock)
        .await;

    let dl_calls_big = Arc::new(AtomicUsize::new(0));
    Mock::given(method("GET"))
        .and(path("/2.0/files/101/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::new(notes_bytes.clone()), "0".to_string())
                .with_calls(Arc::new(AtomicUsize::new(0))),
        )
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/201/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::clone(&archive_big), "0".to_string())
                .with_calls(Arc::clone(&dl_calls_big)),
        )
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/203/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::clone(&archive_sub), "0".to_string())
                .with_calls(Arc::new(AtomicUsize::new(0))),
        )
        .mount(&mock)
        .await;

    let env = make_test_env(
        app_paths.clone(),
        real_home.clone(),
        "subfolders-test-machine",
    );
    let daemon = start_daemon(make_daemon_config(
        app_paths.clone(),
        env,
        &mock.uri(),
        5000,
    ))
    .await
    .unwrap();
    let sock = daemon.socket_path.clone();

    // Initial full sync downloads Work/notes.txt and Archive/* locally.
    let sync_resp = IpcClient::send(&sock, &IpcRequest::SyncNow { root_id: None })
        .await
        .unwrap();
    assert!(matches!(sync_resp, IpcResponse::Ok(IpcPayload::Ack { .. })));
    assert_eq!(
        fs::read(box_dir.join("Work/notes.txt")).unwrap(),
        notes_bytes
    );
    assert_eq!(
        fs::read(box_dir.join("Archive/large_dataset.bin")).unwrap(),
        *archive_big
    );
    assert_eq!(
        fs::read(box_dir.join("Archive/2025/report.bin")).unwrap(),
        *archive_sub
    );

    wait_for_daemon_idle(&sock).await;

    let archive_dir = box_dir.join("Archive");

    // Dirty pre-check A: unsynced local edit inside Archive MUST block MakeSubtreeOnlineOnly!
    let orig_meta = fs::metadata(archive_dir.join("large_dataset.bin")).unwrap();
    let orig_mtime = orig_meta.modified().unwrap();
    fs::write(
        archive_dir.join("large_dataset.bin"),
        b"unsynced local draft",
    )
    .unwrap();

    let blocked = IpcClient::send(
        &sock,
        &IpcRequest::MakeSubtreeOnlineOnly {
            path: archive_dir.display().to_string(),
        },
    )
    .await
    .unwrap();
    match blocked {
        IpcResponse::Ok(IpcPayload::DirtyFilesBlocked { dirty_paths, .. }) => {
            assert!(dirty_paths.contains(&"Archive/large_dataset.bin".to_string()));
        }
        other => panic!("expected DirtyFilesBlocked, got {other:?}"),
    }
    assert!(!MountTable::from_proc_mountinfo()
        .unwrap()
        .has_openboxsync_fuse_mount_at(&archive_dir));

    // Restore clean exact file bytes + mtime.
    fs::write(
        archive_dir.join("large_dataset.bin"),
        archive_big.as_slice(),
    )
    .unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(archive_dir.join("large_dataset.bin"))
        .unwrap()
        .set_modified(orig_mtime)
        .unwrap();

    // Dirty pre-check B: nested `LeaveAlone` (`RelPath`-excluded) local-only file MUST ALSO block!
    let leave_alone_file = archive_dir.join("keep_local_only.txt");
    fs::write(&leave_alone_file, b"precious local-only file").unwrap();
    let store_check = StateStore::open_in_app_paths(&app_paths).unwrap();
    let leave_rule = store_check
        .add_exclusion_rule(
            parent_root.id,
            ExclusionRuleType::RelPath,
            "Archive/keep_local_only.txt",
        )
        .unwrap();
    let blocked_leave = IpcClient::send(
        &sock,
        &IpcRequest::MakeSubtreeOnlineOnly {
            path: archive_dir.display().to_string(),
        },
    )
    .await
    .unwrap();
    match blocked_leave {
        IpcResponse::Ok(IpcPayload::DirtyFilesBlocked { dirty_paths, .. }) => {
            assert!(dirty_paths.contains(&"Archive/keep_local_only.txt".to_string()));
        }
        other => panic!("expected DirtyFilesBlocked for LeaveAlone file, got {other:?}"),
    }
    assert!(leave_alone_file.exists());
    fs::remove_file(&leave_alone_file).unwrap();
    store_check.remove_exclusion_rule(leave_rule.id).unwrap();

    // Clean MakeSubtreeOnlineOnly succeeds!
    let ok_resp = IpcClient::send(
        &sock,
        &IpcRequest::MakeSubtreeOnlineOnly {
            path: archive_dir.display().to_string(),
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::RootUpdated {
        root: child_summary,
        ..
    }) = ok_resp
    else {
        panic!("expected RootUpdated, got {ok_resp:?}");
    };
    assert_eq!(child_summary.sync_mode, SyncMode::OnlineOnly);
    assert_eq!(child_summary.box_folder_id, "200");
    assert!(!child_summary.watched_by_inotify);

    assert!(wait_for_mount(&archive_dir, true).await);

    // Verify parent ExclusionRules (`BoxItemId` + `RelPath`) and zero tracked rows under Archive.
    let parent_rules = store_check.list_exclusion_rules(parent_root.id).unwrap();
    assert!(parent_rules
        .iter()
        .any(|r| r.rule_type == ExclusionRuleType::BoxItemId && r.pattern == "200"));
    assert!(parent_rules
        .iter()
        .any(|r| r.rule_type == ExclusionRuleType::RelPath && r.pattern == "Archive"));
    assert!(store_check
        .list_tracked_items_under_prefix(parent_root.id, "Archive")
        .unwrap()
        .is_empty());

    // Verify QueryPathBadges BEFORE hydrating: Work/notes.txt = Offline, Archive = OnlineOnly, Box = PartialOffline.
    // Box counts as syncing until the edits made above have been looked at (5 s debounce).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    let badges = loop {
        let IpcResponse::Ok(IpcPayload::PathBadges(badges)) = IpcClient::send(
            &sock,
            &IpcRequest::QueryPathBadges {
                paths: vec![
                    box_dir.display().to_string(),
                    box_dir.join("Work/notes.txt").display().to_string(),
                    archive_dir.display().to_string(),
                    archive_dir.join("large_dataset.bin").display().to_string(),
                ],
            },
        )
        .await
        .unwrap() else {
            panic!("expected PathBadges");
        };
        if badges[0].status != PathBadgeStatus::Syncing || tokio::time::Instant::now() >= deadline {
            break badges;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(badges[0].status, PathBadgeStatus::PartialOffline);
    assert_eq!(badges[1].status, PathBadgeStatus::Offline);
    assert_eq!(badges[2].status, PathBadgeStatus::OnlineOnly);
    assert_eq!(badges[3].status, PathBadgeStatus::OnlineOnly);

    // Verify FUSE stat reports real cloud st_size AND 0 B on-disk blocks (`st_blocks == 0`).
    let stat_big = fs::metadata(archive_dir.join("large_dataset.bin")).unwrap();
    assert_eq!(stat_big.len(), archive_big.len() as u64);
    assert_eq!(stat_big.blocks(), 0);

    // On-demand read streams exact bytes through `/dev/fuse`.
    let read_back = fs::read(archive_dir.join("large_dataset.bin")).unwrap();
    assert_eq!(read_back, *archive_big);
    assert_eq!(
        fs::read(archive_dir.join("2025/report.bin")).unwrap(),
        *archive_sub
    );

    // Shut down daemon completely: Archive unmounts to 0 B, while Work/notes.txt stays native offline!
    let quit_resp = IpcClient::send(&sock, &IpcRequest::Quit).await.unwrap();
    assert!(matches!(quit_resp, IpcResponse::Ok(IpcPayload::Ack { .. })));
    daemon.wait().await;

    assert!(wait_for_mount(&archive_dir, false).await);
    assert_eq!(
        fs::read(box_dir.join("Work/notes.txt")).unwrap(),
        notes_bytes
    );
    assert!(!archive_dir.join("large_dataset.bin").exists());
    assert!(archive_dir.join(ROOT_MARKER_FILENAME).is_file());

    // Restart daemon on the same AppPaths: StartupValidator passes cleanly and remounts Archive!
    let env2 = make_test_env(
        app_paths.clone(),
        real_home.clone(),
        "subfolders-test-machine",
    );
    let daemon2 = start_daemon(make_daemon_config(app_paths, env2, &mock.uri(), 5000))
        .await
        .unwrap();
    wait_for_daemon_idle(&daemon2.socket_path).await;
    let st2 = daemon2.status().await;
    assert_eq!(st2.phase, DaemonPhase::Idle);
    assert!(st2.recovery_issues.is_empty());
    assert!(wait_for_mount(&archive_dir, true).await);
    assert_eq!(
        fs::metadata(archive_dir.join("large_dataset.bin"))
            .unwrap()
            .len(),
        archive_big.len() as u64
    );

    daemon2.shutdown();
    daemon2.wait().await;
    assert!(wait_for_mount(&archive_dir, false).await);
}

/// 2. Verifies mount-boundary-safe per-directory `NonRecursive` `inotify` watching:
/// - dynamically watches newly created real nested subdirectories (`Work/NewProject/Sub`) and
///   uploads writes automatically to Box;
/// - strictly skips `ExclusionRule` prefixes AND active carved-out `fuse.openboxsync` mounts;
/// - reading/listing inside the carved-out FUSE mount never triggers parent root syncs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_mount_safe_non_recursive_inotify_dynamic_subdirs_and_fuse_isolation() {
    if !require_or_probe_fuse_for_tests() {
        eprintln!("skipping FUSE inotify test: /dev/fuse or fusermount3 unavailable");
        return;
    }

    let tmp = TempDir::new().unwrap();
    let app_paths = AppPaths::from_root(tmp.path().join("app.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    app_paths.ensure_dirs().unwrap();

    let box_dir = tmp.path().join("Box");
    let store = StateStore::open_in_app_paths(&app_paths).unwrap();
    store.set_machine_id("inotify-fuse-machine").unwrap();
    store.set_initialized(true).unwrap();
    let mounts = MountTable::from_proc_mountinfo().unwrap();
    let parent_root = initialize_sync_root(
        &store,
        &mounts,
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &box_dir,
        None,
    )
    .unwrap();
    store
        .add_exclusion_rule(parent_root.id, ExclusionRuleType::RelPath, "LocalIgnored")
        .unwrap();
    fs::create_dir_all(box_dir.join("LocalIgnored/Inner")).unwrap();
    drop(store);

    let archive_data = Arc::new(deterministic_bytes(32 * 1024, 0x19));
    let mtime = "2026-10-01T12:00:00Z";
    let mock = MockServer::start().await;
    mount_default_events(&mock).await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [
                folder_entry("100", "Work", "0"),
                folder_entry("200", "Archive", "0")
            ],
            "total_count": 2
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/100/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [],
            "total_count": 0
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/200/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [file_entry("201", "clip.bin", "200", &archive_data, mtime)],
            "total_count": 1
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/201/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::clone(&archive_data), "0".to_string())
                .with_calls(Arc::new(AtomicUsize::new(0))),
        )
        .mount(&mock)
        .await;

    // Folder creation + file upload mocks for dynamic subdirectory test.
    let created_folders = Arc::new(Mutex::new(HashMap::<String, String>::new()));
    let next_folder_id = Arc::new(AtomicUsize::new(500));
    let cf_for_resp = Arc::clone(&created_folders);
    let nfid = Arc::clone(&next_folder_id);
    Mock::given(method("POST"))
        .and(path("/2.0/folders"))
        .respond_with(move |req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let name = body
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("folder")
                .to_string();
            let pid = body
                .get("parent")
                .and_then(|p| p.get("id"))
                .and_then(|v| v.as_str())
                .unwrap_or("0")
                .to_string();
            let id = nfid.fetch_add(1, Ordering::SeqCst).to_string();
            cf_for_resp.lock().unwrap().insert(name.clone(), id.clone());
            ResponseTemplate::new(201).set_body_json(folder_entry(&id, &name, &pid))
        })
        .mount(&mock)
        .await;

    let upload_calls = Arc::new(AtomicUsize::new(0));
    let uc = Arc::clone(&upload_calls);
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(move |_req: &Request| {
            let n = uc.fetch_add(1, Ordering::SeqCst);
            let payload = b"hello from dynamic subdir";
            ResponseTemplate::new(201).set_body_json(json!({
                "total_count": 1,
                "entries": [file_entry(&format!("900{n}"), "live.txt", "501", payload, mtime)]
            }))
        })
        .mount(&mock)
        .await;

    let env = make_test_env(app_paths.clone(), real_home, "inotify-fuse-machine");
    let daemon = start_daemon(make_daemon_config(app_paths, env, &mock.uri(), 150))
        .await
        .unwrap();
    let sock = daemon.socket_path.clone();

    // Sync initial structure & carve out Archive as OnlineOnly.
    assert!(matches!(
        IpcClient::send(&sock, &IpcRequest::SyncNow { root_id: None })
            .await
            .unwrap(),
        IpcResponse::Ok(IpcPayload::Ack { .. })
    ));
    let archive_dir = box_dir.join("Archive");
    assert!(matches!(
        IpcClient::send(
            &sock,
            &IpcRequest::MakeSubtreeOnlineOnly {
                path: archive_dir.display().to_string(),
            }
        )
        .await
        .unwrap(),
        IpcResponse::Ok(IpcPayload::RootUpdated { .. })
    ));
    assert!(wait_for_mount(&archive_dir, true).await);

    // Wait past post-sync self-echo suppression (2s).
    tokio::time::sleep(Duration::from_millis(2200)).await;

    let canon_box = fs::canonicalize(&box_dir).unwrap();
    let watched_dirs = daemon.watched_dir_paths(parent_root.id);
    assert!(watched_dirs.contains(&canon_box));
    assert!(watched_dirs.contains(&canon_box.join("Work")));
    assert!(!watched_dirs
        .iter()
        .any(|p| p.ends_with("Archive") || p.starts_with(canon_box.join("Archive"))));
    assert!(!watched_dirs
        .iter()
        .any(|p| p.ends_with("LocalIgnored") || p.ends_with("Inner")));

    // Reading/listing inside carved-out FUSE mount & writing inside excluded LocalIgnored
    // must NOT trigger any parent root uploads!
    assert_eq!(
        fs::read(archive_dir.join("clip.bin")).unwrap(),
        *archive_data
    );
    fs::write(box_dir.join("LocalIgnored/Inner/skip.txt"), b"excluded").unwrap();
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert_eq!(upload_calls.load(Ordering::SeqCst), 0);

    // Dynamically create nested real subdirectories inside Work -> watcher MUST attach NonRecursive watches!
    let dynamic_sub = box_dir.join("Work/NewProject/Sub");
    fs::create_dir_all(&dynamic_sub).unwrap();

    let watch_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < watch_deadline {
        if daemon
            .watched_dir_paths(parent_root.id)
            .contains(&canon_box.join("Work/NewProject/Sub"))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(daemon
        .watched_dir_paths(parent_root.id)
        .contains(&canon_box.join("Work/NewProject/Sub")));

    // Write a new file inside the dynamically watched leaf dir -> inotify triggers upload!
    fs::write(dynamic_sub.join("live.txt"), b"hello from dynamic subdir").unwrap();
    let upload_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < upload_deadline {
        if upload_calls.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        upload_calls.load(Ordering::SeqCst) >= 1,
        "expected dynamic NonRecursive inotify watch to trigger upload of Work/NewProject/Sub/live.txt"
    );

    daemon.shutdown();
    daemon.wait().await;
    assert!(wait_for_mount(&archive_dir, false).await);
}

/// 3. Verifies explicit `RenameOnlineOnlyRoot` (unmount -> Box `PUT` -> local rename & parent
/// exclusion update -> remount) AND automatic `/2.0/events` remote `ITEM_RENAME` (idempotent echo)
/// + `ITEM_MOVE` healing into a nested parent subfolder.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_rename_online_only_root_and_remote_events_auto_heal() {
    if !require_or_probe_fuse_for_tests() {
        eprintln!("skipping FUSE rename test: /dev/fuse or fusermount3 unavailable");
        return;
    }

    let tmp = TempDir::new().unwrap();
    let app_paths = AppPaths::from_root(tmp.path().join("app.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    app_paths.ensure_dirs().unwrap();

    let box_dir = tmp.path().join("Box");
    let store = StateStore::open_in_app_paths(&app_paths).unwrap();
    store.set_machine_id("rename-heal-machine").unwrap();
    store.set_initialized(true).unwrap();
    let mounts = MountTable::from_proc_mountinfo().unwrap();
    let parent_root = initialize_sync_root(
        &store,
        &mounts,
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &box_dir,
        None,
    )
    .unwrap();
    drop(store);

    let archive_data = Arc::new(deterministic_bytes(16 * 1024, 0x55));
    let mtime = "2026-10-01T12:00:00Z";
    let mock = MockServer::start().await;

    let events_queue = Arc::new(Mutex::new(Vec::<Value>::new()));
    let fallback_pos = Arc::new(Mutex::new("100".to_string()));
    Mock::given(method("OPTIONS"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(SequencedEventsResponder {
            queue: Arc::clone(&events_queue),
            fallback_pos: Arc::clone(&fallback_pos),
        })
        .mount(&mock)
        .await;

    let root_items_body = Arc::new(Mutex::new(json!({
        "entries": [
            folder_entry("100", "Work", "0"),
            folder_entry("200", "Archive", "0")
        ],
        "total_count": 2
    })));
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(DynamicJsonResponder {
            body: Arc::clone(&root_items_body),
            calls: Arc::new(AtomicUsize::new(0)),
        })
        .mount(&mock)
        .await;

    let work_items_body = Arc::new(Mutex::new(json!({
        "entries": [],
        "total_count": 0
    })));
    Mock::given(method("GET"))
        .and(path("/2.0/folders/100/items"))
        .respond_with(DynamicJsonResponder {
            body: Arc::clone(&work_items_body),
            calls: Arc::new(AtomicUsize::new(0)),
        })
        .mount(&mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/200/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [file_entry("201", "vault.bin", "200", &archive_data, mtime)],
            "total_count": 1
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/201/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::clone(&archive_data), "0".to_string())
                .with_calls(Arc::new(AtomicUsize::new(0))),
        )
        .mount(&mock)
        .await;

    let folder_200_name = Arc::new(Mutex::new("Archive".to_string()));
    let folder_200_parent = Arc::new(Mutex::new("0".to_string()));
    let put_bodies = Arc::new(Mutex::new(Vec::<Value>::new()));
    Mock::given(method("PUT"))
        .and(path("/2.0/folders/200"))
        .respond_with(RecordingRenameFolderResponder {
            folder_id: "200".to_string(),
            parent_id: Arc::clone(&folder_200_parent),
            current_name: Arc::clone(&folder_200_name),
            recorded_bodies: Arc::clone(&put_bodies),
        })
        .mount(&mock)
        .await;

    let env = make_test_env(app_paths.clone(), real_home, "rename-heal-machine");
    let daemon = start_daemon(make_daemon_config(
        app_paths.clone(),
        env,
        &mock.uri(),
        5000,
    ))
    .await
    .unwrap();
    let sock = daemon.socket_path.clone();

    // Initial sync & carve out Archive -> OnlineOnly.
    assert!(matches!(
        IpcClient::send(&sock, &IpcRequest::SyncNow { root_id: None })
            .await
            .unwrap(),
        IpcResponse::Ok(IpcPayload::Ack { .. })
    ));
    let archive_dir = box_dir.join("Archive");
    let IpcResponse::Ok(IpcPayload::RootUpdated {
        root: child_summary,
        ..
    }) = IpcClient::send(
        &sock,
        &IpcRequest::MakeSubtreeOnlineOnly {
            path: archive_dir.display().to_string(),
        },
    )
    .await
    .unwrap()
    else {
        panic!("expected RootUpdated on MakeSubtreeOnlineOnly");
    };
    assert!(wait_for_mount(&archive_dir, true).await);

    // Part A: Explicit `RenameOnlineOnlyRoot` Archive -> ColdArchive (by numeric root_id!).
    *root_items_body.lock().unwrap() = json!({
        "entries": [
            folder_entry("100", "Work", "0"),
            folder_entry("200", "ColdArchive", "0")
        ],
        "total_count": 2
    });
    let rename_resp = IpcClient::send(
        &sock,
        &IpcRequest::RenameOnlineOnlyRoot {
            root_or_path: child_summary.id.to_string(),
            new_name: "ColdArchive".to_string(),
            new_parent_path: None,
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::RootUpdated { root: renamed, .. }) = rename_resp else {
        panic!("expected RootUpdated on RenameOnlineOnlyRoot, got {rename_resp:?}");
    };
    assert_eq!(renamed.id, child_summary.id);
    assert_eq!(renamed.name, "ColdArchive");
    let cold_dir = box_dir.join("ColdArchive");
    assert_eq!(PathBuf::from(&renamed.effective_path), cold_dir);
    assert_eq!(put_bodies.lock().unwrap().len(), 1);
    assert_eq!(put_bodies.lock().unwrap()[0]["name"], json!("ColdArchive"));

    assert!(wait_for_mount(&archive_dir, false).await);
    assert!(wait_for_mount(&cold_dir, true).await);
    assert!(!archive_dir.exists());
    assert_eq!(fs::read(cold_dir.join("vault.bin")).unwrap(), *archive_data);

    let store_check = StateStore::open_in_app_paths(&app_paths).unwrap();
    let rules_a = store_check.list_exclusion_rules(parent_root.id).unwrap();
    assert!(rules_a
        .iter()
        .any(|r| r.rule_type == ExclusionRuleType::RelPath && r.pattern == "ColdArchive"));
    assert!(!rules_a
        .iter()
        .any(|r| r.rule_type == ExclusionRuleType::RelPath && r.pattern == "Archive"));
    assert!(rules_a
        .iter()
        .any(|r| r.rule_type == ExclusionRuleType::BoxItemId && r.pattern == "200"));

    // Part B: Self-echo ITEM_RENAME for ColdArchive must be a clean zero-op!
    events_queue.lock().unwrap().push(json!({
        "chunk_size": 1,
        "next_stream_position": "101",
        "entries": [{
            "event_id": "ev-echo",
            "event_type": "ITEM_RENAME",
            "source": {
                "id": "200",
                "type": "folder",
                "name": "ColdArchive",
                "parent": { "id": "0", "type": "folder", "name": "All Files" },
                "path_collection": {
                    "total_count": 1,
                    "entries": [{ "id": "0", "type": "folder", "name": "All Files" }]
                }
            }
        }]
    }));
    assert!(matches!(
        IpcClient::send(&sock, &IpcRequest::SyncNow { root_id: None })
            .await
            .unwrap(),
        IpcResponse::Ok(IpcPayload::Ack { .. })
    ));
    assert!(wait_for_mount(&cold_dir, true).await);

    // Part C: Remote `/2.0/events` ITEM_MOVE + rename into `Work/MovedVault`!
    *root_items_body.lock().unwrap() = json!({
        "entries": [folder_entry("100", "Work", "0")],
        "total_count": 1
    });
    *work_items_body.lock().unwrap() = json!({
        "entries": [folder_entry("200", "MovedVault", "100")],
        "total_count": 1
    });
    events_queue.lock().unwrap().push(json!({
        "chunk_size": 1,
        "next_stream_position": "102",
        "entries": [{
            "event_id": "ev-move-vault",
            "event_type": "ITEM_MOVE",
            "source": {
                "id": "200",
                "type": "folder",
                "name": "MovedVault",
                "parent": { "id": "100", "type": "folder", "name": "Work" },
                "path_collection": {
                    "total_count": 2,
                    "entries": [
                        { "id": "0", "type": "folder", "name": "All Files" },
                        { "id": "100", "type": "folder", "name": "Work" }
                    ]
                }
            }
        }]
    }));
    assert!(matches!(
        IpcClient::send(&sock, &IpcRequest::SyncNow { root_id: None })
            .await
            .unwrap(),
        IpcResponse::Ok(IpcPayload::Ack { .. })
    ));

    let moved_dir = box_dir.join("Work/MovedVault");
    assert!(wait_for_mount(&cold_dir, false).await);
    assert!(wait_for_mount(&moved_dir, true).await);
    assert!(!cold_dir.exists());
    assert_eq!(
        fs::read(moved_dir.join("vault.bin")).unwrap(),
        *archive_data
    );

    let healed_root = store_check
        .get_sync_root(child_summary.id)
        .unwrap()
        .unwrap();
    assert_eq!(healed_root.name, "MovedVault");
    assert_eq!(effective_sync_root_path(&healed_root), moved_dir);

    let rules_c = store_check.list_exclusion_rules(parent_root.id).unwrap();
    assert!(rules_c
        .iter()
        .any(|r| r.rule_type == ExclusionRuleType::RelPath && r.pattern == "Work/MovedVault"));
    assert!(!rules_c
        .iter()
        .any(|r| r.rule_type == ExclusionRuleType::RelPath && r.pattern == "ColdArchive"));
    assert!(!daemon
        .watched_dir_paths(parent_root.id)
        .iter()
        .any(|p| p.ends_with("MovedVault")));

    daemon.shutdown();
    daemon.wait().await;
    assert!(wait_for_mount(&moved_dir, false).await);
}

/// 4. Verifies parent `MoveSyncRoot` & `DeselectSyncRoot` with multiple nested `OnlineOnly`
/// carve-outs at different depths (deepest-first unmount/remount + dirty-blocked safety) AND
/// verifies disk-vs-disk `paths_overlap` remains strictly forbidden.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_parent_move_and_deselect_with_nested_online_only_carve_outs_and_overlap_guard() {
    if !require_or_probe_fuse_for_tests() {
        eprintln!("skipping FUSE parent move/deselect test: /dev/fuse or fusermount3 unavailable");
        return;
    }

    let tmp = TempDir::new().unwrap();
    let app_paths = AppPaths::from_root(tmp.path().join("app.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    app_paths.ensure_dirs().unwrap();

    let box_dir = tmp.path().join("Box");
    let store = StateStore::open_in_app_paths(&app_paths).unwrap();
    store.set_machine_id("parent-lifecycle-machine").unwrap();
    store.set_initialized(true).unwrap();
    let mounts = MountTable::from_proc_mountinfo().unwrap();
    let parent_root = initialize_sync_root(
        &store,
        &mounts,
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &box_dir,
        None,
    )
    .unwrap();
    drop(store);

    let work_bytes = b"work native file".to_vec();
    let archive_bytes = Arc::new(deterministic_bytes(16 * 1024, 0x31));
    let deep_bytes = Arc::new(deterministic_bytes(24 * 1024, 0x62));
    let mtime = "2026-10-01T12:00:00Z";

    let mock = MockServer::start().await;
    mount_default_events(&mock).await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [
                folder_entry("100", "Work", "0"),
                folder_entry("200", "Archive", "0"),
                folder_entry("300", "Projects", "0")
            ],
            "total_count": 3
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/100/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [file_entry("101", "notes.txt", "100", &work_bytes, mtime)],
            "total_count": 1
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/200/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [file_entry("201", "a.bin", "200", &archive_bytes, mtime)],
            "total_count": 1
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/300/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [folder_entry("301", "DeepMedia", "300")],
            "total_count": 1
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/301/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [file_entry("302", "video.bin", "301", &deep_bytes, mtime)],
            "total_count": 1
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/101/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::new(work_bytes.clone()), "0".to_string())
                .with_calls(Arc::new(AtomicUsize::new(0))),
        )
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/201/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::clone(&archive_bytes), "0".to_string())
                .with_calls(Arc::new(AtomicUsize::new(0))),
        )
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/302/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::clone(&deep_bytes), "0".to_string())
                .with_calls(Arc::new(AtomicUsize::new(0))),
        )
        .mount(&mock)
        .await;

    let env = make_test_env(app_paths.clone(), real_home, "parent-lifecycle-machine");
    let daemon = start_daemon(make_daemon_config(
        app_paths.clone(),
        env,
        &mock.uri(),
        5000,
    ))
    .await
    .unwrap();
    let sock = daemon.socket_path.clone();

    assert!(matches!(
        IpcClient::send(&sock, &IpcRequest::SyncNow { root_id: None })
            .await
            .unwrap(),
        IpcResponse::Ok(IpcPayload::Ack { .. })
    ));

    // Disk-vs-disk nested overlap MUST remain forbidden over IPC!
    let overlap_err = IpcClient::send(
        &sock,
        &IpcRequest::UpsertSyncRoot {
            box_folder_id: "100".to_string(),
            name: "Work".to_string(),
            sync_mode: SyncMode::LowFreqClone,
            local_path: box_dir.join("Work").display().to_string(),
            local_override_path: None,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        overlap_err,
        IpcResponse::Error { ref code, .. } if code == "invalid_path"
    ));

    // Carve out TWO nested OnlineOnly roots at depth +1 and depth +2.
    let archive_dir = box_dir.join("Archive");
    let deep_dir = box_dir.join("Projects/DeepMedia");
    for p in [&archive_dir, &deep_dir] {
        assert!(matches!(
            IpcClient::send(
                &sock,
                &IpcRequest::MakeSubtreeOnlineOnly {
                    path: p.display().to_string(),
                }
            )
            .await
            .unwrap(),
            IpcResponse::Ok(IpcPayload::RootUpdated { .. })
        ));
        assert!(wait_for_mount(p, true).await);
    }

    // Move parent `Box` -> `MovedBox`: both nested OnlineOnly carve-outs unmount deepest-first,
    // move cleanly, and remount at their new paths!
    let moved_box = tmp.path().join("MovedBox");
    let move_resp = IpcClient::send(
        &sock,
        &IpcRequest::MoveSyncRoot {
            root_id: parent_root.id,
            new_path: moved_box.display().to_string(),
            as_override: false,
            move_existing_files: true,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        move_resp,
        IpcResponse::Ok(IpcPayload::RootUpdated { .. })
    ));

    let moved_archive = moved_box.join("Archive");
    let moved_deep = moved_box.join("Projects/DeepMedia");
    assert!(wait_for_mount(&archive_dir, false).await);
    assert!(wait_for_mount(&deep_dir, false).await);
    assert!(wait_for_mount(&moved_archive, true).await);
    assert!(wait_for_mount(&moved_deep, true).await);
    assert!(!box_dir.exists());
    assert_eq!(
        fs::read(moved_box.join("Work/notes.txt")).unwrap(),
        work_bytes
    );
    assert_eq!(
        fs::read(moved_archive.join("a.bin")).unwrap(),
        *archive_bytes
    );
    assert_eq!(fs::read(moved_deep.join("video.bin")).unwrap(), *deep_bytes);

    let watched_after_move = daemon.watched_dir_paths(parent_root.id);
    let canon_moved = fs::canonicalize(&moved_box).unwrap();
    assert!(watched_after_move.contains(&canon_moved.join("Work")));
    assert!(watched_after_move.contains(&canon_moved.join("Projects")));
    assert!(!watched_after_move
        .iter()
        .any(|p| p.ends_with("Archive") || p.ends_with("DeepMedia")));

    // Parent DeselectSyncRoot with AbortIfDirty while parent has an unsynced local file MUST abort
    // cleanly WITHOUT unmounting nested OnlineOnly children!
    fs::write(moved_box.join("Work/unsynced_edit.txt"), b"keep me").unwrap();
    let deselect_blocked = IpcClient::send(
        &sock,
        &IpcRequest::DeselectSyncRoot {
            root_id: parent_root.id,
            dirty_policy: DeselectDirtyPolicyDto::AbortIfDirty,
            delete_local_files: true,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        deselect_blocked,
        IpcResponse::Ok(IpcPayload::DirtyFilesBlocked { .. })
    ));
    assert!(wait_for_mount(&moved_archive, true).await);
    assert!(wait_for_mount(&moved_deep, true).await);

    // Clean parent DeselectSyncRoot unmounts both nested OnlineOnly mounts deepest-first and removes MovedBox.
    let deselect_ok = IpcClient::send(
        &sock,
        &IpcRequest::DeselectSyncRoot {
            root_id: parent_root.id,
            dirty_policy: DeselectDirtyPolicyDto::DiscardLocalEdits,
            delete_local_files: true,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        deselect_ok,
        IpcResponse::Ok(IpcPayload::Ack { .. })
    ));
    assert!(wait_for_mount(&moved_archive, false).await);
    assert!(wait_for_mount(&moved_deep, false).await);
    assert!(!moved_box.exists());

    let store_check = StateStore::open_in_app_paths(&app_paths).unwrap();
    assert!(store_check.list_sync_roots().unwrap().is_empty());

    daemon.shutdown();
    daemon.wait().await;
}

/// 5. Verifies `RestoreSubtreeLocal`:
/// - blocks cleanly when the carved-out `OnlineOnly` root has an unsynced dirty staged file;
/// - once clean, unmounts FUSE, removes child carve-out & parent exclusions, removes child marker,
///   hydrates files back onto native disk inside the parent root, and re-attaches `inotify` watches!
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_restore_subtree_local_dirty_staging_guard_and_rehydration() {
    if !require_or_probe_fuse_for_tests() {
        eprintln!("skipping FUSE restore-local test: /dev/fuse or fusermount3 unavailable");
        return;
    }

    let tmp = TempDir::new().unwrap();
    let app_paths = AppPaths::from_root(tmp.path().join("app.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    app_paths.ensure_dirs().unwrap();

    let box_dir = tmp.path().join("Box");
    let store = StateStore::open_in_app_paths(&app_paths).unwrap();
    store.set_machine_id("restore-local-machine").unwrap();
    store.set_initialized(true).unwrap();
    let mounts = MountTable::from_proc_mountinfo().unwrap();
    let parent_root = initialize_sync_root(
        &store,
        &mounts,
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &box_dir,
        None,
    )
    .unwrap();
    drop(store);

    let archive_bytes = Arc::new(deterministic_bytes(48 * 1024, 0x91));
    let mtime = "2026-10-01T12:00:00Z";
    let mock = MockServer::start().await;
    mount_default_events(&mock).await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [folder_entry("200", "Archive", "0")],
            "total_count": 1
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/200/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [file_entry("201", "restored.bin", "200", &archive_bytes, mtime)],
            "total_count": 1
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/201/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::clone(&archive_bytes), "0".to_string())
                .with_calls(Arc::new(AtomicUsize::new(0))),
        )
        .mount(&mock)
        .await;

    let env = make_test_env(app_paths.clone(), real_home, "restore-local-machine");
    let daemon = start_daemon(make_daemon_config(
        app_paths.clone(),
        env,
        &mock.uri(),
        5000,
    ))
    .await
    .unwrap();
    let sock = daemon.socket_path.clone();

    assert!(matches!(
        IpcClient::send(&sock, &IpcRequest::SyncNow { root_id: None })
            .await
            .unwrap(),
        IpcResponse::Ok(IpcPayload::Ack { .. })
    ));

    let archive_dir = box_dir.join("Archive");
    let IpcResponse::Ok(IpcPayload::RootUpdated {
        root: child_summary,
        ..
    }) = IpcClient::send(
        &sock,
        &IpcRequest::MakeSubtreeOnlineOnly {
            path: archive_dir.display().to_string(),
        },
    )
    .await
    .unwrap()
    else {
        panic!("expected RootUpdated");
    };
    assert!(wait_for_mount(&archive_dir, true).await);

    // Record an unsynced dirty staged file on the OnlineOnly child -> RestoreSubtreeLocal MUST block!
    let store_check = StateStore::open_in_app_paths(&app_paths).unwrap();
    let staging_file = app_paths.tmp_dir().join("pending_stage.bin");
    fs::write(&staging_file, b"unsynced offline edit").unwrap();
    let dirty_row = store_check
        .upsert_dirty_staging_file(&NewDirtyStagingFile {
            sync_root_id: child_summary.id,
            rel_path: "draft_unsynced.txt".to_string(),
            parent_box_id: "200".to_string(),
            box_file_id: None,
            base_etag: None,
            base_sha1: None,
            content_modified_at: None,
            staging_path: staging_file.display().to_string(),
            size: 21,
            local_mtime_ns: 1_700_000_000_000_000_000,
            dirty_state: DirtyStagingState::Rejected,
            rejection_reason: None,
            last_error: Some("offline".to_string()),
        })
        .unwrap();

    let blocked = IpcClient::send(
        &sock,
        &IpcRequest::RestoreSubtreeLocal {
            path: archive_dir.display().to_string(),
        },
    )
    .await
    .unwrap();
    match blocked {
        IpcResponse::Ok(IpcPayload::DirtyFilesBlocked { dirty_paths, .. }) => {
            assert_eq!(dirty_paths, vec!["draft_unsynced.txt".to_string()]);
        }
        other => panic!("expected DirtyFilesBlocked on RestoreSubtreeLocal, got {other:?}"),
    }
    assert!(wait_for_mount(&archive_dir, true).await);

    // Clear the staged file and retry RestoreSubtreeLocal -> succeeds and hydrates!
    store_check.delete_dirty_staging_file(dirty_row.id).unwrap();
    let _ = fs::remove_file(&staging_file);

    let restored = IpcClient::send(
        &sock,
        &IpcRequest::RestoreSubtreeLocal {
            path: archive_dir.display().to_string(),
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::RootUpdated {
        root: parent_after, ..
    }) = restored
    else {
        panic!("expected RootUpdated on RestoreSubtreeLocal, got {restored:?}");
    };
    assert_eq!(parent_after.id, parent_root.id);
    assert!(wait_for_mount(&archive_dir, false).await);

    // Child root & parent exclusions are removed; child `.openboxsync-root` is removed; file hydrated natively!
    assert!(store_check
        .get_sync_root(child_summary.id)
        .unwrap()
        .is_none());
    assert!(store_check
        .list_exclusion_rules(parent_root.id)
        .unwrap()
        .is_empty());
    assert!(!archive_dir.join(ROOT_MARKER_FILENAME).exists());
    let local_restored = archive_dir.join("restored.bin");
    assert_eq!(fs::read(&local_restored).unwrap(), *archive_bytes);
    assert!(fs::metadata(&local_restored).unwrap().blocks() > 0);
    assert!(store_check
        .get_tracked_item_by_rel_path(parent_root.id, "Archive/restored.bin")
        .unwrap()
        .is_some());

    // Parent ActiveFolderWatcher now watches the restored Archive directory again!
    let canon_box = fs::canonicalize(&box_dir).unwrap();
    assert!(daemon
        .watched_dir_paths(parent_root.id)
        .contains(&canon_box.join("Archive")));

    daemon.shutdown();
    daemon.wait().await;
}

/// 6. End-to-end CLI `openboxsync` binary workflow:
/// `adopt --dry-run` -> `adopt --policy smart-recommended --override ...` -> `make-online-only`
/// -> `rename-root` -> `restore-local` -> `quit` against a live daemon + `wiremock`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_cli_adopt_make_online_only_rename_root_and_restore_local_end_to_end() {
    if !require_or_probe_fuse_for_tests() {
        eprintln!("skipping CLI FUSE end-to-end test: /dev/fuse or fusermount3 unavailable");
        return;
    }

    let tmp = TempDir::new().unwrap();
    let app_paths = AppPaths::from_root(tmp.path().join("cli.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    app_paths.ensure_dirs().unwrap();

    // Pre-populated existing local folder (migrated Windows Box Sync style).
    let old_box = tmp.path().join("OldBox");
    fs::create_dir_all(old_box.join("Work")).unwrap();
    fs::create_dir_all(old_box.join("Archive")).unwrap();
    let doc_bytes = b"identical document matched at 0 B\n".to_vec();
    let big_bytes = Arc::new(deterministic_bytes(64 * 1024, 0x2A));
    fs::write(old_box.join("Work/doc.txt"), &doc_bytes).unwrap();
    fs::write(old_box.join("Archive/big.bin"), big_bytes.as_slice()).unwrap();
    fs::write(old_box.join("desktop.ini"), b"[.ShellClassInfo]\n").unwrap();
    fs::write(old_box.join("Work/~$doc.docx"), b"office lock").unwrap();
    fs::write(old_box.join("local_extra.txt"), b"keep untouched locally").unwrap();

    let mtime = "2026-10-01T12:00:00Z";
    let mock = MockServer::start().await;
    mount_default_events(&mock).await;

    let root_items_body = Arc::new(Mutex::new(json!({
        "entries": [
            folder_entry("100", "Work", "0"),
            folder_entry("200", "Archive", "0"),
            folder_entry("300", "AbsentCloudOnly", "0")
        ],
        "total_count": 3
    })));
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(DynamicJsonResponder {
            body: Arc::clone(&root_items_body),
            calls: Arc::new(AtomicUsize::new(0)),
        })
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/100/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [file_entry("101", "doc.txt", "100", &doc_bytes, mtime)],
            "total_count": 1
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/200/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [file_entry("201", "big.bin", "200", &big_bytes, mtime)],
            "total_count": 1
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/201/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::clone(&big_bytes), "0".to_string())
                .with_calls(Arc::new(AtomicUsize::new(0))),
        )
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path_regex("^/2\\.0/folders/0$"))
        .and(query_param("fields", "id,type,name,size,sha1,etag,modified_at,content_modified_at,parent,path_collection,item_status"))
        .respond_with(ResponseTemplate::new(200).set_body_json(folder_entry("0", "All Files", "")))
        .mount(&mock)
        .await;

    let rename_bodies = Arc::new(Mutex::new(Vec::<Value>::new()));
    Mock::given(method("PUT"))
        .and(path("/2.0/folders/200"))
        .respond_with(RecordingRenameFolderResponder {
            folder_id: "200".to_string(),
            parent_id: Arc::new(Mutex::new("0".to_string())),
            current_name: Arc::new(Mutex::new("Archive".to_string())),
            recorded_bodies: Arc::clone(&rename_bodies),
        })
        .mount(&mock)
        .await;

    let env = make_test_env(app_paths.clone(), real_home, "cli-e2e-machine");
    let daemon = start_daemon(make_daemon_config(
        app_paths.clone(),
        env,
        &mock.uri(),
        5000,
    ))
    .await
    .unwrap();
    let bin = env!("CARGO_BIN_EXE_openboxsync");

    // 1. CLI `adopt --dry-run --json` (read-only preview!)
    let out_dry = TokioCommand::new(bin)
        .args([
            "--home",
            &app_paths.root().display().to_string(),
            "adopt",
            &old_box.display().to_string(),
            "--box-folder-id",
            "0",
            "--dry-run",
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        out_dry.status.success(),
        "adopt --dry-run failed: {}",
        String::from_utf8_lossy(&out_dry.stderr)
    );
    let dry_json: Value = serde_json::from_slice(&out_dry.stdout).unwrap();
    assert_eq!(dry_json["status"], "ok");
    assert_eq!(dry_json["kind"], "adoption_preview");
    assert_eq!(dry_json["data"]["summary"]["exact_matches"], 4); // Work, Archive, Work/doc.txt, Archive/big.bin
    assert_eq!(dry_json["data"]["summary"]["local_only_items"], 1); // local_extra.txt (desktop.ini & ~$doc.docx ignored)
    assert_eq!(dry_json["data"]["summary"]["excluded_top_folders"], 1); // AbsentCloudOnly
    assert!(!old_box.join(ROOT_MARKER_FILENAME).exists());

    // 2. CLI `adopt` execution with `--override local_extra.txt=leave_alone`
    let out_exec = TokioCommand::new(bin)
        .args([
            "--home",
            &app_paths.root().display().to_string(),
            "adopt",
            &old_box.display().to_string(),
            "--box-folder-id",
            "0",
            "--policy",
            "smart-recommended",
            "--override",
            "local_extra.txt=leave_alone",
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        out_exec.status.success(),
        "adopt execute failed: {}",
        String::from_utf8_lossy(&out_exec.stderr)
    );
    let exec_json: Value = serde_json::from_slice(&out_exec.stdout).unwrap();
    assert_eq!(exec_json["kind"], "adoption_completed");
    assert_eq!(exec_json["data"]["report"]["adopted_matched"], 4);
    assert_eq!(exec_json["data"]["report"]["uploads"], 0);
    assert_eq!(exec_json["data"]["report"]["downloads"], 0);
    assert_eq!(exec_json["data"]["report"]["left_alone_excluded"], 1);
    assert_eq!(
        exec_json["data"]["report"]["absent_top_folders_excluded"],
        1
    );
    assert!(old_box.join(ROOT_MARKER_FILENAME).is_file());
    assert!(old_box.join("local_extra.txt").is_file());

    // 3. CLI `make-online-only <OldBox>/Archive --json`
    let archive_path = old_box.join("Archive");
    let out_oo = TokioCommand::new(bin)
        .args([
            "--home",
            &app_paths.root().display().to_string(),
            "make-online-only",
            &archive_path.display().to_string(),
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        out_oo.status.success(),
        "make-online-only failed: {}",
        String::from_utf8_lossy(&out_oo.stderr)
    );
    assert!(wait_for_mount(&archive_path, true).await);
    let st_big = fs::metadata(archive_path.join("big.bin")).unwrap();
    assert_eq!(st_big.len(), big_bytes.len() as u64);
    assert_eq!(st_big.blocks(), 0);

    // 4. CLI `rename-root <OldBox>/Archive ColdArchive --json`
    *root_items_body.lock().unwrap() = json!({
        "entries": [
            folder_entry("100", "Work", "0"),
            folder_entry("200", "ColdArchive", "0"),
            folder_entry("300", "AbsentCloudOnly", "0")
        ],
        "total_count": 3
    });
    let out_ren = TokioCommand::new(bin)
        .args([
            "--home",
            &app_paths.root().display().to_string(),
            "rename-root",
            &archive_path.display().to_string(),
            "ColdArchive",
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        out_ren.status.success(),
        "rename-root failed: {}",
        String::from_utf8_lossy(&out_ren.stderr)
    );
    let cold_path = old_box.join("ColdArchive");
    assert!(wait_for_mount(&archive_path, false).await);
    assert!(wait_for_mount(&cold_path, true).await);
    assert_eq!(rename_bodies.lock().unwrap().len(), 1);
    assert_eq!(fs::read(cold_path.join("big.bin")).unwrap(), *big_bytes);

    // 5. CLI `restore-local <OldBox>/ColdArchive --json`
    let out_rl = TokioCommand::new(bin)
        .args([
            "--home",
            &app_paths.root().display().to_string(),
            "restore-local",
            &cold_path.display().to_string(),
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        out_rl.status.success(),
        "restore-local failed: {}",
        String::from_utf8_lossy(&out_rl.stderr)
    );
    assert!(wait_for_mount(&cold_path, false).await);
    assert_eq!(fs::read(cold_path.join("big.bin")).unwrap(), *big_bytes);
    assert!(fs::metadata(cold_path.join("big.bin")).unwrap().blocks() > 0);

    // 6. CLI `quit` shuts down cleanly!
    let out_quit = TokioCommand::new(bin)
        .args(["--home", &app_paths.root().display().to_string(), "quit"])
        .output()
        .await
        .unwrap();
    assert!(out_quit.status.success());
    daemon.wait().await;
}

/// 7. Regression tests for safety & edge-case guards:
/// - `MakeSubtreeOnlineOnly`, `RestoreSubtreeLocal`, and `RenameOnlineOnlyRoot` are blocked when Paused;
/// - empty ancestor folder enclosing only an `OnlineOnly` carve-out reports `OnlineOnly` badge (not `PartialOffline`);
/// - moving a carved-out `OnlineOnly` root out of Box Root `"0"` via `--new-parent` preserves `BoxItemId`
///   exclusion on Root `"0"` while cleaning stale `RelPath`;
/// - `DeselectSubtree(..., AbortIfDirty)` on a parent prefix enclosing an active `OnlineOnly` carve-out
///   succeeds without self-FUSE deadlocking or false dirty-blocking, unmounting the child cleanly;
/// - remote `ITEM_TRASH` on a carved-out `OnlineOnly` root unmounts & cleans it safely without issuing Box `DELETE`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_regression_deselect_subtree_enclosing_online_only_remote_trash_and_pause_guards() {
    if !require_or_probe_fuse_for_tests() {
        eprintln!("skipping FUSE regression test: /dev/fuse or fusermount3 unavailable");
        return;
    }

    let tmp = TempDir::new().unwrap();
    let app_paths = AppPaths::from_root(tmp.path().join("reg.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    app_paths.ensure_dirs().unwrap();

    let box_dir = tmp.path().join("Box");
    let store = StateStore::open_in_app_paths(&app_paths).unwrap();
    store.set_machine_id("reg-safety-machine").unwrap();
    store.set_initialized(true).unwrap();
    let mounts = MountTable::from_proc_mountinfo().unwrap();
    let parent_root = initialize_sync_root(
        &store,
        &mounts,
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &box_dir,
        None,
    )
    .unwrap();
    drop(store);

    let deep_bytes = Arc::new(deterministic_bytes(16 * 1024, 0x33));
    let trash_bytes = Arc::new(deterministic_bytes(16 * 1024, 0x44));
    let move_bytes = Arc::new(deterministic_bytes(16 * 1024, 0x55));
    let mtime = "2026-10-01T12:00:00Z";

    let mock = MockServer::start().await;
    let events_queue = Arc::new(Mutex::new(Vec::<Value>::new()));
    let fallback_pos = Arc::new(Mutex::new("200".to_string()));
    Mock::given(method("OPTIONS"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(SequencedEventsResponder {
            queue: Arc::clone(&events_queue),
            fallback_pos: Arc::clone(&fallback_pos),
        })
        .mount(&mock)
        .await;

    let root_items_body = Arc::new(Mutex::new(json!({
        "entries": [
            folder_entry("300", "Projects", "0"),
            folder_entry("400", "TrashMe", "0"),
            folder_entry("500", "MoveOut", "0")
        ],
        "total_count": 3
    })));
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(DynamicJsonResponder {
            body: Arc::clone(&root_items_body),
            calls: Arc::new(AtomicUsize::new(0)),
        })
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/300/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [folder_entry("301", "DeepMedia", "300")],
            "total_count": 1
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/301/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [file_entry("302", "clip.bin", "301", &deep_bytes, mtime)],
            "total_count": 1
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/400/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [file_entry("401", "old.bin", "400", &trash_bytes, mtime)],
            "total_count": 1
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/500/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [file_entry("501", "ext.bin", "500", &move_bytes, mtime)],
            "total_count": 1
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/302/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::clone(&deep_bytes), "0".to_string())
                .with_calls(Arc::new(AtomicUsize::new(0))),
        )
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/401/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::clone(&trash_bytes), "0".to_string())
                .with_calls(Arc::new(AtomicUsize::new(0))),
        )
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/501/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::clone(&move_bytes), "0".to_string())
                .with_calls(Arc::new(AtomicUsize::new(0))),
        )
        .mount(&mock)
        .await;
    Mock::given(method("PUT"))
        .and(path("/2.0/folders/500"))
        .respond_with(RecordingRenameFolderResponder {
            folder_id: "500".to_string(),
            parent_id: Arc::new(Mutex::new("0".to_string())),
            current_name: Arc::new(Mutex::new("MoveOut".to_string())),
            recorded_bodies: Arc::new(Mutex::new(Vec::new())),
        })
        .mount(&mock)
        .await;

    // Ensure ZERO Box DELETE requests are ever emitted during deselect or remote trash heal!
    let box_delete_calls = Arc::new(AtomicUsize::new(0));
    let bdc = Arc::clone(&box_delete_calls);
    Mock::given(method("DELETE"))
        .and(path_regex("^/2\\.0/(files|folders)/.*"))
        .respond_with(move |_req: &Request| {
            bdc.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(204)
        })
        .mount(&mock)
        .await;

    let env = make_test_env(app_paths.clone(), real_home, "reg-safety-machine");
    let daemon = start_daemon(make_daemon_config(
        app_paths.clone(),
        env,
        &mock.uri(),
        5000,
    ))
    .await
    .unwrap();
    let sock = daemon.socket_path.clone();

    assert!(matches!(
        IpcClient::send(&sock, &IpcRequest::SyncNow { root_id: None })
            .await
            .unwrap(),
        IpcResponse::Ok(IpcPayload::Ack { .. })
    ));

    let deep_dir = box_dir.join("Projects/DeepMedia");
    let trash_dir = box_dir.join("TrashMe");
    let move_dir = box_dir.join("MoveOut");

    // 1. Pause guard: MakeSubtreeOnlineOnly must reject while paused!
    assert!(matches!(
        IpcClient::send(&sock, &IpcRequest::Pause).await.unwrap(),
        IpcResponse::Ok(IpcPayload::Ack { .. })
    ));
    let paused_err = IpcClient::send(
        &sock,
        &IpcRequest::MakeSubtreeOnlineOnly {
            path: deep_dir.display().to_string(),
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        paused_err,
        IpcResponse::Error { ref code, .. } if code == "paused"
    ));
    assert!(matches!(
        IpcClient::send(&sock, &IpcRequest::Resume).await.unwrap(),
        IpcResponse::Ok(IpcPayload::Ack { .. })
    ));

    // Carve out all three subfolders as OnlineOnly.
    for p in [&deep_dir, &trash_dir, &move_dir] {
        assert!(matches!(
            IpcClient::send(
                &sock,
                &IpcRequest::MakeSubtreeOnlineOnly {
                    path: p.display().to_string(),
                }
            )
            .await
            .unwrap(),
            IpcResponse::Ok(IpcPayload::RootUpdated { .. })
        ));
        assert!(wait_for_mount(p, true).await);
    }

    // Pause guard also applies to RestoreSubtreeLocal and RenameOnlineOnlyRoot!
    assert!(matches!(
        IpcClient::send(&sock, &IpcRequest::Pause).await.unwrap(),
        IpcResponse::Ok(IpcPayload::Ack { .. })
    ));
    assert!(matches!(
        IpcClient::send(
            &sock,
            &IpcRequest::RestoreSubtreeLocal {
                path: deep_dir.display().to_string(),
            }
        )
        .await
        .unwrap(),
        IpcResponse::Error { ref code, .. } if code == "paused"
    ));
    assert!(matches!(
        IpcClient::send(
            &sock,
            &IpcRequest::RenameOnlineOnlyRoot {
                root_or_path: move_dir.display().to_string(),
                new_name: "MovedExternal".to_string(),
                new_parent_path: None,
            }
        )
        .await
        .unwrap(),
        IpcResponse::Error { ref code, .. } if code == "paused"
    ));
    assert!(matches!(
        IpcClient::send(&sock, &IpcRequest::Resume).await.unwrap(),
        IpcResponse::Ok(IpcPayload::Ack { .. })
    ));

    // 2. Empty ancestor directory `Projects` containing ONLY OnlineOnly `DeepMedia` must report `OnlineOnly`!
    let IpcResponse::Ok(IpcPayload::PathBadges(proj_badges)) = IpcClient::send(
        &sock,
        &IpcRequest::QueryPathBadges {
            paths: vec![box_dir.join("Projects").display().to_string()],
        },
    )
    .await
    .unwrap() else {
        panic!("expected PathBadges");
    };
    assert_eq!(proj_badges[0].status, PathBadgeStatus::OnlineOnly);

    // 3. Move `MoveOut` OUT of Box Root `"0"` via `--new-parent`: `RelPath` removed, `BoxItemId` PRESERVED!
    let external_parent = tmp.path().join("ExternalMounts");
    fs::create_dir_all(&external_parent).unwrap();
    let moved_ext = IpcClient::send(
        &sock,
        &IpcRequest::RenameOnlineOnlyRoot {
            root_or_path: move_dir.display().to_string(),
            new_name: "ExternalArchive".to_string(),
            new_parent_path: Some(external_parent.display().to_string()),
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        moved_ext,
        IpcResponse::Ok(IpcPayload::RootUpdated { .. })
    ));
    let ext_dir = external_parent.join("ExternalArchive");
    assert!(wait_for_mount(&move_dir, false).await);
    assert!(wait_for_mount(&ext_dir, true).await);

    let store_check = StateStore::open_in_app_paths(&app_paths).unwrap();
    let rules_after_move = store_check.list_exclusion_rules(parent_root.id).unwrap();
    assert!(
        rules_after_move
            .iter()
            .any(|r| r.rule_type == ExclusionRuleType::BoxItemId && r.pattern == "500"),
        "Box Root '0' must retain BoxItemId exclusion when child OnlineOnly root moves outside ~/Box"
    );
    assert!(
        !rules_after_move
            .iter()
            .any(|r| r.rule_type == ExclusionRuleType::RelPath && r.pattern == "MoveOut"),
        "stale RelPath exclusion should be removed when moved outside ~/Box"
    );

    // 4. `DeselectSubtree(..., AbortIfDirty)` on `Projects` (enclosing active `Projects/DeepMedia`)
    //    must succeed cleanly without deadlocking or falsely reporting dirty!
    let deselect_resp = IpcClient::send(
        &sock,
        &IpcRequest::DeselectSubtree {
            root_id: parent_root.id,
            rel_path_prefix: "Projects".to_string(),
            dirty_policy: DeselectDirtyPolicyDto::AbortIfDirty,
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(deselect_resp, IpcResponse::Ok(IpcPayload::Ack { .. })),
        "expected clean DeselectSubtree Ack, got {deselect_resp:?}"
    );
    assert!(wait_for_mount(&deep_dir, false).await);
    assert!(!box_dir.join("Projects").exists());
    assert!(store_check
        .get_sync_root_by_box_folder_id("301")
        .unwrap()
        .is_none());

    // 5. Remote `ITEM_TRASH` on `TrashMe` unmounts & removes the carved-out OnlineOnly root cleanly!
    *root_items_body.lock().unwrap() = json!({
        "entries": [
            folder_entry("300", "Projects", "0"),
            folder_entry("500", "ExternalArchive", "0")
        ],
        "total_count": 2
    });
    events_queue.lock().unwrap().push(json!({
        "chunk_size": 1,
        "next_stream_position": "201",
        "entries": [{
            "event_id": "ev-trash-400",
            "event_type": "ITEM_TRASH",
            "source": {
                "id": "400",
                "type": "folder",
                "name": "TrashMe",
                "parent": { "id": "0", "type": "folder", "name": "All Files" }
            }
        }]
    }));
    assert!(matches!(
        IpcClient::send(&sock, &IpcRequest::SyncNow { root_id: None })
            .await
            .unwrap(),
        IpcResponse::Ok(IpcPayload::Ack { .. })
    ));
    assert!(wait_for_mount(&trash_dir, false).await);
    assert!(store_check
        .get_sync_root_by_box_folder_id("400")
        .unwrap()
        .is_none());
    assert_eq!(
        box_delete_calls.load(Ordering::SeqCst),
        0,
        "must never issue Box DELETE calls during deselect or remote trash unmount"
    );

    daemon.shutdown();
    daemon.wait().await;
    assert!(wait_for_mount(&ext_dir, false).await);
}

/// 8. Non-blocking async adoption jobs (`StartAdoptionScan` / `GetAdoptionJob` /
/// `CancelAdoptionJob` / `StartAdoptionExecute`) with instant return, cancellation of slow crawls,
/// and cached preview reuse during execution without re-crawling Box.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_async_adoption_job_ipc_progress_cancel_and_execute() {
    use openboxsync_core::adopt::{
        AdoptionJobKind, AdoptionPlan, AdoptionPolicyPreset, AdoptionScanOptions,
    };
    use openboxsync_core::ipc::AdoptionJobState;

    let tmp = TempDir::new().unwrap();
    let app_paths = AppPaths::from_root(tmp.path().join("async-adopt.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    app_paths.ensure_dirs().unwrap();

    let adopt_dir = tmp.path().join("ExistingWork");
    fs::create_dir_all(adopt_dir.join("Sub")).unwrap();
    let file_bytes = b"identical-content-for-zero-transfer";
    fs::write(adopt_dir.join("Sub/readme.txt"), file_bytes).unwrap();
    fs::write(adopt_dir.join("local_note.txt"), b"keep-local-only").unwrap();

    let store = StateStore::open_in_app_paths(&app_paths).unwrap();
    store.set_machine_id("async-adopt-machine").unwrap();
    store.set_initialized(true).unwrap();
    drop(store);

    let mock = MockServer::start().await;
    Mock::given(method("OPTIONS"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "chunk_size": 0,
            "next_stream_position": "777",
            "entries": []
        })))
        .mount(&mock)
        .await;

    // Slow Box folder (`999`) to prove StartAdoptionScan returns immediately & CancelAdoptionJob aborts it.
    Mock::given(method("GET"))
        .and(path("/2.0/folders/999/items"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(5))
                .set_body_json(json!({ "total_count": 0, "entries": [] })),
        )
        .mount(&mock)
        .await;

    // Fast Box folder (`500`) expected to be crawled ONCE (then reused by StartAdoptionExecute!).
    let mtime = "2026-10-01T12:00:00Z";
    Mock::given(method("GET"))
        .and(path("/2.0/folders/500/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 1,
            "entries": [folder_entry("501", "Sub", "500")]
        })))
        .expect(1)
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/501/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 1,
            "entries": [file_entry("502", "readme.txt", "501", file_bytes, mtime)]
        })))
        .expect(1)
        .mount(&mock)
        .await;

    let env = make_test_env(app_paths.clone(), real_home, "async-adopt-machine");
    let daemon = start_daemon(make_daemon_config(
        app_paths.clone(),
        env,
        &mock.uri(),
        5000,
    ))
    .await
    .unwrap();
    let sock = daemon.socket_path.clone();

    // 1. Start scan on slow folder 999 -> must return immediately as `Running`!
    let t0 = std::time::Instant::now();
    let start_slow = IpcClient::send(
        &sock,
        &IpcRequest::StartAdoptionScan {
            local_dir: adopt_dir.display().to_string(),
            box_folder_id: "999".to_string(),
            options: AdoptionScanOptions::default(),
        },
    )
    .await
    .unwrap();
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "StartAdoptionScan must return immediately without blocking on Box HTTP"
    );
    let slow_job_id = match start_slow {
        IpcResponse::Ok(IpcPayload::AdoptionJob(job)) => match *job {
            AdoptionJobState::Running { job_id, kind, .. } => {
                assert_eq!(kind, AdoptionJobKind::Scan);
                job_id
            }
            other => panic!("expected Running slow job, got {other:?}"),
        },
        other => panic!("unexpected start_slow response: {other:?}"),
    };

    // Cancel slow scan immediately -> must report `Cancelled`!
    let cancel_resp = IpcClient::send(
        &sock,
        &IpcRequest::CancelAdoptionJob {
            job_id: slow_job_id,
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(
            cancel_resp,
            IpcResponse::Ok(IpcPayload::AdoptionJob(ref j))
                if matches!(**j, AdoptionJobState::Cancelled { kind: AdoptionJobKind::Scan, .. })
        ),
        "expected Cancelled response, got {cancel_resp:?}"
    );

    // 2. Start scan on fast folder 500 -> poll GetAdoptionJob until ScanCompleted!
    let start_fast = IpcClient::send(
        &sock,
        &IpcRequest::StartAdoptionScan {
            local_dir: adopt_dir.display().to_string(),
            box_folder_id: "500".to_string(),
            options: AdoptionScanOptions::default(),
        },
    )
    .await
    .unwrap();
    let fast_job_id = match start_fast {
        IpcResponse::Ok(IpcPayload::AdoptionJob(job)) => job.job_id().to_string(),
        other => panic!("unexpected start_fast response: {other:?}"),
    };

    let mut preview = None;
    for _ in 0..40 {
        let poll = IpcClient::send(
            &sock,
            &IpcRequest::GetAdoptionJob {
                job_id: Some(fast_job_id.clone()),
            },
        )
        .await
        .unwrap();
        match poll {
            IpcResponse::Ok(IpcPayload::AdoptionJob(job)) => match *job {
                AdoptionJobState::Running { .. } => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                AdoptionJobState::ScanCompleted { preview: p, .. } => {
                    preview = Some(p);
                    break;
                }
                other => panic!("unexpected poll state: {other:?}"),
            },
            other => panic!("unexpected poll response: {other:?}"),
        }
    }
    let preview = preview.expect("async adoption scan should finish within 2s");
    assert_eq!(preview.summary.exact_matches, 2); // Sub + Sub/readme.txt
    assert_eq!(preview.summary.local_only_items, 1); // local_note.txt

    // 3. StartAdoptionExecute reusing cached preview (CloudAuthoritative leaves local_note.txt alone -> 0 network calls!)
    let start_exec = IpcClient::send(
        &sock,
        &IpcRequest::StartAdoptionExecute {
            local_dir: adopt_dir.display().to_string(),
            box_folder_id: "500".to_string(),
            root_name: Some("ExistingWork".to_string()),
            sync_mode: SyncMode::LowFreqClone,
            local_override_path: None,
            options: AdoptionScanOptions::default(),
            plan: AdoptionPlan::new(AdoptionPolicyPreset::CloudAuthoritative),
            reuse_cached_preview: true,
        },
    )
    .await
    .unwrap();
    let exec_job_id = match start_exec {
        IpcResponse::Ok(IpcPayload::AdoptionJob(job)) => job.job_id().to_string(),
        other => panic!("unexpected start_exec response: {other:?}"),
    };

    let mut completed_report = None;
    for _ in 0..40 {
        let poll = IpcClient::send(
            &sock,
            &IpcRequest::GetAdoptionJob {
                job_id: Some(exec_job_id.clone()),
            },
        )
        .await
        .unwrap();
        match poll {
            IpcResponse::Ok(IpcPayload::AdoptionJob(job)) => match *job {
                AdoptionJobState::Running { .. } => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                AdoptionJobState::ExecuteCompleted { report, .. } => {
                    completed_report = Some(report);
                    break;
                }
                other => panic!("unexpected exec poll state: {other:?}"),
            },
            other => panic!("unexpected exec poll response: {other:?}"),
        }
    }
    let report = completed_report.expect("async adoption execution should finish cleanly");
    assert_eq!(report.adopted_matched, 2);
    assert_eq!(report.left_alone_excluded, 1);
    assert_eq!(report.uploads, 0);
    assert_eq!(report.downloads, 0);
    assert!(adopt_dir.join(ROOT_MARKER_FILENAME).is_file());

    daemon.shutdown();
    daemon.wait().await;
}

/// Verifies `RootStatusSummary` exposes selective-sync exclusions cleanly (filtering out separate
/// roots), and `IpcRequest::IncludeSubtree` removes paired `RelPath` + `BoxItemId` exclusion rules
/// (resolving `box_item_id` remotely when omitted) so previously excluded absent folders can be
/// re-included and synced later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_include_subtree_ipc_and_status_exclusions_with_separate_root_guard() {
    let tmp = TempDir::new().unwrap();
    let app_paths = AppPaths::from_root(tmp.path().join("include-subtree.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    app_paths.ensure_dirs().unwrap();

    let box_root_dir = tmp.path().join("BoxRoot");
    let separate_dir = tmp.path().join("ExternalSeparate");
    fs::create_dir_all(&box_root_dir).unwrap();
    fs::create_dir_all(&separate_dir).unwrap();

    let mounts = MountTable::from_mount_points(["/"]);
    let store = StateStore::open_in_app_paths(&app_paths).unwrap();
    store.set_machine_id("include-sub-machine").unwrap();
    store.set_initialized(true).unwrap();
    let root = initialize_sync_root(
        &store,
        &mounts,
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &box_root_dir,
        None,
    )
    .unwrap();
    let sep_root = initialize_sync_root(
        &store,
        &mounts,
        "777",
        "ExternalSeparate",
        SyncMode::LowFreqClone,
        &separate_dir,
        None,
    )
    .unwrap();
    assert_ne!(root.id, sep_root.id);

    // Record exclusions on `Box`: one absent remote subfolder `SharedData/LaterFolder` (`BoxItemId` + `RelPath`),
    // plus `BoxItemId("777")` for the separate root (which must NOT appear in `excluded_box_ids`!).
    store
        .add_exclusion_rule(
            root.id,
            ExclusionRuleType::RelPath,
            "SharedData/LaterFolder",
        )
        .unwrap();
    store
        .add_exclusion_rule(root.id, ExclusionRuleType::BoxItemId, "602")
        .unwrap();
    store
        .add_exclusion_rule(root.id, ExclusionRuleType::BoxItemId, "777")
        .unwrap();
    drop(store);

    let mock = MockServer::start().await;
    let mtime = "2026-10-01T12:00:00Z";
    let doc_bytes = b"downloaded-after-reinclude";
    Mock::given(method("OPTIONS"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "chunk_size": 0,
            "next_stream_position": "888",
            "entries": []
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 2,
            "entries": [
                folder_entry("601", "SharedData", "0"),
                folder_entry("777", "ExternalSeparate", "0")
            ]
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/601/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 1,
            "entries": [folder_entry("602", "LaterFolder", "601")]
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/602/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 1,
            "entries": [file_entry("603", "later.txt", "602", doc_bytes, mtime)]
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/603/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(doc_bytes.as_slice()))
        .mount(&mock)
        .await;

    let env = make_test_env(app_paths.clone(), real_home, "include-sub-machine");
    let daemon = start_daemon(make_daemon_config(
        app_paths.clone(),
        env,
        &mock.uri(),
        5000,
    ))
    .await
    .unwrap();
    let sock = daemon.socket_path.clone();

    // 1. Verify Status reports `SharedData/LaterFolder` + `602`, and filters out separate root `777`.
    let status = match IpcClient::send(&sock, &IpcRequest::Status).await.unwrap() {
        IpcResponse::Ok(IpcPayload::Status(s)) => s,
        other => panic!("unexpected status: {other:?}"),
    };
    let box_summary = status
        .roots
        .iter()
        .find(|r| r.id == root.id)
        .expect("Box root present");
    assert_eq!(
        box_summary.excluded_rel_paths,
        vec!["SharedData/LaterFolder"]
    );
    assert_eq!(box_summary.excluded_box_ids, vec!["602"]);

    // 2. Trying to re-include the separate root `777` on parent `Box` must be rejected cleanly.
    let err_sep = IpcClient::send(
        &sock,
        &IpcRequest::IncludeSubtree {
            root_id: root.id,
            rel_path_prefix: "ExternalSeparate".to_string(),
            box_item_id: Some("777".to_string()),
            hydrate: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        err_sep,
        IpcResponse::Error { ref code, .. } if code == "already_separate_root"
    ));

    // 3. Re-include `SharedData/LaterFolder` with `box_item_id: None` and `hydrate: true` —
    //    daemon must resolve `602`, remove BOTH `RelPath` and `BoxItemId` exclusion rules, and
    //    download `SharedData/LaterFolder/later.txt` directly in a single scoped pass!
    let inc_resp = IpcClient::send(
        &sock,
        &IpcRequest::IncludeSubtree {
            root_id: root.id,
            rel_path_prefix: "SharedData/LaterFolder".to_string(),
            box_item_id: None,
            hydrate: true,
        },
    )
    .await
    .unwrap();
    let updated_status = match inc_resp {
        IpcResponse::Ok(IpcPayload::Ack { status, .. }) => status,
        other => panic!("unexpected include_subtree response: {other:?}"),
    };
    let box_after = updated_status
        .roots
        .iter()
        .find(|r| r.id == root.id)
        .unwrap();
    assert!(box_after.excluded_rel_paths.is_empty());
    assert!(box_after.excluded_box_ids.is_empty());
    assert_eq!(
        fs::read(box_root_dir.join("SharedData/LaterFolder/later.txt")).unwrap(),
        doc_bytes
    );

    // 4. Deselecting `SharedData/LaterFolder` again removes local copy, records `subtree_deselected`
    //    in `activity_log`, and does not fail or leave stale tracking rows.
    let desel_resp = IpcClient::send(
        &sock,
        &IpcRequest::DeselectSubtree {
            root_id: root.id,
            rel_path_prefix: "SharedData/LaterFolder".to_string(),
            dirty_policy: openboxsync_core::ipc::DeselectDirtyPolicyDto::AbortIfDirty,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        desel_resp,
        IpcResponse::Ok(IpcPayload::Ack { .. })
    ));
    assert!(!box_root_dir.join("SharedData/LaterFolder").exists());
    let acts = IpcClient::send(&sock, &IpcRequest::RecentActivity { limit: 20 })
        .await
        .unwrap();
    match acts {
        IpcResponse::Ok(IpcPayload::Activity(entries)) => {
            assert!(
                entries.iter().any(|e| e.category == "subtree_deselected"
                    && e.rel_path.as_deref() == Some("SharedData/LaterFolder")),
                "expected subtree_deselected activity entry, got: {entries:?}"
            );
        }
        other => panic!("unexpected activity response: {other:?}"),
    }

    daemon.shutdown();
    daemon.wait().await;
}

/// 7. Verifies the unified Dolphin/Thunar CLI workflow (`openboxsync unpin` / `openboxsync pin`):
///    - `openboxsync unpin <synced-subfolder>` automatically converts a clean local subfolder inside
///      an `ActiveTwoWay` root into a 0 B Online-Only FUSE mount (instead of failing `unsupported_mode`);
///    - `openboxsync unpin <single-file>` and `openboxsync unpin <top-level-root>` fail cleanly with
///      plain-English explanations;
///    - `openboxsync pin <carved-out-online-only-subfolder>` automatically restores the carved-out
///      subfolder back to native local sync;
///    - `openboxsync pin <local-subfolder>` succeeds cleanly as an already-offline no-op;
///    - `openboxsync unpin <dirty-subfolder>` blocks cleanly when unsynced local edits exist.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_cli_smart_pin_unpin_converts_restores_and_explains_rejections() {
    if !require_or_probe_fuse_for_tests() {
        eprintln!("skipping smart CLI pin/unpin FUSE test: /dev/fuse or fusermount3 unavailable");
        return;
    }

    let tmp = TempDir::new().unwrap();
    let app_paths = AppPaths::from_root(tmp.path().join("app.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    app_paths.ensure_dirs().unwrap();

    let box_dir = tmp.path().join("Box");
    let store = StateStore::open_in_app_paths(&app_paths).unwrap();
    store.set_machine_id("smart-cli-machine").unwrap();
    store.set_initialized(true).unwrap();
    let mounts = MountTable::from_proc_mountinfo().unwrap();
    let _parent_root = initialize_sync_root(
        &store,
        &mounts,
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &box_dir,
        None,
    )
    .unwrap();
    drop(store);

    let archive_bytes = Arc::new(deterministic_bytes(32 * 1024, 0x55));
    let root_file_bytes = Arc::new(b"top-level note".to_vec());
    let mtime = "2026-10-01T12:00:00Z";
    let mock = MockServer::start().await;
    mount_default_events(&mock).await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [
                folder_entry("300", "Archive", "0"),
                file_entry("302", "notes.txt", "0", &root_file_bytes, mtime)
            ],
            "total_count": 2
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/300/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [file_entry("301", "data.bin", "300", &archive_bytes, mtime)],
            "total_count": 1
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/301/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::clone(&archive_bytes), "0".to_string())
                .with_calls(Arc::new(AtomicUsize::new(0))),
        )
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/302/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::clone(&root_file_bytes), "0".to_string())
                .with_calls(Arc::new(AtomicUsize::new(0))),
        )
        .mount(&mock)
        .await;

    let env = make_test_env(app_paths.clone(), real_home, "smart-cli-machine");
    let daemon = start_daemon(make_daemon_config(
        app_paths.clone(),
        env,
        &mock.uri(),
        5000,
    ))
    .await
    .unwrap();
    let sock = daemon.socket_path.clone();

    assert!(matches!(
        IpcClient::send(&sock, &IpcRequest::SyncNow { root_id: None })
            .await
            .unwrap(),
        IpcResponse::Ok(IpcPayload::Ack { .. })
    ));

    let bin = env!("CARGO_BIN_EXE_openboxsync");
    let archive_dir = box_dir.join("Archive");
    let root_file = box_dir.join("notes.txt");
    assert!(archive_dir.join("data.bin").is_file());
    assert!(root_file.is_file());

    // 1. Smart `unpin` on a single file inside regular synced `Box` fails cleanly with clear reason.
    let single_file_out = TokioCommand::new(bin)
        .arg("--home")
        .arg(app_paths.root())
        .arg("--no-notifications")
        .args(["unpin", "--notify"])
        .arg(&root_file)
        .output()
        .await
        .unwrap();
    assert!(!single_file_out.status.success());
    let sf_err = String::from_utf8_lossy(&single_file_out.stderr);
    assert!(
        sf_err.contains("single file") && sf_err.contains("right-click its folder"),
        "expected helpful single-file explanation, got: {sf_err}"
    );

    // 2. Smart `unpin` on the top-level `Box` root fails cleanly instead of dehydrating everything.
    let top_root_out = TokioCommand::new(bin)
        .arg("--home")
        .arg(app_paths.root())
        .arg("--no-notifications")
        .args(["unpin", "--notify"])
        .arg(&box_dir)
        .output()
        .await
        .unwrap();
    assert!(!top_root_out.status.success());
    let tr_err = String::from_utf8_lossy(&top_root_out.stderr);
    assert!(
        tr_err.contains("top-level synced folder"),
        "expected top-level root explanation, got: {tr_err}"
    );

    // 3. Smart `unpin` on synced subfolder `Box/Archive` converts it to 0 B Online-Only FUSE!
    let unpin_sub_out = TokioCommand::new(bin)
        .arg("--home")
        .arg(app_paths.root())
        .arg("--no-notifications")
        .args(["unpin", "--notify", "--json"])
        .arg(&archive_dir)
        .output()
        .await
        .unwrap();
    assert!(
        unpin_sub_out.status.success(),
        "smart unpin on local subfolder failed: stderr={}",
        String::from_utf8_lossy(&unpin_sub_out.stderr)
    );
    assert!(wait_for_mount(&archive_dir, true).await);
    let unpin_json: Value = serde_json::from_slice(&unpin_sub_out.stdout).unwrap();
    assert_eq!(unpin_json[0]["status"], "online_only");

    // 4. Smart `pin` on the carved-out Online-Only subfolder restores it back to native local sync!
    let pin_restore_out = TokioCommand::new(bin)
        .arg("--home")
        .arg(app_paths.root())
        .arg("--no-notifications")
        .args(["pin", "--notify"])
        .arg(&archive_dir)
        .output()
        .await
        .unwrap();
    assert!(
        pin_restore_out.status.success(),
        "smart pin restore failed: stderr={}",
        String::from_utf8_lossy(&pin_restore_out.stderr)
    );
    assert!(wait_for_mount(&archive_dir, false).await);
    assert_eq!(
        fs::read(archive_dir.join("data.bin")).unwrap(),
        *archive_bytes
    );

    // 5. Smart `pin` on an already-local subfolder succeeds cleanly as an informative no-op!
    let pin_again_out = TokioCommand::new(bin)
        .arg("--home")
        .arg(app_paths.root())
        .arg("--no-notifications")
        .args(["pin", "--notify"])
        .arg(&archive_dir)
        .output()
        .await
        .unwrap();
    assert!(
        pin_again_out.status.success(),
        "smart pin on already-local folder failed: stderr={}",
        String::from_utf8_lossy(&pin_again_out.stderr)
    );
    let pin_again_stdout = String::from_utf8_lossy(&pin_again_out.stdout);
    assert!(
        pin_again_stdout.contains("already kept offline"),
        "expected already-offline message, got: {pin_again_stdout}"
    );

    // 6. Smart `unpin` on a local subfolder with an unsynced edit blocks safely and explains why!
    fs::write(archive_dir.join("unsynced.tmp"), b"local unsynced work").unwrap();
    let dirty_out = TokioCommand::new(bin)
        .arg("--home")
        .arg(app_paths.root())
        .arg("--no-notifications")
        .args(["unpin", "--notify"])
        .arg(&archive_dir)
        .output()
        .await
        .unwrap();
    assert!(!dirty_out.status.success());
    let dirty_err = String::from_utf8_lossy(&dirty_out.stderr);
    assert!(
        dirty_err.contains("unsynced local file") && dirty_err.contains("unsynced.tmp"),
        "expected dirty-file block explanation, got: {dirty_err}"
    );
    assert!(wait_for_mount(&archive_dir, false).await);

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_cloud_here_keep_online_only_inside_disk_root_succeeds_and_preserves_exclusions_on_failure(
) {
    let tmp = TempDir::new().unwrap();
    let app_paths = AppPaths::from_root(tmp.path().join("cloud-here-carveout.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    app_paths.ensure_dirs().unwrap();

    let box_dir = tmp.path().join("Box");
    let store = StateStore::open_in_app_paths(&app_paths).unwrap();
    store.set_machine_id("cloud-here-machine").unwrap();
    store.set_initialized(true).unwrap();
    let mounts = MountTable::from_proc_mountinfo().unwrap();
    let parent_root = initialize_sync_root(
        &store,
        &mounts,
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &box_dir,
        None,
    )
    .unwrap();
    // Both folders start explicitly excluded on the local disk root.
    for (box_id, rel) in [("200", "Archive"), ("202", "BlockedDir")] {
        store
            .add_exclusion_rule(parent_root.id, ExclusionRuleType::BoxItemId, box_id)
            .unwrap();
        store
            .add_exclusion_rule(parent_root.id, ExclusionRuleType::RelPath, rel)
            .unwrap();
    }
    drop(store);

    // Seed an unsynced local file inside BlockedDir so MakeSubtreeOnlineOnly blocks safely.
    fs::create_dir_all(box_dir.join("BlockedDir")).unwrap();
    fs::write(
        box_dir.join("BlockedDir/local_unsynced.txt"),
        b"do not lose me",
    )
    .unwrap();

    let archive_bytes = Arc::new(deterministic_bytes(16 * 1024, 0x4C));
    let mtime = "2026-10-01T12:00:00Z";
    let mock = MockServer::start().await;
    mount_default_events(&mock).await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [
                folder_entry("200", "Archive", "0"),
                folder_entry("202", "BlockedDir", "0")
            ],
            "total_count": 2
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/200/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [file_entry("201", "data.bin", "200", &archive_bytes, mtime)],
            "total_count": 1
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/202/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [],
            "total_count": 0
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/201/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::clone(&archive_bytes), "0".to_string())
                .with_calls(Arc::new(AtomicUsize::new(0))),
        )
        .mount(&mock)
        .await;

    let env = make_test_env(app_paths.clone(), real_home, "cloud-here-machine");
    let daemon = start_daemon(make_daemon_config(
        app_paths.clone(),
        env,
        &mock.uri(),
        5000,
    ))
    .await
    .unwrap();
    let sock = daemon.socket_path.clone();
    wait_for_daemon_idle(&sock).await;

    let bin = env!("CARGO_BIN_EXE_openboxsync");
    let has_both_exclusions = |box_id: &str, rel: &str| -> bool {
        let s = StateStore::open_in_app_paths(&app_paths).unwrap();
        let rules = s.list_exclusion_rules(parent_root.id).unwrap();
        rules
            .iter()
            .any(|r| r.rule_type == ExclusionRuleType::BoxItemId && r.pattern == box_id)
            && rules
                .iter()
                .any(|r| r.rule_type == ExclusionRuleType::RelPath && r.pattern == rel)
    };

    // 1. Failure due to unsynced local file in BlockedDir: CLI fails AND exclusions stay intact!
    if require_or_probe_fuse_for_tests() {
        let dirty_out = TokioCommand::new(bin)
            .arg("--home")
            .arg(app_paths.root())
            .arg("--no-notifications")
            .args(["cloud-here"])
            .arg(&box_dir)
            .args(["--keep-online-only", "BlockedDir", "--json"])
            .output()
            .await
            .unwrap();
        assert!(
            !dirty_out.status.success(),
            "cloud-here --keep-online-only must fail on dirty local files"
        );
        let dirty_stdout = String::from_utf8_lossy(&dirty_out.stdout);
        assert!(
            dirty_stdout.contains("local_unsynced.txt"),
            "expected dirty file path in JSON output, got: {dirty_stdout}"
        );
        assert!(
            has_both_exclusions("202", "BlockedDir"),
            "parent exclusions for BlockedDir must remain intact after failure"
        );
        assert!(
            box_dir.join("BlockedDir/local_unsynced.txt").is_file(),
            "unsynced local file must remain untouched"
        );
    }

    // 2. Failure while daemon is paused: CLI fails AND exclusions for Archive stay intact!
    let pause_resp = IpcClient::send(&sock, &IpcRequest::Pause).await.unwrap();
    assert!(matches!(pause_resp, IpcResponse::Ok(_)));
    let paused_out = TokioCommand::new(bin)
        .arg("--home")
        .arg(app_paths.root())
        .arg("--no-notifications")
        .args(["cloud-here"])
        .arg(&box_dir)
        .args(["--keep-online-only", "Archive"])
        .output()
        .await
        .unwrap();
    assert!(
        !paused_out.status.success(),
        "cloud-here --keep-online-only must fail while daemon is paused"
    );
    assert!(
        has_both_exclusions("200", "Archive"),
        "parent exclusions for Archive must NEVER be removed when make-online-only fails"
    );
    {
        let s = StateStore::open_in_app_paths(&app_paths).unwrap();
        assert!(
            s.get_sync_root_by_box_folder_id("200").unwrap().is_none(),
            "no child root may be created on failure"
        );
    }

    // 3. Raw UpsertSyncRoot for a nested OnlineOnly subfolder still returns `[use_make_online_only]`.
    let raw_upsert = IpcClient::send(
        &sock,
        &IpcRequest::UpsertSyncRoot {
            box_folder_id: "200".to_string(),
            name: "Archive".to_string(),
            sync_mode: SyncMode::OnlineOnly,
            local_path: box_dir.join("Archive").display().to_string(),
            local_override_path: None,
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(raw_upsert, IpcResponse::Error { ref code, .. } if code == "use_make_online_only"),
        "raw UpsertSyncRoot inside local sync root must still enforce use_make_online_only, got: {raw_upsert:?}"
    );

    // 4. Resume daemon and run CLI `cloud-here --keep-online-only Archive`: succeeds atomically!
    let resume_resp = IpcClient::send(&sock, &IpcRequest::Resume).await.unwrap();
    assert!(matches!(resume_resp, IpcResponse::Ok(_)));
    wait_for_daemon_idle(&sock).await;

    if require_or_probe_fuse_for_tests() {
        let ok_out = TokioCommand::new(bin)
            .arg("--home")
            .arg(app_paths.root())
            .arg("--no-notifications")
            .args(["cloud-here"])
            .arg(&box_dir)
            .args(["--keep-online-only", "Archive"])
            .output()
            .await
            .unwrap();
        assert!(
            ok_out.status.success(),
            "cloud-here --keep-online-only Archive failed: stdout={} stderr={}",
            String::from_utf8_lossy(&ok_out.stdout),
            String::from_utf8_lossy(&ok_out.stderr)
        );
        let ok_stdout = String::from_utf8_lossy(&ok_out.stdout);
        assert!(
            ok_stdout.contains("Added 'Archive' as Online-Only (0 B)"),
            "unexpected stdout: {ok_stdout}"
        );
        let archive_dir = box_dir.join("Archive");
        assert!(
            wait_for_mount(&archive_dir, true).await,
            "Archive should be mounted as a carved-out Online-Only FUSE folder"
        );
        assert_eq!(
            fs::read(archive_dir.join("data.bin")).unwrap(),
            *archive_bytes
        );
        assert!(
            has_both_exclusions("200", "Archive"),
            "parent disk root must keep BoxItemId + RelPath exclusions for carved-out child"
        );
        let s = StateStore::open_in_app_paths(&app_paths).unwrap();
        let child = s
            .get_sync_root_by_box_folder_id("200")
            .unwrap()
            .expect("child OnlineOnly sync root must exist");
        assert_eq!(child.sync_mode, SyncMode::OnlineOnly);
    }

    daemon.shutdown();
    daemon.wait().await;
}

struct NotifyDelayedJsonResponder {
    body: Value,
    delay: Duration,
    hit_tx: Mutex<Option<std::sync::mpsc::Sender<()>>>,
}

impl Respond for NotifyDelayedJsonResponder {
    fn respond(&self, _request: &Request) -> ResponseTemplate {
        if let Some(tx) = self.hit_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        ResponseTemplate::new(200)
            .set_delay(self.delay)
            .set_body_json(self.body.clone())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_adoption_execute_cancel_during_get_folder_info_blocks_mutations_and_registration() {
    use openboxsync_core::adopt::{
        AdoptionJobKind, AdoptionPlan, AdoptionPolicyPreset, AdoptionScanOptions,
    };
    use openboxsync_core::ipc::AdoptionJobState;

    let tmp = TempDir::new().unwrap();
    let app_paths = AppPaths::from_root(tmp.path().join("adopt-cancel-race.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    app_paths.ensure_dirs().unwrap();

    let adopt_dir = tmp.path().join("AdoptRaceDir");
    fs::create_dir_all(&adopt_dir).unwrap();
    let doc_bytes = b"matched-file-content";
    fs::write(adopt_dir.join("doc.txt"), doc_bytes).unwrap();

    let store = StateStore::open_in_app_paths(&app_paths).unwrap();
    store.set_machine_id("adopt-cancel-race-machine").unwrap();
    store.set_initialized(true).unwrap();
    drop(store);

    let mtime = "2026-10-01T12:00:00Z";
    let mock = MockServer::start().await;
    mount_default_events(&mock).await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/600/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 1,
            "entries": [file_entry("601", "doc.txt", "600", doc_bytes, mtime)]
        })))
        .expect(1)
        .mount(&mock)
        .await;

    let (hit_tx, hit_rx) = std::sync::mpsc::channel();
    Mock::given(method("GET"))
        .and(path("/2.0/folders/600"))
        .respond_with(NotifyDelayedJsonResponder {
            body: folder_entry("600", "RemoteAdoptedFolder", "0"),
            delay: Duration::from_millis(600),
            hit_tx: Mutex::new(Some(hit_tx)),
        })
        .mount(&mock)
        .await;

    let env = make_test_env(app_paths.clone(), real_home, "adopt-cancel-race-machine");
    let daemon = start_daemon(make_daemon_config(
        app_paths.clone(),
        env,
        &mock.uri(),
        5000,
    ))
    .await
    .unwrap();
    let sock = daemon.socket_path.clone();

    // 1. Complete pre-flight scan so cached preview is available for StartAdoptionExecute.
    let start_scan = IpcClient::send(
        &sock,
        &IpcRequest::StartAdoptionScan {
            local_dir: adopt_dir.display().to_string(),
            box_folder_id: "600".to_string(),
            options: AdoptionScanOptions::default(),
        },
    )
    .await
    .unwrap();
    let scan_job_id = match start_scan {
        IpcResponse::Ok(IpcPayload::AdoptionJob(job)) => job.job_id().to_string(),
        other => panic!("unexpected StartAdoptionScan response: {other:?}"),
    };
    let mut scan_done = false;
    for _ in 0..40 {
        let poll = IpcClient::send(
            &sock,
            &IpcRequest::GetAdoptionJob {
                job_id: Some(scan_job_id.clone()),
            },
        )
        .await
        .unwrap();
        if matches!(
            poll,
            IpcResponse::Ok(IpcPayload::AdoptionJob(ref j))
                if matches!(**j, AdoptionJobState::ScanCompleted { .. })
        ) {
            scan_done = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(scan_done, "adoption scan should complete");

    // 2. Start execute with `root_name: None` + `reuse_cached_preview: true` so it proceeds
    //    straight to `engine.client.get_folder_info("600")`.
    let start_exec = IpcClient::send(
        &sock,
        &IpcRequest::StartAdoptionExecute {
            local_dir: adopt_dir.display().to_string(),
            box_folder_id: "600".to_string(),
            root_name: None,
            sync_mode: SyncMode::ActiveTwoWay,
            local_override_path: None,
            options: AdoptionScanOptions::default(),
            plan: AdoptionPlan::new(AdoptionPolicyPreset::CloudAuthoritative),
            reuse_cached_preview: true,
        },
    )
    .await
    .unwrap();
    let exec_job_id = match start_exec {
        IpcResponse::Ok(IpcPayload::AdoptionJob(job)) => job.job_id().to_string(),
        other => panic!("unexpected StartAdoptionExecute response: {other:?}"),
    };

    // 3. Wait until `get_folder_info("600")` is actively in flight on the mock server.
    tokio::task::spawn_blocking(move || hit_rx.recv_timeout(Duration::from_secs(3)))
        .await
        .unwrap()
        .expect("expected execute_adoption_inner to reach get_folder_info");

    // 4. Cancel while `get_folder_info` is in flight -> must report Cancelled.
    let cancel_resp = IpcClient::send(
        &sock,
        &IpcRequest::CancelAdoptionJob {
            job_id: exec_job_id.clone(),
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(
            cancel_resp,
            IpcResponse::Ok(IpcPayload::AdoptionJob(ref j))
                if matches!(**j, AdoptionJobState::Cancelled { kind: AdoptionJobKind::Execute, .. })
        ),
        "expected Cancelled response during get_folder_info, got {cancel_resp:?}"
    );

    // 5. Wait past the 600ms mock delay so any non-cancelled continuation would have completed.
    tokio::time::sleep(Duration::from_millis(750)).await;

    let final_job = IpcClient::send(
        &sock,
        &IpcRequest::GetAdoptionJob {
            job_id: Some(exec_job_id),
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(
            final_job,
            IpcResponse::Ok(IpcPayload::AdoptionJob(ref j))
                if matches!(**j, AdoptionJobState::Cancelled { kind: AdoptionJobKind::Execute, .. })
        ),
        "cancelled execute job must remain Cancelled and never flip to ExecuteCompleted/Failed, got {final_job:?}"
    );
    assert!(
        !adopt_dir.join(ROOT_MARKER_FILENAME).exists(),
        "cancelled adoption must NEVER write .openboxsync-root"
    );
    {
        let s = StateStore::open_in_app_paths(&app_paths).unwrap();
        assert!(
            s.list_sync_roots().unwrap().is_empty(),
            "cancelled adoption must NEVER register a sync root in SQLite"
        );
    }

    // 6. Retrying execute afterwards succeeds cleanly using the preserved cached preview.
    let retry_exec = IpcClient::send(
        &sock,
        &IpcRequest::StartAdoptionExecute {
            local_dir: adopt_dir.display().to_string(),
            box_folder_id: "600".to_string(),
            root_name: Some("AdoptedAfterCancel".to_string()),
            sync_mode: SyncMode::ActiveTwoWay,
            local_override_path: None,
            options: AdoptionScanOptions::default(),
            plan: AdoptionPlan::new(AdoptionPolicyPreset::CloudAuthoritative),
            reuse_cached_preview: true,
        },
    )
    .await
    .unwrap();
    let retry_job_id = match retry_exec {
        IpcResponse::Ok(IpcPayload::AdoptionJob(job)) => job.job_id().to_string(),
        other => panic!("unexpected retry StartAdoptionExecute response: {other:?}"),
    };
    let mut completed = false;
    for _ in 0..40 {
        let poll = IpcClient::send(
            &sock,
            &IpcRequest::GetAdoptionJob {
                job_id: Some(retry_job_id.clone()),
            },
        )
        .await
        .unwrap();
        if matches!(
            poll,
            IpcResponse::Ok(IpcPayload::AdoptionJob(ref j))
                if matches!(**j, AdoptionJobState::ExecuteCompleted { .. })
        ) {
            completed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        completed,
        "adoption execute should succeed cleanly after a prior cancelled attempt"
    );

    daemon.shutdown();
    daemon.wait().await;
}

/// Verifies switching an enclosing disk root (`ActiveTwoWay`) with two carved-out nested
/// `OnlineOnly` children (including a pinned file) to `OnlineOnly`:
/// - when parent dehydration fails after unmounting nested children, rollback preserves every
///   nested `SyncRoot`, parent `ExclusionRule`, and pinned item, and remounts both children;
/// - once the failure condition clears, retrying succeeds cleanly, removes both collapsed nested
///   roots and their parent exclusions (without resurrecting stale `BoxItemId` exclusions), and
///   mounts the enclosing parent root as a single live `OnlineOnly` FUSE root.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_disk_to_online_only_multi_nested_rollback_and_clean_collapse_retry() {
    use std::os::unix::fs::PermissionsExt;

    if !require_or_probe_fuse_for_tests() {
        eprintln!(
            "skipping FUSE disk-to-online-only rollback test: /dev/fuse or fusermount3 unavailable"
        );
        return;
    }

    struct RestorePermGuard {
        path: PathBuf,
        mode: u32,
    }
    impl Drop for RestorePermGuard {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.mode));
        }
    }

    let tmp = TempDir::new().unwrap();
    let app_paths = AppPaths::from_root(tmp.path().join("app.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    app_paths.ensure_dirs().unwrap();

    let box_dir = tmp.path().join("Box");
    let store = StateStore::open_in_app_paths(&app_paths).unwrap();
    store.set_machine_id("disk-to-oo-rollback-machine").unwrap();
    store.set_initialized(true).unwrap();
    let mounts = MountTable::from_proc_mountinfo().unwrap();
    let parent_root = initialize_sync_root(
        &store,
        &mounts,
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &box_dir,
        None,
    )
    .unwrap();
    drop(store);

    let work_bytes = b"work native file content".to_vec();
    let archive_bytes = Arc::new(deterministic_bytes(16 * 1024, 0x41));
    let deep_bytes = Arc::new(deterministic_bytes(24 * 1024, 0x72));
    let mtime = "2026-10-01T12:00:00Z";

    let mock = MockServer::start().await;
    mount_default_events(&mock).await;

    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [
                folder_entry("100", "Work", "0"),
                folder_entry("200", "Archive", "0"),
                folder_entry("300", "Projects", "0")
            ],
            "total_count": 3
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/100/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [file_entry("101", "notes.txt", "100", &work_bytes, mtime)],
            "total_count": 1
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/200/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [file_entry("201", "a.bin", "200", &archive_bytes, mtime)],
            "total_count": 1
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/300/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [folder_entry("301", "DeepMedia", "300")],
            "total_count": 1
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/301/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [file_entry("302", "video.bin", "301", &deep_bytes, mtime)],
            "total_count": 1
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/101/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::new(work_bytes.clone()), "0".to_string())
                .with_calls(Arc::new(AtomicUsize::new(0))),
        )
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/201/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::clone(&archive_bytes), "0".to_string())
                .with_calls(Arc::new(AtomicUsize::new(0))),
        )
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/302/content"))
        .respond_with(
            RangeBytesResponder::new(Arc::clone(&deep_bytes), "0".to_string())
                .with_calls(Arc::new(AtomicUsize::new(0))),
        )
        .mount(&mock)
        .await;

    let env = make_test_env(app_paths.clone(), real_home, "disk-to-oo-rollback-machine");
    let daemon = start_daemon(make_daemon_config(
        app_paths.clone(),
        env,
        &mock.uri(),
        5000,
    ))
    .await
    .unwrap();
    let sock = daemon.socket_path.clone();

    assert!(matches!(
        IpcClient::send(&sock, &IpcRequest::SyncNow { root_id: None })
            .await
            .unwrap(),
        IpcResponse::Ok(IpcPayload::Ack { .. })
    ));

    // Carve out TWO nested OnlineOnly roots at depth 1 (`Archive`) and depth 2 (`Projects/DeepMedia`).
    let archive_dir = box_dir.join("Archive");
    let deep_dir = box_dir.join("Projects/DeepMedia");
    let mut nested_ids = Vec::new();
    for p in [&archive_dir, &deep_dir] {
        let resp = IpcClient::send(
            &sock,
            &IpcRequest::MakeSubtreeOnlineOnly {
                path: p.display().to_string(),
            },
        )
        .await
        .unwrap();
        let IpcResponse::Ok(IpcPayload::RootUpdated { root, .. }) = resp else {
            panic!("expected RootUpdated on MakeSubtreeOnlineOnly, got {resp:?}");
        };
        nested_ids.push(root.id);
        assert!(wait_for_mount(p, true).await);
    }
    let archive_root_id = nested_ids[0];
    let deep_root_id = nested_ids[1];

    // Pin `video.bin` inside `DeepMedia` (the deeper child visited first during collapse).
    let pin_resp = IpcClient::send(
        &sock,
        &IpcRequest::SetPathPinned {
            path: deep_dir.join("video.bin").display().to_string(),
            pinned: true,
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(pin_resp, IpcResponse::Ok(IpcPayload::PathPinUpdated { .. })),
        "expected PathPinUpdated on pin, got {pin_resp:?}"
    );
    let pinned_disk_path = {
        let s = StateStore::open_in_app_paths(&app_paths).unwrap();
        let pins = s.list_pinned_items_for_root(deep_root_id).unwrap();
        assert_eq!(pins.len(), 1);
        PathBuf::from(pins[0].pinned_path.as_ref().expect("hydrated pinned path"))
    };
    assert!(pinned_disk_path.exists());

    // Make `Box/Work` read-only (0o555) so pre-check dirty scan succeeds while parent dehydration
    // fails with EACCES when unlinking `Box/Work/notes.txt` (skip rollback assertion only if euid==0).
    let work_dir = box_dir.join("Work");
    let can_enforce_ro = {
        let _guard = RestorePermGuard {
            path: work_dir.clone(),
            mode: 0o755,
        };
        fs::set_permissions(&work_dir, fs::Permissions::from_mode(0o555)).unwrap();
        let probe = work_dir.join(".perm_probe");
        let denied = fs::write(&probe, b"x").is_err();
        let _ = fs::remove_file(&probe);
        denied
    };

    if can_enforce_ro {
        let perm_guard = RestorePermGuard {
            path: work_dir.clone(),
            mode: 0o755,
        };
        fs::set_permissions(&work_dir, fs::Permissions::from_mode(0o555)).unwrap();

        let fail_resp = IpcClient::send(
            &sock,
            &IpcRequest::UpsertSyncRoot {
                box_folder_id: "0".to_string(),
                name: "Box".to_string(),
                sync_mode: SyncMode::OnlineOnly,
                local_path: box_dir.display().to_string(),
                local_override_path: None,
            },
        )
        .await
        .unwrap();
        assert!(
            matches!(fail_resp, IpcResponse::Error { ref code, .. } if code == "mode_switch_failed"),
            "expected mode_switch_failed when parent dehydration fails, got {fail_resp:?}"
        );

        drop(perm_guard);

        // Both nested OnlineOnly children MUST remain registered, excluded on parent, pinned,
        // and remounted cleanly on FUSE!
        assert!(wait_for_mount(&archive_dir, true).await);
        assert!(wait_for_mount(&deep_dir, true).await);
        assert_eq!(fs::read(archive_dir.join("a.bin")).unwrap(), *archive_bytes);
        assert_eq!(fs::read(deep_dir.join("video.bin")).unwrap(), *deep_bytes);

        let s = StateStore::open_in_app_paths(&app_paths).unwrap();
        assert_eq!(
            s.get_sync_root(parent_root.id).unwrap().unwrap().sync_mode,
            SyncMode::ActiveTwoWay
        );
        assert!(s.get_sync_root(archive_root_id).unwrap().is_some());
        assert!(s.get_sync_root(deep_root_id).unwrap().is_some());
        let rules = s.list_exclusion_rules(parent_root.id).unwrap();
        for (bid, rel) in [("200", "Archive"), ("301", "Projects/DeepMedia")] {
            assert!(rules
                .iter()
                .any(|r| r.rule_type == ExclusionRuleType::BoxItemId && r.pattern == bid));
            assert!(rules
                .iter()
                .any(|r| r.rule_type == ExclusionRuleType::RelPath && r.pattern == rel));
        }
        assert_eq!(s.list_pinned_items_for_root(deep_root_id).unwrap().len(), 1);
        assert!(pinned_disk_path.exists());
    }

    // With permissions restored, switching parent `Box` to `OnlineOnly` succeeds cleanly, collapses
    // both nested children, removes stale exclusions without resurrecting `BoxItemId` rules, and
    // serves all three subtrees through the single parent `OnlineOnly` FUSE mount.
    let ok_resp = IpcClient::send(
        &sock,
        &IpcRequest::UpsertSyncRoot {
            box_folder_id: "0".to_string(),
            name: "Box".to_string(),
            sync_mode: SyncMode::OnlineOnly,
            local_path: box_dir.display().to_string(),
            local_override_path: None,
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(ok_resp, IpcResponse::Ok(IpcPayload::RootUpdated { ref root, .. }) if root.sync_mode == SyncMode::OnlineOnly),
        "expected OnlineOnly RootUpdated on clean retry, got {ok_resp:?}"
    );

    assert!(wait_for_mount(&box_dir, true).await);
    assert_eq!(
        fs::read(box_dir.join("Work/notes.txt")).unwrap(),
        work_bytes
    );
    assert_eq!(
        fs::read(box_dir.join("Archive/a.bin")).unwrap(),
        *archive_bytes
    );
    assert_eq!(
        fs::read(box_dir.join("Projects/DeepMedia/video.bin")).unwrap(),
        *deep_bytes
    );

    let s = StateStore::open_in_app_paths(&app_paths).unwrap();
    assert!(s.get_sync_root(archive_root_id).unwrap().is_none());
    assert!(s.get_sync_root(deep_root_id).unwrap().is_none());
    let final_rules = s.list_exclusion_rules(parent_root.id).unwrap();
    assert!(
        final_rules.is_empty(),
        "collapsed nested children must not leave stale or resurrected exclusions on parent, got {final_rules:?}"
    );

    daemon.shutdown();
    daemon.wait().await;
    assert!(wait_for_mount(&box_dir, false).await);
}
