#![cfg(target_os = "linux")]

use async_trait::async_trait;
use chrono::{NaiveDate, Utc};
use openboxsync_core::auth::{AuthError, AuthProvider};
use openboxsync_core::box_api::{BoxApiClient, BoxApiConfig};
use openboxsync_core::db::{HydrationSettings, StateStore, SyncMode};
use openboxsync_core::hydration::{
    DirtyFlushOutcome, HydrationCacheManager, HydrationConfig, RemoteFileSpec,
};
use openboxsync_core::ipc::{
    DaemonPhase, DeselectDirtyPolicyDto, IpcClient, IpcPayload, IpcRequest, IpcResponse,
};
use openboxsync_core::paths::{sanitize_host_command_env, AppPaths, RealUserHome};
use openboxsync_core::reconciler::ReconcilePolicy;
use openboxsync_core::startup::{
    find_fusermount_binary, initialize_sync_root, is_enotconn_error,
    require_or_probe_fuse_for_tests, unmount_fuse_mountpoint, MountTable, StartupEnvironment,
    StartupMode, StartupValidator, DEFAULT_STALE_BOXPART_AGE,
};
use openboxsync_daemon::daemon::{start_daemon, DaemonConfig};
use openboxsync_daemon::fuse_mount::{
    OnlineOnlyMountConfig, OnlineOnlyMountHandle, VIRTUAL_NOINDEX_FILENAME, XDG_ROBOTS_INDEX_XATTR,
};
use openboxsync_daemon::notifications::{NotificationUrgency, Notifier};
use openboxsync_test_support::live_mock_box::{LiveMockBoxResponder, LiveMockBoxState};
use serde_json::json;
use sha1::{Digest, Sha1};
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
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

/// Responds to HTTP `GET /2.0/files/{id}/content` supporting `Range: bytes=start-end` (`206`)
/// and full-body `200 OK` downloads.
struct RangeBytesResponder {
    data: Arc<Vec<u8>>,
    etag: String,
    calls: Arc<AtomicUsize>,
}

impl Respond for RangeBytesResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let total = self.data.len();

        if let Some(range_hdr) = request.headers.get("range").and_then(|v| v.to_str().ok()) {
            if let Some(spec) = range_hdr.strip_prefix("bytes=") {
                if let Some((start_s, end_s)) = spec.split_once('-') {
                    if let Ok(start) = start_s.trim().parse::<usize>() {
                        if start >= total {
                            return ResponseTemplate::new(416)
                                .insert_header("Content-Range", format!("bytes */{total}"));
                        }
                        let end_incl = if end_s.trim().is_empty() {
                            total - 1
                        } else {
                            end_s
                                .trim()
                                .parse::<usize>()
                                .unwrap_or(total - 1)
                                .min(total - 1)
                        };
                        let slice = &self.data[start..=end_incl];
                        return ResponseTemplate::new(206)
                            .insert_header("ETag", format!("\"{}\"", self.etag))
                            .insert_header(
                                "Content-Range",
                                format!("bytes {start}-{end_incl}/{total}"),
                            )
                            .set_body_bytes(slice.to_vec());
                    }
                }
            }
        }

        ResponseTemplate::new(200)
            .insert_header("ETag", format!("\"{}\"", self.etag))
            .set_body_bytes(self.data.as_slice().to_vec())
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
        hostname: "workstation".to_string(),
        today: NaiveDate::from_ymd_opt(2026, 11, 29),
    }
}

fn read_xattr_string(path: &Path, name: &str) -> io::Result<String> {
    let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
    let c_name = CString::new(name).unwrap();
    let mut buf = vec![0u8; 128];
    let rc = unsafe {
        libc::getxattr(
            c_path.as_ptr(),
            c_name.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(rc as usize);
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn statvfs_avail_and_total(path: &Path) -> (u64, u64) {
    let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut st) };
    assert_eq!(rc, 0, "statvfs failed: {}", io::Error::last_os_error());
    let unit = if st.f_frsize > 0 {
        st.f_frsize as u64
    } else {
        st.f_bsize as u64
    };
    ((st.f_bavail as u64) * unit, (st.f_blocks as u64) * unit)
}

fn run_du_bytes(path: &Path) -> Option<u64> {
    let out = Command::new("du")
        .arg("-s")
        .arg("-B1")
        .arg(path)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()
}

struct MountCleanupGuard(PathBuf);

impl Drop for MountCleanupGuard {
    fn drop(&mut self) {
        let _ = unmount_fuse_mountpoint(&self.0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_fuse_stat_cloud_size_zero_du_blocks_read_hydration_statfs_and_idle_eviction() {
    if !require_or_probe_fuse_for_tests() {
        eprintln!("skipping FUSE mount test: /dev/fuse or fusermount3 unavailable");
        return;
    }

    let server = MockServer::start().await;
    let file_size = 6 * 1024 * 1024; // 6 MiB (2 x 4 MiB blocks)
    let payload = Arc::new(deterministic_bytes(file_size, 7));
    let expected_sha1 = sha1_hex(&payload);
    let download_calls = Arc::new(AtomicUsize::new(0));

    Mock::given(method("GET"))
        .and(path("/2.0/folders/folder_online_1/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 1,
            "entries": [{
                "type": "file",
                "id": "file_6m",
                "name": "dataset.bin",
                "size": file_size,
                "sha1": expected_sha1,
                "etag": "1",
                "content_modified_at": "2026-11-29T12:00:00Z",
                "parent": { "type": "folder", "id": "folder_online_1" },
                "item_status": "active"
            }]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/file_6m/content"))
        .respond_with(RangeBytesResponder {
            data: Arc::clone(&payload),
            etag: "1".to_string(),
            calls: Arc::clone(&download_calls),
        })
        .mount(&server)
        .await;

    Mock::given(method("OPTIONS"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [{ "url": format!("{}/realtime", server.uri()) }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/realtime"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(30))
                .set_body_json(json!({ "message": "reconnect" })),
        )
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    let mount_dir = tmp.path().join("OnlineMount");
    let _guard = MountCleanupGuard(mount_dir.clone());

    let max_cache_bytes = 16 * 1024 * 1024; // 16 MiB budget
    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-fuse-1").unwrap();
    store
        .save_hydration_settings(
            &paths,
            &HydrationSettings {
                cache_dir: paths.default_hydration_cache_dir(),
                max_cache_bytes,
                idle_evict_secs: 1,
                thumbnailer_guard_bytes: 2 * 1024 * 1024,
            },
        )
        .unwrap();

    let host_mt =
        MountTable::from_proc_mountinfo().unwrap_or_else(|_| MountTable::from_mount_points(["/"]));
    let root = initialize_sync_root(
        &store,
        &host_mt,
        "folder_online_1",
        "OnlineMount",
        SyncMode::OnlineOnly,
        &mount_dir,
        None,
    )
    .unwrap();
    drop(store);

    let notifier = RecordingNotifier::default();
    let env = make_test_env(paths.clone(), real_home, "machine-fuse-1");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.notifier_override = Some(Arc::new(notifier.clone()));
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.use_live_mount_table = true;
    cfg.hydration_sweep_interval = Duration::from_millis(150);
    cfg.mount_config = OnlineOnlyMountConfig {
        hydration_notify_threshold_bytes: 1024 * 1024, // 1 MiB threshold to test progress notifications
        ..OnlineOnlyMountConfig::default()
    };

    let daemon = start_daemon(cfg).await.unwrap();
    assert!(
        daemon.watched_root_ids().is_empty(),
        "OnlineOnly FUSE mount must never be watched by inotify"
    );
    assert_eq!(daemon.mounted_fuse_root_ids().await, vec![root.id]);

    // SystemInfo must report `fuse_available: true`.
    let sys_resp = IpcClient::send(&daemon.socket_path, &IpcRequest::SystemInfo)
        .await
        .unwrap();
    let IpcResponse::Ok(IpcPayload::SystemInfo(sys_info)) = sys_resp else {
        panic!("expected SystemInfo");
    };
    assert!(sys_info.fuse_available);

    // Virtual `.noindex` and `user.xdg.robots.index="false"` hints must be exposed.
    let noindex_meta = fs::metadata(mount_dir.join(VIRTUAL_NOINDEX_FILENAME)).unwrap();
    assert_eq!(noindex_meta.len(), 0);
    assert_eq!(noindex_meta.blocks(), 0);
    assert_eq!(
        read_xattr_string(&mount_dir, XDG_ROBOTS_INDEX_XATTR).unwrap(),
        "false"
    );

    // Unhydrated POSIX `stat` & `du`: real cloud byte size, `0` allocated blocks, `0` downloads!
    let file_path = mount_dir.join("dataset.bin");
    let unhydrated_meta = fs::metadata(&file_path).unwrap();
    assert_eq!(unhydrated_meta.len(), file_size as u64);
    assert_eq!(unhydrated_meta.blocks(), 0);
    if let Some(du_bytes) = run_du_bytes(&mount_dir) {
        assert_eq!(du_bytes, 0, "du -B1 on unhydrated mount must be 0 bytes");
    }
    assert_eq!(download_calls.load(Ordering::SeqCst), 0);

    // `statfs` must report real underlying cache-filesystem capacity (not capped at `max_cache_bytes`).
    let (avail_before, total_budget) = statvfs_avail_and_total(&mount_dir);
    assert!(total_budget >= max_cache_bytes);
    assert!(avail_before > 0);

    // Zero unpinned DB bloat: `tracked_items` remains 0 rows.
    let check_store = StateStore::open_in_app_paths(&paths).unwrap();
    assert_eq!(check_store.count_tracked_items().unwrap(), 0);

    // Read full 6 MiB file through kernel FUSE VFS -> hydrates 2 x 4 MiB chunks.
    let read_back = tokio::task::spawn_blocking({
        let fp = file_path.clone();
        move || fs::read(fp)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(read_back.len(), file_size);
    assert_eq!(sha1_hex(&read_back), expected_sha1);

    let hydrated_meta = fs::metadata(&file_path).unwrap();
    assert_eq!(hydrated_meta.len(), file_size as u64);
    assert!(hydrated_meta.blocks() * 512 >= file_size as u64);
    let (avail_hydrated, _) = statvfs_avail_and_total(&mount_dir);
    assert!(avail_hydrated > 0);

    // Large hydration progress/completion notifications must have fired.
    let notes = notifier.snapshot();
    assert!(
        notes
            .iter()
            .any(|(title, body, _)| title.contains("Hydrating") && body.contains("dataset.bin")),
        "expected hydration start/progress notification, got: {notes:?}"
    );
    assert!(
        notes
            .iter()
            .any(|(title, body, _)| title.contains("Ready") && body.contains("dataset.bin")),
        "expected hydration completion notification, got: {notes:?}"
    );

    // Wait for `idle_evict_secs = 1` + sweeper tick -> cache & `st_blocks` must return to 0 bytes!
    let hyd = daemon.controller.hydration_manager().await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    loop {
        if hyd.clean_blocks_disk_bytes().await.unwrap() == 0 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for idle sweeper to evict clean cache back to 0 bytes"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let evicted_meta = fs::metadata(&file_path).unwrap();
    assert_eq!(evicted_meta.len(), file_size as u64);
    assert_eq!(evicted_meta.blocks(), 0);
    if let Some(du_after) = run_du_bytes(&mount_dir) {
        assert_eq!(du_after, 0);
    }
    let (avail_after, _) = statvfs_avail_and_total(&mount_dir);
    assert!(avail_after > 0);
    assert_eq!(check_store.count_tracked_items().unwrap(), 0);

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_fuse_editor_atomic_save_scratch_and_rename_preserves_box_file_id() {
    if !require_or_probe_fuse_for_tests() {
        eprintln!("skipping FUSE atomic-save test: /dev/fuse or fusermount3 unavailable");
        return;
    }

    let server = MockServer::start().await;
    let initial_bytes = b"version 1 original report\n".to_vec();
    let initial_sha1 = sha1_hex(&initial_bytes);

    Mock::given(method("GET"))
        .and(path("/2.0/folders/folder_edit/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 1,
            "entries": [{
                "type": "file",
                "id": "file_report_42",
                "name": "report.txt",
                "size": initial_bytes.len(),
                "sha1": initial_sha1,
                "etag": "1",
                "content_modified_at": "2026-11-29T12:00:00Z",
                "parent": { "type": "folder", "id": "folder_edit" },
                "item_status": "active"
            }]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/file_report_42/content"))
        .respond_with(RangeBytesResponder {
            data: Arc::new(initial_bytes.clone()),
            etag: "1".to_string(),
            calls: Arc::new(AtomicUsize::new(0)),
        })
        .mount(&server)
        .await;

    let version_uploads = Arc::new(AtomicUsize::new(0));
    let new_file_uploads = Arc::new(AtomicUsize::new(0));
    let delete_calls = Arc::new(AtomicUsize::new(0));

    struct VersionUploadResponder {
        count: Arc<AtomicUsize>,
    }
    impl Respond for VersionUploadResponder {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let n = self.count.fetch_add(1, Ordering::SeqCst) + 1;
            let body_str = String::from_utf8_lossy(&request.body);
            let content = if body_str.contains("GIO atomic save v2") {
                b"GIO atomic save v2\n".as_slice()
            } else {
                b"Kate non-ignored atomic save v3\n".as_slice()
            };
            ResponseTemplate::new(201).set_body_json(json!({
                "entries": [{
                    "type": "file",
                    "id": "file_report_42",
                    "name": "report.txt",
                    "size": content.len(),
                    "sha1": sha1_hex(content),
                    "etag": format!("{}", n + 1),
                    "content_modified_at": "2026-11-29T12:05:00Z",
                    "parent": { "type": "folder", "id": "folder_edit" },
                    "item_status": "active"
                }]
            }))
        }
    }

    Mock::given(method("POST"))
        .and(path("/api/2.0/files/file_report_42/content"))
        .respond_with(VersionUploadResponder {
            count: Arc::clone(&version_uploads),
        })
        .mount(&server)
        .await;

    struct CounterResponder(Arc<AtomicUsize>, u16);
    impl Respond for CounterResponder {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            self.0.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(self.1)
        }
    }

    Mock::given(method("POST"))
        .and(path("/api/2.0/files/content"))
        .respond_with(CounterResponder(Arc::clone(&new_file_uploads), 500))
        .mount(&server)
        .await;

    Mock::given(method("DELETE"))
        .and(path("/2.0/files/file_report_42"))
        .respond_with(CounterResponder(Arc::clone(&delete_calls), 500))
        .mount(&server)
        .await;

    Mock::given(method("OPTIONS"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [{ "url": format!("{}/realtime", server.uri()) }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/realtime"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(30))
                .set_body_json(json!({ "message": "reconnect" })),
        )
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    let mount_dir = tmp.path().join("EditMount");
    let _guard = MountCleanupGuard(mount_dir.clone());

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-edit-1").unwrap();
    let host_mt =
        MountTable::from_proc_mountinfo().unwrap_or_else(|_| MountTable::from_mount_points(["/"]));
    initialize_sync_root(
        &store,
        &host_mt,
        "folder_edit",
        "EditMount",
        SyncMode::OnlineOnly,
        &mount_dir,
        None,
    )
    .unwrap();
    drop(store);

    let env = make_test_env(paths.clone(), real_home, "machine-edit-1");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.use_live_mount_table = true;

    let daemon = start_daemon(cfg).await.unwrap();
    let check_store = StateStore::open_in_app_paths(&paths).unwrap();

    // 1. Editor swap/lock + GIO `.goutputstream-*` atomic save:
    //    Scratch files must never enter `dirty_staging_files` or upload to Box; renaming
    //    `.goutputstream-XYZ` onto `report.txt` must upload in-place to `file_report_42`.
    let mount_for_gio = mount_dir.clone();
    tokio::task::spawn_blocking(move || {
        let swp = mount_for_gio.join(".report.txt.swp");
        fs::write(&swp, b"vim swap scratch").unwrap();
        assert_eq!(fs::read(&swp).unwrap(), b"vim swap scratch");

        let gio_tmp = mount_for_gio.join(".goutputstream-99ABC");
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&gio_tmp)
                .unwrap();
            f.write_all(b"GIO atomic save v2\n").unwrap();
            f.sync_all().unwrap();
        }
        fs::rename(&gio_tmp, mount_for_gio.join("report.txt")).unwrap();
        fs::remove_file(&swp).unwrap();
    })
    .await
    .unwrap();

    assert_eq!(version_uploads.load(Ordering::SeqCst), 1);
    assert_eq!(new_file_uploads.load(Ordering::SeqCst), 0);
    assert_eq!(delete_calls.load(Ordering::SeqCst), 0);
    assert_eq!(check_store.count_dirty_staging_files().unwrap(), 0);
    assert_eq!(
        fs::metadata(mount_dir.join("report.txt")).unwrap().len(),
        b"GIO atomic save v2\n".len() as u64
    );

    // 2. Non-ignored temporary file (`report.txt.atomic_tmp` -> `report.txt`) atomic save:
    //    Coalesces with `rename` and updates `file_report_42` in-place with zero `DELETE` or new-file POST!
    let mount_for_kate = mount_dir.clone();
    tokio::task::spawn_blocking(move || {
        let tmp_f = mount_for_kate.join("report.txt.atomic_tmp");
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_f)
                .unwrap();
            f.write_all(b"Kate non-ignored atomic save v3\n").unwrap();
            f.sync_all().unwrap();
        }
        fs::rename(&tmp_f, mount_for_kate.join("report.txt")).unwrap();
    })
    .await
    .unwrap();

    assert_eq!(version_uploads.load(Ordering::SeqCst), 2);
    assert_eq!(new_file_uploads.load(Ordering::SeqCst), 0);
    assert_eq!(delete_calls.load(Ordering::SeqCst), 0);
    assert_eq!(check_store.count_dirty_staging_files().unwrap(), 0);
    assert_eq!(
        fs::metadata(mount_dir.join("report.txt")).unwrap().len(),
        b"Kate non-ignored atomic save v3\n".len() as u64
    );

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_fuse_caller_pid_thumbnailer_storm_guard_and_pinned_override() {
    if !require_or_probe_fuse_for_tests() {
        eprintln!("skipping FUSE thumbnailer guard test: /dev/fuse or fusermount3 unavailable");
        return;
    }

    let server = MockServer::start().await;
    let video_bytes = Arc::new(deterministic_bytes(256 * 1024, 19)); // 256 KiB (> 64 KiB guard)
    let video_sha1 = sha1_hex(&video_bytes);
    let unpinned_downloads = Arc::new(AtomicUsize::new(0));
    let pinned_downloads = Arc::new(AtomicUsize::new(0));

    Mock::given(method("GET"))
        .and(path("/2.0/folders/folder_media/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 2,
            "entries": [
                {
                    "type": "file",
                    "id": "vid_unpinned",
                    "name": "vacation.mp4",
                    "size": video_bytes.len(),
                    "sha1": video_sha1,
                    "etag": "1",
                    "content_modified_at": "2026-11-29T12:00:00Z",
                    "parent": { "type": "folder", "id": "folder_media" },
                    "item_status": "active"
                },
                {
                    "type": "file",
                    "id": "vid_pinned",
                    "name": "offline_demo.mp4",
                    "size": video_bytes.len(),
                    "sha1": video_sha1,
                    "etag": "1",
                    "content_modified_at": "2026-11-29T12:00:00Z",
                    "parent": { "type": "folder", "id": "folder_media" },
                    "item_status": "active"
                }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/vid_unpinned/content"))
        .respond_with(RangeBytesResponder {
            data: Arc::clone(&video_bytes),
            etag: "1".to_string(),
            calls: Arc::clone(&unpinned_downloads),
        })
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/vid_pinned/content"))
        .respond_with(RangeBytesResponder {
            data: Arc::clone(&video_bytes),
            etag: "1".to_string(),
            calls: Arc::clone(&pinned_downloads),
        })
        .mount(&server)
        .await;

    Mock::given(method("OPTIONS"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [{ "url": format!("{}/realtime", server.uri()) }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/realtime"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(30))
                .set_body_json(json!({ "message": "reconnect" })),
        )
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    let mount_dir = tmp.path().join("MediaMount");
    let _guard = MountCleanupGuard(mount_dir.clone());

    let store = Arc::new(StateStore::open_in_app_paths(&paths).unwrap());
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-media-1").unwrap();
    store
        .save_hydration_settings(
            &paths,
            &HydrationSettings {
                cache_dir: paths.default_hydration_cache_dir(),
                max_cache_bytes: 32 * 1024 * 1024,
                idle_evict_secs: 60,
                thumbnailer_guard_bytes: 64 * 1024, // 64 KiB guard
            },
        )
        .unwrap();

    let host_mt =
        MountTable::from_proc_mountinfo().unwrap_or_else(|_| MountTable::from_mount_points(["/"]));
    let root = initialize_sync_root(
        &store,
        &host_mt,
        "folder_media",
        "MediaMount",
        SyncMode::OnlineOnly,
        &mount_dir,
        None,
    )
    .unwrap();

    // Pin `offline_demo.mp4` offline before starting the daemon.
    let api_client = Arc::new(
        BoxApiClient::new(
            Arc::new(DummyAuth),
            BoxApiConfig {
                api_base_url: server.uri(),
                upload_base_url: server.uri(),
                ..BoxApiConfig::default()
            },
        )
        .unwrap(),
    );
    let pre_hyd = HydrationCacheManager::open(
        paths.clone(),
        Arc::clone(&store),
        api_client,
        HydrationConfig::default(),
    )
    .unwrap();
    pre_hyd
        .pin_file_offline(&RemoteFileSpec {
            sync_root_id: root.id,
            box_file_id: "vid_pinned".to_string(),
            parent_box_id: "folder_media".to_string(),
            rel_path: "offline_demo.mp4".to_string(),
            size: video_bytes.len() as u64,
            sha1: Some(video_sha1.clone()),
            etag: Some("1".to_string()),
            content_modified_at: Some("2026-11-29T12:00:00Z".to_string()),
        })
        .await
        .unwrap();
    drop(pre_hyd);
    drop(store);

    let env = make_test_env(paths.clone(), real_home, "machine-media-1");
    let mut cfg = DaemonConfig::new(paths, env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.use_live_mount_table = true;

    let daemon = start_daemon(cfg).await.unwrap();

    // Spawn real OS threads setting `/proc/<tid>/comm` via `prctl(PR_SET_NAME)` to known desktop
    // thumbnailers & search indexers (`ffmpegthumbnailer`, `kioworker`, `baloo_file_extractor`).
    for comm_name in ["ffmpegthumbnail", "kioworker", "baloo_file_extr"] {
        let unpinned_path = mount_dir.join("vacation.mp4");
        let pinned_path = mount_dir.join("offline_demo.mp4");
        let cname = CString::new(comm_name).unwrap();
        let expected_len = video_bytes.len();

        std::thread::spawn(move || {
            unsafe {
                libc::prctl(libc::PR_SET_NAME, cname.as_ptr(), 0, 0, 0);
            }
            // `stat` is still allowed (shows 256 KiB cloud size at 0 blocks without downloading).
            let meta = fs::metadata(&unpinned_path).unwrap();
            assert_eq!(meta.len(), expected_len as u64);
            assert_eq!(meta.blocks(), 0);

            // `open`/`read` on unpinned file > 64 KiB MUST be blocked with EACCES!
            let err = fs::read(&unpinned_path).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

            // Explicitly `PinnedOffline` file IS allowed even for thumbnailers!
            let pinned_data = fs::read(&pinned_path).unwrap();
            assert_eq!(pinned_data.len(), expected_len);
        })
        .join()
        .unwrap();
    }

    // Zero network requests were made for `vid_unpinned` during thumbnailer/indexer scans!
    assert_eq!(unpinned_downloads.load(Ordering::SeqCst), 0);

    // Normal user application thread (`comm = "mpv_player"`) hydrates `vacation.mp4` cleanly.
    let unpinned_path = mount_dir.join("vacation.mp4");
    let user_read = std::thread::spawn(move || {
        let cname = CString::new("mpv_player").unwrap();
        unsafe {
            libc::prctl(libc::PR_SET_NAME, cname.as_ptr(), 0, 0, 0);
        }
        fs::read(&unpinned_path).unwrap()
    })
    .join()
    .unwrap();
    assert_eq!(sha1_hex(&user_read), video_sha1);
    assert_eq!(unpinned_downloads.load(Ordering::SeqCst), 1);

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_fuse_live_events_invalidation_and_hydration_cancel() {
    if !require_or_probe_fuse_for_tests() {
        eprintln!("skipping FUSE events/cancel test: /dev/fuse or fusermount3 unavailable");
        return;
    }

    let server = MockServer::start().await;
    let phase = Arc::new(AtomicUsize::new(0));
    let v1 = b"initial cloud text".to_vec();
    let v2 = b"updated cloud text from Box event".to_vec();
    let slow_size: u64 = 4 * 1024 * 1024;

    struct DynamicListingResponder {
        phase: Arc<AtomicUsize>,
        v1_len: usize,
        v1_sha1: String,
        v2_len: usize,
        v2_sha1: String,
        slow_size: u64,
    }
    impl Respond for DynamicListingResponder {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            if self.phase.load(Ordering::SeqCst) == 0 {
                ResponseTemplate::new(200).set_body_json(json!({
                    "total_count": 2,
                    "entries": [
                        {
                            "type": "file",
                            "id": "doc_live",
                            "name": "live.txt",
                            "size": self.v1_len,
                            "sha1": self.v1_sha1,
                            "etag": "1",
                            "parent": { "type": "folder", "id": "folder_ev" },
                            "item_status": "active"
                        },
                        {
                            "type": "file",
                            "id": "slow_big",
                            "name": "slow.bin",
                            "size": self.slow_size,
                            "etag": "1",
                            "parent": { "type": "folder", "id": "folder_ev" },
                            "item_status": "active"
                        }
                    ]
                }))
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "total_count": 3,
                    "entries": [
                        {
                            "type": "file",
                            "id": "doc_live",
                            "name": "live.txt",
                            "size": self.v2_len,
                            "sha1": self.v2_sha1,
                            "etag": "2",
                            "parent": { "type": "folder", "id": "folder_ev" },
                            "item_status": "active"
                        },
                        {
                            "type": "file",
                            "id": "doc_added",
                            "name": "added_remotely.txt",
                            "size": 5,
                            "etag": "1",
                            "parent": { "type": "folder", "id": "folder_ev" },
                            "item_status": "active"
                        },
                        {
                            "type": "file",
                            "id": "slow_big",
                            "name": "slow.bin",
                            "size": self.slow_size,
                            "etag": "1",
                            "parent": { "type": "folder", "id": "folder_ev" },
                            "item_status": "active"
                        }
                    ]
                }))
            }
        }
    }

    struct DynamicDocResponder {
        phase: Arc<AtomicUsize>,
        v1: Vec<u8>,
        v2: Vec<u8>,
    }
    impl Respond for DynamicDocResponder {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            if self.phase.load(Ordering::SeqCst) == 0 {
                ResponseTemplate::new(206)
                    .insert_header("ETag", "\"1\"")
                    .set_body_bytes(self.v1.clone())
            } else {
                ResponseTemplate::new(206)
                    .insert_header("ETag", "\"2\"")
                    .set_body_bytes(self.v2.clone())
            }
        }
    }

    Mock::given(method("GET"))
        .and(path("/2.0/folders/folder_ev/items"))
        .respond_with(DynamicListingResponder {
            phase: Arc::clone(&phase),
            v1_len: v1.len(),
            v1_sha1: sha1_hex(&v1),
            v2_len: v2.len(),
            v2_sha1: sha1_hex(&v2),
            slow_size,
        })
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/doc_live/content"))
        .respond_with(DynamicDocResponder {
            phase: Arc::clone(&phase),
            v1: v1.clone(),
            v2: v2.clone(),
        })
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/slow_big/content"))
        .respond_with(
            ResponseTemplate::new(206)
                .set_delay(Duration::from_secs(15))
                .set_body_bytes(vec![0u8; 4096]),
        )
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "next_stream_position": "cursor_2",
            "entries": [
                {
                    "event_id": "ev_1",
                    "event_type": "ITEM_UPLOAD",
                    "source": {
                        "type": "file",
                        "id": "doc_live",
                        "name": "live.txt",
                        "etag": "2",
                        "parent": { "type": "folder", "id": "folder_ev" }
                    }
                },
                {
                    "event_id": "ev_2",
                    "event_type": "ITEM_CREATE",
                    "source": {
                        "type": "file",
                        "id": "doc_added",
                        "name": "added_remotely.txt",
                        "etag": "1",
                        "parent": { "type": "folder", "id": "folder_ev" }
                    }
                }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("OPTIONS"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [{ "url": format!("{}/realtime", server.uri()) }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/realtime"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(30))
                .set_body_json(json!({ "message": "reconnect" })),
        )
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    let mount_dir = tmp.path().join("EventsMount");
    let _guard = MountCleanupGuard(mount_dir.clone());

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-ev-1").unwrap();
    store.set_event_stream_position("cursor_1").unwrap();
    let host_mt =
        MountTable::from_proc_mountinfo().unwrap_or_else(|_| MountTable::from_mount_points(["/"]));
    let root = initialize_sync_root(
        &store,
        &host_mt,
        "folder_ev",
        "EventsMount",
        SyncMode::OnlineOnly,
        &mount_dir,
        None,
    )
    .unwrap();
    drop(store);

    let notifier = RecordingNotifier::default();
    let env = make_test_env(paths.clone(), real_home, "machine-ev-1");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.notifier_override = Some(Arc::new(notifier.clone()));
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.use_live_mount_table = true;
    cfg.mount_config = OnlineOnlyMountConfig {
        dir_cache_ttl: Duration::from_secs(600), // Long TTL proving `/2.0/events` invalidation!
        hydration_notify_threshold_bytes: 1024 * 1024,
        ..OnlineOnlyMountConfig::default()
    };

    let daemon = start_daemon(cfg).await.unwrap();

    // Warm directory cache & block cache at v1.
    assert_eq!(fs::read(mount_dir.join("live.txt")).unwrap(), v1);
    assert!(!mount_dir.join("added_remotely.txt").exists());

    // Advance remote state to v2 and trigger `/2.0/events` sync via `SyncNow`.
    phase.store(1, Ordering::SeqCst);
    let sync_resp = IpcClient::send(&daemon.socket_path, &IpcRequest::SyncNow { root_id: None })
        .await
        .unwrap();
    assert!(matches!(sync_resp, IpcResponse::Ok(IpcPayload::Ack { .. })));

    let check_store = StateStore::open_in_app_paths(&paths).unwrap();
    assert_eq!(
        check_store.event_stream_position().unwrap().as_deref(),
        Some("cursor_2")
    );
    assert!(mount_dir.join("added_remotely.txt").exists());
    assert_eq!(fs::read(mount_dir.join("live.txt")).unwrap(), v2);

    // Start slow hydration of `slow.bin` and cancel it live via `cancel_hydration`.
    let slow_path = mount_dir.join("slow.bin");
    let read_handle = tokio::task::spawn_blocking(move || fs::read(slow_path));
    let mut cancelled_ok = false;
    for _ in 0..80 {
        if daemon
            .controller
            .cancel_hydration(root.id, "slow_big")
            .await
        {
            cancelled_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(cancelled_ok, "expected active hydration for slow_big");

    let cancel_res = tokio::time::timeout(Duration::from_secs(3), read_handle)
        .await
        .expect("cancelled FUSE read must return promptly")
        .unwrap();
    let cancel_err = cancel_res.expect_err("cancelled hydration must abort read");
    assert_ne!(
        cancel_err.kind(),
        std::io::ErrorKind::Interrupted,
        "daemon hydration cancel must not return retryable EINTR"
    );
    assert!(
        notifier
            .snapshot()
            .iter()
            .any(|(t, b, _)| t.contains("Cancelled") && b.contains("slow.bin")),
        "expected cancellation desktop notification"
    );

    daemon.shutdown();
    daemon.wait().await;
}

/// Creates a genuine Linux kernel orphaned (`ENOTCONN`) `fuse.openboxsync` mount by mounting via
/// `fusermount3` and immediately closing the `/dev/fuse` descriptor without unmounting.
fn create_real_orphaned_enotconn_mount(mountpoint: &Path, app_paths: &AppPaths) -> bool {
    let Some((fusermount_bin, is_fuse3)) = find_fusermount_binary() else {
        return false;
    };
    let Ok(real_home) = RealUserHome::resolve() else {
        return false;
    };

    let mut sv = [-1i32; 2];
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) } != 0 {
        return false;
    }
    let parent_sock = unsafe { OwnedFd::from_raw_fd(sv[0]) };
    let child_sock = unsafe { OwnedFd::from_raw_fd(sv[1]) };
    let child_fd = child_sock.as_raw_fd();

    let opts = if is_fuse3 {
        "rw,nosuid,nodev,fsname=openboxsync,subtype=openboxsync"
    } else {
        "rw,nosuid,nodev,nonempty,fsname=openboxsync,subtype=openboxsync"
    };

    let mut cmd = Command::new(fusermount_bin);
    sanitize_host_command_env(&mut cmd, &real_home, Some(app_paths.root()));
    cmd.env("_FUSE_COMMFD", child_fd.to_string())
        .arg("-o")
        .arg(opts)
        .arg(mountpoint)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        cmd.pre_exec(move || {
            libc::fcntl(child_fd, libc::F_SETFD, 0);
            Ok(())
        });
    }

    let Ok(mut child) = cmd.spawn() else {
        return false;
    };
    drop(child_sock);

    // Receive the `/dev/fuse` descriptor and immediately drop/close it to trigger `ENOTCONN`!
    let mut data_buf = [0u8; 16];
    let mut iov = libc::iovec {
        iov_base: data_buf.as_mut_ptr().cast(),
        iov_len: data_buf.len(),
    };
    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    let mut cmsg_buf = vec![0u8; cmsg_space];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_space as _;

    let rc = unsafe { libc::recvmsg(parent_sock.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
    let _ = child.wait();
    if rc <= 0 {
        return false;
    }
    let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    if cmsg.is_null() {
        return false;
    }
    let raw_fuse_fd = unsafe { std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>()) };
    if raw_fuse_fd >= 0 {
        unsafe {
            libc::close(raw_fuse_fd);
        }
    }

    fs::symlink_metadata(mountpoint)
        .err()
        .is_some_and(|e| is_enotconn_error(&e))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_orphaned_enotconn_fuse_mount_auto_recovery_on_startup() {
    if !require_or_probe_fuse_for_tests() {
        eprintln!("skipping orphaned ENOTCONN test: /dev/fuse or fusermount3 unavailable");
        return;
    }

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/folder_orphan/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 1,
            "entries": [{
                "type": "file",
                "id": "f_recovered",
                "name": "recovered.txt",
                "size": 12,
                "etag": "1",
                "parent": { "type": "folder", "id": "folder_orphan" },
                "item_status": "active"
            }]
        })))
        .mount(&server)
        .await;
    // Every start asks where the list of changes is now.
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "chunk_size": 0,
            "next_stream_position": "now_1",
            "entries": []
        })))
        .mount(&server)
        .await;
    Mock::given(method("OPTIONS"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [{ "url": format!("{}/realtime", server.uri()) }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/realtime"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(30))
                .set_body_json(json!({ "message": "reconnect" })),
        )
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    paths.ensure_dirs().unwrap();
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    let mount_dir = tmp.path().join("OrphanedMount");
    let _guard = MountCleanupGuard(mount_dir.clone());

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-orphan-1").unwrap();
    let host_mt =
        MountTable::from_proc_mountinfo().unwrap_or_else(|_| MountTable::from_mount_points(["/"]));
    let root = initialize_sync_root(
        &store,
        &host_mt,
        "folder_orphan",
        "OrphanedMount",
        SyncMode::OnlineOnly,
        &mount_dir,
        None,
    )
    .unwrap();

    // 1. Leave a genuine orphaned `ENOTCONN` mount on `mount_dir` and verify `StartupValidator`
    //    sweeps it cleanly via `fusermount3 -uz` without triggering a false missing-drive lock!
    assert!(create_real_orphaned_enotconn_mount(&mount_dir, &paths));
    let env_for_validator = make_test_env(paths.clone(), real_home.clone(), "machine-orphan-1");
    let val_report = StartupValidator::validate(&store, &env_for_validator, None, None)
        .await
        .unwrap();
    assert_eq!(val_report.mode, StartupMode::Ready);
    assert_eq!(val_report.healthy_roots, vec![root.id]);
    assert_eq!(
        val_report.sweep.unmounted_stale_fuse_roots,
        vec![mount_dir.clone()]
    );
    drop(store);

    // 2. Leave a second orphaned `ENOTCONN` mount and boot `start_daemon` directly: it must
    //    sweep the stale mount, come to rest without an error or a recovery issue, and mount a
    //    fresh FUSE view!
    assert!(create_real_orphaned_enotconn_mount(&mount_dir, &paths));
    let env = make_test_env(paths.clone(), real_home, "machine-orphan-1");
    let mut cfg = DaemonConfig::new(paths, env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.use_live_mount_table = true;

    let daemon = start_daemon(cfg).await.unwrap();
    let mut st = daemon.status().await;
    let start = std::time::Instant::now();
    while st.phase == DaemonPhase::Syncing && start.elapsed() < Duration::from_secs(10) {
        tokio::time::sleep(Duration::from_millis(20)).await;
        st = daemon.status().await;
    }
    assert_eq!(st.phase, DaemonPhase::Idle, "{st:?}");
    assert!(st.recovery_issues.is_empty());
    assert!(mount_dir.join("recovered.txt").exists());

    daemon.shutdown();
    daemon.wait().await;
    // Clean shutdown must leave zero `ENOTCONN` error on `mount_dir`.
    assert!(fs::symlink_metadata(&mount_dir).is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_safe_mode_transitions_active_two_way_and_online_only_with_dirty_guards() {
    if !require_or_probe_fuse_for_tests() {
        eprintln!("skipping FUSE mode-transition test: /dev/fuse or fusermount3 unavailable");
        return;
    }

    let server = MockServer::start().await;
    let doc_v1 = b"synced document v1\n".to_vec();
    let doc_v2 = b"edited locally in ActiveTwoWay v2\n".to_vec();
    let doc_v3 = b"edited in OnlineOnly v3\n".to_vec();
    let remote_stage = Arc::new(AtomicUsize::new(0));

    struct StageListingResponder {
        stage: Arc<AtomicUsize>,
        v1: Vec<u8>,
        v2: Vec<u8>,
        v3: Vec<u8>,
    }
    impl Respond for StageListingResponder {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            let (data, etag) = match self.stage.load(Ordering::SeqCst) {
                0 => (&self.v1, "1"),
                1 => (&self.v2, "2"),
                _ => (&self.v3, "3"),
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "total_count": 1,
                "entries": [{
                    "type": "file",
                    "id": "doc_mode_1",
                    "name": "notes.txt",
                    "size": data.len(),
                    "sha1": sha1_hex(data),
                    "etag": etag,
                    "content_modified_at": "2026-11-29T12:00:00Z",
                    "parent": { "type": "folder", "id": "folder_switch" },
                    "item_status": "active"
                }]
            }))
        }
    }

    struct StageDownloadResponder {
        stage: Arc<AtomicUsize>,
        v1: Vec<u8>,
        v2: Vec<u8>,
        v3: Vec<u8>,
    }
    impl Respond for StageDownloadResponder {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            let (data, etag) = match self.stage.load(Ordering::SeqCst) {
                0 => (&self.v1, "1"),
                1 => (&self.v2, "2"),
                _ => (&self.v3, "3"),
            };
            ResponseTemplate::new(200)
                .insert_header("ETag", format!("\"{etag}\""))
                .set_body_bytes(data.clone())
        }
    }

    let allow_upload = Arc::new(AtomicUsize::new(1));
    struct StageUploadResponder {
        stage: Arc<AtomicUsize>,
        allow_upload: Arc<AtomicUsize>,
        v2: Vec<u8>,
        v3: Vec<u8>,
    }
    impl Respond for StageUploadResponder {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            if self.allow_upload.load(Ordering::SeqCst) == 0 {
                return ResponseTemplate::new(503);
            }
            let next = self.stage.fetch_add(1, Ordering::SeqCst) + 1;
            let (data, etag) = if next == 1 {
                (&self.v2, "2")
            } else {
                (&self.v3, "3")
            };
            ResponseTemplate::new(201).set_body_json(json!({
                "entries": [{
                    "type": "file",
                    "id": "doc_mode_1",
                    "name": "notes.txt",
                    "size": data.len(),
                    "sha1": sha1_hex(data),
                    "etag": etag,
                    "content_modified_at": "2026-11-29T12:10:00Z",
                    "parent": { "type": "folder", "id": "folder_switch" },
                    "item_status": "active"
                }]
            }))
        }
    }

    Mock::given(method("GET"))
        .and(path("/2.0/folders/folder_switch/items"))
        .respond_with(StageListingResponder {
            stage: Arc::clone(&remote_stage),
            v1: doc_v1.clone(),
            v2: doc_v2.clone(),
            v3: doc_v3.clone(),
        })
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/doc_mode_1/content"))
        .respond_with(StageDownloadResponder {
            stage: Arc::clone(&remote_stage),
            v1: doc_v1.clone(),
            v2: doc_v2.clone(),
            v3: doc_v3.clone(),
        })
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/2.0/files/doc_mode_1/content"))
        .respond_with(StageUploadResponder {
            stage: Arc::clone(&remote_stage),
            allow_upload: Arc::clone(&allow_upload),
            v2: doc_v2.clone(),
            v3: doc_v3.clone(),
        })
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "next_stream_position": "pos_init",
            "entries": []
        })))
        .mount(&server)
        .await;
    Mock::given(method("OPTIONS"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [{ "url": format!("{}/realtime", server.uri()) }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/realtime"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(30))
                .set_body_json(json!({ "message": "reconnect" })),
        )
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    let root_dir = tmp.path().join("SwitchRoot");
    let _guard = MountCleanupGuard(root_dir.clone());

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-switch-1").unwrap();
    let host_mt =
        MountTable::from_proc_mountinfo().unwrap_or_else(|_| MountTable::from_mount_points(["/"]));
    let root = initialize_sync_root(
        &store,
        &host_mt,
        "folder_switch",
        "SwitchRoot",
        SyncMode::ActiveTwoWay,
        &root_dir,
        None,
    )
    .unwrap();
    drop(store);

    let env = make_test_env(paths.clone(), real_home, "machine-switch-1");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.reconcile_policy = make_test_policy();
    cfg.settle_debounce = Duration::from_secs(60); // Manual sync control for deterministic dirty tests
    cfg.use_live_mount_table = true;

    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();

    // Initial sync in `ActiveTwoWay`: downloads `notes.txt` onto physical disk and tracks it.
    IpcClient::send(
        &sock,
        &IpcRequest::SyncNow {
            root_id: Some(root.id),
        },
    )
    .await
    .unwrap();
    assert_eq!(daemon.watched_root_ids(), vec![root.id]);
    assert_eq!(fs::read(root_dir.join("notes.txt")).unwrap(), doc_v1);
    assert!(fs::metadata(root_dir.join("notes.txt")).unwrap().blocks() > 0);

    // Dirty guard 1: modify `notes.txt` locally without syncing -> switching to `OnlineOnly` MUST be refused!
    fs::write(root_dir.join("notes.txt"), &doc_v2).unwrap();
    let blocked_switch = IpcClient::send(
        &sock,
        &IpcRequest::UpsertSyncRoot {
            box_folder_id: "folder_switch".to_string(),
            name: "SwitchRoot".to_string(),
            sync_mode: SyncMode::OnlineOnly,
            local_path: root_dir.to_string_lossy().into_owned(),
            local_override_path: None,
        },
    )
    .await
    .unwrap();
    match blocked_switch {
        IpcResponse::Error { code, message } => {
            assert_eq!(code, "dirty_local_edits");
            assert!(message.contains("notes.txt"));
        }
        other => panic!("expected dirty_local_edits error, got {other:?}"),
    }
    assert_eq!(fs::read(root_dir.join("notes.txt")).unwrap(), doc_v2);

    // Sync local edit (`v2`) cleanly, then switch `ActiveTwoWay -> OnlineOnly`.
    IpcClient::send(
        &sock,
        &IpcRequest::SyncNow {
            root_id: Some(root.id),
        },
    )
    .await
    .unwrap();

    let to_online = IpcClient::send(
        &sock,
        &IpcRequest::UpsertSyncRoot {
            box_folder_id: "folder_switch".to_string(),
            name: "SwitchRoot".to_string(),
            sync_mode: SyncMode::OnlineOnly,
            local_path: root_dir.to_string_lossy().into_owned(),
            local_override_path: None,
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::RootUpdated {
        root: updated_r, ..
    }) = to_online
    else {
        panic!("expected RootUpdated to OnlineOnly");
    };
    assert_eq!(updated_r.sync_mode, SyncMode::OnlineOnly);
    assert!(!updated_r.watched_by_inotify);
    assert_eq!(updated_r.tracked_items, 0);
    assert_eq!(daemon.mounted_fuse_root_ids().await, vec![root.id]);

    let online_meta = fs::metadata(root_dir.join("notes.txt")).unwrap();
    assert_eq!(online_meta.len(), doc_v2.len() as u64);
    assert_eq!(online_meta.blocks(), 0);

    // Dirty guard 2: edit `notes.txt` offline in `OnlineOnly` (`503` upload blocked) -> switching
    // back to `ActiveTwoWay` MUST be refused until the staged edit is synced!
    allow_upload.store(0, Ordering::SeqCst);
    let rdir_clone = root_dir.clone();
    let v3_clone = doc_v3.clone();
    tokio::task::spawn_blocking(move || fs::write(rdir_clone.join("notes.txt"), v3_clone))
        .await
        .unwrap()
        .unwrap();

    let blocked_back = IpcClient::send(
        &sock,
        &IpcRequest::UpsertSyncRoot {
            box_folder_id: "folder_switch".to_string(),
            name: "SwitchRoot".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: root_dir.to_string_lossy().into_owned(),
            local_override_path: None,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        blocked_back,
        IpcResponse::Error { ref code, .. } if code == "dirty_local_edits"
    ));

    // Re-enable network, flush via `SyncNow`, then switch `OnlineOnly -> ActiveTwoWay`.
    allow_upload.store(1, Ordering::SeqCst);
    IpcClient::send(
        &sock,
        &IpcRequest::SyncNow {
            root_id: Some(root.id),
        },
    )
    .await
    .unwrap();

    let back_to_active = IpcClient::send(
        &sock,
        &IpcRequest::UpsertSyncRoot {
            box_folder_id: "folder_switch".to_string(),
            name: "SwitchRoot".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: root_dir.to_string_lossy().into_owned(),
            local_override_path: None,
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::RootUpdated { root: active_r, .. }) = back_to_active else {
        panic!("expected RootUpdated to ActiveTwoWay");
    };
    assert_eq!(active_r.sync_mode, SyncMode::ActiveTwoWay);
    assert!(active_r.watched_by_inotify);
    assert_eq!(active_r.tracked_items, 1);
    assert!(daemon.mounted_fuse_root_ids().await.is_empty());
    assert_eq!(fs::read(root_dir.join("notes.txt")).unwrap(), doc_v3);
    assert!(fs::metadata(root_dir.join("notes.txt")).unwrap().blocks() > 0);

    // Also verify deselecting an `OnlineOnly` root unmounts cleanly without walking/deleting cloud Box files.
    IpcClient::send(
        &sock,
        &IpcRequest::UpsertSyncRoot {
            box_folder_id: "folder_switch".to_string(),
            name: "SwitchRoot".to_string(),
            sync_mode: SyncMode::OnlineOnly,
            local_path: root_dir.to_string_lossy().into_owned(),
            local_override_path: None,
        },
    )
    .await
    .unwrap();
    let deselect_resp = IpcClient::send(
        &sock,
        &IpcRequest::DeselectSyncRoot {
            root_id: root.id,
            dirty_policy: DeselectDirtyPolicyDto::AbortIfDirty,
            delete_local_files: true,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        deselect_resp,
        IpcResponse::Ok(IpcPayload::Ack { .. })
    ));
    assert!(daemon.mounted_fuse_root_ids().await.is_empty());
    assert!(!root_dir.exists());

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_fuse_readonly_403_preserves_local_copy_and_folder_crud_and_move_root() {
    if !require_or_probe_fuse_for_tests() {
        eprintln!("skipping FUSE 403/CRUD/move test: /dev/fuse or fusermount3 unavailable");
        return;
    }

    let server = MockServer::start().await;
    let orig_bytes = b"shared read-only specification v1".to_vec();
    let orig_sha1 = sha1_hex(&orig_bytes);
    let user_edit = b"local offline draft inside read-only shared folder".to_vec();
    let doomed_bytes = b"temporary remote note".to_vec();
    let doomed_sha1 = sha1_hex(&doomed_bytes);

    let folder_creates = Arc::new(AtomicUsize::new(0));
    let folder_deletes = Arc::new(AtomicUsize::new(0));
    let file_deletes = Arc::new(AtomicUsize::new(0));

    Mock::given(method("GET"))
        .and(path("/2.0/folders/folder_ro/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 2,
            "entries": [
                {
                    "type": "file",
                    "id": "file_ro_shared",
                    "name": "shared.txt",
                    "size": orig_bytes.len(),
                    "sha1": orig_sha1,
                    "etag": "1",
                    "content_modified_at": "2026-11-29T12:00:00Z",
                    "parent": { "type": "folder", "id": "folder_ro" },
                    "item_status": "active"
                },
                {
                    "type": "file",
                    "id": "file_doomed",
                    "name": "obsolete.txt",
                    "size": doomed_bytes.len(),
                    "sha1": doomed_sha1,
                    "etag": "1",
                    "content_modified_at": "2026-11-29T12:00:00Z",
                    "parent": { "type": "folder", "id": "folder_ro" },
                    "item_status": "active"
                }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/file_ro_shared/content"))
        .respond_with(
            ResponseTemplate::new(206)
                .insert_header("ETag", "\"1\"")
                .set_body_bytes(orig_bytes.clone()),
        )
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/file_ro_shared"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "file",
            "id": "file_ro_shared",
            "name": "shared.txt",
            "size": orig_bytes.len(),
            "sha1": orig_sha1,
            "etag": "1",
            "content_modified_at": "2026-11-29T12:00:00Z",
            "parent": { "type": "folder", "id": "folder_ro" },
            "item_status": "active"
        })))
        .mount(&server)
        .await;

    // Upload version to `file_ro_shared` returns `403 Forbidden` (viewer-only shared folder).
    Mock::given(method("POST"))
        .and(path("/api/2.0/files/file_ro_shared/content"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "type": "error",
            "status": 403,
            "code": "access_denied_insufficient_permissions",
            "message": "Access denied - insufficient permissions"
        })))
        .mount(&server)
        .await;

    struct CreateFolderResponder(Arc<AtomicUsize>);
    impl Respond for CreateFolderResponder {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            self.0.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(201).set_body_json(json!({
                "type": "folder",
                "id": "sub_created_1",
                "name": "NewSubfolder",
                "etag": "1",
                "parent": { "type": "folder", "id": "folder_ro" },
                "item_status": "active"
            }))
        }
    }
    Mock::given(method("POST"))
        .and(path("/2.0/folders"))
        .respond_with(CreateFolderResponder(Arc::clone(&folder_creates)))
        .mount(&server)
        .await;

    struct DeleteFolderResponder(Arc<AtomicUsize>);
    impl Respond for DeleteFolderResponder {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            self.0.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(204)
        }
    }
    Mock::given(method("DELETE"))
        .and(path("/2.0/folders/sub_created_1"))
        .respond_with(DeleteFolderResponder(Arc::clone(&folder_deletes)))
        .mount(&server)
        .await;

    struct DeleteFileResponder(Arc<AtomicUsize>);
    impl Respond for DeleteFileResponder {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            self.0.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(204)
        }
    }
    Mock::given(method("DELETE"))
        .and(path("/2.0/files/file_doomed"))
        .respond_with(DeleteFileResponder(Arc::clone(&file_deletes)))
        .mount(&server)
        .await;

    Mock::given(method("OPTIONS"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [{ "url": format!("{}/realtime", server.uri()) }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/realtime"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(30))
                .set_body_json(json!({ "message": "reconnect" })),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "next_stream_position": "cursor_ro_1"
        })))
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    let mount_dir = tmp.path().join("ReadOnlyMount");
    let moved_mount_dir = tmp.path().join("RelocatedMount");
    let _guard1 = MountCleanupGuard(mount_dir.clone());
    let _guard2 = MountCleanupGuard(moved_mount_dir.clone());

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-ro-1").unwrap();
    let host_mt =
        MountTable::from_proc_mountinfo().unwrap_or_else(|_| MountTable::from_mount_points(["/"]));
    let root = initialize_sync_root(
        &store,
        &host_mt,
        "folder_ro",
        "ReadOnlyMount",
        SyncMode::OnlineOnly,
        &mount_dir,
        None,
    )
    .unwrap();
    drop(store);

    let env = make_test_env(paths.clone(), real_home, "machine-ro-1");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.use_live_mount_table = true;

    let daemon = start_daemon(cfg).await.unwrap();
    let sock = paths.socket_path();

    // 1. Edit `shared.txt` over FUSE -> `403 Forbidden` preserves local edit as
    // `shared (read-only local copy ...).txt` while restoring Box's authoritative `shared.txt`!
    let mdir_edit = mount_dir.clone();
    let edit_payload = user_edit.clone();
    tokio::task::spawn_blocking(move || fs::write(mdir_edit.join("shared.txt"), edit_payload))
        .await
        .unwrap()
        .unwrap();

    let mdir_check = mount_dir.clone();
    let (restored_shared, preserved_name, preserved_bytes) =
        tokio::task::spawn_blocking(move || {
            let names: Vec<String> = fs::read_dir(&mdir_check)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            let ro_copy = names
                .iter()
                .find(|n| n.starts_with("shared (read-only local copy ") && n.ends_with(").txt"))
                .unwrap_or_else(|| panic!("expected preserved read-only copy in {names:?}"))
                .clone();
            let shared = fs::read(mdir_check.join("shared.txt")).unwrap();
            let ro_bytes = fs::read(mdir_check.join(&ro_copy)).unwrap();
            (shared, ro_copy, ro_bytes)
        })
        .await
        .unwrap();
    assert_eq!(restored_shared, orig_bytes);
    assert_eq!(preserved_bytes, user_edit);

    // 2. Folder `mkdir`/`rmdir` and file `unlink` over FUSE propagate cleanly to Box API.
    let mdir_crud = mount_dir.clone();
    tokio::task::spawn_blocking(move || {
        fs::create_dir(mdir_crud.join("NewSubfolder")).unwrap();
        assert!(mdir_crud.join("NewSubfolder").is_dir());
        fs::remove_dir(mdir_crud.join("NewSubfolder")).unwrap();
        assert!(!mdir_crud.join("NewSubfolder").exists());

        fs::remove_file(mdir_crud.join("obsolete.txt")).unwrap();
        assert!(!mdir_crud.join("obsolete.txt").exists());
    })
    .await
    .unwrap();
    assert_eq!(folder_creates.load(Ordering::SeqCst), 1);
    assert_eq!(folder_deletes.load(Ordering::SeqCst), 1);
    assert_eq!(file_deletes.load(Ordering::SeqCst), 1);

    // 3. `MoveSyncRoot` over IPC cleanly unmounts `mount_dir`, moves `.openboxsync-root`, and
    // remounts `OnlineOnly` at `moved_mount_dir` with preserved read-only copy still visible!
    let move_resp = IpcClient::send(
        &sock,
        &IpcRequest::MoveSyncRoot {
            root_id: root.id,
            new_path: moved_mount_dir.to_string_lossy().into_owned(),
            as_override: false,
            move_existing_files: true,
        },
    )
    .await
    .unwrap();
    let IpcResponse::Ok(IpcPayload::RootUpdated {
        root: moved_summary,
        ..
    }) = move_resp
    else {
        panic!("expected RootUpdated on MoveSyncRoot, got {move_resp:?}");
    };
    assert_eq!(
        Path::new(&moved_summary.effective_path),
        moved_mount_dir.as_path()
    );
    assert!(!mount_dir.exists());

    let relocated = moved_mount_dir.clone();
    let ro_copy_name = preserved_name.clone();
    let (moved_shared, moved_ro_copy) = tokio::task::spawn_blocking(move || {
        let s = fs::read(relocated.join("shared.txt")).unwrap();
        let p = fs::read(relocated.join(&ro_copy_name)).unwrap();
        (s, p)
    })
    .await
    .unwrap();
    assert_eq!(moved_shared, orig_bytes);
    assert_eq!(moved_ro_copy, user_edit);

    // Unlinking the local preserved copy (even while an open reader handle has not yet released,
    // matching Linux FUSE's asynchronous `FUSE_RELEASE` after `close(2)`) removes the directory
    // entry immediately without resurrecting from the dirty overlay or touching Box.
    let relocated_unlink = moved_mount_dir.clone();
    let expected_ro = user_edit.clone();
    tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let ro_path = relocated_unlink.join(&preserved_name);
        let mut open_reader = fs::File::open(&ro_path).unwrap();
        fs::remove_file(&ro_path).unwrap();
        assert!(!ro_path.exists());
        let remaining_names: Vec<String> = fs::read_dir(&relocated_unlink)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            !remaining_names.contains(&preserved_name),
            "unlinked read-only local copy must not reappear in readdir while open: {remaining_names:?}"
        );
        let mut buf = Vec::new();
        open_reader.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, expected_ro);
        drop(open_reader);
        assert!(!ro_path.exists());
    })
    .await
    .unwrap();

    daemon.shutdown();
    daemon.wait().await;
}

#[test]
fn test_daemon_binary_zero_libfuse_and_zero_gui_dynamic_links() {
    let bin = env!("CARGO_BIN_EXE_openboxsync");
    let forbidden = [
        "libfuse",
        "wayland",
        "x11",
        "libgl",
        "libegl",
        "vulkan",
        "gtk",
        "qt",
        "xcb",
        "xkb",
        "libdbus",
        "libssl",
        "libcrypto",
    ];

    if let Ok(out) = Command::new("readelf").arg("-d").arg(bin).output() {
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines().filter(|l| l.contains("(NEEDED)")) {
            let lc = line.to_ascii_lowercase();
            for bad in forbidden {
                assert!(
                    !lc.contains(bad),
                    "daemon binary DT_NEEDED links forbidden library '{bad}': {line}"
                );
            }
        }
    }

    if let Ok(out) = Command::new("ldd").arg(bin).output() {
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        let lc = stdout.to_ascii_lowercase();
        for bad in forbidden {
            assert!(
                !lc.contains(bad),
                "daemon binary ldd links forbidden library '{bad}':\n{stdout}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_fuse_displaced_open_inode_close_and_rename_data_safety_regressions() {
    if !require_or_probe_fuse_for_tests() {
        eprintln!("skipping FUSE mount test: /dev/fuse or fusermount3 unavailable");
        return;
    }

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join(".AppImage.home");
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    let mount_dir = tmp.path().join("BoxSafety");
    let _guard = MountCleanupGuard(mount_dir.clone());
    let paths = AppPaths::from_root(&state_dir);
    paths.ensure_dirs().unwrap();
    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("machine-fuse-safety").unwrap();
    let mounts =
        MountTable::from_proc_mountinfo().unwrap_or_else(|_| MountTable::from_mount_points(["/"]));
    let root = initialize_sync_root(
        &store,
        &mounts,
        "4000",
        "BoxSafety",
        SyncMode::OnlineOnly,
        &mount_dir,
        None,
    )
    .unwrap();
    drop(store);

    let orig_report = b"original-report-v1".to_vec();
    let orig_src = b"clean-source-payload".to_vec();
    let orig_dst = b"original-dst-payload".to_vec();
    let uploads_fail = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let new_file_uploads = Arc::new(AtomicUsize::new(0));

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/4000/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 3,
            "entries": [
                {
                    "type": "file",
                    "id": "f_displaced",
                    "name": "report.txt",
                    "etag": "1",
                    "size": orig_report.len(),
                    "sha1": sha1_hex(&orig_report),
                    "modified_at": "2026-12-20T12:00:00Z"
                },
                {
                    "type": "file",
                    "id": "f_src",
                    "name": "src.txt",
                    "etag": "1",
                    "size": orig_src.len(),
                    "sha1": sha1_hex(&orig_src),
                    "modified_at": "2026-12-20T12:00:00Z"
                },
                {
                    "type": "file",
                    "id": "f_dst",
                    "name": "dst.txt",
                    "etag": "1",
                    "size": orig_dst.len(),
                    "sha1": sha1_hex(&orig_dst),
                    "modified_at": "2026-12-20T12:00:00Z"
                }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/2.0/files/f_displaced/content"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("ETag", "\"1\"")
                .set_body_bytes(orig_report.clone()),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f_src/content"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("ETag", "\"1\"")
                .set_body_bytes(orig_src.clone()),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/f_dst/content"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("ETag", "\"1\"")
                .set_body_bytes(orig_dst.clone()),
        )
        .mount(&server)
        .await;

    struct ToggleFailUploadResponder {
        fail: Arc<std::sync::atomic::AtomicBool>,
        new_uploads: Arc<AtomicUsize>,
    }
    impl Respond for ToggleFailUploadResponder {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let p = request.url.path();
            if p == "/api/2.0/files/content" {
                self.new_uploads.fetch_add(1, Ordering::SeqCst);
            }
            if self.fail.load(Ordering::SeqCst) {
                return ResponseTemplate::new(503);
            }
            let fid = if p.contains("f_displaced") {
                "f_displaced"
            } else if p.contains("f_dst") {
                "f_dst"
            } else {
                "f_new_uploaded"
            };
            ResponseTemplate::new(201).set_body_json(json!({
                "entries": [{
                    "type": "file",
                    "id": fid,
                    "name": "uploaded.txt",
                    "etag": "2",
                    "size": 16,
                    "sha1": "0000000000000000000000000000000000000000",
                    "parent": { "id": "4000", "type": "folder" }
                }]
            }))
        }
    }

    for upload_path in [
        "/api/2.0/files/content",
        "/api/2.0/files/f_displaced/content",
        "/api/2.0/files/f_dst/content",
    ] {
        Mock::given(method("POST"))
            .and(path(upload_path))
            .respond_with(ToggleFailUploadResponder {
                fail: Arc::clone(&uploads_fail),
                new_uploads: Arc::clone(&new_file_uploads),
            })
            .mount(&server)
            .await;
    }

    Mock::given(method("PUT"))
        .and(path("/2.0/files/f_displaced"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "file",
            "id": "f_displaced",
            "name": "report_renamed.txt",
            "etag": "1",
            "size": 24,
            "parent": { "id": "4000", "type": "folder" }
        })))
        .mount(&server)
        .await;

    Mock::given(method("OPTIONS"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [{ "url": format!("{}/realtime", server.uri()) }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/realtime"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(30))
                .set_body_json(json!({ "message": "reconnect" })),
        )
        .mount(&server)
        .await;

    let env = make_test_env(paths.clone(), real_home, "machine-fuse-safety");
    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.enable_tray = false;
    cfg.auth_override = Some(Arc::new(DummyAuth));
    cfg.notifier_override = Some(Arc::new(RecordingNotifier::default()));
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.use_live_mount_table = true;
    cfg.mount_config = OnlineOnlyMountConfig {
        dir_cache_ttl: Duration::from_secs(60),
        new_file_flush_coalesce: Duration::from_millis(20),
        ..OnlineOnlyMountConfig::default()
    };
    let daemon = start_daemon(cfg).await.unwrap();

    // Wait for FUSE mount readiness
    for _ in 0..80 {
        if mount_dir.join("report.txt").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(mount_dir.join("report.txt").exists());

    // 1. Displaced open inode close MUST NOT delete active dirty edits of a rebound `box_id`!
    let m1 = mount_dir.clone();
    let new_report_bytes = b"edited-and-renamed-report-v2".to_vec();
    let new_report_clone = new_report_bytes.clone();
    tokio::task::spawn_blocking(move || {
        // Hold old `report.txt` inode open while atomic editor save replaces it, then rename it!
        let old_fd = fs::File::open(m1.join("report.txt")).unwrap();
        let tmp_save = m1.join(".report.txt.swp");
        fs::write(&tmp_save, &new_report_clone).unwrap();
        fs::rename(&tmp_save, m1.join("report.txt")).unwrap();
        // Now rename `report.txt` -> `report_renamed.txt` so old `rel_path` ("report.txt") is empty,
        // while `by_box_id["f_displaced"]` points to `report_renamed.txt`'s new inode!
        fs::rename(m1.join("report.txt"), m1.join("report_renamed.txt")).unwrap();
        // Closing `old_fd` MUST NOT discard dirty staging for `f_displaced`!
        drop(old_fd);
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let m1_read = mount_dir.clone();
    let after_close =
        tokio::task::spawn_blocking(move || fs::read(m1_read.join("report_renamed.txt")).unwrap())
            .await
            .unwrap();
    assert_eq!(
        after_close, new_report_bytes,
        "closing displaced old inode must preserve rebound box_id dirty edits"
    );

    // 2. Dirty file renamed into ignored scratch path while open for writing MUST keep writer alive!
    let m2 = mount_dir.clone();
    tokio::task::spawn_blocking(move || {
        let mut wf = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(m2.join("draft_open.txt"))
            .unwrap();
        wf.write_all(b"part1-").unwrap();
        fs::rename(m2.join("draft_open.txt"), m2.join(".draft_open.swp")).unwrap();
        wf.write_all(b"part2").unwrap();
        drop(wf);
        let content = fs::read(m2.join(".draft_open.swp")).unwrap();
        assert_eq!(content, b"part1-part2");
    })
    .await
    .unwrap();

    // 3. Clean `RemoteFile` rename overwriting dirty `dst.txt` while offline MUST fail WITHOUT destroying `dst.txt`'s edits!
    let m3 = mount_dir.clone();
    let precious_dst = b"precious-uncommitted-dst-edits".to_vec();
    let precious_c = precious_dst.clone();
    tokio::task::spawn_blocking(move || {
        fs::write(m3.join("dst.txt"), &precious_c).unwrap();
        let rename_res = fs::rename(m3.join("src.txt"), m3.join("dst.txt"));
        assert!(
            rename_res.is_err(),
            "offline rename overwrite over dirty dst must fail with EIO"
        );
        assert_eq!(
            fs::read(m3.join("dst.txt")).unwrap(),
            precious_c,
            "failed overwrite must NOT destroy destination's uncommitted dirty edits"
        );
    })
    .await
    .unwrap();

    // 4. Unlinking a local dirty file while a read-only handle is open discards the SQLite dirty row
    //    immediately (preventing background flushes from uploading it) while letting the reader drain!
    let m4 = mount_dir.clone();
    let ephemeral_bytes = b"must-never-upload-after-unlink".to_vec();
    let eph_c = ephemeral_bytes.clone();
    let open_reader = tokio::task::spawn_blocking(move || {
        fs::write(m4.join("ephemeral.txt"), &eph_c).unwrap();
        let reader = fs::File::open(m4.join("ephemeral.txt")).unwrap();
        fs::remove_file(m4.join("ephemeral.txt")).unwrap();
        assert!(!m4.join("ephemeral.txt").exists());
        reader
    })
    .await
    .unwrap();

    // Verify SQLite dirty row is ALREADY gone while `open_reader` is still held open!
    let check_store = StateStore::open_in_app_paths(&paths).unwrap();
    assert!(
        check_store
            .get_dirty_staging_by_rel_path(root.id, "ephemeral.txt")
            .unwrap()
            .is_none(),
        "op_unlink must discard SQLite dirty row immediately even while read-only FD is open"
    );

    // Enable uploads & verify the open reader STILL drains 100% of bytes and 0 new-file uploads occur!
    uploads_fail.store(false, Ordering::SeqCst);
    let uploads_before = new_file_uploads.load(Ordering::SeqCst);
    let drained = tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let mut reader = open_reader;
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf).unwrap();
        buf
    })
    .await
    .unwrap();
    assert_eq!(drained, ephemeral_bytes);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        new_file_uploads.load(Ordering::SeqCst),
        uploads_before,
        "unlinked local dirty file must never be uploaded to Box"
    );

    daemon.shutdown();
    daemon.wait().await;
}

/// An online-only folder on a complete mock Box, where nothing is uploaded unless a test asks.
struct OnlineFolder {
    dir: PathBuf,
    root_id: i64,
    on_box: Arc<Mutex<LiveMockBoxState>>,
    store: Arc<StateStore>,
    hydration: Arc<HydrationCacheManager>,
    handle: OnlineOnlyMountHandle,
    _cleanup: MountCleanupGuard,
    _server: MockServer,
    _tmp: TempDir,
}

impl OnlineFolder {
    async fn mount(dir_cache_ttl: Duration) -> Self {
        let server = MockServer::start().await;
        let mut state = LiveMockBoxState::new(server.uri(), "3000", 1024 * 1024);
        state.full_service = true;
        let on_box = Arc::new(Mutex::new(state));
        Mock::given(wiremock::matchers::any())
            .respond_with(LiveMockBoxResponder::new(Arc::clone(&on_box)))
            .mount(&server)
            .await;

        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("state"));
        let dir = tmp.path().join("Online");
        let store = Arc::new(StateStore::open_in_app_paths(&paths).unwrap());
        let mounts = MountTable::from_proc_mountinfo().unwrap();
        let mode = SyncMode::OnlineOnly;
        let root =
            initialize_sync_root(&store, &mounts, "3000", "Online", mode, &dir, None).unwrap();
        let api = BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            ..BoxApiConfig::default()
        };
        let client = Arc::new(BoxApiClient::new(Arc::new(DummyAuth), api).unwrap());
        let hydration = HydrationCacheManager::open(
            paths.clone(),
            Arc::clone(&store),
            Arc::clone(&client),
            HydrationConfig::default(),
        )
        .unwrap();
        let root_id = root.id;
        let handle = OnlineOnlyMountHandle::mount(
            root,
            paths,
            Arc::clone(&store),
            client,
            Arc::clone(&hydration),
            Arc::new(RecordingNotifier::default()),
            OnlineOnlyMountConfig {
                new_file_flush_coalesce: Duration::from_secs(600),
                dir_cache_ttl,
                ..OnlineOnlyMountConfig::default()
            },
        )
        .await
        .unwrap();
        Self {
            _cleanup: MountCleanupGuard(dir.clone()),
            dir,
            root_id,
            on_box,
            store,
            hydration,
            handle,
            _server: server,
            _tmp: tmp,
        }
    }

    /// Uses the folder like any other program, without blocking the mount that has to answer.
    async fn on_file<T: Send + 'static>(
        &self,
        name: &str,
        work: impl FnOnce(PathBuf) -> T + Send + 'static,
    ) -> T {
        let file = self.dir.join(name);
        tokio::task::spawn_blocking(move || work(file))
            .await
            .unwrap()
    }

    async fn save(&self, name: &str, text: &'static str) {
        self.on_file(name, move |file| fs::write(file, text).unwrap())
            .await;
    }

    async fn append(&self, name: &str, text: &'static str) {
        self.on_file(name, move |file| {
            let mut file = OpenOptions::new().append(true).open(file).unwrap();
            file.write_all(text.as_bytes()).unwrap();
        })
        .await;
    }

    async fn read(&self, name: &str) -> (u64, String) {
        self.on_file(name, |file| {
            let size = fs::metadata(&file).unwrap().len();
            (size, fs::read_to_string(&file).unwrap())
        })
        .await
    }

    /// Uploads like the daemon does on its own, which is not started by the mount.
    async fn upload(&self, name: &str) {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let outcome = self.hydration.flush_dirty_file(self.root_id, name).await;
            let is_sent = !self.unsent().iter().any(|unsent| unsent == name);
            match outcome {
                Ok(DirtyFlushOutcome::Uploaded { .. }) => return,
                // It is open just now, or the mount itself is uploading what was just closed.
                Ok(DirtyFlushOutcome::SkippedOpenHandle) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                Err(_) if is_sent => return,
                other => panic!("{name}: {other:?}"),
            }
        }
    }

    fn unsent(&self) -> Vec<String> {
        let rows = self.store.list_dirty_staging_for_root(self.root_id);
        rows.unwrap().into_iter().map(|row| row.rel_path).collect()
    }

    async fn upload_what_is_left(&self) {
        while let Some(name) = self.unsent().first() {
            self.upload(name).await;
        }
    }

    /// Name, version and content of every file on Box.
    fn files_on_box(&self) -> Vec<(String, u64, String)> {
        let state = self.on_box.lock().unwrap();
        let mut files: Vec<_> = state
            .files
            .values()
            .map(|f| {
                let text = String::from_utf8(f.bytes.to_vec()).unwrap();
                (f.name.clone(), f.etag, text)
            })
            .collect();
        files.sort();
        files
    }
}

/// The daemon also uploads saves on its own, for example all that piled up while it was offline.
/// From then on the file is the one on Box, whoever opens it next.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_new_file_stays_the_same_file_when_the_daemon_uploads_it() {
    if !require_or_probe_fuse_for_tests() {
        return;
    }
    let folder = OnlineFolder::mount(Duration::from_secs(60)).await;
    for name in ["append.txt", "read.txt", "replace.txt", "shorten.txt"] {
        folder.save(name, "first").await;
        folder.upload(name).await;
    }

    assert_eq!(folder.read("read.txt").await, (5, "first".to_string()));
    folder.append("append.txt", " and second").await;
    folder.save("replace.txt", "other").await;
    let shorten = |file| {
        let file = OpenOptions::new().write(true).open(file).unwrap();
        file.set_len(3).unwrap();
    };
    folder.on_file("shorten.txt", shorten).await;

    folder.upload_what_is_left().await;
    assert_eq!(
        folder.files_on_box(),
        [
            ("append.txt".to_string(), 2, "first and second".to_string()),
            ("read.txt".to_string(), 1, "first".to_string()),
            ("replace.txt".to_string(), 2, "other".to_string()),
            ("shorten.txt".to_string(), 2, "fir".to_string()),
        ]
    );
    folder.handle.unmount().await.unwrap();
}

/// A list of the folder that Box made just before an upload arrives just after it. It does not
/// know the new file, or knows only its previous version.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_an_older_folder_listing_does_not_undo_an_upload() {
    if !require_or_probe_fuse_for_tests() {
        return;
    }
    let list_is_fresh_for = Duration::from_secs(2);
    let folder = OnlineFolder::mount(list_is_fresh_for).await;
    folder.save("known.txt", "first").await;
    folder.upload("known.txt").await;
    let open_for_append = |file| OpenOptions::new().append(true).open(file).unwrap();
    let mut known = folder.on_file("known.txt", open_for_append).await;
    folder.save("new.txt", "first").await;
    tokio::time::sleep(list_is_fresh_for).await;

    let on_the_way = Duration::from_millis(900);
    folder.on_box.lock().unwrap().list_folder_delay = on_the_way;
    let listing = folder.on_file("", |dir| fs::read_dir(dir).unwrap().count());
    let uploads = async {
        tokio::time::sleep(on_the_way / 3).await;
        folder.upload("new.txt").await;
        // Closing a file that is on Box already makes the mount upload it.
        let save = move |_| known.write_all(b" and second").unwrap();
        folder.on_file("known.txt", save).await;
    };
    let (listed, ()) = tokio::join!(listing, uploads);
    folder.on_box.lock().unwrap().list_folder_delay = Duration::ZERO;

    let marker_and_files = 3;
    assert_eq!(listed, marker_and_files);
    assert_eq!(folder.read("new.txt").await, (5, "first".to_string()));
    let known = folder.read("known.txt").await;
    assert_eq!(known, (16, "first and second".to_string()));

    folder.append("new.txt", " and second").await;
    folder.append("known.txt", " and third").await;
    folder.upload_what_is_left().await;
    let known = "first and second and third".to_string();
    assert_eq!(
        folder.files_on_box(),
        [
            ("known.txt".to_string(), 3, known),
            ("new.txt".to_string(), 2, "first and second".to_string()),
        ]
    );
    folder.handle.unmount().await.unwrap();
}

/// A save can come at any moment of an upload, also while its last steps are being taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_saving_a_new_file_again_while_its_upload_finishes() {
    if !require_or_probe_fuse_for_tests() {
        return;
    }
    let folder = OnlineFolder::mount(Duration::from_secs(60)).await;
    let count = 300;
    for i in 0..count {
        let name = format!("{i:03}.txt");
        folder.save(&name, "first").await;
        let save_again = async {
            tokio::time::sleep(Duration::from_micros(i % 60 * 100)).await;
            assert_eq!(folder.read(&name).await, (5, "first".to_string()));
            folder.append(&name, " and second").await;
        };
        tokio::join!(folder.upload(&name), save_again);
        let all = "first and second".to_string();
        assert_eq!(folder.read(&name).await, (16, all));
    }
    folder.upload_what_is_left().await;

    let on_box = folder.files_on_box();
    assert_eq!(on_box.len(), count as usize);
    for (name, _, text) in on_box {
        assert_eq!(text, "first and second", "{name}");
    }
    folder.handle.unmount().await.unwrap();
}

/// Repeated editor backup renames (`doc.txt` -> `doc.txt~`, then save new `doc.txt`, then rename
/// again onto the existing `doc.txt~`) must clean up the overwritten scratch file instead of
/// leaking orphaned files in `<cache_dir>/scratch/`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_repeated_clean_remote_rename_to_existing_ignored_backup_does_not_leak_scratch() {
    if !require_or_probe_fuse_for_tests() {
        return;
    }
    let folder = OnlineFolder::mount(Duration::from_secs(60)).await;
    folder.save("doc.txt", "version-1").await;
    folder.upload("doc.txt").await;

    let scratch_dir = folder._tmp.path().join("state/hydration-cache/scratch");
    let count_scr_files = |dir: &Path| -> usize {
        fs::read_dir(dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| {
                e.path()
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|ext| ext == "scr")
            })
            .count()
    };

    for round in 1..=3 {
        let dir_c = folder.dir.clone();
        tokio::task::spawn_blocking(move || {
            fs::rename(dir_c.join("doc.txt"), dir_c.join("doc.txt~")).unwrap();
        })
        .await
        .unwrap();
        assert_eq!(
            count_scr_files(&scratch_dir),
            1,
            "round {round}: overwriting existing doc.txt~ must leave exactly 1 scratch file, never leak old copies"
        );
        let next_text: &'static str = match round {
            1 => "version-2",
            2 => "version-3",
            _ => "version-4",
        };
        folder.save("doc.txt", next_text).await;
        folder.upload("doc.txt").await;
    }

    assert_eq!(folder.read("doc.txt~").await.1, "version-3");
    assert_eq!(folder.read("doc.txt").await.1, "version-4");
    folder.handle.unmount().await.unwrap();
}

/// Real Linux kernel `/dev/fuse` `utimensat` with pre-1970 negative `time64_t` and post-2262
/// timestamps must never panic or wedge the mount, and renaming an ignored local scratch folder
/// to a synced folder through the mounted filesystem must promote its nested tree to Box.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_fuse_pre_1970_and_post_2262_utimensat_and_ignored_folder_promotion() {
    if !require_or_probe_fuse_for_tests() {
        return;
    }
    let folder = OnlineFolder::mount(Duration::from_secs(60)).await;
    folder.save("dated.txt", "dated-content").await;

    let dir_c = folder.dir.clone();
    tokio::task::spawn_blocking(move || {
        let c_path = CString::new(dir_c.join("dated.txt").as_os_str().as_bytes()).unwrap();
        // Pre-1970 negative mtime (1969-12-31T00:00:00.500Z)
        let pre_1970 = [
            libc::timespec {
                tv_sec: 0,
                tv_nsec: libc::UTIME_OMIT,
            },
            libc::timespec {
                tv_sec: -86_400,
                tv_nsec: 500_000_000,
            },
        ];
        assert_eq!(
            unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), pre_1970.as_ptr(), 0) },
            0,
            "pre-1970 utimensat must succeed cleanly without panicking: {}",
            io::Error::last_os_error()
        );

        // Post-2262 huge mtime (year 2286)
        let post_2262 = [
            libc::timespec {
                tv_sec: 0,
                tv_nsec: libc::UTIME_OMIT,
            },
            libc::timespec {
                tv_sec: 10_000_000_000,
                tv_nsec: 0,
            },
        ];
        assert_eq!(
            unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), post_2262.as_ptr(), 0) },
            0,
            "post-2262 utimensat must succeed cleanly without wrapping: {}",
            io::Error::last_os_error()
        );
        let meta = fs::metadata(dir_c.join("dated.txt")).unwrap();
        assert_eq!(meta.mtime(), i64::MAX / 1_000_000_000);
        assert_eq!(fs::read(dir_c.join("dated.txt")).unwrap(), b"dated-content");

        // Create ignored folder (`draft_dir~`) with nested subfolder + file, then rename to a synced name.
        fs::create_dir_all(dir_c.join("draft_dir~/sub")).unwrap();
        fs::write(dir_c.join("draft_dir~/sub/note.txt"), b"promoted-via-vfs").unwrap();
        fs::rename(dir_c.join("draft_dir~"), dir_c.join("synced_project")).unwrap();
    })
    .await
    .unwrap();

    folder.upload_what_is_left().await;
    let on_box_map = folder.on_box.lock().unwrap().collect_rel_files("3000");
    assert_eq!(
        on_box_map
            .get("synced_project/sub/note.txt")
            .map(|(_, bytes)| bytes.as_slice()),
        Some(b"promoted-via-vfs".as_slice()),
        "promoted ignored folder child must upload to Box: {on_box_map:?}"
    );
    folder.handle.unmount().await.unwrap();
}
