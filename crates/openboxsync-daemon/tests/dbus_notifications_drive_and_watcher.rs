use async_trait::async_trait;
use notify::event::{Event, EventKind, Flag};
use openboxsync_core::auth::{AuthError, AuthProvider};
use openboxsync_core::db::{StateStore, SyncMode};
use openboxsync_core::ipc::{DaemonPhase, IpcClient, IpcPayload, IpcRequest, IpcResponse};
use openboxsync_core::paths::{AppPaths, RealUserHome};
use openboxsync_core::platform::strip_windows_extended_prefix_path;
use openboxsync_core::startup::{
    initialize_sync_root, MountTable, StartupEnvironment, StartupValidator,
    DEFAULT_STALE_BOXPART_AGE,
};
use openboxsync_daemon::daemon::{start_daemon, DaemonConfig};
use openboxsync_daemon::watcher::{ActiveFolderWatcher, WatchTrigger};
use serde_json::json;
use std::fs;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::sync::mpsc;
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

fn make_test_env(
    paths: AppPaths,
    real_home: RealUserHome,
    machine_id: &str,
    mount_table: MountTable,
) -> StartupEnvironment {
    StartupEnvironment {
        app_paths: paths,
        real_user_home: real_home,
        machine_id: machine_id.to_string(),
        mount_table,
        current_exec: None,
        now: chrono::Utc::now(),
        now_system: std::time::SystemTime::now(),
        stale_boxpart_age: DEFAULT_STALE_BOXPART_AGE,
    }
}

#[tokio::test]
async fn test_watcher_in_q_overflow_rescan_and_max_settle_wait_anti_starvation() {
    let tmp = TempDir::new().unwrap();
    let base_root = strip_windows_extended_prefix_path(&fs::canonicalize(tmp.path()).unwrap());
    let paths = AppPaths::from_root(base_root.join("watch.home"));
    let sync_dir = base_root.join("ActiveBox");
    fs::create_dir_all(&sync_dir).unwrap();

    let store = Arc::new(StateStore::open_in_app_paths(&paths).unwrap());
    store.set_initialized(true).unwrap();
    store.set_machine_id("m-watch").unwrap();
    let root = initialize_sync_root(
        &store,
        &MountTable::from_mount_points([base_root]),
        "0",
        "ActiveBox",
        SyncMode::ActiveTwoWay,
        &sync_dir,
        None,
    )
    .unwrap();

    let (tx, mut rx) = mpsc::unbounded_channel::<WatchTrigger>();
    // Use a 120ms debounce (`max_settle_wait` = 4 * 120ms = 480ms, clamped to >= 2s in prod or Let's verify!).
    let mut watcher =
        ActiveFolderWatcher::start(Duration::from_millis(120), tx, Arc::clone(&store)).unwrap();
    watcher.sync_roots(std::slice::from_ref(&root)).unwrap();

    // 1. Inject `IN_Q_OVERFLOW` (`EventKind::Other` + `Flag::Rescan` with empty paths) -> MUST NOT be
    //    dropped by `is_relevant_event_kind` and MUST emit a full-rescan `WatchTrigger`!
    let overflow_ev = Event::new(EventKind::Other).set_flag(Flag::Rescan);
    watcher.inject_notify_event_for_test(overflow_ev);

    let trigger = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("IN_Q_OVERFLOW Flag::Rescan must emit WatchTrigger instead of being dropped")
        .unwrap();
    assert_eq!(trigger.root_id, root.id);
    assert!(
        trigger.full_root_scan && trigger.dirty_prefixes.is_empty(),
        "IN_Q_OVERFLOW rescan must request a full root scan (full_root_scan == true, dirty_prefixes empty)"
    );

    // 2. Continuous rapid writes every 40ms (< 120ms debounce window!) must still flush once
    //    `max_settle_wait` elapses rather than starving forever!
    let writer_dir = sync_dir.clone();
    let stop_writes = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop_writes);
    let writer_handle = tokio::spawn(async move {
        let mut seq = 0u64;
        while !stop_clone.load(std::sync::atomic::Ordering::Relaxed) {
            seq += 1;
            let _ = fs::write(
                writer_dir.join("continuous.log"),
                format!("line-{seq}\n").as_bytes(),
            );
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    });

    let anti_starve = tokio::time::timeout(Duration::from_secs(6), rx.recv()).await;
    stop_writes.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = writer_handle.await;
    assert!(
        anti_starve.is_ok(),
        "continuous writes faster than settle_debounce must flush via max_settle_wait anti-starvation cap"
    );

    watcher.shutdown();
}

#[tokio::test]
async fn test_veracrypt_dynamic_device_id_remount_refreshes_st_dev_and_resumes_from_waiting() {
    let tmp = TempDir::new().unwrap();
    let base_mount = strip_windows_extended_prefix_path(&fs::canonicalize(tmp.path()).unwrap());
    let paths = AppPaths::from_root(base_mount.join("veracrypt.home"));
    let real_home = RealUserHome::from_path(base_mount.join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    let mount_point = base_mount.join("mnt").join("veracrypt1");
    let sync_dir = mount_point.join("BoxEncrypted");
    fs::create_dir_all(&sync_dir).unwrap();

    let mounted_table = MountTable::from_entries(vec![
        (base_mount.clone(), Some("ext4".to_string())),
        (mount_point.clone(), Some("ext4".to_string())),
    ]);
    let unmounted_table = MountTable::from_entries(vec![(base_mount, Some("ext4".to_string()))]);

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("m-veracrypt").unwrap();
    let root = initialize_sync_root(
        &store,
        &mounted_table,
        "0",
        "BoxEncrypted",
        SyncMode::ActiveTwoWay,
        &sync_dir,
        None,
    )
    .unwrap();

    // Simulate VeraCrypt/LUKS assigning a DIFFERENT kernel `dm-*` major:minor `st_dev` across
    // lock/unlock cycles (`expected_device_id = 999_888_777` != current filesystem `st_dev`), while
    // `machine_id` and `.openboxsync-root` UUID marker match!
    store
        .update_sync_root_marker(
            root.id,
            &root.root_marker_uuid,
            Some(&mount_point.display().to_string()),
            Some(999_888_777),
        )
        .unwrap();

    // Validate directly via StartupValidator first: must report zero recovery issues and refresh `expected_device_id`!
    let report = StartupValidator::validate_roots_and_machine(
        &store,
        &make_test_env(
            paths.clone(),
            real_home.clone(),
            "m-veracrypt",
            mounted_table.clone(),
        ),
    )
    .unwrap();
    assert!(
        report.issues.is_empty(),
        "matching .openboxsync-root UUID on remounted VeraCrypt volume with new st_dev must auto-refresh, got: {:?}",
        report.issues
    );

    // Now test live daemon transition: start while unmounted (`WaitingForDrive`) with stale `expected_device_id`,
    // confirm `watched_root_ids` is empty while unmounted, then inject remount and verify `WaitingForDrive -> Idle`!
    store
        .update_sync_root_marker(
            root.id,
            &root.root_marker_uuid,
            Some(&mount_point.display().to_string()),
            Some(888_777_666),
        )
        .unwrap();
    drop(store);

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [],
            "offset": 0,
            "limit": 1000,
            "total_count": 0
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "next_stream_position": "100",
            "entries": []
        })))
        .mount(&server)
        .await;

    let mut cfg = DaemonConfig::new(
        paths.clone(),
        make_test_env(paths.clone(), real_home, "m-veracrypt", unmounted_table),
    );
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.use_live_mount_table = false;
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    let daemon = start_daemon(cfg).await.unwrap();

    assert_eq!(daemon.status().await.phase, DaemonPhase::WaitingForDrive);
    assert!(
        daemon.watched_root_ids().is_empty(),
        "unmounted empty mountpoint directory must NEVER have active inotify watches attached"
    );

    // Remount arrives with `.openboxsync-root` intact and changed `st_dev` -> auto-resumes!
    daemon.notify_mount_table_changed(mounted_table);
    let mut resumed = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let st = daemon.status().await;
        if st.recovery_issues.is_empty() && st.phase != DaemonPhase::WaitingForDrive {
            resumed = true;
            break;
        }
    }
    assert!(
        resumed,
        "VeraCrypt remount with changed st_dev must automatically exit WaitingForDrive"
    );
    assert!(daemon.watched_root_ids().contains(&root.id));

    daemon.shutdown();
    daemon.wait().await;
}

#[tokio::test]
async fn test_status_ipc_remains_responsive_during_slow_active_sync() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(900))
                .set_body_json(json!({
                    "entries": [],
                    "offset": 0,
                    "limit": 1000,
                    "total_count": 0
                })),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "next_stream_position": "100",
            "entries": []
        })))
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let base_mp = strip_windows_extended_prefix_path(&fs::canonicalize(tmp.path()).unwrap());
    let paths = AppPaths::from_root(base_mp.join("resp.home"));
    let real_home = RealUserHome::from_path(base_mp.join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    let sync_dir = base_mp.join("Box");
    fs::create_dir_all(&sync_dir).unwrap();

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("m-resp").unwrap();
    initialize_sync_root(
        &store,
        &MountTable::from_mount_points([base_mp.clone()]),
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &sync_dir,
        None,
    )
    .unwrap();
    drop(store);

    let mut cfg = DaemonConfig::new(
        paths.clone(),
        make_test_env(
            paths.clone(),
            real_home,
            "m-resp",
            MountTable::from_mount_points([base_mp]),
        ),
    );
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();

    let sock_sync = sock.clone();
    let sync_task = tokio::spawn(async move {
        IpcClient::send(&sock_sync, &IpcRequest::SyncNow { root_id: None })
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    // While the 900ms sync is actively holding `sync_lock`, `Status` IPC must respond in < 300ms!
    let t0 = Instant::now();
    let status_resp = IpcClient::send(&sock, &IpcRequest::Status).await.unwrap();
    let elapsed = t0.elapsed();
    assert!(matches!(
        status_resp,
        IpcResponse::Ok(IpcPayload::Status(_))
    ));
    assert!(
        elapsed < Duration::from_millis(300),
        "Status IPC blocked during active sync ({elapsed:?})"
    );

    let _ = sync_task.await.unwrap();
    daemon.shutdown();
    daemon.wait().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_isolated_dbus_session_quiet_pdf_notifications_and_nonblocking_unreachable_dbus() {
    use openboxsync_core::ipc::NotificationMode;
    use openboxsync_core::startup::{
        real_seam_tests_required, require_or_probe_fuse_for_tests, unmount_fuse_mountpoint,
    };
    use openboxsync_daemon::notifications::{DesktopNotifier, NotificationUrgency, Notifier};
    use sha1::{Digest, Sha1};
    use std::io::{Read, Seek, SeekFrom};
    use std::process::{Command, Stdio};
    use wiremock::{Request, Respond};

    if !require_or_probe_fuse_for_tests() {
        return;
    }

    let has_dbus_run = Command::new("sh")
        .args(["-c", "command -v dbus-run-session >/dev/null 2>&1"])
        .status()
        .is_ok_and(|s| s.success());
    let has_gi = Command::new("python3")
        .args([
            "-c",
            "import gi; gi.require_version('Gio', '2.0'); from gi.repository import Gio, GLib",
        ])
        .status()
        .is_ok_and(|s| s.success());
    if !has_dbus_run || !has_gi {
        assert!(
            !real_seam_tests_required(),
            "OPENBOXSYNC_REQUIRE_REAL_SEAM_TESTS=1 requires dbus-run-session and python3-gi on Linux"
        );
        return;
    }

    // 1. Unreachable D-Bus address MUST NEVER block `DesktopNotifier` or `FUSE_READ` (< 250ms)!
    let prev_dbus = std::env::var_os("DBUS_SESSION_BUS_ADDRESS");
    std::env::set_var(
        "DBUS_SESSION_BUS_ADDRESS",
        "unix:path=/tmp/openboxsync-unreachable-dbus-test.sock",
    );
    let broken_notifier = DesktopNotifier::with_mode(NotificationMode::SlowDownloadsProgress);
    let t0 = Instant::now();
    broken_notifier.notify_replaceable(
        "hydration:active",
        "Opening File from Box...",
        "Streaming...",
        NotificationUrgency::Low,
        true,
        Some(2_500),
    );
    let dispatch_elapsed = t0.elapsed();
    if let Some(old) = prev_dbus {
        std::env::set_var("DBUS_SESSION_BUS_ADDRESS", old);
    } else {
        std::env::remove_var("DBUS_SESSION_BUS_ADDRESS");
    }
    assert!(
        dispatch_elapsed < Duration::from_millis(250),
        "unreachable D-Bus must never block caller thread (took {dispatch_elapsed:?})"
    );

    // 2. Spin up an isolated `dbus-daemon --session` with a mock `org.freedesktop.Notifications`
    //    service logging every `Notify` call (`summary`, `replaces_id`, `transient`) to JSONL, and
    //    verify:
    //    - 16 MiB PDF header + trailer + 3x cached reopen -> 0 popups when fast/cached!
    //    - Slow download (> 2s) in `MinimalProgress` mode -> <= 1 replaceable transient popup!
    let tmp = TempDir::new().unwrap();
    let dbus_addr_file = tmp.path().join("dbus.addr");
    let notify_log_file = tmp.path().join("notifications.jsonl");
    let ready_file = tmp.path().join("mock_notify.ready");

    let py_mock_notify = r#"
import json, os, sys
import gi
gi.require_version("Gio", "2.0")
gi.require_version("GLib", "2.0")
from gi.repository import Gio, GLib

addr_file, log_file, ready_file = sys.argv[1:4]
with open(addr_file, "w") as f:
    f.write(os.environ["DBUS_SESSION_BUS_ADDRESS"])

XML = """
<node>
  <interface name="org.freedesktop.Notifications">
    <method name="GetCapabilities">
      <arg direction="out" name="caps" type="as"/>
    </method>
    <method name="GetServerInformation">
      <arg direction="out" name="name" type="s"/>
      <arg direction="out" name="vendor" type="s"/>
      <arg direction="out" name="version" type="s"/>
      <arg direction="out" name="spec_version" type="s"/>
    </method>
    <method name="Notify">
      <arg direction="in" name="app_name" type="s"/>
      <arg direction="in" name="replaces_id" type="u"/>
      <arg direction="in" name="app_icon" type="s"/>
      <arg direction="in" name="summary" type="s"/>
      <arg direction="in" name="body" type="s"/>
      <arg direction="in" name="actions" type="as"/>
      <arg direction="in" name="hints" type="a{sv}"/>
      <arg direction="in" name="expire_timeout" type="i"/>
      <arg direction="out" name="id" type="u"/>
    </method>
    <method name="CloseNotification">
      <arg direction="in" name="id" type="u"/>
    </method>
  </interface>
</node>
"""

node_info = Gio.DBusNodeInfo.new_for_xml(XML)
next_id = [10]

def on_call(conn, sender, path, iface, method, params, invocation):
    if method == "GetCapabilities":
        invocation.return_value(GLib.Variant("(as)", (["body"],)))
    elif method == "GetServerInformation":
        invocation.return_value(GLib.Variant("(ssss)", ("mock", "obs", "1.0", "1.2")))
    elif method == "CloseNotification":
        invocation.return_value(None)
    elif method == "Notify":
        up = params.unpack()
        app_name, replaces_id, app_icon, summary, body, actions, hints, timeout = up
        assigned = replaces_id if replaces_id > 0 else next_id[0]
        if replaces_id == 0:
            next_id[0] += 1
        rec = {
            "replaces_id": replaces_id,
            "assigned_id": assigned,
            "summary": summary,
            "body": body,
            "transient": bool(hints.get("transient", False)),
            "timeout": timeout,
        }
        with open(log_file, "a") as lf:
            lf.write(json.dumps(rec) + "\n")
        invocation.return_value(GLib.Variant("(u)", (assigned,)))

def on_bus_acquired(conn, name):
    conn.register_object("/org/freedesktop/Notifications", node_info.interfaces[0], on_call, None, None)

def on_name_acquired(conn, name):
    with open(ready_file, "w") as rf:
        rf.write("ready")

loop = GLib.MainLoop()
owner_id = Gio.bus_own_name(Gio.BusType.SESSION, "org.freedesktop.Notifications", Gio.BusNameOwnerFlags.NONE, on_bus_acquired, on_name_acquired, None)
GLib.timeout_add_seconds(25, loop.quit)
loop.run()
"#;

    struct ChildKillGuard(std::process::Child);
    impl Drop for ChildKillGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    struct MountCleanupGuard(std::path::PathBuf);
    impl Drop for MountCleanupGuard {
        fn drop(&mut self) {
            let _ = unmount_fuse_mountpoint(&self.0);
        }
    }

    let _dbus_guard = ChildKillGuard(
        Command::new("dbus-run-session")
            .arg("--")
            .arg("python3")
            .arg("-c")
            .arg(py_mock_notify)
            .arg(&dbus_addr_file)
            .arg(&notify_log_file)
            .arg(&ready_file)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );

    for _ in 0..80 {
        if ready_file.exists() && dbus_addr_file.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        ready_file.exists(),
        "mock D-Bus Notifications daemon failed to start"
    );
    let isolated_bus_addr = fs::read_to_string(&dbus_addr_file)
        .unwrap()
        .trim()
        .to_string();

    struct DelayedRangeResponder {
        data: Arc<Vec<u8>>,
        delay_ms: Arc<std::sync::atomic::AtomicU64>,
    }
    impl Respond for DelayedRangeResponder {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let total = self.data.len();
            let d = self.delay_ms.load(std::sync::atomic::Ordering::SeqCst);
            let tpl = if d > 0 {
                ResponseTemplate::new(206).set_delay(Duration::from_millis(d))
            } else {
                ResponseTemplate::new(206)
            };
            if let Some(range_hdr) = request.headers.get("range").and_then(|v| v.to_str().ok()) {
                if let Some((s, e)) = range_hdr
                    .strip_prefix("bytes=")
                    .and_then(|r| r.split_once('-'))
                {
                    if let Ok(start) = s.trim().parse::<usize>() {
                        let end_incl = e
                            .trim()
                            .parse::<usize>()
                            .unwrap_or(total - 1)
                            .min(total - 1);
                        return tpl
                            .insert_header("ETag", "\"pdf-etag\"")
                            .insert_header(
                                "Content-Range",
                                format!("bytes {start}-{end_incl}/{total}"),
                            )
                            .set_body_bytes(self.data[start..=end_incl].to_vec());
                    }
                }
            }
            ResponseTemplate::new(200)
                .insert_header("ETag", "\"pdf-etag\"")
                .set_body_bytes(self.data.as_slice().to_vec())
        }
    }

    let pdf_size = 16 * 1024 * 1024;
    let pdf_bytes = Arc::new(vec![0x42u8; pdf_size]);
    let mut sha = Sha1::new();
    sha.update(pdf_bytes.as_slice());
    let pdf_sha = hex::encode(sha.finalize());
    let delay_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [
                {
                    "type": "file",
                    "id": "701",
                    "name": "fast_handbook.pdf",
                    "etag": "pdf-etag",
                    "sha1": pdf_sha,
                    "size": pdf_size,
                    "content_modified_at": "2026-12-01T12:00:00Z"
                },
                {
                    "type": "file",
                    "id": "702",
                    "name": "slow_archive.pdf",
                    "etag": "pdf-etag",
                    "sha1": pdf_sha,
                    "size": pdf_size,
                    "content_modified_at": "2026-12-01T12:00:00Z"
                }
            ],
            "offset": 0,
            "limit": 1000,
            "total_count": 2
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/701/content"))
        .respond_with(DelayedRangeResponder {
            data: Arc::clone(&pdf_bytes),
            delay_ms: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/files/702/content"))
        .respond_with(DelayedRangeResponder {
            data: Arc::clone(&pdf_bytes),
            delay_ms: Arc::clone(&delay_ms),
        })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "next_stream_position": "100",
            "entries": []
        })))
        .mount(&server)
        .await;

    let saved_dbus = std::env::var_os("DBUS_SESSION_BUS_ADDRESS");
    std::env::set_var("DBUS_SESSION_BUS_ADDRESS", &isolated_bus_addr);

    let paths = AppPaths::from_root(tmp.path().join("dbus.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();
    let mount_dir = tmp.path().join("PdfOnline");
    fs::create_dir_all(&mount_dir).unwrap();
    let _mount_guard = MountCleanupGuard(mount_dir.clone());

    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("m-dbus-pdf").unwrap();
    initialize_sync_root(
        &store,
        &MountTable::from_mount_points(["/"]),
        "0",
        "PdfOnline",
        SyncMode::OnlineOnly,
        &mount_dir,
        None,
    )
    .unwrap();
    drop(store);

    let live_notifier = Arc::new(DesktopNotifier::with_mode(
        NotificationMode::SlowDownloadsProgress,
    ));
    let mut cfg = DaemonConfig::new(
        paths.clone(),
        make_test_env(
            paths.clone(),
            real_home,
            "m-dbus-pdf",
            MountTable::from_mount_points(["/"]),
        ),
    );
    cfg.enable_tray = false;
    cfg.enable_notifications = true;
    cfg.notifier_override = Some(live_notifier);
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    let daemon = start_daemon(cfg).await.unwrap();

    // A. Fast (< 2s) PDF header + trailer + 3x cached reopen -> ZERO D-Bus popups!
    let fast_pdf = mount_dir.join("fast_handbook.pdf");
    tokio::task::spawn_blocking(move || {
        for _ in 0..3 {
            let mut f = fs::File::open(&fast_pdf).unwrap();
            let mut buf = [0u8; 4096];
            f.read_exact(&mut buf).unwrap();
            f.seek(SeekFrom::Start((pdf_size - 4096) as u64)).unwrap();
            f.read_exact(&mut buf).unwrap();
        }
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    let fast_lines = fs::read_to_string(&notify_log_file).unwrap_or_default();
    assert!(
        fast_lines.trim().is_empty(),
        "fast/cached PDF header+trailer+3x reopen must emit ZERO D-Bus popups, got:\n{fast_lines}"
    );

    // B. Slow (> 2s) download in MinimalProgress mode -> <= 1 transient popup (and trailer read within
    //    30s cooldown emits 0 extra popups!).
    delay_ms.store(2_100, std::sync::atomic::Ordering::SeqCst);
    let slow_pdf = mount_dir.join("slow_archive.pdf");
    let delay_ref = Arc::clone(&delay_ms);
    tokio::task::spawn_blocking(move || {
        let mut f = fs::File::open(&slow_pdf).unwrap();
        let mut buf = [0u8; 4096];
        f.read_exact(&mut buf).unwrap();
        delay_ref.store(0, std::sync::atomic::Ordering::SeqCst);
        f.seek(SeekFrom::Start((pdf_size - 4096) as u64)).unwrap();
        f.read_exact(&mut buf).unwrap();
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(350)).await;

    let slow_raw = fs::read_to_string(&notify_log_file).unwrap_or_default();
    let records: Vec<serde_json::Value> = slow_raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        records.len() <= 1,
        "slow PDF header+trailer in MinimalProgress mode must emit at most 1 non-stacking popup, got {}: {records:?}",
        records.len()
    );
    if let Some(rec) = records.first() {
        assert_eq!(rec["transient"], json!(true));
    }

    daemon.shutdown();
    daemon.wait().await;

    if let Some(old) = saved_dbus {
        std::env::set_var("DBUS_SESSION_BUS_ADDRESS", old);
    } else {
        std::env::remove_var("DBUS_SESSION_BUS_ADDRESS");
    }
}
