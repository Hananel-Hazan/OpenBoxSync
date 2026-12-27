#[cfg(unix)]
use async_trait::async_trait;
#[cfg(unix)]
use openboxsync_core::auth::{AuthError, AuthProvider};
#[cfg(unix)]
use openboxsync_core::db::StateStore;
#[cfg(target_os = "linux")]
use openboxsync_core::db::SyncMode;
#[cfg(unix)]
use openboxsync_core::ipc::{IpcClient, IpcPayload, IpcRequest, IpcResponse};
#[cfg(unix)]
use openboxsync_core::paths::{AppPaths, RealUserHome};
use openboxsync_core::platform::ui_binary_name;
#[cfg(target_os = "linux")]
use openboxsync_core::startup::initialize_sync_root;
#[cfg(unix)]
use openboxsync_core::startup::{MountTable, StartupEnvironment, DEFAULT_STALE_BOXPART_AGE};
#[cfg(unix)]
use openboxsync_core::updater::{
    load_cached_update_status, resolve_installed_appimage_path, rollback_from_prev_appimage,
    sha256_hex, sibling_prev_appimage_path, sweep_stale_appimage_update_artifacts, TargetArch,
    UpdaterConfig, META_PENDING_UPGRADE_COMPLETE_NOTICE,
};
#[cfg(unix)]
use openboxsync_daemon::daemon::{start_daemon, DaemonConfig};
#[cfg(unix)]
use openboxsync_daemon::notifications::{NotificationUrgency, Notifier};
#[cfg(unix)]
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
#[cfg(unix)]
use std::sync::{Arc, Mutex};
#[cfg(unix)]
use std::time::Duration;
use tempfile::TempDir;
#[cfg(unix)]
use wiremock::matchers::{method, path};
#[cfg(unix)]
use wiremock::{Mock, MockServer, ResponseTemplate};

#[cfg(unix)]
struct DummyAuth;

#[cfg(unix)]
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

#[cfg(unix)]
#[derive(Clone, Default)]
struct RecordingNotifier {
    events: Arc<Mutex<Vec<(String, String, NotificationUrgency)>>>,
}

#[cfg(unix)]
impl RecordingNotifier {
    fn snapshot(&self) -> Vec<(String, String, NotificationUrgency)> {
        self.events.lock().unwrap().clone()
    }
}

#[cfg(unix)]
#[async_trait]
impl Notifier for RecordingNotifier {
    async fn notify(&self, title: &str, body: &str, urgency: NotificationUrgency) {
        self.events
            .lock()
            .unwrap()
            .push((title.to_string(), body.to_string(), urgency));
    }
}

fn resolve_ui_binary_for_test() -> PathBuf {
    let daemon_exe = PathBuf::from(env!("CARGO_BIN_EXE_openboxsync"));
    let ui_name = ui_binary_name();
    if let Some(dir) = daemon_exe.parent() {
        let direct = dir.join(ui_name);
        if direct.is_file() {
            return direct;
        }
        if let Some(parent) = dir.parent() {
            let up = parent.join(ui_name);
            if up.is_file() {
                return up;
            }
        }
    }
    let status = Command::new("cargo")
        .args(["build", "-p", "openboxsync-ui", "--bin", "openboxsync-ui"])
        .status()
        .expect("failed to invoke cargo build for openboxsync-ui");
    assert!(status.success(), "cargo build -p openboxsync-ui failed");
    if let Some(dir) = daemon_exe.parent() {
        let direct = dir.join(ui_name);
        if direct.is_file() {
            return direct;
        }
        if let Some(parent) = dir.parent() {
            let up = parent.join(ui_name);
            if up.is_file() {
                return up;
            }
        }
    }
    panic!(
        "could not locate compiled {ui_name} next to {}",
        daemon_exe.display()
    );
}

#[cfg(unix)]
fn make_test_env(paths: AppPaths, real_home: RealUserHome, machine_id: &str) -> StartupEnvironment {
    StartupEnvironment {
        app_paths: paths,
        real_user_home: real_home,
        machine_id: machine_id.to_string(),
        mount_table: MountTable::from_mount_points(["/"]),
        current_exec: None,
        now: chrono::Utc::now(),
        now_system: std::time::SystemTime::now(),
        stale_boxpart_age: DEFAULT_STALE_BOXPART_AGE,
    }
}

#[test]
fn test_tray_launch_commands_and_daemon_smoke_check_exit_zero() {
    let daemon_bin = PathBuf::from(env!("CARGO_BIN_EXE_openboxsync"));
    let ui_bin = resolve_ui_binary_for_test();
    let tmp = TempDir::new().unwrap();
    let state_home = tmp.path().join("tray-smoke.home");

    // 1. Daemon `--smoke-check` (used by pre-swap self-updater gate) must exit 0 without creating state.
    let daemon_out = Command::new(&daemon_bin)
        .arg("--smoke-check")
        .output()
        .expect("failed to execute openboxsync --smoke-check");
    assert!(
        daemon_out.status.success(),
        "openboxsync --smoke-check failed: {:?}",
        daemon_out
    );
    assert!(
        String::from_utf8_lossy(&daemon_out.stdout).contains("openboxsync smoke-check ok"),
        "unexpected smoke-check stdout: {}",
        String::from_utf8_lossy(&daemon_out.stdout)
    );

    // 2. Every tray `OpenUi(flag)` target (`""`, `"--folders"`, `"--setup"`, `"--recovery"`,
    //    `"--conflicts"`, `"--adopt"`, `"--cloud-here"`) must exit 0 (never clap exit 2!).
    for flag in [
        "",
        "--folders",
        "--setup",
        "--recovery",
        "--conflicts",
        "--adopt",
        "--cloud-here",
    ] {
        let mut cmd = Command::new(&ui_bin);
        cmd.arg("--home").arg(&state_home).arg("--smoke-check");
        if !flag.is_empty() {
            cmd.arg(flag);
        }
        let out = cmd.output().expect("failed to run openboxsync-ui");
        assert!(
            out.status.success(),
            "openboxsync-ui failed for tray flag '{flag}' (code {:?}): stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 3. Adversarial leading-`-` filenames and `file://` URIs passed via `--` must parse and exit 0.
    let adv_dir = tmp.path().join("-leading $pecial #folder %name");
    fs::create_dir_all(&adv_dir).unwrap();
    let out_hyphen = Command::new(&ui_bin)
        .arg("--home")
        .arg(&state_home)
        .arg("--folders")
        .arg("--smoke-check")
        .arg("--")
        .arg(&adv_dir)
        .output()
        .unwrap();
    assert!(
        out_hyphen.status.success(),
        "leading-hyphen target path failed: {}",
        String::from_utf8_lossy(&out_hyphen.stderr)
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_real_glib_gio_desktop_launchers_thunar_uca_six_item_menu_and_python_extension() {
    use openboxsync_core::badges::{
        install_file_manager_badges, uninstall_file_manager_badges, BadgesInstallOptions,
    };
    use openboxsync_core::startup::{
        real_seam_tests_required, set_autostart_enabled, set_desktop_shortcut_enabled,
    };

    let gi_check = Command::new("python3")
        .args([
            "-c",
            "import gi; gi.require_version('GLib', '2.0'); gi.require_version('Gio', '2.0'); from gi.repository import GLib, Gio",
        ])
        .status();
    let has_gi = gi_check.is_ok_and(|s| s.success());
    if !has_gi {
        assert!(
            !real_seam_tests_required(),
            "OPENBOXSYNC_REQUIRE_REAL_SEAM_TESTS=1 requires python3-gi (GLib/Gio) on Linux"
        );
        return;
    }

    let daemon_bin = PathBuf::from(env!("CARGO_BIN_EXE_openboxsync"));
    let _ui_bin = resolve_ui_binary_for_test();
    let tmp = TempDir::new().unwrap();

    // Place a real executable copy inside a path containing spaces, `$`, `%`, `#`, and `"` so
    // FreeDesktop `.desktop` `Exec=` double-escaping and Thunar `g_shell_parse_argv` are proven end-to-end!
    let tricky_install_dir = tmp.path().join("Apps $TRAP 100% #1 \"Quoted\"");
    fs::create_dir_all(&tricky_install_dir).unwrap();
    let tricky_bin = tricky_install_dir.join("openboxsync");
    fs::copy(&daemon_bin, &tricky_bin).unwrap();
    let tricky_ui_bin = tricky_install_dir.join("openboxsync-ui");
    fs::copy(_ui_bin, &tricky_ui_bin).unwrap();

    let state_home = tmp.path().join("custom $state 50% #home");
    let real_home_dir = tmp.path().join("real-user-home");
    fs::create_dir_all(&real_home_dir).unwrap();
    let paths = AppPaths::from_root(&state_home);
    let real_home = RealUserHome::from_path(&real_home_dir);

    // 1. Generate Autostart `.desktop`, Application Menu `.desktop`, KDE 6-item Service Menu, and Thunar `uca.xml`.
    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("m-launchers").unwrap();

    set_autostart_enabled(&store, &real_home, &tricky_bin, true).unwrap();
    set_desktop_shortcut_enabled(&store, &real_home, &tricky_bin, true).unwrap();
    let autostart_desktop_path = real_home.autostart_desktop_path();
    let app_menu_desktop_path = real_home.application_desktop_path();
    assert!(autostart_desktop_path.is_file());
    assert!(app_menu_desktop_path.is_file());

    install_file_manager_badges(
        Some(&store),
        &paths,
        &real_home,
        &tricky_bin,
        &BadgesInstallOptions {
            dolphin_plugin_so_override: None,
            refresh_desktop_caches: false,
            install_all_targets: true,
        },
    )
    .unwrap();

    let kde_menu_path = real_home_dir.join(".local/share/kio/servicemenus/openboxsync.desktop");
    let thunar_uca_path = real_home_dir.join(".config/Thunar/uca.xml");
    assert!(kde_menu_path.is_file());
    assert!(thunar_uca_path.is_file());

    // 2. Start a real daemon + Mock Box server with an initialized root and adversarial filenames.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [
                {
                    "type": "folder",
                    "id": "901",
                    "name": "Unsynced Cloud Project",
                    "etag": "1",
                    "modified_at": "2026-12-01T12:00:00Z"
                },
                {
                    "type": "file",
                    "id": "501",
                    "name": "-hyphen $file 100% #1.txt",
                    "etag": "1",
                    "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                    "size": 0,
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
        .and(path("/2.0/files/501"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "file",
            "id": "501",
            "name": "-hyphen $file 100% #1.txt",
            "parent": { "id": "0" },
            "shared_link": {
                "url": "https://app.box.com/s/test-menu-file-501",
                "access": "open",
                "effective_access": "open",
                "is_password_enabled": false
            },
            "permissions": {
                "can_share": true,
                "can_set_share_access": true
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/2.0/folders/0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "folder",
            "id": "0",
            "name": "All Files",
            "permissions": { "can_share": false },
            "allowed_shared_link_access_levels": ["open", "company", "collaborators"],
            "allowed_invitee_roles": ["editor", "viewer"]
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

    let sync_dir = tmp.path().join("Box Sync $Dir");
    fs::create_dir_all(&sync_dir).unwrap();
    let root = initialize_sync_root(
        &store,
        &MountTable::from_mount_points(["/"]),
        "0",
        "Box",
        SyncMode::ActiveTwoWay,
        &sync_dir,
        None,
    )
    .unwrap();
    let adv_file = sync_dir.join("-hyphen $file 100% #1.txt");
    fs::write(&adv_file, b"").unwrap();
    store
        .upsert_tracked_item(&openboxsync_core::db::TrackedItem {
            box_id: "501".to_string(),
            parent_box_id: Some("0".to_string()),
            sync_root_id: root.id,
            rel_path: "-hyphen $file 100% #1.txt".to_string(),
            name: "-hyphen $file 100% #1.txt".to_string(),
            item_type: openboxsync_core::db::ItemType::File,
            sha1: Some("da39a3ee5e6b4b0d3255bfef95601890afd80709".to_string()),
            etag: Some("1".to_string()),
            size: 0,
            local_mtime_ns: None,
            remote_modified_at: Some("2026-12-01T12:00:00Z".to_string()),
            local_ino: None,
            local_dev: None,
            sync_state: openboxsync_core::db::SyncState::Synced,
            last_synced_at: Some("2026-12-01T12:00:00Z".to_string()),
            updated_at: "2026-12-01T12:00:00Z".to_string(),
            remote_name: None,
        })
        .unwrap();
    drop(store);

    let mut cfg = DaemonConfig::new(
        paths.clone(),
        make_test_env(paths.clone(), real_home.clone(), "m-launchers"),
    );
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.api_base_url = server.uri();
    cfg.upload_base_url = server.uri();
    cfg.auth_override = Some(Arc::new(DummyAuth));
    let daemon = start_daemon(cfg).await.unwrap();

    // 3. Parse every `.desktop` file & action with real `GLib.KeyFile` + `Gio.DesktopAppInfo` AND
    //    parse Thunar `uca.xml` commands via `GLib.shell_parse_argv`, then execute the real binaries!
    let py_verify = r#"
import os, subprocess, sys, urllib.parse, xml.etree.ElementTree as ET
import gi
gi.require_version("GLib", "2.0")
gi.require_version("Gio", "2.0")
from gi.repository import GLib, Gio

autostart_p, app_menu_p, kde_menu_p, thunar_p, expected_bin, expected_home, sync_dir, adv_file = sys.argv[1:9]

def parse_desktop_exec(desktop_path, group="Desktop Entry"):
    kf = GLib.KeyFile.new()
    assert kf.load_from_file(desktop_path, GLib.KeyFileFlags.NONE)
    if group == "Desktop Entry":
        info = Gio.DesktopAppInfo.new_from_keyfile(kf)
        assert info is not None, f"Gio.DesktopAppInfo rejected {desktop_path}"
    raw_exec = kf.get_string(group, "Exec")
    ok, argv = GLib.shell_parse_argv(raw_exec)
    assert ok and argv, f"GLib.shell_parse_argv failed for {raw_exec!r}"
    expanded = []
    file_uri = "file://" + urllib.parse.quote(adv_file)
    dir_uri = "file://" + urllib.parse.quote(sync_dir)
    for token in argv:
        if token in ("%F", "%f"):
            expanded.append(sync_dir if "--folders" in argv or "--cloud-here" in argv else adv_file)
        elif token in ("%U", "%u"):
            expanded.append(dir_uri if "--folders" in argv or "--cloud-here" in argv else file_uri)
        else:
            expanded.append(token.replace("%%", "%"))
    if "%" in expected_bin:
        assert expanded[0] == "/usr/bin/env" and expanded[1] == expected_bin, f"Exec binary mismatch in {group}: {expanded[:2]!r}"
    else:
        assert expanded[0] == expected_bin, f"Exec binary mismatch in {group}: {expanded[0]!r} != {expected_bin!r}"
    assert "--home" in expanded, f"Missing --home in {group}: {expanded!r}"
    home_idx = expanded.index("--home")
    assert expanded[home_idx + 1] == expected_home, f"--home mismatch: {expanded[home_idx + 1]!r} != {expected_home!r}"
    return expanded

# Verify Autostart & App Menu + Desktop Actions
auto_argv = parse_desktop_exec(autostart_p)
app_argv = parse_desktop_exec(app_menu_p)
kf_app = GLib.KeyFile.new()
kf_app.load_from_file(app_menu_p, GLib.KeyFileFlags.NONE)
for act in [a for a in kf_app.get_string("Desktop Entry", "Actions").split(";") if a]:
    act_argv = parse_desktop_exec(app_menu_p, f"Desktop Action {act}")
    if any(f in act_argv for f in ("--ui", "--folders", "--setup", "--recovery", "--conflicts", "--adopt", "--cloud-here")):
        smoke = list(act_argv)
        dd = smoke.index("--") if "--" in smoke else len(smoke)
        smoke.insert(dd, "--smoke-check")
        rc = subprocess.run(smoke, capture_output=True, text=True)
        assert rc.returncode == 0, f"App action {act} failed ({rc.returncode}): {rc.stderr}"

# Verify all 8 Unified KDE Service Menu items execute cleanly against live daemon / UI smoke-check!
kf_kde = GLib.KeyFile.new()
assert kf_kde.load_from_file(kde_menu_p, GLib.KeyFileFlags.NONE)
kde_actions = [a for a in kf_kde.get_string("Desktop Entry", "Actions").split(";") if a]
assert len(kde_actions) == 8, f"Expected unified 8-item KDE menu, found {len(kde_actions)}: {kde_actions}"
for act in kde_actions:
    argv = parse_desktop_exec(kde_menu_p, f"Desktop Action {act}")
    run_argv = list(argv)
    if "--ui" in run_argv:
        dd = run_argv.index("--")
        run_argv.insert(dd, "--smoke-check")
    if "share-link" in run_argv:
        dd = run_argv.index("--")
        run_argv.insert(dd, "--no-clipboard")
    if "open-web" in run_argv:
        dd = run_argv.index("--")
        run_argv.insert(dd, "--no-browser")
    if "unsync" in run_argv:
        # Execute `share-link`, `open-web`, `refresh`, `pin`, `unpin`, `folders`, `cloud-here` first; run `unsync` last below.
        continue
    rc = subprocess.run(run_argv, capture_output=True, text=True)
    assert rc.returncode != 2, f"KDE action {act} hit clap parse error (2): {rc.stderr}"
    if "unpin" in run_argv:
        assert rc.returncode == 1 and "Individual files cannot be made Online-Only" in rc.stderr, (
            f"Unexpected unpin result ({rc.returncode}): stdout={rc.stdout} stderr={rc.stderr}"
        )
    elif "share-link" in run_argv:
        assert rc.returncode == 0 and "https://app.box.com/s/test-menu-file-501" in rc.stdout, (
            f"Unexpected share-link result ({rc.returncode}): stdout={rc.stdout} stderr={rc.stderr}"
        )
    elif "open-web" in run_argv:
        assert rc.returncode == 0 and "https://app.box.com/file/501" in rc.stdout, (
            f"Unexpected open-web result ({rc.returncode}): stdout={rc.stdout} stderr={rc.stderr}"
        )
    else:
        assert rc.returncode == 0, f"KDE action {act} failed ({rc.returncode}): stdout={rc.stdout} stderr={rc.stderr}"

# Verify Thunar uca.xml actions parse via GLib.shell_parse_argv and preserve `%` escaping
tree = ET.parse(thunar_p)
obs_cmds = [el.findtext("command") for el in tree.getroot().findall("action") if "openboxsync" in (el.findtext("unique-id") or "")]
assert len(obs_cmds) == 8, f"Expected 8 Thunar actions, got {len(obs_cmds)}"
for cmd in obs_cmds:
    ok, argv = GLib.shell_parse_argv(cmd.replace("%F", '"' + sync_dir.replace('"', '\\"') + '"').replace("%f", '"' + sync_dir.replace('"', '\\"') + '"').replace("%%", "%"))
    assert ok and argv[0] == "/bin/sh", f"Invalid Thunar command {cmd!r}: {argv!r}"

# Finally execute KDE `unsync` action on the clean tracked file and verify it removes local copy cleanly!
for act in kde_actions:
    argv = parse_desktop_exec(kde_menu_p, f"Desktop Action {act}")
    if "unsync" in argv:
        rc = subprocess.run(argv, capture_output=True, text=True)
        assert rc.returncode == 0, f"KDE unsync failed ({rc.returncode}): {rc.stderr}"
"#;

    let py_out = Command::new("python3")
        // Keep real CLI `--notify` menu executions isolated from the host desktop session bus
        // so running tests on a live desktop never spams the user's notification center.
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/nonexistent/openboxsync-test-dbus",
        )
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .arg("-c")
        .arg(py_verify)
        .arg(&autostart_desktop_path)
        .arg(&app_menu_desktop_path)
        .arg(&kde_menu_path)
        .arg(&thunar_uca_path)
        .arg(&tricky_bin)
        .arg(paths.root())
        .arg(&sync_dir)
        .arg(&adv_file)
        .output()
        .unwrap();
    assert!(
        py_out.status.success(),
        "GLib/Gio launcher & 6-item menu execution failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&py_out.stdout),
        String::from_utf8_lossy(&py_out.stderr)
    );
    assert!(
        !adv_file.exists(),
        "KDE 6-item menu `unsync` must unlink clean local file while keeping Box untouched"
    );

    // 4. Verify `ListUnsyncedRemoteFolders` (`cloud-here`) returns `Unsynced Cloud Project` with 0 unselected DB rows.
    let cloud_out = Command::new(&tricky_bin)
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/nonexistent/openboxsync-test-dbus",
        )
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .arg("--home")
        .arg(paths.root())
        .arg("cloud-here")
        .arg("--json")
        .arg("--")
        .arg(&sync_dir)
        .output()
        .unwrap();
    assert!(
        cloud_out.status.success(),
        "cloud-here CLI failed: {}",
        String::from_utf8_lossy(&cloud_out.stderr)
    );
    let cloud_stdout = String::from_utf8_lossy(&cloud_out.stdout);
    assert!(cloud_stdout.contains("Unsynced Cloud Project"));

    let check_store = StateStore::open_in_app_paths(&paths).unwrap();
    assert!(
        check_store
            .get_tracked_item_by_box_id("901")
            .unwrap()
            .is_none(),
        "ListUnsyncedRemoteFolders must NEVER insert unselected Box folders into SQLite"
    );
    drop(check_store);

    daemon.shutdown();
    daemon.wait().await;

    // 5. Verify Python extension `cancel_update` (against mock Nautilus GI module) + offline GIO
    //    user-emblem preservation (`apply_gio_emblems` when offline + `clear_gio_emblems` keeping `emblem-favorite`).
    let py_ext_path =
        real_home_dir.join(".local/share/nautilus-python/extensions/openboxsync_badges.py");
    let py_ext_test = r#"
import importlib.util, os, sys, types
import gi
gi.require_version("Gio", "2.0")
from gi.repository import GObject, Gio

ext_path, dead_sock, real_home_p, test_file = sys.argv[1:5]

# Inject lightweight mock gi.repository.Nautilus so OpenBoxSyncExtension async InfoProvider is instantiated!
fake_nautilus = types.ModuleType("gi.repository.Nautilus")
class _InfoProvider: pass
class _MenuProvider: pass
class _Menu:
    def __init__(self):
        self.items = []
    def append_item(self, item):
        self.items.append(item)
class _MenuItem:
    def __init__(self, name="", label="", tip="", icon=""):
        self.name = name
        self.label = label
        self.tip = tip
        self.icon = icon
        self.submenu = None
        self.signals = []
    def set_submenu(self, sub):
        self.submenu = sub
    def connect(self, sig, cb, *args):
        self.signals.append((sig, cb, args))
class _OpRes:
    COMPLETE = 0
    IN_PROGRESS = 1
callbacks_fired = []
fake_nautilus.InfoProvider = _InfoProvider
fake_nautilus.MenuProvider = _MenuProvider
fake_nautilus.Menu = _Menu
fake_nautilus.MenuItem = _MenuItem
fake_nautilus.OperationResult = _OpRes
fake_nautilus.info_provider_update_complete_invoke = lambda *a: callbacks_fired.append(a)
sys.modules["gi.repository.Nautilus"] = fake_nautilus
setattr(gi.repository, "Nautilus", fake_nautilus)

spec = importlib.util.spec_from_file_location("obs_nautilus_ext", ext_path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

assert hasattr(mod, "OpenBoxSyncExtension"), "OpenBoxSyncExtension class not defined for Nautilus"
assert hasattr(mod.OpenBoxSyncExtension, "cancel_update"), "Missing cancel_update on OpenBoxSyncExtension"
ext = mod.OpenBoxSyncExtension()
if mod._BATCHER is not None:
    fake_handle = object()
    assert not mod._BATCHER.is_cancelled(fake_handle)
    ext.cancel_update(None, fake_handle)
    assert mod._BATCHER.is_cancelled(fake_handle), "cancel_update must mark handle cancelled"

# Verify Nautilus/Nemo/Caja Python extension exposes Copy Box Link & Open on Box Website in both
# selection and background menus!
class _FakeFileInfo:
    def __init__(self, path):
        self._path = path
    def get_uri(self):
        import urllib.parse
        return "file://" + urllib.parse.quote(self._path)
    def is_directory(self):
        return os.path.isdir(self._path)

sync_parent = os.path.dirname(test_file)
mod._CACHE.put_many({
    test_file: {"path": test_file, "status": "synced", "sync_root_id": 1, "sync_mode": "active_two_way", "is_dir": False},
    sync_parent: {"path": sync_parent, "status": "synced", "sync_root_id": 1, "sync_mode": "active_two_way", "is_dir": True},
})
sel_top = ext.get_file_items(None, [_FakeFileInfo(test_file)])
assert len(sel_top) == 1 and sel_top[0].submenu is not None, f"Expected submenu from get_file_items: {sel_top!r}"
sel_labels = [it.label for it in sel_top[0].submenu.items]
assert sel_labels[:2] == ["Copy Box Link", "Open on Box Website"], f"Unexpected top file menu items: {sel_labels!r}"
assert len(sel_labels) == 8, f"Expected 8 file menu items in Python extension, got {sel_labels!r}"

bg_top = ext.get_background_items(None, _FakeFileInfo(sync_parent))
assert len(bg_top) == 1 and bg_top[0].submenu is not None, f"Expected submenu from get_background_items: {bg_top!r}"
bg_labels = [it.label for it in bg_top[0].submenu.items]
assert bg_labels[:2] == ["Copy Box Link", "Open on Box Website"], f"Unexpected top background menu items: {bg_labels!r}"

# Seed GIO emblems (when GVFS metadata backend is available) and verify user emblems survive offline & clear!
gfile = Gio.File.new_for_path(test_file)
try:
    info = Gio.FileInfo.new()
    info.set_attribute_stringv("metadata::emblems", ["emblem-favorite", "emblem-openboxsync-syncing"])
    gfile.set_attributes_from_info(info, Gio.FileQueryInfoFlags.NONE, None)
    gvfs_supported = True
except Exception:
    gvfs_supported = False

if gvfs_supported:
    # 1. Offline daemon (`dead_sock`): apply_gio_emblems must NOT wipe existing emblems!
    mod.apply_gio_emblems([test_file], socket_path=dead_sock, real_home=real_home_p)
    q1 = gfile.query_info("metadata::emblems", Gio.FileQueryInfoFlags.NONE, None)
    e1 = list(q1.get_attribute_stringv("metadata::emblems") or [])
    assert "emblem-favorite" in e1, f"Offline apply_gio_emblems wiped user emblem: {e1!r}"

    # 2. clear_gio_emblems must remove emblem-openboxsync-* while keeping user's emblem-favorite!
    mod.clear_gio_emblems([test_file], real_home=real_home_p)
    q2 = gfile.query_info("metadata::emblems", Gio.FileQueryInfoFlags.NONE, None)
    e2 = list(q2.get_attribute_stringv("metadata::emblems") or [])
    assert "emblem-favorite" in e2, f"clear_gio_emblems wiped user emblem: {e2!r}"
    assert "emblem-openboxsync-syncing" not in e2, f"clear_gio_emblems left stale OpenBoxSync emblem: {e2!r}"
"#;
    let emblem_file = sync_dir.join("notes.txt");
    fs::write(&emblem_file, b"hello").unwrap();
    let py_ext_out = Command::new("python3")
        .arg("-c")
        .arg(py_ext_test)
        .arg(&py_ext_path)
        .arg(paths.socket_path())
        .arg(&real_home_dir)
        .arg(&emblem_file)
        .output()
        .unwrap();
    assert!(
        py_ext_out.status.success(),
        "Python extension cancel_update & GIO emblem preservation test failed:\n{}",
        String::from_utf8_lossy(&py_ext_out.stderr)
    );

    // 5b. Real KDE Frameworks 6 `KFileItemActions::addActionsTo(&menu)` verification (when KF6
    //     KIOWidgets headers + g++ are installed on the Linux host): proves Dolphin actually
    //     populates the top-level `OpenBoxSync` submenu and all 6 actions on both files and folders!
    if std::path::Path::new("/usr/include/KF6/KIOWidgets/KFileItemActions").is_file() {
        let probe_cpp = tmp.path().join("kf6_menu_probe.cpp");
        let probe_bin = tmp.path().join("kf6_menu_probe");
        fs::write(
            &probe_cpp,
            r#"
#include <QApplication>
#include <QMenu>
#include <QUrl>
#include <KFileItem>
#include <KFileItemListProperties>
#include <KFileItemActions>
#include <iostream>

static void dumpMenu(QMenu *m, int depth = 0) {
    for (QAction *a : m->actions()) {
        if (a->isSeparator()) continue;
        std::cout << std::string(depth * 2, ' ') << a->text().toStdString() << "\n";
        if (a->menu()) dumpMenu(a->menu(), depth + 1);
    }
}

int main(int argc, char **argv) {
    qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);
    KFileItemList list;
    for (int i = 1; i < argc; ++i) {
        list.append(KFileItem(QUrl::fromLocalFile(QString::fromUtf8(argv[i]))));
    }
    KFileItemListProperties props(list);
    KFileItemActions actions;
    actions.setItemListProperties(props);
    QMenu menu;
    actions.addActionsTo(&menu);
    dumpMenu(&menu);
    return 0;
}
"#,
        )
        .unwrap();

        let compile_script = format!(
            "g++ -std=c++17 '{}' -o '{}' $(pkg-config --cflags --libs Qt6Widgets) \
             -I/usr/include/KF6/KIOWidgets -I/usr/include/KF6/KIOCore -I/usr/include/KF6/KIO \
             -I/usr/include/KF6/KConfig -I/usr/include/KF6/KConfigCore -I/usr/include/KF6/KCoreAddons -I/usr/include/KF6/KService \
             -lKF6KIOWidgets -lKF6KIOCore -lKF6CoreAddons -lKF6ConfigCore -lKF6Service",
            probe_cpp.display(),
            probe_bin.display()
        );
        if Command::new("sh")
            .args(["-c", &compile_script])
            .status()
            .is_ok_and(|s| s.success())
        {
            for target_p in [&emblem_file, &sync_dir] {
                let kf6_out = Command::new(&probe_bin)
                    .env("XDG_DATA_HOME", real_home_dir.join(".local/share"))
                    .env("XDG_CONFIG_HOME", real_home_dir.join(".config"))
                    .arg(target_p)
                    .output()
                    .unwrap();
                assert!(kf6_out.status.success());
                let menu_txt = String::from_utf8_lossy(&kf6_out.stdout);
                for required_label in [
                    "OpenBoxSync",
                    "Copy Box Link",
                    "Open on Box Website",
                    "Keep on This PC (Offline)",
                    "Keep Online-Only (0 B Here)",
                    "Unsync from This PC (Keep on Box)",
                    "Show Unsynced Box Folders Here...",
                    "Refresh from Box",
                    "Open OpenBoxSync Folders && Cache...",
                ] {
                    assert!(
                        menu_txt.contains(required_label),
                        "KF6 Dolphin KFileItemActions missing '{required_label}' for {}:\n{menu_txt}",
                        target_p.display()
                    );
                }
            }
        }
    }

    // 6. Clean `badges uninstall` removes all managed files cleanly.
    let un_report = uninstall_file_manager_badges(None, &paths, &real_home, false).unwrap();
    assert!(un_report.removed_files.len() >= 10);
    assert!(!kde_menu_path.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn test_self_updater_smoke_check_gate_symlink_preservation_rollback_and_upgrade_notice() {
    use std::os::unix::fs::PermissionsExt;

    let arch = TargetArch::current().unwrap();
    let asset_name = arch.expected_asset_name();
    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();

    let paths = AppPaths::from_root(tmp.path().join("updater.home"));
    let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
    fs::create_dir_all(real_home.path()).unwrap();

    // Create a real working executable v0.5.0 script/binary and a symlink `~/bin/openboxsync` pointing to it.
    let apps_dir = tmp.path().join("Applications");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&apps_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    let real_appimage = apps_dir.join(asset_name);
    let daemon_bin = PathBuf::from(env!("CARGO_BIN_EXE_openboxsync"));
    fs::copy(&daemon_bin, &real_appimage).unwrap();
    fs::set_permissions(&real_appimage, fs::Permissions::from_mode(0o755)).unwrap();
    let orig_len = fs::metadata(&real_appimage).unwrap().len();

    let symlink_path = bin_dir.join("openboxsync.AppImage");
    std::os::unix::fs::symlink(&real_appimage, &symlink_path).unwrap();
    assert_eq!(
        resolve_installed_appimage_path(Some(&symlink_path)).unwrap(),
        fs::canonicalize(&real_appimage).unwrap()
    );

    // Read-only `/opt`-style install directory hides `can_self_update_in_place`.
    let ro_dir = tmp.path().join("opt-readonly");
    fs::create_dir_all(&ro_dir).unwrap();
    let ro_app = ro_dir.join(asset_name);
    fs::write(&ro_app, b"readonly").unwrap();
    fs::set_permissions(&ro_app, fs::Permissions::from_mode(0o555)).unwrap();
    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();
    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("m-self-upd").unwrap();
    let ro_dto = load_cached_update_status(&store, "0.5.0", Some(&ro_app));
    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&ro_app, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        !ro_dto.can_self_update_in_place,
        "read-only install directory must report can_self_update_in_place == false"
    );

    // Case 1: Candidate binary with valid ELF64 header + valid SHA-256 that FAILS `--smoke-check`
    // (corrupt truncated ELF payload) MUST be rejected before swap, leaving `real_appimage` untouched!
    let mut broken_elf = vec![0u8; 128];
    broken_elf[0..4].copy_from_slice(b"\x7fELF");
    broken_elf[4] = 2;
    broken_elf[5] = 1;
    broken_elf[6] = 1;
    broken_elf[8..11].copy_from_slice(b"AI\x02");
    broken_elf[16..18].copy_from_slice(&2u16.to_le_bytes());
    broken_elf[18..20].copy_from_slice(&arch.elf_e_machine().to_le_bytes());
    let broken_sha = sha256_hex(&broken_elf);

    let base_uri = server.uri();
    Mock::given(method("GET"))
        .and(path("/releases/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "tag_name": "v0.6.0",
            "html_url": format!("{base_uri}/tag/v0.6.0"),
            "body": "Upgrade test",
            "draft": false,
            "prerelease": false,
            "assets": [
                {
                    "name": asset_name,
                    "browser_download_url": format!("{base_uri}/dl/{asset_name}"),
                    "size": broken_elf.len(),
                    "digest": format!("sha256:{broken_sha}")
                }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/dl/{asset_name}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(broken_elf))
        .mount(&server)
        .await;

    let upd_cfg = UpdaterConfig {
        release_api_url: format!("{base_uri}/releases/latest"),
        check_interval: Duration::from_secs(3600),
        request_timeout: Duration::from_secs(10),
        download_timeout: Duration::from_secs(10),
        arch: Some(arch),
        require_appimage_magic: false,
        run_smoke_check_before_swap: true,
    };

    let mut cfg = DaemonConfig::new(
        paths.clone(),
        make_test_env(paths.clone(), real_home.clone(), "m-self-upd"),
    );
    cfg.enable_tray = false;
    cfg.enable_notifications = false;
    cfg.current_version_override = Some("0.5.0".to_string());
    cfg.appimage_path_override = Some(symlink_path.clone());
    cfg.spawn_relaunch_after_shutdown = false;
    cfg.updater_config = upd_cfg.clone();
    drop(store);

    let daemon = start_daemon(cfg).await.unwrap();
    let sock = daemon.socket_path.clone();

    let bad_resp = IpcClient::send(
        &sock,
        &IpcRequest::ApplySelfUpdate {
            relaunch_ui: false,
            appimage_path: None,
        },
    )
    .await
    .unwrap();
    match bad_resp {
        IpcResponse::Error { code, message } => {
            assert_eq!(code, "update_failed");
            assert!(
                message.contains("smoke-check"),
                "expected smoke-check failure message, got: {message}"
            );
        }
        other => panic!("corrupt ELF failing --smoke-check must be rejected, got {other:?}"),
    }
    assert_eq!(fs::metadata(&real_appimage).unwrap().len(), orig_len);
    assert!(
        fs::symlink_metadata(&symlink_path)
            .unwrap()
            .file_type()
            .is_symlink(),
        "symlink must remain intact"
    );

    // Case 2: Serve a real working `openboxsync` binary (passes `--smoke-check`!), swap via symlink,
    // verify `.prev` backup + symlink preservation + `META_PENDING_UPGRADE_COMPLETE_NOTICE` notification
    // & `.prev`/`.new` sweep when the upgraded daemon boots!
    server.reset().await;
    let valid_new_bytes = fs::read(&daemon_bin).unwrap();
    let valid_new_sha = sha256_hex(&valid_new_bytes);
    Mock::given(method("GET"))
        .and(path("/releases/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "tag_name": "v0.6.0",
            "html_url": format!("{base_uri}/tag/v0.6.0"),
            "body": "Verified binary",
            "draft": false,
            "prerelease": false,
            "assets": [
                {
                    "name": asset_name,
                    "browser_download_url": format!("{base_uri}/dl/{asset_name}"),
                    "size": valid_new_bytes.len(),
                    "digest": format!("sha256:{valid_new_sha}")
                }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/dl/{asset_name}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(valid_new_bytes))
        .mount(&server)
        .await;

    // Simulate an already-open `openboxsync-ui` window holding `<state_root>/ui-instance.lock`
    // while a CLI/background update runs with `relaunch_ui: false`: the daemon must detect the
    // live UI lock, write `quit_for_upgrade: true` to `ui-activate.json`, and persist/schedule UI relaunch!
    let ui_lock_path = paths
        .root()
        .join(openboxsync_core::ipc::UI_INSTANCE_LOCK_FILENAME);
    let held_ui_lock =
        openboxsync_core::platform::AdvisoryFileLock::try_acquire_exclusive(&ui_lock_path)
            .unwrap()
            .expect("must acquire simulated ui-instance.lock");
    assert!(openboxsync_core::ipc::is_ui_instance_running(paths.root()));

    let ok_resp = IpcClient::send(
        &sock,
        &IpcRequest::ApplySelfUpdate {
            relaunch_ui: false,
            appimage_path: None,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        ok_resp,
        IpcResponse::Ok(IpcPayload::SelfUpdateApplied { .. })
    ));
    assert_eq!(
        daemon.pending_self_update_relaunch(),
        Some((real_appimage.clone(), true)),
        "ApplySelfUpdate(relaunch_ui: false) must promote relaunch_ui to true when ui-instance.lock is held"
    );
    let activate_bytes = fs::read(
        paths
            .root()
            .join(openboxsync_core::ipc::UI_ACTIVATE_FILENAME),
    )
    .unwrap();
    let activate_sig: openboxsync_core::ipc::UiActivationSignal =
        serde_json::from_slice(&activate_bytes).unwrap();
    assert!(
        activate_sig.quit_for_upgrade,
        "ApplySelfUpdate must signal any open old UI window to close for upgrade"
    );
    drop(held_ui_lock);
    assert!(!openboxsync_core::ipc::is_ui_instance_running(paths.root()));
    daemon.wait().await;

    assert!(
        fs::symlink_metadata(&symlink_path)
            .unwrap()
            .file_type()
            .is_symlink(),
        "atomic swap through symlinked --appimage-path must preserve the symlink!"
    );
    let prev_path = sibling_prev_appimage_path(&real_appimage);
    assert!(
        prev_path.is_file(),
        ".prev rollback backup must exist until upgraded daemon completes startup"
    );

    // Also plant an orphan `.new.99999999.1` file to prove startup sweeps dead staging files + `.prev`.
    let orphan_new = apps_dir.join(format!(".{asset_name}.new.99999999.1"));
    fs::write(&orphan_new, b"stale").unwrap();

    let rec_notifier = RecordingNotifier::default();
    let mut booted_cfg = DaemonConfig::new(
        paths.clone(),
        make_test_env(paths.clone(), real_home, "m-self-upd"),
    );
    booted_cfg.enable_tray = false;
    booted_cfg.current_version_override = Some("0.6.0".to_string());
    booted_cfg.appimage_path_override = Some(real_appimage.clone());
    booted_cfg.notifier_override = Some(Arc::new(rec_notifier.clone()));
    let booted = start_daemon(booted_cfg).await.unwrap();

    assert!(
        !prev_path.exists(),
        "healthy upgraded daemon startup must clean up .prev backup automatically"
    );
    assert!(
        !orphan_new.exists(),
        "healthy upgraded daemon startup must sweep orphan .new.<dead_pid> files"
    );
    let notices = rec_notifier.snapshot();
    assert!(
        notices
            .iter()
            .any(|(t, b, _)| t.contains("Upgraded to v0.6.0") && b.contains("preserved")),
        "upgraded daemon must emit 'OpenBoxSync Upgraded to v0.6.0' notification, got: {notices:?}"
    );
    let check_store = StateStore::open_in_app_paths(&paths).unwrap();
    assert!(check_store
        .get_meta(META_PENDING_UPGRADE_COMPLETE_NOTICE)
        .unwrap()
        .is_none());
    drop(check_store);

    booted.shutdown();
    booted.wait().await;

    // Verify `rollback_from_prev_appimage` restores `.prev` cleanly if pre-handoff launch fails.
    fs::write(&prev_path, b"working-v0.5.0").unwrap();
    fs::write(&real_appimage, b"broken-post-swap").unwrap();
    assert!(rollback_from_prev_appimage(&real_appimage).unwrap());
    assert_eq!(fs::read(&real_appimage).unwrap(), b"working-v0.5.0");
    assert!(!prev_path.exists());
    sweep_stale_appimage_update_artifacts(&real_appimage);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_non_kde_file_managers_nemo_actions_live_monitor_and_startup_badge_healing() {
    use openboxsync_core::badges::{
        install_file_manager_badges_with_caps, render_nemo_action_files,
        uninstall_file_manager_badges, BadgesInstallOptions, BadgesRuntimeConfig,
        HostFileManagerCapabilities, NEMO_NATIVE_ACTION_FILENAMES,
    };
    use openboxsync_core::startup::{real_seam_tests_required, StartupValidator};

    let tmp = TempDir::new().unwrap();
    let real_home_dir = tmp.path().join("real-home");
    let state_home = tmp.path().join("state $50% #obs");
    let tricky_bin = tmp.path().join("Apps $100% #1").join("openboxsync");
    fs::create_dir_all(tricky_bin.parent().unwrap()).unwrap();
    fs::write(&tricky_bin, b"#!/bin/sh\n").unwrap();
    fs::create_dir_all(&real_home_dir).unwrap();

    let paths = AppPaths::from_root(&state_home);
    paths.ensure_dirs().unwrap();
    let real_home = RealUserHome::from_path(&real_home_dir);

    // 1. Verify all 8 native Cinnamon `.nemo_action` files parse cleanly under real `GLib.KeyFile`
    //    and `GLib.shell_parse_argv`, and that the Python extension supports 7-item background
    //    menus, Nemo `.nemo_action` deduplication, and live `Gio.FileMonitor` epoch refreshes.
    let rendered_nemo = render_nemo_action_files(&tricky_bin, &paths, &real_home);
    assert_eq!(rendered_nemo.len(), NEMO_NATIVE_ACTION_FILENAMES.len());
    let nemo_dir = tmp.path().join("nemo-actions");
    fs::create_dir_all(&nemo_dir).unwrap();
    for (filename, content) in &rendered_nemo {
        fs::write(nemo_dir.join(filename), content).unwrap();
    }

    let gi_check = Command::new("python3")
        .args([
            "-c",
            "import gi; gi.require_version('GLib', '2.0'); gi.require_version('Gio', '2.0'); from gi.repository import GLib, Gio",
        ])
        .status();
    let has_gi = gi_check.is_ok_and(|s| s.success());
    if !has_gi {
        assert!(
            !real_seam_tests_required(),
            "OPENBOXSYNC_REQUIRE_REAL_SEAM_TESTS=1 requires python3-gi (GLib/Gio) on Linux"
        );
    } else {
        let store_tmp = StateStore::open_in_app_paths(&paths).unwrap();
        let all_caps = HostFileManagerCapabilities::all_detected_and_ready();
        install_file_manager_badges_with_caps(
            Some(&store_tmp),
            &paths,
            &real_home,
            &tricky_bin,
            &BadgesInstallOptions {
                refresh_desktop_caches: false,
                dolphin_plugin_so_override: None,
                install_all_targets: true,
            },
            &all_caps,
        )
        .unwrap();
        let nemo_py =
            real_home_dir.join(".local/share/nemo-python/extensions/openboxsync_badges.py");
        assert!(nemo_py.is_file());

        let sync_dir = tmp.path().join("Box Root");
        let nested_dir = sync_dir.join("Nested");
        let test_file = nested_dir.join("-adv $file 50% #1.txt");
        fs::create_dir_all(&nested_dir).unwrap();
        fs::write(&test_file, b"payload").unwrap();

        let py_script = r#"
import importlib.util, json, os, re, sys, types, urllib.parse
import gi
gi.require_version("GLib", "2.0")
gi.require_version("Gio", "2.0")
from gi.repository import GLib, Gio, GObject

nemo_dir, nemo_py, real_home_p, expected_bin, expected_home, sync_dir, test_file = sys.argv[1:8]

# A. Validate all 8 `.nemo_action` files via real GLib.KeyFile + GLib.shell_parse_argv
action_files = sorted(f for f in os.listdir(nemo_dir) if f.endswith(".nemo_action"))
assert len(action_files) == 8, f"expected 8 nemo actions, got {action_files}"
for fname in action_files:
    kf = GLib.KeyFile.new()
    assert kf.load_from_file(os.path.join(nemo_dir, fname), GLib.KeyFileFlags.NONE)
    assert kf.get_boolean("Nemo Action", "Active") is True
    assert kf.get_string("Nemo Action", "Quote") == "double"
    assert kf.get_boolean("Nemo Action", "EscapeSpaces") is False
    raw_exec = kf.get_string("Nemo Action", "Exec")
    assert expected_bin.replace("%", "%%") in raw_exec and expected_home.replace("%", "%%") in raw_exec, (
        f"literal % in paths must be escaped as %% in {fname}: {raw_exec!r}"
    )
    quoted_file = '"' + test_file.replace('"', '\\"') + '"'
    expanded = re.sub(
        r"%%|%F",
        lambda m: "%" if m.group(0) == "%%" else quoted_file,
        raw_exec,
    )
    ok, argv = GLib.shell_parse_argv(expanded)
    assert ok and argv[0] == "/bin/sh" and argv[1] == "-c" and argv[3] == "sh" and argv[4] == test_file, (
        f"unexpected parsed argv for {fname}: {argv!r}"
    )
    assert expected_bin in argv[2] and expected_home in argv[2], f"missing bin/home in {fname}: {argv[2]!r}"

# B. Exercise Python extension for Nemo: 7-item background menu, native `.nemo_action`
#    deduplication, and live Gio.FileMonitor badge_epoch refresh on GLib.MainLoop!
fake_nemo = types.ModuleType("gi.repository.Nemo")
class _InfoProvider: pass
class _MenuProvider: pass
class _Menu:
    def __init__(self): self.items = []
    def append_item(self, item): self.items.append(item)
class _MenuItem:
    def __init__(self, name="", label="", tip="", icon=""):
        self.name = name; self.label = label; self.tip = tip; self.icon = icon; self.submenu = None
    def set_submenu(self, sub): self.submenu = sub
    def connect(self, *_a): pass
class _OpRes:
    COMPLETE = 0
    IN_PROGRESS = 1
fake_nemo.InfoProvider = _InfoProvider
fake_nemo.MenuProvider = _MenuProvider
fake_nemo.Menu = _Menu
fake_nemo.MenuItem = _MenuItem
fake_nemo.OperationResult = _OpRes
fake_nemo.info_provider_update_complete_invoke = lambda *a: None
sys.modules["gi.repository.Nemo"] = fake_nemo
setattr(gi.repository, "Nemo", fake_nemo)

spec = importlib.util.spec_from_file_location("obs_nemo_ext", nemo_py)
mod = importlib.util.module_from_spec(spec)
# Point real home resolution at the isolated temp real_home_p BEFORE module starts its FileMonitor!
mod.resolve_real_user_home = lambda override_home=None: override_home or real_home_p
spec.loader.exec_module(mod)
# Re-bind monitor to isolated real_home_p
mod.resolve_real_user_home = lambda override_home=None: override_home or real_home_p
mod._BADGES_CFG_MONITOR = None
mod._start_badges_config_monitor()

class _FakeFileInfo:
    def __init__(self, path):
        self._path = path
        self.invalidated = 0
        self.emblems = []
    def get_uri(self):
        return "file://" + urllib.parse.quote(self._path)
    def is_directory(self):
        return os.path.isdir(self._path)
    def add_emblem(self, e):
        self.emblems.append(e)
    def invalidate_extension_info(self):
        self.invalidated += 1

ext = mod.OpenBoxSyncExtension()
mod._CACHE.put_many({
    test_file: {"path": test_file, "status": "offline", "sync_root_id": 1, "sync_mode": "active_two_way", "is_dir": False},
    sync_dir: {"path": sync_dir, "status": "offline", "sync_root_id": 1, "sync_mode": "active_two_way", "is_dir": True},
})
fi_file = _FakeFileInfo(test_file)
fi_dir = _FakeFileInfo(sync_dir)
ext.update_file_info_full(ext, object(), object(), fi_file)
assert fi_file.emblems == ["emblem-openboxsync-offline"]

bg_top = ext.get_background_items(None, fi_dir)
assert len(bg_top) == 1
bg_labels = [it.label for it in bg_top[0].submenu.items]
assert len(bg_labels) == 7, f"expected 7 background items, got {bg_labels}"
assert "Keep on This PC (Offline)" in bg_labels and "Keep Online-Only (0 B Here)" in bg_labels

# Nemo native `.nemo_action` deduplication
nemo_actions_user = os.path.join(real_home_p, ".local", "share", "nemo", "actions")
os.makedirs(nemo_actions_user, exist_ok=True)
marker = os.path.join(nemo_actions_user, "openboxsync-01-copy-link.nemo_action")
with open(marker, "w", encoding="utf-8") as fh:
    fh.write("[Nemo Action]\nActive=true\n")
assert ext.get_file_items(None, [fi_file]) == []
assert ext.get_background_items(None, fi_dir) == []
os.remove(marker)
assert len(ext.get_file_items(None, [fi_file])) == 1

# Live Gio.FileMonitor badge_epoch invalidation on real GLib.MainLoop
cfg_file = os.path.join(real_home_p, ".config", "openboxsync", "badges.json")
with open(cfg_file, "r", encoding="utf-8") as fh:
    cfg_data = json.load(fh)
loop = GLib.MainLoop()
def bump():
    cfg_data["badge_epoch"] = int(cfg_data.get("badge_epoch", 1)) + 1
    tmp_p = cfg_file + ".tmp"
    with open(tmp_p, "w", encoding="utf-8") as fh:
        json.dump(cfg_data, fh)
    os.replace(tmp_p, cfg_file)
    return False
GLib.timeout_add(120, bump)
GLib.timeout_add(900, lambda: (loop.quit(), False)[1])
loop.run()
assert fi_file.invalidated >= 1, f"expected Gio.FileMonitor to invalidate fi_file on epoch bump, got {fi_file.invalidated}"
"#;

        let py_out = Command::new("python3")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .arg("-c")
            .arg(py_script)
            .arg(&nemo_dir)
            .arg(&nemo_py)
            .arg(&real_home_dir)
            .arg(&tricky_bin)
            .arg(paths.root())
            .arg(&sync_dir)
            .arg(&test_file)
            .output()
            .unwrap();
        assert!(
            py_out.status.success(),
            "non-KDE Nemo action & live monitor test failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&py_out.stdout),
            String::from_utf8_lossy(&py_out.stderr)
        );
        uninstall_file_manager_badges(Some(&store_tmp), &paths, &real_home, false).unwrap();
    }

    // 2. Verify StartupValidator sets `badges_healed = true` when a new file manager or binding
    //    changes the host capability signature (daemon startup self-healing).
    let store = StateStore::open_in_app_paths(&paths).unwrap();
    store.set_initialized(true).unwrap();
    store.set_machine_id("m-badge-heal").unwrap();
    let initial_caps = HostFileManagerCapabilities {
        thunar_installed: true,
        python3_available: true,
        gio_available: true,
        ..HostFileManagerCapabilities::default()
    };
    install_file_manager_badges_with_caps(
        Some(&store),
        &paths,
        &real_home,
        &tricky_bin,
        &BadgesInstallOptions::default(),
        &initial_caps,
    )
    .unwrap();
    // Simulate a stale capability signature (e.g., before a new file manager was installed).
    let cfg_path = real_home_dir.join(".config/openboxsync/badges.json");
    let mut cfg_val: BadgesRuntimeConfig =
        serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    cfg_val.detected_signature = "d:0|n:0:0|m:0:0|c:0:0|t:0:0".to_string();
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg_val).unwrap()).unwrap();

    let mut env = make_test_env(paths.clone(), real_home.clone(), "m-badge-heal");
    env.current_exec = Some(tricky_bin.clone());
    let report = StartupValidator::validate(&store, &env, None, None)
        .await
        .unwrap();
    assert!(
        report.badges_healed,
        "StartupValidator must report badges_healed = true when detected_signature changes"
    );

    uninstall_file_manager_badges(Some(&store), &paths, &real_home, false).unwrap();
    assert!(
        fs::read_dir(&real_home_dir).unwrap().next().is_none(),
        "badges uninstall must leave zero leftovers in real_home"
    );
}
