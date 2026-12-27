//! KDE Plasma 6 Dolphin integration (`KOverlayIconPlugin` `.so`, KDE Service Menu, `QT_PLUGIN_PATH`).

use super::build_desktop_cli_prefix;
#[cfg(not(windows))]
use super::icons::{
    ICON_APP, ICON_COPY_LINK, ICON_KEEP_OFFLINE, ICON_ONLINE_ONLY, ICON_OPEN_WEB, ICON_REFRESH,
    ICON_UNSYNC,
};
use crate::desktop_args::escape_desktop_keyfile_string;
#[cfg(not(windows))]
use crate::paths::sanitize_host_command_env;
use crate::paths::{AppPaths, RealUserHome};
use std::env;
#[cfg(not(windows))]
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(not(windows))]
use std::process::Stdio;

/// Embedded CMake & C++17 source files for optional host compilation of `openboxsync-dolphin-badges.so`.
pub const EMBEDDED_DOLPHIN_CMAKE: &str =
    include_str!("../../../../integrations/dolphin-badges/CMakeLists.txt");
pub const EMBEDDED_DOLPHIN_H: &str =
    include_str!("../../../../integrations/dolphin-badges/openboxsync_dolphin_badges.h");
pub const EMBEDDED_DOLPHIN_CPP: &str =
    include_str!("../../../../integrations/dolphin-badges/openboxsync_dolphin_badges.cpp");
pub const EMBEDDED_DOLPHIN_JSON: &str =
    include_str!("../../../../integrations/dolphin-badges/openboxsync_dolphin_badges.json");

pub const DOLPHIN_PLUGIN_SO_FILENAME: &str = "openboxsync-dolphin-badges.so";

#[cfg(not(windows))]
pub(crate) fn kde_service_menu_path(real_home: &RealUserHome) -> PathBuf {
    real_home
        .path()
        .join(".local/share/kio/servicemenus/openboxsync.desktop")
}

#[cfg(not(windows))]
pub(crate) fn dolphin_plugin_target_path(real_home: &RealUserHome) -> PathBuf {
    real_home
        .path()
        .join(".local/lib/qt6/plugins/kf6/overlayicon")
        .join(DOLPHIN_PLUGIN_SO_FILENAME)
}

#[cfg(not(windows))]
pub(crate) fn plasma_env_script_path(real_home: &RealUserHome) -> PathBuf {
    real_home
        .path()
        .join(".config/plasma-workspace/env/openboxsync-badges.sh")
}

#[cfg(not(windows))]
pub(crate) fn systemd_env_conf_path(real_home: &RealUserHome) -> PathBuf {
    real_home
        .path()
        .join(".config/environment.d/90-openboxsync-badges.conf")
}

/// Discovers a prebuilt `openboxsync-dolphin-badges.so` bundled inside `$APPDIR` or beside `current_exec`.
pub fn discover_dolphin_plugin_so(current_exec: Option<&Path>) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(appdir) = env::var_os("APPDIR").filter(|v| !v.is_empty()) {
        let base = PathBuf::from(appdir);
        candidates.push(
            base.join("usr/lib/openboxsync/kf6/overlayicon")
                .join(DOLPHIN_PLUGIN_SO_FILENAME),
        );
        candidates.push(
            base.join("usr/lib/qt6/plugins/kf6/overlayicon")
                .join(DOLPHIN_PLUGIN_SO_FILENAME),
        );
    }
    if let Some(exe) = current_exec {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("kf6/overlayicon").join(DOLPHIN_PLUGIN_SO_FILENAME));
            candidates.push(
                dir.join("../lib/openboxsync/kf6/overlayicon")
                    .join(DOLPHIN_PLUGIN_SO_FILENAME),
            );
            candidates.push(dir.join(DOLPHIN_PLUGIN_SO_FILENAME));
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}

pub fn render_kde_service_menu(
    exec_path: &Path,
    app_paths: &AppPaths,
    real_home: &RealUserHome,
    icon_path: Option<&Path>,
) -> String {
    let cli = build_desktop_cli_prefix(exec_path, app_paths, real_home);
    #[cfg(not(windows))]
    let fallback_icon = ICON_APP;
    #[cfg(windows)]
    let fallback_icon = "openboxsync";
    let icon_val = icon_path
        .map(|p| escape_desktop_keyfile_string(&p.to_string_lossy()))
        .unwrap_or_else(|| fallback_icon.to_string());
    #[cfg(not(windows))]
    let (copy_icon, web_icon, offline_icon, online_icon, unsync_icon, refresh_icon) = (
        ICON_COPY_LINK,
        ICON_OPEN_WEB,
        ICON_KEEP_OFFLINE,
        ICON_ONLINE_ONLY,
        ICON_UNSYNC,
        ICON_REFRESH,
    );
    #[cfg(windows)]
    let (copy_icon, web_icon, offline_icon, online_icon, unsync_icon, refresh_icon) = (
        "insert-link",
        "go-jump",
        "emblem-openboxsync-offline",
        "emblem-openboxsync-online-only",
        "list-remove",
        "emblem-openboxsync-syncing",
    );
    // NOTE: In KDE Frameworks 6 `KFileItemActions`, `KConfigGroup::readEntry("X-KDE-Protocols", QStringList())`
    // uses KConfig's comma list separator (NOT XDG `;`), so a trailing semicolon (`file;`) parses literally
    // as protocol `"file;"` (`"file;" != "file"`) and silently hides the entire service menu in Dolphin!
    // `X-KDE-Priority=TopLevel` places `OpenBoxSync >` directly on Dolphin's main right-click menu.
    format!(
        "[Desktop Entry]\n\
         Type=Service\n\
         MimeType=application/octet-stream;all/allfiles;inode/directory;\n\
         ServiceTypes=KonqPopupMenu/Plugin\n\
         X-KDE-ServiceTypes=KonqPopupMenu/Plugin\n\
         X-KDE-Protocols=file\n\
         X-KDE-Priority=TopLevel\n\
         X-KDE-Submenu=OpenBoxSync\n\
         Icon={icon_val}\n\
         Actions=CopyBoxLink;OpenOnBoxWeb;KeepOffline;MakeOnlineOnly;UnsyncFromPc;ShowUnsyncedHere;RefreshFromBox;OpenFoldersUi;\n\
         \n\
         [Desktop Action CopyBoxLink]\n\
         Name=Copy Box Link\n\
         Icon={copy_icon}\n\
         Exec={cli} share-link --notify -- %F\n\
         \n\
         [Desktop Action OpenOnBoxWeb]\n\
         Name=Open on Box Website\n\
         Icon={web_icon}\n\
         Exec={cli} open-web --notify -- %F\n\
         \n\
         [Desktop Action KeepOffline]\n\
         Name=Keep on This PC (Offline)\n\
         Icon={offline_icon}\n\
         Exec={cli} pin --notify -- %F\n\
         \n\
         [Desktop Action MakeOnlineOnly]\n\
         Name=Keep Online-Only (0 B Here)\n\
         Icon={online_icon}\n\
         Exec={cli} unpin --notify -- %F\n\
         \n\
         [Desktop Action UnsyncFromPc]\n\
         Name=Unsync from This PC (Keep on Box)\n\
         Icon={unsync_icon}\n\
         Exec={cli} unsync --notify -- %F\n\
         \n\
         [Desktop Action ShowUnsyncedHere]\n\
         Name=Show Unsynced Box Folders Here...\n\
         Icon={icon_val}\n\
         Exec={cli} --ui --cloud-here -- %f\n\
         \n\
         [Desktop Action RefreshFromBox]\n\
         Name=Refresh from Box\n\
         Icon={refresh_icon}\n\
         Exec={cli} refresh --notify -- %F\n\
         \n\
         [Desktop Action OpenFoldersUi]\n\
         Name=Open OpenBoxSync Folders & Cache...\n\
         Icon={icon_val}\n\
         Exec={cli} --ui --folders -- %f\n"
    )
}

#[cfg(not(windows))]
pub(crate) fn render_plasma_env_script() -> &'static str {
    "# Managed by OpenBoxSync (`openboxsync badges install`). Removed cleanly by `openboxsync badges uninstall`.\n\
     case \":${QT_PLUGIN_PATH:-}:\" in\n\
       *\":$HOME/.local/lib/qt6/plugins:\"*) ;;\n\
       *) export QT_PLUGIN_PATH=\"${QT_PLUGIN_PATH:+$QT_PLUGIN_PATH:}$HOME/.local/lib/qt6/plugins\" ;;\n\
     esac\n"
}

#[cfg(not(windows))]
pub(crate) fn render_systemd_env_conf() -> &'static str {
    "# Managed by OpenBoxSync (`openboxsync badges install`).\n\
     QT_PLUGIN_PATH=${QT_PLUGIN_PATH:+${QT_PLUGIN_PATH}:}${HOME}/.local/lib/qt6/plugins\n"
}

#[cfg(any(not(windows), test))]
pub(crate) fn prepend_qt_plugin_dir(existing: Option<&str>, plugin_dir: &Path) -> String {
    let target = plugin_dir.to_string_lossy();
    let mut parts = vec![target.clone().into_owned()];
    if let Some(raw) = existing {
        for seg in raw.split(':').map(str::trim).filter(|s| !s.is_empty()) {
            if seg != target.as_ref() && !parts.iter().any(|p| p == seg) {
                parts.push(seg.to_string());
            }
        }
    }
    parts.join(":")
}

#[cfg(any(not(windows), test))]
pub(crate) fn remove_qt_plugin_dir(existing: Option<&str>, plugin_dir: &Path) -> Option<String> {
    let target = plugin_dir.to_string_lossy();
    let mut parts = Vec::new();
    if let Some(raw) = existing {
        for seg in raw.split(':').map(str::trim).filter(|s| !s.is_empty()) {
            if seg != target.as_ref() && !parts.iter().any(|p| p == seg) {
                parts.push(seg.to_string());
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(":"))
    }
}

#[cfg(not(windows))]
fn read_systemd_user_qt_plugin_path(real_home: &RealUserHome, state_root: &Path) -> Option<String> {
    let mut cmd = std::process::Command::new("systemctl");
    cmd.args(["--user", "show-environment"])
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    sanitize_host_command_env(&mut cmd, real_home, Some(state_root));
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some(val) = line.strip_prefix("QT_PLUGIN_PATH=") {
            return Some(val.trim().to_string());
        }
    }
    None
}

#[cfg(not(windows))]
fn clean_host_qt_plugin_path_env(real_home: &RealUserHome, state_root: &Path) -> Option<String> {
    let raw = read_systemd_user_qt_plugin_path(real_home, state_root)?;
    let appdir = env::var_os("APPDIR").map(PathBuf::from);
    let clean: Vec<&str> = raw
        .split(':')
        .map(str::trim)
        .filter(|seg| {
            !seg.is_empty()
                && !seg.contains("/.mount_")
                && !seg.contains(".AppImage.home")
                && !Path::new(seg).starts_with(state_root)
                && !appdir
                    .as_deref()
                    .is_some_and(|ad| !ad.as_os_str().is_empty() && Path::new(seg).starts_with(ad))
        })
        .collect();
    if clean.is_empty() {
        None
    } else {
        Some(clean.join(":"))
    }
}

#[cfg(not(windows))]
pub(crate) fn sync_session_qt_plugin_path(
    real_home: &RealUserHome,
    state_root: &Path,
    enabled: bool,
) {
    let plugin_dir = real_home.path().join(".local/lib/qt6/plugins");
    let current = clean_host_qt_plugin_path_env(real_home, state_root);

    if enabled {
        let next = prepend_qt_plugin_dir(current.as_deref(), &plugin_dir);
        let kv = format!("QT_PLUGIN_PATH={next}");

        let mut sc = std::process::Command::new("systemctl");
        sc.args(["--user", "set-environment", &kv])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        sanitize_host_command_env(&mut sc, real_home, Some(state_root));
        let _ = sc.status();

        let mut db = std::process::Command::new("dbus-update-activation-environment");
        db.args(["--systemd", &kv])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        sanitize_host_command_env(&mut db, real_home, Some(state_root));
        let _ = db.status();
    } else {
        match remove_qt_plugin_dir(current.as_deref(), &plugin_dir) {
            Some(rem) => {
                let kv = format!("QT_PLUGIN_PATH={rem}");
                let mut sc = std::process::Command::new("systemctl");
                sc.args(["--user", "set-environment", &kv])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                sanitize_host_command_env(&mut sc, real_home, Some(state_root));
                let _ = sc.status();

                let mut db = std::process::Command::new("dbus-update-activation-environment");
                db.args(["--systemd", &kv])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                sanitize_host_command_env(&mut db, real_home, Some(state_root));
                let _ = db.status();
            }
            None => {
                let mut sc = std::process::Command::new("systemctl");
                sc.args(["--user", "unset-environment", "QT_PLUGIN_PATH"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                sanitize_host_command_env(&mut sc, real_home, Some(state_root));
                let _ = sc.status();
            }
        }
    }
}

#[cfg(not(windows))]
pub(crate) fn try_compile_dolphin_plugin_on_host(
    real_home: &RealUserHome,
    state_root: &Path,
) -> Option<Vec<u8>> {
    let kf6_hdr = Path::new("/usr/include/KF6/KIOCore/KOverlayIconPlugin");
    let kf6_hdr_alt = Path::new("/usr/include/KF6/KIOCore/koverlayiconplugin.h");
    if !kf6_hdr.exists() && !kf6_hdr_alt.exists() {
        return None;
    }

    struct TempBuildGuard(PathBuf);
    impl Drop for TempBuildGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let base_tmp = env::temp_dir().join(format!("openboxsync-kf6-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&base_tmp).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&base_tmp, fs::Permissions::from_mode(0o700));
    }
    let _guard = TempBuildGuard(base_tmp.clone());

    let src_dir = base_tmp.join("src");
    let build_dir = base_tmp.join("build");
    fs::create_dir_all(&src_dir).ok()?;

    fs::write(src_dir.join("CMakeLists.txt"), EMBEDDED_DOLPHIN_CMAKE).ok()?;
    fs::write(
        src_dir.join("openboxsync_dolphin_badges.h"),
        EMBEDDED_DOLPHIN_H,
    )
    .ok()?;
    fs::write(
        src_dir.join("openboxsync_dolphin_badges.cpp"),
        EMBEDDED_DOLPHIN_CPP,
    )
    .ok()?;
    fs::write(
        src_dir.join("openboxsync_dolphin_badges.json"),
        EMBEDDED_DOLPHIN_JSON,
    )
    .ok()?;

    let mut cfg_cmd = std::process::Command::new("cmake");
    cfg_cmd
        .arg("-S")
        .arg(&src_dir)
        .arg("-B")
        .arg(&build_dir)
        .arg("-DCMAKE_BUILD_TYPE=Release")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    sanitize_host_command_env(&mut cfg_cmd, real_home, Some(state_root));
    if !cfg_cmd.status().ok()?.success() {
        return None;
    }

    let mut build_cmd = std::process::Command::new("cmake");
    build_cmd
        .arg("--build")
        .arg(&build_dir)
        .arg("--parallel")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    sanitize_host_command_env(&mut build_cmd, real_home, Some(state_root));
    if !build_cmd.status().ok()?.success() {
        return None;
    }

    let built_so = build_dir
        .join("bin/kf6/overlayicon")
        .join(DOLPHIN_PLUGIN_SO_FILENAME);
    fs::read(&built_so).ok()
}
