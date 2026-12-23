use crate::db::{DbError, StateStore};
use crate::ipc::{BadgeIntegrationTargetDto, BadgesStatusDto};
#[cfg(not(windows))]
use crate::paths::sanitize_host_command_env;
use crate::paths::{write_file_atomic_preserve_dir, AppPaths, RealUserHome};
#[cfg(not(windows))]
use crate::startup::ensure_state_icon_svg;
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
#[cfg(not(windows))]
use std::process::Stdio;
use thiserror::Error;

/// Embedded stdlib-only Python extension & GIO emblem helper for Nautilus, Nemo, Caja, and Thunar.
pub const EMBEDDED_PYTHON_BADGES_EXT: &str =
    include_str!("../../../integrations/filemanager-python/openboxsync_badges.py");

/// Embedded CMake & C++17 source files for optional host compilation of `openboxsync-dolphin-badges.so`.
pub const EMBEDDED_DOLPHIN_CMAKE: &str =
    include_str!("../../../integrations/dolphin-badges/CMakeLists.txt");
pub const EMBEDDED_DOLPHIN_H: &str =
    include_str!("../../../integrations/dolphin-badges/openboxsync_dolphin_badges.h");
pub const EMBEDDED_DOLPHIN_CPP: &str =
    include_str!("../../../integrations/dolphin-badges/openboxsync_dolphin_badges.cpp");
pub const EMBEDDED_DOLPHIN_JSON: &str =
    include_str!("../../../integrations/dolphin-badges/openboxsync_dolphin_badges.json");

pub const DOLPHIN_PLUGIN_SO_FILENAME: &str = "openboxsync-dolphin-badges.so";

#[cfg(not(windows))]
const EMBLEM_ONLINE_ONLY_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">
  <circle cx="16" cy="16" r="15" fill="#0f172a" fill-opacity="0.88"/>
  <path d="M11.5 22.5h9.2a4.8 4.8 0 0 0 .6-9.55A6.2 6.2 0 0 0 9.4 11.7a4.6 4.6 0 0 0 2.1 10.8z" fill="#38bdf8"/>
</svg>
"##;

#[cfg(not(windows))]
const EMBLEM_OFFLINE_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">
  <circle cx="16" cy="16" r="15" fill="#15803d"/>
  <path d="M9.6 20.4h9.4a4.2 4.2 0 0 0 .5-8.35 5.6 5.6 0 0 0-10.7-1.15A4.1 4.1 0 0 0 9.6 20.4z" fill="#ffffff" fill-opacity="0.26"/>
  <path d="M10.2 16.8l4.1 4.1 8.4-8.8" fill="none" stroke="#ffffff" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"##;

#[cfg(not(windows))]
const EMBLEM_PARTIAL_OFFLINE_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">
  <circle cx="16" cy="16" r="15" fill="#0f172a" fill-opacity="0.88"/>
  <path d="M9.5 20.5h8.2a4.1 4.1 0 0 0 .5-8.15 5.3 5.3 0 0 0-10.2-1.1A3.9 3.9 0 0 0 9.5 20.5z" fill="#38bdf8"/>
  <circle cx="22.5" cy="21.5" r="6.5" fill="#16a34a"/>
  <path d="M19.7 21.5l1.9 1.9 3.8-4" fill="none" stroke="#ffffff" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"##;

#[cfg(not(windows))]
const EMBLEM_SYNCING_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">
  <circle cx="16" cy="16" r="15" fill="#0284c7"/>
  <path d="M10 14.5a6.5 6.5 0 0 1 11.1-3.2M22 17.5a6.5 6.5 0 0 1-11.1 3.2" fill="none" stroke="#ffffff" stroke-width="2.8" stroke-linecap="round"/>
  <path d="M21.5 8.5v3.8h-3.8M10.5 23.5v-3.8h3.8" fill="none" stroke="#ffffff" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"##;

#[cfg(not(windows))]
const EMBLEM_ERROR_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">
  <circle cx="16" cy="16" r="15" fill="#dc2626"/>
  <path d="M16 9v8.5" stroke="#ffffff" stroke-width="3.2" stroke-linecap="round"/>
  <circle cx="16" cy="22.5" r="1.9" fill="#ffffff"/>
</svg>
"##;

#[cfg(not(windows))]
const CUSTOM_EMBLEM_SVGS: &[(&str, &str)] = &[
    ("emblem-openboxsync-online-only.svg", EMBLEM_ONLINE_ONLY_SVG),
    ("emblem-openboxsync-offline.svg", EMBLEM_OFFLINE_SVG),
    (
        "emblem-openboxsync-partial-offline.svg",
        EMBLEM_PARTIAL_OFFLINE_SVG,
    ),
    ("emblem-openboxsync-syncing.svg", EMBLEM_SYNCING_SVG),
    ("emblem-openboxsync-error.svg", EMBLEM_ERROR_SVG),
];

#[derive(Debug, Error)]
pub enum BadgesError {
    #[error("database error: {0}")]
    Db(#[from] DbError),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Default)]
pub struct BadgesInstallOptions {
    /// When `true`, best-effort refreshes desktop service-menu/icon caches via sanitized host env.
    pub refresh_desktop_caches: bool,
    /// Optional explicit path to a compiled `openboxsync-dolphin-badges.so` KF6 plugin.
    pub dolphin_plugin_so_override: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BadgesRuntimeConfig {
    pub version: u32,
    #[serde(default)]
    pub app_version: String,
    pub socket_path: String,
    pub exec_path: String,
    pub state_root: String,
    #[serde(default)]
    pub thunar_uca_created: bool,
    #[serde(default)]
    pub badge_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BadgesInstallReport {
    pub written_files: Vec<PathBuf>,
    pub dolphin_plugin_installed: bool,
    pub status: BadgesStatusDto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BadgesUninstallReport {
    pub removed_files: Vec<PathBuf>,
    pub updated_files: Vec<PathBuf>,
    pub status: BadgesStatusDto,
}

fn badges_config_path(real_home: &RealUserHome) -> PathBuf {
    real_home.path().join(".config/openboxsync/badges.json")
}

#[cfg(windows)]
fn windows_explorer_manifest_path(real_home: &RealUserHome) -> PathBuf {
    real_home
        .path()
        .join(".config/openboxsync/windows-explorer-menu.json")
}

#[cfg(not(windows))]
fn emblems_dir(real_home: &RealUserHome) -> PathBuf {
    real_home
        .path()
        .join(".local/share/icons/hicolor/scalable/emblems")
}

#[cfg(not(windows))]
fn kde_service_menu_path(real_home: &RealUserHome) -> PathBuf {
    real_home
        .path()
        .join(".local/share/kio/servicemenus/openboxsync.desktop")
}

#[cfg(not(windows))]
fn dolphin_plugin_target_path(real_home: &RealUserHome) -> PathBuf {
    real_home
        .path()
        .join(".local/lib/qt6/plugins/kf6/overlayicon")
        .join(DOLPHIN_PLUGIN_SO_FILENAME)
}

#[cfg(not(windows))]
fn plasma_env_script_path(real_home: &RealUserHome) -> PathBuf {
    real_home
        .path()
        .join(".config/plasma-workspace/env/openboxsync-badges.sh")
}

#[cfg(not(windows))]
fn systemd_env_conf_path(real_home: &RealUserHome) -> PathBuf {
    real_home
        .path()
        .join(".config/environment.d/90-openboxsync-badges.conf")
}

#[cfg(not(windows))]
fn nautilus_ext_path(real_home: &RealUserHome) -> PathBuf {
    real_home
        .path()
        .join(".local/share/nautilus-python/extensions/openboxsync_badges.py")
}

#[cfg(not(windows))]
fn nemo_ext_path(real_home: &RealUserHome) -> PathBuf {
    real_home
        .path()
        .join(".local/share/nemo-python/extensions/openboxsync_badges.py")
}

#[cfg(not(windows))]
fn caja_ext_path(real_home: &RealUserHome) -> PathBuf {
    real_home
        .path()
        .join(".local/share/caja-python/extensions/openboxsync_badges.py")
}

#[cfg(any(not(windows), test))]
fn shared_helper_py_path(real_home: &RealUserHome) -> PathBuf {
    real_home
        .path()
        .join(".local/share/openboxsync-badges/openboxsync_badges.py")
}

#[cfg(not(windows))]
fn thunar_uca_path(real_home: &RealUserHome) -> PathBuf {
    real_home.path().join(".config/Thunar/uca.xml")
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

use crate::desktop_args::{
    desktop_format_exec_program, desktop_quote_exec_arg, escape_desktop_keyfile_string,
};
#[cfg(any(not(windows), test))]
use crate::desktop_args::{shell_quote_arg, xml_escape};

fn needs_explicit_home_arg(
    exec_path: &Path,
    app_paths: &AppPaths,
    real_home: &RealUserHome,
) -> bool {
    let state_root = app_paths.root();
    if state_root == real_home.default_non_portable_state_root() {
        return false;
    }
    let mut portable_home_os = exec_path.as_os_str().to_os_string();
    portable_home_os.push(".home");
    Path::new(&portable_home_os) != state_root
}

fn build_desktop_cli_prefix(
    exec_path: &Path,
    app_paths: &AppPaths,
    real_home: &RealUserHome,
) -> String {
    let exec_q = desktop_format_exec_program(exec_path);
    if needs_explicit_home_arg(exec_path, app_paths, real_home) {
        let home_q = desktop_quote_exec_arg(&app_paths.root().to_string_lossy());
        format!("{exec_q} --home {home_q}")
    } else {
        exec_q
    }
}

#[cfg(any(not(windows), test))]
fn build_shell_cli_prefix(
    exec_path: &Path,
    app_paths: &AppPaths,
    real_home: &RealUserHome,
) -> String {
    let exec_q = shell_quote_arg(&exec_path.to_string_lossy());
    if needs_explicit_home_arg(exec_path, app_paths, real_home) {
        let home_q = shell_quote_arg(&app_paths.root().to_string_lossy());
        format!("{exec_q} --home {home_q}")
    } else {
        exec_q
    }
}

pub fn render_kde_service_menu(
    exec_path: &Path,
    app_paths: &AppPaths,
    real_home: &RealUserHome,
    icon_path: Option<&Path>,
) -> String {
    let cli = build_desktop_cli_prefix(exec_path, app_paths, real_home);
    let icon_val = icon_path
        .map(|p| escape_desktop_keyfile_string(&p.to_string_lossy()))
        .unwrap_or_else(|| "folder-cloud".to_string());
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
         Icon=link\n\
         Exec={cli} share-link --notify -- %F\n\
         \n\
         [Desktop Action OpenOnBoxWeb]\n\
         Name=Open on Box Website\n\
         Icon=internet-web-browser\n\
         Exec={cli} open-web --notify -- %F\n\
         \n\
         [Desktop Action KeepOffline]\n\
         Name=Keep on This PC (Offline)\n\
         Icon=emblem-openboxsync-offline\n\
         Exec={cli} pin --notify -- %F\n\
         \n\
         [Desktop Action MakeOnlineOnly]\n\
         Name=Keep Online-Only (0 B Here)\n\
         Icon=emblem-openboxsync-online-only\n\
         Exec={cli} unpin --notify -- %F\n\
         \n\
         [Desktop Action UnsyncFromPc]\n\
         Name=Unsync from This PC (Keep on Box)\n\
         Icon=list-remove\n\
         Exec={cli} unsync --notify -- %F\n\
         \n\
         [Desktop Action ShowUnsyncedHere]\n\
         Name=Show Unsynced Box Folders Here...\n\
         Icon=folder-cloud\n\
         Exec={cli} --ui --cloud-here -- %f\n\
         \n\
         [Desktop Action RefreshFromBox]\n\
         Name=Refresh from Box\n\
         Icon=emblem-openboxsync-syncing\n\
         Exec={cli} refresh --notify -- %F\n\
         \n\
         [Desktop Action OpenFoldersUi]\n\
         Name=Open OpenBoxSync Folders & Cache...\n\
         Icon={icon_val}\n\
         Exec={cli} --ui --folders -- %f\n"
    )
}

#[cfg(not(windows))]
fn render_plasma_env_script() -> &'static str {
    "# Managed by OpenBoxSync (`openboxsync badges install`). Removed cleanly by `openboxsync badges uninstall`.\n\
     case \":${QT_PLUGIN_PATH:-}:\" in\n\
       *\":$HOME/.local/lib/qt6/plugins:\"*) ;;\n\
       *) export QT_PLUGIN_PATH=\"${QT_PLUGIN_PATH:+$QT_PLUGIN_PATH:}$HOME/.local/lib/qt6/plugins\" ;;\n\
     esac\n"
}

#[cfg(not(windows))]
fn render_systemd_env_conf() -> &'static str {
    "# Managed by OpenBoxSync (`openboxsync badges install`).\n\
     QT_PLUGIN_PATH=${QT_PLUGIN_PATH:+${QT_PLUGIN_PATH}:}${HOME}/.local/lib/qt6/plugins\n"
}

#[cfg(any(not(windows), test))]
fn escape_thunar_percent_literals(s: &str) -> String {
    s.replace('%', "%%")
}

#[cfg(any(not(windows), test))]
fn build_thunar_sh_command(inner_script: &str, field_code: &str) -> String {
    let escaped_script = escape_thunar_percent_literals(inner_script);
    let sh_arg = shell_quote_arg(&escaped_script);
    xml_escape(&format!("/bin/sh -c {sh_arg} sh {field_code}"))
}

#[cfg(any(not(windows), test))]
fn render_thunar_action_blocks(
    exec_path: &Path,
    app_paths: &AppPaths,
    real_home: &RealUserHome,
) -> String {
    let cli = build_shell_cli_prefix(exec_path, app_paths, real_home);
    let helper_q = shell_quote_arg(&shared_helper_py_path(real_home).to_string_lossy());
    let sock_q = shell_quote_arg(&app_paths.socket_path().to_string_lossy());

    let copy_link_cmd = build_thunar_sh_command(
        &format!(
            "{cli} share-link --notify -- \"$@\"; rc=$?; python3 {helper_q} --socket {sock_q} --apply-gio-emblems \"$@\" >/dev/null 2>&1 || true; exit $rc"
        ),
        "%F",
    );
    let open_web_cmd = build_thunar_sh_command(
        &format!(
            "{cli} open-web --notify -- \"$@\"; rc=$?; python3 {helper_q} --socket {sock_q} --apply-gio-emblems \"$@\" >/dev/null 2>&1 || true; exit $rc"
        ),
        "%F",
    );
    let keep_cmd = build_thunar_sh_command(
        &format!(
            "{cli} pin --notify -- \"$@\"; rc=$?; python3 {helper_q} --socket {sock_q} --apply-gio-emblems \"$@\" >/dev/null 2>&1 || true; exit $rc"
        ),
        "%F",
    );
    let unpin_cmd = build_thunar_sh_command(
        &format!(
            "{cli} unpin --notify -- \"$@\"; rc=$?; python3 {helper_q} --socket {sock_q} --apply-gio-emblems \"$@\" >/dev/null 2>&1 || true; exit $rc"
        ),
        "%F",
    );
    let unsync_cmd = build_thunar_sh_command(
        &format!(
            "{cli} unsync --notify -- \"$@\"; rc=$?; python3 {helper_q} --socket {sock_q} --apply-gio-emblems \"$@\" >/dev/null 2>&1 || true; exit $rc"
        ),
        "%F",
    );
    let cloud_here_cmd =
        build_thunar_sh_command(&format!("exec {cli} --ui --cloud-here -- \"$@\""), "%f");
    let refresh_cmd = build_thunar_sh_command(
        &format!(
            "{cli} refresh --notify -- \"$@\"; rc=$?; python3 {helper_q} --socket {sock_q} --apply-gio-emblems \"$@\" >/dev/null 2>&1 || true; exit $rc"
        ),
        "%F",
    );
    let folders_ui_cmd =
        build_thunar_sh_command(&format!("exec {cli} --ui --folders -- \"$@\""), "%f");

    let all_types = "\t<directories/>\n\
         \t<audio-files/>\n\
         \t<image-files/>\n\
         \t<other-files/>\n\
         \t<text-files/>\n\
         \t<video-files/>\n";

    format!(
        "<action>\n\
         \t<icon>link</icon>\n\
         \t<name>OpenBoxSync: Copy Box Link</name>\n\
         \t<submenu>OpenBoxSync</submenu>\n\
         \t<unique-id>openboxsync-copy-box-link</unique-id>\n\
         \t<command>{copy_link_cmd}</command>\n\
         \t<description>Copy (or create) the Box shared link for the selected item(s), uploading unsynced edits first</description>\n\
         \t<range>*</range>\n\
         \t<patterns>*</patterns>\n\
         {all_types}</action>\n\
         <action>\n\
         \t<icon>internet-web-browser</icon>\n\
         \t<name>OpenBoxSync: Open on Box Website</name>\n\
         \t<submenu>OpenBoxSync</submenu>\n\
         \t<unique-id>openboxsync-open-on-box-web</unique-id>\n\
         \t<command>{open_web_cmd}</command>\n\
         \t<description>Open the selected synced item(s) directly in your web browser on Box</description>\n\
         \t<range>*</range>\n\
         \t<patterns>*</patterns>\n\
         {all_types}</action>\n\
         <action>\n\
         \t<icon>emblem-openboxsync-offline</icon>\n\
         \t<name>OpenBoxSync: Keep on This PC (Offline)</name>\n\
         \t<submenu>OpenBoxSync</submenu>\n\
         \t<unique-id>openboxsync-keep-offline</unique-id>\n\
         \t<command>{keep_cmd}</command>\n\
         \t<description>Download and keep full local copy on this PC</description>\n\
         \t<range>*</range>\n\
         \t<patterns>*</patterns>\n\
         {all_types}</action>\n\
         <action>\n\
         \t<icon>emblem-openboxsync-online-only</icon>\n\
         \t<name>OpenBoxSync: Keep Online-Only (0 B Here)</name>\n\
         \t<submenu>OpenBoxSync</submenu>\n\
         \t<unique-id>openboxsync-make-online-only</unique-id>\n\
         \t<command>{unpin_cmd}</command>\n\
         \t<description>Free local disk space while keeping item visible on demand at 0 B</description>\n\
         \t<range>*</range>\n\
         \t<patterns>*</patterns>\n\
         {all_types}</action>\n\
         <action>\n\
         \t<icon>list-remove</icon>\n\
         \t<name>OpenBoxSync: Unsync from This PC (Keep on Box)</name>\n\
         \t<submenu>OpenBoxSync</submenu>\n\
         \t<unique-id>openboxsync-unsync-from-pc</unique-id>\n\
         \t<command>{unsync_cmd}</command>\n\
         \t<description>Remove clean local copy from this PC and exclude locally while keeping safe on Box</description>\n\
         \t<range>*</range>\n\
         \t<patterns>*</patterns>\n\
         {all_types}</action>\n\
         <action>\n\
         \t<icon>folder-cloud</icon>\n\
         \t<name>OpenBoxSync: Show Unsynced Box Folders Here...</name>\n\
         \t<submenu>OpenBoxSync</submenu>\n\
         \t<unique-id>openboxsync-show-unsynced-here</unique-id>\n\
         \t<command>{cloud_here_cmd}</command>\n\
         \t<description>Browse Box cloud folders at this location that are not currently synced to this PC</description>\n\
         \t<range>1</range>\n\
         \t<patterns>*</patterns>\n\
         \t<directories/>\n\
         </action>\n\
         <action>\n\
         \t<icon>emblem-openboxsync-syncing</icon>\n\
         \t<name>OpenBoxSync: Refresh from Box</name>\n\
         \t<submenu>OpenBoxSync</submenu>\n\
         \t<unique-id>openboxsync-refresh-from-box</unique-id>\n\
         \t<command>{refresh_cmd}</command>\n\
         \t<description>Refresh only the selected folder or item against Box and update status emblems</description>\n\
         \t<range>*</range>\n\
         \t<patterns>*</patterns>\n\
         {all_types}</action>\n\
         <action>\n\
         \t<icon>folder-cloud</icon>\n\
         \t<name>OpenBoxSync: Open OpenBoxSync Folders &amp; Cache...</name>\n\
         \t<submenu>OpenBoxSync</submenu>\n\
         \t<unique-id>openboxsync-open-folders-ui</unique-id>\n\
         \t<command>{folders_ui_cmd}</command>\n\
         \t<description>Open My Folders focused on the selected folder</description>\n\
         \t<range>1</range>\n\
         \t<patterns>*</patterns>\n\
         {all_types}</action>\n"
    )
}

/// Removes all `<action>...</action>` elements whose `<unique-id>` starts with `openboxsync-`
/// from a Thunar `uca.xml` document, preserving all user-authored `<action>` elements intact.
pub fn strip_openboxsync_thunar_actions(xml: &str) -> (String, usize) {
    let mut out = String::with_capacity(xml.len());
    let mut cursor = 0usize;
    let mut removed = 0usize;

    while let Some(rel_start) = xml[cursor..].find("<action>") {
        let start = cursor + rel_start;
        let Some(rel_end) = xml[start..].find("</action>") else {
            break;
        };
        let end = start + rel_end + "</action>".len();
        let block = &xml[start..end];
        let is_managed = block.contains("<unique-id>openboxsync-");

        if is_managed {
            // Trim trailing horizontal whitespace just before `<action>` on its line, plus one trailing newline.
            let prefix = &xml[cursor..start];
            let trimmed_prefix = prefix.trim_end_matches([' ', '\t']);
            out.push_str(trimmed_prefix);
            let mut next_cursor = end;
            if xml[next_cursor..].starts_with("\r\n") {
                next_cursor += 2;
            } else if xml[next_cursor..].starts_with('\n') {
                next_cursor += 1;
            }
            cursor = next_cursor;
            removed += 1;
        } else {
            out.push_str(&xml[cursor..end]);
            cursor = end;
        }
    }
    out.push_str(&xml[cursor..]);
    (out, removed)
}

/// Injects (or idempotently replaces) OpenBoxSync's `<action>` blocks inside a Thunar `uca.xml` document.
pub fn upsert_openboxsync_thunar_actions(existing_xml: Option<&str>, blocks: &str) -> String {
    match existing_xml {
        Some(raw) if raw.contains("</actions>") => {
            let (cleaned, _) = strip_openboxsync_thunar_actions(raw);
            if let Some(close_idx) = cleaned.rfind("</actions>") {
                let mut merged = String::with_capacity(cleaned.len() + blocks.len() + 2);
                merged.push_str(&cleaned[..close_idx]);
                if !merged.ends_with('\n') {
                    merged.push('\n');
                }
                merged.push_str(blocks);
                merged.push_str(&cleaned[close_idx..]);
                return merged;
            }
            format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<actions>\n{blocks}</actions>\n")
        }
        _ => format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<actions>\n{blocks}</actions>\n"),
    }
}

/// Inspects current installation status of all opt-in file manager badge & menu integrations
/// inside `real_home` without writing any files.
pub fn query_file_manager_badges_status(
    store: Option<&StateStore>,
    app_paths: &AppPaths,
    real_home: &RealUserHome,
) -> BadgesStatusDto {
    let enabled_meta = store
        .and_then(|s| s.file_manager_badges_enabled().ok())
        .unwrap_or(false);

    let cfg_path = badges_config_path(real_home);

    #[cfg(not(windows))]
    let (any_installed, dolphin_so_installed, targets) = {
        let kde_menu = kde_service_menu_path(real_home);
        let dolphin_so = dolphin_plugin_target_path(real_home);
        let nautilus_py = nautilus_ext_path(real_home);
        let nemo_py = nemo_ext_path(real_home);
        let caja_py = caja_ext_path(real_home);
        let helper_py = shared_helper_py_path(real_home);
        let uca = thunar_uca_path(real_home);

        let thunar_installed = fs::read_to_string(&uca)
            .map(|s| s.contains("<unique-id>openboxsync-"))
            .unwrap_or(false);
        let dolphin_so_installed = dolphin_so.is_file();
        let kde_installed = kde_menu.is_file();
        let nautilus_installed = nautilus_py.is_file();
        let nemo_installed = nemo_py.is_file();
        let caja_installed = caja_py.is_file();

        let any_installed = cfg_path.is_file()
            || kde_installed
            || dolphin_so_installed
            || nautilus_installed
            || nemo_installed
            || caja_installed
            || thunar_installed;

        let dolphin_note = if dolphin_so_installed {
            Some("KF6 KOverlayIconPlugin + KDE Service Menu installed".to_string())
        } else if kde_installed {
            Some(
                "KDE Service Menu installed (build/bundle openboxsync-dolphin-badges.so for live KOverlayIconPlugin overlays)"
                    .to_string(),
            )
        } else {
            None
        };

        let targets = vec![
            BadgeIntegrationTargetDto {
                id: "dolphin".to_string(),
                label: "KDE Plasma 6 Dolphin".to_string(),
                installed: kde_installed,
                paths: if dolphin_so_installed {
                    vec![
                        kde_menu.display().to_string(),
                        dolphin_so.display().to_string(),
                    ]
                } else {
                    vec![kde_menu.display().to_string()]
                },
                note: dolphin_note,
            },
            BadgeIntegrationTargetDto {
                id: "nautilus".to_string(),
                label: "GNOME Files (Nautilus)".to_string(),
                installed: nautilus_installed,
                paths: vec![nautilus_py.display().to_string()],
                note: Some("Requires python3-nautilus / nautilus-python host package".to_string()),
            },
            BadgeIntegrationTargetDto {
                id: "nemo".to_string(),
                label: "Cinnamon (Nemo)".to_string(),
                installed: nemo_installed,
                paths: vec![nemo_py.display().to_string()],
                note: Some("Requires python3-nemo / nemo-python host package".to_string()),
            },
            BadgeIntegrationTargetDto {
                id: "caja".to_string(),
                label: "MATE (Caja)".to_string(),
                installed: caja_installed,
                paths: vec![caja_py.display().to_string()],
                note: Some("Requires python3-caja / caja-python host package".to_string()),
            },
            BadgeIntegrationTargetDto {
                id: "thunar".to_string(),
                label: "XFCE (Thunar)".to_string(),
                installed: thunar_installed && helper_py.is_file(),
                paths: vec![uca.display().to_string(), helper_py.display().to_string()],
                note: Some("Context menu actions + GIO metadata::emblems helper".to_string()),
            },
        ];
        (any_installed, dolphin_so_installed, targets)
    };

    #[cfg(windows)]
    let (any_installed, dolphin_so_installed, targets) = {
        let (hkcu_installed, hkcu_paths) =
            crate::badges_windows::query_windows_explorer_menu_installed_at_root(
                crate::badges_windows::DEFAULT_WINDOWS_EXPLORER_CLASSES_ROOT,
            );
        let manifest_present = windows_explorer_manifest_path(real_home).is_file();
        let any_installed = cfg_path.is_file() || hkcu_installed || manifest_present;
        let targets = vec![BadgeIntegrationTargetDto {
            id: "windows_explorer".to_string(),
            label: "Windows File Explorer".to_string(),
            installed: hkcu_installed || manifest_present,
            paths: hkcu_paths,
            note: Some(
                "Native CfApi cloud status badges + per-user HKCU 8-item right-click menu"
                    .to_string(),
            ),
        }];
        (any_installed, false, targets)
    };

    BadgesStatusDto {
        enabled: enabled_meta || any_installed,
        real_user_home: real_home.path().display().to_string(),
        socket_path: app_paths.socket_path().display().to_string(),
        dolphin_plugin_binary_installed: dolphin_so_installed,
        targets,
    }
}

/// Installs opt-in file manager badges and context menu actions across KDE Dolphin,
/// GNOME Files (Nautilus), Cinnamon (Nemo), MATE (Caja), and XFCE (Thunar) inside `real_home`.
pub fn install_file_manager_badges(
    store: Option<&StateStore>,
    app_paths: &AppPaths,
    real_home: &RealUserHome,
    exec_path: &Path,
    options: &BadgesInstallOptions,
) -> Result<BadgesInstallReport, BadgesError> {
    let mut written_files = Vec::new();

    let cfg_path = badges_config_path(real_home);
    let prev_cfg: Option<BadgesRuntimeConfig> = fs::read_to_string(&cfg_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());

    #[cfg(not(windows))]
    let (thunar_uca_created, dolphin_plugin_installed) = {
        let uca_path = thunar_uca_path(real_home);
        let existing_uca_xml = fs::read_to_string(&uca_path).ok();
        let thunar_uca_created = match (&prev_cfg, &existing_uca_xml) {
            (Some(prev), _) => prev.thunar_uca_created,
            (None, None) => true,
            (None, Some(_)) => false,
        };

        // 1. Custom scalable SVG emblems (`~/.local/share/icons/hicolor/scalable/emblems/`)
        let emb_dir = emblems_dir(real_home);
        for (filename, svg) in CUSTOM_EMBLEM_SVGS {
            let p = emb_dir.join(filename);
            write_file_atomic_preserve_dir(&p, svg.as_bytes(), 0o644)?;
            written_files.push(p);
        }

        // 2. KDE Service Menu (`~/.local/share/kio/servicemenus/openboxsync.desktop`, executable `0755`)
        let icon_path = ensure_state_icon_svg(app_paths.root()).ok();
        let kde_menu_path = kde_service_menu_path(real_home);
        let kde_menu =
            render_kde_service_menu(exec_path, app_paths, real_home, icon_path.as_deref());
        write_file_atomic_preserve_dir(&kde_menu_path, kde_menu.as_bytes(), 0o755)?;
        written_files.push(kde_menu_path);

        // 3. Optional KF6 Dolphin `KOverlayIconPlugin` `.so` + user `QT_PLUGIN_PATH` env snippets
        let source_so = options
            .dolphin_plugin_so_override
            .clone()
            .filter(|p| p.is_file())
            .or_else(|| discover_dolphin_plugin_so(Some(exec_path)));
        let mut dolphin_plugin_installed = false;
        if let Some(src_so) = source_so {
            let dst_so = dolphin_plugin_target_path(real_home);
            if src_so != dst_so {
                let so_bytes = fs::read(&src_so)?;
                write_file_atomic_preserve_dir(&dst_so, &so_bytes, 0o755)?;
            }
            written_files.push(dst_so);
            dolphin_plugin_installed = true;
        } else if options.refresh_desktop_caches {
            if let Some(compiled_bytes) =
                try_compile_dolphin_plugin_on_host(real_home, app_paths.root())
            {
                let dst_so = dolphin_plugin_target_path(real_home);
                write_file_atomic_preserve_dir(&dst_so, &compiled_bytes, 0o755)?;
                written_files.push(dst_so);
                dolphin_plugin_installed = true;
            }
        }

        if dolphin_plugin_installed {
            let plasma_sh = plasma_env_script_path(real_home);
            write_file_atomic_preserve_dir(
                &plasma_sh,
                render_plasma_env_script().as_bytes(),
                0o644,
            )?;
            written_files.push(plasma_sh);

            let env_conf = systemd_env_conf_path(real_home);
            write_file_atomic_preserve_dir(&env_conf, render_systemd_env_conf().as_bytes(), 0o644)?;
            written_files.push(env_conf);
        }

        // 4. Python extension for Nautilus, Nemo, Caja + standalone GIO helper
        for ext_path in [
            nautilus_ext_path(real_home),
            nemo_ext_path(real_home),
            caja_ext_path(real_home),
        ] {
            write_file_atomic_preserve_dir(
                &ext_path,
                EMBEDDED_PYTHON_BADGES_EXT.as_bytes(),
                0o644,
            )?;
            written_files.push(ext_path);
        }
        let helper_path = shared_helper_py_path(real_home);
        write_file_atomic_preserve_dir(&helper_path, EMBEDDED_PYTHON_BADGES_EXT.as_bytes(), 0o755)?;
        written_files.push(helper_path);

        // 5. Reversible XFCE Thunar `uca.xml` actions
        let blocks = render_thunar_action_blocks(exec_path, app_paths, real_home);
        let merged_uca = upsert_openboxsync_thunar_actions(existing_uca_xml.as_deref(), &blocks);
        write_file_atomic_preserve_dir(&uca_path, merged_uca.as_bytes(), 0o644)?;
        written_files.push(uca_path);

        (thunar_uca_created, dolphin_plugin_installed)
    };

    #[cfg(windows)]
    let (thunar_uca_created, dolphin_plugin_installed) = (false, false);

    // 5b. Windows File Explorer per-user HKCU cascading 6-item right-click menu
    #[cfg(windows)]
    {
        let win_manifest = crate::badges_windows::build_windows_explorer_menu_manifest(
            crate::badges_windows::DEFAULT_WINDOWS_EXPLORER_CLASSES_ROOT,
            exec_path,
            app_paths,
            real_home,
        );
        let win_manifest_path = windows_explorer_manifest_path(real_home);
        let win_manifest_bytes = serde_json::to_vec_pretty(&win_manifest)?;
        write_file_atomic_preserve_dir(&win_manifest_path, &win_manifest_bytes, 0o644)?;
        written_files.push(win_manifest_path);

        if options.refresh_desktop_caches {
            let _ = crate::badges_windows::install_windows_explorer_menu_at_root(
                crate::badges_windows::DEFAULT_WINDOWS_EXPLORER_CLASSES_ROOT,
                exec_path,
                app_paths,
                real_home,
                true,
            )?;
        }
    }

    // 6. Runtime discovery config (`~/.config/openboxsync/badges.json`)
    let next_epoch = prev_cfg
        .as_ref()
        .map(|c| c.badge_epoch.saturating_add(1))
        .unwrap_or(1);
    let runtime_cfg = BadgesRuntimeConfig {
        version: 4,
        app_version: crate::APP_VERSION.to_string(),
        socket_path: app_paths.socket_path().to_string_lossy().into_owned(),
        exec_path: exec_path.to_string_lossy().into_owned(),
        state_root: app_paths.root().to_string_lossy().into_owned(),
        thunar_uca_created,
        badge_epoch: next_epoch,
    };
    let cfg_json = serde_json::to_vec_pretty(&runtime_cfg)?;
    write_file_atomic_preserve_dir(&cfg_path, &cfg_json, 0o644)?;
    written_files.push(cfg_path);

    if let Some(st) = store {
        st.set_file_manager_badges_enabled_meta(true)?;
    }

    #[cfg(not(windows))]
    if options.refresh_desktop_caches {
        if dolphin_plugin_installed {
            sync_session_qt_plugin_path(real_home, app_paths.root(), true);
        }
        refresh_host_desktop_caches(real_home, app_paths.root());
    }

    let status = query_file_manager_badges_status(store, app_paths, real_home);
    Ok(BadgesInstallReport {
        written_files,
        dolphin_plugin_installed,
        status,
    })
}

/// Cleanly removes 100% of OpenBoxSync-managed file manager badge plugins, emblems, env files,
/// and context menu entries from `real_home`, preserving any pre-existing user Thunar actions
/// and pruning empty directories.
pub fn uninstall_file_manager_badges(
    store: Option<&StateStore>,
    app_paths: &AppPaths,
    real_home: &RealUserHome,
    refresh_desktop_caches: bool,
) -> Result<BadgesUninstallReport, BadgesError> {
    let mut removed_files: Vec<PathBuf> = Vec::new();
    #[cfg_attr(windows, allow(unused_mut))]
    let mut updated_files: Vec<PathBuf> = Vec::new();

    let cfg_path = badges_config_path(real_home);
    #[cfg(not(windows))]
    let thunar_uca_created = fs::read_to_string(&cfg_path)
        .ok()
        .and_then(|s| serde_json::from_str::<BadgesRuntimeConfig>(&s).ok())
        .map(|c| c.thunar_uca_created)
        .unwrap_or(false);

    let mut managed_files: Vec<PathBuf> = vec![cfg_path];
    #[cfg(not(windows))]
    {
        let emb_dir = emblems_dir(real_home);
        managed_files.extend(
            CUSTOM_EMBLEM_SVGS
                .iter()
                .map(|(name, _)| emb_dir.join(name)),
        );
        managed_files.extend([
            kde_service_menu_path(real_home),
            dolphin_plugin_target_path(real_home),
            plasma_env_script_path(real_home),
            systemd_env_conf_path(real_home),
            nautilus_ext_path(real_home),
            nemo_ext_path(real_home),
            caja_ext_path(real_home),
            shared_helper_py_path(real_home),
            real_home
                .path()
                .join(".local/share/icons/hicolor/icon-theme.cache"),
        ]);
    }
    #[cfg(windows)]
    {
        managed_files.push(windows_explorer_manifest_path(real_home));
        if refresh_desktop_caches {
            let _ = crate::badges_windows::uninstall_windows_explorer_menu_at_root(
                crate::badges_windows::DEFAULT_WINDOWS_EXPLORER_CLASSES_ROOT,
                true,
            );
        }
    }

    for file_path in managed_files {
        if file_path.exists() {
            fs::remove_file(&file_path)?;
            removed_files.push(file_path);
        }
    }

    #[cfg(not(windows))]
    {
        // Clean any Python bytecode caches (`__pycache__/openboxsync_badges*.pyc`) created by file managers.
        for ext_parent in [
            real_home
                .path()
                .join(".local/share/nautilus-python/extensions"),
            real_home.path().join(".local/share/nemo-python/extensions"),
            real_home.path().join(".local/share/caja-python/extensions"),
            real_home.path().join(".local/share/openboxsync-badges"),
        ] {
            let pycache = ext_parent.join("__pycache__");
            if let Ok(rd) = fs::read_dir(&pycache) {
                for entry in rd.flatten() {
                    let name = entry.file_name();
                    if name.to_string_lossy().starts_with("openboxsync_badges.") {
                        let p = entry.path();
                        if fs::remove_file(&p).is_ok() {
                            removed_files.push(p);
                        }
                    }
                }
            }
            let _ = fs::remove_dir(&pycache);
        }

        // Reversibly clean XFCE Thunar `uca.xml`.
        let uca_path = thunar_uca_path(real_home);
        if uca_path.is_file() {
            let raw_xml = fs::read_to_string(&uca_path)?;
            let (cleaned, stripped_count) = strip_openboxsync_thunar_actions(&raw_xml);
            let has_other_actions = cleaned.contains("<action>");
            if !has_other_actions && (thunar_uca_created || stripped_count > 0) {
                fs::remove_file(&uca_path)?;
                removed_files.push(uca_path);
            } else if stripped_count > 0 {
                write_file_atomic_preserve_dir(&uca_path, cleaned.as_bytes(), 0o644)?;
                updated_files.push(uca_path);
            }
        }

        // Prune empty Linux desktop integration directories inside `real_home`.
        let leaf_dirs = [
            emblems_dir(real_home),
            real_home.path().join(".local/share/kio/servicemenus"),
            real_home
                .path()
                .join(".local/lib/qt6/plugins/kf6/overlayicon"),
            real_home.path().join(".config/plasma-workspace/env"),
            real_home.path().join(".config/environment.d"),
            real_home
                .path()
                .join(".local/share/nautilus-python/extensions"),
            real_home.path().join(".local/share/nemo-python/extensions"),
            real_home.path().join(".local/share/caja-python/extensions"),
            real_home.path().join(".local/share/openboxsync-badges"),
            real_home.path().join(".config/Thunar"),
        ];
        for leaf in leaf_dirs {
            prune_empty_ancestors(&leaf, real_home.path());
        }
    }

    prune_empty_ancestors(
        &real_home.path().join(".config/openboxsync"),
        real_home.path(),
    );

    if let Some(st) = store {
        st.set_file_manager_badges_enabled_meta(false)?;
    }

    #[cfg(not(windows))]
    if refresh_desktop_caches {
        sync_session_qt_plugin_path(real_home, app_paths.root(), false);
        refresh_host_desktop_caches(real_home, app_paths.root());
    }

    let status = query_file_manager_badges_status(store, app_paths, real_home);
    Ok(BadgesUninstallReport {
        removed_files,
        updated_files,
        status,
    })
}

/// Bumps `badge_epoch` in `~/.config/openboxsync/badges.json` (ONLY if opt-in badges are already
/// installed) and emits a best-effort `org.kde.KDirNotify.FilesChanged` D-Bus signal so Dolphin
/// and GTK file-manager badge caches refresh immediately after right-click menu actions.
pub fn bump_file_manager_badge_epoch(
    real_home: &RealUserHome,
    state_root: Option<&Path>,
    changed_paths: &[PathBuf],
) {
    let cfg_path = badges_config_path(real_home);
    if !cfg_path.is_file() {
        return;
    }
    if let Ok(raw) = fs::read_to_string(&cfg_path) {
        if let Ok(mut cfg) = serde_json::from_str::<BadgesRuntimeConfig>(&raw) {
            cfg.badge_epoch = cfg.badge_epoch.saturating_add(1);
            if let Ok(json_bytes) = serde_json::to_vec_pretty(&cfg) {
                let _ = write_file_atomic_preserve_dir(&cfg_path, &json_bytes, 0o644);
            }
        }
    }

    #[cfg(target_os = "linux")]
    if !changed_paths.is_empty()
        && env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|v| !v.is_empty())
    {
        let mut urls: Vec<String> = Vec::new();
        for p in changed_paths.iter().take(32) {
            urls.push(path_to_file_url(p));
            if let Some(parent) = p.parent() {
                let purl = path_to_file_url(parent);
                if !urls.contains(&purl) {
                    urls.push(purl);
                }
            }
        }
        if !urls.is_empty() {
            let arg_list = format!("array:string:{}", urls.join(","));
            let rh = real_home.clone();
            let sr = state_root.map(Path::to_path_buf);
            let _ = std::thread::Builder::new()
                .name("obs-kdirnotify".to_string())
                .spawn(move || {
                    let mut cmd = std::process::Command::new("dbus-send");
                    sanitize_host_command_env(&mut cmd, &rh, sr.as_deref());
                    cmd.args([
                        "--session",
                        "--type=signal",
                        "/Files",
                        "org.kde.KDirNotify.FilesChanged",
                        &arg_list,
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                    let _ = cmd.status();
                });
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (state_root, changed_paths);
    }
}

#[cfg(target_os = "linux")]
fn path_to_file_url(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    let mut out = String::with_capacity(bytes.len() + 16);
    out.push_str("file://");
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Self-heals installed file manager badge configs (`badges.json`, KDE Service Menu `Exec=`,
/// Thunar `uca.xml` commands) on daemon startup ONLY when `enabled == true`.
/// Performs zero host writes when `enabled == false`.
pub fn heal_file_manager_badges(
    store: Option<&StateStore>,
    app_paths: &AppPaths,
    real_home: &RealUserHome,
    enabled: bool,
    current_exec: Option<&Path>,
) -> Result<bool, BadgesError> {
    heal_file_manager_badges_with_cache_refresh(
        store,
        app_paths,
        real_home,
        enabled,
        current_exec,
        false,
    )
}

/// Variant of [`heal_file_manager_badges`] allowing live desktop daemon startups to also refresh
/// KDE `kbuildsycoca6` / GTK `icon-theme.cache` when an upgrade or moved executable heals menus.
pub fn heal_file_manager_badges_with_cache_refresh(
    store: Option<&StateStore>,
    app_paths: &AppPaths,
    real_home: &RealUserHome,
    enabled: bool,
    current_exec: Option<&Path>,
    refresh_desktop_caches: bool,
) -> Result<bool, BadgesError> {
    if !enabled {
        return Ok(false);
    }
    let Some(exec_path) = current_exec else {
        return Ok(false);
    };

    let cfg_path = badges_config_path(real_home);
    if let Ok(raw) = fs::read_to_string(&cfg_path) {
        if let Ok(existing) = serde_json::from_str::<BadgesRuntimeConfig>(&raw) {
            #[cfg(not(windows))]
            let kde_menu_current = {
                let icon_path = app_paths.root().join("openboxsync.svg");
                let expected_kde = render_kde_service_menu(
                    exec_path,
                    app_paths,
                    real_home,
                    icon_path.is_file().then_some(icon_path.as_path()),
                );
                let current_kde = fs::read_to_string(kde_service_menu_path(real_home)).ok();
                current_kde.as_deref() == Some(expected_kde.as_str())
            };
            #[cfg(windows)]
            let kde_menu_current = true;
            #[cfg(windows)]
            let windows_manifest_current =
                fs::read_to_string(windows_explorer_manifest_path(real_home))
                    .ok()
                    .and_then(|s| {
                        serde_json::from_str::<crate::badges_windows::WindowsExplorerMenuManifest>(
                            &s,
                        )
                        .ok()
                    })
                    .is_some_and(|m| m.version >= 2 && m.exec_path == exec_path.to_string_lossy());
            #[cfg(not(windows))]
            let windows_manifest_current = true;
            if existing.version >= 4
                && existing.exec_path == exec_path.to_string_lossy()
                && existing.socket_path == app_paths.socket_path().to_string_lossy()
                && existing.app_version == crate::APP_VERSION
                && kde_menu_current
                && windows_manifest_current
            {
                return Ok(false);
            }
        }
    }

    let _ = install_file_manager_badges(
        store,
        app_paths,
        real_home,
        exec_path,
        &BadgesInstallOptions {
            refresh_desktop_caches,
            dolphin_plugin_so_override: None,
        },
    )?;
    Ok(true)
}

fn prune_empty_ancestors(start_dir: &Path, stop_at: &Path) {
    let mut cur = Some(start_dir);
    while let Some(dir) = cur {
        if dir == stop_at || !dir.starts_with(stop_at) {
            break;
        }
        if fs::remove_dir(dir).is_err() {
            break;
        }
        cur = dir.parent();
    }
}

#[cfg(any(not(windows), test))]
fn prepend_qt_plugin_dir(existing: Option<&str>, plugin_dir: &Path) -> String {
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
fn remove_qt_plugin_dir(existing: Option<&str>, plugin_dir: &Path) -> Option<String> {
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
fn sync_session_qt_plugin_path(real_home: &RealUserHome, state_root: &Path, enabled: bool) {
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
fn try_compile_dolphin_plugin_on_host(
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

#[cfg(not(windows))]
fn refresh_host_desktop_caches(real_home: &RealUserHome, state_root: &Path) {
    let mut kcmd = std::process::Command::new("kbuildsycoca6");
    kcmd.arg("--noincremental")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    sanitize_host_command_env(&mut kcmd, real_home, Some(state_root));
    let _ = kcmd.status();

    let hicolor_dir = real_home.path().join(".local/share/icons/hicolor");
    if hicolor_dir.is_dir() {
        let mut gcmd = std::process::Command::new("gtk-update-icon-cache");
        gcmd.args(["-f", "-t"])
            .arg(&hicolor_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        sanitize_host_command_env(&mut gcmd, real_home, Some(state_root));
        let _ = gcmd.status();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_thunar_uca_xml_upsert_and_strip_preserves_user_actions() {
        let user_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<actions>\n\
<action>\n\
\t<icon>utilities-terminal</icon>\n\
\t<name>Open Terminal Here</name>\n\
\t<unique-id>1700000000000000-1</unique-id>\n\
\t<command>exo-open --working-directory %f --launch TerminalEmulator</command>\n\
\t<directories/>\n\
</action>\n\
</actions>\n";

        let real_home = RealUserHome::from_path("/home/alice");
        let app_paths = AppPaths::from_root("/opt/OpenBoxSync.AppImage.home");
        let blocks = render_thunar_action_blocks(
            Path::new("/opt/OpenBoxSync.AppImage"),
            &app_paths,
            &real_home,
        );

        let merged = upsert_openboxsync_thunar_actions(Some(user_xml), &blocks);
        assert!(merged.contains("<unique-id>openboxsync-copy-box-link</unique-id>"));
        assert!(merged.contains("<unique-id>openboxsync-open-on-box-web</unique-id>"));
        assert!(merged.contains("<unique-id>openboxsync-keep-offline</unique-id>"));
        assert!(merged.contains("<unique-id>openboxsync-make-online-only</unique-id>"));
        assert!(merged.contains("<unique-id>openboxsync-unsync-from-pc</unique-id>"));
        assert!(merged.contains("<unique-id>openboxsync-show-unsynced-here</unique-id>"));
        assert!(merged.contains("<unique-id>openboxsync-refresh-from-box</unique-id>"));
        assert!(merged.contains("<unique-id>openboxsync-open-folders-ui</unique-id>"));
        assert!(merged.contains("/bin/sh -c "));
        assert!(merged.contains("share-link --notify -- "));
        assert!(merged.contains("open-web --notify -- "));
        assert!(merged.contains("pin --notify -- "));
        assert!(merged.contains("unpin --notify -- "));
        assert!(merged.contains("unsync --notify -- "));
        assert!(merged.contains("refresh --notify -- "));
        assert!(!merged.contains(" && "));
        assert!(!merged.contains("openboxsync-make-subfolder-online-only"));
        assert!(!merged.contains("openboxsync-restore-subfolder-local"));
        assert!(merged.contains("Open Terminal Here"));
        assert!(merged.contains("1700000000000000-1"));

        // Re-upserting is idempotent (never duplicates unique-ids)
        let moved_blocks = render_thunar_action_blocks(
            Path::new("/opt/Moved/OpenBoxSync.AppImage"),
            &app_paths,
            &real_home,
        );
        let remerged = upsert_openboxsync_thunar_actions(Some(&merged), &moved_blocks);
        assert_eq!(
            remerged
                .matches("<unique-id>openboxsync-keep-offline</unique-id>")
                .count(),
            1
        );
        assert!(remerged.contains("/opt/Moved/OpenBoxSync.AppImage"));

        let (stripped, count) = strip_openboxsync_thunar_actions(&remerged);
        assert_eq!(count, 8);
        assert!(!stripped.contains("openboxsync-"));
        assert_eq!(stripped, user_xml);
    }

    #[test]
    fn test_render_kde_service_menu_uses_unified_smart_notify_actions() {
        let real_home = RealUserHome::from_path("/home/alice");
        let app_paths = AppPaths::from_root("/opt/OpenBoxSync.AppImage.home");
        let rendered = render_kde_service_menu(
            Path::new("/opt/OpenBoxSync.AppImage"),
            &app_paths,
            &real_home,
            None,
        );
        assert!(rendered.contains("X-KDE-Protocols=file\n"));
        assert!(
            !rendered.contains("X-KDE-Protocols=file;"),
            "trailing semicolon breaks KF6 KConfigGroup::readEntry(X-KDE-Protocols, QStringList)"
        );
        assert!(rendered.contains("X-KDE-Priority=TopLevel\n"));
        assert!(
            rendered.contains("MimeType=application/octet-stream;all/allfiles;inode/directory;\n")
        );
        assert!(rendered.contains(
            "Actions=CopyBoxLink;OpenOnBoxWeb;KeepOffline;MakeOnlineOnly;UnsyncFromPc;ShowUnsyncedHere;RefreshFromBox;OpenFoldersUi;"
        ));
        assert!(rendered.contains("Name=Copy Box Link\n"));
        assert!(rendered.contains("Exec=/opt/OpenBoxSync.AppImage share-link --notify -- %F\n"));
        assert!(rendered.contains("Name=Open on Box Website\n"));
        assert!(rendered.contains("Exec=/opt/OpenBoxSync.AppImage open-web --notify -- %F\n"));
        assert!(rendered.contains("Name=Keep on This PC (Offline)\n"));
        assert!(rendered.contains("Exec=/opt/OpenBoxSync.AppImage pin --notify -- %F\n"));
        assert!(rendered.contains("Name=Keep Online-Only (0 B Here)\n"));
        assert!(rendered.contains("Exec=/opt/OpenBoxSync.AppImage unpin --notify -- %F\n"));
        assert!(rendered.contains("Name=Unsync from This PC (Keep on Box)\n"));
        assert!(rendered.contains("Exec=/opt/OpenBoxSync.AppImage unsync --notify -- %F\n"));
        assert!(rendered.contains("Name=Show Unsynced Box Folders Here...\n"));
        assert!(rendered.contains("Exec=/opt/OpenBoxSync.AppImage --ui --cloud-here -- %f\n"));
        assert!(rendered.contains("Name=Refresh from Box\n"));
        assert!(rendered.contains("Exec=/opt/OpenBoxSync.AppImage refresh --notify -- %F\n"));
        assert!(rendered.contains("Name=Open OpenBoxSync Folders & Cache...\n"));
        assert!(rendered.contains("Exec=/opt/OpenBoxSync.AppImage --ui --folders -- %f\n"));
        assert!(!rendered.contains("MakeSubfolderOnlineOnly"));
        assert!(!rendered.contains("RestoreSubfolderLocal"));
    }

    #[test]
    fn test_opt_in_badges_install_heal_and_uninstall_zero_leftovers_in_isolated_home() {
        let tmp = TempDir::new().unwrap();
        let fake_home_dir = tmp.path().join("real-home");
        fs::create_dir_all(&fake_home_dir).unwrap();
        let real_home = RealUserHome::from_path(&fake_home_dir);

        let state_dir = tmp.path().join("OpenBoxSync-x86_64.AppImage.home");
        let app_paths = AppPaths::from_root(&state_dir);
        app_paths.ensure_dirs().unwrap();
        let store = StateStore::open_in_app_paths(&app_paths).unwrap();

        let fake_exec = tmp.path().join("OpenBoxSync-x86_64.AppImage");
        fs::write(&fake_exec, b"#!/bin/sh\n").unwrap();
        let fake_so = tmp.path().join("openboxsync-dolphin-badges.so");
        fs::write(&fake_so, b"\x7fELF-mock-dolphin-plugin").unwrap();

        // 1. Before opt-in: zero files in `real_home`, heal is a strict no-op.
        assert!(!heal_file_manager_badges(
            Some(&store),
            &app_paths,
            &real_home,
            false,
            Some(&fake_exec)
        )
        .unwrap());
        let initial = query_file_manager_badges_status(Some(&store), &app_paths, &real_home);
        assert!(!initial.enabled);
        assert!(!initial.dolphin_plugin_binary_installed);
        assert!(fs::read_dir(&fake_home_dir).unwrap().next().is_none());

        // 2. Opt-in install (including mock Dolphin KF6 .so)
        let opts = BadgesInstallOptions {
            refresh_desktop_caches: false,
            dolphin_plugin_so_override: Some(fake_so),
        };
        let rep =
            install_file_manager_badges(Some(&store), &app_paths, &real_home, &fake_exec, &opts)
                .unwrap();
        #[cfg(not(windows))]
        {
            assert!(rep.dolphin_plugin_installed);
            assert!(rep.status.dolphin_plugin_binary_installed);
        }
        #[cfg(windows)]
        {
            assert!(!rep.dolphin_plugin_installed);
            assert!(!rep.status.dolphin_plugin_binary_installed);
            assert!(!fake_home_dir.join(".local/share/kio").exists());
            assert!(!fake_home_dir.join(".local/share/nautilus-python").exists());
            assert!(windows_explorer_manifest_path(&real_home).is_file());
        }
        assert!(rep.status.enabled);
        assert!(store.file_manager_badges_enabled().unwrap());
        for t in &rep.status.targets {
            assert!(t.installed, "target {} should be installed", t.id);
        }

        // Simulate Python file manager creating `__pycache__/openboxsync_badges.cpython-312.pyc`
        #[cfg(not(windows))]
        {
            let pycache_dir =
                fake_home_dir.join(".local/share/nautilus-python/extensions/__pycache__");
            fs::create_dir_all(&pycache_dir).unwrap();
            fs::write(
                pycache_dir.join("openboxsync_badges.cpython-312.pyc"),
                b"bytecode",
            )
            .unwrap();
        }

        // Moving AppImage triggers self-heal when enabled
        let moved_exec = tmp.path().join("Moved-OpenBoxSync-x86_64.AppImage");
        fs::write(&moved_exec, b"#!/bin/sh\n").unwrap();
        assert!(heal_file_manager_badges(
            Some(&store),
            &app_paths,
            &real_home,
            true,
            Some(&moved_exec)
        )
        .unwrap());

        // Same version + same exec_path is a fast no-op on subsequent startups
        assert!(!heal_file_manager_badges(
            Some(&store),
            &app_paths,
            &real_home,
            true,
            Some(&moved_exec)
        )
        .unwrap());

        // Older `app_version` in `badges.json` (simulating an in-place AppImage self-upgrade)
        // triggers automatic refresh of installed emblems and plugins!
        let cfg_file = badges_config_path(&real_home);
        let mut stale_cfg: BadgesRuntimeConfig =
            serde_json::from_str(&fs::read_to_string(&cfg_file).unwrap()).unwrap();
        stale_cfg.app_version = "0.3.0".to_string();
        fs::write(&cfg_file, serde_json::to_vec_pretty(&stale_cfg).unwrap()).unwrap();
        assert!(heal_file_manager_badges(
            Some(&store),
            &app_paths,
            &real_home,
            true,
            Some(&moved_exec)
        )
        .unwrap());

        // Older `version` (`3` -> `4`, e.g. upgrading from 6-item to 8-item menus with Copy Box
        // Link + Open on Box Website) also triggers automatic self-heal!
        let mut stale_ver_cfg: BadgesRuntimeConfig =
            serde_json::from_str(&fs::read_to_string(&cfg_file).unwrap()).unwrap();
        stale_ver_cfg.version = 3;
        fs::write(
            &cfg_file,
            serde_json::to_vec_pretty(&stale_ver_cfg).unwrap(),
        )
        .unwrap();
        assert!(heal_file_manager_badges(
            Some(&store),
            &app_paths,
            &real_home,
            true,
            Some(&moved_exec)
        )
        .unwrap());
        let healed_cfg: BadgesRuntimeConfig =
            serde_json::from_str(&fs::read_to_string(&cfg_file).unwrap()).unwrap();
        assert_eq!(healed_cfg.version, 4);
        #[cfg(not(windows))]
        {
            let kde_after = fs::read_to_string(
                fake_home_dir.join(".local/share/kio/servicemenus/openboxsync.desktop"),
            )
            .unwrap();
            assert!(kde_after.contains("Name=Copy Box Link"));
            assert!(kde_after.contains("Name=Open on Box Website"));
        }
        #[cfg(windows)]
        {
            assert!(windows_explorer_manifest_path(&real_home).is_file());
            assert!(!fake_home_dir.join(".local/share/kio").exists());
        }

        // 3. Uninstall: 100% of files, pycache, and empty directories in `real_home` are removed!
        let unrep =
            uninstall_file_manager_badges(Some(&store), &app_paths, &real_home, false).unwrap();
        assert!(!unrep.status.enabled);
        assert!(!unrep.status.dolphin_plugin_binary_installed);
        assert!(!store.file_manager_badges_enabled().unwrap());

        let leftovers: Vec<_> = fs::read_dir(&fake_home_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert!(
            leftovers.is_empty(),
            "expected zero leftovers in isolated RealUserHome after uninstall, found: {leftovers:?}"
        );
    }

    #[test]
    fn test_qt_plugin_path_prepend_and_remove_preserves_other_entries() {
        let dir = Path::new("/home/tester/.local/lib/qt6/plugins");
        assert_eq!(
            prepend_qt_plugin_dir(None, dir),
            "/home/tester/.local/lib/qt6/plugins"
        );
        assert_eq!(
            prepend_qt_plugin_dir(Some("/opt/custom/plugins:/usr/lib/qt6/plugins"), dir),
            "/home/tester/.local/lib/qt6/plugins:/opt/custom/plugins:/usr/lib/qt6/plugins"
        );
        // Idempotent when already present
        assert_eq!(
            prepend_qt_plugin_dir(
                Some("/opt/custom/plugins:/home/tester/.local/lib/qt6/plugins"),
                dir
            ),
            "/home/tester/.local/lib/qt6/plugins:/opt/custom/plugins"
        );

        assert_eq!(
            remove_qt_plugin_dir(Some("/home/tester/.local/lib/qt6/plugins"), dir),
            None
        );
        assert_eq!(
            remove_qt_plugin_dir(
                Some("/home/tester/.local/lib/qt6/plugins:/opt/custom/plugins"),
                dir
            ),
            Some("/opt/custom/plugins".to_string())
        );
    }
}
