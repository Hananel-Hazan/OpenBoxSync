//! GNOME Files (Nautilus), Cinnamon (Nemo + native `.nemo_action` fallback), and MATE (Caja)
//! integration files.

#[cfg(any(not(windows), test))]
use super::build_shell_cli_prefix;
#[cfg(any(not(windows), test))]
use super::icons::{
    ICON_APP, ICON_COPY_LINK, ICON_KEEP_OFFLINE, ICON_ONLINE_ONLY, ICON_OPEN_WEB, ICON_REFRESH,
    ICON_UNSYNC,
};
#[cfg(any(not(windows), test))]
use crate::desktop_args::escape_desktop_keyfile_string;
#[cfg(any(not(windows), test))]
use crate::paths::{AppPaths, RealUserHome};
#[cfg(not(windows))]
use std::fs;
#[cfg(any(not(windows), test))]
use std::path::{Path, PathBuf};

/// Embedded stdlib-only Python extension & GIO emblem helper for Nautilus, Nemo, Caja, and Thunar.
pub const EMBEDDED_PYTHON_BADGES_EXT: &str =
    include_str!("../../../../integrations/filemanager-python/openboxsync_badges.py");

#[cfg(not(windows))]
pub(crate) fn nautilus_ext_path(real_home: &RealUserHome) -> PathBuf {
    real_home
        .path()
        .join(".local/share/nautilus-python/extensions/openboxsync_badges.py")
}

#[cfg(not(windows))]
pub(crate) fn nemo_ext_path(real_home: &RealUserHome) -> PathBuf {
    real_home
        .path()
        .join(".local/share/nemo-python/extensions/openboxsync_badges.py")
}

#[cfg(not(windows))]
pub(crate) fn caja_ext_path(real_home: &RealUserHome) -> PathBuf {
    real_home
        .path()
        .join(".local/share/caja-python/extensions/openboxsync_badges.py")
}

#[cfg(any(not(windows), test))]
pub(crate) fn shared_helper_py_path(real_home: &RealUserHome) -> PathBuf {
    real_home
        .path()
        .join(".local/share/openboxsync-badges/openboxsync_badges.py")
}

#[cfg(not(windows))]
pub(crate) fn nemo_actions_dir(real_home: &RealUserHome) -> PathBuf {
    real_home.path().join(".local/share/nemo/actions")
}

/// Filenames of OpenBoxSync's native Cinnamon Nemo `.nemo_action` fallback files installed when
/// `nemo-python` is not installed on Linux Mint, and removed automatically once `nemo-python`
/// is detected or when badges are uninstalled.
#[cfg(any(not(windows), test))]
pub const NEMO_NATIVE_ACTION_FILENAMES: &[&str] = &[
    "openboxsync-01-copy-link.nemo_action",
    "openboxsync-02-open-web.nemo_action",
    "openboxsync-03-keep-offline.nemo_action",
    "openboxsync-04-make-online-only.nemo_action",
    "openboxsync-05-unsync.nemo_action",
    "openboxsync-06-show-unsynced.nemo_action",
    "openboxsync-07-refresh.nemo_action",
    "openboxsync-08-open-folders.nemo_action",
];

/// Renders native Linux Mint Nemo `.nemo_action` files (zero external packages required) mirroring
/// the unified 8-item OpenBoxSync right-click menu.
#[cfg(any(not(windows), test))]
pub fn render_nemo_action_files(
    exec_path: &Path,
    app_paths: &AppPaths,
    real_home: &RealUserHome,
) -> Vec<(&'static str, String)> {
    let cli = build_shell_cli_prefix(exec_path, app_paths, real_home);
    let make_sh_exec = |subcmd: &str, token: &str| {
        let inner = format!("exec {cli} {subcmd} -- \"$@\"").replace('%', "%%");
        let sh_arg = crate::desktop_args::shell_quote_arg(&inner);
        escape_desktop_keyfile_string(&format!("/bin/sh -c {sh_arg} sh {token}"))
    };

    let specs: &[(&str, &str, &str, &str, &str, &str, &str)] = &[
        (
            NEMO_NATIVE_ACTION_FILENAMES[0],
            "OpenBoxSync: Copy Box Link",
            "Copy (or create) the Box shared link, uploading unsynced edits first",
            ICON_COPY_LINK,
            "notnone",
            "share-link --notify",
            "%F",
        ),
        (
            NEMO_NATIVE_ACTION_FILENAMES[1],
            "OpenBoxSync: Open on Box Website",
            "Open the selected synced item(s) directly in your browser on Box",
            ICON_OPEN_WEB,
            "notnone",
            "open-web --notify",
            "%F",
        ),
        (
            NEMO_NATIVE_ACTION_FILENAMES[2],
            "OpenBoxSync: Keep on This PC (Offline)",
            "Download and keep full local copy on this PC",
            ICON_KEEP_OFFLINE,
            "notnone",
            "pin --notify",
            "%F",
        ),
        (
            NEMO_NATIVE_ACTION_FILENAMES[3],
            "OpenBoxSync: Keep Online-Only (0 B Here)",
            "Free local disk space while keeping item visible on demand at 0 B",
            ICON_ONLINE_ONLY,
            "notnone",
            "unpin --notify",
            "%F",
        ),
        (
            NEMO_NATIVE_ACTION_FILENAMES[4],
            "OpenBoxSync: Unsync from This PC (Keep on Box)",
            "Remove clean local copy from this PC and exclude locally while keeping safe on Box",
            ICON_UNSYNC,
            "notnone",
            "unsync --notify",
            "%F",
        ),
        (
            NEMO_NATIVE_ACTION_FILENAMES[5],
            "OpenBoxSync: Show Unsynced Box Folders Here...",
            "List Box cloud folders at this location that are not currently synced to this PC",
            ICON_APP,
            "s",
            "--ui --cloud-here",
            "%F",
        ),
        (
            NEMO_NATIVE_ACTION_FILENAMES[6],
            "OpenBoxSync: Refresh from Box",
            "Refresh only the selected folder or item against Box",
            ICON_REFRESH,
            "notnone",
            "refresh --notify",
            "%F",
        ),
        (
            NEMO_NATIVE_ACTION_FILENAMES[7],
            "OpenBoxSync: Open OpenBoxSync Folders & Cache...",
            "Open My Folders focused on this folder",
            ICON_APP,
            "s",
            "--ui --folders",
            "%F",
        ),
    ];

    specs
        .iter()
        .map(
            |&(filename, name, comment, icon, selection, subcmd, token)| {
                let exec_val = make_sh_exec(subcmd, token);
                let content = format!(
                    "[Nemo Action]\n\
                 Active=true\n\
                 Name={name}\n\
                 Comment={comment}\n\
                 Exec={exec_val}\n\
                 Icon-Name={icon}\n\
                 Selection={selection}\n\
                 Extensions=any;\n\
                 Quote=double\n\
                 EscapeSpaces=false\n"
                );
                (filename, content)
            },
        )
        .collect()
}

#[cfg(not(windows))]
pub(crate) fn has_any_native_nemo_action(real_home: &RealUserHome) -> bool {
    let dir = nemo_actions_dir(real_home);
    NEMO_NATIVE_ACTION_FILENAMES
        .iter()
        .any(|name| dir.join(name).is_file())
}

#[cfg(not(windows))]
pub(crate) fn remove_native_nemo_actions(real_home: &RealUserHome) -> Vec<PathBuf> {
    let dir = nemo_actions_dir(real_home);
    let mut removed = Vec::new();
    for name in NEMO_NATIVE_ACTION_FILENAMES {
        let p = dir.join(name);
        if p.exists() && fs::remove_file(&p).is_ok() {
            removed.push(p);
        }
    }
    removed
}
