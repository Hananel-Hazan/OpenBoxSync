//! Shared scalable emblem and brand icons plus cross-desktop icon cache refreshes.

#[cfg(not(windows))]
use crate::paths::{sanitize_host_command_env, write_file_atomic_preserve_dir, RealUserHome};
#[cfg(not(windows))]
use crate::startup::EMBEDDED_APP_ICON_SVG;
#[cfg(not(windows))]
use std::io;
#[cfg(not(windows))]
use std::path::{Path, PathBuf};
#[cfg(not(windows))]
use std::process::Stdio;

/// Cross-desktop FreeDesktop icon names verified across Adwaita, Yaru, Mint-Y, MATE,
/// Elementary-Xfce, and KDE Breeze.
#[cfg(any(not(windows), test))]
pub(crate) const ICON_APP: &str = "openboxsync";
#[cfg(any(not(windows), test))]
pub(crate) const ICON_COPY_LINK: &str = "insert-link";
#[cfg(any(not(windows), test))]
pub(crate) const ICON_OPEN_WEB: &str = "go-jump";
#[cfg(any(not(windows), test))]
pub(crate) const ICON_KEEP_OFFLINE: &str = "emblem-openboxsync-offline";
#[cfg(any(not(windows), test))]
pub(crate) const ICON_ONLINE_ONLY: &str = "emblem-openboxsync-online-only";
#[cfg(any(not(windows), test))]
pub(crate) const ICON_UNSYNC: &str = "list-remove";
#[cfg(any(not(windows), test))]
pub(crate) const ICON_REFRESH: &str = "emblem-openboxsync-syncing";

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
pub(crate) const CUSTOM_EMBLEM_SVGS: &[(&str, &str)] = &[
    ("emblem-openboxsync-online-only.svg", EMBLEM_ONLINE_ONLY_SVG),
    ("emblem-openboxsync-offline.svg", EMBLEM_OFFLINE_SVG),
    (
        "emblem-openboxsync-partial-offline.svg",
        EMBLEM_PARTIAL_OFFLINE_SVG,
    ),
    ("emblem-openboxsync-syncing.svg", EMBLEM_SYNCING_SVG),
    ("emblem-openboxsync-error.svg", EMBLEM_ERROR_SVG),
];

#[cfg(not(windows))]
pub(crate) fn emblems_dir(real_home: &RealUserHome) -> PathBuf {
    real_home
        .path()
        .join(".local/share/icons/hicolor/scalable/emblems")
}

#[cfg(not(windows))]
pub(crate) fn app_icons_dir(real_home: &RealUserHome) -> PathBuf {
    real_home
        .path()
        .join(".local/share/icons/hicolor/scalable/apps")
}

#[cfg(not(windows))]
pub(crate) fn app_icon_svg_path(real_home: &RealUserHome) -> PathBuf {
    app_icons_dir(real_home).join("openboxsync.svg")
}

#[cfg(not(windows))]
pub(crate) fn hicolor_icon_cache_path(real_home: &RealUserHome) -> PathBuf {
    real_home
        .path()
        .join(".local/share/icons/hicolor/icon-theme.cache")
}

/// Installs all 5 scalable status emblem SVGs plus `openboxsync.svg` into the user's `hicolor`
/// icon theme so Dolphin, Nautilus, Nemo, Caja, and Thunar render crisp icons across every theme.
#[cfg(not(windows))]
pub(crate) fn install_hicolor_icons(
    real_home: &RealUserHome,
    written_files: &mut Vec<PathBuf>,
) -> io::Result<()> {
    let emb_dir = emblems_dir(real_home);
    for (filename, svg) in CUSTOM_EMBLEM_SVGS {
        let p = emb_dir.join(filename);
        write_file_atomic_preserve_dir(&p, svg.as_bytes(), 0o644)?;
        written_files.push(p);
    }
    let app_icon = app_icon_svg_path(real_home);
    write_file_atomic_preserve_dir(&app_icon, EMBEDDED_APP_ICON_SVG.as_bytes(), 0o644)?;
    written_files.push(app_icon);
    Ok(())
}

#[cfg(not(windows))]
pub(crate) fn are_hicolor_icons_present(real_home: &RealUserHome) -> bool {
    let emb_dir = emblems_dir(real_home);
    CUSTOM_EMBLEM_SVGS
        .iter()
        .all(|(name, _)| emb_dir.join(name).is_file())
        && app_icon_svg_path(real_home).is_file()
}

#[cfg(not(windows))]
pub(crate) fn managed_icon_paths(real_home: &RealUserHome) -> Vec<PathBuf> {
    let emb_dir = emblems_dir(real_home);
    let mut paths: Vec<PathBuf> = CUSTOM_EMBLEM_SVGS
        .iter()
        .map(|(name, _)| emb_dir.join(name))
        .collect();
    paths.push(app_icon_svg_path(real_home));
    paths.push(hicolor_icon_cache_path(real_home));
    paths
}

/// Best-effort refreshes KDE sycoca and GTK3/GTK4 icon-theme caches via sanitized host env.
#[cfg(not(windows))]
pub(crate) fn refresh_host_desktop_caches(real_home: &RealUserHome, state_root: &Path) {
    let mut kcmd = std::process::Command::new("kbuildsycoca6");
    kcmd.arg("--noincremental")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    sanitize_host_command_env(&mut kcmd, real_home, Some(state_root));
    let _ = kcmd.status();

    let hicolor_dir = real_home.path().join(".local/share/icons/hicolor");
    if hicolor_dir.is_dir() {
        for cache_bin in ["gtk-update-icon-cache", "gtk4-update-icon-cache"] {
            let mut gcmd = std::process::Command::new(cache_bin);
            gcmd.args(["-f", "-t"])
                .arg(&hicolor_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            sanitize_host_command_env(&mut gcmd, real_home, Some(state_root));
            if gcmd.status().is_ok_and(|s| s.success()) {
                break;
            }
        }
    }
}
