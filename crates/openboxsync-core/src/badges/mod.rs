//! Opt-in cross-desktop file manager status badges & right-click context menu integrations
//! (KDE Dolphin, GNOME Files/Nautilus, Cinnamon Nemo, MATE Caja, XFCE Thunar, and Windows Explorer).

mod detect;
mod gtk_fm;
mod icons;
mod kde;
mod thunar;

#[cfg(test)]
mod tests;

pub use detect::{detect_host_file_managers, HostFileManagerCapabilities};
pub use gtk_fm::EMBEDDED_PYTHON_BADGES_EXT;
#[cfg(any(not(windows), test))]
pub use gtk_fm::{render_nemo_action_files, NEMO_NATIVE_ACTION_FILENAMES};
pub use kde::{
    discover_dolphin_plugin_so, render_kde_service_menu, DOLPHIN_PLUGIN_SO_FILENAME,
    EMBEDDED_DOLPHIN_CMAKE, EMBEDDED_DOLPHIN_CPP, EMBEDDED_DOLPHIN_H, EMBEDDED_DOLPHIN_JSON,
};
pub use thunar::{strip_openboxsync_thunar_actions, upsert_openboxsync_thunar_actions};

use crate::db::{DbError, StateStore};
#[cfg(any(not(windows), test))]
use crate::desktop_args::shell_quote_arg;
use crate::desktop_args::{desktop_format_exec_program, desktop_quote_exec_arg};
use crate::ipc::{BadgeIntegrationTargetDto, BadgesStatusDto};
#[cfg(target_os = "linux")]
use crate::paths::sanitize_host_command_env;
use crate::paths::{write_file_atomic_preserve_dir, AppPaths, RealUserHome};
#[cfg(not(windows))]
use crate::startup::{effective_sync_root_path, ensure_state_icon_svg};
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Stdio;
use thiserror::Error;

/// Current schema version of `~/.config/openboxsync/badges.json`.
/// Bumped to `5` for detected-only installation, cross-theme `openboxsync.svg`, Nemo native
/// `.nemo_action` fallback, and clean Thunar submenu labels.
pub const BADGES_CONFIG_SCHEMA_VERSION: u32 = 5;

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
    /// When `true`, installs all five Linux file-manager targets regardless of host detection.
    /// Defaults to `false` (install only file managers detected on the local computer).
    pub install_all_targets: bool,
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
    #[serde(default)]
    pub installed_targets: Vec<String>,
    #[serde(default)]
    pub detected_signature: String,
    #[serde(default)]
    pub install_all_targets: bool,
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

pub(crate) fn badges_config_path(real_home: &RealUserHome) -> PathBuf {
    real_home.path().join(".config/openboxsync/badges.json")
}

#[cfg(windows)]
pub(crate) fn windows_explorer_manifest_path(real_home: &RealUserHome) -> PathBuf {
    real_home
        .path()
        .join(".config/openboxsync/windows-explorer-menu.json")
}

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

pub(crate) fn build_desktop_cli_prefix(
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
pub(crate) fn build_shell_cli_prefix(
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

/// Inspects current installation status of all opt-in file manager badge & menu integrations
/// inside `real_home` without writing any files.
pub fn query_file_manager_badges_status(
    store: Option<&StateStore>,
    app_paths: &AppPaths,
    real_home: &RealUserHome,
) -> BadgesStatusDto {
    let caps = detect_host_file_managers(real_home);
    query_file_manager_badges_status_with_caps(store, app_paths, real_home, &caps)
}

/// Deterministic variant of [`query_file_manager_badges_status`] taking explicit host capabilities.
pub fn query_file_manager_badges_status_with_caps(
    store: Option<&StateStore>,
    app_paths: &AppPaths,
    real_home: &RealUserHome,
    caps: &HostFileManagerCapabilities,
) -> BadgesStatusDto {
    let enabled_meta = store
        .and_then(|s| s.file_manager_badges_enabled().ok())
        .unwrap_or(false);

    let cfg_path = badges_config_path(real_home);

    #[cfg(not(windows))]
    let (any_installed, dolphin_so_installed, targets) = {
        let kde_menu = kde::kde_service_menu_path(real_home);
        let dolphin_so = kde::dolphin_plugin_target_path(real_home);
        let nautilus_py = gtk_fm::nautilus_ext_path(real_home);
        let nemo_py = gtk_fm::nemo_ext_path(real_home);
        let nemo_native = gtk_fm::has_any_native_nemo_action(real_home);
        let caja_py = gtk_fm::caja_ext_path(real_home);
        let helper_py = gtk_fm::shared_helper_py_path(real_home);
        let uca = thunar::thunar_uca_path(real_home);

        let thunar_installed = fs::read_to_string(&uca)
            .map(|s| s.contains("<unique-id>openboxsync-"))
            .unwrap_or(false);
        let dolphin_so_installed = dolphin_so.is_file();
        let kde_installed = kde_menu.is_file();
        let nautilus_installed = nautilus_py.is_file();
        let nemo_installed = nemo_py.is_file() || nemo_native;
        let caja_installed = caja_py.is_file();

        let any_installed = cfg_path.is_file()
            || kde_installed
            || dolphin_so_installed
            || nautilus_installed
            || nemo_installed
            || caja_installed
            || thunar_installed;

        let dolphin_note = if dolphin_so_installed {
            Some(
                "KF6 KOverlayIconPlugin + KDE Service Menu ready (restart Dolphin if open)"
                    .to_string(),
            )
        } else if kde_installed {
            Some(
                "KDE Service Menu installed (install KF6 dev packages or bundled .so for live Dolphin overlays)"
                    .to_string(),
            )
        } else if !caps.dolphin_installed {
            Some("Dolphin not detected on this PC".to_string())
        } else {
            None
        };

        let nautilus_note = if !caps.nautilus_installed && !nautilus_installed {
            Some("GNOME Files (Nautilus) not detected on this PC".to_string())
        } else if caps.nautilus_python_available {
            Some(
                "Badges + right-click submenu ready (restart GNOME Files with `nautilus -q`)"
                    .to_string(),
            )
        } else {
            Some(
                "Install `python3-nautilus` (Ubuntu/Debian) or `nautilus-python` (Fedora/Arch), then run `nautilus -q`"
                    .to_string(),
            )
        };

        let nemo_note = if !caps.nemo_installed && !nemo_installed {
            Some("Cinnamon (Nemo) not detected on this PC".to_string())
        } else if caps.nemo_python_available {
            Some("Badges + right-click submenu ready (restart Nemo with `nemo -q`)".to_string())
        } else if nemo_native {
            Some(
                "Native right-click actions ready; install `nemo-python` for live status badges too"
                    .to_string(),
            )
        } else {
            Some(
                "Native right-click actions available; install `nemo-python` (Linux Mint/Ubuntu/Debian) for live status badges"
                    .to_string(),
            )
        };

        let caja_note = if !caps.caja_installed && !caja_installed {
            Some("MATE (Caja) not detected on this PC".to_string())
        } else if caps.caja_python_available {
            Some("Badges + right-click submenu ready (restart Caja with `caja -q`)".to_string())
        } else {
            Some(
                "Install `python3-caja` (Ubuntu MATE/Debian) or `python-caja` (Fedora/Arch), then run `caja -q`"
                    .to_string(),
            )
        };

        let thunar_note = if !caps.thunar_installed && !thunar_installed {
            Some("XFCE (Thunar) not detected on this PC".to_string())
        } else if caps.gio_available && caps.python3_available {
            Some(
                "Right-click submenu + event-driven GIO status emblems ready (restart Thunar with `thunar -q`)"
                    .to_string(),
            )
        } else {
            Some(
                "Right-click submenu installed (install `python3` and `gio` for status emblems)"
                    .to_string(),
            )
        };

        let mut nemo_paths = Vec::new();
        if nemo_py.is_file() || !nemo_native {
            nemo_paths.push(nemo_py.display().to_string());
        }
        if nemo_native {
            nemo_paths.push(gtk_fm::nemo_actions_dir(real_home).display().to_string());
        }

        let targets = vec![
            BadgeIntegrationTargetDto {
                id: "dolphin".to_string(),
                label: "KDE Plasma 6 Dolphin".to_string(),
                installed: kde_installed,
                detected: caps.dolphin_installed,
                ready: kde_installed && dolphin_so_installed,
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
                detected: caps.nautilus_installed,
                ready: nautilus_installed && caps.nautilus_python_available,
                paths: vec![nautilus_py.display().to_string()],
                note: nautilus_note,
            },
            BadgeIntegrationTargetDto {
                id: "nemo".to_string(),
                label: "Cinnamon (Nemo)".to_string(),
                installed: nemo_installed,
                detected: caps.nemo_installed,
                ready: (nemo_py.is_file() && caps.nemo_python_available) || nemo_native,
                paths: nemo_paths,
                note: nemo_note,
            },
            BadgeIntegrationTargetDto {
                id: "caja".to_string(),
                label: "MATE (Caja)".to_string(),
                installed: caja_installed,
                detected: caps.caja_installed,
                ready: caja_installed && caps.caja_python_available,
                paths: vec![caja_py.display().to_string()],
                note: caja_note,
            },
            BadgeIntegrationTargetDto {
                id: "thunar".to_string(),
                label: "XFCE (Thunar)".to_string(),
                installed: thunar_installed && helper_py.is_file(),
                detected: caps.thunar_installed,
                ready: thunar_installed
                    && helper_py.is_file()
                    && caps.gio_available
                    && caps.python3_available,
                paths: vec![uca.display().to_string(), helper_py.display().to_string()],
                note: thunar_note,
            },
        ];
        (any_installed, dolphin_so_installed, targets)
    };

    #[cfg(windows)]
    let (any_installed, dolphin_so_installed, targets) = {
        let _ = caps;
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
            detected: true,
            ready: hkcu_installed || manifest_present,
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

/// Installs opt-in file manager badges and context menu actions inside `real_home`.
/// By default (`options.install_all_targets == false`), installs only for file managers detected
/// on the local computer; pass `install_all_targets: true` (`--all`) to install all five Linux targets.
pub fn install_file_manager_badges(
    store: Option<&StateStore>,
    app_paths: &AppPaths,
    real_home: &RealUserHome,
    exec_path: &Path,
    options: &BadgesInstallOptions,
) -> Result<BadgesInstallReport, BadgesError> {
    let caps = detect_host_file_managers(real_home);
    install_file_manager_badges_with_caps(store, app_paths, real_home, exec_path, options, &caps)
}

/// Deterministic variant of [`install_file_manager_badges`] taking explicit host capabilities.
pub fn install_file_manager_badges_with_caps(
    store: Option<&StateStore>,
    app_paths: &AppPaths,
    real_home: &RealUserHome,
    exec_path: &Path,
    options: &BadgesInstallOptions,
    caps: &HostFileManagerCapabilities,
) -> Result<BadgesInstallReport, BadgesError> {
    let mut written_files = Vec::new();

    let cfg_path = badges_config_path(real_home);
    let prev_cfg: Option<BadgesRuntimeConfig> = fs::read_to_string(&cfg_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());

    #[cfg(not(windows))]
    let (thunar_uca_created, dolphin_plugin_installed, installed_targets) = {
        let want_all = options.install_all_targets;
        let want_dolphin =
            want_all || caps.dolphin_installed || options.dolphin_plugin_so_override.is_some();
        let want_nautilus = want_all || caps.nautilus_installed;
        let want_nemo = want_all || caps.nemo_installed;
        let want_caja = want_all || caps.caja_installed;
        let want_thunar = want_all || caps.thunar_installed;

        let mut installed_targets: Vec<String> = Vec::new();

        // 1. Custom scalable SVG emblems + `openboxsync.svg` app icon
        icons::install_hicolor_icons(real_home, &mut written_files)?;

        // 2. KDE Dolphin service menu + optional KF6 `KOverlayIconPlugin` `.so`
        let mut dolphin_plugin_installed = false;
        if want_dolphin {
            let icon_path = ensure_state_icon_svg(app_paths.root()).ok();
            let kde_menu_path = kde::kde_service_menu_path(real_home);
            let kde_menu =
                kde::render_kde_service_menu(exec_path, app_paths, real_home, icon_path.as_deref());
            write_file_atomic_preserve_dir(&kde_menu_path, kde_menu.as_bytes(), 0o755)?;
            written_files.push(kde_menu_path);
            installed_targets.push("dolphin".to_string());

            let source_so = options
                .dolphin_plugin_so_override
                .clone()
                .filter(|p| p.is_file())
                .or_else(|| kde::discover_dolphin_plugin_so(Some(exec_path)));
            if let Some(src_so) = source_so {
                let dst_so = kde::dolphin_plugin_target_path(real_home);
                if src_so != dst_so {
                    let so_bytes = fs::read(&src_so)?;
                    write_file_atomic_preserve_dir(&dst_so, &so_bytes, 0o755)?;
                }
                written_files.push(dst_so);
                dolphin_plugin_installed = true;
            } else if options.refresh_desktop_caches {
                if let Some(compiled_bytes) =
                    kde::try_compile_dolphin_plugin_on_host(real_home, app_paths.root())
                {
                    let dst_so = kde::dolphin_plugin_target_path(real_home);
                    write_file_atomic_preserve_dir(&dst_so, &compiled_bytes, 0o755)?;
                    written_files.push(dst_so);
                    dolphin_plugin_installed = true;
                }
            }

            if dolphin_plugin_installed {
                let plasma_sh = kde::plasma_env_script_path(real_home);
                write_file_atomic_preserve_dir(
                    &plasma_sh,
                    kde::render_plasma_env_script().as_bytes(),
                    0o644,
                )?;
                written_files.push(plasma_sh);

                let env_conf = kde::systemd_env_conf_path(real_home);
                write_file_atomic_preserve_dir(
                    &env_conf,
                    kde::render_systemd_env_conf().as_bytes(),
                    0o644,
                )?;
                written_files.push(env_conf);
            }
        }

        // 3. GNOME Files (Nautilus), Cinnamon (Nemo), and MATE (Caja) Python extensions
        if want_nautilus {
            let p = gtk_fm::nautilus_ext_path(real_home);
            write_file_atomic_preserve_dir(&p, EMBEDDED_PYTHON_BADGES_EXT.as_bytes(), 0o644)?;
            written_files.push(p);
            installed_targets.push("nautilus".to_string());
        }
        if want_nemo {
            let p = gtk_fm::nemo_ext_path(real_home);
            write_file_atomic_preserve_dir(&p, EMBEDDED_PYTHON_BADGES_EXT.as_bytes(), 0o644)?;
            written_files.push(p);
            if caps.nemo_python_available {
                // `nemo-python` is available: remove any native `.nemo_action` fallback files so
                // Nemo shows one clean synced-folder-aware submenu plus live status emblems.
                let _ = gtk_fm::remove_native_nemo_actions(real_home);
                prune_empty_ancestors(&gtk_fm::nemo_actions_dir(real_home), real_home.path());
            } else {
                // Fresh Linux Mint without `nemo-python`: install native `.nemo_action` files so
                // right-click actions work out of the box with zero extra packages.
                let actions_dir = gtk_fm::nemo_actions_dir(real_home);
                for (filename, content) in
                    gtk_fm::render_nemo_action_files(exec_path, app_paths, real_home)
                {
                    let dst = actions_dir.join(filename);
                    write_file_atomic_preserve_dir(&dst, content.as_bytes(), 0o644)?;
                    written_files.push(dst);
                }
            }
            installed_targets.push("nemo".to_string());
        }
        if want_caja {
            let p = gtk_fm::caja_ext_path(real_home);
            write_file_atomic_preserve_dir(&p, EMBEDDED_PYTHON_BADGES_EXT.as_bytes(), 0o644)?;
            written_files.push(p);
            installed_targets.push("caja".to_string());
        }

        // 4. Shared Python/GIO helper + reversible XFCE Thunar `uca.xml` actions
        let mut thunar_uca_created = prev_cfg
            .as_ref()
            .map(|prev| prev.thunar_uca_created)
            .unwrap_or(false);
        if want_thunar {
            let helper_path = gtk_fm::shared_helper_py_path(real_home);
            write_file_atomic_preserve_dir(
                &helper_path,
                EMBEDDED_PYTHON_BADGES_EXT.as_bytes(),
                0o755,
            )?;
            written_files.push(helper_path);

            let uca_path = thunar::thunar_uca_path(real_home);
            let existing_uca_xml = fs::read_to_string(&uca_path).ok();
            thunar_uca_created = match (&prev_cfg, &existing_uca_xml) {
                (Some(prev), Some(_)) => prev.thunar_uca_created,
                (Some(prev), None) => prev.thunar_uca_created || true,
                (None, None) => true,
                (None, Some(_)) => false,
            };
            let blocks = thunar::render_thunar_action_blocks(exec_path, app_paths, real_home);
            let merged_uca =
                thunar::upsert_openboxsync_thunar_actions(existing_uca_xml.as_deref(), &blocks);
            write_file_atomic_preserve_dir(&uca_path, merged_uca.as_bytes(), 0o644)?;
            written_files.push(uca_path);
            installed_targets.push("thunar".to_string());
        } else if installed_targets.is_empty() {
            // Minimal desktop with none of the 5 known file managers detected: still install the
            // standalone GIO helper so manual emblem queries work without creating Thunar config.
            let helper_path = gtk_fm::shared_helper_py_path(real_home);
            write_file_atomic_preserve_dir(
                &helper_path,
                EMBEDDED_PYTHON_BADGES_EXT.as_bytes(),
                0o755,
            )?;
            written_files.push(helper_path);
        }

        (
            thunar_uca_created,
            dolphin_plugin_installed,
            installed_targets,
        )
    };

    #[cfg(windows)]
    let (thunar_uca_created, dolphin_plugin_installed, installed_targets) =
        (false, false, vec!["windows_explorer".to_string()]);

    // 5b. Windows File Explorer per-user HKCU cascading right-click menu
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
        version: BADGES_CONFIG_SCHEMA_VERSION,
        app_version: crate::APP_VERSION.to_string(),
        socket_path: app_paths.socket_path().to_string_lossy().into_owned(),
        exec_path: exec_path.to_string_lossy().into_owned(),
        state_root: app_paths.root().to_string_lossy().into_owned(),
        thunar_uca_created,
        badge_epoch: next_epoch,
        installed_targets: installed_targets.clone(),
        detected_signature: caps.signature(),
        install_all_targets: options.install_all_targets,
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
            kde::sync_session_qt_plugin_path(real_home, app_paths.root(), true);
        }
        icons::refresh_host_desktop_caches(real_home, app_paths.root());
        #[cfg(target_os = "linux")]
        if installed_targets.iter().any(|t| t == "thunar") {
            if let Some(st) = store {
                if let Ok(roots) = st.list_sync_roots() {
                    let root_paths: Vec<PathBuf> = roots
                        .iter()
                        .filter(|r| r.enabled)
                        .map(|r| effective_sync_root_path(r).to_path_buf())
                        .collect();
                    thunar::spawn_thunar_gio_emblems_sync(
                        real_home,
                        Some(app_paths.root()),
                        &runtime_cfg.socket_path,
                        &root_paths,
                    );
                }
            }
        }
    }

    let status = query_file_manager_badges_status_with_caps(store, app_paths, real_home, caps);
    Ok(BadgesInstallReport {
        written_files,
        dolphin_plugin_installed,
        status,
    })
}

/// Cleanly removes 100% of OpenBoxSync-managed file manager badge plugins, emblems, env files,
/// native Nemo actions, and context menu entries from `real_home`, preserving any pre-existing
/// user Thunar actions and user GIO emblems, and pruning empty directories.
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
    let prev_cfg = fs::read_to_string(&cfg_path)
        .ok()
        .and_then(|s| serde_json::from_str::<BadgesRuntimeConfig>(&s).ok());
    #[cfg(not(windows))]
    let thunar_uca_created = prev_cfg
        .as_ref()
        .map(|c| c.thunar_uca_created)
        .unwrap_or(false);

    // Clear OpenBoxSync GIO emblems on known synced roots BEFORE deleting the shared Python helper.
    #[cfg(not(windows))]
    if refresh_desktop_caches {
        let thunar_was_used = prev_cfg
            .as_ref()
            .is_some_and(|c| c.installed_targets.iter().any(|t| t == "thunar"))
            || thunar::thunar_uca_path(real_home).is_file();
        if thunar_was_used {
            if let Some(st) = store {
                if let Ok(roots) = st.list_sync_roots() {
                    let root_paths: Vec<PathBuf> = roots
                        .iter()
                        .map(|r| effective_sync_root_path(r).to_path_buf())
                        .collect();
                    thunar::clear_thunar_gio_emblems_for_roots(
                        real_home,
                        app_paths.root(),
                        &root_paths,
                    );
                }
            }
        }
    }

    let mut managed_files: Vec<PathBuf> = vec![cfg_path];
    #[cfg(not(windows))]
    {
        managed_files.extend(icons::managed_icon_paths(real_home));
        managed_files.extend([
            kde::kde_service_menu_path(real_home),
            kde::dolphin_plugin_target_path(real_home),
            kde::plasma_env_script_path(real_home),
            kde::systemd_env_conf_path(real_home),
            gtk_fm::nautilus_ext_path(real_home),
            gtk_fm::nemo_ext_path(real_home),
            gtk_fm::caja_ext_path(real_home),
            gtk_fm::shared_helper_py_path(real_home),
        ]);
        let nemo_dir = gtk_fm::nemo_actions_dir(real_home);
        managed_files.extend(
            gtk_fm::NEMO_NATIVE_ACTION_FILENAMES
                .iter()
                .map(|name| nemo_dir.join(name)),
        );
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
        let uca_path = thunar::thunar_uca_path(real_home);
        if uca_path.is_file() {
            let raw_xml = fs::read_to_string(&uca_path)?;
            let (cleaned, stripped_count) = thunar::strip_openboxsync_thunar_actions(&raw_xml);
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
            icons::emblems_dir(real_home),
            icons::app_icons_dir(real_home),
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
            gtk_fm::nemo_actions_dir(real_home),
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
        kde::sync_session_qt_plugin_path(real_home, app_paths.root(), false);
        icons::refresh_host_desktop_caches(real_home, app_paths.root());
    }

    let status = query_file_manager_badges_status(store, app_paths, real_home);
    Ok(BadgesUninstallReport {
        removed_files,
        updated_files,
        status,
    })
}

/// Bumps `badge_epoch` in `~/.config/openboxsync/badges.json` (ONLY if opt-in badges are already
/// installed), emits a best-effort `org.kde.KDirNotify.FilesChanged` D-Bus signal for Dolphin,
/// triggers event-driven `Gio.FileMonitor` refresh in Nautilus/Nemo/Caja (via the atomic `badges.json`
/// write), and opportunistically updates Thunar GIO emblems when Thunar is installed.
pub fn bump_file_manager_badge_epoch(
    real_home: &RealUserHome,
    state_root: Option<&Path>,
    changed_paths: &[PathBuf],
) {
    let cfg_path = badges_config_path(real_home);
    if !cfg_path.is_file() {
        return;
    }
    let mut thunar_active = false;
    let mut socket_path = String::new();
    if let Ok(raw) = fs::read_to_string(&cfg_path) {
        if let Ok(mut cfg) = serde_json::from_str::<BadgesRuntimeConfig>(&raw) {
            thunar_active = cfg.installed_targets.iter().any(|t| t == "thunar");
            socket_path = cfg.socket_path.clone();
            cfg.badge_epoch = cfg.badge_epoch.saturating_add(1);
            if let Ok(json_bytes) = serde_json::to_vec_pretty(&cfg) {
                let _ = write_file_atomic_preserve_dir(&cfg_path, &json_bytes, 0o644);
            }
        }
    }

    #[cfg(target_os = "linux")]
    if thunar_active && !changed_paths.is_empty() {
        thunar::spawn_thunar_gio_emblems_sync(real_home, state_root, &socket_path, changed_paths);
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
        let _ = (state_root, changed_paths, thunar_active, socket_path);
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

/// Refreshes host desktop icon/menu caches (`kbuildsycoca6`, `gtk-update-icon-cache` /
/// `gtk4-update-icon-cache`, `QT_PLUGIN_PATH`, and initial Thunar GIO emblems) after startup
/// healing repaired or added a file-manager integration.
pub fn refresh_file_manager_badge_caches(
    store: Option<&StateStore>,
    app_paths: &AppPaths,
    real_home: &RealUserHome,
) {
    #[cfg(not(windows))]
    {
        if kde::dolphin_plugin_target_path(real_home).is_file() {
            kde::sync_session_qt_plugin_path(real_home, app_paths.root(), true);
        }
        icons::refresh_host_desktop_caches(real_home, app_paths.root());
        #[cfg(target_os = "linux")]
        {
            let cfg_path = badges_config_path(real_home);
            if let Ok(raw) = fs::read_to_string(&cfg_path) {
                if let Ok(cfg) = serde_json::from_str::<BadgesRuntimeConfig>(&raw) {
                    if cfg.installed_targets.iter().any(|t| t == "thunar") {
                        if let Some(st) = store {
                            if let Ok(roots) = st.list_sync_roots() {
                                let root_paths: Vec<PathBuf> = roots
                                    .iter()
                                    .filter(|r| r.enabled)
                                    .map(|r| effective_sync_root_path(r).to_path_buf())
                                    .collect();
                                thunar::spawn_thunar_gio_emblems_sync(
                                    real_home,
                                    Some(app_paths.root()),
                                    &cfg.socket_path,
                                    &root_paths,
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    #[cfg(windows)]
    {
        let _ = (store, app_paths, real_home);
    }
}

/// Self-heals installed file manager badge configs (`badges.json`, KDE Service Menu, Nautilus/Nemo/Caja
/// extensions, native Nemo actions, and Thunar `uca.xml`) on daemon startup ONLY when `enabled == true`.
/// Also detects newly installed file managers or newly installed Python bindings (`python3-nautilus`,
/// `nemo-python`, `python3-caja`) and heals automatically. Performs zero host writes when `enabled == false`.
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
/// KDE `kbuildsycoca6` / GTK3 & GTK4 `icon-theme.cache` when an upgrade, moved executable, or
/// newly installed file manager triggers healing.
pub fn heal_file_manager_badges_with_cache_refresh(
    store: Option<&StateStore>,
    app_paths: &AppPaths,
    real_home: &RealUserHome,
    enabled: bool,
    current_exec: Option<&Path>,
    refresh_desktop_caches: bool,
) -> Result<bool, BadgesError> {
    let caps = detect_host_file_managers(real_home);
    heal_file_manager_badges_with_caps(
        store,
        app_paths,
        real_home,
        enabled,
        current_exec,
        refresh_desktop_caches,
        &caps,
    )
}

/// Deterministic variant of [`heal_file_manager_badges_with_cache_refresh`] taking explicit host
/// file-manager capabilities so tests can simulate installing a new file manager or binding later.
pub fn heal_file_manager_badges_with_caps(
    store: Option<&StateStore>,
    app_paths: &AppPaths,
    real_home: &RealUserHome,
    enabled: bool,
    current_exec: Option<&Path>,
    refresh_desktop_caches: bool,
    caps: &HostFileManagerCapabilities,
) -> Result<bool, BadgesError> {
    if !enabled {
        return Ok(false);
    }
    let Some(exec_path) = current_exec else {
        return Ok(false);
    };

    let cfg_path = badges_config_path(real_home);
    let mut preserve_install_all = false;
    if let Ok(raw) = fs::read_to_string(&cfg_path) {
        if let Ok(existing) = serde_json::from_str::<BadgesRuntimeConfig>(&raw) {
            preserve_install_all = existing.install_all_targets;

            #[cfg(not(windows))]
            let linux_files_current = {
                let want_all = existing.install_all_targets;
                let want_dolphin = want_all || caps.dolphin_installed;
                let want_nautilus = want_all || caps.nautilus_installed;
                let want_nemo = want_all || caps.nemo_installed;
                let want_caja = want_all || caps.caja_installed;
                let want_thunar = want_all || caps.thunar_installed;

                let kde_ok = if want_dolphin {
                    let icon_path = app_paths.root().join("openboxsync.svg");
                    let expected_kde = kde::render_kde_service_menu(
                        exec_path,
                        app_paths,
                        real_home,
                        icon_path.is_file().then_some(icon_path.as_path()),
                    );
                    fs::read_to_string(kde::kde_service_menu_path(real_home))
                        .ok()
                        .as_deref()
                        == Some(expected_kde.as_str())
                } else {
                    true
                };
                let nautilus_ok = !want_nautilus || gtk_fm::nautilus_ext_path(real_home).is_file();
                let nemo_ok = if want_nemo {
                    gtk_fm::nemo_ext_path(real_home).is_file()
                        && (caps.nemo_python_available
                            != gtk_fm::has_any_native_nemo_action(real_home))
                } else {
                    true
                };
                let caja_ok = !want_caja || gtk_fm::caja_ext_path(real_home).is_file();
                let thunar_ok = if want_thunar {
                    gtk_fm::shared_helper_py_path(real_home).is_file()
                        && fs::read_to_string(thunar::thunar_uca_path(real_home))
                            .map(|s| s.contains("<unique-id>openboxsync-"))
                            .unwrap_or(false)
                } else {
                    true
                };
                icons::are_hicolor_icons_present(real_home)
                    && kde_ok
                    && nautilus_ok
                    && nemo_ok
                    && caja_ok
                    && thunar_ok
                    && existing.detected_signature == caps.signature()
            };
            #[cfg(windows)]
            let linux_files_current = true;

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

            if existing.version >= BADGES_CONFIG_SCHEMA_VERSION
                && existing.exec_path == exec_path.to_string_lossy()
                && existing.socket_path == app_paths.socket_path().to_string_lossy()
                && existing.app_version == crate::APP_VERSION
                && linux_files_current
                && windows_manifest_current
            {
                return Ok(false);
            }
        }
    }

    let _ = install_file_manager_badges_with_caps(
        store,
        app_paths,
        real_home,
        exec_path,
        &BadgesInstallOptions {
            refresh_desktop_caches,
            dolphin_plugin_so_override: None,
            install_all_targets: preserve_install_all,
        },
        caps,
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
