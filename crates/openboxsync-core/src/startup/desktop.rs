use super::mounts::normalize_lexical_path;
use super::{StartupError, EMBEDDED_APP_ICON_SVG, STATE_ICON_FILENAME};
use crate::db::StateStore;
use crate::paths::{write_file_atomic_preserve_dir, RealUserHome};
use crate::platform::read_host_machine_id_platform;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Reads a trimmed machine ID from `path`.
pub fn read_machine_id_from(path: &Path) -> io::Result<String> {
    let raw = fs::read_to_string(path)?;
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("machine-id file is empty: {}", path.display()),
        ));
    }
    Ok(trimmed)
}

/// Reads the host machine ID (`/etc/machine-id` on Linux, `MachineGuid` registry value on Windows).
pub fn read_host_machine_id() -> io::Result<String> {
    read_host_machine_id_platform()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AutostartAction {
    DisabledNoOp,
    Created(PathBuf),
    Updated {
        path: PathBuf,
        old_exec: Option<String>,
        new_exec: String,
    },
    UpToDate(PathBuf),
    Removed(PathBuf),
    SkippedNoExecPath,
}

fn format_desktop_exec_value(exec_path: &Path) -> String {
    crate::desktop_args::desktop_format_exec_program(exec_path)
}

fn desktop_needs_explicit_home_arg(
    exec_path: &Path,
    state_root: Option<&Path>,
    real_home: Option<&RealUserHome>,
) -> Option<String> {
    let sr = state_root?;
    if let Some(rh) = real_home {
        if sr == rh.default_non_portable_state_root() {
            return None;
        }
    }
    if sr
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name == ".AppImage.home" || name.ends_with(".AppImage.home"))
    {
        return None;
    }
    let mut portable_home_os = exec_path.as_os_str().to_os_string();
    portable_home_os.push(".home");
    if Path::new(&portable_home_os) == sr {
        return None;
    }
    Some(crate::desktop_args::desktop_quote_exec_arg(
        &sr.to_string_lossy(),
    ))
}

fn format_desktop_exec_prefix(
    exec_path: &Path,
    state_root: Option<&Path>,
    real_home: Option<&RealUserHome>,
) -> String {
    let exec_val = format_desktop_exec_value(exec_path);
    match desktop_needs_explicit_home_arg(exec_path, state_root, real_home) {
        Some(home_q) => format!("{exec_val} --home {home_q}"),
        None => exec_val,
    }
}

pub fn render_autostart_desktop(exec_path: &Path) -> String {
    render_autostart_desktop_with_state_root(exec_path, None, None)
}

pub fn render_autostart_desktop_with_state_root(
    exec_path: &Path,
    state_root: Option<&Path>,
    real_home: Option<&RealUserHome>,
) -> String {
    let cli_prefix = format_desktop_exec_prefix(exec_path, state_root, real_home);
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=OpenBoxSync\n\
         Comment=OpenBoxSync Background Sync Daemon & System Tray (Unofficial Box Client)\n\
         Exec={cli_prefix}\n\
         Terminal=false\n\
         X-GNOME-Autostart-enabled=true\n\
         StartupNotify=false\n"
    )
}

/// Writes the embedded OpenBoxSync SVG icon inside `state_root/openboxsync.svg` (`0644`) so
/// `~/.local/share/applications/openboxsync.desktop` displays the real OpenBoxSync icon in the
/// Start / Application Menu without writing extra files outside `.AppImage.home`.
pub fn ensure_state_icon_svg(state_root: &Path) -> io::Result<PathBuf> {
    let icon_path = state_root.join(STATE_ICON_FILENAME);
    if fs::read_to_string(&icon_path).ok().as_deref() != Some(EMBEDDED_APP_ICON_SVG) {
        write_file_atomic_preserve_dir(&icon_path, EMBEDDED_APP_ICON_SVG.as_bytes(), 0o644)?;
    }
    Ok(icon_path)
}

pub fn render_application_desktop(exec_path: &Path) -> String {
    render_application_desktop_with_icon(exec_path, None)
}

pub fn render_application_desktop_with_icon(exec_path: &Path, icon_path: Option<&Path>) -> String {
    render_application_desktop_with_options(exec_path, icon_path, None, None)
}

pub fn render_application_desktop_with_options(
    exec_path: &Path,
    icon_path: Option<&Path>,
    state_root: Option<&Path>,
    real_home: Option<&RealUserHome>,
) -> String {
    let cli_prefix = format_desktop_exec_prefix(exec_path, state_root, real_home);
    let icon_val = icon_path
        .map(|p| crate::desktop_args::escape_desktop_keyfile_string(&p.to_string_lossy()))
        .unwrap_or_else(|| "folder-cloud".to_string());
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=OpenBoxSync\n\
         Comment=Unofficial Portable Linux Sync Client for Box\n\
         Exec={cli_prefix} --ui --folders\n\
         Icon={icon_val}\n\
         StartupWMClass=openboxsync\n\
         Terminal=false\n\
         Categories=Network;FileTransfer;Utility;\n\
         StartupNotify=true\n\
         Actions=StartDaemon;Setup;Conflicts;Recovery;QuitDaemon;\n\
         \n\
         [Desktop Action StartDaemon]\n\
         Name=Start Background Sync Daemon\n\
         Exec={cli_prefix}\n\
         \n\
         [Desktop Action Setup]\n\
         Name=Open Setup Wizard\n\
         Exec={cli_prefix} --ui --setup\n\
         \n\
         [Desktop Action Conflicts]\n\
         Name=Resolve Conflicts\n\
         Exec={cli_prefix} --ui --conflicts\n\
         \n\
         [Desktop Action Recovery]\n\
         Name=Open Safety Recovery\n\
         Exec={cli_prefix} --ui --recovery\n\
         \n\
         [Desktop Action QuitDaemon]\n\
         Name=Quit OpenBoxSync Daemon\n\
         Exec={cli_prefix} quit\n"
    )
}

fn extract_desktop_exec(contents: &str) -> Option<String> {
    contents.lines().find_map(|line| {
        let trimmed = line.trim();
        trimmed.strip_prefix("Exec=").map(|v| v.trim().to_string())
    })
}

fn heal_desktop_file(
    desktop_path: PathBuf,
    expected_exec: String,
    _expected_icon: Option<&str>,
    rendered: String,
) -> io::Result<AutostartAction> {
    if !desktop_path.exists() {
        write_file_atomic_preserve_dir(&desktop_path, rendered.as_bytes(), 0o644)?;
        return Ok(AutostartAction::Created(desktop_path));
    }

    let existing = fs::read_to_string(&desktop_path)?;
    if existing == rendered {
        return Ok(AutostartAction::UpToDate(desktop_path));
    }
    let old_exec = extract_desktop_exec(&existing);

    write_file_atomic_preserve_dir(&desktop_path, rendered.as_bytes(), 0o644)?;
    Ok(AutostartAction::Updated {
        path: desktop_path,
        old_exec,
        new_exec: expected_exec,
    })
}

/// Checks and self-heals autostart when `enabled == true`
/// (`~/.config/autostart/openboxsync.desktop` on Unix; `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\OpenBoxSync` on Windows).
/// When `enabled == false`, performs zero writes outside the state root.
pub fn heal_autostart_entry(
    real_home: &RealUserHome,
    enabled: bool,
    current_exec: Option<&Path>,
) -> io::Result<AutostartAction> {
    heal_autostart_entry_with_state_root(real_home, enabled, current_exec, None)
}

/// Returns `true` when `exec_path` points to the ephemeral AppImage runtime copy inside
/// `<state_root>/runtime/` (which must never be persisted into autostart, desktop shortcuts, or
/// self-update targets).
pub fn is_runtime_copy_executable(exec_path: &Path, state_root: Option<&Path>) -> bool {
    let norm_exec = normalize_lexical_path(exec_path);
    if let Some(sr) = state_root {
        let runtime_dir = normalize_lexical_path(&sr.join("runtime"));
        if norm_exec.starts_with(&runtime_dir) {
            return true;
        }
    }
    if let Some(parent) = norm_exec.parent() {
        if parent.file_name().and_then(|n| n.to_str()) == Some("runtime") {
            if let Some(grandparent) = parent.parent() {
                if grandparent.join("state.sqlite").exists()
                    || grandparent.join("run.lock").exists()
                    || grandparent.join("auth").is_dir()
                {
                    return true;
                }
            }
        }
    }
    false
}

pub fn heal_autostart_entry_with_state_root(
    real_home: &RealUserHome,
    enabled: bool,
    current_exec: Option<&Path>,
    state_root: Option<&Path>,
) -> io::Result<AutostartAction> {
    if !enabled {
        return Ok(AutostartAction::DisabledNoOp);
    }

    let Some(exec_path) = current_exec.filter(|p| !is_runtime_copy_executable(p, state_root))
    else {
        return Ok(AutostartAction::SkippedNoExecPath);
    };

    #[cfg(windows)]
    {
        let home_suffix =
            match desktop_needs_explicit_home_arg(exec_path, state_root, Some(real_home)) {
                Some(_) => state_root
                    .map(|sr| format!(" --home \"{}\"", sr.display()))
                    .unwrap_or_default(),
                None => String::new(),
            };
        let expected_cmd = format!(
            "\"{}\"{home_suffix} --no-ui-on-startup",
            exec_path.display()
        );
        let reg_marker =
            PathBuf::from(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\OpenBoxSync");
        match crate::platform::read_windows_autostart_value() {
            None => {
                crate::platform::write_windows_autostart_value(&expected_cmd)?;
                Ok(AutostartAction::Created(reg_marker))
            }
            Some(existing) if existing == expected_cmd => Ok(AutostartAction::UpToDate(reg_marker)),
            Some(existing) => {
                crate::platform::write_windows_autostart_value(&expected_cmd)?;
                Ok(AutostartAction::Updated {
                    path: reg_marker,
                    old_exec: Some(existing),
                    new_exec: expected_cmd,
                })
            }
        }
    }

    #[cfg(not(windows))]
    {
        let desktop_path = real_home.autostart_desktop_path();
        let expected_exec = format_desktop_exec_prefix(exec_path, state_root, Some(real_home));
        let rendered =
            render_autostart_desktop_with_state_root(exec_path, state_root, Some(real_home));
        heal_desktop_file(desktop_path, expected_exec, None, rendered)
    }
}

/// Explicitly toggles "Start on Login" in SQLite and creates/updates or removes the OS autostart entry.
pub fn set_autostart_enabled(
    store: &StateStore,
    real_home: &RealUserHome,
    exec_path: &Path,
    enabled: bool,
) -> Result<AutostartAction, StartupError> {
    store.set_autostart_enabled_meta(enabled)?;
    let state_root = store.state_root_dir();
    if enabled {
        Ok(heal_autostart_entry_with_state_root(
            real_home,
            true,
            Some(exec_path),
            state_root.as_deref(),
        )?)
    } else {
        #[cfg(windows)]
        {
            let _ = (real_home, exec_path);
            let reg_marker =
                PathBuf::from(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\OpenBoxSync");
            if crate::platform::remove_windows_autostart_value()? {
                Ok(AutostartAction::Removed(reg_marker))
            } else {
                Ok(AutostartAction::DisabledNoOp)
            }
        }
        #[cfg(not(windows))]
        {
            let desktop_path = real_home.autostart_desktop_path();
            if desktop_path.exists() {
                fs::remove_file(&desktop_path)?;
                Ok(AutostartAction::Removed(desktop_path))
            } else {
                Ok(AutostartAction::DisabledNoOp)
            }
        }
    }
}

/// Checks and self-heals `~/.local/share/applications/openboxsync.desktop` when `enabled == true`.
/// Strictly opt-in: when `enabled == false`, performs zero filesystem writes outside `.AppImage.home`.
pub fn heal_desktop_shortcut_entry(
    real_home: &RealUserHome,
    enabled: bool,
    current_exec: Option<&Path>,
) -> io::Result<AutostartAction> {
    heal_desktop_shortcut_entry_with_state_root(real_home, enabled, current_exec, None)
}

pub fn heal_desktop_shortcut_entry_with_state_root(
    real_home: &RealUserHome,
    enabled: bool,
    current_exec: Option<&Path>,
    state_root: Option<&Path>,
) -> io::Result<AutostartAction> {
    if !enabled {
        return Ok(AutostartAction::DisabledNoOp);
    }

    let Some(exec_path) = current_exec.filter(|p| !is_runtime_copy_executable(p, state_root))
    else {
        return Ok(AutostartAction::SkippedNoExecPath);
    };

    let icon_path = state_root.and_then(|sr| ensure_state_icon_svg(sr).ok());
    let expected_icon_str = icon_path
        .as_ref()
        .map(|p| crate::desktop_args::escape_desktop_keyfile_string(&p.to_string_lossy()));
    let desktop_path = real_home.application_desktop_path();
    let expected_exec = format!(
        "{} --ui --folders",
        format_desktop_exec_prefix(exec_path, state_root, Some(real_home))
    );
    let rendered = render_application_desktop_with_options(
        exec_path,
        icon_path.as_deref(),
        state_root,
        Some(real_home),
    );
    heal_desktop_file(
        desktop_path,
        expected_exec,
        expected_icon_str.as_deref(),
        rendered,
    )
}

/// Explicitly toggles the opt-in `~/.local/share/applications/openboxsync.desktop` launcher shortcut
/// in SQLite and creates/updates or removes the `.desktop` file.
pub fn set_desktop_shortcut_enabled(
    store: &StateStore,
    real_home: &RealUserHome,
    exec_path: &Path,
    enabled: bool,
) -> Result<AutostartAction, StartupError> {
    store.set_desktop_shortcut_enabled_meta(enabled)?;
    let state_root = store.state_root_dir();
    if enabled {
        Ok(heal_desktop_shortcut_entry_with_state_root(
            real_home,
            true,
            Some(exec_path),
            state_root.as_deref(),
        )?)
    } else {
        let desktop_path = real_home.application_desktop_path();
        if desktop_path.exists() {
            fs::remove_file(&desktop_path)?;
            Ok(AutostartAction::Removed(desktop_path))
        } else {
            Ok(AutostartAction::DisabledNoOp)
        }
    }
}

