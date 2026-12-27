//! `systemd` user and hardened `--system` backup service unit generation, installation, and healing.

use crate::db::StateStore;
use crate::logging::LogFormat;
use crate::paths::{sanitize_host_command_env, write_file_atomic_preserve_dir, RealUserHome};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const USER_SERVICE_UNIT_NAME: &str = "openboxsync.service";
pub const SYSTEM_SERVICE_UNIT_NAME: &str = "openboxsync-system.service";
pub const USER_WATCHDOG_SERVICE_UNIT_NAME: &str = "openboxsync-watchdog.service";
pub const USER_WATCHDOG_TIMER_UNIT_NAME: &str = "openboxsync-watchdog.timer";
pub const SYSTEM_WATCHDOG_SERVICE_UNIT_NAME: &str = "openboxsync-system-watchdog.service";
pub const SYSTEM_WATCHDOG_TIMER_UNIT_NAME: &str = "openboxsync-system-watchdog.timer";
pub const DEFAULT_WATCHDOG_INTERVAL_SECS: u64 = 300;

/// Escapes a single argument for a `systemd` `ExecStart=` command line, quoting paths with spaces
/// or special characters and doubling `%` / `$` specifiers so `systemd` never misinterprets them.
pub fn escape_systemd_exec_arg(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            '$' => out.push_str("$$"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Escapes a path for `systemd` path directives (`ReadWritePaths=`, `WorkingDirectory=`).
fn escape_systemd_path_directive(path: &Path) -> String {
    escape_systemd_exec_arg(&path.to_string_lossy())
}

#[derive(Debug, Clone)]
pub struct SystemdServiceSpec {
    pub exec_path: PathBuf,
    pub state_root: PathBuf,
    pub log_format: LogFormat,
    pub max_upload_kbps: Option<u64>,
    pub max_download_kbps: Option<u64>,
    pub enable_watchdog: bool,
    pub watchdog_interval_secs: u64,
    /// Optional custom `.prom` output path (when metrics export targets a directory outside
    /// `state_root`, its parent directory is added to `ReadWritePaths=` in the `--system` unit).
    pub prometheus_metrics_path: Option<PathBuf>,
}

/// Renders a clean `systemd --user` service unit (`~/.config/systemd/user/openboxsync.service`).
pub fn render_user_service_unit(spec: &SystemdServiceSpec) -> String {
    let mut exec_parts = vec![
        escape_systemd_exec_arg(&spec.exec_path.to_string_lossy()),
        "--home".to_string(),
        escape_systemd_exec_arg(&spec.state_root.to_string_lossy()),
        "--headless".to_string(),
        "--log-format".to_string(),
        spec.log_format.as_str().to_string(),
    ];
    if let Some(up) = spec.max_upload_kbps.filter(|&v| v > 0) {
        exec_parts.push("--max-upload-kbps".to_string());
        exec_parts.push(up.to_string());
    }
    if let Some(down) = spec.max_download_kbps.filter(|&v| v > 0) {
        exec_parts.push("--max-download-kbps".to_string());
        exec_parts.push(down.to_string());
    }
    let exec_line = exec_parts.join(" ");
    let on_failure_line = if spec.enable_watchdog {
        format!("OnFailure={USER_WATCHDOG_SERVICE_UNIT_NAME}\n")
    } else {
        String::new()
    };

    format!(
        "# Managed by OpenBoxSync (`openboxsync service install`).\n\
         # Unofficial — not affiliated with Box, Inc. Provided AS IS without warranty (AGPL-3.0-or-later).\n\
         [Unit]\n\
         Description=OpenBoxSync Headless Box Sync Daemon (Unofficial)\n\
         Documentation=https://github.com/Hananel-Hazan/OpenBoxSync\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         {on_failure_line}\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={exec_line}\n\
         Restart=on-failure\n\
         RestartSec=5s\n\
         TimeoutStopSec=30s\n\
         LimitNOFILE=65536\n\
         NoNewPrivileges=true\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n"
    )
}

/// Renders a companion `systemd --user` oneshot watchdog service unit that checks daemon health
/// and emails verified recipients via `<state_root>/auth/alert_email.json` if the daemon is down.
pub fn render_user_watchdog_service_unit(spec: &SystemdServiceSpec) -> String {
    let exec_line = format!(
        "{} --home {} --headless status --check --email-on-failure",
        escape_systemd_exec_arg(&spec.exec_path.to_string_lossy()),
        escape_systemd_exec_arg(&spec.state_root.to_string_lossy()),
    );
    format!(
        "# Managed by OpenBoxSync (`openboxsync service install --with-watchdog`).\n\
         # Unofficial — not affiliated with Box, Inc. Provided AS IS without warranty (AGPL-3.0-or-later).\n\
         [Unit]\n\
         Description=OpenBoxSync Health & Crash Alert Email Watchdog (Unofficial)\n\
         Documentation=https://github.com/Hananel-Hazan/OpenBoxSync\n\
         After=network-online.target\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         ExecStart=-{exec_line}\n\
         NoNewPrivileges=true\n"
    )
}

/// Renders the companion `systemd --user` timer unit driving [`USER_WATCHDOG_SERVICE_UNIT_NAME`].
pub fn render_user_watchdog_timer_unit(spec: &SystemdServiceSpec) -> String {
    let secs = spec.watchdog_interval_secs.max(60);
    format!(
        "# Managed by OpenBoxSync (`openboxsync service install --with-watchdog`).\n\
         [Unit]\n\
         Description=Periodic OpenBoxSync Watchdog Health Check Timer\n\
         \n\
         [Timer]\n\
         OnBootSec=2min\n\
         OnUnitActiveSec={secs}s\n\
         Unit={USER_WATCHDOG_SERVICE_UNIT_NAME}\n\
         Persistent=true\n\
         \n\
         [Install]\n\
         WantedBy=timers.target\n"
    )
}

/// Renders a hardened multi-user read-only backup system unit (`openboxsync-system.service`)
/// running as dedicated unprivileged user `openboxsync` with `AmbientCapabilities=CAP_DAC_READ_SEARCH`
/// (read-only multi-user file access without `CAP_DAC_OVERRIDE` write privileges).
pub fn render_system_backup_service_unit(spec: &SystemdServiceSpec) -> String {
    let mut exec_parts = vec![
        escape_systemd_exec_arg(&spec.exec_path.to_string_lossy()),
        "--system".to_string(),
        "--home".to_string(),
        escape_systemd_exec_arg(&spec.state_root.to_string_lossy()),
        "--headless".to_string(),
        "--log-format".to_string(),
        spec.log_format.as_str().to_string(),
    ];
    if let Some(up) = spec.max_upload_kbps.filter(|&v| v > 0) {
        exec_parts.push("--max-upload-kbps".to_string());
        exec_parts.push(up.to_string());
    }
    if let Some(down) = spec.max_download_kbps.filter(|&v| v > 0) {
        exec_parts.push("--max-download-kbps".to_string());
        exec_parts.push(down.to_string());
    }
    let exec_line = exec_parts.join(" ");
    let mut rw_paths = vec![escape_systemd_path_directive(&spec.state_root)];
    if let Some(metrics_parent) = spec
        .prometheus_metrics_path
        .as_deref()
        .and_then(Path::parent)
        .filter(|parent| !parent.as_os_str().is_empty() && !parent.starts_with(&spec.state_root))
    {
        rw_paths.push(escape_systemd_path_directive(metrics_parent));
    }
    let rw_state = rw_paths.join(" ");
    let on_failure_line = if spec.enable_watchdog {
        format!("OnFailure={SYSTEM_WATCHDOG_SERVICE_UNIT_NAME}\n")
    } else {
        String::new()
    };

    format!(
        "# Managed by OpenBoxSync (`openboxsync service install --system`).\n\
         # Unofficial — not affiliated with Box, Inc. Provided AS IS without warranty (AGPL-3.0-or-later).\n\
         # Setup: sudo useradd --system --home-dir /var/lib/openboxsync --create-home --shell /usr/sbin/nologin openboxsync\n\
         [Unit]\n\
         Description=OpenBoxSync Multi-User Read-Only Backup Service (Unofficial)\n\
         Documentation=https://github.com/Hananel-Hazan/OpenBoxSync\n\
         After=network-online.target local-fs.target\n\
         Wants=network-online.target\n\
         {on_failure_line}\
         \n\
         [Service]\n\
         Type=simple\n\
         User=openboxsync\n\
         Group=openboxsync\n\
         StateDirectory=openboxsync\n\
         StateDirectoryMode=0755\n\
         ExecStart={exec_line}\n\
         Restart=on-failure\n\
         RestartSec=10s\n\
         TimeoutStopSec=30s\n\
         LimitNOFILE=65536\n\
         Environment=MALLOC_ARENA_MAX=2\n\
         Nice=10\n\
         IOSchedulingClass=idle\n\
         AmbientCapabilities=CAP_DAC_READ_SEARCH\n\
         CapabilityBoundingSet=CAP_DAC_READ_SEARCH\n\
         NoNewPrivileges=true\n\
         ProtectSystem=strict\n\
         ProtectHome=read-only\n\
         PrivateTmp=true\n\
         ReadWritePaths={rw_state}\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    )
}

/// Renders the companion `--system` watchdog service unit (`openboxsync-system-watchdog.service`).
pub fn render_system_watchdog_service_unit(spec: &SystemdServiceSpec) -> String {
    let exec_line = format!(
        "{} --system --home {} --headless status --check --email-on-failure",
        escape_systemd_exec_arg(&spec.exec_path.to_string_lossy()),
        escape_systemd_exec_arg(&spec.state_root.to_string_lossy()),
    );
    let rw_state = escape_systemd_path_directive(&spec.state_root);
    format!(
        "# Managed by OpenBoxSync (`openboxsync service install --system --with-watchdog`).\n\
         [Unit]\n\
         Description=OpenBoxSync System Backup Watchdog & Crash Email Alert (Unofficial)\n\
         After=network-online.target\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         User=openboxsync\n\
         Group=openboxsync\n\
         ExecStart=-{exec_line}\n\
         NoNewPrivileges=true\n\
         ProtectSystem=strict\n\
         ProtectHome=read-only\n\
         PrivateTmp=true\n\
         ReadWritePaths={rw_state}\n"
    )
}

/// Renders the companion `--system` watchdog timer unit (`openboxsync-system-watchdog.timer`).
pub fn render_system_watchdog_timer_unit(spec: &SystemdServiceSpec) -> String {
    let secs = spec.watchdog_interval_secs.max(60);
    format!(
        "# Managed by OpenBoxSync (`openboxsync service install --system --with-watchdog`).\n\
         [Unit]\n\
         Description=Periodic OpenBoxSync System Backup Watchdog Timer\n\
         \n\
         [Timer]\n\
         OnBootSec=2min\n\
         OnUnitActiveSec={secs}s\n\
         Unit={SYSTEM_WATCHDOG_SERVICE_UNIT_NAME}\n\
         Persistent=true\n\
         \n\
         [Install]\n\
         WantedBy=timers.target\n"
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStatusDto {
    pub scope: String,
    pub unit_path: String,
    pub unit_installed: bool,
    pub enabled_in_state_db: bool,
    pub systemctl_active: Option<String>,
    pub systemctl_enabled: Option<String>,
    pub linger_hint: String,
}

/// Installs (or updates) `~/.config/systemd/user/openboxsync.service`, optionally reloading and
/// enabling it via `systemctl --user`.
pub fn install_systemd_user_service(
    store: &StateStore,
    real_home: &RealUserHome,
    spec: &SystemdServiceSpec,
    run_systemctl: bool,
    start_now: bool,
) -> io::Result<ServiceStatusDto> {
    let unit_path = real_home.systemd_user_service_path();
    let content = render_user_service_unit(spec);
    write_file_atomic_preserve_dir(&unit_path, content.as_bytes(), 0o644)?;
    let _ = store.set_systemd_service_enabled_meta(true);

    let wd_service_path = real_home.systemd_user_watchdog_service_path();
    let wd_timer_path = real_home.systemd_user_watchdog_timer_path();
    if spec.enable_watchdog {
        let wd_svc = render_user_watchdog_service_unit(spec);
        let wd_tmr = render_user_watchdog_timer_unit(spec);
        write_file_atomic_preserve_dir(&wd_service_path, wd_svc.as_bytes(), 0o644)?;
        write_file_atomic_preserve_dir(&wd_timer_path, wd_tmr.as_bytes(), 0o644)?;
    }

    if run_systemctl {
        let _ = run_user_systemctl(real_home, Some(&spec.state_root), &["daemon-reload"]);
        if start_now {
            let _ = run_user_systemctl(
                real_home,
                Some(&spec.state_root),
                &["enable", "--now", USER_SERVICE_UNIT_NAME],
            );
            if spec.enable_watchdog {
                let _ = run_user_systemctl(
                    real_home,
                    Some(&spec.state_root),
                    &["enable", "--now", USER_WATCHDOG_TIMER_UNIT_NAME],
                );
            }
        } else {
            let _ = run_user_systemctl(
                real_home,
                Some(&spec.state_root),
                &["enable", USER_SERVICE_UNIT_NAME],
            );
            if spec.enable_watchdog {
                let _ = run_user_systemctl(
                    real_home,
                    Some(&spec.state_root),
                    &["enable", USER_WATCHDOG_TIMER_UNIT_NAME],
                );
            }
        }
    }

    Ok(query_systemd_user_service_status(
        Some(store),
        real_home,
        Some(&spec.state_root),
        run_systemctl,
    ))
}

/// Stops/disables (when `run_systemctl` is true) and removes `~/.config/systemd/user/openboxsync.service`,
/// cleaning up empty directories created inside `real_home`.
pub fn uninstall_systemd_user_service(
    store: Option<&StateStore>,
    real_home: &RealUserHome,
    state_root: Option<&Path>,
    run_systemctl: bool,
) -> io::Result<ServiceStatusDto> {
    if run_systemctl {
        let _ = run_user_systemctl(
            real_home,
            state_root,
            &["disable", "--now", USER_WATCHDOG_TIMER_UNIT_NAME],
        );
        let _ = run_user_systemctl(
            real_home,
            state_root,
            &["disable", "--now", USER_SERVICE_UNIT_NAME],
        );
    }

    let unit_path = real_home.systemd_user_service_path();
    if unit_path.exists() {
        fs::remove_file(&unit_path)?;
    }
    let wd_service_path = real_home.systemd_user_watchdog_service_path();
    if wd_service_path.exists() {
        fs::remove_file(&wd_service_path)?;
    }
    let wd_timer_path = real_home.systemd_user_watchdog_timer_path();
    if wd_timer_path.exists() {
        fs::remove_file(&wd_timer_path)?;
    }

    // Prune empty `~/.config/systemd/user`, `~/.config/systemd`, and `~/.config` if empty.
    let user_dir = real_home.systemd_user_dir();
    let _ = fs::remove_dir(&user_dir);
    if let Some(systemd_dir) = user_dir.parent() {
        let _ = fs::remove_dir(systemd_dir);
        if let Some(cfg_dir) = systemd_dir.parent() {
            if cfg_dir != real_home.path() {
                let _ = fs::remove_dir(cfg_dir);
            }
        }
    }

    if run_systemctl {
        let _ = run_user_systemctl(real_home, state_root, &["daemon-reload"]);
    }
    if let Some(s) = store {
        let _ = s.set_systemd_service_enabled_meta(false);
    }

    Ok(query_systemd_user_service_status(
        store,
        real_home,
        state_root,
        run_systemctl,
    ))
}

/// Self-heals `~/.config/systemd/user/openboxsync.service` on startup if `systemd_service_enabled`
/// is true in SQLite and the executable path changed (e.g. moved AppImage or binary).
pub fn heal_systemd_user_service_if_enabled(
    store: &StateStore,
    real_home: &RealUserHome,
    exec_path: &Path,
    state_root: &Path,
) -> io::Result<bool> {
    if !store.systemd_service_enabled().unwrap_or(false) {
        return Ok(false);
    }
    let unit_path = real_home.systemd_user_service_path();
    let existing = fs::read_to_string(&unit_path).unwrap_or_default();
    let preserved_log_format = if existing.contains("--log-format json") {
        LogFormat::Json
    } else {
        LogFormat::Compact
    };
    let settings = store.transfer_runtime_settings().unwrap_or_default();
    let watchdog_installed = real_home.systemd_user_watchdog_timer_path().is_file();
    let spec = SystemdServiceSpec {
        exec_path: exec_path.to_path_buf(),
        state_root: state_root.to_path_buf(),
        log_format: preserved_log_format,
        max_upload_kbps: (settings.max_upload_kbps > 0).then_some(settings.max_upload_kbps),
        max_download_kbps: (settings.max_download_kbps > 0).then_some(settings.max_download_kbps),
        enable_watchdog: watchdog_installed,
        watchdog_interval_secs: DEFAULT_WATCHDOG_INTERVAL_SECS,
        prometheus_metrics_path: None,
    };
    let mut updated = false;
    let desired = render_user_service_unit(&spec);
    if existing != desired {
        write_file_atomic_preserve_dir(&unit_path, desired.as_bytes(), 0o644)?;
        updated = true;
    }
    if watchdog_installed {
        let wd_service_path = real_home.systemd_user_watchdog_service_path();
        let existing_wd = fs::read_to_string(&wd_service_path).unwrap_or_default();
        let desired_wd = render_user_watchdog_service_unit(&spec);
        if existing_wd != desired_wd {
            write_file_atomic_preserve_dir(&wd_service_path, desired_wd.as_bytes(), 0o644)?;
            updated = true;
        }
    }
    if updated {
        let _ = run_user_systemctl(real_home, Some(state_root), &["daemon-reload"]);
    }
    Ok(updated)
}

/// Queries current `systemd --user` service installation and runtime state.
pub fn query_systemd_user_service_status(
    store: Option<&StateStore>,
    real_home: &RealUserHome,
    state_root: Option<&Path>,
    query_systemctl: bool,
) -> ServiceStatusDto {
    let unit_path = real_home.systemd_user_service_path();
    let unit_installed = unit_path.is_file();
    let enabled_in_state_db = store
        .and_then(|s| s.systemd_service_enabled().ok())
        .unwrap_or(unit_installed);

    let (systemctl_active, systemctl_enabled) = if query_systemctl {
        (
            run_user_systemctl(
                real_home,
                state_root,
                &["is-active", USER_SERVICE_UNIT_NAME],
            ),
            run_user_systemctl(
                real_home,
                state_root,
                &["is-enabled", USER_SERVICE_UNIT_NAME],
            ),
        )
    } else {
        (None, None)
    };

    ServiceStatusDto {
        scope: "user".to_string(),
        unit_path: unit_path.display().to_string(),
        unit_installed,
        enabled_in_state_db,
        systemctl_active,
        systemctl_enabled,
        linger_hint: "Run `loginctl enable-linger $USER` once so your headless user service keeps running after SSH logout and starts at boot.".to_string(),
    }
}

fn run_user_systemctl(
    real_home: &RealUserHome,
    state_root: Option<&Path>,
    args: &[&str],
) -> Option<String> {
    let mut cmd = Command::new("systemctl");
    sanitize_host_command_env(&mut cmd, real_home, state_root);
    cmd.arg("--user")
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    let out = cmd.output().ok()?;
    let txt = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!txt.is_empty()).then_some(txt)
}
