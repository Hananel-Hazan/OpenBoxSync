//! `systemd` user/system service unit generation, health-check exit-code classification
//! (`openboxsync status --check`), alert hooks, and sanitized read-only `--system` status snapshots.

use crate::db::{StateStore, SyncMode};
use crate::ipc::{DaemonPhase, DaemonStatus};
use crate::logging::LogFormat;
use crate::paths::{
    sanitize_host_command_env, write_file_atomic_preserve_dir, AppPaths, RealUserHome,
};
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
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

/// Exit code `0`: Daemon is running and healthy (`Idle`, `Syncing`, or manually `Paused` with no safety issues).
pub const HEALTH_EXIT_OK: i32 = 0;
/// Exit code `2`: Daemon is not running or `run.sock` is unreachable.
pub const HEALTH_EXIT_DAEMON_UNREACHABLE: i32 = 2;
/// Exit code `3`: First-run setup or Box re-authentication is required.
pub const HEALTH_EXIT_AUTH_REQUIRED: i32 = 3;
/// Exit code `4`: Syncing is paused for safety recovery, missing drive, or mass-delete circuit breaker.
pub const HEALTH_EXIT_RECOVERY_NEEDED: i32 = 4;
/// Exit code `5`: One or more `>= 500 MB` file conflicts are waiting for user resolution.
pub const HEALTH_EXIT_CONFLICTS_PENDING: i32 = 5;

/// Deterministic monitoring verdict produced by `openboxsync status --check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthCheckVerdict {
    pub healthy: bool,
    pub exit_code: i32,
    pub status_code: String,
    pub reason: String,
}

fn describe_waiting_folders(count: usize) -> Option<String> {
    (count > 0).then(|| {
        format!(
            "{count} folder(s) wait, because their drive is not connected or they are not where they were; the others are synced as usual"
        )
    })
}

fn folders_wait(reason: String) -> HealthCheckVerdict {
    HealthCheckVerdict {
        healthy: false,
        exit_code: HEALTH_EXIT_RECOVERY_NEEDED,
        status_code: "folders_waiting".to_string(),
        reason,
    }
}

/// Evaluates a live [`DaemonStatus`] into a monitoring [`HealthCheckVerdict`] with distinct
/// non-zero exit codes for scripts, cron jobs, and `systemd` / Nagios / Prometheus checks.
pub fn evaluate_daemon_health_check(status: &DaemonStatus) -> HealthCheckVerdict {
    if status.phase == DaemonPhase::NeedsFirstRunSetup || !status.auth_configured {
        return HealthCheckVerdict {
            healthy: false,
            exit_code: HEALTH_EXIT_AUTH_REQUIRED,
            status_code: "setup_or_auth_required".to_string(),
            reason: "OpenBoxSync requires initial setup or Box authentication".to_string(),
        };
    }

    if status.phase == DaemonPhase::AuthRequired
        || matches!(
            status.auth_health,
            crate::startup::AuthHealth::NeedsReauth(_)
        )
    {
        let detail = match &status.auth_health {
            crate::startup::AuthHealth::NeedsReauth(msg) => msg.clone(),
            _ => "Box credentials expired or revoked".to_string(),
        };
        return HealthCheckVerdict {
            healthy: false,
            exit_code: HEALTH_EXIT_AUTH_REQUIRED,
            status_code: "auth_required".to_string(),
            reason: format!("Box re-authentication required: {detail}"),
        };
    }

    let active_cbs: Vec<&crate::ipc::CircuitBreakerReport> = if !status.circuit_breakers.is_empty()
    {
        status.circuit_breakers.iter().collect()
    } else {
        status.circuit_breaker.iter().collect()
    };
    if let Some(cb) = active_cbs.first() {
        let extra = if active_cbs.len() > 1 {
            format!(" (+{} other paused folder(s))", active_cbs.len() - 1)
        } else {
            String::new()
        };
        return HealthCheckVerdict {
            healthy: false,
            exit_code: HEALTH_EXIT_RECOVERY_NEEDED,
            status_code: "circuit_breaker_tripped".to_string(),
            reason: format!(
                "Mass deletion circuit breaker tripped on '{}' ({} missing files > limit {}){extra}",
                cb.root_name, cb.detected_file_deletes, cb.limit
            ),
        };
    }

    if !status.recovery_issues.is_empty()
        || matches!(
            status.phase,
            DaemonPhase::PausedNeedsRecovery | DaemonPhase::WaitingForDrive | DaemonPhase::Error
        )
    {
        let detail = status
            .last_error
            .clone()
            .unwrap_or_else(|| format!("{} recovery issue(s)", status.recovery_issues.len()));
        return HealthCheckVerdict {
            healthy: false,
            exit_code: HEALTH_EXIT_RECOVERY_NEEDED,
            status_code: "recovery_needed".to_string(),
            reason: format!(
                "Daemon requires safety/drive recovery ({}): {detail}",
                status.phase.label()
            ),
        };
    }

    if let Some(reason) = describe_waiting_folders(status.waiting_folders.len()) {
        return folders_wait(reason);
    }

    if status.pending_conflicts > 0 {
        return HealthCheckVerdict {
            healthy: false,
            exit_code: HEALTH_EXIT_CONFLICTS_PENDING,
            status_code: "conflicts_pending".to_string(),
            reason: format!(
                "{} large file conflict(s) pending resolution",
                status.pending_conflicts
            ),
        };
    }

    HealthCheckVerdict {
        healthy: true,
        exit_code: HEALTH_EXIT_OK,
        status_code: "ok".to_string(),
        reason: format!("Healthy ({})", status.phase.label()),
    }
}

/// Runs an optional non-interactive alert command (`/bin/sh -c <alert_cmd>` on Unix;
/// `cmd.exe /C <alert_cmd>` on Windows) with sanitized host environment variables when
/// `status --check` detects an unhealthy verdict.
pub fn run_alert_hook_command(
    alert_cmd: &str,
    verdict: &HealthCheckVerdict,
    state_root: &Path,
    real_home: Option<&RealUserHome>,
) -> io::Result<i32> {
    let trimmed = alert_cmd.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    #[cfg(windows)]
    let mut cmd = {
        use std::os::windows::process::CommandExt;
        let mut c = Command::new("cmd.exe");
        // Use `raw_arg` with outer quotes so `cmd.exe /C` strips only the outermost quote pair
        // and runs the user command verbatim without Rust's MSVC `argv` quote-escaping (`\"`).
        c.raw_arg(format!("/C \"{trimmed}\""));
        // CREATE_NO_WINDOW (0x0800_0000) prevents flashing console windows on desktop Windows.
        c.creation_flags(0x0800_0000);
        c
    };
    #[cfg(not(windows))]
    let mut cmd = {
        let mut c = Command::new("/bin/sh");
        c.arg("-c").arg(trimmed);
        c
    };
    if let Some(rh) = real_home {
        sanitize_host_command_env(&mut cmd, rh, Some(state_root));
    }
    cmd.env("OPENBOXSYNC_ALERT_EXIT", verdict.exit_code.to_string())
        .env("OPENBOXSYNC_ALERT_CODE", &verdict.status_code)
        .env("OPENBOXSYNC_ALERT_REASON", &verdict.reason)
        .env("OPENBOXSYNC_STATE_ROOT", state_root)
        .stdin(Stdio::null());
    let status = cmd.status()?;
    Ok(status.code().unwrap_or(1))
}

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
    let rw_state = escape_systemd_path_directive(&spec.state_root);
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

// ============================================================================
// Sanitized Read-Only `--system` Backup Status Snapshot (`public-status.json`)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemBackupRootSummary {
    pub name: String,
    pub sync_mode: SyncMode,
    pub enabled: bool,
    pub tracked_items: i64,
    pub last_full_scan_at: Option<String>,
    #[serde(default)]
    pub scan_priority: crate::db::RootScanPriority,
}

/// Sanitized `0644` status summary written by `--system` backup daemons so desktop UI sessions
/// can display multi-user backup health in read-only mode with zero access to `0600` secrets/DB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemBackupPublicStatus {
    pub version: Option<String>,
    pub pid: u32,
    pub uptime_secs: u64,
    pub phase: DaemonPhase,
    pub paused: bool,
    pub roots: Vec<SystemBackupRootSummary>,
    pub fast_in_flight: usize,
    pub heavy_in_flight: usize,
    pub pending_conflicts: usize,
    pub rejected_uploads_count: usize,
    pub warnings_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress_done: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress_total: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_unit_completed: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_unit_total: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_unit_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_unit_uploads: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejected_uploads_by_reason: Option<BTreeMap<String, usize>>,
    #[serde(default)]
    pub queued_operations_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_requests_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_rate_limited_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_retries_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_bytes_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_bytes_per_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_pacing_interval_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_pacing_multi_host: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning_categories: Option<BTreeMap<String, usize>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_alert_incidents_by_kind: Option<BTreeMap<String, usize>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub circuit_breaker_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub circuit_breaker_deletes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub circuit_breaker_limit: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub circuit_breaker_paused_roots: Vec<String>,
    /// How many folders wait, mostly for their drive, while the others are backed up.
    #[serde(default)]
    pub waiting_folders: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_email_verified: Option<bool>,
    #[serde(default)]
    pub open_alert_incidents: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsnoozed_alert_incidents: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_health: Option<crate::disk_health::DiskHealthSummaryDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_upload_size_bytes: Option<u64>,
    pub last_sync_at: Option<String>,
    pub updated_at: String,
}

fn classify_sanitized_public_stage(detail: Option<&str>) -> &'static str {
    let Some(d) = detail.map(str::trim) else {
        return "syncing";
    };
    if d.starts_with("Checking local") || d.starts_with("Scanning") {
        "scanning_local"
    } else if d.starts_with("Checking Box") || d.starts_with("Checking existing Box") {
        "checking_remote_folders"
    } else if d.starts_with("Creating remote folder") || d.starts_with("Creating local folder") {
        "creating_remote_folders"
    } else if d.starts_with("Uploading") {
        "uploading_files"
    } else if d.starts_with("Downloading") {
        "downloading_files"
    } else if d.starts_with("Moving") || d.starts_with("Renaming") {
        "moving_items"
    } else if d.starts_with("Removing") {
        "removing_items"
    } else if d.starts_with("Resolving") {
        "resolving_conflicts"
    } else {
        "syncing"
    }
}

fn is_rejected_upload_warning_line(w: &str) -> bool {
    if w.starts_with("[403 Security Filter] ") {
        return true;
    }
    [
        crate::db::UploadRejectionReason::Forbidden,
        crate::db::UploadRejectionReason::FileSizeLimitExceeded,
        crate::db::UploadRejectionReason::StorageQuotaExceeded,
        crate::db::UploadRejectionReason::NameConflict,
        crate::db::UploadRejectionReason::CaseCollision,
        crate::db::UploadRejectionReason::InvalidName,
    ]
    .into_iter()
    .any(|reason| {
        w.strip_prefix('[')
            .and_then(|rest| rest.strip_prefix(reason.short_label()))
            .is_some_and(|tail| tail.starts_with("] "))
    })
}

fn classify_public_warning_category(w: &str) -> &'static str {
    if w.starts_with("[Alert Email]") {
        "alert_email_unverified"
    } else if w.starts_with("[inotify Limit]") {
        "inotify_limit"
    } else if w.starts_with("[FUSE Unavailable]") {
        "fuse_unavailable"
    } else if w.starts_with("[read-only]") {
        "read_only_folder"
    } else {
        "other"
    }
}

impl SystemBackupPublicStatus {
    pub fn from_daemon_status(status: &DaemonStatus) -> Self {
        let (active_root, active_stage, progress_done, progress_total) =
            match status.active_operation.as_ref() {
                Some(op) => {
                    let matched_root = status
                        .roots
                        .iter()
                        .filter(|r| op.label.contains(&format!("'{}'", r.name)))
                        .max_by_key(|r| r.name.len())
                        .map(|r| r.name.clone());
                    let stage = classify_sanitized_public_stage(op.detail.as_deref()).to_string();
                    (matched_root, Some(stage), op.completed, op.total)
                }
                None => (None, None, None, None),
            };
        let (
            api_requests_total,
            api_rate_limited_total,
            api_retries_total,
            upload_bytes_total,
            upload_pacing_interval_ms,
            upload_pacing_multi_host,
        ) = match status.api_telemetry.as_ref() {
            Some(t) => (
                Some(t.requests_total),
                Some(t.rate_limited_total),
                Some(t.retries_total),
                Some(t.upload_bytes_total),
                (t.upload_pacing_interval_ms > 0).then_some(t.upload_pacing_interval_ms),
                (t.upload_pacing_interval_ms > 0).then_some(t.upload_pacing_multi_host),
            ),
            None => (None, None, None, None, None, None),
        };
        let mut warning_cat_counts: BTreeMap<String, usize> = BTreeMap::new();
        for w in status
            .warnings
            .iter()
            .filter(|w| !is_rejected_upload_warning_line(w))
        {
            *warning_cat_counts
                .entry(classify_public_warning_category(w).to_string())
                .or_insert(0) += 1;
        }
        let warnings_count: usize = warning_cat_counts.values().sum();
        let warning_categories = (!warning_cat_counts.is_empty()).then_some(warning_cat_counts);
        let active_cbs: Vec<&crate::ipc::CircuitBreakerReport> =
            if !status.circuit_breakers.is_empty() {
                status.circuit_breakers.iter().collect()
            } else {
                status.circuit_breaker.iter().collect()
            };
        let (circuit_breaker_root, circuit_breaker_deletes, circuit_breaker_limit) =
            match active_cbs.first() {
                Some(cb) => (
                    Some(cb.root_name.clone()),
                    Some(cb.detected_file_deletes),
                    Some(cb.limit),
                ),
                None => (None, None, None),
            };
        let circuit_breaker_paused_roots: Vec<String> =
            active_cbs.iter().map(|cb| cb.root_name.clone()).collect();
        // Strictly path-free summary of why syncing is paused/errored (never includes local paths).
        let pause_reason = if let Some(cb) = active_cbs.first() {
            let suffix = if !status.paused {
                "; other folders still syncing"
            } else {
                ""
            };
            if active_cbs.len() > 1 {
                Some(format!(
                    "Mass deletion safety guard paused {} folders (including '{}': {} missing files > limit {}{suffix})",
                    active_cbs.len(),
                    cb.root_name,
                    cb.detected_file_deletes,
                    cb.limit
                ))
            } else {
                Some(format!(
                    "Mass deletion safety guard paused sync on '{}' ({} missing files > limit {}{suffix})",
                    cb.root_name, cb.detected_file_deletes, cb.limit
                ))
            }
        } else if status.phase == DaemonPhase::AuthRequired
            || matches!(
                status.auth_health,
                crate::startup::AuthHealth::NeedsReauth(_)
            )
        {
            Some("Box re-authentication required".to_string())
        } else if status.phase == DaemonPhase::WaitingForDrive {
            Some("Waiting for backup storage mount".to_string())
        } else if status.phase == DaemonPhase::PausedNeedsRecovery
            || !status.recovery_issues.is_empty()
        {
            Some(format!(
                "Safety recovery required ({} issue(s))",
                status.recovery_issues.len()
            ))
        } else if let Some(reason) = describe_waiting_folders(status.waiting_folders.len()) {
            Some(reason)
        } else if status.phase == DaemonPhase::Error {
            Some("Sync error occurred (inspect daemon log or status)".to_string())
        } else if status.paused {
            if let Some(reason) = status
                .transfer_settings
                .as_ref()
                .filter(|t| t.pacing_auto_paused)
                .and_then(|t| t.pacing_active_reason.as_ref())
            {
                Some(format!("Auto-paused by pacing rule ({reason})"))
            } else {
                Some("Paused by administrator".to_string())
            }
        } else {
            None
        };
        Self {
            version: status.version.clone(),
            pid: status.pid,
            uptime_secs: status.uptime_secs,
            phase: status.phase,
            paused: status.paused,
            roots: status
                .roots
                .iter()
                .map(|r| SystemBackupRootSummary {
                    name: r.name.clone(),
                    sync_mode: r.sync_mode,
                    enabled: r.enabled,
                    tracked_items: r.tracked_items,
                    last_full_scan_at: r.last_full_scan_at.clone(),
                    scan_priority: r.scan_priority,
                })
                .collect(),
            fast_in_flight: status.queue.fast_in_flight,
            heavy_in_flight: status.queue.heavy_in_flight,
            pending_conflicts: status.pending_conflicts,
            rejected_uploads_count: status.rejected_uploads_count,
            warnings_count,
            active_root,
            active_stage,
            progress_done,
            progress_total,
            active_unit_completed: None,
            active_unit_total: None,
            active_unit_name: None,
            active_unit_uploads: None,
            rejected_uploads_by_reason: None,
            queued_operations_count: status.queued_operations_total,
            api_requests_total,
            api_rate_limited_total,
            api_retries_total,
            upload_bytes_total,
            upload_bytes_per_sec: None,
            upload_pacing_interval_ms,
            upload_pacing_multi_host,
            warning_categories,
            open_alert_incidents_by_kind: None,
            circuit_breaker_root,
            circuit_breaker_deletes,
            circuit_breaker_limit,
            circuit_breaker_paused_roots,
            waiting_folders: status.waiting_folders.len(),
            pause_reason,
            alert_email_verified: status.alert_email.as_ref().map(|a| a.verified),
            open_alert_incidents: status
                .alert_email
                .as_ref()
                .map(|a| a.open_incidents_count)
                .unwrap_or(0),
            unsnoozed_alert_incidents: None,
            disk_health: status
                .disk_health
                .as_ref()
                .map(|dh| dh.sanitized_for_public_status()),
            max_upload_size_bytes: status.max_upload_size_bytes,
            last_sync_at: status.last_sync_at.clone(),
            updated_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        }
    }

    /// Enriches the sanitized snapshot with path-free incremental backup unit progress and
    /// rejection-reason breakdown counts (zero local paths or filenames ever written).
    pub fn with_backup_telemetry(
        mut self,
        unit_progress: Option<(usize, Option<usize>)>,
        rejected_by_reason: BTreeMap<String, usize>,
    ) -> Self {
        if let Some((completed, total)) = unit_progress {
            self.active_unit_completed = Some(completed);
            self.active_unit_total = total;
        }
        if !rejected_by_reason.is_empty() {
            self.rejected_uploads_by_reason = Some(rejected_by_reason);
        }
        self
    }

    /// Enriches the sanitized snapshot with active top-level folder progress (`active_unit_name`
    /// and cumulative `active_unit_uploads`) so multi-day scans show forward progress clearly.
    pub fn with_active_unit_progress(
        mut self,
        progress: Option<crate::reconciler::BackupCheckpointProgress>,
    ) -> Self {
        if let Some(p) = progress {
            self.active_unit_completed = Some(p.completed_units);
            self.active_unit_total = p.total_units;
            self.active_unit_name = p.active_unit;
            self.active_unit_uploads = (p.active_unit_uploads > 0).then_some(p.active_unit_uploads);
        }
        self
    }

    /// Enriches the sanitized snapshot with path-free rolling upload throughput (`bytes/sec`),
    /// unsnoozed alert incident count, and open alert incident counts grouped strictly by kind
    /// (zero paths or emails).
    pub fn with_public_observability(
        mut self,
        upload_bytes_per_sec: Option<u64>,
        open_incidents_by_kind: BTreeMap<String, usize>,
    ) -> Self {
        self.upload_bytes_per_sec = upload_bytes_per_sec;
        if !open_incidents_by_kind.is_empty() {
            self.open_alert_incidents_by_kind = Some(open_incidents_by_kind);
        }
        self
    }

    /// Sets the number of currently active (unsnoozed) open alert incidents so status output can
    /// distinguish acknowledged/snoozed incidents from actionable ones.
    pub fn with_unsnoozed_alert_incidents(mut self, unsnoozed: usize) -> Self {
        self.unsnoozed_alert_incidents = Some(unsnoozed);
        self
    }

    pub fn write_to_app_paths(&self, paths: &AppPaths) -> io::Result<()> {
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        write_file_atomic_preserve_dir(&paths.public_status_path(), &bytes, 0o644)
    }

    pub fn load_from_path(path: &Path) -> Option<Self> {
        let raw = fs::read_to_string(path).ok()?;
        serde_json::from_str(&raw).ok()
    }
}

/// Evaluates a sanitized [`SystemBackupPublicStatus`] snapshot (plus verified OS PID liveness)
/// into the same deterministic monitoring [`HealthCheckVerdict`] exit codes (`0`, `2`, `3`, `4`, `5`)
/// as [`evaluate_daemon_health_check`], allowing non-root monitoring and SSH users to check a
/// running `--system` backup service without `sudo` access to `run.sock`.
pub fn evaluate_public_status_health_check(
    pub_status: &SystemBackupPublicStatus,
    pid_alive: bool,
) -> HealthCheckVerdict {
    if !pid_alive {
        return HealthCheckVerdict {
            healthy: false,
            exit_code: HEALTH_EXIT_DAEMON_UNREACHABLE,
            status_code: "daemon_unreachable".to_string(),
            reason: format!(
                "System backup daemon (last recorded PID {}) is not running",
                pub_status.pid
            ),
        };
    }

    if pub_status.phase == DaemonPhase::NeedsFirstRunSetup {
        return HealthCheckVerdict {
            healthy: false,
            exit_code: HEALTH_EXIT_AUTH_REQUIRED,
            status_code: "setup_or_auth_required".to_string(),
            reason:
                "OpenBoxSync system backup service requires initial setup or Box authentication"
                    .to_string(),
        };
    }

    if pub_status.phase == DaemonPhase::AuthRequired {
        return HealthCheckVerdict {
            healthy: false,
            exit_code: HEALTH_EXIT_AUTH_REQUIRED,
            status_code: "auth_required".to_string(),
            reason: pub_status
                .pause_reason
                .clone()
                .unwrap_or_else(|| "Box re-authentication required".to_string()),
        };
    }

    if let Some(deletes) = pub_status.circuit_breaker_deletes {
        let root_label = pub_status
            .circuit_breaker_root
            .as_deref()
            .unwrap_or("backup root");
        let limit = pub_status.circuit_breaker_limit.unwrap_or(50);
        return HealthCheckVerdict {
            healthy: false,
            exit_code: HEALTH_EXIT_RECOVERY_NEEDED,
            status_code: "circuit_breaker_tripped".to_string(),
            reason: format!(
                "Mass deletion circuit breaker tripped on '{root_label}' ({deletes} missing files > limit {limit})"
            ),
        };
    }

    if matches!(
        pub_status.phase,
        DaemonPhase::PausedNeedsRecovery | DaemonPhase::WaitingForDrive | DaemonPhase::Error
    ) {
        let detail = pub_status
            .pause_reason
            .clone()
            .unwrap_or_else(|| pub_status.phase.label().to_string());
        return HealthCheckVerdict {
            healthy: false,
            exit_code: HEALTH_EXIT_RECOVERY_NEEDED,
            status_code: "recovery_needed".to_string(),
            reason: format!(
                "System backup service requires safety/drive recovery ({}): {detail}",
                pub_status.phase.label()
            ),
        };
    }

    if let Some(reason) = describe_waiting_folders(pub_status.waiting_folders) {
        return folders_wait(reason);
    }

    if pub_status.pending_conflicts > 0 {
        return HealthCheckVerdict {
            healthy: false,
            exit_code: HEALTH_EXIT_CONFLICTS_PENDING,
            status_code: "conflicts_pending".to_string(),
            reason: format!(
                "{} large file conflict(s) pending resolution",
                pub_status.pending_conflicts
            ),
        };
    }

    HealthCheckVerdict {
        healthy: true,
        exit_code: HEALTH_EXIT_OK,
        status_code: "ok".to_string(),
        reason: format!("Healthy ({})", pub_status.phase.label()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::QueueMetricsDto;
    use crate::startup::AuthHealth;
    use tempfile::TempDir;

    #[test]
    fn test_systemd_unit_escaping_and_zero_leftover_uninstall() {
        let tmp = TempDir::new().unwrap();
        let fake_real_home = RealUserHome::from_path(tmp.path().join("real-home"));
        fs::create_dir_all(fake_real_home.path()).unwrap();

        let state_paths = AppPaths::from_root(tmp.path().join("state#dir $1"));
        state_paths.ensure_dirs().unwrap();
        let store = StateStore::open_in_app_paths(&state_paths).unwrap();

        let spec = SystemdServiceSpec {
            exec_path: PathBuf::from("/opt/openboxsync/bin with spaces/openboxsync"),
            state_root: state_paths.root().to_path_buf(),
            log_format: LogFormat::Json,
            max_upload_kbps: Some(2048),
            max_download_kbps: Some(4096),
            enable_watchdog: false,
            watchdog_interval_secs: DEFAULT_WATCHDOG_INTERVAL_SECS,
        };
        let installed =
            install_systemd_user_service(&store, &fake_real_home, &spec, false, false).unwrap();
        assert!(installed.unit_installed);
        assert!(installed.enabled_in_state_db);

        let unit_txt = fs::read_to_string(&installed.unit_path).unwrap();
        assert!(unit_txt.contains("\"/opt/openboxsync/bin with spaces/openboxsync\""));
        assert!(unit_txt.contains("$$1"));
        assert!(unit_txt.contains("--headless --log-format json"));
        assert!(unit_txt.contains("--max-upload-kbps 2048"));
        assert!(unit_txt.contains("--max-download-kbps 4096"));

        let sys_unit = render_system_backup_service_unit(&spec);
        assert!(sys_unit.contains("AmbientCapabilities=CAP_DAC_READ_SEARCH"));
        assert!(sys_unit.contains("CapabilityBoundingSet=CAP_DAC_READ_SEARCH"));
        assert!(sys_unit.contains("ProtectHome=read-only"));
        assert!(sys_unit.contains("Environment=MALLOC_ARENA_MAX=2"));
        assert!(sys_unit.contains("Nice=10"));
        assert!(sys_unit.contains("IOSchedulingClass=idle"));
        assert!(sys_unit.contains("--system"));

        let removed = uninstall_systemd_user_service(
            Some(&store),
            &fake_real_home,
            Some(state_paths.root()),
            false,
        )
        .unwrap();
        assert!(!removed.unit_installed);
        assert!(!removed.enabled_in_state_db);
        assert!(
            fs::read_dir(fake_real_home.path())
                .unwrap()
                .next()
                .is_none(),
            "uninstall must leave zero directories or files in RealUserHome"
        );
    }

    #[test]
    fn test_evaluate_daemon_health_check_distinct_exit_codes() {
        let mut status = DaemonStatus {
            version: Some("0.5.0".to_string()),
            pid: 1234,
            uptime_secs: 60,
            state_root: "/tmp/state".to_string(),
            phase: DaemonPhase::Idle,
            paused: false,
            headless_mode: true,
            system_mode: false,
            autostart_enabled: false,
            desktop_shortcut_enabled: false,
            badges_enabled: false,
            notification_mode: crate::ipc::NotificationMode::default(),
            default_shared_link_access: crate::sharing::SharedLinkAccess::default(),
            allowed_shared_link_access_levels: Vec::new(),
            auth_configured: true,
            auth_health: AuthHealth::Healthy,
            watched_roots_count: 1,
            roots: Vec::new(),
            queue: QueueMetricsDto::default(),
            active_transfers: Vec::new(),
            recent_transfers: Vec::new(),
            active_operation: None,
            queued_operations: Vec::new(),
            queued_operations_total: 0,
            pending_conflicts: 0,
            rejected_uploads_count: 0,
            warnings: Vec::new(),
            recovery_issues: Vec::new(),
            circuit_breaker: None,
            waiting_folders: Vec::new(),
            circuit_breakers: Vec::new(),
            move_rejections: Vec::new(),
            update_status: None,
            transfer_settings: None,
            api_telemetry: None,
            alert_email: None,
            disk_health: None,
            max_upload_size_bytes: None,
            last_sync_at: None,
            last_error: None,
        };

        let ok = evaluate_daemon_health_check(&status);
        assert!(ok.healthy);
        assert_eq!(ok.exit_code, HEALTH_EXIT_OK);

        status.pending_conflicts = 2;
        assert_eq!(
            evaluate_daemon_health_check(&status).exit_code,
            HEALTH_EXIT_CONFLICTS_PENDING
        );

        status.phase = DaemonPhase::PausedNeedsRecovery;
        assert_eq!(
            evaluate_daemon_health_check(&status).exit_code,
            HEALTH_EXIT_RECOVERY_NEEDED
        );

        status.phase = DaemonPhase::AuthRequired;
        assert_eq!(
            evaluate_daemon_health_check(&status).exit_code,
            HEALTH_EXIT_AUTH_REQUIRED
        );
    }

    #[test]
    fn test_public_status_exposes_sanitized_progress_and_telemetry_without_leaking_paths() {
        use crate::box_api::BoxApiTelemetrySnapshot;
        use crate::ipc::{DaemonOperationSummary, RootStatusSummary};

        let status = DaemonStatus {
            version: Some("0.5.9".to_string()),
            pid: 4242,
            uptime_secs: 900,
            state_root: "/var/lib/openboxsync".to_string(),
            phase: DaemonPhase::Syncing,
            paused: false,
            headless_mode: true,
            system_mode: true,
            autostart_enabled: false,
            desktop_shortcut_enabled: false,
            badges_enabled: false,
            notification_mode: crate::ipc::NotificationMode::default(),
            default_shared_link_access: crate::sharing::SharedLinkAccess::default(),
            allowed_shared_link_access_levels: Vec::new(),
            auth_configured: true,
            auth_health: AuthHealth::Healthy,
            watched_roots_count: 0,
            roots: vec![RootStatusSummary {
                id: 1,
                box_folder_id: "box-123".to_string(),
                name: "home".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                effective_path: "/home".to_string(),
                enabled: true,
                watched_by_inotify: false,
                tracked_items: 25_000,
                last_full_scan_at: None,
                scan_priority: crate::db::RootScanPriority::Normal,
                backup_delete_policy: Some("mirror".to_string()),
                oversized_file_policy: Some("skip".to_string()),
                incompatible_name_policy: Some("skip".to_string()),
                backup_progress: None,
                excluded_rel_paths: Vec::new(),
                excluded_box_ids: Vec::new(),
            }],
            queue: QueueMetricsDto {
                fast_in_flight: 4,
                heavy_in_flight: 2,
                ..QueueMetricsDto::default()
            },
            active_transfers: Vec::new(),
            recent_transfers: Vec::new(),
            active_operation: Some(DaemonOperationSummary {
                id: 7,
                op_kind: "low_freq_scan".to_string(),
                priority: 3,
                label: "Scheduled local scan of 'home'".to_string(),
                status: "running".to_string(),
                detail: Some("Uploading alice/private/secret_grant.pdf (2500/90000)".to_string()),
                completed: Some(2500),
                total: Some(90_000),
                attempts: 1,
                last_error: Some("/home/alice/private/secret.txt failed".to_string()),
            }),
            queued_operations: Vec::new(),
            queued_operations_total: 3,
            pending_conflicts: 0,
            rejected_uploads_count: 12,
            warnings: vec![
                "[Invalid Box Name] etc/systemd/system/snap\\x2d1.mount: invalid name".to_string(),
                "[Case Collision] alice/Report.pdf: case collision".to_string(),
                "[read-only] Preserved local edit inalice/private/warn.txt".to_string(),
            ],
            recovery_issues: Vec::new(),
            circuit_breaker: None,
            waiting_folders: Vec::new(),
            circuit_breakers: Vec::new(),
            move_rejections: Vec::new(),
            update_status: None,
            transfer_settings: None,
            api_telemetry: Some(BoxApiTelemetrySnapshot {
                requests_total: 12_345,
                rate_limited_total: 2,
                retries_total: 4,
                upload_bytes_total: 512 * 1024 * 1024,
                upload_pacing_interval_ms: 580,
                upload_pacing_multi_host: true,
            }),
            alert_email: None,
            disk_health: None,
            max_upload_size_bytes: Some(50 * 1024 * 1024 * 1024),
            last_sync_at: None,
            last_error: Some("/home/alice/super_secret".to_string()),
        };

        let mut reason_counts = BTreeMap::new();
        reason_counts.insert("invalid_name".to_string(), 10);
        reason_counts.insert("file_size_limit".to_string(), 2);
        let mut inc_by_kind = BTreeMap::new();
        inc_by_kind.insert("rejected_uploads".to_string(), 2);
        let pub_status = SystemBackupPublicStatus::from_daemon_status(&status)
            .with_backup_telemetry(Some((5, Some(10))), reason_counts)
            .with_public_observability(Some(42 * 1024 * 1024), inc_by_kind);
        assert_eq!(pub_status.active_root.as_deref(), Some("home"));
        assert_eq!(pub_status.active_stage.as_deref(), Some("uploading_files"));
        assert_eq!(pub_status.progress_done, Some(2500));
        assert_eq!(pub_status.progress_total, Some(90_000));
        assert_eq!(pub_status.active_unit_completed, Some(5));
        assert_eq!(pub_status.active_unit_total, Some(10));
        assert_eq!(
            pub_status
                .rejected_uploads_by_reason
                .as_ref()
                .and_then(|m| m.get("invalid_name")),
            Some(&10)
        );
        assert_eq!(pub_status.queued_operations_count, 3);
        assert_eq!(
            pub_status.warnings_count, 1,
            "public status warnings_count must exclude rejected-upload summary lines already tallied in rejected_uploads_count"
        );
        assert_eq!(
            pub_status
                .warning_categories
                .as_ref()
                .and_then(|m| m.get("read_only_folder")),
            Some(&1)
        );
        assert_eq!(pub_status.upload_bytes_total, Some(512 * 1024 * 1024));
        assert_eq!(pub_status.upload_bytes_per_sec, Some(42 * 1024 * 1024));
        assert_eq!(
            pub_status
                .open_alert_incidents_by_kind
                .as_ref()
                .and_then(|m| m.get("rejected_uploads")),
            Some(&2)
        );
        assert_eq!(pub_status.api_requests_total, Some(12_345));
        assert_eq!(pub_status.api_rate_limited_total, Some(2));
        assert_eq!(pub_status.api_retries_total, Some(4));
        assert_eq!(pub_status.upload_pacing_interval_ms, Some(580));
        assert_eq!(pub_status.upload_pacing_multi_host, Some(true));
        assert_eq!(
            pub_status.max_upload_size_bytes,
            Some(50 * 1024 * 1024 * 1024)
        );

        let serialized = serde_json::to_string(&pub_status).unwrap();
        assert!(!serialized.contains("alice"));
        assert!(!serialized.contains("secret"));
        assert!(!serialized.contains("box-123"));
        assert!(!serialized.contains("/home"));

        // Verify circuit breaker summary appears cleanly in public status with ZERO user paths leaked.
        let mut paused_status = status;
        paused_status.phase = DaemonPhase::Error;
        paused_status.paused = true;
        paused_status.circuit_breaker = Some(crate::ipc::CircuitBreakerReport {
            sync_root_id: 1,
            root_name: "home".to_string(),
            local_root_path: "/home".to_string(),
            detected_file_deletes: 563,
            already_deleted_before_trip: 0,
            total_bytes: 3_600_000,
            limit: 50,
            tripped_at: "2026-12-12T19:39:04Z".to_string(),
            topmost_missing_prefixes: vec!["alice/private_project".to_string()],
            folder_summaries: vec![crate::ipc::CircuitBreakerFolderSummary {
                folder_path: "alice/private_project".to_string(),
                file_count: 563,
                total_bytes: 3_600_000,
            }],
            sample_paths: vec!["alice/private_project/secret.txt".to_string()],
        });
        let paused_pub = SystemBackupPublicStatus::from_daemon_status(&paused_status);
        assert_eq!(paused_pub.circuit_breaker_root.as_deref(), Some("home"));
        assert_eq!(paused_pub.circuit_breaker_deletes, Some(563));
        assert_eq!(paused_pub.circuit_breaker_limit, Some(50));
        assert!(paused_pub
            .pause_reason
            .as_deref()
            .is_some_and(|r| r.contains("563") && r.contains("limit 50")));
        let paused_json = serde_json::to_string(&paused_pub).unwrap();
        assert!(!paused_json.contains("alice"));
        assert!(!paused_json.contains("private_project"));
        assert!(!paused_json.contains("secret"));
    }

    #[test]
    fn test_evaluate_public_status_health_check_and_pid_liveness() {
        assert!(crate::platform::is_process_pid_alive(std::process::id()));
        assert!(!crate::platform::is_process_pid_alive(0));

        let base_pub = SystemBackupPublicStatus {
            version: Some("0.5.18".to_string()),
            pid: std::process::id(),
            uptime_secs: 120,
            phase: DaemonPhase::Syncing,
            paused: false,
            roots: Vec::new(),
            fast_in_flight: 2,
            heavy_in_flight: 4,
            pending_conflicts: 0,
            rejected_uploads_count: 0,
            warnings_count: 0,
            active_root: Some("data1".to_string()),
            active_stage: Some("uploading_files".to_string()),
            progress_done: Some(10),
            progress_total: Some(100),
            active_unit_completed: Some(1),
            active_unit_total: Some(9),
            active_unit_name: None,
            active_unit_uploads: None,
            rejected_uploads_by_reason: None,
            queued_operations_count: 2,
            api_requests_total: Some(500),
            api_rate_limited_total: Some(0),
            api_retries_total: Some(0),
            upload_bytes_total: None,
            upload_bytes_per_sec: None,
            upload_pacing_interval_ms: None,
            upload_pacing_multi_host: None,
            warning_categories: None,
            open_alert_incidents_by_kind: None,
            circuit_breaker_root: None,
            circuit_breaker_deletes: None,
            circuit_breaker_limit: None,
            circuit_breaker_paused_roots: Vec::new(),
            waiting_folders: 0,
            pause_reason: None,
            alert_email_verified: None,
            open_alert_incidents: 0,
            unsnoozed_alert_incidents: None,
            disk_health: None,
            max_upload_size_bytes: None,
            last_sync_at: Some("2026-12-13T07:43:34Z".to_string()),
            updated_at: "2026-12-13T20:00:00Z".to_string(),
        };

        let ok_verdict = evaluate_public_status_health_check(&base_pub, true);
        assert!(ok_verdict.healthy);
        assert_eq!(ok_verdict.exit_code, HEALTH_EXIT_OK);

        let dead_verdict = evaluate_public_status_health_check(&base_pub, false);
        assert!(!dead_verdict.healthy);
        assert_eq!(dead_verdict.exit_code, HEALTH_EXIT_DAEMON_UNREACHABLE);

        let mut auth_pub = base_pub.clone();
        auth_pub.phase = DaemonPhase::AuthRequired;
        assert_eq!(
            evaluate_public_status_health_check(&auth_pub, true).exit_code,
            HEALTH_EXIT_AUTH_REQUIRED
        );

        let mut cb_pub = base_pub.clone();
        cb_pub.circuit_breaker_root = Some("home".to_string());
        cb_pub.circuit_breaker_deletes = Some(75);
        cb_pub.circuit_breaker_limit = Some(50);
        assert_eq!(
            evaluate_public_status_health_check(&cb_pub, true).exit_code,
            HEALTH_EXIT_RECOVERY_NEEDED
        );

        let mut waiting_pub = base_pub.clone();
        waiting_pub.waiting_folders = 1;
        let waiting = evaluate_public_status_health_check(&waiting_pub, true);
        assert!(!waiting.healthy);
        assert_eq!(waiting.status_code, "folders_waiting");

        let mut conf_pub = base_pub;
        conf_pub.pending_conflicts = 3;
        assert_eq!(
            evaluate_public_status_health_check(&conf_pub, true).exit_code,
            HEALTH_EXIT_CONFLICTS_PENDING
        );

        // Verify persisted `last_sync_at` fallback from `sync_roots.last_full_scan_at` and override via `meta`.
        let tmp = TempDir::new().unwrap();
        let store = StateStore::open_in_memory().unwrap();
        assert_eq!(store.load_persisted_last_sync_at().unwrap(), None);
        let root_dir = tmp.path().join("ex0");
        fs::create_dir_all(&root_dir).unwrap();
        let root = crate::startup::initialize_sync_root(
            &store,
            &crate::startup::MountTable::default(),
            "b0",
            "data0",
            crate::db::SyncMode::BackupUploadOnly,
            &root_dir,
            None,
        )
        .unwrap();
        let scan_ts = chrono::DateTime::parse_from_rfc3339("2026-12-13T07:43:34Z")
            .unwrap()
            .with_timezone(&Utc);
        store
            .update_sync_root_last_full_scan(root.id, scan_ts)
            .unwrap();
        assert_eq!(
            store.load_persisted_last_sync_at().unwrap().as_deref(),
            Some("2026-12-13T07:43:34Z")
        );
        store
            .set_persisted_last_sync_at("2026-12-13T21:00:00Z")
            .unwrap();
        assert_eq!(
            store.load_persisted_last_sync_at().unwrap().as_deref(),
            Some("2026-12-13T21:00:00Z")
        );
    }

    #[test]
    fn test_heal_systemd_user_service_also_updates_watchdog_service_unit() {
        let tmp = TempDir::new().unwrap();
        let real_home = RealUserHome::from_path(tmp.path().join("home"));
        let state_root = tmp.path().join("state");
        fs::create_dir_all(real_home.path()).unwrap();
        fs::create_dir_all(&state_root).unwrap();

        let store = StateStore::open_in_memory().unwrap();
        let old_exec = tmp.path().join("old/OpenBoxSync.AppImage");
        let new_exec = tmp.path().join("new/OpenBoxSync.AppImage");
        let spec = SystemdServiceSpec {
            exec_path: old_exec.clone(),
            state_root: state_root.clone(),
            log_format: LogFormat::Compact,
            max_upload_kbps: None,
            max_download_kbps: None,
            enable_watchdog: true,
            watchdog_interval_secs: DEFAULT_WATCHDOG_INTERVAL_SECS,
        };
        install_systemd_user_service(&store, &real_home, &spec, false, false).unwrap();

        let old_exec_escaped = escape_systemd_exec_arg(&old_exec.to_string_lossy());
        let new_exec_escaped = escape_systemd_exec_arg(&new_exec.to_string_lossy());
        let main_unit = fs::read_to_string(real_home.systemd_user_service_path()).unwrap();
        let wd_unit = fs::read_to_string(real_home.systemd_user_watchdog_service_path()).unwrap();
        assert!(main_unit.contains(&old_exec_escaped));
        assert!(wd_unit.contains(&old_exec_escaped));

        // Healing after binary moved must update BOTH main unit AND watchdog service unit.
        let healed =
            heal_systemd_user_service_if_enabled(&store, &real_home, &new_exec, &state_root)
                .unwrap();
        assert!(healed);
        let main_after = fs::read_to_string(real_home.systemd_user_service_path()).unwrap();
        let wd_after = fs::read_to_string(real_home.systemd_user_watchdog_service_path()).unwrap();
        assert!(main_after.contains(&new_exec_escaped));
        assert!(wd_after.contains(&new_exec_escaped));
        assert!(!wd_after.contains(&old_exec_escaped));

        // Second call with unchanged exec path is an idempotent no-op.
        assert!(
            !heal_systemd_user_service_if_enabled(&store, &real_home, &new_exec, &state_root)
                .unwrap()
        );
    }
}
