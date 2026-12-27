//! Deterministic health-check verdict evaluation (`openboxsync status --check`) and alert hooks.

use super::public_status::SystemBackupPublicStatus;
use crate::ipc::{DaemonPhase, DaemonStatus};
use crate::paths::{sanitize_host_command_env, RealUserHome};
use serde::{Deserialize, Serialize};
use std::io;
use std::path::Path;
use std::process::{Command, Stdio};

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

pub(super) fn describe_waiting_folders(count: usize) -> Option<String> {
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
