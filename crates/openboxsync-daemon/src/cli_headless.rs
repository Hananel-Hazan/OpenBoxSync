//! Headless, server, SSH, and CLI-lifecycle subcommands for `openboxsync`:
//! `status --check`, `auth-test` (native/cli/ccg/jwt + manual-code), `setup`, `ls`,
//! `roots list|add|move|remove|set-mode`, `deselect-subtree`, `conflicts list|resolve`,
//! `recovery status|apply`, `service install|uninstall|status`, and `bandwidth status|set`.

use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use openboxsync_core::alerts::{is_alert_email_verified_in_paths, run_watchdog_email_check};
use openboxsync_core::auth::box_cli::{BoxCliBridgeProvider, BoxCliConfig};
use openboxsync_core::auth::oauth2::{NativeOAuth2Provider, OAuth2ClientConfig};
use openboxsync_core::auth::probe::probe_box_api_with_as_user;
use openboxsync_core::auth::server_auth::{
    BoxSubjectType, CcgAuthProvider, CcgConfig, JwtAuthProvider, JwtServerConfig,
};
use openboxsync_core::auth::{
    resolve_configured_api_urls, AuthError, AuthModeConfig, AuthProvider, BoxCloudPreset,
};
use openboxsync_core::box_api::{
    BandwidthLimiter, BoxApiClient, BoxApiConfig, DEFAULT_BOX_API_BASE_URL,
    DEFAULT_BOX_UPLOAD_BASE_URL,
};
use openboxsync_core::db::{ExclusionRuleType, StateStore, SyncMode, SyncRoot, SyncState};
use openboxsync_core::ignore::normalize_rel_path;
use openboxsync_core::ipc::{
    clear_circuit_breaker_report, clear_stale_circuit_breaker_report, is_socket_alive,
    load_circuit_breaker_report, BoxFolderItemDto, BoxFolderListing, ConflictResolutionDto,
    ConflictSummary, DeselectDirtyPolicyDto, IpcClient, IpcPayload, IpcRequest, IpcResponse,
    RecoveryAction, RootStatusSummary, TransferSettingsDto,
};
use openboxsync_core::logging::LogFormat;
use openboxsync_core::pacing::{
    format_minute_hhmm, parse_hhmm_minute, AdaptivePacingPolicy, BandwidthScheduleRule,
    PacingConditionAction, ScheduleDays, SystemPacingEnvironment, MAX_LOW_BATTERY_THRESHOLD_PCT,
    MIN_LOW_BATTERY_THRESHOLD_PCT,
};
use openboxsync_core::paths::{write_file_atomic_preserve_dir, AppPaths, RealUserHome};
use openboxsync_core::platform::is_process_pid_alive;
use openboxsync_core::queue::{QueueConfig, TwoLaneExecutor};
use openboxsync_core::reconciler::{
    clear_backup_scan_checkpoint, ConflictResolutionChoice, DeselectDirtyPolicy, ReconcilePolicy,
    SyncEngine,
};
use openboxsync_core::restore::{
    execute_verified_restore, RestoreConflictPolicy, RestoreOptions, DEFAULT_RESTORE_CONCURRENCY,
};
use openboxsync_core::service::{
    evaluate_daemon_health_check, evaluate_public_status_health_check,
    install_systemd_user_service, query_systemd_user_service_status,
    render_system_backup_service_unit, render_system_watchdog_service_unit,
    render_system_watchdog_timer_unit, render_user_service_unit, render_user_watchdog_service_unit,
    render_user_watchdog_timer_unit, run_alert_hook_command, uninstall_systemd_user_service,
    HealthCheckVerdict, ServiceStatusDto, SystemBackupPublicStatus, SystemBackupRootSummary,
    SystemdServiceSpec, DEFAULT_WATCHDOG_INTERVAL_SECS, HEALTH_EXIT_DAEMON_UNREACHABLE,
    SYSTEM_SERVICE_UNIT_NAME, SYSTEM_WATCHDOG_SERVICE_UNIT_NAME, SYSTEM_WATCHDOG_TIMER_UNIT_NAME,
};
use openboxsync_core::startup::{
    effective_sync_root_path, initialize_sync_root, move_sync_root_local_dir,
    normalize_lexical_path, probe_fuse_available, refresh_healthy_roots_for_new_machine,
    relink_or_recreate_root_marker, set_autostart_enabled, MountTable, StartupEnvironment,
    StartupValidator,
};
use openboxsync_core::transfers::{format_human_bytes, TransferConfig};
use openboxsync_core::UNOFFICIAL_NOTICE;
use openboxsync_daemon::daemon::resolve_auth_provider;
use std::path::{Path, PathBuf};
use std::sync::Arc;

// ============================================================================
// Shared CLI ValueEnums
// ============================================================================

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderKindArg {
    Native,
    Cli,
    Ccg,
    Jwt,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubjectTypeArg {
    Enterprise,
    User,
}

impl From<SubjectTypeArg> for BoxSubjectType {
    fn from(arg: SubjectTypeArg) -> Self {
        match arg {
            SubjectTypeArg::Enterprise => Self::Enterprise,
            SubjectTypeArg::User => Self::User,
        }
    }
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloudPresetCliArg {
    Standard,
    #[value(alias = "govcloud")]
    GovCloud,
}

impl From<CloudPresetCliArg> for BoxCloudPreset {
    fn from(arg: CloudPresetCliArg) -> Self {
        match arg {
            CloudPresetCliArg::Standard => Self::Standard,
            CloudPresetCliArg::GovCloud => Self::GovCloud,
        }
    }
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncModeCliArg {
    #[value(alias = "active", alias = "active_two_way")]
    ActiveTwoWay,
    #[value(alias = "clone", alias = "low_freq_clone")]
    LowFreqClone,
    #[value(alias = "online", alias = "online_only")]
    OnlineOnly,
    #[value(
        alias = "backup",
        alias = "backup-only",
        alias = "backup_only",
        alias = "backup_upload_only"
    )]
    BackupUploadOnly,
}

impl From<SyncModeCliArg> for SyncMode {
    fn from(arg: SyncModeCliArg) -> Self {
        match arg {
            SyncModeCliArg::ActiveTwoWay => Self::ActiveTwoWay,
            SyncModeCliArg::LowFreqClone => Self::LowFreqClone,
            SyncModeCliArg::OnlineOnly => Self::OnlineOnly,
            SyncModeCliArg::BackupUploadOnly => Self::BackupUploadOnly,
        }
    }
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirtyPolicyCliArg {
    #[value(alias = "abort-if-dirty", alias = "abort_if_dirty")]
    Abort,
    #[value(alias = "upload-dirty-then-remove", alias = "upload_dirty_then_remove")]
    Upload,
    #[value(alias = "discard-local-edits", alias = "discard_local_edits")]
    Discard,
}

impl From<DirtyPolicyCliArg> for DeselectDirtyPolicyDto {
    fn from(arg: DirtyPolicyCliArg) -> Self {
        match arg {
            DirtyPolicyCliArg::Abort => Self::AbortIfDirty,
            DirtyPolicyCliArg::Upload => Self::UploadDirtyThenRemove,
            DirtyPolicyCliArg::Discard => Self::DiscardLocalEdits,
        }
    }
}

#[allow(clippy::enum_variant_names)]
#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictChoiceCliArg {
    #[value(alias = "local", alias = "keep_local")]
    KeepLocal,
    #[value(alias = "box", alias = "remote", alias = "keep_box")]
    KeepBox,
    #[value(alias = "both", alias = "keep_both")]
    KeepBoth,
}

impl From<ConflictChoiceCliArg> for ConflictResolutionDto {
    fn from(arg: ConflictChoiceCliArg) -> Self {
        match arg {
            ConflictChoiceCliArg::KeepLocal => Self::KeepLocal,
            ConflictChoiceCliArg::KeepBox => Self::KeepBox,
            ConflictChoiceCliArg::KeepBoth => Self::KeepBoth,
        }
    }
}

// ============================================================================
// 1. `openboxsync status [--check] [--alert-cmd <CMD>] [--json]`
// ============================================================================

#[derive(Args, Debug)]
pub struct StatusCommandArgs {
    /// Exit with deterministic monitoring status code (0=OK, 2=daemon unreachable, 3=setup/auth needed, 4=recovery/circuit-breaker needed, 5=pending large conflicts)
    #[arg(long)]
    pub check: bool,

    /// Optional shell command to invoke when `--check` detects a non-healthy state (receives `OPENBOXSYNC_ALERT_EXIT`, `OPENBOXSYNC_ALERT_CODE`, `OPENBOXSYNC_ALERT_REASON`)
    #[arg(long)]
    pub alert_cmd: Option<String>,

    /// Read `<state_root>/auth/alert_email.json` directly and dispatch verified alert/watchdog emails if unhealthy (including when the daemon is crashed/unreachable)
    #[arg(long)]
    pub email_on_failure: bool,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

pub fn print_public_system_status(pub_status: &SystemBackupPublicStatus, note: Option<&str>) {
    println!("OpenBoxSync System Backup Status (Read-Only Public View — {UNOFFICIAL_NOTICE})");
    if let Some(n) = note {
        println!("  Note:             {n}");
    }
    if let Some(ref ver) = pub_status.version {
        println!("  Version:          v{ver}");
    }
    println!("  PID:              {}", pub_status.pid);
    println!("  Uptime:           {}s", pub_status.uptime_secs);
    println!(
        "  Phase:            {} (paused={})",
        pub_status.phase.label(),
        pub_status.paused
    );
    if let Some(ref reason) = pub_status.pause_reason {
        println!("  Pause Reason:     {reason}");
    }
    println!(
        "  In-Flight Lanes:  fast={}, heavy={}",
        pub_status.fast_in_flight, pub_status.heavy_in_flight
    );
    if let Some(reqs) = pub_status.api_requests_total {
        println!(
            "  Box API Calls:    requests={}, 429s={}, retries={}",
            reqs,
            pub_status.api_rate_limited_total.unwrap_or(0),
            pub_status.api_retries_total.unwrap_or(0)
        );
    }
    if let Some(max_bytes) = pub_status.max_upload_size_bytes.filter(|&b| b > 0) {
        println!(
            "  Box Upload Cap:   {}",
            openboxsync_core::transfers::format_human_bytes(max_bytes)
        );
    }
    if let Some(uploaded) = pub_status.upload_bytes_total.filter(|&b| b > 0) {
        let rate_suffix = match pub_status.upload_bytes_per_sec.filter(|&bps| bps > 0) {
            Some(bps) => format!(
                " ({}/s)",
                openboxsync_core::transfers::format_human_bytes(bps)
            ),
            None => String::new(),
        };
        println!(
            "  Uploaded This Run:{}{}",
            openboxsync_core::transfers::format_human_bytes(uploaded),
            rate_suffix
        );
    }
    if let Some(ref root) = pub_status.active_root {
        let stage = pub_status.active_stage.as_deref().unwrap_or("syncing");
        let batch_prog = match (pub_status.progress_done, pub_status.progress_total) {
            (Some(d), Some(t)) if t > 0 => format!(" ({d}/{t} in current batch)"),
            (Some(d), None) => format!(" ({d} done)"),
            _ => String::new(),
        };
        let unit_prog = format_public_active_unit_progress(pub_status);
        println!("  Active Backup:    '{root}' — {stage}{batch_prog}{unit_prog}");
    }
    if pub_status.queued_operations_count > 0 {
        println!(
            "  Queued Jobs:      {} pending",
            pub_status.queued_operations_count
        );
    }
    println!("  Pending Conflicts:{}", pub_status.pending_conflicts);
    if pub_status.rejected_uploads_count > 0 {
        if let Some(ref by_reason) = pub_status.rejected_uploads_by_reason {
            let parts: Vec<String> = by_reason.iter().map(|(k, v)| format!("{k}={v}")).collect();
            println!(
                "  Skipped Uploads:  {} ({})",
                pub_status.rejected_uploads_count,
                parts.join(", ")
            );
        } else {
            println!("  Skipped Uploads:  {}", pub_status.rejected_uploads_count);
        }
    }
    if pub_status.warnings_count > 0 {
        if let Some(ref cats) = pub_status.warning_categories {
            let parts: Vec<String> = cats.iter().map(|(k, v)| format!("{k}={v}")).collect();
            println!(
                "  Warnings Count:   {} ({})",
                pub_status.warnings_count,
                parts.join(", ")
            );
        } else {
            println!("  Warnings Count:   {}", pub_status.warnings_count);
        }
    }
    if pub_status.alert_email_verified.is_some() || pub_status.open_alert_incidents > 0 {
        let verified_txt = match pub_status.alert_email_verified {
            Some(true) => "verified",
            Some(false) => "unverified",
            None => "unknown",
        };
        let snoozed_suffix = match pub_status.unsnoozed_alert_incidents {
            Some(unsnoozed) if unsnoozed < pub_status.open_alert_incidents => {
                format!(", {} snoozed", pub_status.open_alert_incidents - unsnoozed)
            }
            _ => String::new(),
        };
        let incident_detail = match pub_status.open_alert_incidents_by_kind.as_ref() {
            Some(by_kind) if !by_kind.is_empty() => {
                let parts: Vec<String> = by_kind.iter().map(|(k, v)| format!("{k}={v}")).collect();
                format!(
                    "open_incidents={}{snoozed_suffix}: {}",
                    pub_status.open_alert_incidents,
                    parts.join(", ")
                )
            }
            _ => format!(
                "open_incidents={}{snoozed_suffix}",
                pub_status.open_alert_incidents
            ),
        };
        println!("  Alert Email:      {verified_txt} ({incident_detail})");
    }
    if let Some(deletes) = pub_status.circuit_breaker_deletes {
        let extra = if pub_status.circuit_breaker_paused_roots.len() > 1 {
            format!(
                " (+{} other paused: {})",
                pub_status.circuit_breaker_paused_roots.len() - 1,
                pub_status.circuit_breaker_paused_roots[1..].join(", ")
            )
        } else {
            String::new()
        };
        let scope_note = if !pub_status.paused {
            " [other roots still syncing]"
        } else {
            ""
        };
        println!(
            "  Circuit Breaker:  {} missing file(s) in '{}' (limit={}){extra}{scope_note}",
            deletes,
            pub_status
                .circuit_breaker_root
                .as_deref()
                .unwrap_or("backup root"),
            pub_status.circuit_breaker_limit.unwrap_or(50)
        );
    }
    if let Some(ref last) = pub_status.last_sync_at {
        println!("  Last Sync:        {last}");
    }
    println!("  Updated At:       {}", pub_status.updated_at);
    if !pub_status.roots.is_empty() {
        println!("  Backup Roots:");
        for r in &pub_status.roots {
            let scan_txt = format_public_root_scan_status(pub_status, r);
            println!(
                "    - [{}] {} (mode={:?}, priority={}, tracked={}, last_full_scan={})",
                if r.enabled { "enabled" } else { "disabled" },
                r.name,
                r.sync_mode,
                r.scan_priority.as_str(),
                r.tracked_items,
                scan_txt
            );
        }
    }
}

fn format_public_active_unit_progress(pub_status: &SystemBackupPublicStatus) -> String {
    let unit_detail = match (
        pub_status.active_unit_name.as_deref(),
        pub_status.active_unit_uploads.filter(|&u| u > 0),
    ) {
        (Some(unit), Some(uploads)) => Some(format!(
            "{} in {unit}",
            openboxsync_core::alerts::format_compact_count(uploads as u64)
        )),
        (Some(unit), None) => Some(unit.to_string()),
        (None, Some(uploads)) => Some(format!(
            "{} uploaded",
            openboxsync_core::alerts::format_compact_count(uploads as u64)
        )),
        (None, None) => None,
    };
    match (
        pub_status.active_unit_completed,
        pub_status.active_unit_total,
        unit_detail,
    ) {
        (Some(c), Some(t), Some(detail)) if t > 0 => format!(" [{c}/{t} folders · {detail}]"),
        (Some(c), Some(t), None) if t > 0 => format!(" [{c}/{t} folders]"),
        (_, _, Some(detail)) => format!(" [{detail}]"),
        _ => String::new(),
    }
}

fn format_public_root_scan_status<'a>(
    pub_status: &'a SystemBackupPublicStatus,
    root: &'a SystemBackupRootSummary,
) -> &'a str {
    if let Some(ts) = root.last_full_scan_at.as_deref() {
        return ts;
    }
    if !root.enabled {
        return "disabled";
    }
    if pub_status.active_root.as_deref() == Some(root.name.as_str()) {
        return "in progress";
    }
    if pub_status
        .circuit_breaker_paused_roots
        .iter()
        .any(|name| name == &root.name)
    {
        return "paused (safety guard)";
    }
    if root.tracked_items > 0 {
        return "partial (queued)";
    }
    if pub_status.queued_operations_count > 0 || pub_status.active_root.is_some() {
        return "queued (not started)";
    }
    "pending first scan"
}

const PUBLIC_STATUS_RESTART_RECENT_WINDOW_SECS: i64 = 45;
const PUBLIC_STATUS_RESTART_POLL_INTERVAL: std::time::Duration =
    std::time::Duration::from_millis(250);
const PUBLIC_STATUS_RESTART_MAX_POLLS: usize = 16;

fn is_public_status_recently_updated(
    pub_status: &SystemBackupPublicStatus,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    chrono::DateTime::parse_from_rfc3339(&pub_status.updated_at)
        .ok()
        .is_some_and(|ts| {
            let age_secs = (now - ts.with_timezone(&chrono::Utc)).num_seconds();
            (-5..=PUBLIC_STATUS_RESTART_RECENT_WINDOW_SECS).contains(&age_secs)
        })
}

async fn load_live_public_status_with_restart_grace(
    path: &Path,
) -> Option<SystemBackupPublicStatus> {
    let initial = SystemBackupPublicStatus::load_from_path(path)?;
    if is_process_pid_alive(initial.pid) {
        return Some(initial);
    }
    if !is_public_status_recently_updated(&initial, chrono::Utc::now()) {
        return None;
    }
    for _ in 0..PUBLIC_STATUS_RESTART_MAX_POLLS {
        tokio::time::sleep(PUBLIC_STATUS_RESTART_POLL_INTERVAL).await;
        if let Some(fresh) = SystemBackupPublicStatus::load_from_path(path) {
            if is_process_pid_alive(fresh.pid) {
                return Some(fresh);
            }
        }
    }
    None
}

pub async fn run_status_command<F>(
    paths: &AppPaths,
    system_mode: bool,
    allow_default_system_fallback: bool,
    args: StatusCommandArgs,
    print_human_status: F,
) -> Result<()>
where
    F: FnOnce(&openboxsync_core::ipc::DaemonStatus),
{
    let sock = paths.socket_path();
    if !args.check {
        match IpcClient::send(&sock, &IpcRequest::Status).await {
            Ok(resp) => {
                if args.json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                    if matches!(resp, IpcResponse::Error { .. }) {
                        bail!("daemon returned an error");
                    }
                    return Ok(());
                }
                match resp {
                    IpcResponse::Ok(IpcPayload::Status(status)) => {
                        print_human_status(&status);
                        return Ok(());
                    }
                    IpcResponse::Error { code, message } => {
                        bail!("daemon error [{code}]: {message}")
                    }
                    other => {
                        println!("{}", serde_json::to_string_pretty(&other)?);
                        return Ok(());
                    }
                }
            }
            Err(ipc_err) => {
                // 1. Same-profile public status fallback (e.g. non-root user running
                //    `openboxsync --system status [--json]` when `/var/lib/openboxsync/run.sock`
                //    is `0700` owned by the `openboxsync` service user, including brief
                //    `systemctl restart` startup handoff windows).
                if let Some(pub_status) =
                    load_live_public_status_with_restart_grace(&paths.public_status_path()).await
                {
                    if args.json {
                        println!("{}", serde_json::to_string_pretty(&pub_status)?);
                    } else {
                        print_public_system_status(&pub_status, None);
                    }
                    return Ok(());
                }

                // 2. Headless server convenience: when a non-root user runs bare `openboxsync status`
                //    with no custom `--home`, no portable `.home`, and no personal `state.sqlite`
                //    configured, display the active `--system` backup service status if running.
                if !system_mode && allow_default_system_fallback && !args.json {
                    let default_sys_pub =
                        openboxsync_core::platform::default_system_state_root_path()
                            .join(openboxsync_core::paths::PUBLIC_SYSTEM_STATUS_FILENAME);
                    if let Some(pub_status) =
                        load_live_public_status_with_restart_grace(&default_sys_pub).await
                    {
                        if !paths.db_path().exists() {
                            print_public_system_status(
                                &pub_status,
                                Some("No personal user daemon is configured; showing active system backup service (`--system`)."),
                            );
                            return Ok(());
                        }
                        return Err(ipc_err).with_context(|| {
                            format!(
                                "failed to contact personal OpenBoxSync daemon at {} (note: system backup service PID {} is active; run `openboxsync --system status` to inspect it)",
                                sock.display(),
                                pub_status.pid
                            )
                        });
                    }
                }

                return Err(ipc_err).with_context(|| {
                    format!("failed to contact OpenBoxSync daemon at {}", sock.display())
                });
            }
        }
    }

    // `--check` health evaluation mode with deterministic exit codes (0, 2, 3, 4, 5).
    let mut public_status_opt: Option<SystemBackupPublicStatus> = None;
    let (verdict, status_opt) = match IpcClient::send(&sock, &IpcRequest::Status).await {
        Ok(IpcResponse::Ok(IpcPayload::Status(status))) => {
            let v = evaluate_daemon_health_check(&status);
            (v, Some(status))
        }
        Ok(IpcResponse::Error { code, message }) => (
            HealthCheckVerdict {
                healthy: false,
                exit_code: HEALTH_EXIT_DAEMON_UNREACHABLE,
                status_code: format!("daemon_ipc_error_{code}"),
                reason: message,
            },
            None,
        ),
        Ok(_) => (
            HealthCheckVerdict {
                healthy: false,
                exit_code: HEALTH_EXIT_DAEMON_UNREACHABLE,
                status_code: "unexpected_ipc_payload".to_string(),
                reason: "Unexpected IPC response payload from daemon".to_string(),
            },
            None,
        ),
        Err(err) => {
            let pub_path = paths.public_status_path();
            if let Some(live_pub) = load_live_public_status_with_restart_grace(&pub_path).await {
                let v = evaluate_public_status_health_check(&live_pub, true);
                public_status_opt = Some(live_pub);
                (v, None)
            } else if let Some(stale_pub) = SystemBackupPublicStatus::load_from_path(&pub_path) {
                (evaluate_public_status_health_check(&stale_pub, false), None)
            } else {
                (
                    HealthCheckVerdict {
                        healthy: false,
                        exit_code: HEALTH_EXIT_DAEMON_UNREACHABLE,
                        status_code: "daemon_unreachable".to_string(),
                        reason: format!("Daemon is not running at {}: {err}", sock.display()),
                    },
                    None,
                )
            }
        }
    };

    if !verdict.healthy {
        if let Some(ref alert_cmd) = args.alert_cmd {
            let real_home = RealUserHome::resolve().ok();
            let _ = run_alert_hook_command(alert_cmd, &verdict, paths.root(), real_home.as_ref());
        }
    }

    let mut watchdog_outcome_label: Option<String> = None;
    if args.email_on_failure {
        if let Some(outcome) =
            run_watchdog_email_check(paths, system_mode, &verdict, None, chrono::Utc::now()).await
        {
            watchdog_outcome_label = Some(format!("{outcome:?}"));
        }
    }

    if args.json {
        let mut out = serde_json::json!({
            "healthy": verdict.healthy,
            "exit_code": verdict.exit_code,
            "status_code": verdict.status_code,
            "reason": verdict.reason,
            "daemon_status": status_opt,
        });
        if let Some(pub_st) = public_status_opt {
            out["public_status"] = serde_json::to_value(pub_st)?;
        }
        if let Some(wd) = watchdog_outcome_label {
            out["watchdog_email_outcome"] = serde_json::Value::String(wd);
        }
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else if verdict.healthy {
        println!("OK [{}]: {}", verdict.status_code, verdict.reason);
    } else {
        eprintln!(
            "UNHEALTHY (exit {}) [{}]: {}",
            verdict.exit_code, verdict.status_code, verdict.reason
        );
    }

    if verdict.exit_code != 0 {
        std::process::exit(verdict.exit_code);
    }
    Ok(())
}

// ============================================================================
// 2. `openboxsync auth-test` (Native OAuth2, Manual Code, Box CLI, CCG, JWT)
// ============================================================================

#[derive(Args, Debug, Clone)]
pub struct AuthTestCommandArgs {
    /// Authentication provider (`native`, `cli`, `ccg`, or `jwt`)
    #[arg(long, value_enum, default_value_t = ProviderKindArg::Native)]
    pub provider: ProviderKindArg,

    /// Box cloud environment preset (`standard` or `govcloud` / `gov-cloud`)
    #[arg(long, value_enum)]
    pub cloud_preset: Option<CloudPresetCliArg>,

    /// Run login flow before probing the Box API
    #[arg(long)]
    pub login: bool,

    /// Headless copy-paste OAuth 2.0 login (prints authorize URL and reads pasted redirect URL or authorization code)
    #[arg(long, visible_alias = "code")]
    pub manual_code: bool,

    /// Non-interactive authorization code or full redirected `?code=...&state=...` URL (for scripts/SSH automation)
    #[arg(long)]
    pub auth_code: Option<String>,

    /// Force an immediate token refresh before probing the Box API
    #[arg(long)]
    pub refresh: bool,

    /// Box Client ID (OAuth2 or CCG)
    #[arg(long)]
    pub client_id: Option<String>,

    /// Box Client Secret (OAuth2 or CCG)
    #[arg(long)]
    pub client_secret: Option<String>,

    /// OAuth2 Redirect URI override
    #[arg(long)]
    pub redirect_uri: Option<String>,

    /// Unattended server auth subject type (`enterprise` or `user` for `--provider ccg` / `jwt`)
    #[arg(long, value_enum)]
    pub subject_type: Option<SubjectTypeArg>,

    /// Unattended server auth subject ID (Box Enterprise ID or User ID for `--provider ccg` / `jwt`)
    #[arg(long)]
    pub subject_id: Option<String>,

    /// Path to Box Developer Console `*_config.json` (`boxAppSettings`) file to import for `--provider jwt`
    #[arg(long)]
    pub jwt_config: Option<PathBuf>,

    /// Optional Box `As-User` ID header for enterprise service-account impersonation (`ccg` / `jwt`)
    #[arg(long)]
    pub as_user: Option<String>,

    /// Optional OAuth2/CCG/JWT token URL override (for GovCloud or local test servers)
    #[arg(long)]
    pub token_url: Option<String>,

    /// Path to `@box/cli` binary when using `--provider cli`
    #[arg(long, default_value = "box")]
    pub box_bin: PathBuf,

    /// Box API base URL override
    #[arg(long, default_value = DEFAULT_BOX_API_BASE_URL)]
    pub api_base_url: String,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

pub async fn run_auth_test_command(
    paths: &AppPaths,
    system_mode: bool,
    headless_mode: bool,
    args: AuthTestCommandArgs,
) -> Result<()> {
    paths.ensure_dirs_for_mode(system_mode)?;
    let explicit_preset = args.cloud_preset.map(BoxCloudPreset::from);

    let provider: Box<dyn AuthProvider> = match args.provider {
        ProviderKindArg::Native => {
            let client_path = paths.oauth_client_path();
            let mut config = match (args.client_id.clone(), args.client_secret.clone()) {
                (Some(id), Some(secret)) => {
                    let preset = explicit_preset.unwrap_or(BoxCloudPreset::Standard);
                    let mut cfg = OAuth2ClientConfig::with_preset(
                        id,
                        secret,
                        args.redirect_uri.clone(),
                        preset,
                    );
                    if let Some(ref tu) = args.token_url {
                        cfg.token_url = tu.clone();
                    }
                    if args.api_base_url != DEFAULT_BOX_API_BASE_URL {
                        cfg.api_base_url = args.api_base_url.clone();
                    }
                    cfg.save(&client_path)?;
                    AuthModeConfig::native(preset, &cfg.endpoints())
                        .save(&paths.auth_mode_path())?;
                    cfg
                }
                (None, None) => {
                    let mut cfg = OAuth2ClientConfig::load_or_compile_time_default(&client_path)
                        .with_context(|| {
                            format!(
                                "missing OAuth2 client config at {}; pass --client-id and --client-secret",
                                client_path.display()
                            )
                        })?;
                    if let Some(preset) = explicit_preset {
                        cfg = OAuth2ClientConfig::with_preset(
                            cfg.client_id,
                            cfg.client_secret,
                            args.redirect_uri.clone().or(Some(cfg.redirect_uri)),
                            preset,
                        );
                    }
                    if let Some(ref tu) = args.token_url {
                        cfg.token_url = tu.clone();
                    }
                    if args.api_base_url != DEFAULT_BOX_API_BASE_URL {
                        cfg.api_base_url = args.api_base_url.clone();
                    }
                    if explicit_preset.is_some()
                        || args.token_url.is_some()
                        || args.api_base_url != DEFAULT_BOX_API_BASE_URL
                    {
                        cfg.save(&client_path)?;
                        AuthModeConfig::native(cfg.cloud_preset, &cfg.endpoints())
                            .save(&paths.auth_mode_path())?;
                    }
                    cfg
                }
                _ => bail!("both --client-id and --client-secret must be provided together"),
            };
            if let Some(ref redir) = args.redirect_uri {
                config.redirect_uri = redir.clone();
            }

            let native = NativeOAuth2Provider::new(config, paths.oauth_tokens_path())?;
            if let Some(ref pasted) = args.auth_code {
                native.manual_code_login_with_input(pasted, None).await?;
            } else if args.login {
                if args.manual_code {
                    native.interactive_manual_code_login().await?;
                } else {
                    let has_display = !headless_mode
                        && (std::env::var_os("WAYLAND_DISPLAY").is_some()
                            || std::env::var_os("DISPLAY").is_some());
                    native.interactive_login(has_display).await?;
                }
            }
            Box::new(native)
        }
        ProviderKindArg::Cli => {
            let preset = explicit_preset.unwrap_or(BoxCloudPreset::Standard);
            if explicit_preset.is_some() || args.login {
                AuthModeConfig::cli(args.box_bin.clone(), preset, &preset.endpoints())
                    .save(&paths.auth_mode_path())?;
            }
            let mut cfg = BoxCliConfig::new(paths.root());
            cfg.bin_path = args.box_bin.clone();
            let cli_provider = BoxCliBridgeProvider::new(cfg);
            match cli_provider.probe_version_and_capabilities().await {
                Ok(ver_info) => {
                    if !args.json {
                        println!("Box CLI:        {}", ver_info.summary_line());
                    }
                    if ver_info.is_blocking_incompatible() {
                        let msg = ver_info
                            .warning_or_error
                            .clone()
                            .unwrap_or_else(|| ver_info.summary_line());
                        bail!("{msg}");
                    }
                    if let Some(ref warn) = ver_info.warning_or_error {
                        eprintln!("Warning: {warn}");
                    }
                }
                Err(AuthError::CliNotFound(bin)) => {
                    bail!(
                        "Box CLI binary not found at {} - install `@box/cli` v4.6.0+ (`npm install --global @box/cli@latest`) or pass `--box-bin <PATH>`",
                        bin.display()
                    );
                }
                Err(err) => {
                    eprintln!("Note: could not pre-probe `@box/cli` version ({err})");
                }
            }
            if args.login {
                if args.manual_code || headless_mode {
                    let _ = cli_provider.interactive_code_login().await?;
                } else {
                    cli_provider.interactive_login().await?;
                }
            }
            Box::new(cli_provider)
        }
        ProviderKindArg::Ccg => {
            let ccg_path = paths.ccg_config_path();
            let preset = explicit_preset.unwrap_or(BoxCloudPreset::Standard);
            let mut endpoints = preset.endpoints();
            if let Some(ref tu) = args.token_url {
                endpoints.token_url = tu.clone();
            }
            if args.api_base_url != DEFAULT_BOX_API_BASE_URL {
                endpoints.api_base_url = args.api_base_url.clone();
            }

            let cfg = match (
                args.client_id.clone(),
                args.client_secret.clone(),
                args.subject_id.clone(),
            ) {
                (Some(cid), Some(csec), Some(sid)) => {
                    let st = args
                        .subject_type
                        .map(BoxSubjectType::from)
                        .unwrap_or(BoxSubjectType::Enterprise);
                    let built = CcgConfig::with_endpoints(
                        cid,
                        csec,
                        st,
                        sid,
                        args.as_user.clone(),
                        preset,
                        endpoints,
                    );
                    built.save(&ccg_path)?;
                    AuthModeConfig::ccg(preset, &built.endpoints())
                        .save(&paths.auth_mode_path())?;
                    built
                }
                (None, None, None) => {
                    let mut loaded = CcgConfig::load(&ccg_path).with_context(|| {
                        format!(
                            "missing CCG config at {}; pass --client-id, --client-secret, and --subject-id",
                            ccg_path.display()
                        )
                    })?;
                    if let Some(ref au) = args.as_user {
                        loaded.as_user_id = Some(au.clone());
                        loaded.save(&ccg_path)?;
                    }
                    loaded
                }
                _ => bail!(
                    "for `--provider ccg`, pass --client-id, --client-secret, and --subject-id together (or omit all three to test saved credentials)"
                ),
            };
            Box::new(CcgAuthProvider::new(cfg, paths.ccg_tokens_path())?)
        }
        ProviderKindArg::Jwt => {
            let jwt_path = paths.jwt_config_path();
            let preset = explicit_preset.unwrap_or(BoxCloudPreset::Standard);
            let mut endpoints = preset.endpoints();
            if let Some(ref tu) = args.token_url {
                endpoints.token_url = tu.clone();
            }
            if args.api_base_url != DEFAULT_BOX_API_BASE_URL {
                endpoints.api_base_url = args.api_base_url.clone();
            }

            let cfg = if let Some(ref import_file) = args.jwt_config {
                let raw = std::fs::read_to_string(import_file).with_context(|| {
                    format!(
                        "failed to read Box JWT config JSON from {}",
                        import_file.display()
                    )
                })?;
                let built = JwtServerConfig::from_box_app_settings_json(
                    &raw,
                    args.subject_type.map(BoxSubjectType::from),
                    args.subject_id.clone(),
                    args.as_user.clone(),
                    preset,
                    endpoints,
                )?;
                built.save(&jwt_path)?;
                AuthModeConfig::jwt(preset, &built.endpoints()).save(&paths.auth_mode_path())?;
                built
            } else {
                let mut loaded = JwtServerConfig::load(&jwt_path).with_context(|| {
                    format!(
                        "missing JWT server config at {}; pass --jwt-config <box_config.json>",
                        jwt_path.display()
                    )
                })?;
                if let Some(ref au) = args.as_user {
                    loaded.as_user_id = Some(au.clone());
                    loaded.save(&jwt_path)?;
                }
                loaded
            };
            Box::new(JwtAuthProvider::new(cfg, paths.jwt_tokens_path())?)
        }
    };

    let token = if args.refresh {
        provider.force_refresh().await?
    } else {
        provider.access_token().await?
    };

    let (effective_api_url, _) =
        resolve_configured_api_urls(paths, &args.api_base_url, DEFAULT_BOX_UPLOAD_BASE_URL);
    let report =
        probe_box_api_with_as_user(&effective_api_url, &token, provider.as_user_id()).await?;

    // If the background daemon is running, notify it to reload credentials immediately.
    let sock = paths.socket_path();
    if is_socket_alive(&sock).await {
        let _ = IpcClient::send(&sock, &IpcRequest::ReloadAuth).await;
    }

    let enterprise = report
        .user
        .enterprise
        .as_ref()
        .map(|e| e.name.as_str())
        .unwrap_or("Personal / None");

    if args.json {
        let out = serde_json::json!({
            "provider": provider.provider_name(),
            "state_root": paths.root().display().to_string(),
            "as_user_id": provider.as_user_id(),
            "refreshed": args.refresh,
            "user": {
                "id": report.user.id,
                "name": report.user.name,
                "login": report.user.login,
                "enterprise": report.user.enterprise.as_ref().map(|e| &e.name),
            },
            "root_folder": {
                "id": report.root_folder.id,
                "name": report.root_folder.name,
                "total_count": report.root_folder.total_count,
            }
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    println!("Provider:       {}", provider.provider_name());
    if let Some(as_uid) = provider.as_user_id() {
        println!("As-User ID:     {as_uid}");
    }
    println!("State Root:     {}", paths.root().display());
    println!(
        "Token Refresh:  {}",
        if args.refresh {
            "ok (rotated)"
        } else {
            "cached/valid"
        }
    );
    println!(
        "User:           {} <{}> (id: {})",
        report.user.name, report.user.login, report.user.id
    );
    println!("Enterprise:     {enterprise}");
    println!(
        "Root Folder:    {} (id: {}, total_count: {})",
        report.root_folder.name, report.root_folder.id, report.root_folder.total_count
    );

    if !report.root_folder.entries.is_empty() {
        println!("Sample Entries:");
        for item in report.root_folder.entries.iter().take(5) {
            println!("  - [{}] {} (id: {})", item.item_type, item.name, item.id);
        }
    }

    Ok(())
}

// ============================================================================
// 3. `openboxsync setup [--headless] ...`
// ============================================================================

#[derive(Args, Debug)]
pub struct SetupCommandArgs {
    /// Default local Box sync folder path (defaults to `~/Box` in user mode)
    #[arg(long)]
    pub default_root: Option<PathBuf>,

    /// Optional Box folder ID (e.g. `"0"` for All Files) to register immediately as a sync root
    #[arg(long)]
    pub sync_box_folder_id: Option<String>,

    /// Optional local directory path for `--sync-box-folder-id` (defaults to `--default-root`)
    #[arg(long)]
    pub sync_local_path: Option<PathBuf>,

    /// Optional display name for `--sync-box-folder-id`
    #[arg(long)]
    pub sync_name: Option<String>,

    /// Sync mode when registering `--sync-box-folder-id` (`active-two-way`, `low-freq-clone`, `online-only`, `backup-upload-only`)
    #[arg(long, value_enum, default_value_t = SyncModeCliArg::ActiveTwoWay)]
    pub mode: SyncModeCliArg,

    /// Optional authentication provider to configure during setup (`native`, `cli`, `ccg`, `jwt`)
    #[arg(long, value_enum)]
    pub provider: Option<ProviderKindArg>,

    #[arg(long)]
    pub client_id: Option<String>,

    #[arg(long)]
    pub client_secret: Option<String>,

    #[arg(long, value_enum)]
    pub subject_type: Option<SubjectTypeArg>,

    #[arg(long)]
    pub subject_id: Option<String>,

    #[arg(long)]
    pub jwt_config: Option<PathBuf>,

    #[arg(long)]
    pub as_user: Option<String>,

    #[arg(long)]
    pub auth_code: Option<String>,

    #[arg(long)]
    pub manual_code: bool,

    #[arg(long)]
    pub login: bool,

    #[arg(long)]
    pub token_url: Option<String>,

    #[arg(long, value_enum)]
    pub cloud_preset: Option<CloudPresetCliArg>,

    /// Enable desktop XDG autostart entry (`~/.config/autostart/openboxsync.desktop`)
    #[arg(long)]
    pub enable_autostart: bool,

    /// Also install `~/.config/systemd/user/openboxsync.service`
    #[arg(long)]
    pub install_service: bool,

    /// Skip invoking `systemctl --user` when `--install-service` is passed
    #[arg(long)]
    pub no_systemctl: bool,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[allow(clippy::too_many_arguments)]
pub async fn run_setup_command(
    paths: &AppPaths,
    system_mode: bool,
    headless_mode: bool,
    api_base_url: &str,
    upload_base_url: &str,
    max_upload_kbps: Option<u64>,
    max_download_kbps: Option<u64>,
    low_freq_interval_secs: Option<u64>,
    args: SetupCommandArgs,
) -> Result<()> {
    paths.ensure_dirs_for_mode(system_mode)?;

    if let Some(prov) = args.provider {
        run_auth_test_command(
            paths,
            system_mode,
            headless_mode,
            AuthTestCommandArgs {
                provider: prov,
                cloud_preset: args.cloud_preset,
                login: args.login,
                manual_code: args.manual_code,
                auth_code: args.auth_code.clone(),
                refresh: false,
                client_id: args.client_id.clone(),
                client_secret: args.client_secret.clone(),
                redirect_uri: None,
                subject_type: args.subject_type,
                subject_id: args.subject_id.clone(),
                jwt_config: args.jwt_config.clone(),
                as_user: args.as_user.clone(),
                token_url: args.token_url.clone(),
                box_bin: PathBuf::from("box"),
                api_base_url: api_base_url.to_string(),
                json: false,
            },
        )
        .await?;
    }

    let real_home = RealUserHome::resolve()?;
    if (headless_mode || system_mode) && !is_alert_email_verified_in_paths(paths) {
        let suggested = crate::cli_alerts::probe_suggested_box_email(paths, api_base_url).await;
        let suggest_note = suggested
            .as_deref()
            .map(|e| format!(" Suggested recipient from your Box account: {e}."))
            .unwrap_or_default();
        bail!(
            "Headless/server setup requires a verified alert email before completing initialization so unattended sync failures never go unnoticed.{suggest_note} Configure and verify an alert email first:\n  1. openboxsync alerts setup --to <EMAIL> --transport <smtp|http|sendmail> ... --send-code\n  2. openboxsync alerts verify <6-DIGIT-CODE>"
        );
    }
    let default_root = args
        .default_root
        .clone()
        .unwrap_or_else(|| real_home.default_sync_root());
    let default_root_str = default_root.to_string_lossy().into_owned();

    let sock = paths.socket_path();
    let mut created_root_id: Option<i64> = None;

    if is_socket_alive(&sock).await {
        let _ = IpcClient::send(&sock, &IpcRequest::ReloadAuth).await;
        let resp = IpcClient::send(
            &sock,
            &IpcRequest::CompleteSetup {
                default_root_path: default_root_str.clone(),
                enable_autostart: args.enable_autostart && !headless_mode && !system_mode,
                enable_desktop_shortcut: false,
            },
        )
        .await?;
        if let IpcResponse::Error { code, message } = resp {
            bail!("setup failed [{code}]: {message}");
        }
        if max_upload_kbps.is_some()
            || max_download_kbps.is_some()
            || low_freq_interval_secs.is_some()
        {
            let _ = IpcClient::send(
                &sock,
                &IpcRequest::UpdateTransferSettings {
                    max_upload_kbps,
                    max_download_kbps,
                    low_freq_scan_interval_secs: low_freq_interval_secs,
                    pacing: None,
                },
            )
            .await;
        }
        if let Some(ref box_fid) = args.sync_box_folder_id {
            let target_local = args
                .sync_local_path
                .clone()
                .unwrap_or_else(|| default_root.clone());
            let mode: SyncMode = args.mode.into();
            let folder_name = args.sync_name.clone().unwrap_or_else(|| {
                if box_fid == "0" {
                    "Box".to_string()
                } else {
                    target_local
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("Box")
                        .to_string()
                }
            });
            match IpcClient::send(
                &sock,
                &IpcRequest::UpsertSyncRoot {
                    box_folder_id: box_fid.clone(),
                    name: folder_name,
                    sync_mode: mode,
                    local_path: target_local.to_string_lossy().into_owned(),
                    local_override_path: None,
                },
            )
            .await?
            {
                IpcResponse::Ok(IpcPayload::RootUpdated { root, .. }) => {
                    created_root_id = Some(root.id);
                    if mode == SyncMode::BackupUploadOnly {
                        let _ = IpcClient::send(
                            &sock,
                            &IpcRequest::Scan {
                                root_id: Some(root.id),
                            },
                        )
                        .await;
                    } else if mode != SyncMode::OnlineOnly {
                        let _ = IpcClient::send(
                            &sock,
                            &IpcRequest::SyncNow {
                                root_id: Some(root.id),
                            },
                        )
                        .await;
                    }
                }
                IpcResponse::Error { code, message } => {
                    bail!("failed to register sync folder [{code}]: {message}");
                }
                _ => {}
            }
        }
    } else {
        let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
        let env = StartupEnvironment::from_host(paths.clone())?;
        store.set_machine_id(&env.machine_id)?;
        store.set_meta("default_sync_root_path", &default_root_str)?;
        store.set_initialized(true)?;
        if max_upload_kbps.is_some()
            || max_download_kbps.is_some()
            || low_freq_interval_secs.is_some()
        {
            let mut cur = store.transfer_runtime_settings()?;
            if let Some(up) = max_upload_kbps {
                cur.max_upload_kbps = up;
            }
            if let Some(down) = max_download_kbps {
                cur.max_download_kbps = down;
            }
            if let Some(secs) = low_freq_interval_secs {
                cur.low_freq_scan_interval_secs = secs;
            }
            store.set_transfer_runtime_settings(&cur)?;
        }
        if args.enable_autostart && !headless_mode && !system_mode {
            if let Some(ref exec_path) = env.current_exec {
                let _ = set_autostart_enabled(&store, &real_home, exec_path, true);
            }
        }
        if let Some(ref box_fid) = args.sync_box_folder_id {
            let target_local = args
                .sync_local_path
                .clone()
                .unwrap_or_else(|| default_root.clone());
            let mode: SyncMode = args.mode.into();
            if mode == SyncMode::OnlineOnly && !probe_fuse_available() {
                bail!(
                    "{}",
                    openboxsync_core::startup::online_only_unavailable_message()
                );
            }
            let folder_name = match args.sync_name.clone() {
                Some(n) => n,
                None => {
                    fetch_box_folder_name_or_fallback(
                        paths,
                        api_base_url,
                        upload_base_url,
                        box_fid,
                        &target_local,
                    )
                    .await
                }
            };
            let root = initialize_sync_root(
                &store,
                &env.mount_table,
                box_fid,
                &folder_name,
                mode,
                &target_local,
                None,
            )?;
            created_root_id = Some(root.id);
        }
    }

    let mut service_status: Option<ServiceStatusDto> = None;
    if args.install_service {
        let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
        let exec_path = resolve_current_executable()?;
        let rt = store.transfer_runtime_settings()?;
        let spec = SystemdServiceSpec {
            exec_path,
            state_root: paths.root().to_path_buf(),
            log_format: LogFormat::Compact,
            max_upload_kbps: (rt.max_upload_kbps > 0).then_some(rt.max_upload_kbps),
            max_download_kbps: (rt.max_download_kbps > 0).then_some(rt.max_download_kbps),
            enable_watchdog: false,
            watchdog_interval_secs: DEFAULT_WATCHDOG_INTERVAL_SECS,
        };
        service_status = Some(install_systemd_user_service(
            &store,
            &real_home,
            &spec,
            !args.no_systemctl,
            false,
        )?);
    }

    if args.json {
        let out = serde_json::json!({
            "initialized": true,
            "state_root": paths.root().display().to_string(),
            "default_root": default_root_str,
            "headless_mode": headless_mode,
            "system_mode": system_mode,
            "created_root_id": created_root_id,
            "service": service_status,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!("OpenBoxSync setup completed.");
        println!("  State Root:   {}", paths.root().display());
        println!("  Default Root: {default_root_str}");
        if let Some(rid) = created_root_id {
            println!("  Synced Root:  #{rid}");
        }
        if let Some(ref svc) = service_status {
            println!("  Service Unit: {}", svc.unit_path);
            println!("  Linger Hint:  {}", svc.linger_hint);
        }
    }
    Ok(())
}

// ============================================================================
// 4. `openboxsync ls [<FOLDER_ID>] [--all] [--limit <N>] [--marker <M>] [--json]`
// ============================================================================

#[derive(Args, Debug)]
pub struct LsCommandArgs {
    /// Box folder ID to list (`"0"` = root All Files)
    #[arg(default_value = "0")]
    pub folder_id: String,

    /// Fetch all pages automatically
    #[arg(long)]
    pub all: bool,

    /// Page size per Box API call (1..=1000)
    #[arg(long, default_value_t = 200)]
    pub limit: u64,

    /// Optional pagination marker from a previous `ls` call
    #[arg(long)]
    pub marker: Option<String>,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

pub async fn run_ls_command(
    paths: &AppPaths,
    system_mode: bool,
    api_base_url: &str,
    upload_base_url: &str,
    args: LsCommandArgs,
) -> Result<()> {
    let sock = paths.socket_path();
    let limit = args.limit.clamp(1, 1000);
    let listing = if is_socket_alive(&sock).await {
        let mut entries = Vec::new();
        let mut next_marker = args.marker.clone();
        let mut total_count = None;
        loop {
            match IpcClient::send(
                &sock,
                &IpcRequest::ListBoxFolder {
                    folder_id: args.folder_id.clone(),
                    marker: next_marker.clone(),
                    limit,
                },
            )
            .await?
            {
                IpcResponse::Ok(IpcPayload::FolderListing(page)) => {
                    total_count = page.total_count.or(total_count);
                    entries.extend(page.entries);
                    next_marker = page.next_marker;
                    if !args.all || next_marker.is_none() {
                        break;
                    }
                }
                IpcResponse::Error { code, message } => {
                    bail!("failed to list Box folder [{code}]: {message}");
                }
                other => bail!("unexpected IPC payload: {other:?}"),
            }
        }
        BoxFolderListing {
            folder_id: args.folder_id.clone(),
            entries,
            next_marker,
            total_count,
        }
    } else {
        let client = build_offline_box_client(paths, api_base_url, upload_base_url)?;
        let roots = if paths.db_path().exists() {
            StateStore::open_in_app_paths_for_mode(paths, system_mode)
                .and_then(|s| s.list_sync_roots())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let mut entries = Vec::new();
        let mut cur_marker = args.marker.clone();
        let mut total_count = None;
        loop {
            let page = client
                .list_folder_items_page(&args.folder_id, cur_marker.as_deref(), None, limit)
                .await?;
            total_count = page.total_count.or(total_count);
            for item in page.entries {
                let matched = roots.iter().find(|r| r.box_folder_id == item.id);
                entries.push(BoxFolderItemDto {
                    id: item.id,
                    name: item.name,
                    item_type: item.item_type,
                    size: item.size.map(|v| v as i64),
                    modified_at: item.content_modified_at.or(item.modified_at),
                    selected_root_id: matched.map(|r| r.id),
                    sync_mode: matched.map(|r| r.sync_mode),
                });
            }
            cur_marker = page
                .next_marker
                .map(|m| m.trim().to_string())
                .filter(|m| !m.is_empty());
            if !args.all || cur_marker.is_none() {
                break;
            }
        }
        BoxFolderListing {
            folder_id: args.folder_id.clone(),
            entries,
            next_marker: cur_marker,
            total_count,
        }
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&listing)?);
        return Ok(());
    }

    println!(
        "Box Folder {} ({} item(s){}):",
        listing.folder_id,
        listing.entries.len(),
        listing
            .next_marker
            .as_deref()
            .map(|m| format!(", next_marker={m}"))
            .unwrap_or_default()
    );
    for item in &listing.entries {
        let sz = item
            .size
            .filter(|&v| v >= 0 && item.item_type == "file")
            .map(|v| format!(" ({})", format_human_bytes(v as u64)))
            .unwrap_or_default();
        let root_tag = match (item.selected_root_id, item.sync_mode) {
            (Some(rid), Some(m)) => format!(" [synced root #{rid}: {}]", m.as_str()),
            _ => String::new(),
        };
        println!(
            "  {:7} {:>14}  {}{}{}",
            format!("[{}]", item.item_type),
            item.id,
            item.name,
            sz,
            root_tag
        );
    }
    Ok(())
}

// ============================================================================
// 5. `openboxsync roots list|add|move|remove|set-mode`
// ============================================================================

#[derive(Args, Debug)]
pub struct RootsCommandArgs {
    #[command(subcommand)]
    pub action: RootsSubcommand,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootPriorityCliArg {
    High,
    Normal,
    Low,
}

impl From<RootPriorityCliArg> for openboxsync_core::db::RootScanPriority {
    fn from(v: RootPriorityCliArg) -> Self {
        match v {
            RootPriorityCliArg::High => Self::High,
            RootPriorityCliArg::Normal => Self::Normal,
            RootPriorityCliArg::Low => Self::Low,
        }
    }
}

#[derive(Subcommand, Debug)]
pub enum RootsSubcommand {
    /// List configured sync roots
    List(RootsListArgs),
    /// Add or update a sync root (`active-two-way`, `low-freq-clone`, `online-only`, `backup-upload-only`)
    Add(RootsAddArgs),
    /// Move or remap an existing sync root to a new local directory
    Move(RootsMoveArgs),
    /// Deselect and remove a sync root (never deletes Box cloud files)
    #[command(visible_alias = "deselect")]
    Remove(RootsRemoveArgs),
    /// Switch the sync mode of an existing sync root
    SetMode(RootsSetModeArgs),
    /// Set scheduled backup/scan priority (`high`, `normal`, or `low`) for a sync root
    SetPriority(RootsSetPriorityArgs),
    /// Set local deletion policy for a `backup-upload-only` root (`mirror`, `smart`, `smart:<MAX>:<PCT>%`, `keep-on-box`, or `limit:<N>`)
    #[command(visible_alias = "delete-policy")]
    SetDeletePolicy(RootsSetDeletePolicyArgs),
    /// Set oversized-file handling policy for a `backup-upload-only` root (`skip` default, `split` adaptive, or `split:<SIZE>` / `--part-size <SIZE>`)
    #[command(visible_alias = "oversized-policy")]
    SetOversizedPolicy(crate::cli_split::SetOversizedPolicyArgs),
    /// Set Box-incompatible filename handling policy for a `backup-upload-only` root (`skip` default, or `safe-map`)
    #[command(visible_alias = "name-policy")]
    SetNamePolicy(crate::cli_split::SetNamePolicyArgs),
}

#[derive(Args, Debug)]
pub struct RootsListArgs {
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct RootsAddArgs {
    /// Box folder ID (`"0"` for All Files, or a specific Box folder ID)
    #[arg(long)]
    pub box_folder_id: String,

    /// Local directory path for this sync root
    #[arg(long)]
    pub path: PathBuf,

    /// Sync mode (`active-two-way`, `low-freq-clone`, `online-only`, `backup-upload-only`)
    #[arg(long, value_enum, default_value_t = SyncModeCliArg::ActiveTwoWay)]
    pub mode: SyncModeCliArg,

    /// Optional display name (fetched from Box API when omitted)
    #[arg(long)]
    pub name: Option<String>,

    /// Optional secondary-drive override path
    #[arg(long)]
    pub override_path: Option<PathBuf>,

    /// Optional scheduled scan priority (`high`, `normal`, `low`) for backup/low-freq roots
    #[arg(long, value_enum, default_value_t = RootPriorityCliArg::Normal)]
    pub priority: RootPriorityCliArg,

    /// Optional deletion policy for `backup-upload-only` roots (`mirror`, `smart`, `smart:<MAX>:<PCT>%`, `keep-on-box`, `limit:<N>`, or `unlimited`)
    #[arg(long)]
    pub delete_policy: Option<String>,

    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct RootsMoveArgs {
    /// Sync root ID (e.g. `1`) or current local path
    pub root: String,

    /// New local directory path
    pub new_path: PathBuf,

    /// Store `new_path` as `local_override_path` instead of replacing `local_path`
    #[arg(long)]
    pub as_override: bool,

    /// Do not move existing local files from old path to `new_path`
    #[arg(long)]
    pub no_move_files: bool,

    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct RootsRemoveArgs {
    /// Sync root ID (e.g. `1`) or local path
    pub root: String,

    /// Policy if unsynced local edits exist (`abort`, `upload`, or `discard`)
    #[arg(long, value_enum, default_value_t = DirtyPolicyCliArg::Abort)]
    pub dirty_policy: DirtyPolicyCliArg,

    /// Also delete clean local copies from disk (always ignored for `backup-upload-only` roots)
    #[arg(long)]
    pub delete_local_files: bool,

    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct RootsSetModeArgs {
    /// Sync root ID (e.g. `1`) or local path
    pub root: String,

    /// Target sync mode (`active-two-way`, `low-freq-clone`, `online-only`, `backup-upload-only`)
    #[arg(value_enum)]
    pub mode: SyncModeCliArg,

    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct RootsSetPriorityArgs {
    /// Sync root ID (e.g. `1`) or local path
    pub root: String,

    /// Scheduled scan priority (`high`, `normal`, or `low`)
    #[arg(value_enum)]
    pub priority: RootPriorityCliArg,

    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct RootsSetDeletePolicyArgs {
    /// Sync root ID (e.g. `1`), local path, or `all` (applies to every `backup-upload-only` root)
    pub root: String,

    /// Backup deletion policy: `mirror` (default 50-file guard), `smart` (size-aware: up to 5%, max 2000 files; or `smart:<MAX>:<PCT>%`), `keep-on-box` (append-only archive), `limit:<N>` (custom delete limit), or `unlimited` (mirror all deletes to Box Trash without a file-count limit; mount safety checks stay active)
    pub policy: String,

    #[arg(long)]
    pub json: bool,
}

pub async fn run_roots_command(
    paths: &AppPaths,
    system_mode: bool,
    api_base_url: &str,
    upload_base_url: &str,
    args: RootsCommandArgs,
) -> Result<()> {
    let sock = paths.socket_path();
    match args.action {
        RootsSubcommand::List(list_args) => {
            if is_socket_alive(&sock).await {
                if let IpcResponse::Ok(IpcPayload::Status(st)) =
                    IpcClient::send(&sock, &IpcRequest::Status).await?
                {
                    if list_args.json {
                        println!("{}", serde_json::to_string_pretty(&st.roots)?);
                    } else {
                        print_root_summaries(&st.roots);
                    }
                    return Ok(());
                }
            }
            let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
            let roots = store.list_sync_roots()?;
            let summaries: Vec<RootStatusSummary> = roots
                .iter()
                .map(|r| offline_root_summary(&store, r))
                .collect();
            if list_args.json {
                println!("{}", serde_json::to_string_pretty(&summaries)?);
            } else {
                print_root_summaries(&summaries);
            }
            Ok(())
        }
        RootsSubcommand::Add(add_args) => {
            let mode: SyncMode = add_args.mode.into();
            let folder_name = match add_args.name.clone() {
                Some(n) => n,
                None => {
                    fetch_box_folder_name_or_fallback(
                        paths,
                        api_base_url,
                        upload_base_url,
                        &add_args.box_folder_id,
                        &add_args.path,
                    )
                    .await
                }
            };
            if is_socket_alive(&sock).await {
                let resp = IpcClient::send(
                    &sock,
                    &IpcRequest::UpsertSyncRoot {
                        box_folder_id: add_args.box_folder_id,
                        name: folder_name,
                        sync_mode: mode,
                        local_path: add_args.path.to_string_lossy().into_owned(),
                        local_override_path: add_args
                            .override_path
                            .map(|p| p.to_string_lossy().into_owned()),
                    },
                )
                .await?;
                if let IpcResponse::Ok(IpcPayload::RootUpdated { ref root, .. }) = resp {
                    let prio: openboxsync_core::db::RootScanPriority = add_args.priority.into();
                    let del_policy = if let Some(ref raw_pol) = add_args.delete_policy {
                        Some(
                            openboxsync_core::db::BackupDeletePolicy::parse(raw_pol).ok_or_else(
                                || {
                                    anyhow::anyhow!(
                                        "Invalid --delete-policy '{raw_pol}'. Use `mirror`, `smart`, `smart:<MAX>:<PCT>%`, `keep-on-box`, `limit:<N>`, or `unlimited`."
                                    )
                                },
                            )?,
                        )
                    } else {
                        None
                    };
                    if prio != openboxsync_core::db::RootScanPriority::Normal
                        || del_policy.is_some()
                    {
                        if let Ok(store) =
                            StateStore::open_in_app_paths_for_mode(paths, system_mode)
                        {
                            if prio != openboxsync_core::db::RootScanPriority::Normal {
                                let _ = store.set_root_scan_priority(root.id, prio);
                            }
                            if let Some(pol) = del_policy {
                                let _ = store.set_root_backup_delete_policy(root.id, pol);
                            }
                        }
                    }
                    if mode == SyncMode::BackupUploadOnly {
                        let _ = IpcClient::send(
                            &sock,
                            &IpcRequest::Scan {
                                root_id: Some(root.id),
                            },
                        )
                        .await;
                    } else if mode != SyncMode::OnlineOnly {
                        let _ = IpcClient::send(
                            &sock,
                            &IpcRequest::SyncNow {
                                root_id: Some(root.id),
                            },
                        )
                        .await;
                    }
                }
                return handle_root_ipc_response(resp, add_args.json);
            }

            if mode == SyncMode::OnlineOnly && !probe_fuse_available() {
                bail!(
                    "{}",
                    openboxsync_core::startup::online_only_unavailable_message()
                );
            }
            let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
            if !store.is_initialized()? {
                let env = StartupEnvironment::from_host(paths.clone())?;
                store.set_machine_id(&env.machine_id)?;
                store.set_initialized(true)?;
            }
            let mt = MountTable::from_proc_mountinfo().unwrap_or_default();
            let root = initialize_sync_root(
                &store,
                &mt,
                &add_args.box_folder_id,
                &folder_name,
                mode,
                &add_args.path,
                add_args.override_path,
            )?;
            let prio: openboxsync_core::db::RootScanPriority = add_args.priority.into();
            if prio != openboxsync_core::db::RootScanPriority::Normal {
                store.set_root_scan_priority(root.id, prio)?;
            }
            if let Some(ref raw_pol) = add_args.delete_policy {
                let pol = openboxsync_core::db::BackupDeletePolicy::parse(raw_pol).ok_or_else(
                    || {
                        anyhow::anyhow!(
                            "Invalid --delete-policy '{raw_pol}'. Use `mirror`, `smart`, `smart:<MAX>:<PCT>%`, `keep-on-box`, `limit:<N>`, or `unlimited`."
                        )
                    },
                )?;
                store.set_root_backup_delete_policy(root.id, pol)?;
            }
            let summary = offline_root_summary(&store, &root);
            if add_args.json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!(
                    "Registered sync root #{} '{}' ({}) -> {}",
                    summary.id,
                    summary.name,
                    summary.sync_mode.as_str(),
                    summary.effective_path
                );
            }
            Ok(())
        }
        RootsSubcommand::Move(mv_args) => {
            let root = resolve_root_by_id_or_path(paths, system_mode, &mv_args.root)?;
            let move_files = !mv_args.no_move_files
                && !matches!(
                    root.sync_mode,
                    SyncMode::OnlineOnly | SyncMode::BackupUploadOnly
                );
            if is_socket_alive(&sock).await {
                let resp = IpcClient::send(
                    &sock,
                    &IpcRequest::MoveSyncRoot {
                        root_id: root.id,
                        new_path: mv_args.new_path.to_string_lossy().into_owned(),
                        as_override: mv_args.as_override,
                        move_existing_files: move_files,
                    },
                )
                .await?;
                return handle_root_ipc_response(resp, mv_args.json);
            }
            let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
            let mt = MountTable::from_proc_mountinfo().unwrap_or_default();
            let moved = move_sync_root_local_dir(
                &store,
                &mt,
                paths,
                root.id,
                &mv_args.new_path,
                mv_args.as_override,
                move_files,
            )?;
            clear_backup_scan_checkpoint(&store, moved.id);
            let _ = clear_stale_circuit_breaker_report(
                &store,
                ReconcilePolicy::default().max_local_deletes_per_batch,
            );
            let summary = offline_root_summary(&store, &moved);
            if mv_args.json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!(
                    "Moved sync root #{} '{}' -> {}",
                    summary.id, summary.name, summary.effective_path
                );
            }
            Ok(())
        }
        RootsSubcommand::Remove(rm_args) => {
            let root = resolve_root_by_id_or_path(paths, system_mode, &rm_args.root)?;
            let policy_dto: DeselectDirtyPolicyDto = rm_args.dirty_policy.into();
            if is_socket_alive(&sock).await {
                let resp = IpcClient::send(
                    &sock,
                    &IpcRequest::DeselectSyncRoot {
                        root_id: root.id,
                        dirty_policy: policy_dto,
                        delete_local_files: rm_args.delete_local_files,
                    },
                )
                .await?;
                return handle_root_ipc_response(resp, rm_args.json);
            }
            let store = Arc::new(StateStore::open_in_app_paths_for_mode(paths, system_mode)?);
            let rep = if let Ok(client) =
                build_offline_box_client(paths, api_base_url, upload_base_url)
            {
                let engine = SyncEngine::new(
                    client,
                    Arc::clone(&store),
                    TwoLaneExecutor::new(QueueConfig::default()),
                    TransferConfig::default(),
                    ReconcilePolicy::default(),
                );
                let policy: DeselectDirtyPolicy = policy_dto.into();
                engine
                    .deselect_root_strict(&root, policy, rm_args.delete_local_files)
                    .await?
            } else {
                if rm_args.delete_local_files && root.sync_mode != SyncMode::BackupUploadOnly {
                    bail!(
                        "Box authentication is required to verify unsynced local edits before deleting local files"
                    );
                }
                if let Some(sr) = store.state_root_dir() {
                    openboxsync_core::startup::remove_detached_backup_marker(
                        &sr,
                        &root.root_marker_uuid,
                    );
                }
                store.deselect_sync_root(root.id)?
            };
            if rm_args.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "Removed sync root #{} '{}' ({} tracked rows removed, {} DB pages reclaimed).",
                    root.id, root.name, rep.deleted_items, rep.reclaimed_pages
                );
            }
            Ok(())
        }
        RootsSubcommand::SetMode(sm_args) => {
            let root = resolve_root_by_id_or_path(paths, system_mode, &sm_args.root)?;
            let mode: SyncMode = sm_args.mode.into();
            if is_socket_alive(&sock).await {
                let resp = IpcClient::send(
                    &sock,
                    &IpcRequest::SetSyncRootMode {
                        root_id: root.id,
                        sync_mode: mode,
                    },
                )
                .await?;
                return handle_root_ipc_response(resp, sm_args.json);
            }
            if root.sync_mode == SyncMode::OnlineOnly || mode == SyncMode::OnlineOnly {
                bail!(
                    "Switching to or from Online-Only mode requires the running OpenBoxSync daemon so FUSE mounts and dehydration run safely"
                );
            }
            let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
            let updated = store.update_sync_root_mode(root.id, mode)?;
            if root.sync_mode == SyncMode::BackupUploadOnly && mode != SyncMode::BackupUploadOnly {
                let _ = store.set_root_oversized_file_policy(
                    updated.id,
                    openboxsync_core::split_backup::OversizedFilePolicy::Skip,
                );
                let _ = store.set_root_incompatible_name_policy(
                    updated.id,
                    openboxsync_core::safe_namemap::IncompatibleNamePolicy::Skip,
                );
            }
            if root.sync_mode != mode {
                clear_backup_scan_checkpoint(&store, updated.id);
            }
            let _ = clear_stale_circuit_breaker_report(
                &store,
                ReconcilePolicy::default().max_local_deletes_per_batch,
            );
            if mode == SyncMode::BackupUploadOnly {
                let marker = openboxsync_core::startup::RootMarker {
                    version: 1,
                    uuid: updated.root_marker_uuid.clone(),
                    box_folder_id: updated.box_folder_id.clone(),
                    created_at: openboxsync_core::db::format_utc(chrono::Utc::now()),
                };
                openboxsync_core::startup::write_detached_backup_marker(
                    paths.root(),
                    effective_sync_root_path(&updated),
                    &marker,
                )?;
            }
            let summary = offline_root_summary(&store, &updated);
            if sm_args.json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!(
                    "Updated sync root #{} '{}' -> mode {}",
                    summary.id,
                    summary.name,
                    summary.sync_mode.as_str()
                );
            }
            Ok(())
        }
        RootsSubcommand::SetPriority(sp_args) => {
            let root = resolve_root_by_id_or_path(paths, system_mode, &sp_args.root)?;
            let prio: openboxsync_core::db::RootScanPriority = sp_args.priority.into();
            if is_socket_alive(&sock).await {
                let resp = IpcClient::send(
                    &sock,
                    &IpcRequest::SetRootScanPriority {
                        root_id: root.id,
                        priority: prio,
                    },
                )
                .await?;
                return handle_root_ipc_response(resp, sp_args.json);
            }
            let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
            store.set_root_scan_priority(root.id, prio)?;
            let dedup_key = format!("low_freq_scan:root={}", root.id);
            let _ = store.update_queued_pending_operation_priority(
                &dedup_key,
                prio.to_background_op_priority(),
            );
            if sp_args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "root_id": root.id,
                        "name": root.name,
                        "priority": prio.as_str(),
                    }))?
                );
            } else {
                println!(
                    "Updated sync root #{} '{}' -> scan priority {}",
                    root.id,
                    root.name,
                    prio.as_str()
                );
            }
            Ok(())
        }
        RootsSubcommand::SetDeletePolicy(dp_args) => {
            let policy = openboxsync_core::db::BackupDeletePolicy::parse(&dp_args.policy)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "Invalid backup delete policy '{}'. Use `mirror` (default 50-file guard), `smart` (up to 5%, max 2000 files; or `smart:<MAX>:<PCT>%`), `keep-on-box` (append-only archive), `limit:<N>` (e.g. `limit:500`), or `unlimited` (no file-count limit; mount safety stays active).",
                        dp_args.policy
                    )
                })?;
            if dp_args.root.trim().eq_ignore_ascii_case("all") {
                if is_socket_alive(&sock).await {
                    let backup_roots: Vec<RootStatusSummary> =
                        match IpcClient::send(&sock, &IpcRequest::Status).await? {
                            IpcResponse::Ok(IpcPayload::Status(st)) => st
                                .roots
                                .into_iter()
                                .filter(|r| r.sync_mode == SyncMode::BackupUploadOnly)
                                .collect(),
                            IpcResponse::Error { code, message } => {
                                bail!("IPC error [{code}]: {message}");
                            }
                            other => bail!("unexpected status response: {other:?}"),
                        };
                    if backup_roots.is_empty() {
                        bail!("No `backup-upload-only` roots are configured.");
                    }
                    let mut json_rows = Vec::with_capacity(backup_roots.len());
                    for root in backup_roots {
                        let resp = IpcClient::send(
                            &sock,
                            &IpcRequest::SetBackupDeletePolicy {
                                root_id: root.id,
                                policy,
                            },
                        )
                        .await?;
                        match resp {
                            IpcResponse::Ok(IpcPayload::Ack { message, .. }) => {
                                if dp_args.json {
                                    json_rows.push(serde_json::json!({
                                        "root_id": root.id,
                                        "name": root.name,
                                        "delete_policy": policy.as_meta_string(),
                                        "label": policy.short_label(),
                                        "message": message,
                                    }));
                                } else {
                                    println!("{message}");
                                }
                            }
                            IpcResponse::Error { code, message } => {
                                bail!(
                                    "Failed updating root #{} '{}': [{code}] {message}",
                                    root.id,
                                    root.name
                                );
                            }
                            other => bail!("unexpected IPC response: {other:?}"),
                        }
                    }
                    if dp_args.json {
                        println!("{}", serde_json::to_string_pretty(&json_rows)?);
                    }
                    return Ok(());
                }
                let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
                let backup_roots: Vec<openboxsync_core::db::SyncRoot> = store
                    .list_sync_roots()?
                    .into_iter()
                    .filter(|r| r.sync_mode == SyncMode::BackupUploadOnly)
                    .collect();
                if backup_roots.is_empty() {
                    bail!("No `backup-upload-only` roots are configured.");
                }
                for root in &backup_roots {
                    store.set_root_backup_delete_policy(root.id, policy)?;
                }
                let cleared_by_root: std::collections::HashMap<i64, String> =
                    openboxsync_core::ipc::clear_stale_circuit_breaker_reports(
                        &store,
                        ReconcilePolicy::default().max_local_deletes_per_batch,
                    )
                    .into_iter()
                    .map(|(rep, reason)| (rep.sync_root_id, reason))
                    .collect();
                if dp_args.json {
                    let rows: Vec<_> = backup_roots
                        .iter()
                        .map(|root| {
                            serde_json::json!({
                                "root_id": root.id,
                                "name": root.name,
                                "delete_policy": policy.as_meta_string(),
                                "label": policy.short_label(),
                                "cleared_stale_circuit_breaker": cleared_by_root.get(&root.id),
                            })
                        })
                        .collect();
                    println!("{}", serde_json::to_string_pretty(&rows)?);
                } else {
                    for root in &backup_roots {
                        let cleared_note = cleared_by_root
                            .get(&root.id)
                            .map(|r| format!(" (cleared outdated safety pause: {r})"))
                            .unwrap_or_default();
                        println!(
                            "Updated backup root #{} '{}' -> delete policy {}{cleared_note}",
                            root.id,
                            root.name,
                            policy.short_label(),
                        );
                    }
                }
                return Ok(());
            }

            let root = resolve_root_by_id_or_path(paths, system_mode, &dp_args.root)?;
            if root.sync_mode != SyncMode::BackupUploadOnly {
                bail!(
                    "Root #{} '{}' is in {} mode; `roots set-delete-policy` applies only to `backup-upload-only` roots.",
                    root.id,
                    root.name,
                    root.sync_mode.as_str()
                );
            }
            if is_socket_alive(&sock).await {
                let resp = IpcClient::send(
                    &sock,
                    &IpcRequest::SetBackupDeletePolicy {
                        root_id: root.id,
                        policy,
                    },
                )
                .await?;
                return handle_root_ipc_response(resp, dp_args.json);
            }
            let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
            store.set_root_backup_delete_policy(root.id, policy)?;
            let cleared = clear_stale_circuit_breaker_report(
                &store,
                ReconcilePolicy::default().max_local_deletes_per_batch,
            );
            if dp_args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "root_id": root.id,
                        "name": root.name,
                        "delete_policy": policy.as_meta_string(),
                        "label": policy.short_label(),
                        "cleared_stale_circuit_breaker": cleared.as_ref().map(|(_, r)| r),
                    }))?
                );
            } else {
                println!(
                    "Updated backup root #{} '{}' -> delete policy {}{}",
                    root.id,
                    root.name,
                    policy.short_label(),
                    cleared
                        .as_ref()
                        .map(|(_, r)| format!(" (cleared outdated safety pause: {r})"))
                        .unwrap_or_default()
                );
            }
            Ok(())
        }
        RootsSubcommand::SetOversizedPolicy(op_args) => {
            Box::pin(crate::cli_split::run_set_oversized_policy(
                paths,
                system_mode,
                op_args,
            ))
            .await
        }
        RootsSubcommand::SetNamePolicy(np_args) => {
            Box::pin(crate::cli_split::run_set_name_policy(
                paths,
                system_mode,
                np_args,
            ))
            .await
        }
    }
}

// ============================================================================
// 6. `openboxsync deselect-subtree <PATH>`
// ============================================================================

#[derive(Args, Debug)]
pub struct DeselectSubtreeArgs {
    /// Local path (or relative path when `--root-id` is given) of the subfolder or file to skip locally
    pub path: String,

    /// Optional sync root ID (auto-detected when `<PATH>` is inside a configured sync root)
    #[arg(long)]
    pub root_id: Option<i64>,

    /// Policy if unsynced local edits exist (`abort`, `upload`, or `discard`)
    #[arg(long, value_enum, default_value_t = DirtyPolicyCliArg::Abort)]
    pub dirty_policy: DirtyPolicyCliArg,

    #[arg(long)]
    pub json: bool,
}

pub async fn run_deselect_subtree_command(
    paths: &AppPaths,
    system_mode: bool,
    api_base_url: &str,
    upload_base_url: &str,
    args: DeselectSubtreeArgs,
) -> Result<()> {
    let (root, rel_prefix) =
        resolve_subtree_root_and_rel(paths, system_mode, args.root_id, &args.path)?;
    let policy_dto: DeselectDirtyPolicyDto = args.dirty_policy.into();
    let sock = paths.socket_path();

    if is_socket_alive(&sock).await {
        let resp = IpcClient::send(
            &sock,
            &IpcRequest::DeselectSubtree {
                root_id: root.id,
                rel_path_prefix: rel_prefix.clone(),
                dirty_policy: policy_dto,
            },
        )
        .await?;
        return handle_root_ipc_response(resp, args.json);
    }

    let store = Arc::new(StateStore::open_in_app_paths_for_mode(paths, system_mode)?);
    let client = build_offline_box_client(paths, api_base_url, upload_base_url)?;
    let engine = SyncEngine::new(
        client,
        Arc::clone(&store),
        TwoLaneExecutor::new(QueueConfig::default()),
        TransferConfig::default(),
        ReconcilePolicy::default(),
    );
    let policy: DeselectDirtyPolicy = policy_dto.into();
    let rep = engine
        .deselect_subtree_strict(&root, &rel_prefix, policy)
        .await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else {
        println!(
            "Deselected '{}' in '{}' ({} tracked items removed, {} DB pages reclaimed).",
            rel_prefix, root.name, rep.deleted_items, rep.reclaimed_pages
        );
    }
    Ok(())
}

// ============================================================================
// 7. `openboxsync conflicts list|resolve`
// ============================================================================

#[derive(Args, Debug)]
pub struct ConflictsCommandArgs {
    #[command(subcommand)]
    pub action: ConflictsSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum ConflictsSubcommand {
    /// List pending large (`>= 500 MB`) file conflicts
    List(RootsListArgs),
    /// Resolve a pending file conflict (`keep-local`, `keep-box`, or `keep-both`)
    Resolve(ConflictResolveArgs),
}

#[derive(Args, Debug)]
pub struct ConflictResolveArgs {
    /// Box file ID or relative/full path of the conflicted item
    pub target: String,

    /// Resolution choice (`keep-local`, `keep-box`, or `keep-both`)
    #[arg(long, value_enum)]
    pub choice: ConflictChoiceCliArg,

    #[arg(long)]
    pub json: bool,
}

pub async fn run_conflicts_command(
    paths: &AppPaths,
    system_mode: bool,
    api_base_url: &str,
    upload_base_url: &str,
    args: ConflictsCommandArgs,
) -> Result<()> {
    let sock = paths.socket_path();
    match args.action {
        ConflictsSubcommand::List(list_args) => {
            let list: Vec<ConflictSummary> = if is_socket_alive(&sock).await {
                match IpcClient::send(&sock, &IpcRequest::ListConflicts).await? {
                    IpcResponse::Ok(IpcPayload::Conflicts(items)) => items,
                    IpcResponse::Error { code, message } => {
                        bail!("daemon error [{code}]: {message}");
                    }
                    other => bail!("unexpected IPC payload: {other:?}"),
                }
            } else {
                let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
                store
                    .list_all_tracked_items_by_state(SyncState::ConflictPendingUser)?
                    .into_iter()
                    .map(|t| ConflictSummary {
                        box_id: t.box_id,
                        sync_root_id: t.sync_root_id,
                        rel_path: t.rel_path,
                        size: t.size,
                        etag: t.etag,
                    })
                    .collect()
            };

            if list_args.json {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else if list.is_empty() {
                println!("No pending large file conflicts.");
            } else {
                println!("Pending File Conflicts ({}):", list.len());
                for c in &list {
                    println!(
                        "  - [box_id={}] root #{} '{}' ({})",
                        c.box_id,
                        c.sync_root_id,
                        c.rel_path,
                        format_human_bytes(c.size.max(0) as u64)
                    );
                }
            }
            Ok(())
        }
        ConflictsSubcommand::Resolve(res_args) => {
            let box_id = resolve_conflict_box_id(paths, system_mode, &res_args.target)?;
            let choice_dto: ConflictResolutionDto = res_args.choice.into();
            if is_socket_alive(&sock).await {
                let resp = IpcClient::send(
                    &sock,
                    &IpcRequest::ResolveConflict {
                        box_id,
                        choice: choice_dto,
                    },
                )
                .await?;
                return handle_root_ipc_response(resp, res_args.json);
            }
            let store = Arc::new(StateStore::open_in_app_paths_for_mode(paths, system_mode)?);
            let item = store
                .get_tracked_item_by_box_id(&box_id)?
                .ok_or_else(|| anyhow::anyhow!("Conflict item '{box_id}' not found"))?;
            let root = store
                .get_sync_root(item.sync_root_id)?
                .ok_or_else(|| anyhow::anyhow!("Sync root #{} not found", item.sync_root_id))?;
            let client = build_offline_box_client(paths, api_base_url, upload_base_url)?;
            let engine = SyncEngine::new(
                client,
                Arc::clone(&store),
                TwoLaneExecutor::new(QueueConfig::default()),
                TransferConfig::default(),
                ReconcilePolicy::default(),
            );
            let choice: ConflictResolutionChoice = choice_dto.into();
            let updated = engine
                .resolve_large_conflict(&root, &box_id, choice)
                .await?;
            if res_args.json {
                println!("{}", serde_json::to_string_pretty(&updated)?);
            } else {
                println!(
                    "Resolved conflict for '{}' ({:?}).",
                    updated.rel_path, choice
                );
            }
            Ok(())
        }
    }
}

// ============================================================================
// 8. `openboxsync recovery status|apply`
// ============================================================================

#[derive(Args, Debug)]
pub struct RecoveryCommandArgs {
    #[command(subcommand)]
    pub action: RecoverySubcommand,
}

#[derive(Subcommand, Debug)]
pub enum RecoverySubcommand {
    /// Inspect active safety recovery issues and mass-delete circuit breaker status
    Status(RootsListArgs),
    /// Apply a safety recovery action (`accept-new-machine-id`, `relink-root`, `recreate-root-marker`, `disable-root`, `revalidate`, `clear-circuit-breaker`)
    Apply(RecoveryApplyArgs),
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryActionCliArg {
    AcceptNewMachineId,
    RelinkRoot,
    RecreateRootMarker,
    DisableRoot,
    Revalidate,
    ClearCircuitBreaker,
}

#[derive(Args, Debug)]
pub struct RecoveryApplyArgs {
    /// Recovery action to apply
    #[arg(value_enum)]
    pub action: RecoveryActionCliArg,

    /// Target sync root ID (required for `relink-root`, `recreate-root-marker`, `disable-root`)
    #[arg(long)]
    pub root_id: Option<i64>,

    /// New local folder path when applying `relink-root`
    #[arg(long)]
    pub new_path: Option<PathBuf>,

    #[arg(long)]
    pub json: bool,
}

pub async fn run_recovery_command(
    paths: &AppPaths,
    system_mode: bool,
    args: RecoveryCommandArgs,
) -> Result<()> {
    let sock = paths.socket_path();
    match args.action {
        RecoverySubcommand::Status(st_args) => {
            if is_socket_alive(&sock).await {
                if let IpcResponse::Ok(IpcPayload::Status(st)) =
                    IpcClient::send(&sock, &IpcRequest::Status).await?
                {
                    let out = serde_json::json!({
                        "phase": st.phase,
                        "paused": st.paused,
                        "recovery_issues": st.recovery_issues,
                        "circuit_breaker": st.circuit_breaker,
                    });
                    if st_args.json {
                        println!("{}", serde_json::to_string_pretty(&out)?);
                    } else {
                        println!("Phase: {}", st.phase.label());
                        if st.recovery_issues.is_empty() && st.circuit_breaker.is_none() {
                            println!("No safety recovery issues.");
                        } else {
                            for issue in &st.recovery_issues {
                                println!("  - {issue:?}");
                            }
                            if let Some(ref cb) = st.circuit_breaker {
                                println!(
                                    "  - CircuitBreaker on '{}' (root #{}): {} file deletes > limit {}",
                                    cb.root_name, cb.sync_root_id, cb.detected_file_deletes, cb.limit
                                );
                            }
                        }
                    }
                    return Ok(());
                }
            }
            let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
            let env = StartupEnvironment::from_host(paths.clone())?;
            let val = StartupValidator::validate_roots_and_machine(&store, &env)?;
            let cb = load_circuit_breaker_report(&store);
            let out = serde_json::json!({
                "healthy_roots": val.healthy_roots,
                "recovery_issues": val.issues,
                "circuit_breaker": cb,
            });
            if st_args.json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else if val.issues.is_empty() && cb.is_none() {
                println!(
                    "No safety recovery issues ({} healthy root(s)).",
                    val.healthy_roots.len()
                );
            } else {
                for issue in &val.issues {
                    println!("  - {issue:?}");
                }
                if let Some(ref c) = cb {
                    println!(
                        "  - CircuitBreaker on '{}' (root #{}): {} file deletes > limit {}",
                        c.root_name, c.sync_root_id, c.detected_file_deletes, c.limit
                    );
                }
            }
            Ok(())
        }
        RecoverySubcommand::Apply(ap_args) => {
            let ipc_action = match ap_args.action {
                RecoveryActionCliArg::AcceptNewMachineId => RecoveryAction::AcceptNewMachineId,
                RecoveryActionCliArg::RelinkRoot => {
                    let rid = ap_args.root_id.ok_or_else(|| {
                        anyhow::anyhow!("`relink-root` requires `--root-id <ID>`")
                    })?;
                    let np = ap_args.new_path.ok_or_else(|| {
                        anyhow::anyhow!("`relink-root` requires `--new-path <DIR>`")
                    })?;
                    RecoveryAction::RelinkRoot {
                        root_id: rid,
                        new_path: np.to_string_lossy().into_owned(),
                    }
                }
                RecoveryActionCliArg::RecreateRootMarker => {
                    let rid = ap_args.root_id.ok_or_else(|| {
                        anyhow::anyhow!("`recreate-root-marker` requires `--root-id <ID>`")
                    })?;
                    RecoveryAction::RecreateRootMarker { root_id: rid }
                }
                RecoveryActionCliArg::DisableRoot => {
                    let rid = ap_args.root_id.ok_or_else(|| {
                        anyhow::anyhow!("`disable-root` requires `--root-id <ID>`")
                    })?;
                    RecoveryAction::DisableRoot { root_id: rid }
                }
                RecoveryActionCliArg::Revalidate => RecoveryAction::Revalidate,
                RecoveryActionCliArg::ClearCircuitBreaker => {
                    RecoveryAction::ClearCircuitBreakerAndResume
                }
            };

            if is_socket_alive(&sock).await {
                let resp =
                    IpcClient::send(&sock, &IpcRequest::ApplyRecovery { action: ipc_action })
                        .await?;
                return handle_root_ipc_response(resp, ap_args.json);
            }

            let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
            let env = StartupEnvironment::from_host(paths.clone())?;
            let msg = match ipc_action {
                RecoveryAction::AcceptNewMachineId => {
                    store.set_machine_id(&env.machine_id)?;
                    let refreshed =
                        refresh_healthy_roots_for_new_machine(&store, &env.mount_table)?;
                    format!("Accepted host machine_id ({refreshed} healthy root(s) refreshed).")
                }
                RecoveryAction::RelinkRoot { root_id, new_path } => {
                    let updated = relink_or_recreate_root_marker(
                        &store,
                        &env.mount_table,
                        paths,
                        root_id,
                        Some(Path::new(&new_path)),
                    )?;
                    format!("Relinked sync root #{} -> {}", updated.id, new_path)
                }
                RecoveryAction::RecreateRootMarker { root_id } => {
                    let updated = relink_or_recreate_root_marker(
                        &store,
                        &env.mount_table,
                        paths,
                        root_id,
                        None,
                    )?;
                    format!(
                        "Recreated root marker for sync root #{} '{}'",
                        updated.id, updated.name
                    )
                }
                RecoveryAction::DisableRoot { root_id } => {
                    store.set_sync_root_enabled(root_id, false)?;
                    format!("Disabled sync root #{root_id}")
                }
                RecoveryAction::Revalidate => {
                    let val = StartupValidator::validate_roots_and_machine(&store, &env)?;
                    format!(
                        "Revalidated roots: {} healthy, {} issue(s)",
                        val.healthy_roots.len(),
                        val.issues.len()
                    )
                }
                RecoveryAction::ClearCircuitBreakerAndResume => {
                    clear_circuit_breaker_report(&store)?;
                    "Cleared circuit breaker report.".to_string()
                }
                other => bail!("action {other:?} requires running daemon"),
            };
            if ap_args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &serde_json::json!({ "ok": true, "message": msg })
                    )?
                );
            } else {
                println!("{msg}");
            }
            Ok(())
        }
    }
}

// ============================================================================
// 9. `openboxsync service install|uninstall|status`
// ============================================================================

#[derive(Args, Debug)]
pub struct ServiceCommandArgs {
    #[command(subcommand)]
    pub action: ServiceSubcommand,

    /// Internal test override for RealUserHome (used by isolated integration tests)
    #[arg(long, hide = true, global = true)]
    pub real_home_override: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
pub enum ServiceSubcommand {
    /// Install `~/.config/systemd/user/openboxsync.service` (or `--system` `openboxsync-system.service`)
    Install(ServiceInstallArgs),
    /// Stop, disable, and cleanly remove the OpenBoxSync systemd service unit
    Uninstall(ServiceUninstallArgs),
    /// Show systemd service installation and runtime status
    Status(ServiceStatusArgs),
}

#[derive(Args, Debug)]
pub struct ServiceInstallArgs {
    /// Print the generated systemd unit file to stdout without writing to disk
    #[arg(long)]
    pub print_only: bool,

    /// Custom output file path (useful when staging `/etc/systemd/system/openboxsync-system.service`)
    #[arg(long)]
    pub output: Option<PathBuf>,

    /// Do not invoke `systemctl` (write unit file only)
    #[arg(long)]
    pub no_systemctl: bool,

    /// Start the service immediately (`systemctl --user enable --now openboxsync.service`)
    #[arg(long)]
    pub start: bool,

    /// Also install companion systemd watchdog timer + `OnFailure=` unit running `status --check --email-on-failure`
    #[arg(long)]
    pub with_watchdog: bool,

    /// Watchdog timer interval in seconds when `--with-watchdog` is passed (default `300`)
    #[arg(long, default_value_t = DEFAULT_WATCHDOG_INTERVAL_SECS)]
    pub watchdog_interval_secs: u64,

    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct ServiceUninstallArgs {
    /// Optional explicit unit file path to remove (for `--system`)
    #[arg(long)]
    pub output: Option<PathBuf>,

    /// Do not invoke `systemctl` (remove unit file only)
    #[arg(long)]
    pub no_systemctl: bool,

    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct ServiceStatusArgs {
    /// Skip invoking `systemctl`
    #[arg(long)]
    pub no_systemctl: bool,

    #[arg(long)]
    pub json: bool,
}

#[allow(clippy::too_many_arguments)]
pub fn run_service_command(
    paths: &AppPaths,
    system_mode: bool,
    log_format: LogFormat,
    max_upload_kbps: Option<u64>,
    max_download_kbps: Option<u64>,
    args: ServiceCommandArgs,
) -> Result<()> {
    let real_home = match args.real_home_override {
        Some(p) => RealUserHome::from_path(p),
        None => RealUserHome::resolve()?,
    };
    let exec_path = resolve_current_executable()?;

    match args.action {
        ServiceSubcommand::Install(inst) => {
            paths.ensure_dirs_for_mode(system_mode)?;
            let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
            let rt = store.transfer_runtime_settings().unwrap_or_default();
            let eff_up = max_upload_kbps.or((rt.max_upload_kbps > 0).then_some(rt.max_upload_kbps));
            let eff_down =
                max_download_kbps.or((rt.max_download_kbps > 0).then_some(rt.max_download_kbps));
            let spec = SystemdServiceSpec {
                exec_path,
                state_root: paths.root().to_path_buf(),
                log_format,
                max_upload_kbps: eff_up,
                max_download_kbps: eff_down,
                enable_watchdog: inst.with_watchdog,
                watchdog_interval_secs: inst.watchdog_interval_secs,
            };

            if inst.print_only {
                let rendered = if system_mode {
                    render_system_backup_service_unit(&spec)
                } else {
                    render_user_service_unit(&spec)
                };
                print!("{rendered}");
                if inst.with_watchdog {
                    if system_mode {
                        println!("\n# --- {SYSTEM_WATCHDOG_SERVICE_UNIT_NAME} ---");
                        print!("{}", render_system_watchdog_service_unit(&spec));
                        println!("\n# --- {SYSTEM_WATCHDOG_TIMER_UNIT_NAME} ---");
                        print!("{}", render_system_watchdog_timer_unit(&spec));
                    } else {
                        println!("\n# --- openboxsync-watchdog.service ---");
                        print!("{}", render_user_watchdog_service_unit(&spec));
                        println!("\n# --- openboxsync-watchdog.timer ---");
                        print!("{}", render_user_watchdog_timer_unit(&spec));
                    }
                }
                return Ok(());
            }

            if system_mode {
                let unit_path = inst.output.unwrap_or_else(|| {
                    PathBuf::from("/etc/systemd/system").join(SYSTEM_SERVICE_UNIT_NAME)
                });
                let rendered = render_system_backup_service_unit(&spec);
                write_file_atomic_preserve_dir(&unit_path, rendered.as_bytes(), 0o644)?;
                if inst.with_watchdog {
                    if let Some(dir) = unit_path.parent() {
                        let wd_svc = dir.join(SYSTEM_WATCHDOG_SERVICE_UNIT_NAME);
                        let wd_tmr = dir.join(SYSTEM_WATCHDOG_TIMER_UNIT_NAME);
                        write_file_atomic_preserve_dir(
                            &wd_svc,
                            render_system_watchdog_service_unit(&spec).as_bytes(),
                            0o644,
                        )?;
                        write_file_atomic_preserve_dir(
                            &wd_tmr,
                            render_system_watchdog_timer_unit(&spec).as_bytes(),
                            0o644,
                        )?;
                    }
                }
                let dto = ServiceStatusDto {
                    scope: "system".to_string(),
                    unit_path: unit_path.display().to_string(),
                    unit_installed: true,
                    enabled_in_state_db: true,
                    systemctl_active: None,
                    systemctl_enabled: None,
                    linger_hint: if inst.with_watchdog {
                        "Ensure dedicated service user `openboxsync` exists, then run `sudo systemctl daemon-reload && sudo systemctl enable --now openboxsync-system.service openboxsync-system-watchdog.timer`.".to_string()
                    } else {
                        "Ensure dedicated service user `openboxsync` exists (`sudo useradd --system --home-dir /var/lib/openboxsync --create-home --shell /usr/sbin/nologin openboxsync`), then run `sudo systemctl daemon-reload && sudo systemctl enable --now openboxsync-system.service`.".to_string()
                    },
                };
                print_service_status(&dto, inst.json)?;
                return Ok(());
            }

            if let Some(custom_out) = inst.output {
                let rendered = render_user_service_unit(&spec);
                write_file_atomic_preserve_dir(&custom_out, rendered.as_bytes(), 0o644)?;
                let dto = ServiceStatusDto {
                    scope: "user".to_string(),
                    unit_path: custom_out.display().to_string(),
                    unit_installed: true,
                    enabled_in_state_db: false,
                    systemctl_active: None,
                    systemctl_enabled: None,
                    linger_hint: "Run `loginctl enable-linger $USER` so user services persist after SSH logout.".to_string(),
                };
                print_service_status(&dto, inst.json)?;
                return Ok(());
            }

            let dto = install_systemd_user_service(
                &store,
                &real_home,
                &spec,
                !inst.no_systemctl,
                inst.start,
            )?;
            print_service_status(&dto, inst.json)?;
            Ok(())
        }
        ServiceSubcommand::Uninstall(uninst) => {
            if system_mode {
                let unit_path = uninst.output.unwrap_or_else(|| {
                    PathBuf::from("/etc/systemd/system").join(SYSTEM_SERVICE_UNIT_NAME)
                });
                if unit_path.exists() {
                    std::fs::remove_file(&unit_path)?;
                }
                if let Some(dir) = unit_path.parent() {
                    for extra in [
                        SYSTEM_WATCHDOG_SERVICE_UNIT_NAME,
                        SYSTEM_WATCHDOG_TIMER_UNIT_NAME,
                    ] {
                        let p = dir.join(extra);
                        if p.exists() {
                            let _ = std::fs::remove_file(&p);
                        }
                    }
                }
                let dto = ServiceStatusDto {
                    scope: "system".to_string(),
                    unit_path: unit_path.display().to_string(),
                    unit_installed: unit_path.exists(),
                    enabled_in_state_db: false,
                    systemctl_active: None,
                    systemctl_enabled: None,
                    linger_hint: String::new(),
                };
                print_service_status(&dto, uninst.json)?;
                return Ok(());
            }
            let store_opt = paths
                .db_path()
                .exists()
                .then(|| StateStore::open_in_app_paths_for_mode(paths, false).ok())
                .flatten();
            let dto = uninstall_systemd_user_service(
                store_opt.as_ref(),
                &real_home,
                Some(paths.root()),
                !uninst.no_systemctl,
            )?;
            print_service_status(&dto, uninst.json)?;
            Ok(())
        }
        ServiceSubcommand::Status(st) => {
            if system_mode {
                let unit_path = PathBuf::from("/etc/systemd/system").join(SYSTEM_SERVICE_UNIT_NAME);
                let dto = ServiceStatusDto {
                    scope: "system".to_string(),
                    unit_path: unit_path.display().to_string(),
                    unit_installed: unit_path.is_file(),
                    enabled_in_state_db: unit_path.is_file(),
                    systemctl_active: None,
                    systemctl_enabled: None,
                    linger_hint: String::new(),
                };
                print_service_status(&dto, st.json)?;
                return Ok(());
            }
            let store_opt = paths
                .db_path()
                .exists()
                .then(|| StateStore::open_in_app_paths_for_mode(paths, false).ok())
                .flatten();
            let dto = query_systemd_user_service_status(
                store_opt.as_ref(),
                &real_home,
                Some(paths.root()),
                !st.no_systemctl,
            );
            print_service_status(&dto, st.json)?;
            Ok(())
        }
    }
}

// ============================================================================
// 10. `openboxsync bandwidth status|set|schedule`
// ============================================================================

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacingConditionActionArg {
    Ignore,
    Throttle,
    Pause,
}

impl From<PacingConditionActionArg> for PacingConditionAction {
    fn from(v: PacingConditionActionArg) -> Self {
        match v {
            PacingConditionActionArg::Ignore => PacingConditionAction::Ignore,
            PacingConditionActionArg::Throttle => PacingConditionAction::Throttle,
            PacingConditionActionArg::Pause => PacingConditionAction::Pause,
        }
    }
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleDaysArg {
    #[value(name = "every-day", alias = "everyday", alias = "daily")]
    EveryDay,
    #[value(name = "weekdays", alias = "mon-fri")]
    Weekdays,
    #[value(name = "weekends", alias = "sat-sun")]
    Weekends,
}

impl From<ScheduleDaysArg> for ScheduleDays {
    fn from(v: ScheduleDaysArg) -> Self {
        match v {
            ScheduleDaysArg::EveryDay => ScheduleDays::EveryDay,
            ScheduleDaysArg::Weekdays => ScheduleDays::Weekdays,
            ScheduleDaysArg::Weekends => ScheduleDays::Weekends,
        }
    }
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedulePresetArg {
    /// Weekdays 09:00-17:00 throttled (500 KiB/s up, 1000 KiB/s down)
    #[value(name = "work-hours")]
    WorkHours,
    /// Every day 22:00-06:00 unlimited upload & download
    #[value(name = "overnight-unlimited")]
    OvernightUnlimited,
}

#[derive(Args, Debug)]
pub struct BandwidthCommandArgs {
    #[command(subcommand)]
    pub action: BandwidthSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum BandwidthSubcommand {
    /// Show active upload/download bandwidth limits, schedules, power/metered pacing, and scan interval
    Status(RootsListArgs),
    /// Update base bandwidth limits, low-frequency scan interval, and metered/battery pacing rules
    Set(BandwidthSetArgs),
    /// Manage time-of-day bandwidth schedule windows (`list|add|remove|clear`)
    Schedule(BandwidthScheduleArgs),
}

#[derive(Args, Debug)]
pub struct BandwidthScheduleArgs {
    #[command(subcommand)]
    pub action: BandwidthScheduleSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum BandwidthScheduleSubcommand {
    /// List configured time-of-day bandwidth schedule rules
    List(RootsListArgs),
    /// Add a time-of-day schedule window (supports overnight wrap-around such as `--start 22:00 --end 06:00`)
    Add(BandwidthScheduleAddArgs),
    /// Remove a schedule rule by its 1-based index from `openboxsync bandwidth schedule list`
    Remove(BandwidthScheduleRemoveArgs),
    /// Remove all configured time-of-day schedule rules
    Clear(RootsListArgs),
}

#[derive(Args, Debug)]
pub struct BandwidthScheduleAddArgs {
    /// Add a built-in preset instead of specifying `--start`/`--end` manually
    #[arg(long, value_enum)]
    pub preset: Option<SchedulePresetArg>,

    /// Days when this window applies (`every-day`, `weekdays`, or `weekends`)
    #[arg(long, value_enum, default_value = "every-day")]
    pub days: ScheduleDaysArg,

    /// Window start time in 24-hour local `HH:MM` format (e.g. `09:00` or `22:00`)
    #[arg(long)]
    pub start: Option<String>,

    /// Window end time in 24-hour local `HH:MM` format (e.g. `17:00` or `06:00`)
    #[arg(long)]
    pub end: Option<String>,

    /// Upload cap during this window in KiB/s (`0` = unlimited)
    #[arg(long, default_value_t = 0)]
    pub upload_kbps: u64,

    /// Download cap during this window in KiB/s (`0` = unlimited)
    #[arg(long, default_value_t = 0)]
    pub download_kbps: u64,

    /// Auto-pause background sync during this window
    #[arg(long)]
    pub pause: bool,

    /// Optional human-readable label (e.g. "Work hours")
    #[arg(long)]
    pub label: Option<String>,

    /// Create the rule in disabled state
    #[arg(long)]
    pub disabled: bool,

    /// Keep the master schedule toggle disabled instead of auto-enabling it
    #[arg(long)]
    pub keep_schedule_disabled: bool,

    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct BandwidthScheduleRemoveArgs {
    /// 1-based rule index from `openboxsync bandwidth schedule list`
    pub index: usize,

    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct BandwidthSetArgs {
    /// Maximum base upload rate in KiB/s (`0` = unlimited)
    #[arg(long)]
    pub max_upload_kbps: Option<u64>,

    /// Maximum base download rate in KiB/s (`0` = unlimited)
    #[arg(long)]
    pub max_download_kbps: Option<u64>,

    /// Periodic scan interval in seconds for `LowFreqClone` and `BackupUploadOnly` roots
    #[arg(long)]
    pub low_freq_interval_secs: Option<u64>,

    /// Remove both base upload and download rate limits (`max_upload_kbps = 0`, `max_download_kbps = 0`)
    #[arg(long)]
    pub unlimited: bool,

    /// Enable time-of-day bandwidth schedules
    #[arg(long, conflicts_with = "schedule_disable")]
    pub schedule_enable: bool,

    /// Disable time-of-day bandwidth schedules (keeps saved rules intact)
    #[arg(long, conflicts_with = "schedule_enable")]
    pub schedule_disable: bool,

    /// Behavior on metered networks (e.g. mobile hotspot): `ignore`, `throttle`, or `pause`
    #[arg(long, value_enum)]
    pub metered: Option<PacingConditionActionArg>,

    /// Upload cap in KiB/s when `--metered throttle` is active (`0` = unlimited)
    #[arg(long)]
    pub metered_upload_kbps: Option<u64>,

    /// Download cap in KiB/s when `--metered throttle` is active (`0` = unlimited)
    #[arg(long)]
    pub metered_download_kbps: Option<u64>,

    /// Behavior when unplugged on normal battery (above `--low-battery-pct`): `ignore`, `throttle`, or `pause`
    #[arg(long, value_enum)]
    pub on_battery: Option<PacingConditionActionArg>,

    /// Upload cap in KiB/s when `--on-battery throttle` is active (`0` = unlimited)
    #[arg(long)]
    pub on_battery_upload_kbps: Option<u64>,

    /// Download cap in KiB/s when `--on-battery throttle` is active (`0` = unlimited)
    #[arg(long)]
    pub on_battery_download_kbps: Option<u64>,

    /// Behavior when unplugged on low battery (at or below `--low-battery-pct`): `ignore`, `throttle`, or `pause`
    #[arg(long, value_enum)]
    pub low_battery: Option<PacingConditionActionArg>,

    /// Battery percentage threshold (`5..=95`, default `20`) that triggers `--low-battery`
    #[arg(long)]
    pub low_battery_pct: Option<u8>,

    /// Upload cap in KiB/s when `--low-battery throttle` is active (`0` = unlimited)
    #[arg(long, alias = "battery-upload-kbps")]
    pub low_battery_upload_kbps: Option<u64>,

    /// Download cap in KiB/s when `--low-battery throttle` is active (`0` = unlimited)
    #[arg(long, alias = "battery-download-kbps")]
    pub low_battery_download_kbps: Option<u64>,

    #[arg(long)]
    pub json: bool,
}

async fn load_current_transfer_settings_dto(
    paths: &AppPaths,
    system_mode: bool,
) -> Result<(TransferSettingsDto, bool)> {
    let sock = paths.socket_path();
    if is_socket_alive(&sock).await {
        match IpcClient::send(&sock, &IpcRequest::GetTransferSettings).await? {
            IpcResponse::Ok(IpcPayload::TransferSettings(t)) => Ok((t, true)),
            IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
            other => bail!("unexpected IPC payload: {other:?}"),
        }
    } else {
        let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
        let rt = store.transfer_runtime_settings()?;
        let env = SystemPacingEnvironment::default();
        Ok((TransferSettingsDto::from_runtime_with_env(&rt, env), false))
    }
}

async fn apply_transfer_settings_update(
    paths: &AppPaths,
    system_mode: bool,
    max_upload_kbps: Option<u64>,
    max_download_kbps: Option<u64>,
    low_freq_scan_interval_secs: Option<u64>,
    pacing: Option<AdaptivePacingPolicy>,
) -> Result<TransferSettingsDto> {
    let normalized_pacing = match pacing {
        Some(pol) => Some(
            pol.normalized()
                .map_err(|msg| anyhow::anyhow!("invalid pacing settings: {msg}"))?,
        ),
        None => None,
    };
    let sock = paths.socket_path();
    if is_socket_alive(&sock).await {
        match IpcClient::send(
            &sock,
            &IpcRequest::UpdateTransferSettings {
                max_upload_kbps,
                max_download_kbps,
                low_freq_scan_interval_secs,
                pacing: normalized_pacing,
            },
        )
        .await?
        {
            IpcResponse::Ok(IpcPayload::TransferSettings(t)) => Ok(t),
            IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
            other => bail!("unexpected IPC payload: {other:?}"),
        }
    } else {
        let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
        let mut cur = store.transfer_runtime_settings()?;
        if let Some(u) = max_upload_kbps {
            cur.max_upload_kbps = u;
        }
        if let Some(d) = max_download_kbps {
            cur.max_download_kbps = d;
        }
        if let Some(iv) = low_freq_scan_interval_secs {
            cur.low_freq_scan_interval_secs = iv;
        }
        if let Some(pol) = normalized_pacing {
            cur.pacing = pol;
        }
        let rt = store.set_transfer_runtime_settings(&cur)?;
        Ok(TransferSettingsDto::from_runtime_with_env(
            &rt,
            SystemPacingEnvironment::default(),
        ))
    }
}

pub async fn run_bandwidth_command(
    paths: &AppPaths,
    system_mode: bool,
    args: BandwidthCommandArgs,
) -> Result<()> {
    match args.action {
        BandwidthSubcommand::Status(st_args) => {
            let (dto, _live) = load_current_transfer_settings_dto(paths, system_mode).await?;
            print_transfer_settings(&dto, st_args.json)?;
            Ok(())
        }
        BandwidthSubcommand::Set(set_args) => {
            let up = if set_args.unlimited {
                Some(0)
            } else {
                set_args.max_upload_kbps
            };
            let down = if set_args.unlimited {
                Some(0)
            } else {
                set_args.max_download_kbps
            };
            let interval = set_args.low_freq_interval_secs;
            let has_pacing_flag = set_args.schedule_enable
                || set_args.schedule_disable
                || set_args.metered.is_some()
                || set_args.metered_upload_kbps.is_some()
                || set_args.metered_download_kbps.is_some()
                || set_args.on_battery.is_some()
                || set_args.on_battery_upload_kbps.is_some()
                || set_args.on_battery_download_kbps.is_some()
                || set_args.low_battery.is_some()
                || set_args.low_battery_pct.is_some()
                || set_args.low_battery_upload_kbps.is_some()
                || set_args.low_battery_download_kbps.is_some();

            if up.is_none() && down.is_none() && interval.is_none() && !has_pacing_flag {
                bail!(
                    "pass at least one bandwidth, interval, metered, battery, or schedule flag (run `openboxsync bandwidth set --help` for options)"
                );
            }

            let updated_pacing = if has_pacing_flag {
                let (cur_dto, _) = load_current_transfer_settings_dto(paths, system_mode).await?;
                let mut pol = cur_dto.pacing;
                if set_args.schedule_enable {
                    pol.schedule_enabled = true;
                }
                if set_args.schedule_disable {
                    pol.schedule_enabled = false;
                }
                if let Some(act) = set_args.metered {
                    pol.metered_network_action = act.into();
                }
                if let Some(v) = set_args.metered_upload_kbps {
                    pol.metered_upload_kbps = v;
                }
                if let Some(v) = set_args.metered_download_kbps {
                    pol.metered_download_kbps = v;
                }
                if let Some(act) = set_args.on_battery {
                    pol.on_battery_action = act.into();
                }
                if let Some(v) = set_args.on_battery_upload_kbps {
                    pol.on_battery_upload_kbps = v;
                }
                if let Some(v) = set_args.on_battery_download_kbps {
                    pol.on_battery_download_kbps = v;
                }
                if let Some(act) = set_args.low_battery {
                    pol.low_battery_action = act.into();
                }
                if let Some(pct) = set_args.low_battery_pct {
                    if !(MIN_LOW_BATTERY_THRESHOLD_PCT..=MAX_LOW_BATTERY_THRESHOLD_PCT)
                        .contains(&pct)
                    {
                        bail!(
                            "--low-battery-pct must be between {} and {}",
                            MIN_LOW_BATTERY_THRESHOLD_PCT,
                            MAX_LOW_BATTERY_THRESHOLD_PCT
                        );
                    }
                    pol.low_battery_threshold_pct = pct;
                }
                if let Some(v) = set_args.low_battery_upload_kbps {
                    pol.low_battery_upload_kbps = v;
                }
                if let Some(v) = set_args.low_battery_download_kbps {
                    pol.low_battery_download_kbps = v;
                }
                Some(pol)
            } else {
                None
            };

            let dto = apply_transfer_settings_update(
                paths,
                system_mode,
                up,
                down,
                interval,
                updated_pacing,
            )
            .await?;
            print_transfer_settings(&dto, set_args.json)?;
            Ok(())
        }
        BandwidthSubcommand::Schedule(sched_args) => match sched_args.action {
            BandwidthScheduleSubcommand::List(list_args) => {
                let (dto, _) = load_current_transfer_settings_dto(paths, system_mode).await?;
                if list_args.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "schedule_enabled": dto.pacing.schedule_enabled,
                            "rules": dto.pacing.schedule_rules,
                        }))?
                    );
                } else {
                    print_schedule_rules(&dto.pacing);
                }
                Ok(())
            }
            BandwidthScheduleSubcommand::Add(add_args) => {
                let rule = if let Some(preset) = add_args.preset {
                    let mut r = match preset {
                        SchedulePresetArg::WorkHours => {
                            let up = if add_args.upload_kbps > 0 {
                                add_args.upload_kbps
                            } else {
                                500
                            };
                            let down = if add_args.download_kbps > 0 {
                                add_args.download_kbps
                            } else {
                                1000
                            };
                            BandwidthScheduleRule::preset_work_hours(up, down)
                        }
                        SchedulePresetArg::OvernightUnlimited => {
                            BandwidthScheduleRule::preset_overnight_unlimited()
                        }
                    };
                    if let Some(lbl) = add_args.label {
                        r.label = lbl;
                    }
                    if add_args.disabled {
                        r.enabled = false;
                    }
                    r
                } else {
                    let start_raw = add_args
                        .start
                        .as_deref()
                        .context("--start HH:MM is required unless --preset is provided")?;
                    let end_raw = add_args
                        .end
                        .as_deref()
                        .context("--end HH:MM is required unless --preset is provided")?;
                    let start_minute = parse_hhmm_minute(start_raw, false)
                        .map_err(|e| anyhow::anyhow!("--start: {e}"))?;
                    let end_minute = parse_hhmm_minute(end_raw, true)
                        .map_err(|e| anyhow::anyhow!("--end: {e}"))?;
                    BandwidthScheduleRule {
                        label: add_args.label.unwrap_or_default(),
                        days: add_args.days.into(),
                        start_minute,
                        end_minute,
                        max_upload_kbps: add_args.upload_kbps,
                        max_download_kbps: add_args.download_kbps,
                        pause_sync: add_args.pause,
                        enabled: !add_args.disabled,
                    }
                };
                if let Err(msg) = rule.validate() {
                    bail!("invalid schedule rule: {msg}");
                }
                let (cur_dto, _) = load_current_transfer_settings_dto(paths, system_mode).await?;
                let mut pol = cur_dto.pacing;
                let auto_enable = rule.enabled && !add_args.keep_schedule_disabled;
                pol.schedule_rules.push(rule);
                if auto_enable {
                    pol.schedule_enabled = true;
                }
                let dto =
                    apply_transfer_settings_update(paths, system_mode, None, None, None, Some(pol))
                        .await?;
                print_transfer_settings(&dto, add_args.json)?;
                Ok(())
            }
            BandwidthScheduleSubcommand::Remove(rm_args) => {
                if rm_args.index == 0 {
                    bail!("schedule index is 1-based (pass 1 or greater)");
                }
                let (cur_dto, _) = load_current_transfer_settings_dto(paths, system_mode).await?;
                let mut pol = cur_dto.pacing;
                let idx = rm_args.index - 1;
                if idx >= pol.schedule_rules.len() {
                    bail!(
                        "schedule index {} out of range (have {} rule(s))",
                        rm_args.index,
                        pol.schedule_rules.len()
                    );
                }
                pol.schedule_rules.remove(idx);
                let dto =
                    apply_transfer_settings_update(paths, system_mode, None, None, None, Some(pol))
                        .await?;
                print_transfer_settings(&dto, rm_args.json)?;
                Ok(())
            }
            BandwidthScheduleSubcommand::Clear(clear_args) => {
                let (cur_dto, _) = load_current_transfer_settings_dto(paths, system_mode).await?;
                let mut pol = cur_dto.pacing;
                pol.schedule_rules.clear();
                let dto =
                    apply_transfer_settings_update(paths, system_mode, None, None, None, Some(pol))
                        .await?;
                print_transfer_settings(&dto, clear_args.json)?;
                Ok(())
            }
        },
    }
}

// ============================================================================
// Internal Helpers
// ============================================================================

fn resolve_current_executable() -> Result<PathBuf> {
    if let Some(appimage) = std::env::var_os("APPIMAGE").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(appimage));
    }
    std::env::current_exe().context("failed to determine current OpenBoxSync executable path")
}

fn build_offline_box_client(
    paths: &AppPaths,
    api_base_url: &str,
    upload_base_url: &str,
) -> Result<BoxApiClient> {
    let provider = resolve_auth_provider(paths).ok_or_else(|| {
        anyhow::anyhow!(
            "Box authentication is not configured in {}; run `openboxsync auth-test --login` (or `--provider ccg` / `--provider jwt`) first",
            paths.root().display()
        )
    })?;
    let (eff_api, eff_up) = resolve_configured_api_urls(paths, api_base_url, upload_base_url);
    let cfg = BoxApiConfig {
        api_base_url: eff_api,
        upload_base_url: eff_up,
        ..BoxApiConfig::default()
    };
    Ok(BoxApiClient::new(provider, cfg)?)
}

async fn fetch_box_folder_name_or_fallback(
    paths: &AppPaths,
    api_base_url: &str,
    upload_base_url: &str,
    box_folder_id: &str,
    local_dir: &Path,
) -> String {
    if box_folder_id == "0" {
        return "Box".to_string();
    }
    if let Ok(client) = build_offline_box_client(paths, api_base_url, upload_base_url) {
        if let Ok(info) = client.get_folder_info(box_folder_id).await {
            if !info.name.trim().is_empty() {
                return info.name;
            }
        }
    }
    local_dir
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("Box")
        .to_string()
}

fn offline_root_summary(store: &StateStore, r: &SyncRoot) -> RootStatusSummary {
    let mut excluded_rel_paths = Vec::new();
    let mut excluded_box_ids = Vec::new();
    if let Ok(rules) = store.list_exclusion_rules(r.id) {
        for rule in rules {
            match rule.rule_type {
                ExclusionRuleType::RelPath => excluded_rel_paths.push(rule.pattern),
                ExclusionRuleType::BoxItemId => excluded_box_ids.push(rule.pattern),
                ExclusionRuleType::Glob => {}
            }
        }
    }
    let scan_priority = store
        .get_root_scan_priority(r.id)
        .unwrap_or(openboxsync_core::db::RootScanPriority::Normal);
    let backup_delete_policy = if r.sync_mode == SyncMode::BackupUploadOnly {
        Some(
            store
                .get_root_backup_delete_policy(r.id)
                .unwrap_or(openboxsync_core::db::BackupDeletePolicy::MirrorWithGuard)
                .as_meta_string(),
        )
    } else {
        None
    };
    let oversized_file_policy = if r.sync_mode == SyncMode::BackupUploadOnly {
        Some(
            store
                .get_root_oversized_file_policy(r.id)
                .unwrap_or_default()
                .as_meta_string(),
        )
    } else {
        None
    };
    let incompatible_name_policy = if r.sync_mode == SyncMode::BackupUploadOnly {
        Some(
            store
                .get_root_incompatible_name_policy(r.id)
                .unwrap_or_default()
                .as_meta_string()
                .to_string(),
        )
    } else {
        None
    };
    let backup_progress = if matches!(
        r.sync_mode,
        SyncMode::BackupUploadOnly | SyncMode::LowFreqClone
    ) {
        openboxsync_core::reconciler::read_backup_checkpoint_progress(store, r.id)
    } else {
        None
    };
    RootStatusSummary {
        id: r.id,
        box_folder_id: r.box_folder_id.clone(),
        name: r.name.clone(),
        sync_mode: r.sync_mode,
        effective_path: effective_sync_root_path(r).display().to_string(),
        enabled: r.enabled,
        watched_by_inotify: false,
        tracked_items: store.count_tracked_items_for_root(r.id).unwrap_or(0),
        last_full_scan_at: r.last_full_scan_at.clone(),
        scan_priority,
        backup_delete_policy,
        oversized_file_policy,
        incompatible_name_policy,
        backup_progress,
        excluded_rel_paths,
        excluded_box_ids,
    }
}

fn resolve_root_by_id_or_path(paths: &AppPaths, system_mode: bool, raw: &str) -> Result<SyncRoot> {
    let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
    let trimmed = raw.trim();
    if let Ok(id) = trimmed.parse::<i64>() {
        if let Some(root) = store.get_sync_root(id)? {
            return Ok(root);
        }
    }
    let target = normalize_lexical_path(Path::new(trimmed));
    for root in store.list_sync_roots()? {
        if normalize_lexical_path(effective_sync_root_path(&root)) == target
            || normalize_lexical_path(Path::new(&root.local_path)) == target
        {
            return Ok(root);
        }
    }
    bail!("sync root '{trimmed}' not found")
}

fn resolve_subtree_root_and_rel(
    paths: &AppPaths,
    system_mode: bool,
    explicit_root_id: Option<i64>,
    raw_path: &str,
) -> Result<(SyncRoot, String)> {
    let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
    let roots = store.list_sync_roots()?;
    let trimmed = raw_path.trim();

    if let Some(rid) = explicit_root_id {
        let root = roots
            .into_iter()
            .find(|r| r.id == rid)
            .ok_or_else(|| anyhow::anyhow!("Sync root #{rid} not found"))?;
        let eff = normalize_lexical_path(effective_sync_root_path(&root));
        let p = Path::new(trimmed);
        let rel = if p.is_absolute() {
            let norm_p = normalize_lexical_path(p);
            norm_p
                .strip_prefix(&eff)
                .ok()
                .and_then(|s| s.to_str())
                .map(normalize_rel_path)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "Path '{}' is not a strict subpath inside sync root '{}' ({})",
                        trimmed,
                        root.name,
                        eff.display()
                    )
                })?
        } else {
            normalize_rel_path(trimmed)
        };
        if rel.is_empty() {
            bail!("subtree relative path cannot be empty; use `openboxsync roots remove` to deselect an entire root");
        }
        return Ok((root, rel));
    }

    let candidate = if Path::new(trimmed).is_absolute() {
        normalize_lexical_path(Path::new(trimmed))
    } else {
        normalize_lexical_path(&std::env::current_dir()?.join(trimmed))
    };

    let matched = roots
        .into_iter()
        .filter_map(|r| {
            let eff = normalize_lexical_path(effective_sync_root_path(&r));
            candidate
                .strip_prefix(&eff)
                .ok()
                .and_then(|s| s.to_str())
                .map(normalize_rel_path)
                .filter(|s| !s.is_empty())
                .map(|rel| (eff.as_os_str().len(), r, rel))
        })
        .max_by_key(|(depth, _, _)| *depth);

    match matched {
        Some((_, root, rel)) => Ok((root, rel)),
        None => bail!(
            "Path '{trimmed}' is not a strict subpath inside any configured sync root (or pass `--root-id <ID>`)"
        ),
    }
}

fn resolve_conflict_box_id(paths: &AppPaths, system_mode: bool, target: &str) -> Result<String> {
    let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
    let trimmed = target.trim();
    let conflicts = store.list_all_tracked_items_by_state(SyncState::ConflictPendingUser)?;
    if let Some(exact_id) = conflicts.iter().find(|c| c.box_id == trimmed) {
        return Ok(exact_id.box_id.clone());
    }
    let norm_rel = normalize_rel_path(trimmed);
    if let Some(by_rel) = conflicts.iter().find(|c| c.rel_path == norm_rel) {
        return Ok(by_rel.box_id.clone());
    }
    if Path::new(trimmed).is_absolute() {
        let norm_abs = normalize_lexical_path(Path::new(trimmed));
        let roots = store.list_sync_roots()?;
        for c in &conflicts {
            if let Some(r) = roots.iter().find(|r| r.id == c.sync_root_id) {
                let full = normalize_lexical_path(&effective_sync_root_path(r).join(&c.rel_path));
                if full == norm_abs {
                    return Ok(c.box_id.clone());
                }
            }
        }
    }
    Ok(trimmed.to_string())
}

fn handle_root_ipc_response(resp: IpcResponse, as_json: bool) -> Result<()> {
    if as_json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        if matches!(
            resp,
            IpcResponse::Error { .. } | IpcResponse::Ok(IpcPayload::DirtyFilesBlocked { .. })
        ) {
            bail!("operation returned an error or dirty-file block");
        }
        return Ok(());
    }
    match resp {
        IpcResponse::Ok(IpcPayload::RootUpdated { root, .. }) => {
            println!(
                "Updated sync root #{} '{}' (mode={}, path={})",
                root.id,
                root.name,
                root.sync_mode.as_str(),
                root.effective_path
            );
            Ok(())
        }
        IpcResponse::Ok(IpcPayload::Ack { message, .. }) => {
            println!("{message}");
            Ok(())
        }
        IpcResponse::Ok(IpcPayload::DirtyFilesBlocked {
            rel_path_prefix,
            dirty_paths,
        }) => {
            bail!(
                "refusing to remove '{}' while {} unsynced local file(s) exist (pass `--dirty-policy upload` or `--dirty-policy discard`): {}",
                rel_path_prefix,
                dirty_paths.len(),
                dirty_paths.join(", ")
            );
        }
        IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
        IpcResponse::Ok(other) => {
            println!("{}", serde_json::to_string_pretty(&other)?);
            Ok(())
        }
    }
}

fn print_root_summaries(roots: &[RootStatusSummary]) {
    println!("OpenBoxSync Sync Roots ({UNOFFICIAL_NOTICE})");
    if roots.is_empty() {
        println!("  (no sync roots configured)");
        return;
    }
    for r in roots {
        let delete_policy_part = r
            .backup_delete_policy
            .as_deref()
            .map(|p| format!(", delete_policy={p}"))
            .unwrap_or_default();
        let oversized_policy_part = r
            .oversized_file_policy
            .as_deref()
            .map(|p| format!(", oversized_policy={p}"))
            .unwrap_or_default();
        let name_policy_part = r
            .incompatible_name_policy
            .as_deref()
            .map(|p| format!(", name_policy={p}"))
            .unwrap_or_default();
        println!(
            "  - #{} [{}] '{}' (box_id={}, mode={}, priority={}{delete_policy_part}{oversized_policy_part}{name_policy_part}, tracked={}, path={})",
            r.id,
            if r.enabled { "enabled" } else { "disabled" },
            r.name,
            r.box_folder_id,
            r.sync_mode.as_str(),
            r.scan_priority.as_str(),
            r.tracked_items,
            r.effective_path
        );
    }
}

fn print_service_status(dto: &ServiceStatusDto, as_json: bool) -> Result<()> {
    if as_json {
        println!("{}", serde_json::to_string_pretty(dto)?);
        return Ok(());
    }
    println!("OpenBoxSync systemd Service ({})", dto.scope);
    println!("  Unit Path:      {}", dto.unit_path);
    println!("  Unit Installed: {}", dto.unit_installed);
    if let Some(ref act) = dto.systemctl_active {
        println!("  Active State:   {act}");
    }
    if let Some(ref en) = dto.systemctl_enabled {
        println!("  Enabled State:  {en}");
    }
    if !dto.linger_hint.is_empty() {
        println!("  Hint:           {}", dto.linger_hint);
    }
    Ok(())
}

fn fmt_kbps_label(kbps: u64) -> String {
    if kbps == 0 {
        "unlimited".to_string()
    } else {
        format!("{kbps} KiB/s")
    }
}

fn print_schedule_rules(policy: &AdaptivePacingPolicy) {
    println!(
        "Bandwidth Schedule: {} ({} rule(s))",
        if policy.schedule_enabled {
            "enabled"
        } else {
            "disabled"
        },
        policy.schedule_rules.len()
    );
    if policy.schedule_rules.is_empty() {
        println!(
            "  (none — add one with `openboxsync bandwidth schedule add --preset work-hours`)"
        );
        return;
    }
    for (idx, rule) in policy.schedule_rules.iter().enumerate() {
        let state = if rule.enabled { "on" } else { "off" };
        let effect = if rule.pause_sync {
            "PAUSE sync".to_string()
        } else {
            format!(
                "up={}, down={}",
                fmt_kbps_label(rule.max_upload_kbps),
                fmt_kbps_label(rule.max_download_kbps)
            )
        };
        println!(
            "  [{}] [{}] {} ({} {}–{}): {}",
            idx + 1,
            state,
            rule.display_name(),
            rule.days.label(),
            format_minute_hhmm(rule.start_minute),
            format_minute_hhmm(rule.end_minute),
            effect
        );
    }
}

fn print_transfer_settings(dto: &TransferSettingsDto, as_json: bool) -> Result<()> {
    if as_json {
        println!("{}", serde_json::to_string_pretty(dto)?);
        return Ok(());
    }
    println!("OpenBoxSync Bandwidth, Schedule & Power Settings:");
    println!(
        "  Base Max Upload Rate:   {}",
        fmt_kbps_label(dto.max_upload_kbps)
    );
    println!(
        "  Base Max Download Rate: {}",
        fmt_kbps_label(dto.max_download_kbps)
    );
    if dto.effective_upload_kbps != dto.max_upload_kbps
        || dto.effective_download_kbps != dto.max_download_kbps
        || dto.pacing_active_reason.is_some()
    {
        println!(
            "  Effective Upload Rate:  {}",
            fmt_kbps_label(dto.effective_upload_kbps)
        );
        println!(
            "  Effective Download Rate:{}",
            fmt_kbps_label(dto.effective_download_kbps)
        );
    }
    println!(
        "  Low-Freq Scan Interval: {}s",
        dto.low_freq_scan_interval_secs
    );
    if let Some(ref reason) = dto.pacing_active_reason {
        let mode_lbl = if dto.pacing_auto_paused {
            "Auto-paused"
        } else {
            "Active"
        };
        println!("  Active Pacing Rule:     {mode_lbl} — {reason}");
    }
    let mut env_parts: Vec<String> = Vec::new();
    if let Some(metered) = dto.environment.metered_network {
        env_parts.push(if metered {
            "Metered network".to_string()
        } else {
            "Unmetered network".to_string()
        });
    }
    if let Some(on_bat) = dto.environment.on_battery {
        if on_bat {
            if let Some(pct) = dto.environment.battery_percent {
                env_parts.push(format!("On battery ({pct}%)"));
            } else {
                env_parts.push("On battery".to_string());
            }
        } else {
            env_parts.push("On AC power".to_string());
        }
    }
    if !env_parts.is_empty() {
        println!("  Detected Environment:   {}", env_parts.join(" • "));
    }
    let metered_desc = match dto.pacing.metered_network_action {
        PacingConditionAction::Ignore => "Ignore".to_string(),
        PacingConditionAction::Pause => "Pause sync".to_string(),
        PacingConditionAction::Throttle => format!(
            "Throttle (up={}, down={})",
            fmt_kbps_label(dto.pacing.metered_upload_kbps),
            fmt_kbps_label(dto.pacing.metered_download_kbps)
        ),
    };
    println!("  Metered Network Rule:   {metered_desc}");

    let on_battery_desc = match dto.pacing.on_battery_action {
        PacingConditionAction::Ignore => "Ignore (same as plugged in)".to_string(),
        PacingConditionAction::Pause => "Pause sync".to_string(),
        PacingConditionAction::Throttle => format!(
            "Throttle (up={}, down={})",
            fmt_kbps_label(dto.pacing.on_battery_upload_kbps),
            fmt_kbps_label(dto.pacing.on_battery_download_kbps)
        ),
    };
    println!("  On Battery Rule:        {on_battery_desc}");

    let low_battery_desc = match dto.pacing.low_battery_action {
        PacingConditionAction::Ignore => {
            format!(
                "Ignore (at or below {}%)",
                dto.pacing.low_battery_threshold_pct
            )
        }
        PacingConditionAction::Pause => {
            format!(
                "Pause sync (at or below {}%)",
                dto.pacing.low_battery_threshold_pct
            )
        }
        PacingConditionAction::Throttle => format!(
            "Throttle (at or below {}%; up={}, down={})",
            dto.pacing.low_battery_threshold_pct,
            fmt_kbps_label(dto.pacing.low_battery_upload_kbps),
            fmt_kbps_label(dto.pacing.low_battery_download_kbps)
        ),
    };
    println!("  Low Battery Rule:       {low_battery_desc}");
    print_schedule_rules(&dto.pacing);
    Ok(())
}

// ============================================================================
// 11. `openboxsync restore` (One-Way SHA-1-Verified Disaster-Recovery Restore)
// ============================================================================

#[derive(Args, Debug)]
pub struct RestoreCommandArgs {
    /// Box folder ID to restore from (`"0"` for All Files, or a specific Box backup folder ID)
    #[arg(long, conflicts_with = "root")]
    pub box_folder_id: Option<String>,

    /// Existing configured sync root ID, name, or local path whose Box folder should be restored
    #[arg(long, conflicts_with = "box_folder_id")]
    pub root: Option<String>,

    /// Target local directory where files will be restored (must be outside OpenBoxSync's state dir)
    #[arg(long = "to")]
    pub target_dir: PathBuf,

    /// Optional subfolder or single-file relative path inside the Box folder to restore or verify (e.g. `team/2026`)
    #[arg(long)]
    pub prefix: Option<String>,

    /// Preview folders, files, and total bytes to restore without writing anything to disk
    #[arg(long, conflicts_with = "verify_only")]
    pub dry_run: bool,

    /// Read-only SHA-1 integrity audit comparing Box against `--to` with zero disk writes or downloads
    #[arg(long, conflicts_with_all = ["dry_run", "overwrite"])]
    pub verify_only: bool,

    /// Atomically overwrite existing local files whose content differs from Box (default: keep existing differing files)
    #[arg(long)]
    pub overwrite: bool,

    /// Concurrent file download workers (1..=16)
    #[arg(long, default_value_t = DEFAULT_RESTORE_CONCURRENCY)]
    pub concurrency: usize,

    #[arg(long)]
    pub json: bool,
}

pub async fn run_restore_command(
    paths: &AppPaths,
    system_mode: bool,
    api_base_url: &str,
    upload_base_url: &str,
    max_download_kbps: Option<u64>,
    args: RestoreCommandArgs,
) -> Result<()> {
    let box_folder_id = match (args.box_folder_id, args.root) {
        (Some(id), None) => {
            let trimmed = id.trim().to_string();
            if trimmed.is_empty() {
                bail!("--box-folder-id cannot be empty");
            }
            trimmed
        }
        (None, Some(selector)) => {
            let root = resolve_root_by_id_or_path(paths, system_mode, &selector)?;
            root.box_folder_id
        }
        (None, None) => {
            bail!("provide either --box-folder-id <ID> or --root <ROOT_ID_OR_PATH>");
        }
        (Some(_), Some(_)) => unreachable!("clap conflicts_with enforces mutual exclusion"),
    };

    let norm_target = normalize_lexical_path(&args.target_dir);
    let norm_state = normalize_lexical_path(paths.root());
    if norm_target == norm_state
        || norm_target.starts_with(&norm_state)
        || norm_state.starts_with(&norm_target)
    {
        bail!(
            "refusing to restore into '{}' because it overlaps OpenBoxSync state directory '{}'",
            norm_target.display(),
            norm_state.display()
        );
    }

    let provider = resolve_auth_provider(paths).ok_or_else(|| {
        anyhow::anyhow!(
            "Box authentication is not configured in {}; run `openboxsync auth-test --login` (or `--provider ccg` / `--provider jwt`) first",
            paths.root().display()
        )
    })?;
    let (eff_api, eff_up) = resolve_configured_api_urls(paths, api_base_url, upload_base_url);
    let cfg = BoxApiConfig {
        api_base_url: eff_api,
        upload_base_url: eff_up,
        ..BoxApiConfig::default()
    };
    let mut client = BoxApiClient::new(provider, cfg)?;
    if let Some(dl_kbps) = max_download_kbps.filter(|&v| v > 0) {
        client = client.with_bandwidth_limiter(Arc::new(BandwidthLimiter::new(0, dl_kbps)));
    }

    let report = execute_verified_restore(
        &client,
        &RestoreOptions {
            box_folder_id,
            target_dir: norm_target,
            prefix: args.prefix,
            dry_run: args.dry_run,
            verify_only: args.verify_only,
            conflict_policy: if args.overwrite {
                RestoreConflictPolicy::Overwrite
            } else {
                RestoreConflictPolicy::SkipExisting
            },
            concurrency: args.concurrency,
            cancel: None,
        },
    )
    .await?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let mode_label = if report.verify_only {
            "VERIFY-ONLY AUDIT"
        } else if report.dry_run {
            "DRY-RUN PREVIEW"
        } else {
            "RESTORE COMPLETE"
        };
        println!("OpenBoxSync Verified Restore ({mode_label})");
        println!("  Box Folder ID:          {}", report.box_folder_id);
        if let Some(ref pfx) = report.prefix {
            println!("  Subpath Prefix:         {pfx}");
        }
        println!("  Target Directory:       {}", report.target_dir);
        println!("  Folders Discovered:     {}", report.folders_discovered);
        println!("  Files Discovered:       {}", report.files_discovered);
        if report.folders_skipped_vanished > 0 {
            println!(
                "  Vanished Folders (Skip):{}",
                report.folders_skipped_vanished
            );
        }
        if report.verify_only {
            println!(
                "  Verified Match (SHA-1): {}",
                report.files_skipped_verified
            );
            println!(
                "  Missing Locally:        {} ({})",
                report.files_missing,
                format_human_bytes(report.bytes_planned)
            );
            println!("  Mismatched Locally:     {}", report.files_mismatched);
            for path in report.missing_paths.iter().take(10) {
                println!("    [missing]    {path}");
            }
            for path in report.mismatched_paths.iter().take(10) {
                println!("    [mismatched] {path}");
            }
        } else {
            if report.dry_run {
                println!(
                    "  Planned Downloads:      {} ({})",
                    report.files_to_download,
                    format_human_bytes(report.bytes_planned)
                );
            } else {
                println!("  Folders Created:        {}", report.folders_created);
                println!(
                    "  Files Restored (SHA-1): {} ({})",
                    report.files_downloaded,
                    format_human_bytes(report.bytes_downloaded)
                );
            }
            println!(
                "  Already Verified (Skip):{}",
                report.files_skipped_verified
            );
            println!(
                "  Existing Differ (Skip): {}",
                report.files_skipped_different
            );
        }
        if report.files_skipped_unsafe_path > 0 {
            println!(
                "  Unsafe Paths Skipped:   {}",
                report.files_skipped_unsafe_path
            );
        }
        if report.split_backups_restored > 0 {
            println!(
                "  Split Backups Restored: {}",
                report.split_backups_restored
            );
        }
        if report.split_backups_skipped_incomplete > 0 {
            println!(
                "  Incomplete Splits Skip: {}",
                report.split_backups_skipped_incomplete
            );
        }
        if !report.warnings.is_empty() {
            println!("  Warnings ({}):", report.warnings.len());
            for warn in report.warnings.iter().take(10) {
                println!("    - {warn}");
            }
        }
        println!("  Failed Files:           {}", report.files_failed);
        for fail in report.failures.iter().take(10) {
            println!(
                "    - {} (box_id={}): {}",
                fail.rel_path, fail.box_id, fail.error
            );
        }
    }

    if report.verify_only && (report.files_missing > 0 || report.files_mismatched > 0) {
        bail!(
            "verify-only audit found {} missing and {} mismatched file(s)",
            report.files_missing,
            report.files_mismatched
        );
    }
    if report.files_failed > 0 {
        bail!(
            "restore finished with {} failed file(s); re-run the same command to resume safely",
            report.files_failed
        );
    }
    Ok(())
}

#[cfg(test)]
mod public_status_label_tests {
    use super::*;
    use openboxsync_core::ipc::DaemonPhase;

    #[test]
    fn test_format_public_root_scan_status_distinguishes_active_partial_and_queued_roots() {
        let completed = SystemBackupRootSummary {
            name: "etc".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            enabled: true,
            tracked_items: 2462,
            last_full_scan_at: Some("2026-12-17T02:31:19Z".to_string()),
            scan_priority: openboxsync_core::db::RootScanPriority::High,
        };
        let active = SystemBackupRootSummary {
            name: "data0".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            enabled: true,
            tracked_items: 269_443,
            last_full_scan_at: None,
            scan_priority: openboxsync_core::db::RootScanPriority::Normal,
        };
        let queued_unstarted = SystemBackupRootSummary {
            name: "data1".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            enabled: true,
            tracked_items: 0,
            last_full_scan_at: None,
            scan_priority: openboxsync_core::db::RootScanPriority::Low,
        };
        let yielded_partial = SystemBackupRootSummary {
            name: "archive".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            enabled: true,
            tracked_items: 500,
            last_full_scan_at: None,
            scan_priority: openboxsync_core::db::RootScanPriority::Normal,
        };
        let paused_cb = SystemBackupRootSummary {
            name: "home".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            enabled: true,
            tracked_items: 1200,
            last_full_scan_at: None,
            scan_priority: openboxsync_core::db::RootScanPriority::High,
        };
        let pub_status = SystemBackupPublicStatus {
            version: Some("0.6.6".to_string()),
            pid: 1,
            uptime_secs: 60,
            phase: DaemonPhase::Syncing,
            paused: false,
            roots: vec![
                completed.clone(),
                active.clone(),
                queued_unstarted.clone(),
                yielded_partial.clone(),
                paused_cb.clone(),
            ],
            fast_in_flight: 8,
            heavy_in_flight: 0,
            pending_conflicts: 0,
            rejected_uploads_count: 0,
            warnings_count: 0,
            active_root: Some("data0".to_string()),
            active_stage: Some("uploading_files".to_string()),
            progress_done: Some(10),
            progress_total: Some(100),
            active_unit_completed: Some(3),
            active_unit_total: Some(6),
            active_unit_name: Some("git_repo".to_string()),
            active_unit_uploads: Some(720_600),
            rejected_uploads_by_reason: None,
            warning_categories: None,
            open_alert_incidents_by_kind: None,
            queued_operations_count: 1,
            api_requests_total: None,
            api_rate_limited_total: None,
            api_retries_total: None,
            upload_bytes_total: None,
            upload_bytes_per_sec: None,
            pause_reason: None,
            alert_email_verified: Some(true),
            open_alert_incidents: 0,
            unsnoozed_alert_incidents: Some(0),
            circuit_breaker_root: Some("home".to_string()),
            circuit_breaker_deletes: Some(60),
            circuit_breaker_limit: Some(50),
            circuit_breaker_paused_roots: vec!["home".to_string()],
            max_upload_size_bytes: None,
            last_sync_at: None,
            updated_at: "2026-12-17T17:20:00Z".to_string(),
        };

        assert_eq!(
            format_public_root_scan_status(&pub_status, &completed),
            "2026-12-17T02:31:19Z"
        );
        assert_eq!(
            format_public_root_scan_status(&pub_status, &active),
            "in progress"
        );
        assert_eq!(
            format_public_root_scan_status(&pub_status, &queued_unstarted),
            "queued (not started)"
        );
        assert_eq!(
            format_public_root_scan_status(&pub_status, &yielded_partial),
            "partial (queued)"
        );
        assert_eq!(
            format_public_root_scan_status(&pub_status, &paused_cb),
            "paused (safety guard)"
        );
        assert_eq!(
            format_public_active_unit_progress(&pub_status),
            " [3/6 folders · 720.6k in git_repo]"
        );

        // Verify `offline_root_summary` populates configured scan priority, backup delete policy,
        // and active large-folder checkpoint progress.
        let tmp = tempfile::tempdir().unwrap();
        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
        let root = store
            .insert_sync_root(&openboxsync_core::db::NewSyncRoot {
                box_folder_id: "b-1".to_string(),
                name: "data1".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: tmp.path().join("data1").display().to_string(),
                local_override_path: None,
                root_marker_uuid: "u-1".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        store
            .set_root_scan_priority(root.id, openboxsync_core::db::RootScanPriority::Low)
            .unwrap();
        store
            .set_root_backup_delete_policy(
                root.id,
                openboxsync_core::db::BackupDeletePolicy::MirrorUnlimited,
            )
            .unwrap();
        store
            .set_meta(
                &openboxsync_core::reconciler::backup_checkpoint_meta_key(root.id),
                r#"{"completed_units":["a"],"started_at":"2026-12-20T00:00:00Z","total_units":9,"active_unit":"CalciumSignaling","active_unit_uploads":1080000}"#,
            )
            .unwrap();
        let summary = offline_root_summary(&store, &root);
        assert_eq!(
            summary.scan_priority,
            openboxsync_core::db::RootScanPriority::Low
        );
        assert_eq!(summary.backup_delete_policy.as_deref(), Some("unlimited"));
        assert_eq!(summary.oversized_file_policy.as_deref(), Some("skip"));
        assert_eq!(summary.incompatible_name_policy.as_deref(), Some("skip"));
        let bp = summary.backup_progress.expect("expected backup_progress");
        assert_eq!(bp.completed_units, 1);
        assert_eq!(bp.total_units, Some(9));
        assert_eq!(bp.active_unit.as_deref(), Some("CalciumSignaling"));
        assert_eq!(bp.active_unit_uploads, 1_080_000);
    }

    #[tokio::test]
    async fn test_roots_set_delete_policy_all_and_unlimited_updates_backup_roots_only() {
        use openboxsync_core::db::{BackupDeletePolicy, NewSyncRoot};
        use openboxsync_core::ipc::{
            load_circuit_breaker_reports, save_circuit_breaker_report, CircuitBreakerFolderSummary,
            CircuitBreakerReport,
        };

        let tmp = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("state"));
        let store = StateStore::open_in_app_paths_for_mode(&paths, false).unwrap();

        let b1 = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "box-b1".to_string(),
                name: "home".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: tmp.path().join("home").display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-b1".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        let b2 = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "box-b2".to_string(),
                name: "data0".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: tmp.path().join("data0").display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-b2".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        let tw = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "box-tw".to_string(),
                name: "Box".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: tmp.path().join("Box").display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-tw".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        // Seed an active circuit breaker on `home` (#1).
        save_circuit_breaker_report(
            &store,
            &CircuitBreakerReport {
                sync_root_id: b1.id,
                root_name: "home".to_string(),
                local_root_path: b1.local_path.clone(),
                detected_file_deletes: 2172,
                already_deleted_before_trip: 1629,
                total_bytes: 3_500_000,
                limit: 2000,
                tripped_at: "2026-12-17T20:12:10Z".to_string(),
                topmost_missing_prefixes: vec!["alice/.claude".to_string()],
                folder_summaries: vec![CircuitBreakerFolderSummary {
                    folder_path: "alice/.claude".to_string(),
                    file_count: 2172,
                    total_bytes: 3_500_000,
                }],
                sample_paths: vec!["alice/.claude/plugins/.trash/x".to_string()],
            },
        )
        .unwrap();
        drop(store);

        // `roots set-delete-policy all unlimited` updates every BackupUploadOnly root, leaves
        // ActiveTwoWay untouched, and auto-clears the paused circuit breaker!
        run_roots_command(
            &paths,
            false,
            "https://api.box.com/2.0",
            "https://upload.box.com/api/2.0",
            RootsCommandArgs {
                action: RootsSubcommand::SetDeletePolicy(RootsSetDeletePolicyArgs {
                    root: "all".to_string(),
                    policy: "unlimited".to_string(),
                    json: true,
                }),
            },
        )
        .await
        .unwrap();

        let store = StateStore::open_in_app_paths_for_mode(&paths, false).unwrap();
        assert_eq!(
            store.get_root_backup_delete_policy(b1.id).unwrap(),
            BackupDeletePolicy::MirrorUnlimited
        );
        assert_eq!(
            store.get_root_backup_delete_policy(b2.id).unwrap(),
            BackupDeletePolicy::MirrorUnlimited
        );
        assert_eq!(
            store.get_root_backup_delete_policy(tw.id).unwrap(),
            BackupDeletePolicy::MirrorWithGuard
        );
        assert!(load_circuit_breaker_reports(&store).is_empty());
        drop(store);

        // Restoring `all smart` flips every backup root back cleanly.
        run_roots_command(
            &paths,
            false,
            "https://api.box.com/2.0",
            "https://upload.box.com/api/2.0",
            RootsCommandArgs {
                action: RootsSubcommand::SetDeletePolicy(RootsSetDeletePolicyArgs {
                    root: "all".to_string(),
                    policy: "smart".to_string(),
                    json: false,
                }),
            },
        )
        .await
        .unwrap();

        let store = StateStore::open_in_app_paths_for_mode(&paths, false).unwrap();
        assert_eq!(
            store.get_root_backup_delete_policy(b1.id).unwrap(),
            BackupDeletePolicy::smart_default()
        );
        assert_eq!(
            store.get_root_backup_delete_policy(b2.id).unwrap(),
            BackupDeletePolicy::smart_default()
        );
    }
}
