//! Status, monitoring (`status --check`), and `health-check` CLI subcommands.

use anyhow::{bail, Context, Result};
use clap::Args;
use openboxsync_core::alerts::run_watchdog_email_check;
use openboxsync_core::db::{StateStore, TransferDirection};
use openboxsync_core::ipc::{DaemonStatus, IpcClient, IpcPayload, IpcRequest, IpcResponse};
use openboxsync_core::paths::{AppPaths, RealUserHome};
use openboxsync_core::platform::is_process_pid_alive;
use openboxsync_core::service::{
    evaluate_daemon_health_check, evaluate_public_status_health_check, run_alert_hook_command,
    HealthCheckVerdict, SystemBackupPublicStatus, SystemBackupRootSummary,
    HEALTH_EXIT_DAEMON_UNREACHABLE,
};
use openboxsync_core::startup::{StartupEnvironment, StartupMode, StartupValidator};
use openboxsync_core::transfers::format_human_bytes;
use openboxsync_core::UNOFFICIAL_NOTICE;
use std::path::Path;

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

    /// Emit privacy-safe Prometheus / OpenMetrics text exposition to stdout (zero paths or serials)
    #[arg(long, conflicts_with_all = ["check", "json"])]
    pub metrics: bool,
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
    if let Some(pacing) = pub_status.upload_pacing_interval_ms.and_then(|ms| {
        openboxsync_core::box_api::format_box_upload_pacing_summary(
            ms,
            pub_status.upload_pacing_multi_host.unwrap_or(false),
        )
    }) {
        println!("  Upload Pacing:    {pacing}");
        if let Some(note) = openboxsync_core::box_api::format_box_small_file_cap_note(
            pub_status.upload_pacing_interval_ms.unwrap_or(0),
            pub_status.upload_pacing_multi_host.unwrap_or(false),
            pub_status.upload_bytes_per_sec,
            pub_status.heavy_in_flight,
        ) {
            println!("  Pacing Note:      {note}");
        }
    }
    if let Some(max_bytes) = pub_status.max_upload_size_bytes.filter(|&b| b > 0) {
        println!(
            "  Box Upload Cap:   {}",
            openboxsync_core::transfers::format_human_bytes(max_bytes)
        );
    }
    if let Some(uploaded) = pub_status.upload_bytes_total.filter(|&b| b > 0) {
        let rate_suffix = match pub_status.upload_bytes_per_sec.filter(|&bps| bps > 0) {
            Some(bps) => {
                let bytes_rate = openboxsync_core::transfers::format_human_bytes(bps);
                if let Some(ms) = pub_status
                    .upload_pacing_interval_ms
                    .filter(|&ms| ms > 0 && pub_status.heavy_in_flight == 0)
                {
                    let fps = 1000.0 / (ms as f64);
                    format!(" ({bytes_rate}/s) [~{fps:.1} files/s]")
                } else {
                    format!(" ({bytes_rate}/s)")
                }
            }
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
    if let Some(ref dh) = pub_status.disk_health {
        if dh.monitored_count > 0 {
            let unacked = if dh.unacknowledged_trouble_count > 0 {
                format!(", {} unacknowledged", dh.unacknowledged_trouble_count)
            } else {
                String::new()
            };
            println!(
                "  Disks:            {} monitored (healthy={}, watch={}, failing={}, cannot_check={}{unacked})",
                dh.monitored_count,
                dh.healthy_count,
                dh.watch_count,
                dh.failing_count,
                dh.unavailable_count
            );
            for d in &dh.disks {
                if d.state != openboxsync_core::disk_health::DiskHealthState::Healthy {
                    let ack_tag = if d.acknowledged {
                        " [acknowledged]"
                    } else if d.snoozed {
                        " [snoozed]"
                    } else {
                        ""
                    };
                    println!(
                        "    - [{}] {}{ack_tag}: {}",
                        d.state_label, d.display_name, d.summary
                    );
                }
            }
        }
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

pub(super) fn format_public_active_unit_progress(pub_status: &SystemBackupPublicStatus) -> String {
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

pub(super) fn format_public_root_scan_status<'a>(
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
    F: FnOnce(&DaemonStatus),
{
    let sock = paths.socket_path();
    if args.metrics {
        return super::metrics::print_prometheus_metrics_to_stdout(
            paths,
            system_mode,
            allow_default_system_fallback,
        )
        .await;
    }
    if !args.check {
        return run_status_display(
            paths,
            &sock,
            system_mode,
            allow_default_system_fallback,
            args.json,
            print_human_status,
        )
        .await;
    }

    run_status_health_check_mode(paths, &sock, system_mode, args).await
}

async fn run_status_display<F>(
    paths: &AppPaths,
    sock: &Path,
    system_mode: bool,
    allow_default_system_fallback: bool,
    as_json: bool,
    print_human_status: F,
) -> Result<()>
where
    F: FnOnce(&DaemonStatus),
{
    match IpcClient::send(sock, &IpcRequest::Status).await {
        Ok(resp) => {
            if as_json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
                if matches!(resp, IpcResponse::Error { .. }) {
                    bail!("daemon returned an error");
                }
                return Ok(());
            }
            match resp {
                IpcResponse::Ok(IpcPayload::Status(status)) => {
                    print_human_status(&status);
                    Ok(())
                }
                IpcResponse::Error { code, message } => {
                    bail!("daemon error [{code}]: {message}")
                }
                other => {
                    println!("{}", serde_json::to_string_pretty(&other)?);
                    Ok(())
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
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&pub_status)?);
                } else {
                    print_public_system_status(&pub_status, None);
                }
                return Ok(());
            }

            // 2. Headless server convenience: when a non-root user runs bare `openboxsync status`
            //    with no custom `--home`, no portable `.home`, and no personal `state.sqlite`
            //    configured, display the active `--system` backup service status if running.
            if !system_mode && allow_default_system_fallback && !as_json {
                let default_sys_pub = openboxsync_core::platform::default_system_state_root_path()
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

            Err(ipc_err).with_context(|| {
                format!("failed to contact OpenBoxSync daemon at {}", sock.display())
            })
        }
    }
}

async fn run_status_health_check_mode(
    paths: &AppPaths,
    sock: &Path,
    system_mode: bool,
    args: StatusCommandArgs,
) -> Result<()> {
    // `--check` health evaluation mode with deterministic exit codes (0, 2, 3, 4, 5).
    let mut public_status_opt: Option<SystemBackupPublicStatus> = None;
    let (verdict, status_opt) = match IpcClient::send(sock, &IpcRequest::Status).await {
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

pub fn print_status(status: &DaemonStatus) {
    println!("OpenBoxSync Daemon Status ({UNOFFICIAL_NOTICE})");
    if let Some(ref ver) = status.version {
        println!("  Version:          v{ver}");
    }
    println!("  PID:              {}", status.pid);
    println!("  Uptime:           {}s", status.uptime_secs);
    println!("  State Root:       {}", status.state_root);
    println!(
        "  Phase:            {} (paused={})",
        status.phase.label(),
        status.paused
    );
    if let Some(ref ts) = status.transfer_settings {
        if let Some(ref reason) = ts.pacing_active_reason {
            let mode_lbl = if ts.pacing_auto_paused {
                "Auto-paused"
            } else {
                "Active"
            };
            let up_txt = if ts.effective_upload_kbps == 0 {
                "unlimited".to_string()
            } else {
                format!("{} KiB/s", ts.effective_upload_kbps)
            };
            let down_txt = if ts.effective_download_kbps == 0 {
                "unlimited".to_string()
            } else {
                format!("{} KiB/s", ts.effective_download_kbps)
            };
            println!(
                "  Bandwidth Pacing: {mode_lbl} ({reason}; effective up={up_txt}, down={down_txt})"
            );
        }
    }
    println!("  Auth Configured:  {}", status.auth_configured);
    println!("  Auth Health:      {:?}", status.auth_health);
    if let Some(ref alert) = status.alert_email {
        let state_txt = if alert.enabled && alert.verified {
            format!(
                "Verified ({} recipient(s), transport={}, open_incidents={})",
                alert.recipient_count,
                alert.transport_kind.as_deref().unwrap_or("?"),
                alert.open_incidents_count
            )
        } else if alert.configured {
            format!(
                "Pending verification / disabled (open_incidents={})",
                alert.open_incidents_count
            )
        } else {
            format!(
                "Not configured (open_incidents={})",
                alert.open_incidents_count
            )
        };
        println!("  Alert Email:      {state_txt}");
    }
    println!("  Autostart:        {}", status.autostart_enabled);
    println!("  Desktop Shortcut: {}", status.desktop_shortcut_enabled);
    println!("  File Mgr Badges:  {}", status.badges_enabled);
    println!("  inotify Watches:  {}", status.watched_roots_count);
    println!(
        "  Queue:            fast(in_flight={}, done={}, fail={}), heavy(in_flight={}, done={}, fail={})",
        status.queue.fast_in_flight,
        status.queue.fast_completed,
        status.queue.fast_failed,
        status.queue.heavy_in_flight,
        status.queue.heavy_completed,
        status.queue.heavy_failed
    );
    if let Some(ref tel) = status.api_telemetry {
        if tel.requests_total > 0 || tel.rate_limited_total > 0 || tel.retries_total > 0 {
            println!(
                "  Box API Calls:    requests={}, 429s={}, retries={}",
                tel.requests_total, tel.rate_limited_total, tel.retries_total
            );
        }
        if let Some(pacing) = openboxsync_core::box_api::format_box_upload_pacing_summary(
            tel.upload_pacing_interval_ms,
            tel.upload_pacing_multi_host,
        ) {
            println!("  Upload Pacing:    {pacing}");
            if status.queue.fast_in_flight > 0 {
                if let Some(note) = openboxsync_core::box_api::format_box_small_file_cap_note(
                    tel.upload_pacing_interval_ms,
                    tel.upload_pacing_multi_host,
                    None,
                    status.queue.heavy_in_flight,
                ) {
                    println!("  Pacing Note:      {note}");
                }
            }
        }
    }
    if let Some(max_bytes) = status.max_upload_size_bytes.filter(|&b| b > 0) {
        println!("  Box Upload Cap:   {}", format_human_bytes(max_bytes));
    }
    if let Some(ref op) = status.active_operation {
        let detail = op
            .detail
            .as_deref()
            .filter(|d| !d.is_empty())
            .map(|d| format!(" — {d}"))
            .unwrap_or_default();
        println!("  Active Operation: {}{detail}", op.label);
    }
    if status.queued_operations_total > 0 {
        println!(
            "  Queued Operations:{} pending",
            status.queued_operations_total
        );
        for q in status.queued_operations.iter().take(5) {
            println!("    - [{}] {}", q.status, q.label);
        }
    }
    println!("  Pending Conflicts:{}", status.pending_conflicts);
    if status.rejected_uploads_count > 0 {
        println!("  Skipped Uploads:  {}", status.rejected_uploads_count);
    }
    if let Some(ref dh) = status.disk_health {
        if dh.monitored_count > 0 {
            let unacked = if dh.unacknowledged_trouble_count > 0 {
                format!(", {} unacknowledged", dh.unacknowledged_trouble_count)
            } else {
                String::new()
            };
            println!(
                "  Disks:            {} monitored (healthy={}, watch={}, failing={}, cannot_check={}{unacked})",
                dh.monitored_count,
                dh.healthy_count,
                dh.watch_count,
                dh.failing_count,
                dh.unavailable_count
            );
            for d in &dh.disks {
                if d.state != openboxsync_core::disk_health::DiskHealthState::Healthy {
                    let ack_tag = if d.acknowledged {
                        " [acknowledged]"
                    } else if d.snoozed {
                        " [snoozed]"
                    } else {
                        ""
                    };
                    println!(
                        "    - [{}] {}{ack_tag}: {}",
                        d.state_label, d.display_name, d.summary
                    );
                }
            }
        }
    }
    if let Some(ref last) = status.last_sync_at {
        println!("  Last Sync:        {last}");
    }
    if let Some(ref err) = status.last_error {
        println!(
            "  Last Error:       {}",
            openboxsync_core::alerts::sanitize_single_line_display(err)
        );
    }
    let active_cbs: Vec<&openboxsync_core::ipc::CircuitBreakerReport> =
        if !status.circuit_breakers.is_empty() {
            status.circuit_breakers.iter().collect()
        } else {
            status.circuit_breaker.iter().collect()
        };
    if !active_cbs.is_empty() {
        let scope_note = if !status.paused {
            " [other folders still syncing]"
        } else {
            ""
        };
        for cb in active_cbs {
            println!(
                "  Circuit Breaker:  '{}' (id={}) paused ({} missing file(s), {}, limit={}){scope_note}",
                cb.root_name,
                cb.sync_root_id,
                cb.detected_file_deletes,
                format_human_bytes(cb.total_bytes),
                cb.limit
            );
            for grp in cb.folder_summaries.iter().take(10) {
                println!(
                    "    - {} ({} file(s), {})",
                    grp.folder_path,
                    grp.file_count,
                    format_human_bytes(grp.total_bytes)
                );
            }
        }
    }
    if !status.move_rejections.is_empty() {
        println!(
            "  Shared Move Notices: {} (Box kept shared item(s) at original location)",
            status.move_rejections.len()
        );
        for n in &status.move_rejections {
            println!(
                "    - '{}' -> '{}' ({})",
                openboxsync_core::alerts::sanitize_single_line_display(&n.from_rel_path),
                openboxsync_core::alerts::sanitize_single_line_display(&n.to_rel_path),
                openboxsync_core::alerts::sanitize_single_line_display(&n.box_message)
            );
        }
    }
    if !status.warnings.is_empty() {
        println!("  Warnings:");
        for warn in &status.warnings {
            println!(
                "    - {}",
                openboxsync_core::alerts::sanitize_single_line_display(warn)
            );
        }
    }
    if !status.recovery_issues.is_empty() {
        println!("  Recovery Issues:");
        for issue in &status.recovery_issues {
            println!("    - {issue:?}");
        }
    }
    if !status.active_transfers.is_empty() {
        println!("  Active Transfers:");
        for t in &status.active_transfers {
            let arrow = match t.direction {
                TransferDirection::Upload => "↑",
                TransferDirection::Download => "↓",
            };
            if t.total_parts > 0 {
                println!(
                    "    - {arrow} {} ({}/{} parts, {} / {})",
                    t.rel_path,
                    t.completed_parts,
                    t.total_parts,
                    format_human_bytes(t.completed_bytes),
                    format_human_bytes(t.total_bytes)
                );
            } else {
                println!(
                    "    - {arrow} {} ({} / {})",
                    t.rel_path,
                    format_human_bytes(t.completed_bytes),
                    format_human_bytes(t.total_bytes)
                );
            }
        }
    }
    if !status.recent_transfers.is_empty() {
        println!("  Recent Transfers:");
        for t in status.recent_transfers.iter().take(5) {
            let arrow = match t.direction {
                TransferDirection::Upload => "↑",
                TransferDirection::Download => "↓",
            };
            let size_txt = t
                .size_bytes
                .map(|sz| format!(" ({})", format_human_bytes(sz)))
                .unwrap_or_default();
            println!(
                "    - {arrow} {}{size_txt} [{}]",
                t.rel_path, t.completed_at
            );
        }
    }
    if !status.roots.is_empty() {
        println!("  Sync Roots:");
        for r in &status.roots {
            let delete_policy_part = r
                .backup_delete_policy
                .as_deref()
                .map(|p| format!(", delete_policy={p}"))
                .unwrap_or_default();
            let oversized_policy_part = r
                .oversized_file_policy
                .as_deref()
                .filter(|p| p.starts_with("split"))
                .map(|p| format!(", oversized={p}"))
                .unwrap_or_default();
            let name_policy_part = r
                .incompatible_name_policy
                .as_deref()
                .filter(|p| *p == "safe_map")
                .map(|p| format!(", name_policy={p}"))
                .unwrap_or_default();
            let progress_part = format_root_backup_progress_tag(r.backup_progress.as_ref());
            println!(
                "    - [{}] {} (id={}, mode={:?}, priority={}{delete_policy_part}{oversized_policy_part}{name_policy_part}, inotify={}, tracked={}, path={}){progress_part}",
                if r.enabled { "enabled" } else { "disabled" },
                r.name,
                r.id,
                r.sync_mode,
                r.scan_priority.as_str(),
                r.watched_by_inotify,
                r.tracked_items,
                r.effective_path
            );
        }
    }
}

fn format_root_backup_progress_tag(
    progress: Option<&openboxsync_core::reconciler::BackupCheckpointProgress>,
) -> String {
    let Some(p) = progress else {
        return String::new();
    };
    let unit_detail = match (
        p.active_unit.as_deref(),
        (p.active_unit_uploads > 0).then_some(p.active_unit_uploads),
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
    match (p.total_units, unit_detail) {
        (Some(t), Some(detail)) if t > 0 => {
            format!(" [{}/{t} folders · {detail}]", p.completed_units)
        }
        (Some(t), None) if t > 0 => format!(" [{}/{t} folders]", p.completed_units),
        (_, Some(detail)) => format!(" [{detail}]"),
        _ => String::new(),
    }
}

pub async fn run_health_check(paths: &AppPaths) -> Result<()> {
    let store = StateStore::open_in_app_paths(paths)?;
    let pragmas = store.pragma_status()?;
    let env = StartupEnvironment::from_host(paths.clone())?;
    if openboxsync_core::ipc::is_socket_alive(&paths.socket_path()).await {
        store.note_run_goes_on();
    }
    let report = StartupValidator::validate(&store, &env, None, None).await?;

    println!("OpenBoxSync Health Check ({UNOFFICIAL_NOTICE})");
    println!("State Root:       {}", paths.root().display());
    println!("DB Path:          {}", paths.db_path().display());
    println!(
        "SQLite Pragmas:   journal_mode={}, auto_vacuum={}, foreign_keys={}",
        pragmas.journal_mode, pragmas.auto_vacuum, pragmas.foreign_keys
    );
    println!(
        "DB Integrity:     {}{}",
        if report.db_integrity_ok {
            "ok"
        } else {
            "FAILED"
        },
        if report.deep_integrity_check_ran {
            " (full PRAGMA integrity_check after unclean previous stop)"
        } else {
            ""
        }
    );
    println!(
        "Previous Run:     {}",
        if report.previous_run_unclean {
            "unclean stop detected (integrity reassessed)"
        } else {
            "clean"
        }
    );
    println!("Startup Mode:     {:?}", report.mode);
    println!("Autostart:        {:?}", report.autostart);
    println!("Desktop Shortcut: {:?}", report.desktop_shortcut);
    println!("Healthy Roots:    {}", report.healthy_roots.len());
    println!(
        "Sweep:            removed {} stale .boxpart(s), pruned {} log row(s), reclaimed {} DB page(s)",
        report.sweep.boxparts_removed.len(),
        report.sweep.pruned_activity_rows,
        report.sweep.reclaimed_db_pages
    );

    if let StartupMode::PausedNeedsRecovery(issues) = &report.mode {
        println!("Recovery Issues:");
        for issue in issues {
            println!("  - {issue:?}");
        }
    }
    if !report.waiting_folders.is_empty() {
        println!("Folders that wait (the others are synced):");
        for issue in &report.waiting_folders {
            println!("  - {issue:?}");
        }
    }

    Ok(())
}
