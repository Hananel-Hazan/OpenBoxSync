//! CLI subcommand `openboxsync disks [--refresh] [--json]` and `openboxsync disks ack <DISK_ID>`
//! for inspecting local disk health and acknowledging warnings ("until changed" or timed snooze).

use anyhow::{bail, Result};
use chrono::Utc;
use clap::{Args, Subcommand};
use openboxsync_core::alerts::{
    is_snooze_until_changed_token, parse_snooze_duration_secs, AlertIncidentKind,
    ALERT_SNOOZE_UNTIL_CHANGED,
};
use openboxsync_core::db::StateStore;
use openboxsync_core::disk_health::{
    explain_disk_health, format_bad_sectors_count, format_bad_sectors_delta, format_power_on_hours,
    format_temperature_c, DiskHealthSnapshotDto, DiskHealthState,
};
use openboxsync_core::ipc::{is_socket_alive, IpcClient, IpcPayload, IpcRequest, IpcResponse};
use openboxsync_core::paths::AppPaths;
use openboxsync_core::service::SystemBackupPublicStatus;
use openboxsync_core::UNOFFICIAL_NOTICE;
use std::time::Duration;

const DISKS_IPC_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Args, Debug)]
pub struct DisksCommandArgs {
    #[command(subcommand)]
    pub action: Option<DisksSubcommand>,

    /// Probe local disks immediately instead of reading the cached latest check
    #[arg(long)]
    pub refresh: bool,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[derive(Subcommand, Debug)]
pub enum DisksSubcommand {
    /// Show health status of every local disk holding synced folders, cache, or records
    Status(DisksStatusArgs),
    /// Acknowledge a disk health warning until its readings worsen (or snooze with `--for 24h`)
    Ack(DisksAckArgs),
}

#[derive(Args, Debug)]
pub struct DisksStatusArgs {
    /// Probe local disks immediately instead of reading the cached latest check
    #[arg(long)]
    pub refresh: bool,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct DisksAckArgs {
    /// Disk ID from `openboxsync disks` (e.g. `disk-0123456789abcdef` or `disk_health:disk-...`)
    pub disk_id: String,

    /// Optional timed snooze duration (e.g. `24h`, `7d`); omit or pass `until-changed` to acknowledge until readings worsen
    #[arg(long = "for")]
    pub duration: Option<String>,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

fn normalize_disk_incident_key(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("disk_health:") {
        trimmed.to_string()
    } else {
        AlertIncidentKind::DiskHealth.disk_key(trimmed)
    }
}

pub async fn run_disks_command(
    paths: &AppPaths,
    system_mode: bool,
    args: DisksCommandArgs,
) -> Result<()> {
    match args.action {
        Some(DisksSubcommand::Ack(ack)) => run_disks_ack(paths, system_mode, ack).await,
        Some(DisksSubcommand::Status(st)) => {
            run_disks_status(paths, system_mode, st.refresh, st.json).await
        }
        None => run_disks_status(paths, system_mode, args.refresh, args.json).await,
    }
}

async fn run_disks_status(
    paths: &AppPaths,
    system_mode: bool,
    refresh: bool,
    as_json: bool,
) -> Result<()> {
    let sock = paths.socket_path();
    let snap = if is_socket_alive(&sock).await {
        match IpcClient::send_with_timeout(
            &sock,
            &IpcRequest::GetDiskHealth { refresh },
            DISKS_IPC_TIMEOUT,
        )
        .await?
        {
            IpcResponse::Ok(IpcPayload::DiskHealth(dto)) => dto,
            IpcResponse::Error { code, message } => {
                bail!("failed to read disk health [{code}]: {message}");
            }
            other => bail!("unexpected IPC response: {other:?}"),
        }
    } else if system_mode && !refresh {
        // Non-root read-only fallback via sanitized `public-status.json`.
        if let Some(pub_st) = SystemBackupPublicStatus::load_from_path(&paths.public_status_path())
        {
            if let Some(dh) = pub_st.disk_health {
                DiskHealthSnapshotDto {
                    disks: dh.disks,
                    failing_count: dh.failing_count,
                    watch_count: dh.watch_count,
                    unavailable_count: dh.unavailable_count,
                    healthy_count: dh.healthy_count,
                    unacknowledged_trouble_count: dh.unacknowledged_trouble_count,
                    last_checked_at: dh.last_checked_at,
                }
            } else {
                DiskHealthSnapshotDto::default()
            }
        } else {
            run_offline_disk_probe(paths, system_mode, refresh).await?
        }
    } else {
        run_offline_disk_probe(paths, system_mode, refresh).await?
    };

    if as_json {
        println!("{}", serde_json::to_string_pretty(&snap)?);
    } else {
        print_disks_snapshot(&snap, system_mode);
    }
    Ok(())
}

async fn run_offline_disk_probe(
    paths: &AppPaths,
    system_mode: bool,
    refresh: bool,
) -> Result<DiskHealthSnapshotDto> {
    paths.ensure_dirs_for_mode(system_mode)?;
    let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
    if !refresh {
        let cached = store.build_disk_health_snapshot(Utc::now())?;
        if !cached.disks.is_empty() {
            return Ok(cached);
        }
    }
    let cache_dir = store
        .load_hydration_settings(paths)
        .map(|s| s.cache_dir)
        .unwrap_or_else(|_| paths.default_hydration_cache_dir());
    let mut mon = openboxsync_daemon::disk_health::DiskHealthMonitorState::default();
    let (inputs, present_mounts, configured_roles) =
        openboxsync_daemon::disk_health::probe_monitored_local_disks(
            paths, &store, &cache_dir, &mut mon,
        )
        .await;
    let (snap, _, _) = openboxsync_daemon::disk_health::reconcile_disk_health_pass(
        &store,
        &inputs,
        &present_mounts,
        &configured_roles,
        Utc::now(),
        &mut mon,
    );
    Ok(snap)
}

async fn run_disks_ack(paths: &AppPaths, system_mode: bool, args: DisksAckArgs) -> Result<()> {
    let key = normalize_disk_incident_key(&args.disk_id);
    let (until_changed, snooze_secs) = match args.duration.as_deref() {
        None => (true, None),
        Some(raw) if is_snooze_until_changed_token(raw) => (true, None),
        Some(raw) => {
            let secs = parse_snooze_duration_secs(raw).map_err(|e| anyhow::anyhow!("{e}"))?;
            (false, Some(secs))
        }
    };

    let sock = paths.socket_path();
    if is_socket_alive(&sock).await {
        match IpcClient::send_with_timeout(
            &sock,
            &IpcRequest::AckAlertIncident {
                incident_key: key.clone(),
                snooze_secs,
                until_changed,
            },
            DISKS_IPC_TIMEOUT,
        )
        .await?
        {
            IpcResponse::Ok(IpcPayload::AlertIncidentUpdated { incident, message }) => {
                if args.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "incident": incident,
                            "message": message,
                        }))?
                    );
                } else {
                    println!("{message}");
                }
                return Ok(());
            }
            IpcResponse::Error { code, message } => {
                bail!("failed to acknowledge disk warning [{code}]: {message}");
            }
            other => bail!("unexpected IPC response: {other:?}"),
        }
    }

    paths.ensure_dirs_for_mode(system_mode)?;
    let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
    let now = Utc::now();
    let inc = if until_changed {
        store.acknowledge_alert_incident_until_changed(&key, now)?
    } else {
        store.snooze_alert_incident(&key, snooze_secs.unwrap_or(86_400), now)?
    };
    let msg = if inc.snoozed_until.as_deref() == Some(ALERT_SNOOZE_UNTIL_CHANGED) {
        format!(
            "Acknowledged disk health warning '{}' until its readings worsen or the disk is replaced.",
            inc.incident_key
        )
    } else {
        format!(
            "Snoozed disk health warning '{}' until {}.",
            inc.incident_key,
            inc.snoozed_until.as_deref().unwrap_or("later")
        )
    };
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "incident": openboxsync_core::alerts::AlertIncidentDto::from_incident(inc, now),
                "message": msg,
            }))?
        );
    } else {
        println!("{msg}");
    }
    Ok(())
}

pub fn print_disks_snapshot(snap: &DiskHealthSnapshotDto, system_mode: bool) {
    println!("OpenBoxSync Local Disk Health ({UNOFFICIAL_NOTICE})");
    if let Some(ref ts) = snap.last_checked_at {
        println!("  Last Checked: {ts}");
    }
    if snap.disks.is_empty() {
        println!("  No local disks recorded yet. Run `openboxsync disks --refresh` to probe now.");
        return;
    }

    println!(
        "  Summary: {} disk(s) monitored — {} healthy, {} watch, {} failing, {} cannot be checked",
        snap.disks.len(),
        snap.healthy_count,
        snap.watch_count,
        snap.failing_count,
        snap.unavailable_count
    );
    println!();

    let mut rows: Vec<[String; 8]> = Vec::with_capacity(snap.disks.len() + 1);
    rows.push([
        "Disk".to_string(),
        "ID".to_string(),
        "Used For".to_string(),
        "State".to_string(),
        "Bad Sectors".to_string(),
        "Change".to_string(),
        "Temp".to_string(),
        "Age".to_string(),
    ]);
    for d in &snap.disks {
        let state_txt = if d.acknowledged && d.state.is_trouble() {
            format!("{} [ack]", d.state_label)
        } else if d.snoozed && d.state.is_trouble() {
            format!("{} [snoozed]", d.state_label)
        } else {
            d.state_label.clone()
        };
        let roles = if d.roles.is_empty() {
            "-".to_string()
        } else {
            d.roles.join(", ")
        };
        rows.push([
            d.display_name.clone(),
            d.disk_id.clone(),
            roles,
            state_txt,
            format_bad_sectors_count(d.bad_sectors),
            format_bad_sectors_delta(d.bad_sectors_delta),
            format_temperature_c(d.temperature_c),
            format_power_on_hours(d.power_on_hours),
        ]);
    }

    let mut widths = [0usize; 8];
    for r in &rows {
        for (i, cell) in r.iter().enumerate() {
            widths[i] = widths[i].max(cell.chars().count());
        }
    }
    for (row_idx, r) in rows.iter().enumerate() {
        for (col_idx, cell) in r.iter().enumerate() {
            if col_idx > 0 {
                print!(" | ");
            }
            let pad = widths[col_idx].saturating_sub(cell.chars().count());
            if col_idx <= 3 {
                print!("{cell}{}", " ".repeat(pad));
            } else {
                print!("{}{cell}", " ".repeat(pad));
            }
        }
        println!();
        if row_idx == 0 {
            let sep_len: usize = widths.iter().sum::<usize>() + (widths.len() - 1) * 3;
            println!("{}", "-".repeat(sep_len));
        }
    }

    let ack_prefix = if system_mode {
        "sudo openboxsync --system disks ack"
    } else {
        "openboxsync disks ack"
    };
    let mut printed_notes = false;
    for d in &snap.disks {
        if d.state != DiskHealthState::Healthy {
            if !printed_notes {
                println!();
                printed_notes = true;
            }
            let guidance =
                explain_disk_health(&d.display_name, &d.roles, d.state, &d.reasons, d.is_ssd);
            println!("  * {} [{}]: {}", d.display_name, d.state_label, d.summary);
            println!("    Why: {}", guidance.why_you_see_this);
            if !guidance.next_steps.is_empty() {
                println!("    Next: {}", guidance.next_steps.join(" "));
            }
            if d.state.is_trouble() {
                if d.acknowledged {
                    println!("    Alerts: Acknowledged (included in weekly report; emails again only if the drive gets worse).");
                } else {
                    println!(
                        "    Alerts: Emails once when a problem starts or worsens, and appears in your weekly status report."
                    );
                    println!("    Mark seen / quiet notice: `{ack_prefix} {}`", d.disk_id);
                }
            }
        }
    }
}
