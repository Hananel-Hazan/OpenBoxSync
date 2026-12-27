//! CLI subcommand `openboxsync report show|send|schedule [--json]`
//! supporting both live daemon IPC and offline SQLite / `alert_email.json` execution.

use anyhow::{bail, Result};
use chrono::{Local, Utc};
use clap::{Args, Subcommand};
use openboxsync_core::alerts::{
    build_alert_email_status_dto, build_backup_status_report, load_alert_email_config,
    local_hostname_label, parse_report_time_hm, parse_report_weekday, render_report_plain_text,
    send_backup_status_report_now, update_weekly_report_schedule_in_paths,
};
use openboxsync_core::db::StateStore;
use openboxsync_core::ipc::{is_socket_alive, IpcClient, IpcPayload, IpcRequest, IpcResponse};
use openboxsync_core::paths::AppPaths;
use std::time::Duration;

const REPORT_IPC_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Args, Debug)]
pub struct ReportCommandArgs {
    #[command(subcommand)]
    pub action: Option<ReportSubcommand>,
}

#[derive(Subcommand, Debug)]
pub enum ReportSubcommand {
    /// Print the current backup status report table in the terminal (default action)
    Show(ReportJsonArgs),
    /// Generate and immediately email an on-demand backup status report to verified recipients
    Send(ReportJsonArgs),
    /// View or configure the automatic weekly backup status report schedule (defaults to Mon 07:00 local time)
    Schedule(ReportScheduleArgs),
}

#[derive(Args, Debug, Default)]
pub struct ReportJsonArgs {
    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct ReportScheduleArgs {
    /// Enable automatic weekly backup status report emails
    #[arg(long, conflicts_with = "disable")]
    pub enable: bool,

    /// Disable automatic weekly backup status report emails
    #[arg(long, conflicts_with = "enable")]
    pub disable: bool,

    /// Local day of the week (`mon`, `tue`, `wed`, `thu`, `fri`, `sat`, `sun`; default `mon`)
    #[arg(long, visible_alias = "weekday")]
    pub day: Option<String>,

    /// Local machine time in 24-hour `HH:MM` format (default `07:00`)
    #[arg(long)]
    pub time: Option<String>,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

pub async fn run_report_command(
    paths: &AppPaths,
    system_mode: bool,
    headless_mode: bool,
    args: ReportCommandArgs,
) -> Result<()> {
    let sock = paths.socket_path();
    let daemon_live = is_socket_alive(&sock).await;
    let action = args
        .action
        .unwrap_or_else(|| ReportSubcommand::Show(ReportJsonArgs::default()));

    match action {
        ReportSubcommand::Show(opts) => {
            let report = if daemon_live {
                match IpcClient::send_with_timeout(
                    &sock,
                    &IpcRequest::GetBackupReport,
                    REPORT_IPC_TIMEOUT,
                )
                .await?
                {
                    IpcResponse::Ok(IpcPayload::BackupReport(rep)) => *rep,
                    IpcResponse::Error { code, message } => {
                        bail!("failed to build backup report [{code}]: {message}");
                    }
                    other => bail!("unexpected IPC response: {other:?}"),
                }
            } else {
                let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
                let schedule = load_alert_email_config(paths)
                    .ok()
                    .flatten()
                    .map(|c| c.weekly_report)
                    .unwrap_or_default();
                let host = local_hostname_label();
                let now_local = Local::now();
                build_backup_status_report(
                    &store,
                    &host,
                    &schedule,
                    false,
                    system_mode,
                    &now_local,
                )?
            };

            if opts.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", render_report_plain_text(&report, &Local));
            }
            Ok(())
        }
        ReportSubcommand::Send(opts) => {
            let (report, recipients, message) = if daemon_live {
                match IpcClient::send_with_timeout(
                    &sock,
                    &IpcRequest::SendBackupReport,
                    REPORT_IPC_TIMEOUT,
                )
                .await?
                {
                    IpcResponse::Ok(IpcPayload::BackupReportSent {
                        report,
                        recipients,
                        message,
                    }) => (*report, recipients, message),
                    IpcResponse::Error { code, message } => {
                        bail!("failed to send backup status report [{code}]: {message}");
                    }
                    other => bail!("unexpected IPC response: {other:?}"),
                }
            } else {
                let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
                let (report, recipients) =
                    send_backup_status_report_now(paths, &store, system_mode, None)
                        .await
                        .map_err(|e| anyhow::anyhow!("{}", e.friendly_message()))?;
                let message = format!(
                    "Backup status report sent to {} verified recipient(s).",
                    recipients.len()
                );
                (report, recipients, message)
            };

            if opts.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "sent": true,
                        "message": message,
                        "recipients": recipients,
                        "report": report,
                    }))?
                );
            } else {
                println!("{message}");
                println!(
                    "  Host: {}  •  Folders: {}  •  Weekly Schedule: {}",
                    report.host_name,
                    report.totals.total_roots,
                    report.schedule.format_summary()
                );
            }
            Ok(())
        }
        ReportSubcommand::Schedule(sched_args) => {
            let has_mutation = sched_args.enable
                || sched_args.disable
                || sched_args.day.is_some()
                || sched_args.time.is_some();

            let dto = if !has_mutation {
                if daemon_live {
                    match IpcClient::send_with_timeout(
                        &sock,
                        &IpcRequest::GetAlertEmailStatus,
                        REPORT_IPC_TIMEOUT,
                    )
                    .await?
                    {
                        IpcResponse::Ok(IpcPayload::AlertEmailStatus(dto)) => *dto,
                        IpcResponse::Error { code, message } => {
                            bail!("failed to query report schedule [{code}]: {message}");
                        }
                        other => bail!("unexpected IPC response: {other:?}"),
                    }
                } else {
                    let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
                    build_alert_email_status_dto(
                        paths,
                        &store,
                        headless_mode || system_mode,
                        None,
                        Utc::now(),
                    )
                }
            } else {
                let current_schedule = if daemon_live {
                    match IpcClient::send_with_timeout(
                        &sock,
                        &IpcRequest::GetAlertEmailStatus,
                        REPORT_IPC_TIMEOUT,
                    )
                    .await?
                    {
                        IpcResponse::Ok(IpcPayload::AlertEmailStatus(dto)) => dto.weekly_report,
                        _ => load_alert_email_config(paths)
                            .ok()
                            .flatten()
                            .map(|c| c.weekly_report)
                            .unwrap_or_default(),
                    }
                } else {
                    load_alert_email_config(paths)
                        .ok()
                        .flatten()
                        .map(|c| c.weekly_report)
                        .unwrap_or_default()
                };

                let mut updated = current_schedule;
                if sched_args.enable {
                    updated.enabled = true;
                } else if sched_args.disable {
                    updated.enabled = false;
                }
                if let Some(ref day_raw) = sched_args.day {
                    updated.weekday =
                        parse_report_weekday(day_raw).map_err(|e| anyhow::anyhow!("{e}"))?;
                }
                if let Some(ref time_raw) = sched_args.time {
                    let (h, m) =
                        parse_report_time_hm(time_raw).map_err(|e| anyhow::anyhow!("{e}"))?;
                    updated.hour = h;
                    updated.minute = m;
                }
                updated.validate().map_err(|e| anyhow::anyhow!("{e}"))?;

                if daemon_live {
                    match IpcClient::send_with_timeout(
                        &sock,
                        &IpcRequest::UpdateWeeklyReportSchedule { schedule: updated },
                        REPORT_IPC_TIMEOUT,
                    )
                    .await?
                    {
                        IpcResponse::Ok(IpcPayload::AlertEmailStatus(dto)) => *dto,
                        IpcResponse::Error { code, message } => {
                            bail!("failed to update weekly report schedule [{code}]: {message}");
                        }
                        other => bail!("unexpected IPC response: {other:?}"),
                    }
                } else {
                    update_weekly_report_schedule_in_paths(paths, updated)
                        .map_err(|e| anyhow::anyhow!("{}", e.friendly_message()))?;
                    let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
                    build_alert_email_status_dto(
                        paths,
                        &store,
                        headless_mode || system_mode,
                        None,
                        Utc::now(),
                    )
                }
            };

            if sched_args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "configured": dto.configured,
                        "verified": dto.verified,
                        "weekly_report": dto.weekly_report,
                        "last_weekly_report_sent_at": dto.last_weekly_report_sent_at,
                        "next_weekly_report_at": dto.next_weekly_report_at,
                    }))?
                );
            } else {
                println!(
                    "Weekly Backup Status Report Schedule: {}",
                    dto.weekly_report.format_summary()
                );
                if let Some(ref last) = dto.last_weekly_report_sent_at {
                    println!("  Last Weekly Report: {last}");
                }
                if let Some(ref next) = dto.next_weekly_report_at {
                    println!("  Next Scheduled:     {next}");
                }
                if !dto.configured || !dto.verified {
                    let alerts_cmd = if system_mode {
                        "sudo openboxsync --system alerts setup"
                    } else {
                        "openboxsync alerts setup"
                    };
                    println!(
                        "  Note: Configure and verify alert email first (`{alerts_cmd}`) to enable email delivery."
                    );
                }
            }
            Ok(())
        }
    }
}
