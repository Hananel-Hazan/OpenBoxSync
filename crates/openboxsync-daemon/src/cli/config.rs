//! Bandwidth/pacing schedules (`bandwidth`) and release self-update (`update`) CLI subcommands.

use super::roots::RootsListArgs;
use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use openboxsync_core::db::StateStore;
use openboxsync_core::ipc::{
    is_socket_alive, is_ui_instance_running, send_ui_activation_signal, IpcClient, IpcPayload,
    IpcRequest, IpcResponse, TransferSettingsDto, UiActivationSignal,
};
use openboxsync_core::pacing::{
    format_minute_hhmm, parse_hhmm_minute, AdaptivePacingPolicy, BandwidthScheduleRule,
    PacingConditionAction, ScheduleDays, SystemPacingEnvironment, MAX_LOW_BATTERY_THRESHOLD_PCT,
    MIN_LOW_BATTERY_THRESHOLD_PCT,
};
use openboxsync_core::paths::AppPaths;
use openboxsync_core::service::SYSTEM_SERVICE_UNIT_NAME;
use openboxsync_core::transfers::format_human_bytes;
use openboxsync_core::updater::{
    check_for_updates_for_kind, download_verify_and_swap_binary,
    load_cached_update_status_for_target, resolve_self_update_target, rollback_from_prev_binary,
    set_auto_update_check_enabled, set_skipped_update_version,
    sweep_stale_appimage_update_artifacts, ReleaseInfo, SwappedUpdateOutcome, UpdateInstallKind,
    UpdateStatusDto, UpdaterConfig,
};
use std::path::{Path, PathBuf};
use std::time::Duration;

// ============================================================================
// 1. `openboxsync bandwidth status|set|schedule`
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
            print_transfer_settings(&dto, st_args.json)
        }
        BandwidthSubcommand::Set(set_args) => run_bandwidth_set(paths, system_mode, set_args).await,
        BandwidthSubcommand::Schedule(sched_args) => {
            run_bandwidth_schedule(paths, system_mode, sched_args).await
        }
    }
}

async fn run_bandwidth_set(
    paths: &AppPaths,
    system_mode: bool,
    set_args: BandwidthSetArgs,
) -> Result<()> {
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
            if !(MIN_LOW_BATTERY_THRESHOLD_PCT..=MAX_LOW_BATTERY_THRESHOLD_PCT).contains(&pct) {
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

    let dto =
        apply_transfer_settings_update(paths, system_mode, up, down, interval, updated_pacing)
            .await?;
    print_transfer_settings(&dto, set_args.json)
}

async fn run_bandwidth_schedule(
    paths: &AppPaths,
    system_mode: bool,
    sched_args: BandwidthScheduleArgs,
) -> Result<()> {
    match sched_args.action {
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
                let end_minute =
                    parse_hhmm_minute(end_raw, true).map_err(|e| anyhow::anyhow!("--end: {e}"))?;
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
            print_transfer_settings(&dto, add_args.json)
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
            print_transfer_settings(&dto, rm_args.json)
        }
        BandwidthScheduleSubcommand::Clear(clear_args) => {
            let (cur_dto, _) = load_current_transfer_settings_dto(paths, system_mode).await?;
            let mut pol = cur_dto.pacing;
            pol.schedule_rules.clear();
            let dto =
                apply_transfer_settings_update(paths, system_mode, None, None, None, Some(pol))
                    .await?;
            print_transfer_settings(&dto, clear_args.json)
        }
    }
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
// 2. `openboxsync update`
// ============================================================================

#[derive(Args, Debug)]
pub struct UpdateCommandArgs {
    /// Only check for a newer release without downloading or replacing the AppImage
    #[arg(long)]
    pub check: bool,

    /// Confirm downloading, verifying SHA-256, and replacing the installed AppImage without interactive prompt
    #[arg(short = 'y', long)]
    pub yes: bool,

    /// Explicit path to the installed binary or `.AppImage` to update (defaults to `$APPIMAGE` or current binary)
    #[arg(long, alias = "binary-path")]
    pub appimage_path: Option<PathBuf>,

    /// Enable periodic background GitHub Release checks (every 48h)
    #[arg(long, conflicts_with = "disable_auto_check")]
    pub enable_auto_check: bool,

    /// Disable periodic background GitHub Release checks
    #[arg(long, conflicts_with = "enable_auto_check")]
    pub disable_auto_check: bool,

    /// Skip notifications for a specific release version (e.g. `0.5.0`)
    #[arg(long, conflicts_with = "clear_skip_version")]
    pub skip_version: Option<String>,

    /// Clear any previously skipped release version
    #[arg(long, conflicts_with = "skip_version")]
    pub clear_skip_version: bool,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

fn print_update_status(dto: &UpdateStatusDto) {
    println!("Current Version:   v{}", dto.current_version);
    println!(
        "Auto Check (48h):  {}",
        if dto.auto_check_enabled {
            "enabled"
        } else {
            "disabled"
        }
    );
    if let Some(ref last) = dto.last_checked_at {
        println!("Last Checked At:   {last}");
    }
    if let Some(ref skipped) = dto.skipped_version {
        println!("Skipped Version:   v{skipped}");
    }
    if let Some(ref appimage) = dto.appimage_path {
        let label = dto
            .install_kind
            .map(UpdateInstallKind::display_label)
            .unwrap_or("Binary");
        println!("Update Target:     {appimage} ({label})");
    }
    if let Some(ref rel) = dto.available_release {
        println!(
            "Latest Release:    v{} ({}, {})",
            rel.version,
            rel.asset_name,
            format_human_bytes(rel.appimage_size)
        );
        if !rel.html_url.is_empty() {
            println!("Release Page:      {}", rel.html_url);
        }
        if dto.update_available {
            println!("Status:            Update available");
        } else {
            println!("Status:            Skipped by user preference");
        }
        if !rel.body_highlights.is_empty() {
            println!("\nRelease Highlights:\n{}", rel.body_highlights);
        }
    } else {
        println!("Status:            Up to date");
    }
}

async fn apply_update_preferences(
    paths: &AppPaths,
    system_mode: bool,
    sock: &Path,
    daemon_running: bool,
    args: &UpdateCommandArgs,
) -> Result<()> {
    let auto_opt = if args.enable_auto_check {
        Some(true)
    } else if args.disable_auto_check {
        Some(false)
    } else {
        None
    };
    let skip_opt = if args.clear_skip_version {
        Some(None)
    } else {
        args.skip_version.clone().map(Some)
    };

    let dto = if daemon_running {
        let resp = IpcClient::send(
            sock,
            &IpcRequest::SetUpdatePreferences {
                auto_check_enabled: auto_opt,
                skip_version: skip_opt,
            },
        )
        .await?;
        match resp {
            IpcResponse::Ok(IpcPayload::UpdateStatus(dto)) => dto,
            IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
            IpcResponse::Ok(other) => bail!("unexpected payload: {other:?}"),
        }
    } else {
        paths.ensure_dirs_for_mode(system_mode)?;
        let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
        if let Some(en) = auto_opt {
            set_auto_update_check_enabled(&store, en)?;
        }
        if let Some(sk) = skip_opt {
            set_skipped_update_version(&store, sk.as_deref())?;
        }
        load_cached_update_status_for_target(
            &store,
            openboxsync_core::APP_VERSION,
            args.appimage_path.as_deref(),
            true,
        )
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&dto)?);
    } else {
        print_update_status(&dto);
    }
    Ok(())
}

fn open_store_for_offline_update_check(paths: &AppPaths, system_mode: bool) -> Result<StateStore> {
    if system_mode {
        // Never open `/var/lib/openboxsync/state.sqlite` read-write when running as `root`
        // (`sudo openboxsync --system update`) while the daemon is stopped, or SQLite WAL/SHM
        // files would be created owned by `root:root` (`0600`) and lock out the `openboxsync`
        // service user on restart.
        return Ok(StateStore::open_in_memory()?);
    }
    paths.ensure_dirs_for_mode(false)?;
    Ok(StateStore::open_in_app_paths_for_mode(paths, false)?)
}

async fn fetch_update_status(
    paths: &AppPaths,
    system_mode: bool,
    sock: &Path,
    daemon_running: bool,
    appimage_path: Option<&Path>,
) -> Result<UpdateStatusDto> {
    if daemon_running {
        let resp = IpcClient::send(
            sock,
            &IpcRequest::CheckForUpdates {
                ignore_skipped: true,
            },
        )
        .await?;
        match resp {
            IpcResponse::Ok(IpcPayload::UpdateStatus(mut dto)) => {
                if let Some(explicit_p) = appimage_path {
                    if explicit_p.is_file() {
                        dto.appimage_path = Some(explicit_p.display().to_string());
                        dto.can_self_update_in_place = true;
                    }
                }
                Ok(dto)
            }
            IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
            IpcResponse::Ok(other) => bail!("unexpected payload: {other:?}"),
        }
    } else {
        let store = open_store_for_offline_update_check(paths, system_mode)?;
        let cfg = UpdaterConfig::default();
        let resolved_kind = resolve_self_update_target(appimage_path, true)
            .map(|(_, k)| k)
            .unwrap_or_else(|| UpdateInstallKind::for_target_path(appimage_path));
        Ok(check_for_updates_for_kind(
            &store,
            &cfg,
            openboxsync_core::APP_VERSION,
            appimage_path,
            resolved_kind,
            true,
        )
        .await?)
    }
}

/// Ensures a swapped system binary is readable and executable by the unprivileged `openboxsync`
/// systemd service user (`0755` on Unix).
fn ensure_system_binary_executable_permissions(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Verifies whether the current process can atomically swap a system-owned binary in place.
fn ensure_can_swap_system_binary(target: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let euid = unsafe { libc::geteuid() };
        if euid != 0 {
            let parent = target.parent().unwrap_or_else(|| Path::new("/"));
            let probe = parent.join(format!(".openboxsync-write-probe.{}", std::process::id()));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&probe)
            {
                Ok(_) => {
                    let _ = std::fs::remove_file(&probe);
                }
                Err(_) => {
                    bail!(
                        "Updating the system-wide OpenBoxSync binary at '{}' requires root privileges. \
                         Re-run with: sudo openboxsync --system update --yes",
                        target.display()
                    );
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = target;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn is_systemd_system_service_active() -> bool {
    std::process::Command::new("systemctl")
        .args(["is-active", "--quiet", SYSTEM_SERVICE_UNIT_NAME])
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(not(target_os = "linux"))]
fn is_systemd_system_service_active() -> bool {
    false
}

#[cfg(target_os = "linux")]
fn restart_systemd_system_service() -> Result<()> {
    let out = std::process::Command::new("systemctl")
        .args(["restart", SYSTEM_SERVICE_UNIT_NAME])
        .output()
        .with_context(|| {
            format!("failed to invoke `systemctl restart {SYSTEM_SERVICE_UNIT_NAME}`")
        })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "`systemctl restart {SYSTEM_SERVICE_UNIT_NAME}` failed ({}): {}",
            out.status,
            stderr.trim()
        );
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn restart_systemd_system_service() -> Result<()> {
    Ok(())
}

/// Performs a privileged system-service binary swap (`0755` permissions), optionally restarts
/// `openboxsync-system.service` and verifies the restarted daemon actually came up healthy,
/// rolling back automatically from `.prev` if restart or post-restart verification fails.
async fn finalize_system_binary_swap_with<FRestart, FVerify, FutVerify>(
    outcome: &SwappedUpdateOutcome,
    should_restart_service: bool,
    mut restart_service: FRestart,
    mut verify_started: FVerify,
) -> Result<bool>
where
    FRestart: FnMut() -> Result<()>,
    FVerify: FnMut() -> FutVerify,
    FutVerify: std::future::Future<Output = Result<()>>,
{
    ensure_system_binary_executable_permissions(&outcome.appimage_path).with_context(|| {
        format!(
            "failed setting executable permissions on upgraded system binary '{}'",
            outcome.appimage_path.display()
        )
    })?;

    if should_restart_service {
        let start_res = match restart_service() {
            Ok(()) => verify_started().await,
            Err(err) => Err(err),
        };
        if let Err(restart_err) = start_res {
            let rollback_res =
                rollback_from_prev_binary(&outcome.appimage_path).and_then(|restored| {
                    if restored {
                        ensure_system_binary_executable_permissions(&outcome.appimage_path)?;
                    }
                    Ok(restored)
                });
            match rollback_res {
                Ok(true) => match restart_service() {
                    Ok(()) => {
                        bail!(
                            "Failed starting {SYSTEM_SERVICE_UNIT_NAME} after upgrading to v{}: \
                             {restart_err}. Automatically rolled back '{}' to v{} and restarted the service.",
                            outcome.new_version,
                            outcome.appimage_path.display(),
                            outcome.old_version
                        );
                    }
                    Err(rb_restart_err) => {
                        bail!(
                            "Failed starting {SYSTEM_SERVICE_UNIT_NAME} after upgrading to v{}: \
                             {restart_err}. Automatically rolled back '{}' to v{}, but restarting the restored service also failed: {rb_restart_err}",
                            outcome.new_version,
                            outcome.appimage_path.display(),
                            outcome.old_version
                        );
                    }
                },
                Ok(false) => {
                    bail!(
                        "Failed starting {SYSTEM_SERVICE_UNIT_NAME} after upgrading to v{}: \
                         {restart_err}; no previous backup binary was available to roll back.",
                        outcome.new_version
                    );
                }
                Err(rb_err) => {
                    bail!(
                        "Failed starting {SYSTEM_SERVICE_UNIT_NAME} after upgrading to v{}: \
                         {restart_err}; automatic rollback also failed: {rb_err}",
                        outcome.new_version
                    );
                }
            }
        }
    }

    sweep_stale_appimage_update_artifacts(&outcome.appimage_path);
    Ok(should_restart_service)
}

async fn verify_system_service_started(
    sock: &Path,
    daemon_running: bool,
    old_pid: Option<u32>,
) -> Result<()> {
    if daemon_running {
        for _ in 0..80 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if let Ok(IpcResponse::Ok(IpcPayload::Status(st))) =
                IpcClient::send_with_timeout(sock, &IpcRequest::Status, Duration::from_millis(500))
                    .await
            {
                if old_pid.is_none_or(|prev| st.pid != prev) {
                    return Ok(());
                }
            }
        }
        bail!(
            "{SYSTEM_SERVICE_UNIT_NAME} did not answer IPC with a new daemon PID within 8 seconds after restart"
        );
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    if !is_systemd_system_service_active() {
        bail!("{SYSTEM_SERVICE_UNIT_NAME} exited immediately after restart");
    }
    Ok(())
}

async fn apply_system_service_update(
    sock: &Path,
    daemon_running: bool,
    release: &ReleaseInfo,
    target_binary: &Path,
    target_install_kind: UpdateInstallKind,
    as_json: bool,
) -> Result<()> {
    ensure_can_swap_system_binary(target_binary)?;
    let old_pid = if daemon_running {
        match IpcClient::send(sock, &IpcRequest::Status).await {
            Ok(IpcResponse::Ok(IpcPayload::Status(st))) => Some(st.pid),
            _ => None,
        }
    } else {
        None
    };

    let cfg = UpdaterConfig::default();
    let outcome = download_verify_and_swap_binary(
        &cfg,
        release,
        openboxsync_core::APP_VERSION,
        target_binary,
        target_install_kind,
    )
    .await?;

    let should_restart = is_systemd_system_service_active() || daemon_running;
    let restarted = finalize_system_binary_swap_with(
        &outcome,
        should_restart,
        restart_systemd_system_service,
        || verify_system_service_started(sock, daemon_running, old_pid),
    )
    .await?;

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "old_version": outcome.old_version,
                "new_version": outcome.new_version,
                "binary_path": outcome.appimage_path.display().to_string(),
                "sha256_hex": outcome.sha256_hex,
                "system_service": SYSTEM_SERVICE_UNIT_NAME,
                "restarted_service": restarted,
            }))?
        );
    } else if restarted {
        println!(
            "Verified SHA-256 ({}) and upgraded OpenBoxSync v{} -> v{} at '{}'; restarted {}.",
            &outcome.sha256_hex[..12],
            outcome.old_version,
            outcome.new_version,
            outcome.appimage_path.display(),
            SYSTEM_SERVICE_UNIT_NAME
        );
    } else {
        println!(
            "Verified SHA-256 ({}) and upgraded OpenBoxSync v{} -> v{} at '{}'.",
            &outcome.sha256_hex[..12],
            outcome.old_version,
            outcome.new_version,
            outcome.appimage_path.display()
        );
    }
    Ok(())
}

async fn apply_update_online(sock: &Path, target_appimage: &Path, as_json: bool) -> Result<()> {
    let old_pid = match IpcClient::send(sock, &IpcRequest::Status).await {
        Ok(IpcResponse::Ok(IpcPayload::Status(st))) => Some(st.pid),
        _ => None,
    };
    let resp = IpcClient::send_with_timeout(
        sock,
        &IpcRequest::ApplySelfUpdate {
            relaunch_ui: false,
            appimage_path: Some(target_appimage.display().to_string()),
        },
        Duration::from_secs(360),
    )
    .await?;
    match resp {
        IpcResponse::Ok(
            ref payload @ IpcPayload::SelfUpdateApplied {
                ref old_version,
                ref new_version,
                ref appimage_path,
                restarting_daemon,
            },
        ) => {
            if restarting_daemon {
                // Wait for the old daemon PID to release `run.sock` and the newly spawned
                // daemon PID to bind and answer `Status` (never mistaking the shutting-down
                // old socket for the upgraded daemon).
                for _ in 0..80 {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    if let Ok(IpcResponse::Ok(IpcPayload::Status(st))) =
                        IpcClient::send_with_timeout(
                            sock,
                            &IpcRequest::Status,
                            Duration::from_millis(500),
                        )
                        .await
                    {
                        if old_pid.is_none_or(|prev| st.pid != prev) {
                            break;
                        }
                    }
                }
            }
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&IpcResponse::Ok(payload.clone()))?
                );
            } else {
                println!(
                    "Verified SHA-256 and upgraded OpenBoxSync v{old_version} -> v{new_version} at '{appimage_path}'."
                );
            }
            Ok(())
        }
        IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
        IpcResponse::Ok(other) => bail!("unexpected payload: {other:?}"),
    }
}

pub async fn run_update_command(
    paths: &AppPaths,
    system_mode: bool,
    args: UpdateCommandArgs,
) -> Result<()> {
    use std::io::{IsTerminal, Write};

    let sock = paths.socket_path();
    let daemon_running = is_socket_alive(&sock).await;
    let pref_only = args.enable_auto_check
        || args.disable_auto_check
        || args.skip_version.is_some()
        || args.clear_skip_version;

    if pref_only {
        apply_update_preferences(paths, system_mode, &sock, daemon_running, &args).await?;
        if !args.check {
            return Ok(());
        }
    }

    let status_dto = fetch_update_status(
        paths,
        system_mode,
        &sock,
        daemon_running,
        args.appimage_path.as_deref(),
    )
    .await?;

    if args.check {
        if args.json {
            println!("{}", serde_json::to_string_pretty(&status_dto)?);
        } else {
            print_update_status(&status_dto);
        }
        return Ok(());
    }

    if !status_dto.update_available {
        if args.json {
            println!("{}", serde_json::to_string_pretty(&status_dto)?);
        } else {
            println!(
                "OpenBoxSync v{} is already up to date.",
                status_dto.current_version
            );
        }
        return Ok(());
    }

    let Some(ref release) = status_dto.available_release else {
        bail!("update reported available without release metadata");
    };
    let resolved_target = resolve_self_update_target(args.appimage_path.as_deref(), true)
        .or_else(|| {
            status_dto.appimage_path.as_deref().map(|p| {
                let pb = PathBuf::from(p);
                let kind = status_dto
                    .install_kind
                    .unwrap_or_else(|| UpdateInstallKind::for_target_path(Some(&pb)));
                (pb, kind)
            })
        })
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Could not locate an installed OpenBoxSync binary to update in place. \
                 Run from an AppImage/portable install or pass --binary-path <FILE>."
            )
        })?;
    let (target_appimage, target_install_kind) = resolved_target;

    if system_mode {
        ensure_can_swap_system_binary(&target_appimage)?;
    }

    if !args.yes {
        if !std::io::stdin().is_terminal() {
            bail!(
                "Refusing unattended binary replacement without confirmation: re-run with `--yes` \
                 to confirm upgrading '{}' to v{}.",
                target_appimage.display(),
                release.version
            );
        }
        print_update_status(&status_dto);
        println!();
        print!(
            "Download, verify SHA-256, and upgrade '{}' to v{}? [y/N]: ",
            target_appimage.display(),
            release.version
        );
        std::io::stdout().flush()?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        let trimmed = answer.trim();
        if !trimmed.eq_ignore_ascii_case("y") && !trimmed.eq_ignore_ascii_case("yes") {
            println!("Upgrade cancelled.");
            return Ok(());
        }
    }

    if system_mode {
        apply_system_service_update(
            &sock,
            daemon_running,
            release,
            &target_appimage,
            target_install_kind,
            args.json,
        )
        .await
    } else if daemon_running {
        apply_update_online(&sock, &target_appimage, args.json).await
    } else {
        let cfg = UpdaterConfig::default();
        let outcome = download_verify_and_swap_binary(
            &cfg,
            release,
            openboxsync_core::APP_VERSION,
            &target_appimage,
            target_install_kind,
        )
        .await?;
        // Offline swap already ran pre-swap `--smoke-check`; sweep `.prev` once replacement succeeds.
        sweep_stale_appimage_update_artifacts(&outcome.appimage_path);
        if is_ui_instance_running(paths.root()) {
            let _ = send_ui_activation_signal(
                paths.root(),
                &UiActivationSignal {
                    quit_for_upgrade: true,
                    relaunch_appimage_path: Some(outcome.appimage_path.display().to_string()),
                    ..Default::default()
                },
            );
        }
        if args.json {
            println!("{}", serde_json::to_string_pretty(&outcome)?);
        } else {
            println!(
                "Verified SHA-256 ({}) and upgraded OpenBoxSync v{} -> v{} at '{}'.",
                &outcome.sha256_hex[..12],
                outcome.old_version,
                outcome.new_version,
                outcome.appimage_path.display()
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod system_update_tests {
    use super::*;
    use openboxsync_core::updater::SwappedUpdateOutcome;
    use tempfile::tempdir;

    #[tokio::test]
    async fn test_finalize_system_binary_swap_sets_0755_restarts_and_cleans_prev() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("openboxsync");
        let prev = openboxsync_core::updater::sibling_prev_appimage_path(&bin);
        std::fs::write(&bin, b"new-binary").unwrap();
        std::fs::write(&prev, b"old-binary").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let outcome = SwappedUpdateOutcome {
            old_version: "0.7.9".to_string(),
            new_version: "0.7.10".to_string(),
            appimage_path: bin.clone(),
            sha256_hex: "0123456789abcdef0123456789abcdef".to_string(),
            bytes_written: 10,
            prev_backup_path: Some(prev.clone()),
        };
        let mut restarts = 0usize;
        let mut verified = 0usize;
        let restarted = finalize_system_binary_swap_with(
            &outcome,
            true,
            || {
                restarts += 1;
                Ok(())
            },
            || {
                verified += 1;
                async { Ok(()) }
            },
        )
        .await
        .unwrap();
        assert!(restarted);
        assert_eq!(restarts, 1);
        assert_eq!(verified, 1);
        assert!(
            !prev.exists(),
            ".prev backup should be swept after clean restart and verification"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&bin).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }
    }

    #[tokio::test]
    async fn test_finalize_system_binary_swap_rolls_back_on_restart_failure() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("openboxsync");
        let prev = openboxsync_core::updater::sibling_prev_appimage_path(&bin);
        std::fs::write(&bin, b"broken-new-binary").unwrap();
        std::fs::write(&prev, b"working-old-binary").unwrap();
        let outcome = SwappedUpdateOutcome {
            old_version: "0.7.9".to_string(),
            new_version: "0.7.10".to_string(),
            appimage_path: bin.clone(),
            sha256_hex: "0123456789abcdef0123456789abcdef".to_string(),
            bytes_written: 10,
            prev_backup_path: Some(prev.clone()),
        };
        let mut attempts = 0usize;
        let err = finalize_system_binary_swap_with(
            &outcome,
            true,
            || {
                attempts += 1;
                if attempts == 1 {
                    bail!("simulated systemd start failure");
                }
                Ok(())
            },
            || async { Ok(()) },
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("rolled back"));
        assert_eq!(
            attempts, 2,
            "must restart recovered previous binary after rollback"
        );
        assert_eq!(std::fs::read(&bin).unwrap(), b"working-old-binary");
    }

    #[tokio::test]
    async fn test_finalize_system_binary_swap_rolls_back_when_post_restart_health_check_fails() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("openboxsync");
        let prev = openboxsync_core::updater::sibling_prev_appimage_path(&bin);
        std::fs::write(&bin, b"crash-after-fork-binary").unwrap();
        std::fs::write(&prev, b"working-old-binary").unwrap();
        let outcome = SwappedUpdateOutcome {
            old_version: "0.7.9".to_string(),
            new_version: "0.7.10".to_string(),
            appimage_path: bin.clone(),
            sha256_hex: "0123456789abcdef0123456789abcdef".to_string(),
            bytes_written: 10,
            prev_backup_path: Some(prev.clone()),
        };
        let mut restarts = 0usize;
        let err = finalize_system_binary_swap_with(
            &outcome,
            true,
            || {
                restarts += 1;
                Ok(())
            },
            || async { bail!("Type=simple daemon exited before answering IPC") },
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("rolled back"));
        assert_eq!(restarts, 2, "must restart rolled-back binary");
        assert_eq!(
            std::fs::read(&bin).unwrap(),
            b"working-old-binary",
            ".prev must remain intact until post-restart health check succeeds"
        );
    }

    #[test]
    fn test_offline_system_update_check_does_not_touch_system_state_dir() {
        let dir = tempdir().unwrap();
        let state_root = dir.path().join("var-lib-openboxsync");
        let paths = AppPaths::from_root(state_root.clone());
        let _store = open_store_for_offline_update_check(&paths, true).unwrap();
        assert!(
            !state_root.exists(),
            "offline --system update check must not create root-owned DB/WAL files in state_root"
        );
    }
}
