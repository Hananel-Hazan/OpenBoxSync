//! Opt-in Prometheus / OpenMetrics textfile export CLI (`openboxsync [--system] metrics ...`).

use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand};
use openboxsync_core::db::{PrometheusMetricsSettings, StateStore};
use openboxsync_core::ipc::{
    is_socket_alive, IpcClient, IpcPayload, IpcRequest, IpcResponse, MetricsSettingsDto,
};
use openboxsync_core::paths::AppPaths;
use openboxsync_core::platform::is_process_pid_alive;
use openboxsync_core::service::{
    remove_prometheus_metrics_file, render_prometheus_metrics, resolve_prometheus_metrics_path,
    validate_prometheus_metrics_path, PrometheusMetricsSnapshotOptions, SystemBackupPublicStatus,
    PROMETHEUS_METRICS_HEARTBEAT_SECS,
};
use openboxsync_core::UNOFFICIAL_NOTICE;
use std::path::PathBuf;

#[derive(Args, Debug)]
pub struct MetricsCommandArgs {
    #[command(subcommand)]
    pub action: MetricsSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum MetricsSubcommand {
    /// Show whether Prometheus/OpenMetrics textfile export is enabled and where it writes
    Status(MetricsOutputFormatArgs),
    /// Enable opt-in Prometheus/OpenMetrics textfile export (`public-metrics.prom` by default)
    Enable(MetricsEnableArgs),
    /// Disable Prometheus/OpenMetrics textfile export and cleanly remove the exported `.prom` file
    Disable(MetricsOutputFormatArgs),
    /// Print privacy-safe Prometheus/OpenMetrics exposition text to stdout on demand
    Show,
}

#[derive(Args, Debug)]
pub struct MetricsOutputFormatArgs {
    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct MetricsEnableArgs {
    /// Optional custom `.prom` file path (e.g. `/var/lib/node_exporter/textfile_collector/openboxsync.prom`)
    #[arg(long)]
    pub output: Option<PathBuf>,

    /// Reset custom output path back to `<state_root>/public-metrics.prom`
    #[arg(long, conflicts_with = "output")]
    pub default_output: bool,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

pub async fn run_metrics_command(
    paths: &AppPaths,
    system_mode: bool,
    allow_default_system_fallback: bool,
    args: MetricsCommandArgs,
) -> Result<()> {
    match args.action {
        MetricsSubcommand::Status(out) => run_metrics_status(paths, system_mode, out.json).await,
        MetricsSubcommand::Enable(en) => run_metrics_enable(paths, system_mode, en).await,
        MetricsSubcommand::Disable(out) => run_metrics_disable(paths, system_mode, out.json).await,
        MetricsSubcommand::Show => {
            print_prometheus_metrics_to_stdout(paths, system_mode, allow_default_system_fallback)
                .await
        }
    }
}

async fn run_metrics_status(paths: &AppPaths, system_mode: bool, as_json: bool) -> Result<()> {
    let sock = paths.socket_path();
    let dto = if is_socket_alive(&sock).await {
        match IpcClient::send(&sock, &IpcRequest::GetMetricsSettings).await? {
            IpcResponse::Ok(IpcPayload::MetricsSettings(dto)) => dto,
            IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
            other => bail!("unexpected IPC payload: {other:?}"),
        }
    } else {
        let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
        let settings = store.prometheus_metrics_settings()?;
        build_metrics_settings_dto(paths, &settings)
    };
    print_metrics_settings(&dto, as_json)
}

async fn run_metrics_enable(
    paths: &AppPaths,
    system_mode: bool,
    args: MetricsEnableArgs,
) -> Result<()> {
    let custom_opt = args.output.map(|p| p.to_string_lossy().into_owned());
    if let Some(ref raw) = custom_opt {
        validate_prometheus_metrics_path(paths, raw).map_err(anyhow::Error::msg)?;
    }

    let sock = paths.socket_path();
    let dto = if is_socket_alive(&sock).await {
        match IpcClient::send(
            &sock,
            &IpcRequest::SetMetricsSettings {
                enabled: true,
                output_path: custom_opt,
                clear_output_path: args.default_output,
            },
        )
        .await?
        {
            IpcResponse::Ok(IpcPayload::MetricsSettings(dto)) => dto,
            IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
            other => bail!("unexpected IPC payload: {other:?}"),
        }
    } else {
        paths.ensure_dirs_for_mode(system_mode)?;
        let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
        let mut settings = store.prometheus_metrics_settings()?;
        let prev_effective =
            resolve_prometheus_metrics_path(paths, settings.output_path.as_deref());
        settings.enabled = true;
        if args.default_output {
            settings.output_path = None;
        } else if let Some(raw) = custom_opt {
            let validated =
                validate_prometheus_metrics_path(paths, &raw).map_err(anyhow::Error::msg)?;
            settings.output_path = Some(validated.to_string_lossy().into_owned());
        }
        store.set_prometheus_metrics_settings(&settings)?;
        let next_effective =
            resolve_prometheus_metrics_path(paths, settings.output_path.as_deref());
        if prev_effective != next_effective {
            let _ = remove_prometheus_metrics_file(&prev_effective);
        }
        build_metrics_settings_dto(paths, &settings)
    };
    print_metrics_settings(&dto, args.json)
}

async fn run_metrics_disable(paths: &AppPaths, system_mode: bool, as_json: bool) -> Result<()> {
    let sock = paths.socket_path();
    let dto = if is_socket_alive(&sock).await {
        match IpcClient::send(
            &sock,
            &IpcRequest::SetMetricsSettings {
                enabled: false,
                output_path: None,
                clear_output_path: false,
            },
        )
        .await?
        {
            IpcResponse::Ok(IpcPayload::MetricsSettings(dto)) => dto,
            IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
            other => bail!("unexpected IPC payload: {other:?}"),
        }
    } else {
        paths.ensure_dirs_for_mode(system_mode)?;
        let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
        let mut settings = store.prometheus_metrics_settings()?;
        let prev_effective =
            resolve_prometheus_metrics_path(paths, settings.output_path.as_deref());
        settings.enabled = false;
        store.set_prometheus_metrics_settings(&settings)?;
        let _ = remove_prometheus_metrics_file(&prev_effective);
        build_metrics_settings_dto(paths, &settings)
    };
    print_metrics_settings(&dto, as_json)
}

/// Renders privacy-safe Prometheus/OpenMetrics text to stdout on demand from either:
/// 1. The live daemon over IPC (`run.sock`), enriched with SQLite totals when accessible, or
/// 2. The read-only sanitized `public-status.json` snapshot (for non-root monitoring users).
pub async fn print_prometheus_metrics_to_stdout(
    paths: &AppPaths,
    system_mode: bool,
    allow_default_system_fallback: bool,
) -> Result<()> {
    let sock = paths.socket_path();
    if let Ok(IpcResponse::Ok(IpcPayload::Status(status))) =
        IpcClient::send(&sock, &IpcRequest::Status).await
    {
        let mut pub_status = SystemBackupPublicStatus::from_daemon_status(&status);
        if let Ok(store) = StateStore::open_in_app_paths_for_mode(paths, system_mode) {
            let rejected_by_reason = if status.rejected_uploads_count > 0 {
                store.count_rejected_uploads_by_reason().unwrap_or_default()
            } else {
                std::collections::BTreeMap::new()
            };
            let mut open_incidents_by_kind = std::collections::BTreeMap::new();
            let mut unsnoozed = 0usize;
            if let Ok(open_incs) = store.list_open_alert_incidents() {
                let now = chrono::Utc::now();
                for inc in open_incs {
                    *open_incidents_by_kind
                        .entry(inc.kind.as_str().to_string())
                        .or_insert(0) += 1;
                    if !inc.is_snoozed_at(now) {
                        unsnoozed += 1;
                    }
                }
            }
            let (files_total, bytes_total) =
                store.summarize_backed_up_file_totals().unwrap_or((0, 0));
            let pending_by_state = store
                .count_non_synced_tracked_items_by_state()
                .unwrap_or_default();
            pub_status = pub_status
                .with_backup_telemetry(None, rejected_by_reason)
                .with_public_observability(None, open_incidents_by_kind)
                .with_unsnoozed_alert_incidents(unsnoozed)
                .with_backed_up_totals(Some(files_total), Some(bytes_total), pending_by_state);
        }
        let text = render_prometheus_metrics(
            &pub_status,
            PrometheusMetricsSnapshotOptions::running_now(None),
        );
        print!("{text}");
        return Ok(());
    }

    if let Some(pub_status) = SystemBackupPublicStatus::load_from_path(&paths.public_status_path())
    {
        let alive = is_process_pid_alive(pub_status.pid);
        let text = render_prometheus_metrics(
            &pub_status,
            PrometheusMetricsSnapshotOptions {
                service_up: alive,
                started_at_unix_secs: None,
                recorded_at_unix_secs: chrono::Utc::now().timestamp().max(0) as u64,
            },
        );
        print!("{text}");
        return Ok(());
    }

    if !system_mode && allow_default_system_fallback {
        let default_sys_pub = openboxsync_core::platform::default_system_state_root_path()
            .join(openboxsync_core::paths::PUBLIC_SYSTEM_STATUS_FILENAME);
        if let Some(pub_status) = SystemBackupPublicStatus::load_from_path(&default_sys_pub) {
            let alive = is_process_pid_alive(pub_status.pid);
            let text = render_prometheus_metrics(
                &pub_status,
                PrometheusMetricsSnapshotOptions {
                    service_up: alive,
                    started_at_unix_secs: None,
                    recorded_at_unix_secs: chrono::Utc::now().timestamp().max(0) as u64,
                },
            );
            print!("{text}");
            return Ok(());
        }
    }

    bail!(
        "failed to read live daemon status at {} or public status snapshot at {}",
        sock.display(),
        paths.public_status_path().display()
    )
}

fn build_metrics_settings_dto(
    paths: &AppPaths,
    settings: &PrometheusMetricsSettings,
) -> MetricsSettingsDto {
    let effective = resolve_prometheus_metrics_path(paths, settings.output_path.as_deref());
    MetricsSettingsDto {
        enabled: settings.enabled,
        effective_path: effective.display().to_string(),
        custom_output_path: settings.output_path.clone(),
        file_exists: effective.is_file(),
        heartbeat_interval_secs: PROMETHEUS_METRICS_HEARTBEAT_SECS,
    }
}

fn print_metrics_settings(dto: &MetricsSettingsDto, as_json: bool) -> Result<()> {
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(dto).context("failed to serialize metrics settings")?
        );
        return Ok(());
    }
    println!("OpenBoxSync Prometheus Metrics Export ({UNOFFICIAL_NOTICE})");
    println!("  Enabled:           {}", dto.enabled);
    println!("  Output File:       {}", dto.effective_path);
    println!("  File Present:      {}", dto.file_exists);
    println!("  Heartbeat Refresh: {}s", dto.heartbeat_interval_secs);
    Ok(())
}
