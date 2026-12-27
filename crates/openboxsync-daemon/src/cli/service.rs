//! Systemd service management (`service`), large conflict resolution (`conflicts`),
//! safety recovery (`recovery`, `circuit-breaker`), and SHA-1-verified disaster-recovery restore (`restore`).

use super::roots::RootsListArgs;
use super::{
    build_offline_box_client, handle_root_ipc_response, resolve_conflict_box_id,
    resolve_current_executable, resolve_root_by_id_or_path, ConflictChoiceCliArg,
};
use anyhow::{bail, Result};
use clap::{Args, Subcommand, ValueEnum};
use openboxsync_core::auth::resolve_configured_api_urls;
use openboxsync_core::box_api::{BandwidthLimiter, BoxApiClient, BoxApiConfig};
use openboxsync_core::db::{StateStore, SyncState};
use openboxsync_core::ipc::{
    clear_circuit_breaker_report, is_socket_alive, load_circuit_breaker_report,
    ConflictResolutionDto, ConflictSummary, IpcClient, IpcPayload, IpcRequest, IpcResponse,
    RecoveryAction,
};
use openboxsync_core::logging::LogFormat;
use openboxsync_core::paths::{write_file_atomic_preserve_dir, AppPaths, RealUserHome};
use openboxsync_core::queue::{QueueConfig, TwoLaneExecutor};
use openboxsync_core::reconciler::{ConflictResolutionChoice, ReconcilePolicy, SyncEngine};
use openboxsync_core::restore::{
    execute_verified_restore, RestoreConflictPolicy, RestoreOptions, DEFAULT_RESTORE_CONCURRENCY,
};
use openboxsync_core::service::{
    install_systemd_user_service, query_systemd_user_service_status,
    render_system_backup_service_unit, render_system_watchdog_service_unit,
    render_system_watchdog_timer_unit, render_user_service_unit, render_user_watchdog_service_unit,
    render_user_watchdog_timer_unit, uninstall_systemd_user_service, ServiceStatusDto,
    SystemdServiceSpec, DEFAULT_WATCHDOG_INTERVAL_SECS, SYSTEM_SERVICE_UNIT_NAME,
    SYSTEM_WATCHDOG_SERVICE_UNIT_NAME, SYSTEM_WATCHDOG_TIMER_UNIT_NAME,
};
use openboxsync_core::startup::{
    normalize_lexical_path, refresh_healthy_roots_for_new_machine, relink_or_recreate_root_marker,
    StartupEnvironment, StartupValidator,
};
use openboxsync_core::transfers::{format_human_bytes, TransferConfig};
use openboxsync_daemon::daemon::resolve_auth_provider;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

// ============================================================================
// 1. `openboxsync service install|uninstall|status`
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

    /// Enable opt-in Prometheus/OpenMetrics textfile export (`public-metrics.prom`) on `--system` servers
    #[arg(long)]
    pub prometheus_metrics: bool,

    /// Optional custom `.prom` output file path (adds its parent directory to `ReadWritePaths=` in `--system` unit)
    #[arg(long)]
    pub metrics_output: Option<PathBuf>,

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

/// Global CLI runtime parameters passed into [`run_service_command`].
pub struct ServiceRuntimeContext<'a> {
    pub paths: &'a AppPaths,
    pub system_mode: bool,
    pub log_format: LogFormat,
    pub max_upload_kbps: Option<u64>,
    pub max_download_kbps: Option<u64>,
}

pub fn run_service_command(ctx: ServiceRuntimeContext<'_>, args: ServiceCommandArgs) -> Result<()> {
    let real_home = match args.real_home_override {
        Some(p) => RealUserHome::from_path(p),
        None => RealUserHome::resolve()?,
    };
    let exec_path = resolve_current_executable()?;

    match args.action {
        ServiceSubcommand::Install(inst) => run_service_install(&ctx, &real_home, exec_path, inst),
        ServiceSubcommand::Uninstall(uninst) => run_service_uninstall(&ctx, &real_home, uninst),
        ServiceSubcommand::Status(st) => run_service_status(&ctx, &real_home, st),
    }
}

fn run_service_install(
    ctx: &ServiceRuntimeContext<'_>,
    real_home: &RealUserHome,
    exec_path: PathBuf,
    inst: ServiceInstallArgs,
) -> Result<()> {
    ctx.paths.ensure_dirs_for_mode(ctx.system_mode)?;
    let store = StateStore::open_in_app_paths_for_mode(ctx.paths, ctx.system_mode)?;
    let rt = store.transfer_runtime_settings().unwrap_or_default();
    let eff_up = ctx
        .max_upload_kbps
        .or((rt.max_upload_kbps > 0).then_some(rt.max_upload_kbps));
    let eff_down = ctx
        .max_download_kbps
        .or((rt.max_download_kbps > 0).then_some(rt.max_download_kbps));
    let mut metrics_settings = store.prometheus_metrics_settings().unwrap_or_default();
    if inst.prometheus_metrics || inst.metrics_output.is_some() {
        metrics_settings.enabled = true;
        if let Some(ref custom_path) = inst.metrics_output {
            let validated = openboxsync_core::service::validate_prometheus_metrics_path(
                ctx.paths,
                &custom_path.to_string_lossy(),
            )
            .map_err(anyhow::Error::msg)?;
            metrics_settings.output_path = Some(validated.to_string_lossy().into_owned());
        }
        if !inst.print_only {
            store.set_prometheus_metrics_settings(&metrics_settings)?;
        }
    }
    let effective_metrics_path = if metrics_settings.enabled {
        metrics_settings.output_path.as_deref().map(PathBuf::from)
    } else {
        None
    };
    let spec = SystemdServiceSpec {
        exec_path,
        state_root: ctx.paths.root().to_path_buf(),
        log_format: ctx.log_format,
        max_upload_kbps: eff_up,
        max_download_kbps: eff_down,
        enable_watchdog: inst.with_watchdog,
        watchdog_interval_secs: inst.watchdog_interval_secs,
        prometheus_metrics_path: effective_metrics_path,
    };

    if inst.print_only {
        let rendered = if ctx.system_mode {
            render_system_backup_service_unit(&spec)
        } else {
            render_user_service_unit(&spec)
        };
        print!("{rendered}");
        if inst.with_watchdog {
            if ctx.system_mode {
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

    if ctx.system_mode {
        let unit_path = inst
            .output
            .unwrap_or_else(|| PathBuf::from("/etc/systemd/system").join(SYSTEM_SERVICE_UNIT_NAME));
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
        return print_service_status(&dto, inst.json);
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
            linger_hint:
                "Run `loginctl enable-linger $USER` so user services persist after SSH logout."
                    .to_string(),
        };
        return print_service_status(&dto, inst.json);
    }

    let dto =
        install_systemd_user_service(&store, real_home, &spec, !inst.no_systemctl, inst.start)?;
    print_service_status(&dto, inst.json)
}

fn run_service_uninstall(
    ctx: &ServiceRuntimeContext<'_>,
    real_home: &RealUserHome,
    uninst: ServiceUninstallArgs,
) -> Result<()> {
    if ctx.system_mode {
        let unit_path = uninst
            .output
            .unwrap_or_else(|| PathBuf::from("/etc/systemd/system").join(SYSTEM_SERVICE_UNIT_NAME));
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
        return print_service_status(&dto, uninst.json);
    }
    let store_opt = ctx
        .paths
        .db_path()
        .exists()
        .then(|| StateStore::open_in_app_paths_for_mode(ctx.paths, false).ok())
        .flatten();
    let dto = uninstall_systemd_user_service(
        store_opt.as_ref(),
        real_home,
        Some(ctx.paths.root()),
        !uninst.no_systemctl,
    )?;
    print_service_status(&dto, uninst.json)
}

fn run_service_status(
    ctx: &ServiceRuntimeContext<'_>,
    real_home: &RealUserHome,
    st: ServiceStatusArgs,
) -> Result<()> {
    if ctx.system_mode {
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
        return print_service_status(&dto, st.json);
    }
    let store_opt = ctx
        .paths
        .db_path()
        .exists()
        .then(|| StateStore::open_in_app_paths_for_mode(ctx.paths, false).ok())
        .flatten();
    let dto = query_systemd_user_service_status(
        store_opt.as_ref(),
        real_home,
        Some(ctx.paths.root()),
        !st.no_systemctl,
    );
    print_service_status(&dto, st.json)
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

// ============================================================================
// 2. `openboxsync conflicts list|resolve`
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
// 3. `openboxsync recovery status|apply`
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
                        "waiting_folders": st.waiting_folders,
                        "circuit_breaker": st.circuit_breaker,
                    });
                    if st_args.json {
                        println!("{}", serde_json::to_string_pretty(&out)?);
                    } else {
                        println!("Phase: {}", st.phase.label());
                        let issues = [&st.recovery_issues[..], &st.waiting_folders].concat();
                        if issues.is_empty() && st.circuit_breaker.is_none() {
                            println!("No safety recovery issues.");
                        } else {
                            for issue in &issues {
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
            let issues = [&val.issues[..], &val.waiting_folders].concat();
            let cb = load_circuit_breaker_report(&store);
            let out = serde_json::json!({
                "healthy_roots": val.healthy_roots,
                "recovery_issues": val.issues,
                "waiting_folders": val.waiting_folders,
                "circuit_breaker": cb,
            });
            if st_args.json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else if issues.is_empty() && cb.is_none() {
                println!(
                    "No safety recovery issues ({} healthy root(s)).",
                    val.healthy_roots.len()
                );
            } else {
                for issue in &issues {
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
                        val.issues.len() + val.waiting_folders.len()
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
// 4. `openboxsync circuit-breaker status|approve|restore|skip`
// ============================================================================

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum CircuitBreakerResolutionArg {
    /// Inspect any active mass-deletion circuit breaker report, affected folders, and sample paths
    Status,
    /// Confirm the bulk deletion and move those files to Box Trash too (keeps 50-file protection active afterward)
    Approve,
    /// Re-download missing files from Box back onto this PC without deleting anything on Box
    Restore,
    /// Keep files safe on Box and add local skip/exclusion rules for the missing paths
    Skip,
}

#[derive(Args, Debug)]
pub struct CircuitBreakerArgs {
    /// Action: `status`, `approve`, `restore`, or `skip`
    #[arg(value_enum)]
    pub action: CircuitBreakerResolutionArg,

    /// Target sync root ID (defaults to the active circuit breaker's root ID)
    #[arg(long)]
    pub root_id: Option<i64>,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

pub async fn run_circuit_breaker_command(
    paths: &AppPaths,
    system_mode: bool,
    args: CircuitBreakerArgs,
) -> Result<()> {
    let sock = paths.socket_path();
    if args.action == CircuitBreakerResolutionArg::Status {
        let mut cbs = if is_socket_alive(&sock).await {
            match IpcClient::send(&sock, &IpcRequest::Status).await? {
                IpcResponse::Ok(IpcPayload::Status(st)) => {
                    if !st.circuit_breakers.is_empty() {
                        st.circuit_breakers
                    } else {
                        st.circuit_breaker.into_iter().collect()
                    }
                }
                IpcResponse::Error { code, message } => bail!("[{code}] {message}"),
                other => bail!("unexpected status response: {other:?}"),
            }
        } else {
            let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
            openboxsync_core::ipc::load_circuit_breaker_reports(&store)
        };
        if let Some(filter_id) = args.root_id {
            cbs.retain(|cb| cb.sync_root_id == filter_id);
        }
        if args.json {
            println!("{}", serde_json::to_string_pretty(&cbs)?);
            return Ok(());
        }
        if cbs.is_empty() {
            println!("No active mass-deletion circuit breaker pause.");
            return Ok(());
        }
        let cmd = if system_mode {
            "sudo openboxsync --system"
        } else {
            "openboxsync"
        };
        for (idx, cb) in cbs.iter().enumerate() {
            if idx > 0 {
                println!();
            }
            println!(
                "Active Mass-Deletion Circuit Breaker on '{}' (root_id={}):",
                cb.root_name, cb.sync_root_id
            );
            println!(
                "  Missing Files:    {} (limit={}, total_size={})",
                cb.detected_file_deletes,
                cb.limit,
                format_human_bytes(cb.total_bytes)
            );
            if cb.already_deleted_before_trip > 0 {
                println!(
                    "  Prior Slices:     {} file(s) already deleted before tripping",
                    cb.already_deleted_before_trip
                );
            }
            println!("  Local Path:       {}", cb.local_root_path);
            println!("  Tripped At:       {}", cb.tripped_at);
            if !cb.folder_summaries.is_empty() {
                println!("  Affected Folders:");
                for grp in cb.folder_summaries.iter().take(20) {
                    println!(
                        "    - {} ({} file(s), {})",
                        grp.folder_path,
                        grp.file_count,
                        format_human_bytes(grp.total_bytes)
                    );
                }
            }
            if !cb.sample_paths.is_empty() {
                println!("  Sample Missing Paths:");
                for p in cb.sample_paths.iter().take(15) {
                    println!("    - {p}");
                }
            }
            println!("  Next Steps:");
            println!(
                "    - Approve deletes on Box:      {cmd} circuit-breaker approve --root-id {}",
                cb.sync_root_id
            );
            println!(
                "    - Restore missing files:       {cmd} circuit-breaker restore --root-id {}",
                cb.sync_root_id
            );
            println!(
                "    - Keep on Box & skip paths:    {cmd} circuit-breaker skip --root-id {}",
                cb.sync_root_id
            );
            println!(
                "    - Smart size-aware guard:      {cmd} roots set-delete-policy {} smart",
                cb.sync_root_id
            );
            println!(
                "    - Mirror without file limit:   {cmd} roots set-delete-policy {} unlimited",
                cb.sync_root_id
            );
            println!(
                "    - Archive backup (no deletes): {cmd} roots set-delete-policy {} keep-on-box",
                cb.sync_root_id
            );
        }
        return Ok(());
    }

    let target_root_id = match args.root_id {
        Some(id) => id,
        None => match IpcClient::send(&sock, &IpcRequest::Status).await? {
            IpcResponse::Ok(IpcPayload::Status(st)) => {
                let cbs: Vec<_> = if !st.circuit_breakers.is_empty() {
                    st.circuit_breakers
                } else {
                    st.circuit_breaker.into_iter().collect()
                };
                if cbs.len() > 1 {
                    let list: Vec<String> = cbs
                        .iter()
                        .map(|cb| format!("{} (id={})", cb.root_name, cb.sync_root_id))
                        .collect();
                    bail!(
                        "Multiple folders have active safety pauses ({}); pass --root-id <ID> explicitly",
                        list.join(", ")
                    );
                }
                match cbs.into_iter().next() {
                    Some(cb) => cb.sync_root_id,
                    None => bail!(
                        "No active circuit breaker report found; pass --root-id <ID> explicitly if needed"
                    ),
                }
            }
            IpcResponse::Error { code, message } => bail!("[{code}] {message}"),
            other => bail!("unexpected status response: {other:?}"),
        },
    };
    let recovery = match args.action {
        CircuitBreakerResolutionArg::Status => unreachable!("handled above"),
        CircuitBreakerResolutionArg::Approve => RecoveryAction::ApproveCircuitBreakerDeletes {
            sync_root_id: target_root_id,
        },
        CircuitBreakerResolutionArg::Restore => RecoveryAction::RestoreCircuitBreakerFiles {
            sync_root_id: target_root_id,
        },
        CircuitBreakerResolutionArg::Skip => RecoveryAction::SkipCircuitBreakerPaths {
            sync_root_id: target_root_id,
        },
    };
    let resp = IpcClient::send_with_timeout(
        &sock,
        &IpcRequest::ApplyRecovery { action: recovery },
        Duration::from_secs(600),
    )
    .await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        return match resp {
            IpcResponse::Ok(_) => Ok(()),
            IpcResponse::Error { code, message } => bail!("[{code}] {message}"),
        };
    }
    match resp {
        IpcResponse::Ok(IpcPayload::Ack { message, .. }) => {
            println!("{message}");
            Ok(())
        }
        IpcResponse::Ok(other) => {
            println!("{other:?}");
            Ok(())
        }
        IpcResponse::Error { code, message } => bail!("[{code}] {message}"),
    }
}

// ============================================================================
// 5. `openboxsync restore` (One-Way SHA-1-Verified Disaster-Recovery Restore)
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
