use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use openboxsync_core::auth::box_cli::{BoxCliBridgeProvider, BoxCliConfig};
use openboxsync_core::auth::oauth2::{NativeOAuth2Provider, OAuth2ClientConfig};
use openboxsync_core::auth::probe::probe_box_api;
use openboxsync_core::auth::{
    resolve_configured_api_urls, AuthModeConfig, AuthProvider, BoxCloudPreset,
};
use openboxsync_core::box_api::{DEFAULT_BOX_API_BASE_URL, DEFAULT_BOX_UPLOAD_BASE_URL};
use openboxsync_core::db::StateStore;
use openboxsync_core::ipc::{DaemonStatus, IpcClient, IpcPayload, IpcRequest, IpcResponse};
use openboxsync_core::logging::init_daemon_logging;
use openboxsync_core::paths::AppPaths;
use openboxsync_core::startup::{StartupEnvironment, StartupMode, StartupValidator};
use openboxsync_core::UNOFFICIAL_NOTICE;
use openboxsync_daemon::daemon::{resolve_ui_binary_path, start_daemon, DaemonConfig};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(
    name = "openboxsync",
    version,
    about = "Unofficial Portable Linux Sync Client for Box (Headless Daemon, System Tray & CLI)",
    after_help = UNOFFICIAL_NOTICE
)]
struct Cli {
    /// Override the isolated state home directory (defaults to OPENBOXSYNC_HOME, legacy BOXSYNC_HOME, .AppImage.home, or ~/.local/share/openboxsync)
    #[arg(long, global = true, env = "OPENBOXSYNC_HOME")]
    home: Option<PathBuf>,

    /// Launch the short-lived on-demand GUI helper (`openboxsync-ui`)
    #[arg(long, global = true)]
    ui: bool,

    #[arg(long, global = true)]
    setup: bool,

    #[arg(long, global = true)]
    folders: bool,

    #[arg(long, global = true)]
    conflicts: bool,

    #[arg(long, global = true)]
    recovery: bool,

    /// Disable StatusNotifierItem system tray registration (headless mode)
    #[arg(long, global = true)]
    no_tray: bool,

    /// Disable FreeDesktop desktop notifications
    #[arg(long, global = true)]
    no_notifications: bool,

    /// Do not automatically open --ui on first-run or recovery startup
    #[arg(long, global = true)]
    no_ui_on_startup: bool,

    /// Automatically close the --ui helper window after N milliseconds (testing helper)
    #[arg(long, hide = true, global = true)]
    auto_close_ms: Option<u64>,

    /// Validate --ui startup without opening a graphical window (testing helper)
    #[arg(long, hide = true, global = true)]
    smoke_check: bool,

    /// Local inotify write-settle debounce window in milliseconds
    #[arg(long, global = true, default_value_t = 1500)]
    debounce_ms: u64,

    /// Box REST API base URL override (primarily for local integration testing)
    #[arg(long, global = true, default_value = DEFAULT_BOX_API_BASE_URL)]
    api_base_url: String,

    /// Box Upload API base URL override (primarily for local integration testing)
    #[arg(long, global = true, default_value = DEFAULT_BOX_UPLOAD_BASE_URL)]
    upload_base_url: String,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Verify Box authentication, token refresh, and API access inside the isolated state directory
    AuthTest(AuthTestArgs),
    /// Validate SQLite state, machine ID, sync root markers, autostart, and perform self-cleaning sweeps
    HealthCheck,
    /// Show running daemon sync status over Unix socket IPC
    Status(OutputArgs),
    /// Trigger an immediate sync pass over Unix socket IPC
    Sync(TargetRootArgs),
    /// Scan local folders (including LowFreqClone roots) and reconcile changes
    Scan(TargetRootArgs),
    /// Pause background syncing over Unix socket IPC
    Pause(OutputArgs),
    /// Resume background syncing over Unix socket IPC
    Resume(OutputArgs),
    /// Stop the running daemon cleanly over Unix socket IPC
    Quit(OutputArgs),
}

#[derive(Args, Debug)]
struct OutputArgs {
    /// Emit raw JSON response
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct TargetRootArgs {
    /// Optional sync_root ID to target (defaults to all enabled roots)
    #[arg(long)]
    root_id: Option<i64>,

    /// Emit raw JSON response
    #[arg(long)]
    json: bool,
}

#[derive(ValueEnum, Clone, Debug)]
enum ProviderKind {
    Native,
    Cli,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum CloudPresetArg {
    Standard,
    #[value(alias = "govcloud")]
    GovCloud,
}

impl From<CloudPresetArg> for BoxCloudPreset {
    fn from(arg: CloudPresetArg) -> Self {
        match arg {
            CloudPresetArg::Standard => BoxCloudPreset::Standard,
            CloudPresetArg::GovCloud => BoxCloudPreset::GovCloud,
        }
    }
}

#[derive(Args, Debug)]
struct AuthTestArgs {
    #[arg(long, value_enum, default_value_t = ProviderKind::Native)]
    provider: ProviderKind,

    /// Box cloud environment preset (`standard` or `govcloud` / `gov-cloud`)
    #[arg(long, value_enum)]
    cloud_preset: Option<CloudPresetArg>,

    /// Run interactive browser login flow before probing the Box API
    #[arg(long)]
    login: bool,

    /// Force an immediate token refresh before probing the Box API
    #[arg(long)]
    refresh: bool,

    /// Box OAuth2 Client ID (saves oauth_client.json inside <home>/auth/ when paired with --client-secret)
    #[arg(long)]
    client_id: Option<String>,

    /// Box OAuth2 Client Secret
    #[arg(long)]
    client_secret: Option<String>,

    /// OAuth2 Redirect URI override
    #[arg(long)]
    redirect_uri: Option<String>,

    /// Path to `@box/cli` binary when using --provider cli
    #[arg(long, default_value = "box")]
    box_bin: PathBuf,

    /// Box API base URL override (for testing)
    #[arg(long, default_value = DEFAULT_BOX_API_BASE_URL)]
    api_base_url: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let paths = AppPaths::resolve(cli.home.clone())?;

    if cli.ui {
        return exec_ui_helper(&paths, &cli);
    }

    match cli.command {
        Some(Commands::AuthTest(args)) => {
            init_stderr_tracing();
            run_auth_test(&paths, args).await
        }
        Some(Commands::HealthCheck) => {
            paths.ensure_dirs()?;
            init_daemon_logging(&paths, true)?;
            run_health_check(&paths).await
        }
        Some(Commands::Status(args)) => {
            run_ipc_command(&paths, IpcRequest::Status, args.json).await
        }
        Some(Commands::Sync(args)) => {
            run_ipc_command(
                &paths,
                IpcRequest::SyncNow {
                    root_id: args.root_id,
                },
                args.json,
            )
            .await
        }
        Some(Commands::Scan(args)) => {
            run_ipc_command(
                &paths,
                IpcRequest::Scan {
                    root_id: args.root_id,
                },
                args.json,
            )
            .await
        }
        Some(Commands::Pause(args)) => run_ipc_command(&paths, IpcRequest::Pause, args.json).await,
        Some(Commands::Resume(args)) => {
            run_ipc_command(&paths, IpcRequest::Resume, args.json).await
        }
        Some(Commands::Quit(args)) => run_ipc_command(&paths, IpcRequest::Quit, args.json).await,
        None => run_daemon_entrypoint(paths, &cli).await,
    }
}

async fn run_daemon_entrypoint(paths: AppPaths, cli: &Cli) -> Result<()> {
    paths.ensure_dirs()?;
    init_daemon_logging(&paths, true)?;
    let env = StartupEnvironment::from_host(paths.clone())?;

    let mut cfg = DaemonConfig::new(paths, env);
    cfg.enable_tray = !cli.no_tray;
    cfg.enable_notifications = !cli.no_notifications;
    cfg.use_live_mount_table = true;
    cfg.spawn_ui_on_startup = !cli.no_ui_on_startup
        && !cli.no_tray
        && (std::env::var_os("WAYLAND_DISPLAY").is_some() || std::env::var_os("DISPLAY").is_some());
    cfg.settle_debounce = Duration::from_millis(cli.debounce_ms.max(50));
    cfg.api_base_url = cli.api_base_url.clone();
    cfg.upload_base_url = cli.upload_base_url.clone();

    let handle = start_daemon(cfg).await?;
    let shutdown_tx = handle.shutdown_sender();
    let ctrl_socket = handle.socket_path.clone();
    tokio::spawn(async move {
        wait_for_termination_signal().await;
        tracing::info!(
            socket = %ctrl_socket.display(),
            "received termination signal; shutting down daemon"
        );
        let _ = shutdown_tx.send(true);
    });
    handle.wait().await;

    Ok(())
}

fn exec_ui_helper(paths: &AppPaths, cli: &Cli) -> Result<()> {
    let ui_bin = resolve_ui_binary_path();
    let mode_flag = if cli.recovery {
        "--recovery"
    } else if cli.conflicts {
        "--conflicts"
    } else if cli.folders {
        "--folders"
    } else {
        "--setup"
    };

    let mut cmd = std::process::Command::new(&ui_bin);
    cmd.arg("--home")
        .arg(paths.root())
        .arg(mode_flag)
        .arg("--api-base-url")
        .arg(&cli.api_base_url)
        .arg("--upload-base-url")
        .arg(&cli.upload_base_url);
    if let Some(ms) = cli.auto_close_ms {
        cmd.arg("--auto-close-ms").arg(ms.to_string());
    }
    if cli.smoke_check {
        cmd.arg("--smoke-check");
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = cmd.exec();
        bail!(
            "failed to exec openboxsync-ui helper at {}: {err}",
            ui_bin.display()
        );
    }

    #[cfg(not(unix))]
    {
        let status = cmd
            .status()
            .with_context(|| format!("failed to launch {}", ui_bin.display()))?;
        if !status.success() {
            bail!("openboxsync-ui exited with status {status}");
        }
        Ok(())
    }
}

async fn wait_for_termination_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn run_ipc_command(paths: &AppPaths, req: IpcRequest, as_json: bool) -> Result<()> {
    let sock = paths.socket_path();
    let resp = IpcClient::send(&sock, &req)
        .await
        .with_context(|| format!("failed to contact OpenBoxSync daemon at {}", sock.display()))?;

    if as_json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        if matches!(resp, IpcResponse::Error { .. }) {
            bail!("daemon returned an error");
        }
        return Ok(());
    }

    match resp {
        IpcResponse::Ok(IpcPayload::Status(status)) => {
            print_status(&status);
            Ok(())
        }
        IpcResponse::Ok(IpcPayload::Ack { message, status }) => {
            println!("{message}");
            print_status(&status);
            Ok(())
        }
        IpcResponse::Ok(IpcPayload::Pong { pid }) => {
            println!("OpenBoxSync daemon alive (PID {pid})");
            Ok(())
        }
        IpcResponse::Ok(other) => {
            println!("{}", serde_json::to_string_pretty(&other)?);
            Ok(())
        }
        IpcResponse::Error { code, message } => {
            bail!("daemon error [{code}]: {message}");
        }
    }
}

fn print_status(status: &DaemonStatus) {
    println!("OpenBoxSync Daemon Status ({UNOFFICIAL_NOTICE})");
    println!("  PID:              {}", status.pid);
    println!("  Uptime:           {}s", status.uptime_secs);
    println!("  State Root:       {}", status.state_root);
    println!(
        "  Phase:            {} (paused={})",
        status.phase.label(),
        status.paused
    );
    println!("  Auth Configured:  {}", status.auth_configured);
    println!("  Auth Health:      {:?}", status.auth_health);
    println!("  Autostart:        {}", status.autostart_enabled);
    println!("  Desktop Shortcut: {}", status.desktop_shortcut_enabled);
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
    println!("  Pending Conflicts:{}", status.pending_conflicts);
    if status.rejected_uploads_count > 0 {
        println!("  Skipped Uploads:  {}", status.rejected_uploads_count);
    }
    if let Some(ref last) = status.last_sync_at {
        println!("  Last Sync:        {last}");
    }
    if let Some(ref err) = status.last_error {
        println!("  Last Error:       {err}");
    }
    if !status.warnings.is_empty() {
        println!("  Warnings:");
        for warn in &status.warnings {
            println!("    - {warn}");
        }
    }
    if !status.recovery_issues.is_empty() {
        println!("  Recovery Issues:");
        for issue in &status.recovery_issues {
            println!("    - {issue:?}");
        }
    }
    if !status.roots.is_empty() {
        println!("  Sync Roots:");
        for r in &status.roots {
            println!(
                "    - [{}] {} (id={}, mode={:?}, inotify={}, tracked={}, path={})",
                if r.enabled { "enabled" } else { "disabled" },
                r.name,
                r.id,
                r.sync_mode,
                r.watched_by_inotify,
                r.tracked_items,
                r.effective_path
            );
        }
    }
}

fn init_stderr_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .try_init();
}

async fn run_health_check(paths: &AppPaths) -> Result<()> {
    let store = StateStore::open_in_app_paths(paths)?;
    let pragmas = store.pragma_status()?;
    let env = StartupEnvironment::from_host(paths.clone())?;
    let report = StartupValidator::validate(&store, &env, None, None).await?;

    println!("OpenBoxSync Health Check ({UNOFFICIAL_NOTICE})");
    println!("State Root:       {}", paths.root().display());
    println!("DB Path:          {}", paths.db_path().display());
    println!(
        "SQLite Pragmas:   journal_mode={}, auto_vacuum={}, foreign_keys={}",
        pragmas.journal_mode, pragmas.auto_vacuum, pragmas.foreign_keys
    );
    println!(
        "DB Integrity:     {}",
        if report.db_integrity_ok {
            "ok"
        } else {
            "FAILED"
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

    Ok(())
}

async fn run_auth_test(paths: &AppPaths, args: AuthTestArgs) -> Result<()> {
    paths.ensure_dirs()?;

    let explicit_preset = args.cloud_preset.map(BoxCloudPreset::from);

    let provider: Box<dyn AuthProvider> = match args.provider {
        ProviderKind::Native => {
            let client_path = paths.oauth_client_path();
            let config = match (args.client_id, args.client_secret) {
                (Some(id), Some(secret)) => {
                    let preset = explicit_preset.unwrap_or(BoxCloudPreset::Standard);
                    let cfg =
                        OAuth2ClientConfig::with_preset(id, secret, args.redirect_uri, preset);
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
                            Some(cfg.redirect_uri),
                            preset,
                        );
                        cfg.save(&client_path)?;
                        AuthModeConfig::native(preset, &cfg.endpoints())
                            .save(&paths.auth_mode_path())?;
                    }
                    cfg
                }
                _ => bail!("both --client-id and --client-secret must be provided together"),
            };

            let native = NativeOAuth2Provider::new(config, paths.oauth_tokens_path())?;
            if args.login {
                native.interactive_login(true).await?;
            }
            Box::new(native)
        }
        ProviderKind::Cli => {
            let preset = explicit_preset.unwrap_or(BoxCloudPreset::Standard);
            if explicit_preset.is_some() || args.login {
                AuthModeConfig::cli(args.box_bin.clone(), preset, &preset.endpoints())
                    .save(&paths.auth_mode_path())?;
            }
            let mut cfg = BoxCliConfig::new(paths.root());
            cfg.bin_path = args.box_bin;
            let cli_provider = BoxCliBridgeProvider::new(cfg);
            if args.login {
                cli_provider.interactive_login().await?;
            }
            Box::new(cli_provider)
        }
    };

    let token = if args.refresh {
        provider.force_refresh().await?
    } else {
        provider.access_token().await?
    };

    let (effective_api_url, _) =
        resolve_configured_api_urls(paths, &args.api_base_url, DEFAULT_BOX_UPLOAD_BASE_URL);
    let report = probe_box_api(&effective_api_url, &token).await?;
    let enterprise = report
        .user
        .enterprise
        .as_ref()
        .map(|e| e.name.as_str())
        .unwrap_or("Personal / None");

    println!("Provider:       {}", provider.provider_name());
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_cloud_preset_accepts_both_govcloud_and_gov_cloud() {
        for raw in ["govcloud", "gov-cloud"] {
            let parsed =
                Cli::try_parse_from(["openboxsync", "auth-test", "--cloud-preset", raw]).unwrap();
            let Some(Commands::AuthTest(args)) = parsed.command else {
                panic!("expected AuthTest subcommand");
            };
            assert_eq!(args.cloud_preset, Some(CloudPresetArg::GovCloud));
        }
    }
}
