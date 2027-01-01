mod cli;
#[cfg(target_os = "linux")]
mod runtime_exe;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use cli::{
    decode_and_resolve_cli_path, print_status, run_activity_command, run_adopt_command,
    run_alerts_command, run_analyze_root_command, run_auth_test_command, run_badges_command,
    run_bandwidth_command, run_cache_command, run_circuit_breaker_command, run_cloud_here_command,
    run_config_command, run_conflicts_command, run_deselect_subtree_command,
    run_diagnostics_command, run_disks_command, run_health_check, run_ignore_command,
    run_include_subtree_command, run_ipc_command, run_ls_command, run_make_online_only_command,
    run_metrics_command, run_open_web_command, run_pin_command, run_query_badges_command,
    run_recipe_command, run_recovery_command, run_refresh_command, run_rename_root_command,
    run_report_command, run_restore_command, run_restore_local_command, run_restore_split,
    run_roots_command, run_service_command, run_setup_command, run_share_command,
    run_share_link_command, run_status_command, run_sync_command, run_unsync_command,
    run_update_command, ActivityCommandArgs, AdoptArgs, AlertsCommandArgs, AnalyzeRootArgs,
    AuthTestCommandArgs, BadgesCommandArgs, BandwidthCommandArgs, CacheCommandArgs,
    CircuitBreakerArgs, CloudHereArgs, ConfigCommandArgs, ConflictsCommandArgs,
    DeselectSubtreeArgs, DiagnosticsCommandArgs, DisksCommandArgs, IgnoreCommandArgs,
    IncludeSubtreeArgs, LsCommandArgs, MetricsCommandArgs, OpenWebArgs, OutputArgs, PinPathsArgs,
    QueryBadgesArgs, RecipeCommandArgs, RecoveryCommandArgs, RefreshPathsArgs, RenameRootArgs,
    ReportCommandArgs, RestoreCommandArgs, RestoreSplitArgs, RootsCommandArgs, ServiceCommandArgs,
    ServiceRuntimeContext, SetupCommandArgs, SetupRuntimeContext, ShareCommandArgs, ShareLinkArgs,
    StatusCommandArgs, SubtreePathArgs, TargetRootArgs, UnsyncPathsArgs, UpdateCommandArgs,
};
use mimalloc::MiMalloc;
use openboxsync_core::box_api::{DEFAULT_BOX_API_BASE_URL, DEFAULT_BOX_UPLOAD_BASE_URL};
use openboxsync_core::ipc::{is_socket_alive, IpcRequest};
use openboxsync_core::logging::{init_daemon_logging_with_format, LogFormat};
use openboxsync_core::paths::{
    ensure_not_running_as_root, format_state_root_permission_hint,
    format_system_admin_permission_hint, is_headless_environment, is_system_mode_enabled,
    spawn_detached_daemon, AppPaths, DetachedDaemonLaunch, RealUserHome,
};
use openboxsync_core::startup::StartupEnvironment;
use openboxsync_core::UNOFFICIAL_NOTICE;
use openboxsync_daemon::daemon::{
    resolve_ui_binary_path, start_daemon, DaemonConfig, DaemonError, DaemonHandle,
};
use openboxsync_daemon::ipc_server::IpcServerError;
use openboxsync_daemon::notifications::{DesktopNotifier, NotificationUrgency, Notifier};
use std::path::PathBuf;
use std::time::Duration;

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[derive(Parser, Debug)]
#[command(
    name = "openboxsync",
    version = openboxsync_core::APP_VERSION,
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
    adopt: bool,

    /// Open temporary popup listing unsynced Box cloud folders at a synced directory
    #[arg(long, global = true)]
    cloud_here: bool,

    #[arg(long, global = true)]
    conflicts: bool,

    #[arg(long, global = true)]
    recovery: bool,

    /// Internal target path or `file://` URI forwarded to `openboxsync-ui`
    #[arg(long, hide = true, global = true, allow_hyphen_values = true)]
    target_path: Option<String>,

    /// Run purely headless (disables D-Bus tray, desktop notifications, and automatic `--ui` launches; also auto-enabled when `DISPLAY` & `WAYLAND_DISPLAY` are unset or `OPENBOXSYNC_HEADLESS=1`)
    #[arg(long, global = true)]
    headless: bool,

    /// Run isolated multi-user read-only backup profile (`/var/lib/openboxsync` when `--home` is omitted)
    #[arg(long, global = true)]
    system: bool,

    /// Log output format (`compact` or `json`; also configurable via `OPENBOXSYNC_LOG_FORMAT`)
    #[arg(long, global = true)]
    log_format: Option<String>,

    /// Maximum upload bandwidth in KiB/s (`0` = unlimited)
    #[arg(long, global = true)]
    max_upload_kbps: Option<u64>,

    /// Maximum download bandwidth in KiB/s (`0` = unlimited)
    #[arg(long, global = true)]
    max_download_kbps: Option<u64>,

    /// Periodic scan interval in seconds for `LowFreqClone` and `BackupUploadOnly` roots
    #[arg(long, global = true)]
    low_freq_interval_secs: Option<u64>,

    /// Disable StatusNotifierItem system tray registration (headless mode)
    #[arg(long, global = true)]
    no_tray: bool,

    /// Disable FreeDesktop desktop notifications
    #[arg(long, global = true)]
    no_notifications: bool,

    /// Do not automatically open --ui on first-run or recovery startup
    #[arg(long, global = true)]
    no_ui_on_startup: bool,

    /// Internal post-upgrade flag to open --ui once the upgraded daemon finishes booting
    #[arg(long, hide = true, global = true)]
    open_ui_on_startup: bool,

    /// Do not automatically start the background sync daemon when launching --ui
    #[arg(long, hide = true, global = true)]
    no_auto_start_daemon: bool,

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

    /// Optional target directory or `file://` URI when launching UI views (`--folders`, `--cloud-here`, `--adopt`)
    #[arg(hide = true)]
    ui_targets: Vec<String>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Verify Box authentication, token refresh, and API access (OAuth2, manual code, CLI, CCG, or JWT)
    AuthTest(AuthTestCommandArgs),
    /// Non-interactive first-run initialization (headless/SSH parity for Setup Wizard)
    Setup(SetupCommandArgs),
    /// List files and folders inside a Box cloud directory (`"0"` = All Files)
    Ls(LsCommandArgs),
    /// List, add, move, remove, switch mode, or set priority of configured Box sync roots
    Roots(RootsCommandArgs),
    /// Perform a one-way, SHA-1-verified, resumable restore from a Box folder into a local directory
    Restore(RestoreCommandArgs),
    /// Rejoin or verify a split oversized backup file from a local `.openboxsync-split/` directory or `box:<FOLDER_ID>`
    RestoreSplit(RestoreSplitArgs),
    /// Skip/deselect a specific subfolder or file locally while keeping it safe on Box
    DeselectSubtree(DeselectSubtreeArgs),
    /// List or resolve pending large (`>= 500 MB`) file conflicts
    Conflicts(ConflictsCommandArgs),
    /// Inspect or apply safety recovery actions (`accept-new-machine-id`, `relink-root`, `recreate-root-marker`, `disable-root`, `revalidate`, `clear-circuit-breaker`)
    Recovery(RecoveryCommandArgs),
    /// Install, uninstall, or inspect the `systemd --user` (or `--system`) background service unit
    Service(ServiceCommandArgs),
    /// Configure, verify, test, and inspect Box-independent error alert emails and daily reminders
    Alerts(AlertsCommandArgs),
    /// Show, send on demand, or schedule weekly backup status report emails (default Mon 07:00 local time)
    Report(ReportCommandArgs),
    /// Inspect health of local disks holding synced folders, cache, or records (or acknowledge warnings)
    Disks(DisksCommandArgs),
    /// Manage opt-in privacy-safe Prometheus / OpenMetrics textfile export (`status|enable|disable|show`)
    Metrics(MetricsCommandArgs),
    /// Export or validate/import a versioned non-secret settings profile JSON
    Config(ConfigCommandArgs),
    /// Export tiny plain-text machine reconstruction recipes (Conda, pip, editor extensions, Git remotes, OS packages) with zero secrets
    Recipe(RecipeCommandArgs),
    /// Export a privacy-scrubbed diagnostic `.zip` bundle for troubleshooting
    Diagnostics(DiagnosticsCommandArgs),
    /// Search and filter sync activity, uploads, downloads, skipped files, and errors (or retry failed items)
    Activity(ActivityCommandArgs),
    /// View or set upload/download bandwidth limits and low-frequency scan interval
    #[command(visible_alias = "throttle")]
    Bandwidth(BandwidthCommandArgs),
    /// Validate SQLite state, machine ID, sync root markers, autostart, and perform self-cleaning sweeps
    HealthCheck,
    /// Show running daemon sync status (or `--check` monitoring exit codes) over Unix socket IPC
    Status(StatusCommandArgs),
    /// Trigger an immediate sync pass over Unix socket IPC
    Sync(TargetRootArgs),
    /// Scan local folders (including LowFreqClone roots) and reconcile changes
    Scan(TargetRootArgs),
    /// Pause background syncing over Unix socket IPC
    Pause(OutputArgs),
    /// Resume background syncing over Unix socket IPC
    Resume(OutputArgs),
    /// Manage the Online-Only hydration cache (status, limits, location, or immediate purge)
    Cache(CacheCommandArgs),
    /// Keep file(s) or folder(s) offline (pins Online-Only items, or restores carved-out Online-Only subfolders to local sync)
    Pin(PinPathsArgs),
    /// Make file(s) or folder(s) Online-Only (unpins Online-Only items, or converts synced subfolders to 0 B Online-Only)
    Unpin(PinPathsArgs),
    /// Unsync file(s) or folder(s) from this PC while keeping them untouched on Box
    Unsync(UnsyncPathsArgs),
    /// List Box cloud folders at a synced directory that are not currently synced to this PC (or re-include one)
    CloudHere(CloudHereArgs),
    /// Refresh specific synced folder(s) or item(s) against Box (or trigger a sync when no paths are given)
    Refresh(RefreshPathsArgs),
    /// Copy (or create) Box shared link(s) for synced file(s) or folder(s), uploading unsynced local items first
    ShareLink(ShareLinkArgs),
    /// Open synced file(s) or folder(s) directly on the Box website (capped at 5 tabs to prevent tab bombs)
    OpenWeb(OpenWebArgs),
    /// View or configure Box link-sharing preferences (`default-access`)
    Share(ShareCommandArgs),
    /// Query status badges (and recursive folder roll-ups) for one or more local paths
    #[command(alias = "path-badges")]
    QueryBadges(QueryBadgesArgs),
    /// Install, remove, or inspect opt-in file manager status badges & context menus
    Badges(BadgesCommandArgs),
    /// Adopt a pre-populated local directory into Box sync (read-only --dry-run preview or execute)
    Adopt(AdoptArgs),
    /// Convert a synced subfolder inside an ActiveTwoWay/LowFreqClone root into a 0 B Online-Only FUSE mount
    MakeOnlineOnly(SubtreePathArgs),
    /// Restore a carved-out Online-Only subfolder back into regular local sync inside its parent root
    RestoreLocal(SubtreePathArgs),
    /// Re-include a previously excluded subfolder inside a configured sync root
    IncludeSubtree(IncludeSubtreeArgs),
    /// Rename (or move) an Online-Only FUSE root cleanly via unmount -> Box PUT -> local rename -> remount
    RenameRoot(RenameRootArgs),
    /// Review or resolve a tripped mass-deletion circuit breaker (`status`, `approve`, `restore`, or `skip`)
    CircuitBreaker(CircuitBreakerArgs),
    /// Manage global and per-folder ignore patterns, presets, and live path testing
    Ignore(IgnoreCommandArgs),
    /// Inspect heavy, high-file-count, or build/cache subfolders tracked locally in under 50 ms
    AnalyzeRoot(AnalyzeRootArgs),
    /// Check GitHub Releases for a newer OpenBoxSync AppImage or perform a SHA-256-verified in-place self-upgrade
    Update(UpdateCommandArgs),
    /// Stop the running daemon cleanly over Unix socket IPC
    Quit(OutputArgs),
}

#[cfg(unix)]
fn raise_open_file_limit() {
    const TARGET_SOFT_NOFILE: libc::rlim_t = 65_536;
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `lim` is a valid stack-allocated `libc::rlimit`.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } == 0 {
        let target = if lim.rlim_max == libc::RLIM_INFINITY {
            TARGET_SOFT_NOFILE
        } else {
            lim.rlim_max.min(TARGET_SOFT_NOFILE)
        };
        if lim.rlim_cur < target {
            lim.rlim_cur = target;
            // Best-effort bump; ignore permission/limit errors cleanly.
            let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) };
        }
    }
}

#[cfg(not(unix))]
fn raise_open_file_limit() {}

#[cfg(windows)]
fn detach_owned_console_if_gui_launch() {
    use windows_sys::Win32::System::Console::{FreeConsole, GetConsoleProcessList};
    let mut pids = [0u32; 2];
    // SAFETY: `pids` is a valid stack buffer of length 2.
    let count = unsafe { GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32) };
    // When double-clicked from Explorer, autostarted from HKCU\...\Run, or launched via Task
    // Scheduler (not from an interactive terminal), Windows allocates a blank console shared by
    // only our own PID (`count == 1`). Freeing it closes the blank window while preserving full
    // stdout/stderr whenever run from PowerShell or cmd.exe.
    if count == 1 {
        // SAFETY: detaching our own unshared console is safe; daemon logs go to `<state_root>/logs`.
        unsafe {
            let _ = FreeConsole();
        }
    }
}

/// Caps Tokio async worker threads for the background sync daemon so high-core servers (32-128+
/// threads) do not spawn dozens of idle runtime threads and glibc malloc arenas for a 4-8 stream
/// network I/O workload.
fn daemon_tokio_worker_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(2, 4)
}

extern "C" {
    fn mi_collect(force: bool);
}

static MIMALLOC_TRIM_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

thread_local! {
    static WORKER_LAST_MIMALLOC_TRIM_EPOCH: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn trim_mimalloc_heap(force: bool) {
    // `mi_collect` only collects the calling thread's mimalloc heap (`theap`); bumping
    // `MIMALLOC_TRIM_EPOCH` on forced purges ensures every Tokio worker thread also purges
    // retained segments the next time it parks idle (`on_thread_park`).
    if force {
        let epoch = MIMALLOC_TRIM_EPOCH
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .wrapping_add(1);
        WORKER_LAST_MIMALLOC_TRIM_EPOCH.with(|cell| cell.set(epoch));
    }
    // SAFETY: `mi_collect` is a thread-safe mimalloc C maintenance routine linked via `MiMalloc`.
    unsafe { mi_collect(force) };
}

fn maybe_trim_mimalloc_on_worker_park() {
    let target = MIMALLOC_TRIM_EPOCH.load(std::sync::atomic::Ordering::Relaxed);
    if target == 0 {
        return;
    }
    WORKER_LAST_MIMALLOC_TRIM_EPOCH.with(|cell| {
        if cell.get() != target {
            cell.set(target);
            // SAFETY: `mi_collect` is thread-safe and collects this worker thread's heap.
            unsafe { mi_collect(true) };
        }
    });
}

const LEFTOVER_WORK_TIMEOUT: Duration = Duration::from_secs(3);

fn main() -> Result<()> {
    openboxsync_core::reconciler::register_allocator_trim_hook(trim_mimalloc_heap);
    raise_open_file_limit();
    end_quietly_without_reader();

    let cli = Cli::parse();
    let system_mode = is_system_mode_enabled(cli.system);
    let headless_mode = system_mode || is_headless_environment(cli.headless);
    let log_format =
        LogFormat::resolve(cli.log_format.as_deref()).map_err(|e| anyhow::anyhow!(e))?;

    if !system_mode {
        ensure_not_running_as_root()?;
    }
    let paths = AppPaths::resolve_for_mode(cli.home.clone(), system_mode)?;

    if cli.smoke_check && !cli.has_explicit_ui_flag() && cli.command.is_none() {
        println!(
            "openboxsync smoke-check ok (version={}, arch={})",
            openboxsync_core::APP_VERSION,
            std::env::consts::ARCH
        );
        return Ok(());
    }

    // On Linux AppImage daemon launches, leave the FUSE AppImage mount BEFORE building the Tokio
    // multi-thread runtime (so exec() happens cleanly single-threaded), and ONLY after probing
    // whether a live daemon is already serving `run.sock` (so UI re-activation never copies/execs).
    #[cfg(target_os = "linux")]
    if cli.command.is_none() && !cli.has_explicit_ui_flag() && cli.ui_targets.is_empty() {
        let has_graphical_display = openboxsync_core::paths::has_graphical_display(headless_mode);

        #[cfg(windows)]
        if !headless_mode && !system_mode && !cli.no_tray && has_graphical_display {
            detach_owned_console_if_gui_launch();
        }
        let live_socket_for_ui =
            should_open_ui_when_already_running(&cli, headless_mode, has_graphical_display)
                && std::os::unix::net::UnixStream::connect(paths.socket_path()).is_ok();
        if !live_socket_for_ui && paths.ensure_dirs_for_mode(system_mode).is_ok() {
            runtime_exe::leave_package_mount(&paths);
        }
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(daemon_tokio_worker_threads())
        .max_blocking_threads(16)
        .thread_stack_size(4 * 1024 * 1024)
        .thread_keep_alive(Duration::from_secs(10))
        .on_thread_park(maybe_trim_mimalloc_on_worker_park)
        .enable_all()
        .build()
        .context("failed to build Tokio runtime")?;
    // Heap-allocate the top-level future so Windows' 1 MiB default main-thread stack never
    // carries large async state machines in unoptimized debug builds.
    run_to_end(
        rt,
        Box::pin(async_main(
            cli,
            paths,
            system_mode,
            headless_mode,
            log_format,
        )),
    )
}

/// In `openboxsync activity | head` nobody reads the rest. That is no error to report.
fn end_quietly_without_reader() {
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        let is_closed_pipe = panic
            .payload()
            .downcast_ref::<String>()
            .is_some_and(|text| {
                text.starts_with("failed printing to stdout")
                    && (text.ends_with("(os error 32)") || text.ends_with("(os error 232)"))
            });
        if is_closed_pipe && std::thread::current().name() == Some("main") {
            std::process::exit(0);
        }
        report(panic);
    }));
}

/// Does not wait long for file or network work that is still going on after the end of `future`.
/// Reading a huge file, or asking a network that is already down, can take minutes, and the next
/// start copes with work that was cut off anywhere.
fn run_to_end<T>(rt: tokio::runtime::Runtime, future: impl std::future::Future<Output = T>) -> T {
    let result = rt.block_on(future);
    rt.shutdown_timeout(LEFTOVER_WORK_TIMEOUT);
    result
}

async fn async_main(
    cli: Cli,
    paths: AppPaths,
    system_mode: bool,
    headless_mode: bool,
    log_format: LogFormat,
) -> Result<()> {
    if cli.has_explicit_ui_flag() {
        if system_mode {
            bail!("`--ui` cannot be combined with `--system`; open `--ui` as your regular desktop user to view read-only system backup status");
        }
        return Box::pin(exec_ui_helper(&paths, &cli)).await;
    }
    if cli.command.is_none() && !cli.ui_targets.is_empty() {
        use clap::CommandFactory;
        Cli::command()
            .error(
                clap::error::ErrorKind::InvalidSubcommand,
                format!("unrecognized subcommand '{}'", cli.ui_targets[0]),
            )
            .exit();
    }

    // Box every subcommand future so `async_main`'s own state machine stays tiny (< 32 KiB)
    // instead of summing every subcommand's unoptimized debug future onto the main thread stack.
    let state_root_for_hint = paths.root().to_path_buf();
    let res = match cli.command {
        Some(Commands::AuthTest(args)) => {
            init_stderr_tracing();
            Box::pin(run_auth_test_command(
                &paths,
                system_mode,
                headless_mode,
                args,
            ))
            .await
        }
        Some(Commands::Setup(args)) => {
            init_stderr_tracing();
            Box::pin(run_setup_command(
                SetupRuntimeContext {
                    paths: &paths,
                    system_mode,
                    headless_mode,
                    api_base_url: &cli.api_base_url,
                    upload_base_url: &cli.upload_base_url,
                    max_upload_kbps: cli.max_upload_kbps,
                    max_download_kbps: cli.max_download_kbps,
                    low_freq_interval_secs: cli.low_freq_interval_secs,
                },
                args,
            ))
            .await
        }
        Some(Commands::Ls(args)) => {
            Box::pin(run_ls_command(
                &paths,
                system_mode,
                &cli.api_base_url,
                &cli.upload_base_url,
                args,
            ))
            .await
        }
        Some(Commands::Roots(args)) => {
            Box::pin(run_roots_command(
                &paths,
                system_mode,
                &cli.api_base_url,
                &cli.upload_base_url,
                args,
            ))
            .await
        }
        Some(Commands::Restore(args)) => {
            Box::pin(run_restore_command(
                &paths,
                system_mode,
                &cli.api_base_url,
                &cli.upload_base_url,
                cli.max_download_kbps,
                args,
            ))
            .await
        }
        Some(Commands::RestoreSplit(args)) => {
            Box::pin(run_restore_split(
                &paths,
                system_mode,
                &cli.api_base_url,
                &cli.upload_base_url,
                args,
            ))
            .await
        }
        Some(Commands::DeselectSubtree(args)) => {
            Box::pin(run_deselect_subtree_command(
                &paths,
                system_mode,
                &cli.api_base_url,
                &cli.upload_base_url,
                args,
            ))
            .await
        }
        Some(Commands::Conflicts(args)) => {
            Box::pin(run_conflicts_command(
                &paths,
                system_mode,
                &cli.api_base_url,
                &cli.upload_base_url,
                args,
            ))
            .await
        }
        Some(Commands::Recovery(args)) => {
            Box::pin(run_recovery_command(&paths, system_mode, args)).await
        }
        Some(Commands::Service(args)) => run_service_command(
            ServiceRuntimeContext {
                paths: &paths,
                system_mode,
                log_format,
                max_upload_kbps: cli.max_upload_kbps,
                max_download_kbps: cli.max_download_kbps,
            },
            args,
        ),
        Some(Commands::Alerts(args)) => {
            Box::pin(run_alerts_command(
                &paths,
                system_mode,
                headless_mode,
                &cli.api_base_url,
                args,
            ))
            .await
        }
        Some(Commands::Report(args)) => {
            Box::pin(run_report_command(&paths, system_mode, headless_mode, args)).await
        }
        Some(Commands::Disks(args)) => Box::pin(run_disks_command(&paths, system_mode, args)).await,
        Some(Commands::Metrics(args)) => {
            let allow_default_sys_fallback = cli.home.is_none()
                && std::env::var_os("APPIMAGE").is_none()
                && !paths.root().extension().is_some_and(|e| e == "home")
                && std::env::var_os("OPENBOXSYNC_HOME").is_none()
                && std::env::var_os("BOXSYNC_HOME").is_none();
            Box::pin(run_metrics_command(
                &paths,
                system_mode,
                allow_default_sys_fallback,
                args,
            ))
            .await
        }
        Some(Commands::Config(args)) => {
            Box::pin(run_config_command(&paths, system_mode, args)).await
        }
        Some(Commands::Recipe(args)) => {
            Box::pin(run_recipe_command(&paths, system_mode, args)).await
        }
        Some(Commands::Diagnostics(args)) => {
            Box::pin(run_diagnostics_command(&paths, system_mode, args)).await
        }
        Some(Commands::Activity(args)) => {
            Box::pin(run_activity_command(&paths, system_mode, args)).await
        }
        Some(Commands::Bandwidth(args)) => {
            Box::pin(run_bandwidth_command(&paths, system_mode, args)).await
        }
        Some(Commands::HealthCheck) => {
            paths.ensure_dirs_for_mode(system_mode)?;
            init_daemon_logging_with_format(&paths, true, log_format)?;
            Box::pin(run_health_check(&paths)).await
        }
        Some(Commands::Status(args)) => {
            let allow_default_sys_fallback = cli.home.is_none()
                && std::env::var_os("APPIMAGE").is_none()
                && !paths.root().extension().is_some_and(|e| e == "home")
                && std::env::var_os("OPENBOXSYNC_HOME").is_none()
                && std::env::var_os("BOXSYNC_HOME").is_none();
            Box::pin(run_status_command(
                &paths,
                system_mode,
                allow_default_sys_fallback,
                args,
                print_status,
            ))
            .await
        }
        Some(Commands::Sync(args)) => {
            Box::pin(run_sync_command(
                &paths,
                args,
                cli.no_notifications,
                headless_mode,
            ))
            .await
        }
        Some(Commands::Scan(args)) => {
            Box::pin(run_ipc_command(
                &paths,
                IpcRequest::Scan {
                    root_id: args.root_id,
                },
                args.json,
            ))
            .await
        }
        Some(Commands::Pause(args)) => {
            Box::pin(run_ipc_command(&paths, IpcRequest::Pause, args.json)).await
        }
        Some(Commands::Resume(args)) => {
            Box::pin(run_ipc_command(&paths, IpcRequest::Resume, args.json)).await
        }
        Some(Commands::Cache(args)) => Box::pin(run_cache_command(&paths, args)).await,
        Some(Commands::Pin(args)) => {
            Box::pin(run_pin_command(
                &paths,
                args,
                true,
                cli.no_notifications,
                headless_mode,
            ))
            .await
        }
        Some(Commands::Unpin(args)) => {
            Box::pin(run_pin_command(
                &paths,
                args,
                false,
                cli.no_notifications,
                headless_mode,
            ))
            .await
        }
        Some(Commands::Unsync(args)) => {
            Box::pin(run_unsync_command(
                &paths,
                args,
                cli.no_notifications,
                headless_mode,
            ))
            .await
        }
        Some(Commands::CloudHere(args)) => Box::pin(run_cloud_here_command(&paths, args)).await,
        Some(Commands::Refresh(args)) => {
            Box::pin(run_refresh_command(
                &paths,
                args,
                cli.no_notifications,
                headless_mode,
            ))
            .await
        }
        Some(Commands::ShareLink(args)) => {
            Box::pin(run_share_link_command(
                &paths,
                args,
                cli.no_notifications,
                headless_mode,
            ))
            .await
        }
        Some(Commands::OpenWeb(args)) => {
            Box::pin(run_open_web_command(
                &paths,
                args,
                cli.no_notifications,
                headless_mode,
            ))
            .await
        }
        Some(Commands::Share(args)) => Box::pin(run_share_command(&paths, system_mode, args)).await,
        Some(Commands::QueryBadges(args)) => Box::pin(run_query_badges_command(&paths, args)).await,
        Some(Commands::Badges(args)) => Box::pin(run_badges_command(&paths, args)).await,
        Some(Commands::Adopt(args)) => Box::pin(run_adopt_command(&paths, args)).await,
        Some(Commands::MakeOnlineOnly(args)) => {
            Box::pin(run_make_online_only_command(
                &paths,
                args,
                cli.no_notifications,
                headless_mode,
            ))
            .await
        }
        Some(Commands::RestoreLocal(args)) => {
            Box::pin(run_restore_local_command(
                &paths,
                args,
                cli.no_notifications,
                headless_mode,
            ))
            .await
        }
        Some(Commands::IncludeSubtree(args)) => {
            Box::pin(run_include_subtree_command(&paths, args)).await
        }
        Some(Commands::RenameRoot(args)) => Box::pin(run_rename_root_command(&paths, args)).await,
        Some(Commands::CircuitBreaker(args)) => {
            Box::pin(run_circuit_breaker_command(&paths, system_mode, args)).await
        }
        Some(Commands::Ignore(args)) => {
            Box::pin(run_ignore_command(&paths, system_mode, args)).await
        }
        Some(Commands::AnalyzeRoot(args)) => {
            Box::pin(run_analyze_root_command(&paths, system_mode, args)).await
        }
        Some(Commands::Update(args)) => {
            Box::pin(run_update_command(&paths, system_mode, args)).await
        }
        Some(Commands::Quit(args)) => {
            Box::pin(run_ipc_command(&paths, IpcRequest::Quit, args.json)).await
        }
        None => {
            Box::pin(run_daemon_entrypoint(
                paths,
                &cli,
                system_mode,
                headless_mode,
                log_format,
            ))
            .await
        }
    };
    res.map_err(|e| attach_permission_hint(e, &state_root_for_hint, system_mode))
}

fn is_permission_denied_anyhow(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>() {
            return io_err.kind() == std::io::ErrorKind::PermissionDenied;
        }
        let msg = cause.to_string().to_ascii_lowercase();
        msg.contains("permission denied")
            || msg.contains("operation not permitted")
            || msg.contains("readonly database")
            || msg.contains("unable to open database file")
    })
}

fn attach_permission_hint(
    err: anyhow::Error,
    state_root: &std::path::Path,
    system_mode: bool,
) -> anyhow::Error {
    if is_permission_denied_anyhow(&err) {
        let hint = if system_mode {
            format_system_admin_permission_hint(state_root)
        } else {
            format_state_root_permission_hint(state_root)
        };
        if err.to_string().contains(&hint) {
            err
        } else {
            err.context(hint)
        }
    } else {
        err
    }
}

impl Cli {
    fn has_explicit_ui_flag(&self) -> bool {
        self.ui
            || self.setup
            || self.folders
            || self.adopt
            || self.cloud_here
            || self.conflicts
            || self.recovery
    }

    fn effective_ui_target_raw(&self) -> Option<&str> {
        self.target_path
            .as_deref()
            .or_else(|| self.ui_targets.first().map(|s| s.as_str()))
    }
}

fn should_auto_start_daemon_for_ui(cli: &Cli) -> bool {
    !cli.smoke_check && cli.auto_close_ms.is_none() && !cli.no_auto_start_daemon
}

fn should_open_ui_when_already_running(
    cli: &Cli,
    headless_mode: bool,
    has_graphical_display: bool,
) -> bool {
    !headless_mode && !cli.no_tray && !cli.no_ui_on_startup && has_graphical_display
}

async fn run_daemon_entrypoint(
    paths: AppPaths,
    cli: &Cli,
    system_mode: bool,
    headless_mode: bool,
    log_format: LogFormat,
) -> Result<()> {
    let has_graphical_display = openboxsync_core::paths::has_graphical_display(headless_mode);

    #[cfg(windows)]
    if !headless_mode && !system_mode && !cli.no_tray && has_graphical_display {
        detach_owned_console_if_gui_launch();
    }

    // Deterministic activation: if the user launches the AppImage / `openboxsync` directly in a
    // desktop session while the background daemon is already active, open the UI window connected
    // to the running daemon instead of failing with AlreadyRunning.
    if should_open_ui_when_already_running(cli, headless_mode, has_graphical_display)
        && is_socket_alive(&paths.socket_path()).await
    {
        return exec_ui_helper(&paths, cli).await;
    }

    paths
        .ensure_dirs_for_mode(system_mode)
        .map_err(|e| attach_permission_hint(e.into(), paths.root(), system_mode))?;
    init_daemon_logging_with_format(&paths, true, log_format)
        .map_err(|e| attach_permission_hint(e.into(), paths.root(), system_mode))?;
    let env = StartupEnvironment::from_host(paths.clone())?;

    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.headless_mode = headless_mode;
    cfg.system_mode = system_mode;
    cfg.enable_tray = !headless_mode && !cli.no_tray;
    cfg.enable_notifications = !headless_mode && !cli.no_notifications;
    cfg.use_live_mount_table = true;
    cfg.enable_background_update_checks = !system_mode;
    cfg.enable_background_disk_health_checks = true;
    cfg.spawn_ui_on_startup =
        !headless_mode && !cli.no_ui_on_startup && !cli.no_tray && has_graphical_display;
    cfg.force_spawn_ui_on_startup =
        cli.open_ui_on_startup && !headless_mode && has_graphical_display;
    let mut extra_relaunch = Vec::new();
    if cli.headless {
        extra_relaunch.push("--headless".to_string());
    }
    if let Some(ref fmt) = cli.log_format {
        extra_relaunch.push("--log-format".to_string());
        extra_relaunch.push(fmt.clone());
    }
    if cli.debounce_ms != 1500 {
        extra_relaunch.push("--debounce-ms".to_string());
        extra_relaunch.push(cli.debounce_ms.to_string());
    }
    cfg.relaunch_extra_cli_args = extra_relaunch;
    cfg.settle_debounce = Duration::from_millis(cli.debounce_ms.max(50));
    cfg.initial_max_upload_kbps = cli.max_upload_kbps;
    cfg.initial_max_download_kbps = cli.max_download_kbps;
    cfg.initial_low_freq_scan_interval_secs = cli.low_freq_interval_secs;
    if let Some(secs) = cli.low_freq_interval_secs {
        cfg.low_freq_check_interval = cfg
            .low_freq_check_interval
            .min(Duration::from_secs(secs.max(1)));
    }
    cfg.api_base_url = cli.api_base_url.clone();
    cfg.upload_base_url = cli.upload_base_url.clone();

    // Register SIGTERM/SIGINT signal handlers BEFORE `start_daemon` mounts FUSE roots or runs
    // startup validation so an early stop signal unmounts cleanly and removes `run.sock`.
    let (ext_shutdown_tx, ext_shutdown_rx) = tokio::sync::watch::channel(false);
    let ctrl_socket = paths.socket_path();
    let termination_signal = termination_signal();
    tokio::spawn(async move {
        termination_signal.await;
        tracing::info!(
            socket = %ctrl_socket.display(),
            "received termination signal; shutting down daemon"
        );
        let _ = ext_shutdown_tx.send(true);
    });
    cfg.external_shutdown_rx = Some(ext_shutdown_rx);

    let started = if headless_mode {
        start_daemon(cfg).await
    } else {
        start_until_it_works(cfg).await
    };
    let is_running_already = matches!(
        started,
        Err(DaemonError::IpcServer(IpcServerError::AlreadyRunning(_)))
    );
    if is_running_already
        && should_open_ui_when_already_running(cli, headless_mode, has_graphical_display)
    {
        // Two starts at nearly the same time, for example at login and by a click.
        return exec_ui_helper(&paths, cli).await;
    }
    let handle = started.map_err(|e| {
        tracing::error!(error = %e, "OpenBoxSync could not start");
        attach_permission_hint(e.into(), paths.root(), system_mode)
    })?;
    handle.wait().await;

    Ok(())
}

/// A service is started again by the system. On a desktop nobody does that, and nobody would see
/// the error: the user is told once, and the program goes on trying, because a full disk or a
/// drive that is not connected yet often solves itself.
async fn start_until_it_works(cfg: DaemonConfig) -> Result<DaemonHandle, DaemonError> {
    const LONGEST_WAIT: Duration = Duration::from_secs(60);
    let mut wait = Duration::from_secs(2);
    let mut was_told = false;
    loop {
        let err = match Box::pin(start_daemon(cfg.clone())).await {
            Err(DaemonError::IpcServer(err @ IpcServerError::AlreadyRunning(_))) => {
                return Err(err.into())
            }
            Err(err) => err,
            Ok(handle) => return Ok(handle),
        };
        tracing::error!(error = %err, "OpenBoxSync could not start; trying again soon");
        eprintln!("OpenBoxSync could not start; trying again soon: {err}");
        // Most hiccups at login are over by the second try.
        if wait > Duration::from_secs(5) && !was_told && cfg.enable_notifications {
            was_told = true;
            DesktopNotifier::new()
                .notify(
                    "OpenBoxSync Cannot Start",
                    &format!(
                        "{err}. Nothing is synced now. It starts by itself once this is solved."
                    ),
                    NotificationUrgency::Critical,
                )
                .await;
        }
        let stop = async {
            match cfg.external_shutdown_rx.clone() {
                Some(mut stop) => stop.wait_for(|stop| *stop).await.is_ok(),
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = stop => return Err(err),
            () = tokio::time::sleep(wait) => wait = (wait * 2).min(LONGEST_WAIT),
        }
    }
}

async fn exec_ui_helper(paths: &AppPaths, cli: &Cli) -> Result<()> {
    #[cfg(windows)]
    if !cli.smoke_check {
        detach_owned_console_if_gui_launch();
    }
    let mut daemon_starting = false;
    if should_auto_start_daemon_for_ui(cli) && !is_socket_alive(&paths.socket_path()).await {
        let launch = DetachedDaemonLaunch {
            state_root: paths.root().to_path_buf(),
            api_base_url: cli.api_base_url.clone(),
            upload_base_url: cli.upload_base_url.clone(),
            no_tray: cli.no_tray,
            no_notifications: cli.no_notifications,
        };
        match spawn_detached_daemon(&launch) {
            Ok(_pid) => {
                daemon_starting = true;
                for _ in 0..12 {
                    if is_socket_alive(&paths.socket_path()).await {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
            Err(err) => {
                eprintln!("Warning: could not auto-start OpenBoxSync background daemon: {err}");
            }
        }
    }

    let ui_bin = resolve_ui_binary_path();
    let mode_flag = if cli.recovery {
        Some("--recovery")
    } else if cli.conflicts {
        Some("--conflicts")
    } else if cli.cloud_here {
        Some("--cloud-here")
    } else if cli.adopt {
        Some("--adopt")
    } else if cli.folders {
        Some("--folders")
    } else if cli.setup {
        Some("--setup")
    } else {
        None
    };

    let decoded_target = match cli.effective_ui_target_raw() {
        Some(raw) if !raw.trim().is_empty() => {
            let real_home = RealUserHome::resolve().ok();
            Some(decode_and_resolve_cli_path(raw, real_home.as_ref())?)
        }
        _ => None,
    };

    let mut cmd = std::process::Command::new(&ui_bin);
    cmd.arg("--home").arg(paths.root());
    if let Some(flag) = mode_flag {
        cmd.arg(flag);
    }
    if let Some(ref target) = decoded_target {
        cmd.arg("--target-path").arg(target);
    }
    cmd.arg("--api-base-url")
        .arg(&cli.api_base_url)
        .arg("--upload-base-url")
        .arg(&cli.upload_base_url);
    if daemon_starting {
        cmd.arg("--daemon-starting");
    }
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

/// Listens from the moment of the call, not from the first time the future runs.
#[cfg(unix)]
fn termination_signal() -> impl std::future::Future<Output = ()> {
    use tokio::signal::unix::{signal, Signal, SignalKind};
    async fn received(sig: Option<Signal>) {
        match sig {
            Some(mut s) => {
                s.recv().await;
            }
            None => std::future::pending().await,
        }
    }
    let sigint = signal(SignalKind::interrupt()).ok();
    let sigterm = signal(SignalKind::terminate()).ok();
    // Sent when the terminal or session that started the program closes. A program started
    // with `nohup` ignores it on purpose and must keep doing so.
    let sighup = if is_signal_ignored(libc::SIGHUP) {
        None
    } else {
        signal(SignalKind::hangup()).ok()
    };
    async move {
        tokio::select! {
            _ = received(sigint) => {}
            _ = received(sigterm) => {}
            _ = received(sighup) => {}
        }
    }
}

/// Listens from the moment of the call, not from the first time the future runs.
#[cfg(windows)]
fn termination_signal() -> impl std::future::Future<Output = ()> {
    let ctrl_c = tokio::signal::windows::ctrl_c().ok();
    async move {
        match ctrl_c {
            Some(mut c) => {
                c.recv().await;
            }
            None => std::future::pending().await,
        }
    }
}

#[cfg(unix)]
fn is_signal_ignored(signum: libc::c_int) -> bool {
    // SAFETY: a null new action only queries the current one into `current`, which `sigaction`
    // fully initializes when it returns 0.
    unsafe {
        let mut current: libc::sigaction = std::mem::zeroed();
        libc::sigaction(signum, std::ptr::null(), &mut current) == 0
            && current.sa_sigaction == libc::SIG_IGN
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_the_end_does_not_wait_for_work_that_hangs() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let started = std::time::Instant::now();
        let result = run_to_end(rt, async {
            tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_secs(60)));
            7
        });
        assert_eq!(result, 7);
        assert!(started.elapsed() < Duration::from_secs(30));
    }

    /// Without a listener these signals end the program at once, here the test itself.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_a_stop_signal_is_heard_before_anyone_waits_for_it() {
        for signum in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            let stop = termination_signal();
            // SAFETY: `raise` only sends a signal, which the line above listens to.
            unsafe { libc::raise(signum) };
            tokio::time::timeout(Duration::from_secs(5), stop)
                .await
                .expect("the signal was lost");
        }
    }
}
