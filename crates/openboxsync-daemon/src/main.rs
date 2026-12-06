mod cli_headless;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use cli_headless::{
    run_auth_test_command, run_bandwidth_command, run_conflicts_command,
    run_deselect_subtree_command, run_ls_command, run_recovery_command, run_roots_command,
    run_service_command, run_setup_command, run_status_command, AuthTestCommandArgs,
    BandwidthCommandArgs, ConflictsCommandArgs, DeselectSubtreeArgs, LsCommandArgs,
    RecoveryCommandArgs, RootsCommandArgs, ServiceCommandArgs, SetupCommandArgs, StatusCommandArgs,
};
use openboxsync_core::adopt::{
    AdoptionAction, AdoptionPlan, AdoptionPolicyPreset, AdoptionPreview, AdoptionReport,
    AdoptionScanOptions,
};
use openboxsync_core::badges::{
    install_file_manager_badges, query_file_manager_badges_status, uninstall_file_manager_badges,
    BadgesInstallOptions,
};
use openboxsync_core::box_api::{DEFAULT_BOX_API_BASE_URL, DEFAULT_BOX_UPLOAD_BASE_URL};
use openboxsync_core::db::{ExclusionRuleType, StateStore, SyncMode, TransferDirection};
use openboxsync_core::ignore::{validate_user_ignore_pattern, IgnorePresetId};
use openboxsync_core::ipc::{
    build_ignore_rules_snapshot, evaluate_ignore_path_test, is_socket_alive, AdoptionJobState,
    BadgesStatusDto, DaemonStatus, HydrationStatusDto, IgnorePathTestResultDto, IgnoreRuleMutation,
    IgnoreRulesSnapshotDto, IgnoreRulesUpdateResultDto, IpcClient, IpcPayload, IpcRequest,
    IpcResponse, NoisyFolderAdvisorDto, PathBadgeEntry, RecoveryAction,
};
use openboxsync_core::logging::{init_daemon_logging_with_format, LogFormat};
use openboxsync_core::paths::{
    ensure_not_running_as_root, format_state_root_permission_hint, is_headless_environment,
    is_system_mode_enabled, spawn_detached_daemon, AppPaths, DetachedDaemonLaunch, RealUserHome,
};
use openboxsync_core::startup::{
    effective_sync_root_path, normalize_lexical_path, validate_cache_path_not_in_sync_roots,
    StartupEnvironment, StartupMode, StartupValidator,
};
use openboxsync_core::transfers::format_human_bytes;
use openboxsync_core::updater::{
    check_for_updates, download_verify_and_swap_appimage, load_cached_update_status,
    resolve_installed_appimage_path, set_auto_update_check_enabled, set_skipped_update_version,
    UpdateStatusDto, UpdaterConfig,
};
use openboxsync_core::UNOFFICIAL_NOTICE;
use openboxsync_daemon::daemon::{resolve_ui_binary_path, start_daemon, DaemonConfig};
use std::path::PathBuf;
use std::time::Duration;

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

    #[arg(long, global = true)]
    conflicts: bool,

    #[arg(long, global = true)]
    recovery: bool,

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
    /// List, add, move, remove, or switch mode of configured Box sync roots
    Roots(RootsCommandArgs),
    /// Skip/deselect a specific subfolder or file locally while keeping it safe on Box
    DeselectSubtree(DeselectSubtreeArgs),
    /// List or resolve pending large (`>= 500 MB`) file conflicts
    Conflicts(ConflictsCommandArgs),
    /// Inspect or apply safety recovery actions (`accept-new-machine-id`, `relink-root`, `recreate-root-marker`, `disable-root`, `revalidate`, `clear-circuit-breaker`)
    Recovery(RecoveryCommandArgs),
    /// Install, uninstall, or inspect the `systemd --user` (or `--system`) background service unit
    Service(ServiceCommandArgs),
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
    /// Pin Online-Only file(s) or folder(s) offline ("Always Keep Offline")
    Pin(PinPathsArgs),
    /// Unpin Online-Only file(s) or folder(s) ("Make Online-Only" to free local space)
    Unpin(PinPathsArgs),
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
    /// Review or resolve a tripped mass-deletion circuit breaker (`approve`, `restore`, or `skip`)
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

#[derive(Args, Debug)]
struct IgnoreCommandArgs {
    #[command(subcommand)]
    action: IgnoreSubcommand,
}

#[derive(Subcommand, Debug)]
enum IgnoreSubcommand {
    /// List active ignore presets, global rules, per-folder rules, and root .boxignore status
    List(IgnoreListArgs),
    /// Add a global or per-folder ignore rule (untracking newly ignored items non-destructively)
    Add(IgnoreAddArgs),
    /// Remove a global or per-folder ignore rule by ID or pattern
    Remove(IgnoreRemoveArgs),
    /// List or toggle curated ignore preset packs (`python_ml_caches`, `build_outputs`, `ide_metadata`, `logs_and_temp`, `git_repositories`)
    Preset(IgnorePresetArgs),
    /// Test whether a sample path is ignored (and optionally preview a draft pattern before saving)
    Test(IgnoreTestArgs),
}

#[derive(Args, Debug)]
struct IgnoreListArgs {
    /// Filter output to a specific sync root ID
    #[arg(long)]
    root_id: Option<i64>,

    /// Emit raw JSON response
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct IgnoreAddArgs {
    /// Ignore pattern (e.g. `*.pyc`, `build/`, `/Logs/*.txt`, `!keep.log`)
    #[arg(allow_hyphen_values = true)]
    pattern: String,

    /// Apply only to a specific sync root ID (global across all folders when omitted)
    #[arg(long)]
    root_id: Option<i64>,

    /// Emit raw JSON response
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct IgnoreRemoveArgs {
    /// Rule ID or exact pattern string to remove
    #[arg(allow_hyphen_values = true)]
    id_or_pattern: String,

    /// Remove from a specific sync root ID (removes a global rule when omitted)
    #[arg(long)]
    root_id: Option<i64>,

    /// Emit raw JSON response
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct IgnorePresetArgs {
    /// Preset ID or alias (`python`, `build`, `ide`, `logs`, `git`); omit to list all presets
    preset: Option<String>,

    /// Enable the specified preset pack
    #[arg(long, conflicts_with = "disable")]
    enable: bool,

    /// Disable the specified preset pack
    #[arg(long, conflicts_with = "enable")]
    disable: bool,

    /// Emit raw JSON response
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct IgnoreTestArgs {
    /// Relative or absolute file/folder path to test
    sample_path: String,

    /// Evaluate within a specific sync root ID
    #[arg(long)]
    root_id: Option<i64>,

    /// Treat the tested path as a directory (also auto-detected when path ends with `/`)
    #[arg(long)]
    dir: bool,

    /// Optional candidate pattern to preview before saving (counts matching tracked items too)
    #[arg(long, allow_hyphen_values = true)]
    pattern: Option<String>,

    /// Emit raw JSON response
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct AnalyzeRootArgs {
    /// Optional sync root ID or local folder path (analyzes all enabled local roots when omitted)
    root: Option<String>,

    /// Maximum number of heavy/noisy subfolders to display
    #[arg(long, default_value_t = 20)]
    limit: usize,

    /// Emit raw JSON response
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct UpdateCommandArgs {
    /// Only check for a newer release without downloading or replacing the AppImage
    #[arg(long)]
    check: bool,

    /// Confirm downloading, verifying SHA-256, and replacing the installed AppImage without interactive prompt
    #[arg(short = 'y', long)]
    yes: bool,

    /// Explicit path to the installed `.AppImage` file to update (defaults to `$APPIMAGE`)
    #[arg(long)]
    appimage_path: Option<PathBuf>,

    /// Enable periodic background GitHub Release checks (every 48h)
    #[arg(long, conflicts_with = "disable_auto_check")]
    enable_auto_check: bool,

    /// Disable periodic background GitHub Release checks
    #[arg(long, conflicts_with = "enable_auto_check")]
    disable_auto_check: bool,

    /// Skip notifications for a specific release version (e.g. `0.5.0`)
    #[arg(long, conflicts_with = "clear_skip_version")]
    skip_version: Option<String>,

    /// Clear any previously skipped release version
    #[arg(long, conflicts_with = "skip_version")]
    clear_skip_version: bool,

    /// Emit raw JSON response
    #[arg(long)]
    json: bool,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum CircuitBreakerResolutionArg {
    /// Confirm the bulk deletion and move those files to Box Trash too (keeps 50-file protection active afterward)
    Approve,
    /// Re-download missing files from Box back onto this PC without deleting anything on Box
    Restore,
    /// Keep files safe on Box and add local skip/exclusion rules for the missing paths
    Skip,
}

#[derive(Args, Debug)]
struct CircuitBreakerArgs {
    /// Resolution action: `approve`, `restore`, or `skip`
    #[arg(value_enum)]
    action: CircuitBreakerResolutionArg,

    /// Target sync root ID (defaults to the active circuit breaker's root ID)
    #[arg(long)]
    root_id: Option<i64>,

    /// Emit raw JSON response
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct CacheCommandArgs {
    #[command(subcommand)]
    action: CacheSubcommand,
}

#[derive(Subcommand, Debug)]
enum CacheSubcommand {
    /// Display hydration cache location, limits, and live disk usage
    Status(OutputArgs),
    /// Update Max Cache Size, Idle Clean-Up Timeout, or Thumbnailer Guard threshold
    Set(CacheSetArgs),
    /// Move the hydration cache directory to another path or drive outside sync roots
    Move(CacheMoveArgs),
    /// Immediately purge all closed clean unpinned blocks back to 0 B (keeping dirty & pinned files safe)
    #[command(alias = "purge", alias = "clear")]
    Empty(OutputArgs),
}

#[derive(Args, Debug)]
struct CacheSetArgs {
    /// Maximum clean cache size in bytes (mutually exclusive with --max-mb / --max-gb)
    #[arg(long, conflicts_with_all = ["max_mb", "max_gb"])]
    max_bytes: Option<u64>,

    /// Maximum clean cache size in MiB
    #[arg(long, conflicts_with_all = ["max_bytes", "max_gb"])]
    max_mb: Option<u64>,

    /// Maximum clean cache size in GiB
    #[arg(long, conflicts_with_all = ["max_bytes", "max_mb"])]
    max_gb: Option<u64>,

    /// Idle clean-up timeout in seconds (sweeps unused clean blocks to 0 B after this idle duration)
    #[arg(long)]
    idle_evict_secs: Option<u64>,

    /// Unpinned file size threshold in bytes above which background thumbnailers/indexers are blocked
    #[arg(long)]
    thumbnailer_guard_bytes: Option<u64>,

    /// Emit raw JSON response
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct CacheMoveArgs {
    /// New absolute directory path for the hydration cache (must not overlap any sync folder)
    new_path: PathBuf,

    /// Emit raw JSON response
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct PinPathsArgs {
    /// One or more local file or folder paths inside an Online-Only sync root
    #[arg(required = true)]
    paths: Vec<PathBuf>,

    /// Emit raw JSON response
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct QueryBadgesArgs {
    /// One or more local file or folder paths to inspect
    #[arg(required = true)]
    paths: Vec<PathBuf>,

    /// Emit raw JSON response
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct BadgesCommandArgs {
    #[command(subcommand)]
    action: BadgesSubcommand,

    /// Internal test override for RealUserHome (used by isolated integration tests)
    #[arg(long, hide = true, global = true)]
    real_home_override: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
enum BadgesSubcommand {
    /// Install opt-in file manager status badges & context menus (Dolphin, Nautilus, Nemo, Caja, Thunar)
    Install(BadgesInstallArgs),
    /// Cleanly remove all OpenBoxSync file manager badge plugins, icons, and context menus
    Uninstall(BadgesUninstallArgs),
    /// Show current file manager badge & context menu installation status
    Status(OutputArgs),
}

#[derive(Args, Debug)]
struct BadgesInstallArgs {
    /// Optional path to a compiled `openboxsync-dolphin-badges.so` KF6 KOverlayIconPlugin binary
    #[arg(long)]
    dolphin_plugin_so: Option<PathBuf>,

    /// Skip best-effort desktop service-menu cache refresh (`kbuildsycoca6`)
    #[arg(long)]
    no_refresh_caches: bool,

    /// Emit raw JSON response
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct BadgesUninstallArgs {
    /// Skip best-effort desktop service-menu cache refresh (`kbuildsycoca6`)
    #[arg(long)]
    no_refresh_caches: bool,

    /// Emit raw JSON response
    #[arg(long)]
    json: bool,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum AdoptionPolicyArg {
    #[value(alias = "smart", alias = "recommended")]
    SmartRecommended,
    #[value(alias = "cloud")]
    CloudAuthoritative,
    #[value(alias = "local")]
    LocalAuthoritative,
    #[value(alias = "keep-both")]
    SafeKeepBoth,
}

impl From<AdoptionPolicyArg> for AdoptionPolicyPreset {
    fn from(arg: AdoptionPolicyArg) -> Self {
        match arg {
            AdoptionPolicyArg::SmartRecommended => Self::SmartRecommended,
            AdoptionPolicyArg::CloudAuthoritative => Self::CloudAuthoritative,
            AdoptionPolicyArg::LocalAuthoritative => Self::LocalAuthoritative,
            AdoptionPolicyArg::SafeKeepBoth => Self::SafeKeepBoth,
        }
    }
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum AdoptionModeArg {
    #[value(alias = "active")]
    ActiveTwoWay,
    #[value(alias = "clone")]
    LowFreqClone,
}

impl From<AdoptionModeArg> for SyncMode {
    fn from(arg: AdoptionModeArg) -> Self {
        match arg {
            AdoptionModeArg::ActiveTwoWay => Self::ActiveTwoWay,
            AdoptionModeArg::LowFreqClone => Self::LowFreqClone,
        }
    }
}

#[derive(Args, Debug)]
struct AdoptArgs {
    /// Existing local directory to adopt in-place (e.g. a migrated Box Sync folder)
    dir: PathBuf,

    /// Target Box folder ID (e.g. "0" for All Files, or a specific folder ID)
    #[arg(long)]
    box_folder_id: String,

    /// Perform a read-only pre-flight scan without modifying disk, SQLite, or Box
    #[arg(long)]
    dry_run: bool,

    /// Bulk resolution policy preset (`smart-recommended`, `cloud-authoritative`, `local-authoritative`, `safe-keep-both`)
    #[arg(long, value_enum, default_value_t = AdoptionPolicyArg::SmartRecommended)]
    policy: AdoptionPolicyArg,

    /// Sync mode for the adopted folder (`active-two-way` or `low-freq-clone`)
    #[arg(long, value_enum, default_value_t = AdoptionModeArg::ActiveTwoWay)]
    mode: AdoptionModeArg,

    /// Optional display name for the sync root (defaults to the Box folder name)
    #[arg(long)]
    name: Option<String>,

    /// Also crawl and download remote Box folders/subdirectories absent from this local directory (excluded at all depths by default)
    #[arg(long)]
    include_absent_folders: bool,

    /// Exclude all remaining cloud-only items (files/folders only on Box) unless explicitly overridden
    #[arg(long)]
    exclude_cloud_only: bool,

    /// Per-item action override in `KEY=ACTION` form (repeatable; e.g. `--override notes.txt=use_local`)
    #[arg(long = "override", value_name = "KEY=ACTION")]
    overrides: Vec<String>,

    /// Explicitly confirm deleting >50 cloud-only files when overridden with `delete_from_box`
    #[arg(long)]
    confirm_mass_remote_delete: bool,

    /// Emit raw JSON response
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct SubtreePathArgs {
    /// Local path of the target subfolder
    path: PathBuf,

    /// Emit raw JSON response
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct IncludeSubtreeArgs {
    /// Local path of the previously excluded subfolder inside a configured sync root
    path: PathBuf,

    /// Optional Box folder/file ID to also remove paired BoxItemId exclusion rules offline
    #[arg(long)]
    box_item_id: Option<String>,

    /// Trigger an immediate sync on the parent root after removing exclusions
    #[arg(long)]
    sync: bool,

    /// Emit raw JSON response
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct RenameRootArgs {
    /// Sync root ID (e.g. `2`) or local mountpoint path of the Online-Only folder
    root_or_path: String,

    /// New folder name (single basename, no `/`)
    new_name: String,

    /// Optional destination parent directory to move the Online-Only root into
    #[arg(long)]
    new_parent: Option<PathBuf>,

    /// Emit raw JSON response
    #[arg(long)]
    json: bool,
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

#[tokio::main]
async fn main() -> Result<()> {
    raise_open_file_limit();
    let cli = Cli::parse();
    let system_mode = is_system_mode_enabled(cli.system);
    let headless_mode = system_mode || is_headless_environment(cli.headless);
    let log_format =
        LogFormat::resolve(cli.log_format.as_deref()).map_err(|e| anyhow::anyhow!(e))?;

    if !system_mode {
        ensure_not_running_as_root()?;
    }
    let paths = AppPaths::resolve_for_mode(cli.home.clone(), system_mode)?;

    if cli.ui {
        if system_mode {
            bail!("`--ui` cannot be combined with `--system`; open `--ui` as your regular desktop user to view read-only system backup status");
        }
        return exec_ui_helper(&paths, &cli).await;
    }

    match cli.command {
        Some(Commands::AuthTest(args)) => {
            init_stderr_tracing();
            run_auth_test_command(&paths, system_mode, headless_mode, args).await
        }
        Some(Commands::Setup(args)) => {
            init_stderr_tracing();
            run_setup_command(
                &paths,
                system_mode,
                headless_mode,
                &cli.api_base_url,
                &cli.upload_base_url,
                cli.max_upload_kbps,
                cli.max_download_kbps,
                cli.low_freq_interval_secs,
                args,
            )
            .await
        }
        Some(Commands::Ls(args)) => {
            run_ls_command(
                &paths,
                system_mode,
                &cli.api_base_url,
                &cli.upload_base_url,
                args,
            )
            .await
        }
        Some(Commands::Roots(args)) => {
            run_roots_command(
                &paths,
                system_mode,
                &cli.api_base_url,
                &cli.upload_base_url,
                args,
            )
            .await
        }
        Some(Commands::DeselectSubtree(args)) => {
            run_deselect_subtree_command(
                &paths,
                system_mode,
                &cli.api_base_url,
                &cli.upload_base_url,
                args,
            )
            .await
        }
        Some(Commands::Conflicts(args)) => {
            run_conflicts_command(
                &paths,
                system_mode,
                &cli.api_base_url,
                &cli.upload_base_url,
                args,
            )
            .await
        }
        Some(Commands::Recovery(args)) => run_recovery_command(&paths, system_mode, args).await,
        Some(Commands::Service(args)) => run_service_command(
            &paths,
            system_mode,
            log_format,
            cli.max_upload_kbps,
            cli.max_download_kbps,
            args,
        ),
        Some(Commands::Bandwidth(args)) => run_bandwidth_command(&paths, system_mode, args).await,
        Some(Commands::HealthCheck) => {
            paths.ensure_dirs_for_mode(system_mode)?;
            init_daemon_logging_with_format(&paths, true, log_format)?;
            run_health_check(&paths).await
        }
        Some(Commands::Status(args)) => run_status_command(&paths, args, print_status).await,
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
        Some(Commands::Cache(args)) => run_cache_command(&paths, args).await,
        Some(Commands::Pin(args)) => run_pin_command(&paths, args, true).await,
        Some(Commands::Unpin(args)) => run_pin_command(&paths, args, false).await,
        Some(Commands::QueryBadges(args)) => run_query_badges_command(&paths, args).await,
        Some(Commands::Badges(args)) => run_badges_command(&paths, args).await,
        Some(Commands::Adopt(args)) => run_adopt_command(&paths, args).await,
        Some(Commands::MakeOnlineOnly(args)) => run_make_online_only_command(&paths, args).await,
        Some(Commands::RestoreLocal(args)) => run_restore_local_command(&paths, args).await,
        Some(Commands::IncludeSubtree(args)) => run_include_subtree_command(&paths, args).await,
        Some(Commands::RenameRoot(args)) => run_rename_root_command(&paths, args).await,
        Some(Commands::CircuitBreaker(args)) => run_circuit_breaker_command(&paths, args).await,
        Some(Commands::Ignore(args)) => run_ignore_command(&paths, args).await,
        Some(Commands::AnalyzeRoot(args)) => run_analyze_root_command(&paths, args).await,
        Some(Commands::Update(args)) => run_update_command(&paths, args).await,
        Some(Commands::Quit(args)) => run_ipc_command(&paths, IpcRequest::Quit, args.json).await,
        None => run_daemon_entrypoint(paths, &cli, system_mode, headless_mode, log_format).await,
    }
}

fn is_permission_denied_anyhow(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>() {
            return io_err.kind() == std::io::ErrorKind::PermissionDenied;
        }
        let msg = cause.to_string().to_ascii_lowercase();
        msg.contains("permission denied") || msg.contains("readonly database")
    })
}

fn attach_permission_hint(err: anyhow::Error, state_root: &std::path::Path) -> anyhow::Error {
    if is_permission_denied_anyhow(&err) {
        err.context(format_state_root_permission_hint(state_root))
    } else {
        err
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
    let has_graphical_display = !headless_mode
        && (std::env::var_os("WAYLAND_DISPLAY").is_some() || std::env::var_os("DISPLAY").is_some());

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
        .map_err(|e| attach_permission_hint(e.into(), paths.root()))?;
    init_daemon_logging_with_format(&paths, true, log_format)
        .map_err(|e| attach_permission_hint(e.into(), paths.root()))?;
    let env = StartupEnvironment::from_host(paths.clone())?;

    let mut cfg = DaemonConfig::new(paths.clone(), env);
    cfg.headless_mode = headless_mode;
    cfg.system_mode = system_mode;
    cfg.enable_tray = !headless_mode && !cli.no_tray;
    cfg.enable_notifications = !headless_mode && !cli.no_notifications;
    cfg.use_live_mount_table = true;
    cfg.enable_background_update_checks = !system_mode;
    cfg.spawn_ui_on_startup =
        !headless_mode && !cli.no_ui_on_startup && !cli.no_tray && has_graphical_display;
    cfg.settle_debounce = Duration::from_millis(cli.debounce_ms.max(50));
    cfg.initial_max_upload_kbps = cli.max_upload_kbps;
    cfg.initial_max_download_kbps = cli.max_download_kbps;
    cfg.initial_low_freq_scan_interval_secs = cli.low_freq_interval_secs;
    cfg.api_base_url = cli.api_base_url.clone();
    cfg.upload_base_url = cli.upload_base_url.clone();

    // Register SIGTERM/SIGINT signal handlers BEFORE `start_daemon` mounts FUSE roots or runs
    // startup validation so an early stop signal unmounts cleanly and removes `run.sock`.
    let (ext_shutdown_tx, ext_shutdown_rx) = tokio::sync::watch::channel(false);
    let ctrl_socket = paths.socket_path();
    tokio::spawn(async move {
        wait_for_termination_signal().await;
        tracing::info!(
            socket = %ctrl_socket.display(),
            "received termination signal; shutting down daemon"
        );
        let _ = ext_shutdown_tx.send(true);
    });
    cfg.external_shutdown_rx = Some(ext_shutdown_rx);

    let handle = start_daemon(cfg)
        .await
        .map_err(|e| attach_permission_hint(e.into(), paths.root()))?;
    handle.wait().await;

    Ok(())
}

async fn exec_ui_helper(paths: &AppPaths, cli: &Cli) -> Result<()> {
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
    } else if cli.adopt {
        Some("--adopt")
    } else if cli.folders {
        Some("--folders")
    } else if cli.setup {
        Some("--setup")
    } else {
        None
    };

    let mut cmd = std::process::Command::new(&ui_bin);
    cmd.arg("--home").arg(paths.root());
    if let Some(flag) = mode_flag {
        cmd.arg(flag);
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
        IpcResponse::Ok(IpcPayload::HydrationStatus(dto)) => {
            print_hydration_status(&dto);
            Ok(())
        }
        IpcResponse::Ok(IpcPayload::HydrationCacheEmptied {
            evicted_blocks,
            evicted_bytes,
            hydration,
        }) => {
            println!(
                "Purged {evicted_blocks} clean cache block(s) ({evicted_bytes} bytes reclaimed)."
            );
            print_hydration_status(&hydration);
            Ok(())
        }
        IpcResponse::Ok(IpcPayload::PathBadges(entries)) => {
            print_path_badges(&entries);
            Ok(())
        }
        IpcResponse::Ok(IpcPayload::BadgesStatus(dto)) => {
            print_badges_status(&dto);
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
    println!("  Auth Configured:  {}", status.auth_configured);
    println!("  Auth Health:      {:?}", status.auth_health);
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
    if let Some(ref last) = status.last_sync_at {
        println!("  Last Sync:        {last}");
    }
    if let Some(ref err) = status.last_error {
        println!("  Last Error:       {err}");
    }
    if !status.move_rejections.is_empty() {
        println!(
            "  Shared Move Notices: {} (Box kept shared item(s) at original location)",
            status.move_rejections.len()
        );
        for n in &status.move_rejections {
            println!(
                "    - '{}' -> '{}' ({})",
                n.from_rel_path, n.to_rel_path, n.box_message
            );
        }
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
    if let Some(ref cb) = status.circuit_breaker {
        println!(
            "  Circuit Breaker:  {} missing file(s) ({}) in '{}' (root_id={}, limit={})",
            cb.detected_file_deletes,
            format_human_bytes(cb.total_bytes),
            cb.root_name,
            cb.sync_root_id,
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

    Ok(())
}

fn print_offline_cache_status(paths: &AppPaths, as_json: bool) -> Result<()> {
    paths.ensure_dirs()?;
    let store = StateStore::open_in_app_paths(paths)?;
    let settings = store.load_hydration_settings(paths)?;
    let default_dir = paths.default_hydration_cache_dir();
    let dto = HydrationStatusDto {
        is_default_cache_dir: settings.cache_dir == default_dir,
        cache_dir: settings.cache_dir.display().to_string(),
        default_cache_dir: default_dir.display().to_string(),
        max_cache_bytes: settings.max_cache_bytes,
        idle_evict_secs: settings.idle_evict_secs,
        thumbnailer_guard_bytes: settings.thumbnailer_guard_bytes,
        clean_block_count: 0,
        clean_cache_bytes: 0,
        active_read_blocks: 0,
        dirty_file_count: store.count_dirty_staging_files()?.max(0) as usize,
        dirty_locked_bytes: 0,
        pinned_file_count: store.count_pinned_items()?.max(0) as usize,
        pinned_bytes: 0,
        mounted_online_only_roots: 0,
    };
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&IpcResponse::Ok(IpcPayload::HydrationStatus(dto)))?
        );
    } else {
        print_hydration_status(&dto);
    }
    Ok(())
}

async fn run_cache_command(paths: &AppPaths, args: CacheCommandArgs) -> Result<()> {
    let sock = paths.socket_path();
    let daemon_alive = is_socket_alive(&sock).await;

    match args.action {
        CacheSubcommand::Status(out) => {
            if daemon_alive {
                return run_ipc_command(paths, IpcRequest::GetHydrationStatus, out.json).await;
            }
            print_offline_cache_status(paths, out.json)
        }
        CacheSubcommand::Set(set_args) => {
            let requested_max = set_args
                .max_bytes
                .or_else(|| set_args.max_mb.map(|mb| mb.saturating_mul(1024 * 1024)))
                .or_else(|| {
                    set_args
                        .max_gb
                        .map(|gb| gb.saturating_mul(1024 * 1024 * 1024))
                });
            if requested_max.is_none()
                && set_args.idle_evict_secs.is_none()
                && set_args.thumbnailer_guard_bytes.is_none()
            {
                bail!(
                    "pass at least one setting to update (--max-bytes/--max-mb/--max-gb, --idle-evict-secs, or --thumbnailer-guard-bytes)"
                );
            }

            if daemon_alive {
                let current = match IpcClient::send(&sock, &IpcRequest::GetHydrationStatus).await? {
                    IpcResponse::Ok(IpcPayload::HydrationStatus(dto)) => dto,
                    IpcResponse::Error { code, message } => {
                        bail!("daemon error [{code}]: {message}");
                    }
                    other => bail!("unexpected hydration status payload: {other:?}"),
                };
                let max_cache_bytes = requested_max.unwrap_or(current.max_cache_bytes);
                let idle_evict_secs = set_args.idle_evict_secs.unwrap_or(current.idle_evict_secs);
                return run_ipc_command(
                    paths,
                    IpcRequest::UpdateHydrationSettings {
                        max_cache_bytes,
                        idle_evict_secs,
                        thumbnailer_guard_bytes: set_args.thumbnailer_guard_bytes,
                    },
                    set_args.json,
                )
                .await;
            }

            paths.ensure_dirs()?;
            let store = StateStore::open_in_app_paths(paths)?;
            let mut next = store.load_hydration_settings(paths)?;
            if let Some(m) = requested_max {
                next.max_cache_bytes = m;
            }
            if let Some(secs) = set_args.idle_evict_secs {
                next.idle_evict_secs = secs;
            }
            if let Some(gb) = set_args.thumbnailer_guard_bytes {
                next.thumbnailer_guard_bytes = gb;
            }
            store.save_hydration_settings(paths, &next)?;
            print_offline_cache_status(paths, set_args.json)
        }
        CacheSubcommand::Move(mv) => {
            if daemon_alive {
                return run_ipc_command(
                    paths,
                    IpcRequest::MoveHydrationCache {
                        new_cache_dir: mv.new_path.display().to_string(),
                    },
                    mv.json,
                )
                .await;
            }
            paths.ensure_dirs()?;
            let store = StateStore::open_in_app_paths(paths)?;
            let roots = store.list_sync_roots()?;
            validate_cache_path_not_in_sync_roots(&mv.new_path, paths, &roots)?;
            std::fs::create_dir_all(&mv.new_path)?;
            let mut next = store.load_hydration_settings(paths)?;
            next.cache_dir = mv.new_path;
            store.save_hydration_settings(paths, &next)?;
            print_offline_cache_status(paths, mv.json)
        }
        CacheSubcommand::Empty(out) => {
            run_ipc_command(paths, IpcRequest::EmptyHydrationCache, out.json).await
        }
    }
}

async fn run_pin_command(paths: &AppPaths, args: PinPathsArgs, pinned: bool) -> Result<()> {
    let sock = paths.socket_path();
    let mut results = Vec::with_capacity(args.paths.len());
    for p in &args.paths {
        let abs = if p.is_absolute() {
            p.clone()
        } else {
            std::env::current_dir()?.join(p)
        };
        let resp = IpcClient::send(
            &sock,
            &IpcRequest::SetPathPinned {
                path: abs.display().to_string(),
                pinned,
            },
        )
        .await
        .with_context(|| format!("failed to contact OpenBoxSync daemon at {}", sock.display()))?;
        match resp {
            IpcResponse::Ok(IpcPayload::PathPinUpdated { entry, message }) => {
                if !args.json {
                    println!(
                        "{message} (status={}, pinned={})",
                        entry.status.as_str(),
                        entry.pinned
                    );
                }
                results.push(entry);
            }
            IpcResponse::Error { code, message } => {
                bail!("daemon error [{code}]: {message}");
            }
            IpcResponse::Ok(other) => {
                bail!("unexpected response payload: {other:?}");
            }
        }
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(&results)?);
    }
    Ok(())
}

async fn run_query_badges_command(paths: &AppPaths, args: QueryBadgesArgs) -> Result<()> {
    let cwd = std::env::current_dir()?;
    let norm_paths: Vec<String> = args
        .paths
        .iter()
        .map(|p| {
            let abs = if p.is_absolute() {
                p.clone()
            } else {
                cwd.join(p)
            };
            abs.display().to_string()
        })
        .collect();
    run_ipc_command(
        paths,
        IpcRequest::QueryPathBadges { paths: norm_paths },
        args.json,
    )
    .await
}

async fn run_badges_command(paths: &AppPaths, args: BadgesCommandArgs) -> Result<()> {
    let sock = paths.socket_path();
    let use_daemon_ipc = args.real_home_override.is_none() && is_socket_alive(&sock).await;

    let real_home = match args.real_home_override {
        Some(ref custom) => RealUserHome::from_path(custom),
        None => RealUserHome::resolve()?,
    };
    let current_exec = std::env::var_os("APPIMAGE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::current_exe().ok());

    match args.action {
        BadgesSubcommand::Status(out) => {
            if use_daemon_ipc {
                return run_ipc_command(paths, IpcRequest::GetBadgesStatus, out.json).await;
            }
            paths.ensure_dirs()?;
            let store = StateStore::open_in_app_paths(paths)?;
            let dto = query_file_manager_badges_status(Some(&store), paths, &real_home);
            if out.json {
                println!("{}", serde_json::to_string_pretty(&dto)?);
            } else {
                print_badges_status(&dto);
            }
            Ok(())
        }
        BadgesSubcommand::Install(inst) => {
            if use_daemon_ipc && inst.dolphin_plugin_so.is_none() && !inst.no_refresh_caches {
                return run_ipc_command(
                    paths,
                    IpcRequest::SetFileManagerBadges { enabled: true },
                    inst.json,
                )
                .await;
            }
            paths.ensure_dirs()?;
            let store = StateStore::open_in_app_paths(paths)?;
            let exec_path = current_exec.context("cannot resolve current executable path")?;
            let rep = install_file_manager_badges(
                Some(&store),
                paths,
                &real_home,
                &exec_path,
                &BadgesInstallOptions {
                    refresh_desktop_caches: !inst.no_refresh_caches,
                    dolphin_plugin_so_override: inst.dolphin_plugin_so,
                },
            )?;
            if inst.json {
                println!("{}", serde_json::to_string_pretty(&rep.status)?);
            } else {
                println!(
                    "Installed OpenBoxSync file manager badges ({} file(s) written).",
                    rep.written_files.len()
                );
                print_badges_status(&rep.status);
            }
            Ok(())
        }
        BadgesSubcommand::Uninstall(uninst) => {
            if use_daemon_ipc && !uninst.no_refresh_caches {
                return run_ipc_command(
                    paths,
                    IpcRequest::SetFileManagerBadges { enabled: false },
                    uninst.json,
                )
                .await;
            }
            paths.ensure_dirs()?;
            let store = StateStore::open_in_app_paths(paths)?;
            let rep = uninstall_file_manager_badges(
                Some(&store),
                paths,
                &real_home,
                !uninst.no_refresh_caches,
            )?;
            if uninst.json {
                println!("{}", serde_json::to_string_pretty(&rep.status)?);
            } else {
                println!(
                    "Removed OpenBoxSync file manager badges ({} file(s) removed).",
                    rep.removed_files.len()
                );
                print_badges_status(&rep.status);
            }
            Ok(())
        }
    }
}

fn print_hydration_status(dto: &HydrationStatusDto) {
    println!("OpenBoxSync Hydration Cache ({UNOFFICIAL_NOTICE})");
    println!(
        "  Cache Location:    {} ({})",
        dto.cache_dir,
        if dto.is_default_cache_dir {
            "default portable"
        } else {
            "custom"
        }
    );
    println!("  Max Cache Size:    {} bytes", dto.max_cache_bytes);
    println!("  Idle Evict Timeout:{}s", dto.idle_evict_secs);
    println!(
        "  Clean Cache Used:  {} bytes ({} block(s), active_readers={}, 0 B when idle)",
        dto.clean_cache_bytes, dto.clean_block_count, dto.active_read_blocks
    );
    println!(
        "  Pinned Offline:    {} bytes ({} file(s))",
        dto.pinned_bytes, dto.pinned_file_count
    );
    println!(
        "  Dirty Unsynced:    {} bytes ({} locked file(s))",
        dto.dirty_locked_bytes, dto.dirty_file_count
    );
    println!("  Mounted FUSE Roots:{}", dto.mounted_online_only_roots);
}

fn print_path_badges(entries: &[PathBadgeEntry]) {
    for entry in entries {
        println!(
            "{}\tstatus={}\tpinned={}\tmode={:?}\tis_dir={}",
            entry.path,
            entry.status.as_str(),
            entry.pinned,
            entry.sync_mode,
            entry.is_dir
        );
    }
}

const LONG_IPC_TIMEOUT: Duration = Duration::from_secs(600);

fn resolve_abs_path(p: &PathBuf) -> Result<PathBuf> {
    if p.is_absolute() {
        Ok(p.clone())
    } else {
        Ok(std::env::current_dir()?.join(p))
    }
}

const ADOPTION_JOB_POLL_INTERVAL: Duration = Duration::from_millis(350);

async fn poll_adoption_job(
    sock: &std::path::Path,
    start_req: &IpcRequest,
    print_progress: bool,
) -> Result<IpcResponse> {
    let start_resp = IpcClient::send(sock, start_req)
        .await
        .with_context(|| format!("failed to contact OpenBoxSync daemon at {}", sock.display()))?;
    let mut state = match start_resp {
        IpcResponse::Ok(IpcPayload::AdoptionJob(job)) => *job,
        IpcResponse::Error { code, message } => return Ok(IpcResponse::Error { code, message }),
        IpcResponse::Ok(other) => bail!("unexpected start adoption response payload: {other:?}"),
    };

    let job_id = state.job_id().to_string();
    let mut last_line = String::new();

    loop {
        match state {
            AdoptionJobState::Running { progress, .. } => {
                if print_progress {
                    let line = format!("[{}s] {}", progress.elapsed_secs, progress.message);
                    if line != last_line {
                        eprintln!("{line}");
                        last_line = line;
                    }
                }
            }
            AdoptionJobState::ScanCompleted { preview, .. } => {
                return Ok(IpcResponse::Ok(IpcPayload::AdoptionPreview(preview)));
            }
            AdoptionJobState::ExecuteCompleted { report, status, .. } => {
                return Ok(IpcResponse::Ok(IpcPayload::AdoptionCompleted {
                    report,
                    status,
                }));
            }
            AdoptionJobState::Failed { code, message, .. } => {
                return Ok(IpcResponse::Error { code, message });
            }
            AdoptionJobState::Cancelled { .. } => {
                return Ok(IpcResponse::Error {
                    code: "cancelled".to_string(),
                    message: "Adoption operation was cancelled".to_string(),
                });
            }
        }

        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                let _ = IpcClient::send(
                    sock,
                    &IpcRequest::CancelAdoptionJob {
                        job_id: job_id.clone(),
                    },
                )
                .await;
                return Ok(IpcResponse::Error {
                    code: "cancelled".to_string(),
                    message: "Adoption operation cancelled by user".to_string(),
                });
            }
            _ = tokio::time::sleep(ADOPTION_JOB_POLL_INTERVAL) => {}
        }

        let poll_resp = IpcClient::send(
            sock,
            &IpcRequest::GetAdoptionJob {
                job_id: Some(job_id.clone()),
            },
        )
        .await
        .with_context(|| format!("failed to poll OpenBoxSync daemon at {}", sock.display()))?;
        state = match poll_resp {
            IpcResponse::Ok(IpcPayload::AdoptionJob(job)) => *job,
            IpcResponse::Error { code, message } => {
                return Ok(IpcResponse::Error { code, message })
            }
            IpcResponse::Ok(other) => bail!("unexpected adoption poll payload: {other:?}"),
        };
    }
}

async fn run_adopt_command(paths: &AppPaths, args: AdoptArgs) -> Result<()> {
    let abs_dir = resolve_abs_path(&args.dir)?;
    let options = AdoptionScanOptions {
        exclude_absent_top_folders: !args.include_absent_folders,
        ..AdoptionScanOptions::default()
    };
    let sock = paths.socket_path();

    if args.dry_run {
        let req = IpcRequest::StartAdoptionScan {
            local_dir: abs_dir.display().to_string(),
            box_folder_id: args.box_folder_id,
            options,
        };
        let resp = poll_adoption_job(&sock, &req, !args.json).await?;
        if args.json {
            println!("{}", serde_json::to_string_pretty(&resp)?);
            if matches!(resp, IpcResponse::Error { .. }) {
                bail!("daemon returned an error");
            }
            return Ok(());
        }
        match resp {
            IpcResponse::Ok(IpcPayload::AdoptionPreview(preview)) => {
                print_adoption_preview(&preview);
                Ok(())
            }
            IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
            IpcResponse::Ok(other) => bail!("unexpected response payload: {other:?}"),
        }
    } else {
        let mut plan = AdoptionPlan::new(args.policy.into())
            .with_confirm_mass_remote_delete(args.confirm_mass_remote_delete)
            .with_exclude_all_cloud_only(args.exclude_cloud_only);
        for spec in &args.overrides {
            let Some((raw_key, raw_action)) = spec.rsplit_once('=') else {
                bail!("invalid --override '{spec}': expected KEY=ACTION");
            };
            let action = AdoptionAction::parse(raw_action).with_context(|| {
                format!("unknown adoption action '{raw_action}' in --override '{spec}'")
            })?;
            plan = plan.with_override(raw_key.trim(), action);
        }
        let req = IpcRequest::StartAdoptionExecute {
            local_dir: abs_dir.display().to_string(),
            box_folder_id: args.box_folder_id,
            root_name: args.name,
            sync_mode: args.mode.into(),
            local_override_path: None,
            options,
            plan,
            reuse_cached_preview: false,
        };
        let resp = poll_adoption_job(&sock, &req, !args.json).await?;
        if args.json {
            println!("{}", serde_json::to_string_pretty(&resp)?);
            if matches!(resp, IpcResponse::Error { .. }) {
                bail!("daemon returned an error");
            }
            return Ok(());
        }
        match resp {
            IpcResponse::Ok(IpcPayload::AdoptionCompleted { report, status }) => {
                print_adoption_report(&report);
                println!();
                print_status(&status);
                Ok(())
            }
            IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
            IpcResponse::Ok(other) => bail!("unexpected response payload: {other:?}"),
        }
    }
}

async fn run_make_online_only_command(paths: &AppPaths, args: SubtreePathArgs) -> Result<()> {
    let abs_path = resolve_abs_path(&args.path)?;
    let sock = paths.socket_path();
    let req = IpcRequest::MakeSubtreeOnlineOnly {
        path: abs_path.display().to_string(),
    };
    let resp = IpcClient::send_with_timeout(&sock, &req, LONG_IPC_TIMEOUT)
        .await
        .with_context(|| format!("failed to contact OpenBoxSync daemon at {}", sock.display()))?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        if matches!(
            resp,
            IpcResponse::Error { .. } | IpcResponse::Ok(IpcPayload::DirtyFilesBlocked { .. })
        ) {
            bail!("make-online-only blocked or failed");
        }
        return Ok(());
    }
    match resp {
        IpcResponse::Ok(IpcPayload::RootUpdated { root, .. }) => {
            println!(
                "Converted '{}' to Online-Only (0 B) (root_id={}, box_folder_id={}).",
                root.effective_path, root.id, root.box_folder_id
            );
            Ok(())
        }
        IpcResponse::Ok(IpcPayload::DirtyFilesBlocked {
            rel_path_prefix,
            dirty_paths,
        }) => {
            bail!(
                "Cannot convert '{rel_path_prefix}' to Online-Only because {} unsynced local file(s) exist:\n  - {}",
                dirty_paths.len(),
                dirty_paths.join("\n  - ")
            );
        }
        IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
        IpcResponse::Ok(other) => bail!("unexpected response payload: {other:?}"),
    }
}

async fn run_restore_local_command(paths: &AppPaths, args: SubtreePathArgs) -> Result<()> {
    let abs_path = resolve_abs_path(&args.path)?;
    let sock = paths.socket_path();
    let req = IpcRequest::RestoreSubtreeLocal {
        path: abs_path.display().to_string(),
    };
    let resp = IpcClient::send_with_timeout(&sock, &req, LONG_IPC_TIMEOUT)
        .await
        .with_context(|| format!("failed to contact OpenBoxSync daemon at {}", sock.display()))?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        if matches!(
            resp,
            IpcResponse::Error { .. } | IpcResponse::Ok(IpcPayload::DirtyFilesBlocked { .. })
        ) {
            bail!("restore-local blocked or failed");
        }
        return Ok(());
    }
    match resp {
        IpcResponse::Ok(IpcPayload::RootUpdated { root, .. }) => {
            println!(
                "Restored '{}' to local sync inside '{}' (root_id={}, tracked_items={}).",
                abs_path.display(),
                root.name,
                root.id,
                root.tracked_items
            );
            Ok(())
        }
        IpcResponse::Ok(IpcPayload::DirtyFilesBlocked {
            rel_path_prefix,
            dirty_paths,
        }) => {
            bail!(
                "Cannot restore '{rel_path_prefix}' to local sync because {} unsynced staged file(s) exist:\n  - {}",
                dirty_paths.len(),
                dirty_paths.join("\n  - ")
            );
        }
        IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
        IpcResponse::Ok(other) => bail!("unexpected response payload: {other:?}"),
    }
}

async fn run_include_subtree_command(paths: &AppPaths, args: IncludeSubtreeArgs) -> Result<()> {
    let abs_path = resolve_abs_path(&args.path)?;
    let sock = paths.socket_path();
    let status_resp = IpcClient::send(&sock, &IpcRequest::Status)
        .await
        .with_context(|| format!("failed to contact OpenBoxSync daemon at {}", sock.display()))?;
    let status = match status_resp {
        IpcResponse::Ok(IpcPayload::Status(s)) => s,
        IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
        IpcResponse::Ok(other) => bail!("unexpected status response: {other:?}"),
    };

    let matched = status
        .roots
        .iter()
        .filter_map(|r| {
            let root_p = PathBuf::from(&r.effective_path);
            let rel = abs_path.strip_prefix(&root_p).ok()?;
            let rel_str = openboxsync_core::ignore::normalize_rel_path(rel.to_str()?);
            if rel_str.is_empty() {
                None
            } else {
                Some((r, rel_str, root_p.components().count()))
            }
        })
        .max_by_key(|(_, _, depth)| *depth);

    let Some((parent_root, rel_path_prefix, _)) = matched else {
        bail!(
            "Path '{}' is not a subfolder inside any configured OpenBoxSync sync root",
            abs_path.display()
        );
    };

    let req = IpcRequest::IncludeSubtree {
        root_id: parent_root.id,
        rel_path_prefix: rel_path_prefix.clone(),
        box_item_id: args.box_item_id,
        hydrate: args.sync,
    };
    let resp = if args.sync {
        IpcClient::send_with_timeout(&sock, &req, LONG_IPC_TIMEOUT).await
    } else {
        IpcClient::send(&sock, &req).await
    }
    .with_context(|| format!("failed to contact OpenBoxSync daemon at {}", sock.display()))?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        if matches!(resp, IpcResponse::Error { .. }) {
            bail!("daemon returned an error");
        }
        return Ok(());
    }

    match resp {
        IpcResponse::Ok(IpcPayload::Ack { message, .. }) => {
            println!("{message}");
            Ok(())
        }
        IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
        IpcResponse::Ok(other) => bail!("unexpected response payload: {other:?}"),
    }
}

async fn run_rename_root_command(paths: &AppPaths, args: RenameRootArgs) -> Result<()> {
    let target_spec = if args.root_or_path.trim().chars().all(|c| c.is_ascii_digit())
        && !args.root_or_path.trim().is_empty()
    {
        args.root_or_path.trim().to_string()
    } else {
        resolve_abs_path(&PathBuf::from(&args.root_or_path))?
            .display()
            .to_string()
    };
    let new_parent_path = match args.new_parent {
        Some(ref p) => Some(resolve_abs_path(p)?.display().to_string()),
        None => None,
    };

    let sock = paths.socket_path();
    let req = IpcRequest::RenameOnlineOnlyRoot {
        root_or_path: target_spec,
        new_name: args.new_name,
        new_parent_path,
    };
    let resp = IpcClient::send_with_timeout(&sock, &req, LONG_IPC_TIMEOUT)
        .await
        .with_context(|| format!("failed to contact OpenBoxSync daemon at {}", sock.display()))?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        if matches!(resp, IpcResponse::Error { .. }) {
            bail!("daemon returned an error");
        }
        return Ok(());
    }
    match resp {
        IpcResponse::Ok(IpcPayload::RootUpdated { root, .. }) => {
            println!(
                "Renamed Online-Only root '{}' (id={}, path={}).",
                root.name, root.id, root.effective_path
            );
            Ok(())
        }
        IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
        IpcResponse::Ok(other) => bail!("unexpected response payload: {other:?}"),
    }
}

fn print_adoption_preview(preview: &AdoptionPreview) {
    println!("OpenBoxSync Folder Adoption Dry-Run Preview ({UNOFFICIAL_NOTICE})");
    println!("  Local Directory:     {}", preview.local_dir.display());
    println!("  Box Folder ID:       {}", preview.box_folder_id);
    println!(
        "  Zero-Transfer Match: {} exact, {} case-rename, {} moved ({} bytes matched, {} hashed)",
        preview.summary.exact_matches,
        preview.summary.case_rename_matches,
        preview.summary.moved_matches,
        preview.summary.zero_transfer_bytes_matched,
        preview.summary.local_files_hashed
    );
    println!(
        "  Differences:         {} modified, {} local-only, {} cloud-only",
        preview.summary.modified_items,
        preview.summary.local_only_items,
        preview.summary.cloud_only_items
    );
    println!(
        "  Absent Folders Excl: {} (use --include-absent-folders to crawl/download absent remote folders)",
        preview.summary.excluded_top_folders
    );
    if preview.bulk_copy_anomaly.detected {
        println!(
            "  WARNING:             Bulk copy timestamp reset detected ({}/{} identical files have newer local mtime); Smart Recommended defaults Modified items to Keep Both.",
            preview.bulk_copy_anomaly.local_newer_identical_files,
            preview.bulk_copy_anomaly.identical_files_checked
        );
    }
    if !preview.subfolder_summaries.is_empty() {
        println!("  Subfolder Disk Usage:");
        for sf in &preview.subfolder_summaries {
            println!(
                "    - {} (local={} B [{} file(s)], cloud={} B [{} file(s)])",
                sf.rel_path,
                sf.local_bytes,
                sf.local_file_count,
                sf.cloud_bytes,
                sf.cloud_file_count
            );
        }
    }
    let diffs: Vec<_> = preview
        .items
        .iter()
        .filter(|it| !it.match_kind.is_zero_transfer_match())
        .collect();
    if !diffs.is_empty() {
        println!("  Items Requiring Action ({}):", diffs.len());
        for it in diffs.iter().take(25) {
            println!(
                "    - [{}] {} -> recommended: {}",
                it.match_kind.label(),
                it.item_key,
                it.recommended_action.label()
            );
        }
        if diffs.len() > 25 {
            println!("    ... and {} more item(s)", diffs.len() - 25);
        }
    }
}

fn print_adoption_report(report: &AdoptionReport) {
    println!("OpenBoxSync Folder Adoption Completed ({UNOFFICIAL_NOTICE})");
    println!(
        "  Sync Root:           {} (id={}, mode={:?}, path={})",
        report.sync_root.name,
        report.sync_root.id,
        report.sync_root.sync_mode,
        openboxsync_core::startup::effective_sync_root_path(&report.sync_root).display()
    );
    println!(
        "  Zero-Transfer:       {} adopted, {} case-renamed, {} local moves, {} remote moves",
        report.adopted_matched,
        report.case_renames_applied,
        report.local_moves_applied,
        report.remote_moves_applied
    );
    println!(
        "  Transfers/Conflicts: {} uploaded, {} downloaded, {} kept-both",
        report.uploads, report.downloads, report.conflicts_kept_both
    );
    println!(
        "  Exclusions/Deletes:  {} left-alone, {} cloud-excluded, {} absent-folders-excluded, {} local deletes, {} remote deletes",
        report.left_alone_excluded,
        report.cloud_excluded,
        report.absent_top_folders_excluded,
        report.local_deletes,
        report.remote_deletes
    );
    if !report.subfolder_summaries.is_empty() {
        println!(
            "  Subfolder Disk Usage (use `openboxsync make-online-only <PATH>` to free space):"
        );
        for sf in &report.subfolder_summaries {
            println!(
                "    - {} (local={} B, {} file(s))",
                sf.rel_path, sf.local_bytes, sf.local_file_count
            );
        }
    }
}

fn print_badges_status(dto: &BadgesStatusDto) {
    println!("OpenBoxSync File Manager Badges ({UNOFFICIAL_NOTICE})");
    println!("  Enabled:           {}", dto.enabled);
    println!("  Real User Home:    {}", dto.real_user_home);
    println!("  Daemon Socket:     {}", dto.socket_path);
    println!(
        "  Dolphin KF6 .so:   {}",
        dto.dolphin_plugin_binary_installed
    );
    for t in &dto.targets {
        println!(
            "  - [{}] {}",
            if t.installed {
                "installed"
            } else {
                "not installed"
            },
            t.label
        );
    }
}

async fn run_circuit_breaker_command(paths: &AppPaths, args: CircuitBreakerArgs) -> Result<()> {
    let sock = paths.socket_path();
    let target_root_id = match args.root_id {
        Some(id) => id,
        None => match IpcClient::send(&sock, &IpcRequest::Status).await? {
            IpcResponse::Ok(IpcPayload::Status(st)) => match st.circuit_breaker {
                Some(cb) => cb.sync_root_id,
                None => bail!(
                    "No active circuit breaker report found; pass --root-id <ID> explicitly if needed"
                ),
            },
            IpcResponse::Error { code, message } => bail!("[{code}] {message}"),
            other => bail!("unexpected status response: {other:?}"),
        },
    };
    let recovery = match args.action {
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
        println!("AppImage Target:   {appimage}");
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

async fn run_update_command(paths: &AppPaths, args: UpdateCommandArgs) -> Result<()> {
    use std::io::{IsTerminal, Write};

    let sock = paths.socket_path();
    let daemon_running = is_socket_alive(&sock).await;
    let pref_only = args.enable_auto_check
        || args.disable_auto_check
        || args.skip_version.is_some()
        || args.clear_skip_version;

    if pref_only {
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
                &sock,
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
            paths.ensure_dirs()?;
            let store = StateStore::open_in_app_paths(paths)?;
            if let Some(en) = auto_opt {
                set_auto_update_check_enabled(&store, en)?;
            }
            if let Some(sk) = skip_opt {
                set_skipped_update_version(&store, sk.as_deref())?;
            }
            load_cached_update_status(
                &store,
                openboxsync_core::APP_VERSION,
                args.appimage_path.as_deref(),
            )
        };

        if args.json {
            println!("{}", serde_json::to_string_pretty(&dto)?);
        } else {
            print_update_status(&dto);
        }
        if !args.check {
            return Ok(());
        }
    }

    let status_dto = if daemon_running {
        let resp = IpcClient::send(
            &sock,
            &IpcRequest::CheckForUpdates {
                ignore_skipped: true,
            },
        )
        .await?;
        match resp {
            IpcResponse::Ok(IpcPayload::UpdateStatus(mut dto)) => {
                if let Some(ref explicit_p) = args.appimage_path {
                    if explicit_p.is_file() {
                        dto.appimage_path = Some(explicit_p.display().to_string());
                        dto.can_self_update_in_place = true;
                    }
                }
                dto
            }
            IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
            IpcResponse::Ok(other) => bail!("unexpected payload: {other:?}"),
        }
    } else {
        paths.ensure_dirs()?;
        let store = StateStore::open_in_app_paths(paths)?;
        let cfg = UpdaterConfig::default();
        check_for_updates(
            &store,
            &cfg,
            openboxsync_core::APP_VERSION,
            args.appimage_path.as_deref(),
            true,
        )
        .await?
    };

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
    let target_appimage = resolve_installed_appimage_path(args.appimage_path.as_deref())
        .or_else(|| status_dto.appimage_path.as_deref().map(PathBuf::from))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Could not locate an installed .AppImage binary to update in place. \
                 Run from an AppImage or pass --appimage-path <FILE>."
            )
        })?;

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

    if daemon_running {
        let resp = IpcClient::send_with_timeout(
            &sock,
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
                    // Wait briefly for the old daemon to release `run.sock` and the upgraded daemon to bind.
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    for _ in 0..35 {
                        if is_socket_alive(&sock).await {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
                if args.json {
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
    } else {
        let cfg = UpdaterConfig::default();
        let outcome = download_verify_and_swap_appimage(
            &cfg,
            release,
            openboxsync_core::APP_VERSION,
            &target_appimage,
        )
        .await?;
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

async fn run_ignore_command(paths: &AppPaths, args: IgnoreCommandArgs) -> Result<()> {
    let sock = paths.socket_path();
    let daemon_live = is_socket_alive(&sock).await;

    match args.action {
        IgnoreSubcommand::List(list_args) => {
            let mut snap = if daemon_live {
                match IpcClient::send(&sock, &IpcRequest::GetIgnoreRules).await? {
                    IpcResponse::Ok(IpcPayload::IgnoreRules(s)) => s,
                    IpcResponse::Error { code, message } => {
                        bail!("daemon error [{code}]: {message}");
                    }
                    other => bail!("unexpected IPC response: {other:?}"),
                }
            } else {
                paths.ensure_dirs()?;
                let store = StateStore::open(&paths.db_path())?;
                build_ignore_rules_snapshot(&store)?
            };
            if let Some(rid) = list_args.root_id {
                snap.per_root_rules.retain(|r| r.root_id == rid);
            }
            if list_args.json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                print_ignore_rules_snapshot(&snap, list_args.root_id);
            }
            Ok(())
        }
        IgnoreSubcommand::Add(add_args) => {
            let mutation = match add_args.root_id {
                Some(rid) => IgnoreRuleMutation::AddRootRule {
                    root_id: rid,
                    pattern: add_args.pattern,
                },
                None => IgnoreRuleMutation::AddGlobalRule {
                    pattern: add_args.pattern,
                },
            };
            run_ignore_mutation(paths, &sock, daemon_live, mutation, add_args.json).await
        }
        IgnoreSubcommand::Remove(rem_args) => {
            let mutation = match rem_args.root_id {
                Some(rid) => IgnoreRuleMutation::RemoveRootRule {
                    root_id: rid,
                    id_or_pattern: rem_args.id_or_pattern,
                },
                None => IgnoreRuleMutation::RemoveGlobalRule {
                    id_or_pattern: rem_args.id_or_pattern,
                },
            };
            run_ignore_mutation(paths, &sock, daemon_live, mutation, rem_args.json).await
        }
        IgnoreSubcommand::Preset(p_args) => {
            let Some(ref raw_preset) = p_args.preset else {
                let snap = if daemon_live {
                    match IpcClient::send(&sock, &IpcRequest::GetIgnoreRules).await? {
                        IpcResponse::Ok(IpcPayload::IgnoreRules(s)) => s,
                        IpcResponse::Error { code, message } => {
                            bail!("daemon error [{code}]: {message}");
                        }
                        other => bail!("unexpected IPC response: {other:?}"),
                    }
                } else {
                    paths.ensure_dirs()?;
                    let store = StateStore::open(&paths.db_path())?;
                    build_ignore_rules_snapshot(&store)?
                };
                if p_args.json {
                    println!("{}", serde_json::to_string_pretty(&snap.presets)?);
                } else {
                    println!("OpenBoxSync Ignore Presets:");
                    for p in &snap.presets {
                        println!(
                            "  - [{}] {} ({}) — {}",
                            if p.enabled { "enabled " } else { "disabled" },
                            p.id.as_str(),
                            p.label,
                            p.description
                        );
                        println!("      Patterns: {}", p.patterns.join(", "));
                    }
                }
                return Ok(());
            };

            let preset = IgnorePresetId::parse(raw_preset).ok_or_else(|| {
                anyhow::anyhow!(
                    "Unknown ignore preset '{raw_preset}'. Valid presets: python_ml_caches, build_outputs, ide_metadata, logs_and_temp, git_repositories"
                )
            })?;
            if !p_args.enable && !p_args.disable {
                bail!(
                    "Specify either --enable or --disable when naming a preset (`{}`)",
                    preset.as_str()
                );
            }
            let mutation = IgnoreRuleMutation::SetPreset {
                preset,
                enabled: p_args.enable,
            };
            run_ignore_mutation(paths, &sock, daemon_live, mutation, p_args.json).await
        }
        IgnoreSubcommand::Test(t_args) => {
            let res = if daemon_live {
                match IpcClient::send(
                    &sock,
                    &IpcRequest::TestIgnorePath {
                        root_id: t_args.root_id,
                        sample_path: t_args.sample_path,
                        is_dir: t_args.dir,
                        draft_pattern: t_args.pattern,
                        draft_root_id: t_args.root_id,
                    },
                )
                .await?
                {
                    IpcResponse::Ok(IpcPayload::IgnorePathTested(r)) => *r,
                    IpcResponse::Error { code, message } => {
                        bail!("daemon error [{code}]: {message}");
                    }
                    other => bail!("unexpected IPC response: {other:?}"),
                }
            } else {
                paths.ensure_dirs()?;
                let store = StateStore::open(&paths.db_path())?;
                evaluate_ignore_path_test(
                    &store,
                    t_args.root_id,
                    &t_args.sample_path,
                    t_args.dir,
                    t_args.pattern.as_deref(),
                    t_args.root_id,
                )
                .map_err(|m| anyhow::anyhow!(m))?
            };
            if t_args.json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                print_ignore_test_result(&res);
            }
            Ok(())
        }
    }
}

async fn run_ignore_mutation(
    paths: &AppPaths,
    sock: &std::path::Path,
    daemon_live: bool,
    mutation: IgnoreRuleMutation,
    as_json: bool,
) -> Result<()> {
    let out = if daemon_live {
        match IpcClient::send(sock, &IpcRequest::UpdateIgnoreRules { mutation }).await? {
            IpcResponse::Ok(IpcPayload::IgnoreRulesUpdated(res)) => *res,
            IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
            other => bail!("unexpected IPC response: {other:?}"),
        }
    } else {
        paths.ensure_dirs()?;
        let store = StateStore::open(&paths.db_path())?;
        apply_offline_ignore_mutation(&store, mutation)?
    };

    if as_json {
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!("{}", out.message);
        if out.untracked_files + out.untracked_folders > 0 {
            println!(
                "  Untracked locally: {} file(s), {} folder(s) ({})",
                out.untracked_files,
                out.untracked_folders,
                format_human_bytes(out.untracked_bytes)
            );
        }
    }
    Ok(())
}

fn apply_offline_ignore_mutation(
    store: &StateStore,
    mutation: IgnoreRuleMutation,
) -> Result<IgnoreRulesUpdateResultDto> {
    use openboxsync_core::db::{
        NewPendingOperation, OP_PRIORITY_HEAVY_BACKGROUND, OP_PRIORITY_INCREMENTAL_SYNC,
    };
    use openboxsync_core::ignore::{
        classify_boxignore_diff, BoxignoreDiffKind, BOXIGNORE_FILENAME,
    };
    use openboxsync_core::startup::read_root_marker;
    use openboxsync_daemon::ops::DurableOpPayload;

    let mut target_root_id: Option<i64> = None;
    let mut is_relaxing = false;
    let mut boxignore_saved_root: Option<(i64, String)> = None;
    let summary = match mutation {
        IgnoreRuleMutation::SetPreset { preset, enabled } => {
            store.set_ignore_preset_enabled(preset, enabled)?;
            is_relaxing = !enabled;
            format!(
                "{} ignore preset '{}'",
                if enabled { "Enabled" } else { "Disabled" },
                preset.label()
            )
        }
        IgnoreRuleMutation::AddGlobalRule { pattern } => {
            let clean = validate_user_ignore_pattern(&pattern)?;
            store.add_global_ignore_rule(&clean)?;
            if clean.starts_with('!') {
                is_relaxing = true;
            }
            format!("Added global ignore rule '{clean}'")
        }
        IgnoreRuleMutation::RemoveGlobalRule { id_or_pattern } => {
            let existing = store.list_global_ignore_rules()?;
            let trimmed = id_or_pattern.trim();
            let matched = existing
                .into_iter()
                .find(|r| trimmed.parse::<i64>().ok() == Some(r.id) || r.pattern == trimmed)
                .ok_or_else(|| anyhow::anyhow!("Global ignore rule '{trimmed}' not found"))?;
            store.remove_global_ignore_rule(matched.id)?;
            if !matched.pattern.starts_with('!') {
                is_relaxing = true;
            }
            format!("Removed global ignore rule '{}'", matched.pattern)
        }
        IgnoreRuleMutation::ReplaceGlobalRules { patterns } => {
            let mut cleaned = Vec::new();
            for p in patterns {
                let t = p.trim();
                if !t.is_empty() && !t.starts_with('#') {
                    cleaned.push(validate_user_ignore_pattern(t)?);
                }
            }
            store.replace_global_ignore_rules(&cleaned)?;
            is_relaxing = true;
            format!("Updated {} global ignore rule(s)", cleaned.len())
        }
        IgnoreRuleMutation::AddRootRule { root_id, pattern } => {
            if store.get_sync_root(root_id)?.is_none() {
                bail!("Sync root #{root_id} not found");
            }
            let clean = validate_user_ignore_pattern(&pattern)?;
            store.add_exclusion_rule(root_id, ExclusionRuleType::Glob, &clean)?;
            if clean.starts_with('!') {
                is_relaxing = true;
            }
            target_root_id = Some(root_id);
            format!("Added ignore rule '{clean}' to root #{root_id}")
        }
        IgnoreRuleMutation::RemoveRootRule {
            root_id,
            id_or_pattern,
        } => {
            let trimmed = id_or_pattern.trim();
            let matched = store
                .list_exclusion_rules(root_id)?
                .into_iter()
                .filter(|r| r.rule_type == ExclusionRuleType::Glob)
                .find(|r| trimmed.parse::<i64>().ok() == Some(r.id) || r.pattern == trimmed)
                .ok_or_else(|| {
                    anyhow::anyhow!("Folder ignore rule '{trimmed}' not found on root #{root_id}")
                })?;
            store.remove_exclusion_rule(matched.id)?;
            if !matched.pattern.starts_with('!') {
                is_relaxing = true;
            }
            target_root_id = Some(root_id);
            format!(
                "Removed ignore rule '{}' from root #{root_id}",
                matched.pattern
            )
        }
        IgnoreRuleMutation::SaveRootBoxignore { root_id, content } => {
            let root = store
                .get_sync_root(root_id)?
                .ok_or_else(|| anyhow::anyhow!("Sync root #{root_id} not found"))?;
            if root.sync_mode == SyncMode::OnlineOnly {
                bail!(
                    "Online-Only mounts use global or per-folder ignore rules in Settings instead of a local .boxignore file"
                );
            }
            for raw_line in content.lines() {
                let trimmed = raw_line.trim();
                if !trimmed.is_empty() && !trimmed.starts_with('#') {
                    validate_user_ignore_pattern(trimmed)?;
                }
            }
            let eff = effective_sync_root_path(&root);
            let bi_path = eff.join(BOXIGNORE_FILENAME);
            let old_txt = std::fs::read_to_string(&bi_path).ok();
            is_relaxing = matches!(
                classify_boxignore_diff("", old_txt.as_deref(), Some(content.as_str())),
                BoxignoreDiffKind::RelaxedOrReordered
            );
            openboxsync_core::paths::write_file_atomic_preserve_dir(
                &bi_path,
                content.as_bytes(),
                0o644,
            )?;
            target_root_id = Some(root_id);
            boxignore_saved_root = Some((root.id, root.name.clone()));
            format!("Saved .boxignore in '{}'", root.name)
        }
    };

    let mut untracked_files = 0usize;
    let mut untracked_folders = 0usize;
    let mut untracked_bytes = 0u64;
    let mut queued_rescans = 0usize;
    for r in store.list_sync_roots()? {
        if r.sync_mode == SyncMode::OnlineOnly || target_root_id.is_some_and(|tid| tid != r.id) {
            continue;
        }
        let eff = effective_sync_root_path(&r);
        if read_root_marker(eff).is_ok_and(|m| m.uuid == r.root_marker_uuid) {
            let rep = store.untrack_ignored_items_for_root(r.id, eff, &[])?;
            untracked_files += rep.untracked_files;
            untracked_folders += rep.untracked_folders;
            untracked_bytes = untracked_bytes.saturating_add(rep.untracked_bytes);
        }
        if r.enabled {
            if let Some((bi_rid, ref bi_name)) = boxignore_saved_root {
                if bi_rid == r.id {
                    let payload = DurableOpPayload::LocalWatchSync {
                        root_id: r.id,
                        dirty_prefixes: Vec::new(),
                        shallow_dirs: Vec::new(),
                        boxignore_dirs: vec![String::new()],
                        shallow_root_scan: false,
                        full_root_scan: false,
                    };
                    let label = format!("Sync local changes in '{bi_name}'");
                    let new_op = NewPendingOperation {
                        priority: OP_PRIORITY_INCREMENTAL_SYNC,
                        op_kind: payload.op_kind().to_string(),
                        dedup_key: format!("local_watch:root={}", r.id),
                        sync_root_id: Some(r.id),
                        label: label.clone(),
                        payload_json: payload.to_json(),
                    };
                    let _ = store.enqueue_or_coalesce_pending_operation(&new_op, |_, incoming| {
                        (incoming.to_string(), label.clone())
                    });
                    queued_rescans += 1;
                }
            }
            if is_relaxing {
                let payload = DurableOpPayload::SyncNow {
                    root_id: Some(r.id),
                };
                let label = format!("Sync relaxed ignore rules in '{}'", r.name);
                let new_op = NewPendingOperation {
                    priority: OP_PRIORITY_HEAVY_BACKGROUND,
                    op_kind: payload.op_kind().to_string(),
                    dedup_key: format!("bg_sync_now:root={}", r.id),
                    sync_root_id: Some(r.id),
                    label: label.clone(),
                    payload_json: payload.to_json(),
                };
                let _ = store.enqueue_or_coalesce_pending_operation(&new_op, |_, incoming| {
                    (incoming.to_string(), label.clone())
                });
                queued_rescans += 1;
            }
        }
    }

    let snapshot = build_ignore_rules_snapshot(store)?;
    Ok(IgnoreRulesUpdateResultDto {
        snapshot,
        untracked_files,
        untracked_folders,
        untracked_bytes,
        unwatched_dirs: 0,
        queued_rescans,
        message: summary,
        status: None,
    })
}

async fn run_analyze_root_command(paths: &AppPaths, args: AnalyzeRootArgs) -> Result<()> {
    let sock = paths.socket_path();
    let daemon_live = is_socket_alive(&sock).await;

    let target_root_id: Option<i64> = match args.root.as_deref() {
        None => None,
        Some(raw) => {
            let trimmed = raw.trim();
            if let Ok(id) = trimmed.parse::<i64>() {
                Some(id)
            } else {
                paths.ensure_dirs()?;
                let store = StateStore::open(&paths.db_path())?;
                let target_norm = normalize_lexical_path(std::path::Path::new(trimmed));
                let matched = store
                    .list_sync_roots()?
                    .into_iter()
                    .find(|r| {
                        r.name == trimmed
                            || normalize_lexical_path(effective_sync_root_path(r)) == target_norm
                    })
                    .ok_or_else(|| {
                        anyhow::anyhow!("No configured sync root matches '{trimmed}'")
                    })?;
                Some(matched.id)
            }
        }
    };

    let dto = if daemon_live {
        match IpcClient::send(
            &sock,
            &IpcRequest::AnalyzeNoisyFolders {
                root_id: target_root_id,
                limit: args.limit,
            },
        )
        .await?
        {
            IpcResponse::Ok(IpcPayload::NoisyFolders(d)) => d,
            IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
            other => bail!("unexpected IPC response: {other:?}"),
        }
    } else {
        paths.ensure_dirs()?;
        let store = StateStore::open(&paths.db_path())?;
        let candidates = store.analyze_noisy_folders(target_root_id, args.limit.clamp(1, 100))?;
        NoisyFolderAdvisorDto {
            target_root_id,
            candidates,
        }
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&dto)?);
    } else {
        print_noisy_folder_advisor(&dto);
    }
    Ok(())
}

fn print_ignore_rules_snapshot(snap: &IgnoreRulesSnapshotDto, root_filter: Option<i64>) {
    println!("OpenBoxSync Ignore Rules ({UNOFFICIAL_NOTICE})");
    if root_filter.is_none() {
        println!("\n  Preset Packs:");
        for p in &snap.presets {
            println!(
                "    - [{}] {} ({})",
                if p.enabled { "enabled " } else { "disabled" },
                p.label,
                p.id.as_str()
            );
        }
        println!("\n  Global Rules ({}):", snap.global_rules.len());
        if snap.global_rules.is_empty() {
            println!("    (none)");
        } else {
            for r in &snap.global_rules {
                println!("    - [#{}] {}", r.id, r.pattern);
            }
        }
    }
    println!("\n  Per-Folder Rules:");
    for root in &snap.per_root_rules {
        println!(
            "    Root #{} '{}' ({}):",
            root.root_id, root.root_name, root.effective_path
        );
        if root.glob_rules.is_empty() && !root.has_root_boxignore {
            println!("      (no custom per-folder rules)");
        } else {
            for g in &root.glob_rules {
                println!("      - [#{}] {}", g.id, g.pattern);
            }
            if root.has_root_boxignore {
                let line_count = root
                    .root_boxignore_content
                    .as_deref()
                    .map(|c| {
                        c.lines()
                            .filter(|l| !l.trim().is_empty() && !l.trim().starts_with('#'))
                            .count()
                    })
                    .unwrap_or(0);
                println!("      - .boxignore file present ({line_count} active rule line(s))");
            }
        }
    }
}

fn print_ignore_test_result(res: &IgnorePathTestResultDto) {
    let kind = if res.is_dir { "folder" } else { "file" };
    println!("Path Test: '{}' ({kind})", res.sample_path);
    if let Some(ref rname) = res.root_name {
        println!("  Sync Folder:   {rname}");
    }
    println!(
        "  Current State: {}",
        if res.current.ignored {
            "IGNORED"
        } else if res.current.kept_by_negation {
            "SYNCED (kept via !negation override)"
        } else {
            "SYNCED"
        }
    );
    if let Some(ref layer) = res.current.matched_layer {
        let pat = res
            .current
            .matched_pattern
            .as_deref()
            .map(|p| format!(" (`{p}`)"))
            .unwrap_or_default();
        let via = res
            .current
            .matched_ancestor_dir
            .as_deref()
            .map(|a| format!(" via folder `{a}`"))
            .unwrap_or_default();
        println!("  Matched Rule:  {}{pat}{via}", layer.friendly_label());
    }
    if let Some(ref dp) = res.draft_pattern {
        println!("\n  Draft Pattern Preview (`{dp}`):");
        if let Some(ref de) = res.draft_evaluation {
            println!(
                "    Sample Path: {}",
                if de.ignored { "IGNORED" } else { "SYNCED" }
            );
        }
        if let Some(ref prev) = res.draft_tracked_preview {
            println!(
                "    Tracked Items Matched: {} file(s), {} folder(s) ({})",
                prev.matched_files,
                prev.matched_folders,
                format_human_bytes(prev.matched_bytes)
            );
            for sp in &prev.sample_paths {
                println!("      - {sp}");
            }
        }
    }
}

fn print_noisy_folder_advisor(dto: &NoisyFolderAdvisorDto) {
    println!("OpenBoxSync Heavy & Noisy Folder Advisor ({UNOFFICIAL_NOTICE})");
    if dto.candidates.is_empty() {
        println!("  No heavy or noisy tracked subfolders detected.");
        return;
    }
    for c in &dto.candidates {
        println!(
            "  - [{}] {}: {} ({} files, {} subfolders, {})",
            c.root_name,
            c.rel_path,
            c.reason,
            c.file_count,
            c.folder_count,
            format_human_bytes(c.total_bytes)
        );
        if let Some(ref gp) = c.suggested_global_pattern {
            println!("      Suggested ignore rule: openboxsync ignore add '{gp}'");
        } else {
            println!(
                "      Suggested folder ignore: openboxsync ignore add '{}' --root-id {}",
                c.suggested_root_pattern, c.sync_root_id
            );
        }
        if c.can_make_online_only {
            println!(
                "      Or free disk space (0 B): openboxsync make-online-only '{}'",
                c.full_local_path
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli_headless::CloudPresetCliArg;

    #[test]
    fn test_cli_cloud_preset_accepts_both_govcloud_and_gov_cloud() {
        use clap::CommandFactory;
        Cli::command().debug_assert();

        for raw in ["govcloud", "gov-cloud"] {
            let parsed =
                Cli::try_parse_from(["openboxsync", "auth-test", "--cloud-preset", raw]).unwrap();
            let Some(Commands::AuthTest(args)) = parsed.command else {
                panic!("expected AuthTest subcommand");
            };
            assert_eq!(args.cloud_preset, Some(CloudPresetCliArg::GovCloud));
        }

        let parsed_code = Cli::try_parse_from([
            "openboxsync",
            "auth-test",
            "--provider",
            "cli",
            "--login",
            "--code",
        ])
        .unwrap();
        let Some(Commands::AuthTest(code_args)) = parsed_code.command else {
            panic!("expected AuthTest subcommand");
        };
        assert!(code_args.login);
        assert!(code_args.manual_code);
    }

    #[test]
    fn test_cli_parses_cache_pin_unpin_query_badges_and_badges_subcommands() {
        let p_cache = Cli::try_parse_from([
            "openboxsync",
            "cache",
            "set",
            "--max-mb",
            "512",
            "--idle-evict-secs",
            "120",
        ])
        .unwrap();
        assert!(matches!(p_cache.command, Some(Commands::Cache(_))));

        let p_empty = Cli::try_parse_from(["openboxsync", "cache", "empty", "--json"]).unwrap();
        assert!(matches!(p_empty.command, Some(Commands::Cache(_))));

        let p_pin = Cli::try_parse_from(["openboxsync", "pin", "/tmp/a", "/tmp/b"]).unwrap();
        let Some(Commands::Pin(pin_args)) = p_pin.command else {
            panic!("expected Pin subcommand");
        };
        assert_eq!(pin_args.paths.len(), 2);

        let p_unpin = Cli::try_parse_from(["openboxsync", "unpin", "/tmp/a"]).unwrap();
        assert!(matches!(p_unpin.command, Some(Commands::Unpin(_))));

        let p_qb =
            Cli::try_parse_from(["openboxsync", "query-badges", "--json", "/tmp/a"]).unwrap();
        assert!(matches!(p_qb.command, Some(Commands::QueryBadges(_))));

        for sub in ["install", "uninstall", "status"] {
            let parsed = Cli::try_parse_from(["openboxsync", "badges", sub]).unwrap();
            assert!(matches!(parsed.command, Some(Commands::Badges(_))));
        }

        let p_adopt = Cli::try_parse_from([
            "openboxsync",
            "adopt",
            "/tmp/OldBox",
            "--box-folder-id",
            "0",
            "--dry-run",
            "--policy",
            "cloud",
            "--override",
            "notes.txt=use_local",
        ])
        .unwrap();
        let Some(Commands::Adopt(adopt_args)) = p_adopt.command else {
            panic!("expected Adopt subcommand");
        };
        assert!(adopt_args.dry_run);
        assert_eq!(adopt_args.box_folder_id, "0");
        assert_eq!(adopt_args.policy, AdoptionPolicyArg::CloudAuthoritative);
        assert_eq!(adopt_args.overrides, vec!["notes.txt=use_local"]);

        let p_oo =
            Cli::try_parse_from(["openboxsync", "make-online-only", "/tmp/Box/Archive"]).unwrap();
        assert!(matches!(p_oo.command, Some(Commands::MakeOnlineOnly(_))));

        let p_rl =
            Cli::try_parse_from(["openboxsync", "restore-local", "/tmp/Box/Archive"]).unwrap();
        assert!(matches!(p_rl.command, Some(Commands::RestoreLocal(_))));

        let p_rr = Cli::try_parse_from([
            "openboxsync",
            "rename-root",
            "/tmp/Box/Archive",
            "ColdArchive",
        ])
        .unwrap();
        let Some(Commands::RenameRoot(rr_args)) = p_rr.command else {
            panic!("expected RenameRoot subcommand");
        };
        assert_eq!(rr_args.root_or_path, "/tmp/Box/Archive");
        assert_eq!(rr_args.new_name, "ColdArchive");

        for (sub, expected) in [
            ("approve", CircuitBreakerResolutionArg::Approve),
            ("restore", CircuitBreakerResolutionArg::Restore),
            ("skip", CircuitBreakerResolutionArg::Skip),
        ] {
            let p_cb =
                Cli::try_parse_from(["openboxsync", "circuit-breaker", sub, "--root-id", "3"])
                    .unwrap();
            let Some(Commands::CircuitBreaker(cb_args)) = p_cb.command else {
                panic!("expected CircuitBreaker subcommand");
            };
            assert_eq!(cb_args.action, expected);
            assert_eq!(cb_args.root_id, Some(3));
        }

        let p_upd = Cli::try_parse_from([
            "openboxsync",
            "update",
            "--check",
            "--skip-version",
            "0.5.0",
        ])
        .unwrap();
        let Some(Commands::Update(upd_args)) = p_upd.command else {
            panic!("expected Update subcommand");
        };
        assert!(upd_args.check);
        assert_eq!(upd_args.skip_version.as_deref(), Some("0.5.0"));

        let p_ig_add = Cli::try_parse_from([
            "openboxsync",
            "ignore",
            "add",
            "!important.log",
            "--root-id",
            "3",
        ])
        .unwrap();
        assert!(matches!(p_ig_add.command, Some(Commands::Ignore(_))));

        let p_ig_preset = Cli::try_parse_from([
            "openboxsync",
            "ignore",
            "preset",
            "python",
            "--enable",
            "--json",
        ])
        .unwrap();
        assert!(matches!(p_ig_preset.command, Some(Commands::Ignore(_))));

        let p_ig_test = Cli::try_parse_from([
            "openboxsync",
            "ignore",
            "test",
            "src/__pycache__/a.pyc",
            "--pattern",
            "*.pyc",
        ])
        .unwrap();
        assert!(matches!(p_ig_test.command, Some(Commands::Ignore(_))));

        let p_adv = Cli::try_parse_from([
            "openboxsync",
            "analyze-root",
            "3",
            "--limit",
            "10",
            "--json",
        ])
        .unwrap();
        let Some(Commands::AnalyzeRoot(adv_args)) = p_adv.command else {
            panic!("expected AnalyzeRoot subcommand");
        };
        assert_eq!(adv_args.root.as_deref(), Some("3"));
        assert_eq!(adv_args.limit, 10);
        assert!(adv_args.json);
    }

    #[test]
    fn test_ui_auto_start_policy_and_permission_denied_hint() {
        let normal_ui = Cli::try_parse_from(["openboxsync", "--ui", "--folders"]).unwrap();
        assert!(should_auto_start_daemon_for_ui(&normal_ui));

        let smoke_ui =
            Cli::try_parse_from(["openboxsync", "--ui", "--folders", "--smoke-check"]).unwrap();
        assert!(!should_auto_start_daemon_for_ui(&smoke_ui));

        let auto_close_ui =
            Cli::try_parse_from(["openboxsync", "--ui", "--auto-close-ms", "500"]).unwrap();
        assert!(!should_auto_start_daemon_for_ui(&auto_close_ui));

        let opt_out_ui =
            Cli::try_parse_from(["openboxsync", "--ui", "--no-auto-start-daemon"]).unwrap();
        assert!(!should_auto_start_daemon_for_ui(&opt_out_ui));

        let io_err = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "permission denied",
        ));
        let hinted = attach_permission_hint(io_err, std::path::Path::new("/tmp/obs.AppImage.home"));
        assert!(hinted.to_string().contains("chown -R"));

        let other_err =
            anyhow::Error::new(std::io::Error::new(std::io::ErrorKind::NotFound, "missing"));
        let plain =
            attach_permission_hint(other_err, std::path::Path::new("/tmp/obs.AppImage.home"));
        assert!(!plain.to_string().contains("chown -R"));
    }

    #[test]
    fn test_headless_and_server_cli_subcommands_parse() {
        use crate::cli_headless::{
            BandwidthSubcommand, ConflictChoiceCliArg, ConflictsSubcommand, ProviderKindArg,
            RecoveryActionCliArg, RecoverySubcommand, RootsSubcommand, ServiceSubcommand,
            SubjectTypeArg, SyncModeCliArg,
        };

        let p_daemon = Cli::try_parse_from([
            "openboxsync",
            "--headless",
            "--system",
            "--log-format",
            "json",
            "--max-upload-kbps",
            "2048",
            "--max-download-kbps",
            "4096",
            "--low-freq-interval-secs",
            "900",
        ])
        .unwrap();
        assert!(p_daemon.headless);
        assert!(p_daemon.system);
        assert_eq!(p_daemon.log_format.as_deref(), Some("json"));
        assert_eq!(p_daemon.max_upload_kbps, Some(2048));
        assert_eq!(p_daemon.max_download_kbps, Some(4096));
        assert_eq!(p_daemon.low_freq_interval_secs, Some(900));

        let p_ccg = Cli::try_parse_from([
            "openboxsync",
            "auth-test",
            "--provider",
            "ccg",
            "--client-id",
            "cid",
            "--client-secret",
            "csec",
            "--subject-type",
            "enterprise",
            "--subject-id",
            "12345",
            "--as-user",
            "999",
            "--json",
        ])
        .unwrap();
        let Some(Commands::AuthTest(auth_args)) = p_ccg.command else {
            panic!("expected AuthTest");
        };
        assert_eq!(auth_args.provider, ProviderKindArg::Ccg);
        assert_eq!(auth_args.subject_type, Some(SubjectTypeArg::Enterprise));
        assert_eq!(auth_args.subject_id.as_deref(), Some("12345"));
        assert_eq!(auth_args.as_user.as_deref(), Some("999"));
        assert!(auth_args.json);

        let p_manual = Cli::try_parse_from([
            "openboxsync",
            "auth-test",
            "--login",
            "--manual-code",
            "--auth-code",
            "http://127.0.0.1:53682/callback?code=abc&state=xyz",
        ])
        .unwrap();
        let Some(Commands::AuthTest(m_args)) = p_manual.command else {
            panic!("expected AuthTest");
        };
        assert!(m_args.login);
        assert!(m_args.manual_code);
        assert!(m_args.auth_code.is_some());

        let p_setup = Cli::try_parse_from([
            "openboxsync",
            "--headless",
            "setup",
            "--default-root",
            "/srv/data/box",
            "--sync-box-folder-id",
            "777",
            "--mode",
            "backup-upload-only",
        ])
        .unwrap();
        let Some(Commands::Setup(setup_args)) = p_setup.command else {
            panic!("expected Setup");
        };
        assert_eq!(setup_args.sync_box_folder_id.as_deref(), Some("777"));
        assert_eq!(setup_args.mode, SyncModeCliArg::BackupUploadOnly);

        let p_ls = Cli::try_parse_from(["openboxsync", "ls", "42", "--all", "--json"]).unwrap();
        let Some(Commands::Ls(ls_args)) = p_ls.command else {
            panic!("expected Ls");
        };
        assert_eq!(ls_args.folder_id, "42");
        assert!(ls_args.all);
        assert!(ls_args.json);

        let p_roots = Cli::try_parse_from([
            "openboxsync",
            "roots",
            "add",
            "--box-folder-id",
            "99",
            "--path",
            "/data/lab",
            "--mode",
            "backup",
            "--json",
        ])
        .unwrap();
        let Some(Commands::Roots(roots_args)) = p_roots.command else {
            panic!("expected Roots");
        };
        assert!(matches!(roots_args.action, RootsSubcommand::Add(_)));

        let p_set_mode =
            Cli::try_parse_from(["openboxsync", "roots", "set-mode", "1", "low-freq-clone"])
                .unwrap();
        let Some(Commands::Roots(sm_args)) = p_set_mode.command else {
            panic!("expected Roots set-mode");
        };
        assert!(matches!(sm_args.action, RootsSubcommand::SetMode(_)));

        let p_desel = Cli::try_parse_from([
            "openboxsync",
            "deselect-subtree",
            "Archive/2020",
            "--root-id",
            "1",
            "--dirty-policy",
            "upload",
        ])
        .unwrap();
        assert!(matches!(
            p_desel.command,
            Some(Commands::DeselectSubtree(_))
        ));

        let p_conf = Cli::try_parse_from([
            "openboxsync",
            "conflicts",
            "resolve",
            "f_900",
            "--choice",
            "keep-both",
        ])
        .unwrap();
        let Some(Commands::Conflicts(conf_args)) = p_conf.command else {
            panic!("expected Conflicts");
        };
        let ConflictsSubcommand::Resolve(res_args) = conf_args.action else {
            panic!("expected Conflicts Resolve");
        };
        assert_eq!(res_args.choice, ConflictChoiceCliArg::KeepBoth);

        let p_rec = Cli::try_parse_from([
            "openboxsync",
            "recovery",
            "apply",
            "relink-root",
            "--root-id",
            "2",
            "--new-path",
            "/mnt/nvme/Box",
        ])
        .unwrap();
        let Some(Commands::Recovery(rec_args)) = p_rec.command else {
            panic!("expected Recovery");
        };
        let RecoverySubcommand::Apply(apply_args) = rec_args.action else {
            panic!("expected Recovery Apply");
        };
        assert_eq!(apply_args.action, RecoveryActionCliArg::RelinkRoot);
        assert_eq!(apply_args.root_id, Some(2));

        let p_svc = Cli::try_parse_from([
            "openboxsync",
            "service",
            "install",
            "--print-only",
            "--no-systemctl",
        ])
        .unwrap();
        let Some(Commands::Service(svc_args)) = p_svc.command else {
            panic!("expected Service");
        };
        assert!(matches!(svc_args.action, ServiceSubcommand::Install(_)));

        let p_bw = Cli::try_parse_from([
            "openboxsync",
            "bandwidth",
            "set",
            "--max-upload-kbps",
            "1024",
            "--max-download-kbps",
            "0",
        ])
        .unwrap();
        let Some(Commands::Bandwidth(bw_args)) = p_bw.command else {
            panic!("expected Bandwidth");
        };
        assert!(matches!(bw_args.action, BandwidthSubcommand::Set(_)));

        let p_chk = Cli::try_parse_from([
            "openboxsync",
            "status",
            "--check",
            "--alert-cmd",
            "logger openboxsync-alert",
            "--json",
        ])
        .unwrap();
        let Some(Commands::Status(st_args)) = p_chk.command else {
            panic!("expected Status");
        };
        assert!(st_args.check);
        assert_eq!(
            st_args.alert_cmd.as_deref(),
            Some("logger openboxsync-alert")
        );
        assert!(st_args.json);
    }
}
