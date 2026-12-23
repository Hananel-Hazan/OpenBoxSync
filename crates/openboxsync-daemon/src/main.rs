mod cli_alerts;
mod cli_headless;
mod cli_ignore_audit;
mod cli_ops;
mod cli_recipe;
mod cli_report;
mod cli_share;
mod cli_split;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use cli_alerts::{run_alerts_command, AlertsCommandArgs};
use cli_ignore_audit::{run_ignore_audit_command_async, IgnoreAuditArgs};
use cli_ops::{
    run_activity_command, run_config_command, run_diagnostics_command, ActivityCommandArgs,
    ConfigCommandArgs, DiagnosticsCommandArgs,
};
use cli_recipe::{run_recipe_command, RecipeCommandArgs};
use cli_report::{run_report_command, ReportCommandArgs};
use cli_share::{
    run_open_web_command, run_share_command, run_share_link_command, OpenWebArgs, ShareCommandArgs,
    ShareLinkArgs,
};
use cli_split::{run_restore_split, RestoreSplitArgs};
use mimalloc::MiMalloc;

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;
use cli_headless::{
    run_auth_test_command, run_bandwidth_command, run_conflicts_command,
    run_deselect_subtree_command, run_ls_command, run_recovery_command, run_restore_command,
    run_roots_command, run_service_command, run_setup_command, run_status_command,
    AuthTestCommandArgs, BandwidthCommandArgs, ConflictsCommandArgs, DeselectSubtreeArgs,
    LsCommandArgs, RecoveryCommandArgs, RestoreCommandArgs, RootsCommandArgs, ServiceCommandArgs,
    SetupCommandArgs, StatusCommandArgs,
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
use openboxsync_core::db::{StateStore, SyncMode, TransferDirection};
use openboxsync_core::desktop_args::decode_cli_path_or_file_uri;
use openboxsync_core::ignore::{IgnorePresetId, IgnoreProfileBundle};
use openboxsync_core::ipc::{
    apply_offline_ignore_mutation, build_ignore_rules_snapshot, evaluate_ignore_path_test,
    is_socket_alive, is_ui_instance_running, send_ui_activation_signal, AdoptionJobState,
    BadgesStatusDto, DaemonStatus, HydrationStatusDto, IgnorePathTestResultDto, IgnoreRuleMutation,
    IgnoreRulesSnapshotDto, IpcClient, IpcPayload, IpcRequest, IpcResponse, NoisyFolderAdvisorDto,
    PathBadgeEntry, PathBadgeStatus, RecoveryAction, RootStatusSummary, UiActivationSignal,
    UnsyncedRemoteFoldersDto,
};
use openboxsync_core::logging::{init_daemon_logging_with_format, LogFormat};
use openboxsync_core::paths::{
    ensure_not_running_as_root, format_state_root_permission_hint,
    format_system_admin_permission_hint, is_headless_environment, is_system_mode_enabled,
    spawn_detached_daemon, AppPaths, DetachedDaemonLaunch, RealUserHome,
};
use openboxsync_core::startup::{
    active_openboxsync_fuse_mounts, effective_sync_root_path, is_strict_subpath,
    normalize_lexical_path, resolve_existing_prefix_with_fuse_mounts,
    validate_cache_path_not_in_sync_roots, StartupEnvironment, StartupMode, StartupValidator,
};
use openboxsync_core::transfers::format_human_bytes;
use openboxsync_core::updater::{
    check_for_updates_for_kind, download_verify_and_swap_binary,
    load_cached_update_status_for_target, resolve_self_update_target,
    set_auto_update_check_enabled, set_skipped_update_version,
    sweep_stale_appimage_update_artifacts, UpdateInstallKind, UpdateStatusDto, UpdaterConfig,
};
use openboxsync_core::UNOFFICIAL_NOTICE;
use openboxsync_daemon::daemon::{resolve_ui_binary_path, start_daemon, DaemonConfig};
use openboxsync_daemon::notifications::{
    DesktopNotifier, NoopNotifier, NotificationUrgency, Notifier,
};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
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
    /// List or toggle curated ignore preset packs (`ai_coding_agents`, `scientific_and_data_tools`, `local_llm_model_caches`, `ml_experiment_logs`, `python_ml_caches`, `build_outputs`, `ide_metadata`, `logs_and_temp`, `git_repositories`, `env_and_system_caches`)
    Preset(IgnorePresetArgs),
    /// List or apply curated multi-preset bundles (`developer`, `research`, `server`) that keep configs and skip reinstallable bloat
    Profile(IgnoreProfileArgs),
    /// Test whether a sample path is ignored (and optionally preview a draft pattern before saving)
    Test(IgnoreTestArgs),
    /// Audit a sync root or local directory for heavy tiny-file folders, .gitignore overlaps, and cache candidates
    Audit(IgnoreAuditArgs),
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
    /// Preset ID or alias (`ai`, `science`, `llm`, `ml-logs`, `python`, `build`, `ide`, `logs`, `git`, `server`); omit to list all presets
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
struct IgnoreProfileArgs {
    /// Profile bundle name (`developer`, `research`, `server`); omit to list available bundles
    profile: Option<String>,

    /// Enable all presets in the named profile bundle (additive; never touches `.git/` or custom rules)
    #[arg(long)]
    apply: bool,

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

    /// Explicit path to the installed binary or `.AppImage` to update (defaults to `$APPIMAGE` or current binary)
    #[arg(long, alias = "binary-path")]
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
struct CircuitBreakerArgs {
    /// Action: `status`, `approve`, `restore`, or `skip`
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
    /// One or more local file or folder paths (or `file://` URIs) inside a configured sync root
    #[arg(required = true, allow_hyphen_values = true)]
    paths: Vec<String>,

    /// Show a desktop notification summarizing completion or errors (used by file manager right-click menus)
    #[arg(long)]
    notify: bool,

    /// Emit raw JSON response
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct UnsyncPathsArgs {
    /// One or more local file or folder paths (or `file://` URIs) inside a configured sync root
    #[arg(required = true, allow_hyphen_values = true)]
    paths: Vec<String>,

    /// Explicitly confirm stopping sync and removing clean local copies when targeting an entire top-level sync root
    #[arg(short = 'y', long)]
    yes: bool,

    /// Show a desktop notification summarizing completion or errors (used by file manager right-click menus)
    #[arg(long)]
    notify: bool,

    /// Emit raw JSON response
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct CloudHereArgs {
    /// Target synced local directory (or `file://` URI; defaults to current directory)
    #[arg(allow_hyphen_values = true)]
    dir: Option<String>,

    /// Re-include the matching unsynced Box folder (by name or Box folder ID) and keep it offline on this PC
    #[arg(
        long,
        value_name = "NAME_OR_BOX_ID",
        conflicts_with = "keep_online_only",
        allow_hyphen_values = true
    )]
    keep_offline: Option<String>,

    /// Re-include the matching unsynced Box folder (by name or Box folder ID) as Online-Only (0 B)
    #[arg(
        long,
        value_name = "NAME_OR_BOX_ID",
        conflicts_with = "keep_offline",
        allow_hyphen_values = true
    )]
    keep_online_only: Option<String>,

    /// Emit raw JSON response
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct RefreshPathsArgs {
    /// Optional local file or folder paths (or `file://` URIs) to refresh from Box
    #[arg(allow_hyphen_values = true)]
    paths: Vec<String>,

    /// Show a desktop notification summarizing completion or errors (used by file manager right-click menus)
    #[arg(long)]
    notify: bool,

    /// Emit raw JSON response
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct QueryBadgesArgs {
    /// One or more local file or folder paths (or `file://` URIs) to inspect
    #[arg(required = true, allow_hyphen_values = true)]
    paths: Vec<String>,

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

    /// Skip best-effort desktop service-menu cache refresh (`kbuildsycoca6` / Explorer `SHChangeNotify`)
    #[arg(long)]
    no_refresh_caches: bool,

    /// Emit raw JSON response
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct BadgesUninstallArgs {
    /// Skip best-effort desktop service-menu cache refresh (`kbuildsycoca6` / Explorer `SHChangeNotify`)
    #[arg(long)]
    no_refresh_caches: bool,

    /// Also cleanly unregister all configured Online-Only cloud sync roots (`CfUnregisterSyncRoot` on Windows / `fusermount3 -uz` on Linux)
    #[arg(long)]
    unregister_cloud_roots: bool,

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
    /// Local path (or `file://` URI) of the target subfolder
    #[arg(allow_hyphen_values = true)]
    path: String,

    /// Show a desktop notification summarizing completion or errors (used by file manager right-click menus)
    #[arg(long)]
    notify: bool,

    /// Emit raw JSON response
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct IncludeSubtreeArgs {
    /// Local path (or `file://` URI) of the previously excluded subfolder inside a configured sync root
    #[arg(allow_hyphen_values = true)]
    path: String,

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

    /// Optional local file or folder paths (or `file://` URIs) for a targeted refresh
    #[arg(allow_hyphen_values = true)]
    paths: Vec<String>,

    /// Show a desktop notification summarizing completion or errors (used by file manager right-click menus)
    #[arg(long)]
    notify: bool,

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

fn main() -> Result<()> {
    openboxsync_core::reconciler::register_allocator_trim_hook(trim_mimalloc_heap);
    raise_open_file_limit();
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
    rt.block_on(Box::pin(async_main()))
}

async fn async_main() -> Result<()> {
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
                &paths,
                system_mode,
                headless_mode,
                &cli.api_base_url,
                &cli.upload_base_url,
                cli.max_upload_kbps,
                cli.max_download_kbps,
                cli.low_freq_interval_secs,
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
            &paths,
            system_mode,
            log_format,
            cli.max_upload_kbps,
            cli.max_download_kbps,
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
        Some(Commands::AnalyzeRoot(args)) => Box::pin(run_analyze_root_command(&paths, args)).await,
        Some(Commands::Update(args)) => Box::pin(run_update_command(&paths, args)).await,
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
        .map_err(|e| attach_permission_hint(e.into(), paths.root(), system_mode))?;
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
                "  Circuit Breaker:  '{}' (id={}) paused ({} missing file(s) > limit {}){scope_note}",
                cb.root_name, cb.sync_root_id, cb.detected_file_deletes, cb.limit
            );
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

const CLI_PROGRESS_NOTICE_DELAY: Duration = Duration::from_millis(1500);

fn build_cli_notifier(
    notify: bool,
    no_notifications: bool,
    headless_mode: bool,
) -> (Arc<dyn Notifier>, bool) {
    if notify && !no_notifications && !headless_mode {
        (Arc::new(DesktopNotifier::new_cli_direct()), true)
    } else {
        (Arc::new(NoopNotifier), false)
    }
}

fn display_item_name(path: &Path) -> String {
    path.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| path.display().to_string())
}

fn format_friendly_daemon_error(code: &str, message: &str, item_name: &str) -> String {
    match code {
        "paused" => "OpenBoxSync is paused. Resume syncing and try again.".to_string(),
        "auth_missing" => {
            "OpenBoxSync is not signed in. Open OpenBoxSync to sign in to Box first.".to_string()
        }
        "fuse_unavailable" => {
            "Online-Only mode requires Linux fuse3 to be installed on this computer.".to_string()
        }
        "not_on_box" => format!(
            "'{item_name}' is not synced to Box yet. Wait for sync to finish and try again."
        ),
        "dirty_local_edits" => format!(
            "'{item_name}' has open or unsynced files. Save and close them, wait for sync to finish, and try again."
        ),
        "confirmation_required" | "confirm_root_unsync_required" => format!(
            "'{item_name}' is an entire top-level synced folder. Open OpenBoxSync Folders (or pass --yes on the CLI) to stop syncing the whole folder."
        ),
        "unsupported_mode" => message.to_string(),
        "invalid_path" if message.contains("overlaps existing sync root") => format!(
            "'{item_name}' already contains an Online-Only subfolder inside it, so it cannot be converted as a whole."
        ),
        _ => message.to_string(),
    }
}

fn format_dirty_blocked_message(
    item_name: &str,
    dirty_paths: &[String],
    restoring_local: bool,
) -> String {
    let sample = dirty_paths
        .first()
        .map(|s| s.as_str())
        .unwrap_or("unsynced item");
    match (dirty_paths.len(), restoring_local) {
        (1, false) => format!(
            "'{item_name}' has 1 unsynced local file ({sample}). Wait for sync to finish and try again."
        ),
        (n, false) => format!(
            "'{item_name}' has {n} unsynced local files (including {sample}). Wait for sync to finish and try again."
        ),
        (1, true) => format!(
            "'{item_name}' has 1 unsynced change waiting to upload ({sample}). Wait for upload to finish and try again."
        ),
        (n, true) => format!(
            "'{item_name}' has {n} unsynced changes waiting to upload (including {sample}). Wait for upload to finish and try again."
        ),
    }
}

fn normalize_rel_components(rel: &Path) -> String {
    rel.components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn match_path_to_root_summaries<'a>(
    target: &Path,
    roots: &'a [RootStatusSummary],
) -> Option<(&'a RootStatusSummary, String)> {
    let lex_target = normalize_lexical_path(target);
    let mut best_lex: Option<(&RootStatusSummary, String, usize)> = None;
    for root in roots {
        let lex_root = normalize_lexical_path(Path::new(&root.effective_path));
        if let Ok(rel) = lex_target.strip_prefix(&lex_root) {
            let depth = lex_root.components().count();
            if best_lex.as_ref().is_none_or(|(_, _, d)| depth > *d) {
                best_lex = Some((root, normalize_rel_components(rel), depth));
            }
        }
    }
    if let Some((root, rel, _)) = best_lex {
        return Some((root, rel));
    }

    let fuse_mounts = active_openboxsync_fuse_mounts();
    let res_target = resolve_existing_prefix_with_fuse_mounts(target, &fuse_mounts);
    let mut best_res: Option<(&RootStatusSummary, String, usize)> = None;
    for root in roots {
        let res_root =
            resolve_existing_prefix_with_fuse_mounts(Path::new(&root.effective_path), &fuse_mounts);
        if let Ok(rel) = res_target.strip_prefix(&res_root) {
            let depth = res_root.components().count();
            if best_res.as_ref().is_none_or(|(_, _, d)| depth > *d) {
                best_res = Some((root, normalize_rel_components(rel), depth));
            }
        }
    }
    best_res.map(|(root, rel, _)| (root, rel))
}

fn has_enclosing_disk_root_summary(
    root: &RootStatusSummary,
    all_roots: &[RootStatusSummary],
) -> bool {
    let root_path = Path::new(&root.effective_path);
    all_roots.iter().any(|other| {
        other.id != root.id
            && matches!(
                other.sync_mode,
                SyncMode::ActiveTwoWay | SyncMode::LowFreqClone
            )
            && is_strict_subpath(root_path, Path::new(&other.effective_path))
    })
}

fn rel_path_matches_exclusion(rel_path: &str, excluded_rel_paths: &[String]) -> bool {
    let norm = openboxsync_core::ignore::normalize_rel_path(rel_path);
    if norm.is_empty() {
        return false;
    }
    excluded_rel_paths.iter().any(|raw| {
        let ex = openboxsync_core::ignore::normalize_rel_path(raw);
        !ex.is_empty() && (norm == ex || norm.starts_with(&format!("{ex}/")))
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SmartOfflineAction {
    SetPinned { pinned: bool },
    ConvertSubtreeToOnlineOnly,
    RestoreSubtreeToLocal,
    AlreadyOffline { root_name: String },
    Rejected { code: &'static str, message: String },
}

fn plan_smart_offline_action(
    target: &Path,
    roots: &[RootStatusSummary],
    pinned: bool,
    is_dir: bool,
    is_symlink: bool,
    exists: bool,
) -> SmartOfflineAction {
    let item_name = display_item_name(target);
    let Some((root, rel_path)) = match_path_to_root_summaries(target, roots) else {
        return SmartOfflineAction::Rejected {
            code: "not_in_sync_root",
            message: format!("'{item_name}' is not inside any synced OpenBoxSync folder."),
        };
    };

    if root.sync_mode == SyncMode::OnlineOnly {
        if pinned && rel_path.is_empty() && has_enclosing_disk_root_summary(root, roots) {
            return SmartOfflineAction::RestoreSubtreeToLocal;
        }
        return SmartOfflineAction::SetPinned { pinned };
    }

    if pinned {
        if !rel_path.is_empty() && rel_path_matches_exclusion(&rel_path, &root.excluded_rel_paths) {
            return SmartOfflineAction::Rejected {
                code: "excluded_subtree",
                message: format!(
                    "'{item_name}' is currently skipped in selective sync. Re-include it in OpenBoxSync Folders to keep it offline."
                ),
            };
        }
        return SmartOfflineAction::AlreadyOffline {
            root_name: root.name.clone(),
        };
    }

    if root.sync_mode == SyncMode::BackupUploadOnly {
        return SmartOfflineAction::Rejected {
            code: "unsupported_mode",
            message: format!(
                "'{}' is a read-only One-Way Backup folder and cannot be made Online-Only.",
                root.name
            ),
        };
    }
    if rel_path.is_empty() {
        return SmartOfflineAction::Rejected {
            code: "top_level_root",
            message: format!(
                "'{}' is a top-level synced folder. Open OpenBoxSync Folders to switch the whole folder to Online-Only, or right-click a subfolder inside it.",
                root.name
            ),
        };
    }
    if !exists {
        return SmartOfflineAction::Rejected {
            code: "not_found",
            message: format!("'{item_name}' was not found on disk."),
        };
    }
    if is_symlink {
        return SmartOfflineAction::Rejected {
            code: "invalid_path",
            message: format!("'{item_name}' is a symbolic link and cannot be made Online-Only."),
        };
    }
    if !is_dir {
        return SmartOfflineAction::Rejected {
            code: "single_file_in_local_root",
            message: format!(
                "'{item_name}' is a single file inside regular synced folder '{}'. Individual files cannot be made Online-Only on their own; right-click its folder instead.",
                root.name
            ),
        };
    }

    SmartOfflineAction::ConvertSubtreeToOnlineOnly
}

fn summarize_pin_batch_notification(
    pinned: bool,
    changed: &[String],
    already: &[String],
    errors: &[String],
) -> (String, String, NotificationUrgency) {
    let ok_verb = if pinned {
        "Kept Offline"
    } else {
        "Made Online-Only"
    };
    let fail_verb = if pinned {
        "Could Not Keep Offline"
    } else {
        "Could Not Make Online-Only"
    };
    let partial_verb = if pinned {
        "Keep Offline Partially Completed"
    } else {
        "Make Online-Only Partially Completed"
    };

    if errors.is_empty() {
        if changed.len() == 1 && already.is_empty() {
            return (
                ok_verb.to_string(),
                changed[0].clone(),
                NotificationUrgency::Normal,
            );
        }
        if changed.is_empty() && already.len() == 1 {
            return (
                "Already Kept Offline".to_string(),
                already[0].clone(),
                NotificationUrgency::Low,
            );
        }
        if changed.is_empty() {
            return (
                "Already Kept Offline".to_string(),
                format!(
                    "All {} selected items are already kept offline.",
                    already.len()
                ),
                NotificationUrgency::Low,
            );
        }
        let body = if already.is_empty() {
            format!("Updated {} items.", changed.len())
        } else {
            format!(
                "Updated {} item(s) ({} already kept offline).",
                changed.len(),
                already.len()
            )
        };
        return (ok_verb.to_string(), body, NotificationUrgency::Normal);
    }

    let ok_total = changed.len() + already.len();
    if ok_total == 0 {
        let body = if errors.len() == 1 {
            errors[0].clone()
        } else {
            format!("Could not update {} items: {}", errors.len(), errors[0])
        };
        return (fail_verb.to_string(), body, NotificationUrgency::Normal);
    }

    let body = format!(
        "Updated {ok_total} item(s), but {} failed: {}",
        errors.len(),
        errors[0]
    );
    (partial_verb.to_string(), body, NotificationUrgency::Normal)
}

async fn notify_cli_ipc_error(
    notifier: &Arc<dyn Notifier>,
    notify_enabled: bool,
    err: &anyhow::Error,
    not_running_body: &str,
) {
    if !notify_enabled {
        return;
    }
    let is_timeout = err
        .chain()
        .find_map(|cause| cause.downcast_ref::<openboxsync_core::ipc::IpcError>())
        .is_some_and(|ipc_err| ipc_err.is_timeout());
    if is_timeout {
        notifier
            .notify(
                "OpenBoxSync Is Busy",
                "OpenBoxSync is still finishing another operation. Please try again shortly.",
                NotificationUrgency::Normal,
            )
            .await;
    } else {
        notifier
            .notify(
                "OpenBoxSync Is Not Running",
                not_running_body,
                NotificationUrgency::Normal,
            )
            .await;
    }
}

async fn send_ipc_with_delayed_notice(
    sock: &Path,
    req: &IpcRequest,
    timeout: Duration,
    notifier: &Arc<dyn Notifier>,
    notify_progress: bool,
    progress_title: &str,
    progress_body: &str,
) -> Result<IpcResponse> {
    let progress_task = if notify_progress {
        let notifier_bg = Arc::clone(notifier);
        let title_bg = progress_title.to_string();
        let body_bg = progress_body.to_string();
        Some(tokio::spawn(async move {
            tokio::time::sleep(CLI_PROGRESS_NOTICE_DELAY).await;
            notifier_bg
                .notify(&title_bg, &body_bg, NotificationUrgency::Low)
                .await;
        }))
    } else {
        None
    };

    let res = IpcClient::send_with_timeout(sock, req, timeout).await;
    if let Some(handle) = progress_task {
        handle.abort();
        let _ = handle.await;
    }
    res.with_context(|| format!("failed to contact OpenBoxSync daemon at {}", sock.display()))
}

async fn query_badge_after_subtree_change(
    sock: &Path,
    abs_str: &str,
    fallback_mode: SyncMode,
    fallback_status: PathBadgeStatus,
    fallback_pinned: bool,
    root_id: Option<i64>,
) -> PathBadgeEntry {
    if let Ok(IpcResponse::Ok(IpcPayload::PathBadges(mut entries))) = IpcClient::send(
        sock,
        &IpcRequest::QueryPathBadges {
            paths: vec![abs_str.to_string()],
        },
    )
    .await
    {
        if let Some(entry) = entries.pop() {
            return entry;
        }
    }
    PathBadgeEntry {
        path: abs_str.to_string(),
        status: fallback_status,
        pinned: fallback_pinned,
        sync_mode: Some(fallback_mode),
        sync_root_id: root_id,
        is_dir: true,
        detail: None,
    }
}

async fn run_sync_command(
    paths: &AppPaths,
    args: TargetRootArgs,
    no_notifications: bool,
    headless_mode: bool,
) -> Result<()> {
    if !args.paths.is_empty() && args.root_id.is_none() {
        return run_refresh_paths_nonempty(
            paths,
            &args.paths,
            args.notify,
            args.json,
            no_notifications,
            headless_mode,
        )
        .await;
    }
    let (notifier, notify_enabled) =
        build_cli_notifier(args.notify, no_notifications, headless_mode);
    let sock = paths.socket_path();
    let req = IpcRequest::SyncNow {
        root_id: args.root_id,
    };
    let resp = match IpcClient::send_with_timeout(&sock, &req, LONG_IPC_TIMEOUT).await {
        Ok(r) => r,
        Err(err) => {
            let wrapped = anyhow::Error::new(err).context(format!(
                "failed to contact OpenBoxSync daemon at {}",
                sock.display()
            ));
            notify_cli_ipc_error(
                &notifier,
                notify_enabled,
                &wrapped,
                "Start OpenBoxSync first, then try syncing again.",
            )
            .await;
            return Err(wrapped);
        }
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        if let IpcResponse::Error { code, message } = &resp {
            if notify_enabled {
                let body = format_friendly_daemon_error(code, message, "OpenBoxSync");
                notifier
                    .notify("Could Not Sync", &body, NotificationUrgency::Normal)
                    .await;
            }
            bail!("daemon returned an error");
        }
        return Ok(());
    }

    match resp {
        IpcResponse::Ok(IpcPayload::Ack { message, status }) => {
            println!("{message}");
            print_status(&status);
            if notify_enabled {
                notifier
                    .notify("Sync Started", &message, NotificationUrgency::Low)
                    .await;
            }
            Ok(())
        }
        IpcResponse::Error { code, message } => {
            if notify_enabled {
                let body = format_friendly_daemon_error(&code, &message, "OpenBoxSync");
                notifier
                    .notify("Could Not Sync", &body, NotificationUrgency::Normal)
                    .await;
            }
            bail!("daemon error [{code}]: {message}");
        }
        IpcResponse::Ok(other) => {
            println!("{}", serde_json::to_string_pretty(&other)?);
            Ok(())
        }
    }
}

async fn run_pin_command(
    paths: &AppPaths,
    args: PinPathsArgs,
    pinned: bool,
    no_notifications: bool,
    headless_mode: bool,
) -> Result<()> {
    let (notifier, notify_enabled) =
        build_cli_notifier(args.notify, no_notifications, headless_mode);
    let sock = paths.socket_path();

    let status_resp = match IpcClient::send(&sock, &IpcRequest::Status).await {
        Ok(r) => r,
        Err(err) => {
            let wrapped = anyhow::Error::new(err).context(format!(
                "failed to contact OpenBoxSync daemon at {}",
                sock.display()
            ));
            notify_cli_ipc_error(
                &notifier,
                notify_enabled,
                &wrapped,
                "Start OpenBoxSync first, then try again.",
            )
            .await;
            return Err(wrapped);
        }
    };
    let mut roots = match status_resp {
        IpcResponse::Ok(IpcPayload::Status(st)) => st.roots,
        IpcResponse::Error { code, message } => {
            let body = format_friendly_daemon_error(&code, &message, "OpenBoxSync");
            if notify_enabled {
                let title = if pinned {
                    "Could Not Keep Offline"
                } else {
                    "Could Not Make Online-Only"
                };
                notifier
                    .notify(title, &body, NotificationUrgency::Normal)
                    .await;
            }
            bail!("daemon error [{code}]: {message}");
        }
        IpcResponse::Ok(other) => bail!("unexpected status response payload: {other:?}"),
    };

    let mut results = Vec::with_capacity(args.paths.len());
    let mut changed_messages = Vec::new();
    let mut already_messages = Vec::new();
    let mut error_messages = Vec::new();
    let mut first_raw_error: Option<String> = None;

    let real_home = RealUserHome::resolve().ok();
    for raw_p in &args.paths {
        let abs = decode_and_resolve_cli_path(raw_p, real_home.as_ref())?;
        let abs_str = abs.display().to_string();
        let item_name = display_item_name(&abs);
        let (exists, is_symlink, is_dir) = match std::fs::symlink_metadata(&abs) {
            Ok(meta) => {
                let sym = meta.file_type().is_symlink();
                (true, sym, !sym && meta.is_dir())
            }
            Err(_) => (false, false, false),
        };

        let action = plan_smart_offline_action(&abs, &roots, pinned, is_dir, is_symlink, exists);

        match action {
            SmartOfflineAction::SetPinned { pinned: want_pin } => {
                let (progress_title, progress_body) = if want_pin {
                    (
                        "Keeping Offline...",
                        format!("Downloading '{item_name}' for offline use..."),
                    )
                } else {
                    (
                        "Making Online-Only...",
                        format!("Clearing local cached copy of '{item_name}'..."),
                    )
                };
                match send_ipc_with_delayed_notice(
                    &sock,
                    &IpcRequest::SetPathPinned {
                        path: abs_str.clone(),
                        pinned: want_pin,
                    },
                    LONG_IPC_TIMEOUT,
                    &notifier,
                    notify_enabled,
                    progress_title,
                    &progress_body,
                )
                .await
                {
                    Ok(IpcResponse::Ok(IpcPayload::PathPinUpdated { entry, message })) => {
                        if !args.json {
                            println!(
                                "{message} (status={}, pinned={})",
                                entry.status.as_str(),
                                entry.pinned
                            );
                        }
                        let friendly = if want_pin {
                            format!("'{item_name}' is now kept offline.")
                        } else {
                            format!("'{item_name}' is now Online-Only.")
                        };
                        changed_messages.push(friendly);
                        results.push(entry);
                    }
                    Ok(IpcResponse::Error { code, message }) => {
                        let friendly = format_friendly_daemon_error(&code, &message, &item_name);
                        eprintln!("Error [{code}]: {friendly}");
                        error_messages.push(friendly);
                        if first_raw_error.is_none() {
                            first_raw_error = Some(format!("daemon error [{code}]: {message}"));
                        }
                    }
                    Ok(other) => {
                        let raw = format!("unexpected response payload: {other:?}");
                        eprintln!("Error: {raw}");
                        error_messages.push(raw.clone());
                        if first_raw_error.is_none() {
                            first_raw_error = Some(raw);
                        }
                    }
                    Err(err) => {
                        let raw = err.to_string();
                        eprintln!("Error: {raw}");
                        error_messages.push(
                            "Lost connection to OpenBoxSync while updating this item.".to_string(),
                        );
                        if first_raw_error.is_none() {
                            first_raw_error = Some(raw);
                        }
                    }
                }
            }
            SmartOfflineAction::ConvertSubtreeToOnlineOnly => {
                match send_ipc_with_delayed_notice(
                    &sock,
                    &IpcRequest::MakeSubtreeOnlineOnly {
                        path: abs_str.clone(),
                    },
                    LONG_IPC_TIMEOUT,
                    &notifier,
                    notify_enabled,
                    "Making Online-Only...",
                    &format!("Converting '{item_name}' to Online-Only (0 B)..."),
                )
                .await
                {
                    Ok(IpcResponse::Ok(IpcPayload::RootUpdated { root, .. })) => {
                        let msg = format!("'{item_name}' is now Online-Only (0 B).");
                        if !args.json {
                            println!(
                                "Converted '{}' to Online-Only (0 B) (root_id={}, box_folder_id={}).",
                                root.effective_path, root.id, root.box_folder_id
                            );
                        }
                        changed_messages.push(msg);
                        results.push(
                            query_badge_after_subtree_change(
                                &sock,
                                &abs_str,
                                SyncMode::OnlineOnly,
                                PathBadgeStatus::OnlineOnly,
                                false,
                                Some(root.id),
                            )
                            .await,
                        );
                        if let Ok(IpcResponse::Ok(IpcPayload::Status(st))) =
                            IpcClient::send(&sock, &IpcRequest::Status).await
                        {
                            roots = st.roots;
                        }
                    }
                    Ok(IpcResponse::Ok(IpcPayload::DirtyFilesBlocked {
                        rel_path_prefix,
                        dirty_paths,
                    })) => {
                        let friendly =
                            format_dirty_blocked_message(&item_name, &dirty_paths, false);
                        eprintln!("Cannot convert '{rel_path_prefix}' to Online-Only: {friendly}");
                        error_messages.push(friendly.clone());
                        if first_raw_error.is_none() {
                            first_raw_error = Some(friendly);
                        }
                    }
                    Ok(IpcResponse::Error { code, message }) => {
                        let friendly = format_friendly_daemon_error(&code, &message, &item_name);
                        eprintln!("Error [{code}]: {friendly}");
                        error_messages.push(friendly);
                        if first_raw_error.is_none() {
                            first_raw_error = Some(format!("daemon error [{code}]: {message}"));
                        }
                    }
                    Ok(other) => {
                        let raw = format!("unexpected response payload: {other:?}");
                        eprintln!("Error: {raw}");
                        error_messages.push(raw.clone());
                        if first_raw_error.is_none() {
                            first_raw_error = Some(raw);
                        }
                    }
                    Err(err) => {
                        let raw = err.to_string();
                        eprintln!("Error: {raw}");
                        error_messages.push(
                            "Lost connection to OpenBoxSync while converting this folder."
                                .to_string(),
                        );
                        if first_raw_error.is_none() {
                            first_raw_error = Some(raw);
                        }
                    }
                }
            }
            SmartOfflineAction::RestoreSubtreeToLocal => {
                match send_ipc_with_delayed_notice(
                    &sock,
                    &IpcRequest::RestoreSubtreeLocal {
                        path: abs_str.clone(),
                    },
                    LONG_IPC_TIMEOUT,
                    &notifier,
                    notify_enabled,
                    "Keeping Offline...",
                    &format!("Restoring '{item_name}' to local offline sync..."),
                )
                .await
                {
                    Ok(IpcResponse::Ok(IpcPayload::RootUpdated { root, .. })) => {
                        let msg =
                            format!("'{item_name}' is now kept offline (local sync restored).");
                        if !args.json {
                            println!(
                                "Restored '{}' to local sync inside '{}' (root_id={}, tracked_items={}).",
                                abs.display(),
                                root.name,
                                root.id,
                                root.tracked_items
                            );
                        }
                        changed_messages.push(msg);
                        results.push(
                            query_badge_after_subtree_change(
                                &sock,
                                &abs_str,
                                root.sync_mode,
                                PathBadgeStatus::Offline,
                                true,
                                Some(root.id),
                            )
                            .await,
                        );
                        if let Ok(IpcResponse::Ok(IpcPayload::Status(st))) =
                            IpcClient::send(&sock, &IpcRequest::Status).await
                        {
                            roots = st.roots;
                        }
                    }
                    Ok(IpcResponse::Ok(IpcPayload::DirtyFilesBlocked {
                        rel_path_prefix,
                        dirty_paths,
                    })) => {
                        let friendly = format_dirty_blocked_message(&item_name, &dirty_paths, true);
                        eprintln!("Cannot restore '{rel_path_prefix}' to local sync: {friendly}");
                        error_messages.push(friendly.clone());
                        if first_raw_error.is_none() {
                            first_raw_error = Some(friendly);
                        }
                    }
                    Ok(IpcResponse::Error { code, message }) => {
                        let friendly = format_friendly_daemon_error(&code, &message, &item_name);
                        eprintln!("Error [{code}]: {friendly}");
                        error_messages.push(friendly);
                        if first_raw_error.is_none() {
                            first_raw_error = Some(format!("daemon error [{code}]: {message}"));
                        }
                    }
                    Ok(other) => {
                        let raw = format!("unexpected response payload: {other:?}");
                        eprintln!("Error: {raw}");
                        error_messages.push(raw.clone());
                        if first_raw_error.is_none() {
                            first_raw_error = Some(raw);
                        }
                    }
                    Err(err) => {
                        let raw = err.to_string();
                        eprintln!("Error: {raw}");
                        error_messages.push(
                            "Lost connection to OpenBoxSync while restoring this folder."
                                .to_string(),
                        );
                        if first_raw_error.is_none() {
                            first_raw_error = Some(raw);
                        }
                    }
                }
            }
            SmartOfflineAction::AlreadyOffline { root_name } => {
                let msg = format!("'{item_name}' is already kept offline inside '{root_name}'.");
                if !args.json {
                    println!("{msg}");
                }
                already_messages.push(msg);
                let matched_root = match_path_to_root_summaries(&abs, &roots).map(|(r, _)| r);
                results.push(PathBadgeEntry {
                    path: abs_str,
                    status: PathBadgeStatus::Offline,
                    pinned: true,
                    sync_mode: matched_root.map(|r| r.sync_mode),
                    sync_root_id: matched_root.map(|r| r.id),
                    is_dir,
                    detail: Some("already_offline".to_string()),
                });
            }
            SmartOfflineAction::Rejected { code, message } => {
                eprintln!("Error [{code}]: {message}");
                error_messages.push(message.clone());
                if first_raw_error.is_none() {
                    first_raw_error = Some(format!("daemon error [{code}]: {message}"));
                }
            }
        }
    }

    if notify_enabled {
        let (title, body, urgency) = summarize_pin_batch_notification(
            pinned,
            &changed_messages,
            &already_messages,
            &error_messages,
        );
        notifier.notify(&title, &body, urgency).await;
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&results)?);
    }

    if let Some(err_msg) = first_raw_error {
        bail!("{err_msg}");
    }
    Ok(())
}

async fn run_unsync_command(
    paths: &AppPaths,
    args: UnsyncPathsArgs,
    no_notifications: bool,
    headless_mode: bool,
) -> Result<()> {
    let (notifier, notify_enabled) =
        build_cli_notifier(args.notify, no_notifications, headless_mode);
    let real_home = RealUserHome::resolve().ok();
    let mut resolved_paths = Vec::with_capacity(args.paths.len());
    for raw in &args.paths {
        let abs = decode_and_resolve_cli_path(raw, real_home.as_ref())?;
        resolved_paths.push(abs.display().to_string());
    }
    let label = if resolved_paths.len() == 1 {
        display_item_name(Path::new(&resolved_paths[0]))
    } else {
        format!("{} items", resolved_paths.len())
    };
    let sock = paths.socket_path();
    let req = IpcRequest::UnsyncPaths {
        paths: resolved_paths,
        confirm_entire_root: args.yes,
    };
    let resp = match send_ipc_with_delayed_notice(
        &sock,
        &req,
        LONG_IPC_TIMEOUT,
        &notifier,
        notify_enabled,
        "Unsyncing from This PC...",
        &format!("Removing local copies of '{label}' (kept safe on Box)..."),
    )
    .await
    {
        Ok(r) => r,
        Err(err) => {
            notify_cli_ipc_error(
                &notifier,
                notify_enabled,
                &err,
                "Start OpenBoxSync first, then try again.",
            )
            .await;
            return Err(err);
        }
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        if matches!(
            resp,
            IpcResponse::Error { .. } | IpcResponse::Ok(IpcPayload::DirtyFilesBlocked { .. })
        ) {
            bail!("unsync blocked or failed");
        }
        return Ok(());
    }

    match resp {
        IpcResponse::Ok(IpcPayload::PathsUnsynced { message, .. }) => {
            println!("{message}");
            if notify_enabled {
                notifier
                    .notify(
                        "Unsynced from This PC",
                        &message,
                        NotificationUrgency::Normal,
                    )
                    .await;
            }
            Ok(())
        }
        IpcResponse::Ok(IpcPayload::DirtyFilesBlocked {
            rel_path_prefix,
            dirty_paths,
        }) => {
            let body = format_dirty_blocked_message(&label, &dirty_paths, false);
            if notify_enabled {
                notifier
                    .notify("Could Not Unsync", &body, NotificationUrgency::Normal)
                    .await;
            }
            bail!(
                "Cannot unsync '{rel_path_prefix}' because {} unsynced local file(s) exist:\n  - {}",
                dirty_paths.len(),
                dirty_paths.join("\n  - ")
            );
        }
        IpcResponse::Error { code, message } => {
            let friendly = format_friendly_daemon_error(&code, &message, &label);
            if notify_enabled {
                notifier
                    .notify("Could Not Unsync", &friendly, NotificationUrgency::Normal)
                    .await;
            }
            bail!("daemon error [{code}]: {message}");
        }
        IpcResponse::Ok(other) => bail!("unexpected response payload: {other:?}"),
    }
}

fn print_unsynced_remote_folders(dto: &UnsyncedRemoteFoldersDto) {
    println!(
        "Unsynced Box Folders at '{}' (root='{}', box_folder_id={}):",
        dto.target_dir, dto.root_name, dto.box_folder_id
    );
    if dto.unsynced_folders.is_empty() {
        println!("  All Box cloud folders at this location are already visible on this PC.");
        return;
    }
    for entry in &dto.unsynced_folders {
        let mod_str = entry
            .modified_at
            .as_deref()
            .map(|m| format!(", modified={m}"))
            .unwrap_or_default();
        println!(
            "  - {} (box_id={}{mod_str}, web={})",
            entry.name, entry.box_id, entry.web_url
        );
    }
}

async fn run_cloud_here_command(paths: &AppPaths, args: CloudHereArgs) -> Result<()> {
    let real_home = RealUserHome::resolve().ok();
    let abs_dir = match args.dir.as_deref() {
        Some(raw) => decode_and_resolve_cli_path(raw, real_home.as_ref())?,
        None => std::env::current_dir()?,
    };
    let sock = paths.socket_path();
    let resp = IpcClient::send_with_timeout(
        &sock,
        &IpcRequest::ListUnsyncedRemoteFolders {
            path: abs_dir.display().to_string(),
        },
        Duration::from_secs(60),
    )
    .await
    .with_context(|| format!("failed to contact OpenBoxSync daemon at {}", sock.display()))?;

    let want_action = args
        .keep_offline
        .as_ref()
        .map(|t| (t.as_str(), true))
        .or_else(|| args.keep_online_only.as_ref().map(|t| (t.as_str(), false)));

    if want_action.is_none() {
        if args.json {
            println!("{}", serde_json::to_string_pretty(&resp)?);
            if matches!(resp, IpcResponse::Error { .. }) {
                bail!("daemon returned an error");
            }
            return Ok(());
        }
        return match resp {
            IpcResponse::Ok(IpcPayload::UnsyncedRemoteFolders(dto)) => {
                print_unsynced_remote_folders(&dto);
                Ok(())
            }
            IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
            IpcResponse::Ok(other) => bail!("unexpected response payload: {other:?}"),
        };
    }

    let (target_query, keep_offline) = want_action.unwrap();
    let dto = match resp {
        IpcResponse::Ok(IpcPayload::UnsyncedRemoteFolders(dto)) => dto,
        IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
        IpcResponse::Ok(other) => bail!("unexpected response payload: {other:?}"),
    };

    let matched = dto
        .unsynced_folders
        .iter()
        .find(|e| e.box_id == target_query || e.name == target_query)
        .or_else(|| {
            dto.unsynced_folders
                .iter()
                .find(|e| e.name.eq_ignore_ascii_case(target_query))
        })
        .ok_or_else(|| {
            anyhow::anyhow!(
                "No unsynced Box folder matching '{}' found at '{}'",
                target_query,
                dto.target_dir
            )
        })?;

    let child_local_path = Path::new(&dto.target_dir)
        .join(&matched.name)
        .display()
        .to_string();
    let hydrate_in_parent = keep_offline && dto.sync_mode != SyncMode::OnlineOnly;
    let inc_resp = IpcClient::send_with_timeout(
        &sock,
        &IpcRequest::IncludeSubtree {
            root_id: dto.sync_root_id,
            rel_path_prefix: matched.rel_path_in_root.clone(),
            box_item_id: Some(matched.box_id.clone()),
            hydrate: hydrate_in_parent,
        },
        LONG_IPC_TIMEOUT,
    )
    .await?;
    if let IpcResponse::Error { code, message } = inc_resp {
        bail!("daemon error [{code}]: {message}");
    }

    let final_resp = if dto.sync_mode == SyncMode::OnlineOnly && keep_offline {
        IpcClient::send_with_timeout(
            &sock,
            &IpcRequest::SetPathPinned {
                path: child_local_path.clone(),
                pinned: true,
            },
            LONG_IPC_TIMEOUT,
        )
        .await?
    } else if dto.sync_mode != SyncMode::OnlineOnly && !keep_offline {
        IpcClient::send_with_timeout(
            &sock,
            &IpcRequest::UpsertSyncRoot {
                box_folder_id: matched.box_id.clone(),
                name: matched.name.clone(),
                sync_mode: SyncMode::OnlineOnly,
                local_path: child_local_path.clone(),
                local_override_path: None,
            },
            LONG_IPC_TIMEOUT,
        )
        .await?
    } else {
        inc_resp
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&final_resp)?);
        if matches!(final_resp, IpcResponse::Error { .. }) {
            bail!("daemon returned an error");
        }
        return Ok(());
    }

    match final_resp {
        IpcResponse::Error { code, message } => bail!("daemon error [{code}]: {message}"),
        _ => {
            if keep_offline {
                println!(
                    "Added '{}' on this PC (kept offline at '{}').",
                    matched.name, child_local_path
                );
            } else {
                println!(
                    "Added '{}' as Online-Only (0 B) at '{}'.",
                    matched.name, child_local_path
                );
            }
            Ok(())
        }
    }
}

async fn run_refresh_command(
    paths: &AppPaths,
    args: RefreshPathsArgs,
    no_notifications: bool,
    headless_mode: bool,
) -> Result<()> {
    if args.paths.is_empty() {
        return run_sync_command(
            paths,
            TargetRootArgs {
                root_id: None,
                paths: Vec::new(),
                notify: args.notify,
                json: args.json,
            },
            no_notifications,
            headless_mode,
        )
        .await;
    }

    run_refresh_paths_nonempty(
        paths,
        &args.paths,
        args.notify,
        args.json,
        no_notifications,
        headless_mode,
    )
    .await
}

async fn run_refresh_paths_nonempty(
    paths: &AppPaths,
    raw_paths: &[String],
    notify: bool,
    as_json: bool,
    no_notifications: bool,
    headless_mode: bool,
) -> Result<()> {
    let (notifier, notify_enabled) = build_cli_notifier(notify, no_notifications, headless_mode);
    let real_home = RealUserHome::resolve().ok();
    let mut resolved = Vec::with_capacity(raw_paths.len());
    for raw in raw_paths {
        let abs = decode_and_resolve_cli_path(raw, real_home.as_ref())?;
        resolved.push(abs.display().to_string());
    }
    let label = if resolved.len() == 1 {
        display_item_name(Path::new(&resolved[0]))
    } else {
        format!("{} items", resolved.len())
    };
    let sock = paths.socket_path();
    let req = IpcRequest::RefreshPaths { paths: resolved };
    let resp = match send_ipc_with_delayed_notice(
        &sock,
        &req,
        LONG_IPC_TIMEOUT,
        &notifier,
        notify_enabled,
        "Refreshing from Box...",
        &format!("Checking Box for updates in '{label}'..."),
    )
    .await
    {
        Ok(r) => r,
        Err(err) => {
            notify_cli_ipc_error(
                &notifier,
                notify_enabled,
                &err,
                "Start OpenBoxSync first, then try again.",
            )
            .await;
            return Err(err);
        }
    };

    if as_json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        if let IpcResponse::Error { code, message } = &resp {
            if notify_enabled {
                let body = format_friendly_daemon_error(code, message, &label);
                notifier
                    .notify("Could Not Refresh", &body, NotificationUrgency::Normal)
                    .await;
            }
            bail!("daemon returned an error");
        }
        return Ok(());
    }

    match resp {
        IpcResponse::Ok(IpcPayload::Ack { message, .. }) => {
            println!("{message}");
            if notify_enabled {
                notifier
                    .notify("Refreshed from Box", &message, NotificationUrgency::Low)
                    .await;
            }
            Ok(())
        }
        IpcResponse::Error { code, message } => {
            let friendly = format_friendly_daemon_error(&code, &message, &label);
            if notify_enabled {
                notifier
                    .notify("Could Not Refresh", &friendly, NotificationUrgency::Normal)
                    .await;
            }
            bail!("daemon error [{code}]: {message}");
        }
        IpcResponse::Ok(other) => {
            println!("{}", serde_json::to_string_pretty(&other)?);
            Ok(())
        }
    }
}

async fn run_query_badges_command(paths: &AppPaths, args: QueryBadgesArgs) -> Result<()> {
    let real_home = RealUserHome::resolve().ok();
    let mut norm_paths = Vec::with_capacity(args.paths.len());
    for raw in &args.paths {
        let abs = decode_and_resolve_cli_path(raw, real_home.as_ref())?;
        norm_paths.push(abs.display().to_string());
    }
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
            if uninst.unregister_cloud_roots {
                paths.ensure_dirs()?;
                let store = StateStore::open_in_app_paths(paths)?;
                if let Ok(roots) = store.list_sync_roots() {
                    let mut online_roots: Vec<_> = roots
                        .into_iter()
                        .filter(|r| r.sync_mode == SyncMode::OnlineOnly)
                        .collect();
                    online_roots.sort_by(|a, b| {
                        effective_sync_root_path(b)
                            .components()
                            .count()
                            .cmp(&effective_sync_root_path(a).components().count())
                    });
                    for r in online_roots {
                        let mp = effective_sync_root_path(&r);
                        let _ = openboxsync_core::startup::unmount_fuse_mountpoint(mp);
                    }
                }
            }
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

fn resolve_abs_path(p: &Path) -> Result<PathBuf> {
    if p.is_absolute() {
        Ok(p.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(p))
    }
}

fn decode_and_resolve_cli_path(raw: &str, real_home: Option<&RealUserHome>) -> Result<PathBuf> {
    let decoded = decode_cli_path_or_file_uri(raw, real_home).map_err(|e| anyhow::anyhow!(e))?;
    resolve_abs_path(&decoded)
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

async fn run_make_online_only_command(
    paths: &AppPaths,
    args: SubtreePathArgs,
    no_notifications: bool,
    headless_mode: bool,
) -> Result<()> {
    let (notifier, notify_enabled) =
        build_cli_notifier(args.notify, no_notifications, headless_mode);
    let real_home = RealUserHome::resolve().ok();
    let abs_path = decode_and_resolve_cli_path(&args.path, real_home.as_ref())?;
    let item_name = display_item_name(&abs_path);
    let sock = paths.socket_path();
    let req = IpcRequest::MakeSubtreeOnlineOnly {
        path: abs_path.display().to_string(),
    };
    let resp = match send_ipc_with_delayed_notice(
        &sock,
        &req,
        LONG_IPC_TIMEOUT,
        &notifier,
        notify_enabled,
        "Making Online-Only...",
        &format!("Converting '{item_name}' to Online-Only (0 B)..."),
    )
    .await
    {
        Ok(r) => r,
        Err(err) => {
            notify_cli_ipc_error(
                &notifier,
                notify_enabled,
                &err,
                "Start OpenBoxSync first, then try again.",
            )
            .await;
            return Err(err);
        }
    };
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
            if notify_enabled {
                notifier
                    .notify(
                        "Made Online-Only",
                        &format!("'{item_name}' is now Online-Only (0 B)."),
                        NotificationUrgency::Normal,
                    )
                    .await;
            }
            Ok(())
        }
        IpcResponse::Ok(IpcPayload::DirtyFilesBlocked {
            rel_path_prefix,
            dirty_paths,
        }) => {
            if notify_enabled {
                let body = format_dirty_blocked_message(&item_name, &dirty_paths, false);
                notifier
                    .notify(
                        "Could Not Make Online-Only",
                        &body,
                        NotificationUrgency::Normal,
                    )
                    .await;
            }
            bail!(
                "Cannot convert '{rel_path_prefix}' to Online-Only because {} unsynced local file(s) exist:\n  - {}",
                dirty_paths.len(),
                dirty_paths.join("\n  - ")
            );
        }
        IpcResponse::Error { code, message } => {
            if notify_enabled {
                let body = format_friendly_daemon_error(&code, &message, &item_name);
                notifier
                    .notify(
                        "Could Not Make Online-Only",
                        &body,
                        NotificationUrgency::Normal,
                    )
                    .await;
            }
            bail!("daemon error [{code}]: {message}");
        }
        IpcResponse::Ok(other) => bail!("unexpected response payload: {other:?}"),
    }
}

async fn run_restore_local_command(
    paths: &AppPaths,
    args: SubtreePathArgs,
    no_notifications: bool,
    headless_mode: bool,
) -> Result<()> {
    let (notifier, notify_enabled) =
        build_cli_notifier(args.notify, no_notifications, headless_mode);
    let real_home = RealUserHome::resolve().ok();
    let abs_path = decode_and_resolve_cli_path(&args.path, real_home.as_ref())?;
    let item_name = display_item_name(&abs_path);
    let sock = paths.socket_path();
    let req = IpcRequest::RestoreSubtreeLocal {
        path: abs_path.display().to_string(),
    };
    let resp = match send_ipc_with_delayed_notice(
        &sock,
        &req,
        LONG_IPC_TIMEOUT,
        &notifier,
        notify_enabled,
        "Keeping Offline...",
        &format!("Restoring '{item_name}' to local offline sync..."),
    )
    .await
    {
        Ok(r) => r,
        Err(err) => {
            notify_cli_ipc_error(
                &notifier,
                notify_enabled,
                &err,
                "Start OpenBoxSync first, then try again.",
            )
            .await;
            return Err(err);
        }
    };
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
            if notify_enabled {
                notifier
                    .notify(
                        "Kept Offline",
                        &format!("'{item_name}' is now kept offline (local sync restored)."),
                        NotificationUrgency::Normal,
                    )
                    .await;
            }
            Ok(())
        }
        IpcResponse::Ok(IpcPayload::DirtyFilesBlocked {
            rel_path_prefix,
            dirty_paths,
        }) => {
            if notify_enabled {
                let body = format_dirty_blocked_message(&item_name, &dirty_paths, true);
                notifier
                    .notify("Could Not Keep Offline", &body, NotificationUrgency::Normal)
                    .await;
            }
            bail!(
                "Cannot restore '{rel_path_prefix}' to local sync because {} unsynced staged file(s) exist:\n  - {}",
                dirty_paths.len(),
                dirty_paths.join("\n  - ")
            );
        }
        IpcResponse::Error { code, message } => {
            if notify_enabled {
                let body = format_friendly_daemon_error(&code, &message, &item_name);
                notifier
                    .notify("Could Not Keep Offline", &body, NotificationUrgency::Normal)
                    .await;
            }
            bail!("daemon error [{code}]: {message}");
        }
        IpcResponse::Ok(other) => bail!("unexpected response payload: {other:?}"),
    }
}

async fn run_include_subtree_command(paths: &AppPaths, args: IncludeSubtreeArgs) -> Result<()> {
    let real_home = RealUserHome::resolve().ok();
    let abs_path = decode_and_resolve_cli_path(&args.path, real_home.as_ref())?;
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

async fn run_circuit_breaker_command(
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
        let resolved_kind = resolve_self_update_target(args.appimage_path.as_deref(), true)
            .map(|(_, k)| k)
            .unwrap_or_else(|| UpdateInstallKind::for_target_path(args.appimage_path.as_deref()));
        check_for_updates_for_kind(
            &store,
            &cfg,
            openboxsync_core::APP_VERSION,
            args.appimage_path.as_deref(),
            resolved_kind,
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
        let old_pid = match IpcClient::send(&sock, &IpcRequest::Status).await {
            Ok(IpcResponse::Ok(IpcPayload::Status(st))) => Some(st.pid),
            _ => None,
        };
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
                    // Wait for the old daemon PID to release `run.sock` and the newly spawned
                    // daemon PID to bind and answer `Status` (never mistaking the shutting-down
                    // old socket for the upgraded daemon).
                    for _ in 0..80 {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        if let Ok(IpcResponse::Ok(IpcPayload::Status(st))) =
                            IpcClient::send_with_timeout(
                                &sock,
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

async fn run_ignore_command(
    paths: &AppPaths,
    system_mode: bool,
    args: IgnoreCommandArgs,
) -> Result<()> {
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
                paths.ensure_dirs_for_mode(system_mode)?;
                let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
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
            run_ignore_mutation(
                paths,
                system_mode,
                &sock,
                daemon_live,
                mutation,
                add_args.json,
            )
            .await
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
            run_ignore_mutation(
                paths,
                system_mode,
                &sock,
                daemon_live,
                mutation,
                rem_args.json,
            )
            .await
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
                    paths.ensure_dirs_for_mode(system_mode)?;
                    let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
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
                let valid = IgnorePresetId::ALL
                    .iter()
                    .map(|p| p.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                anyhow::anyhow!("Unknown ignore preset '{raw_preset}'. Valid presets: {valid}")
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
            run_ignore_mutation(
                paths,
                system_mode,
                &sock,
                daemon_live,
                mutation,
                p_args.json,
            )
            .await
        }
        IgnoreSubcommand::Profile(prof_args) => {
            let Some(ref raw_profile) = prof_args.profile else {
                let snap = if daemon_live {
                    match IpcClient::send(&sock, &IpcRequest::GetIgnoreRules).await? {
                        IpcResponse::Ok(IpcPayload::IgnoreRules(s)) => s,
                        IpcResponse::Error { code, message } => {
                            bail!("daemon error [{code}]: {message}");
                        }
                        other => bail!("unexpected IPC response: {other:?}"),
                    }
                } else {
                    paths.ensure_dirs_for_mode(system_mode)?;
                    let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
                    build_ignore_rules_snapshot(&store)?
                };
                if prof_args.json {
                    println!("{}", serde_json::to_string_pretty(&snap.profile_bundles)?);
                } else {
                    println!("OpenBoxSync Ignore Profile Bundles (Keep Config, Skip Bloat):");
                    for b in &snap.profile_bundles {
                        let preset_names: Vec<&str> =
                            b.presets.iter().map(|p| p.as_str()).collect();
                        println!(
                            "  - [{}] {} ({}) — {}",
                            if b.all_enabled {
                                "active  "
                            } else {
                                "inactive"
                            },
                            b.id.as_str(),
                            b.label,
                            b.description
                        );
                        println!("      Presets: {}", preset_names.join(", "));
                    }
                    println!("\nApply a bundle with: openboxsync ignore profile <developer|research|server> --apply");
                }
                return Ok(());
            };

            let bundle = IgnoreProfileBundle::parse(raw_profile).ok_or_else(|| {
                let valid = IgnoreProfileBundle::ALL
                    .iter()
                    .map(|b| b.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                anyhow::anyhow!(
                    "Unknown ignore profile bundle '{raw_profile}'. Valid profiles: {valid}"
                )
            })?;
            if !prof_args.apply {
                if prof_args.json {
                    let preset_names: Vec<&str> =
                        bundle.presets().iter().map(|p| p.as_str()).collect();
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "profile": bundle.as_str(),
                            "label": bundle.label(),
                            "description": bundle.description(),
                            "presets": preset_names,
                            "applied": false,
                        }))?
                    );
                } else {
                    let preset_names: Vec<&str> =
                        bundle.presets().iter().map(|p| p.as_str()).collect();
                    println!("Profile '{}' ({}):", bundle.as_str(), bundle.label());
                    println!("  Description: {}", bundle.description());
                    println!("  Presets:     {}", preset_names.join(", "));
                    println!(
                        "  Apply with:  openboxsync ignore profile {} --apply",
                        bundle.as_str()
                    );
                }
                return Ok(());
            }
            let mutation = IgnoreRuleMutation::ApplyProfileBundle { bundle };
            run_ignore_mutation(
                paths,
                system_mode,
                &sock,
                daemon_live,
                mutation,
                prof_args.json,
            )
            .await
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
                paths.ensure_dirs_for_mode(system_mode)?;
                let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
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
        IgnoreSubcommand::Audit(audit_args) => {
            Box::pin(run_ignore_audit_command_async(
                paths,
                system_mode,
                audit_args,
            ))
            .await
        }
    }
}

async fn run_ignore_mutation(
    paths: &AppPaths,
    system_mode: bool,
    sock: &std::path::Path,
    daemon_live: bool,
    mutation: IgnoreRuleMutation,
    as_json: bool,
) -> Result<()> {
    let out = if daemon_live {
        let req = IpcRequest::UpdateIgnoreRules {
            mutation: mutation.clone(),
        };
        let mut ipc_res = IpcClient::send_with_timeout(sock, &req, LONG_IPC_TIMEOUT).await;
        if matches!(
            ipc_res,
            Err(openboxsync_core::ipc::IpcError::Connect { .. }
                | openboxsync_core::ipc::IpcError::UnexpectedEof)
        ) {
            for _ in 0..8 {
                tokio::time::sleep(Duration::from_millis(250)).await;
                ipc_res = IpcClient::send_with_timeout(sock, &req, LONG_IPC_TIMEOUT).await;
                if !matches!(
                    ipc_res,
                    Err(openboxsync_core::ipc::IpcError::Connect { .. }
                        | openboxsync_core::ipc::IpcError::UnexpectedEof)
                ) {
                    break;
                }
            }
        }
        match ipc_res {
            Ok(IpcResponse::Ok(IpcPayload::IgnoreRulesUpdated(res))) => *res,
            Ok(IpcResponse::Error { code, message }) => bail!("daemon error [{code}]: {message}"),
            Ok(other) => bail!("unexpected IPC response: {other:?}"),
            Err(openboxsync_core::ipc::IpcError::Connect { .. })
                if !is_socket_alive(sock).await =>
            {
                paths.ensure_dirs_for_mode(system_mode)?;
                let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
                apply_offline_ignore_mutation(&store, mutation).map_err(|e| anyhow::anyhow!(e))?
            }
            Err(err) => return Err(err.into()),
        }
    } else {
        paths.ensure_dirs_for_mode(system_mode)?;
        let store = StateStore::open_in_app_paths_for_mode(paths, system_mode)?;
        apply_offline_ignore_mutation(&store, mutation).map_err(|e| anyhow::anyhow!(e))?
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
        match IpcClient::send_with_timeout(
            &sock,
            &IpcRequest::AnalyzeNoisyFolders {
                root_id: target_root_id,
                limit: args.limit,
            },
            LONG_IPC_TIMEOUT,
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
            ("status", CircuitBreakerResolutionArg::Status),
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
        let hinted = attach_permission_hint(
            io_err,
            std::path::Path::new("/tmp/obs.AppImage.home"),
            false,
        );
        assert!(hinted.to_string().contains("chown -R"));

        let sys_err = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "operation not permitted",
        ));
        let sys_hinted =
            attach_permission_hint(sys_err, std::path::Path::new("/var/lib/openboxsync"), true);
        let sys_msg = sys_hinted.to_string();
        assert!(sys_msg.contains("Administrator access is required"));
        assert!(sys_msg.contains("sudo"));
        assert!(!sys_msg.contains("chown -R"));

        let other_err =
            anyhow::Error::new(std::io::Error::new(std::io::ErrorKind::NotFound, "missing"));
        let plain = attach_permission_hint(
            other_err,
            std::path::Path::new("/tmp/obs.AppImage.home"),
            false,
        );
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

        let p_set_dp = Cli::try_parse_from([
            "openboxsync",
            "--system",
            "roots",
            "set-delete-policy",
            "1",
            "limit:200",
        ])
        .unwrap();
        let Some(Commands::Roots(dp_args)) = p_set_dp.command else {
            panic!("expected Roots set-delete-policy");
        };
        assert!(matches!(
            dp_args.action,
            RootsSubcommand::SetDeletePolicy(_)
        ));

        let p_smart_dp = Cli::try_parse_from([
            "openboxsync",
            "--system",
            "roots",
            "set-delete-policy",
            "1",
            "smart:2000:5%",
        ])
        .unwrap();
        let Some(Commands::Roots(smart_dp_args)) = p_smart_dp.command else {
            panic!("expected Roots smart set-delete-policy");
        };
        assert!(matches!(
            smart_dp_args.action,
            RootsSubcommand::SetDeletePolicy(_)
        ));

        let p_alias_dp = Cli::try_parse_from([
            "openboxsync",
            "--system",
            "roots",
            "delete-policy",
            "1",
            "keep-on-box",
        ])
        .unwrap();
        let Some(Commands::Roots(alias_dp_args)) = p_alias_dp.command else {
            panic!("expected Roots delete-policy alias");
        };
        assert!(matches!(
            alias_dp_args.action,
            RootsSubcommand::SetDeletePolicy(_)
        ));

        let p_ov = Cli::try_parse_from([
            "openboxsync",
            "--system",
            "roots",
            "set-oversized-policy",
            "1",
            "split",
            "--part-size",
            "2GiB",
        ])
        .unwrap();
        let Some(Commands::Roots(ov_args)) = p_ov.command else {
            panic!("expected Roots set-oversized-policy");
        };
        let RootsSubcommand::SetOversizedPolicy(ov_inner) = ov_args.action else {
            panic!("expected SetOversizedPolicy");
        };
        assert_eq!(ov_inner.root, "1");
        assert_eq!(ov_inner.policy, "split");
        assert_eq!(ov_inner.part_size.as_deref(), Some("2GiB"));

        let p_ov_all = Cli::try_parse_from([
            "openboxsync",
            "roots",
            "oversized-policy",
            "all",
            "skip",
            "--json",
        ])
        .unwrap();
        let Some(Commands::Roots(ov_all_args)) = p_ov_all.command else {
            panic!("expected Roots oversized-policy all");
        };
        let RootsSubcommand::SetOversizedPolicy(ov_all_inner) = ov_all_args.action else {
            panic!("expected SetOversizedPolicy all");
        };
        assert_eq!(ov_all_inner.root, "all");
        assert_eq!(ov_all_inner.policy, "skip");
        assert!(ov_all_inner.json);

        let p_np = Cli::try_parse_from([
            "openboxsync",
            "--system",
            "roots",
            "set-name-policy",
            "1",
            "safe-map",
        ])
        .unwrap();
        let Some(Commands::Roots(np_args)) = p_np.command else {
            panic!("expected Roots set-name-policy");
        };
        let RootsSubcommand::SetNamePolicy(np_inner) = np_args.action else {
            panic!("expected SetNamePolicy");
        };
        assert_eq!(np_inner.root, "1");
        assert_eq!(np_inner.policy, "safe-map");
        assert!(!np_inner.json);

        let p_np_all = Cli::try_parse_from([
            "openboxsync",
            "roots",
            "name-policy",
            "all",
            "skip",
            "--json",
        ])
        .unwrap();
        let Some(Commands::Roots(np_all_args)) = p_np_all.command else {
            panic!("expected Roots name-policy all");
        };
        let RootsSubcommand::SetNamePolicy(np_all_inner) = np_all_args.action else {
            panic!("expected SetNamePolicy all");
        };
        assert_eq!(np_all_inner.root, "all");
        assert_eq!(np_all_inner.policy, "skip");
        assert!(np_all_inner.json);

        let p_rsplit_local = Cli::try_parse_from([
            "openboxsync",
            "restore-split",
            "/tmp/archive.zip.openboxsync-split",
            "-o",
            "/tmp/archive.zip",
            "--overwrite",
        ])
        .unwrap();
        let Some(Commands::RestoreSplit(rs_local)) = p_rsplit_local.command else {
            panic!("expected RestoreSplit local");
        };
        assert_eq!(rs_local.source, "/tmp/archive.zip.openboxsync-split");
        assert_eq!(
            rs_local.output.as_deref(),
            Some(Path::new("/tmp/archive.zip"))
        );
        assert!(rs_local.overwrite);
        assert!(!rs_local.verify_only);

        let p_rsplit_box = Cli::try_parse_from([
            "openboxsync",
            "restore-split",
            "box:987654321",
            "--verify-only",
            "--json",
        ])
        .unwrap();
        let Some(Commands::RestoreSplit(rs_box)) = p_rsplit_box.command else {
            panic!("expected RestoreSplit box");
        };
        assert_eq!(rs_box.source, "box:987654321");
        assert!(rs_box.verify_only);
        assert!(rs_box.json);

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

        let p_bw_sched = Cli::try_parse_from([
            "openboxsync",
            "bandwidth",
            "schedule",
            "add",
            "--days",
            "weekdays",
            "--start",
            "09:00",
            "--end",
            "17:00",
            "--upload-kbps",
            "500",
            "--download-kbps",
            "1000",
        ])
        .unwrap();
        let Some(Commands::Bandwidth(bw_sched_args)) = p_bw_sched.command else {
            panic!("expected Bandwidth schedule");
        };
        assert!(matches!(
            bw_sched_args.action,
            BandwidthSubcommand::Schedule(_)
        ));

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

    #[test]
    fn test_cli_parses_notify_flags_for_context_menu_commands() {
        let p_pin = Cli::try_parse_from(["openboxsync", "pin", "--notify", "a", "b"]).unwrap();
        let Some(Commands::Pin(pin_args)) = p_pin.command else {
            panic!("expected Pin");
        };
        assert!(pin_args.notify);
        assert_eq!(pin_args.paths.len(), 2);

        let p_unpin = Cli::try_parse_from(["openboxsync", "unpin", "--notify", "a"]).unwrap();
        let Some(Commands::Unpin(unpin_args)) = p_unpin.command else {
            panic!("expected Unpin");
        };
        assert!(unpin_args.notify);

        let p_oo =
            Cli::try_parse_from(["openboxsync", "make-online-only", "--notify", "sub"]).unwrap();
        let Some(Commands::MakeOnlineOnly(oo_args)) = p_oo.command else {
            panic!("expected MakeOnlineOnly");
        };
        assert!(oo_args.notify);

        let p_rl =
            Cli::try_parse_from(["openboxsync", "restore-local", "--notify", "sub"]).unwrap();
        let Some(Commands::RestoreLocal(rl_args)) = p_rl.command else {
            panic!("expected RestoreLocal");
        };
        assert!(rl_args.notify);

        let p_sync = Cli::try_parse_from(["openboxsync", "sync", "--notify"]).unwrap();
        let Some(Commands::Sync(sync_args)) = p_sync.command else {
            panic!("expected Sync");
        };
        assert!(sync_args.notify);
    }

    #[test]
    fn test_plan_smart_offline_action_covers_all_sync_modes_and_edges() {
        let tmp = tempfile::TempDir::new().unwrap();
        let box_root_path = tmp.path().join("Box");
        let carved_oo_path = box_root_path.join("Archive");
        let standalone_oo_path = tmp.path().join("CloudOnly");
        let backup_root_path = tmp.path().join("PhotoBackup");

        let make_summary =
            |id: i64, name: &str, mode: SyncMode, eff: &Path, excluded: Vec<String>| {
                RootStatusSummary {
                    id,
                    box_folder_id: id.to_string(),
                    name: name.to_string(),
                    sync_mode: mode,
                    effective_path: eff.display().to_string(),
                    enabled: true,
                    watched_by_inotify: mode == SyncMode::ActiveTwoWay,
                    tracked_items: 10,
                    last_full_scan_at: None,
                    scan_priority: openboxsync_core::db::RootScanPriority::Normal,
                    backup_delete_policy: None,
                    oversized_file_policy: None,
                    incompatible_name_policy: None,
                    backup_progress: None,
                    excluded_rel_paths: excluded,
                    excluded_box_ids: Vec::new(),
                }
            };

        let roots = vec![
            make_summary(
                1,
                "Box",
                SyncMode::ActiveTwoWay,
                &box_root_path,
                vec!["SkippedDir".to_string()],
            ),
            make_summary(2, "Archive", SyncMode::OnlineOnly, &carved_oo_path, vec![]),
            make_summary(
                3,
                "CloudOnly",
                SyncMode::OnlineOnly,
                &standalone_oo_path,
                vec![],
            ),
            make_summary(
                4,
                "PhotoBackup",
                SyncMode::BackupUploadOnly,
                &backup_root_path,
                vec![],
            ),
        ];

        // 1. Subfolder inside ActiveTwoWay + Make Online-Only -> converts subfolder to Online-Only
        assert_eq!(
            plan_smart_offline_action(
                &box_root_path.join("Projects"),
                &roots,
                false,
                true,
                false,
                true
            ),
            SmartOfflineAction::ConvertSubtreeToOnlineOnly
        );

        // 2. Single file inside ActiveTwoWay + Make Online-Only -> rejected with clear guidance
        assert!(matches!(
            plan_smart_offline_action(
                &box_root_path.join("notes.txt"),
                &roots,
                false,
                false,
                false,
                true
            ),
            SmartOfflineAction::Rejected {
                code: "single_file_in_local_root",
                ..
            }
        ));

        // 3. Top-level ActiveTwoWay root itself + Make Online-Only -> rejected (never silently dehydrates entire root)
        assert!(matches!(
            plan_smart_offline_action(&box_root_path, &roots, false, true, false, true),
            SmartOfflineAction::Rejected {
                code: "top_level_root",
                ..
            }
        ));

        // 4. Symlink or missing path inside ActiveTwoWay + Make Online-Only -> rejected
        assert!(matches!(
            plan_smart_offline_action(&box_root_path.join("sym"), &roots, false, false, true, true),
            SmartOfflineAction::Rejected {
                code: "invalid_path",
                ..
            }
        ));
        assert!(matches!(
            plan_smart_offline_action(
                &box_root_path.join("missing"),
                &roots,
                false,
                false,
                false,
                false
            ),
            SmartOfflineAction::Rejected {
                code: "not_found",
                ..
            }
        ));

        // 5. BackupUploadOnly subfolder + Make Online-Only -> rejected
        assert!(matches!(
            plan_smart_offline_action(
                &backup_root_path.join("2026"),
                &roots,
                false,
                true,
                false,
                true
            ),
            SmartOfflineAction::Rejected {
                code: "unsupported_mode",
                ..
            }
        ));

        // 6. Carved-out OnlineOnly subfolder root + Always Keep Offline -> restores to native local sync
        assert_eq!(
            plan_smart_offline_action(&carved_oo_path, &roots, true, true, false, true),
            SmartOfflineAction::RestoreSubtreeToLocal
        );

        // 7. File or subfolder inside carved-out OnlineOnly + Always Keep Offline -> pins just that item
        assert_eq!(
            plan_smart_offline_action(
                &carved_oo_path.join("clip.mp4"),
                &roots,
                true,
                false,
                false,
                true
            ),
            SmartOfflineAction::SetPinned { pinned: true }
        );

        // 8. Carved-out OnlineOnly subfolder root + Make Online-Only -> unpins any pinned items inside
        assert_eq!(
            plan_smart_offline_action(&carved_oo_path, &roots, false, true, false, true),
            SmartOfflineAction::SetPinned { pinned: false }
        );

        // 9. Standalone OnlineOnly root (no enclosing local parent) + Always Keep Offline -> pins offline
        assert_eq!(
            plan_smart_offline_action(&standalone_oo_path, &roots, true, true, false, true),
            SmartOfflineAction::SetPinned { pinned: true }
        );

        // 10. Regular synced subfolder + Always Keep Offline -> informative AlreadyOffline
        assert_eq!(
            plan_smart_offline_action(
                &box_root_path.join("Projects"),
                &roots,
                true,
                true,
                false,
                true
            ),
            SmartOfflineAction::AlreadyOffline {
                root_name: "Box".to_string()
            }
        );

        // 11. Selective-sync excluded subfolder + Always Keep Offline -> clear rejection
        assert!(matches!(
            plan_smart_offline_action(
                &box_root_path.join("SkippedDir/sub"),
                &roots,
                true,
                true,
                false,
                true
            ),
            SmartOfflineAction::Rejected {
                code: "excluded_subtree",
                ..
            }
        ));

        // 12. Path outside all sync roots -> clear rejection
        assert!(matches!(
            plan_smart_offline_action(
                &tmp.path().join("Outside"),
                &roots,
                false,
                true,
                false,
                true
            ),
            SmartOfflineAction::Rejected {
                code: "not_in_sync_root",
                ..
            }
        ));
    }

    #[test]
    fn test_summarize_pin_batch_notification_and_friendly_errors() {
        let (t1, b1, u1) = summarize_pin_batch_notification(
            false,
            &["'Archive' is now Online-Only (0 B).".to_string()],
            &[],
            &[],
        );
        assert_eq!(t1, "Made Online-Only");
        assert!(b1.contains("Archive"));
        assert_eq!(u1, NotificationUrgency::Normal);

        let (t2, b2, u2) = summarize_pin_batch_notification(
            true,
            &[],
            &["'Docs' is already kept offline inside 'Box'.".to_string()],
            &[],
        );
        assert_eq!(t2, "Already Kept Offline");
        assert!(b2.contains("Docs"));
        assert_eq!(u2, NotificationUrgency::Low);

        let (t3, b3, _) = summarize_pin_batch_notification(
            false,
            &["'A' is now Online-Only (0 B).".to_string()],
            &[],
            &["'notes.txt' is a single file".to_string()],
        );
        assert_eq!(t3, "Make Online-Only Partially Completed");
        assert!(b3.contains("Updated 1 item(s), but 1 failed"));

        assert!(format_friendly_daemon_error("paused", "raw", "Archive")
            .contains("OpenBoxSync is paused"));
        assert!(format_friendly_daemon_error(
            "invalid_path",
            "Cannot convert 'X' to Online-Only because it overlaps existing sync root 'Y'",
            "Parent"
        )
        .contains("already contains an Online-Only subfolder"));
        assert!(
            format_dirty_blocked_message("Archive", &["draft.docx".to_string()], false)
                .contains("1 unsynced local file (draft.docx)")
        );
    }

    #[test]
    fn test_cli_parses_six_item_menu_commands_leading_hyphens_and_ui_targets() {
        let p_unsync = Cli::try_parse_from([
            "openboxsync",
            "unsync",
            "--notify",
            "--",
            "-draft 2026.pdf",
            "file:///tmp/My%20Box/Notes",
        ])
        .unwrap();
        let Some(Commands::Unsync(unsync_args)) = p_unsync.command else {
            panic!("expected Unsync");
        };
        assert!(unsync_args.notify);
        assert!(!unsync_args.yes);
        assert_eq!(
            unsync_args.paths,
            vec!["-draft 2026.pdf", "file:///tmp/My%20Box/Notes"]
        );

        let p_refresh =
            Cli::try_parse_from(["openboxsync", "refresh", "--notify", "--", "-folder"]).unwrap();
        let Some(Commands::Refresh(ref_args)) = p_refresh.command else {
            panic!("expected Refresh");
        };
        assert!(ref_args.notify);
        assert_eq!(ref_args.paths, vec!["-folder"]);

        let p_cloud = Cli::try_parse_from([
            "openboxsync",
            "cloud-here",
            "/tmp/Box",
            "--keep-online-only",
            "Archive 2025",
        ])
        .unwrap();
        let Some(Commands::CloudHere(ch_args)) = p_cloud.command else {
            panic!("expected CloudHere");
        };
        assert_eq!(ch_args.dir.as_deref(), Some("/tmp/Box"));
        assert_eq!(ch_args.keep_online_only.as_deref(), Some("Archive 2025"));

        let p_ui_folders =
            Cli::try_parse_from(["openboxsync", "--ui", "--folders", "--", "-Project #1"]).unwrap();
        assert!(p_ui_folders.has_explicit_ui_flag());
        assert_eq!(p_ui_folders.effective_ui_target_raw(), Some("-Project #1"));

        let p_ui_cloud =
            Cli::try_parse_from(["openboxsync", "--cloud-here", "file:///tmp/Box/Team%20Docs"])
                .unwrap();
        assert!(p_ui_cloud.has_explicit_ui_flag());
        assert!(p_ui_cloud.cloud_here);
        assert_eq!(
            p_ui_cloud.effective_ui_target_raw(),
            Some("file:///tmp/Box/Team%20Docs")
        );
    }

    #[test]
    fn test_async_main_future_fits_comfortably_within_windows_1mib_stack() {
        let fut = async_main();
        let fut_bytes = std::mem::size_of_val(&fut);
        assert!(
            fut_bytes < 32 * 1024,
            "async_main() future grew to {fut_bytes} bytes (>= 32 KiB); keep subcommand futures boxed via Box::pin to prevent Windows 1 MiB stack overflows"
        );
    }
}
