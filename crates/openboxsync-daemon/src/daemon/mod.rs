pub mod alerts;
pub mod badges;
pub mod events;
mod held_folders;
pub mod ipc_handlers;
#[cfg(target_os = "linux")]
mod kept_offline;
pub mod lifecycle;
pub mod ops_tools;
pub mod pacing;
pub mod scheduler;
pub mod sharing;

pub use self::lifecycle::{resolve_auth_provider, resolve_ui_binary_path, start_daemon};

use crate::fuse_mount::{
    FuseMountError, OnlineOnlyMountConfig, OnlineOnlyMountManager,
    DEFAULT_DESKTOP_HYDRATION_NOTIFY_DELAY,
};
use crate::ipc_server::{become_the_only_run, bind_ipc_listener, spawn_ipc_server, IpcServerError};
use crate::mount_watch::MountTableMonitor;
use crate::notifications::{DesktopNotifier, NoopNotifier, NotificationUrgency, Notifier};
use crate::ops::{
    DurableOpPayload, OperationCoordinator, PreemptReason, QUICK_BACKGROUND_OP_TRIES,
};
use crate::tray::{spawn_tray, TrayCommand, TrayHandle, TraySnapshot};
use crate::watcher::{ActiveFolderWatcher, WatchTrigger, DEFAULT_SETTLE_DEBOUNCE};
use chrono::{Local, Utc};
use held_folders::{
    tell_about_waiting, FolderHealthController, FolderValidationOutcome, ValidationTrigger,
};
use openboxsync_core::adopt::{
    rename_case_two_step, AdoptionError, AdoptionExecuteRequest, AdoptionExecutor, AdoptionJobKind,
    AdoptionJobPhase, AdoptionJobProgress, AdoptionPlan, AdoptionPreview, AdoptionReport,
    AdoptionScanOptions, AdoptionScanner, CancelSignal,
};
use openboxsync_core::alerts::{
    build_alert_email_status_dto, build_backup_status_report, compute_alert_fingerprint,
    configure_alert_email_in_paths, dispatch_due_alert_emails_with_mode,
    dispatch_due_weekly_report, is_alert_email_verified_in_paths, list_alert_incidents_dto,
    load_alert_email_config, load_weekly_report_baseline, load_weekly_report_last_sent_at,
    local_hostname_label, next_weekly_report_at, sanitize_single_line_display,
    send_alert_verification_codes_in_paths, send_backup_status_report_now,
    send_test_alert_email_in_paths, update_weekly_report_schedule_in_paths,
    verify_alert_email_code_in_paths, AlertEmailTransport, AlertIncidentDto, AlertIncidentKind,
    AlertIncidentUpdate, OwnRecordsWatch, WeeklyReportDispatchOutcome,
    DEFAULT_ALERT_REMINDER_INTERVAL_SECS,
};
use openboxsync_core::auth::box_cli::{BoxCliBridgeProvider, BoxCliConfig};
use openboxsync_core::auth::oauth2::{
    resolve_compile_time_default_credentials, NativeOAuth2Provider, OAuth2ClientConfig,
};
use openboxsync_core::auth::probe::probe_box_api_with_as_user;
use openboxsync_core::auth::server_auth::{
    CcgAuthProvider, CcgConfig, JwtAuthProvider, JwtServerConfig,
};
use openboxsync_core::auth::sign_in::{SignIn, WatchedAuthProvider};
use openboxsync_core::auth::{resolve_configured_api_urls, AuthModeConfig, AuthProvider};
use openboxsync_core::badges::{
    bump_file_manager_badge_epoch, heal_file_manager_badges_with_cache_refresh,
    install_file_manager_badges, query_file_manager_badges_status,
    refresh_file_manager_badge_caches, uninstall_file_manager_badges, BadgesInstallOptions,
};
use openboxsync_core::box_api::{
    BandwidthLimiter, BoxApiClient, BoxEvent, UploadWritePacingSnapshot, DEFAULT_BOX_API_BASE_URL,
    DEFAULT_BOX_UPLOAD_BASE_URL, UPLOAD_WRITE_PACING_STATE_META_KEY,
};
use openboxsync_core::db::{
    format_utc, ActivityLevel, BackupDeletePolicy, DirtyStagingState, ExclusionRule,
    ExclusionRuleType, ItemType, NewActivityEntry, PendingOperation, RootScanPriority, StateStore,
    SyncMode, SyncRoot, SyncState, TransferRuntimeSettings, OP_PRIORITY_BACKGROUND_MAX,
    OP_PRIORITY_HEAVY_BACKGROUND, OP_PRIORITY_HEAVY_BACKGROUND_LOW,
    OP_PRIORITY_HEAVY_BACKGROUND_NORMAL, OP_PRIORITY_INTERACTIVE,
};
use openboxsync_core::hydration::{
    validate_cache_path_not_in_sync_roots, HydrationCacheManager, HydrationConfig, HydrationError,
    RemoteFileSpec,
};
use openboxsync_core::ignore::{
    classify_boxignore_diff, extract_concrete_pattern_prefix, is_builtin_local_ignored_name,
    normalize_rel_path, validate_user_ignore_pattern, BoxignoreDiffKind, IgnoreFilter,
    BOXIGNORE_FILENAME,
};
use openboxsync_core::ipc::{
    build_ignore_rules_snapshot, clear_circuit_breaker_report,
    clear_circuit_breaker_report_for_root, collect_active_and_recent_transfers,
    collect_undismissed_move_rejections, dismiss_move_rejection,
    evaluate_all_persisted_circuit_breakers, evaluate_ignore_path_test,
    find_move_rejection_by_activity_id, is_move_rejection_activity_entry, is_socket_alive,
    is_ui_instance_running, load_circuit_breaker_report_for_root, load_circuit_breaker_reports,
    send_ui_activation_signal, AdoptionJobState, BadgesStatusDto, BoxFolderItemDto,
    BoxFolderListing, CircuitBreakerReport, CircuitBreakerValidity, ConflictSummary, DaemonPhase,
    DaemonStatus, HydrationStatusDto, IgnorePathTestResultDto, IgnoreRuleMutation,
    IgnoreRulesSnapshotDto, IgnoreRulesUpdateResultDto, IpcPayload, IpcRequest, IpcResponse,
    NoisyFolderAdvisorDto, PathBadgeEntry, PathBadgeStatus, QueueMetricsDto, RecoveryAction,
    RootStatusSummary, SystemCheckInfo, TransferSettingsDto, UiActivationSignal,
    UnsyncPathResultDto, UnsyncedRemoteFolderEntryDto, UnsyncedRemoteFoldersDto,
    MAX_BADGE_QUERY_PATHS, MAX_IPC_MESSAGE_BYTES,
};
use openboxsync_core::paths::{
    open_url_on_host, spawn_detached_daemon_with_options, write_file_atomic_preserve_dir, AppPaths,
    DaemonLaunchExecutable, DetachedDaemonLaunch,
};
use openboxsync_core::queue::{QueueConfig, TwoLaneExecutor};
use openboxsync_core::reconciler::{
    clear_backup_scan_checkpoint, find_newly_unignored_local_prefixes_with_old_boxignores,
    invalidate_backup_checkpoint_for_prefixes, is_low_freq_scan_due, unlink_local_path,
    BackupYieldProbe, DeselectDirtyPolicy, ReconcileError, ReconcilePolicy,
    RemoteEventsCycleOutcome, SyncEngine, SyncProgressCallback, SyncRunReport,
};
use openboxsync_core::service::{
    remove_prometheus_metrics_file, render_prometheus_metrics, resolve_prometheus_metrics_path,
    validate_prometheus_metrics_path, write_prometheus_metrics_atomic,
    PrometheusMetricsSnapshotOptions, SystemBackupPublicStatus, PROMETHEUS_METRICS_HEARTBEAT_SECS,
};
use openboxsync_core::startup::{
    bring_marker_into_folder, capture_mount_and_device, concern_single_folders,
    detect_unmounted_roots, effective_sync_root_path, find_enclosing_disk_root,
    format_waiting_mount_points, is_other_drive_connected, is_path_inside,
    is_waiting_for_drive_only, move_sync_root_local_dir, nested_online_only_children,
    normalize_lexical_path, probe_fuse_available, read_root_marker, read_root_marker_for_root,
    refresh_healthy_roots_for_new_machine, relative_subpath_str, relink_or_recreate_root_marker,
    set_autostart_enabled, set_desktop_shortcut_enabled, sweep_orphaned_fuse_mounts,
    sync_root_paths_conflict, unmount_fuse_mountpoint, write_detached_backup_marker,
    write_root_marker, AuthHealth, AutostartAction, MountTable, RecoveryIssue, RootMarker,
    SharedMounts, StartupEnvironment, StartupMode, StartupValidator, LEGACY_ROOT_MARKER_FILENAME,
    ROOT_MARKER_FILENAME,
};
use openboxsync_core::transfers::{metadata_mtime_ns, TransferConfig};
use openboxsync_core::updater::{
    check_for_updates_for_kind, download_verify_and_swap_binary, is_periodic_update_check_due,
    load_cached_update_status_for_target, resolve_self_update_target, rollback_from_prev_binary,
    set_auto_update_check_enabled, set_skipped_update_version, skipped_update_version,
    sweep_stale_appimage_update_artifacts, SemVer, UpdateInstallKind, UpdaterConfig,
    META_PENDING_UPGRADE_COMPLETE_NOTICE, META_PENDING_UPGRADE_RELAUNCH_UI,
    META_UPDATE_LAST_NOTIFIED_VERSION,
};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::{mpsc, watch, Mutex, Notify, Semaphore};
use tokio::task::JoinHandle;

pub(super) const MAX_CONCURRENT_BADGE_QUERIES: usize = 4;
pub(super) const BADGE_QUERY_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(2);

/// Shared synthetic OS power/network environment hook for deterministic adaptive pacing tests.
pub type PacingEnvOverride =
    Arc<StdMutex<Option<openboxsync_core::pacing::SystemPacingEnvironment>>>;
/// Shared synthetic local `(weekday, minute_of_day)` clock hook for deterministic schedule tests.
pub type PacingClockOverride = Arc<StdMutex<Option<(chrono::Weekday, u16)>>>;

#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("IPC server error: {0}")]
    IpcServer(#[from] IpcServerError),

    #[error("database error: {0}")]
    Db(#[from] openboxsync_core::db::DbError),

    #[error("startup validation error: {0}")]
    Startup(#[from] openboxsync_core::startup::StartupError),

    #[error("Box API client error: {0}")]
    BoxApi(#[from] openboxsync_core::box_api::BoxApiError),

    #[error("filesystem watcher error: {0}")]
    Watcher(#[from] notify::Error),

    #[error("hydration cache error: {0}")]
    Hydration(#[from] HydrationError),

    #[error("FUSE mount error: {0}")]
    FuseMount(#[from] FuseMountError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl DaemonError {
    /// The program's own records are damaged, not just out of reach.
    fn is_damaged_records(&self) -> bool {
        use openboxsync_core::startup::StartupError;
        match self {
            Self::Db(err) | Self::Startup(StartupError::Db(err)) => err.is_damage(),
            _ => false,
        }
    }
}

#[derive(Clone)]
pub struct DaemonConfig {
    pub paths: AppPaths,
    pub startup_env: StartupEnvironment,
    pub enable_tray: bool,
    pub enable_notifications: bool,
    pub headless_mode: bool,
    pub system_mode: bool,
    pub initial_max_upload_kbps: Option<u64>,
    pub initial_max_download_kbps: Option<u64>,
    pub initial_low_freq_scan_interval_secs: Option<u64>,
    pub spawn_ui_on_startup: bool,
    pub force_spawn_ui_on_startup: bool,
    pub relaunch_extra_cli_args: Vec<String>,
    pub settle_debounce: Duration,
    pub low_freq_check_interval: Duration,
    pub event_poll_fallback_interval: Duration,
    /// How often to ask Box again after it refused the sign-in.
    pub sign_in_check_interval: Duration,
    pub hydration_sweep_interval: Duration,
    pub api_base_url: String,
    pub upload_base_url: String,
    pub auth_override: Option<Arc<dyn AuthProvider>>,
    pub notifier_override: Option<Arc<dyn Notifier>>,
    pub reconcile_policy: ReconcilePolicy,
    pub hydration_config: HydrationConfig,
    pub mount_config: OnlineOnlyMountConfig,
    pub use_live_mount_table: bool,
    pub updater_config: UpdaterConfig,
    pub enable_background_update_checks: bool,
    pub initial_update_check_delay: Duration,
    pub current_version_override: Option<String>,
    pub appimage_path_override: Option<PathBuf>,
    pub spawn_relaunch_after_shutdown: bool,
    pub external_shutdown_rx: Option<watch::Receiver<bool>>,
    /// Poll interval for the background verified-alert email dispatcher (`15s` default;
    /// zero SQLite queries when `store.may_have_pending_alert_work()` is `false`).
    pub alert_dispatch_interval: Duration,
    /// Optional custom alert email transport override (primarily for chaos/mock tests).
    pub alert_transport_override: Option<Arc<dyn AlertEmailTransport>>,
    /// When `true` (default in `--headless` and `--system` modes), `CompleteSetup` requires a
    /// verified alert email configuration before finishing first-run initialization.
    pub enforce_headless_alert_email_on_setup: Option<bool>,
    /// Optional synthetic power/network environment override (for deterministic pacing tests).
    pub pacing_env_override: Option<PacingEnvOverride>,
    /// Optional synthetic `(weekday, minute_of_day)` local-clock override (for schedule tests).
    pub pacing_clock_override: Option<PacingClockOverride>,
    /// Poll interval when metered-network or battery rules are enabled (`30s` default; parked with
    /// zero timer wakeups when no adaptive pacing rules are active).
    pub pacing_poll_interval: Duration,
    /// Enable periodic local disk health monitoring (UDisks2/sysfs/Win32 + read faults).
    pub enable_background_disk_health_checks: bool,
    /// Initial delay after boot before running the first background disk health probe.
    pub initial_disk_health_check_delay: Duration,
    /// Interval between background disk health probes (`15m` default).
    pub disk_health_check_interval: Duration,
    /// Heartbeat refresh interval for opt-in Prometheus/OpenMetrics textfile export (`5m` default).
    pub metrics_heartbeat_interval: Duration,
}

impl DaemonConfig {
    pub fn new(paths: AppPaths, startup_env: StartupEnvironment) -> Self {
        Self {
            paths,
            startup_env,
            enable_tray: true,
            enable_notifications: true,
            headless_mode: false,
            system_mode: false,
            initial_max_upload_kbps: None,
            initial_max_download_kbps: None,
            initial_low_freq_scan_interval_secs: None,
            spawn_ui_on_startup: false,
            force_spawn_ui_on_startup: false,
            relaunch_extra_cli_args: Vec::new(),
            settle_debounce: DEFAULT_SETTLE_DEBOUNCE,
            low_freq_check_interval: Duration::from_secs(60),
            event_poll_fallback_interval: Duration::from_secs(30),
            sign_in_check_interval: Duration::from_secs(10 * 60),
            hydration_sweep_interval: Duration::from_secs(5),
            api_base_url: DEFAULT_BOX_API_BASE_URL.to_string(),
            upload_base_url: DEFAULT_BOX_UPLOAD_BASE_URL.to_string(),
            auth_override: None,
            notifier_override: None,
            reconcile_policy: ReconcilePolicy::default(),
            hydration_config: HydrationConfig::default(),
            mount_config: OnlineOnlyMountConfig::default(),
            use_live_mount_table: false,
            updater_config: UpdaterConfig::default(),
            enable_background_update_checks: false,
            initial_update_check_delay: Duration::from_secs(45),
            current_version_override: None,
            appimage_path_override: None,
            spawn_relaunch_after_shutdown: true,
            external_shutdown_rx: None,
            alert_dispatch_interval: Duration::from_secs(15),
            alert_transport_override: None,
            enforce_headless_alert_email_on_setup: None,
            pacing_env_override: None,
            pacing_clock_override: None,
            pacing_poll_interval: Duration::from_secs(30),
            enable_background_disk_health_checks: false,
            initial_disk_health_check_delay: crate::disk_health::DEFAULT_DISK_HEALTH_INITIAL_DELAY,
            disk_health_check_interval: crate::disk_health::DEFAULT_DISK_HEALTH_CHECK_INTERVAL,
            metrics_heartbeat_interval: Duration::from_secs(PROMETHEUS_METRICS_HEARTBEAT_SECS),
        }
    }
}

#[derive(Default)]
pub(super) struct PublicMetricsRuntimeCache {
    pub(super) last_written_at: Option<Instant>,
    pub(super) last_written_path: Option<PathBuf>,
    pub(super) last_written_fingerprint: Option<String>,
    /// Cached `(tracked_items_sum, upload_bytes_total) -> (files_total, bytes_total)` so idle
    /// status ticks do not re-scan `tracked_items`.
    pub(super) backed_up_totals_cache: Option<((u64, u64), (u64, u64))>,
}

pub(super) struct RuntimeState {
    pub(super) phase: DaemonPhase,
    pub(super) paused: bool,
    /// Tracks whether the user explicitly paused syncing, so automatic drive reconnect
    /// returns to `Paused` instead of overriding a manual pause.
    pub(super) user_paused: bool,
    /// Tracks whether syncing is currently auto-paused by a schedule, metered network, or battery rule.
    pub(super) pacing_paused: bool,
    /// True whenever the latest adaptive pacing evaluation wants background sync paused.
    pub(super) pacing_pause_condition_active: bool,
    /// Set when the user explicitly clicks Resume while an adaptive pause condition is active;
    /// automatically cleared once the triggering condition ends.
    pub(super) pacing_override_until_clear: bool,
    /// Human-readable reason for the active schedule/metered/battery throttle or pause.
    pub(super) pacing_active_reason: Option<String>,
    /// Latest probed OS power & metered-network state.
    pub(super) pacing_env: openboxsync_core::pacing::SystemPacingEnvironment,
    /// Cached base transfer settings (synced with SQLite on startup, IPC updates, and config import).
    pub(super) transfer_settings: TransferRuntimeSettings,
    pub(super) auth_configured: bool,
    pub(super) auth_health: AuthHealth,
    pub(super) recovery_issues: Vec<RecoveryIssue>,
    pub(super) last_sync_at: Option<String>,
    pub(super) last_error: Option<String>,
}

pub(super) enum AdoptionJobOutcome {
    Running,
    ScanCompleted(Box<AdoptionPreview>),
    ExecuteCompleted(Box<AdoptionReport>, Box<DaemonStatus>),
    Failed { code: String, message: String },
    Cancelled,
}

pub(super) struct ActiveAdoptionJob {
    pub(super) job_id: String,
    pub(super) kind: AdoptionJobKind,
    pub(super) started_at: Instant,
    pub(super) cancel: CancelSignal,
    pub(super) mutations_started: Arc<AtomicBool>,
    pub(super) progress: Arc<StdMutex<AdoptionJobProgress>>,
    pub(super) outcome: AdoptionJobOutcome,
    pub(super) finished_at: Option<Instant>,
}

impl ActiveAdoptionJob {
    pub(super) fn to_state(&self) -> AdoptionJobState {
        match &self.outcome {
            AdoptionJobOutcome::Running => {
                let mut prog = self
                    .progress
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                prog.elapsed_secs = self.started_at.elapsed().as_secs();
                AdoptionJobState::Running {
                    job_id: self.job_id.clone(),
                    kind: self.kind,
                    progress: prog,
                }
            }
            AdoptionJobOutcome::ScanCompleted(preview) => AdoptionJobState::ScanCompleted {
                job_id: self.job_id.clone(),
                preview: preview.clone(),
            },
            AdoptionJobOutcome::ExecuteCompleted(report, status) => {
                AdoptionJobState::ExecuteCompleted {
                    job_id: self.job_id.clone(),
                    report: report.clone(),
                    status: (**status).clone(),
                }
            }
            AdoptionJobOutcome::Failed { code, message } => AdoptionJobState::Failed {
                job_id: self.job_id.clone(),
                kind: self.kind,
                code: code.clone(),
                message: message.clone(),
            },
            AdoptionJobOutcome::Cancelled => AdoptionJobState::Cancelled {
                job_id: self.job_id.clone(),
                kind: self.kind,
            },
        }
    }
}

pub(super) enum SyncOpError {
    Cancelled,
    /// Not possible as asked.
    User(&'static str, String),
    /// Was tried and failed.
    Failed(&'static str, WorkFailure),
}

impl SyncOpError {
    pub(super) fn for_the_caller(self) -> CoordinatedOutcome {
        let (code, message) = match self {
            Self::Cancelled => return CoordinatedOutcome::PreemptedOrCancelled,
            Self::User(code, message) => (code, message),
            Self::Failed(code, failure) => (code, failure.for_display()),
        };
        CoordinatedOutcome::InteractiveError {
            code: code.to_string(),
            message,
        }
    }
}

pub(super) enum CoordinatedOutcome {
    InteractiveAck(String),
    InteractiveRootUpdated(RootStatusSummary),
    InteractiveDirtyBlocked {
        rel_path_prefix: String,
        dirty_paths: Vec<String>,
    },
    InteractivePathPinUpdated {
        entry: PathBadgeEntry,
        message: String,
    },
    InteractiveIgnoreRulesUpdated(Box<IgnoreRulesUpdateResultDto>),
    InteractiveError {
        code: String,
        message: String,
    },
    BackgroundCompleted,
    /// Cooperative checkpoint yield during a multi-hour `BackupUploadOnly` pass so queued sibling
    /// roots receive fair sync turns without losing any checkpointed progress.
    BackgroundYieldedAtCheckpoint,
    /// Cooperative weighted-fairness yield after a higher-priority backup tier consumed
    /// `BACKUP_FAIR_STREAK_LIMIT_SLICES` consecutive slices while a strictly lower-priority backup
    /// root was waiting, granting the lower tier (`>= min_priority`) one bounded fairness slice.
    BackgroundYieldedForLowerTier {
        min_priority: i32,
    },
    PreemptedOrCancelled,
    BackgroundTransientError(WorkFailure),
    /// Transient background failure after verified forward progress (e.g. files uploaded or
    /// checkpoint advanced), which resets the op's consecutive failure counter on requeue.
    BackgroundTransientErrorWithProgress(WorkFailure),
}

/// Why background work failed.
#[derive(Debug, Clone)]
pub(super) struct WorkFailure {
    pub(super) message: String,
    /// Nothing is wrong with the files: the network or Box is down for the moment.
    pub(super) box_unreachable: bool,
}

impl WorkFailure {
    pub(super) fn for_display(&self) -> String {
        if self.box_unreachable {
            format!(
                "Box cannot be reached right now; syncing continues by itself when the connection is back ({})",
                self.message
            )
        } else {
            self.message.clone()
        }
    }
}

impl From<&ReconcileError> for WorkFailure {
    fn from(err: &ReconcileError) -> Self {
        Self {
            message: err.to_string(),
            box_unreachable: err.is_box_unreachable(),
        }
    }
}

impl From<&HydrationError> for WorkFailure {
    fn from(err: &HydrationError) -> Self {
        Self {
            message: err.to_string(),
            box_unreachable: err.is_box_unreachable(),
        }
    }
}

impl From<String> for WorkFailure {
    fn from(message: String) -> Self {
        Self {
            message,
            box_unreachable: false,
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct PendingSelfUpdateRelaunch {
    pub(super) appimage_path: PathBuf,
    pub(super) install_kind: UpdateInstallKind,
    pub(super) relaunch_ui: bool,
}

pub struct DaemonController {
    pub(super) paths: AppPaths,
    pub(super) env: StartupEnvironment,
    pub(super) store: Arc<StateStore>,
    pub(super) auth: Arc<Mutex<Option<Arc<WatchedAuthProvider>>>>,
    /// What Box says about the sign-in, kept up to date by everything that asks for a token.
    pub(super) sign_in: watch::Sender<SignIn>,
    pub(super) engine: Arc<Mutex<Option<Arc<SyncEngine>>>>,
    pub(super) hydration: Arc<Mutex<Option<Arc<HydrationCacheManager>>>>,
    pub(super) mount_manager: Arc<OnlineOnlyMountManager>,
    pub(super) auth_override: Option<Arc<dyn AuthProvider>>,
    pub(super) api_base_url: String,
    pub(super) upload_base_url: String,
    pub(super) use_live_mount_table: bool,
    /// Used instead of the live mounts when `use_live_mount_table` is off.
    pub(super) given_mounts: SharedMounts,
    waiting_folders: StdMutex<held_folders::WaitingFolders>,
    /// Held from looking at the folders until the result is noted.
    pub(super) folder_check: Mutex<()>,
    looking_at_folders: Arc<AtomicBool>,
    pub(super) executor: TwoLaneExecutor,
    pub(super) watcher: Arc<StdMutex<ActiveFolderWatcher>>,
    pub(super) notifier: Arc<dyn Notifier>,
    pub(super) tray_handle: Arc<Mutex<Option<TrayHandle>>>,
    pub(super) state: Arc<Mutex<RuntimeState>>,
    pub(super) sync_lock: Arc<Mutex<()>>,
    pub(super) ignore_mutation_lock: Arc<Mutex<()>>,
    pub(super) ops: Arc<OperationCoordinator>,
    pub(super) shutdown_tx: watch::Sender<bool>,
    pub(super) shutdown_cancel: CancelSignal,
    pub(super) started_at: Instant,
    pub(super) started_at_unix_secs: u64,
    pub(super) reconcile_policy: ReconcilePolicy,
    pub(super) hydration_config: HydrationConfig,
    pub(super) updater_config: UpdaterConfig,
    pub(super) current_version: String,
    pub(super) appimage_path_override: Option<PathBuf>,
    pub(super) enable_tray: bool,
    pub(super) enable_notifications: bool,
    pub(super) headless_mode: bool,
    pub(super) system_mode: bool,
    pub(super) bandwidth_limiter: Arc<BandwidthLimiter>,
    pub(super) low_freq_scan_interval_ms: AtomicU64,
    pub(super) spawn_relaunch_after_shutdown: bool,
    pub(super) relaunch_extra_cli_args: Vec<String>,
    pub(super) self_update_in_progress: Arc<AtomicBool>,
    pub(super) last_notified_move_rejection_id: AtomicI64,
    pub(super) pending_self_update_relaunch: StdMutex<Option<PendingSelfUpdateRelaunch>>,
    pub(super) last_adoption_preview: Arc<Mutex<Option<(Instant, AdoptionPreview)>>>,
    pub(super) adoption_job: Arc<Mutex<Option<ActiveAdoptionJob>>>,
    pub(super) adoption_job_seq: AtomicU64,
    pub(super) badge_query_sem: Arc<Semaphore>,
    pub(super) alert_wake: Arc<Notify>,
    pub(super) events_wake: Arc<Notify>,
    pub(super) hydration_wake: Arc<Notify>,
    pub(super) last_public_status_fingerprint: Arc<StdMutex<Option<String>>>,
    pub(super) public_metrics_cache: Arc<StdMutex<PublicMetricsRuntimeCache>>,
    pub(super) metrics_heartbeat_interval: Duration,
    pub(super) last_disks_below_snapshot:
        StdMutex<Option<std::collections::BTreeMap<i64, std::collections::BTreeSet<String>>>>,
    pub(super) next_weekly_report_check_epoch: AtomicI64,
    pub(super) alert_transport_override: Option<Arc<dyn AlertEmailTransport>>,
    pub(super) own_records_watch: Mutex<OwnRecordsWatch>,
    /// The user knows that the cache of the online-only folders cannot be used now.
    pub(super) online_cache_reported: AtomicBool,
    pub(super) enforce_headless_alert_email_on_setup: bool,
    pub(super) last_box_user_login: Arc<StdMutex<Option<String>>>,
    pub(super) last_public_upload_sample: Arc<StdMutex<Option<(Instant, u64)>>>,
    pub(super) pacing_wake: Arc<Notify>,
    pub(super) nm_unavailable: Arc<AtomicBool>,
    pub(super) pacing_env_override: Option<PacingEnvOverride>,
    pub(super) pacing_clock_override: Option<PacingClockOverride>,
    pub(super) pacing_poll_interval: Duration,
    /// Last persisted Box upload-write learned floor (`ms`) and save epoch so active uploads save
    /// warm-start pacing periodically without unnecessary SQLite writes while idle.
    pub(super) last_persisted_upload_floor_ms: AtomicU64,
    pub(super) last_persisted_upload_pacing_epoch: AtomicI64,
    /// Consecutive remote Box event cycles where incoming events matched zero local disk roots
    /// (e.g. sibling backup servers uploading continuously to the same Box account), enabling
    /// bounded adaptive coalescing on desktop long-poll loops.
    pub(super) consecutive_untouched_remote_event_cycles: AtomicU32,
    /// In-memory per-root & parent-folder Box sharing capability cache probed asynchronously on
    /// mount/root connect (zero SQLite bloat, zero idle polling).
    share_capabilities: Arc<StdMutex<sharing::ShareCapabilityCache>>,
    /// In-memory weighted fairness state across backup priority tiers (`High`/`Normal`/`Low`) so
    /// waiting lower-priority backup roots earn periodic time-slices without starving indefinitely.
    pub(super) fair_backup_scheduler: StdMutex<scheduler::FairBackupSchedulerState>,
    /// Consecutive failed background operations per sync root (`(count, last_sanitized_error)`):
    /// tracks repeated identical crashes even across partial-progress retries, and clears on clean
    /// root completion or checkpoint yield.
    pub(super) consecutive_root_failures: StdMutex<HashMap<i64, (u32, Option<String>)>>,
    /// Background work failed because Box could not be reached. The first work that gets through
    /// again also ends the waits of the rest.
    pub(super) box_was_unreachable: AtomicBool,
    /// Folders with a change that could not even be queued, because the disk was full for
    /// example. They are compared in full as soon as that can be stored.
    pub(super) folders_with_unqueued_changes: StdMutex<HashSet<i64>>,
    /// Sync roots that cleared rejected uploads for an immediate targeted retry; holds resolution
    /// of any open `rejected_uploads:root:<id>` alert until the targeted retry verifies whether
    /// those files actually uploaded cleanly (bounded by a safety TTL so holds never stick).
    pub(super) pending_rejection_retry_roots: StdMutex<HashMap<i64, Instant>>,
    /// Last Unix epoch when periodic Box account limits refresh was checked (`ensure_user_limits_cached`
    /// itself makes 0 API calls while the 24h SQLite cache is fresh).
    pub(super) last_user_limits_check_epoch: AtomicI64,
    pub(super) refusal_retry_wait: StdMutex<RefusalRetryWait>,
    pub(super) disk_health_state: Arc<Mutex<crate::disk_health::DiskHealthMonitorState>>,
    #[cfg(target_os = "linux")]
    kept_offline: kept_offline::KeptOffline,
}

/// How long files that Box refused although the account has room are left alone.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct RefusalRetryWait {
    pub(super) hours: u32,
    pub(super) hours_left: u32,
}

pub struct DaemonHandle {
    pub controller: Arc<DaemonController>,
    pub socket_path: PathBuf,
    pub(super) shutdown_tx: watch::Sender<bool>,
    pub(super) mount_event_tx: mpsc::UnboundedSender<MountTable>,
    pub(super) mount_monitor: Option<MountTableMonitor>,
    pub(super) tasks: Vec<JoinHandle<()>>,
    /// Given up as the very last step, or by the end of the process.
    pub(super) run_lock: Option<openboxsync_core::platform::AdvisoryFileLock>,
}
