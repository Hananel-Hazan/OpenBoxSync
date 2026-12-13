use crate::fuse_mount::{
    FuseMountError, OnlineOnlyMountConfig, OnlineOnlyMountManager,
    DEFAULT_DESKTOP_HYDRATION_NOTIFY_DELAY,
};
use crate::ipc_server::{bind_ipc_listener, spawn_ipc_server, IpcServerError};
use crate::mount_watch::MountTableMonitor;
use crate::notifications::{DesktopNotifier, NoopNotifier, NotificationUrgency, Notifier};
use crate::ops::{
    DurableOpPayload, OperationCoordinator, PreemptReason, MAX_BACKGROUND_OP_ATTEMPTS,
};
use crate::tray::{spawn_tray, TrayCommand, TrayHandle, TraySnapshot};
use crate::watcher::{ActiveFolderWatcher, WatchTrigger, DEFAULT_SETTLE_DEBOUNCE};
use chrono::Utc;
use openboxsync_core::adopt::{
    rename_case_two_step, AdoptionError, AdoptionExecuteRequest, AdoptionExecutor, AdoptionJobKind,
    AdoptionJobPhase, AdoptionJobProgress, AdoptionPlan, AdoptionPreview, AdoptionReport,
    AdoptionScanOptions, AdoptionScanner, CancelSignal,
};
use openboxsync_core::auth::box_cli::{BoxCliBridgeProvider, BoxCliConfig};
use openboxsync_core::auth::oauth2::{
    resolve_compile_time_default_credentials, NativeOAuth2Provider, OAuth2ClientConfig,
};
use openboxsync_core::auth::probe::probe_box_api_with_as_user;
use openboxsync_core::auth::server_auth::{
    CcgAuthProvider, CcgConfig, JwtAuthProvider, JwtServerConfig,
};
use openboxsync_core::auth::{resolve_configured_api_urls, AuthModeConfig, AuthProvider};
use openboxsync_core::badges::{
    bump_file_manager_badge_epoch, heal_file_manager_badges_with_cache_refresh,
    install_file_manager_badges, query_file_manager_badges_status, uninstall_file_manager_badges,
    BadgesInstallOptions,
};
use openboxsync_core::box_api::{
    BandwidthLimiter, BoxApiClient, BoxApiConfig, BoxEvent, DEFAULT_BOX_API_BASE_URL,
    DEFAULT_BOX_UPLOAD_BASE_URL,
};
use openboxsync_core::db::{
    format_utc, ActivityLevel, BackupDeletePolicy, DirtyStagingState, ExclusionRule,
    ExclusionRuleType, ItemType, NewActivityEntry, PendingOperation, RootScanPriority, StateStore,
    SyncMode, SyncRoot, SyncState, OP_PRIORITY_BACKGROUND_MAX, OP_PRIORITY_HEAVY_BACKGROUND,
    OP_PRIORITY_HEAVY_BACKGROUND_LOW, OP_PRIORITY_HEAVY_BACKGROUND_NORMAL, OP_PRIORITY_INTERACTIVE,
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
    build_ignore_rules_snapshot, clear_circuit_breaker_report, collect_active_and_recent_transfers,
    collect_undismissed_move_rejections, dismiss_move_rejection, evaluate_ignore_path_test,
    evaluate_persisted_circuit_breaker, find_move_rejection_by_activity_id,
    is_move_rejection_activity_entry, load_circuit_breaker_report, AdoptionJobState,
    BadgesStatusDto, BoxFolderItemDto, BoxFolderListing, CircuitBreakerValidity, ConflictSummary,
    DaemonPhase, DaemonStatus, HydrationStatusDto, IgnorePathTestResultDto, IgnoreRuleMutation,
    IgnoreRulesSnapshotDto, IgnoreRulesUpdateResultDto, IpcPayload, IpcRequest, IpcResponse,
    NoisyFolderAdvisorDto, PathBadgeEntry, PathBadgeStatus, QueueMetricsDto, RecoveryAction,
    RootStatusSummary, SystemCheckInfo, TransferSettingsDto, UnsyncPathResultDto,
    UnsyncedRemoteFolderEntryDto, UnsyncedRemoteFoldersDto, MAX_BADGE_QUERY_PATHS,
    MAX_IPC_MESSAGE_BYTES,
};
use openboxsync_core::paths::{
    open_url_on_host, spawn_detached_daemon_with_options, write_file_atomic_preserve_dir, AppPaths,
    DaemonLaunchExecutable, DetachedDaemonLaunch,
};
use openboxsync_core::queue::{QueueConfig, TwoLaneExecutor};
use openboxsync_core::reconciler::{
    clear_backup_scan_checkpoint, find_newly_unignored_local_prefixes_with_old_boxignores,
    invalidate_backup_checkpoint_for_prefixes, is_low_freq_scan_due, unlink_local_path,
    DeselectDirtyPolicy, ReconcileError, ReconcilePolicy, RemoteEventsCycleOutcome, SyncEngine,
    SyncProgressCallback, SyncRunReport,
};
use openboxsync_core::service::SystemBackupPublicStatus;
use openboxsync_core::startup::{
    capture_mount_and_device, detect_unmounted_roots, effective_sync_root_path,
    find_enclosing_disk_root, format_waiting_mount_points, is_path_inside,
    is_waiting_for_drive_only, move_sync_root_local_dir, nested_online_only_children,
    normalize_lexical_path, probe_fuse_available, read_root_marker, read_root_marker_for_root,
    refresh_healthy_roots_for_new_machine, relative_subpath_str, relink_or_recreate_root_marker,
    set_autostart_enabled, set_desktop_shortcut_enabled, sweep_orphaned_fuse_mounts,
    sync_root_paths_conflict, unmount_fuse_mountpoint, write_detached_backup_marker,
    write_root_marker, AuthHealth, AutostartAction, MountTable, RecoveryIssue, RootMarker,
    StartupEnvironment, StartupMode, StartupValidator, LEGACY_ROOT_MARKER_FILENAME,
    ROOT_MARKER_FILENAME,
};
use openboxsync_core::transfers::{metadata_mtime_ns, TransferConfig};
use openboxsync_core::updater::{
    check_for_updates, download_verify_and_swap_appimage, is_periodic_update_check_due,
    load_cached_update_status, resolve_installed_appimage_path, rollback_from_prev_appimage,
    set_auto_update_check_enabled, set_skipped_update_version, skipped_update_version,
    sweep_stale_appimage_update_artifacts, SemVer, UpdaterConfig,
    META_PENDING_UPGRADE_COMPLETE_NOTICE, META_UPDATE_LAST_NOTIFIED_VERSION,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::{mpsc, watch, Mutex, Semaphore};
use tokio::task::JoinHandle;

const MAX_CONCURRENT_BADGE_QUERIES: usize = 4;
const BADGE_QUERY_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(2);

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
        }
    }
}

/// Resolves the on-demand `openboxsync-ui` helper binary path:
/// `$APPDIR/usr/bin/openboxsync-ui`, sibling `openboxsync-ui` next to `current_exe`, or `PATH` fallback.
pub fn resolve_ui_binary_path() -> PathBuf {
    if let Some(appdir) = std::env::var_os("APPDIR").filter(|v| !v.is_empty()) {
        let candidate = PathBuf::from(appdir).join("usr/bin/openboxsync-ui");
        if candidate.is_file() {
            return candidate;
        }
    }
    let ui_name = openboxsync_core::platform::ui_binary_name();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for candidate in [ui_name, "openboxsync-ui"] {
                let sibling = dir.join(candidate);
                if sibling.is_file() {
                    return sibling;
                }
            }
        }
    }
    PathBuf::from(ui_name)
}

struct RuntimeState {
    phase: DaemonPhase,
    paused: bool,
    /// Tracks whether the user explicitly paused syncing, so automatic drive reconnect
    /// returns to `Paused` instead of overriding a manual pause.
    user_paused: bool,
    auth_configured: bool,
    auth_health: AuthHealth,
    recovery_issues: Vec<RecoveryIssue>,
    last_sync_at: Option<String>,
    last_error: Option<String>,
}

const ADOPTION_PREVIEW_CACHE_TTL: Duration = Duration::from_secs(1800);
const MAX_IPC_ADOPTION_PREVIEW_ITEMS: usize = 8_000;
const MAX_IPC_ADOPTION_DIFF_ITEMS: usize = 8_000;
const MAX_IPC_ADOPTION_PAYLOAD_BYTES: usize = MAX_IPC_MESSAGE_BYTES - 1024 * 1024;

fn compact_preview_within_ipc_limit(preview: &AdoptionPreview) -> AdoptionPreview {
    let mut cap = MAX_IPC_ADOPTION_DIFF_ITEMS;
    loop {
        let candidate = preview.compact_for_ipc_bounded(MAX_IPC_ADOPTION_PREVIEW_ITEMS, cap);
        let serialized_len = serde_json::to_vec(&candidate).map(|v| v.len()).unwrap_or(0);
        if serialized_len <= MAX_IPC_ADOPTION_PAYLOAD_BYTES || cap <= 128 {
            return candidate;
        }
        cap /= 2;
    }
}

enum AdoptionJobOutcome {
    Running,
    ScanCompleted(Box<AdoptionPreview>),
    ExecuteCompleted(Box<AdoptionReport>, Box<DaemonStatus>),
    Failed { code: String, message: String },
    Cancelled,
}

struct ActiveAdoptionJob {
    job_id: String,
    kind: AdoptionJobKind,
    started_at: Instant,
    cancel: CancelSignal,
    mutations_started: Arc<AtomicBool>,
    progress: Arc<StdMutex<AdoptionJobProgress>>,
    outcome: AdoptionJobOutcome,
    finished_at: Option<Instant>,
}

impl ActiveAdoptionJob {
    fn to_state(&self) -> AdoptionJobState {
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

enum SyncOpError {
    Cancelled,
    User(&'static str, String),
}

enum CoordinatedOutcome {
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
    PreemptedOrCancelled,
    BackgroundTransientError(String),
    /// Transient background failure after verified forward progress (e.g. files uploaded or
    /// checkpoint advanced), which resets the op's consecutive failure counter on requeue.
    BackgroundTransientErrorWithProgress(String),
}

#[derive(Debug, Clone)]
struct PendingSelfUpdateRelaunch {
    appimage_path: PathBuf,
    relaunch_ui: bool,
}

pub struct DaemonController {
    paths: AppPaths,
    env: StartupEnvironment,
    store: Arc<StateStore>,
    auth: Arc<Mutex<Option<Arc<dyn AuthProvider>>>>,
    engine: Arc<Mutex<Option<Arc<SyncEngine>>>>,
    hydration: Arc<Mutex<Option<Arc<HydrationCacheManager>>>>,
    mount_manager: Arc<OnlineOnlyMountManager>,
    auth_override: Option<Arc<dyn AuthProvider>>,
    api_base_url: String,
    upload_base_url: String,
    use_live_mount_table: bool,
    mount_table_override: Arc<StdMutex<Option<MountTable>>>,
    executor: TwoLaneExecutor,
    watcher: Arc<StdMutex<ActiveFolderWatcher>>,
    notifier: Arc<dyn Notifier>,
    tray_handle: Arc<Mutex<Option<TrayHandle>>>,
    state: Arc<Mutex<RuntimeState>>,
    sync_lock: Arc<Mutex<()>>,
    ops: Arc<OperationCoordinator>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_cancel: CancelSignal,
    started_at: Instant,
    reconcile_policy: ReconcilePolicy,
    hydration_config: HydrationConfig,
    updater_config: UpdaterConfig,
    current_version: String,
    appimage_path_override: Option<PathBuf>,
    enable_tray: bool,
    enable_notifications: bool,
    headless_mode: bool,
    system_mode: bool,
    bandwidth_limiter: Arc<BandwidthLimiter>,
    low_freq_scan_interval_ms: AtomicU64,
    spawn_relaunch_after_shutdown: bool,
    relaunch_extra_cli_args: Vec<String>,
    self_update_in_progress: Arc<AtomicBool>,
    last_notified_move_rejection_id: AtomicI64,
    pending_self_update_relaunch: StdMutex<Option<PendingSelfUpdateRelaunch>>,
    last_adoption_preview: Arc<Mutex<Option<(Instant, AdoptionPreview)>>>,
    adoption_job: Arc<Mutex<Option<ActiveAdoptionJob>>>,
    adoption_job_seq: AtomicU64,
    badge_query_sem: Arc<Semaphore>,
}

pub struct DaemonHandle {
    pub controller: Arc<DaemonController>,
    pub socket_path: PathBuf,
    shutdown_tx: watch::Sender<bool>,
    mount_event_tx: mpsc::UnboundedSender<MountTable>,
    mount_monitor: Option<MountTableMonitor>,
    tasks: Vec<JoinHandle<()>>,
}

impl DaemonHandle {
    /// Injects a synthetic mount-table update (primarily for deterministic tests running with
    /// `use_live_mount_table = false`) to exercise automatic drive mount/unmount transitions.
    pub fn notify_mount_table_changed(&self, table: MountTable) {
        {
            let mut guard = self
                .controller
                .mount_table_override
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *guard = Some(table.clone());
        }
        let _ = self.mount_event_tx.send(table);
    }

    pub fn watched_root_ids(&self) -> Vec<i64> {
        self.controller.watched_root_ids()
    }

    pub fn watched_dir_paths(&self, root_id: i64) -> Vec<PathBuf> {
        self.controller.watched_dir_paths(root_id)
    }

    pub async fn mounted_fuse_root_ids(&self) -> Vec<i64> {
        self.controller.mounted_fuse_root_ids().await
    }

    pub async fn status(&self) -> DaemonStatus {
        self.controller.build_status().await
    }

    pub fn shutdown(&self) {
        self.controller.ops.cancel_active_for_shutdown();
        self.controller.executor.resume();
        let _ = self.shutdown_tx.send(true);
    }

    pub fn shutdown_sender(&self) -> watch::Sender<bool> {
        self.shutdown_tx.clone()
    }

    /// Returns `(appimage_path, relaunch_ui)` if an in-place self-upgrade is scheduled to relaunch
    /// upon daemon shutdown.
    pub fn pending_self_update_relaunch(&self) -> Option<(PathBuf, bool)> {
        self.controller
            .pending_self_update_relaunch
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|r| (r.appimage_path.clone(), r.relaunch_ui))
    }

    pub async fn wait(mut self) {
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        while !*shutdown_rx.borrow() {
            if shutdown_rx.changed().await.is_err() {
                break;
            }
        }
        if let Some(mut monitor) = self.mount_monitor.take() {
            monitor.shutdown();
        }
        let mut wait_for_adoption_cancel = false;
        {
            let guard = self.controller.adoption_job.lock().await;
            if let Some(ref job) = *guard {
                if job.kind == AdoptionJobKind::Scan
                    || !job.mutations_started.load(Ordering::SeqCst)
                {
                    job.cancel.cancel();
                }
                wait_for_adoption_cancel = matches!(job.outcome, AdoptionJobOutcome::Running);
            }
        }
        if wait_for_adoption_cancel {
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                let still_running = {
                    let guard = self.controller.adoption_job.lock().await;
                    guard
                        .as_ref()
                        .is_some_and(|job| matches!(job.outcome, AdoptionJobOutcome::Running))
                };
                if !still_running {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
        for task in self.tasks {
            let _ = task.await;
        }
        self.controller.mount_manager.unmount_all().await;
        let tray = {
            let mut guard = self.controller.tray_handle.lock().await;
            guard.take()
        };
        if let Some(handle) = tray {
            handle.shutdown().await;
        }
        if let Err(err) = self
            .controller
            .store
            .mark_daemon_clean_shutdown("graceful_shutdown")
        {
            tracing::warn!(error = %err, "failed to record clean daemon shutdown state");
        }
        openboxsync_core::platform::IpcServerListener::cleanup_endpoint_file(&self.socket_path);

        let pending_relaunch = self
            .controller
            .pending_self_update_relaunch
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if self.controller.spawn_relaunch_after_shutdown {
            if let Some(relaunch) = pending_relaunch {
                let target = DaemonLaunchExecutable {
                    program: relaunch.appimage_path.clone(),
                    is_appimage: true,
                };
                let launch = DetachedDaemonLaunch {
                    state_root: self.controller.paths.root().to_path_buf(),
                    api_base_url: self.controller.api_base_url.clone(),
                    upload_base_url: self.controller.upload_base_url.clone(),
                    no_tray: !self.controller.enable_tray,
                    no_notifications: !self.controller.enable_notifications,
                };
                match spawn_detached_daemon_with_options(
                    &target,
                    &launch,
                    relaunch.relaunch_ui,
                    &self.controller.relaunch_extra_cli_args,
                ) {
                    Ok(new_pid) => {
                        tracing::info!(
                            new_pid,
                            appimage = %relaunch.appimage_path.display(),
                            relaunch_ui = relaunch.relaunch_ui,
                            "relaunched upgraded OpenBoxSync daemon after clean shutdown"
                        );
                    }
                    Err(err) => {
                        let rolled_back =
                            rollback_from_prev_appimage(&relaunch.appimage_path).unwrap_or(false);
                        tracing::error!(
                            error = %err,
                            appimage = %relaunch.appimage_path.display(),
                            rolled_back,
                            "failed to relaunch upgraded OpenBoxSync AppImage after shutdown"
                        );
                    }
                }
            }
        }
    }
}

pub async fn start_daemon(mut config: DaemonConfig) -> Result<DaemonHandle, DaemonError> {
    config.paths.ensure_dirs_for_mode(config.system_mode)?;

    // Bind exclusive `run.sock` FIRST so duplicate invocations never disturb a live daemon's FUSE mounts.
    let socket_path = config.paths.socket_path();
    let listener = bind_ipc_listener(&socket_path).await?;

    let store = Arc::new(StateStore::open_in_app_paths_for_mode(
        &config.paths,
        config.system_mode,
    )?);

    if config.initial_max_upload_kbps.is_some()
        || config.initial_max_download_kbps.is_some()
        || config.initial_low_freq_scan_interval_secs.is_some()
    {
        let mut cur = store.transfer_runtime_settings().unwrap_or_default();
        if let Some(up) = config.initial_max_upload_kbps {
            cur.max_upload_kbps = up;
        }
        if let Some(down) = config.initial_max_download_kbps {
            cur.max_download_kbps = down;
        }
        if let Some(secs) = config.initial_low_freq_scan_interval_secs {
            cur.low_freq_scan_interval_secs = secs;
        }
        let _ = store.set_transfer_runtime_settings(&cur)?;
    }
    let persisted_transfer_settings = store.transfer_runtime_settings().unwrap_or_default();
    let has_persisted_low_freq = store
        .get_meta("low_freq_scan_interval_secs")
        .ok()
        .flatten()
        .is_some();
    if has_persisted_low_freq {
        config.reconcile_policy.low_freq_scan_interval = Duration::from_secs(
            persisted_transfer_settings
                .low_freq_scan_interval_secs
                .max(1),
        );
    }
    let initial_low_freq_ms = config
        .reconcile_policy
        .low_freq_scan_interval
        .as_millis()
        .clamp(1, u64::MAX as u128) as u64;
    let bandwidth_limiter = Arc::new(BandwidthLimiter::new(
        persisted_transfer_settings.max_upload_kbps,
        persisted_transfer_settings.max_download_kbps,
    ));

    // Cleanly recover any orphaned/leftover `fuse.openboxsync` mounts from an earlier crash before
    // `StartupValidator` inspects sync root directories and `.openboxsync-root` markers.
    if let Ok(existing_roots) = store.list_sync_roots() {
        let swept = sweep_orphaned_fuse_mounts(&existing_roots, true);
        if !swept.is_empty() {
            tracing::info!(
                count = swept.len(),
                "recovered leftover fuse.openboxsync mount(s) prior to startup validation"
            );
            if config.use_live_mount_table {
                if let Ok(fresh_mt) = MountTable::from_proc_mountinfo() {
                    config.startup_env.mount_table = fresh_mt;
                }
            }
        }
    }

    let auth: Option<Arc<dyn AuthProvider>> = match config.auth_override.clone() {
        Some(a) => Some(a),
        None => resolve_auth_provider(&config.paths),
    };

    let executor = TwoLaneExecutor::new(QueueConfig::default());
    let shutdown_cancel = CancelSignal::new();
    let (effective_api_url, effective_upload_url) =
        resolve_configured_api_urls(&config.paths, &config.api_base_url, &config.upload_base_url);
    let (mut engine, hydration) = match auth.as_ref() {
        Some(provider) => {
            let api_cfg = BoxApiConfig {
                api_base_url: effective_api_url,
                upload_base_url: effective_upload_url,
                ..BoxApiConfig::default()
            };
            let client = BoxApiClient::new(Arc::clone(provider), api_cfg)?
                .with_bandwidth_limiter(Arc::clone(&bandwidth_limiter))
                .with_shutdown_cancel(shutdown_cancel.clone());
            let hyd = HydrationCacheManager::open(
                config.paths.clone(),
                Arc::clone(&store),
                Arc::new(client.clone()),
                config.hydration_config.clone(),
            )?;
            let mut eng = SyncEngine::new(
                client,
                Arc::clone(&store),
                executor.clone(),
                TransferConfig::default(),
                config.reconcile_policy.clone(),
            );
            if !config.use_live_mount_table {
                eng = eng.with_mount_table(config.startup_env.mount_table.clone());
            }
            (Some(Arc::new(eng)), Some(hyd))
        }
        None => (None, None),
    };

    let aborter_ref: Option<&dyn openboxsync_core::startup::UploadSessionAborter> = engine
        .as_ref()
        .map(|e| &e.client as &dyn openboxsync_core::startup::UploadSessionAborter);
    let auth_ref = auth.as_deref();

    let report =
        StartupValidator::validate(&store, &config.startup_env, auth_ref, aborter_ref).await?;
    if report.previous_run_unclean {
        tracing::warn!(
            deep_integrity_check = report.deep_integrity_check_ran,
            db_integrity_ok = report.db_integrity_ok,
            "previous OpenBoxSync daemon stopped unexpectedly; completed startup integrity reassessment"
        );
    }
    if let Err(err) = store.mark_daemon_started(std::process::id()) {
        tracing::warn!(error = %err, "failed to record daemon running state in SQLite");
    }

    let persisted_notification_mode = store.notification_mode().unwrap_or_default();
    let using_custom_notifier = config.notifier_override.is_some();
    let notifier: Arc<dyn Notifier> = match config.notifier_override.clone() {
        Some(n) => n,
        None if config.enable_notifications => {
            Arc::new(DesktopNotifier::with_mode(persisted_notification_mode))
        }
        None => Arc::new(NoopNotifier),
    };
    if !using_custom_notifier && config.mount_config.hydration_notify_min_elapsed.is_zero() {
        config.mount_config.hydration_notify_min_elapsed = DEFAULT_DESKTOP_HYDRATION_NOTIFY_DELAY;
    }
    if config.enable_tray || config.enable_notifications {
        let _ = heal_file_manager_badges_with_cache_refresh(
            Some(&store),
            &config.paths,
            &config.startup_env.real_user_home,
            store.file_manager_badges_enabled().unwrap_or(false),
            config.startup_env.current_exec.as_deref(),
            true,
        );
    }

    let (trigger_tx, mut trigger_rx) = mpsc::unbounded_channel::<WatchTrigger>();
    let watcher = ActiveFolderWatcher::start(config.settle_debounce, trigger_tx)?;

    let (mut initial_phase, mut initial_paused, recovery_issues) = match report.mode {
        StartupMode::NeedsFirstRunSetup => (DaemonPhase::NeedsFirstRunSetup, false, Vec::new()),
        StartupMode::PausedNeedsRecovery(issues) => {
            executor.pause();
            let phase = if is_waiting_for_drive_only(&issues) {
                DaemonPhase::WaitingForDrive
            } else {
                DaemonPhase::PausedNeedsRecovery
            };
            (phase, true, issues)
        }
        StartupMode::Ready => match &report.auth_health {
            AuthHealth::NeedsReauth(_) => (DaemonPhase::AuthRequired, false, Vec::new()),
            _ => (DaemonPhase::Idle, false, Vec::new()),
        },
    };
    let mut initial_last_error: Option<String> = None;
    if initial_phase == DaemonPhase::Idle {
        match evaluate_persisted_circuit_breaker(
            &store,
            config.reconcile_policy.max_local_deletes_per_batch,
        ) {
            CircuitBreakerValidity::StillActive {
                report: cb,
                effective_limit,
                ..
            } => {
                executor.pause();
                initial_phase = DaemonPhase::Error;
                initial_paused = true;
                initial_last_error = Some(format!(
                    "Mass deletion circuit breaker tripped ({} deletes > limit {})",
                    cb.detected_file_deletes, effective_limit
                ));
            }
            CircuitBreakerValidity::Stale { report: cb, reason } => {
                let _ = clear_circuit_breaker_report(&store);
                tracing::info!(
                    root_id = cb.sync_root_id,
                    root = %cb.root_name,
                    reason = %reason,
                    "cleared outdated persisted mass-deletion safety pause on startup"
                );
                let _ = store.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Info,
                    category: "circuit_breaker_auto_cleared".to_string(),
                    sync_root_id: Some(cb.sync_root_id),
                    box_id: None,
                    rel_path: None,
                    message: format!("Cleared outdated safety pause on startup: {reason}"),
                    details_json: None,
                });
            }
            CircuitBreakerValidity::None => {}
        }
    }

    let mount_manager = Arc::new(OnlineOnlyMountManager::new(
        config.paths.clone(),
        Arc::clone(&store),
        Arc::clone(&notifier),
        config.mount_config.clone(),
    ));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let watcher_arc = Arc::new(StdMutex::new(watcher));
    if let Some(ref mut eng_arc) = engine {
        let watcher_for_hook = Arc::clone(&watcher_arc);
        let write_hook: openboxsync_core::reconciler::LocalWriteHook =
            Arc::new(move |root_id: i64, rel_path: Option<&str>, ttl: Duration| {
                let guard = watcher_for_hook.lock().unwrap_or_else(|e| e.into_inner());
                match rel_path {
                    Some(rel) => guard.suppress_rel_path(root_id, rel, ttl),
                    None => guard.suppress_root(root_id, ttl),
                }
            });
        if let Some(eng_mut) = Arc::get_mut(eng_arc) {
            eng_mut.set_local_write_hook(Some(write_hook));
        }
    }

    let initial_activity_watermark = store
        .recent_activity(1)
        .ok()
        .and_then(|v| v.first().map(|e| e.id))
        .unwrap_or(0);
    let effective_current_version = config
        .current_version_override
        .clone()
        .unwrap_or_else(|| openboxsync_core::APP_VERSION.to_string());

    let ops = Arc::new(OperationCoordinator::new(Arc::clone(&store)));
    let controller = Arc::new(DaemonController {
        paths: config.paths.clone(),
        env: config.startup_env.clone(),
        store,
        auth: Arc::new(Mutex::new(auth.clone())),
        engine: Arc::new(Mutex::new(engine)),
        hydration: Arc::new(Mutex::new(hydration)),
        mount_manager: Arc::clone(&mount_manager),
        auth_override: config.auth_override.clone(),
        api_base_url: config.api_base_url.clone(),
        upload_base_url: config.upload_base_url.clone(),
        use_live_mount_table: config.use_live_mount_table,
        mount_table_override: Arc::new(StdMutex::new(None)),
        executor,
        watcher: watcher_arc,
        notifier: Arc::clone(&notifier),
        tray_handle: Arc::new(Mutex::new(None)),
        state: Arc::new(Mutex::new(RuntimeState {
            phase: initial_phase,
            paused: initial_paused,
            user_paused: false,
            auth_configured: auth.is_some(),
            auth_health: report.auth_health.clone(),
            recovery_issues: recovery_issues.clone(),
            last_sync_at: None,
            last_error: initial_last_error,
        })),
        sync_lock: Arc::new(Mutex::new(())),
        ops,
        shutdown_tx: shutdown_tx.clone(),
        shutdown_cancel: shutdown_cancel.clone(),
        started_at: Instant::now(),
        reconcile_policy: config.reconcile_policy.clone(),
        hydration_config: config.hydration_config.clone(),
        updater_config: config.updater_config.clone(),
        current_version: effective_current_version,
        appimage_path_override: config.appimage_path_override.clone(),
        enable_tray: config.enable_tray,
        enable_notifications: config.enable_notifications,
        headless_mode: config.headless_mode
            || (!config.enable_tray && !config.enable_notifications),
        system_mode: config.system_mode,
        bandwidth_limiter: Arc::clone(&bandwidth_limiter),
        low_freq_scan_interval_ms: AtomicU64::new(initial_low_freq_ms),
        spawn_relaunch_after_shutdown: config.spawn_relaunch_after_shutdown,
        relaunch_extra_cli_args: config.relaunch_extra_cli_args.clone(),
        self_update_in_progress: Arc::new(AtomicBool::new(false)),
        last_notified_move_rejection_id: AtomicI64::new(initial_activity_watermark),
        pending_self_update_relaunch: StdMutex::new(None),
        last_adoption_preview: Arc::new(Mutex::new(None)),
        adoption_job: Arc::new(Mutex::new(None)),
        adoption_job_seq: AtomicU64::new(0),
        badge_query_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_BADGE_QUERIES)),
    });

    let mut tasks = Vec::new();

    // 1. Unix Socket IPC Server — start accepting IPC immediately so `--ui`, CLI, and file-manager
    //    badge plugins never wait behind multi-thousand-folder `inotify` setup or parallel FUSE mounts.
    let ctrl_for_ipc = Arc::clone(&controller);
    tasks.push(spawn_ipc_server(
        listener,
        socket_path.clone(),
        shutdown_rx.clone(),
        move |req| {
            let ctrl = Arc::clone(&ctrl_for_ipc);
            async move { ctrl.handle_ipc_request(req).await }
        },
    ));

    if let Some(mut ext_rx) = config.external_shutdown_rx.take() {
        if *ext_rx.borrow() {
            controller.ops.cancel_active_for_shutdown();
            controller.executor.resume();
            let _ = shutdown_tx.send(true);
        } else {
            let tx_ext = shutdown_tx.clone();
            let ops_ext = Arc::clone(&controller.ops);
            let exec_ext = controller.executor.clone();
            let mut int_rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                tokio::select! {
                    _ = ext_rx.wait_for(|v| *v) => {
                        ops_ext.cancel_active_for_shutdown();
                        exec_ext.resume();
                        let _ = tx_ext.send(true);
                    }
                    _ = int_rx.wait_for(|v| *v) => {}
                }
            }));
        }
    }

    if !*shutdown_rx.borrow()
        && !matches!(
            initial_phase,
            DaemonPhase::WaitingForDrive
                | DaemonPhase::PausedNeedsRecovery
                | DaemonPhase::NeedsFirstRunSetup
        )
    {
        tokio::join!(controller.sync_watcher_from_store_async(), async {
            if let Err(err) = controller.sync_online_only_mounts().await {
                tracing::error!(
                    error = %err,
                    "failed to mount OnlineOnly FUSE root(s) at startup"
                );
            }
        });
    } else {
        controller.mount_manager.mark_initial_mounts_ready();
    }

    if initial_phase == DaemonPhase::WaitingForDrive {
        let mounts = format_waiting_mount_points(&recovery_issues);
        let mount_list = if mounts.is_empty() {
            "sync drive".to_string()
        } else {
            mounts.join(", ")
        };
        tracing::info!(
            mounts = ?mounts,
            "sync root drive(s) not mounted yet; waiting automatically for mount"
        );
        notifier
            .notify(
                "OpenBoxSync — Waiting for Drive",
                &format!(
                    "Waiting for {mount_list} to be mounted. Syncing will resume automatically once connected."
                ),
                NotificationUrgency::Low,
            )
            .await;
    } else if initial_phase == DaemonPhase::PausedNeedsRecovery {
        notifier
            .notify(
                "OpenBoxSync Paused — Recovery Needed",
                &format!(
                    "{} startup safety check(s) failed. Syncing is paused to protect Box data.",
                    recovery_issues.len()
                ),
                NotificationUrgency::Critical,
            )
            .await;
        if config.spawn_ui_on_startup {
            controller.spawn_ui_helper("--recovery");
        }
    } else if initial_phase == DaemonPhase::AuthRequired {
        notifier
            .notify(
                "OpenBoxSync Authentication Required",
                "Box credentials need re-authentication before syncing can continue.",
                NotificationUrgency::Critical,
            )
            .await;
    } else if initial_phase == DaemonPhase::NeedsFirstRunSetup && config.spawn_ui_on_startup {
        controller.spawn_ui_helper("--setup");
    } else if config.force_spawn_ui_on_startup {
        controller.spawn_ui_helper("");
    }

    // Sweep any leftover `.prev` rollback backup or dead `.new.<pid>` staging artifacts now that
    // the upgraded daemon has passed startup validation, and emit any pending upgrade-complete notice.
    if let Some(appimage_file) =
        resolve_installed_appimage_path(controller.appimage_path_override.as_deref())
    {
        sweep_stale_appimage_update_artifacts(&appimage_file);
    }
    if let Ok(Some(pending_notice)) = controller
        .store
        .get_meta(META_PENDING_UPGRADE_COMPLETE_NOTICE)
    {
        let target_ver = pending_notice
            .split_once("->")
            .map(|(_, rhs)| rhs.trim())
            .unwrap_or(pending_notice.trim());
        let matches_current = match (
            SemVer::parse(&controller.current_version),
            SemVer::parse(target_ver),
        ) {
            (Ok(cur), Ok(tgt)) => cur >= tgt,
            _ => controller.current_version == target_ver,
        };
        let _ = controller
            .store
            .delete_meta(META_PENDING_UPGRADE_COMPLETE_NOTICE);
        if matches_current {
            notifier
                .notify(
                    &format!("OpenBoxSync Upgraded to v{}", controller.current_version),
                    "All settings and sync folders preserved.",
                    NotificationUrgency::Normal,
                )
                .await;
        }
    }

    // 2. StatusNotifierItem system tray (never pass SQLite `store` into live D-Bus `AboutToShow`)
    let (tray_cmd_tx, mut tray_cmd_rx) = mpsc::unbounded_channel::<TrayCommand>();
    if config.enable_tray {
        let initial_snap = controller.build_tray_snapshot().await;
        if let Some(handle) = spawn_tray(initial_snap, tray_cmd_tx, None).await {
            let mut guard = controller.tray_handle.lock().await;
            *guard = Some(handle);
        }
    }

    let ctrl_for_tray = Arc::clone(&controller);
    let mut tray_shutdown = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
        let mut progress_tick = tokio::time::interval(Duration::from_secs(3));
        progress_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        progress_tick.tick().await; // consume immediate first tick
        loop {
            tokio::select! {
                _ = tray_shutdown.changed() => {
                    if *tray_shutdown.borrow() {
                        break;
                    }
                }
                _ = progress_tick.tick() => {
                    let metrics = ctrl_for_tray.executor.metrics();
                    if metrics.fast_in_flight > 0 || metrics.heavy_in_flight > 0 {
                        ctrl_for_tray.refresh_tray().await;
                    }
                }
                maybe_cmd = tray_cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else {
                        break;
                    };
                    ctrl_for_tray.handle_tray_command(cmd).await;
                }
            }
        }
    }));

    // 3. Debounced inotify watcher consumer (persists & coalesces durable LocalWatchSync ops)
    let ctrl_for_watch = Arc::clone(&controller);
    let mut watch_shutdown = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = watch_shutdown.changed() => {
                    if *watch_shutdown.borrow() {
                        break;
                    }
                }
                maybe_trig = trigger_rx.recv() => {
                    let Some(trigger) = maybe_trig else {
                        break;
                    };
                    ctrl_for_watch.enqueue_watch_trigger(trigger).await;
                }
            }
        }
    }));

    // 4. LowFreqClone periodic scan scheduler (24h default, no inotify watches)
    let ctrl_for_lowfreq = Arc::clone(&controller);
    let mut lowfreq_shutdown = shutdown_rx.clone();
    let lowfreq_tick = config
        .low_freq_check_interval
        .max(Duration::from_millis(200));
    tasks.push(tokio::spawn(async move {
        let mut interval = tokio::time::interval(lowfreq_tick);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Skip immediate startup tick; wait until first interval or let startup/events drive.
        interval.tick().await;
        loop {
            tokio::select! {
                _ = lowfreq_shutdown.changed() => {
                    if *lowfreq_shutdown.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    ctrl_for_lowfreq.run_due_low_freq_scans().await;
                }
            }
        }
    }));

    // 5. Box Event Stream long-poll loop (live remote updates across ActiveTwoWay, LowFreqClone & OnlineOnly)
    let ctrl_for_events = Arc::clone(&controller);
    let mut events_shutdown = shutdown_rx.clone();
    let poll_fallback = config
        .event_poll_fallback_interval
        .max(Duration::from_secs(1));
    tasks.push(tokio::spawn(async move {
        ctrl_for_events
            .run_remote_event_loop(&mut events_shutdown, poll_fallback)
            .await;
    }));

    // 6. Hydration cache idle eviction sweeper (returns clean unpinned blocks to 0 bytes) &
    //    background retry of deferred dirty OnlineOnly uploads + clean FUSE unmount on shutdown.
    let ctrl_for_hydration = Arc::clone(&controller);
    let mut hyd_shutdown = shutdown_rx.clone();
    let hyd_tick = config
        .hydration_sweep_interval
        .max(Duration::from_millis(25));
    tasks.push(tokio::spawn(async move {
        let mut interval = tokio::time::interval(hyd_tick);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await;
        loop {
            tokio::select! {
                _ = hyd_shutdown.changed() => {
                    if *hyd_shutdown.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    ctrl_for_hydration.run_hydration_maintenance_tick().await;
                }
            }
        }
    }));

    // 7. Periodic sanitized `public-status.json` refresh for headless `--system` backup services
    //    so multi-hour initial scans/uploads keep live counters current without requiring sudo.
    if config.system_mode {
        let ctrl_for_pub = Arc::clone(&controller);
        let mut pub_shutdown = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(30));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = pub_shutdown.changed() => {
                        if *pub_shutdown.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        let _ = ctrl_for_pub.build_status().await;
                    }
                }
            }
        }));
    }

    // 7. Zero-CPU kernel mount-table monitor (`/proc/self/mountinfo` POLLPRI) for automatic
    //    drive-mount resume (`WaitingForDrive -> Idle`) and graceful runtime unmount protection.
    let (mount_event_tx, mount_event_rx) = mpsc::unbounded_channel::<MountTable>();
    let mount_monitor = if config.use_live_mount_table {
        match MountTableMonitor::start(mount_event_tx.clone()) {
            Ok(monitor) => {
                tracing::info!("started /proc/self/mountinfo POLLPRI mount monitor");
                Some(monitor)
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "failed to start /proc/self/mountinfo POLLPRI monitor; manual Re-check Drives remains available"
                );
                None
            }
        }
    } else {
        None
    };
    let ctrl_for_mounts = Arc::clone(&controller);
    let mut mounts_shutdown = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
        ctrl_for_mounts
            .run_mount_monitor_loop(mount_event_rx, &mut mounts_shutdown)
            .await;
    }));

    // 8. Durable Operation Coordinator (recovers interrupted SQLite ops + dirty OnlineOnly uploads,
    //    re-ranks any queued LowFreqClone/BackupUploadOnly scans so small/High roots overtake huge
    //    multi-terabyte volumes across restarts, and coordinates Priority 1 interactive ops vs
    //    Priority 2/3+ sync with cooperative preemption).
    controller.ops.recover_on_startup();
    controller
        .reprioritize_queued_low_freq_scans_on_startup()
        .await;
    let ops_for_shutdown = Arc::clone(&controller.ops);
    let exec_for_shutdown = controller.executor.clone();
    let api_cancel_for_shutdown = controller.shutdown_cancel.clone();
    let mut cancel_on_shutdown = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
        let _ = cancel_on_shutdown.wait_for(|v| *v).await;
        api_cancel_for_shutdown.cancel();
        ops_for_shutdown.cancel_active_for_shutdown();
        exec_for_shutdown.resume();
    }));
    let ctrl_for_ops = Arc::clone(&controller);
    let ops_shutdown = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
        ctrl_for_ops
            .run_operation_coordinator_loop(ops_shutdown)
            .await;
    }));

    // 9. Low-frequency background GitHub Release checker (48h default, never blocks startup,
    //    never downloads or replaces binaries without explicit user approval).
    if config.enable_background_update_checks {
        let ctrl_for_updates = Arc::clone(&controller);
        let mut updates_shutdown = shutdown_rx.clone();
        let initial_delay = config.initial_update_check_delay;
        let wake_tick = config
            .updater_config
            .check_interval
            .min(Duration::from_secs(1800))
            .max(Duration::from_millis(200));
        tasks.push(tokio::spawn(async move {
            tokio::select! {
                _ = updates_shutdown.changed() => {
                    if *updates_shutdown.borrow() {
                        return;
                    }
                }
                _ = tokio::time::sleep(initial_delay) => {}
            }
            tokio::select! {
                _ = updates_shutdown.wait_for(|v| *v) => return,
                _ = ctrl_for_updates.run_periodic_update_check_if_due() => {}
            }

            let mut interval = tokio::time::interval(wake_tick);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = updates_shutdown.changed() => {
                        if *updates_shutdown.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        tokio::select! {
                            _ = updates_shutdown.wait_for(|v| *v) => break,
                            _ = ctrl_for_updates.run_periodic_update_check_if_due() => {}
                        }
                    }
                }
            }
        }));
    }

    if controller.system_mode {
        let _ = controller.build_status().await;
    }

    tracing::info!(
        pid = std::process::id(),
        version = openboxsync_core::APP_VERSION,
        socket = %socket_path.display(),
        phase = ?initial_phase,
        "OpenBoxSync headless daemon started"
    );

    Ok(DaemonHandle {
        controller,
        socket_path,
        shutdown_tx,
        mount_event_tx,
        mount_monitor,
        tasks,
    })
}

impl DaemonController {
    async fn current_engine(&self) -> Option<Arc<SyncEngine>> {
        self.engine.lock().await.clone()
    }

    async fn current_hydration(&self) -> Option<Arc<HydrationCacheManager>> {
        self.hydration.lock().await.clone()
    }

    pub async fn hydration_manager(&self) -> Option<Arc<HydrationCacheManager>> {
        self.current_hydration().await
    }

    pub async fn mounted_fuse_root_ids(&self) -> Vec<i64> {
        self.mount_manager.mounted_root_ids().await
    }

    pub async fn cancel_hydration(&self, root_id: i64, box_file_id: &str) -> bool {
        self.mount_manager
            .cancel_hydration(root_id, box_file_id)
            .await
    }

    async fn sync_online_only_mounts(&self) -> Result<(), FuseMountError> {
        let allow_mounts = {
            let st = self.state.lock().await;
            st.recovery_issues.is_empty() && st.phase != DaemonPhase::NeedsFirstRunSetup
        };
        let roots = self.store.list_sync_roots()?;
        if allow_mounts
            && roots
                .iter()
                .any(|r| r.enabled && r.sync_mode == SyncMode::OnlineOnly)
            && !probe_fuse_available()
        {
            tracing::warn!(
                "skipping OnlineOnly FUSE mount(s): /dev/fuse + fusermount3 are unavailable on this host; disk-synced roots continue normally"
            );
            self.mount_manager.mark_initial_mounts_ready();
            return Ok(());
        }
        let deps = match (self.current_engine().await, self.current_hydration().await) {
            (Some(eng), Some(hyd)) => Some((Arc::new(eng.client.clone()), hyd)),
            _ => None,
        };
        self.mount_manager
            .sync_mounts(&roots, allow_mounts, deps)
            .await
    }

    fn current_transfer_settings_dto(&self) -> TransferSettingsDto {
        let low_freq_secs = (self.low_freq_scan_interval_ms.load(Ordering::Acquire) / 1000).max(1);
        TransferSettingsDto {
            max_upload_kbps: self.bandwidth_limiter.max_upload_bytes_per_sec() / 1024,
            max_download_kbps: self.bandwidth_limiter.max_download_bytes_per_sec() / 1024,
            low_freq_scan_interval_secs: low_freq_secs,
        }
    }

    fn update_transfer_settings(
        &self,
        max_upload_kbps: Option<u64>,
        max_download_kbps: Option<u64>,
        low_freq_scan_interval_secs: Option<u64>,
    ) -> Result<TransferSettingsDto, (&'static str, String)> {
        let mut cur = self
            .store
            .transfer_runtime_settings()
            .map_err(|e| ("db_error", e.to_string()))?;
        if let Some(up) = max_upload_kbps {
            cur.max_upload_kbps = up;
        }
        if let Some(down) = max_download_kbps {
            cur.max_download_kbps = down;
        }
        if let Some(secs) = low_freq_scan_interval_secs {
            cur.low_freq_scan_interval_secs = secs;
        }
        let updated = self
            .store
            .set_transfer_runtime_settings(&cur)
            .map_err(|e| ("db_error", e.to_string()))?;
        self.bandwidth_limiter
            .set_limits_kbps(updated.max_upload_kbps, updated.max_download_kbps);
        if low_freq_scan_interval_secs.is_some() {
            self.low_freq_scan_interval_ms.store(
                updated
                    .low_freq_scan_interval_secs
                    .max(1)
                    .saturating_mul(1000),
                Ordering::Release,
            );
        }
        Ok(self.current_transfer_settings_dto())
    }

    async fn run_hydration_maintenance_tick(&self) {
        // Sweep any stale cached adoption preview or completed adoption job so multi-MB dry-run
        // tables never pin daemon RAM indefinitely.
        {
            let mut guard = self.last_adoption_preview.lock().await;
            if guard
                .as_ref()
                .is_some_and(|(ts, _)| ts.elapsed() > ADOPTION_PREVIEW_CACHE_TTL)
            {
                *guard = None;
            }
        }
        {
            let mut guard = self.adoption_job.lock().await;
            if guard.as_ref().is_some_and(|job| {
                job.finished_at
                    .is_some_and(|ts| ts.elapsed() > ADOPTION_PREVIEW_CACHE_TTL)
            }) {
                *guard = None;
            }
        }
        let Some(hyd) = self.current_hydration().await else {
            return;
        };
        if hyd.has_cached_clean_blocks() {
            if let Err(err) = hyd.evict_expired_clean_blocks().await {
                tracing::warn!(error = %err, "hydration idle sweeper tick failed");
            }
        }
        if self.store.may_have_dirty_staging() && self.ensure_sync_allowed().await.is_ok() {
            if let Ok(dirty_rows) = self.store.list_all_dirty_staging_files() {
                let has_ready_dirty = dirty_rows.iter().any(|r| {
                    r.dirty_state == DirtyStagingState::PendingUpload
                        && hyd.writer_count_for_path(r.sync_root_id, &r.rel_path) == 0
                });
                if has_ready_dirty {
                    let _ = self.ops.enqueue_flush_online_dirty();
                }
            }
        }
    }

    async fn ensure_unmounted_root(
        &self,
        root_id: i64,
        mountpoint: &Path,
    ) -> Result<(), (&'static str, String)> {
        if let Err(err) = self.mount_manager.unmount_root(root_id).await {
            tracing::warn!(
                root_id,
                mountpoint = %mountpoint.display(),
                error = %err,
                "mount_manager.unmount_root returned error; verifying mount table"
            );
        }
        if let Ok(mt) = MountTable::from_proc_mountinfo() {
            if mt.has_openboxsync_fuse_mount_at(mountpoint) {
                if let Err(err) = unmount_fuse_mountpoint(mountpoint) {
                    return Err((
                        "unmount_failed",
                        format!(
                            "Failed to detach FUSE mount at '{}': {err}",
                            mountpoint.display()
                        ),
                    ));
                }
                if MountTable::from_proc_mountinfo()
                    .is_ok_and(|mt2| mt2.has_openboxsync_fuse_mount_at(mountpoint))
                {
                    return Err((
                        "unmount_failed",
                        format!(
                            "FUSE mount at '{}' is still active after unmount; close open files and retry",
                            mountpoint.display()
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    async fn current_auth(&self) -> Option<Arc<dyn AuthProvider>> {
        self.auth.lock().await.clone()
    }

    fn current_mount_table(&self) -> MountTable {
        if self.use_live_mount_table {
            MountTable::from_proc_mountinfo().unwrap_or_else(|_| self.env.mount_table.clone())
        } else if let Some(overridden) = self
            .mount_table_override
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            overridden
        } else {
            self.env.mount_table.clone()
        }
    }

    async fn sync_watcher_from_store_async(&self) {
        let excluded_recovery_roots = {
            let st = self.state.lock().await;
            openboxsync_core::startup::recovery_issue_root_ids(&st.recovery_issues)
        };
        let store = Arc::clone(&self.store);
        let watcher = Arc::clone(&self.watcher);
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(mut roots) = store.list_sync_roots() {
                if !excluded_recovery_roots.is_empty() {
                    for root in &mut roots {
                        if excluded_recovery_roots.contains(&root.id) {
                            root.enabled = false;
                        }
                    }
                }
                let global_ignore = store.load_global_ignore_config().unwrap_or_default();
                let exclusions_by_root = load_exclusions_by_root(&store, &roots);
                let mut guard = watcher.lock().unwrap_or_else(|e| e.into_inner());
                if let Err(err) = guard.sync_roots_with_global_and_exclusions(
                    &roots,
                    &global_ignore,
                    &exclusions_by_root,
                ) {
                    tracing::warn!(error = %err, "failed to update inotify folder watches");
                }
            }
        })
        .await;
    }

    async fn sync_watcher_root_unwatch_async(&self, root_id: i64) {
        let store = Arc::clone(&self.store);
        let watcher = Arc::clone(&self.watcher);
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(roots) = store.list_sync_roots() {
                let global_ignore = store.load_global_ignore_config().unwrap_or_default();
                let exclusions = store.list_exclusion_rules(root_id).unwrap_or_default();
                let mut guard = watcher.lock().unwrap_or_else(|e| e.into_inner());
                let _ = guard.update_root_exclusions_and_unwatch_with_global(
                    root_id,
                    &roots,
                    &global_ignore,
                    &exclusions,
                );
            }
        })
        .await;
    }

    async fn sync_watcher_root_watch_subtree_async(&self, root_id: i64, subtree_rel: &str) {
        let store = Arc::clone(&self.store);
        let watcher = Arc::clone(&self.watcher);
        let subtree_owned = subtree_rel.to_string();
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(roots) = store.list_sync_roots() {
                let global_ignore = store.load_global_ignore_config().unwrap_or_default();
                let exclusions = store.list_exclusion_rules(root_id).unwrap_or_default();
                let mut guard = watcher.lock().unwrap_or_else(|e| e.into_inner());
                let _ = guard.update_root_exclusions_and_watch_subtree_with_global(
                    root_id,
                    &roots,
                    &global_ignore,
                    &exclusions,
                    &subtree_owned,
                );
            }
        })
        .await;
    }

    async fn run_mount_monitor_loop(
        &self,
        mut mount_rx: mpsc::UnboundedReceiver<MountTable>,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) {
        const LIVE_MOUNT_SETTLE_DELAY: Duration = Duration::from_millis(350);

        loop {
            let first = tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                maybe_mt = mount_rx.recv() => match maybe_mt {
                    Some(mt) => mt,
                    None => break,
                }
            };

            let mut latest = first;
            if self.use_live_mount_table {
                // Coalesce burst mount events (e.g., VeraCrypt aux FUSE + block mount) before
                // validating roots so we check the settled mount table once.
                let settle = tokio::time::sleep(LIVE_MOUNT_SETTLE_DELAY);
                tokio::pin!(settle);
                loop {
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                return;
                            }
                        }
                        _ = &mut settle => break,
                        maybe_next = mount_rx.recv() => match maybe_next {
                            Some(mt) => latest = mt,
                            None => return,
                        }
                    }
                }
            } else {
                while let Ok(next) = mount_rx.try_recv() {
                    latest = next;
                }
            }

            if *shutdown_rx.borrow() {
                break;
            }
            self.handle_mount_table_changed(latest, shutdown_rx).await;
        }
    }

    async fn handle_mount_table_changed(
        &self,
        observed_mt: MountTable,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) {
        let initial_mt = if self.use_live_mount_table {
            self.current_mount_table()
        } else {
            observed_mt.clone()
        };

        let (initial_phase, initial_recoverable_on_mount) = {
            let st = self.state.lock().await;
            (
                st.phase,
                openboxsync_core::startup::is_recoverable_on_mount_change(&st.recovery_issues),
            )
        };

        // Fast non-preempting filter: `/proc/self/mountinfo` fires POLLPRI whenever ANY mount on
        // the system changes — including our own `fuse.openboxsync` mounts/unmounts, AppImages,
        // Flatpaks, or unrelated USB drives. Only preempt active sync and acquire `sync_lock`
        // when we are actually `WaitingForDrive` (or transiently in `PausedNeedsRecovery` after a
        // slow encrypted volume mount) OR a real sync root's underlying drive vanished!
        match initial_phase {
            DaemonPhase::WaitingForDrive => {}
            DaemonPhase::PausedNeedsRecovery if initial_recoverable_on_mount => {}
            DaemonPhase::Idle
            | DaemonPhase::Syncing
            | DaemonPhase::Paused
            | DaemonPhase::AuthRequired => {
                let unmounted_probe = match detect_unmounted_roots(&self.store, &initial_mt) {
                    Ok(u) => u,
                    Err(err) => {
                        tracing::warn!(error = %err, "failed to inspect mount table for unmounted roots");
                        return;
                    }
                };
                if unmounted_probe.is_empty() {
                    return;
                }
            }
            _ => return,
        }

        self.ops.preempt_if_lower_priority_active(
            OP_PRIORITY_INTERACTIVE,
            PreemptReason::HigherPriority,
        );
        let _sync_guard = tokio::select! {
            _ = shutdown_rx.wait_for(|v| *v) => return,
            guard = self.sync_lock.lock() => guard,
        };
        let current_mt = if self.use_live_mount_table {
            self.current_mount_table()
        } else {
            observed_mt
        };

        let (phase, user_paused, recoverable_on_mount) = {
            let st = self.state.lock().await;
            (
                st.phase,
                st.user_paused,
                openboxsync_core::startup::is_recoverable_on_mount_change(&st.recovery_issues),
            )
        };

        match phase {
            DaemonPhase::WaitingForDrive => {
                let mut fresh_env = self.env.clone();
                fresh_env.mount_table = current_mt;
                fresh_env.now = Utc::now();
                fresh_env.now_system = std::time::SystemTime::now();

                let mut val = match StartupValidator::validate_roots_and_machine(
                    &self.store,
                    &fresh_env,
                ) {
                    Ok(v) => v,
                    Err(err) => {
                        tracing::warn!(error = %err, "mount re-validation failed while waiting for drive");
                        return;
                    }
                };

                // Guard against a brief FUSE/VeraCrypt race where `/proc/self/mountinfo` lists the
                // new mount a fraction of a second before the directory tree becomes readable.
                if !val.issues.is_empty()
                    && !is_waiting_for_drive_only(&val.issues)
                    && self.use_live_mount_table
                {
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                return;
                            }
                        }
                        _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                    }
                    fresh_env.mount_table = self.current_mount_table();
                    if let Ok(recheck) =
                        StartupValidator::validate_roots_and_machine(&self.store, &fresh_env)
                    {
                        val = recheck;
                    }
                }

                if val.issues.is_empty() {
                    let active_cb = match self.evaluate_circuit_breaker_async().await {
                        CircuitBreakerValidity::StillActive {
                            report: cb,
                            effective_limit,
                            ..
                        } => Some((cb, effective_limit)),
                        CircuitBreakerValidity::Stale { report: cb, reason } => {
                            let _ = clear_circuit_breaker_report(&self.store);
                            tracing::info!(
                                root_id = cb.sync_root_id,
                                root = %cb.root_name,
                                reason = %reason,
                                "cleared outdated mass-deletion safety pause after drive reconnect"
                            );
                            let _ = self.store.log_activity(&NewActivityEntry {
                                level: ActivityLevel::Info,
                                category: "circuit_breaker_auto_cleared".to_string(),
                                sync_root_id: Some(cb.sync_root_id),
                                box_id: None,
                                rel_path: None,
                                message: format!("Cleared outdated safety pause: {reason}"),
                                details_json: None,
                            });
                            None
                        }
                        CircuitBreakerValidity::None => None,
                    };
                    let next_phase = {
                        let mut st = self.state.lock().await;
                        st.recovery_issues.clear();
                        if let Some((ref cb, eff_limit)) = active_cb {
                            st.paused = true;
                            st.phase = DaemonPhase::Error;
                            st.last_error = Some(format!(
                                "Mass deletion circuit breaker tripped ({} deletes > limit {})",
                                cb.detected_file_deletes, eff_limit
                            ));
                        } else {
                            st.last_error = None;
                            st.paused = user_paused;
                            st.phase = if user_paused {
                                DaemonPhase::Paused
                            } else {
                                compute_active_phase(&st.auth_health, true, false)
                            };
                        }
                        st.phase
                    };
                    if active_cb.is_none() && !user_paused {
                        self.executor.resume();
                        self.ops.wake();
                    }
                    self.sync_watcher_from_store_async().await;
                    let _ = self.sync_online_only_mounts().await;
                    self.refresh_tray().await;
                    tracing::info!(
                        phase = ?next_phase,
                        healthy_roots = val.healthy_roots.len(),
                        "sync drive mounted and verified"
                    );
                    self.notifier
                        .notify(
                            "OpenBoxSync — Drive Connected",
                            if active_cb.is_some() {
                                "Sync drive connected, but syncing remains paused for pending mass-deletion review."
                            } else if user_paused {
                                "Sync drive connected and verified. Syncing remains paused at your request."
                            } else {
                                "Sync drive connected and verified. Syncing has resumed automatically."
                            },
                            NotificationUrgency::Normal,
                        )
                        .await;
                } else if is_waiting_for_drive_only(&val.issues) {
                    let changed = {
                        let mut st = self.state.lock().await;
                        let diff = st.recovery_issues != val.issues;
                        st.recovery_issues = val.issues;
                        diff
                    };
                    if changed {
                        self.refresh_tray().await;
                    }
                } else {
                    let issue_count = val.issues.len();
                    {
                        let mut st = self.state.lock().await;
                        st.recovery_issues = val.issues;
                        st.paused = true;
                        st.phase = DaemonPhase::PausedNeedsRecovery;
                    }
                    self.refresh_tray().await;
                    tracing::warn!(
                        issue_count,
                        "drive mounted but safety verification failed; escalated to PausedNeedsRecovery"
                    );
                    self.notifier
                        .notify(
                            "OpenBoxSync Paused — Recovery Needed",
                            &format!(
                                "Drive mounted, but {issue_count} safety check(s) failed (e.g., missing or mismatched folder marker). Syncing remains paused to protect Box data."
                            ),
                            NotificationUrgency::Critical,
                        )
                        .await;
                }
            }
            DaemonPhase::Idle
            | DaemonPhase::Syncing
            | DaemonPhase::Paused
            | DaemonPhase::AuthRequired => {
                let unmounted = match detect_unmounted_roots(&self.store, &current_mt) {
                    Ok(u) => u,
                    Err(err) => {
                        tracing::warn!(error = %err, "failed to inspect mount table for unmounted roots");
                        return;
                    }
                };
                if unmounted.is_empty() {
                    return;
                }
                let mounts = format_waiting_mount_points(&unmounted);
                let mount_list = if mounts.is_empty() {
                    "sync drive".to_string()
                } else {
                    mounts.join(", ")
                };
                self.executor.pause();
                self.mount_manager.unmount_all_temporary().await;
                self.sync_watcher_from_store_async().await;
                {
                    let mut st = self.state.lock().await;
                    st.recovery_issues = unmounted;
                    st.paused = true;
                    st.phase = DaemonPhase::WaitingForDrive;
                }
                self.refresh_tray().await;
                tracing::info!(
                    mounts = ?mounts,
                    "sync drive unmounted; paused cleanly until drive reconnects"
                );
                self.notifier
                    .notify(
                        "OpenBoxSync — Drive Disconnected",
                        &format!(
                            "Drive {mount_list} was unmounted. Syncing is paused and will resume automatically when mounted."
                        ),
                        NotificationUrgency::Low,
                    )
                    .await;
            }
            DaemonPhase::PausedNeedsRecovery if recoverable_on_mount => {
                let mut fresh_env = self.env.clone();
                fresh_env.mount_table = current_mt;
                fresh_env.now = Utc::now();
                fresh_env.now_system = std::time::SystemTime::now();
                let Ok(val) = StartupValidator::validate_roots_and_machine(&self.store, &fresh_env)
                else {
                    return;
                };
                if val.issues.is_empty() {
                    let active_cb = match self.evaluate_circuit_breaker_async().await {
                        CircuitBreakerValidity::StillActive {
                            report: cb,
                            effective_limit,
                            ..
                        } => Some((cb, effective_limit)),
                        CircuitBreakerValidity::Stale { .. } => {
                            let _ = clear_circuit_breaker_report(&self.store);
                            None
                        }
                        CircuitBreakerValidity::None => None,
                    };
                    {
                        let mut st = self.state.lock().await;
                        st.recovery_issues.clear();
                        if let Some((ref cb, eff_limit)) = active_cb {
                            st.paused = true;
                            st.phase = DaemonPhase::Error;
                            st.last_error = Some(format!(
                                "Mass deletion circuit breaker tripped ({} deletes > limit {})",
                                cb.detected_file_deletes, eff_limit
                            ));
                        } else {
                            st.last_error = None;
                            st.paused = user_paused;
                            st.phase = if user_paused {
                                DaemonPhase::Paused
                            } else {
                                compute_active_phase(&st.auth_health, true, false)
                            };
                        }
                    }
                    if active_cb.is_none() && !user_paused {
                        self.executor.resume();
                        self.ops.wake();
                    }
                    self.sync_watcher_from_store_async().await;
                    let _ = self.sync_online_only_mounts().await;
                    self.refresh_tray().await;
                }
            }
            DaemonPhase::Starting
            | DaemonPhase::NeedsFirstRunSetup
            | DaemonPhase::PausedNeedsRecovery
            | DaemonPhase::Error => {}
        }
    }

    fn root_summary_for(&self, r: &SyncRoot, watched_ids: &[i64]) -> RootStatusSummary {
        let all_roots = self.store.list_sync_roots().unwrap_or_default();
        self.root_summary_for_with_roots(r, watched_ids, &all_roots)
    }

    fn root_summary_for_with_roots(
        &self,
        r: &SyncRoot,
        watched_ids: &[i64],
        all_roots: &[SyncRoot],
    ) -> RootStatusSummary {
        build_root_summary_from_store(&self.store, r, watched_ids, all_roots)
    }

    pub fn watched_root_ids(&self) -> Vec<i64> {
        let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
        guard.watched_root_ids()
    }

    pub fn watched_dir_paths(&self, root_id: i64) -> Vec<PathBuf> {
        let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
        guard.watched_dir_paths(root_id)
    }

    pub async fn build_status(&self) -> DaemonStatus {
        let (
            phase,
            paused,
            auth_configured,
            auth_health,
            recovery_issues,
            last_sync_at,
            last_error,
        ) = {
            let st = self.state.lock().await;
            (
                st.phase,
                st.paused,
                st.auth_configured,
                st.auth_health.clone(),
                st.recovery_issues.clone(),
                st.last_sync_at.clone(),
                st.last_error.clone(),
            )
        };
        let api_telemetry = {
            let eng_guard = self.engine.lock().await;
            eng_guard.as_ref().map(|e| e.client.telemetry_snapshot())
        };
        let (active_operation, queued_operations, queued_operations_total) =
            self.ops.status_snapshot();
        let queue_dto = QueueMetricsDto::from(self.executor.metrics());
        let transfer_settings = Some(self.current_transfer_settings_dto());

        let store = Arc::clone(&self.store);
        let watcher = Arc::clone(&self.watcher);
        let paths = self.paths.clone();
        let current_version = self.current_version.clone();
        let appimage_override = self.appimage_path_override.clone();
        let fallback_notif_mode = self.notifier.mode();
        let system_mode = self.system_mode;
        let headless_mode = self.headless_mode;
        let uptime_secs = self.started_at.elapsed().as_secs();

        if let Ok(status) = tokio::task::spawn_blocking(move || {
            let roots = store.list_sync_roots().unwrap_or_default();
            let autostart_enabled = store.autostart_enabled().unwrap_or(false);
            let desktop_shortcut_enabled = store.desktop_shortcut_enabled().unwrap_or(false);
            let badges_enabled = store.file_manager_badges_enabled().unwrap_or(false);
            let notification_mode = store
                .notification_mode()
                .unwrap_or(fallback_notif_mode);
            let pending_conflicts = store
                .count_tracked_items_by_state(SyncState::ConflictPendingUser)
                .unwrap_or(0)
                .max(0) as usize;

            let (watched_ids, watch_limit_exhausted) = {
                let guard = watcher.lock().unwrap_or_else(|e| e.into_inner());
                (guard.watched_root_ids(), guard.watch_limit_exhausted())
            };

            let root_summaries: Vec<RootStatusSummary> = roots
                .iter()
                .map(|r| build_root_summary_from_store(&store, r, &watched_ids, &roots))
                .collect();

            let rejected_uploads_count =
                store.count_rejected_uploads().unwrap_or(0).max(0) as usize;
            let rejected = store.list_recent_rejected_uploads(10).unwrap_or_default();
            let mut warnings: Vec<String> = Vec::new();
            if watch_limit_exhausted {
                warnings.push(
                    "[inotify Limit] Kernel inotify watch limit (fs.inotify.max_user_watches) reached; falling back to periodic folder scans so no local changes are missed."
                        .to_string(),
                );
            }
            if roots
                .iter()
                .any(|r| r.enabled && r.sync_mode == SyncMode::OnlineOnly)
                && !probe_fuse_available()
            {
                warnings.push(
                    "[FUSE Unavailable] Online-Only mount point(s) are skipped because /dev/fuse + fusermount3 are unavailable on this host. Disk-synced folders continue syncing normally."
                        .to_string(),
                );
            }
            for r in rejected.iter().take(10) {
                warnings.push(format!(
                    "[{}] {}: {}",
                    r.reason.short_label(),
                    r.rel_path,
                    r.message
                ));
            }
            if warnings.len() < 10 {
                if let Ok(recent) = store.recent_activity_by_categories(
                    &["read_only_preserved", "read_only_restored"],
                    25,
                ) {
                    for entry in recent {
                        if warnings.len() >= 10 {
                            break;
                        }
                        if is_move_rejection_activity_entry(&entry) {
                            continue;
                        }
                        if entry.level == ActivityLevel::Warn
                            && !warnings.iter().any(|w| w.contains(&entry.message))
                        {
                            warnings.push(format!("[read-only] {}", entry.message));
                        }
                    }
                }
            }

            let (active_transfers, recent_transfers) =
                collect_active_and_recent_transfers(&store, &roots, Utc::now(), 15);
            let move_rejections = collect_undismissed_move_rejections(&store, &roots, 10);
            let update_status = Some(load_cached_update_status(
                &store,
                &current_version,
                appimage_override.as_deref(),
            ));
            let circuit_breaker = load_circuit_breaker_report(&store);

            let status = DaemonStatus {
                pid: std::process::id(),
                version: Some(current_version),
                uptime_secs,
                state_root: paths.root().display().to_string(),
                phase,
                paused,
                headless_mode,
                system_mode,
                autostart_enabled,
                desktop_shortcut_enabled,
                badges_enabled,
                notification_mode,
                auth_configured,
                auth_health,
                watched_roots_count: watched_ids.len(),
                roots: root_summaries,
                queue: queue_dto,
                active_transfers,
                recent_transfers,
                active_operation,
                queued_operations,
                queued_operations_total,
                pending_conflicts,
                rejected_uploads_count,
                warnings,
                recovery_issues,
                circuit_breaker,
                move_rejections,
                update_status,
                transfer_settings,
                api_telemetry,
                last_sync_at,
                last_error,
            };
            if system_mode {
                let mut pub_status = SystemBackupPublicStatus::from_daemon_status(&status);
                let unit_progress = pub_status.active_root.as_deref().and_then(|active_name| {
                    roots.iter().find(|r| r.name == active_name).and_then(|r| {
                        openboxsync_core::reconciler::read_backup_checkpoint_unit_progress(
                            &store, r.id,
                        )
                    })
                });
                let rejected_by_reason = if status.rejected_uploads_count > 0 {
                    store.count_rejected_uploads_by_reason().unwrap_or_default()
                } else {
                    std::collections::BTreeMap::new()
                };
                pub_status = pub_status.with_backup_telemetry(unit_progress, rejected_by_reason);
                let _ = pub_status.write_to_app_paths(&paths);
            }
            status
        })
        .await
        {
            return status;
        }

        DaemonStatus {
            pid: std::process::id(),
            version: Some(self.current_version.clone()),
            uptime_secs: self.started_at.elapsed().as_secs(),
            state_root: self.paths.root().display().to_string(),
            phase: DaemonPhase::Error,
            paused: true,
            headless_mode: self.headless_mode,
            system_mode: self.system_mode,
            autostart_enabled: false,
            desktop_shortcut_enabled: false,
            badges_enabled: false,
            notification_mode: self.notifier.mode(),
            auth_configured: false,
            auth_health: AuthHealth::NotChecked,
            watched_roots_count: 0,
            roots: Vec::new(),
            queue: QueueMetricsDto::default(),
            active_transfers: Vec::new(),
            recent_transfers: Vec::new(),
            active_operation: None,
            queued_operations: Vec::new(),
            queued_operations_total: 0,
            pending_conflicts: 0,
            rejected_uploads_count: 0,
            warnings: Vec::new(),
            recovery_issues: Vec::new(),
            circuit_breaker: None,
            move_rejections: Vec::new(),
            update_status: None,
            transfer_settings: None,
            api_telemetry: None,
            last_sync_at: None,
            last_error: Some("status worker interrupted".to_string()),
        }
    }

    async fn build_tray_snapshot(&self) -> TraySnapshot {
        let status = self.build_status().await;
        let mut snap = TraySnapshot::from(&status);
        let store = Arc::clone(&self.store);
        snap.pin_tray_icon = tokio::task::spawn_blocking(move || store.pin_tray_icon())
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(false);
        snap
    }

    async fn refresh_tray(&self) {
        let tray_opt = {
            let guard = self.tray_handle.lock().await;
            guard.clone()
        };
        let Some(handle) = tray_opt else {
            if self.system_mode {
                let _ = self.build_status().await;
            }
            return;
        };
        let next_snap = self.build_tray_snapshot().await;
        handle.update_snapshot(next_snap).await;
    }

    pub async fn handle_ipc_request(self: &Arc<Self>, req: IpcRequest) -> IpcResponse {
        match req {
            IpcRequest::Ping => IpcResponse::Ok(IpcPayload::Pong {
                pid: std::process::id(),
            }),
            IpcRequest::Status => IpcResponse::Ok(IpcPayload::Status(self.build_status().await)),
            IpcRequest::SystemInfo => {
                IpcResponse::Ok(IpcPayload::SystemInfo(self.system_info().await))
            }
            IpcRequest::ReloadAuth => match self.reload_auth().await {
                Ok((user_name, user_login, enterprise, status)) => {
                    IpcResponse::Ok(IpcPayload::AuthReloaded {
                        user_name,
                        user_login,
                        enterprise,
                        status,
                    })
                }
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::CompleteSetup {
                default_root_path,
                enable_autostart,
                enable_desktop_shortcut,
            } => match self
                .complete_setup(
                    &default_root_path,
                    enable_autostart,
                    enable_desktop_shortcut,
                )
                .await
            {
                Ok(msg) => {
                    let status = self.build_status().await;
                    IpcResponse::Ok(IpcPayload::Ack {
                        message: msg,
                        status,
                    })
                }
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::ListBoxFolder {
                folder_id,
                marker,
                limit,
            } => match self
                .list_box_folder(&folder_id, marker.as_deref(), limit)
                .await
            {
                Ok(listing) => IpcResponse::Ok(IpcPayload::FolderListing(listing)),
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::UpsertSyncRoot {
                box_folder_id,
                name,
                sync_mode,
                local_path,
                local_override_path,
            } => {
                self.ops
                    .submit_and_wait(
                        DurableOpPayload::UpsertSyncRoot {
                            box_folder_id,
                            name,
                            sync_mode,
                            local_path,
                            local_override_path,
                        },
                        None,
                    )
                    .await
            }
            IpcRequest::MoveSyncRoot {
                root_id,
                new_path,
                as_override,
                move_existing_files,
            } => {
                let label = self
                    .store
                    .get_sync_root(root_id)
                    .ok()
                    .flatten()
                    .map(|r| format!("Change location of '{}'", r.name));
                self.ops
                    .submit_and_wait(
                        DurableOpPayload::MoveSyncRoot {
                            root_id,
                            new_path,
                            as_override,
                            move_existing_files,
                        },
                        label,
                    )
                    .await
            }
            IpcRequest::DeselectSyncRoot {
                root_id,
                dirty_policy,
                delete_local_files,
            } => {
                let label = self
                    .store
                    .get_sync_root(root_id)
                    .ok()
                    .flatten()
                    .map(|r| format!("Stop syncing '{}'", r.name));
                self.ops
                    .submit_and_wait(
                        DurableOpPayload::DeselectSyncRoot {
                            root_id,
                            dirty_policy,
                            delete_local_files,
                        },
                        label,
                    )
                    .await
            }
            IpcRequest::DeselectSubtree {
                root_id,
                rel_path_prefix,
                dirty_policy,
            } => {
                self.ops
                    .submit_and_wait(
                        DurableOpPayload::DeselectSubtree {
                            root_id,
                            rel_path_prefix,
                            dirty_policy,
                        },
                        None,
                    )
                    .await
            }
            IpcRequest::IncludeSubtree {
                root_id,
                rel_path_prefix,
                box_item_id,
                hydrate,
            } => {
                self.ops
                    .submit_and_wait(
                        DurableOpPayload::IncludeSubtree {
                            root_id,
                            rel_path_prefix,
                            box_item_id,
                            hydrate,
                        },
                        None,
                    )
                    .await
            }
            IpcRequest::ResolveConflict { box_id, choice } => {
                self.ops
                    .submit_and_wait(DurableOpPayload::ResolveConflict { box_id, choice }, None)
                    .await
            }
            IpcRequest::ApplyRecovery { action } => {
                self.ops
                    .submit_and_wait(DurableOpPayload::ApplyRecovery { action }, None)
                    .await
            }
            IpcRequest::Pause => {
                self.pause_sync().await;
                let status = self.build_status().await;
                IpcResponse::Ok(IpcPayload::Ack {
                    message: "Sync paused".to_string(),
                    status,
                })
            }
            IpcRequest::Resume => match self.resume_sync().await {
                Ok(msg) => {
                    let status = self.build_status().await;
                    IpcResponse::Ok(IpcPayload::Ack {
                        message: msg,
                        status,
                    })
                }
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::SyncNow { root_id } => {
                if let Err((code, message)) = self.ensure_sync_allowed().await {
                    return IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    };
                }
                let label = root_id
                    .and_then(|rid| self.store.get_sync_root(rid).ok().flatten())
                    .map(|r| format!("Sync '{}'", r.name));
                self.ops
                    .submit_and_wait(DurableOpPayload::SyncNow { root_id }, label)
                    .await
            }
            IpcRequest::Scan { root_id } => {
                if let Err((code, message)) = self.ensure_sync_allowed().await {
                    return IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    };
                }
                let label = root_id
                    .and_then(|rid| self.store.get_sync_root(rid).ok().flatten())
                    .map(|r| format!("Scan '{}'", r.name));
                self.ops
                    .submit_and_wait(DurableOpPayload::ScanLocalNow { root_id }, label)
                    .await
            }
            IpcRequest::SetAutostart { enabled } => match self.set_autostart(enabled).await {
                Ok(msg) => {
                    let status = self.build_status().await;
                    IpcResponse::Ok(IpcPayload::Ack {
                        message: msg,
                        status,
                    })
                }
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::SetDesktopShortcut { enabled } => {
                match self.set_desktop_shortcut(enabled).await {
                    Ok(msg) => {
                        let status = self.build_status().await;
                        IpcResponse::Ok(IpcPayload::Ack {
                            message: msg,
                            status,
                        })
                    }
                    Err((code, message)) => IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            IpcRequest::GetHydrationStatus => match self.get_hydration_status().await {
                Ok(dto) => IpcResponse::Ok(IpcPayload::HydrationStatus(dto)),
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::UpdateHydrationSettings {
                max_cache_bytes,
                idle_evict_secs,
                thumbnailer_guard_bytes,
            } => match self
                .update_hydration_settings(
                    max_cache_bytes,
                    idle_evict_secs,
                    thumbnailer_guard_bytes,
                )
                .await
            {
                Ok(dto) => IpcResponse::Ok(IpcPayload::HydrationStatus(dto)),
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::MoveHydrationCache { new_cache_dir } => {
                match self.move_hydration_cache(&new_cache_dir).await {
                    Ok(dto) => IpcResponse::Ok(IpcPayload::HydrationStatus(dto)),
                    Err((code, message)) => IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            IpcRequest::EmptyHydrationCache => match self.empty_hydration_cache().await {
                Ok((evicted_blocks, evicted_bytes, hydration)) => {
                    IpcResponse::Ok(IpcPayload::HydrationCacheEmptied {
                        evicted_blocks,
                        evicted_bytes,
                        hydration,
                    })
                }
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::SetPathPinned { path, pinned } => {
                self.ops
                    .submit_and_wait(DurableOpPayload::SetPathPinned { path, pinned }, None)
                    .await
            }
            IpcRequest::QueryPathBadges { paths } => match self.query_path_badges(&paths).await {
                Ok(entries) => IpcResponse::Ok(IpcPayload::PathBadges(entries)),
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::GetBadgesStatus => {
                IpcResponse::Ok(IpcPayload::BadgesStatus(self.get_badges_status()))
            }
            IpcRequest::SetFileManagerBadges { enabled } => {
                match self.set_file_manager_badges(enabled).await {
                    Ok(dto) => IpcResponse::Ok(IpcPayload::BadgesStatus(dto)),
                    Err((code, message)) => IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            IpcRequest::SetNotificationMode { mode } => {
                match self.store.set_notification_mode_meta(mode) {
                    Ok(()) => {
                        self.notifier.set_mode(mode);
                        let status = self.build_status().await;
                        IpcResponse::Ok(IpcPayload::Ack {
                            message: format!("Notification mode set to '{}'", mode.label()),
                            status,
                        })
                    }
                    Err(err) => IpcResponse::Error {
                        code: "db_error".to_string(),
                        message: err.to_string(),
                    },
                }
            }
            IpcRequest::UnsyncPaths {
                paths,
                confirm_entire_root,
            } => match self.unsync_paths(&paths, confirm_entire_root).await {
                Ok((results, message)) => {
                    let status = self.build_status().await;
                    IpcResponse::Ok(IpcPayload::PathsUnsynced {
                        results,
                        message,
                        status,
                    })
                }
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::ListUnsyncedRemoteFolders { path } => {
                match self.list_unsynced_remote_folders(&path).await {
                    Ok(dto) => IpcResponse::Ok(IpcPayload::UnsyncedRemoteFolders(dto)),
                    Err((code, message)) => IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            IpcRequest::RefreshPaths { paths } => match self.refresh_paths(&paths).await {
                Ok(message) => {
                    let status = self.build_status().await;
                    IpcResponse::Ok(IpcPayload::Ack { message, status })
                }
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::ScanAdoption {
                local_dir,
                box_folder_id,
                options,
            } => match self
                .scan_adoption(&local_dir, &box_folder_id, options)
                .await
            {
                Ok(preview) => IpcResponse::Ok(IpcPayload::AdoptionPreview(Box::new(preview))),
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::StartAdoptionScan {
                local_dir,
                box_folder_id,
                options,
            } => match self
                .start_adoption_scan(&local_dir, &box_folder_id, options)
                .await
            {
                Ok(job_state) => IpcResponse::Ok(IpcPayload::AdoptionJob(Box::new(job_state))),
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::ExecuteAdoption {
                local_dir,
                box_folder_id,
                root_name,
                sync_mode,
                local_override_path,
                options,
                plan,
                reuse_cached_preview,
            } => match self
                .execute_adoption(
                    &local_dir,
                    &box_folder_id,
                    root_name.as_deref(),
                    sync_mode,
                    local_override_path.as_deref(),
                    options,
                    plan,
                    reuse_cached_preview,
                )
                .await
            {
                Ok(report) => {
                    let status = self.build_status().await;
                    IpcResponse::Ok(IpcPayload::AdoptionCompleted {
                        report: Box::new(report),
                        status,
                    })
                }
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::StartAdoptionExecute {
                local_dir,
                box_folder_id,
                root_name,
                sync_mode,
                local_override_path,
                options,
                plan,
                reuse_cached_preview,
            } => match self
                .start_adoption_execute(
                    &local_dir,
                    &box_folder_id,
                    root_name.as_deref(),
                    sync_mode,
                    local_override_path.as_deref(),
                    options,
                    plan,
                    reuse_cached_preview,
                )
                .await
            {
                Ok(job_state) => IpcResponse::Ok(IpcPayload::AdoptionJob(Box::new(job_state))),
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::GetAdoptionJob { job_id } => {
                match self.get_adoption_job(job_id.as_deref()).await {
                    Ok(job_state) => IpcResponse::Ok(IpcPayload::AdoptionJob(Box::new(job_state))),
                    Err((code, message)) => IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            IpcRequest::CancelAdoptionJob { job_id } => {
                match self.cancel_adoption_job(&job_id).await {
                    Ok(job_state) => IpcResponse::Ok(IpcPayload::AdoptionJob(Box::new(job_state))),
                    Err((code, message)) => IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            IpcRequest::MakeSubtreeOnlineOnly { path } => {
                self.ops
                    .submit_and_wait(DurableOpPayload::MakeSubtreeOnlineOnly { path }, None)
                    .await
            }
            IpcRequest::RestoreSubtreeLocal { path } => {
                self.ops
                    .submit_and_wait(DurableOpPayload::RestoreSubtreeLocal { path }, None)
                    .await
            }
            IpcRequest::RenameOnlineOnlyRoot {
                root_or_path,
                new_name,
                new_parent_path,
            } => {
                self.ops
                    .submit_and_wait(
                        DurableOpPayload::RenameOnlineOnlyRoot {
                            root_or_path,
                            new_name,
                            new_parent_path,
                        },
                        None,
                    )
                    .await
            }
            IpcRequest::ListConflicts => {
                match self
                    .store
                    .list_all_tracked_items_by_state(SyncState::ConflictPendingUser)
                {
                    Ok(items) => {
                        let list = items
                            .into_iter()
                            .map(|item| ConflictSummary {
                                box_id: item.box_id,
                                sync_root_id: item.sync_root_id,
                                rel_path: item.rel_path,
                                size: item.size,
                                etag: item.etag,
                            })
                            .collect();
                        IpcResponse::Ok(IpcPayload::Conflicts(list))
                    }
                    Err(err) => IpcResponse::Error {
                        code: "db_error".to_string(),
                        message: err.to_string(),
                    },
                }
            }
            IpcRequest::RecentActivity { limit } => {
                match self.store.recent_activity(limit.clamp(1, 1000)) {
                    Ok(entries) => IpcResponse::Ok(IpcPayload::Activity(entries)),
                    Err(err) => IpcResponse::Error {
                        code: "db_error".to_string(),
                        message: err.to_string(),
                    },
                }
            }
            IpcRequest::DismissMoveRejection { activity_id } => {
                match dismiss_move_rejection(&self.store, activity_id) {
                    Ok(()) => {
                        let status = self.build_status().await;
                        IpcResponse::Ok(IpcPayload::Ack {
                            message: "Dismissed shared-item move notice.".to_string(),
                            status,
                        })
                    }
                    Err(err) => IpcResponse::Error {
                        code: "db_error".to_string(),
                        message: err.to_string(),
                    },
                }
            }
            IpcRequest::CopyRejectedMoveTarget { activity_id } => {
                match self.copy_rejected_move_target(activity_id).await {
                    Ok(msg) => {
                        let status = self.build_status().await;
                        IpcResponse::Ok(IpcPayload::Ack {
                            message: msg,
                            status,
                        })
                    }
                    Err((code, message)) => IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            IpcRequest::CheckForUpdates { ignore_skipped } => {
                match check_for_updates(
                    &self.store,
                    &self.updater_config,
                    &self.current_version,
                    self.appimage_path_override.as_deref(),
                    ignore_skipped,
                )
                .await
                {
                    Ok(dto) => {
                        self.refresh_tray().await;
                        IpcResponse::Ok(IpcPayload::UpdateStatus(dto))
                    }
                    Err(err) => IpcResponse::Error {
                        code: "update_check_failed".to_string(),
                        message: err.to_string(),
                    },
                }
            }
            IpcRequest::SetUpdatePreferences {
                auto_check_enabled,
                skip_version,
            } => {
                if let Some(enabled) = auto_check_enabled {
                    if let Err(err) = set_auto_update_check_enabled(&self.store, enabled) {
                        return IpcResponse::Error {
                            code: "db_error".to_string(),
                            message: err.to_string(),
                        };
                    }
                }
                if let Some(skip_opt) = skip_version {
                    if let Err(err) = set_skipped_update_version(&self.store, skip_opt.as_deref()) {
                        return IpcResponse::Error {
                            code: "db_error".to_string(),
                            message: err.to_string(),
                        };
                    }
                }
                self.refresh_tray().await;
                let dto = load_cached_update_status(
                    &self.store,
                    &self.current_version,
                    self.appimage_path_override.as_deref(),
                );
                IpcResponse::Ok(IpcPayload::UpdateStatus(dto))
            }
            IpcRequest::ApplySelfUpdate {
                relaunch_ui,
                appimage_path,
            } => match self
                .apply_self_update(relaunch_ui, appimage_path.as_deref())
                .await
            {
                Ok(payload) => IpcResponse::Ok(payload),
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::GetIgnoreRules => match self.get_ignore_rules().await {
                Ok(snap) => IpcResponse::Ok(IpcPayload::IgnoreRules(snap)),
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::UpdateIgnoreRules { mutation } => {
                self.ops
                    .submit_and_wait(DurableOpPayload::UpdateIgnoreRules { mutation }, None)
                    .await
            }
            IpcRequest::TestIgnorePath {
                root_id,
                sample_path,
                is_dir,
                draft_pattern,
                draft_root_id,
            } => match self
                .test_ignore_path(
                    root_id,
                    &sample_path,
                    is_dir,
                    draft_pattern.as_deref(),
                    draft_root_id,
                )
                .await
            {
                Ok(res) => IpcResponse::Ok(IpcPayload::IgnorePathTested(Box::new(res))),
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::AnalyzeNoisyFolders { root_id, limit } => {
                match self.analyze_noisy_folders(root_id, limit).await {
                    Ok(dto) => IpcResponse::Ok(IpcPayload::NoisyFolders(dto)),
                    Err((code, message)) => IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            IpcRequest::SetSyncRootMode { root_id, sync_mode } => {
                let existing = match self.store.get_sync_root(root_id) {
                    Ok(Some(r)) => r,
                    Ok(None) => {
                        return IpcResponse::Error {
                            code: "not_found".to_string(),
                            message: format!("Sync root #{root_id} not found"),
                        };
                    }
                    Err(err) => {
                        return IpcResponse::Error {
                            code: "db_error".to_string(),
                            message: err.to_string(),
                        };
                    }
                };
                self.ops
                    .submit_and_wait(
                        DurableOpPayload::UpsertSyncRoot {
                            box_folder_id: existing.box_folder_id,
                            name: existing.name.clone(),
                            sync_mode,
                            local_path: existing.local_path,
                            local_override_path: existing.local_override_path,
                        },
                        Some(format!("Set mode of '{}'", existing.name)),
                    )
                    .await
            }
            IpcRequest::SetBackupDeletePolicy { root_id, policy } => {
                match self.set_backup_delete_policy(root_id, policy).await {
                    Ok(message) => {
                        let status = self.build_status().await;
                        IpcResponse::Ok(IpcPayload::Ack { message, status })
                    }
                    Err((code, message)) => IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            IpcRequest::SetRootScanPriority { root_id, priority } => {
                match self.set_root_scan_priority(root_id, priority).await {
                    Ok(message) => {
                        let status = self.build_status().await;
                        IpcResponse::Ok(IpcPayload::Ack { message, status })
                    }
                    Err((code, message)) => IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            IpcRequest::GetTransferSettings => IpcResponse::Ok(IpcPayload::TransferSettings(
                self.current_transfer_settings_dto(),
            )),
            IpcRequest::UpdateTransferSettings {
                max_upload_kbps,
                max_download_kbps,
                low_freq_scan_interval_secs,
            } => match self.update_transfer_settings(
                max_upload_kbps,
                max_download_kbps,
                low_freq_scan_interval_secs,
            ) {
                Ok(dto) => {
                    self.refresh_tray().await;
                    IpcResponse::Ok(IpcPayload::TransferSettings(dto))
                }
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::Quit => {
                let status = self.build_status().await;
                self.ops.cancel_active_for_shutdown();
                let _ = self.shutdown_tx.send(true);
                IpcResponse::Ok(IpcPayload::Ack {
                    message: "Daemon shutting down".to_string(),
                    status,
                })
            }
        }
    }

    async fn handle_tray_command(self: &Arc<Self>, cmd: TrayCommand) {
        match cmd {
            TrayCommand::SyncNow => {
                let ctrl = Arc::clone(self);
                tokio::spawn(async move {
                    if ctrl.ensure_sync_allowed().await.is_ok() {
                        if let IpcResponse::Error { message, .. } = ctrl
                            .ops
                            .submit_and_wait(DurableOpPayload::SyncNow { root_id: None }, None)
                            .await
                        {
                            tracing::warn!(error = %message, "tray Sync Now skipped/failed");
                        }
                    }
                });
            }
            TrayCommand::TogglePause => {
                let ctrl = Arc::clone(self);
                tokio::spawn(async move {
                    let is_paused = { ctrl.state.lock().await.paused };
                    if is_paused {
                        if let Err((_code, msg)) = ctrl.resume_sync().await {
                            tracing::warn!(error = %msg, "tray Resume blocked");
                            ctrl.refresh_tray().await;
                        }
                    } else {
                        ctrl.pause_sync().await;
                    }
                });
            }
            TrayCommand::SetAutostart(enabled) => {
                if let Err((_code, msg)) = self.set_autostart(enabled).await {
                    tracing::warn!(error = %msg, "tray SetAutostart failed");
                    self.refresh_tray().await;
                }
            }
            TrayCommand::SetDesktopShortcut(enabled) => {
                if let Err((_code, msg)) = self.set_desktop_shortcut(enabled).await {
                    tracing::warn!(error = %msg, "tray SetDesktopShortcut failed");
                    self.refresh_tray().await;
                }
            }
            TrayCommand::SetPinTrayIcon(enabled) => {
                let store = Arc::clone(&self.store);
                let res =
                    tokio::task::spawn_blocking(move || store.set_pin_tray_icon_meta(enabled))
                        .await;
                if let Ok(Err(err)) = res {
                    tracing::warn!(error = %err, "tray SetPinTrayIcon failed");
                }
                self.refresh_tray().await;
            }
            TrayCommand::OpenUi(flag) => {
                self.spawn_ui_helper(flag);
            }
            TrayCommand::OpenPath(path) => {
                let target = path.to_string_lossy().into_owned();
                if let Err(err) = open_url_on_host(&target, Some(self.paths.root())) {
                    tracing::warn!(path = %path.display(), error = %err, "failed to open folder on host desktop");
                }
            }
            TrayCommand::RevalidateMounts => {
                let ctrl = Arc::clone(self);
                tokio::spawn(async move {
                    if let IpcResponse::Error { message, .. } = ctrl
                        .ops
                        .submit_and_wait(
                            DurableOpPayload::ApplyRecovery {
                                action: RecoveryAction::Revalidate,
                            },
                            None,
                        )
                        .await
                    {
                        tracing::warn!(error = %message, "tray Check Drives Now failed");
                    }
                });
            }
            TrayCommand::RefreshSnapshot => {
                self.refresh_tray().await;
            }
            TrayCommand::Quit => {
                let _ = self.shutdown_tx.send(true);
            }
        }
    }

    async fn pause_sync(&self) {
        self.ops
            .preempt_if_lower_priority_active(OP_PRIORITY_INTERACTIVE, PreemptReason::Paused);
        self.executor.pause();
        {
            let mut st = self.state.lock().await;
            st.paused = true;
            st.user_paused = true;
            if st.recovery_issues.is_empty()
                && !matches!(
                    st.phase,
                    DaemonPhase::NeedsFirstRunSetup
                        | DaemonPhase::AuthRequired
                        | DaemonPhase::Error
                )
            {
                st.phase = DaemonPhase::Paused;
            }
        }
        self.refresh_tray().await;
    }

    async fn resume_sync(&self) -> Result<String, (&'static str, String)> {
        let is_waiting = { self.state.lock().await.phase == DaemonPhase::WaitingForDrive };
        if is_waiting {
            {
                let mut st = self.state.lock().await;
                st.user_paused = false;
            }
            let msg = match self
                .ops
                .submit_and_wait(
                    DurableOpPayload::ApplyRecovery {
                        action: RecoveryAction::Revalidate,
                    },
                    None,
                )
                .await
            {
                IpcResponse::Ok(IpcPayload::Ack { message, .. }) => message,
                IpcResponse::Error { message, .. } => {
                    return Err(("recovery_failed", message));
                }
                _ => "Recovery check completed".to_string(),
            };
            let still_waiting = { self.state.lock().await.phase == DaemonPhase::WaitingForDrive };
            if still_waiting {
                return Err(("waiting_for_drive", msg));
            }
            self.ops.wake();
            return Ok(msg);
        }
        match self.evaluate_circuit_breaker_async().await {
            CircuitBreakerValidity::StillActive {
                report,
                remaining_missing_files,
                effective_limit,
            } => {
                return Err((
                    "circuit_breaker_active",
                    format!(
                        "Mass deletion safety guard is still active on '{}' ({remaining_missing_files} missing file(s) > limit {effective_limit}). Review with `openboxsync circuit-breaker approve|restore|skip` or `openboxsync recovery apply clear-circuit-breaker`.",
                        report.root_name
                    ),
                ));
            }
            CircuitBreakerValidity::Stale { report, reason } => {
                let _ = clear_circuit_breaker_report(&self.store);
                tracing::info!(
                    root_id = report.sync_root_id,
                    root = %report.root_name,
                    reason = %reason,
                    "cleared outdated mass-deletion safety pause during resume"
                );
                let _ = self.store.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Info,
                    category: "circuit_breaker_auto_cleared".to_string(),
                    sync_root_id: Some(report.sync_root_id),
                    box_id: None,
                    rel_path: None,
                    message: format!("Cleared outdated safety pause on resume: {reason}"),
                    details_json: None,
                });
            }
            CircuitBreakerValidity::None => {}
        }
        {
            let mut st = self.state.lock().await;
            if !st.recovery_issues.is_empty() {
                return Err((
                    "recovery_required",
                    format!(
                        "Cannot resume while {} recovery issue(s) remain unresolved",
                        st.recovery_issues.len()
                    ),
                ));
            }
            st.paused = false;
            st.user_paused = false;
            st.last_error = None;
            st.phase = compute_active_phase(
                &st.auth_health,
                self.store.is_initialized().unwrap_or(false),
                false,
            );
        }
        self.executor.resume();
        self.sync_watcher_from_store_async().await;
        self.ops.wake();
        self.refresh_tray().await;
        Ok("Sync resumed".to_string())
    }

    async fn set_autostart(&self, enabled: bool) -> Result<String, (&'static str, String)> {
        let Some(exec_path) = self.env.current_exec.as_deref() else {
            return Err((
                "no_exec_path",
                "Cannot configure autostart without executable path".to_string(),
            ));
        };
        let action =
            set_autostart_enabled(&self.store, &self.env.real_user_home, exec_path, enabled)
                .map_err(|e| ("autostart_failed", e.to_string()))?;
        self.refresh_tray().await;
        Ok(match action {
            AutostartAction::Created(p)
            | AutostartAction::Updated { path: p, .. }
            | AutostartAction::UpToDate(p) => {
                format!("Enabled Start on Login ({})", p.display())
            }
            AutostartAction::Removed(p) => {
                format!("Disabled Start on Login (removed {})", p.display())
            }
            AutostartAction::DisabledNoOp => "Start on Login is disabled".to_string(),
            AutostartAction::SkippedNoExecPath => {
                "Skipped Start on Login update (no executable path)".to_string()
            }
        })
    }

    async fn set_desktop_shortcut(&self, enabled: bool) -> Result<String, (&'static str, String)> {
        let Some(exec_path) = self.env.current_exec.as_deref() else {
            return Err((
                "no_exec_path",
                "Cannot configure desktop shortcut without executable path".to_string(),
            ));
        };
        let action =
            set_desktop_shortcut_enabled(&self.store, &self.env.real_user_home, exec_path, enabled)
                .map_err(|e| ("desktop_shortcut_failed", e.to_string()))?;
        self.refresh_tray().await;
        Ok(match action {
            AutostartAction::Created(p)
            | AutostartAction::Updated { path: p, .. }
            | AutostartAction::UpToDate(p) => {
                format!("Added OpenBoxSync icon to Start Menu ({})", p.display())
            }
            AutostartAction::Removed(p) => {
                format!("Removed OpenBoxSync from Start Menu ({})", p.display())
            }
            AutostartAction::DisabledNoOp => "OpenBoxSync Start Menu icon is removed".to_string(),
            AutostartAction::SkippedNoExecPath => {
                "Skipped Start Menu shortcut update (no executable path)".to_string()
            }
        })
    }

    async fn ensure_sync_allowed(&self) -> Result<Arc<SyncEngine>, (&'static str, String)> {
        let st = self.state.lock().await;
        if st.phase == DaemonPhase::WaitingForDrive {
            let mounts = format_waiting_mount_points(&st.recovery_issues);
            let label = if mounts.is_empty() {
                "sync drive".to_string()
            } else {
                mounts.join(", ")
            };
            return Err((
                "waiting_for_drive",
                format!("Waiting for {label} to be mounted"),
            ));
        }
        if !st.recovery_issues.is_empty() {
            return Err((
                "recovery_required",
                "Sync paused due to startup recovery issues".to_string(),
            ));
        }
        if st.paused {
            return Err(("paused", "Sync is currently paused".to_string()));
        }
        if st.phase == DaemonPhase::NeedsFirstRunSetup {
            return Err((
                "setup_required",
                "First-run setup is required before syncing".to_string(),
            ));
        }
        drop(st);

        self.current_engine().await.ok_or((
            "auth_missing",
            "Box authentication is not configured yet".to_string(),
        ))
    }

    async fn system_info(&self) -> SystemCheckInfo {
        #[cfg(target_os = "linux")]
        let inotify_max_user_watches =
            std::fs::read_to_string("/proc/sys/fs/inotify/max_user_watches")
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok());
        #[cfg(not(target_os = "linux"))]
        let inotify_max_user_watches: Option<u64> = None;
        let appimage_path = std::env::var_os("APPIMAGE")
            .filter(|v| !v.is_empty())
            .map(|v| PathBuf::from(v).display().to_string());
        let non_portable = self.env.real_user_home.default_non_portable_state_root();
        let is_portable_appimage = appimage_path.is_some() && self.paths.root() != non_portable;
        let tray_watcher_available = crate::tray::probe_tray_watcher_available().await;
        let fuse_available = probe_fuse_available();

        SystemCheckInfo {
            state_root: self.paths.root().display().to_string(),
            real_user_home: self.env.real_user_home.path().display().to_string(),
            default_sync_root: self
                .env
                .real_user_home
                .default_sync_root()
                .display()
                .to_string(),
            machine_id: self.env.machine_id.clone(),
            inotify_max_user_watches,
            is_portable_appimage,
            appimage_path,
            tray_watcher_available,
            fuse_available,
        }
    }

    async fn reload_auth(
        &self,
    ) -> Result<
        (Option<String>, Option<String>, Option<String>, DaemonStatus),
        (&'static str, String),
    > {
        {
            let mut preview_guard = self.last_adoption_preview.lock().await;
            *preview_guard = None;
        }
        let auth_opt: Option<Arc<dyn AuthProvider>> = self
            .auth_override
            .clone()
            .or_else(|| resolve_auth_provider(&self.paths));

        let Some(provider) = auth_opt else {
            {
                let mut a_guard = self.auth.lock().await;
                *a_guard = None;
            }
            {
                let mut e_guard = self.engine.lock().await;
                *e_guard = None;
            }
            {
                let mut h_guard = self.hydration.lock().await;
                *h_guard = None;
            }
            self.mount_manager.unmount_all_temporary().await;
            {
                let mut st = self.state.lock().await;
                st.auth_configured = false;
                st.auth_health = AuthHealth::NotChecked;
            }
            self.refresh_tray().await;
            return Err((
                "auth_missing",
                "No Box OAuth2 or CLI credentials found in state directory".to_string(),
            ));
        };

        let (effective_api_url, effective_upload_url) =
            resolve_configured_api_urls(&self.paths, &self.api_base_url, &self.upload_base_url);
        let api_cfg = BoxApiConfig {
            api_base_url: effective_api_url.clone(),
            upload_base_url: effective_upload_url,
            ..BoxApiConfig::default()
        };
        let client = BoxApiClient::new(Arc::clone(&provider), api_cfg)
            .map_err(|e| ("http_client_error", e.to_string()))?
            .with_bandwidth_limiter(Arc::clone(&self.bandwidth_limiter))
            .with_shutdown_cancel(self.shutdown_cancel.clone());
        let new_hydration = HydrationCacheManager::open(
            self.paths.clone(),
            Arc::clone(&self.store),
            Arc::new(client.clone()),
            self.hydration_config.clone(),
        )
        .map_err(|e| ("hydration_init_failed", e.to_string()))?;
        let mut eng = SyncEngine::new(
            client,
            Arc::clone(&self.store),
            self.executor.clone(),
            TransferConfig::default(),
            self.reconcile_policy.clone(),
        );
        if !self.use_live_mount_table {
            eng = eng.with_mount_table(self.env.mount_table.clone());
        }
        {
            let watcher_for_hook = Arc::clone(&self.watcher);
            eng = eng.with_local_write_hook(Arc::new(
                move |root_id: i64, rel_path: Option<&str>, ttl: Duration| {
                    let guard = watcher_for_hook.lock().unwrap_or_else(|e| e.into_inner());
                    match rel_path {
                        Some(rel) => guard.suppress_rel_path(root_id, rel, ttl),
                        None => guard.suppress_root(root_id, ttl),
                    }
                },
            ));
        }
        let new_engine = Arc::new(eng);

        {
            let mut a_guard = self.auth.lock().await;
            *a_guard = Some(Arc::clone(&provider));
        }
        {
            let mut e_guard = self.engine.lock().await;
            *e_guard = Some(new_engine);
        }
        {
            let mut h_guard = self.hydration.lock().await;
            *h_guard = Some(new_hydration);
        }

        let token = match provider.access_token().await {
            Ok(t) => t,
            Err(err) => {
                if !err.is_transient() {
                    let mut st = self.state.lock().await;
                    st.auth_configured = true;
                    st.auth_health = AuthHealth::NeedsReauth(err.to_string());
                    if st.recovery_issues.is_empty()
                        && st.phase != DaemonPhase::NeedsFirstRunSetup
                        && !st.paused
                    {
                        st.phase = DaemonPhase::AuthRequired;
                    }
                } else {
                    let mut st = self.state.lock().await;
                    st.auth_configured = true;
                    st.last_error = Some(err.to_string());
                }
                self.refresh_tray().await;
                return Err(("auth_failed", err.to_string()));
            }
        };

        let probe_res =
            probe_box_api_with_as_user(&effective_api_url, &token, provider.as_user_id()).await;
        let (user_name, user_login, enterprise, auth_health) = match probe_res {
            Ok(rep) => (
                Some(rep.user.name),
                Some(rep.user.login),
                rep.user.enterprise.map(|e| e.name),
                AuthHealth::Healthy,
            ),
            Err(err) => (None, None, None, AuthHealth::NeedsReauth(err.to_string())),
        };

        {
            let mut st = self.state.lock().await;
            st.auth_configured = true;
            st.auth_health = auth_health.clone();
            if st.recovery_issues.is_empty() && st.phase != DaemonPhase::NeedsFirstRunSetup {
                match (&auth_health, st.paused) {
                    (AuthHealth::NeedsReauth(_), false) => st.phase = DaemonPhase::AuthRequired,
                    (AuthHealth::Healthy, false)
                        if matches!(st.phase, DaemonPhase::AuthRequired | DaemonPhase::Error) =>
                    {
                        st.phase = DaemonPhase::Idle;
                        st.last_error = None;
                    }
                    _ => {}
                }
            }
        }
        if let Err(err) = self.sync_online_only_mounts().await {
            tracing::warn!(error = %err, "failed syncing OnlineOnly mounts after auth reload");
        }
        self.refresh_tray().await;
        let status = self.build_status().await;

        if let AuthHealth::NeedsReauth(msg) = auth_health {
            return Err(("auth_probe_failed", msg));
        }

        Ok((user_name, user_login, enterprise, status))
    }

    async fn complete_setup(
        &self,
        default_root_path: &str,
        enable_autostart: bool,
        enable_desktop_shortcut: bool,
    ) -> Result<String, (&'static str, String)> {
        let trimmed = default_root_path.trim();
        if trimmed.is_empty() {
            return Err((
                "invalid_path",
                "Default sync folder path cannot be empty".to_string(),
            ));
        }
        let target = Path::new(trimmed);
        if is_path_inside(target, self.paths.root()) {
            return Err((
                "invalid_path",
                format!(
                    "Sync folder {} cannot be inside state directory {}",
                    target.display(),
                    self.paths.root().display()
                ),
            ));
        }

        std::fs::create_dir_all(target).map_err(|e| ("io_error", e.to_string()))?;
        self.store
            .set_machine_id(&self.env.machine_id)
            .map_err(|e| ("db_error", e.to_string()))?;
        self.store
            .set_meta("default_sync_root", trimmed)
            .map_err(|e| ("db_error", e.to_string()))?;
        self.store
            .set_initialized(true)
            .map_err(|e| ("db_error", e.to_string()))?;

        if enable_autostart {
            if let Some(exec_path) = self.env.current_exec.as_deref() {
                set_autostart_enabled(&self.store, &self.env.real_user_home, exec_path, true)
                    .map_err(|e| ("autostart_failed", e.to_string()))?;
            } else {
                self.store
                    .set_autostart_enabled_meta(true)
                    .map_err(|e| ("db_error", e.to_string()))?;
            }
        } else if let Some(exec_path) = self.env.current_exec.as_deref() {
            set_autostart_enabled(&self.store, &self.env.real_user_home, exec_path, false)
                .map_err(|e| ("autostart_failed", e.to_string()))?;
        } else {
            self.store
                .set_autostart_enabled_meta(false)
                .map_err(|e| ("db_error", e.to_string()))?;
        }

        if enable_desktop_shortcut {
            if let Some(exec_path) = self.env.current_exec.as_deref() {
                set_desktop_shortcut_enabled(
                    &self.store,
                    &self.env.real_user_home,
                    exec_path,
                    true,
                )
                .map_err(|e| ("desktop_shortcut_failed", e.to_string()))?;
            } else {
                self.store
                    .set_desktop_shortcut_enabled_meta(true)
                    .map_err(|e| ("db_error", e.to_string()))?;
            }
        } else if let Some(exec_path) = self.env.current_exec.as_deref() {
            set_desktop_shortcut_enabled(&self.store, &self.env.real_user_home, exec_path, false)
                .map_err(|e| ("desktop_shortcut_failed", e.to_string()))?;
        } else {
            self.store
                .set_desktop_shortcut_enabled_meta(false)
                .map_err(|e| ("db_error", e.to_string()))?;
        }

        {
            let mut st = self.state.lock().await;
            st.recovery_issues.clear();
            st.last_error = None;
            st.phase = compute_active_phase(&st.auth_health, true, st.paused);
        }
        self.sync_watcher_from_store_async().await;
        if let Err(err) = self.sync_online_only_mounts().await {
            tracing::warn!(error = %err, "failed syncing OnlineOnly mounts after setup");
        }
        self.refresh_tray().await;
        Ok("Setup completed".to_string())
    }

    async fn list_box_folder(
        &self,
        folder_id: &str,
        marker: Option<&str>,
        limit: u64,
    ) -> Result<BoxFolderListing, (&'static str, String)> {
        let engine = self.current_engine().await.ok_or((
            "auth_missing",
            "Box authentication is not configured yet".to_string(),
        ))?;

        let page = engine
            .client
            .list_folder_items_page(folder_id, marker, None, limit.clamp(1, 500))
            .await
            .map_err(|e| ("box_api_error", e.to_string()))?;

        let roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;

        let entries = page
            .entries
            .into_iter()
            .map(|e| {
                let matched = roots.iter().find(|r| r.box_folder_id == e.id);
                BoxFolderItemDto {
                    id: e.id,
                    name: e.name,
                    item_type: e.item_type,
                    size: e.size.map(|v| v as i64),
                    modified_at: e.content_modified_at.or(e.modified_at),
                    selected_root_id: matched.map(|r| r.id),
                    sync_mode: matched.map(|r| r.sync_mode),
                }
            })
            .collect();

        Ok(BoxFolderListing {
            folder_id: folder_id.to_string(),
            entries,
            next_marker: page.next_marker,
            total_count: page.total_count,
        })
    }

    async fn upsert_sync_root(
        &self,
        box_folder_id: &str,
        name: &str,
        sync_mode: SyncMode,
        local_path: &str,
        local_override_path: Option<&str>,
    ) -> Result<RootStatusSummary, (&'static str, String)> {
        let local_p = Path::new(local_path.trim());
        if local_path.trim().is_empty() || is_path_inside(local_p, self.paths.root()) {
            return Err((
                "invalid_path",
                format!(
                    "Local sync path {} cannot be empty or inside {}",
                    local_p.display(),
                    self.paths.root().display()
                ),
            ));
        }
        if let Some(ov) = local_override_path {
            let ov_p = Path::new(ov.trim());
            if ov.trim().is_empty() || is_path_inside(ov_p, self.paths.root()) {
                return Err((
                    "invalid_path",
                    format!(
                        "Override sync path {} cannot be empty or inside {}",
                        ov_p.display(),
                        self.paths.root().display()
                    ),
                ));
            }
        }

        let desired_eff = local_override_path
            .map(str::trim)
            .map(Path::new)
            .unwrap_or(local_p);
        let existing_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;
        let existing_same = existing_roots
            .iter()
            .find(|r| r.box_folder_id == box_folder_id);
        let own_nested_child_ids: std::collections::HashSet<i64> = existing_same
            .map(|ex| {
                nested_online_only_children(&existing_roots, ex)
                    .into_iter()
                    .map(|c| c.id)
                    .collect()
            })
            .unwrap_or_default();

        if let Some(other) = existing_roots.iter().find(|other| {
            other.box_folder_id != box_folder_id
                && !own_nested_child_ids.contains(&other.id)
                && sync_root_paths_conflict(
                    sync_mode,
                    desired_eff,
                    other.sync_mode,
                    effective_sync_root_path(other),
                )
        }) {
            return Err((
                "invalid_path",
                format!(
                    "Local sync directory {} overlaps existing sync root '{}' ({})",
                    desired_eff.display(),
                    other.name,
                    effective_sync_root_path(other).display()
                ),
            ));
        }

        // Creating a NEW carved-out OnlineOnly subfolder strictly inside a local disk root MUST
        // go through `MakeSubtreeOnlineOnly` so dirty checks, dehydration, and parent exclusions run.
        if existing_same.is_none() && sync_mode == SyncMode::OnlineOnly {
            if let Some(enc) = find_enclosing_disk_root(&existing_roots, desired_eff) {
                return Err((
                    "use_make_online_only",
                    format!(
                        "Path {} is inside local sync root '{}' ({}); use Make Online-Only (0 B) (`make-online-only`) to safely dehydrate and carve out subfolders",
                        desired_eff.display(),
                        enc.name,
                        effective_sync_root_path(&enc).display()
                    ),
                ));
            }
        }

        if sync_mode == SyncMode::OnlineOnly && !probe_fuse_available() {
            return Err((
                "fuse_unavailable",
                "Online-Only mode requires Linux FUSE (/dev/fuse + fusermount3)".to_string(),
            ));
        }

        let mount_table = self.current_mount_table();
        let mut hydrate_after_switch_to_disk = false;

        let root = if let Some(existing) = self
            .store
            .get_sync_root_by_box_folder_id(box_folder_id)
            .map_err(|e| ("db_error", e.to_string()))?
        {
            let new_eff = local_override_path
                .map(str::trim)
                .unwrap_or_else(|| local_path.trim());
            let old_mode = existing.sync_mode;

            // Transition A: `ActiveTwoWay` / `LowFreqClone` -> `OnlineOnly` (verify 0 dirty files, dehydrate, clear DB)
            if old_mode == SyncMode::BackupUploadOnly && sync_mode == SyncMode::OnlineOnly {
                return Err((
                    "unsupported_mode",
                    format!(
                        "Cannot dehydrate read-only One-Way Backup folder '{}' directly to Online-Only; switch to Always Synced or Daily Archive first if you intend to replace local copies",
                        existing.name
                    ),
                ));
            }
            if old_mode != SyncMode::OnlineOnly && sync_mode == SyncMode::OnlineOnly {
                let engine = self.current_engine().await.ok_or((
                    "auth_missing",
                    "Box authentication is required before switching to Online-Only mode"
                        .to_string(),
                ))?;
                // Pre-check zero dirty local files BEFORE detaching watches or modifying disk.
                let dirty_paths = engine
                    .find_dirty_local_paths_for_root(&existing)
                    .map_err(|e| ("mode_switch_failed", e.to_string()))?;
                if !dirty_paths.is_empty() {
                    return Err((
                        "dirty_local_edits",
                        format!(
                            "Cannot switch '{}' to Online-Only while {} unsynced local file(s) exist: {}",
                            existing.name,
                            dirty_paths.len(),
                            dirty_paths.join(", ")
                        ),
                    ));
                }

                // Also verify zero open writers or dirty staging files inside any nested carved-out
                // OnlineOnly children before collapsing them into the parent OnlineOnly mount.
                let nested_children = nested_online_only_children(&existing_roots, &existing);
                for child in &nested_children {
                    if let Some(hyd) = self.current_hydration().await {
                        if hyd.has_open_writers_for_root(child.id) {
                            return Err((
                                "dirty_local_edits",
                                format!(
                                    "Cannot switch '{}' to Online-Only while files in '{}' are open for writing",
                                    existing.name, child.name
                                ),
                            ));
                        }
                    }
                    let child_dirty = self
                        .store
                        .list_dirty_staging_for_root(child.id)
                        .map_err(|e| ("db_error", e.to_string()))?;
                    if !child_dirty.is_empty() {
                        let paths: Vec<String> =
                            child_dirty.into_iter().map(|r| r.rel_path).collect();
                        return Err((
                            "dirty_local_edits",
                            format!(
                                "Cannot switch '{}' to Online-Only while '{}' has {} unsynced staged file(s): {}",
                                existing.name,
                                child.name,
                                paths.len(),
                                paths.join(", ")
                            ),
                        ));
                    }
                }

                // Detach `inotify` watch on this root before dehydrating local disk.
                if let Ok(all_roots) = self.store.list_sync_roots() {
                    let filtered: Vec<SyncRoot> = all_roots
                        .into_iter()
                        .filter(|r| r.id != existing.id)
                        .collect();
                    let ex_map = load_exclusions_by_root(&self.store, &filtered);
                    let mut w_guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = w_guard.sync_roots_with_exclusions(&filtered, &ex_map);
                }

                // Unmount & remove now-redundant nested carved-out OnlineOnly children deepest-first.
                let parent_eff = effective_sync_root_path(&existing).to_path_buf();
                for child in &nested_children {
                    self.ensure_unmounted_root(child.id, effective_sync_root_path(child))
                        .await?;
                    self.cleanup_pinned_disk_files_for_root(child.id, None);
                    self.cleanup_staging_disk_files_for_root(child.id, None);
                    if let Some(rel) =
                        relative_subpath_str(&parent_eff, effective_sync_root_path(child))
                    {
                        let _ = self.store.remove_exclusion_rule_by_key(
                            existing.id,
                            ExclusionRuleType::RelPath,
                            &rel,
                        );
                    }
                    let _ = self.store.remove_exclusion_rule_by_key(
                        existing.id,
                        ExclusionRuleType::BoxItemId,
                        &child.box_folder_id,
                    );
                    let _ = self.store.deselect_sync_root(child.id);
                }

                engine
                    .dehydrate_clean_root_for_online_only(&existing)
                    .map_err(|e| ("mode_switch_failed", e.to_string()))?;
            }

            // Transition B: `OnlineOnly` -> `ActiveTwoWay` / `LowFreqClone` (verify 0 dirty staging files, unmount FUSE, hydrate)
            if old_mode == SyncMode::OnlineOnly && sync_mode != SyncMode::OnlineOnly {
                if let Some(hyd) = self.current_hydration().await {
                    if hyd.has_open_writers_for_root(existing.id) {
                        return Err((
                            "dirty_local_edits",
                            format!(
                                "Cannot switch '{}' from Online-Only while files are open for writing",
                                existing.name
                            ),
                        ));
                    }
                }
                let dirty_rows = self
                    .store
                    .list_dirty_staging_for_root(existing.id)
                    .map_err(|e| ("db_error", e.to_string()))?;
                if !dirty_rows.is_empty() {
                    let dirty_paths: Vec<String> =
                        dirty_rows.into_iter().map(|r| r.rel_path).collect();
                    return Err((
                        "dirty_local_edits",
                        format!(
                            "Cannot switch '{}' from Online-Only while {} unsynced staged file(s) exist: {}",
                            existing.name,
                            dirty_paths.len(),
                            dirty_paths.join(", ")
                        ),
                    ));
                }

                self.ensure_unmounted_root(existing.id, effective_sync_root_path(&existing))
                    .await?;
                self.cleanup_pinned_disk_files_for_root(existing.id, None);
                let _ = self.store.delete_pinned_items_by_prefix(existing.id, "");
                let _ = self.store.reclaim_space();
                hydrate_after_switch_to_disk = true;
            } else if old_mode == SyncMode::OnlineOnly
                && sync_mode == SyncMode::OnlineOnly
                && effective_sync_root_path(&existing) != Path::new(new_eff)
            {
                if let Some(hyd) = self.current_hydration().await {
                    if hyd.has_open_writers_for_root(existing.id) {
                        return Err((
                            "busy",
                            "Cannot move Online-Only folder while files are open for writing"
                                .to_string(),
                        ));
                    }
                }
                self.ensure_unmounted_root(existing.id, effective_sync_root_path(&existing))
                    .await?;
            }

            // If relocating a disk root via UpsertSyncRoot, verify zero open writers and unmount
            // any nested carved-out OnlineOnly children deepest-first BEFORE moving local files!
            let moving_disk_root = old_mode != SyncMode::OnlineOnly
                && sync_mode != SyncMode::OnlineOnly
                && normalize_lexical_path(effective_sync_root_path(&existing))
                    != normalize_lexical_path(Path::new(new_eff));
            if moving_disk_root {
                let nested_children = nested_online_only_children(&existing_roots, &existing);
                if let Some(hyd) = self.current_hydration().await {
                    for child in &nested_children {
                        if hyd.has_open_writers_for_root(child.id) {
                            return Err((
                                "busy",
                                format!(
                                    "Cannot move '{}' while Online-Only subfolder '{}' has files open for writing",
                                    existing.name, child.name
                                ),
                            ));
                        }
                    }
                }
                for child in &nested_children {
                    self.ensure_unmounted_root(child.id, effective_sync_root_path(child))
                        .await?;
                }
            }

            if !existing.enabled {
                self.store
                    .set_sync_root_enabled(existing.id, true)
                    .map_err(|e| ("db_error", e.to_string()))?;
            }
            let updated_mode = self
                .store
                .update_sync_root_mode(existing.id, sync_mode)
                .map_err(|e| ("db_error", e.to_string()))?;
            if sync_mode == SyncMode::BackupUploadOnly {
                let marker = RootMarker {
                    version: 1,
                    uuid: updated_mode.root_marker_uuid.clone(),
                    box_folder_id: updated_mode.box_folder_id.clone(),
                    created_at: format_utc(Utc::now()),
                };
                write_detached_backup_marker(self.paths.root(), Path::new(new_eff), &marker)
                    .map_err(|e| ("root_update_failed", e.to_string()))?;
            }
            let path_changed = effective_sync_root_path(&updated_mode) != Path::new(new_eff);
            if old_mode != sync_mode || path_changed {
                clear_backup_scan_checkpoint(&self.store, updated_mode.id);
            }
            if path_changed {
                match move_sync_root_local_dir(
                    &self.store,
                    &mount_table,
                    &self.paths,
                    updated_mode.id,
                    Path::new(new_eff),
                    local_override_path.is_some(),
                    !matches!(old_mode, SyncMode::OnlineOnly | SyncMode::BackupUploadOnly)
                        && sync_mode != SyncMode::BackupUploadOnly,
                ) {
                    Ok(moved) => moved,
                    Err(e) => {
                        let _ = self.sync_online_only_mounts().await;
                        return Err(("root_update_failed", e.to_string()));
                    }
                }
            } else {
                updated_mode
            }
        } else {
            openboxsync_core::startup::initialize_sync_root(
                &self.store,
                &mount_table,
                box_folder_id,
                name,
                sync_mode,
                local_p,
                local_override_path.map(|s| PathBuf::from(s.trim())),
            )
            .map_err(|e| ("root_init_failed", e.to_string()))?
        };

        // Keep multi-root Box subtrees mutually disjoint so an ancestor root (such as Box Root "0")
        // and a separately mapped child root (e.g., on an external drive) never compete over `box_id`s:
        if box_folder_id == "0" {
            for other in &existing_roots {
                if other.id != root.id && other.box_folder_id != "0" {
                    let _ = self.store.add_exclusion_rule(
                        root.id,
                        ExclusionRuleType::BoxItemId,
                        &other.box_folder_id,
                    );
                }
            }
        } else {
            let tracked_in_ancestor = self
                .store
                .get_tracked_item_by_box_id(box_folder_id)
                .ok()
                .flatten();
            for other in &existing_roots {
                if other.id == root.id {
                    continue;
                }
                let is_box_root = other.box_folder_id == "0";
                let tracked_rel_in_other = tracked_in_ancestor
                    .as_ref()
                    .filter(|t| t.sync_root_id == other.id)
                    .map(|t| t.rel_path.as_str());
                if is_box_root || tracked_rel_in_other.is_some() {
                    let _ = self.store.add_exclusion_rule(
                        other.id,
                        ExclusionRuleType::BoxItemId,
                        box_folder_id,
                    );
                    if let Some(rel_pfx) = tracked_rel_in_other {
                        let _ = self.store.add_exclusion_rule(
                            other.id,
                            ExclusionRuleType::RelPath,
                            rel_pfx,
                        );
                        let _ = self.store.deselect_subtree(other.id, rel_pfx);
                    }
                }
            }
        }

        // If the user already authenticated with Box and adds a sync folder directly from the
        // `Folders` tab before clicking "Finish Setup", auto-complete initialization so syncing
        // activates immediately instead of remaining stuck in `NeedsFirstRunSetup`.
        if !self.store.is_initialized().unwrap_or(false) && self.current_auth().await.is_some() {
            if self.store.machine_id().ok().flatten().is_none() {
                let _ = self.store.set_machine_id(&self.env.machine_id);
            }
            if self.store.set_initialized(true).is_ok() {
                let mut st = self.state.lock().await;
                if st.recovery_issues.is_empty() && st.phase == DaemonPhase::NeedsFirstRunSetup {
                    st.phase = compute_active_phase(&st.auth_health, true, st.paused);
                }
            }
        }

        if hydrate_after_switch_to_disk {
            if let Ok(engine) = self.ensure_sync_allowed().await {
                let rep = engine
                    .reconcile_and_sync_root(&root, false)
                    .await
                    .map_err(|e| ("hydrate_failed", e.to_string()))?;
                self.process_sync_report(root.id, rep).await;
            }
        }

        self.sync_watcher_from_store_async().await;
        self.sync_online_only_mounts()
            .await
            .map_err(|e| ("fuse_mount_failed", e.to_string()))?;
        let _ = self.reconcile_circuit_breaker_state().await;
        self.refresh_tray().await;
        let current_root = self
            .store
            .get_sync_root(root.id)
            .ok()
            .flatten()
            .unwrap_or(root);
        let watched_ids = self.watched_root_ids();
        Ok(self.root_summary_for(&current_root, &watched_ids))
    }

    async fn move_sync_root(
        &self,
        root_id: i64,
        new_path: &str,
        as_override: bool,
        move_existing_files: bool,
    ) -> Result<RootStatusSummary, (&'static str, String)> {
        let trimmed = new_path.trim();
        if trimmed.is_empty() {
            return Err((
                "invalid_path",
                "Destination path cannot be empty".to_string(),
            ));
        }

        let existing = self
            .store
            .get_sync_root(root_id)
            .map_err(|e| ("db_error", e.to_string()))?
            .ok_or(("not_found", format!("Sync root {root_id} not found")))?;
        let all_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;
        let nested_children = nested_online_only_children(&all_roots, &existing);

        // Verify zero open writers on this root (if OnlineOnly) and ALL nested carved-out children
        // BEFORE unmounting anything.
        if let Some(hyd) = self.current_hydration().await {
            if existing.sync_mode == SyncMode::OnlineOnly && hyd.has_open_writers_for_root(root_id)
            {
                return Err((
                    "busy",
                    "Cannot move Online-Only folder while files are open for writing".to_string(),
                ));
            }
            for child in &nested_children {
                if hyd.has_open_writers_for_root(child.id) {
                    return Err((
                        "busy",
                        format!(
                            "Cannot move '{}' while Online-Only subfolder '{}' has files open for writing",
                            existing.name, child.name
                        ),
                    ));
                }
            }
        }

        // Unmount nested carved-out OnlineOnly child roots deepest-first, then `existing` if OnlineOnly.
        for child in &nested_children {
            if let Err(err) = self
                .ensure_unmounted_root(child.id, effective_sync_root_path(child))
                .await
            {
                let _ = self.sync_online_only_mounts().await;
                return Err(err);
            }
        }
        if existing.sync_mode == SyncMode::OnlineOnly {
            if let Err(err) = self
                .ensure_unmounted_root(root_id, effective_sync_root_path(&existing))
                .await
            {
                let _ = self.sync_online_only_mounts().await;
                return Err(err);
            }
        }

        let mount_table = self.current_mount_table();
        let updated = match move_sync_root_local_dir(
            &self.store,
            &mount_table,
            &self.paths,
            root_id,
            Path::new(trimmed),
            as_override,
            move_existing_files,
        ) {
            Ok(updated) => updated,
            Err(e) => {
                // Rollback: re-mount any OnlineOnly mounts at their original paths on failure.
                let _ = self.sync_online_only_mounts().await;
                return Err(("move_root_failed", e.to_string()));
            }
        };

        clear_backup_scan_checkpoint(&self.store, updated.id);
        self.sync_watcher_from_store_async().await;
        if let Err(err) = self.sync_online_only_mounts().await {
            return Err(("fuse_mount_failed", err.to_string()));
        }
        let _ = self.reconcile_circuit_breaker_state().await;
        self.refresh_tray().await;
        let watched_ids = self.watched_root_ids();
        Ok(self.root_summary_for(&updated, &watched_ids))
    }

    async fn deselect_sync_root(
        &self,
        root_id: i64,
        dirty_policy: DeselectDirtyPolicy,
        delete_local_files: bool,
    ) -> Result<DeselectIpcOutcome, (&'static str, String)> {
        let root = self
            .store
            .get_sync_root(root_id)
            .map_err(|e| ("db_error", e.to_string()))?
            .ok_or(("not_found", format!("Sync root {root_id} not found")))?;

        if root.sync_mode == SyncMode::OnlineOnly {
            if let Some(hyd) = self.current_hydration().await {
                if hyd.has_open_writers_for_root(root_id) {
                    return Err((
                        "busy",
                        format!(
                            "Cannot deselect Online-Only folder '{}' while files are open for writing",
                            root.name
                        ),
                    ));
                }
            }
            if let Some(outcome) = self
                .handle_online_only_dirty_before_deselect(root.id, &root.name, "", dirty_policy)
                .await?
            {
                return Ok(outcome);
            }
            self.ensure_unmounted_root(root_id, effective_sync_root_path(&root))
                .await?;
            self.cleanup_pinned_disk_files_for_root(root_id, None);
            self.cleanup_staging_disk_files_for_root(root_id, None);

            if delete_local_files {
                let root_dir = effective_sync_root_path(&root);
                if root_dir.is_dir() {
                    if let Ok(meta) = std::fs::symlink_metadata(root_dir) {
                        if !meta.file_type().is_symlink() {
                            unlink_local_path(root_dir).map_err(|e| ("io_error", e.to_string()))?;
                        }
                    }
                }
            }
            let report = self
                .store
                .deselect_sync_root(root_id)
                .map_err(|e| ("db_error", e.to_string()))?;
            self.sync_watcher_from_store_async().await;
            let _ = self.reconcile_circuit_breaker_state().await;
            self.refresh_tray().await;
            return Ok(DeselectIpcOutcome::Done(format!(
                "Deselected '{}' ({} item(s) removed, {} DB page(s) reclaimed)",
                root.name, report.deleted_items, report.reclaimed_pages
            )));
        }

        // Check nested carved-out OnlineOnly child roots BEFORE unmounting or deleting parent disk files.
        let all_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;
        let nested_children = nested_online_only_children(&all_roots, &root);

        if let Some(hyd) = self.current_hydration().await {
            for child in &nested_children {
                if hyd.has_open_writers_for_root(child.id) {
                    return Err((
                        "busy",
                        format!(
                            "Cannot deselect '{}' while Online-Only subfolder '{}' has files open for writing",
                            root.name, child.name
                        ),
                    ));
                }
            }
        }
        for child in &nested_children {
            if let Some(outcome) = self
                .handle_online_only_dirty_before_deselect(child.id, &child.name, "", dirty_policy)
                .await?
            {
                return Ok(outcome);
            }
        }

        // If `AbortIfDirty` and deleting local files, check the parent's local dirty edits BEFORE
        // tearing down nested OnlineOnly child mounts so an abort leaves children intact.
        if delete_local_files && dirty_policy == DeselectDirtyPolicy::AbortIfDirty {
            if let Some(engine) = self.current_engine().await {
                let dirty_parent = engine
                    .find_dirty_local_paths_for_deselect_root(&root)
                    .map_err(|e| ("deselect_failed", e.to_string()))?;
                if !dirty_parent.is_empty() {
                    return Ok(DeselectIpcOutcome::DirtyBlocked {
                        rel_path_prefix: root.name.clone(),
                        dirty_paths: dirty_parent,
                    });
                }
            }
        }

        // Unmount nested carved-out OnlineOnly children deepest-first BEFORE `deselect_root_strict`
        // deletes the parent directory — but keep their SQLite rows intact until parent deselect
        // succeeds so any upload/marker failure can cleanly remount them!
        for child in &nested_children {
            if let Err(err) = self
                .ensure_unmounted_root(child.id, effective_sync_root_path(child))
                .await
            {
                let _ = self.sync_online_only_mounts().await;
                return Err(err);
            }
        }

        let report = if let Some(engine) = self.current_engine().await {
            match engine
                .deselect_root_strict(&root, dirty_policy, delete_local_files)
                .await
            {
                Ok(rep) => rep,
                Err(ReconcileError::DirtyLocalEdits {
                    rel_path_prefix,
                    dirty_paths,
                }) => {
                    let _ = self.sync_online_only_mounts().await;
                    return Ok(DeselectIpcOutcome::DirtyBlocked {
                        rel_path_prefix,
                        dirty_paths,
                    });
                }
                Err(err) => {
                    let _ = self.sync_online_only_mounts().await;
                    return Err(("deselect_failed", err.to_string()));
                }
            }
        } else {
            if delete_local_files {
                let root_dir = effective_sync_root_path(&root);
                if root_dir.is_dir() {
                    if let Ok(meta) = std::fs::symlink_metadata(root_dir) {
                        if !meta.file_type().is_symlink() {
                            if let Err(e) = unlink_local_path(root_dir) {
                                let _ = self.sync_online_only_mounts().await;
                                return Err(("io_error", e.to_string()));
                            }
                        }
                    }
                }
            }
            match self.store.deselect_sync_root(root_id) {
                Ok(rep) => rep,
                Err(e) => {
                    let _ = self.sync_online_only_mounts().await;
                    return Err(("db_error", e.to_string()));
                }
            }
        };

        // Now that the parent root deselect succeeded, remove nested child SQLite rows & cache files.
        for child in &nested_children {
            self.cleanup_pinned_disk_files_for_root(child.id, None);
            self.cleanup_staging_disk_files_for_root(child.id, None);
            let _ = self.store.deselect_sync_root(child.id);
        }

        self.sync_watcher_from_store_async().await;
        let _ = self.sync_online_only_mounts().await;
        let _ = self.reconcile_circuit_breaker_state().await;
        self.refresh_tray().await;
        Ok(DeselectIpcOutcome::Done(format!(
            "Deselected '{}' ({} item(s) removed, {} DB page(s) reclaimed)",
            root.name, report.deleted_items, report.reclaimed_pages
        )))
    }

    async fn deselect_subtree(
        &self,
        root_id: i64,
        rel_path_prefix: &str,
        dirty_policy: DeselectDirtyPolicy,
    ) -> Result<DeselectIpcOutcome, (&'static str, String)> {
        let engine = self.current_engine().await.ok_or((
            "auth_missing",
            "Box authentication is not configured yet".to_string(),
        ))?;
        let root = self
            .store
            .get_sync_root(root_id)
            .map_err(|e| ("db_error", e.to_string()))?
            .ok_or(("not_found", format!("Sync root {root_id} not found")))?;

        if root.sync_mode == SyncMode::OnlineOnly {
            let trimmed = rel_path_prefix.trim_matches('/');
            if trimmed.is_empty() {
                return Err((
                    "invalid_prefix",
                    "Subtree prefix cannot be empty".to_string(),
                ));
            }
            if let Some(outcome) = self
                .handle_online_only_dirty_before_deselect(root.id, trimmed, trimmed, dirty_policy)
                .await?
            {
                return Ok(outcome);
            }
            self.cleanup_pinned_disk_files_for_root(root.id, Some(trimmed));
            self.cleanup_staging_disk_files_for_root(root.id, Some(trimmed));
            if let Some(engine) = self.current_engine().await {
                if let Ok((entry, _)) =
                    resolve_remote_entry_by_rel_path(&engine.client, &root.box_folder_id, trimmed)
                        .await
                {
                    let _ = self.store.add_exclusion_rule(
                        root.id,
                        ExclusionRuleType::BoxItemId,
                        &entry.id,
                    );
                }
            }
            self.store
                .add_exclusion_rule(root.id, ExclusionRuleType::RelPath, trimmed)
                .map_err(|e| ("db_error", e.to_string()))?;
            let rep = self
                .store
                .deselect_subtree(root.id, trimmed)
                .map_err(|e| ("db_error", e.to_string()))?;
            let _ = self.store.reclaim_space();
            let _ = self.store.log_activity(&NewActivityEntry {
                level: ActivityLevel::Info,
                category: "subtree_deselected".to_string(),
                sync_root_id: Some(root.id),
                box_id: None,
                rel_path: Some(trimmed.to_string()),
                message: format!(
                    "Skipped '{}' inside '{}' ({} item(s) cleared, {} DB page(s) reclaimed)",
                    trimmed, root.name, rep.deleted_items, rep.reclaimed_pages
                ),
                details_json: None,
            });
            self.mount_manager
                .invalidate_for_ignore_change(Some(root.id))
                .await;
            self.notify_badge_epoch_for_paths(&[effective_sync_root_path(&root).join(trimmed)]);
            let _ = self.reconcile_circuit_breaker_state().await;
            self.refresh_tray().await;
            return Ok(DeselectIpcOutcome::Done(format!(
                "Skipped '{}' ({} item(s) removed, {} DB page(s) reclaimed)",
                trimmed, rep.deleted_items, rep.reclaimed_pages
            )));
        }

        // Unmount & remove any nested carved-out OnlineOnly roots inside `rel_path_prefix` deepest-first.
        let trimmed = normalize_rel_path(rel_path_prefix);
        let mut nested_under_subtree: Vec<SyncRoot> = Vec::new();
        if !trimmed.is_empty() {
            let target_dir = effective_sync_root_path(&root).join(&trimmed);
            let all_roots = self
                .store
                .list_sync_roots()
                .map_err(|e| ("db_error", e.to_string()))?;
            nested_under_subtree = nested_online_only_children(&all_roots, &root)
                .into_iter()
                .filter(|child| is_path_inside(effective_sync_root_path(child), &target_dir))
                .collect();

            if !nested_under_subtree.is_empty() {
                if let Some(hyd) = self.current_hydration().await {
                    for child in &nested_under_subtree {
                        if hyd.has_open_writers_for_root(child.id) {
                            return Err((
                                "busy",
                                format!(
                                    "Cannot deselect '{}' while Online-Only subfolder '{}' has files open for writing",
                                    trimmed, child.name
                                ),
                            ));
                        }
                    }
                }
                for child in &nested_under_subtree {
                    if let Some(outcome) = self
                        .handle_online_only_dirty_before_deselect(
                            child.id,
                            &child.name,
                            "",
                            dirty_policy,
                        )
                        .await?
                    {
                        return Ok(outcome);
                    }
                }
                if dirty_policy == DeselectDirtyPolicy::AbortIfDirty {
                    let dirty_sub = engine
                        .find_dirty_local_paths_for_deselect_subtree(&root, &trimmed)
                        .map_err(|e| ("deselect_failed", e.to_string()))?;
                    if !dirty_sub.is_empty() {
                        return Ok(DeselectIpcOutcome::DirtyBlocked {
                            rel_path_prefix: trimmed,
                            dirty_paths: dirty_sub,
                        });
                    }
                }
                for child in &nested_under_subtree {
                    if let Err(err) = self
                        .ensure_unmounted_root(child.id, effective_sync_root_path(child))
                        .await
                    {
                        let _ = self.sync_online_only_mounts().await;
                        return Err(err);
                    }
                }
            }
        }

        let parent_eff = effective_sync_root_path(&root).to_path_buf();
        // Suppress parent `inotify` briefly BEFORE unlinking so removing clean local copies never
        // triggers a spurious debounced reconcile pass on the skipped file/folder.
        {
            let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            guard.suppress_root(root.id, Duration::from_secs(3));
        }
        match engine
            .deselect_subtree_strict(&root, rel_path_prefix, dirty_policy)
            .await
        {
            Ok(rep) => {
                // Clean up nested child OnlineOnly SQLite rows, cache files, and stale child exclusions.
                for child in &nested_under_subtree {
                    self.cleanup_pinned_disk_files_for_root(child.id, None);
                    self.cleanup_staging_disk_files_for_root(child.id, None);
                    if let Some(child_rel) =
                        relative_subpath_str(&parent_eff, effective_sync_root_path(child))
                    {
                        let child_rel_norm = normalize_rel_path(&child_rel);
                        if child_rel_norm != trimmed {
                            let _ = self.store.remove_exclusion_rule_by_key(
                                root.id,
                                ExclusionRuleType::RelPath,
                                &child_rel_norm,
                            );
                        }
                    }
                    let _ = self.store.remove_exclusion_rule_by_key(
                        root.id,
                        ExclusionRuleType::BoxItemId,
                        &child.box_folder_id,
                    );
                    let _ = self.store.deselect_sync_root(child.id);
                }
                self.sync_watcher_root_unwatch_async(root.id).await;
                let _ = self.store.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Info,
                    category: "subtree_deselected".to_string(),
                    sync_root_id: Some(root.id),
                    box_id: None,
                    rel_path: (!trimmed.is_empty()).then_some(trimmed.clone()),
                    message: format!(
                        "Skipped '{}' inside '{}' ({} item(s) cleared, {} DB page(s) reclaimed)",
                        rel_path_prefix, root.name, rep.deleted_items, rep.reclaimed_pages
                    ),
                    details_json: None,
                });
                let _ = self.reconcile_circuit_breaker_state().await;
                self.refresh_tray().await;
                Ok(DeselectIpcOutcome::Done(format!(
                    "Skipped '{}' ({} item(s) removed, {} DB page(s) reclaimed)",
                    rel_path_prefix, rep.deleted_items, rep.reclaimed_pages
                )))
            }
            Err(ReconcileError::DirtyLocalEdits {
                rel_path_prefix,
                dirty_paths,
            }) => {
                let _ = self.sync_online_only_mounts().await;
                Ok(DeselectIpcOutcome::DirtyBlocked {
                    rel_path_prefix,
                    dirty_paths,
                })
            }
            Err(err) => {
                let _ = self.sync_online_only_mounts().await;
                Err(("deselect_failed", err.to_string()))
            }
        }
    }

    async fn include_subtree(
        &self,
        root_id: i64,
        rel_path_prefix: &str,
        box_item_id: Option<&str>,
        hydrate: bool,
    ) -> Result<String, (&'static str, String)> {
        let root = self
            .store
            .get_sync_root(root_id)
            .map_err(|e| ("db_error", e.to_string()))?
            .ok_or(("not_found", format!("Sync root {root_id} not found")))?;

        let trimmed = normalize_rel_path(rel_path_prefix);
        let explicit_box_id = box_item_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if trimmed.is_empty() && explicit_box_id.is_none() {
            return Err((
                "invalid_prefix",
                "Subtree path or Box item ID is required to re-include an excluded folder"
                    .to_string(),
            ));
        }

        let all_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;

        // Never remove parent exclusions belonging to an active nested carved-out OnlineOnly mount
        // (those must go through `RestoreSubtreeLocal` so unmount & marker cleanup happen cleanly).
        if !trimmed.is_empty() {
            let parent_eff = effective_sync_root_path(&root);
            for child in nested_online_only_children(&all_roots, &root) {
                if let Some(child_rel) =
                    relative_subpath_str(parent_eff, effective_sync_root_path(&child))
                {
                    if normalize_rel_path(&child_rel) == trimmed {
                        return Err((
                            "use_restore_local",
                            format!(
                                "'{}' is mounted as an Online-Only carve-out; use 'Restore Local Sync' instead.",
                                trimmed
                            ),
                        ));
                    }
                }
            }
        }

        let existing_rules = self
            .store
            .list_exclusion_rules(root.id)
            .map_err(|e| ("db_error", e.to_string()))?;
        let has_any_box_id_rules = existing_rules
            .iter()
            .any(|r| r.rule_type == ExclusionRuleType::BoxItemId);

        let mut resolved_box_id = explicit_box_id;
        if resolved_box_id.is_none() && !trimmed.is_empty() && has_any_box_id_rules {
            if let Some(engine) = self.current_engine().await {
                if let Ok((entry, _)) =
                    resolve_remote_entry_by_rel_path(&engine.client, &root.box_folder_id, &trimmed)
                        .await
                {
                    resolved_box_id = Some(entry.id);
                }
            }
        }

        if let Some(ref bid) = resolved_box_id {
            if let Some(other) = all_roots
                .iter()
                .find(|other| other.id != root.id && other.box_folder_id == *bid)
            {
                return Err((
                    "already_separate_root",
                    format!(
                        "Box folder '{}' is already synced as separate root '{}' ({}); deselect or restore it there instead.",
                        if trimmed.is_empty() { bid.as_str() } else { trimmed.as_str() },
                        other.name,
                        effective_sync_root_path(other).display()
                    ),
                ));
            }
        }

        let mut removed = 0usize;
        for rule in &existing_rules {
            let matches = match rule.rule_type {
                ExclusionRuleType::RelPath => {
                    !trimmed.is_empty() && normalize_rel_path(&rule.pattern) == trimmed
                }
                ExclusionRuleType::BoxItemId => {
                    resolved_box_id.as_deref() == Some(rule.pattern.trim())
                }
                ExclusionRuleType::Glob => false,
            };
            if matches
                && self
                    .store
                    .remove_exclusion_rule(rule.id)
                    .map_err(|e| ("db_error", e.to_string()))?
            {
                removed += 1;
            }
        }

        // Fallback: if `BoxItemId` matched and `RelPath` differed only by letter case, clear it too.
        if removed > 0 && !trimmed.is_empty() && resolved_box_id.is_some() {
            let trimmed_lower = trimmed.to_lowercase();
            for rule in &existing_rules {
                if rule.rule_type == ExclusionRuleType::RelPath {
                    let norm = normalize_rel_path(&rule.pattern);
                    if norm != trimmed && norm.to_lowercase() == trimmed_lower {
                        if let Ok(true) = self.store.remove_exclusion_rule(rule.id) {
                            removed += 1;
                        }
                    }
                }
            }
        }

        self.sync_watcher_root_watch_subtree_async(root.id, &trimmed)
            .await;
        if root.sync_mode == SyncMode::OnlineOnly {
            self.mount_manager
                .invalidate_for_ignore_change(Some(root.id))
                .await;
        }
        self.notify_badge_epoch_for_paths(&[effective_sync_root_path(&root).join(&trimmed)]);
        let label = if trimmed.is_empty() {
            resolved_box_id
                .clone()
                .unwrap_or_else(|| "folder".to_string())
        } else {
            trimmed.clone()
        };

        let mut hydrate_suffix = String::new();
        if hydrate && root.sync_mode != SyncMode::OnlineOnly && !trimmed.is_empty() {
            match self.ensure_sync_allowed().await {
                Ok(engine) => {
                    self.set_syncing_phase(true).await;
                    {
                        let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
                        guard.suppress_root(root.id, Duration::from_secs(3));
                    }
                    let scan_local = root.sync_mode.uses_inotify();
                    let hydrate_res = engine
                        .reconcile_subtree_from_box(&root, &trimmed, scan_local)
                        .await;
                    match hydrate_res {
                        Ok(rep) => {
                            let actions = self.process_sync_report(root.id, rep).await;
                            self.sync_watcher_root_watch_subtree_async(root.id, &trimmed)
                                .await;
                            self.finish_sync_cycle().await;
                            hydrate_suffix = if actions == 0 {
                                " and verified up to date".to_string()
                            } else {
                                format!(
                                    " and synced {actions} item{}",
                                    if actions == 1 { "" } else { "s" }
                                )
                            };
                        }
                        Err(err) => {
                            self.record_sync_error(err.to_string()).await;
                            self.finish_sync_cycle().await;
                            return Err(("hydrate_failed", err.to_string()));
                        }
                    }
                }
                Err(_) => {
                    hydrate_suffix =
                        " (sync paused — will download automatically when resumed)".to_string();
                }
            }
        }

        let _ = self.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Info,
            category: "subtree_included".to_string(),
            sync_root_id: Some(root.id),
            box_id: resolved_box_id,
            rel_path: (!trimmed.is_empty()).then_some(trimmed.clone()),
            message: format!(
                "Re-included '{}' inside '{}' ({removed} exclusion rule(s) removed){hydrate_suffix}",
                label, root.name
            ),
            details_json: None,
        });
        self.refresh_tray().await;
        Ok(format!(
            "Re-included '{}' in '{}' ({removed} exclusion rule(s) removed){hydrate_suffix}",
            label, root.name
        ))
    }

    async fn handle_online_only_dirty_before_deselect(
        &self,
        root_id: i64,
        label: &str,
        prefix: &str,
        dirty_policy: DeselectDirtyPolicy,
    ) -> Result<Option<DeselectIpcOutcome>, (&'static str, String)> {
        let dirty_rows = self
            .store
            .list_dirty_staging_by_prefix(root_id, prefix)
            .map_err(|e| ("db_error", e.to_string()))?;
        if dirty_rows.is_empty() {
            return Ok(None);
        }

        match dirty_policy {
            DeselectDirtyPolicy::AbortIfDirty => Ok(Some(DeselectIpcOutcome::DirtyBlocked {
                rel_path_prefix: label.to_string(),
                dirty_paths: dirty_rows.into_iter().map(|r| r.rel_path).collect(),
            })),
            DeselectDirtyPolicy::UploadDirtyThenRemove => {
                let hyd = self.current_hydration().await.ok_or((
                    "auth_missing",
                    "Box authentication is required to upload dirty edits before deselect"
                        .to_string(),
                ))?;
                for d in &dirty_rows {
                    hyd.flush_dirty_file(root_id, &d.rel_path)
                        .await
                        .map_err(|e| ("deselect_upload_failed", e.to_string()))?;
                }
                self.mount_manager.invalidate_root(root_id).await;
                let remaining = self
                    .store
                    .list_dirty_staging_by_prefix(root_id, prefix)
                    .map_err(|e| ("db_error", e.to_string()))?;
                if !remaining.is_empty() {
                    return Ok(Some(DeselectIpcOutcome::DirtyBlocked {
                        rel_path_prefix: label.to_string(),
                        dirty_paths: remaining.into_iter().map(|r| r.rel_path).collect(),
                    }));
                }
                Ok(None)
            }
            DeselectDirtyPolicy::DiscardLocalEdits => Ok(None),
        }
    }

    fn cleanup_pinned_disk_files_for_root(&self, root_id: i64, prefix: Option<&str>) {
        let Ok(pins) = self.store.list_pinned_items_for_root(root_id) else {
            return;
        };
        for pin in pins {
            let matches = match prefix {
                None => true,
                Some(pfx) => {
                    pin.rel_path == pfx
                        || pin
                            .rel_path
                            .strip_prefix(pfx)
                            .is_some_and(|rest| rest.starts_with('/'))
                }
            };
            if matches {
                if let Some(ref p_str) = pin.pinned_path {
                    let _ = std::fs::remove_file(p_str);
                }
            }
        }
    }

    fn cleanup_staging_disk_files_for_root(&self, root_id: i64, prefix: Option<&str>) {
        let rows = match prefix {
            Some(pfx) => self.store.list_dirty_staging_by_prefix(root_id, pfx),
            None => self.store.list_dirty_staging_for_root(root_id),
        };
        if let Ok(list) = rows {
            for r in list {
                let _ = std::fs::remove_file(&r.staging_path);
            }
        }
    }

    async fn resolve_conflict(
        &self,
        box_id: &str,
        choice: openboxsync_core::reconciler::ConflictResolutionChoice,
    ) -> Result<String, (&'static str, String)> {
        let engine = self.current_engine().await.ok_or((
            "auth_missing",
            "Box authentication is not configured yet".to_string(),
        ))?;
        let item = self
            .store
            .get_tracked_item_by_box_id(box_id)
            .map_err(|e| ("db_error", e.to_string()))?
            .ok_or(("not_found", format!("Conflict item {box_id} not found")))?;
        let root = self
            .store
            .get_sync_root(item.sync_root_id)
            .map_err(|e| ("db_error", e.to_string()))?
            .ok_or((
                "not_found",
                format!("Sync root {} not found", item.sync_root_id),
            ))?;

        let updated = engine
            .resolve_large_conflict(&root, box_id, choice)
            .await
            .map_err(|e| ("conflict_resolve_failed", e.to_string()))?;
        self.refresh_tray().await;
        Ok(format!(
            "Resolved conflict for '{}' ({choice:?})",
            updated.rel_path
        ))
    }

    async fn ensure_active_roots_watched_if_missing(&self) {
        let needs_sync = {
            let watched: std::collections::HashSet<i64> =
                self.watched_root_ids().into_iter().collect();
            self.store
                .list_sync_roots()
                .map(|roots| {
                    roots.iter().any(|r| {
                        r.enabled && r.sync_mode.uses_inotify() && !watched.contains(&r.id)
                    })
                })
                .unwrap_or(true)
        };
        if needs_sync {
            self.sync_watcher_from_store_async().await;
        }
    }

    async fn apply_recovery(
        &self,
        action: RecoveryAction,
        cancel: &CancelSignal,
        progress: &SyncProgressCallback,
    ) -> Result<String, (&'static str, String)> {
        let mount_table = self.current_mount_table();

        match action {
            RecoveryAction::AcceptNewMachineId => {
                self.store
                    .set_machine_id(&self.env.machine_id)
                    .map_err(|e| ("db_error", e.to_string()))?;
                refresh_healthy_roots_for_new_machine(&self.store, &mount_table)
                    .map_err(|e| ("recovery_failed", e.to_string()))?;
            }
            RecoveryAction::RelinkRoot { root_id, new_path } => {
                relink_or_recreate_root_marker(
                    &self.store,
                    &mount_table,
                    &self.paths,
                    root_id,
                    Some(Path::new(new_path.trim())),
                )
                .map_err(|e| ("relink_failed", e.to_string()))?;
            }
            RecoveryAction::RecreateRootMarker { root_id } => {
                relink_or_recreate_root_marker(
                    &self.store,
                    &mount_table,
                    &self.paths,
                    root_id,
                    None,
                )
                .map_err(|e| ("recreate_marker_failed", e.to_string()))?;
            }
            RecoveryAction::DisableRoot { root_id } => {
                let _ = self.mount_manager.unmount_root(root_id).await;
                self.store
                    .set_sync_root_enabled(root_id, false)
                    .map_err(|e| ("db_error", e.to_string()))?;
            }
            RecoveryAction::Revalidate => {}
            RecoveryAction::ClearCircuitBreakerAndResume => {
                {
                    let mut st = self.state.lock().await;
                    if !st.recovery_issues.is_empty() {
                        return Err((
                            "recovery_required",
                            format!(
                                "Cannot clear circuit breaker while {} recovery issue(s) remain",
                                st.recovery_issues.len()
                            ),
                        ));
                    }
                    st.last_error = None;
                    st.paused = false;
                    st.phase = compute_active_phase(
                        &st.auth_health,
                        self.store.is_initialized().unwrap_or(false),
                        false,
                    );
                }
                let _ = clear_circuit_breaker_report(&self.store);
                self.executor.resume();
                self.ensure_active_roots_watched_if_missing().await;
                let _ = self.sync_online_only_mounts().await;
                self.ops.wake();
                self.refresh_tray().await;
                return Ok("Cleared circuit breaker and resumed syncing".to_string());
            }
            RecoveryAction::ApproveCircuitBreakerDeletes { sync_root_id } => {
                {
                    let st = self.state.lock().await;
                    if !st.recovery_issues.is_empty() {
                        return Err((
                            "recovery_required",
                            format!(
                                "Cannot approve bulk delete while {} recovery issue(s) remain",
                                st.recovery_issues.len()
                            ),
                        ));
                    }
                }
                let root = self
                    .store
                    .get_sync_root(sync_root_id)
                    .map_err(|e| ("db_error", e.to_string()))?
                    .ok_or(("not_found", format!("Sync root {sync_root_id} not found")))?;
                let engine = self.current_engine().await.ok_or((
                    "auth_required",
                    "Authentication is required before deleting files on Box".to_string(),
                ))?;

                let mut one_shot_policy = engine.policy().clone();
                one_shot_policy.max_local_deletes_per_batch = usize::MAX;
                let approved_engine = engine.with_policy_override(one_shot_policy);

                {
                    let mut st = self.state.lock().await;
                    st.last_error = None;
                    st.paused = false;
                    st.phase = DaemonPhase::Syncing;
                }
                self.executor.resume();
                self.refresh_tray().await;

                let existing_cb = load_circuit_breaker_report(&self.store);
                let scoped_prefixes: Option<Vec<String>> = existing_cb
                    .as_ref()
                    .filter(|cb| cb.sync_root_id == sync_root_id)
                    .map(|cb| &cb.topmost_missing_prefixes)
                    .filter(|pfxs| {
                        !pfxs.is_empty() && pfxs.iter().all(|p| !p.trim_matches('/').is_empty())
                    })
                    .cloned();

                let run_res = if let Some(prefixes) = scoped_prefixes {
                    approved_engine
                        .reconcile_local_subtrees_with_hooks(
                            &root,
                            &prefixes,
                            Some(cancel),
                            Some(progress),
                        )
                        .await
                } else {
                    approved_engine
                        .reconcile_local_full_disk_diff_with_hooks(
                            &root,
                            Some(cancel),
                            Some(progress),
                        )
                        .await
                };

                match run_res {
                    Ok(report) => {
                        let _ = clear_circuit_breaker_report(&self.store);
                        let deleted_count = match &report {
                            SyncRunReport::Completed { remote_deletes, .. } => *remote_deletes,
                            SyncRunReport::CircuitBreakerTripped { .. } => 0,
                        };
                        let _ = self.store.log_activity(&NewActivityEntry {
                            level: ActivityLevel::Info,
                            category: "circuit_breaker_approved".to_string(),
                            sync_root_id: Some(sync_root_id),
                            box_id: None,
                            rel_path: None,
                            message: format!(
                                "Confirmed bulk deletion on '{}': deleted {deleted_count} item(s) on Box (normal 50-file protection remains active)",
                                root.name
                            ),
                            details_json: None,
                        });
                        self.process_sync_report(root.id, report).await;
                        {
                            let mut st = self.state.lock().await;
                            st.last_sync_at = Some(format_utc(Utc::now()));
                            if !st.paused {
                                st.phase = compute_active_phase(&st.auth_health, true, false);
                            }
                        }
                        self.ensure_active_roots_watched_if_missing().await;
                        let _ = self.sync_online_only_mounts().await;
                        self.ops.wake();
                        self.refresh_tray().await;
                        return Ok(format!(
                            "Confirmed bulk deletion completed: moved {deleted_count} item(s) to Box Trash. Normal 50-file protection remains active."
                        ));
                    }
                    Err(ReconcileError::Cancelled) => {
                        if let Some(reason) = self.reconcile_circuit_breaker_state().await {
                            return Ok(format!(
                                "Confirmed bulk deletion interrupted after resolving missing items ({reason}); syncing resumed."
                            ));
                        }
                        {
                            let mut st = self.state.lock().await;
                            st.phase = DaemonPhase::Error;
                            st.paused = true;
                            if let Some(cb) = load_circuit_breaker_report(&self.store) {
                                st.last_error = Some(format!(
                                    "Mass deletion circuit breaker tripped ({} deletes > limit {})",
                                    cb.detected_file_deletes, cb.limit
                                ));
                            }
                        }
                        self.executor.pause();
                        self.refresh_tray().await;
                        return Err((
                            "cancelled",
                            "Confirmed bulk deletion was interrupted before completion".to_string(),
                        ));
                    }
                    Err(err) => {
                        {
                            let mut st = self.state.lock().await;
                            st.phase = DaemonPhase::Error;
                            st.paused = true;
                            st.last_error = Some(format!("Confirmed bulk delete failed: {err}"));
                        }
                        self.executor.pause();
                        self.refresh_tray().await;
                        return Err(("bulk_delete_failed", err.to_string()));
                    }
                }
            }
            RecoveryAction::RestoreCircuitBreakerFiles { sync_root_id } => {
                {
                    let st = self.state.lock().await;
                    if !st.recovery_issues.is_empty() {
                        return Err((
                            "recovery_required",
                            format!(
                                "Cannot restore missing files while {} recovery issue(s) remain",
                                st.recovery_issues.len()
                            ),
                        ));
                    }
                }
                let root = self
                    .store
                    .get_sync_root(sync_root_id)
                    .map_err(|e| ("db_error", e.to_string()))?
                    .ok_or(("not_found", format!("Sync root {sync_root_id} not found")))?;
                if root.sync_mode == SyncMode::BackupUploadOnly {
                    return Err((
                        "unsupported_mode",
                        format!(
                            "One-Way Backup folder '{}' never writes to local disk. Use `openboxsync restore --root {} --to <DEST>` to recover files safely, or choose approve/skip.",
                            root.name, root.id
                        ),
                    ));
                }
                let engine = self.current_engine().await.ok_or((
                    "auth_required",
                    "Authentication is required before restoring files from Box".to_string(),
                ))?;
                let root_dir = effective_sync_root_path(&root).to_path_buf();
                let mut prefixes: Vec<String> = load_circuit_breaker_report(&self.store)
                    .filter(|cb| cb.sync_root_id == sync_root_id)
                    .map(|cb| cb.topmost_missing_prefixes)
                    .unwrap_or_default();
                if prefixes.is_empty() {
                    // Fallback: discover currently missing tracked paths on disk for this root.
                    let store_c = Arc::clone(&self.store);
                    let rd_c = root_dir.clone();
                    prefixes = tokio::task::spawn_blocking(move || {
                        let items = store_c
                            .list_tracked_items_for_root(sync_root_id)
                            .unwrap_or_default();
                        let missing: Vec<String> = items
                            .into_iter()
                            .filter(|t| std::fs::symlink_metadata(rd_c.join(&t.rel_path)).is_err())
                            .map(|t| t.rel_path)
                            .collect();
                        missing
                    })
                    .await
                    .unwrap_or_default();
                }

                {
                    let mut st = self.state.lock().await;
                    st.last_error = None;
                    st.paused = false;
                    st.phase = DaemonPhase::Syncing;
                }
                self.executor.resume();
                self.refresh_tray().await;

                // Remove baseline rows ONLY for items missing on disk under each affected prefix so
                // `reconcile_subtree_from_box` treats them as remote-only items to re-download
                // without deleting anything on Box or overwriting surviving local files.
                let mut restored_total = 0usize;
                for (idx, prefix) in prefixes.iter().enumerate() {
                    if cancel.is_cancelled() {
                        break;
                    }
                    progress(openboxsync_core::reconciler::SyncProgressUpdate {
                        detail: format!(
                            "Restoring missing files from Box ({}/{}): {prefix}",
                            idx + 1,
                            prefixes.len()
                        ),
                        completed: Some(idx + 1),
                        total: Some(prefixes.len()),
                    });
                    let target_disk = root_dir.join(prefix);
                    if std::fs::symlink_metadata(&target_disk).is_err() {
                        let _ = self.store.deselect_subtree(sync_root_id, prefix);
                    } else {
                        let tracked_under = self
                            .store
                            .list_tracked_items_under_prefix(sync_root_id, prefix)
                            .unwrap_or_default();
                        for t in tracked_under {
                            if std::fs::symlink_metadata(root_dir.join(&t.rel_path)).is_err() {
                                let _ = self.store.delete_tracked_item(&t.box_id);
                            }
                        }
                    }
                    match engine.reconcile_subtree_from_box(&root, prefix, true).await {
                        Ok(SyncRunReport::Completed { downloads, .. }) => {
                            restored_total += downloads;
                        }
                        Ok(SyncRunReport::CircuitBreakerTripped { .. }) => {}
                        Err(err) => {
                            {
                                let mut st = self.state.lock().await;
                                st.phase = DaemonPhase::Error;
                                st.paused = true;
                                st.last_error = Some(format!("Restore from Box failed: {err}"));
                            }
                            self.executor.pause();
                            self.refresh_tray().await;
                            return Err(("restore_failed", err.to_string()));
                        }
                    }
                }

                let _ = clear_circuit_breaker_report(&self.store);
                let _ = self.store.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Info,
                    category: "circuit_breaker_restored".to_string(),
                    sync_root_id: Some(sync_root_id),
                    box_id: None,
                    rel_path: prefixes.first().cloned(),
                    message: format!(
                        "Restored {restored_total} missing file(s) from Box into '{}'; nothing was deleted on Box",
                        root.name
                    ),
                    details_json: None,
                });
                {
                    let mut st = self.state.lock().await;
                    st.last_sync_at = Some(format_utc(Utc::now()));
                    st.phase = compute_active_phase(&st.auth_health, true, false);
                }
                for prefix in &prefixes {
                    self.sync_watcher_root_watch_subtree_async(sync_root_id, prefix)
                        .await;
                }
                let _ = self.sync_online_only_mounts().await;
                self.ops.wake();
                self.refresh_tray().await;
                return Ok(format!(
                    "Restored {restored_total} missing file(s) from Box; nothing was deleted on Box."
                ));
            }
            RecoveryAction::SkipCircuitBreakerPaths { sync_root_id } => {
                {
                    let st = self.state.lock().await;
                    if !st.recovery_issues.is_empty() {
                        return Err((
                            "recovery_required",
                            format!(
                                "Cannot skip missing folders while {} recovery issue(s) remain",
                                st.recovery_issues.len()
                            ),
                        ));
                    }
                }
                let root = self
                    .store
                    .get_sync_root(sync_root_id)
                    .map_err(|e| ("db_error", e.to_string()))?
                    .ok_or(("not_found", format!("Sync root {sync_root_id} not found")))?;
                let prefixes: Vec<String> = load_circuit_breaker_report(&self.store)
                    .filter(|cb| cb.sync_root_id == sync_root_id)
                    .map(|cb| cb.topmost_missing_prefixes)
                    .unwrap_or_default();
                if prefixes.is_empty() {
                    return Err((
                        "no_circuit_breaker_paths",
                        "No pending bulk-deletion paths found to skip".to_string(),
                    ));
                }

                let mut skipped_items_total = 0usize;
                for prefix in &prefixes {
                    let norm = normalize_rel_path(prefix);
                    if norm.is_empty() {
                        continue;
                    }
                    if let Ok(Some(tracked)) =
                        self.store.get_tracked_item_by_rel_path(sync_root_id, &norm)
                    {
                        let _ = self.store.add_exclusion_rule(
                            sync_root_id,
                            ExclusionRuleType::BoxItemId,
                            &tracked.box_id,
                        );
                    }
                    let _ = self.store.add_exclusion_rule(
                        sync_root_id,
                        ExclusionRuleType::RelPath,
                        &norm,
                    );
                    if let Ok(rep) = self.store.deselect_subtree(sync_root_id, &norm) {
                        skipped_items_total += rep.deleted_items;
                    }
                }

                let _ = clear_circuit_breaker_report(&self.store);
                {
                    let mut st = self.state.lock().await;
                    st.last_error = None;
                    st.paused = false;
                    st.phase = compute_active_phase(
                        &st.auth_health,
                        self.store.is_initialized().unwrap_or(false),
                        false,
                    );
                }
                let _ = self.store.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Info,
                    category: "circuit_breaker_skipped".to_string(),
                    sync_root_id: Some(sync_root_id),
                    box_id: None,
                    rel_path: prefixes.first().cloned(),
                    message: format!(
                        "Kept {} missing path(s) safe on Box and excluded them locally in '{}' ({skipped_items_total} tracked row(s) cleared)",
                        prefixes.len(),
                        root.name
                    ),
                    details_json: None,
                });
                self.executor.resume();
                self.sync_watcher_root_unwatch_async(sync_root_id).await;
                let _ = self.sync_online_only_mounts().await;
                self.ops.wake();
                self.refresh_tray().await;
                return Ok(format!(
                    "Kept {} folder(s)/file(s) safe on Box and skipped them on this PC.",
                    prefixes.len()
                ));
            }
        }

        let mut fresh_env = self.env.clone();
        fresh_env.mount_table = mount_table;
        fresh_env.now = Utc::now();
        fresh_env.now_system = std::time::SystemTime::now();

        let auth_opt = self.current_auth().await;
        let engine_opt = self.current_engine().await;
        let aborter_ref = engine_opt
            .as_ref()
            .map(|e| &e.client as &dyn openboxsync_core::startup::UploadSessionAborter);
        let report =
            StartupValidator::validate(&self.store, &fresh_env, auth_opt.as_deref(), aborter_ref)
                .await
                .map_err(|e| ("validation_failed", e.to_string()))?;

        let msg = match report.mode {
            StartupMode::Ready => {
                let active_cb = match self.evaluate_circuit_breaker_async().await {
                    CircuitBreakerValidity::StillActive {
                        report: cb,
                        effective_limit,
                        ..
                    } => Some((cb, effective_limit)),
                    CircuitBreakerValidity::Stale { report: cb, reason } => {
                        let _ = clear_circuit_breaker_report(&self.store);
                        tracing::info!(
                            root_id = cb.sync_root_id,
                            root = %cb.root_name,
                            reason = %reason,
                            "cleared outdated mass-deletion safety pause during recovery check"
                        );
                        let _ = self.store.log_activity(&NewActivityEntry {
                            level: ActivityLevel::Info,
                            category: "circuit_breaker_auto_cleared".to_string(),
                            sync_root_id: Some(cb.sync_root_id),
                            box_id: None,
                            rel_path: None,
                            message: format!("Cleared outdated safety pause: {reason}"),
                            details_json: None,
                        });
                        None
                    }
                    CircuitBreakerValidity::None => None,
                };
                {
                    let mut st = self.state.lock().await;
                    st.recovery_issues.clear();
                    st.auth_health = report.auth_health.clone();
                    if let Some((ref cb, eff_limit)) = active_cb {
                        st.paused = true;
                        st.phase = DaemonPhase::Error;
                        st.last_error = Some(format!(
                            "Mass deletion circuit breaker tripped ({} deletes > limit {})",
                            cb.detected_file_deletes, eff_limit
                        ));
                    } else {
                        st.paused = false;
                        st.user_paused = false;
                        st.last_error = None;
                        st.phase = compute_active_phase(&report.auth_health, true, false);
                    }
                }
                if active_cb.is_none() {
                    self.executor.resume();
                } else {
                    self.executor.pause();
                }
                self.sync_watcher_from_store_async().await;
                let _ = self.sync_online_only_mounts().await;
                if active_cb.is_none() {
                    self.ops.wake();
                    "All recovery checks passed; syncing resumed".to_string()
                } else {
                    "Drive checks passed, but syncing remains paused for pending mass-deletion review".to_string()
                }
            }
            StartupMode::PausedNeedsRecovery(issues) => {
                let waiting_only = is_waiting_for_drive_only(&issues);
                let waiting_mounts = format_waiting_mount_points(&issues);
                let count = issues.len();
                {
                    let mut st = self.state.lock().await;
                    st.recovery_issues = issues;
                    st.paused = true;
                    st.phase = if waiting_only {
                        DaemonPhase::WaitingForDrive
                    } else {
                        DaemonPhase::PausedNeedsRecovery
                    };
                }
                self.mount_manager.unmount_all_temporary().await;
                if waiting_only {
                    let label = if waiting_mounts.is_empty() {
                        "sync drive".to_string()
                    } else {
                        waiting_mounts.join(", ")
                    };
                    format!("Still waiting for {label} to be mounted; syncing will resume automatically once connected")
                } else {
                    format!("Recovery action applied; {count} issue(s) still require attention")
                }
            }
            StartupMode::NeedsFirstRunSetup => {
                {
                    let mut st = self.state.lock().await;
                    st.recovery_issues.clear();
                    st.paused = false;
                    st.user_paused = false;
                    st.phase = DaemonPhase::NeedsFirstRunSetup;
                }
                "First-run setup is required".to_string()
            }
        };

        self.refresh_tray().await;
        Ok(msg)
    }

    async fn sync_now(
        &self,
        root_id: Option<i64>,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<String, SyncOpError> {
        let engine = self
            .ensure_sync_allowed()
            .await
            .map_err(|(c, m)| SyncOpError::User(c, m))?;

        let all_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| SyncOpError::User("db_error", e.to_string()))?;
        let targets: Vec<SyncRoot> = all_roots
            .into_iter()
            .filter(|r| r.enabled && root_id.is_none_or(|id| r.id == id))
            .collect();
        if targets.is_empty() {
            return Ok("No enabled sync roots to sync".to_string());
        }

        self.set_syncing_phase(true).await;
        let mut total_actions = 0usize;

        // Flush any pending dirty OnlineOnly staged files across target OnlineOnly roots.
        if let Some(hyd) = self.current_hydration().await {
            if !hyd.wait_for_active_uploads(cancel).await {
                self.clear_syncing_phase_without_error().await;
                return Err(SyncOpError::Cancelled);
            }
            for root in targets
                .iter()
                .filter(|r| r.sync_mode == SyncMode::OnlineOnly)
            {
                if cancel.is_some_and(CancelSignal::is_cancelled) {
                    self.clear_syncing_phase_without_error().await;
                    return Err(SyncOpError::Cancelled);
                }
                if let Ok(dirty_rows) = self.store.list_dirty_staging_for_root(root.id) {
                    for d in dirty_rows
                        .into_iter()
                        .filter(|d| d.dirty_state == DirtyStagingState::PendingUpload)
                    {
                        if cancel.is_some_and(CancelSignal::is_cancelled) {
                            self.clear_syncing_phase_without_error().await;
                            return Err(SyncOpError::Cancelled);
                        }
                        if hyd.flush_dirty_file(root.id, &d.rel_path).await.is_ok() {
                            total_actions += 1;
                        }
                    }
                }
                self.mount_manager.invalidate_root(root.id).await;
            }
        }

        let has_cursor = self.store.event_stream_position().ok().flatten().is_some();

        if root_id.is_none() {
            let remote_targets: Vec<SyncRoot> = targets
                .iter()
                .filter(|r| root_needs_remote_events(r))
                .cloned()
                .collect();
            let backup_targets: Vec<SyncRoot> = targets
                .iter()
                .filter(|r| r.sync_mode == SyncMode::BackupUploadOnly)
                .cloned()
                .collect();

            if !remote_targets.is_empty() {
                match self
                    .consume_remote_events_with_fuse_safety(
                        &engine,
                        &remote_targets,
                        cancel,
                        progress,
                    )
                    .await
                {
                    Ok((outcome, healed_count)) => {
                        total_actions += healed_count;
                        let has_more_pages = outcome.has_more_pages;
                        if !outcome.reports.is_empty() {
                            for (rid, rep) in outcome.reports {
                                total_actions += self.process_sync_report(rid, rep).await;
                            }
                            if has_more_pages {
                                let _ = self.ops.enqueue_remote_events_sync();
                            }
                        } else if has_more_pages {
                            let _ = self.ops.enqueue_remote_events_sync();
                        } else {
                            for root in remote_targets
                                .iter()
                                .filter(|r| r.sync_mode != SyncMode::OnlineOnly)
                            {
                                let sync_res = if has_cursor && root.last_full_scan_at.is_some() {
                                    engine
                                        .reconcile_local_full_disk_diff_with_hooks(
                                            root, cancel, progress,
                                        )
                                        .await
                                } else {
                                    engine
                                        .reconcile_and_sync_root_with_hooks(
                                            root, true, cancel, progress,
                                        )
                                        .await
                                };
                                match sync_res {
                                    Ok(rep) => {
                                        total_actions +=
                                            self.process_sync_report(root.id, rep).await
                                    }
                                    Err(ReconcileError::Cancelled) => {
                                        self.clear_syncing_phase_without_error().await;
                                        return Err(SyncOpError::Cancelled);
                                    }
                                    Err(err) => {
                                        self.record_sync_error(err.to_string()).await;
                                        return Err(SyncOpError::User(
                                            "sync_failed",
                                            err.to_string(),
                                        ));
                                    }
                                }
                            }
                        }
                    }
                    Err(ReconcileError::Cancelled) => {
                        self.clear_syncing_phase_without_error().await;
                        return Err(SyncOpError::Cancelled);
                    }
                    Err(err) => {
                        self.record_sync_error(err.to_string()).await;
                        return Err(SyncOpError::User("sync_failed", err.to_string()));
                    }
                }
            }

            for root in &backup_targets {
                match engine
                    .reconcile_local_full_disk_diff_with_hooks(root, cancel, progress)
                    .await
                {
                    Ok(rep) => total_actions += self.process_sync_report(root.id, rep).await,
                    Err(ReconcileError::Cancelled) => {
                        self.clear_syncing_phase_without_error().await;
                        return Err(SyncOpError::Cancelled);
                    }
                    Err(err) => {
                        self.record_sync_error(err.to_string()).await;
                        return Err(SyncOpError::User("sync_failed", err.to_string()));
                    }
                }
            }
        } else {
            for root in &targets {
                let sync_res = if root.sync_mode == SyncMode::BackupUploadOnly {
                    engine
                        .reconcile_local_full_disk_diff_with_hooks(root, cancel, progress)
                        .await
                } else {
                    let scan_local = root.sync_mode != SyncMode::OnlineOnly;
                    engine
                        .reconcile_and_sync_root_with_hooks(root, scan_local, cancel, progress)
                        .await
                };
                match sync_res {
                    Ok(rep) => total_actions += self.process_sync_report(root.id, rep).await,
                    Err(ReconcileError::Cancelled) => {
                        self.clear_syncing_phase_without_error().await;
                        return Err(SyncOpError::Cancelled);
                    }
                    Err(err) => {
                        self.record_sync_error(err.to_string()).await;
                        return Err(SyncOpError::User("sync_failed", err.to_string()));
                    }
                }
            }
        }

        self.finish_sync_cycle().await;
        Ok(format!("Sync completed ({total_actions} action(s))"))
    }

    async fn scan_local_now(
        &self,
        root_id: Option<i64>,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<String, SyncOpError> {
        let engine = self
            .ensure_sync_allowed()
            .await
            .map_err(|(c, m)| SyncOpError::User(c, m))?;

        let all_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| SyncOpError::User("db_error", e.to_string()))?;
        let targets: Vec<SyncRoot> = all_roots
            .into_iter()
            .filter(|r| r.enabled && root_id.is_none_or(|id| r.id == id))
            .collect();
        if targets.is_empty() {
            return Ok("No enabled sync roots to scan".to_string());
        }

        self.set_syncing_phase(true).await;
        let mut total_actions = 0usize;
        for root in &targets {
            match engine
                .reconcile_and_sync_root_with_hooks(root, true, cancel, progress)
                .await
            {
                Ok(rep) => total_actions += self.process_sync_report(root.id, rep).await,
                Err(ReconcileError::Cancelled) => {
                    self.clear_syncing_phase_without_error().await;
                    return Err(SyncOpError::Cancelled);
                }
                Err(err) => {
                    self.record_sync_error(err.to_string()).await;
                    return Err(SyncOpError::User("scan_failed", err.to_string()));
                }
            }
        }

        self.finish_sync_cycle().await;
        Ok(format!(
            "Local scan completed across {} root(s) ({total_actions} action(s))",
            targets.len()
        ))
    }

    async fn enqueue_watch_trigger(&self, trigger: WatchTrigger) {
        if self.ensure_sync_allowed().await.is_err() {
            return;
        }
        let Ok(Some(root)) = self.store.get_sync_root(trigger.root_id) else {
            return;
        };
        if !root.enabled || !root.sync_mode.uses_inotify() {
            return;
        }
        tracing::info!(
            root_id = root.id,
            sample_count = trigger.sample_paths.len(),
            dirty_prefixes = ?trigger.dirty_prefixes,
            shallow_dirs = ?trigger.shallow_dirs,
            boxignore_dirs = ?trigger.boxignore_dirs,
            shallow_root_scan = trigger.shallow_root_scan,
            full_root_scan = trigger.full_root_scan,
            "debounced inotify change detected; queuing durable LocalWatchSync"
        );
        if let Err(err) = self.ops.enqueue_local_watch_sync_with_boxignore(
            root.id,
            trigger.dirty_prefixes,
            trigger.shallow_dirs,
            trigger.boxignore_dirs,
            trigger.shallow_root_scan,
            trigger.full_root_scan,
            Some(&root.name),
        ) {
            tracing::warn!(root_id = root.id, error = %err, "failed to enqueue LocalWatchSync");
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_local_watch_sync(
        &self,
        root_id: i64,
        dirty_prefixes: &[String],
        shallow_dirs: &[String],
        boxignore_dirs: &[String],
        shallow_root_scan: bool,
        full_root_scan: bool,
        cancel: &CancelSignal,
        progress: &SyncProgressCallback,
    ) -> CoordinatedOutcome {
        let Ok(engine) = self.ensure_sync_allowed().await else {
            return CoordinatedOutcome::PreemptedOrCancelled;
        };
        let Ok(Some(root)) = self.store.get_sync_root(root_id) else {
            return CoordinatedOutcome::BackgroundCompleted;
        };
        if !root.enabled || root.sync_mode == SyncMode::OnlineOnly {
            return CoordinatedOutcome::BackgroundCompleted;
        }

        self.set_syncing_phase(true).await;

        let mut merged_dirty_prefixes: Vec<String> = dirty_prefixes.to_vec();
        let merged_shallow_dirs: Vec<String> = shallow_dirs.to_vec();
        let mut merged_shallow_root = shallow_root_scan;
        let mut pending_bi_cache_updates: HashMap<String, Option<String>> = HashMap::new();

        // Zero-crawl `.boxignore` handling: when `.boxignore` is edited without `full_root_scan`,
        // compare old vs new rules in `ActiveFolderWatcher`:
        // - If strictly tightened (or only comments changed), untrack newly ignored SQLite rows,
        //   detach inotify watches on newly ignored directories, and upload `.boxignore` itself
        //   with `0` `GET /folders/*/items` calls and `0` disk folder crawls!
        // - If relaxed, discover ONLY newly un-ignored local prefixes and scope reconciliation
        //   strictly to them without crawling unrelated synced folders.
        if !boxignore_dirs.is_empty() && !full_root_scan {
            let store_bi = Arc::clone(&self.store);
            let watcher_bi = Arc::clone(&self.watcher);
            let bi_dirs_vec = boxignore_dirs.to_vec();
            let root_for_bi = root.clone();
            let bi_watch_outcome = tokio::task::spawn_blocking(move || {
                let roots = store_bi.list_sync_roots().unwrap_or_default();
                let global = store_bi.load_global_ignore_config().unwrap_or_default();
                let exclusions = store_bi.list_exclusion_rules(root_id).unwrap_or_default();
                let outcome = {
                    let mut guard = watcher_bi.lock().unwrap_or_else(|e| e.into_inner());
                    guard.apply_boxignore_changes(
                        root_id,
                        &roots,
                        &global,
                        &exclusions,
                        &bi_dirs_vec,
                    )
                };

                let mut relaxed_local_prefixes = Vec::new();
                let mut relaxed_shallow_root = false;
                if !outcome.relaxed_dirs.is_empty() {
                    if let (Some(ref old_f), Some(ref new_f)) =
                        (&outcome.old_root_filter, &outcome.new_root_filter)
                    {
                        let root_dir = effective_sync_root_path(&root_for_bi);
                        let nested_online: Vec<String> =
                            nested_online_only_children(&roots, &root_for_bi)
                                .into_iter()
                                .filter_map(|c| {
                                    relative_subpath_str(root_dir, effective_sync_root_path(&c))
                                })
                                .collect();
                        for r_dir in &outcome.relaxed_dirs {
                            if let Ok((pfxs, sr)) =
                                find_newly_unignored_local_prefixes_with_old_boxignores(
                                    root_dir,
                                    r_dir,
                                    old_f,
                                    new_f,
                                    &outcome.old_boxignore_overrides,
                                    &nested_online,
                                )
                            {
                                relaxed_local_prefixes.extend(pfxs);
                                relaxed_shallow_root |= sr;
                            }
                        }
                    }
                }
                (outcome, relaxed_local_prefixes, relaxed_shallow_root)
            })
            .await;

            if let Ok((outcome, relaxed_prefixes, relaxed_sr)) = bi_watch_outcome {
                if outcome.relaxed_dirs.is_empty() {
                    // Pure tightening or comment-only edit: run zero-folder-crawl `.boxignore` sync!
                    match engine
                        .sync_boxignore_tightened_only(
                            &root,
                            boxignore_dirs,
                            Some(cancel),
                            Some(progress),
                        )
                        .await
                    {
                        Ok((untrack_rep, bi_rep)) => {
                            {
                                let mut guard =
                                    self.watcher.lock().unwrap_or_else(|e| e.into_inner());
                                guard.commit_boxignore_cache_updates(
                                    root.id,
                                    &outcome.pending_cache_updates,
                                );
                            }
                            if untrack_rep.untracked_files + untrack_rep.untracked_folders > 0 {
                                let _ = self.store.log_activity(&NewActivityEntry {
                                    level: ActivityLevel::Info,
                                    category: "ignore_rules_updated".to_string(),
                                    sync_root_id: Some(root.id),
                                    box_id: None,
                                    rel_path: Some(BOXIGNORE_FILENAME.to_string()),
                                    message: format!(
                                        "Updated .boxignore in '{}': untracked {} file(s) and {} folder(s) locally (kept all files on disk and Box)",
                                        root.name, untrack_rep.untracked_files, untrack_rep.untracked_folders
                                    ),
                                    details_json: None,
                                });
                            }
                            self.process_sync_report(root.id, bi_rep).await;
                        }
                        Err(ReconcileError::Cancelled) => {
                            self.clear_syncing_phase_without_error().await;
                            return CoordinatedOutcome::PreemptedOrCancelled;
                        }
                        Err(err) => {
                            tracing::error!(root_id = root.id, error = %err, "tightened .boxignore sync failed");
                            return CoordinatedOutcome::BackgroundTransientError(err.to_string());
                        }
                    }

                    if merged_dirty_prefixes.is_empty() && !merged_shallow_root {
                        self.finish_sync_cycle().await;
                        return CoordinatedOutcome::BackgroundCompleted;
                    }
                } else {
                    pending_bi_cache_updates = outcome.pending_cache_updates;
                    // `.boxignore` was relaxed: untrack any newly-added rules first, then reconcile
                    // ONLY `.boxignore` itself + newly un-ignored prefixes!
                    let store_ut = Arc::clone(&self.store);
                    let r_dir_ut = effective_sync_root_path(&root).to_path_buf();
                    let bi_ut = boxignore_dirs.to_vec();
                    let _ = tokio::task::spawn_blocking(move || {
                        store_ut.untrack_ignored_items_for_root(root_id, &r_dir_ut, &bi_ut)
                    })
                    .await;

                    for bd in boxignore_dirs {
                        if bd.is_empty() {
                            merged_shallow_root = true;
                        } else {
                            merged_dirty_prefixes.push(format!("{bd}/{BOXIGNORE_FILENAME}"));
                        }
                    }
                    merged_dirty_prefixes.extend(relaxed_prefixes);
                    merged_shallow_root |= relaxed_sr;

                    if merged_dirty_prefixes.is_empty() && !merged_shallow_root {
                        {
                            let mut guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
                            guard
                                .commit_boxignore_cache_updates(root.id, &pending_bi_cache_updates);
                        }
                        self.finish_sync_cycle().await;
                        return CoordinatedOutcome::BackgroundCompleted;
                    }
                }
            }
        }

        let reconcile_res =
            if full_root_scan || (merged_dirty_prefixes.is_empty() && !merged_shallow_root) {
                self.sync_watcher_from_store_async().await;
                engine
                    .reconcile_local_full_disk_diff_with_hooks(&root, Some(cancel), Some(progress))
                    .await
            } else {
                let shallow_set: std::collections::HashSet<&str> =
                    merged_shallow_dirs.iter().map(String::as_str).collect();
                let deep_prefixes: Vec<String> = merged_dirty_prefixes
                    .iter()
                    .filter(|p| !shallow_set.contains(p.as_str()))
                    .cloned()
                    .collect();
                engine
                    .reconcile_local_scoped_with_shallow_dirs(
                        &root,
                        &deep_prefixes,
                        &merged_shallow_dirs,
                        merged_shallow_root,
                        Some(cancel),
                        Some(progress),
                    )
                    .await
            };
        match reconcile_res {
            Ok(rep) => {
                if !pending_bi_cache_updates.is_empty() {
                    let mut guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
                    guard.commit_boxignore_cache_updates(root.id, &pending_bi_cache_updates);
                }
                self.process_sync_report(root.id, rep).await;
                self.finish_sync_cycle().await;
                CoordinatedOutcome::BackgroundCompleted
            }
            Err(ReconcileError::Cancelled) => {
                self.clear_syncing_phase_without_error().await;
                CoordinatedOutcome::PreemptedOrCancelled
            }
            Err(err) => {
                tracing::error!(root_id = root.id, error = %err, "watched root sync failed");
                CoordinatedOutcome::BackgroundTransientError(err.to_string())
            }
        }
    }

    async fn reprioritize_queued_low_freq_scans_on_startup(&self) {
        let Ok(roots) = self.store.list_sync_roots() else {
            return;
        };
        let bg_roots: Vec<SyncRoot> = roots
            .into_iter()
            .filter(|r| {
                r.enabled
                    && matches!(
                        r.sync_mode,
                        SyncMode::LowFreqClone | SyncMode::BackupUploadOnly
                    )
            })
            .collect();
        if bg_roots.is_empty() {
            return;
        }
        let store_c = Arc::clone(&self.store);
        let ordered = tokio::task::spawn_blocking(move || {
            order_due_low_freq_roots_for_enqueue(&store_c, bg_roots)
        })
        .await
        .unwrap_or_default();
        for (root, op_priority) in ordered {
            let dedup_key = format!("low_freq_scan:root={}", root.id);
            let _ = self
                .store
                .update_queued_pending_operation_priority(&dedup_key, op_priority);
        }
    }

    async fn run_due_low_freq_scans(&self) {
        if self.ensure_sync_allowed().await.is_err() {
            return;
        }
        let Ok(roots) = self.store.list_sync_roots() else {
            return;
        };
        let mut dyn_policy = self.reconcile_policy.clone();
        dyn_policy.low_freq_scan_interval = Duration::from_millis(
            self.low_freq_scan_interval_ms
                .load(Ordering::Acquire)
                .max(1),
        );
        let (watched_ids, watch_limit_exhausted) = {
            let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            (guard.watched_root_ids(), guard.watch_limit_exhausted())
        };
        let mut fallback_two_way_policy = dyn_policy.clone();
        fallback_two_way_policy.low_freq_scan_interval = dyn_policy
            .low_freq_scan_interval
            .min(Duration::from_secs(300));
        let now = Utc::now();
        let due_roots: Vec<SyncRoot> = roots
            .into_iter()
            .filter(|r| {
                if !r.enabled || self.ops.is_low_freq_scan_active(r.id) {
                    return false;
                }
                match r.sync_mode {
                    SyncMode::LowFreqClone | SyncMode::BackupUploadOnly => {
                        is_low_freq_scan_due(r, now, &dyn_policy)
                    }
                    SyncMode::ActiveTwoWay
                        if watch_limit_exhausted || !watched_ids.contains(&r.id) =>
                    {
                        is_low_freq_scan_due(r, now, &fallback_two_way_policy)
                    }
                    _ => false,
                }
            })
            .collect();
        if due_roots.is_empty() {
            return;
        }
        let store_c = Arc::clone(&self.store);
        let ordered = tokio::task::spawn_blocking(move || {
            order_due_low_freq_roots_for_enqueue(&store_c, due_roots)
        })
        .await
        .unwrap_or_default();
        for (root, op_priority) in ordered {
            let _ = self
                .ops
                .enqueue_low_freq_scan_with_priority(root.id, &root.name, op_priority);
        }
    }

    async fn execute_low_freq_scan(
        &self,
        root_id: i64,
        cancel: &CancelSignal,
        progress: &SyncProgressCallback,
    ) -> CoordinatedOutcome {
        let Ok(engine) = self.ensure_sync_allowed().await else {
            return CoordinatedOutcome::PreemptedOrCancelled;
        };
        let Ok(Some(root)) = self.store.get_sync_root(root_id) else {
            return CoordinatedOutcome::BackgroundCompleted;
        };
        let allow_fallback_active = root.sync_mode == SyncMode::ActiveTwoWay && {
            let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            guard.watch_limit_exhausted() || !guard.watched_root_ids().contains(&root.id)
        };
        if !root.enabled
            || (!matches!(
                root.sync_mode,
                SyncMode::LowFreqClone | SyncMode::BackupUploadOnly
            ) && !allow_fallback_active)
        {
            return CoordinatedOutcome::BackgroundCompleted;
        }
        self.set_syncing_phase(true).await;
        tracing::info!(root_id = root.id, name = %root.name, "running scheduled LowFreqClone local scan");
        let ckpt_key = openboxsync_core::reconciler::backup_checkpoint_meta_key(root.id);
        let before_tracked = self
            .store
            .count_tracked_items_for_root(root.id)
            .unwrap_or(0);
        let before_ckpt = self.store.get_meta(&ckpt_key).ok().flatten();
        match engine
            .reconcile_local_full_disk_diff_with_hooks(&root, Some(cancel), Some(progress))
            .await
        {
            Ok(rep) => {
                self.process_sync_report(root.id, rep).await;
                self.finish_sync_cycle().await;
                CoordinatedOutcome::BackgroundCompleted
            }
            Err(ReconcileError::Cancelled) => {
                self.clear_syncing_phase_without_error().await;
                CoordinatedOutcome::PreemptedOrCancelled
            }
            Err(err) => {
                tracing::error!(root_id = root.id, error = %err, "scheduled LowFreqClone scan failed");
                let after_tracked = self
                    .store
                    .count_tracked_items_for_root(root.id)
                    .unwrap_or(0);
                let after_ckpt = self.store.get_meta(&ckpt_key).ok().flatten();
                let made_progress = after_tracked != before_tracked || after_ckpt != before_ckpt;
                if made_progress {
                    CoordinatedOutcome::BackgroundTransientErrorWithProgress(err.to_string())
                } else {
                    CoordinatedOutcome::BackgroundTransientError(err.to_string())
                }
            }
        }
    }

    async fn execute_flush_online_dirty(
        &self,
        cancel: &CancelSignal,
        progress: &SyncProgressCallback,
    ) -> CoordinatedOutcome {
        if self.ensure_sync_allowed().await.is_err() {
            return CoordinatedOutcome::PreemptedOrCancelled;
        }
        let Some(hyd) = self.current_hydration().await else {
            return CoordinatedOutcome::BackgroundCompleted;
        };
        self.set_syncing_phase(true).await;
        match hyd
            .flush_all_dirty_files_with_hooks(Some(cancel), Some(progress))
            .await
        {
            Ok((results, was_preempted)) => {
                if !results.is_empty() {
                    let roots = self.store.list_sync_roots().unwrap_or_default();
                    for r in roots.iter().filter(|r| r.sync_mode == SyncMode::OnlineOnly) {
                        self.mount_manager.invalidate_root(r.id).await;
                    }
                }
                if was_preempted {
                    self.clear_syncing_phase_without_error().await;
                    return CoordinatedOutcome::PreemptedOrCancelled;
                }
                let first_err = results.iter().find_map(|(_, r)| r.as_ref().err());
                if let Some(err) = first_err {
                    CoordinatedOutcome::BackgroundTransientError(err.to_string())
                } else {
                    self.finish_sync_cycle().await;
                    CoordinatedOutcome::BackgroundCompleted
                }
            }
            Err(err) => CoordinatedOutcome::BackgroundTransientError(err.to_string()),
        }
    }

    async fn run_remote_event_loop(
        &self,
        shutdown_rx: &mut watch::Receiver<bool>,
        poll_fallback: Duration,
    ) {
        let mut backoff = Duration::from_secs(2);
        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            let has_remote_event_roots = self
                .store
                .list_sync_roots()
                .ok()
                .is_some_and(|roots| roots.iter().any(root_needs_remote_events));
            if !has_remote_event_roots {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = tokio::time::sleep(poll_fallback.min(Duration::from_secs(15))) => continue,
                }
            }

            let engine = match self.ensure_sync_allowed().await {
                Ok(e) => e,
                Err(_) => {
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        _ = tokio::time::sleep(Duration::from_secs(2)) => continue,
                    }
                }
            };

            let long_poll_res = tokio::select! {
                _ = shutdown_rx.changed() => break,
                res = async {
                    let server = engine.client.get_long_poll_server().await?;
                    let poll_timeout = Duration::from_secs(
                        server
                            .retry_timeout
                            .unwrap_or(610)
                            .clamp(30, 900)
                            .saturating_add(30),
                    );
                    engine
                        .client
                        .poll_realtime_server_with_timeout(&server.url, poll_timeout)
                        .await
                } => res,
            };

            match long_poll_res {
                Ok(msg) => {
                    backoff = Duration::from_secs(2);
                    match msg.message.as_str() {
                        "new_change" => {
                            self.apply_remote_events_cycle().await;
                        }
                        "reconnect" | "max_retries" => {
                            tracing::debug!(
                                message = %msg.message,
                                "Box realtime long-poll channel refreshing; running catch-up check"
                            );
                            self.apply_remote_events_cycle().await;
                        }
                        other => {
                            tracing::debug!(
                                message = %other,
                                "Box realtime long-poll returned non-change message"
                            );
                        }
                    }
                }
                Err(err) => {
                    tracing::debug!(error = %err, "Box long-poll unavailable; falling back to periodic poll");
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        _ = tokio::time::sleep(backoff.min(poll_fallback)) => {}
                    }
                    backoff = (backoff * 2).min(poll_fallback);
                    self.apply_remote_events_cycle().await;
                }
            }
        }
    }

    async fn apply_remote_events_cycle(&self) {
        if self.ensure_sync_allowed().await.is_err() {
            return;
        }
        let Ok(roots) = self.store.list_sync_roots() else {
            return;
        };
        if !roots.iter().any(root_needs_remote_events) {
            return;
        }
        let _ = self.ops.enqueue_remote_events_sync();
    }

    async fn execute_remote_events_sync(
        &self,
        cancel: &CancelSignal,
        progress: &SyncProgressCallback,
    ) -> CoordinatedOutcome {
        let Ok(engine) = self.ensure_sync_allowed().await else {
            return CoordinatedOutcome::PreemptedOrCancelled;
        };
        let Ok(roots) = self.store.list_sync_roots() else {
            return CoordinatedOutcome::BackgroundCompleted;
        };
        let enabled: Vec<SyncRoot> = roots.into_iter().filter(root_needs_remote_events).collect();
        if enabled.is_empty() {
            return CoordinatedOutcome::BackgroundCompleted;
        }

        self.set_syncing_phase(true).await;
        match self
            .consume_remote_events_with_fuse_safety(&engine, &enabled, Some(cancel), Some(progress))
            .await
        {
            Ok((outcome, _healed)) => {
                let has_more_pages = outcome.has_more_pages;
                for (rid, rep) in outcome.reports {
                    self.process_sync_report(rid, rep).await;
                }
                self.finish_sync_cycle().await;
                if has_more_pages && self.ensure_sync_allowed().await.is_ok() {
                    let _ = self.ops.enqueue_remote_events_sync();
                }
                CoordinatedOutcome::BackgroundCompleted
            }
            Err(ReconcileError::Cancelled) => {
                self.clear_syncing_phase_without_error().await;
                CoordinatedOutcome::PreemptedOrCancelled
            }
            Err(err) => {
                tracing::warn!(error = %err, "event stream sync failed");
                CoordinatedOutcome::BackgroundTransientError(err.to_string())
            }
        }
    }

    async fn run_operation_coordinator_loop(
        self: Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            let max_priority = {
                let st = self.state.lock().await;
                if st.paused
                    || matches!(
                        st.phase,
                        DaemonPhase::WaitingForDrive
                            | DaemonPhase::PausedNeedsRecovery
                            | DaemonPhase::NeedsFirstRunSetup
                            | DaemonPhase::AuthRequired
                    )
                {
                    OP_PRIORITY_INTERACTIVE
                } else {
                    OP_PRIORITY_BACKGROUND_MAX
                }
            };

            let claimed = match self
                .store
                .claim_next_pending_operation(max_priority, Utc::now())
            {
                Ok(opt) => opt,
                Err(err) => {
                    tracing::error!(error = %err, "failed to claim pending operation from SQLite");
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        _ = tokio::time::sleep(Duration::from_secs(1)) => continue,
                    }
                }
            };

            let Some(op) = claimed else {
                let next_nb = self
                    .store
                    .next_pending_operation_not_before(max_priority)
                    .ok()
                    .flatten()
                    .and_then(|s| chrono::DateTime::parse_from_rfc3339(&s).ok())
                    .map(|dt| dt.with_timezone(&Utc));

                if let Some(nb) = next_nb {
                    let wait_dur = (nb - Utc::now())
                        .to_std()
                        .unwrap_or_else(|_| Duration::from_millis(200))
                        .min(Duration::from_secs(60));
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        _ = self.ops.wait_for_wake() => {}
                        _ = tokio::time::sleep(wait_dur) => {}
                    }
                } else {
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        _ = self.ops.wait_for_wake() => {}
                    }
                }
                continue;
            };

            // Acquire `sync_lock` cleanly (respecting shutdown if an adoption is holding it).
            let sync_guard = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        let _ = self.store.mark_pending_operation_preempted(op.id);
                        break;
                    }
                    self.sync_lock.lock().await
                }
                guard = self.sync_lock.lock() => guard,
            };

            if *shutdown_rx.borrow() {
                drop(sync_guard);
                let _ = self.store.mark_pending_operation_preempted(op.id);
                break;
            }

            let (cancel, progress) = self.ops.begin_active(&op);
            let outcome = self
                .execute_coordinated_operation(&op, &cancel, &progress)
                .await;
            drop(sync_guard);

            match outcome {
                CoordinatedOutcome::InteractiveAck(message) => {
                    let _ = self.store.complete_pending_operation(op.id);
                    let _ = self.ops.finish_active(op.id);
                    if self.ops.has_live_waiter(op.id) {
                        let status = self.build_status().await;
                        self.ops.resolve_waiter(
                            op.id,
                            IpcResponse::Ok(IpcPayload::Ack { message, status }),
                        );
                    }
                }
                CoordinatedOutcome::InteractiveRootUpdated(root) => {
                    let _ = self.store.complete_pending_operation(op.id);
                    let _ = self.ops.finish_active(op.id);
                    if self.ops.has_live_waiter(op.id) {
                        let status = self.build_status().await;
                        self.ops.resolve_waiter(
                            op.id,
                            IpcResponse::Ok(IpcPayload::RootUpdated { root, status }),
                        );
                    }
                }
                CoordinatedOutcome::InteractiveDirtyBlocked {
                    rel_path_prefix,
                    dirty_paths,
                } => {
                    let _ = self.store.complete_pending_operation(op.id);
                    let _ = self.ops.finish_active(op.id);
                    if self.ops.has_live_waiter(op.id) {
                        self.ops.resolve_waiter(
                            op.id,
                            IpcResponse::Ok(IpcPayload::DirtyFilesBlocked {
                                rel_path_prefix,
                                dirty_paths,
                            }),
                        );
                    } else {
                        let _ = self.store.log_activity(&NewActivityEntry {
                            level: ActivityLevel::Warn,
                            category: "operation_blocked".to_string(),
                            sync_root_id: op.sync_root_id,
                            box_id: None,
                            rel_path: Some(rel_path_prefix),
                            message: format!(
                                "Skipped resumed operation '{}' due to {} unsynced local file(s)",
                                op.label,
                                dirty_paths.len()
                            ),
                            details_json: None,
                        });
                    }
                }
                CoordinatedOutcome::InteractivePathPinUpdated { entry, message } => {
                    let _ = self.store.complete_pending_operation(op.id);
                    let _ = self.ops.finish_active(op.id);
                    if self.ops.has_live_waiter(op.id) {
                        self.ops.resolve_waiter(
                            op.id,
                            IpcResponse::Ok(IpcPayload::PathPinUpdated { entry, message }),
                        );
                    }
                }
                CoordinatedOutcome::InteractiveIgnoreRulesUpdated(dto) => {
                    let _ = self.store.complete_pending_operation(op.id);
                    let _ = self.ops.finish_active(op.id);
                    if self.ops.has_live_waiter(op.id) {
                        self.ops.resolve_waiter(
                            op.id,
                            IpcResponse::Ok(IpcPayload::IgnoreRulesUpdated(dto)),
                        );
                    }
                }
                CoordinatedOutcome::InteractiveError { code, message } => {
                    let _ = self.store.complete_pending_operation(op.id);
                    let _ = self.ops.finish_active(op.id);
                    if self.ops.has_live_waiter(op.id) {
                        self.ops
                            .resolve_waiter(op.id, IpcResponse::Error { code, message });
                    } else {
                        tracing::warn!(
                            op_id = op.id,
                            op_kind = %op.op_kind,
                            code = %code,
                            error = %message,
                            "resumed durable operation failed"
                        );
                    }
                }
                CoordinatedOutcome::BackgroundCompleted => {
                    let _ = self.store.complete_pending_operation(op.id);
                    let _ = self.ops.finish_active(op.id);
                }
                CoordinatedOutcome::PreemptedOrCancelled => {
                    let reason = self.ops.finish_active(op.id);
                    if *shutdown_rx.borrow() || reason == Some(PreemptReason::Shutdown) {
                        let _ = self.store.mark_pending_operation_preempted(op.id);
                        break;
                    } else if reason == Some(PreemptReason::Paused) {
                        if self.ops.has_live_waiter(op.id) {
                            let _ = self.store.complete_pending_operation(op.id);
                            self.ops.resolve_waiter(
                                op.id,
                                IpcResponse::Error {
                                    code: "sync_paused".to_string(),
                                    message: "Sync was paused before completion".to_string(),
                                },
                            );
                        } else {
                            let _ = self.store.mark_pending_operation_preempted(op.id);
                        }
                    } else {
                        // Cooperatively preempted by a higher-priority interactive op: preserve
                        // row + any live waiter so this op automatically resumes right afterward!
                        let _ = self.store.mark_pending_operation_preempted(op.id);
                    }
                }
                CoordinatedOutcome::BackgroundTransientError(err_msg) => {
                    let _ = self.ops.finish_active(op.id);
                    self.record_sync_error(err_msg.clone()).await;
                    if op.attempts < MAX_BACKGROUND_OP_ATTEMPTS {
                        let nb = OperationCoordinator::compute_retry_not_before(op.attempts);
                        let _ = self
                            .store
                            .requeue_pending_operation_with_backoff(op.id, &err_msg, nb);
                    } else {
                        let _ = self.store.log_activity(&NewActivityEntry {
                            level: ActivityLevel::Error,
                            category: "operation_failed".to_string(),
                            sync_root_id: op.sync_root_id,
                            box_id: None,
                            rel_path: None,
                            message: format!(
                                "Operation '{}' failed after {} attempts: {err_msg}",
                                op.label, op.attempts
                            ),
                            details_json: None,
                        });
                        let _ = self.store.complete_pending_operation(op.id);
                    }
                }
                CoordinatedOutcome::BackgroundTransientErrorWithProgress(err_msg) => {
                    let _ = self.ops.finish_active(op.id);
                    self.record_sync_error(err_msg.clone()).await;
                    // Reset consecutive failure count because the scan made real forward progress
                    // before hitting a transient interruption.
                    let nb = OperationCoordinator::compute_retry_not_before(1);
                    let _ = self
                        .store
                        .requeue_pending_operation_with_backoff_options(op.id, &err_msg, nb, true);
                }
            }
        }

        self.ops.drop_all_waiters_on_shutdown();
    }

    async fn execute_coordinated_operation(
        &self,
        op: &PendingOperation,
        cancel: &CancelSignal,
        progress: &SyncProgressCallback,
    ) -> CoordinatedOutcome {
        let payload = match DurableOpPayload::from_json(&op.payload_json) {
            Ok(p) => p,
            Err(err) => {
                return CoordinatedOutcome::InteractiveError {
                    code: "invalid_operation".to_string(),
                    message: format!("Corrupt durable operation payload: {err}"),
                };
            }
        };

        match payload {
            DurableOpPayload::LocalWatchSync {
                root_id,
                dirty_prefixes,
                shallow_dirs,
                boxignore_dirs,
                shallow_root_scan,
                full_root_scan,
            } => {
                self.execute_local_watch_sync(
                    root_id,
                    &dirty_prefixes,
                    &shallow_dirs,
                    &boxignore_dirs,
                    shallow_root_scan,
                    full_root_scan,
                    cancel,
                    progress,
                )
                .await
            }
            DurableOpPayload::RemoteEventsSync => {
                self.execute_remote_events_sync(cancel, progress).await
            }
            DurableOpPayload::FlushOnlineDirty => {
                self.execute_flush_online_dirty(cancel, progress).await
            }
            DurableOpPayload::LowFreqScan { root_id } => {
                self.execute_low_freq_scan(root_id, cancel, progress).await
            }
            DurableOpPayload::SyncNow { root_id } => {
                match self.sync_now(root_id, Some(cancel), Some(progress)).await {
                    Ok(msg) => CoordinatedOutcome::InteractiveAck(msg),
                    Err(SyncOpError::Cancelled) => CoordinatedOutcome::PreemptedOrCancelled,
                    Err(SyncOpError::User(code, message)) => {
                        if self.ops.has_live_waiter(op.id) {
                            CoordinatedOutcome::InteractiveError {
                                code: code.to_string(),
                                message,
                            }
                        } else {
                            CoordinatedOutcome::BackgroundTransientError(message)
                        }
                    }
                }
            }
            DurableOpPayload::ScanLocalNow { root_id } => {
                match self
                    .scan_local_now(root_id, Some(cancel), Some(progress))
                    .await
                {
                    Ok(msg) => CoordinatedOutcome::InteractiveAck(msg),
                    Err(SyncOpError::Cancelled) => CoordinatedOutcome::PreemptedOrCancelled,
                    Err(SyncOpError::User(code, message)) => CoordinatedOutcome::InteractiveError {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            DurableOpPayload::MakeSubtreeOnlineOnly { path } => {
                self.ops
                    .update_active_detail(op.id, format!("Switching '{path}' to Online-Only..."));
                match self.make_subtree_online_only(&path).await {
                    Ok(SubtreeRootOutcome::Updated(root)) => {
                        CoordinatedOutcome::InteractiveRootUpdated(root)
                    }
                    Ok(SubtreeRootOutcome::DirtyBlocked {
                        rel_path_prefix,
                        dirty_paths,
                    }) => CoordinatedOutcome::InteractiveDirtyBlocked {
                        rel_path_prefix,
                        dirty_paths,
                    },
                    Err((code, message)) => CoordinatedOutcome::InteractiveError {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            DurableOpPayload::RestoreSubtreeLocal { path } => {
                self.ops
                    .update_active_detail(op.id, format!("Restoring '{path}' to local sync..."));
                match self.restore_subtree_local(&path).await {
                    Ok(SubtreeRootOutcome::Updated(root)) => {
                        CoordinatedOutcome::InteractiveRootUpdated(root)
                    }
                    Ok(SubtreeRootOutcome::DirtyBlocked {
                        rel_path_prefix,
                        dirty_paths,
                    }) => CoordinatedOutcome::InteractiveDirtyBlocked {
                        rel_path_prefix,
                        dirty_paths,
                    },
                    Err((code, message)) => CoordinatedOutcome::InteractiveError {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            DurableOpPayload::DeselectSubtree {
                root_id,
                rel_path_prefix,
                dirty_policy,
            } => {
                self.ops
                    .update_active_detail(op.id, format!("Skipping '{rel_path_prefix}'..."));
                match self
                    .deselect_subtree(root_id, &rel_path_prefix, dirty_policy.into())
                    .await
                {
                    Ok(DeselectIpcOutcome::Done(msg)) => CoordinatedOutcome::InteractiveAck(msg),
                    Ok(DeselectIpcOutcome::DirtyBlocked {
                        rel_path_prefix,
                        dirty_paths,
                    }) => CoordinatedOutcome::InteractiveDirtyBlocked {
                        rel_path_prefix,
                        dirty_paths,
                    },
                    Err((code, message)) => CoordinatedOutcome::InteractiveError {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            DurableOpPayload::IncludeSubtree {
                root_id,
                rel_path_prefix,
                box_item_id,
                hydrate,
            } => {
                self.ops
                    .update_active_detail(op.id, format!("Syncing '{rel_path_prefix}' locally..."));
                match self
                    .include_subtree(root_id, &rel_path_prefix, box_item_id.as_deref(), hydrate)
                    .await
                {
                    Ok(msg) => CoordinatedOutcome::InteractiveAck(msg),
                    Err((code, message)) => CoordinatedOutcome::InteractiveError {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            DurableOpPayload::UpsertSyncRoot {
                box_folder_id,
                name,
                sync_mode,
                local_path,
                local_override_path,
            } => {
                self.ops
                    .update_active_detail(op.id, format!("Updating '{name}'..."));
                match self
                    .upsert_sync_root(
                        &box_folder_id,
                        &name,
                        sync_mode,
                        &local_path,
                        local_override_path.as_deref(),
                    )
                    .await
                {
                    Ok(root) => CoordinatedOutcome::InteractiveRootUpdated(root),
                    Err((code, message)) => CoordinatedOutcome::InteractiveError {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            DurableOpPayload::MoveSyncRoot {
                root_id,
                new_path,
                as_override,
                move_existing_files,
            } => {
                self.ops
                    .update_active_detail(op.id, format!("Moving folder to '{new_path}'..."));
                match self
                    .move_sync_root(root_id, &new_path, as_override, move_existing_files)
                    .await
                {
                    Ok(root) => CoordinatedOutcome::InteractiveRootUpdated(root),
                    Err((code, message)) => CoordinatedOutcome::InteractiveError {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            DurableOpPayload::DeselectSyncRoot {
                root_id,
                dirty_policy,
                delete_local_files,
            } => {
                self.ops
                    .update_active_detail(op.id, "Stopping sync and cleaning up...");
                match self
                    .deselect_sync_root(root_id, dirty_policy.into(), delete_local_files)
                    .await
                {
                    Ok(DeselectIpcOutcome::Done(msg)) => {
                        let _ = self
                            .store
                            .delete_pending_background_operations_for_root(root_id);
                        CoordinatedOutcome::InteractiveAck(msg)
                    }
                    Ok(DeselectIpcOutcome::DirtyBlocked {
                        rel_path_prefix,
                        dirty_paths,
                    }) => CoordinatedOutcome::InteractiveDirtyBlocked {
                        rel_path_prefix,
                        dirty_paths,
                    },
                    Err((code, message)) => CoordinatedOutcome::InteractiveError {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            DurableOpPayload::RenameOnlineOnlyRoot {
                root_or_path,
                new_name,
                new_parent_path,
            } => {
                self.ops
                    .update_active_detail(op.id, format!("Renaming to '{new_name}'..."));
                match self
                    .rename_online_only_root(&root_or_path, &new_name, new_parent_path.as_deref())
                    .await
                {
                    Ok(root) => CoordinatedOutcome::InteractiveRootUpdated(root),
                    Err((code, message)) => CoordinatedOutcome::InteractiveError {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            DurableOpPayload::SetPathPinned { path, pinned } => {
                self.ops.update_active_detail(
                    op.id,
                    if pinned {
                        format!("Keeping '{path}' offline...")
                    } else {
                        format!("Unpinning '{path}'...")
                    },
                );
                match self.set_path_pinned(&path, pinned).await {
                    Ok((entry, message)) => {
                        CoordinatedOutcome::InteractivePathPinUpdated { entry, message }
                    }
                    Err((code, message)) => CoordinatedOutcome::InteractiveError {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            DurableOpPayload::ResolveConflict { box_id, choice } => {
                match self.resolve_conflict(&box_id, choice.into()).await {
                    Ok(msg) => CoordinatedOutcome::InteractiveAck(msg),
                    Err((code, message)) => CoordinatedOutcome::InteractiveError {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            DurableOpPayload::ApplyRecovery { action } => {
                match self.apply_recovery(action, cancel, progress).await {
                    Ok(msg) => CoordinatedOutcome::InteractiveAck(msg),
                    Err((code, message)) => CoordinatedOutcome::InteractiveError {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            DurableOpPayload::UpdateIgnoreRules { mutation } => {
                self.ops
                    .update_active_detail(op.id, "Updating ignore rules...");
                match self.update_ignore_rules(mutation).await {
                    Ok(dto) => CoordinatedOutcome::InteractiveIgnoreRulesUpdated(Box::new(dto)),
                    Err((code, message)) => CoordinatedOutcome::InteractiveError {
                        code: code.to_string(),
                        message,
                    },
                }
            }
        }
    }

    async fn clear_syncing_phase_without_error(&self) {
        {
            let mut st = self.state.lock().await;
            if !st.paused && st.recovery_issues.is_empty() && st.phase == DaemonPhase::Syncing {
                st.phase = DaemonPhase::Idle;
            }
        }
        self.refresh_tray().await;
    }

    /// Consumes `/2.0/events` safely in the presence of carved-out nested `OnlineOnly` FUSE
    /// mounts:
    /// 1. Fetches the raw `/2.0/events` batch before mutating any disk root.
    /// 2. If any remote folder rename/move/trash/delete could affect an ancestor of a mounted
    ///    carved-out `OnlineOnly` child, unmounts affected nested children deepest-first BEFORE
    ///    disk-root `DeleteLocal` / `LocalMoveRename` runs (deferring disk roots whose nested
    ///    child currently has open writers so live FUSE mounts are never corrupted or deleted).
    /// 3. Applies the fetched events to safe roots, heals renamed/moved/trashed `OnlineOnly`
    ///    roots, invalidates FUSE caches, and remounts any temporarily detached `OnlineOnly` roots.
    async fn consume_remote_events_with_fuse_safety(
        &self,
        engine: &SyncEngine,
        targets: &[SyncRoot],
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<(RemoteEventsCycleOutcome, usize), ReconcileError> {
        let fetched = engine.fetch_remote_events_batch_cancellable(cancel).await?;
        let folder_mutation_events: Vec<&BoxEvent> = fetched
            .events
            .iter()
            .filter(|ev| {
                matches!(
                    ev.event_type.as_str(),
                    "ITEM_RENAME"
                        | "ITEM_MOVE"
                        | "ITEM_TRASH"
                        | "ITEM_DELETE"
                        | "ITEM_UNDELETE_VIA_TRASH"
                ) && ev
                    .source
                    .as_ref()
                    .is_none_or(|src| src.item_type == "folder")
            })
            .collect();
        let conservative_unmount_all = fetched.initial_pos.is_none()
            || folder_mutation_events
                .iter()
                .any(|ev| ev.source.as_ref().is_none_or(|src| src.id.is_empty()));
        let mutated_folder_ids: std::collections::HashSet<&str> = folder_mutation_events
            .iter()
            .filter_map(|ev| ev.source.as_ref().map(|s| s.id.as_str()))
            .filter(|id| !id.is_empty())
            .collect();

        let mut safe_targets = targets.to_vec();
        let mut deferred_any_disk_root = false;
        let mut pre_unmounted_any = false;

        if conservative_unmount_all || !mutated_folder_ids.is_empty() {
            let all_roots = self.store.list_sync_roots().unwrap_or_default();
            let hyd_opt = self.current_hydration().await;
            let mut deferred_disk_root_ids = std::collections::HashSet::new();

            for disk_root in targets
                .iter()
                .filter(|r| r.enabled && r.sync_mode != SyncMode::OnlineOnly)
            {
                let nested = nested_online_only_children(&all_roots, disk_root);
                if nested.is_empty() {
                    continue;
                }
                let disk_root_dir = effective_sync_root_path(disk_root);

                // Scope pre-unmounts strictly to nested Online-Only mounts whose own
                // `box_folder_id`, enclosing `disk_root.box_folder_id`, or tracked ancestor folder
                // was actually targeted by a structural folder event (avoiding unmounting all
                // healthy FUSE mounts on unrelated or already-deleted folder events).
                let affected_nested: Vec<&SyncRoot> = if conservative_unmount_all
                    || mutated_folder_ids.contains(disk_root.box_folder_id.as_str())
                {
                    nested.iter().collect()
                } else {
                    nested
                        .iter()
                        .filter(|child| {
                            if mutated_folder_ids.contains(child.box_folder_id.as_str()) {
                                return true;
                            }
                            let child_dir = effective_sync_root_path(child);
                            let Some(rel) = relative_subpath_str(disk_root_dir, child_dir) else {
                                return false;
                            };
                            let mut cur = String::new();
                            for seg in rel.split('/').filter(|s| !s.is_empty()) {
                                if !cur.is_empty() {
                                    cur.push('/');
                                }
                                cur.push_str(seg);
                                if let Ok(Some(anc)) =
                                    self.store.get_tracked_item_by_rel_path(disk_root.id, &cur)
                                {
                                    if mutated_folder_ids.contains(anc.box_id.as_str()) {
                                        return true;
                                    }
                                }
                            }
                            false
                        })
                        .collect()
                };

                if affected_nested.is_empty() {
                    continue;
                }

                let any_open_writer = hyd_opt.as_ref().is_some_and(|h| {
                    affected_nested
                        .iter()
                        .any(|c| h.has_open_writers_for_root(c.id))
                });
                if any_open_writer {
                    tracing::warn!(
                        parent_root_id = disk_root.id,
                        "deferring disk-root remote folder events while nested Online-Only child has open writers"
                    );
                    deferred_disk_root_ids.insert(disk_root.id);
                    deferred_any_disk_root = true;
                    continue;
                }
                for child in &affected_nested {
                    if self
                        .ensure_unmounted_root(child.id, effective_sync_root_path(child))
                        .await
                        .is_ok()
                    {
                        pre_unmounted_any = true;
                    } else {
                        deferred_disk_root_ids.insert(disk_root.id);
                        deferred_any_disk_root = true;
                        break;
                    }
                }
            }

            if !deferred_disk_root_ids.is_empty() {
                safe_targets.retain(|r| !deferred_disk_root_ids.contains(&r.id));
            }
        }

        let outcome = engine
            .apply_fetched_remote_events_with_hooks(
                &safe_targets,
                fetched,
                !deferred_any_disk_root,
                cancel,
                progress,
            )
            .await;

        match outcome {
            Ok(out) => {
                let mut healed = 0usize;
                if !out.events.is_empty() {
                    healed += self
                        .heal_remote_renamed_online_only_roots(engine, &out.events)
                        .await;
                }
                if pre_unmounted_any {
                    let _ = self.sync_online_only_mounts().await;
                }
                if !out.events.is_empty() || out.full_invalidation {
                    self.mount_manager
                        .apply_remote_events(&out.events, out.full_invalidation)
                        .await;
                }
                Ok((out, healed))
            }
            Err(err) => {
                if pre_unmounted_any {
                    let _ = self.sync_online_only_mounts().await;
                }
                Err(err)
            }
        }
    }

    async fn set_syncing_phase(&self, syncing: bool) {
        {
            let mut st = self.state.lock().await;
            if syncing && !st.paused && st.recovery_issues.is_empty() {
                st.phase = DaemonPhase::Syncing;
            }
        }
        self.refresh_tray().await;
    }

    async fn notify_new_move_rejections(&self) {
        let Ok(roots) = self.store.list_sync_roots() else {
            return;
        };
        let notices = collect_undismissed_move_rejections(&self.store, &roots, 10);
        if notices.is_empty() {
            return;
        }
        let prev = self.last_notified_move_rejection_id.load(Ordering::Relaxed);
        let fresh: Vec<_> = notices
            .into_iter()
            .filter(|n| n.activity_id > prev)
            .collect();
        if fresh.is_empty() {
            return;
        }
        if let Some(max_id) = fresh.iter().map(|n| n.activity_id).max() {
            self.last_notified_move_rejection_id
                .fetch_max(max_id, Ordering::Relaxed);
        }

        let body = if fresh.len() == 1 {
            let n = &fresh[0];
            let leaf = Path::new(&n.from_rel_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&n.from_rel_path);
            format!(
                "Box did not allow moving shared {} '{}' to '{}' (collaborator/read-only permission). Kept safely at '{}'.",
                n.item_type, leaf, n.to_rel_path, n.from_rel_path
            )
        } else {
            let first_leaf = Path::new(&fresh[0].from_rel_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&fresh[0].from_rel_path);
            format!(
                "Box did not allow moving {} shared/read-only items (including '{}'). Kept safely at their original locations.",
                fresh.len(),
                first_leaf
            )
        };

        self.notifier
            .notify(
                "OpenBoxSync — Shared Item Kept in Original Folder",
                &body,
                NotificationUrgency::Normal,
            )
            .await;
    }

    async fn copy_rejected_move_target(
        &self,
        activity_id: i64,
    ) -> Result<String, (&'static str, String)> {
        let roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;
        let Some(notice) = find_move_rejection_by_activity_id(&self.store, &roots, activity_id)
        else {
            return Err((
                "not_found",
                format!("Move rejection notice #{activity_id} is no longer active."),
            ));
        };
        if notice.item_type != "file" {
            return Err((
                "unsupported_item_type",
                "1-click target copy is supported for individual shared files.".to_string(),
            ));
        }
        let Some(root) = roots.iter().find(|r| r.id == notice.sync_root_id) else {
            return Err(("root_not_found", "Sync root no longer exists.".to_string()));
        };
        if root.sync_mode == SyncMode::OnlineOnly {
            return Err((
                "invalid_root_mode",
                "Target sync root is Online-Only.".to_string(),
            ));
        }

        let root_dir = effective_sync_root_path(root).to_path_buf();
        let src_path = root_dir.join(&notice.from_rel_path);
        if !src_path.is_file() {
            return Err((
                "source_missing",
                format!(
                    "Original file '{}' is no longer present on disk.",
                    src_path.display()
                ),
            ));
        }

        let chosen_rel = pick_non_colliding_copy_rel_path(&root_dir, &notice.to_rel_path);
        let dst_path = root_dir.join(&chosen_rel);
        {
            let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            guard.suppress_root(root.id, Duration::from_millis(600));
        }
        if let Some(parent) = dst_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| ("io_error", e.to_string()))?;
        }
        std::fs::copy(&src_path, &dst_path).map_err(|e| ("io_error", e.to_string()))?;

        let _ = dismiss_move_rejection(&self.store, Some(activity_id));
        let _ = self.ops.enqueue_local_watch_sync(
            root.id,
            vec![chosen_rel.clone()],
            false,
            false,
            Some(&root.name),
        );

        Ok(format!(
            "Created a separate copy at '{chosen_rel}' while keeping shared original at '{}'.",
            notice.from_rel_path
        ))
    }

    async fn run_periodic_update_check_if_due(&self) {
        if !is_periodic_update_check_due(
            &self.store,
            Utc::now(),
            self.updater_config.check_interval,
        ) {
            return;
        }
        match check_for_updates(
            &self.store,
            &self.updater_config,
            &self.current_version,
            self.appimage_path_override.as_deref(),
            false,
        )
        .await
        {
            Ok(dto) => {
                self.refresh_tray().await;
                if dto.update_available {
                    if let Some(ref rel) = dto.available_release {
                        let already_notified = self
                            .store
                            .get_meta(META_UPDATE_LAST_NOTIFIED_VERSION)
                            .ok()
                            .flatten()
                            .is_some_and(|v| v == rel.version);
                        if !already_notified {
                            let _ = self
                                .store
                                .set_meta(META_UPDATE_LAST_NOTIFIED_VERSION, &rel.version);
                            self.notifier
                                .notify(
                                    &format!("OpenBoxSync v{} Available", rel.version),
                                    "Open OpenBoxSync to review release highlights and upgrade when ready.",
                                    NotificationUrgency::Normal,
                                )
                                .await;
                        }
                    }
                }
            }
            Err(err) => {
                tracing::debug!(error = %err, "periodic GitHub release check skipped/failed");
            }
        }
    }

    async fn apply_self_update(
        &self,
        relaunch_ui: bool,
        appimage_override_arg: Option<&str>,
    ) -> Result<IpcPayload, (&'static str, String)> {
        let explicit_override = appimage_override_arg
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| self.appimage_path_override.clone());
        let Some(target_appimage) = resolve_installed_appimage_path(explicit_override.as_deref())
        else {
            return Err((
                "appimage_not_found",
                "Could not locate an installed .AppImage binary to update in place. Launch OpenBoxSync from an AppImage or pass --appimage-path <FILE>.".to_string(),
            ));
        };

        if self
            .self_update_in_progress
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err((
                "update_in_progress",
                "An OpenBoxSync upgrade is already in progress.".to_string(),
            ));
        }

        struct SelfUpdateGuard {
            flag: Arc<AtomicBool>,
            exec: TwoLaneExecutor,
            resume_on_drop: bool,
        }
        impl Drop for SelfUpdateGuard {
            fn drop(&mut self) {
                self.flag.store(false, Ordering::Release);
                if self.resume_on_drop {
                    self.exec.resume();
                }
            }
        }
        let was_user_paused = self.state.lock().await.user_paused;
        self.executor.pause();
        let mut update_guard = SelfUpdateGuard {
            flag: Arc::clone(&self.self_update_in_progress),
            exec: self.executor.clone(),
            resume_on_drop: !was_user_paused,
        };

        // Ensure no active OnlineOnly staging file is currently mid-upload or active transfer in flight.
        if let Some(hyd) = self.current_hydration().await {
            if tokio::time::timeout(
                Duration::from_secs(5),
                hyd.wait_for_active_uploads(Some(&self.shutdown_cancel)),
            )
            .await
            .is_err()
            {
                return Err((
                    "transfers_in_flight",
                    "Please wait for active Online-Only file uploads to finish before upgrading."
                        .to_string(),
                ));
            }
        }
        let metrics = self.executor.metrics();
        if metrics.fast_in_flight + metrics.heavy_in_flight > 0 {
            return Err((
                "transfers_in_flight",
                "Please wait for active file transfers to finish before restarting for an upgrade."
                    .to_string(),
            ));
        }

        let status = check_for_updates(
            &self.store,
            &self.updater_config,
            &self.current_version,
            Some(&target_appimage),
            true,
        )
        .await
        .map_err(|e| ("update_check_failed", e.to_string()))?;

        let Some(release) = status.available_release.filter(|_| status.update_available) else {
            return Err((
                "already_up_to_date",
                format!(
                    "OpenBoxSync v{} is already up to date.",
                    status.current_version
                ),
            ));
        };

        let recheck_metrics = self.executor.metrics();
        if recheck_metrics.fast_in_flight + recheck_metrics.heavy_in_flight > 0 {
            return Err((
                "transfers_in_flight",
                "A file transfer started while checking for updates — please retry once transfers finish."
                    .to_string(),
            ));
        }

        let outcome = download_verify_and_swap_appimage(
            &self.updater_config,
            &release,
            &self.current_version,
            &target_appimage,
        )
        .await
        .map_err(|e| ("update_failed", e.to_string()))?;

        update_guard.resume_on_drop = false;
        let _ = self.store.set_meta(
            META_PENDING_UPGRADE_COMPLETE_NOTICE,
            &format!("{}->{}", outcome.old_version, outcome.new_version),
        );

        if skipped_update_version(&self.store)
            .ok()
            .flatten()
            .is_some_and(|v| v == outcome.new_version)
        {
            let _ = set_skipped_update_version(&self.store, None);
        }

        let _ = self.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Info,
            category: "self_update_applied".to_string(),
            sync_root_id: None,
            box_id: None,
            rel_path: None,
            message: format!(
                "Verified SHA-256 ({}) and upgraded AppImage in place: v{} -> v{} ({})",
                &outcome.sha256_hex[..12],
                outcome.old_version,
                outcome.new_version,
                outcome.appimage_path.display()
            ),
            details_json: None,
        });

        {
            let mut guard = self
                .pending_self_update_relaunch
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *guard = Some(PendingSelfUpdateRelaunch {
                appimage_path: outcome.appimage_path.clone(),
                relaunch_ui,
            });
        }

        // Trigger graceful shutdown on a short post-response delay so the IPC response flushes
        // over `run.sock` before the listener closes and FUSE mounts unmount cleanly.
        let shutdown_tx = self.shutdown_tx.clone();
        let ops = Arc::clone(&self.ops);
        let exec = self.executor.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(75)).await;
            ops.cancel_active_for_shutdown();
            exec.resume();
            let _ = shutdown_tx.send(true);
        });

        Ok(IpcPayload::SelfUpdateApplied {
            old_version: outcome.old_version,
            new_version: outcome.new_version,
            appimage_path: outcome.appimage_path.display().to_string(),
            restarting_daemon: true,
        })
    }

    async fn evaluate_circuit_breaker_async(&self) -> CircuitBreakerValidity {
        let store = Arc::clone(&self.store);
        let default_limit = self.reconcile_policy.max_local_deletes_per_batch;
        tokio::task::spawn_blocking(move || {
            evaluate_persisted_circuit_breaker(&store, default_limit)
        })
        .await
        .unwrap_or(CircuitBreakerValidity::None)
    }

    /// Re-evaluates any persisted mass-deletion circuit breaker against current roots, deletion
    /// policies, ignore rules, and disk state. Automatically clears outdated pauses and resumes
    /// syncing when the daemon was paused solely for that stale safety stop.
    async fn reconcile_circuit_breaker_state(&self) -> Option<String> {
        let CircuitBreakerValidity::Stale { report, reason } =
            self.evaluate_circuit_breaker_async().await
        else {
            return None;
        };
        let _ = clear_circuit_breaker_report(&self.store);
        tracing::info!(
            root_id = report.sync_root_id,
            root = %report.root_name,
            reason = %reason,
            "automatically cleared outdated mass-deletion safety pause"
        );
        let _ = self.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Info,
            category: "circuit_breaker_auto_cleared".to_string(),
            sync_root_id: Some(report.sync_root_id),
            box_id: None,
            rel_path: None,
            message: format!("Cleared outdated safety pause: {reason}"),
            details_json: None,
        });
        let unpaused = {
            let mut st = self.state.lock().await;
            if !st.user_paused
                && st.recovery_issues.is_empty()
                && st.paused
                && st.phase == DaemonPhase::Error
            {
                st.paused = false;
                st.last_error = None;
                st.phase = compute_active_phase(
                    &st.auth_health,
                    self.store.is_initialized().unwrap_or(false),
                    false,
                );
                true
            } else {
                false
            }
        };
        if unpaused {
            self.executor.resume();
            self.ensure_active_roots_watched_if_missing().await;
            let _ = self.sync_online_only_mounts().await;
            self.ops.wake();
            self.refresh_tray().await;
        }
        Some(reason)
    }

    async fn set_backup_delete_policy(
        &self,
        root_id: i64,
        policy: BackupDeletePolicy,
    ) -> Result<String, (&'static str, String)> {
        let root = self
            .store
            .get_sync_root(root_id)
            .map_err(|e| ("db_error", e.to_string()))?
            .ok_or(("not_found", format!("Sync root #{root_id} not found")))?;
        if root.sync_mode != SyncMode::BackupUploadOnly {
            return Err((
                "unsupported_mode",
                format!(
                    "Root #{} '{}' is in {} mode; delete policy applies only to `backup-upload-only` roots.",
                    root.id,
                    root.name,
                    root.sync_mode.as_str()
                ),
            ));
        }
        self.store
            .set_root_backup_delete_policy(root.id, policy)
            .map_err(|e| ("db_error", e.to_string()))?;
        let cleared_reason = self.reconcile_circuit_breaker_state().await;
        self.refresh_tray().await;
        let mut msg = format!(
            "Updated backup root #{} '{}' -> delete policy {}",
            root.id,
            root.name,
            policy.short_label()
        );
        if let Some(reason) = cleared_reason {
            msg.push_str(&format!(" (cleared outdated safety pause: {reason})"));
        }
        Ok(msg)
    }

    async fn set_root_scan_priority(
        &self,
        root_id: i64,
        priority: RootScanPriority,
    ) -> Result<String, (&'static str, String)> {
        let root = self
            .store
            .get_sync_root(root_id)
            .map_err(|e| ("db_error", e.to_string()))?
            .ok_or(("not_found", format!("Sync root #{root_id} not found")))?;
        self.store
            .set_root_scan_priority(root.id, priority)
            .map_err(|e| ("db_error", e.to_string()))?;
        let dedup_key = format!("low_freq_scan:root={}", root.id);
        let _ = self.store.update_queued_pending_operation_priority(
            &dedup_key,
            priority.to_background_op_priority(),
        );
        self.ops.wake();
        self.refresh_tray().await;
        Ok(format!(
            "Updated sync root #{} '{}' -> scan priority {}",
            root.id,
            root.name,
            priority.as_str()
        ))
    }

    async fn finish_sync_cycle(&self) {
        {
            let mut st = self.state.lock().await;
            if !st.paused {
                st.last_sync_at = Some(format_utc(Utc::now()));
                if st.recovery_issues.is_empty() && st.phase == DaemonPhase::Syncing {
                    st.phase = DaemonPhase::Idle;
                    st.last_error = None;
                }
            }
        }
        self.refresh_tray().await;
    }

    async fn record_sync_error(&self, err_msg: String) {
        {
            let mut st = self.state.lock().await;
            st.last_error = Some(err_msg);
            if !st.paused && st.recovery_issues.is_empty() {
                st.phase = DaemonPhase::Error;
            }
        }
        self.refresh_tray().await;
    }

    async fn process_sync_report(&self, root_id: i64, report: SyncRunReport) -> usize {
        match report {
            SyncRunReport::Completed {
                actions_executed,
                downloads,
                local_moves,
                local_deletes,
                large_conflicts_flagged,
                read_only_preserved,
                read_only_restored,
                ..
            } => {
                if downloads > 0
                    || local_moves > 0
                    || local_deletes > 0
                    || read_only_preserved > 0
                    || read_only_restored > 0
                {
                    let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
                    guard.suppress_root(root_id, Duration::from_secs(2));
                }
                if read_only_restored > 0 {
                    self.notify_new_move_rejections().await;
                }
                if large_conflicts_flagged > 0 {
                    self.notifier
                        .notify(
                            "OpenBoxSync Large File Conflict",
                            &format!(
                                "{large_conflicts_flagged} file(s) >= 500 MB conflicted and are paused for your choice."
                            ),
                            NotificationUrgency::Critical,
                        )
                        .await;
                }
                actions_executed
            }
            SyncRunReport::CircuitBreakerTripped {
                detected_file_deletes,
                limit,
                ..
            } => {
                tracing::error!(
                    root_id,
                    detected_file_deletes,
                    limit,
                    "mass deletion circuit breaker tripped; pausing sync pending user review"
                );
                self.executor.pause();
                {
                    let mut st = self.state.lock().await;
                    st.paused = true;
                    st.phase = DaemonPhase::Error;
                    st.last_error = Some(format!(
                        "Mass deletion circuit breaker tripped ({detected_file_deletes} deletes > limit {limit})"
                    ));
                }
                self.notifier
                    .notify(
                        "OpenBoxSync Paused — Mass Deletion Blocked",
                        &format!(
                            "Blocked {detected_file_deletes} local deletions (limit {limit}). Review before resuming."
                        ),
                        NotificationUrgency::Critical,
                    )
                    .await;
                0
            }
        }
    }

    fn spawn_ui_helper(&self, flag: &'static str) {
        let ui_bin = resolve_ui_binary_path();
        let mut cmd = tokio::process::Command::new(&ui_bin);
        cmd.arg("--home").arg(self.paths.root());
        let trimmed_flag = flag.trim();
        if !trimmed_flag.is_empty() && trimmed_flag != "--ui" {
            cmd.arg(trimmed_flag);
        }
        cmd.arg("--api-base-url")
            .arg(&self.api_base_url)
            .arg("--upload-base-url")
            .arg(&self.upload_base_url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for token_var in ["XDG_ACTIVATION_TOKEN", "DESKTOP_STARTUP_ID"] {
            if let Some(val) = std::env::var_os(token_var).filter(|v| !v.is_empty()) {
                cmd.env(token_var, val);
            }
        }
        match cmd.spawn() {
            Ok(mut child) => {
                tokio::spawn(async move {
                    let _ = child.wait().await;
                });
            }
            Err(err) => {
                tracing::warn!(
                    bin = %ui_bin.display(),
                    flag,
                    error = %err,
                    "failed to spawn openboxsync-ui helper"
                );
            }
        }
    }

    // --- Hydration Cache, Pinning, Recursive Badge Roll-Up & File Manager Badges IPC ---

    async fn get_hydration_status(&self) -> Result<HydrationStatusDto, (&'static str, String)> {
        let default_dir = self.paths.default_hydration_cache_dir();
        let mounted_online_only_roots = self.mount_manager.mounted_root_ids().await.len();

        if let Some(hyd) = self.current_hydration().await {
            let stats = hyd
                .stats()
                .await
                .map_err(|e| ("hydration_error", e.to_string()))?;
            let is_default = paths_equal_canon_or_lex(&stats.cache_dir, &default_dir);
            return Ok(HydrationStatusDto {
                cache_dir: stats.cache_dir.display().to_string(),
                default_cache_dir: default_dir.display().to_string(),
                is_default_cache_dir: is_default,
                max_cache_bytes: stats.max_cache_bytes,
                idle_evict_secs: stats.idle_evict_secs,
                thumbnailer_guard_bytes: stats.thumbnailer_guard_bytes,
                clean_block_count: stats.clean_block_count,
                clean_cache_bytes: stats.clean_cache_bytes,
                active_read_blocks: stats.active_read_blocks,
                dirty_file_count: stats.dirty_file_count,
                dirty_locked_bytes: stats.dirty_locked_bytes,
                pinned_file_count: stats.pinned_file_count,
                pinned_bytes: stats.pinned_bytes,
                mounted_online_only_roots,
            });
        }

        let settings = self
            .store
            .load_hydration_settings(&self.paths)
            .map_err(|e| ("db_error", e.to_string()))?;
        let dirty_rows = self
            .store
            .list_all_dirty_staging_files()
            .unwrap_or_default();
        let dirty_locked_bytes: u64 = dirty_rows
            .iter()
            .map(|r| {
                std::fs::metadata(&r.staging_path)
                    .map(|m| m.len())
                    .unwrap_or(r.size.max(0) as u64)
            })
            .sum();
        let pinned_rows = self.store.list_all_pinned_items().unwrap_or_default();
        let mut pinned_file_count = 0usize;
        let mut pinned_bytes = 0u64;
        for p in pinned_rows {
            if p.item_type == ItemType::File && p.hydrated {
                if let Some(ref p_str) = p.pinned_path {
                    if let Ok(m) = std::fs::metadata(p_str) {
                        pinned_file_count += 1;
                        pinned_bytes += m.len();
                    }
                }
            }
        }
        let is_default = paths_equal_canon_or_lex(&settings.cache_dir, &default_dir);

        Ok(HydrationStatusDto {
            cache_dir: settings.cache_dir.display().to_string(),
            default_cache_dir: default_dir.display().to_string(),
            is_default_cache_dir: is_default,
            max_cache_bytes: settings.max_cache_bytes,
            idle_evict_secs: settings.idle_evict_secs,
            thumbnailer_guard_bytes: settings.thumbnailer_guard_bytes,
            clean_block_count: 0,
            clean_cache_bytes: 0,
            active_read_blocks: 0,
            dirty_file_count: dirty_rows.len(),
            dirty_locked_bytes,
            pinned_file_count,
            pinned_bytes,
            mounted_online_only_roots,
        })
    }

    async fn update_hydration_settings(
        &self,
        max_cache_bytes: u64,
        idle_evict_secs: u64,
        thumbnailer_guard_bytes: Option<u64>,
    ) -> Result<HydrationStatusDto, (&'static str, String)> {
        if max_cache_bytes == 0 {
            return Err((
                "invalid_settings",
                "Max cache size must be greater than 0 bytes".to_string(),
            ));
        }

        if let Some(hyd) = self.current_hydration().await {
            let cur = hyd.settings().await;
            let next_guard = thumbnailer_guard_bytes.unwrap_or(cur.thumbnailer_guard_bytes);
            hyd.update_limits(max_cache_bytes, idle_evict_secs, next_guard)
                .await
                .map_err(|e| ("hydration_error", e.to_string()))?;
        } else {
            let mut next = self
                .store
                .load_hydration_settings(&self.paths)
                .map_err(|e| ("db_error", e.to_string()))?;
            next.max_cache_bytes = max_cache_bytes;
            next.idle_evict_secs = idle_evict_secs;
            if let Some(gb) = thumbnailer_guard_bytes {
                next.thumbnailer_guard_bytes = gb;
            }
            self.store
                .save_hydration_settings(&self.paths, &next)
                .map_err(|e| ("db_error", e.to_string()))?;
        }

        self.get_hydration_status().await
    }

    async fn move_hydration_cache(
        &self,
        new_cache_dir: &str,
    ) -> Result<HydrationStatusDto, (&'static str, String)> {
        let trimmed = new_cache_dir.trim();
        if trimmed.is_empty() {
            return Err((
                "invalid_path",
                "Hydration cache directory path cannot be empty".to_string(),
            ));
        }
        let dst = Path::new(trimmed);
        let roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;
        validate_cache_path_not_in_sync_roots(dst, &self.paths, &roots)
            .map_err(|e| ("invalid_cache_path", e.to_string()))?;

        if let Some(hyd) = self.current_hydration().await {
            hyd.move_cache_dir(dst)
                .await
                .map_err(|e| ("move_cache_failed", e.to_string()))?;
            self.mount_manager.refresh_all_overlays().await;
        } else {
            let mut next = self
                .store
                .load_hydration_settings(&self.paths)
                .map_err(|e| ("db_error", e.to_string()))?;
            if dst.exists() {
                if !dst.is_dir() {
                    return Err((
                        "invalid_cache_path",
                        format!("Destination path {} is not a directory", dst.display()),
                    ));
                }
                if dst != next.cache_dir
                    && std::fs::read_dir(dst)
                        .map_err(|e| ("io_error", e.to_string()))?
                        .next()
                        .is_some()
                {
                    return Err((
                        "invalid_cache_path",
                        format!(
                            "Destination directory {} already exists and is not empty",
                            dst.display()
                        ),
                    ));
                }
            }
            std::fs::create_dir_all(dst).map_err(|e| ("io_error", e.to_string()))?;
            next.cache_dir = dst.to_path_buf();
            self.store
                .save_hydration_settings(&self.paths, &next)
                .map_err(|e| ("db_error", e.to_string()))?;
        }

        self.get_hydration_status().await
    }

    async fn empty_hydration_cache(
        &self,
    ) -> Result<(usize, u64, HydrationStatusDto), (&'static str, String)> {
        let (evicted_blocks, evicted_bytes) = if let Some(hyd) = self.current_hydration().await {
            let rep = hyd
                .empty_clean_cache()
                .await
                .map_err(|e| ("hydration_error", e.to_string()))?;
            (rep.evicted_blocks, rep.evicted_bytes)
        } else {
            (0, 0)
        };
        let status = self.get_hydration_status().await?;
        Ok((evicted_blocks, evicted_bytes, status))
    }

    fn get_badges_status(&self) -> BadgesStatusDto {
        query_file_manager_badges_status(Some(&self.store), &self.paths, &self.env.real_user_home)
    }

    fn notify_badge_epoch_for_paths(&self, changed_paths: &[PathBuf]) {
        bump_file_manager_badge_epoch(
            &self.env.real_user_home,
            Some(self.paths.root()),
            changed_paths,
        );
    }

    async fn set_file_manager_badges(
        &self,
        enabled: bool,
    ) -> Result<BadgesStatusDto, (&'static str, String)> {
        let store = Arc::clone(&self.store);
        let paths = self.paths.clone();
        let real_home = self.env.real_user_home.clone();
        let exec_opt = self.env.current_exec.clone();

        // Offload file-manager badge installation / optional 5-30s host KF6 CMake `.so` compile
        // off Tokio async worker threads so IPC and sync loops remain completely responsive.
        let dto = tokio::task::spawn_blocking(
            move || -> Result<BadgesStatusDto, (&'static str, String)> {
                if enabled {
                    let Some(exec_path) = exec_opt.as_deref() else {
                        return Err((
                            "no_exec_path",
                            "Cannot install file manager badges without executable path"
                                .to_string(),
                        ));
                    };
                    install_file_manager_badges(
                        Some(&store),
                        &paths,
                        &real_home,
                        exec_path,
                        &BadgesInstallOptions {
                            refresh_desktop_caches: true,
                            dolphin_plugin_so_override: None,
                        },
                    )
                    .map_err(|e| ("badges_install_failed", e.to_string()))
                    .map(|r| r.status)
                } else {
                    uninstall_file_manager_badges(Some(&store), &paths, &real_home, true)
                        .map_err(|e| ("badges_uninstall_failed", e.to_string()))
                        .map(|r| r.status)
                }
            },
        )
        .await
        .map_err(|e| ("badges_install_failed", e.to_string()))??;
        self.refresh_tray().await;
        Ok(dto)
    }

    async fn unsync_paths(
        &self,
        raw_paths: &[String],
        confirm_entire_root: bool,
    ) -> Result<(Vec<UnsyncPathResultDto>, String), (&'static str, String)> {
        if raw_paths.is_empty() {
            return Err(("invalid_path", "At least one path is required".to_string()));
        }

        let mut results = Vec::with_capacity(raw_paths.len());
        let mut touched_paths = Vec::with_capacity(raw_paths.len());

        for raw in raw_paths {
            if raw.is_empty() {
                return Err(("invalid_path", "Target path cannot be empty".to_string()));
            }
            let target_path = Path::new(raw);
            let all_roots = self
                .store
                .list_sync_roots()
                .map_err(|e| ("db_error", e.to_string()))?;
            let Some((root, rel_path)) = match_path_to_sync_root(target_path, &all_roots) else {
                return Err((
                    "not_in_sync_root",
                    format!(
                        "Path '{}' is not inside any configured OpenBoxSync folder",
                        target_path.display()
                    ),
                ));
            };

            if root.sync_mode == SyncMode::BackupUploadOnly {
                return Err((
                    "unsupported_mode",
                    format!(
                        "Folder '{}' uses read-only Server Backup (Upload-Only) mode and cannot be unsynced from the right-click menu.",
                        root.name
                    ),
                ));
            }

            let norm_rel = rel_path.trim_matches('/').to_string();
            if norm_rel.is_empty() {
                let root_eff = effective_sync_root_path(&root).to_path_buf();
                if root.sync_mode == SyncMode::OnlineOnly {
                    if let Some(parent_root) = find_enclosing_disk_root(&all_roots, &root_eff) {
                        // Carved-out Online-Only child folder inside a local sync root: check zero
                        // dirty edits, unmount & remove the child mountpoint, and ensure the
                        // parent root keeps its exclusion rules so it stays unsynced on this PC!
                        if let Some(hyd) = self.current_hydration().await {
                            if hyd.has_open_writers_for_root(root.id) {
                                return Err((
                                    "dirty_local_edits",
                                    format!(
                                        "Cannot unsync '{}' while files are open for writing",
                                        root.name
                                    ),
                                ));
                            }
                        }
                        let dirty_rows = self
                            .store
                            .list_dirty_staging_for_root(root.id)
                            .map_err(|e| ("db_error", e.to_string()))?;
                        if !dirty_rows.is_empty() {
                            return Err((
                                "dirty_local_edits",
                                format!(
                                    "Cannot unsync '{}' while {} unsynced file(s) exist (including '{}')",
                                    root.name,
                                    dirty_rows.len(),
                                    dirty_rows[0].rel_path
                                ),
                            ));
                        }
                        let rel_in_parent =
                            relative_subpath_str(effective_sync_root_path(&parent_root), &root_eff)
                                .unwrap_or_else(|| root.name.clone());
                        {
                            let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
                            guard.suppress_root(parent_root.id, Duration::from_secs(3));
                        }
                        self.ensure_unmounted_root(root.id, &root_eff).await?;
                        self.cleanup_pinned_disk_files_for_root(root.id, None);
                        self.cleanup_staging_disk_files_for_root(root.id, None);
                        let _ = self.store.add_exclusion_rule(
                            parent_root.id,
                            ExclusionRuleType::BoxItemId,
                            &root.box_folder_id,
                        );
                        let _ = self.store.add_exclusion_rule(
                            parent_root.id,
                            ExclusionRuleType::RelPath,
                            &normalize_rel_path(&rel_in_parent),
                        );
                        let _ = std::fs::remove_file(root_eff.join(ROOT_MARKER_FILENAME));
                        let _ = std::fs::remove_file(root_eff.join(LEGACY_ROOT_MARKER_FILENAME));
                        let _ = std::fs::remove_dir(&root_eff);
                        self.store
                            .deselect_sync_root(root.id)
                            .map_err(|e| ("db_error", e.to_string()))?;
                        let _ = self.store.reclaim_space();
                        self.sync_watcher_root_unwatch_async(parent_root.id).await;
                        self.refresh_tray().await;
                        let msg =
                            format!("Unsynced '{}' from this PC (kept safe on Box)", root.name);
                        touched_paths.push(root_eff);
                        results.push(UnsyncPathResultDto {
                            path: raw.clone(),
                            sync_root_id: parent_root.id,
                            rel_path: normalize_rel_path(&rel_in_parent),
                            removed_entire_root: true,
                            message: msg,
                        });
                        continue;
                    }
                }

                if !confirm_entire_root {
                    return Err((
                        "confirmation_required",
                        format!(
                            "'{}' is an entire top-level sync folder ({}). Pass --yes (or use OpenBoxSync -> My Folders -> Stop Syncing) to confirm unsyncing the entire folder.",
                            root.name,
                            root_eff.display()
                        ),
                    ));
                }

                match self
                    .deselect_sync_root(root.id, DeselectDirtyPolicy::AbortIfDirty, true)
                    .await?
                {
                    DeselectIpcOutcome::Done(msg) => {
                        touched_paths.push(root_eff);
                        results.push(UnsyncPathResultDto {
                            path: raw.clone(),
                            sync_root_id: root.id,
                            rel_path: String::new(),
                            removed_entire_root: true,
                            message: msg,
                        });
                    }
                    DeselectIpcOutcome::DirtyBlocked { dirty_paths, .. } => {
                        return Err((
                            "dirty_local_edits",
                            format!(
                                "Cannot unsync '{}' while {} unsynced file(s) exist (including '{}')",
                                root.name,
                                dirty_paths.len(),
                                dirty_paths.first().map(String::as_str).unwrap_or("")
                            ),
                        ));
                    }
                }
                continue;
            }

            match self
                .deselect_subtree(root.id, &norm_rel, DeselectDirtyPolicy::AbortIfDirty)
                .await?
            {
                DeselectIpcOutcome::Done(msg) => {
                    touched_paths.push(target_path.to_path_buf());
                    results.push(UnsyncPathResultDto {
                        path: raw.clone(),
                        sync_root_id: root.id,
                        rel_path: norm_rel,
                        removed_entire_root: false,
                        message: msg,
                    });
                }
                DeselectIpcOutcome::DirtyBlocked { dirty_paths, .. } => {
                    return Err((
                        "dirty_local_edits",
                        format!(
                            "Cannot unsync '{}' while {} unsynced file(s) exist (including '{}')",
                            norm_rel,
                            dirty_paths.len(),
                            dirty_paths.first().map(String::as_str).unwrap_or("")
                        ),
                    ));
                }
            }
        }

        self.notify_badge_epoch_for_paths(&touched_paths);
        let summary = if results.len() == 1 {
            results[0].message.clone()
        } else {
            format!(
                "Unsynced {} items from this PC (kept safe on Box)",
                results.len()
            )
        };
        Ok((results, summary))
    }

    async fn list_unsynced_remote_folders(
        &self,
        raw_path: &str,
    ) -> Result<UnsyncedRemoteFoldersDto, (&'static str, String)> {
        if raw_path.is_empty() {
            return Err((
                "invalid_path",
                "Target directory path cannot be empty".to_string(),
            ));
        }
        let engine = self.current_engine().await.ok_or((
            "auth_missing",
            "Sign into Box first to browse unsynced cloud folders".to_string(),
        ))?;

        let input_path = Path::new(raw_path);
        let target_dir = match std::fs::symlink_metadata(input_path) {
            Ok(m) if !m.is_dir() => input_path.parent().unwrap_or(input_path).to_path_buf(),
            _ => input_path.to_path_buf(),
        };

        let all_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;
        let Some((root, rel_path)) = match_path_to_sync_root(&target_dir, &all_roots) else {
            return Err((
                "not_in_sync_root",
                format!(
                    "Directory '{}' is not inside any configured OpenBoxSync folder",
                    target_dir.display()
                ),
            ));
        };

        let norm_rel = rel_path.trim_matches('/').to_string();
        let box_folder_id = if norm_rel.is_empty() {
            root.box_folder_id.clone()
        } else if let Ok(Some(tracked)) =
            self.store.get_tracked_item_by_rel_path(root.id, &norm_rel)
        {
            if tracked.item_type != ItemType::Folder {
                return Err((
                    "not_a_directory",
                    format!("'{}' is a file, not a folder", target_dir.display()),
                ));
            }
            tracked.box_id
        } else {
            let (entry, _) =
                resolve_remote_entry_by_rel_path(&engine.client, &root.box_folder_id, &norm_rel)
                    .await
                    .map_err(|e| ("not_found", e))?;
            if entry.item_type != "folder" {
                return Err((
                    "not_a_directory",
                    format!("'{}' is not a folder on Box", target_dir.display()),
                ));
            }
            entry.id
        };

        let remote_entries = engine
            .client
            .list_all_folder_items(&box_folder_id)
            .await
            .map_err(|e| ("box_api_error", e.to_string()))?;

        let active_separate_box_ids: std::collections::HashSet<&str> = all_roots
            .iter()
            .filter(|r| r.enabled && r.id != root.id)
            .map(|r| r.box_folder_id.as_str())
            .collect();
        let ignore = self.load_root_ignore_filter(&root);
        let root_eff = effective_sync_root_path(&root);

        let mut unsynced_folders = Vec::new();
        for item in remote_entries {
            if item.item_type != "folder" {
                continue;
            }
            if active_separate_box_ids.contains(item.id.as_str()) {
                continue;
            }
            let child_rel = if norm_rel.is_empty() {
                item.name.clone()
            } else {
                format!("{norm_rel}/{}", item.name)
            };
            let norm_child_rel = normalize_rel_path(&child_rel);
            let excluded_by_ignore =
                ignore.should_ignore_remote(&item.id, "folder", &norm_child_rel, &item.name);
            let missing_on_disk =
                root.sync_mode != SyncMode::OnlineOnly && !root_eff.join(&norm_child_rel).exists();

            if excluded_by_ignore || missing_on_disk {
                let modified_at = item.effective_modified_at().map(str::to_string);
                unsynced_folders.push(UnsyncedRemoteFolderEntryDto {
                    web_url: format!("https://app.box.com/folder/{}", item.id),
                    box_id: item.id,
                    name: item.name,
                    rel_path_in_root: norm_child_rel,
                    modified_at,
                });
            }
        }
        unsynced_folders.sort_by(|a, b| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
                .then_with(|| a.name.cmp(&b.name))
        });

        Ok(UnsyncedRemoteFoldersDto {
            target_dir: target_dir.display().to_string(),
            sync_root_id: root.id,
            root_name: root.name,
            sync_mode: root.sync_mode,
            box_folder_id,
            rel_path: norm_rel,
            unsynced_folders,
        })
    }

    async fn refresh_paths(&self, raw_paths: &[String]) -> Result<String, (&'static str, String)> {
        if raw_paths.is_empty() {
            return Err(("invalid_path", "At least one path is required".to_string()));
        }
        let engine = self.ensure_sync_allowed().await?;
        let all_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;

        let mut targets: Vec<(SyncRoot, String, PathBuf)> = Vec::new();
        for raw in raw_paths {
            if raw.is_empty() {
                continue;
            }
            let p = Path::new(raw);
            let Some((root, rel)) = match_path_to_sync_root(p, &all_roots) else {
                return Err((
                    "not_in_sync_root",
                    format!(
                        "Path '{}' is not inside any configured OpenBoxSync folder",
                        p.display()
                    ),
                ));
            };
            let norm_rel = rel.trim_matches('/').to_string();
            if !targets
                .iter()
                .any(|(r, existing_rel, _)| r.id == root.id && existing_rel == &norm_rel)
            {
                targets.push((root, norm_rel, p.to_path_buf()));
            }
        }
        if targets.is_empty() {
            return Err(("invalid_path", "No valid target paths provided".to_string()));
        }

        self.set_syncing_phase(true).await;
        let mut total_actions = 0usize;

        // Pull incremental remote `/2.0/events` once if a stream cursor is active.
        if self.store.event_stream_position().ok().flatten().is_some() {
            let remote_roots: Vec<SyncRoot> = all_roots
                .iter()
                .filter(|r| r.enabled && root_needs_remote_events(r))
                .cloned()
                .collect();
            if let Ok((_outcome, ev_actions)) = self
                .consume_remote_events_with_fuse_safety(&engine, &remote_roots, None, None)
                .await
            {
                total_actions += ev_actions;
            }
        }

        let hyd_opt = self.current_hydration().await;
        let mut touched_paths = Vec::with_capacity(targets.len());

        for (root, norm_rel, orig_path) in targets {
            touched_paths.push(orig_path);
            if !root.enabled {
                continue;
            }
            match root.sync_mode {
                SyncMode::OnlineOnly => {
                    if let Some(ref hyd) = hyd_opt {
                        let _ = hyd.wait_for_active_uploads(None).await;
                        if let Ok(dirty_rows) = self.store.list_dirty_staging_for_root(root.id) {
                            let prefix_slash = format!("{norm_rel}/");
                            for d in dirty_rows.into_iter().filter(|d| {
                                d.dirty_state == DirtyStagingState::PendingUpload
                                    && (norm_rel.is_empty()
                                        || d.rel_path == norm_rel
                                        || d.rel_path.starts_with(&prefix_slash))
                            }) {
                                if hyd.flush_dirty_file(root.id, &d.rel_path).await.is_ok() {
                                    total_actions += 1;
                                }
                            }
                        }
                    }
                    self.mount_manager.invalidate_root(root.id).await;
                }
                SyncMode::ActiveTwoWay | SyncMode::LowFreqClone => {
                    {
                        let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
                        guard.suppress_root(root.id, Duration::from_secs(2));
                    }
                    let rep = if norm_rel.is_empty() {
                        engine
                            .reconcile_and_sync_root(&root, root.sync_mode.uses_inotify())
                            .await
                            .map_err(|e| ("sync_failed", e.to_string()))?
                    } else {
                        engine
                            .reconcile_subtree_from_box(&root, &norm_rel, true)
                            .await
                            .map_err(|e| ("sync_failed", e.to_string()))?
                    };
                    total_actions += self.process_sync_report(root.id, rep).await;
                    if norm_rel.is_empty() {
                        self.sync_watcher_from_store_async().await;
                    } else {
                        self.sync_watcher_root_watch_subtree_async(root.id, &norm_rel)
                            .await;
                    }
                }
                SyncMode::BackupUploadOnly => {
                    let rep = if norm_rel.is_empty() {
                        engine
                            .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
                            .await
                            .map_err(|e| ("sync_failed", e.to_string()))?
                    } else {
                        let prefixes = vec![norm_rel.clone()];
                        engine
                            .reconcile_local_subtrees_with_hooks(&root, &prefixes, None, None)
                            .await
                            .map_err(|e| ("sync_failed", e.to_string()))?
                    };
                    total_actions += self.process_sync_report(root.id, rep).await;
                }
            }
        }

        self.finish_sync_cycle().await;
        self.notify_badge_epoch_for_paths(&touched_paths);
        Ok(format!(
            "Refreshed {} path(s) from Box ({total_actions} transfer action(s))",
            touched_paths.len()
        ))
    }

    async fn set_path_pinned(
        &self,
        raw_path: &str,
        pinned: bool,
    ) -> Result<(PathBadgeEntry, String), (&'static str, String)> {
        if raw_path.trim().is_empty() {
            return Err(("invalid_path", "Target path cannot be empty".to_string()));
        }
        // Preserve valid trailing spaces in Linux filenames (`raw_path`, NOT `raw_path.trim()`).
        let target_path = Path::new(raw_path);
        let roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;
        let Some((root, rel_path)) = match_path_to_sync_root(target_path, &roots) else {
            return Err((
                "not_in_sync_root",
                format!(
                    "Path '{}' is not inside any configured OpenBoxSync folder",
                    target_path.display()
                ),
            ));
        };

        if root.sync_mode != SyncMode::OnlineOnly {
            return Err((
                "unsupported_mode",
                format!(
                    "Folder '{}' uses {:?} mode (all selected files are already kept offline). Switch the folder to Online-Only mode to pin/unpin individual items.",
                    root.name, root.sync_mode
                ),
            ));
        }

        // Fast path: delegate to active `OnlineOnly` FUSE mount if mounted.
        if let Some(mount_res) = self
            .mount_manager
            .set_rel_path_pinned(root.id, &rel_path, pinned)
            .await
        {
            return match mount_res {
                Ok((status, now_pinned, is_dir)) => {
                    let action_lbl = if pinned {
                        "Pinned offline"
                    } else {
                        "Set to Online-Only"
                    };
                    let entry = PathBadgeEntry {
                        path: raw_path.to_string(),
                        status,
                        pinned: now_pinned,
                        sync_mode: Some(root.sync_mode),
                        sync_root_id: Some(root.id),
                        is_dir,
                        detail: None,
                    };
                    self.notify_badge_epoch_for_paths(&[target_path.to_path_buf()]);
                    Ok((entry, format!("{action_lbl}: {}", target_path.display())))
                }
                Err(errno) => Err((
                    "pin_failed",
                    format!(
                        "Failed updating pin state on '{}' (errno {errno})",
                        target_path.display()
                    ),
                )),
            };
        }

        // Headless / unmounted fallback via `BoxApiClient` + `HydrationCacheManager`.
        let engine = self.current_engine().await.ok_or((
            "auth_missing",
            "Box authentication is required to pin or unpin Online-Only items".to_string(),
        ))?;
        let hyd = self.current_hydration().await.ok_or((
            "auth_missing",
            "Hydration cache is not initialized yet".to_string(),
        ))?;

        let is_dir = self
            .set_online_only_pinned_headless(&root, &rel_path, pinned, &engine.client, &hyd)
            .await?;
        let entry = self
            .query_single_path_badge(raw_path, &roots, engine.as_ref(), hyd.as_ref())
            .await;
        let final_entry = PathBadgeEntry { is_dir, ..entry };
        self.notify_badge_epoch_for_paths(&[target_path.to_path_buf()]);
        let action_lbl = if pinned {
            "Pinned offline"
        } else {
            "Set to Online-Only"
        };
        Ok((
            final_entry,
            format!("{action_lbl}: {}", target_path.display()),
        ))
    }

    async fn set_online_only_pinned_headless(
        &self,
        root: &SyncRoot,
        rel_path: &str,
        pinned: bool,
        client: &BoxApiClient,
        hyd: &HydrationCacheManager,
    ) -> Result<bool, (&'static str, String)> {
        let norm_rel = rel_path.trim_matches('/');
        let ignore = self.load_root_ignore_filter(root);

        if norm_rel.is_empty() {
            if pinned {
                self.pin_remote_folder_recursive_headless(
                    root.id,
                    &root.box_folder_id,
                    "",
                    &ignore,
                    client,
                    hyd,
                )
                .await?;
            } else {
                hyd.unpin_subtree(root.id, "")
                    .await
                    .map_err(|e| ("pin_failed", e.to_string()))?;
            }
            return Ok(true);
        }

        let (entry, parent_box_id) =
            resolve_remote_entry_by_rel_path(client, &root.box_folder_id, norm_rel)
                .await
                .map_err(|e| ("pin_failed", e))?;

        if entry.item_type == "folder" {
            if pinned {
                self.pin_remote_folder_recursive_headless(
                    root.id, &entry.id, norm_rel, &ignore, client, hyd,
                )
                .await?;
            } else {
                hyd.unpin_subtree(root.id, norm_rel)
                    .await
                    .map_err(|e| ("pin_failed", e.to_string()))?;
            }
            Ok(true)
        } else {
            if pinned {
                let spec = RemoteFileSpec::from_box_entry(root.id, norm_rel, parent_box_id, &entry);
                hyd.pin_file_offline(&spec)
                    .await
                    .map_err(|e| ("pin_failed", e.to_string()))?;
            } else {
                hyd.unpin_item(root.id, &entry.id)
                    .await
                    .map_err(|e| ("pin_failed", e.to_string()))?;
            }
            Ok(false)
        }
    }

    async fn pin_remote_folder_recursive_headless(
        &self,
        root_id: i64,
        folder_box_id: &str,
        folder_rel: &str,
        ignore: &IgnoreFilter,
        client: &BoxApiClient,
        hyd: &HydrationCacheManager,
    ) -> Result<(), (&'static str, String)> {
        let mut stack = vec![(folder_box_id.to_string(), folder_rel.to_string())];
        while let Some((cur_fid, cur_rel)) = stack.pop() {
            hyd.pin_folder_offline(root_id, &cur_fid, &cur_rel)
                .map_err(|e| ("pin_failed", e.to_string()))?;
            let items = client
                .list_all_folder_items(&cur_fid)
                .await
                .map_err(|e| ("box_api_error", e.to_string()))?;
            for item in items {
                let child_rel = if cur_rel.is_empty() {
                    item.name.clone()
                } else {
                    format!("{cur_rel}/{}", item.name)
                };
                if ignore.should_ignore_remote(&item.id, &item.item_type, &child_rel, &item.name) {
                    continue;
                }
                if item.item_type == "folder" {
                    stack.push((item.id, child_rel));
                } else if item.item_type == "file" {
                    let spec = RemoteFileSpec::from_box_entry(root_id, &child_rel, &cur_fid, &item);
                    hyd.pin_file_offline(&spec)
                        .await
                        .map_err(|e| ("pin_failed", e.to_string()))?;
                }
            }
        }
        Ok(())
    }

    async fn query_path_badges(
        &self,
        paths: &[String],
    ) -> Result<Vec<PathBadgeEntry>, (&'static str, String)> {
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        if paths.len() > MAX_BADGE_QUERY_PATHS {
            return Err((
                "batch_too_large",
                format!(
                    "QueryPathBadges supports at most {MAX_BADGE_QUERY_PATHS} paths per request"
                ),
            ));
        }

        let permit = tokio::time::timeout(
            BADGE_QUERY_ACQUIRE_TIMEOUT,
            Arc::clone(&self.badge_query_sem).acquire_owned(),
        )
        .await
        .map_err(|_| {
            (
                "daemon_busy",
                "Badge query queue is busy; retry shortly".to_string(),
            )
        })?
        .map_err(|_| ("daemon_busy", "Badge query semaphore closed".to_string()))?;

        let roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;
        let engine = self.current_engine().await;
        let hyd = self.current_hydration().await;

        let (watched_root_ids, mut watcher_dirty_by_root) = {
            let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            let ids: std::collections::HashSet<i64> =
                guard.watched_root_ids().into_iter().collect();
            (ids, guard.pending_dirty_snapshot())
        };
        for (rid, summary) in self.ops.active_or_queued_dirty_by_root() {
            watcher_dirty_by_root
                .entry(rid)
                .or_default()
                .merge_from(&summary);
        }

        enum BatchSlot {
            Resolved(PathBadgeEntry),
            PendingUnmatched(PathBuf),
            PendingOnlineOnly { root: SyncRoot, rel_path: String },
            PendingDisk { root: SyncRoot, norm_rel: String },
        }

        let prepared_roots = build_prepared_badge_roots(&roots);
        let mut slots: Vec<BatchSlot> = Vec::with_capacity(paths.len());
        let mut needed_online_root_ids: std::collections::HashSet<i64> =
            std::collections::HashSet::new();
        let mut disk_root_ids: std::collections::HashSet<i64> = std::collections::HashSet::new();

        for raw in paths {
            // Preserve valid trailing spaces in Linux filenames (`raw`, NOT `raw.trim()`).
            let target_path = Path::new(raw);
            // Zero-syscall lexical match on the async worker; symlink-outside-root fallback runs
            // strictly inside `spawn_blocking` below with cached root prefixes.
            let Some((root, rel_path)) =
                match_path_to_prepared_roots_lexical(target_path, &prepared_roots)
            else {
                slots.push(BatchSlot::PendingUnmatched(target_path.to_path_buf()));
                continue;
            };

            if !rel_path.is_empty()
                && matches!(
                    rel_path.as_str(),
                    ROOT_MARKER_FILENAME | LEGACY_ROOT_MARKER_FILENAME | ".noindex"
                )
            {
                slots.push(BatchSlot::Resolved(PathBadgeEntry {
                    path: raw.clone(),
                    status: PathBadgeStatus::Ignored,
                    pinned: false,
                    sync_mode: Some(root.sync_mode),
                    sync_root_id: Some(root.id),
                    is_dir: false,
                    detail: None,
                }));
                continue;
            }

            if root.sync_mode == SyncMode::OnlineOnly {
                needed_online_root_ids.insert(root.id);
                slots.push(BatchSlot::PendingOnlineOnly { root, rel_path });
            } else {
                disk_root_ids.insert(root.id);
                let norm_rel = rel_path.trim_matches('/').to_string();
                slots.push(BatchSlot::PendingDisk { root, norm_rel });
            }
        }

        // Execute ALL blocking disk + SQLite badge probes inside ONE single `spawn_blocking` pass
        // with one SQLite batch query per disk root (avoiding 512x `spawn_blocking` + 3,500x lock
        // contention + 39,000x `/proc/self/mountinfo` / `canonicalize` / NTFS `stat` syscalls).
        let store_for_blocking = Arc::clone(&self.store);
        let roots_for_blocking = roots.clone();
        let mut online_ids_for_ignore = needed_online_root_ids;
        let mut disk_ids_for_blocking = disk_root_ids;
        let paths_owned: Vec<String> = paths.to_vec();

        let mut unmatched_tasks: Vec<(usize, PathBuf)> = Vec::new();
        let mut disk_tasks: Vec<(usize, SyncRoot, String)> = Vec::new();
        for (idx, slot) in slots.iter().enumerate() {
            match slot {
                BatchSlot::PendingUnmatched(p) => unmatched_tasks.push((idx, p.clone())),
                BatchSlot::PendingDisk { root, norm_rel } => {
                    disk_tasks.push((idx, root.clone(), norm_rel.clone()))
                }
                _ => {}
            }
        }

        struct CancelBlockingOnDrop {
            flag: Arc<std::sync::atomic::AtomicBool>,
            armed: bool,
        }
        impl Drop for CancelBlockingOnDrop {
            fn drop(&mut self) {
                if self.armed {
                    self.flag.store(true, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }
        let blocking_cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut cancel_guard = CancelBlockingOnDrop {
            flag: Arc::clone(&blocking_cancelled),
            armed: true,
        };
        let blocking_cancel_check = Arc::clone(&blocking_cancelled);

        let (_permit, online_ignore_cache, outside_results, symlink_online_tasks, disk_results) =
            tokio::task::spawn_blocking(move || {
                let _held_permit = permit;
                let mut outside_out: Vec<(usize, PathBadgeEntry)> = Vec::new();
                let mut symlink_online_out: Vec<(usize, SyncRoot, String)> = Vec::new();

                if !unmatched_tasks.is_empty() {
                    if blocking_cancel_check.load(std::sync::atomic::Ordering::Relaxed) {
                        return (
                            _held_permit,
                            HashMap::new(),
                            outside_out,
                            symlink_online_out,
                            Vec::new(),
                        );
                    }
                    let fuse_mounts = openboxsync_core::startup::active_openboxsync_fuse_mounts();
                    let resolved_roots: Vec<(SyncRoot, PathBuf, usize)> = prepared_roots
                        .iter()
                        .map(|pr| {
                            let eff = effective_sync_root_path(&pr.root);
                            let res =
                                openboxsync_core::startup::resolve_existing_prefix_with_fuse_mounts(
                                    eff,
                                    &fuse_mounts,
                                );
                            (pr.root.clone(), res, pr.eff_depth)
                        })
                        .collect();
                    let mut parent_canon_cache: HashMap<PathBuf, PathBuf> = HashMap::new();

                    for (idx, path_buf) in unmatched_tasks {
                        if blocking_cancel_check.load(std::sync::atomic::Ordering::Relaxed) {
                            return (
                                _held_permit,
                                HashMap::new(),
                                outside_out,
                                symlink_online_out,
                                Vec::new(),
                            );
                        }
                        let (res_target, target_is_dir) = resolve_target_with_parent_cache(
                            &path_buf,
                            &fuse_mounts,
                            &mut parent_canon_cache,
                        );
                        if let Some((root, rel_path)) =
                            match_resolved_path_to_roots(&res_target, &resolved_roots)
                        {
                            if !rel_path.is_empty()
                                && matches!(
                                    rel_path.as_str(),
                                    ROOT_MARKER_FILENAME | LEGACY_ROOT_MARKER_FILENAME | ".noindex"
                                )
                            {
                                outside_out.push((
                                    idx,
                                    PathBadgeEntry {
                                        path: paths_owned[idx].clone(),
                                        status: PathBadgeStatus::Ignored,
                                        pinned: false,
                                        sync_mode: Some(root.sync_mode),
                                        sync_root_id: Some(root.id),
                                        is_dir: false,
                                        detail: None,
                                    },
                                ));
                            } else if root.sync_mode == SyncMode::OnlineOnly {
                                online_ids_for_ignore.insert(root.id);
                                symlink_online_out.push((idx, root, rel_path));
                            } else {
                                disk_ids_for_blocking.insert(root.id);
                                disk_tasks.push((
                                    idx,
                                    root,
                                    rel_path.trim_matches('/').to_string(),
                                ));
                            }
                        } else {
                            outside_out.push((
                                idx,
                                PathBadgeEntry {
                                    path: paths_owned[idx].clone(),
                                    status: PathBadgeStatus::Untracked,
                                    pinned: false,
                                    sync_mode: None,
                                    sync_root_id: None,
                                    is_dir: target_is_dir,
                                    detail: None,
                                },
                            ));
                        }
                    }
                }

                let mut online_ignores: HashMap<i64, IgnoreFilter> =
                    HashMap::with_capacity(online_ids_for_ignore.len());
                for r in &roots_for_blocking {
                    if blocking_cancel_check.load(std::sync::atomic::Ordering::Relaxed) {
                        return (
                            _held_permit,
                            online_ignores,
                            outside_out,
                            symlink_online_out,
                            Vec::new(),
                        );
                    }
                    if online_ids_for_ignore.contains(&r.id) {
                        online_ignores.insert(
                            r.id,
                            store_for_blocking
                                .load_online_root_ignore_filter(r.id, None)
                                .unwrap_or_default(),
                        );
                    }
                }

                if disk_tasks.is_empty() {
                    return (
                        _held_permit,
                        online_ignores,
                        outside_out,
                        symlink_online_out,
                        Vec::new(),
                    );
                }

                let now = Utc::now();
                const SMALL_SUBTREE_BADGE_LIMIT: usize = 256;

                let mut disk_ignores: HashMap<i64, IgnoreFilter> =
                    HashMap::with_capacity(disk_ids_for_blocking.len());
                let mut nested_online_by_disk: HashMap<i64, Vec<(i64, String)>> =
                    HashMap::with_capacity(disk_ids_for_blocking.len());
                let mut root_batches: HashMap<
                    i64,
                    openboxsync_core::db::DiskRootBadgeBatchSnapshot,
                > = HashMap::with_capacity(disk_ids_for_blocking.len());

                for r in &roots_for_blocking {
                    if blocking_cancel_check.load(std::sync::atomic::Ordering::Relaxed) {
                        return (
                            _held_permit,
                            online_ignores,
                            outside_out,
                            symlink_online_out,
                            Vec::new(),
                        );
                    }
                    if !disk_ids_for_blocking.contains(&r.id) {
                        continue;
                    }
                    let root_dir = effective_sync_root_path(r);
                    let lex_root_dir = openboxsync_core::startup::normalize_lexical_path(root_dir);
                    disk_ignores.insert(
                        r.id,
                        store_for_blocking
                            .load_root_ignore_filter(r.id, root_dir)
                            .unwrap_or_default(),
                    );

                    let nested_children: Vec<(i64, String)> = prepared_roots
                        .iter()
                        .filter_map(|pr| {
                            if pr.root.id == r.id || pr.root.sync_mode != SyncMode::OnlineOnly {
                                return None;
                            }
                            if pr.lex_eff == lex_root_dir {
                                return None;
                            }
                            let stripped = pr.lex_eff.strip_prefix(&lex_root_dir).ok()?;
                            let rel = stripped_components_to_rel_path(stripped);
                            if rel.is_empty() {
                                None
                            } else {
                                Some((pr.root.id, rel))
                            }
                        })
                        .collect();

                    let is_watched = watched_root_ids.contains(&r.id);
                    let mut exact_rels: Vec<String> = Vec::new();
                    let mut has_file_pfxs: Vec<String> = Vec::new();
                    let mut small_subtree_pfxs: Vec<String> = Vec::new();

                    for (_, task_root, norm_rel) in &disk_tasks {
                        if task_root.id != r.id {
                            continue;
                        }
                        if !norm_rel.is_empty() {
                            exact_rels.push(norm_rel.clone());
                        }
                        let encloses_online = nested_children.iter().any(|(_, child_rel)| {
                            norm_rel.is_empty()
                                || (child_rel != norm_rel
                                    && rel_matches_or_under_badge_prefix(child_rel, norm_rel))
                        });
                        if encloses_online {
                            has_file_pfxs.push(norm_rel.clone());
                        }
                        if !is_watched {
                            small_subtree_pfxs.push(norm_rel.clone());
                        }
                    }

                    nested_online_by_disk.insert(r.id, nested_children);

                    if let Ok(snap) = store_for_blocking.load_disk_root_badge_batch(
                        r.id,
                        &exact_rels,
                        &has_file_pfxs,
                        &small_subtree_pfxs,
                        SMALL_SUBTREE_BADGE_LIMIT,
                        now,
                    ) {
                        root_batches.insert(r.id, snap);
                    }
                }

                let empty_nested: Vec<(i64, String)> = Vec::new();
                let mut disk_out: Vec<(usize, DiskSlotResult)> =
                    Vec::with_capacity(disk_tasks.len());
                for (idx, root_owned, norm_rel_owned) in disk_tasks {
                    if blocking_cancel_check.load(std::sync::atomic::Ordering::Relaxed) {
                        return (
                            _held_permit,
                            online_ignores,
                            outside_out,
                            symlink_online_out,
                            Vec::new(),
                        );
                    }
                    let raw_owned = paths_owned[idx].clone();
                    let Some(ignore_ref) = disk_ignores.get(&root_owned.id) else {
                        disk_out.push((
                            idx,
                            DiskSlotResult::Final(PathBadgeEntry {
                                path: raw_owned,
                                status: PathBadgeStatus::Offline,
                                pinned: true,
                                sync_mode: Some(root_owned.sync_mode),
                                sync_root_id: Some(root_owned.id),
                                is_dir: true,
                                detail: None,
                            }),
                        ));
                        continue;
                    };
                    let empty_snap = openboxsync_core::db::DiskRootBadgeBatchSnapshot::default();
                    let snap = root_batches.get(&root_owned.id).unwrap_or(&empty_snap);
                    let nested_children = nested_online_by_disk
                        .get(&root_owned.id)
                        .unwrap_or(&empty_nested);
                    let is_watched = watched_root_ids.contains(&root_owned.id);
                    let watcher_summary = watcher_dirty_by_root.get(&root_owned.id);

                    let res = evaluate_disk_badge_slot_sync(
                        raw_owned,
                        &root_owned,
                        &norm_rel_owned,
                        ignore_ref,
                        nested_children,
                        is_watched,
                        watcher_summary,
                        snap,
                        &blocking_cancel_check,
                    );
                    disk_out.push((idx, res));
                }

                (
                    _held_permit,
                    online_ignores,
                    outside_out,
                    symlink_online_out,
                    disk_out,
                )
            })
            .await
            .map_err(|e| ("badge_worker_failed", e.to_string()))?;
        cancel_guard.armed = false;

        for (idx, root, rel_path) in symlink_online_tasks {
            slots[idx] = BatchSlot::PendingOnlineOnly { root, rel_path };
        }

        let mut final_entries: Vec<Option<PathBadgeEntry>> = vec![None; paths.len()];
        for (idx, entry) in outside_results {
            final_entries[idx] = Some(entry);
        }

        let mut nested_online_cache: HashMap<i64, (PathBadgeStatus, Option<String>)> =
            HashMap::new();
        for (idx, disk_res) in disk_results {
            let entry = match disk_res {
                DiskSlotResult::Final(e) => e,
                DiskSlotResult::ContinueAfterNested {
                    raw_path,
                    root,
                    has_local_error,
                    first_rej_message,
                    has_untracked_direct_child,
                    has_local_offline_files,
                    nested_online_ids,
                } => {
                    self.finish_disk_badge_with_nested_online(
                        &raw_path,
                        &root,
                        has_local_error,
                        first_rej_message,
                        has_untracked_direct_child,
                        has_local_offline_files,
                        nested_online_ids,
                        &roots,
                        engine.as_deref(),
                        hyd.as_deref(),
                        &mut nested_online_cache,
                    )
                    .await
                }
            };
            final_entries[idx] = Some(entry);
        }

        for (idx, slot) in slots.into_iter().enumerate() {
            match slot {
                BatchSlot::Resolved(e) => final_entries[idx] = Some(e),
                BatchSlot::PendingOnlineOnly { root, rel_path } => {
                    let raw = &paths[idx];
                    let entry = if let Some(mount_res) = self
                        .mount_manager
                        .query_rel_path_badge(root.id, &rel_path)
                        .await
                    {
                        match mount_res {
                            Ok((status, pinned, is_dir, detail)) => PathBadgeEntry {
                                path: raw.clone(),
                                status,
                                pinned,
                                sync_mode: Some(root.sync_mode),
                                sync_root_id: Some(root.id),
                                is_dir,
                                detail,
                            },
                            Err(_) => PathBadgeEntry {
                                path: raw.clone(),
                                status: PathBadgeStatus::Untracked,
                                pinned: false,
                                sync_mode: Some(root.sync_mode),
                                sync_root_id: Some(root.id),
                                is_dir: false,
                                detail: None,
                            },
                        }
                    } else {
                        let owned_ignore;
                        let ignore = match online_ignore_cache.get(&root.id) {
                            Some(cached) => cached,
                            None => {
                                owned_ignore = self.load_root_ignore_filter(&root);
                                &owned_ignore
                            }
                        };
                        if root.enabled
                            && !self.mount_manager.is_initial_mounts_ready()
                            && probe_fuse_available()
                        {
                            self.query_online_only_badge_fast_mounting(
                                raw, &root, &rel_path, ignore,
                            )
                        } else {
                            self.query_online_only_badge_headless(
                                raw,
                                &root,
                                &rel_path,
                                ignore,
                                engine.as_deref(),
                                hyd.as_deref(),
                            )
                            .await
                        }
                    };
                    final_entries[idx] = Some(entry);
                }
                BatchSlot::PendingUnmatched(_) | BatchSlot::PendingDisk { .. } => {}
            }
        }

        let out = final_entries
            .into_iter()
            .enumerate()
            .map(|(idx, opt)| {
                opt.unwrap_or_else(|| PathBadgeEntry {
                    path: paths[idx].clone(),
                    status: PathBadgeStatus::Untracked,
                    pinned: false,
                    sync_mode: None,
                    sync_root_id: None,
                    is_dir: false,
                    detail: None,
                })
            })
            .collect();
        drop(_permit);
        Ok(out)
    }

    async fn query_single_path_badge(
        &self,
        raw_path: &str,
        roots: &[SyncRoot],
        engine: &SyncEngine,
        hyd: &HydrationCacheManager,
    ) -> PathBadgeEntry {
        let trimmed = raw_path.trim();
        let target_path = Path::new(trimmed);
        if let Some((root, rel_path)) = match_path_to_sync_root(target_path, roots) {
            if root.sync_mode == SyncMode::OnlineOnly {
                if let Some(mount_res) = self
                    .mount_manager
                    .query_rel_path_badge(root.id, &rel_path)
                    .await
                {
                    return match mount_res {
                        Ok((status, pinned, is_dir, detail)) => PathBadgeEntry {
                            path: raw_path.to_string(),
                            status,
                            pinned,
                            sync_mode: Some(root.sync_mode),
                            sync_root_id: Some(root.id),
                            is_dir,
                            detail,
                        },
                        Err(_) => PathBadgeEntry {
                            path: raw_path.to_string(),
                            status: PathBadgeStatus::Untracked,
                            pinned: false,
                            sync_mode: Some(root.sync_mode),
                            sync_root_id: Some(root.id),
                            is_dir: false,
                            detail: None,
                        },
                    };
                }
                let ignore = self.load_root_ignore_filter(&root);
                return self
                    .query_online_only_badge_headless(
                        raw_path,
                        &root,
                        &rel_path,
                        &ignore,
                        Some(engine),
                        Some(hyd),
                    )
                    .await;
            }
        }
        self.query_path_badges(&[raw_path.to_string()])
            .await
            .ok()
            .and_then(|mut v| v.pop())
            .unwrap_or(PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Untracked,
                pinned: false,
                sync_mode: None,
                sync_root_id: None,
                is_dir: false,
                detail: None,
            })
    }

    fn query_online_only_badge_fast_mounting(
        &self,
        raw_path: &str,
        root: &SyncRoot,
        rel_path: &str,
        ignore: &IgnoreFilter,
    ) -> PathBadgeEntry {
        let norm_rel = rel_path.trim_matches('/');
        if norm_rel.is_empty() {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::OnlineOnly,
                pinned: false,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: true,
                detail: None,
            };
        }
        if ignore.should_ignore_local(norm_rel, false) {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Ignored,
                pinned: false,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: false,
                detail: None,
            };
        }
        if let Ok(Some(dirty)) = self.store.get_dirty_staging_by_rel_path(root.id, norm_rel) {
            let pinned = self
                .store
                .is_item_pinned(root.id, dirty.box_file_id.as_deref(), norm_rel)
                .unwrap_or(false);
            let (status, detail) = match dirty.dirty_state {
                DirtyStagingState::PendingUpload | DirtyStagingState::Uploading => {
                    (PathBadgeStatus::Syncing, None)
                }
                DirtyStagingState::Rejected | DirtyStagingState::Conflict => {
                    (PathBadgeStatus::Error, dirty.last_error)
                }
            };
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status,
                pinned,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: false,
                detail,
            };
        }
        if let Ok(Some(pin)) = self.store.get_pinned_item_by_rel_path(root.id, norm_rel) {
            let status = if pin.hydrated || pin.expected_size == Some(0) {
                PathBadgeStatus::Offline
            } else {
                PathBadgeStatus::OnlineOnly
            };
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status,
                pinned: true,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: pin.item_type == ItemType::Folder,
                detail: None,
            };
        }
        PathBadgeEntry {
            path: raw_path.to_string(),
            status: PathBadgeStatus::OnlineOnly,
            pinned: false,
            sync_mode: Some(root.sync_mode),
            sync_root_id: Some(root.id),
            is_dir: false,
            detail: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn query_online_only_badge_headless(
        &self,
        raw_path: &str,
        root: &SyncRoot,
        rel_path: &str,
        ignore: &IgnoreFilter,
        engine: Option<&SyncEngine>,
        hyd: Option<&HydrationCacheManager>,
    ) -> PathBadgeEntry {
        let norm_rel = rel_path.trim_matches('/');

        if !norm_rel.is_empty() && ignore.should_ignore_local(norm_rel, false) {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Ignored,
                pinned: false,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: false,
                detail: None,
            };
        }

        // Check if `norm_rel` is an uncommitted dirty file first.
        if !norm_rel.is_empty() {
            if let Ok(Some(dirty)) = self.store.get_dirty_staging_by_rel_path(root.id, norm_rel) {
                let pinned = self
                    .store
                    .is_item_pinned(root.id, dirty.box_file_id.as_deref(), norm_rel)
                    .unwrap_or(false);
                let (status, detail) = match dirty.dirty_state {
                    DirtyStagingState::PendingUpload | DirtyStagingState::Uploading => {
                        (PathBadgeStatus::Syncing, None)
                    }
                    DirtyStagingState::Rejected | DirtyStagingState::Conflict => {
                        (PathBadgeStatus::Error, dirty.last_error)
                    }
                };
                return PathBadgeEntry {
                    path: raw_path.to_string(),
                    status,
                    pinned,
                    sync_mode: Some(root.sync_mode),
                    sync_root_id: Some(root.id),
                    is_dir: false,
                    detail,
                };
            }
        }

        let resolved_remote = if norm_rel.is_empty() {
            Some((root.box_folder_id.clone(), ItemType::Folder, 0u64))
        } else if let Some(eng) = engine {
            resolve_remote_entry_by_rel_path(&eng.client, &root.box_folder_id, norm_rel)
                .await
                .ok()
                .map(|(e, _)| {
                    let itype = if e.item_type == "folder" {
                        ItemType::Folder
                    } else {
                        ItemType::File
                    };
                    (e.id, itype, e.size.unwrap_or(0))
                })
        } else {
            self.store
                .get_pinned_item_by_rel_path(root.id, norm_rel)
                .ok()
                .flatten()
                .map(|p| {
                    (
                        p.box_id,
                        p.item_type,
                        p.expected_size.unwrap_or(0).max(0) as u64,
                    )
                })
        };

        let Some((box_id, item_type, remote_size)) = resolved_remote else {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Untracked,
                pinned: false,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: false,
                detail: None,
            };
        };

        let pinned = self
            .store
            .is_item_pinned(root.id, Some(&box_id), norm_rel)
            .unwrap_or(false);

        if item_type == ItemType::File {
            if hyd.is_some_and(|h| h.writer_count_for_path(root.id, norm_rel) > 0)
                || self
                    .store
                    .has_active_transfer_sessions_by_prefix(root.id, norm_rel, Utc::now())
                    .unwrap_or(false)
            {
                return PathBadgeEntry {
                    path: raw_path.to_string(),
                    status: PathBadgeStatus::Syncing,
                    pinned,
                    sync_mode: Some(root.sync_mode),
                    sync_root_id: Some(root.id),
                    is_dir: false,
                    detail: None,
                };
            }
            if let Ok(Some(rej)) = self.store.get_rejected_upload(root.id, norm_rel) {
                return PathBadgeEntry {
                    path: raw_path.to_string(),
                    status: PathBadgeStatus::Error,
                    pinned,
                    sync_mode: Some(root.sync_mode),
                    sync_root_id: Some(root.id),
                    is_dir: false,
                    detail: Some(rej.message),
                };
            }
            let resident = hyd
                .and_then(|h| h.item_resident_bytes(root.id, Some(&box_id), norm_rel).ok())
                .unwrap_or(0);
            let pin_hydrated = self
                .store
                .get_pinned_item_by_box_id(root.id, &box_id)
                .ok()
                .flatten()
                .is_some_and(|p| p.hydrated);
            let status = if (pinned && (pin_hydrated || remote_size == 0))
                || (remote_size > 0 && resident >= remote_size)
            {
                PathBadgeStatus::Offline
            } else if resident > 0 && resident < remote_size {
                PathBadgeStatus::PartialOffline
            } else {
                PathBadgeStatus::OnlineOnly
            };
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status,
                pinned,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: false,
                detail: None,
            };
        }

        // Folder recursive roll-up (headless):
        if hyd.is_some_and(|h| h.has_open_writers_under_prefix(root.id, norm_rel))
            || self
                .store
                .has_active_transfer_sessions_by_prefix(root.id, norm_rel, Utc::now())
                .unwrap_or(false)
        {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Syncing,
                pinned,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: true,
                detail: None,
            };
        }

        let dirty_rows = self
            .store
            .list_dirty_staging_by_prefix(root.id, norm_rel)
            .unwrap_or_default();
        if dirty_rows.iter().any(|d| {
            matches!(
                d.dirty_state,
                DirtyStagingState::PendingUpload | DirtyStagingState::Uploading
            )
        }) {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Syncing,
                pinned,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: true,
                detail: None,
            };
        }
        if let Some(err_dirty) = dirty_rows.iter().find(|d| {
            matches!(
                d.dirty_state,
                DirtyStagingState::Rejected | DirtyStagingState::Conflict
            )
        }) {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Error,
                pinned,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: true,
                detail: err_dirty.last_error.clone(),
            };
        }
        if let Some(first_rej) = self
            .store
            .list_rejected_uploads_by_prefix(root.id, norm_rel)
            .unwrap_or_default()
            .into_iter()
            .next()
        {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Error,
                pinned,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: true,
                detail: Some(first_rej.message),
            };
        }

        let pinned_rows = self
            .store
            .list_pinned_items_by_prefix(root.id, norm_rel)
            .unwrap_or_default();
        if pinned {
            let any_unhydrated = pinned_rows
                .iter()
                .any(|p| p.item_type == ItemType::File && !p.hydrated);
            let status = if any_unhydrated {
                PathBadgeStatus::PartialOffline
            } else {
                PathBadgeStatus::Offline
            };
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status,
                pinned: true,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: true,
                detail: None,
            };
        }

        let resident_map = hyd
            .map(|h| h.resident_clean_bytes_by_file_id())
            .unwrap_or_default();
        if pinned_rows.is_empty() && resident_map.is_empty() {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::OnlineOnly,
                pinned: false,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: true,
                detail: None,
            };
        }

        let status = if let Some(eng) = engine {
            eval_remote_folder_rollup_headless(
                &eng.client,
                &box_id,
                norm_rel,
                ignore,
                &pinned_rows,
                &resident_map,
            )
            .await
        } else if !pinned_rows.is_empty() {
            PathBadgeStatus::PartialOffline
        } else {
            PathBadgeStatus::OnlineOnly
        };

        PathBadgeEntry {
            path: raw_path.to_string(),
            status,
            pinned: false,
            sync_mode: Some(root.sync_mode),
            sync_root_id: Some(root.id),
            is_dir: true,
            detail: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_disk_badge_with_nested_online(
        &self,
        raw_path: &str,
        root: &SyncRoot,
        has_local_error: bool,
        first_rej_message: Option<String>,
        has_untracked_direct_child: bool,
        has_local_offline_files: bool,
        nested_online_ids: Vec<i64>,
        all_roots: &[SyncRoot],
        engine: Option<&SyncEngine>,
        hyd: Option<&HydrationCacheManager>,
        nested_online_cache: &mut HashMap<i64, (PathBadgeStatus, Option<String>)>,
    ) -> PathBadgeEntry {
        let mut nested_statuses: Vec<(PathBadgeStatus, Option<String>)> =
            Vec::with_capacity(nested_online_ids.len());
        for child_id in nested_online_ids {
            let (child_status, child_detail) =
                if let Some(cached) = nested_online_cache.get(&child_id) {
                    cached.clone()
                } else {
                    let res = if let Some(Ok((st, _, _, det))) =
                        self.mount_manager.query_rel_path_badge(child_id, "").await
                    {
                        (st, det)
                    } else if let Some(child) = all_roots.iter().find(|r| r.id == child_id) {
                        let child_ignore = self.load_root_ignore_filter(child);
                        let child_path_str = effective_sync_root_path(child).to_string_lossy();
                        let headless = self
                            .query_online_only_badge_headless(
                                &child_path_str,
                                child,
                                "",
                                &child_ignore,
                                engine,
                                hyd,
                            )
                            .await;
                        (headless.status, headless.detail)
                    } else {
                        (PathBadgeStatus::OnlineOnly, None)
                    };
                    nested_online_cache.insert(child_id, res.clone());
                    res
                };
            if child_status == PathBadgeStatus::Syncing {
                return PathBadgeEntry {
                    path: raw_path.to_string(),
                    status: PathBadgeStatus::Syncing,
                    pinned: false,
                    sync_mode: Some(root.sync_mode),
                    sync_root_id: Some(root.id),
                    is_dir: true,
                    detail: None,
                };
            }
            nested_statuses.push((child_status, child_detail));
        }

        if has_local_error {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Error,
                pinned: true,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: true,
                detail: None,
            };
        }

        if let Some(rej_msg) = first_rej_message {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Error,
                pinned: true,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: true,
                detail: Some(rej_msg),
            };
        }

        if let Some((_, err_det)) = nested_statuses
            .iter()
            .find(|(st, _)| *st == PathBadgeStatus::Error)
        {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Error,
                pinned: false,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: true,
                detail: err_det.clone(),
            };
        }

        if has_untracked_direct_child {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Syncing,
                pinned: true,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: true,
                detail: None,
            };
        }

        if !nested_statuses.is_empty() {
            let mut statuses = Vec::with_capacity(nested_statuses.len() + 1);
            if has_local_offline_files {
                statuses.push(PathBadgeStatus::Offline);
            }
            for (st, _) in nested_statuses {
                statuses.push(st);
            }
            let combined = PathBadgeStatus::combine_children(statuses, false);
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: combined,
                pinned: combined == PathBadgeStatus::Offline,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: true,
                detail: None,
            };
        }

        PathBadgeEntry {
            path: raw_path.to_string(),
            status: PathBadgeStatus::Offline,
            pinned: true,
            sync_mode: Some(root.sync_mode),
            sync_root_id: Some(root.id),
            is_dir: true,
            detail: None,
        }
    }

    // --- In-Place Adoption, Subfolder Online-Only Carve-Outs & Smart Rename ---

    #[allow(clippy::type_complexity)]
    fn validate_adoption_target_and_exclusions(
        &self,
        target_dir: &Path,
        box_folder_id: &str,
        sync_mode: SyncMode,
        mount_table: &MountTable,
    ) -> Result<(Vec<SyncRoot>, Vec<ExclusionRule>), (&'static str, String)> {
        if is_path_inside(target_dir, self.paths.root()) {
            return Err((
                "invalid_path",
                format!(
                    "Target directory '{}' cannot be inside OpenBoxSync state directory '{}'",
                    target_dir.display(),
                    self.paths.root().display()
                ),
            ));
        }
        if let Ok(Some(custom_cache)) = self.store.custom_hydration_cache_dir() {
            if openboxsync_core::startup::paths_overlap(target_dir, &custom_cache) {
                return Err((
                    "invalid_path",
                    format!(
                        "Target directory '{}' cannot overlap hydration cache directory '{}'",
                        target_dir.display(),
                        custom_cache.display()
                    ),
                ));
            }
        }
        if mount_table.is_under_virtual_fuse_mount_lexical(target_dir) {
            return Err((
                "invalid_path",
                format!(
                    "Target directory '{}' is inside an active FUSE virtual mount and cannot be adopted",
                    target_dir.display()
                ),
            ));
        }
        if let Some(mp) = mount_table
            .virtual_fuse_mount_points()
            .into_iter()
            .find(|mp| is_path_inside(mp, target_dir))
        {
            return Err((
                "invalid_path",
                format!(
                    "Target directory '{}' encloses active FUSE virtual mount '{}'; unmount or move it before adopting",
                    target_dir.display(),
                    mp.display()
                ),
            ));
        }

        let existing_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;

        if let Some(existing) = existing_roots
            .iter()
            .find(|r| r.box_folder_id == box_folder_id)
        {
            if existing.sync_mode == SyncMode::OnlineOnly {
                return Err((
                    "already_online_only",
                    format!(
                        "Box folder '{}' ({box_folder_id}) is already registered as an Online-Only mount at '{}'; switch its mode or restore it locally instead of adopting",
                        existing.name,
                        effective_sync_root_path(existing).display()
                    ),
                ));
            }
            if existing.enabled
                && self
                    .store
                    .count_tracked_items_for_root(existing.id)
                    .unwrap_or(0)
                    > 0
            {
                return Err((
                    "already_synced",
                    format!(
                        "Box folder '{}' ({box_folder_id}) is already actively synced at '{}'",
                        existing.name,
                        effective_sync_root_path(existing).display()
                    ),
                ));
            }
        }

        if let Some(other) = existing_roots.iter().find(|other| {
            other.box_folder_id != box_folder_id
                && sync_root_paths_conflict(
                    sync_mode,
                    target_dir,
                    other.sync_mode,
                    effective_sync_root_path(other),
                )
        }) {
            return Err((
                "invalid_path",
                format!(
                    "Target directory '{}' overlaps existing sync root '{}' ({})",
                    target_dir.display(),
                    other.name,
                    effective_sync_root_path(other).display()
                ),
            ));
        }

        let mut exclusions: Vec<ExclusionRule> = Vec::new();
        if let Some(existing) = existing_roots
            .iter()
            .find(|r| r.box_folder_id == box_folder_id)
        {
            if let Ok(rules) = self.store.list_exclusion_rules(existing.id) {
                exclusions.extend(rules);
            }
        }
        if box_folder_id == "0" {
            for other in &existing_roots {
                if other.box_folder_id != "0" {
                    exclusions.push(ExclusionRule {
                        id: 0,
                        sync_root_id: 0,
                        rule_type: ExclusionRuleType::BoxItemId,
                        pattern: other.box_folder_id.clone(),
                        created_at: String::new(),
                    });
                }
            }
        }

        Ok((existing_roots, exclusions))
    }

    fn next_adoption_job_id(&self) -> String {
        let seq = self.adoption_job_seq.fetch_add(1, Ordering::Relaxed) + 1;
        format!("adopt-{}-{seq}", std::process::id())
    }

    async fn start_adoption_scan(
        self: &Arc<Self>,
        local_dir: &str,
        box_folder_id: &str,
        options: AdoptionScanOptions,
    ) -> Result<AdoptionJobState, (&'static str, String)> {
        let trimmed_dir = local_dir.trim();
        let trimmed_fid = box_folder_id.trim();
        if trimmed_dir.is_empty() || trimmed_fid.is_empty() {
            return Err((
                "invalid_request",
                "Both local_dir and box_folder_id are required".to_string(),
            ));
        }
        let engine = self.current_engine().await.ok_or((
            "auth_missing",
            "Box authentication is required before scanning a folder for adoption".to_string(),
        ))?;
        let mount_table = self.current_mount_table();
        let target_dir = PathBuf::from(trimmed_dir);
        let (_existing_roots, scan_exclusions) = self.validate_adoption_target_and_exclusions(
            &target_dir,
            trimmed_fid,
            SyncMode::ActiveTwoWay,
            &mount_table,
        )?;

        let job_id = self.next_adoption_job_id();
        let cancel = CancelSignal::new();
        let progress = Arc::new(StdMutex::new(AdoptionJobProgress {
            phase: AdoptionJobPhase::ScanningLocal,
            message: "Starting pre-flight adoption scan...".to_string(),
            ..AdoptionJobProgress::default()
        }));

        let initial_state = {
            let mut guard = self.adoption_job.lock().await;
            if let Some(ref existing) = *guard {
                if matches!(existing.outcome, AdoptionJobOutcome::Running) {
                    if existing.kind == AdoptionJobKind::Execute {
                        return Err((
                            "adoption_busy",
                            "An adoption execution is currently in progress; wait for it to finish before scanning again."
                                .to_string(),
                        ));
                    }
                    existing.cancel.cancel();
                }
            }
            let job = ActiveAdoptionJob {
                job_id: job_id.clone(),
                kind: AdoptionJobKind::Scan,
                started_at: Instant::now(),
                cancel: cancel.clone(),
                mutations_started: Arc::new(AtomicBool::new(false)),
                progress: Arc::clone(&progress),
                outcome: AdoptionJobOutcome::Running,
                finished_at: None,
            };
            let state = job.to_state();
            *guard = Some(job);
            state
        };

        tracing::info!(
            job_id = %job_id,
            local_dir = %target_dir.display(),
            box_folder_id = trimmed_fid,
            exclude_absent_top_folders = options.exclude_absent_top_folders,
            "starting background adoption dry-run scan"
        );

        let global_ignore = self.store.load_global_ignore_config().unwrap_or_default();
        let ctrl = Arc::clone(self);
        let job_id_bg = job_id.clone();
        let fid_bg = trimmed_fid.to_string();
        let progress_bg = Arc::clone(&progress);
        let cancel_bg = cancel.clone();
        tokio::spawn(async move {
            let started = Instant::now();
            let progress_cb = Arc::clone(&progress_bg);
            let res = AdoptionScanner::scan_with_progress_and_global(
                &engine.client,
                &target_dir,
                &fid_bg,
                &global_ignore,
                &scan_exclusions,
                &mount_table,
                options,
                Some(cancel_bg.clone()),
                move |prog| {
                    let mut p = progress_cb.lock().unwrap_or_else(|e| e.into_inner());
                    *p = prog;
                },
            )
            .await;

            match res {
                Ok(preview) => {
                    if cancel_bg.is_cancelled() {
                        tracing::info!(
                            job_id = %job_id_bg,
                            elapsed_secs = started.elapsed().as_secs(),
                            "adoption dry-run scan cancelled"
                        );
                        let mut guard = ctrl.adoption_job.lock().await;
                        if let Some(ref mut job) = *guard {
                            if job.job_id == job_id_bg {
                                job.outcome = AdoptionJobOutcome::Cancelled;
                                job.finished_at = Some(Instant::now());
                            }
                        }
                        return;
                    }
                    tracing::info!(
                        job_id = %job_id_bg,
                        elapsed_secs = started.elapsed().as_secs(),
                        exact_matches = preview.summary.exact_matches,
                        case_renames = preview.summary.case_rename_matches,
                        moved = preview.summary.moved_matches,
                        modified = preview.summary.modified_items,
                        local_only = preview.summary.local_only_items,
                        cloud_only = preview.summary.cloud_only_items,
                        files_hashed = preview.summary.local_files_hashed,
                        "adoption dry-run scan completed"
                    );
                    let compacted = compact_preview_within_ipc_limit(&preview);
                    let mut guard = ctrl.adoption_job.lock().await;
                    let is_current = guard.as_ref().is_some_and(|job| {
                        job.job_id == job_id_bg
                            && matches!(job.outcome, AdoptionJobOutcome::Running)
                    });
                    if is_current {
                        {
                            let mut cache = ctrl.last_adoption_preview.lock().await;
                            *cache = Some((Instant::now(), preview));
                        }
                        if let Some(ref mut job) = *guard {
                            job.outcome = AdoptionJobOutcome::ScanCompleted(Box::new(compacted));
                            job.finished_at = Some(Instant::now());
                        }
                    }
                }
                Err(AdoptionError::Cancelled) => {
                    tracing::info!(
                        job_id = %job_id_bg,
                        elapsed_secs = started.elapsed().as_secs(),
                        "adoption dry-run scan cancelled"
                    );
                    let mut guard = ctrl.adoption_job.lock().await;
                    if let Some(ref mut job) = *guard {
                        if job.job_id == job_id_bg {
                            job.outcome = AdoptionJobOutcome::Cancelled;
                            job.finished_at = Some(Instant::now());
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        job_id = %job_id_bg,
                        elapsed_secs = started.elapsed().as_secs(),
                        error = %err,
                        "adoption dry-run scan failed"
                    );
                    let mut guard = ctrl.adoption_job.lock().await;
                    if let Some(ref mut job) = *guard {
                        if job.job_id == job_id_bg
                            && matches!(job.outcome, AdoptionJobOutcome::Running)
                        {
                            job.outcome = AdoptionJobOutcome::Failed {
                                code: "adoption_scan_failed".to_string(),
                                message: err.to_string(),
                            };
                            job.finished_at = Some(Instant::now());
                        }
                    }
                }
            }
        });

        Ok(initial_state)
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_adoption_execute(
        self: &Arc<Self>,
        local_dir: &str,
        box_folder_id: &str,
        root_name: Option<&str>,
        sync_mode: SyncMode,
        local_override_path: Option<&str>,
        options: AdoptionScanOptions,
        plan: AdoptionPlan,
        reuse_cached_preview: bool,
    ) -> Result<AdoptionJobState, (&'static str, String)> {
        {
            let st = self.state.lock().await;
            if !st.recovery_issues.is_empty() {
                return Err((
                    "recovery_required",
                    "Resolve startup recovery issues before adopting a folder".to_string(),
                ));
            }
            if st.paused {
                return Err((
                    "paused",
                    "Sync is currently paused; resume before adopting a folder".to_string(),
                ));
            }
        }
        if sync_mode == SyncMode::OnlineOnly {
            return Err((
                "unsupported_mode",
                "In-place folder adoption requires ActiveTwoWay or LowFreqClone mode".to_string(),
            ));
        }
        let trimmed_dir = local_dir.trim();
        let trimmed_fid = box_folder_id.trim();
        if trimmed_dir.is_empty() || trimmed_fid.is_empty() {
            return Err((
                "invalid_request",
                "Both local_dir and box_folder_id are required".to_string(),
            ));
        }
        let effective_path = local_override_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(trimmed_dir));

        let _engine = self.current_engine().await.ok_or((
            "auth_missing",
            "Box authentication is required before adopting a folder".to_string(),
        ))?;
        let mount_table = self.current_mount_table();
        let _ = self.validate_adoption_target_and_exclusions(
            &effective_path,
            trimmed_fid,
            sync_mode,
            &mount_table,
        )?;

        let job_id = self.next_adoption_job_id();
        let cancel = CancelSignal::new();
        let mutations_started = Arc::new(AtomicBool::new(false));
        let progress = Arc::new(StdMutex::new(AdoptionJobProgress {
            phase: AdoptionJobPhase::WaitingForSyncLock,
            message: "Preparing folder adoption execution...".to_string(),
            ..AdoptionJobProgress::default()
        }));

        let initial_state = {
            let mut guard = self.adoption_job.lock().await;
            if let Some(ref existing) = *guard {
                if matches!(existing.outcome, AdoptionJobOutcome::Running) {
                    if existing.kind == AdoptionJobKind::Execute {
                        return Err((
                            "adoption_busy",
                            "An adoption execution is already in progress.".to_string(),
                        ));
                    }
                    existing.cancel.cancel();
                }
            }
            let job = ActiveAdoptionJob {
                job_id: job_id.clone(),
                kind: AdoptionJobKind::Execute,
                started_at: Instant::now(),
                cancel: cancel.clone(),
                mutations_started: Arc::clone(&mutations_started),
                progress: Arc::clone(&progress),
                outcome: AdoptionJobOutcome::Running,
                finished_at: None,
            };
            let state = job.to_state();
            *guard = Some(job);
            state
        };

        tracing::info!(
            job_id = %job_id,
            local_dir = %trimmed_dir,
            box_folder_id = trimmed_fid,
            sync_mode = ?sync_mode,
            reuse_cached_preview,
            "starting background folder adoption execution"
        );

        let ctrl = Arc::clone(self);
        let job_id_bg = job_id.clone();
        let local_dir_bg = trimmed_dir.to_string();
        let fid_bg = trimmed_fid.to_string();
        let root_name_bg = root_name.map(str::to_string);
        let override_bg = local_override_path.map(str::to_string);
        let progress_bg = Arc::clone(&progress);
        let cancel_bg = cancel.clone();
        let mutations_bg = Arc::clone(&mutations_started);

        tokio::spawn(async move {
            let started = Instant::now();
            let res = ctrl
                .execute_adoption_inner(
                    &local_dir_bg,
                    &fid_bg,
                    root_name_bg.as_deref(),
                    sync_mode,
                    override_bg.as_deref(),
                    options,
                    plan,
                    reuse_cached_preview,
                    Some(cancel_bg.clone()),
                    Some(Arc::clone(&mutations_bg)),
                    Some(Arc::clone(&progress_bg)),
                )
                .await;

            match res {
                Ok(report) => {
                    tracing::info!(
                        job_id = %job_id_bg,
                        elapsed_secs = started.elapsed().as_secs(),
                        root_id = report.sync_root.id,
                        adopted_matched = report.adopted_matched,
                        uploads = report.uploads,
                        downloads = report.downloads,
                        "folder adoption execution completed"
                    );
                    let status = ctrl.build_status().await;
                    let mut guard = ctrl.adoption_job.lock().await;
                    if let Some(ref mut job) = *guard {
                        if job.job_id == job_id_bg {
                            job.outcome = AdoptionJobOutcome::ExecuteCompleted(
                                Box::new(report),
                                Box::new(status),
                            );
                            job.finished_at = Some(Instant::now());
                        }
                    }
                }
                Err(("cancelled", _)) => {
                    tracing::info!(
                        job_id = %job_id_bg,
                        elapsed_secs = started.elapsed().as_secs(),
                        "folder adoption execution cancelled before mutations"
                    );
                    let mut guard = ctrl.adoption_job.lock().await;
                    if let Some(ref mut job) = *guard {
                        if job.job_id == job_id_bg {
                            job.outcome = AdoptionJobOutcome::Cancelled;
                            job.finished_at = Some(Instant::now());
                        }
                    }
                }
                Err((code, message)) => {
                    tracing::warn!(
                        job_id = %job_id_bg,
                        elapsed_secs = started.elapsed().as_secs(),
                        code,
                        error = %message,
                        "folder adoption execution failed"
                    );
                    let mut guard = ctrl.adoption_job.lock().await;
                    if let Some(ref mut job) = *guard {
                        if job.job_id == job_id_bg {
                            job.outcome = AdoptionJobOutcome::Failed {
                                code: code.to_string(),
                                message,
                            };
                            job.finished_at = Some(Instant::now());
                        }
                    }
                }
            }
        });

        Ok(initial_state)
    }

    async fn get_adoption_job(
        &self,
        job_id: Option<&str>,
    ) -> Result<AdoptionJobState, (&'static str, String)> {
        let guard = self.adoption_job.lock().await;
        let Some(ref job) = *guard else {
            return Err((
                "job_not_found",
                "No adoption job is currently tracked by the daemon".to_string(),
            ));
        };
        if let Some(expected) = job_id {
            if job.job_id != expected {
                return Err((
                    "job_not_found",
                    format!("Adoption job `{expected}` is no longer active"),
                ));
            }
        }
        Ok(job.to_state())
    }

    async fn cancel_adoption_job(
        &self,
        job_id: &str,
    ) -> Result<AdoptionJobState, (&'static str, String)> {
        let mut guard = self.adoption_job.lock().await;
        let Some(ref mut job) = *guard else {
            return Err((
                "job_not_found",
                format!("Adoption job `{job_id}` was not found"),
            ));
        };
        if job.job_id != job_id {
            return Err((
                "job_not_found",
                format!("Adoption job `{job_id}` is no longer active"),
            ));
        }

        match job.outcome {
            AdoptionJobOutcome::Running => {
                if job.kind == AdoptionJobKind::Execute
                    && job.mutations_started.load(Ordering::SeqCst)
                {
                    return Err((
                        "cannot_cancel",
                        "Adoption is already applying changes to disk and Box; wait for safe completion."
                            .to_string(),
                    ));
                }
                job.cancel.cancel();
                job.outcome = AdoptionJobOutcome::Cancelled;
                job.finished_at = Some(Instant::now());
                Ok(job.to_state())
            }
            AdoptionJobOutcome::ScanCompleted(_) => {
                {
                    let mut cache = self.last_adoption_preview.lock().await;
                    *cache = None;
                }
                job.outcome = AdoptionJobOutcome::Cancelled;
                job.finished_at = Some(Instant::now());
                Ok(job.to_state())
            }
            AdoptionJobOutcome::ExecuteCompleted(_, _)
            | AdoptionJobOutcome::Failed { .. }
            | AdoptionJobOutcome::Cancelled => Ok(job.to_state()),
        }
    }

    async fn scan_adoption(
        &self,
        local_dir: &str,
        box_folder_id: &str,
        options: AdoptionScanOptions,
    ) -> Result<AdoptionPreview, (&'static str, String)> {
        let trimmed_dir = local_dir.trim();
        let trimmed_fid = box_folder_id.trim();
        if trimmed_dir.is_empty() || trimmed_fid.is_empty() {
            return Err((
                "invalid_request",
                "Both local_dir and box_folder_id are required".to_string(),
            ));
        }
        let engine = self.current_engine().await.ok_or((
            "auth_missing",
            "Box authentication is required before scanning a folder for adoption".to_string(),
        ))?;
        let mount_table = self.current_mount_table();
        let target_dir = Path::new(trimmed_dir);
        let (_existing_roots, scan_exclusions) = self.validate_adoption_target_and_exclusions(
            target_dir,
            trimmed_fid,
            SyncMode::ActiveTwoWay,
            &mount_table,
        )?;
        let started = Instant::now();
        tracing::info!(
            local_dir = %target_dir.display(),
            box_folder_id = trimmed_fid,
            exclude_absent_top_folders = options.exclude_absent_top_folders,
            "starting adoption dry-run scan"
        );
        let global_ignore = self.store.load_global_ignore_config().unwrap_or_default();
        let preview = AdoptionScanner::scan_with_global(
            &engine.client,
            target_dir,
            trimmed_fid,
            &global_ignore,
            &scan_exclusions,
            &mount_table,
            options,
        )
        .await
        .map_err(|e| ("adoption_scan_failed", e.to_string()))?;

        tracing::info!(
            elapsed_secs = started.elapsed().as_secs(),
            exact_matches = preview.summary.exact_matches,
            modified = preview.summary.modified_items,
            local_only = preview.summary.local_only_items,
            cloud_only = preview.summary.cloud_only_items,
            files_hashed = preview.summary.local_files_hashed,
            "adoption dry-run scan completed"
        );

        let compacted = compact_preview_within_ipc_limit(&preview);
        {
            let mut guard = self.last_adoption_preview.lock().await;
            *guard = Some((Instant::now(), preview));
        }
        Ok(compacted)
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_adoption(
        &self,
        local_dir: &str,
        box_folder_id: &str,
        root_name: Option<&str>,
        sync_mode: SyncMode,
        local_override_path: Option<&str>,
        options: AdoptionScanOptions,
        plan: AdoptionPlan,
        reuse_cached_preview: bool,
    ) -> Result<AdoptionReport, (&'static str, String)> {
        self.execute_adoption_inner(
            local_dir,
            box_folder_id,
            root_name,
            sync_mode,
            local_override_path,
            options,
            plan,
            reuse_cached_preview,
            None,
            None,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_adoption_inner(
        &self,
        local_dir: &str,
        box_folder_id: &str,
        root_name: Option<&str>,
        sync_mode: SyncMode,
        local_override_path: Option<&str>,
        options: AdoptionScanOptions,
        plan: AdoptionPlan,
        reuse_cached_preview: bool,
        cancel: Option<CancelSignal>,
        mutations_started: Option<Arc<AtomicBool>>,
        progress_slot: Option<Arc<StdMutex<AdoptionJobProgress>>>,
    ) -> Result<AdoptionReport, (&'static str, String)> {
        let update_prog = |prog: AdoptionJobProgress| {
            if let Some(ref slot) = progress_slot {
                let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
                *guard = prog;
            }
        };

        update_prog(AdoptionJobProgress {
            phase: AdoptionJobPhase::WaitingForSyncLock,
            message: "Waiting for active sync cycle to finish...".to_string(),
            ..AdoptionJobProgress::default()
        });

        self.ops.preempt_if_lower_priority_active(
            OP_PRIORITY_INTERACTIVE,
            PreemptReason::HigherPriority,
        );
        let _sync_guard = if let Some(ref sig) = cancel {
            tokio::select! {
                biased;
                _ = sig.cancelled() => return Err(("cancelled", "Adoption execution cancelled".to_string())),
                guard = self.sync_lock.lock() => guard,
            }
        } else {
            self.sync_lock.lock().await
        };

        if cancel.as_ref().is_some_and(CancelSignal::is_cancelled) {
            return Err(("cancelled", "Adoption execution cancelled".to_string()));
        }

        {
            let st = self.state.lock().await;
            if !st.recovery_issues.is_empty() {
                return Err((
                    "recovery_required",
                    "Resolve startup recovery issues before adopting a folder".to_string(),
                ));
            }
            if st.paused {
                return Err((
                    "paused",
                    "Sync is currently paused; resume before adopting a folder".to_string(),
                ));
            }
        }
        if sync_mode == SyncMode::OnlineOnly {
            return Err((
                "unsupported_mode",
                "In-place folder adoption requires ActiveTwoWay or LowFreqClone mode".to_string(),
            ));
        }
        let trimmed_dir = local_dir.trim();
        let trimmed_fid = box_folder_id.trim();
        if trimmed_dir.is_empty() || trimmed_fid.is_empty() {
            return Err((
                "invalid_request",
                "Both local_dir and box_folder_id are required".to_string(),
            ));
        }
        let effective_path = local_override_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(trimmed_dir));

        let engine = self.current_engine().await.ok_or((
            "auth_missing",
            "Box authentication is required before adopting a folder".to_string(),
        ))?;
        let mount_table = self.current_mount_table();
        let (existing_roots, scan_exclusions) = self.validate_adoption_target_and_exclusions(
            &effective_path,
            trimmed_fid,
            sync_mode,
            &mount_table,
        )?;

        let preview = {
            let cached = if reuse_cached_preview {
                let guard = self.last_adoption_preview.lock().await;
                guard
                    .as_ref()
                    .filter(|(ts, p)| {
                        ts.elapsed() <= ADOPTION_PREVIEW_CACHE_TTL
                            && p.box_folder_id == trimmed_fid
                            && normalize_lexical_path(&p.local_dir)
                                == normalize_lexical_path(&effective_path)
                            && p.options == options
                    })
                    .map(|(_, p)| p.clone())
            } else {
                None
            };
            match cached {
                Some(p) => p,
                None => {
                    let global_ignore = self.store.load_global_ignore_config().unwrap_or_default();
                    let slot_scan = progress_slot.clone();
                    AdoptionScanner::scan_with_progress_and_global(
                        &engine.client,
                        &effective_path,
                        trimmed_fid,
                        &global_ignore,
                        &scan_exclusions,
                        &mount_table,
                        options,
                        cancel.clone(),
                        move |prog| {
                            if let Some(ref slot) = slot_scan {
                                let mut g = slot.lock().unwrap_or_else(|e| e.into_inner());
                                *g = prog;
                            }
                        },
                    )
                    .await
                    .map_err(|e| match e {
                        AdoptionError::Cancelled => {
                            ("cancelled", "Adoption execution cancelled".to_string())
                        }
                        other => ("adoption_scan_failed", other.to_string()),
                    })?
                }
            }
        };

        if cancel.as_ref().is_some_and(CancelSignal::is_cancelled) {
            return Err(("cancelled", "Adoption execution cancelled".to_string()));
        }

        let resolved_name = match root_name.map(str::trim).filter(|s| !s.is_empty()) {
            Some(explicit) => explicit.to_string(),
            None if trimmed_fid == "0" => "Box".to_string(),
            None => match engine.client.get_folder_info(trimmed_fid).await {
                Ok(entry) if !entry.name.trim().is_empty() => entry.name,
                _ => effective_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Box")
                    .to_string(),
            },
        };

        if let Some(ref flag) = mutations_started {
            flag.store(true, Ordering::SeqCst);
        }

        let executor = AdoptionExecutor::new(
            engine.client.clone(),
            Arc::clone(&self.store),
            self.paths.clone(),
            self.executor.clone(),
            TransferConfig::default(),
            self.reconcile_policy.clone(),
            mount_table,
        );
        let exec_req = AdoptionExecuteRequest {
            box_folder_id: trimmed_fid.to_string(),
            root_name: resolved_name,
            sync_mode,
            local_path: PathBuf::from(trimmed_dir),
            local_override_path: local_override_path
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
            plan,
        };

        let slot_exec = progress_slot.clone();
        let report = executor
            .execute_with_progress(&preview, &exec_req, move |prog| {
                if let Some(ref slot) = slot_exec {
                    let mut g = slot.lock().unwrap_or_else(|e| e.into_inner());
                    *g = prog;
                }
            })
            .await
            .map_err(|e| ("adoption_failed", e.to_string()))?;

        {
            let mut guard = self.last_adoption_preview.lock().await;
            *guard = None;
        }

        // Keep multi-root Box subtrees mutually disjoint when adopting alongside Root "0".
        if trimmed_fid == "0" {
            for other in &existing_roots {
                if other.id != report.sync_root.id && other.box_folder_id != "0" {
                    let _ = self.store.add_exclusion_rule(
                        report.sync_root.id,
                        ExclusionRuleType::BoxItemId,
                        &other.box_folder_id,
                    );
                }
            }
        } else {
            let tracked_in_ancestor = self
                .store
                .get_tracked_item_by_box_id(trimmed_fid)
                .ok()
                .flatten();
            for other in &existing_roots {
                if other.id == report.sync_root.id {
                    continue;
                }
                let is_box_root = other.box_folder_id == "0";
                let tracked_rel_in_other = tracked_in_ancestor
                    .as_ref()
                    .filter(|t| t.sync_root_id == other.id)
                    .map(|t| t.rel_path.as_str());
                if is_box_root || tracked_rel_in_other.is_some() {
                    let _ = self.store.add_exclusion_rule(
                        other.id,
                        ExclusionRuleType::BoxItemId,
                        trimmed_fid,
                    );
                    if let Some(rel_pfx) = tracked_rel_in_other {
                        let _ = self.store.add_exclusion_rule(
                            other.id,
                            ExclusionRuleType::RelPath,
                            rel_pfx,
                        );
                        let _ = self.store.deselect_subtree(other.id, rel_pfx);
                    }
                }
            }
        }

        // Auto-complete first-run initialization if authenticated.
        if !self.store.is_initialized().unwrap_or(false) && self.current_auth().await.is_some() {
            if self.store.machine_id().ok().flatten().is_none() {
                let _ = self.store.set_machine_id(&self.env.machine_id);
            }
            if self.store.set_initialized(true).is_ok() {
                let mut st = self.state.lock().await;
                if st.recovery_issues.is_empty() && st.phase == DaemonPhase::NeedsFirstRunSetup {
                    st.phase = compute_active_phase(&st.auth_health, true, st.paused);
                }
            }
        }

        self.sync_watcher_from_store_async().await;
        {
            let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            guard.suppress_root(report.sync_root.id, Duration::from_secs(2));
        }
        let _ = self.sync_online_only_mounts().await;
        self.refresh_tray().await;
        Ok(report)
    }

    async fn make_subtree_online_only(
        &self,
        raw_path: &str,
    ) -> Result<SubtreeRootOutcome, (&'static str, String)> {
        if raw_path.trim().is_empty() {
            return Err((
                "invalid_path",
                "Target subfolder path cannot be empty".to_string(),
            ));
        }
        if !probe_fuse_available() {
            return Err((
                "fuse_unavailable",
                "Online-Only mode requires Linux FUSE (/dev/fuse + fusermount3)".to_string(),
            ));
        }
        let engine = self.ensure_sync_allowed().await?;
        if self.current_hydration().await.is_none() {
            return Err((
                "auth_missing",
                "Hydration cache is not initialized yet".to_string(),
            ));
        }

        let target_path = Path::new(raw_path);
        let all_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;
        let Some((parent_root, rel_raw)) = match_path_to_sync_root(target_path, &all_roots) else {
            return Err((
                "not_in_sync_root",
                format!(
                    "Path '{}' is not inside any configured OpenBoxSync folder",
                    target_path.display()
                ),
            ));
        };

        let rel_path = normalize_rel_path(&rel_raw);
        if parent_root.sync_mode == SyncMode::BackupUploadOnly {
            return Err((
                "unsupported_mode",
                format!(
                    "Cannot carve out Online-Only subfolders inside read-only One-Way Backup folder '{}'",
                    parent_root.name
                ),
            ));
        }
        if !probe_fuse_available() {
            return Err((
                "fuse_unavailable",
                "Online-Only mode requires Linux FUSE (/dev/fuse + fusermount3)".to_string(),
            ));
        }
        if parent_root.sync_mode == SyncMode::OnlineOnly {
            if rel_path.is_empty() {
                return Err((
                    "already_online_only",
                    format!(
                        "Folder '{}' is already in Online-Only mode",
                        parent_root.name
                    ),
                ));
            }
            return Err((
                "unsupported_mode",
                format!(
                    "Path '{}' is already inside Online-Only folder '{}'; use `unpin` to free cached bytes",
                    target_path.display(),
                    parent_root.name
                ),
            ));
        }
        if rel_path.is_empty() {
            return Err((
                "invalid_path",
                format!(
                    "Path '{}' is a top-level sync root; specify a subfolder inside it to carve out as Online-Only, or change the root's sync mode",
                    target_path.display()
                ),
            ));
        }

        let target_dir = effective_sync_root_path(&parent_root).join(&rel_path);
        if is_path_inside(&target_dir, self.paths.root()) {
            return Err((
                "invalid_path",
                format!(
                    "Target '{}' cannot be inside OpenBoxSync state directory '{}'",
                    target_dir.display(),
                    self.paths.root().display()
                ),
            ));
        }
        if let Ok(Some(custom_cache)) = self.store.custom_hydration_cache_dir() {
            if openboxsync_core::startup::paths_overlap(&target_dir, &custom_cache) {
                return Err((
                    "invalid_path",
                    format!(
                        "Target '{}' cannot overlap hydration cache directory '{}'",
                        target_dir.display(),
                        custom_cache.display()
                    ),
                ));
            }
        }
        if let Ok(meta) = std::fs::symlink_metadata(&target_dir) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err((
                    "invalid_path",
                    format!(
                        "Target '{}' must be a non-symlink subfolder directory",
                        target_dir.display()
                    ),
                ));
            }
        }

        if let Some(other) = all_roots.iter().find(|other| {
            sync_root_paths_conflict(
                SyncMode::OnlineOnly,
                &target_dir,
                other.sync_mode,
                effective_sync_root_path(other),
            )
        }) {
            return Err((
                "invalid_path",
                format!(
                    "Cannot convert '{}' to Online-Only because it overlaps existing sync root '{}' ({})",
                    target_dir.display(),
                    other.name,
                    effective_sync_root_path(other).display()
                ),
            ));
        }

        // Resolve the subfolder's Box folder ID from SQLite first, falling back to Box API lookup.
        let (box_folder_id, folder_name) = match self
            .store
            .get_tracked_item_by_rel_path(parent_root.id, &rel_path)
            .map_err(|e| ("db_error", e.to_string()))?
        {
            Some(tracked) if tracked.item_type == ItemType::Folder => {
                (tracked.box_id, tracked.name)
            }
            Some(_) => {
                return Err((
                    "invalid_path",
                    format!("'{}' is a file, not a folder", target_dir.display()),
                ));
            }
            None => {
                let (entry, _) = resolve_remote_entry_by_rel_path(
                    &engine.client,
                    &parent_root.box_folder_id,
                    &rel_path,
                )
                .await
                .map_err(|e| {
                    (
                        "not_on_box",
                        format!(
                            "Folder '{}' is not yet synced on Box ({e}); sync it first before converting to Online-Only",
                            rel_path
                        ),
                    )
                })?;
                if entry.item_type != "folder" {
                    return Err((
                        "invalid_path",
                        format!("Box item '{}' is not a folder", rel_path),
                    ));
                }
                (entry.id, entry.name)
            }
        };

        if let Some(dup) = self
            .store
            .get_sync_root_by_box_folder_id(&box_folder_id)
            .map_err(|e| ("db_error", e.to_string()))?
        {
            return Err((
                "already_exists",
                format!(
                    "Box folder '{}' ({box_folder_id}) is already registered as sync root '{}' ({})",
                    folder_name,
                    dup.name,
                    effective_sync_root_path(&dup).display()
                ),
            ));
        }

        // 1. Pre-check zero dirty local edits BEFORE modifying exclusions, watcher, or disk
        //    (offloaded onto `spawn_blocking` so Tokio worker threads stay responsive to IPC polls).
        let engine_for_dirty = Arc::clone(&engine);
        let parent_for_dirty = parent_root.clone();
        let rel_for_dirty = rel_path.clone();
        let dirty_paths = tokio::task::spawn_blocking(move || {
            engine_for_dirty.find_dirty_local_paths_for_subtree(&parent_for_dirty, &rel_for_dirty)
        })
        .await
        .map_err(|e| ("make_online_only_failed", e.to_string()))?
        .map_err(|e| ("make_online_only_failed", e.to_string()))?;
        if !dirty_paths.is_empty() {
            return Ok(SubtreeRootOutcome::DirtyBlocked {
                rel_path_prefix: rel_path,
                dirty_paths,
            });
        }

        // 2. Register parent `ExclusionRule` (`BoxItemId` + `RelPath`) BEFORE touching disk.
        let existing_parent_rules = self
            .store
            .list_exclusion_rules(parent_root.id)
            .map_err(|e| ("db_error", e.to_string()))?;
        let had_box_id_rule = existing_parent_rules
            .iter()
            .any(|r| r.rule_type == ExclusionRuleType::BoxItemId && r.pattern == box_folder_id);
        let had_rel_path_rule = existing_parent_rules.iter().any(|r| {
            r.rule_type == ExclusionRuleType::RelPath && normalize_rel_path(&r.pattern) == rel_path
        });
        if !had_box_id_rule {
            self.store
                .add_exclusion_rule(parent_root.id, ExclusionRuleType::BoxItemId, &box_folder_id)
                .map_err(|e| ("db_error", e.to_string()))?;
        }
        if !had_rel_path_rule {
            if let Err(e) =
                self.store
                    .add_exclusion_rule(parent_root.id, ExclusionRuleType::RelPath, &rel_path)
            {
                if !had_box_id_rule {
                    let _ = self.store.remove_exclusion_rule_by_key(
                        parent_root.id,
                        ExclusionRuleType::BoxItemId,
                        &box_folder_id,
                    );
                }
                return Err(("db_error", e.to_string()));
            }
        }

        // 3. Incrementally detach parent `inotify` watches from the subtree & suppress parent briefly
        //    (O(in-memory watched dirs), zero full-root disk walk).
        self.sync_watcher_root_unwatch_async(parent_root.id).await;
        {
            let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            guard.suppress_root(parent_root.id, Duration::from_secs(2));
        }

        // 4. Unlink clean local copies directly + remove SQLite rows + `PRAGMA incremental_vacuum`
        //    (offloaded onto `spawn_blocking`, reusing Step 1's verified clean scan under `sync_lock`).
        //    Note: if this fails mid-way, keep parent exclusions intact so partial unlinks can never
        //    propagate accidental deletions to Box.
        let engine_for_dehydrate = Arc::clone(&engine);
        let parent_for_dehydrate = parent_root.clone();
        let rel_for_dehydrate = rel_path.clone();
        let dehydrate_report = tokio::task::spawn_blocking(move || {
            engine_for_dehydrate.dehydrate_verified_clean_subtree_for_online_only(
                &parent_for_dehydrate,
                &rel_for_dehydrate,
            )
        })
        .await
        .map_err(|e| ("make_online_only_failed", e.to_string()))?
        .map_err(|e| ("make_online_only_failed", e.to_string()))?;

        // 5. Register carved-out nested `OnlineOnly` `SyncRoot` and mount `fuse.openboxsync`.
        //    Step 4 already removed SQLite tracked rows for the subtree, so rolling back newly added
        //    exclusions on Step 5 failure is safe (parent will simply re-hydrate on next sync).
        let mount_table = self.current_mount_table();
        let child_root = match openboxsync_core::startup::initialize_sync_root(
            &self.store,
            &mount_table,
            &box_folder_id,
            &folder_name,
            SyncMode::OnlineOnly,
            &target_dir,
            None,
        ) {
            Ok(root) => root,
            Err(e) => {
                if !had_rel_path_rule {
                    let _ = self.store.remove_exclusion_rule_by_key(
                        parent_root.id,
                        ExclusionRuleType::RelPath,
                        &rel_path,
                    );
                }
                if !had_box_id_rule {
                    let _ = self.store.remove_exclusion_rule_by_key(
                        parent_root.id,
                        ExclusionRuleType::BoxItemId,
                        &box_folder_id,
                    );
                }
                self.sync_watcher_root_watch_subtree_async(parent_root.id, &rel_path)
                    .await;
                return Err(("root_init_failed", e.to_string()));
            }
        };

        // Record the new carved-out OnlineOnly path in parent's lexical `skip_paths` (zero disk walk).
        self.sync_watcher_root_unwatch_async(parent_root.id).await;
        if let Err(e) = self.sync_online_only_mounts().await {
            let _ = self.mount_manager.unmount_root(child_root.id).await;
            let _ = self.store.deselect_sync_root(child_root.id);
            let _ = std::fs::remove_file(target_dir.join(ROOT_MARKER_FILENAME));
            let _ = std::fs::remove_file(target_dir.join(LEGACY_ROOT_MARKER_FILENAME));
            if !had_rel_path_rule {
                let _ = self.store.remove_exclusion_rule_by_key(
                    parent_root.id,
                    ExclusionRuleType::RelPath,
                    &rel_path,
                );
            }
            if !had_box_id_rule {
                let _ = self.store.remove_exclusion_rule_by_key(
                    parent_root.id,
                    ExclusionRuleType::BoxItemId,
                    &box_folder_id,
                );
            }
            self.sync_watcher_root_watch_subtree_async(parent_root.id, &rel_path)
                .await;
            return Err(("fuse_mount_failed", e.to_string()));
        }

        let _ = self.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Info,
            category: "make_online_only".to_string(),
            sync_root_id: Some(child_root.id),
            box_id: Some(box_folder_id),
            rel_path: Some(rel_path),
            message: format!(
                "Converted '{}' to Online-Only (0 B) ({} tracked item(s) cleared, {} DB page(s) reclaimed)",
                target_dir.display(),
                dehydrate_report.deleted_items,
                dehydrate_report.reclaimed_pages
            ),
            details_json: None,
        });

        self.notify_badge_epoch_for_paths(&[
            target_dir.clone(),
            effective_sync_root_path(&parent_root).to_path_buf(),
        ]);
        self.refresh_tray().await;
        let watched_ids = self.watched_root_ids();
        Ok(SubtreeRootOutcome::Updated(
            self.root_summary_for(&child_root, &watched_ids),
        ))
    }

    async fn restore_subtree_local(
        &self,
        raw_path: &str,
    ) -> Result<SubtreeRootOutcome, (&'static str, String)> {
        if raw_path.trim().is_empty() {
            return Err((
                "invalid_path",
                "Target subfolder path cannot be empty".to_string(),
            ));
        }
        let engine = self.ensure_sync_allowed().await?;

        let target_path = Path::new(raw_path);
        let all_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;
        let Some((child_root, rel_in_child)) = match_path_to_sync_root(target_path, &all_roots)
        else {
            return Err((
                "not_in_sync_root",
                format!(
                    "Path '{}' is not an Online-Only subfolder inside a configured OpenBoxSync root",
                    target_path.display()
                ),
            ));
        };

        if child_root.sync_mode != SyncMode::OnlineOnly {
            return Err((
                "unsupported_mode",
                format!(
                    "Folder '{}' is already synced locally ({:?})",
                    child_root.name, child_root.sync_mode
                ),
            ));
        }
        if !rel_in_child.is_empty() {
            return Err((
                "not_carve_out_root",
                format!(
                    "Path '{}' is inside Online-Only folder '{}'; target '{}' to restore the entire folder locally or use `pin` for individual files",
                    target_path.display(),
                    child_root.name,
                    effective_sync_root_path(&child_root).display()
                ),
            ));
        }

        let child_eff = effective_sync_root_path(&child_root).to_path_buf();
        let Some(parent_root) = find_enclosing_disk_root(&all_roots, &child_eff) else {
            return Err((
                "no_enclosing_parent_root",
                format!(
                    "Online-Only folder '{}' is a standalone sync root (not carved out inside a local sync root). Switch its sync mode to ActiveTwoWay or LowFreqClone instead.",
                    child_root.name
                ),
            ));
        };
        let parent_eff = effective_sync_root_path(&parent_root).to_path_buf();
        let rel_in_parent = relative_subpath_str(&parent_eff, &child_eff).ok_or((
            "invalid_path",
            format!(
                "Cannot compute relative path of '{}' inside '{}'",
                child_eff.display(),
                parent_eff.display()
            ),
        ))?;

        // 1. Dirty staging & open-writer pre-check BEFORE unmounting or modifying SQLite.
        if let Some(hyd) = self.current_hydration().await {
            if hyd.has_open_writers_for_root(child_root.id) {
                return Err((
                    "dirty_local_edits",
                    format!(
                        "Cannot restore '{}' to local sync while files are open for writing",
                        child_root.name
                    ),
                ));
            }
        }
        let dirty_rows = self
            .store
            .list_dirty_staging_for_root(child_root.id)
            .map_err(|e| ("db_error", e.to_string()))?;
        if !dirty_rows.is_empty() {
            let dirty_paths = dirty_rows.into_iter().map(|r| r.rel_path).collect();
            return Ok(SubtreeRootOutcome::DirtyBlocked {
                rel_path_prefix: rel_in_parent,
                dirty_paths,
            });
        }

        // 2. Suppress parent watcher briefly & verify FUSE unmount succeeded before touching markers/DB.
        {
            let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            guard.suppress_root(parent_root.id, Duration::from_secs(3));
        }
        self.ensure_unmounted_root(child_root.id, &child_eff)
            .await?;

        // 3. Clean up child's pinned disk copies and remove child's `.openboxsync-root` marker.
        self.cleanup_pinned_disk_files_for_root(child_root.id, None);
        self.cleanup_staging_disk_files_for_root(child_root.id, None);
        let _ = std::fs::remove_file(child_eff.join(ROOT_MARKER_FILENAME));
        let _ = std::fs::remove_file(child_eff.join(LEGACY_ROOT_MARKER_FILENAME));

        // 4. Remove carved-out child `SyncRoot` row + remove parent `ExclusionRule`s.
        self.store
            .deselect_sync_root(child_root.id)
            .map_err(|e| ("db_error", e.to_string()))?;

        let parent_exclusions = self
            .store
            .list_exclusion_rules(parent_root.id)
            .map_err(|e| ("db_error", e.to_string()))?;
        for ex in parent_exclusions {
            let matches_id = ex.rule_type == ExclusionRuleType::BoxItemId
                && ex.pattern == child_root.box_folder_id;
            let matches_rel = ex.rule_type == ExclusionRuleType::RelPath
                && normalize_rel_path(&ex.pattern) == rel_in_parent;
            if matches_id || matches_rel {
                let _ = self.store.remove_exclusion_rule(ex.id);
            }
        }

        // Sync watcher incrementally so even if hydration below fails transiently, the parent watch
        // state already reflects the removed child root and exclusions (zero sibling disk walk).
        self.sync_watcher_root_watch_subtree_async(parent_root.id, &rel_in_parent)
            .await;

        // 5. Hydrate ONLY the restored subfolder back into the enclosing parent root (never
        //    crawling untouched sibling folders across the parent root).
        {
            let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            guard.suppress_root(parent_root.id, Duration::from_secs(3));
        }
        let scan_local = parent_root.sync_mode.uses_inotify();
        let rep = engine
            .reconcile_subtree_from_box(&parent_root, &rel_in_parent, scan_local)
            .await
            .map_err(|e| ("hydrate_failed", e.to_string()))?;
        self.process_sync_report(parent_root.id, rep).await;

        // 6. Incrementally attach `inotify` watches to the restored folder & its newly hydrated subdirectories.
        self.sync_watcher_root_watch_subtree_async(parent_root.id, &rel_in_parent)
            .await;
        let _ = self.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Info,
            category: "restore_local".to_string(),
            sync_root_id: Some(parent_root.id),
            box_id: Some(child_root.box_folder_id),
            rel_path: Some(rel_in_parent),
            message: format!(
                "Restored '{}' to local sync inside '{}'",
                child_eff.display(),
                parent_root.name
            ),
            details_json: None,
        });
        self.notify_badge_epoch_for_paths(&[child_eff.clone(), parent_eff.clone()]);
        self.refresh_tray().await;

        let current_parent = self
            .store
            .get_sync_root(parent_root.id)
            .ok()
            .flatten()
            .unwrap_or(parent_root);
        let watched_ids = self.watched_root_ids();
        Ok(SubtreeRootOutcome::Updated(
            self.root_summary_for(&current_parent, &watched_ids),
        ))
    }

    async fn rename_online_only_root(
        &self,
        root_or_path: &str,
        new_name: &str,
        new_parent_path: Option<&str>,
    ) -> Result<RootStatusSummary, (&'static str, String)> {
        let clean_name = validate_folder_basename(new_name)?;
        let engine = self.ensure_sync_allowed().await?;

        let all_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;
        let root = resolve_sync_root_by_id_or_path(&all_roots, root_or_path)?;

        if root.sync_mode != SyncMode::OnlineOnly {
            return Err((
                "unsupported_mode",
                format!(
                    "Root '{}' uses {:?} mode; rename-root is for Online-Only FUSE mounts (regular local folders can be renamed directly on disk)",
                    root.name, root.sync_mode
                ),
            ));
        }
        if root.box_folder_id == "0" {
            return Err((
                "invalid_target",
                "Cannot rename Box top-level root folder (id 0)".to_string(),
            ));
        }

        let old_dir = effective_sync_root_path(&root).to_path_buf();
        let old_parent_root = find_enclosing_disk_root(&all_roots, &old_dir);

        let (new_dir, new_parent_root, new_parent_box_id) = match new_parent_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            None => {
                let parent_dir = old_dir.parent().ok_or((
                    "invalid_path",
                    format!(
                        "Cannot determine parent directory of '{}'",
                        old_dir.display()
                    ),
                ))?;
                (parent_dir.join(&clean_name), old_parent_root.clone(), None)
            }
            Some(parent_str) => {
                let target_parent_dir = PathBuf::from(parent_str);
                let target_dir = target_parent_dir.join(&clean_name);
                let target_enclosing = find_enclosing_disk_root(&all_roots, &target_dir);
                let same_parent_dir = old_dir
                    .parent()
                    .is_some_and(|op| paths_equal_canon_or_lex(op, &target_parent_dir));
                let remote_parent_id = if same_parent_dir {
                    None
                } else if let Some(ref enc) = target_enclosing {
                    let enc_eff = effective_sync_root_path(enc);
                    if paths_equal_canon_or_lex(&target_parent_dir, enc_eff) {
                        Some(enc.box_folder_id.clone())
                    } else if let Some(rel_parent) =
                        relative_subpath_str(enc_eff, &target_parent_dir)
                    {
                        if let Some(tracked) = self
                            .store
                            .get_tracked_item_by_rel_path(enc.id, &rel_parent)
                            .map_err(|e| ("db_error", e.to_string()))?
                        {
                            if tracked.item_type != ItemType::Folder {
                                return Err((
                                    "invalid_path",
                                    format!("Destination parent '{}' is not a folder", parent_str),
                                ));
                            }
                            Some(tracked.box_id)
                        } else {
                            let (entry, _) = resolve_remote_entry_by_rel_path(
                                &engine.client,
                                &enc.box_folder_id,
                                &rel_parent,
                            )
                            .await
                            .map_err(|e| ("not_on_box", e))?;
                            if entry.item_type != "folder" {
                                return Err((
                                    "invalid_path",
                                    format!("Destination parent '{}' is not a folder", parent_str),
                                ));
                            }
                            Some(entry.id)
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                (target_dir, target_enclosing, remote_parent_id)
            }
        };

        if normalize_lexical_path(&old_dir) == normalize_lexical_path(&new_dir)
            && root.name == clean_name
        {
            let watched_ids = self.watched_root_ids();
            return Ok(self.root_summary_for(&root, &watched_ids));
        }

        self.validate_online_only_rename_destination(&all_roots, &root, &old_dir, &new_dir)?;

        if let Some(hyd) = self.current_hydration().await {
            if hyd.has_open_writers_for_root(root.id) {
                return Err((
                    "busy",
                    format!(
                        "Cannot rename Online-Only folder '{}' while files are open for writing",
                        root.name
                    ),
                ));
            }
        }

        // 1. Suppress enclosing parent watcher(s) & verify FUSE unmount cleanly.
        for p in old_parent_root.iter().chain(new_parent_root.iter()) {
            let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            guard.suppress_root(p.id, Duration::from_secs(3));
        }
        self.ensure_unmounted_root(root.id, &old_dir).await?;

        // 2. Rename/move remotely on Box FIRST; rollback by remounting at old_dir on API error.
        if let Err(err) = engine
            .client
            .move_or_rename_folder(
                &root.box_folder_id,
                new_parent_box_id.as_deref(),
                Some(&clean_name),
                None,
            )
            .await
        {
            let _ = self.sync_online_only_mounts().await;
            return Err(("box_api_error", err.to_string()));
        }

        // Only remove `BoxItemId` exclusion from `old_parent_root` when the folder actually moved
        // to a different Box parent subtree AND `old_parent_root` is NOT Box Root `"0"`.
        let moved_out_of_old_box_subtree = new_parent_box_id.is_some()
            && old_parent_root.as_ref().is_some_and(|op| {
                op.box_folder_id != "0" && new_parent_root.as_ref().is_none_or(|np| np.id != op.id)
            });

        // 3. Rename local mountpoint, update parent `ExclusionRule` + SQLite, and remount.
        let updated = match self
            .relocate_unmounted_online_only_root(
                &root,
                &clean_name,
                &new_dir,
                old_parent_root.as_ref(),
                new_parent_root.as_ref(),
                moved_out_of_old_box_subtree,
            )
            .await
        {
            Ok(u) => u,
            Err(err) => {
                let _ = self.sync_online_only_mounts().await;
                return Err(err);
            }
        };

        let _ = self.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Info,
            category: "rename_online_only_root".to_string(),
            sync_root_id: Some(updated.id),
            box_id: Some(updated.box_folder_id.clone()),
            rel_path: None,
            message: format!(
                "Renamed Online-Only root '{}' -> '{}' ({})",
                root.name,
                clean_name,
                new_dir.display()
            ),
            details_json: None,
        });
        self.refresh_tray().await;
        let watched_ids = self.watched_root_ids();
        Ok(self.root_summary_for(&updated, &watched_ids))
    }

    fn validate_online_only_rename_destination(
        &self,
        all_roots: &[SyncRoot],
        root: &SyncRoot,
        old_dir: &Path,
        new_dir: &Path,
    ) -> Result<(), (&'static str, String)> {
        if is_path_inside(new_dir, self.paths.root()) {
            return Err((
                "invalid_path",
                format!(
                    "Destination '{}' cannot be inside state directory '{}'",
                    new_dir.display(),
                    self.paths.root().display()
                ),
            ));
        }
        if let Ok(Some(custom_cache)) = self.store.custom_hydration_cache_dir() {
            if openboxsync_core::startup::paths_overlap(new_dir, &custom_cache) {
                return Err((
                    "invalid_path",
                    format!(
                        "Destination '{}' cannot overlap hydration cache directory '{}'",
                        new_dir.display(),
                        custom_cache.display()
                    ),
                ));
            }
        }
        if let Some(other) = all_roots.iter().find(|other| {
            other.id != root.id
                && sync_root_paths_conflict(
                    SyncMode::OnlineOnly,
                    new_dir,
                    other.sync_mode,
                    effective_sync_root_path(other),
                )
        }) {
            return Err((
                "invalid_path",
                format!(
                    "Destination '{}' overlaps existing sync root '{}' ({})",
                    new_dir.display(),
                    other.name,
                    effective_sync_root_path(other).display()
                ),
            ));
        }

        let is_case_only_same_parent = old_dir.parent() == new_dir.parent()
            && old_dir
                .file_name()
                .and_then(|n| n.to_str())
                .zip(new_dir.file_name().and_then(|n| n.to_str()))
                .is_some_and(|(a, b)| a != b && a.to_lowercase() == b.to_lowercase());
        if !is_case_only_same_parent
            && normalize_lexical_path(old_dir) != normalize_lexical_path(new_dir)
            && new_dir.exists()
        {
            return Err((
                "already_exists",
                format!("Destination path '{}' already exists", new_dir.display()),
            ));
        }
        Ok(())
    }

    async fn relocate_unmounted_online_only_root(
        &self,
        root: &SyncRoot,
        new_name: &str,
        new_dir: &Path,
        old_parent_root: Option<&SyncRoot>,
        new_parent_root: Option<&SyncRoot>,
        moved_out_of_old_box_subtree: bool,
    ) -> Result<SyncRoot, (&'static str, String)> {
        let old_dir = effective_sync_root_path(root).to_path_buf();
        let old_rel_in_parent = old_parent_root
            .and_then(|p| relative_subpath_str(effective_sync_root_path(p), &old_dir));
        let new_rel_in_parent = new_parent_root
            .and_then(|p| relative_subpath_str(effective_sync_root_path(p), new_dir));

        // 1. Add new parent ExclusionRule BEFORE renaming on disk so parent watcher/reconciler
        //    immediately ignore the destination path; remember newly added rules for rollback.
        let mut added_new_parent_box_id = false;
        let mut added_new_parent_rel = false;
        if let Some(new_p) = new_parent_root {
            let existing_new_rules = self
                .store
                .list_exclusion_rules(new_p.id)
                .unwrap_or_default();
            let had_box_id = existing_new_rules.iter().any(|r| {
                r.rule_type == ExclusionRuleType::BoxItemId && r.pattern == root.box_folder_id
            });
            if !had_box_id
                && self
                    .store
                    .add_exclusion_rule(new_p.id, ExclusionRuleType::BoxItemId, &root.box_folder_id)
                    .is_ok()
            {
                added_new_parent_box_id = true;
            }
            if let Some(ref new_rel) = new_rel_in_parent {
                let norm_new_rel = normalize_rel_path(new_rel);
                let had_rel = existing_new_rules.iter().any(|r| {
                    r.rule_type == ExclusionRuleType::RelPath
                        && normalize_rel_path(&r.pattern) == norm_new_rel
                });
                if !had_rel
                    && self
                        .store
                        .add_exclusion_rule(new_p.id, ExclusionRuleType::RelPath, &norm_new_rel)
                        .is_ok()
                {
                    added_new_parent_rel = true;
                }
            }
            self.sync_watcher_root_unwatch_async(new_p.id).await;
            let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            guard.suppress_root(new_p.id, Duration::from_secs(3));
        }

        // 2. Rename/move local mountpoint directory (2-step safe on case-only renames).
        let rename_res: Result<(), (&'static str, String)> = (|| {
            if normalize_lexical_path(&old_dir) != normalize_lexical_path(new_dir) {
                if let Some(parent) = new_dir.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| ("io_error", e.to_string()))?;
                }
                let is_case_only_same_parent = old_dir.parent() == new_dir.parent()
                    && old_dir
                        .file_name()
                        .and_then(|n| n.to_str())
                        .zip(new_dir.file_name().and_then(|n| n.to_str()))
                        .is_some_and(|(a, b)| a != b && a.to_lowercase() == b.to_lowercase());

                if old_dir.is_dir() {
                    if is_case_only_same_parent {
                        let parent = old_dir.parent().unwrap();
                        let old_base = old_dir.file_name().and_then(|n| n.to_str()).unwrap();
                        let new_base = new_dir.file_name().and_then(|n| n.to_str()).unwrap();
                        rename_case_two_step(parent, old_base, new_base)
                            .map_err(|e| ("io_error", e.to_string()))?;
                    } else {
                        match std::fs::rename(&old_dir, new_dir) {
                            Ok(()) => {}
                            Err(err) if err.kind() == std::io::ErrorKind::CrossesDevices => {
                                std::fs::create_dir_all(new_dir)
                                    .map_err(|e| ("io_error", e.to_string()))?;
                                let _ = unlink_local_path(&old_dir);
                            }
                            Err(err) => return Err(("io_error", err.to_string())),
                        }
                    }
                } else {
                    std::fs::create_dir_all(new_dir).map_err(|e| ("io_error", e.to_string()))?;
                }
            } else {
                std::fs::create_dir_all(new_dir).map_err(|e| ("io_error", e.to_string()))?;
            }

            // Preserve `.openboxsync-root` UUID marker in `new_dir`.
            match read_root_marker(new_dir) {
                Ok(m) if m.uuid == root.root_marker_uuid => {}
                _ => {
                    let marker = RootMarker {
                        version: 1,
                        uuid: root.root_marker_uuid.clone(),
                        box_folder_id: root.box_folder_id.clone(),
                        created_at: format_utc(Utc::now()),
                    };
                    write_root_marker(new_dir, &marker).map_err(|e| ("io_error", e.to_string()))?;
                }
            }
            Ok(())
        })();
        if let Err(err) = rename_res {
            if let Some(new_p) = new_parent_root {
                if added_new_parent_rel {
                    if let Some(ref new_rel) = new_rel_in_parent {
                        let _ = self.store.remove_exclusion_rule_by_key(
                            new_p.id,
                            ExclusionRuleType::RelPath,
                            &normalize_rel_path(new_rel),
                        );
                    }
                }
                if added_new_parent_box_id {
                    let _ = self.store.remove_exclusion_rule_by_key(
                        new_p.id,
                        ExclusionRuleType::BoxItemId,
                        &root.box_folder_id,
                    );
                }
                if let Some(ref new_rel) = new_rel_in_parent {
                    self.sync_watcher_root_watch_subtree_async(new_p.id, new_rel)
                        .await;
                } else {
                    self.sync_watcher_root_unwatch_async(new_p.id).await;
                }
            }
            return Err(err);
        }

        // 3. Remove stale old `RelPath` (and `BoxItemId` ONLY when moved out of a non-"0" Box parent subtree).
        if let Some(old_p) = old_parent_root {
            let stayed_in_same_parent = new_parent_root.is_some_and(|np| np.id == old_p.id);
            if let Some(ref old_rel) = old_rel_in_parent {
                let changed_rel = !stayed_in_same_parent
                    || new_rel_in_parent.as_deref() != Some(old_rel.as_str());
                if changed_rel {
                    let _ = self.store.remove_exclusion_rule_by_key(
                        old_p.id,
                        ExclusionRuleType::RelPath,
                        old_rel,
                    );
                }
            }
            if moved_out_of_old_box_subtree && !stayed_in_same_parent && old_p.box_folder_id != "0"
            {
                let _ = self.store.remove_exclusion_rule_by_key(
                    old_p.id,
                    ExclusionRuleType::BoxItemId,
                    &root.box_folder_id,
                );
            }
        }

        // 4. Update SQLite `sync_roots` name, path, mount point, and device ID.
        let mount_table = self.current_mount_table();
        let (expected_mount_point, expected_device_id) =
            capture_mount_and_device(&mount_table, new_dir)
                .map_err(|e| ("io_error", e.to_string()))?;
        self.store
            .update_sync_root_name(root.id, new_name)
            .map_err(|e| ("db_error", e.to_string()))?;
        let new_dir_str = new_dir.to_string_lossy().into_owned();
        let updated = if root.local_override_path.is_some() {
            self.store
                .update_sync_root_paths(
                    root.id,
                    &root.local_path,
                    Some(&new_dir_str),
                    expected_mount_point.as_deref(),
                    expected_device_id,
                )
                .map_err(|e| ("db_error", e.to_string()))?
        } else {
            self.store
                .update_sync_root_paths(
                    root.id,
                    &new_dir_str,
                    None,
                    expected_mount_point.as_deref(),
                    expected_device_id,
                )
                .map_err(|e| ("db_error", e.to_string()))?
        };

        // 5. Incrementally update enclosing parent watchers & remount FUSE at `new_dir`.
        if let Some(old_p) = old_parent_root {
            self.sync_watcher_root_unwatch_async(old_p.id).await;
        }
        if let Some(new_p) = new_parent_root {
            if old_parent_root.is_none_or(|op| op.id != new_p.id) {
                self.sync_watcher_root_unwatch_async(new_p.id).await;
            }
        }
        self.sync_online_only_mounts()
            .await
            .map_err(|e| ("fuse_mount_failed", e.to_string()))?;

        Ok(updated)
    }

    async fn handle_remotely_deleted_online_only_root(
        &self,
        online_root: &SyncRoot,
        old_parent_root: Option<&SyncRoot>,
    ) -> bool {
        if let Some(hyd) = self.current_hydration().await {
            if hyd.has_open_writers_for_root(online_root.id) {
                tracing::warn!(
                    root_id = online_root.id,
                    "deferring unmount of remotely deleted Online-Only root while files are open for writing"
                );
                return false;
            }
        }
        let has_dirty = self
            .store
            .list_dirty_staging_for_root(online_root.id)
            .map(|rows| !rows.is_empty())
            .unwrap_or(false);
        if has_dirty {
            tracing::warn!(
                root_id = online_root.id,
                "preserving remotely deleted Online-Only root while unsynced staged edits remain"
            );
            return false;
        }

        let old_dir = effective_sync_root_path(online_root).to_path_buf();
        if let Some(p) = old_parent_root {
            let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            guard.suppress_root(p.id, Duration::from_secs(3));
        }
        if let Err((_, msg)) = self.ensure_unmounted_root(online_root.id, &old_dir).await {
            tracing::warn!(
                root_id = online_root.id,
                error = %msg,
                "failed unmounting remotely deleted Online-Only root"
            );
            return false;
        }

        self.cleanup_pinned_disk_files_for_root(online_root.id, None);
        self.cleanup_staging_disk_files_for_root(online_root.id, None);

        if let Some(parent) = old_parent_root {
            if let Some(old_rel) = relative_subpath_str(effective_sync_root_path(parent), &old_dir)
            {
                let _ = self.store.remove_exclusion_rule_by_key(
                    parent.id,
                    ExclusionRuleType::RelPath,
                    &normalize_rel_path(&old_rel),
                );
            }
            let _ = self.store.remove_exclusion_rule_by_key(
                parent.id,
                ExclusionRuleType::BoxItemId,
                &online_root.box_folder_id,
            );
            let _ = std::fs::remove_file(old_dir.join(ROOT_MARKER_FILENAME));
            let _ = std::fs::remove_file(old_dir.join(LEGACY_ROOT_MARKER_FILENAME));
            let _ = std::fs::remove_dir(&old_dir);
            let _ = self.store.deselect_sync_root(online_root.id);
        } else {
            let _ = self.store.set_sync_root_enabled(online_root.id, false);
        }

        let _ = self.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Warn,
            category: "online_only_remote_deleted".to_string(),
            sync_root_id: Some(online_root.id),
            box_id: Some(online_root.box_folder_id.clone()),
            rel_path: None,
            message: format!(
                "Unmounted Online-Only folder '{}' because it was trashed or deleted on Box",
                online_root.name
            ),
            details_json: None,
        });
        if let Some(parent) = old_parent_root {
            self.sync_watcher_root_unwatch_async(parent.id).await;
        }
        true
    }

    /// Inspects incoming `/2.0/events` for remote folder renames/moves/deletes targeting any enabled
    /// `OnlineOnly` `SyncRoot` (or an ancestor folder of a carved-out `OnlineOnly` root) and
    /// heals them automatically via atomic unmount -> local rename/move & parent `ExclusionRule`
    /// update -> remount (or safe unmount on remote trash/delete).
    async fn heal_remote_renamed_online_only_roots(
        &self,
        engine: &SyncEngine,
        events: &[BoxEvent],
    ) -> usize {
        let mut healed = 0usize;
        let mut saw_other_folder_structural_event = false;

        for ev in events {
            let is_rename_or_move = matches!(ev.event_type.as_str(), "ITEM_RENAME" | "ITEM_MOVE");
            let is_trash_or_delete = matches!(ev.event_type.as_str(), "ITEM_TRASH" | "ITEM_DELETE");
            if !is_rename_or_move && !is_trash_or_delete {
                continue;
            }
            let Some(src) = ev.source.as_ref() else {
                continue;
            };
            if src.item_type != "folder" || src.id.is_empty() || src.id == "0" {
                continue;
            }

            let Ok(all_roots) = self.store.list_sync_roots() else {
                continue;
            };
            let Some(online_root) = all_roots.iter().find(|r| {
                r.enabled && r.sync_mode == SyncMode::OnlineOnly && r.box_folder_id == src.id
            }) else {
                saw_other_folder_structural_event = true;
                continue;
            };

            let old_dir = effective_sync_root_path(online_root).to_path_buf();
            let old_parent_root = find_enclosing_disk_root(&all_roots, &old_dir);

            if is_trash_or_delete {
                if self
                    .handle_remotely_deleted_online_only_root(online_root, old_parent_root.as_ref())
                    .await
                {
                    healed += 1;
                }
                continue;
            }

            let Ok(clean_name) = validate_folder_basename(&src.name) else {
                continue;
            };

            let (desired_dir, new_parent_root) = self
                .compute_remote_online_only_destination(
                    engine,
                    &all_roots,
                    online_root,
                    old_parent_root.as_ref(),
                    src,
                    &ev.event_type,
                    &clean_name,
                )
                .await;

            // Self-echo idempotency: already at the desired name & path -> zero-op!
            if normalize_lexical_path(&old_dir) == normalize_lexical_path(&desired_dir)
                && online_root.name == clean_name
            {
                continue;
            }

            if let Some(hyd) = self.current_hydration().await {
                if hyd.has_open_writers_for_root(online_root.id) {
                    tracing::warn!(
                        root_id = online_root.id,
                        old = %old_dir.display(),
                        desired = %desired_dir.display(),
                        "deferring remote Online-Only rename heal while files are open for writing"
                    );
                    continue;
                }
            }

            if let Err((_, msg)) = self.validate_online_only_rename_destination(
                &all_roots,
                online_root,
                &old_dir,
                &desired_dir,
            ) {
                tracing::warn!(
                    root_id = online_root.id,
                    desired = %desired_dir.display(),
                    reason = %msg,
                    "skipping remote Online-Only rename heal due to path conflict"
                );
                let _ = self.store.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Warn,
                    category: "online_only_rename_skipped".to_string(),
                    sync_root_id: Some(online_root.id),
                    box_id: Some(online_root.box_folder_id.clone()),
                    rel_path: None,
                    message: format!(
                        "Could not auto-rename Online-Only folder '{}' to '{}': {msg}",
                        online_root.name,
                        desired_dir.display()
                    ),
                    details_json: None,
                });
                continue;
            }

            for p in old_parent_root.iter().chain(new_parent_root.iter()) {
                let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
                guard.suppress_root(p.id, Duration::from_secs(3));
            }
            if let Err((_, msg)) = self.ensure_unmounted_root(online_root.id, &old_dir).await {
                tracing::warn!(
                    root_id = online_root.id,
                    error = %msg,
                    "skipping remote Online-Only rename heal because unmount failed"
                );
                continue;
            }

            let moved_out_of_old_box_subtree = old_parent_root.as_ref().is_some_and(|op| {
                op.box_folder_id != "0" && new_parent_root.as_ref().is_none_or(|np| np.id != op.id)
            });

            match self
                .relocate_unmounted_online_only_root(
                    online_root,
                    &clean_name,
                    &desired_dir,
                    old_parent_root.as_ref(),
                    new_parent_root.as_ref(),
                    moved_out_of_old_box_subtree,
                )
                .await
            {
                Ok(updated) => {
                    healed += 1;
                    let _ = self.store.log_activity(&NewActivityEntry {
                        level: ActivityLevel::Info,
                        category: "online_only_remote_renamed".to_string(),
                        sync_root_id: Some(updated.id),
                        box_id: Some(updated.box_folder_id.clone()),
                        rel_path: None,
                        message: format!(
                            "Auto-healed remotely renamed/moved Online-Only folder '{}' -> '{}' ({})",
                            online_root.name,
                            updated.name,
                            desired_dir.display()
                        ),
                        details_json: None,
                    });
                }
                Err((_, msg)) => {
                    tracing::warn!(
                        root_id = online_root.id,
                        error = %msg,
                        "failed healing remotely renamed/moved Online-Only folder; remounting at previous path"
                    );
                    let _ = self.sync_online_only_mounts().await;
                }
            }
        }

        // Also heal carved-out OnlineOnly children whose enclosing Box ancestor subfolder was renamed,
        // moved, or trashed/deleted remotely (BEFORE parent events touch the local tree).
        if saw_other_folder_structural_event {
            if let Ok(all_roots) = self.store.list_sync_roots() {
                for online_root in all_roots.iter().filter(|r| {
                    r.enabled && r.sync_mode == SyncMode::OnlineOnly && r.box_folder_id != "0"
                }) {
                    let old_dir = effective_sync_root_path(online_root).to_path_buf();
                    let Some(old_parent_root) = find_enclosing_disk_root(&all_roots, &old_dir)
                    else {
                        continue;
                    };
                    let info = match engine
                        .client
                        .get_folder_info(&online_root.box_folder_id)
                        .await
                    {
                        Ok(info) => info,
                        Err(openboxsync_core::box_api::BoxApiError::NotFound(_)) => {
                            if self
                                .handle_remotely_deleted_online_only_root(
                                    online_root,
                                    Some(&old_parent_root),
                                )
                                .await
                            {
                                healed += 1;
                            }
                            continue;
                        }
                        Err(_) => continue,
                    };

                    if matches!(info.item_status.as_deref(), Some("trashed" | "deleted")) {
                        if self
                            .handle_remotely_deleted_online_only_root(
                                online_root,
                                Some(&old_parent_root),
                            )
                            .await
                        {
                            healed += 1;
                        }
                        continue;
                    }

                    let Ok(clean_name) = validate_folder_basename(&info.name) else {
                        continue;
                    };

                    let resolved_dest: Option<(PathBuf, Option<SyncRoot>, bool)> =
                        if let Some(new_rel) =
                            rel_path_from_box_entry_in_parent(&self.store, &old_parent_root, &info)
                        {
                            Some((
                                effective_sync_root_path(&old_parent_root).join(&new_rel),
                                Some(old_parent_root.clone()),
                                false,
                            ))
                        } else {
                            // Check if ancestor move relocated this folder into a DIFFERENT enclosing disk root.
                            all_roots
                                .iter()
                                .filter(|r| {
                                    r.enabled
                                        && r.sync_mode != SyncMode::OnlineOnly
                                        && r.id != old_parent_root.id
                                })
                                .find_map(|other_disk| {
                                    rel_path_from_box_entry_in_parent(
                                        &self.store,
                                        other_disk,
                                        &info,
                                    )
                                    .map(|rel| {
                                        (
                                            effective_sync_root_path(other_disk).join(&rel),
                                            Some(other_disk.clone()),
                                            old_parent_root.box_folder_id != "0",
                                        )
                                    })
                                })
                        };

                    let Some((desired_dir, new_parent_root, moved_out_of_old_box_subtree)) =
                        resolved_dest
                    else {
                        continue;
                    };

                    if normalize_lexical_path(&old_dir) == normalize_lexical_path(&desired_dir)
                        && online_root.name == clean_name
                    {
                        continue;
                    }
                    if let Some(hyd) = self.current_hydration().await {
                        if hyd.has_open_writers_for_root(online_root.id) {
                            continue;
                        }
                    }
                    if let Err((_, msg)) = self.validate_online_only_rename_destination(
                        &all_roots,
                        online_root,
                        &old_dir,
                        &desired_dir,
                    ) {
                        tracing::warn!(
                            root_id = online_root.id,
                            desired = %desired_dir.display(),
                            reason = %msg,
                            "skipping ancestor-triggered Online-Only heal due to path conflict"
                        );
                        continue;
                    }
                    if let Err((_, msg)) =
                        self.ensure_unmounted_root(online_root.id, &old_dir).await
                    {
                        tracing::warn!(
                            root_id = online_root.id,
                            error = %msg,
                            "skipping ancestor-triggered Online-Only heal because unmount failed"
                        );
                        continue;
                    }
                    if MountTable::from_proc_mountinfo()
                        .is_ok_and(|mt| mt.has_openboxsync_fuse_mount_at(&desired_dir))
                    {
                        let _ = openboxsync_core::startup::unmount_fuse_mountpoint(&desired_dir);
                    }
                    if self
                        .relocate_unmounted_online_only_root(
                            online_root,
                            &clean_name,
                            &desired_dir,
                            Some(&old_parent_root),
                            new_parent_root.as_ref(),
                            moved_out_of_old_box_subtree,
                        )
                        .await
                        .is_ok()
                    {
                        healed += 1;
                    } else {
                        let _ = self.sync_online_only_mounts().await;
                    }
                }
            }
        }

        if healed > 0 {
            self.refresh_tray().await;
        }
        healed
    }

    #[allow(clippy::too_many_arguments)]
    async fn compute_remote_online_only_destination(
        &self,
        engine: &SyncEngine,
        all_roots: &[SyncRoot],
        online_root: &SyncRoot,
        old_parent_root: Option<&SyncRoot>,
        src: &openboxsync_core::box_api::BoxEntry,
        event_type: &str,
        clean_name: &str,
    ) -> (PathBuf, Option<SyncRoot>) {
        let old_dir = effective_sync_root_path(online_root).to_path_buf();

        if let Some(parent) = old_parent_root {
            if let Some(rel) = rel_path_from_box_entry_in_parent(&self.store, parent, src) {
                return (
                    effective_sync_root_path(parent).join(&rel),
                    Some(parent.clone()),
                );
            }
            // If `ITEM_RENAME` carried no `parent` / `path_collection`, rename in place inside same dir.
            if event_type == "ITEM_RENAME" && src.parent.is_none() && src.path_collection.is_none()
            {
                let renamed = old_dir
                    .parent()
                    .map(|p| p.join(clean_name))
                    .unwrap_or_else(|| old_dir.clone());
                return (renamed, Some(parent.clone()));
            }
            // Fetch full folder metadata (including `path_collection`) on `ITEM_MOVE` when event omitted it.
            if let Ok(full_info) = engine
                .client
                .get_folder_info(&online_root.box_folder_id)
                .await
            {
                if let Some(rel) =
                    rel_path_from_box_entry_in_parent(&self.store, parent, &full_info)
                {
                    return (
                        effective_sync_root_path(parent).join(&rel),
                        Some(parent.clone()),
                    );
                }
                // Check if moved into a DIFFERENT enclosing disk root on Box.
                for other_disk in all_roots.iter().filter(|r| {
                    r.enabled && r.sync_mode != SyncMode::OnlineOnly && r.id != parent.id
                }) {
                    if let Some(rel) =
                        rel_path_from_box_entry_in_parent(&self.store, other_disk, &full_info)
                    {
                        return (
                            effective_sync_root_path(other_disk).join(&rel),
                            Some(other_disk.clone()),
                        );
                    }
                }
            }
            let renamed = old_dir
                .parent()
                .map(|p| p.join(clean_name))
                .unwrap_or_else(|| old_dir.clone());
            return (renamed, Some(parent.clone()));
        }

        // Standalone Online-Only root: rename mountpoint directory in place inside its parent dir.
        let renamed = old_dir
            .parent()
            .map(|p| p.join(clean_name))
            .unwrap_or_else(|| old_dir.clone());
        (renamed, None)
    }

    fn load_root_ignore_filter(&self, root: &SyncRoot) -> IgnoreFilter {
        if root.sync_mode == SyncMode::OnlineOnly {
            self.store
                .load_online_root_ignore_filter(root.id, None)
                .unwrap_or_default()
        } else {
            let root_dir = effective_sync_root_path(root);
            self.store
                .load_root_ignore_filter(root.id, root_dir)
                .unwrap_or_default()
        }
    }

    async fn get_ignore_rules(&self) -> Result<IgnoreRulesSnapshotDto, (&'static str, String)> {
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || build_ignore_rules_snapshot(&store))
            .await
            .map_err(|e| ("internal_error", e.to_string()))?
            .map_err(|e| ("db_error", e.to_string()))
    }

    async fn test_ignore_path(
        &self,
        root_id: Option<i64>,
        sample_path: &str,
        is_dir: bool,
        draft_pattern: Option<&str>,
        draft_root_id: Option<i64>,
    ) -> Result<IgnorePathTestResultDto, (&'static str, String)> {
        let store = Arc::clone(&self.store);
        let sample = sample_path.to_string();
        let draft = draft_pattern.map(str::to_string);
        tokio::task::spawn_blocking(move || {
            evaluate_ignore_path_test(
                &store,
                root_id,
                &sample,
                is_dir,
                draft.as_deref(),
                draft_root_id,
            )
        })
        .await
        .map_err(|e| ("internal_error", e.to_string()))?
        .map_err(|msg| ("invalid_pattern", msg))
    }

    async fn analyze_noisy_folders(
        &self,
        root_id: Option<i64>,
        limit: usize,
    ) -> Result<NoisyFolderAdvisorDto, (&'static str, String)> {
        let store = Arc::clone(&self.store);
        let capped = limit.clamp(1, 100);
        let candidates =
            tokio::task::spawn_blocking(move || store.analyze_noisy_folders(root_id, capped))
                .await
                .map_err(|e| ("internal_error", e.to_string()))?
                .map_err(|e| ("db_error", e.to_string()))?;
        Ok(NoisyFolderAdvisorDto {
            target_root_id: root_id,
            candidates,
        })
    }

    async fn update_ignore_rules(
        &self,
        mutation: IgnoreRuleMutation,
    ) -> Result<IgnoreRulesUpdateResultDto, (&'static str, String)> {
        struct IgnoreMutationWork {
            snapshot: IgnoreRulesSnapshotDto,
            target_root_id: Option<i64>,
            untracked_files: usize,
            untracked_folders: usize,
            untracked_bytes: u64,
            unwatched_dirs: usize,
            rescans_to_enqueue: Vec<(i64, String, Vec<String>, bool)>,
            cloud_syncs_to_enqueue: Vec<(i64, String)>,
            boxignore_upload_root: Option<(i64, String)>,
            action_summary: String,
        }

        let store = Arc::clone(&self.store);
        let watcher = Arc::clone(&self.watcher);

        let IgnoreMutationWork {
            snapshot,
            target_root_id,
            untracked_files,
            untracked_folders,
            untracked_bytes,
            unwatched_dirs,
            rescans_to_enqueue,
            cloud_syncs_to_enqueue,
            boxignore_upload_root,
            action_summary,
        } = tokio::task::spawn_blocking(
            move || -> Result<IgnoreMutationWork, (&'static str, String)> {
                let all_roots = store
                    .list_sync_roots()
                    .map_err(|e| ("db_error", e.to_string()))?;

                let target_root_id: Option<i64> = match &mutation {
                    IgnoreRuleMutation::AddRootRule { root_id, .. }
                    | IgnoreRuleMutation::RemoveRootRule { root_id, .. }
                    | IgnoreRuleMutation::SaveRootBoxignore { root_id, .. } => Some(*root_id),
                    _ => None,
                };
                if let Some(rid) = target_root_id {
                    if !all_roots.iter().any(|r| r.id == rid) {
                        return Err(("not_found", format!("Sync root #{rid} not found")));
                    }
                }

                // Snapshot pre-mutation filters for affected mounted disk roots so relaxing rules can
                // pinpoint newly un-ignored local paths without crawling unrelated subtrees.
                let mut old_filters: HashMap<i64, IgnoreFilter> = HashMap::new();
                for r in &all_roots {
                    if r.enabled
                        && r.sync_mode != SyncMode::OnlineOnly
                        && target_root_id.is_none_or(|tid| tid == r.id)
                    {
                        let r_dir = effective_sync_root_path(r);
                        if read_root_marker_for_root(r, r_dir, store.state_root_dir().as_deref())
                            .is_ok_and(|m| m.uuid == r.root_marker_uuid)
                        {
                            if let Ok(f) = store.load_root_ignore_filter(r.id, r_dir) {
                                old_filters.insert(r.id, f);
                            }
                        }
                    }
                }

                let mut is_relaxing = false;
                let mut added_negation_pattern: Option<String> = None;
                let mut concrete_prefix: Option<String> = None;
                let mut boxignore_upload_root: Option<(i64, String)> = None;
                let mut old_boxignore_by_root: HashMap<i64, HashMap<String, Option<String>>> =
                    HashMap::new();

                let action_summary = match mutation {
                    IgnoreRuleMutation::SetPreset { preset, enabled } => {
                        store
                            .set_ignore_preset_enabled(preset, enabled)
                            .map_err(|e| ("db_error", e.to_string()))?;
                        is_relaxing = !enabled;
                        format!(
                            "{} ignore preset '{}'",
                            if enabled { "Enabled" } else { "Disabled" },
                            preset.label()
                        )
                    }
                    IgnoreRuleMutation::AddGlobalRule { pattern } => {
                        let clean = validate_user_ignore_pattern(&pattern)
                            .map_err(|e| ("invalid_pattern", e.to_string()))?;
                        store
                            .add_global_ignore_rule(&clean)
                            .map_err(|e| ("db_error", e.to_string()))?;
                        if clean.starts_with('!') {
                            is_relaxing = true;
                            added_negation_pattern = Some(clean.clone());
                            concrete_prefix = extract_concrete_pattern_prefix(&clean);
                        }
                        format!("Added global ignore rule '{clean}'")
                    }
                    IgnoreRuleMutation::RemoveGlobalRule { id_or_pattern } => {
                        let existing = store
                            .list_global_ignore_rules()
                            .map_err(|e| ("db_error", e.to_string()))?;
                        let trimmed = id_or_pattern.trim();
                        let matched = existing
                            .iter()
                            .find(|r| {
                                trimmed.parse::<i64>().ok() == Some(r.id) || r.pattern == trimmed
                            })
                            .cloned()
                            .ok_or_else(|| {
                                (
                                    "not_found",
                                    format!("Global ignore rule '{trimmed}' not found"),
                                )
                            })?;
                        store
                            .remove_global_ignore_rule(matched.id)
                            .map_err(|e| ("db_error", e.to_string()))?;
                        if !matched.pattern.starts_with('!') {
                            is_relaxing = true;
                            concrete_prefix = extract_concrete_pattern_prefix(&matched.pattern);
                        }
                        format!("Removed global ignore rule '{}'", matched.pattern)
                    }
                    IgnoreRuleMutation::ReplaceGlobalRules { patterns } => {
                        let mut cleaned = Vec::with_capacity(patterns.len());
                        for pat in &patterns {
                            let trimmed = pat.trim();
                            if trimmed.is_empty() || trimmed.starts_with('#') {
                                continue;
                            }
                            let v = validate_user_ignore_pattern(trimmed)
                                .map_err(|e| ("invalid_pattern", e.to_string()))?;
                            cleaned.push(v);
                        }
                        store
                            .replace_global_ignore_rules(&cleaned)
                            .map_err(|e| ("db_error", e.to_string()))?;
                        is_relaxing = true;
                        format!("Updated {} global ignore rule(s)", cleaned.len())
                    }
                    IgnoreRuleMutation::AddRootRule { root_id, pattern } => {
                        let clean = validate_user_ignore_pattern(&pattern)
                            .map_err(|e| ("invalid_pattern", e.to_string()))?;
                        store
                            .add_exclusion_rule(root_id, ExclusionRuleType::Glob, &clean)
                            .map_err(|e| ("db_error", e.to_string()))?;
                        if clean.starts_with('!') {
                            is_relaxing = true;
                            added_negation_pattern = Some(clean.clone());
                            concrete_prefix = extract_concrete_pattern_prefix(&clean);
                        }
                        let r_name = all_roots
                            .iter()
                            .find(|r| r.id == root_id)
                            .map(|r| r.name.as_str())
                            .unwrap_or("folder");
                        format!("Added ignore rule '{clean}' to '{r_name}'")
                    }
                    IgnoreRuleMutation::RemoveRootRule {
                        root_id,
                        id_or_pattern,
                    } => {
                        let existing = store
                            .list_exclusion_rules(root_id)
                            .map_err(|e| ("db_error", e.to_string()))?;
                        let trimmed = id_or_pattern.trim();
                        let matched = existing
                            .into_iter()
                            .filter(|r| r.rule_type == ExclusionRuleType::Glob)
                            .find(|r| {
                                trimmed.parse::<i64>().ok() == Some(r.id) || r.pattern == trimmed
                            })
                            .ok_or_else(|| {
                                (
                                    "not_found",
                                    format!(
                                        "Folder ignore rule '{trimmed}' not found on root #{root_id}"
                                    ),
                                )
                            })?;
                        store
                            .remove_exclusion_rule(matched.id)
                            .map_err(|e| ("db_error", e.to_string()))?;
                        if !matched.pattern.starts_with('!') {
                            is_relaxing = true;
                            concrete_prefix = extract_concrete_pattern_prefix(&matched.pattern);
                        }
                        let r_name = all_roots
                            .iter()
                            .find(|r| r.id == root_id)
                            .map(|r| r.name.as_str())
                            .unwrap_or("folder");
                        format!("Removed ignore rule '{}' from '{r_name}'", matched.pattern)
                    }
                    IgnoreRuleMutation::SaveRootBoxignore { root_id, content } => {
                        let root = all_roots
                            .iter()
                            .find(|r| r.id == root_id)
                            .ok_or(("not_found", format!("Sync root #{root_id} not found")))?;
                        if matches!(
                            root.sync_mode,
                            SyncMode::OnlineOnly | SyncMode::BackupUploadOnly
                        ) {
                            return Err((
                                "unsupported_mode",
                                "Online-Only and One-Way Backup folders use global or per-folder ignore rules instead of writing a local .boxignore file".to_string(),
                            ));
                        }
                        for raw_line in content.lines() {
                            let trimmed = raw_line.trim();
                            if trimmed.is_empty() || trimmed.starts_with('#') {
                                continue;
                            }
                            validate_user_ignore_pattern(trimmed)
                                .map_err(|e| ("invalid_pattern", e.to_string()))?;
                        }
                        let root_dir = effective_sync_root_path(root);
                        let bi_path = root_dir.join(BOXIGNORE_FILENAME);
                        let old_txt = std::fs::read_to_string(&bi_path).ok();
                        let diff =
                            classify_boxignore_diff("", old_txt.as_deref(), Some(content.as_str()));
                        is_relaxing = matches!(diff, BoxignoreDiffKind::RelaxedOrReordered);
                        let mut ov = HashMap::new();
                        ov.insert(String::new(), old_txt);
                        old_boxignore_by_root.insert(root.id, ov);

                        {
                            let guard = watcher.lock().unwrap_or_else(|e| e.into_inner());
                            guard.suppress_root(root_id, Duration::from_millis(800));
                        }
                        write_file_atomic_preserve_dir(&bi_path, content.as_bytes(), 0o644)
                            .map_err(|e| ("io_error", e.to_string()))?;
                        boxignore_upload_root = Some((root.id, root.name.clone()));
                        format!("Saved .boxignore in '{}'", root.name)
                    }
                };

                let new_global = store
                    .load_global_ignore_config()
                    .map_err(|e| ("db_error", e.to_string()))?;
                let mut total_untracked_files = 0usize;
                let mut total_untracked_folders = 0usize;
                let mut total_untracked_bytes = 0u64;
                let mut total_unwatched_dirs = 0usize;
                let mut rescans: Vec<(i64, String, Vec<String>, bool)> = Vec::new();
                let mut cloud_syncs: Vec<(i64, String)> = Vec::new();

                for r in &all_roots {
                    if r.sync_mode == SyncMode::OnlineOnly
                        || target_root_id.is_some_and(|tid| tid != r.id)
                    {
                        continue;
                    }
                    let root_dir = effective_sync_root_path(r);
                    let marker_ok = read_root_marker_for_root(
                        r,
                        root_dir,
                        store.state_root_dir().as_deref(),
                    )
                    .is_ok_and(|m| m.uuid == r.root_marker_uuid);
                    if !marker_ok {
                        // Skip unmounted external drives so `sub/.boxignore` `!negation` overrides
                        // on the unmounted filesystem are never mis-evaluated.
                        continue;
                    }
                    let rep = store
                        .untrack_ignored_items_for_root(r.id, root_dir, &[])
                        .map_err(|e| ("db_error", e.to_string()))?;
                    total_untracked_files += rep.untracked_files;
                    total_untracked_folders += rep.untracked_folders;
                    total_untracked_bytes =
                        total_untracked_bytes.saturating_add(rep.untracked_bytes);

                    if !r.enabled {
                        continue;
                    }

                    let exclusions = store
                        .list_exclusion_rules(r.id)
                        .map_err(|e| ("db_error", e.to_string()))?;

                    if r.sync_mode.uses_inotify() {
                        let mut guard = watcher.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some((bi_rid, _)) = &boxignore_upload_root {
                            if *bi_rid == r.id {
                                let bi_out = guard.apply_boxignore_changes(
                                    r.id,
                                    &all_roots,
                                    &new_global,
                                    &exclusions,
                                    &[String::new()],
                                );
                                guard.commit_boxignore_cache_updates(
                                    r.id,
                                    &bi_out.pending_cache_updates,
                                );
                                total_unwatched_dirs += bi_out.unwatched_dirs;
                            } else {
                                total_unwatched_dirs += guard
                                    .update_root_exclusions_and_unwatch_with_global(
                                        r.id,
                                        &all_roots,
                                        &new_global,
                                        &exclusions,
                                    );
                            }
                        } else {
                            total_unwatched_dirs += guard
                                .update_root_exclusions_and_unwatch_with_global(
                                    r.id,
                                    &all_roots,
                                    &new_global,
                                    &exclusions,
                                );
                        }
                    }

                    if is_relaxing {
                        let new_filter = IgnoreFilter::load_from_root_with_global(
                            root_dir,
                            &new_global,
                            &exclusions,
                        );
                        let mut affected_prefixes: Vec<String> = Vec::new();
                        let mut shallow_root = false;
                        if let Some(ref cpfx) = concrete_prefix {
                            affected_prefixes.push(cpfx.clone());
                        }
                        if let Some(old_filter) = old_filters.get(&r.id) {
                            let nested_online: Vec<String> =
                                nested_online_only_children(&all_roots, r)
                                    .into_iter()
                                    .filter_map(|c| {
                                        relative_subpath_str(
                                            root_dir,
                                            effective_sync_root_path(&c),
                                        )
                                    })
                                    .collect();
                            let empty_ov = HashMap::new();
                            let bi_ov = old_boxignore_by_root.get(&r.id).unwrap_or(&empty_ov);
                            if let Ok((pfxs, sr)) =
                                find_newly_unignored_local_prefixes_with_old_boxignores(
                                    root_dir,
                                    "",
                                    old_filter,
                                    &new_filter,
                                    bi_ov,
                                    &nested_online,
                                )
                            {
                                affected_prefixes.extend(pfxs);
                                shallow_root |= sr;
                            }
                        }
                        affected_prefixes.sort();
                        affected_prefixes.dedup();

                        if r.sync_mode == SyncMode::BackupUploadOnly {
                            if shallow_root {
                                clear_backup_scan_checkpoint(&store, r.id);
                            } else {
                                invalidate_backup_checkpoint_for_prefixes(
                                    &store,
                                    r.id,
                                    &affected_prefixes,
                                );
                            }
                        }

                        if r.sync_mode.uses_inotify() {
                            let mut guard = watcher.lock().unwrap_or_else(|e| e.into_inner());
                            if affected_prefixes.is_empty() {
                                let _ = guard.update_root_exclusions_and_watch_subtree_with_global(
                                    r.id,
                                    &all_roots,
                                    &new_global,
                                    &exclusions,
                                    "",
                                );
                            } else {
                                for pfx in &affected_prefixes {
                                    let _ = guard
                                        .update_root_exclusions_and_watch_subtree_with_global(
                                            r.id,
                                            &all_roots,
                                            &new_global,
                                            &exclusions,
                                            pfx,
                                        );
                                }
                            }
                        }

                        if !affected_prefixes.is_empty() || shallow_root {
                            rescans.push((r.id, r.name.clone(), affected_prefixes, shallow_root));
                        } else {
                            // Only queue a cloud sync when `old_filter` could actually have ignored
                            // matching remote items (skipping preventive `!keep.ext` additions made
                            // before any broader ignore rule exists).
                            let could_unignore_remote = match (
                                added_negation_pattern.as_deref(),
                                old_filters.get(&r.id),
                            ) {
                                (Some(neg_pat), Some(old_f)) => {
                                    let rest = neg_pat.trim_start_matches('!');
                                    let is_dir = rest.ends_with('/');
                                    let body = rest.trim_matches('/');
                                    if body.is_empty() || body.contains(['*', '?', '[']) {
                                        true
                                    } else {
                                        old_f.should_ignore_local(body, is_dir)
                                            || old_f.should_ignore_local(
                                                &format!("__probe_dir__/{body}"),
                                                is_dir,
                                            )
                                    }
                                }
                                _ => true,
                            };
                            if could_unignore_remote {
                                cloud_syncs.push((r.id, r.name.clone()));
                            }
                        }
                    }
                }

                let snap =
                    build_ignore_rules_snapshot(&store).map_err(|e| ("db_error", e.to_string()))?;
                Ok(IgnoreMutationWork {
                    snapshot: snap,
                    target_root_id,
                    untracked_files: total_untracked_files,
                    untracked_folders: total_untracked_folders,
                    untracked_bytes: total_untracked_bytes,
                    unwatched_dirs: total_unwatched_dirs,
                    rescans_to_enqueue: rescans,
                    cloud_syncs_to_enqueue: cloud_syncs,
                    boxignore_upload_root,
                    action_summary,
                })
            },
        )
        .await
        .map_err(|e| ("internal_error", e.to_string()))??;

        self.mount_manager
            .invalidate_for_ignore_change(target_root_id)
            .await;

        let cb_cleared_reason = self.reconcile_circuit_breaker_state().await;

        let mut queued_rescans = 0usize;
        if self.ensure_sync_allowed().await.is_ok() {
            if let Some((bi_rid, bi_rname)) = boxignore_upload_root {
                if self
                    .ops
                    .enqueue_local_watch_sync_with_boxignore(
                        bi_rid,
                        Vec::new(),
                        Vec::new(),
                        vec![String::new()],
                        false,
                        false,
                        Some(&bi_rname),
                    )
                    .is_ok()
                {
                    queued_rescans += 1;
                }
            }
            for (rid, rname, prefixes, shallow_root) in rescans_to_enqueue {
                if self
                    .ops
                    .enqueue_local_watch_sync_with_shallow(
                        rid,
                        prefixes,
                        Vec::new(),
                        shallow_root,
                        false,
                        Some(&rname),
                    )
                    .is_ok()
                {
                    queued_rescans += 1;
                }
            }
            for (rid, rname) in cloud_syncs_to_enqueue {
                if self.ops.enqueue_background_sync_now(rid, &rname).is_ok() {
                    queued_rescans += 1;
                }
            }
        }

        let mut message = action_summary;
        if untracked_files + untracked_folders > 0 {
            message.push_str(&format!(
                " — untracked {} file(s) and {} folder(s) locally (no files deleted)",
                untracked_files, untracked_folders
            ));
        }
        if let Some(reason) = cb_cleared_reason {
            message.push_str(&format!(" (cleared outdated safety pause: {reason})"));
        }

        let _ = self.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Info,
            category: "ignore_rules_updated".to_string(),
            sync_root_id: None,
            box_id: None,
            rel_path: None,
            message: message.clone(),
            details_json: None,
        });

        let status = self.build_status().await;
        Ok(IgnoreRulesUpdateResultDto {
            snapshot,
            untracked_files,
            untracked_folders,
            untracked_bytes,
            unwatched_dirs,
            queued_rescans,
            message,
            status: Some(status),
        })
    }
}

enum DiskSlotResult {
    Final(PathBadgeEntry),
    ContinueAfterNested {
        raw_path: String,
        root: Box<SyncRoot>,
        has_local_error: bool,
        first_rej_message: Option<String>,
        has_untracked_direct_child: bool,
        has_local_offline_files: bool,
        nested_online_ids: Vec<i64>,
    },
}

fn rel_matches_or_under_badge_prefix(candidate: &str, prefix: &str) -> bool {
    let p = prefix.trim_matches('/');
    if p.is_empty() {
        return true;
    }
    let c = candidate.trim_matches('/');
    c == p || c.strip_prefix(p).is_some_and(|rest| rest.starts_with('/'))
}

fn build_root_summary_from_store(
    store: &StateStore,
    r: &SyncRoot,
    watched_ids: &[i64],
    all_roots: &[SyncRoot],
) -> RootStatusSummary {
    let other_root_box_ids: std::collections::HashSet<&str> = all_roots
        .iter()
        .filter(|other| other.id != r.id)
        .map(|other| other.box_folder_id.as_str())
        .collect();
    let parent_eff = effective_sync_root_path(r);
    let nested_online_rels: std::collections::HashSet<String> =
        nested_online_only_children(all_roots, r)
            .into_iter()
            .filter_map(|child| {
                effective_sync_root_path(&child)
                    .strip_prefix(parent_eff)
                    .ok()
                    .and_then(|rel| rel.to_str())
                    .map(normalize_rel_path)
                    .filter(|s| !s.is_empty())
            })
            .collect();

    let mut excluded_rel_paths = Vec::new();
    let mut excluded_box_ids = Vec::new();
    if let Ok(rules) = store.list_exclusion_rules(r.id) {
        for rule in rules {
            match rule.rule_type {
                ExclusionRuleType::RelPath => {
                    let norm = normalize_rel_path(&rule.pattern);
                    if !norm.is_empty() && !nested_online_rels.contains(&norm) {
                        excluded_rel_paths.push(norm);
                    }
                }
                ExclusionRuleType::BoxItemId => {
                    let id = rule.pattern.trim();
                    if !id.is_empty() && !other_root_box_ids.contains(id) {
                        excluded_box_ids.push(id.to_string());
                    }
                }
                ExclusionRuleType::Glob => {}
            }
        }
    }
    excluded_rel_paths.sort();
    excluded_rel_paths.dedup();
    excluded_box_ids.sort();
    excluded_box_ids.dedup();

    RootStatusSummary {
        id: r.id,
        box_folder_id: r.box_folder_id.clone(),
        name: r.name.clone(),
        sync_mode: r.sync_mode,
        effective_path: parent_eff.display().to_string(),
        enabled: r.enabled,
        watched_by_inotify: watched_ids.contains(&r.id),
        tracked_items: store.count_tracked_items_for_root(r.id).unwrap_or(0),
        last_full_scan_at: r.last_full_scan_at.clone(),
        excluded_rel_paths,
        excluded_box_ids,
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_disk_badge_slot_sync(
    raw_owned: String,
    root_owned: &SyncRoot,
    norm_rel: &str,
    ignore_owned: &IgnoreFilter,
    nested_online_children: &[(i64, String)],
    is_watched_by_inotify: bool,
    watcher_summary: Option<&crate::watcher::PendingWatchSummary>,
    snap: &openboxsync_core::db::DiskRootBadgeBatchSnapshot,
    cancel_flag: &std::sync::atomic::AtomicBool,
) -> DiskSlotResult {
    let watcher_dirty = watcher_summary.is_some_and(|w| w.overlaps_rel_path(norm_rel));
    let root_dir = effective_sync_root_path(root_owned);
    let full_path = if norm_rel.is_empty() {
        root_dir.to_path_buf()
    } else {
        root_dir.join(norm_rel)
    };

    let tracked_exact = if norm_rel.is_empty() {
        None
    } else {
        snap.exact_tracked.get(norm_rel)
    };

    // Fast path for actively `inotify`-watched `ActiveTwoWay` roots: if `tracked_exact` is present
    // in SQLite and `ActiveFolderWatcher` has zero pending debounced changes under `norm_rel`,
    // skip synchronous FUSE/NTFS/VeraCrypt `symlink_metadata` syscalls completely.
    let (disk_meta, is_dir) = if norm_rel.is_empty() {
        (None, true)
    } else if is_watched_by_inotify && !watcher_dirty {
        if let Some(t) = tracked_exact {
            (None, t.item_type == ItemType::Folder)
        } else {
            let m = std::fs::symlink_metadata(&full_path).ok();
            let d = m.as_ref().is_some_and(|meta| meta.is_dir());
            (m, d)
        }
    } else {
        let m = std::fs::symlink_metadata(&full_path).ok();
        let d = m
            .as_ref()
            .map(|meta| meta.is_dir())
            .unwrap_or_else(|| tracked_exact.is_some_and(|t| t.item_type == ItemType::Folder));
        (m, d)
    };

    if !norm_rel.is_empty() && ignore_owned.should_ignore_local(norm_rel, is_dir) {
        return DiskSlotResult::Final(PathBadgeEntry {
            path: raw_owned,
            status: PathBadgeStatus::Ignored,
            pinned: false,
            sync_mode: Some(root_owned.sync_mode),
            sync_root_id: Some(root_owned.id),
            is_dir,
            detail: None,
        });
    }

    if !is_dir {
        if tracked_exact.is_none() && disk_meta.is_none() {
            return DiskSlotResult::Final(PathBadgeEntry {
                path: raw_owned,
                status: PathBadgeStatus::Untracked,
                pinned: false,
                sync_mode: Some(root_owned.sync_mode),
                sync_root_id: Some(root_owned.id),
                is_dir: false,
                detail: None,
            });
        }
        if snap
            .active_transfer_rels
            .iter()
            .any(|r| rel_matches_or_under_badge_prefix(r, norm_rel))
        {
            return DiskSlotResult::Final(PathBadgeEntry {
                path: raw_owned,
                status: PathBadgeStatus::Syncing,
                pinned: true,
                sync_mode: Some(root_owned.sync_mode),
                sync_root_id: Some(root_owned.id),
                is_dir: false,
                detail: None,
            });
        }
        if let Some((_, rej_msg)) = snap.rejected_uploads.iter().find(|(r, _)| r == norm_rel) {
            return DiskSlotResult::Final(PathBadgeEntry {
                path: raw_owned,
                status: PathBadgeStatus::Error,
                pinned: true,
                sync_mode: Some(root_owned.sync_mode),
                sync_root_id: Some(root_owned.id),
                is_dir: false,
                detail: Some(rej_msg.clone()),
            });
        }
        if let Some(tracked) = tracked_exact {
            let status = match tracked.sync_state {
                SyncState::PendingUpload | SyncState::PendingDownload => PathBadgeStatus::Syncing,
                SyncState::ConflictPendingUser | SyncState::Error => PathBadgeStatus::Error,
                SyncState::Synced => {
                    if is_watched_by_inotify && !watcher_dirty {
                        PathBadgeStatus::Offline
                    } else {
                        match disk_meta {
                            None => PathBadgeStatus::Syncing,
                            Some(ref m) => {
                                let size_diff = m.len() as i64 != tracked.size;
                                let mtime_diff =
                                    match (metadata_mtime_ns(m), tracked.local_mtime_ns) {
                                        (Some(cur), Some(saved)) => cur != saved,
                                        _ => watcher_dirty,
                                    };
                                if size_diff || mtime_diff {
                                    PathBadgeStatus::Syncing
                                } else {
                                    PathBadgeStatus::Offline
                                }
                            }
                        }
                    }
                }
            };
            return DiskSlotResult::Final(PathBadgeEntry {
                path: raw_owned,
                status,
                pinned: true,
                sync_mode: Some(root_owned.sync_mode),
                sync_root_id: Some(root_owned.id),
                is_dir: false,
                detail: None,
            });
        }
        return DiskSlotResult::Final(PathBadgeEntry {
            path: raw_owned,
            status: PathBadgeStatus::Syncing,
            pinned: true,
            sync_mode: Some(root_owned.sync_mode),
            sync_root_id: Some(root_owned.id),
            is_dir: false,
            detail: None,
        });
    }

    // Directory recursive roll-up on `ActiveTwoWay` / `LowFreqClone`:
    if !norm_rel.is_empty() && tracked_exact.is_none() && disk_meta.is_none() {
        return DiskSlotResult::Final(PathBadgeEntry {
            path: raw_owned,
            status: PathBadgeStatus::Untracked,
            pinned: false,
            sync_mode: Some(root_owned.sync_mode),
            sync_root_id: Some(root_owned.id),
            is_dir: true,
            detail: None,
        });
    }

    let dir_watcher_dirty = if tracked_exact.is_some() {
        watcher_summary.is_some_and(|w| w.overlaps_rel_path_for_tracked_dir(norm_rel))
    } else {
        watcher_dirty
    };

    if dir_watcher_dirty
        || snap
            .active_transfer_rels
            .iter()
            .any(|r| rel_matches_or_under_badge_prefix(r, norm_rel))
        || snap.non_synced_items.iter().any(|(r, st)| {
            matches!(st, SyncState::PendingUpload | SyncState::PendingDownload)
                && rel_matches_or_under_badge_prefix(r, norm_rel)
        })
    {
        return DiskSlotResult::Final(PathBadgeEntry {
            path: raw_owned,
            status: PathBadgeStatus::Syncing,
            pinned: true,
            sync_mode: Some(root_owned.sync_mode),
            sync_root_id: Some(root_owned.id),
            is_dir: true,
            detail: None,
        });
    }

    let small_subtree = if is_watched_by_inotify {
        None
    } else {
        snap.small_subtrees
            .get(norm_rel)
            .and_then(|opt| opt.as_ref())
    };

    const MAX_LOW_FREQ_SUBTREE_STAT_PROBES: usize = 64;
    if let Some(tracked_under) = small_subtree {
        for t in tracked_under
            .iter()
            .filter(|t| t.item_type == ItemType::File && t.sync_state == SyncState::Synced)
            .take(MAX_LOW_FREQ_SUBTREE_STAT_PROBES)
        {
            if cancel_flag.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            let tp = root_dir.join(&t.rel_path);
            match std::fs::symlink_metadata(&tp) {
                Ok(m) => {
                    let mtime_changed = match (metadata_mtime_ns(&m), t.local_mtime_ns) {
                        (Some(cur), Some(saved)) => cur != saved,
                        _ => false,
                    };
                    if m.len() as i64 != t.size || mtime_changed {
                        return DiskSlotResult::Final(PathBadgeEntry {
                            path: raw_owned,
                            status: PathBadgeStatus::Syncing,
                            pinned: true,
                            sync_mode: Some(root_owned.sync_mode),
                            sync_root_id: Some(root_owned.id),
                            is_dir: true,
                            detail: None,
                        });
                    }
                }
                Err(_) => {
                    return DiskSlotResult::Final(PathBadgeEntry {
                        path: raw_owned,
                        status: PathBadgeStatus::Syncing,
                        pinned: true,
                        sync_mode: Some(root_owned.sync_mode),
                        sync_root_id: Some(root_owned.id),
                        is_dir: true,
                        detail: None,
                    });
                }
            }
        }
    }

    let nested_online_ids: Vec<i64> = nested_online_children
        .iter()
        .filter(|(_, child_rel)| {
            norm_rel.is_empty()
                || (child_rel != norm_rel && rel_matches_or_under_badge_prefix(child_rel, norm_rel))
        })
        .map(|(child_id, _)| *child_id)
        .collect();

    let has_local_error = snap.non_synced_items.iter().any(|(r, st)| {
        matches!(st, SyncState::ConflictPendingUser | SyncState::Error)
            && rel_matches_or_under_badge_prefix(r, norm_rel)
    });
    let first_rej_message = if has_local_error {
        None
    } else {
        snap.rejected_uploads
            .iter()
            .find(|(r, _)| rel_matches_or_under_badge_prefix(r, norm_rel))
            .map(|(_, msg)| msg.clone())
    };

    let mut has_untracked_direct_child = false;
    if !is_watched_by_inotify && !has_local_error && first_rej_message.is_none() {
        if let Some(tracked_under) = small_subtree {
            if full_path.is_dir() {
                if let Ok(rd) = std::fs::read_dir(&full_path) {
                    for entry in rd.take(128).flatten() {
                        let name = entry.file_name();
                        let Some(name_str) = name.to_str() else {
                            continue;
                        };
                        let child_rel = if norm_rel.is_empty() {
                            name_str.to_string()
                        } else {
                            format!("{norm_rel}/{name_str}")
                        };
                        if ignore_owned.matches_builtin_or_db_exclusion_local(&child_rel) {
                            continue;
                        }
                        let child_is_dir = entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false);
                        if ignore_owned.should_ignore_local(&child_rel, child_is_dir) {
                            continue;
                        }
                        if !tracked_under.iter().any(|t| t.rel_path == child_rel) {
                            has_untracked_direct_child = true;
                            break;
                        }
                    }
                }
            }
        }
    }

    if nested_online_ids.is_empty() {
        if has_local_error {
            return DiskSlotResult::Final(PathBadgeEntry {
                path: raw_owned,
                status: PathBadgeStatus::Error,
                pinned: true,
                sync_mode: Some(root_owned.sync_mode),
                sync_root_id: Some(root_owned.id),
                is_dir: true,
                detail: None,
            });
        }
        if let Some(rej_msg) = first_rej_message {
            return DiskSlotResult::Final(PathBadgeEntry {
                path: raw_owned,
                status: PathBadgeStatus::Error,
                pinned: true,
                sync_mode: Some(root_owned.sync_mode),
                sync_root_id: Some(root_owned.id),
                is_dir: true,
                detail: Some(rej_msg),
            });
        }
        if has_untracked_direct_child {
            return DiskSlotResult::Final(PathBadgeEntry {
                path: raw_owned,
                status: PathBadgeStatus::Syncing,
                pinned: true,
                sync_mode: Some(root_owned.sync_mode),
                sync_root_id: Some(root_owned.id),
                is_dir: true,
                detail: None,
            });
        }
        return DiskSlotResult::Final(PathBadgeEntry {
            path: raw_owned,
            status: PathBadgeStatus::Offline,
            pinned: true,
            sync_mode: Some(root_owned.sync_mode),
            sync_root_id: Some(root_owned.id),
            is_dir: true,
            detail: None,
        });
    }

    let has_local_offline_files = match small_subtree {
        Some(tracked_under) => tracked_under.iter().any(|t| t.item_type == ItemType::File),
        None => snap.has_file_under.get(norm_rel).copied().unwrap_or(false),
    };

    DiskSlotResult::ContinueAfterNested {
        raw_path: raw_owned,
        root: Box::new(root_owned.clone()),
        has_local_error,
        first_rej_message,
        has_untracked_direct_child,
        has_local_offline_files,
        nested_online_ids,
    }
}

fn load_exclusions_by_root(
    store: &StateStore,
    roots: &[SyncRoot],
) -> HashMap<i64, Vec<ExclusionRule>> {
    let mut map = HashMap::with_capacity(roots.len());
    for root in roots {
        if root.enabled && root.sync_mode.uses_inotify() {
            if let Ok(rules) = store.list_exclusion_rules(root.id) {
                map.insert(root.id, rules);
            }
        }
    }
    map
}

fn validate_folder_basename(raw: &str) -> Result<String, (&'static str, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || is_builtin_local_ignored_name(trimmed)
    {
        return Err(("invalid_name", format!("Invalid folder name '{raw}'")));
    }
    Ok(trimmed.to_string())
}

fn resolve_sync_root_by_id_or_path(
    all_roots: &[SyncRoot],
    root_or_path: &str,
) -> Result<SyncRoot, (&'static str, String)> {
    let trimmed = root_or_path.trim();
    if trimmed.is_empty() {
        return Err((
            "invalid_target",
            "Target sync root ID or path cannot be empty".to_string(),
        ));
    }
    if let Ok(root_id) = trimmed.parse::<i64>() {
        if let Some(found) = all_roots.iter().find(|r| r.id == root_id) {
            return Ok(found.clone());
        }
    }
    let target_path = Path::new(trimmed);
    if let Some(found) = all_roots
        .iter()
        .find(|r| paths_equal_canon_or_lex(effective_sync_root_path(r), target_path))
    {
        return Ok(found.clone());
    }
    Err((
        "not_found",
        format!("No configured sync root matches '{trimmed}'"),
    ))
}

fn rel_path_from_box_entry_in_parent(
    store: &StateStore,
    parent_root: &SyncRoot,
    entry: &openboxsync_core::box_api::BoxEntry,
) -> Option<String> {
    let name = entry.name.trim();
    if name.is_empty() {
        return None;
    }

    if let Some(ref pc) = entry.path_collection {
        if let Some(idx) = pc
            .entries
            .iter()
            .position(|anc| anc.id == parent_root.box_folder_id)
        {
            let mut segments: Vec<String> = Vec::new();
            let mut complete = true;
            for anc in &pc.entries[idx + 1..] {
                match anc.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(seg) => segments.push(seg.to_string()),
                    None => {
                        complete = false;
                        break;
                    }
                }
            }
            if complete {
                segments.push(name.to_string());
                return Some(segments.join("/"));
            }
        }
    }

    if let Some(ref p) = entry.parent {
        if p.id == parent_root.box_folder_id {
            return Some(name.to_string());
        }
        if !p.id.is_empty() {
            if let Ok(Some(tracked_parent)) = store.get_tracked_item_by_box_id(&p.id) {
                if tracked_parent.sync_root_id == parent_root.id
                    && tracked_parent.item_type == ItemType::Folder
                {
                    let p_rel = normalize_rel_path(&tracked_parent.rel_path);
                    if p_rel.is_empty() {
                        return Some(name.to_string());
                    }
                    return Some(format!("{p_rel}/{name}"));
                }
            }
        }
    }

    None
}

enum SubtreeRootOutcome {
    Updated(RootStatusSummary),
    DirtyBlocked {
        rel_path_prefix: String,
        dirty_paths: Vec<String>,
    },
}

fn paths_equal_canon_or_lex(a: &Path, b: &Path) -> bool {
    use openboxsync_core::startup::{normalize_lexical_path, resolve_existing_prefix};
    if a == b || normalize_lexical_path(a) == normalize_lexical_path(b) {
        return true;
    }
    resolve_existing_prefix(a) == resolve_existing_prefix(b)
}

struct PreparedBadgeRoot {
    root: SyncRoot,
    lex_eff: PathBuf,
    eff_depth: usize,
}

fn stripped_components_to_rel_path(stripped: &Path) -> String {
    stripped
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(os) => os.to_str(),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn build_prepared_badge_roots(roots: &[SyncRoot]) -> Vec<PreparedBadgeRoot> {
    use openboxsync_core::startup::normalize_lexical_path;
    roots
        .iter()
        .filter(|r| r.enabled)
        .map(|root| {
            let lex_eff = normalize_lexical_path(effective_sync_root_path(root));
            let eff_depth = lex_eff.components().count();
            PreparedBadgeRoot {
                root: root.clone(),
                lex_eff,
                eff_depth,
            }
        })
        .collect()
}

fn pick_closer_sync_root(
    best: &mut Option<((usize, bool, usize), SyncRoot, String)>,
    root: &SyncRoot,
    rel: String,
    eff_depth: usize,
) {
    let rel_components = if rel.is_empty() {
        0
    } else {
        rel.split('/').count()
    };
    let is_online_only = root.sync_mode == SyncMode::OnlineOnly;
    let better = match best.as_ref() {
        None => true,
        Some(((best_rel_comp, best_online, best_depth), _, _)) => {
            rel_components < *best_rel_comp
                || (rel_components == *best_rel_comp
                    && (is_online_only && !*best_online
                        || (is_online_only == *best_online && eff_depth > *best_depth)))
        }
    };
    if better {
        *best = Some((
            (rel_components, is_online_only, eff_depth),
            root.clone(),
            rel,
        ));
    }
}

fn match_path_to_prepared_roots_lexical(
    target: &Path,
    prepared: &[PreparedBadgeRoot],
) -> Option<(SyncRoot, String)> {
    let lex_target = openboxsync_core::startup::normalize_lexical_path(target);
    let mut best: Option<((usize, bool, usize), SyncRoot, String)> = None;
    for pr in prepared {
        if let Ok(stripped) = lex_target.strip_prefix(&pr.lex_eff) {
            let rel = stripped_components_to_rel_path(stripped);
            pick_closer_sync_root(&mut best, &pr.root, rel, pr.eff_depth);
        }
    }
    best.map(|(_, r, rel)| (r, rel))
}

fn match_resolved_path_to_roots(
    res_target: &Path,
    resolved_roots: &[(SyncRoot, PathBuf, usize)],
) -> Option<(SyncRoot, String)> {
    let mut best: Option<((usize, bool, usize), SyncRoot, String)> = None;
    for (root, res_eff, eff_depth) in resolved_roots {
        if let Ok(stripped) = res_target.strip_prefix(res_eff) {
            let rel = stripped_components_to_rel_path(stripped);
            pick_closer_sync_root(&mut best, root, rel, *eff_depth);
        }
    }
    best.map(|(_, r, rel)| (r, rel))
}

fn resolve_target_with_parent_cache(
    target: &Path,
    fuse_mounts: &[PathBuf],
    parent_cache: &mut HashMap<PathBuf, PathBuf>,
) -> (PathBuf, bool) {
    use openboxsync_core::startup::{
        normalize_lexical_path, resolve_existing_prefix_with_fuse_mounts,
    };
    let lex = normalize_lexical_path(target);
    if fuse_mounts
        .iter()
        .any(|mp| lex == *mp || lex.starts_with(mp))
    {
        return (lex, false);
    }
    let meta = std::fs::symlink_metadata(&lex);
    let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
    // Both non-symlink existing paths and non-existent leaf paths (`NotFound`) cannot be symlinks
    // themselves, so resolving and caching their parent directory avoids repeated `canonicalize`
    // syscalls across hundreds of sibling untracked/missing paths in a badge batch.
    let can_use_parent_cache = match &meta {
        Ok(m) => !m.file_type().is_symlink(),
        Err(err) => err.kind() == std::io::ErrorKind::NotFound,
    };
    if can_use_parent_cache {
        if let (Some(parent), Some(name)) = (lex.parent(), lex.file_name()) {
            let resolved_parent = parent_cache
                .entry(parent.to_path_buf())
                .or_insert_with(|| resolve_existing_prefix_with_fuse_mounts(parent, fuse_mounts));
            return (resolved_parent.join(name), is_dir);
        }
    }
    (
        resolve_existing_prefix_with_fuse_mounts(&lex, fuse_mounts),
        is_dir,
    )
}

fn match_path_to_sync_root(target: &Path, roots: &[SyncRoot]) -> Option<(SyncRoot, String)> {
    use openboxsync_core::startup::{
        active_openboxsync_fuse_mounts, resolve_existing_prefix_with_fuse_mounts,
    };

    let prepared = build_prepared_badge_roots(roots);
    if let Some(found) = match_path_to_prepared_roots_lexical(target, &prepared) {
        return Some(found);
    }

    let fuse_mounts = active_openboxsync_fuse_mounts();
    let res_target = resolve_existing_prefix_with_fuse_mounts(target, &fuse_mounts);
    let resolved_roots: Vec<(SyncRoot, PathBuf, usize)> = prepared
        .into_iter()
        .map(|pr| {
            let eff = effective_sync_root_path(&pr.root);
            let res = resolve_existing_prefix_with_fuse_mounts(eff, &fuse_mounts);
            (pr.root, res, pr.eff_depth)
        })
        .collect();
    match_resolved_path_to_roots(&res_target, &resolved_roots)
}

async fn resolve_remote_entry_by_rel_path(
    client: &BoxApiClient,
    root_box_folder_id: &str,
    rel_path: &str,
) -> Result<(openboxsync_core::box_api::BoxEntry, String), String> {
    let parts: Vec<&str> = rel_path
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return Err("empty relative path".to_string());
    }

    let mut cur_folder_id = root_box_folder_id.to_string();
    for (idx, part) in parts.iter().enumerate() {
        let items = client
            .list_all_folder_items(&cur_folder_id)
            .await
            .map_err(|e| e.to_string())?;
        let found = items
            .into_iter()
            .find(|e| e.name == *part)
            .ok_or_else(|| format!("Box item '{rel_path}' not found"))?;
        if idx + 1 == parts.len() {
            return Ok((found, cur_folder_id));
        }
        if found.item_type != "folder" {
            return Err(format!("'{}' is not a folder", found.name));
        }
        cur_folder_id = found.id;
    }
    Err(format!("Box item '{rel_path}' not found"))
}

async fn eval_remote_folder_rollup_headless(
    client: &BoxApiClient,
    folder_box_id: &str,
    folder_rel: &str,
    ignore: &IgnoreFilter,
    pinned_rows: &[openboxsync_core::db::PinnedItem],
    resident_map: &std::collections::HashMap<String, u64>,
) -> PathBadgeStatus {
    let Ok(items) = client.list_all_folder_items(folder_box_id).await else {
        return PathBadgeStatus::PartialOffline;
    };
    let mut statuses = Vec::with_capacity(items.len());
    for item in items {
        let child_rel = if folder_rel.is_empty() {
            item.name.clone()
        } else {
            format!("{folder_rel}/{}", item.name)
        };
        if ignore.should_ignore_remote(&item.id, &item.item_type, &child_rel, &item.name) {
            continue;
        }
        if item.item_type == "file" {
            let pin = pinned_rows.iter().find(|p| p.box_id == item.id);
            let inherited = pinned_rows.iter().any(|p| {
                p.item_type == ItemType::Folder
                    && child_rel
                        .strip_prefix(&p.rel_path)
                        .is_some_and(|r| p.rel_path.is_empty() || r.starts_with('/'))
            });
            let is_pinned = pin.is_some() || inherited;
            let pin_hydrated = pin.is_some_and(|p| p.hydrated);
            let sz = item.size.unwrap_or(0);
            let res = resident_map.get(&item.id).copied().unwrap_or(0);
            let st = if (is_pinned && (pin_hydrated || sz == 0)) || (sz > 0 && res >= sz) {
                PathBadgeStatus::Offline
            } else if res > 0 && res < sz {
                PathBadgeStatus::PartialOffline
            } else {
                PathBadgeStatus::OnlineOnly
            };
            statuses.push(st);
        } else if item.item_type == "folder" {
            let child_folder_pinned = pinned_rows.iter().any(|p| {
                p.item_type == ItemType::Folder && (p.box_id == item.id || p.rel_path == child_rel)
            });
            if child_folder_pinned {
                statuses.push(PathBadgeStatus::Offline);
            } else {
                let pfx_slash = format!("{child_rel}/");
                let has_descendant_pin = pinned_rows
                    .iter()
                    .any(|p| p.rel_path.starts_with(&pfx_slash));
                if has_descendant_pin {
                    statuses.push(
                        Box::pin(eval_remote_folder_rollup_headless(
                            client,
                            &item.id,
                            &child_rel,
                            ignore,
                            pinned_rows,
                            resident_map,
                        ))
                        .await,
                    );
                } else {
                    statuses.push(PathBadgeStatus::OnlineOnly);
                }
            }
        }
    }
    PathBadgeStatus::combine_children(statuses, false)
}

fn compute_active_phase(auth_health: &AuthHealth, initialized: bool, paused: bool) -> DaemonPhase {
    if !initialized {
        DaemonPhase::NeedsFirstRunSetup
    } else if paused {
        DaemonPhase::Paused
    } else if matches!(auth_health, AuthHealth::NeedsReauth(_)) {
        DaemonPhase::AuthRequired
    } else {
        DaemonPhase::Idle
    }
}

enum DeselectIpcOutcome {
    Done(String),
    DirtyBlocked {
        rel_path_prefix: String,
        dirty_paths: Vec<String>,
    },
}

/// Returns `true` when `root` consumes Box remote events (strictly `ActiveTwoWay`, `LowFreqClone`,
/// and `OnlineOnly`). `BackupUploadOnly` roots are strictly one-way (`local -> Box`) and never
/// poll or reconcile remote Box event notifications.
fn root_needs_remote_events(root: &SyncRoot) -> bool {
    root.enabled && root.sync_mode != SyncMode::BackupUploadOnly
}

pub fn resolve_auth_provider(paths: &AppPaths) -> Option<Arc<dyn AuthProvider>> {
    let mode_path = paths.auth_mode_path();
    if let Ok(Some(parsed)) = AuthModeConfig::load(&mode_path) {
        if parsed.mode.eq_ignore_ascii_case("cli") {
            let mut cfg = BoxCliConfig::new(paths.root());
            if let Some(bin) = parsed.cli_bin {
                cfg.bin_path = bin;
            }
            return Some(Arc::new(BoxCliBridgeProvider::new(cfg)));
        }
        if parsed.mode.eq_ignore_ascii_case("ccg") {
            match CcgConfig::load(&paths.ccg_config_path())
                .and_then(|cfg| CcgAuthProvider::new(cfg, paths.ccg_tokens_path()))
            {
                Ok(provider) => return Some(Arc::new(provider)),
                Err(err) => {
                    tracing::warn!(error = %err, "failed to load saved CCG auth provider config");
                    return None;
                }
            }
        }
        if parsed.mode.eq_ignore_ascii_case("jwt") {
            match JwtServerConfig::load(&paths.jwt_config_path())
                .and_then(|cfg| JwtAuthProvider::new(cfg, paths.jwt_tokens_path()))
            {
                Ok(provider) => return Some(Arc::new(provider)),
                Err(err) => {
                    tracing::warn!(error = %err, "failed to load saved JWT server auth provider config");
                    return None;
                }
            }
        }
    }

    if paths.ccg_config_path().exists() && !paths.oauth_tokens_path().exists() {
        if let Ok(provider) = CcgConfig::load(&paths.ccg_config_path())
            .and_then(|cfg| CcgAuthProvider::new(cfg, paths.ccg_tokens_path()))
        {
            return Some(Arc::new(provider));
        }
    }
    if paths.jwt_config_path().exists() && !paths.oauth_tokens_path().exists() {
        if let Ok(provider) = JwtServerConfig::load(&paths.jwt_config_path())
            .and_then(|cfg| JwtAuthProvider::new(cfg, paths.jwt_tokens_path()))
        {
            return Some(Arc::new(provider));
        }
    }

    let client_path = paths.oauth_client_path();
    let has_compile_defaults = resolve_compile_time_default_credentials().is_some();
    if !client_path.exists() && !(has_compile_defaults && paths.oauth_tokens_path().exists()) {
        return None;
    }
    match OAuth2ClientConfig::load_or_compile_time_default(&client_path)
        .and_then(|cfg| NativeOAuth2Provider::new(cfg, paths.oauth_tokens_path()))
    {
        Ok(provider) => Some(Arc::new(provider)),
        Err(err) => {
            tracing::warn!(error = %err, "failed to load saved OAuth2 provider config");
            None
        }
    }
}

fn pick_non_colliding_copy_rel_path(root_dir: &Path, desired_rel_path: &str) -> String {
    let norm = normalize_rel_path(desired_rel_path);
    if std::fs::symlink_metadata(root_dir.join(&norm)).is_err() {
        return norm;
    }
    let (parent_opt, base_name) = match norm.rsplit_once('/') {
        Some((p, n)) => (Some(p), n),
        None => (None, norm.as_str()),
    };
    let (stem, ext_opt) = match base_name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() => (s, Some(e)),
        _ => (base_name, None),
    };
    for idx in 1usize..=10_000 {
        let suffix = if idx == 1 {
            " (copy)".to_string()
        } else {
            format!(" (copy {idx})")
        };
        let cand_name = match ext_opt {
            Some(ext) => format!("{stem}{suffix}.{ext}"),
            None => format!("{stem}{suffix}"),
        };
        let cand_rel = match parent_opt {
            Some(p) => format!("{p}/{cand_name}"),
            None => cand_name,
        };
        if std::fs::symlink_metadata(root_dir.join(&cand_rel)).is_err() {
            return cand_rel;
        }
    }
    norm
}

/// Entry cap for fast bounded directory-scale probing used to prioritize small critical initial
/// backup roots (such as `/etc`) ahead of multi-terabyte volumes in milliseconds.
const QUICK_ROOT_PROBE_ENTRY_CAP: usize = 10_000;
const QUICK_ROOT_PROBE_TIME_CAP: Duration = Duration::from_millis(150);

/// Walks at most `entry_cap` entries or `time_cap` inside `root_dir` (non-recursively skipping
/// symlinks and unreadable entries) and returns `(hit_cap, counted_entries)`.
fn quick_estimate_root_entries(
    root_dir: &Path,
    entry_cap: usize,
    time_cap: Duration,
) -> (bool, usize) {
    let started = std::time::Instant::now();
    let mut stack = vec![root_dir.to_path_buf()];
    let mut count = 0usize;

    while let Some(dir) = stack.pop() {
        if count >= entry_cap || started.elapsed() >= time_cap {
            return (true, count);
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            count += 1;
            if count >= entry_cap || started.elapsed() >= time_cap {
                return (true, count);
            }
            if let Ok(ft) = entry.file_type() {
                if ft.is_dir() && !ft.is_symlink() {
                    stack.push(entry.path());
                }
            }
        }
    }
    (false, count)
}

/// Orders due `LowFreqClone` / `BackupUploadOnly` roots so explicit `High` priority roots and
/// fast small uncompleted initial backups (e.g., `/etc` with `< 10,000` entries) finish within
/// minutes before multi-terabyte volumes, while already-started large backups resume ahead of
/// untouched large volumes.
pub(crate) fn order_due_low_freq_roots_for_enqueue(
    store: &StateStore,
    roots: Vec<SyncRoot>,
) -> Vec<(SyncRoot, i32)> {
    order_due_low_freq_roots_for_enqueue_with_caps(
        store,
        roots,
        QUICK_ROOT_PROBE_ENTRY_CAP,
        QUICK_ROOT_PROBE_TIME_CAP,
    )
}

pub(crate) fn order_due_low_freq_roots_for_enqueue_with_caps(
    store: &StateStore,
    roots: Vec<SyncRoot>,
    entry_cap: usize,
    time_cap: Duration,
) -> Vec<(SyncRoot, i32)> {
    struct RankedRoot {
        root: SyncRoot,
        op_priority: i32,
        is_small_uncompleted: bool,
        estimated_entries: usize,
        tracked_items: i64,
        last_scan_sort: String,
    }

    let mut ranked = Vec::with_capacity(roots.len());
    for root in roots {
        let user_prio = store
            .get_root_scan_priority(root.id)
            .unwrap_or(RootScanPriority::Normal);
        let tracked_items = store.count_tracked_items_for_root(root.id).unwrap_or(0);
        let uncompleted = root.last_full_scan_at.is_none();
        let (hit_cap, estimated_entries) = if uncompleted {
            let eff_path = effective_sync_root_path(&root);
            quick_estimate_root_entries(eff_path, entry_cap, time_cap)
        } else {
            (true, usize::MAX)
        };
        let is_small_uncompleted = uncompleted && !hit_cap;
        let op_priority = match user_prio {
            RootScanPriority::High => OP_PRIORITY_HEAVY_BACKGROUND,
            RootScanPriority::Low => OP_PRIORITY_HEAVY_BACKGROUND_LOW,
            RootScanPriority::Normal => {
                if is_small_uncompleted {
                    OP_PRIORITY_HEAVY_BACKGROUND
                } else {
                    OP_PRIORITY_HEAVY_BACKGROUND_NORMAL
                }
            }
        };
        let last_scan_sort = root.last_full_scan_at.clone().unwrap_or_default();
        ranked.push(RankedRoot {
            root,
            op_priority,
            is_small_uncompleted,
            estimated_entries,
            tracked_items,
            last_scan_sort,
        });
    }

    ranked.sort_by(|a, b| {
        a.op_priority
            .cmp(&b.op_priority)
            .then_with(|| b.is_small_uncompleted.cmp(&a.is_small_uncompleted))
            .then_with(|| a.estimated_entries.cmp(&b.estimated_entries))
            .then_with(|| b.tracked_items.cmp(&a.tracked_items))
            .then_with(|| a.last_scan_sort.cmp(&b.last_scan_sort))
            .then_with(|| a.root.id.cmp(&b.root.id))
    });

    ranked
        .into_iter()
        .map(|r| (r.root, r.op_priority))
        .collect()
}

#[cfg(test)]
mod fast_root_priority_tests {
    use super::*;
    use openboxsync_core::db::{ItemType, NewSyncRoot, SyncState, TrackedItem};
    use tempfile::TempDir;

    #[test]
    fn test_order_due_low_freq_roots_prioritizes_small_initial_and_explicit_priority() {
        let tmp = TempDir::new().unwrap();
        let store = StateStore::open_in_memory().unwrap();

        let big_home = tmp.path().join("home");
        let big_disk = tmp.path().join("data1");
        let small_etc = tmp.path().join("etc");
        let low_archive = tmp.path().join("archive");
        std::fs::create_dir_all(&big_home).unwrap();
        std::fs::create_dir_all(&big_disk).unwrap();
        std::fs::create_dir_all(&small_etc).unwrap();
        std::fs::create_dir_all(&low_archive).unwrap();

        // Populate `home` and `data1` past a 2,000-entry probe cap while `etc` and `archive`
        // stay small (< 20 entries). Also verify that the default 10,000-entry cap classifies a
        // realistic ~3,600-entry `/etc` root as fast and that startup re-ranking updates stale
        // queued priorities cleanly.
        for idx in 0..2_050usize {
            std::fs::write(big_home.join(format!("h_{idx}.txt")), b"x").unwrap();
            std::fs::write(big_disk.join(format!("d_{idx}.txt")), b"y").unwrap();
        }
        for idx in 0..10usize {
            std::fs::write(small_etc.join(format!("cfg_{idx}.conf")), b"z").unwrap();
            std::fs::write(low_archive.join(format!("old_{idx}.dat")), b"a").unwrap();
        }

        let r_home = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "b-home".to_string(),
                name: "home".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: big_home.to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "u-home".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        let r_disk = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "b-disk".to_string(),
                name: "data1".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: big_disk.to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "u-disk".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        let r_etc = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "b-etc".to_string(),
                name: "etc".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: small_etc.to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "u-etc".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        let r_archive = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "b-arch".to_string(),
                name: "archive".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: low_archive.to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "u-arch".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        // Mark `home` as already partially synced (resuming) and `archive` as explicit Low priority.
        let now = format_utc(Utc::now());
        store
            .upsert_tracked_item(&TrackedItem {
                box_id: "f-1".to_string(),
                sync_root_id: r_home.id,
                parent_box_id: Some("b-home".to_string()),
                item_type: ItemType::File,
                rel_path: "h_0.txt".to_string(),
                name: "h_0.txt".to_string(),
                size: 1,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: Some(now.clone()),
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now,
            })
            .unwrap();
        store
            .set_root_scan_priority(r_archive.id, RootScanPriority::Low)
            .unwrap();

        let ordered = order_due_low_freq_roots_for_enqueue_with_caps(
            &store,
            vec![
                r_disk.clone(),
                r_home.clone(),
                r_archive.clone(),
                r_etc.clone(),
            ],
            2_000,
            Duration::from_secs(5),
        );
        let summary: Vec<(String, i32)> = ordered
            .iter()
            .map(|(r, prio)| (r.name.clone(), *prio))
            .collect();
        // Expected order:
        // 1. `etc` (small uncompleted initial root -> priority 3)
        // 2. `home` (large resuming root with tracked_items=1 -> priority 4)
        // 3. `data1` (large untouched root -> priority 4)
        // 4. `archive` (explicit Low priority -> priority 5)
        assert_eq!(
            summary,
            vec![
                ("etc".to_string(), OP_PRIORITY_HEAVY_BACKGROUND),
                ("home".to_string(), OP_PRIORITY_HEAVY_BACKGROUND_NORMAL),
                ("data1".to_string(), OP_PRIORITY_HEAVY_BACKGROUND_NORMAL),
                ("archive".to_string(), OP_PRIORITY_HEAVY_BACKGROUND_LOW),
            ]
        );

        // Realistic Linux `/etc` (~3,600 entries) is below the default 10,000-entry cap, so
        // `order_due_low_freq_roots_for_enqueue` classifies the 2,050-entry root as fast too.
        const { assert!(QUICK_ROOT_PROBE_ENTRY_CAP >= 10_000) };
        let default_ranked = order_due_low_freq_roots_for_enqueue(&store, vec![r_disk.clone()]);
        assert_eq!(default_ranked[0].1, OP_PRIORITY_HEAVY_BACKGROUND);

        // Simulate stale pre-upgrade queued ops where `home` was queued first at priority 3 and
        // `etc` was queued after it at priority 3; re-ranking must demote `home` to priority 4 so
        // `claim_next_pending_operation` picks `etc` first.
        let store_arc = Arc::new(store);
        let ops = OperationCoordinator::new(Arc::clone(&store_arc));
        ops.enqueue_low_freq_scan_with_priority(r_home.id, "home", OP_PRIORITY_HEAVY_BACKGROUND)
            .unwrap();
        ops.enqueue_low_freq_scan_with_priority(r_etc.id, "etc", OP_PRIORITY_HEAVY_BACKGROUND)
            .unwrap();
        for (root, op_priority) in ordered {
            let dedup_key = format!("low_freq_scan:root={}", root.id);
            let _ = store_arc.update_queued_pending_operation_priority(&dedup_key, op_priority);
        }
        let claimed = store_arc
            .claim_next_pending_operation(OP_PRIORITY_BACKGROUND_MAX, Utc::now())
            .unwrap()
            .expect("expected queued op");
        assert_eq!(claimed.sync_root_id, Some(r_etc.id));
    }
}
