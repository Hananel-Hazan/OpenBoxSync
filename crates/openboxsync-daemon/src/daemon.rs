use crate::fuse_mount::{FuseMountError, OnlineOnlyMountConfig, OnlineOnlyMountManager};
use crate::ipc_server::{bind_ipc_listener, spawn_ipc_server, IpcServerError};
use crate::notifications::{DesktopNotifier, NoopNotifier, NotificationUrgency, Notifier};
use crate::tray::{spawn_tray, OpenBoxSyncTray, TrayCommand, TraySnapshot};
use crate::watcher::{ActiveFolderWatcher, WatchTrigger, DEFAULT_SETTLE_DEBOUNCE};
use chrono::Utc;
use openboxsync_core::auth::box_cli::{BoxCliBridgeProvider, BoxCliConfig};
use openboxsync_core::auth::oauth2::{
    resolve_compile_time_default_credentials, NativeOAuth2Provider, OAuth2ClientConfig,
};
use openboxsync_core::auth::probe::probe_box_api;
use openboxsync_core::auth::{resolve_configured_api_urls, AuthModeConfig, AuthProvider};
use openboxsync_core::badges::{
    install_file_manager_badges, query_file_manager_badges_status, uninstall_file_manager_badges,
    BadgesInstallOptions,
};
use openboxsync_core::box_api::{
    BoxApiClient, BoxApiConfig, DEFAULT_BOX_API_BASE_URL, DEFAULT_BOX_UPLOAD_BASE_URL,
};
use openboxsync_core::db::{
    format_utc, ActivityLevel, DirtyStagingState, ExclusionRuleType, ItemType, StateStore,
    SyncMode, SyncRoot, SyncState,
};
use openboxsync_core::hydration::{
    validate_cache_path_not_in_sync_roots, HydrationCacheManager, HydrationConfig, HydrationError,
    RemoteFileSpec,
};
use openboxsync_core::ignore::{IgnoreFilter, BOXIGNORE_FILENAME};
use openboxsync_core::ipc::{
    BadgesStatusDto, BoxFolderItemDto, BoxFolderListing, ConflictSummary, DaemonPhase,
    DaemonStatus, HydrationStatusDto, IpcPayload, IpcRequest, IpcResponse, PathBadgeEntry,
    PathBadgeStatus, QueueMetricsDto, RecoveryAction, RootStatusSummary, SystemCheckInfo,
    MAX_BADGE_QUERY_PATHS,
};
use openboxsync_core::paths::AppPaths;
use openboxsync_core::queue::{QueueConfig, TwoLaneExecutor};
use openboxsync_core::reconciler::{
    is_low_freq_scan_due, DeselectDirtyPolicy, ReconcileError, ReconcilePolicy, SyncEngine,
    SyncRunReport,
};
use openboxsync_core::startup::{
    effective_sync_root_path, is_path_inside, move_sync_root_local_dir, paths_overlap,
    probe_fuse_available, refresh_healthy_roots_for_new_machine, relink_or_recreate_root_marker,
    set_autostart_enabled, set_desktop_shortcut_enabled, sweep_orphaned_fuse_mounts, AuthHealth,
    AutostartAction, MountTable, RecoveryIssue, StartupEnvironment, StartupMode, StartupValidator,
    LEGACY_ROOT_MARKER_FILENAME, ROOT_MARKER_FILENAME,
};
use openboxsync_core::transfers::{metadata_mtime_ns, TransferConfig};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::{mpsc, watch, Mutex};
use tokio::task::JoinHandle;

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
    pub spawn_ui_on_startup: bool,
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
}

impl DaemonConfig {
    pub fn new(paths: AppPaths, startup_env: StartupEnvironment) -> Self {
        Self {
            paths,
            startup_env,
            enable_tray: true,
            enable_notifications: true,
            spawn_ui_on_startup: false,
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
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("openboxsync-ui");
            if sibling.is_file() {
                return sibling;
            }
        }
    }
    PathBuf::from("openboxsync-ui")
}

struct RuntimeState {
    phase: DaemonPhase,
    paused: bool,
    auth_configured: bool,
    auth_health: AuthHealth,
    recovery_issues: Vec<RecoveryIssue>,
    last_sync_at: Option<String>,
    last_error: Option<String>,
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
    executor: TwoLaneExecutor,
    watcher: Arc<StdMutex<ActiveFolderWatcher>>,
    notifier: Arc<dyn Notifier>,
    tray_handle: Arc<Mutex<Option<ksni::Handle<OpenBoxSyncTray>>>>,
    state: Arc<Mutex<RuntimeState>>,
    sync_lock: Arc<Mutex<()>>,
    shutdown_tx: watch::Sender<bool>,
    started_at: Instant,
    reconcile_policy: ReconcilePolicy,
    hydration_config: HydrationConfig,
}

pub struct DaemonHandle {
    pub controller: Arc<DaemonController>,
    pub socket_path: PathBuf,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl DaemonHandle {
    pub fn watched_root_ids(&self) -> Vec<i64> {
        self.controller.watched_root_ids()
    }

    pub async fn mounted_fuse_root_ids(&self) -> Vec<i64> {
        self.controller.mounted_fuse_root_ids().await
    }

    pub async fn status(&self) -> DaemonStatus {
        self.controller.build_status().await
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    pub fn shutdown_sender(&self) -> watch::Sender<bool> {
        self.shutdown_tx.clone()
    }

    pub async fn wait(self) {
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
    }
}

pub async fn start_daemon(mut config: DaemonConfig) -> Result<DaemonHandle, DaemonError> {
    config.paths.ensure_dirs()?;

    // Bind exclusive `run.sock` FIRST so duplicate invocations never disturb a live daemon's FUSE mounts.
    let socket_path = config.paths.socket_path();
    let listener = bind_ipc_listener(&socket_path).await?;

    let store = Arc::new(StateStore::open_in_app_paths(&config.paths)?);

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
    let (effective_api_url, effective_upload_url) =
        resolve_configured_api_urls(&config.paths, &config.api_base_url, &config.upload_base_url);
    let (engine, hydration) = match auth.as_ref() {
        Some(provider) => {
            let api_cfg = BoxApiConfig {
                api_base_url: effective_api_url,
                upload_base_url: effective_upload_url,
                ..BoxApiConfig::default()
            };
            let client = BoxApiClient::new(Arc::clone(provider), api_cfg)?;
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

    let notifier: Arc<dyn Notifier> = match config.notifier_override.clone() {
        Some(n) => n,
        None if config.enable_notifications => Arc::new(DesktopNotifier),
        None => Arc::new(NoopNotifier),
    };

    let (trigger_tx, mut trigger_rx) = mpsc::unbounded_channel::<WatchTrigger>();
    let mut watcher = ActiveFolderWatcher::start(config.settle_debounce, trigger_tx)?;

    let (initial_phase, initial_paused, recovery_issues) = match report.mode {
        StartupMode::NeedsFirstRunSetup => (DaemonPhase::NeedsFirstRunSetup, false, Vec::new()),
        StartupMode::PausedNeedsRecovery(issues) => {
            executor.pause();
            (DaemonPhase::PausedNeedsRecovery, true, issues)
        }
        StartupMode::Ready => match &report.auth_health {
            AuthHealth::NeedsReauth(_) => (DaemonPhase::AuthRequired, false, Vec::new()),
            _ => (DaemonPhase::Idle, false, Vec::new()),
        },
    };

    if initial_phase != DaemonPhase::PausedNeedsRecovery
        && initial_phase != DaemonPhase::NeedsFirstRunSetup
    {
        let roots = store.list_sync_roots()?;
        if let Err(err) = watcher.sync_roots(&roots) {
            tracing::error!(error = %err, "failed to initialize inotify folder watches");
        }
    }

    let mount_manager = Arc::new(OnlineOnlyMountManager::new(
        config.paths.clone(),
        Arc::clone(&store),
        Arc::clone(&notifier),
        config.mount_config.clone(),
    ));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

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
        executor,
        watcher: Arc::new(StdMutex::new(watcher)),
        notifier: Arc::clone(&notifier),
        tray_handle: Arc::new(Mutex::new(None)),
        state: Arc::new(Mutex::new(RuntimeState {
            phase: initial_phase,
            paused: initial_paused,
            auth_configured: auth.is_some(),
            auth_health: report.auth_health.clone(),
            recovery_issues: recovery_issues.clone(),
            last_sync_at: None,
            last_error: None,
        })),
        sync_lock: Arc::new(Mutex::new(())),
        shutdown_tx: shutdown_tx.clone(),
        started_at: Instant::now(),
        reconcile_policy: config.reconcile_policy.clone(),
        hydration_config: config.hydration_config.clone(),
    });

    if initial_phase != DaemonPhase::PausedNeedsRecovery
        && initial_phase != DaemonPhase::NeedsFirstRunSetup
    {
        if let Err(err) = controller.sync_online_only_mounts().await {
            tracing::error!(error = %err, "failed to mount OnlineOnly FUSE root(s) at startup");
        }
    }

    if initial_phase == DaemonPhase::PausedNeedsRecovery {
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
    }

    let mut tasks = Vec::new();

    // 1. StatusNotifierItem system tray
    let (tray_cmd_tx, mut tray_cmd_rx) = mpsc::unbounded_channel::<TrayCommand>();
    if config.enable_tray {
        let initial_snap = controller.build_tray_snapshot().await;
        if let Some(handle) = spawn_tray(initial_snap, tray_cmd_tx).await {
            let mut guard = controller.tray_handle.lock().await;
            *guard = Some(handle);
        }
    }

    let ctrl_for_tray = Arc::clone(&controller);
    let mut tray_shutdown = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = tray_shutdown.changed() => {
                    if *tray_shutdown.borrow() {
                        break;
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

    // 2. Unix Socket IPC Server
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

    // 3. Debounced inotify watcher consumer (ActiveTwoWay roots only)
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
                    ctrl_for_watch.handle_watch_trigger(trigger).await;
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
                        ctrl_for_hydration.mount_manager.unmount_all().await;
                        break;
                    }
                }
                _ = interval.tick() => {
                    ctrl_for_hydration.run_hydration_maintenance_tick().await;
                }
            }
        }
    }));

    tracing::info!(
        pid = std::process::id(),
        socket = %socket_path.display(),
        phase = ?initial_phase,
        "OpenBoxSync headless daemon started"
    );

    Ok(DaemonHandle {
        controller,
        socket_path,
        shutdown_tx,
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
        let deps = match (self.current_engine().await, self.current_hydration().await) {
            (Some(eng), Some(hyd)) => Some((Arc::new(eng.client.clone()), hyd)),
            _ => None,
        };
        self.mount_manager
            .sync_mounts(&roots, allow_mounts, deps)
            .await
    }

    async fn run_hydration_maintenance_tick(&self) {
        let Some(hyd) = self.current_hydration().await else {
            return;
        };
        if let Err(err) = hyd.evict_expired_clean_blocks().await {
            tracing::warn!(error = %err, "hydration idle sweeper tick failed");
        }
        if self.ensure_sync_allowed().await.is_ok() {
            if let Ok(results) = hyd.flush_all_dirty_files().await {
                if !results.is_empty() {
                    let roots = self.store.list_sync_roots().unwrap_or_default();
                    for r in roots.iter().filter(|r| r.sync_mode == SyncMode::OnlineOnly) {
                        self.mount_manager.invalidate_root(r.id).await;
                    }
                }
            }
        }
    }

    async fn current_auth(&self) -> Option<Arc<dyn AuthProvider>> {
        self.auth.lock().await.clone()
    }

    fn current_mount_table(&self) -> MountTable {
        if self.use_live_mount_table {
            MountTable::from_proc_mountinfo().unwrap_or_else(|_| self.env.mount_table.clone())
        } else {
            self.env.mount_table.clone()
        }
    }

    fn sync_watcher_from_store(&self) {
        if let Ok(roots) = self.store.list_sync_roots() {
            let mut guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(err) = guard.sync_roots(&roots) {
                tracing::warn!(error = %err, "failed to update inotify folder watches");
            }
        }
    }

    fn root_summary_for(&self, r: &SyncRoot, watched_ids: &[i64]) -> RootStatusSummary {
        RootStatusSummary {
            id: r.id,
            box_folder_id: r.box_folder_id.clone(),
            name: r.name.clone(),
            sync_mode: r.sync_mode,
            effective_path: effective_sync_root_path(r).display().to_string(),
            enabled: r.enabled,
            watched_by_inotify: watched_ids.contains(&r.id),
            tracked_items: self.store.count_tracked_items_for_root(r.id).unwrap_or(0),
            last_full_scan_at: r.last_full_scan_at.clone(),
        }
    }

    pub fn watched_root_ids(&self) -> Vec<i64> {
        let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
        guard.watched_root_ids()
    }

    pub async fn build_status(&self) -> DaemonStatus {
        let st = self.state.lock().await;
        let roots = self.store.list_sync_roots().unwrap_or_default();
        let autostart_enabled = self.store.autostart_enabled().unwrap_or(false);
        let desktop_shortcut_enabled = self.store.desktop_shortcut_enabled().unwrap_or(false);
        let badges_enabled = self.store.file_manager_badges_enabled().unwrap_or(false);
        let pending_conflicts = self
            .store
            .count_tracked_items_by_state(SyncState::ConflictPendingUser)
            .unwrap_or(0)
            .max(0) as usize;

        let watched_ids = {
            let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            guard.watched_root_ids()
        };

        let root_summaries: Vec<RootStatusSummary> = roots
            .iter()
            .map(|r| self.root_summary_for(r, &watched_ids))
            .collect();

        let rejected = self.store.list_all_rejected_uploads().unwrap_or_default();
        let rejected_uploads_count = rejected.len();
        let mut warnings: Vec<String> = Vec::new();
        for r in rejected.iter().take(10) {
            warnings.push(format!(
                "[{}] {}: {}",
                r.reason.short_label(),
                r.rel_path,
                r.message
            ));
        }
        if warnings.len() < 10 {
            if let Ok(recent) = self.store.recent_activity(25) {
                for entry in recent {
                    if warnings.len() >= 10 {
                        break;
                    }
                    if entry.level == ActivityLevel::Warn
                        && matches!(
                            entry.category.as_str(),
                            "read_only_preserved" | "read_only_restored"
                        )
                        && !warnings.iter().any(|w| w.contains(&entry.message))
                    {
                        warnings.push(format!("[read-only] {}", entry.message));
                    }
                }
            }
        }

        DaemonStatus {
            pid: std::process::id(),
            uptime_secs: self.started_at.elapsed().as_secs(),
            state_root: self.paths.root().display().to_string(),
            phase: st.phase,
            paused: st.paused,
            autostart_enabled,
            desktop_shortcut_enabled,
            badges_enabled,
            auth_configured: st.auth_configured,
            auth_health: st.auth_health.clone(),
            watched_roots_count: watched_ids.len(),
            roots: root_summaries,
            queue: QueueMetricsDto::from(self.executor.metrics()),
            pending_conflicts,
            rejected_uploads_count,
            warnings,
            recovery_issues: st.recovery_issues.clone(),
            last_sync_at: st.last_sync_at.clone(),
            last_error: st.last_error.clone(),
        }
    }

    async fn build_tray_snapshot(&self) -> TraySnapshot {
        let status = self.build_status().await;
        let mut snap = TraySnapshot::from(&status);
        snap.pin_tray_icon = self.store.pin_tray_icon().unwrap_or(false);
        snap
    }

    async fn refresh_tray(&self) {
        let tray_opt = {
            let guard = self.tray_handle.lock().await;
            guard.clone()
        };
        let Some(handle) = tray_opt else {
            return;
        };
        let next_snap = self.build_tray_snapshot().await;
        let _ = handle
            .update(move |tray| {
                tray.snapshot = next_snap;
            })
            .await;
    }

    pub async fn handle_ipc_request(&self, req: IpcRequest) -> IpcResponse {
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
            } => match self
                .upsert_sync_root(
                    &box_folder_id,
                    &name,
                    sync_mode,
                    &local_path,
                    local_override_path.as_deref(),
                )
                .await
            {
                Ok(root) => {
                    let status = self.build_status().await;
                    IpcResponse::Ok(IpcPayload::RootUpdated { root, status })
                }
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::MoveSyncRoot {
                root_id,
                new_path,
                as_override,
                move_existing_files,
            } => match self
                .move_sync_root(root_id, &new_path, as_override, move_existing_files)
                .await
            {
                Ok(root) => {
                    let status = self.build_status().await;
                    IpcResponse::Ok(IpcPayload::RootUpdated { root, status })
                }
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::DeselectSyncRoot {
                root_id,
                dirty_policy,
                delete_local_files,
            } => match self
                .deselect_sync_root(root_id, dirty_policy.into(), delete_local_files)
                .await
            {
                Ok(DeselectIpcOutcome::Done(msg)) => {
                    let status = self.build_status().await;
                    IpcResponse::Ok(IpcPayload::Ack {
                        message: msg,
                        status,
                    })
                }
                Ok(DeselectIpcOutcome::DirtyBlocked {
                    rel_path_prefix,
                    dirty_paths,
                }) => IpcResponse::Ok(IpcPayload::DirtyFilesBlocked {
                    rel_path_prefix,
                    dirty_paths,
                }),
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::DeselectSubtree {
                root_id,
                rel_path_prefix,
                dirty_policy,
            } => match self
                .deselect_subtree(root_id, &rel_path_prefix, dirty_policy.into())
                .await
            {
                Ok(DeselectIpcOutcome::Done(msg)) => {
                    let status = self.build_status().await;
                    IpcResponse::Ok(IpcPayload::Ack {
                        message: msg,
                        status,
                    })
                }
                Ok(DeselectIpcOutcome::DirtyBlocked {
                    rel_path_prefix,
                    dirty_paths,
                }) => IpcResponse::Ok(IpcPayload::DirtyFilesBlocked {
                    rel_path_prefix,
                    dirty_paths,
                }),
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::ResolveConflict { box_id, choice } => {
                match self.resolve_conflict(&box_id, choice.into()).await {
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
            IpcRequest::ApplyRecovery { action } => match self.apply_recovery(action).await {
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
            IpcRequest::SyncNow { root_id } => match self.sync_now(root_id).await {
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
            IpcRequest::Scan { root_id } => match self.scan_local_now(root_id).await {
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
                match self.set_path_pinned(&path, pinned).await {
                    Ok((entry, message)) => {
                        IpcResponse::Ok(IpcPayload::PathPinUpdated { entry, message })
                    }
                    Err((code, message)) => IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    },
                }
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
            IpcRequest::Quit => {
                let status = self.build_status().await;
                let _ = self.shutdown_tx.send(true);
                IpcResponse::Ok(IpcPayload::Ack {
                    message: "Daemon shutting down".to_string(),
                    status,
                })
            }
        }
    }

    async fn handle_tray_command(&self, cmd: TrayCommand) {
        match cmd {
            TrayCommand::SyncNow => {
                if let Err((_code, msg)) = self.sync_now(None).await {
                    tracing::warn!(error = %msg, "tray Sync Now skipped/failed");
                }
            }
            TrayCommand::TogglePause => {
                let is_paused = { self.state.lock().await.paused };
                if is_paused {
                    if let Err((_code, msg)) = self.resume_sync().await {
                        tracing::warn!(error = %msg, "tray Resume blocked");
                    }
                } else {
                    self.pause_sync().await;
                }
            }
            TrayCommand::SetAutostart(enabled) => {
                if let Err((_code, msg)) = self.set_autostart(enabled).await {
                    tracing::warn!(error = %msg, "tray SetAutostart failed");
                }
            }
            TrayCommand::SetDesktopShortcut(enabled) => {
                if let Err((_code, msg)) = self.set_desktop_shortcut(enabled).await {
                    tracing::warn!(error = %msg, "tray SetDesktopShortcut failed");
                }
            }
            TrayCommand::SetPinTrayIcon(enabled) => {
                if let Err(err) = self.store.set_pin_tray_icon_meta(enabled) {
                    tracing::warn!(error = %err, "tray SetPinTrayIcon failed");
                }
                self.refresh_tray().await;
            }
            TrayCommand::OpenUi(flag) => {
                self.spawn_ui_helper(flag);
            }
            TrayCommand::Quit => {
                let _ = self.shutdown_tx.send(true);
            }
        }
    }

    async fn pause_sync(&self) {
        self.executor.pause();
        {
            let mut st = self.state.lock().await;
            st.paused = true;
            if st.recovery_issues.is_empty() && st.phase != DaemonPhase::NeedsFirstRunSetup {
                st.phase = DaemonPhase::Paused;
            }
        }
        self.refresh_tray().await;
    }

    async fn resume_sync(&self) -> Result<String, (&'static str, String)> {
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
            st.last_error = None;
            st.phase = compute_active_phase(
                &st.auth_health,
                self.store.is_initialized().unwrap_or(false),
                false,
            );
        }
        self.executor.resume();
        self.sync_watcher_from_store();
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
        let inotify_max_user_watches =
            std::fs::read_to_string("/proc/sys/fs/inotify/max_user_watches")
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok());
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
            self.mount_manager.unmount_all().await;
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
            .map_err(|e| ("http_client_error", e.to_string()))?;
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
                {
                    let mut st = self.state.lock().await;
                    st.auth_configured = true;
                    st.auth_health = AuthHealth::NeedsReauth(err.to_string());
                    if st.recovery_issues.is_empty()
                        && st.phase != DaemonPhase::NeedsFirstRunSetup
                        && !st.paused
                    {
                        st.phase = DaemonPhase::AuthRequired;
                    }
                }
                self.refresh_tray().await;
                return Err(("auth_failed", err.to_string()));
            }
        };

        let probe_res = probe_box_api(&effective_api_url, &token).await;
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
        self.sync_watcher_from_store();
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
        let _sync_guard = self.sync_lock.lock().await;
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
        if let Some(other) = existing_roots.iter().find(|other| {
            other.box_folder_id != box_folder_id
                && paths_overlap(desired_eff, effective_sync_root_path(other))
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

                // Detach `inotify` watch on this root before dehydrating local disk.
                if let Ok(all_roots) = self.store.list_sync_roots() {
                    let filtered: Vec<SyncRoot> = all_roots
                        .into_iter()
                        .filter(|r| r.id != existing.id)
                        .collect();
                    let mut w_guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = w_guard.sync_roots(&filtered);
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

                let _ = self.mount_manager.unmount_root(existing.id).await;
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
                let _ = self.mount_manager.unmount_root(existing.id).await;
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
            if effective_sync_root_path(&updated_mode) != Path::new(new_eff) {
                move_sync_root_local_dir(
                    &self.store,
                    &mount_table,
                    &self.paths,
                    updated_mode.id,
                    Path::new(new_eff),
                    local_override_path.is_some(),
                    old_mode != SyncMode::OnlineOnly,
                )
                .map_err(|e| ("root_update_failed", e.to_string()))?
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

        self.sync_watcher_from_store();
        self.sync_online_only_mounts()
            .await
            .map_err(|e| ("fuse_mount_failed", e.to_string()))?;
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
        let _sync_guard = self.sync_lock.lock().await;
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

        let is_online_only = existing.sync_mode == SyncMode::OnlineOnly;
        if is_online_only {
            if let Some(hyd) = self.current_hydration().await {
                if hyd.has_open_writers_for_root(root_id) {
                    return Err((
                        "busy",
                        "Cannot move Online-Only folder while files are open for writing"
                            .to_string(),
                    ));
                }
            }
            let _ = self.mount_manager.unmount_root(root_id).await;
        }

        let mount_table = self.current_mount_table();
        let updated = move_sync_root_local_dir(
            &self.store,
            &mount_table,
            &self.paths,
            root_id,
            Path::new(trimmed),
            as_override,
            move_existing_files,
        )
        .map_err(|e| ("move_root_failed", e.to_string()))?;

        self.sync_watcher_from_store();
        if let Err(err) = self.sync_online_only_mounts().await {
            return Err(("fuse_mount_failed", err.to_string()));
        }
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
        let _sync_guard = self.sync_lock.lock().await;
        let root = self
            .store
            .get_sync_root(root_id)
            .map_err(|e| ("db_error", e.to_string()))?
            .ok_or(("not_found", format!("Sync root {root_id} not found")))?;

        if root.sync_mode == SyncMode::OnlineOnly {
            if let Some(outcome) = self
                .handle_online_only_dirty_before_deselect(root.id, &root.name, "", dirty_policy)
                .await?
            {
                return Ok(outcome);
            }
            let _ = self.mount_manager.unmount_root(root_id).await;
            self.cleanup_pinned_disk_files_for_root(root_id, None);
            self.cleanup_staging_disk_files_for_root(root_id, None);

            if delete_local_files {
                let root_dir = effective_sync_root_path(&root);
                if root_dir.is_dir() {
                    if let Ok(meta) = std::fs::symlink_metadata(root_dir) {
                        if !meta.file_type().is_symlink() {
                            std::fs::remove_dir_all(root_dir)
                                .map_err(|e| ("io_error", e.to_string()))?;
                        }
                    }
                }
            }
            let report = self
                .store
                .deselect_sync_root(root_id)
                .map_err(|e| ("db_error", e.to_string()))?;
            self.sync_watcher_from_store();
            self.refresh_tray().await;
            return Ok(DeselectIpcOutcome::Done(format!(
                "Deselected '{}' ({} item(s) removed, {} DB page(s) reclaimed)",
                root.name, report.deleted_items, report.reclaimed_pages
            )));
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
                    return Ok(DeselectIpcOutcome::DirtyBlocked {
                        rel_path_prefix,
                        dirty_paths,
                    });
                }
                Err(err) => return Err(("deselect_failed", err.to_string())),
            }
        } else {
            if delete_local_files {
                let root_dir = effective_sync_root_path(&root);
                if root_dir.is_dir() {
                    if let Ok(meta) = std::fs::symlink_metadata(root_dir) {
                        if !meta.file_type().is_symlink() {
                            std::fs::remove_dir_all(root_dir)
                                .map_err(|e| ("io_error", e.to_string()))?;
                        }
                    }
                }
            }
            self.store
                .deselect_sync_root(root_id)
                .map_err(|e| ("db_error", e.to_string()))?
        };

        self.sync_watcher_from_store();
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
        let _sync_guard = self.sync_lock.lock().await;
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
            self.store
                .add_exclusion_rule(root.id, ExclusionRuleType::RelPath, trimmed)
                .map_err(|e| ("db_error", e.to_string()))?;
            let rep = self
                .store
                .deselect_subtree(root.id, trimmed)
                .map_err(|e| ("db_error", e.to_string()))?;
            self.mount_manager.invalidate_root(root.id).await;
            self.refresh_tray().await;
            return Ok(DeselectIpcOutcome::Done(format!(
                "Deselected '{}' ({} item(s) removed, {} DB page(s) reclaimed)",
                trimmed, rep.deleted_items, rep.reclaimed_pages
            )));
        }

        match engine
            .deselect_subtree_strict(&root, rel_path_prefix, dirty_policy)
            .await
        {
            Ok(rep) => {
                self.refresh_tray().await;
                Ok(DeselectIpcOutcome::Done(format!(
                    "Deselected '{}' ({} item(s) removed, {} DB page(s) reclaimed)",
                    rel_path_prefix, rep.deleted_items, rep.reclaimed_pages
                )))
            }
            Err(ReconcileError::DirtyLocalEdits {
                rel_path_prefix,
                dirty_paths,
            }) => Ok(DeselectIpcOutcome::DirtyBlocked {
                rel_path_prefix,
                dirty_paths,
            }),
            Err(err) => Err(("deselect_failed", err.to_string())),
        }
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
        let _sync_guard = self.sync_lock.lock().await;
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

    async fn apply_recovery(
        &self,
        action: RecoveryAction,
    ) -> Result<String, (&'static str, String)> {
        let _sync_guard = self.sync_lock.lock().await;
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
                self.executor.resume();
                self.sync_watcher_from_store();
                let _ = self.sync_online_only_mounts().await;
                self.refresh_tray().await;
                return Ok("Cleared circuit breaker and resumed syncing".to_string());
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
                {
                    let mut st = self.state.lock().await;
                    st.recovery_issues.clear();
                    st.paused = false;
                    st.last_error = None;
                    st.auth_health = report.auth_health.clone();
                    st.phase = compute_active_phase(&report.auth_health, true, false);
                }
                self.executor.resume();
                self.sync_watcher_from_store();
                let _ = self.sync_online_only_mounts().await;
                "All recovery checks passed; syncing resumed".to_string()
            }
            StartupMode::PausedNeedsRecovery(issues) => {
                let count = issues.len();
                {
                    let mut st = self.state.lock().await;
                    st.recovery_issues = issues;
                    st.paused = true;
                    st.phase = DaemonPhase::PausedNeedsRecovery;
                }
                self.mount_manager.unmount_all().await;
                format!("Recovery action applied; {count} issue(s) still require attention")
            }
            StartupMode::NeedsFirstRunSetup => {
                {
                    let mut st = self.state.lock().await;
                    st.recovery_issues.clear();
                    st.paused = false;
                    st.phase = DaemonPhase::NeedsFirstRunSetup;
                }
                "First-run setup is required".to_string()
            }
        };

        self.refresh_tray().await;
        Ok(msg)
    }

    async fn sync_now(&self, root_id: Option<i64>) -> Result<String, (&'static str, String)> {
        self.ensure_sync_allowed().await?;
        let _sync_guard = self.sync_lock.lock().await;
        let engine = self.ensure_sync_allowed().await?;

        let all_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;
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
            for root in targets
                .iter()
                .filter(|r| r.sync_mode == SyncMode::OnlineOnly)
            {
                if let Ok(dirty_rows) = self.store.list_dirty_staging_for_root(root.id) {
                    for d in dirty_rows
                        .into_iter()
                        .filter(|d| d.dirty_state == DirtyStagingState::PendingUpload)
                    {
                        if hyd.flush_dirty_file(root.id, &d.rel_path).await.is_ok() {
                            total_actions += 1;
                        }
                    }
                }
                self.mount_manager.invalidate_root(root.id).await;
            }
        }

        if root_id.is_none() {
            match engine.consume_remote_events(&targets).await {
                Ok(outcome) => {
                    if !outcome.events.is_empty() || outcome.full_invalidation {
                        self.mount_manager
                            .apply_remote_events(&outcome.events, outcome.full_invalidation)
                            .await;
                    }
                    if !outcome.reports.is_empty() {
                        for (rid, rep) in outcome.reports {
                            total_actions += self.process_sync_report(rid, rep).await;
                        }
                    } else {
                        for root in targets
                            .iter()
                            .filter(|r| r.sync_mode == SyncMode::ActiveTwoWay)
                        {
                            match engine.reconcile_and_sync_root(root, true).await {
                                Ok(rep) => {
                                    total_actions += self.process_sync_report(root.id, rep).await
                                }
                                Err(err) => {
                                    self.record_sync_error(err.to_string()).await;
                                    return Err(("sync_failed", err.to_string()));
                                }
                            }
                        }
                    }
                }
                Err(err) => {
                    self.record_sync_error(err.to_string()).await;
                    return Err(("sync_failed", err.to_string()));
                }
            }
        } else {
            for root in &targets {
                let scan_local = root.sync_mode == SyncMode::ActiveTwoWay;
                match engine.reconcile_and_sync_root(root, scan_local).await {
                    Ok(rep) => total_actions += self.process_sync_report(root.id, rep).await,
                    Err(err) => {
                        self.record_sync_error(err.to_string()).await;
                        return Err(("sync_failed", err.to_string()));
                    }
                }
            }
        }

        self.finish_sync_cycle().await;
        Ok(format!("Sync completed ({total_actions} action(s))"))
    }

    async fn scan_local_now(&self, root_id: Option<i64>) -> Result<String, (&'static str, String)> {
        self.ensure_sync_allowed().await?;
        let _sync_guard = self.sync_lock.lock().await;
        let engine = self.ensure_sync_allowed().await?;

        let all_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;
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
            match engine.reconcile_and_sync_root(root, true).await {
                Ok(rep) => total_actions += self.process_sync_report(root.id, rep).await,
                Err(err) => {
                    self.record_sync_error(err.to_string()).await;
                    return Err(("scan_failed", err.to_string()));
                }
            }
        }

        self.finish_sync_cycle().await;
        Ok(format!(
            "Local scan completed across {} root(s) ({total_actions} action(s))",
            targets.len()
        ))
    }

    async fn handle_watch_trigger(&self, trigger: WatchTrigger) {
        if self.ensure_sync_allowed().await.is_err() {
            return;
        }
        let _sync_guard = self.sync_lock.lock().await;
        let Ok(engine) = self.ensure_sync_allowed().await else {
            return;
        };

        let Ok(Some(root)) = self.store.get_sync_root(trigger.root_id) else {
            return;
        };
        if !root.enabled || root.sync_mode != SyncMode::ActiveTwoWay {
            return;
        }

        tracing::info!(
            root_id = root.id,
            sample_count = trigger.sample_paths.len(),
            dirty_prefixes = ?trigger.dirty_prefixes,
            full_root_scan = trigger.full_root_scan,
            "debounced inotify change detected; reconciling ActiveTwoWay root"
        );

        self.set_syncing_phase(true).await;
        let reconcile_res = if trigger.full_root_scan || trigger.dirty_prefixes.is_empty() {
            engine.reconcile_and_sync_root(&root, true).await
        } else {
            engine
                .reconcile_local_subtrees(&root, &trigger.dirty_prefixes)
                .await
        };
        match reconcile_res {
            Ok(rep) => {
                self.process_sync_report(root.id, rep).await;
                self.finish_sync_cycle().await;
            }
            Err(err) => {
                tracing::error!(root_id = root.id, error = %err, "watched root sync failed");
                self.record_sync_error(err.to_string()).await;
            }
        }
    }

    async fn run_due_low_freq_scans(&self) {
        if self.ensure_sync_allowed().await.is_err() {
            return;
        }
        let _sync_guard = self.sync_lock.lock().await;
        let Ok(engine) = self.ensure_sync_allowed().await else {
            return;
        };

        let Ok(roots) = self.store.list_sync_roots() else {
            return;
        };
        let now = Utc::now();
        let due_roots: Vec<SyncRoot> = roots
            .into_iter()
            .filter(|r| {
                r.enabled
                    && r.sync_mode == SyncMode::LowFreqClone
                    && is_low_freq_scan_due(r, now, &self.reconcile_policy)
            })
            .collect();

        if due_roots.is_empty() {
            return;
        }

        self.set_syncing_phase(true).await;
        for root in &due_roots {
            tracing::info!(root_id = root.id, name = %root.name, "running scheduled LowFreqClone local scan");
            match engine.reconcile_and_sync_root(root, true).await {
                Ok(rep) => {
                    self.process_sync_report(root.id, rep).await;
                }
                Err(err) => {
                    tracing::error!(root_id = root.id, error = %err, "scheduled LowFreqClone scan failed");
                    self.record_sync_error(err.to_string()).await;
                    return;
                }
            }
        }
        self.finish_sync_cycle().await;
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
                    engine.client.poll_realtime_server(&server.url).await
                } => res,
            };

            match long_poll_res {
                Ok(msg) => {
                    backoff = Duration::from_secs(2);
                    if msg.message == "new_change" {
                        self.apply_remote_events_cycle().await;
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
        let _sync_guard = self.sync_lock.lock().await;
        let Ok(engine) = self.ensure_sync_allowed().await else {
            return;
        };
        let Ok(roots) = self.store.list_sync_roots() else {
            return;
        };
        let enabled: Vec<SyncRoot> = roots.into_iter().filter(|r| r.enabled).collect();
        if enabled.is_empty() {
            return;
        }

        self.set_syncing_phase(true).await;
        match engine.consume_remote_events(&enabled).await {
            Ok(outcome) => {
                if !outcome.events.is_empty() || outcome.full_invalidation {
                    self.mount_manager
                        .apply_remote_events(&outcome.events, outcome.full_invalidation)
                        .await;
                }
                for (rid, rep) in outcome.reports {
                    self.process_sync_report(rid, rep).await;
                }
                self.finish_sync_cycle().await;
            }
            Err(err) => {
                tracing::warn!(error = %err, "event stream sync failed");
                self.record_sync_error(err.to_string()).await;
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

    async fn finish_sync_cycle(&self) {
        {
            let mut st = self.state.lock().await;
            st.last_sync_at = Some(format_utc(Utc::now()));
            if !st.paused && st.recovery_issues.is_empty() && st.phase == DaemonPhase::Syncing {
                st.phase = DaemonPhase::Idle;
                st.last_error = None;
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
        cmd.arg("--home")
            .arg(self.paths.root())
            .arg(flag)
            .arg("--api-base-url")
            .arg(&self.api_base_url)
            .arg("--upload-base-url")
            .arg(&self.upload_base_url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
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

    async fn set_file_manager_badges(
        &self,
        enabled: bool,
    ) -> Result<BadgesStatusDto, (&'static str, String)> {
        let dto = if enabled {
            let Some(exec_path) = self.env.current_exec.as_deref() else {
                return Err((
                    "no_exec_path",
                    "Cannot install file manager badges without executable path".to_string(),
                ));
            };
            install_file_manager_badges(
                Some(&self.store),
                &self.paths,
                &self.env.real_user_home,
                exec_path,
                &BadgesInstallOptions {
                    refresh_desktop_caches: true,
                    dolphin_plugin_so_override: None,
                },
            )
            .map_err(|e| ("badges_install_failed", e.to_string()))?
            .status
        } else {
            uninstall_file_manager_badges(
                Some(&self.store),
                &self.paths,
                &self.env.real_user_home,
                true,
            )
            .map_err(|e| ("badges_uninstall_failed", e.to_string()))?
            .status
        };
        self.refresh_tray().await;
        Ok(dto)
    }

    async fn set_path_pinned(
        &self,
        raw_path: &str,
        pinned: bool,
    ) -> Result<(PathBadgeEntry, String), (&'static str, String)> {
        let trimmed = raw_path.trim();
        if trimmed.is_empty() {
            return Err(("invalid_path", "Target path cannot be empty".to_string()));
        }
        let target_path = Path::new(trimmed);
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
                        path: trimmed.to_string(),
                        status,
                        pinned: now_pinned,
                        sync_mode: Some(root.sync_mode),
                        sync_root_id: Some(root.id),
                        is_dir,
                        detail: None,
                    };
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
            .query_single_path_badge(trimmed, &roots, engine.as_ref(), hyd.as_ref())
            .await;
        let final_entry = PathBadgeEntry { is_dir, ..entry };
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
        if paths.len() > MAX_BADGE_QUERY_PATHS {
            return Err((
                "batch_too_large",
                format!(
                    "QueryPathBadges supports at most {MAX_BADGE_QUERY_PATHS} paths per request"
                ),
            ));
        }

        let roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;
        let engine = self.current_engine().await;
        let hyd = self.current_hydration().await;

        let mut out = Vec::with_capacity(paths.len());
        for raw in paths {
            out.push(
                self.query_single_path_badge_opt(raw, &roots, engine.as_deref(), hyd.as_deref())
                    .await,
            );
        }
        Ok(out)
    }

    async fn query_single_path_badge(
        &self,
        raw_path: &str,
        roots: &[SyncRoot],
        engine: &SyncEngine,
        hyd: &HydrationCacheManager,
    ) -> PathBadgeEntry {
        self.query_single_path_badge_opt(raw_path, roots, Some(engine), Some(hyd))
            .await
    }

    async fn query_single_path_badge_opt(
        &self,
        raw_path: &str,
        roots: &[SyncRoot],
        engine: Option<&SyncEngine>,
        hyd: Option<&HydrationCacheManager>,
    ) -> PathBadgeEntry {
        let trimmed = raw_path.trim();
        let target_path = Path::new(trimmed);
        let Some((root, rel_path)) = match_path_to_sync_root(target_path, roots) else {
            let is_dir = std::fs::symlink_metadata(target_path)
                .map(|m| m.is_dir())
                .unwrap_or(false);
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Untracked,
                pinned: false,
                sync_mode: None,
                sync_root_id: None,
                is_dir,
                detail: None,
            };
        };

        if !rel_path.is_empty()
            && matches!(
                rel_path.as_str(),
                ROOT_MARKER_FILENAME | LEGACY_ROOT_MARKER_FILENAME | ".noindex"
            )
        {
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

        let ignore = self.load_root_ignore_filter(&root);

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

            return self
                .query_online_only_badge_headless(raw_path, &root, &rel_path, &ignore, engine, hyd)
                .await;
        }

        // `ActiveTwoWay` or `LowFreqClone` disk sync root:
        self.query_disk_root_badge(raw_path, &root, &rel_path, &ignore)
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

    fn query_disk_root_badge(
        &self,
        raw_path: &str,
        root: &SyncRoot,
        rel_path: &str,
        ignore: &IgnoreFilter,
    ) -> PathBadgeEntry {
        let norm_rel = rel_path.trim_matches('/');
        let root_dir = effective_sync_root_path(root);
        let full_path = if norm_rel.is_empty() {
            root_dir.to_path_buf()
        } else {
            root_dir.join(norm_rel)
        };

        let disk_meta = std::fs::symlink_metadata(&full_path).ok();
        let tracked_exact = if norm_rel.is_empty() {
            None
        } else {
            self.store
                .get_tracked_item_by_rel_path(root.id, norm_rel)
                .ok()
                .flatten()
        };

        let is_dir = if norm_rel.is_empty() {
            true
        } else if let Some(ref m) = disk_meta {
            m.is_dir()
        } else {
            tracked_exact
                .as_ref()
                .is_some_and(|t| t.item_type == ItemType::Folder)
        };

        if !norm_rel.is_empty() && ignore.should_ignore_local(norm_rel, is_dir) {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Ignored,
                pinned: false,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir,
                detail: None,
            };
        }

        if !is_dir {
            if disk_meta.is_none() && tracked_exact.is_none() {
                return PathBadgeEntry {
                    path: raw_path.to_string(),
                    status: PathBadgeStatus::Untracked,
                    pinned: false,
                    sync_mode: Some(root.sync_mode),
                    sync_root_id: Some(root.id),
                    is_dir: false,
                    detail: None,
                };
            }
            if self
                .store
                .has_active_transfer_sessions_by_prefix(root.id, norm_rel, Utc::now())
                .unwrap_or(false)
            {
                return PathBadgeEntry {
                    path: raw_path.to_string(),
                    status: PathBadgeStatus::Syncing,
                    pinned: true,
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
                    pinned: true,
                    sync_mode: Some(root.sync_mode),
                    sync_root_id: Some(root.id),
                    is_dir: false,
                    detail: Some(rej.message),
                };
            }
            if let Some(tracked) = tracked_exact {
                let status = match tracked.sync_state {
                    SyncState::PendingUpload | SyncState::PendingDownload => {
                        PathBadgeStatus::Syncing
                    }
                    SyncState::ConflictPendingUser | SyncState::Error => PathBadgeStatus::Error,
                    SyncState::Synced => match disk_meta {
                        None => PathBadgeStatus::Syncing,
                        Some(ref m) => {
                            let size_diff = m.len() as i64 != tracked.size;
                            let mtime_diff = match (metadata_mtime_ns(m), tracked.local_mtime_ns) {
                                (Some(cur), Some(saved)) => cur != saved,
                                _ => false,
                            };
                            if size_diff || mtime_diff {
                                PathBadgeStatus::Syncing
                            } else {
                                PathBadgeStatus::Offline
                            }
                        }
                    },
                };
                return PathBadgeEntry {
                    path: raw_path.to_string(),
                    status,
                    pinned: true,
                    sync_mode: Some(root.sync_mode),
                    sync_root_id: Some(root.id),
                    is_dir: false,
                    detail: None,
                };
            }
            // Untracked non-ignored local file inside synced root -> pending next scan/upload!
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Syncing,
                pinned: true,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: false,
                detail: None,
            };
        }

        // Directory recursive roll-up on `ActiveTwoWay` / `LowFreqClone`:
        if !norm_rel.is_empty() && disk_meta.is_none() && tracked_exact.is_none() {
            return PathBadgeEntry {
                path: raw_path.to_string(),
                status: PathBadgeStatus::Untracked,
                pinned: false,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: true,
                detail: None,
            };
        }

        if self
            .store
            .has_active_transfer_sessions_by_prefix(root.id, norm_rel, Utc::now())
            .unwrap_or(false)
        {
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

        let tracked_under = self
            .store
            .list_tracked_items_by_prefix(root.id, norm_rel)
            .unwrap_or_default();
        if tracked_under.iter().any(|t| {
            matches!(
                t.sync_state,
                SyncState::PendingUpload | SyncState::PendingDownload
            )
        }) {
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

        if tracked_under.len() <= 256 {
            for t in tracked_under
                .iter()
                .filter(|t| t.item_type == ItemType::File && t.sync_state == SyncState::Synced)
            {
                let tp = root_dir.join(&t.rel_path);
                match std::fs::symlink_metadata(&tp) {
                    Ok(m) => {
                        let mtime_changed = match (metadata_mtime_ns(&m), t.local_mtime_ns) {
                            (Some(cur), Some(saved)) => cur != saved,
                            _ => false,
                        };
                        if m.len() as i64 != t.size || mtime_changed {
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
                    }
                    Err(_) => {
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
                }
            }
        }

        if tracked_under.iter().any(|t| {
            matches!(
                t.sync_state,
                SyncState::ConflictPendingUser | SyncState::Error
            )
        }) {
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
                pinned: true,
                sync_mode: Some(root.sync_mode),
                sync_root_id: Some(root.id),
                is_dir: true,
                detail: Some(first_rej.message),
            };
        }

        // Quick direct-child check for brand-new untracked non-ignored files in small folders
        if tracked_under.len() <= 256 && full_path.is_dir() {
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
                    let child_is_dir = entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false);
                    if ignore.should_ignore_local(&child_rel, child_is_dir) {
                        continue;
                    }
                    if !tracked_under.iter().any(|t| t.rel_path == child_rel) {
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
                }
            }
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

    fn load_root_ignore_filter(&self, root: &SyncRoot) -> IgnoreFilter {
        let rules = self.store.list_exclusion_rules(root.id).unwrap_or_default();
        let mut filter = IgnoreFilter::from_exclusion_rules(&rules);
        if root.sync_mode != SyncMode::OnlineOnly {
            let root_dir = effective_sync_root_path(root);
            if let Ok(content) = std::fs::read_to_string(root_dir.join(BOXIGNORE_FILENAME)) {
                filter.add_boxignore_file("", &content);
            }
        }
        filter
    }
}

fn paths_equal_canon_or_lex(a: &Path, b: &Path) -> bool {
    use openboxsync_core::startup::{normalize_lexical_path, resolve_existing_prefix};
    if a == b || normalize_lexical_path(a) == normalize_lexical_path(b) {
        return true;
    }
    resolve_existing_prefix(a) == resolve_existing_prefix(b)
}

fn match_path_to_sync_root(target: &Path, roots: &[SyncRoot]) -> Option<(SyncRoot, String)> {
    use openboxsync_core::startup::{normalize_lexical_path, resolve_existing_prefix};

    let lex_target = normalize_lexical_path(target);
    let mut best: Option<(usize, SyncRoot, String)> = None;

    for root in roots.iter().filter(|r| r.enabled) {
        let eff = effective_sync_root_path(root);
        let lex_eff = normalize_lexical_path(eff);

        // Fast zero-syscall lexical prefix check first (never touches `/dev/fuse`).
        let rel_opt = if let Ok(stripped) = lex_target.strip_prefix(&lex_eff) {
            Some(
                stripped
                    .components()
                    .filter_map(|c| match c {
                        std::path::Component::Normal(os) => os.to_str(),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("/"),
            )
        } else {
            // Symlink-outside-mount fallback using FUSE-safe `resolve_existing_prefix`.
            let res_target = resolve_existing_prefix(target);
            let res_eff = resolve_existing_prefix(eff);
            res_target.strip_prefix(&res_eff).ok().map(|s| {
                s.components()
                    .filter_map(|c| match c {
                        std::path::Component::Normal(os) => os.to_str(),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("/")
            })
        };

        let Some(rel) = rel_opt else {
            continue;
        };

        let depth = lex_eff.components().count();
        if best.as_ref().is_none_or(|(d, _, _)| depth > *d) {
            best = Some((depth, root.clone(), rel));
        }
    }
    best.map(|(_, r, rel)| (r, rel))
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

fn resolve_auth_provider(paths: &AppPaths) -> Option<Arc<dyn AuthProvider>> {
    let mode_path = paths.auth_mode_path();
    if let Ok(Some(parsed)) = AuthModeConfig::load(&mode_path) {
        if parsed.mode.eq_ignore_ascii_case("cli") {
            let mut cfg = BoxCliConfig::new(paths.root());
            if let Some(bin) = parsed.cli_bin {
                cfg.bin_path = bin;
            }
            return Some(Arc::new(BoxCliBridgeProvider::new(cfg)));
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
