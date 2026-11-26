use crate::ipc_server::{bind_ipc_listener, spawn_ipc_server, IpcServerError};
use crate::notifications::{DesktopNotifier, NoopNotifier, NotificationUrgency, Notifier};
use crate::tray::{spawn_tray, BoxSyncTray, TrayCommand, TraySnapshot};
use crate::watcher::{ActiveFolderWatcher, WatchTrigger, DEFAULT_SETTLE_DEBOUNCE};
use boxsync_core::auth::oauth2::{NativeOAuth2Provider, OAuth2ClientConfig};
use boxsync_core::auth::AuthProvider;
use boxsync_core::box_api::{
    BoxApiClient, BoxApiConfig, DEFAULT_BOX_API_BASE_URL, DEFAULT_BOX_UPLOAD_BASE_URL,
};
use boxsync_core::db::{format_utc, StateStore, SyncMode, SyncRoot, SyncState};
use boxsync_core::ipc::{
    ConflictSummary, DaemonPhase, DaemonStatus, IpcPayload, IpcRequest, IpcResponse,
    QueueMetricsDto, RootStatusSummary,
};
use boxsync_core::paths::AppPaths;
use boxsync_core::queue::{QueueConfig, TwoLaneExecutor};
use boxsync_core::reconciler::{
    is_low_freq_scan_due, ReconcilePolicy, SyncEngine, SyncRunReport,
};
use boxsync_core::startup::{
    effective_sync_root_path, set_autostart_enabled, AuthHealth, RecoveryIssue, StartupEnvironment,
    StartupMode, StartupValidator,
};
use boxsync_core::transfers::TransferConfig;
use chrono::Utc;
use std::path::PathBuf;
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
    Db(#[from] boxsync_core::db::DbError),

    #[error("startup validation error: {0}")]
    Startup(#[from] boxsync_core::startup::StartupError),

    #[error("Box API client error: {0}")]
    BoxApi(#[from] boxsync_core::box_api::BoxApiError),

    #[error("filesystem watcher error: {0}")]
    Watcher(#[from] notify::Error),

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
    pub api_base_url: String,
    pub upload_base_url: String,
    pub auth_override: Option<Arc<dyn AuthProvider>>,
    pub notifier_override: Option<Arc<dyn Notifier>>,
    pub reconcile_policy: ReconcilePolicy,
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
            api_base_url: DEFAULT_BOX_API_BASE_URL.to_string(),
            upload_base_url: DEFAULT_BOX_UPLOAD_BASE_URL.to_string(),
            auth_override: None,
            notifier_override: None,
            reconcile_policy: ReconcilePolicy::default(),
        }
    }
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
    engine: Option<Arc<SyncEngine>>,
    executor: TwoLaneExecutor,
    watcher: Arc<StdMutex<ActiveFolderWatcher>>,
    notifier: Arc<dyn Notifier>,
    tray_handle: Arc<Mutex<Option<ksni::Handle<BoxSyncTray>>>>,
    state: Arc<Mutex<RuntimeState>>,
    sync_lock: Arc<Mutex<()>>,
    shutdown_tx: watch::Sender<bool>,
    started_at: Instant,
    reconcile_policy: ReconcilePolicy,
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
        let tray = {
            let mut guard = self.controller.tray_handle.lock().await;
            guard.take()
        };
        if let Some(handle) = tray {
            handle.shutdown().await;
        }
    }
}

pub async fn start_daemon(config: DaemonConfig) -> Result<DaemonHandle, DaemonError> {
    config.paths.ensure_dirs()?;
    let store = Arc::new(StateStore::open_in_app_paths(&config.paths)?);

    let auth: Option<Arc<dyn AuthProvider>> = match config.auth_override.clone() {
        Some(a) => Some(a),
        None => resolve_auth_provider(&config.paths),
    };

    let executor = TwoLaneExecutor::new(QueueConfig::default());
    let engine = match auth.as_ref() {
        Some(provider) => {
            let api_cfg = BoxApiConfig {
                api_base_url: config.api_base_url.clone(),
                upload_base_url: config.upload_base_url.clone(),
                ..BoxApiConfig::default()
            };
            let client = BoxApiClient::new(Arc::clone(provider), api_cfg)?;
            Some(Arc::new(SyncEngine::new(
                client,
                Arc::clone(&store),
                executor.clone(),
                TransferConfig::default(),
                config.reconcile_policy.clone(),
            )))
        }
        None => None,
    };

    let aborter_ref: Option<&dyn boxsync_core::startup::UploadSessionAborter> = engine
        .as_ref()
        .map(|e| &e.client as &dyn boxsync_core::startup::UploadSessionAborter);
    let auth_ref = auth.as_deref();

    let report = StartupValidator::validate(&store, &config.startup_env, auth_ref, aborter_ref).await?;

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

    let socket_path = config.paths.socket_path();
    let listener = bind_ipc_listener(&socket_path).await?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let controller = Arc::new(DaemonController {
        paths: config.paths.clone(),
        env: config.startup_env.clone(),
        store,
        engine,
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
    });

    if initial_phase == DaemonPhase::PausedNeedsRecovery {
        notifier
            .notify(
                "BoxSync Paused — Recovery Needed",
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
                "BoxSync Authentication Required",
                "Box credentials need re-authentication before syncing can continue.",
                NotificationUrgency::Critical,
            )
            .await;
    } else if initial_phase == DaemonPhase::NeedsFirstRunSetup && config.spawn_ui_on_startup {
        controller.spawn_ui_helper("--setup");
    }

    let mut tasks = Vec::new();

    // 1. KDE Wayland StatusNotifierItem tray
    let (tray_cmd_tx, mut tray_cmd_rx) = mpsc::unbounded_channel::<TrayCommand>();
    if config.enable_tray {
        let initial_snap = TraySnapshot::from(&controller.build_status().await);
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
    let lowfreq_tick = config.low_freq_check_interval.max(Duration::from_millis(200));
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

    // 5. Box Event Stream long-poll loop (live remote updates for both ActiveTwoWay & LowFreqClone)
    let ctrl_for_events = Arc::clone(&controller);
    let mut events_shutdown = shutdown_rx.clone();
    let poll_fallback = config.event_poll_fallback_interval.max(Duration::from_secs(1));
    tasks.push(tokio::spawn(async move {
        ctrl_for_events
            .run_remote_event_loop(&mut events_shutdown, poll_fallback)
            .await;
    }));

    tracing::info!(
        pid = std::process::id(),
        socket = %socket_path.display(),
        phase = ?initial_phase,
        "BoxSync headless daemon started"
    );

    Ok(DaemonHandle {
        controller,
        socket_path,
        shutdown_tx,
        tasks,
    })
}

impl DaemonController {
    pub fn watched_root_ids(&self) -> Vec<i64> {
        let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
        guard.watched_root_ids()
    }

    pub async fn build_status(&self) -> DaemonStatus {
        let st = self.state.lock().await;
        let roots = self.store.list_sync_roots().unwrap_or_default();
        let autostart_enabled = self.store.autostart_enabled().unwrap_or(false);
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
            .map(|r| RootStatusSummary {
                id: r.id,
                box_folder_id: r.box_folder_id.clone(),
                name: r.name.clone(),
                sync_mode: r.sync_mode,
                effective_path: effective_sync_root_path(r).display().to_string(),
                enabled: r.enabled,
                watched_by_inotify: watched_ids.contains(&r.id),
                tracked_items: self
                    .store
                    .count_tracked_items_for_root(r.id)
                    .unwrap_or(0),
                last_full_scan_at: r.last_full_scan_at.clone(),
            })
            .collect();

        DaemonStatus {
            pid: std::process::id(),
            uptime_secs: self.started_at.elapsed().as_secs(),
            state_root: self.paths.root().display().to_string(),
            phase: st.phase,
            paused: st.paused,
            autostart_enabled,
            auth_configured: st.auth_configured,
            auth_health: st.auth_health.clone(),
            watched_roots_count: watched_ids.len(),
            roots: root_summaries,
            queue: QueueMetricsDto::from(self.executor.metrics()),
            pending_conflicts,
            recovery_issues: st.recovery_issues.clone(),
            last_sync_at: st.last_sync_at.clone(),
            last_error: st.last_error.clone(),
        }
    }

    async fn refresh_tray(&self) {
        let tray_opt = {
            let guard = self.tray_handle.lock().await;
            guard.clone()
        };
        let Some(handle) = tray_opt else {
            return;
        };
        let status = self.build_status().await;
        let next_snap = TraySnapshot::from(&status);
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
            st.phase = match (&st.auth_health, self.store.is_initialized().unwrap_or(false)) {
                (_, false) => DaemonPhase::NeedsFirstRunSetup,
                (AuthHealth::NeedsReauth(_), true) => DaemonPhase::AuthRequired,
                _ => DaemonPhase::Idle,
            };
        }
        self.executor.resume();
        if let Ok(roots) = self.store.list_sync_roots() {
            let mut guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            let _ = guard.sync_roots(&roots);
        }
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
        let action = set_autostart_enabled(&self.store, &self.env.real_user_home, exec_path, enabled)
            .map_err(|e| ("autostart_failed", e.to_string()))?;
        self.refresh_tray().await;
        Ok(format!("Autostart updated ({action:?})"))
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

        self.engine.clone().ok_or((
            "auth_missing",
            "Box authentication is not configured yet".to_string(),
        ))
    }

    async fn sync_now(&self, root_id: Option<i64>) -> Result<String, (&'static str, String)> {
        let engine = self.ensure_sync_allowed().await?;
        let _sync_guard = self.sync_lock.lock().await;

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

        if root_id.is_none() {
            match engine.apply_remote_events_for_roots(&targets).await {
                Ok(reports) if !reports.is_empty() => {
                    for (rid, rep) in reports {
                        total_actions += self.process_sync_report(rid, rep).await;
                    }
                }
                Ok(_) => {
                    for root in targets
                        .iter()
                        .filter(|r| r.sync_mode == SyncMode::ActiveTwoWay)
                    {
                        match engine.reconcile_and_sync_root(root, true).await {
                            Ok(rep) => total_actions += self.process_sync_report(root.id, rep).await,
                            Err(err) => {
                                self.record_sync_error(err.to_string()).await;
                                return Err(("sync_failed", err.to_string()));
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
        let engine = self.ensure_sync_allowed().await?;
        let _sync_guard = self.sync_lock.lock().await;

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
        let Ok(engine) = self.ensure_sync_allowed().await else {
            return;
        };
        let _sync_guard = self.sync_lock.lock().await;

        let Ok(Some(root)) = self.store.get_sync_root(trigger.root_id) else {
            return;
        };
        if !root.enabled || root.sync_mode != SyncMode::ActiveTwoWay {
            return;
        }

        tracing::info!(
            root_id = root.id,
            sample_count = trigger.sample_paths.len(),
            "debounced inotify change detected; reconciling ActiveTwoWay root"
        );

        self.set_syncing_phase(true).await;
        match engine.reconcile_and_sync_root(&root, true).await {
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
        let Ok(engine) = self.ensure_sync_allowed().await else {
            return;
        };
        let _sync_guard = self.sync_lock.lock().await;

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
                        let _ = self.apply_remote_events_cycle(&engine).await;
                    }
                }
                Err(err) => {
                    tracing::debug!(error = %err, "Box long-poll unavailable; falling back to periodic poll");
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        _ = tokio::time::sleep(backoff.min(poll_fallback)) => {}
                    }
                    backoff = (backoff * 2).min(poll_fallback);
                    let _ = self.apply_remote_events_cycle(&engine).await;
                }
            }
        }
    }

    async fn apply_remote_events_cycle(&self, engine: &Arc<SyncEngine>) {
        if self.ensure_sync_allowed().await.is_err() {
            return;
        }
        let _sync_guard = self.sync_lock.lock().await;
        let Ok(roots) = self.store.list_sync_roots() else {
            return;
        };
        let enabled: Vec<SyncRoot> = roots.into_iter().filter(|r| r.enabled).collect();
        if enabled.is_empty() {
            return;
        }

        self.set_syncing_phase(true).await;
        match engine.apply_remote_events_for_roots(&enabled).await {
            Ok(reports) => {
                for (rid, rep) in reports {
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
                ..
            } => {
                if downloads > 0 || local_moves > 0 || local_deletes > 0 {
                    let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
                    guard.suppress_root(root_id, Duration::from_secs(2));
                }
                if large_conflicts_flagged > 0 {
                    self.notifier
                        .notify(
                            "BoxSync Large File Conflict",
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
                        "BoxSync Paused — Mass Deletion Blocked",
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
        let Some(exec_path) = self.env.current_exec.as_deref() else {
            return;
        };
        let mut cmd = std::process::Command::new(exec_path);
        cmd.arg("--home")
            .arg(self.paths.root())
            .arg("--ui")
            .arg(flag)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Err(err) = cmd.spawn() {
            tracing::warn!(flag, error = %err, "failed to spawn --ui helper");
        }
    }
}

fn resolve_auth_provider(paths: &AppPaths) -> Option<Arc<dyn AuthProvider>> {
    let client_path = paths.oauth_client_path();
    if !client_path.exists() {
        return None;
    }
    match OAuth2ClientConfig::load(&client_path)
        .and_then(|cfg| NativeOAuth2Provider::new(cfg, paths.oauth_tokens_path()))
    {
        Ok(provider) => Some(Arc::new(provider)),
        Err(err) => {
            tracing::warn!(error = %err, "failed to load saved OAuth2 provider config");
            None
        }
    }
}
