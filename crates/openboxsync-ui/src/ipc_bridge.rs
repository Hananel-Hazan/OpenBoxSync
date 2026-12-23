use openboxsync_core::adopt::{
    AdoptionJobKind, AdoptionJobProgress, AdoptionPlan, AdoptionPreview, AdoptionReport,
    AdoptionScanOptions,
};
use openboxsync_core::auth::box_cli::{
    BoxCliBridgeProvider, BoxCliConfig, BoxCliVersionInfo, CliLoginEvent,
};
use openboxsync_core::auth::oauth2::{
    parse_loopback_callback_target, sanitize_oauth_input, NativeOAuth2Provider, OAuth2ClientConfig,
    DEFAULT_OAUTH_LOGIN_TIMEOUT,
};
use openboxsync_core::auth::probe::probe_box_api;
use openboxsync_core::auth::{
    format_loopback_bind_error, resolve_configured_api_urls, AuthError, AuthModeConfig,
    AuthProvider, BoxCloudEndpoints, BoxCloudPreset,
};
use openboxsync_core::box_api::DEFAULT_BOX_UPLOAD_BASE_URL;
use openboxsync_core::db::{ActivityEntry, StateStore, SyncMode};
use openboxsync_core::ipc::{
    apply_offline_ignore_mutation, build_ignore_rules_snapshot, evaluate_ignore_path_test,
    ActivityHistoryFilter, ActivityHistorySnapshotDto, AdoptionJobState, AppConfigSnapshot,
    BadgesStatusDto, BoxFolderListing, BoxLinksResultDto, BoxWebUrlsResultDto,
    ConfigImportDryRunReport, ConflictResolutionDto, ConflictSummary, DaemonStatus,
    DeselectDirtyPolicyDto, DiagnosticBundleReport, HydrationStatusDto, IgnorePathTestResultDto,
    IgnoreRuleMutation, IgnoreRulesSnapshotDto, IgnoreRulesUpdateResultDto, IpcClient, IpcPayload,
    IpcRequest, IpcResponse, NoisyFolderAdvisorDto, NotificationMode, PathBadgeEntry,
    RecoveryAction, RootStatusSummary, ShareSettingsDto, SharedLinkAccess, SystemCheckInfo,
    TransferSettingsDto, UnsyncedRemoteFolderEntryDto, UnsyncedRemoteFoldersDto, UpdateStatusDto,
};
pub use openboxsync_core::ipc::{
    send_ui_activation_signal, UiActivationSignal, UI_ACTIVATE_FILENAME, UI_INSTANCE_LOCK_FILENAME,
};
use openboxsync_core::pacing::AdaptivePacingPolicy;
use openboxsync_core::paths::{
    open_url_on_host, sanitize_host_command_env, spawn_detached_daemon, AppPaths,
    DetachedDaemonLaunch, RealUserHome,
};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex as StdMutex, OnceLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{mpsc as tokio_mpsc, watch};

#[derive(Debug, Clone)]
pub struct AuthReloadInfo {
    pub user_name: Option<String>,
    pub user_login: Option<String>,
    pub enterprise: Option<String>,
    pub status: Option<DaemonStatus>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirPickTarget {
    SetupDefaultRoot,
    MoveRootNewPath,
    CustomSelectOverride,
    HydrationCacheDir,
    RecoveryRelink(i64),
    AdoptLocalDir,
    RenameOnlineOnlyParent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialogBackend {
    Kdialog,
    Zenity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeDirPickOutcome {
    Selected(PathBuf),
    Cancelled,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatusActionSpec {
    MakeSubtreeOnlineOnly {
        path: String,
    },
    RestoreSubtreeLocal {
        path: String,
    },
    DeselectSubtree {
        root_id: i64,
        root_name: String,
        rel_path_prefix: String,
        dirty_policy: DeselectDirtyPolicyDto,
    },
    IncludeSubtree {
        root_id: i64,
        rel_path_prefix: String,
        box_item_id: Option<String>,
        hydrate: bool,
    },
    SetPathPinned {
        path: String,
        pinned: bool,
    },
    UpsertSyncRoot {
        box_folder_id: String,
        name: String,
        sync_mode: SyncMode,
        local_path: String,
        local_override_path: Option<String>,
    },
    DeselectSyncRoot {
        root_id: i64,
        root_name: String,
        dirty_policy: DeselectDirtyPolicyDto,
        delete_local_files: bool,
    },
    MoveSyncRoot {
        root_id: i64,
        new_path: String,
        as_override: bool,
        move_existing_files: bool,
    },
}

#[derive(Debug)]
pub enum ActionJobOutcome {
    RootUpdated {
        root: Box<RootStatusSummary>,
        status: Box<DaemonStatus>,
    },
    SubtreeConverted {
        path: String,
        is_restore: bool,
        root: Box<RootStatusSummary>,
        status: Box<DaemonStatus>,
        summary: String,
    },
    SubtreeDirtyBlocked {
        path: String,
        is_restore: bool,
        rel_path_prefix: String,
        dirty_paths: Vec<String>,
    },
    DeselectDone {
        summary: String,
        status: Box<DaemonStatus>,
    },
    DeselectDirtyBlocked {
        root_id: i64,
        root_name: String,
        rel_path_prefix: Option<String>,
        dirty_paths: Vec<String>,
    },
    Ack {
        summary: String,
        status: Box<DaemonStatus>,
    },
    PinUpdated {
        entry: PathBadgeEntry,
        summary: String,
    },
    Cancelled,
    Failed {
        code: Option<String>,
        raw_error: String,
    },
}

#[derive(Debug)]
struct QueuedMutationJob {
    id: u64,
    spec: StatusActionSpec,
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum UiEvent {
    ExternalActivationRequested(UiActivationSignal),
    DaemonStatusUpdated(Result<DaemonStatus, String>),
    SystemInfoUpdated(Result<SystemCheckInfo, String>),
    ConflictsUpdated(Result<Vec<ConflictSummary>, String>),
    ActivityUpdated(Result<Vec<ActivityEntry>, String>),
    AuthUrlGenerated(String),
    CliLoginOutputLine(String),
    AuthFlowCompleted(Result<AuthReloadInfo, String>),
    AuthFlowCancelled,
    FolderPageLoaded {
        folder_id: String,
        append: bool,
        result: Result<BoxFolderListing, String>,
    },
    ActionJobStarted {
        id: u64,
    },
    ActionJobProgress {
        id: u64,
        detail: String,
    },
    ActionJobFinished {
        id: u64,
        outcome: Box<ActionJobOutcome>,
    },
    ActionFeedback(Result<(String, Option<DaemonStatus>), String>),
    RecoveryActionFinished {
        sync_root_id: Option<i64>,
        result: Result<(String, Option<DaemonStatus>), String>,
    },
    MoveCopyActionFinished {
        entry_id: i64,
        result: Result<(String, Option<DaemonStatus>), String>,
    },
    SyncNowFinished(Result<(String, Option<DaemonStatus>), String>),
    ScanFinished(Result<(String, Option<DaemonStatus>), String>),
    ConflictResolved {
        box_id: String,
        result: Result<(String, Option<DaemonStatus>), String>,
    },
    SetupCompleted(Result<(String, DaemonStatus), String>),
    HydrationStatusUpdated(Result<HydrationStatusDto, String>),
    HydrationCacheMoved(Result<HydrationStatusDto, String>),
    HydrationCacheEmptied(Result<(usize, u64, HydrationStatusDto), String>),
    PathBadgesUpdated(Result<Vec<PathBadgeEntry>, String>),
    BadgesStatusUpdated(Result<BadgesStatusDto, String>),
    BadgesToggled(Result<(bool, BadgesStatusDto), String>),
    AdoptionJobProgress {
        job_id: String,
        kind: AdoptionJobKind,
        progress: AdoptionJobProgress,
    },
    AdoptionJobCancelled {
        kind: AdoptionJobKind,
    },
    AdoptionCancelFailed(String),
    AdoptionPreviewLoaded(Result<Box<AdoptionPreview>, String>),
    AdoptionCompleted(Result<(Box<AdoptionReport>, Box<DaemonStatus>), String>),
    OnlineOnlyRootRenamed(Result<(RootStatusSummary, DaemonStatus), String>),
    DirectoryPicked {
        target: DirPickTarget,
        outcome: NativeDirPickOutcome,
        initial_dir: PathBuf,
    },
    DaemonStartRequested(Result<u32, String>),
    DaemonStopped(Result<String, String>),
    UpdateStatusRefreshed(Result<(UpdateStatusDto, bool), String>),
    SelfUpdateCompleted(Result<(String, String, String, bool), String>),
    IgnoreRulesLoaded(Result<IgnoreRulesSnapshotDto, String>),
    IgnoreRulesUpdated {
        clear_draft: bool,
        result: Result<Box<IgnoreRulesUpdateResultDto>, String>,
    },
    IgnoreDraftPreviewed(Result<Box<IgnorePathTestResultDto>, String>),
    IgnorePathTested(Result<Box<IgnorePathTestResultDto>, String>),
    NoisyFoldersAnalyzed(Result<NoisyFolderAdvisorDto, String>),
    BoxCliProbed(Result<BoxCliVersionInfo, String>),
    UnsyncedRemoteFoldersLoaded {
        queried_path: String,
        result: Result<UnsyncedRemoteFoldersDto, String>,
    },
    UnsyncedFolderIncluded {
        queried_path: String,
        box_folder_id: String,
        result: Result<(String, Option<DaemonStatus>), String>,
    },
    CjkFontLoaded(Option<Vec<u8>>),
    DirNonEmptyProbed {
        path: PathBuf,
        exists_dir: bool,
        non_empty: bool,
    },
    SystemBackupStatusLoaded(Option<openboxsync_core::service::SystemBackupPublicStatus>),
    AlertEmailStatusLoaded(Result<Box<openboxsync_core::alerts::AlertEmailStatusDto>, String>),
    AlertEmailConfigured {
        send_code_after: bool,
        result: Result<Box<openboxsync_core::alerts::AlertEmailStatusDto>, String>,
    },
    AlertVerificationSent(Result<String, String>),
    AlertCodeVerified(Result<Box<openboxsync_core::alerts::AlertEmailStatusDto>, String>),
    AlertTestEmailSent(Result<String, String>),
    AlertIncidentsLoaded(Result<Vec<openboxsync_core::alerts::AlertIncidentDto>, String>),
    AlertIncidentAcked(Result<(openboxsync_core::alerts::AlertIncidentDto, String), String>),
    ConfigProfileExported(Result<String, String>),
    ConfigProfileDryRunReady {
        source_path: String,
        result: Result<(Box<AppConfigSnapshot>, Box<ConfigImportDryRunReport>), String>,
    },
    ConfigProfileImported(Result<Box<ConfigImportDryRunReport>, String>),
    DiagnosticBundleExported(Result<DiagnosticBundleReport, String>),
    ActivityHistoryLoaded(Result<Box<ActivityHistorySnapshotDto>, String>),
    RetryFailedItemsCompleted(Result<(usize, usize, String), String>),
    TransferSettingsUpdated(Result<Box<TransferSettingsDto>, String>),
    ShareSettingsUpdated(Result<ShareSettingsDto, String>),
    BoxLinksResolved(Result<BoxLinksResultDto, String>),
    BoxWebUrlsResolved(Result<BoxWebUrlsResultDto, String>),
}

const LONG_IPC_TIMEOUT: Duration = Duration::from_secs(600);
const ADOPTION_POLL_INTERVAL: Duration = Duration::from_millis(400);
const MAX_SYNC_BUSY_RETRIES: usize = 3;
const DEFAULT_SYNC_BUSY_RETRY_DELAY: Duration = Duration::from_secs(2);

type AuthCancelSlot = Arc<StdMutex<Option<(u64, watch::Sender<bool>)>>>;

struct AtomicBoolResetGuard {
    flag: Arc<AtomicBool>,
}

impl Drop for AtomicBoolResetGuard {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

pub struct IpcBridge {
    rt: tokio::runtime::Runtime,
    paths: AppPaths,
    api_base_url: String,
    upload_base_url: String,
    tx: mpsc::Sender<UiEvent>,
    rx: mpsc::Receiver<UiEvent>,
    egui_ctx: Arc<OnceLock<egui::Context>>,
    auth_cancel_tx: AuthCancelSlot,
    auth_gen: Arc<AtomicU64>,
    adoption_poll_cancel_tx: AuthCancelSlot,
    adoption_gen: Arc<AtomicU64>,
    active_scan_job_id: Arc<StdMutex<Option<String>>>,
    mutation_tx: tokio_mpsc::UnboundedSender<QueuedMutationJob>,
    cancelled_mutation_ids: Arc<StdMutex<HashSet<u64>>>,
    status_poll_in_flight: Arc<AtomicBool>,
    hydration_poll_in_flight: Arc<AtomicBool>,
    conflicts_poll_in_flight: Arc<AtomicBool>,
    activity_poll_in_flight: Arc<AtomicBool>,
    badges_poll_in_flight: Arc<AtomicBool>,
    dir_picker_in_flight: Arc<AtomicBool>,
    ignore_draft_gen: Arc<AtomicU64>,
    ignore_test_gen: Arc<AtomicU64>,
    pending_badge_paths: Arc<StdMutex<Option<Vec<String>>>>,
    activate_stop_tx: watch::Sender<bool>,
    sync_busy_retry_delay: Duration,
}

impl Drop for IpcBridge {
    fn drop(&mut self) {
        let _ = self.activate_stop_tx.send(true);
        self.cancel_auth_login();
        self.stop_adoption_poller();
        let dangling_scan = self
            .active_scan_job_id
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(job_id) = dangling_scan {
            let sock = self.paths.socket_path();
            let _ = self.rt.block_on(async {
                IpcClient::send_with_timeout(
                    &sock,
                    &IpcRequest::CancelAdoptionJob { job_id },
                    Duration::from_millis(500),
                )
                .await
            });
        }
    }
}

impl IpcBridge {
    #[cfg(test)]
    pub fn new(paths: AppPaths, api_base_url: String) -> anyhow::Result<Self> {
        Self::new_with_urls(paths, api_base_url, DEFAULT_BOX_UPLOAD_BASE_URL.to_string())
    }

    pub fn new_with_urls(
        paths: AppPaths,
        api_base_url: String,
        upload_base_url: String,
    ) -> anyhow::Result<Self> {
        Self::new_with_retry_delay_and_urls(
            paths,
            api_base_url,
            upload_base_url,
            DEFAULT_SYNC_BUSY_RETRY_DELAY,
        )
    }

    #[cfg(test)]
    pub(crate) fn new_with_retry_delay(
        paths: AppPaths,
        api_base_url: String,
        sync_busy_retry_delay: Duration,
    ) -> anyhow::Result<Self> {
        Self::new_with_retry_delay_and_urls(
            paths,
            api_base_url,
            DEFAULT_BOX_UPLOAD_BASE_URL.to_string(),
            sync_busy_retry_delay,
        )
    }

    fn new_with_retry_delay_and_urls(
        paths: AppPaths,
        api_base_url: String,
        upload_base_url: String,
        sync_busy_retry_delay: Duration,
    ) -> anyhow::Result<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let (tx, rx) = mpsc::channel();
        let egui_ctx = Arc::new(OnceLock::<egui::Context>::new());
        let (mutation_tx, mutation_rx) = tokio_mpsc::unbounded_channel();
        let cancelled_mutation_ids = Arc::new(StdMutex::new(HashSet::new()));

        let (activate_stop_tx, mut activate_stop_rx) = watch::channel(false);
        let activate_path = paths.root().join(UI_ACTIVATE_FILENAME);
        let activate_tx = tx.clone();
        let activate_ctx = Arc::clone(&egui_ctx);
        rt.spawn(async move {
            loop {
                tokio::select! {
                    _ = activate_stop_rx.changed() => {
                        if *activate_stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                }
                if let Ok(bytes) = tokio::fs::read(&activate_path).await {
                    let _ = tokio::fs::remove_file(&activate_path).await;
                    if let Ok(sig) = serde_json::from_slice::<UiActivationSignal>(&bytes) {
                        let _ = activate_tx.send(UiEvent::ExternalActivationRequested(sig));
                        if let Some(ctx) = activate_ctx.get() {
                            ctx.request_repaint();
                        }
                    }
                }
            }
        });

        rt.spawn(run_mutation_queue_worker(
            paths.socket_path(),
            mutation_rx,
            tx.clone(),
            Arc::clone(&egui_ctx),
            Arc::clone(&cancelled_mutation_ids),
            sync_busy_retry_delay,
        ));

        Ok(Self {
            rt,
            paths,
            api_base_url,
            upload_base_url,
            tx,
            rx,
            egui_ctx,
            auth_cancel_tx: Arc::new(StdMutex::new(None)),
            auth_gen: Arc::new(AtomicU64::new(0)),
            adoption_poll_cancel_tx: Arc::new(StdMutex::new(None)),
            adoption_gen: Arc::new(AtomicU64::new(0)),
            active_scan_job_id: Arc::new(StdMutex::new(None)),
            mutation_tx,
            cancelled_mutation_ids,
            status_poll_in_flight: Arc::new(AtomicBool::new(false)),
            hydration_poll_in_flight: Arc::new(AtomicBool::new(false)),
            conflicts_poll_in_flight: Arc::new(AtomicBool::new(false)),
            activity_poll_in_flight: Arc::new(AtomicBool::new(false)),
            badges_poll_in_flight: Arc::new(AtomicBool::new(false)),
            dir_picker_in_flight: Arc::new(AtomicBool::new(false)),
            ignore_draft_gen: Arc::new(AtomicU64::new(0)),
            ignore_test_gen: Arc::new(AtomicU64::new(0)),
            pending_badge_paths: Arc::new(StdMutex::new(None)),
            activate_stop_tx,
            sync_busy_retry_delay,
        })
    }

    /// Enqueues a status/folder mutation to run strictly in FIFO order on the background queue
    /// worker so rapid multi-item clicks never collide on the daemon's sync lock.
    pub fn enqueue_status_action(&self, id: u64, spec: StatusActionSpec) {
        let _ = self.mutation_tx.send(QueuedMutationJob { id, spec });
    }

    /// Marks a queued status action ID as cancelled so the FIFO worker skips it before sending
    /// (or stops waiting between `sync_busy` retries).
    pub fn cancel_queued_action(&self, id: u64) {
        self.cancelled_mutation_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id);
    }

    fn stop_adoption_poller(&self) {
        let mut guard = self
            .adoption_poll_cancel_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some((_, tx)) = guard.take() {
            let _ = tx.send(true);
        }
    }

    /// Signals any in-flight Native OAuth2 or `@box/cli` login to abort immediately
    /// (releasing the loopback callback port or terminating the `@box/cli` process group).
    /// Returns `true` if an active login was signalled.
    pub fn cancel_auth_login(&self) -> bool {
        let mut guard = self
            .auth_cancel_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some((_, tx)) = guard.take() {
            let _ = tx.send(true);
            true
        } else {
            false
        }
    }

    pub fn bind_egui_ctx(&self, ctx: &egui::Context) {
        let _ = self.egui_ctx.set(ctx.clone());
    }

    pub fn try_recv(&self) -> Option<UiEvent> {
        self.rx.try_recv().ok()
    }

    fn spawn_ipc(
        &self,
        req: IpcRequest,
        map: impl FnOnce(Result<IpcPayload, String>) -> UiEvent + Send + 'static,
    ) {
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res = match IpcClient::send(&sock, &req).await {
                Ok(IpcResponse::Ok(payload)) => Ok(payload),
                Ok(IpcResponse::Error { code, message }) => Err(format!("[{code}] {message}")),
                Err(err) => Err(err.to_string()),
            };
            let _ = tx.send(map(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    fn spawn_ipc_with_timeout(
        &self,
        req: IpcRequest,
        timeout: Duration,
        map: impl FnOnce(Result<IpcPayload, String>) -> UiEvent + Send + 'static,
    ) {
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res = match IpcClient::send_with_timeout(&sock, &req, timeout).await {
                Ok(IpcResponse::Ok(payload)) => Ok(payload),
                Ok(IpcResponse::Error { code, message }) => Err(format!("[{code}] {message}")),
                Err(err) => Err(err.to_string()),
            };
            let _ = tx.send(map(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    fn spawn_single_flight_ipc(
        &self,
        flag: &Arc<AtomicBool>,
        req: IpcRequest,
        map: impl FnOnce(Result<IpcPayload, String>) -> UiEvent + Send + 'static,
    ) {
        if flag.swap(true, Ordering::AcqRel) {
            return;
        }
        let flag = Arc::clone(flag);
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let reset_guard = AtomicBoolResetGuard { flag };
            let res = match IpcClient::send(&sock, &req).await {
                Ok(IpcResponse::Ok(payload)) => Ok(payload),
                Ok(IpcResponse::Error { code, message }) => Err(format!("[{code}] {message}")),
                Err(err) => Err(err.to_string()),
            };
            drop(reset_guard);
            let _ = tx.send(map(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn refresh_all(&self) {
        self.refresh_status();
        self.refresh_system_info();
        self.refresh_hydration_status();
        self.refresh_badges_status();
        self.refresh_ignore_rules();
        self.refresh_conflicts();
        self.refresh_activity();
    }

    pub fn refresh_status(&self) {
        self.spawn_single_flight_ipc(&self.status_poll_in_flight, IpcRequest::Status, |res| {
            UiEvent::DaemonStatusUpdated(res.and_then(|p| match p {
                IpcPayload::Status(s) => Ok(s),
                other => Err(format!("unexpected status payload: {other:?}")),
            }))
        });
    }

    pub fn refresh_system_info(&self) {
        self.spawn_ipc(IpcRequest::SystemInfo, |res| {
            UiEvent::SystemInfoUpdated(res.and_then(|p| match p {
                IpcPayload::SystemInfo(s) => Ok(s),
                other => Err(format!("unexpected system_info payload: {other:?}")),
            }))
        });
    }

    pub fn refresh_conflicts(&self) {
        self.spawn_single_flight_ipc(
            &self.conflicts_poll_in_flight,
            IpcRequest::ListConflicts,
            |res| {
                UiEvent::ConflictsUpdated(res.and_then(|p| match p {
                    IpcPayload::Conflicts(c) => Ok(c),
                    other => Err(format!("unexpected conflicts payload: {other:?}")),
                }))
            },
        );
    }

    pub fn refresh_activity(&self) {
        self.spawn_single_flight_ipc(
            &self.activity_poll_in_flight,
            IpcRequest::RecentActivity { limit: 100 },
            |res| {
                UiEvent::ActivityUpdated(res.and_then(|p| match p {
                    IpcPayload::Activity(a) => Ok(a),
                    other => Err(format!("unexpected activity payload: {other:?}")),
                }))
            },
        );
    }

    pub fn reload_auth(&self) {
        self.spawn_ipc(IpcRequest::ReloadAuth, |res| {
            UiEvent::AuthFlowCompleted(res.and_then(|p| match p {
                IpcPayload::AuthReloaded {
                    user_name,
                    user_login,
                    enterprise,
                    status,
                } => Ok(AuthReloadInfo {
                    user_name,
                    user_login,
                    enterprise,
                    status: Some(status),
                }),
                other => Err(format!("unexpected auth_reloaded payload: {other:?}")),
            }))
        });
    }

    pub fn start_native_oauth_login(
        &self,
        client_id: String,
        client_secret: String,
        redirect_uri: String,
        preset: BoxCloudPreset,
        endpoints: BoxCloudEndpoints,
    ) {
        self.start_native_oauth_login_with_endpoints(
            client_id,
            client_secret,
            redirect_uri,
            preset,
            endpoints,
            DEFAULT_OAUTH_LOGIN_TIMEOUT,
            true,
        );
    }

    #[cfg(test)]
    pub fn start_native_oauth_login_with_options(
        &self,
        client_id: String,
        client_secret: String,
        redirect_uri: String,
        timeout: Duration,
        open_browser: bool,
    ) {
        self.start_native_oauth_login_with_endpoints(
            client_id,
            client_secret,
            redirect_uri,
            BoxCloudPreset::Standard,
            BoxCloudPreset::Standard.endpoints(),
            timeout,
            open_browser,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start_native_oauth_login_with_endpoints(
        &self,
        client_id: String,
        client_secret: String,
        redirect_uri: String,
        preset: BoxCloudPreset,
        endpoints: BoxCloudEndpoints,
        timeout: Duration,
        open_browser: bool,
    ) {
        // Advance `auth_gen` BEFORE cancelling the prior flow so the prior task observes the
        // newer generation immediately upon waking from `cancel_rx` and never emits a stale
        // `AuthFlowCancelled` event that could clobber the superseding login flow.
        let gen = self.auth_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let (cancel_tx, cancel_rx) = watch::channel(false);
        {
            let mut guard = self
                .auth_cancel_tx
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some((_, prev_tx)) = guard.replace((gen, cancel_tx)) {
                let _ = prev_tx.send(true);
            }
        }

        let paths = self.paths.clone();
        let api_base = self.api_base_url.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        let cancel_slot = Arc::clone(&self.auth_cancel_tx);
        let auth_gen_arc = Arc::clone(&self.auth_gen);

        self.rt.spawn(async move {
            let ev = match (async {
                paths.ensure_dirs().map_err(AuthError::Io)?;
                let clean_redirect = sanitize_oauth_input(&redirect_uri);
                let redirect_opt = if clean_redirect.is_empty() {
                    None
                } else {
                    Some(clean_redirect)
                };
                let cfg = OAuth2ClientConfig::with_endpoints(
                    client_id,
                    client_secret,
                    redirect_opt,
                    preset,
                    endpoints,
                );
                cfg.save(&paths.oauth_client_path())?;
                AuthModeConfig::native(preset, &cfg.endpoints()).save(&paths.auth_mode_path())?;

                let provider = NativeOAuth2Provider::new(cfg.clone(), paths.oauth_tokens_path())?;
                let (host, port, expected_path) =
                    parse_loopback_callback_target(&cfg.redirect_uri)?;

                if *cancel_rx.borrow() || auth_gen_arc.load(Ordering::SeqCst) != gen {
                    return Err(AuthError::LoginCancelled);
                }

                let listener = TcpListener::bind((host.as_str(), port))
                    .await
                    .map_err(|e| {
                        AuthError::Io(std::io::Error::new(
                            e.kind(),
                            format_loopback_bind_error(&host, port, &e),
                        ))
                    })?;
                let state = NativeOAuth2Provider::generate_state();
                let auth_url = provider.build_authorize_url(&state)?;

                if auth_gen_arc.load(Ordering::SeqCst) == gen {
                    let _ = tx.send(UiEvent::AuthUrlGenerated(auth_url.to_string()));
                    if let Some(ctx) = ctx_cell.get() {
                        ctx.request_repaint();
                    }
                }

                if open_browser && auth_gen_arc.load(Ordering::SeqCst) == gen {
                    let _ = open_url_on_host(auth_url.as_str(), Some(paths.root()));
                }

                provider
                    .login_with_listener(listener, &state, &expected_path, timeout, Some(cancel_rx))
                    .await?;

                let (effective_api, _) =
                    resolve_configured_api_urls(&paths, &api_base, DEFAULT_BOX_UPLOAD_BASE_URL);
                reload_or_probe_daemon(&paths, &effective_api, &provider)
                    .await
                    .map_err(AuthError::Http)
            })
            .await
            {
                Ok(info) => UiEvent::AuthFlowCompleted(Ok(info)),
                Err(AuthError::LoginCancelled) => UiEvent::AuthFlowCancelled,
                Err(err) => UiEvent::AuthFlowCompleted(Err(err.to_string())),
            };

            {
                let mut guard = cancel_slot.lock().unwrap_or_else(|e| e.into_inner());
                if guard.as_ref().is_some_and(|(id, _)| *id == gen) {
                    *guard = None;
                }
            }

            // Suppress stale events if a newer login flow has already superseded `gen` so a
            // superseded flow's delayed cancellation can never wipe out the active login UI.
            if auth_gen_arc.load(Ordering::SeqCst) == gen {
                let _ = tx.send(ev);
                if let Some(ctx) = ctx_cell.get() {
                    ctx.request_repaint();
                }
            }
        });
    }

    pub fn start_cli_login(
        &self,
        cli_bin: String,
        preset: BoxCloudPreset,
        endpoints: BoxCloudEndpoints,
    ) {
        self.start_cli_login_with_options(
            cli_bin,
            preset,
            endpoints,
            DEFAULT_OAUTH_LOGIN_TIMEOUT,
            true,
        );
    }

    pub fn start_cli_login_with_options(
        &self,
        cli_bin: String,
        preset: BoxCloudPreset,
        endpoints: BoxCloudEndpoints,
        timeout: Duration,
        open_browser: bool,
    ) {
        // Advance `auth_gen` BEFORE cancelling the prior flow so the prior task observes the
        // newer generation immediately upon waking from `cancel_rx` and never emits a stale
        // `AuthFlowCancelled` event that could clobber the superseding login flow.
        let gen = self.auth_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let (cancel_tx, cancel_rx) = watch::channel(false);
        {
            let mut guard = self
                .auth_cancel_tx
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some((_, prev_tx)) = guard.replace((gen, cancel_tx)) {
                let _ = prev_tx.send(true);
            }
        }

        let paths = self.paths.clone();
        let api_base = self.api_base_url.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        let cancel_slot = Arc::clone(&self.auth_cancel_tx);
        let auth_gen_arc = Arc::clone(&self.auth_gen);

        self.rt.spawn(async move {
            let tx_stream = tx.clone();
            let ctx_stream = Arc::clone(&ctx_cell);
            let gen_stream = Arc::clone(&auth_gen_arc);
            let ev = match (async {
                paths.ensure_dirs().map_err(AuthError::Io)?;
                let cleaned_bin = sanitize_oauth_input(&cli_bin);
                let bin = if cleaned_bin.is_empty() {
                    "box".to_string()
                } else {
                    cleaned_bin
                };
                AuthModeConfig::cli(PathBuf::from(&bin), preset, &endpoints)
                    .save(&paths.auth_mode_path())?;

                let mut cfg = BoxCliConfig::new(paths.root());
                cfg.bin_path = PathBuf::from(bin);
                let provider = BoxCliBridgeProvider::new(cfg);

                provider
                    .stream_login(timeout, open_browser, Some(cancel_rx), move |cli_ev| {
                        if gen_stream.load(Ordering::SeqCst) != gen {
                            return;
                        }
                        match cli_ev {
                            CliLoginEvent::OutputLine(line) => {
                                let _ = tx_stream.send(UiEvent::CliLoginOutputLine(line));
                            }
                            CliLoginEvent::AuthUrl(url) => {
                                let _ = tx_stream.send(UiEvent::AuthUrlGenerated(url));
                            }
                        }
                        if let Some(ctx) = ctx_stream.get() {
                            ctx.request_repaint();
                        }
                    })
                    .await?;

                let (effective_api, _) =
                    resolve_configured_api_urls(&paths, &api_base, DEFAULT_BOX_UPLOAD_BASE_URL);
                reload_or_probe_daemon(&paths, &effective_api, &provider)
                    .await
                    .map_err(AuthError::Http)
            })
            .await
            {
                Ok(info) => UiEvent::AuthFlowCompleted(Ok(info)),
                Err(AuthError::LoginCancelled) => UiEvent::AuthFlowCancelled,
                Err(err) => UiEvent::AuthFlowCompleted(Err(err.to_string())),
            };

            {
                let mut guard = cancel_slot.lock().unwrap_or_else(|e| e.into_inner());
                if guard.as_ref().is_some_and(|(id, _)| *id == gen) {
                    *guard = None;
                }
            }

            if auth_gen_arc.load(Ordering::SeqCst) == gen {
                let _ = tx.send(ev);
                if let Some(ctx) = ctx_cell.get() {
                    ctx.request_repaint();
                }
            }
        });
    }

    pub fn probe_box_cli(&self, cli_bin: String) {
        let paths = self.paths.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res = (async {
                paths.ensure_dirs().map_err(|e| e.to_string())?;
                let cleaned_bin = sanitize_oauth_input(&cli_bin);
                let bin = if cleaned_bin.is_empty() {
                    "box".to_string()
                } else {
                    cleaned_bin
                };
                let mut cfg = BoxCliConfig::new(paths.root());
                cfg.bin_path = PathBuf::from(bin);
                let provider = BoxCliBridgeProvider::new(cfg);
                provider
                    .probe_version_and_capabilities()
                    .await
                    .map_err(|e| e.to_string())
            })
            .await;
            let _ = tx.send(UiEvent::BoxCliProbed(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn load_box_folder(&self, folder_id: String, marker: Option<String>, append: bool) {
        let fid = folder_id.clone();
        self.spawn_ipc(
            IpcRequest::ListBoxFolder {
                folder_id,
                marker,
                limit: 200,
            },
            move |res| UiEvent::FolderPageLoaded {
                folder_id: fid,
                append,
                result: res.and_then(|p| match p {
                    IpcPayload::FolderListing(l) => Ok(l),
                    other => Err(format!("unexpected listing payload: {other:?}")),
                }),
            },
        );
    }

    pub fn complete_setup_and_sync(
        &self,
        default_root_path: String,
        enable_autostart: bool,
        enable_desktop_shortcut: bool,
    ) {
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let result: Result<(String, DaemonStatus), String> = (async {
                let expanded_root = crate::state::expand_tilde_ui_path_default(&default_root_path);
                let setup_resp = IpcClient::send_with_timeout(
                    &sock,
                    &IpcRequest::CompleteSetup {
                        default_root_path: expanded_root,
                        enable_autostart,
                        enable_desktop_shortcut,
                    },
                    LONG_IPC_TIMEOUT,
                )
                .await
                .map_err(|e| e.to_string())?;

                let (msg, mut status) = match setup_resp {
                    IpcResponse::Ok(IpcPayload::Ack { message, status }) => (message, status),
                    IpcResponse::Ok(other) => {
                        return Err(format!("unexpected setup payload: {other:?}"));
                    }
                    IpcResponse::Error { code, message } => {
                        return Err(format!("[{code}] {message}"));
                    }
                };

                if status.auth_configured && !status.roots.is_empty() {
                    if let Ok(IpcResponse::Ok(IpcPayload::Ack { status: synced, .. })) =
                        IpcClient::send_with_timeout(
                            &sock,
                            &IpcRequest::SyncNow { root_id: None },
                            LONG_IPC_TIMEOUT,
                        )
                        .await
                    {
                        status = synced;
                    }
                }
                Ok((msg, status))
            })
            .await;

            let _ = tx.send(UiEvent::SetupCompleted(result));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn sync_now(&self, root_id: Option<i64>) {
        self.spawn_ipc_with_timeout(IpcRequest::SyncNow { root_id }, LONG_IPC_TIMEOUT, |res| {
            UiEvent::SyncNowFinished(res.map(|p| match p {
                IpcPayload::Ack { message, status } => (message, Some(status)),
                other => (format!("done ({other:?})"), None),
            }))
        });
    }

    pub fn scan_now(&self, root_id: Option<i64>) {
        self.spawn_ipc_with_timeout(IpcRequest::Scan { root_id }, LONG_IPC_TIMEOUT, |res| {
            UiEvent::ScanFinished(res.map(|p| match p {
                IpcPayload::Ack { message, status } => (message, Some(status)),
                other => (format!("done ({other:?})"), None),
            }))
        });
    }

    pub fn set_paused(&self, pause: bool) {
        let req = if pause {
            IpcRequest::Pause
        } else {
            IpcRequest::Resume
        };
        self.spawn_ipc(req, map_ack_feedback);
    }

    pub fn set_autostart(&self, enabled: bool) {
        self.spawn_ipc(IpcRequest::SetAutostart { enabled }, map_ack_feedback);
    }

    pub fn set_desktop_shortcut(&self, enabled: bool) {
        self.spawn_ipc(IpcRequest::SetDesktopShortcut { enabled }, map_ack_feedback);
    }

    pub fn set_notification_mode(&self, mode: NotificationMode) {
        self.spawn_ipc(IpcRequest::SetNotificationMode { mode }, map_ack_feedback);
    }

    pub fn set_oversized_file_policy(
        &self,
        root_id: i64,
        policy: openboxsync_core::split_backup::OversizedFilePolicy,
    ) {
        self.spawn_ipc(
            IpcRequest::SetOversizedFilePolicy { root_id, policy },
            map_ack_feedback,
        );
    }

    pub fn set_incompatible_name_policy(
        &self,
        root_id: i64,
        policy: openboxsync_core::safe_namemap::IncompatibleNamePolicy,
    ) {
        self.spawn_ipc(
            IpcRequest::SetIncompatibleNamePolicy { root_id, policy },
            map_ack_feedback,
        );
    }

    pub fn set_default_shared_link_access(&self, access: SharedLinkAccess) {
        self.spawn_ipc(IpcRequest::SetDefaultSharedLinkAccess { access }, |res| {
            UiEvent::ShareSettingsUpdated(res.and_then(|p| match p {
                IpcPayload::ShareSettings(dto) => Ok(dto),
                other => Err(format!("unexpected share_settings payload: {other:?}")),
            }))
        });
    }

    pub fn copy_box_links(&self, paths: Vec<String>) {
        self.spawn_ipc_with_timeout(
            IpcRequest::CopyBoxLinks {
                paths,
                access_override: None,
            },
            LONG_IPC_TIMEOUT,
            |res| {
                UiEvent::BoxLinksResolved(res.and_then(|p| match p {
                    IpcPayload::BoxLinksResolved(dto) => Ok(dto),
                    other => Err(format!("unexpected box_links payload: {other:?}")),
                }))
            },
        );
    }

    pub fn copy_box_item_link(
        &self,
        box_item_id: String,
        is_dir: bool,
        name: Option<String>,
        parent_box_folder_id: Option<String>,
    ) {
        self.spawn_ipc_with_timeout(
            IpcRequest::CopyBoxItemLink {
                box_item_id,
                is_dir,
                name,
                parent_box_folder_id,
                access_override: None,
            },
            Duration::from_secs(60),
            |res| {
                UiEvent::BoxLinksResolved(res.and_then(|p| match p {
                    IpcPayload::BoxLinksResolved(dto) => Ok(dto),
                    other => Err(format!("unexpected box_links payload: {other:?}")),
                }))
            },
        );
    }

    pub fn open_box_web_urls(&self, paths: Vec<String>) {
        self.spawn_ipc_with_timeout(
            IpcRequest::ResolveBoxWebUrls { paths },
            LONG_IPC_TIMEOUT,
            |res| {
                UiEvent::BoxWebUrlsResolved(res.and_then(|p| match p {
                    IpcPayload::BoxWebUrlsResolved(dto) => Ok(dto),
                    other => Err(format!("unexpected box_web_urls payload: {other:?}")),
                }))
            },
        );
    }

    pub fn update_transfer_settings(
        &self,
        max_upload_kbps: Option<u64>,
        max_download_kbps: Option<u64>,
        low_freq_scan_interval_secs: Option<u64>,
        pacing: Option<AdaptivePacingPolicy>,
    ) {
        self.spawn_ipc(
            IpcRequest::UpdateTransferSettings {
                max_upload_kbps,
                max_download_kbps,
                low_freq_scan_interval_secs,
                pacing,
            },
            |res| {
                UiEvent::TransferSettingsUpdated(res.and_then(|p| match p {
                    IpcPayload::TransferSettings(dto) => Ok(Box::new(dto)),
                    other => Err(format!("unexpected transfer_settings payload: {other:?}")),
                }))
            },
        );
    }

    pub fn list_unsynced_remote_folders(&self, path: String) {
        let queried_path = path.clone();
        self.spawn_ipc_with_timeout(
            IpcRequest::ListUnsyncedRemoteFolders { path },
            Duration::from_secs(60),
            move |res| UiEvent::UnsyncedRemoteFoldersLoaded {
                queried_path,
                result: res.and_then(|p| match p {
                    IpcPayload::UnsyncedRemoteFolders(dto) => Ok(dto),
                    other => Err(format!(
                        "unexpected unsynced_remote_folders payload: {other:?}"
                    )),
                }),
            },
        );
    }

    pub fn include_unsynced_remote_folder(
        &self,
        queried_path: String,
        sync_root_id: i64,
        parent_sync_mode: SyncMode,
        entry: UnsyncedRemoteFolderEntryDto,
        keep_offline: bool,
    ) {
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        let box_folder_id = entry.box_id.clone();
        self.rt.spawn(async move {
            let result: Result<(String, Option<DaemonStatus>), String> = (async {
                let child_local_path = Path::new(&queried_path)
                    .join(&entry.name)
                    .display()
                    .to_string();
                let hydrate_in_parent = keep_offline && parent_sync_mode != SyncMode::OnlineOnly;
                let inc_resp = IpcClient::send_with_timeout(
                    &sock,
                    &IpcRequest::IncludeSubtree {
                        root_id: sync_root_id,
                        rel_path_prefix: entry.rel_path_in_root.clone(),
                        box_item_id: Some(entry.box_id.clone()),
                        hydrate: hydrate_in_parent,
                    },
                    LONG_IPC_TIMEOUT,
                )
                .await
                .map_err(|e| e.to_string())?;

                let mut latest_status = match inc_resp {
                    IpcResponse::Ok(IpcPayload::Ack { status, .. }) => Some(status),
                    IpcResponse::Ok(_) => None,
                    IpcResponse::Error { code, message } => {
                        return Err(format!("[{code}] {message}"));
                    }
                };

                if parent_sync_mode == SyncMode::OnlineOnly && keep_offline {
                    let pin_resp = IpcClient::send_with_timeout(
                        &sock,
                        &IpcRequest::SetPathPinned {
                            path: child_local_path.clone(),
                            pinned: true,
                        },
                        LONG_IPC_TIMEOUT,
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                    if let IpcResponse::Error { code, message } = pin_resp {
                        return Err(format!("[{code}] {message}"));
                    }
                    if let Ok(IpcResponse::Ok(IpcPayload::Status(st))) =
                        IpcClient::send(&sock, &IpcRequest::Status).await
                    {
                        latest_status = Some(st);
                    }
                } else if parent_sync_mode != SyncMode::OnlineOnly && !keep_offline {
                    let up_resp = IpcClient::send_with_timeout(
                        &sock,
                        &IpcRequest::UpsertSyncRoot {
                            box_folder_id: entry.box_id.clone(),
                            name: entry.name.clone(),
                            sync_mode: SyncMode::OnlineOnly,
                            local_path: child_local_path.clone(),
                            local_override_path: None,
                        },
                        LONG_IPC_TIMEOUT,
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                    match up_resp {
                        IpcResponse::Ok(IpcPayload::RootUpdated { status, .. }) => {
                            latest_status = Some(status);
                        }
                        IpcResponse::Ok(_) => {}
                        IpcResponse::Error { code, message } => {
                            return Err(format!("[{code}] {message}"));
                        }
                    }
                }

                let summary = if keep_offline {
                    format!("Added `{}` on this PC (Offline).", entry.name)
                } else {
                    format!("Added `{}` as Online-Only (0 B).", entry.name)
                };
                Ok((summary, latest_status))
            })
            .await;

            let _ = tx.send(UiEvent::UnsyncedFolderIncluded {
                queried_path,
                box_folder_id,
                result,
            });
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn dismiss_move_rejection(&self, activity_id: Option<i64>) {
        self.spawn_ipc(
            IpcRequest::DismissMoveRejection { activity_id },
            map_ack_feedback,
        );
    }

    pub fn copy_rejected_move_target(&self, activity_id: i64) {
        self.spawn_ipc_with_timeout(
            IpcRequest::CopyRejectedMoveTarget { activity_id },
            LONG_IPC_TIMEOUT,
            move |res| UiEvent::MoveCopyActionFinished {
                entry_id: activity_id,
                result: extract_ack_payload(res),
            },
        );
    }

    pub fn check_for_updates(&self, manual: bool) {
        self.spawn_ipc(
            IpcRequest::CheckForUpdates {
                ignore_skipped: manual,
            },
            move |res| {
                UiEvent::UpdateStatusRefreshed(res.and_then(|p| match p {
                    IpcPayload::UpdateStatus(dto) => Ok((dto, manual)),
                    other => Err(format!("unexpected update_status payload: {other:?}")),
                }))
            },
        );
    }

    pub fn set_update_preferences(
        &self,
        auto_check_enabled: Option<bool>,
        skip_version: Option<Option<String>>,
    ) {
        self.spawn_ipc(
            IpcRequest::SetUpdatePreferences {
                auto_check_enabled,
                skip_version,
            },
            |res| {
                UiEvent::UpdateStatusRefreshed(res.and_then(|p| match p {
                    IpcPayload::UpdateStatus(dto) => Ok((dto, false)),
                    other => Err(format!("unexpected update_status payload: {other:?}")),
                }))
            },
        );
    }

    pub fn apply_self_update(&self) {
        self.spawn_ipc_with_timeout(
            IpcRequest::ApplySelfUpdate {
                relaunch_ui: true,
                appimage_path: None,
            },
            Duration::from_secs(360),
            |res| {
                UiEvent::SelfUpdateCompleted(res.and_then(|p| match p {
                    IpcPayload::SelfUpdateApplied {
                        old_version,
                        new_version,
                        appimage_path,
                        restarting_daemon,
                    } => Ok((old_version, new_version, appimage_path, restarting_daemon)),
                    other => Err(format!("unexpected self_update_applied payload: {other:?}")),
                }))
            },
        );
    }

    pub fn quit_daemon(&self) {
        self.spawn_ipc(IpcRequest::Quit, |res| {
            UiEvent::DaemonStopped(res.map(|p| match p {
                IpcPayload::Ack { message, .. } => message,
                _ => "Background sync service stopped.".to_string(),
            }))
        });
    }

    pub fn start_background_daemon(&self) {
        let launch = DetachedDaemonLaunch {
            state_root: self.paths.root().to_path_buf(),
            api_base_url: self.api_base_url.clone(),
            upload_base_url: self.upload_base_url.clone(),
            no_tray: false,
            no_notifications: false,
        };
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res = tokio::task::spawn_blocking(move || spawn_detached_daemon(&launch))
                .await
                .map_err(|e| format!("daemon launch task failed: {e}"))
                .and_then(|r| r.map_err(|e| e.to_string()));
            let _ = tx.send(UiEvent::DaemonStartRequested(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn resolve_conflict(&self, box_id: String, choice: ConflictResolutionDto) {
        let tracked_id = box_id.clone();
        self.spawn_ipc_with_timeout(
            IpcRequest::ResolveConflict { box_id, choice },
            LONG_IPC_TIMEOUT,
            move |res| UiEvent::ConflictResolved {
                box_id: tracked_id,
                result: res.map(|p| match p {
                    IpcPayload::Ack { message, status } => (message, Some(status)),
                    other => (format!("done ({other:?})"), None),
                }),
            },
        );
    }

    pub fn apply_recovery(&self, action: RecoveryAction) {
        let action = match action {
            RecoveryAction::RelinkRoot { root_id, new_path } => RecoveryAction::RelinkRoot {
                root_id,
                new_path: crate::state::expand_tilde_ui_path_default(&new_path),
            },
            other => other,
        };
        let cb_root_id = match &action {
            RecoveryAction::ApproveCircuitBreakerDeletes { sync_root_id }
            | RecoveryAction::RestoreCircuitBreakerFiles { sync_root_id }
            | RecoveryAction::SkipCircuitBreakerPaths { sync_root_id } => Some(*sync_root_id),
            _ => None,
        };
        let map_recovery = move |res| UiEvent::RecoveryActionFinished {
            sync_root_id: cb_root_id,
            result: extract_ack_payload(res),
        };
        if cb_root_id.is_some() {
            self.spawn_ipc_with_timeout(
                IpcRequest::ApplyRecovery { action },
                LONG_IPC_TIMEOUT,
                map_recovery,
            );
        } else {
            self.spawn_ipc(IpcRequest::ApplyRecovery { action }, map_recovery);
        }
    }

    pub fn refresh_hydration_status(&self) {
        self.spawn_single_flight_ipc(
            &self.hydration_poll_in_flight,
            IpcRequest::GetHydrationStatus,
            |res| {
                UiEvent::HydrationStatusUpdated(res.and_then(|p| match p {
                    IpcPayload::HydrationStatus(dto) => Ok(dto),
                    other => Err(format!("unexpected hydration_status payload: {other:?}")),
                }))
            },
        );
    }

    pub fn update_hydration_settings(
        &self,
        max_cache_bytes: u64,
        idle_evict_secs: u64,
        thumbnailer_guard_bytes: Option<u64>,
    ) {
        self.spawn_ipc(
            IpcRequest::UpdateHydrationSettings {
                max_cache_bytes,
                idle_evict_secs,
                thumbnailer_guard_bytes,
            },
            |res| {
                UiEvent::HydrationStatusUpdated(res.and_then(|p| match p {
                    IpcPayload::HydrationStatus(dto) => Ok(dto),
                    other => Err(format!("unexpected hydration_status payload: {other:?}")),
                }))
            },
        );
    }

    pub fn move_hydration_cache(&self, new_cache_dir: String) {
        let new_cache_dir = crate::state::expand_tilde_ui_path_default(&new_cache_dir);
        self.spawn_ipc_with_timeout(
            IpcRequest::MoveHydrationCache { new_cache_dir },
            LONG_IPC_TIMEOUT,
            |res| {
                UiEvent::HydrationCacheMoved(res.and_then(|p| match p {
                    IpcPayload::HydrationStatus(dto) => Ok(dto),
                    other => Err(format!("unexpected hydration_status payload: {other:?}")),
                }))
            },
        );
    }

    pub fn empty_hydration_cache(&self) {
        self.spawn_ipc(IpcRequest::EmptyHydrationCache, |res| {
            UiEvent::HydrationCacheEmptied(res.and_then(|p| match p {
                IpcPayload::HydrationCacheEmptied {
                    evicted_blocks,
                    evicted_bytes,
                    hydration,
                } => Ok((evicted_blocks, evicted_bytes, hydration)),
                other => Err(format!(
                    "unexpected hydration_cache_emptied payload: {other:?}"
                )),
            }))
        });
    }

    /// Single-flight `QueryPathBadges` with latest-paths coalescing so periodic UI polling and
    /// folder expansions never pile up concurrent badge sockets on the daemon.
    pub fn query_path_badges(&self, paths: Vec<String>) {
        if paths.is_empty() {
            return;
        }
        {
            let mut slot = self
                .pending_badge_paths
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *slot = Some(paths);
        }
        if self.badges_poll_in_flight.swap(true, Ordering::AcqRel) {
            return;
        }
        let flag = Arc::clone(&self.badges_poll_in_flight);
        let pending = Arc::clone(&self.pending_badge_paths);
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let mut _reset_guard = Some(AtomicBoolResetGuard {
                flag: Arc::clone(&flag),
            });
            loop {
                let next_paths = {
                    let mut slot = pending.lock().unwrap_or_else(|e| e.into_inner());
                    slot.take()
                };
                let Some(batch) = next_paths else {
                    // Drop the guard to release `flag`, then re-check once to avoid a lost wakeup.
                    _reset_guard.take();
                    let has_more = pending.lock().unwrap_or_else(|e| e.into_inner()).is_some();
                    if has_more && !flag.swap(true, Ordering::AcqRel) {
                        _reset_guard = Some(AtomicBoolResetGuard {
                            flag: Arc::clone(&flag),
                        });
                        continue;
                    }
                    break;
                };
                let res = match IpcClient::send_with_timeout(
                    &sock,
                    &IpcRequest::QueryPathBadges { paths: batch },
                    Duration::from_secs(10),
                )
                .await
                {
                    Ok(IpcResponse::Ok(IpcPayload::PathBadges(entries))) => Ok(entries),
                    Ok(IpcResponse::Ok(other)) => {
                        Err(format!("unexpected path_badges payload: {other:?}"))
                    }
                    Ok(IpcResponse::Error { code, message }) => Err(format!("[{code}] {message}")),
                    Err(err) => Err(err.to_string()),
                };
                let _ = tx.send(UiEvent::PathBadgesUpdated(res));
                if let Some(ctx) = ctx_cell.get() {
                    ctx.request_repaint();
                }
            }
        });
    }

    pub fn refresh_badges_status(&self) {
        self.spawn_ipc(IpcRequest::GetBadgesStatus, |res| {
            UiEvent::BadgesStatusUpdated(res.and_then(|p| match p {
                IpcPayload::BadgesStatus(dto) => Ok(dto),
                other => Err(format!("unexpected badges_status payload: {other:?}")),
            }))
        });
    }

    pub fn set_file_manager_badges(&self, enabled: bool) {
        self.spawn_ipc_with_timeout(
            IpcRequest::SetFileManagerBadges { enabled },
            Duration::from_secs(120),
            move |res| {
                UiEvent::BadgesToggled(res.and_then(|p| match p {
                    IpcPayload::BadgesStatus(dto) => Ok((enabled, dto)),
                    other => Err(format!("unexpected badges_status payload: {other:?}")),
                }))
            },
        );
    }

    fn spawn_adoption_job(&self, start_req: IpcRequest, kind: AdoptionJobKind) {
        // Advance `adoption_gen` BEFORE signalling the prior poller so the superseded task
        // immediately observes the newer generation and never emits stale error/cancel events.
        let gen = self.adoption_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let (stop_tx, mut stop_rx) = watch::channel(false);
        {
            let mut guard = self
                .adoption_poll_cancel_tx
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some((_, prev_tx)) = guard.replace((gen, stop_tx)) {
                let _ = prev_tx.send(true);
            }
        }

        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        let cancel_slot = Arc::clone(&self.adoption_poll_cancel_tx);
        let active_scan_slot = Arc::clone(&self.active_scan_job_id);
        let adoption_gen_arc = Arc::clone(&self.adoption_gen);

        let notify = |ctx_cell: &Arc<OnceLock<egui::Context>>| {
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        };

        self.rt.spawn(async move {
            let is_current = |stop_rx: &watch::Receiver<bool>| {
                !*stop_rx.borrow() && adoption_gen_arc.load(Ordering::SeqCst) == gen
            };
            let emit_err = |msg: String, stop_rx: &watch::Receiver<bool>| {
                if !is_current(stop_rx) {
                    return;
                }
                let ev = match kind {
                    AdoptionJobKind::Scan => UiEvent::AdoptionPreviewLoaded(Err(msg)),
                    AdoptionJobKind::Execute => UiEvent::AdoptionCompleted(Err(msg)),
                };
                let _ = tx.send(ev);
                notify(&ctx_cell);
            };

            let start_resp = match IpcClient::send(&sock, &start_req).await {
                Ok(IpcResponse::Ok(IpcPayload::AdoptionJob(state))) => *state,
                Ok(IpcResponse::Error { code, message }) => {
                    emit_err(format!("[{code}] {message}"), &stop_rx);
                    return;
                }
                Ok(IpcResponse::Ok(other)) => {
                    emit_err(
                        format!("unexpected adoption_job payload: {other:?}"),
                        &stop_rx,
                    );
                    return;
                }
                Err(err) => {
                    emit_err(err.to_string(), &stop_rx);
                    return;
                }
            };

            let job_id = start_resp.job_id().to_string();
            if !is_current(&stop_rx) {
                if kind == AdoptionJobKind::Scan {
                    let _ = IpcClient::send(
                        &sock,
                        &IpcRequest::CancelAdoptionJob {
                            job_id: job_id.clone(),
                        },
                    )
                    .await;
                }
                return;
            }
            if kind == AdoptionJobKind::Scan {
                let mut g = active_scan_slot.lock().unwrap_or_else(|e| e.into_inner());
                *g = Some(job_id.clone());
            }

            let clear_active_scan = || {
                if kind == AdoptionJobKind::Scan {
                    let mut g = active_scan_slot.lock().unwrap_or_else(|e| e.into_inner());
                    if g.as_deref() == Some(job_id.as_str()) {
                        *g = None;
                    }
                }
            };

            let mut current = start_resp;
            let mut consecutive_poll_errors: u8 = 0;
            loop {
                if !is_current(&stop_rx) {
                    clear_active_scan();
                    break;
                }
                match &current {
                    AdoptionJobState::Running {
                        job_id: jid,
                        kind: jkind,
                        progress,
                    } => {
                        let _ = tx.send(UiEvent::AdoptionJobProgress {
                            job_id: jid.clone(),
                            kind: *jkind,
                            progress: progress.clone(),
                        });
                        notify(&ctx_cell);
                    }
                    AdoptionJobState::ScanCompleted { preview, .. } => {
                        clear_active_scan();
                        let _ = tx.send(UiEvent::AdoptionPreviewLoaded(Ok(preview.clone())));
                        notify(&ctx_cell);
                        break;
                    }
                    AdoptionJobState::ExecuteCompleted { report, status, .. } => {
                        let _ = tx.send(UiEvent::AdoptionCompleted(Ok((
                            report.clone(),
                            Box::new(status.clone()),
                        ))));
                        notify(&ctx_cell);
                        break;
                    }
                    AdoptionJobState::Failed { code, message, .. } => {
                        clear_active_scan();
                        emit_err(format!("[{code}] {message}"), &stop_rx);
                        break;
                    }
                    AdoptionJobState::Cancelled { kind: jkind, .. } => {
                        clear_active_scan();
                        let _ = tx.send(UiEvent::AdoptionJobCancelled { kind: *jkind });
                        notify(&ctx_cell);
                        break;
                    }
                }

                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => {
                        if !is_current(&stop_rx) {
                            clear_active_scan();
                            break;
                        }
                    }
                    _ = tokio::time::sleep(ADOPTION_POLL_INTERVAL) => {}
                }

                match IpcClient::send(
                    &sock,
                    &IpcRequest::GetAdoptionJob {
                        job_id: Some(job_id.clone()),
                    },
                )
                .await
                {
                    Ok(IpcResponse::Ok(IpcPayload::AdoptionJob(state))) => {
                        consecutive_poll_errors = 0;
                        current = *state;
                    }
                    Ok(IpcResponse::Error { code, message }) => {
                        clear_active_scan();
                        emit_err(format!("[{code}] {message}"), &stop_rx);
                        break;
                    }
                    Ok(IpcResponse::Ok(other)) => {
                        clear_active_scan();
                        emit_err(
                            format!("unexpected adoption poll payload: {other:?}"),
                            &stop_rx,
                        );
                        break;
                    }
                    Err(err) => {
                        consecutive_poll_errors = consecutive_poll_errors.saturating_add(1);
                        if consecutive_poll_errors <= 1 {
                            continue;
                        }
                        clear_active_scan();
                        emit_err(err.to_string(), &stop_rx);
                        break;
                    }
                }
            }

            let mut guard = cancel_slot.lock().unwrap_or_else(|e| e.into_inner());
            if guard.as_ref().is_some_and(|(g, _)| *g == gen) {
                *guard = None;
            }
        });
    }

    pub fn scan_adoption(
        &self,
        local_dir: String,
        box_folder_id: String,
        options: AdoptionScanOptions,
    ) {
        let local_dir = crate::state::expand_tilde_ui_path_default(&local_dir);
        self.spawn_adoption_job(
            IpcRequest::StartAdoptionScan {
                local_dir,
                box_folder_id,
                options,
            },
            AdoptionJobKind::Scan,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute_adoption(
        &self,
        local_dir: String,
        box_folder_id: String,
        root_name: Option<String>,
        sync_mode: SyncMode,
        local_override_path: Option<String>,
        options: AdoptionScanOptions,
        plan: AdoptionPlan,
        reuse_cached_preview: bool,
    ) {
        let local_dir = crate::state::expand_tilde_ui_path_default(&local_dir);
        let local_override_path = local_override_path
            .as_deref()
            .map(crate::state::expand_tilde_ui_path_default);
        self.spawn_adoption_job(
            IpcRequest::StartAdoptionExecute {
                local_dir,
                box_folder_id,
                root_name,
                sync_mode,
                local_override_path,
                options,
                plan,
                reuse_cached_preview,
            },
            AdoptionJobKind::Execute,
        );
    }

    /// Stops any in-flight scan poller and cancels an active daemon scan (even if `StartAdoptionScan`
    /// has not returned its `job_id` yet).
    pub fn cancel_active_adoption_scan(&self, known_job_id: Option<String>) {
        self.stop_adoption_poller();
        let resolved_id = known_job_id.or_else(|| {
            self.active_scan_job_id
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
        });
        if let Some(job_id) = resolved_id {
            self.cancel_adoption_job(job_id, AdoptionJobKind::Scan);
        } else {
            let _ = self.tx.send(UiEvent::AdoptionJobCancelled {
                kind: AdoptionJobKind::Scan,
            });
            if let Some(ctx) = self.egui_ctx.get() {
                ctx.request_repaint();
            }
        }
    }

    /// Quietly releases a completed scan's cached daemon preview when the user dismisses the wizard
    /// without executing, freeing daemon RAM immediately without flashing a cancel banner.
    pub fn discard_adoption_preview(&self, job_id: String) {
        let sock = self.paths.socket_path();
        self.rt.spawn(async move {
            let _ = IpcClient::send(&sock, &IpcRequest::CancelAdoptionJob { job_id }).await;
        });
    }

    pub fn cancel_adoption_job(&self, job_id: String, kind: AdoptionJobKind) {
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        let active_scan_slot = Arc::clone(&self.active_scan_job_id);
        let is_scan = kind == AdoptionJobKind::Scan;
        if is_scan {
            self.stop_adoption_poller();
        }
        self.rt.spawn(async move {
            let res = IpcClient::send(
                &sock,
                &IpcRequest::CancelAdoptionJob {
                    job_id: job_id.clone(),
                },
            )
            .await;
            if is_scan {
                let mut g = active_scan_slot.lock().unwrap_or_else(|e| e.into_inner());
                if g.as_deref() == Some(job_id.as_str()) {
                    *g = None;
                }
            }
            match res {
                Ok(IpcResponse::Ok(IpcPayload::AdoptionJob(state))) => match *state {
                    AdoptionJobState::Cancelled { kind: jkind, .. } => {
                        let _ = tx.send(UiEvent::AdoptionJobCancelled { kind: jkind });
                    }
                    AdoptionJobState::ScanCompleted { preview, .. } => {
                        let _ = tx.send(UiEvent::AdoptionPreviewLoaded(Ok(preview)));
                    }
                    AdoptionJobState::ExecuteCompleted { report, status, .. } => {
                        let _ = tx.send(UiEvent::AdoptionCompleted(Ok((report, Box::new(status)))));
                    }
                    _ => {
                        let _ = tx.send(UiEvent::AdoptionJobCancelled { kind });
                    }
                },
                Ok(IpcResponse::Error { code, .. }) if code == "job_not_found" => {
                    let _ = tx.send(UiEvent::AdoptionJobCancelled { kind });
                }
                Ok(IpcResponse::Error { code, message }) => {
                    let _ = tx.send(UiEvent::AdoptionCancelFailed(format!("[{code}] {message}")));
                }
                Ok(IpcResponse::Ok(_)) => {
                    let _ = tx.send(UiEvent::AdoptionJobCancelled { kind });
                }
                Err(err) => {
                    let _ = tx.send(UiEvent::AdoptionCancelFailed(err.to_string()));
                }
            }
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn rename_online_only_root(
        &self,
        root_or_path: String,
        new_name: String,
        new_parent_path: Option<String>,
    ) {
        let new_parent_path = new_parent_path
            .as_deref()
            .map(crate::state::expand_tilde_ui_path_default);
        self.spawn_ipc_with_timeout(
            IpcRequest::RenameOnlineOnlyRoot {
                root_or_path,
                new_name,
                new_parent_path,
            },
            LONG_IPC_TIMEOUT,
            |res| {
                UiEvent::OnlineOnlyRootRenamed(res.and_then(|p| match p {
                    IpcPayload::RootUpdated { root, status } => Ok((root, status)),
                    other => Err(format!("unexpected root_updated payload: {other:?}")),
                }))
            },
        );
    }

    pub fn pick_directory(&self, target: DirPickTarget, initial_dir: PathBuf) {
        if self.dir_picker_in_flight.swap(true, Ordering::AcqRel) {
            return;
        }
        let flag = Arc::clone(&self.dir_picker_in_flight);
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        let state_root = self.paths.root().to_path_buf();
        std::thread::spawn(move || {
            let _reset_guard = AtomicBoolResetGuard { flag };
            let outcome = run_native_dir_picker(&initial_dir, &state_root);
            let _ = tx.send(UiEvent::DirectoryPicked {
                target,
                outcome,
                initial_dir,
            });
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn refresh_ignore_rules(&self) {
        let sock = self.paths.socket_path();
        let paths = self.paths.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res = match IpcClient::send(&sock, &IpcRequest::GetIgnoreRules).await {
                Ok(IpcResponse::Ok(IpcPayload::IgnoreRules(snap))) => Ok(snap),
                Ok(IpcResponse::Ok(other)) => {
                    Err(format!("unexpected ignore_rules payload: {other:?}"))
                }
                Ok(IpcResponse::Error { code, message }) => Err(format!("[{code}] {message}")),
                Err(err) => {
                    let err_str = err.to_string();
                    if crate::state::is_daemon_socket_down_error(&err_str) {
                        tokio::task::spawn_blocking(move || {
                            paths.ensure_dirs().map_err(|e| e.to_string())?;
                            let store =
                                StateStore::open_in_app_paths(&paths).map_err(|e| e.to_string())?;
                            build_ignore_rules_snapshot(&store).map_err(|e| e.to_string())
                        })
                        .await
                        .map_err(|e| format!("offline ignore load task failed: {e}"))
                        .and_then(|r| r)
                    } else {
                        Err(err_str)
                    }
                }
            };
            let _ = tx.send(UiEvent::IgnoreRulesLoaded(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn update_ignore_rules(&self, mutation: IgnoreRuleMutation) {
        let clear_draft = matches!(
            mutation,
            IgnoreRuleMutation::AddGlobalRule { .. } | IgnoreRuleMutation::AddRootRule { .. }
        );
        let sock = self.paths.socket_path();
        let paths = self.paths.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        let base_retry_delay = (self.sync_busy_retry_delay / 5)
            .clamp(Duration::from_millis(20), Duration::from_millis(350));
        self.rt.spawn(async move {
            let mut result: Option<Result<Box<IgnoreRulesUpdateResultDto>, String>> = None;
            let mut socket_down_seen = false;
            for attempt in 0..=MAX_SYNC_BUSY_RETRIES {
                let req = IpcRequest::UpdateIgnoreRules {
                    mutation: mutation.clone(),
                };
                match IpcClient::send(&sock, &req).await {
                    Ok(IpcResponse::Ok(IpcPayload::IgnoreRulesUpdated(out))) => {
                        result = Some(Ok(out));
                        break;
                    }
                    Ok(IpcResponse::Ok(other)) => {
                        result = Some(Err(format!(
                            "unexpected ignore_rules_updated payload: {other:?}"
                        )));
                        break;
                    }
                    Ok(IpcResponse::Error { code, message }) => {
                        if code == "sync_busy" && attempt < MAX_SYNC_BUSY_RETRIES {
                            tokio::time::sleep(base_retry_delay * ((attempt as u32) + 1)).await;
                            continue;
                        }
                        result = Some(Err(format!("[{code}] {message}")));
                        break;
                    }
                    Err(err) => {
                        let err_str = err.to_string();
                        if crate::state::is_daemon_socket_down_error(&err_str) {
                            socket_down_seen = true;
                            if attempt < MAX_SYNC_BUSY_RETRIES {
                                tokio::time::sleep(base_retry_delay * ((attempt as u32) + 1)).await;
                                continue;
                            }
                            break;
                        }
                        result = Some(Err(err_str));
                        break;
                    }
                }
            }

            let final_res = match result {
                Some(r) => r,
                None if socket_down_seen => tokio::task::spawn_blocking(move || {
                    paths.ensure_dirs().map_err(|e| e.to_string())?;
                    let store = StateStore::open_in_app_paths(&paths).map_err(|e| e.to_string())?;
                    let mut out = apply_offline_ignore_mutation(&store, mutation)?;
                    out.message.push_str(
                        " (saved directly — background sync will pick up changes automatically)",
                    );
                    Ok(Box::new(out))
                })
                .await
                .map_err(|e| format!("offline ignore update task failed: {e}"))
                .and_then(|r| r),
                None => Err("Could not reach background sync service.".to_string()),
            };

            let _ = tx.send(UiEvent::IgnoreRulesUpdated {
                clear_draft,
                result: final_res,
            });
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn preview_ignore_draft(&self, scope_root_id: Option<i64>, draft_pattern: String) {
        let seq = self.ignore_draft_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let gen_arc = Arc::clone(&self.ignore_draft_gen);
        let sock = self.paths.socket_path();
        let paths = self.paths.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        let req = IpcRequest::TestIgnorePath {
            root_id: scope_root_id,
            sample_path: String::new(),
            is_dir: false,
            draft_pattern: Some(draft_pattern.clone()),
            draft_root_id: scope_root_id,
        };
        self.rt.spawn(async move {
            let res = match IpcClient::send(&sock, &req).await {
                Ok(IpcResponse::Ok(IpcPayload::IgnorePathTested(out))) => Ok(out),
                Ok(IpcResponse::Ok(other)) => {
                    Err(format!("unexpected ignore_path_tested payload: {other:?}"))
                }
                Ok(IpcResponse::Error { code, message }) => Err(format!("[{code}] {message}")),
                Err(err) => {
                    let err_str = err.to_string();
                    if crate::state::is_daemon_socket_down_error(&err_str) {
                        tokio::task::spawn_blocking(move || {
                            paths.ensure_dirs().map_err(|e| e.to_string())?;
                            let store =
                                StateStore::open_in_app_paths(&paths).map_err(|e| e.to_string())?;
                            evaluate_ignore_path_test(
                                &store,
                                scope_root_id,
                                "",
                                false,
                                Some(&draft_pattern),
                                scope_root_id,
                            )
                            .map(Box::new)
                        })
                        .await
                        .map_err(|e| format!("offline ignore preview task failed: {e}"))
                        .and_then(|r| r)
                    } else {
                        Err(err_str)
                    }
                }
            };
            if gen_arc.load(Ordering::SeqCst) == seq {
                let _ = tx.send(UiEvent::IgnoreDraftPreviewed(res));
                if let Some(ctx) = ctx_cell.get() {
                    ctx.request_repaint();
                }
            }
        });
    }

    pub fn test_ignore_path(
        &self,
        root_id: Option<i64>,
        sample_path: String,
        is_dir: bool,
        draft_pattern: Option<String>,
        draft_root_id: Option<i64>,
    ) {
        let seq = self.ignore_test_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let gen_arc = Arc::clone(&self.ignore_test_gen);
        let sock = self.paths.socket_path();
        let paths = self.paths.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        let req = IpcRequest::TestIgnorePath {
            root_id,
            sample_path: sample_path.clone(),
            is_dir,
            draft_pattern: draft_pattern.clone(),
            draft_root_id,
        };
        self.rt.spawn(async move {
            let res = match IpcClient::send(&sock, &req).await {
                Ok(IpcResponse::Ok(IpcPayload::IgnorePathTested(out))) => Ok(out),
                Ok(IpcResponse::Ok(other)) => {
                    Err(format!("unexpected ignore_path_tested payload: {other:?}"))
                }
                Ok(IpcResponse::Error { code, message }) => Err(format!("[{code}] {message}")),
                Err(err) => {
                    let err_str = err.to_string();
                    if crate::state::is_daemon_socket_down_error(&err_str) {
                        tokio::task::spawn_blocking(move || {
                            paths.ensure_dirs().map_err(|e| e.to_string())?;
                            let store =
                                StateStore::open_in_app_paths(&paths).map_err(|e| e.to_string())?;
                            evaluate_ignore_path_test(
                                &store,
                                root_id,
                                &sample_path,
                                is_dir,
                                draft_pattern.as_deref(),
                                draft_root_id,
                            )
                            .map(Box::new)
                        })
                        .await
                        .map_err(|e| format!("offline ignore test task failed: {e}"))
                        .and_then(|r| r)
                    } else {
                        Err(err_str)
                    }
                }
            };
            if gen_arc.load(Ordering::SeqCst) == seq {
                let _ = tx.send(UiEvent::IgnorePathTested(res));
                if let Some(ctx) = ctx_cell.get() {
                    ctx.request_repaint();
                }
            }
        });
    }

    pub fn analyze_noisy_folders(&self, root_id: Option<i64>, limit: usize) {
        let sock = self.paths.socket_path();
        let paths = self.paths.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res =
                match IpcClient::send(&sock, &IpcRequest::AnalyzeNoisyFolders { root_id, limit })
                    .await
                {
                    Ok(IpcResponse::Ok(IpcPayload::NoisyFolders(dto))) => Ok(dto),
                    Ok(IpcResponse::Ok(other)) => {
                        Err(format!("unexpected noisy_folders payload: {other:?}"))
                    }
                    Ok(IpcResponse::Error { code, message }) => Err(format!("[{code}] {message}")),
                    Err(err) => {
                        let err_str = err.to_string();
                        if crate::state::is_daemon_socket_down_error(&err_str) {
                            let capped = limit.clamp(1, 100);
                            tokio::task::spawn_blocking(move || {
                                paths.ensure_dirs().map_err(|e| e.to_string())?;
                                let store = StateStore::open_in_app_paths(&paths)
                                    .map_err(|e| e.to_string())?;
                                let candidates = store
                                    .analyze_noisy_folders(root_id, capped)
                                    .map_err(|e| e.to_string())?;
                                Ok(NoisyFolderAdvisorDto {
                                    target_root_id: root_id,
                                    candidates,
                                })
                            })
                            .await
                            .map_err(|e| format!("offline noisy folder analysis failed: {e}"))
                            .and_then(|r| r)
                        } else {
                            Err(err_str)
                        }
                    }
                };
            let _ = tx.send(UiEvent::NoisyFoldersAnalyzed(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    /// Loads the host CJK fallback font on a background thread once CJK text is observed in the UI.
    pub fn load_cjk_font_async(&self) {
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn_blocking(move || {
            let bytes = crate::fonts::load_cjk_fallback_font();
            let _ = tx.send(UiEvent::CjkFontLoaded(bytes));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    /// Probes whether `path` exists as a directory and contains non-ignored user files/folders off
    /// the UI thread so render frames never invoke synchronous `std::fs` metadata or `read_dir`.
    pub fn probe_dir_non_empty(&self, path: PathBuf) {
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn_blocking(move || {
            let exists_dir = path.is_dir();
            let non_empty = if exists_dir {
                crate::state::dir_has_non_ignored_entries(&path)
            } else {
                false
            };
            let _ = tx.send(UiEvent::DirNonEmptyProbed {
                path,
                exists_dir,
                non_empty,
            });
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    /// Loads optional `/var/lib/openboxsync/public-status.json` off the UI thread so Settings
    /// never performs synchronous disk I/O during frame rendering.
    pub fn refresh_system_backup_status(&self) {
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn_blocking(move || {
            let status_path = std::env::var_os("OPENBOXSYNC_SYSTEM_STATUS_PATH")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    PathBuf::from(openboxsync_core::paths::DEFAULT_SYSTEM_STATE_ROOT)
                        .join(openboxsync_core::paths::PUBLIC_SYSTEM_STATUS_FILENAME)
                });
            let fresh =
                openboxsync_core::service::SystemBackupPublicStatus::load_from_path(&status_path);
            let _ = tx.send(UiEvent::SystemBackupStatusLoaded(fresh));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn refresh_alert_email_status(&self) {
        let sock = self.paths.socket_path();
        let paths = self.paths.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res = match IpcClient::send(&sock, &IpcRequest::GetAlertEmailStatus).await {
                Ok(IpcResponse::Ok(IpcPayload::AlertEmailStatus(dto))) => Ok(dto),
                Ok(IpcResponse::Error { message, .. }) => Err(message),
                Ok(other) => Err(format!("Unexpected response: {other:?}")),
                Err(_) => {
                    // Offline fallback when daemon is briefly restarting.
                    tokio::task::spawn_blocking(move || {
                        let store = openboxsync_core::db::StateStore::open_in_app_paths(&paths)
                            .map_err(|e| e.to_string())?;
                        Ok(Box::new(
                            openboxsync_core::alerts::build_alert_email_status_dto(
                                &paths,
                                &store,
                                false,
                                None,
                                chrono::Utc::now(),
                            ),
                        ))
                    })
                    .await
                    .unwrap_or_else(|e| Err(e.to_string()))
                }
            };
            let _ = tx.send(UiEvent::AlertEmailStatusLoaded(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn configure_alert_email(
        &self,
        config: openboxsync_core::alerts::AlertEmailConfigureRequest,
        send_code_after: bool,
    ) {
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res = match IpcClient::send_with_timeout(
                &sock,
                &IpcRequest::ConfigureAlertEmail {
                    config: Box::new(config),
                },
                LONG_IPC_TIMEOUT,
            )
            .await
            {
                Ok(IpcResponse::Ok(IpcPayload::AlertEmailStatus(dto))) => Ok(dto),
                Ok(IpcResponse::Error { message, .. }) => Err(message),
                Ok(other) => Err(format!("Unexpected response: {other:?}")),
                Err(e) => Err(e.to_string()),
            };
            let _ = tx.send(UiEvent::AlertEmailConfigured {
                send_code_after,
                result: res,
            });
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn send_alert_verification_code(&self, recipient: Option<String>) {
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res = match IpcClient::send_with_timeout(
                &sock,
                &IpcRequest::SendAlertVerificationCode { recipient },
                LONG_IPC_TIMEOUT,
            )
            .await
            {
                Ok(IpcResponse::Ok(IpcPayload::AlertVerificationSent { message, .. })) => {
                    Ok(message)
                }
                Ok(IpcResponse::Error { message, .. }) => Err(message),
                Ok(other) => Err(format!("Unexpected response: {other:?}")),
                Err(e) => Err(e.to_string()),
            };
            let _ = tx.send(UiEvent::AlertVerificationSent(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn verify_alert_email_code(&self, recipient: Option<String>, code: String) {
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res =
                match IpcClient::send(&sock, &IpcRequest::VerifyAlertEmailCode { recipient, code })
                    .await
                {
                    Ok(IpcResponse::Ok(IpcPayload::AlertEmailStatus(dto))) => Ok(dto),
                    Ok(IpcResponse::Error { message, .. }) => Err(message),
                    Ok(other) => Err(format!("Unexpected response: {other:?}")),
                    Err(e) => Err(e.to_string()),
                };
            let _ = tx.send(UiEvent::AlertCodeVerified(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn send_test_alert_email(&self) {
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res = match IpcClient::send_with_timeout(
                &sock,
                &IpcRequest::SendTestAlertEmail,
                LONG_IPC_TIMEOUT,
            )
            .await
            {
                Ok(IpcResponse::Ok(IpcPayload::Ack { message, .. })) => Ok(message),
                Ok(IpcResponse::Error { message, .. }) => Err(message),
                Ok(other) => Err(format!("Unexpected response: {other:?}")),
                Err(e) => Err(e.to_string()),
            };
            let _ = tx.send(UiEvent::AlertTestEmailSent(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn send_backup_report_now(&self) {
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res = match IpcClient::send_with_timeout(
                &sock,
                &IpcRequest::SendBackupReport,
                LONG_IPC_TIMEOUT,
            )
            .await
            {
                Ok(IpcResponse::Ok(IpcPayload::BackupReportSent { message, .. })) => Ok(message),
                Ok(IpcResponse::Error { message, .. }) => Err(message),
                Ok(other) => Err(format!("Unexpected response: {other:?}")),
                Err(e) => Err(e.to_string()),
            };
            let _ = tx.send(UiEvent::AlertTestEmailSent(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn update_weekly_report_schedule(
        &self,
        schedule: openboxsync_core::alerts::WeeklyReportSchedule,
    ) {
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res = match IpcClient::send_with_timeout(
                &sock,
                &IpcRequest::UpdateWeeklyReportSchedule { schedule },
                LONG_IPC_TIMEOUT,
            )
            .await
            {
                Ok(IpcResponse::Ok(IpcPayload::AlertEmailStatus(dto))) => Ok(dto),
                Ok(IpcResponse::Error { message, .. }) => Err(message),
                Ok(other) => Err(format!("Unexpected response: {other:?}")),
                Err(e) => Err(e.to_string()),
            };
            let _ = tx.send(UiEvent::AlertEmailConfigured {
                send_code_after: false,
                result: res,
            });
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn list_alert_incidents(&self, include_resolved: bool, limit: usize) {
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res = match IpcClient::send(
                &sock,
                &IpcRequest::ListAlertIncidents {
                    include_resolved,
                    limit,
                },
            )
            .await
            {
                Ok(IpcResponse::Ok(IpcPayload::AlertIncidents(list))) => Ok(list),
                Ok(IpcResponse::Error { message, .. }) => Err(message),
                Ok(other) => Err(format!("Unexpected response: {other:?}")),
                Err(e) => Err(e.to_string()),
            };
            let _ = tx.send(UiEvent::AlertIncidentsLoaded(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn ack_alert_incident(&self, incident_key: String, snooze_secs: u64) {
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res = match IpcClient::send(
                &sock,
                &IpcRequest::AckAlertIncident {
                    incident_key,
                    snooze_secs: Some(snooze_secs),
                    until_changed: false,
                },
            )
            .await
            {
                Ok(IpcResponse::Ok(IpcPayload::AlertIncidentUpdated { incident, message })) => {
                    Ok((incident, message))
                }
                Ok(IpcResponse::Error { message, .. }) => Err(message),
                Ok(other) => Err(format!("Unexpected response: {other:?}")),
                Err(e) => Err(e.to_string()),
            };
            let _ = tx.send(UiEvent::AlertIncidentAcked(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn export_config_profile(&self, dest_path: PathBuf) {
        let sock = self.paths.socket_path();
        let paths = self.paths.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let snap_res: Result<AppConfigSnapshot, String> =
                match IpcClient::send(&sock, &IpcRequest::ExportConfigSnapshot).await {
                    Ok(IpcResponse::Ok(IpcPayload::ConfigSnapshot(snap))) => Ok(*snap),
                    Ok(IpcResponse::Error { message, .. }) => Err(message),
                    Ok(other) => Err(format!("Unexpected response: {other:?}")),
                    Err(_) => tokio::task::spawn_blocking(move || {
                        let store =
                            StateStore::open_in_app_paths(&paths).map_err(|e| e.to_string())?;
                        store
                            .export_config_snapshot(&paths)
                            .map_err(|e| e.to_string())
                    })
                    .await
                    .unwrap_or_else(|e| Err(e.to_string())),
                };
            let res = match snap_res {
                Ok(snap) => {
                    let dest_clone = dest_path.clone();
                    tokio::task::spawn_blocking(move || {
                        let json = serde_json::to_vec_pretty(&snap).map_err(|e| e.to_string())?;
                        openboxsync_core::paths::write_file_atomic_preserve_dir(
                            &dest_clone,
                            &json,
                            0o600,
                        )
                        .map_err(|e| e.to_string())?;
                        Ok::<_, String>(format!(
                            "Exported non-secret profile ({} folder(s)) to {}",
                            snap.roots.len(),
                            dest_clone.display()
                        ))
                    })
                    .await
                    .unwrap_or_else(|e| Err(e.to_string()))
                }
                Err(e) => Err(e),
            };
            let _ = tx.send(UiEvent::ConfigProfileExported(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn dry_run_import_config_profile(&self, source_path: PathBuf, include_roots: bool) {
        let sock = self.paths.socket_path();
        let paths = self.paths.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        let src_str = source_path.display().to_string();
        self.rt.spawn(async move {
            let parsed = tokio::task::spawn_blocking(move || {
                let raw = std::fs::read_to_string(&source_path)
                    .map_err(|e| format!("Could not read profile file: {e}"))?;
                serde_json::from_str::<AppConfigSnapshot>(&raw)
                    .map_err(|e| format!("Invalid profile JSON: {e}"))
            })
            .await
            .unwrap_or_else(|e| Err(e.to_string()));

            let result = match parsed {
                Ok(snap) => {
                    let req_snap = snap.clone();
                    let rep_res = match IpcClient::send(
                        &sock,
                        &IpcRequest::ImportConfigSnapshot {
                            snapshot: Box::new(req_snap),
                            dry_run: true,
                            include_roots,
                        },
                    )
                    .await
                    {
                        Ok(IpcResponse::Ok(IpcPayload::ConfigImportReport(rep))) => Ok(rep),
                        Ok(IpcResponse::Error { message, .. }) => Err(message),
                        Ok(other) => Err(format!("Unexpected response: {other:?}")),
                        Err(_) => {
                            let snap_off = snap.clone();
                            tokio::task::spawn_blocking(move || {
                                let store = StateStore::open_in_app_paths(&paths)
                                    .map_err(|e| e.to_string())?;
                                store
                                    .validate_and_import_config_snapshot(
                                        &paths,
                                        &snap_off,
                                        true,
                                        include_roots,
                                    )
                                    .map(Box::new)
                                    .map_err(|e| e.to_string())
                            })
                            .await
                            .unwrap_or_else(|e| Err(e.to_string()))
                        }
                    };
                    rep_res.map(|rep| (Box::new(snap), rep))
                }
                Err(e) => Err(e),
            };
            let _ = tx.send(UiEvent::ConfigProfileDryRunReady {
                source_path: src_str,
                result,
            });
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn apply_imported_config_profile(&self, snapshot: AppConfigSnapshot, include_roots: bool) {
        let sock = self.paths.socket_path();
        let paths = self.paths.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res = match IpcClient::send(
                &sock,
                &IpcRequest::ImportConfigSnapshot {
                    snapshot: Box::new(snapshot.clone()),
                    dry_run: false,
                    include_roots,
                },
            )
            .await
            {
                Ok(IpcResponse::Ok(IpcPayload::ConfigImportReport(rep))) => Ok(rep),
                Ok(IpcResponse::Error { message, .. }) => Err(message),
                Ok(other) => Err(format!("Unexpected response: {other:?}")),
                Err(_) => tokio::task::spawn_blocking(move || {
                    let store = StateStore::open_in_app_paths(&paths).map_err(|e| e.to_string())?;
                    store
                        .validate_and_import_config_snapshot(
                            &paths,
                            &snapshot,
                            false,
                            include_roots,
                        )
                        .map(Box::new)
                        .map_err(|e| e.to_string())
                })
                .await
                .unwrap_or_else(|e| Err(e.to_string())),
            };
            let _ = tx.send(UiEvent::ConfigProfileImported(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn export_diagnostic_bundle(&self, output_path: PathBuf, include_perf: bool) {
        let sock = self.paths.socket_path();
        let paths = self.paths.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res = match IpcClient::send_with_timeout(
                &sock,
                &IpcRequest::ExportDiagnosticBundle {
                    output_path: output_path.display().to_string(),
                    include_perf,
                },
                LONG_IPC_TIMEOUT,
            )
            .await
            {
                Ok(IpcResponse::Ok(IpcPayload::DiagnosticBundleExported(rep))) => Ok(rep),
                Ok(IpcResponse::Error { message, .. }) => Err(message),
                Ok(other) => Err(format!("Unexpected response: {other:?}")),
                Err(_) => tokio::task::spawn_blocking(move || {
                    let store = StateStore::open_in_app_paths(&paths).map_err(|e| e.to_string())?;
                    openboxsync_core::diagnostics::export_diagnostic_bundle_zip(
                        &paths,
                        &store,
                        None,
                        &output_path,
                        &openboxsync_core::diagnostics::DiagnosticBundleOptions { include_perf },
                    )
                    .map_err(|e| e.to_string())
                })
                .await
                .unwrap_or_else(|e| Err(e.to_string())),
            };
            let _ = tx.send(UiEvent::DiagnosticBundleExported(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn query_activity_history(
        &self,
        filter: ActivityHistoryFilter,
        search: Option<String>,
        limit: usize,
    ) {
        let sock = self.paths.socket_path();
        let paths = self.paths.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res = match IpcClient::send(
                &sock,
                &IpcRequest::QueryActivityHistory {
                    filter,
                    search: search.clone(),
                    limit,
                },
            )
            .await
            {
                Ok(IpcResponse::Ok(IpcPayload::ActivityHistory(snap))) => Ok(snap),
                Ok(IpcResponse::Error { message, .. }) => Err(message),
                Ok(other) => Err(format!("Unexpected response: {other:?}")),
                Err(_) => tokio::task::spawn_blocking(move || {
                    let store = StateStore::open_in_app_paths(&paths).map_err(|e| e.to_string())?;
                    store
                        .query_activity_history(filter, search.as_deref(), limit)
                        .map(Box::new)
                        .map_err(|e| e.to_string())
                })
                .await
                .unwrap_or_else(|e| Err(e.to_string())),
            };
            let _ = tx.send(UiEvent::ActivityHistoryLoaded(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn retry_failed_items(&self, root_id: Option<i64>, rel_paths: Vec<String>) {
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res =
                match IpcClient::send(&sock, &IpcRequest::RetryFailedItems { root_id, rel_paths })
                    .await
                {
                    Ok(IpcResponse::Ok(IpcPayload::RetryFailedItemsResult {
                        retried_items,
                        roots_queued,
                        message,
                    })) => Ok((retried_items, roots_queued, message)),
                    Ok(IpcResponse::Error { message, .. }) => Err(message),
                    Ok(other) => Err(format!("Unexpected response: {other:?}")),
                    Err(e) => Err(e.to_string()),
                };
            let _ = tx.send(UiEvent::RetryFailedItemsCompleted(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }
}

async fn run_mutation_queue_worker(
    sock: PathBuf,
    mut rx: tokio_mpsc::UnboundedReceiver<QueuedMutationJob>,
    tx: mpsc::Sender<UiEvent>,
    ctx_cell: Arc<OnceLock<egui::Context>>,
    cancelled_ids: Arc<StdMutex<HashSet<u64>>>,
    sync_busy_retry_delay: Duration,
) {
    let notify = |ctx_cell: &Arc<OnceLock<egui::Context>>| {
        if let Some(ctx) = ctx_cell.get() {
            ctx.request_repaint();
        }
    };

    while let Some(job) = rx.recv().await {
        let is_cancelled = {
            let mut guard = cancelled_ids.lock().unwrap_or_else(|e| e.into_inner());
            guard.remove(&job.id)
        };
        if is_cancelled {
            let _ = tx.send(UiEvent::ActionJobFinished {
                id: job.id,
                outcome: Box::new(ActionJobOutcome::Cancelled),
            });
            notify(&ctx_cell);
            continue;
        }

        let _ = tx.send(UiEvent::ActionJobStarted { id: job.id });
        notify(&ctx_cell);

        let mut attempt = 0usize;
        let outcome = loop {
            let res = send_status_action_once(&sock, &job.spec).await;
            match res {
                ActionJobOutcome::Failed {
                    code: Some(ref code),
                    ..
                } if code == "sync_busy" && attempt < MAX_SYNC_BUSY_RETRIES => {
                    attempt += 1;
                    let cancelled_now = {
                        let mut guard = cancelled_ids.lock().unwrap_or_else(|e| e.into_inner());
                        guard.remove(&job.id)
                    };
                    if cancelled_now {
                        break ActionJobOutcome::Cancelled;
                    }
                    let _ = tx.send(UiEvent::ActionJobProgress {
                        id: job.id,
                        detail: format!(
                            "Waiting for background sync (retry {attempt}/{MAX_SYNC_BUSY_RETRIES})..."
                        ),
                    });
                    notify(&ctx_cell);
                    tokio::time::sleep(sync_busy_retry_delay).await;
                    let cancelled_after_sleep = {
                        let mut guard = cancelled_ids.lock().unwrap_or_else(|e| e.into_inner());
                        guard.remove(&job.id)
                    };
                    if cancelled_after_sleep {
                        break ActionJobOutcome::Cancelled;
                    }
                    continue;
                }
                other => break other,
            }
        };

        // Ensure stale cancel token (if user clicked cancel right as the job finished) is cleared.
        cancelled_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&job.id);

        let _ = tx.send(UiEvent::ActionJobFinished {
            id: job.id,
            outcome: Box::new(outcome),
        });
        notify(&ctx_cell);
    }
}

async fn send_status_action_once(sock: &Path, spec: &StatusActionSpec) -> ActionJobOutcome {
    let req = match spec {
        StatusActionSpec::MakeSubtreeOnlineOnly { path } => IpcRequest::MakeSubtreeOnlineOnly {
            path: crate::state::expand_tilde_ui_path_default(path),
        },
        StatusActionSpec::RestoreSubtreeLocal { path } => IpcRequest::RestoreSubtreeLocal {
            path: crate::state::expand_tilde_ui_path_default(path),
        },
        StatusActionSpec::DeselectSubtree {
            root_id,
            rel_path_prefix,
            dirty_policy,
            ..
        } => IpcRequest::DeselectSubtree {
            root_id: *root_id,
            rel_path_prefix: rel_path_prefix.clone(),
            dirty_policy: *dirty_policy,
        },
        StatusActionSpec::IncludeSubtree {
            root_id,
            rel_path_prefix,
            box_item_id,
            hydrate,
        } => IpcRequest::IncludeSubtree {
            root_id: *root_id,
            rel_path_prefix: rel_path_prefix.clone(),
            box_item_id: box_item_id.clone(),
            hydrate: *hydrate,
        },
        StatusActionSpec::SetPathPinned { path, pinned } => IpcRequest::SetPathPinned {
            path: crate::state::expand_tilde_ui_path_default(path),
            pinned: *pinned,
        },
        StatusActionSpec::UpsertSyncRoot {
            box_folder_id,
            name,
            sync_mode,
            local_path,
            local_override_path,
        } => IpcRequest::UpsertSyncRoot {
            box_folder_id: box_folder_id.clone(),
            name: name.clone(),
            sync_mode: *sync_mode,
            local_path: crate::state::expand_tilde_ui_path_default(local_path),
            local_override_path: local_override_path
                .as_deref()
                .map(crate::state::expand_tilde_ui_path_default),
        },
        StatusActionSpec::DeselectSyncRoot {
            root_id,
            dirty_policy,
            delete_local_files,
            ..
        } => IpcRequest::DeselectSyncRoot {
            root_id: *root_id,
            dirty_policy: *dirty_policy,
            delete_local_files: *delete_local_files,
        },
        StatusActionSpec::MoveSyncRoot {
            root_id,
            new_path,
            as_override,
            move_existing_files,
        } => IpcRequest::MoveSyncRoot {
            root_id: *root_id,
            new_path: crate::state::expand_tilde_ui_path_default(new_path),
            as_override: *as_override,
            move_existing_files: *move_existing_files,
        },
    };

    let resp = match IpcClient::send_with_timeout(sock, &req, LONG_IPC_TIMEOUT).await {
        Ok(IpcResponse::Ok(payload)) => payload,
        Ok(IpcResponse::Error { code, message }) => {
            return ActionJobOutcome::Failed {
                raw_error: format!("[{code}] {message}"),
                code: Some(code),
            };
        }
        Err(err) => {
            return ActionJobOutcome::Failed {
                code: None,
                raw_error: err.to_string(),
            };
        }
    };

    match (spec, resp) {
        (
            StatusActionSpec::MakeSubtreeOnlineOnly { path },
            IpcPayload::RootUpdated { root, status },
        ) => ActionJobOutcome::SubtreeConverted {
            path: path.clone(),
            is_restore: false,
            summary: "Online-Only (0 B)".to_string(),
            root: Box::new(root),
            status: Box::new(status),
        },
        (
            StatusActionSpec::MakeSubtreeOnlineOnly { path },
            IpcPayload::DirtyFilesBlocked {
                rel_path_prefix,
                dirty_paths,
            },
        ) => ActionJobOutcome::SubtreeDirtyBlocked {
            path: path.clone(),
            is_restore: false,
            rel_path_prefix,
            dirty_paths,
        },
        (
            StatusActionSpec::RestoreSubtreeLocal { path },
            IpcPayload::RootUpdated { root, status },
        ) => ActionJobOutcome::SubtreeConverted {
            path: path.clone(),
            is_restore: true,
            summary: format!("Restored locally in \"{}\"", root.name),
            root: Box::new(root),
            status: Box::new(status),
        },
        (
            StatusActionSpec::RestoreSubtreeLocal { path },
            IpcPayload::DirtyFilesBlocked {
                rel_path_prefix,
                dirty_paths,
            },
        ) => ActionJobOutcome::SubtreeDirtyBlocked {
            path: path.clone(),
            is_restore: true,
            rel_path_prefix,
            dirty_paths,
        },
        (StatusActionSpec::DeselectSubtree { .. }, IpcPayload::Ack { message, status }) => {
            ActionJobOutcome::DeselectDone {
                summary: message,
                status: Box::new(status),
            }
        }
        (
            StatusActionSpec::DeselectSubtree {
                root_id,
                root_name,
                rel_path_prefix,
                ..
            },
            IpcPayload::DirtyFilesBlocked { dirty_paths, .. },
        ) => ActionJobOutcome::DeselectDirtyBlocked {
            root_id: *root_id,
            root_name: root_name.clone(),
            rel_path_prefix: Some(rel_path_prefix.clone()),
            dirty_paths,
        },
        (StatusActionSpec::DeselectSyncRoot { .. }, IpcPayload::Ack { message, status }) => {
            ActionJobOutcome::DeselectDone {
                summary: message,
                status: Box::new(status),
            }
        }
        (
            StatusActionSpec::DeselectSyncRoot {
                root_id, root_name, ..
            },
            IpcPayload::DirtyFilesBlocked { dirty_paths, .. },
        ) => ActionJobOutcome::DeselectDirtyBlocked {
            root_id: *root_id,
            root_name: root_name.clone(),
            rel_path_prefix: None,
            dirty_paths,
        },
        (StatusActionSpec::IncludeSubtree { .. }, IpcPayload::Ack { message, status }) => {
            ActionJobOutcome::Ack {
                summary: message,
                status: Box::new(status),
            }
        }
        (
            StatusActionSpec::SetPathPinned { pinned, .. },
            IpcPayload::PathPinUpdated { entry, message },
        ) => {
            let summary = if *pinned {
                "Kept offline".to_string()
            } else if message.trim().is_empty() {
                "Set to Online-Only".to_string()
            } else {
                "Set to Online-Only (0 B)".to_string()
            };
            ActionJobOutcome::PinUpdated { entry, summary }
        }
        (
            StatusActionSpec::UpsertSyncRoot { .. } | StatusActionSpec::MoveSyncRoot { .. },
            IpcPayload::RootUpdated { root, status },
        ) => ActionJobOutcome::RootUpdated {
            root: Box::new(root),
            status: Box::new(status),
        },
        (_, other) => ActionJobOutcome::Failed {
            code: Some("unexpected_payload".to_string()),
            raw_error: format!("unexpected daemon payload: {other:?}"),
        },
    }
}

fn extract_ack_payload(
    res: Result<IpcPayload, String>,
) -> Result<(String, Option<DaemonStatus>), String> {
    res.and_then(|p| match p {
        IpcPayload::Ack { message, status } => Ok((message, Some(status))),
        other => Err(format!("unexpected ack payload: {other:?}")),
    })
}

fn map_ack_feedback(res: Result<IpcPayload, String>) -> UiEvent {
    UiEvent::ActionFeedback(extract_ack_payload(res))
}

async fn reload_or_probe_daemon(
    paths: &AppPaths,
    api_base: &str,
    provider: &dyn AuthProvider,
) -> Result<AuthReloadInfo, String> {
    let sock = paths.socket_path();
    match IpcClient::send(&sock, &IpcRequest::ReloadAuth).await {
        Ok(IpcResponse::Ok(IpcPayload::AuthReloaded {
            user_name,
            user_login,
            enterprise,
            status,
        })) => Ok(AuthReloadInfo {
            user_name,
            user_login,
            enterprise,
            status: Some(status),
        }),
        Ok(IpcResponse::Error { code, message }) => Err(format!("[{code}] {message}")),
        _ => {
            let token = provider.access_token().await.map_err(|e| e.to_string())?;
            let rep = probe_box_api(api_base, &token)
                .await
                .map_err(|e| e.to_string())?;
            Ok(AuthReloadInfo {
                user_name: Some(rep.user.name),
                user_login: Some(rep.user.login),
                enterprise: rep.user.enterprise.map(|e| e.name),
                status: None,
            })
        }
    }
}

/// Orders native external folder dialogs according to `$XDG_CURRENT_DESKTOP`:
/// KDE / Plasma / LXQt desktops try `kdialog` first, whereas GNOME / GTK / tiling / other
/// desktops try `zenity` first (with automatic fallback to the other if missing).
pub fn preferred_dialog_backends(xdg_current_desktop: Option<&str>) -> [DialogBackend; 2] {
    let prefers_kde = xdg_current_desktop.is_some_and(|raw| {
        raw.split(':').any(|part| {
            let low = part.trim().to_ascii_lowercase();
            low.contains("kde") || low.contains("plasma") || low.contains("lxqt")
        })
    });
    if prefers_kde {
        [DialogBackend::Kdialog, DialogBackend::Zenity]
    } else {
        [DialogBackend::Zenity, DialogBackend::Kdialog]
    }
}

pub fn run_native_dir_picker_with(
    initial_dir: &Path,
    real_home: &RealUserHome,
    state_root: &Path,
    backends: &[DialogBackend],
    kdialog_bin: &Path,
    zenity_bin: &Path,
) -> NativeDirPickOutcome {
    let start = if initial_dir.exists() {
        initial_dir.to_path_buf()
    } else if let Some(parent) = initial_dir.parent().filter(|p| p.exists()) {
        parent.to_path_buf()
    } else if real_home.path().exists() {
        real_home.path().to_path_buf()
    } else {
        PathBuf::from("/")
    };

    for backend in backends {
        let mut cmd = match backend {
            DialogBackend::Kdialog => {
                let mut c = std::process::Command::new(kdialog_bin);
                c.arg("--getexistingdirectory").arg(&start);
                c
            }
            DialogBackend::Zenity => {
                let mut c = std::process::Command::new(zenity_bin);
                c.args(["--file-selection", "--directory"])
                    .arg(format!("--filename={}/", start.display()));
                c
            }
        };
        sanitize_host_command_env(&mut cmd, real_home, Some(state_root));

        let Ok(out) = cmd.output() else {
            continue;
        };

        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            return if s.is_empty() {
                NativeDirPickOutcome::Cancelled
            } else {
                NativeDirPickOutcome::Selected(PathBuf::from(s))
            };
        }

        // Exit codes >= 125 or signal termination indicate the dialog helper failed to launch
        // (e.g. missing library/display); exit code 1/5 indicates the user clicked Cancel.
        match out.status.code() {
            Some(code) if code < 125 => return NativeDirPickOutcome::Cancelled,
            _ => continue,
        }
    }

    NativeDirPickOutcome::Unavailable
}

fn run_native_dir_picker(initial_dir: &Path, state_root: &Path) -> NativeDirPickOutcome {
    if let Some(platform_res) = openboxsync_core::platform::open_native_directory_picker_platform(
        "Select Sync Folder — OpenBoxSync",
        Some(initial_dir),
    ) {
        return match platform_res {
            Ok(Some(path)) => NativeDirPickOutcome::Selected(path),
            Ok(None) => NativeDirPickOutcome::Cancelled,
            Err(_) => NativeDirPickOutcome::Unavailable,
        };
    }

    let Ok(real_home) = RealUserHome::resolve() else {
        return NativeDirPickOutcome::Unavailable;
    };
    let xdg_desktop = std::env::var("XDG_CURRENT_DESKTOP").ok();
    let backends = preferred_dialog_backends(xdg_desktop.as_deref());
    run_native_dir_picker_with(
        initial_dir,
        &real_home,
        state_root,
        &backends,
        Path::new("kdialog"),
        Path::new("zenity"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener as StdTcpListener;

    #[test]
    fn test_ipc_bridge_cancel_auth_login_releases_loopback_port_immediately() {
        let probe_sock = StdTcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = probe_sock.local_addr().unwrap().port();
        drop(probe_sock);

        let home_dir = std::env::temp_dir().join(format!(
            "boxsync-ui-cancel-test-{}-{}",
            std::process::id(),
            port
        ));
        let _ = std::fs::remove_dir_all(&home_dir);
        let paths = AppPaths::from_root(&home_dir);
        let bridge = IpcBridge::new(paths, "http://127.0.0.1:1".to_string()).unwrap();

        assert!(!bridge.cancel_auth_login());

        bridge.start_native_oauth_login_with_options(
            "cid-test".to_string(),
            "csec-test".to_string(),
            format!("http://127.0.0.1:{port}/callback"),
            Duration::from_secs(60),
            false,
        );

        let mut got_url = false;
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            if let Some(ev) = bridge.try_recv() {
                if matches!(ev, UiEvent::AuthUrlGenerated(_)) {
                    got_url = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(got_url, "expected AuthUrlGenerated once listener bound");

        assert!(bridge.cancel_auth_login());

        let mut got_cancelled = false;
        let cancel_deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < cancel_deadline {
            if let Some(ev) = bridge.try_recv() {
                if matches!(ev, UiEvent::AuthFlowCancelled) {
                    got_cancelled = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            got_cancelled,
            "expected AuthFlowCancelled after cancel_auth_login"
        );

        let rebound = StdTcpListener::bind(("127.0.0.1", port))
            .expect("loopback OAuth port must be released immediately after cancel");
        drop(rebound);
        let _ = std::fs::remove_dir_all(&home_dir);
    }

    #[test]
    fn test_preferred_dialog_backends_orders_by_xdg_current_desktop() {
        assert_eq!(
            preferred_dialog_backends(Some("KDE")),
            [DialogBackend::Kdialog, DialogBackend::Zenity]
        );
        assert_eq!(
            preferred_dialog_backends(Some("plasma")),
            [DialogBackend::Kdialog, DialogBackend::Zenity]
        );
        assert_eq!(
            preferred_dialog_backends(Some("LXQt")),
            [DialogBackend::Kdialog, DialogBackend::Zenity]
        );
        assert_eq!(
            preferred_dialog_backends(Some("ubuntu:GNOME")),
            [DialogBackend::Zenity, DialogBackend::Kdialog]
        );
        assert_eq!(
            preferred_dialog_backends(Some("XFCE")),
            [DialogBackend::Zenity, DialogBackend::Kdialog]
        );
        assert_eq!(
            preferred_dialog_backends(None),
            [DialogBackend::Zenity, DialogBackend::Kdialog]
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_run_native_dir_picker_with_sanitizes_home_and_handles_cancel_and_unavailable() {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let real_home = RealUserHome::from_path(tmp.path().join("real-home"));
        std::fs::create_dir_all(real_home.path()).unwrap();
        let state_root = tmp.path().join("OpenBoxSync-x86_64.AppImage.home");
        std::fs::create_dir_all(&state_root).unwrap();

        let missing_bin = tmp.path().join("missing-dialog");
        // 1. Both missing -> Unavailable (triggers pure-egui fallback modal)
        assert_eq!(
            run_native_dir_picker_with(
                real_home.path(),
                &real_home,
                &state_root,
                &[DialogBackend::Zenity, DialogBackend::Kdialog],
                &missing_bin,
                &missing_bin,
            ),
            NativeDirPickOutcome::Unavailable
        );

        // 2. First missing, second succeeds AND observes sanitized real HOME
        let mock_kdialog = tmp.path().join("mock-kdialog.sh");
        let picked_out = real_home.path().join("PickedBox");
        let script_ok = format!(
            "#!/usr/bin/env bash\nset -euo pipefail\nif [[ \"$HOME\" != \"{}\" ]]; then exit 99; fi\necho \"{}\"\n",
            real_home.path().display(),
            picked_out.display()
        );
        std::fs::write(&mock_kdialog, script_ok).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&mock_kdialog, std::fs::Permissions::from_mode(0o700)).unwrap();

        assert_eq!(
            run_native_dir_picker_with(
                real_home.path(),
                &real_home,
                &state_root,
                &[DialogBackend::Zenity, DialogBackend::Kdialog],
                &mock_kdialog,
                &missing_bin,
            ),
            NativeDirPickOutcome::Selected(picked_out)
        );

        // 3. User cancel (exit 1) returns Cancelled without invoking fallback dialog
        let mock_cancel = tmp.path().join("mock-zenity-cancel.sh");
        std::fs::write(&mock_cancel, "#!/usr/bin/env bash\nexit 1\n").unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&mock_cancel, std::fs::Permissions::from_mode(0o700)).unwrap();

        assert_eq!(
            run_native_dir_picker_with(
                real_home.path(),
                &real_home,
                &state_root,
                &[DialogBackend::Zenity, DialogBackend::Kdialog],
                &mock_kdialog,
                &mock_cancel,
            ),
            NativeDirPickOutcome::Cancelled
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_ipc_bridge_streamed_cli_login_emits_live_lines_url_and_cancels_cleanly() {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let state_root = tmp.path().join("OpenBoxSync-x86_64.AppImage.home");
        let paths = AppPaths::from_root(&state_root);
        let bridge = IpcBridge::new(paths.clone(), "http://127.0.0.1:1".to_string()).unwrap();

        let mock_cli = tmp.path().join("mock-box-gui");
        let script = r#"#!/usr/bin/env bash
if [ "$1" = "--version" ]; then
  echo "@box/cli/4.6.0 linux-x64 node-v22.0.0"
  exit 0
fi
if [ "$1" = "login" ] && [ "$2" = "--help" ]; then
  echo "Usage: box login -d --name <name> --no-color"
  exit 0
fi
echo "Starting enterprise @box/cli login..."
xdg-open "https://account.box-gov.com/api/oauth2/authorize?response_type=code&client_id=govcli&state=g1"
sleep 60
"#;
        std::fs::write(&mock_cli, script).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&mock_cli, std::fs::Permissions::from_mode(0o700)).unwrap();

        bridge.start_cli_login_with_options(
            format!("  \"{}\"  ", mock_cli.display()),
            BoxCloudPreset::GovCloud,
            BoxCloudPreset::GovCloud.endpoints(),
            Duration::from_secs(60),
            false,
        );

        let mut saw_line = false;
        let mut saw_url = false;
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < deadline && !(saw_line && saw_url) {
            if let Some(ev) = bridge.try_recv() {
                match ev {
                    UiEvent::CliLoginOutputLine(line)
                        if line.contains("Starting enterprise @box/cli login...") =>
                    {
                        saw_line = true;
                    }
                    UiEvent::AuthUrlGenerated(url)
                        if url.starts_with("https://account.box-gov.com/api/oauth2/authorize") =>
                    {
                        saw_url = true;
                    }
                    _ => {}
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(saw_line, "expected live streamed CLI output line");
        assert!(saw_url, "expected live intercepted GovCloud CLI auth URL");

        assert!(bridge.cancel_auth_login());
        let mut saw_cancelled = false;
        let cancel_deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < cancel_deadline {
            if let Some(UiEvent::AuthFlowCancelled) = bridge.try_recv() {
                saw_cancelled = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            saw_cancelled,
            "expected AuthFlowCancelled after cancelling CLI login"
        );

        // Verify persisted auth_mode.json recorded GovCloud preset and trimmed binary path,
        // with zero browser profile directories inside .AppImage.home
        let saved_mode = AuthModeConfig::load(&paths.auth_mode_path())
            .unwrap()
            .unwrap();
        assert_eq!(saved_mode.mode, "cli");
        assert_eq!(saved_mode.cloud_preset, BoxCloudPreset::GovCloud);
        assert_eq!(
            saved_mode.api_base_url.as_deref(),
            Some("https://api.box-gov.com")
        );
        assert_eq!(saved_mode.cli_bin, Some(mock_cli));
        assert!(!state_root.join(".mozilla").exists());
        assert!(!state_root.join(".config/google-chrome").exists());
    }

    #[test]
    fn test_ipc_bridge_native_oauth_port_in_use_diagnostic_and_govcloud_url() {
        use openboxsync_core::auth::explain_auth_error;
        use tempfile::TempDir;

        let held = StdTcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = held.local_addr().unwrap().port();
        let redirect = format!("http://127.0.0.1:{port}/callback");

        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("state"));
        let bridge = IpcBridge::new(paths.clone(), "http://127.0.0.1:1".to_string()).unwrap();

        // 1. Port already held -> fails fast with port-in-use diagnostic
        bridge.start_native_oauth_login_with_endpoints(
            " \"gov-cid\" ".to_string(),
            " 'gov-csec' ".to_string(),
            format!(" \"{redirect}\" "),
            BoxCloudPreset::GovCloud,
            BoxCloudPreset::GovCloud.endpoints(),
            Duration::from_secs(10),
            false,
        );

        let mut bind_err_msg = None;
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            if let Some(UiEvent::AuthFlowCompleted(Err(msg))) = bridge.try_recv() {
                bind_err_msg = Some(msg);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let msg = bind_err_msg.expect("expected port-in-use error");
        assert!(msg.contains("address already in use"));
        assert!(explain_auth_error(&msg, &redirect).is_some());

        // 2. Bind atomic ephemeral port -> GovCloud authorize URL generated and credentials saved trimmed
        drop(held);
        bridge.start_native_oauth_login_with_endpoints(
            " \"gov-cid\" ".to_string(),
            " 'gov-csec' ".to_string(),
            "http://127.0.0.1:0/callback".to_string(),
            BoxCloudPreset::GovCloud,
            BoxCloudPreset::GovCloud.endpoints(),
            Duration::from_secs(30),
            false,
        );

        let mut gen_url = None;
        let deadline2 = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < deadline2 {
            if let Some(UiEvent::AuthUrlGenerated(u)) = bridge.try_recv() {
                gen_url = Some(u);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let url = gen_url.expect("expected GovCloud authorize URL");
        assert!(url.starts_with("https://account.box-gov.com/api/oauth2/authorize?"));
        assert!(url.contains("client_id=gov-cid"));

        let saved_oauth = OAuth2ClientConfig::load(&paths.oauth_client_path()).unwrap();
        assert_eq!(saved_oauth.client_id, "gov-cid");
        assert_eq!(saved_oauth.client_secret, "gov-csec");
        assert_eq!(saved_oauth.cloud_preset, BoxCloudPreset::GovCloud);
        assert_eq!(saved_oauth.api_base_url, "https://api.box-gov.com");

        assert!(bridge.cancel_auth_login());
    }

    #[test]
    fn test_ipc_bridge_serializes_status_actions_fifo_retries_sync_busy_and_honors_cancel() {
        use openboxsync_core::ipc::{DaemonPhase, QueueMetricsDto};
        use openboxsync_core::platform::{split_ipc_server_stream, IpcServerListener};
        use openboxsync_core::startup::AuthHealth;
        use std::sync::atomic::AtomicUsize;
        use tempfile::TempDir;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let tmp = TempDir::new().unwrap();
        let state_root = tmp.path().join("state");
        std::fs::create_dir_all(&state_root).unwrap();
        let paths = AppPaths::from_root(&state_root);
        let sock_path = paths.socket_path();

        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let seen_prefixes = Arc::new(StdMutex::new(Vec::<String>::new()));

        let in_flight_srv = Arc::clone(&in_flight);
        let max_in_flight_srv = Arc::clone(&max_in_flight);
        let seen_prefixes_srv = Arc::clone(&seen_prefixes);
        let sock_for_srv = sock_path.clone();
        let state_root_str = state_root.display().to_string();

        let srv_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        let (ready_tx, ready_rx) = mpsc::channel();
        let srv_handle = srv_rt.spawn(async move {
            let listener = IpcServerListener::bind(&sock_for_srv).await.unwrap();
            let _ = ready_tx.send(());
            let mut item3_attempts = 0usize;

            for _ in 0..3 {
                let Ok(stream) = listener.accept().await else {
                    break;
                };
                let active_now = in_flight_srv.fetch_add(1, Ordering::SeqCst) + 1;
                max_in_flight_srv.fetch_max(active_now, Ordering::SeqCst);

                let (r, mut w) = split_ipc_server_stream(stream);
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let req: IpcRequest = serde_json::from_str(&line).unwrap();

                let resp = match req {
                    IpcRequest::DeselectSubtree {
                        rel_path_prefix, ..
                    } => {
                        seen_prefixes_srv
                            .lock()
                            .unwrap()
                            .push(rel_path_prefix.clone());
                        if rel_path_prefix == "Item1" {
                            // Hold briefly so Item2 cancel is already recorded before Item1 ends.
                            tokio::time::sleep(Duration::from_millis(80)).await;
                        }
                        if rel_path_prefix == "Item3" && item3_attempts == 0 {
                            item3_attempts += 1;
                            IpcResponse::Error {
                                code: "sync_busy".to_string(),
                                message: "background sync busy".to_string(),
                            }
                        } else {
                            IpcResponse::Ok(IpcPayload::Ack {
                                message: format!("Skipped '{rel_path_prefix}'"),
                                status: DaemonStatus {
                                    pid: 1,
                                    version: Some(openboxsync_core::APP_VERSION.to_string()),
                                    uptime_secs: 1,
                                    state_root: state_root_str.clone(),
                                    phase: DaemonPhase::Idle,
                                    paused: false,
                                    headless_mode: false,
                                    system_mode: false,
                                    autostart_enabled: false,
                                    desktop_shortcut_enabled: false,
                                    badges_enabled: false,
                                    notification_mode: NotificationMode::default(),
                                    default_shared_link_access: SharedLinkAccess::default(),
                                    allowed_shared_link_access_levels: Vec::new(),
                                    auth_configured: true,
                                    auth_health: AuthHealth::Healthy,
                                    watched_roots_count: 1,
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
                                    circuit_breakers: Vec::new(),
                                    move_rejections: Vec::new(),
                                    update_status: None,
                                    transfer_settings: None,
                                    api_telemetry: None,
                                    alert_email: None,
                                    max_upload_size_bytes: None,
                                    last_sync_at: None,
                                    last_error: None,
                                },
                            })
                        }
                    }
                    other => panic!("unexpected mock request: {other:?}"),
                };

                let mut bytes = serde_json::to_vec(&resp).unwrap();
                bytes.push(b'\n');
                w.write_all(&bytes).await.unwrap();
                w.flush().await.unwrap();
                in_flight_srv.fetch_sub(1, Ordering::SeqCst);
            }
        });
        ready_rx.recv_timeout(Duration::from_secs(3)).unwrap();

        let bridge = IpcBridge::new_with_retry_delay(
            paths,
            "http://127.0.0.1:1".to_string(),
            Duration::from_millis(25),
        )
        .unwrap();

        for (id, rel) in [(1, "Item1"), (2, "Item2"), (3, "Item3")] {
            bridge.enqueue_status_action(
                id,
                StatusActionSpec::DeselectSubtree {
                    root_id: 1,
                    root_name: "Box".to_string(),
                    rel_path_prefix: rel.to_string(),
                    dirty_policy: DeselectDirtyPolicyDto::AbortIfDirty,
                },
            );
        }
        // Cancel Item2 before Item1 finishes -> Item2 must never hit the socket!
        bridge.cancel_queued_action(2);

        let mut events_log: Vec<(u64, &'static str)> = Vec::new();
        let mut saw_retry_progress = false;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline && events_log.len() < 5 {
            if let Some(ev) = bridge.try_recv() {
                match ev {
                    UiEvent::ActionJobStarted { id } => events_log.push((id, "started")),
                    UiEvent::ActionJobProgress { id, detail } => {
                        if id == 3 && detail.contains("Waiting for background sync") {
                            saw_retry_progress = true;
                        }
                    }
                    UiEvent::ActionJobFinished { id, outcome } => {
                        let tag = match *outcome {
                            ActionJobOutcome::DeselectDone { .. } => "done",
                            ActionJobOutcome::Cancelled => "cancelled",
                            other => panic!("unexpected outcome for id={id}: {other:?}"),
                        };
                        events_log.push((id, tag));
                    }
                    _ => {}
                }
            } else {
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        srv_rt.block_on(srv_handle).unwrap();
        assert_eq!(
            max_in_flight.load(Ordering::SeqCst),
            1,
            "queued mutations must execute strictly one at a time (never concurrently)"
        );
        assert!(
            saw_retry_progress,
            "expected cooperative sync_busy retry progress event for Item3"
        );
        assert_eq!(
            events_log,
            vec![
                (1, "started"),
                (1, "done"),
                (2, "cancelled"),
                (3, "started"),
                (3, "done"),
            ]
        );
        assert_eq!(
            *seen_prefixes.lock().unwrap(),
            vec![
                "Item1".to_string(),
                "Item3".to_string(),
                "Item3".to_string(),
            ],
            "Item2 must be skipped without hitting daemon, and Item3 must retry once after sync_busy"
        );
    }

    #[test]
    fn test_ipc_bridge_superseding_auth_login_suppresses_stale_cancelled_event() {
        let p1_sock = StdTcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port1 = p1_sock.local_addr().unwrap().port();
        drop(p1_sock);
        let p2_sock = StdTcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port2 = p2_sock.local_addr().unwrap().port();
        drop(p2_sock);

        let tmp = tempfile::TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("state"));
        let bridge = IpcBridge::new(paths, "http://127.0.0.1:1".to_string()).unwrap();

        // Start login #1 on port1 and wait until its loopback listener is active.
        bridge.start_native_oauth_login_with_options(
            "cid-one".to_string(),
            "csec-one".to_string(),
            format!("http://127.0.0.1:{port1}/callback"),
            Duration::from_secs(60),
            false,
        );
        let deadline1 = std::time::Instant::now() + Duration::from_secs(3);
        let mut saw_url1 = false;
        while std::time::Instant::now() < deadline1 {
            if let Some(UiEvent::AuthUrlGenerated(u)) = bridge.try_recv() {
                if u.contains("cid-one") {
                    saw_url1 = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(saw_url1, "expected AuthUrlGenerated for login #1");

        // Immediately supersede login #1 with login #2 on port2.
        bridge.start_native_oauth_login_with_options(
            "cid-two".to_string(),
            "csec-two".to_string(),
            format!("http://127.0.0.1:{port2}/callback"),
            Duration::from_secs(60),
            false,
        );

        let deadline2 = std::time::Instant::now() + Duration::from_secs(3);
        let mut saw_url2 = false;
        let mut saw_stale_cancel = false;
        while std::time::Instant::now() < deadline2 {
            if let Some(ev) = bridge.try_recv() {
                match ev {
                    UiEvent::AuthUrlGenerated(u) if u.contains("cid-two") => {
                        saw_url2 = true;
                        break;
                    }
                    UiEvent::AuthFlowCancelled => {
                        saw_stale_cancel = true;
                    }
                    _ => {}
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        // Drain briefly to make sure no delayed `AuthFlowCancelled` from login #1 arrives.
        std::thread::sleep(Duration::from_millis(60));
        while let Some(ev) = bridge.try_recv() {
            if matches!(ev, UiEvent::AuthFlowCancelled) {
                saw_stale_cancel = true;
            }
        }
        assert!(saw_url2, "expected AuthUrlGenerated for login #2");
        assert!(
            !saw_stale_cancel,
            "superseded login #1 must NEVER emit a stale AuthFlowCancelled that clobbers login #2"
        );

        // Explicit cancel of active login #2 MUST still emit AuthFlowCancelled!
        assert!(bridge.cancel_auth_login());
        let deadline3 = std::time::Instant::now() + Duration::from_secs(3);
        let mut saw_active_cancel = false;
        while std::time::Instant::now() < deadline3 {
            if let Some(UiEvent::AuthFlowCancelled) = bridge.try_recv() {
                saw_active_cancel = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            saw_active_cancel,
            "explicit cancel of active login #2 must still emit AuthFlowCancelled"
        );
    }

    #[test]
    fn test_ipc_bridge_ignore_path_tester_drops_stale_out_of_order_responses() {
        use openboxsync_core::platform::{split_ipc_server_stream, IpcServerListener};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let tmp = tempfile::TempDir::new().unwrap();
        let state_root = tmp.path().join("state");
        std::fs::create_dir_all(&state_root).unwrap();
        let paths = AppPaths::from_root(&state_root);
        let sock_for_srv = paths.socket_path();

        let srv_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (ready_tx, ready_rx) = mpsc::channel();
        let srv_handle = srv_rt.spawn(async move {
            let listener = IpcServerListener::bind(&sock_for_srv).await.unwrap();
            let _ = ready_tx.send(());
            let mut conns = Vec::new();
            for _ in 0..2 {
                let Ok(stream) = listener.accept().await else {
                    break;
                };
                conns.push(tokio::spawn(async move {
                    let (r, mut w) = split_ipc_server_stream(stream);
                    let mut reader = BufReader::new(r);
                    let mut line = String::new();
                    reader.read_line(&mut line).await.unwrap();
                    let req: IpcRequest = serde_json::from_str(&line).unwrap();
                    if let IpcRequest::TestIgnorePath { sample_path, .. } = req {
                        if sample_path == "slow-stale.log" {
                            tokio::time::sleep(Duration::from_millis(120)).await;
                        }
                        let resp = IpcResponse::Ok(IpcPayload::IgnorePathTested(Box::new(
                            IgnorePathTestResultDto {
                                sample_path: sample_path.clone(),
                                is_dir: false,
                                root_id: None,
                                root_name: None,
                                current: openboxsync_core::ignore::IgnorePathEvaluation {
                                    ignored: sample_path.ends_with(".log"),
                                    matched_layer: None,
                                    matched_pattern: None,
                                    matched_ancestor_dir: None,
                                    kept_by_negation: false,
                                },
                                draft_pattern: None,
                                draft_evaluation: None,
                                draft_tracked_preview: None,
                            },
                        )));
                        let mut bytes = serde_json::to_vec(&resp).unwrap();
                        bytes.push(b'\n');
                        w.write_all(&bytes).await.unwrap();
                        w.flush().await.unwrap();
                    }
                }));
            }
            for c in conns {
                let _ = c.await;
            }
        });
        ready_rx.recv_timeout(Duration::from_secs(3)).unwrap();

        let bridge = IpcBridge::new(paths, "http://127.0.0.1:1".to_string()).unwrap();
        bridge.test_ignore_path(None, "slow-stale.log".to_string(), false, None, None);
        bridge.test_ignore_path(None, "fast-fresh.rs".to_string(), false, None, None);

        srv_rt.block_on(srv_handle).unwrap();
        // Allow both spawned bridge tasks to complete and enqueue any events.
        std::thread::sleep(Duration::from_millis(50));

        let mut received = Vec::new();
        while let Some(ev) = bridge.try_recv() {
            if let UiEvent::IgnorePathTested(Ok(res)) = ev {
                received.push(res.sample_path);
            }
        }
        assert_eq!(
            received,
            vec!["fast-fresh.rs".to_string()],
            "delayed stale IgnorePathTested response must be dropped instead of overwriting newer result"
        );
    }

    #[test]
    fn test_ipc_bridge_ignore_rules_offline_fallback_and_restart_retry() {
        use openboxsync_core::ignore::IgnorePresetId;
        use openboxsync_core::platform::{split_ipc_server_stream, IpcServerListener};
        use std::time::Instant;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let tmp = tempfile::TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("ui-offline-ignore.home"));
        paths.ensure_dirs().unwrap();
        {
            let store = StateStore::open_in_app_paths(&paths).unwrap();
            store.add_global_ignore_rule("*.initial").unwrap();
        }

        // 1. Daemon completely offline: `refresh_ignore_rules` and `update_ignore_rules` fall back
        //    to SQLite cleanly with friendly plain-English feedback.
        let bridge = IpcBridge::new_with_retry_delay(
            paths.clone(),
            "http://127.0.0.1:1".to_string(),
            Duration::from_millis(20),
        )
        .unwrap();
        bridge.refresh_ignore_rules();
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut loaded_snap = None;
        while Instant::now() < deadline {
            if let Some(UiEvent::IgnoreRulesLoaded(res)) = bridge.try_recv() {
                loaded_snap = Some(res.expect("offline refresh_ignore_rules must succeed"));
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let snap = loaded_snap.expect("timed out waiting for offline IgnoreRulesLoaded");
        assert!(snap.global_rules.iter().any(|r| r.pattern == "*.initial"));

        bridge.update_ignore_rules(IgnoreRuleMutation::AddGlobalRule {
            pattern: "*.offline-saved".to_string(),
        });
        let mut offline_upd = None;
        while Instant::now() < deadline {
            if let Some(UiEvent::IgnoreRulesUpdated { result, .. }) = bridge.try_recv() {
                offline_upd = Some(result.expect("offline update_ignore_rules must succeed"));
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let upd = offline_upd.expect("timed out waiting for offline IgnoreRulesUpdated");
        assert!(
            upd.message.contains("saved directly") && !upd.message.contains("run.sock"),
            "unexpected offline update message: {}",
            upd.message
        );
        assert!(upd
            .snapshot
            .global_rules
            .iter()
            .any(|r| r.pattern == "*.offline-saved"));

        // 2. Daemon mid-restart: socket is down on attempt 0, then binds 25ms later and answers live.
        let sock_for_srv = paths.socket_path();
        let paths_for_srv = paths.clone();
        let srv_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let srv_handle = srv_rt.spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            let listener = IpcServerListener::bind(&sock_for_srv).await.unwrap();
            let stream = listener.accept().await.unwrap();
            let (r, mut w) = split_ipc_server_stream(stream);
            let mut reader = BufReader::new(r);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let req: IpcRequest = serde_json::from_str(&line).unwrap();
            if let IpcRequest::UpdateIgnoreRules { mutation } = req {
                let store = StateStore::open_in_app_paths(&paths_for_srv).unwrap();
                let mut res = apply_offline_ignore_mutation(&store, mutation).unwrap();
                res.message = format!("Live daemon applied: {}", res.message);
                let resp = IpcResponse::Ok(IpcPayload::IgnoreRulesUpdated(Box::new(res)));
                let mut bytes = serde_json::to_vec(&resp).unwrap();
                bytes.push(b'\n');
                w.write_all(&bytes).await.unwrap();
                w.flush().await.unwrap();
            }
        });

        bridge.update_ignore_rules(IgnoreRuleMutation::SetPreset {
            preset: IgnorePresetId::IdeMetadata,
            enabled: true,
        });
        let deadline2 = Instant::now() + Duration::from_secs(3);
        let mut live_upd = None;
        while Instant::now() < deadline2 {
            if let Some(UiEvent::IgnoreRulesUpdated { result, .. }) = bridge.try_recv() {
                live_upd = Some(result.expect("retried live update_ignore_rules must succeed"));
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = srv_rt.block_on(srv_handle);
        let live_res = live_upd.expect("timed out waiting for retried IgnoreRulesUpdated");
        assert!(
            live_res.message.starts_with("Live daemon applied:"),
            "update_ignore_rules should retry across brief restart gap and hit live daemon, got: {}",
            live_res.message
        );
    }
}
