//! Async background IPC bridge between the egui UI thread and the OpenBoxSync daemon.

mod actions;
mod requests;
mod tools;

#[cfg(test)]
mod tests;

#[cfg(test)]
pub use actions::preferred_dialog_backends;
#[cfg(all(test, unix))]
pub use actions::run_native_dir_picker_with;
pub use openboxsync_core::ipc::{
    send_ui_activation_signal, UiActivationSignal, UI_ACTIVATE_FILENAME, UI_INSTANCE_LOCK_FILENAME,
};

use actions::run_mutation_queue_worker;
use openboxsync_core::adopt::{
    AdoptionJobKind, AdoptionJobProgress, AdoptionPlan, AdoptionPreview, AdoptionReport,
    AdoptionScanOptions,
};
use openboxsync_core::auth::box_cli::BoxCliVersionInfo;
use openboxsync_core::auth::{BoxCloudEndpoints, BoxCloudPreset};
#[cfg(test)]
use openboxsync_core::box_api::DEFAULT_BOX_UPLOAD_BASE_URL;
use openboxsync_core::db::{ActivityEntry, SyncMode};
use openboxsync_core::ipc::{
    ActivityHistorySnapshotDto, AppConfigSnapshot, BadgesStatusDto, BoxFolderListing,
    BoxLinksResultDto, BoxWebUrlsResultDto, ConfigImportDryRunReport, ConflictSummary,
    DaemonStatus, DeselectDirtyPolicyDto, DiagnosticBundleReport, DiskHealthSnapshotDto,
    HydrationStatusDto, IgnorePathTestResultDto, IgnoreRulesSnapshotDto,
    IgnoreRulesUpdateResultDto, IpcClient, IpcPayload, IpcRequest, IpcResponse,
    NoisyFolderAdvisorDto, PathBadgeEntry, RootStatusSummary, ShareSettingsDto, SystemCheckInfo,
    TransferSettingsDto, UnsyncedRemoteFoldersDto, UpdateStatusDto,
};
use openboxsync_core::paths::AppPaths;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex as StdMutex, OnceLock};
use std::time::Duration;
use tokio::sync::{mpsc as tokio_mpsc, watch};

/// Parameters for launching a Native OAuth2 login flow against configured Box endpoints.
#[derive(Debug, Clone)]
pub struct NativeOAuthLoginRequest {
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    pub preset: BoxCloudPreset,
    pub endpoints: BoxCloudEndpoints,
    pub timeout: Duration,
    pub open_browser: bool,
}

/// Parameters for executing a reviewed folder adoption plan on the daemon.
#[derive(Debug, Clone)]
pub struct ExecuteAdoptionRequest {
    pub local_dir: String,
    pub box_folder_id: String,
    pub root_name: Option<String>,
    pub sync_mode: SyncMode,
    pub local_override_path: Option<String>,
    pub options: AdoptionScanOptions,
    pub plan: AdoptionPlan,
    pub reuse_cached_preview: bool,
}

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
pub(super) struct QueuedMutationJob {
    pub(super) id: u64,
    pub(super) spec: StatusActionSpec,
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
    DaemonStartRequested(Result<(), String>),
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
    DiskHealthLoaded(Result<DiskHealthSnapshotDto, String>),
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

pub(super) const ADOPTION_POLL_INTERVAL: Duration = Duration::from_millis(400);
pub(super) const MAX_SYNC_BUSY_RETRIES: usize = 3;
const DEFAULT_SYNC_BUSY_RETRY_DELAY: Duration = Duration::from_secs(2);

pub(super) type AuthCancelSlot = Arc<StdMutex<Option<(u64, watch::Sender<bool>)>>>;

pub(super) struct AtomicBoolResetGuard {
    pub(super) flag: Arc<AtomicBool>,
}

impl Drop for AtomicBoolResetGuard {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

pub struct IpcBridge {
    pub(super) rt: tokio::runtime::Runtime,
    pub(super) paths: AppPaths,
    pub(super) api_base_url: String,
    pub(super) upload_base_url: String,
    pub(super) tx: mpsc::Sender<UiEvent>,
    pub(super) rx: mpsc::Receiver<UiEvent>,
    pub(super) egui_ctx: Arc<OnceLock<egui::Context>>,
    pub(super) auth_cancel_tx: AuthCancelSlot,
    pub(super) auth_gen: Arc<AtomicU64>,
    pub(super) adoption_poll_cancel_tx: AuthCancelSlot,
    pub(super) adoption_gen: Arc<AtomicU64>,
    pub(super) active_scan_job_id: Arc<StdMutex<Option<String>>>,
    pub(super) mutation_tx: tokio_mpsc::UnboundedSender<QueuedMutationJob>,
    pub(super) cancelled_mutation_ids: Arc<StdMutex<HashSet<u64>>>,
    pub(super) status_poll_in_flight: Arc<AtomicBool>,
    pub(super) hydration_poll_in_flight: Arc<AtomicBool>,
    pub(super) conflicts_poll_in_flight: Arc<AtomicBool>,
    pub(super) activity_poll_in_flight: Arc<AtomicBool>,
    pub(super) badges_poll_in_flight: Arc<AtomicBool>,
    pub(super) dir_picker_in_flight: Arc<AtomicBool>,
    pub(super) ignore_draft_gen: Arc<AtomicU64>,
    pub(super) ignore_test_gen: Arc<AtomicU64>,
    pub(super) pending_badge_paths: Arc<StdMutex<Option<Vec<String>>>>,
    activate_stop_tx: watch::Sender<bool>,
    pub(super) sync_busy_retry_delay: Duration,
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

    pub(super) fn stop_adoption_poller(&self) {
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

    pub(super) fn spawn_ipc(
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

    pub(super) fn spawn_ipc_with_timeout(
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

    pub(super) fn spawn_single_flight_ipc(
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
}
