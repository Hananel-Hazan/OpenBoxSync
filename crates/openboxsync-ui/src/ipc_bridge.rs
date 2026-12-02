use openboxsync_core::adopt::{
    AdoptionJobKind, AdoptionJobProgress, AdoptionPlan, AdoptionPreview, AdoptionReport,
    AdoptionScanOptions,
};
use openboxsync_core::auth::box_cli::{BoxCliBridgeProvider, BoxCliConfig, CliLoginEvent};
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
use openboxsync_core::db::{ActivityEntry, SyncMode};
use openboxsync_core::ipc::{
    AdoptionJobState, BadgesStatusDto, BoxFolderListing, ConflictResolutionDto, ConflictSummary,
    DaemonStatus, DeselectDirtyPolicyDto, HydrationStatusDto, IpcClient, IpcPayload, IpcRequest,
    IpcResponse, PathBadgeEntry, RecoveryAction, RootStatusSummary, SystemCheckInfo,
};
use openboxsync_core::paths::{
    open_url_on_host, sanitize_host_command_env, AppPaths, RealUserHome,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex as StdMutex, OnceLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;

#[derive(Debug, Clone)]
pub struct AuthReloadInfo {
    pub user_name: Option<String>,
    pub user_login: Option<String>,
    pub enterprise: Option<String>,
    pub status: Option<DaemonStatus>,
}

#[derive(Debug, Clone)]
pub enum DeselectUiOutcome {
    Done(String, Box<DaemonStatus>),
    DirtyBlocked { dirty_paths: Vec<String> },
}

#[derive(Debug, Clone)]
pub enum SubtreeUiOutcome {
    Updated(Box<RootStatusSummary>, Box<DaemonStatus>),
    DirtyBlocked {
        rel_path_prefix: String,
        dirty_paths: Vec<String>,
    },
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

#[derive(Debug)]
pub enum UiEvent {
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
    RootUpdated(Result<(RootStatusSummary, DaemonStatus), String>),
    DeselectResult {
        root_id: i64,
        root_name: String,
        rel_path_prefix: Option<String>,
        result: Result<DeselectUiOutcome, String>,
    },
    ActionFeedback(Result<(String, Option<DaemonStatus>), String>),
    SetupCompleted(Result<(String, DaemonStatus), String>),
    HydrationStatusUpdated(Result<HydrationStatusDto, String>),
    HydrationCacheEmptied(Result<(usize, u64, HydrationStatusDto), String>),
    PathPinUpdated(Result<(PathBadgeEntry, String), String>),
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
    AdoptionPreviewLoaded(Result<Box<AdoptionPreview>, String>),
    AdoptionCompleted(Result<(Box<AdoptionReport>, Box<DaemonStatus>), String>),
    SubtreeOnlineOnlyResult {
        path: String,
        is_restore: bool,
        result: Result<SubtreeUiOutcome, String>,
    },
    OnlineOnlyRootRenamed(Result<(RootStatusSummary, DaemonStatus), String>),
    DirectoryPicked {
        target: DirPickTarget,
        outcome: NativeDirPickOutcome,
        initial_dir: PathBuf,
    },
}

const LONG_IPC_TIMEOUT: Duration = Duration::from_secs(600);
const ADOPTION_POLL_INTERVAL: Duration = Duration::from_millis(400);

type AuthCancelSlot = Arc<StdMutex<Option<(u64, watch::Sender<bool>)>>>;

pub struct IpcBridge {
    rt: tokio::runtime::Runtime,
    paths: AppPaths,
    api_base_url: String,
    tx: mpsc::Sender<UiEvent>,
    rx: mpsc::Receiver<UiEvent>,
    egui_ctx: Arc<OnceLock<egui::Context>>,
    auth_cancel_tx: AuthCancelSlot,
    auth_gen: AtomicU64,
    adoption_poll_cancel_tx: AuthCancelSlot,
    adoption_gen: AtomicU64,
    active_scan_job_id: Arc<StdMutex<Option<String>>>,
}

impl Drop for IpcBridge {
    fn drop(&mut self) {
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
    pub fn new(paths: AppPaths, api_base_url: String) -> anyhow::Result<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let (tx, rx) = mpsc::channel();
        Ok(Self {
            rt,
            paths,
            api_base_url,
            tx,
            rx,
            egui_ctx: Arc::new(OnceLock::new()),
            auth_cancel_tx: Arc::new(StdMutex::new(None)),
            auth_gen: AtomicU64::new(0),
            adoption_poll_cancel_tx: Arc::new(StdMutex::new(None)),
            adoption_gen: AtomicU64::new(0),
            active_scan_job_id: Arc::new(StdMutex::new(None)),
        })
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

    pub fn refresh_all(&self) {
        self.refresh_status();
        self.refresh_system_info();
        self.refresh_hydration_status();
        self.refresh_badges_status();
        self.refresh_conflicts();
        self.refresh_activity();
    }

    pub fn refresh_status(&self) {
        self.spawn_ipc(IpcRequest::Status, |res| {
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
        self.spawn_ipc(IpcRequest::ListConflicts, |res| {
            UiEvent::ConflictsUpdated(res.and_then(|p| match p {
                IpcPayload::Conflicts(c) => Ok(c),
                other => Err(format!("unexpected conflicts payload: {other:?}")),
            }))
        });
    }

    pub fn refresh_activity(&self) {
        self.spawn_ipc(IpcRequest::RecentActivity { limit: 100 }, |res| {
            UiEvent::ActivityUpdated(res.and_then(|p| match p {
                IpcPayload::Activity(a) => Ok(a),
                other => Err(format!("unexpected activity payload: {other:?}")),
            }))
        });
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
        self.cancel_auth_login();
        let gen = self.auth_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let (cancel_tx, cancel_rx) = watch::channel(false);
        {
            let mut guard = self
                .auth_cancel_tx
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *guard = Some((gen, cancel_tx));
        }

        let paths = self.paths.clone();
        let api_base = self.api_base_url.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        let cancel_slot = Arc::clone(&self.auth_cancel_tx);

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

                if *cancel_rx.borrow() {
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

                let _ = tx.send(UiEvent::AuthUrlGenerated(auth_url.to_string()));
                if let Some(ctx) = ctx_cell.get() {
                    ctx.request_repaint();
                }

                if open_browser {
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

            let _ = tx.send(ev);
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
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
        self.cancel_auth_login();
        let gen = self.auth_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let (cancel_tx, cancel_rx) = watch::channel(false);
        {
            let mut guard = self
                .auth_cancel_tx
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *guard = Some((gen, cancel_tx));
        }

        let paths = self.paths.clone();
        let api_base = self.api_base_url.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        let cancel_slot = Arc::clone(&self.auth_cancel_tx);

        self.rt.spawn(async move {
            let tx_stream = tx.clone();
            let ctx_stream = Arc::clone(&ctx_cell);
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

            let _ = tx.send(ev);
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

    pub fn upsert_sync_root(
        &self,
        box_folder_id: String,
        name: String,
        sync_mode: SyncMode,
        local_path: String,
        local_override_path: Option<String>,
    ) {
        self.spawn_ipc(
            IpcRequest::UpsertSyncRoot {
                box_folder_id,
                name,
                sync_mode,
                local_path,
                local_override_path,
            },
            |res| {
                UiEvent::RootUpdated(res.and_then(|p| match p {
                    IpcPayload::RootUpdated { root, status } => Ok((root, status)),
                    other => Err(format!("unexpected root_updated payload: {other:?}")),
                }))
            },
        );
    }

    pub fn move_sync_root(
        &self,
        root_id: i64,
        new_path: String,
        as_override: bool,
        move_existing_files: bool,
    ) {
        self.spawn_ipc(
            IpcRequest::MoveSyncRoot {
                root_id,
                new_path,
                as_override,
                move_existing_files,
            },
            |res| {
                UiEvent::RootUpdated(res.and_then(|p| match p {
                    IpcPayload::RootUpdated { root, status } => Ok((root, status)),
                    other => Err(format!("unexpected root_updated payload: {other:?}")),
                }))
            },
        );
    }

    pub fn deselect_sync_root(
        &self,
        root_id: i64,
        root_name: String,
        dirty_policy: DeselectDirtyPolicyDto,
        delete_local_files: bool,
    ) {
        self.spawn_ipc(
            IpcRequest::DeselectSyncRoot {
                root_id,
                dirty_policy,
                delete_local_files,
            },
            move |res| UiEvent::DeselectResult {
                root_id,
                root_name,
                rel_path_prefix: None,
                result: map_deselect_payload(res),
            },
        );
    }

    pub fn deselect_subtree(
        &self,
        root_id: i64,
        root_name: String,
        rel_path_prefix: String,
        dirty_policy: DeselectDirtyPolicyDto,
    ) {
        let pfx_for_event = rel_path_prefix.clone();
        self.spawn_ipc(
            IpcRequest::DeselectSubtree {
                root_id,
                rel_path_prefix,
                dirty_policy,
            },
            move |res| UiEvent::DeselectResult {
                root_id,
                root_name,
                rel_path_prefix: Some(pfx_for_event),
                result: map_deselect_payload(res),
            },
        );
    }

    pub fn include_subtree(
        &self,
        root_id: i64,
        rel_path_prefix: String,
        box_item_id: Option<String>,
        trigger_sync: bool,
    ) {
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        let notify = |ctx_cell: &Arc<OnceLock<egui::Context>>| {
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        };
        self.rt.spawn(async move {
            let res = match IpcClient::send(
                &sock,
                &IpcRequest::IncludeSubtree {
                    root_id,
                    rel_path_prefix,
                    box_item_id,
                },
            )
            .await
            {
                Ok(IpcResponse::Ok(p)) => Ok(p),
                Ok(IpcResponse::Error { code, message }) => Err(format!("[{code}] {message}")),
                Err(err) => Err(err.to_string()),
            };
            let ok = res.is_ok();
            let _ = tx.send(map_ack_feedback(res));
            notify(&ctx_cell);

            if ok && trigger_sync {
                let sync_res = match IpcClient::send_with_timeout(
                    &sock,
                    &IpcRequest::SyncNow {
                        root_id: Some(root_id),
                    },
                    Duration::from_secs(600),
                )
                .await
                {
                    Ok(IpcResponse::Ok(p)) => Ok(p),
                    Ok(IpcResponse::Error { code, message }) => Err(format!("[{code}] {message}")),
                    Err(err) => Err(err.to_string()),
                };
                let _ = tx.send(map_ack_feedback(sync_res));
                notify(&ctx_cell);
            }
        });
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
                let setup_resp = IpcClient::send(
                    &sock,
                    &IpcRequest::CompleteSetup {
                        default_root_path,
                        enable_autostart,
                        enable_desktop_shortcut,
                    },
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
                        IpcClient::send(&sock, &IpcRequest::SyncNow { root_id: None }).await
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
        self.spawn_ipc(IpcRequest::SyncNow { root_id }, map_ack_feedback);
    }

    pub fn scan_now(&self, root_id: Option<i64>) {
        self.spawn_ipc(IpcRequest::Scan { root_id }, map_ack_feedback);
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

    pub fn quit_daemon(&self) {
        self.spawn_ipc(IpcRequest::Quit, map_ack_feedback);
    }

    pub fn resolve_conflict(&self, box_id: String, choice: ConflictResolutionDto) {
        self.spawn_ipc(
            IpcRequest::ResolveConflict { box_id, choice },
            map_ack_feedback,
        );
    }

    pub fn apply_recovery(&self, action: RecoveryAction) {
        self.spawn_ipc(IpcRequest::ApplyRecovery { action }, map_ack_feedback);
    }

    pub fn refresh_hydration_status(&self) {
        self.spawn_ipc(IpcRequest::GetHydrationStatus, |res| {
            UiEvent::HydrationStatusUpdated(res.and_then(|p| match p {
                IpcPayload::HydrationStatus(dto) => Ok(dto),
                other => Err(format!("unexpected hydration_status payload: {other:?}")),
            }))
        });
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
        self.spawn_ipc(IpcRequest::MoveHydrationCache { new_cache_dir }, |res| {
            UiEvent::HydrationStatusUpdated(res.and_then(|p| match p {
                IpcPayload::HydrationStatus(dto) => Ok(dto),
                other => Err(format!("unexpected hydration_status payload: {other:?}")),
            }))
        });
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

    pub fn set_path_pinned(&self, path: String, pinned: bool) {
        self.spawn_ipc(IpcRequest::SetPathPinned { path, pinned }, |res| {
            UiEvent::PathPinUpdated(res.and_then(|p| match p {
                IpcPayload::PathPinUpdated { entry, message } => Ok((entry, message)),
                other => Err(format!("unexpected path_pin_updated payload: {other:?}")),
            }))
        });
    }

    pub fn query_path_badges(&self, paths: Vec<String>) {
        if paths.is_empty() {
            return;
        }
        self.spawn_ipc(IpcRequest::QueryPathBadges { paths }, |res| {
            UiEvent::PathBadgesUpdated(res.and_then(|p| match p {
                IpcPayload::PathBadges(entries) => Ok(entries),
                other => Err(format!("unexpected path_badges payload: {other:?}")),
            }))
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
        self.spawn_ipc(IpcRequest::SetFileManagerBadges { enabled }, move |res| {
            UiEvent::BadgesToggled(res.and_then(|p| match p {
                IpcPayload::BadgesStatus(dto) => Ok((enabled, dto)),
                other => Err(format!("unexpected badges_status payload: {other:?}")),
            }))
        });
    }

    fn spawn_adoption_job(&self, start_req: IpcRequest, kind: AdoptionJobKind) {
        self.stop_adoption_poller();
        let gen = self.adoption_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let (stop_tx, mut stop_rx) = watch::channel(false);
        {
            let mut guard = self
                .adoption_poll_cancel_tx
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *guard = Some((gen, stop_tx));
        }

        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        let cancel_slot = Arc::clone(&self.adoption_poll_cancel_tx);
        let active_scan_slot = Arc::clone(&self.active_scan_job_id);

        let notify = |ctx_cell: &Arc<OnceLock<egui::Context>>| {
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        };

        self.rt.spawn(async move {
            let emit_err = |msg: String| {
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
                    emit_err(format!("[{code}] {message}"));
                    return;
                }
                Ok(IpcResponse::Ok(other)) => {
                    emit_err(format!("unexpected adoption_job payload: {other:?}"));
                    return;
                }
                Err(err) => {
                    emit_err(err.to_string());
                    return;
                }
            };

            let job_id = start_resp.job_id().to_string();
            if *stop_rx.borrow() {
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

            let mut current = start_resp;
            loop {
                match current {
                    AdoptionJobState::Running {
                        job_id: jid,
                        kind: jkind,
                        progress,
                    } => {
                        let _ = tx.send(UiEvent::AdoptionJobProgress {
                            job_id: jid,
                            kind: jkind,
                            progress,
                        });
                        notify(&ctx_cell);
                    }
                    AdoptionJobState::ScanCompleted { preview, .. } => {
                        if kind == AdoptionJobKind::Scan {
                            let mut g = active_scan_slot.lock().unwrap_or_else(|e| e.into_inner());
                            if g.as_deref() == Some(job_id.as_str()) {
                                *g = None;
                            }
                        }
                        let _ = tx.send(UiEvent::AdoptionPreviewLoaded(Ok(preview)));
                        notify(&ctx_cell);
                        break;
                    }
                    AdoptionJobState::ExecuteCompleted { report, status, .. } => {
                        let _ = tx.send(UiEvent::AdoptionCompleted(Ok((report, Box::new(status)))));
                        notify(&ctx_cell);
                        break;
                    }
                    AdoptionJobState::Failed { code, message, .. } => {
                        if kind == AdoptionJobKind::Scan {
                            let mut g = active_scan_slot.lock().unwrap_or_else(|e| e.into_inner());
                            if g.as_deref() == Some(job_id.as_str()) {
                                *g = None;
                            }
                        }
                        emit_err(format!("[{code}] {message}"));
                        break;
                    }
                    AdoptionJobState::Cancelled { kind: jkind, .. } => {
                        if kind == AdoptionJobKind::Scan {
                            let mut g = active_scan_slot.lock().unwrap_or_else(|e| e.into_inner());
                            if g.as_deref() == Some(job_id.as_str()) {
                                *g = None;
                            }
                        }
                        let _ = tx.send(UiEvent::AdoptionJobCancelled { kind: jkind });
                        notify(&ctx_cell);
                        break;
                    }
                }

                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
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
                        current = *state;
                    }
                    Ok(IpcResponse::Error { code, message }) => {
                        emit_err(format!("[{code}] {message}"));
                        break;
                    }
                    Ok(IpcResponse::Ok(other)) => {
                        emit_err(format!("unexpected adoption poll payload: {other:?}"));
                        break;
                    }
                    Err(err) => {
                        emit_err(err.to_string());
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
                    let _ = tx.send(UiEvent::ActionFeedback(Err(format!("[{code}] {message}"))));
                }
                Ok(IpcResponse::Ok(_)) => {
                    let _ = tx.send(UiEvent::AdoptionJobCancelled { kind });
                }
                Err(err) => {
                    let _ = tx.send(UiEvent::ActionFeedback(Err(err.to_string())));
                }
            }
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn make_subtree_online_only(&self, path: String) {
        let p_ev = path.clone();
        self.spawn_ipc_with_timeout(
            IpcRequest::MakeSubtreeOnlineOnly { path },
            LONG_IPC_TIMEOUT,
            move |res| UiEvent::SubtreeOnlineOnlyResult {
                path: p_ev,
                is_restore: false,
                result: map_subtree_payload(res),
            },
        );
    }

    pub fn restore_subtree_local(&self, path: String) {
        let p_ev = path.clone();
        self.spawn_ipc_with_timeout(
            IpcRequest::RestoreSubtreeLocal { path },
            LONG_IPC_TIMEOUT,
            move |res| UiEvent::SubtreeOnlineOnlyResult {
                path: p_ev,
                is_restore: true,
                result: map_subtree_payload(res),
            },
        );
    }

    pub fn rename_online_only_root(
        &self,
        root_or_path: String,
        new_name: String,
        new_parent_path: Option<String>,
    ) {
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
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        let state_root = self.paths.root().to_path_buf();
        std::thread::spawn(move || {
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
}

fn map_deselect_payload(res: Result<IpcPayload, String>) -> Result<DeselectUiOutcome, String> {
    res.and_then(|p| match p {
        IpcPayload::Ack { message, status } => {
            Ok(DeselectUiOutcome::Done(message, Box::new(status)))
        }
        IpcPayload::DirtyFilesBlocked { dirty_paths, .. } => {
            Ok(DeselectUiOutcome::DirtyBlocked { dirty_paths })
        }
        other => Err(format!("unexpected deselect payload: {other:?}")),
    })
}

fn map_subtree_payload(res: Result<IpcPayload, String>) -> Result<SubtreeUiOutcome, String> {
    res.and_then(|p| match p {
        IpcPayload::RootUpdated { root, status } => {
            Ok(SubtreeUiOutcome::Updated(Box::new(root), Box::new(status)))
        }
        IpcPayload::DirtyFilesBlocked {
            rel_path_prefix,
            dirty_paths,
        } => Ok(SubtreeUiOutcome::DirtyBlocked {
            rel_path_prefix,
            dirty_paths,
        }),
        other => Err(format!("unexpected subtree payload: {other:?}")),
    })
}

fn map_ack_feedback(res: Result<IpcPayload, String>) -> UiEvent {
    UiEvent::ActionFeedback(res.and_then(|p| match p {
        IpcPayload::Ack { message, status } => Ok((message, Some(status))),
        other => Err(format!("unexpected ack payload: {other:?}")),
    }))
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
}
