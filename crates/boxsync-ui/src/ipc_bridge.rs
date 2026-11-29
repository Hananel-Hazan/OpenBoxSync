use boxsync_core::auth::box_cli::{BoxCliBridgeProvider, BoxCliConfig};
use boxsync_core::auth::oauth2::{
    NativeOAuth2Provider, OAuth2ClientConfig, DEFAULT_OAUTH_LOGIN_TIMEOUT,
};
use boxsync_core::auth::probe::probe_box_api;
use boxsync_core::auth::{AuthError, AuthModeConfig, AuthProvider};
use boxsync_core::db::{ActivityEntry, SyncMode};
use boxsync_core::ipc::{
    BoxFolderListing, ConflictResolutionDto, ConflictSummary, DaemonStatus, DeselectDirtyPolicyDto,
    IpcClient, IpcPayload, IpcRequest, IpcResponse, RecoveryAction, RootStatusSummary,
    SystemCheckInfo,
};
use boxsync_core::paths::AppPaths;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex as StdMutex, OnceLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;
use url::Url;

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
    DirtyBlocked {
        dirty_paths: Vec<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirPickTarget {
    SetupDefaultRoot,
    MoveRootNewPath,
    CustomSelectOverride,
    RecoveryRelink(i64),
}

#[derive(Debug)]
pub enum UiEvent {
    DaemonStatusUpdated(Result<DaemonStatus, String>),
    SystemInfoUpdated(Result<SystemCheckInfo, String>),
    ConflictsUpdated(Result<Vec<ConflictSummary>, String>),
    ActivityUpdated(Result<Vec<ActivityEntry>, String>),
    AuthUrlGenerated(String),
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
    DirectoryPicked {
        target: DirPickTarget,
        path: Option<PathBuf>,
    },
}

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
}

impl Drop for IpcBridge {
    fn drop(&mut self) {
        self.cancel_auth_login();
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
        })
    }

    /// Signals any in-flight Native OAuth2 loopback login to abort and immediately release its port.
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

    fn spawn_ipc(&self, req: IpcRequest, map: impl FnOnce(Result<IpcPayload, String>) -> UiEvent + Send + 'static) {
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

    pub fn refresh_all(&self) {
        self.refresh_status();
        self.refresh_system_info();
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
    ) {
        self.start_native_oauth_login_with_options(
            client_id,
            client_secret,
            redirect_uri,
            DEFAULT_OAUTH_LOGIN_TIMEOUT,
            true,
        );
    }

    pub fn start_native_oauth_login_with_options(
        &self,
        client_id: String,
        client_secret: String,
        redirect_uri: String,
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
                let redirect_opt = if redirect_uri.trim().is_empty() {
                    None
                } else {
                    Some(redirect_uri.trim().to_string())
                };
                let cfg = OAuth2ClientConfig::new(
                    client_id.trim().to_string(),
                    client_secret.trim().to_string(),
                    redirect_opt,
                );
                cfg.save(&paths.oauth_client_path())?;
                AuthModeConfig {
                    mode: "native".to_string(),
                    cli_bin: None,
                }
                .save(&paths.auth_mode_path())?;

                let provider = NativeOAuth2Provider::new(cfg.clone(), paths.oauth_tokens_path())?;
                let redirect = Url::parse(&cfg.redirect_uri)?;
                let host = redirect.host_str().unwrap_or("127.0.0.1");
                let port = redirect.port_or_known_default().unwrap_or(53682);
                let expected_path = redirect.path().to_string();

                if *cancel_rx.borrow() {
                    return Err(AuthError::LoginCancelled);
                }

                let listener = TcpListener::bind((host, port)).await.map_err(|e| {
                    AuthError::Io(std::io::Error::new(
                        e.kind(),
                        format!("failed to bind OAuth callback {host}:{port}: {e}"),
                    ))
                })?;
                let state = NativeOAuth2Provider::generate_state();
                let auth_url = provider.build_authorize_url(&state)?;

                let _ = tx.send(UiEvent::AuthUrlGenerated(auth_url.to_string()));
                if let Some(ctx) = ctx_cell.get() {
                    ctx.request_repaint();
                }

                if open_browser {
                    let _ = tokio::process::Command::new("xdg-open")
                        .arg(auth_url.as_str())
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .spawn();
                }

                provider
                    .login_with_listener(
                        listener,
                        &state,
                        &expected_path,
                        timeout,
                        Some(cancel_rx),
                    )
                    .await?;

                reload_or_probe_daemon(&paths, &api_base, &provider)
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

    pub fn start_cli_login(&self, cli_bin: String) {
        let paths = self.paths.clone();
        let api_base = self.api_base_url.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);

        self.rt.spawn(async move {
            let result: Result<AuthReloadInfo, String> = (async {
                paths.ensure_dirs().map_err(|e| e.to_string())?;
                let bin = if cli_bin.trim().is_empty() {
                    "box".to_string()
                } else {
                    cli_bin.trim().to_string()
                };
                AuthModeConfig {
                    mode: "cli".to_string(),
                    cli_bin: Some(PathBuf::from(&bin)),
                }
                .save(&paths.auth_mode_path())
                .map_err(|e| e.to_string())?;

                let mut cfg = BoxCliConfig::new(paths.root());
                cfg.bin_path = PathBuf::from(bin);
                let provider = BoxCliBridgeProvider::new(cfg);
                provider
                    .interactive_login()
                    .await
                    .map_err(|e| e.to_string())?;

                reload_or_probe_daemon(&paths, &api_base, &provider).await
            })
            .await;

            let _ = tx.send(UiEvent::AuthFlowCompleted(result));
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

    pub fn complete_setup_and_sync(&self, default_root_path: String, enable_autostart: bool) {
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

    pub fn resolve_conflict(&self, box_id: String, choice: ConflictResolutionDto) {
        self.spawn_ipc(
            IpcRequest::ResolveConflict { box_id, choice },
            map_ack_feedback,
        );
    }

    pub fn apply_recovery(&self, action: RecoveryAction) {
        self.spawn_ipc(IpcRequest::ApplyRecovery { action }, map_ack_feedback);
    }

    pub fn pick_directory(&self, target: DirPickTarget, initial_dir: PathBuf) {
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        std::thread::spawn(move || {
            let picked = run_native_dir_picker(&initial_dir);
            let _ = tx.send(UiEvent::DirectoryPicked {
                target,
                path: picked,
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

fn run_native_dir_picker(initial_dir: &Path) -> Option<PathBuf> {
    let start = if initial_dir.exists() {
        initial_dir.to_path_buf()
    } else if let Some(parent) = initial_dir.parent().filter(|p| p.exists()) {
        parent.to_path_buf()
    } else {
        PathBuf::from("/")
    };

    if let Ok(out) = std::process::Command::new("kdialog")
        .arg("--getexistingdirectory")
        .arg(&start)
        .output()
    {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return Some(PathBuf::from(s));
            }
        }
    }

    if let Ok(out) = std::process::Command::new("zenity")
        .args(["--file-selection", "--directory"])
        .arg(format!("--filename={}/", start.display()))
        .output()
    {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return Some(PathBuf::from(s));
            }
        }
    }

    None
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
        assert!(got_cancelled, "expected AuthFlowCancelled after cancel_auth_login");

        let rebound = StdTcpListener::bind(("127.0.0.1", port))
            .expect("loopback OAuth port must be released immediately after cancel");
        drop(rebound);
        let _ = std::fs::remove_dir_all(&home_dir);
    }
}
