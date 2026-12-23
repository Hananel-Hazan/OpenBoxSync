//! Core daemon status, auth, sync, links, updates, recovery, hydration, and badges IPC requests.

use super::{
    AtomicBoolResetGuard, AuthReloadInfo, IpcBridge, NativeOAuthLoginRequest, UiEvent,
    LONG_IPC_TIMEOUT,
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
use openboxsync_core::db::SyncMode;
use openboxsync_core::ipc::{
    ConflictResolutionDto, DaemonStatus, IpcClient, IpcPayload, IpcRequest, IpcResponse,
    NotificationMode, RecoveryAction, SharedLinkAccess, UnsyncedRemoteFolderEntryDto,
};
use openboxsync_core::pacing::AdaptivePacingPolicy;
use openboxsync_core::paths::{
    open_url_on_host, spawn_detached_daemon, AppPaths, DetachedDaemonLaunch,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;

impl IpcBridge {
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
        self.start_native_oauth_login_with_endpoints(NativeOAuthLoginRequest {
            client_id,
            client_secret,
            redirect_uri,
            preset,
            endpoints,
            timeout: DEFAULT_OAUTH_LOGIN_TIMEOUT,
            open_browser: true,
        });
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
        self.start_native_oauth_login_with_endpoints(NativeOAuthLoginRequest {
            client_id,
            client_secret,
            redirect_uri,
            preset: BoxCloudPreset::Standard,
            endpoints: BoxCloudPreset::Standard.endpoints(),
            timeout,
            open_browser,
        });
    }

    pub fn start_native_oauth_login_with_endpoints(&self, req: NativeOAuthLoginRequest) {
        let NativeOAuthLoginRequest {
            client_id,
            client_secret,
            redirect_uri,
            preset,
            endpoints,
            timeout,
            open_browser,
        } = req;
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
