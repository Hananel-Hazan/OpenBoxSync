mod fonts;
mod ipc_bridge;
mod state;
mod theme;
mod views;

use crate::fonts::{
    bidi_cached, bidi_display, configure_base_unicode_fonts, install_cjk_fallback_font,
    take_pending_cjk_load_request,
};

use crate::ipc_bridge::{
    send_ui_activation_signal, ActionJobOutcome, IpcBridge, NativeDirPickOutcome,
    UiActivationSignal, UiEvent, UI_INSTANCE_LOCK_FILENAME,
};
use crate::state::{
    friendly_action_error, is_daemon_socket_down_error, is_daemon_timeout_error,
    is_daemon_unreachable_error, ActiveTab, AdoptionModalState, DirtyDeselectModal,
    StatusActionState, SubtreeDirtyModal, UiAppState,
};
use crate::theme::{
    apply_preferences, callout_frame, friendly_short_status, friendly_sync_mode_label, muted_text,
    primary_button, sidebar_nav_item, status_dot, status_pill, throttled_activity_indicator, Tone,
    UiTheme,
};
use anyhow::Result;
use clap::Parser;
use openboxsync_core::box_api::{DEFAULT_BOX_API_BASE_URL, DEFAULT_BOX_UPLOAD_BASE_URL};
use openboxsync_core::db::SyncMode;
use openboxsync_core::ipc::DaemonPhase;
use openboxsync_core::paths::{
    ensure_not_running_as_root, sanitize_host_command_env, AppPaths, RealUserHome,
};
use openboxsync_core::updater::SemVer;
use openboxsync_core::UNOFFICIAL_NOTICE;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

const DAEMON_START_GRACE_SECS: u64 = 45;
const UI_RELAUNCHED_FROM_ENV_VAR: &str = "OPENBOXSYNC_UI_RELAUNCHED_FROM";

type PendingUiUpgradeRelaunch = Arc<StdMutex<Option<(PathBuf, Option<&'static str>)>>>;

fn tab_to_cli_flag(tab: ActiveTab) -> Option<&'static str> {
    match tab {
        ActiveTab::Overview | ActiveTab::Settings => None,
        ActiveTab::Folders => Some("--folders"),
        ActiveTab::Recovery => Some("--recovery"),
        ActiveTab::Conflicts => Some("--conflicts"),
        ActiveTab::Setup => Some("--setup"),
    }
}

fn spawn_upgraded_ui_appimage(
    appimage_path: &std::path::Path,
    state_root: &std::path::Path,
    tab_flag: Option<&str>,
    api_base_url: &str,
    upload_base_url: &str,
) {
    let mut cmd = Command::new(appimage_path);
    if let Ok(rh) = RealUserHome::resolve() {
        sanitize_host_command_env(&mut cmd, &rh, Some(state_root));
    }
    cmd.arg("--home").arg(state_root).arg("--ui");
    if let Some(flag) = tab_flag {
        cmd.arg(flag);
    }
    cmd.arg("--api-base-url")
        .arg(api_base_url)
        .arg("--upload-base-url")
        .arg(upload_base_url)
        .env(UI_RELAUNCHED_FROM_ENV_VAR, openboxsync_core::APP_VERSION)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for token_var in ["XDG_ACTIVATION_TOKEN", "DESKTOP_STARTUP_ID"] {
        if let Some(val) = std::env::var_os(token_var).filter(|v| !v.is_empty()) {
            cmd.env(token_var, val);
        }
    }
    let _ = cmd.spawn();
}

#[derive(Parser, Debug)]
#[command(
    name = "openboxsync-ui",
    version = openboxsync_core::APP_VERSION,
    about = "On-demand GUI helper for OpenBoxSync (Unofficial — not affiliated with Box, Inc.)",
    after_help = UNOFFICIAL_NOTICE
)]
struct UiArgs {
    #[arg(long, env = "OPENBOXSYNC_HOME")]
    home: Option<PathBuf>,
    #[arg(long)]
    setup: bool,
    #[arg(long)]
    folders: bool,
    #[arg(long)]
    adopt: bool,
    #[arg(long)]
    cloud_here: bool,
    #[arg(long)]
    conflicts: bool,
    #[arg(long)]
    recovery: bool,
    #[arg(long, hide = true, allow_hyphen_values = true)]
    target_path: Option<String>,
    #[arg(hide = true)]
    ui_targets: Vec<String>,
    #[arg(long, default_value = DEFAULT_BOX_API_BASE_URL)]
    api_base_url: String,
    #[arg(long, hide = true, default_value = DEFAULT_BOX_UPLOAD_BASE_URL)]
    upload_base_url: String,
    #[arg(long, hide = true)]
    daemon_starting: bool,
    #[arg(long, hide = true)]
    auto_close_ms: Option<u64>,
    #[arg(long, hide = true)]
    smoke_check: bool,
}

fn main() -> Result<()> {
    let args = UiArgs::parse();
    ensure_not_running_as_root()?;
    let paths = AppPaths::resolve(args.home.clone())?;
    let explicit_special_tab = args.recovery || args.conflicts || args.adopt || args.setup;
    let initial_tab = if args.recovery {
        ActiveTab::Recovery
    } else if args.conflicts {
        ActiveTab::Conflicts
    } else if args.folders || args.adopt || args.cloud_here {
        ActiveTab::Folders
    } else if args.setup {
        ActiveTab::Setup
    } else {
        ActiveTab::Overview
    };
    let open_adopt_on_start = args.adopt;
    let open_cloud_here_on_start = args.cloud_here;
    let decoded_cli_target = args
        .target_path
        .as_deref()
        .or_else(|| args.ui_targets.first().map(|s| s.as_str()))
        .filter(|s| !s.trim().is_empty())
        .map(|raw| {
            let p = openboxsync_core::desktop_args::decode_cli_path_or_file_uri(raw, None)
                .map_err(|e| anyhow::anyhow!(e))?;
            if p.is_absolute() {
                Ok::<PathBuf, anyhow::Error>(p)
            } else {
                Ok(std::env::current_dir()?.join(p))
            }
        })
        .transpose()?
        .map(|p| p.display().to_string());
    let daemon_starting = args.daemon_starting;

    if args.smoke_check {
        println!(
            "openboxsync-ui smoke-check ok (state_root={}, initial_tab={initial_tab:?})",
            paths.root().display()
        );
        return Ok(());
    }

    let lock_path = paths.root().join(UI_INSTANCE_LOCK_FILENAME);
    let _ui_instance_lock =
        match openboxsync_core::platform::AdvisoryFileLock::try_acquire_exclusive(&lock_path) {
            Ok(Some(lock)) => Some(lock),
            Ok(None) => {
                let tab_name = match initial_tab {
                    ActiveTab::Overview => "overview",
                    ActiveTab::Folders => "folders",
                    ActiveTab::Settings => "settings",
                    ActiveTab::Recovery => "recovery",
                    ActiveTab::Conflicts => "conflicts",
                    ActiveTab::Setup => "setup",
                };
                let sig = UiActivationSignal {
                    tab: Some(tab_name.to_string()),
                    open_adopt: open_adopt_on_start,
                    open_cloud_here: open_cloud_here_on_start,
                    target_path: decoded_cli_target,
                    ..Default::default()
                };
                let _ = send_ui_activation_signal(paths.root(), &sig);
                return Ok(());
            }
            Err(_) => None,
        };

    let state_root_for_relaunch = paths.root().to_path_buf();
    let api_url_for_relaunch = args.api_base_url.clone();
    let upload_url_for_relaunch = args.upload_base_url.clone();
    let relaunch_on_exit: PendingUiUpgradeRelaunch = Arc::new(StdMutex::new(None));
    let relaunch_slot_for_app = Arc::clone(&relaunch_on_exit);

    let bridge = IpcBridge::new_with_urls(
        paths.clone(),
        args.api_base_url.clone(),
        args.upload_base_url.clone(),
    )?;
    if daemon_starting {
        bridge.refresh_status();
    } else {
        bridge.refresh_all();
    }

    let auto_close_at = args
        .auto_close_ms
        .map(|ms| Instant::now() + Duration::from_millis(ms));

    let window_title = format!("OpenBoxSync v{}", openboxsync_core::APP_VERSION);
    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1060.0, 710.0])
            .with_min_inner_size([760.0, 520.0])
            .with_title(window_title.clone())
            .with_app_id("openboxsync")
            .with_icon(std::sync::Arc::new(build_window_icon())),
        ..Default::default()
    };

    eframe::run_native(
        &window_title,
        native_options,
        Box::new(move |cc| {
            let font_defs = configure_base_unicode_fonts(&cc.egui_ctx);
            bridge.bind_egui_ctx(&cc.egui_ctx);
            let mut state = UiAppState::new(paths, initial_tab);
            if daemon_starting {
                state.mark_daemon_starting(Duration::from_secs(DAEMON_START_GRACE_SECS));
            }
            apply_preferences(&cc.egui_ctx, &state.prefs);
            state.prefs_applied = true;
            if open_adopt_on_start {
                let default_dir = decoded_cli_target
                    .clone()
                    .unwrap_or_else(|| state.effective_default_sync_root());
                state.adoption_modal = Some(AdoptionModalState::open(
                    default_dir,
                    "0".to_string(),
                    "Box".to_string(),
                    SyncMode::ActiveTwoWay,
                ));
            } else {
                if let Some(ref target) = decoded_cli_target {
                    state.pending_focus_target_path = Some(target.clone());
                }
                if open_cloud_here_on_start {
                    state.pending_cloud_here_path = Some(decoded_cli_target.unwrap_or_default());
                }
            }
            Ok(Box::new(OpenBoxSyncUiApp {
                state,
                bridge,
                font_defs,
                last_poll: Instant::now(),
                auto_close_at,
                close_requested: false,
                pending_window_focus: false,
                auto_redirect_to_setup: !explicit_special_tab,
                relaunch_on_exit: relaunch_slot_for_app,
            }))
        }),
    )
    .map_err(|e| anyhow::anyhow!("eframe error: {e}"))?;

    // Release the single-instance lock BEFORE spawning any upgraded replacement UI window.
    drop(_ui_instance_lock);
    let pending_relaunch = relaunch_on_exit
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    if let Some((appimage_path, tab_flag)) = pending_relaunch {
        spawn_upgraded_ui_appimage(
            &appimage_path,
            &state_root_for_relaunch,
            tab_flag,
            &api_url_for_relaunch,
            &upload_url_for_relaunch,
        );
    }

    Ok(())
}

struct OpenBoxSyncUiApp {
    state: UiAppState,
    bridge: IpcBridge,
    font_defs: egui::FontDefinitions,
    last_poll: Instant,
    auto_close_at: Option<Instant>,
    close_requested: bool,
    pending_window_focus: bool,
    auto_redirect_to_setup: bool,
    relaunch_on_exit: PendingUiUpgradeRelaunch,
}

impl OpenBoxSyncUiApp {
    fn reload_expanded_folder_listings(&mut self) {
        let auth_ok = self
            .state
            .daemon_status
            .as_ref()
            .is_some_and(|s| s.auth_configured);
        self.state.folder_cache.clear();
        if !auth_ok || !matches!(self.state.active_tab, ActiveTab::Folders | ActiveTab::Setup) {
            return;
        }
        let ids: Vec<String> = self.state.expanded_folders.iter().cloned().collect();
        for fid in ids {
            self.state.folder_cache.set_loading(&fid);
            self.bridge.load_box_folder(fid, None, false);
        }
    }

    fn drain_events(&mut self, ctx: &egui::Context) {
        while let Some(ev) = self.bridge.try_recv() {
            match ev {
                UiEvent::ExternalActivationRequested(sig) => {
                    if sig.quit_for_upgrade {
                        if let Some(raw_appimage) = sig
                            .relaunch_appimage_path
                            .as_deref()
                            .filter(|s| !s.trim().is_empty())
                        {
                            *self
                                .relaunch_on_exit
                                .lock()
                                .unwrap_or_else(|e| e.into_inner()) = Some((
                                PathBuf::from(raw_appimage),
                                tab_to_cli_flag(self.state.active_tab),
                            ));
                        }
                        self.close_requested = true;
                        continue;
                    }
                    self.pending_window_focus = true;
                    if let Some(ref tab) = sig.tab {
                        self.state.active_tab = match tab.as_str() {
                            "folders" => ActiveTab::Folders,
                            "settings" => ActiveTab::Settings,
                            "recovery" => ActiveTab::Recovery,
                            "conflicts" => ActiveTab::Conflicts,
                            "setup" => ActiveTab::Setup,
                            _ => ActiveTab::Overview,
                        };
                    }
                    if sig.open_adopt {
                        let default_dir = sig
                            .target_path
                            .unwrap_or_else(|| self.state.effective_default_sync_root());
                        self.state.active_tab = ActiveTab::Folders;
                        self.state.adoption_modal = Some(AdoptionModalState::open(
                            default_dir,
                            "0".to_string(),
                            "Box".to_string(),
                            SyncMode::ActiveTwoWay,
                        ));
                    } else {
                        if let Some(ref target) = sig.target_path {
                            self.state.pending_focus_target_path = Some(target.clone());
                        }
                        if sig.open_cloud_here {
                            self.state.active_tab = ActiveTab::Folders;
                            self.state.pending_cloud_here_path =
                                Some(sig.target_path.unwrap_or_default());
                        }
                        self.state.apply_pending_cli_targets(&self.bridge);
                    }
                }
                UiEvent::DaemonStatusUpdated(Ok(status)) => {
                    let was_disconnected =
                        self.state.daemon_status.is_none() || self.state.last_ipc_error.is_some();
                    self.state.consecutive_unreachable_polls = 0;
                    self.state.folder_cache.sync_root_assignments(&status.roots);
                    self.state.sync_mount_point_tree_state(&status.roots);
                    self.state.setup.enable_autostart = status.autostart_enabled;
                    self.state.setup.enable_desktop_shortcut = status.desktop_shortcut_enabled;
                    if self.auto_redirect_to_setup {
                        self.auto_redirect_to_setup = false;
                        if status.phase == DaemonPhase::NeedsFirstRunSetup {
                            self.state.active_tab = ActiveTab::Setup;
                        } else if status.phase == DaemonPhase::PausedNeedsRecovery {
                            self.state.active_tab = ActiveTab::Recovery;
                        }
                    }
                    let roots_changed = self
                        .state
                        .daemon_status
                        .as_ref()
                        .is_none_or(|prev| prev.roots != status.roots);
                    self.state.reconcile_cb_confirm_delete_armed(&status);
                    let daemon_upgraded_ahead =
                        status.version.as_deref().is_some_and(|dv| {
                            match (
                                SemVer::parse(dv),
                                SemVer::parse(openboxsync_core::APP_VERSION),
                            ) {
                                (Ok(d_ver), Ok(u_ver)) => d_ver > u_ver,
                                _ => false,
                            }
                        });
                    if let Some(ref ts) = status.transfer_settings {
                        self.state.transfer_pacing_ui.sync_from_dto(ts, false);
                    }
                    self.state.daemon_status = Some(status);
                    self.state.daemon_starting_until = None;
                    self.state.daemon_stopped_by_user = false;
                    self.state.last_ipc_error = None;
                    self.state.apply_pending_cli_targets(&self.bridge);
                    if daemon_upgraded_ahead {
                        let already_relaunched_from_this_ver =
                            std::env::var(UI_RELAUNCHED_FROM_ENV_VAR).ok().as_deref()
                                == Some(openboxsync_core::APP_VERSION);
                        let modal_or_auth_busy = self.state.adoption_modal.is_some()
                            || self.state.dirty_modal.is_some()
                            || self.state.subtree_dirty_modal.is_some()
                            || self.state.confirm_stop_sync_modal.is_some()
                            || self.state.setup.login_in_flight
                            || self.state.setup.auth_busy
                            || self.state.self_update_in_flight;
                        if !already_relaunched_from_this_ver && !modal_or_auth_busy {
                            if let Some(appimage_path) = self.state.installed_appimage_path_cached()
                            {
                                *self
                                    .relaunch_on_exit
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner()) =
                                    Some((appimage_path, tab_to_cli_flag(self.state.active_tab)));
                                self.close_requested = true;
                            }
                        }
                    }
                    if was_disconnected {
                        if self.state.banner.as_ref().is_some_and(|(is_err, msg)| {
                            *is_err && is_daemon_unreachable_error(msg)
                        }) {
                            self.state.banner = None;
                        }
                        self.bridge.refresh_system_info();
                        self.bridge.refresh_hydration_status();
                        self.bridge.refresh_badges_status();
                        self.state.ignore_ui.load_error = None;
                        self.bridge.refresh_ignore_rules();
                        self.bridge.refresh_conflicts();
                        self.bridge.refresh_activity();
                    }
                    if roots_changed {
                        let visible = self.state.collect_visible_badge_query_paths();
                        if !visible.is_empty() {
                            self.bridge.query_path_badges(visible);
                        }
                    }
                }
                UiEvent::DaemonStatusUpdated(Err(err)) => {
                    if is_daemon_socket_down_error(&err) {
                        self.state.consecutive_unreachable_polls =
                            self.state.consecutive_unreachable_polls.saturating_add(1);
                        if self.state.daemon_status.is_none()
                            || self.state.consecutive_unreachable_polls >= 2
                        {
                            self.state.daemon_status = None;
                            self.state.cb_confirm_delete_armed = None;
                        }
                    }
                    self.state.last_ipc_error = Some(err);
                }
                UiEvent::SystemInfoUpdated(Ok(info)) => {
                    if !self.state.setup.default_root_initialized_from_sys
                        && self.state.setup.default_root_path.is_empty()
                    {
                        self.state.setup.default_root_path = info.default_sync_root.clone();
                        self.state.setup.default_root_initialized_from_sys = true;
                    }
                    if let Some(ref mut modal) = self.state.adoption_modal {
                        if modal.local_dir == "~/Box" || modal.local_dir.trim().is_empty() {
                            modal.local_dir = info.default_sync_root.clone();
                        }
                    }
                    self.state.system_info = Some(info);
                }
                UiEvent::SystemInfoUpdated(Err(err)) => {
                    self.state.last_ipc_error = Some(err);
                }
                UiEvent::ConflictsUpdated(Ok(conflicts)) => {
                    self.state.conflicts = conflicts;
                }
                UiEvent::ConflictsUpdated(Err(_)) => {}
                UiEvent::ActivityUpdated(Ok(activity)) => {
                    self.state.activity = activity;
                }
                UiEvent::ActivityUpdated(Err(_)) => {}
                UiEvent::AuthUrlGenerated(url) => {
                    self.state.setup.auth_url_preview = Some(url);
                }
                UiEvent::CliLoginOutputLine(line) => {
                    self.state.setup.push_cli_output_line(line);
                }
                UiEvent::BoxCliProbed(res) => {
                    self.state.setup.cli_probe_busy = false;
                    self.state.setup.cli_version_probe = Some(res);
                }
                UiEvent::UnsyncedRemoteFoldersLoaded {
                    queried_path,
                    result,
                } => {
                    if let Some(ref mut modal) = self.state.unsynced_here_modal {
                        if modal.target_dir == queried_path {
                            modal.loading = false;
                            match result {
                                Ok(dto) => {
                                    modal.error = None;
                                    modal.result = Some(dto);
                                }
                                Err(err) => {
                                    let show_tech = self.state.show_technical();
                                    if let Some(ref mut m) = self.state.unsynced_here_modal {
                                        m.error =
                                            Some(friendly_action_error(None, &err, show_tech));
                                    }
                                }
                            }
                        }
                    }
                }
                UiEvent::UnsyncedFolderIncluded {
                    queried_path,
                    box_folder_id,
                    result,
                } => {
                    if let Some(ref mut modal) = self.state.unsynced_here_modal {
                        modal.action_in_flight_ids.remove(&box_folder_id);
                    }
                    match result {
                        Ok((summary, status_opt)) => {
                            if let Some(status) = status_opt {
                                self.state.folder_cache.sync_root_assignments(&status.roots);
                                self.state.sync_mount_point_tree_state(&status.roots);
                                self.state.reconcile_cb_confirm_delete_armed(&status);
                                self.state.daemon_status = Some(status);
                            }
                            self.state.folder_cache.clear();
                            self.state.banner = Some((false, summary));
                            if let Some(ref mut modal) = self.state.unsynced_here_modal {
                                if modal.target_dir == queried_path {
                                    if let Some(ref mut dto) = modal.result {
                                        dto.unsynced_folders.retain(|e| e.box_id != box_folder_id);
                                    }
                                }
                            }
                            self.bridge.refresh_status();
                            self.bridge.refresh_hydration_status();
                        }
                        Err(err) => {
                            let friendly =
                                friendly_action_error(None, &err, self.state.show_technical());
                            if let Some(ref mut modal) = self.state.unsynced_here_modal {
                                if modal.target_dir == queried_path {
                                    modal.error = Some(friendly.clone());
                                }
                            }
                            self.state.banner = Some((true, friendly));
                        }
                    }
                }
                UiEvent::AuthFlowCompleted(Ok(info)) => {
                    self.state.setup.auth_busy = false;
                    self.state.setup.login_in_flight = false;
                    self.state.setup.auth_url_preview = None;
                    self.state.setup.clear_auth_feedback();
                    self.state.setup.verified_user = info.user_name.or(info.user_login);
                    self.state.setup.verified_enterprise = info.enterprise;
                    if let Some(status) = info.status {
                        self.state.folder_cache.sync_root_assignments(&status.roots);
                        self.state.reconcile_cb_confirm_delete_armed(&status);
                        self.state.daemon_status = Some(status);
                    }
                    self.reload_expanded_folder_listings();
                    self.state.banner = Some((false, "Box authentication verified.".to_string()));
                }
                UiEvent::AuthFlowCompleted(Err(err)) => {
                    self.state.setup.auth_busy = false;
                    self.state.setup.login_in_flight = false;
                    self.state.setup.record_auth_error(err.clone());
                    self.state.banner = Some((true, format!("Authentication failed: {err}")));
                }
                UiEvent::AuthFlowCancelled => {
                    self.state.setup.auth_busy = false;
                    self.state.setup.login_in_flight = false;
                    self.state.setup.auth_url_preview = None;
                    self.state.banner = Some((false, "Box login cancelled.".to_string()));
                }
                UiEvent::FolderPageLoaded {
                    folder_id,
                    append,
                    result,
                } => match result {
                    Ok(listing) => {
                        self.state.folder_cache.apply_listing(listing, append);
                        let visible = self.state.collect_visible_badge_query_paths();
                        if !visible.is_empty() {
                            self.bridge.query_path_badges(visible);
                        }
                    }
                    Err(err) => self
                        .state
                        .folder_cache
                        .set_error_for_load(&folder_id, err, append),
                },
                UiEvent::ActionJobStarted { id } => {
                    self.state.action_queue.mark_started(id);
                }
                UiEvent::ActionJobProgress { id, detail } => {
                    self.state.action_queue.mark_progress(id, detail);
                }
                UiEvent::ActionJobFinished { id, outcome } => {
                    self.handle_action_job_finished(id, *outcome);
                }
                UiEvent::SetupCompleted(Ok((msg, status))) => {
                    self.state.setup.finishing = false;
                    self.state.folder_cache.sync_root_assignments(&status.roots);
                    self.state.sync_mount_point_tree_state(&status.roots);
                    self.state.setup.enable_autostart = status.autostart_enabled;
                    self.state.setup.enable_desktop_shortcut = status.desktop_shortcut_enabled;
                    self.state.reconcile_cb_confirm_delete_armed(&status);
                    self.state.daemon_status = Some(status);
                    self.reload_expanded_folder_listings();
                    self.state.banner = Some((false, msg));
                    if self.state.active_tab == ActiveTab::Setup {
                        self.state.active_tab = ActiveTab::Overview;
                    }
                }
                UiEvent::SetupCompleted(Err(err)) => {
                    self.state.setup.finishing = false;
                    self.state.banner = Some((true, format!("Setup failed: {err}")));
                }
                UiEvent::ActionFeedback(res) => {
                    if self.state.handle_action_feedback(res) {
                        self.bridge.refresh_conflicts();
                        self.bridge.refresh_activity();
                    }
                }
                UiEvent::RecoveryActionFinished {
                    sync_root_id,
                    result,
                } => {
                    if self
                        .state
                        .handle_recovery_action_finished(sync_root_id, result)
                    {
                        self.bridge.refresh_conflicts();
                        self.bridge.refresh_activity();
                    }
                }
                UiEvent::MoveCopyActionFinished { entry_id, result } => {
                    if self
                        .state
                        .handle_move_copy_action_finished(entry_id, result)
                    {
                        self.bridge.refresh_conflicts();
                        self.bridge.refresh_activity();
                    }
                }
                UiEvent::SyncNowFinished(res) => {
                    self.state.sync_now_in_flight = false;
                    match res {
                        Ok((msg, status_opt)) => {
                            if let Some(status) = status_opt {
                                self.state.folder_cache.sync_root_assignments(&status.roots);
                                self.state.sync_mount_point_tree_state(&status.roots);
                                self.state.reconcile_cb_confirm_delete_armed(&status);
                                self.state.daemon_status = Some(status);
                            }
                            self.reload_expanded_folder_listings();
                            self.state.banner = Some((false, msg));
                            self.bridge.refresh_conflicts();
                            self.bridge.refresh_activity();
                        }
                        Err(err) => {
                            self.state.banner = Some((true, err));
                        }
                    }
                }
                UiEvent::ScanFinished(res) => {
                    self.state.scan_in_flight = false;
                    match res {
                        Ok((msg, status_opt)) => {
                            if let Some(status) = status_opt {
                                self.state.folder_cache.sync_root_assignments(&status.roots);
                                self.state.sync_mount_point_tree_state(&status.roots);
                                self.state.reconcile_cb_confirm_delete_armed(&status);
                                self.state.daemon_status = Some(status);
                            }
                            self.state.banner = Some((false, msg));
                            self.bridge.refresh_conflicts();
                            self.bridge.refresh_activity();
                        }
                        Err(err) => {
                            self.state.banner = Some((true, err));
                        }
                    }
                }
                UiEvent::ConflictResolved { box_id, result } => {
                    self.state.resolving_conflict_ids.remove(&box_id);
                    match result {
                        Ok((msg, status_opt)) => {
                            if let Some(status) = status_opt {
                                self.state.folder_cache.sync_root_assignments(&status.roots);
                                self.state.sync_mount_point_tree_state(&status.roots);
                                self.state.reconcile_cb_confirm_delete_armed(&status);
                                self.state.daemon_status = Some(status);
                            }
                            self.state.banner = Some((false, msg));
                            self.bridge.refresh_conflicts();
                            self.bridge.refresh_activity();
                        }
                        Err(err) => {
                            self.state.banner = Some((true, err));
                            self.bridge.refresh_conflicts();
                        }
                    }
                }
                UiEvent::HydrationStatusUpdated(Ok(dto)) => {
                    self.state.hydration_form.sync_from_dto(&dto, false);
                    self.state.hydration_status = Some(dto);
                }
                UiEvent::HydrationStatusUpdated(Err(err)) => {
                    if !self.state.should_suppress_hydration_error_banner(&err) {
                        self.state.banner =
                            Some((true, format!("Hydration cache update failed: {err}")));
                    }
                }
                UiEvent::HydrationCacheMoved(Ok(dto)) => {
                    self.state.move_cache_in_flight = false;
                    self.state.hydration_form.cache_dir_dirty = false;
                    self.state.hydration_form.sync_from_dto(&dto, true);
                    self.state.hydration_status = Some(dto.clone());
                    self.state.banner = Some((
                        false,
                        format!("Moved temporary cache to `{}`.", dto.cache_dir),
                    ));
                }
                UiEvent::HydrationCacheMoved(Err(err)) => {
                    self.state.move_cache_in_flight = false;
                    self.state.hydration_form.cache_dir_dirty = true;
                    let friendly = friendly_action_error(None, &err, self.state.show_technical());
                    self.state.banner = Some((true, format!("Move cache failed: {friendly}")));
                }
                UiEvent::HydrationCacheEmptied(Ok((_blocks, bytes, dto))) => {
                    self.state.hydration_form.sync_from_dto(&dto, false);
                    self.state.hydration_status = Some(dto);
                    self.state.banner = Some((
                        false,
                        format!(
                            "Cleared temporary cache ({} freed).",
                            crate::state::format_bytes(bytes as i64)
                        ),
                    ));
                    let visible = self.state.collect_visible_badge_query_paths();
                    if !visible.is_empty() {
                        self.bridge.query_path_badges(visible);
                    }
                }
                UiEvent::HydrationCacheEmptied(Err(err)) => {
                    self.state.banner = Some((true, format!("Empty cache failed: {err}")));
                }
                UiEvent::PathBadgesUpdated(Ok(entries)) => {
                    self.state.apply_path_badges(entries);
                }
                UiEvent::PathBadgesUpdated(Err(_)) => {}
                UiEvent::BadgesStatusUpdated(Ok(dto)) => {
                    self.state.badges_status = Some(dto);
                }
                UiEvent::BadgesStatusUpdated(Err(_)) => {}
                UiEvent::BadgesToggled(res) => {
                    if self.state.handle_badges_toggled(res) {
                        self.bridge.refresh_status();
                    }
                }
                UiEvent::AdoptionJobProgress {
                    job_id,
                    kind,
                    progress,
                } => {
                    if let Some(ref mut modal) = self.state.adoption_modal {
                        modal.active_job_id = Some(job_id);
                        modal.active_job_kind = Some(kind);
                        modal.busy_label = Some(progress.message.clone());
                        modal.job_progress = Some(progress);
                    }
                }
                UiEvent::AdoptionJobCancelled { kind } => {
                    if let Some(ref mut modal) = self.state.adoption_modal {
                        modal.clear_busy();
                    }
                    let msg = match kind {
                        openboxsync_core::adopt::AdoptionJobKind::Scan => {
                            "Adoption scan cancelled."
                        }
                        openboxsync_core::adopt::AdoptionJobKind::Execute => {
                            "Folder adoption cancelled."
                        }
                    };
                    self.state.banner = Some((false, msg.to_string()));
                }
                UiEvent::AdoptionCancelFailed(err) => {
                    if let Some(ref mut modal) = self.state.adoption_modal {
                        modal.cancel_requested = false;
                        modal.last_error = Some(err.clone());
                    }
                    self.state.banner =
                        Some((true, format!("Could not cancel adoption job: {err}")));
                }
                UiEvent::AdoptionPreviewLoaded(Ok(preview)) => {
                    if let Some(ref mut modal) = self.state.adoption_modal {
                        modal.apply_preview(*preview);
                    }
                }
                UiEvent::AdoptionPreviewLoaded(Err(err)) => {
                    if let Some(ref mut modal) = self.state.adoption_modal {
                        modal.clear_busy();
                        modal.last_error = Some(err.clone());
                    }
                    self.state.banner = Some((true, format!("Adoption scan failed: {err}")));
                }
                UiEvent::AdoptionCompleted(Ok((report, status))) => {
                    let msg = format!(
                        "Adopted `{}` ({} zero-transfer linked, {} uploaded, {} downloaded).",
                        report.sync_root.name,
                        report.adopted_matched,
                        report.uploads,
                        report.downloads
                    );
                    self.state.folder_cache.sync_root_assignments(&status.roots);
                    self.state.sync_mount_point_tree_state(&status.roots);
                    self.state.setup.enable_autostart = status.autostart_enabled;
                    self.state.setup.enable_desktop_shortcut = status.desktop_shortcut_enabled;
                    self.state.reconcile_cb_confirm_delete_armed(&status);
                    self.state.daemon_status = Some(*status);
                    if let Some(ref mut modal) = self.state.adoption_modal {
                        modal.apply_report(*report);
                    }
                    self.reload_expanded_folder_listings();
                    self.state.banner = Some((false, msg));
                    self.bridge.refresh_hydration_status();
                    let visible = self.state.collect_visible_badge_query_paths();
                    if !visible.is_empty() {
                        self.bridge.query_path_badges(visible);
                    }
                }
                UiEvent::AdoptionCompleted(Err(err)) => {
                    if let Some(ref mut modal) = self.state.adoption_modal {
                        modal.clear_busy();
                        modal.last_error = Some(err.clone());
                    }
                    self.state.banner = Some((true, format!("Folder adoption failed: {err}")));
                }
                UiEvent::OnlineOnlyRootRenamed(Ok((root, status))) => {
                    self.state.rename_online_only_modal = None;
                    self.state.folder_cache.sync_root_assignments(&status.roots);
                    self.state.sync_mount_point_tree_state(&status.roots);
                    self.state.reconcile_cb_confirm_delete_armed(&status);
                    self.state.daemon_status = Some(status);
                    self.reload_expanded_folder_listings();
                    self.state.banner = Some((
                        false,
                        format!(
                            "Renamed Online-Only folder to `{}` ({}).",
                            root.name, root.effective_path
                        ),
                    ));
                    self.bridge.refresh_hydration_status();
                    let visible = self.state.collect_visible_badge_query_paths();
                    if !visible.is_empty() {
                        self.bridge.query_path_badges(visible);
                    }
                }
                UiEvent::OnlineOnlyRootRenamed(Err(err)) => {
                    if let Some(ref mut modal) = self.state.rename_online_only_modal {
                        modal.busy = false;
                        modal.last_error = Some(err.clone());
                    }
                    self.state.banner =
                        Some((true, format!("Rename Online-Only folder failed: {err}")));
                }
                UiEvent::DirectoryPicked {
                    target,
                    outcome,
                    initial_dir,
                } => match outcome {
                    NativeDirPickOutcome::Selected(picked) => {
                        self.state.apply_picked_directory(target, picked);
                    }
                    NativeDirPickOutcome::Cancelled => {}
                    NativeDirPickOutcome::Unavailable => {
                        self.state.open_fallback_dir_picker(
                            target,
                            &initial_dir,
                            Some(ctx.clone()),
                        );
                    }
                },
                UiEvent::DaemonStartRequested(Ok(_pid)) => {
                    if self.state.daemon_status.is_none() {
                        self.state
                            .mark_daemon_starting(Duration::from_secs(DAEMON_START_GRACE_SECS));
                    }
                    self.bridge.refresh_status();
                }
                UiEvent::DaemonStartRequested(Err(err)) => {
                    self.state.daemon_starting_until = None;
                    self.state.banner = Some((
                        true,
                        format!("Could not start background sync service: {err}"),
                    ));
                }
                UiEvent::DaemonStopped(Ok(msg)) => {
                    self.state.daemon_status = None;
                    self.state.cb_confirm_delete_armed = None;
                    self.state.daemon_starting_until = None;
                    self.state.daemon_stopped_by_user = true;
                    self.state.last_ipc_error = None;
                    self.state.banner = Some((false, msg));
                }
                UiEvent::DaemonStopped(Err(err)) => {
                    self.state.banner = Some((true, err));
                }
                UiEvent::UpdateStatusRefreshed(Ok((dto, manual))) => {
                    self.state.update_check_in_flight = false;
                    if manual {
                        if let Some(ref rel) = dto.available_release {
                            if dto.update_available {
                                self.state.banner = Some((
                                    false,
                                    format!("Update available: OpenBoxSync v{}", rel.version),
                                ));
                            } else {
                                self.state.banner = Some((
                                    false,
                                    format!("OpenBoxSync v{} is up to date.", dto.current_version),
                                ));
                            }
                        } else {
                            self.state.banner = Some((
                                false,
                                format!("OpenBoxSync v{} is up to date.", dto.current_version),
                            ));
                        }
                    }
                    if let Some(ref mut st) = self.state.daemon_status {
                        st.update_status = Some(dto);
                    }
                }
                UiEvent::UpdateStatusRefreshed(Err(err)) => {
                    self.state.update_check_in_flight = false;
                    let friendly = friendly_action_error(None, &err, self.state.show_technical());
                    self.state.banner = Some((true, format!("Update check failed: {friendly}")));
                }
                UiEvent::SelfUpdateCompleted(Ok((old_ver, new_ver, _path, restarting))) => {
                    self.state.self_update_in_flight = false;
                    self.state.banner = Some((
                        false,
                        format!("Upgraded OpenBoxSync v{old_ver} -> v{new_ver}. Restarting..."),
                    ));
                    if restarting {
                        self.close_requested = true;
                    }
                }
                UiEvent::SelfUpdateCompleted(Err(err)) => {
                    self.state.self_update_in_flight = false;
                    let friendly = friendly_action_error(None, &err, self.state.show_technical());
                    self.state.banner = Some((true, format!("Upgrade failed: {friendly}")));
                }
                UiEvent::IgnoreRulesLoaded(Ok(snap)) => {
                    self.state.ignore_ui.busy = false;
                    self.state.ignore_ui.load_error = None;
                    self.state.ignore_ui.apply_snapshot(snap);
                }
                UiEvent::IgnoreRulesLoaded(Err(err)) => {
                    self.state.ignore_ui.busy = false;
                    self.state.ignore_ui.load_error = Some(err);
                }
                UiEvent::IgnoreRulesUpdated {
                    clear_draft,
                    result: Ok(res),
                } => {
                    self.state.ignore_ui.busy = false;
                    if clear_draft {
                        self.state.ignore_ui.clear_draft();
                    }
                    self.state.ignore_ui.apply_snapshot(res.snapshot);
                    if let Some(status) = res.status {
                        self.state.folder_cache.sync_root_assignments(&status.roots);
                        self.state.sync_mount_point_tree_state(&status.roots);
                        self.state.reconcile_cb_confirm_delete_armed(&status);
                        self.state.daemon_status = Some(status);
                    }
                    self.state.banner = Some((false, res.message));
                    if self.state.ignore_ui.advisor.is_some() {
                        self.state.ignore_ui.advisor_in_flight = true;
                        self.bridge
                            .analyze_noisy_folders(self.state.ignore_ui.advisor_root_id, 20);
                    }
                    if !self.state.ignore_ui.test_sample_path.trim().is_empty() {
                        let valid_draft =
                            self.state
                                .ignore_ui
                                .formatted_draft_pattern()
                                .filter(|pat| {
                                    openboxsync_core::ignore::validate_user_ignore_pattern(pat)
                                        .is_ok()
                                });
                        self.state.ignore_ui.last_tested_draft =
                            Some((self.state.ignore_ui.scope_root_id, valid_draft.clone()));
                        self.state.ignore_ui.test_in_flight = true;
                        self.bridge.test_ignore_path(
                            self.state.ignore_ui.test_root_id,
                            self.state.ignore_ui.test_sample_path.clone(),
                            self.state.ignore_ui.test_is_dir,
                            valid_draft,
                            self.state.ignore_ui.scope_root_id,
                        );
                    }
                    if res.untracked_files > 0 {
                        self.bridge.refresh_conflicts();
                    }
                    self.bridge.refresh_activity();
                    let visible = self.state.collect_visible_badge_query_paths();
                    if !visible.is_empty() {
                        self.bridge.query_path_badges(visible);
                    }
                }
                UiEvent::IgnoreRulesUpdated {
                    result: Err(err), ..
                } => {
                    self.state.ignore_ui.busy = false;
                    let friendly = friendly_action_error(None, &err, self.state.show_technical());
                    self.state.banner =
                        Some((true, format!("Could not update ignore rules: {friendly}")));
                }
                UiEvent::IgnoreDraftPreviewed(Ok(res)) => {
                    self.state.ignore_ui.draft_preview_in_flight = false;
                    self.state.ignore_ui.draft_preview_error = None;
                    self.state.ignore_ui.draft_preview_result = Some(*res);
                }
                UiEvent::IgnoreDraftPreviewed(Err(err)) => {
                    self.state.ignore_ui.draft_preview_in_flight = false;
                    self.state.ignore_ui.draft_preview_error = Some(err);
                }
                UiEvent::IgnorePathTested(Ok(res)) => {
                    self.state.ignore_ui.test_in_flight = false;
                    self.state.ignore_ui.test_error = None;
                    self.state.ignore_ui.last_test_result = Some(*res);
                }
                UiEvent::IgnorePathTested(Err(err)) => {
                    self.state.ignore_ui.test_in_flight = false;
                    self.state.ignore_ui.test_error = Some(err);
                }
                UiEvent::NoisyFoldersAnalyzed(Ok(dto)) => {
                    self.state.ignore_ui.advisor_in_flight = false;
                    self.state.ignore_ui.advisor = Some(dto);
                }
                UiEvent::NoisyFoldersAnalyzed(Err(err)) => {
                    self.state.ignore_ui.advisor_in_flight = false;
                    self.state.banner = Some((true, format!("Folder advisor failed: {err}")));
                }
                UiEvent::CjkFontLoaded(Some(bytes)) => {
                    install_cjk_fallback_font(ctx, &mut self.font_defs, bytes);
                }
                UiEvent::CjkFontLoaded(None) => {}
                UiEvent::DirNonEmptyProbed {
                    path,
                    exists_dir,
                    non_empty,
                } => {
                    self.state.dir_non_empty_in_flight.remove(&path);
                    self.state
                        .dir_non_empty_cache
                        .insert(path, (Instant::now(), exists_dir, non_empty));
                }
                UiEvent::SystemBackupStatusLoaded(status_opt) => {
                    self.state.system_backup_status_in_flight = false;
                    self.state.system_backup_status_cache = Some((Instant::now(), status_opt));
                }
                UiEvent::AlertEmailStatusLoaded(res) => {
                    self.state.alert_email_ui.loading = false;
                    self.state.alert_email_ui.loaded_once = true;
                    match res {
                        Ok(dto) => {
                            self.state.alert_email_ui.apply_loaded_status(*dto, false);
                        }
                        Err(err) => {
                            self.state.alert_email_ui.feedback = Some((
                                false,
                                friendly_action_error(None, &err, self.state.show_technical()),
                            ));
                        }
                    }
                }
                UiEvent::AlertEmailConfigured {
                    send_code_after,
                    result,
                } => match result {
                    Ok(dto) => {
                        let verified = dto.verified;
                        self.state.alert_email_ui.smtp_password.clear();
                        self.state.alert_email_ui.http_api_key.clear();
                        self.state.alert_email_ui.http_auth_header_value.clear();
                        self.state.alert_email_ui.apply_loaded_status(*dto, true);
                        if send_code_after && !verified {
                            self.bridge.send_alert_verification_code(None);
                        } else {
                            self.state.alert_email_ui.busy = false;
                            let msg = if verified {
                                "Alert email settings saved (already verified).".to_string()
                            } else {
                                "Alert email settings saved. Send and confirm a 6-digit code to activate alerts."
                                    .to_string()
                            };
                            self.state.alert_email_ui.feedback = Some((true, msg));
                            self.bridge.refresh_status();
                        }
                    }
                    Err(err) => {
                        self.state.alert_email_ui.busy = false;
                        self.state.alert_email_ui.feedback = Some((
                            false,
                            friendly_action_error(None, &err, self.state.show_technical()),
                        ));
                    }
                },
                UiEvent::AlertVerificationSent(res) => {
                    self.state.alert_email_ui.busy = false;
                    match res {
                        Ok(msg) => {
                            self.state.alert_email_ui.feedback = Some((true, msg));
                            self.bridge.refresh_alert_email_status();
                        }
                        Err(err) => {
                            self.state.alert_email_ui.feedback = Some((
                                false,
                                friendly_action_error(None, &err, self.state.show_technical()),
                            ));
                        }
                    }
                }
                UiEvent::AlertCodeVerified(res) => {
                    self.state.alert_email_ui.busy = false;
                    match res {
                        Ok(dto) => {
                            let all_ok = dto.verified;
                            self.state.alert_email_ui.verify_code_input.clear();
                            self.state.alert_email_ui.apply_loaded_status(*dto, true);
                            let msg = if all_ok {
                                "Email verified! OpenBoxSync will email you on persistent sync errors and repeat daily until resolved."
                                    .to_string()
                            } else {
                                "Recipient verified. Enter the 6-digit code for any remaining recipient(s)."
                                    .to_string()
                            };
                            self.state.alert_email_ui.feedback = Some((true, msg));
                            self.bridge.refresh_status();
                        }
                        Err(err) => {
                            self.state.alert_email_ui.feedback = Some((
                                false,
                                friendly_action_error(None, &err, self.state.show_technical()),
                            ));
                        }
                    }
                }
                UiEvent::AlertTestEmailSent(res) => {
                    self.state.alert_email_ui.busy = false;
                    match res {
                        Ok(msg) => {
                            self.state.alert_email_ui.feedback = Some((true, msg));
                            self.bridge.refresh_alert_email_status();
                        }
                        Err(err) => {
                            self.state.alert_email_ui.feedback = Some((
                                false,
                                friendly_action_error(None, &err, self.state.show_technical()),
                            ));
                        }
                    }
                }
                UiEvent::AlertIncidentsLoaded(res) => {
                    if let Ok(list) = res {
                        self.state.alert_email_ui.incidents = list;
                    }
                }
                UiEvent::AlertIncidentAcked(res) => match res {
                    Ok((_inc, msg)) => {
                        self.state.alert_email_ui.feedback = Some((true, msg));
                        self.bridge.list_alert_incidents(false, 50);
                        self.bridge.refresh_alert_email_status();
                    }
                    Err(err) => {
                        self.state.alert_email_ui.feedback = Some((
                            false,
                            friendly_action_error(None, &err, self.state.show_technical()),
                        ));
                    }
                },
                UiEvent::ConfigProfileExported(res) => {
                    self.state.ops_tools_ui.profile_busy = false;
                    match res {
                        Ok(msg) => {
                            self.state.ops_tools_ui.profile_feedback = Some((true, msg));
                        }
                        Err(err) => {
                            self.state.ops_tools_ui.profile_feedback = Some((
                                false,
                                friendly_action_error(None, &err, self.state.show_technical()),
                            ));
                        }
                    }
                }
                UiEvent::ConfigProfileDryRunReady {
                    source_path,
                    result,
                } => {
                    self.state.ops_tools_ui.profile_busy = false;
                    match result {
                        Ok((snap, rep)) => {
                            let ok = rep.valid;
                            let summary = if ok {
                                format!(
                                    "Validation passed: {} preference change(s), {} folder(s) planned.",
                                    rep.preferences_changed.len(),
                                    rep.root_plans.len()
                                )
                            } else {
                                format!(
                                    "Validation found {} error(s); no settings were changed.",
                                    rep.error_count()
                                )
                            };
                            self.state.ops_tools_ui.profile_dry_run_preview =
                                Some((source_path, *snap, *rep));
                            self.state.ops_tools_ui.profile_feedback = Some((ok, summary));
                        }
                        Err(err) => {
                            self.state.ops_tools_ui.profile_dry_run_preview = None;
                            self.state.ops_tools_ui.profile_feedback = Some((
                                false,
                                friendly_action_error(None, &err, self.state.show_technical()),
                            ));
                        }
                    }
                }
                UiEvent::ConfigProfileImported(res) => {
                    self.state.ops_tools_ui.profile_busy = false;
                    match res {
                        Ok(rep) => {
                            let msg = format!(
                                "Applied profile: {} preference change(s), {} folder(s) created, {} updated.",
                                rep.preferences_changed.len(),
                                rep.roots_created,
                                rep.roots_updated
                            );
                            self.state.ops_tools_ui.profile_dry_run_preview = None;
                            self.state.ops_tools_ui.profile_feedback = Some((true, msg));
                            self.bridge.refresh_status();
                            self.bridge.refresh_hydration_status();
                            self.bridge.refresh_ignore_rules();
                        }
                        Err(err) => {
                            self.state.ops_tools_ui.profile_feedback = Some((
                                false,
                                friendly_action_error(None, &err, self.state.show_technical()),
                            ));
                        }
                    }
                }
                UiEvent::DiagnosticBundleExported(res) => {
                    self.state.ops_tools_ui.diag_busy = false;
                    match res {
                        Ok(rep) => {
                            self.state.ops_tools_ui.diag_feedback = Some((
                                true,
                                format!(
                                    "Saved privacy-safe report ({} file(s), {}) to {}",
                                    rep.included_files.len(),
                                    crate::state::format_bytes(rep.bytes_written as i64),
                                    rep.output_path
                                ),
                            ));
                        }
                        Err(err) => {
                            self.state.ops_tools_ui.diag_feedback = Some((
                                false,
                                friendly_action_error(None, &err, self.state.show_technical()),
                            ));
                        }
                    }
                }
                UiEvent::ActivityHistoryLoaded(res) => {
                    self.state.activity_dashboard_ui.loading = false;
                    self.state.activity_dashboard_ui.loaded_once = true;
                    match res {
                        Ok(snap) => {
                            self.state.activity_dashboard_ui.snapshot = Some(*snap);
                        }
                        Err(err) => {
                            self.state.activity_dashboard_ui.feedback = Some((
                                false,
                                friendly_action_error(None, &err, self.state.show_technical()),
                            ));
                        }
                    }
                }
                UiEvent::RetryFailedItemsCompleted(res) => {
                    self.state.activity_dashboard_ui.retrying = false;
                    match res {
                        Ok((_retried, _roots, msg)) => {
                            self.state.activity_dashboard_ui.feedback = Some((true, msg));
                            let filter = self.state.activity_dashboard_ui.filter;
                            let search = self.state.activity_dashboard_ui.search.trim().to_string();
                            self.bridge.query_activity_history(
                                filter,
                                (!search.is_empty()).then_some(search),
                                250,
                            );
                            self.bridge.refresh_status();
                        }
                        Err(err) => {
                            self.state.activity_dashboard_ui.feedback = Some((
                                false,
                                friendly_action_error(None, &err, self.state.show_technical()),
                            ));
                        }
                    }
                }
                UiEvent::TransferSettingsUpdated(res) => {
                    self.state.transfer_pacing_ui.busy = false;
                    match res {
                        Ok(dto) => {
                            self.state.transfer_pacing_ui.sync_from_dto(&dto, true);
                            if let Some(ref mut st) = self.state.daemon_status {
                                st.transfer_settings = Some(*dto);
                            }
                            self.state.transfer_pacing_ui.feedback = Some((
                                true,
                                "Speed, schedule, and power settings saved and applied live."
                                    .to_string(),
                            ));
                            self.bridge.refresh_status();
                        }
                        Err(err) => {
                            self.state.transfer_pacing_ui.feedback = Some((
                                false,
                                friendly_action_error(None, &err, self.state.show_technical()),
                            ));
                        }
                    }
                }
                UiEvent::ShareSettingsUpdated(res) => match res {
                    Ok(dto) => {
                        if let Some(ref mut st) = self.state.daemon_status {
                            st.default_shared_link_access = dto.default_shared_link_access;
                            st.allowed_shared_link_access_levels =
                                dto.cached_allowed_access_levels.clone();
                        }
                        self.state.banner = Some((
                            false,
                            format!(
                                "Default Box link privacy set to {}.",
                                dto.default_shared_link_access.label()
                            ),
                        ));
                    }
                    Err(err) => {
                        self.state.banner = Some((
                            true,
                            friendly_action_error(None, &err, self.state.show_technical()),
                        ));
                    }
                },
                UiEvent::BoxLinksResolved(res) => match res {
                    Ok(dto) => {
                        let joined = dto
                            .items
                            .iter()
                            .map(|i| i.url.as_str())
                            .collect::<Vec<_>>()
                            .join("\n");
                        if !joined.is_empty() {
                            ctx.copy_text(joined);
                        }
                        let (_title, body) =
                            openboxsync_core::sharing::format_copied_links_notification(
                                &dto.items,
                                true,
                                dto.truncated_from,
                            );
                        self.state.banner = Some((false, body));
                    }
                    Err(err) => {
                        self.state.banner = Some((
                            true,
                            friendly_action_error(None, &err, self.state.show_technical()),
                        ));
                    }
                },
                UiEvent::BoxWebUrlsResolved(res) => match res {
                    Ok(dto) => {
                        let mut first_err: Option<String> = None;
                        for item in &dto.items {
                            if let Err(err) = openboxsync_core::paths::open_url_on_host(
                                &item.web_url,
                                Some(self.state.paths.root()),
                            ) {
                                if first_err.is_none() {
                                    first_err = Some(err.to_string());
                                }
                            }
                        }
                        if let Some(err) = first_err {
                            self.state.banner =
                                Some((true, format!("Could not open browser: {err}")));
                        } else if let Some(orig) = dto.truncated_from {
                            self.state.banner = Some((
                                false,
                                format!(
                                    "Opened the first {} of {} selected items on Box Website.",
                                    dto.items.len(),
                                    orig
                                ),
                            ));
                        }
                    }
                    Err(err) => {
                        self.state.banner = Some((
                            true,
                            friendly_action_error(None, &err, self.state.show_technical()),
                        ));
                    }
                },
            }
        }
    }

    fn handle_action_job_finished(&mut self, id: u64, outcome: ActionJobOutcome) {
        let mut refresh_badges = false;
        let mut refresh_hydration = false;
        let mut refresh_activity = false;

        match outcome {
            ActionJobOutcome::RootUpdated { root, status } => {
                let summary = friendly_sync_mode_label(root.sync_mode).to_string();
                self.state.folder_cache.sync_root_assignments(&status.roots);
                self.state.sync_mount_point_tree_state(&status.roots);
                self.state.reconcile_cb_confirm_delete_armed(&status);
                self.state.daemon_status = Some(*status);
                self.state.action_queue.mark_succeeded(id, summary);
                refresh_badges = true;
                refresh_hydration = true;
                refresh_activity = true;
            }
            ActionJobOutcome::SubtreeConverted {
                path,
                is_restore,
                root,
                status,
                summary,
            } => {
                if let Some(ref mut modal) = self.state.adoption_modal {
                    modal.pending_subfolder_paths.remove(&path);
                    if !is_restore {
                        modal.converted_subfolders.insert(path);
                    }
                }
                self.state.folder_cache.sync_root_assignments(&status.roots);
                self.state.sync_mount_point_tree_state(&status.roots);
                self.state.reconcile_cb_confirm_delete_armed(&status);
                self.state.daemon_status = Some(*status);
                let _ = root;
                self.state.action_queue.mark_succeeded(id, summary);
                if self.state.ignore_ui.advisor.is_some() && !self.state.ignore_ui.advisor_in_flight
                {
                    self.state.ignore_ui.advisor_in_flight = true;
                    self.bridge
                        .analyze_noisy_folders(self.state.ignore_ui.advisor_root_id, 20);
                }
                refresh_badges = true;
                refresh_hydration = true;
                refresh_activity = true;
            }
            ActionJobOutcome::SubtreeDirtyBlocked {
                path,
                is_restore,
                rel_path_prefix,
                dirty_paths,
            } => {
                if let Some(ref mut modal) = self.state.adoption_modal {
                    modal.pending_subfolder_paths.remove(&path);
                }
                let n = dirty_paths.len();
                self.state.action_queue.mark_needs_decision(
                    id,
                    format!(
                        "{n} unsynced local file{} — sync or resolve before converting",
                        if n == 1 { "" } else { "s" }
                    ),
                );
                self.state.push_subtree_dirty_modal(SubtreeDirtyModal {
                    path,
                    rel_path_prefix,
                    is_restore,
                    dirty_paths,
                });
            }
            ActionJobOutcome::DeselectDone { summary, status } => {
                self.state.folder_cache.sync_root_assignments(&status.roots);
                self.state.sync_mount_point_tree_state(&status.roots);
                self.state.reconcile_cb_confirm_delete_armed(&status);
                self.state.daemon_status = Some(*status);
                self.state.action_queue.mark_succeeded(id, summary);
                refresh_badges = true;
                refresh_hydration = true;
                refresh_activity = true;
            }
            ActionJobOutcome::DeselectDirtyBlocked {
                root_id,
                root_name,
                rel_path_prefix,
                dirty_paths,
            } => {
                let n = dirty_paths.len();
                self.state.action_queue.mark_needs_decision(
                    id,
                    format!(
                        "{n} unsynced local edit{} — choose Upload or Discard",
                        if n == 1 { "" } else { "s" }
                    ),
                );
                self.state.push_dirty_modal(DirtyDeselectModal {
                    root_id,
                    root_name,
                    rel_path_prefix,
                    dirty_paths,
                });
            }
            ActionJobOutcome::Ack { summary, status } => {
                self.state.folder_cache.sync_root_assignments(&status.roots);
                self.state.setup.enable_autostart = status.autostart_enabled;
                self.state.setup.enable_desktop_shortcut = status.desktop_shortcut_enabled;
                self.state.reconcile_cb_confirm_delete_armed(&status);
                self.state.daemon_status = Some(*status);
                self.state.action_queue.mark_succeeded(id, summary);
                refresh_badges = true;
                refresh_hydration = true;
                refresh_activity = true;
            }
            ActionJobOutcome::PinUpdated { entry, summary } => {
                self.state.path_badges.insert(entry.path.clone(), entry);
                self.state.action_queue.mark_succeeded(id, summary);
                refresh_badges = true;
                refresh_hydration = true;
            }
            ActionJobOutcome::Cancelled => {
                if let Some(rec) = self.state.action_queue.items.iter().find(|r| r.id == id) {
                    if let crate::ipc_bridge::StatusActionSpec::MakeSubtreeOnlineOnly { ref path } =
                        rec.spec
                    {
                        if let Some(ref mut modal) = self.state.adoption_modal {
                            modal.pending_subfolder_paths.remove(path);
                        }
                    }
                }
                self.state.action_queue.mark_cancelled(id);
            }
            ActionJobOutcome::Failed { code, raw_error } => {
                if let Some(rec) = self.state.action_queue.items.iter().find(|r| r.id == id) {
                    if let crate::ipc_bridge::StatusActionSpec::MakeSubtreeOnlineOnly { ref path } =
                        rec.spec
                    {
                        if let Some(ref mut modal) = self.state.adoption_modal {
                            modal.pending_subfolder_paths.remove(path);
                            modal.last_error = Some(raw_error.clone());
                        }
                    }
                }
                let friendly =
                    friendly_action_error(code.as_deref(), &raw_error, self.state.show_technical());
                self.state.action_queue.mark_failed(id, friendly, raw_error);
            }
        }

        if refresh_hydration {
            self.bridge.refresh_hydration_status();
        }
        if refresh_activity {
            self.bridge.refresh_activity();
        }
        if refresh_badges {
            let visible = self.state.collect_visible_badge_query_paths();
            if !visible.is_empty() {
                self.bridge.query_path_badges(visible);
            }
        }
    }

    /// Formats inline pill text, standalone strip text, and full hover tooltip for queued daemon
    /// operations so non-Overview tabs (`My Folders`, `Settings`, `Safety & Log`) clearly show
    /// *what* is waiting in the queue instead of only a bare `+N queued` count.
    fn format_queued_operations_summary(
        queued: &[openboxsync_core::ipc::DaemonOperationSummary],
        queued_total: usize,
    ) -> (String, String, String) {
        if queued_total == 0 {
            return (String::new(), String::new(), String::new());
        }
        let preview_labels: Vec<String> = queued
            .iter()
            .take(2)
            .map(|q| bidi_display(&q.label).into_owned())
            .collect();
        let extra = queued_total.saturating_sub(preview_labels.len());
        let inline_names = if preview_labels.is_empty() {
            String::new()
        } else if extra > 0 {
            format!("{} (+{extra} more)", preview_labels.join(", "))
        } else {
            preview_labels.join(", ")
        };

        let pill_text = if inline_names.is_empty() {
            format!("+{queued_total} queued")
        } else {
            format!("+{queued_total} queued: {inline_names}")
        };

        let standalone_text = if inline_names.is_empty() {
            format!(
                "{queued_total} sync operation{} queued",
                if queued_total == 1 { "" } else { "s" }
            )
        } else {
            format!("Queued ({queued_total}): {inline_names}")
        };

        let mut tooltip =
            format!("Queued operations ({queued_total}) — click to view full queue on Overview:");
        for (idx, q) in queued.iter().enumerate() {
            let state_tag = if q.status == "preempted" {
                " [resuming next]"
            } else {
                ""
            };
            tooltip.push_str(&format!(
                "\n  {}. {}{state_tag}",
                idx + 1,
                bidi_display(&q.label)
            ));
        }
        let unlisted = queued_total.saturating_sub(queued.len());
        if unlisted > 0 {
            tooltip.push_str(&format!("\n  …and {unlisted} more"));
        }

        (pill_text, standalone_text, tooltip)
    }

    /// Compact 1-line strip shown outside Overview whenever the daemon coordinator is running or
    /// holding queued background operations (local file deletes/edits, Online-Only uploads, etc.).
    fn render_daemon_activity_strip(&mut self, ui: &mut egui::Ui) {
        if self.state.active_tab == ActiveTab::Overview {
            return;
        }
        let Some(ref status) = self.state.daemon_status else {
            return;
        };
        if status.active_operation.is_none() && status.queued_operations_total == 0 {
            return;
        }
        // Avoid duplicating a single interactive UI action already highlighted in the Status Changes bar.
        if self.state.action_queue.has_active()
            && status.queued_operations_total == 0
            && status
                .active_operation
                .as_ref()
                .is_some_and(|op| op.priority == 1)
        {
            return;
        }

        let palette = self.state.palette();
        let density = self.state.density();
        let active_summary = status.active_operation.as_ref().map(|op| {
            let detail = op
                .detail
                .as_deref()
                .filter(|d| !d.is_empty() && *d != op.label.as_str());
            match detail {
                Some(d) => format!("{} — {}", bidi_display(&op.label), bidi_display(d)),
                None => bidi_display(&op.label).into_owned(),
            }
        });
        let queued_total = status.queued_operations_total;
        let (pill_text, standalone_text, tooltip_text) =
            Self::format_queued_operations_summary(&status.queued_operations, queued_total);
        let mut go_to_overview = false;

        callout_frame(palette, density, Tone::Info).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                if active_summary.is_some() {
                    throttled_activity_indicator(ui, palette);
                }
                if let Some(ref line) = active_summary {
                    ui.label(egui::RichText::new(line).color(palette.text_primary));
                } else {
                    let resp = ui.add(
                        egui::Label::new(
                            egui::RichText::new(&standalone_text).color(palette.text_primary),
                        )
                        .sense(egui::Sense::click()),
                    );
                    if resp
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(&tooltip_text)
                        .clicked()
                    {
                        go_to_overview = true;
                    }
                }
                if active_summary.is_some() && queued_total > 0 {
                    let pill_resp = status_pill(ui, palette, Tone::Neutral, pill_text)
                        .interact(egui::Sense::click());
                    if pill_resp
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(&tooltip_text)
                        .clicked()
                    {
                        go_to_overview = true;
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        egui::RichText::new("Interactive clicks take priority automatically")
                            .color(palette.text_muted)
                            .small(),
                    );
                });
            });
        });
        if go_to_overview {
            self.state.active_tab = ActiveTab::Overview;
        }
        ui.add_space(density.row_gap());
    }

    fn render_action_queue_panel(&mut self, ui: &mut egui::Ui) {
        if self.state.action_queue.is_empty() {
            return;
        }
        let palette = self.state.palette();
        let density = self.state.density();
        let show_tech = self.state.show_technical();
        let counts = self.state.action_queue.counts();

        let tone = if counts.active() > 0 {
            Tone::Info
        } else if counts.failed > 0 {
            Tone::Danger
        } else if counts.needs_decision > 0 {
            Tone::Warning
        } else {
            Tone::Success
        };
        let (fg, _) = palette.tone_colors(tone);

        let mut toggle_expanded = false;
        let mut clear_finished = false;
        let mut cancel_all_queued = false;
        let mut retry_all_failed = false;
        let mut cancel_one_id: Option<u64> = None;
        let mut retry_one_id: Option<u64> = None;

        callout_frame(palette, density, tone).show(ui, |ui| {
            ui.set_min_width(ui.available_width());

            // Summary bar: always shows what is currently running + exact counts of done / queued / needs choice / failed.
            ui.horizontal_wrapped(|ui| {
                if let Some(running) = self.state.action_queue.current_running() {
                    let step_num = (counts.completed() + 1).min(counts.total());
                    let detail_suffix = match &running.state {
                        StatusActionState::Running { detail: Some(d) } => format!(" — {d}"),
                        _ => String::new(),
                    };
                    ui.label(
                        egui::RichText::new(format!(
                            "↻ Working ({step_num}/{}): {} \"{}\"{detail_suffix}",
                            counts.total(),
                            running.action_label,
                            bidi_display(&running.item_label),
                        ))
                        .color(fg)
                        .strong(),
                    );
                } else if counts.queued > 0 {
                    ui.label(
                        egui::RichText::new(format!(
                            "↻ Starting {} queued change{}...",
                            counts.queued,
                            if counts.queued == 1 { "" } else { "s" }
                        ))
                        .color(fg)
                        .strong(),
                    );
                } else {
                    let headline = if counts.failed > 0 || counts.needs_decision > 0 {
                        "Status changes finished with items needing attention"
                    } else {
                        "Status changes completed"
                    };
                    ui.label(egui::RichText::new(headline).color(fg).strong());
                }

                if counts.succeeded > 0 {
                    status_pill(
                        ui,
                        palette,
                        Tone::Success,
                        format!("✔ {} done", counts.succeeded),
                    );
                }
                if counts.queued > 0 {
                    status_pill(
                        ui,
                        palette,
                        Tone::Neutral,
                        format!("• {} queued", counts.queued),
                    );
                }
                if counts.needs_decision > 0 {
                    status_pill(
                        ui,
                        palette,
                        Tone::Warning,
                        format!("⚠ {} needs choice", counts.needs_decision),
                    );
                }
                if counts.failed > 0 {
                    status_pill(
                        ui,
                        palette,
                        Tone::Danger,
                        format!("⚠ {} failed", counts.failed),
                    );
                }
                if counts.cancelled > 0 {
                    status_pill(
                        ui,
                        palette,
                        Tone::Neutral,
                        format!("{} cancelled", counts.cancelled),
                    );
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if counts.completed() > 0 {
                        let clear_lbl = if counts.active() > 0 {
                            "Clear Done"
                        } else {
                            "Dismiss"
                        };
                        if ui.small_button(clear_lbl).clicked() {
                            clear_finished = true;
                        }
                    }
                    if counts.queued > 0 && ui.small_button("Cancel Queued").clicked() {
                        cancel_all_queued = true;
                    }
                    if counts.failed > 0 && ui.small_button("Retry Failed").clicked() {
                        retry_all_failed = true;
                    }
                    let details_lbl = if self.state.action_queue.expanded {
                        "Hide Details"
                    } else {
                        "Show Details"
                    };
                    if ui
                        .small_button(format!("{details_lbl} ({})", counts.total()))
                        .clicked()
                    {
                        toggle_expanded = true;
                    }
                });
            });

            if self.state.action_queue.expanded {
                ui.add_space(6.0);
                ui.separator();
                ui.add_space(4.0);
                let max_h = (self.state.action_queue.items.len() as f32 * 28.0).clamp(36.0, 170.0);
                let row_h = (density.body_size() + 14.0).max(24.0);
                egui::ScrollArea::vertical()
                    .id_salt("status_action_queue_scroll")
                    .max_height(max_h)
                    .auto_shrink([false, true])
                    .show_rows(
                        ui,
                        row_h,
                        self.state.action_queue.items.len(),
                        |ui, range| {
                            for rec in &self.state.action_queue.items[range] {
                                ui.horizontal(|ui| {
                                    match &rec.state {
                                        StatusActionState::Queued => {
                                            status_pill(ui, palette, Tone::Neutral, "Queued");
                                        }
                                        StatusActionState::Running { .. } => {
                                            status_pill(ui, palette, Tone::Info, "↻ Working");
                                        }
                                        StatusActionState::Succeeded { .. } => {
                                            status_pill(ui, palette, Tone::Success, "✔ Done");
                                        }
                                        StatusActionState::NeedsDecision { .. } => {
                                            status_pill(
                                                ui,
                                                palette,
                                                Tone::Warning,
                                                "⚠ Needs choice",
                                            );
                                        }
                                        StatusActionState::Cancelled => {
                                            status_pill(ui, palette, Tone::Neutral, "Cancelled");
                                        }
                                        StatusActionState::Failed { .. } => {
                                            status_pill(ui, palette, Tone::Danger, "⚠ Failed");
                                        }
                                    }

                                    ui.strong(bidi_cached(&rec.item_label).as_ref());
                                    muted_text(ui, palette, format!("• {}", rec.action_label));

                                    match &rec.state {
                                        StatusActionState::Queued => {
                                            muted_text(ui, palette, "— waiting in queue");
                                        }
                                        StatusActionState::Running { detail } => {
                                            let msg = detail.as_deref().unwrap_or("in progress...");
                                            ui.label(
                                                egui::RichText::new(format!("— {msg}"))
                                                    .color(palette.accent_text)
                                                    .small(),
                                            );
                                        }
                                        StatusActionState::Succeeded { summary } => {
                                            muted_text(ui, palette, format!("— {summary}"));
                                        }
                                        StatusActionState::NeedsDecision { reason } => {
                                            ui.label(
                                                egui::RichText::new(format!("— {reason}"))
                                                    .color(palette.warning)
                                                    .small(),
                                            );
                                        }
                                        StatusActionState::Cancelled => {
                                            muted_text(ui, palette, "— skipped by user");
                                        }
                                        StatusActionState::Failed { summary, raw_error } => {
                                            let resp = ui.label(
                                                egui::RichText::new(format!("— {summary}"))
                                                    .color(palette.danger)
                                                    .small(),
                                            );
                                            if show_tech && summary != raw_error {
                                                resp.on_hover_text(raw_error);
                                            }
                                        }
                                    }

                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| match &rec.state {
                                            StatusActionState::Queued
                                                if ui.small_button("Cancel").clicked() =>
                                            {
                                                cancel_one_id = Some(rec.id);
                                            }
                                            StatusActionState::Failed { .. }
                                            | StatusActionState::Cancelled
                                                if ui.small_button("Retry").clicked() =>
                                            {
                                                retry_one_id = Some(rec.id);
                                            }
                                            _ => {}
                                        },
                                    );
                                });
                            }
                        },
                    );
            }
        });

        ui.add_space(density.row_gap());

        if toggle_expanded {
            self.state.action_queue.expanded = !self.state.action_queue.expanded;
        }
        if let Some(cid) = cancel_one_id {
            self.state.cancel_queued_status_action(&self.bridge, cid);
        }
        if cancel_all_queued {
            self.state.cancel_all_queued_status_actions(&self.bridge);
        }
        if let Some(rid) = retry_one_id {
            self.state.retry_status_action(&self.bridge, rid);
        }
        if retry_all_failed {
            self.state.retry_all_failed_status_actions(&self.bridge);
        }
        if clear_finished {
            self.state.action_queue.clear_finished();
        }
    }
}

impl eframe::App for OpenBoxSyncUiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events(ctx);

        if self.pending_window_focus {
            self.pending_window_focus = false;
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }

        if !self.state.prefs_applied {
            apply_preferences(ctx, &self.state.prefs);
            self.state.prefs_applied = true;
        }

        if let Some(deadline) = self.auto_close_at {
            if Instant::now() >= deadline {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                return;
            }
            ctx.request_repaint_after(Duration::from_millis(50));
        }

        if self.close_requested {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }

        let has_active_transfers = self.state.daemon_status.as_ref().is_some_and(|s| {
            !s.active_transfers.is_empty()
                || s.phase == DaemonPhase::Syncing
                || s.active_operation.is_some()
                || s.queued_operations_total > 0
        });
        let has_active_actions = self.state.action_queue.has_active();
        let is_starting_daemon = self.state.is_daemon_starting();
        let is_disconnected = self.state.daemon_status.is_none();
        let is_busy_live = has_active_transfers || has_active_actions || is_starting_daemon;
        let window_focused = ctx.input(|i| i.focused);
        let window_minimized = ctx.input(|i| i.viewport().minimized.unwrap_or(false));

        // When idle and the window is unfocused or minimized in the background, suspend periodic
        // IPC polling completely (`0.0%` CPU); refresh immediately the instant the window gains focus.
        let (should_poll_now, poll_interval, request_live_repaint) = compute_periodic_poll_decision(
            is_busy_live,
            is_disconnected,
            window_focused,
            window_minimized,
        );
        if should_poll_now && self.last_poll.elapsed() >= poll_interval {
            self.last_poll = Instant::now();
            self.bridge.refresh_status();
            if !is_disconnected {
                if matches!(
                    self.state.active_tab,
                    ActiveTab::Overview | ActiveTab::Settings
                ) {
                    self.bridge.refresh_hydration_status();
                }
                let has_pending_conflicts = self
                    .state
                    .daemon_status
                    .as_ref()
                    .is_some_and(|s| s.pending_conflicts > 0);
                if has_pending_conflicts
                    || matches!(
                        self.state.active_tab,
                        ActiveTab::Conflicts | ActiveTab::Recovery
                    )
                {
                    self.bridge.refresh_conflicts();
                }
                if matches!(
                    self.state.active_tab,
                    ActiveTab::Folders | ActiveTab::Setup | ActiveTab::Overview
                ) {
                    let visible = self.state.collect_visible_badge_query_paths();
                    if !visible.is_empty() {
                        self.bridge.query_path_badges(visible);
                    }
                }
            }
        }
        if let Some(repaint_delay) = compute_next_repaint_delay(
            should_poll_now,
            poll_interval,
            request_live_repaint,
            self.last_poll.elapsed(),
        ) {
            ctx.request_repaint_after(repaint_delay);
        }

        let palette = self.state.palette();
        let density = self.state.density();

        let conflict_count = self
            .state
            .daemon_status
            .as_ref()
            .map(|s| s.pending_conflicts)
            .unwrap_or(self.state.conflicts.len());
        let waiting_for_drive_only = self
            .state
            .daemon_status
            .as_ref()
            .is_some_and(|s| s.phase == DaemonPhase::WaitingForDrive);
        let circuit_breaker_count = self
            .state
            .daemon_status
            .as_ref()
            .map(|s| {
                if !s.circuit_breakers.is_empty() {
                    s.circuit_breakers.len()
                } else {
                    usize::from(s.circuit_breaker.is_some())
                }
            })
            .unwrap_or(0);
        let recovery_count = self
            .state
            .daemon_status
            .as_ref()
            .map(|s| s.recovery_issues.len())
            .unwrap_or(0)
            + circuit_breaker_count;
        let move_rejection_count = self
            .state
            .daemon_status
            .as_ref()
            .map(|s| s.move_rejections.len())
            .unwrap_or(0);
        let safety_attention_count = if waiting_for_drive_only {
            conflict_count + move_rejection_count
        } else {
            conflict_count + recovery_count + move_rejection_count
        };
        let settings_update_badge = self
            .state
            .daemon_status
            .as_ref()
            .and_then(|s| s.update_status.as_ref())
            .is_some_and(|u| u.update_available)
            .then_some((1, Tone::Info));
        let show_setup_in_nav =
            self.state.active_tab == ActiveTab::Setup
                || self.state.daemon_status.as_ref().is_some_and(|s| {
                    s.phase == DaemonPhase::NeedsFirstRunSetup || !s.auth_configured
                });

        // Full-height left sidebar navigation
        let sidebar_frame = egui::Frame::NONE
            .fill(palette.sidebar_bg)
            .inner_margin(egui::Margin::symmetric(12, 14))
            .stroke(egui::Stroke::new(1.0_f32, palette.card_border));

        egui::SidePanel::left("openboxsync_sidebar")
            .resizable(false)
            .exact_width(density.sidebar_width())
            .frame(sidebar_frame)
            .show(ctx, |ui| {
                // Brand title + version
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new("OpenBoxSync")
                            .size(density.section_title_size() + 2.0)
                            .strong(),
                    );
                    let ui_ver = openboxsync_core::APP_VERSION;
                    let daemon_ver = self
                        .state
                        .daemon_status
                        .as_ref()
                        .and_then(|s| s.version.as_deref());
                    let daemon_is_newer = daemon_ver.is_some_and(|dv| {
                        match (SemVer::parse(dv), SemVer::parse(ui_ver)) {
                            (Ok(d_ver), Ok(u_ver)) => d_ver > u_ver,
                            _ => false,
                        }
                    });
                    let ver_tip = match daemon_ver {
                        Some(dv) if daemon_is_newer => {
                            format!(
                                "Window: v{ui_ver}\nBackground sync: v{dv} (reopen this window to switch to v{dv})"
                            )
                        }
                        Some(dv) if dv != ui_ver => {
                            format!("Window: v{ui_ver}\nBackground sync: v{dv} (restart background sync to apply update)")
                        }
                        Some(dv) => format!("OpenBoxSync v{ui_ver} (background sync v{dv})"),
                        None => format!("OpenBoxSync v{ui_ver}"),
                    };
                    ui.label(
                        egui::RichText::new(format!("v{ui_ver}"))
                            .color(palette.text_muted)
                            .small(),
                    )
                    .on_hover_text(ver_tip);
                });

                if let Some(dv) = self
                    .state
                    .daemon_status
                    .as_ref()
                    .and_then(|s| s.version.as_deref())
                    .map(str::to_string)
                {
                    if dv != openboxsync_core::APP_VERSION {
                        let daemon_is_newer =
                            match (SemVer::parse(&dv), SemVer::parse(openboxsync_core::APP_VERSION))
                            {
                                (Ok(d_ver), Ok(u_ver)) => d_ver > u_ver,
                                _ => false,
                            };
                        ui.add_space(4.0);
                        let installed_appimage = if daemon_is_newer {
                            self.state.installed_appimage_path_cached()
                        } else {
                            None
                        };
                        if let Some(appimage_path) = installed_appimage {
                            if ui
                                .small_button(format!("↻ Reopen on v{dv}"))
                                .on_hover_text(format!(
                                    "Background sync upgraded to v{dv}. Click to reopen this window on v{dv}."
                                ))
                                .clicked()
                            {
                                *self
                                    .relaunch_on_exit
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner()) = Some((
                                    appimage_path,
                                    tab_to_cli_flag(self.state.active_tab),
                                ));
                                self.close_requested = true;
                            }
                        } else {
                            status_pill(ui, palette, Tone::Warning, format!("Service v{dv}"));
                        }
                    }
                }

                ui.add_space(14.0);

                // Primary navigation items
                let active_transfers_badge = self
                    .state
                    .daemon_status
                    .as_ref()
                    .map(|s| s.active_transfers.len())
                    .unwrap_or(0);
                if sidebar_nav_item(
                    ui,
                    palette,
                    density,
                    "🏠",
                    "Overview",
                    self.state.active_tab == ActiveTab::Overview,
                    (active_transfers_badge > 0).then_some((active_transfers_badge, Tone::Info)),
                )
                .on_hover_text("Sync status, active transfers, and recent uploads & downloads.")
                .clicked()
                {
                    self.state.active_tab = ActiveTab::Overview;
                }
                ui.add_space(3.0);

                if sidebar_nav_item(
                    ui,
                    palette,
                    density,
                    "📁",
                    "My Folders",
                    self.state.active_tab == ActiveTab::Folders,
                    None,
                )
                .on_hover_text(
                    "Manage your synced mount points and choose which subfolders or files stay offline, Online-Only, or skipped.",
                )
                .clicked()
                {
                    self.state.active_tab = ActiveTab::Folders;
                }
                ui.add_space(3.0);

                if sidebar_nav_item(
                    ui,
                    palette,
                    density,
                    "⚙",
                    "Settings",
                    self.state.active_tab == ActiveTab::Settings,
                    settings_update_badge,
                )
                .on_hover_text("Theme, text size, startup options, temporary cache, and account.")
                .clicked()
                {
                    self.state.active_tab = ActiveTab::Settings;
                }
                ui.add_space(3.0);

                let safety_tone = if recovery_count > 0 && !waiting_for_drive_only {
                    Tone::Danger
                } else {
                    Tone::Warning
                };
                if sidebar_nav_item(
                    ui,
                    palette,
                    density,
                    "🛡",
                    "Safety & Log",
                    self.state.active_tab.is_safety_section(),
                    (safety_attention_count > 0).then_some((safety_attention_count, safety_tone)),
                )
                .on_hover_text("File conflicts, safety checks, and sync activity history.")
                .clicked()
                {
                    self.bridge.refresh_conflicts();
                    self.bridge.refresh_activity();
                    if conflict_count > 0 && recovery_count == 0 {
                        self.state.active_tab = ActiveTab::Conflicts;
                    } else {
                        self.state.active_tab = ActiveTab::Recovery;
                    }
                }

                if show_setup_in_nav {
                    ui.add_space(8.0);
                    ui.separator();
                    ui.add_space(6.0);
                    if sidebar_nav_item(
                        ui,
                        palette,
                        density,
                        "✨",
                        "Setup Wizard",
                        self.state.active_tab == ActiveTab::Setup,
                        None,
                    )
                    .on_hover_text("Connect your Box account and choose your default sync folder.")
                    .clicked()
                    {
                        self.state.active_tab = ActiveTab::Setup;
                    }
                }

                // Sidebar footer: status indicator, quick theme toggle, start/stop service
                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    if self.state.daemon_status.is_some() {
                        if ui
                            .add_sized(
                                [ui.available_width(), 28.0],
                                egui::Button::new(
                                    egui::RichText::new("Stop Background Sync")
                                        .color(palette.text_muted)
                                        .small(),
                                )
                                .fill(egui::Color32::TRANSPARENT),
                            )
                            .on_hover_text(
                                "Stops background syncing and closes the system tray icon until you open OpenBoxSync again.",
                            )
                            .clicked()
                        {
                            self.bridge.quit_daemon();
                        }
                        ui.add_space(4.0);
                    } else if self.state.is_daemon_starting() {
                        ui.add_enabled(
                            false,
                            egui::Button::new(
                                egui::RichText::new("Starting Background Sync…")
                                    .color(palette.text_muted)
                                    .small(),
                            )
                            .min_size(egui::vec2(ui.available_width(), 28.0)),
                        );
                        ui.add_space(4.0);
                    } else if self.state.last_ipc_error.is_some()
                        || self.state.daemon_stopped_by_user
                    {
                        if ui
                            .add_sized(
                                [ui.available_width(), 30.0],
                                primary_button(palette, "Start Background Sync"),
                            )
                            .on_hover_text(
                                "Starts the OpenBoxSync background daemon and system tray icon.",
                            )
                            .clicked()
                        {
                            self.state
                                .mark_daemon_starting(Duration::from_secs(DAEMON_START_GRACE_SECS));
                            self.bridge.start_background_daemon();
                        }
                        ui.add_space(4.0);
                    }

                    let toggle_label = match self.state.prefs.theme {
                        UiTheme::Dark => "☀ Switch to Light",
                        UiTheme::Light => "🌙 Switch to Dark",
                    };
                    if ui
                        .add_sized(
                            [ui.available_width(), 30.0],
                            egui::Button::new(toggle_label),
                        )
                        .on_hover_text("Switch between Light and Dark theme immediately.")
                        .clicked()
                    {
                        let next = self.state.prefs.theme.toggled();
                        self.state.set_theme(next);
                    }

                    ui.add_space(8.0);
                    ui.separator();
                    ui.add_space(6.0);

                    if let Some(ref st) = self.state.daemon_status {
                        let (short_lbl, tone) =
                            friendly_short_status(st.phase, st.active_transfers.len());
                        let (dot_color, _) = palette.tone_colors(tone);
                        ui.horizontal(|ui| {
                            status_dot(ui, dot_color);
                            ui.label(egui::RichText::new(short_lbl).strong());
                        });
                    } else if self.state.is_daemon_starting() {
                        ui.horizontal(|ui| {
                            status_dot(ui, palette.accent);
                            ui.label(
                                egui::RichText::new("Starting sync…").color(palette.text_muted),
                            );
                        });
                    } else if self.state.last_ipc_error.is_some()
                        || self.state.daemon_stopped_by_user
                    {
                        ui.horizontal(|ui| {
                            status_dot(ui, palette.warning);
                            ui.label(
                                egui::RichText::new("Sync Offline").color(palette.text_muted),
                            );
                        });
                    } else {
                        ui.horizontal(|ui| {
                            status_dot(ui, palette.text_muted);
                            ui.label(
                                egui::RichText::new("Connecting…").color(palette.text_muted),
                            );
                        });
                    }
                });
            });

        // Clean page header bar
        let header_frame = egui::Frame::NONE
            .fill(palette.header_bg)
            .inner_margin(egui::Margin::symmetric(18, 10))
            .stroke(egui::Stroke::new(1.0_f32, palette.card_border));

        egui::TopBottomPanel::top("openboxsync_header_bar")
            .frame(header_frame)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(self.state.active_tab.title())
                            .size(density.heading_size())
                            .strong(),
                    );

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if let Some(ref st) = self.state.daemon_status {
                            if st.phase != DaemonPhase::NeedsFirstRunSetup {
                                let (pause_lbl, pause_tip) = if st.paused {
                                    ("Resume", "Resume background syncing.")
                                } else {
                                    ("Pause", "Temporarily pause syncing.")
                                };
                                if ui.button(pause_lbl).on_hover_text(pause_tip).clicked() {
                                    self.bridge.set_paused(!st.paused);
                                }
                                let sync_lbl = if self.state.sync_now_in_flight {
                                    "Syncing..."
                                } else {
                                    "Sync Now"
                                };
                                if ui
                                    .add_enabled(
                                        !st.paused
                                            && st.recovery_issues.is_empty()
                                            && !self.state.sync_now_in_flight,
                                        primary_button(palette, sync_lbl),
                                    )
                                    .on_hover_text(
                                        "Check Box for updates and sync pending changes now.",
                                    )
                                    .clicked()
                                {
                                    self.state.sync_now_in_flight = true;
                                    self.bridge.sync_now(None);
                                }
                            }
                        }
                    });
                });
            });

        // Quiet legal/version footer
        let footer_frame = egui::Frame::NONE
            .fill(palette.header_bg)
            .inner_margin(egui::Margin::symmetric(18, 6))
            .stroke(egui::Stroke::new(1.0_f32, palette.card_border));

        egui::TopBottomPanel::bottom("openboxsync_footer_bar")
            .frame(footer_frame)
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "OpenBoxSync v{} • Unofficial — not affiliated with Box, Inc. • Provided AS IS without warranty • GNU AGPL-3.0-or-later",
                            openboxsync_core::APP_VERSION
                        ))
                        .color(palette.text_muted)
                        .small(),
                    );
                });
            });

        // Main content area
        let content_frame = egui::Frame::NONE
            .fill(palette.canvas_bg)
            .inner_margin(egui::Margin::symmetric(18, 14));

        egui::CentralPanel::default()
            .frame(content_frame)
            .show(ctx, |ui| {
                if self.state.is_daemon_starting() {
                    callout_frame(palette, density, Tone::Info).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            throttled_activity_indicator(ui, palette);
                            ui.label(
                                egui::RichText::new(
                                    "Starting background sync service… Checking your folders and mounts.",
                                )
                                .color(palette.accent),
                            );
                        });
                    });
                    ui.add_space(density.row_gap());
                } else if self.state.daemon_status.is_none()
                    && (self.state.last_ipc_error.is_some() || self.state.daemon_stopped_by_user)
                    && self.state.active_tab != ActiveTab::Overview
                {
                    let mut start_clicked = false;
                    callout_frame(palette, density, Tone::Warning).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            let msg = match (&self.state.last_ipc_error, self.state.show_technical())
                            {
                                (Some(ipc_err), true) => {
                                    format!("Background service notice: {ipc_err}")
                                }
                                _ => "The background sync service is not running.".to_string(),
                            };
                            ui.label(egui::RichText::new(msg).color(palette.warning));
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui
                                        .add(primary_button(palette, "Start Background Sync"))
                                        .on_hover_text(
                                            "Starts the OpenBoxSync background daemon and connects automatically.",
                                        )
                                        .clicked()
                                    {
                                        start_clicked = true;
                                    }
                                },
                            );
                        });
                    });
                    if start_clicked {
                        self.state
                            .mark_daemon_starting(Duration::from_secs(DAEMON_START_GRACE_SECS));
                        self.bridge.start_background_daemon();
                    }
                    ui.add_space(density.row_gap());
                } else if self.state.daemon_status.is_some()
                    && self
                        .state
                        .last_ipc_error
                        .as_deref()
                        .is_some_and(is_daemon_timeout_error)
                {
                    callout_frame(palette, density, Tone::Info).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.label(
                            egui::RichText::new(
                                "Background sync is busy finishing an operation — status will refresh automatically.",
                            )
                            .color(palette.accent),
                        );
                    });
                    ui.add_space(density.row_gap());
                }

                let mut clear_banner = false;
                if let Some((is_err, ref msg)) = self.state.banner {
                    let tone = if is_err { Tone::Danger } else { Tone::Success };
                    let (fg, _) = palette.tone_colors(tone);
                    callout_frame(palette, density, tone).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(bidi_display(msg).as_ref())
                                    .color(fg)
                                    .strong(),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.small_button("Dismiss").clicked() {
                                        clear_banner = true;
                                    }
                                },
                            );
                        });
                    });
                    ui.add_space(density.row_gap());
                }
                if clear_banner {
                    self.state.banner = None;
                }

                self.render_action_queue_panel(ui);
                self.render_daemon_activity_strip(ui);

                match self.state.active_tab {
                    ActiveTab::Overview => {
                        views::overview::render(ui, &mut self.state, &self.bridge)
                    }
                    ActiveTab::Folders => {
                        views::folders::render_my_folders(ui, &mut self.state, &self.bridge)
                    }
                    ActiveTab::Settings => {
                        views::settings::render(ui, &mut self.state, &self.bridge)
                    }
                    ActiveTab::Conflicts | ActiveTab::Recovery => {
                        views::recovery::render_safety_and_log(ui, &mut self.state, &self.bridge)
                    }
                    ActiveTab::Setup => views::setup::render(ui, &mut self.state, &self.bridge),
                }
            });

        views::folders::render_modals(ctx, &mut self.state, &self.bridge);
        views::adopt::render(ctx, &mut self.state, &self.bridge);
        views::dir_picker::render(ctx, &mut self.state);

        if take_pending_cjk_load_request() {
            self.bridge.load_cjk_font_async();
        }
    }
}

/// Renders a crisp 4x4-supersampled 64x64 RGBA 3D open-box window/taskbar icon matching `assets/openboxsync.svg`.
fn build_window_icon() -> egui::IconData {
    const SIZE: usize = 64;
    let mut rgba = vec![0u8; SIZE * SIZE * 4];
    let inv_size = 1.0 / (SIZE as f32);

    for y in 0..SIZE {
        for x in 0..SIZE {
            let mut r_acc: u32 = 0;
            let mut g_acc: u32 = 0;
            let mut b_acc: u32 = 0;
            let mut hits: u32 = 0;

            for sy in 0..4 {
                for sx in 0..4 {
                    let u = ((x as f32) + ((sx as f32) + 0.5) * 0.25) * inv_size;
                    let v = ((y as f32) + ((sy as f32) + 0.5) * 0.25) * inv_size;
                    if let Some([r, g, b]) = sample_window_open_box_icon(u, v) {
                        r_acc += r as u32;
                        g_acc += g as u32;
                        b_acc += b as u32;
                        hits += 1;
                    }
                }
            }

            if let (Some(r), Some(g), Some(b)) = (
                r_acc.checked_div(hits),
                g_acc.checked_div(hits),
                b_acc.checked_div(hits),
            ) {
                let idx = (y * SIZE + x) * 4;
                rgba[idx] = r as u8;
                rgba[idx + 1] = g as u8;
                rgba[idx + 2] = b as u8;
                rgba[idx + 3] = ((hits * 255 + 8) / 16) as u8;
            }
        }
    }

    egui::IconData {
        rgba,
        width: SIZE as u32,
        height: SIZE as u32,
    }
}

fn sample_window_open_box_icon(u: f32, v: f32) -> Option<[u8; 3]> {
    const T: (f32, f32) = (0.46, 0.24);
    const L: (f32, f32) = (0.17, 0.39);
    const R: (f32, f32) = (0.75, 0.39);
    const F: (f32, f32) = (0.46, 0.54);
    const BL: (f32, f32) = (0.17, 0.73);
    const BC: (f32, f32) = (0.46, 0.88);
    const BR: (f32, f32) = (0.75, 0.73);

    const BACK_LEFT_FLAP: [(f32, f32); 4] = [T, L, (0.07, 0.25), (0.36, 0.10)];
    const BACK_RIGHT_FLAP: [(f32, f32); 4] = [T, (0.56, 0.10), (0.85, 0.25), R];
    const FRONT_LEFT_FLAP: [(f32, f32); 4] = [L, F, (0.36, 0.67), (0.07, 0.52)];
    const FRONT_RIGHT_FLAP: [(f32, f32); 4] = [F, R, (0.85, 0.52), (0.56, 0.67)];
    const CAVITY: [(f32, f32); 4] = [T, R, F, L];
    const LEFT_WALL: [(f32, f32); 4] = [L, F, BC, BL];
    const RIGHT_WALL: [(f32, f32); 4] = [F, R, BR, BC];
    const WIRE_HALF_WIDTH: f32 = 0.024;
    const WHITE: [u8; 3] = [255, 255, 255];

    let point_in_quad = |x: f32, y: f32, poly: &[(f32, f32); 4]| -> bool {
        let mut inside = false;
        let mut j = poly.len() - 1;
        for i in 0..poly.len() {
            let (xi, yi) = poly[i];
            let (xj, yj) = poly[j];
            if ((yi > y) != (yj > y)) && (x < (xj - xi) * (y - yi) / (yj - yi) + xi) {
                inside = !inside;
            }
            j = i;
        }
        inside
    };
    let dist_seg = |px: f32, py: f32, a: (f32, f32), b: (f32, f32)| -> f32 {
        let vx = b.0 - a.0;
        let vy = b.1 - a.1;
        let wx = px - a.0;
        let wy = py - a.1;
        let c1 = vx * wx + vy * wy;
        if c1 <= 0.0 {
            return ((px - a.0).powi(2) + (py - a.1).powi(2)).sqrt();
        }
        let c2 = vx * vx + vy * vy;
        if c2 <= c1 {
            return ((px - b.0).powi(2) + (py - b.1).powi(2)).sqrt();
        }
        let t = c1 / c2;
        ((px - (a.0 + t * vx)).powi(2) + (py - (a.1 + t * vy)).powi(2)).sqrt()
    };

    let mut color: Option<[u8; 3]> = None;
    if point_in_quad(u, v, &BACK_LEFT_FLAP) || point_in_quad(u, v, &BACK_RIGHT_FLAP) {
        color = Some([224, 169, 109]);
    }
    if point_in_quad(u, v, &CAVITY) {
        color = Some([59, 33, 12]);
    }
    for &(a, b) in &[
        ((0.07, 0.25), (0.36, 0.10)),
        ((0.36, 0.10), T),
        (T, (0.56, 0.10)),
        ((0.56, 0.10), (0.85, 0.25)),
        (L, (0.07, 0.25)),
        (R, (0.85, 0.25)),
        (T, L),
        (T, R),
    ] {
        if dist_seg(u, v, a, b) <= WIRE_HALF_WIDTH {
            color = Some(WHITE);
        }
    }
    if point_in_quad(u, v, &LEFT_WALL) {
        color = Some([181, 114, 52]);
    }
    if point_in_quad(u, v, &RIGHT_WALL) {
        color = Some([138, 81, 31]);
    }
    for &(a, b) in &[(L, BL), (BL, BC), (BC, BR), (BR, R), (F, BC)] {
        if dist_seg(u, v, a, b) <= WIRE_HALF_WIDTH {
            color = Some(WHITE);
        }
    }
    if point_in_quad(u, v, &FRONT_LEFT_FLAP) || point_in_quad(u, v, &FRONT_RIGHT_FLAP) {
        color = Some([201, 138, 75]);
    }
    for &(a, b) in &[
        (L, F),
        (F, (0.36, 0.67)),
        ((0.36, 0.67), (0.07, 0.52)),
        ((0.07, 0.52), L),
        (F, R),
        (R, (0.85, 0.52)),
        ((0.85, 0.52), (0.56, 0.67)),
        ((0.56, 0.67), F),
    ] {
        if dist_seg(u, v, a, b) <= WIRE_HALF_WIDTH {
            color = Some(WHITE);
        }
    }

    let bx = u - 0.76;
    let by = v - 0.76;
    let badge_dist = (bx * bx + by * by).sqrt();
    if badge_dist <= 0.225 {
        color = Some([15, 23, 42]);
    }
    if badge_dist <= 0.190 {
        color = Some([34, 197, 94]);
        if dist_seg(u, v, (0.685, 0.765), (0.740, 0.820)) <= 0.026
            || dist_seg(u, v, (0.740, 0.820), (0.845, 0.705)) <= 0.026
        {
            color = Some(WHITE);
        }
    }

    color
}

fn compute_periodic_poll_decision(
    is_busy_live: bool,
    is_disconnected: bool,
    window_focused: bool,
    window_minimized: bool,
) -> (bool, Duration, bool) {
    let should_poll_now = is_busy_live || is_disconnected || (!window_minimized && window_focused);
    let poll_interval = if is_busy_live {
        Duration::from_secs(1)
    } else {
        Duration::from_secs(3)
    };
    (should_poll_now, poll_interval, is_busy_live)
}

fn compute_next_repaint_delay(
    should_poll_now: bool,
    poll_interval: Duration,
    request_live_repaint: bool,
    elapsed_since_last_poll: Duration,
) -> Option<Duration> {
    if request_live_repaint {
        Some(Duration::from_millis(500))
    } else if should_poll_now {
        Some(
            poll_interval
                .saturating_sub(elapsed_since_last_poll)
                .max(Duration::from_millis(50)),
        )
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_periodic_poll_suspends_when_unfocused_or_minimized_and_idle() {
        // Unfocused idle window: zero polling and zero self-repaint wakeups (0% CPU)
        let (poll, _, repaint) = compute_periodic_poll_decision(false, false, false, false);
        assert!(!poll);
        assert!(!repaint);

        // Minimized idle window (even if compositor reports focused=true): zero polling
        let (poll_min, _, repaint_min) = compute_periodic_poll_decision(false, false, true, true);
        assert!(!poll_min);
        assert!(!repaint_min);

        // Focused visible idle window: polls every 3s without 500ms busy repaint loop
        let (poll_vis, interval_vis, repaint_vis) =
            compute_periodic_poll_decision(false, false, true, false);
        assert!(poll_vis);
        assert_eq!(interval_vis, Duration::from_secs(3));
        assert!(!repaint_vis);

        // Active transfer / queued action: polls every 1s with live 500ms repaint even unfocused
        let (poll_busy, interval_busy, repaint_busy) =
            compute_periodic_poll_decision(true, false, false, true);
        assert!(poll_busy);
        assert_eq!(interval_busy, Duration::from_secs(1));
        assert!(repaint_busy);

        // Disconnected daemon: keeps probing every 3s so UI reconnects automatically once started
        let (poll_disc, interval_disc, repaint_disc) =
            compute_periodic_poll_decision(false, true, false, false);
        assert!(poll_disc);
        assert_eq!(interval_disc, Duration::from_secs(3));
        assert!(!repaint_disc);
    }

    #[test]
    fn test_next_repaint_delay_wakes_idle_focused_and_disconnected_without_unfocused_cpu_spin() {
        // Unfocused/minimized idle window: None (0.0% CPU, zero timers)
        assert_eq!(
            compute_next_repaint_delay(
                false,
                Duration::from_secs(3),
                false,
                Duration::from_millis(200)
            ),
            None
        );

        // Focused idle or disconnected window: wakes at remaining 3s poll interval even with 0 mouse events
        assert_eq!(
            compute_next_repaint_delay(
                true,
                Duration::from_secs(3),
                false,
                Duration::from_millis(800)
            ),
            Some(Duration::from_millis(2200))
        );
        assert_eq!(
            compute_next_repaint_delay(true, Duration::from_secs(3), false, Duration::from_secs(5)),
            Some(Duration::from_millis(50))
        );

        // Busy transfer / active action: 500ms live progress repaint
        assert_eq!(
            compute_next_repaint_delay(
                true,
                Duration::from_secs(1),
                true,
                Duration::from_millis(100)
            ),
            Some(Duration::from_millis(500))
        );
    }

    #[test]
    fn test_single_instance_ui_lock_blocks_second_holder_and_serializes_activation_signal() {
        let tmp = tempfile::TempDir::new().unwrap();
        let lock_path = tmp.path().join(UI_INSTANCE_LOCK_FILENAME);
        let first = openboxsync_core::platform::AdvisoryFileLock::try_acquire_exclusive(&lock_path)
            .unwrap();
        assert!(first.is_some(), "first UI instance must acquire lock");

        let second =
            openboxsync_core::platform::AdvisoryFileLock::try_acquire_exclusive(&lock_path)
                .unwrap();
        assert!(
            second.is_none(),
            "duplicate UI launch must detect active lock and hand off instead of opening a second window"
        );

        let sig = UiActivationSignal {
            tab: Some("folders".to_string()),
            open_adopt: false,
            open_cloud_here: true,
            target_path: Some(tmp.path().join("Box/Docs").display().to_string()),
            ..Default::default()
        };
        let encoded = serde_json::to_vec(&sig).unwrap();
        let decoded: UiActivationSignal = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, sig);

        drop(first);
        let third = openboxsync_core::platform::AdvisoryFileLock::try_acquire_exclusive(&lock_path)
            .unwrap();
        assert!(
            third.is_some(),
            "closing first UI window must release single-instance lock immediately"
        );
    }

    #[test]
    fn test_format_queued_operations_summary_shows_inline_names_and_full_tooltip() {
        use openboxsync_core::ipc::DaemonOperationSummary;
        let ops = vec![
            DaemonOperationSummary {
                id: 1,
                op_kind: "remote_events".to_string(),
                priority: 2,
                label: "Sync remote Box updates".to_string(),
                status: "preempted".to_string(),
                detail: None,
                completed: None,
                total: None,
                attempts: 0,
                last_error: None,
            },
            DaemonOperationSummary {
                id: 2,
                op_kind: "sync_now".to_string(),
                priority: 1,
                label: "Sync now".to_string(),
                status: "queued".to_string(),
                detail: None,
                completed: None,
                total: None,
                attempts: 0,
                last_error: None,
            },
            DaemonOperationSummary {
                id: 3,
                op_kind: "low_freq_scan".to_string(),
                priority: 3,
                label: "Scheduled folder scan".to_string(),
                status: "queued".to_string(),
                detail: None,
                completed: None,
                total: None,
                attempts: 0,
                last_error: None,
            },
        ];

        let (pill2, standalone2, tip2) =
            OpenBoxSyncUiApp::format_queued_operations_summary(&ops[..2], 2);
        assert_eq!(pill2, "+2 queued: Sync remote Box updates, Sync now");
        assert_eq!(standalone2, "Queued (2): Sync remote Box updates, Sync now");
        assert!(tip2.contains("1. Sync remote Box updates [resuming next]"));
        assert!(tip2.contains("2. Sync now"));

        let (pill4, _, tip4) = OpenBoxSyncUiApp::format_queued_operations_summary(&ops, 4);
        assert_eq!(
            pill4,
            "+4 queued: Sync remote Box updates, Sync now (+2 more)"
        );
        assert!(tip4.contains("3. Scheduled folder scan"));
        assert!(tip4.contains("…and 1 more"));
    }
}
