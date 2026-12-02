mod fonts;
mod ipc_bridge;
mod state;
mod theme;
mod views;

use crate::fonts::{bidi_display, configure_unicode_fonts};

use crate::ipc_bridge::{
    DeselectUiOutcome, IpcBridge, NativeDirPickOutcome, SubtreeUiOutcome, UiEvent,
};
use crate::state::{
    ActiveTab, AdoptionModalState, DirtyDeselectModal, SubtreeDirtyModal, UiAppState,
};
use crate::theme::{
    apply_preferences, callout_frame, friendly_short_status, friendly_sync_mode_label,
    primary_button, sidebar_nav_item, status_dot, status_pill, Tone, UiTheme,
};
use anyhow::Result;
use clap::Parser;
use openboxsync_core::box_api::{DEFAULT_BOX_API_BASE_URL, DEFAULT_BOX_UPLOAD_BASE_URL};
use openboxsync_core::db::SyncMode;
use openboxsync_core::ipc::DaemonPhase;
use openboxsync_core::paths::AppPaths;
use openboxsync_core::UNOFFICIAL_NOTICE;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Parser, Debug)]
#[command(
    name = "openboxsync-ui",
    version,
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
    conflicts: bool,
    #[arg(long)]
    recovery: bool,
    #[arg(long, default_value = DEFAULT_BOX_API_BASE_URL)]
    api_base_url: String,
    #[arg(long, hide = true, default_value = DEFAULT_BOX_UPLOAD_BASE_URL)]
    _upload_base_url: String,
    #[arg(long, hide = true)]
    auto_close_ms: Option<u64>,
    #[arg(long, hide = true)]
    smoke_check: bool,
}

fn main() -> Result<()> {
    let args = UiArgs::parse();
    let paths = AppPaths::resolve(args.home.clone())?;
    let explicit_tab = args.recovery || args.conflicts || args.folders || args.adopt || args.setup;
    let initial_tab = if args.recovery {
        ActiveTab::Recovery
    } else if args.conflicts {
        ActiveTab::Conflicts
    } else if args.folders || args.adopt {
        ActiveTab::Folders
    } else if args.setup {
        ActiveTab::Setup
    } else {
        ActiveTab::Overview
    };
    let open_adopt_on_start = args.adopt;

    if args.smoke_check {
        println!(
            "openboxsync-ui smoke-check ok (state_root={}, initial_tab={initial_tab:?})",
            paths.root().display()
        );
        return Ok(());
    }

    let bridge = IpcBridge::new(paths.clone(), args.api_base_url.clone())?;
    bridge.refresh_all();

    let auto_close_at = args
        .auto_close_ms
        .map(|ms| Instant::now() + Duration::from_millis(ms));

    let window_title = format!("OpenBoxSync v{}", env!("CARGO_PKG_VERSION"));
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
            configure_unicode_fonts(&cc.egui_ctx);
            bridge.bind_egui_ctx(&cc.egui_ctx);
            let mut state = UiAppState::new(paths, initial_tab);
            apply_preferences(&cc.egui_ctx, &state.prefs);
            state.prefs_applied = true;
            if open_adopt_on_start {
                let default_dir = state.effective_default_sync_root();
                state.adoption_modal = Some(AdoptionModalState::open(
                    default_dir,
                    "0".to_string(),
                    "Box".to_string(),
                    SyncMode::ActiveTwoWay,
                ));
            }
            Ok(Box::new(OpenBoxSyncUiApp {
                state,
                bridge,
                last_poll: Instant::now(),
                auto_close_at,
                close_requested: false,
                auto_redirect_to_setup: !explicit_tab,
            }))
        }),
    )
    .map_err(|e| anyhow::anyhow!("eframe error: {e}"))?;

    Ok(())
}

struct OpenBoxSyncUiApp {
    state: UiAppState,
    bridge: IpcBridge,
    last_poll: Instant,
    auto_close_at: Option<Instant>,
    close_requested: bool,
    auto_redirect_to_setup: bool,
}

impl OpenBoxSyncUiApp {
    fn drain_events(&mut self) {
        while let Some(ev) = self.bridge.try_recv() {
            match ev {
                UiEvent::DaemonStatusUpdated(Ok(status)) => {
                    self.state.folder_cache.sync_root_assignments(&status.roots);
                    self.state.setup.enable_autostart = status.autostart_enabled;
                    self.state.setup.enable_desktop_shortcut = status.desktop_shortcut_enabled;
                    if self.auto_redirect_to_setup {
                        self.auto_redirect_to_setup = false;
                        if status.phase == DaemonPhase::NeedsFirstRunSetup {
                            self.state.active_tab = ActiveTab::Setup;
                        }
                    }
                    self.state.daemon_status = Some(status);
                    self.state.last_ipc_error = None;
                    let visible = self.state.collect_visible_badge_query_paths();
                    if !visible.is_empty() {
                        self.bridge.query_path_badges(visible);
                    }
                }
                UiEvent::DaemonStatusUpdated(Err(err)) => {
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
                UiEvent::AuthFlowCompleted(Ok(info)) => {
                    self.state.setup.auth_busy = false;
                    self.state.setup.login_in_flight = false;
                    self.state.setup.auth_url_preview = None;
                    self.state.setup.clear_auth_feedback();
                    self.state.setup.verified_user = info.user_name.or(info.user_login);
                    self.state.setup.verified_enterprise = info.enterprise;
                    if let Some(status) = info.status {
                        self.state.folder_cache.sync_root_assignments(&status.roots);
                        self.state.daemon_status = Some(status);
                    }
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
                    Err(err) => self.state.folder_cache.set_error(&folder_id, err),
                },
                UiEvent::RootUpdated(Ok((root, status))) => {
                    self.state.folder_cache.sync_root_assignments(&status.roots);
                    self.state.daemon_status = Some(status);
                    self.state.banner = Some((
                        false,
                        format!(
                            "Updated \"{}\" ({})",
                            root.name,
                            friendly_sync_mode_label(root.sync_mode)
                        ),
                    ));
                    self.bridge.refresh_hydration_status();
                    let visible = self.state.collect_visible_badge_query_paths();
                    if !visible.is_empty() {
                        self.bridge.query_path_badges(visible);
                    }
                }
                UiEvent::RootUpdated(Err(err)) => {
                    self.state.banner = Some((true, format!("Folder update failed: {err}")));
                }
                UiEvent::DeselectResult {
                    root_id,
                    root_name,
                    rel_path_prefix,
                    result,
                } => match result {
                    Ok(DeselectUiOutcome::Done(msg, status)) => {
                        self.state.folder_cache.sync_root_assignments(&status.roots);
                        self.state.daemon_status = Some(*status);
                        self.state.banner = Some((false, msg));
                    }
                    Ok(DeselectUiOutcome::DirtyBlocked { dirty_paths }) => {
                        self.state.dirty_modal = Some(DirtyDeselectModal {
                            root_id,
                            root_name,
                            rel_path_prefix,
                            dirty_paths,
                        });
                    }
                    Err(err) => {
                        self.state.banner = Some((true, format!("Deselect failed: {err}")));
                    }
                },
                UiEvent::SetupCompleted(Ok((msg, status))) => {
                    self.state.setup.finishing = false;
                    self.state.folder_cache.sync_root_assignments(&status.roots);
                    self.state.setup.enable_autostart = status.autostart_enabled;
                    self.state.setup.enable_desktop_shortcut = status.desktop_shortcut_enabled;
                    self.state.daemon_status = Some(status);
                    self.state.banner = Some((false, msg));
                    if self.state.active_tab == ActiveTab::Setup {
                        self.state.active_tab = ActiveTab::Overview;
                    }
                }
                UiEvent::SetupCompleted(Err(err)) => {
                    self.state.setup.finishing = false;
                    self.state.banner = Some((true, format!("Setup failed: {err}")));
                }
                UiEvent::ActionFeedback(Ok((msg, status_opt))) => {
                    if let Some(status) = status_opt {
                        self.state.folder_cache.sync_root_assignments(&status.roots);
                        self.state.setup.enable_autostart = status.autostart_enabled;
                        self.state.setup.enable_desktop_shortcut = status.desktop_shortcut_enabled;
                        self.state.daemon_status = Some(status);
                    }
                    self.state.banner = Some((false, msg));
                    self.bridge.refresh_conflicts();
                    self.bridge.refresh_activity();
                }
                UiEvent::ActionFeedback(Err(err)) => {
                    self.state.banner = Some((true, err));
                }
                UiEvent::HydrationStatusUpdated(Ok(dto)) => {
                    self.state.hydration_form.sync_from_dto(&dto, false);
                    self.state.hydration_status = Some(dto);
                }
                UiEvent::HydrationStatusUpdated(Err(err)) => {
                    self.state.banner =
                        Some((true, format!("Hydration cache update failed: {err}")));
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
                UiEvent::PathPinUpdated(Ok((entry, msg))) => {
                    self.state.path_badges.insert(entry.path.clone(), entry);
                    self.state.banner = Some((false, msg));
                    self.bridge.refresh_hydration_status();
                    let visible = self.state.collect_visible_badge_query_paths();
                    if !visible.is_empty() {
                        self.bridge.query_path_badges(visible);
                    }
                }
                UiEvent::PathPinUpdated(Err(err)) => {
                    self.state.banner = Some((true, format!("Pin/unpin failed: {err}")));
                }
                UiEvent::PathBadgesUpdated(Ok(entries)) => {
                    self.state.apply_path_badges(entries);
                }
                UiEvent::PathBadgesUpdated(Err(_)) => {}
                UiEvent::BadgesStatusUpdated(Ok(dto)) => {
                    self.state.badges_status = Some(dto);
                }
                UiEvent::BadgesStatusUpdated(Err(_)) => {}
                UiEvent::BadgesToggled(Ok((enabled, dto))) => {
                    let msg = if enabled {
                        "Installed file manager badges & context menus."
                    } else {
                        "Removed file manager badges & context menus cleanly."
                    };
                    self.state.badges_status = Some(dto);
                    self.state.banner = Some((false, msg.to_string()));
                    self.bridge.refresh_status();
                }
                UiEvent::BadgesToggled(Err(err)) => {
                    self.state.banner =
                        Some((true, format!("File manager badges update failed: {err}")));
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
                    self.state.setup.enable_autostart = status.autostart_enabled;
                    self.state.setup.enable_desktop_shortcut = status.desktop_shortcut_enabled;
                    self.state.daemon_status = Some(*status);
                    if let Some(ref mut modal) = self.state.adoption_modal {
                        modal.apply_report(*report);
                    }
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
                UiEvent::SubtreeOnlineOnlyResult {
                    path,
                    is_restore,
                    result,
                } => {
                    if let Some(ref mut modal) = self.state.adoption_modal {
                        modal.pending_subfolder_paths.remove(&path);
                    }
                    match result {
                        Ok(SubtreeUiOutcome::Updated(root, status)) => {
                            self.state.folder_cache.sync_root_assignments(&status.roots);
                            self.state.daemon_status = Some(*status);
                            if !is_restore {
                                if let Some(ref mut modal) = self.state.adoption_modal {
                                    modal.converted_subfolders.insert(path.clone());
                                }
                            }
                            let msg = if is_restore {
                                format!("Restored `{path}` to local sync inside `{}`.", root.name)
                            } else {
                                format!("Converted `{}` to Online-Only (0 B).", root.effective_path)
                            };
                            self.state.banner = Some((false, msg));
                            self.bridge.refresh_hydration_status();
                            let visible = self.state.collect_visible_badge_query_paths();
                            if !visible.is_empty() {
                                self.bridge.query_path_badges(visible);
                            }
                        }
                        Ok(SubtreeUiOutcome::DirtyBlocked {
                            rel_path_prefix,
                            dirty_paths,
                        }) => {
                            self.state.subtree_dirty_modal = Some(SubtreeDirtyModal {
                                path,
                                rel_path_prefix,
                                is_restore,
                                dirty_paths,
                            });
                        }
                        Err(err) => {
                            if let Some(ref mut modal) = self.state.adoption_modal {
                                modal.last_error = Some(err.clone());
                            }
                            let verb = if is_restore {
                                "Restore to local sync"
                            } else {
                                "Convert to Online-Only"
                            };
                            self.state.banner = Some((true, format!("{verb} failed: {err}")));
                        }
                    }
                }
                UiEvent::OnlineOnlyRootRenamed(Ok((root, status))) => {
                    self.state.rename_online_only_modal = None;
                    self.state.folder_cache.sync_root_assignments(&status.roots);
                    self.state.daemon_status = Some(status);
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
                        self.state.open_fallback_dir_picker(target, &initial_dir);
                    }
                },
            }
        }
    }
}

impl eframe::App for OpenBoxSyncUiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();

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

        let has_active_transfers = self
            .state
            .daemon_status
            .as_ref()
            .is_some_and(|s| !s.active_transfers.is_empty() || s.phase == DaemonPhase::Syncing);
        let poll_interval = if has_active_transfers {
            Duration::from_secs(2)
        } else {
            Duration::from_secs(3)
        };
        if self.last_poll.elapsed() >= poll_interval {
            self.last_poll = Instant::now();
            self.bridge.refresh_status();
            self.bridge.refresh_hydration_status();
            self.bridge.refresh_conflicts();
            let visible = self.state.collect_visible_badge_query_paths();
            if !visible.is_empty() {
                self.bridge.query_path_badges(visible);
            }
        }
        if has_active_transfers {
            ctx.request_repaint_after(Duration::from_millis(500));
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
        let recovery_count = self
            .state
            .daemon_status
            .as_ref()
            .map(|s| s.recovery_issues.len())
            .unwrap_or(0);
        let safety_attention_count = if waiting_for_drive_only {
            conflict_count
        } else {
            conflict_count + recovery_count
        };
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
                    let ui_ver = env!("CARGO_PKG_VERSION");
                    let daemon_ver = self
                        .state
                        .daemon_status
                        .as_ref()
                        .and_then(|s| s.version.as_deref());
                    let ver_tip = match daemon_ver {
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
                {
                    if dv != env!("CARGO_PKG_VERSION") {
                        ui.add_space(4.0);
                        status_pill(ui, palette, Tone::Warning, format!("Service v{dv}"));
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
                .on_hover_text("Manage folders syncing between Box and this computer.")
                .clicked()
                {
                    self.state.active_tab = ActiveTab::Folders;
                }
                ui.add_space(3.0);

                if sidebar_nav_item(
                    ui,
                    palette,
                    density,
                    "☁",
                    "Browse Box",
                    self.state.active_tab == ActiveTab::BrowseBox,
                    None,
                )
                .on_hover_text("Explore your Box cloud folders and pick what to sync.")
                .clicked()
                {
                    self.state.active_tab = ActiveTab::BrowseBox;
                }
                ui.add_space(3.0);

                if sidebar_nav_item(
                    ui,
                    palette,
                    density,
                    "⚙",
                    "Settings",
                    self.state.active_tab == ActiveTab::Settings,
                    None,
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

                // Sidebar footer: status indicator, quick theme toggle, stop service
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
                    } else {
                        ui.horizontal(|ui| {
                            status_dot(ui, palette.warning);
                            ui.label(
                                egui::RichText::new("Sync Offline").color(palette.text_muted),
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
                                if ui
                                    .add_enabled(
                                        !st.paused && st.recovery_issues.is_empty(),
                                        primary_button(palette, "Sync Now"),
                                    )
                                    .on_hover_text(
                                        "Check Box for updates and sync pending changes now.",
                                    )
                                    .clicked()
                                {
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
                            env!("CARGO_PKG_VERSION")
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
                if let Some(ref ipc_err) = self.state.last_ipc_error {
                    callout_frame(palette, density, Tone::Warning).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        let msg = if self.state.show_technical() {
                            format!("Background service notice: {ipc_err}")
                        } else {
                            "Could not reach the background sync service. Make sure OpenBoxSync is running.".to_string()
                        };
                        ui.label(egui::RichText::new(msg).color(palette.warning));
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

                match self.state.active_tab {
                    ActiveTab::Overview => {
                        views::overview::render(ui, &mut self.state, &self.bridge)
                    }
                    ActiveTab::Folders => {
                        views::folders::render_my_folders(ui, &mut self.state, &self.bridge)
                    }
                    ActiveTab::BrowseBox => {
                        views::folders::render_browse_box(ui, &mut self.state, &self.bridge)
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
