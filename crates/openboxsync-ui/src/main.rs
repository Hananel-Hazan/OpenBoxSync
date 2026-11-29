mod ipc_bridge;
mod state;
mod views;

use crate::ipc_bridge::{DeselectUiOutcome, IpcBridge, NativeDirPickOutcome, UiEvent};
use crate::state::{ActiveTab, DirtyDeselectModal, UiAppState};
use anyhow::Result;
use clap::Parser;
use openboxsync_core::box_api::{DEFAULT_BOX_API_BASE_URL, DEFAULT_BOX_UPLOAD_BASE_URL};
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
    let initial_tab = if args.recovery {
        ActiveTab::Recovery
    } else if args.conflicts {
        ActiveTab::Conflicts
    } else if args.folders {
        ActiveTab::Folders
    } else {
        ActiveTab::Setup
    };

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

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([920.0, 660.0])
            .with_min_inner_size([680.0, 500.0])
            .with_title("OpenBoxSync"),
        ..Default::default()
    };

    eframe::run_native(
        "OpenBoxSync",
        native_options,
        Box::new(move |cc| {
            bridge.bind_egui_ctx(&cc.egui_ctx);
            Ok(Box::new(OpenBoxSyncUiApp {
                state: UiAppState::new(paths, initial_tab),
                bridge,
                last_poll: Instant::now(),
                auto_close_at,
                close_requested: false,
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
}

impl OpenBoxSyncUiApp {
    fn drain_events(&mut self) {
        while let Some(ev) = self.bridge.try_recv() {
            match ev {
                UiEvent::DaemonStatusUpdated(Ok(status)) => {
                    self.state
                        .folder_cache
                        .sync_root_assignments(&status.roots);
                    self.state.daemon_status = Some(status);
                    self.state.last_ipc_error = None;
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
                        self.state
                            .folder_cache
                            .sync_root_assignments(&status.roots);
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
                    Ok(listing) => self.state.folder_cache.apply_listing(listing, append),
                    Err(err) => self.state.folder_cache.set_error(&folder_id, err),
                },
                UiEvent::RootUpdated(Ok((root, status))) => {
                    self.state
                        .folder_cache
                        .sync_root_assignments(&status.roots);
                    self.state.daemon_status = Some(status);
                    self.state.banner = Some((
                        false,
                        format!(
                            "Updated `{}` ({:?} -> {})",
                            root.name, root.sync_mode, root.effective_path
                        ),
                    ));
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
                        self.state
                            .folder_cache
                            .sync_root_assignments(&status.roots);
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
                    self.state
                        .folder_cache
                        .sync_root_assignments(&status.roots);
                    self.state.daemon_status = Some(status);
                    self.state.banner = Some((false, msg));
                    self.close_requested = true;
                }
                UiEvent::SetupCompleted(Err(err)) => {
                    self.state.setup.finishing = false;
                    self.state.banner = Some((true, format!("Setup failed: {err}")));
                }
                UiEvent::ActionFeedback(Ok((msg, status_opt))) => {
                    if let Some(status) = status_opt {
                        self.state
                            .folder_cache
                            .sync_root_assignments(&status.roots);
                        self.state.daemon_status = Some(status);
                    }
                    self.state.banner = Some((false, msg));
                    self.bridge.refresh_conflicts();
                    self.bridge.refresh_activity();
                }
                UiEvent::ActionFeedback(Err(err)) => {
                    self.state.banner = Some((true, err));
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

        if self.last_poll.elapsed() >= Duration::from_secs(3) {
            self.last_poll = Instant::now();
            self.bridge.refresh_status();
            self.bridge.refresh_conflicts();
        }

        egui::TopBottomPanel::top("openboxsync_top_bar").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.heading("OpenBoxSync");
                ui.separator();

                let conflict_count = self
                    .state
                    .daemon_status
                    .as_ref()
                    .map(|s| s.pending_conflicts)
                    .unwrap_or(self.state.conflicts.len());
                let recovery_count = self
                    .state
                    .daemon_status
                    .as_ref()
                    .map(|s| s.recovery_issues.len())
                    .unwrap_or(0);

                ui.selectable_value(&mut self.state.active_tab, ActiveTab::Setup, "Setup Wizard");
                ui.selectable_value(&mut self.state.active_tab, ActiveTab::Folders, "Folders");
                ui.selectable_value(
                    &mut self.state.active_tab,
                    ActiveTab::Conflicts,
                    format!("Conflicts ({conflict_count})"),
                );
                ui.selectable_value(
                    &mut self.state.active_tab,
                    ActiveTab::Recovery,
                    format!("Recovery ({recovery_count})"),
                );

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if let Some(ref st) = self.state.daemon_status {
                        if ui.small_button("Quit Daemon").clicked() {
                            self.bridge.quit_daemon();
                        }
                        let pause_lbl = if st.paused { "Resume" } else { "Pause" };
                        if ui.small_button(pause_lbl).clicked() {
                            self.bridge.set_paused(!st.paused);
                        }
                        let color = match st.phase {
                            DaemonPhase::Idle => egui::Color32::from_rgb(34, 197, 94),
                            DaemonPhase::Syncing => egui::Color32::from_rgb(56, 189, 248),
                            DaemonPhase::Paused | DaemonPhase::NeedsFirstRunSetup => {
                                egui::Color32::from_rgb(245, 158, 11)
                            }
                            _ => egui::Color32::from_rgb(239, 68, 68),
                        };
                        ui.colored_label(color, format!("Daemon: {}", st.phase.label()));
                    } else {
                        ui.colored_label(
                            egui::Color32::from_rgb(245, 158, 11),
                            "Daemon Offline",
                        );
                    }
                });
            });
            ui.add_space(4.0);
        });

        egui::TopBottomPanel::bottom("openboxsync_footer_bar").show(ctx, |ui| {
            ui.add_space(2.0);
            ui.horizontal_wrapped(|ui| {
                ui.weak(
                    "Unofficial — not affiliated with Box, Inc. • Provided AS IS without warranty • Licensed under GNU AGPL-3.0-or-later",
                );
            });
            ui.add_space(2.0);
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            if let Some(ref ipc_err) = self.state.last_ipc_error {
                ui.colored_label(
                    egui::Color32::from_rgb(245, 158, 11),
                    format!("Daemon IPC notice: {ipc_err}"),
                );
                ui.add_space(4.0);
            }

            let mut clear_banner = false;
            if let Some((is_err, ref msg)) = self.state.banner {
                ui.horizontal(|ui| {
                    let color = if is_err {
                        egui::Color32::from_rgb(239, 68, 68)
                    } else {
                        egui::Color32::from_rgb(34, 197, 94)
                    };
                    ui.colored_label(color, msg);
                    if ui.small_button("Dismiss").clicked() {
                        clear_banner = true;
                    }
                });
                ui.separator();
            }
            if clear_banner {
                self.state.banner = None;
            }

            match self.state.active_tab {
                ActiveTab::Setup => views::setup::render(ui, &mut self.state, &self.bridge),
                ActiveTab::Folders => views::folders::render(ui, &mut self.state, &self.bridge),
                ActiveTab::Conflicts => {
                    views::conflicts::render(ui, &mut self.state, &self.bridge)
                }
                ActiveTab::Recovery => views::recovery::render(ui, &mut self.state, &self.bridge),
            }
        });

        views::dir_picker::render(ctx, &mut self.state);
    }
}
