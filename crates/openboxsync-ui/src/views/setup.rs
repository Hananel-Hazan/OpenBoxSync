use crate::ipc_bridge::{DirPickTarget, IpcBridge};
use crate::state::{validate_sync_path_not_in_state_root, AuthMethodTab, UiAppState};
use openboxsync_core::db::SyncMode;
use openboxsync_core::startup::AuthHealth;
use std::path::PathBuf;

pub fn render(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    ui.heading("OpenBoxSync Setup Wizard");
    ui.add_space(4.0);

    ui.horizontal(|ui| {
        for (idx, label) in [
            "1. System Checks",
            "2. Box Authentication",
            "3. Sync Folder & Start",
        ]
        .iter()
        .enumerate()
        {
            let selected = state.setup.step == idx;
            if ui.selectable_label(selected, *label).clicked() {
                state.setup.step = idx;
            }
        }
    });
    ui.separator();

    match state.setup.step {
        0 => render_step_system(ui, state, bridge),
        1 => render_step_auth(ui, state, bridge),
        _ => render_step_folders_finish(ui, state, bridge),
    }
}

fn render_step_system(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    ui.label("OpenBoxSync isolates all config, tokens, SQLite state, and logs inside your state directory.");
    ui.add_space(6.0);

    if let Some(ref sys) = state.system_info {
        egui::Grid::new("setup_sys_grid")
            .num_columns(2)
            .spacing([14.0, 6.0])
            .show(ui, |ui| {
                ui.strong("State Directory:");
                ui.monospace(&sys.state_root);
                ui.end_row();

                ui.strong("Portable .AppImage.home:");
                ui.label(if sys.is_portable_appimage {
                    "Active (strictly isolated)"
                } else {
                    "Standard mode (~/.local/share/openboxsync)"
                });
                ui.end_row();

                ui.strong("Real OS User Home:");
                ui.monospace(&sys.real_user_home);
                ui.end_row();

                ui.strong("Default Sync Folder:");
                ui.monospace(&sys.default_sync_root);
                ui.end_row();

                ui.strong("Host Machine ID:");
                ui.monospace(&sys.machine_id);
                ui.end_row();

                ui.strong("System Tray Watcher:");
                if sys.tray_watcher_available {
                    ui.colored_label(
                        egui::Color32::from_rgb(34, 197, 94),
                        "Available (StatusNotifierItem active)",
                    );
                } else {
                    ui.colored_label(
                        egui::Color32::from_rgb(245, 158, 11),
                        "Not detected (e.g. GNOME without AppIndicator — enable optional Application Menu shortcut in Step 3 or run with --ui)",
                    );
                }
                ui.end_row();

                ui.strong("inotify Watch Limit:");
                match sys.inotify_max_user_watches {
                    Some(w) if w >= 65_536 => {
                        ui.colored_label(egui::Color32::from_rgb(34, 197, 94), format!("{w} (healthy)"));
                    }
                    Some(w) => {
                        ui.colored_label(
                            egui::Color32::from_rgb(245, 158, 11),
                            format!("{w} (low; consider LowFreqClone for huge archives)"),
                        );
                    }
                    None => {
                        ui.label("Unavailable");
                    }
                }
                ui.end_row();
            });
    } else {
        ui.label("Waiting for daemon system info...");
        if ui.button("Retry System Check").clicked() {
            bridge.refresh_system_info();
        }
    }

    ui.add_space(12.0);
    ui.horizontal(|ui| {
        if ui.button("Refresh Checks").clicked() {
            bridge.refresh_system_info();
        }
        if ui.button("Next: Box Authentication ->").clicked() {
            state.setup.step = 1;
        }
    });
}

fn render_step_auth(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    let auth_ok = state
        .daemon_status
        .as_ref()
        .is_some_and(|s| s.auth_configured && s.auth_health == AuthHealth::Healthy);

    if let Some(ref user) = state.setup.verified_user {
        let ent = state
            .setup
            .verified_enterprise
            .as_deref()
            .unwrap_or("Personal");
        ui.colored_label(
            egui::Color32::from_rgb(34, 197, 94),
            format!("Authenticated: {user} ({ent})"),
        );
    } else if auth_ok {
        ui.colored_label(
            egui::Color32::from_rgb(34, 197, 94),
            "Box credentials are active and verified.",
        );
    }

    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.selectable_value(
            &mut state.setup.auth_tab,
            AuthMethodTab::NativeOAuth2,
            "Native OAuth 2.0 (Recommended)",
        );
        ui.selectable_value(
            &mut state.setup.auth_tab,
            AuthMethodTab::BoxCliBridge,
            "@box/cli Bridge (Fallback)",
        );
    });
    ui.separator();

    match state.setup.auth_tab {
        AuthMethodTab::NativeOAuth2 => {
            egui::Grid::new("oauth_grid")
                .num_columns(2)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Client ID:");
                    ui.add(
                        egui::TextEdit::singleline(&mut state.setup.client_id)
                            .desired_width(380.0),
                    );
                    ui.end_row();

                    ui.label("Client Secret:");
                    ui.add(
                        egui::TextEdit::singleline(&mut state.setup.client_secret)
                            .password(true)
                            .desired_width(380.0),
                    );
                    ui.end_row();

                    ui.label("Redirect URI:");
                    ui.add(
                        egui::TextEdit::singleline(&mut state.setup.redirect_uri)
                            .desired_width(380.0),
                    );
                    ui.end_row();
                });

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let can_login = !state.setup.auth_busy
                    && !state.setup.client_id.trim().is_empty()
                    && !state.setup.client_secret.trim().is_empty();
                if ui
                    .add_enabled(can_login, egui::Button::new("Sign In with Box (Browser)"))
                    .clicked()
                {
                    state.setup.auth_busy = true;
                    state.setup.oauth_login_in_flight = true;
                    state.setup.auth_url_preview = None;
                    bridge.start_native_oauth_login(
                        state.setup.client_id.clone(),
                        state.setup.client_secret.clone(),
                        state.setup.redirect_uri.clone(),
                    );
                }

                if ui
                    .add_enabled(
                        !state.setup.auth_busy,
                        egui::Button::new("Test Existing Token"),
                    )
                    .clicked()
                {
                    state.setup.auth_busy = true;
                    state.setup.oauth_login_in_flight = false;
                    bridge.reload_auth();
                }

                if state.setup.auth_busy {
                    ui.spinner();
                    ui.label("Waiting for Box OAuth callback...");
                    if state.setup.oauth_login_in_flight && ui.button("Cancel Login").clicked() {
                        bridge.cancel_auth_login();
                    }
                }
            });
        }
        AuthMethodTab::BoxCliBridge => {
            ui.label("Uses `@box/cli` (`box login -d`) isolated strictly inside your state directory.");
            ui.horizontal(|ui| {
                ui.label("CLI binary:");
                ui.add(egui::TextEdit::singleline(&mut state.setup.cli_bin).desired_width(220.0));
            });
            ui.add_space(6.0);
            if ui
                .add_enabled(
                    !state.setup.auth_busy,
                    egui::Button::new("Run `box login -d`"),
                )
                .clicked()
            {
                state.setup.auth_busy = true;
                bridge.start_cli_login(state.setup.cli_bin.clone());
            }
        }
    }

    if let Some(ref url) = state.setup.auth_url_preview {
        ui.add_space(6.0);
        ui.label("If your browser did not open automatically, copy this URL:");
        ui.horizontal(|ui| {
            let mut copy_buf = url.clone();
            ui.add(egui::TextEdit::singleline(&mut copy_buf).desired_width(520.0));
            if ui.button("Copy URL").clicked() {
                ui.ctx().copy_text(url.clone());
            }
        });
    }

    ui.add_space(12.0);
    ui.horizontal(|ui| {
        if ui.button("<- Back").clicked() {
            state.setup.step = 0;
        }
        if ui.button("Next: Sync Folder & Finish ->").clicked() {
            state.setup.step = 2;
        }
    });
}

fn render_step_folders_finish(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    ui.label("Choose where your synced Box folders will live on Linux:");
    ui.horizontal(|ui| {
        ui.label("Default Sync Root:");
        ui.add(
            egui::TextEdit::singleline(&mut state.setup.default_root_path).desired_width(420.0),
        );
        if ui.button("Browse...").clicked() {
            bridge.pick_directory(
                DirPickTarget::SetupDefaultRoot,
                PathBuf::from(&state.setup.default_root_path),
            );
        }
    });

    let path_validation =
        validate_sync_path_not_in_state_root(&state.setup.default_root_path, state.paths.root());
    if let Err(ref err) = path_validation {
        ui.colored_label(egui::Color32::from_rgb(239, 68, 68), err);
    }

    ui.checkbox(
        &mut state.setup.enable_autostart,
        "Start OpenBoxSync automatically on login (~/.config/autostart/openboxsync.desktop)",
    );
    ui.checkbox(
        &mut state.setup.enable_desktop_shortcut,
        "Add OpenBoxSync to Application Menu (~/.local/share/applications/openboxsync.desktop)",
    );
    if state
        .system_info
        .as_ref()
        .is_some_and(|s| !s.tray_watcher_available)
    {
        ui.colored_label(
            egui::Color32::from_rgb(245, 158, 11),
            "Tip: No system tray watcher was detected on this desktop. Enabling the Application Menu shortcut lets you open OpenBoxSync anytime from your desktop launcher.",
        );
    }

    ui.add_space(6.0);
    ui.separator();
    ui.strong("Select Box Folders to Sync (optional now; editable anytime from tray):");
    let can_browse = state
        .daemon_status
        .as_ref()
        .is_some_and(|s| s.auth_configured);
    if can_browse {
        ui.horizontal(|ui| {
            let root_path = state.effective_default_sync_root();
            if ui.button("Sync Entire Box Root (Active Two-Way)").clicked() {
                bridge.upsert_sync_root(
                    "0".to_string(),
                    "Box".to_string(),
                    SyncMode::ActiveTwoWay,
                    root_path.clone(),
                    None,
                );
            }
            if ui.button("Load Top-Level Folders").clicked() {
                state.folder_cache.set_loading("0");
                bridge.load_box_folder("0".to_string(), None, false);
            }
        });
        crate::views::folders::render_lazy_tree_only(ui, state, bridge);
    } else {
        ui.label("Sign in on Step 2 to browse Box folders lazily.");
    }

    ui.add_space(10.0);
    ui.separator();
    ui.horizontal(|ui| {
        if ui.button("<- Back").clicked() {
            state.setup.step = 1;
        }
        let can_finish = path_validation.is_ok() && !state.setup.finishing;
        if ui
            .add_enabled(can_finish, egui::Button::new("Finish Setup & Start Syncing"))
            .clicked()
        {
            state.setup.finishing = true;
            bridge.complete_setup_and_sync(
                state.setup.default_root_path.clone(),
                state.setup.enable_autostart,
                state.setup.enable_desktop_shortcut,
            );
        }
        if state.setup.finishing {
            ui.spinner();
            ui.label("Saving setup and starting sync...");
        }
    });
}
