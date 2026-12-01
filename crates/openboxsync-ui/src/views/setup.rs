use crate::ipc_bridge::{DirPickTarget, IpcBridge};
use crate::state::{
    dir_has_non_ignored_entries, validate_sync_path_not_in_state_root, AdoptionModalState,
    AuthMethodTab, UiAppState,
};
use openboxsync_core::auth::{probe_loopback_redirect_uri, BoxCloudPreset};
use openboxsync_core::db::SyncMode;
use openboxsync_core::paths::open_url_on_host;
use openboxsync_core::startup::AuthHealth;
use std::path::{Path, PathBuf};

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
                ui.strong("State Directory:").on_hover_text(
                    "Where OpenBoxSync stores your encrypted/0600 OAuth tokens, SQLite sync index, temp files, and rotating logs. Nothing is written outside this folder unless you opt into Start Menu or Start on Login below.",
                );
                ui.monospace(&sys.state_root).on_hover_text(
                    "All internal OpenBoxSync state lives inside this folder.",
                );
                ui.end_row();

                ui.strong("Portable .AppImage.home:").on_hover_text(
                    "Portable mode uses the <AppImageName>.AppImage.home folder right next to your AppImage so you can move the folder anywhere cleanly.",
                );
                ui.label(if sys.is_portable_appimage {
                    "Active (strictly isolated)"
                } else {
                    "Standard mode (~/.local/share/openboxsync)"
                });
                ui.end_row();

                ui.strong("Real OS User Home:").on_hover_text(
                    "Resolved directly from /etc/passwd so your synced ~/Box folder and host browser/file dialogs always use your real Linux home rather than .AppImage.home.",
                );
                ui.monospace(&sys.real_user_home);
                ui.end_row();

                ui.strong("Default Sync Folder:").on_hover_text(
                    "Default Linux directory where selected Box folders will be synced unless mapped to another drive.",
                );
                ui.monospace(&sys.default_sync_root);
                ui.end_row();

                ui.strong("Host Machine ID:").on_hover_text(
                    "Used to detect if your portable folder or drive was moved to a different computer before propagating file deletions.",
                );
                ui.monospace(&sys.machine_id);
                ui.end_row();

                ui.strong("System Tray Watcher:").on_hover_text(
                    "Checks whether your Linux desktop supports StatusNotifierItem tray icons (built-in on KDE Plasma, Cinnamon, MATE, XFCE; requires AppIndicator extension on GNOME).",
                );
                if sys.tray_watcher_available {
                    ui.colored_label(
                        egui::Color32::from_rgb(34, 197, 94),
                        "Available (StatusNotifierItem active)",
                    );
                } else {
                    ui.colored_label(
                        egui::Color32::from_rgb(245, 158, 11),
                        "Not detected (e.g. GNOME without AppIndicator — click 'Add OpenBoxSync Icon to Start Menu' below)",
                    );
                }
                ui.end_row();

                ui.strong("inotify Watch Limit:").on_hover_text(
                    "Maximum real-time Linux file watches (/proc/sys/fs/inotify/max_user_watches). Active Two-Way folders use inotify; Low-Freq Clone folders use 0 inotify watches.",
                );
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

                ui.strong("Online-Only FUSE (/dev/fuse):").on_hover_text(
                    "Checks whether rootless Linux FUSE (/dev/fuse + fusermount3) is available for Online-Only on-demand virtual folders.",
                );
                if sys.fuse_available {
                    ui.colored_label(
                        egui::Color32::from_rgb(34, 197, 94),
                        "Available (/dev/fuse + fusermount3)",
                    );
                } else {
                    ui.colored_label(
                        egui::Color32::from_rgb(245, 158, 11),
                        "Not detected (install fuse3 for Online-Only virtual folders; Active & Clone still work)",
                    );
                }
                ui.end_row();
            });
    } else {
        ui.label("Waiting for daemon system info...");
        if ui.button("Retry System Check").clicked() {
            bridge.refresh_system_info();
        }
    }

    ui.add_space(10.0);
    ui.group(|ui| {
        ui.strong("Desktop & Start Menu Integration (Optional)");
        ui.label(
            "Add OpenBoxSync's icon to your Linux Start / Application Menu or launch the background sync daemon automatically on login:",
        );
        ui.add_space(4.0);

        let shortcut_on = state
            .daemon_status
            .as_ref()
            .map(|s| s.desktop_shortcut_enabled)
            .unwrap_or(state.setup.enable_desktop_shortcut);
        let autostart_on = state
            .daemon_status
            .as_ref()
            .map(|s| s.autostart_enabled)
            .unwrap_or(state.setup.enable_autostart);

        ui.horizontal_wrapped(|ui| {
            if shortcut_on {
                ui.colored_label(
                    egui::Color32::from_rgb(34, 197, 94),
                    "✓ Icon Added to Start Menu",
                )
                .on_hover_text(
                    "~/.local/share/applications/openboxsync.desktop is active with OpenBoxSync's icon and right-click quick actions.",
                );
                if ui
                    .button("Remove Icon from Start Menu")
                    .on_hover_text(
                        "Deletes ~/.local/share/applications/openboxsync.desktop cleanly from your Linux system.",
                    )
                    .clicked()
                {
                    state.setup.enable_desktop_shortcut = false;
                    bridge.set_desktop_shortcut(false);
                }
            } else if ui
                .button("Add OpenBoxSync Icon to Start Menu")
                .on_hover_text(
                    "Creates ~/.local/share/applications/openboxsync.desktop with the OpenBoxSync icon so you can launch OpenBoxSync (and right-click for Folders, Setup, Conflicts, Recovery, or Quit) directly from your desktop Start Menu / Application Launcher.",
                )
                .clicked()
            {
                state.setup.enable_desktop_shortcut = true;
                bridge.set_desktop_shortcut(true);
            }

            ui.separator();

            if autostart_on {
                ui.colored_label(
                    egui::Color32::from_rgb(34, 197, 94),
                    "✓ Starts on Login",
                )
                .on_hover_text(
                    "~/.config/autostart/openboxsync.desktop will start the lightweight background sync daemon (~13 MB RAM, 0 GUI RAM) when you log in.",
                );
                if ui
                    .button("Disable Start on Login")
                    .on_hover_text(
                        "Removes ~/.config/autostart/openboxsync.desktop so OpenBoxSync only runs when you start it manually.",
                    )
                    .clicked()
                {
                    state.setup.enable_autostart = false;
                    bridge.set_autostart(false);
                }
            } else if ui
                .button("Enable Start on Login")
                .on_hover_text(
                    "Creates ~/.config/autostart/openboxsync.desktop so the headless OpenBoxSync background daemon & system tray start automatically whenever you log in.",
                )
                .clicked()
            {
                state.setup.enable_autostart = true;
                bridge.set_autostart(true);
            }
        });
    });

    ui.add_space(12.0);
    ui.horizontal(|ui| {
        if ui
            .button("Refresh Checks")
            .on_hover_text(
                "Re-queries system info, mount status, and tray availability from the daemon.",
            )
            .clicked()
        {
            bridge.refresh_system_info();
        }
        if ui
            .button("Next: Box Authentication ->")
            .on_hover_text("Proceed to Step 2 to connect your Box account.")
            .clicked()
        {
            state.setup.step = 1;
        }
    });
}

fn render_step_auth(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            render_step_auth_inner(ui, state, bridge);
        });
}

fn render_step_auth_inner(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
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
            format!(
                "Authenticated: {} ({})",
                crate::fonts::bidi_display(user),
                crate::fonts::bidi_display(ent)
            ),
        );
    } else if auth_ok {
        ui.colored_label(
            egui::Color32::from_rgb(34, 197, 94),
            "Box credentials are active and verified.",
        );
    }

    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        ui.strong("Box Environment:");
        for preset in [
            BoxCloudPreset::Standard,
            BoxCloudPreset::GovCloud,
            BoxCloudPreset::Custom,
        ] {
            let selected = state.setup.cloud_preset == preset;
            if ui.selectable_label(selected, preset.label()).clicked() {
                state.setup.apply_preset_selection(preset);
                state.setup.clear_auth_feedback();
            }
        }
    });

    match state.setup.cloud_preset {
        BoxCloudPreset::Standard => {}
        BoxCloudPreset::GovCloud => {
            ui.weak(
                "GovCloud / FedRAMP High endpoints: account.box-gov.com • api.box-gov.com • upload.box-gov.com",
            );
        }
        BoxCloudPreset::Custom => {
            ui.add_space(4.0);
            egui::Grid::new("custom_box_endpoints_grid")
                .num_columns(2)
                .spacing([10.0, 4.0])
                .show(ui, |ui| {
                    if state.setup.auth_tab == AuthMethodTab::NativeOAuth2 {
                        ui.label("Authorize URL:");
                        ui.add(
                            egui::TextEdit::singleline(&mut state.setup.custom_authorize_url)
                                .desired_width(420.0),
                        );
                        ui.end_row();

                        ui.label("Token URL:");
                        ui.add(
                            egui::TextEdit::singleline(&mut state.setup.custom_token_url)
                                .desired_width(420.0),
                        );
                        ui.end_row();
                    }

                    ui.label("API Base URL:");
                    ui.add(
                        egui::TextEdit::singleline(&mut state.setup.custom_api_base_url)
                            .desired_width(420.0),
                    );
                    ui.end_row();

                    ui.label("Upload Base URL:");
                    ui.add(
                        egui::TextEdit::singleline(&mut state.setup.custom_upload_base_url)
                            .desired_width(420.0),
                    );
                    ui.end_row();
                });
        }
    }

    let custom_url_check = state.setup.validate_custom_endpoints();
    if let Err(ref url_err) = custom_url_check {
        ui.colored_label(egui::Color32::from_rgb(239, 68, 68), url_err);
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
            "@box/cli Bridge (Enterprise Fallback)",
        );
    });
    ui.separator();

    match state.setup.auth_tab {
        AuthMethodTab::NativeOAuth2 => {
            render_native_oauth_section(ui, state, bridge, custom_url_check.is_ok())
        }
        AuthMethodTab::BoxCliBridge => {
            render_box_cli_section(ui, state, bridge, custom_url_check.is_ok())
        }
    }

    if let Some(ref url) = state.setup.auth_url_preview.clone() {
        ui.add_space(8.0);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.label("Authorization URL (if your browser did not open automatically):");
            ui.horizontal(|ui| {
                let mut copy_buf = url.clone();
                ui.add(egui::TextEdit::singleline(&mut copy_buf).desired_width(460.0));
                if ui.button("Copy URL").clicked() {
                    ui.ctx().copy_text(url.clone());
                }
                if ui.button("Open in Browser").clicked() {
                    if let Err(err) = open_url_on_host(url, Some(state.paths.root())) {
                        state.banner = Some((
                            true,
                            format!("Could not launch host browser via xdg-open: {err}"),
                        ));
                    }
                }
            });
        });
    }

    if state.setup.last_auth_hint.is_some() || state.setup.last_auth_error.is_some() {
        ui.add_space(8.0);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            if let Some(ref hint) = state.setup.last_auth_hint {
                ui.colored_label(
                    egui::Color32::from_rgb(245, 158, 11),
                    format!("Troubleshooting — {}", hint.title),
                );
                ui.label(&hint.guidance);
            }
            if let Some(ref raw_err) = state.setup.last_auth_error {
                ui.weak(format!("Details: {raw_err}"));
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

fn render_native_oauth_section(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    custom_urls_ok: bool,
) {
    if state.setup.using_compile_time_defaults {
        ui.colored_label(
            egui::Color32::from_rgb(56, 189, 248),
            "Built-in OAuth credentials detected in this custom build — click 'Sign In with Box (Browser)' below or supply your own Custom App credentials.",
        );
        ui.add_space(4.0);
    }

    let default_open =
        state.setup.client_id.trim().is_empty() && state.setup.verified_user.is_none();
    let console_url = state.setup.cloud_preset.developer_console_url();
    let clean_redirect = state.setup.sanitized_redirect_uri();

    egui::CollapsingHeader::new("4-Step Bring-Your-Own-App Setup Guide (Free, ~2 minutes)")
        .default_open(default_open)
        .show(ui, |ui| {
            ui.label(
                "OpenBoxSync runs 100% locally with no maintainer server or shared secret. Create your own personal Box Custom App once:",
            );
            ui.add_space(4.0);

            ui.horizontal_wrapped(|ui| {
                ui.strong("1. Enable 2FA & Open Developer Console:");
                ui.label(
                    "Personal/Free Box accounts require 2-Factor Authentication (2FA) enabled in Box Account Settings before Box unlocks the Developer Console.",
                );
            });
            ui.horizontal(|ui| {
                if ui.button("Open Box Developer Console").clicked() {
                    if let Err(err) = open_url_on_host(console_url, Some(state.paths.root())) {
                        state.banner = Some((
                            true,
                            format!(
                                "Failed to open browser via xdg-open ({err}). Copy {console_url} into your browser."
                            ),
                        ));
                    }
                }
                if ui.small_button("Copy Console URL").clicked() {
                    ui.ctx().copy_text(console_url.to_string());
                }
                ui.weak(console_url);
            });
            ui.add_space(4.0);

            ui.horizontal_wrapped(|ui| {
                ui.strong("2. Create Custom OAuth 2.0 App:");
                ui.label(
                    "Click 'Create Platform App' (or 'Create New App') -> 'Custom App', select 'User Authentication (OAuth 2.0)', and name it `OpenBoxSync`.",
                );
            });
            ui.add_space(4.0);

            ui.horizontal_wrapped(|ui| {
                ui.strong("3. Set Redirect URI & Save:");
                ui.label(
                    "Open the 'Configuration' tab, paste this exact Redirect URI under 'OAuth 2.0 Redirect URIs', ensure 'Read and write all files and folders stored in Box' is checked, and click 'Save Changes':",
                );
            });
            ui.horizontal(|ui| {
                ui.monospace(&clean_redirect);
                if ui.button("Copy Redirect URI").clicked() {
                    state.setup.redirect_uri = clean_redirect.clone();
                    ui.ctx().copy_text(clean_redirect.clone());
                    state.setup.redirect_copied = true;
                }
                if state.setup.redirect_copied {
                    ui.colored_label(egui::Color32::from_rgb(34, 197, 94), "Copied!");
                }
            });
            ui.add_space(4.0);

            ui.horizontal_wrapped(|ui| {
                ui.strong("4. Paste Credentials Below:");
                ui.label(
                    "Copy Client ID and Client Secret from 'OAuth 2.0 Credentials' below. Leave admin-only scopes (such as `as-user` / 'Perform Actions as Users') UNCHECKED so enterprise IT approval is not required.",
                );
            });
        });

    ui.add_space(6.0);
    egui::Grid::new("oauth_grid")
        .num_columns(2)
        .spacing([12.0, 6.0])
        .show(ui, |ui| {
            ui.label("Client ID:");
            ui.add(
                egui::TextEdit::singleline(&mut state.setup.client_id)
                    .hint_text("Paste Box OAuth 2.0 Client ID")
                    .desired_width(380.0),
            );
            ui.end_row();

            ui.label("Client Secret:");
            ui.add(
                egui::TextEdit::singleline(&mut state.setup.client_secret)
                    .password(true)
                    .hint_text("Paste Box OAuth 2.0 Client Secret")
                    .desired_width(380.0),
            );
            ui.end_row();

            ui.label("Redirect URI:");
            ui.horizontal(|ui| {
                let changed = ui
                    .add(
                        egui::TextEdit::singleline(&mut state.setup.redirect_uri)
                            .desired_width(290.0),
                    )
                    .changed();
                if changed {
                    state.setup.redirect_copied = false;
                    state.setup.port_check_status = None;
                }
                if ui.small_button("Copy Redirect URI").clicked() {
                    let uri = state.setup.sanitized_redirect_uri();
                    state.setup.redirect_uri = uri.clone();
                    ui.ctx().copy_text(uri);
                    state.setup.redirect_copied = true;
                }
                if ui.small_button("Check Port").clicked() {
                    let uri = state.setup.sanitized_redirect_uri();
                    state.setup.redirect_uri = uri.clone();
                    state.setup.port_check_status = match probe_loopback_redirect_uri(&uri) {
                        Ok((host, port)) => Some((
                            true,
                            format!("Loopback callback port {host}:{port} is free and ready."),
                        )),
                        Err(diag) => Some((false, diag)),
                    };
                }
            });
            ui.end_row();
        });

    if let Some((ok, ref msg)) = state.setup.port_check_status {
        let color = if ok {
            egui::Color32::from_rgb(34, 197, 94)
        } else {
            egui::Color32::from_rgb(245, 158, 11)
        };
        ui.colored_label(color, msg);
    }

    ui.add_space(8.0);
    ui.horizontal_wrapped(|ui| {
        let can_login = !state.setup.auth_busy
            && custom_urls_ok
            && !state
                .setup
                .client_id
                .trim()
                .trim_matches(['"', '\'', '`'])
                .trim()
                .is_empty()
            && !state
                .setup
                .client_secret
                .trim()
                .trim_matches(['"', '\'', '`'])
                .trim()
                .is_empty();
        if ui
            .add_enabled(can_login, egui::Button::new("Sign In with Box (Browser)"))
            .clicked()
        {
            state.setup.trim_inputs_in_place();
            state.setup.clear_auth_feedback();
            state.setup.port_check_status = None;
            state.setup.auth_busy = true;
            state.setup.login_in_flight = true;
            state.setup.auth_url_preview = None;
            let endpoints = state.setup.effective_endpoints();
            bridge.start_native_oauth_login(
                state.setup.client_id.clone(),
                state.setup.client_secret.clone(),
                state.setup.redirect_uri.clone(),
                state.setup.cloud_preset,
                endpoints,
            );
        }

        if ui
            .add_enabled(
                !state.setup.auth_busy,
                egui::Button::new("Test Existing Token"),
            )
            .clicked()
        {
            state.setup.clear_auth_feedback();
            state.setup.auth_busy = true;
            state.setup.login_in_flight = false;
            bridge.reload_auth();
        }

        if state.setup.auth_busy {
            ui.spinner();
            ui.label("Waiting for Box OAuth callback...");
            if state.setup.login_in_flight && ui.button("Cancel Login").clicked() {
                bridge.cancel_auth_login();
            }
        }
    });
}

fn render_box_cli_section(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    custom_urls_ok: bool,
) {
    ui.label(
        "Uses official `@box/cli` (`box login -d`) with `.box` tokens isolated in your state directory and browser launches routed cleanly through your real host user profile.",
    );
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label("CLI binary:");
        ui.add(egui::TextEdit::singleline(&mut state.setup.cli_bin).desired_width(240.0));
    });
    ui.add_space(6.0);

    ui.horizontal_wrapped(|ui| {
        if ui
            .add_enabled(
                !state.setup.auth_busy && custom_urls_ok,
                egui::Button::new("Run `box login -d`"),
            )
            .clicked()
        {
            state.setup.trim_inputs_in_place();
            state.setup.clear_auth_feedback();
            state.setup.cli_output_lines.clear();
            state.setup.auth_url_preview = None;
            state.setup.auth_busy = true;
            state.setup.login_in_flight = true;
            let endpoints = state.setup.effective_endpoints();
            bridge.start_cli_login(
                state.setup.cli_bin.clone(),
                state.setup.cloud_preset,
                endpoints,
            );
        }

        if ui
            .add_enabled(
                !state.setup.auth_busy,
                egui::Button::new("Test Existing CLI Token"),
            )
            .clicked()
        {
            state.setup.clear_auth_feedback();
            state.setup.auth_busy = true;
            state.setup.login_in_flight = false;
            bridge.reload_auth();
        }

        if state.setup.auth_busy {
            ui.spinner();
            ui.label("Running `box login -d`...");
            if state.setup.login_in_flight && ui.button("Cancel Login").clicked() {
                bridge.cancel_auth_login();
            }
        }
    });

    if state.setup.auth_busy || !state.setup.cli_output_lines.is_empty() {
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.strong("Live `@box/cli` Output:");
            if !state.setup.cli_output_lines.is_empty() {
                if ui.small_button("Copy Output").clicked() {
                    ui.ctx().copy_text(state.setup.cli_output_lines.join("\n"));
                }
                if !state.setup.auth_busy && ui.small_button("Clear").clicked() {
                    state.setup.cli_output_lines.clear();
                }
            }
        });
        egui::Frame::canvas(ui.style()).show(ui, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("box_cli_live_output_scroll")
                .max_height(150.0)
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    if state.setup.cli_output_lines.is_empty() {
                        ui.weak("Waiting for `@box/cli` output...");
                    } else {
                        for line in &state.setup.cli_output_lines {
                            ui.monospace(line);
                        }
                    }
                });
        });
    }
}

fn render_step_folders_finish(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    ui.label("Choose where your synced Box folders will live on Linux:");
    ui.horizontal(|ui| {
        ui.label("Default Sync Root:");
        ui.add(egui::TextEdit::singleline(&mut state.setup.default_root_path).desired_width(420.0));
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
    } else if dir_has_non_ignored_entries(Path::new(state.setup.default_root_path.trim())) {
        ui.add_space(4.0);
        ui.group(|ui| {
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(
                    egui::Color32::from_rgb(56, 189, 248),
                    "Pre-existing non-empty folder detected:",
                );
                ui.label(
                    "Link identical files with 0 B network transfer and review any differences before syncing.",
                );
                let auth_ok = state
                    .daemon_status
                    .as_ref()
                    .is_some_and(|s| s.auth_configured);
                if ui
                    .add_enabled(
                        auth_ok,
                        egui::Button::new("Adopt Existing Folder (Zero-Transfer Link)..."),
                    )
                    .on_hover_text(
                        "Runs a strictly read-only pre-flight SHA-1 comparison against Box before touching any file.",
                    )
                    .clicked()
                {
                    let dir = state.effective_default_sync_root();
                    state.adoption_modal = Some(AdoptionModalState::open(
                        dir,
                        "0".to_string(),
                        "Box".to_string(),
                        SyncMode::ActiveTwoWay,
                    ));
                }
            });
        });
    }

    if ui
        .checkbox(
            &mut state.setup.enable_autostart,
            "Start OpenBoxSync automatically on login (~/.config/autostart/openboxsync.desktop)",
        )
        .on_hover_text(
            "Starts the lightweight headless OpenBoxSync daemon & system tray automatically when you log in (~13 MB RAM; zero GUI/GPU RAM until you open a window). Unchecking deletes the autostart .desktop file cleanly.",
        )
        .changed()
    {
        bridge.set_autostart(state.setup.enable_autostart);
    }
    if ui
        .checkbox(
            &mut state.setup.enable_desktop_shortcut,
            "Show OpenBoxSync icon in Start / Application Menu (~/.local/share/applications/openboxsync.desktop)",
        )
        .on_hover_text(
            "Adds an OpenBoxSync launcher icon (with right-click actions for Folders, Setup, Conflicts, Recovery, and Quit) to your desktop Start Menu / Application Launcher. Unchecking removes the .desktop file cleanly.",
        )
        .changed()
    {
        bridge.set_desktop_shortcut(state.setup.enable_desktop_shortcut);
    }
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
        let fuse_ok = state
            .system_info
            .as_ref()
            .map(|s| s.fuse_available)
            .unwrap_or(true);
        ui.horizontal_wrapped(|ui| {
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
            if ui
                .add_enabled(
                    fuse_ok,
                    egui::Button::new("Mount Entire Box Root (Online-Only)"),
                )
                .on_hover_text(if fuse_ok {
                    "Mounts your entire Box root on demand via /dev/fuse with 0 B local disk usage when idle."
                } else {
                    "Requires /dev/fuse + fusermount3 (`fuse3` package) on the host."
                })
                .clicked()
            {
                bridge.upsert_sync_root(
                    "0".to_string(),
                    "Box".to_string(),
                    SyncMode::OnlineOnly,
                    root_path.clone(),
                    None,
                );
            }
            if ui
                .button("Adopt Existing Folder...")
                .on_hover_text(
                    "Migrating from Windows Box Sync / Box Drive or an existing ~/Box folder? Runs a read-only dry-run SHA-1 scan so identical files link with 0 B transfer.",
                )
                .clicked()
            {
                state.adoption_modal = Some(AdoptionModalState::open(
                    root_path.clone(),
                    "0".to_string(),
                    "Box".to_string(),
                    SyncMode::ActiveTwoWay,
                ));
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
            .add_enabled(
                can_finish,
                egui::Button::new("Finish Setup & Start Syncing"),
            )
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
