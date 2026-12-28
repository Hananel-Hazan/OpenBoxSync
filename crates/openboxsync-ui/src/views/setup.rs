use crate::fonts::bidi_display;
use crate::ipc_bridge::{DirPickTarget, IpcBridge, StatusActionSpec};
use crate::state::{path_action_key, AdoptionModalState, AuthMethodTab, UiAppState};
use crate::theme::{
    callout_frame, card_frame, muted_text, online_only_missing_pill, online_only_unavailable_hint,
    primary_button, section_title, status_pill, storage_mode_label, throttled_activity_indicator,
    Tone,
};
use openboxsync_core::auth::box_cli::{BoxCliCompatibilityStatus, TESTED_BOX_CLI_VERSION};
use openboxsync_core::auth::{probe_loopback_redirect_uri, BoxCloudPreset};
use openboxsync_core::db::SyncMode;
use openboxsync_core::paths::open_url_on_host;
use openboxsync_core::startup::AuthHealth;
use std::path::{Path, PathBuf};

pub fn render(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    let palette = state.palette();
    let density = state.density();

    // Friendly 3-step indicator strip
    ui.horizontal_wrapped(|ui| {
        for (idx, label) in [
            "1. System Readiness",
            "2. Connect Box Account",
            "3. Choose Sync Folder",
        ]
        .iter()
        .enumerate()
        {
            let selected = state.setup.step == idx;
            if ui.selectable_label(selected, *label).clicked() {
                state.setup.step = idx;
            }
            if idx < 2 {
                muted_text(ui, palette, "->");
            }
        }
    });
    ui.add_space(density.row_gap());

    egui::ScrollArea::vertical()
        .id_salt("setup_wizard_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| match state.setup.step {
            0 => render_step_system(ui, state, bridge),
            1 => render_step_auth_inner(ui, state, bridge),
            _ => render_step_folders_finish(ui, state, bridge),
        });
}

fn render_step_system(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    let palette = state.palette();
    let density = state.density();

    card_frame(palette, density).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        section_title(ui, density, "Welcome to OpenBoxSync");
        muted_text(
            ui,
            palette,
            "OpenBoxSync keeps your Box files synced cleanly in the background while keeping all settings and sign-in tokens safely self-contained.",
        );
        ui.add_space(density.row_gap());

        if let Some(ref sys) = state.system_info {
            // Simple plain-English readiness checks
            ui.horizontal_wrapped(|ui| {
                status_pill(
                    ui,
                    palette,
                    Tone::Success,
                    if sys.is_portable_appimage {
                        "✔ Portable & Self-Contained"
                    } else {
                        "✔ Ready on This Computer"
                    },
                );
                if sys.tray_watcher_available {
                    status_pill(ui, palette, Tone::Success, "✔ System Tray Supported");
                } else {
                    status_pill(ui, palette, Tone::Warning, "⚠ No System Tray Detected");
                }
                if sys.fuse_available {
                    status_pill(ui, palette, Tone::Success, "✔ Online-Only Folders Ready");
                } else {
                    status_pill(ui, palette, Tone::Warning, online_only_missing_pill());
                }
            });

            if !sys.tray_watcher_available {
                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new(if cfg!(windows) {
                        "Tip: Pin OpenBoxSync in your Windows taskbar overflow area so you can open it anytime."
                    } else {
                        "Tip: Your desktop doesn't show a system tray icon by default. Enable \"Show in Application Menu\" below so you can open OpenBoxSync anytime."
                    })
                    .color(palette.warning),
                );
            }
            if !sys.fuse_available {
                ui.add_space(2.0);
                muted_text(
                    ui,
                    palette,
                    format!(
                        "Note: Regular local syncing works right away. {}",
                        online_only_unavailable_hint()
                    ),
                );
            }
            if let Some(w) = sys.inotify_max_user_watches {
                if w < 65_536 {
                    ui.add_space(2.0);
                    ui.label(
                        egui::RichText::new(format!(
                            "Notice: Your system watch limit is {w}. For very large archives, consider Daily Archive mode."
                        ))
                        .color(palette.warning),
                    );
                }
            }

            ui.add_space(density.row_gap());
            egui::CollapsingHeader::new("Technical System Details")
                .id_salt("setup_technical_details")
                .default_open(state.show_technical())
                .show(ui, |ui| {
                    egui::Grid::new("setup_sys_grid")
                        .num_columns(2)
                        .spacing([14.0, 6.0])
                        .show(ui, |ui| {
                            ui.strong("State Directory:");
                            ui.monospace(&sys.state_root);
                            ui.end_row();

                            ui.strong("Storage Mode:");
                            ui.label(storage_mode_label(sys.is_portable_appimage));
                            ui.end_row();

                            ui.strong("Home Directory:");
                            ui.monospace(&sys.real_user_home);
                            ui.end_row();

                            ui.strong("Default Sync Folder:");
                            ui.monospace(&sys.default_sync_root);
                            ui.end_row();

                            ui.strong("Machine Safety ID:");
                            ui.monospace(&sys.machine_id);
                            ui.end_row();

                            if cfg!(windows) {
                                ui.strong("File Watcher:");
                                ui.label("Windows ReadDirectoryChangesW");
                                ui.end_row();

                                ui.strong("Online-Only Engine:");
                                ui.label(if sys.fuse_available {
                                    "Available (Windows Cloud Files / CfApi)"
                                } else {
                                    "Not detected"
                                });
                                ui.end_row();
                            } else {
                                ui.strong("File Watch Limit (inotify):");
                                match sys.inotify_max_user_watches {
                                    Some(w) => ui.label(format!("{w}")),
                                    None => ui.label("Unavailable"),
                                };
                                ui.end_row();

                                ui.strong("FUSE (/dev/fuse):");
                                ui.label(if sys.fuse_available {
                                    "Available (/dev/fuse + fusermount3)"
                                } else {
                                    "Not detected"
                                });
                                ui.end_row();
                            }
                        });
                });
        } else {
            ui.horizontal(|ui| {
                throttled_activity_indicator(ui, palette);
                muted_text(ui, palette, "Checking system readiness...");
                if ui.small_button("Retry").clicked() {
                    bridge.refresh_system_info();
                }
            });
        }
    });

    ui.add_space(density.section_gap());

    // Optional desktop shortcuts card
    card_frame(palette, density).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        section_title(
            ui,
            density,
            if cfg!(windows) {
                "Startup Option (Optional)"
            } else {
                "Desktop Shortcuts (Optional)"
            },
        );
        muted_text(
            ui,
            palette,
            if cfg!(windows) {
                "Choose whether OpenBoxSync starts automatically when you sign in to Windows."
            } else {
                "Choose whether to add OpenBoxSync to your Application Menu or start syncing automatically when you log in."
            },
        );
        ui.add_space(density.row_gap());

        if cfg!(not(windows)) {
            let mut shortcut_on = state
                .daemon_status
                .as_ref()
                .map(|s| s.desktop_shortcut_enabled)
                .unwrap_or(state.setup.enable_desktop_shortcut);
            if ui
                .checkbox(&mut shortcut_on, "Show OpenBoxSync in Application Menu")
                .changed()
            {
                state.setup.enable_desktop_shortcut = shortcut_on;
                bridge.set_desktop_shortcut(shortcut_on);
            }
        }

        let mut autostart_on = state
            .daemon_status
            .as_ref()
            .map(|s| s.autostart_enabled)
            .unwrap_or(state.setup.enable_autostart);
        if ui
            .checkbox(&mut autostart_on, "Start automatically when I log in")
            .changed()
        {
            state.setup.enable_autostart = autostart_on;
            bridge.set_autostart(autostart_on);
        }
    });

    ui.add_space(density.section_gap());
    ui.horizontal(|ui| {
        if ui.button("↻ Refresh Checks").clicked() {
            bridge.refresh_system_info();
        }
        if ui
            .add(primary_button(palette, "Next: Connect Box Account ->"))
            .clicked()
        {
            state.setup.step = 1;
        }
    });
}

fn render_step_auth_inner(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    let palette = state.palette();
    let density = state.density();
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
        callout_frame(palette, density, Tone::Success).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                egui::RichText::new(format!(
                    "✔ Connected as {} ({})",
                    bidi_display(user),
                    bidi_display(ent)
                ))
                .color(palette.success)
                .strong(),
            );
        });
        ui.add_space(density.row_gap());
    } else if auth_ok {
        callout_frame(palette, density, Tone::Success).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                egui::RichText::new("✔ Your Box account is connected and verified.")
                    .color(palette.success)
                    .strong(),
            );
        });
        ui.add_space(density.row_gap());
    }

    card_frame(palette, density).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        section_title(ui, density, "Sign In to Box");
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
                muted_text(
                    ui,
                    palette,
                    "GovCloud / FedRAMP endpoints: account.box-gov.com • api.box-gov.com • upload.box-gov.com",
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
            ui.colored_label(palette.danger, url_err);
        }

        ui.add_space(density.row_gap());
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(
                &mut state.setup.auth_tab,
                AuthMethodTab::NativeOAuth2,
                "Browser Sign-In (Recommended)",
            );
            ui.selectable_value(
                &mut state.setup.auth_tab,
                AuthMethodTab::BoxCliBridge,
                "Box CLI Bridge (Enterprise)",
            );
        });
        ui.separator();
        ui.add_space(4.0);

        match state.setup.auth_tab {
            AuthMethodTab::NativeOAuth2 => {
                render_native_oauth_section(ui, state, bridge, custom_url_check.is_ok())
            }
            AuthMethodTab::BoxCliBridge => {
                render_box_cli_section(ui, state, bridge, custom_url_check.is_ok())
            }
        }
    });

    if let Some(ref url) = state.setup.auth_url_preview.clone() {
        ui.add_space(density.row_gap());
        callout_frame(palette, density, Tone::Info).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label("If your browser did not open automatically, open or copy this link:");
            ui.horizontal_wrapped(|ui| {
                let mut copy_buf = url.clone();
                ui.add(egui::TextEdit::singleline(&mut copy_buf).desired_width(420.0));
                if ui.button("Copy Link").clicked() {
                    ui.ctx().copy_text(url.clone());
                }
                if ui.button("Open in Browser").clicked() {
                    if let Err(err) = open_url_on_host(url, Some(state.paths.root())) {
                        state.banner = Some((true, format!("Could not open browser: {err}")));
                    }
                }
            });
        });
    }

    if state.setup.last_auth_hint.is_some() || state.setup.last_auth_error.is_some() {
        ui.add_space(density.row_gap());
        callout_frame(palette, density, Tone::Warning).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            if let Some(ref hint) = state.setup.last_auth_hint {
                ui.label(
                    egui::RichText::new(format!("How to fix — {}", hint.title))
                        .color(palette.warning)
                        .strong(),
                );
                ui.label(&hint.guidance);
            }
            if let Some(ref raw_err) = state.setup.last_auth_error {
                muted_text(ui, palette, format!("Details: {raw_err}"));
            }
        });
    }

    ui.add_space(density.section_gap());
    ui.horizontal(|ui| {
        if ui.button("<- Back").clicked() {
            state.setup.step = 0;
        }
        if ui
            .add(primary_button(palette, "Next: Choose Sync Folder ->"))
            .clicked()
        {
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
    let palette = state.palette();

    if state.setup.using_compile_time_defaults {
        ui.colored_label(
            palette.accent_text,
            "Built-in credentials are ready — click \"Sign In with Box\" below, or paste your own app credentials.",
        );
        ui.add_space(4.0);
    }

    let default_open =
        state.setup.client_id.trim().is_empty() && state.setup.verified_user.is_none();
    let console_url = state.setup.cloud_preset.developer_console_url();
    let clean_redirect = state.setup.sanitized_redirect_uri();

    egui::CollapsingHeader::new("Quick 4-Step Setup Guide (Free, ~2 minutes)")
        .default_open(default_open)
        .show(ui, |ui| {
            muted_text(
                ui,
                palette,
                "OpenBoxSync runs 100% locally with no third-party server. Create a personal Box Custom App once:",
            );
            ui.add_space(4.0);

            ui.horizontal_wrapped(|ui| {
                ui.strong("1. Enable 2FA & open Box Developer Console:");
                ui.label("Free Box accounts require 2-Factor Authentication before opening the Developer Console.");
            });
            ui.horizontal_wrapped(|ui| {
                if ui.button("Open Box Developer Console").clicked() {
                    if let Err(err) = open_url_on_host(console_url, Some(state.paths.root())) {
                        state.banner = Some((
                            true,
                            format!("Could not open browser ({err}). Copy {console_url} manually."),
                        ));
                    }
                }
                if ui.small_button("Copy URL").clicked() {
                    ui.ctx().copy_text(console_url.to_string());
                }
            });
            ui.add_space(4.0);

            ui.horizontal_wrapped(|ui| {
                ui.strong("2. Create a Custom App:");
                ui.label("Click 'Create Platform App' -> 'Custom App', choose 'User Authentication (OAuth 2.0)', and name it OpenBoxSync.");
            });
            ui.add_space(4.0);

            ui.horizontal_wrapped(|ui| {
                ui.strong("3. Paste this Redirect URI & save:");
                ui.label("In the Configuration tab, paste this exact URI under OAuth 2.0 Redirect URIs, enable read/write files & folders, and save:");
            });
            ui.horizontal_wrapped(|ui| {
                ui.monospace(&clean_redirect);
                if ui.small_button("Copy Redirect URI").clicked() {
                    state.setup.redirect_uri = clean_redirect.clone();
                    ui.ctx().copy_text(clean_redirect.clone());
                    state.setup.redirect_copied = true;
                }
                if state.setup.redirect_copied {
                    ui.colored_label(palette.success, "✔ Copied");
                }
            });
            ui.add_space(4.0);

            ui.horizontal_wrapped(|ui| {
                ui.strong("4. Paste your Client ID & Client Secret below:");
                ui.label("Leave admin-only options unchecked so IT approval isn't needed.");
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
            ui.horizontal_wrapped(|ui| {
                let changed = ui
                    .add(
                        egui::TextEdit::singleline(&mut state.setup.redirect_uri)
                            .desired_width(280.0),
                    )
                    .changed();
                if changed {
                    state.setup.redirect_copied = false;
                    state.setup.port_check_status = None;
                }
                if ui.small_button("Copy").clicked() {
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
                            format!("Local callback port {host}:{port} is free and ready."),
                        )),
                        Err(diag) => Some((false, diag)),
                    };
                }
            });
            ui.end_row();
        });

    if let Some((ok, ref msg)) = state.setup.port_check_status {
        let color = if ok { palette.success } else { palette.warning };
        ui.colored_label(color, msg);
    }

    ui.add_space(8.0);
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
    if render_login_action_bar(
        ui,
        state,
        bridge,
        "Sign In with Box",
        can_login,
        "Waiting for browser sign-in...",
    ) {
        state.setup.port_check_status = None;
        let endpoints = state.setup.effective_endpoints();
        bridge.start_native_oauth_login(
            state.setup.client_id.clone(),
            state.setup.client_secret.clone(),
            state.setup.redirect_uri.clone(),
            state.setup.cloud_preset,
            endpoints,
        );
    }
}

fn render_login_action_bar(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    primary_label: &str,
    can_login: bool,
    busy_label: &str,
) -> bool {
    let palette = state.palette();
    let mut start_login = false;
    ui.horizontal_wrapped(|ui| {
        if ui
            .add_enabled(can_login, primary_button(palette, primary_label))
            .clicked()
        {
            state.setup.trim_inputs_in_place();
            state.setup.clear_auth_feedback();
            state.setup.auth_busy = true;
            state.setup.login_in_flight = true;
            state.setup.auth_url_preview = None;
            start_login = true;
        }

        if ui
            .add_enabled(
                !state.setup.auth_busy,
                egui::Button::new("Verify Saved Login"),
            )
            .clicked()
        {
            state.setup.clear_auth_feedback();
            state.setup.auth_busy = true;
            state.setup.login_in_flight = false;
            bridge.reload_auth();
        }

        if state.setup.auth_busy {
            throttled_activity_indicator(ui, palette);
            ui.label(busy_label);
            if state.setup.login_in_flight && ui.button("Cancel").clicked() {
                bridge.cancel_auth_login();
            }
        }
    });
    start_login
}

fn render_box_cli_section(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    custom_urls_ok: bool,
) {
    let palette = state.palette();
    muted_text(
        ui,
        palette,
        format!(
            "Uses the official Box CLI (`box login -d`, v4.6.0+ required, tested up to v{TESTED_BOX_CLI_VERSION}) with isolated {} credential storage.",
            if cfg!(windows) {
                "local"
            } else {
                "`.AppImage.home`"
            }
        ),
    );
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        ui.label("CLI command:");
        let changed = ui
            .add(egui::TextEdit::singleline(&mut state.setup.cli_bin).desired_width(240.0))
            .changed();
        if changed {
            state.setup.cli_version_probe = None;
        }
        if ui
            .add_enabled(
                !state.setup.cli_probe_busy && !state.setup.auth_busy,
                egui::Button::new("Check CLI"),
            )
            .clicked()
        {
            state.setup.trim_inputs_in_place();
            state.setup.cli_probe_busy = true;
            state.setup.cli_version_probe = None;
            bridge.probe_box_cli(state.setup.cli_bin.clone());
        }
        if state.setup.cli_probe_busy {
            throttled_activity_indicator(ui, palette);
        }
    });

    if let Some(ref probe_res) = state.setup.cli_version_probe {
        ui.add_space(4.0);
        match probe_res {
            Ok(info) => {
                let (tone, color) = match info.status {
                    BoxCliCompatibilityStatus::Supported => (Tone::Success, palette.success),
                    BoxCliCompatibilityStatus::TooOld
                    | BoxCliCompatibilityStatus::MissingRequiredFlags => {
                        (Tone::Danger, palette.danger)
                    }
                    BoxCliCompatibilityStatus::UntestedMajor
                    | BoxCliCompatibilityStatus::UnknownVersion => (Tone::Warning, palette.warning),
                };
                let _ = tone;
                ui.colored_label(color, info.summary_line());
            }
            Err(err_msg) => {
                ui.colored_label(palette.warning, format!("CLI check failed: {err_msg}"));
                muted_text(
                    ui,
                    palette,
                    "Tip: Install or upgrade with `npm install --global @box/cli@latest` (or use Browser Sign-In above, which requires no CLI).",
                );
            }
        }
    }
    ui.add_space(6.0);

    if render_login_action_bar(
        ui,
        state,
        bridge,
        "Sign In with Box CLI",
        !state.setup.auth_busy && custom_urls_ok,
        "Running Box CLI sign-in...",
    ) {
        state.setup.cli_output_lines.clear();
        let endpoints = state.setup.effective_endpoints();
        bridge.start_cli_login(
            state.setup.cli_bin.clone(),
            state.setup.cloud_preset,
            endpoints,
        );
    }

    if state.setup.auth_busy || !state.setup.cli_output_lines.is_empty() {
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.strong("CLI Output:");
            if !state.setup.cli_output_lines.is_empty() {
                if ui.small_button("Copy").clicked() {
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
                        muted_text(ui, palette, "Waiting for CLI output...");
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
    let palette = state.palette();
    let density = state.density();

    card_frame(palette, density).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        section_title(ui, density, "Default Sync Folder");
        muted_text(
            ui,
            palette,
            "Choose where your synced Box folders should live on this computer.",
        );
        ui.add_space(density.row_gap());

        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut state.setup.default_root_path).desired_width(420.0),
            );
            if ui.button("Browse...").clicked() {
                let expanded = state.expand_ui_path(&state.setup.default_root_path);
                bridge.pick_directory(DirPickTarget::SetupDefaultRoot, PathBuf::from(expanded));
            }
        });

        let expanded_default_root = state.expand_ui_path(&state.setup.default_root_path);
        let path_validation =
            state.validate_sync_path_not_in_state_root_cached(&expanded_default_root);
        if let Err(ref err) = path_validation {
            ui.colored_label(palette.danger, err);
        } else if state.is_dir_non_empty_cached(bridge, Path::new(expanded_default_root.trim())) {
            ui.add_space(6.0);
            callout_frame(palette, density, Tone::Info).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new("Existing folder detected:")
                            .color(palette.accent_text)
                            .strong(),
                    );
                    ui.label("Link matching files without re-downloading them.");
                    let auth_ok = state
                        .daemon_status
                        .as_ref()
                        .is_some_and(|s| s.auth_configured);
                    if ui
                        .add_enabled(auth_ok, egui::Button::new("Link Existing Folder..."))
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

        ui.add_space(density.row_gap());
        if ui
            .checkbox(
                &mut state.setup.enable_autostart,
                "Start OpenBoxSync automatically when I log in",
            )
            .changed()
        {
            bridge.set_autostart(state.setup.enable_autostart);
        }
        if cfg!(not(windows))
            && ui
                .checkbox(
                    &mut state.setup.enable_desktop_shortcut,
                    "Show OpenBoxSync in Application Menu",
                )
                .changed()
        {
            bridge.set_desktop_shortcut(state.setup.enable_desktop_shortcut);
        }
    });

    ui.add_space(density.section_gap());

    card_frame(palette, density).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        section_title(ui, density, "Pick Folders to Sync (Optional)");
        muted_text(
            ui,
            palette,
            "You can choose folders now or change them anytime later from My Folders.",
        );
        ui.add_space(density.row_gap());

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
                let root_key = path_action_key(&root_path);
                let root_busy = state.action_queue.active_for_target(&root_key).is_some();
                if ui
                    .add_enabled(!root_busy, egui::Button::new("Sync Everything Locally"))
                    .clicked()
                {
                    state.enqueue_status_action(
                        bridge,
                        root_key.clone(),
                        "Box".to_string(),
                        "Sync Everything Locally",
                        "Adding sync",
                        StatusActionSpec::UpsertSyncRoot {
                            box_folder_id: "0".to_string(),
                            name: "Box".to_string(),
                            sync_mode: SyncMode::ActiveTwoWay,
                            local_path: root_path.clone(),
                            local_override_path: None,
                        },
                    );
                }
                if ui
                    .add_enabled(
                        fuse_ok && !root_busy,
                        egui::Button::new("All Files Online-Only (0 B)"),
                    )
                    .clicked()
                {
                    state.enqueue_status_action(
                        bridge,
                        root_key,
                        "Box".to_string(),
                        "Add All Files Online-Only",
                        "Adding Online-Only",
                        StatusActionSpec::UpsertSyncRoot {
                            box_folder_id: "0".to_string(),
                            name: "Box".to_string(),
                            sync_mode: SyncMode::OnlineOnly,
                            local_path: root_path.clone(),
                            local_override_path: None,
                        },
                    );
                }
                if ui.button("Link Existing Folder...").clicked() {
                    state.adoption_modal = Some(AdoptionModalState::open(
                        root_path.clone(),
                        "0".to_string(),
                        "Box".to_string(),
                        SyncMode::ActiveTwoWay,
                    ));
                }
                if ui.button("↻ Load Box Folders").clicked() {
                    state.folder_cache.set_loading("0");
                    bridge.load_box_folder("0".to_string(), None, false);
                }
            });
            ui.add_space(4.0);
            crate::views::folders::render_lazy_tree_only(ui, state, bridge);
        } else {
            muted_text(
                ui,
                palette,
                "Sign in on Step 2 to see your Box folders here.",
            );
        }
    });

    ui.add_space(density.section_gap());
    crate::views::alert_email::render_setup_alert_email_optional_card(ui, state, bridge);

    let expanded_setup_root = state.expand_ui_path(&state.setup.default_root_path);
    let path_validation = state.validate_sync_path_not_in_state_root_cached(&expanded_setup_root);
    ui.add_space(density.section_gap());
    ui.horizontal(|ui| {
        if ui.button("<- Back").clicked() {
            state.setup.step = 1;
        }
        let can_finish = path_validation.is_ok() && !state.setup.finishing;
        if ui
            .add_enabled(
                can_finish,
                primary_button(palette, "Finish Setup & Start Syncing"),
            )
            .clicked()
        {
            state.setup.finishing = true;
            let expanded = state.expand_ui_path(&state.setup.default_root_path);
            state.setup.default_root_path = expanded.clone();
            bridge.complete_setup_and_sync(
                expanded,
                state.setup.enable_autostart,
                state.setup.enable_desktop_shortcut,
            );
        }
        if state.setup.finishing {
            throttled_activity_indicator(ui, palette);
            ui.label("Saving setup and starting sync...");
        }
    });
}
