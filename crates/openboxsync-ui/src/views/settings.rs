use crate::fonts::bidi_display;
use crate::ipc_bridge::{DirPickTarget, IpcBridge};
use crate::state::{format_bytes, validate_hydration_cache_ui_path, ActiveTab, UiAppState};
use crate::theme::{
    callout_frame, card_frame, format_friendly_timestamp, muted_text, primary_button,
    section_title, status_pill, Tone, UiDensity, UiTheme,
};
use openboxsync_core::paths::open_url_on_host;
use openboxsync_core::startup::AuthHealth;
use std::path::PathBuf;

pub fn render(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    let palette = state.palette();
    let density = state.density();

    egui::ScrollArea::vertical()
        .id_salt("settings_tab_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            // 1. Appearance & Comfort
            card_frame(palette, density).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                section_title(ui, density, "Appearance & Comfort");
                muted_text(
                    ui,
                    palette,
                    "Choose the colors, text size, and level of detail that feel best for you.",
                );
                ui.add_space(density.row_gap());

                egui::Grid::new("settings_appearance_grid")
                    .num_columns(2)
                    .spacing([18.0, density.row_gap() + 2.0])
                    .show(ui, |ui| {
                        ui.strong("Theme");
                        ui.horizontal(|ui| {
                            for (theme, icon_label) in [
                                (UiTheme::Dark, "🌙 Dark"),
                                (UiTheme::Light, "☀ Light"),
                            ] {
                                let selected = state.prefs.theme == theme;
                                if ui.selectable_label(selected, icon_label).clicked() {
                                    state.set_theme(theme);
                                }
                            }
                        });
                        ui.end_row();

                        ui.strong("Text & Spacing");
                        ui.horizontal_wrapped(|ui| {
                            for d in [
                                UiDensity::Compact,
                                UiDensity::Normal,
                                UiDensity::Comfortable,
                            ] {
                                let selected = state.prefs.density == d;
                                if ui.selectable_label(selected, d.label()).clicked() {
                                    state.set_density(d);
                                }
                            }
                        });
                        ui.end_row();
                    });

                ui.add_space(density.row_gap());
                let mut show_tech = state.prefs.show_technical_details;
                if ui
                    .checkbox(
                        &mut show_tech,
                        "Show technical details (Box IDs, file-watcher status, system paths)",
                    )
                    .on_hover_text(
                        "Off by default to keep screens simple. Turn on if you want to inspect Box folder IDs, inotify status, FUSE mount details, and internal paths.",
                    )
                    .changed()
                {
                    state.set_show_technical_details(show_tech);
                }
            });

            ui.add_space(density.section_gap());

            // 2. Desktop & Startup
            card_frame(palette, density).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                section_title(ui, density, "Desktop & Startup");
                muted_text(
                    ui,
                    palette,
                    "Optional shortcuts and file-manager integration on your Linux desktop.",
                );
                ui.add_space(density.row_gap());

                let mut autostart = state
                    .daemon_status
                    .as_ref()
                    .map(|s| s.autostart_enabled)
                    .unwrap_or(state.setup.enable_autostart);
                if ui
                    .checkbox(&mut autostart, "Start OpenBoxSync automatically when I log in")
                    .on_hover_text(
                        "Runs lightweight background syncing (~13 MB RAM, no open window) when you sign into your computer.",
                    )
                    .changed()
                {
                    state.setup.enable_autostart = autostart;
                    bridge.set_autostart(autostart);
                }

                let mut shortcut = state
                    .daemon_status
                    .as_ref()
                    .map(|s| s.desktop_shortcut_enabled)
                    .unwrap_or(state.setup.enable_desktop_shortcut);
                if ui
                    .checkbox(&mut shortcut, "Show OpenBoxSync in Application Menu")
                    .on_hover_text(
                        "Adds an OpenBoxSync launcher icon to your desktop Start / Application Menu. Unchecking removes it cleanly.",
                    )
                    .changed()
                {
                    state.setup.enable_desktop_shortcut = shortcut;
                    bridge.set_desktop_shortcut(shortcut);
                }

                ui.add_space(4.0);
                ui.separator();
                ui.add_space(4.0);

                let mut badges_on = state
                    .badges_status
                    .as_ref()
                    .map(|b| b.enabled)
                    .or_else(|| state.daemon_status.as_ref().map(|s| s.badges_enabled))
                    .unwrap_or(false);

                ui.horizontal_wrapped(|ui| {
                    if ui
                        .checkbox(
                            &mut badges_on,
                            "Show sync badges & right-click menu in file manager",
                        )
                        .on_hover_text(
                            "Adds sync status icons and 'Always Keep Offline / Make Online-Only' right-click actions to supported Linux file managers (Dolphin, Nautilus, Nemo, Caja, Thunar). Unchecking removes all installed plugin files cleanly.",
                        )
                        .changed()
                    {
                        bridge.set_file_manager_badges(badges_on);
                    }

                    if let Some(ref b_dto) = state.badges_status {
                        let active_labels: Vec<&str> = b_dto
                            .targets
                            .iter()
                            .filter(|t| t.installed)
                            .map(|t| t.label.as_str())
                            .collect();
                        if active_labels.is_empty() {
                            muted_text(ui, palette, "(Off)");
                        } else {
                            status_pill(
                                ui,
                                palette,
                                Tone::Success,
                                format!("Active: {}", active_labels.join(" • ")),
                            );
                        }
                    }
                });
            });

            ui.add_space(density.section_gap());

            // 3. Temporary Cache (Online-Only Files)
            render_temporary_cache_card(ui, state, bridge);

            ui.add_space(density.section_gap());

            // 4. Box Account & App Info
            card_frame(palette, density).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.vertical(|ui| {
                        section_title(ui, density, "Box Account & Setup");
                        let auth_ok = state
                            .daemon_status
                            .as_ref()
                            .is_some_and(|s| s.auth_configured && s.auth_health == AuthHealth::Healthy);
                        ui.add_space(2.0);
                        ui.horizontal(|ui| {
                            if auth_ok {
                                status_pill(ui, palette, Tone::Success, "✔ Connected to Box");
                            } else {
                                status_pill(ui, palette, Tone::Warning, "⚠ Not signed in");
                            }
                            if let Some(ref user) = state.setup.verified_user {
                                ui.label(egui::RichText::new(bidi_display(user).as_ref()).strong());
                            }
                        });
                    });

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Open Setup Wizard").clicked() {
                            state.setup.step = 1;
                            state.active_tab = ActiveTab::Setup;
                        }
                    });
                });

                ui.add_space(density.row_gap());
                ui.separator();
                ui.add_space(4.0);

                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new(format!("OpenBoxSync v{}", env!("CARGO_PKG_VERSION")))
                            .strong(),
                    );
                    if let Some(ref sys) = state.system_info {
                        muted_text(
                            ui,
                            palette,
                            if sys.is_portable_appimage {
                                "• Portable mode (settings stored beside AppImage)"
                            } else {
                                "• Standard installation"
                            },
                        );
                    }
                });

                if state.show_technical() {
                    ui.add_space(4.0);
                    let state_dir = state.paths.root().display().to_string();
                    ui.horizontal_wrapped(|ui| {
                        muted_text(ui, palette, "App data folder:");
                        ui.monospace(&state_dir);
                        if ui.small_button("Open").clicked() {
                            let _ = open_url_on_host(&state_dir, Some(state.paths.root()));
                        }
                    });
                }
            });

            ui.add_space(density.section_gap());

            // 5. Software Updates
            render_updates_card(ui, state, bridge);
        });
}

fn render_updates_card(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    let palette = state.palette();
    let density = state.density();
    let upd_opt = state
        .daemon_status
        .as_ref()
        .and_then(|s| s.update_status.clone());

    card_frame(palette, density).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            section_title(ui, density, "Software Updates");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let check_lbl = if state.update_check_in_flight {
                    "Checking..."
                } else {
                    "Check for Updates Now"
                };
                if ui
                    .add_enabled(
                        state.daemon_status.is_some() && !state.update_check_in_flight,
                        egui::Button::new(check_lbl),
                    )
                    .on_hover_text("Check GitHub Releases now for a newer OpenBoxSync AppImage.")
                    .clicked()
                {
                    state.update_check_in_flight = true;
                    bridge.check_for_updates(true);
                }
            });
        });
        muted_text(
            ui,
            palette,
            "OpenBoxSync never downloads or installs updates without your confirmation. Upgrades verify SHA-256 checksums and AppImage headers before replacing the binary.",
        );
        ui.add_space(density.row_gap());

        let mut auto_check = upd_opt
            .as_ref()
            .map(|u| u.auto_check_enabled)
            .unwrap_or(true);
        if ui
            .add_enabled(
                state.daemon_status.is_some(),
                egui::Checkbox::new(
                    &mut auto_check,
                    "Automatically check GitHub Releases for updates (every 48 hours)",
                ),
            )
            .changed()
        {
            bridge.set_update_preferences(Some(auto_check), None);
        }

        if let Some(ref upd) = upd_opt {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if let Some(ref last) = upd.last_checked_at {
                    muted_text(
                        ui,
                        palette,
                        format!("Last checked: {}", format_friendly_timestamp(last)),
                    );
                } else {
                    muted_text(ui, palette, "Last checked: Not checked yet");
                }

                if let Some(ref skipped) = upd.skipped_version {
                    status_pill(ui, palette, Tone::Neutral, format!("Skipped v{skipped}"));
                    if ui.small_button("Clear Skip").clicked() {
                        bridge.set_update_preferences(None, Some(None));
                    }
                }
            });

            if state.show_technical() {
                if let Some(ref appimage) = upd.appimage_path {
                    ui.add_space(2.0);
                    ui.horizontal_wrapped(|ui| {
                        muted_text(ui, palette, "AppImage target:");
                        ui.monospace(appimage);
                    });
                }
            }

            if upd.update_available {
                ui.add_space(density.row_gap());
                crate::views::overview::render_update_available_callout(ui, state, bridge, upd);
            } else if let Some(ref rel) = upd.available_release {
                if upd.skipped_version.as_deref() != Some(rel.version.as_str()) {
                    ui.add_space(4.0);
                    callout_frame(palette, density, Tone::Success).show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            status_pill(ui, palette, Tone::Success, "✔ Up to date");
                            ui.label(format!(
                                "Running OpenBoxSync v{} (latest GitHub release: v{}).",
                                upd.current_version, rel.version
                            ));
                        });
                    });
                }
            }
        }
    });
}

fn render_temporary_cache_card(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    let palette = state.palette();
    let density = state.density();

    card_frame(palette, density).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal(|ui| {
            section_title(ui, density, "Temporary Cache (Online-Only Files)");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("Refresh").clicked() {
                    bridge.refresh_hydration_status();
                    bridge.refresh_badges_status();
                }
            });
        });
        muted_text(
            ui,
            palette,
            "When you open an Online-Only file, OpenBoxSync temporarily stores the parts you read and clears them automatically after you close the file.",
        );
        ui.add_space(density.row_gap());

        if let Some(hyd) = state.hydration_status.clone() {
            let max_b = hyd.max_cache_bytes.max(1);
            let ratio = (hyd.clean_cache_bytes as f32 / max_b as f32).clamp(0.0, 1.0);
            let usage_text = format!(
                "{} used of {} limit  (clears after {} idle)",
                format_bytes(hyd.clean_cache_bytes as i64),
                format_bytes(hyd.max_cache_bytes as i64),
                format_idle_label(hyd.idle_evict_secs)
            );

            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::ProgressBar::new(ratio)
                        .desired_width((ui.available_width() - 180.0).clamp(220.0, 460.0))
                        .text(usage_text),
                );
                let can_empty = hyd.clean_cache_bytes > 0 || hyd.clean_block_count > 0;
                if ui
                    .add_enabled(can_empty, egui::Button::new("Empty Cache Now"))
                    .on_hover_text(
                        "Clears all temporary cached data from closed Online-Only files. Pinned offline files and unsynced edits are never removed.",
                    )
                    .clicked()
                {
                    bridge.empty_hydration_cache();
                }
            });

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if hyd.clean_cache_bytes == 0 {
                    status_pill(ui, palette, Tone::Success, "✔ 0 B temporary cache on disk");
                }
                muted_text(
                    ui,
                    palette,
                    format!(
                        "Pinned offline: {} ({} file{}) • Waiting to upload: {} ({} file{}) • Online-Only folders: {}",
                        format_bytes(hyd.pinned_bytes as i64),
                        hyd.pinned_file_count,
                        if hyd.pinned_file_count == 1 { "" } else { "s" },
                        format_bytes(hyd.dirty_locked_bytes as i64),
                        hyd.dirty_file_count,
                        if hyd.dirty_file_count == 1 { "" } else { "s" },
                        hyd.mounted_online_only_roots
                    ),
                );
            });
            ui.add_space(density.row_gap());
        }

        // Max Cache Size & Auto-Clear Delay
        egui::Grid::new("settings_cache_limits_grid")
            .num_columns(2)
            .spacing([14.0, density.row_gap()])
            .show(ui, |ui| {
                ui.strong("Maximum cache size (MB)");
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add(
                            egui::TextEdit::singleline(&mut state.hydration_form.max_cache_mb_input)
                                .desired_width(84.0),
                        )
                        .changed()
                    {
                        state.hydration_form.limits_dirty = true;
                    }
                    for (lbl, mb) in [
                        ("512 MB", 512u64),
                        ("2 GB", 2048),
                        ("5 GB", 5120),
                        ("10 GB", 10240),
                    ] {
                        if ui.small_button(lbl).clicked() {
                            state.hydration_form.set_preset_max_mb(mb);
                        }
                    }
                });
                ui.end_row();

                ui.strong("Auto-clear after closing (sec)");
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add(
                            egui::TextEdit::singleline(
                                &mut state.hydration_form.idle_evict_secs_input,
                            )
                            .desired_width(84.0),
                        )
                        .changed()
                    {
                        state.hydration_form.limits_dirty = true;
                    }
                    for (lbl, secs) in [("1 min", 60u64), ("5 min", 300), ("15 min", 900), ("1 hour", 3600)]
                    {
                        if ui.small_button(lbl).clicked() {
                            state.hydration_form.set_preset_idle_secs(secs);
                        }
                    }
                });
                ui.end_row();
            });

        let parsed_limits = state.hydration_form.parse_limits();
        if let Err(ref limit_err) = parsed_limits {
            ui.colored_label(palette.danger, limit_err);
        }
        ui.add_space(4.0);
        if ui
            .add_enabled(
                parsed_limits.is_ok(),
                primary_button(palette, "Save Cache Settings"),
            )
            .clicked()
        {
            if let Ok((max_bytes, idle_secs)) = parsed_limits {
                state.hydration_form.limits_dirty = false;
                bridge.update_hydration_settings(max_bytes, idle_secs, None);
            }
        }

        ui.add_space(density.row_gap());
        ui.separator();
        ui.add_space(4.0);

        // Cache Folder Location
        let roots_slice = state
            .daemon_status
            .as_ref()
            .map(|s| s.roots.as_slice())
            .unwrap_or(&[]);
        let default_cache_str = state
            .paths
            .default_hydration_cache_dir()
            .display()
            .to_string();
        let is_default_loc = state.hydration_form.cache_dir_input.trim() == default_cache_str;

        ui.horizontal_wrapped(|ui| {
            ui.strong("Cache folder:");
            if is_default_loc {
                status_pill(ui, palette, Tone::Info, "Default Location");
            }
        });
        ui.add_space(2.0);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add(
                    egui::TextEdit::singleline(&mut state.hydration_form.cache_dir_input)
                        .desired_width((ui.available_width() - 260.0).clamp(220.0, 440.0)),
                )
                .changed()
            {
                state.hydration_form.cache_dir_dirty = true;
            }
            if ui.button("Browse...").clicked() {
                bridge.pick_directory(
                    DirPickTarget::HydrationCacheDir,
                    PathBuf::from(state.hydration_form.cache_dir_input.trim()),
                );
            }
            let path_check = validate_hydration_cache_ui_path(
                &state.hydration_form.cache_dir_input,
                &state.paths,
                roots_slice,
            );
            if ui
                .add_enabled(path_check.is_ok(), egui::Button::new("Move Cache"))
                .on_hover_text(
                    "Moves cached files safely to the chosen directory (must be outside synced folders).",
                )
                .clicked()
            {
                let target = state.hydration_form.cache_dir_input.trim().to_string();
                state.hydration_form.cache_dir_dirty = false;
                bridge.move_hydration_cache(target);
            }
            if !is_default_loc && ui.small_button("Reset to Default").clicked() {
                state.hydration_form.cache_dir_input = default_cache_str.clone();
                state.hydration_form.cache_dir_dirty = false;
                bridge.move_hydration_cache(default_cache_str);
            }
        });
        if let Err(cache_err) = validate_hydration_cache_ui_path(
            &state.hydration_form.cache_dir_input,
            &state.paths,
            roots_slice,
        ) {
            ui.colored_label(palette.danger, cache_err);
        }
    });
}

fn format_idle_label(secs: u64) -> String {
    if secs == 0 {
        "immediately".to_string()
    } else if secs < 60 {
        format!("{secs}s")
    } else if secs.is_multiple_of(3600) {
        let h = secs / 3600;
        format!("{h} hr{}", if h == 1 { "" } else { "s" })
    } else if secs.is_multiple_of(60) {
        let m = secs / 60;
        format!("{m} min")
    } else {
        format!("{}m {}s", secs / 60, secs % 60)
    }
}
