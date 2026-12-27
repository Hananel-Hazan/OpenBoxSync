use crate::fonts::{bidi_cached, bidi_display};
use crate::ipc_bridge::{DirPickTarget, IpcBridge, StatusActionSpec};
use crate::state::{
    format_bytes, path_action_key, ActiveTab, IgnorePatternBuilderKind, UiAppState,
};
use crate::theme::{
    callout_frame, card_frame, format_friendly_timestamp, muted_text, primary_button,
    section_title, status_pill, Tone, UiDensity, UiTheme,
};
use openboxsync_core::db::SyncMode;
use openboxsync_core::ipc::{IgnoreRuleMutation, NotificationMode};
use openboxsync_core::paths::open_url_on_host;
use openboxsync_core::sharing::{select_effective_link_access, SharedLinkAccess};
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
                        .add_enabled(
                            !state.badges_action_in_flight,
                            egui::Checkbox::new(
                                &mut badges_on,
                                "Show sync badges & right-click menu in file manager",
                            ),
                        )
                        .on_hover_text(
                            "Adds sync status icons and 'Always Keep Offline / Make Online-Only' right-click actions to supported Linux file managers (Dolphin, Nautilus, Nemo, Caja, Thunar). Unchecking removes all installed plugin files cleanly.",
                        )
                        .changed()
                    {
                        state.badges_action_in_flight = true;
                        bridge.set_file_manager_badges(badges_on);
                    }

                    if state.badges_action_in_flight {
                        muted_text(ui, palette, "Updating...");
                    } else if let Some(ref b_dto) = state.badges_status {
                        let ready_labels: Vec<&str> = b_dto
                            .targets
                            .iter()
                            .filter(|t| t.installed && t.ready)
                            .map(|t| t.label.as_str())
                            .collect();
                        let partial_targets: Vec<&openboxsync_core::ipc::BadgeIntegrationTargetDto> =
                            b_dto
                                .targets
                                .iter()
                                .filter(|t| t.installed && !t.ready)
                                .collect();
                        if !ready_labels.is_empty() {
                            status_pill(
                                ui,
                                palette,
                                Tone::Success,
                                format!("Active: {}", ready_labels.join(" • ")),
                            );
                        }
                        if !partial_targets.is_empty() {
                            let names: Vec<&str> = partial_targets
                                .iter()
                                .map(|t| t.label.as_str())
                                .collect();
                            status_pill(
                                ui,
                                palette,
                                Tone::Warning,
                                format!("Needs setup: {}", names.join(" • ")),
                            );
                        }
                        if ready_labels.is_empty() && partial_targets.is_empty() {
                            muted_text(ui, palette, "(Off)");
                        }
                    }
                });
                if let Some(ref b_dto) = state.badges_status {
                    for t in b_dto.targets.iter().filter(|t| t.installed && !t.ready) {
                        if let Some(ref note) = t.note {
                            muted_text(ui, palette, format!("{}: {note}", t.label));
                        }
                    }
                }

                ui.add_space(4.0);
                ui.separator();
                ui.add_space(4.0);

                let current_notif_mode = state
                    .daemon_status
                    .as_ref()
                    .map(|s| s.notification_mode)
                    .unwrap_or(NotificationMode::ImportantOnly);
                let mut selected_notif_mode = current_notif_mode;
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new("Notifications:").strong());
                    ui.add_enabled_ui(state.daemon_status.is_some(), |ui| {
                        egui::ComboBox::from_id_salt("settings_notification_mode")
                            .selected_text(selected_notif_mode.label())
                            .width(340.0)
                            .show_ui(ui, |ui| {
                                for mode in NotificationMode::ALL {
                                    ui.selectable_value(
                                        &mut selected_notif_mode,
                                        mode,
                                        mode.label(),
                                    )
                                    .on_hover_text(mode.description());
                                }
                            });
                    });
                });
                if selected_notif_mode != current_notif_mode {
                    if let Some(ref mut st) = state.daemon_status {
                        st.notification_mode = selected_notif_mode;
                    }
                    bridge.set_notification_mode(selected_notif_mode);
                }
                muted_text(ui, palette, selected_notif_mode.description());

                ui.add_space(4.0);
                ui.separator();
                ui.add_space(4.0);

                let current_share_access = state
                    .daemon_status
                    .as_ref()
                    .map(|s| s.default_shared_link_access)
                    .unwrap_or_default();
                let allowed_levels = state
                    .daemon_status
                    .as_ref()
                    .map(|s| s.allowed_shared_link_access_levels.clone())
                    .unwrap_or_default();
                let mut selected_share_access = current_share_access;
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new("Default Box link privacy:").strong());
                    ui.add_enabled_ui(state.daemon_status.is_some(), |ui| {
                        egui::ComboBox::from_id_salt("settings_default_shared_link_access")
                            .selected_text(selected_share_access.label())
                            .width(340.0)
                            .show_ui(ui, |ui| {
                                for level in SharedLinkAccess::ALL {
                                    ui.selectable_value(
                                        &mut selected_share_access,
                                        level,
                                        level.label(),
                                    )
                                    .on_hover_text(level.description());
                                }
                            });
                    });
                });
                if selected_share_access != current_share_access {
                    if let Some(ref mut st) = state.daemon_status {
                        st.default_shared_link_access = selected_share_access;
                    }
                    bridge.set_default_shared_link_access(selected_share_access);
                }
                muted_text(
                    ui,
                    palette,
                    format!(
                        "{} Existing Box links are always kept as-is without weakening their privacy.",
                        selected_share_access.description()
                    ),
                );
                if !allowed_levels.is_empty() && !allowed_levels.contains(&selected_share_access) {
                    if let Some(effective) =
                        select_effective_link_access(selected_share_access, &allowed_levels)
                    {
                        muted_text(
                            ui,
                            palette,
                            format!(
                                "Note: Your Box account currently restricts '{}' links, so new links will automatically use '{}'.",
                                selected_share_access.label(),
                                effective.label()
                            ),
                        );
                    }
                }
            });

            ui.add_space(density.section_gap());

            // 3. Speed, Schedules & Power
            crate::views::settings_pacing::render_settings_pacing_card(ui, state, bridge);

            ui.add_space(density.section_gap());

            // 4. Temporary Cache (Online-Only Files)
            render_temporary_cache_card(ui, state, bridge);

            ui.add_space(density.section_gap());

            // 4. Ignored Files, Presets & Heavy/Noisy Folder Advisor
            render_ignore_rules_and_advisor_card(ui, state, bridge);

            ui.add_space(density.section_gap());

            // 5. Verified Error Email Alerts & Daily Reminders
            crate::views::alert_email::render_settings_alert_email_card(ui, state, bridge);

            ui.add_space(density.section_gap());

            // 6. Box Account & App Info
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
                        egui::RichText::new(format!(
                            "OpenBoxSync v{}",
                            openboxsync_core::APP_VERSION
                        ))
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

            // 6. Settings Profile Portability & Privacy-Safe Diagnostic Bundle
            crate::views::settings_ops::render_settings_ops_cards(ui, state, bridge);

            // 7. Optional Read-Only System Backup Service Status Card (shown only when present)
            render_system_backup_status_card_if_present(ui, state, bridge);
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
        let real_home_opt = state.real_user_home_path();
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
        let mut cache_path_check: Result<(), String> = Ok(());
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
            let expanded_cache_input = crate::state::expand_tilde_ui_path(
                state.hydration_form.cache_dir_input.trim(),
                real_home_opt.as_deref(),
            );
            if ui.button("Browse...").clicked() {
                bridge.pick_directory(
                    DirPickTarget::HydrationCacheDir,
                    PathBuf::from(&expanded_cache_input),
                );
            }
            cache_path_check = state.validate_hydration_cache_path_cached(&expanded_cache_input);
            let move_lbl = if state.move_cache_in_flight {
                "Moving..."
            } else {
                "Move Cache"
            };
            if ui
                .add_enabled(
                    cache_path_check.is_ok() && !state.move_cache_in_flight,
                    egui::Button::new(move_lbl),
                )
                .on_hover_text(
                    "Moves cached files safely to the chosen directory (must be outside synced folders).",
                )
                .clicked()
            {
                state.hydration_form.cache_dir_input = expanded_cache_input.clone();
                state.hydration_form.cache_dir_dirty = true;
                state.move_cache_in_flight = true;
                bridge.move_hydration_cache(expanded_cache_input);
            }
            if !is_default_loc
                && ui
                    .add_enabled(
                        !state.move_cache_in_flight,
                        egui::Button::new("Reset to Default").small(),
                    )
                    .clicked()
            {
                state.hydration_form.cache_dir_input = default_cache_str.clone();
                state.hydration_form.cache_dir_dirty = true;
                state.move_cache_in_flight = true;
                bridge.move_hydration_cache(default_cache_str);
            }
        });
        if let Err(cache_err) = cache_path_check {
            ui.colored_label(palette.danger, cache_err);
        }
    });
}

fn render_ignore_rules_and_advisor_card(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
) {
    let palette = state.palette();
    let density = state.density();
    let daemon_connected = state.daemon_status.is_some();

    if daemon_connected
        && state.ignore_ui.snapshot.is_none()
        && !state.ignore_ui.busy
        && state.ignore_ui.load_error.is_none()
    {
        state.ignore_ui.busy = true;
        bridge.refresh_ignore_rules();
    }

    card_frame(palette, density).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            section_title(ui, density, "Ignored Files & Noisy Folder Advisor");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(
                        daemon_connected && !state.ignore_ui.busy,
                        egui::Button::new("Refresh").small(),
                    )
                    .clicked()
                {
                    state.ignore_ui.load_error = None;
                    state.ignore_ui.busy = true;
                    bridge.refresh_ignore_rules();
                    if state.ignore_ui.advisor.is_some() {
                        state.ignore_ui.advisor_in_flight = true;
                        bridge.analyze_noisy_folders(state.ignore_ui.advisor_root_id, 20);
                    }
                }
            });
        });
        muted_text(
            ui,
            palette,
            "Skip build outputs, caches, or temporary files without touching your data. Adding an ignore rule never deletes files on this computer or on Box — it simply stops tracking and syncing matching items.",
        );
        ui.add_space(density.row_gap());

        let Some(snap) = state.ignore_ui.snapshot.clone() else {
            if !daemon_connected {
                muted_text(
                    ui,
                    palette,
                    "Start the background sync service to view and edit ignore rules.",
                );
            } else if let Some(err) = state.ignore_ui.load_error.clone() {
                callout_frame(palette, density, Tone::Danger).show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(
                            palette.danger,
                            format!("Could not load ignore rules: {err}"),
                        );
                        if ui.small_button("Retry").clicked() {
                            state.ignore_ui.load_error = None;
                            state.ignore_ui.busy = true;
                            bridge.refresh_ignore_rules();
                        }
                    });
                });
            } else {
                muted_text(ui, palette, "Loading ignore rules...");
            }
            return;
        };

        // 1. One-Click Quick Profile Bundles (Keep Config, Skip Reinstallable Bloat)
        if !snap.profile_bundles.is_empty() {
            ui.strong("Quick Profile Bundles (Keep Config, Skip Reinstallable Bloat)");
            ui.add_space(2.0);
            ui.horizontal_wrapped(|ui| {
                for bundle in &snap.profile_bundles {
                    let btn_label = if bundle.all_enabled {
                        format!("{} (Active)", bundle.label)
                    } else {
                        bundle.label.clone()
                    };
                    if ui
                        .add_enabled(
                            daemon_connected && !state.ignore_ui.busy && !bundle.all_enabled,
                            egui::Button::new(btn_label),
                        )
                        .on_hover_text(&bundle.description)
                        .clicked()
                    {
                        state.ignore_ui.busy = true;
                        bridge.update_ignore_rules(IgnoreRuleMutation::ApplyProfileBundle {
                            bundle: bundle.id,
                        });
                    }
                }
            });
            ui.add_space(density.row_gap());
        }

        // 2. Individual Ignore Preset Packs
        ui.strong("Individual Ignore Presets");
        ui.add_space(2.0);
        for preset in &snap.presets {
            let mut enabled = preset.enabled;
            let hover = format!(
                "{}\n\nPatterns: {}",
                preset.description,
                preset.patterns.join(", ")
            );
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        daemon_connected && !state.ignore_ui.busy,
                        egui::Checkbox::new(&mut enabled, &preset.label),
                    )
                    .on_hover_text(&hover)
                    .changed()
                {
                    state.ignore_ui.busy = true;
                    bridge.update_ignore_rules(IgnoreRuleMutation::SetPreset {
                        preset: preset.id,
                        enabled,
                    });
                }
                muted_text(ui, palette, &preset.description);
            });
        }

        ui.add_space(density.row_gap());
        ui.separator();
        ui.add_space(density.row_gap());

        // 2. Structured Add Rule + Live Pre-Save Match Preview
        ui.strong("Add Custom Ignore Rule");
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            let scope_label = match state.ignore_ui.scope_root_id {
                None => "All Synced Folders (Global)".to_string(),
                Some(rid) => snap
                    .per_root_rules
                    .iter()
                    .find(|r| r.root_id == rid)
                    .map(|r| format!("Folder: {}", bidi_display(&r.root_name)))
                    .unwrap_or_else(|| format!("Folder #{rid}")),
            };
            egui::ComboBox::from_id_salt("ignore_scope_combo")
                .selected_text(scope_label)
                .width(210.0)
                .show_ui(ui, |ui| {
                    if ui
                        .selectable_label(
                            state.ignore_ui.scope_root_id.is_none(),
                            "All Synced Folders (Global)",
                        )
                        .clicked()
                    {
                        state.ignore_ui.scope_root_id = None;
                    }
                    for root in &snap.per_root_rules {
                        let lbl = format!("Folder: {}", bidi_display(&root.root_name));
                        if ui
                            .selectable_label(
                                state.ignore_ui.scope_root_id == Some(root.root_id),
                                lbl,
                            )
                            .clicked()
                        {
                            state.ignore_ui.scope_root_id = Some(root.root_id);
                        }
                    }
                });

            egui::ComboBox::from_id_salt("ignore_kind_combo")
                .selected_text(state.ignore_ui.builder_kind.label())
                .width(160.0)
                .show_ui(ui, |ui| {
                    for kind in [
                        IgnorePatternBuilderKind::Extension,
                        IgnorePatternBuilderKind::FolderName,
                        IgnorePatternBuilderKind::FileName,
                        IgnorePatternBuilderKind::CustomGlob,
                        IgnorePatternBuilderKind::KeepNegation,
                    ] {
                        if ui
                            .selectable_label(state.ignore_ui.builder_kind == kind, kind.label())
                            .clicked()
                        {
                            state.ignore_ui.builder_kind = kind;
                        }
                    }
                });

            let hint = state.ignore_ui.builder_kind.hint_placeholder();
            let edit_resp = ui.add(
                egui::TextEdit::singleline(&mut state.ignore_ui.pattern_input)
                    .hint_text(hint)
                    .desired_width(210.0),
            );

            let formatted_opt = state.ignore_ui.formatted_draft_pattern();
            let local_draft_err = formatted_opt
                .as_deref()
                .and_then(|pat| openboxsync_core::ignore::validate_user_ignore_pattern(pat).err());
            let can_add = daemon_connected
                && !state.ignore_ui.busy
                && formatted_opt.is_some()
                && local_draft_err.is_none()
                && state.ignore_ui.draft_preview_error.is_none();
            let enter_pressed =
                edit_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

            if ui
                .add_enabled(can_add, primary_button(palette, "+ Add Rule"))
                .clicked()
                || (can_add && enter_pressed)
            {
                if let Some(ref pat) = formatted_opt {
                    state.ignore_ui.busy = true;
                    let mutation = match state.ignore_ui.scope_root_id {
                        None => IgnoreRuleMutation::AddGlobalRule {
                            pattern: pat.clone(),
                        },
                        Some(rid) => IgnoreRuleMutation::AddRootRule {
                            root_id: rid,
                            pattern: pat.clone(),
                        },
                    };
                    bridge.update_ignore_rules(mutation);
                }
            }
        });

        // Auto-preview how many currently tracked items match the draft pattern before saving.
        if let Some(draft_pat) = state.ignore_ui.formatted_draft_pattern() {
            let local_err = openboxsync_core::ignore::validate_user_ignore_pattern(&draft_pat)
                .map_err(|e| e.to_string())
                .err();
            let key = (state.ignore_ui.scope_root_id, draft_pat.clone());
            if local_err.is_none()
                && daemon_connected
                && !state.ignore_ui.draft_preview_in_flight
                && state.ignore_ui.last_previewed_draft.as_ref() != Some(&key)
            {
                state.ignore_ui.last_previewed_draft = Some(key);
                state.ignore_ui.draft_preview_in_flight = true;
                bridge.preview_ignore_draft(state.ignore_ui.scope_root_id, draft_pat.clone());
            }

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                muted_text(ui, palette, "Rule to save:");
                ui.monospace(&draft_pat);
                if let Some(err) = local_err
                    .as_deref()
                    .or(state.ignore_ui.draft_preview_error.as_deref())
                {
                    ui.colored_label(palette.danger, err);
                } else if let Some(ref res) = state.ignore_ui.draft_preview_result {
                    if res.draft_pattern.as_deref() == Some(draft_pat.as_str()) {
                        if let Some(ref prev) = res.draft_tracked_preview {
                            let total = prev.matched_files + prev.matched_folders;
                            if total == 0 {
                                muted_text(
                                    ui,
                                    palette,
                                    "• Matches 0 currently tracked items (will apply to future items)",
                                );
                            } else {
                                status_pill(
                                    ui,
                                    palette,
                                    Tone::Info,
                                    format!(
                                        "Preview: untracks {} file(s) & {} folder(s) ({}) — keeps all files safe",
                                        prev.matched_files,
                                        prev.matched_folders,
                                        format_bytes(prev.matched_bytes as i64)
                                    ),
                                );
                            }
                        }
                    }
                }
            });
        } else {
            state.ignore_ui.last_previewed_draft = None;
            state.ignore_ui.draft_preview_result = None;
            state.ignore_ui.draft_preview_error = None;
        }

        // 3. Active Custom Rules List (virtualized so hundreds of rules render in O(visible))
        let mut active_rules: Vec<(Option<i64>, String, String, String)> =
            Vec::with_capacity(snap.global_rules.len() + snap.per_root_rules.len() * 2);
        for gr in &snap.global_rules {
            active_rules.push((None, "Global".to_string(), gr.id.to_string(), gr.pattern.clone()));
        }
        for root_dto in &snap.per_root_rules {
            for rr in &root_dto.glob_rules {
                active_rules.push((
                    Some(root_dto.root_id),
                    bidi_cached(&root_dto.root_name).as_ref().to_string(),
                    rr.id.to_string(),
                    rr.pattern.clone(),
                ));
            }
        }
        if !active_rules.is_empty() {
            ui.add_space(density.row_gap());
            ui.strong(format!("Active Custom Rules ({})", active_rules.len()));
            ui.add_space(2.0);
            let row_h = (ui.text_style_height(&egui::TextStyle::Body) + 8.0).max(24.0);
            egui::ScrollArea::vertical()
                .id_salt("settings_active_rules_scroll")
                .max_height(220.0)
                .auto_shrink([false, true])
                .show_rows(ui, row_h, active_rules.len(), |ui, row_range| {
                    for (root_opt, scope_lbl, rule_id, pattern) in &active_rules[row_range] {
                        ui.horizontal(|ui| {
                            let tone = if root_opt.is_none() {
                                Tone::Neutral
                            } else {
                                Tone::Info
                            };
                            status_pill(ui, palette, tone, scope_lbl.as_str());
                            ui.monospace(pattern);
                            if ui
                                .add_enabled(
                                    daemon_connected && !state.ignore_ui.busy,
                                    egui::Button::new("Remove").small(),
                                )
                                .clicked()
                            {
                                state.ignore_ui.busy = true;
                                match root_opt {
                                    None => {
                                        bridge.update_ignore_rules(
                                            IgnoreRuleMutation::RemoveGlobalRule {
                                                id_or_pattern: rule_id.clone(),
                                            },
                                        );
                                    }
                                    Some(rid) => {
                                        bridge.update_ignore_rules(
                                            IgnoreRuleMutation::RemoveRootRule {
                                                root_id: *rid,
                                                id_or_pattern: rule_id.clone(),
                                            },
                                        );
                                    }
                                }
                            }
                        });
                    }
                });
        }

        ui.add_space(density.row_gap());
        ui.separator();
        ui.add_space(density.row_gap());

        // 4. Live Path & Pattern Tester
        ui.strong("Live Path Tester");
        muted_text(
            ui,
            palette,
            "Type any file or folder path to see immediately whether OpenBoxSync will sync or skip it and which rule matched.",
        );
        ui.add_space(4.0);
        let prev_test_root_id = state.ignore_ui.test_root_id;
        ui.horizontal_wrapped(|ui| {
            let test_root_label = match state.ignore_ui.test_root_id {
                None => "Global rules only".to_string(),
                Some(rid) => snap
                    .per_root_rules
                    .iter()
                    .find(|r| r.root_id == rid)
                    .map(|r| bidi_display(&r.root_name).into_owned())
                    .unwrap_or_else(|| format!("Folder #{rid}")),
            };
            egui::ComboBox::from_id_salt("ignore_tester_root_combo")
                .selected_text(test_root_label)
                .width(175.0)
                .show_ui(ui, |ui| {
                    if ui
                        .selectable_label(
                            state.ignore_ui.test_root_id.is_none(),
                            "Global rules only",
                        )
                        .clicked()
                    {
                        state.ignore_ui.test_root_id = None;
                    }
                    for root in &snap.per_root_rules {
                        if ui
                            .selectable_label(
                                state.ignore_ui.test_root_id == Some(root.root_id),
                                bidi_display(&root.root_name).as_ref(),
                            )
                            .clicked()
                        {
                            state.ignore_ui.test_root_id = Some(root.root_id);
                        }
                    }
                });

            let root_changed = state.ignore_ui.test_root_id != prev_test_root_id;
            let sample_resp = ui.add(
                egui::TextEdit::singleline(&mut state.ignore_ui.test_sample_path)
                    .hint_text("e.g. Project/__pycache__/model.pyc or Docs/notes.txt")
                    .desired_width(280.0),
            );
            let dir_changed = ui
                .checkbox(&mut state.ignore_ui.test_is_dir, "Folder")
                .changed();
            let run_clicked = ui
                .add_enabled(
                    daemon_connected
                        && !state.ignore_ui.test_sample_path.trim().is_empty()
                        && !state.ignore_ui.test_in_flight,
                    egui::Button::new("Check Path"),
                )
                .clicked();
            let current_valid_draft = state
                .ignore_ui
                .formatted_draft_pattern()
                .filter(|pat| openboxsync_core::ignore::validate_user_ignore_pattern(pat).is_ok());
            let draft_key = (state.ignore_ui.scope_root_id, current_valid_draft.clone());
            let draft_changed_for_tester =
                state.ignore_ui.last_tested_draft.as_ref() != Some(&draft_key);

            let auto_trigger =
                (sample_resp.changed() || dir_changed || root_changed || draft_changed_for_tester)
                    && !state.ignore_ui.test_sample_path.trim().is_empty();

            if daemon_connected && (run_clicked || auto_trigger) {
                state.ignore_ui.last_tested_draft = Some(draft_key);
                state.ignore_ui.test_in_flight = true;
                bridge.test_ignore_path(
                    state.ignore_ui.test_root_id,
                    state.ignore_ui.test_sample_path.clone(),
                    state.ignore_ui.test_is_dir,
                    current_valid_draft,
                    state.ignore_ui.scope_root_id,
                );
            }
        });

        if !state.ignore_ui.test_sample_path.trim().is_empty() {
            if let Some(ref err) = state.ignore_ui.test_error {
                ui.add_space(4.0);
                ui.colored_label(palette.danger, err);
            } else if let Some(ref res) = state.ignore_ui.last_test_result {
                if !res.sample_path.is_empty() {
                    ui.add_space(4.0);
                    let eval = res.draft_evaluation.as_ref().unwrap_or(&res.current);
                    let using_draft = res.draft_evaluation.is_some();
                    let tone = if eval.ignored {
                        Tone::Warning
                    } else {
                        Tone::Success
                    };
                    callout_frame(palette, density, tone).show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            if eval.ignored {
                                status_pill(ui, palette, Tone::Warning, "Skipped (Ignored)");
                            } else if eval.kept_by_negation {
                                status_pill(ui, palette, Tone::Success, "✔ Synced (! Override)");
                            } else {
                                status_pill(ui, palette, Tone::Success, "✔ Synced");
                            }
                            if using_draft {
                                status_pill(ui, palette, Tone::Info, "With Draft Rule");
                            }
                            ui.monospace(bidi_display(&res.sample_path).as_ref());
                            if let Some(ref layer) = eval.matched_layer {
                                let pat_txt = eval
                                    .matched_pattern
                                    .as_deref()
                                    .map(|p| format!(" (`{p}`)"))
                                    .unwrap_or_default();
                                let anc_txt = eval
                                    .matched_ancestor_dir
                                    .as_deref()
                                    .map(|a| format!(" via folder `{a}`"))
                                    .unwrap_or_default();
                                muted_text(
                                    ui,
                                    palette,
                                    format!("— {}{pat_txt}{anc_txt}", layer.friendly_label()),
                                );
                            } else {
                                muted_text(ui, palette, "— no ignore rule matched");
                            }
                        });
                    });
                }
            }
        }

        ui.add_space(density.row_gap());
        ui.separator();
        ui.add_space(density.row_gap());

        // 5. Heavy & Noisy Folder Advisor
        ui.horizontal_wrapped(|ui| {
            let hdr_resp = ui.strong("Heavy & Noisy Folder Advisor");
            if state.ignore_ui.scroll_to_advisor {
                hdr_resp.scroll_to_me(Some(egui::Align::TOP));
                state.ignore_ui.scroll_to_advisor = false;
            }
            let btn_lbl = if state.ignore_ui.advisor_in_flight {
                "Scanning..."
            } else if state.ignore_ui.advisor.is_some() {
                "Re-Scan Tracked Folders"
            } else {
                "Scan Tracked Folders"
            };
            if ui
                .add_enabled(
                    daemon_connected && !state.ignore_ui.advisor_in_flight,
                    egui::Button::new(btn_lbl),
                )
                .on_hover_text(
                    "Instantly checks your local database (without Box cloud calls) for build/cache clutter, folders with thousands of small files, or large folders you can make Online-Only (0 B).",
                )
                .clicked()
            {
                state.ignore_ui.advisor_expanded = true;
                state.ignore_ui.advisor_in_flight = true;
                bridge.analyze_noisy_folders(state.ignore_ui.advisor_root_id, 20);
            }
        });
        muted_text(
            ui,
            palette,
            "Spot build caches, virtual environments, or multi-gigabyte folders slowing down scans or taking local disk space.",
        );

        if let Some(ref adv) = state.ignore_ui.advisor.clone() {
            ui.add_space(4.0);
            if adv.candidates.is_empty() {
                callout_frame(palette, density, Tone::Success).show(ui, |ui| {
                    status_pill(
                        ui,
                        palette,
                        Tone::Success,
                        "✔ Clean — no heavy or noisy build/cache folders found",
                    );
                });
            } else {
                let card_row_h = (ui.text_style_height(&egui::TextStyle::Body) * 2.0 + 28.0).max(58.0);
                egui::ScrollArea::vertical()
                    .id_salt("settings_advisor_candidates_scroll")
                    .max_height(320.0)
                    .auto_shrink([false, true])
                    .show_rows(ui, card_row_h, adv.candidates.len(), |ui, row_range| {
                        for cand in &adv.candidates[row_range] {
                            callout_frame(palette, density, Tone::Neutral).show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.strong(bidi_cached(&cand.rel_path).as_ref());
                                    let avg_suffix = if cand.file_count >= 100 {
                                        let avg_b = cand.total_bytes / (cand.file_count as u64);
                                        format!(" • avg {}/file", format_bytes(avg_b as i64))
                                    } else {
                                        String::new()
                                    };
                                    muted_text(
                                        ui,
                                        palette,
                                        format!(
                                            "in {} • {} files • {}{avg_suffix}",
                                            bidi_cached(&cand.root_name),
                                            cand.file_count,
                                            format_bytes(cand.total_bytes as i64)
                                        ),
                                    );
                                });
                                ui.horizontal(|ui| {
                                    muted_text(ui, palette, &cand.reason);
                                    if let Some(ref gpat) = cand.suggested_global_pattern {
                                        if ui
                                            .add_enabled(
                                                daemon_connected && !state.ignore_ui.busy,
                                                egui::Button::new(format!(
                                                    "Ignore `{gpat}` Everywhere"
                                                ))
                                                .small(),
                                            )
                                            .on_hover_text(
                                                "Stops tracking folders with this name across all synced folders (keeps existing files intact).",
                                            )
                                            .clicked()
                                        {
                                            state.ignore_ui.busy = true;
                                            bridge.update_ignore_rules(
                                                IgnoreRuleMutation::AddGlobalRule {
                                                    pattern: gpat.clone(),
                                                },
                                            );
                                        }
                                    }
                                    if ui
                                        .add_enabled(
                                            daemon_connected && !state.ignore_ui.busy,
                                            egui::Button::new("Ignore This Folder").small(),
                                        )
                                        .on_hover_text(
                                            "Stops tracking only this specific subfolder path without deleting local or cloud files.",
                                        )
                                        .clicked()
                                    {
                                        state.ignore_ui.busy = true;
                                        bridge.update_ignore_rules(
                                            IgnoreRuleMutation::AddRootRule {
                                                root_id: cand.sync_root_id,
                                                pattern: cand.suggested_root_pattern.clone(),
                                            },
                                        );
                                    }
                                    if cand.can_make_online_only {
                                        let act_key = path_action_key(&cand.full_local_path);
                                        let already_queued =
                                            state.action_queue.active_for_target(&act_key).is_some();
                                        let lbl = if already_queued {
                                            "Switching..."
                                        } else {
                                            "☁ Make Online-Only (0 B)"
                                        };
                                        if ui
                                            .add_enabled(
                                                daemon_connected && !already_queued,
                                                egui::Button::new(lbl).small(),
                                            )
                                            .on_hover_text(
                                                "Frees local disk space to 0 B while keeping files accessible on demand from Box.",
                                            )
                                            .clicked()
                                        {
                                            state.enqueue_status_action(
                                                bridge,
                                                act_key,
                                                cand.rel_path.clone(),
                                                "Make Online-Only",
                                                "Online-Only",
                                                StatusActionSpec::MakeSubtreeOnlineOnly {
                                                    path: cand.full_local_path.clone(),
                                                },
                                            );
                                        }
                                    }
                                });
                            });
                        }
                    });
            }
        }

        // 6. Optional Collapsible `.boxignore` File Editor & Protected Built-In Rules Viewer
        let local_roots: Vec<_> = snap
            .per_root_rules
            .iter()
            .filter(|r| {
                !matches!(
                    r.sync_mode,
                    SyncMode::OnlineOnly | SyncMode::BackupUploadOnly
                )
            })
            .collect();
        if !local_roots.is_empty() {
            ui.add_space(density.row_gap());
            egui::CollapsingHeader::new("Advanced: View or Edit Folder .boxignore File")
                .id_salt("settings_boxignore_editor_collapse")
                .show(ui, |ui| {
                    let selected_rid = state
                        .ignore_ui
                        .boxignore_editor_root_id
                        .filter(|id| local_roots.iter().any(|r| r.root_id == *id))
                        .unwrap_or(local_roots[0].root_id);
                    if state.ignore_ui.boxignore_editor_root_id != Some(selected_rid) {
                        state.ignore_ui.boxignore_editor_root_id = Some(selected_rid);
                        state.ignore_ui.boxignore_editor_text = local_roots
                            .iter()
                            .find(|r| r.root_id == selected_rid)
                            .and_then(|r| r.root_boxignore_content.clone())
                            .unwrap_or_default();
                        state.ignore_ui.boxignore_editor_dirty = false;
                    }

                    ui.horizontal_wrapped(|ui| {
                        muted_text(ui, palette, "Sync folder:");
                        for r in &local_roots {
                            if ui
                                .selectable_label(
                                    selected_rid == r.root_id,
                                    bidi_display(&r.root_name).as_ref(),
                                )
                                .clicked()
                                && selected_rid != r.root_id
                            {
                                state.ignore_ui.boxignore_editor_root_id = Some(r.root_id);
                                state.ignore_ui.boxignore_editor_text =
                                    r.root_boxignore_content.clone().unwrap_or_default();
                                state.ignore_ui.boxignore_editor_dirty = false;
                            }
                        }
                    });
                    ui.add_space(4.0);
                    if ui
                        .add(
                            egui::TextEdit::multiline(&mut state.ignore_ui.boxignore_editor_text)
                                .font(egui::TextStyle::Monospace)
                                .desired_rows(5)
                                .desired_width(f32::INFINITY)
                                .hint_text("# One pattern per line, e.g.\n*.pyc\nbuild/\n!keep.pyc"),
                        )
                        .changed()
                    {
                        state.ignore_ui.boxignore_editor_dirty = true;
                    }
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(
                                daemon_connected
                                    && !state.ignore_ui.busy
                                    && state.ignore_ui.boxignore_editor_dirty,
                                primary_button(palette, "Save .boxignore"),
                            )
                            .clicked()
                        {
                            state.ignore_ui.busy = true;
                            bridge.update_ignore_rules(IgnoreRuleMutation::SaveRootBoxignore {
                                root_id: selected_rid,
                                content: state.ignore_ui.boxignore_editor_text.clone(),
                            });
                        }
                    });
                });
        }

        ui.add_space(4.0);
        egui::CollapsingHeader::new("Protected Built-In Safety & OS Temp Filters (Always Active)")
            .id_salt("settings_protected_builtins_collapse")
            .show(ui, |ui| {
                muted_text(
                    ui,
                    palette,
                    "These internal sync markers, partial-download files, and editor/OS lock files are permanently skipped to protect your data:",
                );
                ui.add_space(2.0);
                ui.horizontal_wrapped(|ui| {
                    for pat in &snap.protected_builtin_patterns {
                        ui.monospace(pat);
                        muted_text(ui, palette, "•");
                    }
                });
            });
    });
}

fn render_system_backup_status_card_if_present(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
) {
    let Some(sys_status) = state.system_backup_status(bridge, false) else {
        return;
    };
    let palette = state.palette();
    let density = state.density();
    let total_tracked: i64 = sys_status.roots.iter().map(|r| r.tracked_items).sum();
    let needs_attention = matches!(
        sys_status.phase,
        openboxsync_core::ipc::DaemonPhase::Error
            | openboxsync_core::ipc::DaemonPhase::PausedNeedsRecovery
            | openboxsync_core::ipc::DaemonPhase::AuthRequired
    ) || sys_status.warnings_count > 0;

    ui.add_space(density.section_gap());
    card_frame(palette, density).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            section_title(ui, density, "System Backup Service (Read-Only Monitor)");
            let (pill_lbl, tone) = if sys_status.paused {
                ("⏸ Paused", Tone::Warning)
            } else if needs_attention {
                ("⚠ Needs Attention", Tone::Danger)
            } else {
                ("✔ Running", Tone::Success)
            };
            status_pill(ui, palette, tone, pill_lbl);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("Refresh").clicked() {
                    let _ = state.system_backup_status(bridge, true);
                }
            });
        });
        muted_text(
            ui,
            palette,
            "Read-only status published by the isolated system backup daemon (/var/lib/openboxsync).",
        );
        ui.add_space(density.row_gap());
        ui.horizontal_wrapped(|ui| {
            let ver = sys_status.version.as_deref().unwrap_or("unknown");
            ui.label(format!(
                "Version: v{ver} • Phase: {} • Backed-up folders: {} ({} tracked items)",
                sys_status.phase.label(),
                sys_status.roots.len(),
                total_tracked
            ));
            if let Some(ref ts) = sys_status.last_sync_at {
                muted_text(
                    ui,
                    palette,
                    format!("• Last backup: {}", format_friendly_timestamp(ts)),
                );
            }
        });
        if let Some(ref stage) = sys_status.active_stage {
            let stage_label = match stage.as_str() {
                "scanning_local" => "Scanning local files",
                "checking_remote_folders" => "Checking Box folders",
                "creating_remote_folders" => "Creating Box folders",
                "uploading_files" => "Uploading files",
                "downloading_files" => "Downloading files",
                "moving_items" => "Moving items",
                "removing_items" => "Removing items",
                "resolving_conflicts" => "Resolving conflicts",
                _ => "Syncing",
            };
            let root_prefix = sys_status
                .active_root
                .as_deref()
                .map(|r| format!("'{r}': "))
                .unwrap_or_default();
            let count_suffix = match (sys_status.progress_done, sys_status.progress_total) {
                (Some(done), Some(total)) if total > 0 => format!(" ({done}/{total})"),
                (Some(done), _) if done > 0 => format!(" ({done})"),
                _ => String::new(),
            };
            let active_folder_detail = match (
                sys_status.active_unit_name.as_deref(),
                sys_status.active_unit_uploads.filter(|&u| u > 0),
            ) {
                (Some(unit), Some(uploads)) => Some(format!(
                    "{} in {unit}",
                    openboxsync_core::alerts::format_compact_count(uploads as u64)
                )),
                (Some(unit), None) => Some(unit.to_string()),
                (None, Some(uploads)) => Some(format!(
                    "{} uploaded",
                    openboxsync_core::alerts::format_compact_count(uploads as u64)
                )),
                (None, None) => None,
            };
            let unit_suffix = match (
                sys_status.active_unit_completed,
                sys_status.active_unit_total,
                active_folder_detail,
            ) {
                (Some(done), Some(total), Some(detail)) if total > 0 => {
                    format!(" • {done}/{total} folders ({detail})")
                }
                (Some(done), Some(total), None) if total > 0 => {
                    format!(" • {done}/{total} folders")
                }
                (Some(done), _, Some(detail)) if done > 0 => format!(" • {done} folders ({detail})"),
                (Some(done), _, None) if done > 0 => format!(" • Unit: {done}"),
                (_, _, Some(detail)) => format!(" • {detail}"),
                _ => String::new(),
            };
            muted_text(
                ui,
                palette,
                format!("Active: {root_prefix}{stage_label}{count_suffix}{unit_suffix}"),
            );
        }
        if let Some(pacing) = sys_status.upload_pacing_interval_ms.and_then(|ms| {
            openboxsync_core::box_api::format_box_upload_pacing_summary(
                ms,
                sys_status.upload_pacing_multi_host.unwrap_or(false),
            )
        }) {
            muted_text(ui, palette, format!("Upload pacing: {pacing}"));
        }
        if let Some(ref reasons) = sys_status.rejected_uploads_by_reason {
            let mut parts: Vec<String> = reasons
                .iter()
                .filter(|(_, count)| **count > 0)
                .map(|(reason, count)| format!("{reason}: {count}"))
                .collect();
            parts.sort();
            if !parts.is_empty() {
                ui.colored_label(
                    palette.warning,
                    format!("Rejected backup items: {}", parts.join(" • ")),
                );
            }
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
