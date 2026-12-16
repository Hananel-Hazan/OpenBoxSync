//! Settings card for **Speed, Schedules & Power**:
//! - Base upload/download speed limits (KiB/s, `0` = unlimited),
//! - Time-of-day bandwidth schedules (with 1-click Work Hours & Overnight Full Speed presets),
//! - Metered-network (hotspot/mobile data) & laptop battery pacing rules,
//! - Live active pacing reason & OS power/network telemetry display.

use crate::ipc_bridge::IpcBridge;
use crate::state::UiAppState;
use crate::theme::{
    callout_frame, card_frame, muted_text, primary_button, section_title, status_pill,
    throttled_activity_indicator, Tone,
};
use openboxsync_core::pacing::{
    format_minute_hhmm, PacingConditionAction, ScheduleDays, MAX_BANDWIDTH_SCHEDULE_RULES,
};

fn format_kbps_human(kbps: u64) -> String {
    if kbps == 0 {
        "Unlimited".to_string()
    } else if kbps >= 1024 && kbps.is_multiple_of(1024) {
        format!("{} MiB/s", kbps / 1024)
    } else {
        format!("{kbps} KiB/s")
    }
}

pub fn render_settings_pacing_card(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    let palette = state.palette();
    let density = state.density();
    let daemon_online = state.daemon_status.is_some();
    let live_dto = state
        .daemon_status
        .as_ref()
        .and_then(|s| s.transfer_settings.clone());

    card_frame(palette, density).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            section_title(ui, density, "Speed, Schedules & Power");
            if state.transfer_pacing_ui.busy {
                throttled_activity_indicator(ui, palette);
            } else if let Some(ref dto) = live_dto {
                if dto.pacing_auto_paused {
                    status_pill(ui, palette, Tone::Warning, "⏸ Auto-Paused");
                } else if dto.pacing_active_reason.is_some() {
                    status_pill(ui, palette, Tone::Info, "Pacing Active");
                } else if dto.effective_upload_kbps > 0 || dto.effective_download_kbps > 0 {
                    status_pill(
                        ui,
                        palette,
                        Tone::Neutral,
                        format!(
                            "↑ {} • ↓ {}",
                            format_kbps_human(dto.effective_upload_kbps),
                            format_kbps_human(dto.effective_download_kbps)
                        ),
                    );
                } else {
                    status_pill(ui, palette, Tone::Success, "Unlimited Speed");
                }
            }
            if state.transfer_pacing_ui.dirty {
                status_pill(ui, palette, Tone::Warning, "Unsaved changes");
            }
        });
        muted_text(
            ui,
            palette,
            "Limit sync speed during work hours, run full speed overnight, or automatically slow down or pause syncing on metered hotspots and low laptop battery.",
        );

        // Live active pacing callout + detected OS power/network info
        if let Some(ref dto) = live_dto {
            let mut env_bits: Vec<String> = Vec::new();
            if let Some(metered) = dto.environment.metered_network {
                env_bits.push(if metered {
                    "Metered network".to_string()
                } else {
                    "Unmetered network".to_string()
                });
            }
            if let Some(on_bat) = dto.environment.on_battery {
                if on_bat {
                    if let Some(pct) = dto.environment.battery_percent {
                        env_bits.push(format!("On battery ({pct}%)"));
                    } else {
                        env_bits.push("On battery".to_string());
                    }
                } else {
                    env_bits.push("Plugged in (AC)".to_string());
                }
            }

            if dto.pacing_active_reason.is_some() || !env_bits.is_empty() {
                ui.add_space(density.row_gap());
                let tone = if dto.pacing_auto_paused {
                    Tone::Warning
                } else if dto.pacing_active_reason.is_some() {
                    Tone::Info
                } else {
                    Tone::Neutral
                };
                callout_frame(palette, density, tone).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    if let Some(ref reason) = dto.pacing_active_reason {
                        let prefix = if dto.pacing_auto_paused {
                            "Sync is currently auto-paused: "
                        } else {
                            "Currently active: "
                        };
                        ui.label(egui::RichText::new(format!("{prefix}{reason}")).strong());
                        if !dto.pacing_auto_paused {
                            muted_text(
                                ui,
                                palette,
                                format!(
                                    "Live speed limit: Upload {} • Download {}",
                                    format_kbps_human(dto.effective_upload_kbps),
                                    format_kbps_human(dto.effective_download_kbps)
                                ),
                            );
                        }
                    }
                    if !env_bits.is_empty() {
                        muted_text(ui, palette, format!("Detected: {}", env_bits.join(" • ")));
                    }
                });
            }
        }

        ui.add_space(density.row_gap());

        // 1. Default base speed limits
        ui.strong("Default Speed Limits");
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.label("Upload (KiB/s):");
            if ui
                .add(
                    egui::TextEdit::singleline(
                        &mut state.transfer_pacing_ui.base_upload_kbps_input,
                    )
                    .desired_width(86.0)
                    .hint_text("0 = unlimited"),
                )
                .changed()
            {
                state.transfer_pacing_ui.dirty = true;
            }
            ui.add_space(8.0);
            ui.label("Download (KiB/s):");
            if ui
                .add(
                    egui::TextEdit::singleline(
                        &mut state.transfer_pacing_ui.base_download_kbps_input,
                    )
                    .desired_width(86.0)
                    .hint_text("0 = unlimited"),
                )
                .changed()
            {
                state.transfer_pacing_ui.dirty = true;
            }
            ui.add_space(6.0);
            if ui
                .small_button("Set Unlimited")
                .on_hover_text("Clear default upload and download speed caps (0 KiB/s).")
                .clicked()
            {
                state.transfer_pacing_ui.base_upload_kbps_input = "0".to_string();
                state.transfer_pacing_ui.base_download_kbps_input = "0".to_string();
                state.transfer_pacing_ui.dirty = true;
            }
        });
        muted_text(
            ui,
            palette,
            "Enter 0 for unlimited speed (1024 KiB/s = 1 MiB/s). Schedules below override these defaults during their active hours.",
        );

        ui.add_space(density.row_gap());
        ui.separator();
        ui.add_space(density.row_gap());

        // 2. Time-of-Day Bandwidth Schedule
        ui.horizontal_wrapped(|ui| {
            ui.strong("Time-of-Day Schedule");
            ui.add_space(8.0);
            if ui
                .checkbox(
                    &mut state.transfer_pacing_ui.policy.schedule_enabled,
                    "Enable schedule (local computer time)",
                )
                .changed()
            {
                state.transfer_pacing_ui.dirty = true;
            }
        });
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            let can_add_more = state.transfer_pacing_ui.policy.schedule_rules.len()
                < MAX_BANDWIDTH_SCHEDULE_RULES;
            if ui
                .add_enabled(
                    can_add_more,
                    egui::Button::new("+ Work Hours (Mon-Fri 08:00-18:00)").small(),
                )
                .on_hover_text("Throttle to 500 KiB/s up / 1000 KiB/s down on weekday business hours.")
                .clicked()
            {
                state.transfer_pacing_ui.add_work_hours_preset();
            }
            if ui
                .add_enabled(
                    can_add_more,
                    egui::Button::new("+ Overnight Full Speed (22:00-06:00)").small(),
                )
                .on_hover_text("Allow full unlimited sync speed overnight (wraps cleanly across midnight).")
                .clicked()
            {
                state.transfer_pacing_ui.add_overnight_unlimited_preset();
            }
        });

        ui.add_space(6.0);
        if state.transfer_pacing_ui.policy.schedule_rules.is_empty() {
            muted_text(
                ui,
                palette,
                "No schedule windows yet. Use a preset above or add a custom time window below.",
            );
        } else {
            let mut remove_idx: Option<usize> = None;
            let mut toggled = false;
            for (idx, rule) in state
                .transfer_pacing_ui
                .policy
                .schedule_rules
                .iter_mut()
                .enumerate()
            {
                ui.horizontal_wrapped(|ui| {
                    if ui.checkbox(&mut rule.enabled, "").changed() {
                        toggled = true;
                    }
                    let summary = if rule.pause_sync {
                        format!(
                            "{} • {} {}–{} • Pause syncing",
                            if rule.label.trim().is_empty() {
                                "Scheduled pause"
                            } else {
                                rule.label.trim()
                            },
                            rule.days.label(),
                            format_minute_hhmm(rule.start_minute),
                            format_minute_hhmm(rule.end_minute)
                        )
                    } else {
                        format!(
                            "{} • {} {}–{} • ↑ {} / ↓ {}",
                            if rule.label.trim().is_empty() {
                                "Speed window"
                            } else {
                                rule.label.trim()
                            },
                            rule.days.label(),
                            format_minute_hhmm(rule.start_minute),
                            format_minute_hhmm(rule.end_minute),
                            format_kbps_human(rule.max_upload_kbps),
                            format_kbps_human(rule.max_download_kbps)
                        )
                    };
                    if rule.enabled {
                        ui.label(summary);
                    } else {
                        muted_text(ui, palette, format!("{summary} (off)"));
                    }
                    if ui.small_button("Remove").clicked() {
                        remove_idx = Some(idx);
                    }
                });
            }
            if toggled {
                state.transfer_pacing_ui.dirty = true;
            }
            if let Some(idx) = remove_idx {
                state.transfer_pacing_ui.remove_schedule_rule(idx);
            }
        }

        // Custom schedule window composer
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.label("Add window:");
            egui::ComboBox::from_id_salt("pacing_new_rule_days")
                .selected_text(state.transfer_pacing_ui.new_rule_days.label())
                .width(145.0)
                .show_ui(ui, |ui| {
                    for d in ScheduleDays::ALL {
                        ui.selectable_value(
                            &mut state.transfer_pacing_ui.new_rule_days,
                            d,
                            d.label(),
                        );
                    }
                });
            ui.add(
                egui::TextEdit::singleline(&mut state.transfer_pacing_ui.new_rule_start)
                    .desired_width(54.0)
                    .hint_text("08:00"),
            );
            ui.label("to");
            ui.add(
                egui::TextEdit::singleline(&mut state.transfer_pacing_ui.new_rule_end)
                    .desired_width(54.0)
                    .hint_text("18:00"),
            );
            ui.checkbox(
                &mut state.transfer_pacing_ui.new_rule_pause,
                "Pause sync",
            );
            if !state.transfer_pacing_ui.new_rule_pause {
                ui.label("Up:");
                ui.add(
                    egui::TextEdit::singleline(&mut state.transfer_pacing_ui.new_rule_up_kbps)
                        .desired_width(60.0)
                        .hint_text("KiB/s"),
                );
                ui.label("Down:");
                ui.add(
                    egui::TextEdit::singleline(&mut state.transfer_pacing_ui.new_rule_down_kbps)
                        .desired_width(60.0)
                        .hint_text("KiB/s"),
                );
            }
            ui.add(
                egui::TextEdit::singleline(&mut state.transfer_pacing_ui.new_rule_label)
                    .desired_width(110.0)
                    .hint_text("Label (optional)"),
            );
            if ui.button("+ Add").clicked() {
                if let Err(err) = state.transfer_pacing_ui.add_draft_schedule_rule() {
                    state.transfer_pacing_ui.feedback = Some((false, err));
                } else {
                    state.transfer_pacing_ui.feedback = None;
                }
            }
        });

        ui.add_space(density.row_gap());
        ui.separator();
        ui.add_space(density.row_gap());

        // 3. Laptop Power & Metered Network rules (Plugged in vs. On battery vs. Low battery)
        ui.strong("Laptop Power & Metered Network");
        muted_text(
            ui,
            palette,
            "When plugged in (AC power) or on a desktop/server, OpenBoxSync uses your Default Speed Limits and active schedule above. You can set separate rules for normal battery use and low battery.",
        );
        ui.add_space(6.0);

        // On battery (normal charge) row
        let prev_on_bat = state.transfer_pacing_ui.policy.on_battery_action;
        ui.horizontal_wrapped(|ui| {
            ui.label("On battery (unplugged):");
            egui::ComboBox::from_id_salt("pacing_on_battery_action")
                .selected_text(state.transfer_pacing_ui.policy.on_battery_action.label())
                .width(190.0)
                .show_ui(ui, |ui| {
                    for action in PacingConditionAction::ALL {
                        ui.selectable_value(
                            &mut state.transfer_pacing_ui.policy.on_battery_action,
                            action,
                            action.label(),
                        );
                    }
                });
        });
        if state.transfer_pacing_ui.policy.on_battery_action != prev_on_bat {
            state.transfer_pacing_ui.dirty = true;
        }
        if state.transfer_pacing_ui.policy.on_battery_action == PacingConditionAction::Throttle {
            ui.horizontal_wrapped(|ui| {
                ui.add_space(16.0);
                ui.label("On-battery upload (KiB/s):");
                if ui
                    .add(
                        egui::TextEdit::singleline(
                            &mut state.transfer_pacing_ui.on_battery_up_input,
                        )
                        .desired_width(76.0),
                    )
                    .changed()
                {
                    state.transfer_pacing_ui.dirty = true;
                }
                ui.label("Download (KiB/s):");
                if ui
                    .add(
                        egui::TextEdit::singleline(
                            &mut state.transfer_pacing_ui.on_battery_down_input,
                        )
                        .desired_width(76.0),
                    )
                    .changed()
                {
                    state.transfer_pacing_ui.dirty = true;
                }
            });
        }

        ui.add_space(6.0);

        // Low battery row (independent stricter tier)
        let prev_low_bat = state.transfer_pacing_ui.policy.low_battery_action;
        ui.horizontal_wrapped(|ui| {
            ui.label("On low battery (at or below");
            if ui
                .add(
                    egui::TextEdit::singleline(&mut state.transfer_pacing_ui.low_battery_pct_input)
                        .desired_width(38.0),
                )
                .changed()
            {
                state.transfer_pacing_ui.dirty = true;
            }
            ui.label("%):");
            egui::ComboBox::from_id_salt("pacing_low_battery_action")
                .selected_text(state.transfer_pacing_ui.policy.low_battery_action.label())
                .width(190.0)
                .show_ui(ui, |ui| {
                    for action in PacingConditionAction::ALL {
                        ui.selectable_value(
                            &mut state.transfer_pacing_ui.policy.low_battery_action,
                            action,
                            action.label(),
                        );
                    }
                });
        });
        if state.transfer_pacing_ui.policy.low_battery_action != prev_low_bat {
            state.transfer_pacing_ui.dirty = true;
        }
        if state.transfer_pacing_ui.policy.on_battery_action == PacingConditionAction::Pause {
            muted_text(
                ui,
                palette,
                "Note: Sync is already paused whenever unplugged on battery, including low battery.",
            );
        } else if state.transfer_pacing_ui.policy.low_battery_action
            == PacingConditionAction::Throttle
        {
            ui.horizontal_wrapped(|ui| {
                ui.add_space(16.0);
                ui.label("Low-battery upload (KiB/s):");
                if ui
                    .add(
                        egui::TextEdit::singleline(
                            &mut state.transfer_pacing_ui.low_battery_up_input,
                        )
                        .desired_width(76.0),
                    )
                    .changed()
                {
                    state.transfer_pacing_ui.dirty = true;
                }
                ui.label("Download (KiB/s):");
                if ui
                    .add(
                        egui::TextEdit::singleline(
                            &mut state.transfer_pacing_ui.low_battery_down_input,
                        )
                        .desired_width(76.0),
                    )
                    .changed()
                {
                    state.transfer_pacing_ui.dirty = true;
                }
            });
        }

        ui.add_space(6.0);

        // Metered network row
        let prev_metered = state.transfer_pacing_ui.policy.metered_network_action;
        ui.horizontal_wrapped(|ui| {
            ui.label("On metered network (mobile hotspot / capped Wi-Fi):");
            egui::ComboBox::from_id_salt("pacing_metered_action")
                .selected_text(state.transfer_pacing_ui.policy.metered_network_action.label())
                .width(190.0)
                .show_ui(ui, |ui| {
                    for action in PacingConditionAction::ALL {
                        ui.selectable_value(
                            &mut state.transfer_pacing_ui.policy.metered_network_action,
                            action,
                            action.label(),
                        );
                    }
                });
        });
        if state.transfer_pacing_ui.policy.metered_network_action != prev_metered {
            state.transfer_pacing_ui.dirty = true;
        }
        if state.transfer_pacing_ui.policy.metered_network_action == PacingConditionAction::Throttle
        {
            ui.horizontal_wrapped(|ui| {
                ui.add_space(16.0);
                ui.label("Metered upload (KiB/s):");
                if ui
                    .add(
                        egui::TextEdit::singleline(
                            &mut state.transfer_pacing_ui.metered_up_input,
                        )
                        .desired_width(76.0),
                    )
                    .changed()
                {
                    state.transfer_pacing_ui.dirty = true;
                }
                ui.label("Download (KiB/s):");
                if ui
                    .add(
                        egui::TextEdit::singleline(
                            &mut state.transfer_pacing_ui.metered_down_input,
                        )
                        .desired_width(76.0),
                    )
                    .changed()
                {
                    state.transfer_pacing_ui.dirty = true;
                }
            });
        }

        ui.add_space(density.row_gap());

        // Save / Discard row
        ui.horizontal_wrapped(|ui| {
            let save_enabled = daemon_online && !state.transfer_pacing_ui.busy;
            if ui
                .add_enabled(
                    save_enabled,
                    primary_button(palette, "Save Speed & Power Settings"),
                )
                .clicked()
            {
                match state.transfer_pacing_ui.build_update_payload() {
                    Ok((up_kbps, down_kbps, policy)) => {
                        state.transfer_pacing_ui.busy = true;
                        state.transfer_pacing_ui.feedback = None;
                        bridge.update_transfer_settings(
                            Some(up_kbps),
                            Some(down_kbps),
                            None,
                            Some(policy),
                        );
                    }
                    Err(err) => {
                        state.transfer_pacing_ui.feedback = Some((false, err));
                    }
                }
            }
            if state.transfer_pacing_ui.dirty && ui.button("Discard Changes").clicked() {
                if let Some(ref dto) = live_dto {
                    state.transfer_pacing_ui.sync_from_dto(dto, true);
                }
                state.transfer_pacing_ui.feedback = None;
            }
        });

        if let Some((ok, ref msg)) = state.transfer_pacing_ui.feedback.clone() {
            ui.add_space(6.0);
            callout_frame(palette, density, if ok { Tone::Success } else { Tone::Danger }).show(
                ui,
                |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(msg);
                },
            );
        }
    });
}
