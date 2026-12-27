//! Local disk health warning banner and monitored-disks list for the Overview screen.
//!
//! Displays serial-free status for every local disk holding synced folders, cache, or records,
//! with 1-click "Acknowledge" ("until changed") controls that silence nagging notifications and
//! reminder emails without hiding the disk state or stopping backups.

use crate::fonts::bidi_display;
use crate::ipc_bridge::IpcBridge;
use crate::state::UiAppState;
use crate::theme::{
    callout_frame, card_frame, format_friendly_timestamp, muted_text, section_title, status_pill,
    throttled_activity_indicator, Tone,
};
use openboxsync_core::disk_health::{
    format_bad_sectors_count, format_bad_sectors_delta, format_power_on_hours,
    format_temperature_c, DiskHealthEntryDto, DiskHealthState,
};
use openboxsync_core::ipc::DaemonStatus;

fn disk_list_for_display(
    state: &UiAppState,
    status: &DaemonStatus,
) -> (Vec<DiskHealthEntryDto>, Option<String>) {
    if let Some(ref snap) = state.disk_health_snapshot {
        return (snap.disks.clone(), snap.last_checked_at.clone());
    }
    if let Some(ref summary) = status.disk_health {
        return (summary.disks.clone(), summary.last_checked_at.clone());
    }
    (Vec::new(), None)
}

/// Prominent Overview warning banner shown whenever one or more local disks have an
/// unacknowledged `Failing` or `Watch` warning.
pub fn render_overview_disk_warning_banner(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    status: &DaemonStatus,
) {
    let (disks, _) = disk_list_for_display(state, status);
    let unacked: Vec<DiskHealthEntryDto> = disks
        .into_iter()
        .filter(|d| d.state.is_trouble() && !d.snoozed)
        .collect();
    if unacked.is_empty() {
        return;
    }

    let palette = state.palette();
    let density = state.density();
    let any_failing = unacked.iter().any(|d| d.state == DiskHealthState::Failing);
    let tone = if any_failing {
        Tone::Danger
    } else {
        Tone::Warning
    };
    let headline_color = if any_failing {
        palette.danger
    } else {
        palette.warning
    };

    ui.add_space(density.section_gap());
    callout_frame(palette, density, tone).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            let title = if any_failing {
                format!(
                    "⚠ Disk Failing Warning ({} disk{})",
                    unacked.len(),
                    if unacked.len() == 1 { "" } else { "s" }
                )
            } else {
                format!(
                    "⚠ Disk Health Watch ({} disk{})",
                    unacked.len(),
                    if unacked.len() == 1 { "" } else { "s" }
                )
            };
            ui.label(egui::RichText::new(title).color(headline_color).strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(
                        !state.disk_health_refresh_in_flight,
                        egui::Button::new("↻ Re-check").small(),
                    )
                    .clicked()
                {
                    state.disk_health_refresh_in_flight = true;
                    bridge.refresh_disk_health(true);
                }
            });
        });

        ui.add_space(4.0);
        for d in &unacked {
            ui.horizontal_wrapped(|ui| {
                let pill_tone = if d.state == DiskHealthState::Failing {
                    Tone::Danger
                } else {
                    Tone::Warning
                };
                status_pill(ui, palette, pill_tone, &d.state_label);
                ui.strong(bidi_display(&d.display_name));
                if !d.roles.is_empty() {
                    muted_text(ui, palette, format!("({})", d.roles.join(", ")));
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .small_button("Acknowledge")
                        .on_hover_text(
                            "Stop pop-ups and reminder emails for this disk until it is replaced or its readings worsen",
                        )
                        .clicked()
                    {
                        bridge.acknowledge_alert_incident_until_changed(d.incident_key.clone());
                    }
                });
            });
            ui.label(egui::RichText::new(bidi_display(&d.summary)).small());
            ui.add_space(2.0);
        }

        muted_text(
            ui,
            palette,
            "Syncing continues normally to keep your files backed up to Box.",
        );
    });
}

/// Compact Local Disk Health card rendered on Overview listing every monitored local disk.
pub fn render_disk_health_card(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    status: &DaemonStatus,
) {
    let palette = state.palette();
    let density = state.density();
    let (disks, last_checked) = disk_list_for_display(state, status);

    let failing_cnt = disks
        .iter()
        .filter(|d| d.state == DiskHealthState::Failing)
        .count();
    let watch_cnt = disks
        .iter()
        .filter(|d| d.state == DiskHealthState::Watch)
        .count();
    let unavail_cnt = disks
        .iter()
        .filter(|d| d.state == DiskHealthState::Unavailable)
        .count();

    ui.add_space(density.section_gap());
    card_frame(palette, density).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            section_title(ui, density, "Local Disks");
            if disks.is_empty() {
                status_pill(ui, palette, Tone::Neutral, "Not checked yet");
            } else if failing_cnt > 0 {
                status_pill(
                    ui,
                    palette,
                    Tone::Danger,
                    format!("{failing_cnt} failing"),
                );
            } else if watch_cnt > 0 {
                status_pill(ui, palette, Tone::Warning, format!("{watch_cnt} watch"));
            } else if unavail_cnt > 0 {
                status_pill(
                    ui,
                    palette,
                    Tone::Neutral,
                    format!("{unavail_cnt} cannot be checked"),
                );
            } else {
                status_pill(
                    ui,
                    palette,
                    Tone::Success,
                    format!("{} healthy", disks.len()),
                );
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(
                        !state.disk_health_refresh_in_flight,
                        egui::Button::new("↻ Re-check Disks").small(),
                    )
                    .on_hover_text(
                        "Read cached SMART health and disk counters without waking sleeping drives",
                    )
                    .clicked()
                {
                    state.disk_health_refresh_in_flight = true;
                    bridge.refresh_disk_health(true);
                }
                if state.disk_health_refresh_in_flight {
                    throttled_activity_indicator(ui, palette);
                }
                if let Some(ref ts) = last_checked {
                    muted_text(
                        ui,
                        palette,
                        format!("Checked {}", format_friendly_timestamp(ts)),
                    );
                }
            });
        });

        ui.add_space(density.row_gap());

        if disks.is_empty() {
            muted_text(
                ui,
                palette,
                "Disk health checks run automatically in the background without waking sleeping drives. Click Re-check Disks to inspect now.",
            );
            return;
        }

        for (idx, d) in disks.iter().enumerate() {
            if idx > 0 {
                ui.add_space(4.0);
                ui.separator();
                ui.add_space(4.0);
            }

            let state_tone = match d.state {
                DiskHealthState::Failing => Tone::Danger,
                DiskHealthState::Watch => Tone::Warning,
                DiskHealthState::Unavailable => Tone::Neutral,
                DiskHealthState::Healthy => Tone::Success,
            };

            ui.horizontal_wrapped(|ui| {
                status_pill(ui, palette, state_tone, &d.state_label);
                ui.strong(bidi_display(&d.display_name));
                if d.acknowledged && d.state.is_trouble() {
                    status_pill(ui, palette, Tone::Neutral, "Acknowledged");
                } else if d.snoozed && d.state.is_trouble() {
                    status_pill(ui, palette, Tone::Neutral, "Snoozed");
                }
                if !d.roles.is_empty() {
                    muted_text(ui, palette, format!("• {}", d.roles.join(", ")));
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if d.state.is_trouble()
                        && ui
                            .add_enabled(!d.acknowledged, egui::Button::new("Acknowledge").small())
                            .on_hover_text(
                                "Acknowledge until this disk is fixed, replaced, or shows worse readings (stops pop-ups and reminder emails)",
                            )
                            .clicked()
                    {
                        bridge.acknowledge_alert_incident_until_changed(d.incident_key.clone());
                    }
                });
            });

            let mut metrics = Vec::new();
            if d.bad_sectors.is_some() {
                let delta_suffix = match d.bad_sectors_delta {
                    Some(delta) if delta != 0 => {
                        format!(" ({})", format_bad_sectors_delta(Some(delta)))
                    }
                    _ => String::new(),
                };
                metrics.push(format!(
                    "Bad sectors: {}{delta_suffix}",
                    format_bad_sectors_count(d.bad_sectors)
                ));
            }
            if let Some(wear) = d.wear_used_pct {
                metrics.push(format!("SSD wear: {wear}%"));
            }
            if d.temperature_c.is_some() {
                metrics.push(format!("Temp: {}", format_temperature_c(d.temperature_c)));
            }
            if d.power_on_hours.is_some() {
                metrics.push(format!("Age: {}", format_power_on_hours(d.power_on_hours)));
            }
            if d.fs_errors > 0 {
                metrics.push(format!("FS errors: {}", d.fs_errors));
            }
            if d.read_fault_files > 0 {
                metrics.push(format!("Read faults: {} file(s)", d.read_fault_files));
            }
            if !metrics.is_empty() {
                muted_text(ui, palette, metrics.join("  •  "));
            }

            if d.state != DiskHealthState::Healthy && !d.summary.is_empty() {
                let text_color = match d.state {
                    DiskHealthState::Failing => palette.danger,
                    DiskHealthState::Watch => palette.warning,
                    _ => palette.text_muted,
                };
                ui.label(
                    egui::RichText::new(bidi_display(&d.summary))
                        .color(text_color)
                        .small(),
                );
            }
        }
    });
}
