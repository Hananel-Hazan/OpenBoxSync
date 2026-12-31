//! Local disk health warning banner and monitored-disks list for the Overview screen.
//!
//! Displays serial-free status for every local disk holding synced folders, cache, or records,
//! with 1-click "Acknowledge" ("until changed") controls that silence nagging notifications and
//! reminder emails without hiding the disk state or stopping backups.

use crate::fonts::bidi_display;
use crate::ipc_bridge::IpcBridge;
use crate::state::UiAppState;
use crate::theme::{
    callout_frame, card_frame, format_friendly_timestamp, header_row_with_actions, muted_text,
    section_title, status_pill, throttled_activity_indicator, Tone,
};
use openboxsync_core::disk_health::{
    explain_disk_health, format_bad_sectors_count, format_bad_sectors_delta, format_power_on_hours,
    format_temperature_c, DiskHealthEntryDto, DiskHealthState,
};
use openboxsync_core::ipc::DaemonStatus;

fn disk_list_for_display(
    state: &UiAppState,
    status: &DaemonStatus,
) -> (Vec<DiskHealthEntryDto>, Option<String>) {
    // Prefer `status.disk_health` as the single live source of truth (updated both by periodic
    // `Status` polls and immediately on `DiskHealthLoaded`), falling back to `state.disk_health_snapshot`
    // only when `status.disk_health` is empty so Overview's Hero, Banner, and Disks card never diverge.
    if let Some(ref summary) = status.disk_health {
        return (summary.disks.clone(), summary.last_checked_at.clone());
    }
    if let Some(ref snap) = state.disk_health_snapshot {
        return (snap.disks.clone(), snap.last_checked_at.clone());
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
            header_row_with_actions(
                ui,
                115.0,
                |ui| {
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
                },
                |ui| {
                    if ui
                        .small_button("Acknowledge")
                        .on_hover_text(
                            "Stop pop-ups and reminder emails for this disk until it is replaced or its readings worsen",
                        )
                        .clicked()
                    {
                        bridge.acknowledge_alert_incident_until_changed(d.incident_key.clone());
                    }
                },
            );
            ui.label(egui::RichText::new(bidi_display(&d.summary)).small());
            let guidance = explain_disk_health(
                &d.display_name,
                &d.roles,
                d.state,
                &d.reasons,
                d.is_ssd,
            );
            muted_text(ui, palette, &guidance.why_you_see_this);
            if let Some(next_step) = guidance.next_steps.first() {
                muted_text(ui, palette, format!("Next step: {next_step}"));
            }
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

            header_row_with_actions(
                ui,
                115.0,
                |ui| {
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
                },
                |ui| {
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
                },
            );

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
                if d.state.is_trouble() {
                    let guidance = explain_disk_health(
                        &d.display_name,
                        &d.roles,
                        d.state,
                        &d.reasons,
                        d.is_ssd,
                    );
                    muted_text(ui, palette, &guidance.why_you_see_this);
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::ActiveTab;
    use openboxsync_core::disk_health::{DiskBusKind, DiskHealthSnapshotDto, DiskHealthSummaryDto};
    use openboxsync_core::ipc::DaemonPhase;
    use openboxsync_core::paths::AppPaths;
    use std::path::PathBuf;

    fn sample_entry(name: &str, state: DiskHealthState, acknowledged: bool) -> DiskHealthEntryDto {
        DiskHealthEntryDto {
            disk_id: "d1".to_string(),
            incident_key: "disk_health:d1".to_string(),
            display_name: name.to_string(),
            bus_kind: DiskBusKind::Ata,
            is_ssd: Some(false),
            roles: vec!["Synced: Archive".to_string()],
            state,
            state_label: state.display_label().to_string(),
            smart_available: state != DiskHealthState::Unavailable,
            summary: "test".to_string(),
            reasons: Vec::new(),
            bad_sectors: Some(0),
            bad_sectors_delta: Some(0),
            reallocated_sectors: Some(0),
            pending_sectors: Some(0),
            offline_uncorrectable: Some(0),
            media_errors: None,
            udma_crc_errors: Some(0),
            wear_used_pct: None,
            avail_spare_pct: None,
            spare_thresh_pct: None,
            temperature_c: Some(35),
            power_on_hours: Some(1000),
            fs_errors: 0,
            read_fault_files: 0,
            slowness_active: false,
            slowness_detail: None,
            acknowledged,
            snoozed: acknowledged,
            last_checked_at: "2026-04-01T12:00:00Z".to_string(),
        }
    }

    fn sample_status() -> DaemonStatus {
        DaemonStatus {
            pid: 1234,
            version: Some(openboxsync_core::APP_VERSION.to_string()),
            uptime_secs: 30,
            state_root: "/tmp/state".to_string(),
            phase: DaemonPhase::Idle,
            paused: false,
            headless_mode: false,
            system_mode: false,
            autostart_enabled: false,
            desktop_shortcut_enabled: false,
            badges_enabled: false,
            notification_mode: openboxsync_core::ipc::NotificationMode::default(),
            default_shared_link_access: openboxsync_core::sharing::SharedLinkAccess::default(),
            allowed_shared_link_access_levels: Vec::new(),
            auth_configured: true,
            auth_health: openboxsync_core::startup::AuthHealth::Healthy,
            watched_roots_count: 0,
            roots: Vec::new(),
            queue: openboxsync_core::ipc::QueueMetricsDto::default(),
            active_transfers: Vec::new(),
            recent_transfers: Vec::new(),
            active_operation: None,
            queued_operations: Vec::new(),
            queued_operations_total: 0,
            pending_conflicts: 0,
            rejected_uploads_count: 0,
            warnings: Vec::new(),
            recovery_issues: Vec::new(),
            circuit_breaker: None,
            waiting_folders: Vec::new(),
            circuit_breakers: Vec::new(),
            move_rejections: Vec::new(),
            update_status: None,
            transfer_settings: None,
            api_telemetry: None,
            alert_email: None,
            disk_health: None,
            max_upload_size_bytes: None,
            last_sync_at: None,
            last_error: None,
        }
    }

    #[test]
    fn disk_list_prefers_live_status_summary_over_stale_snapshot() {
        let mut state = UiAppState::new(
            AppPaths::from_root(PathBuf::from("/tmp/obs-ui-disk-test")),
            ActiveTab::Overview,
        );
        state.disk_health_snapshot = Some(DiskHealthSnapshotDto {
            last_checked_at: Some("2026-04-01T10:00:00Z".to_string()),
            disks: vec![sample_entry(
                "Old Snapshot",
                DiskHealthState::Failing,
                false,
            )],
            failing_count: 1,
            watch_count: 0,
            unavailable_count: 0,
            healthy_count: 0,
            unacknowledged_trouble_count: 1,
        });

        let mut status = sample_status();
        status.disk_health = Some(DiskHealthSummaryDto {
            monitored_count: 1,
            healthy_count: 1,
            failing_count: 0,
            watch_count: 0,
            unavailable_count: 0,
            unacknowledged_trouble_count: 0,
            worst_state: Some(DiskHealthState::Healthy),
            last_checked_at: Some("2026-04-01T12:00:00Z".to_string()),
            disks: vec![sample_entry("Live Polled", DiskHealthState::Healthy, false)],
        });

        let (disks, ts) = disk_list_for_display(&state, &status);
        assert_eq!(disks.len(), 1);
        assert_eq!(disks[0].display_name, "Live Polled");
        assert_eq!(disks[0].state, DiskHealthState::Healthy);
        assert_eq!(ts.as_deref(), Some("2026-04-01T12:00:00Z"));

        // Falls back to explicit snapshot when live status has not populated disk_health yet.
        status.disk_health = None;
        let (fallback, fallback_ts) = disk_list_for_display(&state, &status);
        assert_eq!(fallback.len(), 1);
        assert_eq!(fallback[0].display_name, "Old Snapshot");
        assert_eq!(fallback_ts.as_deref(), Some("2026-04-01T10:00:00Z"));
    }
}
