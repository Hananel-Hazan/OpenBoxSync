use crate::fonts::bidi_display;
use crate::ipc_bridge::{DirPickTarget, IpcBridge};
use crate::state::{
    describe_recovery_issue, validate_sync_path_not_in_state_root, ActiveTab, ActivityFilter,
    UiAppState,
};
use crate::theme::{
    callout_frame, card_frame, format_friendly_timestamp, muted_text, primary_button,
    section_title, status_pill, Tone,
};
use openboxsync_core::db::{ActivityEntry, ActivityLevel};
use openboxsync_core::ipc::{DaemonPhase, RecoveryAction};
use openboxsync_core::startup::RecoveryIssue;
use std::path::PathBuf;

pub fn render_safety_and_log(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    let density = state.density();

    let conflict_count = state
        .daemon_status
        .as_ref()
        .map(|s| s.pending_conflicts)
        .unwrap_or(state.conflicts.len());
    let recovery_count = state
        .daemon_status
        .as_ref()
        .map(|s| s.recovery_issues.len())
        .unwrap_or(0);

    // Clean segmented sub-tab switcher
    ui.horizontal_wrapped(|ui| {
        let safety_label = if recovery_count > 0 {
            format!("🛡 Safety Checks & Activity ({recovery_count})")
        } else {
            "🛡 Safety Checks & Activity".to_string()
        };
        if ui
            .selectable_label(state.active_tab == ActiveTab::Recovery, safety_label)
            .clicked()
        {
            state.active_tab = ActiveTab::Recovery;
            bridge.refresh_activity();
        }

        let conflicts_label = if conflict_count > 0 {
            format!("⚖ File Conflicts ({conflict_count})")
        } else {
            "⚖ File Conflicts".to_string()
        };
        if ui
            .selectable_label(state.active_tab == ActiveTab::Conflicts, conflicts_label)
            .clicked()
        {
            state.active_tab = ActiveTab::Conflicts;
            bridge.refresh_conflicts();
        }
    });

    ui.add_space(density.row_gap());

    egui::ScrollArea::vertical()
        .id_salt("safety_and_log_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            if state.active_tab == ActiveTab::Conflicts {
                crate::views::conflicts::render_conflicts_body(ui, state, bridge);
            } else {
                render_safety_and_activity_body(ui, state, bridge);
            }
        });
}

fn render_safety_and_activity_body(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    let palette = state.palette();
    let density = state.density();
    let show_tech = state.show_technical();

    let status_opt = state.daemon_status.clone();

    // 1. Safety Checks Card
    card_frame(palette, density).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            section_title(ui, density, "Drive & Safety Protection");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .small_button("Re-check Now")
                    .on_hover_text("Verify that all synced drives and folders are connected and healthy.")
                    .clicked()
                {
                    bridge.apply_recovery(RecoveryAction::Revalidate);
                }
            });
        });
        muted_text(
            ui,
            palette,
            "OpenBoxSync automatically pauses syncing if a drive disconnects or an unusual bulk deletion is detected.",
        );
        ui.add_space(density.row_gap());

        let Some(status) = status_opt else {
            muted_text(ui, palette, "Waiting for background sync service...");
            return;
        };

        if status.phase == DaemonPhase::Error && status.paused {
            callout_frame(palette, density, Tone::Danger).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    egui::RichText::new("⚠ Syncing Paused for Safety")
                        .color(palette.danger)
                        .strong(),
                );
                if let Some(ref err) = status.last_error {
                    ui.label(bidi_display(err).as_ref());
                }
                ui.add_space(6.0);
                if ui
                    .add(primary_button(palette, "I've Reviewed This — Resume Syncing"))
                    .clicked()
                {
                    bridge.apply_recovery(RecoveryAction::ClearCircuitBreakerAndResume);
                }
            });
            ui.add_space(density.row_gap());
        }

        if status.recovery_issues.is_empty() {
            ui.horizontal_wrapped(|ui| {
                status_pill(ui, palette, Tone::Success, "✔ Healthy");
                ui.label("All drives, folders, and safety checks look good.");
            });
        } else {
            for (idx, issue) in status.recovery_issues.iter().enumerate() {
                if idx > 0 {
                    ui.add_space(density.row_gap());
                }
                let (title, detail) = describe_recovery_issue(issue);
                callout_frame(palette, density, Tone::Warning).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(egui::RichText::new(title).color(palette.warning).strong());
                    ui.label(bidi_display(&detail).as_ref());
                    ui.add_space(6.0);

                    match issue {
                        RecoveryIssue::MachineIdChanged { .. } => {
                            if ui
                                .add(primary_button(palette, "Trust This Computer & Resume"))
                                .on_hover_text(
                                    "Confirms you intentionally moved your OpenBoxSync data to this computer and resumes syncing.",
                                )
                                .clicked()
                            {
                                bridge.apply_recovery(RecoveryAction::AcceptNewMachineId);
                            }
                        }
                        RecoveryIssue::SyncRootMissing { root_id, path }
                        | RecoveryIssue::SyncRootUnmounted { root_id, path, .. } => {
                            let entry = state
                                .relink_inputs
                                .entry(*root_id)
                                .or_insert_with(|| path.display().to_string());
                            ui.horizontal_wrapped(|ui| {
                                ui.label("Folder path:");
                                ui.add(egui::TextEdit::singleline(entry).desired_width(340.0));
                                if ui.button("Browse...").clicked() {
                                    bridge.pick_directory(
                                        DirPickTarget::RecoveryRelink(*root_id),
                                        PathBuf::from(entry.as_str()),
                                    );
                                }
                            });
                            let check =
                                validate_sync_path_not_in_state_root(entry, state.paths.root());
                            if let Err(ref err) = check {
                                ui.colored_label(palette.danger, err);
                            }
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                if ui
                                    .add(primary_button(palette, "Re-check Drives"))
                                    .on_hover_text(
                                        "Check again after plugging in or mounting your drive.",
                                    )
                                    .clicked()
                                {
                                    bridge.apply_recovery(RecoveryAction::Revalidate);
                                }
                                if ui
                                    .add_enabled(check.is_ok(), egui::Button::new("Relink Folder"))
                                    .clicked()
                                {
                                    bridge.apply_recovery(RecoveryAction::RelinkRoot {
                                        root_id: *root_id,
                                        new_path: entry.clone(),
                                    });
                                }
                                if ui
                                    .button("Disable This Folder")
                                    .on_hover_text(
                                        "Leaves Box untouched and disables just this folder so your other folders can keep syncing.",
                                    )
                                    .clicked()
                                {
                                    bridge.apply_recovery(RecoveryAction::DisableRoot {
                                        root_id: *root_id,
                                    });
                                }
                            });
                        }
                        RecoveryIssue::RootMarkerMissing { root_id, .. }
                        | RecoveryIssue::RootMarkerCorrupted { root_id, .. }
                        | RecoveryIssue::RootMarkerMismatch { root_id, .. } => {
                            ui.horizontal_wrapped(|ui| {
                                if ui
                                    .add(primary_button(palette, "Restore Folder Safety Marker"))
                                    .on_hover_text(
                                        "Recreates the hidden safety marker inside this folder so OpenBoxSync can verify it safely.",
                                    )
                                    .clicked()
                                {
                                    bridge.apply_recovery(RecoveryAction::RecreateRootMarker {
                                        root_id: *root_id,
                                    });
                                }
                                if ui.button("Disable This Folder").clicked() {
                                    bridge.apply_recovery(RecoveryAction::DisableRoot {
                                        root_id: *root_id,
                                    });
                                }
                            });
                        }
                        RecoveryIssue::DbIntegrityFailed(_) => {
                            ui.label(
                                "OpenBoxSync detected a local database issue. Inspect the app data folder before resuming.",
                            );
                        }
                    }
                });
            }
        }
    });

    ui.add_space(density.section_gap());

    // 2. Filterable & Searchable Activity Log Card
    card_frame(palette, density).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            section_title(ui, density, "Activity History");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("↻ Refresh").clicked() {
                    bridge.refresh_activity();
                }
            });
        });
        ui.add_space(density.row_gap());

        // Filter pills + search input
        ui.horizontal_wrapped(|ui| {
            for f in [
                ActivityFilter::All,
                ActivityFilter::Transfers,
                ActivityFilter::Warnings,
            ] {
                ui.selectable_value(&mut state.activity_filter, f, f.label());
            }
            ui.add(
                egui::TextEdit::singleline(&mut state.activity_search)
                    .hint_text("🔍 Search history...")
                    .desired_width(210.0),
            );
            if !state.activity_search.is_empty() && ui.small_button("Clear").clicked() {
                state.activity_search.clear();
            }
        });

        ui.add_space(density.row_gap());
        ui.separator();
        ui.add_space(4.0);

        let search_lower = state.activity_search.trim().to_lowercase();
        let filtered: Vec<&ActivityEntry> = state
            .activity
            .iter()
            .filter(|e| activity_matches_filter(e, state.activity_filter, &search_lower))
            .collect();

        if filtered.is_empty() {
            let empty_msg = if state.activity.is_empty() {
                "No activity recorded yet."
            } else {
                "No activity entries match your filter."
            };
            muted_text(ui, palette, empty_msg);
        } else {
            let max_h = (ui.available_height() - 20.0).clamp(180.0, 380.0);
            egui::ScrollArea::vertical()
                .id_salt("activity_log_inner_scroll")
                .max_height(max_h)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for (idx, entry) in filtered.iter().enumerate() {
                        if idx > 0 {
                            ui.separator();
                        }
                        let (badge_lbl, tone) = match entry.level {
                            ActivityLevel::Debug => ("Debug", Tone::Neutral),
                            ActivityLevel::Info => {
                                (friendly_category(&entry.category, show_tech), Tone::Info)
                            }
                            ActivityLevel::Warn => ("Warning", Tone::Warning),
                            ActivityLevel::Error => ("Error", Tone::Danger),
                        };
                        ui.horizontal_wrapped(|ui| {
                            status_pill(ui, palette, tone, badge_lbl);
                            ui.label(bidi_display(&entry.message).as_ref());
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    let time_display = if show_tech {
                                        entry.created_at.clone()
                                    } else {
                                        format_friendly_timestamp(&entry.created_at)
                                    };
                                    ui.label(
                                        egui::RichText::new(time_display)
                                            .color(palette.text_muted)
                                            .small(),
                                    )
                                    .on_hover_text(&entry.created_at);
                                },
                            );
                        });
                    }
                });
        }
    });
}

pub fn activity_matches_filter(
    entry: &ActivityEntry,
    filter: ActivityFilter,
    search_lower: &str,
) -> bool {
    let filter_ok = match filter {
        ActivityFilter::All => true,
        ActivityFilter::Transfers => matches!(
            entry.category.as_str(),
            "file_uploaded" | "file_downloaded" | "transfer" | "adoption"
        ),
        ActivityFilter::Warnings => {
            matches!(entry.level, ActivityLevel::Warn | ActivityLevel::Error)
        }
    };
    if !filter_ok {
        return false;
    }
    if search_lower.is_empty() {
        return true;
    }
    entry.message.to_lowercase().contains(search_lower)
        || entry.category.to_lowercase().contains(search_lower)
}

fn friendly_category(category: &str, show_tech: bool) -> &str {
    if show_tech {
        return category;
    }
    match category {
        "file_uploaded" => "⬆ Uploaded",
        "file_downloaded" => "⬇ Downloaded",
        "sync" => "Sync",
        "adoption" => "Folder Link",
        "recovery" | "startup" => "Safety",
        "auth" => "Account",
        "fuse" | "hydration" => "Online-Only",
        _ => "Info",
    }
}
