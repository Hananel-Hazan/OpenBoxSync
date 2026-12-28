use crate::fonts::{bidi_cached, bidi_display};
use crate::ipc_bridge::{DirPickTarget, IpcBridge};
#[cfg(test)]
use crate::state::ActivityFilter;
use crate::state::{describe_recovery_issue, format_bytes, ActiveTab, UiAppState};
use crate::theme::{
    callout_frame, card_frame, muted_text, primary_button, section_title, status_pill,
    throttled_activity_indicator, Tone,
};
#[cfg(test)]
use openboxsync_core::db::{ActivityEntry, ActivityLevel};
use openboxsync_core::ipc::{CircuitBreakerReport, DaemonPhase, RecoveryAction};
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
        .map(|s| {
            let cb_count = if !s.circuit_breakers.is_empty() {
                s.circuit_breakers.len()
            } else {
                usize::from(s.circuit_breaker.is_some())
            };
            s.recovery_issues.len() + s.waiting_folders.len() + cb_count + s.move_rejections.len()
        })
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
            "OpenBoxSync automatically holds a folder if its drive disconnects or an unusual bulk deletion is detected in it. Your other folders keep syncing.",
        );
        ui.add_space(density.row_gap());

        let Some(status) = status_opt else {
            muted_text(ui, palette, "Waiting for background sync service...");
            return;
        };

        let active_cbs: Vec<&CircuitBreakerReport> = if !status.circuit_breakers.is_empty() {
            status.circuit_breakers.iter().collect()
        } else {
            status.circuit_breaker.iter().collect()
        };
        if !active_cbs.is_empty() {
            for (idx, cb) in active_cbs.iter().enumerate() {
                if idx > 0 {
                    ui.add_space(density.row_gap());
                }
                render_circuit_breaker_panel(ui, state, bridge, cb, !status.paused);
            }
            ui.add_space(density.row_gap());
        } else if status.phase == DaemonPhase::Error && status.paused {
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

        let has_issues = !status.recovery_issues.is_empty() || !status.waiting_folders.is_empty();
        if !has_issues && active_cbs.is_empty() {
            ui.horizontal_wrapped(|ui| {
                status_pill(ui, palette, Tone::Success, "✔ Healthy");
                ui.label("All drives, folders, and safety checks look good.");
            });
        } else {
            for (idx, issue) in status
                .recovery_issues
                .iter()
                .chain(status.waiting_folders.iter())
                .enumerate()
            {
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
                            let raw_entry = state
                                .relink_inputs
                                .entry(*root_id)
                                .or_insert_with(|| path.display().to_string())
                                .clone();
                            let expanded_entry = state.expand_ui_path(&raw_entry);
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
                                        PathBuf::from(&expanded_entry),
                                    );
                                }
                            });
                            let check =
                                state.validate_sync_path_not_in_state_root_cached(&expanded_entry);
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
                                        new_path: expanded_entry.clone(),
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

        if !status.move_rejections.is_empty() {
            ui.add_space(density.row_gap());
            crate::views::overview::render_move_rejections_callout(
                ui,
                state,
                bridge,
                &status.move_rejections,
            );
        }
    });

    ui.add_space(density.section_gap());

    // 2. Upgraded Searchable & Filterable Activity & Errors Dashboard Card
    crate::views::activity::render_activity_history_card(ui, state, bridge);
}

fn render_circuit_breaker_panel(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    cb: &CircuitBreakerReport,
    siblings_still_syncing: bool,
) {
    let palette = state.palette();
    let density = state.density();

    callout_frame(palette, density, Tone::Danger).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            status_pill(ui, palette, Tone::Danger, "⚠ Safety Pause");
            ui.label(
                egui::RichText::new(format!(
                    "Bulk Local Deletion Detected — {} files ({})",
                    cb.detected_file_deletes,
                    format_bytes(cb.total_bytes as i64)
                ))
                .color(palette.danger)
                .strong(),
            );
        });
        ui.add_space(4.0);

        // Plain-English explanation of what this protection means
        ui.label(
            egui::RichText::new("What this means:")
                .strong()
                .color(palette.text_primary),
        );
        let scope_sentence = if siblings_still_syncing {
            "Only this folder is paused — your other synced folders continue running normally, and nothing has been deleted on Box yet."
        } else {
            "Syncing paused automatically to protect your cloud data — nothing has been deleted on Box yet."
        };
        ui.label(format!(
            "OpenBoxSync detected {} files ({}) missing from '{}' ({}), which exceeds the safety limit of {} files per sync. {scope_sentence}",
            cb.detected_file_deletes,
            format_bytes(cb.total_bytes as i64),
            bidi_display(&cb.root_name),
            bidi_display(&cb.local_root_path),
            cb.limit
        ));

        ui.add_space(density.row_gap());

        // Affected folders breakdown
        if !cb.folder_summaries.is_empty() {
            ui.label(
                egui::RichText::new("Affected folders:")
                    .strong()
                    .color(palette.text_primary),
            );
            let row_h = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
            egui::ScrollArea::vertical()
                .id_salt(("cb_folder_summaries_scroll", cb.sync_root_id))
                .max_height(150.0)
                .auto_shrink([false, true])
                .show_rows(ui, row_h, cb.folder_summaries.len(), |ui, row_range| {
                    for grp in &cb.folder_summaries[row_range] {
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(format!("• {}", bidi_cached(&grp.folder_path)))
                                    .strong(),
                            );
                            ui.label(
                                egui::RichText::new(format!(
                                    "— {} file{} ({})",
                                    grp.file_count,
                                    if grp.file_count == 1 { "" } else { "s" },
                                    format_bytes(grp.total_bytes as i64)
                                ))
                                .color(palette.text_muted),
                            );
                        });
                    }
                });
            ui.add_space(4.0);
        }

        // Collapsible sample missing file paths
        if !cb.sample_paths.is_empty() {
            let header = if cb.detected_file_deletes > cb.sample_paths.len() {
                format!(
                    "Sample missing files (showing {} of {})",
                    cb.sample_paths.len(),
                    cb.detected_file_deletes
                )
            } else {
                format!("Missing files ({})", cb.sample_paths.len())
            };
            egui::CollapsingHeader::new(header)
                .id_salt(("cb_sample_files_header", cb.sync_root_id))
                .default_open(false)
                .show(ui, |ui| {
                    let sample_row_h = ui.text_style_height(&egui::TextStyle::Small) + 4.0;
                    egui::ScrollArea::vertical()
                        .id_salt(("cb_sample_files_scroll", cb.sync_root_id))
                        .max_height(180.0)
                        .auto_shrink([false, true])
                        .show_rows(ui, sample_row_h, cb.sample_paths.len(), |ui, row_range| {
                            for path in &cb.sample_paths[row_range] {
                                ui.label(
                                    egui::RichText::new(format!("• {}", bidi_cached(path)))
                                        .color(palette.text_muted)
                                        .small(),
                                );
                            }
                        });
                });
            ui.add_space(4.0);
        }

        ui.separator();
        ui.add_space(4.0);

        ui.label(
            egui::RichText::new("Choose how to proceed:")
                .strong()
                .color(palette.text_primary),
        );
        ui.add_space(4.0);

        if state.cb_action_in_flight_roots.contains(&cb.sync_root_id) {
            ui.horizontal(|ui| {
                throttled_activity_indicator(ui, palette);
                ui.label(
                    egui::RichText::new("Applying your choice (check Overview for live progress)...")
                        .color(palette.accent)
                        .strong(),
                );
            });
            return;
        }

        // Option 1: Confirm & Delete from Box Too (2-step confirmation)
        ui.horizontal_wrapped(|ui| {
            if state.is_cb_delete_armed_for(cb.sync_root_id, cb.detected_file_deletes) {
                let confirm_btn = egui::Button::new(
                    egui::RichText::new(format!(
                        "Yes, Delete All {} Files on Box",
                        cb.detected_file_deletes
                    ))
                    .color(egui::Color32::WHITE)
                    .strong(),
                )
                .fill(palette.danger_button_bg);
                if ui.add(confirm_btn).clicked() {
                    state.disarm_cb_delete_for(cb.sync_root_id);
                    state.cb_action_in_flight_roots.insert(cb.sync_root_id);
                    bridge.apply_recovery(RecoveryAction::ApproveCircuitBreakerDeletes {
                        sync_root_id: cb.sync_root_id,
                    });
                }
                if ui.button("Cancel").clicked() {
                    state.disarm_cb_delete_for(cb.sync_root_id);
                }
            } else {
                let arm_btn = egui::Button::new(
                    egui::RichText::new("Confirm & Delete from Box Too")
                        .color(palette.danger)
                        .strong(),
                );
                if ui.add(arm_btn).clicked() {
                    state.arm_cb_delete_for(cb.sync_root_id, cb.detected_file_deletes);
                }
            }
            ui.label(
                egui::RichText::new(
                    "Moves these missing files to Box Trash too (your normal 50-file protection stays active afterward).",
                )
                .color(palette.text_muted)
                .small(),
            );
        });
        ui.add_space(4.0);

        // Option 2: Restore Missing Files from Box
        ui.horizontal_wrapped(|ui| {
            if ui
                .add(primary_button(palette, "⬇ Restore Missing Files from Box"))
                .clicked()
            {
                state.disarm_cb_delete_for(cb.sync_root_id);
                state.cb_action_in_flight_roots.insert(cb.sync_root_id);
                bridge.apply_recovery(RecoveryAction::RestoreCircuitBreakerFiles {
                    sync_root_id: cb.sync_root_id,
                });
            }
            ui.label(
                egui::RichText::new(
                    "Re-downloads the missing files back onto this computer. Nothing is deleted on Box.",
                )
                .color(palette.text_muted)
                .small(),
            );
        });
        ui.add_space(4.0);

        // Option 3: Keep on Box (Skip Locally)
        ui.horizontal_wrapped(|ui| {
            if ui.button("⊘ Keep on Box (Skip on This PC)").clicked() {
                state.disarm_cb_delete_for(cb.sync_root_id);
                state.cb_action_in_flight_roots.insert(cb.sync_root_id);
                bridge.apply_recovery(RecoveryAction::SkipCircuitBreakerPaths {
                    sync_root_id: cb.sync_root_id,
                });
            }
            ui.label(
                egui::RichText::new(
                    "Leaves all files safe on Box and excludes the missing folder(s) from this computer.",
                )
                .color(palette.text_muted)
                .small(),
            );
        });
    });
}

#[cfg(test)]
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
