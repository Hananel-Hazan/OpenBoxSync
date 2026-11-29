use crate::ipc_bridge::{DirPickTarget, IpcBridge};
use crate::state::{describe_recovery_issue, validate_sync_path_not_in_state_root, UiAppState};
use openboxsync_core::ipc::{DaemonPhase, RecoveryAction};
use openboxsync_core::startup::RecoveryIssue;
use std::path::PathBuf;

pub fn render(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    ui.horizontal(|ui| {
        ui.heading("Safety Recovery & Circuit Breaker");
        if ui.button("Re-check All Safety Rules").clicked() {
            bridge.apply_recovery(RecoveryAction::Revalidate);
        }
    });
    ui.separator();

    let status_opt = state.daemon_status.clone();
    let Some(status) = status_opt else {
        ui.label("Waiting for daemon status...");
        return;
    };

    if status.phase == DaemonPhase::Error && status.paused {
        ui.group(|ui| {
            ui.colored_label(
                egui::Color32::from_rgb(239, 68, 68),
                "Syncing Paused by Safety Circuit Breaker",
            );
            if let Some(ref err) = status.last_error {
                ui.label(err);
            }
            if ui
                .button("Acknowledge & Clear Circuit Breaker (Resume)")
                .clicked()
            {
                bridge.apply_recovery(RecoveryAction::ClearCircuitBreakerAndResume);
            }
        });
        ui.add_space(6.0);
    }

    if status.recovery_issues.is_empty() {
        ui.colored_label(
            egui::Color32::from_rgb(34, 197, 94),
            "All startup safety checks passed (machine ID, mounts, and .openboxsync-root markers).",
        );
    } else {
        for issue in &status.recovery_issues {
            let (title, detail) = describe_recovery_issue(issue);
            ui.group(|ui| {
                ui.colored_label(egui::Color32::from_rgb(245, 158, 11), title);
                ui.label(detail);
                ui.add_space(4.0);

                match issue {
                    RecoveryIssue::MachineIdChanged { .. } => {
                        if ui.button("Trust This Machine & Resume").clicked() {
                            bridge.apply_recovery(RecoveryAction::AcceptNewMachineId);
                        }
                    }
                    RecoveryIssue::SyncRootMissing { root_id, path }
                    | RecoveryIssue::SyncRootUnmounted { root_id, path, .. } => {
                        let entry = state
                            .relink_inputs
                            .entry(*root_id)
                            .or_insert_with(|| path.display().to_string());
                        ui.horizontal(|ui| {
                            ui.label("Relink Path:");
                            ui.add(egui::TextEdit::singleline(entry).desired_width(340.0));
                            if ui.button("Browse...").clicked() {
                                bridge.pick_directory(
                                    DirPickTarget::RecoveryRelink(*root_id),
                                    PathBuf::from(entry.as_str()),
                                );
                            }
                        });
                        let check = validate_sync_path_not_in_state_root(entry, state.paths.root());
                        if let Err(ref err) = check {
                            ui.colored_label(egui::Color32::from_rgb(239, 68, 68), err);
                        }
                        ui.horizontal(|ui| {
                            if ui.button("Re-check Mounts").clicked() {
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
                            if ui.button("Disable This Root").clicked() {
                                bridge.apply_recovery(RecoveryAction::DisableRoot {
                                    root_id: *root_id,
                                });
                            }
                        });
                    }
                    RecoveryIssue::RootMarkerMissing { root_id, .. }
                    | RecoveryIssue::RootMarkerCorrupted { root_id, .. }
                    | RecoveryIssue::RootMarkerMismatch { root_id, .. } => {
                        ui.horizontal(|ui| {
                            if ui
                                .button("Recreate / Adopt .openboxsync-root Marker")
                                .clicked()
                            {
                                bridge.apply_recovery(RecoveryAction::RecreateRootMarker {
                                    root_id: *root_id,
                                });
                            }
                            if ui.button("Disable This Root").clicked() {
                                bridge.apply_recovery(RecoveryAction::DisableRoot {
                                    root_id: *root_id,
                                });
                            }
                        });
                    }
                    RecoveryIssue::DbIntegrityFailed(_) => {
                        ui.label("Inspect state.sqlite inside .AppImage.home before resuming.");
                    }
                }
            });
            ui.add_space(4.0);
        }
    }

    ui.add_space(8.0);
    ui.horizontal(|ui| {
        ui.strong("Recent Activity Log (capped at 1,000 rows)");
        if ui.button("Refresh Activity").clicked() {
            bridge.refresh_activity();
        }
    });
    ui.separator();

    egui::ScrollArea::vertical()
        .max_height(200.0)
        .show(ui, |ui| {
            if state.activity.is_empty() {
                ui.weak("No activity entries recorded yet.");
            } else {
                for entry in &state.activity {
                    ui.horizontal_wrapped(|ui| {
                        ui.monospace(&entry.created_at);
                        ui.strong(format!("[{:?}]", entry.level));
                        ui.label(&entry.category);
                        ui.label(&entry.message);
                    });
                }
            }
        });
}
