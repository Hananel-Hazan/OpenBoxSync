use crate::ipc_bridge::IpcBridge;
use crate::state::{format_bytes, UiAppState};
use openboxsync_core::ipc::ConflictResolutionDto;

pub fn render(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    ui.horizontal(|ui| {
        ui.heading("Large-File Conflicts (>= 500 MB)");
        if ui.button("Refresh").clicked() {
            bridge.refresh_conflicts();
        }
    });
    ui.label("Large conflicts pause before transferring gigabytes. Choose how to resolve each item:");
    ui.separator();

    if state.conflicts.is_empty() {
        ui.colored_label(
            egui::Color32::from_rgb(34, 197, 94),
            "No large-file conflicts awaiting resolution.",
        );
        return;
    }

    let conflicts = state.conflicts.clone();
    egui::ScrollArea::vertical().show(ui, |ui| {
        for c in conflicts {
            ui.group(|ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.strong(&c.rel_path);
                    ui.monospace(format!("({})", format_bytes(c.size)));
                    ui.monospace(format!("Box ID: {}", c.box_id));
                    ui.monospace(format!("Root #{}", c.sync_root_id));
                });
                ui.horizontal(|ui| {
                    if ui.button("Keep Local (Delta Upload)").clicked() {
                        bridge.resolve_conflict(c.box_id.clone(), ConflictResolutionDto::KeepLocal);
                    }
                    if ui.button("Keep Box (Resumable Download)").clicked() {
                        bridge.resolve_conflict(c.box_id.clone(), ConflictResolutionDto::KeepBox);
                    }
                    if ui.button("Keep Both (Conflicted Copy)").clicked() {
                        bridge.resolve_conflict(c.box_id.clone(), ConflictResolutionDto::KeepBoth);
                    }
                });
            });
            ui.add_space(4.0);
        }
    });
}
