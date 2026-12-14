use crate::fonts::bidi_display;
use crate::ipc_bridge::IpcBridge;
use crate::state::{format_bytes, UiAppState};
use crate::theme::{
    card_frame, muted_text, primary_button, section_title, status_pill,
    throttled_activity_indicator, Tone,
};
use openboxsync_core::ipc::ConflictResolutionDto;

pub fn render_conflicts_body(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    let palette = state.palette();
    let density = state.density();
    let show_tech = state.show_technical();

    ui.horizontal_wrapped(|ui| {
        muted_text(
            ui,
            palette,
            "When a large file (500 MB or more) changes on both this computer and Box, OpenBoxSync pauses and asks which copy to keep.",
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.small_button("↻ Refresh").clicked() {
                bridge.refresh_conflicts();
            }
        });
    });
    ui.add_space(density.row_gap());

    if state.conflicts.is_empty() {
        card_frame(palette, density).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                status_pill(ui, palette, Tone::Success, "✔ All clear");
                ui.label(
                    egui::RichText::new("No large-file conflicts need your attention.").strong(),
                );
            });
        });
        return;
    }

    let conflicts = state.conflicts.clone();
    for (idx, c) in conflicts.into_iter().enumerate() {
        if idx > 0 {
            ui.add_space(density.row_gap());
        }
        card_frame(palette, density).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                section_title(ui, density, &format!("📄 {}", bidi_display(&c.rel_path)));
                status_pill(ui, palette, Tone::Warning, format_bytes(c.size));
                if show_tech {
                    ui.label(
                        egui::RichText::new(format!(
                            "Box ID: {} • Root #{}",
                            c.box_id, c.sync_root_id
                        ))
                        .color(palette.text_muted)
                        .small()
                        .monospace(),
                    );
                }
            });
            ui.add_space(density.row_gap());
            let is_resolving = state.resolving_conflict_ids.contains(&c.box_id);
            ui.horizontal_wrapped(|ui| {
                ui.add_enabled_ui(!is_resolving, |ui| {
                    if ui
                        .add(primary_button(palette, "Keep Both Copies"))
                        .on_hover_text(
                            "Safest option: saves your local copy under a separate conflicted-copy name and keeps Box's version too.",
                        )
                        .clicked()
                    {
                        state.resolving_conflict_ids.insert(c.box_id.clone());
                        bridge.resolve_conflict(c.box_id.clone(), ConflictResolutionDto::KeepBoth);
                    }
                    if ui
                        .button("Use My Computer's Version")
                        .on_hover_text(
                            "Uploads your local file to replace the version currently on Box.",
                        )
                        .clicked()
                    {
                        state.resolving_conflict_ids.insert(c.box_id.clone());
                        bridge.resolve_conflict(c.box_id.clone(), ConflictResolutionDto::KeepLocal);
                    }
                    if ui
                        .button("Use Box's Version")
                        .on_hover_text("Downloads Box's latest version to replace your local file.")
                        .clicked()
                    {
                        state.resolving_conflict_ids.insert(c.box_id.clone());
                        bridge.resolve_conflict(c.box_id.clone(), ConflictResolutionDto::KeepBox);
                    }
                });
                if is_resolving {
                    throttled_activity_indicator(ui, palette);
                    muted_text(ui, palette, "Transferring large file with Box...");
                }
            });
        });
    }
}
