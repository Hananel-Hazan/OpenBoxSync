//! Settings cards for:
//! 1. **Export / Import Profile** (versioned non-secret settings portability with dry-run preview),
//! 2. **Export Diagnostic Report** (one-click privacy-scrubbed `.zip` bundle with optional
//!    path-free performance telemetry).

use crate::ipc_bridge::IpcBridge;
use crate::state::{expand_tilde_ui_path, UiAppState};
use crate::theme::{
    callout_frame, card_frame, muted_text, primary_button, section_title, status_pill,
    throttled_activity_indicator, Tone,
};
use openboxsync_core::ipc::{ConfigImportIssueSeverity, ConfigImportRootAction};
use std::path::PathBuf;

pub fn render_settings_ops_cards(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    let density = state.density();
    ui.add_space(density.section_gap());
    render_profile_portability_card(ui, state, bridge);
    ui.add_space(density.section_gap());
    render_diagnostic_bundle_card(ui, state, bridge);
}

fn render_profile_portability_card(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    let palette = state.palette();
    let density = state.density();
    let real_home = state.real_user_home_path();

    card_frame(palette, density).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            section_title(ui, density, "Export / Import Profile");
            if state.ops_tools_ui.profile_busy {
                throttled_activity_indicator(ui, palette);
            }
        });
        muted_text(
            ui,
            palette,
            "Save or move your preferences, ignore rules, and sync folder setup to another computer. Passwords, Box tokens, and machine IDs are never exported.",
        );
        ui.add_space(density.row_gap());

        // Export row
        ui.horizontal_wrapped(|ui| {
            ui.strong("Export to:");
            ui.add(
                egui::TextEdit::singleline(&mut state.ops_tools_ui.profile_export_path)
                    .desired_width((ui.available_width() - 230.0).clamp(200.0, 420.0)),
            );
            let export_path = expand_tilde_ui_path(
                state.ops_tools_ui.profile_export_path.trim(),
                real_home.as_deref(),
            );
            if ui
                .add_enabled(
                    !state.ops_tools_ui.profile_busy && !export_path.is_empty(),
                    egui::Button::new("Export Profile"),
                )
                .clicked()
            {
                state.ops_tools_ui.profile_busy = true;
                state.ops_tools_ui.profile_feedback = None;
                bridge.export_config_profile(PathBuf::from(export_path));
            }
        });

        ui.add_space(density.row_gap());
        ui.separator();
        ui.add_space(density.row_gap());

        // Import row (always validates dry-run first!)
        ui.horizontal_wrapped(|ui| {
            ui.strong("Import from:");
            ui.add(
                egui::TextEdit::singleline(&mut state.ops_tools_ui.profile_import_path)
                    .desired_width((ui.available_width() - 280.0).clamp(180.0, 400.0)),
            );
            let import_path = expand_tilde_ui_path(
                state.ops_tools_ui.profile_import_path.trim(),
                real_home.as_deref(),
            );
            if ui
                .add_enabled(
                    !state.ops_tools_ui.profile_busy && !import_path.is_empty(),
                    egui::Button::new("Validate (Dry Run)"),
                )
                .clicked()
            {
                state.ops_tools_ui.profile_busy = true;
                state.ops_tools_ui.profile_feedback = None;
                bridge.dry_run_import_config_profile(
                    PathBuf::from(import_path),
                    state.ops_tools_ui.profile_import_include_roots,
                );
            }
        });
        ui.checkbox(
            &mut state.ops_tools_ui.profile_import_include_roots,
            "Include sync folder definitions and exclusions (uncheck to import preferences only)",
        );

        if let Some((ok, ref msg)) = state.ops_tools_ui.profile_feedback.clone() {
            ui.add_space(6.0);
            let tone = if ok { Tone::Success } else { Tone::Danger };
            callout_frame(palette, density, tone).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(msg);
            });
        }

        if let Some((src_path, snap, report)) = state.ops_tools_ui.profile_dry_run_preview.clone() {
            ui.add_space(density.row_gap());
            let tone = if report.valid {
                Tone::Info
            } else {
                Tone::Danger
            };
            callout_frame(palette, density, tone).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    status_pill(
                        ui,
                        palette,
                        if report.valid {
                            Tone::Success
                        } else {
                            Tone::Danger
                        },
                        if report.valid {
                            "✔ Validation Passed"
                        } else {
                            "✖ Validation Failed"
                        },
                    );
                    muted_text(
                        ui,
                        palette,
                        format!(
                            "Profile v{} (from v{}) • {}",
                            report.snapshot_version, report.source_app_version, src_path
                        ),
                    );
                });
                ui.add_space(4.0);
                if !report.preferences_changed.is_empty() {
                    ui.strong(format!(
                        "Preference changes ({}):",
                        report.preferences_changed.len()
                    ));
                    for ch in report.preferences_changed.iter().take(12) {
                        ui.label(egui::RichText::new(format!("• {ch}")).small());
                    }
                }
                if report.include_roots && !report.root_plans.is_empty() {
                    ui.add_space(4.0);
                    ui.strong(format!("Sync folders ({}):", report.root_plans.len()));
                    for rp in report.root_plans.iter().take(12) {
                        let tag = match rp.action {
                            ConfigImportRootAction::CreateNew => "Create",
                            ConfigImportRootAction::UpdateExisting { .. } => "Update",
                            ConfigImportRootAction::SkippedConflict => "Conflict",
                        };
                        ui.label(
                            egui::RichText::new(format!(
                                "• [{tag}] {} ({:?}) -> {}",
                                rp.name, rp.sync_mode, rp.effective_local_path
                            ))
                            .small(),
                        );
                    }
                }
                if !report.issues.is_empty() {
                    ui.add_space(4.0);
                    for issue in report.issues.iter().take(12) {
                        let color = match issue.severity {
                            ConfigImportIssueSeverity::Error => palette.danger,
                            ConfigImportIssueSeverity::Warning => palette.warning,
                        };
                        ui.colored_label(color, format!("• {}", issue.message));
                    }
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(
                            report.valid && !state.ops_tools_ui.profile_busy,
                            primary_button(palette, "Apply Imported Profile"),
                        )
                        .clicked()
                    {
                        state.ops_tools_ui.profile_busy = true;
                        state.ops_tools_ui.profile_feedback = None;
                        bridge.apply_imported_config_profile(snap, report.include_roots);
                    }
                    if ui.button("Cancel").clicked() {
                        state.ops_tools_ui.profile_dry_run_preview = None;
                    }
                });
            });
        }
    });
}

fn render_diagnostic_bundle_card(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    let palette = state.palette();
    let density = state.density();
    let real_home = state.real_user_home_path();

    card_frame(palette, density).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            section_title(ui, density, "Export Diagnostic Report");
            if state.ops_tools_ui.diag_busy {
                throttled_activity_indicator(ui, palette);
            }
        });
        muted_text(
            ui,
            palette,
            "Creates a shareable .zip report with logs, database health, and sync status. Automatically removes all tokens, passwords, emails, signed links, and private file names.",
        );
        ui.add_space(density.row_gap());

        ui.horizontal_wrapped(|ui| {
            ui.strong("Save .zip to:");
            ui.add(
                egui::TextEdit::singleline(&mut state.ops_tools_ui.diag_export_path)
                    .desired_width((ui.available_width() - 260.0).clamp(200.0, 420.0)),
            );
            let out_path = expand_tilde_ui_path(
                state.ops_tools_ui.diag_export_path.trim(),
                real_home.as_deref(),
            );
            if ui
                .add_enabled(
                    !state.ops_tools_ui.diag_busy && !out_path.is_empty(),
                    primary_button(palette, "Export Diagnostic Report"),
                )
                .clicked()
            {
                state.ops_tools_ui.diag_busy = true;
                state.ops_tools_ui.diag_feedback = None;
                bridge.export_diagnostic_bundle(
                    PathBuf::from(out_path),
                    state.ops_tools_ui.diag_include_perf,
                );
            }
        });
        ui.checkbox(
            &mut state.ops_tools_ui.diag_include_perf,
            "Include path-free performance counters (queue depths, cache usage, table row counts)",
        );

        if let Some((ok, ref msg)) = state.ops_tools_ui.diag_feedback.clone() {
            ui.add_space(6.0);
            let tone = if ok { Tone::Success } else { Tone::Danger };
            callout_frame(palette, density, tone).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(msg);
            });
        }
    });
}
