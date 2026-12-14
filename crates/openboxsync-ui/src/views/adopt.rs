use crate::fonts::{bidi_cached, bidi_display};
use crate::ipc_bridge::{DirPickTarget, IpcBridge, StatusActionSpec};
use crate::state::{
    describe_recommendation_reason, format_bytes, format_delta_size_bytes, format_delta_time_secs,
    format_elapsed_duration, path_action_key, validate_sync_path_no_root_overlap_for_mode,
    validate_sync_path_not_in_state_root, AdoptionDiffFilter, AdoptionModalState,
    AdoptionWizardStep, UiAppState,
};
use crate::theme::{
    callout_frame, friendly_sync_mode_label, friendly_sync_mode_tooltip, primary_button,
    throttled_activity_indicator, ThemePalette, Tone,
};
use openboxsync_core::adopt::{
    AdoptionAction, AdoptionItem, AdoptionJobKind, AdoptionJobPhase, AdoptionMatchKind,
    AdoptionPolicyPreset,
};
use openboxsync_core::db::{ItemType, SyncMode};
use openboxsync_core::startup::effective_sync_root_path;
use std::path::{Path, PathBuf};

pub fn render(ctx: &egui::Context, state: &mut UiAppState, bridge: &IpcBridge) {
    render_adoption_wizard_modal(ctx, state, bridge);
    render_rename_online_only_modal(ctx, state, bridge);
    render_subtree_dirty_modal(ctx, state, bridge);
}

fn render_adoption_wizard_modal(ctx: &egui::Context, state: &mut UiAppState, bridge: &IpcBridge) {
    let Some(mut modal) = state.adoption_modal.clone() else {
        return;
    };

    let palette = state.palette();
    let mut keep_open = true;
    let mut close_now = false;
    let is_busy = modal.busy_label.is_some();

    egui::Window::new("Link Existing Local Folder")
        .id(egui::Id::new("openboxsync_adopt_wizard_modal"))
        .collapsible(false)
        .resizable(true)
        .default_size([860.0, 600.0])
        .min_size([640.0, 440.0])
        .open(&mut keep_open)
        .show(ctx, |ui| {
            // Step indicator header
            ui.horizontal_wrapped(|ui| {
                step_chip(
                    ui,
                    palette,
                    "1. Choose Folder & Compare",
                    modal.step == AdoptionWizardStep::Configure,
                    modal.step != AdoptionWizardStep::Configure,
                );
                ui.weak("->");
                step_chip(
                    ui,
                    palette,
                    "2. Review Differences",
                    modal.step == AdoptionWizardStep::ReviewDiff,
                    modal.step == AdoptionWizardStep::PostAdoptSubfolders,
                );
                ui.weak("->");
                step_chip(
                    ui,
                    palette,
                    "3. Save Disk Space",
                    modal.step == AdoptionWizardStep::PostAdoptSubfolders,
                    false,
                );
            });
            ui.separator();

            if let Some(busy) = modal.busy_label.clone() {
                render_adoption_progress_card(ui, bridge, &mut modal, &busy);
                ui.add_space(4.0);
            }
            if let Some(ref err) = modal.last_error {
                ui.colored_label(palette.danger, err);
                ui.add_space(4.0);
            }

            match modal.step {
                AdoptionWizardStep::Configure => {
                    render_step_configure(ui, state, bridge, &mut modal, is_busy, &mut close_now);
                }
                AdoptionWizardStep::ReviewDiff => {
                    render_step_review(ui, state, bridge, &mut modal, is_busy, &mut close_now);
                }
                AdoptionWizardStep::PostAdoptSubfolders => {
                    render_step_post_adopt(ui, state, bridge, &mut modal, &mut close_now);
                }
            }
        });

    if !keep_open || close_now {
        let is_executing = is_busy && modal.active_job_kind == Some(AdoptionJobKind::Execute);
        if !is_executing {
            if is_busy && modal.active_job_kind == Some(AdoptionJobKind::Scan) {
                bridge.cancel_active_adoption_scan(modal.active_job_id.clone());
            } else if let Some(job_id) = modal.completed_scan_job_id.clone() {
                bridge.discard_adoption_preview(job_id);
            }
            state.adoption_modal = None;
        }
    } else if state.adoption_modal.is_some() {
        state.adoption_modal = Some(modal);
    }
}

fn render_adoption_progress_card(
    ui: &mut egui::Ui,
    bridge: &IpcBridge,
    modal: &mut AdoptionModalState,
    busy_label: &str,
) {
    ui.group(|ui| {
        let elapsed_str = modal
            .job_progress
            .as_ref()
            .map(|p| format_elapsed_duration(p.elapsed_secs))
            .unwrap_or_else(|| "0s".to_string());
        let phase_title = modal
            .job_progress
            .as_ref()
            .map(|p| p.phase.label())
            .unwrap_or("Working");

        ui.horizontal(|ui| {
            ui.strong(format!("⏳ {phase_title}"));
            ui.weak(format!("({elapsed_str} elapsed)"));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if modal.active_job_kind == Some(AdoptionJobKind::Scan) {
                    let can_cancel = !modal.cancel_requested;
                    let btn_label = if modal.cancel_requested {
                        "Cancelling..."
                    } else {
                        "Cancel Scan"
                    };
                    if ui
                        .add_enabled(can_cancel, egui::Button::new(btn_label).small())
                        .clicked()
                    {
                        modal.cancel_requested = true;
                        bridge.cancel_active_adoption_scan(modal.active_job_id.clone());
                    }
                }
            });
        });

        ui.label(busy_label);

        if let Some(ref prog) = modal.job_progress {
            match prog.phase {
                AdoptionJobPhase::ScanningLocal => {
                    ui.weak(format!(
                        "Local: {} folder(s) • {} item(s) • {}",
                        prog.local_dirs_scanned,
                        prog.local_entries_found,
                        format_bytes(prog.local_bytes_found as i64)
                    ));
                }
                AdoptionJobPhase::FetchingRemote => {
                    let total_seen = prog.remote_folders_scanned + prog.remote_folders_queued;
                    if total_seen > 0 {
                        let frac = (prog.remote_folders_scanned as f32 / total_seen as f32)
                            .clamp(0.0, 1.0);
                        ui.add(
                            egui::ProgressBar::new(frac)
                                .text(format!(
                                    "{} / {} known Box folder(s) • {} item(s)",
                                    prog.remote_folders_scanned,
                                    total_seen,
                                    prog.remote_entries_found
                                ))
                                .animate(false),
                        );
                    }
                    ui.weak(format!(
                        "Local snapshot: {} item(s) ({}) • Box folders remaining in queue: {}",
                        prog.local_entries_found,
                        format_bytes(prog.local_bytes_found as i64),
                        prog.remote_folders_queued
                    ));
                }
                AdoptionJobPhase::HashingFiles => {
                    let frac = if prog.bytes_to_hash > 0 {
                        (prog.bytes_hashed as f64 / prog.bytes_to_hash as f64).clamp(0.0, 1.0)
                            as f32
                    } else if prog.files_to_hash > 0 {
                        (prog.files_hashed as f32 / prog.files_to_hash as f32).clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    ui.add(
                        egui::ProgressBar::new(frac)
                            .text(format!(
                                "{} / {} files • {} / {}",
                                prog.files_hashed,
                                prog.files_to_hash,
                                format_bytes(prog.bytes_hashed as i64),
                                format_bytes(prog.bytes_to_hash as i64)
                            ))
                            .animate(false),
                    );
                }
                AdoptionJobPhase::Executing if prog.items_to_apply > 0 => {
                    let frac =
                        (prog.items_applied as f32 / prog.items_to_apply as f32).clamp(0.0, 1.0);
                    ui.add(
                        egui::ProgressBar::new(frac)
                            .text(format!(
                                "{} / {} items applied",
                                prog.items_applied, prog.items_to_apply
                            ))
                            .animate(false),
                    );
                }
                _ => {}
            }

            if let Some(ref cur) = prog.current_path {
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(format!("Current: {}", bidi_display(cur)))
                            .small()
                            .weak(),
                    )
                    .truncate(),
                );
            }
        }
    });
}

fn step_chip(ui: &mut egui::Ui, palette: ThemePalette, label: &str, active: bool, done: bool) {
    let color = if active {
        palette.accent_text
    } else if done {
        palette.success
    } else {
        palette.text_muted
    };
    let text = if done {
        format!("✔ {label}")
    } else {
        label.to_string()
    };
    ui.colored_label(color, egui::RichText::new(text).strong());
}

fn render_step_configure(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    modal: &mut AdoptionModalState,
    is_busy: bool,
    close_now: &mut bool,
) {
    ui.label(
        "Link an existing local Box directory (e.g. migrated from Windows Box Sync / Box Drive or an existing ~/Box backup) in place. \
         The pre-flight dry-run scan is strictly read-only: zero files are uploaded, downloaded, modified, or deleted until you review and confirm.",
    );
    ui.add_space(8.0);

    egui::Grid::new("adopt_configure_grid")
        .num_columns(2)
        .spacing([12.0, 8.0])
        .show(ui, |ui| {
            ui.label("Local Directory:");
            ui.horizontal(|ui| {
                let dir_resp = ui.add_enabled(
                    !is_busy,
                    egui::TextEdit::singleline(&mut modal.local_dir).desired_width(420.0),
                );
                if dir_resp.changed() {
                    modal.invalidate_preview_on_config_change();
                }
                if ui
                    .add_enabled(!is_busy, egui::Button::new("Browse..."))
                    .clicked()
                {
                    let expanded = state.expand_ui_path(&modal.local_dir);
                    bridge.pick_directory(DirPickTarget::AdoptLocalDir, PathBuf::from(expanded));
                }
            });
            ui.end_row();

            ui.label("Box Folder ID:");
            ui.horizontal(|ui| {
                let box_resp = ui.add_enabled(
                    !is_busy,
                    egui::TextEdit::singleline(&mut modal.box_folder_id).desired_width(140.0),
                )
                .on_hover_text(
                    "Use `0` for your entire Box root (\"All Files\"), or enter a specific Box folder ID.",
                );
                if box_resp.changed() {
                    modal.invalidate_preview_on_config_change();
                }
                ui.label("Friendly Name:");
                ui.add_enabled(
                    !is_busy,
                    egui::TextEdit::singleline(&mut modal.root_name).desired_width(180.0),
                );
            });
            ui.end_row();

            ui.label("Sync Mode:");
            ui.horizontal_wrapped(|ui| {
                ui.add_enabled_ui(!is_busy, |ui| {
                    ui.radio_value(
                        &mut modal.sync_mode,
                        SyncMode::ActiveTwoWay,
                        friendly_sync_mode_label(SyncMode::ActiveTwoWay),
                    )
                    .on_hover_text(friendly_sync_mode_tooltip(SyncMode::ActiveTwoWay));
                    ui.radio_value(
                        &mut modal.sync_mode,
                        SyncMode::LowFreqClone,
                        friendly_sync_mode_label(SyncMode::LowFreqClone),
                    )
                    .on_hover_text(friendly_sync_mode_tooltip(SyncMode::LowFreqClone));
                });
            });
            ui.end_row();
        });

    ui.add_space(6.0);
    let opt_resp = ui
        .add_enabled(
            !is_busy,
            egui::Checkbox::new(
                &mut modal.exclude_absent_top_folders,
                "Only sync Box folders already on this computer (skip remote-only folders, recommended)",
            ),
        )
        .on_hover_text(
            "Any Box folder that isn't already on disk will be skipped automatically instead of downloaded. You can add it later anytime from My Folders.",
        );
    if opt_resp.changed() {
        modal.invalidate_preview_on_config_change();
    }

    ui.add_space(8.0);
    let palette = state.palette();

    // Live path validation & non-empty indicator
    let expanded_dir = state.expand_ui_path(modal.local_dir.trim());
    let trimmed_dir = expanded_dir.trim();
    let dir_path = Path::new(trimmed_dir);
    let dir_probe = state.probe_dir_cached(bridge, dir_path);
    let path_check = validate_sync_path_not_in_state_root(trimmed_dir, state.paths.root())
        .and_then(|_| match dir_probe {
            Some((false, _)) => Err(format!(
                "Directory `{}` does not exist on disk yet.",
                dir_path.display()
            )),
            _ => Ok(()),
        })
        .and_then(|_| {
            let roots = state
                .daemon_status
                .as_ref()
                .map(|s| s.roots.as_slice())
                .unwrap_or(&[]);
            validate_sync_path_no_root_overlap_for_mode(
                trimmed_dir,
                modal.sync_mode,
                roots,
                None,
                Some(modal.box_folder_id.trim()),
            )
        });

    match (&path_check, dir_probe) {
        (Ok(()), None) => {
            ui.horizontal(|ui| {
                throttled_activity_indicator(ui, palette);
                ui.weak("Checking local folder...");
            });
        }
        (Ok(()), Some((true, true))) => {
            ui.colored_label(
                palette.success,
                "✔ Existing folder found — ready to compare safely without modifying any files.",
            );
        }
        (Ok(()), Some((true, false))) => {
            ui.colored_label(
                palette.warning,
                "Notice: This folder looks empty; you can still continue, or add folders directly from My Folders.",
            );
        }
        (Err(err), _) => {
            ui.colored_label(palette.danger, err);
        }
        (Ok(()), Some((false, _))) => {}
    }

    let auth_ok = state
        .daemon_status
        .as_ref()
        .is_some_and(|s| s.auth_configured);
    if !auth_ok {
        ui.colored_label(
            palette.warning,
            "Sign in with Box in Setup Wizard Step 2 before comparing folders.",
        );
    }

    ui.add_space(12.0);
    ui.separator();
    ui.horizontal(|ui| {
        let can_scan = !is_busy
            && auth_ok
            && path_check.is_ok()
            && matches!(dir_probe, Some((true, _)))
            && !modal.box_folder_id.trim().is_empty();
        if ui
            .add_enabled(can_scan, primary_button(palette, "Compare Folder with Box"))
            .on_hover_text(
                "Strictly read-only preview: checks which files match Box without uploading, downloading, or deleting anything yet.",
            )
            .clicked()
        {
            modal.busy_label = Some("Starting pre-flight adoption scan...".to_string());
            modal.active_job_kind = Some(AdoptionJobKind::Scan);
            modal.active_job_id = None;
            modal.job_progress = None;
            modal.cancel_requested = false;
            modal.last_error = None;
            modal.local_dir = trimmed_dir.to_string();
            bridge.scan_adoption(
                trimmed_dir.to_string(),
                modal.box_folder_id.trim().to_string(),
                modal.scan_options(),
            );
        }
        let close_btn_label = if is_busy && modal.active_job_kind == Some(AdoptionJobKind::Scan) {
            "Cancel & Close"
        } else {
            "Cancel"
        };
        if ui
            .add_enabled(
                !is_busy || modal.active_job_kind == Some(AdoptionJobKind::Scan),
                egui::Button::new(close_btn_label),
            )
            .clicked()
        {
            *close_now = true;
        }
    });
}

fn render_step_review(
    ui: &mut egui::Ui,
    state: &UiAppState,
    bridge: &IpcBridge,
    modal: &mut AdoptionModalState,
    is_busy: bool,
    close_now: &mut bool,
) {
    if !modal.preview_matches_current_inputs() {
        modal.invalidate_preview_on_config_change();
        modal.step = AdoptionWizardStep::Configure;
        return;
    }
    let Some(preview) = modal.preview.clone() else {
        modal.step = AdoptionWizardStep::Configure;
        return;
    };
    let palette = state.palette();
    let density = state.density();

    egui::ScrollArea::vertical()
        .id_salt("adopt_step2_outer_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            render_step_review_inner(
                ui, state, bridge, modal, &preview, palette, density, is_busy, close_now,
            );
        });
}

#[allow(clippy::too_many_arguments)]
fn render_step_review_inner(
    ui: &mut egui::Ui,
    state: &UiAppState,
    bridge: &IpcBridge,
    modal: &mut AdoptionModalState,
    preview: &openboxsync_core::adopt::AdoptionPreview,
    palette: ThemePalette,
    density: crate::theme::UiDensity,
    is_busy: bool,
    close_now: &mut bool,
) {
    // 1. Summary card
    ui.group(|ui| {
        ui.horizontal_wrapped(|ui| {
            let zero_total = preview.summary.exact_matches
                + preview.summary.case_rename_matches
                + preview.summary.moved_matches;
            ui.colored_label(
                palette.success,
                format!(
                    "✔ {} matched (0 B transfer, {} verified)",
                    zero_total,
                    format_bytes(preview.summary.zero_transfer_bytes_matched as i64)
                ),
            );
            ui.label("|");
            ui.colored_label(
                palette.warning,
                format!("{} Modified", preview.summary.modified_items),
            );
            ui.label("|");
            ui.colored_label(
                palette.accent_text,
                format!("{} Local Only", preview.summary.local_only_items),
            );
            ui.label("|");
            ui.colored_label(
                palette.purple,
                format!("{} Cloud Only", preview.summary.cloud_only_items),
            );
            if preview.summary.excluded_top_folders > 0 {
                ui.label("|");
                ui.weak(format!(
                    "{} absent remote folder(s) excluded",
                    preview.summary.excluded_top_folders
                ))
                .on_hover_text(
                    "Remote Box folders & nested subdirectories not present on disk were excluded automatically and will not be downloaded. You can re-include them later in My Folders.",
                );
            }
        });
        if !preview.excluded_absent_top_folders.is_empty() {
            egui::CollapsingHeader::new(format!(
                "Skipped remote-only folders ({}) — click to view (re-include anytime in My Folders)",
                preview.excluded_absent_top_folders.len()
            ))
            .id_salt("adopt_excluded_absent_folders_list")
            .default_open(false)
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("adopt_excluded_absent_folders_scroll")
                    .max_height(90.0)
                    .show(ui, |ui| {
                        for folder in preview.excluded_absent_top_folders.iter().take(50) {
                            ui.monospace(format!("📁 {}", bidi_display(&folder.rel_path)));
                        }
                        if preview.excluded_absent_top_folders.len() > 50 {
                            ui.weak(format!(
                                "... and {} more remote-only folder(s)",
                                preview.excluded_absent_top_folders.len() - 50
                            ));
                        }
                    });
            });
        }
        if preview.exact_matches_omitted > 0 {
            ui.weak(format!(
                "Note: {} additional identical files link automatically with 0 B transfer and are hidden here for speed.",
                preview.exact_matches_omitted
            ));
        }
        if preview.non_exact_items_omitted > 0 {
            ui.colored_label(
                palette.warning,
                format!(
                    "Note: Showing the top {} priority difference items ({} additional items omitted from display; your chosen Policy still applies to every item).",
                    preview.items.len(),
                    preview.non_exact_items_omitted
                ),
            );
        }
        if !preview.case_collisions.is_empty() {
            ui.colored_label(
                palette.warning,
                format!(
                    "⚠ {} local case-only sibling collision(s) detected and skipped safely.",
                    preview.case_collisions.len()
                ),
            );
        }
    });

    // 2. Bulk copy timestamp reset warning banner
    if preview.bulk_copy_anomaly.detected {
        ui.add_space(4.0);
        callout_frame(palette, density, Tone::Warning).show(ui, |ui| {
            ui.colored_label(
                palette.warning,
                format!(
                    "⚠ Bulk Copy Timestamp Reset Detected ({}/{} identical files have a newer local timestamp than Box)",
                    preview.bulk_copy_anomaly.local_newer_identical_files,
                    preview.bulk_copy_anomaly.identical_files_checked
                ),
            );
            ui.label(
                "Local modification times appear to have been reset (e.g. `cp -r` or archive extraction). \
                 Smart Recommended automatically defaults Modified files to Keep Both so newer cloud edits are not overwritten.",
            );
        });
    }

    ui.add_space(4.0);

    // 3. One-click policy presets
    ui.horizontal_wrapped(|ui| {
        ui.strong("Policy Preset:");
        for (preset, tip) in [
            (
                AdoptionPolicyPreset::SmartRecommended,
                "Uses SHA-1 zero-transfer links, smart timestamp comparison with ±2s tolerance, 0-byte truncation guard, and bulk-copy anomaly protection.",
            ),
            (
                AdoptionPolicyPreset::CloudAuthoritative,
                "Prefers Box versions on conflicts, leaves Local-Only items untouched (excluded), and downloads Cloud-Only items.",
            ),
            (
                AdoptionPolicyPreset::LocalAuthoritative,
                "Prefers local versions on conflicts (preserving Box file IDs via If-Match), uploads Local-Only items, and downloads Cloud-Only items.",
            ),
            (
                AdoptionPolicyPreset::SafeKeepBoth,
                "Never overwrites either side: keeps both copies on every Modified file, uploads Local-Only, and downloads Cloud-Only.",
            ),
        ] {
            let selected = modal.selected_preset == preset;
            if ui
                .add_enabled(
                    !is_busy,
                    egui::SelectableLabel::new(selected, preset.label()),
                )
                .on_hover_text(tip)
                .clicked()
            {
                modal.apply_preset(preset);
            }
        }
        if !modal.overrides.is_empty() {
            ui.weak(format!("({} custom override(s))", modal.overrides.len()));
            if ui
                .add_enabled(!is_busy, egui::Button::new("Reset Overrides").small())
                .clicked()
            {
                modal.overrides.clear();
                modal.confirm_mass_remote_delete = false;
            }
        }
    });

    if preview.summary.cloud_only_items > 0 {
        let mut excl_cloud = modal.exclude_all_cloud_only;
        if ui
            .add_enabled(
                !is_busy,
                egui::Checkbox::new(
                    &mut excl_cloud,
                    "Exclude all remaining Cloud-Only items (only sync files already present on disk)",
                ),
            )
            .on_hover_text(
                "Skips downloading Cloud-Only items inside synced directories unless you explicitly override an item or folder to Download from Box.",
            )
            .changed()
        {
            modal.set_exclude_all_cloud_only(excl_cloud);
        }
    }

    if !preview.subfolder_summaries.is_empty() {
        egui::CollapsingHeader::new(format!(
            "Head Folders in Scope ({}) — uncheck any folder to skip it and all files inside it",
            preview.subfolder_summaries.len()
        ))
        .id_salt("adopt_head_folders_scope")
        .default_open(preview.subfolder_summaries.len() <= 12)
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                for sf in &preview.subfolder_summaries {
                    let is_skipped = modal.is_top_folder_skipped(&sf.rel_path, sf.exists_locally);
                    let mut include = !is_skipped;
                    let tip = format!(
                        "{}\nLocal: {} ({} file(s)) • Cloud: {} ({} file(s))\n\nUncheck to skip this entire directory and every file/subfolder underneath it without selecting individual files.",
                        sf.rel_path,
                        format_bytes(sf.local_bytes as i64),
                        sf.local_file_count,
                        format_bytes(sf.cloud_bytes as i64),
                        sf.cloud_file_count
                    );
                    if ui
                        .add_enabled(
                            !is_busy,
                            egui::Checkbox::new(
                                &mut include,
                                format!("📁 {}", bidi_display(&sf.rel_path)),
                            ),
                        )
                        .on_hover_text(tip)
                        .changed()
                    {
                        modal.set_top_folder_skipped(&sf.rel_path, sf.exists_locally, !include);
                    }
                }
            });
        });
    }

    // Live effective plan counts
    let counts = modal.plan_summary_counts();
    ui.weak(format!(
        "Planned execution: {} link (0 B) • {} upload • {} download • {} keep both • {} leave alone / exclude • {} local delete • {} Box delete",
        counts.zero_transfer_links,
        counts.uploads,
        counts.downloads,
        counts.keep_both,
        counts.left_alone_or_excluded,
        counts.local_deletes,
        counts.remote_deletes
    ));

    ui.add_space(4.0);

    // 4. Filter bar + search
    ui.horizontal_wrapped(|ui| {
        ui.label("Filter:");
        for f in [
            AdoptionDiffFilter::DifferencesOnly,
            AdoptionDiffFilter::All,
            AdoptionDiffFilter::Modified,
            AdoptionDiffFilter::LocalOnly,
            AdoptionDiffFilter::CloudOnly,
            AdoptionDiffFilter::ZeroTransfer,
        ] {
            ui.selectable_value(&mut modal.filter, f, f.label());
        }
        ui.separator();
        ui.label("Search:");
        ui.add(
            egui::TextEdit::singleline(&mut modal.search_query)
                .hint_text("Filter by path...")
                .desired_width(180.0),
        );
    });

    ui.separator();

    // 5. Scrollable per-item review list (virtualized via `show_rows`)
    let query_lower = modal.search_query.trim().to_lowercase();
    let filtered_items: Vec<&AdoptionItem> = preview
        .items
        .iter()
        .filter(|it| {
            modal.filter.matches(it.match_kind)
                && (query_lower.is_empty()
                    || it.item_key.to_lowercase().contains(&query_lower)
                    || it
                        .local
                        .as_ref()
                        .is_some_and(|l| l.rel_path.to_lowercase().contains(&query_lower)))
        })
        .collect();

    if filtered_items.is_empty() {
        ui.add_space(8.0);
        ui.label("No items match the current filter.");
        ui.add_space(8.0);
    } else {
        let row_height = 28.0;
        let max_h = (ui.available_height() - 105.0).clamp(160.0, 340.0);
        egui::ScrollArea::vertical()
            .id_salt("adopt_review_diff_scroll")
            .max_height(max_h)
            .auto_shrink([false, false])
            .show_rows(ui, row_height, filtered_items.len(), |ui, row_range| {
                for idx in row_range {
                    let item = filtered_items[idx];
                    render_adoption_item_row(ui, palette, modal, item, is_busy);
                }
            });
    }

    // 6. Mass remote delete (>50 files) explicit confirmation guard
    let planned_remote_file_deletes = modal.count_planned_remote_file_deletes();
    if planned_remote_file_deletes > 50 {
        ui.add_space(4.0);
        callout_frame(palette, density, Tone::Danger).show(ui, |ui| {
            ui.colored_label(
                palette.danger,
                format!(
                    "⚠ Safety Guard: This plan will delete {planned_remote_file_deletes} files from Box (exceeds 50-file threshold)."
                ),
            );
            ui.add_enabled(
                !is_busy,
                egui::Checkbox::new(
                    &mut modal.confirm_mass_remote_delete,
                    format!(
                        "I confirm deleting {planned_remote_file_deletes} cloud-only file(s) from Box."
                    ),
                ),
            );
        });
    }

    ui.add_space(6.0);
    ui.separator();
    ui.horizontal(|ui| {
        if ui
            .add_enabled(!is_busy, egui::Button::new("<- Back"))
            .clicked()
        {
            modal.step = AdoptionWizardStep::Configure;
            modal.last_error = None;
        }

        let can_execute = !is_busy && !modal.needs_mass_remote_delete_confirmation();
        if ui
            .add_enabled(can_execute, primary_button(palette, "Link Folder & Start Syncing"))
            .on_hover_text(
                "Applies your chosen actions, links identical files without transferring them, and starts syncing.",
            )
            .clicked()
        {
            modal.busy_label = Some("Starting folder adoption execution...".to_string());
            modal.active_job_kind = Some(AdoptionJobKind::Execute);
            modal.active_job_id = None;
            modal.job_progress = None;
            modal.cancel_requested = false;
            modal.last_error = None;
            let name_opt = if modal.root_name.trim().is_empty() {
                None
            } else {
                Some(modal.root_name.trim().to_string())
            };
            let preview_local_str = preview.local_dir.display().to_string();
            let bound_override = modal
                .local_override_path
                .as_ref()
                .filter(|ov| Path::new(state.expand_ui_path(ov).trim()) == preview.local_dir)
                .map(|_| preview_local_str.clone());
            bridge.execute_adoption(
                preview_local_str,
                preview.box_folder_id.clone(),
                name_opt,
                modal.sync_mode,
                bound_override,
                modal.scan_options(),
                modal.build_plan(),
                true,
            );
        }

        if ui
            .add_enabled(!is_busy, egui::Button::new("Cancel"))
            .clicked()
        {
            *close_now = true;
        }
    });
}

fn render_adoption_item_row(
    ui: &mut egui::Ui,
    palette: ThemePalette,
    modal: &mut AdoptionModalState,
    item: &AdoptionItem,
    is_busy: bool,
) {
    let current_action = modal.effective_action(item);
    let is_overridden = modal.overrides.contains_key(&item.item_key);

    ui.horizontal(|ui| {
        // Kind badge
        let (kind_short, kind_color) = match item.match_kind {
            AdoptionMatchKind::ExactMatch => ("Exact", palette.success),
            AdoptionMatchKind::CaseRenameMatch => ("Case", palette.success),
            AdoptionMatchKind::MovedMatch => ("Moved", palette.success),
            AdoptionMatchKind::Modified => ("Modified", palette.warning),
            AdoptionMatchKind::LocalOnly => ("Local", palette.accent_text),
            AdoptionMatchKind::CloudOnly => ("Cloud", palette.purple),
        };
        ui.colored_label(kind_color, format!("[{kind_short}]"))
            .on_hover_text(item.match_kind.label());

        // Path display
        let icon = if item.item_type == ItemType::Folder {
            "📁"
        } else {
            "📄"
        };
        let path_label = match (&item.local, &item.remote) {
            (Some(l), Some(r)) if l.rel_path != r.rel_path => {
                format!(
                    "{icon} {} -> {}",
                    bidi_display(&l.rel_path),
                    bidi_display(&r.rel_path)
                )
            }
            _ => format!("{icon} {}", bidi_display(&item.item_key)),
        };
        ui.add(egui::Label::new(path_label).truncate())
            .on_hover_text(build_item_detail_tooltip(item));

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if let Some((anc_folder, inherited_act)) = modal.inherited_blocking_ancestor(item) {
                let (pill_text, pill_color) = match inherited_act {
                    AdoptionAction::Exclude => (
                        format!("-> Excluded (via {})", bidi_display(&anc_folder)),
                        palette.text_muted,
                    ),
                    AdoptionAction::LeaveAlone => (
                        format!("-> Left Alone (via {})", bidi_display(&anc_folder)),
                        palette.text_muted,
                    ),
                    AdoptionAction::DeleteLocal => (
                        format!("-> Delete Local (via {})", bidi_display(&anc_folder)),
                        palette.danger,
                    ),
                    AdoptionAction::DeleteFromBox => (
                        format!("-> Delete on Box (via {})", bidi_display(&anc_folder)),
                        palette.danger,
                    ),
                    other => (
                        format!("-> {} (via {})", other.label(), bidi_display(&anc_folder)),
                        palette.text_muted,
                    ),
                };
                ui.add(egui::Label::new(egui::RichText::new(pill_text).color(pill_color)).truncate())
                    .on_hover_text(format!(
                        "Automatically follows parent folder `{anc_folder}` ({}).\nYou do not need to select individual files underneath it. Change `{anc_folder}` if you want to sync items inside this folder.",
                        inherited_act.label()
                    ));
            } else {
                // Action selector ComboBox
                let valid = item.match_kind.valid_actions();
                let mut chosen = current_action;
                ui.add_enabled_ui(!is_busy, |ui| {
                    egui::ComboBox::from_id_salt(("adopt_action", &item.item_key))
                        .width(175.0)
                        .selected_text(if is_overridden {
                            format!("* {}", chosen.label())
                        } else {
                            chosen.label().to_string()
                        })
                        .show_ui(ui, |ui| {
                            for &act in valid {
                                let label = if act == item.recommended_action {
                                    format!("{} ★", act.label())
                                } else {
                                    act.label().to_string()
                                };
                                ui.selectable_value(&mut chosen, act, label);
                            }
                        });
                });
                if chosen != current_action {
                    modal.set_override(item, chosen);
                }
            }

            // Recommended hint pill & delta summary
            let rec_tip = describe_recommendation_reason(item.recommendation_reason);
            if item.zero_byte_truncation_guard_triggered {
                ui.colored_label(palette.danger, "[0 B guard]")
                    .on_hover_text(rec_tip);
            } else if item.match_kind == AdoptionMatchKind::Modified {
                let delta_str = format!(
                    "{} • {}",
                    format_delta_size_bytes(item.delta_size_bytes),
                    format_delta_time_secs(item.delta_time_secs)
                );
                ui.weak(delta_str).on_hover_text(rec_tip);
            } else if let Some(ref l) = item.local {
                if l.item_type == ItemType::File {
                    ui.weak(format_bytes(l.size as i64)).on_hover_text(rec_tip);
                }
            } else if let Some(ref r) = item.remote {
                if r.item_type == ItemType::File {
                    ui.weak(format_bytes(r.size as i64)).on_hover_text(rec_tip);
                }
            }
        });
    });
}

fn build_item_detail_tooltip(item: &AdoptionItem) -> String {
    let mut lines = vec![
        format!("Item: {}", item.item_key),
        format!("Status: {}", item.match_kind.label()),
    ];
    if let Some(ref l) = item.local {
        lines.push(format!(
            "Local: {} ({})",
            l.rel_path,
            format_bytes(l.size as i64)
        ));
    }
    if let Some(ref r) = item.remote {
        lines.push(format!(
            "Box: {} ({}, Box ID {})",
            r.rel_path,
            format_bytes(r.size as i64),
            r.box_id
        ));
    }
    if item.delta_time_secs.is_some() || item.delta_size_bytes.is_some() {
        lines.push(format!(
            "Delta: {} | {}",
            format_delta_size_bytes(item.delta_size_bytes),
            format_delta_time_secs(item.delta_time_secs)
        ));
    }
    lines.push(format!(
        "Recommended: {} — {}",
        item.recommended_action.label(),
        describe_recommendation_reason(item.recommendation_reason)
    ));
    lines.join("\n")
}

fn render_step_post_adopt(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    modal: &mut AdoptionModalState,
    close_now: &mut bool,
) {
    let Some(report) = modal.completed_report.clone() else {
        *close_now = true;
        return;
    };

    let palette = state.palette();
    let root_eff = effective_sync_root_path(&report.sync_root).to_path_buf();
    let fuse_available = state
        .system_info
        .as_ref()
        .map(|s| s.fuse_available)
        .unwrap_or(true);

    ui.group(|ui| {
        ui.colored_label(
            palette.success,
            format!(
                "✔ Folder Linked — \"{}\" is now syncing at {}",
                bidi_display(&report.sync_root.name),
                bidi_display(&root_eff.display().to_string())
            ),
        );
        ui.add_space(4.0);
        ui.label(format!(
            "Matched without re-transferring: {} • Case renames: {} • Local moves: {} • Remote moves: {}",
            report.adopted_matched,
            report.case_renames_applied,
            report.local_moves_applied,
            report.remote_moves_applied
        ));
        ui.label(format!(
            "Transfers: {} uploaded, {} downloaded, {} kept both • Skipped: {} local, {} cloud, {} remote-only folders",
            report.uploads,
            report.downloads,
            report.conflicts_kept_both,
            report.left_alone_excluded,
            report.cloud_excluded,
            report.absent_top_folders_excluded
        ));
        if report.read_only_preserved > 0 {
            ui.colored_label(
                palette.warning,
                format!(
                    "Read-only safety: {} local edit(s) in read-only Box folders were preserved cleanly on disk.",
                    report.read_only_preserved
                ),
            );
        }
    });

    ui.add_space(8.0);
    ui.strong(
        "Optional: Free Local Disk Space by Converting Heavy Subfolders to Online-Only (0 B)",
    );
    ui.label(
        "Keep working folders natively offline on disk while converting heavy archives or media subfolders into 0 B on-demand FUSE mounts:",
    );
    ui.add_space(4.0);

    if report.subfolder_summaries.is_empty() {
        ui.weak("No top-level synced subfolders with local files to convert.");
    } else {
        let mut sorted = report.subfolder_summaries.clone();
        sorted.sort_by(|a, b| {
            b.local_bytes
                .cmp(&a.local_bytes)
                .then_with(|| a.rel_path.cmp(&b.rel_path))
        });

        let max_h = (ui.available_height() - 75.0).clamp(120.0, 280.0);
        let row_h = (ui.text_style_height(&egui::TextStyle::Body) + 12.0).max(26.0);
        egui::ScrollArea::vertical()
            .id_salt("adopt_post_subfolders_scroll")
            .max_height(max_h)
            .auto_shrink([false, true])
            .show_rows(ui, row_h, sorted.len(), |ui, row_range| {
                for sf in &sorted[row_range] {
                    let full_sub_path = root_eff.join(&sf.rel_path).display().to_string();
                    let already_converted = modal.converted_subfolders.contains(&full_sub_path)
                        || state.daemon_status.as_ref().is_some_and(|st| {
                            st.roots.iter().any(|r| {
                                r.sync_mode == SyncMode::OnlineOnly
                                    && r.effective_path == full_sub_path
                            })
                        });
                    let sub_key = path_action_key(&full_sub_path);
                    let active_label = state
                        .action_queue
                        .active_for_target(&sub_key)
                        .map(|j| match j.state {
                            crate::state::StatusActionState::Queued => "Queued...",
                            _ => "↻ Converting...",
                        });
                    let pending = modal.pending_subfolder_paths.contains(&full_sub_path)
                        || active_label.is_some();

                    ui.horizontal(|ui| {
                        ui.label(format!("📁 {}", bidi_cached(&sf.rel_path)));
                        ui.weak(format!(
                            "Local: {} ({} file(s)) • Cloud: {}",
                            format_bytes(sf.local_bytes as i64),
                            sf.local_file_count,
                            format_bytes(sf.cloud_bytes as i64)
                        ));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if already_converted {
                                ui.colored_label(palette.success, "✔ Online-Only (0 B)");
                            } else if pending {
                                ui.weak(active_label.unwrap_or("↻ Converting..."));
                            } else if ui
                                .add_enabled(
                                    fuse_available,
                                    egui::Button::new("Make Online-Only (0 B)").small(),
                                )
                                .on_hover_text(if fuse_available {
                                    "Verifies zero unsynced edits, frees clean local copies, and mounts this subfolder on demand at 0 B."
                                } else {
                                    "Requires /dev/fuse + fusermount3 (`fuse3` package) on the host."
                                })
                                .clicked()
                            {
                                modal.pending_subfolder_paths.insert(full_sub_path.clone());
                                state.enqueue_status_action(
                                    bridge,
                                    sub_key,
                                    sf.rel_path.clone(),
                                    "Make Online-Only",
                                    "Online-Only",
                                    StatusActionSpec::MakeSubtreeOnlineOnly {
                                        path: full_sub_path,
                                    },
                                );
                            }
                        });
                    });
                }
            });
    }

    ui.add_space(8.0);
    ui.horizontal(|ui| {
        if ui.button("Done").clicked() {
            *close_now = true;
        }
    });
}

fn render_rename_online_only_modal(
    ctx: &egui::Context,
    state: &mut UiAppState,
    bridge: &IpcBridge,
) {
    let Some(mut modal) = state.rename_online_only_modal.clone() else {
        return;
    };

    let palette = state.palette();
    let mut keep_open = true;
    let mut close_now = false;

    egui::Window::new(format!(
        "Rename / Move Online-Only Folder — {}",
        bidi_display(&modal.current_name)
    ))
    .id(egui::Id::new("openboxsync_rename_online_only_modal"))
    .collapsible(false)
    .resizable(false)
    .open(&mut keep_open)
    .show(ctx, |ui| {
        ui.label(
            "Renames or moves this Online-Only FUSE folder atomically: unmounts cleanly, updates Box, renames the mountpoint & parent exclusions, and remounts.",
        );
        ui.add_space(6.0);
        ui.label(format!(
            "Current path: {}",
            bidi_display(&modal.current_path)
        ));
        ui.add_space(4.0);

        ui.horizontal(|ui| {
            ui.label("New folder name:");
            ui.add_enabled(
                !modal.busy,
                egui::TextEdit::singleline(&mut modal.new_name).desired_width(280.0),
            );
        });

        ui.add_enabled(
            !modal.busy,
            egui::Checkbox::new(
                &mut modal.move_parent,
                "Also move to a different parent directory",
            ),
        );
        if modal.move_parent {
            ui.horizontal(|ui| {
                ui.label("Destination parent:");
                ui.add_enabled(
                    !modal.busy,
                    egui::TextEdit::singleline(&mut modal.new_parent_path).desired_width(300.0),
                );
                if ui
                    .add_enabled(!modal.busy, egui::Button::new("Browse..."))
                    .clicked()
                {
                    bridge.pick_directory(
                        DirPickTarget::RenameOnlineOnlyParent,
                        PathBuf::from(&modal.new_parent_path),
                    );
                }
            });
        }

        let clean_name = modal.new_name.trim();
        let name_err = if clean_name.is_empty()
            || clean_name == "."
            || clean_name == ".."
            || clean_name.contains('/')
            || clean_name.contains('\\')
        {
            Some("Enter a valid folder name without slashes.")
        } else {
            None
        };
        let parent_err = if modal.move_parent {
            validate_sync_path_not_in_state_root(&modal.new_parent_path, state.paths.root()).err()
        } else {
            None
        };

        if let Some(err) = name_err {
            ui.colored_label(palette.danger, err);
        }
        if let Some(ref err) = parent_err {
            ui.colored_label(palette.danger, err);
        }
        if let Some(ref err) = modal.last_error {
            ui.colored_label(palette.danger, err);
        }

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let can_submit = !modal.busy && name_err.is_none() && parent_err.is_none();
            if ui
                .add_enabled(can_submit, primary_button(palette, "Apply Rename / Move"))
                .clicked()
            {
                modal.busy = true;
                modal.last_error = None;
                let parent_opt = if modal.move_parent {
                    Some(state.expand_ui_path(modal.new_parent_path.trim()))
                } else {
                    None
                };
                bridge.rename_online_only_root(
                    modal.root_id.to_string(),
                    clean_name.to_string(),
                    parent_opt,
                );
            }
            if modal.busy {
                throttled_activity_indicator(ui, palette);
                ui.label("Updating Box & remounting...");
            }
            if ui
                .add_enabled(!modal.busy, egui::Button::new("Cancel"))
                .clicked()
            {
                close_now = true;
            }
        });
    });

    if !keep_open || close_now {
        if !modal.busy {
            state.rename_online_only_modal = None;
        }
    } else if state.rename_online_only_modal.is_some() {
        state.rename_online_only_modal = Some(modal);
    }
}

fn render_subtree_dirty_modal(ctx: &egui::Context, state: &mut UiAppState, bridge: &IpcBridge) {
    let Some(modal) = state.subtree_dirty_modal.clone() else {
        return;
    };

    let remaining_queued = state.subtree_dirty_modal_queue.len();
    let mut keep_open = true;
    let mut close_now = false;
    let action_title = if modal.is_restore {
        "Cannot Restore to Local Sync Yet"
    } else {
        "Cannot Convert to Online-Only Yet"
    };

    egui::Window::new(action_title)
        .id(egui::Id::new("openboxsync_subtree_dirty_modal"))
        .collapsible(false)
        .resizable(true)
        .open(&mut keep_open)
        .show(ctx, |ui| {
            ui.label(format!(
                "`{}` has {} unsynced file(s). Sync or resolve these local edits first so nothing is lost:",
                bidi_display(&modal.rel_path_prefix),
                modal.dirty_paths.len()
            ));
            ui.weak(bidi_display(&modal.path).as_ref());
            ui.add_space(4.0);
            let row_h = ui.text_style_height(&egui::TextStyle::Monospace) + 4.0;
            egui::ScrollArea::vertical()
                .id_salt("subtree_dirty_paths_scroll")
                .max_height(160.0)
                .auto_shrink([false, true])
                .show_rows(ui, row_h, modal.dirty_paths.len(), |ui, row_range| {
                    for p in &modal.dirty_paths[row_range] {
                        ui.monospace(bidi_cached(p).as_ref());
                    }
                });
            if remaining_queued > 0 {
                ui.add_space(4.0);
                ui.weak(format!(
                    "{remaining_queued} more folder{} also waiting for your review after this one.",
                    if remaining_queued == 1 { "" } else { "s" }
                ));
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Sync Now").clicked() {
                    bridge.sync_now(None);
                    close_now = true;
                }
                if ui.button("Close").clicked() {
                    close_now = true;
                }
            });
        });

    if !keep_open || close_now {
        state.close_subtree_dirty_modal();
    }
}
