use crate::fonts::bidi_display;
use crate::ipc_bridge::{DirPickTarget, IpcBridge};
use crate::state::{
    describe_recommendation_reason, dir_has_non_ignored_entries, format_bytes,
    format_delta_size_bytes, format_delta_time_secs, format_elapsed_duration,
    validate_sync_path_no_root_overlap_for_mode, validate_sync_path_not_in_state_root,
    AdoptionDiffFilter, AdoptionModalState, AdoptionWizardStep, UiAppState,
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

    let mut keep_open = true;
    let mut close_now = false;
    let is_busy = modal.busy_label.is_some();

    egui::Window::new("Adopt Existing Local Folder (Zero-Transfer Link)")
        .id(egui::Id::new("openboxsync_adopt_wizard_modal"))
        .collapsible(false)
        .resizable(true)
        .default_size([840.0, 580.0])
        .min_size([640.0, 440.0])
        .open(&mut keep_open)
        .show(ctx, |ui| {
            // Step indicator header
            ui.horizontal_wrapped(|ui| {
                step_chip(
                    ui,
                    "1. Select & Dry-Run",
                    modal.step == AdoptionWizardStep::Configure,
                    modal.step != AdoptionWizardStep::Configure,
                );
                ui.weak("→");
                step_chip(
                    ui,
                    "2. Review Differences",
                    modal.step == AdoptionWizardStep::ReviewDiff,
                    modal.step == AdoptionWizardStep::PostAdoptSubfolders,
                );
                ui.weak("→");
                step_chip(
                    ui,
                    "3. Subfolder Disk Space",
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
                ui.colored_label(egui::Color32::from_rgb(239, 68, 68), err);
                ui.add_space(4.0);
            }

            match modal.step {
                AdoptionWizardStep::Configure => {
                    render_step_configure(ui, state, bridge, &mut modal, is_busy, &mut close_now);
                }
                AdoptionWizardStep::ReviewDiff => {
                    render_step_review(ui, bridge, &mut modal, is_busy, &mut close_now);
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

fn step_chip(ui: &mut egui::Ui, label: &str, active: bool, done: bool) {
    let color = if active {
        egui::Color32::from_rgb(56, 189, 248)
    } else if done {
        egui::Color32::from_rgb(34, 197, 94)
    } else {
        egui::Color32::from_rgb(148, 163, 184)
    };
    let text = if done {
        format!("✓ {label}")
    } else {
        label.to_string()
    };
    ui.colored_label(color, egui::RichText::new(text).strong());
}

fn render_step_configure(
    ui: &mut egui::Ui,
    state: &UiAppState,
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
                ui.add_enabled(
                    !is_busy,
                    egui::TextEdit::singleline(&mut modal.local_dir).desired_width(420.0),
                );
                if ui
                    .add_enabled(!is_busy, egui::Button::new("Browse..."))
                    .clicked()
                {
                    bridge.pick_directory(
                        DirPickTarget::AdoptLocalDir,
                        PathBuf::from(&modal.local_dir),
                    );
                }
            });
            ui.end_row();

            ui.label("Box Folder ID:");
            ui.horizontal(|ui| {
                ui.add_enabled(
                    !is_busy,
                    egui::TextEdit::singleline(&mut modal.box_folder_id).desired_width(140.0),
                )
                .on_hover_text(
                    "Use `0` for your entire Box root (\"All Files\"), or enter a specific Box folder ID.",
                );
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
                        "Active Two-Way (real-time inotify)",
                    );
                    ui.radio_value(
                        &mut modal.sync_mode,
                        SyncMode::LowFreqClone,
                        "Low-Freq Clone (24h / manual scan)",
                    );
                });
            });
            ui.end_row();
        });

    ui.add_space(6.0);
    ui.add_enabled(
        !is_busy,
        egui::Checkbox::new(
            &mut modal.exclude_absent_top_folders,
            "Only sync Box folders & subfolders already present on disk (exclude absent remote subdirectories, recommended)",
        ),
    )
    .on_hover_text(
        "When checked, any remote Box folder or nested subdirectory (at any depth) that does not exist in this local directory is automatically excluded via Selective Sync without crawling or downloading it.\n\nYou can re-include any excluded folder (or mount it Online-Only) later from the Folders tab.",
    );

    ui.add_space(8.0);

    // Live path validation & non-empty indicator
    let trimmed_dir = modal.local_dir.trim();
    let dir_path = Path::new(trimmed_dir);
    let path_check = validate_sync_path_not_in_state_root(trimmed_dir, state.paths.root())
        .and_then(|_| {
            if !dir_path.is_dir() {
                Err(format!(
                    "Directory `{}` does not exist on disk yet.",
                    dir_path.display()
                ))
            } else {
                Ok(())
            }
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

    match &path_check {
        Ok(()) => {
            if dir_has_non_ignored_entries(dir_path) {
                ui.colored_label(
                    egui::Color32::from_rgb(34, 197, 94),
                    "✓ Existing non-empty directory detected — ready for zero-transfer SHA-1 comparison.",
                );
            } else {
                ui.colored_label(
                    egui::Color32::from_rgb(245, 158, 11),
                    "Notice: This directory appears empty; adoption still works, or you can select it normally from Folders.",
                );
            }
        }
        Err(err) => {
            ui.colored_label(egui::Color32::from_rgb(239, 68, 68), err);
        }
    }

    let auth_ok = state
        .daemon_status
        .as_ref()
        .is_some_and(|s| s.auth_configured);
    if !auth_ok {
        ui.colored_label(
            egui::Color32::from_rgb(245, 158, 11),
            "Sign in with Box in Setup Wizard Step 2 before running an adoption scan.",
        );
    }

    ui.add_space(12.0);
    ui.separator();
    ui.horizontal(|ui| {
        let can_scan = !is_busy
            && auth_ok
            && path_check.is_ok()
            && !modal.box_folder_id.trim().is_empty();
        if ui
            .add_enabled(can_scan, egui::Button::new("Run Pre-Flight Dry-Run Scan"))
            .on_hover_text(
                "Strictly read-only scan: compares local files against Box metadata using size-gated SHA-1 verification without modifying disk, SQLite, or Box.",
            )
            .clicked()
        {
            modal.busy_label = Some("Starting pre-flight adoption scan...".to_string());
            modal.active_job_kind = Some(AdoptionJobKind::Scan);
            modal.active_job_id = None;
            modal.job_progress = None;
            modal.cancel_requested = false;
            modal.last_error = None;
            bridge.scan_adoption(
                modal.local_dir.trim().to_string(),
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
    bridge: &IpcBridge,
    modal: &mut AdoptionModalState,
    is_busy: bool,
    close_now: &mut bool,
) {
    let Some(preview) = modal.preview.clone() else {
        modal.step = AdoptionWizardStep::Configure;
        return;
    };

    // 1. Summary card
    ui.group(|ui| {
        ui.horizontal_wrapped(|ui| {
            let zero_total = preview.summary.exact_matches
                + preview.summary.case_rename_matches
                + preview.summary.moved_matches;
            ui.colored_label(
                egui::Color32::from_rgb(34, 197, 94),
                format!(
                    "✓ {} matched (0 B transfer, {} verified)",
                    zero_total,
                    format_bytes(preview.summary.zero_transfer_bytes_matched as i64)
                ),
            );
            ui.label("|");
            ui.colored_label(
                egui::Color32::from_rgb(245, 158, 11),
                format!("{} Modified", preview.summary.modified_items),
            );
            ui.label("|");
            ui.colored_label(
                egui::Color32::from_rgb(56, 189, 248),
                format!("{} Local Only", preview.summary.local_only_items),
            );
            ui.label("|");
            ui.colored_label(
                egui::Color32::from_rgb(168, 85, 247),
                format!("{} Cloud Only", preview.summary.cloud_only_items),
            );
            if preview.summary.excluded_top_folders > 0 {
                ui.label("|");
                ui.weak(format!(
                    "{} absent remote folder(s) excluded",
                    preview.summary.excluded_top_folders
                ))
                .on_hover_text(
                    "Remote Box folders & nested subdirectories not present on disk were excluded automatically and will not be downloaded. You can re-include them later in the Folders tab.",
                );
            }
        });
        if !preview.excluded_absent_top_folders.is_empty() {
            egui::CollapsingHeader::new(format!(
                "Excluded absent remote folders ({}) — skipped automatically (re-include anytime in Folders)",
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
                                "... and {} more absent remote folder(s)",
                                preview.excluded_absent_top_folders.len() - 50
                            ));
                        }
                    });
            });
        }
        if preview.exact_matches_omitted > 0 {
            ui.weak(format!(
                "Note: {} additional identical exact-match items are linked automatically at 0 B and omitted from this table for fast display.",
                preview.exact_matches_omitted
            ));
        }
        if preview.non_exact_items_omitted > 0 {
            ui.colored_label(
                egui::Color32::from_rgb(245, 158, 11),
                format!(
                    "Note: Showing the top {} priority difference items ({} additional items omitted from table display; your selected Policy Preset still applies to every item).",
                    preview.items.len(),
                    preview.non_exact_items_omitted
                ),
            );
        }
        if !preview.case_collisions.is_empty() {
            ui.colored_label(
                egui::Color32::from_rgb(245, 158, 11),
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
        ui.group(|ui| {
            ui.colored_label(
                egui::Color32::from_rgb(245, 158, 11),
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
                    render_adoption_item_row(ui, modal, item, is_busy);
                }
            });
    }

    // 6. Mass remote delete (>50 files) explicit confirmation guard
    let planned_remote_file_deletes = modal.count_planned_remote_file_deletes();
    if planned_remote_file_deletes > 50 {
        ui.add_space(4.0);
        ui.group(|ui| {
            ui.colored_label(
                egui::Color32::from_rgb(239, 68, 68),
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
            .add_enabled(!is_busy, egui::Button::new("← Back to Configure"))
            .clicked()
        {
            modal.step = AdoptionWizardStep::Configure;
            modal.last_error = None;
        }

        let can_execute = !is_busy && !modal.needs_mass_remote_delete_confirmation();
        if ui
            .add_enabled(can_execute, egui::Button::new("Execute Adoption"))
            .on_hover_text(
                "Applies your selected policy & overrides, links identical files at 0 B, writes the .openboxsync-root marker, and activates syncing.",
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
            bridge.execute_adoption(
                modal.local_dir.trim().to_string(),
                modal.box_folder_id.trim().to_string(),
                name_opt,
                modal.sync_mode,
                modal.local_override_path.clone(),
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
    modal: &mut AdoptionModalState,
    item: &AdoptionItem,
    is_busy: bool,
) {
    let current_action = modal.effective_action(item);
    let is_overridden = modal.overrides.contains_key(&item.item_key);

    ui.horizontal(|ui| {
        // Kind badge
        let (kind_short, kind_color) = match item.match_kind {
            AdoptionMatchKind::ExactMatch => ("Exact", egui::Color32::from_rgb(34, 197, 94)),
            AdoptionMatchKind::CaseRenameMatch => ("Case", egui::Color32::from_rgb(34, 197, 94)),
            AdoptionMatchKind::MovedMatch => ("Moved", egui::Color32::from_rgb(34, 197, 94)),
            AdoptionMatchKind::Modified => ("Modified", egui::Color32::from_rgb(245, 158, 11)),
            AdoptionMatchKind::LocalOnly => ("Local", egui::Color32::from_rgb(56, 189, 248)),
            AdoptionMatchKind::CloudOnly => ("Cloud", egui::Color32::from_rgb(168, 85, 247)),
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
                        format!("↳ Excluded (via {})", bidi_display(&anc_folder)),
                        egui::Color32::from_rgb(148, 163, 184),
                    ),
                    AdoptionAction::LeaveAlone => (
                        format!("↳ Left Alone (via {})", bidi_display(&anc_folder)),
                        egui::Color32::from_rgb(148, 163, 184),
                    ),
                    AdoptionAction::DeleteLocal => (
                        format!("↳ Delete Local (via {})", bidi_display(&anc_folder)),
                        egui::Color32::from_rgb(239, 68, 68),
                    ),
                    AdoptionAction::DeleteFromBox => (
                        format!("↳ Delete on Box (via {})", bidi_display(&anc_folder)),
                        egui::Color32::from_rgb(239, 68, 68),
                    ),
                    other => (
                        format!("↳ {} (via {})", other.label(), bidi_display(&anc_folder)),
                        egui::Color32::from_rgb(148, 163, 184),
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
                ui.colored_label(egui::Color32::from_rgb(239, 68, 68), "[0 B guard]")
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
    state: &UiAppState,
    bridge: &IpcBridge,
    modal: &mut AdoptionModalState,
    close_now: &mut bool,
) {
    let Some(report) = modal.completed_report.clone() else {
        *close_now = true;
        return;
    };

    let root_eff = effective_sync_root_path(&report.sync_root).to_path_buf();
    let fuse_available = state
        .system_info
        .as_ref()
        .map(|s| s.fuse_available)
        .unwrap_or(true);

    ui.group(|ui| {
        ui.colored_label(
            egui::Color32::from_rgb(34, 197, 94),
            format!(
                "✓ Adoption Complete — `{}` is now actively synced at {}",
                bidi_display(&report.sync_root.name),
                bidi_display(&root_eff.display().to_string())
            ),
        );
        ui.add_space(4.0);
        ui.label(format!(
            "Zero-transfer linked: {} • Case renames: {} • Local moves: {} • Remote moves: {}",
            report.adopted_matched,
            report.case_renames_applied,
            report.local_moves_applied,
            report.remote_moves_applied
        ));
        ui.label(format!(
            "Transfers: {} uploaded, {} downloaded, {} kept-both • Exclusions: {} left alone, {} cloud excluded, {} absent remote folders excluded",
            report.uploads,
            report.downloads,
            report.conflicts_kept_both,
            report.left_alone_excluded,
            report.cloud_excluded,
            report.absent_top_folders_excluded
        ));
        if report.read_only_preserved > 0 {
            ui.colored_label(
                egui::Color32::from_rgb(245, 158, 11),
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
        egui::ScrollArea::vertical()
            .id_salt("adopt_post_subfolders_scroll")
            .max_height(max_h)
            .show(ui, |ui| {
                for sf in &sorted {
                    let full_sub_path = root_eff.join(&sf.rel_path).display().to_string();
                    let already_converted = modal.converted_subfolders.contains(&full_sub_path)
                        || state.daemon_status.as_ref().is_some_and(|st| {
                            st.roots.iter().any(|r| {
                                r.sync_mode == SyncMode::OnlineOnly
                                    && r.effective_path == full_sub_path
                            })
                        });
                    let pending = modal.pending_subfolder_paths.contains(&full_sub_path);

                    ui.horizontal(|ui| {
                        ui.label(format!("📁 {}", bidi_display(&sf.rel_path)));
                        ui.weak(format!(
                            "Local: {} ({} file(s)) • Cloud: {}",
                            format_bytes(sf.local_bytes as i64),
                            sf.local_file_count,
                            format_bytes(sf.cloud_bytes as i64)
                        ));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if already_converted {
                                ui.colored_label(
                                    egui::Color32::from_rgb(34, 197, 94),
                                    "✓ Online-Only (0 B)",
                                );
                            } else if pending {
                                ui.spinner();
                                ui.weak("Converting...");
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
                                bridge.make_subtree_online_only(full_sub_path);
                            }
                        });
                    });
                    ui.separator();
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

    let mut keep_open = true;
    let mut close_now = false;

    egui::Window::new(format!(
        "Rename / Move Online-Only Folder `{}`",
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
            ui.colored_label(egui::Color32::from_rgb(239, 68, 68), err);
        }
        if let Some(ref err) = parent_err {
            ui.colored_label(egui::Color32::from_rgb(239, 68, 68), err);
        }
        if let Some(ref err) = modal.last_error {
            ui.colored_label(egui::Color32::from_rgb(239, 68, 68), err);
        }

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let can_submit = !modal.busy && name_err.is_none() && parent_err.is_none();
            if ui
                .add_enabled(can_submit, egui::Button::new("Apply Rename / Move"))
                .clicked()
            {
                modal.busy = true;
                modal.last_error = None;
                let parent_opt = if modal.move_parent {
                    Some(modal.new_parent_path.trim().to_string())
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
                ui.spinner();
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
            egui::ScrollArea::vertical()
                .id_salt("subtree_dirty_paths_scroll")
                .max_height(160.0)
                .show(ui, |ui| {
                    for p in modal.dirty_paths.iter().take(50) {
                        ui.monospace(bidi_display(p).as_ref());
                    }
                    if modal.dirty_paths.len() > 50 {
                        ui.weak(format!("... and {} more file(s)", modal.dirty_paths.len() - 50));
                    }
                });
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
        state.subtree_dirty_modal = None;
    }
}
