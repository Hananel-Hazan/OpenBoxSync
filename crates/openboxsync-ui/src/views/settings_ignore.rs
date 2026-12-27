//! Settings card for **Ignored Files, Presets & Heavy/Noisy Folder Advisor**:
//! - One-click ignore profile bundles and built-in presets,
//! - Global and per-folder ignore rules plus live `.boxignore` editing,
//! - Interactive path/draft rule tester and noisy/heavy folder advisor.

use crate::fonts::{bidi_cached, bidi_display};
use crate::ipc_bridge::{IpcBridge, StatusActionSpec};
use crate::state::{format_bytes, path_action_key, IgnorePatternBuilderKind, UiAppState};
use crate::theme::{
    callout_frame, card_frame, muted_text, primary_button, section_title, status_pill, Tone,
};
use openboxsync_core::db::SyncMode;
use openboxsync_core::ipc::IgnoreRuleMutation;

pub fn render_ignore_rules_and_advisor_card(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
) {
    let palette = state.palette();
    let density = state.density();
    let daemon_connected = state.daemon_status.is_some();

    if daemon_connected
        && state.ignore_ui.snapshot.is_none()
        && !state.ignore_ui.busy
        && state.ignore_ui.load_error.is_none()
    {
        state.ignore_ui.busy = true;
        bridge.refresh_ignore_rules();
    }

    card_frame(palette, density).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            section_title(ui, density, "Ignored Files & Noisy Folder Advisor");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(
                        daemon_connected && !state.ignore_ui.busy,
                        egui::Button::new("Refresh").small(),
                    )
                    .clicked()
                {
                    state.ignore_ui.load_error = None;
                    state.ignore_ui.busy = true;
                    bridge.refresh_ignore_rules();
                    if state.ignore_ui.advisor.is_some() {
                        state.ignore_ui.advisor_in_flight = true;
                        bridge.analyze_noisy_folders(state.ignore_ui.advisor_root_id, 20);
                    }
                }
            });
        });
        muted_text(
            ui,
            palette,
            "Skip build outputs, caches, or temporary files without touching your data. Adding an ignore rule never deletes files on this computer or on Box — it simply stops tracking and syncing matching items.",
        );
        ui.add_space(density.row_gap());

        let Some(snap) = state.ignore_ui.snapshot.clone() else {
            if !daemon_connected {
                muted_text(
                    ui,
                    palette,
                    "Start the background sync service to view and edit ignore rules.",
                );
            } else if let Some(err) = state.ignore_ui.load_error.clone() {
                callout_frame(palette, density, Tone::Danger).show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(
                            palette.danger,
                            format!("Could not load ignore rules: {err}"),
                        );
                        if ui.small_button("Retry").clicked() {
                            state.ignore_ui.load_error = None;
                            state.ignore_ui.busy = true;
                            bridge.refresh_ignore_rules();
                        }
                    });
                });
            } else {
                muted_text(ui, palette, "Loading ignore rules...");
            }
            return;
        };

        // 1. One-Click Quick Profile Bundles (Keep Config, Skip Reinstallable Bloat)
        if !snap.profile_bundles.is_empty() {
            ui.strong("Quick Profile Bundles (Keep Config, Skip Reinstallable Bloat)");
            ui.add_space(2.0);
            ui.horizontal_wrapped(|ui| {
                for bundle in &snap.profile_bundles {
                    let btn_label = if bundle.all_enabled {
                        format!("{} (Active)", bundle.label)
                    } else {
                        bundle.label.clone()
                    };
                    if ui
                        .add_enabled(
                            daemon_connected && !state.ignore_ui.busy && !bundle.all_enabled,
                            egui::Button::new(btn_label),
                        )
                        .on_hover_text(&bundle.description)
                        .clicked()
                    {
                        state.ignore_ui.busy = true;
                        bridge.update_ignore_rules(IgnoreRuleMutation::ApplyProfileBundle {
                            bundle: bundle.id,
                        });
                    }
                }
            });
            ui.add_space(density.row_gap());
        }

        // 2. Individual Ignore Preset Packs
        ui.strong("Individual Ignore Presets");
        ui.add_space(2.0);
        for preset in &snap.presets {
            let mut enabled = preset.enabled;
            let hover = format!(
                "{}\n\nPatterns: {}",
                preset.description,
                preset.patterns.join(", ")
            );
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        daemon_connected && !state.ignore_ui.busy,
                        egui::Checkbox::new(&mut enabled, &preset.label),
                    )
                    .on_hover_text(&hover)
                    .changed()
                {
                    state.ignore_ui.busy = true;
                    bridge.update_ignore_rules(IgnoreRuleMutation::SetPreset {
                        preset: preset.id,
                        enabled,
                    });
                }
                muted_text(ui, palette, &preset.description);
            });
        }

        ui.add_space(density.row_gap());
        ui.separator();
        ui.add_space(density.row_gap());

        // 2. Structured Add Rule + Live Pre-Save Match Preview
        ui.strong("Add Custom Ignore Rule");
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            let scope_label = match state.ignore_ui.scope_root_id {
                None => "All Synced Folders (Global)".to_string(),
                Some(rid) => snap
                    .per_root_rules
                    .iter()
                    .find(|r| r.root_id == rid)
                    .map(|r| format!("Folder: {}", bidi_display(&r.root_name)))
                    .unwrap_or_else(|| format!("Folder #{rid}")),
            };
            egui::ComboBox::from_id_salt("ignore_scope_combo")
                .selected_text(scope_label)
                .width(210.0)
                .show_ui(ui, |ui| {
                    if ui
                        .selectable_label(
                            state.ignore_ui.scope_root_id.is_none(),
                            "All Synced Folders (Global)",
                        )
                        .clicked()
                    {
                        state.ignore_ui.scope_root_id = None;
                    }
                    for root in &snap.per_root_rules {
                        let lbl = format!("Folder: {}", bidi_display(&root.root_name));
                        if ui
                            .selectable_label(
                                state.ignore_ui.scope_root_id == Some(root.root_id),
                                lbl,
                            )
                            .clicked()
                        {
                            state.ignore_ui.scope_root_id = Some(root.root_id);
                        }
                    }
                });

            egui::ComboBox::from_id_salt("ignore_kind_combo")
                .selected_text(state.ignore_ui.builder_kind.label())
                .width(160.0)
                .show_ui(ui, |ui| {
                    for kind in [
                        IgnorePatternBuilderKind::Extension,
                        IgnorePatternBuilderKind::FolderName,
                        IgnorePatternBuilderKind::FileName,
                        IgnorePatternBuilderKind::CustomGlob,
                        IgnorePatternBuilderKind::KeepNegation,
                    ] {
                        if ui
                            .selectable_label(state.ignore_ui.builder_kind == kind, kind.label())
                            .clicked()
                        {
                            state.ignore_ui.builder_kind = kind;
                        }
                    }
                });

            let hint = state.ignore_ui.builder_kind.hint_placeholder();
            let edit_resp = ui.add(
                egui::TextEdit::singleline(&mut state.ignore_ui.pattern_input)
                    .hint_text(hint)
                    .desired_width(210.0),
            );

            let formatted_opt = state.ignore_ui.formatted_draft_pattern();
            let local_draft_err = formatted_opt
                .as_deref()
                .and_then(|pat| openboxsync_core::ignore::validate_user_ignore_pattern(pat).err());
            let can_add = daemon_connected
                && !state.ignore_ui.busy
                && formatted_opt.is_some()
                && local_draft_err.is_none()
                && state.ignore_ui.draft_preview_error.is_none();
            let enter_pressed =
                edit_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

            if ui
                .add_enabled(can_add, primary_button(palette, "+ Add Rule"))
                .clicked()
                || (can_add && enter_pressed)
            {
                if let Some(ref pat) = formatted_opt {
                    state.ignore_ui.busy = true;
                    let mutation = match state.ignore_ui.scope_root_id {
                        None => IgnoreRuleMutation::AddGlobalRule {
                            pattern: pat.clone(),
                        },
                        Some(rid) => IgnoreRuleMutation::AddRootRule {
                            root_id: rid,
                            pattern: pat.clone(),
                        },
                    };
                    bridge.update_ignore_rules(mutation);
                }
            }
        });

        // Auto-preview how many currently tracked items match the draft pattern before saving.
        if let Some(draft_pat) = state.ignore_ui.formatted_draft_pattern() {
            let local_err = openboxsync_core::ignore::validate_user_ignore_pattern(&draft_pat)
                .map_err(|e| e.to_string())
                .err();
            let key = (state.ignore_ui.scope_root_id, draft_pat.clone());
            if local_err.is_none()
                && daemon_connected
                && !state.ignore_ui.draft_preview_in_flight
                && state.ignore_ui.last_previewed_draft.as_ref() != Some(&key)
            {
                state.ignore_ui.last_previewed_draft = Some(key);
                state.ignore_ui.draft_preview_in_flight = true;
                bridge.preview_ignore_draft(state.ignore_ui.scope_root_id, draft_pat.clone());
            }

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                muted_text(ui, palette, "Rule to save:");
                ui.monospace(&draft_pat);
                if let Some(err) = local_err
                    .as_deref()
                    .or(state.ignore_ui.draft_preview_error.as_deref())
                {
                    ui.colored_label(palette.danger, err);
                } else if let Some(ref res) = state.ignore_ui.draft_preview_result {
                    if res.draft_pattern.as_deref() == Some(draft_pat.as_str()) {
                        if let Some(ref prev) = res.draft_tracked_preview {
                            let total = prev.matched_files + prev.matched_folders;
                            if total == 0 {
                                muted_text(
                                    ui,
                                    palette,
                                    "• Matches 0 currently tracked items (will apply to future items)",
                                );
                            } else {
                                status_pill(
                                    ui,
                                    palette,
                                    Tone::Info,
                                    format!(
                                        "Preview: untracks {} file(s) & {} folder(s) ({}) — keeps all files safe",
                                        prev.matched_files,
                                        prev.matched_folders,
                                        format_bytes(prev.matched_bytes as i64)
                                    ),
                                );
                            }
                        }
                    }
                }
            });
        } else {
            state.ignore_ui.last_previewed_draft = None;
            state.ignore_ui.draft_preview_result = None;
            state.ignore_ui.draft_preview_error = None;
        }

        // 3. Active Custom Rules List (virtualized so hundreds of rules render in O(visible))
        let mut active_rules: Vec<(Option<i64>, String, String, String)> =
            Vec::with_capacity(snap.global_rules.len() + snap.per_root_rules.len() * 2);
        for gr in &snap.global_rules {
            active_rules.push((None, "Global".to_string(), gr.id.to_string(), gr.pattern.clone()));
        }
        for root_dto in &snap.per_root_rules {
            for rr in &root_dto.glob_rules {
                active_rules.push((
                    Some(root_dto.root_id),
                    bidi_cached(&root_dto.root_name).as_ref().to_string(),
                    rr.id.to_string(),
                    rr.pattern.clone(),
                ));
            }
        }
        if !active_rules.is_empty() {
            ui.add_space(density.row_gap());
            ui.strong(format!("Active Custom Rules ({})", active_rules.len()));
            ui.add_space(2.0);
            let row_h = (ui.text_style_height(&egui::TextStyle::Body) + 8.0).max(24.0);
            egui::ScrollArea::vertical()
                .id_salt("settings_active_rules_scroll")
                .max_height(220.0)
                .auto_shrink([false, true])
                .show_rows(ui, row_h, active_rules.len(), |ui, row_range| {
                    for (root_opt, scope_lbl, rule_id, pattern) in &active_rules[row_range] {
                        ui.horizontal(|ui| {
                            let tone = if root_opt.is_none() {
                                Tone::Neutral
                            } else {
                                Tone::Info
                            };
                            status_pill(ui, palette, tone, scope_lbl.as_str());
                            ui.monospace(pattern);
                            if ui
                                .add_enabled(
                                    daemon_connected && !state.ignore_ui.busy,
                                    egui::Button::new("Remove").small(),
                                )
                                .clicked()
                            {
                                state.ignore_ui.busy = true;
                                match root_opt {
                                    None => {
                                        bridge.update_ignore_rules(
                                            IgnoreRuleMutation::RemoveGlobalRule {
                                                id_or_pattern: rule_id.clone(),
                                            },
                                        );
                                    }
                                    Some(rid) => {
                                        bridge.update_ignore_rules(
                                            IgnoreRuleMutation::RemoveRootRule {
                                                root_id: *rid,
                                                id_or_pattern: rule_id.clone(),
                                            },
                                        );
                                    }
                                }
                            }
                        });
                    }
                });
        }

        ui.add_space(density.row_gap());
        ui.separator();
        ui.add_space(density.row_gap());

        // 4. Live Path & Pattern Tester
        ui.strong("Live Path Tester");
        muted_text(
            ui,
            palette,
            "Type any file or folder path to see immediately whether OpenBoxSync will sync or skip it and which rule matched.",
        );
        ui.add_space(4.0);
        let prev_test_root_id = state.ignore_ui.test_root_id;
        ui.horizontal_wrapped(|ui| {
            let test_root_label = match state.ignore_ui.test_root_id {
                None => "Global rules only".to_string(),
                Some(rid) => snap
                    .per_root_rules
                    .iter()
                    .find(|r| r.root_id == rid)
                    .map(|r| bidi_display(&r.root_name).into_owned())
                    .unwrap_or_else(|| format!("Folder #{rid}")),
            };
            egui::ComboBox::from_id_salt("ignore_tester_root_combo")
                .selected_text(test_root_label)
                .width(175.0)
                .show_ui(ui, |ui| {
                    if ui
                        .selectable_label(
                            state.ignore_ui.test_root_id.is_none(),
                            "Global rules only",
                        )
                        .clicked()
                    {
                        state.ignore_ui.test_root_id = None;
                    }
                    for root in &snap.per_root_rules {
                        if ui
                            .selectable_label(
                                state.ignore_ui.test_root_id == Some(root.root_id),
                                bidi_display(&root.root_name).as_ref(),
                            )
                            .clicked()
                        {
                            state.ignore_ui.test_root_id = Some(root.root_id);
                        }
                    }
                });

            let root_changed = state.ignore_ui.test_root_id != prev_test_root_id;
            let sample_resp = ui.add(
                egui::TextEdit::singleline(&mut state.ignore_ui.test_sample_path)
                    .hint_text("e.g. Project/__pycache__/model.pyc or Docs/notes.txt")
                    .desired_width(280.0),
            );
            let dir_changed = ui
                .checkbox(&mut state.ignore_ui.test_is_dir, "Folder")
                .changed();
            let run_clicked = ui
                .add_enabled(
                    daemon_connected
                        && !state.ignore_ui.test_sample_path.trim().is_empty()
                        && !state.ignore_ui.test_in_flight,
                    egui::Button::new("Check Path"),
                )
                .clicked();
            let current_valid_draft = state
                .ignore_ui
                .formatted_draft_pattern()
                .filter(|pat| openboxsync_core::ignore::validate_user_ignore_pattern(pat).is_ok());
            let draft_key = (state.ignore_ui.scope_root_id, current_valid_draft.clone());
            let draft_changed_for_tester =
                state.ignore_ui.last_tested_draft.as_ref() != Some(&draft_key);

            let auto_trigger =
                (sample_resp.changed() || dir_changed || root_changed || draft_changed_for_tester)
                    && !state.ignore_ui.test_sample_path.trim().is_empty();

            if daemon_connected && (run_clicked || auto_trigger) {
                state.ignore_ui.last_tested_draft = Some(draft_key);
                state.ignore_ui.test_in_flight = true;
                bridge.test_ignore_path(
                    state.ignore_ui.test_root_id,
                    state.ignore_ui.test_sample_path.clone(),
                    state.ignore_ui.test_is_dir,
                    current_valid_draft,
                    state.ignore_ui.scope_root_id,
                );
            }
        });

        if !state.ignore_ui.test_sample_path.trim().is_empty() {
            if let Some(ref err) = state.ignore_ui.test_error {
                ui.add_space(4.0);
                ui.colored_label(palette.danger, err);
            } else if let Some(ref res) = state.ignore_ui.last_test_result {
                if !res.sample_path.is_empty() {
                    ui.add_space(4.0);
                    let eval = res.draft_evaluation.as_ref().unwrap_or(&res.current);
                    let using_draft = res.draft_evaluation.is_some();
                    let tone = if eval.ignored {
                        Tone::Warning
                    } else {
                        Tone::Success
                    };
                    callout_frame(palette, density, tone).show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            if eval.ignored {
                                status_pill(ui, palette, Tone::Warning, "Skipped (Ignored)");
                            } else if eval.kept_by_negation {
                                status_pill(ui, palette, Tone::Success, "✔ Synced (! Override)");
                            } else {
                                status_pill(ui, palette, Tone::Success, "✔ Synced");
                            }
                            if using_draft {
                                status_pill(ui, palette, Tone::Info, "With Draft Rule");
                            }
                            ui.monospace(bidi_display(&res.sample_path).as_ref());
                            if let Some(ref layer) = eval.matched_layer {
                                let pat_txt = eval
                                    .matched_pattern
                                    .as_deref()
                                    .map(|p| format!(" (`{p}`)"))
                                    .unwrap_or_default();
                                let anc_txt = eval
                                    .matched_ancestor_dir
                                    .as_deref()
                                    .map(|a| format!(" via folder `{a}`"))
                                    .unwrap_or_default();
                                muted_text(
                                    ui,
                                    palette,
                                    format!("— {}{pat_txt}{anc_txt}", layer.friendly_label()),
                                );
                            } else {
                                muted_text(ui, palette, "— no ignore rule matched");
                            }
                        });
                    });
                }
            }
        }

        ui.add_space(density.row_gap());
        ui.separator();
        ui.add_space(density.row_gap());

        // 5. Heavy & Noisy Folder Advisor
        ui.horizontal_wrapped(|ui| {
            let hdr_resp = ui.strong("Heavy & Noisy Folder Advisor");
            if state.ignore_ui.scroll_to_advisor {
                hdr_resp.scroll_to_me(Some(egui::Align::TOP));
                state.ignore_ui.scroll_to_advisor = false;
            }
            let btn_lbl = if state.ignore_ui.advisor_in_flight {
                "Scanning..."
            } else if state.ignore_ui.advisor.is_some() {
                "Re-Scan Tracked Folders"
            } else {
                "Scan Tracked Folders"
            };
            if ui
                .add_enabled(
                    daemon_connected && !state.ignore_ui.advisor_in_flight,
                    egui::Button::new(btn_lbl),
                )
                .on_hover_text(
                    "Instantly checks your local database (without Box cloud calls) for build/cache clutter, folders with thousands of small files, or large folders you can make Online-Only (0 B).",
                )
                .clicked()
            {
                state.ignore_ui.advisor_expanded = true;
                state.ignore_ui.advisor_in_flight = true;
                bridge.analyze_noisy_folders(state.ignore_ui.advisor_root_id, 20);
            }
        });
        muted_text(
            ui,
            palette,
            "Spot build caches, virtual environments, or multi-gigabyte folders slowing down scans or taking local disk space.",
        );

        if let Some(ref adv) = state.ignore_ui.advisor.clone() {
            ui.add_space(4.0);
            if adv.candidates.is_empty() {
                callout_frame(palette, density, Tone::Success).show(ui, |ui| {
                    status_pill(
                        ui,
                        palette,
                        Tone::Success,
                        "✔ Clean — no heavy or noisy build/cache folders found",
                    );
                });
            } else {
                let card_row_h = (ui.text_style_height(&egui::TextStyle::Body) * 2.0 + 28.0).max(58.0);
                egui::ScrollArea::vertical()
                    .id_salt("settings_advisor_candidates_scroll")
                    .max_height(320.0)
                    .auto_shrink([false, true])
                    .show_rows(ui, card_row_h, adv.candidates.len(), |ui, row_range| {
                        for cand in &adv.candidates[row_range] {
                            callout_frame(palette, density, Tone::Neutral).show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.strong(bidi_cached(&cand.rel_path).as_ref());
                                    let avg_suffix = if cand.file_count >= 100 {
                                        let avg_b = cand.total_bytes / (cand.file_count as u64);
                                        format!(" • avg {}/file", format_bytes(avg_b as i64))
                                    } else {
                                        String::new()
                                    };
                                    muted_text(
                                        ui,
                                        palette,
                                        format!(
                                            "in {} • {} files • {}{avg_suffix}",
                                            bidi_cached(&cand.root_name),
                                            cand.file_count,
                                            format_bytes(cand.total_bytes as i64)
                                        ),
                                    );
                                });
                                ui.horizontal(|ui| {
                                    muted_text(ui, palette, &cand.reason);
                                    if let Some(ref gpat) = cand.suggested_global_pattern {
                                        if ui
                                            .add_enabled(
                                                daemon_connected && !state.ignore_ui.busy,
                                                egui::Button::new(format!(
                                                    "Ignore `{gpat}` Everywhere"
                                                ))
                                                .small(),
                                            )
                                            .on_hover_text(
                                                "Stops tracking folders with this name across all synced folders (keeps existing files intact).",
                                            )
                                            .clicked()
                                        {
                                            state.ignore_ui.busy = true;
                                            bridge.update_ignore_rules(
                                                IgnoreRuleMutation::AddGlobalRule {
                                                    pattern: gpat.clone(),
                                                },
                                            );
                                        }
                                    }
                                    if ui
                                        .add_enabled(
                                            daemon_connected && !state.ignore_ui.busy,
                                            egui::Button::new("Ignore This Folder").small(),
                                        )
                                        .on_hover_text(
                                            "Stops tracking only this specific subfolder path without deleting local or cloud files.",
                                        )
                                        .clicked()
                                    {
                                        state.ignore_ui.busy = true;
                                        bridge.update_ignore_rules(
                                            IgnoreRuleMutation::AddRootRule {
                                                root_id: cand.sync_root_id,
                                                pattern: cand.suggested_root_pattern.clone(),
                                            },
                                        );
                                    }
                                    if cand.can_make_online_only {
                                        let act_key = path_action_key(&cand.full_local_path);
                                        let already_queued =
                                            state.action_queue.active_for_target(&act_key).is_some();
                                        let lbl = if already_queued {
                                            "Switching..."
                                        } else {
                                            "☁ Make Online-Only (0 B)"
                                        };
                                        if ui
                                            .add_enabled(
                                                daemon_connected && !already_queued,
                                                egui::Button::new(lbl).small(),
                                            )
                                            .on_hover_text(
                                                "Frees local disk space to 0 B while keeping files accessible on demand from Box.",
                                            )
                                            .clicked()
                                        {
                                            state.enqueue_status_action(
                                                bridge,
                                                act_key,
                                                cand.rel_path.clone(),
                                                "Make Online-Only",
                                                "Online-Only",
                                                StatusActionSpec::MakeSubtreeOnlineOnly {
                                                    path: cand.full_local_path.clone(),
                                                },
                                            );
                                        }
                                    }
                                });
                            });
                        }
                    });
            }
        }

        // 6. Optional Collapsible `.boxignore` File Editor & Protected Built-In Rules Viewer
        let local_roots: Vec<_> = snap
            .per_root_rules
            .iter()
            .filter(|r| {
                !matches!(
                    r.sync_mode,
                    SyncMode::OnlineOnly | SyncMode::BackupUploadOnly
                )
            })
            .collect();
        if !local_roots.is_empty() {
            ui.add_space(density.row_gap());
            egui::CollapsingHeader::new("Advanced: View or Edit Folder .boxignore File")
                .id_salt("settings_boxignore_editor_collapse")
                .show(ui, |ui| {
                    let selected_rid = state
                        .ignore_ui
                        .boxignore_editor_root_id
                        .filter(|id| local_roots.iter().any(|r| r.root_id == *id))
                        .unwrap_or(local_roots[0].root_id);
                    if state.ignore_ui.boxignore_editor_root_id != Some(selected_rid) {
                        state.ignore_ui.boxignore_editor_root_id = Some(selected_rid);
                        state.ignore_ui.boxignore_editor_text = local_roots
                            .iter()
                            .find(|r| r.root_id == selected_rid)
                            .and_then(|r| r.root_boxignore_content.clone())
                            .unwrap_or_default();
                        state.ignore_ui.boxignore_editor_dirty = false;
                    }

                    ui.horizontal_wrapped(|ui| {
                        muted_text(ui, palette, "Sync folder:");
                        for r in &local_roots {
                            if ui
                                .selectable_label(
                                    selected_rid == r.root_id,
                                    bidi_display(&r.root_name).as_ref(),
                                )
                                .clicked()
                                && selected_rid != r.root_id
                            {
                                state.ignore_ui.boxignore_editor_root_id = Some(r.root_id);
                                state.ignore_ui.boxignore_editor_text =
                                    r.root_boxignore_content.clone().unwrap_or_default();
                                state.ignore_ui.boxignore_editor_dirty = false;
                            }
                        }
                    });
                    ui.add_space(4.0);
                    if ui
                        .add(
                            egui::TextEdit::multiline(&mut state.ignore_ui.boxignore_editor_text)
                                .font(egui::TextStyle::Monospace)
                                .desired_rows(5)
                                .desired_width(f32::INFINITY)
                                .hint_text("# One pattern per line, e.g.\n*.pyc\nbuild/\n!keep.pyc"),
                        )
                        .changed()
                    {
                        state.ignore_ui.boxignore_editor_dirty = true;
                    }
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(
                                daemon_connected
                                    && !state.ignore_ui.busy
                                    && state.ignore_ui.boxignore_editor_dirty,
                                primary_button(palette, "Save .boxignore"),
                            )
                            .clicked()
                        {
                            state.ignore_ui.busy = true;
                            bridge.update_ignore_rules(IgnoreRuleMutation::SaveRootBoxignore {
                                root_id: selected_rid,
                                content: state.ignore_ui.boxignore_editor_text.clone(),
                            });
                        }
                    });
                });
        }

        ui.add_space(4.0);
        egui::CollapsingHeader::new("Protected Built-In Safety & OS Temp Filters (Always Active)")
            .id_salt("settings_protected_builtins_collapse")
            .show(ui, |ui| {
                muted_text(
                    ui,
                    palette,
                    "These internal sync markers, partial-download files, and editor/OS lock files are permanently skipped to protect your data:",
                );
                ui.add_space(2.0);
                ui.horizontal_wrapped(|ui| {
                    for pat in &snap.protected_builtin_patterns {
                        ui.monospace(pat);
                        muted_text(ui, palette, "•");
                    }
                });
            });
    });
}
