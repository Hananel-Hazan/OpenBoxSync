//! Folder-related modal dialogs: Add Mount Point, Move Location, Custom Select, Dirty Confirm, Stop Sync, and Unsynced Here.

use super::tree::render_cloud_picker_tree;
use crate::fonts::{bidi_cached, bidi_display};
use crate::ipc_bridge::{DirPickTarget, IpcBridge, StatusActionSpec};
use crate::state::{box_action_key, path_action_key, AdoptionModalState, UiAppState};
use crate::theme::{
    callout_frame, card_frame, friendly_sync_mode_label, friendly_sync_mode_tooltip, muted_text,
    primary_button, status_pill, throttled_activity_indicator, Tone,
};
use openboxsync_core::db::SyncMode;
use openboxsync_core::ipc::DeselectDirtyPolicyDto;
use openboxsync_core::paths::open_url_on_host;
use std::path::{Path, PathBuf};

/// Renders all folder-related modals globally so they work from Overview, My Folders, and Setup.
pub fn render_modals(ctx: &egui::Context, state: &mut UiAppState, bridge: &IpcBridge) {
    render_add_mount_modal(ctx, state, bridge);
    render_move_modal(ctx, state, bridge);
    render_custom_select_modal(ctx, state, bridge);
    render_dirty_modal(ctx, state, bridge);
    render_confirm_stop_sync_modal(ctx, state, bridge);
    render_unsynced_here_modal(ctx, state, bridge);
}

fn render_add_mount_modal(ctx: &egui::Context, state: &mut UiAppState, bridge: &IpcBridge) {
    if !state.add_mount_modal_open {
        return;
    }
    let palette = state.palette();
    let mut keep_open = true;

    egui::Window::new("Add Mount Point from Box")
        .id(egui::Id::new("openboxsync_add_mount_modal"))
        .collapsible(false)
        .resizable(true)
        .default_size([720.0, 500.0])
        .min_size([520.0, 360.0])
        .open(&mut keep_open)
        .show(ctx, |ui| {
            muted_text(
                ui,
                palette,
                "Pick any Box cloud folder to mount to this computer (for example, syncing a specific folder onto a secondary drive). Folders already connected show their local path (💻).",
            );
            ui.add_space(6.0);

            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut state.add_mount_search)
                        .hint_text("🔍 Filter loaded Box folders...")
                        .desired_width((ui.available_width() - 160.0).clamp(180.0, 380.0)),
                );
                if !state.add_mount_search.is_empty() && ui.small_button("Clear").clicked() {
                    state.add_mount_search.clear();
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("↻ Refresh").clicked() {
                        state.folder_cache.clear();
                        let mut to_reload: Vec<String> =
                            state.expanded_folders.iter().cloned().collect();
                        if !to_reload.iter().any(|id| id == "0") {
                            to_reload.push("0".to_string());
                        }
                        for fid in to_reload {
                            state.folder_cache.set_loading(&fid);
                            bridge.load_box_folder(fid, None, false);
                        }
                    }
                });
            });
            ui.add_space(6.0);

            let search_lower = state.add_mount_search.trim().to_lowercase();
            let max_h = (ui.available_height() - 40.0).max(200.0);
            render_cloud_picker_tree(ui, state, bridge, &search_lower, max_h);

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button("Close").clicked() {
                    state.add_mount_modal_open = false;
                }
            });
        });

    if !keep_open {
        state.add_mount_modal_open = false;
    }
}

fn render_move_modal(ctx: &egui::Context, state: &mut UiAppState, bridge: &IpcBridge) {
    let Some(mut modal) = state.move_modal.clone() else {
        return;
    };
    let palette = state.palette();
    let density = state.density();
    let mut keep_open = true;

    egui::Window::new(format!(
        "Change Folder Location — {}",
        bidi_display(&modal.root_name)
    ))
    .collapsible(false)
    .resizable(false)
    .open(&mut keep_open)
    .show(ctx, |ui| {
        muted_text(
            ui,
            palette,
            format!("Current location: {}", bidi_display(&modal.current_path)),
        );
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label("New location:");
            ui.add(egui::TextEdit::singleline(&mut modal.new_path).desired_width(340.0));
            if ui.button("Browse...").clicked() {
                let expanded = state.expand_ui_path(&modal.new_path);
                bridge.pick_directory(DirPickTarget::MoveRootNewPath, PathBuf::from(expanded));
            }
        });
        ui.checkbox(
            &mut modal.as_override,
            "Keep as a custom location (recommended for external or secondary drives)",
        );
        ui.checkbox(
            &mut modal.move_existing_files,
            "Move my existing local files to the new location",
        );

        let expanded_new_path = state.expand_ui_path(&modal.new_path);
        let check = state.validate_sync_path_for_mode_cached(
            &expanded_new_path,
            modal.sync_mode,
            Some(modal.root_id),
            Some(&modal.box_folder_id),
        );
        if let Err(ref err) = check {
            ui.colored_label(palette.danger, err);
        } else if modal.sync_mode != SyncMode::OnlineOnly
            && Path::new(expanded_new_path.trim()) != Path::new(modal.current_path.trim())
            && state.is_dir_non_empty_cached(bridge, Path::new(expanded_new_path.trim()))
        {
            ui.add_space(4.0);
            callout_frame(palette, density, Tone::Warning).show(ui, |ui| {
                ui.label(
                    egui::RichText::new(
                        "That folder already contains files. Moving won't overwrite them.",
                    )
                    .color(palette.warning),
                );
                if ui.button("Link Existing Folder Instead...").clicked() {
                    let target_dir = expanded_new_path.trim().to_string();
                    let mut adopt = AdoptionModalState::open(
                        target_dir.clone(),
                        modal.box_folder_id.clone(),
                        modal.root_name.clone(),
                        modal.sync_mode,
                    );
                    if modal.as_override {
                        adopt.local_override_path = Some(target_dir);
                    }
                    state.adoption_modal = Some(adopt);
                    state.move_modal = None;
                }
            });
        }

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui
                .add_enabled(check.is_ok(), primary_button(palette, "Move Folder"))
                .clicked()
            {
                state.enqueue_status_action(
                    bridge,
                    path_action_key(&modal.current_path),
                    modal.root_name.clone(),
                    "Change Location",
                    "Moving folder",
                    StatusActionSpec::MoveSyncRoot {
                        root_id: modal.root_id,
                        new_path: expanded_new_path.trim().to_string(),
                        as_override: modal.as_override,
                        move_existing_files: modal.move_existing_files,
                    },
                );
                state.move_modal = None;
                return;
            }
            if ui.button("Cancel").clicked() {
                state.move_modal = None;
            }
        });
    });

    if !keep_open {
        state.move_modal = None;
    } else if state.move_modal.is_some() {
        state.move_modal = Some(modal);
    }
}

fn render_custom_select_modal(ctx: &egui::Context, state: &mut UiAppState, bridge: &IpcBridge) {
    let Some(mut modal) = state.custom_select_modal.clone() else {
        return;
    };
    let palette = state.palette();
    let density = state.density();
    let fuse_available = state
        .system_info
        .as_ref()
        .map(|s| s.fuse_available)
        .unwrap_or(true);
    let mut keep_open = true;

    egui::Window::new(format!(
        "Choose Location & Mode — {}",
        bidi_display(&modal.name)
    ))
    .collapsible(false)
    .resizable(false)
    .open(&mut keep_open)
    .show(ctx, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.strong("Sync mode:");
            for mode in [
                SyncMode::ActiveTwoWay,
                SyncMode::LowFreqClone,
                SyncMode::OnlineOnly,
            ] {
                let enabled = mode != SyncMode::OnlineOnly || fuse_available;
                ui.add_enabled_ui(enabled, |ui| {
                    ui.radio_value(&mut modal.sync_mode, mode, friendly_sync_mode_label(mode))
                        .on_hover_text(friendly_sync_mode_tooltip(mode));
                });
            }
        });
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label("Local folder:");
            ui.add(egui::TextEdit::singleline(&mut modal.override_path).desired_width(340.0));
            if ui.button("Browse...").clicked() {
                let expanded = state.expand_ui_path(&modal.override_path);
                bridge.pick_directory(
                    DirPickTarget::CustomSelectOverride,
                    PathBuf::from(expanded),
                );
            }
        });

        let expanded_override = state.expand_ui_path(&modal.override_path);
        let expanded_local = state.expand_ui_path(&modal.local_path);
        let check = state.validate_sync_path_for_mode_cached(
            &expanded_override,
            modal.sync_mode,
            None,
            Some(&modal.box_folder_id),
        );
        if let Err(ref err) = check {
            ui.colored_label(palette.danger, err);
        } else if modal.sync_mode != SyncMode::OnlineOnly
            && state.is_dir_non_empty_cached(bridge, Path::new(expanded_override.trim()))
        {
            ui.add_space(4.0);
            callout_frame(palette, density, Tone::Info).show(ui, |ui| {
                ui.label(
                    egui::RichText::new(
                        "This folder already contains files. Link it in place to match identical files without re-downloading:",
                    )
                    .color(palette.accent_text),
                );
                if ui.button("Link Existing Folder...").clicked() {
                    let target_path = expanded_override.trim().to_string();
                    let mut adopt = AdoptionModalState::open(
                        target_path.clone(),
                        modal.box_folder_id.clone(),
                        modal.name.clone(),
                        modal.sync_mode,
                    );
                    if modal.use_override {
                        adopt.local_override_path = Some(target_path);
                    }
                    state.adoption_modal = Some(adopt);
                    state.custom_select_modal = None;
                }
            });
        }

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui
                .add_enabled(check.is_ok(), primary_button(palette, "Start Syncing Folder"))
                .clicked()
            {
                let target_key = box_action_key(&modal.box_folder_id);
                state.enqueue_status_action(
                    bridge,
                    target_key,
                    modal.name.clone(),
                    format!("Add ({})", friendly_sync_mode_label(modal.sync_mode)),
                    "Adding folder",
                    StatusActionSpec::UpsertSyncRoot {
                        box_folder_id: modal.box_folder_id.clone(),
                        name: modal.name.clone(),
                        sync_mode: modal.sync_mode,
                        local_path: expanded_local,
                        local_override_path: if modal.use_override {
                            Some(expanded_override.trim().to_string())
                        } else {
                            None
                        },
                    },
                );
                state.custom_select_modal = None;
                return;
            }
            if ui.button("Cancel").clicked() {
                state.custom_select_modal = None;
            }
        });
    });

    if !keep_open {
        state.custom_select_modal = None;
    } else if state.custom_select_modal.is_some() {
        state.custom_select_modal = Some(modal);
    }
}

fn render_dirty_modal(ctx: &egui::Context, state: &mut UiAppState, bridge: &IpcBridge) {
    let Some(modal) = state.dirty_modal.clone() else {
        return;
    };
    let palette = state.palette();
    let remaining_queued = state.dirty_modal_queue.len();
    let mut keep_open = true;
    let mut close_now = false;

    let target_key = state
        .daemon_status
        .as_ref()
        .and_then(|st| st.roots.iter().find(|r| r.id == modal.root_id))
        .map(|r| match modal.rel_path_prefix.as_deref() {
            Some(pfx) => {
                path_action_key(&Path::new(&r.effective_path).join(pfx).display().to_string())
            }
            None => path_action_key(&r.effective_path),
        })
        .unwrap_or_else(|| format!("root:{}", modal.root_id));
    let item_label = modal
        .rel_path_prefix
        .clone()
        .unwrap_or_else(|| modal.root_name.clone());

    egui::Window::new("Unsynced Local Changes Found")
        .collapsible(false)
        .resizable(true)
        .open(&mut keep_open)
        .show(ctx, |ui| {
            let scope = modal.rel_path_prefix.as_deref().unwrap_or(&modal.root_name);
            ui.label(format!(
                "\"{}\" has {} local file{} not uploaded to Box yet. Your files in Box will not be deleted, \
                 but choose what to do with these local edits before stopping sync:",
                bidi_display(scope),
                modal.dirty_paths.len(),
                if modal.dirty_paths.len() == 1 { "" } else { "s" }
            ));
            ui.add_space(4.0);
            let row_h = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
            egui::ScrollArea::vertical()
                .id_salt("dirty_deselect_paths_scroll")
                .max_height(150.0)
                .auto_shrink([false, true])
                .show_rows(ui, row_h, modal.dirty_paths.len(), |ui, row_range| {
                    for p in &modal.dirty_paths[row_range] {
                        ui.label(format!("📄 {}", bidi_cached(p)));
                    }
                });
            if remaining_queued > 0 {
                ui.add_space(4.0);
                muted_text(
                    ui,
                    palette,
                    format!(
                        "{remaining_queued} more item{} also waiting for your choice after this one.",
                        if remaining_queued == 1 { "" } else { "s" }
                    ),
                );
            }
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add(primary_button(palette, "Upload Changes First"))
                    .clicked()
                {
                    let spec = if let Some(ref pfx) = modal.rel_path_prefix {
                        StatusActionSpec::DeselectSubtree {
                            root_id: modal.root_id,
                            root_name: modal.root_name.clone(),
                            rel_path_prefix: pfx.clone(),
                            dirty_policy: DeselectDirtyPolicyDto::UploadDirtyThenRemove,
                        }
                    } else {
                        StatusActionSpec::DeselectSyncRoot {
                            root_id: modal.root_id,
                            root_name: modal.root_name.clone(),
                            dirty_policy: DeselectDirtyPolicyDto::UploadDirtyThenRemove,
                            delete_local_files: true,
                        }
                    };
                    state.enqueue_status_action(
                        bridge,
                        target_key.clone(),
                        item_label.clone(),
                        "Upload & Skip",
                        "Uploading & skipping",
                        spec,
                    );
                    close_now = true;
                    return;
                }
                if ui
                    .button(
                        egui::RichText::new("Discard Local Changes").color(palette.danger),
                    )
                    .clicked()
                {
                    let spec = if let Some(ref pfx) = modal.rel_path_prefix {
                        StatusActionSpec::DeselectSubtree {
                            root_id: modal.root_id,
                            root_name: modal.root_name.clone(),
                            rel_path_prefix: pfx.clone(),
                            dirty_policy: DeselectDirtyPolicyDto::DiscardLocalEdits,
                        }
                    } else {
                        StatusActionSpec::DeselectSyncRoot {
                            root_id: modal.root_id,
                            root_name: modal.root_name.clone(),
                            dirty_policy: DeselectDirtyPolicyDto::DiscardLocalEdits,
                            delete_local_files: true,
                        }
                    };
                    state.enqueue_status_action(
                        bridge,
                        target_key.clone(),
                        item_label.clone(),
                        "Discard & Skip",
                        "Skipping",
                        spec,
                    );
                    close_now = true;
                    return;
                }
                if ui.button("Cancel").clicked() {
                    close_now = true;
                }
            });
        });

    if !keep_open || close_now {
        state.close_dirty_modal();
    }
}

fn render_confirm_stop_sync_modal(ctx: &egui::Context, state: &mut UiAppState, bridge: &IpcBridge) {
    let Some(modal) = state.confirm_stop_sync_modal.clone() else {
        return;
    };
    let palette = state.palette();
    let is_online_only = modal.sync_mode == SyncMode::OnlineOnly;
    let mut keep_open = true;
    let mut close_now = false;

    egui::Window::new(format!(
        "Stop Syncing — {}",
        bidi_display(&modal.root_name)
    ))
    .id(egui::Id::new("openboxsync_confirm_stop_sync_modal"))
    .collapsible(false)
    .resizable(false)
    .default_width(520.0)
    .open(&mut keep_open)
    .show(ctx, |ui| {
        ui.label(
            "Your files in Box will never be deleted. Choose what should happen on this computer:",
        );
        ui.add_space(4.0);
        muted_text(
            ui,
            palette,
            format!("Local folder: {}", bidi_display(&modal.effective_path)),
        );
        ui.add_space(10.0);

        if is_online_only {
            ui.label(
                "This folder is an Online-Only (0 B) virtual mount. Stopping sync will cleanly unmount the virtual folder and keep everything safe on Box.",
            );
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add(primary_button(
                        palette,
                        "Unmount Online-Only Folder (Keep on Box)",
                    ))
                    .clicked()
                {
                    state.enqueue_status_action(
                        bridge,
                        modal.target_key.clone(),
                        modal.root_name.clone(),
                        "Stop Syncing",
                        "Stopping sync",
                        StatusActionSpec::DeselectSyncRoot {
                            root_id: modal.root_id,
                            root_name: modal.root_name.clone(),
                            dirty_policy: DeselectDirtyPolicyDto::AbortIfDirty,
                            delete_local_files: true,
                        },
                    );
                    close_now = true;
                }
                if ui.button("Cancel").clicked() {
                    close_now = true;
                }
            });
        } else {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add(primary_button(
                        palette,
                        "Keep Local Files (Stop Syncing Only)",
                    ))
                    .on_hover_text(
                        "Safest option: disconnects this folder from background sync while leaving every file on your local disk untouched.",
                    )
                    .clicked()
                {
                    state.enqueue_status_action(
                        bridge,
                        modal.target_key.clone(),
                        modal.root_name.clone(),
                        "Stop Syncing (Keep Local)",
                        "Stopping sync",
                        StatusActionSpec::DeselectSyncRoot {
                            root_id: modal.root_id,
                            root_name: modal.root_name.clone(),
                            dirty_policy: DeselectDirtyPolicyDto::AbortIfDirty,
                            delete_local_files: false,
                        },
                    );
                    close_now = true;
                }
                if ui
                    .button(
                        egui::RichText::new("Remove Clean Local Copies (Keep on Box)")
                            .color(palette.danger),
                    )
                    .on_hover_text(
                        "Frees disk space by removing synced local copies from this computer (pauses first if any local edits haven't uploaded yet). Box is untouched.",
                    )
                    .clicked()
                {
                    state.enqueue_status_action(
                        bridge,
                        modal.target_key.clone(),
                        modal.root_name.clone(),
                        "Stop Syncing & Free Space",
                        "Removing local copies",
                        StatusActionSpec::DeselectSyncRoot {
                            root_id: modal.root_id,
                            root_name: modal.root_name.clone(),
                            dirty_policy: DeselectDirtyPolicyDto::AbortIfDirty,
                            delete_local_files: true,
                        },
                    );
                    close_now = true;
                }
                if ui.button("Cancel").clicked() {
                    close_now = true;
                }
            });
        }
    });

    if !keep_open || close_now {
        state.confirm_stop_sync_modal = None;
    }
}

fn render_unsynced_here_modal(ctx: &egui::Context, state: &mut UiAppState, bridge: &IpcBridge) {
    let Some(modal_snapshot) = state.unsynced_here_modal.clone() else {
        return;
    };
    let palette = state.palette();
    let density = state.density();
    let fuse_available = state
        .system_info
        .as_ref()
        .map(|s| s.fuse_available)
        .unwrap_or(true);

    let mut keep_open = true;
    let mut close_now = false;
    let mut refresh_now = false;
    let mut pending_include: Option<(
        String,
        i64,
        SyncMode,
        openboxsync_core::ipc::UnsyncedRemoteFolderEntryDto,
        bool,
    )> = None;

    egui::Window::new("Unsynced Box Folders Here")
        .open(&mut keep_open)
        .collapsible(false)
        .resizable(true)
        .default_width(640.0)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            muted_text(
                ui,
                palette,
                "Read-only peek directly from Box (zero extra local folders or database rows until you choose an action).",
            );
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(egui::RichText::new("Local folder:").strong());
                ui.monospace(&modal_snapshot.target_dir);
                if ui
                    .add_enabled(!modal_snapshot.loading, egui::Button::new("↻ Refresh"))
                    .clicked()
                {
                    refresh_now = true;
                }
            });
            ui.add_space(density.row_gap());
            ui.separator();
            ui.add_space(density.row_gap());

            if modal_snapshot.loading {
                ui.horizontal(|ui| {
                    throttled_activity_indicator(ui, palette);
                    ui.label("Checking Box for cloud folders not yet on this PC...");
                });
            } else if let Some(ref err) = modal_snapshot.error {
                callout_frame(palette, density, Tone::Danger).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.label(egui::RichText::new(err).color(palette.danger));
                        if ui.small_button("Retry").clicked() {
                            refresh_now = true;
                        }
                    });
                });
            }

            if let Some(ref dto) = modal_snapshot.result {
                if dto.unsynced_folders.is_empty() {
                    callout_frame(palette, density, Tone::Success).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.label(
                            "✔ All Box cloud folders at this location are already visible on this computer.",
                        );
                    });
                } else {
                    let card_row_h =
                        (ui.text_style_height(&egui::TextStyle::Body) * 2.0 + 34.0).max(66.0);
                    egui::ScrollArea::vertical()
                        .id_salt("unsynced_here_entries_scroll")
                        .max_height(340.0)
                        .auto_shrink([false, true])
                        .show_rows(
                            ui,
                            card_row_h,
                            dto.unsynced_folders.len(),
                            |ui, row_range| {
                                for entry in &dto.unsynced_folders[row_range] {
                                    let row_busy = modal_snapshot
                                        .action_in_flight_ids
                                        .contains(&entry.box_id);
                                    card_frame(palette, density).show(ui, |ui| {
                                        ui.set_min_width(ui.available_width());
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                egui::RichText::new(format!(
                                                    "☁ {}",
                                                    bidi_cached(&entry.name)
                                                ))
                                                .strong(),
                                            );
                                            status_pill(
                                                ui,
                                                palette,
                                                Tone::Neutral,
                                                "Not on this PC",
                                            );
                                            if let Some(ref m) = entry.modified_at {
                                                muted_text(ui, palette, format!("• Modified {m}"));
                                            }
                                        });
                                        ui.add_space(4.0);
                                        ui.horizontal(|ui| {
                                            ui.add_enabled_ui(!row_busy, |ui| {
                                                if ui
                                                    .add(primary_button(
                                                        palette,
                                                        if row_busy {
                                                            "Adding..."
                                                        } else {
                                                            "Keep on This PC (Offline)"
                                                        },
                                                    ))
                                                    .on_hover_text(
                                                        "Sync and download this folder onto your drive for full offline access.",
                                                    )
                                                    .clicked()
                                                {
                                                    pending_include = Some((
                                                        dto.target_dir.clone(),
                                                        dto.sync_root_id,
                                                        dto.sync_mode,
                                                        entry.clone(),
                                                        true,
                                                    ));
                                                }
                                                if ui
                                                    .add_enabled(
                                                        fuse_available,
                                                        egui::Button::new("Keep Online-Only (0 B)"),
                                                    )
                                                    .on_hover_text(
                                                        "Show this folder on demand at 0 B local disk space.",
                                                    )
                                                    .clicked()
                                                {
                                                    pending_include = Some((
                                                        dto.target_dir.clone(),
                                                        dto.sync_root_id,
                                                        dto.sync_mode,
                                                        entry.clone(),
                                                        false,
                                                    ));
                                                }
                                                if ui
                                                    .button("Copy Link")
                                                    .on_hover_text(
                                                        "Copy (or create) the Box shared link for this cloud folder.",
                                                    )
                                                    .clicked()
                                                {
                                                    bridge.copy_box_item_link(
                                                        entry.box_id.clone(),
                                                        true,
                                                        Some(entry.name.clone()),
                                                        Some(dto.box_folder_id.clone()),
                                                    );
                                                }
                                                if ui
                                                    .button("Open on Box Web")
                                                    .on_hover_text(&entry.web_url)
                                                    .clicked()
                                                {
                                                    let _ = open_url_on_host(
                                                        &entry.web_url,
                                                        Some(state.paths.root()),
                                                    );
                                                }
                                            });
                                        });
                                    });
                                }
                            },
                        );
                }
            }

            ui.add_space(density.row_gap());
            ui.horizontal(|ui| {
                if ui.button("Close").clicked() {
                    close_now = true;
                }
            });
        });

    if let Some((queried_path, root_id, parent_mode, entry, keep_offline)) = pending_include {
        if let Some(ref mut live) = state.unsynced_here_modal {
            live.error = None;
            live.action_in_flight_ids.insert(entry.box_id.clone());
        }
        bridge.include_unsynced_remote_folder(
            queried_path,
            root_id,
            parent_mode,
            entry,
            keep_offline,
        );
    } else if refresh_now {
        if let Some(ref mut live) = state.unsynced_here_modal {
            live.loading = true;
            live.error = None;
            let path = live.target_dir.clone();
            bridge.list_unsynced_remote_folders(path);
        }
    }

    if !keep_open || close_now {
        state.unsynced_here_modal = None;
    }
}
