use crate::fonts::bidi_display;
use crate::ipc_bridge::{DirPickTarget, IpcBridge};
use crate::state::{
    format_bytes, validate_sync_path_not_in_state_root, CustomSelectModal, FolderChildrenState,
    MoveRootModal, UiAppState,
};
use openboxsync_core::db::SyncMode;
use openboxsync_core::ipc::{BoxFolderItemDto, DaemonPhase, DeselectDirtyPolicyDto};
use openboxsync_core::startup::paths_overlap;
use std::path::{Path, PathBuf};

pub fn render(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    ui.heading("Selective Sync & Folder Mapping");
    ui.label("Unselected Box folders are never stored in SQLite. Choose Active Two-Way (real-time inotify) or Low-Freq Clone (24h/manual local scan + live remote events).");
    ui.add_space(6.0);

    if let Some((_needs_init, auth_ok, autostart_cur, shortcut_cur)) = state
        .daemon_status
        .as_ref()
        .map(|s| {
            (
                s.phase == DaemonPhase::NeedsFirstRunSetup,
                s.auth_configured,
                s.autostart_enabled,
                s.desktop_shortcut_enabled,
            )
        })
        .filter(|(needs_init, _, _, _)| *needs_init)
    {
        ui.group(|ui| {
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(
                    egui::Color32::from_rgb(245, 158, 11),
                    "Setup Not Finalized Yet:",
                );
                if auth_ok {
                    ui.label("Your Box account is connected, but background syncing is waiting for setup activation.");
                    if ui
                        .button("Activate Syncing Now")
                        .on_hover_text(
                            "Marks first-run setup complete, records your host machine ID safety lock, and starts syncing your configured folders immediately.",
                        )
                        .clicked()
                    {
                        let default_root = state.effective_default_sync_root();
                        bridge.complete_setup_and_sync(default_root, autostart_cur, shortcut_cur);
                    }
                } else {
                    ui.label("Open the Setup Wizard tab to connect your Box account first.");
                }
            });
        });
        ui.add_space(6.0);
    }

    if let Some(warnings) = state
        .daemon_status
        .as_ref()
        .map(|s| &s.warnings)
        .filter(|w| !w.is_empty())
    {
        ui.group(|ui| {
            ui.colored_label(
                egui::Color32::from_rgb(245, 158, 11),
                format!("Sync Warnings & Skipped Uploads ({})", warnings.len()),
            );
            for warn in warnings {
                ui.label(format!("• {}", bidi_display(warn)));
            }
        });
        ui.add_space(6.0);
    }

    // Section 1: Configured Sync Roots
    ui.group(|ui| {
        ui.horizontal_wrapped(|ui| {
            ui.strong("Configured Sync Folders");
            if ui
                .button("Sync Now")
                .on_hover_text(
                    "Checks Box immediately for remote cloud changes and reconciles all enabled sync folders.",
                )
                .clicked()
            {
                bridge.sync_now(None);
            }
            if ui
                .button("Scan All Local")
                .on_hover_text(
                    "Forces a full local disk scan across every enabled folder (including Low-Freq Clone folders that normally scan local changes once every 24 hours).",
                )
                .clicked()
            {
                bridge.scan_now(None);
            }
            if let Some(ref st) = state.daemon_status {
                ui.separator();
                let mut autostart = st.autostart_enabled;
                if ui
                    .checkbox(&mut autostart, "Start on Login")
                    .on_hover_text(
                        "Automatically launches the lightweight OpenBoxSync background daemon & system tray when you log into Linux (~/.config/autostart/openboxsync.desktop).\n\nUses ~13 MB RAM with zero GUI/GPU overhead. Unchecking removes the autostart file cleanly.",
                    )
                    .changed()
                {
                    bridge.set_autostart(autostart);
                }
                let mut shortcut = st.desktop_shortcut_enabled;
                if ui
                    .checkbox(&mut shortcut, "Show in Application Menu")
                    .on_hover_text(
                        "Adds or removes the OpenBoxSync launcher icon in your Linux Start / Application Menu (~/.local/share/applications/openboxsync.desktop).\n\n• Checked: Shows OpenBoxSync in your Start Menu / App Launcher (with right-click actions for Folders, Setup, Conflicts, Recovery, and Quit).\n• Unchecked: Deletes the .desktop shortcut cleanly.",
                    )
                    .changed()
                {
                    bridge.set_desktop_shortcut(shortcut);
                }
            }
        });
        ui.separator();

        let roots = state
            .daemon_status
            .as_ref()
            .map(|s| s.roots.clone())
            .unwrap_or_default();

        if roots.is_empty() {
            ui.label("No Box folders selected yet. Expand \"All Files\" below to pick folders.");
        } else {
            for root in roots {
                ui.horizontal_wrapped(|ui| {
                    ui.strong(bidi_display(&root.name).as_ref());
                    ui.monospace(format!("(Box ID: {})", root.box_folder_id));
                    ui.label("|");
                    ui.monospace(bidi_display(&root.effective_path).as_ref());
                    ui.label(format!(
                        "| tracked: {} | inotify: {}",
                        root.tracked_items,
                        if root.watched_by_inotify { "on" } else { "off" }
                    ))
                    .on_hover_text(
                        "• tracked: Number of synced files & folders indexed in SQLite for this root (unselected Box folders take 0 rows).\n• inotify: Whether Linux real-time filesystem watching is active ('on' for Active Two-Way, 'off' for Low-Freq Clone).",
                    );
                });
                ui.horizontal(|ui| {
                    let is_active = root.sync_mode == SyncMode::ActiveTwoWay;
                    let is_clone = root.sync_mode == SyncMode::LowFreqClone;
                    if ui
                        .selectable_label(is_active, "Active Two-Way")
                        .on_hover_text(
                            "Real-time two-way sync: watches local edits/renames/moves continuously via Linux inotify and syncs Box cloud changes live.\nRecommended for active daily working folders.",
                        )
                        .clicked()
                        && !is_active
                    {
                        bridge.upsert_sync_root(
                            root.box_folder_id.clone(),
                            root.name.clone(),
                            SyncMode::ActiveTwoWay,
                            root.effective_path.clone(),
                            None,
                        );
                    }
                    if ui
                        .selectable_label(is_clone, "Low-Freq Clone (24h)")
                        .on_hover_text(
                            "Archive / secondary-drive mode: still downloads remote Box changes live, but scans local disk changes once every 24 hours (or when you click 'Scan Now') using zero inotify watches.\nRecommended for huge reference archives or external drives.",
                        )
                        .clicked()
                        && !is_clone
                    {
                        bridge.upsert_sync_root(
                            root.box_folder_id.clone(),
                            root.name.clone(),
                            SyncMode::LowFreqClone,
                            root.effective_path.clone(),
                            None,
                        );
                    }
                    if ui
                        .button("Scan Now")
                        .on_hover_text(
                            "Immediately scans this folder on local disk and reconciles any local or remote changes with Box.",
                        )
                        .clicked()
                    {
                        bridge.scan_now(Some(root.id));
                    }
                    if ui
                        .button("Move / Remap Path...")
                        .on_hover_text(
                            "Moves or re-maps this synced folder to another Linux directory or external drive while preserving its .openboxsync-root UUID safety marker (no re-upload).",
                        )
                        .clicked()
                    {
                        state.move_modal = Some(MoveRootModal {
                            root_id: root.id,
                            root_name: root.name.clone(),
                            current_path: root.effective_path.clone(),
                            new_path: root.effective_path.clone(),
                            as_override: root.box_folder_id != "0",
                            move_existing_files: true,
                        });
                    }
                    if ui
                        .button("Deselect (Strict)")
                        .on_hover_text(
                            "Dropbox-style selective sync removal: stops syncing this folder, deletes clean local copies from your Linux disk, and reclaims SQLite space.\n\nNEVER deletes files from your Box cloud account, and warns first if unsynced local edits exist.",
                        )
                        .clicked()
                    {
                        bridge.deselect_sync_root(
                            root.id,
                            root.name.clone(),
                            DeselectDirtyPolicyDto::AbortIfDirty,
                            true,
                        );
                    }
                });
                ui.separator();
            }
        }
    });

    ui.add_space(8.0);

    // Section 2: Lazy Box Folder Browser
    ui.group(|ui| {
        ui.horizontal(|ui| {
            ui.strong("Box Cloud Folders (Lazy On-Demand Tree)");
            if ui
                .button("Refresh Tree")
                .on_hover_text(
                    "Clears the cached folder listing and re-fetches folders on demand from Box.",
                )
                .clicked()
            {
                state.folder_cache.clear();
                state.folder_cache.set_loading("0");
                bridge.load_box_folder("0".to_string(), None, false);
            }
        });
        ui.separator();
        render_lazy_tree_only(ui, state, bridge);
    });

    render_move_modal(ui, state, bridge);
    render_custom_select_modal(ui, state, bridge);
    render_dirty_modal(ui, state, bridge);
}

pub fn render_lazy_tree_only(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    let default_root = state.effective_default_sync_root();
    if matches!(
        state.folder_cache.state_for("0"),
        FolderChildrenState::NotLoaded
    ) && state
        .daemon_status
        .as_ref()
        .is_some_and(|s| s.auth_configured)
    {
        state.folder_cache.set_loading("0");
        bridge.load_box_folder("0".to_string(), None, false);
    }

    let box_root_ctx = state
        .daemon_status
        .as_ref()
        .and_then(|s| s.roots.iter().find(|r| r.box_folder_id == "0"))
        .map(|r| (r.id, r.name.clone(), String::new()));

    egui::ScrollArea::vertical()
        .max_height(300.0)
        .show(ui, |ui| {
            render_folder_node(
                ui,
                state,
                bridge,
                "0",
                "All Files (Box Root)",
                &default_root,
                box_root_ctx
                    .as_ref()
                    .map(|(id, name, pfx)| (*id, name.as_str(), pfx.as_str())),
                0,
            );
        });
}

#[allow(clippy::too_many_arguments)]
fn render_folder_node(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    folder_id: &str,
    label: &str,
    default_local_root: &str,
    enclosing_root: Option<(i64, &str, &str)>,
    depth: usize,
) {
    let is_expanded = state.expanded_folders.contains(folder_id);
    ui.horizontal(|ui| {
        ui.add_space((depth * 18) as f32);
        let arrow = if is_expanded { "v" } else { ">" };
        if ui.small_button(arrow).clicked() {
            if is_expanded {
                state.expanded_folders.remove(folder_id);
            } else {
                state.expanded_folders.insert(folder_id.to_string());
                if matches!(
                    state.folder_cache.state_for(folder_id),
                    FolderChildrenState::NotLoaded
                ) {
                    state.folder_cache.set_loading(folder_id);
                    bridge.load_box_folder(folder_id.to_string(), None, false);
                }
            }
        }
        ui.strong(bidi_display(label).as_ref());
        ui.monospace(format!("#{folder_id}"));
    });

    if !is_expanded {
        return;
    }

    let node_state = state.folder_cache.state_for(folder_id).clone();
    match node_state {
        FolderChildrenState::NotLoaded => {}
        FolderChildrenState::Loading => {
            ui.horizontal(|ui| {
                ui.add_space(((depth + 1) * 18) as f32);
                ui.spinner();
                ui.label("Loading Box folder entries...");
            });
        }
        FolderChildrenState::Error(err) => {
            ui.horizontal(|ui| {
                ui.add_space(((depth + 1) * 18) as f32);
                ui.colored_label(egui::Color32::from_rgb(239, 68, 68), &err);
                if ui.small_button("Retry").clicked() {
                    state.folder_cache.set_loading(folder_id);
                    bridge.load_box_folder(folder_id.to_string(), None, false);
                }
            });
        }
        FolderChildrenState::Loaded {
            entries,
            next_marker,
            total_count,
        } => {
            if entries.is_empty() {
                ui.horizontal(|ui| {
                    ui.add_space(((depth + 1) * 18) as f32);
                    ui.weak("(empty folder)");
                });
            }
            for entry in &entries {
                if entry.item_type == "folder" {
                    render_child_folder_row(
                        ui,
                        state,
                        bridge,
                        entry,
                        default_local_root,
                        enclosing_root,
                        depth + 1,
                    );
                } else {
                    ui.horizontal(|ui| {
                        ui.add_space(((depth + 1) * 18 + 20) as f32);
                        let sz = entry.size.map(format_bytes).unwrap_or_default();
                        ui.label(format!("[file] {}  ({sz})", bidi_display(&entry.name)));
                    });
                }
            }

            if let Some(marker) = next_marker {
                ui.horizontal(|ui| {
                    ui.add_space(((depth + 1) * 18) as f32);
                    let total_hint = total_count
                        .map(|t| format!(" ({} loaded of {t})", entries.len()))
                        .unwrap_or_default();
                    if ui.button(format!("Load More...{total_hint}")).clicked() {
                        bridge.load_box_folder(folder_id.to_string(), Some(marker), true);
                    }
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_child_folder_row(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    entry: &BoxFolderItemDto,
    default_local_root: &str,
    enclosing_root: Option<(i64, &str, &str)>,
    depth: usize,
) {
    let target_default = Path::new(default_local_root)
        .join(&entry.name)
        .display()
        .to_string();
    let is_expanded = state.expanded_folders.contains(&entry.id);
    let child_rel_prefix = enclosing_root.map(|(_, _, pfx)| {
        if pfx.is_empty() {
            entry.name.clone()
        } else {
            format!("{pfx}/{}", entry.name)
        }
    });

    ui.horizontal(|ui| {
        ui.add_space((depth * 18) as f32);
        let arrow = if is_expanded { "v" } else { ">" };
        if ui.small_button(arrow).clicked() {
            if is_expanded {
                state.expanded_folders.remove(&entry.id);
            } else {
                state.expanded_folders.insert(entry.id.clone());
                if matches!(
                    state.folder_cache.state_for(&entry.id),
                    FolderChildrenState::NotLoaded
                ) {
                    state.folder_cache.set_loading(&entry.id);
                    bridge.load_box_folder(entry.id.clone(), None, false);
                }
            }
        }

        ui.label(format!("[dir] {}", bidi_display(&entry.name)));

        match (entry.selected_root_id, entry.sync_mode) {
            (Some(rid), Some(mode)) => {
                ui.colored_label(
                    egui::Color32::from_rgb(34, 197, 94),
                    format!("[{mode:?}]"),
                )
                .on_hover_text("This Box folder is currently selected and syncing locally.");
                if ui
                    .small_button("Deselect")
                    .on_hover_text(
                        "Stops syncing this folder and removes clean local copies from Linux disk (never deletes anything from Box).",
                    )
                    .clicked()
                {
                    bridge.deselect_sync_root(
                        rid,
                        entry.name.clone(),
                        DeselectDirtyPolicyDto::AbortIfDirty,
                        true,
                    );
                }
            }
            _ => {
                if let Some((enc_id, enc_name, _)) = enclosing_root {
                    ui.colored_label(
                        egui::Color32::from_rgb(148, 163, 184),
                        format!("(in {})", bidi_display(enc_name)),
                    )
                    .on_hover_text(
                        "Already included inside an active parent sync folder. Use 'Exclude Subfolder' to skip it locally, or 'Map Drive...' to redirect it to an external drive.",
                    );
                    if ui
                        .small_button("Map Drive...")
                        .on_hover_text(
                            "Sync this subfolder to a separate external drive or directory outside its parent sync folder (automatically excludes it from the parent folder).",
                        )
                        .clicked()
                    {
                        state.custom_select_modal = Some(CustomSelectModal {
                            box_folder_id: entry.id.clone(),
                            name: entry.name.clone(),
                            sync_mode: SyncMode::LowFreqClone,
                            local_path: target_default,
                            override_path: String::new(),
                            use_override: true,
                        });
                    }
                    if let Some(ref rel_pfx) = child_rel_prefix {
                        if ui
                            .small_button("Exclude Subfolder")
                            .on_hover_text(
                                "Selective Sync exclude: stops syncing this subfolder inside its parent folder, removes clean local copies from Linux disk, and leaves Box untouched.",
                            )
                            .clicked()
                        {
                            bridge.deselect_subtree(
                                enc_id,
                                enc_name.to_string(),
                                rel_pfx.clone(),
                                DeselectDirtyPolicyDto::AbortIfDirty,
                            );
                        }
                    }
                } else {
                    if ui
                        .small_button("+ Active")
                        .on_hover_text(
                            "Sync this Box folder into your default ~/Box directory in Active Two-Way mode (real-time Linux inotify + live Box cloud sync).",
                        )
                        .clicked()
                    {
                        bridge.upsert_sync_root(
                            entry.id.clone(),
                            entry.name.clone(),
                            SyncMode::ActiveTwoWay,
                            target_default.clone(),
                            None,
                        );
                    }
                    if ui
                        .small_button("+ Clone (24h)")
                        .on_hover_text(
                            "Sync this Box folder into your default ~/Box directory in Low-Freq Clone mode (live Box downloads + 24h/manual local scan, zero inotify watches).",
                        )
                        .clicked()
                    {
                        bridge.upsert_sync_root(
                            entry.id.clone(),
                            entry.name.clone(),
                            SyncMode::LowFreqClone,
                            target_default.clone(),
                            None,
                        );
                    }
                    if ui
                        .small_button("Map Drive...")
                        .on_hover_text(
                            "Choose a custom Linux folder or external drive (e.g. /mnt/ExternalSSD/...) for this Box folder and pick Active Two-Way or Low-Freq Clone.",
                        )
                        .clicked()
                    {
                        state.custom_select_modal = Some(CustomSelectModal {
                            box_folder_id: entry.id.clone(),
                            name: entry.name.clone(),
                            sync_mode: SyncMode::LowFreqClone,
                            local_path: target_default.clone(),
                            override_path: target_default,
                            use_override: true,
                        });
                    }
                }
            }
        }
    });

    if is_expanded {
        let nested_state = state.folder_cache.state_for(&entry.id).clone();
        match nested_state {
            FolderChildrenState::NotLoaded => {}
            FolderChildrenState::Loading => {
                ui.horizontal(|ui| {
                    ui.add_space(((depth + 1) * 18) as f32);
                    ui.spinner();
                    ui.label("Loading...");
                });
            }
            FolderChildrenState::Error(err) => {
                ui.horizontal(|ui| {
                    ui.add_space(((depth + 1) * 18) as f32);
                    ui.colored_label(egui::Color32::from_rgb(239, 68, 68), &err);
                });
            }
            FolderChildrenState::Loaded {
                entries,
                next_marker,
                ..
            } => {
                let child_base = Path::new(default_local_root)
                    .join(&entry.name)
                    .display()
                    .to_string();
                let next_enclosing = if let Some(rid) = entry.selected_root_id {
                    Some((rid, entry.name.as_str(), ""))
                } else if let (Some((enc_id, enc_name, _)), Some(ref rel_pfx)) =
                    (enclosing_root, &child_rel_prefix)
                {
                    Some((enc_id, enc_name, rel_pfx.as_str()))
                } else {
                    None
                };
                for sub in &entries {
                    if sub.item_type == "folder" {
                        render_child_folder_row(
                            ui,
                            state,
                            bridge,
                            sub,
                            &child_base,
                            next_enclosing,
                            depth + 1,
                        );
                    } else {
                        ui.horizontal(|ui| {
                            ui.add_space(((depth + 1) * 18 + 20) as f32);
                            let sz = sub.size.map(format_bytes).unwrap_or_default();
                            ui.label(format!("[file] {}  ({sz})", bidi_display(&sub.name)));
                        });
                    }
                }
                if let Some(m) = next_marker {
                    ui.horizontal(|ui| {
                        ui.add_space(((depth + 1) * 18) as f32);
                        if ui.button("Load More...").clicked() {
                            bridge.load_box_folder(entry.id.clone(), Some(m), true);
                        }
                    });
                }
            }
        }
    }
}

fn render_move_modal(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    let Some(mut modal) = state.move_modal.clone() else {
        return;
    };
    let mut keep_open = true;
    egui::Window::new(format!("Move / Remap `{}`", bidi_display(&modal.root_name)))
        .collapsible(false)
        .resizable(false)
        .open(&mut keep_open)
        .show(ui.ctx(), |ui| {
            ui.label(format!(
                "Current path: {}",
                bidi_display(&modal.current_path)
            ));
            ui.horizontal(|ui| {
                ui.label("New path:");
                ui.add(egui::TextEdit::singleline(&mut modal.new_path).desired_width(340.0));
                if ui.button("Browse...").clicked() {
                    bridge.pick_directory(
                        DirPickTarget::MoveRootNewPath,
                        PathBuf::from(&modal.new_path),
                    );
                }
            });
            ui.checkbox(
                &mut modal.as_override,
                "Store as custom local_override_path (recommended for secondary drives)",
            );
            ui.checkbox(
                &mut modal.move_existing_files,
                "Move existing local files & .openboxsync-root marker to new location",
            );

            let check = validate_sync_path_not_in_state_root(&modal.new_path, state.paths.root())
                .and_then(|_| {
                    validate_sync_path_no_root_overlap(
                        &modal.new_path,
                        state,
                        Some(modal.root_id),
                        None,
                    )
                });
            if let Err(ref err) = check {
                ui.colored_label(egui::Color32::from_rgb(239, 68, 68), err);
            }

            ui.horizontal(|ui| {
                if ui
                    .add_enabled(check.is_ok(), egui::Button::new("Apply Move"))
                    .clicked()
                {
                    bridge.move_sync_root(
                        modal.root_id,
                        modal.new_path.clone(),
                        modal.as_override,
                        modal.move_existing_files,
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

fn render_custom_select_modal(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    let Some(mut modal) = state.custom_select_modal.clone() else {
        return;
    };
    let mut keep_open = true;
    egui::Window::new(format!("Map Box Folder `{}`", bidi_display(&modal.name)))
        .collapsible(false)
        .resizable(false)
        .open(&mut keep_open)
        .show(ui.ctx(), |ui| {
            ui.horizontal(|ui| {
                ui.label("Sync Mode:");
                ui.radio_value(
                    &mut modal.sync_mode,
                    SyncMode::ActiveTwoWay,
                    "Active Two-Way",
                );
                ui.radio_value(
                    &mut modal.sync_mode,
                    SyncMode::LowFreqClone,
                    "Low-Freq Clone (24h)",
                );
            });
            ui.horizontal(|ui| {
                ui.label("Target Linux Path:");
                ui.add(egui::TextEdit::singleline(&mut modal.override_path).desired_width(340.0));
                if ui.button("Browse...").clicked() {
                    bridge.pick_directory(
                        DirPickTarget::CustomSelectOverride,
                        PathBuf::from(&modal.override_path),
                    );
                }
            });

            let check =
                validate_sync_path_not_in_state_root(&modal.override_path, state.paths.root())
                    .and_then(|_| {
                        validate_sync_path_no_root_overlap(
                            &modal.override_path,
                            state,
                            None,
                            Some(&modal.box_folder_id),
                        )
                    });
            if let Err(ref err) = check {
                ui.colored_label(egui::Color32::from_rgb(239, 68, 68), err);
            }

            ui.horizontal(|ui| {
                if ui
                    .add_enabled(check.is_ok(), egui::Button::new("Start Syncing Folder"))
                    .clicked()
                {
                    bridge.upsert_sync_root(
                        modal.box_folder_id.clone(),
                        modal.name.clone(),
                        modal.sync_mode,
                        modal.local_path.clone(),
                        if modal.use_override {
                            Some(modal.override_path.clone())
                        } else {
                            None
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

fn render_dirty_modal(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    let Some(modal) = state.dirty_modal.clone() else {
        return;
    };
    let mut keep_open = true;
    egui::Window::new("Unsynced Local Edits Detected")
        .collapsible(false)
        .resizable(true)
        .open(&mut keep_open)
        .show(ui.ctx(), |ui| {
            let scope = modal.rel_path_prefix.as_deref().unwrap_or(&modal.root_name);
            ui.label(format!(
                "`{}` has {} unsynced local file(s). Box will NOT be deleted, \
                 but removing clean local files requires deciding what to do with these edits:",
                bidi_display(scope),
                modal.dirty_paths.len()
            ));
            egui::ScrollArea::vertical()
                .max_height(140.0)
                .show(ui, |ui| {
                    for p in modal.dirty_paths.iter().take(50) {
                        ui.monospace(bidi_display(p).as_ref());
                    }
                });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button("Upload Dirty Edits & Deselect").clicked() {
                    if let Some(ref pfx) = modal.rel_path_prefix {
                        bridge.deselect_subtree(
                            modal.root_id,
                            modal.root_name.clone(),
                            pfx.clone(),
                            DeselectDirtyPolicyDto::UploadDirtyThenRemove,
                        );
                    } else {
                        bridge.deselect_sync_root(
                            modal.root_id,
                            modal.root_name.clone(),
                            DeselectDirtyPolicyDto::UploadDirtyThenRemove,
                            true,
                        );
                    }
                    state.dirty_modal = None;
                    return;
                }
                if ui.button("Discard Local Edits & Deselect").clicked() {
                    if let Some(ref pfx) = modal.rel_path_prefix {
                        bridge.deselect_subtree(
                            modal.root_id,
                            modal.root_name.clone(),
                            pfx.clone(),
                            DeselectDirtyPolicyDto::DiscardLocalEdits,
                        );
                    } else {
                        bridge.deselect_sync_root(
                            modal.root_id,
                            modal.root_name.clone(),
                            DeselectDirtyPolicyDto::DiscardLocalEdits,
                            true,
                        );
                    }
                    state.dirty_modal = None;
                    return;
                }
                if ui.button("Cancel").clicked() {
                    state.dirty_modal = None;
                }
            });
        });

    if !keep_open {
        state.dirty_modal = None;
    }
}

fn validate_sync_path_no_root_overlap(
    candidate: &str,
    state: &UiAppState,
    self_root_id: Option<i64>,
    self_box_folder_id: Option<&str>,
) -> Result<(), String> {
    let trimmed = candidate.trim();
    let Some(status) = state.daemon_status.as_ref() else {
        return Ok(());
    };
    let cand_path = Path::new(trimmed);
    for root in &status.roots {
        if self_root_id == Some(root.id) {
            continue;
        }
        if self_box_folder_id.is_some_and(|fid| fid == root.box_folder_id) {
            continue;
        }
        let other_path = Path::new(&root.effective_path);
        if paths_overlap(cand_path, other_path) {
            return Err(format!(
                "Path overlaps existing sync root `{}` ({}). Choose a separate non-nested directory.",
                root.name, root.effective_path
            ));
        }
    }
    Ok(())
}
