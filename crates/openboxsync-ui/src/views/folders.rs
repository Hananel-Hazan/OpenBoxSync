use crate::fonts::bidi_display;
use crate::ipc_bridge::{DirPickTarget, IpcBridge};
use crate::state::{
    dir_has_non_ignored_entries, find_enclosing_disk_root_summary, format_bytes,
    validate_sync_path_no_root_overlap_for_mode, validate_sync_path_not_in_state_root, ActiveTab,
    AdoptionModalState, CustomSelectModal, FolderChildrenState, MoveRootModal,
    RenameOnlineOnlyModal, UiAppState,
};
use crate::theme::{
    callout_frame, card_frame, friendly_sync_mode_label, friendly_sync_mode_tooltip, muted_text,
    primary_button, section_title, status_pill, ThemePalette, Tone,
};
use crate::views::overview::format_with_commas;
use openboxsync_core::db::SyncMode;
use openboxsync_core::ipc::{
    BoxFolderItemDto, DaemonPhase, DeselectDirtyPolicyDto, PathBadgeEntry, PathBadgeStatus,
    RootStatusSummary,
};
use openboxsync_core::paths::open_url_on_host;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy)]
struct EnclosingRootCtx<'a> {
    root_id: i64,
    root_name: &'a str,
    effective_root_path: &'a str,
    sync_mode: SyncMode,
    rel_prefix: &'a str,
    excluded_rel_paths: &'a [String],
    excluded_box_ids: &'a [String],
    ancestor_excluded: bool,
}

/// Renders the "My Folders" view showing all currently configured sync folders as clean cards.
pub fn render_my_folders(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    let palette = state.palette();
    let density = state.density();

    egui::ScrollArea::vertical()
        .id_salt("my_folders_tab_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            muted_text(
                ui,
                palette,
                "Each card below is a synced connection between a Box cloud folder and a folder on this computer. Click \"Browse Subfolders\" on any card to choose which subfolders or files inside it stay offline, Online-Only, or skipped.",
            );
            ui.add_space(density.row_gap());

            // Top action row
            ui.horizontal_wrapped(|ui| {
                let auth_ok = state
                    .daemon_status
                    .as_ref()
                    .is_some_and(|s| s.auth_configured);
                if ui
                    .add_enabled(auth_ok, primary_button(palette, "+ Add from Box"))
                    .on_hover_text("Browse all your Box cloud folders and choose what to sync.")
                    .clicked()
                {
                    state.open_browse_for_root(None, "0");
                }
                if ui
                    .add_enabled(auth_ok, egui::Button::new("Link Existing Folder..."))
                    .on_hover_text(
                        "Connect a folder already on this computer (for example, migrated from Windows Box Sync) without re-downloading identical files.",
                    )
                    .clicked()
                {
                    let default_dir = state.effective_default_sync_root();
                    state.adoption_modal = Some(AdoptionModalState::open(
                        default_dir,
                        "0".to_string(),
                        "Box".to_string(),
                        SyncMode::ActiveTwoWay,
                    ));
                }
                if ui
                    .button("Scan All Local")
                    .on_hover_text("Check all locally synced folders for changes right now.")
                    .clicked()
                {
                    bridge.scan_now(None);
                }
            });

            ui.add_space(density.row_gap());

            // Setup-not-finalized banner if needed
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
                callout_frame(palette, density, Tone::Warning).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            egui::RichText::new("Setup Not Finalized Yet")
                                .color(palette.warning)
                                .strong(),
                        );
                        if auth_ok {
                            ui.label("Your Box account is connected. Click below to begin syncing.");
                            if ui
                                .add(primary_button(palette, "Activate Syncing Now"))
                                .clicked()
                            {
                                let default_root = state.effective_default_sync_root();
                                bridge.complete_setup_and_sync(
                                    default_root,
                                    autostart_cur,
                                    shortcut_cur,
                                );
                            }
                        } else {
                            ui.label("Sign in to your Box account first.");
                            if ui.button("Open Setup Wizard").clicked() {
                                state.active_tab = ActiveTab::Setup;
                            }
                        }
                    });
                });
                ui.add_space(density.section_gap());
            }

            let fuse_available = state
                .system_info
                .as_ref()
                .map(|s| s.fuse_available)
                .unwrap_or(true);

            let roots = state
                .daemon_status
                .as_ref()
                .map(|s| s.roots.clone())
                .unwrap_or_default();

            if roots.is_empty() {
                card_frame(palette, density).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    section_title(ui, density, "No folders synced yet");
                    ui.add_space(4.0);
                    muted_text(
                        ui,
                        palette,
                        "Click \"+ Add from Box\" to pick folders from your Box account, or \"Link Existing Folder...\" to connect a folder already on your drive.",
                    );
                    ui.add_space(8.0);
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .add(primary_button(palette, "Browse Box Folders"))
                            .clicked()
                        {
                            state.active_tab = ActiveTab::BrowseBox;
                        }
                    });
                });
            } else {
                for (idx, root) in roots.iter().enumerate() {
                    if idx > 0 {
                        ui.add_space(density.section_gap());
                    }
                    render_configured_root_card(ui, state, bridge, root, &roots, fuse_available);
                }
            }
        });
}

/// Renders the dedicated "Browse Box" cloud folder explorer with mount-point scope switching,
/// clear local-path connections, and search.
pub fn render_browse_box(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    let palette = state.palette();
    let density = state.density();

    let auth_ok = state
        .daemon_status
        .as_ref()
        .is_some_and(|s| s.auth_configured);
    if !auth_ok {
        callout_frame(palette, density, Tone::Warning).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label("Sign in to your Box account to browse your cloud folders.");
                if ui.add(primary_button(palette, "Sign In to Box")).clicked() {
                    state.setup.step = 1;
                    state.active_tab = ActiveTab::Setup;
                }
            });
        });
        return;
    }

    let roots = state
        .daemon_status
        .as_ref()
        .map(|s| s.roots.clone())
        .unwrap_or_default();

    // Clear stale scope if that root was removed
    if let Some(scoped_id) = state.browse_scope_root_id {
        if !roots.iter().any(|r| r.id == scoped_id) {
            state.browse_scope_root_id = None;
        }
    }

    // 1. Mount-point scope switcher bar
    if !roots.is_empty() {
        ui.horizontal_wrapped(|ui| {
            ui.strong("Viewing:");
            let all_selected = state.browse_scope_root_id.is_none();
            if ui
                .selectable_label(all_selected, "☁ All Box Files")
                .on_hover_text(
                    "Show your entire Box cloud tree and see where each synced folder is connected on this computer.",
                )
                .clicked()
            {
                state.browse_scope_root_id = None;
                state.expanded_folders.insert("0".to_string());
            }
            for root in &roots {
                let selected = state.browse_scope_root_id == Some(root.id);
                let icon = if root.sync_mode == SyncMode::OnlineOnly {
                    "☁"
                } else {
                    "📁"
                };
                if ui
                    .selectable_label(selected, format!("{icon} {}", bidi_display(&root.name)))
                    .on_hover_text(format!(
                        "View & manage subfolders and files inside \"{}\" (connected to {}).",
                        root.name, root.effective_path
                    ))
                    .clicked()
                {
                    state.browse_scope_root_id = Some(root.id);
                    state.expanded_folders.insert(root.box_folder_id.clone());
                    if matches!(
                        state.folder_cache.state_for(&root.box_folder_id),
                        FolderChildrenState::NotLoaded
                    ) {
                        state.folder_cache.set_loading(&root.box_folder_id);
                        bridge.load_box_folder(root.box_folder_id.clone(), None, false);
                    }
                }
            }
        });
        ui.add_space(density.row_gap());
    }

    let scoped_root = state
        .browse_scope_root_id
        .and_then(|rid| roots.iter().find(|r| r.id == rid).cloned());

    // 2. Context banner explaining what is being shown & where it is connected on Linux
    if let Some(ref root) = scoped_root {
        let tone = if root.sync_mode == SyncMode::OnlineOnly {
            Tone::Info
        } else {
            Tone::Neutral
        };
        callout_frame(palette, density, tone).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.strong(format!("📁 {}", bidi_display(&root.name)));
                status_pill(
                    ui,
                    palette,
                    if root.sync_mode == SyncMode::OnlineOnly {
                        Tone::Info
                    } else {
                        Tone::Success
                    },
                    friendly_sync_mode_label(root.sync_mode),
                );
                muted_text(
                    ui,
                    palette,
                    format!("💻 Connected to: {}", bidi_display(&root.effective_path)),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("Show All Box Files").clicked() {
                        state.browse_scope_root_id = None;
                        state.expanded_folders.insert("0".to_string());
                    }
                    if ui.small_button("Open Folder").clicked() {
                        if let Err(err) =
                            open_url_on_host(&root.effective_path, Some(state.paths.root()))
                        {
                            state.banner = Some((true, format!("Could not open folder: {err}")));
                        }
                    }
                });
            });
            ui.add_space(2.0);
            if root.sync_mode == SyncMode::OnlineOnly {
                muted_text(
                    ui,
                    palette,
                    "Online-Only folder: toggle any individual folder or file below between Online-Only (0 B) and Keep Offline.",
                );
            } else {
                muted_text(
                    ui,
                    palette,
                    "Local disk folder: any subfolder below can be switched to Online-Only (0 B) or Skipped. Individual files can be Skipped (kept in Box only) — to stream individual files Online-Only, switch this folder's mode to Online-Only in My Folders.",
                );
            }
        });
    } else {
        muted_text(
            ui,
            palette,
            "Your Box cloud tree — folders synced to this computer show their local path (💻) inline. Pick any synced folder above to manage its tree directly.",
        );
    }

    ui.add_space(density.row_gap());

    // 3. Search & refresh bar
    let refresh_folder_id = scoped_root
        .as_ref()
        .map(|r| r.box_folder_id.clone())
        .unwrap_or_else(|| "0".to_string());
    ui.horizontal_wrapped(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut state.browse_search)
                .hint_text("🔍 Filter loaded folders & files...")
                .desired_width((ui.available_width() - 200.0).clamp(200.0, 420.0)),
        );
        if !state.browse_search.is_empty() && ui.small_button("Clear").clicked() {
            state.browse_search.clear();
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .button("↻ Refresh")
                .on_hover_text("Reload folder listings from Box.")
                .clicked()
            {
                state.folder_cache.clear();
                state.folder_cache.set_loading(&refresh_folder_id);
                bridge.load_box_folder(refresh_folder_id.clone(), None, false);
            }
        });
    });

    ui.add_space(density.row_gap());

    card_frame(palette, density).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        let avail_h = (ui.available_height() - 16.0).max(240.0);
        render_scoped_tree(ui, state, bridge, scoped_root.as_ref(), avail_h);
    });
}

/// Renders all folder-related modals globally so they work from Overview, My Folders, Browse Box, and Setup.
pub fn render_modals(ctx: &egui::Context, state: &mut UiAppState, bridge: &IpcBridge) {
    render_move_modal(ctx, state, bridge);
    render_custom_select_modal(ctx, state, bridge);
    render_dirty_modal(ctx, state, bridge);
}

fn render_configured_root_card(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    root: &RootStatusSummary,
    all_roots: &[RootStatusSummary],
    fuse_available: bool,
) {
    let palette = state.palette();
    let density = state.density();
    let show_tech = state.show_technical();
    let badge_opt = state.badge_for_path(&root.effective_path).cloned();
    let enclosing_parent = find_enclosing_disk_root_summary(all_roots, root);
    let is_active = root.sync_mode == SyncMode::ActiveTwoWay;
    let is_clone = root.sync_mode == SyncMode::LowFreqClone;
    let is_online = root.sync_mode == SyncMode::OnlineOnly;

    card_frame(palette, density).show(ui, |ui| {
        ui.set_min_width(ui.available_width());

        // Header row: icon + name + status badge + right-aligned Open & More menu
        ui.horizontal_wrapped(|ui| {
            let icon = if is_online { "☁" } else { "📁" };
            ui.label(
                egui::RichText::new(format!("{icon} {}", bidi_display(&root.name)))
                    .size(density.section_title_size())
                    .strong(),
            );

            if let Some(ref b) = badge_opt {
                render_inline_badge_pill(ui, palette, b);
            } else {
                let mode_tone = if is_online { Tone::Info } else { Tone::Success };
                status_pill(
                    ui,
                    palette,
                    mode_tone,
                    friendly_sync_mode_label(root.sync_mode),
                );
            }

            if let Some(parent) = enclosing_parent {
                status_pill(
                    ui,
                    palette,
                    Tone::Info,
                    format!("Subfolder of {}", bidi_display(&parent.name)),
                )
                .on_hover_text(
                    "This subfolder is set to Online-Only inside a locally synced folder to save disk space.",
                );
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                // Overflow "More" menu for secondary actions
                ui.menu_button("More...", |ui| {
                    ui.set_min_width(185.0);
                    if is_online {
                        let root_pinned = badge_opt.as_ref().is_some_and(|b| b.pinned);
                        if root_pinned {
                            if ui.button("☁ Make Online-Only").clicked() {
                                bridge.set_path_pinned(root.effective_path.clone(), false);
                                ui.close_menu();
                            }
                        } else if ui.button("⬇ Keep All Offline").clicked() {
                            bridge.set_path_pinned(root.effective_path.clone(), true);
                            ui.close_menu();
                        }
                        if root.box_folder_id != "0" && ui.button("✏ Rename / Move...").clicked() {
                            state.rename_online_only_modal = Some(RenameOnlineOnlyModal::open(root));
                            ui.close_menu();
                        }
                    } else if ui.button("↻ Scan Folder Now").clicked() {
                        bridge.scan_now(Some(root.id));
                        ui.close_menu();
                    }

                    if let Some(parent) = enclosing_parent {
                        if ui
                            .button("📁 Restore to Local Sync")
                            .on_hover_text(format!(
                                "Switches this subfolder back to normal local sync inside \"{}\".",
                                parent.name
                            ))
                            .clicked()
                        {
                            bridge.restore_subtree_local(root.effective_path.clone());
                            ui.close_menu();
                        }
                    } else if ui.button("📂 Change Location...").clicked() {
                        state.move_modal = Some(MoveRootModal {
                            root_id: root.id,
                            box_folder_id: root.box_folder_id.clone(),
                            root_name: root.name.clone(),
                            sync_mode: root.sync_mode,
                            current_path: root.effective_path.clone(),
                            new_path: root.effective_path.clone(),
                            as_override: root.box_folder_id != "0",
                            move_existing_files: root.sync_mode != SyncMode::OnlineOnly,
                        });
                        ui.close_menu();
                    }

                    ui.separator();
                    if ui
                        .button(
                            egui::RichText::new("Stop Syncing This Folder...")
                                .color(palette.danger),
                        )
                        .on_hover_text(
                            "Stops syncing this folder and removes clean local copies to free disk space. Your files in Box are never deleted.",
                        )
                        .clicked()
                    {
                        bridge.deselect_sync_root(
                            root.id,
                            root.name.clone(),
                            DeselectDirtyPolicyDto::AbortIfDirty,
                            true,
                        );
                        ui.close_menu();
                    }
                });

                if ui
                    .button("Open Folder")
                    .on_hover_text(format!("Open {} in your file manager.", root.effective_path))
                    .clicked()
                {
                    if let Err(err) =
                        open_url_on_host(&root.effective_path, Some(state.paths.root()))
                    {
                        state.banner = Some((true, format!("Could not open folder: {err}")));
                    }
                }

                if ui
                    .button("Browse Subfolders")
                    .on_hover_text(format!(
                        "Open Browse Box focused directly on \"{}\" to choose which subfolders or files inside it are synced, skipped, or Online-Only.",
                        root.name
                    ))
                    .clicked()
                {
                    state.open_browse_for_root(Some(root.id), &root.box_folder_id);
                    if matches!(
                        state.folder_cache.state_for(&root.box_folder_id),
                        FolderChildrenState::NotLoaded
                    ) {
                        state.folder_cache.set_loading(&root.box_folder_id);
                        bridge.load_box_folder(root.box_folder_id.clone(), None, false);
                    }
                }
            });
        });

        ui.add_space(2.0);

        // Explicit Cloud -> Local path mapping + friendly metadata line
        let cloud_label = if root.box_folder_id == "0" {
            "☁ Box: All Files".to_string()
        } else {
            format!("☁ Box: {}", bidi_display(&root.name))
        };
        ui.horizontal_wrapped(|ui| {
            muted_text(ui, palette, cloud_label);
            muted_text(ui, palette, "->");
            ui.label(
                egui::RichText::new(format!("💻 {}", bidi_display(&root.effective_path)))
                    .color(palette.text_primary),
            );
            if is_online {
                muted_text(ui, palette, "• 0 B used when idle");
            } else {
                muted_text(
                    ui,
                    palette,
                    format!(
                        "• {} synced item{}",
                        format_with_commas(root.tracked_items.max(0) as u64),
                        if root.tracked_items == 1 { "" } else { "s" }
                    ),
                );
            }
            if show_tech {
                let tech_str = if is_online {
                    format!("• Box ID: {} • FUSE mount", root.box_folder_id)
                } else {
                    format!(
                        "• Box ID: {} • inotify: {}",
                        root.box_folder_id,
                        if root.watched_by_inotify { "on" } else { "off" }
                    )
                };
                ui.label(
                    egui::RichText::new(tech_str)
                        .color(palette.text_muted)
                        .small()
                        .monospace(),
                );
            }
        });

        ui.add_space(density.row_gap());

        // Mode switcher (or restore button for carved-out subfolder)
        ui.horizontal_wrapped(|ui| {
            if let Some(parent) = enclosing_parent {
                if ui
                    .button("Restore to Local Sync")
                    .on_hover_text(format!(
                        "Moves this subfolder back into normal offline sync inside \"{}\".",
                        parent.name
                    ))
                    .clicked()
                {
                    bridge.restore_subtree_local(root.effective_path.clone());
                }
            } else {
                muted_text(ui, palette, "Sync mode:");
                for mode in [
                    SyncMode::ActiveTwoWay,
                    SyncMode::LowFreqClone,
                    SyncMode::OnlineOnly,
                ] {
                    let selected = root.sync_mode == mode;
                    let enabled = mode != SyncMode::OnlineOnly || fuse_available || is_online;
                    let tip = if mode == SyncMode::OnlineOnly && !fuse_available {
                        "Online-Only requires Linux fuse3 (/dev/fuse + fusermount3)."
                    } else {
                        friendly_sync_mode_tooltip(mode)
                    };
                    if ui
                        .add_enabled(
                            enabled,
                            egui::SelectableLabel::new(selected, friendly_sync_mode_label(mode)),
                        )
                        .on_hover_text(tip)
                        .clicked()
                        && !selected
                    {
                        bridge.upsert_sync_root(
                            root.box_folder_id.clone(),
                            root.name.clone(),
                            mode,
                            root.effective_path.clone(),
                            None,
                        );
                    }
                }
            }

            // Keep handy primary action for Online-Only roots right beside the mode toggle
            if is_online {
                let root_pinned = badge_opt.as_ref().is_some_and(|b| b.pinned);
                if root_pinned {
                    if ui.small_button("Make Online-Only").clicked() {
                        bridge.set_path_pinned(root.effective_path.clone(), false);
                    }
                } else if ui.small_button("Keep All Offline").clicked() {
                    bridge.set_path_pinned(root.effective_path.clone(), true);
                }
            } else if is_active || is_clone {
                // Keep card calm — Scan Now is in More ▾ menu (and Scan All Local at top)
            }
        });

        // Excluded subfolders collapsible list (with search when large!)
        if !root.excluded_rel_paths.is_empty() {
            ui.add_space(density.row_gap());
            egui::CollapsingHeader::new(format!(
                "Skipped subfolders ({}) — click to re-include or make Online-Only",
                root.excluded_rel_paths.len()
            ))
            .id_salt(("root_excluded_paths", root.id))
            .default_open(false)
            .show(ui, |ui| {
                if root.excluded_rel_paths.len() > 8 {
                    let query = state.excluded_search.entry(root.id).or_default();
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(query)
                                .hint_text("🔍 Filter skipped subfolders...")
                                .desired_width(260.0),
                        );
                        if !query.is_empty() && ui.small_button("Clear").clicked() {
                            query.clear();
                        }
                    });
                    ui.add_space(4.0);
                }

                let filter_lower = state
                    .excluded_search
                    .get(&root.id)
                    .map(|q| q.trim().to_lowercase())
                    .unwrap_or_default();
                let filtered: Vec<&String> = root
                    .excluded_rel_paths
                    .iter()
                    .filter(|p| {
                        filter_lower.is_empty() || p.to_lowercase().contains(&filter_lower)
                    })
                    .collect();

                if filtered.is_empty() {
                    muted_text(ui, palette, "No skipped subfolders match your filter.");
                } else {
                    let max_h = (filtered.len() as f32 * 28.0).clamp(42.0, 200.0);
                    egui::ScrollArea::vertical()
                        .id_salt(("root_excluded_scroll", root.id))
                        .max_height(max_h)
                        .show(ui, |ui| {
                            for rel in filtered {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(format!("📁 {}", bidi_display(rel)));
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if root.sync_mode != SyncMode::OnlineOnly {
                                                let target_sub = Path::new(&root.effective_path)
                                                    .join(rel)
                                                    .display()
                                                    .to_string();
                                                if ui
                                                    .add_enabled(
                                                        fuse_available,
                                                        egui::Button::new("Online-Only (0 B)")
                                                            .small(),
                                                    )
                                                    .on_hover_text(
                                                        "Show this subfolder on demand without downloading it until you open files.",
                                                    )
                                                    .clicked()
                                                {
                                                    bridge.make_subtree_online_only(target_sub);
                                                }
                                            }
                                            if ui
                                                .small_button("Sync Locally")
                                                .on_hover_text(
                                                    "Download and keep this subfolder synced on disk.",
                                                )
                                                .clicked()
                                            {
                                                bridge.include_subtree(
                                                    root.id,
                                                    rel.clone(),
                                                    None,
                                                    root.sync_mode != SyncMode::OnlineOnly,
                                                );
                                            }
                                        },
                                    );
                                });
                            }
                        });
                }
            });
        }
    });
}

fn render_inline_badge_pill(ui: &mut egui::Ui, palette: ThemePalette, badge: &PathBadgeEntry) {
    let (text, tone, tip) = match badge.status {
        PathBadgeStatus::Syncing => ("↻ Syncing", Tone::Info, "Syncing changes with Box."),
        PathBadgeStatus::Error => (
            "⚠ Attention",
            Tone::Danger,
            badge
                .detail
                .as_deref()
                .unwrap_or("An upload or conflict needs your attention."),
        ),
        PathBadgeStatus::PartialOffline => (
            "⛅ Mixed",
            Tone::Warning,
            "Contains both offline files and Online-Only files.",
        ),
        PathBadgeStatus::Offline => {
            if badge.sync_mode == Some(SyncMode::OnlineOnly) && badge.pinned {
                (
                    "✔ Pinned Offline",
                    Tone::Success,
                    "Saved offline on this computer and kept available without internet.",
                )
            } else if badge.sync_mode == Some(SyncMode::OnlineOnly) {
                (
                    "✔ Cached",
                    Tone::Success,
                    "Temporarily cached while open; frees space automatically when closed.",
                )
            } else {
                (
                    "✔ Synced",
                    Tone::Success,
                    "Synced and available offline on this computer.",
                )
            }
        }
        PathBadgeStatus::OnlineOnly => (
            "☁ Online-Only",
            Tone::Neutral,
            "Uses 0 B on disk until opened.",
        ),
        PathBadgeStatus::Ignored | PathBadgeStatus::Untracked => return,
    };

    status_pill(ui, palette, tone, text).on_hover_text(tip);
}

/// Renders the Box cloud tree with default compact height (used by Setup Wizard Step 3).
pub fn render_lazy_tree_only(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    render_scoped_tree(ui, state, bridge, None, 300.0);
}

fn render_scoped_tree(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    scoped_root: Option<&RootStatusSummary>,
    max_height: f32,
) {
    let default_root = state.effective_default_sync_root();
    let start_folder_id = scoped_root.map(|r| r.box_folder_id.as_str()).unwrap_or("0");
    let start_label = scoped_root
        .map(|r| {
            if r.box_folder_id == "0" {
                format!("All Files ({})", r.name)
            } else {
                r.name.clone()
            }
        })
        .unwrap_or_else(|| "All Files (Box)".to_string());
    let start_local_base = scoped_root
        .map(|r| r.effective_path.clone())
        .unwrap_or_else(|| default_root.clone());

    if matches!(
        state.folder_cache.state_for(start_folder_id),
        FolderChildrenState::NotLoaded
    ) && state
        .daemon_status
        .as_ref()
        .is_some_and(|s| s.auth_configured)
    {
        state.folder_cache.set_loading(start_folder_id);
        bridge.load_box_folder(start_folder_id.to_string(), None, false);
    }

    let effective_root_owned = scoped_root.cloned().or_else(|| {
        state
            .daemon_status
            .as_ref()
            .and_then(|s| s.roots.iter().find(|r| r.box_folder_id == "0").cloned())
    });

    let fuse_available = state
        .system_info
        .as_ref()
        .map(|s| s.fuse_available)
        .unwrap_or(true);

    let search_lower = state.browse_search.trim().to_lowercase();

    egui::ScrollArea::vertical()
        .id_salt(("box_lazy_folder_tree_scroll", start_folder_id))
        .max_height(max_height)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let root_ctx = effective_root_owned.as_ref().map(|r| EnclosingRootCtx {
                root_id: r.id,
                root_name: r.name.as_str(),
                effective_root_path: r.effective_path.as_str(),
                sync_mode: r.sync_mode,
                rel_prefix: "",
                excluded_rel_paths: r.excluded_rel_paths.as_slice(),
                excluded_box_ids: r.excluded_box_ids.as_slice(),
                ancestor_excluded: false,
            });
            render_folder_node(
                ui,
                state,
                bridge,
                start_folder_id,
                &start_label,
                &start_local_base,
                root_ctx,
                fuse_available,
                &search_lower,
                0,
            );
        });
}

/// Returns true if `entry` (or any already-loaded descendant of `entry`) matches `search_lower`.
pub fn folder_item_matches_search(
    state: &UiAppState,
    entry: &BoxFolderItemDto,
    search_lower: &str,
) -> bool {
    if search_lower.is_empty() {
        return true;
    }
    if entry.name.to_lowercase().contains(search_lower) {
        return true;
    }
    if entry.item_type == "folder" {
        if let FolderChildrenState::Loaded { entries, .. } = state.folder_cache.state_for(&entry.id)
        {
            return entries
                .iter()
                .any(|sub| folder_item_matches_search(state, sub, search_lower));
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn render_folder_node(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    folder_id: &str,
    label: &str,
    default_local_root: &str,
    enclosing_root: Option<EnclosingRootCtx<'_>>,
    fuse_available: bool,
    search_lower: &str,
    depth: usize,
) {
    let palette = state.palette();
    let is_expanded = state.expanded_folders.contains(folder_id);
    ui.horizontal_wrapped(|ui| {
        ui.add_space((depth * 18) as f32);
        let arrow = if is_expanded { "v" } else { "▶" };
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
                } else {
                    let visible = state.collect_visible_badge_query_paths();
                    if !visible.is_empty() {
                        bridge.query_path_badges(visible);
                    }
                }
            }
        }
        ui.strong(format!("☁ {}", bidi_display(label)));
        if state.show_technical() {
            ui.label(
                egui::RichText::new(format!("#{folder_id}"))
                    .color(palette.text_muted)
                    .small()
                    .monospace(),
            );
        }
        if let Some(enc) = enclosing_root {
            if enc.rel_prefix.is_empty() {
                if let Some(b) = state.badge_for_path(enc.effective_root_path).cloned() {
                    render_inline_badge_pill(ui, palette, &b);
                }
                ui.label(
                    egui::RichText::new(format!("💻 {}", bidi_display(enc.effective_root_path)))
                        .color(palette.text_muted)
                        .small(),
                );
            }
        }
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
                muted_text(ui, palette, "Loading folders from Box...");
            });
        }
        FolderChildrenState::Error(err) => {
            ui.horizontal(|ui| {
                ui.add_space(((depth + 1) * 18) as f32);
                ui.colored_label(palette.danger, &err);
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
            let mut rendered_any = false;
            for entry in &entries {
                if !folder_item_matches_search(state, entry, search_lower) {
                    continue;
                }
                rendered_any = true;
                if entry.item_type == "folder" {
                    render_child_folder_row(
                        ui,
                        state,
                        bridge,
                        entry,
                        default_local_root,
                        enclosing_root,
                        fuse_available,
                        search_lower,
                        depth + 1,
                    );
                } else {
                    render_file_row(ui, state, bridge, entry, enclosing_root, depth + 1);
                }
            }

            if !rendered_any {
                ui.horizontal(|ui| {
                    ui.add_space(((depth + 1) * 18) as f32);
                    let empty_msg = if search_lower.is_empty() {
                        "(empty folder)"
                    } else {
                        "No loaded items match your search."
                    };
                    muted_text(ui, palette, empty_msg);
                });
            }

            if let Some(marker) = next_marker {
                ui.horizontal(|ui| {
                    ui.add_space(((depth + 1) * 18) as f32);
                    let total_hint = total_count
                        .map(|t| format!(" ({} of {t})", entries.len()))
                        .unwrap_or_default();
                    if ui.button(format!("Load More...{total_hint}")).clicked() {
                        bridge.load_box_folder(folder_id.to_string(), Some(marker), true);
                    }
                });
            }
        }
    }
}

fn render_file_row(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    entry: &BoxFolderItemDto,
    enclosing_root: Option<EnclosingRootCtx<'_>>,
    depth: usize,
) {
    let palette = state.palette();
    let file_rel = enclosing_root.map(|enc| {
        if enc.rel_prefix.is_empty() {
            entry.name.clone()
        } else {
            format!("{}/{}", enc.rel_prefix, entry.name)
        }
    });
    let directly_excluded = enclosing_root.is_some_and(|enc| {
        enc.excluded_box_ids.iter().any(|id| id == &entry.id)
            || file_rel
                .as_deref()
                .is_some_and(|rel| enc.excluded_rel_paths.iter().any(|p| p == rel))
    });
    let ancestor_excluded = enclosing_root.is_some_and(|enc| enc.ancestor_excluded);
    let local_file_path = enclosing_root.map(|enc| {
        let mut p = PathBuf::from(enc.effective_root_path);
        if !enc.rel_prefix.is_empty() {
            p.push(enc.rel_prefix);
        }
        p.push(&entry.name);
        p.display().to_string()
    });
    let badge_opt = if ancestor_excluded || directly_excluded {
        None
    } else {
        local_file_path
            .as_deref()
            .and_then(|p| state.badge_for_path(p))
            .cloned()
    };

    ui.horizontal_wrapped(|ui| {
        ui.add_space((depth * 18 + 24) as f32);
        ui.label(format!("📄 {}", bidi_display(&entry.name)));
        if let Some(sz) = entry.size {
            ui.label(
                egui::RichText::new(format_bytes(sz))
                    .color(palette.text_muted)
                    .small(),
            );
        }

        if let Some(ref b) = badge_opt {
            render_inline_badge_pill(ui, palette, b);
        }

        if let Some(enc) = enclosing_root {
            if ancestor_excluded {
                muted_text(ui, palette, "(skipped via parent)");
            } else if directly_excluded {
                status_pill(ui, palette, Tone::Warning, "Skipped");
                if let Some(ref rel) = file_rel {
                    if ui.small_button("Include").clicked() {
                        bridge.include_subtree(
                            enc.root_id,
                            rel.clone(),
                            Some(entry.id.clone()),
                            enc.sync_mode != SyncMode::OnlineOnly,
                        );
                    }
                }
            } else if let Some(ref path_str) = local_file_path {
                if enc.sync_mode == SyncMode::OnlineOnly {
                    let is_pinned = badge_opt.as_ref().is_some_and(|b| b.pinned);
                    if is_pinned {
                        if ui.small_button("Make Online-Only").clicked() {
                            bridge.set_path_pinned(path_str.clone(), false);
                        }
                    } else if ui.small_button("Keep Offline").clicked() {
                        bridge.set_path_pinned(path_str.clone(), true);
                    }
                } else if let Some(ref rel) = file_rel {
                    if ui
                        .small_button("Skip on This PC")
                        .on_hover_text(
                            "Removes the clean local copy from this computer to free disk space while keeping the file safely in Box. You can click 'Include' later anytime.",
                        )
                        .clicked()
                    {
                        bridge.deselect_subtree(
                            enc.root_id,
                            enc.root_name.to_string(),
                            rel.clone(),
                            DeselectDirtyPolicyDto::AbortIfDirty,
                        );
                    }
                    ui.label(egui::RichText::new("ℹ").color(palette.text_muted).small())
                        .on_hover_text(
                            "Why can't a single file here be set to Online-Only (0 B)?\n\n\
                             This parent folder uses normal local disk sync, and Linux Online-Only mounts work at the folder level.\n\
                             • Click 'Skip on This PC' to remove it locally (stays safe in Box).\n\
                             • Or switch this folder to Online-Only in My Folders (or move files into an Online-Only subfolder) to stream individual files on demand.",
                        );
                }
            }
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn render_child_folder_row(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    entry: &BoxFolderItemDto,
    default_local_root: &str,
    enclosing_root: Option<EnclosingRootCtx<'_>>,
    fuse_available: bool,
    search_lower: &str,
    depth: usize,
) {
    let palette = state.palette();
    let target_default = Path::new(default_local_root)
        .join(&entry.name)
        .display()
        .to_string();
    let is_expanded = state.expanded_folders.contains(&entry.id);
    let child_rel_prefix = enclosing_root.map(|enc| {
        if enc.rel_prefix.is_empty() {
            entry.name.clone()
        } else {
            format!("{}/{}", enc.rel_prefix, entry.name)
        }
    });

    let matched_selected_root = entry.selected_root_id.and_then(|rid| {
        state
            .daemon_status
            .as_ref()
            .and_then(|s| s.roots.iter().find(|r| r.id == rid).cloned())
    });

    let folder_local_path = if let Some(ref r) = matched_selected_root {
        Some(r.effective_path.clone())
    } else if let (Some(enc), Some(ref rel_pfx)) = (enclosing_root, &child_rel_prefix) {
        Some(
            Path::new(enc.effective_root_path)
                .join(rel_pfx)
                .display()
                .to_string(),
        )
    } else {
        None
    };

    let directly_excluded = matched_selected_root.is_none()
        && enclosing_root.is_some_and(|enc| {
            enc.excluded_box_ids.iter().any(|id| id == &entry.id)
                || child_rel_prefix
                    .as_deref()
                    .is_some_and(|rel| enc.excluded_rel_paths.iter().any(|p| p == rel))
        });
    let is_excluded_here = matched_selected_root.is_none()
        && enclosing_root.is_some_and(|enc| enc.ancestor_excluded || directly_excluded);

    let badge_opt = if is_excluded_here {
        None
    } else {
        folder_local_path
            .as_deref()
            .and_then(|p| state.badge_for_path(p))
            .cloned()
    };

    ui.horizontal_wrapped(|ui| {
        ui.add_space((depth * 18) as f32);
        let arrow = if is_expanded { "v" } else { "▶" };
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
                } else {
                    let visible = state.collect_visible_badge_query_paths();
                    if !visible.is_empty() {
                        bridge.query_path_badges(visible);
                    }
                }
            }
        }

        ui.label(format!("📁 {}", bidi_display(&entry.name)));
        if state.show_technical() {
            ui.label(
                egui::RichText::new(format!("#{}", entry.id))
                    .color(palette.text_muted)
                    .small()
                    .monospace(),
            );
        }
        if let Some(ref b) = badge_opt {
            render_inline_badge_pill(ui, palette, b);
        }

        match (entry.selected_root_id, entry.sync_mode) {
            (Some(rid), Some(mode)) => {
                let tone = if mode == SyncMode::OnlineOnly {
                    Tone::Info
                } else {
                    Tone::Success
                };
                status_pill(ui, palette, tone, friendly_sync_mode_label(mode));
                if let Some(ref sel_root) = matched_selected_root {
                    ui.label(
                        egui::RichText::new(format!(
                            "💻 {}",
                            bidi_display(&sel_root.effective_path)
                        ))
                        .color(palette.text_muted)
                        .small(),
                    )
                    .on_hover_text(format!(
                        "Connected to local folder: {}",
                        sel_root.effective_path
                    ));
                }

                if mode == SyncMode::OnlineOnly {
                    if let Some(ref dir_path) = folder_local_path {
                        let is_pinned = badge_opt.as_ref().is_some_and(|b| b.pinned);
                        if is_pinned {
                            if ui.small_button("Make Online-Only").clicked() {
                                bridge.set_path_pinned(dir_path.clone(), false);
                            }
                        } else if ui.small_button("Keep Offline").clicked() {
                            bridge.set_path_pinned(dir_path.clone(), true);
                        }
                    }
                }

                ui.menu_button("More...", |ui| {
                    if let Some(ref sel_root) = matched_selected_root {
                        if ui.button("📂 Open Local Folder").clicked() {
                            if let Err(err) =
                                open_url_on_host(&sel_root.effective_path, Some(state.paths.root()))
                            {
                                state.banner =
                                    Some((true, format!("Could not open folder: {err}")));
                            }
                            ui.close_menu();
                        }
                        if ui.button("🔍 Focus on This Folder").clicked() {
                            state.open_browse_for_root(Some(sel_root.id), &sel_root.box_folder_id);
                            if matches!(
                                state.folder_cache.state_for(&sel_root.box_folder_id),
                                FolderChildrenState::NotLoaded
                            ) {
                                state.folder_cache.set_loading(&sel_root.box_folder_id);
                                bridge.load_box_folder(sel_root.box_folder_id.clone(), None, false);
                            }
                            ui.close_menu();
                        }
                    }
                    if mode == SyncMode::OnlineOnly {
                        if let Some(ref sel_root) = matched_selected_root {
                            let is_carved_out = state.daemon_status.as_ref().is_some_and(|st| {
                                find_enclosing_disk_root_summary(&st.roots, sel_root).is_some()
                            });
                            if is_carved_out && ui.button("Restore to Local Sync").clicked() {
                                bridge.restore_subtree_local(sel_root.effective_path.clone());
                                ui.close_menu();
                            }
                            if sel_root.box_folder_id != "0"
                                && ui.button("Rename / Move...").clicked()
                            {
                                state.rename_online_only_modal =
                                    Some(RenameOnlineOnlyModal::open(sel_root));
                                ui.close_menu();
                            }
                        }
                    }
                    ui.separator();
                    if ui
                        .button(
                            egui::RichText::new("Stop Syncing").color(palette.danger),
                        )
                        .clicked()
                    {
                        bridge.deselect_sync_root(
                            rid,
                            entry.name.clone(),
                            DeselectDirtyPolicyDto::AbortIfDirty,
                            true,
                        );
                        ui.close_menu();
                    }
                });
            }
            _ => {
                if let Some(enc) = enclosing_root {
                    if enc.ancestor_excluded {
                        muted_text(ui, palette, "(skipped via parent)");
                        if ui.small_button("Choose Drive...").clicked() {
                            state.custom_select_modal = Some(CustomSelectModal {
                                box_folder_id: entry.id.clone(),
                                name: entry.name.clone(),
                                sync_mode: if fuse_available {
                                    SyncMode::OnlineOnly
                                } else {
                                    SyncMode::LowFreqClone
                                },
                                local_path: target_default,
                                override_path: String::new(),
                                use_override: true,
                            });
                        }
                    } else if directly_excluded {
                        status_pill(ui, palette, Tone::Warning, "Skipped");
                        if let Some(ref rel_pfx) = child_rel_prefix {
                            if ui.small_button("Sync Locally").clicked() {
                                bridge.include_subtree(
                                    enc.root_id,
                                    rel_pfx.clone(),
                                    Some(entry.id.clone()),
                                    enc.sync_mode != SyncMode::OnlineOnly,
                                );
                            }
                        }
                        if enc.sync_mode != SyncMode::OnlineOnly {
                            if let Some(ref dir_path) = folder_local_path {
                                if ui
                                    .add_enabled(
                                        fuse_available,
                                        egui::Button::new("Online-Only (0 B)").small(),
                                    )
                                    .clicked()
                                {
                                    bridge.make_subtree_online_only(dir_path.clone());
                                }
                            }
                        }
                        if ui.small_button("Choose Drive...").clicked() {
                            state.custom_select_modal = Some(CustomSelectModal {
                                box_folder_id: entry.id.clone(),
                                name: entry.name.clone(),
                                sync_mode: if fuse_available {
                                    SyncMode::OnlineOnly
                                } else {
                                    SyncMode::LowFreqClone
                                },
                                local_path: target_default,
                                override_path: String::new(),
                                use_override: true,
                            });
                        }
                    } else {
                        muted_text(ui, palette, format!("(in {})", bidi_display(enc.root_name)));

                        if enc.sync_mode == SyncMode::OnlineOnly {
                            if let Some(ref dir_path) = folder_local_path {
                                let is_pinned = badge_opt.as_ref().is_some_and(|b| b.pinned);
                                if is_pinned {
                                    if ui.small_button("Make Online-Only").clicked() {
                                        bridge.set_path_pinned(dir_path.clone(), false);
                                    }
                                } else if ui.small_button("Keep Offline").clicked() {
                                    bridge.set_path_pinned(dir_path.clone(), true);
                                }
                            }
                        } else if let Some(ref dir_path) = folder_local_path {
                            if ui
                                .add_enabled(
                                    fuse_available,
                                    egui::Button::new("Make Online-Only").small(),
                                )
                                .on_hover_text(
                                    "Frees local disk space by switching just this subfolder to Online-Only (0 B).",
                                )
                                .clicked()
                            {
                                bridge.make_subtree_online_only(dir_path.clone());
                            }
                        }

                        ui.menu_button("More...", |ui| {
                            if ui.button("Sync to Another Drive...").clicked() {
                                state.custom_select_modal = Some(CustomSelectModal {
                                    box_folder_id: entry.id.clone(),
                                    name: entry.name.clone(),
                                    sync_mode: SyncMode::LowFreqClone,
                                    local_path: target_default.clone(),
                                    override_path: String::new(),
                                    use_override: true,
                                });
                                ui.close_menu();
                            }
                            if let Some(ref rel_pfx) = child_rel_prefix {
                                if ui
                                    .button("Skip This Subfolder")
                                    .on_hover_text(
                                        "Stops syncing this subfolder locally (never deletes from Box).",
                                    )
                                    .clicked()
                                {
                                    bridge.deselect_subtree(
                                        enc.root_id,
                                        enc.root_name.to_string(),
                                        rel_pfx.clone(),
                                        DeselectDirtyPolicyDto::AbortIfDirty,
                                    );
                                    ui.close_menu();
                                }
                            }
                        });
                    }
                } else {
                    // Unselected Box folder: tidy 3-action row (Sync, Online-Only, More ▾)
                    if ui
                        .small_button("+ Sync")
                        .on_hover_text(friendly_sync_mode_tooltip(SyncMode::ActiveTwoWay))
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
                        .add_enabled(fuse_available, egui::Button::new("+ Online-Only").small())
                        .on_hover_text(if fuse_available {
                            friendly_sync_mode_tooltip(SyncMode::OnlineOnly)
                        } else {
                            "Requires Linux fuse3 (/dev/fuse + fusermount3)."
                        })
                        .clicked()
                    {
                        bridge.upsert_sync_root(
                            entry.id.clone(),
                            entry.name.clone(),
                            SyncMode::OnlineOnly,
                            target_default.clone(),
                            None,
                        );
                    }
                    ui.menu_button("More...", |ui| {
                        if ui
                            .button("Daily Archive (24h)")
                            .on_hover_text(friendly_sync_mode_tooltip(SyncMode::LowFreqClone))
                            .clicked()
                        {
                            bridge.upsert_sync_root(
                                entry.id.clone(),
                                entry.name.clone(),
                                SyncMode::LowFreqClone,
                                target_default.clone(),
                                None,
                            );
                            ui.close_menu();
                        }
                        if ui.button("Choose Custom Location / Drive...").clicked() {
                            state.custom_select_modal = Some(CustomSelectModal {
                                box_folder_id: entry.id.clone(),
                                name: entry.name.clone(),
                                sync_mode: if fuse_available {
                                    SyncMode::OnlineOnly
                                } else {
                                    SyncMode::LowFreqClone
                                },
                                local_path: target_default.clone(),
                                override_path: target_default.clone(),
                                use_override: true,
                            });
                            ui.close_menu();
                        }
                        if ui.button("Link Existing Local Folder...").clicked() {
                            state.adoption_modal = Some(AdoptionModalState::open(
                                target_default.clone(),
                                entry.id.clone(),
                                entry.name.clone(),
                                SyncMode::ActiveTwoWay,
                            ));
                            ui.close_menu();
                        }
                    });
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
                    muted_text(ui, palette, "Loading...");
                });
            }
            FolderChildrenState::Error(err) => {
                ui.horizontal(|ui| {
                    ui.add_space(((depth + 1) * 18) as f32);
                    ui.colored_label(palette.danger, &err);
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
                let next_enclosing = if let Some(ref sel_root) = matched_selected_root {
                    Some(EnclosingRootCtx {
                        root_id: sel_root.id,
                        root_name: sel_root.name.as_str(),
                        effective_root_path: sel_root.effective_path.as_str(),
                        sync_mode: sel_root.sync_mode,
                        rel_prefix: "",
                        excluded_rel_paths: sel_root.excluded_rel_paths.as_slice(),
                        excluded_box_ids: sel_root.excluded_box_ids.as_slice(),
                        ancestor_excluded: false,
                    })
                } else if let (Some(enc), Some(ref rel_pfx)) = (enclosing_root, &child_rel_prefix) {
                    Some(EnclosingRootCtx {
                        root_id: enc.root_id,
                        root_name: enc.root_name,
                        effective_root_path: enc.effective_root_path,
                        sync_mode: enc.sync_mode,
                        rel_prefix: rel_pfx.as_str(),
                        excluded_rel_paths: enc.excluded_rel_paths,
                        excluded_box_ids: enc.excluded_box_ids,
                        ancestor_excluded: enc.ancestor_excluded || directly_excluded,
                    })
                } else {
                    None
                };

                for sub in &entries {
                    if !folder_item_matches_search(state, sub, search_lower) {
                        continue;
                    }
                    if sub.item_type == "folder" {
                        render_child_folder_row(
                            ui,
                            state,
                            bridge,
                            sub,
                            &child_base,
                            next_enclosing,
                            fuse_available,
                            search_lower,
                            depth + 1,
                        );
                    } else {
                        render_file_row(ui, state, bridge, sub, next_enclosing, depth + 1);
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
                bridge.pick_directory(
                    DirPickTarget::MoveRootNewPath,
                    PathBuf::from(&modal.new_path),
                );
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

        let roots_slice = state
            .daemon_status
            .as_ref()
            .map(|s| s.roots.as_slice())
            .unwrap_or(&[]);
        let check = validate_sync_path_not_in_state_root(&modal.new_path, state.paths.root())
            .and_then(|_| {
                validate_sync_path_no_root_overlap_for_mode(
                    &modal.new_path,
                    modal.sync_mode,
                    roots_slice,
                    Some(modal.root_id),
                    Some(&modal.box_folder_id),
                )
            });
        if let Err(ref err) = check {
            ui.colored_label(palette.danger, err);
        } else if modal.sync_mode != SyncMode::OnlineOnly
            && Path::new(modal.new_path.trim()) != Path::new(modal.current_path.trim())
            && dir_has_non_ignored_entries(Path::new(modal.new_path.trim()))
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
                    let mut adopt = AdoptionModalState::open(
                        modal.new_path.trim().to_string(),
                        modal.box_folder_id.clone(),
                        modal.root_name.clone(),
                        modal.sync_mode,
                    );
                    if modal.as_override {
                        adopt.local_override_path = Some(modal.new_path.trim().to_string());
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
                bridge.pick_directory(
                    DirPickTarget::CustomSelectOverride,
                    PathBuf::from(&modal.override_path),
                );
            }
        });

        let roots_slice = state
            .daemon_status
            .as_ref()
            .map(|s| s.roots.as_slice())
            .unwrap_or(&[]);
        let check = validate_sync_path_not_in_state_root(&modal.override_path, state.paths.root())
            .and_then(|_| {
                validate_sync_path_no_root_overlap_for_mode(
                    &modal.override_path,
                    modal.sync_mode,
                    roots_slice,
                    None,
                    Some(&modal.box_folder_id),
                )
            });
        if let Err(ref err) = check {
            ui.colored_label(palette.danger, err);
        } else if modal.sync_mode != SyncMode::OnlineOnly
            && dir_has_non_ignored_entries(Path::new(modal.override_path.trim()))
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
                    let target_path = modal.override_path.trim().to_string();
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

fn render_dirty_modal(ctx: &egui::Context, state: &mut UiAppState, bridge: &IpcBridge) {
    let Some(modal) = state.dirty_modal.clone() else {
        return;
    };
    let palette = state.palette();
    let mut keep_open = true;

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
            egui::ScrollArea::vertical()
                .id_salt("dirty_deselect_paths_scroll")
                .max_height(150.0)
                .show(ui, |ui| {
                    for p in modal.dirty_paths.iter().take(50) {
                        ui.label(format!("📄 {}", bidi_display(p)));
                    }
                });
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add(primary_button(palette, "Upload Changes First"))
                    .clicked()
                {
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
                if ui
                    .button(
                        egui::RichText::new("Discard Local Changes").color(palette.danger),
                    )
                    .clicked()
                {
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
