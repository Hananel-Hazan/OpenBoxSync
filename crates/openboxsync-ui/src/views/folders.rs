use crate::fonts::bidi_display;
use crate::ipc_bridge::{DirPickTarget, IpcBridge};
use crate::state::{
    dir_has_non_ignored_entries, find_enclosing_disk_root_summary, format_bytes,
    validate_hydration_cache_ui_path, validate_sync_path_no_root_overlap_for_mode,
    validate_sync_path_not_in_state_root, AdoptionModalState, CustomSelectModal,
    FolderChildrenState, MoveRootModal, RenameOnlineOnlyModal, UiAppState,
};
use openboxsync_core::db::SyncMode;
use openboxsync_core::ipc::{
    BoxFolderItemDto, DaemonPhase, DeselectDirtyPolicyDto, PathBadgeEntry, PathBadgeStatus,
    RootStatusSummary,
};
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

pub fn render(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    egui::ScrollArea::vertical()
        .id_salt("folders_tab_outer_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            render_inner(ui, state, bridge);
        });

    render_move_modal(ui, state, bridge);
    render_custom_select_modal(ui, state, bridge);
    render_dirty_modal(ui, state, bridge);
}

fn render_inner(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    ui.heading("Selective Sync, Online-Only Virtual Files & Folder Mapping");
    ui.label(
        "Unselected Box folders are never stored in SQLite. Choose Active Two-Way (real-time inotify), Low-Freq Clone (24h/manual scan), or Online-Only (0 B at rest on-demand FUSE mount).",
    );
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
                    ui.label(
                        "Your Box account is connected, but background syncing is waiting for setup activation.",
                    );
                    if ui
                        .button("Activate Syncing Now")
                        .on_hover_text(
                            "Marks first-run setup complete, records your host machine ID safety lock, and starts syncing/mounting your configured folders immediately.",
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

    let fuse_available = state
        .system_info
        .as_ref()
        .map(|s| s.fuse_available)
        .unwrap_or(true);

    // Section 1: Configured Sync Roots
    ui.group(|ui| {
        ui.horizontal_wrapped(|ui| {
            ui.strong("Configured Sync Folders");
            if ui
                .button("Sync Now")
                .on_hover_text(
                    "Checks Box immediately for remote cloud changes, flushes pending Online-Only edits, and reconciles all enabled sync folders.",
                )
                .clicked()
            {
                bridge.sync_now(None);
            }
            if ui
                .button("Scan All Local")
                .on_hover_text(
                    "Forces a full local disk scan across Active Two-Way and Low-Freq Clone folders.",
                )
                .clicked()
            {
                bridge.scan_now(None);
            }
            let auth_ok = state
                .daemon_status
                .as_ref()
                .is_some_and(|s| s.auth_configured);
            if ui
                .add_enabled(auth_ok, egui::Button::new("Adopt Existing Folder..."))
                .on_hover_text(
                    "Link a pre-existing local directory (e.g. migrated from Windows Box Sync / Box Drive) in place with a read-only pre-flight dry-run diff and 0 B transfer for identical files.",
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
                        "Adds or removes the OpenBoxSync launcher icon in your Linux Start / Application Menu (~/.local/share/applications/openboxsync.desktop).",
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
            for root in &roots {
                render_configured_root_row(ui, state, bridge, root, &roots, fuse_available);
                ui.separator();
            }
        }
    });

    ui.add_space(8.0);

    // Section 2: Hydration Cache & Opt-In File Manager Badges
    render_hydration_and_badges_panel(ui, state, bridge);

    ui.add_space(8.0);

    // Section 3: Lazy Box Folder Browser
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
}

fn render_configured_root_row(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    root: &RootStatusSummary,
    all_roots: &[RootStatusSummary],
    fuse_available: bool,
) {
    let badge_opt = state.badge_for_path(&root.effective_path).cloned();
    let enclosing_parent = find_enclosing_disk_root_summary(all_roots, root);

    ui.horizontal_wrapped(|ui| {
        ui.strong(bidi_display(&root.name).as_ref());
        if let Some(ref b) = badge_opt {
            render_inline_badge_pill(ui, b);
        }
        if let Some(parent) = enclosing_parent {
            ui.colored_label(
                egui::Color32::from_rgb(56, 189, 248),
                format!("[Carved out in {}]", bidi_display(&parent.name)),
            )
            .on_hover_text(
                "This subfolder is mounted as an Online-Only (0 B) FUSE carve-out inside a locally synced parent folder.",
            );
        }
        ui.monospace(format!("(Box ID: {})", root.box_folder_id));
        ui.label("|");
        ui.monospace(bidi_display(&root.effective_path).as_ref());
        if root.sync_mode == SyncMode::OnlineOnly {
            ui.label("| FUSE virtual mount (0 B unpinned DB rows)")
                .on_hover_text(
                    "Mounted via pure-Rust /dev/fuse: unpinned cloud files take 0 bytes on disk when idle and 0 rows in SQLite.",
                );
        } else {
            ui.label(format!(
                "| tracked: {} | inotify: {}",
                root.tracked_items,
                if root.watched_by_inotify { "on" } else { "off" }
            ))
            .on_hover_text(
                "• tracked: Number of synced files & folders indexed in SQLite for this root.\n• inotify: Whether Linux real-time filesystem watching is active.",
            );
        }
    });

    ui.horizontal_wrapped(|ui| {
        let is_active = root.sync_mode == SyncMode::ActiveTwoWay;
        let is_clone = root.sync_mode == SyncMode::LowFreqClone;
        let is_online = root.sync_mode == SyncMode::OnlineOnly;

        if let Some(parent) = enclosing_parent {
            if ui
                .button("Restore Local Sync")
                .on_hover_text(format!(
                    "Unmounts this Online-Only carve-out, removes its exclusion from `{}`, and hydrates files back onto native Linux disk.",
                    parent.name
                ))
                .clicked()
            {
                bridge.restore_subtree_local(root.effective_path.clone());
            }
        } else {
            if ui
                .selectable_label(is_active, "Active Two-Way")
                .on_hover_text(
                    "Real-time two-way sync: keeps full local copies on disk and watches local edits continuously via Linux inotify.",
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
                    "Archive / secondary-drive mode: keeps local copies updated from Box live, scanning local disk once per 24h (zero inotify watches).",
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

            let online_tip = if fuse_available {
                "On-Demand Virtual Files (/dev/fuse): shows real cloud file names & sizes at 0 B local disk usage, streams blocks into a bounded cache on open, and sweeps unused blocks back to 0 B when idle."
            } else {
                "Unavailable: install Linux fuse3 (/dev/fuse + fusermount3) to enable Online-Only virtual mounts."
            };
            if ui
                .add_enabled(
                    fuse_available || is_online,
                    egui::SelectableLabel::new(is_online, "Online-Only (On-Demand)"),
                )
                .on_hover_text(online_tip)
                .clicked()
                && !is_online
            {
                bridge.upsert_sync_root(
                    root.box_folder_id.clone(),
                    root.name.clone(),
                    SyncMode::OnlineOnly,
                    root.effective_path.clone(),
                    None,
                );
            }
        }

        if is_online {
            let root_pinned = badge_opt.as_ref().is_some_and(|b| b.pinned);
            if root_pinned {
                if ui
                    .button("Make Online-Only")
                    .on_hover_text(
                        "Unpins this Online-Only folder and frees clean pinned offline copies so local disk usage drops back to 0 B.",
                    )
                    .clicked()
                {
                    bridge.set_path_pinned(root.effective_path.clone(), false);
                }
            } else if ui
                .button("Keep All Offline")
                .on_hover_text(
                    "Pins and downloads all files in this Online-Only folder so they stay available offline without idle eviction.",
                )
                .clicked()
            {
                bridge.set_path_pinned(root.effective_path.clone(), true);
            }

            if root.box_folder_id != "0"
                && ui
                    .button("Rename / Move...")
                    .on_hover_text(
                        "Atomically unmounts, renames or moves this Online-Only folder on Box and locally, updates parent exclusions, and remounts.",
                    )
                    .clicked()
            {
                state.rename_online_only_modal = Some(RenameOnlineOnlyModal::open(root));
            }
        } else if ui
            .button("Scan Now")
            .on_hover_text(
                "Immediately scans this folder on local disk and reconciles any local or remote changes with Box.",
            )
            .clicked()
        {
            bridge.scan_now(Some(root.id));
        }

        if enclosing_parent.is_none()
            && ui
                .button("Move / Remap Path...")
                .on_hover_text(
                    "Moves or re-maps this synced folder to another Linux directory or external drive while preserving its .openboxsync-root UUID safety marker.",
                )
                .clicked()
        {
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
        }
        if ui
            .button("Deselect (Strict)")
            .on_hover_text(
                "Dropbox-style selective sync removal: stops syncing/mounting this folder, deletes clean local copies, and reclaims SQLite space (never deletes from Box).",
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

    if !root.excluded_rel_paths.is_empty() {
        egui::CollapsingHeader::new(format!(
            "Excluded Subfolders / Paths ({}) — click to re-include or mount Online-Only",
            root.excluded_rel_paths.len()
        ))
        .id_salt(("root_excluded_paths", root.id))
        .default_open(false)
        .show(ui, |ui| {
            let max_h = (root.excluded_rel_paths.len() as f32 * 26.0).clamp(40.0, 180.0);
            egui::ScrollArea::vertical()
                .id_salt(("root_excluded_scroll", root.id))
                .max_height(max_h)
                .show(ui, |ui| {
                    for rel in &root.excluded_rel_paths {
                        ui.horizontal_wrapped(|ui| {
                            ui.monospace(bidi_display(rel).as_ref());
                            if ui
                                .small_button("Include in Sync")
                                .on_hover_text(
                                    "Removes this Selective Sync exclusion and starts syncing this path inside its parent folder.",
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
                            if root.sync_mode != SyncMode::OnlineOnly {
                                let target_sub = Path::new(&root.effective_path)
                                    .join(rel)
                                    .display()
                                    .to_string();
                                if ui
                                    .add_enabled(
                                        fuse_available,
                                        egui::Button::new("+ Online-Only (0 B)").small(),
                                    )
                                    .on_hover_text(if fuse_available {
                                        "Mounts this excluded Box subfolder on demand as a 0 B Online-Only FUSE carve-out."
                                    } else {
                                        "Requires /dev/fuse + fusermount3 (`fuse3` package) on the host."
                                    })
                                    .clicked()
                                {
                                    bridge.make_subtree_online_only(target_sub);
                                }
                            }
                        });
                    }
                });
        });
    }
}

fn render_hydration_and_badges_panel(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
) {
    ui.group(|ui| {
        ui.horizontal_wrapped(|ui| {
            ui.strong("Online-Only Hydration Cache & File Manager Badges");
            if ui
                .small_button("Refresh")
                .on_hover_text("Refreshes live hydration cache usage and file manager badge status.")
                .clicked()
            {
                bridge.refresh_hydration_status();
                bridge.refresh_badges_status();
            }
        });
        ui.separator();

        if let Some(hyd) = state.hydration_status.clone() {
            let max_b = hyd.max_cache_bytes.max(1);
            let ratio = (hyd.clean_cache_bytes as f32 / max_b as f32).clamp(0.0, 1.0);
            let usage_text = format!(
                "Clean Cache Used: {} / {} (drops to 0 B after {}s idle)",
                format_bytes(hyd.clean_cache_bytes as i64),
                format_bytes(hyd.max_cache_bytes as i64),
                hyd.idle_evict_secs
            );

            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::ProgressBar::new(ratio)
                        .desired_width(340.0)
                        .text(usage_text),
                )
                .on_hover_text(
                    "4 MiB HTTP Range block LRU pool bounded strictly by Max Cache Size.\nClosed clean unpinned blocks are automatically swept back to 0 B when idle.",
                );

                let can_empty = hyd.clean_cache_bytes > 0 || hyd.clean_block_count > 0;
                if ui
                    .add_enabled(can_empty, egui::Button::new("Empty Cache Now"))
                    .on_hover_text(
                        "Immediately evicts all closed clean unpinned cached blocks down to 0 B.\nPinned Offline files and unsynced local edits are never evicted.",
                    )
                    .clicked()
                {
                    bridge.empty_hydration_cache();
                }

                if hyd.clean_cache_bytes == 0 {
                    ui.colored_label(
                        egui::Color32::from_rgb(34, 197, 94),
                        "✓ 0 B clean cache on disk (idle)",
                    );
                }
            });

            ui.horizontal_wrapped(|ui| {
                ui.weak(format!(
                    "Pinned Offline: {} ({} file(s)) • Dirty Unsynced (Locked): {} ({} file(s)) • Mounted Online-Only Roots: {}",
                    format_bytes(hyd.pinned_bytes as i64),
                    hyd.pinned_file_count,
                    format_bytes(hyd.dirty_locked_bytes as i64),
                    hyd.dirty_file_count,
                    hyd.mounted_online_only_roots
                ));
            });
            ui.add_space(4.0);
        }

        // Editable Max Cache Size & Idle Clean-Up Timeout
        ui.horizontal_wrapped(|ui| {
            ui.label("Max Cache Size (MiB):")
                .on_hover_text(
                    "Maximum disk budget for unpinned Online-Only read blocks. Files larger than Max Cache Size (e.g. an 8 GB video inside a 2 GB cap) stream seamlessly via 4 MiB chunks without ENOSPC.",
                );
            if ui
                .add(
                    egui::TextEdit::singleline(&mut state.hydration_form.max_cache_mb_input)
                        .desired_width(80.0),
                )
                .changed()
            {
                state.hydration_form.limits_dirty = true;
            }
            for (lbl, mb) in [
                ("512 MB", 512u64),
                ("2 GB", 2048),
                ("5 GB", 5120),
                ("10 GB", 10240),
            ] {
                if ui.small_button(lbl).clicked() {
                    state.hydration_form.set_preset_max_mb(mb);
                }
            }

            ui.separator();
            ui.label("Idle Clean-Up Timeout (s):")
                .on_hover_text(
                    "Seconds after a file is closed before its clean unpinned cache blocks are deleted from disk, returning cache usage to 0 B.",
                );
            if ui
                .add(
                    egui::TextEdit::singleline(&mut state.hydration_form.idle_evict_secs_input)
                        .desired_width(70.0),
                )
                .changed()
            {
                state.hydration_form.limits_dirty = true;
            }
            for (lbl, secs) in [("1m", 60u64), ("5m", 300), ("15m", 900), ("1h", 3600)] {
                if ui.small_button(lbl).clicked() {
                    state.hydration_form.set_preset_idle_secs(secs);
                }
            }

            let parsed_limits = state.hydration_form.parse_limits();
            if ui
                .add_enabled(parsed_limits.is_ok(), egui::Button::new("Save Cache Limits"))
                .on_hover_text("Applies Max Cache Size and Idle Clean-Up Timeout immediately.")
                .clicked()
            {
                if let Ok((max_bytes, idle_secs)) = parsed_limits {
                    state.hydration_form.limits_dirty = false;
                    bridge.update_hydration_settings(max_bytes, idle_secs, None);
                }
            }
        });

        if let Err(limit_err) = state.hydration_form.parse_limits() {
            ui.colored_label(egui::Color32::from_rgb(239, 68, 68), limit_err);
        }

        ui.add_space(4.0);

        // Editable Cache Location
        let roots_slice = state
            .daemon_status
            .as_ref()
            .map(|s| s.roots.as_slice())
            .unwrap_or(&[]);
        let default_cache_str = state
            .paths
            .default_hydration_cache_dir()
            .display()
            .to_string();
        let is_default_loc = state.hydration_form.cache_dir_input.trim() == default_cache_str;

        ui.horizontal_wrapped(|ui| {
            ui.label("Cache Location:")
                .on_hover_text(
                    "Defaults to <state_root>/hydration-cache/ (portable inside .AppImage.home/). Can be moved to any fast local SSD outside synced folders.",
                );
            if ui
                .add(
                    egui::TextEdit::singleline(&mut state.hydration_form.cache_dir_input)
                        .desired_width(340.0),
                )
                .changed()
            {
                state.hydration_form.cache_dir_dirty = true;
            }
            if is_default_loc {
                ui.colored_label(
                    egui::Color32::from_rgb(56, 189, 248),
                    "(Portable Default)",
                );
            }
            if ui
                .button("Browse...")
                .on_hover_text(
                    "Pick a custom hydration cache directory via sanitized host dialog (or built-in fallback picker).",
                )
                .clicked()
            {
                bridge.pick_directory(
                    DirPickTarget::HydrationCacheDir,
                    PathBuf::from(state.hydration_form.cache_dir_input.trim()),
                );
            }

            let path_check = validate_hydration_cache_ui_path(
                &state.hydration_form.cache_dir_input,
                &state.paths,
                roots_slice,
            );
            if ui
                .add_enabled(path_check.is_ok(), egui::Button::new("Move Cache"))
                .on_hover_text(
                    "Migrates locked dirty edits, pinned offline files, and warm blocks live to the selected directory.",
                )
                .clicked()
            {
                let target = state.hydration_form.cache_dir_input.trim().to_string();
                state.hydration_form.cache_dir_dirty = false;
                bridge.move_hydration_cache(target);
            }
            if !is_default_loc
                && ui
                    .small_button("Reset to Default")
                    .on_hover_text(format!("Move cache back to `{default_cache_str}`."))
                    .clicked()
            {
                state.hydration_form.cache_dir_input = default_cache_str.clone();
                state.hydration_form.cache_dir_dirty = false;
                bridge.move_hydration_cache(default_cache_str);
            }
        });

        if let Err(cache_err) = validate_hydration_cache_ui_path(
            &state.hydration_form.cache_dir_input,
            &state.paths,
            roots_slice,
        ) {
            ui.colored_label(egui::Color32::from_rgb(239, 68, 68), cache_err);
        }

        ui.separator();

        // Strictly Opt-In File Manager Badges & Context Menus Toggle
        let mut badges_on = state
            .badges_status
            .as_ref()
            .map(|b| b.enabled)
            .or_else(|| state.daemon_status.as_ref().map(|s| s.badges_enabled))
            .unwrap_or(false);

        ui.horizontal_wrapped(|ui| {
            if ui
                .checkbox(
                    &mut badges_on,
                    "Enable File Manager Badges & Context Menus (Opt-In)",
                )
                .on_hover_text(
                    "Strictly opt-in host integration (`openboxsync badges install | uninstall`):\n\
                     • KDE Plasma 6 Dolphin: KF6 KOverlayIconPlugin + right-click Service Menu (Always Keep Offline / Make Online-Only).\n\
                     • GNOME Files (Nautilus), Cinnamon (Nemo), MATE (Caja): Python Unix-socket extension + status emblems.\n\
                     • XFCE (Thunar): Reversible uca.xml right-click actions + GIO emblems.\n\n\
                     Unchecking removes 100% of OpenBoxSync-managed plugin/menu files from your home folder.",
                )
                .changed()
            {
                bridge.set_file_manager_badges(badges_on);
            }

            if let Some(ref b_dto) = state.badges_status {
                let active_labels: Vec<&str> = b_dto
                    .targets
                    .iter()
                    .filter(|t| t.installed)
                    .map(|t| t.label.as_str())
                    .collect();
                if active_labels.is_empty() {
                    ui.weak("(Disabled — zero files written outside state directory)");
                } else {
                    ui.colored_label(
                        egui::Color32::from_rgb(34, 197, 94),
                        format!("Active: {}", active_labels.join(" • ")),
                    );
                }
            }
        });
    });
}

fn render_inline_badge_pill(ui: &mut egui::Ui, badge: &PathBadgeEntry) {
    let (text, color, tip) = match badge.status {
        PathBadgeStatus::Syncing => (
            "🔄 Syncing",
            egui::Color32::from_rgb(56, 189, 248),
            "Item or descendant is actively syncing, hydrating, or awaiting upload to Box.",
        ),
        PathBadgeStatus::Error => (
            "⚠️ Error",
            egui::Color32::from_rgb(239, 68, 68),
            badge
                .detail
                .as_deref()
                .unwrap_or("Upload rejected or conflict pending resolution."),
        ),
        PathBadgeStatus::PartialOffline => (
            "⛅ Partial Offline",
            egui::Color32::from_rgb(245, 158, 11),
            "Folder contains a mix of Pinned/Offline items and Online-Only cloud items.",
        ),
        PathBadgeStatus::Offline => {
            if badge.sync_mode == Some(SyncMode::OnlineOnly) && badge.pinned {
                (
                    "✅ Offline (Pinned)",
                    egui::Color32::from_rgb(34, 197, 94),
                    "Pinned offline ('Always Keep Offline'): stored locally and exempt from idle cache eviction.",
                )
            } else if badge.sync_mode == Some(SyncMode::OnlineOnly) {
                (
                    "✅ Cached",
                    egui::Color32::from_rgb(34, 197, 94),
                    "Currently cached in the hydration pool; will return to 0 B Online-Only after the idle timeout.",
                )
            } else {
                (
                    "✅ Offline",
                    egui::Color32::from_rgb(34, 197, 94),
                    "Synced and available offline on local disk.",
                )
            }
        }
        PathBadgeStatus::OnlineOnly => (
            "☁️ Online-Only",
            egui::Color32::from_rgb(148, 163, 184),
            "0 B local disk usage; streams on demand from Box when opened.",
        ),
        PathBadgeStatus::Ignored | PathBadgeStatus::Untracked => return,
    };

    ui.colored_label(color, text).on_hover_text(tip);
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

    let box_root_owned = state
        .daemon_status
        .as_ref()
        .and_then(|s| s.roots.iter().find(|r| r.box_folder_id == "0").cloned());

    let fuse_available = state
        .system_info
        .as_ref()
        .map(|s| s.fuse_available)
        .unwrap_or(true);

    egui::ScrollArea::vertical()
        .id_salt("box_lazy_folder_tree_scroll")
        .max_height(320.0)
        .show(ui, |ui| {
            let root_ctx = box_root_owned.as_ref().map(|r| EnclosingRootCtx {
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
                "0",
                "All Files (Box Root)",
                &default_root,
                root_ctx,
                fuse_available,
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
    enclosing_root: Option<EnclosingRootCtx<'_>>,
    fuse_available: bool,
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
                } else {
                    let visible = state.collect_visible_badge_query_paths();
                    if !visible.is_empty() {
                        bridge.query_path_badges(visible);
                    }
                }
            }
        }
        ui.strong(bidi_display(label).as_ref());
        ui.monospace(format!("#{folder_id}"));
        if let Some(enc) = enclosing_root {
            if enc.rel_prefix.is_empty() {
                if let Some(b) = state.badge_for_path(enc.effective_root_path).cloned() {
                    render_inline_badge_pill(ui, &b);
                }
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
                        fuse_available,
                        depth + 1,
                    );
                } else {
                    render_file_row(ui, state, bridge, entry, enclosing_root, depth + 1);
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

fn render_file_row(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    entry: &BoxFolderItemDto,
    enclosing_root: Option<EnclosingRootCtx<'_>>,
    depth: usize,
) {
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
        ui.add_space((depth * 18 + 20) as f32);
        let sz = entry.size.map(format_bytes).unwrap_or_default();
        ui.label(format!("[file] {}  ({sz})", bidi_display(&entry.name)));

        if let Some(ref b) = badge_opt {
            render_inline_badge_pill(ui, b);
        }

        if let Some(enc) = enclosing_root {
            if ancestor_excluded {
                ui.colored_label(
                    egui::Color32::from_rgb(148, 163, 184),
                    "(excluded via parent)",
                );
            } else if directly_excluded {
                ui.colored_label(egui::Color32::from_rgb(245, 158, 11), "[Excluded]")
                    .on_hover_text("This file is currently excluded via Selective Sync.");
                if let Some(ref rel) = file_rel {
                    if ui
                        .small_button("Include")
                        .on_hover_text("Removes the exclusion and starts syncing this file.")
                        .clicked()
                    {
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
                        if ui
                            .small_button("Make Online-Only")
                            .on_hover_text(
                                "Removes the clean offline copy from local disk so this file uses 0 B locally (stays safe in Box).",
                            )
                            .clicked()
                        {
                            bridge.set_path_pinned(path_str.clone(), false);
                        }
                    } else if ui
                        .small_button("Keep Offline")
                        .on_hover_text(
                            "Downloads and pins this file offline so it stays available without internet and is never evicted when idle.",
                        )
                        .clicked()
                    {
                        bridge.set_path_pinned(path_str.clone(), true);
                    }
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
    depth: usize,
) {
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
                } else {
                    let visible = state.collect_visible_badge_query_paths();
                    if !visible.is_empty() {
                        bridge.query_path_badges(visible);
                    }
                }
            }
        }

        ui.label(format!("[dir] {}", bidi_display(&entry.name)));
        if let Some(ref b) = badge_opt {
            render_inline_badge_pill(ui, b);
        }

        match (entry.selected_root_id, entry.sync_mode) {
            (Some(rid), Some(mode)) => {
                ui.colored_label(
                    egui::Color32::from_rgb(34, 197, 94),
                    format!("[{mode:?}]"),
                )
                .on_hover_text("This Box folder is currently selected locally.");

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
                    if let Some(ref sel_root) = matched_selected_root {
                        let is_carved_out = state
                            .daemon_status
                            .as_ref()
                            .is_some_and(|st| find_enclosing_disk_root_summary(&st.roots, sel_root).is_some());
                        if is_carved_out
                            && ui
                                .small_button("Restore Local Sync")
                                .on_hover_text(
                                    "Unmounts this Online-Only carve-out and restores full native local sync inside its parent folder.",
                                )
                                .clicked()
                        {
                            bridge.restore_subtree_local(sel_root.effective_path.clone());
                        }
                        if sel_root.box_folder_id != "0"
                            && ui
                                .small_button("Rename...")
                                .on_hover_text(
                                    "Atomically renames or moves this Online-Only folder on Box and locally.",
                                )
                                .clicked()
                        {
                            state.rename_online_only_modal =
                                Some(RenameOnlineOnlyModal::open(sel_root));
                        }
                    }
                }

                if ui
                    .small_button("Deselect")
                    .on_hover_text(
                        "Stops syncing/mounting this folder and removes clean local copies from Linux disk (never deletes anything from Box).",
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
                if let Some(enc) = enclosing_root {
                    if enc.ancestor_excluded {
                        ui.colored_label(
                            egui::Color32::from_rgb(148, 163, 184),
                            "(excluded via parent)",
                        )
                        .on_hover_text(
                            "An ancestor folder is excluded via Selective Sync. Re-include the parent folder or map this folder to a separate drive.",
                        );
                        if ui
                            .small_button("Map Drive...")
                            .on_hover_text(
                                "Sync or mount this subfolder on a separate external drive or directory outside its parent sync folder.",
                            )
                            .clicked()
                        {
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
                        ui.colored_label(egui::Color32::from_rgb(245, 158, 11), "[Excluded]")
                            .on_hover_text(format!(
                                "Excluded via Selective Sync inside `{}` (not downloaded locally).",
                                enc.root_name
                            ));
                        if let Some(ref rel_pfx) = child_rel_prefix {
                            if ui
                                .small_button("Include in Sync")
                                .on_hover_text(format!(
                                    "Removes this exclusion and starts syncing this subfolder locally inside `{}`.",
                                    enc.root_name
                                ))
                                .clicked()
                            {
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
                                        egui::Button::new("+ Online-Only (0 B)").small(),
                                    )
                                    .on_hover_text(if fuse_available {
                                        "Mounts this excluded Box subfolder on demand as a 0 B Online-Only FUSE carve-out inside its parent folder."
                                    } else {
                                        "Requires /dev/fuse + fusermount3 (`fuse3` package) on the host."
                                    })
                                    .clicked()
                                {
                                    bridge.make_subtree_online_only(dir_path.clone());
                                }
                            }
                        }
                        if ui
                            .small_button("Map Drive...")
                            .on_hover_text(
                                "Sync or mount this subfolder on a separate external drive or directory outside its parent sync folder.",
                            )
                            .clicked()
                        {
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
                        ui.colored_label(
                            egui::Color32::from_rgb(148, 163, 184),
                            format!("(in {})", bidi_display(enc.root_name)),
                        )
                        .on_hover_text("Included inside an active parent sync folder.");

                        if enc.sync_mode == SyncMode::OnlineOnly {
                            if let Some(ref dir_path) = folder_local_path {
                                let is_pinned = badge_opt.as_ref().is_some_and(|b| b.pinned);
                                if is_pinned {
                                    if ui
                                        .small_button("Make Online-Only")
                                        .on_hover_text(
                                            "Unpins this subfolder and frees clean offline copies back to 0 B.",
                                        )
                                        .clicked()
                                    {
                                        bridge.set_path_pinned(dir_path.clone(), false);
                                    }
                                } else if ui
                                    .small_button("Keep Offline")
                                    .on_hover_text(
                                        "Recursively pins and downloads all files in this subfolder for offline access.",
                                    )
                                    .clicked()
                                {
                                    bridge.set_path_pinned(dir_path.clone(), true);
                                }
                            }
                        } else if let Some(ref dir_path) = folder_local_path {
                            if ui
                                .add_enabled(
                                    fuse_available,
                                    egui::Button::new("Make Online-Only (0 B)").small(),
                                )
                                .on_hover_text(if fuse_available {
                                    "Carves out this subfolder as a 0 B Online-Only FUSE mount inside its synced parent folder (requires zero unsynced edits)."
                                } else {
                                    "Requires /dev/fuse + fusermount3 (`fuse3` package) on the host."
                                })
                                .clicked()
                            {
                                bridge.make_subtree_online_only(dir_path.clone());
                            }
                        }

                        if ui
                            .small_button("Map Drive...")
                            .on_hover_text(
                                "Sync or mount this subfolder on a separate external drive or directory outside its parent sync folder.",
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
                                    "Selective Sync exclude: skips this subfolder inside its parent folder, removes clean local copies, and leaves Box untouched.",
                                )
                                .clicked()
                            {
                                bridge.deselect_subtree(
                                    enc.root_id,
                                    enc.root_name.to_string(),
                                    rel_pfx.clone(),
                                    DeselectDirtyPolicyDto::AbortIfDirty,
                                );
                            }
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
                        .add_enabled(fuse_available, egui::Button::new("+ Online-Only").small())
                        .on_hover_text(if fuse_available {
                            "Mount this Box folder in Online-Only (On-Demand) virtual mode: 0 B disk usage at rest, streaming hydration on open, and automatic idle cleanup."
                        } else {
                            "Install fuse3 (/dev/fuse + fusermount3) to enable Online-Only virtual folders."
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
                    if ui
                        .small_button("Map Drive...")
                        .on_hover_text(
                            "Choose a custom Linux folder or external drive for this Box folder and pick Active Two-Way, Low-Freq Clone, or Online-Only.",
                        )
                        .clicked()
                    {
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
                    }
                    if ui
                        .small_button("Adopt...")
                        .on_hover_text(
                            "Link an existing local copy of this Box folder in place with a read-only dry-run diff and 0 B transfer for identical files.",
                        )
                        .clicked()
                    {
                        state.adoption_modal = Some(AdoptionModalState::open(
                            target_default,
                            entry.id.clone(),
                            entry.name.clone(),
                            SyncMode::ActiveTwoWay,
                        ));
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
                    if sub.item_type == "folder" {
                        render_child_folder_row(
                            ui,
                            state,
                            bridge,
                            sub,
                            &child_base,
                            next_enclosing,
                            fuse_available,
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
                ui.colored_label(egui::Color32::from_rgb(239, 68, 68), err);
            } else if modal.sync_mode != SyncMode::OnlineOnly
                && Path::new(modal.new_path.trim()) != Path::new(modal.current_path.trim())
                && dir_has_non_ignored_entries(Path::new(modal.new_path.trim()))
            {
                ui.add_space(4.0);
                ui.group(|ui| {
                    ui.colored_label(
                        egui::Color32::from_rgb(245, 158, 11),
                        "Destination already contains files (Move will refuse to overwrite them).",
                    );
                    if ui
                        .button("Adopt Pre-Existing Directory Instead...")
                        .on_hover_text(
                            "Opens the read-only Folder Adoption Wizard so identical files link at 0 B without overwriting local data.",
                        )
                        .clicked()
                    {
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
    let fuse_available = state
        .system_info
        .as_ref()
        .map(|s| s.fuse_available)
        .unwrap_or(true);
    let mut keep_open = true;
    egui::Window::new(format!("Map Box Folder `{}`", bidi_display(&modal.name)))
        .collapsible(false)
        .resizable(false)
        .open(&mut keep_open)
        .show(ui.ctx(), |ui| {
            ui.horizontal_wrapped(|ui| {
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
                ui.add_enabled_ui(fuse_available, |ui| {
                    ui.radio_value(
                        &mut modal.sync_mode,
                        SyncMode::OnlineOnly,
                        "Online-Only (On-Demand)",
                    );
                });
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

            let roots_slice = state
                .daemon_status
                .as_ref()
                .map(|s| s.roots.as_slice())
                .unwrap_or(&[]);
            let check =
                validate_sync_path_not_in_state_root(&modal.override_path, state.paths.root())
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
                ui.colored_label(egui::Color32::from_rgb(239, 68, 68), err);
            } else if modal.sync_mode != SyncMode::OnlineOnly
                && dir_has_non_ignored_entries(Path::new(modal.override_path.trim()))
            {
                ui.add_space(4.0);
                ui.group(|ui| {
                    ui.colored_label(
                        egui::Color32::from_rgb(56, 189, 248),
                        "Target directory already contains files. Adopt in-place to match identical files at 0 B without redownloading:",
                    );
                    if ui
                        .button("Adopt Pre-Existing Directory...")
                        .on_hover_text(
                            "Opens the read-only Folder Adoption Wizard for this Box folder and local path.",
                        )
                        .clicked()
                    {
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
                .id_salt("dirty_deselect_paths_scroll")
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
