//! Top-level mount point card rendering broken into header, metadata, mode controls, and expanded body.

use super::root_card::{render_mount_online_only_list, render_mount_skipped_list};
use super::tree::{render_mount_inline_tree, MountInlineTreeCtx};
use super::{render_inline_badge_pill, render_row_action_indicator};
use crate::fonts::bidi_display;
use crate::ipc_bridge::{IpcBridge, StatusActionSpec};
use crate::state::{
    path_action_key, ConfirmStopSyncModal, FolderChildrenState, MountTreeFilter, MoveRootModal,
    RenameOnlineOnlyModal, UiAppState,
};
use crate::theme::{
    card_frame, friendly_sync_mode_label, friendly_sync_mode_tooltip, header_row_with_actions_ctx,
    muted_text, status_pill, ThemePalette, Tone, UiDensity,
};
use crate::views::overview::format_with_commas;
use openboxsync_core::db::SyncMode;
use openboxsync_core::ipc::{PathBadgeEntry, RootStatusSummary};
use openboxsync_core::paths::open_url_on_host;
use openboxsync_core::safe_namemap::IncompatibleNamePolicy;
use openboxsync_core::split_backup::OversizedFilePolicy;
use openboxsync_core::transfers::format_human_bytes;

pub(super) struct MountCardRenderCtx<'a> {
    pub(super) root: &'a RootStatusSummary,
    pub(super) all_roots: &'a [RootStatusSummary],
    pub(super) fuse_available: bool,
    pub(super) auth_ok: bool,
    pub(super) single_mount: bool,
}

struct MountCardComputed<'a> {
    palette: ThemePalette,
    density: UiDensity,
    show_tech: bool,
    is_online: bool,
    is_mount_expanded: bool,
    root_key: String,
    badge_opt: Option<PathBadgeEntry>,
    child_online: Vec<RootStatusSummary>,
    ctx: &'a MountCardRenderCtx<'a>,
}

pub(super) fn render_mount_point_card(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    ctx: &MountCardRenderCtx<'_>,
) {
    let palette = state.palette();
    let density = state.density();
    let show_tech = state.show_technical();
    let badge_opt = state.badge_for_path(&ctx.root.effective_path).cloned();
    let is_online = ctx.root.sync_mode == SyncMode::OnlineOnly;
    let root_key = path_action_key(&ctx.root.effective_path);
    let child_online = state.child_online_only_roots_cached(ctx.all_roots, ctx.root.id);
    let is_mount_expanded = state.expanded_mount_points.contains(&ctx.root.id);

    let card = MountCardComputed {
        palette,
        density,
        show_tech,
        is_online,
        is_mount_expanded,
        root_key,
        badge_opt,
        child_online,
        ctx,
    };

    card_frame(palette, density).show(ui, |ui| {
        ui.set_min_width(ui.available_width());

        let root_busy = render_mount_card_header(ui, state, bridge, &card);

        ui.add_space(2.0);
        render_mount_card_path_metadata(ui, &card);

        ui.add_space(4.0);
        render_mount_card_sync_mode_row(ui, state, bridge, &card, root_busy);

        if ctx.root.sync_mode == SyncMode::BackupUploadOnly {
            render_mount_card_backup_policies(ui, bridge, &card, root_busy);
        }

        if card.is_mount_expanded {
            render_mount_card_expanded_body(ui, state, bridge, &card);
        } else {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.add_space(24.0);
                muted_text(
                    ui,
                    palette,
                    "Collapsed — click ▶ above to browse or change subfolders and files inside this mount point.",
                );
            });
        }
    });
}

fn render_mount_card_header(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    card: &MountCardComputed<'_>,
) -> bool {
    let root = card.ctx.root;
    let palette = card.palette;
    let density = card.density;
    let mut root_busy = state
        .action_queue
        .active_for_target(&card.root_key)
        .is_some();

    header_row_with_actions_ctx(
        ui,
        185.0,
        state,
        |ui, state| {
            let expand_arrow = if card.is_mount_expanded { "v" } else { "▶" };
            if ui
                .small_button(expand_arrow)
                .on_hover_text(if card.is_mount_expanded {
                    "Collapse this mount point's folder tree."
                } else {
                    "Expand to browse and manage subfolders and files inside this mount point."
                })
                .clicked()
            {
                if card.is_mount_expanded {
                    state.expanded_mount_points.remove(&root.id);
                } else {
                    state.expanded_mount_points.insert(root.id);
                    state.expanded_folders.insert(root.box_folder_id.clone());
                    if card.ctx.auth_ok
                        && matches!(
                            state.folder_cache.state_for(&root.box_folder_id),
                            FolderChildrenState::NotLoaded
                        )
                    {
                        state.folder_cache.set_loading(&root.box_folder_id);
                        bridge.load_box_folder(root.box_folder_id.clone(), None, false);
                    }
                }
            }

            let icon = if card.is_online { "☁" } else { "📁" };
            ui.label(
                egui::RichText::new(format!("{icon} {}", bidi_display(&root.name)))
                    .size(density.section_title_size())
                    .strong(),
            );

            root_busy = render_row_action_indicator(ui, state, bridge, palette, &card.root_key);

            if !root_busy {
                if let Some(ref b) = card.badge_opt {
                    render_inline_badge_pill(ui, palette, b);
                } else {
                    let mode_tone = if card.is_online {
                        Tone::Info
                    } else {
                        Tone::Success
                    };
                    status_pill(
                        ui,
                        palette,
                        mode_tone,
                        friendly_sync_mode_label(root.sync_mode),
                    );
                }
            }

            if !card.child_online.is_empty()
                && ui
                    .small_button(format!("☁ {} Online-Only", card.child_online.len()))
                    .on_hover_text(
                        "Click to view all Online-Only (0 B) subfolders inside this mount point.",
                    )
                    .clicked()
            {
                state.open_mount_tree(root.id, &root.box_folder_id, MountTreeFilter::OnlineOnly);
            }

            if !root.excluded_rel_paths.is_empty()
                && ui
                    .small_button(format!("{} Skipped", root.excluded_rel_paths.len()))
                    .on_hover_text(
                        "Click to view all skipped folders & files inside this mount point.",
                    )
                    .clicked()
            {
                state.open_mount_tree(root.id, &root.box_folder_id, MountTreeFilter::Skipped);
            }
        },
        |ui, state| {
            let busy_now = state
                .action_queue
                .active_for_target(&card.root_key)
                .is_some();
            ui.add_enabled_ui(!busy_now, |ui| {
                render_mount_card_more_menu(ui, state, bridge, card);
            });

            if ui
                .button("Open Folder")
                .on_hover_text(format!(
                    "Open {} in your file manager.",
                    root.effective_path
                ))
                .clicked()
            {
                if let Err(err) = open_url_on_host(&root.effective_path, Some(state.paths.root())) {
                    state.banner = Some((true, format!("Could not open folder: {err}")));
                }
            }
        },
    );

    root_busy
}

fn render_mount_card_more_menu(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    card: &MountCardComputed<'_>,
) {
    let root = card.ctx.root;
    let palette = card.palette;

    ui.menu_button("More...", |ui| {
        ui.set_min_width(195.0);
        if card.is_online {
            let root_pinned = card.badge_opt.as_ref().is_some_and(|b| b.pinned);
            if root_pinned {
                if ui.button("☁ Make Online-Only").clicked() {
                    state.enqueue_status_action(
                        bridge,
                        card.root_key.clone(),
                        root.name.clone(),
                        "Make Online-Only",
                        "Online-Only",
                        StatusActionSpec::SetPathPinned {
                            path: root.effective_path.clone(),
                            pinned: false,
                        },
                    );
                    ui.close_menu();
                }
            } else if ui.button("⬇ Keep All Offline").clicked() {
                state.enqueue_status_action(
                    bridge,
                    card.root_key.clone(),
                    root.name.clone(),
                    "Keep All Offline",
                    "Keeping offline",
                    StatusActionSpec::SetPathPinned {
                        path: root.effective_path.clone(),
                        pinned: true,
                    },
                );
                ui.close_menu();
            }
            if root.box_folder_id != "0" && ui.button("✏ Rename / Move...").clicked() {
                state.rename_online_only_modal = Some(RenameOnlineOnlyModal::open(root));
                ui.close_menu();
            }
        } else if ui
            .add_enabled(
                !state.scan_in_flight,
                egui::Button::new("↻ Scan Folder Now"),
            )
            .clicked()
        {
            state.scan_in_flight = true;
            bridge.scan_now(Some(root.id));
            ui.close_menu();
        }

        if root.box_folder_id != "0" && ui.button("🔗 Copy Box Link").clicked() {
            bridge.copy_box_links(vec![root.effective_path.clone()]);
            ui.close_menu();
        }
        if ui.button("🌐 Open on Box Website").clicked() {
            bridge.open_box_web_urls(vec![root.effective_path.clone()]);
            ui.close_menu();
        }
        ui.separator();

        if root.sync_mode != SyncMode::BackupUploadOnly
            && ui.button("☁ Show Unsynced Box Folders Here...").clicked()
        {
            state.open_unsynced_here_modal(bridge, root.effective_path.clone());
            ui.close_menu();
        }

        if root.sync_mode != SyncMode::BackupUploadOnly
            && ui.button("📂 Change Location...").clicked()
        {
            state.move_modal = Some(MoveRootModal {
                root_id: root.id,
                box_folder_id: root.box_folder_id.clone(),
                root_name: root.name.clone(),
                sync_mode: root.sync_mode,
                current_path: root.effective_path.clone(),
                new_path: root.effective_path.clone(),
                as_override: root.box_folder_id != "0",
                move_existing_files: !matches!(
                    root.sync_mode,
                    SyncMode::OnlineOnly | SyncMode::BackupUploadOnly
                ),
            });
            ui.close_menu();
        }

        ui.separator();
        if ui
            .button(
                egui::RichText::new("Stop Syncing This Folder...").color(palette.danger),
            )
            .on_hover_text(
                "Stops syncing this mount point (asks whether to keep local files on disk or remove clean local copies). Your files in Box are never deleted.",
            )
            .clicked()
        {
            state.confirm_stop_sync_modal = Some(ConfirmStopSyncModal {
                root_id: root.id,
                root_name: root.name.clone(),
                effective_path: root.effective_path.clone(),
                sync_mode: root.sync_mode,
                target_key: card.root_key.clone(),
            });
            ui.close_menu();
        }
    });
}

fn render_mount_card_path_metadata(ui: &mut egui::Ui, card: &MountCardComputed<'_>) {
    let root = card.ctx.root;
    let palette = card.palette;
    let cloud_label = if root.box_folder_id == "0" {
        "☁ Box: All Files".to_string()
    } else {
        format!("☁ Box: {}", bidi_display(&root.name))
    };

    ui.horizontal_wrapped(|ui| {
        ui.add_space(24.0);
        muted_text(ui, palette, cloud_label);
        muted_text(ui, palette, "->");
        ui.label(
            egui::RichText::new(format!("💻 {}", bidi_display(&root.effective_path)))
                .color(palette.text_primary),
        );
        if card.is_online {
            muted_text(ui, palette, "• 0 B used when idle");
        } else {
            muted_text(
                ui,
                palette,
                format!(
                    "• {} local item{}",
                    format_with_commas(root.tracked_items.max(0) as u64),
                    if root.tracked_items == 1 { "" } else { "s" }
                ),
            );
        }
        if card.show_tech {
            let tech_str = if card.is_online {
                format!(
                    "• Box ID: {} • {}",
                    root.box_folder_id,
                    if cfg!(windows) {
                        "Cloud Files"
                    } else {
                        "FUSE mount"
                    }
                )
            } else {
                format!(
                    "• Box ID: {} • {}: {}",
                    root.box_folder_id,
                    if cfg!(windows) {
                        "Live watch"
                    } else {
                        "inotify"
                    },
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
}

fn render_mount_card_sync_mode_row(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    card: &MountCardComputed<'_>,
    root_busy: bool,
) {
    let root = card.ctx.root;
    let palette = card.palette;
    let fuse_available = card.ctx.fuse_available;

    ui.horizontal_wrapped(|ui| {
        ui.add_space(24.0);
        muted_text(ui, palette, "Sync mode:");
        for mode in [
            SyncMode::ActiveTwoWay,
            SyncMode::LowFreqClone,
            SyncMode::OnlineOnly,
            SyncMode::BackupUploadOnly,
        ] {
            let selected = root.sync_mode == mode;
            let enabled = !root_busy
                && (mode != SyncMode::OnlineOnly
                    || ((fuse_available || card.is_online)
                        && root.sync_mode != SyncMode::BackupUploadOnly));
            let tip = if mode == SyncMode::OnlineOnly && !fuse_available {
                crate::theme::online_only_unavailable_hint()
            } else if mode == SyncMode::OnlineOnly && root.sync_mode == SyncMode::BackupUploadOnly {
                "Switch out of read-only One-Way Backup before dehydrating local files to Online-Only."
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
                state.enqueue_status_action(
                    bridge,
                    card.root_key.clone(),
                    root.name.clone(),
                    format!("Switch to {}", friendly_sync_mode_label(mode)),
                    "Switching mode",
                    StatusActionSpec::UpsertSyncRoot {
                        box_folder_id: root.box_folder_id.clone(),
                        name: root.name.clone(),
                        sync_mode: mode,
                        local_path: root.effective_path.clone(),
                        local_override_path: None,
                    },
                );
            }
        }

        if card.is_online {
            let root_pinned = card.badge_opt.as_ref().is_some_and(|b| b.pinned);
            if root_pinned {
                if ui
                    .add_enabled(!root_busy, egui::Button::new("Make Online-Only").small())
                    .clicked()
                {
                    state.enqueue_status_action(
                        bridge,
                        card.root_key.clone(),
                        root.name.clone(),
                        "Make Online-Only",
                        "Online-Only",
                        StatusActionSpec::SetPathPinned {
                            path: root.effective_path.clone(),
                            pinned: false,
                        },
                    );
                }
            } else if ui
                .add_enabled(!root_busy, egui::Button::new("Keep All Offline").small())
                .clicked()
            {
                state.enqueue_status_action(
                    bridge,
                    card.root_key.clone(),
                    root.name.clone(),
                    "Keep All Offline",
                    "Keeping offline",
                    StatusActionSpec::SetPathPinned {
                        path: root.effective_path.clone(),
                        pinned: true,
                    },
                );
            }
        }
    });
}

fn render_mount_card_backup_policies(
    ui: &mut egui::Ui,
    bridge: &IpcBridge,
    card: &MountCardComputed<'_>,
    root_busy: bool,
) {
    let root = card.ctx.root;
    let palette = card.palette;

    let current_policy = root
        .oversized_file_policy
        .as_deref()
        .and_then(OversizedFilePolicy::parse)
        .unwrap_or(OversizedFilePolicy::Skip);
    let is_split = current_policy.is_split();
    let split_btn_label = match current_policy.override_part_size_bytes() {
        Some(bytes) => format!("Split ({} parts)", format_human_bytes(bytes)),
        None => "Split into parts".to_string(),
    };
    ui.add_space(2.0);
    ui.horizontal_wrapped(|ui| {
        ui.add_space(24.0);
        muted_text(ui, palette, "Oversized files (> Box limit):");
        if ui
            .add_enabled(
                !root_busy,
                egui::SelectableLabel::new(!is_split, "Skip (default)"),
            )
            .on_hover_text(
                "Skip files larger than your Box account's single-file upload limit and report them in Activity & Errors.",
            )
            .clicked()
            && is_split
        {
            bridge.set_oversized_file_policy(root.id, OversizedFilePolicy::Skip);
        }
        if ui
            .add_enabled(
                !root_busy,
                egui::SelectableLabel::new(is_split, split_btn_label),
            )
            .on_hover_text(
                "Stream-split oversized backup files into sequential parts sized automatically from your Box account's upload limit (0 B temp disk usage). Reconstructed automatically by `openboxsync restore` or `openboxsync restore-split`.",
            )
            .clicked()
            && !is_split
        {
            bridge.set_oversized_file_policy(
                root.id,
                OversizedFilePolicy::Split {
                    part_size_bytes: None,
                },
            );
        }
    });

    let current_name_policy = root
        .incompatible_name_policy
        .as_deref()
        .and_then(IncompatibleNamePolicy::parse)
        .unwrap_or(IncompatibleNamePolicy::Skip);
    let is_safe_map = current_name_policy.is_safe_map();
    ui.add_space(2.0);
    ui.horizontal_wrapped(|ui| {
        ui.add_space(24.0);
        muted_text(ui, palette, "Box-incompatible names:");
        if ui
            .add_enabled(
                !root_busy,
                egui::SelectableLabel::new(!is_safe_map, "Skip (default)"),
            )
            .on_hover_text(
                "Skip files and folders whose names Box rejects (trailing spaces, emojis, newlines, backslashes, > 255 chars), mixed-case Linux siblings, or Box security-filter blocks, and report them in Activity & Errors.",
            )
            .clicked()
            && is_safe_map
        {
            bridge.set_incompatible_name_policy(root.id, IncompatibleNamePolicy::Skip);
        }
        if ui
            .add_enabled(
                !root_busy,
                egui::SelectableLabel::new(is_safe_map, "Safe-map"),
            )
            .on_hover_text(
                "Map Box-forbidden filenames (trailing spaces, emojis, newlines, backslashes, > 255 chars) and mixed-case Linux siblings to Box-safe names, and automatically gzip-wrap Box edge security-filter (403) blocked files with a per-folder .openboxsync-namemap.json sidecar restored transparently by `openboxsync restore`.",
            )
            .clicked()
            && !is_safe_map
        {
            bridge.set_incompatible_name_policy(root.id, IncompatibleNamePolicy::SafeMap);
        }
    });
}

fn render_mount_card_expanded_body(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    card: &MountCardComputed<'_>,
) {
    let root = card.ctx.root;
    let palette = card.palette;
    let density = card.density;

    ui.add_space(density.row_gap());
    ui.separator();
    ui.add_space(density.row_gap());

    let active_filter = state.mount_filter_for(root.id);
    render_mount_card_toolbar(ui, state, bridge, card, active_filter);

    ui.add_space(6.0);

    let search_lower = state
        .mount_tree_searches
        .get(&root.id)
        .map(|s| s.trim().to_lowercase())
        .unwrap_or_default();
    let tree_height = if card.ctx.single_mount {
        (ui.available_height() - 12.0).clamp(240.0, 560.0)
    } else {
        320.0
    };

    match active_filter {
        MountTreeFilter::OnlineOnly => {
            render_mount_online_only_list(
                ui,
                state,
                bridge,
                root,
                &card.child_online,
                &search_lower,
                tree_height,
            );
        }
        MountTreeFilter::Skipped => {
            render_mount_skipped_list(
                ui,
                state,
                bridge,
                root,
                card.ctx.fuse_available,
                &search_lower,
                tree_height,
            );
        }
        MountTreeFilter::All | MountTreeFilter::LocalOnly => {
            if !card.ctx.auth_ok {
                muted_text(
                    ui,
                    palette,
                    "Sign in to your Box account to browse folders and files inside this mount point.",
                );
            } else {
                render_mount_inline_tree(
                    ui,
                    state,
                    bridge,
                    &MountInlineTreeCtx {
                        root,
                        fuse_available: card.ctx.fuse_available,
                        filter: active_filter,
                        search_lower: &search_lower,
                        max_height: tree_height,
                    },
                );
            }
        }
    }
}

fn render_mount_card_toolbar(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    card: &MountCardComputed<'_>,
    active_filter: MountTreeFilter,
) {
    let root = card.ctx.root;

    ui.horizontal_wrapped(|ui| {
        if ui
            .selectable_label(active_filter == MountTreeFilter::All, "All Items")
            .on_hover_text("Browse the entire Box folder and file tree inside this mount point.")
            .clicked()
        {
            state.mount_tree_filters.insert(root.id, MountTreeFilter::All);
        }

        let local_lbl = if card.is_online {
            "Pinned Offline"
        } else {
            "Local Only"
        };
        if ui
            .selectable_label(active_filter == MountTreeFilter::LocalOnly, local_lbl)
            .on_hover_text(if card.is_online {
                "Show loaded folders and files currently pinned offline."
            } else {
                "Show only locally synced folders and files (hiding Online-Only and skipped items)."
            })
            .clicked()
        {
            state
                .mount_tree_filters
                .insert(root.id, MountTreeFilter::LocalOnly);
        }

        if !card.is_online
            && (!card.child_online.is_empty() || active_filter == MountTreeFilter::OnlineOnly)
            && ui
                .selectable_label(
                    active_filter == MountTreeFilter::OnlineOnly,
                    format!("☁ Online-Only ({})", card.child_online.len()),
                )
                .on_hover_text(
                    "List all Online-Only (0 B) subfolders inside this mount point (including nested ones).",
                )
                .clicked()
        {
            state
                .mount_tree_filters
                .insert(root.id, MountTreeFilter::OnlineOnly);
        }

        if (!root.excluded_rel_paths.is_empty() || active_filter == MountTreeFilter::Skipped)
            && ui
                .selectable_label(
                    active_filter == MountTreeFilter::Skipped,
                    format!("Skipped ({})", root.excluded_rel_paths.len()),
                )
                .on_hover_text(
                    "List all skipped folders and files inside this mount point (kept safely in Box).",
                )
                .clicked()
        {
            state
                .mount_tree_filters
                .insert(root.id, MountTreeFilter::Skipped);
        }

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if matches!(
                active_filter,
                MountTreeFilter::All | MountTreeFilter::LocalOnly
            ) && ui
                .small_button("↻ Refresh")
                .on_hover_text("Reload folder listing from Box.")
                .clicked()
            {
                state.folder_cache.clear();
                if card.ctx.auth_ok {
                    let mut to_reload: Vec<String> =
                        state.expanded_folders.iter().cloned().collect();
                    if !to_reload.contains(&root.box_folder_id) {
                        to_reload.push(root.box_folder_id.clone());
                    }
                    for fid in to_reload {
                        state.folder_cache.set_loading(&fid);
                        bridge.load_box_folder(fid, None, false);
                    }
                }
            }

            let search_buf = state.mount_tree_searches.entry(root.id).or_default();
            if !search_buf.is_empty() && ui.small_button("Clear").clicked() {
                search_buf.clear();
            }
            ui.add(
                egui::TextEdit::singleline(search_buf)
                    .hint_text("🔍 Filter folders & files...")
                    .desired_width(210.0),
            );
        });
    });
}
