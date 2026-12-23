//! Virtualized Box folder/file tree flattening, inline mount trees, cloud picker trees, and row renderers.

use super::{
    render_fallback_enclosing_sync_pill, render_inline_badge_pill, render_row_action_indicator,
    EnclosingRootCtx, FlatFolderTreeRow, OwnedEnclosingRootCtx,
};
use crate::fonts::bidi_cached;
use crate::ipc_bridge::{IpcBridge, StatusActionSpec};
use crate::state::{
    box_action_key, format_bytes, path_action_key, AdoptionModalState, ConfirmStopSyncModal,
    CustomSelectModal, FolderChildrenState, MountTreeFilter, RenameOnlineOnlyModal, UiAppState,
};
use crate::theme::{
    friendly_sync_mode_label, friendly_sync_mode_tooltip, muted_text, status_pill,
    throttled_activity_indicator, ThemePalette, Tone,
};
use openboxsync_core::db::SyncMode;
use openboxsync_core::ipc::{
    BoxFolderItemDto, DeselectDirtyPolicyDto, PathBadgeEntry, PathBadgeStatus, RootStatusSummary,
};
use openboxsync_core::paths::open_url_on_host;
use std::path::{Path, PathBuf};
use std::rc::Rc;

#[derive(Clone, Copy)]
struct FlattenFilterOpts<'a> {
    filter: MountTreeFilter,
    search_lower: &'a str,
}

struct FlattenNodeCtx<'a> {
    folder_id: &'a str,
    default_local_root: &'a str,
    enclosing_root: Option<OwnedEnclosingRootCtx>,
    depth: usize,
}

pub(super) struct MountInlineTreeCtx<'a> {
    pub(super) root: &'a RootStatusSummary,
    pub(super) fuse_available: bool,
    pub(super) filter: MountTreeFilter,
    pub(super) search_lower: &'a str,
    pub(super) max_height: f32,
}

struct ChildFolderRowCtx<'a> {
    entry: &'a BoxFolderItemDto,
    default_local_root: &'a str,
    enclosing_root: Option<EnclosingRootCtx<'a>>,
    fuse_available: bool,
    depth: usize,
}

struct ChildFolderDerived<'a> {
    palette: ThemePalette,
    target_default: String,
    child_rel_prefix: Option<String>,
    matched_selected_root: Option<RootStatusSummary>,
    folder_local_path: Option<String>,
    directly_excluded: bool,
    badge_opt: Option<PathBadgeEntry>,
    folder_key: String,
    ctx: &'a ChildFolderRowCtx<'a>,
}

fn flatten_folder_children(
    state: &UiAppState,
    node: FlattenNodeCtx<'_>,
    opts: FlattenFilterOpts<'_>,
    out: &mut Vec<FlatFolderTreeRow>,
) {
    let FlattenNodeCtx {
        folder_id,
        default_local_root,
        enclosing_root,
        depth,
    } = node;
    let FlattenFilterOpts {
        filter,
        search_lower,
    } = opts;

    match state.folder_cache.state_for(folder_id) {
        FolderChildrenState::NotLoaded => {}
        FolderChildrenState::Loading => {
            out.push(FlatFolderTreeRow::Loading {
                depth,
                label: if depth == 0 {
                    "Loading folders from Box..."
                } else {
                    "Loading..."
                },
            });
        }
        FolderChildrenState::Error(err) => {
            out.push(FlatFolderTreeRow::Error {
                folder_id: folder_id.to_string(),
                message: err.clone(),
                depth,
            });
        }
        FolderChildrenState::Loaded {
            entries,
            next_marker,
            total_count,
        } => {
            let enc_ref = enclosing_root.as_ref().map(OwnedEnclosingRootCtx::as_ctx);
            let mut pushed_any = false;
            for entry in entries {
                if !folder_item_matches_search(state, entry, search_lower) {
                    continue;
                }
                if filter == MountTreeFilter::LocalOnly
                    && !entry_matches_local_only_filter(state, entry, enc_ref)
                {
                    continue;
                }
                pushed_any = true;
                if entry.item_type == "folder" {
                    out.push(FlatFolderTreeRow::Folder {
                        entry: entry.clone(),
                        default_local_root: default_local_root.to_string(),
                        enclosing_root: enclosing_root.clone(),
                        depth,
                    });
                    if state.expanded_folders.contains(&entry.id) {
                        let child_base = Path::new(default_local_root)
                            .join(&entry.name)
                            .display()
                            .to_string();
                        let matched_selected_root = entry.selected_root_id.and_then(|rid| {
                            state
                                .daemon_status
                                .as_ref()
                                .and_then(|s| s.roots.iter().find(|r| r.id == rid))
                        });
                        let next_enclosing = if let Some(sel_root) = matched_selected_root {
                            Some(OwnedEnclosingRootCtx::from_summary(sel_root))
                        } else if let Some(ref enc) = enclosing_root {
                            let child_rel = if enc.rel_prefix.is_empty() {
                                entry.name.clone()
                            } else {
                                format!("{}/{}", enc.rel_prefix, entry.name)
                            };
                            let directly_excluded =
                                enc.base.excluded_box_ids.iter().any(|id| id == &entry.id)
                                    || enc.base.excluded_rel_paths.iter().any(|p| p == &child_rel);
                            Some(OwnedEnclosingRootCtx {
                                base: Rc::clone(&enc.base),
                                rel_prefix: child_rel,
                                ancestor_excluded: enc.ancestor_excluded || directly_excluded,
                            })
                        } else {
                            None
                        };
                        flatten_folder_children(
                            state,
                            FlattenNodeCtx {
                                folder_id: &entry.id,
                                default_local_root: &child_base,
                                enclosing_root: next_enclosing,
                                depth: depth + 1,
                            },
                            opts,
                            out,
                        );
                    }
                } else {
                    out.push(FlatFolderTreeRow::File {
                        entry: entry.clone(),
                        enclosing_root: enclosing_root.clone(),
                        depth,
                    });
                }
            }

            if !pushed_any {
                let empty_msg = if !search_lower.is_empty() {
                    "No loaded items match your filter."
                } else if filter == MountTreeFilter::LocalOnly {
                    if enclosing_root
                        .as_ref()
                        .is_some_and(|e| e.base.sync_mode == SyncMode::OnlineOnly)
                    {
                        "No loaded items are pinned offline."
                    } else {
                        "No locally synced items at this level."
                    }
                } else {
                    "(empty folder)"
                };
                out.push(FlatFolderTreeRow::Empty {
                    message: empty_msg,
                    depth,
                });
            }

            if let Some(marker) = next_marker {
                if let Some(err) = state.folder_cache.append_error_for(folder_id) {
                    out.push(FlatFolderTreeRow::LoadMoreError {
                        message: err.to_string(),
                        depth,
                    });
                }
                out.push(FlatFolderTreeRow::LoadMore {
                    folder_id: folder_id.to_string(),
                    marker: marker.clone(),
                    loaded_count: entries.len(),
                    total_count: *total_count,
                    depth,
                });
            }
        }
    }
}

pub(super) fn flatten_mount_inline_rows(
    state: &UiAppState,
    root: &RootStatusSummary,
    filter: MountTreeFilter,
    search_lower: &str,
) -> Vec<FlatFolderTreeRow> {
    let mut rows = Vec::new();
    let root_ctx = OwnedEnclosingRootCtx::from_summary(root);
    flatten_folder_children(
        state,
        FlattenNodeCtx {
            folder_id: &root.box_folder_id,
            default_local_root: &root.effective_path,
            enclosing_root: Some(root_ctx),
            depth: 0,
        },
        FlattenFilterOpts {
            filter,
            search_lower,
        },
        &mut rows,
    );
    rows
}

fn flatten_cloud_picker_rows(
    state: &UiAppState,
    start_folder_id: &str,
    start_label: &str,
    default_local_root: &str,
    root_zero_owned: Option<&RootStatusSummary>,
    search_lower: &str,
) -> Vec<FlatFolderTreeRow> {
    let mut rows = Vec::new();
    let root_ctx = root_zero_owned.map(OwnedEnclosingRootCtx::from_summary);
    rows.push(FlatFolderTreeRow::RootNode {
        folder_id: start_folder_id.to_string(),
        label: start_label.to_string(),
        enclosing_root: root_ctx.clone(),
        depth: 0,
    });
    if state.expanded_folders.contains(start_folder_id) {
        flatten_folder_children(
            state,
            FlattenNodeCtx {
                folder_id: start_folder_id,
                default_local_root,
                enclosing_root: root_ctx,
                depth: 1,
            },
            FlattenFilterOpts {
                filter: MountTreeFilter::All,
                search_lower,
            },
            &mut rows,
        );
    }
    rows
}

fn render_flat_tree_rows(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    rows: &[FlatFolderTreeRow],
    fuse_available: bool,
    scroll_id: impl std::hash::Hash,
    max_height: f32,
) {
    let row_h = (ui.text_style_height(&egui::TextStyle::Body) + 10.0).max(26.0);
    egui::ScrollArea::vertical()
        .id_salt(scroll_id)
        .max_height(max_height)
        .auto_shrink([false, false])
        .show_rows(ui, row_h, rows.len(), |ui, row_range| {
            let palette = state.palette();
            for row in &rows[row_range] {
                match row {
                    FlatFolderTreeRow::RootNode {
                        folder_id,
                        label,
                        enclosing_root,
                        depth,
                    } => {
                        let is_expanded = state.expanded_folders.contains(folder_id);
                        ui.horizontal(|ui| {
                            ui.add_space((*depth * 18) as f32);
                            let arrow = if is_expanded { "v" } else { "▶" };
                            if ui.small_button(arrow).clicked() {
                                if is_expanded {
                                    state.expanded_folders.remove(folder_id);
                                } else {
                                    state.expanded_folders.insert(folder_id.clone());
                                    if matches!(
                                        state.folder_cache.state_for(folder_id),
                                        FolderChildrenState::NotLoaded
                                    ) {
                                        state.folder_cache.set_loading(folder_id);
                                        bridge.load_box_folder(folder_id.clone(), None, false);
                                    } else {
                                        let visible = state.collect_visible_badge_query_paths();
                                        if !visible.is_empty() {
                                            bridge.query_path_badges(visible);
                                        }
                                    }
                                }
                            }
                            ui.strong(format!("☁ {}", bidi_cached(label)));
                            if state.show_technical() {
                                ui.label(
                                    egui::RichText::new(format!("#{folder_id}"))
                                        .color(palette.text_muted)
                                        .small()
                                        .monospace(),
                                );
                            }
                            if let Some(ref enc) = enclosing_root {
                                if enc.rel_prefix.is_empty() {
                                    if let Some(b) =
                                        state.badge_for_path(&enc.base.effective_root_path).cloned()
                                    {
                                        render_inline_badge_pill(ui, palette, &b);
                                    }
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "💻 {}",
                                            bidi_cached(&enc.base.effective_root_path)
                                        ))
                                        .color(palette.text_muted)
                                        .small(),
                                    );
                                }
                            }
                        });
                    }
                    FlatFolderTreeRow::Folder {
                        entry,
                        default_local_root,
                        enclosing_root,
                        depth,
                    } => {
                        let enc_ref = enclosing_root.as_ref().map(OwnedEnclosingRootCtx::as_ctx);
                        render_child_folder_row(
                            ui,
                            state,
                            bridge,
                            &ChildFolderRowCtx {
                                entry,
                                default_local_root,
                                enclosing_root: enc_ref,
                                fuse_available,
                                depth: *depth,
                            },
                        );
                    }
                    FlatFolderTreeRow::File {
                        entry,
                        enclosing_root,
                        depth,
                    } => {
                        let enc_ref = enclosing_root.as_ref().map(OwnedEnclosingRootCtx::as_ctx);
                        render_file_row(ui, state, bridge, entry, enc_ref, *depth);
                    }
                    FlatFolderTreeRow::Loading { depth, label } => {
                        ui.horizontal(|ui| {
                            ui.add_space((*depth * 18) as f32);
                            throttled_activity_indicator(ui, palette);
                            muted_text(ui, palette, *label);
                        });
                    }
                    FlatFolderTreeRow::Error {
                        folder_id,
                        message,
                        depth,
                    } => {
                        ui.horizontal(|ui| {
                            ui.add_space((*depth * 18) as f32);
                            ui.colored_label(palette.danger, message);
                            if ui.small_button("Retry").clicked() {
                                state.folder_cache.set_loading(folder_id);
                                bridge.load_box_folder(folder_id.clone(), None, false);
                            }
                        });
                    }
                    FlatFolderTreeRow::Empty { message, depth } => {
                        ui.horizontal(|ui| {
                            ui.add_space((*depth * 18) as f32);
                            muted_text(ui, palette, *message);
                        });
                    }
                    FlatFolderTreeRow::LoadMoreError { message, depth } => {
                        ui.horizontal(|ui| {
                            ui.add_space((*depth * 18) as f32);
                            ui.colored_label(
                                palette.danger,
                                format!("Load more failed: {message}"),
                            );
                        });
                    }
                    FlatFolderTreeRow::LoadMore {
                        folder_id,
                        marker,
                        loaded_count,
                        total_count,
                        depth,
                    } => {
                        ui.horizontal(|ui| {
                            ui.add_space((*depth * 18) as f32);
                            let loading_more = state.folder_cache.is_append_loading(folder_id);
                            let total_hint = total_count
                                .map(|t| format!(" ({loaded_count} of {t})"))
                                .unwrap_or_default();
                            let btn_txt = if loading_more {
                                "Loading more...".to_string()
                            } else {
                                format!("Load More...{total_hint}")
                            };
                            if ui
                                .add_enabled(!loading_more, egui::Button::new(btn_txt))
                                .clicked()
                            {
                                state.folder_cache.set_append_loading(folder_id);
                                bridge.load_box_folder(
                                    folder_id.clone(),
                                    Some(marker.clone()),
                                    true,
                                );
                            }
                        });
                    }
                }
            }
        });
}

pub(super) fn render_mount_inline_tree(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    ctx: &MountInlineTreeCtx<'_>,
) {
    let root = ctx.root;
    state.expanded_folders.insert(root.box_folder_id.clone());

    if matches!(
        state.folder_cache.state_for(&root.box_folder_id),
        FolderChildrenState::NotLoaded
    ) {
        state.folder_cache.set_loading(&root.box_folder_id);
        bridge.load_box_folder(root.box_folder_id.clone(), None, false);
    }

    let rows = flatten_mount_inline_rows(state, root, ctx.filter, ctx.search_lower);
    render_flat_tree_rows(
        ui,
        state,
        bridge,
        &rows,
        ctx.fuse_available,
        ("mount_inline_tree_scroll", root.id),
        ctx.max_height,
    );
}

fn entry_matches_local_only_filter(
    state: &UiAppState,
    entry: &BoxFolderItemDto,
    enclosing_root: Option<EnclosingRootCtx<'_>>,
) -> bool {
    let Some(enc) = enclosing_root else {
        return true;
    };
    let rel = if enc.rel_prefix.is_empty() {
        entry.name.clone()
    } else {
        format!("{}/{}", enc.rel_prefix, entry.name)
    };
    let directly_excluded = enc.excluded_box_ids.iter().any(|id| id == &entry.id)
        || enc.excluded_rel_paths.iter().any(|p| p == &rel);
    if enc.ancestor_excluded || directly_excluded {
        return false;
    }

    if entry.item_type == "folder" && entry.sync_mode == Some(SyncMode::OnlineOnly) {
        return false;
    }

    if enc.sync_mode == SyncMode::OnlineOnly {
        let local_path = Path::new(enc.effective_root_path)
            .join(&rel)
            .display()
            .to_string();
        if state.badge_for_path(&local_path).is_some_and(|b| {
            b.pinned
                || matches!(
                    b.status,
                    PathBadgeStatus::Offline | PathBadgeStatus::PartialOffline
                )
        }) {
            return true;
        }
        if entry.item_type == "folder" {
            if let FolderChildrenState::Loaded { entries, .. } =
                state.folder_cache.state_for(&entry.id)
            {
                let child_ctx = EnclosingRootCtx {
                    rel_prefix: rel.as_str(),
                    ..enc
                };
                return entries
                    .iter()
                    .any(|sub| entry_matches_local_only_filter(state, sub, Some(child_ctx)));
            }
        }
        return false;
    }

    true
}

/// Renders the Box cloud tree with default compact height (used by Setup Wizard Step 3).
pub fn render_lazy_tree_only(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    render_cloud_picker_tree(ui, state, bridge, "", 300.0);
}

pub(super) fn render_cloud_picker_tree(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    search_lower: &str,
    max_height: f32,
) {
    let default_root = state.effective_default_sync_root();
    let start_folder_id = "0";
    let start_label = "All Files (Box)";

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

    let root_zero_owned = state
        .daemon_status
        .as_ref()
        .and_then(|s| s.roots.iter().find(|r| r.box_folder_id == "0").cloned());

    let fuse_available = state
        .system_info
        .as_ref()
        .map(|s| s.fuse_available)
        .unwrap_or(true);

    let rows = flatten_cloud_picker_rows(
        state,
        start_folder_id,
        start_label,
        &default_root,
        root_zero_owned.as_ref(),
        search_lower,
    );
    render_flat_tree_rows(
        ui,
        state,
        bridge,
        &rows,
        fuse_available,
        ("box_cloud_picker_tree_scroll", start_folder_id),
        max_height,
    );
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

    let file_key = local_file_path
        .as_deref()
        .map(path_action_key)
        .unwrap_or_else(|| box_action_key(&entry.id));

    ui.horizontal(|ui| {
        ui.add_space((depth * 18 + 24) as f32);
        ui.label(format!("📄 {}", bidi_cached(&entry.name)));
        if let Some(sz) = entry.size {
            ui.label(
                egui::RichText::new(format_bytes(sz))
                    .color(palette.text_muted)
                    .small(),
            );
        }

        let row_busy = render_row_action_indicator(ui, state, bridge, palette, &file_key);

        if !row_busy {
            if let Some(ref b) = badge_opt {
                render_inline_badge_pill(ui, palette, b);
            } else if !ancestor_excluded && !directly_excluded {
                if let Some(enc) = enclosing_root {
                    render_fallback_enclosing_sync_pill(ui, palette, enc.sync_mode);
                }
            }
        }

        if let Some(enc) = enclosing_root {
            if row_busy {
                // Active indicator already rendered above; prevent duplicate clicks.
            } else if ancestor_excluded {
                muted_text(ui, palette, "(skipped via parent)");
            } else if directly_excluded {
                status_pill(ui, palette, Tone::Warning, "Skipped");
                if let Some(ref rel) = file_rel {
                    if ui.small_button("Include").clicked() {
                        state.enqueue_status_action(
                            bridge,
                            file_key.clone(),
                            entry.name.clone(),
                            "Include File",
                            "Syncing file",
                            StatusActionSpec::IncludeSubtree {
                                root_id: enc.root_id,
                                rel_path_prefix: rel.clone(),
                                box_item_id: Some(entry.id.clone()),
                                hydrate: enc.sync_mode != SyncMode::OnlineOnly,
                            },
                        );
                    }
                }
            } else if let Some(ref path_str) = local_file_path {
                if enc.sync_mode == SyncMode::OnlineOnly {
                    let is_pinned = badge_opt.as_ref().is_some_and(|b| b.pinned);
                    if is_pinned {
                        if ui.small_button("Make Online-Only").clicked() {
                            state.enqueue_status_action(
                                bridge,
                                file_key.clone(),
                                entry.name.clone(),
                                "Make Online-Only",
                                "Online-Only",
                                StatusActionSpec::SetPathPinned {
                                    path: path_str.clone(),
                                    pinned: false,
                                },
                            );
                        }
                    } else if ui.small_button("Keep Offline").clicked() {
                        state.enqueue_status_action(
                            bridge,
                            file_key.clone(),
                            entry.name.clone(),
                            "Keep Offline",
                            "Keeping offline",
                            StatusActionSpec::SetPathPinned {
                                path: path_str.clone(),
                                pinned: true,
                            },
                        );
                    }
                } else if enc.sync_mode != SyncMode::BackupUploadOnly {
                    if let Some(ref rel) = file_rel {
                        if ui
                            .small_button("Skip on This PC")
                            .on_hover_text(
                                "Removes the clean local copy from this computer to free disk space while keeping the file safely in Box. You can click 'Include' later anytime.",
                            )
                            .clicked()
                        {
                            state.enqueue_status_action(
                                bridge,
                                file_key.clone(),
                                entry.name.clone(),
                                "Skip on This PC",
                                "Skipping",
                                StatusActionSpec::DeselectSubtree {
                                    root_id: enc.root_id,
                                    root_name: enc.root_name.to_string(),
                                    rel_path_prefix: rel.clone(),
                                    dirty_policy: DeselectDirtyPolicyDto::AbortIfDirty,
                                },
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
        }
    });
}

fn render_child_folder_row(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    ctx: &ChildFolderRowCtx<'_>,
) {
    let entry = ctx.entry;
    let palette = state.palette();
    let target_default = Path::new(ctx.default_local_root)
        .join(&entry.name)
        .display()
        .to_string();
    let is_expanded = state.expanded_folders.contains(&entry.id);
    let child_rel_prefix = ctx.enclosing_root.map(|enc| {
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
    } else if let (Some(enc), Some(ref rel_pfx)) = (ctx.enclosing_root, &child_rel_prefix) {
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
        && ctx.enclosing_root.is_some_and(|enc| {
            enc.excluded_box_ids.iter().any(|id| id == &entry.id)
                || child_rel_prefix
                    .as_deref()
                    .is_some_and(|rel| enc.excluded_rel_paths.iter().any(|p| p == rel))
        });
    let is_excluded_here = matched_selected_root.is_none()
        && ctx
            .enclosing_root
            .is_some_and(|enc| enc.ancestor_excluded || directly_excluded);

    let badge_opt = if is_excluded_here {
        None
    } else {
        folder_local_path
            .as_deref()
            .and_then(|p| state.badge_for_path(p))
            .cloned()
    };

    let folder_key = folder_local_path
        .as_deref()
        .map(path_action_key)
        .unwrap_or_else(|| box_action_key(&entry.id));

    let derived = ChildFolderDerived {
        palette,
        target_default,
        child_rel_prefix,
        matched_selected_root,
        folder_local_path,
        directly_excluded,
        badge_opt,
        folder_key,
        ctx,
    };

    ui.horizontal(|ui| {
        ui.add_space((ctx.depth * 18) as f32);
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

        ui.label(format!("📁 {}", bidi_cached(&entry.name)));
        if state.show_technical() {
            ui.label(
                egui::RichText::new(format!("#{}", entry.id))
                    .color(palette.text_muted)
                    .small()
                    .monospace(),
            );
        }

        let row_busy = render_row_action_indicator(ui, state, bridge, palette, &derived.folder_key);

        if !row_busy {
            if let Some(ref b) = derived.badge_opt {
                render_inline_badge_pill(ui, palette, b);
            }
            match (entry.selected_root_id, entry.sync_mode) {
                (Some(rid), Some(mode)) => {
                    render_selected_folder_controls(ui, state, bridge, &derived, rid, mode);
                }
                _ => {
                    if let Some(enc) = ctx.enclosing_root {
                        render_enclosed_folder_controls(ui, state, bridge, &derived, enc);
                    } else {
                        render_unselected_folder_controls(ui, state, bridge, &derived);
                    }
                }
            }
        }
    });
}

fn render_selected_folder_controls(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    derived: &ChildFolderDerived<'_>,
    rid: i64,
    mode: SyncMode,
) {
    let entry = derived.ctx.entry;
    let palette = derived.palette;
    let tone = if mode == SyncMode::OnlineOnly {
        Tone::Info
    } else {
        Tone::Success
    };
    status_pill(ui, palette, tone, friendly_sync_mode_label(mode));
    if let Some(ref sel_root) = derived.matched_selected_root {
        ui.label(
            egui::RichText::new(format!("💻 {}", bidi_cached(&sel_root.effective_path)))
                .color(palette.text_muted)
                .small(),
        )
        .on_hover_text(format!(
            "Connected to local folder: {}",
            sel_root.effective_path
        ));
    }

    let is_carved_out = mode == SyncMode::OnlineOnly
        && derived
            .matched_selected_root
            .as_ref()
            .is_some_and(|sel_root| state.enclosing_disk_root_id_cached(sel_root.id).is_some());

    if mode == SyncMode::OnlineOnly {
        if let Some(ref dir_path) = derived.folder_local_path {
            let is_pinned = derived.badge_opt.as_ref().is_some_and(|b| b.pinned);
            if is_pinned {
                if ui.small_button("Make Online-Only").clicked() {
                    state.enqueue_status_action(
                        bridge,
                        derived.folder_key.clone(),
                        entry.name.clone(),
                        "Make Online-Only",
                        "Online-Only",
                        StatusActionSpec::SetPathPinned {
                            path: dir_path.clone(),
                            pinned: false,
                        },
                    );
                }
            } else if ui.small_button("Keep Offline").clicked() {
                state.enqueue_status_action(
                    bridge,
                    derived.folder_key.clone(),
                    entry.name.clone(),
                    "Keep Offline",
                    "Keeping offline",
                    StatusActionSpec::SetPathPinned {
                        path: dir_path.clone(),
                        pinned: true,
                    },
                );
            }
            if is_carved_out
                && ui
                    .small_button("Restore Local")
                    .on_hover_text(
                        "Switch this subfolder back to normal local sync inside its mount point.",
                    )
                    .clicked()
            {
                state.enqueue_status_action(
                    bridge,
                    derived.folder_key.clone(),
                    entry.name.clone(),
                    "Restore to Local Sync",
                    "Restoring locally",
                    StatusActionSpec::RestoreSubtreeLocal {
                        path: dir_path.clone(),
                    },
                );
            }
        }
    }

    ui.menu_button("More...", |ui| {
        if let Some(ref sel_root) = derived.matched_selected_root {
            if ui.button("📂 Open Local Folder").clicked() {
                if let Err(err) =
                    open_url_on_host(&sel_root.effective_path, Some(state.paths.root()))
                {
                    state.banner = Some((true, format!("Could not open folder: {err}")));
                }
                ui.close_menu();
            }
            if state.add_mount_modal_open && ui.button("📁 Show in My Folders").clicked() {
                let (target_id, target_box_id) = state
                    .enclosing_disk_root_target_cached(sel_root.id)
                    .unwrap_or_else(|| (sel_root.id, sel_root.box_folder_id.clone()));
                state.add_mount_modal_open = false;
                state.open_mount_tree(target_id, &target_box_id, MountTreeFilter::All);
                if matches!(
                    state.folder_cache.state_for(&target_box_id),
                    FolderChildrenState::NotLoaded
                ) {
                    state.folder_cache.set_loading(&target_box_id);
                    bridge.load_box_folder(target_box_id, None, false);
                }
                ui.close_menu();
            }
        }
        if mode == SyncMode::OnlineOnly {
            if let Some(ref sel_root) = derived.matched_selected_root {
                if sel_root.box_folder_id != "0" && ui.button("Rename / Move...").clicked() {
                    state.rename_online_only_modal = Some(RenameOnlineOnlyModal::open(sel_root));
                    ui.close_menu();
                }
            }
        }
        ui.separator();
        if ui
            .button(egui::RichText::new("Stop Syncing...").color(palette.danger))
            .clicked()
        {
            let eff_path = derived
                .matched_selected_root
                .as_ref()
                .map(|r| r.effective_path.clone())
                .or_else(|| derived.folder_local_path.clone())
                .unwrap_or_else(|| derived.target_default.clone());
            state.confirm_stop_sync_modal = Some(ConfirmStopSyncModal {
                root_id: rid,
                root_name: entry.name.clone(),
                effective_path: eff_path,
                sync_mode: mode,
                target_key: derived.folder_key.clone(),
            });
            ui.close_menu();
        }
    });
}

fn render_enclosed_folder_controls(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    derived: &ChildFolderDerived<'_>,
    enc: EnclosingRootCtx<'_>,
) {
    let entry = derived.ctx.entry;
    let palette = derived.palette;
    let fuse_available = derived.ctx.fuse_available;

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
                local_path: derived.target_default.clone(),
                override_path: String::new(),
                use_override: true,
            });
        }
    } else if derived.directly_excluded {
        status_pill(ui, palette, Tone::Warning, "Skipped");
        if let Some(ref rel_pfx) = derived.child_rel_prefix {
            if ui.small_button("Sync Locally").clicked() {
                state.enqueue_status_action(
                    bridge,
                    derived.folder_key.clone(),
                    entry.name.clone(),
                    "Sync Locally",
                    "Syncing locally",
                    StatusActionSpec::IncludeSubtree {
                        root_id: enc.root_id,
                        rel_path_prefix: rel_pfx.clone(),
                        box_item_id: Some(entry.id.clone()),
                        hydrate: enc.sync_mode != SyncMode::OnlineOnly,
                    },
                );
            }
        }
        if !matches!(
            enc.sync_mode,
            SyncMode::OnlineOnly | SyncMode::BackupUploadOnly
        ) {
            if let Some(ref dir_path) = derived.folder_local_path {
                if ui
                    .add_enabled(
                        fuse_available,
                        egui::Button::new("Online-Only (0 B)").small(),
                    )
                    .clicked()
                {
                    state.enqueue_status_action(
                        bridge,
                        derived.folder_key.clone(),
                        entry.name.clone(),
                        "Make Online-Only",
                        "Online-Only",
                        StatusActionSpec::MakeSubtreeOnlineOnly {
                            path: dir_path.clone(),
                        },
                    );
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
                local_path: derived.target_default.clone(),
                override_path: String::new(),
                use_override: true,
            });
        }
    } else {
        if derived.badge_opt.is_none() {
            render_fallback_enclosing_sync_pill(ui, palette, enc.sync_mode);
        }
        muted_text(ui, palette, format!("(in {})", bidi_cached(enc.root_name)));

        if enc.sync_mode == SyncMode::OnlineOnly {
            if let Some(ref dir_path) = derived.folder_local_path {
                let is_pinned = derived.badge_opt.as_ref().is_some_and(|b| b.pinned);
                if is_pinned {
                    if ui.small_button("Make Online-Only").clicked() {
                        state.enqueue_status_action(
                            bridge,
                            derived.folder_key.clone(),
                            entry.name.clone(),
                            "Make Online-Only",
                            "Online-Only",
                            StatusActionSpec::SetPathPinned {
                                path: dir_path.clone(),
                                pinned: false,
                            },
                        );
                    }
                } else if ui.small_button("Keep Offline").clicked() {
                    state.enqueue_status_action(
                        bridge,
                        derived.folder_key.clone(),
                        entry.name.clone(),
                        "Keep Offline",
                        "Keeping offline",
                        StatusActionSpec::SetPathPinned {
                            path: dir_path.clone(),
                            pinned: true,
                        },
                    );
                }
            }
        } else if enc.sync_mode != SyncMode::BackupUploadOnly {
            if let Some(ref dir_path) = derived.folder_local_path {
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
                    state.enqueue_status_action(
                        bridge,
                        derived.folder_key.clone(),
                        entry.name.clone(),
                        "Make Online-Only",
                        "Online-Only",
                        StatusActionSpec::MakeSubtreeOnlineOnly {
                            path: dir_path.clone(),
                        },
                    );
                }
                if let Some(ref rel_pfx) = derived.child_rel_prefix {
                    if ui
                        .small_button("Skip")
                        .on_hover_text(
                            "Stops syncing this subfolder locally (never deletes from Box).",
                        )
                        .clicked()
                    {
                        state.enqueue_status_action(
                            bridge,
                            derived.folder_key.clone(),
                            entry.name.clone(),
                            "Skip Subfolder",
                            "Skipping",
                            StatusActionSpec::DeselectSubtree {
                                root_id: enc.root_id,
                                root_name: enc.root_name.to_string(),
                                rel_path_prefix: rel_pfx.clone(),
                                dirty_policy: DeselectDirtyPolicyDto::AbortIfDirty,
                            },
                        );
                    }
                }
            }
        }

        if enc.sync_mode != SyncMode::BackupUploadOnly {
            ui.menu_button("More...", |ui| {
                if ui.button("Sync to Another Drive...").clicked() {
                    state.custom_select_modal = Some(CustomSelectModal {
                        box_folder_id: entry.id.clone(),
                        name: entry.name.clone(),
                        sync_mode: SyncMode::LowFreqClone,
                        local_path: derived.target_default.clone(),
                        override_path: String::new(),
                        use_override: true,
                    });
                    ui.close_menu();
                }
                if enc.sync_mode == SyncMode::OnlineOnly {
                    if let Some(ref rel_pfx) = derived.child_rel_prefix {
                        if ui
                            .button("Skip This Subfolder")
                            .on_hover_text(
                                "Stops syncing this subfolder locally (never deletes from Box).",
                            )
                            .clicked()
                        {
                            state.enqueue_status_action(
                                bridge,
                                derived.folder_key.clone(),
                                entry.name.clone(),
                                "Skip Subfolder",
                                "Skipping",
                                StatusActionSpec::DeselectSubtree {
                                    root_id: enc.root_id,
                                    root_name: enc.root_name.to_string(),
                                    rel_path_prefix: rel_pfx.clone(),
                                    dirty_policy: DeselectDirtyPolicyDto::AbortIfDirty,
                                },
                            );
                            ui.close_menu();
                        }
                    }
                }
            });
        }
    }
}

fn render_unselected_folder_controls(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    derived: &ChildFolderDerived<'_>,
) {
    let entry = derived.ctx.entry;
    let fuse_available = derived.ctx.fuse_available;

    // Unselected Box folder: tidy 3-action row (Sync, Online-Only, More ▾)
    if ui
        .small_button("+ Sync")
        .on_hover_text(friendly_sync_mode_tooltip(SyncMode::ActiveTwoWay))
        .clicked()
    {
        state.enqueue_status_action(
            bridge,
            derived.folder_key.clone(),
            entry.name.clone(),
            "Sync Locally",
            "Adding sync",
            StatusActionSpec::UpsertSyncRoot {
                box_folder_id: entry.id.clone(),
                name: entry.name.clone(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: derived.target_default.clone(),
                local_override_path: None,
            },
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
        state.enqueue_status_action(
            bridge,
            derived.folder_key.clone(),
            entry.name.clone(),
            "Add Online-Only",
            "Adding Online-Only",
            StatusActionSpec::UpsertSyncRoot {
                box_folder_id: entry.id.clone(),
                name: entry.name.clone(),
                sync_mode: SyncMode::OnlineOnly,
                local_path: derived.target_default.clone(),
                local_override_path: None,
            },
        );
    }
    ui.menu_button("More...", |ui| {
        if ui
            .button("Daily Archive (24h)")
            .on_hover_text(friendly_sync_mode_tooltip(SyncMode::LowFreqClone))
            .clicked()
        {
            state.enqueue_status_action(
                bridge,
                derived.folder_key.clone(),
                entry.name.clone(),
                "Add Daily Archive",
                "Adding archive",
                StatusActionSpec::UpsertSyncRoot {
                    box_folder_id: entry.id.clone(),
                    name: entry.name.clone(),
                    sync_mode: SyncMode::LowFreqClone,
                    local_path: derived.target_default.clone(),
                    local_override_path: None,
                },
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
                local_path: derived.target_default.clone(),
                override_path: derived.target_default.clone(),
                use_override: true,
            });
            ui.close_menu();
        }
        if ui.button("Link Existing Local Folder...").clicked() {
            state.adoption_modal = Some(AdoptionModalState::open(
                derived.target_default.clone(),
                entry.id.clone(),
                entry.name.clone(),
                SyncMode::ActiveTwoWay,
            ));
            ui.close_menu();
        }
    });
}
