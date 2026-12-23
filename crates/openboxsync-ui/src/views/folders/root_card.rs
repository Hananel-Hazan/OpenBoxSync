//! Nested Online-Only and Skipped subfolder list views inside an expanded mount point card.

use super::{render_inline_badge_pill, render_row_action_indicator};
use crate::fonts::bidi_cached;
use crate::ipc_bridge::{IpcBridge, StatusActionSpec};
use crate::state::{
    path_action_key, relative_display_in_parent, ConfirmStopSyncModal, MountTreeFilter,
    RenameOnlineOnlyModal, UiAppState,
};
use crate::theme::{muted_text, status_pill, Tone};
use openboxsync_core::db::SyncMode;
use openboxsync_core::ipc::RootStatusSummary;
use openboxsync_core::paths::open_url_on_host;
use std::path::Path;

pub(super) fn render_mount_online_only_list(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    parent: &RootStatusSummary,
    children: &[RootStatusSummary],
    search_lower: &str,
    max_height: f32,
) {
    let palette = state.palette();
    let filtered: Vec<&RootStatusSummary> = children
        .iter()
        .filter(|child| {
            if search_lower.is_empty() {
                return true;
            }
            let rel = relative_display_in_parent(parent, child);
            rel.to_lowercase().contains(search_lower)
                || child.name.to_lowercase().contains(search_lower)
        })
        .collect();

    if filtered.is_empty() {
        ui.horizontal_wrapped(|ui| {
            let msg = if children.is_empty() {
                "No Online-Only (0 B) subfolders inside this mount point."
            } else {
                "No Online-Only subfolders match your filter."
            };
            muted_text(ui, palette, msg);
            if children.is_empty() && ui.small_button("Show All Items").clicked() {
                state
                    .mount_tree_filters
                    .insert(parent.id, MountTreeFilter::All);
            }
        });
        return;
    }

    let row_h = (ui.text_style_height(&egui::TextStyle::Body) + 10.0).max(26.0);
    egui::ScrollArea::vertical()
        .id_salt(("mount_online_only_scroll", parent.id))
        .max_height(max_height)
        .auto_shrink([false, true])
        .show_rows(ui, row_h, filtered.len(), |ui, row_range| {
            for child in &filtered[row_range] {
                let rel_display = relative_display_in_parent(parent, child);
                let child_key = path_action_key(&child.effective_path);
                let badge_opt = state.badge_for_path(&child.effective_path).cloned();

                ui.horizontal(|ui| {
                    ui.label(format!("☁ {}", bidi_cached(&rel_display)));
                    let row_busy =
                        render_row_action_indicator(ui, state, bridge, palette, &child_key);
                    if !row_busy {
                        if let Some(ref b) = badge_opt {
                            render_inline_badge_pill(ui, palette, b);
                        } else {
                            status_pill(ui, palette, Tone::Info, "☁ Online-Only (0 B)");
                        }
                        muted_text(ui, palette, "0 B when idle");

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.menu_button("More...", |ui| {
                                if ui.button("📂 Open Local Folder").clicked() {
                                    if let Err(err) = open_url_on_host(
                                        &child.effective_path,
                                        Some(state.paths.root()),
                                    ) {
                                        state.banner =
                                            Some((true, format!("Could not open folder: {err}")));
                                    }
                                    ui.close_menu();
                                }
                                if child.box_folder_id != "0"
                                    && ui.button("🔗 Copy Box Link").clicked()
                                {
                                    bridge.copy_box_links(vec![child.effective_path.clone()]);
                                    ui.close_menu();
                                }
                                if ui.button("🌐 Open on Box Website").clicked() {
                                    bridge.open_box_web_urls(vec![child.effective_path.clone()]);
                                    ui.close_menu();
                                }
                                if child.box_folder_id != "0"
                                    && ui.button("✏ Rename / Move...").clicked()
                                {
                                    state.rename_online_only_modal =
                                        Some(RenameOnlineOnlyModal::open(child));
                                    ui.close_menu();
                                }
                                ui.separator();
                                if ui
                                    .button(
                                        egui::RichText::new("Stop Syncing...").color(palette.danger),
                                    )
                                    .clicked()
                                {
                                    state.confirm_stop_sync_modal = Some(ConfirmStopSyncModal {
                                        root_id: child.id,
                                        root_name: child.name.clone(),
                                        effective_path: child.effective_path.clone(),
                                        sync_mode: child.sync_mode,
                                        target_key: child_key.clone(),
                                    });
                                    ui.close_menu();
                                }
                            });

                            if ui
                                .small_button("Restore Local")
                                .on_hover_text(format!(
                                    "Switch this subfolder back to normal offline sync inside \"{}\".",
                                    parent.name
                                ))
                                .clicked()
                            {
                                state.enqueue_status_action(
                                    bridge,
                                    child_key.clone(),
                                    child.name.clone(),
                                    "Restore to Local Sync",
                                    "Restoring locally",
                                    StatusActionSpec::RestoreSubtreeLocal {
                                        path: child.effective_path.clone(),
                                    },
                                );
                            }

                            let is_pinned = badge_opt.as_ref().is_some_and(|b| b.pinned);
                            if is_pinned {
                                if ui.small_button("Make Online-Only").clicked() {
                                    state.enqueue_status_action(
                                        bridge,
                                        child_key.clone(),
                                        child.name.clone(),
                                        "Make Online-Only",
                                        "Online-Only",
                                        StatusActionSpec::SetPathPinned {
                                            path: child.effective_path.clone(),
                                            pinned: false,
                                        },
                                    );
                                }
                            } else if ui.small_button("Keep Offline").clicked() {
                                state.enqueue_status_action(
                                    bridge,
                                    child_key.clone(),
                                    child.name.clone(),
                                    "Keep Offline",
                                    "Keeping offline",
                                    StatusActionSpec::SetPathPinned {
                                        path: child.effective_path.clone(),
                                        pinned: true,
                                    },
                                );
                            }
                        });
                    }
                });
            }
        });
}

pub(super) fn render_mount_skipped_list(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    root: &RootStatusSummary,
    fuse_available: bool,
    search_lower: &str,
    max_height: f32,
) {
    let palette = state.palette();
    let filtered: Vec<&String> = root
        .excluded_rel_paths
        .iter()
        .filter(|p| search_lower.is_empty() || p.to_lowercase().contains(search_lower))
        .collect();

    if filtered.is_empty() {
        ui.horizontal_wrapped(|ui| {
            let msg = if root.excluded_rel_paths.is_empty() {
                "No skipped folders or files inside this mount point."
            } else {
                "No skipped items match your filter."
            };
            muted_text(ui, palette, msg);
            if root.excluded_rel_paths.is_empty() && ui.small_button("Show All Items").clicked() {
                state
                    .mount_tree_filters
                    .insert(root.id, MountTreeFilter::All);
            }
        });
        return;
    }

    let row_h = (ui.text_style_height(&egui::TextStyle::Body) + 10.0).max(26.0);
    egui::ScrollArea::vertical()
        .id_salt(("mount_skipped_scroll", root.id))
        .max_height(max_height)
        .auto_shrink([false, true])
        .show_rows(ui, row_h, filtered.len(), |ui, row_range| {
            for rel in &filtered[row_range] {
                let target_sub = Path::new(&root.effective_path)
                    .join(rel)
                    .display()
                    .to_string();
                let sub_key = path_action_key(&target_sub);
                ui.horizontal(|ui| {
                    ui.label(format!("📁 {}", bidi_cached(rel)));
                    let sub_busy =
                        render_row_action_indicator(ui, state, bridge, palette, &sub_key);
                    if !sub_busy {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if !matches!(
                                root.sync_mode,
                                SyncMode::OnlineOnly | SyncMode::BackupUploadOnly
                            ) && ui
                                    .add_enabled(
                                        fuse_available,
                                        egui::Button::new("Online-Only (0 B)").small(),
                                    )
                                    .on_hover_text(
                                        "Show this subfolder on demand without downloading it until you open files.",
                                    )
                                    .clicked()
                            {
                                state.enqueue_status_action(
                                    bridge,
                                    sub_key.clone(),
                                    (*rel).clone(),
                                    "Make Online-Only",
                                    "Online-Only",
                                    StatusActionSpec::MakeSubtreeOnlineOnly {
                                        path: target_sub.clone(),
                                    },
                                );
                            }
                            if ui
                                .small_button("Sync Locally")
                                .on_hover_text(
                                    "Download and keep this folder or file synced on disk.",
                                )
                                .clicked()
                            {
                                state.enqueue_status_action(
                                    bridge,
                                    sub_key.clone(),
                                    (*rel).clone(),
                                    "Sync Locally",
                                    "Syncing locally",
                                    StatusActionSpec::IncludeSubtree {
                                        root_id: root.id,
                                        rel_path_prefix: (*rel).clone(),
                                        box_item_id: None,
                                        hydrate: root.sync_mode != SyncMode::OnlineOnly,
                                    },
                                );
                            }
                        });
                    }
                });
            }
        });
}
