use crate::fonts::{bidi_cached, bidi_display};
use crate::ipc_bridge::{DirPickTarget, IpcBridge, StatusActionSpec};
use crate::state::{
    box_action_key, child_online_only_roots, find_enclosing_disk_root_summary, format_bytes,
    path_action_key, relative_display_in_parent, top_level_sync_roots, ActiveTab,
    AdoptionModalState, ConfirmStopSyncModal, CustomSelectModal, FolderChildrenState,
    MountTreeFilter, MoveRootModal, RenameOnlineOnlyModal, StatusActionState, UiAppState,
};
use crate::theme::{
    callout_frame, card_frame, friendly_sync_mode_label, friendly_sync_mode_tooltip, muted_text,
    primary_button, section_title, status_pill, throttled_activity_indicator, ThemePalette, Tone,
};
use crate::views::overview::format_with_commas;
use openboxsync_core::db::SyncMode;
use openboxsync_core::ipc::{
    BoxFolderItemDto, DaemonPhase, DeselectDirtyPolicyDto, PathBadgeEntry, PathBadgeStatus,
    RootStatusSummary,
};
use openboxsync_core::paths::open_url_on_host;
use openboxsync_core::safe_namemap::IncompatibleNamePolicy;
use openboxsync_core::split_backup::OversizedFilePolicy;
use openboxsync_core::transfers::format_human_bytes;
use std::path::{Path, PathBuf};
use std::rc::Rc;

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

#[derive(Clone)]
struct RootScopeBase {
    root_id: i64,
    root_name: String,
    effective_root_path: String,
    sync_mode: SyncMode,
    excluded_rel_paths: Vec<String>,
    excluded_box_ids: Vec<String>,
}

impl RootScopeBase {
    fn from_summary(root: &RootStatusSummary) -> Rc<Self> {
        Rc::new(Self {
            root_id: root.id,
            root_name: root.name.clone(),
            effective_root_path: root.effective_path.clone(),
            sync_mode: root.sync_mode,
            excluded_rel_paths: root.excluded_rel_paths.clone(),
            excluded_box_ids: root.excluded_box_ids.clone(),
        })
    }
}

#[derive(Clone)]
struct OwnedEnclosingRootCtx {
    base: Rc<RootScopeBase>,
    rel_prefix: String,
    ancestor_excluded: bool,
}

impl OwnedEnclosingRootCtx {
    fn from_summary(root: &RootStatusSummary) -> Self {
        Self {
            base: RootScopeBase::from_summary(root),
            rel_prefix: String::new(),
            ancestor_excluded: false,
        }
    }

    fn as_ctx(&self) -> EnclosingRootCtx<'_> {
        EnclosingRootCtx {
            root_id: self.base.root_id,
            root_name: self.base.root_name.as_str(),
            effective_root_path: self.base.effective_root_path.as_str(),
            sync_mode: self.base.sync_mode,
            rel_prefix: self.rel_prefix.as_str(),
            excluded_rel_paths: self.base.excluded_rel_paths.as_slice(),
            excluded_box_ids: self.base.excluded_box_ids.as_slice(),
            ancestor_excluded: self.ancestor_excluded,
        }
    }
}

enum FlatFolderTreeRow {
    RootNode {
        folder_id: String,
        label: String,
        enclosing_root: Option<OwnedEnclosingRootCtx>,
        depth: usize,
    },
    Folder {
        entry: BoxFolderItemDto,
        default_local_root: String,
        enclosing_root: Option<OwnedEnclosingRootCtx>,
        depth: usize,
    },
    File {
        entry: BoxFolderItemDto,
        enclosing_root: Option<OwnedEnclosingRootCtx>,
        depth: usize,
    },
    Loading {
        depth: usize,
        label: &'static str,
    },
    Error {
        folder_id: String,
        message: String,
        depth: usize,
    },
    Empty {
        message: &'static str,
        depth: usize,
    },
    LoadMoreError {
        message: String,
        depth: usize,
    },
    LoadMore {
        folder_id: String,
        marker: String,
        loaded_count: usize,
        total_count: Option<u64>,
        depth: usize,
    },
}

/// Renders any active (`Queued` / `Running`) or latest-issue (`NeedsDecision` / `Failed`) status
/// indicator for `target_key` right on the item row. Returns `true` when the item currently has
/// an active queued or running operation so the caller disables conflicting buttons on that row.
fn render_row_action_indicator(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    palette: ThemePalette,
    target_key: &str,
) -> bool {
    if let Some((id, short_lbl, is_queued, detail)) = state
        .action_queue
        .active_for_target(target_key)
        .map(|rec| match &rec.state {
            StatusActionState::Queued => (rec.id, rec.short_working_label.clone(), true, None),
            StatusActionState::Running { detail } => (
                rec.id,
                rec.short_working_label.clone(),
                false,
                detail.clone(),
            ),
            _ => (rec.id, rec.short_working_label.clone(), false, None),
        })
    {
        if is_queued {
            status_pill(ui, palette, Tone::Info, format!("• Queued: {short_lbl}")).on_hover_text(
                "Waiting in queue — will run automatically as soon as the current change finishes.",
            );
            if ui
                .small_button("Cancel")
                .on_hover_text("Remove this pending change from the queue.")
                .clicked()
            {
                state.cancel_queued_status_action(bridge, id);
            }
        } else {
            let tip = detail
                .as_deref()
                .unwrap_or("Applying this status change now...");
            status_pill(ui, palette, Tone::Info, format!("↻ {short_lbl}...")).on_hover_text(tip);
        }
        return true;
    }

    if let Some((id, is_failed, tip)) =
        state
            .action_queue
            .latest_issue_for_target(target_key)
            .map(|rec| match &rec.state {
                StatusActionState::NeedsDecision { reason } => (rec.id, false, reason.clone()),
                StatusActionState::Failed { summary, .. } => (rec.id, true, summary.clone()),
                _ => (rec.id, false, String::new()),
            })
    {
        if is_failed {
            status_pill(ui, palette, Tone::Danger, "⚠ Failed").on_hover_text(&tip);
            if ui
                .small_button("Retry")
                .on_hover_text("Retry this status change.")
                .clicked()
            {
                state.retry_status_action(bridge, id);
            }
        } else {
            status_pill(ui, palette, Tone::Warning, "⚠ Needs choice").on_hover_text(&tip);
        }
    }

    false
}

/// Renders the unified "My Folders" view showing only top-level mount points, each expanding in
/// place into its full Box folder & file tree with instant Local / Online-Only / Skipped filters.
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
                "Your synced mount points on this computer. Expand any mount point below to browse its folders and files right in place — local, Online-Only (0 B), or skipped.",
            );
            ui.add_space(density.row_gap());

            // Top action row
            ui.horizontal_wrapped(|ui| {
                let auth_ok = state
                    .daemon_status
                    .as_ref()
                    .is_some_and(|s| s.auth_configured);
                if ui
                    .add_enabled(auth_ok, primary_button(palette, "+ Add Mount Point"))
                    .on_hover_text(
                        "Pick a Box cloud folder to mount to a new location or secondary drive on this computer.",
                    )
                    .clicked()
                {
                    state.open_add_mount_modal();
                    if matches!(
                        state.folder_cache.state_for("0"),
                        FolderChildrenState::NotLoaded
                    ) {
                        state.folder_cache.set_loading("0");
                        bridge.load_box_folder("0".to_string(), None, false);
                    }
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
                let scan_lbl = if state.scan_in_flight {
                    "Scanning..."
                } else {
                    "Scan All Local"
                };
                if ui
                    .add_enabled(!state.scan_in_flight, egui::Button::new(scan_lbl))
                    .on_hover_text("Check all locally synced folders for changes right now.")
                    .clicked()
                {
                    state.scan_in_flight = true;
                    bridge.scan_now(None);
                }
                if ui
                    .button("Ignored Files & Folder Advisor...")
                    .on_hover_text(
                        "Configure ignored file patterns, toggle build/cache presets, or scan for heavy/noisy folders to ignore or make Online-Only (0 B).",
                    )
                    .clicked()
                {
                    state.active_tab = ActiveTab::Settings;
                    state.ignore_ui.advisor_expanded = true;
                    state.ignore_ui.scroll_to_advisor = true;
                    state.ignore_ui.load_error = None;
                    if state.daemon_status.is_some() {
                        state.ignore_ui.busy = true;
                        bridge.refresh_ignore_rules();
                        state.ignore_ui.advisor_in_flight = true;
                        bridge.analyze_noisy_folders(state.ignore_ui.advisor_root_id, 20);
                    }
                }
            });

            ui.add_space(density.row_gap());

            if let Some(focused) = state.focused_target_path.clone() {
                callout_frame(palette, density, Tone::Info).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.label(egui::RichText::new("Focused on:").strong());
                        ui.monospace(&focused);
                        if ui.small_button("Show Unsynced Box Folders Here...").clicked() {
                            state.open_unsynced_here_modal(bridge, focused.clone());
                        }
                        if ui.small_button("Clear Focus").clicked() {
                            state.focused_target_path = None;
                            state.mount_tree_searches.clear();
                        }
                    });
                });
                ui.add_space(density.row_gap());
            }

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
                                .add_enabled(
                                    !state.setup.finishing,
                                    primary_button(palette, "Activate Syncing Now"),
                                )
                                .clicked()
                            {
                                state.setup.finishing = true;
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
            let auth_ok = state
                .daemon_status
                .as_ref()
                .is_some_and(|s| s.auth_configured);

            let roots = state
                .daemon_status
                .as_ref()
                .map(|s| s.roots.clone())
                .unwrap_or_default();
            let top_roots: Vec<RootStatusSummary> = top_level_sync_roots(&roots)
                .into_iter()
                .cloned()
                .collect();

            if top_roots.is_empty() {
                card_frame(palette, density).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    section_title(ui, density, "No mount points configured yet");
                    ui.add_space(4.0);
                    muted_text(
                        ui,
                        palette,
                        "Click \"+ Add Mount Point\" to pick folders from your Box account, or \"Link Existing Folder...\" to connect a folder already on your drive.",
                    );
                    ui.add_space(8.0);
                    ui.horizontal_wrapped(|ui| {
                        if auth_ok {
                            if ui
                                .add(primary_button(palette, "+ Add Mount Point"))
                                .clicked()
                            {
                                state.open_add_mount_modal();
                                if matches!(
                                    state.folder_cache.state_for("0"),
                                    FolderChildrenState::NotLoaded
                                ) {
                                    state.folder_cache.set_loading("0");
                                    bridge.load_box_folder("0".to_string(), None, false);
                                }
                            }
                        } else if ui.add(primary_button(palette, "Sign In to Box")).clicked() {
                            state.setup.step = 1;
                            state.active_tab = ActiveTab::Setup;
                        }
                    });
                });
            } else {
                let single_mount = top_roots.len() == 1;
                for (idx, root) in top_roots.iter().enumerate() {
                    if idx > 0 {
                        ui.add_space(density.section_gap());
                    }
                    render_mount_point_card(
                        ui,
                        state,
                        bridge,
                        root,
                        &roots,
                        fuse_available,
                        auth_ok,
                        single_mount,
                    );
                }
            }
        });
}

/// Renders all folder-related modals globally so they work from Overview, My Folders, and Setup.
pub fn render_modals(ctx: &egui::Context, state: &mut UiAppState, bridge: &IpcBridge) {
    render_add_mount_modal(ctx, state, bridge);
    render_move_modal(ctx, state, bridge);
    render_custom_select_modal(ctx, state, bridge);
    render_dirty_modal(ctx, state, bridge);
    render_confirm_stop_sync_modal(ctx, state, bridge);
    render_unsynced_here_modal(ctx, state, bridge);
}

#[allow(clippy::too_many_arguments)]
fn render_mount_point_card(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    root: &RootStatusSummary,
    all_roots: &[RootStatusSummary],
    fuse_available: bool,
    auth_ok: bool,
    single_mount: bool,
) {
    let palette = state.palette();
    let density = state.density();
    let show_tech = state.show_technical();
    let badge_opt = state.badge_for_path(&root.effective_path).cloned();
    let is_online = root.sync_mode == SyncMode::OnlineOnly;
    let root_key = path_action_key(&root.effective_path);
    let child_online: Vec<RootStatusSummary> = child_online_only_roots(all_roots, root)
        .into_iter()
        .cloned()
        .collect();
    let is_mount_expanded = state.expanded_mount_points.contains(&root.id);

    card_frame(palette, density).show(ui, |ui| {
        ui.set_min_width(ui.available_width());

        // Header row: expand toggle + icon + name + live status + quick-filter summary pills + actions
        let mut root_busy = false;
        ui.horizontal_wrapped(|ui| {
            let expand_arrow = if is_mount_expanded { "v" } else { "▶" };
            if ui
                .small_button(expand_arrow)
                .on_hover_text(if is_mount_expanded {
                    "Collapse this mount point's folder tree."
                } else {
                    "Expand to browse and manage subfolders and files inside this mount point."
                })
                .clicked()
            {
                if is_mount_expanded {
                    state.expanded_mount_points.remove(&root.id);
                } else {
                    state.expanded_mount_points.insert(root.id);
                    state.expanded_folders.insert(root.box_folder_id.clone());
                    if auth_ok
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

            let icon = if is_online { "☁" } else { "📁" };
            ui.label(
                egui::RichText::new(format!("{icon} {}", bidi_display(&root.name)))
                    .size(density.section_title_size())
                    .strong(),
            );

            root_busy = render_row_action_indicator(ui, state, bridge, palette, &root_key);

            if !root_busy {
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
            }

            if !child_online.is_empty()
                && ui
                    .small_button(format!("☁ {} Online-Only", child_online.len()))
                    .on_hover_text("Click to view all Online-Only (0 B) subfolders inside this mount point.")
                    .clicked()
            {
                state.open_mount_tree(root.id, &root.box_folder_id, MountTreeFilter::OnlineOnly);
            }

            if !root.excluded_rel_paths.is_empty()
                && ui
                    .small_button(format!("{} Skipped", root.excluded_rel_paths.len()))
                    .on_hover_text("Click to view all skipped folders & files inside this mount point.")
                    .clicked()
            {
                state.open_mount_tree(root.id, &root.box_folder_id, MountTreeFilter::Skipped);
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_enabled_ui(!root_busy, |ui| {
                    ui.menu_button("More...", |ui| {
                        ui.set_min_width(195.0);
                        if is_online {
                            let root_pinned = badge_opt.as_ref().is_some_and(|b| b.pinned);
                            if root_pinned {
                                if ui.button("☁ Make Online-Only").clicked() {
                                    state.enqueue_status_action(
                                        bridge,
                                        root_key.clone(),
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
                                    root_key.clone(),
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
                            .add_enabled(!state.scan_in_flight, egui::Button::new("↻ Scan Folder Now"))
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
                                egui::RichText::new("Stop Syncing This Folder...")
                                    .color(palette.danger),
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
                                target_key: root_key.clone(),
                            });
                            ui.close_menu();
                        }
                    });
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
            ui.add_space(24.0);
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
                        "• {} local item{}",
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

        ui.add_space(4.0);

        // Compact sync mode switcher row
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
                        || ((fuse_available || is_online)
                            && root.sync_mode != SyncMode::BackupUploadOnly));
                let tip = if mode == SyncMode::OnlineOnly && !fuse_available {
                    "Online-Only requires Linux fuse3 (/dev/fuse + fusermount3)."
                } else if mode == SyncMode::OnlineOnly
                    && root.sync_mode == SyncMode::BackupUploadOnly
                {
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
                        root_key.clone(),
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

            if is_online {
                let root_pinned = badge_opt.as_ref().is_some_and(|b| b.pinned);
                if root_pinned {
                    if ui
                        .add_enabled(!root_busy, egui::Button::new("Make Online-Only").small())
                        .clicked()
                    {
                        state.enqueue_status_action(
                            bridge,
                            root_key.clone(),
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
                        root_key.clone(),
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

        if root.sync_mode == SyncMode::BackupUploadOnly {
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
                        "Skip files and folders whose names Box rejects (trailing spaces, newlines, backslashes, > 255 chars) or mixed-case Linux siblings, and report them in Activity & Errors.",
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
                        "Map Box-forbidden filenames (trailing spaces, newlines, backslashes, > 255 chars) and mixed-case Linux siblings to Box-safe names with a per-folder .openboxsync-namemap.json sidecar restored automatically by `openboxsync restore`. Note: Box content-based 403 security filter blocks are not filename issues.",
                    )
                    .clicked()
                    && !is_safe_map
                {
                    bridge.set_incompatible_name_policy(root.id, IncompatibleNamePolicy::SafeMap);
                }
            });
        }

        // Inline interactive mount-point tree
        if is_mount_expanded {
            ui.add_space(density.row_gap());
            ui.separator();
            ui.add_space(density.row_gap());

            let active_filter = state.mount_filter_for(root.id);

            // Filter chips + Search + Refresh toolbar
            ui.horizontal_wrapped(|ui| {
                if ui
                    .selectable_label(active_filter == MountTreeFilter::All, "All Items")
                    .on_hover_text("Browse the entire Box folder and file tree inside this mount point.")
                    .clicked()
                {
                    state.mount_tree_filters.insert(root.id, MountTreeFilter::All);
                }

                let local_lbl = if is_online {
                    "Pinned Offline"
                } else {
                    "Local Only"
                };
                if ui
                    .selectable_label(active_filter == MountTreeFilter::LocalOnly, local_lbl)
                    .on_hover_text(if is_online {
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

                if !is_online
                    && (!child_online.is_empty() || active_filter == MountTreeFilter::OnlineOnly)
                    && ui
                        .selectable_label(
                            active_filter == MountTreeFilter::OnlineOnly,
                            format!("☁ Online-Only ({})", child_online.len()),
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
                        if auth_ok {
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

            ui.add_space(6.0);

            let search_lower = state
                .mount_tree_searches
                .get(&root.id)
                .map(|s| s.trim().to_lowercase())
                .unwrap_or_default();
            let tree_height = if single_mount {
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
                        &child_online,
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
                        fuse_available,
                        &search_lower,
                        tree_height,
                    );
                }
                MountTreeFilter::All | MountTreeFilter::LocalOnly => {
                    if !auth_ok {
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
                            root,
                            fuse_available,
                            active_filter,
                            &search_lower,
                            tree_height,
                        );
                    }
                }
            }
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

fn render_mount_online_only_list(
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
                                    .button(egui::RichText::new("Stop Syncing...").color(palette.danger))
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

fn render_mount_skipped_list(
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

#[allow(clippy::too_many_arguments)]
fn flatten_folder_children(
    state: &UiAppState,
    folder_id: &str,
    default_local_root: &str,
    enclosing_root: Option<OwnedEnclosingRootCtx>,
    filter: MountTreeFilter,
    search_lower: &str,
    depth: usize,
    out: &mut Vec<FlatFolderTreeRow>,
) {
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
                            &entry.id,
                            &child_base,
                            next_enclosing,
                            filter,
                            search_lower,
                            depth + 1,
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

fn flatten_mount_inline_rows(
    state: &UiAppState,
    root: &RootStatusSummary,
    filter: MountTreeFilter,
    search_lower: &str,
) -> Vec<FlatFolderTreeRow> {
    let mut rows = Vec::new();
    let root_ctx = OwnedEnclosingRootCtx::from_summary(root);
    flatten_folder_children(
        state,
        &root.box_folder_id,
        &root.effective_path,
        Some(root_ctx),
        filter,
        search_lower,
        0,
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
            start_folder_id,
            default_local_root,
            root_ctx,
            MountTreeFilter::All,
            search_lower,
            1,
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
                            entry,
                            default_local_root,
                            enc_ref,
                            fuse_available,
                            *depth,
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

#[allow(clippy::too_many_arguments)]
fn render_mount_inline_tree(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    root: &RootStatusSummary,
    fuse_available: bool,
    filter: MountTreeFilter,
    search_lower: &str,
    max_height: f32,
) {
    state.expanded_folders.insert(root.box_folder_id.clone());

    if matches!(
        state.folder_cache.state_for(&root.box_folder_id),
        FolderChildrenState::NotLoaded
    ) {
        state.folder_cache.set_loading(&root.box_folder_id);
        bridge.load_box_folder(root.box_folder_id.clone(), None, false);
    }

    let rows = flatten_mount_inline_rows(state, root, filter, search_lower);
    render_flat_tree_rows(
        ui,
        state,
        bridge,
        &rows,
        fuse_available,
        ("mount_inline_tree_scroll", root.id),
        max_height,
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

pub(crate) fn describe_inline_badge_pill(
    badge: &PathBadgeEntry,
) -> Option<(&'static str, Tone, &str)> {
    match badge.status {
        PathBadgeStatus::Syncing => Some(("↻ Syncing", Tone::Info, "Syncing changes with Box.")),
        PathBadgeStatus::Error => Some((
            "⚠ Attention",
            Tone::Danger,
            badge
                .detail
                .as_deref()
                .unwrap_or("An upload or conflict needs your attention."),
        )),
        PathBadgeStatus::PartialOffline => Some((
            "⛅ Mixed",
            Tone::Warning,
            "Contains both local synced copies and Online-Only cloud files.",
        )),
        PathBadgeStatus::Offline => {
            if badge.sync_mode == Some(SyncMode::OnlineOnly) && badge.pinned {
                Some((
                    "📌 Pinned Offline",
                    Tone::Success,
                    "Saved offline on this computer and kept available without internet.",
                ))
            } else if badge.sync_mode == Some(SyncMode::OnlineOnly) {
                Some((
                    "✔ Cached",
                    Tone::Success,
                    "Temporarily cached while open; frees space automatically when closed.",
                ))
            } else if badge.sync_mode == Some(SyncMode::BackupUploadOnly) {
                Some((
                    "⬆ Backup Only",
                    Tone::Info,
                    "Backed up one-way to Box cloud — local file is never modified or deleted.",
                ))
            } else {
                Some((
                    "✔ Local Copy",
                    Tone::Success,
                    "Synced to Box cloud and saved as a local copy on this computer.",
                ))
            }
        }
        PathBadgeStatus::OnlineOnly => Some((
            "☁ Online-Only",
            Tone::Neutral,
            "In Box cloud only — uses 0 B on disk until opened.",
        )),
        PathBadgeStatus::Ignored | PathBadgeStatus::Untracked => None,
    }
}

pub(crate) fn describe_fallback_enclosing_sync_pill(
    mode: SyncMode,
) -> (&'static str, Tone, &'static str) {
    match mode {
        SyncMode::OnlineOnly => (
            "☁ Online-Only",
            Tone::Neutral,
            "In Box cloud only — uses 0 B on disk until opened.",
        ),
        SyncMode::BackupUploadOnly => (
            "⬆ Backup Only",
            Tone::Info,
            "Backed up one-way to Box cloud — local file is never modified or deleted.",
        ),
        SyncMode::ActiveTwoWay | SyncMode::LowFreqClone => (
            "✔ Local Copy",
            Tone::Success,
            "Synced to Box cloud and saved as a local copy on this computer.",
        ),
    }
}

fn render_inline_badge_pill(ui: &mut egui::Ui, palette: ThemePalette, badge: &PathBadgeEntry) {
    let Some((text, tone, tip)) = describe_inline_badge_pill(badge) else {
        return;
    };
    status_pill(ui, palette, tone, text).on_hover_text(tip);
}

fn render_fallback_enclosing_sync_pill(ui: &mut egui::Ui, palette: ThemePalette, mode: SyncMode) {
    let (text, tone, tip) = describe_fallback_enclosing_sync_pill(mode);
    status_pill(ui, palette, tone, text).on_hover_text(tip);
}

/// Renders the Box cloud tree with default compact height (used by Setup Wizard Step 3).
pub fn render_lazy_tree_only(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    render_cloud_picker_tree(ui, state, bridge, "", 300.0);
}

fn render_cloud_picker_tree(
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

    let folder_key = folder_local_path
        .as_deref()
        .map(path_action_key)
        .unwrap_or_else(|| box_action_key(&entry.id));

    ui.horizontal(|ui| {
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

        ui.label(format!("📁 {}", bidi_cached(&entry.name)));
        if state.show_technical() {
            ui.label(
                egui::RichText::new(format!("#{}", entry.id))
                    .color(palette.text_muted)
                    .small()
                    .monospace(),
            );
        }

        let row_busy = render_row_action_indicator(ui, state, bridge, palette, &folder_key);

        if !row_busy {
            if let Some(ref b) = badge_opt {
                render_inline_badge_pill(ui, palette, b);
            }
        }

        if !row_busy {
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
                                bidi_cached(&sel_root.effective_path)
                            ))
                            .color(palette.text_muted)
                            .small(),
                        )
                        .on_hover_text(format!(
                            "Connected to local folder: {}",
                            sel_root.effective_path
                        ));
                    }

                    let is_carved_out = mode == SyncMode::OnlineOnly
                        && matched_selected_root.as_ref().is_some_and(|sel_root| {
                            state.daemon_status.as_ref().is_some_and(|st| {
                                find_enclosing_disk_root_summary(&st.roots, sel_root).is_some()
                            })
                        });

                    if mode == SyncMode::OnlineOnly {
                        if let Some(ref dir_path) = folder_local_path {
                            let is_pinned = badge_opt.as_ref().is_some_and(|b| b.pinned);
                            if is_pinned {
                                if ui.small_button("Make Online-Only").clicked() {
                                    state.enqueue_status_action(
                                        bridge,
                                        folder_key.clone(),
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
                                    folder_key.clone(),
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
                                    folder_key.clone(),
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
                        if let Some(ref sel_root) = matched_selected_root {
                            if ui.button("📂 Open Local Folder").clicked() {
                                if let Err(err) = open_url_on_host(
                                    &sel_root.effective_path,
                                    Some(state.paths.root()),
                                ) {
                                    state.banner =
                                        Some((true, format!("Could not open folder: {err}")));
                                }
                                ui.close_menu();
                            }
                            if state.add_mount_modal_open
                                && ui.button("📁 Show in My Folders").clicked()
                            {
                                let (target_id, target_box_id) = state
                                    .daemon_status
                                    .as_ref()
                                    .and_then(|st| {
                                        find_enclosing_disk_root_summary(&st.roots, sel_root)
                                            .map(|parent| (parent.id, parent.box_folder_id.clone()))
                                    })
                                    .unwrap_or_else(|| {
                                        (sel_root.id, sel_root.box_folder_id.clone())
                                    });
                                state.add_mount_modal_open = false;
                                state.open_mount_tree(
                                    target_id,
                                    &target_box_id,
                                    MountTreeFilter::All,
                                );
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
                            if let Some(ref sel_root) = matched_selected_root {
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
                            .button(egui::RichText::new("Stop Syncing...").color(palette.danger))
                            .clicked()
                        {
                            let eff_path = matched_selected_root
                                .as_ref()
                                .map(|r| r.effective_path.clone())
                                .or_else(|| folder_local_path.clone())
                                .unwrap_or_else(|| target_default.clone());
                            state.confirm_stop_sync_modal = Some(ConfirmStopSyncModal {
                                root_id: rid,
                                root_name: entry.name.clone(),
                                effective_path: eff_path,
                                sync_mode: mode,
                                target_key: folder_key.clone(),
                            });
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
                                    state.enqueue_status_action(
                                        bridge,
                                        folder_key.clone(),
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
                                if let Some(ref dir_path) = folder_local_path {
                                    if ui
                                        .add_enabled(
                                            fuse_available,
                                            egui::Button::new("Online-Only (0 B)").small(),
                                        )
                                        .clicked()
                                    {
                                        state.enqueue_status_action(
                                            bridge,
                                            folder_key.clone(),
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
                                    local_path: target_default,
                                    override_path: String::new(),
                                    use_override: true,
                                });
                            }
                        } else {
                            if badge_opt.is_none() {
                                render_fallback_enclosing_sync_pill(ui, palette, enc.sync_mode);
                            }
                            muted_text(ui, palette, format!("(in {})", bidi_cached(enc.root_name)));

                            if enc.sync_mode == SyncMode::OnlineOnly {
                                if let Some(ref dir_path) = folder_local_path {
                                    let is_pinned = badge_opt.as_ref().is_some_and(|b| b.pinned);
                                    if is_pinned {
                                        if ui.small_button("Make Online-Only").clicked() {
                                            state.enqueue_status_action(
                                                bridge,
                                                folder_key.clone(),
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
                                            folder_key.clone(),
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
                                if let Some(ref dir_path) = folder_local_path {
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
                                            folder_key.clone(),
                                            entry.name.clone(),
                                            "Make Online-Only",
                                            "Online-Only",
                                            StatusActionSpec::MakeSubtreeOnlineOnly {
                                                path: dir_path.clone(),
                                            },
                                        );
                                    }
                                    if let Some(ref rel_pfx) = child_rel_prefix {
                                        if ui
                                            .small_button("Skip")
                                            .on_hover_text(
                                                "Stops syncing this subfolder locally (never deletes from Box).",
                                            )
                                            .clicked()
                                        {
                                            state.enqueue_status_action(
                                                bridge,
                                                folder_key.clone(),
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
                                            local_path: target_default.clone(),
                                            override_path: String::new(),
                                            use_override: true,
                                        });
                                        ui.close_menu();
                                    }
                                    if enc.sync_mode == SyncMode::OnlineOnly {
                                        if let Some(ref rel_pfx) = child_rel_prefix {
                                            if ui
                                                .button("Skip This Subfolder")
                                                .on_hover_text(
                                                    "Stops syncing this subfolder locally (never deletes from Box).",
                                                )
                                                .clicked()
                                            {
                                                state.enqueue_status_action(
                                                    bridge,
                                                    folder_key.clone(),
                                                    entry.name.clone(),
                                                    "Skip Subfolder",
                                                    "Skipping",
                                                    StatusActionSpec::DeselectSubtree {
                                                        root_id: enc.root_id,
                                                        root_name: enc.root_name.to_string(),
                                                        rel_path_prefix: rel_pfx.clone(),
                                                        dirty_policy:
                                                            DeselectDirtyPolicyDto::AbortIfDirty,
                                                    },
                                                );
                                                ui.close_menu();
                                            }
                                        }
                                    }
                                });
                            }
                        }
                    } else {
                        // Unselected Box folder: tidy 3-action row (Sync, Online-Only, More ▾)
                        if ui
                            .small_button("+ Sync")
                            .on_hover_text(friendly_sync_mode_tooltip(SyncMode::ActiveTwoWay))
                            .clicked()
                        {
                            state.enqueue_status_action(
                                bridge,
                                folder_key.clone(),
                                entry.name.clone(),
                                "Sync Locally",
                                "Adding sync",
                                StatusActionSpec::UpsertSyncRoot {
                                    box_folder_id: entry.id.clone(),
                                    name: entry.name.clone(),
                                    sync_mode: SyncMode::ActiveTwoWay,
                                    local_path: target_default.clone(),
                                    local_override_path: None,
                                },
                            );
                        }
                        if ui
                            .add_enabled(
                                fuse_available,
                                egui::Button::new("+ Online-Only").small(),
                            )
                            .on_hover_text(if fuse_available {
                                friendly_sync_mode_tooltip(SyncMode::OnlineOnly)
                            } else {
                                "Requires Linux fuse3 (/dev/fuse + fusermount3)."
                            })
                            .clicked()
                        {
                            state.enqueue_status_action(
                                bridge,
                                folder_key.clone(),
                                entry.name.clone(),
                                "Add Online-Only",
                                "Adding Online-Only",
                                StatusActionSpec::UpsertSyncRoot {
                                    box_folder_id: entry.id.clone(),
                                    name: entry.name.clone(),
                                    sync_mode: SyncMode::OnlineOnly,
                                    local_path: target_default.clone(),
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
                                    folder_key.clone(),
                                    entry.name.clone(),
                                    "Add Daily Archive",
                                    "Adding archive",
                                    StatusActionSpec::UpsertSyncRoot {
                                        box_folder_id: entry.id.clone(),
                                        name: entry.name.clone(),
                                        sync_mode: SyncMode::LowFreqClone,
                                        local_path: target_default.clone(),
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
        }
    });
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

#[cfg(test)]
mod tests {
    use super::*;

    fn make_badge(status: PathBadgeStatus, mode: Option<SyncMode>, pinned: bool) -> PathBadgeEntry {
        PathBadgeEntry {
            path: "/tmp/Box/sample.txt".to_string(),
            status,
            pinned,
            sync_mode: mode,
            sync_root_id: Some(1),
            is_dir: false,
            detail: None,
        }
    }

    #[test]
    fn test_local_copy_pinned_online_only_and_fallback_badge_pills() {
        // Locally synced copies in ActiveTwoWay & LowFreqClone show "✔ Local Copy"
        let active_local = make_badge(PathBadgeStatus::Offline, Some(SyncMode::ActiveTwoWay), true);
        let (lbl, tone, tip) = describe_inline_badge_pill(&active_local).unwrap();
        assert_eq!(lbl, "✔ Local Copy");
        assert_eq!(tone, Tone::Success);
        assert!(tip.contains("local copy"));

        let clone_local = make_badge(PathBadgeStatus::Offline, Some(SyncMode::LowFreqClone), true);
        assert_eq!(
            describe_inline_badge_pill(&clone_local).unwrap().0,
            "✔ Local Copy"
        );

        // OnlineOnly distinguishes Pinned Offline vs temporarily Cached vs 0 B Online-Only
        let pinned_oo = make_badge(PathBadgeStatus::Offline, Some(SyncMode::OnlineOnly), true);
        assert_eq!(
            describe_inline_badge_pill(&pinned_oo).unwrap().0,
            "📌 Pinned Offline"
        );

        let cached_oo = make_badge(PathBadgeStatus::Offline, Some(SyncMode::OnlineOnly), false);
        assert_eq!(
            describe_inline_badge_pill(&cached_oo).unwrap().0,
            "✔ Cached"
        );

        let cloud_oo = make_badge(
            PathBadgeStatus::OnlineOnly,
            Some(SyncMode::OnlineOnly),
            false,
        );
        assert_eq!(
            describe_inline_badge_pill(&cloud_oo).unwrap().0,
            "☁ Online-Only"
        );

        // Syncing, Mixed, Error (with custom detail), and Ignored/Untracked suppression
        assert_eq!(
            describe_inline_badge_pill(&make_badge(
                PathBadgeStatus::Syncing,
                Some(SyncMode::ActiveTwoWay),
                true
            ))
            .unwrap()
            .0,
            "↻ Syncing"
        );
        assert_eq!(
            describe_inline_badge_pill(&make_badge(
                PathBadgeStatus::PartialOffline,
                Some(SyncMode::ActiveTwoWay),
                true
            ))
            .unwrap()
            .0,
            "⛅ Mixed"
        );
        let mut err_badge = make_badge(PathBadgeStatus::Error, Some(SyncMode::ActiveTwoWay), true);
        err_badge.detail = Some("Read-only folder".to_string());
        let (err_lbl, err_tone, err_tip) = describe_inline_badge_pill(&err_badge).unwrap();
        assert_eq!(err_lbl, "⚠ Attention");
        assert_eq!(err_tone, Tone::Danger);
        assert_eq!(err_tip, "Read-only folder");

        assert!(describe_inline_badge_pill(&make_badge(
            PathBadgeStatus::Ignored,
            Some(SyncMode::ActiveTwoWay),
            false
        ))
        .is_none());
        assert!(
            describe_inline_badge_pill(&make_badge(PathBadgeStatus::Untracked, None, false))
                .is_none()
        );

        // Fallback pills for >256-item folders before async badge batch arrives
        assert_eq!(
            describe_fallback_enclosing_sync_pill(SyncMode::ActiveTwoWay).0,
            "✔ Local Copy"
        );
        assert_eq!(
            describe_fallback_enclosing_sync_pill(SyncMode::LowFreqClone).0,
            "✔ Local Copy"
        );
        assert_eq!(
            describe_fallback_enclosing_sync_pill(SyncMode::OnlineOnly).0,
            "☁ Online-Only"
        );
    }

    #[test]
    fn test_flatten_mount_inline_rows_handles_2000_entries_quickly() {
        let tmp = tempfile::TempDir::new().unwrap();
        let paths = openboxsync_core::paths::AppPaths::from_root(tmp.path().join("state"));
        let mut state = UiAppState::new(paths, crate::state::ActiveTab::Folders);
        let root = RootStatusSummary {
            id: 1,
            box_folder_id: "100".to_string(),
            name: "HugeRoot".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            effective_path: tmp.path().join("Box/HugeRoot").display().to_string(),
            enabled: true,
            watched_by_inotify: true,
            tracked_items: 2_000,
            last_full_scan_at: None,
            scan_priority: openboxsync_core::db::RootScanPriority::Normal,
            backup_delete_policy: None,
            oversized_file_policy: None,
            incompatible_name_policy: None,
            backup_progress: None,
            excluded_rel_paths: vec!["ExcludedFolder".to_string()],
            excluded_box_ids: Vec::new(),
        };

        let mut entries = Vec::with_capacity(2_000);
        for i in 0..2_000usize {
            entries.push(BoxFolderItemDto {
                id: format!("f_{i}"),
                item_type: if i % 20 == 0 {
                    "folder".to_string()
                } else {
                    "file".to_string()
                },
                name: format!("item_{i:04}.dat"),
                size: Some(1024),
                modified_at: None,
                selected_root_id: None,
                sync_mode: None,
            });
        }
        state.folder_cache.apply_listing(
            openboxsync_core::ipc::BoxFolderListing {
                folder_id: "100".to_string(),
                entries,
                next_marker: None,
                total_count: Some(2_000),
            },
            false,
        );
        state.expanded_folders.insert("100".to_string());

        let started = std::time::Instant::now();
        let rows = flatten_mount_inline_rows(&state, &root, MountTreeFilter::All, "");
        let elapsed = started.elapsed();

        assert_eq!(rows.len(), 2_000);
        assert!(
            elapsed < std::time::Duration::from_millis(100),
            "flattening 2,000 rows took {elapsed:?}, exceeding 100ms budget"
        );
    }
}
