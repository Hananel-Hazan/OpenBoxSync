//! "My Folders" view, mount point cards, inline folder trees, and folder management modals.

mod modals;
mod mount_card;
mod root_card;
mod tree;

pub use modals::render_modals;
#[cfg(test)]
pub use tree::folder_item_matches_search;
pub use tree::render_lazy_tree_only;

use crate::ipc_bridge::IpcBridge;
use crate::state::{
    ActiveTab, AdoptionModalState, FolderChildrenState, StatusActionState, UiAppState,
};
use crate::theme::{
    callout_frame, card_frame, muted_text, primary_button, section_title, status_pill,
    ThemePalette, Tone,
};
use mount_card::{render_mount_point_card, MountCardRenderCtx};
use openboxsync_core::db::SyncMode;
use openboxsync_core::ipc::{
    BoxFolderItemDto, DaemonPhase, PathBadgeEntry, PathBadgeStatus, RootStatusSummary,
};
use std::sync::Arc;

#[derive(Clone, Copy)]
pub(super) struct EnclosingRootCtx<'a> {
    pub(super) root_id: i64,
    pub(super) root_name: &'a str,
    pub(super) effective_root_path: &'a str,
    pub(super) sync_mode: SyncMode,
    pub(super) rel_prefix: &'a str,
    pub(super) excluded_rel_paths: &'a [String],
    pub(super) excluded_box_ids: &'a [String],
    pub(super) ancestor_excluded: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct RootScopeBase {
    pub(super) root_id: i64,
    pub(super) root_name: String,
    pub(super) effective_root_path: String,
    pub(super) sync_mode: SyncMode,
    pub(super) excluded_rel_paths: Vec<String>,
    pub(super) excluded_box_ids: Vec<String>,
}

impl RootScopeBase {
    pub(super) fn from_summary(root: &RootStatusSummary) -> Arc<Self> {
        Arc::new(Self {
            root_id: root.id,
            root_name: root.name.clone(),
            effective_root_path: root.effective_path.clone(),
            sync_mode: root.sync_mode,
            excluded_rel_paths: root.excluded_rel_paths.clone(),
            excluded_box_ids: root.excluded_box_ids.clone(),
        })
    }
}

#[derive(Debug, Clone)]
pub(crate) struct OwnedEnclosingRootCtx {
    pub(super) base: Arc<RootScopeBase>,
    pub(super) rel_prefix: String,
    pub(super) ancestor_excluded: bool,
}

impl OwnedEnclosingRootCtx {
    pub(super) fn from_summary(root: &RootStatusSummary) -> Self {
        Self {
            base: RootScopeBase::from_summary(root),
            rel_prefix: String::new(),
            ancestor_excluded: false,
        }
    }

    pub(super) fn as_ctx(&self) -> EnclosingRootCtx<'_> {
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

#[derive(Debug)]
pub(crate) enum FlatFolderTreeRow {
    RootNode {
        folder_id: String,
        label: String,
        enclosing_root: Option<Arc<OwnedEnclosingRootCtx>>,
        depth: usize,
    },
    Folder {
        entry: BoxFolderItemDto,
        default_local_root: Arc<str>,
        enclosing_root: Option<Arc<OwnedEnclosingRootCtx>>,
        depth: usize,
    },
    File {
        entry: BoxFolderItemDto,
        enclosing_root: Option<Arc<OwnedEnclosingRootCtx>>,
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
pub(super) fn render_row_action_indicator(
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

pub(super) fn render_inline_badge_pill(
    ui: &mut egui::Ui,
    palette: ThemePalette,
    badge: &PathBadgeEntry,
) {
    let Some((text, tone, tip)) = describe_inline_badge_pill(badge) else {
        return;
    };
    status_pill(ui, palette, tone, text).on_hover_text(tip);
}

pub(super) fn render_fallback_enclosing_sync_pill(
    ui: &mut egui::Ui,
    palette: ThemePalette,
    mode: SyncMode,
) {
    let (text, tone, tip) = describe_fallback_enclosing_sync_pill(mode);
    status_pill(ui, palette, tone, text).on_hover_text(tip);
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
            let top_roots = state.top_level_sync_roots_cached(&roots);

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
                        &MountCardRenderCtx {
                            root,
                            all_roots: &roots,
                            fuse_available,
                            auth_ok,
                            single_mount,
                        },
                    );
                }
            }
        });
}

#[cfg(test)]
mod tests;
