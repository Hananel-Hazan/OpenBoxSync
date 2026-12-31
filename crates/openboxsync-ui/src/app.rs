use crate::fonts::{bidi_cached, bidi_display, take_pending_cjk_load_request};
use crate::ipc_bridge::IpcBridge;
use crate::state::{
    is_daemon_timeout_error, ActionQueueCounts, ActiveTab, StatusActionState, UiAppState,
};
use crate::theme::{
    apply_preferences, callout_frame, friendly_short_status, muted_text, primary_button,
    sidebar_nav_item, status_dot, status_pill, throttled_activity_indicator, ThemePalette, Tone,
    UiDensity, UiTheme,
};
use crate::{tab_to_cli_flag, views, PendingUiUpgradeRelaunch, DAEMON_START_GRACE_SECS};
use openboxsync_core::ipc::DaemonPhase;
use openboxsync_core::updater::SemVer;
use std::time::{Duration, Instant};

pub(crate) struct OpenBoxSyncUiApp {
    pub(crate) state: UiAppState,
    pub(crate) bridge: IpcBridge,
    pub(crate) font_defs: egui::FontDefinitions,
    pub(crate) last_poll: Instant,
    pub(crate) auto_close_at: Option<Instant>,
    pub(crate) close_requested: bool,
    pub(crate) pending_window_focus: bool,
    pub(crate) auto_redirect_to_setup: bool,
    pub(crate) relaunch_on_exit: PendingUiUpgradeRelaunch,
}

#[derive(Default)]
struct ActionQueueUiClicks {
    toggle_expanded: bool,
    clear_finished: bool,
    cancel_all_queued: bool,
    retry_all_failed: bool,
    cancel_one_id: Option<u64>,
    retry_one_id: Option<u64>,
}

impl OpenBoxSyncUiApp {
    /// Formats inline pill text, standalone strip text, and full hover tooltip for queued daemon
    /// operations so non-Overview tabs (`My Folders`, `Settings`, `Safety & Log`) clearly show
    /// *what* is waiting in the queue instead of only a bare `+N queued` count.
    pub(crate) fn format_queued_operations_summary(
        queued: &[openboxsync_core::ipc::DaemonOperationSummary],
        queued_total: usize,
    ) -> (String, String, String) {
        if queued_total == 0 {
            return (String::new(), String::new(), String::new());
        }
        let preview_labels: Vec<String> = queued
            .iter()
            .take(2)
            .map(|q| bidi_display(&q.label).into_owned())
            .collect();
        let extra = queued_total.saturating_sub(preview_labels.len());
        let inline_names = if preview_labels.is_empty() {
            String::new()
        } else if extra > 0 {
            format!("{} (+{extra} more)", preview_labels.join(", "))
        } else {
            preview_labels.join(", ")
        };

        let pill_text = if inline_names.is_empty() {
            format!("+{queued_total} queued")
        } else {
            format!("+{queued_total} queued: {inline_names}")
        };

        let standalone_text = if inline_names.is_empty() {
            format!(
                "{queued_total} sync operation{} queued",
                if queued_total == 1 { "" } else { "s" }
            )
        } else {
            format!("Queued ({queued_total}): {inline_names}")
        };

        let mut tooltip =
            format!("Queued operations ({queued_total}) — click to view full queue on Overview:");
        for (idx, q) in queued.iter().enumerate() {
            let state_tag = if q.status == "preempted" {
                " [resuming next]"
            } else {
                ""
            };
            tooltip.push_str(&format!(
                "\n  {}. {}{state_tag}",
                idx + 1,
                bidi_display(&q.label)
            ));
        }
        let unlisted = queued_total.saturating_sub(queued.len());
        if unlisted > 0 {
            tooltip.push_str(&format!("\n  …and {unlisted} more"));
        }

        (pill_text, standalone_text, tooltip)
    }

    /// Compact status strip shown outside Overview whenever the daemon coordinator is running or
    /// holding queued background operations (local file deletes/edits, Online-Only uploads, etc.).
    fn render_daemon_activity_strip(&mut self, ui: &mut egui::Ui) {
        let _ = render_daemon_activity_strip_for_state(ui, &mut self.state);
    }

    fn render_action_queue_panel(&mut self, ui: &mut egui::Ui) {
        if self.state.action_queue.is_empty() {
            return;
        }
        let palette = self.state.palette();
        let density = self.state.density();
        let show_tech = self.state.show_technical();
        let counts = self.state.action_queue.counts();

        let tone = if counts.active() > 0 {
            Tone::Info
        } else if counts.failed > 0 {
            Tone::Danger
        } else if counts.needs_decision > 0 {
            Tone::Warning
        } else {
            Tone::Success
        };
        let (fg, _) = palette.tone_colors(tone);
        let mut clicks = ActionQueueUiClicks::default();

        callout_frame(palette, density, tone).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            self.render_action_queue_summary_bar(ui, palette, fg, &counts, &mut clicks);
            if self.state.action_queue.expanded {
                self.render_action_queue_details_list(ui, palette, density, show_tech, &mut clicks);
            }
        });

        ui.add_space(density.row_gap());

        if clicks.toggle_expanded {
            self.state.action_queue.expanded = !self.state.action_queue.expanded;
        }
        if let Some(cid) = clicks.cancel_one_id {
            self.state.cancel_queued_status_action(&self.bridge, cid);
        }
        if clicks.cancel_all_queued {
            self.state.cancel_all_queued_status_actions(&self.bridge);
        }
        if let Some(rid) = clicks.retry_one_id {
            self.state.retry_status_action(&self.bridge, rid);
        }
        if clicks.retry_all_failed {
            self.state.retry_all_failed_status_actions(&self.bridge);
        }
        if clicks.clear_finished {
            self.state.action_queue.clear_finished();
        }
    }

    fn render_action_queue_summary_bar(
        &self,
        ui: &mut egui::Ui,
        palette: ThemePalette,
        fg: egui::Color32,
        counts: &ActionQueueCounts,
        clicks: &mut ActionQueueUiClicks,
    ) {
        render_action_queue_summary_bar_for_state(ui, &self.state, palette, fg, counts, clicks);
    }

    fn render_action_queue_details_list(
        &self,
        ui: &mut egui::Ui,
        palette: ThemePalette,
        density: UiDensity,
        show_tech: bool,
        clicks: &mut ActionQueueUiClicks,
    ) {
        ui.add_space(6.0);
        ui.separator();
        ui.add_space(4.0);
        let max_h = (self.state.action_queue.items.len() as f32 * 28.0).clamp(36.0, 170.0);
        let row_h = (density.body_size() + 14.0).max(24.0);
        egui::ScrollArea::vertical()
            .id_salt("status_action_queue_scroll")
            .max_height(max_h)
            .auto_shrink([false, true])
            .show_rows(
                ui,
                row_h,
                self.state.action_queue.items.len(),
                |ui, range| {
                    for rec in &self.state.action_queue.items[range] {
                        ui.horizontal(|ui| {
                            match &rec.state {
                                StatusActionState::Queued => {
                                    status_pill(ui, palette, Tone::Neutral, "Queued");
                                }
                                StatusActionState::Running { .. } => {
                                    status_pill(ui, palette, Tone::Info, "↻ Working");
                                }
                                StatusActionState::Succeeded { .. } => {
                                    status_pill(ui, palette, Tone::Success, "✔ Done");
                                }
                                StatusActionState::NeedsDecision { .. } => {
                                    status_pill(ui, palette, Tone::Warning, "⚠ Needs choice");
                                }
                                StatusActionState::Cancelled => {
                                    status_pill(ui, palette, Tone::Neutral, "Cancelled");
                                }
                                StatusActionState::Failed { .. } => {
                                    status_pill(ui, palette, Tone::Danger, "⚠ Failed");
                                }
                            }

                            ui.strong(bidi_cached(&rec.item_label).as_ref());
                            muted_text(ui, palette, format!("• {}", rec.action_label));

                            match &rec.state {
                                StatusActionState::Queued => {
                                    muted_text(ui, palette, "— waiting in queue");
                                }
                                StatusActionState::Running { detail } => {
                                    let msg = detail.as_deref().unwrap_or("in progress...");
                                    ui.label(
                                        egui::RichText::new(format!("— {msg}"))
                                            .color(palette.accent_text)
                                            .small(),
                                    );
                                }
                                StatusActionState::Succeeded { summary } => {
                                    muted_text(ui, palette, format!("— {summary}"));
                                }
                                StatusActionState::NeedsDecision { reason } => {
                                    ui.label(
                                        egui::RichText::new(format!("— {reason}"))
                                            .color(palette.warning)
                                            .small(),
                                    );
                                }
                                StatusActionState::Cancelled => {
                                    muted_text(ui, palette, "— skipped by user");
                                }
                                StatusActionState::Failed { summary, raw_error } => {
                                    let resp = ui.label(
                                        egui::RichText::new(format!("— {summary}"))
                                            .color(palette.danger)
                                            .small(),
                                    );
                                    if show_tech && summary != raw_error {
                                        resp.on_hover_text(raw_error);
                                    }
                                }
                            }

                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| match &rec.state {
                                    StatusActionState::Queued
                                        if ui.small_button("Cancel").clicked() =>
                                    {
                                        clicks.cancel_one_id = Some(rec.id);
                                    }
                                    StatusActionState::Failed { .. }
                                    | StatusActionState::Cancelled
                                        if ui.small_button("Retry").clicked() =>
                                    {
                                        clicks.retry_one_id = Some(rec.id);
                                    }
                                    _ => {}
                                },
                            );
                        });
                    }
                },
            );
    }

    fn run_periodic_polling(&mut self, ctx: &egui::Context) {
        let has_active_transfers = self.state.daemon_status.as_ref().is_some_and(|s| {
            !s.active_transfers.is_empty()
                || s.phase == DaemonPhase::Syncing
                || s.active_operation.is_some()
                || s.queued_operations_total > 0
        });
        let has_active_actions = self.state.action_queue.has_active();
        let is_starting_daemon = self.state.is_daemon_starting();
        let is_disconnected = self.state.daemon_status.is_none();
        let is_busy_live = has_active_transfers || has_active_actions || is_starting_daemon;
        let window_focused = ctx.input(|i| i.focused);
        let window_minimized = ctx.input(|i| i.viewport().minimized.unwrap_or(false));

        // When idle and the window is unfocused or minimized in the background, suspend periodic
        // IPC polling completely (`0.0%` CPU); refresh immediately the instant the window gains focus.
        let (should_poll_now, poll_interval, request_live_repaint) = compute_periodic_poll_decision(
            is_busy_live,
            is_disconnected,
            window_focused,
            window_minimized,
        );
        if should_poll_now && self.last_poll.elapsed() >= poll_interval {
            self.last_poll = Instant::now();
            self.bridge.refresh_status();
            if !is_disconnected {
                if matches!(
                    self.state.active_tab,
                    ActiveTab::Overview | ActiveTab::Settings
                ) {
                    self.bridge.refresh_hydration_status();
                }
                let has_pending_conflicts = self
                    .state
                    .daemon_status
                    .as_ref()
                    .is_some_and(|s| s.pending_conflicts > 0);
                if has_pending_conflicts
                    || matches!(
                        self.state.active_tab,
                        ActiveTab::Conflicts | ActiveTab::Recovery
                    )
                {
                    self.bridge.refresh_conflicts();
                }
                if matches!(
                    self.state.active_tab,
                    ActiveTab::Folders | ActiveTab::Setup | ActiveTab::Overview
                ) {
                    let visible = self.state.collect_visible_badge_query_paths();
                    if !visible.is_empty() {
                        self.bridge.query_path_badges(visible);
                    }
                }
            }
        }
        if let Some(repaint_delay) = compute_next_repaint_delay(
            should_poll_now,
            poll_interval,
            request_live_repaint,
            self.last_poll.elapsed(),
        ) {
            ctx.request_repaint_after(repaint_delay);
        }
    }

    fn render_sidebar(&mut self, ctx: &egui::Context, palette: ThemePalette, density: UiDensity) {
        let conflict_count = self
            .state
            .daemon_status
            .as_ref()
            .map(|s| s.pending_conflicts)
            .unwrap_or(self.state.conflicts.len());
        let waiting_for_drive_only = self
            .state
            .daemon_status
            .as_ref()
            .is_some_and(|s| s.phase == DaemonPhase::WaitingForDrive);
        let circuit_breaker_count = self
            .state
            .daemon_status
            .as_ref()
            .map(|s| {
                if !s.circuit_breakers.is_empty() {
                    s.circuit_breakers.len()
                } else {
                    usize::from(s.circuit_breaker.is_some())
                }
            })
            .unwrap_or(0);
        let recovery_count = self
            .state
            .daemon_status
            .as_ref()
            .map(|s| s.recovery_issues.len() + s.waiting_folders.len())
            .unwrap_or(0)
            + circuit_breaker_count;
        let move_rejection_count = self
            .state
            .daemon_status
            .as_ref()
            .map(|s| s.move_rejections.len())
            .unwrap_or(0);
        let safety_attention_count = if waiting_for_drive_only {
            conflict_count + move_rejection_count
        } else {
            conflict_count + recovery_count + move_rejection_count
        };
        let settings_update_badge = self
            .state
            .daemon_status
            .as_ref()
            .and_then(|s| s.update_status.as_ref())
            .is_some_and(|u| u.update_available)
            .then_some((1, Tone::Info));
        let show_setup_in_nav =
            self.state.active_tab == ActiveTab::Setup
                || self.state.daemon_status.as_ref().is_some_and(|s| {
                    s.phase == DaemonPhase::NeedsFirstRunSetup || !s.auth_configured
                });

        // Full-height left sidebar navigation
        let sidebar_frame = egui::Frame::NONE
            .fill(palette.sidebar_bg)
            .inner_margin(egui::Margin::symmetric(12, 14))
            .stroke(egui::Stroke::new(1.0_f32, palette.card_border));

        egui::SidePanel::left("openboxsync_sidebar")
            .resizable(false)
            .exact_width(density.sidebar_width())
            .frame(sidebar_frame)
            .show(ctx, |ui| {
                self.render_sidebar_brand_header(ui, palette, density);
                ui.add_space(14.0);

                // Primary navigation items
                let active_transfers_badge = self
                    .state
                    .daemon_status
                    .as_ref()
                    .map(|s| s.active_transfers.len())
                    .unwrap_or(0);
                if sidebar_nav_item(
                    ui,
                    palette,
                    density,
                    "🏠",
                    "Overview",
                    self.state.active_tab == ActiveTab::Overview,
                    (active_transfers_badge > 0).then_some((active_transfers_badge, Tone::Info)),
                )
                .on_hover_text("Sync status, active transfers, and recent uploads & downloads.")
                .clicked()
                {
                    self.state.active_tab = ActiveTab::Overview;
                }
                ui.add_space(3.0);

                if sidebar_nav_item(
                    ui,
                    palette,
                    density,
                    "📁",
                    "My Folders",
                    self.state.active_tab == ActiveTab::Folders,
                    None,
                )
                .on_hover_text(
                    "Manage your synced mount points and choose which subfolders or files stay offline, Online-Only, or skipped.",
                )
                .clicked()
                {
                    self.state.active_tab = ActiveTab::Folders;
                }
                ui.add_space(3.0);

                if sidebar_nav_item(
                    ui,
                    palette,
                    density,
                    "⚙",
                    "Settings",
                    self.state.active_tab == ActiveTab::Settings,
                    settings_update_badge,
                )
                .on_hover_text("Theme, text size, startup options, temporary cache, and account.")
                .clicked()
                {
                    self.state.active_tab = ActiveTab::Settings;
                }
                ui.add_space(3.0);

                let safety_tone = if recovery_count > 0 && !waiting_for_drive_only {
                    Tone::Danger
                } else {
                    Tone::Warning
                };
                if sidebar_nav_item(
                    ui,
                    palette,
                    density,
                    "🛡",
                    "Safety & Log",
                    self.state.active_tab.is_safety_section(),
                    (safety_attention_count > 0).then_some((safety_attention_count, safety_tone)),
                )
                .on_hover_text("File conflicts, safety checks, and sync activity history.")
                .clicked()
                {
                    self.bridge.refresh_conflicts();
                    self.bridge.refresh_activity();
                    if conflict_count > 0 && recovery_count == 0 {
                        self.state.active_tab = ActiveTab::Conflicts;
                    } else {
                        self.state.active_tab = ActiveTab::Recovery;
                    }
                }

                if show_setup_in_nav {
                    ui.add_space(8.0);
                    ui.separator();
                    ui.add_space(6.0);
                    if sidebar_nav_item(
                        ui,
                        palette,
                        density,
                        "✨",
                        "Setup Wizard",
                        self.state.active_tab == ActiveTab::Setup,
                        None,
                    )
                    .on_hover_text("Connect your Box account and choose your default sync folder.")
                    .clicked()
                    {
                        self.state.active_tab = ActiveTab::Setup;
                    }
                }

                self.render_sidebar_footer(ui, palette);
            });
    }

    fn render_sidebar_brand_header(
        &mut self,
        ui: &mut egui::Ui,
        palette: ThemePalette,
        density: UiDensity,
    ) {
        // Brand title + version
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new("OpenBoxSync")
                    .size(density.section_title_size() + 2.0)
                    .strong(),
            );
            let ui_ver = openboxsync_core::APP_VERSION;
            let daemon_ver = self
                .state
                .daemon_status
                .as_ref()
                .and_then(|s| s.version.as_deref());
            let daemon_is_newer = daemon_ver.is_some_and(|dv| {
                match (SemVer::parse(dv), SemVer::parse(ui_ver)) {
                    (Ok(d_ver), Ok(u_ver)) => d_ver > u_ver,
                    _ => false,
                }
            });
            let ver_tip = match daemon_ver {
                Some(dv) if daemon_is_newer => {
                    format!(
                        "Window: v{ui_ver}\nBackground sync: v{dv} (reopen this window to switch to v{dv})"
                    )
                }
                Some(dv) if dv != ui_ver => {
                    format!("Window: v{ui_ver}\nBackground sync: v{dv} (restart background sync to apply update)")
                }
                Some(dv) => format!("OpenBoxSync v{ui_ver} (background sync v{dv})"),
                None => format!("OpenBoxSync v{ui_ver}"),
            };
            ui.label(
                egui::RichText::new(format!("v{ui_ver}"))
                    .color(palette.text_muted)
                    .small(),
            )
            .on_hover_text(ver_tip);
        });

        if let Some(dv) = self
            .state
            .daemon_status
            .as_ref()
            .and_then(|s| s.version.as_deref())
            .map(str::to_string)
        {
            if dv != openboxsync_core::APP_VERSION {
                let daemon_is_newer = match (
                    SemVer::parse(&dv),
                    SemVer::parse(openboxsync_core::APP_VERSION),
                ) {
                    (Ok(d_ver), Ok(u_ver)) => d_ver > u_ver,
                    _ => false,
                };
                ui.add_space(4.0);
                let installed_appimage = if daemon_is_newer {
                    self.state.installed_appimage_path_cached()
                } else {
                    None
                };
                if let Some(appimage_path) = installed_appimage {
                    if ui
                        .small_button(format!("↻ Reopen on v{dv}"))
                        .on_hover_text(format!(
                            "Background sync upgraded to v{dv}. Click to reopen this window on v{dv}."
                        ))
                        .clicked()
                    {
                        *self
                            .relaunch_on_exit
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) =
                            Some((appimage_path, tab_to_cli_flag(self.state.active_tab)));
                        self.close_requested = true;
                    }
                } else {
                    status_pill(ui, palette, Tone::Warning, format!("Service v{dv}"));
                }
            }
        }
    }

    fn render_sidebar_footer(&mut self, ui: &mut egui::Ui, palette: ThemePalette) {
        // Sidebar footer: status indicator, quick theme toggle, start/stop service
        ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
            if self.state.daemon_status.is_some() {
                if ui
                    .add_sized(
                        [ui.available_width(), 28.0],
                        egui::Button::new(
                            egui::RichText::new("Stop Background Sync")
                                .color(palette.text_muted)
                                .small(),
                        )
                        .fill(egui::Color32::TRANSPARENT),
                    )
                    .on_hover_text(
                        "Stops background syncing and closes the system tray icon until you open OpenBoxSync again.",
                    )
                    .clicked()
                {
                    self.bridge.quit_daemon();
                }
                ui.add_space(4.0);
            } else if self.state.is_daemon_starting() {
                ui.add_enabled(
                    false,
                    egui::Button::new(
                        egui::RichText::new("Starting Background Sync…")
                            .color(palette.text_muted)
                            .small(),
                    )
                    .min_size(egui::vec2(ui.available_width(), 28.0)),
                );
                ui.add_space(4.0);
            } else if self.state.last_ipc_error.is_some() || self.state.daemon_stopped_by_user {
                if ui
                    .add_sized(
                        [ui.available_width(), 30.0],
                        primary_button(palette, "Start Background Sync"),
                    )
                    .on_hover_text(
                        "Starts the OpenBoxSync background daemon and system tray icon.",
                    )
                    .clicked()
                {
                    self.state
                        .mark_daemon_starting(Duration::from_secs(DAEMON_START_GRACE_SECS));
                    self.bridge.start_background_daemon();
                }
                ui.add_space(4.0);
            }

            let toggle_label = match self.state.prefs.theme {
                UiTheme::Dark => "☀ Switch to Light",
                UiTheme::Light => "🌙 Switch to Dark",
            };
            if ui
                .add_sized(
                    [ui.available_width(), 30.0],
                    egui::Button::new(toggle_label),
                )
                .on_hover_text("Switch between Light and Dark theme immediately.")
                .clicked()
            {
                let next = self.state.prefs.theme.toggled();
                self.state.set_theme(next);
            }

            ui.add_space(8.0);
            ui.separator();
            ui.add_space(6.0);

            if let Some(ref st) = self.state.daemon_status {
                let show_last_error = st.last_error.is_some() && st.active_transfers.is_empty();
                let (short_lbl, tone) = if !st.waiting_folders.is_empty()
                    && st.phase == DaemonPhase::Idle
                    && st.active_transfers.is_empty()
                {
                    ("Folder waiting", Tone::Warning)
                } else {
                    friendly_short_status(
                        st.phase,
                        st.active_transfers.len(),
                        show_last_error,
                    )
                };
                let (dot_color, _) = palette.tone_colors(tone);
                ui.horizontal(|ui| {
                    status_dot(ui, dot_color);
                    ui.label(egui::RichText::new(short_lbl).strong());
                });
            } else if self.state.is_daemon_starting() {
                ui.horizontal(|ui| {
                    status_dot(ui, palette.accent);
                    ui.label(egui::RichText::new("Starting sync…").color(palette.text_muted));
                });
            } else if self.state.last_ipc_error.is_some() || self.state.daemon_stopped_by_user {
                ui.horizontal(|ui| {
                    status_dot(ui, palette.warning);
                    ui.label(egui::RichText::new("Sync Offline").color(palette.text_muted));
                });
            } else {
                ui.horizontal(|ui| {
                    status_dot(ui, palette.text_muted);
                    ui.label(egui::RichText::new("Connecting…").color(palette.text_muted));
                });
            }
        });
    }

    fn render_header_bar(
        &mut self,
        ctx: &egui::Context,
        palette: ThemePalette,
        density: UiDensity,
    ) {
        // Clean page header bar
        let header_frame = egui::Frame::NONE
            .fill(palette.header_bg)
            .inner_margin(egui::Margin::symmetric(18, 10))
            .stroke(egui::Stroke::new(1.0_f32, palette.card_border));

        egui::TopBottomPanel::top("openboxsync_header_bar")
            .frame(header_frame)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(self.state.active_tab.title())
                            .size(density.heading_size())
                            .strong(),
                    );

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if let Some(ref st) = self.state.daemon_status {
                            if st.phase != DaemonPhase::NeedsFirstRunSetup {
                                let (pause_lbl, pause_tip) = if st.paused {
                                    ("Resume", "Resume background syncing.")
                                } else {
                                    ("Pause", "Temporarily pause syncing.")
                                };
                                if ui.button(pause_lbl).on_hover_text(pause_tip).clicked() {
                                    self.bridge.set_paused(!st.paused);
                                }
                                let sync_lbl = if self.state.sync_now_in_flight {
                                    "Syncing..."
                                } else {
                                    "Sync Now"
                                };
                                if ui
                                    .add_enabled(
                                        !st.paused
                                            && st.recovery_issues.is_empty()
                                            && !self.state.sync_now_in_flight,
                                        primary_button(palette, sync_lbl),
                                    )
                                    .on_hover_text(
                                        "Check Box for updates and sync pending changes now.",
                                    )
                                    .clicked()
                                {
                                    self.state.sync_now_in_flight = true;
                                    self.bridge.sync_now(None);
                                }
                            }
                        }
                    });
                });
            });
    }

    fn render_footer_bar(&self, ctx: &egui::Context, palette: ThemePalette) {
        // Quiet legal/version footer
        let footer_frame = egui::Frame::NONE
            .fill(palette.header_bg)
            .inner_margin(egui::Margin::symmetric(18, 6))
            .stroke(egui::Stroke::new(1.0_f32, palette.card_border));

        egui::TopBottomPanel::bottom("openboxsync_footer_bar")
            .frame(footer_frame)
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "OpenBoxSync v{} • Unofficial — not affiliated with Box, Inc. • Provided AS IS without warranty • GNU AGPL-3.0-or-later",
                            openboxsync_core::APP_VERSION
                        ))
                        .color(palette.text_muted)
                        .small(),
                    );
                });
            });
    }

    fn render_status_and_banner_callouts(
        &mut self,
        ui: &mut egui::Ui,
        palette: ThemePalette,
        density: UiDensity,
    ) {
        if self.state.is_daemon_starting() {
            callout_frame(palette, density, Tone::Info).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    throttled_activity_indicator(ui, palette);
                    ui.label(
                        egui::RichText::new(
                            "Starting background sync service… Checking your folders and mounts.",
                        )
                        .color(palette.accent),
                    );
                });
            });
            ui.add_space(density.row_gap());
        } else if self.state.daemon_status.is_none()
            && (self.state.last_ipc_error.is_some() || self.state.daemon_stopped_by_user)
            && self.state.active_tab != ActiveTab::Overview
        {
            let mut start_clicked = false;
            callout_frame(palette, density, Tone::Warning).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    let msg = match (&self.state.last_ipc_error, self.state.show_technical()) {
                        (Some(ipc_err), true) => {
                            format!("Background service notice: {ipc_err}")
                        }
                        _ => "The background sync service is not running.".to_string(),
                    };
                    ui.label(egui::RichText::new(msg).color(palette.warning));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(primary_button(palette, "Start Background Sync"))
                            .on_hover_text(
                                "Starts the OpenBoxSync background daemon and connects automatically.",
                            )
                            .clicked()
                        {
                            start_clicked = true;
                        }
                    });
                });
            });
            if start_clicked {
                self.state
                    .mark_daemon_starting(Duration::from_secs(DAEMON_START_GRACE_SECS));
                self.bridge.start_background_daemon();
            }
            ui.add_space(density.row_gap());
        } else if self.state.daemon_status.is_some()
            && self
                .state
                .last_ipc_error
                .as_deref()
                .is_some_and(is_daemon_timeout_error)
        {
            callout_frame(palette, density, Tone::Info).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    egui::RichText::new(
                        "Background sync is busy finishing an operation — status will refresh automatically.",
                    )
                    .color(palette.accent),
                );
            });
            ui.add_space(density.row_gap());
        }

        let mut clear_banner = false;
        if let Some((is_err, ref msg)) = self.state.banner {
            let tone = if crate::state::is_daemon_still_working_error(msg) {
                Tone::Info
            } else if is_err {
                Tone::Danger
            } else {
                Tone::Success
            };
            let (fg, _) = palette.tone_colors(tone);
            callout_frame(palette, density, tone).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(bidi_display(msg).as_ref())
                            .color(fg)
                            .strong(),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Dismiss").clicked() {
                            clear_banner = true;
                        }
                    });
                });
            });
            ui.add_space(density.row_gap());
        }
        if clear_banner {
            self.state.banner = None;
        }
    }

    fn render_central_panel(
        &mut self,
        ctx: &egui::Context,
        palette: ThemePalette,
        density: UiDensity,
    ) {
        // Main content area
        let content_frame = egui::Frame::NONE
            .fill(palette.canvas_bg)
            .inner_margin(egui::Margin::symmetric(18, 14));

        egui::CentralPanel::default()
            .frame(content_frame)
            .show(ctx, |ui| {
                self.render_status_and_banner_callouts(ui, palette, density);
                self.render_action_queue_panel(ui);
                self.render_daemon_activity_strip(ui);

                match self.state.active_tab {
                    ActiveTab::Overview => {
                        views::overview::render(ui, &mut self.state, &self.bridge)
                    }
                    ActiveTab::Folders => {
                        views::folders::render_my_folders(ui, &mut self.state, &self.bridge)
                    }
                    ActiveTab::Settings => {
                        views::settings::render(ui, &mut self.state, &self.bridge)
                    }
                    ActiveTab::Conflicts | ActiveTab::Recovery => {
                        views::recovery::render_safety_and_log(ui, &mut self.state, &self.bridge)
                    }
                    ActiveTab::Setup => views::setup::render(ui, &mut self.state, &self.bridge),
                }
            });
    }
}

impl eframe::App for OpenBoxSyncUiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events(ctx);

        if self.pending_window_focus {
            self.pending_window_focus = false;
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }

        if !self.state.prefs_applied {
            apply_preferences(ctx, &self.state.prefs);
            self.state.prefs_applied = true;
        }

        if let Some(deadline) = self.auto_close_at {
            if Instant::now() >= deadline {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                return;
            }
            ctx.request_repaint_after(Duration::from_millis(50));
        }

        if self.close_requested {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }

        self.run_periodic_polling(ctx);

        let palette = self.state.palette();
        let density = self.state.density();

        self.render_sidebar(ctx, palette, density);
        self.render_header_bar(ctx, palette, density);
        self.render_footer_bar(ctx, palette);
        self.render_central_panel(ctx, palette, density);

        views::folders::render_modals(ctx, &mut self.state, &self.bridge);
        views::adopt::render(ctx, &mut self.state, &self.bridge);
        views::dir_picker::render(ctx, &mut self.state);

        if take_pending_cjk_load_request() {
            self.bridge.load_cjk_font_async();
        }
    }
}

pub(crate) fn compute_periodic_poll_decision(
    is_busy_live: bool,
    is_disconnected: bool,
    window_focused: bool,
    window_minimized: bool,
) -> (bool, Duration, bool) {
    let should_poll_now = is_busy_live || is_disconnected || (!window_minimized && window_focused);
    let poll_interval = if is_busy_live {
        Duration::from_secs(1)
    } else {
        Duration::from_secs(3)
    };
    (should_poll_now, poll_interval, is_busy_live)
}

pub(crate) fn compute_next_repaint_delay(
    should_poll_now: bool,
    poll_interval: Duration,
    request_live_repaint: bool,
    elapsed_since_last_poll: Duration,
) -> Option<Duration> {
    if request_live_repaint {
        Some(Duration::from_millis(500))
    } else if should_poll_now {
        Some(
            poll_interval
                .saturating_sub(elapsed_since_last_poll)
                .max(Duration::from_millis(50)),
        )
    } else {
        None
    }
}

#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, Copy)]
struct ActivityStripLayoutMetrics {
    banner_rect: egui::Rect,
    pill_rect: Option<egui::Rect>,
    hint_rect: egui::Rect,
}

/// Compactly shortens a long active operation detail (such as a deeply nested upload path) so the
/// top activity strip stays strictly single-line while keeping both the action prefix and the
/// filename + progress counter (`(3121/4158)`) readable at a glance. Full text is shown on hover.
pub(crate) fn compact_operation_detail_for_strip(detail: &str, max_chars: usize) -> String {
    let char_count = detail.chars().count();
    if char_count <= max_chars || max_chars < 24 {
        return detail.to_string();
    }
    // Split off a trailing progress counter like " (3121/4158)" before searching for path slashes,
    // because the counter itself contains '/'.
    let (body, counter_suffix) = match detail.rfind(" (") {
        Some(idx) if detail.ends_with(')') => {
            let inner = &detail[idx + 2..detail.len() - 1];
            if inner.contains('/') && inner.chars().all(|c| c.is_ascii_digit() || c == '/') {
                (&detail[..idx], &detail[idx..])
            } else {
                (detail, "")
            }
        }
        _ => (detail, ""),
    };

    if let Some(last_slash) = body.rfind('/') {
        let prefix = match body.find(' ') {
            Some(sp) if sp < last_slash && sp <= 24 => &body[..=sp],
            _ => "",
        };
        let filename = &body[last_slash + 1..];
        let candidate = format!("{prefix}…/{filename}{counter_suffix}");
        if candidate.chars().count() <= max_chars {
            return candidate;
        }
        // Filename itself is very long: keep prefix + elided filename tail + full counter suffix.
        let fixed_len = prefix.chars().count() + 2 + counter_suffix.chars().count();
        let keep_name = max_chars.saturating_sub(fixed_len).max(12);
        let name_chars: Vec<char> = filename.chars().collect();
        if name_chars.len() > keep_name {
            let suffix: String = name_chars[name_chars.len() - keep_name..].iter().collect();
            return format!("{prefix}…/{suffix}{counter_suffix}");
        }
        return candidate;
    }
    let fixed_len = 1 + counter_suffix.chars().count();
    let keep_head = max_chars.saturating_sub(fixed_len).max(12);
    let head: String = body.chars().take(keep_head).collect();
    format!("{head}…{counter_suffix}")
}

fn render_daemon_activity_strip_for_state(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
) -> Option<ActivityStripLayoutMetrics> {
    if state.active_tab == ActiveTab::Overview {
        return None;
    }
    let status = state.daemon_status.as_ref()?;
    if status.active_operation.is_none() && status.queued_operations_total == 0 {
        return None;
    }
    // Avoid duplicating a single interactive UI action already highlighted in the Status Changes bar.
    if state.action_queue.has_active()
        && status.queued_operations_total == 0
        && status
            .active_operation
            .as_ref()
            .is_some_and(|op| op.priority == 1)
    {
        return None;
    }

    let palette = state.palette();
    let density = state.density();
    let active_lines = status.active_operation.as_ref().map(|op| {
        let detail = op
            .detail
            .as_deref()
            .filter(|d| !d.is_empty() && *d != op.label.as_str());
        match detail {
            Some(d) => {
                let compact_d = compact_operation_detail_for_strip(d, 72);
                let display = format!("{} — {}", bidi_display(&op.label), bidi_display(&compact_d));
                let full = format!("{} — {}", bidi_display(&op.label), bidi_display(d));
                (display, full)
            }
            None => {
                let s = bidi_display(&op.label).into_owned();
                (s.clone(), s)
            }
        }
    });
    let queued_total = status.queued_operations_total;
    let (pill_text, standalone_text, tooltip_text) =
        OpenBoxSyncUiApp::format_queued_operations_summary(&status.queued_operations, queued_total);
    let mut go_to_overview = false;
    let mut pill_rect = None;
    let mut hint_rect = egui::Rect::NOTHING;

    let frame_resp = callout_frame(palette, density, Tone::Info).show(ui, |ui| {
        ui.set_min_width(ui.available_width());

        // Row 1: strictly single-line active operation (middle-elided path + truncate with full
        // path on hover) so deep folder paths never expand the strip across the window.
        ui.horizontal(|ui| {
            if active_lines.is_some() {
                throttled_activity_indicator(ui, palette);
            }
            if let Some((ref display_line, ref full_line)) = active_lines {
                let resp = ui.add(
                    egui::Label::new(egui::RichText::new(display_line).color(palette.text_primary))
                        .truncate(),
                );
                if display_line != full_line || full_line.chars().count() > 64 {
                    resp.on_hover_text(full_line);
                }
            } else {
                let resp = ui.add(
                    egui::Label::new(
                        egui::RichText::new(&standalone_text).color(palette.text_primary),
                    )
                    .truncate()
                    .sense(egui::Sense::click()),
                );
                if resp
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .on_hover_text(&tooltip_text)
                    .clicked()
                {
                    go_to_overview = true;
                }
            }
        });

        // Row 2: queued summary pill (atomic single-line) + priority note cleanly side-by-side
        // when both fit, or cleanly stacked onto the next line when narrow — never overlapping
        // and never splitting the hint phrase awkwardly around the pill.
        let hint_text = "Interactive clicks take priority automatically";
        let hint_rich = egui::RichText::new(hint_text)
            .color(palette.text_muted)
            .small();
        let hint_galley = egui::WidgetText::from(hint_rich.clone()).into_galley(
            ui,
            Some(egui::TextWrapMode::Extend),
            f32::INFINITY,
            egui::TextStyle::Small,
        );
        let hint_needed_w = hint_galley.size().x + ui.spacing().item_spacing.x;

        let mut render_hint_below = false;
        ui.horizontal(|ui| {
            if active_lines.is_some() && queued_total > 0 {
                let pill_resp = status_pill(ui, palette, Tone::Neutral, pill_text)
                    .interact(egui::Sense::click());
                pill_rect = Some(pill_resp.rect);
                if pill_resp
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .on_hover_text(&tooltip_text)
                    .clicked()
                {
                    go_to_overview = true;
                }
            }
            if ui.available_width() >= hint_needed_w {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    hint_rect = ui.add(egui::Label::new(hint_rich.clone()).truncate()).rect;
                });
            } else {
                render_hint_below = true;
            }
        });
        if render_hint_below {
            hint_rect = ui.add(egui::Label::new(hint_rich).wrap()).rect;
        }
    });

    if go_to_overview {
        state.active_tab = ActiveTab::Overview;
    }
    ui.add_space(density.row_gap());

    Some(ActivityStripLayoutMetrics {
        banner_rect: frame_resp.response.rect,
        pill_rect,
        hint_rect,
    })
}

fn render_action_queue_summary_bar_for_state(
    ui: &mut egui::Ui,
    state: &UiAppState,
    palette: ThemePalette,
    fg: egui::Color32,
    counts: &ActionQueueCounts,
    clicks: &mut ActionQueueUiClicks,
) {
    // Row 1: compact single-line headline (full path/detail on hover) so long item names never
    // stretch the banner across the folder list or collide with pills/buttons.
    if let Some(running) = state.action_queue.current_running() {
        let step_num = (counts.completed() + 1).min(counts.total());
        let detail_suffix = match &running.state {
            StatusActionState::Running { detail: Some(d) } => format!(" — {d}"),
            _ => String::new(),
        };
        let compact_item = compact_operation_detail_for_strip(&running.item_label, 48);
        let display = format!(
            "↻ Working ({step_num}/{}): {} \"{}\"{detail_suffix}",
            counts.total(),
            running.action_label,
            bidi_display(&compact_item),
        );
        let full = format!(
            "↻ Working ({step_num}/{}): {} \"{}\"{detail_suffix}",
            counts.total(),
            running.action_label,
            bidi_display(&running.item_label),
        );
        let resp =
            ui.add(egui::Label::new(egui::RichText::new(&display).color(fg).strong()).truncate());
        if display != full || full.chars().count() > 64 {
            resp.on_hover_text(full);
        }
    } else if counts.queued > 0 {
        ui.add(
            egui::Label::new(
                egui::RichText::new(format!(
                    "↻ Starting {} queued change{}...",
                    counts.queued,
                    if counts.queued == 1 { "" } else { "s" }
                ))
                .color(fg)
                .strong(),
            )
            .truncate(),
        );
    } else {
        let headline = if counts.failed > 0 || counts.needs_decision > 0 {
            "Status changes finished with items needing attention"
        } else {
            "Status changes completed"
        };
        ui.add(egui::Label::new(egui::RichText::new(headline).color(fg).strong()).truncate());
    }

    // Row 2: compact atomic status pills and action buttons flowing cleanly without RTL overlap.
    ui.horizontal_wrapped(|ui| {
        if counts.succeeded > 0 {
            status_pill(
                ui,
                palette,
                Tone::Success,
                format!("✔ {} done", counts.succeeded),
            );
        }
        if counts.queued > 0 {
            status_pill(
                ui,
                palette,
                Tone::Neutral,
                format!("• {} queued", counts.queued),
            );
        }
        if counts.needs_decision > 0 {
            status_pill(
                ui,
                palette,
                Tone::Warning,
                format!("⚠ {} needs choice", counts.needs_decision),
            );
        }
        if counts.failed > 0 {
            status_pill(
                ui,
                palette,
                Tone::Danger,
                format!("⚠ {} failed", counts.failed),
            );
        }
        if counts.cancelled > 0 {
            status_pill(
                ui,
                palette,
                Tone::Neutral,
                format!("{} cancelled", counts.cancelled),
            );
        }

        let details_lbl = if state.action_queue.expanded {
            "Hide Details"
        } else {
            "Show Details"
        };
        if ui
            .small_button(format!("{details_lbl} ({})", counts.total()))
            .clicked()
        {
            clicks.toggle_expanded = true;
        }
        if counts.failed > 0 && ui.small_button("Retry Failed").clicked() {
            clicks.retry_all_failed = true;
        }
        if counts.queued > 0 && ui.small_button("Cancel Queued").clicked() {
            clicks.cancel_all_queued = true;
        }
        if counts.completed() > 0 {
            let clear_lbl = if counts.active() > 0 {
                "Clear Done"
            } else {
                "Dismiss"
            };
            if ui.small_button(clear_lbl).clicked() {
                clicks.clear_finished = true;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc_bridge::StatusActionSpec;
    use openboxsync_core::ipc::{DaemonOperationSummary, DaemonStatus};
    use openboxsync_core::paths::AppPaths;

    fn sample_busy_daemon_status() -> DaemonStatus {
        DaemonStatus {
            pid: 1234,
            version: Some(openboxsync_core::APP_VERSION.to_string()),
            uptime_secs: 30,
            state_root: std::env::temp_dir()
                .join("obs-ui-test")
                .display()
                .to_string(),
            phase: DaemonPhase::Syncing,
            paused: false,
            headless_mode: false,
            system_mode: false,
            autostart_enabled: false,
            desktop_shortcut_enabled: false,
            badges_enabled: false,
            notification_mode: openboxsync_core::ipc::NotificationMode::default(),
            default_shared_link_access: openboxsync_core::sharing::SharedLinkAccess::default(),
            allowed_shared_link_access_levels: Vec::new(),
            auth_configured: true,
            auth_health: openboxsync_core::startup::AuthHealth::Healthy,
            watched_roots_count: 1,
            roots: Vec::new(),
            queue: openboxsync_core::ipc::QueueMetricsDto::default(),
            active_transfers: Vec::new(),
            recent_transfers: Vec::new(),
            active_operation: Some(DaemonOperationSummary {
                id: 1,
                op_kind: "local_sync".to_string(),
                priority: 2,
                label: "Sync local changes in 'Box'".to_string(),
                status: "running".to_string(),
                detail: Some(
                    "Uploading Personal Files/Research/2026/Department Admin/topics/T09_onboarding_materials/files/2026-12-10_Project_Summary_Sample_Document.pdf (3121/4158)"
                        .to_string(),
                ),
                completed: Some(3121),
                total: Some(4158),
                attempts: 0,
                last_error: None,
            }),
            queued_operations: vec![
                DaemonOperationSummary {
                    id: 2,
                    op_kind: "remote_events".to_string(),
                    priority: 2,
                    label: "Sync remote Box updates".to_string(),
                    status: "queued".to_string(),
                    detail: None,
                    completed: None,
                    total: None,
                    attempts: 0,
                    last_error: None,
                },
                DaemonOperationSummary {
                    id: 3,
                    op_kind: "local_sync".to_string(),
                    priority: 2,
                    label: "Sync local changes in 'Box'".to_string(),
                    status: "queued".to_string(),
                    detail: None,
                    completed: None,
                    total: None,
                    attempts: 0,
                    last_error: None,
                },
            ],
            queued_operations_total: 2,
            pending_conflicts: 0,
            rejected_uploads_count: 0,
            warnings: Vec::new(),
            recovery_issues: Vec::new(),
            circuit_breaker: None,
            waiting_folders: Vec::new(),
            circuit_breakers: Vec::new(),
            move_rejections: Vec::new(),
            update_status: None,
            transfer_settings: None,
            api_telemetry: None,
            alert_email: None,
            disk_health: None,
            max_upload_size_bytes: None,
            last_sync_at: None,
            last_error: None,
        }
    }

    fn test_state_with_busy_sync() -> UiAppState {
        let mut state = UiAppState::new(
            AppPaths::from_root(std::env::temp_dir().join("obs-ui-test")),
            ActiveTab::Folders,
        );
        state.daemon_status = Some(sample_busy_daemon_status());
        state
    }

    #[test]
    fn test_daemon_activity_strip_stays_compact_and_non_overlapping_with_long_paths() {
        let ctx = egui::Context::default();
        let mut state = test_state_with_busy_sync();
        apply_preferences(&ctx, &state.prefs);

        for width in [520.0_f32, 760.0, 814.0, 1280.0] {
            let mut metrics: Option<ActivityStripLayoutMetrics> = None;
            let mut panel_rect = egui::Rect::NOTHING;
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::pos2(0.0, 0.0),
                    egui::vec2(width, 900.0),
                )),
                ..Default::default()
            };

            for _ in 0..2 {
                let _ = ctx.run(raw.clone(), |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        panel_rect = ui.max_rect();
                        metrics = render_daemon_activity_strip_for_state(ui, &mut state);
                    });
                });
            }

            let m = metrics.expect("activity strip must render on My Folders tab while syncing");
            let pill = m
                .pill_rect
                .expect("queued pill must render when 2 ops are queued");
            assert!(
                pill.height() <= 34.0,
                "queued pill must stay single-line at width={width}, got {pill:?}"
            );
            let max_banner_h = if width < 640.0 { 110.0 } else { 85.0 };
            assert!(
                m.banner_rect.height() <= max_banner_h,
                "activity strip must remain compact (<= {max_banner_h}px) at width={width}, got {:?}",
                m.banner_rect
            );
            assert!(
                m.banner_rect.right() <= panel_rect.right() + 2.0,
                "activity strip overflowed panel horizontally at width={width}: banner={:?}, panel={panel_rect:?}",
                m.banner_rect
            );
            assert!(
                !pill.intersects(m.hint_rect),
                "queued pill and priority hint must not overlap at width={width}: pill={pill:?}, hint={:?}",
                m.hint_rect
            );
        }
    }

    #[test]
    fn test_action_queue_summary_bar_stays_compact_with_long_item_and_all_pills() {
        let ctx = egui::Context::default();
        let mut state = UiAppState::new(
            AppPaths::from_root(std::env::temp_dir().join("obs-ui-test-queue")),
            ActiveTab::Folders,
        );
        apply_preferences(&ctx, &state.prefs);
        let dummy_spec = |name: &str| StatusActionSpec::MakeSubtreeOnlineOnly {
            path: std::env::temp_dir().join(name).display().to_string(),
        };
        let id = state
            .action_queue
            .enqueue(
                "k1".to_string(),
                "Personal Files/Research/2026/Department Admin/topics/T09_onboarding_materials/files/2026-12-10_Project_Summary_Sample_Document.pdf".to_string(),
                "Make Online-Only",
                "Switching",
                dummy_spec("k1"),
            )
            .expect("k1 enqueued");
        state.action_queue.mark_started(id);
        state.action_queue.mark_progress(
            id,
            "Checking local changes across nested folders before switching".to_string(),
        );
        let id2 = state
            .action_queue
            .enqueue(
                "k2".to_string(),
                "Done Folder".to_string(),
                "Keep Local",
                "Keeping",
                dummy_spec("k2"),
            )
            .expect("k2 enqueued");
        state.action_queue.mark_succeeded(id2, "Done".to_string());
        let _id3 = state
            .action_queue
            .enqueue(
                "k3".to_string(),
                "Queued Folder".to_string(),
                "Skip",
                "Skipping",
                dummy_spec("k3"),
            )
            .expect("k3 enqueued");
        let id4 = state
            .action_queue
            .enqueue(
                "k4".to_string(),
                "Failed Folder".to_string(),
                "Keep Local",
                "Keeping",
                dummy_spec("k4"),
            )
            .expect("k4 enqueued");
        state
            .action_queue
            .mark_failed(id4, "Network error".to_string(), "raw".to_string());

        let palette = state.palette();
        let density = state.density();
        let (fg, _) = palette.tone_colors(Tone::Info);
        let counts = state.action_queue.counts();

        for width in [520.0_f32, 814.0] {
            let mut banner_rect = egui::Rect::NOTHING;
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::pos2(0.0, 0.0),
                    egui::vec2(width, 900.0),
                )),
                ..Default::default()
            };

            for _ in 0..2 {
                let _ = ctx.run(raw.clone(), |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        let outer = callout_frame(palette, density, Tone::Info).show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            let mut clicks = ActionQueueUiClicks::default();
                            render_action_queue_summary_bar_for_state(
                                ui,
                                &state,
                                palette,
                                fg,
                                &counts,
                                &mut clicks,
                            );
                        });
                        banner_rect = outer.response.rect;
                    });
                });
            }

            let max_h = if width < 640.0 { 125.0 } else { 95.0 };
            assert!(
                banner_rect.height() <= max_h,
                "action queue summary bar stretched excessively (<= {max_h}px) at width={width}: {banner_rect:?}"
            );
        }
    }

    #[test]
    fn test_compact_operation_detail_preserves_prefix_filename_and_counter() {
        let raw = "Uploading Personal Files/Research/2026/Department Admin/topics/T09_onboarding_materials/files/2026-12-10_Project_Summary_Sample_Document.pdf (3121/4158)";
        let compact = compact_operation_detail_for_strip(raw, 72);
        assert!(compact.starts_with("Uploading …/"), "got: {compact}");
        assert!(
            compact.contains("2026-12-10_Project_Summary_Sample_Document.pdf"),
            "got: {compact}"
        );
        assert!(compact.ends_with("(3121/4158)"), "got: {compact}");
        assert!(
            compact.chars().count() <= 72,
            "got len {}: {compact}",
            compact.chars().count()
        );

        let short = "Uploading report.pdf (1/3)";
        assert_eq!(compact_operation_detail_for_strip(short, 72), short);
    }
}
