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

    /// Compact 1-line strip shown outside Overview whenever the daemon coordinator is running or
    /// holding queued background operations (local file deletes/edits, Online-Only uploads, etc.).
    fn render_daemon_activity_strip(&mut self, ui: &mut egui::Ui) {
        if self.state.active_tab == ActiveTab::Overview {
            return;
        }
        let Some(ref status) = self.state.daemon_status else {
            return;
        };
        if status.active_operation.is_none() && status.queued_operations_total == 0 {
            return;
        }
        // Avoid duplicating a single interactive UI action already highlighted in the Status Changes bar.
        if self.state.action_queue.has_active()
            && status.queued_operations_total == 0
            && status
                .active_operation
                .as_ref()
                .is_some_and(|op| op.priority == 1)
        {
            return;
        }

        let palette = self.state.palette();
        let density = self.state.density();
        let active_summary = status.active_operation.as_ref().map(|op| {
            let detail = op
                .detail
                .as_deref()
                .filter(|d| !d.is_empty() && *d != op.label.as_str());
            match detail {
                Some(d) => format!("{} — {}", bidi_display(&op.label), bidi_display(d)),
                None => bidi_display(&op.label).into_owned(),
            }
        });
        let queued_total = status.queued_operations_total;
        let (pill_text, standalone_text, tooltip_text) =
            Self::format_queued_operations_summary(&status.queued_operations, queued_total);
        let mut go_to_overview = false;

        callout_frame(palette, density, Tone::Info).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                if active_summary.is_some() {
                    throttled_activity_indicator(ui, palette);
                }
                if let Some(ref line) = active_summary {
                    ui.label(egui::RichText::new(line).color(palette.text_primary));
                } else {
                    let resp = ui.add(
                        egui::Label::new(
                            egui::RichText::new(&standalone_text).color(palette.text_primary),
                        )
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
                if active_summary.is_some() && queued_total > 0 {
                    let pill_resp = status_pill(ui, palette, Tone::Neutral, pill_text)
                        .interact(egui::Sense::click());
                    if pill_resp
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(&tooltip_text)
                        .clicked()
                    {
                        go_to_overview = true;
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        egui::RichText::new("Interactive clicks take priority automatically")
                            .color(palette.text_muted)
                            .small(),
                    );
                });
            });
        });
        if go_to_overview {
            self.state.active_tab = ActiveTab::Overview;
        }
        ui.add_space(density.row_gap());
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
        // Summary bar: always shows what is currently running + exact counts of done / queued / needs choice / failed.
        ui.horizontal_wrapped(|ui| {
            if let Some(running) = self.state.action_queue.current_running() {
                let step_num = (counts.completed() + 1).min(counts.total());
                let detail_suffix = match &running.state {
                    StatusActionState::Running { detail: Some(d) } => format!(" — {d}"),
                    _ => String::new(),
                };
                ui.label(
                    egui::RichText::new(format!(
                        "↻ Working ({step_num}/{}): {} \"{}\"{detail_suffix}",
                        counts.total(),
                        running.action_label,
                        bidi_display(&running.item_label),
                    ))
                    .color(fg)
                    .strong(),
                );
            } else if counts.queued > 0 {
                ui.label(
                    egui::RichText::new(format!(
                        "↻ Starting {} queued change{}...",
                        counts.queued,
                        if counts.queued == 1 { "" } else { "s" }
                    ))
                    .color(fg)
                    .strong(),
                );
            } else {
                let headline = if counts.failed > 0 || counts.needs_decision > 0 {
                    "Status changes finished with items needing attention"
                } else {
                    "Status changes completed"
                };
                ui.label(egui::RichText::new(headline).color(fg).strong());
            }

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

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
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
                if counts.queued > 0 && ui.small_button("Cancel Queued").clicked() {
                    clicks.cancel_all_queued = true;
                }
                if counts.failed > 0 && ui.small_button("Retry Failed").clicked() {
                    clicks.retry_all_failed = true;
                }
                let details_lbl = if self.state.action_queue.expanded {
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
            });
        });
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
