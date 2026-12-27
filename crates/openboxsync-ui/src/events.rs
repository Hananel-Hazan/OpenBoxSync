use crate::app::OpenBoxSyncUiApp;
use crate::fonts::install_cjk_fallback_font;
use crate::ipc_bridge::{ActionJobOutcome, NativeDirPickOutcome, UiActivationSignal, UiEvent};
use crate::state::{
    friendly_action_error, is_daemon_socket_down_error, is_daemon_unreachable_error, ActiveTab,
    AdoptionModalState, DirtyDeselectModal, SubtreeDirtyModal,
};
use crate::theme::friendly_sync_mode_label;
use crate::{tab_to_cli_flag, DAEMON_START_GRACE_SECS, UI_RELAUNCHED_FROM_ENV_VAR};
use openboxsync_core::db::SyncMode;
use openboxsync_core::ipc::{DaemonPhase, DaemonStatus};
use openboxsync_core::updater::SemVer;
use std::path::PathBuf;
use std::time::{Duration, Instant};

impl OpenBoxSyncUiApp {
    pub(crate) fn reload_expanded_folder_listings(&mut self) {
        let auth_ok = self
            .state
            .daemon_status
            .as_ref()
            .is_some_and(|s| s.auth_configured);
        self.state.folder_cache.clear();
        if !auth_ok || !matches!(self.state.active_tab, ActiveTab::Folders | ActiveTab::Setup) {
            return;
        }
        let ids: Vec<String> = self.state.expanded_folders.iter().cloned().collect();
        for fid in ids {
            self.state.folder_cache.set_loading(&fid);
            self.bridge.load_box_folder(fid, None, false);
        }
    }

    pub(crate) fn drain_events(&mut self, ctx: &egui::Context) {
        while let Some(ev) = self.bridge.try_recv() {
            match ev {
                UiEvent::ExternalActivationRequested(sig) => {
                    self.handle_external_activation(sig);
                }
                UiEvent::DaemonStatusUpdated(res) => {
                    self.handle_daemon_status_updated(res);
                }
                ev @ (UiEvent::UnsyncedRemoteFoldersLoaded { .. }
                | UiEvent::UnsyncedFolderIncluded { .. }) => {
                    self.handle_unsynced_event(ev);
                }
                ev @ (UiEvent::SystemInfoUpdated(_)
                | UiEvent::AuthUrlGenerated(_)
                | UiEvent::CliLoginOutputLine(_)
                | UiEvent::BoxCliProbed(_)
                | UiEvent::AuthFlowCompleted(_)
                | UiEvent::AuthFlowCancelled
                | UiEvent::SetupCompleted(_)) => {
                    self.handle_auth_and_setup_event(ev);
                }
                ev @ (UiEvent::ConflictsUpdated(_)
                | UiEvent::ActivityUpdated(_)
                | UiEvent::FolderPageLoaded { .. }
                | UiEvent::ActionJobStarted { .. }
                | UiEvent::ActionJobProgress { .. }
                | UiEvent::ActionJobFinished { .. }
                | UiEvent::ActionFeedback(_)
                | UiEvent::RecoveryActionFinished { .. }
                | UiEvent::MoveCopyActionFinished { .. }
                | UiEvent::SyncNowFinished(_)
                | UiEvent::ScanFinished(_)
                | UiEvent::ConflictResolved { .. }) => {
                    self.handle_sync_and_folder_event(ev);
                }
                ev @ (UiEvent::HydrationStatusUpdated(_)
                | UiEvent::HydrationCacheMoved(_)
                | UiEvent::HydrationCacheEmptied(_)
                | UiEvent::PathBadgesUpdated(_)
                | UiEvent::BadgesStatusUpdated(_)
                | UiEvent::BadgesToggled(_)) => {
                    self.handle_hydration_and_badges_event(ev);
                }
                ev @ (UiEvent::AdoptionJobProgress { .. }
                | UiEvent::AdoptionJobCancelled { .. }
                | UiEvent::AdoptionCancelFailed(_)
                | UiEvent::AdoptionPreviewLoaded(_)
                | UiEvent::AdoptionCompleted(_)
                | UiEvent::OnlineOnlyRootRenamed(_)) => {
                    self.handle_adoption_and_rename_event(ev);
                }
                ev @ (UiEvent::DirectoryPicked { .. }
                | UiEvent::DaemonStartRequested(_)
                | UiEvent::DaemonStopped(_)
                | UiEvent::UpdateStatusRefreshed(_)
                | UiEvent::SelfUpdateCompleted(_)
                | UiEvent::CjkFontLoaded(_)
                | UiEvent::DirNonEmptyProbed { .. }
                | UiEvent::SystemBackupStatusLoaded(_)) => {
                    self.handle_lifecycle_and_misc_event(ev, ctx);
                }
                ev @ (UiEvent::IgnoreRulesLoaded(_)
                | UiEvent::IgnoreRulesUpdated { .. }
                | UiEvent::IgnoreDraftPreviewed(_)
                | UiEvent::IgnorePathTested(_)
                | UiEvent::NoisyFoldersAnalyzed(_)) => {
                    self.handle_ignore_rules_event(ev);
                }
                ev @ (UiEvent::AlertEmailStatusLoaded(_)
                | UiEvent::AlertEmailConfigured { .. }
                | UiEvent::AlertVerificationSent(_)
                | UiEvent::AlertCodeVerified(_)
                | UiEvent::AlertTestEmailSent(_)
                | UiEvent::AlertIncidentsLoaded(_)
                | UiEvent::AlertIncidentAcked(_)
                | UiEvent::DiskHealthLoaded(_)) => {
                    self.handle_alert_email_event(ev);
                }
                ev @ (UiEvent::ConfigProfileExported(_)
                | UiEvent::ConfigProfileDryRunReady { .. }
                | UiEvent::ConfigProfileImported(_)
                | UiEvent::DiagnosticBundleExported(_)
                | UiEvent::ActivityHistoryLoaded(_)
                | UiEvent::RetryFailedItemsCompleted(_)
                | UiEvent::TransferSettingsUpdated(_)) => {
                    self.handle_ops_tools_event(ev);
                }
                ev @ (UiEvent::ShareSettingsUpdated(_)
                | UiEvent::BoxLinksResolved(_)
                | UiEvent::BoxWebUrlsResolved(_)) => {
                    self.handle_sharing_event(ev, ctx);
                }
            }
        }
    }

    fn handle_external_activation(&mut self, sig: UiActivationSignal) {
        if sig.quit_for_upgrade {
            if let Some(raw_appimage) = sig
                .relaunch_appimage_path
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                *self
                    .relaunch_on_exit
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some((
                    PathBuf::from(raw_appimage),
                    tab_to_cli_flag(self.state.active_tab),
                ));
            }
            self.close_requested = true;
            return;
        }
        self.pending_window_focus = true;
        if let Some(ref tab) = sig.tab {
            self.state.active_tab = match tab.as_str() {
                "folders" => ActiveTab::Folders,
                "settings" => ActiveTab::Settings,
                "recovery" => ActiveTab::Recovery,
                "conflicts" => ActiveTab::Conflicts,
                "setup" => ActiveTab::Setup,
                _ => ActiveTab::Overview,
            };
        }
        if sig.open_adopt {
            let default_dir = sig
                .target_path
                .unwrap_or_else(|| self.state.effective_default_sync_root());
            self.state.active_tab = ActiveTab::Folders;
            self.state.adoption_modal = Some(AdoptionModalState::open(
                default_dir,
                "0".to_string(),
                "Box".to_string(),
                SyncMode::ActiveTwoWay,
            ));
        } else {
            if let Some(ref target) = sig.target_path {
                self.state.pending_focus_target_path = Some(target.clone());
            }
            if sig.open_cloud_here {
                self.state.active_tab = ActiveTab::Folders;
                self.state.pending_cloud_here_path = Some(sig.target_path.unwrap_or_default());
            }
            self.state.apply_pending_cli_targets(&self.bridge);
        }
    }

    fn handle_daemon_status_updated(&mut self, res: Result<DaemonStatus, String>) {
        match res {
            Ok(status) => {
                let was_disconnected =
                    self.state.daemon_status.is_none() || self.state.last_ipc_error.is_some();
                self.state.consecutive_unreachable_polls = 0;
                self.state.folder_cache.sync_root_assignments(&status.roots);
                self.state.sync_mount_point_tree_state(&status.roots);
                self.state.setup.enable_autostart = status.autostart_enabled;
                self.state.setup.enable_desktop_shortcut = status.desktop_shortcut_enabled;
                if self.auto_redirect_to_setup {
                    self.auto_redirect_to_setup = false;
                    if status.phase == DaemonPhase::NeedsFirstRunSetup {
                        self.state.active_tab = ActiveTab::Setup;
                    } else if status.phase == DaemonPhase::PausedNeedsRecovery {
                        self.state.active_tab = ActiveTab::Recovery;
                    }
                }
                let roots_changed = self
                    .state
                    .daemon_status
                    .as_ref()
                    .is_none_or(|prev| prev.roots != status.roots);
                self.state.reconcile_cb_confirm_delete_armed(&status);
                let daemon_upgraded_ahead = status.version.as_deref().is_some_and(|dv| {
                    match (
                        SemVer::parse(dv),
                        SemVer::parse(openboxsync_core::APP_VERSION),
                    ) {
                        (Ok(d_ver), Ok(u_ver)) => d_ver > u_ver,
                        _ => false,
                    }
                });
                if let Some(ref ts) = status.transfer_settings {
                    self.state.transfer_pacing_ui.sync_from_dto(ts, false);
                }
                if status.disk_health.is_some() {
                    // Fresh `DaemonStatus` carries the live disk health list; clear any older
                    // cached snapshot so Overview's Hero, Warning Banner, and Disks card stay in sync.
                    self.state.disk_health_snapshot = None;
                }
                self.state.daemon_status = Some(status);
                self.state.daemon_starting_until = None;
                self.state.daemon_stopped_by_user = false;
                self.state.last_ipc_error = None;
                self.state.apply_pending_cli_targets(&self.bridge);
                if daemon_upgraded_ahead {
                    let already_relaunched_from_this_ver =
                        std::env::var(UI_RELAUNCHED_FROM_ENV_VAR).ok().as_deref()
                            == Some(openboxsync_core::APP_VERSION);
                    let modal_or_auth_busy = self.state.adoption_modal.is_some()
                        || self.state.dirty_modal.is_some()
                        || self.state.subtree_dirty_modal.is_some()
                        || self.state.confirm_stop_sync_modal.is_some()
                        || self.state.setup.login_in_flight
                        || self.state.setup.auth_busy
                        || self.state.self_update_in_flight;
                    if !already_relaunched_from_this_ver && !modal_or_auth_busy {
                        if let Some(appimage_path) = self.state.installed_appimage_path_cached() {
                            *self
                                .relaunch_on_exit
                                .lock()
                                .unwrap_or_else(|e| e.into_inner()) =
                                Some((appimage_path, tab_to_cli_flag(self.state.active_tab)));
                            self.close_requested = true;
                        }
                    }
                }
                if was_disconnected {
                    if self
                        .state
                        .banner
                        .as_ref()
                        .is_some_and(|(is_err, msg)| *is_err && is_daemon_unreachable_error(msg))
                    {
                        self.state.banner = None;
                    }
                    self.bridge.refresh_system_info();
                    self.bridge.refresh_hydration_status();
                    self.bridge.refresh_badges_status();
                    self.state.ignore_ui.load_error = None;
                    self.bridge.refresh_ignore_rules();
                    self.bridge.refresh_conflicts();
                    self.bridge.refresh_activity();
                }
                if roots_changed {
                    let visible = self.state.collect_visible_badge_query_paths();
                    if !visible.is_empty() {
                        self.bridge.query_path_badges(visible);
                    }
                }
            }
            Err(err) => {
                if is_daemon_socket_down_error(&err) {
                    self.state.consecutive_unreachable_polls =
                        self.state.consecutive_unreachable_polls.saturating_add(1);
                    if self.state.daemon_status.is_none()
                        || self.state.consecutive_unreachable_polls >= 2
                    {
                        self.state.daemon_status = None;
                        self.state.cb_confirm_delete_armed = None;
                    }
                }
                self.state.last_ipc_error = Some(err);
            }
        }
    }

    fn handle_unsynced_event(&mut self, ev: UiEvent) {
        match ev {
            UiEvent::UnsyncedRemoteFoldersLoaded {
                queried_path,
                result,
            } => {
                if let Some(ref mut modal) = self.state.unsynced_here_modal {
                    if modal.target_dir == queried_path {
                        modal.loading = false;
                        match result {
                            Ok(dto) => {
                                modal.error = None;
                                modal.result = Some(dto);
                            }
                            Err(err) => {
                                let show_tech = self.state.show_technical();
                                if let Some(ref mut m) = self.state.unsynced_here_modal {
                                    m.error = Some(friendly_action_error(None, &err, show_tech));
                                }
                            }
                        }
                    }
                }
            }
            UiEvent::UnsyncedFolderIncluded {
                queried_path,
                box_folder_id,
                result,
            } => {
                if let Some(ref mut modal) = self.state.unsynced_here_modal {
                    modal.action_in_flight_ids.remove(&box_folder_id);
                }
                match result {
                    Ok((summary, status_opt)) => {
                        if let Some(status) = status_opt {
                            self.state.folder_cache.sync_root_assignments(&status.roots);
                            self.state.sync_mount_point_tree_state(&status.roots);
                            self.state.reconcile_cb_confirm_delete_armed(&status);
                            self.state.daemon_status = Some(status);
                        }
                        self.state.folder_cache.clear();
                        self.state.banner = Some((false, summary));
                        if let Some(ref mut modal) = self.state.unsynced_here_modal {
                            if modal.target_dir == queried_path {
                                if let Some(ref mut dto) = modal.result {
                                    dto.unsynced_folders.retain(|e| e.box_id != box_folder_id);
                                }
                            }
                        }
                        self.bridge.refresh_status();
                        self.bridge.refresh_hydration_status();
                    }
                    Err(err) => {
                        let friendly =
                            friendly_action_error(None, &err, self.state.show_technical());
                        if let Some(ref mut modal) = self.state.unsynced_here_modal {
                            if modal.target_dir == queried_path {
                                modal.error = Some(friendly.clone());
                            }
                        }
                        self.state.banner = Some((true, friendly));
                    }
                }
            }
            _ => unreachable!("unexpected UiEvent routed to handle_unsynced_event"),
        }
    }

    fn handle_auth_and_setup_event(&mut self, ev: UiEvent) {
        match ev {
            UiEvent::SystemInfoUpdated(Ok(info)) => {
                if !self.state.setup.default_root_initialized_from_sys
                    && self.state.setup.default_root_path.is_empty()
                {
                    self.state.setup.default_root_path = info.default_sync_root.clone();
                    self.state.setup.default_root_initialized_from_sys = true;
                }
                if let Some(ref mut modal) = self.state.adoption_modal {
                    if modal.local_dir == "~/Box" || modal.local_dir.trim().is_empty() {
                        modal.local_dir = info.default_sync_root.clone();
                    }
                }
                self.state.system_info = Some(info);
            }
            UiEvent::SystemInfoUpdated(Err(err)) => {
                self.state.last_ipc_error = Some(err);
            }
            UiEvent::AuthUrlGenerated(url) => {
                self.state.setup.auth_url_preview = Some(url);
            }
            UiEvent::CliLoginOutputLine(line) => {
                self.state.setup.push_cli_output_line(line);
            }
            UiEvent::BoxCliProbed(res) => {
                self.state.setup.cli_probe_busy = false;
                self.state.setup.cli_version_probe = Some(res);
            }
            UiEvent::AuthFlowCompleted(Ok(info)) => {
                self.state.setup.auth_busy = false;
                self.state.setup.login_in_flight = false;
                self.state.setup.auth_url_preview = None;
                self.state.setup.clear_auth_feedback();
                self.state.setup.verified_user = info.user_name.or(info.user_login);
                self.state.setup.verified_enterprise = info.enterprise;
                if let Some(status) = info.status {
                    self.state.folder_cache.sync_root_assignments(&status.roots);
                    self.state.reconcile_cb_confirm_delete_armed(&status);
                    self.state.daemon_status = Some(status);
                }
                self.reload_expanded_folder_listings();
                self.state.banner = Some((false, "Box authentication verified.".to_string()));
            }
            UiEvent::AuthFlowCompleted(Err(err)) => {
                self.state.setup.auth_busy = false;
                self.state.setup.login_in_flight = false;
                self.state.setup.record_auth_error(err.clone());
                self.state.banner = Some((true, format!("Authentication failed: {err}")));
            }
            UiEvent::AuthFlowCancelled => {
                self.state.setup.auth_busy = false;
                self.state.setup.login_in_flight = false;
                self.state.setup.auth_url_preview = None;
                self.state.banner = Some((false, "Box login cancelled.".to_string()));
            }
            UiEvent::SetupCompleted(Ok((msg, status))) => {
                self.state.setup.finishing = false;
                self.state.folder_cache.sync_root_assignments(&status.roots);
                self.state.sync_mount_point_tree_state(&status.roots);
                self.state.setup.enable_autostart = status.autostart_enabled;
                self.state.setup.enable_desktop_shortcut = status.desktop_shortcut_enabled;
                self.state.reconcile_cb_confirm_delete_armed(&status);
                self.state.daemon_status = Some(status);
                self.reload_expanded_folder_listings();
                self.state.banner = Some((false, msg));
                if self.state.active_tab == ActiveTab::Setup {
                    self.state.active_tab = ActiveTab::Overview;
                }
            }
            UiEvent::SetupCompleted(Err(err)) => {
                self.state.setup.finishing = false;
                self.state.banner = Some((true, format!("Setup failed: {err}")));
            }
            _ => unreachable!("unexpected UiEvent routed to handle_auth_and_setup_event"),
        }
    }

    fn handle_sync_and_folder_event(&mut self, ev: UiEvent) {
        match ev {
            UiEvent::ConflictsUpdated(Ok(conflicts)) => {
                self.state.conflicts = conflicts;
            }
            UiEvent::ConflictsUpdated(Err(_)) => {}
            UiEvent::ActivityUpdated(Ok(activity)) => {
                self.state.activity = activity;
            }
            UiEvent::ActivityUpdated(Err(_)) => {}
            UiEvent::FolderPageLoaded {
                folder_id,
                append,
                result,
            } => match result {
                Ok(listing) => {
                    self.state.folder_cache.apply_listing(listing, append);
                    let visible = self.state.collect_visible_badge_query_paths();
                    if !visible.is_empty() {
                        self.bridge.query_path_badges(visible);
                    }
                }
                Err(err) => self
                    .state
                    .folder_cache
                    .set_error_for_load(&folder_id, err, append),
            },
            UiEvent::ActionJobStarted { id } => {
                self.state.action_queue.mark_started(id);
            }
            UiEvent::ActionJobProgress { id, detail } => {
                self.state.action_queue.mark_progress(id, detail);
            }
            UiEvent::ActionJobFinished { id, outcome } => {
                self.handle_action_job_finished(id, *outcome);
            }
            UiEvent::ActionFeedback(res) => {
                if self.state.handle_action_feedback(res) {
                    self.bridge.refresh_conflicts();
                    self.bridge.refresh_activity();
                }
            }
            UiEvent::RecoveryActionFinished {
                sync_root_id,
                result,
            } => {
                if self
                    .state
                    .handle_recovery_action_finished(sync_root_id, result)
                {
                    self.bridge.refresh_conflicts();
                    self.bridge.refresh_activity();
                }
            }
            UiEvent::MoveCopyActionFinished { entry_id, result } => {
                if self
                    .state
                    .handle_move_copy_action_finished(entry_id, result)
                {
                    self.bridge.refresh_conflicts();
                    self.bridge.refresh_activity();
                }
            }
            UiEvent::SyncNowFinished(res) => {
                self.state.sync_now_in_flight = false;
                match res {
                    Ok((msg, status_opt)) => {
                        if let Some(status) = status_opt {
                            self.state.folder_cache.sync_root_assignments(&status.roots);
                            self.state.sync_mount_point_tree_state(&status.roots);
                            self.state.reconcile_cb_confirm_delete_armed(&status);
                            self.state.daemon_status = Some(status);
                        }
                        self.reload_expanded_folder_listings();
                        self.state.banner = Some((false, msg));
                        self.bridge.refresh_conflicts();
                        self.bridge.refresh_activity();
                    }
                    Err(err) => {
                        self.state.banner = Some((true, err));
                    }
                }
            }
            UiEvent::ScanFinished(res) => {
                self.state.scan_in_flight = false;
                match res {
                    Ok((msg, status_opt)) => {
                        if let Some(status) = status_opt {
                            self.state.folder_cache.sync_root_assignments(&status.roots);
                            self.state.sync_mount_point_tree_state(&status.roots);
                            self.state.reconcile_cb_confirm_delete_armed(&status);
                            self.state.daemon_status = Some(status);
                        }
                        self.state.banner = Some((false, msg));
                        self.bridge.refresh_conflicts();
                        self.bridge.refresh_activity();
                    }
                    Err(err) => {
                        self.state.banner = Some((true, err));
                    }
                }
            }
            UiEvent::ConflictResolved { box_id, result } => {
                self.state.resolving_conflict_ids.remove(&box_id);
                match result {
                    Ok((msg, status_opt)) => {
                        if let Some(status) = status_opt {
                            self.state.folder_cache.sync_root_assignments(&status.roots);
                            self.state.sync_mount_point_tree_state(&status.roots);
                            self.state.reconcile_cb_confirm_delete_armed(&status);
                            self.state.daemon_status = Some(status);
                        }
                        self.state.banner = Some((false, msg));
                        self.bridge.refresh_conflicts();
                        self.bridge.refresh_activity();
                    }
                    Err(err) => {
                        self.state.banner = Some((true, err));
                        self.bridge.refresh_conflicts();
                    }
                }
            }
            _ => unreachable!("unexpected UiEvent routed to handle_sync_and_folder_event"),
        }
    }

    fn handle_hydration_and_badges_event(&mut self, ev: UiEvent) {
        match ev {
            UiEvent::HydrationStatusUpdated(Ok(dto)) => {
                self.state.hydration_form.sync_from_dto(&dto, false);
                self.state.hydration_status = Some(dto);
            }
            UiEvent::HydrationStatusUpdated(Err(err)) => {
                if !self.state.should_suppress_hydration_error_banner(&err) {
                    self.state.banner =
                        Some((true, format!("Hydration cache update failed: {err}")));
                }
            }
            UiEvent::HydrationCacheMoved(Ok(dto)) => {
                self.state.move_cache_in_flight = false;
                self.state.hydration_form.cache_dir_dirty = false;
                self.state.hydration_form.sync_from_dto(&dto, true);
                self.state.hydration_status = Some(dto.clone());
                self.state.banner = Some((
                    false,
                    format!("Moved temporary cache to `{}`.", dto.cache_dir),
                ));
            }
            UiEvent::HydrationCacheMoved(Err(err)) => {
                self.state.move_cache_in_flight = false;
                self.state.hydration_form.cache_dir_dirty = true;
                let friendly = friendly_action_error(None, &err, self.state.show_technical());
                self.state.banner = Some((true, format!("Move cache failed: {friendly}")));
            }
            UiEvent::HydrationCacheEmptied(Ok((_blocks, bytes, dto))) => {
                self.state.hydration_form.sync_from_dto(&dto, false);
                self.state.hydration_status = Some(dto);
                self.state.banner = Some((
                    false,
                    format!(
                        "Cleared temporary cache ({} freed).",
                        crate::state::format_bytes(bytes as i64)
                    ),
                ));
                let visible = self.state.collect_visible_badge_query_paths();
                if !visible.is_empty() {
                    self.bridge.query_path_badges(visible);
                }
            }
            UiEvent::HydrationCacheEmptied(Err(err)) => {
                self.state.banner = Some((true, format!("Empty cache failed: {err}")));
            }
            UiEvent::PathBadgesUpdated(Ok(entries)) => {
                self.state.apply_path_badges(entries);
            }
            UiEvent::PathBadgesUpdated(Err(_)) => {}
            UiEvent::BadgesStatusUpdated(Ok(dto)) => {
                self.state.badges_status = Some(dto);
            }
            UiEvent::BadgesStatusUpdated(Err(_)) => {}
            UiEvent::BadgesToggled(res) => {
                if self.state.handle_badges_toggled(res) {
                    self.bridge.refresh_status();
                }
            }
            _ => unreachable!("unexpected UiEvent routed to handle_hydration_and_badges_event"),
        }
    }

    fn handle_adoption_and_rename_event(&mut self, ev: UiEvent) {
        match ev {
            UiEvent::AdoptionJobProgress {
                job_id,
                kind,
                progress,
            } => {
                if let Some(ref mut modal) = self.state.adoption_modal {
                    modal.active_job_id = Some(job_id);
                    modal.active_job_kind = Some(kind);
                    modal.busy_label = Some(progress.message.clone());
                    modal.job_progress = Some(progress);
                }
            }
            UiEvent::AdoptionJobCancelled { kind } => {
                if let Some(ref mut modal) = self.state.adoption_modal {
                    modal.clear_busy();
                }
                let msg = match kind {
                    openboxsync_core::adopt::AdoptionJobKind::Scan => "Adoption scan cancelled.",
                    openboxsync_core::adopt::AdoptionJobKind::Execute => {
                        "Folder adoption cancelled."
                    }
                };
                self.state.banner = Some((false, msg.to_string()));
            }
            UiEvent::AdoptionCancelFailed(err) => {
                if let Some(ref mut modal) = self.state.adoption_modal {
                    modal.cancel_requested = false;
                    modal.last_error = Some(err.clone());
                }
                self.state.banner = Some((true, format!("Could not cancel adoption job: {err}")));
            }
            UiEvent::AdoptionPreviewLoaded(Ok(preview)) => {
                if let Some(ref mut modal) = self.state.adoption_modal {
                    modal.apply_preview(*preview);
                }
            }
            UiEvent::AdoptionPreviewLoaded(Err(err)) => {
                if let Some(ref mut modal) = self.state.adoption_modal {
                    modal.clear_busy();
                    modal.last_error = Some(err.clone());
                }
                self.state.banner = Some((true, format!("Adoption scan failed: {err}")));
            }
            UiEvent::AdoptionCompleted(Ok((report, status))) => {
                let msg = format!(
                    "Adopted `{}` ({} zero-transfer linked, {} uploaded, {} downloaded).",
                    report.sync_root.name, report.adopted_matched, report.uploads, report.downloads
                );
                self.state.folder_cache.sync_root_assignments(&status.roots);
                self.state.sync_mount_point_tree_state(&status.roots);
                self.state.setup.enable_autostart = status.autostart_enabled;
                self.state.setup.enable_desktop_shortcut = status.desktop_shortcut_enabled;
                self.state.reconcile_cb_confirm_delete_armed(&status);
                self.state.daemon_status = Some(*status);
                if let Some(ref mut modal) = self.state.adoption_modal {
                    modal.apply_report(*report);
                }
                self.reload_expanded_folder_listings();
                self.state.banner = Some((false, msg));
                self.bridge.refresh_hydration_status();
                let visible = self.state.collect_visible_badge_query_paths();
                if !visible.is_empty() {
                    self.bridge.query_path_badges(visible);
                }
            }
            UiEvent::AdoptionCompleted(Err(err)) => {
                if let Some(ref mut modal) = self.state.adoption_modal {
                    modal.clear_busy();
                    modal.last_error = Some(err.clone());
                }
                self.state.banner = Some((true, format!("Folder adoption failed: {err}")));
            }
            UiEvent::OnlineOnlyRootRenamed(Ok((root, status))) => {
                self.state.rename_online_only_modal = None;
                self.state.folder_cache.sync_root_assignments(&status.roots);
                self.state.sync_mount_point_tree_state(&status.roots);
                self.state.reconcile_cb_confirm_delete_armed(&status);
                self.state.daemon_status = Some(status);
                self.reload_expanded_folder_listings();
                self.state.banner = Some((
                    false,
                    format!(
                        "Renamed Online-Only folder to `{}` ({}).",
                        root.name, root.effective_path
                    ),
                ));
                self.bridge.refresh_hydration_status();
                let visible = self.state.collect_visible_badge_query_paths();
                if !visible.is_empty() {
                    self.bridge.query_path_badges(visible);
                }
            }
            UiEvent::OnlineOnlyRootRenamed(Err(err)) => {
                if let Some(ref mut modal) = self.state.rename_online_only_modal {
                    modal.busy = false;
                    modal.last_error = Some(err.clone());
                }
                self.state.banner =
                    Some((true, format!("Rename Online-Only folder failed: {err}")));
            }
            _ => unreachable!("unexpected UiEvent routed to handle_adoption_and_rename_event"),
        }
    }

    fn handle_lifecycle_and_misc_event(&mut self, ev: UiEvent, ctx: &egui::Context) {
        match ev {
            UiEvent::DirectoryPicked {
                target,
                outcome,
                initial_dir,
            } => match outcome {
                NativeDirPickOutcome::Selected(picked) => {
                    self.state.apply_picked_directory(target, picked);
                }
                NativeDirPickOutcome::Cancelled => {}
                NativeDirPickOutcome::Unavailable => {
                    self.state
                        .open_fallback_dir_picker(target, &initial_dir, Some(ctx.clone()));
                }
            },
            UiEvent::DaemonStartRequested(Ok(())) => {
                if self.state.daemon_status.is_none() {
                    self.state
                        .mark_daemon_starting(Duration::from_secs(DAEMON_START_GRACE_SECS));
                }
                self.bridge.refresh_status();
            }
            UiEvent::DaemonStartRequested(Err(err)) => {
                self.state.daemon_starting_until = None;
                self.state.banner = Some((
                    true,
                    format!("Could not start background sync service: {err}"),
                ));
            }
            UiEvent::DaemonStopped(Ok(msg)) => {
                self.state.daemon_status = None;
                self.state.cb_confirm_delete_armed = None;
                self.state.daemon_starting_until = None;
                self.state.daemon_stopped_by_user = true;
                self.state.last_ipc_error = None;
                self.state.banner = Some((false, msg));
            }
            UiEvent::DaemonStopped(Err(err)) => {
                self.state.banner = Some((true, err));
            }
            UiEvent::UpdateStatusRefreshed(Ok((dto, manual))) => {
                self.state.update_check_in_flight = false;
                if manual {
                    if let Some(ref rel) = dto.available_release {
                        if dto.update_available {
                            self.state.banner = Some((
                                false,
                                format!("Update available: OpenBoxSync v{}", rel.version),
                            ));
                        } else {
                            self.state.banner = Some((
                                false,
                                format!("OpenBoxSync v{} is up to date.", dto.current_version),
                            ));
                        }
                    } else {
                        self.state.banner = Some((
                            false,
                            format!("OpenBoxSync v{} is up to date.", dto.current_version),
                        ));
                    }
                }
                if let Some(ref mut st) = self.state.daemon_status {
                    st.update_status = Some(dto);
                }
            }
            UiEvent::UpdateStatusRefreshed(Err(err)) => {
                self.state.update_check_in_flight = false;
                let friendly = friendly_action_error(None, &err, self.state.show_technical());
                self.state.banner = Some((true, format!("Update check failed: {friendly}")));
            }
            UiEvent::SelfUpdateCompleted(Ok((old_ver, new_ver, _path, restarting))) => {
                self.state.self_update_in_flight = false;
                self.state.banner = Some((
                    false,
                    format!("Upgraded OpenBoxSync v{old_ver} -> v{new_ver}. Restarting..."),
                ));
                if restarting {
                    self.close_requested = true;
                }
            }
            UiEvent::SelfUpdateCompleted(Err(err)) => {
                self.state.self_update_in_flight = false;
                let friendly = friendly_action_error(None, &err, self.state.show_technical());
                self.state.banner = Some((true, format!("Upgrade failed: {friendly}")));
            }
            UiEvent::CjkFontLoaded(Some(bytes)) => {
                install_cjk_fallback_font(ctx, &mut self.font_defs, bytes);
            }
            UiEvent::CjkFontLoaded(None) => {}
            UiEvent::DirNonEmptyProbed {
                path,
                exists_dir,
                non_empty,
            } => {
                self.state.dir_non_empty_in_flight.remove(&path);
                self.state
                    .dir_non_empty_cache
                    .insert(path, (Instant::now(), exists_dir, non_empty));
            }
            UiEvent::SystemBackupStatusLoaded(status_opt) => {
                self.state.system_backup_status_in_flight = false;
                self.state.system_backup_status_cache = Some((Instant::now(), status_opt));
            }
            _ => unreachable!("unexpected UiEvent routed to handle_lifecycle_and_misc_event"),
        }
    }

    fn handle_ignore_rules_event(&mut self, ev: UiEvent) {
        match ev {
            UiEvent::IgnoreRulesLoaded(Ok(snap)) => {
                self.state.ignore_ui.busy = false;
                self.state.ignore_ui.load_error = None;
                self.state.ignore_ui.apply_snapshot(snap);
            }
            UiEvent::IgnoreRulesLoaded(Err(err)) => {
                self.state.ignore_ui.busy = false;
                self.state.ignore_ui.load_error = Some(err);
            }
            UiEvent::IgnoreRulesUpdated {
                clear_draft,
                result: Ok(res),
            } => {
                self.state.ignore_ui.busy = false;
                if clear_draft {
                    self.state.ignore_ui.clear_draft();
                }
                self.state.ignore_ui.apply_snapshot(res.snapshot);
                if let Some(status) = res.status {
                    self.state.folder_cache.sync_root_assignments(&status.roots);
                    self.state.sync_mount_point_tree_state(&status.roots);
                    self.state.reconcile_cb_confirm_delete_armed(&status);
                    self.state.daemon_status = Some(status);
                }
                self.state.banner = Some((false, res.message));
                if self.state.ignore_ui.advisor.is_some() {
                    self.state.ignore_ui.advisor_in_flight = true;
                    self.bridge
                        .analyze_noisy_folders(self.state.ignore_ui.advisor_root_id, 20);
                }
                if !self.state.ignore_ui.test_sample_path.trim().is_empty() {
                    let valid_draft =
                        self.state
                            .ignore_ui
                            .formatted_draft_pattern()
                            .filter(|pat| {
                                openboxsync_core::ignore::validate_user_ignore_pattern(pat).is_ok()
                            });
                    self.state.ignore_ui.last_tested_draft =
                        Some((self.state.ignore_ui.scope_root_id, valid_draft.clone()));
                    self.state.ignore_ui.test_in_flight = true;
                    self.bridge.test_ignore_path(
                        self.state.ignore_ui.test_root_id,
                        self.state.ignore_ui.test_sample_path.clone(),
                        self.state.ignore_ui.test_is_dir,
                        valid_draft,
                        self.state.ignore_ui.scope_root_id,
                    );
                }
                if res.untracked_files > 0 {
                    self.bridge.refresh_conflicts();
                }
                self.bridge.refresh_activity();
                let visible = self.state.collect_visible_badge_query_paths();
                if !visible.is_empty() {
                    self.bridge.query_path_badges(visible);
                }
            }
            UiEvent::IgnoreRulesUpdated {
                result: Err(err), ..
            } => {
                self.state.ignore_ui.busy = false;
                let friendly = friendly_action_error(None, &err, self.state.show_technical());
                self.state.banner =
                    Some((true, format!("Could not update ignore rules: {friendly}")));
            }
            UiEvent::IgnoreDraftPreviewed(Ok(res)) => {
                self.state.ignore_ui.draft_preview_in_flight = false;
                self.state.ignore_ui.draft_preview_error = None;
                self.state.ignore_ui.draft_preview_result = Some(*res);
            }
            UiEvent::IgnoreDraftPreviewed(Err(err)) => {
                self.state.ignore_ui.draft_preview_in_flight = false;
                self.state.ignore_ui.draft_preview_error = Some(err);
            }
            UiEvent::IgnorePathTested(Ok(res)) => {
                self.state.ignore_ui.test_in_flight = false;
                self.state.ignore_ui.test_error = None;
                self.state.ignore_ui.last_test_result = Some(*res);
            }
            UiEvent::IgnorePathTested(Err(err)) => {
                self.state.ignore_ui.test_in_flight = false;
                self.state.ignore_ui.test_error = Some(err);
            }
            UiEvent::NoisyFoldersAnalyzed(Ok(dto)) => {
                self.state.ignore_ui.advisor_in_flight = false;
                self.state.ignore_ui.advisor = Some(dto);
            }
            UiEvent::NoisyFoldersAnalyzed(Err(err)) => {
                self.state.ignore_ui.advisor_in_flight = false;
                self.state.banner = Some((true, format!("Folder advisor failed: {err}")));
            }
            _ => unreachable!("unexpected UiEvent routed to handle_ignore_rules_event"),
        }
    }

    fn handle_alert_email_event(&mut self, ev: UiEvent) {
        match ev {
            UiEvent::AlertEmailStatusLoaded(res) => {
                self.state.alert_email_ui.loading = false;
                self.state.alert_email_ui.loaded_once = true;
                match res {
                    Ok(dto) => {
                        self.state.alert_email_ui.apply_loaded_status(*dto, false);
                    }
                    Err(err) => {
                        self.state.alert_email_ui.feedback = Some((
                            false,
                            friendly_action_error(None, &err, self.state.show_technical()),
                        ));
                    }
                }
            }
            UiEvent::AlertEmailConfigured {
                send_code_after,
                result,
            } => match result {
                Ok(dto) => {
                    let verified = dto.verified;
                    self.state.alert_email_ui.smtp_password.clear();
                    self.state.alert_email_ui.http_api_key.clear();
                    self.state.alert_email_ui.http_auth_header_value.clear();
                    self.state.alert_email_ui.apply_loaded_status(*dto, true);
                    if send_code_after && !verified {
                        self.bridge.send_alert_verification_code(None);
                    } else {
                        self.state.alert_email_ui.busy = false;
                        let msg = if verified {
                            "Alert email settings saved (already verified).".to_string()
                        } else {
                            "Alert email settings saved. Send and confirm a 6-digit code to activate alerts."
                                .to_string()
                        };
                        self.state.alert_email_ui.feedback = Some((true, msg));
                        self.bridge.refresh_status();
                    }
                }
                Err(err) => {
                    self.state.alert_email_ui.busy = false;
                    self.state.alert_email_ui.feedback = Some((
                        false,
                        friendly_action_error(None, &err, self.state.show_technical()),
                    ));
                }
            },
            UiEvent::AlertVerificationSent(res) => {
                self.state.alert_email_ui.busy = false;
                match res {
                    Ok(msg) => {
                        self.state.alert_email_ui.feedback = Some((true, msg));
                        self.bridge.refresh_alert_email_status();
                    }
                    Err(err) => {
                        self.state.alert_email_ui.feedback = Some((
                            false,
                            friendly_action_error(None, &err, self.state.show_technical()),
                        ));
                    }
                }
            }
            UiEvent::AlertCodeVerified(res) => {
                self.state.alert_email_ui.busy = false;
                match res {
                    Ok(dto) => {
                        let all_ok = dto.verified;
                        self.state.alert_email_ui.verify_code_input.clear();
                        self.state.alert_email_ui.apply_loaded_status(*dto, true);
                        let msg = if all_ok {
                            "Email verified! OpenBoxSync will email you on persistent sync errors and repeat daily until resolved."
                                .to_string()
                        } else {
                            "Recipient verified. Enter the 6-digit code for any remaining recipient(s)."
                                .to_string()
                        };
                        self.state.alert_email_ui.feedback = Some((true, msg));
                        self.bridge.refresh_status();
                    }
                    Err(err) => {
                        self.state.alert_email_ui.feedback = Some((
                            false,
                            friendly_action_error(None, &err, self.state.show_technical()),
                        ));
                    }
                }
            }
            UiEvent::AlertTestEmailSent(res) => {
                self.state.alert_email_ui.busy = false;
                match res {
                    Ok(msg) => {
                        self.state.alert_email_ui.feedback = Some((true, msg));
                        self.bridge.refresh_alert_email_status();
                    }
                    Err(err) => {
                        self.state.alert_email_ui.feedback = Some((
                            false,
                            friendly_action_error(None, &err, self.state.show_technical()),
                        ));
                    }
                }
            }
            UiEvent::AlertIncidentsLoaded(res) => {
                if let Ok(list) = res {
                    self.state.alert_email_ui.incidents = list;
                }
            }
            UiEvent::AlertIncidentAcked(res) => match res {
                Ok((_inc, msg)) => {
                    self.state.alert_email_ui.feedback = Some((true, msg));
                    self.bridge.list_alert_incidents(false, 50);
                    self.bridge.refresh_alert_email_status();
                    self.bridge.refresh_status();
                    self.bridge.refresh_disk_health(false);
                }
                Err(err) => {
                    let friendly = friendly_action_error(None, &err, self.state.show_technical());
                    self.state.alert_email_ui.feedback = Some((false, friendly.clone()));
                    self.state.banner = Some((true, friendly));
                }
            },
            UiEvent::DiskHealthLoaded(res) => {
                self.state.disk_health_refresh_in_flight = false;
                match res {
                    Ok(snap) => {
                        if let Some(ref mut st) = self.state.daemon_status {
                            st.disk_health =
                                openboxsync_core::disk_health::DiskHealthSummaryDto::from_snapshot(
                                    &snap,
                                );
                        }
                        self.state.disk_health_snapshot = Some(snap);
                    }
                    Err(err) => {
                        self.state.banner = Some((
                            true,
                            friendly_action_error(None, &err, self.state.show_technical()),
                        ));
                    }
                }
            }
            _ => unreachable!("unexpected UiEvent routed to handle_alert_email_event"),
        }
    }

    fn handle_ops_tools_event(&mut self, ev: UiEvent) {
        match ev {
            UiEvent::ConfigProfileExported(res) => {
                self.state.ops_tools_ui.profile_busy = false;
                match res {
                    Ok(msg) => {
                        self.state.ops_tools_ui.profile_feedback = Some((true, msg));
                    }
                    Err(err) => {
                        self.state.ops_tools_ui.profile_feedback = Some((
                            false,
                            friendly_action_error(None, &err, self.state.show_technical()),
                        ));
                    }
                }
            }
            UiEvent::ConfigProfileDryRunReady {
                source_path,
                result,
            } => {
                self.state.ops_tools_ui.profile_busy = false;
                match result {
                    Ok((snap, rep)) => {
                        let ok = rep.valid;
                        let summary = if ok {
                            format!(
                                "Validation passed: {} preference change(s), {} folder(s) planned.",
                                rep.preferences_changed.len(),
                                rep.root_plans.len()
                            )
                        } else {
                            format!(
                                "Validation found {} error(s); no settings were changed.",
                                rep.error_count()
                            )
                        };
                        self.state.ops_tools_ui.profile_dry_run_preview =
                            Some((source_path, *snap, *rep));
                        self.state.ops_tools_ui.profile_feedback = Some((ok, summary));
                    }
                    Err(err) => {
                        self.state.ops_tools_ui.profile_dry_run_preview = None;
                        self.state.ops_tools_ui.profile_feedback = Some((
                            false,
                            friendly_action_error(None, &err, self.state.show_technical()),
                        ));
                    }
                }
            }
            UiEvent::ConfigProfileImported(res) => {
                self.state.ops_tools_ui.profile_busy = false;
                match res {
                    Ok(rep) => {
                        let msg = format!(
                            "Applied profile: {} preference change(s), {} folder(s) created, {} updated.",
                            rep.preferences_changed.len(),
                            rep.roots_created,
                            rep.roots_updated
                        );
                        self.state.ops_tools_ui.profile_dry_run_preview = None;
                        self.state.ops_tools_ui.profile_feedback = Some((true, msg));
                        self.bridge.refresh_status();
                        self.bridge.refresh_hydration_status();
                        self.bridge.refresh_ignore_rules();
                    }
                    Err(err) => {
                        self.state.ops_tools_ui.profile_feedback = Some((
                            false,
                            friendly_action_error(None, &err, self.state.show_technical()),
                        ));
                    }
                }
            }
            UiEvent::DiagnosticBundleExported(res) => {
                self.state.ops_tools_ui.diag_busy = false;
                match res {
                    Ok(rep) => {
                        self.state.ops_tools_ui.diag_feedback = Some((
                            true,
                            format!(
                                "Saved privacy-safe report ({} file(s), {}) to {}",
                                rep.included_files.len(),
                                crate::state::format_bytes(rep.bytes_written as i64),
                                rep.output_path
                            ),
                        ));
                    }
                    Err(err) => {
                        self.state.ops_tools_ui.diag_feedback = Some((
                            false,
                            friendly_action_error(None, &err, self.state.show_technical()),
                        ));
                    }
                }
            }
            UiEvent::ActivityHistoryLoaded(res) => {
                self.state.activity_dashboard_ui.loading = false;
                self.state.activity_dashboard_ui.loaded_once = true;
                match res {
                    Ok(snap) => {
                        self.state.activity_dashboard_ui.snapshot = Some(*snap);
                    }
                    Err(err) => {
                        self.state.activity_dashboard_ui.feedback = Some((
                            false,
                            friendly_action_error(None, &err, self.state.show_technical()),
                        ));
                    }
                }
            }
            UiEvent::RetryFailedItemsCompleted(res) => {
                self.state.activity_dashboard_ui.retrying = false;
                match res {
                    Ok((_retried, _roots, msg)) => {
                        self.state.activity_dashboard_ui.feedback = Some((true, msg));
                        let filter = self.state.activity_dashboard_ui.filter;
                        let search = self.state.activity_dashboard_ui.search.trim().to_string();
                        self.bridge.query_activity_history(
                            filter,
                            (!search.is_empty()).then_some(search),
                            250,
                        );
                        self.bridge.refresh_status();
                    }
                    Err(err) => {
                        self.state.activity_dashboard_ui.feedback = Some((
                            false,
                            friendly_action_error(None, &err, self.state.show_technical()),
                        ));
                    }
                }
            }
            UiEvent::TransferSettingsUpdated(res) => {
                self.state.transfer_pacing_ui.busy = false;
                match res {
                    Ok(dto) => {
                        self.state.transfer_pacing_ui.sync_from_dto(&dto, true);
                        if let Some(ref mut st) = self.state.daemon_status {
                            st.transfer_settings = Some(*dto);
                        }
                        self.state.transfer_pacing_ui.feedback = Some((
                            true,
                            "Speed, schedule, and power settings saved and applied live."
                                .to_string(),
                        ));
                        self.bridge.refresh_status();
                    }
                    Err(err) => {
                        self.state.transfer_pacing_ui.feedback = Some((
                            false,
                            friendly_action_error(None, &err, self.state.show_technical()),
                        ));
                    }
                }
            }
            _ => unreachable!("unexpected UiEvent routed to handle_ops_tools_event"),
        }
    }

    fn handle_sharing_event(&mut self, ev: UiEvent, ctx: &egui::Context) {
        match ev {
            UiEvent::ShareSettingsUpdated(res) => match res {
                Ok(dto) => {
                    if let Some(ref mut st) = self.state.daemon_status {
                        st.default_shared_link_access = dto.default_shared_link_access;
                        st.allowed_shared_link_access_levels =
                            dto.cached_allowed_access_levels.clone();
                    }
                    self.state.banner = Some((
                        false,
                        format!(
                            "Default Box link privacy set to {}.",
                            dto.default_shared_link_access.label()
                        ),
                    ));
                }
                Err(err) => {
                    self.state.banner = Some((
                        true,
                        friendly_action_error(None, &err, self.state.show_technical()),
                    ));
                }
            },
            UiEvent::BoxLinksResolved(res) => match res {
                Ok(dto) => {
                    let joined = dto
                        .items
                        .iter()
                        .map(|i| i.url.as_str())
                        .collect::<Vec<_>>()
                        .join("\n");
                    if !joined.is_empty() {
                        ctx.copy_text(joined);
                    }
                    let (_title, body) =
                        openboxsync_core::sharing::format_copied_links_notification(
                            &dto.items,
                            true,
                            dto.truncated_from,
                        );
                    self.state.banner = Some((false, body));
                }
                Err(err) => {
                    self.state.banner = Some((
                        true,
                        friendly_action_error(None, &err, self.state.show_technical()),
                    ));
                }
            },
            UiEvent::BoxWebUrlsResolved(res) => match res {
                Ok(dto) => {
                    let mut first_err: Option<String> = None;
                    for item in &dto.items {
                        if let Err(err) = openboxsync_core::paths::open_url_on_host(
                            &item.web_url,
                            Some(self.state.paths.root()),
                        ) {
                            if first_err.is_none() {
                                first_err = Some(err.to_string());
                            }
                        }
                    }
                    if let Some(err) = first_err {
                        self.state.banner = Some((true, format!("Could not open browser: {err}")));
                    } else if let Some(orig) = dto.truncated_from {
                        self.state.banner = Some((
                            false,
                            format!(
                                "Opened the first {} of {} selected items on Box Website.",
                                dto.items.len(),
                                orig
                            ),
                        ));
                    }
                }
                Err(err) => {
                    self.state.banner = Some((
                        true,
                        friendly_action_error(None, &err, self.state.show_technical()),
                    ));
                }
            },
            _ => unreachable!("unexpected UiEvent routed to handle_sharing_event"),
        }
    }

    fn handle_action_job_finished(&mut self, id: u64, outcome: ActionJobOutcome) {
        let mut refresh_badges = false;
        let mut refresh_hydration = false;
        let mut refresh_activity = false;

        match outcome {
            ActionJobOutcome::RootUpdated { root, status } => {
                let summary = friendly_sync_mode_label(root.sync_mode).to_string();
                self.state.folder_cache.sync_root_assignments(&status.roots);
                self.state.sync_mount_point_tree_state(&status.roots);
                self.state.reconcile_cb_confirm_delete_armed(&status);
                self.state.daemon_status = Some(*status);
                self.state.action_queue.mark_succeeded(id, summary);
                refresh_badges = true;
                refresh_hydration = true;
                refresh_activity = true;
            }
            ActionJobOutcome::SubtreeConverted {
                path,
                is_restore,
                root,
                status,
                summary,
            } => {
                if let Some(ref mut modal) = self.state.adoption_modal {
                    modal.pending_subfolder_paths.remove(&path);
                    if !is_restore {
                        modal.converted_subfolders.insert(path);
                    }
                }
                self.state.folder_cache.sync_root_assignments(&status.roots);
                self.state.sync_mount_point_tree_state(&status.roots);
                self.state.reconcile_cb_confirm_delete_armed(&status);
                self.state.daemon_status = Some(*status);
                let _ = root;
                self.state.action_queue.mark_succeeded(id, summary);
                if self.state.ignore_ui.advisor.is_some() && !self.state.ignore_ui.advisor_in_flight
                {
                    self.state.ignore_ui.advisor_in_flight = true;
                    self.bridge
                        .analyze_noisy_folders(self.state.ignore_ui.advisor_root_id, 20);
                }
                refresh_badges = true;
                refresh_hydration = true;
                refresh_activity = true;
            }
            ActionJobOutcome::SubtreeDirtyBlocked {
                path,
                is_restore,
                rel_path_prefix,
                dirty_paths,
            } => {
                if let Some(ref mut modal) = self.state.adoption_modal {
                    modal.pending_subfolder_paths.remove(&path);
                }
                let n = dirty_paths.len();
                self.state.action_queue.mark_needs_decision(
                    id,
                    format!(
                        "{n} unsynced local file{} — sync or resolve before converting",
                        if n == 1 { "" } else { "s" }
                    ),
                );
                self.state.push_subtree_dirty_modal(SubtreeDirtyModal {
                    path,
                    rel_path_prefix,
                    is_restore,
                    dirty_paths,
                });
            }
            ActionJobOutcome::DeselectDone { summary, status } => {
                self.state.folder_cache.sync_root_assignments(&status.roots);
                self.state.sync_mount_point_tree_state(&status.roots);
                self.state.reconcile_cb_confirm_delete_armed(&status);
                self.state.daemon_status = Some(*status);
                self.state.action_queue.mark_succeeded(id, summary);
                refresh_badges = true;
                refresh_hydration = true;
                refresh_activity = true;
            }
            ActionJobOutcome::DeselectDirtyBlocked {
                root_id,
                root_name,
                rel_path_prefix,
                dirty_paths,
            } => {
                let n = dirty_paths.len();
                self.state.action_queue.mark_needs_decision(
                    id,
                    format!(
                        "{n} unsynced local edit{} — choose Upload or Discard",
                        if n == 1 { "" } else { "s" }
                    ),
                );
                self.state.push_dirty_modal(DirtyDeselectModal {
                    root_id,
                    root_name,
                    rel_path_prefix,
                    dirty_paths,
                });
            }
            ActionJobOutcome::Ack { summary, status } => {
                self.state.folder_cache.sync_root_assignments(&status.roots);
                self.state.setup.enable_autostart = status.autostart_enabled;
                self.state.setup.enable_desktop_shortcut = status.desktop_shortcut_enabled;
                self.state.reconcile_cb_confirm_delete_armed(&status);
                self.state.daemon_status = Some(*status);
                self.state.action_queue.mark_succeeded(id, summary);
                refresh_badges = true;
                refresh_hydration = true;
                refresh_activity = true;
            }
            ActionJobOutcome::PinUpdated { entry, summary } => {
                self.state.path_badges.insert(entry.path.clone(), entry);
                self.state.action_queue.mark_succeeded(id, summary);
                refresh_badges = true;
                refresh_hydration = true;
            }
            ActionJobOutcome::Cancelled => {
                if let Some(rec) = self.state.action_queue.items.iter().find(|r| r.id == id) {
                    if let crate::ipc_bridge::StatusActionSpec::MakeSubtreeOnlineOnly { ref path } =
                        rec.spec
                    {
                        if let Some(ref mut modal) = self.state.adoption_modal {
                            modal.pending_subfolder_paths.remove(path);
                        }
                    }
                }
                self.state.action_queue.mark_cancelled(id);
            }
            ActionJobOutcome::Failed { code, raw_error } => {
                if let Some(rec) = self.state.action_queue.items.iter().find(|r| r.id == id) {
                    if let crate::ipc_bridge::StatusActionSpec::MakeSubtreeOnlineOnly { ref path } =
                        rec.spec
                    {
                        if let Some(ref mut modal) = self.state.adoption_modal {
                            modal.pending_subfolder_paths.remove(path);
                            modal.last_error = Some(raw_error.clone());
                        }
                    }
                }
                let friendly =
                    friendly_action_error(code.as_deref(), &raw_error, self.state.show_technical());
                self.state.action_queue.mark_failed(id, friendly, raw_error);
            }
        }

        if refresh_hydration {
            self.bridge.refresh_hydration_status();
        }
        if refresh_activity {
            self.bridge.refresh_activity();
        }
        if refresh_badges {
            let visible = self.state.collect_visible_badge_query_paths();
            if !visible.is_empty() {
                self.bridge.query_path_badges(visible);
            }
        }
    }
}
