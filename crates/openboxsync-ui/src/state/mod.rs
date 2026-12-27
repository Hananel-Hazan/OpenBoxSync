//! UI application state, caches, forms, modal state, and path/root validation helpers.

mod folders_cache;
mod forms;
mod modals;
mod validation;

#[cfg(test)]
mod tests;

#[cfg(test)]
pub use folders_cache::ActivityFilter;
pub use folders_cache::{
    box_action_key, friendly_action_error, path_action_key, ActionQueueCounts, ActiveTab,
    AuthMethodTab, ExpandedFolderSet, FolderChildrenState, FolderNodeCache, MountTreeFilter,
    MountTreeFlattenCache, PathValidationCache, RootNestingCache, StatusActionQueue,
    StatusActionState, TrackedPathBadges,
};
pub(crate) use folders_cache::{
    compute_mount_tree_roots_fingerprint, compute_root_excluded_fingerprint,
    compute_roots_validation_fingerprint, MountTreeFlattenKeyRef, PathValidationCacheKey,
};

#[cfg(test)]
pub use forms::format_ignore_builder_pattern;
pub use forms::{
    ActivityDashboardUiState, AlertEmailUiState, AlertTransportUiTab, HydrationUiForm,
    IgnorePatternBuilderKind, IgnoreRulesUiState, OpsToolsUiState, SetupWizardState,
    TransferPacingUiState,
};

pub use modals::{
    describe_recommendation_reason, format_delta_size_bytes, format_delta_time_secs,
    format_elapsed_duration, AdoptionDiffFilter, AdoptionModalState, AdoptionWizardStep,
    ConfirmStopSyncModal, CustomSelectModal, DirtyDeselectModal, MoveRootModal,
    RenameOnlineOnlyModal, SubtreeDirtyModal, UnsyncedHereModalState,
};

#[cfg(test)]
pub use validation::{child_online_only_roots, find_enclosing_disk_root_summary};
pub use validation::{
    describe_recovery_issue, dir_has_non_ignored_entries, expand_tilde_ui_path,
    expand_tilde_ui_path_default, format_bytes, is_daemon_socket_down_error,
    is_daemon_still_working_error, is_daemon_timeout_error, is_daemon_unreachable_error,
    relative_display_in_parent, top_level_sync_roots, validate_hydration_cache_ui_path,
    validate_sync_path_no_root_overlap_for_mode, validate_sync_path_not_in_state_root,
};

use crate::ipc_bridge::{DirPickTarget, IpcBridge, StatusActionSpec};
use crate::theme::{ThemePalette, UiDensity, UiPreferences, UiTheme};
use crate::views::dir_picker::DirPickerModalState;
use openboxsync_core::db::{ActivityEntry, SyncMode};
use openboxsync_core::ipc::{
    BadgesStatusDto, ConflictSummary, DaemonStatus, DiskHealthSnapshotDto, HydrationStatusDto,
    PathBadgeEntry, RootStatusSummary, SystemCheckInfo, MAX_BADGE_QUERY_PATHS,
};
use openboxsync_core::paths::AppPaths;
use openboxsync_core::startup::is_strict_subpath;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

pub struct UiAppState {
    pub paths: AppPaths,
    pub active_tab: ActiveTab,
    pub prefs: UiPreferences,
    pub prefs_applied: bool,
    pub daemon_status: Option<DaemonStatus>,
    pub system_info: Option<SystemCheckInfo>,
    pub hydration_status: Option<HydrationStatusDto>,
    pub hydration_form: HydrationUiForm,
    pub ignore_ui: IgnoreRulesUiState,
    pub alert_email_ui: AlertEmailUiState,
    pub ops_tools_ui: OpsToolsUiState,
    pub transfer_pacing_ui: TransferPacingUiState,
    pub activity_dashboard_ui: ActivityDashboardUiState,
    pub badges_status: Option<BadgesStatusDto>,
    pub path_badges: TrackedPathBadges,
    pub conflicts: Vec<ConflictSummary>,
    pub activity: Vec<ActivityEntry>,
    pub folder_cache: FolderNodeCache,
    pub expanded_folders: ExpandedFolderSet,
    pub expanded_mount_points: HashSet<i64>,
    pub mount_points_auto_expanded: bool,
    pub mount_tree_filters: HashMap<i64, MountTreeFilter>,
    pub mount_tree_searches: HashMap<i64, String>,
    pub mount_tree_flatten_cache: MountTreeFlattenCache,
    pub add_mount_modal_open: bool,
    pub add_mount_search: String,
    pub relink_inputs: HashMap<i64, String>,
    pub dirty_modal: Option<DirtyDeselectModal>,
    pub dirty_modal_queue: VecDeque<DirtyDeselectModal>,
    pub confirm_stop_sync_modal: Option<ConfirmStopSyncModal>,
    pub move_modal: Option<MoveRootModal>,
    pub custom_select_modal: Option<CustomSelectModal>,
    pub adoption_modal: Option<AdoptionModalState>,
    pub rename_online_only_modal: Option<RenameOnlineOnlyModal>,
    pub subtree_dirty_modal: Option<SubtreeDirtyModal>,
    pub subtree_dirty_modal_queue: VecDeque<SubtreeDirtyModal>,
    pub unsynced_here_modal: Option<UnsyncedHereModalState>,
    pub pending_focus_target_path: Option<String>,
    pub pending_cloud_here_path: Option<String>,
    pub focused_target_path: Option<String>,
    pub dir_picker_modal: Option<DirPickerModalState>,
    pub action_queue: StatusActionQueue,
    pub cb_confirm_delete_armed: Option<(i64, usize)>,
    pub cb_action_in_flight_roots: HashSet<i64>,
    pub badges_action_in_flight: bool,
    pub update_check_in_flight: bool,
    pub self_update_in_flight: bool,
    pub sync_now_in_flight: bool,
    pub scan_in_flight: bool,
    pub move_cache_in_flight: bool,
    pub disk_health_snapshot: Option<DiskHealthSnapshotDto>,
    pub disk_health_refresh_in_flight: bool,
    pub resolving_conflict_ids: HashSet<String>,
    pub move_copy_in_flight_ids: HashSet<i64>,
    pub banner: Option<(bool, String)>,
    pub last_ipc_error: Option<String>,
    pub consecutive_unreachable_polls: u8,
    pub daemon_starting_until: Option<std::time::Instant>,
    pub daemon_stopped_by_user: bool,
    pub system_backup_status_cache: Option<(
        std::time::Instant,
        Option<openboxsync_core::service::SystemBackupPublicStatus>,
    )>,
    pub system_backup_status_in_flight: bool,
    pub dir_non_empty_cache: HashMap<PathBuf, (std::time::Instant, bool, bool)>,
    pub dir_non_empty_in_flight: HashSet<PathBuf>,
    pub path_validation_cache: PathValidationCache,
    pub root_nesting_cache: RootNestingCache,
    pub installed_appimage_path_cache: Option<Option<PathBuf>>,
    pub selected_activity_detail_id: Option<i64>,
    pub setup: SetupWizardState,
}

impl UiAppState {
    pub fn new(paths: AppPaths, initial_tab: ActiveTab) -> Self {
        let mut expanded = ExpandedFolderSet::default();
        expanded.insert("0".to_string());
        let prefs = UiPreferences::load_from_paths(&paths);
        let setup = SetupWizardState::from_paths(&paths);
        let hydration_form = HydrationUiForm::from_paths(&paths);
        Self {
            paths,
            active_tab: initial_tab,
            prefs,
            prefs_applied: false,
            daemon_status: None,
            system_info: None,
            hydration_status: None,
            hydration_form,
            ignore_ui: IgnoreRulesUiState::default(),
            alert_email_ui: AlertEmailUiState::default(),
            ops_tools_ui: OpsToolsUiState::with_default_dir(
                openboxsync_core::paths::RealUserHome::resolve()
                    .ok()
                    .map(|rh| rh.path().to_path_buf())
                    .as_deref(),
            ),
            transfer_pacing_ui: TransferPacingUiState::default(),
            activity_dashboard_ui: ActivityDashboardUiState::default(),
            badges_status: None,
            path_badges: TrackedPathBadges::default(),
            conflicts: Vec::new(),
            activity: Vec::new(),
            folder_cache: FolderNodeCache::default(),
            expanded_folders: expanded,
            expanded_mount_points: HashSet::new(),
            mount_points_auto_expanded: false,
            mount_tree_filters: HashMap::new(),
            mount_tree_searches: HashMap::new(),
            mount_tree_flatten_cache: MountTreeFlattenCache::default(),
            add_mount_modal_open: false,
            add_mount_search: String::new(),
            relink_inputs: HashMap::new(),
            dirty_modal: None,
            dirty_modal_queue: VecDeque::new(),
            confirm_stop_sync_modal: None,
            move_modal: None,
            custom_select_modal: None,
            adoption_modal: None,
            rename_online_only_modal: None,
            subtree_dirty_modal: None,
            subtree_dirty_modal_queue: VecDeque::new(),
            unsynced_here_modal: None,
            pending_focus_target_path: None,
            pending_cloud_here_path: None,
            focused_target_path: None,
            dir_picker_modal: None,
            action_queue: StatusActionQueue::default(),
            cb_confirm_delete_armed: None,
            cb_action_in_flight_roots: HashSet::new(),
            badges_action_in_flight: false,
            update_check_in_flight: false,
            self_update_in_flight: false,
            sync_now_in_flight: false,
            scan_in_flight: false,
            move_cache_in_flight: false,
            disk_health_snapshot: None,
            disk_health_refresh_in_flight: false,
            resolving_conflict_ids: HashSet::new(),
            move_copy_in_flight_ids: HashSet::new(),
            banner: None,
            last_ipc_error: None,
            consecutive_unreachable_polls: 0,
            daemon_starting_until: None,
            daemon_stopped_by_user: false,
            system_backup_status_cache: None,
            system_backup_status_in_flight: false,
            dir_non_empty_cache: HashMap::new(),
            dir_non_empty_in_flight: HashSet::new(),
            path_validation_cache: PathValidationCache::default(),
            root_nesting_cache: RootNestingCache::default(),
            installed_appimage_path_cache: None,
            selected_activity_detail_id: None,
            setup,
        }
    }

    /// Returns `true` only when the user armed bulk-delete confirmation for this exact
    /// `(sync_root_id, detected_file_deletes)` pair.
    pub fn is_cb_delete_armed_for(&self, sync_root_id: i64, detected_file_deletes: usize) -> bool {
        self.cb_confirm_delete_armed == Some((sync_root_id, detected_file_deletes))
    }

    /// Arms bulk-delete confirmation exclusively for `(sync_root_id, detected_file_deletes)`.
    pub fn arm_cb_delete_for(&mut self, sync_root_id: i64, detected_file_deletes: usize) {
        self.cb_confirm_delete_armed = Some((sync_root_id, detected_file_deletes));
    }

    /// Disarms bulk-delete confirmation if it is currently armed for `sync_root_id`.
    pub fn disarm_cb_delete_for(&mut self, sync_root_id: i64) {
        if self
            .cb_confirm_delete_armed
            .is_some_and(|(armed_root_id, _)| armed_root_id == sync_root_id)
        {
            self.cb_confirm_delete_armed = None;
        }
    }

    /// Clears `cb_confirm_delete_armed` unless an active circuit breaker in `status` still
    /// matches the exact `(sync_root_id, detected_file_deletes)` pair that was armed.
    pub fn reconcile_cb_confirm_delete_armed(&mut self, status: &DaemonStatus) {
        let Some((armed_root_id, armed_deletes)) = self.cb_confirm_delete_armed else {
            return;
        };
        let still_matches = if !status.circuit_breakers.is_empty() {
            status.circuit_breakers.iter().any(|cb| {
                cb.sync_root_id == armed_root_id && cb.detected_file_deletes == armed_deletes
            })
        } else {
            status.circuit_breaker.as_ref().is_some_and(|cb| {
                cb.sync_root_id == armed_root_id && cb.detected_file_deletes == armed_deletes
            })
        };
        if !still_matches {
            self.cb_confirm_delete_armed = None;
        }
    }

    fn apply_action_status_update(&mut self, status: DaemonStatus) {
        self.folder_cache.sync_root_assignments(&status.roots);
        self.sync_mount_point_tree_state(&status.roots);
        self.setup.enable_autostart = status.autostart_enabled;
        self.setup.enable_desktop_shortcut = status.desktop_shortcut_enabled;
        self.reconcile_cb_confirm_delete_armed(&status);
        self.daemon_status = Some(status);
    }

    /// Applies generic `UiEvent::ActionFeedback` without disturbing per-root circuit-breaker,
    /// move-copy, or file-manager badge in-flight guards. Returns `true` when conflicts/activity
    /// should be refreshed.
    pub fn handle_action_feedback(
        &mut self,
        res: Result<(String, Option<DaemonStatus>), String>,
    ) -> bool {
        match res {
            Ok((msg, status_opt)) => {
                if let Some(status) = status_opt {
                    self.apply_action_status_update(status);
                }
                self.banner = Some((false, msg));
                true
            }
            Err(err) => {
                self.banner = Some((true, err));
                false
            }
        }
    }

    /// Applies `UiEvent::RecoveryActionFinished`, clearing ONLY the completed circuit-breaker
    /// `sync_root_id` (if any) from `cb_action_in_flight_roots`.
    pub fn handle_recovery_action_finished(
        &mut self,
        sync_root_id: Option<i64>,
        res: Result<(String, Option<DaemonStatus>), String>,
    ) -> bool {
        if let Some(root_id) = sync_root_id {
            self.cb_action_in_flight_roots.remove(&root_id);
        }
        self.handle_action_feedback(res)
    }

    /// Applies `UiEvent::MoveCopyActionFinished`, clearing ONLY `entry_id` from
    /// `move_copy_in_flight_ids`.
    pub fn handle_move_copy_action_finished(
        &mut self,
        entry_id: i64,
        res: Result<(String, Option<DaemonStatus>), String>,
    ) -> bool {
        self.move_copy_in_flight_ids.remove(&entry_id);
        self.handle_action_feedback(res)
    }

    /// Applies `UiEvent::BadgesToggled`, clearing `badges_action_in_flight`. Returns `true` when
    /// daemon status should be refreshed.
    pub fn handle_badges_toggled(&mut self, res: Result<(bool, BadgesStatusDto), String>) -> bool {
        self.badges_action_in_flight = false;
        match res {
            Ok((enabled, dto)) => {
                let msg = if enabled {
                    "Installed file manager badges & context menus."
                } else {
                    "Removed file manager badges & context menus cleanly."
                };
                self.badges_status = Some(dto);
                self.banner = Some((false, msg.to_string()));
                true
            }
            Err(err) => {
                self.banner = Some((true, format!("File manager badges update failed: {err}")));
                false
            }
        }
    }

    /// Resolves and caches the installed AppImage path at most once per UI session so render
    /// frames never repeat `is_file()` + `canonicalize()` when a daemon upgrade is detected.
    pub fn installed_appimage_path_cached(&mut self) -> Option<PathBuf> {
        if let Some(ref cached) = self.installed_appimage_path_cache {
            return cached.clone();
        }
        let resolved = openboxsync_core::updater::resolve_installed_appimage_path(None);
        self.installed_appimage_path_cache = Some(resolved.clone());
        resolved
    }

    /// Cached top-level mount points (recomputed only when `roots` fingerprint changes).
    pub fn top_level_sync_roots_cached(
        &mut self,
        roots: &[RootStatusSummary],
    ) -> Vec<RootStatusSummary> {
        self.root_nesting_cache.ensure_fresh(roots);
        let by_id: HashMap<i64, &RootStatusSummary> = roots.iter().map(|r| (r.id, r)).collect();
        self.root_nesting_cache
            .top_level_root_ids
            .iter()
            .filter_map(|id| by_id.get(id).copied().cloned())
            .collect()
    }

    /// Cached carved-out `OnlineOnly` children of `parent_id` (recomputed only when `roots`
    /// fingerprint changes).
    pub fn child_online_only_roots_cached(
        &mut self,
        roots: &[RootStatusSummary],
        parent_id: i64,
    ) -> Vec<RootStatusSummary> {
        self.root_nesting_cache.ensure_fresh(roots);
        let Some(child_ids) = self
            .root_nesting_cache
            .child_online_only_ids_by_parent
            .get(&parent_id)
        else {
            return Vec::new();
        };
        let by_id: HashMap<i64, &RootStatusSummary> = roots.iter().map(|r| (r.id, r)).collect();
        child_ids
            .iter()
            .filter_map(|id| by_id.get(id).copied().cloned())
            .collect()
    }

    /// Cached enclosing local disk root ID for a carved-out `OnlineOnly` root, if any.
    pub fn enclosing_disk_root_id_cached(&mut self, child_id: i64) -> Option<i64> {
        let roots = self
            .daemon_status
            .as_ref()
            .map(|s| s.roots.as_slice())
            .unwrap_or(&[]);
        self.root_nesting_cache.ensure_fresh(roots);
        self.root_nesting_cache
            .enclosing_disk_root_by_child_id
            .get(&child_id)
            .copied()
    }

    /// Cached enclosing local disk root summary `(id, box_folder_id)` for a carved-out
    /// `OnlineOnly` root, if any.
    pub fn enclosing_disk_root_target_cached(&mut self, child_id: i64) -> Option<(i64, String)> {
        let parent_id = self.enclosing_disk_root_id_cached(child_id)?;
        self.daemon_status
            .as_ref()?
            .roots
            .iter()
            .find(|r| r.id == parent_id)
            .map(|r| (r.id, r.box_folder_id.clone()))
    }

    /// Memoized per-frame validation for the hydration cache directory (zero `/proc/self/mountinfo`
    /// or `canonicalize` syscalls during steady-state UI repaints, invalidated immediately whenever
    /// `candidate` or `daemon_status.roots` changes).
    pub fn validate_hydration_cache_path_cached(&mut self, candidate: &str) -> Result<(), String> {
        let roots = self
            .daemon_status
            .as_ref()
            .map(|s| s.roots.as_slice())
            .unwrap_or(&[]);
        let fp = compute_roots_validation_fingerprint(roots);
        self.path_validation_cache.sync_roots_fingerprint(fp);
        let key = PathValidationCacheKey::HydrationCache {
            candidate: candidate.to_string(),
        };
        let paths = &self.paths;
        self.path_validation_cache.get_or_compute(key, || {
            validate_hydration_cache_ui_path(candidate, paths, roots)
        })
    }

    /// Memoized per-frame check that `candidate` is an absolute path outside `<state_root>`.
    pub fn validate_sync_path_not_in_state_root_cached(
        &mut self,
        candidate: &str,
    ) -> Result<(), String> {
        let key = PathValidationCacheKey::NotInStateRoot {
            candidate: candidate.to_string(),
        };
        let state_root = self.paths.root();
        self.path_validation_cache.get_or_compute(key, || {
            validate_sync_path_not_in_state_root(candidate, state_root)
        })
    }

    /// Memoized per-frame check that `candidate` is outside `<state_root>` and does not illegally
    /// overlap any configured sync root for `sync_mode`.
    pub fn validate_sync_path_for_mode_cached(
        &mut self,
        candidate: &str,
        sync_mode: SyncMode,
        self_root_id: Option<i64>,
        self_box_folder_id: Option<&str>,
    ) -> Result<(), String> {
        let roots = self
            .daemon_status
            .as_ref()
            .map(|s| s.roots.as_slice())
            .unwrap_or(&[]);
        let fp = compute_roots_validation_fingerprint(roots);
        self.path_validation_cache.sync_roots_fingerprint(fp);
        let key = PathValidationCacheKey::SyncPathForMode {
            candidate: candidate.to_string(),
            sync_mode: sync_mode as u8,
            self_root_id,
            self_box_folder_id: self_box_folder_id.map(str::to_string),
        };
        let state_root = self.paths.root();
        self.path_validation_cache.get_or_compute(key, || {
            validate_sync_path_not_in_state_root(candidate, state_root).and_then(|_| {
                validate_sync_path_no_root_overlap_for_mode(
                    candidate,
                    sync_mode,
                    roots,
                    self_root_id,
                    self_box_folder_id,
                )
            })
        })
    }

    /// Returns cached optional `/var/lib/openboxsync/public-status.json` while scheduling a
    /// non-blocking background refresh whenever stale (`>= 10s`) or explicitly forced, ensuring
    /// zero synchronous `std::fs` calls on the UI render thread.
    pub fn system_backup_status(
        &mut self,
        bridge: &IpcBridge,
        force_refresh: bool,
    ) -> Option<openboxsync_core::service::SystemBackupPublicStatus> {
        let now = std::time::Instant::now();
        let is_stale = force_refresh
            || self
                .system_backup_status_cache
                .as_ref()
                .is_none_or(|(fetched_at, _)| {
                    now.duration_since(*fetched_at) >= std::time::Duration::from_secs(10)
                });
        if is_stale && !self.system_backup_status_in_flight {
            self.system_backup_status_in_flight = true;
            bridge.refresh_system_backup_status();
        }
        self.system_backup_status_cache
            .as_ref()
            .and_then(|(_, cached)| cached.clone())
    }

    /// Non-blocking cached probe returning `Some((exists_dir, non_empty))` once checked, or `None`
    /// while the initial background probe is in flight (`3s` TTL). Guarantees zero synchronous
    /// `std::fs` calls on the UI render thread.
    pub fn probe_dir_cached(&mut self, bridge: &IpcBridge, path: &Path) -> Option<(bool, bool)> {
        if path.as_os_str().is_empty() {
            return Some((false, false));
        }
        let now = std::time::Instant::now();
        let cached = self.dir_non_empty_cache.get(path).copied();
        let stale = cached
            .is_none_or(|(ts, _, _)| now.duration_since(ts) >= std::time::Duration::from_secs(3));
        if stale && self.dir_non_empty_in_flight.insert(path.to_path_buf()) {
            if self.dir_non_empty_cache.len() > 128 {
                self.dir_non_empty_cache.retain(|_, (ts, _, _)| {
                    now.duration_since(*ts) < std::time::Duration::from_secs(30)
                });
            }
            bridge.probe_dir_non_empty(path.to_path_buf());
        }
        cached.map(|(_, exists_dir, non_empty)| (exists_dir, non_empty))
    }

    /// Non-blocking cached check for whether `path` already contains non-ignored entries.
    pub fn is_dir_non_empty_cached(&mut self, bridge: &IpcBridge, path: &Path) -> bool {
        self.probe_dir_cached(bridge, path)
            .is_some_and(|(_, non_empty)| non_empty)
    }

    /// Marks the background daemon as starting up for `grace` so the UI displays a calm
    /// connecting indicator while the daemon validates folders and mounts.
    pub fn mark_daemon_starting(&mut self, grace: std::time::Duration) {
        self.daemon_starting_until = Some(std::time::Instant::now() + grace);
        self.daemon_stopped_by_user = false;
        self.last_ipc_error = None;
    }

    /// Returns `true` while we are waiting for a freshly launched background daemon to connect.
    pub fn is_daemon_starting(&self) -> bool {
        self.daemon_status.is_none()
            && self
                .daemon_starting_until
                .is_some_and(|deadline| std::time::Instant::now() < deadline)
    }

    /// Suppresses redundant `"Hydration cache update failed: daemon socket not available..."`
    /// error banners while the background service is offline or still starting up.
    pub fn should_suppress_hydration_error_banner(&self, err: &str) -> bool {
        self.daemon_status.is_none()
            || self.is_daemon_starting()
            || is_daemon_unreachable_error(err)
    }

    /// Enqueues a status/folder mutation into the serialized FIFO queue and dispatches it to
    /// `bridge`. Deduplicates rapid repeat clicks on the same `target_key`.
    pub fn enqueue_status_action(
        &mut self,
        bridge: &IpcBridge,
        target_key: String,
        item_label: String,
        action_label: impl Into<String>,
        short_working_label: impl Into<String>,
        spec: StatusActionSpec,
    ) -> bool {
        if let Some(id) = self.action_queue.enqueue(
            target_key,
            item_label,
            action_label,
            short_working_label,
            spec.clone(),
        ) {
            bridge.enqueue_status_action(id, spec);
            true
        } else {
            false
        }
    }

    pub fn cancel_queued_status_action(&mut self, bridge: &IpcBridge, id: u64) {
        if self.action_queue.cancel_queued(id) {
            bridge.cancel_queued_action(id);
        }
    }

    pub fn cancel_all_queued_status_actions(&mut self, bridge: &IpcBridge) {
        for id in self.action_queue.cancel_all_queued() {
            bridge.cancel_queued_action(id);
        }
    }

    pub fn retry_status_action(&mut self, bridge: &IpcBridge, id: u64) {
        if let Some((new_id, spec)) = self.action_queue.retry_item(id) {
            bridge.enqueue_status_action(new_id, spec);
        }
    }

    pub fn retry_all_failed_status_actions(&mut self, bridge: &IpcBridge) {
        for (new_id, spec) in self.action_queue.retry_all_failed() {
            bridge.enqueue_status_action(new_id, spec);
        }
    }

    pub fn push_dirty_modal(&mut self, modal: DirtyDeselectModal) {
        if self.dirty_modal.is_none() {
            self.dirty_modal = Some(modal);
        } else {
            self.dirty_modal_queue.push_back(modal);
        }
    }

    pub fn close_dirty_modal(&mut self) {
        self.dirty_modal = self.dirty_modal_queue.pop_front();
    }

    pub fn push_subtree_dirty_modal(&mut self, modal: SubtreeDirtyModal) {
        if self.subtree_dirty_modal.is_none() {
            self.subtree_dirty_modal = Some(modal);
        } else {
            self.subtree_dirty_modal_queue.push_back(modal);
        }
    }

    pub fn close_subtree_dirty_modal(&mut self) {
        self.subtree_dirty_modal = self.subtree_dirty_modal_queue.pop_front();
    }

    pub fn palette(&self) -> ThemePalette {
        ThemePalette::for_theme(self.prefs.theme)
    }

    pub fn density(&self) -> UiDensity {
        self.prefs.density
    }

    pub fn show_technical(&self) -> bool {
        self.prefs.show_technical_details
    }

    pub fn set_theme(&mut self, theme: UiTheme) {
        if self.prefs.theme != theme {
            self.prefs.theme = theme;
            self.prefs_applied = false;
            let _ = self.prefs.save_to_paths(&self.paths);
        }
    }

    pub fn set_density(&mut self, density: UiDensity) {
        if self.prefs.density != density {
            self.prefs.density = density;
            self.prefs_applied = false;
            let _ = self.prefs.save_to_paths(&self.paths);
        }
    }

    pub fn set_show_technical_details(&mut self, enabled: bool) {
        if self.prefs.show_technical_details != enabled {
            self.prefs.show_technical_details = enabled;
            let _ = self.prefs.save_to_paths(&self.paths);
        }
    }

    /// Auto-expands the first top-level mount point once roots load so My Folders opens straight
    /// into the mount point's live folder tree, and prunes state for removed roots.
    pub fn sync_mount_point_tree_state(&mut self, roots: &[RootStatusSummary]) {
        self.root_nesting_cache.ensure_fresh(roots);
        let valid_ids: HashSet<i64> = roots.iter().map(|r| r.id).collect();
        self.expanded_mount_points
            .retain(|id| valid_ids.contains(id));
        self.mount_tree_filters
            .retain(|id, _| valid_ids.contains(id));
        self.mount_tree_searches
            .retain(|id, _| valid_ids.contains(id));
        self.mount_tree_flatten_cache.retain_roots(&valid_ids);

        if !self.mount_points_auto_expanded {
            if let Some(first_top_id) = self.root_nesting_cache.top_level_root_ids.first().copied()
            {
                if let Some(first_top) = roots.iter().find(|r| r.id == first_top_id) {
                    self.expanded_mount_points.insert(first_top.id);
                    self.expanded_folders
                        .insert(first_top.box_folder_id.clone());
                    self.mount_points_auto_expanded = true;
                }
            }
        }
    }

    /// Opens the temporary "Unsynced Box Folders Here" popup for `path` and triggers an on-demand
    /// Box query (zero unselected SQLite rows).
    pub fn open_unsynced_here_modal(&mut self, bridge: &IpcBridge, path: String) {
        self.unsynced_here_modal = Some(UnsyncedHereModalState::loading(path.clone()));
        bridge.list_unsynced_remote_folders(path);
    }

    /// Applies any CLI `--folders <path>` or `--cloud-here [<path>]` deep-link targets once
    /// `DaemonStatus` has loaded active sync roots.
    pub fn apply_pending_cli_targets(&mut self, bridge: &IpcBridge) {
        let Some(roots) = self.daemon_status.as_ref().map(|s| s.roots.clone()) else {
            return;
        };

        if let Some(target_raw) = self.pending_focus_target_path.take() {
            let target_p = Path::new(&target_raw);
            let top_roots = self.top_level_sync_roots_cached(&roots);
            // Match the deepest top-level mount point enclosing `target_p`.
            let matched_top = top_roots
                .iter()
                .filter(|r| {
                    let rp = Path::new(&r.effective_path);
                    target_p == rp || is_strict_subpath(target_p, rp)
                })
                .max_by_key(|r| r.effective_path.len())
                .cloned();

            if let Some(top) = matched_top {
                self.active_tab = ActiveTab::Folders;
                self.mount_points_auto_expanded = true;
                self.expanded_mount_points.insert(top.id);
                self.expanded_folders.insert(top.box_folder_id.clone());
                self.mount_tree_filters.insert(top.id, MountTreeFilter::All);
                if matches!(
                    self.folder_cache.state_for(&top.box_folder_id),
                    FolderChildrenState::NotLoaded
                ) {
                    self.folder_cache.set_loading(&top.box_folder_id);
                    bridge.load_box_folder(top.box_folder_id.clone(), None, false);
                }
                if let Ok(rel) = target_p.strip_prefix(Path::new(&top.effective_path)) {
                    let rel_leaf = rel
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    if !rel_leaf.is_empty() {
                        self.mount_tree_searches.insert(top.id, rel_leaf);
                    }
                }
                self.focused_target_path = Some(target_raw);
            } else {
                self.focused_target_path = Some(target_raw);
            }
        }

        if let Some(cloud_raw) = self.pending_cloud_here_path.take() {
            let dir_to_query = if cloud_raw.trim().is_empty() {
                self.top_level_sync_roots_cached(&roots)
                    .into_iter()
                    .next()
                    .map(|r| r.effective_path)
                    .unwrap_or_else(|| self.effective_default_sync_root())
            } else {
                cloud_raw
            };
            self.open_unsynced_here_modal(bridge, dir_to_query);
        }
    }

    /// Switches to My Folders with the specified top-level mount point expanded and focused on
    /// `filter`.
    pub fn open_mount_tree(&mut self, root_id: i64, box_folder_id: &str, filter: MountTreeFilter) {
        self.expanded_mount_points.insert(root_id);
        self.expanded_folders.insert(box_folder_id.to_string());
        self.mount_tree_filters.insert(root_id, filter);
        self.active_tab = ActiveTab::Folders;
    }

    /// Opens the "+ Add Mount Point from Box" cloud picker modal inside My Folders.
    pub fn open_add_mount_modal(&mut self) {
        self.add_mount_modal_open = true;
        self.add_mount_search.clear();
        self.expanded_folders.insert("0".to_string());
        self.active_tab = ActiveTab::Folders;
    }

    pub fn mount_filter_for(&self, root_id: i64) -> MountTreeFilter {
        self.mount_tree_filters
            .get(&root_id)
            .copied()
            .unwrap_or(MountTreeFilter::All)
    }

    pub fn apply_picked_directory(&mut self, target: DirPickTarget, picked: PathBuf) {
        let s = picked.display().to_string();
        match target {
            DirPickTarget::SetupDefaultRoot => {
                self.setup.default_root_path = s;
            }
            DirPickTarget::MoveRootNewPath => {
                if let Some(ref mut modal) = self.move_modal {
                    modal.new_path = s;
                }
            }
            DirPickTarget::CustomSelectOverride => {
                if let Some(ref mut modal) = self.custom_select_modal {
                    modal.override_path = s;
                }
            }
            DirPickTarget::HydrationCacheDir => {
                self.hydration_form.cache_dir_input = s;
                self.hydration_form.cache_dir_dirty = true;
            }
            DirPickTarget::RecoveryRelink(root_id) => {
                self.relink_inputs.insert(root_id, s);
            }
            DirPickTarget::AdoptLocalDir => {
                if let Some(ref mut modal) = self.adoption_modal {
                    if modal.local_dir != s {
                        modal.local_dir = s;
                        modal.invalidate_preview_on_config_change();
                    } else {
                        modal.last_error = None;
                    }
                }
            }
            DirPickTarget::RenameOnlineOnlyParent => {
                if let Some(ref mut modal) = self.rename_online_only_modal {
                    modal.new_parent_path = s;
                    modal.move_parent = true;
                    modal.last_error = None;
                }
            }
        }
    }

    pub fn apply_path_badges(&mut self, entries: Vec<PathBadgeEntry>) {
        for entry in entries {
            self.path_badges.insert(entry.path.clone(), entry);
        }
    }

    pub fn badge_for_path(&self, path: &str) -> Option<&PathBadgeEntry> {
        self.path_badges.get(path)
    }

    /// Collects local filesystem paths for all configured sync roots and currently expanded
    /// visible folder/file nodes inside synced roots so a single `QueryPathBadges` IPC call
    /// keeps inline UI status badges up to date.
    pub fn collect_visible_badge_query_paths(&self) -> Vec<String> {
        let Some(ref status) = self.daemon_status else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut push_unique = |p: String| {
            if out.len() < MAX_BADGE_QUERY_PATHS && seen.insert(p.clone()) {
                out.push(p);
            }
        };

        for root in &status.roots {
            push_unique(root.effective_path.clone());
        }

        // Walk expanded tree nodes starting from Box root `"0"` (for Add Mount Point / Setup / root "0").
        let root_zero = status.roots.iter().find(|r| r.box_folder_id == "0");
        self.collect_visible_under_folder(
            "0",
            root_zero.map(|r| r.effective_path.as_str()),
            &status.roots,
            &mut push_unique,
        );

        // Also walk every expanded top-level mount point whose Box folder ID is not `"0"`.
        let top_roots: Vec<&RootStatusSummary> =
            if self.root_nesting_cache.matches_roots(&status.roots) {
                self.root_nesting_cache
                    .top_level_root_ids
                    .iter()
                    .filter_map(|id| status.roots.iter().find(|r| r.id == *id))
                    .collect()
            } else {
                top_level_sync_roots(&status.roots)
            };
        for root in top_roots {
            if root.box_folder_id != "0" && self.expanded_mount_points.contains(&root.id) {
                self.collect_visible_under_folder(
                    &root.box_folder_id,
                    Some(root.effective_path.as_str()),
                    &status.roots,
                    &mut push_unique,
                );
            }
        }
        out
    }

    fn collect_visible_under_folder(
        &self,
        folder_id: &str,
        enclosing_effective_dir: Option<&str>,
        roots: &[RootStatusSummary],
        push_fn: &mut impl FnMut(String),
    ) {
        if !self.expanded_folders.contains(folder_id) {
            return;
        }
        let FolderChildrenState::Loaded { entries, .. } = self.folder_cache.state_for(folder_id)
        else {
            return;
        };

        for item in entries {
            if item.item_type == "folder" {
                let matched_root = roots.iter().find(|r| r.box_folder_id == item.id);
                let item_local_dir = if let Some(r) = matched_root {
                    Some(r.effective_path.clone())
                } else {
                    enclosing_effective_dir
                        .map(|base| Path::new(base).join(&item.name).display().to_string())
                };
                if let Some(ref p) = item_local_dir {
                    push_fn(p.clone());
                }
                self.collect_visible_under_folder(
                    &item.id,
                    item_local_dir.as_deref(),
                    roots,
                    push_fn,
                );
            } else if let Some(base) = enclosing_effective_dir {
                let file_local = Path::new(base).join(&item.name).display().to_string();
                push_fn(file_local);
            }
        }
    }

    pub fn open_fallback_dir_picker(
        &mut self,
        target: DirPickTarget,
        initial_dir: &Path,
        ctx: Option<egui::Context>,
    ) {
        let fallback_home = self.real_user_home_path();
        self.dir_picker_modal = Some(DirPickerModalState::open_async(
            target,
            initial_dir,
            fallback_home.as_deref(),
            ctx,
        ));
    }

    pub fn real_user_home_path(&self) -> Option<PathBuf> {
        self.system_info
            .as_ref()
            .map(|s| PathBuf::from(&s.real_user_home))
            .or_else(|| {
                openboxsync_core::paths::RealUserHome::resolve()
                    .ok()
                    .map(|h| h.path().to_path_buf())
            })
    }

    pub fn expand_ui_path(&self, raw: &str) -> String {
        expand_tilde_ui_path(raw, self.real_user_home_path().as_deref())
    }

    pub fn effective_default_sync_root(&self) -> String {
        if !self.setup.default_root_path.trim().is_empty() {
            return self.expand_ui_path(self.setup.default_root_path.trim());
        }
        if let Some(ref sys) = self.system_info {
            return sys.default_sync_root.clone();
        }
        "~/Box".to_string()
    }
}
