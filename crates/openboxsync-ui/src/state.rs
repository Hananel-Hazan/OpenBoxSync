use crate::ipc_bridge::{DirPickTarget, IpcBridge, StatusActionSpec};
use crate::theme::{ThemePalette, UiDensity, UiPreferences, UiTheme};
use crate::views::dir_picker::DirPickerModalState;
use openboxsync_core::adopt::{
    AdoptionAction, AdoptionItem, AdoptionJobKind, AdoptionJobProgress, AdoptionMatchKind,
    AdoptionPlan, AdoptionPolicyPreset, AdoptionPreview, AdoptionReport, AdoptionScanOptions,
    RecommendationReason,
};
use openboxsync_core::alerts::{
    parse_report_time_hm, AlertEmailConfigureRequest, AlertEmailStatusDto, AlertIncidentDto,
    AlertTransportConfig, HttpEmailConfig, HttpEmailProvider, ReportWeekday, SendmailConfig,
    SmtpConfig, SmtpProviderPreset, SmtpSecurityMode, WeeklyReportSchedule,
    DEFAULT_ALERT_REMINDER_INTERVAL_SECS,
};
use openboxsync_core::auth::box_cli::BoxCliVersionInfo;
use openboxsync_core::auth::oauth2::{
    resolve_compile_time_default_credentials, sanitize_oauth_input, OAuth2ClientConfig,
    DEFAULT_REDIRECT_URI,
};
use openboxsync_core::auth::{
    explain_auth_error, AuthModeConfig, BoxCloudEndpoints, BoxCloudPreset, OAuthErrorHint,
};
use openboxsync_core::db::{
    ActivityEntry, ItemType, SyncMode, DEFAULT_HYDRATION_IDLE_EVICT_SECS,
    DEFAULT_HYDRATION_MAX_CACHE_BYTES,
};
use openboxsync_core::ignore::is_builtin_local_ignored_name;
use openboxsync_core::ipc::{
    ActivityHistoryFilter, ActivityHistorySnapshotDto, AppConfigSnapshot, BadgesStatusDto,
    BoxFolderItemDto, BoxFolderListing, ConfigImportDryRunReport, ConflictSummary, DaemonStatus,
    HydrationStatusDto, IgnorePathTestResultDto, IgnoreRulesSnapshotDto, NoisyFolderAdvisorDto,
    PathBadgeEntry, RootStatusSummary, SystemCheckInfo, TransferSettingsDto,
    UnsyncedRemoteFoldersDto, MAX_BADGE_QUERY_PATHS,
};
use openboxsync_core::pacing::{
    parse_hhmm_minute, AdaptivePacingPolicy, BandwidthScheduleRule, ScheduleDays,
    DEFAULT_LOW_BATTERY_DOWNLOAD_KBPS, DEFAULT_LOW_BATTERY_THRESHOLD_PCT,
    DEFAULT_LOW_BATTERY_UPLOAD_KBPS, DEFAULT_METERED_DOWNLOAD_KBPS, DEFAULT_METERED_UPLOAD_KBPS,
    DEFAULT_ON_BATTERY_DOWNLOAD_KBPS, DEFAULT_ON_BATTERY_UPLOAD_KBPS, MAX_BANDWIDTH_SCHEDULE_RULES,
    MAX_LOW_BATTERY_THRESHOLD_PCT, MIN_LOW_BATTERY_THRESHOLD_PCT,
};
use openboxsync_core::paths::AppPaths;
use openboxsync_core::startup::{
    active_openboxsync_fuse_mounts, is_path_inside, is_path_inside_with_fuse_mounts,
    is_strict_subpath, is_strict_subpath_with_fuse_mounts, normalize_lexical_path,
    paths_overlap_resolved, resolve_existing_prefix_with_fuse_mounts,
    sync_root_paths_conflict_with_fuse_mounts, RecoveryIssue, LEGACY_ROOT_MARKER_FILENAME,
    ROOT_MARKER_FILENAME,
};
use std::cell::OnceCell;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Overview,
    Folders,
    Settings,
    Conflicts,
    Recovery,
    Setup,
}

impl ActiveTab {
    pub fn title(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Folders => "My Folders",
            Self::Settings => "Settings",
            Self::Conflicts | Self::Recovery => "Safety & Log",
            Self::Setup => "Setup Wizard",
        }
    }

    pub fn is_safety_section(self) -> bool {
        matches!(self, Self::Conflicts | Self::Recovery)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MountTreeFilter {
    #[default]
    All,
    LocalOnly,
    OnlineOnly,
    Skipped,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActivityFilter {
    #[default]
    All,
    Transfers,
    Warnings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMethodTab {
    NativeOAuth2,
    BoxCliBridge,
}

#[derive(Debug, Clone)]
pub enum FolderChildrenState {
    NotLoaded,
    Loading,
    Loaded {
        entries: Vec<BoxFolderItemDto>,
        next_marker: Option<String>,
        total_count: Option<u64>,
    },
    Error(String),
}

#[derive(Debug, Default, Clone)]
pub struct FolderNodeCache {
    nodes: HashMap<String, FolderChildrenState>,
    append_errors: HashMap<String, String>,
    append_loading: HashSet<String>,
}

impl FolderNodeCache {
    pub fn state_for(&self, folder_id: &str) -> &FolderChildrenState {
        self.nodes
            .get(folder_id)
            .unwrap_or(&FolderChildrenState::NotLoaded)
    }

    pub fn set_loading(&mut self, folder_id: &str) {
        self.append_errors.remove(folder_id);
        self.append_loading.remove(folder_id);
        if !matches!(
            self.nodes.get(folder_id),
            Some(FolderChildrenState::Loaded { .. })
        ) {
            self.nodes
                .insert(folder_id.to_string(), FolderChildrenState::Loading);
        }
    }

    pub fn set_append_loading(&mut self, folder_id: &str) {
        self.append_errors.remove(folder_id);
        self.append_loading.insert(folder_id.to_string());
    }

    pub fn is_append_loading(&self, folder_id: &str) -> bool {
        self.append_loading.contains(folder_id)
    }

    pub fn append_error_for(&self, folder_id: &str) -> Option<&str> {
        self.append_errors.get(folder_id).map(String::as_str)
    }

    pub fn apply_listing(&mut self, listing: BoxFolderListing, append: bool) {
        let folder_id = listing.folder_id.clone();
        self.append_loading.remove(&folder_id);
        self.append_errors.remove(&folder_id);
        if append {
            if let Some(FolderChildrenState::Loaded {
                entries,
                next_marker,
                total_count,
            }) = self.nodes.get_mut(&folder_id)
            {
                let mut seen: HashSet<String> = entries.iter().map(|e| e.id.clone()).collect();
                for item in listing.entries {
                    if seen.insert(item.id.clone()) {
                        entries.push(item);
                    }
                }
                *next_marker = listing.next_marker;
                if listing.total_count.is_some() {
                    *total_count = listing.total_count;
                }
                return;
            }
        }
        self.nodes.insert(
            folder_id,
            FolderChildrenState::Loaded {
                entries: listing.entries,
                next_marker: listing.next_marker,
                total_count: listing.total_count,
            },
        );
    }

    pub fn set_error(&mut self, folder_id: &str, err: String) {
        self.append_loading.remove(folder_id);
        self.append_errors.remove(folder_id);
        self.nodes
            .insert(folder_id.to_string(), FolderChildrenState::Error(err));
    }

    /// Records a folder-load failure: when `append == true` and an initial page is already loaded,
    /// keeps the loaded rows intact and attaches the error to the pagination footer for retry.
    pub fn set_error_for_load(&mut self, folder_id: &str, err: String, append: bool) {
        self.append_loading.remove(folder_id);
        if append
            && matches!(
                self.nodes.get(folder_id),
                Some(FolderChildrenState::Loaded { .. })
            )
        {
            self.append_errors.insert(folder_id.to_string(), err);
        } else {
            self.set_error(folder_id, err);
        }
    }

    pub fn clear(&mut self) {
        self.nodes.clear();
        self.append_errors.clear();
        self.append_loading.clear();
    }

    pub fn sync_root_assignments(&mut self, roots: &[RootStatusSummary]) {
        for state in self.nodes.values_mut() {
            if let FolderChildrenState::Loaded { entries, .. } = state {
                for entry in entries.iter_mut() {
                    if let Some(matched) = roots.iter().find(|r| r.box_folder_id == entry.id) {
                        entry.selected_root_id = Some(matched.id);
                        entry.sync_mode = Some(matched.sync_mode);
                    } else {
                        entry.selected_root_id = None;
                        entry.sync_mode = None;
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct DirtyDeselectModal {
    pub root_id: i64,
    pub root_name: String,
    pub rel_path_prefix: Option<String>,
    pub dirty_paths: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ConfirmStopSyncModal {
    pub root_id: i64,
    pub root_name: String,
    pub effective_path: String,
    pub sync_mode: SyncMode,
    pub target_key: String,
}

#[derive(Debug, Clone)]
pub struct MoveRootModal {
    pub root_id: i64,
    pub box_folder_id: String,
    pub root_name: String,
    pub sync_mode: SyncMode,
    pub current_path: String,
    pub new_path: String,
    pub as_override: bool,
    pub move_existing_files: bool,
}

#[derive(Debug, Clone)]
pub struct CustomSelectModal {
    pub box_folder_id: String,
    pub name: String,
    pub sync_mode: SyncMode,
    pub local_path: String,
    pub override_path: String,
    pub use_override: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdoptionWizardStep {
    Configure,
    ReviewDiff,
    PostAdoptSubfolders,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdoptionDiffFilter {
    DifferencesOnly,
    All,
    Modified,
    LocalOnly,
    CloudOnly,
    ZeroTransfer,
}

impl AdoptionDiffFilter {
    pub fn label(self) -> &'static str {
        match self {
            Self::DifferencesOnly => "Differences",
            Self::All => "All Items",
            Self::Modified => "Modified",
            Self::LocalOnly => "Local Only",
            Self::CloudOnly => "Cloud Only",
            Self::ZeroTransfer => "Matched (0 B)",
        }
    }

    pub fn matches(self, kind: AdoptionMatchKind) -> bool {
        match self {
            Self::DifferencesOnly => !kind.is_zero_transfer_match(),
            Self::All => true,
            Self::Modified => kind == AdoptionMatchKind::Modified,
            Self::LocalOnly => kind == AdoptionMatchKind::LocalOnly,
            Self::CloudOnly => kind == AdoptionMatchKind::CloudOnly,
            Self::ZeroTransfer => kind.is_zero_transfer_match(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdoptionPlanCounts {
    pub zero_transfer_links: usize,
    pub uploads: usize,
    pub downloads: usize,
    pub keep_both: usize,
    pub left_alone_or_excluded: usize,
    pub local_deletes: usize,
    pub remote_deletes: usize,
}

#[derive(Debug, Clone)]
pub struct AdoptionModalState {
    pub step: AdoptionWizardStep,
    pub local_dir: String,
    pub box_folder_id: String,
    pub root_name: String,
    pub sync_mode: SyncMode,
    pub local_override_path: Option<String>,
    pub exclude_absent_top_folders: bool,
    pub exclude_all_cloud_only: bool,
    pub preview: Option<AdoptionPreview>,
    pub selected_preset: AdoptionPolicyPreset,
    pub overrides: BTreeMap<String, AdoptionAction>,
    pub confirm_mass_remote_delete: bool,
    pub filter: AdoptionDiffFilter,
    pub search_query: String,
    pub busy_label: Option<String>,
    pub active_job_id: Option<String>,
    pub active_job_kind: Option<AdoptionJobKind>,
    pub completed_scan_job_id: Option<String>,
    pub job_progress: Option<AdoptionJobProgress>,
    pub cancel_requested: bool,
    pub last_error: Option<String>,
    pub completed_report: Option<AdoptionReport>,
    pub converted_subfolders: HashSet<String>,
    pub pending_subfolder_paths: HashSet<String>,
}

fn is_strict_descendant_ci(path: &str, prefix: &str) -> bool {
    if path.len() <= prefix.len() {
        return false;
    }
    let path_lower = path.to_lowercase();
    let pfx_lower = prefix.to_lowercase();
    path_lower
        .strip_prefix(&pfx_lower)
        .is_some_and(|rest| rest.starts_with('/'))
}

impl AdoptionModalState {
    pub fn open(
        local_dir: String,
        box_folder_id: String,
        root_name: String,
        sync_mode: SyncMode,
    ) -> Self {
        let safe_mode = if matches!(sync_mode, SyncMode::OnlineOnly | SyncMode::BackupUploadOnly) {
            SyncMode::ActiveTwoWay
        } else {
            sync_mode
        };
        Self {
            step: AdoptionWizardStep::Configure,
            local_dir,
            box_folder_id,
            root_name,
            sync_mode: safe_mode,
            local_override_path: None,
            exclude_absent_top_folders: true,
            exclude_all_cloud_only: false,
            preview: None,
            selected_preset: AdoptionPolicyPreset::SmartRecommended,
            overrides: BTreeMap::new(),
            confirm_mass_remote_delete: false,
            filter: AdoptionDiffFilter::DifferencesOnly,
            search_query: String::new(),
            busy_label: None,
            active_job_id: None,
            active_job_kind: None,
            completed_scan_job_id: None,
            job_progress: None,
            cancel_requested: false,
            last_error: None,
            completed_report: None,
            converted_subfolders: HashSet::new(),
            pending_subfolder_paths: HashSet::new(),
        }
    }

    pub fn clear_busy(&mut self) {
        self.busy_label = None;
        self.active_job_id = None;
        self.active_job_kind = None;
        self.job_progress = None;
        self.cancel_requested = false;
    }

    /// Invalidates any previously scanned preview and stale custom override path whenever Step 1
    /// (`local_dir`, `box_folder_id`, or scan options) changes, preventing execution against a
    /// different path than the one actually previewed.
    pub fn invalidate_preview_on_config_change(&mut self) {
        self.preview = None;
        self.completed_scan_job_id = None;
        self.local_override_path = None;
        self.overrides.clear();
        self.exclude_all_cloud_only = false;
        self.confirm_mass_remote_delete = false;
        self.last_error = None;
    }

    /// Returns `true` only when `self.preview` exists and matches the current `local_dir` and
    /// `box_folder_id` inputs.
    pub fn preview_matches_current_inputs(&self) -> bool {
        let Some(ref preview) = self.preview else {
            return false;
        };
        let expanded_local = expand_tilde_ui_path_default(self.local_dir.trim());
        preview.local_dir == Path::new(expanded_local.trim())
            && preview.box_folder_id == self.box_folder_id.trim()
    }

    pub fn scan_options(&self) -> AdoptionScanOptions {
        AdoptionScanOptions {
            exclude_absent_top_folders: self.exclude_absent_top_folders,
            ..AdoptionScanOptions::default()
        }
    }

    pub fn apply_preview(&mut self, preview: AdoptionPreview) {
        let finished_job_id = self.active_job_id.take();
        self.clear_busy();
        self.completed_scan_job_id = finished_job_id;
        self.last_error = None;
        self.overrides.clear();
        self.exclude_all_cloud_only = false;
        self.confirm_mass_remote_delete = false;
        self.selected_preset = AdoptionPolicyPreset::SmartRecommended;
        self.filter = if preview
            .items
            .iter()
            .any(|it| !it.match_kind.is_zero_transfer_match())
        {
            AdoptionDiffFilter::DifferencesOnly
        } else {
            AdoptionDiffFilter::All
        };
        self.preview = Some(preview);
        self.step = AdoptionWizardStep::ReviewDiff;
    }

    pub fn apply_report(&mut self, report: AdoptionReport) {
        self.clear_busy();
        self.completed_scan_job_id = None;
        self.last_error = None;
        self.completed_report = Some(report);
        self.converted_subfolders.clear();
        self.pending_subfolder_paths.clear();
        self.step = AdoptionWizardStep::PostAdoptSubfolders;
    }

    /// Returns `Some((ancestor_folder, inherited_action))` when an explicit subtree-blocking
    /// override (`LeaveAlone`, `Exclude`, `DeleteLocal`, or `DeleteFromBox`) on a strict ancestor
    /// directory already governs `item`, so the user does not need to select each file underneath.
    pub fn inherited_blocking_ancestor(
        &self,
        item: &AdoptionItem,
    ) -> Option<(String, AdoptionAction)> {
        let mut best: Option<(usize, String, AdoptionAction)> = None;
        let local_rel = item.local.as_ref().map(|l| l.rel_path.as_str());
        let remote_rel = item.remote.as_ref().map(|r| r.rel_path.as_str());

        for (anc_key, &anc_act) in &self.overrides {
            let inherited = match anc_act {
                AdoptionAction::LeaveAlone => {
                    let under_local =
                        local_rel.is_some_and(|p| is_strict_descendant_ci(p, anc_key));
                    let under_remote =
                        remote_rel.is_some_and(|p| is_strict_descendant_ci(p, anc_key));
                    let under_key = is_strict_descendant_ci(&item.item_key, anc_key);
                    if under_local || under_remote || under_key {
                        Some(if item.match_kind == AdoptionMatchKind::CloudOnly {
                            AdoptionAction::Exclude
                        } else {
                            AdoptionAction::LeaveAlone
                        })
                    } else {
                        None
                    }
                }
                AdoptionAction::Exclude => {
                    let under_remote =
                        remote_rel.is_some_and(|p| is_strict_descendant_ci(p, anc_key));
                    if under_remote && item.match_kind == AdoptionMatchKind::CloudOnly {
                        Some(AdoptionAction::Exclude)
                    } else {
                        None
                    }
                }
                AdoptionAction::DeleteLocal => {
                    let under_local =
                        local_rel.is_some_and(|p| is_strict_descendant_ci(p, anc_key));
                    if under_local && item.match_kind == AdoptionMatchKind::LocalOnly {
                        Some(AdoptionAction::DeleteLocal)
                    } else {
                        None
                    }
                }
                AdoptionAction::DeleteFromBox => {
                    let under_remote =
                        remote_rel.is_some_and(|p| is_strict_descendant_ci(p, anc_key));
                    if under_remote && item.match_kind == AdoptionMatchKind::CloudOnly {
                        Some(AdoptionAction::DeleteFromBox)
                    } else {
                        None
                    }
                }
                _ => None,
            };

            if let Some(eff) = inherited {
                let depth = anc_key.matches('/').count();
                let is_better = best.as_ref().is_none_or(|(best_d, best_k, _)| {
                    depth < *best_d || (depth == *best_d && anc_key < best_k)
                });
                if is_better {
                    best = Some((depth, anc_key.clone(), eff));
                }
            }
        }

        best.map(|(_, k, act)| (k, act))
    }

    /// Returns `Some((ancestor_folder, inherited_action))` when a non-overridden item inherits an
    /// explicit inclusion override (`UploadToBox` / `DownloadFromBox`) from a parent folder.
    pub fn inherited_inclusion_ancestor(
        &self,
        item: &AdoptionItem,
    ) -> Option<(String, AdoptionAction)> {
        let mut best: Option<(usize, String, AdoptionAction)> = None;
        for (anc_key, &anc_act) in &self.overrides {
            let matched = match (item.match_kind, anc_act) {
                (AdoptionMatchKind::LocalOnly, AdoptionAction::UploadToBox) => item
                    .local
                    .as_ref()
                    .is_some_and(|l| is_strict_descendant_ci(&l.rel_path, anc_key)),
                (AdoptionMatchKind::CloudOnly, AdoptionAction::DownloadFromBox) => item
                    .remote
                    .as_ref()
                    .is_some_and(|r| is_strict_descendant_ci(&r.rel_path, anc_key)),
                _ => false,
            };
            if matched {
                let depth = anc_key.matches('/').count();
                let is_better = best.as_ref().is_none_or(|(best_d, best_k, _)| {
                    depth > *best_d || (depth == *best_d && anc_key < best_k)
                });
                if is_better {
                    best = Some((depth, anc_key.clone(), anc_act));
                }
            }
        }
        best.map(|(_, k, act)| (k, act))
    }

    fn baseline_action_without_direct_override(&self, item: &AdoptionItem) -> AdoptionAction {
        if let Some((_, incl_act)) = self.inherited_inclusion_ancestor(item) {
            if incl_act.is_valid_for(item.match_kind) {
                return incl_act;
            }
        }
        if self.exclude_all_cloud_only && item.match_kind == AdoptionMatchKind::CloudOnly {
            return AdoptionAction::Exclude;
        }
        self.selected_preset.action_for_item(item)
    }

    pub fn effective_action(&self, item: &AdoptionItem) -> AdoptionAction {
        if let Some((_, blocked_act)) = self.inherited_blocking_ancestor(item) {
            return blocked_act;
        }
        if let Some(&ov) = self.overrides.get(&item.item_key) {
            if ov.is_valid_for(item.match_kind) {
                return ov;
            }
        }
        self.baseline_action_without_direct_override(item)
    }

    pub fn set_override(&mut self, item: &AdoptionItem, action: AdoptionAction) {
        if !action.is_valid_for(item.match_kind) {
            return;
        }
        let is_folder = item.item_type == ItemType::Folder
            || item
                .local
                .as_ref()
                .is_some_and(|l| l.item_type == ItemType::Folder);
        if is_folder {
            let pfx = item.item_key.clone();
            self.overrides
                .retain(|k, _| !is_strict_descendant_ci(k, &pfx));
        }

        let default_act = self.baseline_action_without_direct_override(item);
        if action == default_act {
            self.overrides.remove(&item.item_key);
        } else {
            self.overrides.insert(item.item_key.clone(), action);
        }
        if self.count_planned_remote_file_deletes() <= 50 {
            self.confirm_mass_remote_delete = false;
        }
    }

    pub fn is_top_folder_skipped(&self, rel_path: &str, exists_locally: bool) -> bool {
        if let Some(&ov) = self.overrides.get(rel_path) {
            return matches!(ov, AdoptionAction::LeaveAlone | AdoptionAction::Exclude);
        }
        if !exists_locally && self.exclude_all_cloud_only {
            return true;
        }
        if self.selected_preset == AdoptionPolicyPreset::CloudAuthoritative {
            if let Some(ref preview) = self.preview {
                if let Some(it) = preview.items.iter().find(|i| i.item_key == rel_path) {
                    return matches!(
                        self.effective_action(it),
                        AdoptionAction::LeaveAlone | AdoptionAction::Exclude
                    );
                }
            }
        }
        false
    }

    pub fn set_top_folder_skipped(&mut self, rel_path: &str, exists_locally: bool, skip: bool) {
        self.overrides
            .retain(|k, _| !is_strict_descendant_ci(k, rel_path));

        let skip_action = if exists_locally {
            AdoptionAction::LeaveAlone
        } else {
            AdoptionAction::Exclude
        };

        if skip {
            self.overrides.insert(rel_path.to_string(), skip_action);
        } else if !exists_locally && self.exclude_all_cloud_only {
            self.overrides
                .insert(rel_path.to_string(), AdoptionAction::DownloadFromBox);
        } else {
            let item_is_local_only = self.preview.as_ref().is_some_and(|p| {
                p.items
                    .iter()
                    .any(|i| i.item_key == rel_path && i.match_kind == AdoptionMatchKind::LocalOnly)
            });
            if item_is_local_only
                && self.selected_preset == AdoptionPolicyPreset::CloudAuthoritative
            {
                self.overrides
                    .insert(rel_path.to_string(), AdoptionAction::UploadToBox);
            } else {
                self.overrides.remove(rel_path);
            }
        }

        if self.count_planned_remote_file_deletes() <= 50 {
            self.confirm_mass_remote_delete = false;
        }
    }

    pub fn set_exclude_all_cloud_only(&mut self, exclude: bool) {
        self.exclude_all_cloud_only = exclude;
        if self.count_planned_remote_file_deletes() <= 50 {
            self.confirm_mass_remote_delete = false;
        }
    }

    pub fn apply_preset(&mut self, preset: AdoptionPolicyPreset) {
        self.selected_preset = preset;
        self.overrides.clear();
        self.confirm_mass_remote_delete = false;
    }

    pub fn build_plan(&self) -> AdoptionPlan {
        let mut plan = AdoptionPlan::new(self.selected_preset)
            .with_confirm_mass_remote_delete(self.confirm_mass_remote_delete)
            .with_exclude_all_cloud_only(self.exclude_all_cloud_only);
        for (k, v) in &self.overrides {
            plan = plan.with_override(k.clone(), *v);
        }
        plan
    }

    pub fn count_planned_remote_file_deletes(&self) -> usize {
        let Some(ref preview) = self.preview else {
            return 0;
        };
        let mut deleted_remote_folders: Vec<String> = Vec::new();
        for item in &preview.items {
            if item.match_kind == AdoptionMatchKind::CloudOnly
                && item.item_type == ItemType::Folder
                && self.effective_action(item) == AdoptionAction::DeleteFromBox
            {
                if let Some(ref r) = item.remote {
                    deleted_remote_folders.push(r.rel_path.clone());
                }
            }
        }
        let under_deleted_folder = |rel: &str| -> bool {
            deleted_remote_folders
                .iter()
                .any(|dir| rel == dir || is_strict_descendant_ci(rel, dir))
        };
        let mut count = 0usize;
        for item in &preview.items {
            if item.item_type != ItemType::File {
                continue;
            }
            let act = self.effective_action(item);
            match item.match_kind {
                AdoptionMatchKind::CloudOnly => {
                    if act == AdoptionAction::DeleteFromBox {
                        count += 1;
                    }
                }
                AdoptionMatchKind::MovedMatch
                    if act != AdoptionAction::LeaveAlone
                        && item
                            .remote
                            .as_ref()
                            .is_some_and(|r| under_deleted_folder(&r.rel_path)) =>
                {
                    count += 1;
                }
                _ => {}
            }
        }
        count
    }

    pub fn needs_mass_remote_delete_confirmation(&self) -> bool {
        self.count_planned_remote_file_deletes() > 50 && !self.confirm_mass_remote_delete
    }

    pub fn plan_summary_counts(&self) -> AdoptionPlanCounts {
        let Some(ref preview) = self.preview else {
            return AdoptionPlanCounts::default();
        };
        let mut counts = AdoptionPlanCounts {
            zero_transfer_links: preview.exact_matches_omitted,
            ..AdoptionPlanCounts::default()
        };
        let mut shown_case = 0usize;
        let mut shown_moved = 0usize;
        let mut shown_modified = 0usize;
        let mut shown_local_only = 0usize;
        let mut shown_cloud_only = 0usize;
        for item in &preview.items {
            match item.match_kind {
                AdoptionMatchKind::CaseRenameMatch => shown_case += 1,
                AdoptionMatchKind::MovedMatch => shown_moved += 1,
                AdoptionMatchKind::Modified => shown_modified += 1,
                AdoptionMatchKind::LocalOnly => shown_local_only += 1,
                AdoptionMatchKind::CloudOnly => shown_cloud_only += 1,
                AdoptionMatchKind::ExactMatch => {}
            }
            let act = self.effective_action(item);
            match (item.match_kind, act) {
                (
                    AdoptionMatchKind::ExactMatch
                    | AdoptionMatchKind::CaseRenameMatch
                    | AdoptionMatchKind::MovedMatch,
                    AdoptionAction::AdoptMatched
                    | AdoptionAction::UseCloud
                    | AdoptionAction::UseLocal,
                ) => counts.zero_transfer_links += 1,
                (AdoptionMatchKind::Modified, AdoptionAction::UseLocal)
                | (AdoptionMatchKind::LocalOnly, AdoptionAction::UploadToBox) => {
                    counts.uploads += 1;
                }
                (AdoptionMatchKind::Modified, AdoptionAction::UseCloud)
                | (AdoptionMatchKind::CloudOnly, AdoptionAction::DownloadFromBox) => {
                    counts.downloads += 1;
                }
                (_, AdoptionAction::KeepBoth) => counts.keep_both += 1,
                (_, AdoptionAction::LeaveAlone | AdoptionAction::Exclude) => {
                    counts.left_alone_or_excluded += 1;
                }
                (_, AdoptionAction::DeleteLocal) => counts.local_deletes += 1,
                (_, AdoptionAction::DeleteFromBox) => counts.remote_deletes += 1,
                _ => {}
            }
        }
        if preview.non_exact_items_omitted > 0 {
            counts.zero_transfer_links += preview
                .summary
                .case_rename_matches
                .saturating_sub(shown_case);
            counts.zero_transfer_links += preview.summary.moved_matches.saturating_sub(shown_moved);
            let omitted_local = preview
                .summary
                .local_only_items
                .saturating_sub(shown_local_only);
            match self.selected_preset {
                AdoptionPolicyPreset::CloudAuthoritative => {
                    counts.left_alone_or_excluded += omitted_local;
                }
                AdoptionPolicyPreset::SmartRecommended
                | AdoptionPolicyPreset::LocalAuthoritative
                | AdoptionPolicyPreset::SafeKeepBoth => {
                    counts.uploads += omitted_local;
                }
            }
            let omitted_cloud = preview
                .summary
                .cloud_only_items
                .saturating_sub(shown_cloud_only);
            if self.exclude_all_cloud_only {
                counts.left_alone_or_excluded += omitted_cloud;
            } else {
                counts.downloads += omitted_cloud;
            }
            let omitted_modified = preview
                .summary
                .modified_items
                .saturating_sub(shown_modified);
            match self.selected_preset {
                AdoptionPolicyPreset::CloudAuthoritative => counts.downloads += omitted_modified,
                AdoptionPolicyPreset::LocalAuthoritative => counts.uploads += omitted_modified,
                AdoptionPolicyPreset::SmartRecommended | AdoptionPolicyPreset::SafeKeepBoth => {
                    counts.keep_both += omitted_modified;
                }
            }
        }
        counts
    }
}

pub fn format_elapsed_duration(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m {:02}s", secs / 60, secs % 60)
    } else {
        format!(
            "{}h {:02}m {:02}s",
            secs / 3600,
            (secs % 3600) / 60,
            secs % 60
        )
    }
}

#[derive(Debug, Clone)]
pub struct RenameOnlineOnlyModal {
    pub root_id: i64,
    pub current_name: String,
    pub current_path: String,
    pub new_name: String,
    pub move_parent: bool,
    pub new_parent_path: String,
    pub busy: bool,
    pub last_error: Option<String>,
}

impl RenameOnlineOnlyModal {
    pub fn open(root: &RootStatusSummary) -> Self {
        let parent = Path::new(&root.effective_path)
            .parent()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        Self {
            root_id: root.id,
            current_name: root.name.clone(),
            current_path: root.effective_path.clone(),
            new_name: root.name.clone(),
            move_parent: false,
            new_parent_path: parent,
            busy: false,
            last_error: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SubtreeDirtyModal {
    pub path: String,
    pub rel_path_prefix: String,
    pub is_restore: bool,
    pub dirty_paths: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct UnsyncedHereModalState {
    pub target_dir: String,
    pub loading: bool,
    pub result: Option<UnsyncedRemoteFoldersDto>,
    pub error: Option<String>,
    pub action_in_flight_ids: HashSet<String>,
}

impl UnsyncedHereModalState {
    pub fn loading(target_dir: String) -> Self {
        Self {
            target_dir,
            loading: true,
            result: None,
            error: None,
            action_in_flight_ids: HashSet::new(),
        }
    }
}

const MAX_CLI_OUTPUT_LINES: usize = 200;

#[derive(Debug, Clone)]
pub struct SetupWizardState {
    pub step: usize,
    pub cloud_preset: BoxCloudPreset,
    pub custom_authorize_url: String,
    pub custom_token_url: String,
    pub custom_api_base_url: String,
    pub custom_upload_base_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub using_compile_time_defaults: bool,
    pub redirect_uri: String,
    pub redirect_copied: bool,
    pub port_check_status: Option<(bool, String)>,
    pub cli_bin: String,
    pub cli_probe_busy: bool,
    pub cli_version_probe: Option<Result<BoxCliVersionInfo, String>>,
    pub cli_output_lines: Vec<String>,
    pub auth_tab: AuthMethodTab,
    pub auth_busy: bool,
    pub login_in_flight: bool,
    pub auth_url_preview: Option<String>,
    pub last_auth_error: Option<String>,
    pub last_auth_hint: Option<OAuthErrorHint>,
    pub verified_user: Option<String>,
    pub verified_enterprise: Option<String>,
    pub default_root_path: String,
    pub default_root_initialized_from_sys: bool,
    pub enable_autostart: bool,
    pub enable_desktop_shortcut: bool,
    pub finishing: bool,
}

impl Default for SetupWizardState {
    fn default() -> Self {
        let std_eps = BoxCloudEndpoints::standard();
        let (client_id, client_secret, using_compile_time_defaults) =
            match resolve_compile_time_default_credentials() {
                Some((id, secret)) => (id, secret, true),
                None => (String::new(), String::new(), false),
            };
        Self {
            step: 0,
            cloud_preset: BoxCloudPreset::Standard,
            custom_authorize_url: std_eps.authorize_url,
            custom_token_url: std_eps.token_url,
            custom_api_base_url: std_eps.api_base_url,
            custom_upload_base_url: std_eps.upload_base_url,
            client_id,
            client_secret,
            using_compile_time_defaults,
            redirect_uri: DEFAULT_REDIRECT_URI.to_string(),
            redirect_copied: false,
            port_check_status: None,
            cli_bin: "box".to_string(),
            cli_probe_busy: false,
            cli_version_probe: None,
            cli_output_lines: Vec::new(),
            auth_tab: AuthMethodTab::NativeOAuth2,
            auth_busy: false,
            login_in_flight: false,
            auth_url_preview: None,
            last_auth_error: None,
            last_auth_hint: None,
            verified_user: None,
            verified_enterprise: None,
            default_root_path: String::new(),
            default_root_initialized_from_sys: false,
            enable_autostart: false,
            enable_desktop_shortcut: false,
            finishing: false,
        }
    }
}

impl SetupWizardState {
    pub fn from_paths(paths: &AppPaths) -> Self {
        let mut st = Self::default();

        if let Ok(cfg) = OAuth2ClientConfig::load(&paths.oauth_client_path()) {
            st.client_id = cfg.client_id.clone();
            st.client_secret = cfg.client_secret.clone();
            st.using_compile_time_defaults = false;
            st.redirect_uri = cfg.redirect_uri.clone();
            let eps = cfg.endpoints();
            st.cloud_preset = if cfg.cloud_preset == BoxCloudPreset::Standard {
                BoxCloudPreset::detect(&eps)
            } else {
                cfg.cloud_preset
            };
            st.custom_authorize_url = eps.authorize_url;
            st.custom_token_url = eps.token_url;
            st.custom_api_base_url = eps.api_base_url;
            st.custom_upload_base_url = eps.upload_base_url;
        }

        if let Ok(Some(mode_cfg)) = AuthModeConfig::load(&paths.auth_mode_path()) {
            if mode_cfg.mode.eq_ignore_ascii_case("cli") {
                st.auth_tab = AuthMethodTab::BoxCliBridge;
            }
            if let Some(bin) = mode_cfg.cli_bin {
                let s = bin.display().to_string();
                if !s.trim().is_empty() {
                    st.cli_bin = s;
                }
            }
            if mode_cfg.cloud_preset != BoxCloudPreset::Standard {
                st.cloud_preset = mode_cfg.cloud_preset;
            }
            if let Some(api) = mode_cfg.api_base_url.filter(|s| !s.trim().is_empty()) {
                st.custom_api_base_url = api;
            }
            if let Some(up) = mode_cfg.upload_base_url.filter(|s| !s.trim().is_empty()) {
                st.custom_upload_base_url = up;
            }
        }

        st
    }

    pub fn apply_preset_selection(&mut self, next: BoxCloudPreset) {
        if self.cloud_preset == next {
            return;
        }
        if next == BoxCloudPreset::Custom && self.cloud_preset != BoxCloudPreset::Custom {
            let seed = self.cloud_preset.endpoints();
            self.custom_authorize_url = seed.authorize_url;
            self.custom_token_url = seed.token_url;
            self.custom_api_base_url = seed.api_base_url;
            self.custom_upload_base_url = seed.upload_base_url;
        }
        self.cloud_preset = next;
    }

    pub fn effective_endpoints(&self) -> BoxCloudEndpoints {
        match self.cloud_preset {
            BoxCloudPreset::Standard | BoxCloudPreset::GovCloud => self.cloud_preset.endpoints(),
            BoxCloudPreset::Custom => BoxCloudEndpoints {
                authorize_url: self.custom_authorize_url.clone(),
                token_url: self.custom_token_url.clone(),
                api_base_url: self.custom_api_base_url.clone(),
                upload_base_url: self.custom_upload_base_url.clone(),
            }
            .normalized(),
        }
    }

    pub fn validate_custom_endpoints(&self) -> Result<(), String> {
        if self.cloud_preset != BoxCloudPreset::Custom {
            return Ok(());
        }
        let eps = self.effective_endpoints();
        let mut checks = vec![
            ("API Base URL", eps.api_base_url.as_str()),
            ("Upload Base URL", eps.upload_base_url.as_str()),
        ];
        if self.auth_tab == AuthMethodTab::NativeOAuth2 {
            checks.push(("Authorize URL", eps.authorize_url.as_str()));
            checks.push(("Token URL", eps.token_url.as_str()));
        }
        for (label, raw) in checks {
            let parsed = Url::parse(raw).map_err(|e| format!("Invalid {label} `{raw}`: {e}"))?;
            if parsed.scheme() != "https" && parsed.scheme() != "http" {
                return Err(format!(
                    "{label} `{raw}` must start with `https://` (or `http://` for local test servers)."
                ));
            }
        }
        Ok(())
    }

    pub fn sanitized_redirect_uri(&self) -> String {
        let s = sanitize_oauth_input(&self.redirect_uri);
        if s.is_empty() {
            DEFAULT_REDIRECT_URI.to_string()
        } else {
            s
        }
    }

    pub fn trim_inputs_in_place(&mut self) {
        self.client_id = sanitize_oauth_input(&self.client_id);
        self.client_secret = sanitize_oauth_input(&self.client_secret);
        self.redirect_uri = self.sanitized_redirect_uri();
        let cleaned_cli = sanitize_oauth_input(&self.cli_bin);
        self.cli_bin = if cleaned_cli.is_empty() {
            "box".to_string()
        } else {
            cleaned_cli
        };
        if self.cloud_preset == BoxCloudPreset::Custom {
            let eps = self.effective_endpoints();
            self.custom_authorize_url = eps.authorize_url;
            self.custom_token_url = eps.token_url;
            self.custom_api_base_url = eps.api_base_url;
            self.custom_upload_base_url = eps.upload_base_url;
        }
    }

    pub fn push_cli_output_line(&mut self, line: String) {
        if self.cli_output_lines.len() >= MAX_CLI_OUTPUT_LINES {
            self.cli_output_lines.remove(0);
        }
        self.cli_output_lines.push(line);
    }

    pub fn clear_auth_feedback(&mut self) {
        self.last_auth_error = None;
        self.last_auth_hint = None;
    }

    pub fn record_auth_error(&mut self, err: String) {
        self.last_auth_hint = explain_auth_error(&err, &self.redirect_uri);
        self.last_auth_error = Some(err);
    }
}

#[derive(Debug, Clone)]
pub struct HydrationUiForm {
    pub max_cache_mb_input: String,
    pub idle_evict_secs_input: String,
    pub cache_dir_input: String,
    pub limits_dirty: bool,
    pub cache_dir_dirty: bool,
}

impl HydrationUiForm {
    pub fn from_paths(paths: &AppPaths) -> Self {
        Self {
            max_cache_mb_input: (DEFAULT_HYDRATION_MAX_CACHE_BYTES / (1024 * 1024)).to_string(),
            idle_evict_secs_input: DEFAULT_HYDRATION_IDLE_EVICT_SECS.to_string(),
            cache_dir_input: paths.default_hydration_cache_dir().display().to_string(),
            limits_dirty: false,
            cache_dir_dirty: false,
        }
    }

    pub fn sync_from_dto(&mut self, dto: &HydrationStatusDto, force: bool) {
        if force || !self.limits_dirty {
            let mb = (dto.max_cache_bytes / (1024 * 1024)).max(1);
            self.max_cache_mb_input = mb.to_string();
            self.idle_evict_secs_input = dto.idle_evict_secs.to_string();
            self.limits_dirty = false;
        }
        if force || !self.cache_dir_dirty {
            self.cache_dir_input = dto.cache_dir.clone();
            self.cache_dir_dirty = false;
        }
    }

    pub fn parse_limits(&self) -> Result<(u64, u64), String> {
        let mb: u64 =
            self.max_cache_mb_input.trim().parse().map_err(|_| {
                "Max Cache Size must be a positive whole number of MiB.".to_string()
            })?;
        if mb < 16 {
            return Err("Max Cache Size must be at least 16 MiB.".to_string());
        }
        let max_bytes = mb
            .checked_mul(1024 * 1024)
            .ok_or_else(|| "Max Cache Size is too large.".to_string())?;
        let idle_secs: u64 =
            self.idle_evict_secs_input.trim().parse().map_err(|_| {
                "Idle Clean-Up Timeout must be a whole number of seconds.".to_string()
            })?;
        Ok((max_bytes, idle_secs))
    }

    pub fn set_preset_max_mb(&mut self, mb: u64) {
        self.max_cache_mb_input = mb.to_string();
        self.limits_dirty = true;
    }

    pub fn set_preset_idle_secs(&mut self, secs: u64) {
        self.idle_evict_secs_input = secs.to_string();
        self.limits_dirty = true;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IgnorePatternBuilderKind {
    #[default]
    Extension,
    FolderName,
    FileName,
    CustomGlob,
    KeepNegation,
}

impl IgnorePatternBuilderKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Extension => "File Extension",
            Self::FolderName => "Folder Name",
            Self::FileName => "Exact Filename",
            Self::CustomGlob => "Custom Wildcard",
            Self::KeepNegation => "Keep Exception (!)",
        }
    }

    pub fn hint_placeholder(self) -> &'static str {
        match self {
            Self::Extension => "e.g. pyc, tmp, or log",
            Self::FolderName => "e.g. __pycache__ or bin/Release",
            Self::FileName => "e.g. .env.local or Makefile.user",
            Self::CustomGlob => "e.g. *.ckpt or /Outputs/**/*.bin",
            Self::KeepNegation => "e.g. important.log or keep.tmp",
        }
    }
}

/// Formats a user's structured builder input into a canonical `.gitignore`-style pattern.
pub fn format_ignore_builder_pattern(
    kind: IgnorePatternBuilderKind,
    raw_input: &str,
) -> Option<String> {
    let trimmed = raw_input.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    match kind {
        IgnorePatternBuilderKind::Extension => {
            let ext = trimmed.trim_start_matches("*.").trim_start_matches('.');
            if ext.is_empty() || ext.contains('/') {
                None
            } else {
                Some(format!("*.{ext}"))
            }
        }
        IgnorePatternBuilderKind::FolderName => {
            let folder = trimmed.trim_end_matches('/');
            if folder.is_empty() {
                None
            } else {
                Some(format!("{folder}/"))
            }
        }
        IgnorePatternBuilderKind::FileName | IgnorePatternBuilderKind::CustomGlob => {
            Some(trimmed.to_string())
        }
        IgnorePatternBuilderKind::KeepNegation => {
            let body = trimmed.trim_start_matches('!');
            if body.is_empty() {
                None
            } else {
                Some(format!("!{body}"))
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct IgnoreRulesUiState {
    pub snapshot: Option<IgnoreRulesSnapshotDto>,
    pub busy: bool,
    pub load_error: Option<String>,
    pub builder_kind: IgnorePatternBuilderKind,
    pub scope_root_id: Option<i64>,
    pub pattern_input: String,
    pub last_previewed_draft: Option<(Option<i64>, String)>,
    pub draft_preview_result: Option<IgnorePathTestResultDto>,
    pub draft_preview_in_flight: bool,
    pub draft_preview_error: Option<String>,
    pub test_sample_path: String,
    pub test_is_dir: bool,
    pub test_root_id: Option<i64>,
    pub last_tested_draft: Option<(Option<i64>, Option<String>)>,
    pub last_test_result: Option<IgnorePathTestResultDto>,
    pub test_in_flight: bool,
    pub test_error: Option<String>,
    pub advisor: Option<NoisyFolderAdvisorDto>,
    pub advisor_in_flight: bool,
    pub advisor_root_id: Option<i64>,
    pub advisor_expanded: bool,
    pub scroll_to_advisor: bool,
    pub boxignore_editor_root_id: Option<i64>,
    pub boxignore_editor_text: String,
    pub boxignore_editor_dirty: bool,
}

impl IgnoreRulesUiState {
    pub fn apply_snapshot(&mut self, snap: IgnoreRulesSnapshotDto) {
        self.load_error = None;
        let has_root = |rid: i64| snap.per_root_rules.iter().any(|r| r.root_id == rid);
        if self.scope_root_id.is_some_and(|rid| !has_root(rid)) {
            self.scope_root_id = None;
        }
        if self.test_root_id.is_some_and(|rid| !has_root(rid)) {
            self.test_root_id = None;
        }
        if self.advisor_root_id.is_some_and(|rid| !has_root(rid)) {
            self.advisor_root_id = None;
        }
        if self
            .boxignore_editor_root_id
            .is_some_and(|rid| !has_root(rid))
        {
            self.boxignore_editor_root_id = None;
            self.boxignore_editor_text.clear();
            self.boxignore_editor_dirty = false;
        }
        if let Some(ed_rid) = self.boxignore_editor_root_id {
            if let Some(root_dto) = snap.per_root_rules.iter().find(|r| r.root_id == ed_rid) {
                let remote_text = root_dto.root_boxignore_content.clone().unwrap_or_default();
                if !self.boxignore_editor_dirty {
                    self.boxignore_editor_text = remote_text;
                } else if self.boxignore_editor_text == remote_text {
                    self.boxignore_editor_dirty = false;
                }
            }
        }
        self.snapshot = Some(snap);
    }

    pub fn clear_draft(&mut self) {
        self.pattern_input.clear();
        self.last_previewed_draft = None;
        self.draft_preview_result = None;
        self.draft_preview_error = None;
        self.draft_preview_in_flight = false;
    }

    pub fn formatted_draft_pattern(&self) -> Option<String> {
        format_ignore_builder_pattern(self.builder_kind, &self.pattern_input)
    }
}

const MAX_ACTION_QUEUE_HISTORY: usize = 100;

/// Canonical queue deduplication & row-lookup key for a local filesystem path.
pub fn path_action_key(path: &str) -> String {
    let trimmed = path.trim();
    let norm = if trimmed == "/" {
        "/"
    } else {
        trimmed.trim_end_matches('/')
    };
    format!("path:{norm}")
}

/// Canonical queue deduplication & row-lookup key for an unselected Box cloud folder ID.
pub fn box_action_key(box_folder_id: &str) -> String {
    format!("box:{}", box_folder_id.trim())
}

/// Converts raw daemon IPC error codes into plain-English guidance while preserving technical
/// codes when `show_technical` is enabled.
pub fn friendly_action_error(code: Option<&str>, raw_error: &str, show_technical: bool) -> String {
    let plain = match code {
        Some("sync_busy") => "Background sync was busy — click Retry once syncing settles.",
        Some("already_exists") | Some("already_online_only") => {
            "This folder is already in that sync state."
        }
        Some("not_on_box") => "Not uploaded to Box yet — wait for syncing to finish, then retry.",
        Some("fuse_unavailable") => "Online-Only requires Linux fuse3 (/dev/fuse and fusermount3).",
        Some("use_restore_local") => {
            "This subfolder is Online-Only — use Restore to Local Sync instead."
        }
        Some("already_separate_root") => "Already synced as its own folder in My Folders.",
        Some("busy") => "A file inside this folder is open for writing — close it and retry.",
        Some("dirty_local_edits") => {
            "This folder has unsynced local changes — wait for syncing to finish or resolve them first."
        }
        Some("waiting_for_drive") => {
            "The sync drive is currently unmounted — mount it first, then retry."
        }
        Some("auth_missing") => "Sign in to your Box account first.",
        _ => {
            let stripped = raw_error
                .strip_prefix('[')
                .and_then(|rest| rest.split_once("] "))
                .map(|(_, msg)| msg)
                .unwrap_or(raw_error);
            if is_daemon_socket_down_error(raw_error) {
                let msg = "Background sync service is restarting or stopped — wait a moment and try again.";
                return if show_technical {
                    format!("{msg} ({raw_error})")
                } else {
                    msg.to_string()
                };
            }
            if is_daemon_timeout_error(raw_error) {
                let msg = "Background sync service is busy finishing another task — wait a moment and try again.";
                return if show_technical {
                    format!("{msg} ({raw_error})")
                } else {
                    msg.to_string()
                };
            }
            if stripped.contains("GitHub Releases API returned HTTP 404") {
                let msg = "No public release is available on GitHub yet (the repository may be private or have no published releases).";
                return if show_technical {
                    format!("{msg} ({stripped})")
                } else {
                    msg.to_string()
                };
            }
            if (stripped.contains("GitHub Releases API returned HTTP 403")
                || stripped.contains("GitHub Releases API returned HTTP 429"))
                && stripped.to_ascii_lowercase().contains("rate limit")
            {
                let msg = "GitHub temporarily rate-limited update checks — try again later.";
                return if show_technical {
                    format!("{msg} ({stripped})")
                } else {
                    msg.to_string()
                };
            }
            if show_technical {
                return raw_error.to_string();
            }
            return stripped.to_string();
        }
    };
    if show_technical {
        format!("{plain} ({raw_error})")
    } else {
        plain.to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatusActionState {
    Queued,
    Running { detail: Option<String> },
    Succeeded { summary: String },
    NeedsDecision { reason: String },
    Cancelled,
    Failed { summary: String, raw_error: String },
}

impl StatusActionState {
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Queued | Self::Running { .. })
    }

    pub fn is_finished(&self) -> bool {
        !self.is_active()
    }
}

#[derive(Debug, Clone)]
pub struct StatusActionRecord {
    pub id: u64,
    pub target_key: String,
    pub item_label: String,
    pub action_label: String,
    pub short_working_label: String,
    pub spec: StatusActionSpec,
    pub state: StatusActionState,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ActionQueueCounts {
    pub running: usize,
    pub queued: usize,
    pub succeeded: usize,
    pub needs_decision: usize,
    pub failed: usize,
    pub cancelled: usize,
}

impl ActionQueueCounts {
    pub fn total(&self) -> usize {
        self.running
            + self.queued
            + self.succeeded
            + self.needs_decision
            + self.failed
            + self.cancelled
    }

    pub fn active(&self) -> usize {
        self.running + self.queued
    }

    pub fn completed(&self) -> usize {
        self.succeeded + self.needs_decision + self.failed + self.cancelled
    }
}

#[derive(Debug, Clone)]
pub struct StatusActionQueue {
    next_id: u64,
    pub items: Vec<StatusActionRecord>,
    pub expanded: bool,
}

impl Default for StatusActionQueue {
    fn default() -> Self {
        Self {
            next_id: 1,
            items: Vec::new(),
            expanded: false,
        }
    }
}

impl StatusActionQueue {
    /// Enqueues a status action unless an active (`Queued` or `Running`) job already targets the
    /// same `target_key`. Returns `Some(id)` when accepted, `None` when deduplicated.
    pub fn enqueue(
        &mut self,
        target_key: String,
        item_label: String,
        action_label: impl Into<String>,
        short_working_label: impl Into<String>,
        spec: StatusActionSpec,
    ) -> Option<u64> {
        if self.active_for_target(&target_key).is_some() {
            return None;
        }
        // Supersede any previous unfinished-resolution/failed/cancelled record for the same target
        // so resolving a dirty prompt or retrying clears stale warning/error counts immediately.
        self.items.retain(|r| {
            !(r.target_key == target_key
                && matches!(
                    r.state,
                    StatusActionState::NeedsDecision { .. }
                        | StatusActionState::Failed { .. }
                        | StatusActionState::Cancelled
                ))
        });
        let id = self.next_id;
        self.next_id += 1;
        self.items.push(StatusActionRecord {
            id,
            target_key,
            item_label,
            action_label: action_label.into(),
            short_working_label: short_working_label.into(),
            spec,
            state: StatusActionState::Queued,
        });
        self.trim_history();
        Some(id)
    }

    fn trim_history(&mut self) {
        while self.items.len() > MAX_ACTION_QUEUE_HISTORY {
            if let Some(pos) = self.items.iter().position(|r| r.state.is_finished()) {
                self.items.remove(pos);
            } else {
                break;
            }
        }
    }

    pub fn active_for_target(&self, target_key: &str) -> Option<&StatusActionRecord> {
        self.items
            .iter()
            .rev()
            .find(|r| r.target_key == target_key && r.state.is_active())
    }

    /// Returns the most recent record for `target_key` if (and only if) that latest record ended
    /// in `NeedsDecision` or `Failed` (cleared automatically once a newer attempt runs/succeeds).
    pub fn latest_issue_for_target(&self, target_key: &str) -> Option<&StatusActionRecord> {
        let latest = self
            .items
            .iter()
            .rev()
            .find(|r| r.target_key == target_key)?;
        match latest.state {
            StatusActionState::NeedsDecision { .. } | StatusActionState::Failed { .. } => {
                Some(latest)
            }
            _ => None,
        }
    }

    pub fn current_running(&self) -> Option<&StatusActionRecord> {
        self.items
            .iter()
            .find(|r| matches!(r.state, StatusActionState::Running { .. }))
    }

    pub fn has_active(&self) -> bool {
        self.items.iter().any(|r| r.state.is_active())
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn counts(&self) -> ActionQueueCounts {
        let mut c = ActionQueueCounts::default();
        for item in &self.items {
            match item.state {
                StatusActionState::Queued => c.queued += 1,
                StatusActionState::Running { .. } => c.running += 1,
                StatusActionState::Succeeded { .. } => c.succeeded += 1,
                StatusActionState::NeedsDecision { .. } => c.needs_decision += 1,
                StatusActionState::Failed { .. } => c.failed += 1,
                StatusActionState::Cancelled => c.cancelled += 1,
            }
        }
        c
    }

    pub fn mark_started(&mut self, id: u64) {
        if let Some(rec) = self.items.iter_mut().find(|r| r.id == id) {
            if matches!(rec.state, StatusActionState::Queued) {
                rec.state = StatusActionState::Running { detail: None };
            }
        }
    }

    pub fn mark_progress(&mut self, id: u64, detail: String) {
        if let Some(rec) = self.items.iter_mut().find(|r| r.id == id) {
            if rec.state.is_active() {
                rec.state = StatusActionState::Running {
                    detail: Some(detail),
                };
            }
        }
    }

    pub fn mark_succeeded(&mut self, id: u64, summary: String) {
        if let Some(rec) = self.items.iter_mut().find(|r| r.id == id) {
            rec.state = StatusActionState::Succeeded { summary };
        }
    }

    pub fn mark_needs_decision(&mut self, id: u64, reason: String) {
        if let Some(rec) = self.items.iter_mut().find(|r| r.id == id) {
            rec.state = StatusActionState::NeedsDecision { reason };
            self.expanded = true;
        }
    }

    pub fn mark_failed(&mut self, id: u64, summary: String, raw_error: String) {
        if let Some(rec) = self.items.iter_mut().find(|r| r.id == id) {
            rec.state = StatusActionState::Failed { summary, raw_error };
            self.expanded = true;
        }
    }

    pub fn mark_cancelled(&mut self, id: u64) {
        if let Some(rec) = self.items.iter_mut().find(|r| r.id == id) {
            if rec.state.is_active() {
                rec.state = StatusActionState::Cancelled;
            }
        }
    }

    /// Cancels a single still-`Queued` record immediately. Returns `true` if cancelled.
    pub fn cancel_queued(&mut self, id: u64) -> bool {
        if let Some(rec) = self.items.iter_mut().find(|r| r.id == id) {
            if matches!(rec.state, StatusActionState::Queued) {
                rec.state = StatusActionState::Cancelled;
                return true;
            }
        }
        false
    }

    /// Cancels all still-`Queued` items and returns their IDs so the caller notifies `IpcBridge`.
    pub fn cancel_all_queued(&mut self) -> Vec<u64> {
        let mut ids = Vec::new();
        for rec in &mut self.items {
            if matches!(rec.state, StatusActionState::Queued) {
                rec.state = StatusActionState::Cancelled;
                ids.push(rec.id);
            }
        }
        ids
    }

    /// Re-enqueues a single `Failed` or `Cancelled` item, removing the superseded entry.
    pub fn retry_item(&mut self, id: u64) -> Option<(u64, StatusActionSpec)> {
        let idx = self.items.iter().position(|r| {
            r.id == id
                && matches!(
                    r.state,
                    StatusActionState::Failed { .. } | StatusActionState::Cancelled
                )
        })?;
        let target_key = self.items[idx].target_key.clone();
        if self.active_for_target(&target_key).is_some() {
            return None;
        }
        let old = self.items.remove(idx);
        let spec_for_bridge = old.spec.clone();
        let new_id = self.enqueue(
            old.target_key,
            old.item_label,
            old.action_label,
            old.short_working_label,
            old.spec,
        )?;
        Some((new_id, spec_for_bridge))
    }

    /// Re-enqueues all `Failed` items in original order.
    pub fn retry_all_failed(&mut self) -> Vec<(u64, StatusActionSpec)> {
        let failed_ids: Vec<u64> = self
            .items
            .iter()
            .filter(|r| matches!(r.state, StatusActionState::Failed { .. }))
            .map(|r| r.id)
            .collect();
        let mut scheduled = Vec::new();
        for fid in failed_ids {
            if let Some(pair) = self.retry_item(fid) {
                scheduled.push(pair);
            }
        }
        scheduled
    }

    /// Clears all completed (`Succeeded`, `NeedsDecision`, `Failed`, `Cancelled`) entries while
    /// keeping any currently `Queued` or `Running` operations intact.
    pub fn clear_finished(&mut self) {
        self.items.retain(|r| r.state.is_active());
        if self.items.is_empty() {
            self.expanded = false;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AlertTransportUiTab {
    #[default]
    Smtp,
    HttpApi,
    Sendmail,
}

#[derive(Debug, Clone)]
pub struct AlertEmailUiState {
    pub status: Option<AlertEmailStatusDto>,
    pub incidents: Vec<AlertIncidentDto>,
    pub loading: bool,
    pub loaded_once: bool,
    pub busy: bool,
    pub expanded_in_setup: bool,
    pub form_initialized: bool,
    pub enabled: bool,
    pub recipients_input: String,
    pub from_address_input: String,
    pub from_name_input: String,
    pub transport_tab: AlertTransportUiTab,
    pub smtp_preset: SmtpProviderPreset,
    pub smtp_host: String,
    pub smtp_port: String,
    pub smtp_security: SmtpSecurityMode,
    pub smtp_username: String,
    pub smtp_password: String,
    pub http_provider: HttpEmailProvider,
    pub http_endpoint_url: String,
    pub http_api_key: String,
    pub http_auth_header_name: String,
    pub http_auth_header_value: String,
    pub sendmail_binary_path: String,
    pub reminder_hours_input: String,
    pub digest_hour_input: String,
    pub send_resolved_emails: bool,
    pub weekly_report_enabled: bool,
    pub weekly_report_weekday: ReportWeekday,
    pub weekly_report_time_input: String,
    pub verify_code_input: String,
    pub feedback: Option<(bool, String)>,
}

impl Default for AlertEmailUiState {
    fn default() -> Self {
        let (def_host, def_port, def_sec) = SmtpProviderPreset::Gmail.default_host_port_security();
        Self {
            status: None,
            incidents: Vec::new(),
            loading: false,
            loaded_once: false,
            busy: false,
            expanded_in_setup: false,
            form_initialized: false,
            enabled: true,
            recipients_input: String::new(),
            from_address_input: String::new(),
            from_name_input: "OpenBoxSync Alerts".to_string(),
            transport_tab: AlertTransportUiTab::Smtp,
            smtp_preset: SmtpProviderPreset::Gmail,
            smtp_host: def_host.to_string(),
            smtp_port: def_port.to_string(),
            smtp_security: def_sec,
            smtp_username: String::new(),
            smtp_password: String::new(),
            http_provider: HttpEmailProvider::Resend,
            http_endpoint_url: String::new(),
            http_api_key: String::new(),
            http_auth_header_name: String::new(),
            http_auth_header_value: String::new(),
            sendmail_binary_path: String::new(),
            reminder_hours_input: "24".to_string(),
            digest_hour_input: String::new(),
            send_resolved_emails: true,
            weekly_report_enabled: true,
            weekly_report_weekday: ReportWeekday::Monday,
            weekly_report_time_input: "07:00".to_string(),
            verify_code_input: String::new(),
            feedback: None,
        }
    }
}

impl AlertEmailUiState {
    pub fn apply_loaded_status(&mut self, dto: AlertEmailStatusDto, force_sync_form: bool) {
        let should_fill = force_sync_form || !self.form_initialized;
        if should_fill {
            self.form_initialized = true;
            if dto.configured {
                self.enabled = dto.enabled;
                self.recipients_input = dto.recipients.join(", ");
                self.from_address_input = dto.from_address.clone().unwrap_or_default();
                self.from_name_input = dto
                    .from_name
                    .clone()
                    .unwrap_or_else(|| "OpenBoxSync Alerts".to_string());
                match dto.transport_kind.as_deref() {
                    Some("http_api") => {
                        self.transport_tab = AlertTransportUiTab::HttpApi;
                        if let Some(p) = dto.http_provider {
                            self.http_provider = p;
                        }
                        self.http_endpoint_url = dto.http_endpoint_url.clone().unwrap_or_default();
                        self.http_auth_header_name =
                            dto.http_auth_header_name.clone().unwrap_or_default();
                    }
                    Some("sendmail") => {
                        self.transport_tab = AlertTransportUiTab::Sendmail;
                        self.sendmail_binary_path =
                            dto.sendmail_binary_path.clone().unwrap_or_default();
                    }
                    _ => {
                        self.transport_tab = AlertTransportUiTab::Smtp;
                        if let Some(p) = dto.smtp_preset {
                            self.smtp_preset = p;
                        }
                        if let Some(ref h) = dto.smtp_host {
                            self.smtp_host = h.clone();
                        }
                        if let Some(port) = dto.smtp_port {
                            self.smtp_port = port.to_string();
                        }
                        if let Some(sec) = dto.smtp_security {
                            self.smtp_security = sec;
                        }
                        self.smtp_username = dto.smtp_username.clone().unwrap_or_default();
                    }
                }
                let hours = (dto.reminder_interval_secs / 3600).max(1);
                self.reminder_hours_input = hours.to_string();
                self.digest_hour_input = dto
                    .preferred_digest_hour_local
                    .map(|h| h.to_string())
                    .unwrap_or_default();
                self.send_resolved_emails = dto.send_resolved_emails;
                self.weekly_report_enabled = dto.weekly_report.enabled;
                self.weekly_report_weekday = dto.weekly_report.weekday;
                self.weekly_report_time_input = dto.weekly_report.format_time_hm();
            } else if self.recipients_input.trim().is_empty() {
                if let Some(ref suggested) = dto.suggested_recipient_email {
                    self.recipients_input = suggested.clone();
                    if self.from_address_input.trim().is_empty() {
                        self.from_address_input = suggested.clone();
                    }
                    if self.smtp_username.trim().is_empty() {
                        self.smtp_username = suggested.clone();
                    }
                }
            }
        }
        self.status = Some(dto);
    }

    pub fn apply_smtp_preset(&mut self, preset: SmtpProviderPreset) {
        self.smtp_preset = preset;
        let (host, port, sec) = preset.default_host_port_security();
        if !host.is_empty() {
            self.smtp_host = host.to_string();
        }
        self.smtp_port = port.to_string();
        self.smtp_security = sec;
        if preset == SmtpProviderPreset::LocalRelay {
            self.smtp_username.clear();
            self.smtp_password.clear();
        }
    }

    pub fn build_weekly_report_schedule(&self) -> Result<WeeklyReportSchedule, String> {
        let (hour, minute) =
            parse_report_time_hm(&self.weekly_report_time_input).map_err(|e| e.to_string())?;
        Ok(WeeklyReportSchedule {
            enabled: self.weekly_report_enabled,
            weekday: self.weekly_report_weekday,
            hour,
            minute,
        })
    }

    pub fn build_configure_request(&self) -> Result<AlertEmailConfigureRequest, String> {
        let recipients: Vec<String> = self
            .recipients_input
            .split([',', ';', '\n'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        if recipients.is_empty() {
            return Err("Enter at least one recipient email address.".to_string());
        }
        let from_address = if self.from_address_input.trim().is_empty() {
            if !self.smtp_username.trim().is_empty() && self.smtp_username.contains('@') {
                self.smtp_username.trim().to_string()
            } else {
                recipients[0].clone()
            }
        } else {
            self.from_address_input.trim().to_string()
        };
        let reminder_hours = self
            .reminder_hours_input
            .trim()
            .parse::<u64>()
            .unwrap_or(24)
            .clamp(1, 168);
        let reminder_interval_secs = reminder_hours
            .checked_mul(3600)
            .unwrap_or(DEFAULT_ALERT_REMINDER_INTERVAL_SECS);
        let preferred_digest_hour_local = if self.digest_hour_input.trim().is_empty() {
            None
        } else {
            let h =
                self.digest_hour_input.trim().parse::<u8>().map_err(|_| {
                    "Preferred local digest hour must be a number 0..23.".to_string()
                })?;
            if h > 23 {
                return Err("Preferred local digest hour must be between 0 and 23.".to_string());
            }
            Some(h)
        };

        let transport = match self.transport_tab {
            AlertTransportUiTab::Smtp => {
                let port = self.smtp_port.trim().parse::<u16>().map_err(|_| {
                    "Enter a valid SMTP port (for example 465, 587, or 25).".to_string()
                })?;
                AlertTransportConfig::Smtp(SmtpConfig {
                    host: self.smtp_host.trim().to_string(),
                    port,
                    security: self.smtp_security,
                    preset: self.smtp_preset,
                    username: (!self.smtp_username.trim().is_empty())
                        .then(|| self.smtp_username.trim().to_string()),
                    password: (!self.smtp_password.is_empty()).then(|| self.smtp_password.clone()),
                })
            }
            AlertTransportUiTab::HttpApi => AlertTransportConfig::HttpApi(HttpEmailConfig {
                provider: self.http_provider,
                endpoint_url: (!self.http_endpoint_url.trim().is_empty())
                    .then(|| self.http_endpoint_url.trim().to_string()),
                api_key: (!self.http_api_key.trim().is_empty())
                    .then(|| self.http_api_key.trim().to_string()),
                auth_header_name: (!self.http_auth_header_name.trim().is_empty())
                    .then(|| self.http_auth_header_name.trim().to_string()),
                auth_header_value: (!self.http_auth_header_value.is_empty())
                    .then(|| self.http_auth_header_value.clone()),
            }),
            AlertTransportUiTab::Sendmail => AlertTransportConfig::Sendmail(SendmailConfig {
                binary_path: (!self.sendmail_binary_path.trim().is_empty())
                    .then(|| self.sendmail_binary_path.trim().to_string()),
            }),
        };

        let weekly_report = self.build_weekly_report_schedule()?;

        Ok(AlertEmailConfigureRequest {
            enabled: self.enabled,
            recipients,
            from_address,
            from_name: (!self.from_name_input.trim().is_empty())
                .then(|| self.from_name_input.trim().to_string()),
            transport,
            reminder_interval_secs,
            preferred_digest_hour_local,
            send_resolved_emails: self.send_resolved_emails,
            weekly_report: Some(weekly_report),
        })
    }
}

/// UI state for Settings → Export / Import Profile & Export Diagnostic Report cards.
#[derive(Debug, Clone)]
pub struct OpsToolsUiState {
    pub profile_export_path: String,
    pub profile_import_path: String,
    pub profile_import_include_roots: bool,
    pub profile_busy: bool,
    pub profile_dry_run_preview: Option<(String, AppConfigSnapshot, ConfigImportDryRunReport)>,
    pub profile_feedback: Option<(bool, String)>,
    pub diag_export_path: String,
    pub diag_include_perf: bool,
    pub diag_busy: bool,
    pub diag_feedback: Option<(bool, String)>,
}

impl OpsToolsUiState {
    pub fn with_default_dir(base_dir: Option<&Path>) -> Self {
        let dir = base_dir
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let default_profile = dir.join("openboxsync-profile.json").display().to_string();
        let default_diag = dir
            .join("openboxsync-diagnostics.zip")
            .display()
            .to_string();
        Self {
            profile_export_path: default_profile.clone(),
            profile_import_path: default_profile,
            profile_import_include_roots: true,
            profile_busy: false,
            profile_dry_run_preview: None,
            profile_feedback: None,
            diag_export_path: default_diag,
            diag_include_perf: false,
            diag_busy: false,
            diag_feedback: None,
        }
    }
}

/// UI state for the Speed, Schedules & Power settings card.
#[derive(Debug, Clone)]
pub struct TransferPacingUiState {
    pub initialized: bool,
    pub dirty: bool,
    pub busy: bool,
    pub base_upload_kbps_input: String,
    pub base_download_kbps_input: String,
    pub policy: AdaptivePacingPolicy,
    pub metered_up_input: String,
    pub metered_down_input: String,
    pub on_battery_up_input: String,
    pub on_battery_down_input: String,
    pub low_battery_pct_input: String,
    pub low_battery_up_input: String,
    pub low_battery_down_input: String,
    pub new_rule_label: String,
    pub new_rule_days: ScheduleDays,
    pub new_rule_start: String,
    pub new_rule_end: String,
    pub new_rule_up_kbps: String,
    pub new_rule_down_kbps: String,
    pub new_rule_pause: bool,
    pub feedback: Option<(bool, String)>,
}

impl Default for TransferPacingUiState {
    fn default() -> Self {
        Self {
            initialized: false,
            dirty: false,
            busy: false,
            base_upload_kbps_input: "0".to_string(),
            base_download_kbps_input: "0".to_string(),
            policy: AdaptivePacingPolicy::default(),
            metered_up_input: DEFAULT_METERED_UPLOAD_KBPS.to_string(),
            metered_down_input: DEFAULT_METERED_DOWNLOAD_KBPS.to_string(),
            on_battery_up_input: DEFAULT_ON_BATTERY_UPLOAD_KBPS.to_string(),
            on_battery_down_input: DEFAULT_ON_BATTERY_DOWNLOAD_KBPS.to_string(),
            low_battery_pct_input: DEFAULT_LOW_BATTERY_THRESHOLD_PCT.to_string(),
            low_battery_up_input: DEFAULT_LOW_BATTERY_UPLOAD_KBPS.to_string(),
            low_battery_down_input: DEFAULT_LOW_BATTERY_DOWNLOAD_KBPS.to_string(),
            new_rule_label: String::new(),
            new_rule_days: ScheduleDays::Weekdays,
            new_rule_start: "08:00".to_string(),
            new_rule_end: "18:00".to_string(),
            new_rule_up_kbps: "500".to_string(),
            new_rule_down_kbps: "1000".to_string(),
            new_rule_pause: false,
            feedback: None,
        }
    }
}

impl TransferPacingUiState {
    /// Syncs form inputs from a live [`TransferSettingsDto`] without clobbering unsaved user
    /// edits unless `force` is `true` (e.g. Discard Changes or post-save confirmation).
    pub fn sync_from_dto(&mut self, dto: &TransferSettingsDto, force: bool) {
        if self.initialized && !force && (self.dirty || self.busy) {
            return;
        }
        self.initialized = true;
        self.dirty = false;
        self.base_upload_kbps_input = dto.max_upload_kbps.to_string();
        self.base_download_kbps_input = dto.max_download_kbps.to_string();
        self.policy = dto.pacing.clone();
        self.metered_up_input = dto.pacing.metered_upload_kbps.to_string();
        self.metered_down_input = dto.pacing.metered_download_kbps.to_string();
        self.on_battery_up_input = dto.pacing.on_battery_upload_kbps.to_string();
        self.on_battery_down_input = dto.pacing.on_battery_download_kbps.to_string();
        self.low_battery_pct_input = dto.pacing.low_battery_threshold_pct.to_string();
        self.low_battery_up_input = dto.pacing.low_battery_upload_kbps.to_string();
        self.low_battery_down_input = dto.pacing.low_battery_download_kbps.to_string();
    }

    pub fn add_work_hours_preset(&mut self) {
        if self.policy.schedule_rules.len() >= MAX_BANDWIDTH_SCHEDULE_RULES {
            self.feedback = Some((
                false,
                format!("You can add up to {MAX_BANDWIDTH_SCHEDULE_RULES} schedule windows."),
            ));
            return;
        }
        self.policy
            .schedule_rules
            .push(BandwidthScheduleRule::preset_work_hours(500, 1000));
        self.policy.schedule_enabled = true;
        self.dirty = true;
        self.feedback = None;
    }

    pub fn add_overnight_unlimited_preset(&mut self) {
        if self.policy.schedule_rules.len() >= MAX_BANDWIDTH_SCHEDULE_RULES {
            self.feedback = Some((
                false,
                format!("You can add up to {MAX_BANDWIDTH_SCHEDULE_RULES} schedule windows."),
            ));
            return;
        }
        self.policy
            .schedule_rules
            .push(BandwidthScheduleRule::preset_overnight_unlimited());
        self.policy.schedule_enabled = true;
        self.dirty = true;
        self.feedback = None;
    }

    pub fn remove_schedule_rule(&mut self, idx: usize) {
        if idx < self.policy.schedule_rules.len() {
            self.policy.schedule_rules.remove(idx);
            self.dirty = true;
        }
    }

    pub fn add_draft_schedule_rule(&mut self) -> Result<(), String> {
        if self.policy.schedule_rules.len() >= MAX_BANDWIDTH_SCHEDULE_RULES {
            return Err(format!(
                "You can add at most {MAX_BANDWIDTH_SCHEDULE_RULES} schedule windows."
            ));
        }
        let start_minute = parse_hhmm_minute(&self.new_rule_start, false)?;
        let end_minute = parse_hhmm_minute(&self.new_rule_end, true)?;
        let (max_upload_kbps, max_download_kbps) = if self.new_rule_pause {
            (0, 0)
        } else {
            let up = parse_u64_kbps(&self.new_rule_up_kbps, "Schedule upload limit")?;
            let down = parse_u64_kbps(&self.new_rule_down_kbps, "Schedule download limit")?;
            (up, down)
        };
        let rule = BandwidthScheduleRule {
            label: self.new_rule_label.trim().to_string(),
            enabled: true,
            days: self.new_rule_days,
            start_minute,
            end_minute,
            max_upload_kbps,
            max_download_kbps,
            pause_sync: self.new_rule_pause,
        };
        rule.validate()?;
        self.policy.schedule_rules.push(rule);
        self.policy.schedule_enabled = true;
        self.new_rule_label.clear();
        self.dirty = true;
        Ok(())
    }

    pub fn build_update_payload(&self) -> Result<(u64, u64, AdaptivePacingPolicy), String> {
        let base_up = parse_u64_kbps(&self.base_upload_kbps_input, "Default upload limit")?;
        let base_down = parse_u64_kbps(&self.base_download_kbps_input, "Default download limit")?;
        let metered_up = parse_u64_kbps(&self.metered_up_input, "Metered upload limit")?;
        let metered_down = parse_u64_kbps(&self.metered_down_input, "Metered download limit")?;
        let on_bat_up = parse_u64_kbps(&self.on_battery_up_input, "On-battery upload limit")?;
        let on_bat_down = parse_u64_kbps(&self.on_battery_down_input, "On-battery download limit")?;
        let low_bat_up = parse_u64_kbps(&self.low_battery_up_input, "Low-battery upload limit")?;
        let low_bat_down =
            parse_u64_kbps(&self.low_battery_down_input, "Low-battery download limit")?;

        let bat_pct_trimmed = self.low_battery_pct_input.trim();
        let bat_pct: u8 = bat_pct_trimmed.parse().map_err(|_| {
            format!(
                "Battery threshold must be a whole number between {MIN_LOW_BATTERY_THRESHOLD_PCT} and {MAX_LOW_BATTERY_THRESHOLD_PCT}."
            )
        })?;
        if !(MIN_LOW_BATTERY_THRESHOLD_PCT..=MAX_LOW_BATTERY_THRESHOLD_PCT).contains(&bat_pct) {
            return Err(format!(
                "Battery threshold must be between {MIN_LOW_BATTERY_THRESHOLD_PCT}% and {MAX_LOW_BATTERY_THRESHOLD_PCT}%."
            ));
        }

        let mut pol = self.policy.clone();
        pol.metered_upload_kbps = metered_up;
        pol.metered_download_kbps = metered_down;
        pol.on_battery_upload_kbps = on_bat_up;
        pol.on_battery_download_kbps = on_bat_down;
        pol.low_battery_threshold_pct = bat_pct;
        pol.low_battery_upload_kbps = low_bat_up;
        pol.low_battery_download_kbps = low_bat_down;
        let normalized = pol.normalized()?;
        Ok((base_up, base_down, normalized))
    }
}

fn parse_u64_kbps(raw: &str, field_name: &str) -> Result<u64, String> {
    let t = raw.trim();
    if t.is_empty() {
        return Ok(0);
    }
    t.parse::<u64>()
        .map_err(|_| format!("{field_name} must be a whole number in KiB/s (0 for unlimited)."))
}

/// UI state for the upgraded searchable Activity & Errors dashboard.
#[derive(Debug, Clone, Default)]
pub struct ActivityDashboardUiState {
    pub filter: ActivityHistoryFilter,
    pub search: String,
    pub snapshot: Option<ActivityHistorySnapshotDto>,
    pub loading: bool,
    pub loaded_once: bool,
    pub retrying: bool,
    pub feedback: Option<(bool, String)>,
    pub last_queried_filter: ActivityHistoryFilter,
    pub last_queried_search: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum PathValidationCacheKey {
    HydrationCache {
        candidate: String,
    },
    NotInStateRoot {
        candidate: String,
    },
    SyncPathForMode {
        candidate: String,
        sync_mode: u8,
        self_root_id: Option<i64>,
        self_box_folder_id: Option<String>,
    },
}

const PATH_VALIDATION_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(5);
const PATH_VALIDATION_CACHE_MAX_ENTRIES: usize = 64;

#[derive(Debug, Default)]
pub struct PathValidationCache {
    roots_fingerprint: u64,
    entries: HashMap<PathValidationCacheKey, (std::time::Instant, Result<(), String>)>,
}

impl PathValidationCache {
    fn sync_roots_fingerprint(&mut self, fingerprint: u64) {
        if self.roots_fingerprint != fingerprint {
            self.roots_fingerprint = fingerprint;
            self.entries.clear();
        }
    }

    fn get_or_compute<F>(&mut self, key: PathValidationCacheKey, compute: F) -> Result<(), String>
    where
        F: FnOnce() -> Result<(), String>,
    {
        let now = std::time::Instant::now();
        if let Some((cached_at, res)) = self.entries.get(&key) {
            if now.duration_since(*cached_at) < PATH_VALIDATION_CACHE_TTL {
                return res.clone();
            }
        }
        let computed = compute();
        if self.entries.len() >= PATH_VALIDATION_CACHE_MAX_ENTRIES {
            self.entries
                .retain(|_, (ts, _)| now.duration_since(*ts) < PATH_VALIDATION_CACHE_TTL);
            if self.entries.len() >= PATH_VALIDATION_CACHE_MAX_ENTRIES {
                self.entries.clear();
            }
        }
        self.entries.insert(key, (now, computed.clone()));
        computed
    }
}

pub(crate) fn compute_roots_validation_fingerprint(roots: &[RootStatusSummary]) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    roots.len().hash(&mut hasher);
    for r in roots {
        r.id.hash(&mut hasher);
        (r.sync_mode as u8).hash(&mut hasher);
        r.box_folder_id.hash(&mut hasher);
        r.effective_path.hash(&mut hasher);
    }
    hasher.finish()
}

/// Cached top-level vs nested carved-out `OnlineOnly` root relationships keyed by the
/// roots validation fingerprint so steady-state egui frames never invoke
/// `/proc/self/mountinfo` or `fs::canonicalize()`.
#[derive(Debug, Default, Clone)]
pub struct RootNestingCache {
    fingerprint: Option<u64>,
    pub enclosing_disk_root_by_child_id: HashMap<i64, i64>,
    pub top_level_root_ids: Vec<i64>,
    pub child_online_only_ids_by_parent: HashMap<i64, Vec<i64>>,
    #[cfg(test)]
    pub recompute_count: usize,
}

impl RootNestingCache {
    pub fn ensure_fresh(&mut self, roots: &[RootStatusSummary]) {
        let fp = compute_roots_validation_fingerprint(roots);
        if self.fingerprint == Some(fp) {
            return;
        }
        self.fingerprint = Some(fp);
        self.enclosing_disk_root_by_child_id.clear();
        self.top_level_root_ids.clear();
        self.child_online_only_ids_by_parent.clear();
        #[cfg(test)]
        {
            self.recompute_count += 1;
        }

        let fuse_mounts_cell = OnceCell::new();
        for root in roots {
            if let Some(parent) =
                find_enclosing_disk_root_summary_with_lazy_mounts(roots, root, &fuse_mounts_cell)
            {
                self.enclosing_disk_root_by_child_id
                    .insert(root.id, parent.id);
                self.child_online_only_ids_by_parent
                    .entry(parent.id)
                    .or_default()
                    .push(root.id);
            } else {
                self.top_level_root_ids.push(root.id);
            }
        }

        let by_id: HashMap<i64, &str> = roots
            .iter()
            .map(|r| (r.id, r.effective_path.as_str()))
            .collect();
        for children in self.child_online_only_ids_by_parent.values_mut() {
            children.sort_by(|a, b| {
                let pa = by_id.get(a).copied().unwrap_or_default();
                let pb = by_id.get(b).copied().unwrap_or_default();
                pa.cmp(pb)
            });
        }
    }

    fn matches_roots(&self, roots: &[RootStatusSummary]) -> bool {
        self.fingerprint == Some(compute_roots_validation_fingerprint(roots))
    }
}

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
    pub path_badges: HashMap<String, PathBadgeEntry>,
    pub conflicts: Vec<ConflictSummary>,
    pub activity: Vec<ActivityEntry>,
    pub folder_cache: FolderNodeCache,
    pub expanded_folders: HashSet<String>,
    pub expanded_mount_points: HashSet<i64>,
    pub mount_points_auto_expanded: bool,
    pub mount_tree_filters: HashMap<i64, MountTreeFilter>,
    pub mount_tree_searches: HashMap<i64, String>,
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

/// Returns `true` when `err` indicates an IPC timeout (meaning the daemon socket IS alive,
/// just busy running a heavy operation).
pub fn is_daemon_timeout_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("ipc request timed out") || lower.contains("timed out")
}

/// Returns `true` when `err` indicates that the local OpenBoxSync daemon IPC socket is
/// genuinely stopped or unreachable (excluding timeouts where the daemon is alive and busy).
pub fn is_daemon_socket_down_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("daemon socket not available")
        || lower.contains("no such file or directory")
        || lower.contains("system cannot find the file")
        || lower.contains("connection refused")
        || lower.contains("daemon closed ipc connection")
        || lower.contains("broken pipe")
}

/// Returns `true` when `err` indicates that the local OpenBoxSync daemon IPC socket is
/// unreachable, busy/timing out on a background poll, or still starting up (rather than an
/// application-level daemon validation error).
pub fn is_daemon_unreachable_error(err: &str) -> bool {
    is_daemon_socket_down_error(err) || is_daemon_timeout_error(err)
}

impl UiAppState {
    pub fn new(paths: AppPaths, initial_tab: ActiveTab) -> Self {
        let mut expanded = HashSet::new();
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
            path_badges: HashMap::new(),
            conflicts: Vec::new(),
            activity: Vec::new(),
            folder_cache: FolderNodeCache::default(),
            expanded_folders: expanded,
            expanded_mount_points: HashSet::new(),
            mount_points_auto_expanded: false,
            mount_tree_filters: HashMap::new(),
            mount_tree_searches: HashMap::new(),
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

/// Expands leading `"~"` or `"~/..."` (and `"~\\..."`) against the real OS user home directory
/// (never `.AppImage.home`) so user-typed paths resolve cleanly before validation and IPC calls.
pub fn expand_tilde_ui_path(raw: &str, real_home: Option<&Path>) -> String {
    let trimmed = raw.trim();
    if trimmed == "~" {
        if let Some(home) = real_home {
            return home.display().to_string();
        }
    } else if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
    {
        if let Some(home) = real_home {
            let clean = rest.trim_start_matches(['/', '\\']);
            return if clean.is_empty() {
                home.display().to_string()
            } else {
                home.join(clean).display().to_string()
            };
        }
    }
    trimmed.to_string()
}

pub fn expand_tilde_ui_path_default(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed == "~" || trimmed.starts_with("~/") || trimmed.starts_with("~\\") {
        let home = openboxsync_core::paths::RealUserHome::resolve().ok();
        return expand_tilde_ui_path(trimmed, home.as_ref().map(|h| h.path()));
    }
    trimmed.to_string()
}

pub fn format_bytes(bytes: i64) -> String {
    if bytes < 0 {
        return "0 B".to_string();
    }
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut val = bytes as f64;
    let mut idx = 0usize;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{val:.2} {}", UNITS[idx])
    }
}

pub fn validate_sync_path_not_in_state_root(
    candidate: &str,
    state_root: &Path,
) -> Result<(), String> {
    let expanded = expand_tilde_ui_path_default(candidate);
    let trimmed = expanded.trim();
    if trimmed.is_empty() {
        return Err("Folder path cannot be empty.".to_string());
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() {
        #[cfg(windows)]
        return Err("Please provide an absolute path (e.g. C:\\Users\\user\\Box).".to_string());
        #[cfg(not(windows))]
        return Err("Please provide an absolute Linux path (e.g. /home/user/Box).".to_string());
    }
    if is_path_inside(path, state_root) {
        return Err(format!(
            "Sync data must NOT be placed inside the portable state directory ({}).",
            state_root.display()
        ));
    }
    Ok(())
}

/// Validates a user-selected `OnlineOnly` hydration cache directory in UI:
/// permits `<state_root>/hydration-cache` (portable default), while forbidding `<state_root>` itself,
/// reserved `<state_root>/{auth,logs,tmp,state.sqlite,run.sock}`, and any configured sync root.
pub fn validate_hydration_cache_ui_path(
    candidate: &str,
    paths: &AppPaths,
    roots: &[RootStatusSummary],
) -> Result<(), String> {
    let expanded = expand_tilde_ui_path_default(candidate);
    let trimmed = expanded.trim();
    if trimmed.is_empty() {
        return Err("Cache folder path cannot be empty.".to_string());
    }
    let cand = Path::new(trimmed);
    if !cand.is_absolute() {
        #[cfg(windows)]
        return Err("Please provide an absolute path.".to_string());
        #[cfg(not(windows))]
        return Err("Please provide an absolute Linux path.".to_string());
    }
    // Snapshot active FUSE mounts and canonicalize `cand` ONCE for the whole validation pass
    // instead of re-reading `/proc/self/mountinfo` 4x per root.
    let fuse_mounts = active_openboxsync_fuse_mounts();
    let lex_cand = normalize_lexical_path(cand);
    let res_cand = resolve_existing_prefix_with_fuse_mounts(cand, &fuse_mounts);

    let state_root = paths.root();
    if cand == state_root || is_path_inside_with_fuse_mounts(state_root, cand, &fuse_mounts) {
        return Err(format!(
            "Cache path cannot be or enclose the state directory ({}) itself (use `{}` instead).",
            state_root.display(),
            paths.default_hydration_cache_dir().display()
        ));
    }
    for reserved in [
        paths.auth_dir(),
        paths.logs_dir(),
        paths.tmp_dir(),
        paths.db_path(),
        paths.socket_path(),
    ] {
        let lex_res = normalize_lexical_path(&reserved);
        if lex_cand == lex_res
            || lex_cand.starts_with(&lex_res)
            || lex_res.starts_with(&lex_cand)
            || paths_overlap_resolved(
                &lex_cand,
                &res_cand,
                &lex_res,
                &resolve_existing_prefix_with_fuse_mounts(&reserved, &fuse_mounts),
            )
        {
            return Err(format!(
                "Cache path cannot overlap reserved state path `{}`.",
                reserved.display()
            ));
        }
    }
    for root in roots {
        let rp = Path::new(&root.effective_path);
        let lex_rp = normalize_lexical_path(rp);
        if lex_cand == lex_rp
            || lex_cand.starts_with(&lex_rp)
            || lex_rp.starts_with(&lex_cand)
            || paths_overlap_resolved(
                &lex_cand,
                &res_cand,
                &lex_rp,
                &resolve_existing_prefix_with_fuse_mounts(rp, &fuse_mounts),
            )
        {
            return Err(format!(
                "Cache path cannot be inside or enclose synced folder `{}` ({}).",
                root.name, root.effective_path
            ));
        }
    }
    Ok(())
}

pub fn describe_recovery_issue(issue: &RecoveryIssue) -> (&'static str, String) {
    match issue {
        RecoveryIssue::DbIntegrityFailed(lines) => (
            "SQLite Integrity Check Failed",
            format!("Database quick_check reported errors: {}", lines.join("; ")),
        ),
        RecoveryIssue::MachineIdChanged { stored, current } => (
            "New Machine Detected",
            format!(
                "Portable .AppImage.home moved from machine `{stored}` to `{current}`. \
                 Syncing is paused until you confirm this machine."
            ),
        ),
        RecoveryIssue::SyncRootMissing { root_id, path } => (
            "Sync Folder Missing",
            format!(
                "Sync root #{root_id} directory `{}` no longer exists on disk.",
                path.display()
            ),
        ),
        RecoveryIssue::SyncRootUnmounted {
            root_id,
            path,
            expected_mount_point,
        } => (
            "Waiting for Drive / Mount",
            format!(
                "Sync root #{root_id} at `{}` is waiting for `{}` to be mounted. \
                 Syncing will resume automatically once the drive is mounted, or you can relink the folder below.",
                path.display(),
                expected_mount_point
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "<unknown>".to_string())
            ),
        ),
        RecoveryIssue::RootMarkerMissing { root_id, path, .. } => (
            "Root Marker (.openboxsync-root) Missing",
            format!(
                "Sync root #{root_id} at `{}` is missing its `.openboxsync-root` (or legacy `.boxsync-root`) safety marker.",
                path.display()
            ),
        ),
        RecoveryIssue::RootMarkerCorrupted {
            root_id,
            path,
            detail,
        } => (
            "Root Marker Corrupted",
            format!(
                "Sync root #{root_id} at `{}` has an unreadable root marker: {detail}",
                path.display()
            ),
        ),
        RecoveryIssue::RootMarkerMismatch {
            root_id,
            path,
            expected_uuid,
            found_uuid,
        } => (
            "Root Marker UUID Mismatch",
            format!(
                "Sync root #{root_id} at `{}` marker UUID `{found_uuid}` does not match expected `{expected_uuid}`.",
                path.display()
            ),
        ),
    }
}

/// Fast bounded check for whether a local directory already exists and contains at least one
/// non-ignored user file or folder (ignoring root markers and Windows/OS/Office clutter).
pub fn dir_has_non_ignored_entries(path: &Path) -> bool {
    let Ok(rd) = std::fs::read_dir(path) else {
        return false;
    };
    for entry in rd.take(64).flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            return true;
        };
        if name_str == ROOT_MARKER_FILENAME
            || name_str == LEGACY_ROOT_MARKER_FILENAME
            || is_builtin_local_ignored_name(name_str)
        {
            continue;
        }
        return true;
    }
    false
}

fn is_strict_subpath_with_lazy_mounts(
    child: &Path,
    parent: &Path,
    fuse_mounts_cell: &OnceCell<Vec<PathBuf>>,
) -> bool {
    let lex_child = normalize_lexical_path(child);
    let lex_parent = normalize_lexical_path(parent);
    if lex_child == lex_parent {
        return false;
    }
    if lex_child.starts_with(&lex_parent) {
        return true;
    }
    let fuse_mounts = fuse_mounts_cell.get_or_init(active_openboxsync_fuse_mounts);
    is_strict_subpath_with_fuse_mounts(child, parent, fuse_mounts)
}

fn find_enclosing_disk_root_summary_with_lazy_mounts<'a>(
    roots: &'a [RootStatusSummary],
    child: &RootStatusSummary,
    fuse_mounts_cell: &OnceCell<Vec<PathBuf>>,
) -> Option<&'a RootStatusSummary> {
    if child.sync_mode != SyncMode::OnlineOnly {
        return None;
    }
    let child_path = Path::new(&child.effective_path);
    roots
        .iter()
        .filter(|r| {
            r.id != child.id
                && r.sync_mode != SyncMode::OnlineOnly
                && is_strict_subpath_with_lazy_mounts(
                    child_path,
                    Path::new(&r.effective_path),
                    fuse_mounts_cell,
                )
        })
        .max_by_key(|r| Path::new(&r.effective_path).components().count())
}

/// Finds the enclosing local disk root (`ActiveTwoWay` or `LowFreqClone`) for a carved-out
/// `OnlineOnly` root summary, if any.
#[cfg(test)]
pub fn find_enclosing_disk_root_summary<'a>(
    roots: &'a [RootStatusSummary],
    child: &RootStatusSummary,
) -> Option<&'a RootStatusSummary> {
    let fuse_mounts_cell = OnceCell::new();
    find_enclosing_disk_root_summary_with_lazy_mounts(roots, child, &fuse_mounts_cell)
}

/// Returns only top-level mount points (excluding nested `OnlineOnly` subfolders carved out inside
/// an enclosing local disk mount point).
pub fn top_level_sync_roots(roots: &[RootStatusSummary]) -> Vec<&RootStatusSummary> {
    let fuse_mounts_cell = OnceCell::new();
    roots
        .iter()
        .filter(|r| {
            find_enclosing_disk_root_summary_with_lazy_mounts(roots, r, &fuse_mounts_cell).is_none()
        })
        .collect()
}

/// Returns all nested carved-out `OnlineOnly` subfolders whose immediate enclosing local disk root
/// is `parent`, sorted cleanly by their relative path inside `parent`.
#[cfg(test)]
pub fn child_online_only_roots<'a>(
    roots: &'a [RootStatusSummary],
    parent: &RootStatusSummary,
) -> Vec<&'a RootStatusSummary> {
    if parent.sync_mode == SyncMode::OnlineOnly {
        return Vec::new();
    }
    let fuse_mounts_cell = OnceCell::new();
    let mut children: Vec<&RootStatusSummary> = roots
        .iter()
        .filter(|r| {
            r.id != parent.id
                && find_enclosing_disk_root_summary_with_lazy_mounts(roots, r, &fuse_mounts_cell)
                    .is_some_and(|p| p.id == parent.id)
        })
        .collect();
    children.sort_by(|a, b| a.effective_path.cmp(&b.effective_path));
    children
}

/// Formats `child`'s path relative to `parent`'s effective path (falling back to `child.name`).
pub fn relative_display_in_parent(parent: &RootStatusSummary, child: &RootStatusSummary) -> String {
    Path::new(&child.effective_path)
        .strip_prefix(Path::new(&parent.effective_path))
        .ok()
        .map(|p| p.display().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| child.name.clone())
}

/// Validates that `candidate` does not illegally overlap other configured roots for `sync_mode`,
/// allowing carved-out `OnlineOnly` roots nested inside their parent disk root (and ignoring a
/// parent disk root's own nested `OnlineOnly` children when relocating the parent).
pub fn validate_sync_path_no_root_overlap_for_mode(
    candidate: &str,
    sync_mode: SyncMode,
    roots: &[RootStatusSummary],
    self_root_id: Option<i64>,
    self_box_folder_id: Option<&str>,
) -> Result<(), String> {
    let expanded = expand_tilde_ui_path_default(candidate);
    let trimmed = expanded.trim();
    let cand_path = Path::new(trimmed);
    let fuse_mounts = active_openboxsync_fuse_mounts();

    let self_root = self_root_id
        .and_then(|rid| roots.iter().find(|r| r.id == rid))
        .or_else(|| {
            self_box_folder_id.and_then(|fid| roots.iter().find(|r| r.box_folder_id == fid))
        });

    let own_nested_online_child_ids: HashSet<i64> = self_root
        .filter(|sr| sr.sync_mode != SyncMode::OnlineOnly)
        .map(|sr| {
            let sr_path = Path::new(&sr.effective_path);
            roots
                .iter()
                .filter(|other| {
                    other.id != sr.id
                        && other.sync_mode == SyncMode::OnlineOnly
                        && is_strict_subpath_with_fuse_mounts(
                            Path::new(&other.effective_path),
                            sr_path,
                            &fuse_mounts,
                        )
                })
                .map(|c| c.id)
                .collect()
        })
        .unwrap_or_default();

    for root in roots {
        if self_root_id == Some(root.id) {
            continue;
        }
        if self_box_folder_id.is_some_and(|fid| fid == root.box_folder_id) {
            continue;
        }
        if own_nested_online_child_ids.contains(&root.id) {
            continue;
        }
        let other_path = Path::new(&root.effective_path);
        if sync_root_paths_conflict_with_fuse_mounts(
            sync_mode,
            cand_path,
            root.sync_mode,
            other_path,
            &fuse_mounts,
        ) {
            return Err(format!(
                "Path overlaps existing sync root `{}` ({}). Choose a separate non-overlapping directory.",
                root.name, root.effective_path
            ));
        }
    }
    Ok(())
}

pub fn format_delta_time_secs(delta_secs: Option<i64>) -> String {
    let Some(secs) = delta_secs else {
        return "—".to_string();
    };
    let abs = secs.unsigned_abs();
    if abs <= 2 {
        return "Same (±2s)".to_string();
    }
    let span = if abs < 60 {
        format!("{abs}s")
    } else if abs < 3600 {
        format!("{}m {}s", abs / 60, abs % 60)
    } else if abs < 86_400 {
        format!("{}h {}m", abs / 3600, (abs % 3600) / 60)
    } else {
        format!("{}d {}h", abs / 86_400, (abs % 86_400) / 3600)
    };
    if secs > 0 {
        format!("Local +{span} newer")
    } else {
        format!("Cloud +{span} newer")
    }
}

pub fn format_delta_size_bytes(delta_bytes: Option<i64>) -> String {
    let Some(bytes) = delta_bytes else {
        return "—".to_string();
    };
    if bytes == 0 {
        return "Same size".to_string();
    }
    let abs_fmt = format_bytes(bytes.saturating_abs());
    if bytes > 0 {
        format!("+{abs_fmt} local")
    } else {
        format!("-{abs_fmt} local")
    }
}

pub fn describe_recommendation_reason(reason: RecommendationReason) -> &'static str {
    match reason {
        RecommendationReason::IdenticalContentZeroTransfer => {
            "SHA-1 content matches Box identically — links cleanly with 0 B network transfer."
        }
        RecommendationReason::ZeroByteLocalTruncationGuard => {
            "0-byte truncation guard: local file is 0 B while Box has non-empty data; recommends Cloud version."
        }
        RecommendationReason::ZeroByteCloudTruncationGuard => {
            "0-byte truncation guard: Box file is 0 B while local file has non-empty data; recommends Local version."
        }
        RecommendationReason::BulkCopyTimestampAnomalyKeepBoth => {
            "Bulk copy timestamp reset detected (`cp -r` / extracted archive): local timestamps are unreliable, so Keep Both is recommended."
        }
        RecommendationReason::LocalNewerTimestamp => {
            "Local file timestamp is strictly newer than Box (> ±2s tolerance)."
        }
        RecommendationReason::CloudNewerTimestamp => {
            "Box cloud timestamp is strictly newer than local disk (> ±2s tolerance)."
        }
        RecommendationReason::AmbiguousTimestampKeepBoth => {
            "Timestamps match within ±2s tolerance or cannot be compared; Keep Both preserves both copies safely."
        }
        RecommendationReason::LocalOnlyUploadDefault => {
            "Item exists only locally; default uploads to Box (or choose Leave Alone to keep purely local)."
        }
        RecommendationReason::CloudOnlyDownloadDefault => {
            "Item exists only on Box; default downloads locally (or choose Exclude to skip)."
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_validate_sync_path_rejects_state_root_and_relative_paths() {
        #[cfg(windows)]
        let (state_str, ok_path, inside_path) = (
            r"C:\opt\BoxSync.exe.home",
            r"C:\Users\alice\Box",
            r"C:\opt\BoxSync.exe.home\Box",
        );
        #[cfg(not(windows))]
        let (state_str, ok_path, inside_path) = (
            "/opt/BoxSync-x86_64.AppImage.home",
            "/home/alice/Box",
            "/opt/BoxSync-x86_64.AppImage.home/Box",
        );
        let state_root = Path::new(state_str);
        assert!(validate_sync_path_not_in_state_root(ok_path, state_root).is_ok());
        assert!(validate_sync_path_not_in_state_root(inside_path, state_root).is_err());
        assert!(validate_sync_path_not_in_state_root(state_str, state_root).is_err());
        assert!(validate_sync_path_not_in_state_root("Box", state_root).is_err());
        assert!(validate_sync_path_not_in_state_root("", state_root).is_err());
    }

    #[test]
    fn test_folder_node_cache_pagination_and_assignment_sync() {
        let mut cache = FolderNodeCache::default();
        assert!(matches!(
            cache.state_for("0"),
            FolderChildrenState::NotLoaded
        ));

        cache.set_loading("0");
        assert!(matches!(cache.state_for("0"), FolderChildrenState::Loading));

        cache.apply_listing(
            BoxFolderListing {
                folder_id: "0".to_string(),
                entries: vec![BoxFolderItemDto {
                    id: "10".to_string(),
                    name: "Docs".to_string(),
                    item_type: "folder".to_string(),
                    size: None,
                    modified_at: None,
                    selected_root_id: None,
                    sync_mode: None,
                }],
                next_marker: Some("m2".to_string()),
                total_count: Some(2),
            },
            false,
        );

        cache.apply_listing(
            BoxFolderListing {
                folder_id: "0".to_string(),
                entries: vec![
                    BoxFolderItemDto {
                        id: "10".to_string(),
                        name: "Docs".to_string(),
                        item_type: "folder".to_string(),
                        size: None,
                        modified_at: None,
                        selected_root_id: None,
                        sync_mode: None,
                    },
                    BoxFolderItemDto {
                        id: "20".to_string(),
                        name: "Datasets".to_string(),
                        item_type: "folder".to_string(),
                        size: None,
                        modified_at: None,
                        selected_root_id: None,
                        sync_mode: None,
                    },
                ],
                next_marker: None,
                total_count: Some(2),
            },
            true,
        );

        cache.sync_root_assignments(&[RootStatusSummary {
            id: 7,
            box_folder_id: "20".to_string(),
            name: "Datasets".to_string(),
            sync_mode: SyncMode::LowFreqClone,
            effective_path: "/mnt/data/Datasets".to_string(),
            enabled: true,
            watched_by_inotify: false,
            tracked_items: 0,
            last_full_scan_at: None,
            scan_priority: openboxsync_core::db::RootScanPriority::Normal,
            backup_delete_policy: None,
            oversized_file_policy: None,
            incompatible_name_policy: None,
            backup_progress: None,
            excluded_rel_paths: Vec::new(),
            excluded_box_ids: Vec::new(),
        }]);

        let FolderChildrenState::Loaded {
            entries,
            next_marker,
            ..
        } = cache.state_for("0")
        else {
            panic!("expected loaded state");
        };
        assert_eq!(entries.len(), 2);
        assert!(next_marker.is_none());
        assert_eq!(entries[1].selected_root_id, Some(7));
        assert_eq!(entries[1].sync_mode, Some(SyncMode::LowFreqClone));
    }

    #[test]
    fn test_format_bytes_and_describe_recovery_issue() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024 * 1024), "1.00 MB");
        assert_eq!(format_bytes(8 * 1024 * 1024 * 1024), "8.00 GB");

        let (title, detail) = describe_recovery_issue(&RecoveryIssue::SyncRootMissing {
            root_id: 3,
            path: PathBuf::from("/mnt/usb/Box"),
        });
        assert!(title.contains("Missing"));
        assert!(detail.contains("/mnt/usb/Box"));
    }

    #[test]
    fn test_ui_app_state_defaults_and_folder_cache_errors() {
        let paths = AppPaths::from_root("/tmp/ui-test.home");
        let mut app = UiAppState::new(paths, ActiveTab::Setup);
        assert_eq!(app.effective_default_sync_root(), "~/Box");

        app.system_info = Some(SystemCheckInfo {
            state_root: "/tmp/ui-test.home".to_string(),
            real_user_home: "/home/alice".to_string(),
            default_sync_root: "/home/alice/Box".to_string(),
            machine_id: "m1".to_string(),
            inotify_max_user_watches: Some(500_000),
            is_portable_appimage: true,
            appimage_path: None,
            tray_watcher_available: true,
            fuse_available: true,
        });
        assert_eq!(app.effective_default_sync_root(), "/home/alice/Box");

        app.setup.default_root_path = "  /mnt/fast/Box  ".to_string();
        assert_eq!(app.effective_default_sync_root(), "/mnt/fast/Box");

        app.folder_cache.set_error("42", "rate limited".to_string());
        assert!(matches!(
            app.folder_cache.state_for("42"),
            FolderChildrenState::Error(ref msg) if msg == "rate limited"
        ));
        app.folder_cache.clear();
        assert!(matches!(
            app.folder_cache.state_for("42"),
            FolderChildrenState::NotLoaded
        ));

        let modal = DirtyDeselectModal {
            root_id: 1,
            root_name: "Box".to_string(),
            rel_path_prefix: Some("Archive".to_string()),
            dirty_paths: vec!["Archive/draft.txt".to_string()],
        };
        assert_eq!(modal.rel_path_prefix.as_deref(), Some("Archive"));

        assert!(!app.setup.enable_autostart);
        assert!(!app.setup.enable_desktop_shortcut);

        // Verify fallback picker & apply_picked_directory across all 4 targets
        app.move_modal = Some(MoveRootModal {
            root_id: 2,
            box_folder_id: "22".to_string(),
            root_name: "Data".to_string(),
            sync_mode: SyncMode::LowFreqClone,
            current_path: "/old".to_string(),
            new_path: "/old".to_string(),
            as_override: true,
            move_existing_files: true,
        });
        app.custom_select_modal = Some(CustomSelectModal {
            box_folder_id: "55".to_string(),
            name: "Shared".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: "/home/alice/Box/Shared".to_string(),
            override_path: "/home/alice/Box/Shared".to_string(),
            use_override: true,
        });

        app.apply_picked_directory(
            DirPickTarget::SetupDefaultRoot,
            PathBuf::from("/home/alice/BoxNew"),
        );
        app.apply_picked_directory(
            DirPickTarget::MoveRootNewPath,
            PathBuf::from("/mnt/nvme/Data"),
        );
        app.apply_picked_directory(
            DirPickTarget::CustomSelectOverride,
            PathBuf::from("/mnt/ssd/Shared"),
        );
        app.apply_picked_directory(
            DirPickTarget::RecoveryRelink(9),
            PathBuf::from("/mnt/usb/Recovered"),
        );

        assert_eq!(app.setup.default_root_path, "/home/alice/BoxNew");
        assert_eq!(app.move_modal.as_ref().unwrap().new_path, "/mnt/nvme/Data");
        assert_eq!(
            app.custom_select_modal.as_ref().unwrap().override_path,
            "/mnt/ssd/Shared"
        );
        assert_eq!(
            app.relink_inputs.get(&9).map(String::as_str),
            Some("/mnt/usb/Recovered")
        );

        app.open_fallback_dir_picker(
            DirPickTarget::SetupDefaultRoot,
            Path::new("/nonexistent"),
            None,
        );
        assert!(app.dir_picker_modal.is_some());
    }

    #[test]
    fn test_setup_wizard_state_presets_trimming_error_hints_and_disk_reload() {
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("state"));
        paths.ensure_dirs().unwrap();

        let mut setup = SetupWizardState::from_paths(&paths);
        assert_eq!(setup.cloud_preset, BoxCloudPreset::Standard);
        assert!(setup.validate_custom_endpoints().is_ok());

        // Switch Standard -> GovCloud -> Custom (seeds GovCloud URLs)
        setup.apply_preset_selection(BoxCloudPreset::GovCloud);
        assert_eq!(
            setup.effective_endpoints().api_base_url,
            "https://api.box-gov.com"
        );
        setup.apply_preset_selection(BoxCloudPreset::Custom);
        assert_eq!(setup.custom_api_base_url, "https://api.box-gov.com");

        setup.custom_api_base_url = "ftp://bad.example.com".to_string();
        assert!(setup.validate_custom_endpoints().is_err());
        setup.custom_api_base_url = " \"https://api.ent.box.com/\" ".to_string();
        assert!(setup.validate_custom_endpoints().is_ok());

        setup.client_id = "  \"cid-trimmed\" \n".to_string();
        setup.client_secret = " 'sec-trimmed' ".to_string();
        setup.redirect_uri = " `http://127.0.0.1:53682/callback` ".to_string();
        setup.cli_bin = "   ".to_string();
        setup.trim_inputs_in_place();
        assert_eq!(setup.client_id, "cid-trimmed");
        assert_eq!(setup.client_secret, "sec-trimmed");
        assert_eq!(setup.redirect_uri, "http://127.0.0.1:53682/callback");
        assert_eq!(setup.cli_bin, "box");
        assert_eq!(setup.custom_api_base_url, "https://api.ent.box.com");

        // Error hints populate cleanly across all major Box OAuth failure modes
        setup.record_auth_error(
            "OAuth callback error `redirect_uri_mismatch`: Mismatched redirect URI".to_string(),
        );
        assert!(setup
            .last_auth_hint
            .as_ref()
            .is_some_and(|h| h.title.contains("Redirect URI Mismatch")));

        setup.record_auth_error(
            "token refresh failed (HTTP 400): invalid_client: Invalid credentials".to_string(),
        );
        assert!(setup
            .last_auth_hint
            .as_ref()
            .is_some_and(|h| h.title.contains("Invalid Client ID")));

        setup.record_auth_error(
            "OAuth callback error `unauthorized_client`: Disabled by your enterprise administrator"
                .to_string(),
        );
        assert!(setup
            .last_auth_hint
            .as_ref()
            .is_some_and(|h| h.title.contains("Enterprise Administrator")));

        setup.clear_auth_feedback();
        assert!(setup.last_auth_error.is_none());
        assert!(setup.last_auth_hint.is_none());

        // CLI output ring buffer caps at MAX_CLI_OUTPUT_LINES (200)
        for i in 0..210 {
            setup.push_cli_output_line(format!("line-{i}"));
        }
        assert_eq!(setup.cli_output_lines.len(), 200);
        assert_eq!(setup.cli_output_lines[0], "line-10");

        // Reload persisted GovCloud CLI configuration from disk
        OAuth2ClientConfig::with_preset("saved-cid", "saved-sec", None, BoxCloudPreset::GovCloud)
            .save(&paths.oauth_client_path())
            .unwrap();
        AuthModeConfig::cli(
            PathBuf::from("/opt/box/bin/box"),
            BoxCloudPreset::GovCloud,
            &BoxCloudPreset::GovCloud.endpoints(),
        )
        .save(&paths.auth_mode_path())
        .unwrap();

        let reloaded = SetupWizardState::from_paths(&paths);
        assert_eq!(reloaded.auth_tab, AuthMethodTab::BoxCliBridge);
        assert_eq!(reloaded.cloud_preset, BoxCloudPreset::GovCloud);
        assert_eq!(reloaded.client_id, "saved-cid");
        assert_eq!(reloaded.cli_bin, "/opt/box/bin/box");
    }

    #[test]
    fn test_hydration_ui_form_cache_path_validation_and_visible_badge_queries() {
        use openboxsync_core::ipc::PathBadgeStatus;

        #[cfg(windows)]
        let (
            state_str,
            state_auth_sub,
            box_root,
            box_cache,
            alice_home,
            ext_root,
            ext_sub,
            nvme_cache,
        ) = (
            r"C:\opt\OpenBoxSync.exe.home",
            r"C:\opt\OpenBoxSync.exe.home\auth\sub",
            r"C:\Users\alice\Box",
            r"C:\Users\alice\Box\cache",
            r"C:\Users\alice",
            r"D:\ssd\ExternalArchive",
            r"D:\ssd\ExternalArchive\sub",
            r"D:\nvme\box-cache",
        );
        #[cfg(not(windows))]
        let (
            state_str,
            state_auth_sub,
            box_root,
            box_cache,
            alice_home,
            ext_root,
            ext_sub,
            nvme_cache,
        ) = (
            "/opt/OpenBoxSync-x86_64.AppImage.home",
            "/opt/OpenBoxSync-x86_64.AppImage.home/auth/sub",
            "/home/alice/Box",
            "/home/alice/Box/cache",
            "/home/alice",
            "/mnt/ssd/ExternalArchive",
            "/mnt/ssd/ExternalArchive/sub",
            "/mnt/nvme/box-cache",
        );

        let paths = AppPaths::from_root(state_str);
        let roots = vec![
            RootStatusSummary {
                id: 1,
                box_folder_id: "0".to_string(),
                name: "Box".to_string(),
                sync_mode: SyncMode::OnlineOnly,
                effective_path: box_root.to_string(),
                enabled: true,
                watched_by_inotify: false,
                tracked_items: 2,
                last_full_scan_at: None,
                scan_priority: openboxsync_core::db::RootScanPriority::Normal,
                backup_delete_policy: None,
                oversized_file_policy: None,
                incompatible_name_policy: None,
                backup_progress: None,
                excluded_rel_paths: Vec::new(),
                excluded_box_ids: Vec::new(),
            },
            RootStatusSummary {
                id: 2,
                box_folder_id: "200".to_string(),
                name: "ExternalArchive".to_string(),
                sync_mode: SyncMode::LowFreqClone,
                effective_path: ext_root.to_string(),
                enabled: true,
                watched_by_inotify: false,
                tracked_items: 10,
                last_full_scan_at: None,
                scan_priority: openboxsync_core::db::RootScanPriority::Normal,
                backup_delete_policy: None,
                oversized_file_policy: None,
                incompatible_name_policy: None,
                backup_progress: None,
                excluded_rel_paths: Vec::new(),
                excluded_box_ids: Vec::new(),
            },
        ];

        // Portable default `<state_root>/hydration-cache` is explicitly allowed,
        // while `<state_root>` itself, reserved state files/dirs, and sync roots are rejected.
        assert!(validate_hydration_cache_ui_path(
            &paths.default_hydration_cache_dir().display().to_string(),
            &paths,
            &roots
        )
        .is_ok());
        assert!(validate_hydration_cache_ui_path(nvme_cache, &paths, &roots).is_ok());
        assert!(validate_hydration_cache_ui_path(state_str, &paths, &roots).is_err());
        assert!(validate_hydration_cache_ui_path(state_auth_sub, &paths, &roots).is_err());
        assert!(validate_hydration_cache_ui_path(box_cache, &paths, &roots).is_err());
        assert!(validate_hydration_cache_ui_path(alice_home, &paths, &roots).is_err());
        assert!(validate_hydration_cache_ui_path(ext_sub, &paths, &roots).is_err());

        // HydrationUiForm parsing, presets, and dirty-preserving DTO sync
        let mut form = HydrationUiForm::from_paths(&paths);
        assert_eq!(form.parse_limits().unwrap(), (2 * 1024 * 1024 * 1024, 300));
        form.max_cache_mb_input = "8".to_string();
        assert!(form.parse_limits().is_err());
        form.set_preset_max_mb(4096);
        form.set_preset_idle_secs(60);
        assert!(form.limits_dirty);
        assert_eq!(form.parse_limits().unwrap(), (4 * 1024 * 1024 * 1024, 60));

        let dto = HydrationStatusDto {
            cache_dir: "/mnt/nvme/custom-cache".to_string(),
            default_cache_dir: paths.default_hydration_cache_dir().display().to_string(),
            is_default_cache_dir: false,
            max_cache_bytes: 10 * 1024 * 1024 * 1024,
            idle_evict_secs: 900,
            thumbnailer_guard_bytes: 2 * 1024 * 1024,
            clean_block_count: 0,
            clean_cache_bytes: 0,
            active_read_blocks: 0,
            dirty_file_count: 0,
            dirty_locked_bytes: 0,
            pinned_file_count: 1,
            pinned_bytes: 4096,
            mounted_online_only_roots: 1,
        };
        // Non-forced sync preserves dirty limits while updating clean cache_dir
        form.sync_from_dto(&dto, false);
        assert_eq!(form.max_cache_mb_input, "4096");
        assert_eq!(form.cache_dir_input, "/mnt/nvme/custom-cache");
        // Forced sync updates all fields and clears dirty flags
        form.sync_from_dto(&dto, true);
        assert_eq!(form.max_cache_mb_input, "10240");
        assert_eq!(form.idle_evict_secs_input, "900");
        assert!(!form.limits_dirty);

        // Visible badge path collection across roots, mapped folders, subfolders, and files
        let mut app = UiAppState::new(paths, ActiveTab::Folders);
        app.apply_picked_directory(
            DirPickTarget::HydrationCacheDir,
            PathBuf::from("/mnt/nvme/picked-cache"),
        );
        assert_eq!(app.hydration_form.cache_dir_input, "/mnt/nvme/picked-cache");
        assert!(app.hydration_form.cache_dir_dirty);

        app.daemon_status = Some(DaemonStatus {
            pid: 1234,
            version: Some(openboxsync_core::APP_VERSION.to_string()),
            uptime_secs: 30,
            state_root: "/opt/OpenBoxSync-x86_64.AppImage.home".to_string(),
            phase: openboxsync_core::ipc::DaemonPhase::Idle,
            paused: false,
            headless_mode: false,
            system_mode: false,
            autostart_enabled: false,
            desktop_shortcut_enabled: false,
            badges_enabled: true,
            notification_mode: openboxsync_core::ipc::NotificationMode::default(),
            default_shared_link_access: openboxsync_core::sharing::SharedLinkAccess::default(),
            allowed_shared_link_access_levels: Vec::new(),
            auth_configured: true,
            auth_health: openboxsync_core::startup::AuthHealth::Healthy,
            watched_roots_count: 0,
            roots,
            queue: openboxsync_core::ipc::QueueMetricsDto::default(),
            active_transfers: Vec::new(),
            recent_transfers: Vec::new(),
            active_operation: None,
            queued_operations: Vec::new(),
            queued_operations_total: 0,
            pending_conflicts: 0,
            rejected_uploads_count: 0,
            warnings: Vec::new(),
            recovery_issues: Vec::new(),
            circuit_breaker: None,
            circuit_breakers: Vec::new(),
            move_rejections: Vec::new(),
            update_status: None,
            transfer_settings: None,
            api_telemetry: None,
            alert_email: None,
            max_upload_size_bytes: None,
            last_sync_at: None,
            last_error: None,
        });
        app.folder_cache.apply_listing(
            BoxFolderListing {
                folder_id: "0".to_string(),
                entries: vec![
                    BoxFolderItemDto {
                        id: "100".to_string(),
                        name: "Docs".to_string(),
                        item_type: "folder".to_string(),
                        size: None,
                        modified_at: None,
                        selected_root_id: None,
                        sync_mode: None,
                    },
                    BoxFolderItemDto {
                        id: "200".to_string(),
                        name: "ExternalArchive".to_string(),
                        item_type: "folder".to_string(),
                        size: None,
                        modified_at: None,
                        selected_root_id: Some(2),
                        sync_mode: Some(SyncMode::LowFreqClone),
                    },
                    BoxFolderItemDto {
                        id: "300".to_string(),
                        name: "readme.md".to_string(),
                        item_type: "file".to_string(),
                        size: Some(128),
                        modified_at: None,
                        selected_root_id: None,
                        sync_mode: None,
                    },
                ],
                next_marker: None,
                total_count: Some(3),
            },
            false,
        );

        let docs_path = Path::new(box_root).join("Docs").display().to_string();
        let readme_path = Path::new(box_root).join("readme.md").display().to_string();
        let paths_to_query = app.collect_visible_badge_query_paths();
        assert_eq!(
            paths_to_query,
            vec![
                box_root.to_string(),
                ext_root.to_string(),
                docs_path,
                readme_path.clone(),
            ]
        );

        app.apply_path_badges(vec![PathBadgeEntry {
            path: readme_path.clone(),
            status: PathBadgeStatus::OnlineOnly,
            pinned: false,
            sync_mode: Some(SyncMode::OnlineOnly),
            sync_root_id: Some(1),
            is_dir: false,
            detail: None,
        }]);
        assert_eq!(
            app.badge_for_path(&readme_path).map(|b| b.status),
            Some(PathBadgeStatus::OnlineOnly)
        );
    }

    #[test]
    fn test_adoption_modal_presets_overrides_mass_delete_guard_and_formatting() {
        use openboxsync_core::adopt::{
            AdoptionLocalMeta, AdoptionRemoteMeta, AdoptionSummary, BulkCopyAnomalyInfo,
            TimestampRelation,
        };

        let mut modal = AdoptionModalState::open(
            "/home/alice/OldBox".to_string(),
            "0".to_string(),
            "Box".to_string(),
            SyncMode::OnlineOnly, // coerces to ActiveTwoWay
        );
        assert_eq!(modal.sync_mode, SyncMode::ActiveTwoWay);
        assert_eq!(modal.step, AdoptionWizardStep::Configure);

        // Build synthetic preview with 1 Modified, 1 LocalOnly, and 51 CloudOnly files + 10 omitted exact matches.
        let mut items = vec![
            AdoptionItem {
                item_key: "notes.txt".to_string(),
                item_type: ItemType::File,
                match_kind: AdoptionMatchKind::Modified,
                local: Some(AdoptionLocalMeta {
                    rel_path: "notes.txt".to_string(),
                    name: "notes.txt".to_string(),
                    item_type: ItemType::File,
                    size: 2048,
                    mtime_ns: 1_700_000_500_000_000_000,
                    mtime_secs: Some(1_700_000_500),
                    dev: None,
                    ino: None,
                    sha1: None,
                }),
                remote: Some(AdoptionRemoteMeta {
                    box_id: "f1".to_string(),
                    parent_box_id: Some("0".to_string()),
                    rel_path: "notes.txt".to_string(),
                    name: "notes.txt".to_string(),
                    item_type: ItemType::File,
                    size: 1024,
                    sha1: None,
                    etag: Some("1".to_string()),
                    modified_at: None,
                    content_modified_at: None,
                    effective_mtime_secs: Some(1_700_000_000),
                }),
                delta_time_secs: Some(500),
                delta_size_bytes: Some(1024),
                timestamp_relation: TimestampRelation::LocalNewer,
                zero_byte_truncation_guard_triggered: false,
                recommended_action: AdoptionAction::UseLocal,
                recommendation_reason: RecommendationReason::LocalNewerTimestamp,
            },
            AdoptionItem {
                item_key: "local_only.txt".to_string(),
                item_type: ItemType::File,
                match_kind: AdoptionMatchKind::LocalOnly,
                local: Some(AdoptionLocalMeta {
                    rel_path: "local_only.txt".to_string(),
                    name: "local_only.txt".to_string(),
                    item_type: ItemType::File,
                    size: 128,
                    mtime_ns: 1_700_000_000_000_000_000,
                    mtime_secs: Some(1_700_000_000),
                    dev: None,
                    ino: None,
                    sha1: None,
                }),
                remote: None,
                delta_time_secs: None,
                delta_size_bytes: None,
                timestamp_relation: TimestampRelation::Unknown,
                zero_byte_truncation_guard_triggered: false,
                recommended_action: AdoptionAction::UploadToBox,
                recommendation_reason: RecommendationReason::LocalOnlyUploadDefault,
            },
            AdoptionItem {
                item_key: "CloudDir".to_string(),
                item_type: ItemType::Folder,
                match_kind: AdoptionMatchKind::CloudOnly,
                local: None,
                remote: Some(AdoptionRemoteMeta {
                    box_id: "d1".to_string(),
                    parent_box_id: Some("0".to_string()),
                    rel_path: "CloudDir".to_string(),
                    name: "CloudDir".to_string(),
                    item_type: ItemType::Folder,
                    size: 0,
                    sha1: None,
                    etag: Some("0".to_string()),
                    modified_at: None,
                    content_modified_at: None,
                    effective_mtime_secs: None,
                }),
                delta_time_secs: None,
                delta_size_bytes: None,
                timestamp_relation: TimestampRelation::Unknown,
                zero_byte_truncation_guard_triggered: false,
                recommended_action: AdoptionAction::DownloadFromBox,
                recommendation_reason: RecommendationReason::CloudOnlyDownloadDefault,
            },
        ];
        for i in 0..51 {
            items.push(AdoptionItem {
                item_key: format!("CloudDir/c_{i}.txt"),
                item_type: ItemType::File,
                match_kind: AdoptionMatchKind::CloudOnly,
                local: None,
                remote: Some(AdoptionRemoteMeta {
                    box_id: format!("fc_{i}"),
                    parent_box_id: Some("d1".to_string()),
                    rel_path: format!("CloudDir/c_{i}.txt"),
                    name: format!("c_{i}.txt"),
                    item_type: ItemType::File,
                    size: 64,
                    sha1: None,
                    etag: Some("0".to_string()),
                    modified_at: None,
                    content_modified_at: None,
                    effective_mtime_secs: None,
                }),
                delta_time_secs: None,
                delta_size_bytes: None,
                timestamp_relation: TimestampRelation::Unknown,
                zero_byte_truncation_guard_triggered: false,
                recommended_action: AdoptionAction::DownloadFromBox,
                recommendation_reason: RecommendationReason::CloudOnlyDownloadDefault,
            });
        }

        let preview = AdoptionPreview {
            local_dir: PathBuf::from("/home/alice/OldBox"),
            box_folder_id: "0".to_string(),
            options: AdoptionScanOptions::default(),
            trust_posix_inodes: true,
            summary: AdoptionSummary::default(),
            bulk_copy_anomaly: BulkCopyAnomalyInfo::default(),
            excluded_absent_top_folders: Vec::new(),
            subfolder_summaries: Vec::new(),
            case_collisions: Vec::new(),
            exact_matches_omitted: 10,
            non_exact_items_omitted: 0,
            items,
        };
        modal.apply_preview(preview);
        assert_eq!(modal.step, AdoptionWizardStep::ReviewDiff);
        assert_eq!(modal.filter, AdoptionDiffFilter::DifferencesOnly);

        // SmartRecommended defaults: 10 omitted links, 2 uploads (notes.txt + local_only.txt), 52 downloads.
        let counts = modal.plan_summary_counts();
        assert_eq!(counts.zero_transfer_links, 10);
        assert_eq!(counts.uploads, 2);
        assert_eq!(counts.downloads, 52);
        assert!(!modal.needs_mass_remote_delete_confirmation());

        // Switching to CloudAuthoritative flips notes.txt -> UseCloud and local_only.txt -> LeaveAlone.
        modal.apply_preset(AdoptionPolicyPreset::CloudAuthoritative);
        let preview_ref = modal.preview.as_ref().unwrap();
        assert_eq!(
            modal.effective_action(&preview_ref.items[0]),
            AdoptionAction::UseCloud
        );
        assert_eq!(
            modal.effective_action(&preview_ref.items[1]),
            AdoptionAction::LeaveAlone
        );

        // Overriding CloudDir to DeleteFromBox cascades to all 51 CloudOnly child files -> triggers >50 guard!
        let cloud_dir_item = preview_ref.items[2].clone();
        modal.set_override(&cloud_dir_item, AdoptionAction::DeleteFromBox);
        assert_eq!(modal.count_planned_remote_file_deletes(), 51);
        assert!(modal.needs_mass_remote_delete_confirmation());
        modal.confirm_mass_remote_delete = true;
        assert!(!modal.needs_mass_remote_delete_confirmation());

        let plan = modal.build_plan();
        assert_eq!(plan.preset, AdoptionPolicyPreset::CloudAuthoritative);
        assert!(plan.confirm_mass_remote_delete);
        assert_eq!(
            plan.overrides.get("CloudDir"),
            Some(&AdoptionAction::DeleteFromBox)
        );

        // Delta formatting & recommendation helpers
        assert_eq!(format_delta_time_secs(None), "—");
        assert_eq!(format_delta_time_secs(Some(2)), "Same (±2s)");
        assert_eq!(format_delta_time_secs(Some(125)), "Local +2m 5s newer");
        assert_eq!(format_delta_time_secs(Some(-90_000)), "Cloud +1d 1h newer");
        assert_eq!(format_delta_size_bytes(Some(0)), "Same size");
        assert_eq!(format_delta_size_bytes(Some(2048)), "+2.00 KB local");
        assert_eq!(format_delta_size_bytes(Some(-512)), "-512 B local");
        assert!(
            describe_recommendation_reason(RecommendationReason::ZeroByteLocalTruncationGuard)
                .contains("0-byte")
        );
        assert_eq!(format_elapsed_duration(42), "42s");
        assert_eq!(format_elapsed_duration(125), "2m 05s");
        assert_eq!(format_elapsed_duration(3665), "1h 01m 05s");

        // Verify `plan_summary_counts` accounts accurately for non-exact items omitted by IPC compaction.
        let mut compacted_preview = modal.preview.clone().unwrap();
        compacted_preview.summary.local_only_items = 101; // 1 shown + 100 omitted
        compacted_preview.summary.cloud_only_items = 252; // 52 shown + 200 omitted
        compacted_preview.summary.modified_items = 1;
        compacted_preview.non_exact_items_omitted = 300;
        modal.apply_preview(compacted_preview);
        let smart_counts = modal.plan_summary_counts();
        assert_eq!(smart_counts.uploads, 102); // 1 modified local newer + 1 shown + 100 omitted local-only
        assert_eq!(smart_counts.downloads, 252); // 52 shown + 200 omitted cloud-only

        modal.apply_preset(AdoptionPolicyPreset::CloudAuthoritative);
        let cloud_counts = modal.plan_summary_counts();
        assert_eq!(cloud_counts.uploads, 0);
        assert_eq!(cloud_counts.left_alone_or_excluded, 101);
        assert_eq!(cloud_counts.downloads, 253); // 1 modified UseCloud + 252 cloud-only
    }

    #[test]
    fn test_overlap_validation_with_nested_online_only_carve_out_and_non_empty_detection() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("AdoptTarget");
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!dir_has_non_ignored_entries(&dir));

        // Ignored Windows/marker clutter alone does NOT mark a directory as non-empty.
        std::fs::write(dir.join("desktop.ini"), b"ignored").unwrap();
        std::fs::write(dir.join(ROOT_MARKER_FILENAME), b"{}").unwrap();
        assert!(!dir_has_non_ignored_entries(&dir));

        // Adding a real user file marks it non-empty.
        std::fs::write(dir.join("report.docx"), b"real content").unwrap();
        assert!(dir_has_non_ignored_entries(&dir));

        let parent = RootStatusSummary {
            id: 1,
            box_folder_id: "0".to_string(),
            name: "Box".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            effective_path: "/home/alice/Box".to_string(),
            enabled: true,
            tracked_items: 50,
            watched_by_inotify: true,
            last_full_scan_at: None,
            scan_priority: openboxsync_core::db::RootScanPriority::Normal,
            backup_delete_policy: None,
            oversized_file_policy: None,
            incompatible_name_policy: None,
            backup_progress: None,
            excluded_rel_paths: Vec::new(),
            excluded_box_ids: Vec::new(),
        };
        let nested_oo = RootStatusSummary {
            id: 2,
            box_folder_id: "200".to_string(),
            name: "Archive".to_string(),
            sync_mode: SyncMode::OnlineOnly,
            effective_path: "/home/alice/Box/Archive".to_string(),
            enabled: true,
            tracked_items: 0,
            watched_by_inotify: false,
            last_full_scan_at: None,
            scan_priority: openboxsync_core::db::RootScanPriority::Normal,
            backup_delete_policy: None,
            oversized_file_policy: None,
            incompatible_name_policy: None,
            backup_progress: None,
            excluded_rel_paths: Vec::new(),
            excluded_box_ids: Vec::new(),
        };
        let roots = vec![parent.clone(), nested_oo.clone()];

        assert_eq!(
            find_enclosing_disk_root_summary(&roots, &nested_oo).map(|r| r.id),
            Some(1)
        );
        assert!(find_enclosing_disk_root_summary(&roots, &parent).is_none());

        // Moving parent root `Box` is NOT blocked by its own nested `OnlineOnly` child `Archive`!
        assert!(validate_sync_path_no_root_overlap_for_mode(
            "/home/alice/Box",
            SyncMode::ActiveTwoWay,
            &roots,
            Some(1),
            Some("0"),
        )
        .is_ok());

        // Creating a disk-vs-disk nested root inside `Box` IS rejected!
        assert!(validate_sync_path_no_root_overlap_for_mode(
            "/home/alice/Box/Work",
            SyncMode::LowFreqClone,
            &roots,
            None,
            Some("100"),
        )
        .is_err());

        // Test DirPickTarget::AdoptLocalDir and RenameOnlineOnlyParent
        let mut app = UiAppState::new(
            AppPaths::from_root(tmp.path().join("state")),
            ActiveTab::Folders,
        );
        app.adoption_modal = Some(AdoptionModalState::open(
            "/old".to_string(),
            "0".to_string(),
            "Box".to_string(),
            SyncMode::ActiveTwoWay,
        ));
        app.rename_online_only_modal = Some(RenameOnlineOnlyModal::open(&nested_oo));
        app.apply_picked_directory(DirPickTarget::AdoptLocalDir, PathBuf::from("/mnt/old-box"));
        app.apply_picked_directory(
            DirPickTarget::RenameOnlineOnlyParent,
            PathBuf::from("/mnt/ext"),
        );
        assert_eq!(
            app.adoption_modal.as_ref().unwrap().local_dir,
            "/mnt/old-box"
        );
        assert_eq!(
            app.rename_online_only_modal
                .as_ref()
                .unwrap()
                .new_parent_path,
            "/mnt/ext"
        );
        assert!(app.rename_online_only_modal.as_ref().unwrap().move_parent);
    }

    #[test]
    fn test_adoption_modal_folder_cascade_top_folder_toggle_and_exclude_all_cloud_only() {
        use openboxsync_core::adopt::{
            AdoptionLocalMeta, AdoptionRemoteMeta, AdoptionSummary, BulkCopyAnomalyInfo,
            SubfolderDiskSummary, TimestampRelation,
        };

        let make_local = |rel: &str, item_type: ItemType| AdoptionLocalMeta {
            rel_path: rel.to_string(),
            name: rel.rsplit('/').next().unwrap_or(rel).to_string(),
            item_type,
            size: if item_type == ItemType::Folder {
                0
            } else {
                100
            },
            mtime_ns: 1_700_000_500_000_000_000,
            mtime_secs: Some(1_700_000_500),
            dev: None,
            ino: None,
            sha1: None,
        };
        let make_remote = |id: &str, rel: &str, item_type: ItemType| AdoptionRemoteMeta {
            box_id: id.to_string(),
            parent_box_id: Some("0".to_string()),
            rel_path: rel.to_string(),
            name: rel.rsplit('/').next().unwrap_or(rel).to_string(),
            item_type,
            size: if item_type == ItemType::Folder { 0 } else { 50 },
            sha1: None,
            etag: Some("1".to_string()),
            modified_at: None,
            content_modified_at: None,
            effective_mtime_secs: Some(1_700_000_000),
        };

        // Items include:
        // - `CloudDir` (CloudOnly folder) + 2 CloudOnly files underneath
        // - `LocalDir` (LocalOnly folder) + 2 LocalOnly files underneath
        // - `ExactHead` (omitted from `items` as compacted ExactMatch, present in `subfolder_summaries`)
        //   with 3 difference items underneath: Modified, LocalOnly, and CloudOnly!
        let items = vec![
            AdoptionItem {
                item_key: "CloudDir".to_string(),
                item_type: ItemType::Folder,
                match_kind: AdoptionMatchKind::CloudOnly,
                local: None,
                remote: Some(make_remote("d-cloud", "CloudDir", ItemType::Folder)),
                delta_time_secs: None,
                delta_size_bytes: None,
                timestamp_relation: TimestampRelation::Unknown,
                zero_byte_truncation_guard_triggered: false,
                recommended_action: AdoptionAction::DownloadFromBox,
                recommendation_reason: RecommendationReason::CloudOnlyDownloadDefault,
            },
            AdoptionItem {
                item_key: "CloudDir/a.pdf".to_string(),
                item_type: ItemType::File,
                match_kind: AdoptionMatchKind::CloudOnly,
                local: None,
                remote: Some(make_remote("f-ca", "CloudDir/a.pdf", ItemType::File)),
                delta_time_secs: None,
                delta_size_bytes: None,
                timestamp_relation: TimestampRelation::Unknown,
                zero_byte_truncation_guard_triggered: false,
                recommended_action: AdoptionAction::DownloadFromBox,
                recommendation_reason: RecommendationReason::CloudOnlyDownloadDefault,
            },
            AdoptionItem {
                item_key: "CloudDir/sub/b.pdf".to_string(),
                item_type: ItemType::File,
                match_kind: AdoptionMatchKind::CloudOnly,
                local: None,
                remote: Some(make_remote("f-cb", "CloudDir/sub/b.pdf", ItemType::File)),
                delta_time_secs: None,
                delta_size_bytes: None,
                timestamp_relation: TimestampRelation::Unknown,
                zero_byte_truncation_guard_triggered: false,
                recommended_action: AdoptionAction::DownloadFromBox,
                recommendation_reason: RecommendationReason::CloudOnlyDownloadDefault,
            },
            AdoptionItem {
                item_key: "LocalDir".to_string(),
                item_type: ItemType::Folder,
                match_kind: AdoptionMatchKind::LocalOnly,
                local: Some(make_local("LocalDir", ItemType::Folder)),
                remote: None,
                delta_time_secs: None,
                delta_size_bytes: None,
                timestamp_relation: TimestampRelation::Unknown,
                zero_byte_truncation_guard_triggered: false,
                recommended_action: AdoptionAction::UploadToBox,
                recommendation_reason: RecommendationReason::LocalOnlyUploadDefault,
            },
            AdoptionItem {
                item_key: "LocalDir/x.txt".to_string(),
                item_type: ItemType::File,
                match_kind: AdoptionMatchKind::LocalOnly,
                local: Some(make_local("LocalDir/x.txt", ItemType::File)),
                remote: None,
                delta_time_secs: None,
                delta_size_bytes: None,
                timestamp_relation: TimestampRelation::Unknown,
                zero_byte_truncation_guard_triggered: false,
                recommended_action: AdoptionAction::UploadToBox,
                recommendation_reason: RecommendationReason::LocalOnlyUploadDefault,
            },
            AdoptionItem {
                item_key: "ExactHead/mod.txt".to_string(),
                item_type: ItemType::File,
                match_kind: AdoptionMatchKind::Modified,
                local: Some(make_local("ExactHead/mod.txt", ItemType::File)),
                remote: Some(make_remote("f-em", "ExactHead/mod.txt", ItemType::File)),
                delta_time_secs: Some(500),
                delta_size_bytes: Some(50),
                timestamp_relation: TimestampRelation::LocalNewer,
                zero_byte_truncation_guard_triggered: false,
                recommended_action: AdoptionAction::UseLocal,
                recommendation_reason: RecommendationReason::LocalNewerTimestamp,
            },
            AdoptionItem {
                item_key: "ExactHead/loc.txt".to_string(),
                item_type: ItemType::File,
                match_kind: AdoptionMatchKind::LocalOnly,
                local: Some(make_local("ExactHead/loc.txt", ItemType::File)),
                remote: None,
                delta_time_secs: None,
                delta_size_bytes: None,
                timestamp_relation: TimestampRelation::Unknown,
                zero_byte_truncation_guard_triggered: false,
                recommended_action: AdoptionAction::UploadToBox,
                recommendation_reason: RecommendationReason::LocalOnlyUploadDefault,
            },
            AdoptionItem {
                item_key: "ExactHead/cld.txt".to_string(),
                item_type: ItemType::File,
                match_kind: AdoptionMatchKind::CloudOnly,
                local: None,
                remote: Some(make_remote("f-ec", "ExactHead/cld.txt", ItemType::File)),
                delta_time_secs: None,
                delta_size_bytes: None,
                timestamp_relation: TimestampRelation::Unknown,
                zero_byte_truncation_guard_triggered: false,
                recommended_action: AdoptionAction::DownloadFromBox,
                recommendation_reason: RecommendationReason::CloudOnlyDownloadDefault,
            },
        ];

        let preview = AdoptionPreview {
            local_dir: PathBuf::from("/home/alice/BoxSync"),
            box_folder_id: "0".to_string(),
            options: AdoptionScanOptions::default(),
            trust_posix_inodes: true,
            summary: AdoptionSummary::default(),
            bulk_copy_anomaly: BulkCopyAnomalyInfo::default(),
            excluded_absent_top_folders: Vec::new(),
            case_collisions: Vec::new(),
            subfolder_summaries: vec![
                SubfolderDiskSummary {
                    rel_path: "ExactHead".to_string(),
                    name: "ExactHead".to_string(),
                    box_folder_id: Some("d-exact".to_string()),
                    local_bytes: 200,
                    local_file_count: 2,
                    cloud_bytes: 100,
                    cloud_file_count: 2,
                    exists_locally: true,
                },
                SubfolderDiskSummary {
                    rel_path: "CloudDir".to_string(),
                    name: "CloudDir".to_string(),
                    box_folder_id: Some("d-cloud".to_string()),
                    local_bytes: 0,
                    local_file_count: 0,
                    cloud_bytes: 100,
                    cloud_file_count: 2,
                    exists_locally: false,
                },
            ],
            exact_matches_omitted: 5,
            non_exact_items_omitted: 0,
            items,
        };

        let mut modal = AdoptionModalState::open(
            "/home/alice/BoxSync".to_string(),
            "0".to_string(),
            "Box".to_string(),
            SyncMode::ActiveTwoWay,
        );
        modal.apply_preview(preview);

        // 1. Overriding `CloudDir` -> `Exclude` cascades to `CloudDir/a.pdf` & `CloudDir/sub/b.pdf`
        //    AND clears any stale child override under `CloudDir`!
        let child_a = modal.preview.as_ref().unwrap().items[1].clone();
        modal.set_override(&child_a, AdoptionAction::DeleteFromBox);
        assert_eq!(modal.count_planned_remote_file_deletes(), 1);

        let cloud_dir = modal.preview.as_ref().unwrap().items[0].clone();
        modal.set_override(&cloud_dir, AdoptionAction::Exclude);
        assert!(!modal.overrides.contains_key("CloudDir/a.pdf"));
        assert_eq!(modal.count_planned_remote_file_deletes(), 0);
        let child_b = modal.preview.as_ref().unwrap().items[2].clone();
        assert_eq!(
            modal.inherited_blocking_ancestor(&child_a),
            Some(("CloudDir".to_string(), AdoptionAction::Exclude))
        );
        assert_eq!(modal.effective_action(&child_a), AdoptionAction::Exclude);
        assert_eq!(modal.effective_action(&child_b), AdoptionAction::Exclude);

        // 2. Overriding `LocalDir` -> `LeaveAlone` cascades to `LocalDir/x.txt` without touching child!
        let local_dir = modal.preview.as_ref().unwrap().items[3].clone();
        let local_x = modal.preview.as_ref().unwrap().items[4].clone();
        modal.set_override(&local_dir, AdoptionAction::LeaveAlone);
        assert_eq!(
            modal.inherited_blocking_ancestor(&local_x),
            Some(("LocalDir".to_string(), AdoptionAction::LeaveAlone))
        );
        assert_eq!(modal.effective_action(&local_x), AdoptionAction::LeaveAlone);

        // 3. Skipping compacted `ExactHead` via top-folder toggle cascades to Modified, LocalOnly, and CloudOnly!
        modal.set_top_folder_skipped("ExactHead", true, true);
        assert!(modal.is_top_folder_skipped("ExactHead", true));
        let eh_mod = &modal.preview.as_ref().unwrap().items[5];
        let eh_loc = &modal.preview.as_ref().unwrap().items[6];
        let eh_cld = &modal.preview.as_ref().unwrap().items[7];
        assert_eq!(modal.effective_action(eh_mod), AdoptionAction::LeaveAlone);
        assert_eq!(modal.effective_action(eh_loc), AdoptionAction::LeaveAlone);
        assert_eq!(modal.effective_action(eh_cld), AdoptionAction::Exclude);

        // Every single item in the diff is now excluded/left-alone -> 0 uploads, 0 downloads!
        let counts = modal.plan_summary_counts();
        assert_eq!(counts.uploads, 0);
        assert_eq!(counts.downloads, 0);
        assert_eq!(counts.left_alone_or_excluded, 8);

        // 4. Reset overrides & test `exclude_all_cloud_only` + explicit parent `DownloadFromBox` cascade!
        modal.overrides.clear();
        modal.set_exclude_all_cloud_only(true);
        assert_eq!(modal.effective_action(&cloud_dir), AdoptionAction::Exclude);
        assert_eq!(modal.effective_action(&child_a), AdoptionAction::Exclude);
        assert_eq!(
            modal.effective_action(&modal.preview.as_ref().unwrap().items[7]),
            AdoptionAction::Exclude
        );
        modal.set_override(&cloud_dir, AdoptionAction::DownloadFromBox);
        assert_eq!(
            modal.effective_action(&child_a),
            AdoptionAction::DownloadFromBox
        );
        assert_eq!(
            modal.effective_action(&child_b),
            AdoptionAction::DownloadFromBox
        );
        assert_eq!(
            modal.effective_action(&modal.preview.as_ref().unwrap().items[7]),
            AdoptionAction::Exclude
        );
        assert!(modal.build_plan().exclude_all_cloud_only);
    }

    #[test]
    fn test_ui_preferences_state_persistence_and_view_filters() {
        use crate::views::folders::folder_item_matches_search;
        use crate::views::overview::format_with_commas;
        use crate::views::recovery::activity_matches_filter;
        use openboxsync_core::db::ActivityLevel;

        let tmp = tempfile::TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("OpenBoxSync.AppImage.home"));

        let mut app = UiAppState::new(paths.clone(), ActiveTab::Overview);
        assert_eq!(app.prefs.theme, UiTheme::Dark);
        assert_eq!(app.prefs.density, UiDensity::Normal);
        assert!(!app.show_technical());

        app.set_theme(UiTheme::Light);
        app.set_density(UiDensity::Comfortable);
        app.set_show_technical_details(true);
        assert!(!app.prefs_applied);

        // Fresh UI launch reloads persisted preferences from `<state_root>/ui_prefs.json`
        let reloaded = UiAppState::new(paths, ActiveTab::Overview);
        assert_eq!(reloaded.prefs.theme, UiTheme::Light);
        assert_eq!(reloaded.prefs.density, UiDensity::Comfortable);
        assert!(reloaded.show_technical());

        // Folder tree recursive search filter matches both direct names and nested loaded children
        let mut search_app = reloaded;
        let parent_dir = BoxFolderItemDto {
            id: "10".to_string(),
            name: "Projects".to_string(),
            item_type: "folder".to_string(),
            size: None,
            modified_at: None,
            selected_root_id: None,
            sync_mode: None,
        };
        let nested_file = BoxFolderItemDto {
            id: "11".to_string(),
            name: "Quarterly_Report.pdf".to_string(),
            item_type: "file".to_string(),
            size: Some(4096),
            modified_at: None,
            selected_root_id: None,
            sync_mode: None,
        };
        search_app.folder_cache.apply_listing(
            BoxFolderListing {
                folder_id: "10".to_string(),
                entries: vec![nested_file.clone()],
                next_marker: None,
                total_count: Some(1),
            },
            false,
        );
        assert!(folder_item_matches_search(&search_app, &parent_dir, ""));
        assert!(folder_item_matches_search(
            &search_app,
            &parent_dir,
            "quarterly"
        ));
        assert!(!folder_item_matches_search(
            &search_app,
            &parent_dir,
            "photos"
        ));
        assert!(folder_item_matches_search(
            &search_app,
            &nested_file,
            "report"
        ));

        // Activity log category & search filtering
        let upload_entry = ActivityEntry {
            id: 1,
            created_at: "2026-12-01T19:00:00Z".to_string(),
            level: ActivityLevel::Info,
            category: "file_uploaded".to_string(),
            sync_root_id: Some(1),
            box_id: Some("f1".to_string()),
            rel_path: Some("notes.txt".to_string()),
            message: "Uploaded notes.txt (12 KB)".to_string(),
            details_json: None,
        };
        let warn_entry = ActivityEntry {
            id: 2,
            created_at: "2026-12-01T19:01:00Z".to_string(),
            level: ActivityLevel::Warn,
            category: "sync".to_string(),
            sync_root_id: Some(1),
            box_id: None,
            rel_path: None,
            message: "Skipped read-only file".to_string(),
            details_json: None,
        };
        assert!(activity_matches_filter(
            &upload_entry,
            ActivityFilter::All,
            ""
        ));
        assert!(activity_matches_filter(
            &upload_entry,
            ActivityFilter::Transfers,
            "notes"
        ));
        assert!(!activity_matches_filter(
            &upload_entry,
            ActivityFilter::Warnings,
            ""
        ));
        assert!(activity_matches_filter(
            &warn_entry,
            ActivityFilter::Warnings,
            "read-only"
        ));
        assert!(!activity_matches_filter(
            &warn_entry,
            ActivityFilter::Transfers,
            ""
        ));

        // Comma number formatting for summary cards
        assert_eq!(format_with_commas(0), "0");
        assert_eq!(format_with_commas(999), "999");
        assert_eq!(format_with_commas(1_000), "1,000");
        assert_eq!(format_with_commas(190_118), "190,118");

        // Scoped mount-point browse state & badge path collection for non-root synced folders
        search_app.daemon_status = Some(DaemonStatus {
            pid: 42,
            version: Some(openboxsync_core::APP_VERSION.to_string()),
            uptime_secs: 10,
            state_root: search_app.paths.root().display().to_string(),
            phase: openboxsync_core::ipc::DaemonPhase::Idle,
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
            roots: vec![RootStatusSummary {
                id: 7,
                box_folder_id: "10".to_string(),
                name: "Projects".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                effective_path: "/home/alice/Projects".to_string(),
                enabled: true,
                watched_by_inotify: true,
                tracked_items: 1,
                last_full_scan_at: None,
                scan_priority: openboxsync_core::db::RootScanPriority::Normal,
                backup_delete_policy: None,
                oversized_file_policy: None,
                incompatible_name_policy: None,
                backup_progress: None,
                excluded_rel_paths: Vec::new(),
                excluded_box_ids: Vec::new(),
            }],
            queue: openboxsync_core::ipc::QueueMetricsDto::default(),
            active_transfers: Vec::new(),
            recent_transfers: Vec::new(),
            active_operation: None,
            queued_operations: Vec::new(),
            queued_operations_total: 0,
            pending_conflicts: 0,
            rejected_uploads_count: 0,
            warnings: Vec::new(),
            recovery_issues: Vec::new(),
            circuit_breaker: None,
            circuit_breakers: Vec::new(),
            move_rejections: Vec::new(),
            update_status: None,
            transfer_settings: None,
            api_telemetry: None,
            alert_email: None,
            max_upload_size_bytes: None,
            last_sync_at: None,
            last_error: None,
        });
        search_app.open_mount_tree(7, "10", MountTreeFilter::All);
        assert_eq!(search_app.active_tab, ActiveTab::Folders);
        assert!(search_app.expanded_mount_points.contains(&7));
        assert_eq!(search_app.mount_filter_for(7), MountTreeFilter::All);
        assert!(search_app.expanded_folders.contains("10"));
        let scoped_badges = search_app.collect_visible_badge_query_paths();
        assert!(scoped_badges.contains(&"/home/alice/Projects".to_string()));
        let expected_report = Path::new("/home/alice/Projects")
            .join("Quarterly_Report.pdf")
            .display()
            .to_string();
        assert!(scoped_badges.contains(&expected_report));
    }

    #[test]
    fn test_status_action_queue_fifo_dedup_cancel_retry_and_dirty_modal_queue() {
        let mut q = StatusActionQueue::default();
        let k1 = path_action_key("/data/Box/FolderA/");
        let k2 = path_action_key("/data/Box/FolderB");
        let k3 = path_action_key("/data/Box/file.xlsx");

        // Enqueue 3 distinct actions; duplicate click on FolderA while queued is ignored.
        let id1 = q
            .enqueue(
                k1.clone(),
                "FolderA".to_string(),
                "Make Online-Only",
                "Online-Only",
                StatusActionSpec::MakeSubtreeOnlineOnly {
                    path: "/data/Box/FolderA".to_string(),
                },
            )
            .expect("first enqueue");
        assert!(
            q.enqueue(
                path_action_key("/data/Box/FolderA"),
                "FolderA".to_string(),
                "Make Online-Only",
                "Online-Only",
                StatusActionSpec::MakeSubtreeOnlineOnly {
                    path: "/data/Box/FolderA".to_string(),
                },
            )
            .is_none(),
            "duplicate click for active target_key must be deduplicated"
        );
        let id2 = q
            .enqueue(
                k2.clone(),
                "FolderB".to_string(),
                "Make Online-Only",
                "Online-Only",
                StatusActionSpec::MakeSubtreeOnlineOnly {
                    path: "/data/Box/FolderB".to_string(),
                },
            )
            .expect("second enqueue");
        let id3 = q
            .enqueue(
                k3.clone(),
                "file.xlsx".to_string(),
                "Skip on This PC",
                "Skipping",
                StatusActionSpec::DeselectSubtree {
                    root_id: 1,
                    root_name: "Box".to_string(),
                    rel_path_prefix: "file.xlsx".to_string(),
                    dirty_policy: openboxsync_core::ipc::DeselectDirtyPolicyDto::AbortIfDirty,
                },
            )
            .expect("third enqueue");

        assert_eq!(q.counts().queued, 3);
        assert!(!q.expanded);

        // Start id1, cancel id2 while queued, fail id3 -> auto-expands details panel.
        q.mark_started(id1);
        assert_eq!(q.current_running().map(|r| r.id), Some(id1));
        assert!(q.cancel_queued(id2));
        assert!(
            !q.cancel_queued(id1),
            "running item cannot be queue-cancelled"
        );

        q.mark_succeeded(id1, "Online-Only (0 B)".to_string());
        q.mark_started(id3);
        q.mark_failed(
            id3,
            friendly_action_error(Some("sync_busy"), "[sync_busy] busy", false),
            "[sync_busy] busy".to_string(),
        );
        assert!(q.expanded, "failures must auto-expand details checklist");
        assert!(q.latest_issue_for_target(&k3).is_some());
        assert!(q.latest_issue_for_target(&k1).is_none());

        // Retrying all failed re-enqueues id3 as a fresh queued job and supersedes the old error.
        let retried = q.retry_all_failed();
        assert_eq!(retried.len(), 1);
        let new_id3 = retried[0].0;
        assert_ne!(new_id3, id3);
        assert_eq!(q.counts().failed, 0);
        assert_eq!(q.counts().queued, 1);
        assert!(q.active_for_target(&k3).is_some());

        // Mark as NeedsDecision, then supersede via follow-up enqueue (simulating dirty modal choice).
        q.mark_started(new_id3);
        q.mark_needs_decision(new_id3, "1 unsynced file".to_string());
        assert_eq!(q.counts().needs_decision, 1);
        let follow_id = q
            .enqueue(
                k3.clone(),
                "file.xlsx".to_string(),
                "Upload & Skip",
                "Uploading & skipping",
                StatusActionSpec::DeselectSubtree {
                    root_id: 1,
                    root_name: "Box".to_string(),
                    rel_path_prefix: "file.xlsx".to_string(),
                    dirty_policy:
                        openboxsync_core::ipc::DeselectDirtyPolicyDto::UploadDirtyThenRemove,
                },
            )
            .expect("follow-up enqueue must supersede NeedsDecision");
        assert_eq!(q.counts().needs_decision, 0);
        q.mark_started(follow_id);
        q.mark_succeeded(follow_id, "Skipped".to_string());
        assert!(q.latest_issue_for_target(&k3).is_none());

        q.clear_finished();
        assert!(q.is_empty());

        // FIFO dirty modal queue never overwrites earlier dirty choices.
        let tmp = tempfile::TempDir::new().unwrap();
        let mut app = UiAppState::new(
            AppPaths::from_root(tmp.path().join("st")),
            ActiveTab::Folders,
        );
        app.push_dirty_modal(DirtyDeselectModal {
            root_id: 1,
            root_name: "Box".to_string(),
            rel_path_prefix: Some("Dir1".to_string()),
            dirty_paths: vec!["Dir1/a.txt".to_string()],
        });
        app.push_dirty_modal(DirtyDeselectModal {
            root_id: 1,
            root_name: "Box".to_string(),
            rel_path_prefix: Some("Dir2".to_string()),
            dirty_paths: vec!["Dir2/b.txt".to_string()],
        });
        assert_eq!(
            app.dirty_modal
                .as_ref()
                .and_then(|m| m.rel_path_prefix.as_deref()),
            Some("Dir1")
        );
        assert_eq!(app.dirty_modal_queue.len(), 1);
        app.close_dirty_modal();
        assert_eq!(
            app.dirty_modal
                .as_ref()
                .and_then(|m| m.rel_path_prefix.as_deref()),
            Some("Dir2")
        );
        app.close_dirty_modal();
        assert!(app.dirty_modal.is_none());
    }

    #[test]
    fn test_unified_mount_point_hierarchy_and_auto_expand() {
        let mk_root =
            |id: i64, box_id: &str, name: &str, mode: SyncMode, path: &str| RootStatusSummary {
                id,
                box_folder_id: box_id.to_string(),
                name: name.to_string(),
                sync_mode: mode,
                effective_path: path.to_string(),
                enabled: true,
                watched_by_inotify: mode != SyncMode::OnlineOnly,
                tracked_items: if mode == SyncMode::OnlineOnly { 0 } else { 100 },
                last_full_scan_at: None,
                scan_priority: openboxsync_core::db::RootScanPriority::Normal,
                backup_delete_policy: None,
                oversized_file_policy: None,
                incompatible_name_policy: None,
                backup_progress: None,
                excluded_rel_paths: Vec::new(),
                excluded_box_ids: Vec::new(),
            };

        let box_root = mk_root(1, "0", "Box", SyncMode::ActiveTwoWay, "/data/Box");
        let child_z = mk_root(2, "20", "Papers", SyncMode::OnlineOnly, "/data/Box/Papers");
        let child_a = mk_root(
            3,
            "30",
            "Archive",
            SyncMode::OnlineOnly,
            "/data/Box/Archive",
        );
        let child_nested = mk_root(4, "40", "2025", SyncMode::OnlineOnly, "/data/Box/Work/2025");
        let standalone_online = mk_root(
            5,
            "50",
            "SharedMedia",
            SyncMode::OnlineOnly,
            "/mnt/ext/SharedMedia",
        );
        let all_roots = vec![
            box_root.clone(),
            child_z.clone(),
            child_a.clone(),
            child_nested.clone(),
            standalone_online.clone(),
        ];

        // Top-level mount points exclude carved-out child OnlineOnly mounts, but keep standalone OnlineOnly mounts.
        let top_ids: Vec<i64> = top_level_sync_roots(&all_roots)
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(top_ids, vec![1, 5]);

        // Carved-out children are grouped under their parent disk mount and sorted by path.
        let children = child_online_only_roots(&all_roots, &box_root);
        let child_rels: Vec<String> = children
            .iter()
            .map(|c| relative_display_in_parent(&box_root, c))
            .collect();
        assert_eq!(child_rels, vec!["Archive", "Papers", "Work/2025"]);
        assert!(child_online_only_roots(&all_roots, &standalone_online).is_empty());

        // Auto-expand expands first top-level mount once, preserves manual collapse, and prunes removed roots.
        let tmp = tempfile::TempDir::new().unwrap();
        let mut app = UiAppState::new(
            AppPaths::from_root(tmp.path().join("st")),
            ActiveTab::Overview,
        );
        app.sync_mount_point_tree_state(&all_roots);
        assert!(app.expanded_mount_points.contains(&1));
        assert!(!app.expanded_mount_points.contains(&5));
        assert!(app.expanded_folders.contains("0"));

        // Manual collapse stays collapsed on subsequent daemon status polls.
        app.expanded_mount_points.remove(&1);
        app.sync_mount_point_tree_state(&all_roots);
        assert!(!app.expanded_mount_points.contains(&1));

        // Opening a specific mount filter expands it and activates Folders tab.
        app.open_mount_tree(1, "0", MountTreeFilter::OnlineOnly);
        assert_eq!(app.active_tab, ActiveTab::Folders);
        assert!(app.expanded_mount_points.contains(&1));
        assert_eq!(app.mount_filter_for(1), MountTreeFilter::OnlineOnly);

        // Removing root 1 prunes its filter/expansion state.
        app.sync_mount_point_tree_state(&[standalone_online]);
        assert!(!app.expanded_mount_points.contains(&1));
        assert_eq!(app.mount_filter_for(1), MountTreeFilter::All);

        // Add Mount Point modal resets search, expands root "0", and navigates to Folders.
        app.active_tab = ActiveTab::Overview;
        app.add_mount_search = "stale".to_string();
        app.open_add_mount_modal();
        assert!(app.add_mount_modal_open);
        assert!(app.add_mount_search.is_empty());
        assert_eq!(app.active_tab, ActiveTab::Folders);
        assert!(app.expanded_folders.contains("0"));
    }

    #[test]
    fn test_daemon_starting_state_and_unreachable_error_suppression() {
        assert!(is_daemon_unreachable_error(
            "daemon socket not available at /tmp/run.sock: No such file or directory (os error 2)"
        ));
        assert!(is_daemon_unreachable_error("IPC request timed out"));
        assert!(!is_daemon_unreachable_error(
            "[invalid_cache_dir] cache directory cannot be inside a sync root"
        ));

        let tmp = tempfile::TempDir::new().unwrap();
        let mut app = UiAppState::new(
            AppPaths::from_root(tmp.path().join("st")),
            ActiveTab::Folders,
        );
        // Before connecting, socket errors should not spam the hydration banner.
        assert!(!app.is_daemon_starting());
        assert!(app.should_suppress_hydration_error_banner(
            "daemon socket not available at /tmp/run.sock: No such file or directory (os error 2)"
        ));

        app.last_ipc_error = Some("daemon socket not available".to_string());
        app.mark_daemon_starting(std::time::Duration::from_secs(30));
        assert!(app.is_daemon_starting());
        assert!(app.last_ipc_error.is_none());

        // Once connected, genuine hydration errors are surfaced while socket errors are suppressed.
        app.daemon_status = Some(DaemonStatus {
            version: Some("0.4.3".to_string()),
            pid: 1,
            uptime_secs: 5,
            state_root: tmp.path().display().to_string(),
            phase: openboxsync_core::ipc::DaemonPhase::Idle,
            paused: false,
            headless_mode: false,
            system_mode: false,
            auth_configured: true,
            auth_health: openboxsync_core::startup::AuthHealth::Healthy,
            autostart_enabled: false,
            desktop_shortcut_enabled: true,
            badges_enabled: false,
            notification_mode: openboxsync_core::ipc::NotificationMode::default(),
            default_shared_link_access: openboxsync_core::sharing::SharedLinkAccess::default(),
            allowed_shared_link_access_levels: Vec::new(),
            watched_roots_count: 0,
            queue: openboxsync_core::ipc::QueueMetricsDto::default(),
            pending_conflicts: 0,
            rejected_uploads_count: 0,
            warnings: Vec::new(),
            recovery_issues: Vec::new(),
            circuit_breaker: None,
            circuit_breakers: Vec::new(),
            move_rejections: Vec::new(),
            update_status: None,
            transfer_settings: None,
            api_telemetry: None,
            alert_email: None,
            max_upload_size_bytes: None,
            last_sync_at: None,
            last_error: None,
            active_transfers: Vec::new(),
            recent_transfers: Vec::new(),
            active_operation: None,
            queued_operations: Vec::new(),
            queued_operations_total: 0,
            roots: Vec::new(),
        });
        assert!(!app.is_daemon_starting());
        assert!(!app.should_suppress_hydration_error_banner(
            "[invalid_cache_dir] cache directory cannot be inside a sync root"
        ));
        assert!(app.should_suppress_hydration_error_banner(
            "daemon socket not available at /tmp/run.sock: Connection refused"
        ));
    }

    #[test]
    fn test_ignore_pattern_builder_formatting_and_boxignore_editor_sync() {
        assert_eq!(
            format_ignore_builder_pattern(IgnorePatternBuilderKind::Extension, "pyc").as_deref(),
            Some("*.pyc")
        );
        assert_eq!(
            format_ignore_builder_pattern(IgnorePatternBuilderKind::Extension, ".log").as_deref(),
            Some("*.log")
        );
        assert_eq!(
            format_ignore_builder_pattern(IgnorePatternBuilderKind::Extension, "*.tmp").as_deref(),
            Some("*.tmp")
        );
        assert_eq!(
            format_ignore_builder_pattern(IgnorePatternBuilderKind::Extension, "a/b"),
            None
        );
        assert_eq!(
            format_ignore_builder_pattern(IgnorePatternBuilderKind::FolderName, "__pycache__")
                .as_deref(),
            Some("__pycache__/")
        );
        assert_eq!(
            format_ignore_builder_pattern(IgnorePatternBuilderKind::FolderName, "bin/Release/")
                .as_deref(),
            Some("bin/Release/")
        );
        assert_eq!(
            format_ignore_builder_pattern(IgnorePatternBuilderKind::KeepNegation, "important.log")
                .as_deref(),
            Some("!important.log")
        );
        assert_eq!(
            format_ignore_builder_pattern(IgnorePatternBuilderKind::KeepNegation, "!keep.tmp")
                .as_deref(),
            Some("!keep.tmp")
        );

        // Verify draft preview state is isolated from Live Path Tester state and stale roots reset.
        let mut ig = IgnoreRulesUiState {
            scope_root_id: Some(99),
            test_root_id: Some(99),
            advisor_root_id: Some(99),
            boxignore_editor_root_id: Some(99),
            boxignore_editor_text: "stale".to_string(),
            boxignore_editor_dirty: true,
            pattern_input: "pyc".to_string(),
            last_previewed_draft: Some((None, "*.pyc".to_string())),
            draft_preview_error: Some("bad draft".to_string()),
            test_sample_path: "src/app.py".to_string(),
            test_error: Some("tester error".to_string()),
            ..IgnoreRulesUiState::default()
        };
        ig.clear_draft();
        assert!(ig.pattern_input.is_empty());
        assert!(ig.draft_preview_error.is_none());
        assert_eq!(ig.test_sample_path, "src/app.py");
        assert_eq!(ig.test_error.as_deref(), Some("tester error"));

        ig.apply_snapshot(IgnoreRulesSnapshotDto {
            protected_builtin_patterns: Vec::new(),
            presets: Vec::new(),
            profile_bundles: Vec::new(),
            global_rules: Vec::new(),
            per_root_rules: Vec::new(),
        });
        assert!(ig.scope_root_id.is_none());
        assert!(ig.test_root_id.is_none());
        assert!(ig.advisor_root_id.is_none());
        assert!(ig.boxignore_editor_root_id.is_none());
        assert!(ig.boxignore_editor_text.is_empty());
        assert!(!ig.boxignore_editor_dirty);
    }

    #[test]
    fn test_adoption_step1_config_change_invalidates_stale_preview_and_override() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir_a = tmp.path().join("BoxOld");
        let dir_b = tmp.path().join("BoxNew");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();

        let mut modal = AdoptionModalState::open(
            dir_a.display().to_string(),
            "0".to_string(),
            "Box".to_string(),
            SyncMode::ActiveTwoWay,
        );
        modal.local_override_path = Some(dir_a.display().to_string());
        modal.active_job_id = Some("scan-1".to_string());
        modal.apply_preview(AdoptionPreview {
            local_dir: dir_a.clone(),
            box_folder_id: "0".to_string(),
            options: AdoptionScanOptions::default(),
            trust_posix_inodes: true,
            summary: openboxsync_core::adopt::AdoptionSummary::default(),
            bulk_copy_anomaly: openboxsync_core::adopt::BulkCopyAnomalyInfo::default(),
            items: Vec::new(),
            exact_matches_omitted: 0,
            non_exact_items_omitted: 0,
            excluded_absent_top_folders: Vec::new(),
            subfolder_summaries: Vec::new(),
            case_collisions: Vec::new(),
        });
        assert_eq!(modal.step, AdoptionWizardStep::ReviewDiff);
        assert!(modal.preview_matches_current_inputs());

        // Changing Local Directory via picker or Step 1 input must invalidate stale preview & override.
        let mut app = UiAppState::new(
            AppPaths::from_root(tmp.path().join("ui.home")),
            ActiveTab::Folders,
        );
        app.adoption_modal = Some(modal);
        app.apply_picked_directory(DirPickTarget::AdoptLocalDir, dir_b.clone());

        let updated = app.adoption_modal.as_ref().unwrap();
        assert_eq!(updated.local_dir, dir_b.display().to_string());
        assert!(updated.preview.is_none());
        assert!(updated.local_override_path.is_none());
        assert!(updated.completed_scan_job_id.is_none());
        assert!(!updated.preview_matches_current_inputs());
    }

    #[test]
    fn test_confirm_stop_sync_modal_and_folder_pagination_append_error_preserves_rows() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut app = UiAppState::new(
            AppPaths::from_root(tmp.path().join("ui.home")),
            ActiveTab::Folders,
        );
        let root_path = tmp.path().join("Box").display().to_string();
        app.confirm_stop_sync_modal = Some(ConfirmStopSyncModal {
            root_id: 7,
            root_name: "Box".to_string(),
            effective_path: root_path.clone(),
            sync_mode: SyncMode::ActiveTwoWay,
            target_key: path_action_key(&root_path),
        });
        assert!(app.confirm_stop_sync_modal.is_some());
        assert!(app.action_queue.is_empty());

        // Initial page loads 2 items with a `next_marker`.
        app.folder_cache.apply_listing(
            BoxFolderListing {
                folder_id: "0".to_string(),
                entries: vec![
                    openboxsync_core::ipc::BoxFolderItemDto {
                        id: "10".to_string(),
                        item_type: "folder".to_string(),
                        name: "Alpha".to_string(),
                        size: None,
                        modified_at: None,
                        selected_root_id: None,
                        sync_mode: None,
                    },
                    openboxsync_core::ipc::BoxFolderItemDto {
                        id: "20".to_string(),
                        item_type: "file".to_string(),
                        name: "report.pdf".to_string(),
                        size: Some(1024),
                        modified_at: None,
                        selected_root_id: None,
                        sync_mode: None,
                    },
                ],
                next_marker: Some("m-page-2".to_string()),
                total_count: Some(50),
            },
            false,
        );
        app.folder_cache.set_append_loading("0");
        assert!(app.folder_cache.is_append_loading("0"));

        // Failed `Load More...` (`append = true`) must keep loaded rows & marker intact!
        app.folder_cache
            .set_error_for_load("0", "temporary 503".to_string(), true);
        assert!(!app.folder_cache.is_append_loading("0"));
        assert_eq!(
            app.folder_cache.append_error_for("0"),
            Some("temporary 503")
        );
        match app.folder_cache.state_for("0") {
            FolderChildrenState::Loaded {
                entries,
                next_marker,
                ..
            } => {
                assert_eq!(entries.len(), 2);
                assert_eq!(next_marker.as_deref(), Some("m-page-2"));
            }
            other => panic!("expected Loaded rows preserved on append error, got {other:?}"),
        }
    }

    #[test]
    fn test_ignore_rules_load_error_and_dirty_boxignore_preserved_across_preset_updates() {
        let mut ig = IgnoreRulesUiState {
            busy: false,
            load_error: Some("IPC request timed out".to_string()),
            ..IgnoreRulesUiState::default()
        };
        // Non-spin condition: `load_error.is_some()` prevents auto-refetch loop until Retry/Refresh.
        assert!(ig.snapshot.is_none() && !ig.busy && ig.load_error.is_some());

        ig.boxignore_editor_root_id = Some(1);
        ig.boxignore_editor_text = "*.scratch\nunsaved_user_line/\n".to_string();
        ig.boxignore_editor_dirty = true;

        // Applying a snapshot from a preset toggle (where on-disk `.boxignore` is still `*.scratch\n`)
        // must clear `load_error` AND preserve the user's unsaved `.boxignore` edits.
        ig.apply_snapshot(IgnoreRulesSnapshotDto {
            protected_builtin_patterns: Vec::new(),
            presets: Vec::new(),
            profile_bundles: Vec::new(),
            global_rules: Vec::new(),
            per_root_rules: vec![openboxsync_core::ipc::RootIgnoreRulesDto {
                root_id: 1,
                root_name: "Box".to_string(),
                effective_path: "/tmp/Box".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                glob_rules: Vec::new(),
                has_root_boxignore: true,
                root_boxignore_content: Some("*.scratch\n".to_string()),
            }],
        });
        assert!(ig.load_error.is_none());
        assert!(ig.boxignore_editor_dirty);
        assert_eq!(ig.boxignore_editor_text, "*.scratch\nunsaved_user_line/\n");

        // Once `.boxignore` save completes and snapshot matches editor text, `dirty` clears cleanly.
        ig.apply_snapshot(IgnoreRulesSnapshotDto {
            protected_builtin_patterns: Vec::new(),
            presets: Vec::new(),
            profile_bundles: Vec::new(),
            global_rules: Vec::new(),
            per_root_rules: vec![openboxsync_core::ipc::RootIgnoreRulesDto {
                root_id: 1,
                root_name: "Box".to_string(),
                effective_path: "/tmp/Box".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                glob_rules: Vec::new(),
                has_root_boxignore: true,
                root_boxignore_content: Some("*.scratch\nunsaved_user_line/\n".to_string()),
            }],
        });
        assert!(!ig.boxignore_editor_dirty);
    }

    #[test]
    fn test_timeout_vs_socket_down_and_move_cache_dirty_preservation() {
        assert!(is_daemon_timeout_error("IPC request timed out after 30s"));
        assert!(!is_daemon_socket_down_error(
            "IPC request timed out after 30s"
        ));
        assert!(is_daemon_socket_down_error(
            "daemon socket not available: Connection refused"
        ));

        let tmp = tempfile::TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("ui.home"));
        let mut form = HydrationUiForm::from_paths(&paths);
        let typed_custom = tmp
            .path()
            .join("custom-fast-ssd-cache")
            .display()
            .to_string();
        form.cache_dir_input = typed_custom.clone();
        form.cache_dir_dirty = true;

        // Periodic `GetHydrationStatus` poll arriving after a failed `MoveHydrationCache`
        // (`cache_dir_dirty == true`) must NOT silently revert `cache_dir_input` back to old path!
        let old_dto = HydrationStatusDto {
            cache_dir: paths.default_hydration_cache_dir().display().to_string(),
            default_cache_dir: paths.default_hydration_cache_dir().display().to_string(),
            is_default_cache_dir: true,
            max_cache_bytes: 10 * 1024 * 1024 * 1024,
            idle_evict_secs: 300,
            thumbnailer_guard_bytes: 8 * 1024 * 1024,
            clean_block_count: 0,
            clean_cache_bytes: 0,
            active_read_blocks: 0,
            dirty_file_count: 0,
            dirty_locked_bytes: 0,
            pinned_file_count: 0,
            pinned_bytes: 0,
            mounted_online_only_roots: 1,
        };
        form.sync_from_dto(&old_dto, false);
        assert_eq!(form.cache_dir_input, typed_custom);
        assert!(form.cache_dir_dirty);

        let raw_sock_err =
            "daemon socket not available at /tmp/secret.home/run.sock: No such file or directory";
        let plain_err = friendly_action_error(None, raw_sock_err, false);
        assert!(
            plain_err.contains("restarting or stopped") && !plain_err.contains("run.sock"),
            "friendly_action_error must hide raw socket paths when show_technical is false: {plain_err}"
        );
        let tech_err = friendly_action_error(None, raw_sock_err, true);
        assert!(
            tech_err.contains("run.sock"),
            "friendly_action_error must retain diagnostic socket path when show_technical is true: {tech_err}"
        );
    }

    #[test]
    fn test_alert_email_ui_state_presets_suggestion_and_validation() {
        let mut ui_state = AlertEmailUiState::default();
        let dto = AlertEmailStatusDto::unconfigured(
            0,
            0,
            false,
            Some("researcher@example.edu".to_string()),
        );
        ui_state.apply_loaded_status(dto, false);
        assert_eq!(ui_state.recipients_input, "researcher@example.edu");
        assert_eq!(ui_state.from_address_input, "researcher@example.edu");

        ui_state.apply_smtp_preset(SmtpProviderPreset::Microsoft365);
        assert_eq!(ui_state.smtp_host, "smtp.office365.com");
        assert_eq!(ui_state.smtp_port, "587");
        assert_eq!(ui_state.smtp_security, SmtpSecurityMode::StartTls);

        ui_state.digest_hour_input = "25".to_string();
        assert!(ui_state.build_configure_request().is_err());

        ui_state.digest_hour_input = "8".to_string();
        ui_state.smtp_password = "app-password-1234".to_string();
        let req = ui_state.build_configure_request().unwrap();
        assert_eq!(req.preferred_digest_hour_local, Some(8));
        assert_eq!(req.recipients, vec!["researcher@example.edu"]);
        assert_eq!(
            req.weekly_report,
            Some(WeeklyReportSchedule {
                enabled: true,
                weekday: ReportWeekday::Monday,
                hour: 7,
                minute: 0,
            })
        );

        ui_state.weekly_report_time_input = "99:99".to_string();
        assert!(ui_state.build_weekly_report_schedule().is_err());
        ui_state.weekly_report_weekday = ReportWeekday::Friday;
        ui_state.weekly_report_time_input = "08:30".to_string();
        let sched = ui_state.build_weekly_report_schedule().unwrap();
        assert_eq!(sched.weekday, ReportWeekday::Friday);
        assert_eq!(sched.hour, 8);
        assert_eq!(sched.minute, 30);
    }

    #[test]
    fn test_transfer_pacing_ui_state_sync_dirty_presets_and_validation() {
        let mut ui = TransferPacingUiState::default();
        let dto = TransferSettingsDto {
            max_upload_kbps: 1500,
            max_download_kbps: 3000,
            low_freq_scan_interval_secs: 86_400,
            pacing: AdaptivePacingPolicy {
                metered_network_action: openboxsync_core::pacing::PacingConditionAction::Pause,
                on_battery_action: openboxsync_core::pacing::PacingConditionAction::Throttle,
                on_battery_upload_kbps: 800,
                on_battery_download_kbps: 1600,
                low_battery_action: openboxsync_core::pacing::PacingConditionAction::Pause,
                low_battery_threshold_pct: 30,
                ..AdaptivePacingPolicy::default()
            },
            effective_upload_kbps: 1500,
            effective_download_kbps: 3000,
            pacing_auto_paused: false,
            pacing_active_reason: None,
            environment: openboxsync_core::pacing::SystemPacingEnvironment::default(),
        };
        ui.sync_from_dto(&dto, false);
        assert!(ui.initialized);
        assert!(!ui.dirty);
        assert_eq!(ui.base_upload_kbps_input, "1500");
        assert_eq!(ui.on_battery_up_input, "800");
        assert_eq!(ui.on_battery_down_input, "1600");
        assert_eq!(ui.low_battery_pct_input, "30");

        // User edits form -> periodic status poll with `force = false` must NOT clobber draft.
        ui.base_upload_kbps_input = "750".to_string();
        ui.dirty = true;
        ui.sync_from_dto(&dto, false);
        assert_eq!(ui.base_upload_kbps_input, "750");

        // Presets append valid rules and auto-enable schedule.
        ui.add_work_hours_preset();
        ui.add_overnight_unlimited_preset();
        assert!(ui.policy.schedule_enabled);
        assert_eq!(ui.policy.schedule_rules.len(), 2);

        // Invalid HH:MM draft rejected cleanly.
        ui.new_rule_start = "25:99".to_string();
        assert!(ui.add_draft_schedule_rule().is_err());

        // Valid custom overnight pause window accepted.
        ui.new_rule_start = "23:30".to_string();
        ui.new_rule_end = "05:30".to_string();
        ui.new_rule_pause = true;
        ui.new_rule_label = "Quiet night".to_string();
        ui.add_draft_schedule_rule().unwrap();
        assert_eq!(ui.policy.schedule_rules.len(), 3);
        assert!(ui.policy.schedule_rules[2].pause_sync);

        // Out-of-range battery percentage rejected cleanly.
        ui.low_battery_pct_input = "2".to_string();
        assert!(ui.build_update_payload().is_err());

        ui.low_battery_pct_input = "25".to_string();
        ui.on_battery_up_input = "600".to_string();
        let (up, down, pol) = ui.build_update_payload().unwrap();
        assert_eq!(up, 750);
        assert_eq!(down, 3000);
        assert_eq!(pol.on_battery_upload_kbps, 600);
        assert_eq!(pol.low_battery_threshold_pct, 25);
        assert_eq!(pol.schedule_rules.len(), 3);
    }

    #[test]
    fn test_path_validation_cache_memoizes_and_invalidates_on_root_change() {
        let tmp = tempfile::TempDir::new().unwrap();
        let state_root = tmp.path().join("OpenBoxSync.AppImage.home");
        let cache_dir = tmp.path().join("custom-cache");
        std::fs::create_dir_all(&state_root).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();

        let paths = AppPaths::from_root(&state_root);
        let mut state = UiAppState::new(paths, ActiveTab::Settings);
        let cache_str = cache_dir.display().to_string();

        // Initially valid with no roots -> cached.
        assert!(state
            .validate_hydration_cache_path_cached(&cache_str)
            .is_ok());
        assert_eq!(state.path_validation_cache.entries.len(), 1);
        assert!(state
            .validate_hydration_cache_path_cached(&cache_str)
            .is_ok());
        assert_eq!(state.path_validation_cache.entries.len(), 1);

        // Once a sync root is added at the same directory, the root fingerprint changes and
        // immediately invalidates the cached OK result.
        state.daemon_status = Some(DaemonStatus {
            version: Some(openboxsync_core::APP_VERSION.to_string()),
            pid: 1,
            uptime_secs: 5,
            state_root: state_root.display().to_string(),
            phase: openboxsync_core::ipc::DaemonPhase::Idle,
            paused: false,
            headless_mode: false,
            system_mode: false,
            auth_configured: true,
            auth_health: openboxsync_core::startup::AuthHealth::Healthy,
            autostart_enabled: false,
            desktop_shortcut_enabled: false,
            badges_enabled: false,
            notification_mode: openboxsync_core::ipc::NotificationMode::default(),
            default_shared_link_access: openboxsync_core::sharing::SharedLinkAccess::default(),
            allowed_shared_link_access_levels: Vec::new(),
            watched_roots_count: 1,
            queue: openboxsync_core::ipc::QueueMetricsDto::default(),
            pending_conflicts: 0,
            rejected_uploads_count: 0,
            warnings: Vec::new(),
            recovery_issues: Vec::new(),
            circuit_breaker: None,
            circuit_breakers: Vec::new(),
            move_rejections: Vec::new(),
            update_status: None,
            transfer_settings: None,
            api_telemetry: None,
            alert_email: None,
            max_upload_size_bytes: None,
            last_sync_at: None,
            last_error: None,
            active_transfers: Vec::new(),
            recent_transfers: Vec::new(),
            active_operation: None,
            queued_operations: Vec::new(),
            queued_operations_total: 0,
            roots: vec![RootStatusSummary {
                id: 1,
                box_folder_id: "0".to_string(),
                name: "Box".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                effective_path: cache_str.clone(),
                enabled: true,
                watched_by_inotify: true,
                tracked_items: 0,
                last_full_scan_at: None,
                scan_priority: openboxsync_core::db::RootScanPriority::Normal,
                backup_delete_policy: None,
                oversized_file_policy: None,
                incompatible_name_policy: None,
                backup_progress: None,
                excluded_rel_paths: Vec::new(),
                excluded_box_ids: Vec::new(),
            }],
        });

        let err = state
            .validate_hydration_cache_path_cached(&cache_str)
            .unwrap_err();
        assert!(err.contains("cannot be inside or enclose synced folder"));
    }

    #[test]
    fn test_friendly_action_error_formats_github_404_and_rate_limit() {
        let raw_404 =
            r#"[update_failed] GitHub Releases API returned HTTP 404: {"message":"Not Found"}"#;
        let plain_404 = friendly_action_error(None, raw_404, false);
        assert!(plain_404.contains("No public release is available on GitHub yet"));
        assert!(!plain_404.contains("{\"message\""));

        let tech_404 = friendly_action_error(None, raw_404, true);
        assert!(tech_404.contains("No public release is available on GitHub yet"));
        assert!(tech_404.contains("HTTP 404"));

        let raw_rl =
            "[update_failed] GitHub Releases API returned HTTP 403: GitHub API rate limit reached";
        let plain_rl = friendly_action_error(None, raw_rl, false);
        assert!(plain_rl.contains("rate-limited"));
    }

    #[test]
    fn test_circuit_breaker_arming_is_scoped_and_unrelated_feedback_preserves_in_flight() {
        use openboxsync_core::ipc::{CircuitBreakerReport, DaemonPhase};

        let tmp = tempfile::TempDir::new().unwrap();
        let state_root = tmp.path().join("state");
        let paths = AppPaths::from_root(&state_root);
        let mut state = UiAppState::new(paths, ActiveTab::Recovery);

        let make_cb = |root_id: i64, deletes: usize| CircuitBreakerReport {
            sync_root_id: root_id,
            root_name: format!("Root {root_id}"),
            local_root_path: tmp.path().join(format!("r{root_id}")).display().to_string(),
            detected_file_deletes: deletes,
            already_deleted_before_trip: 0,
            limit: 50,
            total_bytes: (deletes as u64) * 1024,
            topmost_missing_prefixes: Vec::new(),
            folder_summaries: Vec::new(),
            sample_paths: Vec::new(),
            tripped_at: "2026-12-23T00:00:00Z".to_string(),
        };

        let make_status = |cbs: Vec<CircuitBreakerReport>| DaemonStatus {
            version: Some(openboxsync_core::APP_VERSION.to_string()),
            pid: 1,
            uptime_secs: 10,
            state_root: state_root.display().to_string(),
            phase: DaemonPhase::PausedNeedsRecovery,
            paused: false,
            headless_mode: false,
            system_mode: false,
            auth_configured: true,
            auth_health: openboxsync_core::startup::AuthHealth::Healthy,
            autostart_enabled: false,
            desktop_shortcut_enabled: false,
            badges_enabled: false,
            notification_mode: openboxsync_core::ipc::NotificationMode::default(),
            default_shared_link_access: openboxsync_core::sharing::SharedLinkAccess::default(),
            allowed_shared_link_access_levels: Vec::new(),
            watched_roots_count: 2,
            queue: openboxsync_core::ipc::QueueMetricsDto::default(),
            pending_conflicts: 0,
            rejected_uploads_count: 0,
            warnings: Vec::new(),
            recovery_issues: Vec::new(),
            circuit_breaker: cbs.first().cloned(),
            circuit_breakers: cbs,
            move_rejections: Vec::new(),
            update_status: None,
            transfer_settings: None,
            api_telemetry: None,
            alert_email: None,
            max_upload_size_bytes: None,
            last_sync_at: None,
            last_error: None,
            active_transfers: Vec::new(),
            recent_transfers: Vec::new(),
            active_operation: None,
            queued_operations: Vec::new(),
            queued_operations_total: 0,
            roots: Vec::new(),
        };

        // Arming Root 1 (60 deletes) must NOT arm Root 2 (even with the same 60 deletes).
        state.arm_cb_delete_for(1, 60);
        assert!(state.is_cb_delete_armed_for(1, 60));
        assert!(!state.is_cb_delete_armed_for(2, 60));
        assert!(!state.is_cb_delete_armed_for(1, 75));

        // Status poll keeping Root 1 at 60 deletes preserves arming.
        let status_same = make_status(vec![make_cb(1, 60), make_cb(2, 60)]);
        state.reconcile_cb_confirm_delete_armed(&status_same);
        assert!(state.is_cb_delete_armed_for(1, 60));

        // Increasing detected_file_deletes on Root 1 to 75 MUST immediately disarm.
        let status_changed_count = make_status(vec![make_cb(1, 75), make_cb(2, 60)]);
        state.reconcile_cb_confirm_delete_armed(&status_changed_count);
        assert_eq!(state.cb_confirm_delete_armed, None);

        // Re-arm Root 1 at 75; removing Root 1 while Root 2 remains active must also disarm.
        state.arm_cb_delete_for(1, 75);
        let status_root1_cleared = make_status(vec![make_cb(2, 60)]);
        state.reconcile_cb_confirm_delete_armed(&status_root1_cleared);
        assert_eq!(state.cb_confirm_delete_armed, None);

        // Unrelated ActionFeedback (e.g., Pause / Autostart / Dismiss) must NEVER clear
        // cb_action_in_flight_roots, move_copy_in_flight_ids, or badges_action_in_flight.
        state.cb_action_in_flight_roots.insert(1);
        state.cb_action_in_flight_roots.insert(2);
        state.move_copy_in_flight_ids.insert(101);
        state.move_copy_in_flight_ids.insert(202);
        state.badges_action_in_flight = true;

        assert!(state.handle_action_feedback(Ok(("Paused syncing".to_string(), None))));
        assert!(!state.handle_action_feedback(Err("transient warning".to_string())));
        assert!(state.cb_action_in_flight_roots.contains(&1));
        assert!(state.cb_action_in_flight_roots.contains(&2));
        assert!(state.move_copy_in_flight_ids.contains(&101));
        assert!(state.move_copy_in_flight_ids.contains(&202));
        assert!(state.badges_action_in_flight);

        // Non-CB recovery completion (e.g., Revalidate with sync_root_id=None) keeps CB roots in-flight.
        state.handle_recovery_action_finished(None, Ok(("Revalidated".to_string(), None)));
        assert_eq!(state.cb_action_in_flight_roots.len(), 2);

        // Completing Root 1 recovery clears ONLY Root 1.
        state.handle_recovery_action_finished(Some(1), Ok(("Restored".to_string(), None)));
        assert!(!state.cb_action_in_flight_roots.contains(&1));
        assert!(state.cb_action_in_flight_roots.contains(&2));

        // Completing move-copy entry 101 clears ONLY entry 101.
        state.handle_move_copy_action_finished(101, Err("failed".to_string()));
        assert!(!state.move_copy_in_flight_ids.contains(&101));
        assert!(state.move_copy_in_flight_ids.contains(&202));

        // Completing badges toggle clears ONLY badges_action_in_flight.
        assert!(!state.handle_badges_toggled(Err("cancelled".to_string())));
        assert!(!state.badges_action_in_flight);
        assert!(state.cb_action_in_flight_roots.contains(&2));
        assert!(state.move_copy_in_flight_ids.contains(&202));
    }

    #[test]
    fn test_root_nesting_cache_memoizes_and_invalidates_only_on_fingerprint_change() {
        let tmp = tempfile::TempDir::new().unwrap();
        let state_root = tmp.path().join("state");
        let box_dir = tmp.path().join("Box");
        let carved_dir = box_dir.join("Archive");
        let standalone_dir = tmp.path().join("CloudOnly");
        std::fs::create_dir_all(&carved_dir).unwrap();
        std::fs::create_dir_all(&standalone_dir).unwrap();

        let paths = AppPaths::from_root(&state_root);
        let mut state = UiAppState::new(paths, ActiveTab::Folders);

        let make_root = |id: i64, box_id: &str, mode: SyncMode, path: &Path| RootStatusSummary {
            id,
            box_folder_id: box_id.to_string(),
            name: format!("Root {id}"),
            sync_mode: mode,
            effective_path: path.display().to_string(),
            enabled: true,
            watched_by_inotify: mode != SyncMode::OnlineOnly,
            tracked_items: 0,
            last_full_scan_at: None,
            scan_priority: openboxsync_core::db::RootScanPriority::Normal,
            backup_delete_policy: None,
            oversized_file_policy: None,
            incompatible_name_policy: None,
            backup_progress: None,
            excluded_rel_paths: Vec::new(),
            excluded_box_ids: Vec::new(),
        };

        let roots = vec![
            make_root(1, "0", SyncMode::ActiveTwoWay, &box_dir),
            make_root(2, "200", SyncMode::OnlineOnly, &carved_dir),
            make_root(3, "300", SyncMode::OnlineOnly, &standalone_dir),
        ];

        let top1 = state.top_level_sync_roots_cached(&roots);
        assert_eq!(top1.iter().map(|r| r.id).collect::<Vec<_>>(), vec![1, 3]);
        assert_eq!(state.root_nesting_cache.recompute_count, 1);

        // Repeated calls with identical roots must reuse cached nesting (zero recomputations).
        let children = state.child_online_only_roots_cached(&roots, 1);
        assert_eq!(children.iter().map(|r| r.id).collect::<Vec<_>>(), vec![2]);
        let _ = state.top_level_sync_roots_cached(&roots);
        assert_eq!(state.root_nesting_cache.recompute_count, 1);
        assert_eq!(
            state
                .root_nesting_cache
                .enclosing_disk_root_by_child_id
                .get(&2),
            Some(&1)
        );
        assert_eq!(
            state
                .root_nesting_cache
                .enclosing_disk_root_by_child_id
                .get(&3),
            None
        );

        // Changing roots invalidates the fingerprint and recomputes exactly once.
        let mut updated_roots = roots;
        updated_roots.pop();
        let top2 = state.top_level_sync_roots_cached(&updated_roots);
        assert_eq!(top2.iter().map(|r| r.id).collect::<Vec<_>>(), vec![1]);
        assert_eq!(state.root_nesting_cache.recompute_count, 2);
    }

    #[test]
    fn test_zero_60fps_animated_progress_bars_in_ui_views() {
        let src_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut stack = vec![src_dir];
        let mut offenders = Vec::new();
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap().flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|e| e == "rs") {
                    let text = std::fs::read_to_string(&p).unwrap();
                    let code_part = text.split("#[cfg(test)]").next().unwrap_or(&text);
                    for (idx, line) in code_part.lines().enumerate() {
                        let trimmed = line.trim();
                        if trimmed.starts_with("//") {
                            continue;
                        }
                        if trimmed.contains(".animate(true)") {
                            offenders.push(format!("{}:{}", p.display(), idx + 1));
                        }
                    }
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "found unthrottled 60-FPS `.animate(true)` ProgressBar(s) in UI render code: {offenders:?}"
        );
    }
}
