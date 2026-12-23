//! Modal dialog state structs and folder adoption plan helpers.

use super::validation::{expand_tilde_ui_path_default, format_bytes};
use openboxsync_core::adopt::{
    AdoptionAction, AdoptionItem, AdoptionJobKind, AdoptionJobProgress, AdoptionMatchKind,
    AdoptionPlan, AdoptionPolicyPreset, AdoptionPreview, AdoptionReport, AdoptionScanOptions,
    RecommendationReason,
};
use openboxsync_core::db::{ItemType, SyncMode};
use openboxsync_core::ipc::{RootStatusSummary, UnsyncedRemoteFoldersDto};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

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
