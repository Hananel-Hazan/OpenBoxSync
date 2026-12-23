//! Navigation tabs, folder listing cache, FIFO status-action queue, and path/root nesting caches.

use super::validation::{
    find_enclosing_disk_root_summary_with_lazy_mounts, is_daemon_socket_down_error,
    is_daemon_timeout_error,
};
use crate::ipc_bridge::StatusActionSpec;
use openboxsync_core::ipc::{BoxFolderItemDto, BoxFolderListing, RootStatusSummary};
use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};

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

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum PathValidationCacheKey {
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
    pub(super) roots_fingerprint: u64,
    pub(super) entries: HashMap<PathValidationCacheKey, (std::time::Instant, Result<(), String>)>,
}

impl PathValidationCache {
    pub(super) fn sync_roots_fingerprint(&mut self, fingerprint: u64) {
        if self.roots_fingerprint != fingerprint {
            self.roots_fingerprint = fingerprint;
            self.entries.clear();
        }
    }

    pub(super) fn get_or_compute<F>(
        &mut self,
        key: PathValidationCacheKey,
        compute: F,
    ) -> Result<(), String>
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

    pub(super) fn matches_roots(&self, roots: &[RootStatusSummary]) -> bool {
        self.fingerprint == Some(compute_roots_validation_fingerprint(roots))
    }
}
