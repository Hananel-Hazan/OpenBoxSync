use crate::box_api::BoxApiError;
use crate::db::{DbError, ItemType, SyncMode, SyncRoot};
use crate::ignore::normalize_rel_path;
use crate::reconciler::{path_depth, LocalSnapshotEntry, ReconcileError, RemoteSnapshotEntry};
use crate::startup::StartupError;
use crate::transfers::TransferError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use thiserror::Error;

use super::helpers::{parse_rfc3339_unix_secs, strict_under_any};

/// Default timestamp comparison tolerance (`±2s`) accommodating FAT/exFAT 2-second granularity
/// and Box whole-second RFC 3339 upload timestamps.
pub const DEFAULT_ADOPTION_MTIME_TOLERANCE_SECS: i64 = 2;

/// Minimum number of comparable `SHA-1`-identical files required before evaluating the bulk
/// `cp -r` copy-timestamp reset anomaly detector.
pub const DEFAULT_BULK_COPY_ANOMALY_MIN_SAMPLES: usize = 2;

/// Percentage threshold (`> 80%`) of `SHA-1`-identical files whose `local_mtime` exceeds Box's
/// `content_modified_at` (beyond `mtime_tolerance_secs`) that triggers bulk copy anomaly protection.
pub const DEFAULT_BULK_COPY_ANOMALY_RATIO_PCT: u8 = 80;

/// Temporary filename prefix used for 2-step case-only renames (`A -> .obs-case-tmp-<uuid> -> a`).
pub const CASE_RENAME_TEMP_PREFIX: &str = ".obs-case-tmp-";

/// Temporary filename prefix used when staging case-differing `UseCloud` downloads safely.
pub const ADOPT_DOWNLOAD_STAGE_PREFIX: &str = ".obs-adopt-dl-";

#[derive(Debug, Error)]
pub enum AdoptionError {
    #[error("Box API error: {0}")]
    Api(#[from] BoxApiError),

    #[error("transfer error: {0}")]
    Transfer(#[from] TransferError),

    #[error("database error: {0}")]
    Db(#[from] DbError),

    #[error("startup/path validation error: {0}")]
    Startup(#[from] StartupError),

    #[error("reconcile error: {0}")]
    Reconcile(#[from] ReconcileError),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("invalid adoption directory: {0}")]
    InvalidDirectory(String),

    #[error("in-place folder adoption requires ActiveTwoWay or LowFreqClone mode (got {0:?})")]
    UnsupportedSyncMode(SyncMode),

    #[error("action `{action:?}` is not valid for `{match_kind:?}` item `{item_key}`")]
    InvalidActionOverride {
        item_key: String,
        match_kind: AdoptionMatchKind,
        action: AdoptionAction,
    },

    #[error(
        "explicit confirmation required before deleting {detected_file_deletes} cloud-only files on Box (limit {limit})"
    )]
    MassRemoteDeleteConfirmationRequired {
        detected_file_deletes: usize,
        limit: usize,
        sample_paths: Vec<String>,
    },

    #[error("adoption operation cancelled")]
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdoptionJobKind {
    Scan,
    Execute,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdoptionJobPhase {
    #[default]
    Starting,
    ScanningLocal,
    FetchingRemote,
    HashingFiles,
    BuildingPreview,
    WaitingForSyncLock,
    Executing,
    Completed,
    Failed,
    Cancelled,
}

impl AdoptionJobPhase {
    pub fn label(self) -> &'static str {
        match self {
            Self::Starting => "Starting",
            Self::ScanningLocal => "Scanning local directory",
            Self::FetchingRemote => "Listing Box folders",
            Self::HashingFiles => "Verifying SHA-1 hashes",
            Self::BuildingPreview => "Comparing local & Box snapshots",
            Self::WaitingForSyncLock => "Waiting for active sync cycle",
            Self::Executing => "Applying adoption plan",
            Self::Completed => "Completed",
            Self::Failed => "Failed",
            Self::Cancelled => "Cancelled",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdoptionJobProgress {
    pub phase: AdoptionJobPhase,
    pub message: String,
    #[serde(default)]
    pub elapsed_secs: u64,
    #[serde(default)]
    pub local_dirs_scanned: usize,
    #[serde(default)]
    pub local_entries_found: usize,
    #[serde(default)]
    pub local_bytes_found: u64,
    #[serde(default)]
    pub remote_folders_scanned: usize,
    #[serde(default)]
    pub remote_folders_queued: usize,
    #[serde(default)]
    pub remote_entries_found: usize,
    #[serde(default)]
    pub files_hashed: usize,
    #[serde(default)]
    pub files_to_hash: usize,
    #[serde(default)]
    pub bytes_hashed: u64,
    #[serde(default)]
    pub bytes_to_hash: u64,
    #[serde(default)]
    pub items_applied: usize,
    #[serde(default)]
    pub items_to_apply: usize,
    #[serde(default)]
    pub current_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdoptionScanOptions {
    /// Exclude remote Box folders and nested subdirectories (at any depth) that are absent from
    /// the local directory (`true` by default so previously unselected Box folders are never
    /// crawled or downloaded unless explicitly enabled).
    pub exclude_absent_top_folders: bool,
    /// Timestamp tolerance in seconds (`±2s` default for FAT/exFAT and whole-second RFC 3339).
    pub mtime_tolerance_secs: i64,
    /// Minimum count of comparable `SHA-1`-identical files needed to evaluate bulk copy resets.
    pub bulk_copy_anomaly_min_samples: usize,
    /// Percentage threshold (`80` = strictly `> 80%`) for bulk copy-timestamp reset detection.
    pub bulk_copy_anomaly_ratio_pct: u8,
}

impl Default for AdoptionScanOptions {
    fn default() -> Self {
        Self {
            exclude_absent_top_folders: true,
            mtime_tolerance_secs: DEFAULT_ADOPTION_MTIME_TOLERANCE_SECS,
            bulk_copy_anomaly_min_samples: DEFAULT_BULK_COPY_ANOMALY_MIN_SAMPLES,
            bulk_copy_anomaly_ratio_pct: DEFAULT_BULK_COPY_ANOMALY_RATIO_PCT,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdoptionMatchKind {
    ExactMatch,
    CaseRenameMatch,
    MovedMatch,
    Modified,
    LocalOnly,
    CloudOnly,
}

impl AdoptionMatchKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::ExactMatch => "Exact Match (0 B)",
            Self::CaseRenameMatch => "Case Rename Match (0 B)",
            Self::MovedMatch => "Moved Match (0 B)",
            Self::Modified => "Modified (Content Differs)",
            Self::LocalOnly => "Local Only",
            Self::CloudOnly => "Cloud Only",
        }
    }

    pub fn is_zero_transfer_match(self) -> bool {
        matches!(
            self,
            Self::ExactMatch | Self::CaseRenameMatch | Self::MovedMatch
        )
    }

    pub fn valid_actions(self) -> &'static [AdoptionAction] {
        match self {
            Self::ExactMatch => &[AdoptionAction::AdoptMatched, AdoptionAction::LeaveAlone],
            Self::CaseRenameMatch => &[
                AdoptionAction::AdoptMatched,
                AdoptionAction::UseCloud,
                AdoptionAction::UseLocal,
                AdoptionAction::LeaveAlone,
            ],
            Self::MovedMatch => &[
                AdoptionAction::AdoptMatched,
                AdoptionAction::UseCloud,
                AdoptionAction::UseLocal,
                AdoptionAction::KeepBoth,
                AdoptionAction::LeaveAlone,
            ],
            Self::Modified => &[
                AdoptionAction::UseCloud,
                AdoptionAction::UseLocal,
                AdoptionAction::KeepBoth,
                AdoptionAction::LeaveAlone,
            ],
            Self::LocalOnly => &[
                AdoptionAction::UploadToBox,
                AdoptionAction::LeaveAlone,
                AdoptionAction::DeleteLocal,
            ],
            Self::CloudOnly => &[
                AdoptionAction::DownloadFromBox,
                AdoptionAction::Exclude,
                AdoptionAction::DeleteFromBox,
            ],
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdoptionPolicyPreset {
    #[default]
    SmartRecommended,
    CloudAuthoritative,
    LocalAuthoritative,
    SafeKeepBoth,
}

impl AdoptionPolicyPreset {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SmartRecommended => "smart_recommended",
            Self::CloudAuthoritative => "cloud_authoritative",
            Self::LocalAuthoritative => "local_authoritative",
            Self::SafeKeepBoth => "safe_keep_both",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "smart_recommended" | "smart" | "recommended" => Some(Self::SmartRecommended),
            "cloud_authoritative" | "cloud" => Some(Self::CloudAuthoritative),
            "local_authoritative" | "local" => Some(Self::LocalAuthoritative),
            "safe_keep_both" | "keep_both" => Some(Self::SafeKeepBoth),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::SmartRecommended => "Smart Recommended",
            Self::CloudAuthoritative => "Cloud Authoritative",
            Self::LocalAuthoritative => "Local Authoritative",
            Self::SafeKeepBoth => "Safe Keep-Both",
        }
    }

    /// Resolves the preset's default action for `item` before per-item overrides are applied.
    /// Note: `DeleteFromBox` and `DeleteLocal` are never chosen by any bulk preset.
    pub fn action_for_item(self, item: &AdoptionItem) -> AdoptionAction {
        match (self, item.match_kind) {
            (Self::SmartRecommended, _) => item.recommended_action,

            (Self::CloudAuthoritative, AdoptionMatchKind::ExactMatch) => {
                AdoptionAction::AdoptMatched
            }
            (Self::CloudAuthoritative, AdoptionMatchKind::CaseRenameMatch) => {
                AdoptionAction::AdoptMatched
            }
            (Self::CloudAuthoritative, AdoptionMatchKind::MovedMatch) => AdoptionAction::UseCloud,
            (Self::CloudAuthoritative, AdoptionMatchKind::Modified) => AdoptionAction::UseCloud,
            (Self::CloudAuthoritative, AdoptionMatchKind::LocalOnly) => AdoptionAction::LeaveAlone,
            (Self::CloudAuthoritative, AdoptionMatchKind::CloudOnly) => {
                AdoptionAction::DownloadFromBox
            }

            (Self::LocalAuthoritative, AdoptionMatchKind::ExactMatch) => {
                AdoptionAction::AdoptMatched
            }
            (Self::LocalAuthoritative, AdoptionMatchKind::CaseRenameMatch) => {
                AdoptionAction::AdoptMatched
            }
            (Self::LocalAuthoritative, AdoptionMatchKind::MovedMatch) => AdoptionAction::UseLocal,
            (Self::LocalAuthoritative, AdoptionMatchKind::Modified) => AdoptionAction::UseLocal,
            (Self::LocalAuthoritative, AdoptionMatchKind::LocalOnly) => AdoptionAction::UploadToBox,
            (Self::LocalAuthoritative, AdoptionMatchKind::CloudOnly) => {
                AdoptionAction::DownloadFromBox
            }

            (Self::SafeKeepBoth, AdoptionMatchKind::ExactMatch) => AdoptionAction::AdoptMatched,
            (Self::SafeKeepBoth, AdoptionMatchKind::CaseRenameMatch) => {
                AdoptionAction::AdoptMatched
            }
            (Self::SafeKeepBoth, AdoptionMatchKind::MovedMatch) => AdoptionAction::AdoptMatched,
            (Self::SafeKeepBoth, AdoptionMatchKind::Modified) => AdoptionAction::KeepBoth,
            (Self::SafeKeepBoth, AdoptionMatchKind::LocalOnly) => AdoptionAction::UploadToBox,
            (Self::SafeKeepBoth, AdoptionMatchKind::CloudOnly) => AdoptionAction::DownloadFromBox,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdoptionAction {
    /// Pair `ExactMatch`, `CaseRenameMatch` (via 2-step temp rename), or `MovedMatch` (via local
    /// `mv` to Box's path) directly into SQLite `tracked_items` with `0 B` network transfer.
    AdoptMatched,
    /// Use Box's version/location (`Modified`: overwrite local cleanly with Box's version;
    /// `CaseRenameMatch` / `MovedMatch`: align local path/casing on disk to Box with `0 B` network).
    UseCloud,
    /// Use local version/location (`Modified`: upload new file version with `If-Match: <etag>`
    /// preserving `box_file_id` and `403` read-only fallback; `MovedMatch` / `CaseRenameMatch`:
    /// server-side Box `PUT` move/rename to local path with `0 B` payload transfer and `403` fallback).
    UseLocal,
    /// Preserve both copies (`Modified`: rename local to `<stem> (conflicted copy ...).<ext>`,
    /// download Box's authoritative version, and upload the conflicted copy).
    KeepBoth,
    /// Keep `LocalOnly` (or ignored) item untouched on local disk and persist `ExclusionRuleType::RelPath`
    /// so future scans continue ignoring it without creating any hidden quarantine folder.
    LeaveAlone,
    /// Upload `LocalOnly` file or create `LocalOnly` folder on Box.
    UploadToBox,
    /// Directly unlink `LocalOnly` file or folder from Linux disk (never `$HOME/.local/share/Trash`).
    DeleteLocal,
    /// Download `CloudOnly` file or create `CloudOnly` folder on local disk.
    DownloadFromBox,
    /// Exclude `CloudOnly` item via `ExclusionRule` (`BoxItemId` + `RelPath`) without downloading.
    Exclude,
    /// Delete `CloudOnly` item on Box (`DELETE /files/{id}` or `DELETE /folders/{id}?recursive=true`;
    /// never default, subject to `>50` delete confirmation guard).
    DeleteFromBox,
}

impl AdoptionAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AdoptMatched => "adopt_matched",
            Self::UseCloud => "use_cloud",
            Self::UseLocal => "use_local",
            Self::KeepBoth => "keep_both",
            Self::LeaveAlone => "leave_alone",
            Self::UploadToBox => "upload_to_box",
            Self::DeleteLocal => "delete_local",
            Self::DownloadFromBox => "download_from_box",
            Self::Exclude => "exclude",
            Self::DeleteFromBox => "delete_from_box",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "adopt_matched" | "adopt" => Some(Self::AdoptMatched),
            "use_cloud" | "cloud" => Some(Self::UseCloud),
            "use_local" | "local" => Some(Self::UseLocal),
            "keep_both" => Some(Self::KeepBoth),
            "leave_alone" | "ignore" => Some(Self::LeaveAlone),
            "upload_to_box" | "upload" => Some(Self::UploadToBox),
            "delete_local" => Some(Self::DeleteLocal),
            "download_from_box" | "download" => Some(Self::DownloadFromBox),
            "exclude" => Some(Self::Exclude),
            "delete_from_box" | "delete_remote" => Some(Self::DeleteFromBox),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::AdoptMatched => "Link Existing (0 B)",
            Self::UseCloud => "Use Cloud Version",
            Self::UseLocal => "Use Local Version",
            Self::KeepBoth => "Keep Both Copies",
            Self::LeaveAlone => "Leave Alone (Ignore)",
            Self::UploadToBox => "Upload to Box",
            Self::DeleteLocal => "Delete from Computer",
            Self::DownloadFromBox => "Download from Box",
            Self::Exclude => "Exclude (Do Not Sync)",
            Self::DeleteFromBox => "Delete from Box",
        }
    }

    pub fn is_valid_for(self, kind: AdoptionMatchKind) -> bool {
        kind.valid_actions().contains(&self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimestampRelation {
    LocalNewer,
    CloudNewer,
    WithinTolerance,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecommendationReason {
    IdenticalContentZeroTransfer,
    ZeroByteLocalTruncationGuard,
    ZeroByteCloudTruncationGuard,
    BulkCopyTimestampAnomalyKeepBoth,
    LocalNewerTimestamp,
    CloudNewerTimestamp,
    AmbiguousTimestampKeepBoth,
    LocalOnlyUploadDefault,
    CloudOnlyDownloadDefault,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdoptionLocalMeta {
    pub rel_path: String,
    pub name: String,
    pub item_type: ItemType,
    pub size: u64,
    pub mtime_ns: i64,
    pub mtime_secs: Option<i64>,
    pub dev: Option<i64>,
    pub ino: Option<i64>,
    pub sha1: Option<String>,
}

impl AdoptionLocalMeta {
    pub(super) fn from_snapshot(snap: &LocalSnapshotEntry, sha1: Option<String>) -> Self {
        let mtime_secs = (snap.mtime_ns > 0).then(|| snap.mtime_ns.div_euclid(1_000_000_000));
        Self {
            rel_path: snap.rel_path.clone(),
            name: snap.name.clone(),
            item_type: snap.item_type,
            size: snap.size,
            mtime_ns: snap.mtime_ns,
            mtime_secs,
            dev: snap.dev,
            ino: snap.ino,
            sha1: sha1.or_else(|| snap.sha1.clone()),
        }
    }

    pub(super) fn to_snapshot(&self) -> LocalSnapshotEntry {
        LocalSnapshotEntry {
            rel_path: self.rel_path.clone(),
            name: self.name.clone(),
            item_type: self.item_type,
            size: self.size,
            mtime_ns: self.mtime_ns,
            dev: self.dev,
            ino: self.ino,
            sha1: self.sha1.clone(),
            remote_name: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdoptionRemoteMeta {
    pub box_id: String,
    pub parent_box_id: Option<String>,
    pub rel_path: String,
    pub name: String,
    pub item_type: ItemType,
    pub size: u64,
    pub sha1: Option<String>,
    pub etag: Option<String>,
    pub modified_at: Option<String>,
    pub content_modified_at: Option<String>,
    pub effective_mtime_secs: Option<i64>,
}

impl AdoptionRemoteMeta {
    pub(super) fn from_snapshot(snap: &RemoteSnapshotEntry) -> Self {
        let effective_mtime_secs = snap
            .effective_modified_at()
            .and_then(parse_rfc3339_unix_secs);
        Self {
            box_id: snap.box_id.clone(),
            parent_box_id: snap.parent_box_id.clone(),
            rel_path: snap.rel_path.clone(),
            name: snap.name.clone(),
            item_type: snap.item_type,
            size: snap.size,
            sha1: snap.sha1.clone(),
            etag: snap.etag.clone(),
            modified_at: snap.modified_at.clone(),
            content_modified_at: snap.content_modified_at.clone(),
            effective_mtime_secs,
        }
    }

    pub(super) fn to_snapshot(&self) -> RemoteSnapshotEntry {
        RemoteSnapshotEntry {
            box_id: self.box_id.clone(),
            parent_box_id: self.parent_box_id.clone(),
            rel_path: self.rel_path.clone(),
            name: self.name.clone(),
            item_type: self.item_type,
            size: self.size,
            sha1: self.sha1.clone(),
            etag: self.etag.clone(),
            modified_at: self.modified_at.clone(),
            content_modified_at: self.content_modified_at.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdoptionItem {
    /// Deterministic unique key (`remote.rel_path` when paired with Box, otherwise `local.rel_path`).
    pub item_key: String,
    pub item_type: ItemType,
    pub match_kind: AdoptionMatchKind,
    pub local: Option<AdoptionLocalMeta>,
    pub remote: Option<AdoptionRemoteMeta>,
    /// `local_mtime_secs - remote_mtime_secs` (`> 0` means local is newer; `< 0` means Box is newer).
    pub delta_time_secs: Option<i64>,
    /// `local_size - remote_size` (`> 0` means local is larger; `< 0` means Box is larger).
    pub delta_size_bytes: Option<i64>,
    pub timestamp_relation: TimestampRelation,
    pub zero_byte_truncation_guard_triggered: bool,
    pub recommended_action: AdoptionAction,
    pub recommendation_reason: RecommendationReason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExcludedTopFolder {
    pub box_id: String,
    pub name: String,
    pub rel_path: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BulkCopyAnomalyInfo {
    pub detected: bool,
    pub identical_files_checked: usize,
    pub local_newer_identical_files: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubfolderDiskSummary {
    pub rel_path: String,
    pub name: String,
    pub box_folder_id: Option<String>,
    pub local_bytes: u64,
    pub local_file_count: usize,
    pub cloud_bytes: u64,
    pub cloud_file_count: usize,
    #[serde(default)]
    pub exists_locally: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdoptionCaseCollision {
    pub skipped_rel_path: String,
    pub skipped_name: String,
    pub kept_rel_path: String,
    pub kept_name: String,
    pub item_type: ItemType,
    pub size: u64,
    pub mtime_ns: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdoptionSummary {
    pub exact_matches: usize,
    pub case_rename_matches: usize,
    pub moved_matches: usize,
    pub modified_items: usize,
    pub local_only_items: usize,
    pub cloud_only_items: usize,
    pub excluded_top_folders: usize,
    pub case_collisions: usize,
    pub local_files_hashed: usize,
    pub zero_transfer_bytes_matched: u64,
    pub total_local_bytes: u64,
    pub total_cloud_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdoptionPreview {
    pub local_dir: PathBuf,
    pub box_folder_id: String,
    pub options: AdoptionScanOptions,
    pub trust_posix_inodes: bool,
    pub summary: AdoptionSummary,
    pub bulk_copy_anomaly: BulkCopyAnomalyInfo,
    pub excluded_absent_top_folders: Vec<ExcludedTopFolder>,
    pub case_collisions: Vec<AdoptionCaseCollision>,
    pub subfolder_summaries: Vec<SubfolderDiskSummary>,
    pub items: Vec<AdoptionItem>,
    /// Number of `ExactMatch` items omitted from `items` when compacted for IPC transport
    /// (counts remain fully represented in `summary.exact_matches` and daemon-side cache).
    #[serde(default)]
    pub exact_matches_omitted: usize,
    /// Number of non-`ExactMatch` items omitted from `items` when compacted to stay safely within
    /// Unix IPC payload bounds (the daemon retains the complete preview for execution).
    #[serde(default)]
    pub non_exact_items_omitted: usize,
}

impl AdoptionPreview {
    /// Returns a compact copy safe for Unix-socket IPC transport when `items` exceeds `max_items`,
    /// omitting `ExactMatch` rows (already counted in `summary`) while preserving all differences,
    /// case renames, moves, subfolder summaries, and anomaly metadata.
    pub fn compact_for_ipc(&self, max_items: usize) -> Self {
        self.compact_for_ipc_bounded(max_items, usize::MAX)
    }

    /// Returns a compact copy safe for Unix-socket IPC transport:
    /// 1. When `items.len() > exact_drop_threshold` (or `> max_non_exact_items`), drops `ExactMatch`
    ///    items first (recorded in `exact_matches_omitted`).
    /// 2. If non-exact items still exceed `max_non_exact_items`, retains the highest-priority
    ///    review rows (`Modified` > `CaseRenameMatch` > `MovedMatch` > `LocalOnly` > `CloudOnly`)
    ///    in sorted `item_key` order and records the remainder in `non_exact_items_omitted`.
    pub fn compact_for_ipc_bounded(
        &self,
        exact_drop_threshold: usize,
        max_non_exact_items: usize,
    ) -> Self {
        if self.items.len() <= exact_drop_threshold && self.items.len() <= max_non_exact_items {
            return self.clone();
        }
        let mut kept: Vec<AdoptionItem> = Vec::new();
        let mut exact_omitted = self.exact_matches_omitted;
        for item in &self.items {
            if item.match_kind == AdoptionMatchKind::ExactMatch {
                exact_omitted += 1;
            } else {
                kept.push(item.clone());
            }
        }
        let mut non_exact_omitted = self.non_exact_items_omitted;
        if kept.len() > max_non_exact_items {
            let mut ranked: Vec<(u8, u8, usize, usize)> = kept
                .iter()
                .enumerate()
                .map(|(idx, item)| {
                    let prio = match item.match_kind {
                        AdoptionMatchKind::Modified => 0,
                        AdoptionMatchKind::CaseRenameMatch => 1,
                        AdoptionMatchKind::MovedMatch => 2,
                        AdoptionMatchKind::LocalOnly => 3,
                        AdoptionMatchKind::CloudOnly => 4,
                        AdoptionMatchKind::ExactMatch => 5,
                    };
                    // Prefer shallow head directories ahead of deep files within the same category
                    // so folder-level exclusion/override controls stay visible even on huge trees.
                    let type_rank = if item.item_type == ItemType::Folder {
                        0u8
                    } else {
                        1u8
                    };
                    let depth = path_depth(&item.item_key);
                    (prio, type_rank, depth, idx)
                })
                .collect();
            ranked.sort_unstable();
            ranked.truncate(max_non_exact_items);
            let mut keep_indices: Vec<usize> =
                ranked.into_iter().map(|(_, _, _, idx)| idx).collect();
            keep_indices.sort_unstable();
            non_exact_omitted += kept.len() - keep_indices.len();
            let mut filtered = Vec::with_capacity(keep_indices.len());
            let mut kept_slots: Vec<Option<AdoptionItem>> = kept.into_iter().map(Some).collect();
            for idx in keep_indices {
                if let Some(item) = kept_slots[idx].take() {
                    filtered.push(item);
                }
            }
            kept = filtered;
        }
        Self {
            local_dir: self.local_dir.clone(),
            box_folder_id: self.box_folder_id.clone(),
            options: self.options.clone(),
            trust_posix_inodes: self.trust_posix_inodes,
            summary: self.summary.clone(),
            bulk_copy_anomaly: self.bulk_copy_anomaly.clone(),
            excluded_absent_top_folders: self.excluded_absent_top_folders.clone(),
            case_collisions: self.case_collisions.clone(),
            subfolder_summaries: self.subfolder_summaries.clone(),
            items: kept,
            exact_matches_omitted: exact_omitted,
            non_exact_items_omitted: non_exact_omitted,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdoptionPlan {
    pub preset: AdoptionPolicyPreset,
    /// Per-item action overrides keyed by `item.item_key`, `local.rel_path`, `remote.rel_path`,
    /// or `box:<box_id>`.
    pub overrides: BTreeMap<String, AdoptionAction>,
    /// Required when explicit `DeleteFromBox` overrides exceed `max_local_deletes_per_batch` (`50`).
    pub confirm_mass_remote_delete: bool,
    /// When `true`, all `CloudOnly` items without an explicit per-item or ancestor override
    /// default to `AdoptionAction::Exclude` instead of `DownloadFromBox`.
    #[serde(default)]
    pub exclude_all_cloud_only: bool,
}

impl AdoptionPlan {
    pub fn new(preset: AdoptionPolicyPreset) -> Self {
        Self {
            preset,
            overrides: BTreeMap::new(),
            confirm_mass_remote_delete: false,
            exclude_all_cloud_only: false,
        }
    }

    pub fn with_override(mut self, key: impl Into<String>, action: AdoptionAction) -> Self {
        let raw = key.into();
        let norm = if raw.starts_with("box:") {
            raw
        } else {
            normalize_rel_path(&raw)
        };
        self.overrides.insert(norm, action);
        self
    }

    pub fn with_confirm_mass_remote_delete(mut self, confirm: bool) -> Self {
        self.confirm_mass_remote_delete = confirm;
        self
    }

    pub fn with_exclude_all_cloud_only(mut self, exclude: bool) -> Self {
        self.exclude_all_cloud_only = exclude;
        self
    }

    /// Returns `(action, was_explicit_override)` for `item`, validating compatibility with `item.match_kind`.
    pub fn resolve_action_for(
        &self,
        item: &AdoptionItem,
    ) -> Result<(AdoptionAction, bool), AdoptionError> {
        let lookup = |needle: &str| -> Option<AdoptionAction> {
            self.overrides.get(needle).copied().or_else(|| {
                let norm_needle = normalize_rel_path(needle);
                self.overrides.iter().find_map(|(k, &v)| {
                    (!k.starts_with("box:") && normalize_rel_path(k) == norm_needle).then_some(v)
                })
            })
        };
        let explicit = lookup(&item.item_key)
            .or_else(|| item.local.as_ref().and_then(|l| lookup(&l.rel_path)))
            .or_else(|| item.remote.as_ref().and_then(|r| lookup(&r.rel_path)))
            .or_else(|| {
                item.remote
                    .as_ref()
                    .and_then(|r| self.overrides.get(&format!("box:{}", r.box_id)).copied())
            });

        let (action, is_explicit) = match explicit {
            Some(act) => (act, true),
            None => {
                if self.exclude_all_cloud_only && item.match_kind == AdoptionMatchKind::CloudOnly {
                    (AdoptionAction::Exclude, false)
                } else {
                    (self.preset.action_for_item(item), false)
                }
            }
        };

        if !action.is_valid_for(item.match_kind) {
            return Err(AdoptionError::InvalidActionOverride {
                item_key: item.item_key.clone(),
                match_kind: item.match_kind,
                action,
            });
        }

        Ok((action, is_explicit))
    }

    /// Resolves actions for every item in `items`, applying explicit parent-folder inclusion
    /// cascades (`UploadToBox` on a `LocalOnly` folder under `CloudAuthoritative`, or
    /// `DownloadFromBox` on a `CloudOnly` folder when `exclude_all_cloud_only == true`) to
    /// non-overridden descendants while preserving blocking ancestor precedence.
    pub fn resolve_all_with_cascade<'a>(
        &self,
        items: &'a [AdoptionItem],
    ) -> Result<Vec<(&'a AdoptionItem, AdoptionAction, bool)>, AdoptionError> {
        let mut resolved: Vec<(&'a AdoptionItem, AdoptionAction, bool)> =
            Vec::with_capacity(items.len());
        let mut explicit_upload_local_folders: Vec<String> = Vec::new();
        let mut explicit_download_cloud_folders: Vec<String> = Vec::new();
        let mut explicit_blocking_local_folders: Vec<String> = Vec::new();
        let mut explicit_blocking_remote_folders: Vec<String> = Vec::new();

        for item in items {
            let (act, is_exp) = self.resolve_action_for(item)?;
            if is_exp {
                let is_local_folder = item.item_type == ItemType::Folder
                    || item
                        .local
                        .as_ref()
                        .is_some_and(|l| l.item_type == ItemType::Folder);
                let is_remote_folder = item.item_type == ItemType::Folder
                    || item
                        .remote
                        .as_ref()
                        .is_some_and(|r| r.item_type == ItemType::Folder);
                if is_local_folder {
                    if let Some(ref l) = item.local {
                        match act {
                            AdoptionAction::LeaveAlone | AdoptionAction::DeleteLocal => {
                                explicit_blocking_local_folders.push(l.rel_path.clone());
                            }
                            AdoptionAction::UploadToBox
                                if item.match_kind == AdoptionMatchKind::LocalOnly =>
                            {
                                explicit_upload_local_folders.push(l.rel_path.clone());
                            }
                            _ => {}
                        }
                    }
                }
                if is_remote_folder {
                    if let Some(ref r) = item.remote {
                        match act {
                            AdoptionAction::Exclude
                            | AdoptionAction::DeleteFromBox
                            | AdoptionAction::LeaveAlone => {
                                explicit_blocking_remote_folders.push(r.rel_path.clone());
                            }
                            AdoptionAction::DownloadFromBox
                                if item.match_kind == AdoptionMatchKind::CloudOnly =>
                            {
                                explicit_download_cloud_folders.push(r.rel_path.clone());
                            }
                            _ => {}
                        }
                    }
                }
            }
            resolved.push((item, act, is_exp));
        }

        if !explicit_upload_local_folders.is_empty() || !explicit_download_cloud_folders.is_empty()
        {
            for (item, act, is_exp) in &mut resolved {
                if *is_exp {
                    continue;
                }
                match item.match_kind {
                    AdoptionMatchKind::LocalOnly => {
                        if let Some(ref l) = item.local {
                            let blocked =
                                strict_under_any(&l.rel_path, &explicit_blocking_local_folders);
                            if !blocked
                                && strict_under_any(&l.rel_path, &explicit_upload_local_folders)
                            {
                                *act = AdoptionAction::UploadToBox;
                            }
                        }
                    }
                    AdoptionMatchKind::CloudOnly => {
                        if let Some(ref r) = item.remote {
                            let blocked =
                                strict_under_any(&r.rel_path, &explicit_blocking_remote_folders);
                            if !blocked
                                && strict_under_any(&r.rel_path, &explicit_download_cloud_folders)
                            {
                                *act = AdoptionAction::DownloadFromBox;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        Ok(resolved)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdoptionExecuteRequest {
    pub box_folder_id: String,
    pub root_name: String,
    pub sync_mode: SyncMode,
    pub local_path: PathBuf,
    pub local_override_path: Option<PathBuf>,
    pub plan: AdoptionPlan,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdoptionReport {
    pub sync_root: SyncRoot,
    pub adopted_matched: usize,
    pub case_renames_applied: usize,
    pub local_moves_applied: usize,
    pub remote_moves_applied: usize,
    pub uploads: usize,
    pub downloads: usize,
    pub conflicts_kept_both: usize,
    pub left_alone_excluded: usize,
    pub cloud_excluded: usize,
    pub absent_top_folders_excluded: usize,
    pub local_deletes: usize,
    pub remote_deletes: usize,
    pub read_only_preserved: usize,
    pub uploads_rejected: usize,
    #[serde(default)]
    pub deferred_to_first_sync: usize,
    pub subfolder_summaries: Vec<SubfolderDiskSummary>,
}
