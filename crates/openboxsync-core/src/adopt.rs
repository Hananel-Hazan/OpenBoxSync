use crate::box_api::{BoxApiClient, BoxApiError};
use crate::db::{
    format_utc, ActivityLevel, DbError, ExclusionRule, ExclusionRuleType, ItemType,
    NewActivityEntry, NewRejectedUpload, NewSyncRoot, StateStore, SyncMode, SyncRoot, SyncState,
    TrackedItem, UploadRejectionReason,
};
use crate::ignore::{normalize_rel_path, GlobalIgnoreConfig, IgnoreFilter, BOXIGNORE_FILENAME};
use crate::paths::AppPaths;
use crate::platform::{
    file_identity_for_path, remove_file_with_lock_retry, rename_with_lock_retry, to_os_fs_path,
};
use crate::queue::{TransferLane, TwoLaneExecutor};
pub use crate::reconciler::CancelSignal;
use crate::reconciler::{
    compute_sha1_hex_cancellable, compute_sha1_hex_sync, ensure_remote_parents_exist,
    fetch_remote_subtrees_concurrent_with_folder_filter, path_depth, record_upload_rejection,
    remote_snapshot_from_entry, resolve_parent_box_id, scan_local_subtree_checked_with_progress,
    scan_local_tree_checked, snapshot_single_local_with_inodes, tracked_from_box_entry,
    tracked_from_download, tracked_from_remote_and_local, tracked_from_remote_and_path,
    unique_conflict_rel_path, unique_readonly_copy_rel_path, unlink_local_path, verify_root_marker,
    LocalScanOutput, LocalSnapshotEntry, ReconcileError, ReconcilePolicy, RemoteSnapshotEntry,
    DEFAULT_REMOTE_CRAWL_CONCURRENCY,
};
use crate::startup::{
    capture_mount_and_device, effective_sync_root_path, ensure_path_outside_custom_cache_dir,
    ensure_path_outside_state_root, normalize_lexical_path, read_root_marker,
    sync_root_paths_conflict, write_root_marker, MountTable, RootMarker, StartupError,
};
use crate::transfers::{
    download_file_resumable, format_mtime_ns_rfc3339, parse_rfc3339_to_system_time,
    upload_file_smart, DownloadRequest, TransferConfig, TransferError, UploadRequest,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use thiserror::Error;
use uuid::Uuid;

/// Maximum worker threads used for parallel local SHA-1 verification during adoption scans.
const MAX_ADOPTION_HASH_WORKERS: usize = 4;

/// Batch size for bulk SQLite `tracked_items` upserts when linking exact-match files.
const EXACT_MATCH_UPSERT_BATCH_SIZE: usize = 500;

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
    fn from_snapshot(snap: &LocalSnapshotEntry, sha1: Option<String>) -> Self {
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

    fn to_snapshot(&self) -> LocalSnapshotEntry {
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
    fn from_snapshot(snap: &RemoteSnapshotEntry) -> Self {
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

    fn to_snapshot(&self) -> RemoteSnapshotEntry {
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

/// Filesystem abstraction for 2-step case-only directory entry renames so both real `ext4`/`NTFS`/`exFAT`
/// paths and deterministic simulated case-insensitive filesystems can be tested thoroughly.
pub trait CaseRenameFs {
    fn list_entry_names(&self, dir: &Path) -> io::Result<Vec<String>>;
    fn rename_in_dir(&self, dir: &Path, from_name: &str, to_name: &str) -> io::Result<()>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct StdCaseRenameFs;

impl CaseRenameFs for StdCaseRenameFs {
    fn list_entry_names(&self, dir: &Path) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            if let Some(s) = entry.file_name().to_str() {
                names.push(s.to_string());
            }
        }
        Ok(names)
    }

    fn rename_in_dir(&self, dir: &Path, from_name: &str, to_name: &str) -> io::Result<()> {
        rename_with_lock_retry(&dir.join(from_name), &dir.join(to_name))
    }
}

/// Performs a 2-step case-only rename (`from_name -> .obs-case-tmp-<uuid> -> to_name`) inside `dir`
/// so case changes succeed cleanly on both case-sensitive Linux filesystems (`ext4`, `btrfs`, `xfs`)
/// and case-insensitive mounts (`NTFS`, `exFAT`, `vfat`, `CIFS`). Rolls back automatically if step 2 fails.
pub fn rename_case_two_step(dir: &Path, from_name: &str, to_name: &str) -> io::Result<bool> {
    rename_case_two_step_with_fs(&StdCaseRenameFs, dir, from_name, to_name)
}

pub fn rename_case_two_step_with_fs<F: CaseRenameFs>(
    fs_ops: &F,
    dir: &Path,
    from_name: &str,
    to_name: &str,
) -> io::Result<bool> {
    let entries = fs_ops.list_entry_names(dir)?;
    if entries.iter().any(|n| n == to_name)
        && (from_name == to_name || !entries.iter().any(|n| n == from_name))
    {
        return Ok(false);
    }

    let actual_from = if let Some(exact) = entries.iter().find(|n| n.as_str() == from_name) {
        exact.clone()
    } else if let Some(ci) = entries
        .iter()
        .find(|n| n.to_lowercase() == to_name.to_lowercase())
    {
        if ci == to_name {
            return Ok(false);
        }
        ci.clone()
    } else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "cannot find `{from_name}` inside {} for 2-step case rename to `{to_name}`",
                dir.display()
            ),
        ));
    };

    if actual_from == to_name {
        return Ok(false);
    }

    // Never silently overwrite an already-existing distinct sibling entry (e.g. a case-colliding
    // file on case-sensitive Linux filesystems where both `Report.PDF` and `report.pdf` exist!).
    if entries.iter().any(|n| n == to_name) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "refusing 2-step case rename `{actual_from}` -> `{to_name}` inside {} because `{to_name}` already exists as a distinct sibling",
                dir.display()
            ),
        ));
    }

    let tmp_name = loop {
        let candidate = format!("{CASE_RENAME_TEMP_PREFIX}{}", Uuid::new_v4());
        if !entries
            .iter()
            .any(|n| n.eq_ignore_ascii_case(candidate.as_str()))
        {
            break candidate;
        }
    };

    fs_ops.rename_in_dir(dir, &actual_from, &tmp_name)?;
    if let Err(err) = fs_ops.rename_in_dir(dir, &tmp_name, to_name) {
        let _ = fs_ops.rename_in_dir(dir, &tmp_name, &actual_from);
        return Err(err);
    }

    Ok(true)
}

/// Read-only pre-flight folder adoption scanner.
/// Never modifies local files, never writes `.openboxsync-root`, never mutates SQLite, and never
/// issues write calls to Box.
pub struct AdoptionScanner;

impl AdoptionScanner {
    pub async fn scan(
        client: &BoxApiClient,
        local_dir: &Path,
        box_folder_id: &str,
        existing_exclusions: &[ExclusionRule],
        mount_table: &MountTable,
        options: AdoptionScanOptions,
    ) -> Result<AdoptionPreview, AdoptionError> {
        Self::scan_with_global(
            client,
            local_dir,
            box_folder_id,
            &GlobalIgnoreConfig::default(),
            existing_exclusions,
            mount_table,
            options,
        )
        .await
    }

    pub async fn scan_with_global(
        client: &BoxApiClient,
        local_dir: &Path,
        box_folder_id: &str,
        global_ignore: &GlobalIgnoreConfig,
        existing_exclusions: &[ExclusionRule],
        mount_table: &MountTable,
        options: AdoptionScanOptions,
    ) -> Result<AdoptionPreview, AdoptionError> {
        Self::scan_with_progress_and_global(
            client,
            local_dir,
            box_folder_id,
            global_ignore,
            existing_exclusions,
            mount_table,
            options,
            None,
            |_| {},
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn scan_with_progress<F>(
        client: &BoxApiClient,
        local_dir: &Path,
        box_folder_id: &str,
        existing_exclusions: &[ExclusionRule],
        mount_table: &MountTable,
        options: AdoptionScanOptions,
        cancel: Option<CancelSignal>,
        on_progress: F,
    ) -> Result<AdoptionPreview, AdoptionError>
    where
        F: Fn(AdoptionJobProgress) + Send + Sync + 'static,
    {
        Self::scan_with_progress_and_global(
            client,
            local_dir,
            box_folder_id,
            &GlobalIgnoreConfig::default(),
            existing_exclusions,
            mount_table,
            options,
            cancel,
            on_progress,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn scan_with_progress_and_global<F>(
        client: &BoxApiClient,
        local_dir: &Path,
        box_folder_id: &str,
        global_ignore: &GlobalIgnoreConfig,
        existing_exclusions: &[ExclusionRule],
        mount_table: &MountTable,
        options: AdoptionScanOptions,
        cancel: Option<CancelSignal>,
        on_progress: F,
    ) -> Result<AdoptionPreview, AdoptionError>
    where
        F: Fn(AdoptionJobProgress) + Send + Sync + 'static,
    {
        if cancel.as_ref().is_some_and(CancelSignal::is_cancelled) {
            return Err(AdoptionError::Cancelled);
        }
        if local_dir.as_os_str().is_empty() {
            return Err(AdoptionError::InvalidDirectory(
                "local directory path cannot be empty".to_string(),
            ));
        }
        let dir_meta = fs::symlink_metadata(local_dir).map_err(|e| {
            AdoptionError::InvalidDirectory(format!(
                "cannot inspect local directory {}: {e}",
                local_dir.display()
            ))
        })?;
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(AdoptionError::InvalidDirectory(format!(
                "{} must be an existing non-symlink directory",
                local_dir.display()
            )));
        }

        let started_at = Instant::now();
        let on_progress = Arc::new(on_progress);
        let shared_progress = Arc::new(StdMutex::new(AdoptionJobProgress {
            phase: AdoptionJobPhase::ScanningLocal,
            message: "Scanning local directory...".to_string(),
            ..AdoptionJobProgress::default()
        }));
        let emit_progress = {
            let on_progress = Arc::clone(&on_progress);
            let shared_progress = Arc::clone(&shared_progress);
            move |mutate: &dyn Fn(&mut AdoptionJobProgress)| {
                let snap = {
                    let mut guard = shared_progress.lock().unwrap_or_else(|e| e.into_inner());
                    mutate(&mut guard);
                    guard.elapsed_secs = started_at.elapsed().as_secs();
                    guard.clone()
                };
                on_progress(snap);
            }
        };
        emit_progress(&|_| {});

        let trust_posix_inodes = mount_table.supports_reliable_posix_inodes(local_dir);
        let local_dir_owned = local_dir.to_path_buf();
        let global_ignore_owned = global_ignore.clone();
        let existing_exclusions_owned = existing_exclusions.to_vec();
        let cancel_local = cancel.clone();
        let on_progress_local = Arc::clone(&on_progress);
        let shared_local = Arc::clone(&shared_progress);

        let (local_scan, remote_ignore) = tokio::task::spawn_blocking(move || {
            let base_ignore = IgnoreFilter::load_from_root_with_global(
                &local_dir_owned,
                &global_ignore_owned,
                &existing_exclusions_owned,
            );
            let mut last_emit = Instant::now() - Duration::from_secs(1);
            let local_scan = scan_local_subtree_checked_with_progress(
                &local_dir_owned,
                "",
                &base_ignore,
                None,
                trust_posix_inodes,
                cancel_local.as_ref(),
                |lp| {
                    if last_emit.elapsed() >= Duration::from_millis(120)
                        || lp.dirs_scanned <= 1
                        || lp.dirs_scanned.is_multiple_of(32)
                    {
                        last_emit = Instant::now();
                        let snap = {
                            let mut guard = shared_local.lock().unwrap_or_else(|e| e.into_inner());
                            guard.phase = AdoptionJobPhase::ScanningLocal;
                            guard.local_dirs_scanned = lp.dirs_scanned;
                            guard.local_entries_found = lp.entries_found;
                            guard.local_bytes_found = lp.total_bytes;
                            guard.current_path = lp.current_path;
                            guard.elapsed_secs = started_at.elapsed().as_secs();
                            guard.message = format!(
                                "Scanning local directory... ({} folders, {} items)",
                                lp.dirs_scanned, lp.entries_found
                            );
                            guard.clone()
                        };
                        on_progress_local(snap);
                    }
                },
            )?;

            // Collect nested `.boxignore` rules discovered inside local subdirectories so remote
            // filtering honors subdirectory `.boxignore` files identically to `scan_local_tree_checked`.
            let mut remote_ignore = base_ignore;
            for entry in &local_scan.entries {
                if cancel_local
                    .as_ref()
                    .is_some_and(CancelSignal::is_cancelled)
                {
                    return Err(ReconcileError::Cancelled);
                }
                if entry.item_type == ItemType::Folder {
                    let sub_boxignore = local_dir_owned
                        .join(&entry.rel_path)
                        .join(BOXIGNORE_FILENAME);
                    if let Ok(content) = fs::read_to_string(&sub_boxignore) {
                        remote_ignore.add_boxignore_file(&entry.rel_path, &content);
                    }
                }
            }
            Ok::<_, ReconcileError>((local_scan, remote_ignore))
        })
        .await
        .map_err(|e| AdoptionError::Io(io::Error::other(format!("scan task failed: {e}"))))?
        .map_err(map_reconcile_err)?;

        let local_dirs_total = local_scan
            .entries
            .iter()
            .filter(|e| e.item_type == ItemType::Folder)
            .count()
            + 1;
        let local_bytes_total: u64 = local_scan
            .entries
            .iter()
            .filter(|e| e.item_type == ItemType::File)
            .map(|e| e.size)
            .sum();
        emit_progress(&|p| {
            p.phase = AdoptionJobPhase::FetchingRemote;
            p.local_dirs_scanned = local_dirs_total;
            p.local_entries_found = local_scan.entries.len();
            p.local_bytes_found = local_bytes_total;
            p.current_path = None;
            p.message = "Fetching top-level Box folder listing...".to_string();
        });

        let local_folders_lower: HashSet<String> = local_scan
            .entries
            .iter()
            .filter(|e| e.item_type == ItemType::Folder)
            .map(|e| normalize_rel_path(&e.rel_path).to_lowercase())
            .collect();

        // Fetch top-level Box items first, and prune any remote folder (at depth 1 OR nested
        // depths) that does not exist on local disk BEFORE crawling into its subtree when
        // `exclude_absent_top_folders == true`.
        let top_items = if let Some(ref sig) = cancel {
            tokio::select! {
                biased;
                _ = sig.cancelled() => return Err(AdoptionError::Cancelled),
                res = client.list_all_folder_items(box_folder_id) => res?,
            }
        } else {
            client.list_all_folder_items(box_folder_id).await?
        };

        let mut remote_entries: Vec<RemoteSnapshotEntry> = Vec::new();
        let mut excluded_absent_top_folders: Vec<ExcludedTopFolder> = Vec::new();
        let mut crawl_seeds: Vec<(String, String)> = Vec::new();

        for entry in top_items {
            if entry.item_status.as_deref().is_some_and(|s| s != "active") {
                continue;
            }
            let rel_path = entry.name.clone();
            if remote_ignore.should_ignore_remote(
                &entry.id,
                &entry.item_type,
                &rel_path,
                &entry.name,
            ) {
                continue;
            }

            match entry.item_type.as_str() {
                "folder" => {
                    if options.exclude_absent_top_folders
                        && !local_folders_lower
                            .contains(&normalize_rel_path(&rel_path).to_lowercase())
                    {
                        excluded_absent_top_folders.push(ExcludedTopFolder {
                            box_id: entry.id,
                            name: entry.name,
                            rel_path,
                        });
                        continue;
                    }

                    let folder_id = entry.id.clone();
                    remote_entries.push(RemoteSnapshotEntry {
                        box_id: entry.id,
                        parent_box_id: entry
                            .parent
                            .as_ref()
                            .map(|p| p.id.clone())
                            .or_else(|| Some(box_folder_id.to_string())),
                        rel_path: rel_path.clone(),
                        name: entry.name,
                        item_type: ItemType::Folder,
                        size: 0,
                        sha1: None,
                        etag: entry.etag,
                        modified_at: entry.modified_at,
                        content_modified_at: entry.content_modified_at,
                    });

                    crawl_seeds.push((folder_id, rel_path));
                }
                "file" => {
                    remote_entries.push(RemoteSnapshotEntry {
                        box_id: entry.id,
                        parent_box_id: entry
                            .parent
                            .as_ref()
                            .map(|p| p.id.clone())
                            .or_else(|| Some(box_folder_id.to_string())),
                        rel_path,
                        name: entry.name,
                        item_type: ItemType::File,
                        size: entry.size.unwrap_or(0),
                        sha1: entry.sha1,
                        etag: entry.etag,
                        modified_at: entry.modified_at,
                        content_modified_at: entry.content_modified_at,
                    });
                }
                _ => {}
            }
        }

        let top_entries_count = remote_entries.len();
        if !crawl_seeds.is_empty() {
            let on_progress_remote = Arc::clone(&on_progress);
            let shared_remote = Arc::clone(&shared_progress);
            let exclude_absent = options.exclude_absent_top_folders;
            let children = fetch_remote_subtrees_concurrent_with_folder_filter(
                client,
                crawl_seeds,
                &remote_ignore,
                DEFAULT_REMOTE_CRAWL_CONCURRENCY,
                cancel.as_ref(),
                |entry, rel_path| {
                    if exclude_absent
                        && !local_folders_lower
                            .contains(&normalize_rel_path(rel_path).to_lowercase())
                    {
                        excluded_absent_top_folders.push(ExcludedTopFolder {
                            box_id: entry.id.clone(),
                            name: entry.name.clone(),
                            rel_path: rel_path.to_string(),
                        });
                        return false;
                    }
                    true
                },
                move |rp| {
                    let total_remote = top_entries_count + rp.items_discovered;
                    let folders_done = rp.folders_completed + 1;
                    let snap = {
                        let mut guard = shared_remote.lock().unwrap_or_else(|e| e.into_inner());
                        guard.phase = AdoptionJobPhase::FetchingRemote;
                        guard.remote_folders_scanned = folders_done;
                        guard.remote_folders_queued = rp.folders_queued;
                        guard.remote_entries_found = total_remote;
                        guard.current_path = rp.current_path;
                        guard.elapsed_secs = started_at.elapsed().as_secs();
                        guard.message = format!(
                            "Listing Box folders... ({} listed, {} remaining, {} items found)",
                            folders_done, rp.folders_queued, total_remote
                        );
                        guard.clone()
                    };
                    on_progress_remote(snap);
                },
            )
            .await
            .map_err(map_reconcile_err)?;
            remote_entries.extend(children);
        } else {
            emit_progress(&|p| {
                p.phase = AdoptionJobPhase::FetchingRemote;
                p.remote_folders_scanned = 1;
                p.remote_folders_queued = 0;
                p.remote_entries_found = top_entries_count;
                p.current_path = None;
            });
        }

        if cancel.as_ref().is_some_and(CancelSignal::is_cancelled) {
            return Err(AdoptionError::Cancelled);
        }

        remote_entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        excluded_absent_top_folders.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

        let local_dir_for_build = local_dir.to_path_buf();
        let box_folder_id_owned = box_folder_id.to_string();
        let cancel_hash = cancel.clone();
        let on_progress_hash = Arc::clone(&on_progress);
        let shared_hash = Arc::clone(&shared_progress);

        tokio::task::spawn_blocking(move || {
            let candidates = collect_hash_candidate_indices(&local_scan.entries, &remote_entries);
            let files_to_hash = candidates.len();
            let bytes_to_hash: u64 = candidates
                .iter()
                .map(|&idx| local_scan.entries[idx].size)
                .sum();

            let precomputed_hashes: HashMap<String, String> = if files_to_hash > 0 {
                let snap = {
                    let mut guard = shared_hash.lock().unwrap_or_else(|e| e.into_inner());
                    guard.phase = AdoptionJobPhase::HashingFiles;
                    guard.files_hashed = 0;
                    guard.files_to_hash = files_to_hash;
                    guard.bytes_hashed = 0;
                    guard.bytes_to_hash = bytes_to_hash;
                    guard.current_path = None;
                    guard.elapsed_secs = started_at.elapsed().as_secs();
                    guard.message =
                        format!("Verifying local SHA-1 hashes... (0 / {files_to_hash} files)");
                    guard.clone()
                };
                on_progress_hash(snap);

                hash_candidates_parallel(
                    &local_dir_for_build,
                    &local_scan.entries,
                    &candidates,
                    bytes_to_hash,
                    cancel_hash.as_ref(),
                    started_at,
                    &shared_hash,
                    &on_progress_hash,
                )?
            } else {
                HashMap::new()
            };

            if cancel_hash.as_ref().is_some_and(CancelSignal::is_cancelled) {
                return Err(AdoptionError::Cancelled);
            }

            {
                let snap = {
                    let mut guard = shared_hash.lock().unwrap_or_else(|e| e.into_inner());
                    guard.phase = AdoptionJobPhase::BuildingPreview;
                    guard.current_path = None;
                    guard.elapsed_secs = started_at.elapsed().as_secs();
                    guard.message = "Comparing local & Box snapshots...".to_string();
                    guard.clone()
                };
                on_progress_hash(snap);
            }

            let hash_root = local_dir_for_build.clone();
            build_adoption_preview(
                &local_dir_for_build,
                &box_folder_id_owned,
                trust_posix_inodes,
                local_scan,
                remote_entries,
                excluded_absent_top_folders,
                options,
                move |rel_path| {
                    if let Some(digest) = precomputed_hashes.get(rel_path) {
                        return Ok(digest.clone());
                    }
                    compute_sha1_hex_sync(&hash_root.join(rel_path))
                },
            )
        })
        .await
        .map_err(|e| AdoptionError::Io(io::Error::other(format!("preview task failed: {e}"))))?
    }
}

fn map_reconcile_err(err: ReconcileError) -> AdoptionError {
    match err {
        ReconcileError::Cancelled => AdoptionError::Cancelled,
        other => AdoptionError::Reconcile(other),
    }
}

/// Computes the exact deterministic set of local entry indices that `build_adoption_preview`
/// will hash across Passes 1–3, scheduled largest-first to minimize parallel worker tail latency.
fn collect_hash_candidate_indices(
    local_entries: &[LocalSnapshotEntry],
    remote_entries: &[RemoteSnapshotEntry],
) -> Vec<usize> {
    let mut local_matched = vec![false; local_entries.len()];
    let mut remote_matched = vec![false; remote_entries.len()];
    let mut seen: HashSet<usize> = HashSet::new();
    let mut candidates: Vec<usize> = Vec::new();

    let mut push_if_candidate = |l_idx: usize| {
        if seen.insert(l_idx) {
            candidates.push(l_idx);
        }
    };

    let local_idx_by_exact: HashMap<&str, usize> = local_entries
        .iter()
        .enumerate()
        .map(|(i, l)| (l.rel_path.as_str(), i))
        .collect();

    // Pass 1: exact rel_path
    for (r_idx, r) in remote_entries.iter().enumerate() {
        let Some(&l_idx) = local_idx_by_exact.get(r.rel_path.as_str()) else {
            continue;
        };
        let l = &local_entries[l_idx];
        local_matched[l_idx] = true;
        remote_matched[r_idx] = true;
        if l.item_type == ItemType::File
            && r.item_type == ItemType::File
            && l.size == r.size
            && l.size > 0
            && l.sha1.is_none()
            && r.sha1.as_deref().is_some_and(|s| !s.is_empty())
        {
            push_if_candidate(l_idx);
        }
    }

    // Pass 2: case-insensitive rel_path
    let mut unmatched_local_by_lower: HashMap<String, usize> = HashMap::new();
    for (l_idx, l) in local_entries.iter().enumerate() {
        if !local_matched[l_idx] {
            unmatched_local_by_lower
                .entry(l.rel_path.to_lowercase())
                .or_insert(l_idx);
        }
    }
    for (r_idx, r) in remote_entries.iter().enumerate() {
        if remote_matched[r_idx] {
            continue;
        }
        let Some(&l_idx) = unmatched_local_by_lower.get(&r.rel_path.to_lowercase()) else {
            continue;
        };
        if local_matched[l_idx] {
            continue;
        }
        let l = &local_entries[l_idx];
        local_matched[l_idx] = true;
        remote_matched[r_idx] = true;
        if l.item_type == ItemType::File
            && r.item_type == ItemType::File
            && l.size == r.size
            && l.size > 0
            && l.sha1.is_none()
            && r.sha1.as_deref().is_some_and(|s| !s.is_empty())
        {
            push_if_candidate(l_idx);
        }
    }

    // Pass 3: unmatched files with matching byte size > 0
    let mut unmatched_remote_sizes: HashSet<u64> = HashSet::new();
    for (r_idx, r) in remote_entries.iter().enumerate() {
        if remote_matched[r_idx] || r.item_type != ItemType::File || r.size == 0 {
            continue;
        }
        if r.sha1.as_deref().is_some_and(|s| !s.is_empty()) {
            unmatched_remote_sizes.insert(r.size);
        }
    }
    for (l_idx, l) in local_entries.iter().enumerate() {
        if local_matched[l_idx] || l.item_type != ItemType::File || l.size == 0 || l.sha1.is_some()
        {
            continue;
        }
        if unmatched_remote_sizes.contains(&l.size) {
            push_if_candidate(l_idx);
        }
    }

    candidates.sort_by(|&a, &b| {
        local_entries[b]
            .size
            .cmp(&local_entries[a].size)
            .then_with(|| local_entries[a].rel_path.cmp(&local_entries[b].rel_path))
    });
    candidates
}

#[allow(clippy::too_many_arguments)]
fn hash_candidates_parallel<F>(
    local_dir: &Path,
    local_entries: &[LocalSnapshotEntry],
    candidates: &[usize],
    bytes_to_hash: u64,
    cancel: Option<&CancelSignal>,
    started_at: Instant,
    shared_progress: &Arc<StdMutex<AdoptionJobProgress>>,
    on_progress: &Arc<F>,
) -> Result<HashMap<String, String>, AdoptionError>
where
    F: Fn(AdoptionJobProgress) + Send + Sync,
{
    let total_files = candidates.len();
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .clamp(1, MAX_ADOPTION_HASH_WORKERS)
        .min(total_files.max(1));

    let next_idx = AtomicUsize::new(0);
    let files_done = AtomicUsize::new(0);
    let bytes_done = AtomicU64::new(0);
    let last_emit = StdMutex::new(Instant::now() - Duration::from_secs(1));
    let results: StdMutex<HashMap<String, String>> =
        StdMutex::new(HashMap::with_capacity(total_files));
    let first_err: StdMutex<Option<AdoptionError>> = StdMutex::new(None);
    let local_abort = CancelSignal::new();

    let report_progress = |cur_path: Option<String>, force: bool| {
        let should_emit = if force {
            true
        } else if let Ok(mut guard) = last_emit.try_lock() {
            if guard.elapsed() >= Duration::from_millis(150) {
                *guard = Instant::now();
                true
            } else {
                false
            }
        } else {
            false
        };
        if !should_emit {
            return;
        }
        let f_done = files_done.load(Ordering::Relaxed);
        let b_done = bytes_done.load(Ordering::Relaxed);
        let snap = {
            let mut guard = shared_progress.lock().unwrap_or_else(|e| e.into_inner());
            guard.phase = AdoptionJobPhase::HashingFiles;
            guard.files_hashed = f_done;
            guard.files_to_hash = total_files;
            guard.bytes_hashed = b_done.min(bytes_to_hash);
            guard.bytes_to_hash = bytes_to_hash;
            if cur_path.is_some() {
                guard.current_path = cur_path;
            }
            guard.elapsed_secs = started_at.elapsed().as_secs();
            guard.message =
                format!("Verifying local SHA-1 hashes... ({f_done} / {total_files} files)");
            guard.clone()
        };
        on_progress(snap);
    };

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                if cancel.is_some_and(CancelSignal::is_cancelled) || local_abort.is_cancelled() {
                    break;
                }
                let pos = next_idx.fetch_add(1, Ordering::Relaxed);
                if pos >= total_files {
                    break;
                }
                let entry = &local_entries[candidates[pos]];
                let full_path = local_dir.join(&entry.rel_path);
                let rel_owned = entry.rel_path.clone();

                let mut pending_bytes = 0u64;
                let hash_res = compute_sha1_hex_cancellable(
                    &full_path,
                    || cancel.is_some_and(CancelSignal::is_cancelled) || local_abort.is_cancelled(),
                    |chunk_bytes| {
                        pending_bytes += chunk_bytes;
                        if pending_bytes >= 2 * 1024 * 1024 {
                            bytes_done.fetch_add(pending_bytes, Ordering::Relaxed);
                            pending_bytes = 0;
                            report_progress(Some(rel_owned.clone()), false);
                        }
                    },
                );
                if pending_bytes > 0 {
                    bytes_done.fetch_add(pending_bytes, Ordering::Relaxed);
                }

                match hash_res {
                    Ok(Some(digest)) => {
                        results
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(entry.rel_path.clone(), digest);
                        let done = files_done.fetch_add(1, Ordering::Relaxed) + 1;
                        report_progress(Some(entry.rel_path.clone()), done == total_files);
                    }
                    Ok(None) => {
                        local_abort.cancel();
                        break;
                    }
                    Err(err) => {
                        let mut err_guard = first_err.lock().unwrap_or_else(|e| e.into_inner());
                        if err_guard.is_none() {
                            *err_guard = Some(AdoptionError::Io(err));
                        }
                        local_abort.cancel();
                        break;
                    }
                }
            });
        }
    });

    if let Some(err) = first_err.into_inner().unwrap_or_else(|e| e.into_inner()) {
        return Err(err);
    }
    if cancel.is_some_and(CancelSignal::is_cancelled) {
        return Err(AdoptionError::Cancelled);
    }
    Ok(results.into_inner().unwrap_or_else(|e| e.into_inner()))
}

#[derive(Debug)]
struct RawMatchedCandidate {
    item_type: ItemType,
    match_kind: AdoptionMatchKind,
    local: Option<AdoptionLocalMeta>,
    remote: Option<AdoptionRemoteMeta>,
}

/// Pure, size-gated multi-pass adoption matcher and smart recommendation builder.
/// `local_sha1_fn` is invoked **at most once per local file**, and **only** when a remote
/// candidate shares the exact same byte size (`size`).
#[allow(clippy::too_many_arguments)]
pub fn build_adoption_preview<H>(
    local_dir: &Path,
    box_folder_id: &str,
    trust_posix_inodes: bool,
    local_scan: LocalScanOutput,
    remote_entries: Vec<RemoteSnapshotEntry>,
    excluded_absent_top_folders: Vec<ExcludedTopFolder>,
    options: AdoptionScanOptions,
    mut local_sha1_fn: H,
) -> Result<AdoptionPreview, AdoptionError>
where
    H: FnMut(&str) -> io::Result<String>,
{
    let local_entries = local_scan.entries;
    let total_local_bytes: u64 = local_entries
        .iter()
        .filter(|e| e.item_type == ItemType::File)
        .map(|e| e.size)
        .sum();
    let total_cloud_bytes: u64 = remote_entries
        .iter()
        .filter(|e| e.item_type == ItemType::File)
        .map(|e| e.size)
        .sum();

    let mut sha1_cache: HashMap<String, String> = HashMap::new();
    let mut local_files_hashed = 0usize;
    let mut hash_local_if_needed = |entry: &LocalSnapshotEntry| -> Result<String, AdoptionError> {
        if let Some(ref pre) = entry.sha1 {
            return Ok(pre.to_ascii_lowercase());
        }
        if let Some(cached) = sha1_cache.get(&entry.rel_path) {
            return Ok(cached.clone());
        }
        local_files_hashed += 1;
        let digest = local_sha1_fn(&entry.rel_path)?.to_ascii_lowercase();
        sha1_cache.insert(entry.rel_path.clone(), digest.clone());
        Ok(digest)
    };

    let mut local_matched = vec![false; local_entries.len()];
    let mut remote_matched = vec![false; remote_entries.len()];
    let mut raw_candidates: Vec<RawMatchedCandidate> = Vec::new();

    let local_idx_by_exact: HashMap<&str, usize> = local_entries
        .iter()
        .enumerate()
        .map(|(i, l)| (l.rel_path.as_str(), i))
        .collect();

    // Pass 1: Exact relative path match (`local.rel_path == remote.rel_path`).
    for (r_idx, r) in remote_entries.iter().enumerate() {
        let Some(&l_idx) = local_idx_by_exact.get(r.rel_path.as_str()) else {
            continue;
        };
        let l = &local_entries[l_idx];
        local_matched[l_idx] = true;
        remote_matched[r_idx] = true;

        if l.item_type == ItemType::Folder && r.item_type == ItemType::Folder {
            raw_candidates.push(RawMatchedCandidate {
                item_type: ItemType::Folder,
                match_kind: AdoptionMatchKind::ExactMatch,
                local: Some(AdoptionLocalMeta::from_snapshot(l, None)),
                remote: Some(AdoptionRemoteMeta::from_snapshot(r)),
            });
        } else if l.item_type == ItemType::File && r.item_type == ItemType::File {
            let (is_identical, computed_sha) =
                check_size_gated_sha1_match(l, r, &mut hash_local_if_needed)?;
            let match_kind = if is_identical {
                AdoptionMatchKind::ExactMatch
            } else {
                AdoptionMatchKind::Modified
            };
            raw_candidates.push(RawMatchedCandidate {
                item_type: ItemType::File,
                match_kind,
                local: Some(AdoptionLocalMeta::from_snapshot(l, computed_sha)),
                remote: Some(AdoptionRemoteMeta::from_snapshot(r)),
            });
        } else {
            // Rare file-vs-folder type collision at the exact same path
            raw_candidates.push(RawMatchedCandidate {
                item_type: r.item_type,
                match_kind: AdoptionMatchKind::Modified,
                local: Some(AdoptionLocalMeta::from_snapshot(l, None)),
                remote: Some(AdoptionRemoteMeta::from_snapshot(r)),
            });
        }
    }

    // Pass 2: Case-insensitive relative path match (`local.rel_path.to_lowercase() == remote.rel_path.to_lowercase()`).
    let mut unmatched_local_by_lower: HashMap<String, usize> = HashMap::new();
    for (l_idx, l) in local_entries.iter().enumerate() {
        if !local_matched[l_idx] {
            unmatched_local_by_lower
                .entry(l.rel_path.to_lowercase())
                .or_insert(l_idx);
        }
    }

    for (r_idx, r) in remote_entries.iter().enumerate() {
        if remote_matched[r_idx] {
            continue;
        }
        let lower_key = r.rel_path.to_lowercase();
        let Some(&l_idx) = unmatched_local_by_lower.get(&lower_key) else {
            continue;
        };
        if local_matched[l_idx] {
            continue;
        }
        let l = &local_entries[l_idx];
        local_matched[l_idx] = true;
        remote_matched[r_idx] = true;

        if l.item_type == ItemType::Folder && r.item_type == ItemType::Folder {
            raw_candidates.push(RawMatchedCandidate {
                item_type: ItemType::Folder,
                match_kind: AdoptionMatchKind::CaseRenameMatch,
                local: Some(AdoptionLocalMeta::from_snapshot(l, None)),
                remote: Some(AdoptionRemoteMeta::from_snapshot(r)),
            });
        } else if l.item_type == ItemType::File && r.item_type == ItemType::File {
            let (is_identical, computed_sha) =
                check_size_gated_sha1_match(l, r, &mut hash_local_if_needed)?;
            let match_kind = if is_identical {
                AdoptionMatchKind::CaseRenameMatch
            } else {
                AdoptionMatchKind::Modified
            };
            raw_candidates.push(RawMatchedCandidate {
                item_type: ItemType::File,
                match_kind,
                local: Some(AdoptionLocalMeta::from_snapshot(l, computed_sha)),
                remote: Some(AdoptionRemoteMeta::from_snapshot(r)),
            });
        } else {
            raw_candidates.push(RawMatchedCandidate {
                item_type: r.item_type,
                match_kind: AdoptionMatchKind::Modified,
                local: Some(AdoptionLocalMeta::from_snapshot(l, None)),
                remote: Some(AdoptionRemoteMeta::from_snapshot(r)),
            });
        }
    }

    // Pass 3: Unambiguous unique `(size, sha1)` moved file match (`size > 0`).
    // Size-gated: ONLY hash unmatched local files whose exact `size` exists among unmatched remote files!
    let mut unmatched_remote_by_size_sha: BTreeMap<(u64, String), Vec<usize>> = BTreeMap::new();
    let mut unmatched_remote_sizes: HashSet<u64> = HashSet::new();
    for (r_idx, r) in remote_entries.iter().enumerate() {
        if remote_matched[r_idx] || r.item_type != ItemType::File || r.size == 0 {
            continue;
        }
        if let Some(ref r_sha) = r.sha1 {
            if !r_sha.is_empty() {
                unmatched_remote_sizes.insert(r.size);
                unmatched_remote_by_size_sha
                    .entry((r.size, r_sha.to_ascii_lowercase()))
                    .or_default()
                    .push(r_idx);
            }
        }
    }

    let mut unmatched_local_by_size_sha: BTreeMap<(u64, String), Vec<usize>> = BTreeMap::new();
    for (l_idx, l) in local_entries.iter().enumerate() {
        if local_matched[l_idx] || l.item_type != ItemType::File || l.size == 0 {
            continue;
        }
        if !unmatched_remote_sizes.contains(&l.size) {
            continue;
        }
        let l_sha = hash_local_if_needed(l)?;
        if unmatched_remote_by_size_sha.contains_key(&(l.size, l_sha.clone())) {
            unmatched_local_by_size_sha
                .entry((l.size, l_sha))
                .or_default()
                .push(l_idx);
        }
    }

    for (key, r_indices) in &unmatched_remote_by_size_sha {
        if r_indices.len() != 1 {
            continue;
        }
        let Some(l_indices) = unmatched_local_by_size_sha.get(key) else {
            continue;
        };
        if l_indices.len() != 1 {
            continue;
        }
        let r_idx = r_indices[0];
        let l_idx = l_indices[0];
        local_matched[l_idx] = true;
        remote_matched[r_idx] = true;

        let l = &local_entries[l_idx];
        let r = &remote_entries[r_idx];
        raw_candidates.push(RawMatchedCandidate {
            item_type: ItemType::File,
            match_kind: AdoptionMatchKind::MovedMatch,
            local: Some(AdoptionLocalMeta::from_snapshot(l, Some(key.1.clone()))),
            remote: Some(AdoptionRemoteMeta::from_snapshot(r)),
        });
    }

    // Pass 4: Remaining unmatched `LocalOnly` and `CloudOnly` items.
    for (l_idx, l) in local_entries.iter().enumerate() {
        if !local_matched[l_idx] {
            let cached_sha = sha1_cache.get(&l.rel_path).cloned();
            raw_candidates.push(RawMatchedCandidate {
                item_type: l.item_type,
                match_kind: AdoptionMatchKind::LocalOnly,
                local: Some(AdoptionLocalMeta::from_snapshot(l, cached_sha)),
                remote: None,
            });
        }
    }
    for (r_idx, r) in remote_entries.iter().enumerate() {
        if !remote_matched[r_idx] {
            raw_candidates.push(RawMatchedCandidate {
                item_type: r.item_type,
                match_kind: AdoptionMatchKind::CloudOnly,
                local: None,
                remote: Some(AdoptionRemoteMeta::from_snapshot(r)),
            });
        }
    }

    // Evaluate bulk `cp -r` copy-timestamp reset anomaly across all `SHA-1`-identical matched files:
    // if `> bulk_copy_anomaly_ratio_pct%` of comparable identical files have `local_mtime` newer
    // than Box's `content_modified_at` beyond `mtime_tolerance_secs`, suppress `UseLocal` auto-recommendations.
    let mtime_tolerance_secs = options.mtime_tolerance_secs.max(0);
    let anomaly_ratio_pct = options.bulk_copy_anomaly_ratio_pct.min(100);
    let mut identical_files_checked = 0usize;
    let mut local_newer_identical_files = 0usize;
    for cand in &raw_candidates {
        if cand.item_type == ItemType::File && cand.match_kind.is_zero_transfer_match() {
            if let (Some(l), Some(r)) = (&cand.local, &cand.remote) {
                if let (Some(l_ts), Some(r_ts)) = (l.mtime_secs, r.effective_mtime_secs) {
                    identical_files_checked += 1;
                    if l_ts - r_ts > mtime_tolerance_secs {
                        local_newer_identical_files += 1;
                    }
                }
            }
        }
    }
    let anomaly_detected = identical_files_checked >= options.bulk_copy_anomaly_min_samples
        && (local_newer_identical_files as u64) * 100
            > (identical_files_checked as u64) * (anomaly_ratio_pct as u64);
    let bulk_copy_anomaly = BulkCopyAnomalyInfo {
        detected: anomaly_detected,
        identical_files_checked,
        local_newer_identical_files,
    };

    // Finalize `AdoptionItem` list with timestamp deltas, size deltas, 0-byte guard, and smart recommendations.
    let mut exact_matches = 0usize;
    let mut case_rename_matches = 0usize;
    let mut moved_matches = 0usize;
    let mut modified_items = 0usize;
    let mut local_only_items = 0usize;
    let mut cloud_only_items = 0usize;
    let mut zero_transfer_bytes_matched = 0u64;

    let mut items: Vec<AdoptionItem> = Vec::with_capacity(raw_candidates.len());
    for cand in raw_candidates {
        match cand.match_kind {
            AdoptionMatchKind::ExactMatch => {
                exact_matches += 1;
                if let Some(ref r) = cand.remote {
                    zero_transfer_bytes_matched += r.size;
                }
            }
            AdoptionMatchKind::CaseRenameMatch => {
                case_rename_matches += 1;
                if let Some(ref r) = cand.remote {
                    zero_transfer_bytes_matched += r.size;
                }
            }
            AdoptionMatchKind::MovedMatch => {
                moved_matches += 1;
                if let Some(ref r) = cand.remote {
                    zero_transfer_bytes_matched += r.size;
                }
            }
            AdoptionMatchKind::Modified => modified_items += 1,
            AdoptionMatchKind::LocalOnly => local_only_items += 1,
            AdoptionMatchKind::CloudOnly => cloud_only_items += 1,
        }

        let item_key = cand
            .remote
            .as_ref()
            .map(|r| r.rel_path.clone())
            .or_else(|| cand.local.as_ref().map(|l| l.rel_path.clone()))
            .unwrap_or_default();

        let delta_time_secs = match (&cand.local, &cand.remote) {
            (Some(l), Some(r)) => l
                .mtime_secs
                .zip(r.effective_mtime_secs)
                .map(|(lt, rt)| lt - rt),
            _ => None,
        };

        let timestamp_relation = match delta_time_secs {
            Some(dt) if dt > mtime_tolerance_secs => TimestampRelation::LocalNewer,
            Some(dt) if dt < -mtime_tolerance_secs => TimestampRelation::CloudNewer,
            Some(_) => TimestampRelation::WithinTolerance,
            None => TimestampRelation::Unknown,
        };

        let delta_size_bytes = match (&cand.local, &cand.remote) {
            (Some(l), Some(r))
                if l.item_type == ItemType::File && r.item_type == ItemType::File =>
            {
                let diff = (l.size as i128) - (r.size as i128);
                Some(diff.clamp(i64::MIN as i128, i64::MAX as i128) as i64)
            }
            _ => None,
        };

        let (recommended_action, recommendation_reason, zero_byte_guard) = compute_recommendation(
            cand.match_kind,
            cand.local.as_ref(),
            cand.remote.as_ref(),
            timestamp_relation,
            anomaly_detected,
        );

        items.push(AdoptionItem {
            item_key,
            item_type: cand.item_type,
            match_kind: cand.match_kind,
            local: cand.local,
            remote: cand.remote,
            delta_time_secs,
            delta_size_bytes,
            timestamp_relation,
            zero_byte_truncation_guard_triggered: zero_byte_guard,
            recommended_action,
            recommendation_reason,
        });
    }

    items.sort_by(|a, b| a.item_key.cmp(&b.item_key));

    let case_collisions: Vec<AdoptionCaseCollision> = local_scan
        .case_collisions
        .into_iter()
        .map(|c| AdoptionCaseCollision {
            skipped_rel_path: c.skipped_rel_path,
            skipped_name: c.skipped_name,
            kept_rel_path: c.kept_rel_path,
            kept_name: c.kept_name,
            item_type: c.item_type,
            size: c.size,
            mtime_ns: c.mtime_ns,
        })
        .collect();

    let subfolder_summaries = summarize_preview_subfolders(&local_entries, &remote_entries, &items);

    let summary = AdoptionSummary {
        exact_matches,
        case_rename_matches,
        moved_matches,
        modified_items,
        local_only_items,
        cloud_only_items,
        excluded_top_folders: excluded_absent_top_folders.len(),
        case_collisions: case_collisions.len(),
        local_files_hashed,
        zero_transfer_bytes_matched,
        total_local_bytes,
        total_cloud_bytes,
    };

    Ok(AdoptionPreview {
        local_dir: local_dir.to_path_buf(),
        box_folder_id: box_folder_id.to_string(),
        options,
        trust_posix_inodes,
        summary,
        bulk_copy_anomaly,
        excluded_absent_top_folders,
        case_collisions,
        subfolder_summaries,
        items,
        exact_matches_omitted: 0,
        non_exact_items_omitted: 0,
    })
}

fn check_size_gated_sha1_match<F>(
    local: &LocalSnapshotEntry,
    remote: &RemoteSnapshotEntry,
    hash_local: &mut F,
) -> Result<(bool, Option<String>), AdoptionError>
where
    F: FnMut(&LocalSnapshotEntry) -> Result<String, AdoptionError>,
{
    const EMPTY_SHA1: &str = "da39a3ee5e6b4b0d3255bfef95601890afd80709";
    if local.size != remote.size {
        return Ok((false, None));
    }
    if local.size == 0 && remote.size == 0 {
        let matches = match remote.sha1.as_deref() {
            None | Some("") => true,
            Some(r_sha) => r_sha.eq_ignore_ascii_case(EMPTY_SHA1),
        };
        return Ok((matches, Some(EMPTY_SHA1.to_string())));
    }
    let Some(ref r_sha) = remote.sha1 else {
        return Ok((false, None));
    };
    if r_sha.is_empty() {
        return Ok((false, None));
    }
    let l_sha = hash_local(local)?;
    let matches = l_sha.eq_ignore_ascii_case(r_sha);
    Ok((matches, Some(l_sha)))
}

fn compute_recommendation(
    match_kind: AdoptionMatchKind,
    local: Option<&AdoptionLocalMeta>,
    remote: Option<&AdoptionRemoteMeta>,
    timestamp_relation: TimestampRelation,
    bulk_copy_anomaly: bool,
) -> (AdoptionAction, RecommendationReason, bool) {
    match match_kind {
        AdoptionMatchKind::ExactMatch
        | AdoptionMatchKind::CaseRenameMatch
        | AdoptionMatchKind::MovedMatch => (
            AdoptionAction::AdoptMatched,
            RecommendationReason::IdenticalContentZeroTransfer,
            false,
        ),
        AdoptionMatchKind::LocalOnly => (
            AdoptionAction::UploadToBox,
            RecommendationReason::LocalOnlyUploadDefault,
            false,
        ),
        AdoptionMatchKind::CloudOnly => (
            AdoptionAction::DownloadFromBox,
            RecommendationReason::CloudOnlyDownloadDefault,
            false,
        ),
        AdoptionMatchKind::Modified => {
            let (Some(l), Some(r)) = (local, remote) else {
                return (
                    AdoptionAction::KeepBoth,
                    RecommendationReason::AmbiguousTimestampKeepBoth,
                    false,
                );
            };

            if l.item_type != ItemType::File || r.item_type != ItemType::File {
                return (
                    AdoptionAction::KeepBoth,
                    RecommendationReason::AmbiguousTimestampKeepBoth,
                    false,
                );
            }

            // 1. Strict 0-byte truncation guard: never auto-recommend overwriting a non-empty file with 0 B.
            if l.size == 0 && r.size > 0 {
                return (
                    AdoptionAction::UseCloud,
                    RecommendationReason::ZeroByteLocalTruncationGuard,
                    true,
                );
            }
            if r.size == 0 && l.size > 0 {
                return (
                    AdoptionAction::UseLocal,
                    RecommendationReason::ZeroByteCloudTruncationGuard,
                    true,
                );
            }

            // 2. Bulk `cp -r` copy-timestamp reset anomaly guard: suppress false `UseLocal` recommendations.
            if bulk_copy_anomaly {
                return match timestamp_relation {
                    TimestampRelation::CloudNewer => (
                        AdoptionAction::UseCloud,
                        RecommendationReason::CloudNewerTimestamp,
                        false,
                    ),
                    TimestampRelation::LocalNewer
                    | TimestampRelation::WithinTolerance
                    | TimestampRelation::Unknown => (
                        AdoptionAction::KeepBoth,
                        RecommendationReason::BulkCopyTimestampAnomalyKeepBoth,
                        false,
                    ),
                };
            }

            // 3. Normal `±2s` timestamp comparison.
            match timestamp_relation {
                TimestampRelation::LocalNewer => (
                    AdoptionAction::UseLocal,
                    RecommendationReason::LocalNewerTimestamp,
                    false,
                ),
                TimestampRelation::CloudNewer => (
                    AdoptionAction::UseCloud,
                    RecommendationReason::CloudNewerTimestamp,
                    false,
                ),
                TimestampRelation::WithinTolerance | TimestampRelation::Unknown => (
                    AdoptionAction::KeepBoth,
                    RecommendationReason::AmbiguousTimestampKeepBoth,
                    false,
                ),
            }
        }
    }
}

fn summarize_preview_subfolders(
    local_entries: &[LocalSnapshotEntry],
    remote_entries: &[RemoteSnapshotEntry],
    items: &[AdoptionItem],
) -> Vec<SubfolderDiskSummary> {
    #[derive(Default)]
    struct Acc {
        display_rel: String,
        box_folder_id: Option<String>,
        local_bytes: u64,
        local_file_count: usize,
        cloud_bytes: u64,
        cloud_file_count: usize,
        exists_locally: bool,
    }

    let mut by_top_lower: BTreeMap<String, Acc> = BTreeMap::new();

    for item in items {
        if item.item_type == ItemType::Folder {
            if let Some(ref r) = item.remote {
                if !r.rel_path.contains('/') {
                    let key = r.rel_path.to_lowercase();
                    let entry = by_top_lower.entry(key).or_default();
                    entry.display_rel = r.rel_path.clone();
                    entry.box_folder_id = Some(r.box_id.clone());
                    if item.local.is_some() {
                        entry.exists_locally = true;
                    }
                }
            } else if let Some(ref l) = item.local {
                if !l.rel_path.contains('/') {
                    let key = l.rel_path.to_lowercase();
                    let entry = by_top_lower.entry(key).or_default();
                    if entry.display_rel.is_empty() {
                        entry.display_rel = l.rel_path.clone();
                    }
                    entry.exists_locally = true;
                }
            }
        }
    }

    for l in local_entries {
        if l.item_type == ItemType::Folder && !l.rel_path.contains('/') {
            let key = l.rel_path.to_lowercase();
            let entry = by_top_lower.entry(key).or_default();
            if entry.display_rel.is_empty() {
                entry.display_rel = l.rel_path.clone();
            }
            entry.exists_locally = true;
        } else if l.item_type == ItemType::File {
            if let Some((top, _)) = l.rel_path.split_once('/') {
                let key = top.to_lowercase();
                let entry = by_top_lower.entry(key).or_default();
                if entry.display_rel.is_empty() {
                    entry.display_rel = top.to_string();
                }
                entry.exists_locally = true;
                entry.local_bytes += l.size;
                entry.local_file_count += 1;
            }
        }
    }

    for r in remote_entries {
        if r.item_type == ItemType::Folder && !r.rel_path.contains('/') {
            let key = r.rel_path.to_lowercase();
            let entry = by_top_lower.entry(key).or_default();
            entry.display_rel = r.rel_path.clone();
            entry.box_folder_id = Some(r.box_id.clone());
        } else if r.item_type == ItemType::File {
            if let Some((top, _)) = r.rel_path.split_once('/') {
                let key = top.to_lowercase();
                let entry = by_top_lower.entry(key).or_default();
                if entry.display_rel.is_empty() {
                    entry.display_rel = top.to_string();
                }
                entry.cloud_bytes += r.size;
                entry.cloud_file_count += 1;
            }
        }
    }

    let mut out: Vec<SubfolderDiskSummary> = by_top_lower
        .into_values()
        .map(|acc| SubfolderDiskSummary {
            name: acc.display_rel.clone(),
            rel_path: acc.display_rel,
            box_folder_id: acc.box_folder_id,
            local_bytes: acc.local_bytes,
            local_file_count: acc.local_file_count,
            cloud_bytes: acc.cloud_bytes,
            cloud_file_count: acc.cloud_file_count,
            exists_locally: acc.exists_locally,
        })
        .collect();

    out.sort_by(|a, b| {
        b.local_bytes
            .cmp(&a.local_bytes)
            .then_with(|| b.cloud_bytes.cmp(&a.cloud_bytes))
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });
    out
}

/// Computes live per-top-level-subfolder disk usage for an adopted/active `SyncRoot` so users can
/// inspect disk usage per subfolder and convert heavy subfolders to `Online-Only (0 B)`.
pub fn compute_subfolder_disk_summaries(
    store: &StateStore,
    root: &SyncRoot,
) -> Result<Vec<SubfolderDiskSummary>, AdoptionError> {
    if root.sync_mode == SyncMode::OnlineOnly {
        return Ok(Vec::new());
    }
    let root_dir = effective_sync_root_path(root);
    if !root_dir.is_dir() {
        return Ok(Vec::new());
    }
    let ignore = store.load_root_ignore_filter(root.id, root_dir)?;
    let local_scan = scan_local_tree_checked(root_dir, &ignore, None, true)?;
    let tracked = store.list_tracked_items_for_root(root.id)?;

    #[derive(Default)]
    struct LiveAcc {
        rel_path: String,
        box_folder_id: Option<String>,
        local_bytes: u64,
        local_file_count: usize,
        cloud_bytes: u64,
        cloud_file_count: usize,
        exists_locally: bool,
    }

    let mut map: BTreeMap<String, LiveAcc> = BTreeMap::new();

    for t in &tracked {
        if t.item_type == ItemType::Folder && !t.rel_path.contains('/') {
            let entry = map.entry(t.rel_path.clone()).or_default();
            entry.rel_path = t.rel_path.clone();
            entry.box_folder_id = Some(t.box_id.clone());
        } else if t.item_type == ItemType::File {
            if let Some((top, _)) = t.rel_path.split_once('/') {
                let entry = map.entry(top.to_string()).or_default();
                if entry.rel_path.is_empty() {
                    entry.rel_path = top.to_string();
                }
                entry.cloud_bytes += t.size.max(0) as u64;
                entry.cloud_file_count += 1;
            }
        }
    }

    for l in &local_scan.entries {
        if l.item_type == ItemType::Folder && !l.rel_path.contains('/') {
            let entry = map.entry(l.rel_path.clone()).or_default();
            if entry.rel_path.is_empty() {
                entry.rel_path = l.rel_path.clone();
            }
            entry.exists_locally = true;
        } else if l.item_type == ItemType::File {
            if let Some((top, _)) = l.rel_path.split_once('/') {
                let entry = map.entry(top.to_string()).or_default();
                if entry.rel_path.is_empty() {
                    entry.rel_path = top.to_string();
                }
                entry.exists_locally = true;
                entry.local_bytes += l.size;
                entry.local_file_count += 1;
            }
        }
    }

    let mut summaries: Vec<SubfolderDiskSummary> = map
        .into_values()
        .map(|acc| SubfolderDiskSummary {
            name: acc.rel_path.clone(),
            rel_path: acc.rel_path,
            box_folder_id: acc.box_folder_id,
            local_bytes: acc.local_bytes,
            local_file_count: acc.local_file_count,
            cloud_bytes: acc.cloud_bytes,
            cloud_file_count: acc.cloud_file_count,
            exists_locally: acc.exists_locally,
        })
        .collect();

    summaries.sort_by(|a, b| {
        b.local_bytes
            .cmp(&a.local_bytes)
            .then_with(|| b.cloud_bytes.cmp(&a.cloud_bytes))
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });
    Ok(summaries)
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
    pub subfolder_summaries: Vec<SubfolderDiskSummary>,
}

/// Deterministic executor applying a pre-flight `AdoptionPreview` + user `AdoptionPlan`.
pub struct AdoptionExecutor {
    pub client: BoxApiClient,
    pub store: Arc<StateStore>,
    pub app_paths: AppPaths,
    pub executor: TwoLaneExecutor,
    pub transfer_config: TransferConfig,
    pub policy: ReconcilePolicy,
    pub mount_table: MountTable,
}

impl AdoptionExecutor {
    pub fn new(
        client: BoxApiClient,
        store: Arc<StateStore>,
        app_paths: AppPaths,
        executor: TwoLaneExecutor,
        transfer_config: TransferConfig,
        policy: ReconcilePolicy,
        mount_table: MountTable,
    ) -> Self {
        Self {
            client,
            store,
            app_paths,
            executor,
            transfer_config,
            policy,
            mount_table,
        }
    }

    pub async fn execute(
        &self,
        preview: &AdoptionPreview,
        req: &AdoptionExecuteRequest,
    ) -> Result<AdoptionReport, AdoptionError> {
        self.execute_with_progress(preview, req, |_| {}).await
    }

    pub async fn execute_with_progress<F>(
        &self,
        preview: &AdoptionPreview,
        req: &AdoptionExecuteRequest,
        on_progress: F,
    ) -> Result<AdoptionReport, AdoptionError>
    where
        F: Fn(AdoptionJobProgress) + Send + Sync + 'static,
    {
        let started_at = Instant::now();
        let on_progress = Arc::new(on_progress);
        let items_to_apply = preview.items.len();
        let items_applied = Arc::new(AtomicUsize::new(0));
        let emit_exec = {
            let on_progress = Arc::clone(&on_progress);
            let items_applied = Arc::clone(&items_applied);
            move |message: String, current_path: Option<String>| {
                let done = items_applied.load(Ordering::Relaxed).min(items_to_apply);
                on_progress(AdoptionJobProgress {
                    phase: AdoptionJobPhase::Executing,
                    message,
                    elapsed_secs: started_at.elapsed().as_secs(),
                    items_applied: done,
                    items_to_apply,
                    current_path,
                    ..AdoptionJobProgress::default()
                });
            }
        };
        emit_exec("Validating adoption plan...".to_string(), None);

        // 1. Strict pre-flight validation BEFORE mutating disk, SQLite, or Box!
        if matches!(
            req.sync_mode,
            SyncMode::OnlineOnly | SyncMode::BackupUploadOnly
        ) {
            return Err(AdoptionError::UnsupportedSyncMode(req.sync_mode));
        }

        let effective_dir = req
            .local_override_path
            .as_deref()
            .unwrap_or(req.local_path.as_path());
        if req.local_path.to_str().is_none()
            || req
                .local_override_path
                .as_ref()
                .is_some_and(|p| p.to_str().is_none())
        {
            return Err(AdoptionError::InvalidDirectory(
                "adoption directory path must be valid UTF-8".to_string(),
            ));
        }
        if normalize_lexical_path(effective_dir) != normalize_lexical_path(&preview.local_dir) {
            return Err(AdoptionError::InvalidDirectory(format!(
                "execution path {} does not match scanned preview directory {}",
                effective_dir.display(),
                preview.local_dir.display()
            )));
        }
        if req.box_folder_id != preview.box_folder_id {
            return Err(AdoptionError::InvalidDirectory(format!(
                "execution box_folder_id `{}` does not match scanned preview `{}`",
                req.box_folder_id, preview.box_folder_id
            )));
        }
        let dir_meta = fs::symlink_metadata(effective_dir).map_err(|e| {
            AdoptionError::InvalidDirectory(format!(
                "target adoption directory {} cannot be inspected: {e}",
                effective_dir.display()
            ))
        })?;
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(AdoptionError::InvalidDirectory(format!(
                "target adoption directory {} must be an existing non-symlink directory",
                effective_dir.display()
            )));
        }

        ensure_path_outside_state_root(effective_dir, &self.app_paths)?;
        ensure_path_outside_custom_cache_dir(effective_dir, &self.store)?;

        let existing_roots = self.store.list_sync_roots()?;
        if let Some(existing_same) = existing_roots
            .iter()
            .find(|r| r.box_folder_id == req.box_folder_id)
        {
            if existing_same.sync_mode == SyncMode::OnlineOnly {
                return Err(AdoptionError::InvalidDirectory(format!(
                    "Box folder '{}' ({}) is already registered in Online-Only mode at {}; switch or deselect it before adopting a local folder",
                    existing_same.name,
                    existing_same.box_folder_id,
                    effective_sync_root_path(existing_same).display()
                )));
            }
            if normalize_lexical_path(effective_sync_root_path(existing_same))
                != normalize_lexical_path(effective_dir)
                && !self
                    .store
                    .list_tracked_items_for_root(existing_same.id)?
                    .is_empty()
            {
                return Err(AdoptionError::InvalidDirectory(format!(
                    "Box folder '{}' ({}) is already actively synced at {}; deselect or move it before adopting {}",
                    existing_same.name,
                    existing_same.box_folder_id,
                    effective_sync_root_path(existing_same).display(),
                    effective_dir.display()
                )));
            }
        }
        if let Some(other) = existing_roots.iter().find(|other| {
            other.box_folder_id != req.box_folder_id
                && sync_root_paths_conflict(
                    req.sync_mode,
                    effective_dir,
                    other.sync_mode,
                    effective_sync_root_path(other),
                )
        }) {
            return Err(AdoptionError::Io(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "adoption path {} overlaps existing sync root '{}' ({})",
                    effective_dir.display(),
                    other.name,
                    effective_sync_root_path(other).display()
                ),
            )));
        }

        // Validate every item's resolved action upfront (including parent-folder inclusion cascade).
        let resolved: Vec<(&AdoptionItem, AdoptionAction, bool)> =
            req.plan.resolve_all_with_cascade(&preview.items)?;

        // Compute hierarchical folder dependencies upfront so both safety guards and every stage
        // enforce identical ancestor-folder precedence.
        let mut explicit_leave_alone_local_folders: Vec<String> = resolved
            .iter()
            .filter_map(|(it, act, is_exp)| {
                let is_folder_side = it.item_type == ItemType::Folder
                    || it
                        .local
                        .as_ref()
                        .is_some_and(|l| l.item_type == ItemType::Folder);
                if is_folder_side && *is_exp && *act == AdoptionAction::LeaveAlone {
                    it.local.as_ref().map(|l| l.rel_path.clone())
                } else {
                    None
                }
            })
            .collect();

        let mut explicit_leave_alone_remote_folders: Vec<String> = resolved
            .iter()
            .filter_map(|(it, act, is_exp)| {
                let is_folder_side = it.item_type == ItemType::Folder
                    || it
                        .remote
                        .as_ref()
                        .is_some_and(|r| r.item_type == ItemType::Folder);
                if is_folder_side && *is_exp && *act == AdoptionAction::LeaveAlone {
                    it.remote.as_ref().map(|r| r.rel_path.clone())
                } else {
                    None
                }
            })
            .collect();

        let explicit_delete_local_folders: Vec<String> = resolved
            .iter()
            .filter_map(|(it, act, _)| {
                if it.match_kind == AdoptionMatchKind::LocalOnly
                    && it.item_type == ItemType::Folder
                    && *act == AdoptionAction::DeleteLocal
                {
                    let l = it.local.as_ref()?;
                    if strict_under_any(&l.rel_path, &explicit_leave_alone_local_folders) {
                        None
                    } else {
                        Some(l.rel_path.clone())
                    }
                } else {
                    None
                }
            })
            .collect();

        let explicit_exclude_cloud_folders: Vec<String> = resolved
            .iter()
            .filter_map(|(it, act, is_exp)| {
                if it.match_kind == AdoptionMatchKind::CloudOnly
                    && it.item_type == ItemType::Folder
                    && *is_exp
                    && *act == AdoptionAction::Exclude
                {
                    it.remote.as_ref().map(|r| r.rel_path.clone())
                } else {
                    None
                }
            })
            .collect();

        // Enforce `>50` remote file deletion confirmation guard BEFORE any side effects
        // (counting both `CloudOnly` files and `MovedMatch` files whose remote ancestor is deleted).
        let explicit_delete_remote_folders: Vec<String> = resolved
            .iter()
            .filter_map(|(it, act, _)| {
                if it.match_kind == AdoptionMatchKind::CloudOnly
                    && it.item_type == ItemType::Folder
                    && *act == AdoptionAction::DeleteFromBox
                {
                    let r = it.remote.as_ref()?;
                    if strict_under_any(&r.rel_path, &explicit_exclude_cloud_folders)
                        || under_any(&r.rel_path, &explicit_leave_alone_remote_folders)
                    {
                        None
                    } else {
                        Some(r.rel_path.clone())
                    }
                } else {
                    None
                }
            })
            .collect();

        let delete_remote_file_paths: Vec<String> = resolved
            .iter()
            .filter_map(|(it, act, _)| {
                if it.item_type != ItemType::File {
                    return None;
                }
                let r = it.remote.as_ref()?;
                if strict_under_any(&r.rel_path, &explicit_exclude_cloud_folders)
                    || under_any(&r.rel_path, &explicit_leave_alone_remote_folders)
                {
                    return None;
                }
                let under_deleted_folder = explicit_delete_remote_folders
                    .iter()
                    .any(|pfx| is_strict_descendant(&r.rel_path, pfx));
                if (it.match_kind == AdoptionMatchKind::CloudOnly
                    && *act == AdoptionAction::DeleteFromBox)
                    || under_deleted_folder
                {
                    Some(r.rel_path.clone())
                } else {
                    None
                }
            })
            .collect();

        if delete_remote_file_paths.len() > self.policy.max_local_deletes_per_batch
            && !req.plan.confirm_mass_remote_delete
        {
            let sample_paths = delete_remote_file_paths.iter().take(10).cloned().collect();
            return Err(AdoptionError::MassRemoteDeleteConfirmationRequired {
                detected_file_deletes: delete_remote_file_paths.len(),
                limit: self.policy.max_local_deletes_per_batch,
                sample_paths,
            });
        }

        // Capture initial Box event stream cursor BEFORE mutating Box on a fresh database so the
        // first post-adoption event poll does not trigger an unnecessary full 500K re-crawl.
        let initial_event_cursor = if self.store.event_stream_position()?.is_none() {
            self.client.get_current_stream_position().await.ok()
        } else {
            None
        };

        // 2. Initialize or update the `SyncRoot` (kept disabled until exclusions & transfers succeed!)
        //    plus `.openboxsync-root` marker on disk.
        let root = self.ensure_adopted_sync_root(req, effective_dir)?;
        let trust_inodes = self
            .mount_table
            .supports_reliable_posix_inodes(effective_dir);

        // Record any sibling case-only filename collisions detected during the dry-run scan.
        for col in &preview.case_collisions {
            let msg = format!(
                "Skipped '{}' because sibling '{}' differs only in letter case (Box folders are case-insensitive)",
                col.skipped_rel_path, col.kept_rel_path
            );
            self.store.upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: root.id,
                rel_path: col.skipped_rel_path.clone(),
                item_type: col.item_type,
                size: col.size,
                mtime_ns: col.mtime_ns,
                reason: UploadRejectionReason::CaseCollision,
                message: msg,
            })?;
        }

        let mut report = AdoptionReport {
            sync_root: root.clone(),
            adopted_matched: 0,
            case_renames_applied: 0,
            local_moves_applied: 0,
            remote_moves_applied: 0,
            uploads: 0,
            downloads: 0,
            conflicts_kept_both: 0,
            left_alone_excluded: 0,
            cloud_excluded: 0,
            absent_top_folders_excluded: 0,
            local_deletes: 0,
            remote_deletes: 0,
            read_only_preserved: 0,
            uploads_rejected: 0,
            subfolder_summaries: Vec::new(),
        };

        // 3. Determine which `LocalOnly` / `CloudOnly` folders have at least one synced descendant
        //    (e.g. when preset is `CloudAuthoritative` -> `LeaveAlone` on folders, or `exclude_all_cloud_only`
        //    is active, and the user explicitly overrides one file inside to upload/download).
        let mut needed_local_folder_prefixes: HashSet<String> = HashSet::new();
        let mut needed_cloud_folder_prefixes: HashSet<String> = HashSet::new();

        for (it, act, _) in &resolved {
            match (it.match_kind, *act) {
                (AdoptionMatchKind::LocalOnly, AdoptionAction::UploadToBox) => {
                    if let Some(ref l) = it.local {
                        if !under_any(&l.rel_path, &explicit_leave_alone_local_folders)
                            && !under_any(&l.rel_path, &explicit_delete_local_folders)
                        {
                            collect_ancestor_prefixes(
                                &l.rel_path,
                                &mut needed_local_folder_prefixes,
                            );
                        }
                    }
                }
                (
                    AdoptionMatchKind::MovedMatch,
                    AdoptionAction::UseLocal | AdoptionAction::KeepBoth,
                ) => {
                    let local_blocked = it.local.as_ref().is_some_and(|l| {
                        under_any(&l.rel_path, &explicit_leave_alone_local_folders)
                            || under_any(&l.rel_path, &explicit_delete_local_folders)
                    });
                    let remote_blocked = it.remote.as_ref().is_some_and(|r| {
                        under_any(&r.rel_path, &explicit_delete_remote_folders)
                            || under_any(&r.rel_path, &explicit_exclude_cloud_folders)
                            || under_any(&r.rel_path, &explicit_leave_alone_remote_folders)
                    });
                    if !local_blocked {
                        if let Some(ref l) = it.local {
                            collect_ancestor_prefixes(
                                &l.rel_path,
                                &mut needed_local_folder_prefixes,
                            );
                        }
                    }
                    if *act == AdoptionAction::KeepBoth && !remote_blocked {
                        if let Some(ref r) = it.remote {
                            collect_ancestor_prefixes(
                                &r.rel_path,
                                &mut needed_cloud_folder_prefixes,
                            );
                        }
                    }
                }
                (
                    AdoptionMatchKind::MovedMatch,
                    AdoptionAction::AdoptMatched | AdoptionAction::UseCloud,
                ) => {
                    if let Some(ref r) = it.remote {
                        let local_blocked = it.local.as_ref().is_some_and(|l| {
                            under_any(&l.rel_path, &explicit_leave_alone_local_folders)
                        });
                        if !local_blocked
                            && !under_any(&r.rel_path, &explicit_exclude_cloud_folders)
                            && !under_any(&r.rel_path, &explicit_delete_remote_folders)
                            && !under_any(&r.rel_path, &explicit_leave_alone_remote_folders)
                        {
                            collect_ancestor_prefixes(
                                &r.rel_path,
                                &mut needed_cloud_folder_prefixes,
                            );
                        }
                    }
                }
                (AdoptionMatchKind::CloudOnly, AdoptionAction::DownloadFromBox) => {
                    if let Some(ref r) = it.remote {
                        if !under_any(&r.rel_path, &explicit_exclude_cloud_folders)
                            && !under_any(&r.rel_path, &explicit_delete_remote_folders)
                            && !under_any(&r.rel_path, &explicit_leave_alone_remote_folders)
                        {
                            collect_ancestor_prefixes(
                                &r.rel_path,
                                &mut needed_cloud_folder_prefixes,
                            );
                        }
                    }
                }
                _ => {}
            }
        }

        let mut folder_id_map: HashMap<String, String> = HashMap::new();
        for existing_folder in self.store.list_tracked_folders_for_root(root.id)? {
            folder_id_map.insert(existing_folder.rel_path, existing_folder.box_id);
        }
        let mut folder_renames: Vec<(String, String)> = Vec::new();
        let mut remote_folder_renames: Vec<(String, String)> = Vec::new();
        let mut transfer_jobs: Vec<QueuedAdoptTransfer> = Vec::new();

        // 5. Stage 1 — Align matched folders (`ExactMatch` & `CaseRenameMatch`), resolve rare
        //    file-vs-folder type mismatches before Stage 3, and materialize needed `CloudOnly`
        //    folders locally in ascending path depth.
        let mut folder_phase1: Vec<(&AdoptionItem, AdoptionAction, bool)> = resolved
            .iter()
            .copied()
            .filter(|(it, _, _)| {
                (it.item_type == ItemType::Folder
                    && matches!(
                        it.match_kind,
                        AdoptionMatchKind::ExactMatch
                            | AdoptionMatchKind::CaseRenameMatch
                            | AdoptionMatchKind::CloudOnly
                    ))
                    || (it.match_kind == AdoptionMatchKind::Modified
                        && it
                            .local
                            .as_ref()
                            .zip(it.remote.as_ref())
                            .is_some_and(|(l, r)| l.item_type != r.item_type))
            })
            .collect();
        folder_phase1.sort_by_key(|(it, _, _)| path_depth(&it.item_key));

        for (item, act, _is_explicit) in folder_phase1 {
            match item.match_kind {
                AdoptionMatchKind::ExactMatch => {
                    let (Some(l), Some(r)) = (&item.local, &item.remote) else {
                        continue;
                    };
                    if strict_under_any(&l.rel_path, &explicit_leave_alone_local_folders)
                        || strict_under_any(&r.rel_path, &explicit_leave_alone_remote_folders)
                    {
                        continue;
                    }
                    let cur_local = remap_rel_after_folder_renames(&l.rel_path, &folder_renames);
                    let eff_remote_rel =
                        remap_rel_after_folder_renames(&r.rel_path, &remote_folder_renames);
                    if act == AdoptionAction::LeaveAlone {
                        self.store.add_exclusion_rule(
                            root.id,
                            ExclusionRuleType::RelPath,
                            &cur_local,
                        )?;
                        if cur_local != eff_remote_rel {
                            self.store.add_exclusion_rule(
                                root.id,
                                ExclusionRuleType::RelPath,
                                &eff_remote_rel,
                            )?;
                        }
                        self.store.add_exclusion_rule(
                            root.id,
                            ExclusionRuleType::BoxItemId,
                            &r.box_id,
                        )?;
                        report.left_alone_excluded += 1;
                        continue;
                    }
                    let dir_path = effective_dir.join(&eff_remote_rel);
                    fs::create_dir_all(&dir_path)?;
                    let mut r_snap = r.to_snapshot();
                    r_snap.rel_path = eff_remote_rel.clone();
                    r_snap.name = leaf_name(&eff_remote_rel).to_string();
                    let tracked =
                        tracked_from_remote_and_path(&r_snap, root.id, &dir_path, trust_inodes)?;
                    self.store.upsert_tracked_item(&tracked)?;
                    folder_id_map.insert(eff_remote_rel, r.box_id.clone());
                    report.adopted_matched += 1;
                }
                AdoptionMatchKind::CaseRenameMatch => {
                    let (Some(l), Some(r)) = (&item.local, &item.remote) else {
                        continue;
                    };
                    if strict_under_any(&l.rel_path, &explicit_leave_alone_local_folders)
                        || strict_under_any(&r.rel_path, &explicit_leave_alone_remote_folders)
                    {
                        continue;
                    }
                    let cur_local = remap_rel_after_folder_renames(&l.rel_path, &folder_renames);
                    let eff_remote_rel =
                        remap_rel_after_folder_renames(&r.rel_path, &remote_folder_renames);
                    match act {
                        AdoptionAction::LeaveAlone => {
                            self.store.add_exclusion_rule(
                                root.id,
                                ExclusionRuleType::RelPath,
                                &cur_local,
                            )?;
                            if cur_local != eff_remote_rel {
                                self.store.add_exclusion_rule(
                                    root.id,
                                    ExclusionRuleType::RelPath,
                                    &eff_remote_rel,
                                )?;
                            }
                            self.store.add_exclusion_rule(
                                root.id,
                                ExclusionRuleType::BoxItemId,
                                &r.box_id,
                            )?;
                            report.left_alone_excluded += 1;
                        }
                        AdoptionAction::AdoptMatched | AdoptionAction::UseCloud => {
                            let renamed = rename_rel_leaf_two_step(
                                effective_dir,
                                &cur_local,
                                &eff_remote_rel,
                            )?;
                            if renamed {
                                report.case_renames_applied += 1;
                            }
                            if cur_local != eff_remote_rel {
                                record_folder_rename(
                                    &mut folder_renames,
                                    &l.rel_path,
                                    &eff_remote_rel,
                                );
                            }
                            let dst_path = effective_dir.join(&eff_remote_rel);
                            let mut r_snap = r.to_snapshot();
                            r_snap.rel_path = eff_remote_rel.clone();
                            r_snap.name = leaf_name(&eff_remote_rel).to_string();
                            let tracked = tracked_from_remote_and_path(
                                &r_snap,
                                root.id,
                                &dst_path,
                                trust_inodes,
                            )?;
                            self.store.upsert_tracked_item(&tracked)?;
                            folder_id_map.insert(eff_remote_rel, r.box_id.clone());
                            report.adopted_matched += 1;
                        }
                        AdoptionAction::UseLocal => {
                            let local_leaf = leaf_name(&cur_local);
                            let remote_leaf = leaf_name(&eff_remote_rel);
                            let res = if local_leaf != remote_leaf {
                                self.client
                                    .move_or_rename_folder(
                                        &r.box_id,
                                        None,
                                        Some(local_leaf),
                                        r.etag.as_deref(),
                                    )
                                    .await
                            } else {
                                self.client.get_folder_info(&r.box_id).await
                            };
                            match res {
                                Ok(updated_entry) => {
                                    if local_leaf != remote_leaf {
                                        report.remote_moves_applied += 1;
                                    }
                                    if cur_local != eff_remote_rel {
                                        record_folder_rename(
                                            &mut remote_folder_renames,
                                            &r.rel_path,
                                            &cur_local,
                                        );
                                    }
                                    let local_path = effective_dir.join(&cur_local);
                                    let l_snap = snapshot_single_local_with_inodes(
                                        &local_path,
                                        &cur_local,
                                        trust_inodes,
                                    )
                                    .ok();
                                    let parent_id = resolve_parent_box_id(
                                        &cur_local,
                                        &root.box_folder_id,
                                        &folder_id_map,
                                    )
                                    .ok();
                                    self.store.upsert_tracked_item(&tracked_from_box_entry(
                                        root.id,
                                        &updated_entry,
                                        &cur_local,
                                        l_snap.as_ref(),
                                        None,
                                        parent_id.as_deref(),
                                    ))?;
                                    folder_id_map.insert(cur_local, r.box_id.clone());
                                    report.adopted_matched += 1;
                                }
                                Err(BoxApiError::Forbidden { .. }) => {
                                    // Read-only fallback: align local folder casing to Box cleanly.
                                    let renamed = rename_rel_leaf_two_step(
                                        effective_dir,
                                        &cur_local,
                                        &eff_remote_rel,
                                    )?;
                                    if renamed {
                                        report.case_renames_applied += 1;
                                    }
                                    if cur_local != eff_remote_rel {
                                        record_folder_rename(
                                            &mut folder_renames,
                                            &l.rel_path,
                                            &eff_remote_rel,
                                        );
                                    }
                                    let dst_path = effective_dir.join(&eff_remote_rel);
                                    let mut r_snap = r.to_snapshot();
                                    r_snap.rel_path = eff_remote_rel.clone();
                                    r_snap.name = leaf_name(&eff_remote_rel).to_string();
                                    let tracked = tracked_from_remote_and_path(
                                        &r_snap,
                                        root.id,
                                        &dst_path,
                                        trust_inodes,
                                    )?;
                                    self.store.upsert_tracked_item(&tracked)?;
                                    folder_id_map.insert(eff_remote_rel, r.box_id.clone());
                                    report.adopted_matched += 1;
                                }
                                Err(err) => return Err(AdoptionError::Api(err)),
                            }
                        }
                        _ => {}
                    }
                }
                AdoptionMatchKind::Modified => {
                    let (Some(l), Some(r)) = (&item.local, &item.remote) else {
                        continue;
                    };
                    if strict_under_any(&l.rel_path, &explicit_leave_alone_local_folders)
                        || strict_under_any(&r.rel_path, &explicit_leave_alone_remote_folders)
                    {
                        continue;
                    }
                    let cur_local = remap_rel_after_folder_renames(&l.rel_path, &folder_renames);
                    let eff_remote_rel =
                        remap_rel_after_folder_renames(&r.rel_path, &remote_folder_renames);
                    match act {
                        AdoptionAction::LeaveAlone => {
                            self.store.add_exclusion_rule(
                                root.id,
                                ExclusionRuleType::RelPath,
                                &cur_local,
                            )?;
                            if cur_local != eff_remote_rel {
                                self.store.add_exclusion_rule(
                                    root.id,
                                    ExclusionRuleType::RelPath,
                                    &eff_remote_rel,
                                )?;
                            }
                            self.store.add_exclusion_rule(
                                root.id,
                                ExclusionRuleType::BoxItemId,
                                &r.box_id,
                            )?;
                            if l.item_type == ItemType::Folder {
                                explicit_leave_alone_local_folders.push(l.rel_path.clone());
                            }
                            if r.item_type == ItemType::Folder {
                                explicit_leave_alone_remote_folders.push(r.rel_path.clone());
                            }
                            report.left_alone_excluded += 1;
                        }
                        _ => {
                            if l.item_type == ItemType::File && r.item_type == ItemType::Folder {
                                let conflict_rel = unique_conflict_rel_path(
                                    effective_dir,
                                    &self.store,
                                    root.id,
                                    &cur_local,
                                    self.policy.effective_date(),
                                    &self.policy.hostname,
                                );
                                fs::rename(
                                    effective_dir.join(&cur_local),
                                    effective_dir.join(&conflict_rel),
                                )?;
                                let dir_path = effective_dir.join(&eff_remote_rel);
                                fs::create_dir_all(&dir_path)?;
                                let mut r_snap = r.to_snapshot();
                                r_snap.rel_path = eff_remote_rel.clone();
                                r_snap.name = leaf_name(&eff_remote_rel).to_string();
                                let tracked = tracked_from_remote_and_path(
                                    &r_snap,
                                    root.id,
                                    &dir_path,
                                    trust_inodes,
                                )?;
                                self.store.upsert_tracked_item(&tracked)?;
                                folder_id_map.insert(eff_remote_rel, r.box_id.clone());
                                report.conflicts_kept_both += 1;
                            } else if l.item_type == ItemType::Folder
                                && r.item_type == ItemType::File
                            {
                                // Preserve local folder under a unique conflicted directory name,
                                // remap local descendants, and download Box's file cleanly.
                                let conflict_dir_rel = unique_conflict_rel_path(
                                    effective_dir,
                                    &self.store,
                                    root.id,
                                    &cur_local,
                                    self.policy.effective_date(),
                                    &self.policy.hostname,
                                );
                                fs::rename(
                                    effective_dir.join(&cur_local),
                                    effective_dir.join(&conflict_dir_rel),
                                )?;
                                record_folder_rename(
                                    &mut folder_renames,
                                    &l.rel_path,
                                    &conflict_dir_rel,
                                );
                                let mut r_snap = r.to_snapshot();
                                r_snap.rel_path = eff_remote_rel.clone();
                                r_snap.name = leaf_name(&eff_remote_rel).to_string();
                                transfer_jobs
                                    .push(QueuedAdoptTransfer::DownloadCloud { remote: r_snap });
                                report.conflicts_kept_both += 1;
                            }
                        }
                    }
                }
                AdoptionMatchKind::CloudOnly => {
                    let Some(ref r) = item.remote else {
                        continue;
                    };
                    if under_any(&r.rel_path, &explicit_delete_remote_folders)
                        || under_any(&r.rel_path, &explicit_leave_alone_remote_folders)
                        || (act == AdoptionAction::DeleteFromBox)
                    {
                        continue;
                    }
                    if act == AdoptionAction::Exclude
                        && !needed_cloud_folder_prefixes.contains(&r.rel_path)
                    {
                        continue;
                    }
                    if under_any(&r.rel_path, &explicit_exclude_cloud_folders)
                        && !needed_cloud_folder_prefixes.contains(&r.rel_path)
                    {
                        continue;
                    }

                    let eff_remote_rel =
                        remap_rel_after_folder_renames(&r.rel_path, &remote_folder_renames);
                    let dir_path = effective_dir.join(&eff_remote_rel);
                    fs::create_dir_all(&dir_path)?;
                    let mut r_snap = r.to_snapshot();
                    r_snap.rel_path = eff_remote_rel.clone();
                    r_snap.name = leaf_name(&eff_remote_rel).to_string();
                    let tracked =
                        tracked_from_remote_and_path(&r_snap, root.id, &dir_path, trust_inodes)?;
                    self.store.upsert_tracked_item(&tracked)?;
                    folder_id_map.insert(eff_remote_rel, r.box_id.clone());
                }
                _ => {}
            }
        }

        // Persist selective-sync exclusions for absent remote Box folders (at top-level OR nested
        // depths) AFTER Stage 1 so any remote case-rename on an enclosing folder remaps `RelPath`
        // cleanly and folders strictly under an explicitly left-alone parent are not duplicated.
        for folder in &preview.excluded_absent_top_folders {
            if under_any(&folder.rel_path, &explicit_leave_alone_remote_folders)
                || under_any(&folder.rel_path, &explicit_delete_remote_folders)
            {
                continue;
            }
            let eff_rel = remap_rel_after_folder_renames(&folder.rel_path, &remote_folder_renames);
            self.store
                .add_exclusion_rule(root.id, ExclusionRuleType::BoxItemId, &folder.box_id)?;
            self.store
                .add_exclusion_rule(root.id, ExclusionRuleType::RelPath, &eff_rel)?;
            report.absent_top_folders_excluded += 1;
        }

        // 6. Stage 2 — Create `LocalOnly` folders on Box (ascending depth) when `UploadToBox`
        //    or required as an ancestor of an explicitly uploaded child.
        let mut local_only_folders: Vec<(&AdoptionItem, AdoptionAction, bool)> = resolved
            .iter()
            .copied()
            .filter(|(it, _, _)| {
                it.item_type == ItemType::Folder && it.match_kind == AdoptionMatchKind::LocalOnly
            })
            .collect();
        local_only_folders.sort_by_key(|(it, _, _)| path_depth(&it.item_key));

        let mut rejected_remote_folder_prefixes: Vec<(String, UploadRejectionReason)> = Vec::new();
        let mut created_local_only_folders: HashSet<String> = HashSet::new();

        for (item, act, is_explicit) in local_only_folders {
            let Some(ref l) = item.local else {
                continue;
            };
            if under_any(&l.rel_path, &explicit_delete_local_folders)
                || act == AdoptionAction::DeleteLocal
            {
                continue;
            }
            if is_explicit && act == AdoptionAction::LeaveAlone {
                continue;
            }
            if under_any(&l.rel_path, &explicit_leave_alone_local_folders) {
                continue;
            }
            let should_create_on_box = act == AdoptionAction::UploadToBox
                || needed_local_folder_prefixes.contains(&l.rel_path);
            if !should_create_on_box {
                continue;
            }

            let cur_rel = remap_rel_after_folder_renames(&l.rel_path, &folder_renames);
            if let Some((anc_pfx, anc_reason)) = rejected_remote_folder_prefixes
                .iter()
                .find(|(pfx, _)| is_strict_descendant(&cur_rel, pfx))
            {
                let msg = format!(
                    "Skipped creating folder '{cur_rel}' because parent folder '{anc_pfx}' was rejected ({})",
                    anc_reason.short_label()
                );
                self.store.upsert_rejected_upload(&NewRejectedUpload {
                    sync_root_id: root.id,
                    rel_path: cur_rel,
                    item_type: ItemType::Folder,
                    size: 0,
                    mtime_ns: l.mtime_ns,
                    reason: *anc_reason,
                    message: msg,
                })?;
                report.uploads_rejected += 1;
                continue;
            }

            let folder_name = leaf_name(&cur_rel).to_string();
            let Some(parent_id) = self
                .ensure_remote_parents_or_reject(
                    &root,
                    effective_dir,
                    &cur_rel,
                    ItemType::Folder,
                    0,
                    l.mtime_ns,
                    trust_inodes,
                    &mut folder_id_map,
                    &mut rejected_remote_folder_prefixes,
                    &mut report,
                )
                .await?
            else {
                continue;
            };

            match self.client.create_folder(&parent_id, &folder_name).await {
                Ok(entry) => {
                    let _ = self.store.delete_rejected_upload(root.id, &cur_rel);
                    let l_snap = snapshot_single_local_with_inodes(
                        &effective_dir.join(&cur_rel),
                        &cur_rel,
                        trust_inodes,
                    )
                    .ok();
                    self.store.upsert_tracked_item(&tracked_from_box_entry(
                        root.id,
                        &entry,
                        &cur_rel,
                        l_snap.as_ref(),
                        None,
                        Some(&parent_id),
                    ))?;
                    folder_id_map.insert(cur_rel, entry.id);
                    created_local_only_folders.insert(l.rel_path.clone());
                }
                Err(BoxApiError::Conflict {
                    conflicts, message, ..
                }) => {
                    if let Some(exact_folder) = conflicts.iter().find(|c| {
                        c.item_type == "folder"
                            && !c.id.is_empty()
                            && c.name.as_deref() == Some(folder_name.as_str())
                    }) {
                        let existing_entry = self.client.get_folder_info(&exact_folder.id).await?;
                        let l_snap = snapshot_single_local_with_inodes(
                            &effective_dir.join(&cur_rel),
                            &cur_rel,
                            trust_inodes,
                        )
                        .ok();
                        self.store.upsert_tracked_item(&tracked_from_box_entry(
                            root.id,
                            &existing_entry,
                            &cur_rel,
                            l_snap.as_ref(),
                            None,
                            Some(&parent_id),
                        ))?;
                        folder_id_map.insert(cur_rel, existing_entry.id);
                        created_local_only_folders.insert(l.rel_path.clone());
                    } else {
                        let warn_msg = format!(
                            "Cannot create folder '{cur_rel}': name conflicts on Box (HTTP 409: {message})"
                        );
                        record_upload_rejection(
                            &self.store,
                            root.id,
                            &cur_rel,
                            ItemType::Folder,
                            0,
                            l.mtime_ns,
                            UploadRejectionReason::NameConflict,
                            "name_conflict",
                            &warn_msg,
                        )?;
                        rejected_remote_folder_prefixes
                            .push((cur_rel, UploadRejectionReason::NameConflict));
                        report.uploads_rejected += 1;
                    }
                }
                Err(BoxApiError::Forbidden { message, .. }) => {
                    let warn_msg = format!(
                        "Cannot create folder '{cur_rel}': Box parent folder is read-only (HTTP 403: {message})"
                    );
                    record_upload_rejection(
                        &self.store,
                        root.id,
                        &cur_rel,
                        ItemType::Folder,
                        0,
                        l.mtime_ns,
                        UploadRejectionReason::Forbidden,
                        "upload_rejected",
                        &warn_msg,
                    )?;
                    rejected_remote_folder_prefixes
                        .push((cur_rel, UploadRejectionReason::Forbidden));
                    report.uploads_rejected += 1;
                }
                Err(BoxApiError::StorageQuotaExceeded {
                    status, message, ..
                }) => {
                    let warn_msg = format!(
                        "Cannot create folder '{cur_rel}': Box storage quota full (HTTP {status}: {message})"
                    );
                    record_upload_rejection(
                        &self.store,
                        root.id,
                        &cur_rel,
                        ItemType::Folder,
                        0,
                        l.mtime_ns,
                        UploadRejectionReason::StorageQuotaExceeded,
                        "upload_rejected",
                        &warn_msg,
                    )?;
                    rejected_remote_folder_prefixes
                        .push((cur_rel, UploadRejectionReason::StorageQuotaExceeded));
                    report.uploads_rejected += 1;
                }
                Err(err) => return Err(AdoptionError::Api(err)),
            }
        }

        // 7. Stage 3 — Zero-transfer matched files (`ExactMatch`, `CaseRenameMatch`, `MovedMatch`).
        emit_exec(
            format!(
                "Linking zero-transfer matched files ({} items total)...",
                items_to_apply
            ),
            None,
        );
        let mut exact_match_batch: Vec<TrackedItem> =
            Vec::with_capacity(EXACT_MATCH_UPSERT_BATCH_SIZE);
        for &(item, act, _) in &resolved {
            if item.item_type != ItemType::File || !item.match_kind.is_zero_transfer_match() {
                continue;
            }
            let (Some(ref l), Some(ref r)) = (&item.local, &item.remote) else {
                continue;
            };
            if under_any(&l.rel_path, &explicit_leave_alone_local_folders)
                || under_any(&r.rel_path, &explicit_leave_alone_remote_folders)
            {
                continue;
            }
            let cur_local = remap_rel_after_folder_renames(&l.rel_path, &folder_renames);
            let eff_remote_rel =
                remap_rel_after_folder_renames(&r.rel_path, &remote_folder_renames);
            let mut r_snap = r.to_snapshot();
            r_snap.rel_path = eff_remote_rel.clone();
            r_snap.name = leaf_name(&eff_remote_rel).to_string();

            if item.match_kind == AdoptionMatchKind::MovedMatch {
                if under_any(&r.rel_path, &explicit_delete_remote_folders) {
                    continue;
                }
                if matches!(act, AdoptionAction::AdoptMatched | AdoptionAction::UseCloud)
                    && under_any(&r.rel_path, &explicit_exclude_cloud_folders)
                {
                    continue;
                }
                if matches!(act, AdoptionAction::UseLocal | AdoptionAction::KeepBoth)
                    && under_any(&l.rel_path, &explicit_delete_local_folders)
                {
                    continue;
                }
            }

            match (item.match_kind, act) {
                (_, AdoptionAction::LeaveAlone) => {
                    self.store.add_exclusion_rule(
                        root.id,
                        ExclusionRuleType::RelPath,
                        &cur_local,
                    )?;
                    if cur_local != eff_remote_rel {
                        self.store.add_exclusion_rule(
                            root.id,
                            ExclusionRuleType::RelPath,
                            &eff_remote_rel,
                        )?;
                    }
                    self.store.add_exclusion_rule(
                        root.id,
                        ExclusionRuleType::BoxItemId,
                        &r.box_id,
                    )?;
                    report.left_alone_excluded += 1;
                    items_applied.fetch_add(1, Ordering::Relaxed);
                }
                (AdoptionMatchKind::ExactMatch, AdoptionAction::AdoptMatched) => {
                    let full_path = effective_dir.join(&eff_remote_rel);
                    let mut fresh_snap = snapshot_single_local_with_inodes(
                        &full_path,
                        &eff_remote_rel,
                        trust_inodes,
                    )
                    .unwrap_or_else(|_| l.to_snapshot());
                    preserve_verified_mtime(&mut fresh_snap, l);
                    exact_match_batch.push(tracked_from_remote_and_local(
                        root.id,
                        &r_snap,
                        &fresh_snap,
                    ));
                    report.adopted_matched += 1;
                    let done = items_applied.fetch_add(1, Ordering::Relaxed) + 1;
                    if exact_match_batch.len() >= EXACT_MATCH_UPSERT_BATCH_SIZE {
                        self.store.bulk_upsert_tracked_items(&exact_match_batch)?;
                        exact_match_batch.clear();
                        emit_exec(
                            format!("Linking matched files... ({done} / {items_to_apply})"),
                            Some(eff_remote_rel.clone()),
                        );
                        tokio::task::yield_now().await;
                    }
                }
                (
                    AdoptionMatchKind::CaseRenameMatch,
                    AdoptionAction::AdoptMatched | AdoptionAction::UseCloud,
                ) => {
                    let renamed =
                        rename_rel_leaf_two_step(effective_dir, &cur_local, &eff_remote_rel)?;
                    if renamed {
                        report.case_renames_applied += 1;
                    }
                    let dst_path = effective_dir.join(&eff_remote_rel);
                    let mut fresh_snap = snapshot_single_local_with_inodes(
                        &dst_path,
                        &eff_remote_rel,
                        trust_inodes,
                    )?;
                    preserve_verified_mtime(&mut fresh_snap, l);
                    fresh_snap.sha1 = l.sha1.clone().or_else(|| r.sha1.clone());
                    self.store
                        .upsert_tracked_item(&tracked_from_remote_and_local(
                            root.id,
                            &r_snap,
                            &fresh_snap,
                        ))?;
                    report.adopted_matched += 1;
                }
                (AdoptionMatchKind::CaseRenameMatch, AdoptionAction::UseLocal) => {
                    let local_leaf = leaf_name(&cur_local);
                    let remote_leaf = leaf_name(&eff_remote_rel);
                    let res = if local_leaf != remote_leaf {
                        self.client
                            .move_or_rename_file(
                                &r.box_id,
                                None,
                                Some(local_leaf),
                                r.etag.as_deref(),
                            )
                            .await
                    } else {
                        self.client.get_file_info(&r.box_id).await
                    };
                    match res {
                        Ok(updated_entry) => {
                            if local_leaf != remote_leaf {
                                report.remote_moves_applied += 1;
                            }
                            let full_path = effective_dir.join(&cur_local);
                            let mut fresh_snap = snapshot_single_local_with_inodes(
                                &full_path,
                                &cur_local,
                                trust_inodes,
                            )?;
                            preserve_verified_mtime(&mut fresh_snap, l);
                            fresh_snap.sha1 = l.sha1.clone().or_else(|| r.sha1.clone());
                            let parent_id = resolve_parent_box_id(
                                &cur_local,
                                &root.box_folder_id,
                                &folder_id_map,
                            )
                            .ok();
                            self.store.upsert_tracked_item(&tracked_from_box_entry(
                                root.id,
                                &updated_entry,
                                &cur_local,
                                Some(&fresh_snap),
                                fresh_snap.sha1.clone(),
                                parent_id.as_deref(),
                            ))?;
                            report.adopted_matched += 1;
                        }
                        Err(BoxApiError::Forbidden { .. }) => {
                            // Read-only fallback: 2-step rename local file to match Box casing.
                            let renamed = rename_rel_leaf_two_step(
                                effective_dir,
                                &cur_local,
                                &eff_remote_rel,
                            )?;
                            if renamed {
                                report.case_renames_applied += 1;
                            }
                            let dst_path = effective_dir.join(&eff_remote_rel);
                            let mut fresh_snap = snapshot_single_local_with_inodes(
                                &dst_path,
                                &eff_remote_rel,
                                trust_inodes,
                            )?;
                            preserve_verified_mtime(&mut fresh_snap, l);
                            fresh_snap.sha1 = l.sha1.clone().or_else(|| r.sha1.clone());
                            self.store
                                .upsert_tracked_item(&tracked_from_remote_and_local(
                                    root.id,
                                    &r_snap,
                                    &fresh_snap,
                                ))?;
                            report.adopted_matched += 1;
                        }
                        Err(err) => return Err(AdoptionError::Api(err)),
                    }
                }
                (
                    AdoptionMatchKind::MovedMatch,
                    AdoptionAction::AdoptMatched | AdoptionAction::UseCloud,
                ) => {
                    let src = effective_dir.join(&cur_local);
                    let dst = effective_dir.join(&eff_remote_rel);
                    if cur_local != eff_remote_rel {
                        if fs::symlink_metadata(&dst).is_ok() {
                            return Err(AdoptionError::Io(io::Error::new(
                                io::ErrorKind::AlreadyExists,
                                format!(
                                    "refusing to move '{}' -> '{}' because destination already exists on disk",
                                    cur_local, eff_remote_rel
                                ),
                            )));
                        }
                        if let Some(parent) = dst.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        fs::rename(&src, &dst)?;
                        report.local_moves_applied += 1;
                    }
                    let mut fresh_snap =
                        snapshot_single_local_with_inodes(&dst, &eff_remote_rel, trust_inodes)?;
                    preserve_verified_mtime(&mut fresh_snap, l);
                    fresh_snap.sha1 = l.sha1.clone().or_else(|| r.sha1.clone());
                    self.store
                        .upsert_tracked_item(&tracked_from_remote_and_local(
                            root.id,
                            &r_snap,
                            &fresh_snap,
                        ))?;
                    report.adopted_matched += 1;
                }
                (AdoptionMatchKind::MovedMatch, AdoptionAction::UseLocal) => {
                    let parent_opt = self
                        .ensure_remote_parents_or_reject(
                            &root,
                            effective_dir,
                            &cur_local,
                            ItemType::File,
                            l.size,
                            l.mtime_ns,
                            trust_inodes,
                            &mut folder_id_map,
                            &mut rejected_remote_folder_prefixes,
                            &mut report,
                        )
                        .await?;
                    let Some(new_parent_id) = parent_opt else {
                        // Parent creation was rejected (e.g. 403/409/507): materialize Box's copy
                        // from verified local bytes while keeping local copy untouched.
                        let src = effective_dir.join(&cur_local);
                        let dst = effective_dir.join(&eff_remote_rel);
                        if cur_local != eff_remote_rel && fs::symlink_metadata(&dst).is_err() {
                            if let Some(parent) = dst.parent() {
                                fs::create_dir_all(parent)?;
                            }
                            fs::copy(&src, &dst)?;
                            apply_remote_mtime_best_effort(&dst, r);
                        }
                        if let Ok(mut dst_snap) =
                            snapshot_single_local_with_inodes(&dst, &eff_remote_rel, trust_inodes)
                        {
                            dst_snap.sha1 = l.sha1.clone().or_else(|| r.sha1.clone());
                            self.store
                                .upsert_tracked_item(&tracked_from_remote_and_local(
                                    root.id, &r_snap, &dst_snap,
                                ))?;
                            report.adopted_matched += 1;
                        }
                        continue;
                    };
                    let local_leaf = leaf_name(&cur_local);
                    match self
                        .client
                        .move_or_rename_file(
                            &r.box_id,
                            Some(&new_parent_id),
                            Some(local_leaf),
                            r.etag.as_deref(),
                        )
                        .await
                    {
                        Ok(updated_entry) => {
                            let full_path = effective_dir.join(&cur_local);
                            let mut fresh_snap = snapshot_single_local_with_inodes(
                                &full_path,
                                &cur_local,
                                trust_inodes,
                            )?;
                            preserve_verified_mtime(&mut fresh_snap, l);
                            fresh_snap.sha1 = l.sha1.clone().or_else(|| r.sha1.clone());
                            self.store.upsert_tracked_item(&tracked_from_box_entry(
                                root.id,
                                &updated_entry,
                                &cur_local,
                                Some(&fresh_snap),
                                fresh_snap.sha1.clone(),
                                Some(&new_parent_id),
                            ))?;
                            report.remote_moves_applied += 1;
                            report.adopted_matched += 1;
                        }
                        Err(BoxApiError::Forbidden { message, .. }) => {
                            // Read-only fallback: preserve local moved copy (suppressing upload loop)
                            // and materialize Box's path from the already-verified local bytes (`0 B` download!).
                            let src = effective_dir.join(&cur_local);
                            let dst = effective_dir.join(&eff_remote_rel);
                            if cur_local != eff_remote_rel && fs::symlink_metadata(&dst).is_err() {
                                if let Some(parent) = dst.parent() {
                                    fs::create_dir_all(parent)?;
                                }
                                fs::copy(&src, &dst)?;
                                apply_remote_mtime_best_effort(&dst, r);
                            }

                            if let Ok(local_copy_snap) =
                                snapshot_single_local_with_inodes(&src, &cur_local, trust_inodes)
                            {
                                record_upload_rejection(
                                    &self.store,
                                    root.id,
                                    &cur_local,
                                    ItemType::File,
                                    local_copy_snap.size,
                                    local_copy_snap.mtime_ns,
                                    UploadRejectionReason::Forbidden,
                                    "read_only_preserved",
                                    &format!(
                                        "Cannot move Box file '{}' -> '{cur_local}' in read-only folder (HTTP 403: {message}); kept '{cur_local}' locally and linked Box copy at '{}'",
                                        eff_remote_rel, eff_remote_rel
                                    ),
                                )?;
                            }

                            let mut dst_snap = snapshot_single_local_with_inodes(
                                &dst,
                                &eff_remote_rel,
                                trust_inodes,
                            )?;
                            dst_snap.sha1 = l.sha1.clone().or_else(|| r.sha1.clone());
                            self.store
                                .upsert_tracked_item(&tracked_from_remote_and_local(
                                    root.id, &r_snap, &dst_snap,
                                ))?;
                            report.read_only_preserved += 1;
                            report.adopted_matched += 1;
                        }
                        Err(
                            BoxApiError::PreconditionFailed { .. } | BoxApiError::Conflict { .. },
                        ) => {
                            // Concurrent remote move/conflict: materialize Box's copy locally and upload local copy safely.
                            let src = effective_dir.join(&cur_local);
                            let dst = effective_dir.join(&eff_remote_rel);
                            if cur_local != eff_remote_rel && fs::symlink_metadata(&dst).is_err() {
                                if let Some(parent) = dst.parent() {
                                    fs::create_dir_all(parent)?;
                                }
                                fs::copy(&src, &dst)?;
                                apply_remote_mtime_best_effort(&dst, r);
                            }
                            let mut dst_snap = snapshot_single_local_with_inodes(
                                &dst,
                                &eff_remote_rel,
                                trust_inodes,
                            )?;
                            dst_snap.sha1 = l.sha1.clone().or_else(|| r.sha1.clone());
                            self.store
                                .upsert_tracked_item(&tracked_from_remote_and_local(
                                    root.id, &r_snap, &dst_snap,
                                ))?;
                            report.adopted_matched += 1;
                            report.conflicts_kept_both += 1;

                            let mut local_snap = l.to_snapshot();
                            local_snap.rel_path = cur_local.clone();
                            local_snap.name = leaf_name(&cur_local).to_string();
                            transfer_jobs.push(QueuedAdoptTransfer::UploadNew {
                                rel_path: cur_local,
                                parent_id: new_parent_id,
                                local: local_snap,
                            });
                        }
                        Err(err) => return Err(AdoptionError::Api(err)),
                    }
                }
                (AdoptionMatchKind::MovedMatch, AdoptionAction::KeepBoth) => {
                    // Materialize Box's copy directly from verified local bytes (`0 B` download)
                    // and queue upload of `cur_local` as a separate new file!
                    let src = effective_dir.join(&cur_local);
                    let dst = effective_dir.join(&eff_remote_rel);
                    if cur_local != eff_remote_rel && fs::symlink_metadata(&dst).is_err() {
                        if let Some(parent) = dst.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        fs::copy(&src, &dst)?;
                        apply_remote_mtime_best_effort(&dst, r);
                    }
                    let mut dst_snap =
                        snapshot_single_local_with_inodes(&dst, &eff_remote_rel, trust_inodes)?;
                    dst_snap.sha1 = l.sha1.clone().or_else(|| r.sha1.clone());
                    self.store
                        .upsert_tracked_item(&tracked_from_remote_and_local(
                            root.id, &r_snap, &dst_snap,
                        ))?;
                    report.adopted_matched += 1;
                    report.conflicts_kept_both += 1;

                    if let Some(parent_id) = self
                        .ensure_remote_parents_or_reject(
                            &root,
                            effective_dir,
                            &cur_local,
                            ItemType::File,
                            l.size,
                            l.mtime_ns,
                            trust_inodes,
                            &mut folder_id_map,
                            &mut rejected_remote_folder_prefixes,
                            &mut report,
                        )
                        .await?
                    {
                        let mut local_snap = l.to_snapshot();
                        local_snap.rel_path = cur_local.clone();
                        local_snap.name = leaf_name(&cur_local).to_string();
                        transfer_jobs.push(QueuedAdoptTransfer::UploadNew {
                            rel_path: cur_local,
                            parent_id,
                            local: local_snap,
                        });
                    }
                }
                _ => {}
            }
        }
        if !exact_match_batch.is_empty() {
            self.store.bulk_upsert_tracked_items(&exact_match_batch)?;
            exact_match_batch.clear();
        }
        emit_exec(
            format!(
                "Preparing file transfers & exclusions... ({} / {items_to_apply})",
                items_applied.load(Ordering::Relaxed).min(items_to_apply)
            ),
            None,
        );

        // 8. Stage 4 — Prepare & dispatch transfers for `Modified`, `LocalOnly`, and `CloudOnly` items
        //    plus collect exclusions and deletions.
        let mut local_delete_files: Vec<String> = Vec::new();
        let mut local_delete_dirs: Vec<String> = Vec::new();
        let mut remote_delete_folders: Vec<AdoptionRemoteMeta> = Vec::new();
        let mut remote_delete_files: Vec<AdoptionRemoteMeta> = Vec::new();

        for &(item, act, is_explicit) in &resolved {
            match item.match_kind {
                AdoptionMatchKind::ExactMatch
                | AdoptionMatchKind::CaseRenameMatch
                | AdoptionMatchKind::MovedMatch => {}

                AdoptionMatchKind::Modified => {
                    let (Some(ref l), Some(ref r)) = (&item.local, &item.remote) else {
                        continue;
                    };
                    // Rare file-vs-folder type mismatches were already handled in Stage 1.
                    if l.item_type != ItemType::File || r.item_type != ItemType::File {
                        continue;
                    }
                    if under_any(&l.rel_path, &explicit_leave_alone_local_folders)
                        || under_any(&r.rel_path, &explicit_leave_alone_remote_folders)
                    {
                        continue;
                    }
                    let cur_local = remap_rel_after_folder_renames(&l.rel_path, &folder_renames);
                    let eff_remote_rel =
                        remap_rel_after_folder_renames(&r.rel_path, &remote_folder_renames);
                    let mut r_snap = r.to_snapshot();
                    r_snap.rel_path = eff_remote_rel.clone();
                    r_snap.name = leaf_name(&eff_remote_rel).to_string();

                    match act {
                        AdoptionAction::LeaveAlone => {
                            self.store.add_exclusion_rule(
                                root.id,
                                ExclusionRuleType::RelPath,
                                &cur_local,
                            )?;
                            if cur_local != eff_remote_rel {
                                self.store.add_exclusion_rule(
                                    root.id,
                                    ExclusionRuleType::RelPath,
                                    &eff_remote_rel,
                                )?;
                            }
                            self.store.add_exclusion_rule(
                                root.id,
                                ExclusionRuleType::BoxItemId,
                                &r.box_id,
                            )?;
                            report.left_alone_excluded += 1;
                        }
                        AdoptionAction::UseCloud => {
                            transfer_jobs.push(QueuedAdoptTransfer::ModifiedUseCloud {
                                cur_local_rel: cur_local,
                                remote: r_snap,
                            });
                        }
                        AdoptionAction::UseLocal => {
                            if cur_local != eff_remote_rel {
                                let renamed = rename_rel_leaf_two_step(
                                    effective_dir,
                                    &cur_local,
                                    &eff_remote_rel,
                                )?;
                                if renamed {
                                    report.case_renames_applied += 1;
                                }
                            }
                            let parent_id = r
                                .parent_box_id
                                .clone()
                                .or_else(|| {
                                    resolve_parent_box_id(
                                        &eff_remote_rel,
                                        &root.box_folder_id,
                                        &folder_id_map,
                                    )
                                    .ok()
                                })
                                .unwrap_or_else(|| root.box_folder_id.clone());
                            let mut local_snap = l.to_snapshot();
                            local_snap.rel_path = eff_remote_rel.clone();
                            local_snap.name = leaf_name(&eff_remote_rel).to_string();
                            transfer_jobs.push(QueuedAdoptTransfer::ModifiedUseLocal {
                                parent_id,
                                local: local_snap,
                                remote: r_snap,
                            });
                        }
                        AdoptionAction::KeepBoth => {
                            let parent_id = r
                                .parent_box_id
                                .clone()
                                .or_else(|| {
                                    resolve_parent_box_id(
                                        &eff_remote_rel,
                                        &root.box_folder_id,
                                        &folder_id_map,
                                    )
                                    .ok()
                                })
                                .unwrap_or_else(|| root.box_folder_id.clone());
                            transfer_jobs.push(QueuedAdoptTransfer::ModifiedKeepBoth {
                                cur_local_rel: cur_local,
                                parent_id,
                                remote: r_snap,
                            });
                        }
                        _ => {}
                    }
                }

                AdoptionMatchKind::LocalOnly => {
                    let Some(ref l) = item.local else {
                        continue;
                    };
                    let cur_local = remap_rel_after_folder_renames(&l.rel_path, &folder_renames);

                    if explicit_leave_alone_local_folders
                        .iter()
                        .any(|pfx| is_strict_descendant(&l.rel_path, pfx))
                    {
                        continue;
                    }

                    // For descendants of an explicit `DeleteLocal` folder, record each explicitly
                    // scanned `LocalOnly` file/subfolder individually so Stage 5 unlinks ONLY
                    // previewed items (never calling `fs::remove_dir_all` over unshown `.boxignore`d
                    // files, symlinks, non-UTF-8 files, or `MovedMatch` kept files).
                    if explicit_delete_local_folders
                        .iter()
                        .any(|pfx| is_strict_descendant(&l.rel_path, pfx))
                    {
                        if l.item_type == ItemType::Folder {
                            local_delete_dirs.push(cur_local);
                        } else {
                            local_delete_files.push(cur_local);
                        }
                        continue;
                    }

                    match act {
                        AdoptionAction::LeaveAlone => {
                            if l.item_type == ItemType::Folder
                                && created_local_only_folders.contains(&l.rel_path)
                            {
                                // Folder was materialized on Box because a child was explicitly set to UploadToBox;
                                // do NOT add a folder-wide RelPath exclusion that would hide the synced child!
                                continue;
                            }
                            let covered_by_uncreated_ancestor =
                                resolved.iter().any(|(other, o_act, _)| {
                                    other.match_kind == AdoptionMatchKind::LocalOnly
                                        && other.item_type == ItemType::Folder
                                        && *o_act == AdoptionAction::LeaveAlone
                                        && other.local.as_ref().is_some_and(|ol| {
                                            !created_local_only_folders.contains(&ol.rel_path)
                                                && is_strict_descendant(&l.rel_path, &ol.rel_path)
                                        })
                                });
                            if !covered_by_uncreated_ancestor || is_explicit {
                                self.store.add_exclusion_rule(
                                    root.id,
                                    ExclusionRuleType::RelPath,
                                    &cur_local,
                                )?;
                            }
                            report.left_alone_excluded += 1;
                        }
                        AdoptionAction::DeleteLocal => {
                            if l.item_type == ItemType::Folder {
                                local_delete_dirs.push(cur_local);
                            } else {
                                local_delete_files.push(cur_local);
                            }
                        }
                        AdoptionAction::UploadToBox if l.item_type == ItemType::File => {
                            if let Some(parent_id) = self
                                .ensure_remote_parents_or_reject(
                                    &root,
                                    effective_dir,
                                    &cur_local,
                                    ItemType::File,
                                    l.size,
                                    l.mtime_ns,
                                    trust_inodes,
                                    &mut folder_id_map,
                                    &mut rejected_remote_folder_prefixes,
                                    &mut report,
                                )
                                .await?
                            {
                                let mut local_snap = l.to_snapshot();
                                local_snap.rel_path = cur_local.clone();
                                local_snap.name = leaf_name(&cur_local).to_string();
                                transfer_jobs.push(QueuedAdoptTransfer::UploadNew {
                                    rel_path: cur_local,
                                    parent_id,
                                    local: local_snap,
                                });
                            }
                        }
                        _ => {}
                    }
                }

                AdoptionMatchKind::CloudOnly => {
                    let Some(ref r) = item.remote else {
                        continue;
                    };

                    if under_any(&r.rel_path, &explicit_leave_alone_remote_folders) {
                        continue;
                    }
                    if explicit_delete_remote_folders
                        .iter()
                        .any(|pfx| is_strict_descendant(&r.rel_path, pfx))
                    {
                        continue;
                    }
                    if explicit_exclude_cloud_folders
                        .iter()
                        .any(|pfx| is_strict_descendant(&r.rel_path, pfx))
                    {
                        continue;
                    }

                    let eff_remote_rel =
                        remap_rel_after_folder_renames(&r.rel_path, &remote_folder_renames);
                    let mut r_meta = r.clone();
                    r_meta.rel_path = eff_remote_rel.clone();
                    r_meta.name = leaf_name(&eff_remote_rel).to_string();

                    match act {
                        AdoptionAction::Exclude => {
                            if r.item_type == ItemType::Folder
                                && needed_cloud_folder_prefixes.contains(&r.rel_path)
                            {
                                continue;
                            }
                            let covered_by_excluded_ancestor =
                                resolved.iter().any(|(other, o_act, _)| {
                                    other.match_kind == AdoptionMatchKind::CloudOnly
                                        && other.item_type == ItemType::Folder
                                        && *o_act == AdoptionAction::Exclude
                                        && other.remote.as_ref().is_some_and(|or_meta| {
                                            !needed_cloud_folder_prefixes
                                                .contains(&or_meta.rel_path)
                                                && is_strict_descendant(
                                                    &r.rel_path,
                                                    &or_meta.rel_path,
                                                )
                                        })
                                });
                            if !covered_by_excluded_ancestor || is_explicit {
                                self.store.add_exclusion_rule(
                                    root.id,
                                    ExclusionRuleType::BoxItemId,
                                    &r.box_id,
                                )?;
                                self.store.add_exclusion_rule(
                                    root.id,
                                    ExclusionRuleType::RelPath,
                                    &eff_remote_rel,
                                )?;
                            }
                            report.cloud_excluded += 1;
                        }
                        AdoptionAction::DeleteFromBox => {
                            if r.item_type == ItemType::Folder {
                                remote_delete_folders.push(r_meta);
                            } else {
                                remote_delete_files.push(r_meta);
                            }
                        }
                        AdoptionAction::DownloadFromBox if r.item_type == ItemType::File => {
                            transfer_jobs.push(QueuedAdoptTransfer::DownloadCloud {
                                remote: r_meta.to_snapshot(),
                            });
                        }
                        _ => {}
                    }
                }
            }
        }

        // Execute queued file transfers concurrently across Two-Lane Priority Executor.
        let total_transfers = transfer_jobs.len();
        let completed_transfers = Arc::new(AtomicUsize::new(0));
        if total_transfers > 0 {
            emit_exec(
                format!("Transferring files (0 / {total_transfers})..."),
                None,
            );
        }
        let mut tasks = Vec::with_capacity(transfer_jobs.len());
        for job in transfer_jobs {
            let lane: TransferLane = match &job {
                QueuedAdoptTransfer::UploadNew { local, .. }
                | QueuedAdoptTransfer::ModifiedUseLocal { local, .. } => {
                    self.executor.lane_for_size(local.size)
                }
                QueuedAdoptTransfer::DownloadCloud { remote }
                | QueuedAdoptTransfer::ModifiedUseCloud { remote, .. }
                | QueuedAdoptTransfer::ModifiedKeepBoth { remote, .. } => {
                    self.executor.lane_for_size(remote.size)
                }
            };
            let job_rel_path = match &job {
                QueuedAdoptTransfer::UploadNew { rel_path, .. } => rel_path.clone(),
                QueuedAdoptTransfer::ModifiedUseLocal { local, .. } => local.rel_path.clone(),
                QueuedAdoptTransfer::DownloadCloud { remote }
                | QueuedAdoptTransfer::ModifiedUseCloud { remote, .. }
                | QueuedAdoptTransfer::ModifiedKeepBoth { remote, .. } => remote.rel_path.clone(),
            };
            let client = self.client.clone();
            let store = Arc::clone(&self.store);
            let transfer_cfg = self.transfer_config.clone();
            let policy = self.policy.clone();
            let root_id = root.id;
            let root_dir = effective_dir.to_path_buf();
            let on_prog = Arc::clone(&on_progress);
            let applied_ctr = Arc::clone(&items_applied);
            let done_transfers_ctr = Arc::clone(&completed_transfers);

            tasks.push((lane, async move {
                let res = execute_adopt_transfer_job(
                    &client,
                    &store,
                    &transfer_cfg,
                    &policy,
                    root_id,
                    &root_dir,
                    trust_inodes,
                    job,
                )
                .await;
                let done_t = done_transfers_ctr.fetch_add(1, Ordering::Relaxed) + 1;
                let done_all =
                    (applied_ctr.fetch_add(1, Ordering::Relaxed) + 1).min(items_to_apply);
                on_prog(AdoptionJobProgress {
                    phase: AdoptionJobPhase::Executing,
                    message: format!("Transferring files ({done_t} / {total_transfers})..."),
                    elapsed_secs: started_at.elapsed().as_secs(),
                    items_applied: done_all,
                    items_to_apply,
                    current_path: Some(job_rel_path),
                    ..AdoptionJobProgress::default()
                });
                res
            }));
        }

        let transfer_outcomes = self.executor.execute_all(tasks).await;
        for out in transfer_outcomes {
            match out? {
                AdoptTransferResult::Uploaded => report.uploads += 1,
                AdoptTransferResult::Downloaded => report.downloads += 1,
                AdoptTransferResult::KeptBoth { uploaded_copy } => {
                    report.conflicts_kept_both += 1;
                    report.downloads += 1;
                    if uploaded_copy {
                        report.uploads += 1;
                    } else {
                        report.uploads_rejected += 1;
                    }
                }
                AdoptTransferResult::ReadOnlyPreserved => {
                    report.read_only_preserved += 1;
                    report.downloads += 1;
                }
                AdoptTransferResult::UploadRejected => {
                    report.uploads_rejected += 1;
                }
                AdoptTransferResult::AdoptedIdenticalRace => {
                    report.adopted_matched += 1;
                }
            }
        }

        // 9. Stage 5 — Execute explicit local & remote deletions safely.
        // Local deletes: remove explicitly previewed files directly (`fs::remove_file`, NEVER Trash),
        // then remove explicitly previewed directories deepest-first using non-recursive `fs::remove_dir`
        // so unshown `.boxignore`d files, symlinks, non-UTF-8 files, case collisions, or kept files
        // inside a folder are never silently wiped!
        local_delete_files.sort();
        local_delete_files.dedup();
        for rel in local_delete_files {
            let full = to_os_fs_path(&effective_dir.join(&rel));
            match fs::symlink_metadata(&full) {
                Ok(meta) if !meta.is_dir() || meta.file_type().is_symlink() => {
                    remove_file_with_lock_retry(&full)?;
                    report.local_deletes += 1;
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(AdoptionError::Io(e)),
            }
        }
        local_delete_dirs.sort_by(|a, b| path_depth(b).cmp(&path_depth(a)).then_with(|| b.cmp(a)));
        local_delete_dirs.dedup();
        for rel in local_delete_dirs {
            let full = effective_dir.join(&rel);
            match fs::remove_dir(&full) {
                Ok(()) => {
                    report.local_deletes += 1;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) if e.kind() == io::ErrorKind::DirectoryNotEmpty => {
                    // Preserves unshown `.boxignore`d/symlink/case-collision/kept files safely.
                    tracing::debug!(
                        rel_path = %rel,
                        "kept non-empty directory during adoption DeleteLocal to preserve unshown local files"
                    );
                }
                Err(e) => return Err(AdoptionError::Io(e)),
            }
        }

        // Remote deletes: re-verify `.openboxsync-root` UUID marker immediately before issuing any Box `DELETE`!
        if !remote_delete_folders.is_empty() || !remote_delete_files.is_empty() {
            verify_root_marker(effective_dir, &root.root_marker_uuid)?;

            // Delete folders shallowest-first with `recursive = true` and track deleted folder prefixes
            // so nested items are not deleted twice.
            remote_delete_folders.sort_by_key(|a| path_depth(&a.rel_path));
            let mut deleted_folder_prefixes: Vec<String> = Vec::new();
            for rf in remote_delete_folders {
                if deleted_folder_prefixes
                    .iter()
                    .any(|pfx| is_strict_descendant(&rf.rel_path, pfx))
                {
                    continue;
                }
                match self
                    .client
                    .delete_folder(&rf.box_id, true, rf.etag.as_deref())
                    .await
                {
                    Ok(()) | Err(BoxApiError::NotFound(_)) => {
                        let _ = self.store.delete_tracked_item(&rf.box_id);
                        deleted_folder_prefixes.push(rf.rel_path);
                        report.remote_deletes += 1;
                    }
                    Err(BoxApiError::Forbidden { message, .. }) => {
                        // Non-destructive 403 handling: exclude instead of failing adoption.
                        self.store.add_exclusion_rule(
                            root.id,
                            ExclusionRuleType::BoxItemId,
                            &rf.box_id,
                        )?;
                        self.store.add_exclusion_rule(
                            root.id,
                            ExclusionRuleType::RelPath,
                            &rf.rel_path,
                        )?;
                        let _ = self.store.log_activity(&NewActivityEntry {
                            level: ActivityLevel::Warn,
                            category: "read_only_restored".to_string(),
                            sync_root_id: Some(root.id),
                            box_id: Some(rf.box_id),
                            rel_path: Some(rf.rel_path.clone()),
                            message: format!(
                                "Cannot delete read-only Box folder '{}' during adoption (HTTP 403: {message}); excluded locally instead",
                                rf.rel_path
                            ),
                            details_json: None,
                        });
                        report.cloud_excluded += 1;
                    }
                    Err(err) => return Err(AdoptionError::Api(err)),
                }
            }

            for rfile in remote_delete_files {
                if deleted_folder_prefixes
                    .iter()
                    .any(|pfx| is_strict_descendant(&rfile.rel_path, pfx))
                {
                    continue;
                }
                match self
                    .client
                    .delete_file(&rfile.box_id, rfile.etag.as_deref())
                    .await
                {
                    Ok(()) | Err(BoxApiError::NotFound(_)) => {
                        let _ = self.store.delete_tracked_item(&rfile.box_id);
                        report.remote_deletes += 1;
                    }
                    Err(BoxApiError::Forbidden { message, .. }) => {
                        self.store.add_exclusion_rule(
                            root.id,
                            ExclusionRuleType::BoxItemId,
                            &rfile.box_id,
                        )?;
                        self.store.add_exclusion_rule(
                            root.id,
                            ExclusionRuleType::RelPath,
                            &rfile.rel_path,
                        )?;
                        let _ = self.store.log_activity(&NewActivityEntry {
                            level: ActivityLevel::Warn,
                            category: "read_only_restored".to_string(),
                            sync_root_id: Some(root.id),
                            box_id: Some(rfile.box_id),
                            rel_path: Some(rfile.rel_path.clone()),
                            message: format!(
                                "Cannot delete read-only Box file '{}' during adoption (HTTP 403: {message}); excluded locally instead",
                                rfile.rel_path
                            ),
                            details_json: None,
                        });
                        report.cloud_excluded += 1;
                    }
                    Err(err) => return Err(AdoptionError::Api(err)),
                }
            }
        }

        // 10. Persist initial event stream cursor (if fresh DB), activate the adopted sync root
        //     now that all exclusions & transfers succeeded, update `last_full_scan_at`, log activity,
        //     and compute post-adoption subfolder summaries.
        if let Some(ref cursor) = initial_event_cursor {
            if self.store.event_stream_position()?.is_none() {
                let _ = self.store.set_event_stream_position(cursor);
            }
        }
        self.store.set_sync_root_enabled(root.id, true)?;
        self.store
            .update_sync_root_last_full_scan(root.id, Utc::now())?;
        let updated_root = self.store.get_sync_root(root.id)?.unwrap_or(root);

        let _ = self.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Info,
            category: "folder_adopted".to_string(),
            sync_root_id: Some(updated_root.id),
            box_id: Some(updated_root.box_folder_id.clone()),
            rel_path: None,
            message: format!(
                "Adopted '{}' ({}) with policy '{}': {} matched (0 B), {} uploaded, {} downloaded, {} ignored",
                updated_root.name,
                effective_dir.display(),
                req.plan.preset.label(),
                report.adopted_matched,
                report.uploads,
                report.downloads,
                report.left_alone_excluded
            ),
            details_json: None,
        });

        emit_exec(
            "Computing post-adoption subfolder disk usage...".to_string(),
            None,
        );
        let store_for_summary = Arc::clone(&self.store);
        let root_for_summary = updated_root.clone();
        report.subfolder_summaries = tokio::task::spawn_blocking(move || {
            compute_subfolder_disk_summaries(&store_for_summary, &root_for_summary)
        })
        .await
        .map_err(|e| {
            AdoptionError::Io(io::Error::other(format!(
                "subfolder summary task failed: {e}"
            )))
        })??;
        report.sync_root = updated_root;
        Ok(report)
    }

    #[allow(clippy::too_many_arguments)]
    async fn ensure_remote_parents_or_reject(
        &self,
        root: &SyncRoot,
        effective_dir: &Path,
        cur_rel: &str,
        item_type: ItemType,
        size: u64,
        mtime_ns: i64,
        trust_inodes: bool,
        folder_id_map: &mut HashMap<String, String>,
        rejected_remote_folder_prefixes: &mut Vec<(String, UploadRejectionReason)>,
        report: &mut AdoptionReport,
    ) -> Result<Option<String>, AdoptionError> {
        if let Some((anc_pfx, anc_reason)) = rejected_remote_folder_prefixes
            .iter()
            .find(|(pfx, _)| is_strict_descendant(cur_rel, pfx))
        {
            let msg = format!(
                "Skipped '{}' because parent folder '{}' was rejected ({})",
                cur_rel,
                anc_pfx,
                anc_reason.short_label()
            );
            self.store.upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: root.id,
                rel_path: cur_rel.to_string(),
                item_type,
                size,
                mtime_ns,
                reason: *anc_reason,
                message: msg,
            })?;
            report.uploads_rejected += 1;
            return Ok(None);
        }

        match ensure_remote_parents_exist(
            &self.client,
            &self.store,
            root.id,
            &root.box_folder_id,
            effective_dir,
            cur_rel,
            trust_inodes,
            folder_id_map,
        )
        .await
        {
            Ok(pid) => Ok(Some(pid)),
            Err(ReconcileError::Api(BoxApiError::Forbidden { message, .. })) => {
                let parent_rel = cur_rel
                    .rsplit_once('/')
                    .map(|(p, _)| p.to_string())
                    .unwrap_or_else(|| cur_rel.to_string());
                let warn_msg = format!(
                    "Cannot create parent folder for '{cur_rel}': Box folder is read-only (HTTP 403: {message})"
                );
                record_upload_rejection(
                    &self.store,
                    root.id,
                    cur_rel,
                    item_type,
                    size,
                    mtime_ns,
                    UploadRejectionReason::Forbidden,
                    "upload_rejected",
                    &warn_msg,
                )?;
                rejected_remote_folder_prefixes
                    .push((parent_rel, UploadRejectionReason::Forbidden));
                report.uploads_rejected += 1;
                Ok(None)
            }
            Err(ReconcileError::Api(ref err @ BoxApiError::Conflict { ref message, .. }))
                if err.is_item_name_in_use() =>
            {
                let parent_rel = cur_rel
                    .rsplit_once('/')
                    .map(|(p, _)| p.to_string())
                    .unwrap_or_else(|| cur_rel.to_string());
                let warn_msg = format!(
                    "Cannot create parent folder for '{cur_rel}': name conflicts on Box (HTTP 409: {message})"
                );
                record_upload_rejection(
                    &self.store,
                    root.id,
                    cur_rel,
                    item_type,
                    size,
                    mtime_ns,
                    UploadRejectionReason::NameConflict,
                    "name_conflict",
                    &warn_msg,
                )?;
                rejected_remote_folder_prefixes
                    .push((parent_rel, UploadRejectionReason::NameConflict));
                report.uploads_rejected += 1;
                Ok(None)
            }
            Err(ReconcileError::Api(BoxApiError::StorageQuotaExceeded {
                status, message, ..
            })) => {
                let parent_rel = cur_rel
                    .rsplit_once('/')
                    .map(|(p, _)| p.to_string())
                    .unwrap_or_else(|| cur_rel.to_string());
                let warn_msg = format!(
                    "Cannot create parent folder for '{cur_rel}': Box storage quota full (HTTP {status}: {message})"
                );
                record_upload_rejection(
                    &self.store,
                    root.id,
                    cur_rel,
                    item_type,
                    size,
                    mtime_ns,
                    UploadRejectionReason::StorageQuotaExceeded,
                    "upload_rejected",
                    &warn_msg,
                )?;
                rejected_remote_folder_prefixes
                    .push((parent_rel, UploadRejectionReason::StorageQuotaExceeded));
                report.uploads_rejected += 1;
                Ok(None)
            }
            Err(err) => Err(AdoptionError::Reconcile(err)),
        }
    }

    fn ensure_adopted_sync_root(
        &self,
        req: &AdoptionExecuteRequest,
        effective_dir: &Path,
    ) -> Result<SyncRoot, AdoptionError> {
        fs::create_dir_all(effective_dir)?;

        let marker_uuid = match read_root_marker(effective_dir) {
            Ok(existing) if existing.box_folder_id == req.box_folder_id => existing.uuid,
            _ => {
                let marker = RootMarker::new(&req.box_folder_id);
                write_root_marker(effective_dir, &marker)?;
                marker.uuid
            }
        };

        let (expected_mount_point, expected_device_id) =
            capture_mount_and_device(&self.mount_table, effective_dir)?;
        let local_path_str = req.local_path.to_string_lossy().into_owned();
        let override_str = req
            .local_override_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned());

        if let Some(existing) = self
            .store
            .get_sync_root_by_box_folder_id(&req.box_folder_id)?
        {
            if existing.name != req.root_name {
                self.store
                    .update_sync_root_name(existing.id, &req.root_name)?;
            }
            if existing.sync_mode != req.sync_mode {
                self.store
                    .update_sync_root_mode(existing.id, req.sync_mode)?;
            }
            self.store.update_sync_root_paths(
                existing.id,
                &local_path_str,
                override_str.as_deref(),
                expected_mount_point.as_deref(),
                expected_device_id,
            )?;
            let updated = self.store.update_sync_root_marker(
                existing.id,
                &marker_uuid,
                expected_mount_point.as_deref(),
                expected_device_id,
            )?;
            // Keep disabled until all adoption exclusions & transfers complete.
            self.store.set_sync_root_enabled(updated.id, false)?;
            return Ok(self.store.get_sync_root(updated.id)?.unwrap_or(updated));
        }

        let created = self.store.insert_sync_root(&NewSyncRoot {
            box_folder_id: req.box_folder_id.clone(),
            name: req.root_name.clone(),
            sync_mode: req.sync_mode,
            local_path: local_path_str,
            local_override_path: override_str,
            root_marker_uuid: marker_uuid,
            expected_mount_point,
            expected_device_id,
            enabled: false,
        })?;
        Ok(created)
    }
}

enum QueuedAdoptTransfer {
    ModifiedUseCloud {
        cur_local_rel: String,
        remote: RemoteSnapshotEntry,
    },
    ModifiedUseLocal {
        parent_id: String,
        local: LocalSnapshotEntry,
        remote: RemoteSnapshotEntry,
    },
    ModifiedKeepBoth {
        cur_local_rel: String,
        parent_id: String,
        remote: RemoteSnapshotEntry,
    },
    UploadNew {
        rel_path: String,
        parent_id: String,
        local: LocalSnapshotEntry,
    },
    DownloadCloud {
        remote: RemoteSnapshotEntry,
    },
}

enum AdoptTransferResult {
    Uploaded,
    Downloaded,
    KeptBoth { uploaded_copy: bool },
    ReadOnlyPreserved,
    UploadRejected,
    AdoptedIdenticalRace,
}

#[allow(clippy::too_many_arguments)]
async fn execute_adopt_transfer_job(
    client: &BoxApiClient,
    store: &StateStore,
    transfer_cfg: &TransferConfig,
    policy: &ReconcilePolicy,
    root_id: i64,
    root_dir: &Path,
    trust_inodes: bool,
    job: QueuedAdoptTransfer,
) -> Result<AdoptTransferResult, AdoptionError> {
    match job {
        QueuedAdoptTransfer::ModifiedUseCloud {
            cur_local_rel,
            remote,
        } => {
            let final_target = root_dir.join(&remote.rel_path);
            if cur_local_rel != remote.rel_path {
                // Stage download first so an interrupted transfer never deletes `cur_local_rel`,
                // then remove old case-differing entry before renaming into `remote.rel_path`
                // (ensuring exact Box casing on both ext4 and NTFS/exFAT!).
                let parent_dir = final_target.parent().unwrap_or(root_dir);
                fs::create_dir_all(parent_dir)?;
                let stage_path =
                    parent_dir.join(format!("{ADOPT_DOWNLOAD_STAGE_PREFIX}{}", Uuid::new_v4()));
                let dl = download_file_resumable(
                    client,
                    store,
                    &DownloadRequest {
                        sync_root_id: root_id,
                        box_file_id: &remote.box_id,
                        rel_path: &remote.rel_path,
                        target_path: &stage_path,
                        expected_etag: remote.etag.as_deref(),
                        expected_sha1: remote.sha1.as_deref(),
                        expected_size: Some(remote.size),
                        content_modified_at: remote.effective_modified_at(),
                    },
                )
                .await?;
                let old_path = root_dir.join(&cur_local_rel);
                // Guard against silently overwriting a distinct sibling entry on case-sensitive FS
                // (e.g. a case-colliding local file already present at `final_target`).
                if let (Ok(old_meta), Ok(dst_meta)) = (
                    fs::symlink_metadata(&old_path),
                    fs::symlink_metadata(&final_target),
                ) {
                    let is_distinct = match (
                        file_identity_for_path(&old_path, Some(&old_meta)),
                        file_identity_for_path(&final_target, Some(&dst_meta)),
                    ) {
                        (Some(a), Some(b)) => a != b,
                        _ => false,
                    };
                    if is_distinct {
                        let _ = remove_file_with_lock_retry(&stage_path);
                        return Err(AdoptionError::Io(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            format!(
                                "refusing to overwrite distinct sibling `{}` while replacing `{cur_local_rel}` with Box version",
                                remote.rel_path
                            ),
                        )));
                    }
                }
                if let Err(err) = unlink_local_path(&old_path) {
                    let _ = remove_file_with_lock_retry(&stage_path);
                    return Err(AdoptionError::Io(err));
                }
                if let Err(err) = rename_with_lock_retry(&stage_path, &final_target) {
                    let _ = remove_file_with_lock_retry(&stage_path);
                    return Err(AdoptionError::Io(err));
                }
                let fresh_snap = snapshot_single_local_with_inodes(
                    &final_target,
                    &remote.rel_path,
                    trust_inodes,
                )
                .ok();
                let mut item = tracked_from_download(root_id, &remote, &dl, trust_inodes);
                if let Some(s) = fresh_snap {
                    item.local_mtime_ns = Some(s.mtime_ns);
                    item.local_dev = s.dev;
                    item.local_ino = s.ino;
                }
                store.upsert_tracked_item(&item)?;
                let _ = store.delete_rejected_upload(root_id, &remote.rel_path);
            } else {
                let dl = download_file_resumable(
                    client,
                    store,
                    &DownloadRequest {
                        sync_root_id: root_id,
                        box_file_id: &remote.box_id,
                        rel_path: &remote.rel_path,
                        target_path: &final_target,
                        expected_etag: remote.etag.as_deref(),
                        expected_sha1: remote.sha1.as_deref(),
                        expected_size: Some(remote.size),
                        content_modified_at: remote.effective_modified_at(),
                    },
                )
                .await?;
                store.upsert_tracked_item(&tracked_from_download(
                    root_id,
                    &remote,
                    &dl,
                    trust_inodes,
                ))?;
                let _ = store.delete_rejected_upload(root_id, &remote.rel_path);
            }
            Ok(AdoptTransferResult::Downloaded)
        }

        QueuedAdoptTransfer::ModifiedUseLocal {
            parent_id,
            local,
            remote,
        } => {
            let local_path = root_dir.join(&remote.rel_path);
            let mtime_rfc = format_mtime_ns_rfc3339(local.mtime_ns);
            let up_res = upload_file_smart(
                client,
                store,
                &UploadRequest {
                    sync_root_id: root_id,
                    rel_path: &remote.rel_path,
                    parent_folder_id: &parent_id,
                    existing_file_id: Some(&remote.box_id),
                    if_match_etag: remote.etag.as_deref(),
                    local_path: &local_path,
                    content_modified_at: mtime_rfc.as_deref(),
                },
                transfer_cfg,
            )
            .await;

            match up_res {
                Ok(up) => {
                    let _ = store.delete_rejected_upload(root_id, &remote.rel_path);
                    let fresh_local = snapshot_single_local_with_inodes(
                        &local_path,
                        &remote.rel_path,
                        trust_inodes,
                    )
                    .unwrap_or(local);
                    store.upsert_tracked_item(&tracked_from_box_entry(
                        root_id,
                        &up.entry,
                        &remote.rel_path,
                        Some(&fresh_local),
                        Some(up.file_sha1_hex),
                        Some(&parent_id),
                    ))?;
                    Ok(AdoptTransferResult::Uploaded)
                }
                Err(TransferError::Api(BoxApiError::Forbidden { message, .. })) => {
                    // Non-destructive 403 read-only preservation:
                    // save local edits as `<stem> (read-only local copy YYYY-MM-DD <host>).<ext>`
                    // (recording Forbidden rejection to prevent retry loops) and download Box's copy!
                    let remote_entry = client.get_file_info(&remote.box_id).await.ok();
                    let expected_etag = remote_entry
                        .as_ref()
                        .and_then(|e| e.etag.as_deref())
                        .or(remote.etag.as_deref());
                    let expected_sha1 = remote_entry
                        .as_ref()
                        .and_then(|e| e.sha1.as_deref())
                        .or(remote.sha1.as_deref());
                    let expected_size = remote_entry
                        .as_ref()
                        .and_then(|e| e.size)
                        .or(Some(remote.size));
                    let remote_mtime = remote_entry
                        .as_ref()
                        .and_then(|e| e.effective_modified_at())
                        .or_else(|| remote.effective_modified_at());

                    let readonly_rel = unique_readonly_copy_rel_path(
                        root_dir,
                        &remote.rel_path,
                        policy.effective_date(),
                        &policy.hostname,
                    );
                    let readonly_path = root_dir.join(&readonly_rel);
                    if local_path.exists() {
                        if let Some(parent) = readonly_path.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        fs::rename(&local_path, &readonly_path)?;
                        if let Ok(ro_snap) = snapshot_single_local_with_inodes(
                            &readonly_path,
                            &readonly_rel,
                            trust_inodes,
                        ) {
                            store.upsert_rejected_upload(&NewRejectedUpload {
                                sync_root_id: root_id,
                                rel_path: readonly_rel.clone(),
                                item_type: ItemType::File,
                                size: ro_snap.size,
                                mtime_ns: ro_snap.mtime_ns,
                                reason: UploadRejectionReason::Forbidden,
                                message: format!(
                                    "Saved local version from read-only Box file '{}' during adoption (HTTP 403: {message})",
                                    remote.rel_path
                                ),
                            })?;
                        }
                    }

                    let dl = download_file_resumable(
                        client,
                        store,
                        &DownloadRequest {
                            sync_root_id: root_id,
                            box_file_id: &remote.box_id,
                            rel_path: &remote.rel_path,
                            target_path: &local_path,
                            expected_etag,
                            expected_sha1,
                            expected_size,
                            content_modified_at: remote_mtime,
                        },
                    )
                    .await?;

                    let final_remote_snap = match remote_entry {
                        Some(ref e) => remote_snapshot_from_entry(
                            e,
                            &remote.rel_path,
                            dl.size,
                            Some(dl.sha1_hex.clone()),
                        ),
                        None => remote.clone(),
                    };
                    store.upsert_tracked_item(&tracked_from_download(
                        root_id,
                        &final_remote_snap,
                        &dl,
                        trust_inodes,
                    ))?;
                    let _ = store.delete_rejected_upload(root_id, &remote.rel_path);

                    let _ = store.log_activity(&NewActivityEntry {
                        level: ActivityLevel::Warn,
                        category: "read_only_preserved".to_string(),
                        sync_root_id: Some(root_id),
                        box_id: Some(remote.box_id.clone()),
                        rel_path: Some(remote.rel_path.clone()),
                        message: format!(
                            "Box file '{}' is read-only (HTTP 403: {message}); saved local copy as '{readonly_rel}' and restored Box's version",
                            remote.rel_path
                        ),
                        details_json: None,
                    });
                    Ok(AdoptTransferResult::ReadOnlyPreserved)
                }
                Err(TransferError::Api(BoxApiError::PreconditionFailed { .. })) => {
                    // Remote etag raced (or already succeeded during a previously interrupted
                    // adoption execution). If Box's live file already has identical size + SHA-1
                    // to disk, adopt it cleanly instead of creating a duplicate conflicted copy!
                    let fresh_entry = client.get_file_info(&remote.box_id).await?;
                    let fresh_local = snapshot_single_local_with_inodes(
                        &local_path,
                        &remote.rel_path,
                        trust_inodes,
                    )
                    .unwrap_or(local);
                    let same_content = if fresh_entry.size == Some(fresh_local.size) {
                        let hash_path = local_path.clone();
                        let local_sha_opt = tokio::task::spawn_blocking(move || {
                            compute_sha1_hex_sync(&hash_path).ok()
                        })
                        .await
                        .ok()
                        .flatten();
                        fresh_entry.sha1.as_deref().is_some_and(|r_sha| {
                            local_sha_opt
                                .as_deref()
                                .is_some_and(|l_sha| l_sha.eq_ignore_ascii_case(r_sha))
                        })
                    } else {
                        false
                    };
                    if same_content {
                        let _ = store.delete_rejected_upload(root_id, &remote.rel_path);
                        store.upsert_tracked_item(&tracked_from_box_entry(
                            root_id,
                            &fresh_entry,
                            &remote.rel_path,
                            Some(&fresh_local),
                            fresh_entry.sha1.clone(),
                            Some(&parent_id),
                        ))?;
                        return Ok(AdoptTransferResult::AdoptedIdenticalRace);
                    }
                    let fresh_remote = remote_snapshot_from_entry(
                        &fresh_entry,
                        &remote.rel_path,
                        fresh_entry.size.unwrap_or(remote.size),
                        fresh_entry.sha1.clone(),
                    );
                    let uploaded_copy = execute_keep_both_transfer(
                        client,
                        store,
                        transfer_cfg,
                        policy,
                        root_id,
                        root_dir,
                        trust_inodes,
                        &remote.rel_path,
                        &parent_id,
                        &fresh_remote,
                    )
                    .await?;
                    Ok(AdoptTransferResult::KeptBoth { uploaded_copy })
                }
                Err(TransferError::Api(BoxApiError::FileSizeLimitExceeded {
                    status,
                    message,
                    ..
                })) => {
                    let snap = snapshot_single_local_with_inodes(
                        &local_path,
                        &remote.rel_path,
                        trust_inodes,
                    )
                    .unwrap_or(local);
                    // Persist Box's current remote baseline (`local_mtime_ns: None`) alongside the
                    // rejection so subsequent reconciles classify this as `UploadFileVersion`
                    // (cleanly suppressed until local edits) instead of `ResolveSmallConflict`!
                    upsert_remote_only_baseline_for_rejected_update(
                        store, root_id, &parent_id, &remote,
                    )?;
                    let warn_msg = format!(
                        "Cannot upload local version of '{}' ({} bytes): exceeds Box file size limit (HTTP {status}: {message}). Local file kept untouched.",
                        remote.rel_path, snap.size
                    );
                    record_upload_rejection(
                        store,
                        root_id,
                        &remote.rel_path,
                        ItemType::File,
                        snap.size,
                        snap.mtime_ns,
                        UploadRejectionReason::FileSizeLimitExceeded,
                        "upload_rejected",
                        &warn_msg,
                    )?;
                    Ok(AdoptTransferResult::UploadRejected)
                }
                Err(TransferError::Api(BoxApiError::StorageQuotaExceeded {
                    status,
                    message,
                    ..
                })) => {
                    let snap = snapshot_single_local_with_inodes(
                        &local_path,
                        &remote.rel_path,
                        trust_inodes,
                    )
                    .unwrap_or(local);
                    upsert_remote_only_baseline_for_rejected_update(
                        store, root_id, &parent_id, &remote,
                    )?;
                    let warn_msg = format!(
                        "Cannot upload local version of '{}': Box storage quota full (HTTP {status}: {message}). Local file kept untouched.",
                        remote.rel_path
                    );
                    record_upload_rejection(
                        store,
                        root_id,
                        &remote.rel_path,
                        ItemType::File,
                        snap.size,
                        snap.mtime_ns,
                        UploadRejectionReason::StorageQuotaExceeded,
                        "upload_rejected",
                        &warn_msg,
                    )?;
                    Ok(AdoptTransferResult::UploadRejected)
                }
                Err(err) => Err(AdoptionError::Transfer(err)),
            }
        }

        QueuedAdoptTransfer::ModifiedKeepBoth {
            cur_local_rel,
            parent_id,
            remote,
        } => {
            let uploaded_copy = execute_keep_both_transfer(
                client,
                store,
                transfer_cfg,
                policy,
                root_id,
                root_dir,
                trust_inodes,
                &cur_local_rel,
                &parent_id,
                &remote,
            )
            .await?;
            Ok(AdoptTransferResult::KeptBoth { uploaded_copy })
        }

        QueuedAdoptTransfer::UploadNew {
            rel_path,
            parent_id,
            local,
        } => {
            let local_path = root_dir.join(&rel_path);
            let mtime_rfc = format_mtime_ns_rfc3339(local.mtime_ns);
            let up_res = upload_file_smart(
                client,
                store,
                &UploadRequest {
                    sync_root_id: root_id,
                    rel_path: &rel_path,
                    parent_folder_id: &parent_id,
                    existing_file_id: None,
                    if_match_etag: None,
                    local_path: &local_path,
                    content_modified_at: mtime_rfc.as_deref(),
                },
                transfer_cfg,
            )
            .await;

            match up_res {
                Ok(up) => {
                    let _ = store.delete_rejected_upload(root_id, &rel_path);
                    let fresh_local =
                        snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                            .unwrap_or(local);
                    store.upsert_tracked_item(&tracked_from_box_entry(
                        root_id,
                        &up.entry,
                        &rel_path,
                        Some(&fresh_local),
                        Some(up.file_sha1_hex),
                        Some(&parent_id),
                    ))?;
                    Ok(AdoptTransferResult::Uploaded)
                }
                Err(TransferError::Api(BoxApiError::Forbidden { message, .. })) => {
                    let snap =
                        snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                            .unwrap_or(local);
                    let warn_msg = format!(
                        "Cannot upload '{rel_path}': Box folder is read-only (HTTP 403: {message}). Local file kept untouched."
                    );
                    record_upload_rejection(
                        store,
                        root_id,
                        &rel_path,
                        ItemType::File,
                        snap.size,
                        snap.mtime_ns,
                        UploadRejectionReason::Forbidden,
                        "upload_rejected",
                        &warn_msg,
                    )?;
                    Ok(AdoptTransferResult::UploadRejected)
                }
                Err(TransferError::Api(BoxApiError::FileSizeLimitExceeded {
                    status,
                    message,
                    ..
                })) => {
                    let snap =
                        snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                            .unwrap_or(local);
                    let warn_msg = format!(
                        "Cannot upload '{rel_path}' ({} bytes): exceeds Box file size limit (HTTP {status}: {message}). Local file kept untouched.",
                        snap.size
                    );
                    record_upload_rejection(
                        store,
                        root_id,
                        &rel_path,
                        ItemType::File,
                        snap.size,
                        snap.mtime_ns,
                        UploadRejectionReason::FileSizeLimitExceeded,
                        "upload_rejected",
                        &warn_msg,
                    )?;
                    Ok(AdoptTransferResult::UploadRejected)
                }
                Err(TransferError::Api(BoxApiError::StorageQuotaExceeded {
                    status,
                    message,
                    ..
                })) => {
                    let snap =
                        snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                            .unwrap_or(local);
                    let warn_msg = format!(
                        "Cannot upload '{rel_path}': Box storage quota full (HTTP {status}: {message}). Local file kept untouched."
                    );
                    record_upload_rejection(
                        store,
                        root_id,
                        &rel_path,
                        ItemType::File,
                        snap.size,
                        snap.mtime_ns,
                        UploadRejectionReason::StorageQuotaExceeded,
                        "upload_rejected",
                        &warn_msg,
                    )?;
                    Ok(AdoptTransferResult::UploadRejected)
                }
                Err(TransferError::Api(
                    ref api_err @ BoxApiError::Conflict {
                        ref conflicts,
                        ref message,
                        ..
                    },
                )) if api_err.is_item_name_in_use() => {
                    if let Some(conflict_file) = conflicts
                        .iter()
                        .find(|c| c.item_type == "file" && !c.id.is_empty())
                    {
                        if let Ok(remote_entry) = client.get_file_info(&conflict_file.id).await {
                            if remote_entry.name == local.name
                                && remote_entry.size == Some(local.size)
                            {
                                let hash_path = local_path.clone();
                                let local_sha_opt = tokio::task::spawn_blocking(move || {
                                    compute_sha1_hex_sync(&hash_path).ok()
                                })
                                .await
                                .ok()
                                .flatten();
                                let same_content =
                                    remote_entry.sha1.as_deref().is_some_and(|r_sha| {
                                        local_sha_opt
                                            .as_deref()
                                            .is_some_and(|l_sha| l_sha.eq_ignore_ascii_case(r_sha))
                                    });
                                if same_content {
                                    let fresh_local = snapshot_single_local_with_inodes(
                                        &local_path,
                                        &rel_path,
                                        trust_inodes,
                                    )
                                    .unwrap_or(local);
                                    store.upsert_tracked_item(&tracked_from_box_entry(
                                        root_id,
                                        &remote_entry,
                                        &rel_path,
                                        Some(&fresh_local),
                                        remote_entry.sha1.clone(),
                                        Some(&parent_id),
                                    ))?;
                                    return Ok(AdoptTransferResult::AdoptedIdenticalRace);
                                }
                            }
                        }
                    }
                    let snap =
                        snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                            .unwrap_or(local);
                    let warn_msg = format!(
                        "Cannot upload '{rel_path}': name conflicts on Box (HTTP 409: {message}). Local file kept untouched."
                    );
                    record_upload_rejection(
                        store,
                        root_id,
                        &rel_path,
                        ItemType::File,
                        snap.size,
                        snap.mtime_ns,
                        UploadRejectionReason::NameConflict,
                        "name_conflict",
                        &warn_msg,
                    )?;
                    Ok(AdoptTransferResult::UploadRejected)
                }
                Err(err) => Err(AdoptionError::Transfer(err)),
            }
        }

        QueuedAdoptTransfer::DownloadCloud { remote } => {
            let target_path = root_dir.join(&remote.rel_path);
            let dl = download_file_resumable(
                client,
                store,
                &DownloadRequest {
                    sync_root_id: root_id,
                    box_file_id: &remote.box_id,
                    rel_path: &remote.rel_path,
                    target_path: &target_path,
                    expected_etag: remote.etag.as_deref(),
                    expected_sha1: remote.sha1.as_deref(),
                    expected_size: Some(remote.size),
                    content_modified_at: remote.effective_modified_at(),
                },
            )
            .await?;
            store.upsert_tracked_item(&tracked_from_download(
                root_id,
                &remote,
                &dl,
                trust_inodes,
            ))?;
            Ok(AdoptTransferResult::Downloaded)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_keep_both_transfer(
    client: &BoxApiClient,
    store: &StateStore,
    transfer_cfg: &TransferConfig,
    policy: &ReconcilePolicy,
    root_id: i64,
    root_dir: &Path,
    trust_inodes: bool,
    cur_local_rel: &str,
    parent_id: &str,
    remote: &RemoteSnapshotEntry,
) -> Result<bool, AdoptionError> {
    let conflict_rel = unique_conflict_rel_path(
        root_dir,
        store,
        root_id,
        &remote.rel_path,
        policy.effective_date(),
        &policy.hostname,
    );
    let src_local_path = root_dir.join(cur_local_rel);
    let conflict_path = root_dir.join(&conflict_rel);
    if let Some(parent) = conflict_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if src_local_path.exists() {
        fs::rename(&src_local_path, &conflict_path)?;
    }

    let target_path = root_dir.join(&remote.rel_path);
    let dl = download_file_resumable(
        client,
        store,
        &DownloadRequest {
            sync_root_id: root_id,
            box_file_id: &remote.box_id,
            rel_path: &remote.rel_path,
            target_path: &target_path,
            expected_etag: remote.etag.as_deref(),
            expected_sha1: remote.sha1.as_deref(),
            expected_size: Some(remote.size),
            content_modified_at: remote.effective_modified_at(),
        },
    )
    .await?;
    store.upsert_tracked_item(&tracked_from_download(root_id, remote, &dl, trust_inodes))?;
    let _ = store.delete_rejected_upload(root_id, &remote.rel_path);

    if !conflict_path.exists() {
        return Ok(false);
    }

    let conflict_mtime_rfc = fs::symlink_metadata(&conflict_path)
        .ok()
        .and_then(|m| crate::transfers::metadata_mtime_ns(&m))
        .and_then(format_mtime_ns_rfc3339);

    let up_res = upload_file_smart(
        client,
        store,
        &UploadRequest {
            sync_root_id: root_id,
            rel_path: &conflict_rel,
            parent_folder_id: parent_id,
            existing_file_id: None,
            if_match_etag: None,
            local_path: &conflict_path,
            content_modified_at: conflict_mtime_rfc.as_deref(),
        },
        transfer_cfg,
    )
    .await;

    let c_snap =
        snapshot_single_local_with_inodes(&conflict_path, &conflict_rel, trust_inodes).ok();

    match up_res {
        Ok(up) => {
            let _ = store.delete_rejected_upload(root_id, &conflict_rel);
            store.upsert_tracked_item(&tracked_from_box_entry(
                root_id,
                &up.entry,
                &conflict_rel,
                c_snap.as_ref(),
                Some(up.file_sha1_hex),
                Some(parent_id),
            ))?;
            Ok(true)
        }
        Err(TransferError::Api(BoxApiError::Forbidden { message, .. })) => {
            let (sz, mt) = c_snap.map(|s| (s.size, s.mtime_ns)).unwrap_or((0, 0));
            record_upload_rejection(
                store,
                root_id,
                &conflict_rel,
                ItemType::File,
                sz,
                mt,
                UploadRejectionReason::Forbidden,
                "read_only_preserved",
                &format!(
                    "Saved conflicted copy '{conflict_rel}' locally during adoption, but Box folder is read-only (HTTP 403: {message})"
                ),
            )?;
            Ok(false)
        }
        Err(TransferError::Api(BoxApiError::FileSizeLimitExceeded {
            status, message, ..
        })) => {
            let (sz, mt) = c_snap.map(|s| (s.size, s.mtime_ns)).unwrap_or((0, 0));
            record_upload_rejection(
                store,
                root_id,
                &conflict_rel,
                ItemType::File,
                sz,
                mt,
                UploadRejectionReason::FileSizeLimitExceeded,
                "upload_rejected",
                &format!(
                    "Saved conflicted copy '{conflict_rel}' locally, but it exceeds Box file size limit (HTTP {status}: {message})"
                ),
            )?;
            Ok(false)
        }
        Err(TransferError::Api(BoxApiError::StorageQuotaExceeded {
            status, message, ..
        })) => {
            let (sz, mt) = c_snap.map(|s| (s.size, s.mtime_ns)).unwrap_or((0, 0));
            record_upload_rejection(
                store,
                root_id,
                &conflict_rel,
                ItemType::File,
                sz,
                mt,
                UploadRejectionReason::StorageQuotaExceeded,
                "upload_rejected",
                &format!(
                    "Saved conflicted copy '{conflict_rel}' locally, but Box storage quota is full (HTTP {status}: {message})"
                ),
            )?;
            Ok(false)
        }
        Err(TransferError::Api(ref api_err @ BoxApiError::Conflict { ref message, .. }))
            if api_err.is_item_name_in_use() =>
        {
            let (sz, mt) = c_snap.map(|s| (s.size, s.mtime_ns)).unwrap_or((0, 0));
            record_upload_rejection(
                store,
                root_id,
                &conflict_rel,
                ItemType::File,
                sz,
                mt,
                UploadRejectionReason::NameConflict,
                "name_conflict",
                &format!(
                    "Saved conflicted copy '{conflict_rel}' locally, but name conflicts on Box (HTTP 409: {message})"
                ),
            )?;
            Ok(false)
        }
        Err(err) => Err(AdoptionError::Transfer(err)),
    }
}

/// Preserves the scan-verified `mtime_ns` (and `size`) when persisting a zero-transfer matched
/// file into `tracked_items` so any post-scan in-place edit keeping the same byte size is still
/// detected as dirty by the next reconcile instead of being silently swallowed.
fn preserve_verified_mtime(fresh_snap: &mut LocalSnapshotEntry, scanned: &AdoptionLocalMeta) {
    fresh_snap.mtime_ns = scanned.mtime_ns;
    fresh_snap.size = scanned.size;
}

fn upsert_remote_only_baseline_for_rejected_update(
    store: &StateStore,
    root_id: i64,
    parent_id: &str,
    remote: &RemoteSnapshotEntry,
) -> Result<(), AdoptionError> {
    store.upsert_tracked_item(&TrackedItem {
        box_id: remote.box_id.clone(),
        sync_root_id: root_id,
        parent_box_id: remote
            .parent_box_id
            .clone()
            .or_else(|| Some(parent_id.to_string())),
        item_type: ItemType::File,
        rel_path: remote.rel_path.clone(),
        name: remote.name.clone(),
        size: remote.size as i64,
        sha1: remote.sha1.clone(),
        etag: remote.etag.clone(),
        remote_modified_at: remote.effective_modified_at().map(str::to_string),
        local_mtime_ns: None,
        local_dev: None,
        local_ino: None,
        sync_state: SyncState::Synced,
        last_synced_at: Some(format_utc(Utc::now())),
        updated_at: format_utc(Utc::now()),
        remote_name: None,
    })?;
    Ok(())
}

fn parse_rfc3339_unix_secs(raw: &str) -> Option<i64> {
    DateTime::parse_from_rfc3339(raw.trim())
        .ok()
        .map(|dt| dt.with_timezone(&Utc).timestamp())
}

fn apply_remote_mtime_best_effort(path: &Path, remote: &AdoptionRemoteMeta) {
    let raw_ts = remote
        .content_modified_at
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            remote
                .modified_at
                .as_deref()
                .filter(|s| !s.trim().is_empty())
        });
    if let Some(ts) = raw_ts.and_then(parse_rfc3339_to_system_time) {
        let _ = fs::OpenOptions::new()
            .write(true)
            .open(path)
            .and_then(|f| f.set_modified(ts));
    }
}

fn leaf_name(rel_path: &str) -> &str {
    rel_path.rsplit('/').next().unwrap_or(rel_path)
}

fn rename_rel_leaf_two_step(
    root_dir: &Path,
    cur_local_rel: &str,
    target_rel: &str,
) -> io::Result<bool> {
    let from_leaf = leaf_name(cur_local_rel);
    let to_leaf = leaf_name(target_rel);
    let parent_dir = match target_rel.rsplit_once('/') {
        Some((parent_rel, _)) => root_dir.join(parent_rel),
        None => root_dir.to_path_buf(),
    };
    rename_case_two_step(&parent_dir, from_leaf, to_leaf)
}

fn record_folder_rename(
    folder_renames: &mut Vec<(String, String)>,
    orig_local_rel: &str,
    new_rel: &str,
) {
    folder_renames.push((orig_local_rel.to_string(), new_rel.to_string()));
    folder_renames.sort_by_key(|(orig, _)| std::cmp::Reverse(path_depth(orig)));
}

fn remap_rel_after_folder_renames(orig_rel: &str, folder_renames: &[(String, String)]) -> String {
    for (orig_pfx, new_pfx) in folder_renames {
        if orig_rel == orig_pfx {
            return new_pfx.clone();
        }
        if let Some(tail) = orig_rel
            .strip_prefix(orig_pfx.as_str())
            .and_then(|s| s.strip_prefix('/'))
        {
            return format!("{new_pfx}/{tail}");
        }
    }
    orig_rel.to_string()
}

fn collect_ancestor_prefixes(rel_path: &str, out: &mut HashSet<String>) {
    let parts: Vec<&str> = rel_path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.len() <= 1 {
        return;
    }
    let mut accum = String::new();
    for seg in &parts[..parts.len() - 1] {
        accum = if accum.is_empty() {
            (*seg).to_string()
        } else {
            format!("{accum}/{seg}")
        };
        out.insert(accum.clone());
    }
}

fn is_strict_descendant(rel_path: &str, prefix: &str) -> bool {
    rel_path
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn strict_under_any(rel_path: &str, prefixes: &[String]) -> bool {
    prefixes
        .iter()
        .any(|pfx| is_strict_descendant(rel_path, pfx))
}

fn under_any(rel_path: &str, prefixes: &[String]) -> bool {
    prefixes
        .iter()
        .any(|pfx| rel_path == pfx || is_strict_descendant(rel_path, pfx))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Simulated case-insensitive filesystem (reproducing `vfat`/`exFAT`/`NTFS` quirks):
    /// - Lookups are case-insensitive (`"Report.PDF"` and `"report.pdf"` collide in the same slot).
    /// - A direct single-step rename `"Report.PDF" -> "report.pdf"` is a no-op (retains `"Report.PDF"`),
    ///   so ONLY a 2-step rename through `.obs-case-tmp-<uuid>` actually updates the stored entry case!
    struct SimulatedCaseInsensitiveFs {
        entries: RefCell<Vec<String>>,
        fail_second_step: bool,
        rename_calls: RefCell<Vec<(String, String)>>,
    }

    impl SimulatedCaseInsensitiveFs {
        fn new(initial: &[&str], fail_second_step: bool) -> Self {
            Self {
                entries: RefCell::new(initial.iter().map(|s| (*s).to_string()).collect()),
                fail_second_step,
                rename_calls: RefCell::new(Vec::new()),
            }
        }

        fn current_entries(&self) -> Vec<String> {
            self.entries.borrow().clone()
        }
    }

    impl CaseRenameFs for SimulatedCaseInsensitiveFs {
        fn list_entry_names(&self, _dir: &Path) -> io::Result<Vec<String>> {
            Ok(self.entries.borrow().clone())
        }

        fn rename_in_dir(&self, _dir: &Path, from_name: &str, to_name: &str) -> io::Result<()> {
            self.rename_calls
                .borrow_mut()
                .push((from_name.to_string(), to_name.to_string()));
            let mut entries = self.entries.borrow_mut();
            let Some(pos) = entries
                .iter()
                .position(|e| e.to_lowercase() == from_name.to_lowercase())
            else {
                return Err(io::Error::new(io::ErrorKind::NotFound, "source missing"));
            };

            // Simulate FAT/NTFS quirk: direct case-only rename without changing case-folded key is a no-op!
            if from_name.to_lowercase() == to_name.to_lowercase() {
                return Ok(());
            }

            if self.fail_second_step
                && from_name.starts_with(CASE_RENAME_TEMP_PREFIX)
                && to_name != "Report.PDF"
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "simulated step-2 failure",
                ));
            }

            if entries
                .iter()
                .enumerate()
                .any(|(idx, e)| idx != pos && e.to_lowercase() == to_name.to_lowercase())
            {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "case-insensitive collision",
                ));
            }

            entries[pos] = to_name.to_string();
            Ok(())
        }
    }

    #[test]
    fn test_two_step_case_rename_on_simulated_case_insensitive_fs_and_rollback() {
        let sim_ok = SimulatedCaseInsensitiveFs::new(&["Report.PDF", "notes.txt"], false);
        let changed = rename_case_two_step_with_fs(
            &sim_ok,
            Path::new("/mnt/ntfs"),
            "Report.PDF",
            "report.pdf",
        )
        .unwrap();
        assert!(changed);
        assert_eq!(sim_ok.current_entries(), vec!["report.pdf", "notes.txt"]);
        let calls = sim_ok.rename_calls.borrow().clone();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, "Report.PDF");
        assert!(calls[0].1.starts_with(CASE_RENAME_TEMP_PREFIX));
        assert_eq!(calls[1].0, calls[0].1);
        assert_eq!(calls[1].1, "report.pdf");

        // Already exact case -> zero rename calls
        let noop = rename_case_two_step_with_fs(
            &sim_ok,
            Path::new("/mnt/ntfs"),
            "report.pdf",
            "report.pdf",
        )
        .unwrap();
        assert!(!noop);
        assert_eq!(sim_ok.rename_calls.borrow().len(), 2);

        // Step-2 failure rolls back `.obs-case-tmp-*` -> `"Report.PDF"` cleanly!
        let sim_fail = SimulatedCaseInsensitiveFs::new(&["Report.PDF"], true);
        let err = rename_case_two_step_with_fs(
            &sim_fail,
            Path::new("/mnt/ntfs"),
            "Report.PDF",
            "report.pdf",
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(sim_fail.current_entries(), vec!["Report.PDF"]);
    }

    #[test]
    fn test_size_gating_skips_hashing_non_matching_sizes_and_ambiguous_moves() {
        let locals = LocalScanOutput {
            entries: vec![
                // 1. Exact path, DIFFERENT size -> Modified WITHOUT hashing!
                LocalSnapshotEntry {
                    rel_path: "diff_size.txt".to_string(),
                    name: "diff_size.txt".to_string(),
                    item_type: ItemType::File,
                    size: 500,
                    mtime_ns: 1_700_000_010_000_000_000,
                    dev: Some(1),
                    ino: Some(1),
                    sha1: None,
                    remote_name: None,
                },
                // 2. LocalOnly with unique size 9999 -> NEVER hashed!
                LocalSnapshotEntry {
                    rel_path: "huge_unique.bin".to_string(),
                    name: "huge_unique.bin".to_string(),
                    item_type: ItemType::File,
                    size: 9_999,
                    mtime_ns: 1_700_000_010_000_000_000,
                    dev: Some(1),
                    ino: Some(2),
                    sha1: None,
                    remote_name: None,
                },
                // 3. Unique (size=42, sha1="aaaa...") moved locally -> MovedMatch!
                LocalSnapshotEntry {
                    rel_path: "sorted/moved.pdf".to_string(),
                    name: "moved.pdf".to_string(),
                    item_type: ItemType::File,
                    size: 42,
                    mtime_ns: 1_700_000_000_000_000_000,
                    dev: Some(1),
                    ino: Some(3),
                    sha1: None,
                    remote_name: None,
                },
                // 4 & 5. Two duplicate 77-byte files with same SHA-1 -> ambiguous, must stay LocalOnly!
                LocalSnapshotEntry {
                    rel_path: "dup_a.dat".to_string(),
                    name: "dup_a.dat".to_string(),
                    item_type: ItemType::File,
                    size: 77,
                    mtime_ns: 1_700_000_000_000_000_000,
                    dev: Some(1),
                    ino: Some(4),
                    sha1: None,
                    remote_name: None,
                },
                LocalSnapshotEntry {
                    rel_path: "dup_b.dat".to_string(),
                    name: "dup_b.dat".to_string(),
                    item_type: ItemType::File,
                    size: 77,
                    mtime_ns: 1_700_000_000_000_000_000,
                    dev: Some(1),
                    ino: Some(5),
                    sha1: None,
                    remote_name: None,
                },
            ],
            case_collisions: Vec::new(),
            invalid_names: Vec::new(),
            unreadable_prefixes: Vec::new(),
        };

        let remotes = vec![
            RemoteSnapshotEntry {
                box_id: "r1".to_string(),
                parent_box_id: Some("0".to_string()),
                rel_path: "diff_size.txt".to_string(),
                name: "diff_size.txt".to_string(),
                item_type: ItemType::File,
                size: 120,
                sha1: Some("1".repeat(40)),
                etag: Some("0".to_string()),
                modified_at: Some("2023-11-14T22:13:20Z".to_string()),
                content_modified_at: Some("2023-11-14T22:13:20Z".to_string()),
            },
            RemoteSnapshotEntry {
                box_id: "r_moved".to_string(),
                parent_box_id: Some("0".to_string()),
                rel_path: "inbox/moved.pdf".to_string(),
                name: "moved.pdf".to_string(),
                item_type: ItemType::File,
                size: 42,
                sha1: Some("a".repeat(40)),
                etag: Some("0".to_string()),
                modified_at: Some("2023-11-14T22:13:20Z".to_string()),
                content_modified_at: Some("2023-11-14T22:13:20Z".to_string()),
            },
            RemoteSnapshotEntry {
                box_id: "r_dup".to_string(),
                parent_box_id: Some("0".to_string()),
                rel_path: "orig_dup.dat".to_string(),
                name: "orig_dup.dat".to_string(),
                item_type: ItemType::File,
                size: 77,
                sha1: Some("b".repeat(40)),
                etag: Some("0".to_string()),
                modified_at: Some("2023-11-14T22:13:20Z".to_string()),
                content_modified_at: Some("2023-11-14T22:13:20Z".to_string()),
            },
        ];

        let mut hashed_paths = Vec::new();
        let preview = build_adoption_preview(
            Path::new("/tmp/adopt"),
            "0",
            true,
            locals,
            remotes,
            Vec::new(),
            AdoptionScanOptions::default(),
            |rel| {
                hashed_paths.push(rel.to_string());
                match rel {
                    "sorted/moved.pdf" => Ok("a".repeat(40)),
                    "dup_a.dat" | "dup_b.dat" => Ok("b".repeat(40)),
                    other => panic!("unexpected SHA-1 computation on size-mismatched `{other}`"),
                }
            },
        )
        .unwrap();

        assert_eq!(preview.summary.local_files_hashed, 3);
        assert!(!hashed_paths.contains(&"diff_size.txt".to_string()));
        assert!(!hashed_paths.contains(&"huge_unique.bin".to_string()));
        assert_eq!(preview.summary.moved_matches, 1);
        assert_eq!(preview.summary.modified_items, 1);
        // huge_unique.bin + dup_a.dat + dup_b.dat = 3 LocalOnly; orig_dup.dat = 1 CloudOnly
        assert_eq!(preview.summary.local_only_items, 3);
        assert_eq!(preview.summary.cloud_only_items, 1);
    }

    #[test]
    fn test_smart_recommendations_2s_tolerance_zero_byte_guard_and_bulk_cp_anomaly() {
        // Base cloud timestamp: 2023-11-14T22:13:20Z == 1_700_000_000 unix secs
        let base_secs = 1_700_000_000i64;
        let base_iso = "2023-11-14T22:13:20Z";

        // Part A: Normal scan (identical files have matching mtimes -> anomaly = false)
        let locals_normal = LocalScanOutput {
            entries: vec![
                // 2 identical files with matching timestamps
                LocalSnapshotEntry {
                    rel_path: "same1.txt".to_string(),
                    name: "same1.txt".to_string(),
                    item_type: ItemType::File,
                    size: 10,
                    mtime_ns: (base_secs + 1) * 1_000_000_000, // +1s within ±2s FAT tolerance!
                    dev: None,
                    ino: None,
                    sha1: Some("1".repeat(40)),
                    remote_name: None,
                },
                LocalSnapshotEntry {
                    rel_path: "same2.txt".to_string(),
                    name: "same2.txt".to_string(),
                    item_type: ItemType::File,
                    size: 10,
                    mtime_ns: (base_secs - 2) * 1_000_000_000, // -2s within ±2s FAT tolerance!
                    dev: None,
                    ino: None,
                    sha1: Some("2".repeat(40)),
                    remote_name: None,
                },
                // Modified within ±2s tolerance -> KeepBoth!
                LocalSnapshotEntry {
                    rel_path: "mod_within_2s.txt".to_string(),
                    name: "mod_within_2s.txt".to_string(),
                    item_type: ItemType::File,
                    size: 20,
                    mtime_ns: (base_secs + 2) * 1_000_000_000,
                    dev: None,
                    ino: None,
                    sha1: None,
                    remote_name: None,
                },
                // Modified +10s newer locally -> UseLocal!
                LocalSnapshotEntry {
                    rel_path: "mod_local_newer.txt".to_string(),
                    name: "mod_local_newer.txt".to_string(),
                    item_type: ItemType::File,
                    size: 30,
                    mtime_ns: (base_secs + 10) * 1_000_000_000,
                    dev: None,
                    ino: None,
                    sha1: None,
                    remote_name: None,
                },
                // Modified 0-byte truncated locally (+100s newer!) vs 500 B on Box -> 0-byte guard -> UseCloud!
                LocalSnapshotEntry {
                    rel_path: "truncated_local.txt".to_string(),
                    name: "truncated_local.txt".to_string(),
                    item_type: ItemType::File,
                    size: 0,
                    mtime_ns: (base_secs + 100) * 1_000_000_000,
                    dev: None,
                    ino: None,
                    sha1: None,
                    remote_name: None,
                },
                // Modified non-empty locally vs 0-byte on Box (+100s newer on Box!) -> 0-byte guard -> UseLocal!
                LocalSnapshotEntry {
                    rel_path: "truncated_cloud.txt".to_string(),
                    name: "truncated_cloud.txt".to_string(),
                    item_type: ItemType::File,
                    size: 250,
                    mtime_ns: (base_secs - 100) * 1_000_000_000,
                    dev: None,
                    ino: None,
                    sha1: None,
                    remote_name: None,
                },
            ],
            case_collisions: Vec::new(),
            invalid_names: Vec::new(),
            unreadable_prefixes: Vec::new(),
        };

        let remotes = vec![
            RemoteSnapshotEntry {
                box_id: "s1".to_string(),
                parent_box_id: Some("0".to_string()),
                rel_path: "same1.txt".to_string(),
                name: "same1.txt".to_string(),
                item_type: ItemType::File,
                size: 10,
                sha1: Some("1".repeat(40)),
                etag: Some("0".to_string()),
                modified_at: Some(base_iso.to_string()),
                content_modified_at: Some(base_iso.to_string()),
            },
            RemoteSnapshotEntry {
                box_id: "s2".to_string(),
                parent_box_id: Some("0".to_string()),
                rel_path: "same2.txt".to_string(),
                name: "same2.txt".to_string(),
                item_type: ItemType::File,
                size: 10,
                sha1: Some("2".repeat(40)),
                etag: Some("0".to_string()),
                modified_at: Some(base_iso.to_string()),
                content_modified_at: Some(base_iso.to_string()),
            },
            RemoteSnapshotEntry {
                box_id: "m_tol".to_string(),
                parent_box_id: Some("0".to_string()),
                rel_path: "mod_within_2s.txt".to_string(),
                name: "mod_within_2s.txt".to_string(),
                item_type: ItemType::File,
                size: 15,
                sha1: Some("3".repeat(40)),
                etag: Some("0".to_string()),
                modified_at: Some(base_iso.to_string()),
                content_modified_at: Some(base_iso.to_string()),
            },
            RemoteSnapshotEntry {
                box_id: "m_ln".to_string(),
                parent_box_id: Some("0".to_string()),
                rel_path: "mod_local_newer.txt".to_string(),
                name: "mod_local_newer.txt".to_string(),
                item_type: ItemType::File,
                size: 15,
                sha1: Some("4".repeat(40)),
                etag: Some("0".to_string()),
                modified_at: Some(base_iso.to_string()),
                content_modified_at: Some(base_iso.to_string()),
            },
            RemoteSnapshotEntry {
                box_id: "t_loc".to_string(),
                parent_box_id: Some("0".to_string()),
                rel_path: "truncated_local.txt".to_string(),
                name: "truncated_local.txt".to_string(),
                item_type: ItemType::File,
                size: 500,
                sha1: Some("5".repeat(40)),
                etag: Some("0".to_string()),
                modified_at: Some(base_iso.to_string()),
                content_modified_at: Some(base_iso.to_string()),
            },
            RemoteSnapshotEntry {
                box_id: "t_cld".to_string(),
                parent_box_id: Some("0".to_string()),
                rel_path: "truncated_cloud.txt".to_string(),
                name: "truncated_cloud.txt".to_string(),
                item_type: ItemType::File,
                size: 0,
                sha1: Some("da39a3ee5e6b4b0d3255bfef95601890afd80709".to_string()),
                etag: Some("0".to_string()),
                modified_at: Some(base_iso.to_string()),
                content_modified_at: Some(base_iso.to_string()),
            },
        ];

        let prev_normal = build_adoption_preview(
            Path::new("/tmp/adopt"),
            "0",
            true,
            locals_normal.clone(),
            remotes.clone(),
            Vec::new(),
            AdoptionScanOptions::default(),
            |_| unreachable!(),
        )
        .unwrap();

        assert!(!prev_normal.bulk_copy_anomaly.detected);
        let by_key: HashMap<&str, &AdoptionItem> = prev_normal
            .items
            .iter()
            .map(|i| (i.item_key.as_str(), i))
            .collect();

        assert_eq!(
            by_key["mod_within_2s.txt"].timestamp_relation,
            TimestampRelation::WithinTolerance
        );
        assert_eq!(
            by_key["mod_within_2s.txt"].recommended_action,
            AdoptionAction::KeepBoth
        );
        assert_eq!(
            by_key["mod_local_newer.txt"].recommended_action,
            AdoptionAction::UseLocal
        );
        assert_eq!(by_key["mod_local_newer.txt"].delta_time_secs, Some(10));
        assert_eq!(by_key["mod_local_newer.txt"].delta_size_bytes, Some(15));

        assert!(by_key["truncated_local.txt"].zero_byte_truncation_guard_triggered);
        assert_eq!(
            by_key["truncated_local.txt"].recommended_action,
            AdoptionAction::UseCloud
        );
        assert!(by_key["truncated_cloud.txt"].zero_byte_truncation_guard_triggered);
        assert_eq!(
            by_key["truncated_cloud.txt"].recommended_action,
            AdoptionAction::UseLocal
        );

        // Part B: Simulate `cp -r` without `-p` where ALL local mtimes were reset to `base_secs + 3600`!
        let mut locals_cp_r = locals_normal;
        for e in &mut locals_cp_r.entries {
            e.mtime_ns = (base_secs + 3600) * 1_000_000_000;
        }
        let prev_cp_r = build_adoption_preview(
            Path::new("/tmp/adopt"),
            "0",
            true,
            locals_cp_r,
            remotes,
            Vec::new(),
            AdoptionScanOptions::default(),
            |_| unreachable!(),
        )
        .unwrap();

        assert!(prev_cp_r.bulk_copy_anomaly.detected);
        assert_eq!(prev_cp_r.bulk_copy_anomaly.identical_files_checked, 2);
        assert_eq!(prev_cp_r.bulk_copy_anomaly.local_newer_identical_files, 2);

        let cp_by_key: HashMap<&str, &AdoptionItem> = prev_cp_r
            .items
            .iter()
            .map(|i| (i.item_key.as_str(), i))
            .collect();
        // False `UseLocal` on `mod_local_newer.txt` is now suppressed -> `KeepBoth`!
        assert_eq!(
            cp_by_key["mod_local_newer.txt"].recommended_action,
            AdoptionAction::KeepBoth
        );
        assert_eq!(
            cp_by_key["mod_local_newer.txt"].recommendation_reason,
            RecommendationReason::BulkCopyTimestampAnomalyKeepBoth
        );
        // 0-byte local truncation guard STILL recommends `UseCloud`!
        assert_eq!(
            cp_by_key["truncated_local.txt"].recommended_action,
            AdoptionAction::UseCloud
        );
    }
}
