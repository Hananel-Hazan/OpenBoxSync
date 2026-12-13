use crate::ignore::{
    classify_known_noisy_folder_name, GlobalIgnoreConfig, GlobalIgnoreRule, IgnoreFilter,
    IgnorePresetId, BOXIGNORE_FILENAME,
};
use crate::paths::{ensure_dir_0700, AppPaths};
use crate::platform::to_os_fs_path;
use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use thiserror::Error;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

/// Maximum rows retained in `activity_log` by the SQLite ring-buffer trigger.
pub const ACTIVITY_LOG_MAX_ROWS: usize = 1000;

/// Fixed HTTP `Range` read-block size used by the `OnlineOnly` hydration cache (`4 MiB`).
pub const DEFAULT_HYDRATION_BLOCK_BYTES: u64 = 4 * 1024 * 1024;
/// Default maximum disk budget for clean unpinned `OnlineOnly` hydration blocks (`2 GiB`).
pub const DEFAULT_HYDRATION_MAX_CACHE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Default idle timeout (`300s` = 5 minutes) after which closed clean unpinned blocks are swept to `0 bytes`.
pub const DEFAULT_HYDRATION_IDLE_EVICT_SECS: u64 = 300;
/// Default unpinned file size threshold (`2 MiB`) above which background thumbnailers/indexers are blocked.
pub const DEFAULT_THUMBNAILER_GUARD_BYTES: u64 = 2 * 1024 * 1024;
/// Default periodic local disk scan interval for `LowFreqClone` roots (`86,400s` = 24 hours).
pub const DEFAULT_LOW_FREQ_SCAN_INTERVAL_SECS: u64 = 24 * 60 * 60;
/// Minimum allowed periodic scan interval (`60s`).
pub const MIN_LOW_FREQ_SCAN_INTERVAL_SECS: u64 = 60;

/// Persisted bandwidth rate limits (`0` = unlimited, in KiB/s) and `LowFreqClone` scan interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferRuntimeSettings {
    pub max_upload_kbps: u64,
    pub max_download_kbps: u64,
    pub low_freq_scan_interval_secs: u64,
}

impl Default for TransferRuntimeSettings {
    fn default() -> Self {
        Self {
            max_upload_kbps: 0,
            max_download_kbps: 0,
            low_freq_scan_interval_secs: DEFAULT_LOW_FREQ_SCAN_INTERVAL_SECS,
        }
    }
}

#[derive(Debug, Error)]
pub enum DbError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("SQLite integrity quick_check failed: {}", .0.join("; "))]
    IntegrityFailed(Vec<String>),

    #[error("invalid database enum value: {0}")]
    InvalidEnum(String),

    #[error("record not found: {0}")]
    NotFound(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncMode {
    ActiveTwoWay,
    LowFreqClone,
    OnlineOnly,
    BackupUploadOnly,
}

impl SyncMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ActiveTwoWay => "active_two_way",
            Self::LowFreqClone => "low_freq_clone",
            Self::OnlineOnly => "online_only",
            Self::BackupUploadOnly => "backup_upload_only",
        }
    }

    pub fn parse(s: &str) -> Result<Self, DbError> {
        match s {
            "active_two_way" => Ok(Self::ActiveTwoWay),
            "low_freq_clone" => Ok(Self::LowFreqClone),
            "online_only" => Ok(Self::OnlineOnly),
            "backup_upload_only" => Ok(Self::BackupUploadOnly),
            other => Err(DbError::InvalidEnum(format!("sync_mode `{other}`"))),
        }
    }

    /// Parses CLI-friendly snake_case or kebab-case sync mode strings.
    pub fn parse_cli(s: &str) -> Result<Self, DbError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "active_two_way" | "active-two-way" => Ok(Self::ActiveTwoWay),
            "low_freq_clone" | "low-freq-clone" => Ok(Self::LowFreqClone),
            "online_only" | "online-only" => Ok(Self::OnlineOnly),
            "backup_upload_only" | "backup-upload-only" | "backup_only" | "backup-only" => {
                Ok(Self::BackupUploadOnly)
            }
            other => Err(DbError::InvalidEnum(format!("sync_mode `{other}`"))),
        }
    }

    /// Returns `true` when this sync mode watches local filesystem mutations via `inotify`.
    pub fn uses_inotify(self) -> bool {
        matches!(self, Self::ActiveTwoWay)
    }

    /// Returns `true` when this sync mode strictly reads local files and never mutates local disk.
    pub fn is_read_only_local(self) -> bool {
        matches!(self, Self::BackupUploadOnly)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemType {
    File,
    Folder,
}

impl ItemType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Folder => "folder",
        }
    }

    pub fn parse(s: &str) -> Result<Self, DbError> {
        match s {
            "file" => Ok(Self::File),
            "folder" => Ok(Self::Folder),
            other => Err(DbError::InvalidEnum(format!("item_type `{other}`"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncState {
    Synced,
    PendingUpload,
    PendingDownload,
    ConflictPendingUser,
    Error,
}

impl SyncState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Synced => "synced",
            Self::PendingUpload => "pending_upload",
            Self::PendingDownload => "pending_download",
            Self::ConflictPendingUser => "conflict_pending_user",
            Self::Error => "error",
        }
    }

    pub fn parse(s: &str) -> Result<Self, DbError> {
        match s {
            "synced" => Ok(Self::Synced),
            "pending_upload" => Ok(Self::PendingUpload),
            "pending_download" => Ok(Self::PendingDownload),
            "conflict_pending_user" => Ok(Self::ConflictPendingUser),
            "error" => Ok(Self::Error),
            other => Err(DbError::InvalidEnum(format!("sync_state `{other}`"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    Upload,
    Download,
}

impl TransferDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Upload => "upload",
            Self::Download => "download",
        }
    }

    pub fn parse(s: &str) -> Result<Self, DbError> {
        match s {
            "upload" => Ok(Self::Upload),
            "download" => Ok(Self::Download),
            other => Err(DbError::InvalidEnum(format!("direction `{other}`"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityLevel {
    Debug,
    Info,
    Warn,
    Error,
}

impl ActivityLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }

    pub fn parse(s: &str) -> Result<Self, DbError> {
        match s {
            "debug" => Ok(Self::Debug),
            "info" => Ok(Self::Info),
            "warn" => Ok(Self::Warn),
            "error" => Ok(Self::Error),
            other => Err(DbError::InvalidEnum(format!("level `{other}`"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExclusionRuleType {
    BoxItemId,
    RelPath,
    Glob,
}

impl ExclusionRuleType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BoxItemId => "box_item_id",
            Self::RelPath => "rel_path",
            Self::Glob => "glob",
        }
    }

    pub fn parse(s: &str) -> Result<Self, DbError> {
        match s {
            "box_item_id" => Ok(Self::BoxItemId),
            "rel_path" => Ok(Self::RelPath),
            "glob" => Ok(Self::Glob),
            other => Err(DbError::InvalidEnum(format!("rule_type `{other}`"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UploadRejectionReason {
    Forbidden,
    FileSizeLimitExceeded,
    StorageQuotaExceeded,
    NameConflict,
    CaseCollision,
    InvalidName,
}

impl UploadRejectionReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Forbidden => "forbidden",
            Self::FileSizeLimitExceeded => "file_size_limit_exceeded",
            Self::StorageQuotaExceeded => "storage_quota_exceeded",
            Self::NameConflict => "name_conflict",
            Self::CaseCollision => "case_collision",
            Self::InvalidName => "invalid_name",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::Forbidden => "403 Read-Only",
            Self::FileSizeLimitExceeded => "413 File Size Limit",
            Self::StorageQuotaExceeded => "507 Quota Full",
            Self::NameConflict => "409 Name Conflict",
            Self::CaseCollision => "Case Collision",
            Self::InvalidName => "Invalid Box Name",
        }
    }

    pub fn parse(s: &str) -> Result<Self, DbError> {
        match s {
            "forbidden" => Ok(Self::Forbidden),
            "file_size_limit_exceeded" => Ok(Self::FileSizeLimitExceeded),
            "storage_quota_exceeded" => Ok(Self::StorageQuotaExceeded),
            "name_conflict" => Ok(Self::NameConflict),
            "case_collision" => Ok(Self::CaseCollision),
            "invalid_name" => Ok(Self::InvalidName),
            other => Err(DbError::InvalidEnum(format!("rejection_reason `{other}`"))),
        }
    }
}

/// Formats a deterministic `size:mtime_ns:reason` signature for rejected local uploads
/// (`0:0:reason` for directories so child modifications do not re-trigger folder retry loops).
pub fn format_rejection_signature(
    item_type: ItemType,
    size: u64,
    mtime_ns: i64,
    reason: UploadRejectionReason,
) -> String {
    match item_type {
        ItemType::File => format!("{size}:{mtime_ns}:{}", reason.as_str()),
        ItemType::Folder => format!("0:0:{}", reason.as_str()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PragmaStatus {
    pub journal_mode: String,
    pub synchronous: i64,
    pub foreign_keys: i64,
    pub auto_vacuum: i64,
    pub wal_autocheckpoint: i64,
    pub page_count: i64,
    pub freelist_count: i64,
    pub page_size: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncRoot {
    pub id: i64,
    pub box_folder_id: String,
    pub name: String,
    pub sync_mode: SyncMode,
    pub local_path: String,
    pub local_override_path: Option<String>,
    pub root_marker_uuid: String,
    pub expected_mount_point: Option<String>,
    pub expected_device_id: Option<i64>,
    pub enabled: bool,
    pub last_full_scan_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct NewSyncRoot {
    pub box_folder_id: String,
    pub name: String,
    pub sync_mode: SyncMode,
    pub local_path: String,
    pub local_override_path: Option<String>,
    pub root_marker_uuid: String,
    pub expected_mount_point: Option<String>,
    pub expected_device_id: Option<i64>,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackedItem {
    pub box_id: String,
    pub sync_root_id: i64,
    pub parent_box_id: Option<String>,
    pub item_type: ItemType,
    pub rel_path: String,
    pub name: String,
    pub size: i64,
    pub sha1: Option<String>,
    pub etag: Option<String>,
    pub remote_modified_at: Option<String>,
    pub local_mtime_ns: Option<i64>,
    pub local_dev: Option<i64>,
    pub local_ino: Option<i64>,
    pub sync_state: SyncState,
    pub last_synced_at: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExclusionRule {
    pub id: i64,
    pub sync_root_id: i64,
    pub rule_type: ExclusionRuleType,
    pub pattern: String,
    pub created_at: String,
}

/// Summary returned when tightening ignore rules untracks existing SQLite items without deleting
/// any local or Box files.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UntrackIgnoredReport {
    pub sync_root_id: i64,
    pub untracked_files: usize,
    pub untracked_folders: usize,
    pub untracked_bytes: u64,
    pub reclaimed_pages: i64,
    pub sample_paths: Vec<String>,
}

/// Live preview count of currently tracked SQLite items that match a candidate ignore rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackedIgnorePreview {
    pub matched_files: usize,
    pub matched_folders: usize,
    pub matched_bytes: u64,
    pub sample_paths: Vec<String>,
}

/// Classification of why the Heavy / Noisy Folder Advisor surfaced a tracked subfolder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoisyFolderKind {
    BuildOrCacheClutter,
    HighFileCount,
    LargeDiskFootprint,
    LargeAndHighFileCount,
}

/// Thresholds controlling general (non-cache-named) folder recommendations in the advisor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoisyFolderThresholds {
    pub min_high_file_count: usize,
    pub min_heavy_bytes: u64,
}

impl Default for NoisyFolderThresholds {
    fn default() -> Self {
        Self {
            min_high_file_count: 150,
            min_heavy_bytes: 50 * 1024 * 1024,
        }
    }
}

/// Advisor recommendation for a heavy, high-file-count, or build/cache subfolder found in SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoisyFolderCandidate {
    pub sync_root_id: i64,
    pub root_name: String,
    pub rel_path: String,
    pub full_local_path: String,
    pub kind: NoisyFolderKind,
    pub reason: String,
    pub file_count: usize,
    pub folder_count: usize,
    pub total_bytes: u64,
    /// Optional reusable global folder pattern (e.g. `__pycache__/` or `node_modules/`).
    pub suggested_global_pattern: Option<String>,
    /// Anchored per-root folder pattern (e.g. `/Research/RawData/`).
    pub suggested_root_pattern: String,
    /// True when this subfolder can be switched in-place to a `0 B` Online-Only mount.
    pub can_make_online_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferSession {
    pub session_id: String,
    pub sync_root_id: i64,
    pub box_item_id: Option<String>,
    pub rel_path: String,
    pub direction: TransferDirection,
    pub local_temp_path: Option<String>,
    pub total_size: i64,
    pub part_size: i64,
    pub completed_parts_json: String,
    pub etag: Option<String>,
    pub expires_at: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityEntry {
    pub id: i64,
    pub created_at: String,
    pub level: ActivityLevel,
    pub category: String,
    pub sync_root_id: Option<i64>,
    pub box_id: Option<String>,
    pub rel_path: Option<String>,
    pub message: String,
    pub details_json: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewActivityEntry {
    pub level: ActivityLevel,
    pub category: String,
    pub sync_root_id: Option<i64>,
    pub box_id: Option<String>,
    pub rel_path: Option<String>,
    pub message: String,
    pub details_json: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedUpload {
    pub id: i64,
    pub sync_root_id: i64,
    pub rel_path: String,
    pub item_type: ItemType,
    pub size: i64,
    pub mtime_ns: i64,
    pub reason: UploadRejectionReason,
    pub signature: String,
    pub message: String,
    pub created_at: String,
    pub updated_at: String,
}

impl RejectedUpload {
    /// Returns `true` when the local item still has the exact same `(size, mtime_ns)` signature
    /// as when Box rejected it, meaning scans should skip re-attempting the upload.
    pub fn matches_local(&self, item_type: ItemType, size: u64, mtime_ns: i64) -> bool {
        if self.item_type != item_type {
            return false;
        }
        let expected = format_rejection_signature(item_type, size, mtime_ns, self.reason);
        self.signature == expected
    }
}

#[derive(Debug, Clone)]
pub struct NewRejectedUpload {
    pub sync_root_id: i64,
    pub rel_path: String,
    pub item_type: ItemType,
    pub size: u64,
    pub mtime_ns: i64,
    pub reason: UploadRejectionReason,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HydrationSettings {
    pub cache_dir: PathBuf,
    pub max_cache_bytes: u64,
    pub idle_evict_secs: u64,
    pub thumbnailer_guard_bytes: u64,
}

impl HydrationSettings {
    pub fn default_for_paths(paths: &AppPaths) -> Self {
        Self {
            cache_dir: paths.default_hydration_cache_dir(),
            max_cache_bytes: DEFAULT_HYDRATION_MAX_CACHE_BYTES,
            idle_evict_secs: DEFAULT_HYDRATION_IDLE_EVICT_SECS,
            thumbnailer_guard_bytes: DEFAULT_THUMBNAILER_GUARD_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedItem {
    pub id: i64,
    pub sync_root_id: i64,
    pub box_id: String,
    pub item_type: ItemType,
    pub rel_path: String,
    pub pinned_path: Option<String>,
    pub expected_size: Option<i64>,
    pub expected_sha1: Option<String>,
    pub expected_etag: Option<String>,
    pub hydrated: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct NewPinnedItem {
    pub sync_root_id: i64,
    pub box_id: String,
    pub item_type: ItemType,
    pub rel_path: String,
    pub pinned_path: Option<String>,
    pub expected_size: Option<u64>,
    pub expected_sha1: Option<String>,
    pub expected_etag: Option<String>,
    pub hydrated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirtyStagingState {
    PendingUpload,
    Uploading,
    Rejected,
    Conflict,
}

impl DirtyStagingState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PendingUpload => "pending_upload",
            Self::Uploading => "uploading",
            Self::Rejected => "rejected",
            Self::Conflict => "conflict",
        }
    }

    pub fn parse(s: &str) -> Result<Self, DbError> {
        match s {
            "pending_upload" => Ok(Self::PendingUpload),
            "uploading" => Ok(Self::Uploading),
            "rejected" => Ok(Self::Rejected),
            "conflict" => Ok(Self::Conflict),
            other => Err(DbError::InvalidEnum(format!("dirty_state `{other}`"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirtyStagingFile {
    pub id: i64,
    pub sync_root_id: i64,
    pub rel_path: String,
    pub parent_box_id: String,
    pub box_file_id: Option<String>,
    pub base_etag: Option<String>,
    pub base_sha1: Option<String>,
    pub content_modified_at: Option<String>,
    pub staging_path: String,
    pub size: i64,
    pub local_mtime_ns: i64,
    pub dirty_state: DirtyStagingState,
    pub rejection_reason: Option<UploadRejectionReason>,
    pub last_error: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct NewDirtyStagingFile {
    pub sync_root_id: i64,
    pub rel_path: String,
    pub parent_box_id: String,
    pub box_file_id: Option<String>,
    pub base_etag: Option<String>,
    pub base_sha1: Option<String>,
    pub content_modified_at: Option<String>,
    pub staging_path: String,
    pub size: u64,
    pub local_mtime_ns: i64,
    pub dirty_state: DirtyStagingState,
    pub rejection_reason: Option<UploadRejectionReason>,
    pub last_error: Option<String>,
}

/// Priority tier for interactive user commands (preempts background sync).
pub const OP_PRIORITY_INTERACTIVE: i32 = 1;
/// Priority tier for incremental local/remote/FUSE sync operations.
pub const OP_PRIORITY_INCREMENTAL_SYNC: i32 = 2;
/// Priority tier for high-priority or fast small-root heavy background scans.
pub const OP_PRIORITY_HEAVY_BACKGROUND: i32 = 3;
/// Priority tier for normal large-root heavy background scans.
pub const OP_PRIORITY_HEAVY_BACKGROUND_NORMAL: i32 = 4;
/// Priority tier for explicitly deprioritized low-priority heavy background scans.
pub const OP_PRIORITY_HEAVY_BACKGROUND_LOW: i32 = 5;
/// Upper bound of runnable background operation priorities when unpaused.
pub const OP_PRIORITY_BACKGROUND_MAX: i32 = OP_PRIORITY_HEAVY_BACKGROUND_LOW;

/// User-configurable scan priority for scheduled `LowFreqClone` / `BackupUploadOnly` sync roots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RootScanPriority {
    High,
    #[default]
    Normal,
    Low,
}

impl RootScanPriority {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Normal => "normal",
            Self::Low => "low",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "high" => Some(Self::High),
            "normal" | "default" => Some(Self::Normal),
            "low" => Some(Self::Low),
            _ => None,
        }
    }

    pub fn to_background_op_priority(self) -> i32 {
        match self {
            Self::High => OP_PRIORITY_HEAVY_BACKGROUND,
            Self::Normal => OP_PRIORITY_HEAVY_BACKGROUND_NORMAL,
            Self::Low => OP_PRIORITY_HEAVY_BACKGROUND_LOW,
        }
    }
}

/// Per-root local deletion handling policy for `BackupUploadOnly` roots (persisted in SQLite `meta`
/// under `backup_delete_policy:<root_id>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BackupDeletePolicy {
    /// Mirror local deletions to Box Trash, protected by the default `>50` mass-delete safety guard.
    #[default]
    MirrorWithGuard,
    /// Append-only archival backup: keep previously uploaded copies safely on Box forever when
    /// deleted locally (untrack locally from SQLite with zero Box `DELETE` calls and zero pauses).
    KeepOnBox,
    /// Mirror local deletions to Box Trash with a custom per-root bulk-delete safety limit.
    MirrorWithLimit(usize),
}

impl BackupDeletePolicy {
    pub fn as_meta_string(self) -> String {
        match self {
            Self::MirrorWithGuard => "mirror".to_string(),
            Self::KeepOnBox => "keep_on_box".to_string(),
            Self::MirrorWithLimit(limit) => format!("limit:{}", limit.max(1)),
        }
    }

    pub fn short_label(self) -> String {
        match self {
            Self::MirrorWithGuard => "mirror (50-file guard)".to_string(),
            Self::KeepOnBox => "keep-on-box (archive)".to_string(),
            Self::MirrorWithLimit(limit) => format!("mirror (limit {limit})"),
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let norm = raw.trim().to_ascii_lowercase();
        match norm.as_str() {
            "mirror" | "mirror_with_guard" | "mirror-with-guard" | "default" | "guard" => {
                Some(Self::MirrorWithGuard)
            }
            "keep" | "keep_on_box" | "keep-on-box" | "archive" | "append" | "append-only"
            | "append_only" => Some(Self::KeepOnBox),
            _ => {
                let num_str = norm
                    .strip_prefix("limit:")
                    .or_else(|| norm.strip_prefix("limit="))
                    .or_else(|| norm.strip_prefix("max:"))
                    .or_else(|| norm.strip_prefix("max="))?;
                let parsed = num_str.trim().parse::<usize>().ok()?;
                (parsed >= 1).then_some(Self::MirrorWithLimit(parsed))
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingOpStatus {
    Queued,
    Running,
    Preempted,
}

impl PendingOpStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Preempted => "preempted",
        }
    }

    pub fn parse(s: &str) -> Result<Self, DbError> {
        match s {
            "queued" => Ok(Self::Queued),
            "running" => Ok(Self::Running),
            "preempted" => Ok(Self::Preempted),
            other => Err(DbError::InvalidEnum(format!("pending_op_status `{other}`"))),
        }
    }
}

/// Lifecycle snapshot of the previous `openboxsync` daemon run persisted in SQLite `meta`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PreviousDaemonRun {
    pub unclean_shutdown: bool,
    pub previous_pid: Option<u32>,
    pub started_at: Option<String>,
    pub last_clean_shutdown_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingOperation {
    pub id: i64,
    pub priority: i32,
    pub op_kind: String,
    pub dedup_key: String,
    pub sync_root_id: Option<i64>,
    pub label: String,
    pub payload_json: String,
    pub status: PendingOpStatus,
    pub attempts: i64,
    pub not_before: Option<String>,
    pub last_error: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct NewPendingOperation {
    pub priority: i32,
    pub op_kind: String,
    pub dedup_key: String,
    pub sync_root_id: Option<i64>,
    pub label: String,
    pub payload_json: String,
}

/// Parameters for atomically relocating a moved/renamed tracked folder and rewriting all
/// descendant `rel_path` prefixes in a single SQLite transaction.
#[derive(Debug, Clone)]
pub struct FolderSubtreeRelocation<'a> {
    pub sync_root_id: i64,
    pub folder_box_id: &'a str,
    pub from_rel_path: &'a str,
    pub to_rel_path: &'a str,
    pub new_name: &'a str,
    pub new_parent_box_id: &'a str,
    pub etag: Option<&'a str>,
    pub remote_modified_at: Option<&'a str>,
    pub local_mtime_ns: Option<i64>,
    pub local_dev: Option<i64>,
    pub local_ino: Option<i64>,
}

/// Pre-fetched SQLite state for evaluating an entire batch of `QueryPathBadges` paths on one
/// `ActiveTwoWay` or `LowFreqClone` sync root inside a single SQLite mutex acquisition.
#[derive(Debug, Default)]
pub struct DiskRootBadgeBatchSnapshot {
    pub active_transfer_rels: Vec<String>,
    pub non_synced_items: Vec<(String, SyncState)>,
    pub rejected_uploads: Vec<(String, String)>,
    pub exact_tracked: std::collections::HashMap<String, TrackedItem>,
    pub has_file_under: std::collections::HashMap<String, bool>,
    pub small_subtrees: std::collections::HashMap<String, Option<Vec<TrackedItem>>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeselectReport {
    pub deleted_items: usize,
    pub deleted_sessions: usize,
    pub freed_pages_before_vacuum: i64,
    pub reclaimed_pages: i64,
}

/// Self-cleaning SQLite state store backed by `WAL` + `auto_vacuum = INCREMENTAL`.
/// Never stores unselected remote Box items or unpinned clean `OnlineOnly` items.
pub struct StateStore {
    conn: Mutex<Connection>,
    may_have_dirty_staging: AtomicBool,
    may_have_pending_operations: AtomicBool,
}

impl StateStore {
    /// Opens (or initializes) the SQLite database inside `paths.db_path()`.
    pub fn open_in_app_paths(paths: &AppPaths) -> Result<Self, DbError> {
        Self::open_in_app_paths_for_mode(paths, false)
    }

    /// Opens (or initializes) the SQLite database inside `paths.db_path()`, preserving `0755` on
    /// `<state_root>` when `system_mode` is `true` while still locking `state.sqlite*` to `0600`.
    pub fn open_in_app_paths_for_mode(
        paths: &AppPaths,
        system_mode: bool,
    ) -> Result<Self, DbError> {
        paths.ensure_dirs_for_mode(system_mode)?;
        Self::open_with_parent_mode(&paths.db_path(), system_mode)
    }

    /// Opens (or initializes) the SQLite database at `path`, configuring `auto_vacuum = INCREMENTAL`,
    /// `WAL`, `foreign_keys = ON`, migrating legacy `sync_roots` `CHECK` constraints if needed,
    /// and creating all schema tables + ring-buffer trigger.
    pub fn open(path: &Path) -> Result<Self, DbError> {
        Self::open_with_parent_mode(path, false)
    }

    /// Opens an ephemeral in-memory SQLite state store with the full schema (zero disk footprint),
    /// used by standalone restore operations and unit tests.
    pub fn open_in_memory() -> Result<Self, DbError> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        conn.execute_batch(SCHEMA_SQL)?;
        let store = Self {
            conn: Mutex::new(conn),
            may_have_dirty_staging: AtomicBool::new(false),
            may_have_pending_operations: AtomicBool::new(false),
        };
        store.set_meta("schema_version", "3")?;
        Ok(store)
    }

    fn open_with_parent_mode(path: &Path, preserve_public_parent: bool) -> Result<Self, DbError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                if preserve_public_parent {
                    fs::create_dir_all(parent)?;
                } else {
                    ensure_dir_0700(parent)?;
                }
            }
        }

        let mut conn = Connection::open(path)?;
        #[cfg(unix)]
        if path.exists() {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }

        // auto_vacuum must be configured BEFORE creating tables (or followed by VACUUM if tables exist).
        let current_auto_vacuum: i64 =
            conn.query_row("PRAGMA auto_vacuum;", [], |row| row.get(0))?;
        if current_auto_vacuum != 2 {
            conn.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
            let existing_tables: i64 = conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%';",
                [],
                |row| row.get(0),
            )?;
            if existing_tables > 0 {
                conn.execute_batch("VACUUM;")?;
            }
        }

        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA temp_store = MEMORY;
            PRAGMA foreign_keys = ON;
            PRAGMA wal_autocheckpoint = 1000;
            PRAGMA busy_timeout = 5000;
            ",
        )?;

        migrate_v1_sync_roots_if_needed(&mut conn)?;
        conn.execute_batch(SCHEMA_SQL)?;
        migrate_v2_lean_indexes_if_needed(&mut conn)?;
        migrate_v3_rejected_uploads_if_needed(&mut conn)?;
        conn.execute_batch(
            "INSERT INTO tracked_root_counts (sync_root_id, item_count)
             SELECT s.id, (SELECT COUNT(*) FROM tracked_items t WHERE t.sync_root_id = s.id)
             FROM sync_roots s
             WHERE NOT EXISTS (
                 SELECT 1 FROM tracked_root_counts c WHERE c.sync_root_id = s.id
             );",
        )?;

        let store = Self {
            conn: Mutex::new(conn),
            may_have_dirty_staging: AtomicBool::new(true),
            may_have_pending_operations: AtomicBool::new(true),
        };
        if store.get_meta("schema_version")?.as_deref() != Some("3") {
            store.set_meta("schema_version", "3")?;
        }

        #[cfg(unix)]
        {
            if path.exists() {
                fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            }
            for suffix in ["-wal", "-shm"] {
                let mut sidecar = path.as_os_str().to_os_string();
                sidecar.push(suffix);
                let sidecar_path = PathBuf::from(sidecar);
                if sidecar_path.exists() {
                    let _ = fs::set_permissions(&sidecar_path, fs::Permissions::from_mode(0o600));
                }
            }
        }

        Ok(store)
    }

    /// Lock-free hint returning `false` when `dirty_staging_files` has been verified empty and no
    /// dirty staging mutations have occurred since.
    pub fn may_have_dirty_staging(&self) -> bool {
        self.may_have_dirty_staging.load(Ordering::Acquire)
    }

    /// Lock-free hint returning `false` when `pending_operations` has been verified empty and no
    /// operation enqueue/requeue mutations have occurred since.
    pub fn may_have_pending_operations(&self) -> bool {
        self.may_have_pending_operations.load(Ordering::Acquire)
    }

    fn lock_conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Returns the parent directory of the opened SQLite file (`<state_root>`), if file-backed.
    pub fn state_root_dir(&self) -> Option<PathBuf> {
        self.lock_conn()
            .path()
            .and_then(|p| Path::new(p).parent().map(Path::to_path_buf))
    }

    /// Reads active SQLite PRAGMA settings and page statistics.
    pub fn pragma_status(&self) -> Result<PragmaStatus, DbError> {
        let conn = self.lock_conn();
        let journal_mode: String = conn.query_row("PRAGMA journal_mode;", [], |r| r.get(0))?;
        let synchronous: i64 = conn.query_row("PRAGMA synchronous;", [], |r| r.get(0))?;
        let foreign_keys: i64 = conn.query_row("PRAGMA foreign_keys;", [], |r| r.get(0))?;
        let auto_vacuum: i64 = conn.query_row("PRAGMA auto_vacuum;", [], |r| r.get(0))?;
        let wal_autocheckpoint: i64 =
            conn.query_row("PRAGMA wal_autocheckpoint;", [], |r| r.get(0))?;
        let page_count: i64 = conn.query_row("PRAGMA page_count;", [], |r| r.get(0))?;
        let freelist_count: i64 = conn.query_row("PRAGMA freelist_count;", [], |r| r.get(0))?;
        let page_size: i64 = conn.query_row("PRAGMA page_size;", [], |r| r.get(0))?;

        Ok(PragmaStatus {
            journal_mode,
            synchronous,
            foreign_keys,
            auto_vacuum,
            wal_autocheckpoint,
            page_count,
            freelist_count,
            page_size,
        })
    }

    /// Runs `PRAGMA quick_check;` and verifies every returned row is `"ok"`.
    pub fn quick_check(&self) -> Result<(), DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare("PRAGMA quick_check;")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut failures = Vec::new();
        for row in rows {
            let line = row?;
            if !line.eq_ignore_ascii_case("ok") {
                failures.push(line);
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(DbError::IntegrityFailed(failures))
        }
    }

    /// Returns SQLite `EXPLAIN QUERY PLAN` detail strings for `sql`, enabling regression tests
    /// to assert that hot-path queries always use B-tree index seeks rather than full-table scans.
    pub fn explain_query_plan(&self, sql: &str) -> Result<Vec<String>, DbError> {
        let conn = self.lock_conn();
        let explain_sql = format!("EXPLAIN QUERY PLAN {sql}");
        let mut stmt = conn.prepare(&explain_sql)?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(3))?;
        let mut details = Vec::new();
        for row in rows {
            details.push(row?);
        }
        Ok(details)
    }

    /// Runs full `PRAGMA integrity_check;` (validating B-trees, indexes, and constraints)
    /// and verifies every returned row is `"ok"`. Used automatically when recovering from an
    /// unclean previous daemon shutdown.
    pub fn integrity_check(&self) -> Result<(), DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare("PRAGMA integrity_check;")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut failures = Vec::new();
        for row in rows {
            let line = row?;
            if !line.eq_ignore_ascii_case("ok") {
                failures.push(line);
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(DbError::IntegrityFailed(failures))
        }
    }

    /// Reclaims freelist pages via `PRAGMA incremental_vacuum;` and truncates the WAL file.
    /// Returns the number of freelist pages reclaimed.
    pub fn reclaim_space(&self) -> Result<i64, DbError> {
        let conn = self.lock_conn();
        reclaim_space_conn(&conn)
    }

    /// Fast startup variant of [`Self::reclaim_space`]: skips `incremental_vacuum` and full
    /// `wal_checkpoint(TRUNCATE)` when `freelist_count == 0` and the WAL file is small (`< 4 MiB`).
    pub fn reclaim_space_for_startup(&self) -> Result<i64, DbError> {
        const STARTUP_WAL_TRUNCATE_MIN_BYTES: u64 = 4 * 1024 * 1024;
        let conn = self.lock_conn();
        let before: i64 = conn.query_row("PRAGMA freelist_count;", [], |r| r.get(0))?;
        if before <= 0 {
            let wal_large = conn
                .path()
                .filter(|p| !p.is_empty())
                .map(|p| PathBuf::from(format!("{p}-wal")))
                .and_then(|wal_path| fs::metadata(wal_path).ok())
                .is_some_and(|m| m.len() >= STARTUP_WAL_TRUNCATE_MIN_BYTES);
            if !wal_large {
                return Ok(0);
            }
            conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
            return Ok(0);
        }
        reclaim_space_conn(&conn)
    }

    // --- meta ---

    pub fn get_meta(&self, key: &str) -> Result<Option<String>, DbError> {
        let conn = self.lock_conn();
        let val = conn
            .query_row("SELECT value FROM meta WHERE key = ?1;", [key], |row| {
                row.get(0)
            })
            .optional()?;
        Ok(val)
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<(), DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        conn.execute(
            "INSERT INTO meta (key, value, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at;",
            params![key, value, now],
        )?;
        Ok(())
    }

    pub fn delete_meta(&self, key: &str) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let changed = conn.execute("DELETE FROM meta WHERE key = ?1;", [key])?;
        Ok(changed > 0)
    }

    pub fn is_initialized(&self) -> Result<bool, DbError> {
        Ok(self.get_meta("initialized")?.as_deref() == Some("true"))
    }

    pub fn set_initialized(&self, initialized: bool) -> Result<(), DbError> {
        self.set_meta("initialized", if initialized { "true" } else { "false" })
    }

    pub fn machine_id(&self) -> Result<Option<String>, DbError> {
        self.get_meta("machine_id")
    }

    pub fn set_machine_id(&self, machine_id: &str) -> Result<(), DbError> {
        self.set_meta("machine_id", machine_id)
    }

    pub fn autostart_enabled(&self) -> Result<bool, DbError> {
        Ok(self.get_meta("autostart_enabled")?.as_deref() == Some("true"))
    }

    pub fn set_autostart_enabled_meta(&self, enabled: bool) -> Result<(), DbError> {
        self.set_meta("autostart_enabled", if enabled { "true" } else { "false" })
    }

    pub fn desktop_shortcut_enabled(&self) -> Result<bool, DbError> {
        Ok(self.get_meta("desktop_shortcut_enabled")?.as_deref() == Some("true"))
    }

    pub fn set_desktop_shortcut_enabled_meta(&self, enabled: bool) -> Result<(), DbError> {
        self.set_meta(
            "desktop_shortcut_enabled",
            if enabled { "true" } else { "false" },
        )
    }

    pub fn file_manager_badges_enabled(&self) -> Result<bool, DbError> {
        Ok(self.get_meta("file_manager_badges_enabled")?.as_deref() == Some("true"))
    }

    /// Inspects lifecycle metadata left by the previous daemon run to distinguish a clean
    /// shutdown from an unexpected termination (`SIGKILL`, crash, power loss).
    pub fn inspect_previous_daemon_run(&self) -> Result<PreviousDaemonRun, DbError> {
        let run_state = self.get_meta("daemon_run_state")?;
        let previous_pid = self
            .get_meta("daemon_last_pid")?
            .and_then(|s| s.parse::<u32>().ok());
        let started_at = self.get_meta("daemon_last_started_at")?;
        let last_clean_shutdown_at = self.get_meta("daemon_last_clean_shutdown_at")?;
        Ok(PreviousDaemonRun {
            unclean_shutdown: run_state.as_deref() == Some("running"),
            previous_pid,
            started_at,
            last_clean_shutdown_at,
        })
    }

    /// Marks the daemon as actively running in SQLite `meta` so an ungraceful exit is detected
    /// on the next startup.
    pub fn mark_daemon_started(&self, pid: u32) -> Result<(), DbError> {
        let now = format_utc(Utc::now());
        self.set_meta("daemon_run_state", "running")?;
        self.set_meta("daemon_last_pid", &pid.to_string())?;
        self.set_meta("daemon_last_started_at", &now)?;
        Ok(())
    }

    /// Marks a clean daemon shutdown in SQLite `meta` so the next launch can fast-path normal
    /// startup validation.
    pub fn mark_daemon_clean_shutdown(&self, reason: &str) -> Result<(), DbError> {
        let now = format_utc(Utc::now());
        self.set_meta("daemon_run_state", "clean_shutdown")?;
        self.set_meta("daemon_last_clean_shutdown_at", &now)?;
        self.set_meta("daemon_last_shutdown_reason", reason)?;
        Ok(())
    }

    pub fn set_file_manager_badges_enabled_meta(&self, enabled: bool) -> Result<(), DbError> {
        self.set_meta(
            "file_manager_badges_enabled",
            if enabled { "true" } else { "false" },
        )
    }

    pub fn notification_mode(&self) -> Result<crate::ipc::NotificationMode, DbError> {
        Ok(self
            .get_meta("notification_mode")?
            .as_deref()
            .map(crate::ipc::NotificationMode::parse_lossy)
            .unwrap_or_default())
    }

    pub fn set_notification_mode_meta(
        &self,
        mode: crate::ipc::NotificationMode,
    ) -> Result<(), DbError> {
        self.set_meta("notification_mode", mode.as_str())
    }

    pub fn pin_tray_icon(&self) -> Result<bool, DbError> {
        Ok(self.get_meta("pin_tray_icon")?.as_deref() == Some("true"))
    }

    pub fn set_pin_tray_icon_meta(&self, enabled: bool) -> Result<(), DbError> {
        self.set_meta("pin_tray_icon", if enabled { "true" } else { "false" })
    }

    pub fn event_stream_position(&self) -> Result<Option<String>, DbError> {
        self.get_meta("event_stream_position")
    }

    pub fn set_event_stream_position(&self, pos: &str) -> Result<(), DbError> {
        self.set_meta("event_stream_position", pos)
    }

    pub fn systemd_service_enabled(&self) -> Result<bool, DbError> {
        Ok(self.get_meta("systemd_service_enabled")?.as_deref() == Some("true"))
    }

    pub fn set_systemd_service_enabled_meta(&self, enabled: bool) -> Result<(), DbError> {
        self.set_meta(
            "systemd_service_enabled",
            if enabled { "true" } else { "false" },
        )
    }

    /// Loads persisted bandwidth limits (`0` = unlimited, KiB/s) and `LowFreqClone` scan interval.
    pub fn transfer_runtime_settings(&self) -> Result<TransferRuntimeSettings, DbError> {
        let max_upload_kbps = self
            .get_meta("max_upload_kbps")?
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let max_download_kbps = self
            .get_meta("max_download_kbps")?
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let low_freq_scan_interval_secs = self
            .get_meta("low_freq_scan_interval_secs")?
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|v| v.max(MIN_LOW_FREQ_SCAN_INTERVAL_SECS))
            .unwrap_or(DEFAULT_LOW_FREQ_SCAN_INTERVAL_SECS);
        Ok(TransferRuntimeSettings {
            max_upload_kbps,
            max_download_kbps,
            low_freq_scan_interval_secs,
        })
    }

    /// Persists bandwidth limits (`0` = unlimited, KiB/s) and `LowFreqClone` scan interval.
    pub fn set_transfer_runtime_settings(
        &self,
        settings: &TransferRuntimeSettings,
    ) -> Result<TransferRuntimeSettings, DbError> {
        let clamped_interval = settings
            .low_freq_scan_interval_secs
            .max(MIN_LOW_FREQ_SCAN_INTERVAL_SECS);
        self.set_meta("max_upload_kbps", &settings.max_upload_kbps.to_string())?;
        self.set_meta("max_download_kbps", &settings.max_download_kbps.to_string())?;
        self.set_meta("low_freq_scan_interval_secs", &clamped_interval.to_string())?;
        Ok(TransferRuntimeSettings {
            max_upload_kbps: settings.max_upload_kbps,
            max_download_kbps: settings.max_download_kbps,
            low_freq_scan_interval_secs: clamped_interval,
        })
    }

    // --- sync_roots ---

    pub fn insert_sync_root(&self, root: &NewSyncRoot) -> Result<SyncRoot, DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        conn.execute(
            "INSERT INTO sync_roots (
                box_folder_id, name, sync_mode, local_path, local_override_path,
                root_marker_uuid, expected_mount_point, expected_device_id, enabled,
                last_full_scan_at, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10, ?10);",
            params![
                root.box_folder_id,
                root.name,
                root.sync_mode.as_str(),
                root.local_path,
                root.local_override_path,
                root.root_marker_uuid,
                root.expected_mount_point,
                root.expected_device_id,
                if root.enabled { 1 } else { 0 },
                now,
            ],
        )?;
        let id = conn.last_insert_rowid();
        get_sync_root_conn(&conn, id)?
            .ok_or_else(|| DbError::NotFound(format!("sync_root {id} missing after insert")))
    }

    pub fn get_sync_root(&self, id: i64) -> Result<Option<SyncRoot>, DbError> {
        let conn = self.lock_conn();
        get_sync_root_conn(&conn, id)
    }

    pub fn get_sync_root_by_box_folder_id(
        &self,
        box_folder_id: &str,
    ) -> Result<Option<SyncRoot>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT id, box_folder_id, name, sync_mode, local_path, local_override_path,
                    root_marker_uuid, expected_mount_point, expected_device_id, enabled,
                    last_full_scan_at, created_at, updated_at
             FROM sync_roots
             WHERE box_folder_id = ?1;",
        )?;
        let mut rows = stmt.query([box_folder_id])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row_to_sync_root(row)?))
        } else {
            Ok(None)
        }
    }

    pub fn update_sync_root_mode(&self, id: i64, sync_mode: SyncMode) -> Result<SyncRoot, DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let changed = conn.execute(
            "UPDATE sync_roots SET sync_mode = ?1, updated_at = ?2 WHERE id = ?3;",
            params![sync_mode.as_str(), now, id],
        )?;
        if changed == 0 {
            return Err(DbError::NotFound(format!("sync_root {id}")));
        }
        get_sync_root_conn(&conn, id)?.ok_or_else(|| DbError::NotFound(format!("sync_root {id}")))
    }

    pub fn update_sync_root_name(&self, id: i64, name: &str) -> Result<SyncRoot, DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let changed = conn.execute(
            "UPDATE sync_roots SET name = ?1, updated_at = ?2 WHERE id = ?3;",
            params![name, now, id],
        )?;
        if changed == 0 {
            return Err(DbError::NotFound(format!("sync_root {id}")));
        }
        get_sync_root_conn(&conn, id)?.ok_or_else(|| DbError::NotFound(format!("sync_root {id}")))
    }

    pub fn update_sync_root_paths(
        &self,
        id: i64,
        local_path: &str,
        local_override_path: Option<&str>,
        expected_mount_point: Option<&str>,
        expected_device_id: Option<i64>,
    ) -> Result<SyncRoot, DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let changed = conn.execute(
            "UPDATE sync_roots
             SET local_path = ?1,
                 local_override_path = ?2,
                 expected_mount_point = ?3,
                 expected_device_id = ?4,
                 updated_at = ?5
             WHERE id = ?6;",
            params![
                local_path,
                local_override_path,
                expected_mount_point,
                expected_device_id,
                now,
                id
            ],
        )?;
        if changed == 0 {
            return Err(DbError::NotFound(format!("sync_root {id}")));
        }
        get_sync_root_conn(&conn, id)?.ok_or_else(|| DbError::NotFound(format!("sync_root {id}")))
    }

    pub fn update_sync_root_marker(
        &self,
        id: i64,
        root_marker_uuid: &str,
        expected_mount_point: Option<&str>,
        expected_device_id: Option<i64>,
    ) -> Result<SyncRoot, DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let changed = conn.execute(
            "UPDATE sync_roots
             SET root_marker_uuid = ?1,
                 expected_mount_point = ?2,
                 expected_device_id = ?3,
                 updated_at = ?4
             WHERE id = ?5;",
            params![
                root_marker_uuid,
                expected_mount_point,
                expected_device_id,
                now,
                id
            ],
        )?;
        if changed == 0 {
            return Err(DbError::NotFound(format!("sync_root {id}")));
        }
        get_sync_root_conn(&conn, id)?.ok_or_else(|| DbError::NotFound(format!("sync_root {id}")))
    }

    pub fn list_sync_roots(&self) -> Result<Vec<SyncRoot>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT id, box_folder_id, name, sync_mode, local_path, local_override_path,
                    root_marker_uuid, expected_mount_point, expected_device_id, enabled,
                    last_full_scan_at, created_at, updated_at
             FROM sync_roots
             ORDER BY id ASC;",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_sync_root(row)?);
        }
        Ok(out)
    }

    pub fn set_sync_root_enabled(&self, id: i64, enabled: bool) -> Result<(), DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let changed = conn.execute(
            "UPDATE sync_roots SET enabled = ?1, updated_at = ?2 WHERE id = ?3;",
            params![if enabled { 1 } else { 0 }, now, id],
        )?;
        if changed == 0 {
            return Err(DbError::NotFound(format!("sync_root {id}")));
        }
        Ok(())
    }

    pub fn update_sync_root_last_full_scan(
        &self,
        sync_root_id: i64,
        scanned_at: DateTime<Utc>,
    ) -> Result<(), DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let scanned_str = format_utc(scanned_at);
        let changed = conn.execute(
            "UPDATE sync_roots SET last_full_scan_at = ?1, updated_at = ?2 WHERE id = ?3;",
            params![scanned_str, now, sync_root_id],
        )?;
        if changed == 0 {
            return Err(DbError::NotFound(format!("sync_root {sync_root_id}")));
        }
        Ok(())
    }

    // --- exclusion_rules ---

    pub fn add_exclusion_rule(
        &self,
        sync_root_id: i64,
        rule_type: ExclusionRuleType,
        pattern: &str,
    ) -> Result<ExclusionRule, DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        conn.execute(
            "INSERT INTO exclusion_rules (sync_root_id, rule_type, pattern, created_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(sync_root_id, rule_type, pattern) DO NOTHING;",
            params![sync_root_id, rule_type.as_str(), pattern, now],
        )?;
        conn.query_row(
            "SELECT id, sync_root_id, rule_type, pattern, created_at
             FROM exclusion_rules
             WHERE sync_root_id = ?1 AND rule_type = ?2 AND pattern = ?3;",
            params![sync_root_id, rule_type.as_str(), pattern],
            |row| {
                let rt: String = row.get(2)?;
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    rt,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                ))
            },
        )
        .map_err(DbError::from)
        .and_then(|(id, root_id, rt, pattern, created_at)| {
            Ok(ExclusionRule {
                id,
                sync_root_id: root_id,
                rule_type: ExclusionRuleType::parse(&rt)?,
                pattern,
                created_at,
            })
        })
    }

    pub fn list_exclusion_rules(&self, sync_root_id: i64) -> Result<Vec<ExclusionRule>, DbError> {
        let conn = self.lock_conn();
        list_exclusion_rules_conn(&conn, sync_root_id)
    }

    pub fn remove_exclusion_rule(&self, id: i64) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let changed = conn.execute("DELETE FROM exclusion_rules WHERE id = ?1;", [id])?;
        Ok(changed > 0)
    }

    pub fn remove_exclusion_rule_by_key(
        &self,
        sync_root_id: i64,
        rule_type: ExclusionRuleType,
        pattern: &str,
    ) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let changed = conn.execute(
            "DELETE FROM exclusion_rules
             WHERE sync_root_id = ?1 AND rule_type = ?2 AND pattern = ?3;",
            params![sync_root_id, rule_type.as_str(), pattern],
        )?;
        Ok(changed > 0)
    }

    // --- global_ignore_rules & global_ignore_presets ---

    pub fn add_global_ignore_rule(&self, pattern: &str) -> Result<GlobalIgnoreRule, DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        conn.execute(
            "INSERT INTO global_ignore_rules (pattern, enabled, created_at)
             VALUES (?1, 1, ?2)
             ON CONFLICT(pattern) DO UPDATE SET enabled = 1;",
            params![pattern, now],
        )?;
        conn.query_row(
            "SELECT id, pattern, enabled, created_at
             FROM global_ignore_rules
             WHERE pattern = ?1;",
            [pattern],
            |row| {
                Ok(GlobalIgnoreRule {
                    id: row.get(0)?,
                    pattern: row.get(1)?,
                    enabled: row.get::<_, i64>(2)? != 0,
                    created_at: row.get(3)?,
                })
            },
        )
        .map_err(DbError::from)
    }

    pub fn list_global_ignore_rules(&self) -> Result<Vec<GlobalIgnoreRule>, DbError> {
        let conn = self.lock_conn();
        list_global_ignore_rules_conn(&conn)
    }

    pub fn set_global_ignore_rule_enabled(&self, id: i64, enabled: bool) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let changed = conn.execute(
            "UPDATE global_ignore_rules SET enabled = ?1 WHERE id = ?2;",
            params![if enabled { 1i64 } else { 0i64 }, id],
        )?;
        Ok(changed > 0)
    }

    pub fn remove_global_ignore_rule(&self, id: i64) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let changed = conn.execute("DELETE FROM global_ignore_rules WHERE id = ?1;", [id])?;
        Ok(changed > 0)
    }

    pub fn remove_global_ignore_rule_by_pattern(&self, pattern: &str) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let changed = conn.execute(
            "DELETE FROM global_ignore_rules WHERE pattern = ?1;",
            [pattern],
        )?;
        Ok(changed > 0)
    }

    pub fn replace_global_ignore_rules(
        &self,
        patterns: &[String],
    ) -> Result<Vec<GlobalIgnoreRule>, DbError> {
        let mut conn = self.lock_conn();
        let now = format_utc(Utc::now());
        {
            let tx = conn.transaction()?;
            tx.execute("DELETE FROM global_ignore_rules;", [])?;
            for pat in patterns {
                tx.execute(
                    "INSERT INTO global_ignore_rules (pattern, enabled, created_at)
                     VALUES (?1, 1, ?2)
                     ON CONFLICT(pattern) DO NOTHING;",
                    params![pat, now],
                )?;
            }
            tx.commit()?;
        }
        list_global_ignore_rules_conn(&conn)
    }

    pub fn list_enabled_ignore_presets(&self) -> Result<Vec<IgnorePresetId>, DbError> {
        let conn = self.lock_conn();
        list_enabled_ignore_presets_conn(&conn)
    }

    pub fn set_ignore_preset_enabled(
        &self,
        preset: IgnorePresetId,
        enabled: bool,
    ) -> Result<(), DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        conn.execute(
            "INSERT INTO global_ignore_presets (preset_id, enabled, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(preset_id) DO UPDATE SET enabled = excluded.enabled, updated_at = excluded.updated_at;",
            params![preset.as_str(), if enabled { 1i64 } else { 0i64 }, now],
        )?;
        Ok(())
    }

    pub fn load_global_ignore_config(&self) -> Result<GlobalIgnoreConfig, DbError> {
        let conn = self.lock_conn();
        load_global_ignore_config_conn(&conn)
    }

    /// Loads `GlobalIgnoreConfig` + per-root `exclusion_rules` under a single SQLite lock, then
    /// reads `root_dir/.boxignore` (if present) outside the lock.
    pub fn load_root_ignore_filter(
        &self,
        sync_root_id: i64,
        root_dir: &Path,
    ) -> Result<IgnoreFilter, DbError> {
        let (global, exclusions) = {
            let conn = self.lock_conn();
            let g = load_global_ignore_config_conn(&conn)?;
            let ex = list_exclusion_rules_conn(&conn, sync_root_id)?;
            (g, ex)
        };
        Ok(IgnoreFilter::load_from_root_with_global(
            root_dir,
            &global,
            &exclusions,
        ))
    }

    /// Loads `GlobalIgnoreConfig` + per-root `exclusion_rules` under a single SQLite lock for an
    /// `OnlineOnly` FUSE root, optionally appending cached root `.boxignore` contents.
    pub fn load_online_root_ignore_filter(
        &self,
        sync_root_id: i64,
        initial_boxignore: Option<&str>,
    ) -> Result<IgnoreFilter, DbError> {
        let (global, exclusions) = {
            let conn = self.lock_conn();
            let g = load_global_ignore_config_conn(&conn)?;
            let ex = list_exclusion_rules_conn(&conn, sync_root_id)?;
            (g, ex)
        };
        let mut filter = IgnoreFilter::from_global_and_exclusion_rules(&global, &exclusions);
        if let Some(content) = initial_boxignore {
            filter.add_boxignore_file("", content);
        }
        Ok(filter)
    }

    /// Evaluates the current effective [`IgnoreFilter`] (presets + global rules + per-root rules +
    /// root & tracked subdirectory `.boxignore` files) against SQLite `tracked_items` for
    /// `sync_root_id`, non-destructively deleting newly ignored tracking rows + stale
    /// `rejected_uploads`/`transfer_sessions` and running `PRAGMA incremental_vacuum` (`0` local
    /// or remote file deletions, `0` Box API calls).
    pub fn untrack_ignored_items_for_root(
        &self,
        sync_root_id: i64,
        root_dir: &Path,
        extra_boxignore_dirs: &[String],
    ) -> Result<UntrackIgnoredReport, DbError> {
        self.untrack_ignored_items_for_root_prefix(
            sync_root_id,
            root_dir,
            None,
            extra_boxignore_dirs,
        )
    }

    /// Evaluates current ignore rules strictly against tracked rows matching `rel_path_prefix`
    /// (`None` = whole root, `Some(prefix)` = `prefix` and its descendants using indexed seeks on
    /// `(sync_root_id, rel_path)`), avoiding full-table loads and 100K-folder `.boxignore` probes
    /// on already-checkpointed subtrees.
    pub fn untrack_ignored_items_for_root_prefix(
        &self,
        sync_root_id: i64,
        root_dir: &Path,
        rel_path_prefix: Option<&str>,
        extra_boxignore_dirs: &[String],
    ) -> Result<UntrackIgnoredReport, DbError> {
        let prefix_bounds = rel_path_prefix.and_then(rel_path_prefix_bounds);
        let (global, exclusions, rows) = {
            let conn = self.lock_conn();
            let g = load_global_ignore_config_conn(&conn)?;
            let ex = list_exclusion_rules_conn(&conn, sync_root_id)?;
            let mut items = Vec::new();
            if let Some((trimmed, lower, upper)) = prefix_bounds {
                {
                    let mut exact_stmt = conn.prepare_cached(
                        "SELECT box_id, item_type, rel_path, size
                         FROM tracked_items
                         WHERE sync_root_id = ?1 AND rel_path = ?2;",
                    )?;
                    let mut q = exact_stmt.query(params![sync_root_id, trimmed])?;
                    while let Some(r) = q.next()? {
                        let it_str: String = r.get(1)?;
                        items.push((
                            r.get::<_, String>(0)?,
                            ItemType::parse(&it_str)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, i64>(3)?,
                        ));
                    }
                }
                {
                    let mut range_stmt = conn.prepare_cached(
                        "SELECT box_id, item_type, rel_path, size
                         FROM tracked_items
                         WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3
                         ORDER BY rel_path ASC;",
                    )?;
                    let mut q = range_stmt.query(params![sync_root_id, lower, upper])?;
                    while let Some(r) = q.next()? {
                        let it_str: String = r.get(1)?;
                        items.push((
                            r.get::<_, String>(0)?,
                            ItemType::parse(&it_str)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, i64>(3)?,
                        ));
                    }
                }
            } else {
                let mut stmt = conn.prepare_cached(
                    "SELECT box_id, item_type, rel_path, size
                     FROM tracked_items
                     WHERE sync_root_id = ?1
                     ORDER BY rel_path ASC;",
                )?;
                let mut q = stmt.query([sync_root_id])?;
                while let Some(r) = q.next()? {
                    let it_str: String = r.get(1)?;
                    items.push((
                        r.get::<_, String>(0)?,
                        ItemType::parse(&it_str)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                    ));
                }
            }
            (g, ex, items)
        };

        if rows.is_empty() {
            // Still sweep stale `rejected_uploads` warnings (e.g. case collisions inside newly
            // ignored folders that were never tracked in `tracked_items`).
            let mut base_ignore =
                IgnoreFilter::load_from_root_with_global(root_dir, &global, &exclusions);
            if let Some(pfx) = rel_path_prefix {
                let trimmed = pfx.trim_matches('/');
                let mut accum = String::new();
                for seg in trimmed.split('/').filter(|s| !s.is_empty()) {
                    if !accum.is_empty() {
                        if let Ok(content) =
                            fs::read_to_string(root_dir.join(&accum).join(BOXIGNORE_FILENAME))
                        {
                            base_ignore.add_boxignore_file(&accum, &content);
                        }
                        accum.push('/');
                    }
                    accum.push_str(seg);
                }
            }
            let _ = self.delete_ignored_rejected_uploads_for_prefix(
                sync_root_id,
                rel_path_prefix,
                &base_ignore,
                &HashMap::new(),
            );
            return Ok(UntrackIgnoredReport {
                sync_root_id,
                ..Default::default()
            });
        }

        let mut base_ignore =
            IgnoreFilter::load_from_root_with_global(root_dir, &global, &exclusions);
        // When scoped to a nested prefix, layer ancestor `.boxignore` files along that prefix.
        if let Some(pfx) = rel_path_prefix {
            let trimmed = pfx.trim_matches('/');
            let mut accum = String::new();
            for seg in trimmed.split('/').filter(|s| !s.is_empty()) {
                if !accum.is_empty() {
                    if let Ok(content) =
                        fs::read_to_string(root_dir.join(&accum).join(BOXIGNORE_FILENAME))
                    {
                        base_ignore.add_boxignore_file(&accum, &content);
                    }
                    accum.push('/');
                }
                accum.push_str(seg);
            }
        }

        // Discover any subdirectory `.boxignore` files from tracked rows (including tracked folders
        // whose `.boxignore` may not yet be uploaded) + `extra_boxignore_dirs` so nested `!negation`
        // overrides are respected with zero 30K-folder disk crawl.
        let suffix = format!("/{BOXIGNORE_FILENAME}");
        let mut sub_bi_dirs: Vec<String> = Vec::new();
        for (_, item_type, rel_path, _) in &rows {
            match *item_type {
                ItemType::File => {
                    if let Some(dir_rel) = rel_path.strip_suffix(&suffix) {
                        if !dir_rel.is_empty() {
                            sub_bi_dirs.push(dir_rel.to_string());
                        }
                    }
                }
                ItemType::Folder if !rel_path.is_empty() => {
                    sub_bi_dirs.push(rel_path.clone());
                }
                _ => {}
            }
        }
        for extra in extra_boxignore_dirs {
            let norm = extra.trim_matches('/');
            if !norm.is_empty() {
                sub_bi_dirs.push(norm.to_string());
            }
        }
        sub_bi_dirs.sort_by(|a, b| {
            a.bytes()
                .filter(|&c| c == b'/')
                .count()
                .cmp(&b.bytes().filter(|&c| c == b'/').count())
                .then_with(|| a.cmp(b))
        });
        sub_bi_dirs.dedup();

        // Index loaded subdirectory filters by directory rel_path so both inheritance and per-row
        // evaluation run in O(depth) hash lookups instead of O(N * K) linear scans.
        let mut sub_ignores_by_dir: HashMap<String, IgnoreFilter> = HashMap::new();
        for dir_rel in sub_bi_dirs {
            if let Ok(content) =
                fs::read_to_string(root_dir.join(&dir_rel).join(BOXIGNORE_FILENAME))
            {
                let mut inherited = {
                    let mut cur = dir_rel.as_str();
                    let mut found: Option<&IgnoreFilter> = None;
                    while let Some((anc, _)) = cur.rsplit_once('/') {
                        if let Some(f) = sub_ignores_by_dir.get(anc) {
                            found = Some(f);
                            break;
                        }
                        cur = anc;
                    }
                    found.cloned().unwrap_or_else(|| base_ignore.clone())
                };
                inherited.add_boxignore_file(&dir_rel, &content);
                sub_ignores_by_dir.insert(dir_rel, inherited);
            }
        }

        let mut to_untrack: Vec<(String, String, ItemType, u64)> = Vec::new();
        for (box_id, item_type, rel_path, size) in rows {
            let active_filter = if sub_ignores_by_dir.is_empty() {
                &base_ignore
            } else {
                let mut cur = rel_path.as_str();
                let mut found: Option<&IgnoreFilter> = None;
                while let Some((anc, _)) = cur.rsplit_once('/') {
                    if let Some(f) = sub_ignores_by_dir.get(anc) {
                        found = Some(f);
                        break;
                    }
                    cur = anc;
                }
                found.unwrap_or(&base_ignore)
            };
            if active_filter.is_box_id_excluded(&box_id)
                || active_filter.should_ignore_local(&rel_path, item_type == ItemType::Folder)
            {
                to_untrack.push((box_id, rel_path, item_type, size.max(0) as u64));
            }
        }

        let stale_rejected_rels = self.collect_ignored_rejected_uploads_for_prefix(
            sync_root_id,
            rel_path_prefix,
            &base_ignore,
            &sub_ignores_by_dir,
        )?;

        if to_untrack.is_empty() && stale_rejected_rels.is_empty() {
            return Ok(UntrackIgnoredReport {
                sync_root_id,
                ..Default::default()
            });
        }

        let mut untracked_files = 0usize;
        let mut untracked_folders = 0usize;
        let mut untracked_bytes = 0u64;
        let mut sample_paths = Vec::with_capacity(to_untrack.len().min(15));

        let mut conn = self.lock_conn();
        {
            let tx = conn.transaction()?;
            {
                let mut del_item_stmt = tx.prepare_cached(
                    "DELETE FROM tracked_items WHERE box_id = ?1 AND sync_root_id = ?2;",
                )?;
                let mut del_rej_stmt = tx.prepare_cached(
                    "DELETE FROM rejected_uploads WHERE sync_root_id = ?1 AND rel_path = ?2;",
                )?;
                let mut del_sess_stmt = tx.prepare_cached(
                    "DELETE FROM transfer_sessions WHERE sync_root_id = ?1 AND rel_path = ?2;",
                )?;

                for (box_id, rel_path, item_type, bytes) in &to_untrack {
                    let removed = del_item_stmt.execute(params![box_id, sync_root_id])?;
                    let _ = del_rej_stmt.execute(params![sync_root_id, rel_path]);
                    let _ = del_sess_stmt.execute(params![sync_root_id, rel_path]);
                    if removed > 0 {
                        match item_type {
                            ItemType::File => {
                                untracked_files += 1;
                                untracked_bytes = untracked_bytes.saturating_add(*bytes);
                            }
                            ItemType::Folder => {
                                untracked_folders += 1;
                            }
                        }
                        if sample_paths.len() < 15 {
                            sample_paths.push(rel_path.clone());
                        }
                    }
                }
                for rej_rel in &stale_rejected_rels {
                    let _ = del_rej_stmt.execute(params![sync_root_id, rej_rel]);
                }
            }
            tx.commit()?;
        }

        let reclaimed_pages = if untracked_files + untracked_folders > 0 {
            reclaim_space_conn(&conn)?
        } else {
            0
        };

        Ok(UntrackIgnoredReport {
            sync_root_id,
            untracked_files,
            untracked_folders,
            untracked_bytes,
            reclaimed_pages,
            sample_paths,
        })
    }

    /// Counts how many currently tracked items across `filters_by_root` would become newly ignored
    /// under a candidate filter set (used by the Live Pattern Tester before saving).
    pub fn preview_matching_tracked_items(
        &self,
        filters_by_root: &[(i64, String, IgnoreFilter)],
        sample_limit: usize,
    ) -> Result<TrackedIgnorePreview, DbError> {
        let roots_map: HashMap<i64, SyncRoot> = self
            .list_sync_roots()?
            .into_iter()
            .map(|r| (r.id, r))
            .collect();
        let global_cur = self.load_global_ignore_config()?;
        let mut cur_exclusions: HashMap<i64, Vec<ExclusionRule>> = HashMap::new();
        for (rid, _, _) in filters_by_root {
            if let Ok(ex) = self.list_exclusion_rules(*rid) {
                cur_exclusions.insert(*rid, ex);
            }
        }

        let mut preview = TrackedIgnorePreview::default();
        let multi_root = filters_by_root.len() > 1;
        let conn = self.lock_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT item_type, rel_path, size
             FROM tracked_items
             WHERE sync_root_id = ?1
             ORDER BY rel_path ASC;",
        )?;

        let suffix = format!("/{BOXIGNORE_FILENAME}");
        for (root_id, root_name, draft_base_filter) in filters_by_root {
            let root_dir_opt = roots_map
                .get(root_id)
                .map(|r| PathBuf::from(r.local_override_path.as_deref().unwrap_or(&r.local_path)));
            let cur_base_opt = root_dir_opt.as_ref().map(|rd| {
                let ex = cur_exclusions
                    .get(root_id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                IgnoreFilter::load_from_root_with_global(rd, &global_cur, ex)
            });

            let mut root_rows = Vec::new();
            let mut rows = stmt.query([*root_id])?;
            while let Some(r) = rows.next()? {
                let it_str: String = r.get(0)?;
                let item_type = ItemType::parse(&it_str)?;
                let rel_path: String = r.get(1)?;
                let size: i64 = r.get(2)?;
                root_rows.push((item_type, rel_path, size));
            }

            let mut draft_sub_ignores: Vec<(String, IgnoreFilter)> = Vec::new();
            let mut cur_sub_ignores: Vec<(String, IgnoreFilter)> = Vec::new();
            if let Some(ref rd) = root_dir_opt {
                let mut sub_bi_dirs: Vec<String> = Vec::new();
                for (it, rel, _) in &root_rows {
                    match *it {
                        ItemType::File => {
                            if let Some(dir_rel) = rel.strip_suffix(&suffix) {
                                if !dir_rel.is_empty() {
                                    sub_bi_dirs.push(dir_rel.to_string());
                                }
                            }
                        }
                        ItemType::Folder if !rel.is_empty() => {
                            sub_bi_dirs.push(rel.clone());
                        }
                        _ => {}
                    }
                }
                sub_bi_dirs.sort_by(|a, b| {
                    a.bytes()
                        .filter(|&c| c == b'/')
                        .count()
                        .cmp(&b.bytes().filter(|&c| c == b'/').count())
                        .then_with(|| a.cmp(b))
                });
                sub_bi_dirs.dedup();

                for dir_rel in sub_bi_dirs {
                    if let Ok(content) =
                        fs::read_to_string(rd.join(&dir_rel).join(BOXIGNORE_FILENAME))
                    {
                        let mut d_inh = draft_sub_ignores
                            .iter()
                            .rev()
                            .find(|(anc, _)| {
                                dir_rel
                                    .strip_prefix(anc.as_str())
                                    .is_some_and(|rest| rest.starts_with('/'))
                            })
                            .map(|(_, f)| f.clone())
                            .unwrap_or_else(|| draft_base_filter.clone());
                        d_inh.add_boxignore_file(&dir_rel, &content);
                        draft_sub_ignores.push((dir_rel.clone(), d_inh));

                        if let Some(ref cb) = cur_base_opt {
                            let mut c_inh = cur_sub_ignores
                                .iter()
                                .rev()
                                .find(|(anc, _)| {
                                    dir_rel
                                        .strip_prefix(anc.as_str())
                                        .is_some_and(|rest| rest.starts_with('/'))
                                })
                                .map(|(_, f)| f.clone())
                                .unwrap_or_else(|| cb.clone());
                            c_inh.add_boxignore_file(&dir_rel, &content);
                            cur_sub_ignores.push((dir_rel, c_inh));
                        }
                    }
                }
            }

            for (item_type, rel_path, size) in root_rows {
                let is_dir = item_type == ItemType::Folder;
                let draft_eff = draft_sub_ignores
                    .iter()
                    .rev()
                    .find(|(anc, _)| {
                        rel_path
                            .strip_prefix(anc.as_str())
                            .is_some_and(|rest| rest.starts_with('/'))
                    })
                    .map(|(_, f)| f)
                    .unwrap_or(draft_base_filter);
                if !draft_eff.should_ignore_local(&rel_path, is_dir) {
                    continue;
                }
                if let Some(ref cb) = cur_base_opt {
                    let cur_eff = cur_sub_ignores
                        .iter()
                        .rev()
                        .find(|(anc, _)| {
                            rel_path
                                .strip_prefix(anc.as_str())
                                .is_some_and(|rest| rest.starts_with('/'))
                        })
                        .map(|(_, f)| f)
                        .unwrap_or(cb);
                    if cur_eff.should_ignore_local(&rel_path, is_dir) {
                        continue;
                    }
                }

                match item_type {
                    ItemType::File => {
                        preview.matched_files += 1;
                        preview.matched_bytes =
                            preview.matched_bytes.saturating_add(size.max(0) as u64);
                    }
                    ItemType::Folder => {
                        preview.matched_folders += 1;
                    }
                }
                if preview.sample_paths.len() < sample_limit {
                    if multi_root {
                        preview
                            .sample_paths
                            .push(format!("{root_name}: {rel_path}"));
                    } else {
                        preview.sample_paths.push(rel_path);
                    }
                }
            }
        }
        Ok(preview)
    }

    /// Scans local SQLite `tracked_items` using `idx_tracked_items_root` (`< 50 ms` for 180K items,
    /// `0` disk `stat`s, `0` Box API calls) to identify heavy, high-file-count, or build/cache
    /// subfolders that are good candidates for an ignore rule or `Online-Only (0 B)` conversion.
    pub fn analyze_noisy_folders(
        &self,
        target_root_id: Option<i64>,
        limit: usize,
    ) -> Result<Vec<NoisyFolderCandidate>, DbError> {
        self.analyze_noisy_folders_with_thresholds(
            target_root_id,
            limit,
            NoisyFolderThresholds::default(),
        )
    }

    pub fn analyze_noisy_folders_with_thresholds(
        &self,
        target_root_id: Option<i64>,
        limit: usize,
        thresholds: NoisyFolderThresholds,
    ) -> Result<Vec<NoisyFolderCandidate>, DbError> {
        if limit == 0 {
            return Ok(Vec::new());
        }

        #[derive(Default)]
        struct FolderAgg {
            files: usize,
            folders: usize,
            bytes: u64,
            known_noisy: Option<(&'static str, &'static str)>,
        }

        let all_roots = self.list_sync_roots()?;
        let roots: Vec<SyncRoot> = all_roots
            .iter()
            .filter(|r| {
                r.enabled
                    && r.sync_mode != SyncMode::OnlineOnly
                    && target_root_id.is_none_or(|tid| r.id == tid)
            })
            .cloned()
            .collect();

        if roots.is_empty() {
            return Ok(Vec::new());
        }

        let all_eff_paths: Vec<(i64, PathBuf)> = all_roots
            .iter()
            .map(|r| {
                let p = PathBuf::from(r.local_override_path.as_deref().unwrap_or(&r.local_path));
                (r.id, p)
            })
            .collect();

        let mut candidates: Vec<(u64, NoisyFolderCandidate)> = Vec::new();
        let conn = self.lock_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT item_type, rel_path, size
             FROM tracked_items
             WHERE sync_root_id = ?1;",
        )?;

        for root in &roots {
            let eff_root = root
                .local_override_path
                .as_deref()
                .unwrap_or(&root.local_path);
            let mut buckets: HashMap<String, FolderAgg> = HashMap::new();
            let mut tracked_folders: HashSet<String> = HashSet::new();

            let mut rows = stmt.query([root.id])?;
            while let Some(r) = rows.next()? {
                let it_str: String = r.get(0)?;
                let item_type = ItemType::parse(&it_str)?;
                let rel_path: String = r.get(1)?;
                let size_u64 = r.get::<_, i64>(2)?.max(0) as u64;

                if item_type == ItemType::Folder {
                    tracked_folders.insert(rel_path.clone());
                }

                // 1. Check if `rel_path` itself or any ancestor segment is a known noisy directory
                //    (coalescing descendants under the topmost noisy directory).
                let mut topmost_noisy: Option<(String, (&'static str, &'static str))> = None;
                let mut cur_end = 0usize;
                for (seg_idx, seg) in rel_path.split('/').enumerate() {
                    if seg_idx > 0 {
                        cur_end += 1;
                    }
                    cur_end += seg.len();
                    let is_dir_seg = cur_end < rel_path.len() || item_type == ItemType::Folder;
                    if is_dir_seg {
                        if let Some(info) = classify_known_noisy_folder_name(seg) {
                            topmost_noisy = Some((rel_path[..cur_end].to_string(), info));
                            break;
                        }
                    }
                }

                if let Some((noisy_rel, info)) = topmost_noisy {
                    let entry = buckets.entry(noisy_rel.clone()).or_default();
                    entry.known_noisy = Some(info);
                    if rel_path == noisy_rel && item_type == ItemType::Folder {
                        // Do not count the folder itself as a child subfolder.
                    } else if item_type == ItemType::File {
                        entry.files += 1;
                        entry.bytes = entry.bytes.saturating_add(size_u64);
                    } else {
                        entry.folders += 1;
                    }
                    continue;
                }

                // 2. General depth 1–2 subfolders for high-file-count / heavy-size analysis.
                let mut slash_positions = [0usize; 2];
                let mut slash_count = 0usize;
                for (idx, b) in rel_path.bytes().enumerate() {
                    if b == b'/' {
                        if slash_count < 2 {
                            slash_positions[slash_count] = idx;
                        }
                        slash_count += 1;
                    }
                }
                if slash_count == 0 {
                    if item_type == ItemType::Folder {
                        buckets.entry(rel_path).or_default();
                    }
                    continue;
                }

                let depth1 = &rel_path[..slash_positions[0]];
                {
                    let e1 = buckets.entry(depth1.to_string()).or_default();
                    if item_type == ItemType::File {
                        e1.files += 1;
                        e1.bytes = e1.bytes.saturating_add(size_u64);
                    } else {
                        e1.folders += 1;
                    }
                }
                if slash_count >= 2 {
                    let depth2 = &rel_path[..slash_positions[1]];
                    let e2 = buckets.entry(depth2.to_string()).or_default();
                    if item_type == ItemType::File {
                        e2.files += 1;
                        e2.bytes = e2.bytes.saturating_add(size_u64);
                    } else {
                        e2.folders += 1;
                    }
                } else if item_type == ItemType::Folder {
                    buckets.entry(rel_path).or_default();
                }
            }

            // Suppress redundant depth-1 parent when a single depth-2 child accounts for >= 85%
            // of both its files and bytes (surfacing the specific heavy subfolder instead).
            let mut suppressed_parents: HashSet<String> = HashSet::new();
            for (rel, agg) in &buckets {
                if agg.known_noisy.is_some() {
                    continue;
                }
                if let Some((parent, _)) = rel.split_once('/') {
                    if !rel[parent.len() + 1..].contains('/') {
                        let qualifies = agg.files >= thresholds.min_high_file_count
                            || agg.bytes >= thresholds.min_heavy_bytes;
                        if qualifies {
                            if let Some(p_agg) = buckets.get(parent) {
                                let files_dominated =
                                    p_agg.files == 0 || agg.files * 100 >= p_agg.files * 85;
                                let bytes_dominated = p_agg.bytes == 0
                                    || agg.bytes.saturating_mul(100)
                                        >= p_agg.bytes.saturating_mul(85);
                                if files_dominated && bytes_dominated {
                                    suppressed_parents.insert(parent.to_string());
                                }
                            }
                        }
                    }
                }
            }

            for (rel, agg) in buckets {
                if suppressed_parents.contains(&rel) {
                    continue;
                }
                let (kind, reason, suggested_global_pattern, priority_boost) =
                    if let Some((label, global_pat)) = agg.known_noisy {
                        (
                            NoisyFolderKind::BuildOrCacheClutter,
                            format!("{label} (safe to ignore locally)"),
                            Some(global_pat.to_string()),
                            50_000u64,
                        )
                    } else {
                        let high_files = agg.files >= thresholds.min_high_file_count;
                        let heavy_bytes = agg.bytes >= thresholds.min_heavy_bytes;
                        if !high_files && !heavy_bytes {
                            continue;
                        }
                        let (k, r) = match (high_files, heavy_bytes) {
                            (true, true) => (
                                NoisyFolderKind::LargeAndHighFileCount,
                                "Large local folder with many files".to_string(),
                            ),
                            (true, false) => (
                                NoisyFolderKind::HighFileCount,
                                "Many small files (adds watcher & scan overhead)".to_string(),
                            ),
                            (false, true) => (
                                NoisyFolderKind::LargeDiskFootprint,
                                "Large local disk footprint (good Online-Only candidate)"
                                    .to_string(),
                            ),
                            (false, false) => unreachable!(),
                        };
                        (k, r, None, 0u64)
                    };

                let cand_path = Path::new(eff_root).join(&rel);
                let full_local_path = cand_path.display().to_string();
                let encloses_other_root = all_eff_paths.iter().any(|(other_id, other_p)| {
                    *other_id != root.id
                        && (other_p == &cand_path || other_p.starts_with(&cand_path))
                });
                let can_make_online_only = root.sync_mode != SyncMode::BackupUploadOnly
                    && tracked_folders.contains(&rel)
                    && !encloses_other_root;
                let score = priority_boost
                    .saturating_add(agg.files as u64 * 10)
                    .saturating_add(agg.bytes / (1024 * 1024));

                candidates.push((
                    score,
                    NoisyFolderCandidate {
                        sync_root_id: root.id,
                        root_name: root.name.clone(),
                        suggested_root_pattern: format!("/{rel}/"),
                        rel_path: rel,
                        full_local_path,
                        kind,
                        reason,
                        file_count: agg.files,
                        folder_count: agg.folders,
                        total_bytes: agg.bytes,
                        suggested_global_pattern,
                        can_make_online_only,
                    },
                ));
            }
        }

        candidates.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| a.1.root_name.cmp(&b.1.root_name))
                .then_with(|| a.1.rel_path.cmp(&b.1.rel_path))
        });
        candidates.truncate(limit);
        Ok(candidates.into_iter().map(|(_, c)| c).collect())
    }

    // --- tracked_items ---

    pub fn upsert_tracked_item(&self, item: &TrackedItem) -> Result<(), DbError> {
        let conn = self.lock_conn();
        upsert_tracked_item_conn(&conn, item)?;
        Ok(())
    }

    pub fn bulk_upsert_tracked_items(&self, items: &[TrackedItem]) -> Result<(), DbError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        for item in items {
            upsert_tracked_item_conn(&tx, item)?;
        }
        tx.commit()?;
        if items.len() >= 1_000 {
            // Complete and truncate the multi-megabyte bulk-import WAL immediately so the next
            // small interactive write transaction never stalls on a deferred `walRestart` sync.
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }
        Ok(())
    }

    /// Atomically persists a batch of completed upload `TrackedItem` rows together with their
    /// `activity_log` rows inside **one** SQLite WAL transaction, reducing commit/fsync IOPS by
    /// an order of magnitude during sustained multi-thousand-file uploads.
    pub fn bulk_record_uploaded_items(
        &self,
        items: &[TrackedItem],
        activities: &[NewActivityEntry],
    ) -> Result<(), DbError> {
        if items.is_empty() && activities.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        for item in items {
            upsert_tracked_item_conn(&tx, item)?;
        }
        if !activities.is_empty() {
            let now = format_utc(Utc::now());
            let mut stmt = tx.prepare_cached(
                "INSERT INTO activity_log (
                    created_at, level, category, sync_root_id, box_id, rel_path, message, details_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);",
            )?;
            for entry in activities {
                stmt.execute(params![
                    &now,
                    entry.level.as_str(),
                    &entry.category,
                    entry.sync_root_id,
                    &entry.box_id,
                    &entry.rel_path,
                    &entry.message,
                    &entry.details_json,
                ])?;
            }
        }
        tx.commit()?;
        if items.len() >= 1_000 {
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }
        Ok(())
    }

    /// Streams tracked items in `sync_root_id` inside a lexicographical `rel_path` keyset slice
    /// using the `UNIQUE(sync_root_id, rel_path)` index (O(window) rows, zero full-table loads).
    /// When `direct_children_of_dir` is `Some(dir_rel)`, filters to immediate children of that
    /// directory (`dir_rel` = `""` for root-level items).
    pub fn list_tracked_items_in_rel_range(
        &self,
        sync_root_id: i64,
        lower_bound_exclusive: Option<&str>,
        lower_bound_inclusive: Option<&str>,
        upper_bound_exclusive: Option<&str>,
        upper_bound_inclusive: Option<&str>,
        direct_children_of_dir: Option<&str>,
    ) -> Result<Vec<TrackedItem>, DbError> {
        let conn = self.lock_conn();
        let mut sql = String::from(
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at
             FROM tracked_items
             WHERE sync_root_id = ?1",
        );
        let mut values: Vec<rusqlite::types::Value> =
            vec![rusqlite::types::Value::Integer(sync_root_id)];
        if let Some(lo_ex) = lower_bound_exclusive {
            let idx = values.len() + 1;
            sql.push_str(&format!(" AND rel_path > ?{idx}"));
            values.push(rusqlite::types::Value::Text(lo_ex.to_string()));
        }
        if let Some(lo_in) = lower_bound_inclusive {
            let idx = values.len() + 1;
            sql.push_str(&format!(" AND rel_path >= ?{idx}"));
            values.push(rusqlite::types::Value::Text(lo_in.to_string()));
        }
        if let Some(hi_ex) = upper_bound_exclusive {
            let idx = values.len() + 1;
            sql.push_str(&format!(" AND rel_path < ?{idx}"));
            values.push(rusqlite::types::Value::Text(hi_ex.to_string()));
        }
        if let Some(hi_in) = upper_bound_inclusive {
            let idx = values.len() + 1;
            sql.push_str(&format!(" AND rel_path <= ?{idx}"));
            values.push(rusqlite::types::Value::Text(hi_in.to_string()));
        }
        sql.push_str(" ORDER BY rel_path ASC;");

        let norm_parent = direct_children_of_dir.map(|d| d.trim_matches('/'));
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt.query(rusqlite::params_from_iter(values))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let item = row_to_tracked_item(row)?;
            if let Some(parent_dir) = norm_parent {
                let item_parent = item.rel_path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                if item_parent != parent_dir {
                    continue;
                }
            }
            out.push(item);
        }
        Ok(out)
    }

    pub fn count_tracked_items(&self) -> Result<i64, DbError> {
        let conn = self.lock_conn();
        Ok(conn.query_row("SELECT COUNT(*) FROM tracked_items;", [], |r| r.get(0))?)
    }

    pub fn count_tracked_items_for_root(&self, sync_root_id: i64) -> Result<i64, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT COALESCE(
                 (SELECT item_count FROM tracked_root_counts WHERE sync_root_id = ?1),
                 (SELECT COUNT(*) FROM tracked_items WHERE sync_root_id = ?1)
             );",
        )?;
        Ok(stmt.query_row([sync_root_id], |r| r.get(0))?)
    }

    pub fn list_tracked_items_for_root(
        &self,
        sync_root_id: i64,
    ) -> Result<Vec<TrackedItem>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at
             FROM tracked_items
             WHERE sync_root_id = ?1
             ORDER BY rel_path ASC;",
        )?;
        let mut rows = stmt.query([sync_root_id])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_tracked_item(row)?);
        }
        Ok(out)
    }

    pub fn list_tracked_items_under_prefix(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
    ) -> Result<Vec<TrackedItem>, DbError> {
        self.list_tracked_items_by_prefix(sync_root_id, rel_path_prefix)
    }

    /// Queries tracked items matching `rel_path_prefix` or any descendant under `rel_path_prefix/`.
    ///
    /// Uses two separate index seeks on `UNIQUE(sync_root_id, rel_path)` rather than `OR + ORDER BY`
    /// (which would force SQLite to scan all rows of `sync_root_id` linearly).
    pub fn list_tracked_items_by_prefix(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
    ) -> Result<Vec<TrackedItem>, DbError> {
        let Some((trimmed, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix) else {
            return self.list_tracked_items_for_root(sync_root_id);
        };
        let conn = self.lock_conn();
        let mut out = Vec::new();
        {
            let mut exact_stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at
                 FROM tracked_items
                 WHERE sync_root_id = ?1 AND rel_path = ?2;",
            )?;
            let mut rows = exact_stmt.query(params![sync_root_id, trimmed])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_tracked_item(row)?);
            }
        }
        {
            let mut range_stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at
                 FROM tracked_items
                 WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3
                 ORDER BY rel_path ASC;",
            )?;
            let mut rows = range_stmt.query(params![sync_root_id, lower, upper])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_tracked_item(row)?);
            }
        }
        Ok(out)
    }

    /// Queries at most `limit` tracked items matching `rel_path_prefix` or any descendant under
    /// `rel_path_prefix/`, avoiding loading 100K+ rows into memory during badge roll-ups.
    pub fn list_tracked_items_by_prefix_bounded(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
        limit: usize,
    ) -> Result<Vec<TrackedItem>, DbError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.lock_conn();
        query_tracked_items_by_prefix_bounded_conn(&conn, sync_root_id, rel_path_prefix, limit)
    }

    /// Returns `true` if any tracked item in `sync_root_id` under `rel_path_prefix` has one of
    /// `states`, using `idx_tracked_items_non_synced` with O(1) memory (`+sync_root_id` forces the
    /// sparse non-synced partial index instead of scanning 100K+ synced rows).
    pub fn has_tracked_states_under_prefix(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
        states: &[SyncState],
    ) -> Result<bool, DbError> {
        if states.is_empty() {
            return Ok(false);
        }
        let non_synced_only = !states.contains(&SyncState::Synced);
        let non_synced_clause = if non_synced_only {
            " AND sync_state IN ('pending_upload', 'pending_download', 'conflict_pending_user', 'error')"
        } else {
            ""
        };
        let root_pred = if non_synced_only {
            "+sync_root_id = ?1"
        } else {
            "sync_root_id = ?1"
        };
        let placeholders = (0..states.len())
            .map(|i| format!("?{}", i + 2))
            .collect::<Vec<_>>()
            .join(", ");
        let conn = self.lock_conn();
        if let Some((trimmed, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix) {
            let p_exact = states.len() + 2;
            let p_lower = states.len() + 3;
            let p_upper = states.len() + 4;
            let sql = format!(
                "SELECT 1 FROM tracked_items
                 WHERE sync_state IN ({placeholders}){non_synced_clause}
                   AND {root_pred}
                   AND (rel_path = ?{p_exact} OR (rel_path >= ?{p_lower} AND rel_path < ?{p_upper}))
                 LIMIT 1;"
            );
            let mut values: Vec<rusqlite::types::Value> = Vec::with_capacity(states.len() + 4);
            values.push(rusqlite::types::Value::Integer(sync_root_id));
            for st in states {
                values.push(rusqlite::types::Value::Text(st.as_str().to_string()));
            }
            values.push(rusqlite::types::Value::Text(trimmed.to_string()));
            values.push(rusqlite::types::Value::Text(lower));
            values.push(rusqlite::types::Value::Text(upper));
            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(rusqlite::params_from_iter(values))?;
            Ok(rows.next()?.is_some())
        } else {
            let sql = format!(
                "SELECT 1 FROM tracked_items
                 WHERE sync_state IN ({placeholders}){non_synced_clause}
                   AND {root_pred}
                 LIMIT 1;"
            );
            let mut values: Vec<rusqlite::types::Value> = Vec::with_capacity(states.len() + 1);
            values.push(rusqlite::types::Value::Integer(sync_root_id));
            for st in states {
                values.push(rusqlite::types::Value::Text(st.as_str().to_string()));
            }
            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(rusqlite::params_from_iter(values))?;
            Ok(rows.next()?.is_some())
        }
    }

    /// Returns `true` if at least one tracked file exists in `sync_root_id` under `rel_path_prefix`
    /// without materializing all tracked items in memory.
    pub fn has_tracked_file_under_prefix(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
    ) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        has_tracked_file_under_prefix_conn(&conn, sync_root_id, rel_path_prefix)
    }

    /// Loads all SQLite metadata needed to evaluate a batch of `QueryPathBadges` paths on
    /// `sync_root_id` in **one single mutex lock** using cached B-tree index statements.
    pub fn load_disk_root_badge_batch(
        &self,
        sync_root_id: i64,
        exact_rel_paths: &[String],
        has_file_prefixes: &[String],
        small_subtree_prefixes: &[String],
        small_subtree_limit: usize,
        now: DateTime<Utc>,
    ) -> Result<DiskRootBadgeBatchSnapshot, DbError> {
        let conn = self.lock_conn();
        let mut snap = DiskRootBadgeBatchSnapshot::default();

        {
            let mut stmt = conn.prepare_cached(
                "SELECT rel_path, expires_at FROM transfer_sessions WHERE sync_root_id = ?1;",
            )?;
            let mut rows = stmt.query([sync_root_id])?;
            while let Some(row) = rows.next()? {
                let rel: String = row.get(0)?;
                let exp: String = row.get(1)?;
                let is_active = DateTime::parse_from_rfc3339(&exp)
                    .map(|dt| dt.with_timezone(&Utc) > now)
                    .unwrap_or(false);
                if is_active {
                    snap.active_transfer_rels.push(rel);
                }
            }
        }

        {
            let mut stmt = conn.prepare_cached(
                "SELECT rel_path, sync_state
                 FROM tracked_items
                 WHERE sync_state IN ('pending_upload', 'pending_download', 'conflict_pending_user', 'error')
                   AND +sync_root_id = ?1;",
            )?;
            let mut rows = stmt.query([sync_root_id])?;
            while let Some(row) = rows.next()? {
                let rel: String = row.get(0)?;
                let st_raw: String = row.get(1)?;
                snap.non_synced_items
                    .push((rel, SyncState::parse(&st_raw)?));
            }
        }

        {
            let mut stmt = conn.prepare_cached(
                "SELECT rel_path, message
                 FROM rejected_uploads
                 WHERE sync_root_id = ?1
                 ORDER BY rel_path ASC;",
            )?;
            let mut rows = stmt.query([sync_root_id])?;
            while let Some(row) = rows.next()? {
                snap.rejected_uploads.push((row.get(0)?, row.get(1)?));
            }
        }

        if !exact_rel_paths.is_empty() {
            let mut stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at
                 FROM tracked_items
                 WHERE sync_root_id = ?1 AND rel_path = ?2;",
            )?;
            snap.exact_tracked.reserve(exact_rel_paths.len());
            for rel in exact_rel_paths {
                if rel.is_empty() || snap.exact_tracked.contains_key(rel) {
                    continue;
                }
                let mut rows = stmt.query(params![sync_root_id, rel])?;
                if let Some(row) = rows.next()? {
                    snap.exact_tracked
                        .insert(rel.clone(), row_to_tracked_item(row)?);
                }
            }
        }

        for pfx in has_file_prefixes {
            if snap.has_file_under.contains_key(pfx) {
                continue;
            }
            let has = has_tracked_file_under_prefix_conn(&conn, sync_root_id, pfx)?;
            snap.has_file_under.insert(pfx.clone(), has);
        }

        for pfx in small_subtree_prefixes {
            if snap.small_subtrees.contains_key(pfx) {
                continue;
            }
            let rows = query_tracked_items_by_prefix_bounded_conn(
                &conn,
                sync_root_id,
                pfx,
                small_subtree_limit + 1,
            )?;
            let val = if rows.len() <= small_subtree_limit {
                Some(rows)
            } else {
                None
            };
            snap.small_subtrees.insert(pfx.clone(), val);
        }

        Ok(snap)
    }

    /// Lists only tracked folder rows for `sync_root_id` (used to build parent Box folder maps
    /// without loading 500K+ file rows into memory).
    pub fn list_tracked_folders_for_root(
        &self,
        sync_root_id: i64,
    ) -> Result<Vec<TrackedItem>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at
             FROM tracked_items
             WHERE sync_root_id = ?1 AND item_type = 'folder'
             ORDER BY rel_path ASC;",
        )?;
        let mut rows = stmt.query([sync_root_id])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_tracked_item(row)?);
        }
        Ok(out)
    }

    /// Lists tracked folder rows matching `rel_path_prefix`, its descendants, and its direct
    /// ancestor folders using indexed seeks on `(sync_root_id, rel_path)`.
    pub fn list_tracked_folders_by_prefix(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
    ) -> Result<Vec<TrackedItem>, DbError> {
        let Some((trimmed, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix) else {
            return Ok(Vec::new());
        };
        let conn = self.lock_conn();
        let mut out = Vec::new();
        {
            let mut exact_stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at
                 FROM tracked_items
                 WHERE sync_root_id = ?1 AND rel_path = ?2 AND item_type = 'folder';",
            )?;
            let mut accum = String::new();
            for seg in trimmed.split('/').filter(|s| !s.is_empty()) {
                if !accum.is_empty() {
                    accum.push('/');
                }
                accum.push_str(seg);
                let mut rows = exact_stmt.query(params![sync_root_id, accum.as_str()])?;
                while let Some(row) = rows.next()? {
                    out.push(row_to_tracked_item(row)?);
                }
            }
        }
        {
            let mut range_stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at
                 FROM tracked_items
                 WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3 AND item_type = 'folder'
                 ORDER BY rel_path ASC;",
            )?;
            let mut rows = range_stmt.query(params![sync_root_id, lower, upper])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_tracked_item(row)?);
            }
        }
        Ok(out)
    }

    /// Lists direct tracked child **folders** of `parent_dir_rel` (`""` for root-level folders)
    /// using the `idx_tracked_items_root_folders` partial index (`WHERE item_type = 'folder'`)
    /// without touching any tracked file rows.
    pub fn list_direct_tracked_subfolders(
        &self,
        sync_root_id: i64,
        parent_dir_rel: &str,
    ) -> Result<Vec<TrackedItem>, DbError> {
        let trimmed = parent_dir_rel.trim_matches('/');
        let conn = self.lock_conn();
        let mut out = Vec::new();
        if let Some((_, lower, upper)) = rel_path_prefix_bounds(trimmed) {
            let mut stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at
                 FROM tracked_items
                 WHERE sync_root_id = ?1
                   AND item_type = 'folder'
                   AND rel_path >= ?2
                   AND rel_path < ?3
                 ORDER BY rel_path ASC;",
            )?;
            let mut rows = stmt.query(params![sync_root_id, lower, upper])?;
            while let Some(row) = rows.next()? {
                let item = row_to_tracked_item(row)?;
                let item_parent = item.rel_path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                if item_parent == trimmed {
                    out.push(item);
                }
            }
        } else {
            let mut stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at
                 FROM tracked_items
                 WHERE sync_root_id = ?1 AND item_type = 'folder'
                 ORDER BY rel_path ASC;",
            )?;
            let mut rows = stmt.query([sync_root_id])?;
            while let Some(row) = rows.next()? {
                let item = row_to_tracked_item(row)?;
                if !item.rel_path.contains('/') {
                    out.push(item);
                }
            }
        }
        Ok(out)
    }

    /// Lists only the tracked folder row for `rel_path` itself plus its strict ancestor folders
    /// using `O(depth)` exact indexed seeks on `UNIQUE(sync_root_id, rel_path)` without loading
    /// any child or descendant folders.
    pub fn list_tracked_ancestor_folders(
        &self,
        sync_root_id: i64,
        dir_rel: &str,
    ) -> Result<Vec<TrackedItem>, DbError> {
        let trimmed = dir_rel.trim_matches('/');
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.lock_conn();
        let mut exact_stmt = conn.prepare_cached(
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at
             FROM tracked_items
             WHERE sync_root_id = ?1 AND rel_path = ?2 AND item_type = 'folder';",
        )?;
        let mut out = Vec::new();
        let mut accum = String::new();
        for seg in trimmed.split('/').filter(|s| !s.is_empty()) {
            if !accum.is_empty() {
                accum.push('/');
            }
            accum.push_str(seg);
            let mut rows = exact_stmt.query(params![sync_root_id, accum.as_str()])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_tracked_item(row)?);
            }
        }
        Ok(out)
    }

    /// Streams direct tracked **files** inside `parent_dir_rel` (`parent_box_id`) within the
    /// keyset range `(lower_name_exclusive, upper_name_inclusive]` using
    /// `idx_tracked_items_parent_v3(parent_box_id, sync_root_id, name)` + sparse
    /// `idx_tracked_items_null_parent`. Never touches descendant rows of child subdirectories.
    pub fn list_direct_tracked_files_in_name_range(
        &self,
        sync_root_id: i64,
        parent_box_id: &str,
        parent_dir_rel: &str,
        lower_name_exclusive: Option<&str>,
        upper_name_inclusive: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<TrackedItem>, DbError> {
        let trimmed = parent_dir_rel.trim_matches('/');
        let conn = self.lock_conn();
        let mut out = Vec::new();
        let mut seen_ids: HashSet<String> = HashSet::new();
        {
            let mut sql = String::from(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at
                 FROM tracked_items
                 WHERE parent_box_id = ?1 AND sync_root_id = ?2",
            );
            let mut values: Vec<rusqlite::types::Value> = vec![
                rusqlite::types::Value::Text(parent_box_id.to_string()),
                rusqlite::types::Value::Integer(sync_root_id),
            ];
            if let Some(lo) = lower_name_exclusive {
                let idx = values.len() + 1;
                sql.push_str(&format!(" AND name > ?{idx}"));
                values.push(rusqlite::types::Value::Text(lo.to_string()));
            }
            if let Some(hi) = upper_name_inclusive {
                let idx = values.len() + 1;
                sql.push_str(&format!(" AND name <= ?{idx}"));
                values.push(rusqlite::types::Value::Text(hi.to_string()));
            }
            sql.push_str(" ORDER BY name ASC;");

            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(rusqlite::params_from_iter(values))?;
            while let Some(row) = rows.next()? {
                let item = row_to_tracked_item(row)?;
                if item.item_type != ItemType::File {
                    continue;
                }
                let item_parent = item.rel_path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                if item_parent != trimmed {
                    continue;
                }
                seen_ids.insert(item.box_id.clone());
                out.push(item);
                if limit.is_some_and(|lim| out.len() >= lim) {
                    break;
                }
            }
        }

        // Legacy fallback strictly on sparse `WHERE parent_box_id IS NULL` partial index.
        {
            let mut sql = String::from(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at
                 FROM tracked_items
                 WHERE sync_root_id = ?1 AND parent_box_id IS NULL",
            );
            let mut values: Vec<rusqlite::types::Value> =
                vec![rusqlite::types::Value::Integer(sync_root_id)];
            if let Some(lo) = lower_name_exclusive {
                let lo_rel = if trimmed.is_empty() {
                    lo.to_string()
                } else {
                    format!("{trimmed}/{lo}")
                };
                let idx = values.len() + 1;
                sql.push_str(&format!(" AND rel_path > ?{idx}"));
                values.push(rusqlite::types::Value::Text(lo_rel));
            } else if let Some((_, lower, _)) = rel_path_prefix_bounds(trimmed) {
                let idx = values.len() + 1;
                sql.push_str(&format!(" AND rel_path >= ?{idx}"));
                values.push(rusqlite::types::Value::Text(lower));
            }
            if let Some(hi) = upper_name_inclusive {
                let hi_rel = if trimmed.is_empty() {
                    hi.to_string()
                } else {
                    format!("{trimmed}/{hi}")
                };
                let idx = values.len() + 1;
                sql.push_str(&format!(" AND rel_path <= ?{idx}"));
                values.push(rusqlite::types::Value::Text(hi_rel));
            } else if let Some((_, _, upper)) = rel_path_prefix_bounds(trimmed) {
                let idx = values.len() + 1;
                sql.push_str(&format!(" AND rel_path < ?{idx}"));
                values.push(rusqlite::types::Value::Text(upper));
            }
            sql.push_str(" ORDER BY rel_path ASC;");

            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(rusqlite::params_from_iter(values))?;
            let mut merged_legacy = false;
            while let Some(row) = rows.next()? {
                let item = row_to_tracked_item(row)?;
                if item.item_type != ItemType::File {
                    continue;
                }
                let item_parent = item.rel_path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                if item_parent != trimmed {
                    continue;
                }
                if seen_ids.insert(item.box_id.clone()) {
                    out.push(item);
                    merged_legacy = true;
                }
            }
            if merged_legacy {
                out.sort_by(|a, b| a.name.cmp(&b.name));
                if let Some(lim) = limit {
                    out.truncate(lim);
                }
            }
        }

        Ok(out)
    }

    /// Counts tracked items matching `rel_path_prefix` (exact item + descendants), stopping early
    /// once `cap` rows have been observed via `UNIQUE(sync_root_id, rel_path)`.
    pub fn count_tracked_items_under_prefix_capped(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
        cap: usize,
    ) -> Result<usize, DbError> {
        if cap == 0 {
            return Ok(0);
        }
        let Some((trimmed, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix) else {
            return Ok(0);
        };
        let conn = self.lock_conn();
        let exact: i64 = conn.query_row(
            "SELECT COUNT(*) FROM tracked_items WHERE sync_root_id = ?1 AND rel_path = ?2;",
            params![sync_root_id, trimmed],
            |r| r.get(0),
        )?;
        let exact_u = exact.max(0) as usize;
        if exact_u >= cap {
            return Ok(cap);
        }
        let rem = (cap - exact_u) as i64;
        let desc: i64 = conn.query_row(
            "SELECT COUNT(*) FROM (
                 SELECT 1 FROM tracked_items
                 WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3
                 LIMIT ?4
             );",
            params![sync_root_id, lower, upper, rem],
            |r| r.get(0),
        )?;
        Ok((exact_u + desc.max(0) as usize).min(cap))
    }

    /// Summarizes tracked files under `rel_path_prefix` (`count`, `total_bytes`, up to `sample_limit`
    /// sample paths) using indexed prefix seeks on `UNIQUE(sync_root_id, rel_path)` without loading
    /// full `TrackedItem` rows into memory. Used for fast circuit-breaker reporting on large
    /// missing directories.
    pub fn summarize_tracked_files_under_prefix(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
        sample_limit: usize,
    ) -> Result<(usize, u64, Vec<String>), DbError> {
        let Some((_, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix) else {
            return Ok((0, 0, Vec::new()));
        };
        let conn = self.lock_conn();
        let (file_count, total_bytes): (i64, i64) = conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(size), 0)
             FROM tracked_items
             WHERE sync_root_id = ?1
               AND rel_path >= ?2
               AND rel_path < ?3
               AND item_type = 'file';",
            params![sync_root_id, lower, upper],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let mut samples = Vec::new();
        if sample_limit > 0 && file_count > 0 {
            let mut stmt = conn.prepare_cached(
                "SELECT rel_path
                 FROM tracked_items
                 WHERE sync_root_id = ?1
                   AND rel_path >= ?2
                   AND rel_path < ?3
                   AND item_type = 'file'
                 ORDER BY rel_path ASC
                 LIMIT ?4;",
            )?;
            let mut rows = stmt.query(params![sync_root_id, lower, upper, sample_limit as i64])?;
            while let Some(row) = rows.next()? {
                samples.push(row.get::<_, String>(0)?);
            }
        }
        Ok((
            file_count.max(0) as usize,
            total_bytes.max(0) as u64,
            samples,
        ))
    }

    /// Lists direct tracked children of a folder (`parent_box_id` / `parent_rel_path`),
    /// using `idx_tracked_items_parent_v3` + `idx_tracked_items_null_parent` without scanning
    /// unrelated rows in `sync_root_id`.
    pub fn list_direct_tracked_children(
        &self,
        sync_root_id: i64,
        parent_box_id: &str,
        parent_rel_path: &str,
    ) -> Result<Vec<TrackedItem>, DbError> {
        let trimmed = parent_rel_path.trim_matches('/');
        let conn = self.lock_conn();
        let mut out = Vec::new();
        {
            let mut stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at
                 FROM tracked_items
                 WHERE parent_box_id = ?1 AND sync_root_id = ?2;",
            )?;
            let mut rows = stmt.query(params![parent_box_id, sync_root_id])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_tracked_item(row)?);
            }
        }

        // Legacy fallback strictly on the sparse `WHERE parent_box_id IS NULL` partial index.
        if let Some((_, lower, upper)) = rel_path_prefix_bounds(trimmed) {
            let mut null_stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at
                 FROM tracked_items
                 WHERE sync_root_id = ?1
                   AND parent_box_id IS NULL
                   AND rel_path >= ?2
                   AND rel_path < ?3;",
            )?;
            let mut rows = null_stmt.query(params![sync_root_id, lower, upper])?;
            while let Some(row) = rows.next()? {
                let item = row_to_tracked_item(row)?;
                if let Some(rest) = item.rel_path.strip_prefix(trimmed) {
                    if let Some(child_tail) = rest.strip_prefix('/') {
                        if !child_tail.is_empty() && !child_tail.contains('/') {
                            out.push(item);
                        }
                    }
                }
            }
        } else {
            let mut null_stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at
                 FROM tracked_items
                 WHERE sync_root_id = ?1 AND parent_box_id IS NULL;",
            )?;
            let mut rows = null_stmt.query([sync_root_id])?;
            while let Some(row) = rows.next()? {
                let item = row_to_tracked_item(row)?;
                if !item.rel_path.contains('/') {
                    out.push(item);
                }
            }
        }

        out.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        Ok(out)
    }

    pub fn get_tracked_item_by_box_id(&self, box_id: &str) -> Result<Option<TrackedItem>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at
             FROM tracked_items
             WHERE box_id = ?1;",
        )?;
        let mut rows = stmt.query([box_id])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row_to_tracked_item(row)?))
        } else {
            Ok(None)
        }
    }

    pub fn get_tracked_item_by_rel_path(
        &self,
        sync_root_id: i64,
        rel_path: &str,
    ) -> Result<Option<TrackedItem>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at
             FROM tracked_items
             WHERE sync_root_id = ?1 AND rel_path = ?2;",
        )?;
        let mut rows = stmt.query(params![sync_root_id, rel_path])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row_to_tracked_item(row)?))
        } else {
            Ok(None)
        }
    }

    pub fn find_tracked_item_by_dev_ino(
        &self,
        sync_root_id: i64,
        dev: i64,
        ino: i64,
    ) -> Result<Option<TrackedItem>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at
             FROM tracked_items
             WHERE sync_root_id = ?1
               AND local_dev IS NOT NULL AND local_ino IS NOT NULL
               AND local_dev = ?2 AND local_ino = ?3
             LIMIT 1;",
        )?;
        let mut rows = stmt.query(params![sync_root_id, dev, ino])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row_to_tracked_item(row)?))
        } else {
            Ok(None)
        }
    }

    pub fn list_tracked_files_by_size(
        &self,
        sync_root_id: i64,
        size: i64,
    ) -> Result<Vec<TrackedItem>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at
             FROM tracked_items
             WHERE sync_root_id = ?1 AND size = ?2 AND item_type = 'file'
             ORDER BY rel_path ASC;",
        )?;
        let mut rows = stmt.query(params![sync_root_id, size])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_tracked_item(row)?);
        }
        Ok(out)
    }

    pub fn delete_tracked_item(&self, box_id: &str) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let changed = conn.execute("DELETE FROM tracked_items WHERE box_id = ?1;", [box_id])?;
        Ok(changed > 0)
    }

    /// Deletes a batch of `tracked_items` by `box_id` inside a single SQLite transaction.
    pub fn bulk_delete_tracked_items(&self, box_ids: &[String]) -> Result<usize, DbError> {
        if box_ids.is_empty() {
            return Ok(0);
        }
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        let mut removed = 0usize;
        {
            let mut stmt = tx.prepare_cached("DELETE FROM tracked_items WHERE box_id = ?1;")?;
            for box_id in box_ids {
                if stmt.execute([box_id])? > 0 {
                    removed += 1;
                }
            }
        }
        tx.commit()?;
        Ok(removed)
    }

    /// Deletes the tracked item at `rel_path_prefix` plus all tracked descendants, stale
    /// `rejected_uploads`, and `transfer_sessions` under it in one indexed SQLite transaction
    /// without loading descendant rows into Rust memory. Reclaims freed pages passively on large
    /// prefix deletions (`>= 1,000` rows).
    pub fn delete_tracked_items_by_prefix(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
    ) -> Result<usize, DbError> {
        let Some((trimmed, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix) else {
            return Ok(0);
        };
        let mut conn = self.lock_conn();
        let removed = {
            let tx = conn.transaction()?;
            let exact = tx.execute(
                "DELETE FROM tracked_items WHERE sync_root_id = ?1 AND rel_path = ?2;",
                params![sync_root_id, trimmed],
            )?;
            let desc = tx.execute(
                "DELETE FROM tracked_items WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3;",
                params![sync_root_id, lower, upper],
            )?;
            let _ = tx.execute(
                "DELETE FROM rejected_uploads WHERE sync_root_id = ?1 AND rel_path = ?2;",
                params![sync_root_id, trimmed],
            )?;
            let _ = tx.execute(
                "DELETE FROM rejected_uploads WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3;",
                params![sync_root_id, lower, upper],
            )?;
            let _ = tx.execute(
                "DELETE FROM transfer_sessions WHERE sync_root_id = ?1 AND rel_path = ?2;",
                params![sync_root_id, trimmed],
            )?;
            let _ = tx.execute(
                "DELETE FROM transfer_sessions WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3;",
                params![sync_root_id, lower, upper],
            )?;
            tx.commit()?;
            exact + desc
        };
        if removed >= 1_000 {
            let mut stmt = conn.prepare("PRAGMA incremental_vacuum;")?;
            let mut rows = stmt.query([])?;
            while rows.next()?.is_some() {}
        }
        Ok(removed)
    }

    /// Streams tracked files under `prefixes` (or the whole root when `prefixes` is empty or
    /// contains `""`) in bounded keyset batches (`<= 256` rows per SQLite lock), counting how many
    /// non-ignored tracked files are currently missing on disk and stopping as soon as `stop_at` is
    /// reached (`O(stop_at)` work, `O(1)` memory even on million-file roots).
    pub fn count_missing_non_ignored_tracked_files_capped(
        &self,
        sync_root_id: i64,
        root_dir: &Path,
        prefixes: &[String],
        base_ignore: &IgnoreFilter,
        stop_at: usize,
    ) -> Result<usize, DbError> {
        const BATCH_LIMIT: i64 = 256;
        if stop_at == 0 {
            return Ok(0);
        }

        let scan_whole_root =
            prefixes.is_empty() || prefixes.iter().any(|p| p.trim_matches('/').is_empty());
        let target_prefixes: Vec<String> = if scan_whole_root {
            vec![String::new()]
        } else {
            let mut cleaned: Vec<String> = prefixes
                .iter()
                .map(|p| p.trim_matches('/').replace('\\', "/"))
                .filter(|p| !p.is_empty())
                .collect();
            cleaned.sort();
            cleaned.dedup();
            let mut coalesced: Vec<String> = Vec::with_capacity(cleaned.len());
            for p in cleaned {
                let covered = coalesced.last().is_some_and(|prev| {
                    p == *prev || (p.starts_with(prev.as_str()) && p.as_bytes()[prev.len()] == b'/')
                });
                if !covered {
                    coalesced.push(p);
                }
            }
            coalesced
        };

        let mut missing_count = 0usize;
        let mut dir_ignore_cache: HashMap<String, IgnoreFilter> = HashMap::new();

        for pfx in target_prefixes {
            if missing_count >= stop_at {
                break;
            }
            let mut cursor: Option<String> = None;
            let mut checked_exact = pfx.is_empty();
            let range_bounds = if pfx.is_empty() {
                None
            } else {
                rel_path_prefix_bounds(&pfx)
            };

            loop {
                let batch: Vec<(String, String)> = {
                    let conn = self.lock_conn();
                    let mut rows_out = Vec::new();
                    if !checked_exact {
                        checked_exact = true;
                        let mut stmt = conn.prepare_cached(
                            "SELECT box_id, rel_path
                             FROM tracked_items
                             WHERE sync_root_id = ?1 AND item_type = 'file' AND rel_path = ?2;",
                        )?;
                        let mut q = stmt.query(params![sync_root_id, &pfx])?;
                        while let Some(r) = q.next()? {
                            rows_out.push((r.get::<_, String>(0)?, r.get::<_, String>(1)?));
                        }
                    }

                    if let Some((_, ref lower, ref upper)) = range_bounds {
                        if let Some(ref cur) = cursor {
                            let mut stmt = conn.prepare_cached(
                                "SELECT box_id, rel_path
                                 FROM tracked_items
                                 WHERE sync_root_id = ?1
                                   AND item_type = 'file'
                                   AND rel_path > ?2
                                   AND rel_path < ?3
                                 ORDER BY rel_path ASC
                                 LIMIT ?4;",
                            )?;
                            let mut q =
                                stmt.query(params![sync_root_id, cur, upper, BATCH_LIMIT])?;
                            while let Some(r) = q.next()? {
                                rows_out.push((r.get::<_, String>(0)?, r.get::<_, String>(1)?));
                            }
                        } else {
                            let mut stmt = conn.prepare_cached(
                                "SELECT box_id, rel_path
                                 FROM tracked_items
                                 WHERE sync_root_id = ?1
                                   AND item_type = 'file'
                                   AND rel_path >= ?2
                                   AND rel_path < ?3
                                 ORDER BY rel_path ASC
                                 LIMIT ?4;",
                            )?;
                            let mut q =
                                stmt.query(params![sync_root_id, lower, upper, BATCH_LIMIT])?;
                            while let Some(r) = q.next()? {
                                rows_out.push((r.get::<_, String>(0)?, r.get::<_, String>(1)?));
                            }
                        }
                    } else if let Some(ref cur) = cursor {
                        let mut stmt = conn.prepare_cached(
                            "SELECT box_id, rel_path
                             FROM tracked_items
                             WHERE sync_root_id = ?1
                               AND item_type = 'file'
                               AND rel_path > ?2
                             ORDER BY rel_path ASC
                             LIMIT ?3;",
                        )?;
                        let mut q = stmt.query(params![sync_root_id, cur, BATCH_LIMIT])?;
                        while let Some(r) = q.next()? {
                            rows_out.push((r.get::<_, String>(0)?, r.get::<_, String>(1)?));
                        }
                    } else {
                        let mut stmt = conn.prepare_cached(
                            "SELECT box_id, rel_path
                             FROM tracked_items
                             WHERE sync_root_id = ?1
                               AND item_type = 'file'
                             ORDER BY rel_path ASC
                             LIMIT ?2;",
                        )?;
                        let mut q = stmt.query(params![sync_root_id, BATCH_LIMIT])?;
                        while let Some(r) = q.next()? {
                            rows_out.push((r.get::<_, String>(0)?, r.get::<_, String>(1)?));
                        }
                    }
                    rows_out
                };

                if batch.is_empty() {
                    break;
                }
                let batch_len = batch.len();
                let next_cursor = batch.last().map(|(_, rp)| rp.clone());

                for (box_id, rel_path) in batch {
                    let parent_rel = rel_path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                    let eff_ignore: &IgnoreFilter = if parent_rel.is_empty() {
                        base_ignore
                    } else {
                        dir_ignore_cache
                            .entry(parent_rel.to_string())
                            .or_insert_with(|| {
                                let mut layered = base_ignore.clone();
                                let mut accum = String::new();
                                for seg in parent_rel.split('/').filter(|s| !s.is_empty()) {
                                    if !accum.is_empty() {
                                        accum.push('/');
                                    }
                                    accum.push_str(seg);
                                    if let Ok(content) = fs::read_to_string(to_os_fs_path(
                                        &root_dir.join(&accum).join(BOXIGNORE_FILENAME),
                                    )) {
                                        layered.add_boxignore_file(&accum, &content);
                                    }
                                }
                                layered
                            })
                    };
                    if eff_ignore.is_box_id_excluded(&box_id)
                        || eff_ignore.should_ignore_local(&rel_path, false)
                    {
                        continue;
                    }
                    if fs::symlink_metadata(to_os_fs_path(&root_dir.join(&rel_path))).is_err() {
                        missing_count += 1;
                        if missing_count >= stop_at {
                            return Ok(missing_count);
                        }
                    }
                }

                if (batch_len as i64) < BATCH_LIMIT {
                    break;
                }
                cursor = next_cursor;
            }
        }

        Ok(missing_count)
    }

    /// Atomically updates a moved/renamed folder row and rewrites the `rel_path` prefix of all
    /// tracked descendants, `rejected_uploads`, and `RelPath` `exclusion_rules` inside a single
    /// indexed SQLite transaction (`O(descendants)` in SQLite C engine, `0` per-row roundtrips).
    ///
    /// Uses 1-based Unicode character count (`chars().count() + 2`) for SQLite's UTF-8-aware
    /// `substr()` alongside byte-exact `[from/, from0)` range bounds on `(sync_root_id, rel_path)`.
    pub fn relocate_tracked_folder_subtree(
        &self,
        reloc: &FolderSubtreeRelocation<'_>,
    ) -> Result<usize, DbError> {
        let to_trimmed = reloc.to_rel_path.trim_matches('/');
        if to_trimmed.is_empty() {
            return Err(DbError::InvalidEnum(
                "relocate_tracked_folder_subtree target rel_path cannot be empty".to_string(),
            ));
        }

        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        let now = format_utc(Utc::now());

        let existing_rel: Option<String> = {
            let mut stmt = tx.prepare_cached(
                "SELECT rel_path FROM tracked_items WHERE box_id = ?1 AND sync_root_id = ?2;",
            )?;
            stmt.query_row(params![reloc.folder_box_id, reloc.sync_root_id], |r| {
                r.get(0)
            })
            .optional()?
        };
        let effective_from = existing_rel
            .as_deref()
            .unwrap_or(reloc.from_rel_path)
            .trim_matches('/')
            .to_string();

        // Update or insert the moved folder row itself.
        let folder_item = TrackedItem {
            box_id: reloc.folder_box_id.to_string(),
            sync_root_id: reloc.sync_root_id,
            parent_box_id: Some(reloc.new_parent_box_id.to_string()),
            item_type: ItemType::Folder,
            rel_path: to_trimmed.to_string(),
            name: reloc.new_name.to_string(),
            size: 0,
            sha1: None,
            etag: reloc.etag.map(str::to_string),
            remote_modified_at: reloc.remote_modified_at.map(str::to_string),
            local_mtime_ns: reloc.local_mtime_ns,
            local_dev: reloc.local_dev,
            local_ino: reloc.local_ino,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
        };
        upsert_tracked_item_conn(&tx, &folder_item)?;

        let mut total_updated = 1usize;
        if effective_from != to_trimmed {
            if let Some((from_trimmed, from_lower, from_upper)) =
                rel_path_prefix_bounds(&effective_from)
            {
                let to_slash = format!("{to_trimmed}/");
                // SQLite `substr(s, start)` uses 1-based Unicode character indexing (NOT UTF-8 bytes).
                let cut_char_idx = (from_trimmed.chars().count() + 2) as i64;

                let descendants_updated = {
                    let mut stmt = tx.prepare_cached(
                        "UPDATE tracked_items
                         SET rel_path = ?1 || substr(rel_path, ?2),
                             updated_at = ?3
                         WHERE sync_root_id = ?4
                           AND rel_path >= ?5
                           AND rel_path < ?6
                           AND box_id != ?7;",
                    )?;
                    stmt.execute(params![
                        to_slash,
                        cut_char_idx,
                        now,
                        reloc.sync_root_id,
                        from_lower,
                        from_upper,
                        reloc.folder_box_id,
                    ])?
                };
                total_updated += descendants_updated;

                // Keep any `rejected_uploads` rows under the moved folder aligned with the new prefix.
                {
                    let mut stmt = tx.prepare_cached(
                        "UPDATE OR REPLACE rejected_uploads
                         SET rel_path = CASE
                             WHEN rel_path = ?1 THEN ?2
                             ELSE ?3 || substr(rel_path, ?4)
                         END,
                             updated_at = ?5
                         WHERE sync_root_id = ?6
                           AND (rel_path = ?1 OR (rel_path >= ?7 AND rel_path < ?8));",
                    )?;
                    stmt.execute(params![
                        from_trimmed,
                        to_trimmed,
                        to_slash,
                        cut_char_idx,
                        now,
                        reloc.sync_root_id,
                        from_lower,
                        from_upper,
                    ])?;
                }

                // Keep any `RelPath` exclusion rules under the moved folder aligned as well.
                if let Some((_, to_lower, to_upper)) = rel_path_prefix_bounds(to_trimmed) {
                    let mut stmt = tx.prepare_cached(
                        "DELETE FROM exclusion_rules
                         WHERE sync_root_id = ?1
                           AND rule_type = 'rel_path'
                           AND (pattern = ?2 OR (pattern >= ?3 AND pattern < ?4))
                           AND NOT (pattern = ?5 OR (pattern >= ?6 AND pattern < ?7));",
                    )?;
                    stmt.execute(params![
                        reloc.sync_root_id,
                        to_trimmed,
                        to_lower,
                        to_upper,
                        from_trimmed,
                        from_lower,
                        from_upper,
                    ])?;
                }
                {
                    let mut stmt = tx.prepare_cached(
                        "UPDATE OR IGNORE exclusion_rules
                         SET pattern = CASE
                             WHEN pattern = ?1 THEN ?2
                             ELSE ?3 || substr(pattern, ?4)
                         END
                         WHERE sync_root_id = ?5
                           AND rule_type = 'rel_path'
                           AND (pattern = ?1 OR (pattern >= ?6 AND pattern < ?7));",
                    )?;
                    stmt.execute(params![
                        from_trimmed,
                        to_trimmed,
                        to_slash,
                        cut_char_idx,
                        reloc.sync_root_id,
                        from_lower,
                        from_upper,
                    ])?;
                }
            }
        }

        tx.commit()?;
        Ok(total_updated)
    }

    pub fn update_tracked_item_state(&self, box_id: &str, state: SyncState) -> Result<(), DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let changed = conn.execute(
            "UPDATE tracked_items SET sync_state = ?1, updated_at = ?2 WHERE box_id = ?3;",
            params![state.as_str(), now, box_id],
        )?;
        if changed == 0 {
            return Err(DbError::NotFound(format!("tracked_item {box_id}")));
        }
        Ok(())
    }

    pub fn list_tracked_items_by_state(
        &self,
        sync_root_id: i64,
        state: SyncState,
    ) -> Result<Vec<TrackedItem>, DbError> {
        let conn = self.lock_conn();
        let sql = if state == SyncState::Synced {
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at
             FROM tracked_items
             WHERE sync_root_id = ?1 AND sync_state = ?2
             ORDER BY rel_path ASC;"
        } else {
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at
             FROM tracked_items
             WHERE sync_state IN ('pending_upload', 'pending_download', 'conflict_pending_user', 'error')
               AND sync_state = ?2
               AND +sync_root_id = ?1
             ORDER BY rel_path ASC;"
        };
        let mut stmt = conn.prepare_cached(sql)?;
        let mut rows = stmt.query(params![sync_root_id, state.as_str()])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_tracked_item(row)?);
        }
        Ok(out)
    }

    pub fn count_tracked_items_by_state(&self, state: SyncState) -> Result<i64, DbError> {
        let conn = self.lock_conn();
        if state == SyncState::Synced {
            let total: i64 = conn.query_row(
                "SELECT COALESCE(SUM(item_count), 0) FROM tracked_root_counts;",
                [],
                |r| r.get(0),
            )?;
            let non_synced: i64 = conn.query_row(
                "SELECT COUNT(*) FROM tracked_items
                 WHERE sync_state IN ('pending_upload', 'pending_download', 'conflict_pending_user', 'error');",
                [],
                |r| r.get(0),
            )?;
            return Ok((total - non_synced).max(0));
        }
        Ok(conn.query_row(
            "SELECT COUNT(*) FROM tracked_items
             WHERE sync_state IN ('pending_upload', 'pending_download', 'conflict_pending_user', 'error')
               AND sync_state = ?1;",
            [state.as_str()],
            |r| r.get(0),
        )?)
    }

    pub fn list_all_tracked_items_by_state(
        &self,
        state: SyncState,
    ) -> Result<Vec<TrackedItem>, DbError> {
        let conn = self.lock_conn();
        let sql = if state == SyncState::Synced {
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at
             FROM tracked_items
             WHERE sync_state = ?1
             ORDER BY sync_root_id ASC, rel_path ASC;"
        } else {
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at
             FROM tracked_items
             WHERE sync_state IN ('pending_upload', 'pending_download', 'conflict_pending_user', 'error')
               AND sync_state = ?1
             ORDER BY sync_root_id ASC, rel_path ASC;"
        };
        let mut stmt = conn.prepare_cached(sql)?;
        let mut rows = stmt.query([state.as_str()])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_tracked_item(row)?);
        }
        Ok(out)
    }

    // --- transfer_sessions ---

    pub fn upsert_transfer_session(&self, session: &TransferSession) -> Result<(), DbError> {
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO transfer_sessions (
                session_id, sync_root_id, box_item_id, rel_path, direction,
                local_temp_path, total_size, part_size, completed_parts_json,
                etag, expires_at, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(session_id) DO UPDATE SET
                sync_root_id = excluded.sync_root_id,
                box_item_id = excluded.box_item_id,
                rel_path = excluded.rel_path,
                direction = excluded.direction,
                local_temp_path = excluded.local_temp_path,
                total_size = excluded.total_size,
                part_size = excluded.part_size,
                completed_parts_json = excluded.completed_parts_json,
                etag = excluded.etag,
                expires_at = excluded.expires_at,
                updated_at = excluded.updated_at;",
            params![
                session.session_id,
                session.sync_root_id,
                session.box_item_id,
                session.rel_path,
                session.direction.as_str(),
                session.local_temp_path,
                session.total_size,
                session.part_size,
                session.completed_parts_json,
                session.etag,
                session.expires_at,
                session.created_at,
                session.updated_at,
            ],
        )?;
        Ok(())
    }

    /// Lists `local_temp_path` entries for transfer sessions that are NOT expired as of `now`.
    pub fn list_active_temp_paths(&self, now: DateTime<Utc>) -> Result<Vec<String>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT local_temp_path, expires_at
             FROM transfer_sessions
             WHERE local_temp_path IS NOT NULL;",
        )?;
        let mut rows = stmt.query([])?;
        let mut paths = Vec::new();
        while let Some(row) = rows.next()? {
            let temp_path: String = row.get(0)?;
            let expires_raw: String = row.get(1)?;
            let is_active = DateTime::parse_from_rfc3339(&expires_raw)
                .map(|dt| dt.with_timezone(&Utc) > now)
                .unwrap_or(false);
            if is_active {
                paths.push(temp_path);
            }
        }
        Ok(paths)
    }

    /// Lists transfer sessions (upload or download) whose `expires_at > now`, newest first.
    pub fn list_active_transfer_sessions(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Vec<TransferSession>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT session_id, sync_root_id, box_item_id, rel_path, direction,
                    local_temp_path, total_size, part_size, completed_parts_json,
                    etag, expires_at, created_at, updated_at
             FROM transfer_sessions
             ORDER BY updated_at DESC;",
        )?;
        let mut rows = stmt.query([])?;
        let mut active = Vec::new();
        while let Some(row) = rows.next()? {
            let session = row_to_transfer_session(row)?;
            let is_active = DateTime::parse_from_rfc3339(&session.expires_at)
                .map(|dt| dt.with_timezone(&Utc) > now)
                .unwrap_or(false);
            if is_active {
                active.push(session);
            }
        }
        Ok(active)
    }

    /// Lists upload sessions whose `expires_at <= now`.
    pub fn list_expired_upload_sessions(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Vec<TransferSession>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT session_id, sync_root_id, box_item_id, rel_path, direction,
                    local_temp_path, total_size, part_size, completed_parts_json,
                    etag, expires_at, created_at, updated_at
             FROM transfer_sessions
             WHERE direction = 'upload'
             ORDER BY expires_at ASC;",
        )?;
        let mut rows = stmt.query([])?;
        let mut expired = Vec::new();
        while let Some(row) = rows.next()? {
            let session = row_to_transfer_session(row)?;
            let is_expired = DateTime::parse_from_rfc3339(&session.expires_at)
                .map(|dt| dt.with_timezone(&Utc) <= now)
                .unwrap_or(true);
            if is_expired {
                expired.push(session);
            }
        }
        Ok(expired)
    }

    pub fn delete_transfer_session(&self, session_id: &str) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let changed = conn.execute(
            "DELETE FROM transfer_sessions WHERE session_id = ?1;",
            [session_id],
        )?;
        Ok(changed > 0)
    }

    pub fn get_transfer_session(
        &self,
        session_id: &str,
    ) -> Result<Option<TransferSession>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT session_id, sync_root_id, box_item_id, rel_path, direction,
                    local_temp_path, total_size, part_size, completed_parts_json,
                    etag, expires_at, created_at, updated_at
             FROM transfer_sessions
             WHERE session_id = ?1;",
        )?;
        let mut rows = stmt.query([session_id])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row_to_transfer_session(row)?))
        } else {
            Ok(None)
        }
    }

    pub fn find_active_transfer_session(
        &self,
        sync_root_id: i64,
        rel_path: &str,
        direction: TransferDirection,
        now: DateTime<Utc>,
    ) -> Result<Option<TransferSession>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT session_id, sync_root_id, box_item_id, rel_path, direction,
                    local_temp_path, total_size, part_size, completed_parts_json,
                    etag, expires_at, created_at, updated_at
             FROM transfer_sessions
             WHERE sync_root_id = ?1 AND rel_path = ?2 AND direction = ?3
             ORDER BY updated_at DESC;",
        )?;
        let mut rows = stmt.query(params![sync_root_id, rel_path, direction.as_str()])?;
        while let Some(row) = rows.next()? {
            let session = row_to_transfer_session(row)?;
            let is_active = DateTime::parse_from_rfc3339(&session.expires_at)
                .map(|dt| dt.with_timezone(&Utc) > now)
                .unwrap_or(false);
            if is_active {
                return Ok(Some(session));
            }
        }
        Ok(None)
    }

    /// Returns `true` if any non-expired `transfer_sessions` row exists at `rel_path_prefix`
    /// or inside `rel_path_prefix/...` for `sync_root_id`.
    pub fn has_active_transfer_sessions_by_prefix(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let mut out = Vec::new();
        if let Some((trimmed, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix) {
            {
                let mut stmt = conn.prepare_cached(
                    "SELECT expires_at
                     FROM transfer_sessions
                     WHERE sync_root_id = ?1 AND rel_path = ?2;",
                )?;
                let mut rows = stmt.query(params![sync_root_id, trimmed])?;
                while let Some(row) = rows.next()? {
                    out.push(row.get::<_, String>(0)?);
                }
            }
            {
                let mut stmt = conn.prepare_cached(
                    "SELECT expires_at
                     FROM transfer_sessions
                     WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3;",
                )?;
                let mut rows = stmt.query(params![sync_root_id, lower, upper])?;
                while let Some(row) = rows.next()? {
                    out.push(row.get::<_, String>(0)?);
                }
            }
        } else {
            let mut stmt = conn.prepare_cached(
                "SELECT expires_at FROM transfer_sessions WHERE sync_root_id = ?1;",
            )?;
            let mut rows = stmt.query([sync_root_id])?;
            while let Some(row) = rows.next()? {
                out.push(row.get::<_, String>(0)?);
            }
        }
        Ok(out.into_iter().any(|raw| {
            DateTime::parse_from_rfc3339(&raw)
                .map(|dt| dt.with_timezone(&Utc) > now)
                .unwrap_or(false)
        }))
    }

    // --- activity_log ---

    pub fn log_activity(&self, entry: &NewActivityEntry) -> Result<i64, DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        conn.execute(
            "INSERT INTO activity_log (
                created_at, level, category, sync_root_id, box_id, rel_path, message, details_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);",
            params![
                now,
                entry.level.as_str(),
                entry.category,
                entry.sync_root_id,
                entry.box_id,
                entry.rel_path,
                entry.message,
                entry.details_json,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn activity_log_count(&self) -> Result<i64, DbError> {
        let conn = self.lock_conn();
        Ok(conn.query_row("SELECT COUNT(*) FROM activity_log;", [], |r| r.get(0))?)
    }

    pub fn recent_activity(&self, limit: usize) -> Result<Vec<ActivityEntry>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT id, created_at, level, category, sync_root_id, box_id, rel_path, message, details_json
             FROM activity_log
             ORDER BY id DESC
             LIMIT ?1;",
        )?;
        let mut rows = stmt.query([limit as i64])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let level_str: String = row.get(2)?;
            out.push(ActivityEntry {
                id: row.get(0)?,
                created_at: row.get(1)?,
                level: ActivityLevel::parse(&level_str)?,
                category: row.get(3)?,
                sync_root_id: row.get(4)?,
                box_id: row.get(5)?,
                rel_path: row.get(6)?,
                message: row.get(7)?,
                details_json: row.get(8)?,
            });
        }
        Ok(out)
    }

    /// Lists the most recent `activity_log` entries whose `category` matches any element of
    /// `categories`, ordered newest-first (`id DESC`).
    pub fn recent_activity_by_categories(
        &self,
        categories: &[&str],
        limit: usize,
    ) -> Result<Vec<ActivityEntry>, DbError> {
        if categories.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.lock_conn();
        let placeholders = (1..=categories.len())
            .map(|i| format!("?{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let limit_idx = categories.len() + 1;
        let sql = format!(
            "SELECT id, created_at, level, category, sync_root_id, box_id, rel_path, message, details_json
             FROM activity_log
             WHERE category IN ({placeholders})
             ORDER BY id DESC
             LIMIT ?{limit_idx};"
        );
        let mut stmt = conn.prepare(&sql)?;
        let mut dyn_params: Vec<rusqlite::types::Value> = categories
            .iter()
            .map(|c| rusqlite::types::Value::Text((*c).to_string()))
            .collect();
        dyn_params.push(rusqlite::types::Value::Integer(limit as i64));
        let mut rows = stmt.query(rusqlite::params_from_iter(dyn_params))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let level_str: String = row.get(2)?;
            out.push(ActivityEntry {
                id: row.get(0)?,
                created_at: row.get(1)?,
                level: ActivityLevel::parse(&level_str)?,
                category: row.get(3)?,
                sync_root_id: row.get(4)?,
                box_id: row.get(5)?,
                rel_path: row.get(6)?,
                message: row.get(7)?,
                details_json: row.get(8)?,
            });
        }
        Ok(out)
    }

    pub fn prune_activity_log(&self, max_rows: usize) -> Result<usize, DbError> {
        let conn = self.lock_conn();
        let deleted = conn.execute(
            "DELETE FROM activity_log
             WHERE id IN (
                 SELECT id FROM activity_log
                 ORDER BY id DESC
                 LIMIT -1 OFFSET ?1
             );",
            [max_rows as i64],
        )?;
        Ok(deleted)
    }

    // --- rejected_uploads ---

    pub fn upsert_rejected_upload(
        &self,
        entry: &NewRejectedUpload,
    ) -> Result<RejectedUpload, DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let signature =
            format_rejection_signature(entry.item_type, entry.size, entry.mtime_ns, entry.reason);
        conn.execute(
            "INSERT INTO rejected_uploads (
                sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                signature, message, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)
             ON CONFLICT(sync_root_id, rel_path) DO UPDATE SET
                item_type = excluded.item_type,
                size = excluded.size,
                mtime_ns = excluded.mtime_ns,
                reason = excluded.reason,
                signature = excluded.signature,
                message = excluded.message,
                updated_at = excluded.updated_at;",
            params![
                entry.sync_root_id,
                entry.rel_path,
                entry.item_type.as_str(),
                entry.size as i64,
                entry.mtime_ns,
                entry.reason.as_str(),
                signature,
                entry.message,
                now,
            ],
        )?;
        conn.query_row(
            "SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                    signature, message, created_at, updated_at
             FROM rejected_uploads
             WHERE sync_root_id = ?1 AND rel_path = ?2;",
            params![entry.sync_root_id, entry.rel_path],
            |row| Ok(row_to_rejected_upload(row)),
        )?
    }

    /// Upserts a batch of `rejected_uploads` inside a single SQLite transaction.
    pub fn bulk_upsert_rejected_uploads(
        &self,
        entries: &[NewRejectedUpload],
    ) -> Result<(), DbError> {
        if entries.is_empty() {
            return Ok(());
        }
        let now = format_utc(Utc::now());
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO rejected_uploads (
                    sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                    signature, message, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)
                 ON CONFLICT(sync_root_id, rel_path) DO UPDATE SET
                    item_type = excluded.item_type,
                    size = excluded.size,
                    mtime_ns = excluded.mtime_ns,
                    reason = excluded.reason,
                    signature = excluded.signature,
                    message = excluded.message,
                    updated_at = excluded.updated_at;",
            )?;
            for entry in entries {
                let signature = format_rejection_signature(
                    entry.item_type,
                    entry.size,
                    entry.mtime_ns,
                    entry.reason,
                );
                stmt.execute(params![
                    entry.sync_root_id,
                    entry.rel_path,
                    entry.item_type.as_str(),
                    entry.size as i64,
                    entry.mtime_ns,
                    entry.reason.as_str(),
                    signature,
                    entry.message,
                    now,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Deletes a batch of `rejected_uploads` for `sync_root_id` inside a single SQLite transaction.
    pub fn bulk_delete_rejected_uploads(
        &self,
        sync_root_id: i64,
        rel_paths: &[String],
    ) -> Result<usize, DbError> {
        if rel_paths.is_empty() {
            return Ok(0);
        }
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        let mut removed = 0usize;
        {
            let mut stmt = tx.prepare_cached(
                "DELETE FROM rejected_uploads WHERE sync_root_id = ?1 AND rel_path = ?2;",
            )?;
            for rel_path in rel_paths {
                if stmt.execute(params![sync_root_id, rel_path])? > 0 {
                    removed += 1;
                }
            }
        }
        tx.commit()?;
        Ok(removed)
    }

    pub fn get_rejected_upload(
        &self,
        sync_root_id: i64,
        rel_path: &str,
    ) -> Result<Option<RejectedUpload>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                    signature, message, created_at, updated_at
             FROM rejected_uploads
             WHERE sync_root_id = ?1 AND rel_path = ?2;",
        )?;
        let mut rows = stmt.query(params![sync_root_id, rel_path])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row_to_rejected_upload(row)?))
        } else {
            Ok(None)
        }
    }

    pub fn list_rejected_uploads_for_root(
        &self,
        sync_root_id: i64,
    ) -> Result<Vec<RejectedUpload>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                    signature, message, created_at, updated_at
             FROM rejected_uploads
             WHERE sync_root_id = ?1
             ORDER BY rel_path ASC;",
        )?;
        let mut rows = stmt.query([sync_root_id])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_rejected_upload(row)?);
        }
        Ok(out)
    }

    pub fn list_rejected_uploads_by_prefix(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
    ) -> Result<Vec<RejectedUpload>, DbError> {
        let Some((trimmed, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix) else {
            return self.list_rejected_uploads_for_root(sync_root_id);
        };
        let conn = self.lock_conn();
        let mut out = Vec::new();
        {
            let mut exact_stmt = conn.prepare_cached(
                "SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                        signature, message, created_at, updated_at
                 FROM rejected_uploads
                 WHERE sync_root_id = ?1 AND rel_path = ?2;",
            )?;
            let mut rows = exact_stmt.query(params![sync_root_id, trimmed])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_rejected_upload(row)?);
            }
        }
        {
            let mut range_stmt = conn.prepare_cached(
                "SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                        signature, message, created_at, updated_at
                 FROM rejected_uploads
                 WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3
                 ORDER BY rel_path ASC;",
            )?;
            let mut rows = range_stmt.query(params![sync_root_id, lower, upper])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_rejected_upload(row)?);
            }
        }
        Ok(out)
    }

    pub fn list_all_rejected_uploads(&self) -> Result<Vec<RejectedUpload>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                    signature, message, created_at, updated_at
             FROM rejected_uploads
             ORDER BY updated_at DESC, id DESC;",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_rejected_upload(row)?);
        }
        Ok(out)
    }

    pub fn list_recent_rejected_uploads(
        &self,
        limit: usize,
    ) -> Result<Vec<RejectedUpload>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                    signature, message, created_at, updated_at
             FROM rejected_uploads
             ORDER BY updated_at DESC, id DESC
             LIMIT ?1;",
        )?;
        let mut rows = stmt.query([limit as i64])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_rejected_upload(row)?);
        }
        Ok(out)
    }

    pub fn count_rejected_uploads(&self) -> Result<i64, DbError> {
        let conn = self.lock_conn();
        Ok(conn.query_row("SELECT COUNT(*) FROM rejected_uploads;", [], |r| r.get(0))?)
    }

    /// Returns path-free counts of `rejected_uploads` grouped by `reason` (e.g. `invalid_name`,
    /// `file_size_limit`, `case_collision`) for sanitized status & diagnostics displays.
    pub fn count_rejected_uploads_by_reason(
        &self,
    ) -> Result<std::collections::BTreeMap<String, usize>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT reason, COUNT(*) FROM rejected_uploads GROUP BY reason ORDER BY reason ASC;",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = std::collections::BTreeMap::new();
        while let Some(row) = rows.next()? {
            let reason: String = row.get(0)?;
            let count: i64 = row.get(1)?;
            if count > 0 {
                out.insert(reason, count as usize);
            }
        }
        Ok(out)
    }

    /// Returns `true` if `sync_root_id` has at least one row in `rejected_uploads` (`O(1)` indexed probe).
    pub fn has_rejected_uploads_for_root(&self, sync_root_id: i64) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let mut stmt =
            conn.prepare_cached("SELECT 1 FROM rejected_uploads WHERE sync_root_id = ?1 LIMIT 1;")?;
        let mut rows = stmt.query([sync_root_id])?;
        Ok(rows.next()?.is_some())
    }

    pub fn delete_rejected_upload(
        &self,
        sync_root_id: i64,
        rel_path: &str,
    ) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let changed = conn.execute(
            "DELETE FROM rejected_uploads WHERE sync_root_id = ?1 AND rel_path = ?2;",
            params![sync_root_id, rel_path],
        )?;
        Ok(changed > 0)
    }

    pub fn clear_rejected_uploads_for_root(&self, sync_root_id: i64) -> Result<usize, DbError> {
        let conn = self.lock_conn();
        let changed = conn.execute(
            "DELETE FROM rejected_uploads WHERE sync_root_id = ?1;",
            [sync_root_id],
        )?;
        Ok(changed)
    }

    // --- deselect & incremental vacuum ---

    /// Removes an entire sync root (and cascades its `tracked_items`, `exclusion_rules`,
    /// `transfer_sessions`) then executes `PRAGMA incremental_vacuum` + `wal_checkpoint(TRUNCATE)`.
    pub fn deselect_sync_root(&self, sync_root_id: i64) -> Result<DeselectReport, DbError> {
        let mut conn = self.lock_conn();
        let (deleted_items, deleted_sessions) = {
            let tx = conn.transaction()?;
            let items: usize = tx.query_row(
                "SELECT COUNT(*) FROM tracked_items WHERE sync_root_id = ?1;",
                [sync_root_id],
                |r| r.get::<_, i64>(0).map(|v| v as usize),
            )?;
            let sessions: usize = tx.query_row(
                "SELECT COUNT(*) FROM transfer_sessions WHERE sync_root_id = ?1;",
                [sync_root_id],
                |r| r.get::<_, i64>(0).map(|v| v as usize),
            )?;

            let removed = tx.execute("DELETE FROM sync_roots WHERE id = ?1;", [sync_root_id])?;
            if removed == 0 {
                return Err(DbError::NotFound(format!("sync_root {sync_root_id}")));
            }
            tx.execute(
                "DELETE FROM meta WHERE key IN (?1, ?2, ?3);",
                params![
                    format!("root_scan_priority:{sync_root_id}"),
                    format!("backup_scan_checkpoint:{sync_root_id}"),
                    format!("backup_delete_policy:{sync_root_id}"),
                ],
            )?;
            let cb_belongs_to_root = tx
                .query_row(
                    "SELECT value FROM meta WHERE key = 'last_circuit_breaker_report';",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
                .and_then(|v| v.get("sync_root_id").and_then(|id| id.as_i64()))
                == Some(sync_root_id);
            if cb_belongs_to_root {
                let _ = tx.execute(
                    "DELETE FROM meta WHERE key = 'last_circuit_breaker_report';",
                    [],
                )?;
            }
            tx.commit()?;
            (items, sessions)
        };

        let freed_pages_before_vacuum: i64 =
            conn.query_row("PRAGMA freelist_count;", [], |r| r.get(0))?;
        let reclaimed_pages = reclaim_space_conn(&conn)?;

        Ok(DeselectReport {
            deleted_items,
            deleted_sessions,
            freed_pages_before_vacuum,
            reclaimed_pages,
        })
    }

    /// Removes all tracked items and transfer sessions under `rel_path_prefix` for a sync root,
    /// then runs `PRAGMA incremental_vacuum` + passive WAL checkpoint (avoiding full-DB blocking
    /// `TRUNCATE` fsync stalls on rapid multi-folder clicks while still freeing SQLite pages).
    pub fn deselect_subtree(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
    ) -> Result<DeselectReport, DbError> {
        let mut conn = self.lock_conn();
        let (deleted_items, deleted_sessions) = {
            let tx = conn.transaction()?;
            if let Some((trimmed, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix) {
                let mut del_items = tx.execute(
                    "DELETE FROM tracked_items WHERE sync_root_id = ?1 AND rel_path = ?2;",
                    params![sync_root_id, trimmed],
                )?;
                del_items += tx.execute(
                    "DELETE FROM tracked_items
                     WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3;",
                    params![sync_root_id, lower, upper],
                )?;

                let mut del_sessions = tx.execute(
                    "DELETE FROM transfer_sessions WHERE sync_root_id = ?1 AND rel_path = ?2;",
                    params![sync_root_id, trimmed],
                )?;
                del_sessions += tx.execute(
                    "DELETE FROM transfer_sessions
                     WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3;",
                    params![sync_root_id, lower, upper],
                )?;

                tx.execute(
                    "DELETE FROM rejected_uploads WHERE sync_root_id = ?1 AND rel_path = ?2;",
                    params![sync_root_id, trimmed],
                )?;
                tx.execute(
                    "DELETE FROM rejected_uploads
                     WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3;",
                    params![sync_root_id, lower, upper],
                )?;

                tx.execute(
                    "DELETE FROM pinned_items WHERE sync_root_id = ?1 AND rel_path = ?2;",
                    params![sync_root_id, trimmed],
                )?;
                tx.execute(
                    "DELETE FROM pinned_items
                     WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3;",
                    params![sync_root_id, lower, upper],
                )?;

                tx.execute(
                    "DELETE FROM dirty_staging_files WHERE sync_root_id = ?1 AND rel_path = ?2;",
                    params![sync_root_id, trimmed],
                )?;
                tx.execute(
                    "DELETE FROM dirty_staging_files
                     WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3;",
                    params![sync_root_id, lower, upper],
                )?;

                tx.commit()?;
                (del_items, del_sessions)
            } else {
                let del_items = tx.execute(
                    "DELETE FROM tracked_items WHERE sync_root_id = ?1;",
                    [sync_root_id],
                )?;
                let del_sessions = tx.execute(
                    "DELETE FROM transfer_sessions WHERE sync_root_id = ?1;",
                    [sync_root_id],
                )?;
                tx.execute(
                    "DELETE FROM rejected_uploads WHERE sync_root_id = ?1;",
                    [sync_root_id],
                )?;
                tx.execute(
                    "DELETE FROM pinned_items WHERE sync_root_id = ?1;",
                    [sync_root_id],
                )?;
                tx.execute(
                    "DELETE FROM dirty_staging_files WHERE sync_root_id = ?1;",
                    [sync_root_id],
                )?;
                tx.commit()?;
                (del_items, del_sessions)
            }
        };

        let freed_pages_before_vacuum: i64 =
            conn.query_row("PRAGMA freelist_count;", [], |r| r.get(0))?;
        let reclaimed_pages =
            if deleted_items > 0 || deleted_sessions > 0 || freed_pages_before_vacuum > 0 {
                reclaim_space_conn(&conn)?
            } else {
                0
            };

        Ok(DeselectReport {
            deleted_items,
            deleted_sessions,
            freed_pages_before_vacuum,
            reclaimed_pages,
        })
    }

    /// Clears all `tracked_items`, `transfer_sessions`, and `rejected_uploads` for `sync_root_id`
    /// while keeping the `sync_roots` row and `exclusion_rules` intact, then runs
    /// `PRAGMA incremental_vacuum` + `wal_checkpoint(TRUNCATE)`.
    pub fn clear_tracked_and_sessions_for_root(
        &self,
        sync_root_id: i64,
    ) -> Result<DeselectReport, DbError> {
        let mut conn = self.lock_conn();
        let (deleted_items, deleted_sessions) = {
            let tx = conn.transaction()?;
            let deleted_items = tx.execute(
                "DELETE FROM tracked_items WHERE sync_root_id = ?1;",
                [sync_root_id],
            )?;
            let deleted_sessions = tx.execute(
                "DELETE FROM transfer_sessions WHERE sync_root_id = ?1;",
                [sync_root_id],
            )?;
            tx.execute(
                "DELETE FROM rejected_uploads WHERE sync_root_id = ?1;",
                [sync_root_id],
            )?;
            tx.commit()?;
            (deleted_items, deleted_sessions)
        };

        let freed_pages_before_vacuum: i64 =
            conn.query_row("PRAGMA freelist_count;", [], |r| r.get(0))?;
        let reclaimed_pages = reclaim_space_conn(&conn)?;

        Ok(DeselectReport {
            deleted_items,
            deleted_sessions,
            freed_pages_before_vacuum,
            reclaimed_pages,
        })
    }

    // --- hydration settings (meta) ---

    /// Returns an explicitly configured custom hydration cache directory, or `None` when using
    /// the portable-safe default `<state_root>/hydration-cache/`.
    pub fn custom_hydration_cache_dir(&self) -> Result<Option<PathBuf>, DbError> {
        Ok(self
            .get_meta("hydration_cache_dir")?
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from))
    }

    /// Loads active [`HydrationSettings`], falling back to portable-safe `<state_root>/hydration-cache/`
    /// and standard defaults when unset.
    pub fn load_hydration_settings(&self, paths: &AppPaths) -> Result<HydrationSettings, DbError> {
        let cache_dir = self
            .custom_hydration_cache_dir()?
            .unwrap_or_else(|| paths.default_hydration_cache_dir());
        let max_cache_bytes = self
            .get_meta("hydration_max_cache_bytes")?
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_HYDRATION_MAX_CACHE_BYTES);
        let idle_evict_secs = self
            .get_meta("hydration_idle_evict_secs")?
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_HYDRATION_IDLE_EVICT_SECS);
        let thumbnailer_guard_bytes = self
            .get_meta("hydration_thumbnailer_guard_bytes")?
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_THUMBNAILER_GUARD_BYTES);

        Ok(HydrationSettings {
            cache_dir,
            max_cache_bytes,
            idle_evict_secs,
            thumbnailer_guard_bytes,
        })
    }

    /// Persists [`HydrationSettings`] in `meta`. When `settings.cache_dir` matches the default
    /// `<state_root>/hydration-cache/`, `hydration_cache_dir` is cleared from `meta` so portable
    /// `.AppImage.home` directories remain relocatable across folders/drives.
    pub fn save_hydration_settings(
        &self,
        paths: &AppPaths,
        settings: &HydrationSettings,
    ) -> Result<(), DbError> {
        if settings.max_cache_bytes == 0 {
            return Err(DbError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "max_cache_bytes must be greater than 0",
            )));
        }
        let default_dir = normalize_db_path(&paths.default_hydration_cache_dir());
        let chosen_dir = normalize_db_path(&settings.cache_dir);
        if chosen_dir == default_dir {
            let _ = self.delete_meta("hydration_cache_dir")?;
        } else {
            self.set_meta("hydration_cache_dir", &settings.cache_dir.to_string_lossy())?;
        }
        self.set_meta(
            "hydration_max_cache_bytes",
            &settings.max_cache_bytes.to_string(),
        )?;
        self.set_meta(
            "hydration_idle_evict_secs",
            &settings.idle_evict_secs.to_string(),
        )?;
        self.set_meta(
            "hydration_thumbnailer_guard_bytes",
            &settings.thumbnailer_guard_bytes.to_string(),
        )?;
        Ok(())
    }

    // --- pinned_items ---

    pub fn upsert_pinned_item(&self, entry: &NewPinnedItem) -> Result<PinnedItem, DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let norm_rel = entry.rel_path.trim_matches('/');
        conn.execute(
            "INSERT INTO pinned_items (
                sync_root_id, box_id, item_type, rel_path, pinned_path,
                expected_size, expected_sha1, expected_etag, hydrated, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)
             ON CONFLICT(sync_root_id, box_id) DO UPDATE SET
                item_type = excluded.item_type,
                rel_path = excluded.rel_path,
                pinned_path = excluded.pinned_path,
                expected_size = excluded.expected_size,
                expected_sha1 = excluded.expected_sha1,
                expected_etag = excluded.expected_etag,
                hydrated = excluded.hydrated,
                updated_at = excluded.updated_at;",
            params![
                entry.sync_root_id,
                entry.box_id,
                entry.item_type.as_str(),
                norm_rel,
                entry.pinned_path,
                entry.expected_size.map(|v| v as i64),
                entry.expected_sha1,
                entry.expected_etag,
                if entry.hydrated { 1 } else { 0 },
                now,
            ],
        )?;
        conn.query_row(
            "SELECT id, sync_root_id, box_id, item_type, rel_path, pinned_path,
                    expected_size, expected_sha1, expected_etag, hydrated, created_at, updated_at
             FROM pinned_items
             WHERE sync_root_id = ?1 AND box_id = ?2;",
            params![entry.sync_root_id, entry.box_id],
            |row| Ok(row_to_pinned_item(row)),
        )?
    }

    pub fn get_pinned_item_by_box_id(
        &self,
        sync_root_id: i64,
        box_id: &str,
    ) -> Result<Option<PinnedItem>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT id, sync_root_id, box_id, item_type, rel_path, pinned_path,
                    expected_size, expected_sha1, expected_etag, hydrated, created_at, updated_at
             FROM pinned_items
             WHERE sync_root_id = ?1 AND box_id = ?2;",
        )?;
        let mut rows = stmt.query(params![sync_root_id, box_id])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row_to_pinned_item(row)?))
        } else {
            Ok(None)
        }
    }

    pub fn get_pinned_item_by_rel_path(
        &self,
        sync_root_id: i64,
        rel_path: &str,
    ) -> Result<Option<PinnedItem>, DbError> {
        let norm_rel = rel_path.trim_matches('/');
        let conn = self.lock_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT id, sync_root_id, box_id, item_type, rel_path, pinned_path,
                    expected_size, expected_sha1, expected_etag, hydrated, created_at, updated_at
             FROM pinned_items
             WHERE sync_root_id = ?1 AND rel_path = ?2
             ORDER BY id ASC
             LIMIT 1;",
        )?;
        let mut rows = stmt.query(params![sync_root_id, norm_rel])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row_to_pinned_item(row)?))
        } else {
            Ok(None)
        }
    }

    pub fn list_pinned_items_for_root(
        &self,
        sync_root_id: i64,
    ) -> Result<Vec<PinnedItem>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT id, sync_root_id, box_id, item_type, rel_path, pinned_path,
                    expected_size, expected_sha1, expected_etag, hydrated, created_at, updated_at
             FROM pinned_items
             WHERE sync_root_id = ?1
             ORDER BY rel_path ASC, id ASC;",
        )?;
        let mut rows = stmt.query([sync_root_id])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_pinned_item(row)?);
        }
        Ok(out)
    }

    pub fn list_all_pinned_items(&self) -> Result<Vec<PinnedItem>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT id, sync_root_id, box_id, item_type, rel_path, pinned_path,
                    expected_size, expected_sha1, expected_etag, hydrated, created_at, updated_at
             FROM pinned_items
             ORDER BY sync_root_id ASC, rel_path ASC, id ASC;",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_pinned_item(row)?);
        }
        Ok(out)
    }

    pub fn count_pinned_items(&self) -> Result<i64, DbError> {
        let conn = self.lock_conn();
        Ok(conn.query_row("SELECT COUNT(*) FROM pinned_items;", [], |r| r.get(0))?)
    }

    /// Returns `true` when the item is directly pinned (by `box_id` or `rel_path`) OR lies inside
    /// any pinned ancestor folder (`PinnedOffline` subtree override) for `sync_root_id`.
    pub fn is_item_pinned(
        &self,
        sync_root_id: i64,
        box_id: Option<&str>,
        rel_path: &str,
    ) -> Result<bool, DbError> {
        let norm_rel = rel_path.trim_matches('/');
        let conn = self.lock_conn();

        if let Some(bid) = box_id.filter(|s| !s.is_empty()) {
            let found: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM pinned_items WHERE sync_root_id = ?1 AND box_id = ?2 LIMIT 1;",
                    params![sync_root_id, bid],
                    |r| r.get(0),
                )
                .optional()?;
            if found.is_some() {
                return Ok(true);
            }
        }

        let direct: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM pinned_items WHERE sync_root_id = ?1 AND rel_path = ?2 LIMIT 1;",
                params![sync_root_id, norm_rel],
                |r| r.get(0),
            )
            .optional()?;
        if direct.is_some() {
            return Ok(true);
        }

        // Check ancestor folders (including "" if the entire root was pinned).
        let mut cur = norm_rel;
        loop {
            let ancestor = match cur.rsplit_once('/') {
                Some((parent, _)) => parent,
                None if !cur.is_empty() => "",
                None => break,
            };
            let anc_found: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM pinned_items
                     WHERE sync_root_id = ?1 AND item_type = 'folder' AND rel_path = ?2
                     LIMIT 1;",
                    params![sync_root_id, ancestor],
                    |r| r.get(0),
                )
                .optional()?;
            if anc_found.is_some() {
                return Ok(true);
            }
            if ancestor.is_empty() {
                break;
            }
            cur = ancestor;
        }

        Ok(false)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_pinned_item_hydration(
        &self,
        sync_root_id: i64,
        box_id: &str,
        pinned_path: Option<&str>,
        expected_size: Option<u64>,
        expected_sha1: Option<&str>,
        expected_etag: Option<&str>,
        hydrated: bool,
    ) -> Result<PinnedItem, DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let changed = conn.execute(
            "UPDATE pinned_items
             SET pinned_path = ?1,
                 expected_size = ?2,
                 expected_sha1 = ?3,
                 expected_etag = ?4,
                 hydrated = ?5,
                 updated_at = ?6
             WHERE sync_root_id = ?7 AND box_id = ?8;",
            params![
                pinned_path,
                expected_size.map(|v| v as i64),
                expected_sha1,
                expected_etag,
                if hydrated { 1 } else { 0 },
                now,
                sync_root_id,
                box_id,
            ],
        )?;
        if changed == 0 {
            return Err(DbError::NotFound(format!(
                "pinned_item root={sync_root_id} box_id={box_id}"
            )));
        }
        conn.query_row(
            "SELECT id, sync_root_id, box_id, item_type, rel_path, pinned_path,
                    expected_size, expected_sha1, expected_etag, hydrated, created_at, updated_at
             FROM pinned_items
             WHERE sync_root_id = ?1 AND box_id = ?2;",
            params![sync_root_id, box_id],
            |row| Ok(row_to_pinned_item(row)),
        )?
    }

    pub fn delete_pinned_item_by_box_id(
        &self,
        sync_root_id: i64,
        box_id: &str,
    ) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let changed = conn.execute(
            "DELETE FROM pinned_items WHERE sync_root_id = ?1 AND box_id = ?2;",
            params![sync_root_id, box_id],
        )?;
        Ok(changed > 0)
    }

    pub fn delete_pinned_items_by_prefix(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
    ) -> Result<usize, DbError> {
        let conn = self.lock_conn();
        let changed = if let Some((trimmed, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix)
        {
            let mut n = conn.execute(
                "DELETE FROM pinned_items WHERE sync_root_id = ?1 AND rel_path = ?2;",
                params![sync_root_id, trimmed],
            )?;
            n += conn.execute(
                "DELETE FROM pinned_items
                 WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3;",
                params![sync_root_id, lower, upper],
            )?;
            n
        } else {
            conn.execute(
                "DELETE FROM pinned_items WHERE sync_root_id = ?1;",
                [sync_root_id],
            )?
        };
        Ok(changed)
    }

    pub fn list_pinned_items_by_prefix(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
    ) -> Result<Vec<PinnedItem>, DbError> {
        let Some((trimmed, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix) else {
            return self.list_pinned_items_for_root(sync_root_id);
        };
        let conn = self.lock_conn();
        let mut out = Vec::new();
        {
            let mut exact_stmt = conn.prepare_cached(
                "SELECT id, sync_root_id, box_id, item_type, rel_path, pinned_path,
                        expected_size, expected_sha1, expected_etag, hydrated, created_at, updated_at
                 FROM pinned_items
                 WHERE sync_root_id = ?1 AND rel_path = ?2
                 ORDER BY id ASC;",
            )?;
            let mut rows = exact_stmt.query(params![sync_root_id, trimmed])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_pinned_item(row)?);
            }
        }
        {
            let mut range_stmt = conn.prepare_cached(
                "SELECT id, sync_root_id, box_id, item_type, rel_path, pinned_path,
                        expected_size, expected_sha1, expected_etag, hydrated, created_at, updated_at
                 FROM pinned_items
                 WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3
                 ORDER BY rel_path ASC, id ASC;",
            )?;
            let mut rows = range_stmt.query(params![sync_root_id, lower, upper])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_pinned_item(row)?);
            }
        }
        Ok(out)
    }

    /// Removes any `item_type = 'folder'` pin rows on strict ancestor folders of `rel_path`
    /// (including `""` if the root folder was pinned) so unpinning a single child item inside a
    /// previously pinned folder converts the folder cleanly to `PartialOffline` while keeping
    /// sibling file pins intact.
    pub fn delete_ancestor_folder_pins(
        &self,
        sync_root_id: i64,
        rel_path: &str,
    ) -> Result<usize, DbError> {
        let norm_rel = rel_path.trim_matches('/');
        if norm_rel.is_empty() {
            return Ok(0);
        }
        let conn = self.lock_conn();
        let mut total = 0usize;
        let mut cur = norm_rel;
        loop {
            let ancestor = match cur.rsplit_once('/') {
                Some((parent, _)) => parent,
                None if !cur.is_empty() => "",
                None => break,
            };
            total += conn.execute(
                "DELETE FROM pinned_items
                 WHERE sync_root_id = ?1 AND item_type = 'folder' AND rel_path = ?2;",
                params![sync_root_id, ancestor],
            )?;
            if ancestor.is_empty() {
                break;
            }
            cur = ancestor;
        }
        Ok(total)
    }

    // --- dirty_staging_files ---

    pub fn upsert_dirty_staging_file(
        &self,
        entry: &NewDirtyStagingFile,
    ) -> Result<DirtyStagingFile, DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let norm_rel = entry.rel_path.trim_matches('/');
        conn.execute(
            "INSERT INTO dirty_staging_files (
                sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                rejection_reason, last_error, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?14)
             ON CONFLICT(sync_root_id, rel_path) DO UPDATE SET
                parent_box_id = excluded.parent_box_id,
                box_file_id = excluded.box_file_id,
                base_etag = excluded.base_etag,
                base_sha1 = excluded.base_sha1,
                content_modified_at = excluded.content_modified_at,
                staging_path = excluded.staging_path,
                size = excluded.size,
                local_mtime_ns = excluded.local_mtime_ns,
                dirty_state = excluded.dirty_state,
                rejection_reason = excluded.rejection_reason,
                last_error = excluded.last_error,
                updated_at = excluded.updated_at;",
            params![
                entry.sync_root_id,
                norm_rel,
                entry.parent_box_id,
                entry.box_file_id,
                entry.base_etag,
                entry.base_sha1,
                entry.content_modified_at,
                entry.staging_path,
                entry.size as i64,
                entry.local_mtime_ns,
                entry.dirty_state.as_str(),
                entry.rejection_reason.map(|r| r.as_str()),
                entry.last_error,
                now,
            ],
        )?;
        self.may_have_dirty_staging.store(true, Ordering::Release);
        conn.query_row(
            "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                    content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                    rejection_reason, last_error, created_at, updated_at
             FROM dirty_staging_files
             WHERE sync_root_id = ?1 AND rel_path = ?2;",
            params![entry.sync_root_id, norm_rel],
            |row| Ok(row_to_dirty_staging_file(row)),
        )?
    }

    /// Loads `(dirty_staging, pinned_item)` for an `OnlineOnly` file under a single SQLite mutex
    /// acquisition using cached B-tree prepared statements (multi-connection WAL-safe).
    pub fn get_online_file_overlay(
        &self,
        sync_root_id: i64,
        box_file_id: &str,
        rel_path: &str,
    ) -> Result<(Option<DirtyStagingFile>, Option<PinnedItem>), DbError> {
        let norm_rel = rel_path.trim_matches('/');
        let conn = self.lock_conn();

        let dirty = {
            let mut stmt = conn.prepare_cached(
                "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                        content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                        rejection_reason, last_error, created_at, updated_at
                 FROM dirty_staging_files
                 WHERE sync_root_id = ?1 AND rel_path = ?2;",
            )?;
            let mut rows = stmt.query(params![sync_root_id, norm_rel])?;
            if let Some(row) = rows.next()? {
                Some(row_to_dirty_staging_file(row)?)
            } else {
                drop(rows);
                drop(stmt);
                let mut stmt_id = conn.prepare_cached(
                    "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                            content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                            rejection_reason, last_error, created_at, updated_at
                     FROM dirty_staging_files
                     WHERE sync_root_id = ?1 AND box_file_id = ?2
                     ORDER BY id ASC
                     LIMIT 1;",
                )?;
                let mut rows_id = stmt_id.query(params![sync_root_id, box_file_id])?;
                if let Some(row) = rows_id.next()? {
                    Some(row_to_dirty_staging_file(row)?)
                } else {
                    None
                }
            }
        };

        let pinned = if dirty.is_some() {
            None
        } else {
            let mut stmt = conn.prepare_cached(
                "SELECT id, sync_root_id, box_id, item_type, rel_path, pinned_path,
                        expected_size, expected_sha1, expected_etag, hydrated, created_at, updated_at
                 FROM pinned_items
                 WHERE sync_root_id = ?1 AND box_id = ?2;",
            )?;
            let mut rows = stmt.query(params![sync_root_id, box_file_id])?;
            if let Some(row) = rows.next()? {
                Some(row_to_pinned_item(row)?)
            } else {
                None
            }
        };

        Ok((dirty, pinned))
    }

    pub fn get_dirty_staging_by_id(&self, id: i64) -> Result<Option<DirtyStagingFile>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                    content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                    rejection_reason, last_error, created_at, updated_at
             FROM dirty_staging_files
             WHERE id = ?1;",
        )?;
        let mut rows = stmt.query([id])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row_to_dirty_staging_file(row)?))
        } else {
            Ok(None)
        }
    }

    pub fn get_dirty_staging_by_rel_path(
        &self,
        sync_root_id: i64,
        rel_path: &str,
    ) -> Result<Option<DirtyStagingFile>, DbError> {
        let norm_rel = rel_path.trim_matches('/');
        let conn = self.lock_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                    content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                    rejection_reason, last_error, created_at, updated_at
             FROM dirty_staging_files
             WHERE sync_root_id = ?1 AND rel_path = ?2;",
        )?;
        let mut rows = stmt.query(params![sync_root_id, norm_rel])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row_to_dirty_staging_file(row)?))
        } else {
            Ok(None)
        }
    }

    pub fn get_dirty_staging_by_box_id(
        &self,
        sync_root_id: i64,
        box_file_id: &str,
    ) -> Result<Option<DirtyStagingFile>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                    content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                    rejection_reason, last_error, created_at, updated_at
             FROM dirty_staging_files
             WHERE sync_root_id = ?1 AND box_file_id = ?2
             ORDER BY id ASC
             LIMIT 1;",
        )?;
        let mut rows = stmt.query(params![sync_root_id, box_file_id])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row_to_dirty_staging_file(row)?))
        } else {
            Ok(None)
        }
    }

    pub fn list_dirty_staging_for_root(
        &self,
        sync_root_id: i64,
    ) -> Result<Vec<DirtyStagingFile>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                    content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                    rejection_reason, last_error, created_at, updated_at
             FROM dirty_staging_files
             WHERE sync_root_id = ?1
             ORDER BY rel_path ASC, id ASC;",
        )?;
        let mut rows = stmt.query([sync_root_id])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_dirty_staging_file(row)?);
        }
        Ok(out)
    }

    pub fn list_all_dirty_staging_files(&self) -> Result<Vec<DirtyStagingFile>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                    content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                    rejection_reason, last_error, created_at, updated_at
             FROM dirty_staging_files
             ORDER BY sync_root_id ASC, rel_path ASC, id ASC;",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_dirty_staging_file(row)?);
        }
        let has_actionable = out.iter().any(|r| {
            matches!(
                r.dirty_state,
                DirtyStagingState::PendingUpload | DirtyStagingState::Uploading
            )
        });
        self.may_have_dirty_staging
            .store(has_actionable, Ordering::Release);
        Ok(out)
    }

    pub fn count_dirty_staging_files(&self) -> Result<i64, DbError> {
        let conn = self.lock_conn();
        Ok(
            conn.query_row("SELECT COUNT(*) FROM dirty_staging_files;", [], |r| {
                r.get(0)
            })?,
        )
    }

    /// Resets any rows left in `uploading` (e.g. after a crash or power loss) back to `pending_upload`.
    pub fn reset_interrupted_dirty_uploads(&self) -> Result<usize, DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let changed = conn.execute(
            "UPDATE dirty_staging_files
             SET dirty_state = 'pending_upload', updated_at = ?1
             WHERE dirty_state = 'uploading';",
            [now],
        )?;
        if changed > 0 {
            self.may_have_dirty_staging.store(true, Ordering::Release);
        }
        Ok(changed)
    }

    pub fn update_dirty_staging_state(
        &self,
        id: i64,
        dirty_state: DirtyStagingState,
        rejection_reason: Option<UploadRejectionReason>,
        last_error: Option<&str>,
    ) -> Result<DirtyStagingFile, DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let changed = conn.execute(
            "UPDATE dirty_staging_files
             SET dirty_state = ?1,
                 rejection_reason = ?2,
                 last_error = ?3,
                 updated_at = ?4
             WHERE id = ?5;",
            params![
                dirty_state.as_str(),
                rejection_reason.map(|r| r.as_str()),
                last_error,
                now,
                id,
            ],
        )?;
        if changed == 0 {
            return Err(DbError::NotFound(format!("dirty_staging_file {id}")));
        }
        self.may_have_dirty_staging.store(true, Ordering::Release);
        conn.query_row(
            "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                    content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                    rejection_reason, last_error, created_at, updated_at
             FROM dirty_staging_files
             WHERE id = ?1;",
            [id],
            |row| Ok(row_to_dirty_staging_file(row)),
        )?
    }

    pub fn update_dirty_staging_metadata(
        &self,
        id: i64,
        size: u64,
        local_mtime_ns: i64,
        content_modified_at: Option<&str>,
        dirty_state: DirtyStagingState,
    ) -> Result<DirtyStagingFile, DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let changed = conn.execute(
            "UPDATE dirty_staging_files
             SET size = ?1,
                 local_mtime_ns = ?2,
                 content_modified_at = ?3,
                 dirty_state = ?4,
                 rejection_reason = NULL,
                 last_error = NULL,
                 updated_at = ?5
             WHERE id = ?6;",
            params![
                size as i64,
                local_mtime_ns,
                content_modified_at,
                dirty_state.as_str(),
                now,
                id,
            ],
        )?;
        if changed == 0 {
            return Err(DbError::NotFound(format!("dirty_staging_file {id}")));
        }
        self.may_have_dirty_staging.store(true, Ordering::Release);
        conn.query_row(
            "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                    content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                    rejection_reason, last_error, created_at, updated_at
             FROM dirty_staging_files
             WHERE id = ?1;",
            [id],
            |row| Ok(row_to_dirty_staging_file(row)),
        )?
    }

    pub fn update_dirty_staging_path(
        &self,
        id: i64,
        staging_path: &str,
    ) -> Result<DirtyStagingFile, DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let changed = conn.execute(
            "UPDATE dirty_staging_files
             SET staging_path = ?1, updated_at = ?2
             WHERE id = ?3;",
            params![staging_path, now, id],
        )?;
        if changed == 0 {
            return Err(DbError::NotFound(format!("dirty_staging_file {id}")));
        }
        conn.query_row(
            "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                    content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                    rejection_reason, last_error, created_at, updated_at
             FROM dirty_staging_files
             WHERE id = ?1;",
            [id],
            |row| Ok(row_to_dirty_staging_file(row)),
        )?
    }

    /// Rebinds a dirty staging file to a new `rel_path` without an existing `box_file_id`
    /// (used to preserve `<stem> (read-only local copy YYYY-MM-DD <host>).<ext>` on `403 Forbidden`
    /// while detaching the dirty override from the authoritative remote file).
    pub fn relocate_dirty_staging_as_local_copy(
        &self,
        id: i64,
        new_rel_path: &str,
        dirty_state: DirtyStagingState,
        rejection_reason: Option<UploadRejectionReason>,
        last_error: Option<&str>,
    ) -> Result<DirtyStagingFile, DbError> {
        let norm_rel = new_rel_path.trim_matches('/');
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let changed = conn.execute(
            "UPDATE dirty_staging_files
             SET rel_path = ?1,
                 box_file_id = NULL,
                 base_etag = NULL,
                 base_sha1 = NULL,
                 dirty_state = ?2,
                 rejection_reason = ?3,
                 last_error = ?4,
                 updated_at = ?5
             WHERE id = ?6;",
            params![
                norm_rel,
                dirty_state.as_str(),
                rejection_reason.map(|r| r.as_str()),
                last_error,
                now,
                id,
            ],
        )?;
        if changed == 0 {
            return Err(DbError::NotFound(format!("dirty_staging_file {id}")));
        }
        conn.query_row(
            "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                    content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                    rejection_reason, last_error, created_at, updated_at
             FROM dirty_staging_files
             WHERE id = ?1;",
            [id],
            |row| Ok(row_to_dirty_staging_file(row)),
        )?
    }

    pub fn delete_dirty_staging_file(&self, id: i64) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let changed = conn.execute("DELETE FROM dirty_staging_files WHERE id = ?1;", [id])?;
        Ok(changed > 0)
    }

    pub fn delete_dirty_staging_by_rel_path(
        &self,
        sync_root_id: i64,
        rel_path: &str,
    ) -> Result<bool, DbError> {
        let norm_rel = rel_path.trim_matches('/');
        let conn = self.lock_conn();
        let changed = conn.execute(
            "DELETE FROM dirty_staging_files WHERE sync_root_id = ?1 AND rel_path = ?2;",
            params![sync_root_id, norm_rel],
        )?;
        Ok(changed > 0)
    }

    pub fn list_dirty_staging_by_prefix(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
    ) -> Result<Vec<DirtyStagingFile>, DbError> {
        let Some((trimmed, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix) else {
            return self.list_dirty_staging_for_root(sync_root_id);
        };
        let conn = self.lock_conn();
        let mut out = Vec::new();
        {
            let mut exact_stmt = conn.prepare_cached(
                "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                        content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                        rejection_reason, last_error, created_at, updated_at
                 FROM dirty_staging_files
                 WHERE sync_root_id = ?1 AND rel_path = ?2;",
            )?;
            let mut rows = exact_stmt.query(params![sync_root_id, trimmed])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_dirty_staging_file(row)?);
            }
        }
        {
            let mut range_stmt = conn.prepare_cached(
                "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                        content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                        rejection_reason, last_error, created_at, updated_at
                 FROM dirty_staging_files
                 WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3
                 ORDER BY rel_path ASC, id ASC;",
            )?;
            let mut rows = range_stmt.query(params![sync_root_id, lower, upper])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_dirty_staging_file(row)?);
            }
        }
        Ok(out)
    }

    /// Atomically rebinds an existing `dirty_staging_files` row (`id`) to `new_rel_path`,
    /// `new_parent_box_id`, and optional target `(box_file_id, base_etag, base_sha1)`.
    /// Returns `(updated_row, superseded_staging_path_at_target)`.
    #[allow(clippy::too_many_arguments)]
    pub fn rebind_dirty_staging_row(
        &self,
        id: i64,
        new_rel_path: &str,
        new_parent_box_id: &str,
        new_box_file_id: Option<&str>,
        new_base_etag: Option<&str>,
        new_base_sha1: Option<&str>,
        dirty_state: DirtyStagingState,
    ) -> Result<(DirtyStagingFile, Option<String>), DbError> {
        let norm_rel = new_rel_path.trim_matches('/');
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        let now = format_utc(Utc::now());

        let (sync_root_id, own_staging_path): (i64, String) = tx
            .query_row(
                "SELECT sync_root_id, staging_path FROM dirty_staging_files WHERE id = ?1;",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| DbError::NotFound(format!("dirty_staging_file {id}")))?;

        let existing_at_dst: Option<(i64, String, String)> = tx
            .query_row(
                "SELECT id, staging_path, dirty_state FROM dirty_staging_files
                 WHERE sync_root_id = ?1 AND rel_path = ?2 AND id != ?3;",
                params![sync_root_id, norm_rel, id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let mut superseded_staging_path = None;
        if let Some((other_id, other_stg, other_state)) = existing_at_dst {
            tx.execute("DELETE FROM dirty_staging_files WHERE id = ?1;", [other_id])?;
            if other_stg != own_staging_path && other_state != DirtyStagingState::Uploading.as_str()
            {
                superseded_staging_path = Some(other_stg);
            }
        }

        tx.execute(
            "UPDATE dirty_staging_files
             SET rel_path = ?1,
                 parent_box_id = ?2,
                 box_file_id = ?3,
                 base_etag = ?4,
                 base_sha1 = ?5,
                 dirty_state = ?6,
                 rejection_reason = NULL,
                 last_error = NULL,
                 updated_at = ?7
             WHERE id = ?8;",
            params![
                norm_rel,
                new_parent_box_id,
                new_box_file_id,
                new_base_etag,
                new_base_sha1,
                dirty_state.as_str(),
                now,
                id,
            ],
        )?;

        let updated = tx.query_row(
            "SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                    content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                    rejection_reason, last_error, created_at, updated_at
             FROM dirty_staging_files
             WHERE id = ?1;",
            [id],
            |row| Ok(row_to_dirty_staging_file(row)),
        )??;

        tx.commit()?;
        self.may_have_dirty_staging.store(true, Ordering::Release);
        Ok((updated, superseded_staging_path))
    }

    /// Returns `true` if any live `dirty_staging_files` row still references `staging_path`.
    pub fn has_dirty_staging_with_path(&self, staging_path: &str) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM dirty_staging_files WHERE staging_path = ?1);",
        )?;
        let exists: i64 = stmt.query_row([staging_path], |r| r.get(0))?;
        Ok(exists != 0)
    }

    /// Atomically rewrites `dirty_staging_files` (and `rejected_uploads`) `rel_path` prefixes
    /// when a folder is renamed or moved inside an `OnlineOnly` root, returning `(old_rel, new_rel)`
    /// pairs for every rebound dirty staging row.
    pub fn rebind_dirty_staging_prefix(
        &self,
        sync_root_id: i64,
        old_prefix: &str,
        new_prefix: &str,
    ) -> Result<Vec<(String, String)>, DbError> {
        let Some((old_norm, lower, upper)) = rel_path_prefix_bounds(old_prefix) else {
            return Ok(Vec::new());
        };
        let new_norm = new_prefix.trim_matches('/').to_string();
        if old_norm == new_norm {
            return Ok(Vec::new());
        }

        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        let now = format_utc(Utc::now());

        let dirty_matches: Vec<(i64, String)> = {
            let mut stmt = tx.prepare(
                "SELECT id, rel_path FROM dirty_staging_files
                 WHERE sync_root_id = ?1
                   AND (rel_path = ?2 OR (rel_path >= ?3 AND rel_path < ?4))
                 ORDER BY rel_path ASC, id ASC;",
            )?;
            let mut rows = stmt.query(params![sync_root_id, old_norm, lower, upper])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push((row.get(0)?, row.get(1)?));
            }
            out
        };

        let mut rebound_pairs = Vec::with_capacity(dirty_matches.len());
        for (row_id, old_rel) in dirty_matches {
            let new_rel = if old_rel == old_norm {
                new_norm.clone()
            } else {
                let tail = old_rel
                    .strip_prefix(old_norm)
                    .and_then(|s| s.strip_prefix('/'))
                    .unwrap_or("");
                if new_norm.is_empty() {
                    tail.to_string()
                } else {
                    format!("{new_norm}/{tail}")
                }
            };
            if new_rel.is_empty() || new_rel == old_rel {
                continue;
            }
            tx.execute(
                "DELETE FROM dirty_staging_files
                 WHERE sync_root_id = ?1 AND rel_path = ?2 AND id != ?3;",
                params![sync_root_id, new_rel, row_id],
            )?;
            tx.execute(
                "UPDATE dirty_staging_files
                 SET rel_path = ?1, updated_at = ?2
                 WHERE id = ?3;",
                params![new_rel, now, row_id],
            )?;
            rebound_pairs.push((old_rel, new_rel));
        }

        let rejected_matches: Vec<(i64, String)> = {
            let mut stmt = tx.prepare(
                "SELECT id, rel_path FROM rejected_uploads
                 WHERE sync_root_id = ?1
                   AND (rel_path = ?2 OR (rel_path >= ?3 AND rel_path < ?4))
                 ORDER BY rel_path ASC, id ASC;",
            )?;
            let mut rows = stmt.query(params![sync_root_id, old_norm, lower, upper])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push((row.get(0)?, row.get(1)?));
            }
            out
        };
        for (row_id, old_rel) in rejected_matches {
            let new_rel = if old_rel == old_norm {
                new_norm.clone()
            } else {
                let tail = old_rel
                    .strip_prefix(old_norm)
                    .and_then(|s| s.strip_prefix('/'))
                    .unwrap_or("");
                if new_norm.is_empty() {
                    tail.to_string()
                } else {
                    format!("{new_norm}/{tail}")
                }
            };
            if new_rel.is_empty() || new_rel == old_rel {
                continue;
            }
            tx.execute(
                "DELETE FROM rejected_uploads
                 WHERE sync_root_id = ?1 AND rel_path = ?2 AND id != ?3;",
                params![sync_root_id, new_rel, row_id],
            )?;
            tx.execute(
                "UPDATE rejected_uploads
                 SET rel_path = ?1, updated_at = ?2
                 WHERE id = ?3;",
                params![new_rel, now, row_id],
            )?;
        }

        tx.commit()?;
        Ok(rebound_pairs)
    }

    /// Atomically rewrites `pinned_items.rel_path` prefixes when a folder is renamed or moved
    /// inside an `OnlineOnly` root.
    pub fn rebind_pinned_items_prefix(
        &self,
        sync_root_id: i64,
        old_prefix: &str,
        new_prefix: &str,
    ) -> Result<usize, DbError> {
        let Some((old_norm, lower, upper)) = rel_path_prefix_bounds(old_prefix) else {
            return Ok(0);
        };
        let new_norm = new_prefix.trim_matches('/').to_string();
        if old_norm == new_norm {
            return Ok(0);
        }

        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        let now = format_utc(Utc::now());

        let matches: Vec<(i64, String)> = {
            let mut stmt = tx.prepare(
                "SELECT id, rel_path FROM pinned_items
                 WHERE sync_root_id = ?1
                   AND (rel_path = ?2 OR (rel_path >= ?3 AND rel_path < ?4))
                 ORDER BY rel_path ASC, id ASC;",
            )?;
            let mut rows = stmt.query(params![sync_root_id, old_norm, lower, upper])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push((row.get(0)?, row.get(1)?));
            }
            out
        };

        let mut updated = 0usize;
        for (row_id, old_rel) in matches {
            let new_rel = if old_rel == old_norm {
                new_norm.clone()
            } else {
                let tail = old_rel
                    .strip_prefix(old_norm)
                    .and_then(|s| s.strip_prefix('/'))
                    .unwrap_or("");
                if new_norm.is_empty() {
                    tail.to_string()
                } else {
                    format!("{new_norm}/{tail}")
                }
            };
            if new_rel.is_empty() || new_rel == old_rel {
                continue;
            }
            tx.execute(
                "UPDATE pinned_items SET rel_path = ?1, updated_at = ?2 WHERE id = ?3;",
                params![new_rel, now, row_id],
            )?;
            updated += 1;
        }

        tx.commit()?;
        Ok(updated)
    }

    /// Resets any `dirty_staging_files` left in `uploading` state after an unexpected shutdown or
    /// crash back to `pending_upload` so Online-Only file edits resume uploading cleanly on restart.
    pub fn reset_uploading_dirty_staging_to_pending(&self) -> Result<usize, DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let n = conn.execute(
            "UPDATE dirty_staging_files
             SET dirty_state = 'pending_upload', updated_at = ?1
             WHERE dirty_state = 'uploading';",
            [&now],
        )?;
        if n > 0 {
            self.may_have_dirty_staging.store(true, Ordering::Release);
        }
        Ok(n)
    }

    /// Resets any `pending_operations` left in `running` or `preempted` state after a restart/crash
    /// back to `queued` (clearing any retry backoff) so pending work resumes cleanly on startup.
    pub fn reset_interrupted_pending_operations_on_startup(&self) -> Result<usize, DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let n = conn.execute(
            "UPDATE pending_operations
             SET status = 'queued', not_before = NULL, updated_at = ?1
             WHERE status IN ('running', 'preempted');",
            [&now],
        )?;
        if n > 0 {
            self.may_have_pending_operations
                .store(true, Ordering::Release);
        }
        Ok(n)
    }

    /// Persists a new durable operation into `pending_operations` in `queued` state.
    pub fn enqueue_pending_operation(
        &self,
        op: &NewPendingOperation,
    ) -> Result<PendingOperation, DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        conn.execute(
            "INSERT INTO pending_operations
                (priority, op_kind, dedup_key, sync_root_id, label, payload_json, status, attempts, not_before, last_error, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'queued', 0, NULL, NULL, ?7, ?7);",
            params![
                op.priority,
                op.op_kind,
                op.dedup_key,
                op.sync_root_id,
                op.label,
                op.payload_json,
                now,
            ],
        )?;
        self.may_have_pending_operations
            .store(true, Ordering::Release);
        let id = conn.last_insert_rowid();
        conn.query_row(
            "SELECT id, priority, op_kind, dedup_key, sync_root_id, label, payload_json,
                    status, attempts, not_before, last_error, created_at, updated_at
             FROM pending_operations WHERE id = ?1;",
            [id],
            |row| Ok(row_to_pending_operation(row)),
        )?
    }

    /// Enqueues a durable operation, atomically coalescing into an existing `queued` or `preempted`
    /// row with the same `dedup_key` (never mutating a currently `running` row so changes that
    /// arrive mid-run are guaranteed to trigger a follow-up pass).
    pub fn enqueue_or_coalesce_pending_operation<F>(
        &self,
        op: &NewPendingOperation,
        merge_payload: F,
    ) -> Result<PendingOperation, DbError>
    where
        F: FnOnce(&str, &str) -> (String, String),
    {
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        let now = format_utc(Utc::now());

        let existing: Option<(i64, i32, String)> = tx
            .query_row(
                "SELECT id, priority, payload_json
                 FROM pending_operations
                 WHERE dedup_key = ?1 AND status IN ('queued', 'preempted')
                 ORDER BY id ASC
                 LIMIT 1;",
                [&op.dedup_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let target_id = if let Some((existing_id, existing_priority, existing_payload)) = existing {
            let (merged_payload, merged_label) = merge_payload(&existing_payload, &op.payload_json);
            let best_priority = existing_priority.min(op.priority);
            tx.execute(
                "UPDATE pending_operations
                 SET priority = ?1,
                     label = ?2,
                     payload_json = ?3,
                     not_before = NULL,
                     updated_at = ?4
                 WHERE id = ?5;",
                params![
                    best_priority,
                    merged_label,
                    merged_payload,
                    now,
                    existing_id
                ],
            )?;
            existing_id
        } else {
            tx.execute(
                "INSERT INTO pending_operations
                    (priority, op_kind, dedup_key, sync_root_id, label, payload_json, status, attempts, not_before, last_error, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'queued', 0, NULL, NULL, ?7, ?7);",
                params![
                    op.priority,
                    op.op_kind,
                    op.dedup_key,
                    op.sync_root_id,
                    op.label,
                    op.payload_json,
                    now,
                ],
            )?;
            tx.last_insert_rowid()
        };

        let row = tx.query_row(
            "SELECT id, priority, op_kind, dedup_key, sync_root_id, label, payload_json,
                    status, attempts, not_before, last_error, created_at, updated_at
             FROM pending_operations WHERE id = ?1;",
            [target_id],
            |row| Ok(row_to_pending_operation(row)),
        )??;
        tx.commit()?;
        self.may_have_pending_operations
            .store(true, Ordering::Release);
        Ok(row)
    }

    /// Reads the configured [`RootScanPriority`] for `root_id` from `app_meta` (defaults to `Normal`).
    pub fn get_root_scan_priority(&self, root_id: i64) -> Result<RootScanPriority, DbError> {
        let key = format!("root_scan_priority:{root_id}");
        let raw = self.get_meta(&key)?;
        Ok(raw
            .as_deref()
            .and_then(RootScanPriority::parse)
            .unwrap_or(RootScanPriority::Normal))
    }

    /// Persists the configured [`RootScanPriority`] for `root_id` in `app_meta` (deleting the key
    /// when reset to `Normal` so `app_meta` stays compact).
    pub fn set_root_scan_priority(
        &self,
        root_id: i64,
        priority: RootScanPriority,
    ) -> Result<(), DbError> {
        let key = format!("root_scan_priority:{root_id}");
        match priority {
            RootScanPriority::Normal => self.delete_meta(&key).map(|_| ()),
            other => self.set_meta(&key, other.as_str()),
        }
    }

    /// Reads the configured [`BackupDeletePolicy`] for `root_id` from `meta`
    /// (defaults to `BackupDeletePolicy::MirrorWithGuard`).
    pub fn get_root_backup_delete_policy(
        &self,
        root_id: i64,
    ) -> Result<BackupDeletePolicy, DbError> {
        let key = format!("backup_delete_policy:{root_id}");
        let raw = self.get_meta(&key)?;
        Ok(raw
            .as_deref()
            .and_then(BackupDeletePolicy::parse)
            .unwrap_or(BackupDeletePolicy::MirrorWithGuard))
    }

    /// Persists the configured [`BackupDeletePolicy`] for `root_id` in `meta` (deleting the key
    /// when reset to `MirrorWithGuard` so `meta` stays compact).
    pub fn set_root_backup_delete_policy(
        &self,
        root_id: i64,
        policy: BackupDeletePolicy,
    ) -> Result<(), DbError> {
        let key = format!("backup_delete_policy:{root_id}");
        match policy {
            BackupDeletePolicy::MirrorWithGuard => self.delete_meta(&key).map(|_| ()),
            other => self.set_meta(&key, &other.as_meta_string()),
        }
    }

    fn collect_ignored_rejected_uploads_for_prefix(
        &self,
        sync_root_id: i64,
        rel_path_prefix: Option<&str>,
        base_ignore: &IgnoreFilter,
        sub_ignores_by_dir: &HashMap<String, IgnoreFilter>,
    ) -> Result<Vec<String>, DbError> {
        let rejected = match rel_path_prefix {
            Some(pfx) => self.list_rejected_uploads_by_prefix(sync_root_id, pfx)?,
            None => self.list_rejected_uploads_for_root(sync_root_id)?,
        };
        let mut stale = Vec::new();
        for rej in rejected {
            let active_filter = if sub_ignores_by_dir.is_empty() {
                base_ignore
            } else {
                let mut cur = rej.rel_path.as_str();
                let mut found: Option<&IgnoreFilter> = None;
                while let Some((anc, _)) = cur.rsplit_once('/') {
                    if let Some(f) = sub_ignores_by_dir.get(anc) {
                        found = Some(f);
                        break;
                    }
                    cur = anc;
                }
                found.unwrap_or(base_ignore)
            };
            if active_filter.should_ignore_local(&rej.rel_path, rej.item_type == ItemType::Folder) {
                stale.push(rej.rel_path);
            }
        }
        Ok(stale)
    }

    fn delete_ignored_rejected_uploads_for_prefix(
        &self,
        sync_root_id: i64,
        rel_path_prefix: Option<&str>,
        base_ignore: &IgnoreFilter,
        sub_ignores_by_dir: &HashMap<String, IgnoreFilter>,
    ) -> Result<usize, DbError> {
        let stale = self.collect_ignored_rejected_uploads_for_prefix(
            sync_root_id,
            rel_path_prefix,
            base_ignore,
            sub_ignores_by_dir,
        )?;
        self.bulk_delete_rejected_uploads(sync_root_id, &stale)
    }

    /// Updates the priority of any queued/preempted pending operation matching `dedup_key`
    /// (without touching running operations or resetting backoff timers).
    pub fn update_queued_pending_operation_priority(
        &self,
        dedup_key: &str,
        priority: i32,
    ) -> Result<usize, DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let affected = conn.execute(
            "UPDATE pending_operations
             SET priority = ?1, updated_at = ?2
             WHERE dedup_key = ?3 AND status IN ('queued', 'preempted');",
            params![priority, now, dedup_key],
        )?;
        Ok(affected)
    }

    /// Atomically claims the highest-priority runnable pending operation (`priority <= max_priority`
    /// and `not_before <= now`), preferring previously preempted work within the same priority tier.
    pub fn claim_next_pending_operation(
        &self,
        max_priority: i32,
        now: DateTime<Utc>,
    ) -> Result<Option<PendingOperation>, DbError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        let now_str = format_utc(now);

        let next_id: Option<i64> = tx
            .query_row(
                "SELECT id FROM pending_operations
                 WHERE priority <= ?1
                   AND status IN ('queued', 'preempted')
                   AND (not_before IS NULL OR not_before <= ?2)
                 ORDER BY priority ASC,
                          CASE status WHEN 'preempted' THEN 0 ELSE 1 END ASC,
                          id ASC
                 LIMIT 1;",
                params![max_priority, now_str],
                |r| r.get(0),
            )
            .optional()?;

        let Some(id) = next_id else {
            tx.commit()?;
            return Ok(None);
        };

        tx.execute(
            "UPDATE pending_operations
             SET status = 'running',
                 attempts = attempts + 1,
                 not_before = NULL,
                 updated_at = ?1
             WHERE id = ?2;",
            params![now_str, id],
        )?;

        let row = tx.query_row(
            "SELECT id, priority, op_kind, dedup_key, sync_root_id, label, payload_json,
                    status, attempts, not_before, last_error, created_at, updated_at
             FROM pending_operations WHERE id = ?1;",
            [id],
            |row| Ok(row_to_pending_operation(row)),
        )??;
        tx.commit()?;
        Ok(Some(row))
    }

    /// Marks an active operation as `preempted` (reverting its attempt counter since cooperative
    /// preemption is not a failure) so it resumes automatically once higher-priority work finishes.
    pub fn mark_pending_operation_preempted(&self, id: i64) -> Result<(), DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        conn.execute(
            "UPDATE pending_operations
             SET status = 'preempted',
                 attempts = CASE WHEN attempts > 0 THEN attempts - 1 ELSE 0 END,
                 not_before = NULL,
                 updated_at = ?1
             WHERE id = ?2;",
            params![now, id],
        )?;
        Ok(())
    }

    /// Re-queues a failed background operation with a retry backoff timestamp (`not_before`).
    pub fn requeue_pending_operation_with_backoff(
        &self,
        id: i64,
        last_error: &str,
        not_before: DateTime<Utc>,
    ) -> Result<(), DbError> {
        self.requeue_pending_operation_with_backoff_options(id, last_error, not_before, false)
    }

    /// Re-queues a failed background operation, optionally resetting `attempts` to `0` when the
    /// interrupted run made verified forward progress (preventing long multi-day backups from
    /// exhausting retry limits across transient hourly/network hiccups).
    pub fn requeue_pending_operation_with_backoff_options(
        &self,
        id: i64,
        last_error: &str,
        not_before: DateTime<Utc>,
        reset_attempts: bool,
    ) -> Result<(), DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let nb = format_utc(not_before);
        if reset_attempts {
            conn.execute(
                "UPDATE pending_operations
                 SET status = 'queued',
                     attempts = 0,
                     last_error = ?1,
                     not_before = ?2,
                     updated_at = ?3
                 WHERE id = ?4;",
                params![last_error, nb, now, id],
            )?;
        } else {
            conn.execute(
                "UPDATE pending_operations
                 SET status = 'queued',
                     last_error = ?1,
                     not_before = ?2,
                     updated_at = ?3
                 WHERE id = ?4;",
                params![last_error, nb, now, id],
            )?;
        }
        Ok(())
    }

    /// Removes a completed (or permanently terminated) operation from `pending_operations` so the
    /// table stays at zero rows whenever the daemon is idle.
    pub fn complete_pending_operation(&self, id: i64) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let n = conn.execute("DELETE FROM pending_operations WHERE id = ?1;", [id])?;
        Ok(n > 0)
    }

    /// Removes non-running queued/preempted background operations targeting a removed sync root.
    pub fn delete_pending_background_operations_for_root(
        &self,
        sync_root_id: i64,
    ) -> Result<usize, DbError> {
        let conn = self.lock_conn();
        let n = conn.execute(
            "DELETE FROM pending_operations
             WHERE sync_root_id = ?1
               AND priority > ?2
               AND status IN ('queued', 'preempted');",
            params![sync_root_id, OP_PRIORITY_INTERACTIVE],
        )?;
        Ok(n)
    }

    /// Returns up to `limit` pending operations ordered by priority and scheduling order.
    pub fn list_pending_operations(&self, limit: usize) -> Result<Vec<PendingOperation>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT id, priority, op_kind, dedup_key, sync_root_id, label, payload_json,
                    status, attempts, not_before, last_error, created_at, updated_at
             FROM pending_operations
             ORDER BY CASE status WHEN 'running' THEN 0 WHEN 'preempted' THEN 1 ELSE 2 END ASC,
                      priority ASC,
                      id ASC
             LIMIT ?1;",
        )?;
        let rows = stmt.query_map([limit as i64], |row| Ok(row_to_pending_operation(row)))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r??);
        }
        if limit > 0 {
            self.may_have_pending_operations
                .store(!out.is_empty(), Ordering::Release);
        }
        Ok(out)
    }

    /// Counts all currently queued/preempted operations (excluding any single `running` row).
    pub fn count_queued_pending_operations(&self) -> Result<usize, DbError> {
        let conn = self.lock_conn();
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM pending_operations WHERE status IN ('queued', 'preempted');",
            [],
            |r| r.get(0),
        )?;
        Ok(n.max(0) as usize)
    }

    /// Returns `true` if any `queued`/`preempted` operation exists with `priority <= max_priority`.
    pub fn has_pending_operation_with_priority_lte(
        &self,
        max_priority: i32,
    ) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM pending_operations
                 WHERE priority <= ?1 AND status IN ('queued', 'preempted')
                 LIMIT 1;",
                [max_priority],
                |r| r.get(0),
            )
            .optional()?;
        Ok(exists.is_some())
    }

    /// Returns the earliest `not_before` timestamp among deferred operations (`priority <= max_priority`)
    /// so the coordinator sleeps precisely until the next retry is due.
    pub fn next_pending_operation_not_before(
        &self,
        max_priority: i32,
    ) -> Result<Option<String>, DbError> {
        let conn = self.lock_conn();
        let next: Option<String> = conn
            .query_row(
                "SELECT MIN(not_before) FROM pending_operations
                 WHERE priority <= ?1
                   AND status IN ('queued', 'preempted')
                   AND not_before IS NOT NULL;",
                [max_priority],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        Ok(next)
    }

    /// Returns `(sync_root_id, pending_rel_paths)` for any enabled disk root that has `tracked_items`
    /// left in `pending_upload` or `pending_download` state (for crash-safe startup resume).
    pub fn list_roots_with_pending_tracked_items(
        &self,
        max_paths_per_root: usize,
    ) -> Result<Vec<(i64, Vec<String>)>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT t.sync_root_id, t.rel_path
             FROM tracked_items t
             JOIN sync_roots r ON r.id = t.sync_root_id
             WHERE r.enabled = 1
               AND r.sync_mode != 'online_only'
               AND t.sync_state IN ('pending_upload', 'pending_download')
             ORDER BY t.sync_root_id ASC, t.rel_path ASC;",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
        let mut grouped: std::collections::BTreeMap<i64, Vec<String>> =
            std::collections::BTreeMap::new();
        for row in rows {
            let (rid, rel) = row?;
            let entry = grouped.entry(rid).or_default();
            if entry.len() < max_paths_per_root {
                entry.push(rel);
            }
        }
        Ok(grouped.into_iter().collect())
    }
}

fn row_to_pending_operation(row: &rusqlite::Row<'_>) -> Result<PendingOperation, DbError> {
    let status_raw: String = row.get(7)?;
    Ok(PendingOperation {
        id: row.get(0)?,
        priority: row.get(1)?,
        op_kind: row.get(2)?,
        dedup_key: row.get(3)?,
        sync_root_id: row.get(4)?,
        label: row.get(5)?,
        payload_json: row.get(6)?,
        status: PendingOpStatus::parse(&status_raw)?,
        attempts: row.get(8)?,
        not_before: row.get(9)?,
        last_error: row.get(10)?,
        created_at: row.get(11)?,
        updated_at: row.get(12)?,
    })
}

fn normalize_db_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Drops legacy redundant or unfiltered `tracked_items` indexes from schema v1/v2 databases once
/// the lean partial v3 indexes are in place, reclaiming B-tree pages via `incremental_vacuum`.
fn migrate_v2_lean_indexes_if_needed(conn: &mut Connection) -> Result<(), DbError> {
    let legacy_count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master
         WHERE type = 'index'
           AND name IN (
               'idx_tracked_items_root',
               'idx_tracked_items_parent',
               'idx_tracked_items_state',
               'idx_tracked_items_root_type',
               'idx_tracked_items_dev_ino',
               'idx_tracked_items_root_size'
           );",
        [],
        |row| row.get(0),
    )?;
    if legacy_count == 0 {
        return Ok(());
    }
    conn.execute_batch(
        "
        DROP INDEX IF EXISTS idx_tracked_items_root;
        DROP INDEX IF EXISTS idx_tracked_items_parent;
        DROP INDEX IF EXISTS idx_tracked_items_state;
        DROP INDEX IF EXISTS idx_tracked_items_root_type;
        DROP INDEX IF EXISTS idx_tracked_items_dev_ino;
        DROP INDEX IF EXISTS idx_tracked_items_root_size;
        PRAGMA incremental_vacuum;
        ",
    )?;
    Ok(())
}

/// Idempotently expands the `CHECK` constraints on `rejected_uploads` and `dirty_staging_files`
/// to allow `'invalid_name'` (for Box-forbidden filenames such as POSIX backslashes on Linux)
/// while preserving 100% of existing rows.
fn migrate_v3_rejected_uploads_if_needed(conn: &mut Connection) -> Result<(), DbError> {
    let rej_sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'rejected_uploads';",
            [],
            |row| row.get(0),
        )
        .optional()?;
    let dirty_sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'dirty_staging_files';",
            [],
            |row| row.get(0),
        )
        .optional()?;

    let need_rej = rej_sql
        .as_deref()
        .is_some_and(|s| !s.contains("'invalid_name'"));
    let need_dirty = dirty_sql
        .as_deref()
        .is_some_and(|s| !s.contains("'invalid_name'"));
    if !need_rej && !need_dirty {
        return Ok(());
    }

    conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
    let migrate_res = (|| -> Result<(), DbError> {
        let tx = conn.transaction()?;
        if need_rej {
            tx.execute_batch(
                "
                CREATE TABLE rejected_uploads_v4 (
                    id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    sync_root_id INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
                    rel_path     TEXT NOT NULL,
                    item_type    TEXT NOT NULL CHECK (item_type IN ('file', 'folder')),
                    size         INTEGER NOT NULL DEFAULT 0,
                    mtime_ns     INTEGER NOT NULL DEFAULT 0,
                    reason       TEXT NOT NULL CHECK (reason IN ('forbidden', 'file_size_limit_exceeded', 'storage_quota_exceeded', 'name_conflict', 'case_collision', 'invalid_name')),
                    signature    TEXT NOT NULL,
                    message      TEXT NOT NULL,
                    created_at   TEXT NOT NULL,
                    updated_at   TEXT NOT NULL,
                    UNIQUE(sync_root_id, rel_path)
                );
                INSERT INTO rejected_uploads_v4 (
                    id, sync_root_id, rel_path, item_type, size, mtime_ns,
                    reason, signature, message, created_at, updated_at
                )
                SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns,
                       reason, signature, message, created_at, updated_at
                FROM rejected_uploads;
                DROP TABLE rejected_uploads;
                ALTER TABLE rejected_uploads_v4 RENAME TO rejected_uploads;
                CREATE INDEX IF NOT EXISTS idx_rejected_uploads_root ON rejected_uploads(sync_root_id);
                ",
            )?;
        }
        if need_dirty {
            tx.execute_batch(
                "
                CREATE TABLE dirty_staging_files_v4 (
                    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
                    sync_root_id        INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
                    rel_path            TEXT NOT NULL,
                    parent_box_id       TEXT NOT NULL,
                    box_file_id         TEXT,
                    base_etag           TEXT,
                    base_sha1           TEXT,
                    content_modified_at TEXT,
                    staging_path        TEXT NOT NULL,
                    size                INTEGER NOT NULL DEFAULT 0,
                    local_mtime_ns      INTEGER NOT NULL DEFAULT 0,
                    dirty_state         TEXT NOT NULL DEFAULT 'pending_upload'
                                        CHECK (dirty_state IN ('pending_upload', 'uploading', 'rejected', 'conflict')),
                    rejection_reason    TEXT CHECK (rejection_reason IS NULL OR rejection_reason IN ('forbidden', 'file_size_limit_exceeded', 'storage_quota_exceeded', 'name_conflict', 'case_collision', 'invalid_name')),
                    last_error          TEXT,
                    created_at          TEXT NOT NULL,
                    updated_at          TEXT NOT NULL,
                    UNIQUE(sync_root_id, rel_path)
                );
                INSERT INTO dirty_staging_files_v4 (
                    id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                    content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                    rejection_reason, last_error, created_at, updated_at
                )
                SELECT id, sync_root_id, rel_path, parent_box_id, box_file_id, base_etag, base_sha1,
                       content_modified_at, staging_path, size, local_mtime_ns, dirty_state,
                       rejection_reason, last_error, created_at, updated_at
                FROM dirty_staging_files;
                DROP TABLE dirty_staging_files;
                ALTER TABLE dirty_staging_files_v4 RENAME TO dirty_staging_files;
                CREATE INDEX IF NOT EXISTS idx_dirty_staging_root_state ON dirty_staging_files(sync_root_id, dirty_state);
                CREATE INDEX IF NOT EXISTS idx_dirty_staging_box_file ON dirty_staging_files(sync_root_id, box_file_id);
                ",
            )?;
        }
        tx.commit()?;
        Ok(())
    })();
    let fk_res = conn.execute_batch("PRAGMA foreign_keys = ON;");
    migrate_res?;
    fk_res?;
    Ok(())
}

fn migrate_v1_sync_roots_if_needed(conn: &mut Connection) -> Result<(), DbError> {
    let existing_sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'sync_roots';",
            [],
            |row| row.get(0),
        )
        .optional()?;
    let Some(sql) = existing_sql else {
        return Ok(());
    };
    if sql.contains("'online_only'") && sql.contains("'backup_upload_only'") {
        return Ok(());
    }

    conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
    let migrate_res = (|| -> Result<(), DbError> {
        let tx = conn.transaction()?;
        tx.execute_batch(
            "
            CREATE TABLE sync_roots_v2 (
                id                   INTEGER PRIMARY KEY AUTOINCREMENT,
                box_folder_id        TEXT NOT NULL UNIQUE,
                name                 TEXT NOT NULL,
                sync_mode            TEXT NOT NULL CHECK (sync_mode IN ('active_two_way', 'low_freq_clone', 'online_only', 'backup_upload_only')),
                local_path           TEXT NOT NULL UNIQUE,
                local_override_path  TEXT,
                root_marker_uuid     TEXT NOT NULL UNIQUE,
                expected_mount_point TEXT,
                expected_device_id   INTEGER,
                enabled              INTEGER NOT NULL DEFAULT 1,
                last_full_scan_at    TEXT,
                created_at           TEXT NOT NULL,
                updated_at           TEXT NOT NULL
            );
            INSERT INTO sync_roots_v2 (
                id, box_folder_id, name, sync_mode, local_path, local_override_path,
                root_marker_uuid, expected_mount_point, expected_device_id, enabled,
                last_full_scan_at, created_at, updated_at
            )
            SELECT
                id, box_folder_id, name, sync_mode, local_path, local_override_path,
                root_marker_uuid, expected_mount_point, expected_device_id, enabled,
                last_full_scan_at, created_at, updated_at
            FROM sync_roots;
            DROP TABLE sync_roots;
            ALTER TABLE sync_roots_v2 RENAME TO sync_roots;
            ",
        )?;
        tx.commit()?;
        Ok(())
    })();
    let _ = conn.execute_batch("PRAGMA foreign_keys = ON;");
    migrate_res?;

    let mut fk_stmt = conn.prepare("PRAGMA foreign_key_check;")?;
    let mut fk_rows = fk_stmt.query([])?;
    if let Some(row) = fk_rows.next()? {
        let tbl: String = row.get(0)?;
        return Err(DbError::IntegrityFailed(vec![format!(
            "foreign_key_check failed on table {tbl} after sync_roots migration"
        )]));
    }
    Ok(())
}

pub fn format_utc(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Micros, true)
}

fn rel_path_prefix_bounds(rel_path_prefix: &str) -> Option<(&str, String, String)> {
    let trimmed = rel_path_prefix.trim_matches('/');
    if trimmed.is_empty() {
        None
    } else {
        // ASCII `'/'` (0x2F) + 1 == `'0'` (0x30), so `[trimmed/, trimmed0)` is the exact UTF-8
        // byte range of all descendants under `trimmed/` and uses the `(sync_root_id, rel_path)` index.
        Some((trimmed, format!("{trimmed}/"), format!("{trimmed}0")))
    }
}

fn query_tracked_items_by_prefix_bounded_conn(
    conn: &Connection,
    sync_root_id: i64,
    rel_path_prefix: &str,
    limit: usize,
) -> Result<Vec<TrackedItem>, DbError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(limit.min(512));
    if let Some((trimmed, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix) {
        {
            let mut exact_stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at
                 FROM tracked_items
                 WHERE sync_root_id = ?1 AND rel_path = ?2;",
            )?;
            let mut rows = exact_stmt.query(params![sync_root_id, trimmed])?;
            while out.len() < limit {
                let Some(row) = rows.next()? else { break };
                out.push(row_to_tracked_item(row)?);
            }
        }
        if out.len() < limit {
            let rem_i64 = (limit - out.len()).min(i64::MAX as usize) as i64;
            let mut range_stmt = conn.prepare_cached(
                "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                        size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                        sync_state, last_synced_at, updated_at
                 FROM tracked_items
                 WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3
                 ORDER BY rel_path ASC
                 LIMIT ?4;",
            )?;
            let mut rows = range_stmt.query(params![sync_root_id, lower, upper, rem_i64])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_tracked_item(row)?);
            }
        }
    } else {
        let limit_i64 = limit.min(i64::MAX as usize) as i64;
        let mut stmt = conn.prepare_cached(
            "SELECT box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
                    size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
                    sync_state, last_synced_at, updated_at
             FROM tracked_items
             WHERE sync_root_id = ?1
             ORDER BY rel_path ASC
             LIMIT ?2;",
        )?;
        let mut rows = stmt.query(params![sync_root_id, limit_i64])?;
        while let Some(row) = rows.next()? {
            out.push(row_to_tracked_item(row)?);
        }
    }
    Ok(out)
}

fn has_tracked_file_under_prefix_conn(
    conn: &Connection,
    sync_root_id: i64,
    rel_path_prefix: &str,
) -> Result<bool, DbError> {
    if let Some((trimmed, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix) {
        {
            let mut exact_stmt = conn.prepare_cached(
                "SELECT 1 FROM tracked_items
                 WHERE sync_root_id = ?1 AND rel_path = ?2 AND item_type = 'file'
                 LIMIT 1;",
            )?;
            if exact_stmt
                .query(params![sync_root_id, trimmed])?
                .next()?
                .is_some()
            {
                return Ok(true);
            }
        }
        let mut range_stmt = conn.prepare_cached(
            "SELECT 1 FROM tracked_items
             WHERE sync_root_id = ?1
               AND item_type = 'file'
               AND rel_path >= ?2
               AND rel_path < ?3
             LIMIT 1;",
        )?;
        let mut rows = range_stmt.query(params![sync_root_id, lower, upper])?;
        Ok(rows.next()?.is_some())
    } else {
        let mut stmt = conn.prepare_cached(
            "SELECT 1 FROM tracked_items
             WHERE sync_root_id = ?1 AND item_type = 'file'
             LIMIT 1;",
        )?;
        let mut rows = stmt.query([sync_root_id])?;
        Ok(rows.next()?.is_some())
    }
}

fn reclaim_space_conn(conn: &Connection) -> Result<i64, DbError> {
    let before: i64 = conn.query_row("PRAGMA freelist_count;", [], |r| r.get(0))?;
    if before > 0 {
        // PRAGMA incremental_vacuum yields one row per vacuumed page; we must drain
        // the cursor completely so SQLite frees every freelist page instead of stopping after page 1.
        let mut stmt = conn.prepare("PRAGMA incremental_vacuum;")?;
        let mut rows = stmt.query([])?;
        while rows.next()?.is_some() {}
    }
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    let after: i64 = conn.query_row("PRAGMA freelist_count;", [], |r| r.get(0))?;
    Ok((before - after).max(0))
}

fn upsert_tracked_item_conn(conn: &Connection, item: &TrackedItem) -> Result<(), DbError> {
    let mut stmt = conn.prepare_cached(
        "INSERT INTO tracked_items (
            box_id, sync_root_id, parent_box_id, item_type, rel_path, name,
            size, sha1, etag, remote_modified_at, local_mtime_ns, local_dev, local_ino,
            sync_state, last_synced_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
         ON CONFLICT(box_id) DO UPDATE SET
            sync_root_id = excluded.sync_root_id,
            parent_box_id = excluded.parent_box_id,
            item_type = excluded.item_type,
            rel_path = excluded.rel_path,
            name = excluded.name,
            size = excluded.size,
            sha1 = excluded.sha1,
            etag = excluded.etag,
            remote_modified_at = excluded.remote_modified_at,
            local_mtime_ns = excluded.local_mtime_ns,
            local_dev = excluded.local_dev,
            local_ino = excluded.local_ino,
            sync_state = excluded.sync_state,
            last_synced_at = excluded.last_synced_at,
            updated_at = excluded.updated_at;",
    )?;
    stmt.execute(params![
        item.box_id,
        item.sync_root_id,
        item.parent_box_id,
        item.item_type.as_str(),
        item.rel_path,
        item.name,
        item.size,
        item.sha1,
        item.etag,
        item.remote_modified_at,
        item.local_mtime_ns,
        item.local_dev,
        item.local_ino,
        item.sync_state.as_str(),
        item.last_synced_at,
        item.updated_at,
    ])?;
    Ok(())
}

fn get_sync_root_conn(conn: &Connection, id: i64) -> Result<Option<SyncRoot>, DbError> {
    let mut stmt = conn.prepare(
        "SELECT id, box_folder_id, name, sync_mode, local_path, local_override_path,
                root_marker_uuid, expected_mount_point, expected_device_id, enabled,
                last_full_scan_at, created_at, updated_at
         FROM sync_roots
         WHERE id = ?1;",
    )?;
    let mut rows = stmt.query([id])?;
    if let Some(row) = rows.next()? {
        Ok(Some(row_to_sync_root(row)?))
    } else {
        Ok(None)
    }
}

fn row_to_sync_root(row: &rusqlite::Row<'_>) -> Result<SyncRoot, DbError> {
    let sync_mode_str: String = row.get(3)?;
    let enabled_int: i64 = row.get(9)?;
    Ok(SyncRoot {
        id: row.get(0)?,
        box_folder_id: row.get(1)?,
        name: row.get(2)?,
        sync_mode: SyncMode::parse(&sync_mode_str)?,
        local_path: row.get(4)?,
        local_override_path: row.get(5)?,
        root_marker_uuid: row.get(6)?,
        expected_mount_point: row.get(7)?,
        expected_device_id: row.get(8)?,
        enabled: enabled_int != 0,
        last_full_scan_at: row.get(10)?,
        created_at: row.get(11)?,
        updated_at: row.get(12)?,
    })
}

fn row_to_tracked_item(row: &rusqlite::Row<'_>) -> Result<TrackedItem, DbError> {
    let item_type_str: String = row.get(3)?;
    let sync_state_str: String = row.get(13)?;
    Ok(TrackedItem {
        box_id: row.get(0)?,
        sync_root_id: row.get(1)?,
        parent_box_id: row.get(2)?,
        item_type: ItemType::parse(&item_type_str)?,
        rel_path: row.get(4)?,
        name: row.get(5)?,
        size: row.get(6)?,
        sha1: row.get(7)?,
        etag: row.get(8)?,
        remote_modified_at: row.get(9)?,
        local_mtime_ns: row.get(10)?,
        local_dev: row.get(11)?,
        local_ino: row.get(12)?,
        sync_state: SyncState::parse(&sync_state_str)?,
        last_synced_at: row.get(14)?,
        updated_at: row.get(15)?,
    })
}

fn row_to_transfer_session(row: &rusqlite::Row<'_>) -> Result<TransferSession, DbError> {
    let dir_str: String = row.get(4)?;
    Ok(TransferSession {
        session_id: row.get(0)?,
        sync_root_id: row.get(1)?,
        box_item_id: row.get(2)?,
        rel_path: row.get(3)?,
        direction: TransferDirection::parse(&dir_str)?,
        local_temp_path: row.get(5)?,
        total_size: row.get(6)?,
        part_size: row.get(7)?,
        completed_parts_json: row.get(8)?,
        etag: row.get(9)?,
        expires_at: row.get(10)?,
        created_at: row.get(11)?,
        updated_at: row.get(12)?,
    })
}

fn row_to_rejected_upload(row: &rusqlite::Row<'_>) -> Result<RejectedUpload, DbError> {
    let item_type_str: String = row.get(3)?;
    let reason_str: String = row.get(6)?;
    Ok(RejectedUpload {
        id: row.get(0)?,
        sync_root_id: row.get(1)?,
        rel_path: row.get(2)?,
        item_type: ItemType::parse(&item_type_str)?,
        size: row.get(4)?,
        mtime_ns: row.get(5)?,
        reason: UploadRejectionReason::parse(&reason_str)?,
        signature: row.get(7)?,
        message: row.get(8)?,
        created_at: row.get(9)?,
        updated_at: row.get(10)?,
    })
}

fn row_to_pinned_item(row: &rusqlite::Row<'_>) -> Result<PinnedItem, DbError> {
    let item_type_str: String = row.get(3)?;
    let hydrated_int: i64 = row.get(9)?;
    Ok(PinnedItem {
        id: row.get(0)?,
        sync_root_id: row.get(1)?,
        box_id: row.get(2)?,
        item_type: ItemType::parse(&item_type_str)?,
        rel_path: row.get(4)?,
        pinned_path: row.get(5)?,
        expected_size: row.get(6)?,
        expected_sha1: row.get(7)?,
        expected_etag: row.get(8)?,
        hydrated: hydrated_int != 0,
        created_at: row.get(10)?,
        updated_at: row.get(11)?,
    })
}

fn row_to_dirty_staging_file(row: &rusqlite::Row<'_>) -> Result<DirtyStagingFile, DbError> {
    let dirty_state_str: String = row.get(11)?;
    let rejection_opt: Option<String> = row.get(12)?;
    let rejection_reason = match rejection_opt {
        Some(s) => Some(UploadRejectionReason::parse(&s)?),
        None => None,
    };
    Ok(DirtyStagingFile {
        id: row.get(0)?,
        sync_root_id: row.get(1)?,
        rel_path: row.get(2)?,
        parent_box_id: row.get(3)?,
        box_file_id: row.get(4)?,
        base_etag: row.get(5)?,
        base_sha1: row.get(6)?,
        content_modified_at: row.get(7)?,
        staging_path: row.get(8)?,
        size: row.get(9)?,
        local_mtime_ns: row.get(10)?,
        dirty_state: DirtyStagingState::parse(&dirty_state_str)?,
        rejection_reason,
        last_error: row.get(13)?,
        created_at: row.get(14)?,
        updated_at: row.get(15)?,
    })
}

const SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS meta (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_roots (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    box_folder_id        TEXT NOT NULL UNIQUE,
    name                 TEXT NOT NULL,
    sync_mode            TEXT NOT NULL CHECK (sync_mode IN ('active_two_way', 'low_freq_clone', 'online_only', 'backup_upload_only')),
    local_path           TEXT NOT NULL UNIQUE,
    local_override_path  TEXT,
    root_marker_uuid     TEXT NOT NULL UNIQUE,
    expected_mount_point TEXT,
    expected_device_id   INTEGER,
    enabled              INTEGER NOT NULL DEFAULT 1,
    last_full_scan_at    TEXT,
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS exclusion_rules (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    sync_root_id INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
    rule_type    TEXT NOT NULL CHECK (rule_type IN ('box_item_id', 'rel_path', 'glob')),
    pattern      TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    UNIQUE(sync_root_id, rule_type, pattern)
);

CREATE TABLE IF NOT EXISTS tracked_items (
    box_id             TEXT PRIMARY KEY NOT NULL,
    sync_root_id       INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
    parent_box_id      TEXT,
    item_type          TEXT NOT NULL CHECK (item_type IN ('file', 'folder')),
    rel_path           TEXT NOT NULL,
    name               TEXT NOT NULL,
    size               INTEGER NOT NULL DEFAULT 0,
    sha1               TEXT,
    etag               TEXT,
    remote_modified_at TEXT,
    local_mtime_ns     INTEGER,
    local_dev          INTEGER,
    local_ino          INTEGER,
    sync_state         TEXT NOT NULL DEFAULT 'synced'
                       CHECK (sync_state IN ('synced', 'pending_upload', 'pending_download', 'conflict_pending_user', 'error')),
    last_synced_at     TEXT,
    updated_at         TEXT NOT NULL,
    UNIQUE(sync_root_id, rel_path)
);

CREATE INDEX IF NOT EXISTS idx_tracked_items_parent_v3 ON tracked_items(parent_box_id, sync_root_id, name);
CREATE INDEX IF NOT EXISTS idx_tracked_items_dev_ino_v2 ON tracked_items(local_dev, local_ino)
    WHERE local_dev IS NOT NULL AND local_ino IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_tracked_items_non_synced ON tracked_items(sync_state)
    WHERE sync_state IN ('pending_upload', 'pending_download', 'conflict_pending_user', 'error');
CREATE INDEX IF NOT EXISTS idx_tracked_items_root_file_size ON tracked_items(sync_root_id, size)
    WHERE item_type = 'file';
CREATE INDEX IF NOT EXISTS idx_tracked_items_root_folders ON tracked_items(sync_root_id, rel_path)
    WHERE item_type = 'folder';
CREATE INDEX IF NOT EXISTS idx_tracked_items_null_parent ON tracked_items(sync_root_id, rel_path) WHERE parent_box_id IS NULL;

CREATE TABLE IF NOT EXISTS tracked_root_counts (
    sync_root_id INTEGER PRIMARY KEY REFERENCES sync_roots(id) ON DELETE CASCADE,
    item_count   INTEGER NOT NULL DEFAULT 0
);

CREATE TRIGGER IF NOT EXISTS trg_tracked_counts_ins
AFTER INSERT ON tracked_items
BEGIN
    INSERT INTO tracked_root_counts (sync_root_id, item_count)
    VALUES (NEW.sync_root_id, 1)
    ON CONFLICT(sync_root_id) DO UPDATE SET item_count = item_count + 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_tracked_counts_del
AFTER DELETE ON tracked_items
BEGIN
    UPDATE tracked_root_counts
    SET item_count = MAX(0, item_count - 1)
    WHERE sync_root_id = OLD.sync_root_id;
END;

CREATE TRIGGER IF NOT EXISTS trg_tracked_counts_upd_root
AFTER UPDATE OF sync_root_id ON tracked_items
WHEN OLD.sync_root_id != NEW.sync_root_id
BEGIN
    UPDATE tracked_root_counts
    SET item_count = MAX(0, item_count - 1)
    WHERE sync_root_id = OLD.sync_root_id;
    INSERT INTO tracked_root_counts (sync_root_id, item_count)
    VALUES (NEW.sync_root_id, 1)
    ON CONFLICT(sync_root_id) DO UPDATE SET item_count = item_count + 1;
END;

CREATE TABLE IF NOT EXISTS transfer_sessions (
    session_id           TEXT PRIMARY KEY NOT NULL,
    sync_root_id         INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
    box_item_id          TEXT,
    rel_path             TEXT NOT NULL,
    direction            TEXT NOT NULL CHECK (direction IN ('upload', 'download')),
    local_temp_path      TEXT,
    total_size           INTEGER NOT NULL DEFAULT 0,
    part_size            INTEGER NOT NULL DEFAULT 0,
    completed_parts_json TEXT NOT NULL DEFAULT '[]',
    etag                 TEXT,
    expires_at           TEXT NOT NULL,
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_transfer_sessions_root ON transfer_sessions(sync_root_id);
CREATE INDEX IF NOT EXISTS idx_transfer_sessions_root_rel ON transfer_sessions(sync_root_id, rel_path);
CREATE INDEX IF NOT EXISTS idx_transfer_sessions_expires ON transfer_sessions(expires_at);

CREATE TABLE IF NOT EXISTS rejected_uploads (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    sync_root_id INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
    rel_path     TEXT NOT NULL,
    item_type    TEXT NOT NULL CHECK (item_type IN ('file', 'folder')),
    size         INTEGER NOT NULL DEFAULT 0,
    mtime_ns     INTEGER NOT NULL DEFAULT 0,
    reason       TEXT NOT NULL CHECK (reason IN ('forbidden', 'file_size_limit_exceeded', 'storage_quota_exceeded', 'name_conflict', 'case_collision', 'invalid_name')),
    signature    TEXT NOT NULL,
    message      TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL,
    UNIQUE(sync_root_id, rel_path)
);

CREATE INDEX IF NOT EXISTS idx_rejected_uploads_root ON rejected_uploads(sync_root_id);

CREATE TABLE IF NOT EXISTS pinned_items (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    sync_root_id  INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
    box_id        TEXT NOT NULL,
    item_type     TEXT NOT NULL CHECK (item_type IN ('file', 'folder')),
    rel_path      TEXT NOT NULL,
    pinned_path   TEXT,
    expected_size INTEGER,
    expected_sha1 TEXT,
    expected_etag TEXT,
    hydrated      INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    UNIQUE(sync_root_id, box_id)
);

CREATE INDEX IF NOT EXISTS idx_pinned_items_root_rel ON pinned_items(sync_root_id, rel_path);

CREATE TABLE IF NOT EXISTS dirty_staging_files (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    sync_root_id        INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
    rel_path            TEXT NOT NULL,
    parent_box_id       TEXT NOT NULL,
    box_file_id         TEXT,
    base_etag           TEXT,
    base_sha1           TEXT,
    content_modified_at TEXT,
    staging_path        TEXT NOT NULL,
    size                INTEGER NOT NULL DEFAULT 0,
    local_mtime_ns      INTEGER NOT NULL DEFAULT 0,
    dirty_state         TEXT NOT NULL DEFAULT 'pending_upload'
                        CHECK (dirty_state IN ('pending_upload', 'uploading', 'rejected', 'conflict')),
    rejection_reason    TEXT CHECK (rejection_reason IS NULL OR rejection_reason IN ('forbidden', 'file_size_limit_exceeded', 'storage_quota_exceeded', 'name_conflict', 'case_collision', 'invalid_name')),
    last_error          TEXT,
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL,
    UNIQUE(sync_root_id, rel_path)
);

CREATE INDEX IF NOT EXISTS idx_dirty_staging_root_state ON dirty_staging_files(sync_root_id, dirty_state);
CREATE INDEX IF NOT EXISTS idx_dirty_staging_box_file ON dirty_staging_files(sync_root_id, box_file_id);

CREATE TABLE IF NOT EXISTS activity_log (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at   TEXT NOT NULL,
    level        TEXT NOT NULL CHECK (level IN ('debug', 'info', 'warn', 'error')),
    category     TEXT NOT NULL,
    sync_root_id INTEGER REFERENCES sync_roots(id) ON DELETE SET NULL,
    box_id       TEXT,
    rel_path     TEXT,
    message      TEXT NOT NULL,
    details_json TEXT
);

CREATE TRIGGER IF NOT EXISTS trg_activity_log_cap
AFTER INSERT ON activity_log
BEGIN
    DELETE FROM activity_log
    WHERE id IN (
        SELECT id FROM activity_log
        ORDER BY id DESC
        LIMIT -1 OFFSET 1000
    );
END;

CREATE TABLE IF NOT EXISTS pending_operations (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    priority     INTEGER NOT NULL,
    op_kind      TEXT NOT NULL,
    dedup_key    TEXT NOT NULL,
    sync_root_id INTEGER REFERENCES sync_roots(id) ON DELETE CASCADE,
    label        TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'queued'
                 CHECK (status IN ('queued', 'running', 'preempted')),
    attempts     INTEGER NOT NULL DEFAULT 0,
    not_before   TEXT,
    last_error   TEXT,
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pending_ops_sched ON pending_operations(priority ASC, id ASC);
CREATE INDEX IF NOT EXISTS idx_pending_ops_dedup ON pending_operations(dedup_key, status);

CREATE TABLE IF NOT EXISTS global_ignore_rules (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    pattern    TEXT NOT NULL UNIQUE,
    enabled    INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS global_ignore_presets (
    preset_id  TEXT PRIMARY KEY NOT NULL,
    enabled    INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);
";

fn list_exclusion_rules_conn(
    conn: &Connection,
    sync_root_id: i64,
) -> Result<Vec<ExclusionRule>, DbError> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, sync_root_id, rule_type, pattern, created_at
         FROM exclusion_rules
         WHERE sync_root_id = ?1
         ORDER BY id ASC;",
    )?;
    let mut rows = stmt.query([sync_root_id])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let rt: String = row.get(2)?;
        out.push(ExclusionRule {
            id: row.get(0)?,
            sync_root_id: row.get(1)?,
            rule_type: ExclusionRuleType::parse(&rt)?,
            pattern: row.get(3)?,
            created_at: row.get(4)?,
        });
    }
    Ok(out)
}

fn list_global_ignore_rules_conn(conn: &Connection) -> Result<Vec<GlobalIgnoreRule>, DbError> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, pattern, enabled, created_at
         FROM global_ignore_rules
         ORDER BY id ASC;",
    )?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(GlobalIgnoreRule {
            id: row.get(0)?,
            pattern: row.get(1)?,
            enabled: row.get::<_, i64>(2)? != 0,
            created_at: row.get(3)?,
        });
    }
    Ok(out)
}

fn list_enabled_ignore_presets_conn(conn: &Connection) -> Result<Vec<IgnorePresetId>, DbError> {
    let mut stmt = conn.prepare_cached(
        "SELECT preset_id
         FROM global_ignore_presets
         WHERE enabled != 0
         ORDER BY preset_id ASC;",
    )?;
    let mut rows = stmt.query([])?;
    let mut raw_set = HashSet::new();
    while let Some(row) = rows.next()? {
        let s: String = row.get(0)?;
        if let Some(p) = IgnorePresetId::parse(&s) {
            raw_set.insert(p);
        }
    }
    Ok(IgnorePresetId::ALL
        .iter()
        .copied()
        .filter(|p| raw_set.contains(p))
        .collect())
}

fn load_global_ignore_config_conn(conn: &Connection) -> Result<GlobalIgnoreConfig, DbError> {
    Ok(GlobalIgnoreConfig {
        enabled_presets: list_enabled_ignore_presets_conn(conn)?,
        custom_rules: list_global_ignore_rules_conn(conn)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn combined_sqlite_bytes(db_path: &Path) -> u64 {
        let mut total = fs::metadata(db_path).map(|m| m.len()).unwrap_or(0);
        let wal = Path::new(&format!("{}-wal", db_path.display())).to_path_buf();
        if wal.exists() {
            total += fs::metadata(&wal).map(|m| m.len()).unwrap_or(0);
        }
        total
    }

    fn make_mock_items(sync_root_id: i64, prefix: &str, count: usize) -> Vec<TrackedItem> {
        let now = format_utc(Utc::now());
        (0..count)
            .map(|i| TrackedItem {
                box_id: format!("{prefix}-box-{i:06}"),
                sync_root_id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::File,
                rel_path: format!("{prefix}/sub_{:02}/dataset_file_{i:06}.bin", i % 50),
                name: format!("dataset_file_{i:06}.bin"),
                size: 1024 * (i as i64 + 1),
                sha1: Some(format!("{i:040x}")),
                etag: Some(format!("etag-{i}")),
                remote_modified_at: Some(now.clone()),
                local_mtime_ns: Some(1_700_000_000_000_000_000 + i as i64),
                local_dev: Some(2049),
                local_ino: Some(100_000 + i as i64),
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
            })
            .collect()
    }

    #[test]
    fn test_sqlite_pragmas_and_quick_check_on_fresh_and_reopened_db() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("state.sqlite");

        {
            let store = StateStore::open(&db_path).unwrap();
            let pragmas = store.pragma_status().unwrap();
            assert_eq!(pragmas.journal_mode.to_lowercase(), "wal");
            assert_eq!(pragmas.auto_vacuum, 2);
            assert_eq!(pragmas.foreign_keys, 1);
            assert_eq!(pragmas.synchronous, 1);
            assert_eq!(pragmas.wal_autocheckpoint, 1000);
            store.quick_check().unwrap();
        }

        let reopened = StateStore::open(&db_path).unwrap();
        let pragmas = reopened.pragma_status().unwrap();
        assert_eq!(pragmas.journal_mode.to_lowercase(), "wal");
        assert_eq!(pragmas.auto_vacuum, 2);
        reopened.quick_check().unwrap();

        #[cfg(unix)]
        {
            let mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn test_activity_log_ring_buffer_trigger_caps_at_1000_rows() {
        let tmp = TempDir::new().unwrap();
        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();

        for i in 0..1500usize {
            store
                .log_activity(&NewActivityEntry {
                    level: ActivityLevel::Info,
                    category: "sync".to_string(),
                    sync_root_id: None,
                    box_id: None,
                    rel_path: None,
                    message: format!("event-{i:04}"),
                    details_json: None,
                })
                .unwrap();
        }

        assert_eq!(
            store.activity_log_count().unwrap(),
            ACTIVITY_LOG_MAX_ROWS as i64
        );
        let recent = store.recent_activity(1000).unwrap();
        assert_eq!(recent.len(), 1000);
        assert_eq!(recent.first().unwrap().message, "event-1499");
        assert_eq!(recent.last().unwrap().message, "event-0500");
    }

    #[test]
    fn test_deselect_10k_rows_vacuums_and_shrinks_db_file() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("state.sqlite");
        let store = StateStore::open(&db_path).unwrap();

        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "12345".to_string(),
                name: "Research".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: tmp.path().join("Box/Research").display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-research-1".to_string(),
                expected_mount_point: Some("/".to_string()),
                expected_device_id: Some(1),
                enabled: true,
            })
            .unwrap();

        let items = make_mock_items(root.id, "research", 10_000);
        store.bulk_upsert_tracked_items(&items).unwrap();
        assert_eq!(store.count_tracked_items().unwrap(), 10_000);
        store.reclaim_space().unwrap();

        let before_pragmas = store.pragma_status().unwrap();
        let before_bytes = combined_sqlite_bytes(&db_path);
        assert!(
            before_bytes > 500_000,
            "expected >500 KB, got {before_bytes}"
        );

        let report = store.deselect_sync_root(root.id).unwrap();
        assert_eq!(report.deleted_items, 10_000);
        assert!(report.reclaimed_pages > 0);
        assert_eq!(store.count_tracked_items().unwrap(), 0);

        let after_pragmas = store.pragma_status().unwrap();
        let after_bytes = combined_sqlite_bytes(&db_path);
        assert_eq!(after_pragmas.freelist_count, 0);
        assert!(
            after_pragmas.page_count < before_pragmas.page_count / 5,
            "page_count did not shrink enough: before={}, after={}",
            before_pragmas.page_count,
            after_pragmas.page_count
        );
        assert!(
            after_bytes < before_bytes / 5,
            "db bytes did not shrink by >80%: before={before_bytes}, after={after_bytes}"
        );
    }

    #[test]
    fn test_deselect_subtree_shrinks_only_target_prefix() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("state.sqlite");
        let store = StateStore::open(&db_path).unwrap();

        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "0".to_string(),
                name: "Box".to_string(),
                sync_mode: SyncMode::LowFreqClone,
                local_path: tmp.path().join("Box").display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-root-0".to_string(),
                expected_mount_point: Some("/".to_string()),
                expected_device_id: Some(1),
                enabled: true,
            })
            .unwrap();

        let mut items = make_mock_items(root.id, "BigFolder", 5_000);
        items.extend(make_mock_items(root.id, "KeepFolder", 100));
        store.bulk_upsert_tracked_items(&items).unwrap();
        store.reclaim_space().unwrap();

        let before_bytes = combined_sqlite_bytes(&db_path);
        let report = store.deselect_subtree(root.id, "BigFolder").unwrap();
        assert_eq!(report.deleted_items, 5_000);
        assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 100);

        let after_bytes = combined_sqlite_bytes(&db_path);
        assert!(
            after_bytes < before_bytes / 4,
            "subtree deselect did not shrink enough: before={before_bytes}, after={after_bytes}"
        );
    }

    #[test]
    fn test_count_and_list_all_tracked_items_by_state_across_roots() {
        let tmp = TempDir::new().unwrap();
        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();

        let r1 = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "100".to_string(),
                name: "Root1".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: tmp.path().join("R1").display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-r1".to_string(),
                expected_mount_point: Some("/".to_string()),
                expected_device_id: Some(1),
                enabled: true,
            })
            .unwrap();
        let r2 = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "200".to_string(),
                name: "Root2".to_string(),
                sync_mode: SyncMode::LowFreqClone,
                local_path: tmp.path().join("R2").display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-r2".to_string(),
                expected_mount_point: Some("/".to_string()),
                expected_device_id: Some(1),
                enabled: true,
            })
            .unwrap();

        let now = format_utc(Utc::now());
        let mk = |box_id: &str, root_id: i64, rel: &str, state: SyncState| TrackedItem {
            box_id: box_id.to_string(),
            sync_root_id: root_id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::File,
            rel_path: rel.to_string(),
            name: rel.to_string(),
            size: 1024,
            sha1: None,
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            sync_state: state,
            last_synced_at: None,
            updated_at: now.clone(),
        };

        store
            .bulk_upsert_tracked_items(&[
                mk("b1", r1.id, "a.bin", SyncState::ConflictPendingUser),
                mk("b2", r1.id, "ok.txt", SyncState::Synced),
                mk("b3", r2.id, "b.bin", SyncState::ConflictPendingUser),
            ])
            .unwrap();

        assert_eq!(
            store
                .count_tracked_items_by_state(SyncState::ConflictPendingUser)
                .unwrap(),
            2
        );
        let conflicts = store
            .list_all_tracked_items_by_state(SyncState::ConflictPendingUser)
            .unwrap();
        assert_eq!(conflicts.len(), 2);
        assert_eq!(conflicts[0].box_id, "b1");
        assert_eq!(conflicts[1].box_id, "b3");
    }

    #[test]
    fn test_sync_root_lookup_mode_paths_and_marker_updates() {
        let tmp = TempDir::new().unwrap();
        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();

        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "777".to_string(),
                name: "Projects".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: tmp.path().join("Box/Projects").display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-old".to_string(),
                expected_mount_point: Some("/".to_string()),
                expected_device_id: Some(10),
                enabled: true,
            })
            .unwrap();

        let by_box = store
            .get_sync_root_by_box_folder_id("777")
            .unwrap()
            .unwrap();
        assert_eq!(by_box.id, root.id);
        assert!(store
            .get_sync_root_by_box_folder_id("nonexistent")
            .unwrap()
            .is_none());

        let updated_mode = store
            .update_sync_root_mode(root.id, SyncMode::LowFreqClone)
            .unwrap();
        assert_eq!(updated_mode.sync_mode, SyncMode::LowFreqClone);

        let override_dir = tmp.path().join("mnt/drive/Projects");
        let updated_paths = store
            .update_sync_root_paths(
                root.id,
                &root.local_path,
                Some(&override_dir.display().to_string()),
                Some("/mnt/drive"),
                Some(42),
            )
            .unwrap();
        assert_eq!(
            updated_paths.local_override_path.as_deref(),
            Some(override_dir.to_string_lossy().as_ref())
        );
        assert_eq!(
            updated_paths.expected_mount_point.as_deref(),
            Some("/mnt/drive")
        );
        assert_eq!(updated_paths.expected_device_id, Some(42));

        let updated_marker = store
            .update_sync_root_marker(root.id, "uuid-new", Some("/"), Some(99))
            .unwrap();
        assert_eq!(updated_marker.root_marker_uuid, "uuid-new");
        assert_eq!(updated_marker.expected_mount_point.as_deref(), Some("/"));
        assert_eq!(updated_marker.expected_device_id, Some(99));
    }

    #[test]
    fn test_enum_parse_errors_and_meta_exclusion_tracked_helpers() {
        assert!(matches!(
            SyncMode::parse("invalid"),
            Err(DbError::InvalidEnum(_))
        ));
        assert!(matches!(
            ItemType::parse("web_link"),
            Err(DbError::InvalidEnum(_))
        ));
        assert!(matches!(
            SyncState::parse("unknown"),
            Err(DbError::InvalidEnum(_))
        ));
        assert!(matches!(
            TransferDirection::parse("sideways"),
            Err(DbError::InvalidEnum(_))
        ));
        assert!(matches!(
            ActivityLevel::parse("trace"),
            Err(DbError::InvalidEnum(_))
        ));
        assert!(matches!(
            ExclusionRuleType::parse("regex"),
            Err(DbError::InvalidEnum(_))
        ));

        let tmp = TempDir::new().unwrap();
        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();

        // Meta delete & stream cursor
        store.set_event_stream_position("pos-42").unwrap();
        assert_eq!(
            store.event_stream_position().unwrap().as_deref(),
            Some("pos-42")
        );
        assert!(store.delete_meta("event_stream_position").unwrap());
        assert!(!store.delete_meta("event_stream_position").unwrap());
        assert!(store.event_stream_position().unwrap().is_none());

        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "888".to_string(),
                name: "Data".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: tmp.path().join("Data").display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-888".to_string(),
                expected_mount_point: Some("/".to_string()),
                expected_device_id: Some(1),
                enabled: true,
            })
            .unwrap();

        // Sync root enable/disable & NotFound error
        store.set_sync_root_enabled(root.id, false).unwrap();
        assert!(!store.get_sync_root(root.id).unwrap().unwrap().enabled);
        assert!(matches!(
            store.set_sync_root_enabled(999_999, true),
            Err(DbError::NotFound(_))
        ));

        // Exclusion rule CRUD
        let rule = store
            .add_exclusion_rule(root.id, ExclusionRuleType::RelPath, "Archive_100%")
            .unwrap();
        assert_eq!(store.list_exclusion_rules(root.id).unwrap().len(), 1);
        assert!(store.remove_exclusion_rule(rule.id).unwrap());
        assert!(!store.remove_exclusion_rule(rule.id).unwrap());

        // Tracked item helpers + LIKE escaping with `%`, `_`, `\`
        let now = format_utc(Utc::now());
        let item_special = TrackedItem {
            box_id: "item-spec".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("888".to_string()),
            item_type: ItemType::File,
            rel_path: "100%_raw\\dir/data.csv".to_string(),
            name: "data.csv".to_string(),
            size: 128,
            sha1: Some("a".repeat(40)),
            etag: Some("e1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(1000),
            local_dev: Some(77),
            local_ino: Some(9001),
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
        };
        let item_other = TrackedItem {
            box_id: "item-other".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("888".to_string()),
            item_type: ItemType::File,
            rel_path: "100X_raw_dir/keep.csv".to_string(),
            name: "keep.csv".to_string(),
            size: 64,
            sha1: Some("b".repeat(40)),
            etag: Some("e2".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(1000),
            local_dev: Some(77),
            local_ino: Some(9002),
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now,
        };
        store
            .bulk_upsert_tracked_items(&[item_special.clone(), item_other])
            .unwrap();

        assert_eq!(
            store
                .find_tracked_item_by_dev_ino(root.id, 77, 9001)
                .unwrap()
                .unwrap()
                .box_id,
            "item-spec"
        );
        assert_eq!(
            store
                .get_tracked_item_by_rel_path(root.id, "100%_raw\\dir/data.csv")
                .unwrap()
                .unwrap()
                .box_id,
            "item-spec"
        );

        // LIKE metacharacters must only match the literal prefix
        let under = store
            .list_tracked_items_under_prefix(root.id, "100%_raw\\dir")
            .unwrap();
        assert_eq!(under.len(), 1);
        assert_eq!(under[0].box_id, "item-spec");

        store
            .update_tracked_item_state("item-spec", SyncState::Error)
            .unwrap();
        assert_eq!(
            store
                .get_tracked_item_by_box_id("item-spec")
                .unwrap()
                .unwrap()
                .sync_state,
            SyncState::Error
        );
        assert!(matches!(
            store.update_tracked_item_state("missing-box-id", SyncState::Synced),
            Err(DbError::NotFound(_))
        ));

        let rep = store.deselect_subtree(root.id, "100%_raw\\dir").unwrap();
        assert_eq!(rep.deleted_items, 1);
        assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 1);

        for i in 0..15 {
            store
                .log_activity(&NewActivityEntry {
                    level: ActivityLevel::Info,
                    category: "test".to_string(),
                    sync_root_id: Some(root.id),
                    box_id: None,
                    rel_path: None,
                    message: format!("row-{i}"),
                    details_json: None,
                })
                .unwrap();
        }
        assert_eq!(store.prune_activity_log(5).unwrap(), 10);
        assert_eq!(store.activity_log_count().unwrap(), 5);
    }

    #[test]
    fn test_tracked_prefix_folders_and_direct_children_queries() {
        let tmp = TempDir::new().unwrap();
        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "0".to_string(),
                name: "Box".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: "/tmp/box".to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-direct".to_string(),
                expected_mount_point: Some("/".to_string()),
                expected_device_id: Some(1),
                enabled: true,
            })
            .unwrap();

        let mk = |box_id: &str, parent: Option<&str>, ty: ItemType, rel: &str| TrackedItem {
            box_id: box_id.to_string(),
            sync_root_id: root.id,
            parent_box_id: parent.map(str::to_string),
            item_type: ty,
            rel_path: rel.to_string(),
            name: rel.rsplit('/').next().unwrap_or(rel).to_string(),
            size: 10,
            sha1: None,
            etag: Some("e1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: None,
            updated_at: format_utc(Utc::now()),
        };

        store
            .bulk_upsert_tracked_items(&[
                mk("fld-a", Some("0"), ItemType::Folder, "a"),
                mk("fld-a-sub", Some("fld-a"), ItemType::Folder, "a/sub"),
                mk("fil-root-legacy", None, ItemType::File, "top.txt"),
                mk("fil-a-1", Some("fld-a"), ItemType::File, "a/one.txt"),
                mk("fil-a-legacy", None, ItemType::File, "a/legacy.txt"),
                mk(
                    "fil-a-deep",
                    Some("fld-a-sub"),
                    ItemType::File,
                    "a/sub/deep.txt",
                ),
                mk(
                    "fil-a-deep-legacy",
                    None,
                    ItemType::File,
                    "a/sub/deep_legacy.txt",
                ),
            ])
            .unwrap();

        let folders = store.list_tracked_folders_for_root(root.id).unwrap();
        let folder_ids: Vec<&str> = folders.iter().map(|f| f.box_id.as_str()).collect();
        assert_eq!(folder_ids, vec!["fld-a", "fld-a-sub"]);

        let root_children = store
            .list_direct_tracked_children(root.id, "0", "")
            .unwrap();
        let root_ids: Vec<&str> = root_children.iter().map(|f| f.box_id.as_str()).collect();
        assert_eq!(root_ids, vec!["fld-a", "fil-root-legacy"]);

        let a_children = store
            .list_direct_tracked_children(root.id, "fld-a", "a")
            .unwrap();
        let a_ids: Vec<&str> = a_children.iter().map(|f| f.box_id.as_str()).collect();
        assert_eq!(a_ids, vec!["fil-a-legacy", "fil-a-1", "fld-a-sub"]);

        let prefix_sub = store
            .list_tracked_items_by_prefix(root.id, "a/sub")
            .unwrap();
        assert_eq!(prefix_sub.len(), 3);
    }

    #[test]
    fn test_rejected_uploads_signature_matching_and_deselect_cleanup() {
        let tmp = TempDir::new().unwrap();
        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "0".to_string(),
                name: "Box".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: "/tmp/box".to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-rej".to_string(),
                expected_mount_point: Some("/".to_string()),
                expected_device_id: Some(1),
                enabled: true,
            })
            .unwrap();

        let r1 = store
            .upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: root.id,
                rel_path: "sub/oversize.mp4".to_string(),
                item_type: ItemType::File,
                size: 300_000_000,
                mtime_ns: 1_700_000_000_000,
                reason: UploadRejectionReason::FileSizeLimitExceeded,
                message: "exceeds 250 MB cap".to_string(),
            })
            .unwrap();
        assert!(r1.matches_local(ItemType::File, 300_000_000, 1_700_000_000_000));
        assert!(!r1.matches_local(ItemType::File, 200_000_000, 1_700_000_000_000));
        assert!(!r1.matches_local(ItemType::File, 300_000_000, 1_700_000_000_001));

        store
            .upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: root.id,
                rel_path: "keep/quota.iso".to_string(),
                item_type: ItemType::File,
                size: 50_000,
                mtime_ns: 999,
                reason: UploadRejectionReason::StorageQuotaExceeded,
                message: "quota full".to_string(),
            })
            .unwrap();

        assert_eq!(store.count_rejected_uploads().unwrap(), 2);
        let sub_only = store
            .list_rejected_uploads_by_prefix(root.id, "sub")
            .unwrap();
        assert_eq!(sub_only.len(), 1);
        assert_eq!(sub_only[0].rel_path, "sub/oversize.mp4");

        // deselect_subtree removes rejected_uploads under `sub` while keeping `keep/quota.iso`
        store.deselect_subtree(root.id, "sub").unwrap();
        assert!(store
            .get_rejected_upload(root.id, "sub/oversize.mp4")
            .unwrap()
            .is_none());
        assert_eq!(store.count_rejected_uploads().unwrap(), 1);

        // deselect_sync_root cascades remaining rejected_uploads and runs incremental_vacuum
        store.deselect_sync_root(root.id).unwrap();
        assert_eq!(store.count_rejected_uploads().unwrap(), 0);
    }

    #[test]
    fn test_sync_mode_online_only_roundtrip_and_v1_schema_migration_preserves_children() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("legacy_v1.sqlite");

        // Build a genuine v0.2.0 (schema_version=1) SQLite file with the two-variant CHECK constraint.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.pragma_update(None, "auto_vacuum", "INCREMENTAL")
                .unwrap();
            conn.execute_batch(
                "
                PRAGMA journal_mode = WAL;
                PRAGMA foreign_keys = ON;
                CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
                INSERT INTO meta VALUES ('schema_version', '1', '2026-11-01T00:00:00Z');
                CREATE TABLE sync_roots (
                    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
                    box_folder_id        TEXT NOT NULL UNIQUE,
                    name                 TEXT NOT NULL,
                    sync_mode            TEXT NOT NULL CHECK (sync_mode IN ('active_two_way', 'low_freq_clone')),
                    local_path           TEXT NOT NULL UNIQUE,
                    local_override_path  TEXT,
                    root_marker_uuid     TEXT NOT NULL UNIQUE,
                    expected_mount_point TEXT,
                    expected_device_id   INTEGER,
                    enabled              INTEGER NOT NULL DEFAULT 1,
                    last_full_scan_at    TEXT,
                    created_at           TEXT NOT NULL,
                    updated_at           TEXT NOT NULL
                );
                CREATE TABLE tracked_items (
                    box_id             TEXT PRIMARY KEY NOT NULL,
                    sync_root_id       INTEGER NOT NULL REFERENCES sync_roots(id) ON DELETE CASCADE,
                    parent_box_id      TEXT,
                    item_type          TEXT NOT NULL CHECK (item_type IN ('file', 'folder')),
                    rel_path           TEXT NOT NULL,
                    name               TEXT NOT NULL,
                    size               INTEGER NOT NULL DEFAULT 0,
                    sha1               TEXT,
                    etag               TEXT,
                    remote_modified_at TEXT,
                    local_mtime_ns     INTEGER,
                    local_dev          INTEGER,
                    local_ino          INTEGER,
                    sync_state         TEXT NOT NULL DEFAULT 'synced',
                    last_synced_at     TEXT,
                    updated_at         TEXT NOT NULL,
                    UNIQUE(sync_root_id, rel_path)
                );
                INSERT INTO sync_roots (box_folder_id, name, sync_mode, local_path, root_marker_uuid, enabled, created_at, updated_at)
                VALUES ('100', 'ActiveDocs', 'active_two_way', '/tmp/active', 'uuid-v1-100', 1, '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z');
                INSERT INTO tracked_items (box_id, sync_root_id, parent_box_id, item_type, rel_path, name, size, sync_state, updated_at)
                VALUES ('file-1', 1, '100', 'file', 'note.txt', 'note.txt', 42, 'synced', '2026-11-01T00:00:00Z');
                ",
            )
            .unwrap();
        }

        // Reopen with current StateStore::open -> migrates sync_roots CHECK constraint seamlessly.
        let store = StateStore::open(&db_path).unwrap();
        store.quick_check().unwrap();
        assert_eq!(
            store.get_meta("schema_version").unwrap().as_deref(),
            Some("3")
        );

        // Existing root and child tracked_item remain intact.
        let r1 = store.get_sync_root(1).unwrap().unwrap();
        assert_eq!(r1.box_folder_id, "100");
        assert_eq!(r1.sync_mode, SyncMode::ActiveTwoWay);
        assert_eq!(store.count_tracked_items_for_root(1).unwrap(), 1);

        // Switching existing v1 root to OnlineOnly and inserting a new OnlineOnly root both succeed!
        let switched = store
            .update_sync_root_mode(1, SyncMode::OnlineOnly)
            .unwrap();
        assert_eq!(switched.sync_mode, SyncMode::OnlineOnly);

        let r2 = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "200".to_string(),
                name: "CloudMount".to_string(),
                sync_mode: SyncMode::OnlineOnly,
                local_path: "/tmp/cloud".to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-v2-200".to_string(),
                expected_mount_point: Some("/".to_string()),
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        assert_eq!(r2.sync_mode, SyncMode::OnlineOnly);

        // Foreign key ON DELETE CASCADE on migrated sync_roots still works cleanly.
        store.deselect_sync_root(1).unwrap();
        assert_eq!(store.count_tracked_items().unwrap(), 0);
    }

    #[test]
    fn test_hydration_settings_portable_default_and_custom_override_persistence() {
        let tmp = TempDir::new().unwrap();
        let paths_a = AppPaths::from_root(tmp.path().join("usb_a/OpenBoxSync.AppImage.home"));
        let store = StateStore::open_in_app_paths(&paths_a).unwrap();

        let defaults = store.load_hydration_settings(&paths_a).unwrap();
        assert_eq!(defaults.cache_dir, paths_a.default_hydration_cache_dir());
        assert_eq!(defaults.max_cache_bytes, DEFAULT_HYDRATION_MAX_CACHE_BYTES);
        assert_eq!(defaults.idle_evict_secs, DEFAULT_HYDRATION_IDLE_EVICT_SECS);
        assert_eq!(
            defaults.thumbnailer_guard_bytes,
            DEFAULT_THUMBNAILER_GUARD_BYTES
        );
        assert!(store.custom_hydration_cache_dir().unwrap().is_none());

        // Saving customized limits with default cache_dir omits `hydration_cache_dir` in meta so
        // relocating a portable `.AppImage.home` resolves `<new_state_root>/hydration-cache` automatically.
        let mut tuned = defaults.clone();
        tuned.max_cache_bytes = 512 * 1024 * 1024;
        tuned.idle_evict_secs = 60;
        store.save_hydration_settings(&paths_a, &tuned).unwrap();
        assert!(store.custom_hydration_cache_dir().unwrap().is_none());

        let paths_relocated =
            AppPaths::from_root(tmp.path().join("ssd_b/OpenBoxSync.AppImage.home"));
        let loaded_after_move = store.load_hydration_settings(&paths_relocated).unwrap();
        assert_eq!(
            loaded_after_move.cache_dir,
            paths_relocated.default_hydration_cache_dir()
        );
        assert_eq!(loaded_after_move.max_cache_bytes, 512 * 1024 * 1024);
        assert_eq!(loaded_after_move.idle_evict_secs, 60);

        // Explicit custom cache_dir outside state_root is persisted.
        let custom_dir = tmp.path().join("fast_nvme_cache");
        let mut custom = loaded_after_move;
        custom.cache_dir = custom_dir.clone();
        store
            .save_hydration_settings(&paths_relocated, &custom)
            .unwrap();
        assert_eq!(
            store.custom_hydration_cache_dir().unwrap(),
            Some(custom_dir.clone())
        );
        assert_eq!(
            store
                .load_hydration_settings(&paths_relocated)
                .unwrap()
                .cache_dir,
            custom_dir
        );
    }

    #[test]
    fn test_pinned_items_and_dirty_staging_crud_subtree_inheritance_and_deselect_cleanup() {
        let tmp = TempDir::new().unwrap();
        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "500".to_string(),
                name: "Datasets".to_string(),
                sync_mode: SyncMode::OnlineOnly,
                local_path: "/tmp/datasets".to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-online-500".to_string(),
                expected_mount_point: Some("/".to_string()),
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        // Pin a subfolder `papers/2026` and an individual file `README.md`.
        store
            .upsert_pinned_item(&NewPinnedItem {
                sync_root_id: root.id,
                box_id: "fld-2026".to_string(),
                item_type: ItemType::Folder,
                rel_path: "papers/2026".to_string(),
                pinned_path: None,
                expected_size: None,
                expected_sha1: None,
                expected_etag: None,
                hydrated: true,
            })
            .unwrap();
        store
            .upsert_pinned_item(&NewPinnedItem {
                sync_root_id: root.id,
                box_id: "file-readme".to_string(),
                item_type: ItemType::File,
                rel_path: "README.md".to_string(),
                pinned_path: Some("/tmp/cache/pinned/readme.pin".to_string()),
                expected_size: Some(128),
                expected_sha1: Some("abcd".to_string()),
                expected_etag: Some("1".to_string()),
                hydrated: true,
            })
            .unwrap();

        assert!(store
            .is_item_pinned(root.id, Some("file-readme"), "README.md")
            .unwrap());
        assert!(store
            .is_item_pinned(root.id, Some("unknown-child"), "papers/2026/deep/draft.pdf")
            .unwrap());
        assert!(!store
            .is_item_pinned(root.id, Some("unpinned-id"), "papers/2025/old.pdf")
            .unwrap());

        // Dirty staging lifecycle including interrupted `uploading` crash recovery.
        let dirty = store
            .upsert_dirty_staging_file(&NewDirtyStagingFile {
                sync_root_id: root.id,
                rel_path: "papers/2026/edit.tex".to_string(),
                parent_box_id: "fld-2026".to_string(),
                box_file_id: Some("file-tex".to_string()),
                base_etag: Some("3".to_string()),
                base_sha1: None,
                content_modified_at: None,
                staging_path: "/tmp/cache/staging/edit.stg".to_string(),
                size: 2048,
                local_mtime_ns: 999_000,
                dirty_state: DirtyStagingState::Uploading,
                rejection_reason: None,
                last_error: None,
            })
            .unwrap();
        assert_eq!(dirty.dirty_state, DirtyStagingState::Uploading);
        assert_eq!(store.reset_interrupted_dirty_uploads().unwrap(), 1);
        assert_eq!(
            store
                .get_dirty_staging_by_id(dirty.id)
                .unwrap()
                .unwrap()
                .dirty_state,
            DirtyStagingState::PendingUpload
        );

        // deselect_subtree cleans pinned_items and dirty_staging_files under `papers` while keeping `README.md`.
        store.deselect_subtree(root.id, "papers").unwrap();
        assert_eq!(store.count_dirty_staging_files().unwrap(), 0);
        assert_eq!(store.count_pinned_items().unwrap(), 1);
        assert!(store
            .is_item_pinned(root.id, Some("file-readme"), "README.md")
            .unwrap());

        store.deselect_sync_root(root.id).unwrap();
        assert_eq!(store.count_pinned_items().unwrap(), 0);
    }

    #[test]
    fn test_bounded_prefix_and_state_badge_queries_handle_sibling_prefixes_and_caps() {
        let tmp = TempDir::new().unwrap();
        let store = StateStore::open(&tmp.path().join("badge_queries.sqlite")).unwrap();
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "0".to_string(),
                name: "Box".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: "/mnt/data/Box".to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-badge".to_string(),
                expected_mount_point: Some("/mnt/data".to_string()),
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        let now = format_utc(Utc::now());
        let mut batch = Vec::new();
        // Insert 300 synced items under `proj/` plus sibling prefixes `proj-other/`, `proj0/`, `proj_2/`.
        for i in 0..300usize {
            batch.push(TrackedItem {
                box_id: format!("f-proj-{i}"),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::File,
                rel_path: format!("proj/file_{i:03}.txt"),
                name: format!("file_{i:03}.txt"),
                size: 16,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: Some(100),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now.clone(),
            });
        }
        // Empty folder `only_dirs/sub` (folder row only, no file rows)
        batch.push(TrackedItem {
            box_id: "d-only".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::Folder,
            rel_path: "only_dirs/sub".to_string(),
            name: "sub".to_string(),
            size: 0,
            sha1: None,
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
        });
        // Sibling prefixes with pending/error states must NOT bleed into `proj`.
        for (id, rel, st) in [
            ("f-sib-dash", "proj-other/a.txt", SyncState::PendingUpload),
            ("f-sib-zero", "proj0/b.txt", SyncState::Error),
            (
                "f-sib-under",
                "proj_2/c.txt",
                SyncState::ConflictPendingUser,
            ),
        ] {
            batch.push(TrackedItem {
                box_id: id.to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::File,
                rel_path: rel.to_string(),
                name: rel.rsplit('/').next().unwrap().to_string(),
                size: 10,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: Some(100),
                local_dev: None,
                local_ino: None,
                sync_state: st,
                last_synced_at: None,
                updated_at: now.clone(),
            });
        }
        store.bulk_upsert_tracked_items(&batch).unwrap();

        // Bounded prefix query stops at cap (257) rather than loading all 300+ rows.
        assert_eq!(
            store
                .list_tracked_items_by_prefix_bounded(root.id, "", 257)
                .unwrap()
                .len(),
            257
        );
        assert_eq!(
            store
                .list_tracked_items_by_prefix_bounded(root.id, "proj", 257)
                .unwrap()
                .len(),
            257
        );
        assert_eq!(
            store
                .list_tracked_items_by_prefix_bounded(root.id, "proj0", 257)
                .unwrap()
                .len(),
            1
        );

        // State checks: root has both pending and error (from siblings), `proj` has neither!
        assert!(store
            .has_tracked_states_under_prefix(
                root.id,
                "",
                &[SyncState::PendingUpload, SyncState::PendingDownload]
            )
            .unwrap());
        assert!(store
            .has_tracked_states_under_prefix(
                root.id,
                "",
                &[SyncState::ConflictPendingUser, SyncState::Error]
            )
            .unwrap());
        assert!(!store
            .has_tracked_states_under_prefix(
                root.id,
                "proj",
                &[SyncState::PendingUpload, SyncState::PendingDownload]
            )
            .unwrap());
        assert!(!store
            .has_tracked_states_under_prefix(
                root.id,
                "proj",
                &[SyncState::ConflictPendingUser, SyncState::Error]
            )
            .unwrap());
        assert!(store
            .has_tracked_states_under_prefix(root.id, "proj-other", &[SyncState::PendingUpload])
            .unwrap());
        assert!(store
            .has_tracked_states_under_prefix(root.id, "proj0", &[SyncState::Error])
            .unwrap());
        assert!(store
            .has_tracked_states_under_prefix(root.id, "proj_2", &[SyncState::ConflictPendingUser])
            .unwrap());

        // File existence check distinguishes file subtrees from folder-only subtrees.
        assert!(store
            .has_tracked_file_under_prefix(root.id, "proj")
            .unwrap());
        assert!(!store
            .has_tracked_file_under_prefix(root.id, "only_dirs")
            .unwrap());
    }

    #[test]
    fn test_pending_operations_priority_coalescing_preemption_and_crash_recovery() {
        let tmp = TempDir::new().unwrap();
        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "0".to_string(),
                name: "Box".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: tmp.path().join("Box").display().to_string(),
                local_override_path: None,
                expected_device_id: None,
                expected_mount_point: None,
                root_marker_uuid: "uuid-ops".to_string(),
                enabled: true,
            })
            .unwrap();

        // 1. Coalescing merges queued rows with identical dedup_key.
        let op_bg1 = store
            .enqueue_or_coalesce_pending_operation(
                &NewPendingOperation {
                    priority: OP_PRIORITY_INCREMENTAL_SYNC,
                    op_kind: "local_watch_sync".to_string(),
                    dedup_key: format!("local_watch:root={}", root.id),
                    sync_root_id: Some(root.id),
                    label: "Sync A".to_string(),
                    payload_json: r#"{"dirs":["A"]}"#.to_string(),
                },
                |a, b| (format!("{a}+{b}"), "Merged".to_string()),
            )
            .unwrap();
        let op_bg1_merged = store
            .enqueue_or_coalesce_pending_operation(
                &NewPendingOperation {
                    priority: OP_PRIORITY_INCREMENTAL_SYNC,
                    op_kind: "local_watch_sync".to_string(),
                    dedup_key: format!("local_watch:root={}", root.id),
                    sync_root_id: Some(root.id),
                    label: "Sync B".to_string(),
                    payload_json: r#"{"dirs":["B"]}"#.to_string(),
                },
                |a, b| (format!("{a}+{b}"), "Merged A+B".to_string()),
            )
            .unwrap();
        assert_eq!(op_bg1.id, op_bg1_merged.id);
        assert_eq!(op_bg1_merged.label, "Merged A+B");
        assert_eq!(store.count_queued_pending_operations().unwrap(), 1);

        // 2. Claiming marks row running; new work with same dedup_key creates a SECOND queued row
        //    instead of mutating the currently running row.
        let now = Utc::now();
        let claimed = store
            .claim_next_pending_operation(OP_PRIORITY_HEAVY_BACKGROUND, now)
            .unwrap()
            .expect("should claim bg op");
        assert_eq!(claimed.id, op_bg1.id);
        assert_eq!(claimed.status, PendingOpStatus::Running);
        assert_eq!(claimed.attempts, 1);

        let op_bg2 = store
            .enqueue_or_coalesce_pending_operation(
                &NewPendingOperation {
                    priority: OP_PRIORITY_INCREMENTAL_SYNC,
                    op_kind: "local_watch_sync".to_string(),
                    dedup_key: format!("local_watch:root={}", root.id),
                    sync_root_id: Some(root.id),
                    label: "Sync C".to_string(),
                    payload_json: r#"{"dirs":["C"]}"#.to_string(),
                },
                |a, b| (format!("{a}+{b}"), "Merged".to_string()),
            )
            .unwrap();
        assert_ne!(op_bg2.id, claimed.id);

        // 3. Priority 1 interactive op beats Priority 2 even when enqueued later, and preempted
        //    Priority 2 resumes before newly queued Priority 2.
        let op_p1 = store
            .enqueue_pending_operation(&NewPendingOperation {
                priority: OP_PRIORITY_INTERACTIVE,
                op_kind: "deselect_subtree".to_string(),
                dedup_key: "ipc:deselect:1".to_string(),
                sync_root_id: Some(root.id),
                label: "Skip Archive".to_string(),
                payload_json: "{}".to_string(),
            })
            .unwrap();
        store.mark_pending_operation_preempted(claimed.id).unwrap();

        let next1 = store
            .claim_next_pending_operation(OP_PRIORITY_HEAVY_BACKGROUND, now)
            .unwrap()
            .unwrap();
        assert_eq!(next1.id, op_p1.id);
        store.complete_pending_operation(next1.id).unwrap();

        let next2 = store
            .claim_next_pending_operation(OP_PRIORITY_HEAVY_BACKGROUND, now)
            .unwrap()
            .unwrap();
        assert_eq!(
            next2.id, claimed.id,
            "preempted op must resume before newer queued op"
        );
        assert_eq!(next2.attempts, 1, "preemption must not burn retry attempts");

        // 4. Backoff requeue defers until `not_before`; startup crash recovery resets both
        //    interrupted running/preempted ops AND `uploading` dirty_staging_files rows.
        store
            .requeue_pending_operation_with_backoff(
                op_bg2.id,
                "network down",
                now + chrono::Duration::seconds(30),
            )
            .unwrap();
        assert!(store
            .claim_next_pending_operation(OP_PRIORITY_HEAVY_BACKGROUND, now)
            .unwrap()
            .is_none());

        let dirty = store
            .upsert_dirty_staging_file(&NewDirtyStagingFile {
                sync_root_id: root.id,
                rel_path: "Notes/draft.txt".to_string(),
                parent_box_id: "0".to_string(),
                box_file_id: None,
                base_etag: None,
                base_sha1: None,
                content_modified_at: None,
                staging_path: tmp.path().join("stg.tmp").display().to_string(),
                size: 12,
                local_mtime_ns: 1,
                dirty_state: DirtyStagingState::Uploading,
                rejection_reason: None,
                last_error: None,
            })
            .unwrap();
        assert_eq!(dirty.dirty_state, DirtyStagingState::Uploading);

        assert_eq!(
            store
                .reset_interrupted_pending_operations_on_startup()
                .unwrap(),
            1
        );
        assert_eq!(store.reset_uploading_dirty_staging_to_pending().unwrap(), 1);
        let recovered_dirty = store
            .get_dirty_staging_by_rel_path(root.id, "Notes/draft.txt")
            .unwrap()
            .unwrap();
        assert_eq!(
            recovered_dirty.dirty_state,
            DirtyStagingState::PendingUpload
        );

        // Complete all rows -> 0 rows remain (zero DB bloat).
        store.complete_pending_operation(claimed.id).unwrap();
        store.complete_pending_operation(op_bg2.id).unwrap();
        assert_eq!(store.count_queued_pending_operations().unwrap(), 0);
        assert!(store.list_pending_operations(10).unwrap().is_empty());
    }

    #[test]
    fn test_relocate_tracked_folder_subtree_rewrites_unicode_descendants_exclusions_and_rejections()
    {
        let tmp = TempDir::new().unwrap();
        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "0".to_string(),
                name: "Box".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: tmp.path().join("Box").display().to_string(),
                local_override_path: None,
                root_marker_uuid: "u-reloc".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        let now = format_utc(Utc::now());
        store
            .bulk_upsert_tracked_items(&[
                TrackedItem {
                    box_id: "fld-he".to_string(),
                    sync_root_id: root.id,
                    parent_box_id: Some("fld-parent".to_string()),
                    item_type: ItemType::Folder,
                    rel_path: "תיקייה/פרויקט".to_string(),
                    name: "פרויקט".to_string(),
                    size: 0,
                    sha1: None,
                    etag: Some("e1".to_string()),
                    remote_modified_at: None,
                    local_mtime_ns: None,
                    local_dev: Some(1),
                    local_ino: Some(10),
                    sync_state: SyncState::Synced,
                    last_synced_at: Some(now.clone()),
                    updated_at: now.clone(),
                },
                TrackedItem {
                    box_id: "fld-sub".to_string(),
                    sync_root_id: root.id,
                    parent_box_id: Some("fld-he".to_string()),
                    item_type: ItemType::Folder,
                    rel_path: "תיקייה/פרויקט/תת".to_string(),
                    name: "תת".to_string(),
                    size: 0,
                    sha1: None,
                    etag: Some("e-sub".to_string()),
                    remote_modified_at: None,
                    local_mtime_ns: None,
                    local_dev: Some(1),
                    local_ino: Some(11),
                    sync_state: SyncState::Synced,
                    last_synced_at: Some(now.clone()),
                    updated_at: now.clone(),
                },
                TrackedItem {
                    box_id: "f-he".to_string(),
                    sync_root_id: root.id,
                    parent_box_id: Some("fld-sub".to_string()),
                    item_type: ItemType::File,
                    rel_path: "תיקייה/פרויקט/תת/מסמך.pdf".to_string(),
                    name: "מסמך.pdf".to_string(),
                    size: 4096,
                    sha1: Some("abcd".to_string()),
                    etag: Some("e-file".to_string()),
                    remote_modified_at: None,
                    local_mtime_ns: Some(99),
                    local_dev: Some(1),
                    local_ino: Some(12),
                    sync_state: SyncState::Synced,
                    last_synced_at: Some(now.clone()),
                    updated_at: now.clone(),
                },
                TrackedItem {
                    box_id: "fld-sibling".to_string(),
                    sync_root_id: root.id,
                    parent_box_id: Some("fld-parent".to_string()),
                    item_type: ItemType::Folder,
                    rel_path: "תיקייה/פרויקט_אחר".to_string(),
                    name: "פרויקט_אחר".to_string(),
                    size: 0,
                    sha1: None,
                    etag: Some("e-sib".to_string()),
                    remote_modified_at: None,
                    local_mtime_ns: None,
                    local_dev: Some(1),
                    local_ino: Some(20),
                    sync_state: SyncState::Synced,
                    last_synced_at: Some(now.clone()),
                    updated_at: now,
                },
            ])
            .unwrap();

        store
            .add_exclusion_rule(root.id, ExclusionRuleType::RelPath, "תיקייה/פרויקט/ארכיון")
            .unwrap();
        store
            .upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: root.id,
                rel_path: "תיקייה/פרויקט/תת/חסום.txt".to_string(),
                item_type: ItemType::File,
                size: 100,
                mtime_ns: 50,
                reason: UploadRejectionReason::FileSizeLimitExceeded,
                message: "too large".to_string(),
            })
            .unwrap();

        let rewritten = store
            .relocate_tracked_folder_subtree(&FolderSubtreeRelocation {
                sync_root_id: root.id,
                folder_box_id: "fld-he",
                new_parent_box_id: "fld-dest",
                new_name: "פרויקט_2026",
                from_rel_path: "תיקייה/פרויקט",
                to_rel_path: "ארכיון_חדש/פרויקט_2026",
                etag: Some("e2"),
                remote_modified_at: Some("2026-12-03T12:00:00Z"),
                local_mtime_ns: Some(12345),
                local_dev: Some(2),
                local_ino: Some(99),
            })
            .unwrap();
        assert_eq!(rewritten, 3);

        let moved_fld = store.get_tracked_item_by_box_id("fld-he").unwrap().unwrap();
        assert_eq!(moved_fld.rel_path, "ארכיון_חדש/פרויקט_2026");
        assert_eq!(moved_fld.name, "פרויקט_2026");
        assert_eq!(moved_fld.parent_box_id.as_deref(), Some("fld-dest"));
        assert_eq!(moved_fld.etag.as_deref(), Some("e2"));
        assert_eq!(moved_fld.local_dev, Some(2));
        assert_eq!(moved_fld.local_ino, Some(99));

        let moved_sub = store
            .get_tracked_item_by_box_id("fld-sub")
            .unwrap()
            .unwrap();
        assert_eq!(moved_sub.rel_path, "ארכיון_חדש/פרויקט_2026/תת");
        let moved_file = store.get_tracked_item_by_box_id("f-he").unwrap().unwrap();
        assert_eq!(moved_file.rel_path, "ארכיון_חדש/פרויקט_2026/תת/מסמך.pdf");

        // Prefix-adjacent sibling `תיקייה/פרויקט_אחר` must remain completely untouched.
        let sibling = store
            .get_tracked_item_by_box_id("fld-sibling")
            .unwrap()
            .unwrap();
        assert_eq!(sibling.rel_path, "תיקייה/פרויקט_אחר");

        let rules = store.list_exclusion_rules(root.id).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].pattern, "ארכיון_חדש/פרויקט_2026/ארכיון");

        let rejections = store.list_rejected_uploads_for_root(root.id).unwrap();
        assert_eq!(rejections.len(), 1);
        assert_eq!(rejections[0].rel_path, "ארכיון_חדש/פרויקט_2026/תת/חסום.txt");

        // Self-nested move (`X` -> `X/פנימי`, e.g. `mkdir Temp && mv X Temp/פנימי && mv Temp X`)
        // must NOT double-rewrite `fld-he` itself!
        store
            .relocate_tracked_folder_subtree(&FolderSubtreeRelocation {
                sync_root_id: root.id,
                folder_box_id: "fld-he",
                new_parent_box_id: "fld-wrap",
                new_name: "פנימי",
                from_rel_path: "ארכיון_חדש/פרויקט_2026",
                to_rel_path: "ארכיון_חדש/פרויקט_2026/פנימי",
                etag: Some("e3"),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
            })
            .unwrap();
        let nested_fld = store.get_tracked_item_by_box_id("fld-he").unwrap().unwrap();
        assert_eq!(nested_fld.rel_path, "ארכיון_חדש/פרויקט_2026/פנימי");
        let nested_file = store.get_tracked_item_by_box_id("f-he").unwrap().unwrap();
        assert_eq!(
            nested_file.rel_path,
            "ארכיון_חדש/פרויקט_2026/פנימי/תת/מסמך.pdf"
        );
    }

    #[test]
    fn test_tracked_root_counts_triggers_and_disk_badge_batch_snapshot() {
        let tmp = TempDir::new().unwrap();
        let store = StateStore::open(&tmp.path().join("counts_and_batch.sqlite")).unwrap();
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "0".to_string(),
                name: "Box".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: tmp.path().join("Box").display().to_string(),
                local_override_path: None,
                root_marker_uuid: "u-cnt".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 0);

        let now = Utc::now();
        let now_s = format_utc(now);
        let items = vec![
            TrackedItem {
                box_id: "fld-a".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::Folder,
                rel_path: "Alpha_100%".to_string(),
                name: "Alpha_100%".to_string(),
                size: 0,
                sha1: None,
                etag: Some("e1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now_s.clone()),
                updated_at: now_s.clone(),
            },
            TrackedItem {
                box_id: "f-a1".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("fld-a".to_string()),
                item_type: ItemType::File,
                rel_path: "Alpha_100%/doc.txt".to_string(),
                name: "doc.txt".to_string(),
                size: 128,
                sha1: Some("aaaa".to_string()),
                etag: Some("e2".to_string()),
                remote_modified_at: None,
                local_mtime_ns: Some(42),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now_s.clone()),
                updated_at: now_s.clone(),
            },
            TrackedItem {
                box_id: "f-b1".to_string(),
                sync_root_id: root.id,
                parent_box_id: Some("0".to_string()),
                item_type: ItemType::File,
                rel_path: "Alpha_100X/other.txt".to_string(),
                name: "other.txt".to_string(),
                size: 256,
                sha1: Some("bbbb".to_string()),
                etag: Some("e3".to_string()),
                remote_modified_at: None,
                local_mtime_ns: Some(99),
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::PendingUpload,
                last_synced_at: Some(now_s.clone()),
                updated_at: now_s.clone(),
            },
        ];
        store.bulk_upsert_tracked_items(&items).unwrap();
        assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 3);

        // Updating an existing row via ON CONFLICT DO UPDATE must NOT double-increment item_count.
        store.upsert_tracked_item(&items[1]).unwrap();
        assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 3);

        let snap = store
            .load_disk_root_badge_batch(
                root.id,
                &[
                    "Alpha_100%".to_string(),
                    "Alpha_100%/doc.txt".to_string(),
                    "missing.txt".to_string(),
                ],
                &["Alpha_100%".to_string()],
                &["Alpha_100%".to_string()],
                256,
                now,
            )
            .unwrap();
        assert_eq!(snap.exact_tracked.len(), 2);
        assert_eq!(snap.non_synced_items.len(), 1);
        assert_eq!(snap.non_synced_items[0].0, "Alpha_100X/other.txt");
        assert_eq!(snap.has_file_under.get("Alpha_100%"), Some(&true));
        assert_eq!(
            snap.small_subtrees
                .get("Alpha_100%")
                .and_then(|o| o.as_ref())
                .map(Vec::len),
            Some(2)
        );

        // Deselecting `Alpha_100%` must NOT delete sibling `Alpha_100X/other.txt` and must decrement count to 1.
        let rep = store.deselect_subtree(root.id, "Alpha_100%").unwrap();
        assert_eq!(rep.deleted_items, 2);
        assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 1);

        store.delete_tracked_item("f-b1").unwrap();
        assert_eq!(store.count_tracked_items_for_root(root.id).unwrap(), 0);
    }

    #[test]
    fn test_global_ignores_presets_non_destructive_untrack_and_noisy_folder_advisor() {
        let tmp = TempDir::new().unwrap();
        let sync_dir = tmp.path().join("Box");
        fs::create_dir_all(sync_dir.join("Project/__pycache__")).unwrap();
        fs::create_dir_all(sync_dir.join("KeepLogs")).unwrap();
        fs::write(sync_dir.join("Project/__pycache__/mod.pyc"), b"pyc-bytes").unwrap();
        fs::write(sync_dir.join("KeepLogs/.boxignore"), "!important.log\n").unwrap();
        fs::write(sync_dir.join("KeepLogs/important.log"), b"must-stay").unwrap();
        fs::write(sync_dir.join("KeepLogs/debug.log"), b"drop-tracking").unwrap();

        let store = StateStore::open(&tmp.path().join("ignore.sqlite")).unwrap();
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "0".to_string(),
                name: "Box".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: sync_dir.display().to_string(),
                local_override_path: None,
                root_marker_uuid: "u-ig".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        let now_s = format_utc(Utc::now());
        let mk_item = |id: &str, it: ItemType, rel: &str, size: i64| TrackedItem {
            box_id: id.to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: it,
            rel_path: rel.to_string(),
            name: rel.rsplit('/').next().unwrap_or(rel).to_string(),
            size,
            sha1: None,
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(1),
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now_s.clone()),
            updated_at: now_s.clone(),
        };

        store
            .bulk_upsert_tracked_items(&[
                mk_item("d-proj", ItemType::Folder, "Project", 0),
                mk_item("d-pyc", ItemType::Folder, "Project/__pycache__", 0),
                mk_item("f-pyc", ItemType::File, "Project/__pycache__/mod.pyc", 4096),
                mk_item("d-logs", ItemType::Folder, "KeepLogs", 0),
                mk_item("f-bi", ItemType::File, "KeepLogs/.boxignore", 15),
                mk_item("f-imp", ItemType::File, "KeepLogs/important.log", 128),
                mk_item("f-dbg", ItemType::File, "KeepLogs/debug.log", 2048),
                mk_item("d-heavy", ItemType::Folder, "Datasets", 0),
                mk_item(
                    "f-heavy",
                    ItemType::File,
                    "Datasets/big.tar",
                    80 * 1024 * 1024,
                ),
            ])
            .unwrap();

        // Advisor detects both `Project/__pycache__` (known cache folder) and `Datasets` (>= 50 MiB).
        let noisy = store.analyze_noisy_folders(Some(root.id), 10).unwrap();
        assert!(noisy.iter().any(|c| c.rel_path == "Project/__pycache__"
            && c.kind == NoisyFolderKind::BuildOrCacheClutter
            && c.suggested_global_pattern.as_deref() == Some("__pycache__/")));
        assert!(noisy.iter().any(|c| c.rel_path == "Datasets"
            && c.kind == NoisyFolderKind::LargeDiskFootprint
            && c.can_make_online_only));

        // Enable Python preset + global `*.log` rule -> untracks `__pycache__`, `mod.pyc`, and
        // `KeepLogs/debug.log`, while preserving `KeepLogs/important.log` (via subdirectory `.boxignore`
        // `!important.log`) AND keeping all local files on disk untouched!
        store
            .set_ignore_preset_enabled(IgnorePresetId::PythonMlCaches, true)
            .unwrap();
        let added = store.add_global_ignore_rule("*.log").unwrap();
        assert_eq!(added.pattern, "*.log");

        let rep = store
            .untrack_ignored_items_for_root(root.id, &sync_dir, &[])
            .unwrap();
        assert_eq!(rep.untracked_folders, 1); // Project/__pycache__
        assert_eq!(rep.untracked_files, 2); // mod.pyc + debug.log
        assert_eq!(rep.untracked_bytes, 4096 + 2048);

        // Local files were NOT deleted from disk!
        assert!(sync_dir.join("Project/__pycache__/mod.pyc").exists());
        assert!(sync_dir.join("KeepLogs/debug.log").exists());

        // `KeepLogs/important.log` stayed tracked!
        assert!(store
            .get_tracked_item_by_rel_path(root.id, "KeepLogs/important.log")
            .unwrap()
            .is_some());
        assert!(store
            .get_tracked_item_by_rel_path(root.id, "KeepLogs/debug.log")
            .unwrap()
            .is_none());
        assert!(store
            .get_tracked_item_by_rel_path(root.id, "Project/__pycache__/mod.pyc")
            .unwrap()
            .is_none());
    }
}
