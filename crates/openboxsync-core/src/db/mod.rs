pub mod alerts;
pub mod config_snapshot;
pub mod crash_journal;
pub mod disk_health;
pub mod disks_below;
pub mod hydration;
pub mod ignore;
pub mod retry_issues;
pub mod safe_copy;
pub mod schema;
pub mod split_backups;
pub mod tracked;
pub mod wrapped_backups;

// Backwards-compatible module aliases for external callers and integration tests.
pub use self::retry_issues as blocked_changes;
pub use self::retry_issues as skipped_paths;

pub use self::alerts::{
    format_rejection_signature, ActivityEntry, ActivityHistoryFilter, ActivityHistoryItemDto,
    ActivityHistorySnapshotDto, ActivityHistorySource, NewActivityEntry, NewRejectedUpload,
    RejectedUpload, RetryableItemTarget, RootReportAggregate, SqliteDiagnosticStats,
};
pub use self::config_snapshot::{
    AppConfigSnapshot, ConfigImportDryRunReport, ConfigImportIssueSeverity, ConfigImportRootAction,
    ConfigImportRootPlan, ConfigImportValidationIssue, HydrationConfigSnapshot, RootConfigSnapshot,
    RootExclusionRuleSnapshot, APP_CONFIG_SNAPSHOT_VERSION,
};
pub use self::crash_journal::{UnconfirmedMove, UnconfirmedTransfer, WithdrawnUpload};
pub use self::hydration::{
    DirtyStagingFile, DirtyStagingState, HydrationSettings, NewDirtyStagingFile, NewPinnedItem,
    PinnedItem,
};
pub use self::ignore::{
    ExclusionRule, NoisyFolderCandidate, NoisyFolderKind, NoisyFolderThresholds,
    TrackedIgnorePreview, UntrackIgnoredReport,
};
pub use self::retry_issues::{BlockedChange, SkipProblem, BLOCKED_CHANGE_RETRY_SECS};
pub use self::split_backups::{
    SplitBackupPartRecord, SplitBackupRecord, SplitBackupState, UpsertSplitBackup,
};
pub use self::tracked::{
    DiskRootBadgeBatchSnapshot, FolderSubtreeRelocation, TrackedItem, TrackedItemCheck,
    TransferSession, UploadOutcomeCommit,
};
pub use self::wrapped_backups::{UpsertWrappedBackup, WrappedBackupRecord};
use std::sync::atomic::AtomicBool;

use self::crash_journal::UnconfirmedBatcher;
use self::schema::{
    add_unsent_move_mark_if_needed, migrate_v1_sync_roots_if_needed,
    migrate_v2_lean_indexes_if_needed, migrate_v3_rejected_uploads_if_needed,
    migrate_v4_alert_incident_fingerprints_if_needed, migrate_v5_tracked_remote_name_if_needed,
    migrate_v6_drop_redundant_indexes_if_needed, migrate_v7_folder_listings_rowid_if_needed,
    normalize_db_path, reclaim_space_conn, SCHEMA_SQL,
};
use crate::ignore::IgnoreFilter;
use crate::paths::{ensure_dir_0700, AppPaths};
use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};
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

/// SQLite `meta` key toggling optional Prometheus/OpenMetrics textfile export (`"true"` / `"false"`).
pub const META_PROMETHEUS_METRICS_ENABLED: &str = "prometheus_metrics_enabled";
/// SQLite `meta` key holding an optional custom `.prom` output file path (defaults to `<state_root>/public-metrics.prom`).
pub const META_PROMETHEUS_METRICS_PATH: &str = "prometheus_metrics_path";

/// Opt-in Prometheus/OpenMetrics textfile export settings stored in SQLite `meta`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrometheusMetricsSettings {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
}

/// Persisted bandwidth rate limits (`0` = unlimited, in KiB/s), `LowFreqClone` scan interval,
/// and adaptive pacing policy (time-of-day schedules, metered-network, and battery rules).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferRuntimeSettings {
    pub max_upload_kbps: u64,
    pub max_download_kbps: u64,
    pub low_freq_scan_interval_secs: u64,
    #[serde(default)]
    pub pacing: crate::pacing::AdaptivePacingPolicy,
}

impl Default for TransferRuntimeSettings {
    fn default() -> Self {
        Self {
            max_upload_kbps: 0,
            max_download_kbps: 0,
            low_freq_scan_interval_secs: DEFAULT_LOW_FREQ_SCAN_INTERVAL_SECS,
            pacing: crate::pacing::AdaptivePacingPolicy::default(),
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

    /// Changes made on Box are brought to files on this computer.
    pub fn brings_box_changes(self) -> bool {
        matches!(self, Self::ActiveTwoWay | Self::LowFreqClone)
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

    /// Returns `true` for deterministic local/Box naming incompatibilities (`InvalidName` and
    /// `CaseCollision`) that cannot succeed on retry without renaming or ignoring the local path.
    pub fn is_permanent_naming_skip(self) -> bool {
        matches!(self, Self::InvalidName | Self::CaseCollision)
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

impl SyncRoot {
    /// Returns the effective local directory path for this sync root (honoring any per-machine
    /// `local_override_path`).
    pub fn effective_local_path(&self) -> &Path {
        Path::new(
            self.local_override_path
                .as_deref()
                .unwrap_or(self.local_path.as_str()),
        )
    }

    /// Changes made on Box may have been missed (first sync unfinished, or the folder was
    /// switched off, held or could not be updated for a while), and Box reports every change only
    /// once. Comparing this folder with what is recorded here is therefore not enough.
    pub fn must_compare_with_box(&self) -> bool {
        self.last_full_scan_at.is_none() && self.sync_mode.brings_box_changes()
    }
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
/// The longest time a failed background operation waits for its next try.
pub const LONGEST_OPERATION_WAIT_SECS: i64 = 60 * 60;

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

/// Default maximum file-deletion ceiling for size-aware [`BackupDeletePolicy::MirrorWithSmartGuard`].
pub const DEFAULT_SMART_DELETE_MAX_FILES: usize = 2_000;
/// Default maximum percentage of tracked items for size-aware [`BackupDeletePolicy::MirrorWithSmartGuard`].
pub const DEFAULT_SMART_DELETE_MAX_PERCENT: u8 = 5;

/// `meta` key holding the permanent id of the drive a backup source is on.
pub fn root_volume_uuid_key(root_id: i64) -> String {
    format!("root_volume_uuid:{root_id}")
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
    /// Size-aware mirrored deletion guard: allows up to `max_percent`% of tracked items on this
    /// root, capped at `max_files` (and floored at `min(default_limit, max_files)` so small roots
    /// keep strict protection while huge multi-user drives allow normal cleanups to move cleanly
    /// to Box Trash without false pauses).
    MirrorWithSmartGuard { max_files: usize, max_percent: u8 },
    /// Mirror all local deletions to Box Trash without pausing on a file-count limit.
    /// Intended for fast-moving development/lab workstations where large directory cleanups are
    /// routine. Drive-mount and detached root-marker safety checks remain strictly enforced, and
    /// removed files still move to Box Trash (never permanently purged).
    MirrorUnlimited,
}

impl BackupDeletePolicy {
    pub const fn smart_default() -> Self {
        Self::MirrorWithSmartGuard {
            max_files: DEFAULT_SMART_DELETE_MAX_FILES,
            max_percent: DEFAULT_SMART_DELETE_MAX_PERCENT,
        }
    }

    /// Computes the effective per-scan mass-deletion limit for this policy given the workspace
    /// default guard (`default_limit`, typically `50`) and current `tracked_items` on the root.
    /// Returns `None` for [`BackupDeletePolicy::KeepOnBox`] (no remote deletes performed).
    pub fn effective_delete_limit(
        self,
        default_limit: usize,
        tracked_items: usize,
    ) -> Option<usize> {
        match self {
            Self::KeepOnBox => None,
            Self::MirrorWithGuard => Some(default_limit.max(1)),
            Self::MirrorWithLimit(limit) => Some(limit.max(1)),
            Self::MirrorWithSmartGuard {
                max_files,
                max_percent,
            } => {
                let cap = max_files.max(1);
                let pct = max_percent.clamp(1, 50) as u128;
                let pct_limit = ((tracked_items as u128)
                    .saturating_mul(pct)
                    .saturating_add(99)
                    / 100)
                    .min(cap as u128) as usize;
                let floor = default_limit.max(1).min(cap);
                Some(pct_limit.max(floor).min(cap).max(1))
            }
            Self::MirrorUnlimited => Some(usize::MAX),
        }
    }

    pub fn as_meta_string(self) -> String {
        match self {
            Self::MirrorWithGuard => "mirror".to_string(),
            Self::KeepOnBox => "keep_on_box".to_string(),
            Self::MirrorWithLimit(limit) => format!("limit:{}", limit.max(1)),
            Self::MirrorWithSmartGuard {
                max_files,
                max_percent,
            } => format!("smart:{}:{}", max_files.max(1), max_percent.clamp(1, 50)),
            Self::MirrorUnlimited => "unlimited".to_string(),
        }
    }

    pub fn short_label(self) -> String {
        match self {
            Self::MirrorWithGuard => "mirror (50-file guard)".to_string(),
            Self::KeepOnBox => "keep-on-box (archive)".to_string(),
            Self::MirrorWithLimit(limit) => format!("mirror (limit {limit})"),
            Self::MirrorWithSmartGuard {
                max_files,
                max_percent,
            } => format!(
                "smart (up to {}%, max {} files)",
                max_percent.clamp(1, 50),
                max_files.max(1)
            ),
            Self::MirrorUnlimited => "mirror (unlimited)".to_string(),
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
            "smart" | "auto" | "mirror_with_smart_guard" | "mirror-with-smart-guard" => {
                Some(Self::smart_default())
            }
            "unlimited" | "no-limit" | "no_limit" | "nolimit" | "mirror-unlimited"
            | "mirror_unlimited" | "mirror-no-limit" | "mirror_no_limit" => {
                Some(Self::MirrorUnlimited)
            }
            _ => {
                if let Some(rest) = norm
                    .strip_prefix("smart:")
                    .or_else(|| norm.strip_prefix("smart="))
                {
                    let parts: Vec<&str> = rest
                        .split([':', ',', '/'])
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect();
                    return match parts.as_slice() {
                        [one] => {
                            if let Some(pct_str) = one.strip_suffix('%') {
                                let pct = pct_str.trim().parse::<u8>().ok()?;
                                ((1..=50).contains(&pct)).then_some(Self::MirrorWithSmartGuard {
                                    max_files: DEFAULT_SMART_DELETE_MAX_FILES,
                                    max_percent: pct,
                                })
                            } else {
                                let max_files = one.parse::<usize>().ok()?;
                                (max_files >= 1).then_some(Self::MirrorWithSmartGuard {
                                    max_files,
                                    max_percent: DEFAULT_SMART_DELETE_MAX_PERCENT,
                                })
                            }
                        }
                        [first, second] => {
                            let (max_files, pct) = if let Some(pct_str) = first.strip_suffix('%') {
                                (
                                    second.parse::<usize>().ok()?,
                                    pct_str.trim().parse::<u8>().ok()?,
                                )
                            } else {
                                (
                                    first.parse::<usize>().ok()?,
                                    second.trim_end_matches('%').trim().parse::<u8>().ok()?,
                                )
                            };
                            (max_files >= 1 && (1..=50).contains(&pct)).then_some(
                                Self::MirrorWithSmartGuard {
                                    max_files,
                                    max_percent: pct,
                                },
                            )
                        }
                        _ => None,
                    };
                }
                if let Some(pct_raw) = norm
                    .strip_prefix("percent:")
                    .or_else(|| norm.strip_prefix("percent="))
                    .or_else(|| norm.strip_suffix('%'))
                {
                    let pct = pct_raw.trim().trim_end_matches('%').parse::<u8>().ok()?;
                    return ((1..=50).contains(&pct)).then_some(Self::MirrorWithSmartGuard {
                        max_files: DEFAULT_SMART_DELETE_MAX_FILES,
                        max_percent: pct,
                    });
                }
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

#[derive(Default)]
pub(super) struct BackupModeExitCleanup {
    pub(super) removed_splits: usize,
    pub(super) removed_mapped: usize,
    pub(super) checked_mapped: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeselectReport {
    pub deleted_items: usize,
    pub deleted_sessions: usize,
    pub freed_pages_before_vacuum: i64,
    pub reclaimed_pages: i64,
}

/// Number of dedicated read-only SQLite WAL connections maintained on file-backed [`StateStore`]s
/// so UI/badge/advisor reads never block behind background reconciler writes.
pub const SQLITE_READ_POOL_SIZE: usize = 2;

/// Lock-free, linearizable non-empty table hint safe across concurrent SQLite WAL writer &
/// read-only reader connections (including multiple in-process [`StateStore`] handles targeting
/// the same SQLite file).
///
/// Layout: `(write_generation << 17) | (active_writers << 1) | may_have_bit`.
/// - `active_writers == 0`: no writer is currently mutating the table.
/// - `active_writers > 0`: one or more writers are actively mutating the table.
/// - `write_generation` (47-bit monotonic counter): increments on every writer start so readers
///   cannot suffer ABA races even if a write starts and completes between `begin_read()` and
///   `clear_if_unchanged(token)`.
/// - Readers snapshot `let token = hint.begin_read();` before querying; `clear_if_unchanged(token)`
///   only clears `may_have_bit` when `active_writers == 0` AND `state == token` via `SeqCst` CAS,
///   making it mathematically impossible to drop a concurrent insert across separate WAL connections.
pub(super) struct AtomicTableNonEmptyHint {
    state: AtomicU64,
}

const HINT_ACTIVE_WRITERS_SHIFT: u32 = 1;
const HINT_ACTIVE_WRITERS_MASK: u64 = 0xFFFF;
const HINT_GENERATION_SHIFT: u32 = 17;

pub(super) struct TableWriteHintGuard<'a> {
    hint: &'a AtomicTableNonEmptyHint,
}

impl Drop for TableWriteHintGuard<'_> {
    fn drop(&mut self) {
        self.hint.finish_write_non_empty();
    }
}

impl AtomicTableNonEmptyHint {
    pub(super) fn new(may_have: bool) -> Self {
        Self {
            state: AtomicU64::new(u64::from(may_have)),
        }
    }

    #[inline]
    pub(super) fn may_have(&self) -> bool {
        (self.state.load(Ordering::Acquire) & 1) != 0
    }

    #[inline]
    fn update_state(&self, mut f: impl FnMut(u64) -> u64) {
        let mut cur = self.state.load(Ordering::SeqCst);
        loop {
            let next = f(cur);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Marks the start of a writer mutation under `StateStore::conn` (increments `write_generation`,
    /// increments `active_writers`, and sets `may_have_bit = 1`) and returns an RAII guard that
    /// decrements `active_writers` (keeping `may_have_bit = 1`) once dropped after commit.
    #[inline]
    pub(super) fn begin_write_guard(&self) -> TableWriteHintGuard<'_> {
        self.update_state(|v| {
            let gen = (v >> HINT_GENERATION_SHIFT).wrapping_add(1);
            let writers = ((v >> HINT_ACTIVE_WRITERS_SHIFT) & HINT_ACTIVE_WRITERS_MASK)
                .saturating_add(1)
                .min(HINT_ACTIVE_WRITERS_MASK);
            (gen << HINT_GENERATION_SHIFT) | (writers << HINT_ACTIVE_WRITERS_SHIFT) | 1
        });
        TableWriteHintGuard { hint: self }
    }

    #[inline]
    fn finish_write_non_empty(&self) {
        self.update_state(|v| {
            let gen = v >> HINT_GENERATION_SHIFT;
            let writers =
                ((v >> HINT_ACTIVE_WRITERS_SHIFT) & HINT_ACTIVE_WRITERS_MASK).saturating_sub(1);
            (gen << HINT_GENERATION_SHIFT) | (writers << HINT_ACTIVE_WRITERS_SHIFT) | 1
        });
    }

    /// Immediately marks the hint non-empty and bumps `write_generation` without holding an
    /// active-writer slot (used when a secondary handle observes existing rows on disk).
    #[inline]
    pub(super) fn mark_non_empty(&self) {
        self.update_state(|v| {
            let gen = (v >> HINT_GENERATION_SHIFT).wrapping_add(1);
            let writers = (v >> HINT_ACTIVE_WRITERS_SHIFT) & HINT_ACTIVE_WRITERS_MASK;
            (gen << HINT_GENERATION_SHIFT) | (writers << HINT_ACTIVE_WRITERS_SHIFT) | 1
        });
    }

    /// Snapshots `(write_generation, active_writers, may_have_bit)` immediately before running a
    /// read-only `SELECT`.
    #[inline]
    pub(super) fn begin_read(&self) -> u64 {
        self.state.load(Ordering::SeqCst)
    }

    /// Clears `may_have_bit` iff no writer was active at `begin_read` and no writer began since.
    #[inline]
    pub(super) fn clear_if_unchanged(&self, token: u64) {
        let writers = (token >> HINT_ACTIVE_WRITERS_SHIFT) & HINT_ACTIVE_WRITERS_MASK;
        if (token & 1) != 0 && writers == 0 {
            let _ =
                self.state
                    .compare_exchange(token, token & !1, Ordering::SeqCst, Ordering::Relaxed);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub(super) enum TableHint {
    DirtyStaging = 0,
    AnyDirtyStaging = 1,
    PendingOperations = 2,
    TransferSessions = 3,
    OpenAlertIncidents = 4,
    SplitBackups = 5,
    MappedNames = 6,
    WrappedBackups = 7,
    RejectedUploads = 8,
    PinnedItems = 9,
    UnconfirmedTransfers = 10,
    UnconfirmedMoves = 11,
    WithdrawnUploads = 12,
    KeptFolders = 13,
    BlockedChanges = 14,
    SkippedPaths = 15,
    DisksBelowRoots = 16,
    FolderListings = 17,
    DiskHealth = 18,
}

impl TableHint {
    pub(super) const COUNT: usize = 19;

    const ALL: [Self; Self::COUNT] = [
        Self::DirtyStaging,
        Self::AnyDirtyStaging,
        Self::PendingOperations,
        Self::TransferSessions,
        Self::OpenAlertIncidents,
        Self::SplitBackups,
        Self::MappedNames,
        Self::WrappedBackups,
        Self::RejectedUploads,
        Self::PinnedItems,
        Self::UnconfirmedTransfers,
        Self::UnconfirmedMoves,
        Self::WithdrawnUploads,
        Self::KeptFolders,
        Self::BlockedChanges,
        Self::SkippedPaths,
        Self::DisksBelowRoots,
        Self::FolderListings,
        Self::DiskHealth,
    ];

    pub(super) const fn probe_sql(self) -> &'static str {
        match self {
            Self::DirtyStaging => {
                "SELECT EXISTS(SELECT 1 FROM dirty_staging_files WHERE dirty_state IN ('pending_upload', 'uploading') LIMIT 1);"
            }
            Self::AnyDirtyStaging => "SELECT EXISTS(SELECT 1 FROM dirty_staging_files LIMIT 1);",
            Self::PendingOperations => "SELECT EXISTS(SELECT 1 FROM pending_operations LIMIT 1);",
            Self::TransferSessions => "SELECT EXISTS(SELECT 1 FROM transfer_sessions LIMIT 1);",
            Self::OpenAlertIncidents => {
                "SELECT EXISTS(SELECT 1 FROM alert_incidents WHERE status = 'open' OR (status = 'resolved' AND initial_notified_at IS NOT NULL AND resolved_notified_at IS NULL) LIMIT 1);"
            }
            Self::SplitBackups => "SELECT EXISTS(SELECT 1 FROM split_backups LIMIT 1);",
            Self::MappedNames => {
                "SELECT EXISTS(SELECT 1 FROM tracked_items WHERE remote_name IS NOT NULL LIMIT 1);"
            }
            Self::WrappedBackups => "SELECT EXISTS(SELECT 1 FROM wrapped_backup_items LIMIT 1);",
            Self::RejectedUploads => "SELECT EXISTS(SELECT 1 FROM rejected_uploads LIMIT 1);",
            Self::PinnedItems => "SELECT EXISTS(SELECT 1 FROM pinned_items LIMIT 1);",
            Self::UnconfirmedTransfers => {
                "SELECT EXISTS(SELECT 1 FROM unconfirmed_transfers LIMIT 1);"
            }
            Self::UnconfirmedMoves => "SELECT EXISTS(SELECT 1 FROM unconfirmed_moves LIMIT 1);",
            Self::WithdrawnUploads => "SELECT EXISTS(SELECT 1 FROM withdrawn_uploads LIMIT 1);",
            Self::KeptFolders => "SELECT EXISTS(SELECT 1 FROM kept_folders LIMIT 1);",
            Self::BlockedChanges => "SELECT EXISTS(SELECT 1 FROM blocked_changes LIMIT 1);",
            Self::SkippedPaths => "SELECT EXISTS(SELECT 1 FROM skipped_paths LIMIT 1);",
            Self::DisksBelowRoots => "SELECT EXISTS(SELECT 1 FROM disks_below_roots LIMIT 1);",
            Self::FolderListings => "SELECT EXISTS(SELECT 1 FROM folder_listings LIMIT 1);",
            Self::DiskHealth => "SELECT EXISTS(SELECT 1 FROM disk_health_state LIMIT 1);",
        }
    }
}

pub(super) struct SharedTableHints {
    hints: [AtomicTableNonEmptyHint; TableHint::COUNT],
}

impl SharedTableHints {
    fn all_empty() -> Self {
        Self::from_probed([false; TableHint::COUNT])
    }

    fn from_probed(probed: [bool; TableHint::COUNT]) -> Self {
        Self {
            hints: std::array::from_fn(|i| AtomicTableNonEmptyHint::new(probed[i])),
        }
    }

    fn merge_probed_non_empty(&self, probed: [bool; TableHint::COUNT]) {
        for (i, is_non_empty) in probed.into_iter().enumerate() {
            if is_non_empty {
                self.hints[i].mark_non_empty();
            }
        }
    }
}

fn probe_all_table_hints(conn: &Connection) -> [bool; TableHint::COUNT] {
    let mut probed = [false; TableHint::COUNT];
    // Probe `AnyDirtyStaging` first so we skip the filtered `DirtyStaging` probe when empty.
    let any_dirty: bool = conn
        .query_row(TableHint::AnyDirtyStaging.probe_sql(), [], |r| r.get(0))
        .unwrap_or(true);
    probed[TableHint::AnyDirtyStaging as usize] = any_dirty;
    for h in TableHint::ALL {
        if h == TableHint::AnyDirtyStaging {
            continue;
        }
        if h == TableHint::DirtyStaging && !any_dirty {
            probed[h as usize] = false;
            continue;
        }
        probed[h as usize] = conn
            .query_row(h.probe_sql(), [], |r| r.get(0))
            .unwrap_or(true);
    }
    probed
}

fn acquire_shared_table_hints(
    canonical_db_path: PathBuf,
    probed: [bool; TableHint::COUNT],
) -> Arc<SharedTableHints> {
    static REGISTRY: OnceLock<Mutex<HashMap<PathBuf, Weak<SharedTableHints>>>> = OnceLock::new();
    let registry = REGISTRY.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = registry.lock().unwrap_or_else(|e| e.into_inner());
    map.retain(|_, weak| weak.strong_count() > 0);
    if let Some(existing) = map.get(&canonical_db_path).and_then(Weak::upgrade) {
        existing.merge_probed_non_empty(probed);
        return existing;
    }
    let created = Arc::new(SharedTableHints::from_probed(probed));
    map.insert(canonical_db_path, Arc::downgrade(&created));
    created
}

/// See [`StateStore::lock_conn_durable`]. Returns the connection to `synchronous = NORMAL` on drop.
pub(super) struct DurableConn<'a>(MutexGuard<'a, Connection>);

impl std::ops::Deref for DurableConn<'_> {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        &self.0
    }
}

impl std::ops::DerefMut for DurableConn<'_> {
    fn deref_mut(&mut self) -> &mut Connection {
        &mut self.0
    }
}

impl Drop for DurableConn<'_> {
    fn drop(&mut self) {
        if let Err(err) = self.0.execute_batch("PRAGMA synchronous = NORMAL;") {
            tracing::warn!(error = %err, "could not restore normal database sync mode");
        }
    }
}

/// Self-cleaning SQLite state store backed by `WAL` + `auto_vacuum = INCREMENTAL` with a dedicated
/// read-only WAL reader pool so interactive queries never stall behind background writes.
/// Never stores unselected remote Box items or unpinned clean `OnlineOnly` items.
pub struct StateStore {
    pub(super) conn: Mutex<Connection>,
    pub(super) read_conns: Vec<Mutex<Connection>>,
    pub(super) next_read_conn: AtomicUsize,
    /// The run that the records name has not ended.
    run_goes_on: AtomicBool,
    pub(super) db_path: Option<PathBuf>,
    hints: Arc<SharedTableHints>,
    unconfirmed_batcher: UnconfirmedBatcher,
}

impl StateStore {
    /// Opens (or initializes) the SQLite database inside `paths.db_path()`.
    pub fn open_in_app_paths(paths: &AppPaths) -> Result<Self, DbError> {
        Self::open_in_app_paths_for_mode(paths, false)
    }

    /// Returns the parent directory of the file-backed SQLite database (`None` for in-memory DBs).
    pub fn db_dir(&self) -> Option<&Path> {
        self.db_path.as_deref().and_then(Path::parent)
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

    /// Formats a SQLite read-only `?immutable=1` URI, percent-encoding `%`, `?`, and `#` so
    /// directory names like `#GitRepos` are never truncated by SQLite URI parsing.
    #[cfg(target_os = "linux")]
    fn sqlite_immutable_uri(path: &Path) -> String {
        let raw = path.to_string_lossy();
        let mut encoded = String::with_capacity(raw.len() + 24);
        encoded.push_str("file:");
        for ch in raw.chars() {
            match ch {
                '%' => encoded.push_str("%25"),
                '?' => encoded.push_str("%3F"),
                '#' => encoded.push_str("%23"),
                _ => encoded.push(ch),
            }
        }
        encoded.push_str("?immutable=1");
        encoded
    }

    /// Folders of the online-only roots in the database at `path`, read without waiting for a run
    /// that still holds a lock on it. Falls back to SQLite `?immutable=1` URI mode when WAL/SHM
    /// locking is wedged by a deadlocked predecessor process.
    #[cfg(target_os = "linux")]
    pub(crate) fn peek_online_only_dirs(path: &Path) -> Result<Vec<PathBuf>, DbError> {
        let query_dirs = |conn: &Connection| -> Result<Vec<PathBuf>, DbError> {
            let mut stmt = conn.prepare(
                "SELECT COALESCE(local_override_path, local_path) FROM sync_roots
                 WHERE sync_mode = 'online_only';",
            )?;
            let dirs = stmt.query_map([], |row| row.get::<_, String>(0).map(PathBuf::from))?;
            Ok(dirs.collect::<Result<_, _>>()?)
        };
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        if let Ok(conn) = Connection::open_with_flags(path, flags) {
            if let Ok(dirs) = query_dirs(&conn) {
                return Ok(dirs);
            }
        }
        let uri = Self::sqlite_immutable_uri(path);
        let conn = Connection::open_with_flags(
            uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_URI,
        )?;
        query_dirs(&conn)
    }

    /// Opens an ephemeral in-memory SQLite state store with the full schema (zero disk footprint),
    /// used by standalone restore operations and unit tests.
    pub fn open_in_memory() -> Result<Self, DbError> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        conn.execute_batch(SCHEMA_SQL)?;
        let shared = Arc::new(SharedTableHints::all_empty());
        let store = Self {
            conn: Mutex::new(conn),
            read_conns: Vec::new(),
            next_read_conn: AtomicUsize::new(0),
            run_goes_on: AtomicBool::new(false),
            db_path: None,
            hints: shared,
            unconfirmed_batcher: UnconfirmedBatcher::new(),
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
        // Set `busy_timeout` immediately before any reads/pragmas (`refuse_blank_records`,
        // `auto_vacuum`, `VACUUM`) so brief contention with another process never fails early.
        conn.busy_timeout(std::time::Duration::from_millis(5000))?;
        #[cfg(unix)]
        if path.exists() {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }

        safe_copy::refuse_blank_records(&conn, path)?;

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
            PRAGMA wal_autocheckpoint = 2500;
            PRAGMA busy_timeout = 5000;
            ",
        )?;

        migrate_v1_sync_roots_if_needed(&mut conn)?;
        migrate_v5_tracked_remote_name_if_needed(&mut conn)?;
        conn.execute_batch(SCHEMA_SQL)?;
        migrate_v2_lean_indexes_if_needed(&mut conn)?;
        migrate_v3_rejected_uploads_if_needed(&mut conn)?;
        add_unsent_move_mark_if_needed(&conn)?;
        migrate_v4_alert_incident_fingerprints_if_needed(&mut conn)?;
        migrate_v6_drop_redundant_indexes_if_needed(&mut conn)?;
        migrate_v7_folder_listings_rowid_if_needed(&mut conn)?;
        conn.execute_batch(
            "INSERT INTO tracked_root_counts (sync_root_id, item_count)
             SELECT s.id, (SELECT COUNT(*) FROM tracked_items t WHERE t.sync_root_id = s.id)
             FROM sync_roots s
             WHERE NOT EXISTS (
                 SELECT 1 FROM tracked_root_counts c WHERE c.sync_root_id = s.id
             );",
        )?;

        let probed = probe_all_table_hints(&conn);
        let canonical_key = fs::canonicalize(path).unwrap_or_else(|_| normalize_db_path(path));
        let shared = acquire_shared_table_hints(canonical_key, probed);

        let read_flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut read_conns = Vec::with_capacity(SQLITE_READ_POOL_SIZE);
        for _ in 0..SQLITE_READ_POOL_SIZE {
            let rconn = Connection::open_with_flags(path, read_flags)?;
            rconn.execute_batch(
                "
                PRAGMA query_only = ON;
                PRAGMA temp_store = MEMORY;
                PRAGMA busy_timeout = 5000;
                ",
            )?;
            read_conns.push(Mutex::new(rconn));
        }

        let store = Self {
            conn: Mutex::new(conn),
            read_conns,
            next_read_conn: AtomicUsize::new(0),
            run_goes_on: AtomicBool::new(false),
            db_path: Some(path.to_path_buf()),
            hints: shared,
            unconfirmed_batcher: UnconfirmedBatcher::new(),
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

    #[inline]
    pub(super) fn hint(&self, hint: TableHint) -> &AtomicTableNonEmptyHint {
        &self.hints.hints[hint as usize]
    }

    #[inline]
    pub(super) fn may_have(&self, hint: TableHint) -> bool {
        self.hint(hint).may_have()
    }

    pub(super) fn refresh_hint_under_writer_lock(&self, conn: &Connection, hint: TableHint) {
        let cell = self.hint(hint);
        let token = cell.begin_read();
        let any_left: bool = conn
            .query_row(hint.probe_sql(), [], |r| r.get(0))
            .unwrap_or(true);
        if !any_left {
            cell.clear_if_unchanged(token);
        }
    }

    /// Lock-free hint returning `false` when `dirty_staging_files` has no actionable
    /// (`pending_upload` / `uploading`) rows and no dirty staging mutations have occurred since.
    pub fn may_have_dirty_staging(&self) -> bool {
        self.may_have(TableHint::DirtyStaging)
    }

    /// Lock-free hint returning `false` when `dirty_staging_files` is verified completely empty
    /// (including `rejected` / `conflict` rows).
    pub fn may_have_any_dirty_staging(&self) -> bool {
        self.may_have(TableHint::AnyDirtyStaging)
    }

    /// Lock-free hint returning `false` when `rejected_uploads` is verified empty.
    pub fn may_have_rejected_uploads(&self) -> bool {
        self.may_have(TableHint::RejectedUploads)
    }

    /// Lock-free hint returning `false` when `pinned_items` is verified empty.
    pub fn may_have_pinned_items(&self) -> bool {
        self.may_have(TableHint::PinnedItems)
    }

    /// Lock-free hint returning `false` when `pending_operations` has been verified empty and no
    /// operation enqueue/requeue mutations have occurred since.
    pub fn may_have_pending_operations(&self) -> bool {
        self.may_have(TableHint::PendingOperations)
    }

    /// Lock-free hint returning `false` when `unconfirmed_transfers` is verified empty.
    pub fn may_have_unconfirmed_transfers(&self) -> bool {
        self.may_have(TableHint::UnconfirmedTransfers)
    }

    /// Number of dedicated read-only WAL connections in this store (`0` for ephemeral `:memory:` DBs).
    pub fn read_pool_size(&self) -> usize {
        self.read_conns.len()
    }

    pub(super) fn lock_conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Writer connection whose commits are on disk when they return.
    ///
    /// Everything else uses `synchronous = NORMAL`, where a power cut can undo the last few seconds
    /// of commits. That is harmless for state a scan rebuilds, but not for a row that is the only
    /// link to a user's unsent edit, that must be gone before its file is deleted, or that explains
    /// what a transfer cut off by the power cut did.
    pub(super) fn lock_conn_durable(&self) -> Result<DurableConn<'_>, DbError> {
        let conn = self.lock_conn();
        conn.execute_batch("PRAGMA synchronous = FULL;")?;
        Ok(DurableConn(conn))
    }

    /// Acquires a dedicated read-only WAL connection (`SQLITE_OPEN_READ_ONLY`) using non-blocking
    /// round-robin probing so concurrent UI/badge/advisor reads never wait behind background writes.
    /// Falls back to the primary connection only on `:memory:` test stores.
    pub(super) fn lock_read_conn(&self) -> MutexGuard<'_, Connection> {
        let n = self.read_conns.len();
        if n == 0 {
            return self.lock_conn();
        }
        let start = self.next_read_conn.fetch_add(1, Ordering::Relaxed) % n;
        for offset in 0..n {
            let idx = (start + offset) % n;
            if let Ok(guard) = self.read_conns[idx].try_lock() {
                return guard;
            }
        }
        self.read_conns[start]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Advises SQLite to release as much cached page memory as possible across the writer and
    /// read-only WAL pool connections (used when the daemon pauses or transitions to idle so
    /// multi-hundred-megabyte backup databases do not retain warm page caches while inactive).
    pub fn shrink_memory(&self) {
        {
            let conn = self.lock_conn();
            let _ = conn.execute_batch("PRAGMA shrink_memory;");
        }
        for rc in &self.read_conns {
            if let Ok(conn) = rc.try_lock() {
                let _ = conn.execute_batch("PRAGMA shrink_memory;");
            }
        }
    }

    /// Returns the parent directory of the opened SQLite file (`<state_root>`), if file-backed.
    pub fn state_root_dir(&self) -> Option<PathBuf> {
        self.db_path
            .as_deref()
            .and_then(|p| p.parent().map(Path::to_path_buf))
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
        let conn = self.lock_read_conn();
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
        let conn = self.lock_read_conn();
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
        let conn = self.lock_read_conn();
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
        let conn = self.lock_read_conn();
        let val = conn
            .query_row("SELECT value FROM meta WHERE key = ?1;", [key], |row| {
                row.get(0)
            })
            .optional()?;
        Ok(val)
    }

    /// Returns the RFC-3339 `updated_at` timestamp for `key` in `meta`, if present (`O(1)` PK lookup).
    pub fn get_meta_updated_at(&self, key: &str) -> Result<Option<String>, DbError> {
        let conn = self.lock_read_conn();
        let val = conn
            .query_row(
                "SELECT updated_at FROM meta WHERE key = ?1;",
                [key],
                |row| row.get(0),
            )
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

    /// Verifies the SQLite database and `meta` table are writable without committing idle WAL
    /// frames (`BEGIN IMMEDIATE; INSERT ...; ROLLBACK;`). Fires `BEFORE INSERT ON meta` triggers
    /// and surfaces `SQLITE_READONLY` / `SQLITE_IOERR` / `SQLITE_FULL` while tolerating `SQLITE_BUSY`.
    pub fn prove_writable(&self) -> Result<(), DbError> {
        let mut conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let res: rusqlite::Result<()> = (|| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            tx.execute(
                "INSERT INTO meta (key, value, updated_at) VALUES ('last_write_check', 'ok', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at;",
                params![now],
            )?;
            tx.rollback()
        })();
        match res {
            Ok(()) => Ok(()),
            Err(err) if err.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy) => {
                Ok(())
            }
            Err(err) => Err(DbError::Sqlite(err)),
        }
    }

    pub fn delete_meta(&self, key: &str) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let changed = conn.execute("DELETE FROM meta WHERE key = ?1;", [key])?;
        Ok(changed > 0)
    }

    /// Lists all `(key, value)` pairs in `meta` whose key starts with `prefix` (ordered by `key`),
    /// using an indexed primary-key range seek (`key >= prefix AND key < upper_bound`).
    pub fn list_meta_by_prefix(&self, prefix: &str) -> Result<Vec<(String, String)>, DbError> {
        let conn = self.lock_read_conn();
        let mut out = Vec::new();
        if prefix.is_empty() {
            let mut stmt = conn.prepare_cached("SELECT key, value FROM meta ORDER BY key ASC;")?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            for row in rows {
                out.push(row?);
            }
        } else if let Some(upper) = utf8_prefix_upper_bound(prefix) {
            let mut stmt = conn.prepare_cached(
                "SELECT key, value
                 FROM meta
                 WHERE key >= ?1 AND key < ?2
                 ORDER BY key ASC;",
            )?;
            let rows = stmt.query_map(params![prefix, upper], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let mut stmt = conn.prepare_cached(
                "SELECT key, value
                 FROM meta
                 WHERE key >= ?1
                 ORDER BY key ASC;",
            )?;
            let rows = stmt.query_map([prefix], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    /// Deletes all `meta` rows whose key starts with `prefix`, returning the count removed,
    /// using an indexed primary-key range seek (`key >= prefix AND key < upper_bound`).
    pub fn delete_meta_by_prefix(&self, prefix: &str) -> Result<usize, DbError> {
        let conn = self.lock_conn();
        let changed = if prefix.is_empty() {
            conn.execute("DELETE FROM meta;", [])?
        } else if let Some(upper) = utf8_prefix_upper_bound(prefix) {
            conn.execute(
                "DELETE FROM meta WHERE key >= ?1 AND key < ?2;",
                params![prefix, upper],
            )?
        } else {
            conn.execute("DELETE FROM meta WHERE key >= ?1;", [prefix])?
        };
        Ok(changed)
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

    /// Loads opt-in Prometheus/OpenMetrics textfile export settings from SQLite `meta`
    /// (disabled by default).
    pub fn prometheus_metrics_settings(&self) -> Result<PrometheusMetricsSettings, DbError> {
        let enabled = self.get_meta(META_PROMETHEUS_METRICS_ENABLED)?.as_deref() == Some("true");
        let output_path = self
            .get_meta(META_PROMETHEUS_METRICS_PATH)?
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Ok(PrometheusMetricsSettings {
            enabled,
            output_path,
        })
    }

    /// Persists opt-in Prometheus/OpenMetrics textfile export settings to SQLite `meta`.
    pub fn set_prometheus_metrics_settings(
        &self,
        settings: &PrometheusMetricsSettings,
    ) -> Result<(), DbError> {
        self.set_meta(
            META_PROMETHEUS_METRICS_ENABLED,
            if settings.enabled { "true" } else { "false" },
        )?;
        match settings
            .output_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(path) => self.set_meta(META_PROMETHEUS_METRICS_PATH, path)?,
            None => {
                let _ = self.delete_meta(META_PROMETHEUS_METRICS_PATH)?;
            }
        }
        Ok(())
    }

    /// Counts non-synced `tracked_items` grouped by `sync_state` using the sparse partial index
    /// `idx_tracked_items_non_synced` (`O(1)` when all tracked items are synced).
    pub fn count_non_synced_tracked_items_by_state(
        &self,
    ) -> Result<std::collections::BTreeMap<String, usize>, DbError> {
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT sync_state, COUNT(*)
             FROM tracked_items
             WHERE sync_state IN ('pending_upload', 'pending_download', 'conflict_pending_user', 'error')
             GROUP BY sync_state
             ORDER BY sync_state ASC;",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = std::collections::BTreeMap::new();
        while let Some(row) = rows.next()? {
            let state: String = row.get(0)?;
            let count: i64 = row.get(1)?;
            if count > 0 {
                out.insert(state, count as usize);
            }
        }
        Ok(out)
    }

    /// Summarizes total backed-up tracked file count and total bytes across all roots using the
    /// covering partial index `idx_tracked_items_root_file_size`.
    pub fn summarize_backed_up_file_totals(&self) -> Result<(u64, u64), DbError> {
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT COUNT(*), COALESCE(SUM(CASE WHEN size > 0 THEN size ELSE 0 END), 0)
             FROM tracked_items
             WHERE item_type = 'file';",
        )?;
        let (files, bytes): (i64, i64) =
            stmt.query_row([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok((files.max(0) as u64, bytes.max(0) as u64))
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
            unclean_shutdown: run_state.as_deref() == Some("running")
                && !self.run_goes_on.load(Ordering::Relaxed),
            previous_pid,
            started_at,
            last_clean_shutdown_at,
        })
    }

    /// The recorded run is alive, so checks made during it must not take it for a crashed one.
    pub fn note_run_goes_on(&self) {
        self.run_goes_on.store(true, Ordering::Relaxed);
    }

    /// Marks the daemon as actively running in SQLite `meta` so an ungraceful exit is detected
    /// on the next startup.
    pub fn mark_daemon_started(&self, pid: u32) -> Result<(), DbError> {
        self.note_run_goes_on();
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

    pub fn default_shared_link_access(&self) -> Result<crate::sharing::SharedLinkAccess, DbError> {
        Ok(self
            .get_meta("default_shared_link_access")?
            .as_deref()
            .map(crate::sharing::SharedLinkAccess::parse_lossy)
            .unwrap_or_default())
    }

    pub fn set_default_shared_link_access_meta(
        &self,
        access: crate::sharing::SharedLinkAccess,
    ) -> Result<(), DbError> {
        self.set_meta("default_shared_link_access", access.as_box_api_str())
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
        self.set_meta("event_stream_position", pos)?;
        self.note_event_stream_read(Utc::now())
    }

    /// The position in Box's list of changes, unless it was last read so long ago that Box can
    /// have dropped changes made since then. Box keeps them for at least two weeks.
    pub fn usable_event_stream_position(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Option<String>, DbError> {
        let last_read = self.get_meta(EVENT_STREAM_READ_AT)?;
        let is_too_old = last_read
            .and_then(|at| DateTime::parse_from_rfc3339(&at).ok())
            .is_some_and(|at| now.signed_duration_since(at) > chrono::Duration::days(10));
        if is_too_old {
            tracing::info!("Box may have dropped changes since the last sync; comparing in full");
            return Ok(None);
        }
        self.event_stream_position()
    }

    /// The list of changes was read up to its end. Written at most once an hour.
    pub fn note_event_stream_read(&self, now: DateTime<Utc>) -> Result<(), DbError> {
        let is_recent = self
            .get_meta(EVENT_STREAM_READ_AT)?
            .and_then(|at| DateTime::parse_from_rfc3339(&at).ok())
            .is_some_and(|at| now.signed_duration_since(at).abs() < chrono::Duration::hours(1));
        if is_recent {
            return Ok(());
        }
        self.set_meta(EVENT_STREAM_READ_AT, &format_utc(now))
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

    /// Loads persisted bandwidth limits (`0` = unlimited, KiB/s), `LowFreqClone` scan interval,
    /// and adaptive pacing policy.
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
        let pacing = self
            .get_meta("transfer_pacing_policy_json")?
            .and_then(|raw| serde_json::from_str::<crate::pacing::AdaptivePacingPolicy>(&raw).ok())
            .and_then(|p| p.normalized().ok())
            .unwrap_or_default();
        Ok(TransferRuntimeSettings {
            max_upload_kbps,
            max_download_kbps,
            low_freq_scan_interval_secs,
            pacing,
        })
    }

    /// Persists bandwidth limits (`0` = unlimited, KiB/s), `LowFreqClone` scan interval, and
    /// adaptive pacing policy.
    pub fn set_transfer_runtime_settings(
        &self,
        settings: &TransferRuntimeSettings,
    ) -> Result<TransferRuntimeSettings, DbError> {
        let clamped_interval = settings
            .low_freq_scan_interval_secs
            .max(MIN_LOW_FREQ_SCAN_INTERVAL_SECS);
        let normalized_pacing = settings.pacing.clone().normalized().map_err(|msg| {
            DbError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, msg))
        })?;
        let pacing_json = serde_json::to_string(&normalized_pacing)
            .map_err(|e| DbError::Io(std::io::Error::other(e.to_string())))?;
        self.set_meta("max_upload_kbps", &settings.max_upload_kbps.to_string())?;
        self.set_meta("max_download_kbps", &settings.max_download_kbps.to_string())?;
        self.set_meta("low_freq_scan_interval_secs", &clamped_interval.to_string())?;
        self.set_meta("transfer_pacing_policy_json", &pacing_json)?;
        Ok(TransferRuntimeSettings {
            max_upload_kbps: settings.max_upload_kbps,
            max_download_kbps: settings.max_download_kbps,
            low_freq_scan_interval_secs: clamped_interval,
            pacing: normalized_pacing,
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
        let conn = self.lock_read_conn();
        get_sync_root_conn(&conn, id)
    }

    pub fn get_sync_root_by_box_folder_id(
        &self,
        box_folder_id: &str,
    ) -> Result<Option<SyncRoot>, DbError> {
        let conn = self.lock_read_conn();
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
        let mut conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let prev_mode = get_sync_root_conn(&conn, id)?
            .ok_or_else(|| DbError::NotFound(format!("sync_root {id}")))?
            .sync_mode;
        let check_mapped = prev_mode == SyncMode::BackupUploadOnly
            && sync_mode != SyncMode::BackupUploadOnly
            && self.may_have(TableHint::MappedNames);

        let (split_removed, mapped_removed) = {
            let tx = conn.transaction()?;
            let changed = tx.execute(
                "UPDATE sync_roots SET sync_mode = ?1, updated_at = ?2 WHERE id = ?3;",
                params![sync_mode.as_str(), now, id],
            )?;
            if changed == 0 {
                return Err(DbError::NotFound(format!("sync_root {id}")));
            }
            let mut removed_splits = 0usize;
            let mut removed_mapped = 0usize;
            if prev_mode == SyncMode::BackupUploadOnly && sync_mode != SyncMode::BackupUploadOnly {
                let cleanup = self.cleanup_backup_mode_exit_tx(&tx, id, &now, None)?;
                removed_splits = cleanup.removed_splits;
                removed_mapped = cleanup.removed_mapped;
            }
            tx.commit()?;
            (removed_splits, removed_mapped)
        };
        if split_removed > 0 {
            self.refresh_split_backups_hint_under_writer_lock(&conn);
            if self.may_have(TableHint::TransferSessions) {
                self.refresh_transfer_sessions_hint_under_writer_lock(&conn);
            }
        }
        if mapped_removed > 0 || check_mapped {
            self.refresh_mapped_names_hint_under_writer_lock(&conn);
        }
        if (mapped_removed > 0 || check_mapped) && self.may_have(TableHint::WrappedBackups) {
            self.refresh_wrapped_backups_hint_under_writer_lock(&conn);
        }
        get_sync_root_conn(&conn, id)?.ok_or_else(|| DbError::NotFound(format!("sync_root {id}")))
    }

    pub(super) fn cleanup_backup_mode_exit_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        root_id: i64,
        now: &str,
        mut preserved_box_ids: Option<&mut Vec<String>>,
    ) -> Result<BackupModeExitCleanup, DbError> {
        let mut out = BackupModeExitCleanup::default();
        let _ = tx.execute(
            "DELETE FROM meta WHERE key IN (?1, ?2, ?3);",
            params![
                format!("oversized_file_policy:{root_id}"),
                format!("incompatible_name_policy:{root_id}"),
                format!("pending_namemap_parents:{root_id}"),
            ],
        )?;
        if self.may_have(TableHint::SplitBackups) {
            let split_folder_ids: Vec<String> = {
                let mut stmt = tx.prepare_cached(
                    "SELECT split_folder_box_id FROM split_backups WHERE sync_root_id = ?1;",
                )?;
                let rows = stmt.query_map([root_id], |row| row.get::<_, String>(0))?;
                rows.collect::<Result<Vec<_>, _>>()?
            };
            if !split_folder_ids.is_empty() {
                let mut del_tracked = tx.prepare_cached(
                    "DELETE FROM tracked_items WHERE box_id = ?1 AND sync_root_id = ?2;",
                )?;
                let mut ins_excl = tx.prepare_cached(
                    "INSERT OR IGNORE INTO exclusion_rules (sync_root_id, rule_type, pattern, created_at)
                     VALUES (?1, 'box_item_id', ?2, ?3);",
                )?;
                for folder_id in &split_folder_ids {
                    let _ = del_tracked.execute(params![folder_id, root_id])?;
                    let _ = ins_excl.execute(params![root_id, folder_id, now])?;
                    if let Some(ref mut list) = preserved_box_ids {
                        list.push(folder_id.clone());
                    }
                }
                out.removed_splits = tx.execute(
                    "DELETE FROM split_backups WHERE sync_root_id = ?1;",
                    [root_id],
                )?;
                if self.may_have(TableHint::TransferSessions) {
                    let _ = tx.execute(
                        "DELETE FROM transfer_sessions
                         WHERE sync_root_id = ?1 AND instr(rel_path, '#split:') > 0;",
                        [root_id],
                    )?;
                }
            }
        }
        if self.may_have(TableHint::MappedNames) {
            out.checked_mapped = true;
            let mapped_items: Vec<(String, String, String)> = {
                let mut stmt = tx.prepare_cached(
                    "SELECT box_id, item_type, rel_path
                     FROM tracked_items
                     WHERE sync_root_id = ?1 AND remote_name IS NOT NULL;",
                )?;
                let rows = stmt.query_map([root_id], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })?;
                rows.collect::<Result<Vec<_>, _>>()?
            };
            if !mapped_items.is_empty() {
                let mut del_exact = tx.prepare_cached(
                    "DELETE FROM tracked_items WHERE box_id = ?1 AND sync_root_id = ?2;",
                )?;
                let mut del_desc = tx.prepare_cached(
                    "DELETE FROM tracked_items
                     WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3;",
                )?;
                let mut ins_excl = tx.prepare_cached(
                    "INSERT OR IGNORE INTO exclusion_rules (sync_root_id, rule_type, pattern, created_at)
                     VALUES (?1, 'box_item_id', ?2, ?3);",
                )?;
                for (box_id, item_type_s, rel_path) in &mapped_items {
                    let _ = ins_excl.execute(params![root_id, box_id, now])?;
                    if let Some(ref mut list) = preserved_box_ids {
                        list.push(box_id.clone());
                    }
                    out.removed_mapped += del_exact.execute(params![box_id, root_id])?;
                    if item_type_s == "folder" {
                        if let Some((_, lower, upper)) = tracked::rel_path_prefix_bounds(rel_path) {
                            out.removed_mapped +=
                                del_desc.execute(params![root_id, lower, upper])?;
                        }
                    }
                }
            }
        }
        Ok(out)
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
        let conn = self.lock_read_conn();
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

    /// Switches a folder on or off. Nobody follows the changes of a folder that is off, so it is
    /// compared in full when it is on again (see [`SyncRoot::must_compare_with_box`]).
    pub fn set_sync_root_enabled(&self, id: i64, enabled: bool) -> Result<(), DbError> {
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let changed = conn.execute(
            "UPDATE sync_roots
             SET enabled = ?1,
                 last_full_scan_at = CASE WHEN ?1 = 0 THEN NULL ELSE last_full_scan_at END,
                 updated_at = ?2
             WHERE id = ?3;",
            params![if enabled { 1 } else { 0 }, now, id],
        )?;
        if changed == 0 {
            return Err(DbError::NotFound(format!("sync_root {id}")));
        }
        Ok(())
    }

    /// Makes the next pass over this folder compare all of it with Box. Kept on disk, so it also
    /// happens after a restart.
    pub fn request_full_comparison(&self, sync_root_id: i64) -> Result<(), DbError> {
        self.lock_conn().execute(
            "UPDATE sync_roots SET last_full_scan_at = NULL, updated_at = ?1 WHERE id = ?2;",
            params![format_utc(Utc::now()), sync_root_id],
        )?;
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

    /// Resets any `pending_operations` left in `running` or `preempted` state after a restart/crash
    /// back to `queued` (clearing any retry backoff) so pending work resumes cleanly on startup.
    pub fn reset_interrupted_pending_operations_on_startup(&self) -> Result<usize, DbError> {
        if !self.may_have(TableHint::PendingOperations) {
            return Ok(0);
        }
        let conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let n = conn.execute(
            "UPDATE pending_operations
             SET status = 'queued', not_before = NULL, updated_at = ?1
             WHERE status IN ('running', 'preempted');",
            [&now],
        )?;
        if n > 0 {
            self.hint(TableHint::PendingOperations).mark_non_empty();
        } else {
            self.refresh_pending_operations_hint_under_writer_lock(&conn);
        }
        Ok(n)
    }

    /// Persists a new durable operation into `pending_operations` in `queued` state.
    pub fn enqueue_pending_operation(
        &self,
        op: &NewPendingOperation,
    ) -> Result<PendingOperation, DbError> {
        let conn = self.lock_conn();
        let _hint = self.hint(TableHint::PendingOperations).begin_write_guard();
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
        let _hint = self.hint(TableHint::PendingOperations).begin_write_guard();
        let tx = conn.transaction()?;
        let now = format_utc(Utc::now());

        let existing: Option<PendingOperation> = tx
            .query_row(
                "SELECT id, priority, op_kind, dedup_key, sync_root_id, label, payload_json,
                        status, attempts, not_before, last_error, created_at, updated_at
                 FROM pending_operations
                 WHERE dedup_key = ?1 AND status IN ('queued', 'preempted')
                 ORDER BY id ASC
                 LIMIT 1;",
                [&op.dedup_key],
                |row| Ok(row_to_pending_operation(row)),
            )
            .optional()?
            .transpose()?;

        let target_id = if let Some(existing_row) = existing {
            let (merged_payload, merged_label) =
                merge_payload(&existing_row.payload_json, &op.payload_json);
            let best_priority = existing_row.priority.min(op.priority);
            if best_priority == existing_row.priority
                && merged_label == existing_row.label
                && merged_payload == existing_row.payload_json
                && existing_row.not_before.is_none()
            {
                // Identical pending operation is already queued with no backoff to clear:
                // return immediately without issuing a write `UPDATE` or dirtying a WAL page.
                tx.commit()?;
                return Ok(existing_row);
            }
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
                    existing_row.id
                ],
            )?;
            existing_row.id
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

    /// Reads the configured [`crate::split_backup::OversizedFilePolicy`] for `root_id` from `meta`
    /// (defaults to `OversizedFilePolicy::Skip`).
    pub fn get_root_oversized_file_policy(
        &self,
        root_id: i64,
    ) -> Result<crate::split_backup::OversizedFilePolicy, DbError> {
        let key = format!("oversized_file_policy:{root_id}");
        let raw = self.get_meta(&key)?;
        Ok(raw
            .as_deref()
            .and_then(crate::split_backup::OversizedFilePolicy::parse)
            .unwrap_or(crate::split_backup::OversizedFilePolicy::Skip))
    }

    /// Persists the configured [`crate::split_backup::OversizedFilePolicy`] for `root_id` in `meta`
    /// (deleting the key when reset to `Skip` so `meta` stays compact).
    pub fn set_root_oversized_file_policy(
        &self,
        root_id: i64,
        policy: crate::split_backup::OversizedFilePolicy,
    ) -> Result<(), DbError> {
        let key = format!("oversized_file_policy:{root_id}");
        match policy {
            crate::split_backup::OversizedFilePolicy::Skip => self.delete_meta(&key).map(|_| ()),
            other => self.set_meta(&key, &other.as_meta_string()),
        }
    }

    /// Reads the configured [`crate::safe_namemap::IncompatibleNamePolicy`] for `root_id` from
    /// `meta` (defaults to `IncompatibleNamePolicy::Skip`).
    pub fn get_root_incompatible_name_policy(
        &self,
        root_id: i64,
    ) -> Result<crate::safe_namemap::IncompatibleNamePolicy, DbError> {
        let key = format!("incompatible_name_policy:{root_id}");
        let raw = self.get_meta(&key)?;
        Ok(raw
            .as_deref()
            .and_then(crate::safe_namemap::IncompatibleNamePolicy::parse)
            .unwrap_or(crate::safe_namemap::IncompatibleNamePolicy::Skip))
    }

    /// Persists the configured [`crate::safe_namemap::IncompatibleNamePolicy`] for `root_id` in
    /// `meta` (deleting the key when reset to `Skip` so `meta` stays compact).
    pub fn set_root_incompatible_name_policy(
        &self,
        root_id: i64,
        policy: crate::safe_namemap::IncompatibleNamePolicy,
    ) -> Result<(), DbError> {
        let key = format!("incompatible_name_policy:{root_id}");
        match policy {
            crate::safe_namemap::IncompatibleNamePolicy::Skip => self.delete_meta(&key).map(|_| ()),
            other => self.set_meta(&key, other.as_meta_string()),
        }
    }

    fn collect_ignored_rejected_uploads_for_prefix(
        &self,
        sync_root_id: i64,
        root_dir: &Path,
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
            if active_filter.should_ignore_local_with_disk_root(
                root_dir,
                &rej.rel_path,
                rej.item_type == ItemType::Folder,
            ) {
                stale.push(rej.rel_path);
            }
        }
        Ok(stale)
    }

    pub(super) fn delete_ignored_rejected_uploads_for_prefix(
        &self,
        sync_root_id: i64,
        root_dir: &Path,
        rel_path_prefix: Option<&str>,
        base_ignore: &IgnoreFilter,
        sub_ignores_by_dir: &HashMap<String, IgnoreFilter>,
    ) -> Result<usize, DbError> {
        let stale = self.collect_ignored_rejected_uploads_for_prefix(
            sync_root_id,
            root_dir,
            rel_path_prefix,
            base_ignore,
            sub_ignores_by_dir,
        )?;
        self.bulk_delete_rejected_uploads(sync_root_id, &stale)
    }

    /// Fast startup sweep across all configured roots that removes any stale `rejected_uploads`
    /// rows newly matched by active ignore presets/rules (for example after upgrading to a newer
    /// preset generation). `O(1)` no-op when `rejected_uploads` is empty.
    pub fn prune_ignored_rejected_uploads_all_roots(&self) -> Result<usize, DbError> {
        if self.count_rejected_uploads()? == 0 {
            return Ok(0);
        }
        let roots = self.list_sync_roots()?;
        let empty_subs = HashMap::new();
        let mut total_deleted = 0usize;
        for root in &roots {
            if !self.has_rejected_uploads_for_root(root.id)? {
                continue;
            }
            let root_dir = crate::startup::effective_sync_root_path(root);
            let base_ignore = self.load_root_ignore_filter(root.id, root_dir)?;
            total_deleted += self.delete_ignored_rejected_uploads_for_prefix(
                root.id,
                root_dir,
                None,
                &base_ignore,
                &empty_subs,
            )?;
        }
        Ok(total_deleted)
    }

    /// Updates the priority of any queued/preempted pending operation matching `dedup_key`
    /// (without touching running operations or resetting backoff timers).
    pub fn update_queued_pending_operation_priority(
        &self,
        dedup_key: &str,
        priority: i32,
    ) -> Result<usize, DbError> {
        if !self.may_have(TableHint::PendingOperations) {
            return Ok(0);
        }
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

    /// Re-sequences queued/preempted pending operations matching `(dedup_key, priority)` in exact
    /// ranked order within a single transaction so `claim_next_pending_operation` (`ORDER BY
    /// priority ASC, ..., id ASC`) honors the full multi-key scheduler ranking across restarts
    /// (preventing an interrupted lower-ranked root from leaping ahead solely due to an older `id`
    /// or `preempted` status).
    pub fn resequence_queued_operations_in_order(
        &self,
        ordered_dedup_keys: &[(String, i32)],
    ) -> Result<usize, DbError> {
        if ordered_dedup_keys.is_empty() || !self.may_have(TableHint::PendingOperations) {
            return Ok(0);
        }
        let mut conn = self.lock_conn();
        let mut _hint = None;
        let tx = conn.transaction()?;
        let now = format_utc(Utc::now());
        let mut moved = 0usize;

        for (dedup_key, priority) in ordered_dedup_keys {
            let existing: Option<PendingOperation> = tx
                .query_row(
                    "SELECT id, priority, op_kind, dedup_key, sync_root_id, label, payload_json,
                            status, attempts, not_before, last_error, created_at, updated_at
                     FROM pending_operations
                     WHERE dedup_key = ?1 AND status IN ('queued', 'preempted')
                     ORDER BY id ASC
                     LIMIT 1;",
                    [dedup_key],
                    |row| Ok(row_to_pending_operation(row)),
                )
                .optional()?
                .transpose()?;
            let Some(op) = existing else {
                continue;
            };
            _hint
                .get_or_insert_with(|| self.hint(TableHint::PendingOperations).begin_write_guard());
            tx.execute(
                "DELETE FROM pending_operations
                 WHERE dedup_key = ?1 AND status IN ('queued', 'preempted');",
                [dedup_key],
            )?;
            tx.execute(
                "INSERT INTO pending_operations (
                    priority, op_kind, dedup_key, sync_root_id, label, payload_json,
                    status, attempts, not_before, last_error, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'queued', ?7, ?8, ?9, ?10, ?11);",
                params![
                    priority,
                    op.op_kind,
                    op.dedup_key,
                    op.sync_root_id,
                    op.label,
                    op.payload_json,
                    op.attempts,
                    op.not_before,
                    op.last_error,
                    op.created_at,
                    now,
                ],
            )?;
            moved += 1;
        }
        tx.commit()?;
        Ok(moved)
    }

    /// Returns `true` when at least one other runnable (`queued` or `preempted`, `not_before <= now`)
    /// operation with `priority <= max_priority` is waiting behind `exclude_op_id`.
    pub fn has_other_runnable_pending_operation(
        &self,
        exclude_op_id: i64,
        max_priority: i32,
        now: DateTime<Utc>,
    ) -> Result<bool, DbError> {
        self.has_other_runnable_pending_operation_in_range(
            exclude_op_id,
            i32::MIN,
            max_priority,
            now,
        )
    }

    /// Returns `true` when at least one other runnable (`queued` or `preempted`, `not_before <= now`)
    /// operation with `min_priority <= priority <= max_priority` is waiting behind `exclude_op_id`.
    pub fn has_other_runnable_pending_operation_in_range(
        &self,
        exclude_op_id: i64,
        min_priority: i32,
        max_priority: i32,
        now: DateTime<Utc>,
    ) -> Result<bool, DbError> {
        if !self.may_have(TableHint::PendingOperations) {
            return Ok(false);
        }
        let conn = self.lock_read_conn();
        let now_str = format_utc(now);
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM pending_operations
                 WHERE id != ?1
                   AND priority >= ?2
                   AND priority <= ?3
                   AND status IN ('queued', 'preempted')
                   AND (not_before IS NULL OR not_before <= ?4)
                 LIMIT 1;",
                params![exclude_op_id, min_priority, max_priority, now_str],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Returns `true` if any active or waiting pending operation row currently exists for
    /// `dedup_key` (with `status IN ('queued', 'preempted', 'running')`).
    pub fn has_pending_operation_with_dedup_key(&self, dedup_key: &str) -> Result<bool, DbError> {
        if !self.may_have(TableHint::PendingOperations) {
            return Ok(false);
        }
        let conn = self.lock_read_conn();
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM pending_operations
                 WHERE dedup_key = ?1
                   AND status IN ('queued', 'preempted', 'running')
                 LIMIT 1;",
                params![dedup_key],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// The operation failed and waits for the time of its next try.
    pub fn is_operation_waiting_after_failure(&self, dedup_key: &str) -> Result<bool, DbError> {
        if !self.may_have(TableHint::PendingOperations) {
            return Ok(false);
        }
        let now = Utc::now();
        let max_not_before =
            format_utc(now + chrono::Duration::seconds(LONGEST_OPERATION_WAIT_SECS));
        Ok(self.lock_read_conn().query_row(
            "SELECT EXISTS(
                 SELECT 1 FROM pending_operations
                 WHERE dedup_key = ?1
                   AND status = 'queued'
                   AND not_before > ?2
                   AND not_before <= ?3
             );",
            params![dedup_key, format_utc(now), max_not_before],
            |r| r.get(0),
        )?)
    }

    /// Rotates a running operation that yielded cooperatively at a checkpoint boundary to the
    /// tail of its priority queue (`status = 'queued'`, fresh tail `id`, `attempts = 0`) so
    /// waiting sibling roots get fair execution time before this operation resumes from its
    /// saved checkpoint.
    pub fn rotate_pending_operation_to_tail(&self, id: i64) -> Result<bool, DbError> {
        self.rotate_pending_operation_to_tail_with_priority(id, None)
    }

    /// Like [`Self::rotate_pending_operation_to_tail`], optionally adjusting the re-queued
    /// operation's priority atomically inside the same SQLite transaction (e.g., demoting an
    /// auto-promoted `Normal` daily-refresh root back to normal bulk priority once it hits a
    /// multi-slice checkpoint yield).
    pub fn rotate_pending_operation_to_tail_with_priority(
        &self,
        id: i64,
        new_priority: Option<i32>,
    ) -> Result<bool, DbError> {
        let mut conn = self.lock_conn();
        let _hint = self.hint(TableHint::PendingOperations).begin_write_guard();
        let tx = conn.transaction()?;
        let existing: Option<PendingOperation> = tx
            .query_row(
                "SELECT id, priority, op_kind, dedup_key, sync_root_id, label, payload_json,
                        status, attempts, not_before, last_error, created_at, updated_at
                 FROM pending_operations WHERE id = ?1;",
                [id],
                |row| Ok(row_to_pending_operation(row)),
            )
            .optional()?
            .transpose()?;
        let Some(op) = existing else {
            tx.commit()?;
            return Ok(false);
        };
        let eff_priority = new_priority.unwrap_or(op.priority);
        let now = format_utc(Utc::now());
        tx.execute("DELETE FROM pending_operations WHERE id = ?1;", [id])?;
        if !op.dedup_key.is_empty() {
            // If a duplicate queued row was enqueued while `op` was running, coalesce cleanly.
            tx.execute(
                "DELETE FROM pending_operations
                 WHERE dedup_key = ?1 AND status IN ('queued', 'preempted');",
                [&op.dedup_key],
            )?;
        }
        tx.execute(
            "INSERT INTO pending_operations (
                priority, op_kind, dedup_key, sync_root_id, label, payload_json,
                status, attempts, not_before, last_error, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'queued', 0, NULL, NULL, ?7, ?8);",
            params![
                eff_priority,
                op.op_kind,
                op.dedup_key,
                op.sync_root_id,
                op.label,
                op.payload_json,
                op.created_at,
                now,
            ],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Persists the daemon's most recent sync-activity timestamp in SQLite `meta` so restarts
    /// during multi-day backups never revert `last_sync_at` to `null`.
    pub fn set_persisted_last_sync_at(&self, rfc3339_utc: &str) -> Result<(), DbError> {
        self.set_meta("last_sync_at", rfc3339_utc)
    }

    /// Loads the persisted `last_sync_at` timestamp from SQLite `meta`, falling back to the
    /// latest `sync_roots.last_full_scan_at` on pre-upgrade databases, normalized to whole-second
    /// RFC3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
    pub fn load_persisted_last_sync_at(&self) -> Result<Option<String>, DbError> {
        let normalize = |raw: String| -> String {
            DateTime::parse_from_rfc3339(raw.trim())
                .map(|dt| {
                    dt.with_timezone(&Utc)
                        .to_rfc3339_opts(SecondsFormat::Secs, true)
                })
                .unwrap_or(raw)
        };
        if let Some(ts) = self.get_meta("last_sync_at")? {
            if !ts.trim().is_empty() {
                return Ok(Some(normalize(ts)));
            }
        }
        let conn = self.lock_read_conn();
        let fallback: Option<String> = conn
            .query_row(
                "SELECT MAX(last_full_scan_at) FROM sync_roots WHERE last_full_scan_at IS NOT NULL;",
                [],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        Ok(fallback.filter(|s| !s.trim().is_empty()).map(normalize))
    }

    /// Atomically claims the highest-priority runnable pending operation (`priority <= max_priority`
    /// and `not_before <= now`), preferring previously preempted work within the same priority tier.
    pub fn claim_next_pending_operation(
        &self,
        max_priority: i32,
        now: DateTime<Utc>,
    ) -> Result<Option<PendingOperation>, DbError> {
        self.claim_next_pending_operation_in_priority_range(i32::MIN, max_priority, now)
    }

    /// Atomically claims the highest-priority runnable pending operation inside
    /// `min_priority..=max_priority` (`not_before <= now`), preferring previously preempted work
    /// within the same priority tier. Used by weighted fair backup scheduling to grant a bounded
    /// lower-priority time-slice without mutating stored priorities in SQLite.
    ///
    /// No wait is ever set longer than [`LONGEST_OPERATION_WAIT_SECS`], so a later `not_before`
    /// only means that the clock was put back since; such an operation is runnable.
    pub fn claim_next_pending_operation_in_priority_range(
        &self,
        min_priority: i32,
        max_priority: i32,
        now: DateTime<Utc>,
    ) -> Result<Option<PendingOperation>, DbError> {
        if !self.may_have(TableHint::PendingOperations) {
            return Ok(None);
        }
        let mut conn = self.lock_conn();
        let claimed = {
            let tx = conn.transaction()?;
            let now_str = format_utc(now);
            let longest_wait_end =
                format_utc(now + chrono::Duration::seconds(LONGEST_OPERATION_WAIT_SECS));

            let next_id: Option<i64> = tx
                .query_row(
                    "SELECT id FROM pending_operations
                     WHERE priority >= ?1
                       AND priority <= ?2
                       AND status IN ('queued', 'preempted')
                       AND (not_before IS NULL OR not_before <= ?3 OR not_before > ?4)
                     ORDER BY priority ASC,
                              CASE status WHEN 'preempted' THEN 0 ELSE 1 END ASC,
                              id ASC
                     LIMIT 1;",
                    params![min_priority, max_priority, now_str, longest_wait_end],
                    |r| r.get(0),
                )
                .optional()?;

            if let Some(id) = next_id {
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
                Some(row)
            } else {
                tx.commit()?;
                None
            }
        };
        if claimed.is_none() {
            self.refresh_pending_operations_hint_under_writer_lock(&conn);
        }
        Ok(claimed)
    }

    /// Marks an active operation as `preempted` (reverting its attempt counter since cooperative
    /// preemption is not a failure) so it resumes automatically once higher-priority work finishes.
    pub fn mark_pending_operation_preempted(&self, id: i64) -> Result<(), DbError> {
        if !self.may_have(TableHint::PendingOperations) {
            return Ok(());
        }
        let conn = self.lock_conn();
        let _hint = self.hint(TableHint::PendingOperations).begin_write_guard();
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
        let _hint = self.hint(TableHint::PendingOperations).begin_write_guard();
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

    /// Ends the wait of every operation that failed earlier, because what stopped them is over.
    /// Returns how many there were.
    pub fn end_waits_of_pending_operations(&self) -> Result<usize, DbError> {
        if !self.may_have(TableHint::PendingOperations) {
            return Ok(0);
        }
        Ok(self.lock_conn().execute(
            "UPDATE pending_operations SET not_before = NULL, updated_at = ?1
             WHERE status = 'queued' AND not_before IS NOT NULL;",
            [format_utc(Utc::now())],
        )?)
    }

    /// Removes a completed (or permanently terminated) operation from `pending_operations` so the
    /// table stays at zero rows whenever the daemon is idle.
    pub fn complete_pending_operation(&self, id: i64) -> Result<bool, DbError> {
        if !self.may_have(TableHint::PendingOperations) {
            return Ok(false);
        }
        let conn = self.lock_conn();
        let n = conn.execute("DELETE FROM pending_operations WHERE id = ?1;", [id])?;
        if n > 0 {
            self.refresh_pending_operations_hint_under_writer_lock(&conn);
        }
        Ok(n > 0)
    }

    /// Removes non-running queued/preempted background operations targeting a removed sync root.
    pub fn delete_pending_background_operations_for_root(
        &self,
        sync_root_id: i64,
    ) -> Result<usize, DbError> {
        if !self.may_have(TableHint::PendingOperations) {
            return Ok(0);
        }
        let conn = self.lock_conn();
        let n = conn.execute(
            "DELETE FROM pending_operations
             WHERE sync_root_id = ?1
               AND priority > ?2
               AND status IN ('queued', 'preempted');",
            params![sync_root_id, OP_PRIORITY_INTERACTIVE],
        )?;
        if n > 0 {
            self.refresh_pending_operations_hint_under_writer_lock(&conn);
        }
        Ok(n)
    }

    /// Returns up to `limit` pending operations ordered by priority and scheduling order.
    pub fn list_pending_operations(&self, limit: usize) -> Result<Vec<PendingOperation>, DbError> {
        if limit == 0 || !self.may_have(TableHint::PendingOperations) {
            return Ok(Vec::new());
        }
        let token = self.hint(TableHint::PendingOperations).begin_read();
        let conn = self.lock_read_conn();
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
        if out.is_empty() {
            self.hint(TableHint::PendingOperations)
                .clear_if_unchanged(token);
        }
        Ok(out)
    }

    /// Counts all currently queued/preempted operations (excluding any single `running` row).
    pub fn count_queued_pending_operations(&self) -> Result<usize, DbError> {
        if !self.may_have(TableHint::PendingOperations) {
            return Ok(0);
        }
        let token = self.hint(TableHint::PendingOperations).begin_read();
        let conn = self.lock_read_conn();
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM pending_operations WHERE status IN ('queued', 'preempted');",
            [],
            |r| r.get(0),
        )?;
        if n == 0 {
            let any_row: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pending_operations LIMIT 1);",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(true);
            if !any_row {
                self.hint(TableHint::PendingOperations)
                    .clear_if_unchanged(token);
            }
        }
        Ok(n.max(0) as usize)
    }

    /// Returns `true` if any `queued`/`preempted` operation exists with `priority <= max_priority`.
    pub fn has_pending_operation_with_priority_lte(
        &self,
        max_priority: i32,
    ) -> Result<bool, DbError> {
        if !self.may_have(TableHint::PendingOperations) {
            return Ok(false);
        }
        let token = self.hint(TableHint::PendingOperations).begin_read();
        let conn = self.lock_read_conn();
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM pending_operations
                 WHERE priority <= ?1 AND status IN ('queued', 'preempted')
                 LIMIT 1;",
                [max_priority],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_none() {
            let any_row: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pending_operations LIMIT 1);",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(true);
            if !any_row {
                self.hint(TableHint::PendingOperations)
                    .clear_if_unchanged(token);
            }
        }
        Ok(exists.is_some())
    }

    /// Returns the earliest `not_before` timestamp among deferred operations (`priority <= max_priority`)
    /// so the coordinator sleeps precisely until the next retry is due.
    pub fn next_pending_operation_not_before(
        &self,
        max_priority: i32,
    ) -> Result<Option<String>, DbError> {
        if !self.may_have(TableHint::PendingOperations) {
            return Ok(None);
        }
        let token = self.hint(TableHint::PendingOperations).begin_read();
        let conn = self.lock_read_conn();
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
        if next.is_none() {
            let any_row: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pending_operations LIMIT 1);",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(true);
            if !any_row {
                self.hint(TableHint::PendingOperations)
                    .clear_if_unchanged(token);
            }
        }
        Ok(next)
    }

    pub(super) fn refresh_pending_operations_hint_under_writer_lock(&self, conn: &Connection) {
        let token = self.hint(TableHint::PendingOperations).begin_read();
        let any_left: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pending_operations LIMIT 1);",
                [],
                |r| r.get(0),
            )
            .unwrap_or(true);
        if !any_left {
            self.hint(TableHint::PendingOperations)
                .clear_if_unchanged(token);
        }
    }

    /// Returns `(sync_root_id, pending_rel_paths)` for any enabled disk root that has `tracked_items`
    /// left in `pending_upload` or `pending_download` state (for crash-safe startup resume).
    pub fn list_roots_with_pending_tracked_items(
        &self,
        max_paths_per_root: usize,
    ) -> Result<Vec<(i64, Vec<String>)>, DbError> {
        let conn = self.lock_read_conn();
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

/// Computes the tightest exclusive UTF-8 upper bound for `prefix` under SQLite's `BINARY`
/// collation (`s.starts_with(prefix) <==> prefix <= s && s < upper`). Returns `None` when
/// `prefix` is empty or consists solely of `'\u{10FFFF}'` scalar values.
pub(super) fn utf8_prefix_upper_bound(prefix: &str) -> Option<String> {
    for (byte_idx, ch) in prefix.char_indices().rev() {
        let code = ch as u32;
        if code == 0x10_FFFF {
            continue;
        }
        let next_code = if code == 0xD7FF { 0xE000 } else { code + 1 };
        if let Some(next_ch) = char::from_u32(next_code) {
            let mut upper = String::with_capacity(byte_idx + next_ch.len_utf8());
            upper.push_str(&prefix[..byte_idx]);
            upper.push(next_ch);
            return Some(upper);
        }
    }
    None
}

const EVENT_STREAM_READ_AT: &str = "event_stream_read_at";

pub fn format_utc(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Micros, true)
}

pub(super) fn get_sync_root_conn(conn: &Connection, id: i64) -> Result<Option<SyncRoot>, DbError> {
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

pub(super) fn row_to_sync_root(row: &rusqlite::Row<'_>) -> Result<SyncRoot, DbError> {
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

#[cfg(test)]
mod tests;
