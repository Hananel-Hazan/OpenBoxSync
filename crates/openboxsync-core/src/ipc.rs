pub use crate::adopt::{AdoptionJobKind, AdoptionJobPhase, AdoptionJobProgress};
use crate::adopt::{AdoptionPlan, AdoptionPreview, AdoptionReport, AdoptionScanOptions};
pub use crate::alerts::{
    AlertEmailConfigureRequest, AlertEmailStatusDto, AlertEmailSummaryDto, AlertIncidentDto,
    BackupStatusReport, WeeklyReportSchedule,
};
pub use crate::box_api::BoxApiTelemetrySnapshot;
use crate::db::{
    ActivityEntry, BackupDeletePolicy, ExclusionRule, NoisyFolderCandidate, RootScanPriority,
    SyncMode, TrackedIgnorePreview, TransferDirection,
};
pub use crate::db::{
    ActivityHistoryFilter, ActivityHistoryItemDto, ActivityHistorySnapshotDto,
    ActivityHistorySource, AppConfigSnapshot, ConfigImportDryRunReport, ConfigImportIssueSeverity,
    ConfigImportRootAction, ConfigImportRootPlan, ConfigImportValidationIssue, RetryableItemTarget,
};
pub use crate::diagnostics::{DiagnosticBundleOptions, DiagnosticBundleReport};
pub use crate::disk_health::{
    DiskBusKind, DiskHealthEntryDto, DiskHealthReason, DiskHealthSnapshotDto, DiskHealthState,
    DiskHealthSummaryDto,
};
use crate::ignore::{GlobalIgnoreRule, IgnorePathEvaluation, IgnorePresetId, IgnoreProfileBundle};
pub use crate::offline_ops::{
    apply_offline_ignore_mutation, build_ignore_rules_snapshot, circuit_breaker_meta_key,
    clear_circuit_breaker_report, clear_circuit_breaker_report_for_root,
    clear_stale_circuit_breaker_report, clear_stale_circuit_breaker_reports,
    collect_active_and_recent_transfers, collect_undismissed_move_rejections,
    dismiss_move_rejection, evaluate_all_persisted_circuit_breakers, evaluate_ignore_path_test,
    evaluate_persisted_circuit_breaker, evaluate_persisted_circuit_breaker_report,
    find_move_rejection_by_activity_id, is_move_rejection_activity_entry,
    load_circuit_breaker_report, load_circuit_breaker_report_for_root,
    load_circuit_breaker_reports, save_circuit_breaker_report, CircuitBreakerFolderSummary,
    CircuitBreakerReport, CircuitBreakerValidity, MoveRejectionNotice,
    META_CIRCUIT_BREAKER_REPORT_JSON, META_CIRCUIT_BREAKER_REPORT_PREFIX,
    META_DISMISSED_MOVE_REJECTION_IDS, META_DISMISSED_MOVE_REJECTION_WATERMARK,
};
pub use crate::pacing::{
    AdaptivePacingPolicy, BandwidthScheduleRule, PacingConditionAction, ScheduleDays,
    SystemPacingEnvironment,
};
use crate::platform::{
    connect_ipc_stream, probe_ipc_endpoint_alive, split_ipc_client_stream, AdvisoryFileLock,
};
use crate::queue::QueueMetricsSnapshot;
use crate::reconciler::{ConflictResolutionChoice, DeselectDirtyPolicy};
pub use crate::sharing::{
    BoxShareCapabilities, ResolvedBoxLinkItem, ResolvedBoxWebItem, SharedLinkAccess,
};
use crate::startup::{AuthHealth, RecoveryIssue};
pub use crate::updater::{ReleaseInfo, UpdateStatusDto};
use serde::{Deserialize, Serialize};
use std::io;
use std::path::Path;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

pub const MAX_IPC_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_BADGE_QUERY_PATHS: usize = 2048;
pub const XATTR_OPENBOXSYNC_STATUS: &str = "user.openboxsync.status";
pub const XATTR_OPENBOXSYNC_PIN: &str = "user.openboxsync.pin";
pub const UI_INSTANCE_LOCK_FILENAME: &str = "ui-instance.lock";
pub const UI_ACTIVATE_FILENAME: &str = "ui-activate.json";
/// How long to wait for the answer to a question.
const READ_TIMEOUT: Duration = Duration::from_secs(30);
/// How long to wait for the end of some work, like comparing a large folder with Box.
const WORK_TIMEOUT: Duration = Duration::from_secs(600);
const SOCKET_PING_TIMEOUT: Duration = Duration::from_millis(250);

/// Cross-process window focus and lifecycle handoff payload written to `<state_root>/ui-activate.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiActivationSignal {
    pub tab: Option<String>,
    pub open_adopt: bool,
    pub open_cloud_here: bool,
    pub target_path: Option<String>,
    #[serde(default)]
    pub quit_for_upgrade: bool,
    #[serde(default)]
    pub relaunch_appimage_path: Option<String>,
}

/// Returns `true` when an active `openboxsync-ui` process holds `<state_root>/ui-instance.lock`.
pub fn is_ui_instance_running(state_root: &Path) -> bool {
    let lock_path = state_root.join(UI_INSTANCE_LOCK_FILENAME);
    if !lock_path.exists() {
        return false;
    }
    matches!(
        AdvisoryFileLock::try_acquire_exclusive(&lock_path),
        Ok(None)
    )
}

/// Atomically delivers a [`UiActivationSignal`] to any running `openboxsync-ui` instance in `state_root`.
pub fn send_ui_activation_signal(state_root: &Path, sig: &UiActivationSignal) -> io::Result<()> {
    static ACTIVATE_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let json_bytes =
        serde_json::to_vec(sig).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let seq = ACTIVATE_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_path = state_root.join(format!(
        "{UI_ACTIVATE_FILENAME}.tmp.{}.{seq}",
        std::process::id()
    ));
    let dst_path = state_root.join(UI_ACTIVATE_FILENAME);
    std::fs::write(&tmp_path, &json_bytes)?;
    if let Err(err) = std::fs::rename(&tmp_path, &dst_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("daemon socket not available at {path}: {source}")]
    Connect {
        path: String,
        #[source]
        source: io::Error,
    },

    #[error("IPC I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("IPC JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("IPC response exceeded {MAX_IPC_MESSAGE_BYTES} bytes")]
    MessageTooLarge,

    #[error("daemon closed IPC connection without responding")]
    UnexpectedEof,

    #[error("OpenBoxSync did not answer in time")]
    Timeout,

    #[error("OpenBoxSync is still working on this and goes on with it in the background")]
    StillWorking,
}

impl IpcError {
    pub fn is_timeout(&self) -> bool {
        matches!(self, Self::Timeout | Self::StillWorking)
            || matches!(self, Self::Io(e) if e.kind() == io::ErrorKind::TimedOut)
    }

    pub fn is_daemon_unreachable(&self) -> bool {
        matches!(self, Self::Connect { .. })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonPhase {
    Starting,
    NeedsFirstRunSetup,
    Idle,
    Syncing,
    Paused,
    WaitingForDrive,
    PausedNeedsRecovery,
    AuthRequired,
    Error,
}

impl DaemonPhase {
    pub fn label(self) -> &'static str {
        match self {
            Self::Starting => "Starting",
            Self::NeedsFirstRunSetup => "Setup Required",
            Self::Idle => "Idle",
            Self::Syncing => "Syncing",
            Self::Paused => "Paused",
            Self::WaitingForDrive => "Waiting for Drive",
            Self::PausedNeedsRecovery => "Recovery Needed",
            Self::AuthRequired => "Re-auth Required",
            Self::Error => "Error",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueMetricsDto {
    pub fast_in_flight: usize,
    pub heavy_in_flight: usize,
    pub fast_completed: usize,
    pub heavy_completed: usize,
    pub fast_failed: usize,
    pub heavy_failed: usize,
    pub paused: bool,
}

impl From<QueueMetricsSnapshot> for QueueMetricsDto {
    fn from(m: QueueMetricsSnapshot) -> Self {
        Self {
            fast_in_flight: m.fast_in_flight,
            heavy_in_flight: m.heavy_in_flight,
            fast_completed: m.fast_completed,
            heavy_completed: m.heavy_completed,
            fast_failed: m.fast_failed,
            heavy_failed: m.heavy_failed,
            paused: m.paused,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootStatusSummary {
    pub id: i64,
    pub box_folder_id: String,
    pub name: String,
    pub sync_mode: SyncMode,
    pub effective_path: String,
    pub enabled: bool,
    pub watched_by_inotify: bool,
    pub tracked_items: i64,
    pub last_full_scan_at: Option<String>,
    /// Configured background scan priority (`high`, `normal`, `low`).
    #[serde(default)]
    pub scan_priority: crate::db::RootScanPriority,
    /// Configured `BackupUploadOnly` deletion guard policy (`mirror`, `smart:2000:5%`,
    /// `keep-on-box`, `limit:<N>`, `unlimited`), or `None` for non-backup roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_delete_policy: Option<String>,
    /// Configured `BackupUploadOnly` oversized-file policy (`skip` or `split` / `split:<bytes>`),
    /// or `None` for non-backup roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oversized_file_policy: Option<String>,
    /// Configured `BackupUploadOnly` Box-incompatible filename policy (`skip` or `safe_map`),
    /// or `None` for non-backup roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incompatible_name_policy: Option<String>,
    /// Active incremental backup scan checkpoint progress (if a multi-slice scan is in progress).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_progress: Option<crate::reconciler::BackupCheckpointProgress>,
    /// Selective-sync excluded relative paths on this root (excluding active carved-out
    /// `OnlineOnly` child roots so only user/adoption exclusions are shown).
    #[serde(default)]
    pub excluded_rel_paths: Vec<String>,
    /// Selective-sync excluded Box item IDs on this root (excluding active separate sync roots).
    #[serde(default)]
    pub excluded_box_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictSummary {
    pub box_id: String,
    pub sync_root_id: i64,
    pub rel_path: String,
    pub size: i64,
    pub etag: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveTransferSummary {
    pub sync_root_id: i64,
    pub direction: TransferDirection,
    pub rel_path: String,
    #[serde(default)]
    pub local_dir_path: Option<String>,
    pub total_bytes: u64,
    pub completed_bytes: u64,
    pub completed_parts: usize,
    pub total_parts: usize,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecentTransferSummary {
    pub direction: TransferDirection,
    pub rel_path: String,
    #[serde(default)]
    pub local_dir_path: Option<String>,
    #[serde(default)]
    pub size_bytes: Option<u64>,
    pub completed_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonOperationSummary {
    pub id: i64,
    pub op_kind: String,
    pub priority: i32,
    pub label: String,
    pub status: String,
    #[serde(default)]
    pub detail: Option<String>,
    #[serde(default)]
    pub completed: Option<usize>,
    #[serde(default)]
    pub total: Option<usize>,
    #[serde(default)]
    pub attempts: i64,
    #[serde(default)]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationMode {
    /// Show errors, safety alerts, updates, and explicit user-requested `--notify` confirmations,
    /// while keeping routine background file opens quiet.
    #[default]
    ImportantOnly,
    /// Also show a single replaceable, auto-dismissing transient popup when a slow uncached
    /// Online-Only download is in progress.
    SlowDownloadsProgress,
    /// Suppress routine and normal popups in favor of the system tray / UI status (critical safety
    /// stops remain visible).
    QuietTrayOnly,
}

impl NotificationMode {
    pub const ALL: [Self; 3] = [
        Self::ImportantOnly,
        Self::SlowDownloadsProgress,
        Self::QuietTrayOnly,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ImportantOnly => "important_only",
            Self::SlowDownloadsProgress => "slow_downloads_progress",
            Self::QuietTrayOnly => "quiet_tray_only",
        }
    }

    pub fn parse_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "slow_downloads" | "slow_downloads_progress" | "minimal_progress" => {
                Self::SlowDownloadsProgress
            }
            "quiet" | "quiet_tray_only" | "tray_only" => Self::QuietTrayOnly,
            _ => Self::ImportantOnly,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::ImportantOnly => "Errors & Important Alerts Only (Recommended)",
            Self::SlowDownloadsProgress => "Minimal Single-Popup Progress for Slow Downloads",
            Self::QuietTrayOnly => "Quiet (Tray Only)",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::ImportantOnly => {
                "Shows sync errors, conflicts, read-only warnings, updates, and right-click action confirmations. Keeps normal file opens silent."
            }
            Self::SlowDownloadsProgress => {
                "Shows one auto-dismissing progress card when opening a slow uncached Online-Only file (> 1.8s), plus important alerts."
            }
            Self::QuietTrayOnly => {
                "Silences desktop popups in favor of the system tray icon (critical safety stops always remain visible)."
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsyncPathResultDto {
    pub path: String,
    pub sync_root_id: i64,
    pub rel_path: String,
    pub removed_entire_root: bool,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsyncedRemoteFolderEntryDto {
    pub box_id: String,
    pub name: String,
    pub rel_path_in_root: String,
    #[serde(default)]
    pub modified_at: Option<String>,
    pub web_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsyncedRemoteFoldersDto {
    pub target_dir: String,
    pub sync_root_id: i64,
    pub root_name: String,
    pub sync_mode: SyncMode,
    pub box_folder_id: String,
    pub rel_path: String,
    pub unsynced_folders: Vec<UnsyncedRemoteFolderEntryDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferSettingsDto {
    /// Configured base maximum upload rate in KiB/s (`0` = unlimited).
    pub max_upload_kbps: u64,
    /// Configured base maximum download rate in KiB/s (`0` = unlimited).
    pub max_download_kbps: u64,
    /// Periodic scan interval in seconds for `LowFreqClone` and `BackupUploadOnly` roots.
    pub low_freq_scan_interval_secs: u64,
    /// Configured bandwidth schedules, metered-network, and laptop battery pacing policy.
    #[serde(default)]
    pub pacing: AdaptivePacingPolicy,
    /// Currently active upload cap in KiB/s (`0` = unlimited) after applying schedule/metered/battery rules.
    #[serde(default)]
    pub effective_upload_kbps: u64,
    /// Currently active download cap in KiB/s (`0` = unlimited) after applying schedule/metered/battery rules.
    #[serde(default)]
    pub effective_download_kbps: u64,
    /// `true` when background syncing is currently auto-paused by a schedule, metered network, or low battery.
    #[serde(default)]
    pub pacing_auto_paused: bool,
    /// Human-readable description of any currently active schedule, metered-network, or battery rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pacing_active_reason: Option<String>,
    /// Latest OS metered-network and battery probe reading.
    #[serde(default)]
    pub environment: SystemPacingEnvironment,
}

impl TransferSettingsDto {
    /// Builds a [`TransferSettingsDto`] offline from persisted [`crate::db::TransferRuntimeSettings`]
    /// using local wall-clock time and default/unprobed environment (or supplied environment).
    pub fn from_runtime_with_env(
        rt: &crate::db::TransferRuntimeSettings,
        env: SystemPacingEnvironment,
    ) -> Self {
        let (weekday, minute, _) = crate::pacing::current_local_clock_minute();
        let dec = crate::pacing::evaluate_effective_pacing(
            rt.max_upload_kbps,
            rt.max_download_kbps,
            &rt.pacing,
            env,
            weekday,
            minute,
        );
        Self {
            max_upload_kbps: rt.max_upload_kbps,
            max_download_kbps: rt.max_download_kbps,
            low_freq_scan_interval_secs: rt.low_freq_scan_interval_secs,
            pacing: rt.pacing.clone(),
            effective_upload_kbps: dec.effective_upload_kbps,
            effective_download_kbps: dec.effective_download_kbps,
            pacing_auto_paused: dec.auto_pause,
            pacing_active_reason: dec.active_reason,
            environment: env,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub pid: u32,
    #[serde(default)]
    pub version: Option<String>,
    pub uptime_secs: u64,
    pub state_root: String,
    pub phase: DaemonPhase,
    pub paused: bool,
    #[serde(default)]
    pub headless_mode: bool,
    #[serde(default)]
    pub system_mode: bool,
    pub autostart_enabled: bool,
    #[serde(default)]
    pub desktop_shortcut_enabled: bool,
    #[serde(default)]
    pub badges_enabled: bool,
    #[serde(default)]
    pub notification_mode: NotificationMode,
    #[serde(default)]
    pub default_shared_link_access: SharedLinkAccess,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_shared_link_access_levels: Vec<SharedLinkAccess>,
    pub auth_configured: bool,
    pub auth_health: AuthHealth,
    pub watched_roots_count: usize,
    pub roots: Vec<RootStatusSummary>,
    pub queue: QueueMetricsDto,
    #[serde(default)]
    pub active_transfers: Vec<ActiveTransferSummary>,
    #[serde(default)]
    pub recent_transfers: Vec<RecentTransferSummary>,
    #[serde(default)]
    pub active_operation: Option<DaemonOperationSummary>,
    #[serde(default)]
    pub queued_operations: Vec<DaemonOperationSummary>,
    #[serde(default)]
    pub queued_operations_total: usize,
    pub pending_conflicts: usize,
    #[serde(default)]
    pub rejected_uploads_count: usize,
    #[serde(default)]
    pub warnings: Vec<String>,
    pub recovery_issues: Vec<RecoveryIssue>,
    /// Folders that wait, mostly for their drive, while the others are synced.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub waiting_folders: Vec<RecoveryIssue>,
    #[serde(default)]
    pub circuit_breaker: Option<CircuitBreakerReport>,
    /// All currently safety-paused roots (populated alongside `circuit_breaker` so multi-root
    /// deployments surface every paused folder while unrelated sibling folders keep syncing).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub circuit_breakers: Vec<CircuitBreakerReport>,
    #[serde(default)]
    pub move_rejections: Vec<MoveRejectionNotice>,
    #[serde(default)]
    pub update_status: Option<UpdateStatusDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_settings: Option<TransferSettingsDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_telemetry: Option<BoxApiTelemetrySnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_email: Option<AlertEmailSummaryDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_health: Option<DiskHealthSummaryDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_upload_size_bytes: Option<u64>,
    pub last_sync_at: Option<String>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxFolderItemDto {
    pub id: String,
    pub name: String,
    pub item_type: String,
    pub size: Option<i64>,
    pub modified_at: Option<String>,
    pub selected_root_id: Option<i64>,
    pub sync_mode: Option<SyncMode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxFolderListing {
    pub folder_id: String,
    pub entries: Vec<BoxFolderItemDto>,
    pub next_marker: Option<String>,
    pub total_count: Option<u64>,
}

/// Summary of the user's default shared-link access preference and cached Box policy capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareSettingsDto {
    pub default_shared_link_access: SharedLinkAccess,
    #[serde(default)]
    pub cached_allowed_access_levels: Vec<SharedLinkAccess>,
    #[serde(default)]
    pub probed_roots: usize,
}

/// Resolved or created Box shared links returned by `CopyBoxLinks` / `CopyBoxItemLink`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxLinksResultDto {
    pub items: Vec<ResolvedBoxLinkItem>,
    #[serde(default)]
    pub truncated_from: Option<usize>,
}

/// Resolved Box web application URLs returned by `ResolveBoxWebUrls`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxWebUrlsResultDto {
    pub items: Vec<ResolvedBoxWebItem>,
    #[serde(default)]
    pub truncated_from: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictResolutionDto {
    KeepLocal,
    KeepBox,
    KeepBoth,
}

impl From<ConflictResolutionDto> for ConflictResolutionChoice {
    fn from(value: ConflictResolutionDto) -> Self {
        match value {
            ConflictResolutionDto::KeepLocal => Self::KeepLocal,
            ConflictResolutionDto::KeepBox => Self::KeepBox,
            ConflictResolutionDto::KeepBoth => Self::KeepBoth,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeselectDirtyPolicyDto {
    AbortIfDirty,
    UploadDirtyThenRemove,
    DiscardLocalEdits,
}

impl From<DeselectDirtyPolicyDto> for DeselectDirtyPolicy {
    fn from(value: DeselectDirtyPolicyDto) -> Self {
        match value {
            DeselectDirtyPolicyDto::AbortIfDirty => Self::AbortIfDirty,
            DeselectDirtyPolicyDto::UploadDirtyThenRemove => Self::UploadDirtyThenRemove,
            DeselectDirtyPolicyDto::DiscardLocalEdits => Self::DiscardLocalEdits,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RecoveryAction {
    AcceptNewMachineId,
    RelinkRoot {
        root_id: i64,
        new_path: String,
    },
    RecreateRootMarker {
        root_id: i64,
    },
    DisableRoot {
        root_id: i64,
    },
    Revalidate,
    ClearCircuitBreakerAndResume,
    /// Explicitly approves the currently paused bulk deletion batch for `sync_root_id`, running a
    /// single authorized reconciliation pass that propagates those deletes to Box Trash while
    /// keeping the normal 50-file safety limit active for all subsequent syncs.
    ApproveCircuitBreakerDeletes {
        sync_root_id: i64,
    },
    /// Re-downloads the missing files from Box back onto this computer without deleting anything
    /// on Box, then resumes normal syncing.
    RestoreCircuitBreakerFiles {
        sync_root_id: i64,
    },
    /// Adds local selective-sync exclusion rules for the topmost missing folders/files so they
    /// stay safe on Box and stop triggering deletion checks locally, then resumes syncing.
    SkipCircuitBreakerPaths {
        sync_root_id: i64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemCheckInfo {
    pub state_root: String,
    pub real_user_home: String,
    pub default_sync_root: String,
    pub machine_id: String,
    pub inotify_max_user_watches: Option<u64>,
    pub is_portable_appimage: bool,
    pub appimage_path: Option<String>,
    #[serde(default)]
    pub tray_watcher_available: bool,
    #[serde(default)]
    pub fuse_available: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathBadgeStatus {
    Syncing,
    Error,
    PartialOffline,
    Offline,
    OnlineOnly,
    Ignored,
    Untracked,
}

impl PathBadgeStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Syncing => "syncing",
            Self::Error => "error",
            Self::PartialOffline => "partial_offline",
            Self::Offline => "offline",
            Self::OnlineOnly => "online_only",
            Self::Ignored => "ignored",
            Self::Untracked => "untracked",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "syncing" => Some(Self::Syncing),
            "error" => Some(Self::Error),
            "partial_offline" => Some(Self::PartialOffline),
            "offline" => Some(Self::Offline),
            "online_only" => Some(Self::OnlineOnly),
            "ignored" => Some(Self::Ignored),
            "untracked" => Some(Self::Untracked),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Syncing => "Syncing",
            Self::Error => "Error",
            Self::PartialOffline => "Partial Offline",
            Self::Offline => "Offline",
            Self::OnlineOnly => "Online-Only",
            Self::Ignored => "Ignored",
            Self::Untracked => "Untracked",
        }
    }

    /// Rolls up child file/subfolder statuses into a parent directory status enforcing strict
    /// precedence: `Syncing` > `Error` > `PartialOffline` / `Offline` > `OnlineOnly`.
    pub fn combine_children<I>(children: I, folder_pinned: bool) -> Self
    where
        I: IntoIterator<Item = Self>,
    {
        let mut count = 0usize;
        let mut has_syncing = false;
        let mut has_error = false;
        let mut has_partial = false;
        let mut has_offline = false;
        let mut has_online_only = false;

        for st in children {
            match st {
                Self::Ignored | Self::Untracked => continue,
                Self::Syncing => has_syncing = true,
                Self::Error => has_error = true,
                Self::PartialOffline => has_partial = true,
                Self::Offline => has_offline = true,
                Self::OnlineOnly => has_online_only = true,
            }
            count += 1;
        }

        if has_syncing {
            Self::Syncing
        } else if has_error {
            Self::Error
        } else if count == 0 {
            if folder_pinned {
                Self::Offline
            } else {
                Self::OnlineOnly
            }
        } else if has_partial || (has_offline && has_online_only) {
            Self::PartialOffline
        } else if has_offline {
            Self::Offline
        } else {
            Self::OnlineOnly
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathBadgeEntry {
    pub path: String,
    pub status: PathBadgeStatus,
    pub pinned: bool,
    pub sync_mode: Option<SyncMode>,
    pub sync_root_id: Option<i64>,
    pub is_dir: bool,
    #[serde(default)]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HydrationStatusDto {
    pub cache_dir: String,
    pub default_cache_dir: String,
    pub is_default_cache_dir: bool,
    pub max_cache_bytes: u64,
    pub idle_evict_secs: u64,
    pub thumbnailer_guard_bytes: u64,
    pub clean_block_count: usize,
    pub clean_cache_bytes: u64,
    pub active_read_blocks: usize,
    pub dirty_file_count: usize,
    pub dirty_locked_bytes: u64,
    pub pinned_file_count: usize,
    pub pinned_bytes: u64,
    pub mounted_online_only_roots: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsSettingsDto {
    pub enabled: bool,
    pub effective_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_output_path: Option<String>,
    pub file_exists: bool,
    pub heartbeat_interval_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BadgeIntegrationTargetDto {
    pub id: String,
    pub label: String,
    pub installed: bool,
    #[serde(default)]
    pub detected: bool,
    #[serde(default)]
    pub ready: bool,
    pub paths: Vec<String>,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BadgesStatusDto {
    pub enabled: bool,
    pub real_user_home: String,
    pub socket_path: String,
    pub dolphin_plugin_binary_installed: bool,
    pub targets: Vec<BadgeIntegrationTargetDto>,
}

fn default_advisor_limit() -> usize {
    20
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IgnorePresetDto {
    pub id: IgnorePresetId,
    pub label: String,
    pub description: String,
    pub patterns: Vec<String>,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootIgnoreRulesDto {
    pub root_id: i64,
    pub root_name: String,
    pub effective_path: String,
    pub sync_mode: SyncMode,
    pub glob_rules: Vec<ExclusionRule>,
    pub has_root_boxignore: bool,
    #[serde(default)]
    pub root_boxignore_content: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IgnoreProfileBundleDto {
    pub id: IgnoreProfileBundle,
    pub label: String,
    pub description: String,
    pub presets: Vec<IgnorePresetId>,
    pub all_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IgnoreRulesSnapshotDto {
    pub presets: Vec<IgnorePresetDto>,
    #[serde(default)]
    pub profile_bundles: Vec<IgnoreProfileBundleDto>,
    pub global_rules: Vec<GlobalIgnoreRule>,
    pub per_root_rules: Vec<RootIgnoreRulesDto>,
    pub protected_builtin_patterns: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum IgnoreRuleMutation {
    SetPreset {
        preset: IgnorePresetId,
        enabled: bool,
    },
    ApplyProfileBundle {
        bundle: IgnoreProfileBundle,
    },
    AddGlobalRule {
        pattern: String,
    },
    RemoveGlobalRule {
        id_or_pattern: String,
    },
    ReplaceGlobalRules {
        patterns: Vec<String>,
    },
    AddRootRule {
        root_id: i64,
        pattern: String,
    },
    RemoveRootRule {
        root_id: i64,
        id_or_pattern: String,
    },
    SaveRootBoxignore {
        root_id: i64,
        content: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IgnoreRulesUpdateResultDto {
    pub snapshot: IgnoreRulesSnapshotDto,
    pub untracked_files: usize,
    pub untracked_folders: usize,
    pub untracked_bytes: u64,
    pub unwatched_dirs: usize,
    pub queued_rescans: usize,
    pub message: String,
    #[serde(default)]
    pub status: Option<DaemonStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IgnorePathTestResultDto {
    pub sample_path: String,
    pub is_dir: bool,
    #[serde(default)]
    pub root_id: Option<i64>,
    #[serde(default)]
    pub root_name: Option<String>,
    pub current: IgnorePathEvaluation,
    #[serde(default)]
    pub draft_pattern: Option<String>,
    #[serde(default)]
    pub draft_evaluation: Option<IgnorePathEvaluation>,
    #[serde(default)]
    pub draft_tracked_preview: Option<TrackedIgnorePreview>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoisyFolderAdvisorDto {
    #[serde(default)]
    pub target_root_id: Option<i64>,
    pub candidates: Vec<NoisyFolderCandidate>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    Status,
    SystemInfo,
    ReloadAuth,
    CompleteSetup {
        default_root_path: String,
        enable_autostart: bool,
        #[serde(default)]
        enable_desktop_shortcut: bool,
    },
    ListBoxFolder {
        folder_id: String,
        marker: Option<String>,
        limit: u64,
    },
    UpsertSyncRoot {
        box_folder_id: String,
        name: String,
        sync_mode: SyncMode,
        local_path: String,
        local_override_path: Option<String>,
    },
    MoveSyncRoot {
        root_id: i64,
        new_path: String,
        as_override: bool,
        move_existing_files: bool,
    },
    DeselectSyncRoot {
        root_id: i64,
        dirty_policy: DeselectDirtyPolicyDto,
        delete_local_files: bool,
    },
    DeselectSubtree {
        root_id: i64,
        rel_path_prefix: String,
        dirty_policy: DeselectDirtyPolicyDto,
    },
    IncludeSubtree {
        root_id: i64,
        rel_path_prefix: String,
        #[serde(default)]
        box_item_id: Option<String>,
        /// When `true`, immediately hydrate/reconcile ONLY this re-included file or subfolder
        /// against Box (instead of forcing a full-root sync crawl).
        #[serde(default)]
        hydrate: bool,
    },
    ResolveConflict {
        box_id: String,
        choice: ConflictResolutionDto,
    },
    ApplyRecovery {
        action: RecoveryAction,
    },
    SyncNow {
        root_id: Option<i64>,
    },
    Scan {
        root_id: Option<i64>,
    },
    Pause,
    Resume,
    SetAutostart {
        enabled: bool,
    },
    SetDesktopShortcut {
        enabled: bool,
    },
    GetHydrationStatus,
    UpdateHydrationSettings {
        max_cache_bytes: u64,
        idle_evict_secs: u64,
        #[serde(default)]
        thumbnailer_guard_bytes: Option<u64>,
    },
    MoveHydrationCache {
        new_cache_dir: String,
    },
    EmptyHydrationCache,
    SetPathPinned {
        path: String,
        pinned: bool,
    },
    QueryPathBadges {
        paths: Vec<String>,
    },
    GetBadgesStatus,
    SetFileManagerBadges {
        enabled: bool,
    },
    SetNotificationMode {
        mode: NotificationMode,
    },
    UnsyncPaths {
        paths: Vec<String>,
        #[serde(default)]
        confirm_entire_root: bool,
    },
    ListUnsyncedRemoteFolders {
        path: String,
    },
    RefreshPaths {
        paths: Vec<String>,
    },
    CopyBoxLinks {
        paths: Vec<String>,
        #[serde(default)]
        access_override: Option<SharedLinkAccess>,
    },
    CopyBoxItemLink {
        box_item_id: String,
        is_dir: bool,
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        parent_box_folder_id: Option<String>,
        #[serde(default)]
        access_override: Option<SharedLinkAccess>,
    },
    ResolveBoxWebUrls {
        paths: Vec<String>,
    },
    GetShareSettings,
    SetDefaultSharedLinkAccess {
        access: SharedLinkAccess,
    },
    ScanAdoption {
        local_dir: String,
        box_folder_id: String,
        #[serde(default)]
        options: AdoptionScanOptions,
    },
    StartAdoptionScan {
        local_dir: String,
        box_folder_id: String,
        #[serde(default)]
        options: AdoptionScanOptions,
    },
    ExecuteAdoption {
        local_dir: String,
        box_folder_id: String,
        #[serde(default)]
        root_name: Option<String>,
        sync_mode: SyncMode,
        #[serde(default)]
        local_override_path: Option<String>,
        #[serde(default)]
        options: AdoptionScanOptions,
        #[serde(default)]
        plan: AdoptionPlan,
        #[serde(default)]
        reuse_cached_preview: bool,
    },
    StartAdoptionExecute {
        local_dir: String,
        box_folder_id: String,
        #[serde(default)]
        root_name: Option<String>,
        sync_mode: SyncMode,
        #[serde(default)]
        local_override_path: Option<String>,
        #[serde(default)]
        options: AdoptionScanOptions,
        #[serde(default)]
        plan: AdoptionPlan,
        #[serde(default)]
        reuse_cached_preview: bool,
    },
    GetAdoptionJob {
        #[serde(default)]
        job_id: Option<String>,
    },
    CancelAdoptionJob {
        job_id: String,
    },
    MakeSubtreeOnlineOnly {
        path: String,
    },
    RestoreSubtreeLocal {
        path: String,
    },
    RenameOnlineOnlyRoot {
        root_or_path: String,
        new_name: String,
        #[serde(default)]
        new_parent_path: Option<String>,
    },
    ListConflicts,
    RecentActivity {
        limit: usize,
    },
    DismissMoveRejection {
        #[serde(default)]
        activity_id: Option<i64>,
    },
    CopyRejectedMoveTarget {
        activity_id: i64,
    },
    CheckForUpdates {
        #[serde(default)]
        ignore_skipped: bool,
    },
    SetUpdatePreferences {
        #[serde(default)]
        auto_check_enabled: Option<bool>,
        /// `None` = unchanged, `Some(None)` = clear skipped version, `Some(Some(v))` = skip `v`.
        #[serde(default)]
        skip_version: Option<Option<String>>,
    },
    ApplySelfUpdate {
        #[serde(default)]
        relaunch_ui: bool,
        #[serde(default)]
        appimage_path: Option<String>,
    },
    GetIgnoreRules,
    UpdateIgnoreRules {
        mutation: IgnoreRuleMutation,
    },
    TestIgnorePath {
        #[serde(default)]
        root_id: Option<i64>,
        #[serde(default)]
        sample_path: String,
        #[serde(default)]
        is_dir: bool,
        #[serde(default)]
        draft_pattern: Option<String>,
        #[serde(default)]
        draft_root_id: Option<i64>,
    },
    AnalyzeNoisyFolders {
        #[serde(default)]
        root_id: Option<i64>,
        #[serde(default = "default_advisor_limit")]
        limit: usize,
    },
    SetSyncRootMode {
        root_id: i64,
        sync_mode: SyncMode,
    },
    SetBackupDeletePolicy {
        root_id: i64,
        policy: BackupDeletePolicy,
    },
    SetOversizedFilePolicy {
        root_id: i64,
        policy: crate::split_backup::OversizedFilePolicy,
    },
    SetIncompatibleNamePolicy {
        root_id: i64,
        policy: crate::safe_namemap::IncompatibleNamePolicy,
    },
    SetRootScanPriority {
        root_id: i64,
        priority: RootScanPriority,
    },
    GetTransferSettings,
    UpdateTransferSettings {
        #[serde(default)]
        max_upload_kbps: Option<u64>,
        #[serde(default)]
        max_download_kbps: Option<u64>,
        #[serde(default)]
        low_freq_scan_interval_secs: Option<u64>,
        #[serde(default)]
        pacing: Option<AdaptivePacingPolicy>,
    },
    GetAlertEmailStatus,
    ConfigureAlertEmail {
        config: Box<AlertEmailConfigureRequest>,
    },
    SendAlertVerificationCode {
        #[serde(default)]
        recipient: Option<String>,
    },
    VerifyAlertEmailCode {
        #[serde(default)]
        recipient: Option<String>,
        code: String,
    },
    SendTestAlertEmail,
    ListAlertIncidents {
        #[serde(default)]
        include_resolved: bool,
        #[serde(default = "default_alert_incidents_limit")]
        limit: usize,
    },
    AckAlertIncident {
        incident_key: String,
        #[serde(default)]
        snooze_secs: Option<u64>,
        #[serde(default)]
        until_changed: bool,
    },
    GetBackupReport,
    SendBackupReport,
    UpdateWeeklyReportSchedule {
        schedule: WeeklyReportSchedule,
    },
    GetDiskHealth {
        #[serde(default)]
        refresh: bool,
    },
    GetMetricsSettings,
    SetMetricsSettings {
        enabled: bool,
        #[serde(default)]
        output_path: Option<String>,
        #[serde(default)]
        clear_output_path: bool,
    },
    ExportConfigSnapshot,
    ImportConfigSnapshot {
        snapshot: Box<AppConfigSnapshot>,
        #[serde(default)]
        dry_run: bool,
        #[serde(default = "default_true_ipc")]
        include_roots: bool,
    },
    ExportDiagnosticBundle {
        output_path: String,
        #[serde(default)]
        include_perf: bool,
    },
    QueryActivityHistory {
        #[serde(default)]
        filter: ActivityHistoryFilter,
        #[serde(default)]
        search: Option<String>,
        #[serde(default = "default_activity_history_limit")]
        limit: usize,
    },
    RetryFailedItems {
        #[serde(default)]
        root_id: Option<i64>,
        #[serde(default)]
        rel_paths: Vec<String>,
    },
    Quit,
}

impl IpcRequest {
    /// Such a request may be dropped at any time. All others are finished even if nobody waits for
    /// the answer any more.
    pub fn only_reads(&self) -> bool {
        matches!(
            self,
            Self::Ping
                | Self::Status
                | Self::SystemInfo
                | Self::QueryPathBadges { .. }
                | Self::GetHydrationStatus
                | Self::ListConflicts
                | Self::ListBoxFolder { .. }
                | Self::ListUnsyncedRemoteFolders { .. }
                | Self::GetAdoptionJob { .. }
                | Self::GetBadgesStatus
                | Self::RecentActivity { .. }
                | Self::GetIgnoreRules
                | Self::TestIgnorePath { .. }
                | Self::AnalyzeNoisyFolders { .. }
                | Self::GetTransferSettings
                | Self::GetShareSettings
                | Self::GetAlertEmailStatus
                | Self::ListAlertIncidents { .. }
                | Self::GetBackupReport
                | Self::GetDiskHealth { .. }
                | Self::GetMetricsSettings
                | Self::ExportConfigSnapshot
                | Self::QueryActivityHistory { .. }
        )
    }

    fn timeout(&self) -> Duration {
        if self.only_reads() {
            READ_TIMEOUT
        } else {
            WORK_TIMEOUT
        }
    }
}

fn default_alert_incidents_limit() -> usize {
    100
}

fn default_activity_history_limit() -> usize {
    200
}

fn default_true_ipc() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum AdoptionJobState {
    Running {
        job_id: String,
        kind: AdoptionJobKind,
        progress: AdoptionJobProgress,
    },
    ScanCompleted {
        job_id: String,
        preview: Box<AdoptionPreview>,
    },
    ExecuteCompleted {
        job_id: String,
        report: Box<AdoptionReport>,
        status: DaemonStatus,
    },
    Failed {
        job_id: String,
        kind: AdoptionJobKind,
        code: String,
        message: String,
    },
    Cancelled {
        job_id: String,
        kind: AdoptionJobKind,
    },
}

impl AdoptionJobState {
    pub fn job_id(&self) -> &str {
        match self {
            Self::Running { job_id, .. }
            | Self::ScanCompleted { job_id, .. }
            | Self::ExecuteCompleted { job_id, .. }
            | Self::Failed { job_id, .. }
            | Self::Cancelled { job_id, .. } => job_id,
        }
    }

    pub fn is_terminal(&self) -> bool {
        !matches!(self, Self::Running { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum IpcResponse {
    Ok(IpcPayload),
    Error { code: String, message: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum IpcPayload {
    Pong {
        pid: u32,
    },
    Status(DaemonStatus),
    Ack {
        message: String,
        status: DaemonStatus,
    },
    SystemInfo(SystemCheckInfo),
    AuthReloaded {
        user_name: Option<String>,
        user_login: Option<String>,
        enterprise: Option<String>,
        status: DaemonStatus,
    },
    FolderListing(BoxFolderListing),
    RootUpdated {
        root: RootStatusSummary,
        status: DaemonStatus,
    },
    DirtyFilesBlocked {
        rel_path_prefix: String,
        dirty_paths: Vec<String>,
    },
    HydrationStatus(HydrationStatusDto),
    HydrationCacheEmptied {
        evicted_blocks: usize,
        evicted_bytes: u64,
        hydration: HydrationStatusDto,
    },
    PathPinUpdated {
        entry: PathBadgeEntry,
        message: String,
    },
    PathBadges(Vec<PathBadgeEntry>),
    BadgesStatus(BadgesStatusDto),
    PathsUnsynced {
        results: Vec<UnsyncPathResultDto>,
        message: String,
        status: DaemonStatus,
    },
    UnsyncedRemoteFolders(UnsyncedRemoteFoldersDto),
    AdoptionPreview(Box<AdoptionPreview>),
    AdoptionCompleted {
        report: Box<AdoptionReport>,
        status: DaemonStatus,
    },
    AdoptionJob(Box<AdoptionJobState>),
    Conflicts(Vec<ConflictSummary>),
    Activity(Vec<ActivityEntry>),
    UpdateStatus(UpdateStatusDto),
    SelfUpdateApplied {
        old_version: String,
        new_version: String,
        appimage_path: String,
        restarting_daemon: bool,
    },
    IgnoreRules(IgnoreRulesSnapshotDto),
    IgnoreRulesUpdated(Box<IgnoreRulesUpdateResultDto>),
    IgnorePathTested(Box<IgnorePathTestResultDto>),
    NoisyFolders(NoisyFolderAdvisorDto),
    TransferSettings(TransferSettingsDto),
    AlertEmailStatus(Box<AlertEmailStatusDto>),
    AlertVerificationSent {
        recipients: Vec<String>,
        expires_in_secs: u64,
        message: String,
    },
    AlertIncidents(Vec<AlertIncidentDto>),
    AlertIncidentUpdated {
        incident: AlertIncidentDto,
        message: String,
    },
    BackupReport(Box<BackupStatusReport>),
    BackupReportSent {
        report: Box<BackupStatusReport>,
        recipients: Vec<String>,
        message: String,
    },
    ConfigSnapshot(Box<AppConfigSnapshot>),
    ConfigImportReport(Box<ConfigImportDryRunReport>),
    DiagnosticBundleExported(DiagnosticBundleReport),
    ActivityHistory(Box<ActivityHistorySnapshotDto>),
    RetryFailedItemsResult {
        retried_items: usize,
        roots_queued: usize,
        message: String,
    },
    BoxLinksResolved(BoxLinksResultDto),
    BoxWebUrlsResolved(BoxWebUrlsResultDto),
    ShareSettings(ShareSettingsDto),
    DiskHealth(DiskHealthSnapshotDto),
    MetricsSettings(MetricsSettingsDto),
}

/// Async client talking over `.AppImage.home/run.sock` using newline-delimited JSON.
pub struct IpcClient;

impl IpcClient {
    pub async fn send(socket_path: &Path, request: &IpcRequest) -> Result<IpcResponse, IpcError> {
        Self::send_with_timeout(socket_path, request, request.timeout()).await
    }

    pub async fn send_with_timeout(
        socket_path: &Path,
        request: &IpcRequest,
        timeout: Duration,
    ) -> Result<IpcResponse, IpcError> {
        tokio::time::timeout(timeout, async {
            let stream =
                connect_ipc_stream(socket_path)
                    .await
                    .map_err(|source| IpcError::Connect {
                        path: socket_path.display().to_string(),
                        source,
                    })?;

            let (reader, mut writer) = split_ipc_client_stream(stream);
            let mut line = serde_json::to_vec(request)?;
            line.push(b'\n');
            writer.write_all(&line).await?;
            writer.flush().await?;

            let mut buf_reader = BufReader::new(reader);
            let mut resp_line = Vec::new();
            let read =
                read_line_capped(&mut buf_reader, &mut resp_line, MAX_IPC_MESSAGE_BYTES).await?;
            if read == 0 {
                return Err(IpcError::UnexpectedEof);
            }
            let resp: IpcResponse = serde_json::from_slice(&resp_line)?;
            Ok(resp)
        })
        .await
        .map_err(|_| {
            if request.only_reads() {
                IpcError::Timeout
            } else {
                IpcError::StillWorking
            }
        })?
    }
}

/// Checks whether a live daemon is actively listening on `socket_path`.
pub async fn is_socket_alive(socket_path: &Path) -> bool {
    probe_ipc_endpoint_alive(socket_path, SOCKET_PING_TIMEOUT).await
}

pub async fn read_line_capped<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<usize, IpcError> {
    out.clear();
    let mut total = 0usize;
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            return Ok(total);
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total + take > max_bytes {
                return Err(IpcError::MessageTooLarge);
            }
            out.extend_from_slice(&buf[..take]);
            reader.consume(take);
            total += take;
            return Ok(total);
        }
        let len = buf.len();
        if total + len > max_bytes {
            return Err(IpcError::MessageTooLarge);
        }
        out.extend_from_slice(buf);
        reader.consume(len);
        total += len;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ipc_request_and_response_json_roundtrip() {
        let requests = vec![
            IpcRequest::Ping,
            IpcRequest::Status,
            IpcRequest::SystemInfo,
            IpcRequest::ReloadAuth,
            IpcRequest::CompleteSetup {
                default_root_path: "/home/alice/Box".to_string(),
                enable_autostart: false,
                enable_desktop_shortcut: true,
            },
            IpcRequest::ListBoxFolder {
                folder_id: "0".to_string(),
                marker: Some("m1".to_string()),
                limit: 200,
            },
            IpcRequest::UpsertSyncRoot {
                box_folder_id: "123".to_string(),
                name: "Datasets".to_string(),
                sync_mode: SyncMode::LowFreqClone,
                local_path: "/home/alice/Box/Datasets".to_string(),
                local_override_path: Some("/mnt/nvme/Datasets".to_string()),
            },
            IpcRequest::MoveSyncRoot {
                root_id: 2,
                new_path: "/mnt/data/Datasets".to_string(),
                as_override: true,
                move_existing_files: true,
            },
            IpcRequest::DeselectSyncRoot {
                root_id: 2,
                dirty_policy: DeselectDirtyPolicyDto::AbortIfDirty,
                delete_local_files: true,
            },
            IpcRequest::DeselectSubtree {
                root_id: 1,
                rel_path_prefix: "Archive".to_string(),
                dirty_policy: DeselectDirtyPolicyDto::UploadDirtyThenRemove,
            },
            IpcRequest::IncludeSubtree {
                root_id: 1,
                rel_path_prefix: "Archive".to_string(),
                box_item_id: Some("fld-arch".to_string()),
                hydrate: true,
            },
            IpcRequest::ResolveConflict {
                box_id: "999".to_string(),
                choice: ConflictResolutionDto::KeepBoth,
            },
            IpcRequest::ApplyRecovery {
                action: RecoveryAction::RelinkRoot {
                    root_id: 1,
                    new_path: "/mnt/usb/Box".to_string(),
                },
            },
            IpcRequest::SyncNow { root_id: Some(7) },
            IpcRequest::Scan { root_id: None },
            IpcRequest::Pause,
            IpcRequest::Resume,
            IpcRequest::SetAutostart { enabled: true },
            IpcRequest::SetDesktopShortcut { enabled: true },
            IpcRequest::GetHydrationStatus,
            IpcRequest::UpdateHydrationSettings {
                max_cache_bytes: 4 * 1024 * 1024 * 1024,
                idle_evict_secs: 600,
                thumbnailer_guard_bytes: Some(2 * 1024 * 1024),
            },
            IpcRequest::MoveHydrationCache {
                new_cache_dir: "/mnt/nvme/openboxsync-cache".to_string(),
            },
            IpcRequest::EmptyHydrationCache,
            IpcRequest::SetPathPinned {
                path: "/home/alice/Box/Datasets/paper.pdf".to_string(),
                pinned: true,
            },
            IpcRequest::QueryPathBadges {
                paths: vec![
                    "/home/alice/Box/Datasets".to_string(),
                    "/home/alice/Box/Datasets/paper.pdf".to_string(),
                ],
            },
            IpcRequest::GetBadgesStatus,
            IpcRequest::SetFileManagerBadges { enabled: true },
            IpcRequest::SetNotificationMode {
                mode: NotificationMode::SlowDownloadsProgress,
            },
            IpcRequest::UnsyncPaths {
                paths: vec!["/home/alice/Box/Archive".to_string()],
                confirm_entire_root: false,
            },
            IpcRequest::ListUnsyncedRemoteFolders {
                path: "/home/alice/Box".to_string(),
            },
            IpcRequest::RefreshPaths {
                paths: vec!["/home/alice/Box/Datasets".to_string()],
            },
            IpcRequest::ScanAdoption {
                local_dir: "/home/alice/OldBox".to_string(),
                box_folder_id: "0".to_string(),
                options: AdoptionScanOptions::default(),
            },
            IpcRequest::StartAdoptionScan {
                local_dir: "/home/alice/OldBox".to_string(),
                box_folder_id: "0".to_string(),
                options: AdoptionScanOptions::default(),
            },
            IpcRequest::ExecuteAdoption {
                local_dir: "/home/alice/OldBox".to_string(),
                box_folder_id: "0".to_string(),
                root_name: Some("Box".to_string()),
                sync_mode: SyncMode::ActiveTwoWay,
                local_override_path: None,
                options: AdoptionScanOptions::default(),
                plan: AdoptionPlan::default(),
                reuse_cached_preview: true,
            },
            IpcRequest::StartAdoptionExecute {
                local_dir: "/home/alice/OldBox".to_string(),
                box_folder_id: "0".to_string(),
                root_name: Some("Box".to_string()),
                sync_mode: SyncMode::ActiveTwoWay,
                local_override_path: None,
                options: AdoptionScanOptions::default(),
                plan: AdoptionPlan::default(),
                reuse_cached_preview: true,
            },
            IpcRequest::GetAdoptionJob {
                job_id: Some("job-123".to_string()),
            },
            IpcRequest::CancelAdoptionJob {
                job_id: "job-123".to_string(),
            },
            IpcRequest::MakeSubtreeOnlineOnly {
                path: "/home/alice/Box/Archive".to_string(),
            },
            IpcRequest::RestoreSubtreeLocal {
                path: "/home/alice/Box/Archive".to_string(),
            },
            IpcRequest::RenameOnlineOnlyRoot {
                root_or_path: "/home/alice/Box/Archive".to_string(),
                new_name: "ColdArchive".to_string(),
                new_parent_path: None,
            },
            IpcRequest::ListConflicts,
            IpcRequest::RecentActivity { limit: 25 },
            IpcRequest::DismissMoveRejection {
                activity_id: Some(7),
            },
            IpcRequest::CopyRejectedMoveTarget { activity_id: 7 },
            IpcRequest::CheckForUpdates {
                ignore_skipped: true,
            },
            IpcRequest::SetUpdatePreferences {
                auto_check_enabled: Some(true),
                skip_version: Some(Some("0.5.0".to_string())),
            },
            IpcRequest::ApplySelfUpdate {
                relaunch_ui: true,
                appimage_path: None,
            },
            IpcRequest::GetIgnoreRules,
            IpcRequest::UpdateIgnoreRules {
                mutation: IgnoreRuleMutation::SetPreset {
                    preset: IgnorePresetId::PythonMlCaches,
                    enabled: true,
                },
            },
            IpcRequest::TestIgnorePath {
                root_id: Some(1),
                sample_path: "src/__pycache__/a.pyc".to_string(),
                is_dir: false,
                draft_pattern: Some("*.pyc".to_string()),
                draft_root_id: None,
            },
            IpcRequest::AnalyzeNoisyFolders {
                root_id: Some(1),
                limit: 15,
            },
            IpcRequest::SetBackupDeletePolicy {
                root_id: 1,
                policy: BackupDeletePolicy::KeepOnBox,
            },
            IpcRequest::SetOversizedFilePolicy {
                root_id: 1,
                policy: crate::split_backup::OversizedFilePolicy::Skip,
            },
            IpcRequest::SetOversizedFilePolicy {
                root_id: 1,
                policy: crate::split_backup::OversizedFilePolicy::Split {
                    part_size_bytes: None,
                },
            },
            IpcRequest::SetOversizedFilePolicy {
                root_id: 1,
                policy: crate::split_backup::OversizedFilePolicy::Split {
                    part_size_bytes: Some(2 * 1024 * 1024 * 1024),
                },
            },
            IpcRequest::SetIncompatibleNamePolicy {
                root_id: 1,
                policy: crate::safe_namemap::IncompatibleNamePolicy::Skip,
            },
            IpcRequest::SetIncompatibleNamePolicy {
                root_id: 1,
                policy: crate::safe_namemap::IncompatibleNamePolicy::SafeMap,
            },
            IpcRequest::SetRootScanPriority {
                root_id: 1,
                priority: RootScanPriority::High,
            },
            IpcRequest::Quit,
        ];

        for req in requests {
            let raw = serde_json::to_string(&req).unwrap();
            let decoded: IpcRequest = serde_json::from_str(&raw).unwrap();
            assert_eq!(decoded, req);
        }

        let status = DaemonStatus {
            pid: 4242,
            version: Some(crate::APP_VERSION.to_string()),
            uptime_secs: 120,
            state_root: "/tmp/box.home".to_string(),
            phase: DaemonPhase::Idle,
            paused: false,
            headless_mode: false,
            system_mode: false,
            autostart_enabled: true,
            desktop_shortcut_enabled: false,
            badges_enabled: false,
            notification_mode: NotificationMode::ImportantOnly,
            default_shared_link_access: SharedLinkAccess::Open,
            allowed_shared_link_access_levels: Vec::new(),
            auth_configured: true,
            auth_health: AuthHealth::Healthy,
            watched_roots_count: 1,
            roots: vec![RootStatusSummary {
                id: 1,
                box_folder_id: "0".to_string(),
                name: "Box".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                effective_path: "/home/alice/Box".to_string(),
                enabled: true,
                watched_by_inotify: true,
                tracked_items: 123,
                last_full_scan_at: None,
                scan_priority: crate::db::RootScanPriority::Normal,
                backup_delete_policy: None,
                oversized_file_policy: None,
                incompatible_name_policy: None,
                backup_progress: None,
                excluded_rel_paths: vec!["Archive".to_string()],
                excluded_box_ids: vec!["fld-arch".to_string()],
            }],
            queue: QueueMetricsDto::default(),
            active_transfers: Vec::new(),
            recent_transfers: Vec::new(),
            active_operation: None,
            queued_operations: Vec::new(),
            queued_operations_total: 0,
            pending_conflicts: 0,
            rejected_uploads_count: 1,
            warnings: vec!["[413 File Size Limit] video.mp4: exceeds account limit".to_string()],
            recovery_issues: Vec::new(),
            circuit_breaker: None,
            waiting_folders: Vec::new(),
            circuit_breakers: Vec::new(),
            move_rejections: Vec::new(),
            update_status: None,
            transfer_settings: None,
            api_telemetry: None,
            alert_email: None,
            disk_health: None,
            max_upload_size_bytes: None,
            last_sync_at: None,
            last_error: None,
        };

        let resp = IpcResponse::Ok(IpcPayload::Status(status.clone()));
        let raw = serde_json::to_string(&resp).unwrap();
        let decoded: IpcResponse = serde_json::from_str(&raw).unwrap();
        assert_eq!(decoded, resp);

        let err_resp = IpcResponse::Error {
            code: "recovery_required".to_string(),
            message: "root marker missing".to_string(),
        };
        let raw_err = serde_json::to_string(&err_resp).unwrap();
        assert_eq!(
            serde_json::from_str::<IpcResponse>(&raw_err).unwrap(),
            err_resp
        );

        let extra_payloads = vec![
            IpcPayload::SystemInfo(SystemCheckInfo {
                state_root: "/opt/OpenBoxSync.AppImage.home".to_string(),
                real_user_home: "/home/alice".to_string(),
                default_sync_root: "/home/alice/Box".to_string(),
                machine_id: "abc123".to_string(),
                inotify_max_user_watches: Some(516750),
                is_portable_appimage: true,
                appimage_path: Some("/opt/OpenBoxSync.AppImage".to_string()),
                tray_watcher_available: true,
                fuse_available: true,
            }),
            IpcPayload::FolderListing(BoxFolderListing {
                folder_id: "0".to_string(),
                entries: vec![BoxFolderItemDto {
                    id: "10".to_string(),
                    name: "Work".to_string(),
                    item_type: "folder".to_string(),
                    size: None,
                    modified_at: None,
                    selected_root_id: Some(1),
                    sync_mode: Some(SyncMode::ActiveTwoWay),
                }],
                next_marker: None,
                total_count: Some(1),
            }),
            IpcPayload::DirtyFilesBlocked {
                rel_path_prefix: "Work".to_string(),
                dirty_paths: vec!["Work/draft.txt".to_string()],
            },
            IpcPayload::HydrationStatus(HydrationStatusDto {
                cache_dir: "/opt/OpenBoxSync.AppImage.home/hydration-cache".to_string(),
                default_cache_dir: "/opt/OpenBoxSync.AppImage.home/hydration-cache".to_string(),
                is_default_cache_dir: true,
                max_cache_bytes: 2 * 1024 * 1024 * 1024,
                idle_evict_secs: 300,
                thumbnailer_guard_bytes: 2 * 1024 * 1024,
                clean_block_count: 0,
                clean_cache_bytes: 0,
                active_read_blocks: 0,
                dirty_file_count: 0,
                dirty_locked_bytes: 0,
                pinned_file_count: 1,
                pinned_bytes: 4096,
                mounted_online_only_roots: 1,
            }),
            IpcPayload::PathBadges(vec![PathBadgeEntry {
                path: "/home/alice/Box/Work".to_string(),
                status: PathBadgeStatus::PartialOffline,
                pinned: false,
                sync_mode: Some(SyncMode::OnlineOnly),
                sync_root_id: Some(1),
                is_dir: true,
                detail: None,
            }]),
        ];
        for p in extra_payloads {
            let r = IpcResponse::Ok(p);
            let s = serde_json::to_string(&r).unwrap();
            assert_eq!(serde_json::from_str::<IpcResponse>(&s).unwrap(), r);
        }
    }

    #[test]
    fn test_path_badge_status_rollup_precedence() {
        // Syncing > Error > PartialOffline / Offline > OnlineOnly
        assert_eq!(
            PathBadgeStatus::combine_children(
                [
                    PathBadgeStatus::OnlineOnly,
                    PathBadgeStatus::Error,
                    PathBadgeStatus::Syncing,
                    PathBadgeStatus::Offline,
                ],
                false
            ),
            PathBadgeStatus::Syncing
        );
        assert_eq!(
            PathBadgeStatus::combine_children(
                [
                    PathBadgeStatus::OnlineOnly,
                    PathBadgeStatus::Error,
                    PathBadgeStatus::Offline,
                ],
                false
            ),
            PathBadgeStatus::Error
        );
        assert_eq!(
            PathBadgeStatus::combine_children(
                [PathBadgeStatus::OnlineOnly, PathBadgeStatus::Offline],
                false
            ),
            PathBadgeStatus::PartialOffline
        );
        assert_eq!(
            PathBadgeStatus::combine_children(
                [PathBadgeStatus::PartialOffline, PathBadgeStatus::Offline],
                true
            ),
            PathBadgeStatus::PartialOffline
        );
        assert_eq!(
            PathBadgeStatus::combine_children(
                [
                    PathBadgeStatus::Offline,
                    PathBadgeStatus::Offline,
                    PathBadgeStatus::Ignored
                ],
                false
            ),
            PathBadgeStatus::Offline
        );
        assert_eq!(
            PathBadgeStatus::combine_children(
                [PathBadgeStatus::OnlineOnly, PathBadgeStatus::Untracked],
                false
            ),
            PathBadgeStatus::OnlineOnly
        );
        assert_eq!(
            PathBadgeStatus::combine_children(std::iter::empty(), false),
            PathBadgeStatus::OnlineOnly
        );
        assert_eq!(
            PathBadgeStatus::combine_children(std::iter::empty(), true),
            PathBadgeStatus::Offline
        );

        for st in [
            PathBadgeStatus::Syncing,
            PathBadgeStatus::Error,
            PathBadgeStatus::PartialOffline,
            PathBadgeStatus::Offline,
            PathBadgeStatus::OnlineOnly,
            PathBadgeStatus::Ignored,
            PathBadgeStatus::Untracked,
        ] {
            assert_eq!(PathBadgeStatus::parse(st.as_str()), Some(st));
        }
    }
}
