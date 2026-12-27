//! Sanitized read-only `--system` backup status snapshot (`public-status.json`).

use super::health::describe_waiting_folders;
use crate::db::SyncMode;
use crate::ipc::{DaemonPhase, DaemonStatus};
use crate::paths::{write_file_atomic_preserve_dir, AppPaths};
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemBackupRootSummary {
    pub name: String,
    pub sync_mode: SyncMode,
    pub enabled: bool,
    pub tracked_items: i64,
    pub last_full_scan_at: Option<String>,
    #[serde(default)]
    pub scan_priority: crate::db::RootScanPriority,
}

/// Sanitized `0644` status summary written by `--system` backup daemons so desktop UI sessions
/// and monitoring tools can inspect multi-user backup health in read-only mode with zero access
/// to `0600` secrets/DB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemBackupPublicStatus {
    pub version: Option<String>,
    pub pid: u32,
    pub uptime_secs: u64,
    pub phase: DaemonPhase,
    pub paused: bool,
    pub roots: Vec<SystemBackupRootSummary>,
    pub fast_in_flight: usize,
    pub heavy_in_flight: usize,
    pub pending_conflicts: usize,
    pub rejected_uploads_count: usize,
    pub warnings_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress_done: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress_total: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_unit_completed: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_unit_total: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_unit_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_unit_uploads: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejected_uploads_by_reason: Option<BTreeMap<String, usize>>,
    #[serde(default)]
    pub queued_operations_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_requests_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_rate_limited_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_retries_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_bytes_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_bytes_per_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_pacing_interval_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_pacing_multi_host: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning_categories: Option<BTreeMap<String, usize>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_alert_incidents_by_kind: Option<BTreeMap<String, usize>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub circuit_breaker_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub circuit_breaker_deletes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub circuit_breaker_limit: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub circuit_breaker_paused_roots: Vec<String>,
    /// How many folders wait, mostly for their drive, while the others are backed up.
    #[serde(default)]
    pub waiting_folders: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_email_verified: Option<bool>,
    #[serde(default)]
    pub open_alert_incidents: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsnoozed_alert_incidents: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_health: Option<crate::disk_health::DiskHealthSummaryDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_upload_size_bytes: Option<u64>,
    /// Aggregate count of backed-up tracked files across all roots (path-free).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backed_up_files_total: Option<u64>,
    /// Aggregate byte size of backed-up tracked files across all roots (path-free).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backed_up_bytes_total: Option<u64>,
    /// Aggregate counts of non-synced tracked items grouped strictly by fixed `sync_state` labels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_items_by_state: Option<BTreeMap<String, usize>>,
    pub last_sync_at: Option<String>,
    pub updated_at: String,
}

fn classify_sanitized_public_stage(detail: Option<&str>) -> &'static str {
    let Some(d) = detail.map(str::trim) else {
        return "syncing";
    };
    if d.starts_with("Checking local") || d.starts_with("Scanning") {
        "scanning_local"
    } else if d.starts_with("Checking Box") || d.starts_with("Checking existing Box") {
        "checking_remote_folders"
    } else if d.starts_with("Creating remote folder") || d.starts_with("Creating local folder") {
        "creating_remote_folders"
    } else if d.starts_with("Uploading") {
        "uploading_files"
    } else if d.starts_with("Downloading") {
        "downloading_files"
    } else if d.starts_with("Moving") || d.starts_with("Renaming") {
        "moving_items"
    } else if d.starts_with("Removing") {
        "removing_items"
    } else if d.starts_with("Resolving") {
        "resolving_conflicts"
    } else {
        "syncing"
    }
}

fn is_rejected_upload_warning_line(w: &str) -> bool {
    if w.starts_with("[403 Security Filter] ") {
        return true;
    }
    [
        crate::db::UploadRejectionReason::Forbidden,
        crate::db::UploadRejectionReason::FileSizeLimitExceeded,
        crate::db::UploadRejectionReason::StorageQuotaExceeded,
        crate::db::UploadRejectionReason::NameConflict,
        crate::db::UploadRejectionReason::CaseCollision,
        crate::db::UploadRejectionReason::InvalidName,
    ]
    .into_iter()
    .any(|reason| {
        w.strip_prefix('[')
            .and_then(|rest| rest.strip_prefix(reason.short_label()))
            .is_some_and(|tail| tail.starts_with("] "))
    })
}

fn classify_public_warning_category(w: &str) -> &'static str {
    if w.starts_with("[Alert Email]") {
        "alert_email_unverified"
    } else if w.starts_with("[inotify Limit]") {
        "inotify_limit"
    } else if w.starts_with("[FUSE Unavailable]") {
        "fuse_unavailable"
    } else if w.starts_with("[read-only]") {
        "read_only_folder"
    } else {
        "other"
    }
}

impl SystemBackupPublicStatus {
    pub fn from_daemon_status(status: &DaemonStatus) -> Self {
        let (active_root, active_stage, progress_done, progress_total) =
            match status.active_operation.as_ref() {
                Some(op) => {
                    let matched_root = status
                        .roots
                        .iter()
                        .filter(|r| op.label.contains(&format!("'{}'", r.name)))
                        .max_by_key(|r| r.name.len())
                        .map(|r| r.name.clone());
                    let stage = classify_sanitized_public_stage(op.detail.as_deref()).to_string();
                    (matched_root, Some(stage), op.completed, op.total)
                }
                None => (None, None, None, None),
            };
        let (
            api_requests_total,
            api_rate_limited_total,
            api_retries_total,
            upload_bytes_total,
            upload_pacing_interval_ms,
            upload_pacing_multi_host,
        ) = match status.api_telemetry.as_ref() {
            Some(t) => (
                Some(t.requests_total),
                Some(t.rate_limited_total),
                Some(t.retries_total),
                Some(t.upload_bytes_total),
                (t.upload_pacing_interval_ms > 0).then_some(t.upload_pacing_interval_ms),
                (t.upload_pacing_interval_ms > 0).then_some(t.upload_pacing_multi_host),
            ),
            None => (None, None, None, None, None, None),
        };
        let mut warning_cat_counts: BTreeMap<String, usize> = BTreeMap::new();
        for w in status
            .warnings
            .iter()
            .filter(|w| !is_rejected_upload_warning_line(w))
        {
            *warning_cat_counts
                .entry(classify_public_warning_category(w).to_string())
                .or_insert(0) += 1;
        }
        let warnings_count: usize = warning_cat_counts.values().sum();
        let warning_categories = (!warning_cat_counts.is_empty()).then_some(warning_cat_counts);
        let active_cbs: Vec<&crate::ipc::CircuitBreakerReport> =
            if !status.circuit_breakers.is_empty() {
                status.circuit_breakers.iter().collect()
            } else {
                status.circuit_breaker.iter().collect()
            };
        let (circuit_breaker_root, circuit_breaker_deletes, circuit_breaker_limit) =
            match active_cbs.first() {
                Some(cb) => (
                    Some(cb.root_name.clone()),
                    Some(cb.detected_file_deletes),
                    Some(cb.limit),
                ),
                None => (None, None, None),
            };
        let circuit_breaker_paused_roots: Vec<String> =
            active_cbs.iter().map(|cb| cb.root_name.clone()).collect();
        // Strictly path-free summary of why syncing is paused/errored (never includes local paths).
        let pause_reason = if let Some(cb) = active_cbs.first() {
            let suffix = if !status.paused {
                "; other folders still syncing"
            } else {
                ""
            };
            if active_cbs.len() > 1 {
                Some(format!(
                    "Mass deletion safety guard paused {} folders (including '{}': {} missing files > limit {}{suffix})",
                    active_cbs.len(),
                    cb.root_name,
                    cb.detected_file_deletes,
                    cb.limit
                ))
            } else {
                Some(format!(
                    "Mass deletion safety guard paused sync on '{}' ({} missing files > limit {}{suffix})",
                    cb.root_name, cb.detected_file_deletes, cb.limit
                ))
            }
        } else if status.phase == DaemonPhase::AuthRequired
            || matches!(
                status.auth_health,
                crate::startup::AuthHealth::NeedsReauth(_)
            )
        {
            Some("Box re-authentication required".to_string())
        } else if status.phase == DaemonPhase::WaitingForDrive {
            Some("Waiting for backup storage mount".to_string())
        } else if status.phase == DaemonPhase::PausedNeedsRecovery
            || !status.recovery_issues.is_empty()
        {
            Some(format!(
                "Safety recovery required ({} issue(s))",
                status.recovery_issues.len()
            ))
        } else if let Some(reason) = describe_waiting_folders(status.waiting_folders.len()) {
            Some(reason)
        } else if status.phase == DaemonPhase::Error {
            Some("Sync error occurred (inspect daemon log or status)".to_string())
        } else if status.paused {
            if let Some(reason) = status
                .transfer_settings
                .as_ref()
                .filter(|t| t.pacing_auto_paused)
                .and_then(|t| t.pacing_active_reason.as_ref())
            {
                Some(format!("Auto-paused by pacing rule ({reason})"))
            } else {
                Some("Paused by administrator".to_string())
            }
        } else {
            None
        };
        Self {
            version: status.version.clone(),
            pid: status.pid,
            uptime_secs: status.uptime_secs,
            phase: status.phase,
            paused: status.paused,
            roots: status
                .roots
                .iter()
                .map(|r| SystemBackupRootSummary {
                    name: r.name.clone(),
                    sync_mode: r.sync_mode,
                    enabled: r.enabled,
                    tracked_items: r.tracked_items,
                    last_full_scan_at: r.last_full_scan_at.clone(),
                    scan_priority: r.scan_priority,
                })
                .collect(),
            fast_in_flight: status.queue.fast_in_flight,
            heavy_in_flight: status.queue.heavy_in_flight,
            pending_conflicts: status.pending_conflicts,
            rejected_uploads_count: status.rejected_uploads_count,
            warnings_count,
            active_root,
            active_stage,
            progress_done,
            progress_total,
            active_unit_completed: None,
            active_unit_total: None,
            active_unit_name: None,
            active_unit_uploads: None,
            rejected_uploads_by_reason: None,
            queued_operations_count: status.queued_operations_total,
            api_requests_total,
            api_rate_limited_total,
            api_retries_total,
            upload_bytes_total,
            upload_bytes_per_sec: None,
            upload_pacing_interval_ms,
            upload_pacing_multi_host,
            warning_categories,
            open_alert_incidents_by_kind: None,
            circuit_breaker_root,
            circuit_breaker_deletes,
            circuit_breaker_limit,
            circuit_breaker_paused_roots,
            waiting_folders: status.waiting_folders.len(),
            pause_reason,
            alert_email_verified: status.alert_email.as_ref().map(|a| a.verified),
            open_alert_incidents: status
                .alert_email
                .as_ref()
                .map(|a| a.open_incidents_count)
                .unwrap_or(0),
            unsnoozed_alert_incidents: None,
            disk_health: status
                .disk_health
                .as_ref()
                .map(|dh| dh.sanitized_for_public_status()),
            max_upload_size_bytes: status.max_upload_size_bytes,
            backed_up_files_total: None,
            backed_up_bytes_total: None,
            pending_items_by_state: None,
            last_sync_at: status.last_sync_at.clone(),
            updated_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        }
    }

    /// Enriches the sanitized snapshot with path-free incremental backup unit progress and
    /// rejection-reason breakdown counts (zero local paths or filenames ever written).
    pub fn with_backup_telemetry(
        mut self,
        unit_progress: Option<(usize, Option<usize>)>,
        rejected_by_reason: BTreeMap<String, usize>,
    ) -> Self {
        if let Some((completed, total)) = unit_progress {
            self.active_unit_completed = Some(completed);
            self.active_unit_total = total;
        }
        if !rejected_by_reason.is_empty() {
            self.rejected_uploads_by_reason = Some(rejected_by_reason);
        }
        self
    }

    /// Enriches the sanitized snapshot with active top-level folder progress (`active_unit_name`
    /// and cumulative `active_unit_uploads`) so multi-day scans show forward progress clearly.
    pub fn with_active_unit_progress(
        mut self,
        progress: Option<crate::reconciler::BackupCheckpointProgress>,
    ) -> Self {
        if let Some(p) = progress {
            self.active_unit_completed = Some(p.completed_units);
            self.active_unit_total = p.total_units;
            self.active_unit_name = p.active_unit;
            self.active_unit_uploads = (p.active_unit_uploads > 0).then_some(p.active_unit_uploads);
        }
        self
    }

    /// Enriches the sanitized snapshot with path-free rolling upload throughput (`bytes/sec`),
    /// unsnoozed alert incident count, and open alert incident counts grouped strictly by kind
    /// (zero paths or emails).
    pub fn with_public_observability(
        mut self,
        upload_bytes_per_sec: Option<u64>,
        open_incidents_by_kind: BTreeMap<String, usize>,
    ) -> Self {
        self.upload_bytes_per_sec = upload_bytes_per_sec;
        if !open_incidents_by_kind.is_empty() {
            self.open_alert_incidents_by_kind = Some(open_incidents_by_kind);
        }
        self
    }

    /// Sets the number of currently active (unsnoozed) open alert incidents so status output can
    /// distinguish acknowledged/snoozed incidents from actionable ones.
    pub fn with_unsnoozed_alert_incidents(mut self, unsnoozed: usize) -> Self {
        self.unsnoozed_alert_incidents = Some(unsnoozed);
        self
    }

    /// Enriches the sanitized snapshot with aggregate backed-up file/byte totals and pending
    /// non-synced item counts (strictly aggregate; zero file paths or folder names).
    pub fn with_backed_up_totals(
        mut self,
        backed_up_files_total: Option<u64>,
        backed_up_bytes_total: Option<u64>,
        pending_items_by_state: BTreeMap<String, usize>,
    ) -> Self {
        self.backed_up_files_total = backed_up_files_total;
        self.backed_up_bytes_total = backed_up_bytes_total;
        self.pending_items_by_state =
            (!pending_items_by_state.is_empty()).then_some(pending_items_by_state);
        self
    }

    pub fn write_to_app_paths(&self, paths: &AppPaths) -> io::Result<()> {
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        write_file_atomic_preserve_dir(&paths.public_status_path(), &bytes, 0o644)
    }

    pub fn load_from_path(path: &Path) -> Option<Self> {
        let raw = fs::read_to_string(path).ok()?;
        serde_json::from_str(&raw).ok()
    }
}
