//! Optional privacy-safe Prometheus / OpenMetrics textfile export (`public-metrics.prom`).
//!
//! All exported label values come exclusively from fixed closed-set enums (except sanitized semver
//! on `openboxsync_info`), making it structurally impossible to leak private file paths, folder or
//! root names, usernames, emails, or hardware disk serials/models.

use super::health::evaluate_public_status_health_check;
use super::public_status::SystemBackupPublicStatus;
use crate::alerts::AlertIncidentKind;
use crate::db::{SyncMode, UploadRejectionReason};
use crate::ipc::DaemonPhase;
use crate::paths::{write_file_atomic_preserve_dir, AppPaths};
use crate::startup::{is_path_inside, normalize_lexical_path};
use chrono::{DateTime, Utc};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Heartbeat refresh interval (`300s` = 5 minutes) when opt-in metrics export is enabled so
/// Prometheus textfile freshness alerts distinguish a quiet idle daemon from a stalled one.
pub const PROMETHEUS_METRICS_HEARTBEAT_SECS: u64 = 300;

const ALL_PHASES: &[(DaemonPhase, &str)] = &[
    (DaemonPhase::Starting, "starting"),
    (DaemonPhase::NeedsFirstRunSetup, "needs_first_run_setup"),
    (DaemonPhase::Idle, "idle"),
    (DaemonPhase::Syncing, "syncing"),
    (DaemonPhase::Paused, "paused"),
    (DaemonPhase::WaitingForDrive, "waiting_for_drive"),
    (DaemonPhase::PausedNeedsRecovery, "paused_needs_recovery"),
    (DaemonPhase::AuthRequired, "auth_required"),
    (DaemonPhase::Error, "error"),
];

const ALL_SYNC_MODES: &[(SyncMode, &str)] = &[
    (SyncMode::ActiveTwoWay, "active_two_way"),
    (SyncMode::LowFreqClone, "low_freq_clone"),
    (SyncMode::OnlineOnly, "online_only"),
    (SyncMode::BackupUploadOnly, "backup_upload_only"),
];

const ALL_PENDING_STATES: &[&str] = &["pending_upload", "pending_download", "error"];

const ALL_WARNING_CATEGORIES: &[&str] = &[
    "alert_email_unverified",
    "inotify_limit",
    "fuse_unavailable",
    "read_only_folder",
    "other",
];

const ALL_REJECTION_REASONS: &[&str] = &[
    "forbidden",
    "file_size_limit_exceeded",
    "storage_quota_exceeded",
    "name_conflict",
    "case_collision",
    "invalid_name",
    "other",
];

const ALL_ALERT_KINDS: &[AlertIncidentKind] = &[
    AlertIncidentKind::AuthRequired,
    AlertIncidentKind::PausedNeedsRecovery,
    AlertIncidentKind::CircuitBreakerTripped,
    AlertIncidentKind::WaitingForDrive,
    AlertIncidentKind::DaemonError,
    AlertIncidentKind::ConflictPendingUser,
    AlertIncidentKind::RejectedUploads,
    AlertIncidentKind::OnlineOnlyDirtyUploadFailed,
    AlertIncidentKind::SyncFailurePersistent,
    AlertIncidentKind::BackupSlaOverdue,
    AlertIncidentKind::UnreadableScanDirs,
    AlertIncidentKind::ChronicSkippedLiveFiles,
    AlertIncidentKind::BlockedBoxChanges,
    AlertIncidentKind::SafeCopyFailed,
    AlertIncidentKind::DaemonUnreachable,
    AlertIncidentKind::DiskHealth,
];

/// Runtime metadata accompanying a [`SystemBackupPublicStatus`] when rendering metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrometheusMetricsSnapshotOptions {
    /// Whether the backup daemon process is currently running (`1` = up, `0` = stopped).
    pub service_up: bool,
    /// Process start timestamp in Unix epoch seconds (derived from `recorded_at - uptime_secs` if omitted).
    pub started_at_unix_secs: Option<u64>,
    /// Current snapshot timestamp in Unix epoch seconds.
    pub recorded_at_unix_secs: u64,
}

impl PrometheusMetricsSnapshotOptions {
    pub fn running_now(started_at_unix_secs: Option<u64>) -> Self {
        Self {
            service_up: true,
            started_at_unix_secs,
            recorded_at_unix_secs: Utc::now().timestamp().max(0) as u64,
        }
    }
}

/// Resolves the effective `.prom` output file path (`custom_path` when configured, otherwise
/// `<state_root>/public-metrics.prom`).
pub fn resolve_prometheus_metrics_path(paths: &AppPaths, custom_path: Option<&str>) -> PathBuf {
    custom_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| paths.public_metrics_path())
}

/// Validates a user-configured Prometheus textfile output path:
/// must be absolute, end with `.prom`, contain no control characters, and never overwrite
/// internal OpenBoxSync secrets, SQLite files, sockets, or lock files.
pub fn validate_prometheus_metrics_path(
    paths: &AppPaths,
    raw_path: &str,
) -> Result<PathBuf, String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err("Metrics output path cannot be empty.".to_string());
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("Metrics output path cannot contain control characters.".to_string());
    }
    let path = PathBuf::from(trimmed);
    if !path.is_absolute() {
        return Err(format!(
            "Metrics output path `{trimmed}` must be an absolute path ending in `.prom`."
        ));
    }
    let has_prom_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("prom"));
    if !has_prom_ext {
        return Err(format!(
            "Metrics output path `{trimmed}` must end with `.prom` for Prometheus textfile collectors."
        ));
    }
    let norm = normalize_lexical_path(&path);
    for forbidden_dir in [
        paths.auth_dir(),
        paths.logs_dir(),
        paths.tmp_dir(),
        paths.backup_markers_dir(),
        paths.default_hydration_cache_dir(),
    ] {
        let norm_dir = normalize_lexical_path(&forbidden_dir);
        if norm == norm_dir || is_path_inside(&norm, &norm_dir) {
            return Err(format!(
                "Metrics output path `{trimmed}` cannot point inside private OpenBoxSync directory `{}`.",
                forbidden_dir.display()
            ));
        }
    }
    Ok(norm)
}

fn sanitize_semver_label(raw: Option<&str>) -> String {
    let candidate = raw.unwrap_or(crate::APP_VERSION).trim();
    let cleaned: String = candidate
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
        .take(32)
        .collect();
    if cleaned.is_empty() {
        "unknown".to_string()
    } else {
        cleaned
    }
}

fn parse_rfc3339_unix_secs(raw: Option<&str>) -> u64 {
    raw.and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.timestamp().max(0) as u64)
        .unwrap_or(0)
}

fn normalize_rejection_reason_label(raw: &str) -> &'static str {
    match raw.trim() {
        "forbidden" => UploadRejectionReason::Forbidden.as_str(),
        "file_size_limit_exceeded" | "file_size_limit" => {
            UploadRejectionReason::FileSizeLimitExceeded.as_str()
        }
        "storage_quota_exceeded" | "storage_quota" => {
            UploadRejectionReason::StorageQuotaExceeded.as_str()
        }
        "name_conflict" => UploadRejectionReason::NameConflict.as_str(),
        "case_collision" => UploadRejectionReason::CaseCollision.as_str(),
        "invalid_name" => UploadRejectionReason::InvalidName.as_str(),
        _ => "other",
    }
}

fn normalize_warning_category_label(raw: &str) -> &'static str {
    match raw.trim() {
        "alert_email_unverified" => "alert_email_unverified",
        "inotify_limit" => "inotify_limit",
        "fuse_unavailable" => "fuse_unavailable",
        "read_only_folder" => "read_only_folder",
        _ => "other",
    }
}

fn normalize_alert_kind_label(raw: &str) -> &'static str {
    AlertIncidentKind::parse(raw.trim())
        .map(AlertIncidentKind::as_str)
        .unwrap_or("other")
}

/// Renders strictly privacy-safe Prometheus / OpenMetrics text exposition output from a sanitized
/// [`SystemBackupPublicStatus`] snapshot.
///
/// Output guarantees:
/// - Compatible with `prometheus-node-exporter` textfile collector and standard Prometheus scrapers.
/// - Zero private file paths, zero folder or backup root names, zero usernames/emails, and zero
///   hardware disk serials or model strings.
pub fn render_prometheus_metrics(
    pub_status: &SystemBackupPublicStatus,
    opts: PrometheusMetricsSnapshotOptions,
) -> String {
    let verdict = evaluate_public_status_health_check(pub_status, opts.service_up);
    let version_lbl = sanitize_semver_label(pub_status.version.as_deref());
    let started_at_secs = opts.started_at_unix_secs.unwrap_or_else(|| {
        opts.recorded_at_unix_secs
            .saturating_sub(pub_status.uptime_secs)
    });
    let last_sync_secs = parse_rfc3339_unix_secs(pub_status.last_sync_at.as_deref());
    let status_updated_secs = parse_rfc3339_unix_secs(Some(pub_status.updated_at.as_str()))
        .max(opts.recorded_at_unix_secs);

    let mut out = String::with_capacity(4096);

    // 1. Build info & service liveness / health
    let _ = writeln!(
        out,
        "# HELP openboxsync_info OpenBoxSync backup daemon version information."
    );
    let _ = writeln!(out, "# TYPE openboxsync_info gauge");
    let _ = writeln!(out, "openboxsync_info{{version=\"{version_lbl}\"}} 1");

    let _ = writeln!(
        out,
        "# HELP openboxsync_up Whether the OpenBoxSync backup daemon is currently running (1=up, 0=stopped)."
    );
    let _ = writeln!(out, "# TYPE openboxsync_up gauge");
    let _ = writeln!(out, "openboxsync_up {}", u8::from(opts.service_up));

    let _ = writeln!(
        out,
        "# HELP openboxsync_healthy Overall monitoring health verdict matching `status --check` (1=healthy, 0=unhealthy)."
    );
    let _ = writeln!(out, "# TYPE openboxsync_healthy gauge");
    let _ = writeln!(out, "openboxsync_healthy {}", u8::from(verdict.healthy));

    let _ = writeln!(
        out,
        "# HELP openboxsync_health_exit_code Deterministic monitoring exit code matching `status --check` (0=ok, 2=unreachable, 3=auth, 4=recovery, 5=conflicts)."
    );
    let _ = writeln!(out, "# TYPE openboxsync_health_exit_code gauge");
    let _ = writeln!(out, "openboxsync_health_exit_code {}", verdict.exit_code);

    let _ = writeln!(
        out,
        "# HELP openboxsync_paused Whether background syncing is currently paused (1=paused, 0=active)."
    );
    let _ = writeln!(out, "# TYPE openboxsync_paused gauge");
    let _ = writeln!(out, "openboxsync_paused {}", u8::from(pub_status.paused));

    let _ = writeln!(
        out,
        "# HELP openboxsync_phase Current daemon lifecycle phase (1 for active phase, 0 otherwise)."
    );
    let _ = writeln!(out, "# TYPE openboxsync_phase gauge");
    for &(phase, label) in ALL_PHASES {
        let active = opts.service_up && pub_status.phase == phase;
        let _ = writeln!(
            out,
            "openboxsync_phase{{phase=\"{label}\"}} {}",
            u8::from(active)
        );
    }

    let _ = writeln!(
        out,
        "# HELP openboxsync_start_time_seconds Unix timestamp when the daemon process started."
    );
    let _ = writeln!(out, "# TYPE openboxsync_start_time_seconds gauge");
    let _ = writeln!(out, "openboxsync_start_time_seconds {started_at_secs}");

    let _ = writeln!(
        out,
        "# HELP openboxsync_last_sync_timestamp_seconds Unix timestamp of the last completed sync or backup scan (0 if none yet)."
    );
    let _ = writeln!(out, "# TYPE openboxsync_last_sync_timestamp_seconds gauge");
    let _ = writeln!(
        out,
        "openboxsync_last_sync_timestamp_seconds {last_sync_secs}"
    );

    let _ = writeln!(
        out,
        "# HELP openboxsync_metrics_updated_timestamp_seconds Unix timestamp when this metrics snapshot was written."
    );
    let _ = writeln!(
        out,
        "# TYPE openboxsync_metrics_updated_timestamp_seconds gauge"
    );
    let _ = writeln!(
        out,
        "openboxsync_metrics_updated_timestamp_seconds {status_updated_secs}"
    );

    // 2. Aggregate sync roots, backed-up totals, and transfers (zero folder/root names)
    let mut root_mode_counts: BTreeMap<(&'static str, bool), usize> = BTreeMap::new();
    let mut tracked_items_total: u64 = 0;
    for root in &pub_status.roots {
        tracked_items_total = tracked_items_total.saturating_add(root.tracked_items.max(0) as u64);
        let mode_lbl = ALL_SYNC_MODES
            .iter()
            .find_map(|&(m, s)| (m == root.sync_mode).then_some(s))
            .unwrap_or("other");
        *root_mode_counts
            .entry((mode_lbl, root.enabled))
            .or_insert(0) += 1;
    }

    let _ = writeln!(
        out,
        "# HELP openboxsync_roots Number of configured sync/backup roots by sync mode and enabled state."
    );
    let _ = writeln!(out, "# TYPE openboxsync_roots gauge");
    for &(_, mode_lbl) in ALL_SYNC_MODES {
        for enabled in [true, false] {
            let count = root_mode_counts
                .get(&(mode_lbl, enabled))
                .copied()
                .unwrap_or(0);
            let enabled_lbl = if enabled { "true" } else { "false" };
            let _ = writeln!(
                out,
                "openboxsync_roots{{mode=\"{mode_lbl}\",enabled=\"{enabled_lbl}\"}} {count}"
            );
        }
    }

    let _ = writeln!(
        out,
        "# HELP openboxsync_waiting_folders Number of folders waiting for their drive or mount point."
    );
    let _ = writeln!(out, "# TYPE openboxsync_waiting_folders gauge");
    let _ = writeln!(
        out,
        "openboxsync_waiting_folders {}",
        pub_status.waiting_folders
    );

    let tripped_roots = if !pub_status.circuit_breaker_paused_roots.is_empty() {
        pub_status.circuit_breaker_paused_roots.len()
    } else if pub_status.circuit_breaker_deletes.is_some() {
        1
    } else {
        0
    };
    let _ = writeln!(
        out,
        "# HELP openboxsync_circuit_breaker_tripped_roots Number of roots currently paused by the mass-deletion safety guard."
    );
    let _ = writeln!(
        out,
        "# TYPE openboxsync_circuit_breaker_tripped_roots gauge"
    );
    let _ = writeln!(
        out,
        "openboxsync_circuit_breaker_tripped_roots {tripped_roots}"
    );

    let _ = writeln!(
        out,
        "# HELP openboxsync_backed_up_items Total tracked files and folders across all configured roots."
    );
    let _ = writeln!(out, "# TYPE openboxsync_backed_up_items gauge");
    let _ = writeln!(out, "openboxsync_backed_up_items {tracked_items_total}");

    if let Some(files_total) = pub_status.backed_up_files_total {
        let _ = writeln!(
            out,
            "# HELP openboxsync_backed_up_files Total tracked files across all configured roots."
        );
        let _ = writeln!(out, "# TYPE openboxsync_backed_up_files gauge");
        let _ = writeln!(out, "openboxsync_backed_up_files {files_total}");
    }

    if let Some(bytes_total) = pub_status.backed_up_bytes_total {
        let _ = writeln!(
            out,
            "# HELP openboxsync_backed_up_bytes Total tracked file bytes across all configured roots."
        );
        let _ = writeln!(out, "# TYPE openboxsync_backed_up_bytes gauge");
        let _ = writeln!(out, "openboxsync_backed_up_bytes {bytes_total}");
    }

    let _ = writeln!(
        out,
        "# HELP openboxsync_uploaded_bytes_total Cumulative bytes uploaded during the current daemon process lifetime."
    );
    let _ = writeln!(out, "# TYPE openboxsync_uploaded_bytes_total counter");
    let _ = writeln!(
        out,
        "openboxsync_uploaded_bytes_total {}",
        pub_status.upload_bytes_total.unwrap_or(0)
    );

    let _ = writeln!(
        out,
        "# HELP openboxsync_upload_rate_bytes_per_second Rolling upload throughput in bytes per second."
    );
    let _ = writeln!(out, "# TYPE openboxsync_upload_rate_bytes_per_second gauge");
    let _ = writeln!(
        out,
        "openboxsync_upload_rate_bytes_per_second {}",
        pub_status.upload_bytes_per_sec.unwrap_or(0)
    );

    let _ = writeln!(
        out,
        "# HELP openboxsync_in_flight_transfers Currently active file transfers by concurrency lane."
    );
    let _ = writeln!(out, "# TYPE openboxsync_in_flight_transfers gauge");
    let _ = writeln!(
        out,
        "openboxsync_in_flight_transfers{{lane=\"fast\"}} {}",
        if opts.service_up {
            pub_status.fast_in_flight
        } else {
            0
        }
    );
    let _ = writeln!(
        out,
        "openboxsync_in_flight_transfers{{lane=\"heavy\"}} {}",
        if opts.service_up {
            pub_status.heavy_in_flight
        } else {
            0
        }
    );

    let _ = writeln!(
        out,
        "# HELP openboxsync_queued_operations Pending background sync/scan jobs waiting in the durable operation queue."
    );
    let _ = writeln!(out, "# TYPE openboxsync_queued_operations gauge");
    let _ = writeln!(
        out,
        "openboxsync_queued_operations {}",
        pub_status.queued_operations_count
    );

    // 3. Pending, skipped, conflict, and warning counts
    let _ = writeln!(
        out,
        "# HELP openboxsync_pending_items Tracked items currently awaiting upload, download, or error retry."
    );
    let _ = writeln!(out, "# TYPE openboxsync_pending_items gauge");
    for &st_lbl in ALL_PENDING_STATES {
        let count = pub_status
            .pending_items_by_state
            .as_ref()
            .and_then(|m| m.get(st_lbl))
            .copied()
            .unwrap_or(0);
        let _ = writeln!(
            out,
            "openboxsync_pending_items{{state=\"{st_lbl}\"}} {count}"
        );
    }

    let _ = writeln!(
        out,
        "# HELP openboxsync_pending_conflicts Large file conflicts awaiting user resolution."
    );
    let _ = writeln!(out, "# TYPE openboxsync_pending_conflicts gauge");
    let _ = writeln!(
        out,
        "openboxsync_pending_conflicts {}",
        pub_status.pending_conflicts
    );

    let _ = writeln!(
        out,
        "# HELP openboxsync_skipped_uploads Total files currently skipped or rejected by Box."
    );
    let _ = writeln!(out, "# TYPE openboxsync_skipped_uploads gauge");
    let _ = writeln!(
        out,
        "openboxsync_skipped_uploads {}",
        pub_status.rejected_uploads_count
    );

    let mut rej_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    if let Some(ref map) = pub_status.rejected_uploads_by_reason {
        for (raw_reason, &count) in map {
            let norm = normalize_rejection_reason_label(raw_reason);
            *rej_counts.entry(norm).or_insert(0) += count;
        }
    }
    let _ = writeln!(
        out,
        "# HELP openboxsync_skipped_uploads_by_reason Skipped/rejected uploads grouped by fixed reason."
    );
    let _ = writeln!(out, "# TYPE openboxsync_skipped_uploads_by_reason gauge");
    for &reason_lbl in ALL_REJECTION_REASONS {
        let count = rej_counts.get(reason_lbl).copied().unwrap_or(0);
        let _ = writeln!(
            out,
            "openboxsync_skipped_uploads_by_reason{{reason=\"{reason_lbl}\"}} {count}"
        );
    }

    let _ = writeln!(
        out,
        "# HELP openboxsync_warnings Active non-rejection operational warnings."
    );
    let _ = writeln!(out, "# TYPE openboxsync_warnings gauge");
    let _ = writeln!(out, "openboxsync_warnings {}", pub_status.warnings_count);

    let mut warn_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    if let Some(ref map) = pub_status.warning_categories {
        for (raw_cat, &count) in map {
            let norm = normalize_warning_category_label(raw_cat);
            *warn_counts.entry(norm).or_insert(0) += count;
        }
    }
    let _ = writeln!(
        out,
        "# HELP openboxsync_warnings_by_category Active operational warnings grouped by fixed category."
    );
    let _ = writeln!(out, "# TYPE openboxsync_warnings_by_category gauge");
    for &cat_lbl in ALL_WARNING_CATEGORIES {
        let count = warn_counts.get(cat_lbl).copied().unwrap_or(0);
        let _ = writeln!(
            out,
            "openboxsync_warnings_by_category{{category=\"{cat_lbl}\"}} {count}"
        );
    }

    // 4. Open alert incidents
    let _ = writeln!(
        out,
        "# HELP openboxsync_alert_email_verified Whether Box-independent alert email delivery is verified (1=verified, 0=unverified)."
    );
    let _ = writeln!(out, "# TYPE openboxsync_alert_email_verified gauge");
    let _ = writeln!(
        out,
        "openboxsync_alert_email_verified {}",
        u8::from(pub_status.alert_email_verified == Some(true))
    );

    let _ = writeln!(
        out,
        "# HELP openboxsync_open_alerts Total currently open alert incidents."
    );
    let _ = writeln!(out, "# TYPE openboxsync_open_alerts gauge");
    let _ = writeln!(
        out,
        "openboxsync_open_alerts {}",
        pub_status.open_alert_incidents
    );

    let unsnoozed = pub_status
        .unsnoozed_alert_incidents
        .unwrap_or(pub_status.open_alert_incidents);
    let _ = writeln!(
        out,
        "# HELP openboxsync_open_alerts_unsnoozed Actionable (unsnoozed) open alert incidents."
    );
    let _ = writeln!(out, "# TYPE openboxsync_open_alerts_unsnoozed gauge");
    let _ = writeln!(out, "openboxsync_open_alerts_unsnoozed {unsnoozed}");

    let mut alert_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    if let Some(ref map) = pub_status.open_alert_incidents_by_kind {
        for (raw_kind, &count) in map {
            let norm = normalize_alert_kind_label(raw_kind);
            *alert_counts.entry(norm).or_insert(0) += count;
        }
    }
    let _ = writeln!(
        out,
        "# HELP openboxsync_open_alerts_by_kind Open alert incidents grouped by fixed incident kind."
    );
    let _ = writeln!(out, "# TYPE openboxsync_open_alerts_by_kind gauge");
    for &kind in ALL_ALERT_KINDS {
        let lbl = kind.as_str();
        let count = alert_counts.get(lbl).copied().unwrap_or(0);
        let _ = writeln!(
            out,
            "openboxsync_open_alerts_by_kind{{kind=\"{lbl}\"}} {count}"
        );
    }
    if let Some(&other_count) = alert_counts.get("other").filter(|&&c| c > 0) {
        let _ = writeln!(
            out,
            "openboxsync_open_alerts_by_kind{{kind=\"other\"}} {other_count}"
        );
    }

    // 5. Local disk health aggregate counts (zero serials, models, or mount paths)
    let (dh_monitored, dh_healthy, dh_watch, dh_failing, dh_unavail, dh_unacked) =
        match pub_status.disk_health.as_ref() {
            Some(dh) => (
                dh.monitored_count,
                dh.healthy_count,
                dh.watch_count,
                dh.failing_count,
                dh.unavailable_count,
                dh.unacknowledged_trouble_count,
            ),
            None => (0, 0, 0, 0, 0, 0),
        };

    let _ = writeln!(
        out,
        "# HELP openboxsync_disks_monitored Number of local disks monitored by OpenBoxSync."
    );
    let _ = writeln!(out, "# TYPE openboxsync_disks_monitored gauge");
    let _ = writeln!(out, "openboxsync_disks_monitored {dh_monitored}");

    let _ = writeln!(
        out,
        "# HELP openboxsync_disks Local monitored disk counts grouped by health state."
    );
    let _ = writeln!(out, "# TYPE openboxsync_disks gauge");
    let _ = writeln!(out, "openboxsync_disks{{state=\"healthy\"}} {dh_healthy}");
    let _ = writeln!(out, "openboxsync_disks{{state=\"watch\"}} {dh_watch}");
    let _ = writeln!(out, "openboxsync_disks{{state=\"failing\"}} {dh_failing}");
    let _ = writeln!(
        out,
        "openboxsync_disks{{state=\"unavailable\"}} {dh_unavail}"
    );

    let _ = writeln!(
        out,
        "# HELP openboxsync_disks_unacknowledged_trouble Monitored disks in watch or failing state not yet acknowledged."
    );
    let _ = writeln!(out, "# TYPE openboxsync_disks_unacknowledged_trouble gauge");
    let _ = writeln!(out, "openboxsync_disks_unacknowledged_trouble {dh_unacked}");

    // 6. Box API telemetry counters (process lifetime)
    let _ = writeln!(
        out,
        "# HELP openboxsync_api_requests_total Cumulative Box API HTTP requests sent during the current daemon process lifetime."
    );
    let _ = writeln!(out, "# TYPE openboxsync_api_requests_total counter");
    let _ = writeln!(
        out,
        "openboxsync_api_requests_total {}",
        pub_status.api_requests_total.unwrap_or(0)
    );

    let _ = writeln!(
        out,
        "# HELP openboxsync_api_rate_limited_total Cumulative Box API HTTP 429 rate-limit responses during the current daemon process lifetime."
    );
    let _ = writeln!(out, "# TYPE openboxsync_api_rate_limited_total counter");
    let _ = writeln!(
        out,
        "openboxsync_api_rate_limited_total {}",
        pub_status.api_rate_limited_total.unwrap_or(0)
    );

    let _ = writeln!(
        out,
        "# HELP openboxsync_api_retries_total Cumulative Box API request retries during the current daemon process lifetime."
    );
    let _ = writeln!(out, "# TYPE openboxsync_api_retries_total counter");
    let _ = writeln!(
        out,
        "openboxsync_api_retries_total {}",
        pub_status.api_retries_total.unwrap_or(0)
    );

    out
}

/// Atomically writes a rendered `.prom` metrics textfile with `0644` permissions so unprivileged
/// collectors (e.g. `prometheus-node-exporter`) can read it without partial writes.
pub fn write_prometheus_metrics_atomic(target_path: &Path, content: &str) -> io::Result<()> {
    write_file_atomic_preserve_dir(target_path, content.as_bytes(), 0o644)
}

/// Cleanly removes an exported `.prom` metrics file when metrics export is disabled.
/// Returns `Ok(true)` if a file was removed, or `Ok(false)` if it did not exist.
pub fn remove_prometheus_metrics_file(target_path: &Path) -> io::Result<bool> {
    match fs::remove_file(target_path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}
