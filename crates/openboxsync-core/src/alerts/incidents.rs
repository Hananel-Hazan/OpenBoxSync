use super::config::AlertEmailConfig;
use super::transport::{
    build_transport, AlertDeliveryError, AlertDeliveryErrorKind, AlertEmailMessage,
    AlertEmailTransport,
};
use super::{redact_sensitive_text, sanitize_single_line, sanitize_single_line_display};
use crate::db::StateStore;
use chrono::{DateTime, Duration, Local, NaiveTime, SecondsFormat, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Coalesce delay for critical daemon blockers (`10s`) so simultaneous faults bundle into one email.
pub const CRITICAL_COALESCE_SECS: u64 = 10;
/// Coalesce delay for batch/non-critical issues (`60s`) so 500 file rejections emit one summary email.
pub const BATCH_COALESCE_SECS: u64 = 60;
/// Hourly flood protection safety cap (max successful alert emails per rolling 3600s window).
pub const MAX_ALERT_EMAILS_PER_HOUR: usize = 6;
/// Maximum resolved incident rows retained in SQLite `alert_incidents`.
pub const ALERT_INCIDENTS_MAX_RESOLVED_ROWS: usize = 200;
/// Maximum delivery audit rows retained in SQLite `alert_delivery_log` (ring-buffered trigger).
pub const ALERT_DELIVERY_LOG_MAX_ROWS: usize = 100;

/// Retry backoff schedule on transient email transport failures: `5m -> 15m -> 1h`.
pub fn delivery_retry_backoff_secs(retry_count: u32) -> u64 {
    match retry_count {
        0 => 5 * 60,
        1 => 15 * 60,
        _ => 60 * 60,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertIncidentKind {
    AuthRequired,
    PausedNeedsRecovery,
    CircuitBreakerTripped,
    WaitingForDrive,
    DaemonError,
    ConflictPendingUser,
    RejectedUploads,
    OnlineOnlyDirtyUploadFailed,
    SyncFailurePersistent,
    BackupSlaOverdue,
    UnreadableScanDirs,
    ChronicSkippedLiveFiles,
    BlockedBoxChanges,
    SafeCopyFailed,
    DaemonUnreachable,
    DiskHealth,
}

impl AlertIncidentKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AuthRequired => "auth_required",
            Self::PausedNeedsRecovery => "paused_needs_recovery",
            Self::CircuitBreakerTripped => "circuit_breaker_tripped",
            Self::WaitingForDrive => "waiting_for_drive",
            Self::DaemonError => "daemon_error",
            Self::ConflictPendingUser => "conflict_pending_user",
            Self::RejectedUploads => "rejected_uploads",
            Self::OnlineOnlyDirtyUploadFailed => "online_only_dirty_upload_failed",
            Self::SyncFailurePersistent => "sync_failure_persistent",
            Self::BackupSlaOverdue => "backup_sla_overdue",
            Self::UnreadableScanDirs => "unreadable_scan_dirs",
            Self::ChronicSkippedLiveFiles => "chronic_skipped_live_files",
            Self::BlockedBoxChanges => "blocked_box_changes",
            Self::SafeCopyFailed => "safe_copy_failed",
            Self::DaemonUnreachable => "daemon_unreachable",
            Self::DiskHealth => "disk_health",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "auth_required" => Some(Self::AuthRequired),
            "paused_needs_recovery" => Some(Self::PausedNeedsRecovery),
            "circuit_breaker_tripped" => Some(Self::CircuitBreakerTripped),
            "waiting_for_drive" => Some(Self::WaitingForDrive),
            "daemon_error" => Some(Self::DaemonError),
            "conflict_pending_user" => Some(Self::ConflictPendingUser),
            "rejected_uploads" => Some(Self::RejectedUploads),
            "online_only_dirty_upload_failed" => Some(Self::OnlineOnlyDirtyUploadFailed),
            "sync_failure_persistent" => Some(Self::SyncFailurePersistent),
            "backup_sla_overdue" => Some(Self::BackupSlaOverdue),
            "unreadable_scan_dirs" => Some(Self::UnreadableScanDirs),
            "chronic_skipped_live_files" => Some(Self::ChronicSkippedLiveFiles),
            "blocked_box_changes" => Some(Self::BlockedBoxChanges),
            "safe_copy_failed" => Some(Self::SafeCopyFailed),
            "daemon_unreachable" => Some(Self::DaemonUnreachable),
            "disk_health" => Some(Self::DiskHealth),
            _ => None,
        }
    }

    pub fn default_severity(self) -> AlertIncidentSeverity {
        match self {
            Self::AuthRequired
            | Self::PausedNeedsRecovery
            | Self::CircuitBreakerTripped
            | Self::WaitingForDrive
            | Self::DaemonError
            | Self::DaemonUnreachable => AlertIncidentSeverity::Critical,
            Self::ConflictPendingUser
            | Self::RejectedUploads
            | Self::OnlineOnlyDirtyUploadFailed
            | Self::SyncFailurePersistent
            | Self::BackupSlaOverdue
            | Self::UnreadableScanDirs
            | Self::ChronicSkippedLiveFiles
            | Self::BlockedBoxChanges
            | Self::SafeCopyFailed
            | Self::DiskHealth => AlertIncidentSeverity::Warning,
        }
    }

    pub fn coalesce_secs(self) -> u64 {
        match self {
            // Disk health trouble opens an alert right away (10s coalesce bundles multi-disk probes).
            Self::DiskHealth => CRITICAL_COALESCE_SECS,
            _ => match self.default_severity() {
                AlertIncidentSeverity::Critical => CRITICAL_COALESCE_SECS,
                AlertIncidentSeverity::Warning => BATCH_COALESCE_SECS,
            },
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::AuthRequired => "Box Sign-In / Re-Authentication Required",
            Self::PausedNeedsRecovery => "Syncing Paused — Safety Recovery Required",
            Self::CircuitBreakerTripped => "Mass Deletion Safety Guard Triggered",
            Self::WaitingForDrive => "Sync Folder Drive / Mount Missing",
            Self::DaemonError => "Sync Daemon Error",
            Self::ConflictPendingUser => "Large File Conflict Waiting for Choice",
            Self::RejectedUploads => "Files Rejected by Box",
            Self::OnlineOnlyDirtyUploadFailed => "Online-Only Local Edit Upload Failed",
            Self::SyncFailurePersistent => "Repeated Sync Failures",
            Self::BackupSlaOverdue => "Scheduled Backup Overdue",
            Self::UnreadableScanDirs => "Local Files That Cannot Be Read",
            Self::ChronicSkippedLiveFiles => "Files That Change During Every Upload",
            Self::BlockedBoxChanges => "Files From Box That Could Not Be Brought Here",
            Self::SafeCopyFailed => "Daily Safety Backup of Local Records Failed",
            Self::DaemonUnreachable => "OpenBoxSync Daemon Down / Unreachable",
            Self::DiskHealth => "Local Disk Health Warning",
        }
    }

    pub fn global_key(self) -> String {
        self.as_str().to_string()
    }

    pub fn root_key(self, root_id: i64) -> String {
        format!("{}:root:{root_id}", self.as_str())
    }

    /// Stable per-disk incident key (`disk_health:<hashed_disk_id>`), strictly serial-free.
    pub fn disk_key(self, disk_id: &str) -> String {
        format!("{}:{disk_id}", self.as_str())
    }

    /// Returns `true` for ongoing hardware warning kinds (`DiskHealth`) that email once when a
    /// problem first arises, then stay quiet and appear only in the weekly status report unless
    /// the condition deteriorates or changes (or resolves).
    pub fn alerts_only_on_change(self) -> bool {
        matches!(self, Self::DiskHealth)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertIncidentSeverity {
    Warning,
    Critical,
}

impl AlertIncidentSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "warning" => Some(Self::Warning),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }

    pub fn badge(self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::Warning => "WARNING",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertIncidentStatus {
    Open,
    Resolved,
}

impl AlertIncidentStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Resolved => "resolved",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "open" => Some(Self::Open),
            "resolved" => Some(Self::Resolved),
            _ => None,
        }
    }
}

/// Persistent SQLite record in `alert_incidents`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertIncident {
    pub incident_key: String,
    pub kind: AlertIncidentKind,
    pub severity: AlertIncidentSeverity,
    pub status: AlertIncidentStatus,
    pub sync_root_id: Option<i64>,
    pub summary: String,
    pub details: String,
    pub occurrence_count: i64,
    pub first_opened_at: String,
    pub last_seen_at: String,
    pub initial_notified_at: Option<String>,
    pub last_notified_at: Option<String>,
    pub next_notify_at: Option<String>,
    pub retry_count: i64,
    pub last_delivery_error: Option<String>,
    pub snoozed_until: Option<String>,
    pub resolved_at: Option<String>,
    pub resolved_notified_at: Option<String>,
    pub updated_at: String,
    /// Optional canonical semantic fingerprint (e.g. SHA-256 over sorted rejected paths) so
    /// `--until-changed` acknowledgements never wake up due to prose or wording changes across
    /// app upgrades.
    #[serde(default)]
    pub fingerprint: Option<String>,
    /// Legacy SQLite/serde field kept strictly for backward compatibility (always `false` on new
    /// writes; open incidents always repeat daily reminders until resolved or explicitly acked).
    #[serde(default)]
    pub auto_quiet_after_initial: bool,
}

/// Sentinel value stored in `alert_incidents.snoozed_until` when an administrator acknowledges
/// an open incident until its summary/details change (for example, accepting known permanent
/// case-collision skips without receiving daily repeat emails unless new ones appear).
pub const ALERT_SNOOZE_UNTIL_CHANGED: &str = "until_changed";

/// Returns `true` if `raw` requests an "until-changed" incident acknowledgement instead of a
/// timed snooze duration.
pub fn is_snooze_until_changed_token(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "until-changed" | "until_changed" | "untilchanged" | "changed"
    )
}

impl AlertIncident {
    pub fn is_snoozed_at(&self, now: DateTime<Utc>) -> bool {
        match self.snoozed_until.as_deref() {
            Some(ALERT_SNOOZE_UNTIL_CHANGED) => true,
            Some(s) => DateTime::parse_from_rfc3339(s)
                .ok()
                .is_some_and(|until| now < until.with_timezone(&Utc)),
            None => false,
        }
    }

    pub fn is_quiet_until_change(&self) -> bool {
        self.status == AlertIncidentStatus::Open
            && self.kind.alerts_only_on_change()
            && self.initial_notified_at.is_some()
            && self.next_notify_at.is_none()
    }

    pub fn is_due_at(&self, now: DateTime<Utc>) -> bool {
        if self.status != AlertIncidentStatus::Open || self.is_snoozed_at(now) {
            return false;
        }
        match self.next_notify_at.as_deref() {
            Some(ts) => DateTime::parse_from_rfc3339(ts)
                .ok()
                .is_none_or(|due| now >= due.with_timezone(&Utc)),
            None => !self.kind.alerts_only_on_change() || self.initial_notified_at.is_none(),
        }
    }
}

/// Public/IPC DTO mirror of [`AlertIncident`] with precomputed `snoozed` helper boolean.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertIncidentDto {
    pub incident_key: String,
    #[serde(deserialize_with = "kind_or_general")]
    pub kind: AlertIncidentKind,
    pub title: String,
    pub severity: AlertIncidentSeverity,
    pub status: AlertIncidentStatus,
    pub sync_root_id: Option<i64>,
    pub summary: String,
    pub details: String,
    pub occurrence_count: i64,
    pub first_opened_at: String,
    pub last_seen_at: String,
    pub initial_notified_at: Option<String>,
    pub last_notified_at: Option<String>,
    pub next_notify_at: Option<String>,
    pub retry_count: i64,
    pub last_delivery_error: Option<String>,
    pub snoozed_until: Option<String>,
    pub snoozed: bool,
    pub resolved_at: Option<String>,
}

/// A window that was open during an update may not know the newest kinds. The title says enough.
fn kind_or_general<'de, D: serde::Deserializer<'de>>(
    from: D,
) -> Result<AlertIncidentKind, D::Error> {
    let name = String::deserialize(from)?;
    Ok(AlertIncidentKind::parse(&name).unwrap_or(AlertIncidentKind::DaemonError))
}

impl AlertIncidentDto {
    pub fn from_incident(inc: AlertIncident, now: DateTime<Utc>) -> Self {
        let snoozed = inc.is_snoozed_at(now);
        Self {
            title: inc.kind.title().to_string(),
            incident_key: inc.incident_key,
            kind: inc.kind,
            severity: inc.severity,
            status: inc.status,
            sync_root_id: inc.sync_root_id,
            summary: inc.summary,
            details: inc.details,
            occurrence_count: inc.occurrence_count,
            first_opened_at: inc.first_opened_at,
            last_seen_at: inc.last_seen_at,
            initial_notified_at: inc.initial_notified_at,
            last_notified_at: inc.last_notified_at,
            next_notify_at: inc.next_notify_at,
            retry_count: inc.retry_count,
            last_delivery_error: inc.last_delivery_error,
            snoozed_until: inc.snoozed_until,
            snoozed,
            resolved_at: inc.resolved_at,
        }
    }
}

/// Input payload for opening or updating an active incident.
#[derive(Debug, Clone)]
pub struct AlertIncidentUpdate {
    pub incident_key: String,
    pub kind: AlertIncidentKind,
    pub severity: AlertIncidentSeverity,
    pub sync_root_id: Option<i64>,
    pub summary: String,
    pub details: String,
    /// Optional coalesce window override (defaults to `kind.coalesce_secs()`).
    pub coalesce_secs_override: Option<u64>,
    /// Optional canonical semantic fingerprint used by `--until-changed` wake detection.
    pub fingerprint: Option<String>,
}

/// Computes a deterministic compact hex fingerprint over a canonical sequence of strings (order-
/// insensitive once sorted by caller) for upgrade-stable `--until-changed` alert comparison.
pub fn compute_alert_fingerprint(parts: &[String]) -> String {
    let mut hasher = ring::digest::Context::new(&ring::digest::SHA256);
    for part in parts {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
    }
    hex::encode(hasher.finish().as_ref())
}

impl AlertIncidentUpdate {
    pub fn new(
        incident_key: impl Into<String>,
        kind: AlertIncidentKind,
        sync_root_id: Option<i64>,
        summary: impl Into<String>,
        details: impl Into<String>,
    ) -> Self {
        Self {
            incident_key: incident_key.into(),
            kind,
            severity: kind.default_severity(),
            sync_root_id,
            summary: redact_sensitive_text(&sanitize_single_line(&summary.into(), 320)),
            details: redact_sensitive_text(&sanitize_single_line(&details.into(), 2048)),
            coalesce_secs_override: None,
            fingerprint: None,
        }
    }

    pub fn with_fingerprint(mut self, fingerprint: impl Into<String>) -> Self {
        self.fingerprint = Some(fingerprint.into());
        self
    }

    pub fn effective_coalesce_secs(&self) -> u64 {
        self.coalesce_secs_override
            .unwrap_or_else(|| self.kind.coalesce_secs())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertDeliveryRecord {
    pub id: i64,
    pub sent_at: String,
    pub kind: String,
    pub transport: String,
    pub recipients: String,
    pub incident_keys: Vec<String>,
    pub succeeded: bool,
    pub error_kind: Option<String>,
    pub error_message: Option<String>,
}

/// Pure dispatch decision produced by [`evaluate_alert_dispatch_plan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertDispatchPlan {
    /// Nothing is due right now.
    NothingDue,
    /// Send one consolidated email covering all active unsnoozed incidents (triggered because
    /// at least one unsnoozed open incident is due).
    SendOpenDigest {
        incidents: Vec<AlertIncident>,
        is_reminder: bool,
        overflow_note: Option<String>,
    },
    /// All previously notified incidents have resolved; send one concise "All Clear" notice.
    SendResolvedAllClear {
        resolved_incidents: Vec<AlertIncident>,
    },
    /// Hourly flood cap (`MAX_ALERT_EMAILS_PER_HOUR`) reached; hold until the next window opens.
    DeferredByHourlyCap { recent_sent_last_hour: usize },
}

/// Pure, deterministic evaluator deciding whether an alert email or "All Clear" email should be
/// dispatched right now, enforcing burst coalescing, snooze windows, daily consolidation, and
/// the rolling hourly flood safety cap (`MAX_ALERT_EMAILS_PER_HOUR`).
pub fn evaluate_alert_dispatch_plan(
    open_incidents: &[AlertIncident],
    pending_resolved_notified: &[AlertIncident],
    recent_successful_last_hour: usize,
    config: &AlertEmailConfig,
    now: DateTime<Utc>,
) -> AlertDispatchPlan {
    if !config.is_verified_and_active() {
        return AlertDispatchPlan::NothingDue;
    }

    let active_unsnoozed: Vec<AlertIncident> = open_incidents
        .iter()
        .filter(|i| {
            i.status == AlertIncidentStatus::Open
                && !i.is_snoozed_at(now)
                && !i.is_quiet_until_change()
        })
        .cloned()
        .collect();

    let any_due = active_unsnoozed.iter().any(|i| i.is_due_at(now));

    if any_due {
        if recent_successful_last_hour >= MAX_ALERT_EMAILS_PER_HOUR {
            return AlertDispatchPlan::DeferredByHourlyCap {
                recent_sent_last_hour: recent_successful_last_hour,
            };
        }
        // Sort critical before warning, then oldest-first.
        let mut consolidated = active_unsnoozed;
        consolidated.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.first_opened_at.cmp(&b.first_opened_at))
                .then_with(|| a.incident_key.cmp(&b.incident_key))
        });
        let is_reminder = consolidated
            .iter()
            .all(|i| i.initial_notified_at.is_some() && !i.kind.alerts_only_on_change());
        let overflow_note = (recent_successful_last_hour + 1 >= MAX_ALERT_EMAILS_PER_HOUR).then(|| {
            format!(
                "Hourly alert cap ({MAX_ALERT_EMAILS_PER_HOUR} emails/hour) reached; further immediate updates will be batched into the next window or daily reminder."
            )
        });
        return AlertDispatchPlan::SendOpenDigest {
            incidents: consolidated,
            is_reminder,
            overflow_note,
        };
    }

    // Only send "Resolved / All Clear" when NO unsnoozed open incidents remain AND at least one
    // previously-emailed resolved incident is due (honoring durable failure retry backoff).
    let any_resolved_due = pending_resolved_notified.iter().any(|inc| {
        inc.next_notify_at
            .as_deref()
            .and_then(|ts| DateTime::parse_from_rfc3339(ts).ok())
            .map(|dt| dt.with_timezone(&Utc))
            .is_none_or(|due| due <= now)
    });
    if active_unsnoozed.is_empty() && config.send_resolved_emails && any_resolved_due {
        if recent_successful_last_hour >= MAX_ALERT_EMAILS_PER_HOUR {
            return AlertDispatchPlan::DeferredByHourlyCap {
                recent_sent_last_hour: recent_successful_last_hour,
            };
        }
        return AlertDispatchPlan::SendResolvedAllClear {
            resolved_incidents: pending_resolved_notified.to_vec(),
        };
    }

    AlertDispatchPlan::NothingDue
}

/// Computes the next scheduled reminder timestamp in UTC, honoring an optional preferred local
/// digest hour (e.g. `08:00`) while guaranteeing at least `reminder_interval_secs / 2` spacing.
pub fn compute_next_reminder_at(
    now: DateTime<Utc>,
    reminder_interval_secs: u64,
    preferred_digest_hour_local: Option<u8>,
) -> DateTime<Utc> {
    let base_secs = reminder_interval_secs.max(super::config::MIN_ALERT_REMINDER_INTERVAL_SECS);
    let default_next = now + Duration::seconds(base_secs as i64);

    let Some(hour) = preferred_digest_hour_local.filter(|&h| h <= 23) else {
        return default_next;
    };
    let Some(target_time) = NaiveTime::from_hms_opt(u32::from(hour), 0, 0) else {
        return default_next;
    };

    let min_next = now + Duration::seconds((base_secs / 2).max(60) as i64);
    let local_min = min_next.with_timezone(&Local);
    let mut candidate_date = local_min.date_naive();
    for _ in 0..3 {
        let naive = candidate_date.and_time(target_time);
        if let Some(local_dt) = Local
            .from_local_datetime(&naive)
            .earliest()
            .or_else(|| Local.from_local_datetime(&naive).latest())
        {
            let utc_dt = local_dt.with_timezone(&Utc);
            if utc_dt >= min_next {
                return utc_dt;
            }
        }
        if let Some(next_day) = candidate_date.succ_opt() {
            candidate_date = next_day;
        } else {
            break;
        }
    }
    default_next
}

/// Parses human-friendly snooze durations (`30m`, `12h`, `7d`, `1w`, or raw seconds).
pub fn parse_snooze_duration_secs(raw: &str) -> Result<u64, String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Err("snooze duration cannot be empty".to_string());
    }
    let (num_part, mult) = if let Some(n) = s.strip_suffix('w') {
        (n, 7 * 24 * 3600u64)
    } else if let Some(n) = s.strip_suffix('d') {
        (n, 24 * 3600u64)
    } else if let Some(n) = s.strip_suffix('h') {
        (n, 3600u64)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60u64)
    } else if let Some(n) = s.strip_suffix('s') {
        (n, 1u64)
    } else {
        (s.as_str(), 1u64)
    };
    let val: u64 = num_part
        .trim()
        .parse()
        .map_err(|_| format!("invalid duration `{raw}` (examples: `2h`, `24h`, `7d`, `30d`)"))?;
    if val == 0 {
        return Err("snooze duration must be greater than zero".to_string());
    }
    let secs = val
        .checked_mul(mult)
        .ok_or_else(|| format!("snooze duration `{raw}` is too large"))?;
    // Cap at 365 days so timestamps stay sane.
    Ok(secs.min(365 * 24 * 3600))
}

pub fn format_duration_brief(secs: i64) -> String {
    let s = secs.max(0);
    if s < 60 {
        format!("{s}s")
    } else if s < 3600 {
        format!("{}m", s / 60)
    } else if s < 86_400 {
        let h = s / 3600;
        let m = (s % 3600) / 60;
        if m == 0 {
            format!("{h}h")
        } else {
            format!("{h}h {m}m")
        }
    } else {
        let d = s / 86_400;
        let h = (s % 86_400) / 3600;
        if h == 0 {
            format!("{d}d")
        } else {
            format!("{d}d {h}h")
        }
    }
}

pub fn compose_verification_email_message(
    config: &AlertEmailConfig,
    recipient: &str,
    code: &str,
    host: &str,
) -> AlertEmailMessage {
    let subject = format!("[OpenBoxSync] Verification code {code} for {host}");
    let body = format!(
        "OpenBoxSync Alert Email Verification\n\
         =====================================\n\n\
         Host:      {host}\n\
         Recipient: {recipient}\n\
         Code:      {code}\n\n\
         Enter this 6-digit code in OpenBoxSync to confirm alert emails reach your inbox:\n\
           openboxsync alerts verify {code}\n\n\
         This code expires in 15 minutes (max 5 attempts).\n\
         If you did not request this code, you can ignore this message.\n\n\
         --\n\
         {}\n",
        crate::UNOFFICIAL_NOTICE
    );
    AlertEmailMessage::new(
        config.from_address.clone(),
        config.from_name.clone(),
        vec![recipient.to_string()],
        subject,
        body,
    )
}

pub fn compose_test_alert_email_message(
    config: &AlertEmailConfig,
    host: &str,
) -> AlertEmailMessage {
    let now_str = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let subject = format!("[OpenBoxSync] Test alert email from {host}");
    let body = format!(
        "OpenBoxSync Test Alert\n\
         ======================\n\n\
         This is a test alert from OpenBoxSync v{} on host `{host}`.\n\
         Time (UTC): {now_str}\n\
         Transport:  {}\n\
         Reminders:  Every {}\n\n\
         Your verified alert email is working properly. If syncing ever encounters a persistent\n\
         error, auth expiration, missing drive, or overdue backup, OpenBoxSync will email you\n\
         and repeat a consolidated reminder until the issue is fixed.\n\n\
         --\n\
         {}\n",
        crate::APP_VERSION,
        config.transport.redacted_summary(),
        format_duration_brief(config.reminder_interval_secs as i64),
        crate::UNOFFICIAL_NOTICE
    );
    AlertEmailMessage::new(
        config.from_address.clone(),
        config.from_name.clone(),
        config.recipients.clone(),
        subject,
        body,
    )
}

pub fn compose_alert_email_message(
    config: &AlertEmailConfig,
    host: &str,
    incidents: &[AlertIncident],
    is_reminder: bool,
    overflow_note: Option<&str>,
    now: DateTime<Utc>,
) -> AlertEmailMessage {
    compose_alert_email_message_with_mode(
        config,
        host,
        incidents,
        is_reminder,
        overflow_note,
        false,
        now,
    )
}

pub fn compose_alert_email_message_with_mode(
    config: &AlertEmailConfig,
    host: &str,
    incidents: &[AlertIncident],
    is_reminder: bool,
    overflow_note: Option<&str>,
    system_mode: bool,
    now: DateTime<Utc>,
) -> AlertEmailMessage {
    let has_critical = incidents
        .iter()
        .any(|i| i.severity == AlertIncidentSeverity::Critical);
    let prefix = if is_reminder {
        "Daily Reminder"
    } else if has_critical {
        "ACTION REQUIRED"
    } else {
        "Warning"
    };
    let subject = if incidents.len() == 1 {
        format!(
            "[OpenBoxSync][{prefix}] {host}: {}",
            incidents[0].kind.title()
        )
    } else {
        format!(
            "[OpenBoxSync][{prefix}] {host}: {} unresolved sync issue(s)",
            incidents.len()
        )
    };

    let now_str = now.to_rfc3339_opts(SecondsFormat::Secs, true);
    let all_change_only =
        !incidents.is_empty() && incidents.iter().all(|i| i.kind.alerts_only_on_change());
    let any_change_only = incidents.iter().any(|i| i.kind.alerts_only_on_change());

    let mut body = format!(
        "OpenBoxSync Alert Summary ({prefix})\n\
         ========================================\n\
         Host:       {host}\n\
         Version:    v{}\n\
         Time (UTC): {now_str}\n\
         Open Count: {}\n\n",
        crate::APP_VERSION,
        incidents.len()
    );

    if all_change_only {
        let any_previously_alerted = incidents.iter().any(|i| i.initial_notified_at.is_some());
        if any_previously_alerted {
            body.push_str(
                "One of your local hard drives changed status or got worse since we last warned you.\n\
                 OpenBoxSync is still running to protect your files. Details in plain English are below.\n\n",
            );
        } else {
            body.push_str(
                "OpenBoxSync noticed a health warning on one of your local hard drives.\n\
                 Your files are still being backed up normally. Details in plain English are below.\n\n",
            );
        }
    }

    for (idx, inc) in incidents.iter().enumerate() {
        let open_for = DateTime::parse_from_rfc3339(&inc.first_opened_at)
            .ok()
            .map(|t| {
                format_duration_brief(
                    now.signed_duration_since(t.with_timezone(&Utc))
                        .num_seconds(),
                )
            })
            .unwrap_or_else(|| "recently".to_string());
        let clean_summary = sanitize_single_line_display(&redact_sensitive_text(&inc.summary));
        body.push_str(&format!(
            "{}. [{}] {}\n\
                Key:         {}\n\
                Open For:    {} (seen {} time(s))\n\
                Summary:     {}\n",
            idx + 1,
            inc.severity.badge(),
            inc.kind.title(),
            inc.incident_key,
            open_for,
            inc.occurrence_count.max(1),
            clean_summary,
        ));
        if inc.kind.alerts_only_on_change() {
            if let Some(ref first_ts) = inc.initial_notified_at {
                let first_label = DateTime::parse_from_rfc3339(first_ts)
                    .ok()
                    .map(|dt| {
                        dt.with_timezone(&Local)
                            .format("%a %b %-d, %Y %H:%M")
                            .to_string()
                    })
                    .unwrap_or_else(|| first_ts.clone());
                body.push_str(&format!(
                    "History:     First warned on {first_label} — alerting again because the drive status changed or got worse.\n"
                ));
            }
        }
        let clean_details =
            sanitize_single_line_display(&redact_sensitive_text(inc.details.trim()));
        if !clean_details.is_empty() {
            body.push_str(&format!("Details:     {clean_details}\n"));
        }
        body.push('\n');
    }

    if let Some(note) = overflow_note {
        body.push_str(&format!("Note: {note}\n\n"));
    }

    let admin_cmd = if system_mode {
        "sudo openboxsync --system"
    } else {
        "openboxsync"
    };
    let status_cmd = if system_mode {
        "openboxsync --system status"
    } else {
        "openboxsync status"
    };
    let has_cb = incidents
        .iter()
        .any(|i| i.kind == AlertIncidentKind::CircuitBreakerTripped);
    let has_auth = incidents
        .iter()
        .any(|i| i.kind == AlertIncidentKind::AuthRequired);
    let has_recovery = incidents
        .iter()
        .any(|i| i.kind == AlertIncidentKind::PausedNeedsRecovery);
    let has_conflicts = incidents
        .iter()
        .any(|i| i.kind == AlertIncidentKind::ConflictPendingUser);
    let has_disk_health = incidents
        .iter()
        .any(|i| i.kind == AlertIncidentKind::DiskHealth);
    let rejected_incidents: Vec<&AlertIncident> = incidents
        .iter()
        .filter(|i| i.kind == AlertIncidentKind::RejectedUploads)
        .collect();

    body.push_str("Recommended next steps:\n");
    body.push_str(&format!("- Inspect live sync health:   {status_cmd}\n"));
    if has_cb {
        body.push_str(&format!(
            "- Review blocked deletions:   {admin_cmd} circuit-breaker status\n\
             - Resolve safety pause:       {admin_cmd} circuit-breaker approve|restore|skip\n"
        ));
    }
    if has_auth {
        body.push_str(&format!(
            "- Re-authenticate with Box:   {admin_cmd} auth-test\n"
        ));
    }
    if has_recovery {
        body.push_str(&format!(
            "- Inspect recovery issues:    {admin_cmd} recovery status\n"
        ));
    }
    if has_conflicts {
        body.push_str(&format!(
            "- Review large conflicts:     {admin_cmd} conflicts list\n"
        ));
    }
    if has_disk_health {
        body.push_str(&format!(
            "- Inspect local disk health:  {admin_cmd} disks\n"
        ));
    }
    if !rejected_incidents.is_empty() {
        let has_reason = |label: &str| {
            rejected_incidents
                .iter()
                .any(|inc| inc.details.contains(label))
        };
        let mut emitted_specific = false;
        if has_reason("Invalid Box Name") || has_reason("Case Collision") {
            body.push_str(&format!(
                "- Fix or ignore skipped names: rename/ignore incompatible or case-colliding names, or on backup roots enable `{admin_cmd} roots set-name-policy <ROOT> safe-map`\n"
            ));
            emitted_specific = true;
        }
        if has_reason("413 File Size Limit") {
            body.push_str(&format!(
                "- Handle oversized files (413): ignore/archive oversized files, or on backup roots enable `{admin_cmd} roots set-oversized-policy <ROOT> split`\n"
            ));
            emitted_specific = true;
        }
        if has_reason("507 Quota Full") {
            body.push_str(&format!(
                "- Resolve Box quota full (507): free space on Box or upgrade Box storage quota, then retry (`{admin_cmd} activity --retry-failed`)\n"
            ));
            emitted_specific = true;
        }
        if has_reason("403 Read-Only") {
            body.push_str(
                "- Check folder permissions (403): verify Box folder write permissions or move edits out of read-only shared folders\n",
            );
            emitted_specific = true;
        }
        if has_reason("403 Security Filter") {
            body.push_str(&format!(
                "- Box security filter block (403): Box edge security filter blocked the file; ignore/repackage locally, or on backup roots enable `{admin_cmd} roots set-name-policy <ROOT> safe-map` for automatic reversible `.gz` backup wrapping\n"
            ));
            emitted_specific = true;
        }
        if has_reason("409 Name Conflict") {
            body.push_str(&format!(
                "- Resolve name conflict (409): inspect the conflicting existing item on Box or retry (`{admin_cmd} activity --retry-failed`)\n"
            ));
            emitted_specific = true;
        }
        if !emitted_specific {
            body.push_str(&format!(
                "- Inspect skipped uploads:    review rejected files and retry or ignore them (`{admin_cmd} activity --retry-failed`)\n"
            ));
        }
    }
    let repeat_note = if all_change_only {
        "How future updates work: You will NOT get daily reminder emails about this drive while its status stays the same. It will continue to appear in your regular weekly status report so you can keep track, and OpenBoxSync will email you right away if the drive gets worse, changes, or is replaced.".to_string()
    } else if any_change_only {
        format!(
            "OpenBoxSync will repeat one consolidated reminder every {} for unresolved sync issues until they are fixed or explicitly acknowledged (`{admin_cmd} alerts ack <KEY> --until-changed` or `--for 7d`). Drive health warnings are not repeated daily unless the drive gets worse or changes, and otherwise appear in your weekly status report.",
            format_duration_brief(config.reminder_interval_secs as i64)
        )
    } else {
        format!(
            "OpenBoxSync will repeat one consolidated reminder every {} until all open issues are resolved or explicitly acknowledged (`{admin_cmd} alerts ack <KEY> --until-changed` or `--for 7d`).",
            format_duration_brief(config.reminder_interval_secs as i64)
        )
    };
    body.push_str(&format!(
        "- List active alert issues:   {admin_cmd} alerts incidents\n\
         - Snooze a known issue:       {admin_cmd} alerts ack <KEY> --for 7d\n\
         - Quiet until issue changes:  {admin_cmd} alerts ack <KEY> --until-changed\n\n\
         {repeat_note}\n\n\
         --\n\
         {}\n",
        crate::UNOFFICIAL_NOTICE
    ));

    AlertEmailMessage::new(
        config.from_address.clone(),
        config.from_name.clone(),
        config.recipients.clone(),
        subject,
        body,
    )
}

pub fn compose_resolved_email_message(
    config: &AlertEmailConfig,
    host: &str,
    resolved_incidents: &[AlertIncident],
    now: DateTime<Utc>,
) -> AlertEmailMessage {
    let now_str = now.to_rfc3339_opts(SecondsFormat::Secs, true);
    let subject = format!("[OpenBoxSync][Resolved] {host}: All clear");
    let mut body = format!(
        "OpenBoxSync Resolved / All Clear\n\
         ================================\n\
         Host:       {host}\n\
         Version:    v{}\n\
         Time (UTC): {now_str}\n\n\
         The following previously alerted issue(s) are now resolved and daily reminders have stopped:\n\n",
        crate::APP_VERSION
    );
    for (idx, inc) in resolved_incidents.iter().enumerate() {
        body.push_str(&format!(
            "{}. {} ({})\n   Last summary: {}\n",
            idx + 1,
            inc.kind.title(),
            inc.incident_key,
            sanitize_single_line_display(&redact_sensitive_text(&inc.summary))
        ));
    }
    body.push_str(&format!("\n--\n{}\n", crate::UNOFFICIAL_NOTICE));

    AlertEmailMessage::new(
        config.from_address.clone(),
        config.from_name.clone(),
        config.recipients.clone(),
        subject,
        body,
    )
}

/// Result of running one [`dispatch_due_alert_emails`] evaluation & delivery cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertDispatchOutcome {
    NothingDue,
    DeferredByHourlyCap {
        recent_sent_last_hour: usize,
    },
    SentOpenDigest {
        incident_keys: Vec<String>,
        is_reminder: bool,
    },
    SentResolvedAllClear {
        incident_keys: Vec<String>,
    },
    DeliveryFailed {
        incident_keys: Vec<String>,
        error: String,
    },
}

/// Shared end-to-end alert dispatch transaction used identically by the live daemon background
/// loop and offline `openboxsync status --check --email-on-failure` watchdog invocations.
///
/// Guarantees:
/// - `0` SQLite queries when `store.may_have_pending_alert_work()` is `false`.
/// - Advances reminder timestamps ONLY after transport delivery returns `Ok(())`.
/// - Persists durable backoff (`5m -> 15m -> 1h`) on transport failure so outages never drop alerts.
/// - Records every attempt in ring-buffered `alert_delivery_log`.
pub async fn dispatch_due_alert_emails(
    store: &StateStore,
    config: &AlertEmailConfig,
    host: &str,
    transport_override: Option<Arc<dyn AlertEmailTransport>>,
    now: DateTime<Utc>,
) -> Result<AlertDispatchOutcome, AlertDeliveryError> {
    dispatch_due_alert_emails_with_mode(store, config, host, false, transport_override, now).await
}

/// Same as [`dispatch_due_alert_emails`], with explicit `system_mode` formatting so headless
/// `--system` services include `sudo openboxsync --system` commands in alert email instructions.
pub async fn dispatch_due_alert_emails_with_mode(
    store: &StateStore,
    config: &AlertEmailConfig,
    host: &str,
    system_mode: bool,
    transport_override: Option<Arc<dyn AlertEmailTransport>>,
    now: DateTime<Utc>,
) -> Result<AlertDispatchOutcome, AlertDeliveryError> {
    if !config.is_verified_and_active() || !store.may_have_pending_alert_work() {
        return Ok(AlertDispatchOutcome::NothingDue);
    }

    let open_incidents = store.list_open_alert_incidents().unwrap_or_default();
    let pending_resolved = store
        .list_pending_resolved_alert_notifications()
        .unwrap_or_default();

    // If user disabled resolved emails, silently clear pending resolved flags so the lock-free
    // hint returns to `false` once no open incidents remain.
    if open_incidents.is_empty() && !config.send_resolved_emails && !pending_resolved.is_empty() {
        let keys: Vec<String> = pending_resolved
            .iter()
            .map(|i| i.incident_key.clone())
            .collect();
        let _ = store.mark_alert_incidents_resolved_notified(&keys, now);
        return Ok(AlertDispatchOutcome::NothingDue);
    }

    let recent_sent = store
        .count_successful_alert_deliveries_since(now - Duration::hours(1))
        .unwrap_or(0);

    let plan =
        evaluate_alert_dispatch_plan(&open_incidents, &pending_resolved, recent_sent, config, now);

    if matches!(
        plan,
        AlertDispatchPlan::SendOpenDigest { .. } | AlertDispatchPlan::SendResolvedAllClear { .. }
    ) {
        // A mail that cannot be noted as sent would go out again at every check.
        store.prove_writable().map_err(|err| {
            AlertDeliveryError::new(
                AlertDeliveryErrorKind::MailerUnavailable,
                format!("not mailed, because it could not be noted as sent: {err}"),
                None,
            )
        })?;
    }

    match plan {
        AlertDispatchPlan::NothingDue => Ok(AlertDispatchOutcome::NothingDue),
        AlertDispatchPlan::DeferredByHourlyCap {
            recent_sent_last_hour,
        } => Ok(AlertDispatchOutcome::DeferredByHourlyCap {
            recent_sent_last_hour,
        }),
        AlertDispatchPlan::SendOpenDigest {
            incidents,
            is_reminder,
            overflow_note,
        } => {
            let transport = match transport_override {
                Some(t) => t,
                None => build_transport(&config.transport)?,
            };
            let keys: Vec<String> = incidents.iter().map(|i| i.incident_key.clone()).collect();
            let delivery_kind = if is_reminder { "reminder" } else { "alert" };
            let msg = compose_alert_email_message_with_mode(
                config,
                host,
                &incidents,
                is_reminder,
                overflow_note.as_deref(),
                system_mode,
                now,
            );
            match transport.send_email(&msg).await {
                Ok(()) => {
                    let next_at = compute_next_reminder_at(
                        now,
                        config.reminder_interval_secs,
                        config.preferred_digest_hour_local,
                    );
                    let _ = store.mark_alert_incidents_delivered(&keys, next_at, now);
                    let _ = store.record_alert_delivery(
                        delivery_kind,
                        transport.kind_label(),
                        &config.recipients,
                        &keys,
                        true,
                        None,
                        None,
                        now,
                    );
                    Ok(AlertDispatchOutcome::SentOpenDigest {
                        incident_keys: keys,
                        is_reminder,
                    })
                }
                Err(err) => {
                    let summary = err.friendly_summary();
                    let _ = store.mark_alert_incidents_delivery_failed(&keys, &summary, now);
                    let _ = store.record_alert_delivery(
                        delivery_kind,
                        transport.kind_label(),
                        &config.recipients,
                        &keys,
                        false,
                        Some(err.kind.as_str()),
                        Some(&summary),
                        now,
                    );
                    Ok(AlertDispatchOutcome::DeliveryFailed {
                        incident_keys: keys,
                        error: summary,
                    })
                }
            }
        }
        AlertDispatchPlan::SendResolvedAllClear { resolved_incidents } => {
            let transport = match transport_override {
                Some(t) => t,
                None => build_transport(&config.transport)?,
            };
            let keys: Vec<String> = resolved_incidents
                .iter()
                .map(|i| i.incident_key.clone())
                .collect();
            let msg = compose_resolved_email_message(config, host, &resolved_incidents, now);
            match transport.send_email(&msg).await {
                Ok(()) => {
                    let _ = store.mark_alert_incidents_resolved_notified(&keys, now);
                    let _ = store.record_alert_delivery(
                        "resolved",
                        transport.kind_label(),
                        &config.recipients,
                        &keys,
                        true,
                        None,
                        None,
                        now,
                    );
                    Ok(AlertDispatchOutcome::SentResolvedAllClear {
                        incident_keys: keys,
                    })
                }
                Err(err) => {
                    let summary = err.friendly_summary();
                    let _ = store.mark_alert_incidents_delivery_failed(&keys, &summary, now);
                    let _ = store.record_alert_delivery(
                        "resolved",
                        transport.kind_label(),
                        &config.recipients,
                        &keys,
                        false,
                        Some(err.kind.as_str()),
                        Some(&summary),
                        now,
                    );
                    Ok(AlertDispatchOutcome::DeliveryFailed {
                        incident_keys: keys,
                        error: summary,
                    })
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerts::config::{
        AlertEmailConfigureRequest, AlertTransportConfig, SendmailConfig,
        DEFAULT_ALERT_REMINDER_INTERVAL_SECS,
    };

    #[test]
    fn test_a_kind_from_a_newer_version_is_shown_as_a_general_problem() {
        let update = AlertIncidentUpdate::new(
            "key".to_string(),
            AlertIncidentKind::BlockedBoxChanges,
            None,
            "summary",
            "details".to_string(),
        );
        let store = crate::db::StateStore::open_in_memory().unwrap();
        let alert = store.upsert_open_alert_incident(&update, Utc::now());
        let mut sent =
            serde_json::to_value(AlertIncidentDto::from_incident(alert.unwrap(), Utc::now()))
                .unwrap();
        let read = |sent| serde_json::from_value::<AlertIncidentDto>(sent).unwrap();
        assert_eq!(
            read(sent.clone()).kind,
            AlertIncidentKind::BlockedBoxChanges
        );
        sent["kind"] = "something_new".into();
        assert_eq!(read(sent.clone()).kind, AlertIncidentKind::DaemonError);
        assert_eq!(
            read(sent).title,
            AlertIncidentKind::BlockedBoxChanges.title()
        );
    }

    fn verified_cfg() -> AlertEmailConfig {
        let now = Utc::now();
        let mut cfg = AlertEmailConfigureRequest {
            enabled: true,
            recipients: vec!["admin@example.com".to_string()],
            from_address: "alerts@example.com".to_string(),
            from_name: None,
            transport: AlertTransportConfig::Sendmail(SendmailConfig::default()),
            reminder_interval_secs: DEFAULT_ALERT_REMINDER_INTERVAL_SECS,
            preferred_digest_hour_local: None,
            send_resolved_emails: true,
            weekly_report: None,
        }
        .into_merged_config(None)
        .unwrap();
        let code = cfg
            .issue_verification_challenge("admin@example.com", now)
            .unwrap();
        cfg.verify_code(Some("admin@example.com"), &code, now)
            .unwrap();
        cfg
    }

    fn make_incident(
        key: &str,
        kind: AlertIncidentKind,
        now: DateTime<Utc>,
        due_offset_secs: i64,
        notified: bool,
    ) -> AlertIncident {
        let ts = now.to_rfc3339_opts(SecondsFormat::Secs, true);
        let due =
            (now + Duration::seconds(due_offset_secs)).to_rfc3339_opts(SecondsFormat::Secs, true);
        AlertIncident {
            incident_key: key.to_string(),
            kind,
            severity: kind.default_severity(),
            status: AlertIncidentStatus::Open,
            sync_root_id: None,
            summary: format!("Summary for {key}"),
            details: String::new(),
            occurrence_count: 1,
            first_opened_at: ts.clone(),
            last_seen_at: ts.clone(),
            initial_notified_at: notified.then(|| ts.clone()),
            last_notified_at: notified.then(|| ts.clone()),
            next_notify_at: Some(due),
            retry_count: 0,
            last_delivery_error: None,
            snoozed_until: None,
            resolved_at: None,
            resolved_notified_at: None,
            updated_at: ts,
            fingerprint: None,
            auto_quiet_after_initial: false,
        }
    }

    #[test]
    fn test_dispatch_plan_coalesce_snooze_hourly_cap_and_all_clear() {
        let now = Utc::now();
        let cfg = verified_cfg();

        // Not due yet (still inside coalesce window).
        let inc1 = make_incident(
            "auth_required",
            AlertIncidentKind::AuthRequired,
            now,
            10,
            false,
        );
        assert_eq!(
            evaluate_alert_dispatch_plan(std::slice::from_ref(&inc1), &[], 0, &cfg, now),
            AlertDispatchPlan::NothingDue
        );

        // Once due, consolidates with any other active unsnoozed incident.
        let inc_due = make_incident(
            "auth_required",
            AlertIncidentKind::AuthRequired,
            now,
            -1,
            false,
        );
        let inc_warn = make_incident(
            "rejected_uploads:root:1",
            AlertIncidentKind::RejectedUploads,
            now,
            30,
            false,
        );
        match evaluate_alert_dispatch_plan(&[inc_warn, inc_due], &[], 0, &cfg, now) {
            AlertDispatchPlan::SendOpenDigest {
                incidents,
                is_reminder,
                ..
            } => {
                assert_eq!(incidents.len(), 2);
                assert_eq!(incidents[0].severity, AlertIncidentSeverity::Critical);
                assert!(!is_reminder);
            }
            other => panic!("expected SendOpenDigest, got {other:?}"),
        }

        // Snoozed incident suppresses reminder.
        let mut snoozed = make_incident(
            "auth_required",
            AlertIncidentKind::AuthRequired,
            now,
            -1,
            true,
        );
        snoozed.snoozed_until =
            Some((now + Duration::hours(24)).to_rfc3339_opts(SecondsFormat::Secs, true));
        assert_eq!(
            evaluate_alert_dispatch_plan(&[snoozed], &[], 0, &cfg, now),
            AlertDispatchPlan::NothingDue
        );

        // Hourly flood cap defers delivery.
        let inc_due2 = make_incident(
            "daemon_error",
            AlertIncidentKind::DaemonError,
            now,
            -1,
            false,
        );
        assert_eq!(
            evaluate_alert_dispatch_plan(&[inc_due2], &[], MAX_ALERT_EMAILS_PER_HOUR, &cfg, now),
            AlertDispatchPlan::DeferredByHourlyCap {
                recent_sent_last_hour: MAX_ALERT_EMAILS_PER_HOUR
            }
        );

        // Resolved previously-notified incident with zero open incidents emits All Clear.
        let mut resolved = make_incident(
            "auth_required",
            AlertIncidentKind::AuthRequired,
            now,
            -1,
            true,
        );
        resolved.status = AlertIncidentStatus::Resolved;
        resolved.resolved_at = Some(now.to_rfc3339_opts(SecondsFormat::Secs, true));
        match evaluate_alert_dispatch_plan(&[], &[resolved], 0, &cfg, now) {
            AlertDispatchPlan::SendResolvedAllClear { resolved_incidents } => {
                assert_eq!(resolved_incidents.len(), 1);
            }
            other => panic!("expected SendResolvedAllClear, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_snooze_duration_secs() {
        assert_eq!(parse_snooze_duration_secs("30m").unwrap(), 1800);
        assert_eq!(parse_snooze_duration_secs("24h").unwrap(), 86_400);
        assert_eq!(parse_snooze_duration_secs("7d").unwrap(), 7 * 86_400);
        assert_eq!(parse_snooze_duration_secs("2w").unwrap(), 14 * 86_400);
        assert!(parse_snooze_duration_secs("0d").is_err());
        assert!(parse_snooze_duration_secs("abc").is_err());
    }

    #[test]
    fn test_alert_incident_and_email_sanitize_newlines_and_control_chars() {
        let now = Utc::now();
        let cfg = verified_cfg();

        let upd = AlertIncidentUpdate::new(
            "rejected_uploads:root:1",
            AlertIncidentKind::RejectedUploads,
            Some(1),
            "1 file rejected\nin 'Data'\r\x07",
            "Examples: bad\nfile\r\tname.txt",
        );
        assert!(!upd.summary.contains('\n'));
        assert!(!upd.summary.contains('\r'));
        assert!(!upd.details.contains('\n'));
        assert!(!upd.details.contains('\r'));
        assert_eq!(upd.details, "Examples: bad file name.txt");

        // Legacy stored incident containing raw newlines still renders on one line per field.
        let mut legacy = make_incident(
            "rejected_uploads:root:1",
            AlertIncidentKind::RejectedUploads,
            now,
            -1,
            false,
        );
        legacy.summary = "Line A\nLine B\r\nLine C".to_string();
        legacy.details = "File: foo\nbar\tbaz".to_string();
        legacy.auto_quiet_after_initial = true;

        let msg = compose_alert_email_message_with_mode(
            &cfg,
            "lab-host",
            std::slice::from_ref(&legacy),
            false,
            None,
            false,
            now,
        );
        assert!(msg
            .body_text
            .contains("Summary:     Line A Line B Line C\n"));
        assert!(msg.body_text.contains("Details:     File: foo bar baz\n"));
        assert!(msg
            .body_text
            .contains("until all open issues are resolved or explicitly acknowledged"));
        assert!(!msg.body_text.contains("will not repeat daily"));

        let resolved_msg =
            compose_resolved_email_message(&cfg, "lab-host", std::slice::from_ref(&legacy), now);
        assert!(resolved_msg
            .body_text
            .contains("Last summary: Line A Line B Line C\n"));
    }

    #[tokio::test]
    async fn test_failed_resolved_all_clear_backs_off_instead_of_retrying_every_15s() {
        use crate::alerts::transport::{
            AlertDeliveryError, AlertDeliveryErrorKind, AlertEmailTransport,
        };
        use async_trait::async_trait;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct ToggleTransport {
            should_fail: AtomicBool,
            attempts: AtomicUsize,
        }

        #[async_trait]
        impl AlertEmailTransport for ToggleTransport {
            fn kind_label(&self) -> &'static str {
                "mock"
            }

            async fn send_email(&self, _msg: &AlertEmailMessage) -> Result<(), AlertDeliveryError> {
                self.attempts.fetch_add(1, Ordering::SeqCst);
                if self.should_fail.load(Ordering::SeqCst) {
                    Err(AlertDeliveryError::new(
                        AlertDeliveryErrorKind::SoftBounceOrTransient,
                        "SMTP relay temporarily unavailable",
                        None,
                    ))
                } else {
                    Ok(())
                }
            }
        }

        let store = StateStore::open_in_memory().unwrap();
        let cfg = verified_cfg();
        let t0 = Utc::now();
        let key = AlertIncidentKind::AuthRequired.global_key();
        let mut upd = AlertIncidentUpdate::new(
            key.clone(),
            AlertIncidentKind::AuthRequired,
            None,
            "Box auth expired",
            "Re-login required",
        );
        upd.coalesce_secs_override = Some(0);
        store.upsert_open_alert_incident(&upd, t0).unwrap();

        let transport = Arc::new(ToggleTransport {
            should_fail: AtomicBool::new(false),
            attempts: AtomicUsize::new(0),
        });

        // 1. Initial alert email succeeds.
        let initial = dispatch_due_alert_emails(
            &store,
            &cfg,
            "lab-host",
            Some(transport.clone()),
            t0 + Duration::seconds(1),
        )
        .await
        .unwrap();
        assert!(matches!(
            initial,
            AlertDispatchOutcome::SentOpenDigest { .. }
        ));
        assert_eq!(transport.attempts.load(Ordering::SeqCst), 1);

        // 2. Resolve the incident; retry_count and next_notify_at are reset so All Clear fires promptly.
        let t_resolve = t0 + Duration::minutes(1);
        assert!(store.resolve_alert_incident(&key, t_resolve).unwrap());
        let pending = store.list_pending_resolved_alert_notifications().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].retry_count, 0);
        assert_eq!(pending[0].next_notify_at, None);

        // 3. Fail the first "Resolved / All Clear" delivery -> must back off for 5 minutes.
        transport.should_fail.store(true, Ordering::SeqCst);
        let fail1 =
            dispatch_due_alert_emails(&store, &cfg, "lab-host", Some(transport.clone()), t_resolve)
                .await
                .unwrap();
        assert!(matches!(fail1, AlertDispatchOutcome::DeliveryFailed { .. }));
        assert_eq!(transport.attempts.load(Ordering::SeqCst), 2);

        // Repeated ticks 15s, 60s, and 4m59s later MUST NOT re-attempt delivery!
        for offset_secs in [15, 60, 299] {
            let tick = dispatch_due_alert_emails(
                &store,
                &cfg,
                "lab-host",
                Some(transport.clone()),
                t_resolve + Duration::seconds(offset_secs),
            )
            .await
            .unwrap();
            assert_eq!(tick, AlertDispatchOutcome::NothingDue);
        }
        assert_eq!(
            transport.attempts.load(Ordering::SeqCst),
            2,
            "failed All Clear must back off instead of retrying every 15 seconds"
        );

        // 4. At +5m, retry fires once and backs off 15 minutes on second failure.
        let t_retry1 = t_resolve + Duration::seconds(300);
        let fail2 =
            dispatch_due_alert_emails(&store, &cfg, "lab-host", Some(transport.clone()), t_retry1)
                .await
                .unwrap();
        assert!(matches!(fail2, AlertDispatchOutcome::DeliveryFailed { .. }));
        assert_eq!(transport.attempts.load(Ordering::SeqCst), 3);

        let suppressed = dispatch_due_alert_emails(
            &store,
            &cfg,
            "lab-host",
            Some(transport.clone()),
            t_retry1 + Duration::seconds(60),
        )
        .await
        .unwrap();
        assert_eq!(suppressed, AlertDispatchOutcome::NothingDue);

        // 5. Once transport recovers after the 15-minute backoff, All Clear sends cleanly.
        transport.should_fail.store(false, Ordering::SeqCst);
        let sent = dispatch_due_alert_emails(
            &store,
            &cfg,
            "lab-host",
            Some(transport.clone()),
            t_retry1 + Duration::seconds(900),
        )
        .await
        .unwrap();
        assert!(matches!(
            sent,
            AlertDispatchOutcome::SentResolvedAllClear { .. }
        ));
        assert_eq!(transport.attempts.load(Ordering::SeqCst), 4);
        assert!(store
            .list_pending_resolved_alert_notifications()
            .unwrap()
            .is_empty());
    }

    #[test]
    fn test_rejected_uploads_email_emits_tailored_next_steps_per_reason() {
        let now = Utc::now();
        let cfg = verified_cfg();

        let compose_for = |details: &str| {
            let mut inc = make_incident(
                "rejected_uploads:root:1",
                AlertIncidentKind::RejectedUploads,
                now,
                -1,
                false,
            );
            inc.details = details.to_string();
            compose_alert_email_message_with_mode(
                &cfg,
                "lab-host",
                std::slice::from_ref(&inc),
                false,
                None,
                false,
                now,
            )
            .body_text
        };

        // 1. Invalid Box Name
        let body_invalid = compose_for("Examples: [Invalid Box Name] dir\\bad.txt");
        assert!(body_invalid.contains("roots set-name-policy <ROOT> safe-map"));
        assert!(!body_invalid.contains("set-oversized-policy"));
        assert!(!body_invalid.contains("security filter"));

        // 2. Case Collision
        let body_case = compose_for("Examples: [Case Collision] Report.pdf");
        assert!(body_case.contains("roots set-name-policy <ROOT> safe-map"));
        assert!(!body_case.contains("set-oversized-policy"));

        // 3. 413 File Size Limit — MUST NOT print backslash/case-collision hint!
        let body_413 = compose_for("Examples: [413 File Size Limit] dataset.tar");
        assert!(body_413.contains("roots set-oversized-policy <ROOT> split"));
        assert!(!body_413.contains("set-name-policy"));
        assert!(!body_413.contains("case-colliding"));
        assert!(!body_413.contains("backslashes"));

        // 4. 507 Quota Full
        let body_507 = compose_for("Examples: [507 Quota Full] backup.bin");
        assert!(body_507.contains("upgrade Box storage quota"));
        assert!(body_507.contains("openboxsync activity --retry-failed"));
        assert!(!body_507.contains("set-name-policy"));

        // 5. 403 Read-Only
        let body_ro = compose_for("Examples: [403 Read-Only] shared/notes.docx");
        assert!(body_ro.contains("read-only shared folders"));
        assert!(!body_ro.contains("security filter"));
        assert!(!body_ro.contains("set-name-policy"));

        // 6. 403 Security Filter — recommends safe-map `.gz` wrapping for backup roots without
        //    printing misleading backslash/case-collision hints!
        let body_waf = compose_for("Examples: [403 Security Filter] vendor/licenseok/main.go");
        assert!(body_waf.contains("Box edge security filter blocked the file"));
        assert!(body_waf.contains("roots set-name-policy <ROOT> safe-map"));
        assert!(body_waf.contains(".gz"));
        assert!(!body_waf.contains("case-colliding"));
        assert!(!body_waf.contains("backslashes"));

        // 7. 409 Name Conflict
        let body_409 = compose_for("Examples: [409 Name Conflict] archive/report.pdf");
        assert!(body_409.contains("conflicting existing item on Box"));
        assert!(body_409.contains("openboxsync activity --retry-failed"));
        assert!(!body_409.contains("set-name-policy"));

        // 8. Legacy unlabelled details -> neutral generic fallback (no false name/case hint)
        let body_legacy = compose_for("Examples: old_file.bin");
        assert!(body_legacy.contains("Inspect skipped uploads"));
        assert!(!body_legacy.contains("set-name-policy"));
        assert!(!body_legacy.contains("backslashes"));
    }
}
