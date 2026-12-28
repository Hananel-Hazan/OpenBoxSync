use super::config::{
    load_alert_email_config, save_alert_email_config, AlertEmailConfig, AlertEmailConfigError,
    ReportWeekday, WeeklyReportSchedule,
};
use super::incidents::{delivery_retry_backoff_secs, format_duration_brief, AlertIncident};
use super::ops::AlertOperationError;
use super::transport::{build_transport, AlertEmailMessage, AlertEmailTransport};
use super::{local_hostname_label, sanitize_single_line, sanitize_single_line_display};
use crate::db::{format_utc, DbError, RootReportAggregate, StateStore, SyncMode};
use crate::disk_health::{
    explain_disk_health, format_bad_sectors_count, format_bad_sectors_delta, format_power_on_hours,
    format_temperature_c, DiskHealthState,
};
use crate::ipc::load_circuit_breaker_reports;
use crate::paths::AppPaths;
use crate::reconciler::{backup_checkpoint_meta_key, read_backup_checkpoint_progress};
use chrono::{DateTime, Datelike, Duration, Local, NaiveDateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// SQLite `meta` key holding the compact baseline snapshot used for week-over-week growth deltas.
pub const META_WEEKLY_REPORT_SNAPSHOT_JSON: &str = "weekly_report_last_snapshot_json";
/// SQLite `meta` key holding the RFC-3339 UTC timestamp of the last successfully sent scheduled
/// weekly report.
pub const META_WEEKLY_REPORT_LAST_SENT_AT: &str = "weekly_report_last_sent_at";
/// SQLite `meta` key holding the RFC-3339 UTC timestamp before which transient weekly-report
/// delivery retries must wait.
pub const META_WEEKLY_REPORT_NEXT_RETRY_AT: &str = "weekly_report_next_retry_at";
/// SQLite `meta` key holding consecutive weekly-report delivery retry count (reset on success).
pub const META_WEEKLY_REPORT_RETRY_ATTEMPTS: &str = "weekly_report_retry_attempts";

/// Threshold above which `OnlineOnly` roots are summarized into a single compact row in the
/// report table so multi-mount desktops stay scannable.
const ONLINE_ONLY_ROLLUP_THRESHOLD: usize = 6;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootReportBaseline {
    pub sync_root_id: i64,
    pub box_folder_id: String,
    pub name: String,
    pub sync_mode: SyncMode,
    pub files_count: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupReportBaselineSnapshot {
    pub captured_at: String,
    pub roots: Vec<RootReportBaseline>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootStatusReportRow {
    pub sync_root_id: Option<i64>,
    pub source_label: String,
    pub target_label: String,
    pub sync_mode: SyncMode,
    pub enabled: bool,
    pub is_rollup: bool,
    pub rollup_count: usize,
    pub backed_up_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_bytes: Option<i64>,
    pub backed_up_files: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_files: Option<i64>,
    /// Completion percentage in tenths of a percent (`0`..=`1000`, e.g. `525` = `52.5%`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backed_up_pct_tenths: Option<u16>,
    pub status_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_completed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_activity_at: Option<String>,
    pub skipped_count: u64,
    pub pending_conflicts: u64,
    pub paused_by_circuit_breaker: bool,
    /// Currently streaming top-level folder inside an active checkpointed scan (if any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_unit_name: Option<String>,
    /// Cumulative uploads completed inside `active_unit_name` so far during this scan pass.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_unit_uploads: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupReportTotals {
    pub backed_up_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_bytes: Option<i64>,
    pub backed_up_files: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_files: Option<i64>,
    /// Overall completion percentage in tenths of a percent (`0`..=`1000`, e.g. `919` = `91.9%`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backed_up_pct_tenths: Option<u16>,
    pub status_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_completed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_activity_at: Option<String>,
    pub total_roots: usize,
    pub online_only_roots: usize,
    pub skipped_count: u64,
    pub pending_conflicts: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportOpenIssueSummary {
    pub key: String,
    pub severity: String,
    pub title: String,
    pub summary: String,
    pub open_for: String,
    pub snoozed: bool,
    /// RFC-3339 timestamp when this issue was first alerted (or first opened if not yet emailed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_alerted_at: Option<String>,
    /// True for ongoing hardware warnings (`DiskHealth`) that only re-alert on change and appear
    /// here in the weekly report for visibility.
    #[serde(default)]
    pub alerts_only_on_change: bool,
}

/// Compact serial-free disk row included in the "Disks" section of every status report email.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskStatusReportRow {
    pub disk_id: String,
    pub display_name: String,
    #[serde(default)]
    pub roles: Vec<String>,
    pub state: DiskHealthState,
    pub state_label: String,
    #[serde(default)]
    pub acknowledged: bool,
    #[serde(default)]
    pub snoozed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bad_sectors: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bad_sectors_delta: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature_c: Option<i16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub power_on_hours: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// RFC-3339 UTC timestamp when OpenBoxSync first alerted the user about this disk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_alerted_at: Option<String>,
    /// RFC-3339 UTC timestamp of the most recent alert email sent about this disk (if updated).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_alerted_at: Option<String>,
    /// Novice-friendly plain-English summary of what is happening on this drive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub what_is_happening: Option<String>,
    /// Novice-friendly plain-English explanation of why the user is seeing this warning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why_you_see_this: Option<String>,
    /// Actionable plain-English next steps for a non-technical user.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub next_steps: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupStatusReport {
    pub host_name: String,
    pub version: String,
    pub generated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub period_start_at: Option<String>,
    pub period_end_at: String,
    pub scheduled: bool,
    pub system_mode: bool,
    pub schedule: WeeklyReportSchedule,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_scheduled_at: Option<String>,
    pub rows: Vec<RootStatusReportRow>,
    pub totals: BackupReportTotals,
    #[serde(default)]
    pub disks: Vec<DiskStatusReportRow>,
    #[serde(default)]
    pub open_issues: Vec<ReportOpenIssueSummary>,
    pub paused_roots_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WeeklyReportDispatchOutcome {
    NotConfiguredOrUnverified,
    Disabled,
    BaselineSeeded,
    NotDue {
        next_due_at: Option<DateTime<Utc>>,
    },
    RetryBackoff {
        next_retry_at: DateTime<Utc>,
    },
    Sent {
        recipients: Vec<String>,
        next_due_at: Option<DateTime<Utc>>,
    },
    DeliveryFailed {
        error: String,
        next_retry_at: DateTime<Utc>,
    },
}

fn parse_utc(raw: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

fn resolve_local_datetime_utc<Tz: TimeZone>(tz: &Tz, naive: NaiveDateTime) -> DateTime<Utc> {
    if let Some(dt) = tz
        .from_local_datetime(&naive)
        .earliest()
        .or_else(|| tz.from_local_datetime(&naive).latest())
    {
        return dt.with_timezone(&Utc);
    }
    // Handle DST spring-forward gaps (e.g. 02:30 on spring-forward Sunday) by advancing
    // one hour to the first valid local wall-clock instant.
    let shifted = naive + Duration::hours(1);
    tz.from_local_datetime(&shifted)
        .earliest()
        .or_else(|| tz.from_local_datetime(&shifted).latest())
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|| Utc.from_utc_datetime(&naive))
}

/// Returns `(most_recent_slot_utc, next_slot_utc)` relative to `now_local` for `schedule`.
///
/// - `most_recent_slot_utc` is always `<= now_local` (the latest occurrence of `weekday HH:MM`).
/// - `next_slot_utc` is always strictly `> now_local` (the upcoming occurrence of `weekday HH:MM`).
pub fn scheduled_slots_around<Tz: TimeZone>(
    now_local: &DateTime<Tz>,
    schedule: &WeeklyReportSchedule,
) -> (DateTime<Utc>, DateTime<Utc>) {
    let tz = now_local.timezone();
    let now_naive = now_local.naive_local();
    let today = now_naive.date();
    let cur_dow = today.weekday().num_days_from_monday() as i64;
    let tgt_dow = schedule.weekday.to_chrono_weekday().num_days_from_monday() as i64;
    let days_back = (cur_dow - tgt_dow).rem_euclid(7);
    let candidate_date = today - Duration::days(days_back);
    let candidate_naive = candidate_date
        .and_hms_opt(u32::from(schedule.hour), u32::from(schedule.minute), 0)
        .unwrap_or_else(|| candidate_date.and_hms_opt(7, 0, 0).expect("valid 07:00"));

    let (most_recent_naive, next_naive) = if candidate_naive > now_naive {
        (candidate_naive - Duration::days(7), candidate_naive)
    } else {
        (candidate_naive, candidate_naive + Duration::days(7))
    };

    (
        resolve_local_datetime_utc(&tz, most_recent_naive),
        resolve_local_datetime_utc(&tz, next_naive),
    )
}

/// Returns `true` when the latest weekly report slot has elapsed since the later of
/// `last_sent_at` and `baseline_seeded_at`.
pub fn is_weekly_report_due<Tz: TimeZone>(
    now_local: &DateTime<Tz>,
    schedule: &WeeklyReportSchedule,
    last_sent_at: Option<DateTime<Utc>>,
    baseline_seeded_at: Option<DateTime<Utc>>,
) -> bool {
    if !schedule.enabled {
        return false;
    }
    let Some(floor) = (match (last_sent_at, baseline_seeded_at) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }) else {
        // Without a baseline or prior send, caller should seed the baseline first so upgrading or
        // first enabling weekly reports does not spam an immediate "missed Monday" email.
        return false;
    };
    let (most_recent_slot, _) = scheduled_slots_around(now_local, schedule);
    most_recent_slot > floor
}

/// Computes the next scheduled UTC instant for a weekly report given `now_local`, or `None`
/// when `schedule.enabled` is `false`.
pub fn next_weekly_report_at<Tz: TimeZone>(
    now_local: &DateTime<Tz>,
    schedule: &WeeklyReportSchedule,
    last_sent_at: Option<DateTime<Utc>>,
    baseline_seeded_at: Option<DateTime<Utc>>,
) -> Option<DateTime<Utc>> {
    if !schedule.enabled {
        return None;
    }
    if is_weekly_report_due(now_local, schedule, last_sent_at, baseline_seeded_at) {
        return Some(now_local.with_timezone(&Utc));
    }
    let (_, next_slot) = scheduled_slots_around(now_local, schedule);
    Some(next_slot)
}

pub fn load_weekly_report_baseline(store: &StateStore) -> Option<BackupReportBaselineSnapshot> {
    let raw = store
        .get_meta(META_WEEKLY_REPORT_SNAPSHOT_JSON)
        .ok()
        .flatten()?;
    serde_json::from_str::<BackupReportBaselineSnapshot>(&raw).ok()
}

pub fn load_weekly_report_last_sent_at(store: &StateStore) -> Option<DateTime<Utc>> {
    store
        .get_meta(META_WEEKLY_REPORT_LAST_SENT_AT)
        .ok()
        .flatten()
        .and_then(|raw| parse_utc(&raw))
}

pub fn load_weekly_report_next_retry_at(store: &StateStore) -> Option<DateTime<Utc>> {
    store
        .get_meta(META_WEEKLY_REPORT_NEXT_RETRY_AT)
        .ok()
        .flatten()
        .and_then(|raw| parse_utc(&raw))
}

fn save_weekly_report_baseline(
    store: &StateStore,
    snapshot: &BackupReportBaselineSnapshot,
) -> Result<(), DbError> {
    if let Ok(json) = serde_json::to_string(snapshot) {
        store.set_meta(META_WEEKLY_REPORT_SNAPSHOT_JSON, &json)?;
    }
    Ok(())
}

/// Captures a compact baseline snapshot of current per-root backed-up file counts and byte totals.
pub fn capture_backup_report_baseline(
    store: &StateStore,
    now: DateTime<Utc>,
) -> Result<BackupReportBaselineSnapshot, DbError> {
    let roots = store.list_sync_roots()?;
    let agg_map = store.collect_root_report_aggregates()?;
    let mut snap_roots = Vec::with_capacity(roots.len());
    for root in roots {
        let agg = agg_map.get(&root.id);
        snap_roots.push(RootReportBaseline {
            sync_root_id: root.id,
            box_folder_id: root.box_folder_id,
            name: root.name,
            sync_mode: root.sync_mode,
            files_count: agg.map_or(0, |a| a.files_count),
            total_bytes: agg.map_or(0, |a| a.total_bytes),
        });
    }
    Ok(BackupReportBaselineSnapshot {
        captured_at: format_utc(now),
        roots: snap_roots,
    })
}

/// Ensures an initial baseline snapshot exists in SQLite `meta` so the very first weekly report
/// computes real deltas instead of firing an immediate backlog email on first upgrade.
pub fn ensure_weekly_report_baseline_seeded(
    store: &StateStore,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    if load_weekly_report_baseline(store).is_some()
        || load_weekly_report_last_sent_at(store).is_some()
    {
        return Ok(false);
    }
    let snap = capture_backup_report_baseline(store, now)?;
    save_weekly_report_baseline(store, &snap)?;
    Ok(true)
}

fn mode_short_tag(mode: SyncMode) -> &'static str {
    match mode {
        SyncMode::ActiveTwoWay => "Two-Way",
        SyncMode::LowFreqClone => "Scheduled",
        SyncMode::BackupUploadOnly => "Backup",
        SyncMode::OnlineOnly => "Online-Only",
    }
}

fn max_rfc3339(candidates: &[Option<String>]) -> Option<String> {
    candidates
        .iter()
        .filter_map(|opt| opt.as_deref())
        .filter_map(|s| parse_utc(s).map(|dt| (dt, s.to_string())))
        .max_by_key(|(dt, _)| *dt)
        .map(|(_, raw)| raw)
}

fn baseline_match<'a>(
    baseline: &'a BackupReportBaselineSnapshot,
    root_id: i64,
    box_folder_id: &str,
) -> Option<&'a RootReportBaseline> {
    baseline
        .roots
        .iter()
        .find(|r| r.sync_root_id == root_id)
        .or_else(|| {
            baseline
                .roots
                .iter()
                .find(|r| !box_folder_id.is_empty() && r.box_folder_id == box_folder_id)
        })
}

/// Builds a complete [`BackupStatusReport`] from SQLite using read-only WAL aggregates.
#[allow(clippy::too_many_arguments)]
pub fn build_backup_status_report<Tz: TimeZone>(
    store: &StateStore,
    host_name: &str,
    schedule: &WeeklyReportSchedule,
    scheduled: bool,
    system_mode: bool,
    now_local: &DateTime<Tz>,
) -> Result<BackupStatusReport, DbError> {
    let now_utc = now_local.with_timezone(&Utc);
    let roots = store.list_sync_roots()?;
    let agg_map: HashMap<i64, RootReportAggregate> = store.collect_root_report_aggregates()?;
    let baseline = load_weekly_report_baseline(store);
    let last_sent_at = load_weekly_report_last_sent_at(store);
    let baseline_seeded_at = baseline.as_ref().and_then(|b| parse_utc(&b.captured_at));

    let active_cbs = load_circuit_breaker_reports(store);
    let paused_cb_ids: HashSet<i64> = active_cbs.iter().map(|c| c.sync_root_id).collect();

    let open_incidents: Vec<AlertIncident> = store.list_open_alert_incidents().unwrap_or_default();
    let disk_alert_times: HashMap<String, (Option<String>, Option<String>)> = open_incidents
        .iter()
        .filter(|inc| inc.kind == super::incidents::AlertIncidentKind::DiskHealth)
        .map(|inc| {
            let first = inc
                .initial_notified_at
                .clone()
                .or_else(|| Some(inc.first_opened_at.clone()));
            (
                inc.incident_key.clone(),
                (first, inc.last_notified_at.clone()),
            )
        })
        .collect();
    let open_issues: Vec<ReportOpenIssueSummary> = open_incidents
        .iter()
        .map(|inc| {
            let opened_dt = parse_utc(&inc.first_opened_at).unwrap_or(now_utc);
            let open_secs = (now_utc - opened_dt).num_seconds().max(0);
            ReportOpenIssueSummary {
                key: inc.incident_key.clone(),
                severity: inc.severity.as_str().to_string(),
                title: inc.kind.title().to_string(),
                summary: sanitize_single_line_display(&inc.summary),
                open_for: format_duration_brief(open_secs),
                snoozed: inc.is_snoozed_at(now_utc),
                first_alerted_at: inc
                    .initial_notified_at
                    .clone()
                    .or_else(|| Some(inc.first_opened_at.clone())),
                alerts_only_on_change: inc.kind.alerts_only_on_change(),
            }
        })
        .collect();

    let mut disk_rows: Vec<RootStatusReportRow> = Vec::new();
    let mut online_rows: Vec<RootStatusReportRow> = Vec::new();

    let mut total_bytes: u64 = 0;
    let mut total_files: u64 = 0;
    let mut total_delta_bytes: i64 = 0;
    let mut total_delta_files: i64 = 0;
    let mut any_delta = false;
    let mut total_skipped: u64 = 0;
    let mut total_conflicts: u64 = 0;
    let mut all_completed_candidates: Vec<Option<String>> = Vec::new();
    let mut all_activity_candidates: Vec<Option<String>> = Vec::new();
    let mut pct_weighted_sum: f64 = 0.0;
    let mut pct_weight_count: u64 = 0;
    let mut all_disk_roots_have_pct = true;
    let mut any_disk_paused = false;

    for root in &roots {
        let agg = agg_map.get(&root.id);
        let files_count = agg.map_or(0, |a| a.files_count);
        let bytes_count = agg.map_or(0, |a| a.total_bytes);
        let skipped = agg.map_or(0, |a| a.rejected_count);
        let conflicts = agg.map_or(0, |a| a.pending_conflicts);
        let ckpt_full = read_backup_checkpoint_progress(store, root.id);
        let ckpt_progress = ckpt_full
            .as_ref()
            .map(|p| (p.completed_units, p.total_units));
        let active_unit_name = ckpt_full.as_ref().and_then(|p| p.active_unit.clone());
        let active_unit_uploads = ckpt_full
            .as_ref()
            .filter(|p| p.active_unit_uploads > 0)
            .map(|p| p.active_unit_uploads as u64);
        let ckpt_updated_at = store
            .get_meta_updated_at(&backup_checkpoint_meta_key(root.id))
            .ok()
            .flatten();

        let last_activity_at = max_rfc3339(&[
            agg.and_then(|a| a.last_synced_at.clone()),
            agg.and_then(|a| a.last_updated_at.clone()),
            agg.and_then(|a| a.last_activity_at.clone()),
            ckpt_updated_at.clone(),
            root.last_full_scan_at.clone(),
        ]);
        let last_completed_at = root.last_full_scan_at.clone();

        let (delta_bytes, delta_files) = match baseline
            .as_ref()
            .and_then(|b| baseline_match(b, root.id, &root.box_folder_id))
        {
            Some(prev) => (
                Some(bytes_count as i64 - prev.total_bytes as i64),
                Some(files_count as i64 - prev.files_count as i64),
            ),
            None => (None, None),
        };

        let paused_cb = paused_cb_ids.contains(&root.id);
        let source_label = format!(
            "{} ({})",
            sanitize_single_line(&root.name, 64),
            mode_short_tag(root.sync_mode)
        );
        let target_label = "Box Cloud".to_string();

        if root.sync_mode == SyncMode::OnlineOnly {
            all_activity_candidates.push(last_activity_at.clone());
            online_rows.push(RootStatusReportRow {
                sync_root_id: Some(root.id),
                source_label,
                target_label,
                sync_mode: root.sync_mode,
                enabled: root.enabled,
                is_rollup: false,
                rollup_count: 1,
                backed_up_bytes: 0,
                delta_bytes: None,
                backed_up_files: 0,
                delta_files: None,
                backed_up_pct_tenths: None,
                status_label: if root.enabled {
                    "Online-Only".to_string()
                } else {
                    "Disabled".to_string()
                },
                last_completed_at: None,
                last_activity_at,
                skipped_count: skipped,
                pending_conflicts: conflicts,
                paused_by_circuit_breaker: false,
                active_unit_name: None,
                active_unit_uploads: None,
            });
            continue;
        }

        let active_unit_suffix = match (active_unit_name.as_deref(), active_unit_uploads) {
            (Some(unit), Some(uploads)) if uploads > 0 => Some(format!(
                "{} in {}",
                format_compact_count(uploads),
                sanitize_single_line(unit, 32)
            )),
            (Some(unit), _) => Some(sanitize_single_line(unit, 32)),
            (None, Some(uploads)) if uploads > 0 => {
                Some(format!("{} uploaded", format_compact_count(uploads)))
            }
            _ => None,
        };

        let (backed_up_pct, status_label) = if !root.enabled {
            (None, "Disabled".to_string())
        } else if paused_cb {
            any_disk_paused = true;
            let pct = compute_root_pct(files_count, skipped, ckpt_progress, &last_completed_at);
            (pct, "Paused (Guard)".to_string())
        } else if let Some((done_units, Some(total_units))) = ckpt_progress {
            if total_units > 0 {
                let pct = ((done_units as f64 / total_units as f64) * 100.0).clamp(0.0, 99.9);
                let label = match active_unit_suffix {
                    Some(ref detail) => {
                        format!("{pct:.1}% ({done_units}/{total_units} · {detail})")
                    }
                    None => format!("{pct:.1}% ({done_units}/{total_units})"),
                };
                (Some(pct), label)
            } else {
                let label = match active_unit_suffix {
                    Some(ref detail) => format!("Scanning ({detail})"),
                    None => "Scanning...".to_string(),
                };
                (None, label)
            }
        } else if ckpt_progress.is_some() {
            let label = match active_unit_suffix {
                Some(ref detail) => format!("Scanning ({detail})"),
                None => "Scanning...".to_string(),
            };
            (None, label)
        } else if last_completed_at.is_some() {
            let denom = files_count.saturating_add(skipped);
            let pct = if denom == 0 {
                100.0
            } else {
                ((files_count as f64 / denom as f64) * 100.0).clamp(0.0, 100.0)
            };
            let lbl = if skipped > 0 {
                format!("{pct:.1}% ({skipped} skipped)")
            } else {
                format!("{pct:.1}%")
            };
            (Some(pct), lbl)
        } else if files_count > 0 {
            (None, "In progress".to_string())
        } else {
            (None, "Pending".to_string())
        };

        total_bytes = total_bytes.saturating_add(bytes_count);
        total_files = total_files.saturating_add(files_count);
        total_skipped = total_skipped.saturating_add(skipped);
        total_conflicts = total_conflicts.saturating_add(conflicts);
        if let Some(db) = delta_bytes {
            total_delta_bytes = total_delta_bytes.saturating_add(db);
            any_delta = true;
        }
        if let Some(df) = delta_files {
            total_delta_files = total_delta_files.saturating_add(df);
            any_delta = true;
        }
        all_completed_candidates.push(last_completed_at.clone());
        all_activity_candidates.push(last_activity_at.clone());
        if let Some(pct) = backed_up_pct {
            let weight = files_count.max(1);
            pct_weighted_sum += pct * (weight as f64);
            pct_weight_count = pct_weight_count.saturating_add(weight);
        } else if root.enabled {
            all_disk_roots_have_pct = false;
        }

        disk_rows.push(RootStatusReportRow {
            sync_root_id: Some(root.id),
            source_label,
            target_label,
            sync_mode: root.sync_mode,
            enabled: root.enabled,
            is_rollup: false,
            rollup_count: 1,
            backed_up_bytes: bytes_count,
            delta_bytes,
            backed_up_files: files_count,
            delta_files,
            backed_up_pct_tenths: backed_up_pct
                .map(|p| (p * 10.0).round().clamp(0.0, 1000.0) as u16),
            status_label,
            last_completed_at,
            last_activity_at,
            skipped_count: skipped,
            pending_conflicts: conflicts,
            paused_by_circuit_breaker: paused_cb,
            active_unit_name,
            active_unit_uploads,
        });
    }

    let online_only_roots = online_rows.len();
    let mut rows = disk_rows;
    if online_rows.len() > ONLINE_ONLY_ROLLUP_THRESHOLD {
        let rollup_activity = max_rfc3339(
            &online_rows
                .iter()
                .map(|r| r.last_activity_at.clone())
                .collect::<Vec<_>>(),
        );
        let rollup_skipped: u64 = online_rows.iter().map(|r| r.skipped_count).sum();
        let rollup_conflicts: u64 = online_rows.iter().map(|r| r.pending_conflicts).sum();
        rows.push(RootStatusReportRow {
            sync_root_id: None,
            source_label: format!("Online-Only folders ({online_only_roots} mounts)"),
            target_label: "Box Cloud".to_string(),
            sync_mode: SyncMode::OnlineOnly,
            enabled: true,
            is_rollup: true,
            rollup_count: online_only_roots,
            backed_up_bytes: 0,
            delta_bytes: None,
            backed_up_files: 0,
            delta_files: None,
            backed_up_pct_tenths: None,
            status_label: "Online-Only".to_string(),
            last_completed_at: None,
            last_activity_at: rollup_activity,
            skipped_count: rollup_skipped,
            pending_conflicts: rollup_conflicts,
            paused_by_circuit_breaker: false,
            active_unit_name: None,
            active_unit_uploads: None,
        });
    } else {
        rows.extend(online_rows);
    }

    let overall_pct = if pct_weight_count > 0 && all_disk_roots_have_pct {
        Some((pct_weighted_sum / pct_weight_count as f64).clamp(0.0, 100.0))
    } else if pct_weight_count > 0 {
        Some((pct_weighted_sum / pct_weight_count as f64).clamp(0.0, 99.9))
    } else {
        None
    };

    let totals_status_label = if any_disk_paused {
        "Attention Needed".to_string()
    } else if let Some(pct) = overall_pct {
        format!("{pct:.1}%")
    } else if roots.is_empty() {
        "No folders".to_string()
    } else if online_only_roots == roots.len() {
        "Online-Only".to_string()
    } else {
        "In progress".to_string()
    };

    let next_sched = next_weekly_report_at(
        now_local,
        schedule,
        if scheduled {
            Some(now_utc)
        } else {
            last_sent_at
        },
        baseline_seeded_at,
    );

    let disk_snapshot = store
        .build_disk_health_snapshot(now_utc)
        .unwrap_or_default();
    let disks: Vec<DiskStatusReportRow> = disk_snapshot
        .disks
        .into_iter()
        .map(|d| {
            let clean_name = sanitize_single_line(&d.display_name, 64);
            let clean_roles: Vec<String> = d
                .roles
                .into_iter()
                .map(|r| sanitize_single_line(&r, 48))
                .collect();
            let note = (d.state != DiskHealthState::Healthy && !d.summary.is_empty())
                .then(|| sanitize_single_line_display(&d.summary));
            let (first_alerted_at, last_alerted_at) = disk_alert_times
                .get(&d.incident_key)
                .cloned()
                .unwrap_or((None, None));
            let (what_is_happening, why_you_see_this, next_steps) = if d.state.is_trouble() {
                let g =
                    explain_disk_health(&clean_name, &clean_roles, d.state, &d.reasons, d.is_ssd);
                (
                    Some(g.what_is_happening),
                    Some(g.why_you_see_this),
                    g.next_steps,
                )
            } else {
                (None, None, Vec::new())
            };
            DiskStatusReportRow {
                disk_id: d.disk_id,
                display_name: clean_name,
                roles: clean_roles,
                state: d.state,
                state_label: d.state_label,
                acknowledged: d.acknowledged,
                snoozed: d.snoozed,
                bad_sectors: d.bad_sectors,
                bad_sectors_delta: d.bad_sectors_delta,
                temperature_c: d.temperature_c,
                power_on_hours: d.power_on_hours,
                note,
                first_alerted_at,
                last_alerted_at,
                what_is_happening,
                why_you_see_this,
                next_steps,
            }
        })
        .collect();

    Ok(BackupStatusReport {
        host_name: sanitize_single_line(host_name, 64),
        version: crate::APP_VERSION.to_string(),
        generated_at: format_utc(now_utc),
        period_start_at: baseline.as_ref().map(|b| b.captured_at.clone()),
        period_end_at: format_utc(now_utc),
        scheduled,
        system_mode,
        schedule: schedule.clone(),
        next_scheduled_at: next_sched.map(format_utc),
        rows,
        totals: BackupReportTotals {
            backed_up_bytes: total_bytes,
            delta_bytes: any_delta.then_some(total_delta_bytes),
            backed_up_files: total_files,
            delta_files: any_delta.then_some(total_delta_files),
            backed_up_pct_tenths: overall_pct.map(|p| (p * 10.0).round().clamp(0.0, 1000.0) as u16),
            status_label: totals_status_label,
            last_completed_at: max_rfc3339(&all_completed_candidates),
            last_activity_at: max_rfc3339(&all_activity_candidates),
            total_roots: roots.len(),
            online_only_roots,
            skipped_count: total_skipped,
            pending_conflicts: total_conflicts,
        },
        disks,
        open_issues,
        paused_roots_count: paused_cb_ids.len(),
    })
}

fn compute_root_pct(
    files_count: u64,
    skipped: u64,
    ckpt_progress: Option<(usize, Option<usize>)>,
    last_completed_at: &Option<String>,
) -> Option<f64> {
    if let Some((done_units, Some(total_units))) = ckpt_progress {
        if total_units > 0 {
            return Some(((done_units as f64 / total_units as f64) * 100.0).clamp(0.0, 99.9));
        }
    }
    if last_completed_at.is_some() {
        let denom = files_count.saturating_add(skipped);
        if denom == 0 {
            return Some(100.0);
        }
        return Some(((files_count as f64 / denom as f64) * 100.0).clamp(0.0, 100.0));
    }
    None
}

/// Formats decimal byte sizes in CrashPlan-style compact units (`11.6 GB`, `4.6 TB`, `842 KB`).
pub fn format_compact_bytes(bytes: u64) -> String {
    const KB: f64 = 1_000.0;
    const MB: f64 = 1_000_000.0;
    const GB: f64 = 1_000_000_000.0;
    const TB: f64 = 1_000_000_000_000.0;
    let b = bytes as f64;
    if b >= TB {
        format!("{:.2} TB", b / TB)
    } else if b >= GB {
        format!("{:.1} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Formats signed byte deltas (`↑11.6 GB` / `↓2.4 MB`), returning `None` when delta is `0`.
pub fn format_bytes_delta(delta: i64) -> Option<String> {
    if delta == 0 {
        return None;
    }
    let arrow = if delta > 0 { "↑" } else { "↓" };
    Some(format!(
        "{arrow}{}",
        format_compact_bytes(delta.unsigned_abs())
    ))
}

/// Formats file counts compactly (`624.1k`, `4.8M`, `2,500`).
pub fn format_compact_count(count: u64) -> String {
    if count >= 1_000_000 {
        format!("{:.2}M", count as f64 / 1_000_000.0)
    } else if count >= 10_000 {
        format!("{:.1}k", count as f64 / 1_000.0)
    } else {
        format_with_commas(count)
    }
}

fn format_with_commas(n: u64) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (idx, &b) in bytes.iter().enumerate() {
        if idx > 0 && (bytes.len() - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

/// Formats signed file-count deltas (`↑107k`, `↑42`, `↓15`), returning `None` when `0`.
pub fn format_count_delta(delta: i64) -> Option<String> {
    if delta == 0 {
        return None;
    }
    let arrow = if delta > 0 { "↑" } else { "↓" };
    Some(format!(
        "{arrow}{}",
        format_compact_count(delta.unsigned_abs())
    ))
}

/// Formats an RFC-3339 timestamp as a CrashPlan-style relative age (`8 mins`, `4.2 hours`, `3.1 days`).
pub fn format_relative_age(ts: Option<&str>, now: DateTime<Utc>, fallback: &str) -> String {
    let Some(raw) = ts else {
        return fallback.to_string();
    };
    let Some(dt) = parse_utc(raw) else {
        return fallback.to_string();
    };
    let secs = (now - dt).num_seconds().max(0);
    if secs < 60 {
        "< 1 min".to_string()
    } else if secs < 3600 {
        let mins = secs / 60;
        if mins == 1 {
            "1 min".to_string()
        } else {
            format!("{mins} mins")
        }
    } else if secs < 86_400 {
        let hrs = secs as f64 / 3600.0;
        format!("{hrs:.1} hours")
    } else if secs < 86_400 * 60 {
        let days = secs as f64 / 86_400.0;
        format!("{days:.1} days")
    } else {
        let months = secs as f64 / (86_400.0 * 30.0);
        format!("{months:.1} months")
    }
}

fn format_local_date<Tz: TimeZone>(ts: &str, tz: &Tz) -> String
where
    Tz::Offset: std::fmt::Display,
{
    parse_utc(ts)
        .map(|dt| dt.with_timezone(tz).format("%B %-d, %Y").to_string())
        .unwrap_or_else(|| ts.to_string())
}

fn format_local_datetime_short<Tz: TimeZone>(ts: &str, tz: &Tz) -> String
where
    Tz::Offset: std::fmt::Display,
{
    parse_utc(ts)
        .map(|dt| {
            dt.with_timezone(tz)
                .format("%a %b %-d, %Y %H:%M")
                .to_string()
        })
        .unwrap_or_else(|| ts.to_string())
}

fn html_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 16);
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn format_period_line<Tz: TimeZone>(report: &BackupStatusReport, tz: &Tz) -> String
where
    Tz::Offset: std::fmt::Display,
{
    let end_str = format_local_date(&report.period_end_at, tz);
    match report.period_start_at.as_deref() {
        Some(start) => format!("{} - {}", format_local_date(start, tz), end_str),
        None => format!("Snapshot as of {end_str}"),
    }
}

fn format_bytes_cell(bytes: u64, delta: Option<i64>, is_online_only: bool) -> String {
    if is_online_only {
        return "0 B (virtual)".to_string();
    }
    let base = format_compact_bytes(bytes);
    match delta.and_then(format_bytes_delta) {
        Some(d) => format!("{base} {d}"),
        None => base,
    }
}

fn format_files_cell(files: u64, delta: Option<i64>, is_online_only: bool) -> String {
    if is_online_only {
        return "-".to_string();
    }
    let base = format_compact_count(files);
    match delta.and_then(format_count_delta) {
        Some(d) => format!("{base} {d}"),
        None => base,
    }
}

fn row_last_completed_fallback(row: &RootStatusReportRow) -> &'static str {
    if row.sync_mode == SyncMode::OnlineOnly || !row.enabled {
        "-"
    } else if row.paused_by_circuit_breaker {
        "Paused"
    } else if row.status_label == "Pending" {
        "Queued"
    } else {
        "In progress"
    }
}

fn totals_last_completed_fallback(report: &BackupStatusReport) -> &'static str {
    let mut saw_enabled_disk = false;
    let mut any_active_or_partial = false;
    for row in &report.rows {
        if row.sync_mode == SyncMode::OnlineOnly || !row.enabled {
            continue;
        }
        saw_enabled_disk = true;
        if row.status_label != "Pending" {
            any_active_or_partial = true;
        }
    }
    if !saw_enabled_disk {
        "-"
    } else if any_active_or_partial {
        "In progress"
    } else {
        "Queued"
    }
}

/// Renders a clean plain-text table suitable for CLI output (`openboxsync report show`) and the
/// plain-text MIME part of report emails.
pub fn render_report_plain_text<Tz: TimeZone>(report: &BackupStatusReport, tz: &Tz) -> String
where
    Tz::Offset: std::fmt::Display,
{
    let now = parse_utc(&report.generated_at).unwrap_or_else(Utc::now);
    let period = format_period_line(report, tz);
    let active_unsnoozed = report.open_issues.iter().filter(|i| !i.snoozed).count();
    let unacked_disk_trouble = report
        .disks
        .iter()
        .filter(|d| d.state.is_trouble() && !d.acknowledged && !d.snoozed)
        .count();
    let any_disk_trouble = report.disks.iter().any(|d| d.state.is_trouble());
    let health_label = if report.paused_roots_count > 0 {
        format!(
            "ACTION NEEDED ({} paused folder(s), {} open issue(s))",
            report.paused_roots_count,
            report.open_issues.len()
        )
    } else if active_unsnoozed > 0 {
        format!("ATTENTION ({active_unsnoozed} active issue(s))")
    } else if unacked_disk_trouble > 0 {
        format!("ATTENTION ({unacked_disk_trouble} disk warning(s))")
    } else if !report.open_issues.is_empty() {
        format!("OPEN ISSUES ({} acknowledged)", report.open_issues.len())
    } else if any_disk_trouble {
        "OPEN ISSUES (disk warning acknowledged)".to_string()
    } else {
        "Healthy".to_string()
    };

    let intro = if report.scheduled {
        "Below is your regular weekly backup status report from OpenBoxSync."
    } else {
        "Below is your on-demand backup status report from OpenBoxSync."
    };

    let mut table_rows: Vec<[String; 6]> = Vec::with_capacity(report.rows.len() + 2);
    table_rows.push([
        "Source -> Target".to_string(),
        "Backed Up".to_string(),
        "Files".to_string(),
        "Backed Up %".to_string(),
        "Last Completed".to_string(),
        "Last Activity".to_string(),
    ]);

    for row in &report.rows {
        let is_oo = row.sync_mode == SyncMode::OnlineOnly;
        let completed_fallback = row_last_completed_fallback(row);
        table_rows.push([
            format!("{} -> {}", row.source_label, row.target_label),
            format_bytes_cell(row.backed_up_bytes, row.delta_bytes, is_oo),
            format_files_cell(row.backed_up_files, row.delta_files, is_oo),
            row.status_label.clone(),
            format_relative_age(row.last_completed_at.as_deref(), now, completed_fallback),
            format_relative_age(row.last_activity_at.as_deref(), now, "-"),
        ]);
    }

    if !report.rows.is_empty() {
        let all_oo = report.totals.online_only_roots == report.totals.total_roots;
        table_rows.push([
            format!("Total ({}) -> Box Cloud", report.host_name),
            format_bytes_cell(
                report.totals.backed_up_bytes,
                report.totals.delta_bytes,
                all_oo,
            ),
            format_files_cell(
                report.totals.backed_up_files,
                report.totals.delta_files,
                all_oo,
            ),
            report.totals.status_label.clone(),
            format_relative_age(
                report.totals.last_completed_at.as_deref(),
                now,
                totals_last_completed_fallback(report),
            ),
            format_relative_age(report.totals.last_activity_at.as_deref(), now, "-"),
        ]);
    }

    let mut widths = [0usize; 6];
    for r in &table_rows {
        for (i, cell) in r.iter().enumerate() {
            widths[i] = widths[i].max(cell.chars().count());
        }
    }

    let mut out = String::new();
    out.push_str("Backup Status Report\n");
    out.push_str("====================\n");
    out.push_str(intro);
    out.push('\n');
    out.push_str(&format!("Host:             {}\n", report.host_name));
    out.push_str(&format!("Version:          v{}\n", report.version));
    out.push_str(&format!("Reporting Period: {period}\n"));
    out.push_str(&format!("Health:           {health_label}\n\n"));

    if report.rows.is_empty() {
        out.push_str("No synced or backup folders are configured on this machine yet.\n");
    } else {
        for (row_idx, r) in table_rows.iter().enumerate() {
            if row_idx == table_rows.len() - 1 && table_rows.len() > 2 {
                let sep_len: usize = widths.iter().sum::<usize>() + (widths.len() - 1) * 3;
                out.push_str(&"-".repeat(sep_len));
                out.push('\n');
            }
            for (col_idx, cell) in r.iter().enumerate() {
                if col_idx > 0 {
                    out.push_str(" | ");
                }
                let pad = widths[col_idx].saturating_sub(cell.chars().count());
                if col_idx == 0 {
                    out.push_str(cell);
                    out.push_str(&" ".repeat(pad));
                } else {
                    out.push_str(&" ".repeat(pad));
                    out.push_str(cell);
                }
            }
            out.push('\n');
            if row_idx == 0 {
                let sep_len: usize = widths.iter().sum::<usize>() + (widths.len() - 1) * 3;
                out.push_str(&"-".repeat(sep_len));
                out.push('\n');
            }
        }
    }

    out.push_str("\nDisks:\n");
    if report.disks.is_empty() {
        out.push_str("  No local disk readings recorded yet.\n");
    } else {
        let mut disk_rows: Vec<[String; 7]> = Vec::with_capacity(report.disks.len() + 1);
        disk_rows.push([
            "Disk".to_string(),
            "Used For".to_string(),
            "State".to_string(),
            "Bad Sectors".to_string(),
            "Change".to_string(),
            "Temp".to_string(),
            "Age".to_string(),
        ]);
        for d in &report.disks {
            let state_cell = if d.acknowledged && d.state.is_trouble() {
                format!("{} [ack]", d.state_label)
            } else if d.snoozed && d.state.is_trouble() {
                format!("{} [snoozed]", d.state_label)
            } else {
                d.state_label.clone()
            };
            let roles_cell = if d.roles.is_empty() {
                "-".to_string()
            } else {
                d.roles.join(", ")
            };
            disk_rows.push([
                d.display_name.clone(),
                roles_cell,
                state_cell,
                format_bad_sectors_count(d.bad_sectors),
                format_bad_sectors_delta(d.bad_sectors_delta),
                format_temperature_c(d.temperature_c),
                format_power_on_hours(d.power_on_hours),
            ]);
        }
        let mut d_widths = [0usize; 7];
        for r in &disk_rows {
            for (i, cell) in r.iter().enumerate() {
                d_widths[i] = d_widths[i].max(cell.chars().count());
            }
        }
        for (row_idx, r) in disk_rows.iter().enumerate() {
            for (col_idx, cell) in r.iter().enumerate() {
                if col_idx > 0 {
                    out.push_str(" | ");
                }
                let pad = d_widths[col_idx].saturating_sub(cell.chars().count());
                if col_idx <= 2 {
                    out.push_str(cell);
                    out.push_str(&" ".repeat(pad));
                } else {
                    out.push_str(&" ".repeat(pad));
                    out.push_str(cell);
                }
            }
            out.push('\n');
            if row_idx == 0 {
                let sep_len: usize = d_widths.iter().sum::<usize>() + (d_widths.len() - 1) * 3;
                out.push_str(&"-".repeat(sep_len));
                out.push('\n');
            }
        }
        for d in &report.disks {
            if let Some(ref note) = d.note {
                out.push_str(&format!("  Note ({}): {note}\n", d.display_name));
            }
            if d.state.is_trouble() {
                if let Some(ref first_ts) = d.first_alerted_at {
                    let first_lbl = format_local_datetime_short(first_ts, tz);
                    let updated_note = match d.last_alerted_at.as_deref() {
                        Some(last_ts) if last_ts != first_ts => format!(
                            " (last updated {})",
                            format_local_datetime_short(last_ts, tz)
                        ),
                        _ => String::new(),
                    };
                    out.push_str(&format!(
                        "  History ({}): We already warned you on {first_lbl}{updated_note}. \
                         Shown here in your weekly report so you can keep track; you will only get an immediate alert if it gets worse or changes.\n",
                        d.display_name
                    ));
                }
                if let Some(ref what) = d.what_is_happening {
                    out.push_str(&format!(
                        "  What is happening ({}): {what}\n",
                        d.display_name
                    ));
                }
                if let Some(ref why) = d.why_you_see_this {
                    out.push_str(&format!("  Why you see this ({}): {why}\n", d.display_name));
                }
                if !d.next_steps.is_empty() {
                    out.push_str(&format!("  What to do next ({}):\n", d.display_name));
                    for (step_idx, step) in d.next_steps.iter().enumerate() {
                        out.push_str(&format!("    {}. {step}\n", step_idx + 1));
                    }
                }
            }
        }
    }

    if !report.open_issues.is_empty() {
        out.push_str("\nOpen Issues:\n");
        for (idx, issue) in report.open_issues.iter().enumerate() {
            let snooze_note = if issue.snoozed { " [acknowledged]" } else { "" };
            let cadence_note = if issue.alerts_only_on_change {
                " [weekly report only unless worse]"
            } else {
                ""
            };
            let first_note = issue
                .first_alerted_at
                .as_deref()
                .map(|ts| format!("first warned {}, ", format_local_datetime_short(ts, tz)))
                .unwrap_or_default();
            out.push_str(&format!(
                "  {}. [{}] {} ({first_note}open {}){snooze_note}{cadence_note}: {}\n",
                idx + 1,
                issue.severity.to_ascii_uppercase(),
                issue.title,
                issue.open_for,
                sanitize_single_line_display(&issue.summary)
            ));
        }
    }

    let status_cmd = if report.system_mode {
        "openboxsync --system status"
    } else {
        "openboxsync status"
    };
    let report_cmd = if report.system_mode {
        "sudo openboxsync --system report send"
    } else {
        "openboxsync report send"
    };
    out.push('\n');
    out.push_str(&format!(
        "Weekly Schedule:  {}\n",
        report.schedule.format_summary()
    ));
    if let Some(ref next_at) = report.next_scheduled_at {
        out.push_str(&format!(
            "Next Scheduled:   {}\n",
            format_local_datetime_short(next_at, tz)
        ));
    }
    out.push_str(&format!("Live Status:      {status_cmd}\n"));
    out.push_str(&format!("On-Demand Report: {report_cmd}\n"));
    out.push_str(&format!("\n--\n{}\n", crate::UNOFFICIAL_NOTICE));
    out
}

fn format_delta_html_span(delta: Option<i64>, text: Option<String>) -> String {
    match (delta, text) {
        (Some(d), Some(lbl)) if d > 0 => format!(
            " <span style=\"color:#15803d;font-weight:600;white-space:nowrap;\">{}</span>",
            html_escape(&lbl)
        ),
        (Some(d), Some(lbl)) if d < 0 => format!(
            " <span style=\"color:#b45309;font-weight:600;white-space:nowrap;\">{}</span>",
            html_escape(&lbl)
        ),
        _ => String::new(),
    }
}

/// Renders a clean CrashPlan-inspired HTML table email (strictly HTML-escaped against injection).
pub fn render_report_html<Tz: TimeZone>(report: &BackupStatusReport, tz: &Tz) -> String
where
    Tz::Offset: std::fmt::Display,
{
    let now = parse_utc(&report.generated_at).unwrap_or_else(Utc::now);
    let period = format_period_line(report, tz);
    let active_unsnoozed = report.open_issues.iter().filter(|i| !i.snoozed).count();
    let unacked_disk_trouble = report
        .disks
        .iter()
        .filter(|d| d.state.is_trouble() && !d.acknowledged && !d.snoozed)
        .count();
    let any_disk_trouble = report.disks.iter().any(|d| d.state.is_trouble());
    let (badge_bg, badge_fg, badge_text) = if report.paused_roots_count > 0 {
        ("#fee2e2", "#991b1b", "Action Needed")
    } else if active_unsnoozed > 0 || unacked_disk_trouble > 0 {
        ("#fef3c7", "#92400e", "Attention Needed")
    } else if !report.open_issues.is_empty() || any_disk_trouble {
        ("#fef3c7", "#92400e", "Acknowledged Issues")
    } else {
        ("#dcfce7", "#166534", "Healthy")
    };

    let intro = if report.scheduled {
        "Below is a regular weekly backup status report to keep you informed about the health of your backups."
    } else {
        "Below is an on-demand backup status report to keep you informed about the health of your backups."
    };

    let mut rows_html = String::new();
    for (idx, row) in report.rows.iter().enumerate() {
        let is_oo = row.sync_mode == SyncMode::OnlineOnly;
        let bg = if idx % 2 == 1 { "#f8fafc" } else { "#ffffff" };
        let source_cell = format!(
            "<strong>{}</strong> &rarr; {}",
            html_escape(&row.source_label),
            html_escape(&row.target_label)
        );
        let bytes_cell = if is_oo {
            "<span style=\"color:#64748b;\">0 B (virtual)</span>".to_string()
        } else {
            format!(
                "{}{}",
                html_escape(&format_compact_bytes(row.backed_up_bytes)),
                format_delta_html_span(
                    row.delta_bytes,
                    row.delta_bytes.and_then(format_bytes_delta)
                )
            )
        };
        let files_cell = if is_oo {
            "<span style=\"color:#64748b;\">&mdash;</span>".to_string()
        } else {
            format!(
                "{}{}",
                html_escape(&format_compact_count(row.backed_up_files)),
                format_delta_html_span(
                    row.delta_files,
                    row.delta_files.and_then(format_count_delta)
                )
            )
        };
        let pct_color = if row.paused_by_circuit_breaker {
            "#b91c1c"
        } else if row.skipped_count > 0 {
            "#b45309"
        } else {
            "#0f172a"
        };
        let completed_fallback = row_last_completed_fallback(row);
        let last_completed =
            format_relative_age(row.last_completed_at.as_deref(), now, completed_fallback);
        let last_activity = format_relative_age(row.last_activity_at.as_deref(), now, "-");

        rows_html.push_str(&format!(
            "<tr style=\"background:{bg};\">\
             <td style=\"padding:10px 12px;border-bottom:1px solid #e2e8f0;text-align:left;\">{source_cell}</td>\
             <td style=\"padding:10px 12px;border-bottom:1px solid #e2e8f0;text-align:right;white-space:nowrap;\">{bytes_cell}</td>\
             <td style=\"padding:10px 12px;border-bottom:1px solid #e2e8f0;text-align:right;white-space:nowrap;\">{files_cell}</td>\
             <td style=\"padding:10px 12px;border-bottom:1px solid #e2e8f0;text-align:right;font-weight:600;color:{pct_color};white-space:nowrap;\">{}</td>\
             <td style=\"padding:10px 12px;border-bottom:1px solid #e2e8f0;text-align:right;white-space:nowrap;\">{}</td>\
             <td style=\"padding:10px 12px;border-bottom:1px solid #e2e8f0;text-align:right;white-space:nowrap;\">{}</td>\
             </tr>",
            html_escape(&row.status_label),
            html_escape(&last_completed),
            html_escape(&last_activity),
        ));
    }

    if !report.rows.is_empty() {
        let all_oo = report.totals.online_only_roots == report.totals.total_roots;
        let tot_bytes = if all_oo {
            "<span style=\"color:#64748b;\">0 B (virtual)</span>".to_string()
        } else {
            format!(
                "{}{}",
                html_escape(&format_compact_bytes(report.totals.backed_up_bytes)),
                format_delta_html_span(
                    report.totals.delta_bytes,
                    report.totals.delta_bytes.and_then(format_bytes_delta)
                )
            )
        };
        let tot_files = if all_oo {
            "<span style=\"color:#64748b;\">&mdash;</span>".to_string()
        } else {
            format!(
                "{}{}",
                html_escape(&format_compact_count(report.totals.backed_up_files)),
                format_delta_html_span(
                    report.totals.delta_files,
                    report.totals.delta_files.and_then(format_count_delta)
                )
            )
        };
        let tot_completed = format_relative_age(
            report.totals.last_completed_at.as_deref(),
            now,
            totals_last_completed_fallback(report),
        );
        let tot_activity = format_relative_age(report.totals.last_activity_at.as_deref(), now, "-");
        rows_html.push_str(&format!(
            "<tr style=\"background:#f1f5f9;font-weight:700;\">\
             <td style=\"padding:10px 12px;border-top:2px solid #cbd5e1;text-align:left;\">Total ({}) &rarr; Box Cloud</td>\
             <td style=\"padding:10px 12px;border-top:2px solid #cbd5e1;text-align:right;white-space:nowrap;\">{tot_bytes}</td>\
             <td style=\"padding:10px 12px;border-top:2px solid #cbd5e1;text-align:right;white-space:nowrap;\">{tot_files}</td>\
             <td style=\"padding:10px 12px;border-top:2px solid #cbd5e1;text-align:right;white-space:nowrap;\">{}</td>\
             <td style=\"padding:10px 12px;border-top:2px solid #cbd5e1;text-align:right;white-space:nowrap;\">{}</td>\
             <td style=\"padding:10px 12px;border-top:2px solid #cbd5e1;text-align:right;white-space:nowrap;\">{}</td>\
             </tr>",
            html_escape(&report.host_name),
            html_escape(&report.totals.status_label),
            html_escape(&tot_completed),
            html_escape(&tot_activity),
        ));
    } else {
        rows_html.push_str(
            "<tr><td colspan=\"6\" style=\"padding:12px;color:#64748b;text-align:center;\">\
             No synced or backup folders are configured on this machine yet.\
             </td></tr>",
        );
    }

    let mut disks_html = String::new();
    disks_html.push_str(
        "<div style=\"margin-top:20px;\">\
         <h2 style=\"margin:0 0 8px 0;font-size:15px;color:#0f172a;\">Disks</h2>",
    );
    if report.disks.is_empty() {
        disks_html.push_str(
            "<p style=\"margin:0;font-size:13px;color:#64748b;\">No local disk readings recorded yet.</p>",
        );
    } else {
        disks_html.push_str(
            "<table style=\"width:100%;border-collapse:collapse;font-size:13px;border:1px solid #e2e8f0;\">\
             <thead>\
             <tr style=\"background:#1e293b;color:#ffffff;\">\
             <th style=\"padding:8px 10px;text-align:left;\">Disk</th>\
             <th style=\"padding:8px 10px;text-align:left;\">Used For</th>\
             <th style=\"padding:8px 10px;text-align:left;\">State</th>\
             <th style=\"padding:8px 10px;text-align:right;\">Bad Sectors</th>\
             <th style=\"padding:8px 10px;text-align:right;\">Change</th>\
             <th style=\"padding:8px 10px;text-align:right;\">Temp</th>\
             <th style=\"padding:8px 10px;text-align:right;\">Age</th>\
             </tr>\
             </thead>\
             <tbody>",
        );
        for (idx, d) in report.disks.iter().enumerate() {
            let bg = if idx % 2 == 1 { "#f8fafc" } else { "#ffffff" };
            let state_color = match d.state {
                DiskHealthState::Failing => "#b91c1c",
                DiskHealthState::Watch => "#b45309",
                DiskHealthState::Unavailable => "#64748b",
                DiskHealthState::Healthy => "#15803d",
            };
            let state_txt = if d.acknowledged && d.state.is_trouble() {
                format!("{} (acknowledged)", d.state_label)
            } else if d.snoozed && d.state.is_trouble() {
                format!("{} (snoozed)", d.state_label)
            } else {
                d.state_label.clone()
            };
            let roles_txt = if d.roles.is_empty() {
                "-".to_string()
            } else {
                d.roles.join(", ")
            };
            let note_html = d
                .note
                .as_deref()
                .map(|n| {
                    format!(
                        "<div style=\"font-size:11px;color:#64748b;margin-top:2px;\">{}</div>",
                        html_escape(n)
                    )
                })
                .unwrap_or_default();
            disks_html.push_str(&format!(
                "<tr style=\"background:{bg};\">\
                 <td style=\"padding:8px 10px;border-bottom:1px solid #e2e8f0;text-align:left;\"><strong>{}</strong>{note_html}</td>\
                 <td style=\"padding:8px 10px;border-bottom:1px solid #e2e8f0;text-align:left;\">{}</td>\
                 <td style=\"padding:8px 10px;border-bottom:1px solid #e2e8f0;text-align:left;font-weight:700;color:{state_color};white-space:nowrap;\">{}</td>\
                 <td style=\"padding:8px 10px;border-bottom:1px solid #e2e8f0;text-align:right;white-space:nowrap;\">{}</td>\
                 <td style=\"padding:8px 10px;border-bottom:1px solid #e2e8f0;text-align:right;white-space:nowrap;\">{}</td>\
                 <td style=\"padding:8px 10px;border-bottom:1px solid #e2e8f0;text-align:right;white-space:nowrap;\">{}</td>\
                 <td style=\"padding:8px 10px;border-bottom:1px solid #e2e8f0;text-align:right;white-space:nowrap;\">{}</td>\
                 </tr>",
                html_escape(&d.display_name),
                html_escape(&roles_txt),
                html_escape(&state_txt),
                html_escape(&format_bad_sectors_count(d.bad_sectors)),
                html_escape(&format_bad_sectors_delta(d.bad_sectors_delta)),
                html_escape(&format_temperature_c(d.temperature_c)),
                html_escape(&format_power_on_hours(d.power_on_hours)),
            ));
        }
        disks_html.push_str("</tbody></table>");
        for d in &report.disks {
            if !d.state.is_trouble() {
                continue;
            }
            let (card_bg, card_border, card_title_fg) = if d.state == DiskHealthState::Failing {
                ("#fef2f2", "#fecaca", "#991b1b")
            } else {
                ("#fffbeb", "#fde68a", "#92400e")
            };
            let mut details_block = String::new();
            if let Some(ref first_ts) = d.first_alerted_at {
                let first_lbl = format_local_datetime_short(first_ts, tz);
                let updated_note = match d.last_alerted_at.as_deref() {
                    Some(last_ts) if last_ts != first_ts => format!(
                        " (last updated {})",
                        format_local_datetime_short(last_ts, tz)
                    ),
                    _ => String::new(),
                };
                details_block.push_str(&format!(
                    "<p style=\"margin:4px 0;font-size:12px;color:#475569;\"><strong>History:</strong> We already warned you on {}{}. Shown here in your weekly status report so you can keep track; you will only receive an immediate alert if it gets worse or changes.</p>",
                    html_escape(&first_lbl),
                    html_escape(&updated_note),
                ));
            }
            if let Some(ref what) = d.what_is_happening {
                details_block.push_str(&format!(
                    "<p style=\"margin:4px 0;font-size:13px;color:#1e293b;\"><strong>What is happening:</strong> {}</p>",
                    html_escape(what),
                ));
            }
            if let Some(ref why) = d.why_you_see_this {
                details_block.push_str(&format!(
                    "<p style=\"margin:4px 0;font-size:13px;color:#334155;\"><strong>Why you are seeing this:</strong> {}</p>",
                    html_escape(why),
                ));
            }
            if !d.next_steps.is_empty() {
                details_block.push_str(
                    "<p style=\"margin:6px 0 2px 0;font-size:13px;color:#1e293b;\"><strong>What to do next:</strong></p>\
                     <ol style=\"margin:0;padding-left:20px;font-size:13px;color:#334155;line-height:1.5;\">",
                );
                for step in &d.next_steps {
                    details_block.push_str(&format!("<li>{}</li>", html_escape(step)));
                }
                details_block.push_str("</ol>");
            }
            if !details_block.is_empty() {
                disks_html.push_str(&format!(
                    "<div style=\"margin-top:10px;padding:12px 14px;background:{card_bg};border:1px solid {card_border};border-radius:6px;\">\
                     <div style=\"font-weight:700;font-size:13px;color:{card_title_fg};margin-bottom:4px;\">Drive Health Explanation: {} ({})</div>\
                     {details_block}\
                     </div>",
                    html_escape(&d.display_name),
                    html_escape(&d.state_label),
                ));
            }
        }
    }
    disks_html.push_str("</div>");

    let mut issues_html = String::new();
    if !report.open_issues.is_empty() {
        issues_html.push_str(
            "<div style=\"margin-top:18px;padding:12px 14px;background:#fff7ed;border:1px solid #fed7aa;border-radius:6px;\">\
             <div style=\"font-weight:700;color:#9a3412;margin-bottom:6px;\">Open Sync Issues</div>\
             <ul style=\"margin:0;padding-left:18px;color:#7c2d12;font-size:13px;line-height:1.5;\">",
        );
        for issue in &report.open_issues {
            let snooze_tag = if issue.snoozed { " (acknowledged)" } else { "" };
            let cadence_tag = if issue.alerts_only_on_change {
                " (weekly report only unless worse)"
            } else {
                ""
            };
            let first_tag = issue
                .first_alerted_at
                .as_deref()
                .map(|ts| {
                    format!(
                        "first warned {}, ",
                        html_escape(&format_local_datetime_short(ts, tz))
                    )
                })
                .unwrap_or_default();
            issues_html.push_str(&format!(
                "<li><strong>[{}] {}</strong> ({first_tag}open {}){snooze_tag}{cadence_tag}: {}</li>",
                html_escape(&issue.severity.to_ascii_uppercase()),
                html_escape(&issue.title),
                html_escape(&issue.open_for),
                html_escape(&sanitize_single_line_display(&issue.summary)),
            ));
        }
        issues_html.push_str("</ul></div>");
    }

    let next_sched_html = report
        .next_scheduled_at
        .as_deref()
        .map(|ts| {
            format!(
                " &middot; Next scheduled: <strong>{}</strong>",
                html_escape(&format_local_datetime_short(ts, tz))
            )
        })
        .unwrap_or_default();

    format!(
        "<!doctype html>\
         <html><head><meta charset=\"utf-8\"></head>\
         <body style=\"margin:0;padding:20px;background:#f8fafc;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#0f172a;\">\
         <div style=\"max-width:780px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:8px;padding:24px;\">\
         <div style=\"display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;\">\
         <h1 style=\"margin:0;font-size:22px;color:#0f172a;\">Backup Status Report</h1>\
         <span style=\"display:inline-block;padding:4px 10px;border-radius:999px;background:{badge_bg};color:{badge_fg};font-size:12px;font-weight:700;\">{badge_text}</span>\
         </div>\
         <p style=\"margin:6px 0 12px 0;font-size:14px;color:#334155;\">{intro}</p>\
         <p style=\"margin:0 0 16px 0;font-size:13px;color:#475569;\">\
         <strong>Host:</strong> {} (v{}) &nbsp;&middot;&nbsp; <strong>Reporting Period:</strong> {}\
         </p>\
         <table style=\"width:100%;border-collapse:collapse;font-size:13px;border:1px solid #e2e8f0;\">\
         <thead>\
         <tr style=\"background:#0f172a;color:#ffffff;\">\
         <th style=\"padding:10px 12px;text-align:left;\">Source &rarr; Target</th>\
         <th style=\"padding:10px 12px;text-align:right;\">Backed Up</th>\
         <th style=\"padding:10px 12px;text-align:right;\">Files</th>\
         <th style=\"padding:10px 12px;text-align:right;\">Backed Up %</th>\
         <th style=\"padding:10px 12px;text-align:right;\">Last Completed</th>\
         <th style=\"padding:10px 12px;text-align:right;\">Last Activity</th>\
         </tr>\
         </thead>\
         <tbody>{rows_html}</tbody>\
         </table>\
         {disks_html}\
         {issues_html}\
         <p style=\"margin:18px 0 0 0;font-size:12px;color:#64748b;\">\
         Weekly schedule: <strong>{}</strong>{next_sched_html}\
         </p>\
         <hr style=\"border:none;border-top:1px solid #e2e8f0;margin:16px 0;\">\
         <p style=\"margin:0;font-size:11px;color:#94a3b8;\">{}</p>\
         </div></body></html>",
        html_escape(&report.host_name),
        html_escape(&report.version),
        html_escape(&period),
        html_escape(&report.schedule.format_summary()),
        html_escape(crate::UNOFFICIAL_NOTICE),
    )
}

/// Composes the HTML + plain-text [`AlertEmailMessage`] for a [`BackupStatusReport`].
pub fn compose_backup_status_report_email<Tz: TimeZone>(
    cfg: &AlertEmailConfig,
    report: &BackupStatusReport,
    tz: &Tz,
) -> AlertEmailMessage
where
    Tz::Offset: std::fmt::Display,
{
    let active_unsnoozed = report.open_issues.iter().filter(|i| !i.snoozed).count();
    let unacked_disk_trouble = report
        .disks
        .iter()
        .filter(|d| d.state.is_trouble() && !d.acknowledged && !d.snoozed)
        .count();
    let tag = if report.paused_roots_count > 0 || active_unsnoozed > 0 || unacked_disk_trouble > 0 {
        "[OpenBoxSync][Attention]"
    } else {
        "[OpenBoxSync]"
    };
    let period = format_period_line(report, tz);
    let subject = format!(
        "{tag} Backup Status Report: {} ({period})",
        report.host_name
    );
    let body_text = render_report_plain_text(report, tz);
    let body_html = render_report_html(report, tz);

    AlertEmailMessage::new(
        &cfg.from_address,
        cfg.from_name.clone(),
        cfg.recipients.clone(),
        subject,
        body_text,
    )
    .with_html(body_html)
}

/// Sends an on-demand backup status report using `<state_root>/auth/alert_email.json` + SQLite.
/// Does NOT reset the scheduled weekly baseline or skip the upcoming weekly report slot.
pub async fn send_backup_status_report_now(
    paths: &AppPaths,
    store: &StateStore,
    system_mode: bool,
    transport_override: Option<Arc<dyn AlertEmailTransport>>,
) -> Result<(BackupStatusReport, Vec<String>), AlertOperationError> {
    let cfg = load_alert_email_config(paths)?.ok_or(AlertOperationError::NotConfigured)?;
    cfg.validate()?;
    if !cfg.is_fully_verified() {
        return Err(AlertOperationError::NotVerified);
    }

    let now_local = Local::now();
    let now_utc = now_local.with_timezone(&Utc);
    let host = local_hostname_label();
    let report = build_backup_status_report(
        store,
        &host,
        &cfg.weekly_report,
        false,
        system_mode,
        &now_local,
    )?;

    let transport = match transport_override {
        Some(t) => t,
        None => build_transport(&cfg.transport)?,
    };
    let msg = compose_backup_status_report_email(&cfg, &report, &Local);
    match transport.send_email(&msg).await {
        Ok(()) => {
            let _ = store.record_alert_delivery(
                "manual_report",
                transport.kind_label(),
                &cfg.recipients,
                &[],
                true,
                None,
                None,
                now_utc,
            );
            Ok((report, cfg.recipients))
        }
        Err(err) => {
            let _ = store.record_alert_delivery(
                "manual_report",
                transport.kind_label(),
                &cfg.recipients,
                &[],
                false,
                Some(err.kind.as_str()),
                Some(&err.friendly_summary()),
                now_utc,
            );
            Err(AlertOperationError::Delivery(err))
        }
    }
}

/// Evaluates whether a scheduled weekly backup status report is due and dispatches it once,
/// advancing the stored weekly delta baseline only after confirmed delivery.
pub async fn dispatch_due_weekly_report<Tz: TimeZone>(
    store: &StateStore,
    cfg: &AlertEmailConfig,
    host_name: &str,
    system_mode: bool,
    transport_override: Option<Arc<dyn AlertEmailTransport>>,
    now_local: &DateTime<Tz>,
) -> Result<WeeklyReportDispatchOutcome, AlertOperationError>
where
    Tz::Offset: std::fmt::Display,
{
    if !cfg.is_verified_and_active() {
        return Ok(WeeklyReportDispatchOutcome::NotConfiguredOrUnverified);
    }
    if !cfg.weekly_report.enabled {
        return Ok(WeeklyReportDispatchOutcome::Disabled);
    }

    let now_utc = now_local.with_timezone(&Utc);
    if ensure_weekly_report_baseline_seeded(store, now_utc)? {
        return Ok(WeeklyReportDispatchOutcome::BaselineSeeded);
    }

    let last_sent_at = load_weekly_report_last_sent_at(store);
    let baseline_seeded_at =
        load_weekly_report_baseline(store).and_then(|b| parse_utc(&b.captured_at));

    if !is_weekly_report_due(
        now_local,
        &cfg.weekly_report,
        last_sent_at,
        baseline_seeded_at,
    ) {
        let next_due_at = next_weekly_report_at(
            now_local,
            &cfg.weekly_report,
            last_sent_at,
            baseline_seeded_at,
        );
        return Ok(WeeklyReportDispatchOutcome::NotDue { next_due_at });
    }

    if let Some(retry_at) = load_weekly_report_next_retry_at(store) {
        if now_utc < retry_at {
            return Ok(WeeklyReportDispatchOutcome::RetryBackoff {
                next_retry_at: retry_at,
            });
        }
    }

    let report = build_backup_status_report(
        store,
        host_name,
        &cfg.weekly_report,
        true,
        system_mode,
        now_local,
    )?;
    let new_baseline = capture_backup_report_baseline(store, now_utc)?;
    let tz = now_local.timezone();
    let msg = compose_backup_status_report_email(cfg, &report, &tz);

    let transport = match transport_override {
        Some(t) => t,
        None => build_transport(&cfg.transport)?,
    };

    store.prove_writable()?;
    match transport.send_email(&msg).await {
        Ok(()) => {
            save_weekly_report_baseline(store, &new_baseline)?;
            store.set_meta(META_WEEKLY_REPORT_LAST_SENT_AT, &format_utc(now_utc))?;
            let _ = store.delete_meta(META_WEEKLY_REPORT_NEXT_RETRY_AT);
            let _ = store.delete_meta(META_WEEKLY_REPORT_RETRY_ATTEMPTS);
            let _ = store.record_alert_delivery(
                "weekly_report",
                transport.kind_label(),
                &cfg.recipients,
                &[],
                true,
                None,
                None,
                now_utc,
            );
            let next_due_at =
                next_weekly_report_at(now_local, &cfg.weekly_report, Some(now_utc), Some(now_utc));
            Ok(WeeklyReportDispatchOutcome::Sent {
                recipients: cfg.recipients.clone(),
                next_due_at,
            })
        }
        Err(err) => {
            let prev_attempts: u32 = store
                .get_meta(META_WEEKLY_REPORT_RETRY_ATTEMPTS)
                .ok()
                .flatten()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let next_attempts = prev_attempts.saturating_add(1);
            let backoff_secs = delivery_retry_backoff_secs(prev_attempts);
            let next_retry = now_utc + Duration::seconds(backoff_secs as i64);
            let _ = store.set_meta(
                META_WEEKLY_REPORT_RETRY_ATTEMPTS,
                &next_attempts.to_string(),
            );
            let _ = store.set_meta(META_WEEKLY_REPORT_NEXT_RETRY_AT, &format_utc(next_retry));
            let _ = store.record_alert_delivery(
                "weekly_report",
                transport.kind_label(),
                &cfg.recipients,
                &[],
                false,
                Some(err.kind.as_str()),
                Some(&err.friendly_summary()),
                now_utc,
            );
            Ok(WeeklyReportDispatchOutcome::DeliveryFailed {
                error: err.friendly_summary(),
                next_retry_at: next_retry,
            })
        }
    }
}

/// Updates only the weekly report schedule in `<state_root>/auth/alert_email.json` without
/// modifying transport credentials or invalidating verified recipients.
pub fn update_weekly_report_schedule_in_paths(
    paths: &AppPaths,
    schedule: WeeklyReportSchedule,
) -> Result<AlertEmailConfig, AlertOperationError> {
    schedule.validate()?;
    let mut cfg = load_alert_email_config(paths)?.ok_or(AlertOperationError::NotConfigured)?;
    cfg.weekly_report = schedule;
    save_alert_email_config(paths, &cfg)?;
    Ok(cfg)
}

/// Parses an `HH:MM` (or `H:MM` or `H`) local time string into `(hour, minute)`.
pub fn parse_report_time_hm(raw: &str) -> Result<(u8, u8), AlertEmailConfigError> {
    let trimmed = raw.trim();
    let (h_str, m_str) = match trimmed.split_once(':') {
        Some((h, m)) => (h.trim(), m.trim()),
        None => (trimmed, "0"),
    };
    let hour: u8 = h_str.parse().map_err(|_| {
        AlertEmailConfigError::InvalidConfig(format!(
            "invalid weekly report time `{trimmed}` (expected HH:MM, e.g. 07:00)"
        ))
    })?;
    let minute: u8 = m_str.parse().map_err(|_| {
        AlertEmailConfigError::InvalidConfig(format!(
            "invalid weekly report time `{trimmed}` (expected HH:MM, e.g. 07:00)"
        ))
    })?;
    if hour > 23 || minute > 59 {
        return Err(AlertEmailConfigError::InvalidConfig(format!(
            "weekly report time `{trimmed}` out of range (hour 0..=23, minute 0..=59)"
        )));
    }
    Ok((hour, minute))
}

/// Convenience parser for weekday strings (`mon`..`sun`, `monday`..`sunday`).
pub fn parse_report_weekday(raw: &str) -> Result<ReportWeekday, AlertEmailConfigError> {
    ReportWeekday::parse(raw).ok_or_else(|| {
        AlertEmailConfigError::InvalidConfig(format!(
            "invalid weekly report day `{}` (expected mon, tue, wed, thu, fri, sat, or sun)",
            raw.trim()
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerts::{
        AlertEmailTransport, AlertTransportConfig, HttpEmailConfig, HttpEmailProvider,
    };
    use crate::db::{
        ItemType, NewRejectedUpload, NewSyncRoot, SyncState, TrackedItem, UploadRejectionReason,
    };
    use chrono::FixedOffset;
    use std::sync::Mutex;

    #[derive(Default)]
    struct CapturingTransport {
        sent: Mutex<Vec<AlertEmailMessage>>,
        fail_next: Mutex<bool>,
    }

    #[async_trait::async_trait]
    impl AlertEmailTransport for CapturingTransport {
        fn kind_label(&self) -> &'static str {
            "mock_test"
        }

        async fn send_email(
            &self,
            message: &AlertEmailMessage,
        ) -> Result<(), super::super::AlertDeliveryError> {
            let mut fail = self.fail_next.lock().unwrap();
            if *fail {
                *fail = false;
                return Err(super::super::AlertDeliveryError::new(
                    super::super::AlertDeliveryErrorKind::SoftBounceOrTransient,
                    "simulated temporary SMTP outage",
                    None,
                ));
            }
            self.sent.lock().unwrap().push(message.clone());
            Ok(())
        }
    }

    fn sample_verified_cfg(schedule: WeeklyReportSchedule) -> AlertEmailConfig {
        let mut cfg = AlertEmailConfig {
            enabled: true,
            recipients: vec!["admin@example.com".to_string()],
            from_address: "alerts@example.com".to_string(),
            from_name: Some("OpenBoxSync Alerts".to_string()),
            transport: AlertTransportConfig::HttpApi(HttpEmailConfig {
                provider: HttpEmailProvider::Resend,
                endpoint_url: Some("https://api.resend.com/emails".to_string()),
                api_key: Some("re_test_key".to_string()),
                auth_header_name: None,
                auth_header_value: None,
            }),
            reminder_interval_secs: 86_400,
            preferred_digest_hour_local: None,
            send_resolved_emails: true,
            weekly_report: schedule,
            verified: false,
            verified_at: None,
            verified_transport_fingerprint: None,
            recipient_verifications: std::collections::BTreeMap::new(),
            pending_challenges: std::collections::BTreeMap::new(),
        };
        let now = Utc::now();
        let code = cfg
            .issue_verification_challenge("admin@example.com", now)
            .unwrap();
        cfg.verify_code(Some("admin@example.com"), &code, now)
            .unwrap();
        cfg
    }

    #[test]
    fn test_weekly_report_schedule_defaults_and_slot_math() {
        let sched = WeeklyReportSchedule::default();
        assert!(sched.enabled);
        assert_eq!(sched.weekday, ReportWeekday::Monday);
        assert_eq!(sched.hour, 7);
        assert_eq!(sched.minute, 0);
        assert_eq!(sched.format_summary(), "Mon 07:00 (local time)");

        assert_eq!(parse_report_time_hm("07:00").unwrap(), (7, 0));
        assert_eq!(parse_report_time_hm("18:30").unwrap(), (18, 30));
        assert_eq!(parse_report_time_hm("9").unwrap(), (9, 0));
        assert!(parse_report_time_hm("24:00").is_err());
        assert!(parse_report_time_hm("07:60").is_err());
        assert_eq!(parse_report_weekday("mon").unwrap(), ReportWeekday::Monday);
        assert_eq!(
            parse_report_weekday("Sunday").unwrap(),
            ReportWeekday::Sunday
        );
        assert!(parse_report_weekday("funday").is_err());

        let est = FixedOffset::west_opt(5 * 3600).unwrap();
        // Wednesday 2026-12-16 15:00 EST -> most recent Mon 07:00 is Dec 14 07:00 EST (12:00 UTC),
        // next Mon 07:00 is Dec 21 07:00 EST (12:00 UTC).
        let wed = est.with_ymd_and_hms(2026, 12, 16, 15, 0, 0).unwrap();
        let (prev_slot, next_slot) = scheduled_slots_around(&wed, &sched);
        assert_eq!(
            prev_slot,
            Utc.with_ymd_and_hms(2026, 12, 14, 12, 0, 0).unwrap()
        );
        assert_eq!(
            next_slot,
            Utc.with_ymd_and_hms(2026, 12, 21, 12, 0, 0).unwrap()
        );

        // Seeded on Wednesday -> NOT due yet on Wednesday or Sunday!
        let wed_utc = wed.with_timezone(&Utc);
        assert!(!is_weekly_report_due(&wed, &sched, None, Some(wed_utc)));
        let sun = est.with_ymd_and_hms(2026, 12, 20, 23, 59, 0).unwrap();
        assert!(!is_weekly_report_due(&sun, &sched, None, Some(wed_utc)));

        // Monday 06:59 EST -> still NOT due.
        let mon_before = est.with_ymd_and_hms(2026, 12, 21, 6, 59, 0).unwrap();
        assert!(!is_weekly_report_due(
            &mon_before,
            &sched,
            None,
            Some(wed_utc)
        ));

        // Monday 07:00 EST -> DUE!
        let mon_at = est.with_ymd_and_hms(2026, 12, 21, 7, 0, 0).unwrap();
        assert!(is_weekly_report_due(&mon_at, &sched, None, Some(wed_utc)));

        // After sending at Monday 07:00:05 EST -> NOT due again at Monday 07:05 EST.
        let sent_at = mon_at.with_timezone(&Utc) + Duration::seconds(5);
        let mon_after = est.with_ymd_and_hms(2026, 12, 21, 7, 5, 0).unwrap();
        assert!(!is_weekly_report_due(
            &mon_after,
            &sched,
            Some(sent_at),
            Some(wed_utc)
        ));

        // Missed Monday 07:00 while sleeping, woke Monday 09:30 EST -> STILL due once!
        let mon_late = est.with_ymd_and_hms(2026, 12, 28, 9, 30, 0).unwrap();
        assert!(is_weekly_report_due(
            &mon_late,
            &sched,
            Some(sent_at),
            Some(wed_utc)
        ));
    }

    #[tokio::test]
    async fn test_weekly_report_seed_dispatch_deltas_html_and_retry_backoff() {
        let tmp = tempfile::tempdir().unwrap();
        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
        let root_a = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "100".to_string(),
                name: "home & labs".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: tmp.path().join("home").display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-home".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        let root_b = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "200".to_string(),
                name: "data0".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: tmp.path().join("data0").display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-data0".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        let est = FixedOffset::west_opt(5 * 3600).unwrap();
        let wed = est.with_ymd_and_hms(2026, 12, 16, 14, 0, 0).unwrap();
        let wed_str = format_utc(wed.with_timezone(&Utc));

        store
            .bulk_upsert_tracked_items(&[TrackedItem {
                box_id: "f-1".to_string(),
                sync_root_id: root_a.id,
                parent_box_id: Some("100".to_string()),
                item_type: ItemType::File,
                rel_path: "a.bin".to_string(),
                name: "a.bin".to_string(),
                size: 1_000_000,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(wed_str.clone()),
                updated_at: wed_str.clone(),
                remote_name: None,
            }])
            .unwrap();
        store
            .update_sync_root_last_full_scan(root_a.id, wed.with_timezone(&Utc))
            .unwrap();
        store
            .set_meta(
                &backup_checkpoint_meta_key(root_b.id),
                r#"{"completed_units":["a","b"],"started_at":"2026-12-16T18:00:00Z","total_units":4}"#,
            )
            .unwrap();
        store
            .upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: root_a.id,
                rel_path: "dup/file".to_string(),
                item_type: ItemType::File,
                size: 100,
                mtime_ns: 1,
                reason: UploadRejectionReason::CaseCollision,
                message: "case collision".to_string(),
            })
            .unwrap();

        let cfg = sample_verified_cfg(WeeklyReportSchedule::default());
        let transport = Arc::new(CapturingTransport::default());

        // 1. First tick on Wednesday seeds baseline WITHOUT firing an immediate email.
        let out1 = dispatch_due_weekly_report(
            &store,
            &cfg,
            "TestServer",
            true,
            Some(transport.clone()),
            &wed,
        )
        .await
        .unwrap();
        assert_eq!(out1, WeeklyReportDispatchOutcome::BaselineSeeded);
        assert!(transport.sent.lock().unwrap().is_empty());

        // Add 2.5 MB across 2 new files before Monday morning.
        let sun = est.with_ymd_and_hms(2026, 12, 20, 12, 0, 0).unwrap();
        let sun_str = format_utc(sun.with_timezone(&Utc));
        store
            .bulk_upsert_tracked_items(&[
                TrackedItem {
                    box_id: "f-2".to_string(),
                    sync_root_id: root_a.id,
                    parent_box_id: Some("100".to_string()),
                    item_type: ItemType::File,
                    rel_path: "b.bin".to_string(),
                    name: "b.bin".to_string(),
                    size: 2_500_000,
                    sha1: None,
                    etag: Some("1".to_string()),
                    remote_modified_at: None,
                    local_mtime_ns: None,
                    local_dev: None,
                    local_ino: None,
                    sync_state: SyncState::Synced,
                    last_synced_at: Some(sun_str.clone()),
                    updated_at: sun_str.clone(),
                    remote_name: None,
                },
                TrackedItem {
                    box_id: "f-3".to_string(),
                    sync_root_id: root_b.id,
                    parent_box_id: Some("200".to_string()),
                    item_type: ItemType::File,
                    rel_path: "c.bin".to_string(),
                    name: "c.bin".to_string(),
                    size: 500_000,
                    sha1: None,
                    etag: Some("1".to_string()),
                    remote_modified_at: None,
                    local_mtime_ns: None,
                    local_dev: None,
                    local_ino: None,
                    sync_state: SyncState::Synced,
                    last_synced_at: Some(sun_str.clone()),
                    updated_at: sun_str.clone(),
                    remote_name: None,
                },
            ])
            .unwrap();

        // 2. Monday 07:01 EST transient delivery failure sets retry backoff cleanly.
        let mon_0701 = est.with_ymd_and_hms(2026, 12, 21, 7, 1, 0).unwrap();
        *transport.fail_next.lock().unwrap() = true;
        let out_fail = dispatch_due_weekly_report(
            &store,
            &cfg,
            "TestServer",
            true,
            Some(transport.clone()),
            &mon_0701,
        )
        .await
        .unwrap();
        assert!(matches!(
            out_fail,
            WeeklyReportDispatchOutcome::DeliveryFailed { .. }
        ));

        // 1 minute later: still in backoff (no tight retry loop).
        let mon_0702 = est.with_ymd_and_hms(2026, 12, 21, 7, 2, 0).unwrap();
        let out_bo = dispatch_due_weekly_report(
            &store,
            &cfg,
            "TestServer",
            true,
            Some(transport.clone()),
            &mon_0702,
        )
        .await
        .unwrap();
        assert!(matches!(
            out_bo,
            WeeklyReportDispatchOutcome::RetryBackoff { .. }
        ));

        // 3. After backoff expires (07:10 EST), report sends ONCE with HTML table & deltas!
        let mon_0710 = est.with_ymd_and_hms(2026, 12, 21, 7, 10, 0).unwrap();
        let out_sent = dispatch_due_weekly_report(
            &store,
            &cfg,
            "TestServer",
            true,
            Some(transport.clone()),
            &mon_0710,
        )
        .await
        .unwrap();
        assert!(matches!(out_sent, WeeklyReportDispatchOutcome::Sent { .. }));

        {
            let sent = transport.sent.lock().unwrap();
            assert_eq!(sent.len(), 1);
            let msg = &sent[0];
            assert!(msg.subject.contains("Backup Status Report: TestServer"));
            assert!(msg.body_text.contains("home & labs (Backup) -> Box Cloud"));
            assert!(msg.body_text.contains("3.5 MB ↑2.5 MB"));
            assert!(msg.body_text.contains("50.0% (2/4)"));
            assert!(msg
                .body_text
                .contains("sudo openboxsync --system report send"));
            let html = msg
                .body_html
                .as_deref()
                .expect("HTML body must be attached");
            assert!(html.contains("home &amp; labs (Backup)"));
            assert!(html.contains("<table"));
            assert!(html.contains("↑2.5 MB"));
            // Verify RFC 5322 multipart/alternative rendering works cleanly.
            let rfc = msg.render_rfc5322().unwrap();
            assert!(rfc.contains("Content-Type: multipart/alternative;"));
            assert!(rfc.contains("Content-Type: text/plain; charset=utf-8"));
            assert!(rfc.contains("Content-Type: text/html; charset=utf-8"));
        }

        // 4. Subsequent tick at Monday 07:15 EST must NOT resend!
        let mon_0715 = est.with_ymd_and_hms(2026, 12, 21, 7, 15, 0).unwrap();
        let out_dup = dispatch_due_weekly_report(
            &store,
            &cfg,
            "TestServer",
            true,
            Some(transport.clone()),
            &mon_0715,
        )
        .await
        .unwrap();
        assert!(matches!(
            out_dup,
            WeeklyReportDispatchOutcome::NotDue { .. }
        ));
        assert_eq!(transport.sent.lock().unwrap().len(), 1);
    }

    #[test]
    fn test_report_last_completed_pending_disabled_and_active_large_folder_progress() {
        let tmp = tempfile::tempdir().unwrap();
        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();

        let active_root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "301".to_string(),
                name: "data1".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: tmp.path().join("data1").display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-301".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        let _pending_root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "302".to_string(),
                name: "data2".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: tmp.path().join("data2").display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-302".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        let _disabled_root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "303".to_string(),
                name: "oldArchive".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: tmp.path().join("oldArchive").display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-303".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: false,
            })
            .unwrap();

        store
            .set_meta(
                &backup_checkpoint_meta_key(active_root.id),
                r#"{"completed_units":["a"],"started_at":"2026-12-20T00:00:00Z","total_units":9,"active_unit":"CalciumSignaling","active_unit_uploads":1080000}"#,
            )
            .unwrap();

        let est = FixedOffset::west_opt(5 * 3600).unwrap();
        let now_local = est.with_ymd_and_hms(2026, 12, 20, 12, 0, 0).unwrap();
        let report = build_backup_status_report(
            &store,
            "LabServer",
            &WeeklyReportSchedule::default(),
            false,
            true,
            &now_local,
        )
        .unwrap();

        let active_row = report
            .rows
            .iter()
            .find(|r| r.source_label.starts_with("data1"))
            .unwrap();
        assert_eq!(
            active_row.active_unit_name.as_deref(),
            Some("CalciumSignaling")
        );
        assert_eq!(active_row.active_unit_uploads, Some(1_080_000));
        assert_eq!(
            active_row.status_label,
            "11.1% (1/9 · 1.08M in CalciumSignaling)"
        );

        let plain = render_report_plain_text(&report, &est);
        let html = render_report_html(&report, &est);

        // Active large-folder progress appears in both plain-text and HTML.
        assert!(plain.contains("11.1% (1/9 · 1.08M in CalciumSignaling)"));
        assert!(html.contains("11.1% (1/9 · 1.08M in CalciumSignaling)"));
        // Standardized `--system status` hint.
        assert!(plain.contains("Live Status:      openboxsync --system status"));
        assert!(!plain.contains("openboxsync status --system"));

        // Pending root shows "Queued" (NOT "In progress") in Last Completed; Disabled shows "-".
        let pending_line = plain
            .lines()
            .find(|l| l.contains("data2 (Backup)"))
            .expect("pending row");
        assert!(
            pending_line.contains("Queued") && !pending_line.contains("In progress"),
            "Pending root must show Queued instead of In progress: {pending_line}"
        );
        let disabled_line = plain
            .lines()
            .find(|l| l.contains("oldArchive (Backup)"))
            .expect("disabled row");
        assert!(
            disabled_line.contains("Disabled") && !disabled_line.contains("In progress"),
            "Disabled root must show '-' instead of In progress: {disabled_line}"
        );
        assert!(html.contains(">Queued<"));
    }

    #[test]
    fn test_weekly_report_never_says_healthy_while_acknowledged_open_issues_remain() {
        let est = FixedOffset::west_opt(5 * 3600).unwrap();
        let report = BackupStatusReport {
            host_name: "LabServer".to_string(),
            version: "0.7.10".to_string(),
            generated_at: "2026-04-06T12:00:00Z".to_string(),
            period_start_at: Some("2026-03-30T12:00:00Z".to_string()),
            period_end_at: "2026-04-06T12:00:00Z".to_string(),
            scheduled: true,
            system_mode: true,
            schedule: WeeklyReportSchedule::default(),
            next_scheduled_at: None,
            rows: Vec::new(),
            totals: BackupReportTotals {
                backed_up_bytes: 1024,
                delta_bytes: Some(0),
                backed_up_files: 10,
                delta_files: Some(0),
                backed_up_pct_tenths: Some(1000),
                status_label: "100%".to_string(),
                last_completed_at: Some("2026-04-06T11:00:00Z".to_string()),
                last_activity_at: Some("2026-04-06T11:00:00Z".to_string()),
                total_roots: 1,
                online_only_roots: 0,
                skipped_count: 2,
                pending_conflicts: 0,
            },
            disks: Vec::new(),
            open_issues: vec![ReportOpenIssueSummary {
                key: "skipped_paths:root:1".to_string(),
                severity: "warning".to_string(),
                title: "Skipped files".to_string(),
                summary: "2 unreadable files".to_string(),
                open_for: "3d".to_string(),
                snoozed: true,
                first_alerted_at: None,
                alerts_only_on_change: false,
            }],
            paused_roots_count: 0,
        };

        let plain = render_report_plain_text(&report, &est);
        let html = render_report_html(&report, &est);
        assert!(
            !plain.contains("Healthy"),
            "plain weekly report headline must never say Healthy when acknowledged open issues remain:\n{plain}"
        );
        assert!(plain.contains("OPEN ISSUES (1 acknowledged)"));
        assert!(
            !html.contains(">Healthy<"),
            "HTML weekly report badge must never say Healthy when acknowledged open issues remain"
        );
        assert!(html.contains(">Acknowledged Issues<"));
    }
}
