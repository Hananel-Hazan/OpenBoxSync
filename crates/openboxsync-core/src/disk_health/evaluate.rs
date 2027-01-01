//! Pure deterministic disk health evaluator, slowness baseline detector, and watermark builder.

use super::explain::{explain_disk_health, format_disk_alert_details_plain};
use super::{
    AtaSmartAttribute, AtaSmartSnapshot, DiskAlertWatermark, DiskDailyHistoryRow, DiskHealthReason,
    DiskHealthRecord, DiskHealthState, DiskIoIntervalDelta, DiskIoStatCounter, DiskLoadBucket,
    DiskProbeInput, DiskSmartProbe, NvmeSmartSnapshot, DISK_BAD_SECTORS_CRITICAL_THRESHOLD,
    DISK_GROWTH_WINDOW_DAYS, DISK_NVME_MEDIA_ERRORS_CRITICAL_THRESHOLD,
    DISK_PENDING_OR_UNCORRECTABLE_CRITICAL_THRESHOLD, DISK_READ_FAULT_FILES_CRITICAL_THRESHOLD,
    DISK_SLOWNESS_MAX_STALE_DAYS, DISK_SLOWNESS_MIN_BASELINE_DAYS, DISK_SLOWNESS_MIN_EXTRA_MS,
    DISK_SLOWNESS_MIN_READS_PER_DAY, DISK_SLOWNESS_MIN_READS_PER_INTERVAL,
    DISK_SLOWNESS_MULTIPLIER, DISK_SLOWNESS_RECENT_DAYS, DISK_SLOWNESS_RECENT_SPAN_DAYS,
    DISK_SSD_WEAR_WATCH_PERCENT, DISK_TRANSIENT_PENDING_CONFIRM_MIN_SECS,
    DISK_TRANSIENT_PENDING_MAX_SPIKE,
};
use crate::alerts::{compute_alert_fingerprint, AlertIncidentSeverity};
use crate::db::format_utc;
use chrono::{DateTime, Duration, NaiveDate, Utc};
use std::collections::{BTreeSet, HashSet};

/// Extracted normalized SMART fields across ATA, NVMe, and Windows fallback probes.
#[derive(Debug, Clone, Default)]
pub struct ExtractedSmartMetrics {
    pub available: bool,
    pub unavailable_reason: Option<String>,
    pub smart_failing: bool,
    pub selftest_failed: bool,
    pub reallocated_sectors: Option<u64>,
    pub pending_sectors: Option<u64>,
    pub offline_uncorrectable: Option<u64>,
    pub reported_uncorrectable: Option<u64>,
    pub media_errors: Option<u64>,
    pub bad_sectors_total: Option<u64>,
    pub udma_crc_errors: Option<u64>,
    pub wear_used_pct: Option<u8>,
    pub avail_spare_pct: Option<u8>,
    pub spare_thresh_pct: Option<u8>,
    pub spare_exhausted: bool,
    pub spare_low: bool,
    pub critical_warning_critical: bool,
    pub critical_warning_watch: bool,
    pub critical_warning_labels: Vec<String>,
    pub temperature_c: Option<i16>,
    pub power_on_hours: Option<u64>,
    pub smart_updated_at: Option<String>,
}

/// Output of evaluating one disk probe against its prior state and capped daily history.
#[derive(Debug, Clone)]
pub struct DiskEvaluationResult {
    pub record: DiskHealthRecord,
    pub updated_today: DiskDailyHistoryRow,
    /// Stable semantic fingerprint for `AlertIncidentUpdate::with_fingerprint`. Only changes when
    /// trouble appears, worsens, or adds a new discrete reason.
    pub alert_fingerprint: Option<String>,
    /// Alert severity when `record.state.is_trouble()` is `true`.
    pub alert_severity: Option<AlertIncidentSeverity>,
    /// Concise single-line summary for incident alerts & notifications (zero serial numbers).
    pub alert_summary: Option<String>,
    /// Detailed multi-signal explanation for alert emails & UI (zero serial numbers).
    pub alert_details: Option<String>,
}

/// Computes an interval latency delta and load bucket from two consecutive block-device I/O
/// stat snapshots separated by `dt_secs`. Returns `None` on counter reset, unrealistic window,
/// or insufficient reads.
pub fn compute_io_interval_delta(
    prev: DiskIoStatCounter,
    cur: DiskIoStatCounter,
    dt_secs: f64,
) -> Option<DiskIoIntervalDelta> {
    if !(60.0..=6.0 * 3600.0).contains(&dt_secs) {
        return None;
    }
    if cur.reads_completed < prev.reads_completed || cur.read_time_ms < prev.read_time_ms {
        return None;
    }
    let d_reads = cur.reads_completed - prev.reads_completed;
    if d_reads < DISK_SLOWNESS_MIN_READS_PER_INTERVAL {
        return None;
    }
    let d_read_ms = cur.read_time_ms - prev.read_time_ms;
    let d_writes = cur.writes_completed.saturating_sub(prev.writes_completed);
    let d_ios = d_reads.saturating_add(d_writes);
    let iops = d_ios as f64 / dt_secs;
    let d_io_time_ms = cur.io_time_ms.saturating_sub(prev.io_time_ms);
    let busy_frac = (d_io_time_ms as f64 / (dt_secs * 1000.0)).clamp(0.0, 1.0);

    let bucket = if busy_frac >= 0.50 || iops >= 300.0 {
        DiskLoadBucket::Heavy
    } else if busy_frac >= 0.15 || iops >= 50.0 {
        DiskLoadBucket::Medium
    } else {
        DiskLoadBucket::Light
    };

    Some(DiskIoIntervalDelta {
        bucket,
        reads: d_reads,
        read_time_ms: d_read_ms,
    })
}

fn kelvin_f64_to_celsius(k: f64) -> Option<i16> {
    if (223.0..=423.0).contains(&k) {
        Some((k - 273.15).round() as i16)
    } else {
        None
    }
}

fn kelvin_u16_to_celsius(k: u16) -> Option<i16> {
    if (223..=423).contains(&k) {
        Some((f64::from(k) - 273.15).round() as i16)
    } else {
        None
    }
}

fn format_unix_secs(unix_secs: Option<u64>) -> Option<String> {
    let secs = unix_secs.filter(|&s| s > 0)?;
    DateTime::<Utc>::from_timestamp(secs as i64, 0).map(format_utc)
}

fn is_failed_selftest(status: Option<&str>) -> bool {
    let Some(s) = status else {
        return false;
    };
    let lc = s.trim().to_ascii_lowercase();
    // "aborted" happens routinely during normal reboot/sleep and is not a drive failure.
    lc.starts_with("failed")
}

fn find_ata_attr(attrs: &[AtaSmartAttribute], id: u8) -> Option<&AtaSmartAttribute> {
    attrs.iter().find(|a| a.id == id)
}

fn extract_ata_metrics(snap: &AtaSmartSnapshot, is_ssd: Option<bool>) -> ExtractedSmartMetrics {
    if !snap.smart_supported {
        return ExtractedSmartMetrics {
            available: false,
            unavailable_reason: Some(
                "SMART is not supported by this disk or enclosure".to_string(),
            ),
            ..Default::default()
        };
    }
    if !snap.smart_enabled
        && snap.smart_updated_unix.unwrap_or(0) == 0
        && snap.attributes.is_empty()
    {
        return ExtractedSmartMetrics {
            available: false,
            unavailable_reason: Some("SMART is disabled on this disk".to_string()),
            ..Default::default()
        };
    }
    if snap.smart_updated_unix.unwrap_or(0) == 0 && snap.attributes.is_empty() {
        return ExtractedSmartMetrics {
            available: false,
            unavailable_reason: Some("SMART readings have not been collected yet".to_string()),
            ..Default::default()
        };
    }

    let mut m = ExtractedSmartMetrics {
        available: true,
        smart_failing: snap.smart_failing || snap.num_attributes_failing > 0,
        selftest_failed: is_failed_selftest(snap.selftest_status.as_deref()),
        temperature_c: snap.temperature_kelvin.and_then(kelvin_f64_to_celsius),
        power_on_hours: snap.power_on_seconds.filter(|&s| s > 0).map(|s| s / 3600),
        smart_updated_at: format_unix_secs(snap.smart_updated_unix),
        ..Default::default()
    };

    // Extract trusted ATA sector & cable attributes (explicitly ignoring noisy/vendor-packed
    // attributes like ID 1, ID 7, and Seagate-packed ID 188).
    let non_neg = |attr: Option<&AtaSmartAttribute>| -> Option<u64> {
        attr.and_then(|a| (a.pretty >= 0).then_some(a.pretty as u64))
    };
    m.reallocated_sectors = non_neg(find_ata_attr(&snap.attributes, 5));
    m.pending_sectors = non_neg(find_ata_attr(&snap.attributes, 197));
    m.offline_uncorrectable = non_neg(find_ata_attr(&snap.attributes, 198));
    m.reported_uncorrectable = non_neg(find_ata_attr(&snap.attributes, 187));
    m.udma_crc_errors = non_neg(find_ata_attr(&snap.attributes, 199));

    let attr_bad_sum = match (
        m.reallocated_sectors,
        m.pending_sectors,
        m.offline_uncorrectable,
    ) {
        (None, None, None) => None,
        (r, p, u) => Some(
            r.unwrap_or(0)
                .saturating_add(p.unwrap_or(0))
                .saturating_add(u.unwrap_or(0)),
        ),
    };
    let udisks_bad = (snap.num_bad_sectors >= 0).then_some(snap.num_bad_sectors as u64);
    m.bad_sectors_total = match (attr_bad_sum, udisks_bad) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    // SSD-only wear & spare indicators (never apply to spinning HDDs where IDs 177/202 mean
    // unrelated things).
    if is_ssd == Some(true) {
        // ID 231 (SSD_Life_Left), ID 233 (Media_Wearout_Indicator), ID 177 (Wear_Leveling_Count).
        // Guard against vendors that repurpose ID 231 as a temperature sensor (unit=mK or "temp" name).
        let mut wear_pct: Option<u8> = None;
        for id in [231u8, 233, 177] {
            if let Some(a) = find_ata_attr(&snap.attributes, id) {
                if id == 231 && (a.pretty_unit == 4 || a.name.to_ascii_lowercase().contains("temp"))
                {
                    continue;
                }
                if (0..=100).contains(&a.value) {
                    wear_pct = Some((100 - a.value) as u8);
                    break;
                }
            }
        }
        // Crucial MX500 / Micron SATA SSDs expose Percent Lifetime Used on ID 202 (mislabeled
        // `ta-increase-count` by libatasmart) with `threshold == 1` and `pretty` in `0..=200`.
        if wear_pct.is_none() {
            if let Some(a) = find_ata_attr(&snap.attributes, 202) {
                if (0..=100).contains(&a.value) && a.threshold > 0 {
                    wear_pct = Some((100 - a.value) as u8);
                } else if a.threshold == 1 && (0..=200).contains(&a.pretty) {
                    wear_pct = Some((a.pretty as u64).min(100) as u8);
                }
            }
        }
        m.wear_used_pct = wear_pct;

        // Available reserved space (ID 232) or unused reserved blocks (ID 180).
        if let Some(a) = find_ata_attr(&snap.attributes, 232) {
            if (0..=100).contains(&a.value) {
                m.avail_spare_pct = Some(a.value as u8);
                if (0..=100).contains(&a.threshold) && a.threshold > 0 {
                    m.spare_thresh_pct = Some(a.threshold as u8);
                    if a.value <= a.threshold {
                        m.spare_exhausted = true;
                    } else if a.value <= a.threshold + 10 {
                        m.spare_low = true;
                    }
                }
            }
        }
        if let Some(a) = find_ata_attr(&snap.attributes, 180) {
            let name_lc = a.name.to_ascii_lowercase();
            let is_unused_reserved_attr = name_lc.contains("unused")
                && (name_lc.contains("reserved") || name_lc.contains("rsvd"));
            let normalized_clearly_healthy =
                a.value >= 50 && (a.threshold <= 0 || a.value > a.threshold);
            if a.pretty == 0 && is_unused_reserved_attr && !normalized_clearly_healthy {
                m.spare_exhausted = true;
            }
        }
    }

    m
}

fn extract_nvme_metrics(snap: &NvmeSmartSnapshot) -> ExtractedSmartMetrics {
    if snap.smart_updated_unix.unwrap_or(0) == 0
        && snap.avail_spare_pct.is_none()
        && snap.percent_used.is_none()
        && snap.media_errors.is_none()
        && snap.critical_warnings.is_empty()
    {
        return ExtractedSmartMetrics {
            available: false,
            unavailable_reason: Some("NVMe SMART readings have not been collected yet".to_string()),
            ..Default::default()
        };
    }

    let mut m = ExtractedSmartMetrics {
        available: true,
        selftest_failed: is_failed_selftest(snap.selftest_status.as_deref()),
        media_errors: snap.media_errors,
        bad_sectors_total: snap.media_errors,
        wear_used_pct: snap.percent_used.map(|p| p.min(100)),
        avail_spare_pct: snap.avail_spare_pct,
        spare_thresh_pct: snap.spare_thresh_pct,
        temperature_c: snap.temperature_kelvin.and_then(kelvin_u16_to_celsius),
        power_on_hours: snap.power_on_hours,
        smart_updated_at: format_unix_secs(snap.smart_updated_unix),
        ..Default::default()
    };

    for token in &snap.critical_warnings {
        let lc = token.trim().to_ascii_lowercase();
        if lc.is_empty() {
            continue;
        }
        m.critical_warning_labels.push(lc.clone());
        match lc.as_str() {
            "spare" | "reliability" | "read_only" => {
                m.critical_warning_critical = true;
                if lc == "spare" {
                    m.spare_exhausted = true;
                }
            }
            _ => {
                m.critical_warning_watch = true;
            }
        }
    }

    if let (Some(avail), Some(thresh)) = (snap.avail_spare_pct, snap.spare_thresh_pct) {
        if thresh > 0 {
            if avail <= thresh {
                m.spare_exhausted = true;
            } else if avail <= thresh.saturating_add(10) {
                m.spare_low = true;
            }
        }
    }

    m
}

pub fn extract_smart_metrics(
    smart: &DiskSmartProbe,
    is_ssd: Option<bool>,
) -> ExtractedSmartMetrics {
    match smart {
        DiskSmartProbe::Ata(a) => extract_ata_metrics(a, is_ssd),
        DiskSmartProbe::Nvme(n) => extract_nvme_metrics(n),
        DiskSmartProbe::GenericPredict {
            predict_failure,
            temperature_c,
        } => ExtractedSmartMetrics {
            available: true,
            smart_failing: *predict_failure,
            temperature_c: *temperature_c,
            ..Default::default()
        },
        DiskSmartProbe::Unavailable { reason } => ExtractedSmartMetrics {
            available: false,
            unavailable_reason: Some(reason.clone()),
            ..Default::default()
        },
    }
}

fn median_f64(values: &mut [f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    values.sort_by(|a, b| a.total_cmp(b));
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        Some(values[mid])
    } else {
        Some((values[mid - 1] + values[mid]) / 2.0)
    }
}

/// Compares a disk's recent daily read wait times against its own historical baseline **in the
/// same I/O load bucket** over multiple recent days.
///
/// Returns `Some(human_detail)` when lasting slowness is detected; alone this is only ever `Watch`.
pub fn detect_lasting_slowness(history_asc: &[DiskDailyHistoryRow]) -> Option<String> {
    let today = history_asc
        .iter()
        .filter_map(|r| parse_day_utc(&r.day_utc))
        .max()?;
    detect_lasting_slowness_at(history_asc, today)
}

/// Date-aware lasting slowness detector that ignores stale slow periods older than
/// `DISK_SLOWNESS_MAX_STALE_DAYS` and isolated slow days spread beyond
/// `DISK_SLOWNESS_RECENT_SPAN_DAYS`.
pub fn detect_lasting_slowness_at(
    history_asc: &[DiskDailyHistoryRow],
    today: NaiveDate,
) -> Option<String> {
    if history_asc.len() < DISK_SLOWNESS_MIN_BASELINE_DAYS + DISK_SLOWNESS_RECENT_DAYS {
        return None;
    }

    let stale_cutoff = today - Duration::days(DISK_SLOWNESS_MAX_STALE_DAYS);
    let span_cutoff = today - Duration::days(DISK_SLOWNESS_RECENT_SPAN_DAYS);

    for bucket in [
        DiskLoadBucket::Light,
        DiskLoadBucket::Medium,
        DiskLoadBucket::Heavy,
    ] {
        let mut active_days: Vec<(NaiveDate, f64)> = Vec::new();
        for row in history_asc {
            let Some(day) = parse_day_utc(&row.day_utc) else {
                continue;
            };
            if day > today {
                continue;
            }
            let (reads, read_ms) = row.bucket_stats(bucket);
            if reads >= DISK_SLOWNESS_MIN_READS_PER_DAY {
                active_days.push((day, read_ms as f64 / reads as f64));
            }
        }
        if active_days.len() < DISK_SLOWNESS_MIN_BASELINE_DAYS + DISK_SLOWNESS_RECENT_DAYS {
            continue;
        }
        let split_at = active_days.len() - DISK_SLOWNESS_RECENT_DAYS;
        let baseline_slice = &active_days[..split_at];
        let recent_slice = &active_days[split_at..];

        // Require the slow period to actually be recent and clustered, never an old 3-day spike
        // from months ago that lingered because this load bucket has been idle since.
        let oldest_recent = recent_slice.first().map(|(d, _)| *d);
        let newest_recent = recent_slice.last().map(|(d, _)| *d);
        if newest_recent.is_none_or(|d| d < stale_cutoff)
            || oldest_recent.is_none_or(|d| d < span_cutoff)
        {
            continue;
        }

        let mut baseline_vals: Vec<f64> = baseline_slice.iter().map(|(_, ms)| *ms).collect();
        let Some(baseline_median) = median_f64(&mut baseline_vals) else {
            continue;
        };
        let threshold_ms = (baseline_median * DISK_SLOWNESS_MULTIPLIER)
            .max(baseline_median + DISK_SLOWNESS_MIN_EXTRA_MS);

        let all_recent_slow = recent_slice.iter().all(|(_, ms)| *ms >= threshold_ms);
        if all_recent_slow {
            let recent_avg =
                recent_slice.iter().map(|(_, ms)| *ms).sum::<f64>() / recent_slice.len() as f64;
            return Some(format!(
                "reads averaged {recent_avg:.1} ms over the last {} active days at {} (normal for this disk: {baseline_median:.1} ms)",
                recent_slice.len(),
                bucket.label()
            ));
        }
    }

    None
}

fn quantize_wear_band(wear_used_pct: Option<u8>) -> u8 {
    match wear_used_pct {
        Some(w) if w >= 100 => 100,
        Some(w) if w >= 95 => 95,
        Some(w) if w >= DISK_SSD_WEAR_WATCH_PERCENT => DISK_SSD_WEAR_WATCH_PERCENT,
        _ => 0,
    }
}

fn parse_day_utc(raw: &str) -> Option<NaiveDate> {
    NaiveDate::parse_from_str(raw, "%Y-%m-%d").ok()
}

/// Computes the signed bad-sector change over the last `window_days` (or since baseline if no
/// older daily row exists).
pub fn compute_bad_sectors_delta(
    current: Option<u64>,
    baseline: Option<u64>,
    history_asc: &[DiskDailyHistoryRow],
    today: NaiveDate,
    window_days: i64,
) -> Option<i64> {
    let cur = current?;
    let cutoff = today - Duration::days(window_days);
    let reference = history_asc
        .iter()
        .filter(|r| parse_day_utc(&r.day_utc).is_some_and(|d| d >= cutoff && d <= today))
        .find_map(|r| r.bad_sectors_min)
        .or(baseline);
    reference.map(|ref_val| {
        let cur_i = cur.min(i64::MAX as u64) as i64;
        let ref_i = ref_val.min(i64::MAX as u64) as i64;
        cur_i.saturating_sub(ref_i)
    })
}

fn min_in_window<F>(
    history_asc: &[DiskDailyHistoryRow],
    today: NaiveDate,
    window_days: i64,
    extract: F,
) -> Option<u64>
where
    F: Fn(&DiskDailyHistoryRow) -> Option<u64>,
{
    let cutoff = today - Duration::days(window_days);
    history_asc
        .iter()
        .filter(|r| parse_day_utc(&r.day_utc).is_some_and(|d| d >= cutoff && d <= today))
        .filter_map(extract)
        .min()
}

/// Evaluates one local physical disk probe against its prior persisted record and capped daily
/// history, returning the updated record, updated today's daily row, and alert payload.
pub fn evaluate_disk_health(
    input: &DiskProbeInput,
    prev_record: Option<&DiskHealthRecord>,
    prior_history_asc: &[DiskDailyHistoryRow],
    now: DateTime<Utc>,
) -> DiskEvaluationResult {
    let now_str = format_utc(now);
    let today_date = now.date_naive();
    let today_str = today_date.format("%Y-%m-%d").to_string();

    let mut smart = extract_smart_metrics(&input.smart, input.is_ssd);
    let prev_wm = prev_record.map(|p| &p.watermark);

    // Guard against transient ATA pending-sector flickers (e.g. Crucial MX500 firmware toggling
    // SMART ID 197 `0 -> 1 -> 0` for 15-60+ minutes with zero reallocated sectors and zero I/O
    // errors). Any real failure that grows reallocated/offline/reported-uncorrectable sectors,
    // jumps pending sectors sharply (> 4 or >= 10), coincides with read/FS errors, climbs higher
    // on a fresh SMART reading, or persists continuously across `DISK_TRANSIENT_PENDING_CONFIRM_MIN_SECS`
    // (2 hours) on a fresher SMART reading still escalates to `Failing` cleanly.
    let mut next_unconfirmed_pending: Option<u64> = None;
    let mut next_unconfirmed_smart_ts: Option<String> = None;
    let mut next_unconfirmed_first_seen_at: Option<String> = None;
    if smart.available && smart.media_errors.is_none() {
        let reallocated = smart.reallocated_sectors.unwrap_or(0);
        let pending = smart.pending_sectors.unwrap_or(0);
        let offline_unc = smart.offline_uncorrectable.unwrap_or(0);
        let reported_unc = smart.reported_uncorrectable.unwrap_or(0);
        let prev_reallocated = prev_record.and_then(|p| p.reallocated_sectors).unwrap_or(0);
        let prev_pending = prev_record.and_then(|p| p.pending_sectors).unwrap_or(0);
        let prev_offline = prev_record
            .and_then(|p| p.offline_uncorrectable)
            .unwrap_or(0);

        let is_small_isolated_pending_spike = !smart.smart_failing
            && !smart.selftest_failed
            && input.fs_errors == 0
            && input.read_fault_files == 0
            && offline_unc == 0
            && reported_unc == 0
            && offline_unc <= prev_offline
            && reallocated <= prev_reallocated
            && prev_pending == 0
            && pending > 0
            && pending < DISK_PENDING_OR_UNCORRECTABLE_CRITICAL_THRESHOLD
            && pending <= DISK_TRANSIENT_PENDING_MAX_SPIKE;

        if is_small_isolated_pending_spike {
            let prev_unconfirmed = prev_wm
                .and_then(|w| w.unconfirmed_pending_sectors)
                .filter(|&up| up > prev_pending);
            let prev_ts = prev_wm.and_then(|w| w.unconfirmed_pending_smart_ts.as_deref());
            let prev_first_seen = prev_wm
                .and_then(|w| w.unconfirmed_pending_first_seen_at.as_deref())
                .or(prev_ts)
                .or_else(|| prev_record.map(|p| p.last_checked_at.as_str()));

            let confirmed = if let Some(prev_up) = prev_unconfirmed {
                let has_fresh_smart_reading = match (smart.smart_updated_at.as_deref(), prev_ts) {
                    (Some(cur_ts), Some(old_ts)) => cur_ts != old_ts,
                    _ => true,
                };
                // Active growth on a fresh SMART reading (e.g. 0 -> 1 -> 2) is real deterioration,
                // not a flat `0 <-> 1` firmware blink; escalate immediately.
                let actively_growing = has_fresh_smart_reading && pending > prev_up;
                let persisted_long_enough = has_fresh_smart_reading
                    && prev_first_seen
                        .and_then(|ts| DateTime::parse_from_rfc3339(ts).ok())
                        .is_some_and(|first_at| {
                            now.signed_duration_since(first_at.with_timezone(&Utc))
                                .num_seconds()
                                >= DISK_TRANSIENT_PENDING_CONFIRM_MIN_SECS
                        });
                actively_growing || persisted_long_enough
            } else {
                false
            };

            if !confirmed {
                // Hold off escalating until a fresh SMART reading confirms either active growth or
                // continuous persistence across `DISK_TRANSIENT_PENDING_CONFIRM_MIN_SECS`.
                next_unconfirmed_pending = Some(pending);
                next_unconfirmed_smart_ts = if prev_unconfirmed.is_some() {
                    prev_ts
                        .map(str::to_string)
                        .or_else(|| smart.smart_updated_at.clone())
                        .or_else(|| Some(now_str.clone()))
                } else {
                    smart
                        .smart_updated_at
                        .clone()
                        .or_else(|| Some(now_str.clone()))
                };
                next_unconfirmed_first_seen_at = if prev_unconfirmed.is_some() {
                    prev_first_seen
                        .map(str::to_string)
                        .or_else(|| Some(now_str.clone()))
                } else {
                    Some(now_str.clone())
                };
                smart.pending_sectors = Some(prev_pending);
                smart.bad_sectors_total = Some(
                    reallocated
                        .saturating_add(prev_pending)
                        .saturating_add(offline_unc),
                );
            }
        }
    }

    // Update or initialize today's daily history row in-memory so evaluation includes this sample.
    let mut today_row = prior_history_asc
        .iter()
        .find(|r| r.day_utc == today_str)
        .cloned()
        .unwrap_or_else(|| DiskDailyHistoryRow {
            disk_id: input.disk_id.clone(),
            day_utc: today_str.clone(),
            fs_errors_min: input.fs_errors,
            fs_errors_max: input.fs_errors,
            ..Default::default()
        });

    if let Some(bs) = smart.bad_sectors_total {
        today_row.bad_sectors_min = Some(today_row.bad_sectors_min.map_or(bs, |v| v.min(bs)));
        today_row.bad_sectors_max = Some(today_row.bad_sectors_max.map_or(bs, |v| v.max(bs)));
    }
    if let Some(me) = smart.media_errors {
        today_row.media_errors_min = Some(today_row.media_errors_min.map_or(me, |v| v.min(me)));
        today_row.media_errors_max = Some(today_row.media_errors_max.map_or(me, |v| v.max(me)));
    }
    if let Some(crc) = smart.udma_crc_errors {
        today_row.udma_crc_min = Some(today_row.udma_crc_min.map_or(crc, |v| v.min(crc)));
        today_row.udma_crc_max = Some(today_row.udma_crc_max.map_or(crc, |v| v.max(crc)));
    }
    today_row.fs_errors_min = today_row.fs_errors_min.min(input.fs_errors);
    today_row.fs_errors_max = today_row.fs_errors_max.max(input.fs_errors);
    if let Some(w) = smart.wear_used_pct {
        today_row.wear_used_pct_max = Some(today_row.wear_used_pct_max.map_or(w, |v| v.max(w)));
    }
    if let Some(t) = smart.temperature_c {
        today_row.temp_c_max = Some(today_row.temp_c_max.map_or(t, |v| v.max(t)));
    }
    today_row.read_fault_files_max = today_row.read_fault_files_max.max(input.read_fault_files);
    if let Some(io_delta) = input.io_delta {
        today_row.add_io_delta(io_delta);
    }

    // Build combined chronological daily history including today's updated row.
    let mut history_asc: Vec<DiskDailyHistoryRow> = prior_history_asc
        .iter()
        .filter(|r| r.day_utc != today_str)
        .cloned()
        .collect();
    history_asc.push(today_row.clone());
    history_asc.sort_by(|a, b| a.day_utc.cmp(&b.day_utc));

    // Rolling 30-day baselines (plus first-seen baselines on the record) to detect real growth
    // without flapping across consecutive 15-minute polls.
    let bad_sectors_baseline = prev_record
        .and_then(|p| p.bad_sectors_baseline)
        .or(smart.bad_sectors_total);
    let udma_crc_baseline = prev_record
        .and_then(|p| p.udma_crc_baseline)
        .or(smart.udma_crc_errors);
    let fs_errors_baseline = prev_record.map_or(input.fs_errors, |p| p.fs_errors_baseline);

    let min_bad_30d = min_in_window(&history_asc, today_date, DISK_GROWTH_WINDOW_DAYS, |r| {
        r.bad_sectors_min
    })
    .or(prev_record.and_then(|p| p.bad_sectors_total));
    let min_media_30d = min_in_window(&history_asc, today_date, DISK_GROWTH_WINDOW_DAYS, |r| {
        r.media_errors_min
    })
    .or(prev_record.and_then(|p| p.media_errors));
    let min_crc_30d = min_in_window(&history_asc, today_date, DISK_GROWTH_WINDOW_DAYS, |r| {
        r.udma_crc_min
    })
    .or(prev_record.and_then(|p| p.udma_crc_errors));

    let mut reasons: Vec<DiskHealthReason> = Vec::new();

    // ------------------------------------------------------------------------
    // Failing (critical) checks
    // ------------------------------------------------------------------------
    if smart.smart_failing {
        reasons.push(DiskHealthReason {
            code: "smart_failing".to_string(),
            severity: DiskHealthState::Failing,
            message: "the disk reports itself as failing SMART health".to_string(),
        });
    }
    if smart.selftest_failed {
        reasons.push(DiskHealthReason {
            code: "selftest_failed".to_string(),
            severity: DiskHealthState::Failing,
            message: "the disk's last SMART self-test failed".to_string(),
        });
    }
    if smart.critical_warning_critical {
        reasons.push(DiskHealthReason {
            code: "nvme_critical_warning".to_string(),
            severity: DiskHealthState::Failing,
            message: format!(
                "NVMe critical warning active ({})",
                smart.critical_warning_labels.join(", ")
            ),
        });
    }
    if smart.spare_exhausted {
        let spare_note = match (smart.avail_spare_pct, smart.spare_thresh_pct) {
            (Some(a), Some(t)) => format!("spare capacity is used up ({a}% left, threshold {t}%)"),
            _ => "spare capacity is used up".to_string(),
        };
        reasons.push(DiskHealthReason {
            code: "spare_exhausted".to_string(),
            severity: DiskHealthState::Failing,
            message: spare_note,
        });
    }

    // Bad sectors / media errors growth & high counts.
    let bad_grew_by = match (smart.bad_sectors_total, min_bad_30d) {
        (Some(cur), Some(min_prev)) if cur > min_prev => Some(cur - min_prev),
        _ => None,
    };
    let media_grew_by = match (smart.media_errors, min_media_30d) {
        (Some(cur), Some(min_prev)) if cur > min_prev => Some(cur - min_prev),
        _ => None,
    };

    if let Some(delta) = media_grew_by {
        reasons.push(DiskHealthReason {
            code: "media_errors_growing".to_string(),
            severity: DiskHealthState::Failing,
            message: format!(
                "NVMe media errors grew by +{delta} (now {})",
                smart.media_errors.unwrap_or(0)
            ),
        });
    } else if let Some(me) = smart.media_errors {
        if me >= DISK_NVME_MEDIA_ERRORS_CRITICAL_THRESHOLD {
            reasons.push(DiskHealthReason {
                code: "media_errors_high".to_string(),
                severity: DiskHealthState::Failing,
                message: format!("{me} NVMe media errors recorded"),
            });
        } else if me > 0 {
            reasons.push(DiskHealthReason {
                code: "media_errors_present".to_string(),
                severity: DiskHealthState::Watch,
                message: format!("{me} NVMe media error(s) recorded"),
            });
        }
    }

    // ATA bad sectors (reallocated + pending + offline uncorrectable)
    if smart.media_errors.is_none() {
        let reallocated = smart.reallocated_sectors.unwrap_or(0);
        let pending = smart.pending_sectors.unwrap_or(0);
        let offline_unc = smart.offline_uncorrectable.unwrap_or(0);
        let reported_unc = smart.reported_uncorrectable.unwrap_or(0);
        let bad_total = smart.bad_sectors_total.unwrap_or(0);

        let breakdown = format_ata_bad_sector_breakdown(reallocated, pending, offline_unc);
        if let Some(delta) = bad_grew_by {
            reasons.push(DiskHealthReason {
                code: "bad_sectors_growing".to_string(),
                severity: DiskHealthState::Failing,
                message: format!("bad sectors grew by +{delta} (now {bad_total}{breakdown})"),
            });
        } else if bad_total >= DISK_BAD_SECTORS_CRITICAL_THRESHOLD
            || pending >= DISK_PENDING_OR_UNCORRECTABLE_CRITICAL_THRESHOLD
            || offline_unc >= DISK_PENDING_OR_UNCORRECTABLE_CRITICAL_THRESHOLD
            || reported_unc >= DISK_PENDING_OR_UNCORRECTABLE_CRITICAL_THRESHOLD
        {
            let count_desc = if bad_total > 0 {
                format!("{bad_total} bad or waiting sectors{breakdown}")
            } else {
                format!("{reported_unc} reported uncorrectable read errors")
            };
            reasons.push(DiskHealthReason {
                code: "bad_sectors_many".to_string(),
                severity: DiskHealthState::Failing,
                message: count_desc,
            });
        } else if bad_total > 0 || reported_unc > 0 {
            let count_desc = if bad_total > 0 {
                format!("{bad_total} bad sector(s){breakdown}")
            } else {
                format!("{reported_unc} reported uncorrectable read error(s)")
            };
            reasons.push(DiskHealthReason {
                code: "bad_sectors_few".to_string(),
                severity: DiskHealthState::Watch,
                message: count_desc,
            });
        }
    }

    // Program read faults (`skipped_paths` `disk_fault` on local disks only).
    if input.read_fault_files >= DISK_READ_FAULT_FILES_CRITICAL_THRESHOLD {
        reasons.push(DiskHealthReason {
            code: "read_faults_multiple".to_string(),
            severity: DiskHealthState::Failing,
            message: format!(
                "{} files on this disk could not be read due to disk I/O faults",
                input.read_fault_files
            ),
        });
    } else if input.read_fault_files > 0 {
        reasons.push(DiskHealthReason {
            code: "read_faults_present".to_string(),
            severity: DiskHealthState::Watch,
            message: format!(
                "{} file(s) on this disk hit a read I/O fault",
                input.read_fault_files
            ),
        });
    }

    // ------------------------------------------------------------------------
    // Watch (warning) checks
    // ------------------------------------------------------------------------
    if input.fs_errors > 0 {
        reasons.push(DiskHealthReason {
            code: "fs_errors".to_string(),
            severity: DiskHealthState::Watch,
            message: format!("{} filesystem error(s) recorded by kernel", input.fs_errors),
        });
    }
    if smart.critical_warning_watch && !smart.critical_warning_critical {
        reasons.push(DiskHealthReason {
            code: "nvme_warning".to_string(),
            severity: DiskHealthState::Watch,
            message: format!(
                "NVMe warning active ({})",
                smart.critical_warning_labels.join(", ")
            ),
        });
    }
    if smart.spare_low && !smart.spare_exhausted {
        if let (Some(a), Some(t)) = (smart.avail_spare_pct, smart.spare_thresh_pct) {
            reasons.push(DiskHealthReason {
                code: "spare_low".to_string(),
                severity: DiskHealthState::Watch,
                message: format!("spare capacity is running low ({a}% left, threshold {t}%)"),
            });
        }
    }
    if let Some(wear) = smart.wear_used_pct {
        if wear >= DISK_SSD_WEAR_WATCH_PERCENT {
            reasons.push(DiskHealthReason {
                code: "ssd_wear_high".to_string(),
                severity: DiskHealthState::Watch,
                message: format!("SSD has used {wear}% of its rated write life"),
            });
        }
    }
    if let (Some(cur_crc), Some(min_crc)) = (smart.udma_crc_errors, min_crc_30d) {
        if cur_crc > min_crc {
            reasons.push(DiskHealthReason {
                code: "cable_errors_growing".to_string(),
                severity: DiskHealthState::Watch,
                message: format!(
                    "cable/interface CRC errors grew by +{} (now {cur_crc})",
                    cur_crc - min_crc
                ),
            });
        }
    }

    // Lasting slowness (same disk vs its own past at similar load, over recent days; Watch only).
    let slowness_detail = detect_lasting_slowness_at(&history_asc, today_date);
    let slowness_active = slowness_detail.is_some();
    if let Some(ref detail) = slowness_detail {
        reasons.push(DiskHealthReason {
            code: "lasting_slowness".to_string(),
            severity: DiskHealthState::Watch,
            message: detail.clone(),
        });
    }

    // Note when SMART could not be read.
    if !smart.available {
        reasons.push(DiskHealthReason {
            code: "smart_unavailable".to_string(),
            severity: DiskHealthState::Unavailable,
            message: smart
                .unavailable_reason
                .clone()
                .unwrap_or_else(|| "SMART telemetry cannot be checked".to_string()),
        });
    }

    // Determine final state. "Cannot be checked" is never reported as Healthy.
    let state = if reasons
        .iter()
        .any(|r| r.severity == DiskHealthState::Failing)
    {
        DiskHealthState::Failing
    } else if reasons.iter().any(|r| r.severity == DiskHealthState::Watch) {
        DiskHealthState::Watch
    } else if !smart.available {
        DiskHealthState::Unavailable
    } else {
        DiskHealthState::Healthy
    };

    // Build human summary (zero serial numbers).
    let summary = build_disk_summary(state, &reasons);

    // Update watermark for change detection and Acknowledge ("until changed") wake-up semantics.
    // - Reset watermark when verified Healthy (keeping only any in-progress unconfirmed pending
    //   tracker so a transient flicker never leaves stale state).
    // - Preserve watermark across Unavailable probes.
    // - While a disk stays in trouble (`Watch` or `Failing`), keep the watermark strictly
    //   monotonic even if live display state steps down from `Failing` to `Watch` (for example,
    //   when a transient pending sector returns to 0 on a worn SSD). Live `record.state`,
    //   `record.summary`, and `alert_severity` still heal cleanly to `Watch`/`Warning`, while the
    //   monotonic watermark guarantees `Failing -> Watch -> Failing` at the exact same level can
    //   NEVER re-trigger duplicate alert emails; any genuinely worse reading (higher bad-sector
    //   count or a new fault code) still changes the watermark and alerts immediately.
    let watermark = if state == DiskHealthState::Healthy {
        DiskAlertWatermark {
            unconfirmed_pending_sectors: next_unconfirmed_pending,
            unconfirmed_pending_smart_ts: next_unconfirmed_smart_ts,
            unconfirmed_pending_first_seen_at: next_unconfirmed_first_seen_at,
            ..DiskAlertWatermark::default()
        }
    } else if state == DiskHealthState::Unavailable {
        prev_wm.cloned().unwrap_or_default()
    } else {
        let base_wm = prev_wm;
        let mut codes: BTreeSet<String> = base_wm
            .map(|w| w.reason_codes.iter().cloned().collect())
            .unwrap_or_default();
        for r in &reasons {
            if r.severity.is_trouble() {
                codes.insert(r.code.clone());
            }
        }
        let prev_sev = base_wm.and_then(|w| w.severity);
        let eff_sev = match (prev_sev, state) {
            (Some(DiskHealthState::Failing), _) | (_, DiskHealthState::Failing) => {
                DiskHealthState::Failing
            }
            _ => DiskHealthState::Watch,
        };
        let crc_grew = reasons.iter().any(|r| r.code == "cable_errors_growing");
        let mut cw_seen: BTreeSet<String> = base_wm
            .map(|w| w.critical_warnings_seen.iter().cloned().collect())
            .unwrap_or_default();
        for lbl in &smart.critical_warning_labels {
            cw_seen.insert(lbl.clone());
        }
        DiskAlertWatermark {
            severity: Some(eff_sev),
            smart_failing: base_wm.is_some_and(|w| w.smart_failing)
                || smart.smart_failing
                || smart.selftest_failed
                || smart.critical_warning_critical,
            bad_sectors_max: base_wm
                .map_or(0, |w| w.bad_sectors_max)
                .max(smart.bad_sectors_total.unwrap_or(0)),
            reported_uncorrectable_max: base_wm
                .map_or(0, |w| w.reported_uncorrectable_max)
                .max(smart.reported_uncorrectable.unwrap_or(0)),
            media_errors_max: base_wm
                .map_or(0, |w| w.media_errors_max)
                .max(smart.media_errors.unwrap_or(0)),
            fs_errors_max: base_wm.map_or(0, |w| w.fs_errors_max).max(input.fs_errors),
            udma_crc_grew_max: if crc_grew {
                base_wm
                    .map_or(0, |w| w.udma_crc_grew_max)
                    .max(smart.udma_crc_errors.unwrap_or(0))
            } else {
                base_wm.map_or(0, |w| w.udma_crc_grew_max)
            },
            spare_exhausted: base_wm.is_some_and(|w| w.spare_exhausted) || smart.spare_exhausted,
            wear_band: base_wm
                .map_or(0, |w| w.wear_band)
                .max(quantize_wear_band(smart.wear_used_pct)),
            read_fault_files_max: base_wm
                .map_or(0, |w| w.read_fault_files_max)
                .max(input.read_fault_files),
            slowness_active: base_wm.is_some_and(|w| w.slowness_active) || slowness_active,
            critical_warnings_seen: cw_seen.into_iter().collect(),
            reason_codes: codes.into_iter().collect(),
            unconfirmed_pending_sectors: next_unconfirmed_pending,
            unconfirmed_pending_smart_ts: next_unconfirmed_smart_ts,
            unconfirmed_pending_first_seen_at: next_unconfirmed_first_seen_at,
        }
    };

    let (alert_fingerprint, alert_severity, alert_summary, alert_details) = if state.is_trouble() {
        let fp = compute_watermark_fingerprint(&input.disk_id, &watermark);
        let sev = if state == DiskHealthState::Failing {
            AlertIncidentSeverity::Critical
        } else {
            AlertIncidentSeverity::Warning
        };
        let roles_txt = if input.roles.is_empty() {
            "local storage".to_string()
        } else {
            input.roles.join(", ")
        };
        let headline = if state == DiskHealthState::Failing {
            format!(
                "Drive '{}' ({roles_txt}) shows signs of failure: {summary}",
                input.display_name
            )
        } else {
            format!(
                "Drive '{}' ({roles_txt}) needs attention: {summary}",
                input.display_name
            )
        };
        let guidance = explain_disk_health(
            &input.display_name,
            &input.roles,
            state,
            &reasons,
            input.is_ssd,
        );
        let details = format_disk_alert_details_plain(&guidance);
        (Some(fp), Some(sev), Some(headline), Some(details))
    } else {
        (None, None, None, None)
    };

    let record = DiskHealthRecord {
        disk_id: input.disk_id.clone(),
        display_name: input.display_name.clone(),
        bus_kind: input.bus_kind,
        is_ssd: input.is_ssd,
        roles: input.roles.clone(),
        mount_points: input.mount_points.clone(),
        state,
        smart_available: smart.available,
        smart_failing: smart.smart_failing,
        reallocated_sectors: smart.reallocated_sectors,
        pending_sectors: smart.pending_sectors,
        offline_uncorrectable: smart.offline_uncorrectable,
        reported_uncorrectable: smart.reported_uncorrectable,
        media_errors: smart.media_errors,
        bad_sectors_total: smart.bad_sectors_total,
        bad_sectors_baseline,
        udma_crc_errors: smart.udma_crc_errors,
        udma_crc_baseline,
        wear_used_pct: smart.wear_used_pct,
        avail_spare_pct: smart.avail_spare_pct,
        spare_thresh_pct: smart.spare_thresh_pct,
        fs_errors: input.fs_errors,
        fs_errors_baseline,
        read_fault_files: input.read_fault_files,
        temperature_c: smart.temperature_c,
        power_on_hours: smart.power_on_hours,
        slowness_active,
        slowness_detail,
        reasons,
        summary,
        watermark,
        first_seen_at: prev_record.map_or_else(|| now_str.clone(), |p| p.first_seen_at.clone()),
        last_checked_at: now_str,
        last_smart_updated_at: smart.smart_updated_at,
        active: true,
    };

    DiskEvaluationResult {
        record,
        updated_today: today_row,
        alert_fingerprint,
        alert_severity,
        alert_summary,
        alert_details,
    }
}

fn format_ata_bad_sector_breakdown(reallocated: u64, pending: u64, offline_unc: u64) -> String {
    let mut parts = Vec::new();
    if reallocated > 0 {
        parts.push(format!("{reallocated} reallocated"));
    }
    if pending > 0 {
        parts.push(format!("{pending} waiting"));
    }
    if offline_unc > 0 {
        parts.push(format!("{offline_unc} uncorrectable"));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    }
}

fn build_disk_summary(state: DiskHealthState, reasons: &[DiskHealthReason]) -> String {
    match state {
        DiskHealthState::Healthy => "No hardware problems detected".to_string(),
        DiskHealthState::Unavailable => reasons
            .iter()
            .find(|r| r.severity == DiskHealthState::Unavailable)
            .map(|r| r.message.clone())
            .unwrap_or_else(|| "Cannot be checked".to_string()),
        DiskHealthState::Watch | DiskHealthState::Failing => {
            let mut msgs: Vec<&str> = reasons
                .iter()
                .filter(|r| r.severity == DiskHealthState::Failing)
                .map(|r| r.message.as_str())
                .collect();
            for r in reasons {
                if r.severity == DiskHealthState::Watch {
                    msgs.push(r.message.as_str());
                }
            }
            if msgs.is_empty() {
                state.display_label().to_string()
            } else {
                msgs.join("; ")
            }
        }
    }
}

fn compute_watermark_fingerprint(disk_id: &str, wm: &DiskAlertWatermark) -> String {
    let parts = vec![
        format!("disk={disk_id}"),
        format!(
            "sev={}",
            wm.severity.map_or("none", DiskHealthState::as_str)
        ),
        format!("smart_fail={}", wm.smart_failing),
        format!("bad={}", wm.bad_sectors_max),
        format!("rep_unc={}", wm.reported_uncorrectable_max),
        format!("media={}", wm.media_errors_max),
        format!("fs={}", wm.fs_errors_max),
        format!("crc={}", wm.udma_crc_grew_max),
        format!("spare={}", wm.spare_exhausted),
        format!("wear={}", wm.wear_band),
        format!("faults={}", wm.read_fault_files_max),
        format!("slow={}", wm.slowness_active),
        format!("nvme_cw={}", wm.critical_warnings_seen.join(",")),
        format!("codes={}", wm.reason_codes.join(",")),
    ];
    compute_alert_fingerprint(&parts)
}

/// Identifies previously tracked disks that have been physically **replaced** (or whose monitored
/// roles/mounts are all now served by different verified disks, or whose sync roots were removed),
/// while explicitly NOT retiring disks that are merely temporarily unplugged or whose SMART
/// telemetry became `Unavailable`.
///
/// Returns the `disk_id`s whose open alerts should be resolved and records marked inactive.
pub fn detect_replaced_or_retired_disks(
    previous_records: &[DiskHealthRecord],
    current_records: &[DiskHealthRecord],
    _all_monitored_mounts_currently_present: &HashSet<String>,
    all_configured_roles: &HashSet<String>,
) -> Vec<String> {
    let current_ids: HashSet<&str> = current_records.iter().map(|r| r.disk_id.as_str()).collect();

    // Mount points currently backed by a verified SMART-readable replacement physical disk.
    // An `Unavailable` fallback probe (for example when UDisks2 stops/times out or Windows
    // CreateFileW fails transiently) NEVER counts as proving that an existing failing/monitored
    // disk was physically replaced.
    let verified_replaced_mount_points: HashSet<&str> = current_records
        .iter()
        .filter(|r| r.smart_available)
        .flat_map(|r| r.mount_points.iter().map(String::as_str))
        .collect();
    let any_current_mount_points: HashSet<&str> = current_records
        .iter()
        .flat_map(|r| r.mount_points.iter().map(String::as_str))
        .collect();

    let mut retired = Vec::new();
    for prev in previous_records {
        if !prev.active || current_ids.contains(prev.disk_id.as_str()) {
            continue;
        }
        // Case 1: Every mount point previously held by `prev` is currently mounted AND backed by
        // a different verified physical disk now -> `prev` was physically replaced.
        // Never allow an `Unavailable` fallback to retire a previously SMART-tracked or troubled disk.
        let replacement_pool = if prev.smart_available || prev.state.is_trouble() {
            &verified_replaced_mount_points
        } else {
            &any_current_mount_points
        };
        let all_mounts_replaced = !prev.mount_points.is_empty()
            && prev
                .mount_points
                .iter()
                .all(|mp| replacement_pool.contains(mp.as_str()));

        // Case 2: None of `prev`'s previously monitored roles exist in configuration anymore (for
        // example, the user permanently removed or disabled that sync root). Temporarily unplugged
        // enabled roots and known submounts still keep their roles in `all_configured_roles`, so
        // they are never retired while unplugged.
        let all_roles_removed = !prev.roles.is_empty()
            && prev
                .roles
                .iter()
                .all(|role| !all_configured_roles.contains(role));

        if all_mounts_replaced || all_roles_removed {
            retired.push(prev.disk_id.clone());
        }
    }
    retired
}
