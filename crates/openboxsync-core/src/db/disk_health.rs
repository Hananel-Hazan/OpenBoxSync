//! Capped SQLite persistence for local disk health state and daily latency/counter history.
//!
//! Never stores raw disk serial numbers or WWNs: `disk_id` is always a non-reversible SHA-256
//! hash (`disk-<16hex>`). Daily history is pruned to at most `DISK_HEALTH_DAILY_RETENTION_DAYS`
//! (90) rows per disk on every write.

use super::{DbError, StateStore, TableHint};
use crate::alerts::{AlertIncidentKind, ALERT_SNOOZE_UNTIL_CHANGED};
use crate::disk_health::evaluate::compute_bad_sectors_delta;
use crate::disk_health::{
    DiskAlertWatermark, DiskBusKind, DiskDailyHistoryRow, DiskHealthEntryDto, DiskHealthReason,
    DiskHealthRecord, DiskHealthSnapshotDto, DiskHealthState, DiskHealthSummaryDto,
    DISK_HEALTH_DAILY_RETENTION_DAYS, DISK_WEEKLY_DELTA_DAYS,
};
use chrono::{DateTime, Utc};
use rusqlite::{params, OptionalExtension};
use std::collections::{BTreeMap, HashMap};

const STATE_COLUMNS: &str = "
    disk_id, display_name, bus_kind, is_ssd, roles_json, mount_points_json, state,
    smart_available, smart_failing, reallocated_sectors, pending_sectors, offline_uncorrectable,
    reported_uncorrectable, media_errors, bad_sectors_total, bad_sectors_baseline,
    udma_crc_errors, udma_crc_baseline, wear_used_pct, avail_spare_pct, spare_thresh_pct,
    fs_errors, fs_errors_baseline, read_fault_files, temperature_c, power_on_hours,
    slowness_active, slowness_detail, reasons_json, summary, watermark_json,
    first_seen_at, last_checked_at, last_smart_updated_at, active
";

fn opt_u64(v: Option<i64>) -> Option<u64> {
    v.and_then(|n| u64::try_from(n).ok())
}

fn opt_u8(v: Option<i64>) -> Option<u8> {
    v.and_then(|n| u8::try_from(n).ok())
}

fn opt_i16(v: Option<i64>) -> Option<i16> {
    v.and_then(|n| i16::try_from(n).ok())
}

fn to_opt_i64(v: Option<u64>) -> Option<i64> {
    v.map(|n| n.min(i64::MAX as u64) as i64)
}

fn row_to_disk_health_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<DiskHealthRecord> {
    let bus_raw: String = row.get(2)?;
    let is_ssd_raw: Option<i64> = row.get(3)?;
    let roles_raw: String = row.get(4)?;
    let mounts_raw: String = row.get(5)?;
    let state_raw: String = row.get(6)?;
    let reasons_raw: String = row.get(28)?;
    let wm_raw: String = row.get(30)?;
    Ok(DiskHealthRecord {
        disk_id: row.get(0)?,
        display_name: row.get(1)?,
        bus_kind: DiskBusKind::parse(&bus_raw),
        is_ssd: is_ssd_raw.map(|v| v != 0),
        roles: serde_json::from_str(&roles_raw).unwrap_or_default(),
        mount_points: serde_json::from_str(&mounts_raw).unwrap_or_default(),
        state: DiskHealthState::parse(&state_raw).unwrap_or(DiskHealthState::Unavailable),
        smart_available: row.get::<_, i64>(7)? != 0,
        smart_failing: row.get::<_, i64>(8)? != 0,
        reallocated_sectors: opt_u64(row.get(9)?),
        pending_sectors: opt_u64(row.get(10)?),
        offline_uncorrectable: opt_u64(row.get(11)?),
        reported_uncorrectable: opt_u64(row.get(12)?),
        media_errors: opt_u64(row.get(13)?),
        bad_sectors_total: opt_u64(row.get(14)?),
        bad_sectors_baseline: opt_u64(row.get(15)?),
        udma_crc_errors: opt_u64(row.get(16)?),
        udma_crc_baseline: opt_u64(row.get(17)?),
        wear_used_pct: opt_u8(row.get(18)?),
        avail_spare_pct: opt_u8(row.get(19)?),
        spare_thresh_pct: opt_u8(row.get(20)?),
        fs_errors: row.get::<_, i64>(21)?.max(0) as u64,
        fs_errors_baseline: row.get::<_, i64>(22)?.max(0) as u64,
        read_fault_files: row.get::<_, i64>(23)?.max(0) as u64,
        temperature_c: opt_i16(row.get(24)?),
        power_on_hours: opt_u64(row.get(25)?),
        slowness_active: row.get::<_, i64>(26)? != 0,
        slowness_detail: row.get(27)?,
        reasons: serde_json::from_str::<Vec<DiskHealthReason>>(&reasons_raw).unwrap_or_default(),
        summary: row.get(29)?,
        watermark: serde_json::from_str::<DiskAlertWatermark>(&wm_raw).unwrap_or_default(),
        first_seen_at: row.get(31)?,
        last_checked_at: row.get(32)?,
        last_smart_updated_at: row.get(33)?,
        active: row.get::<_, i64>(34)? != 0,
    })
}

fn row_to_daily_history(row: &rusqlite::Row<'_>) -> rusqlite::Result<DiskDailyHistoryRow> {
    Ok(DiskDailyHistoryRow {
        disk_id: row.get(0)?,
        day_utc: row.get(1)?,
        bad_sectors_min: opt_u64(row.get(2)?),
        bad_sectors_max: opt_u64(row.get(3)?),
        media_errors_min: opt_u64(row.get(4)?),
        media_errors_max: opt_u64(row.get(5)?),
        udma_crc_min: opt_u64(row.get(6)?),
        udma_crc_max: opt_u64(row.get(7)?),
        fs_errors_min: row.get::<_, i64>(8)?.max(0) as u64,
        fs_errors_max: row.get::<_, i64>(9)?.max(0) as u64,
        wear_used_pct_max: opt_u8(row.get(10)?),
        temp_c_max: opt_i16(row.get(11)?),
        read_fault_files_max: row.get::<_, i64>(12)?.max(0) as u64,
        light_reads: row.get::<_, i64>(13)?.max(0) as u64,
        light_read_ms: row.get::<_, i64>(14)?.max(0) as u64,
        medium_reads: row.get::<_, i64>(15)?.max(0) as u64,
        medium_read_ms: row.get::<_, i64>(16)?.max(0) as u64,
        heavy_reads: row.get::<_, i64>(17)?.max(0) as u64,
        heavy_read_ms: row.get::<_, i64>(18)?.max(0) as u64,
    })
}

impl StateStore {
    /// Lists relative paths of local files currently recorded with `problem = 'disk_fault'` in
    /// `skipped_paths`, grouped by `sync_root_id`, so callers can attribute read faults to the
    /// exact backing disk (distinguishing parent sync roots from mounted submounts). Zero SQLite
    /// queries when `skipped_paths` is empty.
    pub fn list_disk_fault_paths_by_root(&self) -> Result<HashMap<i64, Vec<String>>, DbError> {
        if !self.may_have(TableHint::SkippedPaths) {
            return Ok(HashMap::new());
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT sync_root_id, rel_path
             FROM skipped_paths
             WHERE problem = 'disk_fault';",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
        let mut out: HashMap<i64, Vec<String>> = HashMap::new();
        for row in rows {
            let (root_id, rel_path) = row?;
            out.entry(root_id).or_default().push(rel_path);
        }
        Ok(out)
    }

    /// Counts distinct local files currently recorded with `problem = 'disk_fault'` in
    /// `skipped_paths`, grouped by `sync_root_id`. Zero SQLite queries when `skipped_paths` is empty.
    pub fn count_disk_fault_paths_by_root(&self) -> Result<HashMap<i64, u64>, DbError> {
        if !self.may_have(TableHint::SkippedPaths) {
            return Ok(HashMap::new());
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT sync_root_id, COUNT(*)
             FROM skipped_paths
             WHERE problem = 'disk_fault'
             GROUP BY sync_root_id;",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))?;
        let mut out = HashMap::new();
        for row in rows {
            let (root_id, cnt) = row?;
            if cnt > 0 {
                out.insert(root_id, cnt as u64);
            }
        }
        Ok(out)
    }

    /// Loads one persisted disk health record by hashed `disk_id`.
    pub fn get_disk_health_record(
        &self,
        disk_id: &str,
    ) -> Result<Option<DiskHealthRecord>, DbError> {
        if !self.may_have(TableHint::DiskHealth) {
            return Ok(None);
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT {STATE_COLUMNS} FROM disk_health_state WHERE disk_id = ?1;"
        ))?;
        let rec = stmt
            .query_row([disk_id], row_to_disk_health_record)
            .optional()?;
        Ok(rec)
    }

    /// Lists all persisted disk health records (active only when `active_only` is `true`),
    /// ordered worst-first (`failing`, `watch`, `unavailable`, `healthy`), then by `display_name`.
    pub fn list_disk_health_records(
        &self,
        active_only: bool,
    ) -> Result<Vec<DiskHealthRecord>, DbError> {
        if !self.may_have(TableHint::DiskHealth) {
            return Ok(Vec::new());
        }
        let conn = self.lock_read_conn();
        let where_clause = if active_only { "WHERE active = 1" } else { "" };
        let sql = format!(
            "SELECT {STATE_COLUMNS}
             FROM disk_health_state
             {where_clause}
             ORDER BY CASE state
                 WHEN 'failing' THEN 0
                 WHEN 'watch' THEN 1
                 WHEN 'unavailable' THEN 2
                 ELSE 3
             END, display_name ASC, disk_id ASC;"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], row_to_disk_health_record)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Lists chronological (`day_utc ASC`) daily history rows for `disk_id` (capped at 90 rows).
    pub fn list_disk_daily_history(
        &self,
        disk_id: &str,
    ) -> Result<Vec<DiskDailyHistoryRow>, DbError> {
        if !self.may_have(TableHint::DiskHealth) {
            return Ok(Vec::new());
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT disk_id, day_utc, bad_sectors_min, bad_sectors_max,
                    media_errors_min, media_errors_max, udma_crc_min, udma_crc_max,
                    fs_errors_min, fs_errors_max, wear_used_pct_max, temp_c_max,
                    read_fault_files_max, light_reads, light_read_ms,
                    medium_reads, medium_read_ms, heavy_reads, heavy_read_ms
             FROM disk_health_daily
             WHERE disk_id = ?1
             ORDER BY day_utc ASC;",
        )?;
        let rows = stmt.query_map([disk_id], row_to_daily_history)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Atomically persists a disk's latest health state + today's daily history row and prunes
    /// daily rows beyond `DISK_HEALTH_DAILY_RETENTION_DAYS` (90 days/disk).
    pub fn upsert_disk_health_state_and_daily(
        &self,
        record: &DiskHealthRecord,
        today: &DiskDailyHistoryRow,
    ) -> Result<(), DbError> {
        let mut conn = self.lock_conn();
        let _hint = self.hint(TableHint::DiskHealth).begin_write_guard();
        let tx = conn.transaction()?;

        let roles_json = serde_json::to_string(&record.roles).unwrap_or_else(|_| "[]".to_string());
        let mounts_json =
            serde_json::to_string(&record.mount_points).unwrap_or_else(|_| "[]".to_string());
        let reasons_json =
            serde_json::to_string(&record.reasons).unwrap_or_else(|_| "[]".to_string());
        let wm_json = serde_json::to_string(&record.watermark).unwrap_or_else(|_| "{}".to_string());

        tx.execute(
            "INSERT INTO disk_health_state (
                 disk_id, display_name, bus_kind, is_ssd, roles_json, mount_points_json, state,
                 smart_available, smart_failing, reallocated_sectors, pending_sectors,
                 offline_uncorrectable, reported_uncorrectable, media_errors, bad_sectors_total,
                 bad_sectors_baseline, udma_crc_errors, udma_crc_baseline, wear_used_pct,
                 avail_spare_pct, spare_thresh_pct, fs_errors, fs_errors_baseline,
                 read_fault_files, temperature_c, power_on_hours, slowness_active,
                 slowness_detail, reasons_json, summary, watermark_json, first_seen_at,
                 last_checked_at, last_smart_updated_at, active
             ) VALUES (
                 ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                 ?8, ?9, ?10, ?11,
                 ?12, ?13, ?14, ?15,
                 ?16, ?17, ?18, ?19,
                 ?20, ?21, ?22, ?23,
                 ?24, ?25, ?26, ?27,
                 ?28, ?29, ?30, ?31, ?32,
                 ?33, ?34, ?35
             )
             ON CONFLICT(disk_id) DO UPDATE SET
                 display_name = excluded.display_name,
                 bus_kind = excluded.bus_kind,
                 is_ssd = excluded.is_ssd,
                 roles_json = excluded.roles_json,
                 mount_points_json = excluded.mount_points_json,
                 state = excluded.state,
                 smart_available = excluded.smart_available,
                 smart_failing = excluded.smart_failing,
                 reallocated_sectors = excluded.reallocated_sectors,
                 pending_sectors = excluded.pending_sectors,
                 offline_uncorrectable = excluded.offline_uncorrectable,
                 reported_uncorrectable = excluded.reported_uncorrectable,
                 media_errors = excluded.media_errors,
                 bad_sectors_total = excluded.bad_sectors_total,
                 bad_sectors_baseline = COALESCE(disk_health_state.bad_sectors_baseline, excluded.bad_sectors_baseline),
                 udma_crc_errors = excluded.udma_crc_errors,
                 udma_crc_baseline = COALESCE(disk_health_state.udma_crc_baseline, excluded.udma_crc_baseline),
                 wear_used_pct = excluded.wear_used_pct,
                 avail_spare_pct = excluded.avail_spare_pct,
                 spare_thresh_pct = excluded.spare_thresh_pct,
                 fs_errors = excluded.fs_errors,
                 fs_errors_baseline = disk_health_state.fs_errors_baseline,
                 read_fault_files = excluded.read_fault_files,
                 temperature_c = excluded.temperature_c,
                 power_on_hours = excluded.power_on_hours,
                 slowness_active = excluded.slowness_active,
                 slowness_detail = excluded.slowness_detail,
                 reasons_json = excluded.reasons_json,
                 summary = excluded.summary,
                 watermark_json = excluded.watermark_json,
                 last_checked_at = excluded.last_checked_at,
                 last_smart_updated_at = excluded.last_smart_updated_at,
                 active = excluded.active;",
            params![
                record.disk_id,
                record.display_name,
                record.bus_kind.as_str(),
                record.is_ssd.map(i64::from),
                roles_json,
                mounts_json,
                record.state.as_str(),
                i64::from(record.smart_available),
                i64::from(record.smart_failing),
                to_opt_i64(record.reallocated_sectors),
                to_opt_i64(record.pending_sectors),
                to_opt_i64(record.offline_uncorrectable),
                to_opt_i64(record.reported_uncorrectable),
                to_opt_i64(record.media_errors),
                to_opt_i64(record.bad_sectors_total),
                to_opt_i64(record.bad_sectors_baseline),
                to_opt_i64(record.udma_crc_errors),
                to_opt_i64(record.udma_crc_baseline),
                record.wear_used_pct.map(i64::from),
                record.avail_spare_pct.map(i64::from),
                record.spare_thresh_pct.map(i64::from),
                record.fs_errors.min(i64::MAX as u64) as i64,
                record.fs_errors_baseline.min(i64::MAX as u64) as i64,
                record.read_fault_files.min(i64::MAX as u64) as i64,
                record.temperature_c.map(i64::from),
                to_opt_i64(record.power_on_hours),
                i64::from(record.slowness_active),
                record.slowness_detail,
                reasons_json,
                record.summary,
                wm_json,
                record.first_seen_at,
                record.last_checked_at,
                record.last_smart_updated_at,
                i64::from(record.active),
            ],
        )?;

        tx.execute(
            "INSERT INTO disk_health_daily (
                 disk_id, day_utc, bad_sectors_min, bad_sectors_max,
                 media_errors_min, media_errors_max, udma_crc_min, udma_crc_max,
                 fs_errors_min, fs_errors_max, wear_used_pct_max, temp_c_max,
                 read_fault_files_max, light_reads, light_read_ms,
                 medium_reads, medium_read_ms, heavy_reads, heavy_read_ms
             ) VALUES (
                 ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19
             )
             ON CONFLICT(disk_id, day_utc) DO UPDATE SET
                 bad_sectors_min = excluded.bad_sectors_min,
                 bad_sectors_max = excluded.bad_sectors_max,
                 media_errors_min = excluded.media_errors_min,
                 media_errors_max = excluded.media_errors_max,
                 udma_crc_min = excluded.udma_crc_min,
                 udma_crc_max = excluded.udma_crc_max,
                 fs_errors_min = excluded.fs_errors_min,
                 fs_errors_max = excluded.fs_errors_max,
                 wear_used_pct_max = excluded.wear_used_pct_max,
                 temp_c_max = excluded.temp_c_max,
                 read_fault_files_max = excluded.read_fault_files_max,
                 light_reads = excluded.light_reads,
                 light_read_ms = excluded.light_read_ms,
                 medium_reads = excluded.medium_reads,
                 medium_read_ms = excluded.medium_read_ms,
                 heavy_reads = excluded.heavy_reads,
                 heavy_read_ms = excluded.heavy_read_ms;",
            params![
                today.disk_id,
                today.day_utc,
                to_opt_i64(today.bad_sectors_min),
                to_opt_i64(today.bad_sectors_max),
                to_opt_i64(today.media_errors_min),
                to_opt_i64(today.media_errors_max),
                to_opt_i64(today.udma_crc_min),
                to_opt_i64(today.udma_crc_max),
                today.fs_errors_min.min(i64::MAX as u64) as i64,
                today.fs_errors_max.min(i64::MAX as u64) as i64,
                today.wear_used_pct_max.map(i64::from),
                today.temp_c_max.map(i64::from),
                today.read_fault_files_max.min(i64::MAX as u64) as i64,
                today.light_reads.min(i64::MAX as u64) as i64,
                today.light_read_ms.min(i64::MAX as u64) as i64,
                today.medium_reads.min(i64::MAX as u64) as i64,
                today.medium_read_ms.min(i64::MAX as u64) as i64,
                today.heavy_reads.min(i64::MAX as u64) as i64,
                today.heavy_read_ms.min(i64::MAX as u64) as i64,
            ],
        )?;

        // Enforce strict per-disk daily history cap (`<= 90` rows).
        tx.execute(
            "DELETE FROM disk_health_daily
             WHERE disk_id = ?1
               AND day_utc NOT IN (
                   SELECT day_utc FROM disk_health_daily
                   WHERE disk_id = ?1
                   ORDER BY day_utc DESC
                   LIMIT ?2
               );",
            params![today.disk_id, DISK_HEALTH_DAILY_RETENTION_DAYS as i64],
        )?;

        tx.commit()?;
        Ok(())
    }

    /// Removes retired/replaced disks from `disk_health_state` (cascading to `disk_health_daily`).
    pub fn delete_retired_disk_health_records(
        &self,
        disk_ids: &[String],
    ) -> Result<usize, DbError> {
        if disk_ids.is_empty() || !self.may_have(TableHint::DiskHealth) {
            return Ok(0);
        }
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        let mut deleted = 0usize;
        {
            let mut stmt =
                tx.prepare_cached("DELETE FROM disk_health_state WHERE disk_id = ?1;")?;
            for id in disk_ids {
                deleted += stmt.execute([id])?;
            }
        }
        tx.commit()?;
        if deleted > 0 {
            self.refresh_hint_under_writer_lock(&conn, TableHint::DiskHealth);
        }
        Ok(deleted)
    }

    /// Builds a serial-free [`DiskHealthSnapshotDto`] joined with open `disk_health` incident
    /// acknowledgement/snooze status and 7-day bad-sector deltas.
    pub fn build_disk_health_snapshot(
        &self,
        now: DateTime<Utc>,
    ) -> Result<DiskHealthSnapshotDto, DbError> {
        let records = self.list_disk_health_records(true)?;
        if records.is_empty() {
            return Ok(DiskHealthSnapshotDto::default());
        }

        // Load open disk health incidents once so UI/CLI/email show exact Acknowledge state.
        let open_incidents = self.list_open_alert_incidents().unwrap_or_default();
        let mut ack_by_key: BTreeMap<String, (bool, bool)> = BTreeMap::new();
        for inc in open_incidents {
            if inc.kind == AlertIncidentKind::DiskHealth {
                let is_ack = inc.snoozed_until.as_deref() == Some(ALERT_SNOOZE_UNTIL_CHANGED);
                let is_snoozed = inc.is_snoozed_at(now);
                ack_by_key.insert(inc.incident_key, (is_ack, is_snoozed));
            }
        }

        let today = now.date_naive();
        let mut entries = Vec::with_capacity(records.len());
        let mut failing_count = 0usize;
        let mut watch_count = 0usize;
        let mut unavailable_count = 0usize;
        let mut healthy_count = 0usize;
        let mut unacknowledged_trouble_count = 0usize;
        let mut last_checked_at: Option<String> = None;

        for rec in records {
            match rec.state {
                DiskHealthState::Failing => failing_count += 1,
                DiskHealthState::Watch => watch_count += 1,
                DiskHealthState::Unavailable => unavailable_count += 1,
                DiskHealthState::Healthy => healthy_count += 1,
            }
            if last_checked_at
                .as_deref()
                .is_none_or(|prev| rec.last_checked_at.as_str() > prev)
            {
                last_checked_at = Some(rec.last_checked_at.clone());
            }

            let incident_key = AlertIncidentKind::DiskHealth.disk_key(&rec.disk_id);
            let (acknowledged, snoozed) = ack_by_key
                .get(&incident_key)
                .copied()
                .unwrap_or((false, false));
            if rec.state.is_trouble() && !snoozed {
                unacknowledged_trouble_count += 1;
            }

            let history = self
                .list_disk_daily_history(&rec.disk_id)
                .unwrap_or_default();
            let bad_sectors_delta = compute_bad_sectors_delta(
                rec.bad_sectors_total,
                rec.bad_sectors_baseline,
                &history,
                today,
                DISK_WEEKLY_DELTA_DAYS,
            );

            entries.push(DiskHealthEntryDto {
                disk_id: rec.disk_id,
                display_name: rec.display_name,
                bus_kind: rec.bus_kind,
                is_ssd: rec.is_ssd,
                roles: rec.roles,
                state: rec.state,
                state_label: rec.state.display_label().to_string(),
                smart_available: rec.smart_available,
                bad_sectors: rec.bad_sectors_total,
                bad_sectors_delta,
                reallocated_sectors: rec.reallocated_sectors,
                pending_sectors: rec.pending_sectors,
                offline_uncorrectable: rec.offline_uncorrectable,
                media_errors: rec.media_errors,
                udma_crc_errors: rec.udma_crc_errors,
                wear_used_pct: rec.wear_used_pct,
                avail_spare_pct: rec.avail_spare_pct,
                spare_thresh_pct: rec.spare_thresh_pct,
                fs_errors: rec.fs_errors,
                read_fault_files: rec.read_fault_files,
                temperature_c: rec.temperature_c,
                power_on_hours: rec.power_on_hours,
                slowness_active: rec.slowness_active,
                slowness_detail: rec.slowness_detail,
                reasons: rec.reasons,
                summary: rec.summary,
                incident_key,
                acknowledged,
                snoozed,
                last_checked_at: rec.last_checked_at,
            });
        }

        Ok(DiskHealthSnapshotDto {
            disks: entries,
            failing_count,
            watch_count,
            unavailable_count,
            healthy_count,
            unacknowledged_trouble_count,
            last_checked_at,
        })
    }

    /// Builds a compact [`DiskHealthSummaryDto`] for `DaemonStatus` and `SystemBackupPublicStatus`.
    pub fn build_disk_health_summary(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Option<DiskHealthSummaryDto>, DbError> {
        let snap = self.build_disk_health_snapshot(now)?;
        Ok(DiskHealthSummaryDto::from_snapshot(&snap))
    }
}
