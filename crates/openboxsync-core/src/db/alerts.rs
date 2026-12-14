use super::tracked::rel_path_prefix_bounds;
use super::{format_utc, ActivityLevel, DbError, ItemType, StateStore, UploadRejectionReason};
use crate::alerts::{
    delivery_retry_backoff_secs, redact_sensitive_text, AlertDeliveryRecord, AlertIncident,
    AlertIncidentKind, AlertIncidentSeverity, AlertIncidentStatus, AlertIncidentUpdate,
    ALERT_INCIDENTS_MAX_RESOLVED_ROWS,
};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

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

impl StateStore {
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
        let conn = self.lock_read_conn();
        Ok(conn.query_row("SELECT COUNT(*) FROM activity_log;", [], |r| r.get(0))?)
    }

    pub fn recent_activity(&self, limit: usize) -> Result<Vec<ActivityEntry>, DbError> {
        let conn = self.lock_read_conn();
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
        let conn = self.lock_read_conn();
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
        let conn = self.lock_read_conn();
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
        let conn = self.lock_read_conn();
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
        let conn = self.lock_read_conn();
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
        let conn = self.lock_read_conn();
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
        let conn = self.lock_read_conn();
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
        let conn = self.lock_read_conn();
        Ok(conn.query_row("SELECT COUNT(*) FROM rejected_uploads;", [], |r| r.get(0))?)
    }

    /// Returns path-free counts of `rejected_uploads` grouped by `reason` (e.g. `invalid_name`,
    /// `file_size_limit`, `case_collision`) for sanitized status & diagnostics displays.
    pub fn count_rejected_uploads_by_reason(
        &self,
    ) -> Result<std::collections::BTreeMap<String, usize>, DbError> {
        let conn = self.lock_read_conn();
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
        let conn = self.lock_read_conn();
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

    // --- alert_incidents & alert_delivery_log ---

    /// Lock-free O(1) fast-path check returning `false` when zero open alert incidents and zero
    /// pending "Resolved / All Clear" notices exist (enabling `0.0%` idle CPU / `0` SQLite reads).
    #[inline]
    pub fn may_have_pending_alert_work(&self) -> bool {
        self.may_have_open_alert_incidents.may_have()
    }

    /// Opens a new alert incident (or updates an already-open one, preserving `first_opened_at`,
    /// `initial_notified_at`, `next_notify_at`, `retry_count`, and `snoozed_until`).
    /// Re-opening a previously resolved incident starts a fresh notification cycle.
    pub fn upsert_open_alert_incident(
        &self,
        update: &AlertIncidentUpdate,
        now: DateTime<Utc>,
    ) -> Result<AlertIncident, DbError> {
        let _guard = self.may_have_open_alert_incidents.begin_write_guard();
        let conn = self.lock_conn();
        let now_str = format_utc(now);
        let initial_due_str =
            format_utc(now + Duration::seconds(update.effective_coalesce_secs() as i64));

        let existing: Option<(String, String)> = conn
            .query_row(
                "SELECT status, severity FROM alert_incidents WHERE incident_key = ?1;",
                params![update.incident_key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        match existing {
            Some((ref st, ref prev_sev)) if st == "open" => {
                let effective_sev = if prev_sev == "critical"
                    || update.severity == AlertIncidentSeverity::Critical
                {
                    AlertIncidentSeverity::Critical
                } else {
                    AlertIncidentSeverity::Warning
                };
                conn.execute(
                    "UPDATE alert_incidents
                     SET kind = ?2,
                         severity = ?3,
                         sync_root_id = ?4,
                         summary = ?5,
                         details = ?6,
                         occurrence_count = occurrence_count + 1,
                         last_seen_at = ?7,
                         updated_at = ?7
                     WHERE incident_key = ?1;",
                    params![
                        update.incident_key,
                        update.kind.as_str(),
                        effective_sev.as_str(),
                        update.sync_root_id,
                        update.summary,
                        update.details,
                        now_str,
                    ],
                )?;
            }
            Some(_) => {
                // Re-opening a previously resolved incident starts fresh.
                conn.execute(
                    "UPDATE alert_incidents
                     SET kind = ?2,
                         severity = ?3,
                         status = 'open',
                         sync_root_id = ?4,
                         summary = ?5,
                         details = ?6,
                         occurrence_count = 1,
                         first_opened_at = ?7,
                         last_seen_at = ?7,
                         initial_notified_at = NULL,
                         last_notified_at = NULL,
                         next_notify_at = ?8,
                         retry_count = 0,
                         last_delivery_error = NULL,
                         snoozed_until = NULL,
                         resolved_at = NULL,
                         resolved_notified_at = NULL,
                         updated_at = ?7
                     WHERE incident_key = ?1;",
                    params![
                        update.incident_key,
                        update.kind.as_str(),
                        update.severity.as_str(),
                        update.sync_root_id,
                        update.summary,
                        update.details,
                        now_str,
                        initial_due_str,
                    ],
                )?;
            }
            None => {
                conn.execute(
                    "INSERT INTO alert_incidents (
                        incident_key, kind, severity, status, sync_root_id, summary, details,
                        occurrence_count, first_opened_at, last_seen_at, initial_notified_at,
                        last_notified_at, next_notify_at, retry_count, last_delivery_error,
                        snoozed_until, resolved_at, resolved_notified_at, updated_at
                     ) VALUES (
                        ?1, ?2, ?3, 'open', ?4, ?5, ?6,
                        1, ?7, ?7, NULL,
                        NULL, ?8, 0, NULL,
                        NULL, NULL, NULL, ?7
                     );",
                    params![
                        update.incident_key,
                        update.kind.as_str(),
                        update.severity.as_str(),
                        update.sync_root_id,
                        update.summary,
                        update.details,
                        now_str,
                        initial_due_str,
                    ],
                )?;
            }
        }

        conn.query_row(
            "SELECT incident_key, kind, severity, status, sync_root_id, summary, details,
                    occurrence_count, first_opened_at, last_seen_at, initial_notified_at,
                    last_notified_at, next_notify_at, retry_count, last_delivery_error,
                    snoozed_until, resolved_at, resolved_notified_at, updated_at
             FROM alert_incidents
             WHERE incident_key = ?1;",
            params![update.incident_key],
            row_to_alert_incident,
        )?
    }

    /// Marks an open alert incident resolved, auto-pruning resolved history to `<= 200` rows.
    /// Returns `true` when an open incident transitioned to resolved.
    pub fn resolve_alert_incident(
        &self,
        incident_key: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let now_str = format_utc(now);
        let changed = conn.execute(
            "UPDATE alert_incidents
             SET status = 'resolved',
                 resolved_at = ?2,
                 next_notify_at = NULL,
                 snoozed_until = NULL,
                 updated_at = ?2
             WHERE incident_key = ?1 AND status = 'open';",
            params![incident_key, now_str],
        )?;
        if changed > 0 {
            prune_resolved_alert_incidents_conn(&conn)?;
            refresh_alert_hint_under_writer_lock(&conn, &self.may_have_open_alert_incidents);
        }
        Ok(changed > 0)
    }

    /// Resolves all open incidents whose `incident_key` starts with `prefix` and is NOT in `active_keys`.
    pub fn resolve_alert_incidents_by_prefix_except(
        &self,
        prefix: &str,
        active_keys: &HashSet<String>,
        now: DateTime<Utc>,
    ) -> Result<usize, DbError> {
        if !self.may_have_open_alert_incidents.may_have() {
            return Ok(0);
        }
        let conn = self.lock_conn();
        let mut stmt =
            conn.prepare_cached("SELECT incident_key FROM alert_incidents WHERE status = 'open';")?;
        let mut rows = stmt.query([])?;
        let mut to_resolve = Vec::new();
        while let Some(row) = rows.next()? {
            let key: String = row.get(0)?;
            if key.starts_with(prefix) && !active_keys.contains(&key) {
                to_resolve.push(key);
            }
        }
        drop(rows);
        drop(stmt);

        if to_resolve.is_empty() {
            return Ok(0);
        }
        let now_str = format_utc(now);
        let mut resolved = 0usize;
        for key in &to_resolve {
            let changed = conn.execute(
                "UPDATE alert_incidents
                 SET status = 'resolved',
                     resolved_at = ?2,
                     next_notify_at = NULL,
                     snoozed_until = NULL,
                     updated_at = ?2
                 WHERE incident_key = ?1 AND status = 'open';",
                params![key, now_str],
            )?;
            resolved += changed;
        }
        if resolved > 0 {
            prune_resolved_alert_incidents_conn(&conn)?;
            refresh_alert_hint_under_writer_lock(&conn, &self.may_have_open_alert_incidents);
        }
        Ok(resolved)
    }

    /// Lists all currently open alert incidents (uses dedicated WAL read connection + lock-free hint).
    pub fn list_open_alert_incidents(&self) -> Result<Vec<AlertIncident>, DbError> {
        if !self.may_have_open_alert_incidents.may_have() {
            return Ok(Vec::new());
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT incident_key, kind, severity, status, sync_root_id, summary, details,
                    occurrence_count, first_opened_at, last_seen_at, initial_notified_at,
                    last_notified_at, next_notify_at, retry_count, last_delivery_error,
                    snoozed_until, resolved_at, resolved_notified_at, updated_at
             FROM alert_incidents
             WHERE status = 'open'
             ORDER BY CASE severity WHEN 'critical' THEN 0 ELSE 1 END, first_opened_at ASC;",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_alert_incident(row)??);
        }
        Ok(out)
    }

    /// Lists resolved incidents that had previously been emailed (`initial_notified_at IS NOT NULL`)
    /// and have not yet emitted a "Resolved / All Clear" confirmation (`resolved_notified_at IS NULL`).
    pub fn list_pending_resolved_alert_notifications(&self) -> Result<Vec<AlertIncident>, DbError> {
        if !self.may_have_open_alert_incidents.may_have() {
            return Ok(Vec::new());
        }
        let token = self.may_have_open_alert_incidents.begin_read();
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT incident_key, kind, severity, status, sync_root_id, summary, details,
                    occurrence_count, first_opened_at, last_seen_at, initial_notified_at,
                    last_notified_at, next_notify_at, retry_count, last_delivery_error,
                    snoozed_until, resolved_at, resolved_notified_at, updated_at
             FROM alert_incidents
             WHERE status = 'resolved'
               AND initial_notified_at IS NOT NULL
               AND resolved_notified_at IS NULL
             ORDER BY resolved_at ASC;",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_alert_incident(row)??);
        }
        if out.is_empty() {
            let has_open: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM alert_incidents WHERE status = 'open' LIMIT 1);",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(true);
            if !has_open {
                self.may_have_open_alert_incidents.clear_if_unchanged(token);
            }
        }
        Ok(out)
    }

    /// Lists alert incidents for CLI/UI inspection (open first, optionally followed by recent resolved).
    pub fn list_alert_incidents(
        &self,
        include_resolved: bool,
        limit: usize,
    ) -> Result<Vec<AlertIncident>, DbError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.lock_read_conn();
        let sql = if include_resolved {
            "SELECT incident_key, kind, severity, status, sync_root_id, summary, details,
                    occurrence_count, first_opened_at, last_seen_at, initial_notified_at,
                    last_notified_at, next_notify_at, retry_count, last_delivery_error,
                    snoozed_until, resolved_at, resolved_notified_at, updated_at
             FROM alert_incidents
             ORDER BY CASE status WHEN 'open' THEN 0 ELSE 1 END,
                      CASE severity WHEN 'critical' THEN 0 ELSE 1 END,
                      updated_at DESC
             LIMIT ?1;"
        } else {
            "SELECT incident_key, kind, severity, status, sync_root_id, summary, details,
                    occurrence_count, first_opened_at, last_seen_at, initial_notified_at,
                    last_notified_at, next_notify_at, retry_count, last_delivery_error,
                    snoozed_until, resolved_at, resolved_notified_at, updated_at
             FROM alert_incidents
             WHERE status = 'open'
             ORDER BY CASE severity WHEN 'critical' THEN 0 ELSE 1 END,
                      first_opened_at ASC
             LIMIT ?1;"
        };
        let mut stmt = conn.prepare(sql)?;
        let mut rows = stmt.query([limit as i64])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_alert_incident(row)??);
        }
        Ok(out)
    }

    /// Returns `(total_open_incidents, active_unsnoozed_open_incidents)`.
    pub fn count_open_alert_incidents(
        &self,
        now: DateTime<Utc>,
    ) -> Result<(usize, usize), DbError> {
        if !self.may_have_open_alert_incidents.may_have() {
            return Ok((0, 0));
        }
        let open = self.list_open_alert_incidents()?;
        let total = open.len();
        let unsnoozed = open.iter().filter(|i| !i.is_snoozed_at(now)).count();
        Ok((total, unsnoozed))
    }

    /// Snoozes/acknowledges an open incident for `snooze_secs`.
    pub fn snooze_alert_incident(
        &self,
        incident_key: &str,
        snooze_secs: u64,
        now: DateTime<Utc>,
    ) -> Result<AlertIncident, DbError> {
        let conn = self.lock_conn();
        let now_str = format_utc(now);
        let until_str = format_utc(now + Duration::seconds(snooze_secs as i64));
        let changed = conn.execute(
            "UPDATE alert_incidents
             SET snoozed_until = ?2,
                 updated_at = ?3
             WHERE incident_key = ?1 AND status = 'open';",
            params![incident_key, until_str, now_str],
        )?;
        if changed == 0 {
            return Err(DbError::NotFound(format!(
                "no open alert incident found with key `{incident_key}`"
            )));
        }
        conn.query_row(
            "SELECT incident_key, kind, severity, status, sync_root_id, summary, details,
                    occurrence_count, first_opened_at, last_seen_at, initial_notified_at,
                    last_notified_at, next_notify_at, retry_count, last_delivery_error,
                    snoozed_until, resolved_at, resolved_notified_at, updated_at
             FROM alert_incidents
             WHERE incident_key = ?1;",
            params![incident_key],
            row_to_alert_incident,
        )?
    }

    /// Advances delivery timestamps and schedules the next consolidated reminder ONLY after
    /// transport delivery succeeds.
    pub fn mark_alert_incidents_delivered(
        &self,
        incident_keys: &[String],
        next_notify_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<(), DbError> {
        if incident_keys.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock_conn();
        let now_str = format_utc(now);
        let next_str = format_utc(next_notify_at);
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "UPDATE alert_incidents
                 SET initial_notified_at = COALESCE(initial_notified_at, ?2),
                     last_notified_at = ?2,
                     next_notify_at = ?3,
                     retry_count = 0,
                     last_delivery_error = NULL,
                     updated_at = ?2
                 WHERE incident_key = ?1 AND status = 'open';",
            )?;
            for key in incident_keys {
                stmt.execute(params![key, now_str, next_str])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Records a failed alert email delivery attempt without advancing `initial_notified_at` /
    /// `last_notified_at`, scheduling durable backoff (`5m -> 15m -> 1h`) that survives restarts.
    pub fn mark_alert_incidents_delivery_failed(
        &self,
        incident_keys: &[String],
        error_message: &str,
        now: DateTime<Utc>,
    ) -> Result<(), DbError> {
        if incident_keys.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock_conn();
        let now_str = format_utc(now);
        let safe_err = redact_sensitive_text(&crate::truncate_utf8(error_message, 400));
        let tx = conn.transaction()?;
        for key in incident_keys {
            let cur_retries: i64 = tx
                .query_row(
                    "SELECT retry_count FROM alert_incidents WHERE incident_key = ?1;",
                    params![key],
                    |r| r.get(0),
                )
                .optional()?
                .unwrap_or(0);
            let backoff = delivery_retry_backoff_secs(cur_retries.max(0) as u32);
            let next_retry_str = format_utc(now + Duration::seconds(backoff as i64));
            tx.execute(
                "UPDATE alert_incidents
                 SET retry_count = retry_count + 1,
                     next_notify_at = ?2,
                     last_delivery_error = ?3,
                     updated_at = ?4
                 WHERE incident_key = ?1 AND status = 'open';",
                params![key, next_retry_str, safe_err, now_str],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Marks resolved incidents as having emitted (or skipped) their "Resolved / All Clear" notice.
    pub fn mark_alert_incidents_resolved_notified(
        &self,
        incident_keys: &[String],
        now: DateTime<Utc>,
    ) -> Result<(), DbError> {
        if incident_keys.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock_conn();
        let now_str = format_utc(now);
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "UPDATE alert_incidents
                 SET resolved_notified_at = ?2,
                     updated_at = ?2
                 WHERE incident_key = ?1;",
            )?;
            for key in incident_keys {
                stmt.execute(params![key, now_str])?;
            }
        }
        tx.commit()?;
        prune_resolved_alert_incidents_conn(&conn)?;
        refresh_alert_hint_under_writer_lock(&conn, &self.may_have_open_alert_incidents);
        Ok(())
    }

    /// Appends one entry to the ring-buffered (`<= 100` rows) `alert_delivery_log`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_alert_delivery(
        &self,
        kind: &str,
        transport: &str,
        recipients: &[String],
        incident_keys: &[String],
        succeeded: bool,
        error_kind: Option<&str>,
        error_message: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<i64, DbError> {
        let conn = self.lock_conn();
        let now_str = format_utc(now);
        let recips_str = recipients.join(", ");
        let keys_json = serde_json::to_string(incident_keys).unwrap_or_else(|_| "[]".to_string());
        let safe_err = error_message.map(|m| redact_sensitive_text(&crate::truncate_utf8(m, 400)));
        conn.execute(
            "INSERT INTO alert_delivery_log (
                sent_at, kind, transport, recipients, incident_keys, succeeded, error_kind, error_message
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);",
            params![
                now_str,
                kind,
                transport,
                recips_str,
                keys_json,
                i64::from(succeeded),
                error_kind,
                safe_err,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Counts successful operational alert deliveries (`alert`, `reminder`, `resolved`) since `since`
    /// for rolling hourly flood-cap enforcement.
    pub fn count_successful_alert_deliveries_since(
        &self,
        since: DateTime<Utc>,
    ) -> Result<usize, DbError> {
        let conn = self.lock_read_conn();
        let since_str = format_utc(since);
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM alert_delivery_log
             WHERE succeeded = 1
               AND sent_at >= ?1
               AND kind IN ('alert', 'reminder', 'resolved');",
            params![since_str],
            |r| r.get(0),
        )?;
        Ok(count.max(0) as usize)
    }

    /// Returns the most recent delivery log entry (if any).
    pub fn latest_alert_delivery(&self) -> Result<Option<AlertDeliveryRecord>, DbError> {
        let conn = self.lock_read_conn();
        conn.query_row(
            "SELECT id, sent_at, kind, transport, recipients, incident_keys, succeeded, error_kind, error_message
             FROM alert_delivery_log
             ORDER BY id DESC
             LIMIT 1;",
            [],
            |row| {
                let keys_json: String = row.get(5)?;
                let incident_keys =
                    serde_json::from_str::<Vec<String>>(&keys_json).unwrap_or_default();
                let succ_int: i64 = row.get(6)?;
                Ok(AlertDeliveryRecord {
                    id: row.get(0)?,
                    sent_at: row.get(1)?,
                    kind: row.get(2)?,
                    transport: row.get(3)?,
                    recipients: row.get(4)?,
                    incident_keys,
                    succeeded: succ_int != 0,
                    error_kind: row.get(7)?,
                    error_message: row.get(8)?,
                })
            },
        )
        .optional()
        .map_err(DbError::from)
    }

    pub fn alert_delivery_log_count(&self) -> Result<i64, DbError> {
        let conn = self.lock_read_conn();
        Ok(conn.query_row("SELECT COUNT(*) FROM alert_delivery_log;", [], |r| r.get(0))?)
    }

    /// Tracks repeated unreadable scan directories per root (`meta` key
    /// `unreadable_scan_streak:<root_id>`). Once observed on `>= 2` passes, opens/updates the
    /// `unreadable_scan_dirs:root:<root_id>` alert incident.
    pub fn record_unreadable_scan_dirs_pass(
        &self,
        sync_root_id: i64,
        prefixes: &[String],
        now: DateTime<Utc>,
    ) -> Result<(), DbError> {
        if prefixes.is_empty() {
            return Ok(());
        }
        let key = format!("unreadable_scan_streak:{sync_root_id}");
        #[derive(Default, Serialize, Deserialize)]
        struct Streak {
            passes: u32,
            samples: Vec<String>,
        }
        let mut st: Streak = self
            .get_meta(&key)?
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        st.passes = st.passes.saturating_add(1);
        for p in prefixes.iter().take(10) {
            if !st.samples.contains(p) && st.samples.len() < 10 {
                st.samples.push(p.clone());
            }
        }
        if let Ok(json) = serde_json::to_string(&st) {
            self.set_meta(&key, &json)?;
        }
        if st.passes >= 2 {
            let root_label = self
                .get_sync_root(sync_root_id)?
                .map(|r| r.name)
                .unwrap_or_else(|| format!("Root #{sync_root_id}"));
            let sample_list = st
                .samples
                .iter()
                .take(5)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            let update = AlertIncidentUpdate::new(
                AlertIncidentKind::UnreadableScanDirs.root_key(sync_root_id),
                AlertIncidentKind::UnreadableScanDirs,
                Some(sync_root_id),
                format!(
                    "Unreadable directories skipped on '{}' across {} consecutive scan pass(es)",
                    root_label, st.passes
                ),
                format!(
                    "Skipped {} unreadable path(s) (permission denied); existing Box items preserved. Examples: {}",
                    prefixes.len().max(st.samples.len()),
                    sample_list
                ),
            );
            let _ = self.upsert_open_alert_incident(&update, now)?;
        }
        Ok(())
    }

    /// Clears the unreadable scan directory streak for `sync_root_id` and resolves any open
    /// `unreadable_scan_dirs:root:<root_id>` incident.
    pub fn clear_unreadable_scan_dirs_for_root(
        &self,
        sync_root_id: i64,
        now: DateTime<Utc>,
    ) -> Result<(), DbError> {
        let key = format!("unreadable_scan_streak:{sync_root_id}");
        if self.get_meta(&key)?.is_some() {
            let _ = self.delete_meta(&key)?;
        }
        let _ = self.resolve_alert_incident(
            &AlertIncidentKind::UnreadableScanDirs.root_key(sync_root_id),
            now,
        )?;
        Ok(())
    }

    /// Tracks consecutive transient live-file skips per `(sync_root_id, rel_path)` (`meta` key
    /// `chronic_live_skip_streaks:<root_id>`, capped at 100 entries). Once any file is skipped
    /// on `>= 3` consecutive passes, opens/updates `chronic_skipped_live_files:root:<root_id>`.
    pub fn record_live_file_skip_pass(
        &self,
        sync_root_id: i64,
        rel_path: &str,
        now: DateTime<Utc>,
    ) -> Result<(), DbError> {
        let key = format!("chronic_live_skip_streaks:{sync_root_id}");
        let mut map: std::collections::BTreeMap<String, u32> = self
            .get_meta(&key)?
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        if map.len() >= 100 && !map.contains_key(rel_path) {
            if let Some(min_k) = map.iter().min_by_key(|(_, v)| **v).map(|(k, _)| k.clone()) {
                map.remove(&min_k);
            }
        }
        let count = map.entry(rel_path.to_string()).or_insert(0);
        *count = count.saturating_add(1);
        let chronic: Vec<(&String, &u32)> = map.iter().filter(|(_, c)| **c >= 3).collect();
        let chronic_count = chronic.len();
        let samples: Vec<String> = chronic
            .iter()
            .take(5)
            .map(|(p, c)| format!("{p} ({c}x)"))
            .collect();
        if let Ok(json) = serde_json::to_string(&map) {
            self.set_meta(&key, &json)?;
        }
        if chronic_count > 0 {
            let root_label = self
                .get_sync_root(sync_root_id)?
                .map(|r| r.name)
                .unwrap_or_else(|| format!("Root #{sync_root_id}"));
            let update = AlertIncidentUpdate::new(
                AlertIncidentKind::ChronicSkippedLiveFiles.root_key(sync_root_id),
                AlertIncidentKind::ChronicSkippedLiveFiles,
                Some(sync_root_id),
                format!(
                    "{chronic_count} live file(s) on '{}' repeatedly changed during upload (>= 3 passes)",
                    root_label
                ),
                format!(
                    "These files were still being modified every time OpenBoxSync tried to upload them (consider adding active log/database files to .boxignore): {}",
                    samples.join(", ")
                ),
            );
            let _ = self.upsert_open_alert_incident(&update, now)?;
        }
        Ok(())
    }

    /// Clears a file from the chronic live-skip streak map once it uploads cleanly (or is removed),
    /// resolving `chronic_skipped_live_files:root:<root_id>` when zero chronic files remain.
    pub fn clear_live_file_skip_for_path(
        &self,
        sync_root_id: i64,
        rel_path: &str,
        now: DateTime<Utc>,
    ) -> Result<(), DbError> {
        let key = format!("chronic_live_skip_streaks:{sync_root_id}");
        let Some(raw) = self.get_meta(&key)? else {
            return Ok(());
        };
        let mut map: std::collections::BTreeMap<String, u32> =
            serde_json::from_str(&raw).unwrap_or_default();
        if map.remove(rel_path).is_none() {
            return Ok(());
        }
        let still_chronic = map.values().any(|&c| c >= 3);
        if map.is_empty() {
            let _ = self.delete_meta(&key)?;
        } else if let Ok(json) = serde_json::to_string(&map) {
            self.set_meta(&key, &json)?;
        }
        if !still_chronic {
            let _ = self.resolve_alert_incident(
                &AlertIncidentKind::ChronicSkippedLiveFiles.root_key(sync_root_id),
                now,
            )?;
        }
        Ok(())
    }
}

fn prune_resolved_alert_incidents_conn(conn: &rusqlite::Connection) -> Result<usize, DbError> {
    let deleted = conn.execute(
        "DELETE FROM alert_incidents
         WHERE incident_key IN (
             SELECT incident_key FROM alert_incidents
             WHERE status = 'resolved'
               AND (initial_notified_at IS NULL OR resolved_notified_at IS NOT NULL)
             ORDER BY updated_at DESC
             LIMIT -1 OFFSET ?1
         );",
        [ALERT_INCIDENTS_MAX_RESOLVED_ROWS as i64],
    )?;
    Ok(deleted)
}

fn refresh_alert_hint_under_writer_lock(
    conn: &rusqlite::Connection,
    hint: &super::AtomicTableNonEmptyHint,
) {
    let still_pending: bool = conn
        .query_row(
            "SELECT EXISTS(
                SELECT 1 FROM alert_incidents
                WHERE status = 'open'
                   OR (status = 'resolved' AND initial_notified_at IS NOT NULL AND resolved_notified_at IS NULL)
                LIMIT 1
            );",
            [],
            |r| r.get(0),
        )
        .unwrap_or(true);
    if !still_pending {
        hint.clear_under_writer_lock();
    }
}

fn row_to_alert_incident(
    row: &rusqlite::Row<'_>,
) -> Result<Result<AlertIncident, DbError>, rusqlite::Error> {
    let kind_str: String = row.get(1)?;
    let sev_str: String = row.get(2)?;
    let status_str: String = row.get(3)?;
    let parsed = (|| -> Result<AlertIncident, DbError> {
        let kind = AlertIncidentKind::parse(&kind_str)
            .ok_or_else(|| DbError::InvalidEnum(format!("alert_incident.kind `{kind_str}`")))?;
        let severity = AlertIncidentSeverity::parse(&sev_str)
            .ok_or_else(|| DbError::InvalidEnum(format!("alert_incident.severity `{sev_str}`")))?;
        let status = AlertIncidentStatus::parse(&status_str)
            .ok_or_else(|| DbError::InvalidEnum(format!("alert_incident.status `{status_str}`")))?;
        Ok(AlertIncident {
            incident_key: row.get(0)?,
            kind,
            severity,
            status,
            sync_root_id: row.get(4)?,
            summary: row.get(5)?,
            details: row.get(6)?,
            occurrence_count: row.get(7)?,
            first_opened_at: row.get(8)?,
            last_seen_at: row.get(9)?,
            initial_notified_at: row.get(10)?,
            last_notified_at: row.get(11)?,
            next_notify_at: row.get(12)?,
            retry_count: row.get(13)?,
            last_delivery_error: row.get(14)?,
            snoozed_until: row.get(15)?,
            resolved_at: row.get(16)?,
            resolved_notified_at: row.get(17)?,
            updated_at: row.get(18)?,
        })
    })();
    Ok(parsed)
}

pub(super) fn row_to_rejected_upload(row: &rusqlite::Row<'_>) -> Result<RejectedUpload, DbError> {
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
