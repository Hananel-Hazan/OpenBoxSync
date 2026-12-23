use super::tracked::rel_path_prefix_bounds;
use super::{format_utc, ActivityLevel, DbError, ItemType, StateStore, UploadRejectionReason};
use crate::alerts::{
    delivery_retry_backoff_secs, redact_sensitive_text, AlertDeliveryRecord, AlertIncident,
    AlertIncidentKind, AlertIncidentSeverity, AlertIncidentStatus, AlertIncidentUpdate,
    ALERT_INCIDENTS_MAX_RESOLVED_ROWS,
};
use crate::paths::AppPaths;
use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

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

/// Per-root SQLite aggregate statistics used to assemble weekly and on-demand backup status reports.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RootReportAggregate {
    pub files_count: u64,
    pub total_bytes: u64,
    pub pending_conflicts: u64,
    pub rejected_count: u64,
    pub last_synced_at: Option<String>,
    pub last_updated_at: Option<String>,
    pub last_activity_at: Option<String>,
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

    /// Returns `true` when this `403 Forbidden` rejection came from Box's edge/WAF upload
    /// security filter rather than a read-only folder permission error.
    pub fn is_box_waf_block(&self) -> bool {
        self.reason == UploadRejectionReason::Forbidden
            && crate::box_api::is_waf_upload_rejection_message(&self.message)
    }

    /// Returns `true` when retrying the local item unmodified cannot succeed (deterministic Box
    /// naming rules or Box edge WAF content/filename blocks).
    pub fn is_non_retryable_permanent_skip(&self) -> bool {
        self.reason.is_permanent_naming_skip() || self.is_box_waf_block()
    }

    /// Human-readable short badge distinguishing Box WAF firewall blocks from read-only folders.
    pub fn display_short_label(&self) -> &'static str {
        if self.is_box_waf_block() {
            "403 Security Filter"
        } else {
            self.reason.short_label()
        }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityHistoryFilter {
    #[default]
    All,
    Uploads,
    Downloads,
    Errors,
    Skipped,
}

impl ActivityHistoryFilter {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Uploads => "uploads",
            Self::Downloads => "downloads",
            Self::Errors => "errors",
            Self::Skipped => "skipped",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "all" => Some(Self::All),
            "uploads" | "upload" => Some(Self::Uploads),
            "downloads" | "download" => Some(Self::Downloads),
            "errors" | "error" | "warnings" | "warning" | "failed" => Some(Self::Errors),
            "skipped" | "skip" | "ignored" => Some(Self::Skipped),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityHistorySource {
    ActivityLog,
    RejectedUpload,
    AlertIncident,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityHistoryItemDto {
    pub source: ActivityHistorySource,
    pub source_id: String,
    pub timestamp: String,
    pub level: ActivityLevel,
    pub category: String,
    pub filter_bucket: ActivityHistoryFilter,
    pub sync_root_id: Option<i64>,
    pub root_name: Option<String>,
    pub rel_path: Option<String>,
    pub message: String,
    pub retryable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryableItemTarget {
    pub sync_root_id: i64,
    pub rel_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityHistorySnapshotDto {
    pub filter: ActivityHistoryFilter,
    pub search: String,
    pub total_matching: usize,
    pub counts_all: usize,
    pub counts_uploads: usize,
    pub counts_downloads: usize,
    pub counts_errors: usize,
    pub counts_skipped: usize,
    pub retryable_failed_count: usize,
    pub retryable_targets: Vec<RetryableItemTarget>,
    pub items: Vec<ActivityHistoryItemDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqliteDiagnosticStats {
    pub quick_check_ok: bool,
    pub quick_check_summary: String,
    pub journal_mode: String,
    pub auto_vacuum: i64,
    pub page_count: i64,
    pub page_size: i64,
    pub freelist_count: i64,
    pub db_file_bytes: u64,
    pub wal_file_bytes: u64,
    pub shm_file_bytes: u64,
    pub table_counts: BTreeMap<String, i64>,
}

fn classify_activity_entry_bucket(entry: &ActivityEntry) -> ActivityHistoryFilter {
    let cat = entry.category.as_str();
    if cat == "upload_rejected"
        || cat == "circuit_breaker"
        || cat == "self_update_rolled_back"
        || cat == "conflict_pending_user"
        || cat == "read_only_preserved"
        || cat == "read_only_restored"
        || entry.level == ActivityLevel::Error
    {
        return ActivityHistoryFilter::Errors;
    }
    if cat == "upload_skipped_local"
        || cat == "scan_skipped_unreadable"
        || cat == "online_only_rename_skipped"
        || cat == "circuit_breaker_skipped"
        || cat == "windows_name_incompatible"
        || cat.contains("skip")
    {
        return ActivityHistoryFilter::Skipped;
    }
    if cat == "file_uploaded" || cat == "upload" || cat.contains("upload") {
        return ActivityHistoryFilter::Uploads;
    }
    if cat == "file_downloaded"
        || cat == "download"
        || cat == "restore_local"
        || cat.contains("download")
    {
        return ActivityHistoryFilter::Downloads;
    }
    if entry.level == ActivityLevel::Warn {
        return ActivityHistoryFilter::Errors;
    }
    ActivityHistoryFilter::All
}

fn matches_activity_filter(item: &ActivityHistoryItemDto, filter: ActivityHistoryFilter) -> bool {
    match filter {
        ActivityHistoryFilter::All => true,
        ActivityHistoryFilter::Errors => {
            item.filter_bucket == ActivityHistoryFilter::Errors
                || item.source == ActivityHistorySource::AlertIncident
        }
        other => item.filter_bucket == other,
    }
}

fn matches_activity_search(item: &ActivityHistoryItemDto, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    item.message.to_ascii_lowercase().contains(needle_lower)
        || item.category.to_ascii_lowercase().contains(needle_lower)
        || item
            .rel_path
            .as_deref()
            .is_some_and(|p| p.to_ascii_lowercase().contains(needle_lower))
        || item
            .root_name
            .as_deref()
            .is_some_and(|r| r.to_ascii_lowercase().contains(needle_lower))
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
        let _hint = self.may_have_rejected_uploads.begin_write_guard();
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
        let _hint = self.may_have_rejected_uploads.begin_write_guard();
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
        if rel_paths.is_empty() || !self.may_have_rejected_uploads.may_have() {
            return Ok(0);
        }
        let mut conn = self.lock_conn();
        let removed = {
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
            removed
        };
        if removed > 0 {
            self.refresh_rejected_uploads_hint_under_writer_lock(&conn);
        }
        Ok(removed)
    }

    pub fn get_rejected_upload(
        &self,
        sync_root_id: i64,
        rel_path: &str,
    ) -> Result<Option<RejectedUpload>, DbError> {
        if !self.may_have_rejected_uploads.may_have() {
            return Ok(None);
        }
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
        if !self.may_have_rejected_uploads.may_have() {
            return Ok(Vec::new());
        }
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
        if !self.may_have_rejected_uploads.may_have() {
            return Ok(Vec::new());
        }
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
        if !self.may_have_rejected_uploads.may_have() {
            return Ok(Vec::new());
        }
        let token = self.may_have_rejected_uploads.begin_read();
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
        if out.is_empty() {
            self.may_have_rejected_uploads.clear_if_unchanged(token);
        }
        Ok(out)
    }

    pub fn list_recent_rejected_uploads(
        &self,
        limit: usize,
    ) -> Result<Vec<RejectedUpload>, DbError> {
        if limit == 0 || !self.may_have_rejected_uploads.may_have() {
            return Ok(Vec::new());
        }
        let token = self.may_have_rejected_uploads.begin_read();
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
        if out.is_empty() {
            self.may_have_rejected_uploads.clear_if_unchanged(token);
        }
        Ok(out)
    }

    pub fn count_rejected_uploads(&self) -> Result<i64, DbError> {
        if !self.may_have_rejected_uploads.may_have() {
            return Ok(0);
        }
        let token = self.may_have_rejected_uploads.begin_read();
        let conn = self.lock_read_conn();
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM rejected_uploads;", [], |r| r.get(0))?;
        if n == 0 {
            self.may_have_rejected_uploads.clear_if_unchanged(token);
        }
        Ok(n)
    }

    /// Returns path-free counts of `rejected_uploads` grouped by `reason` (e.g. `invalid_name`,
    /// `file_size_limit`, `case_collision`) for sanitized status & diagnostics displays.
    pub fn count_rejected_uploads_by_reason(
        &self,
    ) -> Result<std::collections::BTreeMap<String, usize>, DbError> {
        if !self.may_have_rejected_uploads.may_have() {
            return Ok(std::collections::BTreeMap::new());
        }
        let token = self.may_have_rejected_uploads.begin_read();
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
        if out.is_empty() {
            self.may_have_rejected_uploads.clear_if_unchanged(token);
        }
        Ok(out)
    }

    /// Returns `true` if `sync_root_id` has at least one row in `rejected_uploads` (`O(1)` indexed probe).
    pub fn has_rejected_uploads_for_root(&self, sync_root_id: i64) -> Result<bool, DbError> {
        if !self.may_have_rejected_uploads.may_have() {
            return Ok(false);
        }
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
        if !self.may_have_rejected_uploads.may_have() {
            return Ok(false);
        }
        let conn = self.lock_conn();
        let changed = conn.execute(
            "DELETE FROM rejected_uploads WHERE sync_root_id = ?1 AND rel_path = ?2;",
            params![sync_root_id, rel_path],
        )?;
        if changed > 0 {
            self.refresh_rejected_uploads_hint_under_writer_lock(&conn);
        }
        Ok(changed > 0)
    }

    pub fn clear_rejected_uploads_for_root(&self, sync_root_id: i64) -> Result<usize, DbError> {
        if !self.may_have_rejected_uploads.may_have() {
            return Ok(0);
        }
        let conn = self.lock_conn();
        let changed = conn.execute(
            "DELETE FROM rejected_uploads WHERE sync_root_id = ?1;",
            [sync_root_id],
        )?;
        if changed > 0 {
            self.refresh_rejected_uploads_hint_under_writer_lock(&conn);
        }
        Ok(changed)
    }

    /// Deletes all `rejected_uploads` rows for `sync_root_id` matching `reason`, returning the
    /// cleared `rel_path` list (for selective backup-checkpoint invalidation).
    pub fn delete_rejected_uploads_by_reason(
        &self,
        sync_root_id: i64,
        reason: UploadRejectionReason,
    ) -> Result<Vec<String>, DbError> {
        if !self.may_have_rejected_uploads.may_have() {
            return Ok(Vec::new());
        }
        let mut conn = self.lock_conn();
        let rel_paths = {
            let tx = conn.transaction()?;
            let rel_paths: Vec<String> = {
                let mut stmt = tx.prepare_cached(
                    "SELECT rel_path FROM rejected_uploads WHERE sync_root_id = ?1 AND reason = ?2;",
                )?;
                let rows = stmt.query_map(params![sync_root_id, reason.as_str()], |row| {
                    row.get::<_, String>(0)
                })?;
                rows.collect::<Result<Vec<_>, _>>()?
            };
            if !rel_paths.is_empty() {
                tx.execute(
                    "DELETE FROM rejected_uploads WHERE sync_root_id = ?1 AND reason = ?2;",
                    params![sync_root_id, reason.as_str()],
                )?;
            }
            tx.commit()?;
            rel_paths
        };
        if !rel_paths.is_empty() {
            self.refresh_rejected_uploads_hint_under_writer_lock(&conn);
        }
        Ok(rel_paths)
    }

    /// Deletes Box edge/WAF `403 Security Filter` rejections for `sync_root_id` that have not yet
    /// been attempted with opt-in gzip backup wrapping, returning cleared `rel_path` values.
    /// Never removes genuine read-only folder permission (`403`) rejections or items that still
    /// failed even after gzip backup wrapping.
    pub fn delete_retryable_waf_rejected_uploads_for_root(
        &self,
        sync_root_id: i64,
    ) -> Result<Vec<String>, DbError> {
        if !self.may_have_rejected_uploads.may_have() {
            return Ok(Vec::new());
        }
        let mut conn = self.lock_conn();
        let cleared = {
            let tx = conn.transaction()?;
            let mut to_delete: Vec<(i64, String)> = Vec::new();
            {
                let mut stmt = tx.prepare_cached(
                    "SELECT id, rel_path, message FROM rejected_uploads
                     WHERE sync_root_id = ?1 AND reason = 'forbidden';",
                )?;
                let mut rows = stmt.query([sync_root_id])?;
                while let Some(row) = rows.next()? {
                    let id: i64 = row.get(0)?;
                    let rel_path: String = row.get(1)?;
                    let message: String = row.get(2)?;
                    if crate::box_api::is_waf_upload_rejection_message(&message)
                        && !crate::box_api::is_waf_upload_rejection_after_wrap_message(&message)
                    {
                        to_delete.push((id, rel_path));
                    }
                }
            }
            if !to_delete.is_empty() {
                let mut del = tx.prepare_cached("DELETE FROM rejected_uploads WHERE id = ?1;")?;
                for (id, _) in &to_delete {
                    del.execute([id])?;
                }
            }
            tx.commit()?;
            to_delete
                .into_iter()
                .map(|(_, rel)| rel)
                .collect::<Vec<_>>()
        };
        if !cleared.is_empty() {
            self.refresh_rejected_uploads_hint_under_writer_lock(&conn);
        }
        Ok(cleared)
    }

    /// Startup self-healing sweep: for every `BackupUploadOnly` root that already has `SafeMap`
    /// enabled, clears pre-existing unwrapped Box edge/WAF `403 Security Filter` rejections so the
    /// next scan transparently wraps and backs them up in standard `.gz` format.
    /// Returns `(sync_root_id, cleared_rel_paths)` pairs for selective checkpoint invalidation.
    /// `O(1)` no-op when `rejected_uploads` is empty.
    pub fn clear_legacy_waf_rejections_for_safemap_roots(
        &self,
    ) -> Result<Vec<(i64, Vec<String>)>, DbError> {
        if !self.may_have_rejected_uploads.may_have() {
            return Ok(Vec::new());
        }
        let roots = self.list_sync_roots()?;
        let mut out = Vec::new();
        for root in roots {
            if root.sync_mode != super::SyncMode::BackupUploadOnly {
                continue;
            }
            if !self
                .get_root_incompatible_name_policy(root.id)?
                .is_safe_map()
            {
                continue;
            }
            let cleared = self.delete_retryable_waf_rejected_uploads_for_root(root.id)?;
            if !cleared.is_empty() {
                out.push((root.id, cleared));
            }
        }
        Ok(out)
    }

    pub(super) fn refresh_rejected_uploads_hint_under_writer_lock(
        &self,
        conn: &rusqlite::Connection,
    ) {
        let token = self.may_have_rejected_uploads.begin_read();
        let any_left: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM rejected_uploads LIMIT 1);",
                [],
                |r| r.get(0),
            )
            .unwrap_or(true);
        if !any_left {
            self.may_have_rejected_uploads.clear_if_unchanged(token);
        }
    }

    /// Fast startup sweep that cleans legacy pre-v0.6.3 raw-HTML `403 Forbidden` Box WAF error
    /// messages stored in `rejected_uploads` into the clean [`crate::box_api::BOX_EDGE_WAF_BLOCKED_MESSAGE`]
    /// wording without altering `signature`, `size`, `mtime_ns`, or `created_at`.
    /// `O(1)` no-op when `rejected_uploads` is empty.
    pub fn sanitize_legacy_html_rejected_uploads(&self) -> Result<usize, DbError> {
        if !self.may_have_rejected_uploads.may_have() || self.count_rejected_uploads()? == 0 {
            return Ok(0);
        }
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        let mut to_update: Vec<i64> = Vec::new();
        {
            let mut stmt =
                tx.prepare("SELECT id, message FROM rejected_uploads WHERE reason = 'forbidden';")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let id: i64 = row.get(0)?;
                let message: String = row.get(1)?;
                if crate::box_api::is_legacy_html_error_message(&message) {
                    to_update.push(id);
                }
            }
        }
        if to_update.is_empty() {
            tx.commit()?;
            return Ok(0);
        }
        let mut updated = 0usize;
        {
            let mut upd =
                tx.prepare_cached("UPDATE rejected_uploads SET message = ?1 WHERE id = ?2;")?;
            for id in to_update {
                updated +=
                    upd.execute(params![crate::box_api::BOX_EDGE_WAF_BLOCKED_MESSAGE, id])?;
            }
        }
        tx.commit()?;
        Ok(updated)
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
    /// Re-opening a previously resolved incident with the same semantic identity within the default
    /// 24h reminder cooldown preserves notification pacing instead of emitting duplicate bursts.
    pub fn upsert_open_alert_incident(
        &self,
        update: &AlertIncidentUpdate,
        now: DateTime<Utc>,
    ) -> Result<AlertIncident, DbError> {
        self.upsert_open_alert_incident_with_reopen_cooldown(
            update,
            now,
            crate::alerts::DEFAULT_ALERT_REMINDER_INTERVAL_SECS,
        )
    }

    /// Opens or updates an alert incident with an explicit anti-flapping reopen cooldown window
    /// (`reopen_cooldown_secs`). When a resolved incident with the same semantic fingerprint (or
    /// summary+details when un-fingerprinted) reopens before `last_notified_at + reopen_cooldown_secs`,
    /// `first_opened_at`, `initial_notified_at`, and `last_notified_at` are preserved,
    /// `occurrence_count` increments, and `next_notify_at` is held until the cooldown expires.
    pub fn upsert_open_alert_incident_with_reopen_cooldown(
        &self,
        update: &AlertIncidentUpdate,
        now: DateTime<Utc>,
        reopen_cooldown_secs: u64,
    ) -> Result<AlertIncident, DbError> {
        let conn = self.lock_conn();
        let _guard = self.may_have_open_alert_incidents.begin_write_guard();
        let now_str = format_utc(now);
        let coalesce_due = now + Duration::seconds(update.effective_coalesce_secs() as i64);
        let initial_due_str = format_utc(coalesce_due);

        struct ExistingAlertIncidentRow {
            kind: String,
            status: String,
            severity: String,
            sync_root_id: Option<i64>,
            summary: String,
            details: String,
            occurrence_count: i64,
            snoozed_until: Option<String>,
            fingerprint: Option<String>,
            last_notified_at: Option<String>,
        }

        let existing: Option<ExistingAlertIncidentRow> = conn
            .query_row(
                "SELECT kind, status, severity, sync_root_id, summary, details, occurrence_count, snoozed_until, fingerprint, last_notified_at
                 FROM alert_incidents WHERE incident_key = ?1;",
                params![update.incident_key],
                |r| {
                    Ok(ExistingAlertIncidentRow {
                        kind: r.get(0)?,
                        status: r.get(1)?,
                        severity: r.get(2)?,
                        sync_root_id: r.get(3)?,
                        summary: r.get(4)?,
                        details: r.get(5)?,
                        occurrence_count: r.get(6)?,
                        snoozed_until: r.get(7)?,
                        fingerprint: r.get(8)?,
                        last_notified_at: r.get(9)?,
                    })
                },
            )
            .optional()?;

        match existing {
            Some(ref prev) if prev.status == "open" => {
                let effective_sev = if prev.severity == "critical"
                    || update.severity == AlertIncidentSeverity::Critical
                {
                    AlertIncidentSeverity::Critical
                } else {
                    AlertIncidentSeverity::Warning
                };
                // Semantic change check for `--until-changed` acknowledgements:
                // - When both existing and incoming rows carry a canonical semantic `fingerprint`
                //   (e.g. SHA-256 over sorted rejected paths), compare fingerprints directly so app
                //   upgrades changing wording/sorting never spuriously re-alert.
                // - When backfilling a `fingerprint` onto a pre-upgrade `--until-changed` row
                //   (`prev.fingerprint IS NULL` -> `Some(fp)`), preserve the acknowledgement quietly
                //   without waking on prose changes.
                // - Otherwise fall back to comparing `summary` / `details`.
                let is_until_changed = prev.snoozed_until.as_deref()
                    == Some(crate::alerts::ALERT_SNOOZE_UNTIL_CHANGED);
                let semantic_changed =
                    match (prev.fingerprint.as_deref(), update.fingerprint.as_deref()) {
                        (Some(old_fp), Some(new_fp)) => old_fp != new_fp,
                        (None, Some(_)) if is_until_changed => false,
                        _ => prev.summary != update.summary || prev.details != update.details,
                    };
                let wake_until_changed = is_until_changed && semantic_changed;
                let fingerprint_unchanged = match (&prev.fingerprint, &update.fingerprint) {
                    (Some(old_fp), Some(new_fp)) => old_fp == new_fp,
                    (None, None) | (Some(_), None) => true,
                    (None, Some(_)) => false,
                };
                let completely_unchanged = !wake_until_changed
                    && prev.kind == update.kind.as_str()
                    && prev.severity == effective_sev.as_str()
                    && prev.sync_root_id == update.sync_root_id
                    && prev.summary == update.summary
                    && prev.details == update.details
                    && fingerprint_unchanged;
                if wake_until_changed {
                    conn.execute(
                        "UPDATE alert_incidents
                         SET kind = ?2,
                             severity = ?3,
                             sync_root_id = ?4,
                             summary = ?5,
                             details = ?6,
                             occurrence_count = occurrence_count + 1,
                             last_seen_at = ?7,
                             snoozed_until = NULL,
                             next_notify_at = ?8,
                             updated_at = ?7,
                             fingerprint = COALESCE(?9, fingerprint),
                             auto_quiet_after_initial = 0
                         WHERE incident_key = ?1;",
                        params![
                            update.incident_key,
                            update.kind.as_str(),
                            effective_sev.as_str(),
                            update.sync_root_id,
                            update.summary,
                            update.details,
                            now_str,
                            initial_due_str,
                            update.fingerprint,
                        ],
                    )?;
                } else if !completely_unchanged {
                    conn.execute(
                        "UPDATE alert_incidents
                         SET kind = ?2,
                             severity = ?3,
                             sync_root_id = ?4,
                             summary = ?5,
                             details = ?6,
                             occurrence_count = occurrence_count + 1,
                             last_seen_at = ?7,
                             updated_at = ?7,
                             fingerprint = COALESCE(?8, fingerprint),
                             auto_quiet_after_initial = 0
                         WHERE incident_key = ?1;",
                        params![
                            update.incident_key,
                            update.kind.as_str(),
                            effective_sev.as_str(),
                            update.sync_root_id,
                            update.summary,
                            update.details,
                            now_str,
                            update.fingerprint,
                        ],
                    )?;
                }
            }
            Some(ref prev) => {
                let same_semantic =
                    match (prev.fingerprint.as_deref(), update.fingerprint.as_deref()) {
                        (Some(a), Some(b)) => a == b,
                        _ => prev.summary == update.summary && prev.details == update.details,
                    };
                let flapping_next_notify = if same_semantic && reopen_cooldown_secs > 0 {
                    prev.last_notified_at
                        .as_deref()
                        .and_then(|ts| DateTime::parse_from_rfc3339(ts).ok())
                        .map(|dt| dt.with_timezone(&Utc))
                        .and_then(|last_notified| {
                            let cooldown_until =
                                last_notified + Duration::seconds(reopen_cooldown_secs as i64);
                            (now < cooldown_until).then(|| cooldown_until.max(coalesce_due))
                        })
                } else {
                    None
                };

                if let Some(next_notify) = flapping_next_notify {
                    let next_notify_str = format_utc(next_notify);
                    // Preserve `resolved_notified_at` across suppressed flapping reopens so a
                    // subsequent resolve does not emit a spurious `[Resolved] All Clear` email
                    // when no new error alert was delivered in the meantime; `resolved_notified_at`
                    // is cleared inside `mark_alert_incidents_delivered` once a fresh email sends.
                    conn.execute(
                        "UPDATE alert_incidents
                         SET kind = ?2,
                             severity = ?3,
                             status = 'open',
                             sync_root_id = ?4,
                             summary = ?5,
                             details = ?6,
                             occurrence_count = ?7,
                             last_seen_at = ?8,
                             next_notify_at = ?9,
                             retry_count = 0,
                             last_delivery_error = NULL,
                             snoozed_until = NULL,
                             resolved_at = NULL,
                             updated_at = ?8,
                             fingerprint = COALESCE(?10, fingerprint),
                             auto_quiet_after_initial = 0
                         WHERE incident_key = ?1;",
                        params![
                            update.incident_key,
                            update.kind.as_str(),
                            update.severity.as_str(),
                            update.sync_root_id,
                            update.summary,
                            update.details,
                            prev.occurrence_count.saturating_add(1),
                            now_str,
                            next_notify_str,
                            update.fingerprint,
                        ],
                    )?;
                } else {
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
                             updated_at = ?7,
                             fingerprint = ?9,
                             auto_quiet_after_initial = 0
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
                            update.fingerprint,
                        ],
                    )?;
                }
            }
            None => {
                conn.execute(
                    "INSERT INTO alert_incidents (
                        incident_key, kind, severity, status, sync_root_id, summary, details,
                        occurrence_count, first_opened_at, last_seen_at, initial_notified_at,
                        last_notified_at, next_notify_at, retry_count, last_delivery_error,
                        snoozed_until, resolved_at, resolved_notified_at, updated_at,
                        fingerprint, auto_quiet_after_initial
                     ) VALUES (
                        ?1, ?2, ?3, 'open', ?4, ?5, ?6,
                        1, ?7, ?7, NULL,
                        NULL, ?8, 0, NULL,
                        NULL, NULL, NULL, ?7,
                        ?9, 0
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
                        update.fingerprint,
                    ],
                )?;
            }
        }

        conn.query_row(
            "SELECT incident_key, kind, severity, status, sync_root_id, summary, details,
                    occurrence_count, first_opened_at, last_seen_at, initial_notified_at,
                    last_notified_at, next_notify_at, retry_count, last_delivery_error,
                    snoozed_until, resolved_at, resolved_notified_at, updated_at,
                    fingerprint, auto_quiet_after_initial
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
        if !self.may_have_open_alert_incidents.may_have() {
            return Ok(false);
        }
        let conn = self.lock_conn();
        if !self.may_have_open_alert_incidents.may_have() {
            return Ok(false);
        }
        let now_str = format_utc(now);
        let changed = conn.execute(
            "UPDATE alert_incidents
             SET status = 'resolved',
                 resolved_at = ?2,
                 retry_count = 0,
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
        if !self.may_have_open_alert_incidents.may_have() {
            return Ok(0);
        }
        let mut stmt =
            conn.prepare_cached("SELECT incident_key FROM alert_incidents WHERE status = 'open';")?;
        let mut rows = stmt.query([])?;
        let mut saw_any_open = false;
        let mut to_resolve = Vec::new();
        while let Some(row) = rows.next()? {
            saw_any_open = true;
            let key: String = row.get(0)?;
            if key.starts_with(prefix) && !active_keys.contains(&key) {
                to_resolve.push(key);
            }
        }
        drop(rows);
        drop(stmt);

        if to_resolve.is_empty() {
            if !saw_any_open {
                refresh_alert_hint_under_writer_lock(&conn, &self.may_have_open_alert_incidents);
            }
            return Ok(0);
        }
        let now_str = format_utc(now);
        let mut resolved = 0usize;
        for key in &to_resolve {
            let changed = conn.execute(
                "UPDATE alert_incidents
                 SET status = 'resolved',
                     resolved_at = ?2,
                     retry_count = 0,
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
                    snoozed_until, resolved_at, resolved_notified_at, updated_at,
                    fingerprint, auto_quiet_after_initial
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
        let mut conn = self.lock_read_conn();
        // Run both the pending-resolved query and the empty-table check inside a single
        // DEFERRED read snapshot so a concurrent open -> resolved transition cannot split across
        // two WAL snapshots and clear the hint while a "Resolved / All Clear" notice is pending.
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Deferred)?;
        let out = {
            let mut stmt = tx.prepare_cached(
                "SELECT incident_key, kind, severity, status, sync_root_id, summary, details,
                        occurrence_count, first_opened_at, last_seen_at, initial_notified_at,
                        last_notified_at, next_notify_at, retry_count, last_delivery_error,
                        snoozed_until, resolved_at, resolved_notified_at, updated_at,
                        fingerprint, auto_quiet_after_initial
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
            out
        };
        if out.is_empty() {
            let still_pending: bool = tx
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
                self.may_have_open_alert_incidents.clear_if_unchanged(token);
            }
        }
        tx.finish()?;
        Ok(out)
    }

    /// Lists alert incidents for CLI/UI inspection (open first, optionally followed by recent resolved).
    pub fn list_alert_incidents(
        &self,
        include_resolved: bool,
        limit: usize,
    ) -> Result<Vec<AlertIncident>, DbError> {
        if limit == 0 || (!include_resolved && !self.may_have_open_alert_incidents.may_have()) {
            return Ok(Vec::new());
        }
        let conn = self.lock_read_conn();
        let sql = if include_resolved {
            "SELECT incident_key, kind, severity, status, sync_root_id, summary, details,
                    occurrence_count, first_opened_at, last_seen_at, initial_notified_at,
                    last_notified_at, next_notify_at, retry_count, last_delivery_error,
                    snoozed_until, resolved_at, resolved_notified_at, updated_at,
                    fingerprint, auto_quiet_after_initial
             FROM alert_incidents
             ORDER BY CASE status WHEN 'open' THEN 0 ELSE 1 END,
                      CASE severity WHEN 'critical' THEN 0 ELSE 1 END,
                      updated_at DESC
             LIMIT ?1;"
        } else {
            "SELECT incident_key, kind, severity, status, sync_root_id, summary, details,
                    occurrence_count, first_opened_at, last_seen_at, initial_notified_at,
                    last_notified_at, next_notify_at, retry_count, last_delivery_error,
                    snoozed_until, resolved_at, resolved_notified_at, updated_at,
                    fingerprint, auto_quiet_after_initial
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
        let until_str = format_utc(now + Duration::seconds(snooze_secs as i64));
        self.set_alert_incident_snoozed_until(incident_key, &until_str, now)
    }

    /// Acknowledges an open incident until its summary or details change (suppressing daily
    /// repeat emails for accepted static issues while automatically re-alerting on any change).
    pub fn acknowledge_alert_incident_until_changed(
        &self,
        incident_key: &str,
        now: DateTime<Utc>,
    ) -> Result<AlertIncident, DbError> {
        self.set_alert_incident_snoozed_until(
            incident_key,
            crate::alerts::ALERT_SNOOZE_UNTIL_CHANGED,
            now,
        )
    }

    fn set_alert_incident_snoozed_until(
        &self,
        incident_key: &str,
        snoozed_until_value: &str,
        now: DateTime<Utc>,
    ) -> Result<AlertIncident, DbError> {
        let conn = self.lock_conn();
        let now_str = format_utc(now);
        let changed = conn.execute(
            "UPDATE alert_incidents
             SET snoozed_until = ?2,
                 updated_at = ?3
             WHERE incident_key = ?1 AND status = 'open';",
            params![incident_key, snoozed_until_value, now_str],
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
                    snoozed_until, resolved_at, resolved_notified_at, updated_at,
                    fingerprint, auto_quiet_after_initial
             FROM alert_incidents
             WHERE incident_key = ?1;",
            params![incident_key],
            row_to_alert_incident,
        )?
    }

    /// Advances delivery timestamps and schedules the next consolidated reminder ONLY after
    /// transport delivery succeeds. Never auto-snoozes incidents — only explicit user
    /// `alerts ack <KEY> --until-changed` or `--for <duration>` sets `snoozed_until`.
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
                     resolved_notified_at = NULL,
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

    /// One-shot startup migration for open incidents previously auto-quieted (`auto_quiet_after_initial = 1`):
    /// clears `auto_quiet_after_initial = 0`, and when `snoozed_until = 'until_changed'`, clears
    /// `snoozed_until` and schedules `next_notify_at = now + 60s` so unacknowledged errors resume
    /// daily consolidated reminders (while preserving explicit user `--until-changed` acks where
    /// `auto_quiet_after_initial = 0` and preserving explicit timed snoozes).
    pub fn clear_legacy_auto_quiet_incidents(&self, now: DateTime<Utc>) -> Result<usize, DbError> {
        if !self.may_have_open_alert_incidents.may_have() {
            return Ok(0);
        }
        let conn = self.lock_conn();
        let now_str = format_utc(now);
        let resume_due_str = format_utc(now + Duration::seconds(60));
        let changed = conn.execute(
            "UPDATE alert_incidents
             SET auto_quiet_after_initial = 0,
                 snoozed_until = CASE
                     WHEN snoozed_until = ?1 THEN NULL
                     ELSE snoozed_until
                 END,
                 next_notify_at = CASE
                     WHEN snoozed_until = ?1 THEN ?2
                     ELSE next_notify_at
                 END,
                 updated_at = ?3
             WHERE status = 'open' AND auto_quiet_after_initial = 1;",
            params![
                crate::alerts::ALERT_SNOOZE_UNTIL_CHANGED,
                resume_due_str,
                now_str
            ],
        )?;
        if changed > 0 {
            refresh_alert_hint_under_writer_lock(&conn, &self.may_have_open_alert_incidents);
        }
        Ok(changed)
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
                 WHERE incident_key = ?1
                   AND (
                       status = 'open'
                       OR (status = 'resolved' AND initial_notified_at IS NOT NULL AND resolved_notified_at IS NULL)
                   );",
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
                     next_notify_at = NULL,
                     last_delivery_error = NULL,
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

    /// Collects per-root file counts, backed-up byte totals, pending conflicts, rejected upload
    /// counts, and latest activity timestamps using the read-only WAL connection so live uploads
    /// and IPC are never stalled behind report generation.
    pub fn collect_root_report_aggregates(
        &self,
    ) -> Result<HashMap<i64, RootReportAggregate>, DbError> {
        let conn = self.lock_read_conn();
        let mut out: HashMap<i64, RootReportAggregate> = HashMap::new();

        {
            let mut stmt = conn.prepare_cached(
                "SELECT
                    sync_root_id,
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN size > 0 THEN size ELSE 0 END), 0),
                    SUM(CASE WHEN sync_state = 'conflict_pending_user' THEN 1 ELSE 0 END),
                    MAX(last_synced_at),
                    MAX(updated_at)
                 FROM tracked_items
                 WHERE item_type = 'file'
                 GROUP BY sync_root_id;",
            )?;
            let rows = stmt.query_map([], |row| {
                let root_id: i64 = row.get(0)?;
                let files_count: i64 = row.get(1)?;
                let total_bytes: i64 = row.get(2)?;
                let conflicts: i64 = row.get(3)?;
                let last_synced_at: Option<String> = row.get(4)?;
                let last_updated_at: Option<String> = row.get(5)?;
                Ok((
                    root_id,
                    files_count.max(0) as u64,
                    total_bytes.max(0) as u64,
                    conflicts.max(0) as u64,
                    last_synced_at,
                    last_updated_at,
                ))
            })?;
            for row in rows {
                let (
                    root_id,
                    files_count,
                    total_bytes,
                    pending_conflicts,
                    last_synced_at,
                    last_updated_at,
                ) = row?;
                let entry = out.entry(root_id).or_default();
                entry.files_count = files_count;
                entry.total_bytes = total_bytes;
                entry.pending_conflicts = pending_conflicts;
                entry.last_synced_at = last_synced_at;
                entry.last_updated_at = last_updated_at;
            }
        }

        if self.may_have_rejected_uploads.may_have() {
            let mut stmt = conn.prepare_cached(
                "SELECT sync_root_id, COUNT(*)
                 FROM rejected_uploads
                 GROUP BY sync_root_id;",
            )?;
            let rows = stmt.query_map([], |row| {
                let root_id: i64 = row.get(0)?;
                let count: i64 = row.get(1)?;
                Ok((root_id, count.max(0) as u64))
            })?;
            for row in rows {
                let (root_id, count) = row?;
                out.entry(root_id).or_default().rejected_count = count;
            }
        }

        {
            let mut stmt = conn.prepare_cached(
                "SELECT sync_root_id, MAX(created_at)
                 FROM activity_log
                 WHERE sync_root_id IS NOT NULL
                 GROUP BY sync_root_id;",
            )?;
            let rows = stmt.query_map([], |row| {
                let root_id: i64 = row.get(0)?;
                let last_act: Option<String> = row.get(1)?;
                Ok((root_id, last_act))
            })?;
            for row in rows {
                let (root_id, last_act) = row?;
                out.entry(root_id).or_default().last_activity_at = last_act;
            }
        }

        Ok(out)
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

    pub fn list_recent_alert_deliveries(
        &self,
        limit: usize,
    ) -> Result<Vec<AlertDeliveryRecord>, DbError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare(
            "SELECT id, sent_at, kind, transport, recipients, incident_keys, succeeded, error_kind, error_message
             FROM alert_delivery_log
             ORDER BY id DESC
             LIMIT ?1;",
        )?;
        let mut rows = stmt.query([limit as i64])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let keys_json: String = row.get(5)?;
            let incident_keys = serde_json::from_str::<Vec<String>>(&keys_json).unwrap_or_default();
            let succ_int: i64 = row.get(6)?;
            out.push(AlertDeliveryRecord {
                id: row.get(0)?,
                sent_at: row.get(1)?,
                kind: row.get(2)?,
                transport: row.get(3)?,
                recipients: row.get(4)?,
                incident_keys,
                succeeded: succ_int != 0,
                error_kind: row.get(7)?,
                error_message: row.get(8)?,
            });
        }
        Ok(out)
    }

    /// Collects path-free SQLite integrity (`PRAGMA quick_check`), pragma metrics, file sizes,
    /// and bounded table row counts for diagnostics bundles.
    pub fn collect_sqlite_diagnostic_stats(
        &self,
        paths: &AppPaths,
    ) -> Result<SqliteDiagnosticStats, DbError> {
        let conn = self.lock_read_conn();
        let quick_rows: Vec<String> = {
            let mut stmt = conn.prepare("PRAGMA quick_check(10);")?;
            let mut rows = stmt.query([])?;
            let mut lines = Vec::new();
            while let Some(row) = rows.next()? {
                lines.push(row.get::<_, String>(0)?);
            }
            lines
        };
        let quick_check_ok = quick_rows.len() == 1 && quick_rows[0].eq_ignore_ascii_case("ok");
        let quick_check_summary = if quick_rows.is_empty() {
            "empty".to_string()
        } else {
            quick_rows.join("; ")
        };

        let journal_mode: String = conn
            .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
            .unwrap_or_else(|_| "unknown".to_string());
        let auto_vacuum: i64 = conn
            .query_row("PRAGMA auto_vacuum;", [], |r| r.get(0))
            .unwrap_or(0);
        let page_count: i64 = conn
            .query_row("PRAGMA page_count;", [], |r| r.get(0))
            .unwrap_or(0);
        let page_size: i64 = conn
            .query_row("PRAGMA page_size;", [], |r| r.get(0))
            .unwrap_or(0);
        let freelist_count: i64 = conn
            .query_row("PRAGMA freelist_count;", [], |r| r.get(0))
            .unwrap_or(0);

        let mut table_counts = BTreeMap::new();
        for table in [
            "sync_roots",
            "tracked_items",
            "transfer_sessions",
            "exclusion_rules",
            "global_ignore_rules",
            "global_ignore_presets",
            "activity_log",
            "rejected_uploads",
            "alert_incidents",
            "alert_delivery_log",
            "pinned_items",
            "dirty_staging_files",
            "pending_operations",
            "split_backups",
        ] {
            let sql = format!("SELECT COUNT(*) FROM {table};");
            if let Ok(cnt) = conn.query_row(&sql, [], |r| r.get::<_, i64>(0)) {
                table_counts.insert(table.to_string(), cnt);
            }
        }
        drop(conn);

        let db_path = paths.db_path();
        let db_file_bytes = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
        let wal_path = std::path::PathBuf::from(format!("{}-wal", db_path.display()));
        let shm_path = std::path::PathBuf::from(format!("{}-shm", db_path.display()));
        let wal_file_bytes = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        let shm_file_bytes = std::fs::metadata(&shm_path).map(|m| m.len()).unwrap_or(0);

        Ok(SqliteDiagnosticStats {
            quick_check_ok,
            quick_check_summary,
            journal_mode,
            auto_vacuum,
            page_count,
            page_size,
            freelist_count,
            db_file_bytes,
            wal_file_bytes,
            shm_file_bytes,
            table_counts,
        })
    }

    /// Queries a unified, searchable, newest-first history across bounded `activity_log`,
    /// `rejected_uploads`, and open `alert_incidents` strictly on the WAL read connection.
    pub fn query_activity_history(
        &self,
        filter: ActivityHistoryFilter,
        search: Option<&str>,
        limit: usize,
    ) -> Result<ActivityHistorySnapshotDto, DbError> {
        let effective_limit = limit.clamp(1, 1000);
        let search_trimmed = search.unwrap_or("").trim().to_string();
        let needle_lower = search_trimmed.to_ascii_lowercase();

        let roots = self.list_sync_roots()?;
        let root_names: HashMap<i64, String> =
            roots.iter().map(|r| (r.id, r.name.clone())).collect();

        let activity_entries = self.recent_activity(1000)?;
        let rejected_uploads = self.list_recent_rejected_uploads(500)?;
        let open_incidents = self.list_alert_incidents(false, 200)?;

        let mut merged: Vec<ActivityHistoryItemDto> = Vec::with_capacity(
            activity_entries.len() + rejected_uploads.len() + open_incidents.len(),
        );
        let mut retry_seen: HashSet<(i64, String)> = HashSet::new();
        let mut retryable_targets: Vec<RetryableItemTarget> = Vec::new();

        for r in &rejected_uploads {
            let is_permanent_skip = r.is_non_retryable_permanent_skip();
            if !is_permanent_skip {
                let key = (r.sync_root_id, r.rel_path.clone());
                if retry_seen.insert(key) {
                    retryable_targets.push(RetryableItemTarget {
                        sync_root_id: r.sync_root_id,
                        rel_path: r.rel_path.clone(),
                    });
                }
            }
            merged.push(ActivityHistoryItemDto {
                source: ActivityHistorySource::RejectedUpload,
                source_id: format!("rejected:{}", r.id),
                timestamp: r.updated_at.clone(),
                level: if is_permanent_skip {
                    ActivityLevel::Warn
                } else {
                    ActivityLevel::Error
                },
                category: format!("rejected:{}", r.reason.as_str()),
                filter_bucket: if is_permanent_skip {
                    ActivityHistoryFilter::Skipped
                } else {
                    ActivityHistoryFilter::Errors
                },
                sync_root_id: Some(r.sync_root_id),
                root_name: root_names.get(&r.sync_root_id).cloned(),
                rel_path: Some(r.rel_path.clone()),
                message: format!("[{}] {}", r.display_short_label(), r.message),
                retryable: !is_permanent_skip,
            });
        }

        // Also include failed OnlineOnly dirty staging files as retryable targets.
        for root in &roots {
            if let Ok(dirty_files) = self.list_dirty_staging_for_root(root.id) {
                for df in dirty_files {
                    if df.last_error.is_some()
                        || df.dirty_state == super::DirtyStagingState::Rejected
                    {
                        let key = (root.id, df.rel_path.clone());
                        if retry_seen.insert(key) {
                            retryable_targets.push(RetryableItemTarget {
                                sync_root_id: root.id,
                                rel_path: df.rel_path.clone(),
                            });
                        }
                    }
                }
            }
        }

        for inc in &open_incidents {
            let level = match inc.severity {
                AlertIncidentSeverity::Critical => ActivityLevel::Error,
                AlertIncidentSeverity::Warning => ActivityLevel::Warn,
            };
            merged.push(ActivityHistoryItemDto {
                source: ActivityHistorySource::AlertIncident,
                source_id: format!("incident:{}", inc.incident_key),
                timestamp: inc.last_seen_at.clone(),
                level,
                category: format!("alert:{}", inc.kind.as_str()),
                filter_bucket: ActivityHistoryFilter::Errors,
                sync_root_id: inc.sync_root_id,
                root_name: inc.sync_root_id.and_then(|id| root_names.get(&id).cloned()),
                rel_path: None,
                message: if inc.details.is_empty() {
                    inc.summary.clone()
                } else {
                    format!("{} ({})", inc.summary, inc.details)
                },
                retryable: false,
            });
        }

        for entry in activity_entries {
            let bucket = classify_activity_entry_bucket(&entry);
            let retryable = (entry.category == "upload_rejected"
                || entry.category == "upload_skipped_local")
                && entry.sync_root_id.is_some()
                && entry.rel_path.is_some();
            if retryable {
                if let (Some(rid), Some(ref rp)) = (entry.sync_root_id, &entry.rel_path) {
                    if retry_seen.insert((rid, rp.clone())) {
                        retryable_targets.push(RetryableItemTarget {
                            sync_root_id: rid,
                            rel_path: rp.clone(),
                        });
                    }
                }
            }
            let root_name = entry
                .sync_root_id
                .and_then(|id| root_names.get(&id).cloned());
            merged.push(ActivityHistoryItemDto {
                source: ActivityHistorySource::ActivityLog,
                source_id: format!("activity:{}", entry.id),
                timestamp: entry.created_at,
                level: entry.level,
                category: entry.category,
                filter_bucket: bucket,
                sync_root_id: entry.sync_root_id,
                root_name,
                rel_path: entry.rel_path,
                message: entry.message,
                retryable,
            });
        }

        // Sort newest-first by ISO-8601 UTC timestamp, breaking ties with rejected/incidents first.
        merged.sort_by(|a, b| {
            b.timestamp
                .cmp(&a.timestamp)
                .then_with(|| b.source_id.cmp(&a.source_id))
        });

        let mut counts_all = 0usize;
        let mut counts_uploads = 0usize;
        let mut counts_downloads = 0usize;
        let mut counts_errors = 0usize;
        let mut counts_skipped = 0usize;
        let mut filtered: Vec<ActivityHistoryItemDto> = Vec::new();

        for item in merged {
            if !matches_activity_search(&item, &needle_lower) {
                continue;
            }
            counts_all += 1;
            if matches_activity_filter(&item, ActivityHistoryFilter::Uploads) {
                counts_uploads += 1;
            }
            if matches_activity_filter(&item, ActivityHistoryFilter::Downloads) {
                counts_downloads += 1;
            }
            if matches_activity_filter(&item, ActivityHistoryFilter::Errors) {
                counts_errors += 1;
            }
            if matches_activity_filter(&item, ActivityHistoryFilter::Skipped) {
                counts_skipped += 1;
            }
            if matches_activity_filter(&item, filter) {
                filtered.push(item);
            }
        }

        let total_matching = filtered.len();
        filtered.truncate(effective_limit);

        Ok(ActivityHistorySnapshotDto {
            filter,
            search: search_trimmed,
            total_matching,
            counts_all,
            counts_uploads,
            counts_downloads,
            counts_errors,
            counts_skipped,
            retryable_failed_count: retryable_targets.len(),
            retryable_targets,
            items: filtered,
        })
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
    let token = hint.begin_read();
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
        hint.clear_if_unchanged(token);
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
            fingerprint: row.get(19)?,
            auto_quiet_after_initial: row.get::<_, i64>(20).unwrap_or(0) != 0,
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
