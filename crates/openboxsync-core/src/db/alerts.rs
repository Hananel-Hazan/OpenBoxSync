use super::tracked::rel_path_prefix_bounds;
use super::{format_utc, ActivityLevel, DbError, ItemType, StateStore, UploadRejectionReason};
use chrono::Utc;
use rusqlite::params;
use serde::{Deserialize, Serialize};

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
