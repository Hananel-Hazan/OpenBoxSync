use super::crash_journal::confirm_transfers_conn;
use super::tracked::rel_path_prefix_bounds;
use super::{format_utc, DbError, ItemType, StateStore, TableHint, UploadRejectionReason};
use crate::ignore::IgnoreFilter;
use chrono::Utc;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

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

impl StateStore {
    // --- rejected_uploads ---

    pub fn upsert_rejected_upload(
        &self,
        entry: &NewRejectedUpload,
    ) -> Result<RejectedUpload, DbError> {
        let mut conn = self.lock_conn();
        let _hint = self.hint(TableHint::RejectedUploads).begin_write_guard();
        let now = format_utc(Utc::now());
        let signature =
            format_rejection_signature(entry.item_type, entry.size, entry.mtime_ns, entry.reason);
        let tx = conn.transaction()?;
        tx.execute(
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
        let may_unconfirmed = self.may_have(TableHint::UnconfirmedTransfers);
        let confirmed =
            confirm_transfers_conn(&tx, entry.sync_root_id, &entry.rel_path, may_unconfirmed)?;
        tx.commit()?;
        if confirmed > 0 {
            self.refresh_hint_under_writer_lock(&conn, TableHint::UnconfirmedTransfers);
        }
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
        let _hint = self.hint(TableHint::RejectedUploads).begin_write_guard();
        let tx = conn.transaction()?;
        let may_unconfirmed = self.may_have(TableHint::UnconfirmedTransfers);
        let mut confirmed = 0usize;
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
                confirmed += confirm_transfers_conn(
                    &tx,
                    entry.sync_root_id,
                    &entry.rel_path,
                    may_unconfirmed,
                )?;
            }
        }
        tx.commit()?;
        if confirmed > 0 {
            self.refresh_hint_under_writer_lock(&conn, TableHint::UnconfirmedTransfers);
        }
        Ok(())
    }

    /// Deletes a batch of `rejected_uploads` for `sync_root_id` inside a single SQLite transaction.
    pub fn bulk_delete_rejected_uploads(
        &self,
        sync_root_id: i64,
        rel_paths: &[String],
    ) -> Result<usize, DbError> {
        if rel_paths.is_empty() || !self.may_have(TableHint::RejectedUploads) {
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
        if !self.may_have(TableHint::RejectedUploads) {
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
        if !self.may_have(TableHint::RejectedUploads) {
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
        if !self.may_have(TableHint::RejectedUploads) {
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
        if !self.may_have(TableHint::RejectedUploads) {
            return Ok(Vec::new());
        }
        let token = self.hint(TableHint::RejectedUploads).begin_read();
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
            self.hint(TableHint::RejectedUploads)
                .clear_if_unchanged(token);
        }
        Ok(out)
    }

    pub fn list_recent_rejected_uploads(
        &self,
        limit: usize,
    ) -> Result<Vec<RejectedUpload>, DbError> {
        if limit == 0 || !self.may_have(TableHint::RejectedUploads) {
            return Ok(Vec::new());
        }
        let token = self.hint(TableHint::RejectedUploads).begin_read();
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
            self.hint(TableHint::RejectedUploads)
                .clear_if_unchanged(token);
        }
        Ok(out)
    }

    pub fn count_rejected_uploads(&self) -> Result<i64, DbError> {
        if !self.may_have(TableHint::RejectedUploads) {
            return Ok(0);
        }
        let token = self.hint(TableHint::RejectedUploads).begin_read();
        let conn = self.lock_read_conn();
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM rejected_uploads;", [], |r| r.get(0))?;
        if n == 0 {
            self.hint(TableHint::RejectedUploads)
                .clear_if_unchanged(token);
        }
        Ok(n)
    }

    /// Returns path-free counts of `rejected_uploads` grouped by `reason` (e.g. `invalid_name`,
    /// `file_size_limit`, `case_collision`) for sanitized status & diagnostics displays.
    pub fn count_rejected_uploads_by_reason(
        &self,
    ) -> Result<std::collections::BTreeMap<String, usize>, DbError> {
        if !self.may_have(TableHint::RejectedUploads) {
            return Ok(std::collections::BTreeMap::new());
        }
        let token = self.hint(TableHint::RejectedUploads).begin_read();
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
            self.hint(TableHint::RejectedUploads)
                .clear_if_unchanged(token);
        }
        Ok(out)
    }

    /// Returns `true` if `sync_root_id` has at least one row in `rejected_uploads` (`O(1)` indexed probe).
    pub fn has_rejected_uploads_for_root(&self, sync_root_id: i64) -> Result<bool, DbError> {
        if !self.may_have(TableHint::RejectedUploads) {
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
        if !self.may_have(TableHint::RejectedUploads) {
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
        if !self.may_have(TableHint::RejectedUploads) {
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

    /// Whether Box refused uploads because the account was full or the file too large for it.
    pub fn has_refusals_by_account_limits(&self) -> Result<bool, DbError> {
        if !self.may_have(TableHint::RejectedUploads) {
            return Ok(false);
        }
        Ok(self.lock_read_conn().query_row(
            "SELECT EXISTS(SELECT 1 FROM rejected_uploads
             WHERE reason IN ('storage_quota_exceeded', 'file_size_limit_exceeded'));",
            [],
            |r| r.get(0),
        )?)
    }

    /// Forgets the refusals that no longer hold with the present limits of the account, smallest
    /// files first, and returns what can be sent now by sync root. Unsent online-only edits among
    /// them are queued again.
    pub fn take_refusals_that_fit(
        &self,
        limits: &crate::box_api::BoxUserAccountLimits,
    ) -> Result<Vec<(i64, Vec<String>)>, DbError> {
        if !self.may_have(TableHint::RejectedUploads) {
            return Ok(Vec::new());
        }
        let mut free = match (limits.space_amount_bytes, limits.space_used_bytes) {
            (Some(amount), Some(used)) => amount.saturating_sub(used),
            _ => u64::MAX,
        };
        let largest = limits.max_upload_size_bytes.unwrap_or(u64::MAX);
        let now = format_utc(Utc::now());
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        let mut taken: BTreeMap<i64, Vec<String>> = BTreeMap::new();
        let mut requeued_dirty = 0usize;
        {
            let mut refused = tx.prepare(
                "SELECT r.id, r.sync_root_id, r.rel_path, r.size
                 FROM rejected_uploads r
                 INNER JOIN sync_roots s ON s.id = r.sync_root_id AND s.enabled = 1
                 WHERE r.reason IN ('storage_quota_exceeded', 'file_size_limit_exceeded')
                 ORDER BY r.size, r.id;",
            )?;
            let mut forget = tx.prepare("DELETE FROM rejected_uploads WHERE id = ?1;")?;
            let mut queue_edit = tx.prepare(
                "UPDATE dirty_staging_files
                 SET dirty_state = 'pending_upload',
                     rejection_reason = NULL,
                     last_error = NULL,
                     updated_at = ?3
                 WHERE sync_root_id = ?1 AND rel_path = ?2 AND dirty_state = 'rejected';",
            )?;
            let mut rows = refused.query([])?;
            while let Some(row) = rows.next()? {
                let (id, root_id): (i64, i64) = (row.get(0)?, row.get(1)?);
                let rel_path: String = row.get(2)?;
                let size = row.get::<_, i64>(3)?.max(0) as u64;
                if size > largest || size >= free {
                    break;
                }
                free -= size;
                forget.execute([id])?;
                requeued_dirty += queue_edit.execute(params![root_id, rel_path, &now])?;
                taken.entry(root_id).or_default().push(rel_path);
            }
        }
        let _dirty_hint =
            (requeued_dirty > 0).then(|| self.hint(TableHint::DirtyStaging).begin_write_guard());
        tx.commit()?;
        if !taken.is_empty() {
            self.refresh_rejected_uploads_hint_under_writer_lock(&conn);
        }
        Ok(taken.into_iter().collect())
    }

    /// Deletes all `rejected_uploads` rows for `sync_root_id` matching `reason`, returning the
    /// cleared `rel_path` list (for selective backup-checkpoint invalidation).
    pub fn delete_rejected_uploads_by_reason(
        &self,
        sync_root_id: i64,
        reason: UploadRejectionReason,
    ) -> Result<Vec<String>, DbError> {
        if !self.may_have(TableHint::RejectedUploads) {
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
        if !self.may_have(TableHint::RejectedUploads) {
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
        if !self.may_have(TableHint::RejectedUploads) {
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
        let token = self.hint(TableHint::RejectedUploads).begin_read();
        let any_left: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM rejected_uploads LIMIT 1);",
                [],
                |r| r.get(0),
            )
            .unwrap_or(true);
        if !any_left {
            self.hint(TableHint::RejectedUploads)
                .clear_if_unchanged(token);
        }
    }

    /// Fast startup sweep that cleans legacy pre-v0.6.3 raw-HTML `403 Forbidden` Box WAF error
    /// messages stored in `rejected_uploads` into the clean [`crate::box_api::BOX_EDGE_WAF_BLOCKED_MESSAGE`]
    /// wording without altering `signature`, `size`, `mtime_ns`, or `created_at`.
    /// `O(1)` no-op when `rejected_uploads` is empty.
    pub fn sanitize_legacy_html_rejected_uploads(&self) -> Result<usize, DbError> {
        if !self.may_have(TableHint::RejectedUploads) || self.count_rejected_uploads()? == 0 {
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

    pub(super) fn collect_ignored_rejected_uploads_for_prefix(
        &self,
        sync_root_id: i64,
        root_dir: &Path,
        rel_path_prefix: Option<&str>,
        base_ignore: &IgnoreFilter,
        sub_ignores_by_dir: &HashMap<String, IgnoreFilter>,
    ) -> Result<Vec<String>, DbError> {
        let rejected = match rel_path_prefix {
            Some(pfx) => self.list_rejected_uploads_by_prefix(sync_root_id, pfx)?,
            None => self.list_rejected_uploads_for_root(sync_root_id)?,
        };
        let mut stale = Vec::new();
        for rej in rejected {
            let active_filter = if sub_ignores_by_dir.is_empty() {
                base_ignore
            } else {
                let mut cur = rej.rel_path.as_str();
                let mut found: Option<&IgnoreFilter> = None;
                while let Some((anc, _)) = cur.rsplit_once('/') {
                    if let Some(f) = sub_ignores_by_dir.get(anc) {
                        found = Some(f);
                        break;
                    }
                    cur = anc;
                }
                found.unwrap_or(base_ignore)
            };
            if active_filter.should_ignore_local_with_disk_root(
                root_dir,
                &rej.rel_path,
                rej.item_type == ItemType::Folder,
            ) {
                stale.push(rej.rel_path);
            }
        }
        Ok(stale)
    }

    pub(super) fn delete_ignored_rejected_uploads_for_prefix(
        &self,
        sync_root_id: i64,
        root_dir: &Path,
        rel_path_prefix: Option<&str>,
        base_ignore: &IgnoreFilter,
        sub_ignores_by_dir: &HashMap<String, IgnoreFilter>,
    ) -> Result<usize, DbError> {
        let stale = self.collect_ignored_rejected_uploads_for_prefix(
            sync_root_id,
            root_dir,
            rel_path_prefix,
            base_ignore,
            sub_ignores_by_dir,
        )?;
        self.bulk_delete_rejected_uploads(sync_root_id, &stale)
    }

    /// Fast startup sweep across all configured roots that removes any stale `rejected_uploads`
    /// rows newly matched by active ignore presets/rules (for example after upgrading to a newer
    /// preset generation). `O(1)` no-op when `rejected_uploads` is empty.
    pub fn prune_ignored_rejected_uploads_all_roots(&self) -> Result<usize, DbError> {
        if self.count_rejected_uploads()? == 0 {
            return Ok(0);
        }
        let roots = self.list_sync_roots()?;
        let empty_subs = HashMap::new();
        let mut total_deleted = 0usize;
        for root in &roots {
            if !self.has_rejected_uploads_for_root(root.id)? {
                continue;
            }
            let root_dir = crate::startup::effective_sync_root_path(root);
            let base_ignore = self.load_root_ignore_filter(root.id, root_dir)?;
            total_deleted += self.delete_ignored_rejected_uploads_for_prefix(
                root.id,
                root_dir,
                None,
                &base_ignore,
                &empty_subs,
            )?;
        }
        Ok(total_deleted)
    }

    /// Loads direct rejected **files** inside `dir_rel` whose names lie in the keyset window
    /// `(after, up_to]` using cached range queries on `sqlite_autoindex_rejected_uploads_1(sync_root_id, rel_path)`.
    /// Avoids scanning the entire prefix or nested subdirectories on every flat-directory window.
    pub fn list_direct_rejected_files_in_name_range(
        &self,
        sync_root_id: i64,
        dir_rel: &str,
        after: Option<&str>,
        up_to: Option<&str>,
    ) -> Result<Vec<RejectedUpload>, DbError> {
        if !self.may_have(TableHint::RejectedUploads) {
            return Ok(Vec::new());
        }
        let trimmed = dir_rel.trim_matches('/');
        let conn = self.lock_read_conn();
        let mut out = Vec::new();
        let mut drain = |rows: &mut rusqlite::Rows<'_>| -> Result<(), DbError> {
            while let Some(row) = rows.next()? {
                let item_type_s: String = row.get(3)?;
                let reason_s: String = row.get(6)?;
                out.push(RejectedUpload {
                    id: row.get(0)?,
                    sync_root_id: row.get(1)?,
                    rel_path: row.get(2)?,
                    item_type: ItemType::parse(&item_type_s)?,
                    size: row.get(4)?,
                    mtime_ns: row.get(5)?,
                    reason: UploadRejectionReason::parse(&reason_s)?,
                    signature: row.get(7)?,
                    message: row.get(8)?,
                    created_at: row.get(9)?,
                    updated_at: row.get(10)?,
                });
            }
            Ok(())
        };

        if let Some((_, lower, upper)) = rel_path_prefix_bounds(trimmed) {
            let char_start = (trimmed.chars().count() as i64) + 2;
            match (after, up_to) {
                (None, None) => {
                    let mut stmt = conn.prepare_cached(
                        "SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                                signature, message, created_at, updated_at
                         FROM rejected_uploads
                         WHERE sync_root_id = ?1 AND item_type = 'file'
                           AND rel_path >= ?2 AND rel_path < ?3
                           AND instr(substr(rel_path, ?4), '/') = 0
                         ORDER BY rel_path ASC;",
                    )?;
                    let mut rows = stmt.query(params![sync_root_id, lower, upper, char_start])?;
                    drain(&mut rows)?;
                }
                (Some(lo), None) => {
                    let lo_rel = format!("{trimmed}/{lo}");
                    let mut stmt = conn.prepare_cached(
                        "SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                                signature, message, created_at, updated_at
                         FROM rejected_uploads
                         WHERE sync_root_id = ?1 AND item_type = 'file'
                           AND rel_path > ?2 AND rel_path < ?3
                           AND instr(substr(rel_path, ?4), '/') = 0
                         ORDER BY rel_path ASC;",
                    )?;
                    let mut rows = stmt.query(params![sync_root_id, lo_rel, upper, char_start])?;
                    drain(&mut rows)?;
                }
                (None, Some(hi)) => {
                    let hi_rel = format!("{trimmed}/{hi}");
                    let mut stmt = conn.prepare_cached(
                        "SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                                signature, message, created_at, updated_at
                         FROM rejected_uploads
                         WHERE sync_root_id = ?1 AND item_type = 'file'
                           AND rel_path >= ?2 AND rel_path <= ?3
                           AND instr(substr(rel_path, ?4), '/') = 0
                         ORDER BY rel_path ASC;",
                    )?;
                    let mut rows = stmt.query(params![sync_root_id, lower, hi_rel, char_start])?;
                    drain(&mut rows)?;
                }
                (Some(lo), Some(hi)) => {
                    let lo_rel = format!("{trimmed}/{lo}");
                    let hi_rel = format!("{trimmed}/{hi}");
                    let mut stmt = conn.prepare_cached(
                        "SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                                signature, message, created_at, updated_at
                         FROM rejected_uploads
                         WHERE sync_root_id = ?1 AND item_type = 'file'
                           AND rel_path > ?2 AND rel_path <= ?3
                           AND instr(substr(rel_path, ?4), '/') = 0
                         ORDER BY rel_path ASC;",
                    )?;
                    let mut rows = stmt.query(params![sync_root_id, lo_rel, hi_rel, char_start])?;
                    drain(&mut rows)?;
                }
            }
        } else {
            match (after, up_to) {
                (None, None) => {
                    let mut stmt = conn.prepare_cached(
                        "SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                                signature, message, created_at, updated_at
                         FROM rejected_uploads
                         WHERE sync_root_id = ?1 AND item_type = 'file'
                           AND instr(rel_path, '/') = 0
                         ORDER BY rel_path ASC;",
                    )?;
                    let mut rows = stmt.query([sync_root_id])?;
                    drain(&mut rows)?;
                }
                (Some(lo), None) => {
                    let mut stmt = conn.prepare_cached(
                        "SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                                signature, message, created_at, updated_at
                         FROM rejected_uploads
                         WHERE sync_root_id = ?1 AND item_type = 'file'
                           AND rel_path > ?2
                           AND instr(rel_path, '/') = 0
                         ORDER BY rel_path ASC;",
                    )?;
                    let mut rows = stmt.query(params![sync_root_id, lo])?;
                    drain(&mut rows)?;
                }
                (None, Some(hi)) => {
                    let mut stmt = conn.prepare_cached(
                        "SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                                signature, message, created_at, updated_at
                         FROM rejected_uploads
                         WHERE sync_root_id = ?1 AND item_type = 'file'
                           AND rel_path <= ?2
                           AND instr(rel_path, '/') = 0
                         ORDER BY rel_path ASC;",
                    )?;
                    let mut rows = stmt.query(params![sync_root_id, hi])?;
                    drain(&mut rows)?;
                }
                (Some(lo), Some(hi)) => {
                    let mut stmt = conn.prepare_cached(
                        "SELECT id, sync_root_id, rel_path, item_type, size, mtime_ns, reason,
                                signature, message, created_at, updated_at
                         FROM rejected_uploads
                         WHERE sync_root_id = ?1 AND item_type = 'file'
                           AND rel_path > ?2 AND rel_path <= ?3
                           AND instr(rel_path, '/') = 0
                         ORDER BY rel_path ASC;",
                    )?;
                    let mut rows = stmt.query(params![sync_root_id, lo, hi])?;
                    drain(&mut rows)?;
                }
            }
        }
        Ok(out)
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
