use super::TableHint;
use super::{format_utc, DbError, StateStore};
use chrono::Utc;
use rusqlite::{params, OptionalExtension, Row};
use serde::{Deserialize, Serialize};

/// Persistent sparse metadata for a `BackupUploadOnly` file whose content was transparently
/// wrapped (currently standard `gzip`) to work around a Box edge security filter (`403` HTML)
/// false positive while preserving exact SQLite-free restore fidelity via `.openboxsync-namemap.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedBackupRecord {
    pub box_id: String,
    pub sync_root_id: i64,
    pub content_encoding: String,
    pub original_size: u64,
    pub original_sha256: String,
    pub original_sha1: Option<String>,
    pub updated_at: String,
}

/// Input payload for creating or updating a [`WrappedBackupRecord`].
#[derive(Debug, Clone)]
pub struct UpsertWrappedBackup<'a> {
    pub box_id: &'a str,
    pub sync_root_id: i64,
    pub content_encoding: &'a str,
    pub original_size: u64,
    pub original_sha256: &'a str,
    pub original_sha1: Option<&'a str>,
}

fn row_to_wrapped_backup(row: &Row<'_>) -> rusqlite::Result<WrappedBackupRecord> {
    let raw_size: i64 = row.get(3)?;
    Ok(WrappedBackupRecord {
        box_id: row.get(0)?,
        sync_root_id: row.get(1)?,
        content_encoding: row.get(2)?,
        original_size: raw_size.max(0) as u64,
        original_sha256: row.get(4)?,
        original_sha1: row.get(5)?,
        updated_at: row.get(6)?,
    })
}

impl StateStore {
    /// Returns `true` when `sync_root_id` currently tracks `>= 1` content-wrapped backup item.
    /// `O(1)` lock-free fast path returning `false` with zero SQLite queries on normal roots.
    pub fn has_wrapped_backups_for_root(&self, sync_root_id: i64) -> Result<bool, DbError> {
        if !self.may_have(TableHint::WrappedBackups) {
            return Ok(false);
        }
        let token = self.hint(TableHint::WrappedBackups).begin_read();
        let conn = self.lock_read_conn();
        let exists_for_root: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM wrapped_backup_items WHERE sync_root_id = ?1 LIMIT 1);",
            [sync_root_id],
            |r| r.get(0),
        )?;
        if !exists_for_root {
            let any_global: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM wrapped_backup_items LIMIT 1);",
                [],
                |r| r.get(0),
            )?;
            if !any_global {
                self.hint(TableHint::WrappedBackups)
                    .clear_if_unchanged(token);
            }
        }
        Ok(exists_for_root)
    }

    /// Inserts or updates a sparse `wrapped_backup_items` metadata row.
    /// Caller must ensure the parent `tracked_items(box_id)` row already exists (FK enforced).
    pub fn upsert_wrapped_backup(&self, input: &UpsertWrappedBackup<'_>) -> Result<(), DbError> {
        let now = format_utc(Utc::now());
        let conn = self.lock_conn();
        let _hint_guard = self.hint(TableHint::WrappedBackups).begin_write_guard();
        conn.execute(
            "INSERT INTO wrapped_backup_items (
                box_id, sync_root_id, content_encoding, original_size,
                original_sha256, original_sha1, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(box_id) DO UPDATE SET
                sync_root_id = excluded.sync_root_id,
                content_encoding = excluded.content_encoding,
                original_size = excluded.original_size,
                original_sha256 = excluded.original_sha256,
                original_sha1 = excluded.original_sha1,
                updated_at = excluded.updated_at;",
            params![
                input.box_id,
                input.sync_root_id,
                input.content_encoding,
                input.original_size as i64,
                input.original_sha256,
                input.original_sha1,
                now,
            ],
        )?;
        Ok(())
    }

    /// Looks up a sparse content-wrapped backup metadata record by `box_id`.
    /// `O(1)` lock-free no-op when no wrapped backups exist anywhere in SQLite.
    pub fn get_wrapped_backup_by_box_id(
        &self,
        box_id: &str,
    ) -> Result<Option<WrappedBackupRecord>, DbError> {
        if !self.may_have(TableHint::WrappedBackups) {
            return Ok(None);
        }
        let conn = self.lock_read_conn();
        let rec = conn
            .query_row(
                "SELECT box_id, sync_root_id, content_encoding, original_size,
                        original_sha256, original_sha1, updated_at
                 FROM wrapped_backup_items
                 WHERE box_id = ?1;",
                [box_id],
                row_to_wrapped_backup,
            )
            .optional()?;
        Ok(rec)
    }

    /// Batch-loads all `wrapped_backup_items` for direct children of `(sync_root_id, parent_box_id)`,
    /// avoiding N+1 lookups while building `.openboxsync-namemap.json`.
    pub fn list_wrapped_backups_in_parent(
        &self,
        sync_root_id: i64,
        parent_box_id: &str,
    ) -> Result<std::collections::HashMap<String, WrappedBackupRecord>, DbError> {
        if !self.may_have(TableHint::WrappedBackups) {
            return Ok(std::collections::HashMap::new());
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT w.box_id, w.sync_root_id, w.content_encoding, w.original_size,
                    w.original_sha256, w.original_sha1, w.updated_at
             FROM wrapped_backup_items w
             INNER JOIN tracked_items t ON t.box_id = w.box_id
             WHERE t.sync_root_id = ?1
               AND t.parent_box_id = ?2
               AND t.remote_name IS NOT NULL;",
        )?;
        let mut rows = stmt.query(params![sync_root_id, parent_box_id])?;
        let mut out = std::collections::HashMap::new();
        while let Some(row) = rows.next()? {
            let rec = row_to_wrapped_backup(row)?;
            out.insert(rec.box_id.clone(), rec);
        }
        Ok(out)
    }

    /// Deletes a single wrapped backup metadata row by `box_id` if present.
    pub fn delete_wrapped_backup_by_box_id(&self, box_id: &str) -> Result<bool, DbError> {
        if !self.may_have(TableHint::WrappedBackups) {
            return Ok(false);
        }
        let conn = self.lock_conn();
        let changed = conn.execute(
            "DELETE FROM wrapped_backup_items WHERE box_id = ?1;",
            [box_id],
        )?;
        if changed > 0 {
            self.refresh_wrapped_backups_hint_under_writer_lock(&conn);
        }
        Ok(changed > 0)
    }

    pub(super) fn refresh_wrapped_backups_hint_under_writer_lock(
        &self,
        conn: &rusqlite::Connection,
    ) {
        let token = self.hint(TableHint::WrappedBackups).begin_read();
        let any_left: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM wrapped_backup_items LIMIT 1);",
                [],
                |r| r.get(0),
            )
            .unwrap_or(true);
        if !any_left {
            self.hint(TableHint::WrappedBackups)
                .clear_if_unchanged(token);
        }
    }
}
