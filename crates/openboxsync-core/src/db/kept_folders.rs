//! Folders that were deleted on Box and stay on this computer, because they hold things Box never
//! had (ignored files, another drive). Without this record they look like new folders, and the next
//! sync would create them on Box again.

use super::{format_utc, DbError, StateStore, TableHint};
use chrono::Utc;
use rusqlite::params;

impl StateStore {
    pub fn note_kept_folder(&self, sync_root_id: i64, rel_path: &str) -> Result<(), DbError> {
        let conn = self.lock_conn();
        let _hint = self.hint(TableHint::KeptFolders).begin_write_guard();
        conn.prepare_cached(
            "INSERT OR REPLACE INTO kept_folders (sync_root_id, rel_path, kept_at)
             VALUES (?1, ?2, ?3);",
        )?
        .execute(params![sync_root_id, rel_path, format_utc(Utc::now())])?;
        Ok(())
    }

    pub fn list_kept_folders(&self, sync_root_id: i64) -> Result<Vec<String>, DbError> {
        if !self.may_have(TableHint::KeptFolders) {
            return Ok(Vec::new());
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT rel_path FROM kept_folders WHERE sync_root_id = ?1 ORDER BY rel_path;",
        )?;
        let rows = stmt.query_map([sync_root_id], |row| row.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn forget_kept_folder(&self, sync_root_id: i64, rel_path: &str) -> Result<(), DbError> {
        if !self.may_have(TableHint::KeptFolders) {
            return Ok(());
        }
        let conn = self.lock_conn();
        let deleted = conn
            .prepare_cached("DELETE FROM kept_folders WHERE sync_root_id = ?1 AND rel_path = ?2;")?
            .execute(params![sync_root_id, rel_path])?;
        if deleted > 0 {
            self.refresh_hint_under_writer_lock(&conn, TableHint::KeptFolders);
        }
        Ok(())
    }
}
