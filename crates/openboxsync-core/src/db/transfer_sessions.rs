use super::tracked::rel_path_prefix_bounds;
use super::{DbError, StateStore, TableHint, TransferDirection};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferSession {
    pub session_id: String,
    pub sync_root_id: i64,
    pub box_item_id: Option<String>,
    pub rel_path: String,
    pub direction: TransferDirection,
    pub local_temp_path: Option<String>,
    pub total_size: i64,
    pub part_size: i64,
    pub completed_parts_json: String,
    pub etag: Option<String>,
    pub expires_at: String,
    pub created_at: String,
    pub updated_at: String,
}

impl StateStore {
    // --- transfer_sessions ---

    pub fn upsert_transfer_session(&self, session: &TransferSession) -> Result<(), DbError> {
        let conn = self.lock_conn();
        let _hint = self.hint(TableHint::TransferSessions).begin_write_guard();
        conn.execute(
            "INSERT INTO transfer_sessions (
                session_id, sync_root_id, box_item_id, rel_path, direction,
                local_temp_path, total_size, part_size, completed_parts_json,
                etag, expires_at, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(session_id) DO UPDATE SET
                sync_root_id = excluded.sync_root_id,
                box_item_id = excluded.box_item_id,
                rel_path = excluded.rel_path,
                direction = excluded.direction,
                local_temp_path = excluded.local_temp_path,
                total_size = excluded.total_size,
                part_size = excluded.part_size,
                completed_parts_json = excluded.completed_parts_json,
                etag = excluded.etag,
                expires_at = excluded.expires_at,
                updated_at = excluded.updated_at;",
            params![
                session.session_id,
                session.sync_root_id,
                session.box_item_id,
                session.rel_path,
                session.direction.as_str(),
                session.local_temp_path,
                session.total_size,
                session.part_size,
                session.completed_parts_json,
                session.etag,
                session.expires_at,
                session.created_at,
                session.updated_at,
            ],
        )?;
        Ok(())
    }

    /// Lists `local_temp_path` entries for transfer sessions that are NOT expired as of `now`.
    pub fn list_active_temp_paths(&self, now: DateTime<Utc>) -> Result<Vec<String>, DbError> {
        if !self.may_have(TableHint::TransferSessions) {
            return Ok(Vec::new());
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare(
            "SELECT local_temp_path, expires_at
             FROM transfer_sessions
             WHERE local_temp_path IS NOT NULL;",
        )?;
        let mut rows = stmt.query([])?;
        let mut paths = Vec::new();
        while let Some(row) = rows.next()? {
            let temp_path: String = row.get(0)?;
            let expires_raw: String = row.get(1)?;
            let is_active = DateTime::parse_from_rfc3339(&expires_raw)
                .map(|dt| dt.with_timezone(&Utc) > now)
                .unwrap_or(false);
            if is_active {
                paths.push(temp_path);
            }
        }
        Ok(paths)
    }

    /// Lists transfer sessions (upload or download) whose `expires_at > now`, newest first.
    pub fn list_active_transfer_sessions(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Vec<TransferSession>, DbError> {
        if !self.may_have(TableHint::TransferSessions) {
            return Ok(Vec::new());
        }
        let token = self.hint(TableHint::TransferSessions).begin_read();
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare(
            "SELECT session_id, sync_root_id, box_item_id, rel_path, direction,
                    local_temp_path, total_size, part_size, completed_parts_json,
                    etag, expires_at, created_at, updated_at
             FROM transfer_sessions
             ORDER BY updated_at DESC;",
        )?;
        let mut rows = stmt.query([])?;
        let mut active = Vec::new();
        let mut saw_any = false;
        while let Some(row) = rows.next()? {
            saw_any = true;
            let session = row_to_transfer_session(row)?;
            let is_active = DateTime::parse_from_rfc3339(&session.expires_at)
                .map(|dt| dt.with_timezone(&Utc) > now)
                .unwrap_or(false);
            if is_active {
                active.push(session);
            }
        }
        if !saw_any {
            self.hint(TableHint::TransferSessions)
                .clear_if_unchanged(token);
        }
        Ok(active)
    }

    /// Lists upload sessions whose `expires_at <= now`.
    pub fn list_expired_upload_sessions(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Vec<TransferSession>, DbError> {
        if !self.may_have(TableHint::TransferSessions) {
            return Ok(Vec::new());
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare(
            "SELECT session_id, sync_root_id, box_item_id, rel_path, direction,
                    local_temp_path, total_size, part_size, completed_parts_json,
                    etag, expires_at, created_at, updated_at
             FROM transfer_sessions
             WHERE direction = 'upload'
             ORDER BY expires_at ASC;",
        )?;
        let mut rows = stmt.query([])?;
        let mut expired = Vec::new();
        while let Some(row) = rows.next()? {
            let session = row_to_transfer_session(row)?;
            let is_expired = DateTime::parse_from_rfc3339(&session.expires_at)
                .map(|dt| dt.with_timezone(&Utc) <= now)
                .unwrap_or(true);
            if is_expired {
                expired.push(session);
            }
        }
        Ok(expired)
    }

    pub fn delete_transfer_session(&self, session_id: &str) -> Result<bool, DbError> {
        if !self.may_have(TableHint::TransferSessions) {
            return Ok(false);
        }
        let conn = self.lock_conn();
        let changed = conn.execute(
            "DELETE FROM transfer_sessions WHERE session_id = ?1;",
            [session_id],
        )?;
        if changed > 0 {
            self.refresh_transfer_sessions_hint_under_writer_lock(&conn);
        }
        Ok(changed > 0)
    }

    pub(super) fn refresh_transfer_sessions_hint_under_writer_lock(&self, conn: &Connection) {
        let token = self.hint(TableHint::TransferSessions).begin_read();
        let any_left: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM transfer_sessions LIMIT 1);",
                [],
                |r| r.get(0),
            )
            .unwrap_or(true);
        if !any_left {
            self.hint(TableHint::TransferSessions)
                .clear_if_unchanged(token);
        }
    }

    pub fn get_transfer_session(
        &self,
        session_id: &str,
    ) -> Result<Option<TransferSession>, DbError> {
        if !self.may_have(TableHint::TransferSessions) {
            return Ok(None);
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare(
            "SELECT session_id, sync_root_id, box_item_id, rel_path, direction,
                    local_temp_path, total_size, part_size, completed_parts_json,
                    etag, expires_at, created_at, updated_at
             FROM transfer_sessions
             WHERE session_id = ?1;",
        )?;
        let mut rows = stmt.query([session_id])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row_to_transfer_session(row)?))
        } else {
            Ok(None)
        }
    }

    pub fn find_active_transfer_session(
        &self,
        sync_root_id: i64,
        rel_path: &str,
        direction: TransferDirection,
        now: DateTime<Utc>,
    ) -> Result<Option<TransferSession>, DbError> {
        if !self.may_have(TableHint::TransferSessions) {
            return Ok(None);
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare(
            "SELECT session_id, sync_root_id, box_item_id, rel_path, direction,
                    local_temp_path, total_size, part_size, completed_parts_json,
                    etag, expires_at, created_at, updated_at
             FROM transfer_sessions
             WHERE sync_root_id = ?1 AND rel_path = ?2 AND direction = ?3
             ORDER BY updated_at DESC;",
        )?;
        let mut rows = stmt.query(params![sync_root_id, rel_path, direction.as_str()])?;
        while let Some(row) = rows.next()? {
            let session = row_to_transfer_session(row)?;
            let is_active = DateTime::parse_from_rfc3339(&session.expires_at)
                .map(|dt| dt.with_timezone(&Utc) > now)
                .unwrap_or(false);
            if is_active {
                return Ok(Some(session));
            }
        }
        Ok(None)
    }

    /// Returns `true` if any non-expired `transfer_sessions` row exists at `rel_path_prefix`
    /// or inside `rel_path_prefix/...` for `sync_root_id`.
    pub fn has_active_transfer_sessions_by_prefix(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, DbError> {
        if !self.may_have(TableHint::TransferSessions) {
            return Ok(false);
        }
        let conn = self.lock_read_conn();
        let mut out = Vec::new();
        if let Some((trimmed, lower, upper)) = rel_path_prefix_bounds(rel_path_prefix) {
            {
                let mut stmt = conn.prepare_cached(
                    "SELECT expires_at
                     FROM transfer_sessions
                     WHERE sync_root_id = ?1 AND rel_path = ?2;",
                )?;
                let mut rows = stmt.query(params![sync_root_id, trimmed])?;
                while let Some(row) = rows.next()? {
                    out.push(row.get::<_, String>(0)?);
                }
            }
            {
                let mut stmt = conn.prepare_cached(
                    "SELECT expires_at
                     FROM transfer_sessions
                     WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3;",
                )?;
                let mut rows = stmt.query(params![sync_root_id, lower, upper])?;
                while let Some(row) = rows.next()? {
                    out.push(row.get::<_, String>(0)?);
                }
            }
        } else {
            let mut stmt = conn.prepare_cached(
                "SELECT expires_at FROM transfer_sessions WHERE sync_root_id = ?1;",
            )?;
            let mut rows = stmt.query([sync_root_id])?;
            while let Some(row) = rows.next()? {
                out.push(row.get::<_, String>(0)?);
            }
        }
        Ok(out.into_iter().any(|raw| {
            DateTime::parse_from_rfc3339(&raw)
                .map(|dt| dt.with_timezone(&Utc) > now)
                .unwrap_or(false)
        }))
    }
}

pub(super) fn row_to_transfer_session(row: &rusqlite::Row<'_>) -> Result<TransferSession, DbError> {
    let dir_str: String = row.get(4)?;
    Ok(TransferSession {
        session_id: row.get(0)?,
        sync_root_id: row.get(1)?,
        box_item_id: row.get(2)?,
        rel_path: row.get(3)?,
        direction: TransferDirection::parse(&dir_str)?,
        local_temp_path: row.get(5)?,
        total_size: row.get(6)?,
        part_size: row.get(7)?,
        completed_parts_json: row.get(8)?,
        etag: row.get(9)?,
        expires_at: row.get(10)?,
        created_at: row.get(11)?,
        updated_at: row.get(12)?,
    })
}
