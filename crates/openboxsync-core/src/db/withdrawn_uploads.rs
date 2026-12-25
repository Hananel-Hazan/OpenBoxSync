//! New files in online-only folders that the user renamed or deleted while they were being sent.
//!
//! Box may already have such a file under the name it was sent to. Nobody wants it there, but only
//! this record says so: once the staged file has moved on, a copy that nobody removed looks like
//! any other file on Box, and the user finds a deleted file back, or a renamed one twice.

use super::{format_utc, DbError, StateStore};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, Connection, OptionalExtension};

const WITHDRAWN_UPLOAD_MAX_AGE_DAYS: i64 = 30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WithdrawnUpload {
    pub sync_root_id: i64,
    /// The Box folder and the name the file was being sent to.
    pub parent_box_id: String,
    pub name: String,
    /// What Box may have accepted there. Empty when the request was not sent before the program
    /// ended, or is not sent yet.
    pub sha1s: Vec<String>,
    /// When the file was withdrawn, or last sent if that was later.
    pub last_active_at: DateTime<Utc>,
}

impl StateStore {
    /// Withdrawn uploads of one folder that no staged file has taken over since.
    pub fn list_withdrawn_uploads(
        &self,
        sync_root_id: i64,
    ) -> Result<Vec<WithdrawnUpload>, DbError> {
        let mut uploads = {
            let conn = self.lock_conn();
            let mut stmt = conn.prepare_cached(
                "SELECT parent_box_id, name, withdrawn_at FROM withdrawn_uploads
                 WHERE sync_root_id = ?1 ORDER BY withdrawn_at;",
            )?;
            let rows = stmt.query_map([sync_root_id], |row| {
                Ok(WithdrawnUpload {
                    sync_root_id,
                    parent_box_id: row.get(0)?,
                    name: row.get(1)?,
                    sha1s: Vec::new(),
                    last_active_at: parse_time(&row.get::<_, String>(2)?),
                })
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        if uploads.is_empty() {
            return Ok(uploads);
        }
        for staged in self.list_dirty_staging_for_root(sync_root_id)? {
            uploads.retain(|upload| {
                staged.parent_box_id != upload.parent_box_id
                    || leaf_name(&staged.rel_path) != upload.name
            });
        }
        for note in self.list_unconfirmed_transfers(sync_root_id)? {
            let sent_to = |upload: &WithdrawnUpload| {
                note.box_id.is_none()
                    && note.parent_box_id.as_ref() == Some(&upload.parent_box_id)
                    && leaf_name(&note.rel_path) == upload.name
            };
            if let Some(upload) = uploads.iter_mut().find(|upload| sent_to(upload)) {
                upload.last_active_at = upload.last_active_at.max(note.noted_at);
                upload.sha1s.push(note.sha1);
            }
        }
        Ok(uploads)
    }

    /// Whether the user renamed or deleted the new file that was being sent to this place. Without
    /// that record nobody may take it off Box: its staging row is also gone when, for example, the
    /// folder was disconnected.
    pub fn is_withdrawn_upload(
        &self,
        sync_root_id: i64,
        parent_box_id: &str,
        rel_path: &str,
    ) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let found = conn
            .prepare_cached(
                "SELECT 1 FROM withdrawn_uploads
                 WHERE sync_root_id = ?1 AND parent_box_id = ?2 AND name = ?3;",
            )?
            .query_row(
                params![sync_root_id, parent_box_id, leaf_name(rel_path)],
                |_| Ok(()),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Box has no copy of the withdrawn file, or none that is still ours to remove.
    pub fn forget_withdrawn_upload(
        &self,
        sync_root_id: i64,
        parent_box_id: &str,
        name: &str,
    ) -> Result<(), DbError> {
        let conn = self.lock_conn();
        let tx = conn.unchecked_transaction()?;
        forget_withdrawn_upload_conn(&tx, sync_root_id, parent_box_id, name)?;
        let sent_there: Vec<(String, String)> = tx
            .prepare_cached(
                "SELECT rel_path, sha1 FROM unconfirmed_transfers
                 WHERE sync_root_id = ?1 AND direction = 'upload' AND box_id IS NULL
                   AND parent_box_id = ?2;",
            )?
            .query_map(params![sync_root_id, parent_box_id], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?
            .collect::<Result<_, _>>()?;
        for (rel_path, sha1) in sent_there {
            if leaf_name(&rel_path) == name {
                tx.execute(
                    "DELETE FROM unconfirmed_transfers
                     WHERE sync_root_id = ?1 AND rel_path = ?2 AND direction = 'upload'
                       AND sha1 = ?3;",
                    params![sync_root_id, rel_path, sha1],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn prune_withdrawn_uploads(&self) -> Result<usize, DbError> {
        let oldest = format_utc(Utc::now() - Duration::days(WITHDRAWN_UPLOAD_MAX_AGE_DAYS));
        Ok(self.lock_conn().execute(
            "DELETE FROM withdrawn_uploads WHERE withdrawn_at < ?1;",
            [oldest],
        )?)
    }
}

/// Called in the transaction that takes a staged file away from its name. Returns whether Box may
/// have, or still get, a new file under that name.
pub(super) fn withdraw_upload_conn(conn: &Connection, staging_id: i64) -> Result<bool, DbError> {
    let sent_to: Option<(i64, String, String)> = conn
        .prepare_cached(
            "SELECT d.sync_root_id, d.parent_box_id, d.rel_path FROM dirty_staging_files d
             WHERE d.id = ?1 AND d.box_file_id IS NULL
               AND (d.dirty_state = 'uploading' OR EXISTS (
                   SELECT 1 FROM unconfirmed_transfers n
                   WHERE n.sync_root_id = d.sync_root_id AND n.rel_path = d.rel_path
                     AND n.direction = 'upload'
               ));",
        )?
        .query_row([staging_id], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .optional()?;
    let Some((sync_root_id, parent_box_id, rel_path)) = sent_to else {
        return Ok(false);
    };
    conn.prepare_cached(
        "INSERT OR REPLACE INTO withdrawn_uploads (
            sync_root_id, parent_box_id, name, withdrawn_at
         ) VALUES (?1, ?2, ?3, ?4);",
    )?
    .execute(params![
        sync_root_id,
        parent_box_id,
        leaf_name(&rel_path),
        format_utc(Utc::now()),
    ])?;
    Ok(true)
}

/// Also called when a staged file under that name takes over whatever Box has there.
pub(super) fn forget_withdrawn_upload_conn(
    conn: &Connection,
    sync_root_id: i64,
    parent_box_id: &str,
    name: &str,
) -> Result<(), DbError> {
    conn.prepare_cached(
        "DELETE FROM withdrawn_uploads
         WHERE sync_root_id = ?1 AND parent_box_id = ?2 AND name = ?3;",
    )?
    .execute(params![sync_root_id, parent_box_id, name])?;
    Ok(())
}

pub(super) fn leaf_name(rel_path: &str) -> &str {
    rel_path.rsplit('/').next().unwrap_or(rel_path)
}

fn parse_time(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text)
        .map(|t| t.with_timezone(&Utc))
        .unwrap_or_default()
}
