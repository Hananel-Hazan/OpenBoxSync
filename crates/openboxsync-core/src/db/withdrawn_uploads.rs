//! New files in online-only folders that the user renamed or deleted while they were being sent.
//!
//! Box may already have such a file under the name it was sent to. Nobody wants it there, but only
//! this record says so: once the staged file has moved on, a copy that nobody removed looks like
//! any other file on Box, and the user finds a deleted file back, or a renamed one twice.

use super::{format_utc, DbError, StateStore, TableHint};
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
    /// Withdrawn uploads of one folder that no staged file has taken over since (single read query).
    pub fn list_withdrawn_uploads(
        &self,
        sync_root_id: i64,
    ) -> Result<Vec<WithdrawnUpload>, DbError> {
        if !self.may_have(TableHint::WithdrawnUploads) {
            return Ok(Vec::new());
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT w.parent_box_id, w.name, w.withdrawn_at, n.sha1, n.noted_at
             FROM withdrawn_uploads w
             LEFT JOIN unconfirmed_transfers n
               ON n.sync_root_id = w.sync_root_id
              AND n.direction = 'upload'
              AND n.box_id IS NULL
              AND n.parent_box_id = w.parent_box_id
              AND (
                  n.rel_path = w.name
                  OR (
                      length(n.rel_path) > length(w.name)
                      AND substr(n.rel_path, length(n.rel_path) - length(w.name)) = '/' || w.name
                  )
              )
             WHERE w.sync_root_id = ?1
               AND NOT EXISTS (
                   SELECT 1 FROM dirty_staging_files d
                   WHERE d.sync_root_id = w.sync_root_id
                     AND d.parent_box_id = w.parent_box_id
                     AND (
                         d.rel_path = w.name
                         OR (
                             length(d.rel_path) > length(w.name)
                             AND substr(d.rel_path, length(d.rel_path) - length(w.name)) = '/' || w.name
                         )
                     )
               )
             ORDER BY w.withdrawn_at, w.parent_box_id, w.name, n.noted_at;",
        )?;
        let mut rows = stmt.query([sync_root_id])?;
        let mut uploads: Vec<WithdrawnUpload> = Vec::new();
        while let Some(row) = rows.next()? {
            let parent_box_id: String = row.get(0)?;
            let name: String = row.get(1)?;
            let withdrawn_at = parse_time(&row.get::<_, String>(2)?);
            let sha1_opt: Option<String> = row.get(3)?;
            let noted_at_opt: Option<String> = row.get(4)?;
            let entry = match uploads.last_mut() {
                Some(last) if last.parent_box_id == parent_box_id && last.name == name => last,
                _ => {
                    uploads.push(WithdrawnUpload {
                        sync_root_id,
                        parent_box_id,
                        name,
                        sha1s: Vec::new(),
                        last_active_at: withdrawn_at,
                    });
                    uploads.last_mut().expect("just pushed")
                }
            };
            if let Some(sha1) = sha1_opt {
                if let Some(noted_str) = noted_at_opt {
                    entry.last_active_at = entry.last_active_at.max(parse_time(&noted_str));
                }
                entry.sha1s.push(sha1);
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
        if !self.may_have(TableHint::WithdrawnUploads) {
            return Ok(false);
        }
        let conn = self.lock_read_conn();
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
        let check_withdrawn = self.may_have(TableHint::WithdrawnUploads);
        let check_unconfirmed = self.may_have(TableHint::UnconfirmedTransfers);
        if !check_withdrawn && !check_unconfirmed {
            return Ok(());
        }
        let conn = self.lock_conn();
        let tx = conn.unchecked_transaction()?;
        let del_w = if check_withdrawn {
            forget_withdrawn_upload_conn(&tx, sync_root_id, parent_box_id, name)?
        } else {
            0
        };
        let mut del_u = 0usize;
        if check_unconfirmed {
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
                    del_u += tx.execute(
                        "DELETE FROM unconfirmed_transfers
                         WHERE sync_root_id = ?1 AND rel_path = ?2 AND direction = 'upload'
                           AND sha1 = ?3;",
                        params![sync_root_id, rel_path, sha1],
                    )?;
                }
            }
        }
        tx.commit()?;
        if del_w > 0 {
            self.refresh_hint_under_writer_lock(&conn, TableHint::WithdrawnUploads);
        }
        if del_u > 0 {
            self.refresh_hint_under_writer_lock(&conn, TableHint::UnconfirmedTransfers);
        }
        Ok(())
    }

    pub fn prune_withdrawn_uploads(&self) -> Result<usize, DbError> {
        if !self.may_have(TableHint::WithdrawnUploads) {
            return Ok(0);
        }
        let oldest = format_utc(Utc::now() - Duration::days(WITHDRAWN_UPLOAD_MAX_AGE_DAYS));
        let conn = self.lock_conn();
        let deleted = conn.execute(
            "DELETE FROM withdrawn_uploads WHERE withdrawn_at < ?1;",
            [oldest],
        )?;
        if deleted > 0 {
            self.refresh_hint_under_writer_lock(&conn, TableHint::WithdrawnUploads);
        }
        Ok(deleted)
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
) -> Result<usize, DbError> {
    let deleted = conn
        .prepare_cached(
            "DELETE FROM withdrawn_uploads
             WHERE sync_root_id = ?1 AND parent_box_id = ?2 AND name = ?3;",
        )?
        .execute(params![sync_root_id, parent_box_id, name])?;
    Ok(deleted)
}

pub(super) fn leaf_name(rel_path: &str) -> &str {
    rel_path.rsplit('/').next().unwrap_or(rel_path)
}

fn parse_time(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text)
        .map(|t| t.with_timezone(&Utc))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{
        NewDirtyStagingFile, NewSyncRoot, SyncMode, TransferDirection, UnconfirmedTransfer,
    };

    #[test]
    fn test_list_withdrawn_uploads_single_query_joins_sha1s_and_excludes_taken_over_staging() {
        let tmp = tempfile::tempdir().unwrap();
        let store = StateStore::open(&tmp.path().join("state.db")).unwrap();
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "root-w".to_string(),
                name: "RootW".to_string(),
                sync_mode: SyncMode::OnlineOnly,
                local_path: tmp.path().join("mnt").to_string_lossy().to_string(),
                local_override_path: None,
                root_marker_uuid: "mw".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        let t0 = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        let t1 = DateTime::from_timestamp(1_700_000_100, 0).unwrap();
        {
            let conn = store.lock_conn();
            let _h = store.hint(TableHint::WithdrawnUploads).begin_write_guard();
            for (parent, name) in [
                ("p1", "report.txt"),
                ("p1", "taken.txt"),
                ("p2", "קובץ.txt"),
            ] {
                conn.execute(
                    "INSERT INTO withdrawn_uploads (sync_root_id, parent_box_id, name, withdrawn_at)
                     VALUES (?1, ?2, ?3, ?4);",
                    params![root.id, parent, name, format_utc(t0)],
                )
                .unwrap();
            }
        }
        // Unconfirmed upload matching nested path in p1 and UTF-8 nested path in p2.
        for (parent, rel, sha, noted) in [
            ("p1", "sub/report.txt", "aaa111", t1),
            ("p1", "other_report.txt", "zzz999", t1), // must NOT match report.txt
            ("p2", "תיקייה/קובץ.txt", "bbb222", t1),
        ] {
            store
                .note_unconfirmed_transfer(&UnconfirmedTransfer {
                    direction: TransferDirection::Upload,
                    sync_root_id: root.id,
                    rel_path: rel.to_string(),
                    sha1: sha.to_string(),
                    box_id: None,
                    parent_box_id: Some(parent.to_string()),
                    etag: None,
                    remote_modified_at: None,
                    size: 10,
                    local_mtime_ns: None,
                    local_dev: None,
                    local_ino: None,
                    noted_at: noted,
                })
                .unwrap();
        }
        // A dirty staging file takes over p1/taken.txt (nested path "sub/taken.txt").
        store
            .upsert_dirty_staging_file(&NewDirtyStagingFile {
                sync_root_id: root.id,
                box_file_id: None,
                parent_box_id: "p1".to_string(),
                rel_path: "sub/taken.txt".to_string(),
                staging_path: tmp.path().join("taken.stg").to_string_lossy().to_string(),
                base_etag: None,
                base_sha1: None,
                content_modified_at: None,
                size: 5,
                local_mtime_ns: 1,
                dirty_state: crate::db::DirtyStagingState::PendingUpload,
                rejection_reason: None,
                last_error: None,
            })
            .unwrap();

        let listed = store.list_withdrawn_uploads(root.id).unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].parent_box_id, "p1");
        assert_eq!(listed[0].name, "report.txt");
        assert_eq!(listed[0].sha1s, vec!["aaa111".to_string()]);
        assert_eq!(listed[0].last_active_at, t1);

        assert_eq!(listed[1].parent_box_id, "p2");
        assert_eq!(listed[1].name, "קובץ.txt");
        assert_eq!(listed[1].sha1s, vec!["bbb222".to_string()]);
        assert_eq!(listed[1].last_active_at, t1);
    }
}
