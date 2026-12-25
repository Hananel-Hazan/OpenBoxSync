//! Transfers that this computer has started and not yet recorded as done.
//!
//! When the program dies between a transfer taking effect and the record of it, the next start finds
//! a newer version on Box, or a changed file on disk. Without this table that looks like someone
//! else's work: the user gets a conflicted copy of their own file, or a file they renamed in the
//! meantime comes back under its old name.

use super::{format_utc, DbError, StateStore, TransferDirection};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, Connection, OptionalExtension};

/// Entries normally live for the length of one transfer. What is left after this long belongs to
/// files that were removed before they could be sent.
const UNCONFIRMED_TRANSFER_MAX_AGE_DAYS: i64 = 30;

/// What becomes the tracked item once the transfer is known to have gone through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnconfirmedTransfer {
    pub direction: TransferDirection,
    pub sync_root_id: i64,
    pub rel_path: String,
    pub sha1: String,
    /// `None` for a new file, which has no id until Box accepts it.
    pub box_id: Option<String>,
    /// The Box folder a new file is sent to.
    pub parent_box_id: Option<String>,
    /// Known in advance only for downloads.
    pub etag: Option<String>,
    pub remote_modified_at: Option<String>,
    pub size: u64,
    pub local_mtime_ns: Option<i64>,
    pub local_dev: Option<i64>,
    pub local_ino: Option<i64>,
    pub noted_at: DateTime<Utc>,
}

impl StateStore {
    /// Notes a transfer that is about to take effect. The note is on disk when this returns.
    ///
    /// Backup folders are left out: there the local file always wins, so nothing has to be told
    /// apart, and bulk backups keep their write rate. Downloads into an online-only folder are only
    /// a cache.
    pub fn note_unconfirmed_transfer(&self, transfer: &UnconfirmedTransfer) -> Result<(), DbError> {
        let conn = self.lock_conn_durable()?;
        conn.prepare_cached(
            "INSERT OR REPLACE INTO unconfirmed_transfers (
                sync_root_id, rel_path, direction, sha1, box_id, parent_box_id, etag,
                remote_modified_at, size, local_mtime_ns, local_dev, local_ino, noted_at
             )
             SELECT id, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13 FROM sync_roots
             WHERE id = ?1
               AND sync_mode != 'backup_upload_only'
               AND (?3 = 'upload' OR sync_mode != 'online_only');",
        )?
        .execute(params![
            transfer.sync_root_id,
            transfer.rel_path.trim_matches('/'),
            transfer.direction.as_str(),
            transfer.sha1.to_ascii_lowercase(),
            transfer.box_id,
            transfer.parent_box_id,
            transfer.etag,
            transfer.remote_modified_at,
            transfer.size as i64,
            transfer.local_mtime_ns,
            transfer.local_dev,
            transfer.local_ino,
            format_utc(transfer.noted_at),
        ])?;
        Ok(())
    }

    /// Whether Box holding `sha1` at `rel_path` is the result of an earlier upload from this
    /// computer whose outcome was never recorded.
    pub fn is_unconfirmed_upload(
        &self,
        sync_root_id: i64,
        rel_path: &str,
        sha1: &str,
    ) -> Result<bool, DbError> {
        let conn = self.lock_conn();
        let found = conn
            .prepare_cached(
                "SELECT 1 FROM unconfirmed_transfers
                 WHERE sync_root_id = ?1 AND rel_path = ?2 AND direction = 'upload' AND sha1 = ?3;",
            )?
            .query_row(
                params![
                    sync_root_id,
                    rel_path.trim_matches('/'),
                    sha1.to_ascii_lowercase()
                ],
                |_| Ok(()),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Unconfirmed transfers of one folder, oldest first.
    pub fn list_unconfirmed_transfers(
        &self,
        sync_root_id: i64,
    ) -> Result<Vec<UnconfirmedTransfer>, DbError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT rel_path, direction, sha1, box_id, parent_box_id, etag, remote_modified_at,
                    size, local_mtime_ns, local_dev, local_ino, noted_at
             FROM unconfirmed_transfers WHERE sync_root_id = ?1 ORDER BY noted_at;",
        )?;
        let mut rows = stmt.query([sync_root_id])?;
        let mut transfers = Vec::new();
        while let Some(row) = rows.next()? {
            let direction: String = row.get(1)?;
            let size: i64 = row.get(7)?;
            let noted_at: String = row.get(11)?;
            transfers.push(UnconfirmedTransfer {
                direction: TransferDirection::parse(&direction)?,
                sync_root_id,
                rel_path: row.get(0)?,
                sha1: row.get(2)?,
                box_id: row.get(3)?,
                parent_box_id: row.get(4)?,
                etag: row.get(5)?,
                remote_modified_at: row.get(6)?,
                size: size.max(0) as u64,
                local_mtime_ns: row.get(8)?,
                local_dev: row.get(9)?,
                local_ino: row.get(10)?,
                noted_at: DateTime::parse_from_rfc3339(&noted_at)
                    .map(|t| t.with_timezone(&Utc))
                    .unwrap_or_default(),
            });
        }
        Ok(transfers)
    }

    pub fn forget_unconfirmed_transfer(
        &self,
        transfer: &UnconfirmedTransfer,
    ) -> Result<(), DbError> {
        let conn = self.lock_conn();
        conn.prepare_cached(
            "DELETE FROM unconfirmed_transfers
             WHERE sync_root_id = ?1 AND rel_path = ?2 AND direction = ?3 AND sha1 = ?4;",
        )?
        .execute(params![
            transfer.sync_root_id,
            transfer.rel_path.trim_matches('/'),
            transfer.direction.as_str(),
            transfer.sha1.to_ascii_lowercase(),
        ])?;
        Ok(())
    }

    pub fn prune_unconfirmed_transfers(&self) -> Result<usize, DbError> {
        let oldest = format_utc(Utc::now() - Duration::days(UNCONFIRMED_TRANSFER_MAX_AGE_DAYS));
        let conn = self.lock_conn();
        Ok(conn.execute(
            "DELETE FROM unconfirmed_transfers WHERE noted_at < ?1;",
            [oldest],
        )?)
    }
}

/// Called wherever the outcome of a transfer is recorded, inside the same transaction. A refusal by
/// Box is an outcome too.
///
/// An online-only edit is settled only when its staging row goes away. Until then a listing from
/// Box may refresh the tracked item, which says nothing about the edit.
pub(super) fn confirm_transfers_conn(
    conn: &Connection,
    sync_root_id: i64,
    rel_path: &str,
) -> Result<(), DbError> {
    conn.prepare_cached(
        "DELETE FROM unconfirmed_transfers
         WHERE sync_root_id = ?1 AND rel_path = ?2
           AND NOT EXISTS (
               SELECT 1 FROM dirty_staging_files d WHERE d.sync_root_id = ?1 AND d.rel_path = ?2
           );",
    )?
    .execute(params![sync_root_id, rel_path])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{NewSyncRoot, SyncMode};

    fn store_with_root(mode: SyncMode) -> (tempfile::TempDir, StateStore, i64) {
        let tmp = tempfile::TempDir::new().unwrap();
        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "1".to_string(),
                name: "Root".to_string(),
                sync_mode: mode,
                local_path: "/tmp/root".to_string(),
                local_override_path: None,
                root_marker_uuid: "marker".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        (tmp, store, root.id)
    }

    fn transfer(root: i64, direction: TransferDirection, rel_path: &str) -> UnconfirmedTransfer {
        UnconfirmedTransfer {
            direction,
            sync_root_id: root,
            rel_path: rel_path.to_string(),
            sha1: "abc".to_string(),
            box_id: None,
            parent_box_id: Some("1".to_string()),
            etag: None,
            remote_modified_at: None,
            size: 1,
            local_mtime_ns: Some(2),
            local_dev: Some(3),
            local_ino: Some(4),
            noted_at: DateTime::from_timestamp(4_000_000_000 + direction as i64, 0).unwrap(),
        }
    }

    #[test]
    fn test_notes_survive_a_power_cut_without_slowing_other_writes() {
        let (_tmp, store, _) = store_with_root(SyncMode::ActiveTwoWay);
        let level = |conn: &Connection| -> i64 {
            conn.query_row("PRAGMA synchronous;", [], |row| row.get(0))
                .unwrap()
        };
        assert_eq!(level(&store.lock_conn_durable().unwrap()), 2);
        assert_eq!(level(&store.lock_conn()), 1);
    }

    #[test]
    fn test_notes_are_kept_only_where_they_are_needed_and_not_forever() {
        use TransferDirection::{Download, Upload};
        for (mode, expected) in [
            (SyncMode::ActiveTwoWay, vec![Upload, Download]),
            (SyncMode::OnlineOnly, vec![Upload]),
            (SyncMode::BackupUploadOnly, vec![]),
        ] {
            let (_tmp, store, root) = store_with_root(mode);
            for direction in [Upload, Download] {
                let note = transfer(root, direction, "a.bin");
                store.note_unconfirmed_transfer(&note).unwrap();
            }
            let listed = store.list_unconfirmed_transfers(root).unwrap();
            let wanted: Vec<_> = expected
                .iter()
                .map(|d| transfer(root, *d, "a.bin"))
                .collect();
            assert_eq!(listed, wanted, "{mode:?}");
        }

        let (_tmp, store, root) = store_with_root(SyncMode::ActiveTwoWay);
        let mut old = transfer(root, Upload, "old.bin");
        old.noted_at = Utc::now() - Duration::days(UNCONFIRMED_TRANSFER_MAX_AGE_DAYS + 1);
        store.note_unconfirmed_transfer(&old).unwrap();
        store
            .note_unconfirmed_transfer(&transfer(root, Upload, "new.bin"))
            .unwrap();
        assert_eq!(store.prune_unconfirmed_transfers().unwrap(), 1);
        assert!(store.is_unconfirmed_upload(root, "new.bin", "ABC").unwrap());
        assert!(!store.is_unconfirmed_upload(root, "old.bin", "abc").unwrap());
    }
}
