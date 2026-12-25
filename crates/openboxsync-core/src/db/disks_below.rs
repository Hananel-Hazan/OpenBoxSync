//! Disks that are mounted somewhere inside a synced folder. When such a disk is missing, its files
//! are not deleted, only out of sight. Nothing at all is synced in its place until it is mounted
//! again: what is written there now would be hidden behind the disk then.

use super::{format_utc, DbError, StateStore, SyncMode};
use crate::platform::{rel_path_to_local_path, to_os_fs_path};
use crate::startup::{effective_sync_root_path, MountTable};
use chrono::Utc;
use rusqlite::params;
use std::collections::BTreeSet;

pub(crate) fn is_same_or_below(rel_path: &str, folder: &str) -> bool {
    rel_path
        .strip_prefix(folder)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// The missing disks that `rel_path` is on, or that belong somewhere below `rel_path`.
pub fn missing_disks_at<'a>(
    missing_disks: &'a [String],
    rel_path: &'a str,
) -> impl Iterator<Item = &'a String> {
    missing_disks
        .iter()
        .filter(move |disk| is_same_or_below(rel_path, disk) || is_same_or_below(disk, rel_path))
}

impl StateStore {
    /// Call this at the start and after every change of the mounts.
    pub fn note_mounted_disks(&self, mounts: &MountTable) -> Result<(), DbError> {
        for root in self.list_sync_roots()? {
            if root.sync_mode == SyncMode::OnlineOnly {
                continue;
            }
            let mounted = mounts.disks_below(effective_sync_root_path(&root));
            let known = self.disks_below(root.id)?;
            let new = mounted
                .iter()
                .filter(|disk| !known.contains(&((*disk).clone(), true)));
            for disk in new {
                self.lock_conn().execute(
                    "INSERT OR REPLACE INTO disks_below_roots (sync_root_id, rel_path, is_mounted)
                     VALUES (?1, ?2, 1);",
                    params![root.id, disk],
                )?;
                // What could not be done without the disk is worth another try now.
                self.lock_conn().execute(
                    "UPDATE skipped_paths SET try_again_at = ?3
                     WHERE sync_root_id = ?1 AND rel_path = ?2;",
                    params![root.id, disk, format_utc(Utc::now())],
                )?;
                self.retry_blocked_changes_of(root.id)?;
            }
            for (disk, _) in known.iter().filter(|(disk, _)| !mounted.contains(disk)) {
                // A disk without synced files is of no interest once it is gone.
                self.lock_conn().execute(
                    "DELETE FROM disks_below_roots
                     WHERE sync_root_id = ?1 AND rel_path = ?2 AND NOT EXISTS (
                         SELECT 1 FROM tracked_items
                         WHERE sync_root_id = ?1 AND rel_path > ?2 || '/' AND rel_path < ?2 || '0'
                     );",
                    params![root.id, disk],
                )?;
                self.lock_conn().execute(
                    "UPDATE disks_below_roots SET is_mounted = 0
                     WHERE sync_root_id = ?1 AND rel_path = ?2 AND is_mounted = 1;",
                    params![root.id, disk],
                )?;
            }
        }
        Ok(())
    }

    fn disks_below(&self, sync_root_id: i64) -> Result<BTreeSet<(String, bool)>, DbError> {
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT rel_path, is_mounted FROM disks_below_roots WHERE sync_root_id = ?1;",
        )?;
        let rows = stmt.query_map([sync_root_id], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Where in the folder a disk belongs that is not mounted now.
    pub fn missing_disks(&self, sync_root_id: i64) -> Result<Vec<String>, DbError> {
        let mut missing = Vec::new();
        for (disk, is_mounted) in self.disks_below(sync_root_id)? {
            if is_mounted {
                continue;
            }
            if self.is_content_there(sync_root_id, &disk)? {
                // The user put the files there without the disk. It is an ordinary folder now.
                self.lock_conn().execute(
                    "DELETE FROM disks_below_roots
                     WHERE sync_root_id = ?1 AND rel_path = ?2 AND is_mounted = 0;",
                    params![sync_root_id, disk],
                )?;
            } else {
                missing.push(disk);
            }
        }
        Ok(missing)
    }

    /// Whether everything that belongs directly into `folder` can be seen there.
    fn is_content_there(&self, sync_root_id: i64, folder: &str) -> Result<bool, DbError> {
        let Some(root) = self.get_sync_root(sync_root_id)? else {
            return Ok(false);
        };
        let root_dir = effective_sync_root_path(&root);
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT rel_path FROM tracked_items
             WHERE sync_root_id = ?1 AND rel_path > ?2 || '/' AND rel_path < ?2 || '0'
               AND instr(substr(rel_path, length(?2) + 2), '/') = 0;",
        )?;
        let mut rows = stmt.query(params![sync_root_id, folder])?;
        while let Some(row) = rows.next()? {
            let path = rel_path_to_local_path(root_dir, &row.get::<_, String>(0)?);
            if std::fs::symlink_metadata(to_os_fs_path(&path)).is_err() {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
