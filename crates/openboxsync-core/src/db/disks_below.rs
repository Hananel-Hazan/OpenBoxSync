//! Disks that are mounted somewhere inside a synced folder. When such a disk is missing, its files
//! are not deleted, only out of sight. Nothing at all is synced in its place until it is mounted
//! again: what is written there now would be hidden behind the disk then.

use super::tracked::rel_path_prefix_bounds;
use super::{format_utc, DbError, StateStore, SyncMode, TableHint};
use crate::platform::{rel_path_to_local_path, to_os_fs_path};
use chrono::Utc;
use rusqlite::params;
use std::collections::BTreeSet;
use std::path::Path;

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

/// Returns `true` when `path` is backed by a Linux `autofs` mount according to `/proc/self/mountinfo`
/// (checked purely via mountinfo without issuing any `stat` that would trigger an automount).
#[cfg(target_os = "linux")]
fn is_autofs_mount(path: &Path) -> bool {
    let Ok(raw) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return false;
    };
    is_autofs_mount_in_mountinfo(&raw, path)
}

#[cfg(any(target_os = "linux", test))]
fn is_autofs_mount_in_mountinfo(raw: &str, path: &Path) -> bool {
    let mut best_len = 0usize;
    let mut best_is_autofs = false;
    for line in raw.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let mut left_parts = left.split(' ');
        let Some(mp_raw) = left_parts.nth(4) else {
            continue;
        };
        let Some(fstype) = right.split(' ').next() else {
            continue;
        };
        let mp_path = crate::startup::mounts::unescape_mountinfo_field(mp_raw);
        if path == mp_path || path.starts_with(&mp_path) {
            let len = mp_path.as_os_str().len();
            if len >= best_len {
                best_len = len;
                best_is_autofs = fstype.eq_ignore_ascii_case("autofs");
            }
        }
    }
    best_is_autofs
}

#[cfg(not(target_os = "linux"))]
fn is_autofs_mount(_path: &Path) -> bool {
    false
}

impl StateStore {
    /// Updates `disks_below_roots` for every non-`OnlineOnly` sync root using the supplied mount
    /// resolver (`root_dir -> relative paths of mounted child filesystems`).
    pub(crate) fn sync_mounted_disks_with(
        &self,
        mut disks_below_for_root: impl FnMut(&Path) -> BTreeSet<String>,
    ) -> Result<(), DbError> {
        for root in self.list_sync_roots()? {
            if root.sync_mode == SyncMode::OnlineOnly {
                continue;
            }
            let mounted = disks_below_for_root(root.effective_local_path());
            let known = self.disks_below(root.id)?;
            let newly_mounted: Vec<&String> = mounted
                .iter()
                .filter(|disk| !known.contains(&((*disk).clone(), true)))
                .collect();
            let unmounted: Vec<&String> = known
                .iter()
                .filter(|(disk, _)| !mounted.contains(disk))
                .map(|(disk, _)| disk)
                .collect();
            if newly_mounted.is_empty() && unmounted.is_empty() {
                continue;
            }
            let now_str = format_utc(Utc::now());
            let mut deleted_any = 0usize;
            {
                let mut conn = self.lock_conn();
                let _hint = (!newly_mounted.is_empty())
                    .then(|| self.hint(TableHint::DisksBelowRoots).begin_write_guard());
                let tx = conn.transaction()?;
                let check_skipped = self.may_have(TableHint::SkippedPaths);
                for disk in &newly_mounted {
                    tx.execute(
                        "INSERT OR REPLACE INTO disks_below_roots (sync_root_id, rel_path, is_mounted)
                         VALUES (?1, ?2, 1);",
                        params![root.id, *disk],
                    )?;
                    // Reset `skipped_paths` for the mount folder itself AND all tracked descendants
                    // below it so everything skipped while the disk was away retries promptly.
                    if check_skipped {
                        if let Some((norm, lower, upper)) = rel_path_prefix_bounds(disk) {
                            tx.execute(
                                "UPDATE skipped_paths SET try_again_at = ?5
                                 WHERE sync_root_id = ?1
                                   AND (rel_path = ?2 OR (rel_path >= ?3 AND rel_path < ?4));",
                                params![root.id, norm, lower, upper, &now_str],
                            )?;
                        } else {
                            tx.execute(
                                "UPDATE skipped_paths SET try_again_at = ?3
                                 WHERE sync_root_id = ?1 AND rel_path = ?2;",
                                params![root.id, *disk, &now_str],
                            )?;
                        }
                    }
                }
                for disk in &unmounted {
                    // A disk without synced files is of no interest once it is gone.
                    deleted_any += tx.execute(
                        "DELETE FROM disks_below_roots
                         WHERE sync_root_id = ?1 AND rel_path = ?2 AND NOT EXISTS (
                             SELECT 1 FROM tracked_items
                             WHERE sync_root_id = ?1 AND rel_path > ?2 || '/' AND rel_path < ?2 || '0'
                         );",
                        params![root.id, *disk],
                    )?;
                    tx.execute(
                        "UPDATE disks_below_roots SET is_mounted = 0
                         WHERE sync_root_id = ?1 AND rel_path = ?2 AND is_mounted = 1;",
                        params![root.id, *disk],
                    )?;
                }
                tx.commit()?;
                drop(_hint);
                if deleted_any > 0 && newly_mounted.is_empty() {
                    self.refresh_hint_under_writer_lock(&conn, TableHint::DisksBelowRoots);
                }
            }
            if !newly_mounted.is_empty() {
                self.retry_blocked_changes_of(root.id)?;
            }
        }
        Ok(())
    }

    fn disks_below(&self, sync_root_id: i64) -> Result<BTreeSet<(String, bool)>, DbError> {
        if !self.may_have(TableHint::DisksBelowRoots) {
            return Ok(BTreeSet::new());
        }
        let conn = self.lock_read_conn();
        let mut stmt = conn.prepare_cached(
            "SELECT rel_path, is_mounted FROM disks_below_roots WHERE sync_root_id = ?1;",
        )?;
        let rows = stmt.query_map([sync_root_id], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Relative paths of currently mounted sub-disks recorded inside `sync_root_id`.
    pub fn list_mounted_disks_below(&self, sync_root_id: i64) -> Result<Vec<String>, DbError> {
        Ok(self
            .disks_below(sync_root_id)?
            .into_iter()
            .filter_map(|(rel, is_mounted)| is_mounted.then_some(rel))
            .collect())
    }

    /// All sub-disks recorded inside `sync_root_id` with their current `(rel_path, is_mounted)` flag.
    pub fn list_all_disks_below(&self, sync_root_id: i64) -> Result<Vec<(String, bool)>, DbError> {
        Ok(self.disks_below(sync_root_id)?.into_iter().collect())
    }

    /// Where in the folder a disk belongs that is not mounted now.
    pub fn missing_disks(&self, sync_root_id: i64) -> Result<Vec<String>, DbError> {
        if !self.may_have(TableHint::DisksBelowRoots) {
            return Ok(Vec::new());
        }
        let mut missing = Vec::new();
        for (disk, is_mounted) in self.disks_below(sync_root_id)? {
            if is_mounted {
                continue;
            }
            if self.is_content_there(sync_root_id, &disk)? {
                // The user put the files there without the disk. It is an ordinary folder now.
                let conn = self.lock_conn();
                let deleted = conn.execute(
                    "DELETE FROM disks_below_roots
                     WHERE sync_root_id = ?1 AND rel_path = ?2 AND is_mounted = 0;",
                    params![sync_root_id, disk],
                )?;
                if deleted > 0 {
                    self.refresh_hint_under_writer_lock(&conn, TableHint::DisksBelowRoots);
                }
            } else {
                missing.push(disk);
            }
        }
        Ok(missing)
    }

    /// Whether the tracked files that belong below `folder` actually exist on disk there.
    ///
    /// Never returns vacuous `Ok(true)` when there are 0 tracked files (e.g. only empty subdir
    /// stubs), never triggers `autofs` automounts, and runs all filesystem `stat` calls strictly
    /// outside SQLite locks.
    fn is_content_there(&self, sync_root_id: i64, folder: &str) -> Result<bool, DbError> {
        let Some(root) = self.get_sync_root(sync_root_id)? else {
            return Ok(false);
        };
        let Some((_, lower, upper)) = rel_path_prefix_bounds(folder) else {
            return Ok(false);
        };
        let root_dir = root.effective_local_path().to_path_buf();
        let folder_disk_path = rel_path_to_local_path(&root_dir, folder);
        if is_autofs_mount(&folder_disk_path) {
            return Ok(false);
        }

        const PAGE_SIZE: i64 = 512;
        let mut cursor: Option<String> = None;
        let mut verified_any_file = false;
        loop {
            let page: Vec<String> = {
                let conn = self.lock_read_conn();
                if let Some(ref after) = cursor {
                    let mut stmt = conn.prepare_cached(
                        "SELECT rel_path FROM tracked_items
                         WHERE sync_root_id = ?1
                           AND rel_path > ?2
                           AND rel_path < ?3
                           AND item_type = 'file'
                         ORDER BY rel_path ASC
                         LIMIT ?4;",
                    )?;
                    let rows = stmt
                        .query_map(params![sync_root_id, after, &upper, PAGE_SIZE], |row| {
                            row.get(0)
                        })?;
                    rows.collect::<Result<Vec<_>, _>>()?
                } else {
                    let mut stmt = conn.prepare_cached(
                        "SELECT rel_path FROM tracked_items
                         WHERE sync_root_id = ?1
                           AND rel_path >= ?2
                           AND rel_path < ?3
                           AND item_type = 'file'
                         ORDER BY rel_path ASC
                         LIMIT ?4;",
                    )?;
                    let rows = stmt
                        .query_map(params![sync_root_id, &lower, &upper, PAGE_SIZE], |row| {
                            row.get(0)
                        })?;
                    rows.collect::<Result<Vec<_>, _>>()?
                }
            };
            if page.is_empty() {
                break;
            }
            // Stat strictly outside `lock_read_conn()`.
            for rel_path in &page {
                let path = rel_path_to_local_path(&root_dir, rel_path);
                let ok = std::fs::symlink_metadata(to_os_fs_path(&path))
                    .is_ok_and(|m| m.file_type().is_file());
                if !ok {
                    return Ok(false);
                }
                verified_any_file = true;
            }
            if (page.len() as i64) < PAGE_SIZE {
                break;
            }
            cursor = page.into_iter().last();
        }
        Ok(verified_any_file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::retry_issues::SkipProblem;
    use crate::db::{ItemType, NewSyncRoot, SyncMode, SyncState, TrackedItem};
    use crate::startup::MountTable;
    use tempfile::TempDir;

    #[test]
    fn test_is_content_there_never_returns_vacuous_true_for_empty_or_stub_subdirs() {
        let tmp = TempDir::new().unwrap();
        let root_dir = tmp.path().join("Root");
        let mount_dir = root_dir.join("mnt");
        std::fs::create_dir_all(mount_dir.join("sub")).unwrap();

        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "1".to_string(),
                name: "Root".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: root_dir.to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "m1".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        assert!(!store.is_content_there(root.id, "mnt").unwrap());

        store
            .upsert_tracked_item(&TrackedItem {
                sync_root_id: root.id,
                box_id: "fld-1".to_string(),
                parent_box_id: Some("1".to_string()),
                item_type: ItemType::Folder,
                rel_path: "mnt/sub".to_string(),
                name: "sub".to_string(),
                remote_name: None,
                etag: Some("1".to_string()),
                sha1: None,
                size: 0,
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: None,
                updated_at: format_utc(Utc::now()),
            })
            .unwrap();
        assert!(!store.is_content_there(root.id, "mnt").unwrap());

        store
            .upsert_tracked_item(&TrackedItem {
                sync_root_id: root.id,
                box_id: "file-1".to_string(),
                parent_box_id: Some("fld-1".to_string()),
                item_type: ItemType::File,
                rel_path: "mnt/sub/data.txt".to_string(),
                name: "data.txt".to_string(),
                remote_name: None,
                etag: Some("1".to_string()),
                sha1: Some("a".repeat(40)),
                size: 5,
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: None,
                updated_at: format_utc(Utc::now()),
            })
            .unwrap();
        assert!(!store.is_content_there(root.id, "mnt").unwrap());

        std::fs::write(mount_dir.join("sub/data.txt"), b"hello").unwrap();
        assert!(store.is_content_there(root.id, "mnt").unwrap());
    }

    #[test]
    fn test_note_mounted_disks_resets_skipped_paths_for_mount_and_descendants() {
        let tmp = TempDir::new().unwrap();
        let root_dir = tmp.path().join("Root");
        let mount_dir = root_dir.join("disk");
        std::fs::create_dir_all(&mount_dir).unwrap();

        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "1".to_string(),
                name: "Root".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: root_dir.to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "m1".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        let now = Utc::now();
        store
            .note_skipped_path(root.id, "disk", SkipProblem::DiskFault, "eio", now)
            .unwrap();
        store
            .note_skipped_path(
                root.id,
                "disk/nested/a.bin",
                SkipProblem::DiskFault,
                "eio",
                now,
            )
            .unwrap();
        store
            .note_skipped_path(
                root.id,
                "disk_other/b.bin",
                SkipProblem::DiskFault,
                "eio",
                now,
            )
            .unwrap();

        let mounts = MountTable::from_mount_points([mount_dir]);
        store.note_mounted_disks(&mounts).unwrap();
        let due: Vec<String> = store
            .take_skipped_paths_to_retry(Utc::now() + chrono::Duration::seconds(1))
            .unwrap()
            .into_iter()
            .find(|(id, _)| *id == root.id)
            .map(|(_, paths)| paths)
            .unwrap_or_default();
        assert!(due.contains(&"disk".to_string()), "got {due:?}");
        assert!(
            due.contains(&"disk/nested/a.bin".to_string()),
            "got {due:?}"
        );
        assert!(
            !due.contains(&"disk_other/b.bin".to_string()),
            "sibling prefix must not be reset: {due:?}"
        );
    }

    #[test]
    fn test_is_autofs_mount_in_mountinfo_uses_byte_exact_octal_unescaper() {
        let mi = "\
28 1 259:2 / / rw,relatime - ext4 /dev/nvme0n1p2 rw
91 28 0:55 / /mnt/Auto\\040Caf\\303\\251 rw,relatime - autofs systemd-1 rw
92 28 0:56 / /mnt/bad\\400dir rw,relatime - autofs systemd-1 rw
";
        assert!(is_autofs_mount_in_mountinfo(
            mi,
            Path::new("/mnt/Auto Café/sub")
        ));
        assert!(is_autofs_mount_in_mountinfo(
            mi,
            Path::new("/mnt/bad\\400dir/file")
        ));
        assert!(!is_autofs_mount_in_mountinfo(
            mi,
            Path::new("/mnt/bad\0dir/file")
        ));
    }
}
