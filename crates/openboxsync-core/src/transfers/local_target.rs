//! The last look at a local file before OpenBoxSync replaces or deletes it. A person can save a
//! file at any moment, also while a newer version is on its way from Box.

use super::{metadata_mtime_ns, TransferError};
use crate::db::{DbError, ItemType, StateStore, TrackedItem};
use crate::platform::{rename_with_lock_retry, to_os_fs_path};
use crate::reconciler::compute_sha1_hex_sync;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// What a download may do with the file that stands in its place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplacePolicy {
    /// Replace any file: the person chose the version on Box.
    AnyFile,
    /// Replace only content that Box already has. Anything else is
    /// [`TransferError::LocalTargetChanged`] and stays untouched.
    OnlySyncedContent,
    /// Keep content that Box does not have under this other name.
    KeepEditAs(PathBuf),
}

/// What stands at a local path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LocalTarget {
    Missing,
    Folder,
    /// A file whose content is known to be on Box.
    Synced,
    /// A file, or something else, that Box does not have.
    Edited,
}

struct KnownVersion {
    size: u64,
    mtime_ns: Option<i64>,
    sha1: Option<String>,
}

/// The versions of one file that can be replaced or deleted without losing anything.
#[derive(Default)]
pub(crate) struct SyncedVersions(Vec<KnownVersion>);

impl SyncedVersions {
    /// What was last synced at `rel_path`, and with the Box file `box_id`.
    pub(crate) fn load(
        store: &StateStore,
        sync_root_id: i64,
        rel_path: &str,
        box_id: &str,
    ) -> Result<Self, DbError> {
        let mut known = Self::default();
        if let Some(item) = store.get_tracked_item_by_rel_path(sync_root_id, rel_path)? {
            known.add_record(&item);
        }
        if !box_id.is_empty() {
            if let Some(item) = store.get_tracked_item_by_box_id(box_id)? {
                known.add_record(&item);
            }
        }
        Ok(known)
    }

    fn add_record(&mut self, item: &TrackedItem) {
        if item.item_type == ItemType::File {
            self.0.push(KnownVersion {
                size: item.size.max(0) as u64,
                mtime_ns: item.local_mtime_ns,
                sha1: item.sha1.clone(),
            });
        }
    }

    /// Adds content that is on Box without a record of it here.
    pub(crate) fn add_content(&mut self, size: u64, sha1: &str) {
        self.0.push(KnownVersion {
            size,
            mtime_ns: None,
            sha1: Some(sha1.to_string()),
        });
    }

    /// Looks at the disk, and reads the file only when its size fits and its time does not.
    pub(crate) fn inspect(&self, path: &Path) -> io::Result<LocalTarget> {
        let path = to_os_fs_path(path);
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(LocalTarget::Missing)
            }
            Err(err) => return Err(err),
        };
        if meta.is_dir() {
            return Ok(LocalTarget::Folder);
        }
        if !meta.file_type().is_file() {
            return Ok(LocalTarget::Edited);
        }
        let mtime_ns = metadata_mtime_ns(&meta);
        let same_size = || self.0.iter().filter(|known| known.size == meta.len());
        if same_size().any(|known| known.mtime_ns.is_some() && known.mtime_ns == mtime_ns) {
            return Ok(LocalTarget::Synced);
        }
        if same_size().all(|known| known.sha1.is_none()) {
            return Ok(LocalTarget::Edited);
        }
        let sha1 = compute_sha1_hex_sync(&path)?;
        // Still being written: whatever was read is not what is there now.
        let after = fs::symlink_metadata(&path)?;
        if after.len() != meta.len() || metadata_mtime_ns(&after) != mtime_ns {
            return Ok(LocalTarget::Edited);
        }
        let is_known = same_size()
            .filter_map(|known| known.sha1.as_deref())
            .any(|known| known.eq_ignore_ascii_case(&sha1));
        Ok(if is_known {
            LocalTarget::Synced
        } else {
            LocalTarget::Edited
        })
    }

    /// Whether the file at `path` must be kept under another name before it is replaced. An error
    /// means that it cannot be replaced at all.
    pub(crate) fn must_keep_edit(
        &self,
        path: &Path,
        rel_path: &str,
        policy: &ReplacePolicy,
    ) -> Result<bool, TransferError> {
        match (self.inspect(path)?, policy) {
            (LocalTarget::Folder, _) => Err(TransferError::Io(io::Error::new(
                io::ErrorKind::IsADirectory,
                format!("a folder is in the place of the file '{rel_path}'"),
            ))),
            (LocalTarget::Edited, ReplacePolicy::OnlySyncedContent) => {
                Err(TransferError::LocalTargetChanged {
                    rel_path: rel_path.to_string(),
                })
            }
            (LocalTarget::Edited, ReplacePolicy::KeepEditAs(_)) => Ok(true),
            _ => Ok(false),
        }
    }
}

/// How [`keep_under_second_name`] preserved the existing file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeptSecondNameKind {
    HardLinked,
    Renamed,
}

/// Gives the file a second name. The first one stays in place where the disk allows it, so a crash
/// before it is replaced loses nothing.
pub(crate) fn keep_under_second_name(path: &Path, second: &Path) -> io::Result<KeptSecondNameKind> {
    let (path, second) = (to_os_fs_path(path), to_os_fs_path(second));
    if let Some(parent) = second.parent() {
        fs::create_dir_all(parent)?;
    }
    if fs::symlink_metadata(&second).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("'{}' already exists", second.display()),
        ));
    }
    if fs::hard_link(&path, &second).is_ok() {
        return Ok(KeptSecondNameKind::HardLinked);
    }
    rename_with_lock_retry(&path, &second)?;
    Ok(KeptSecondNameKind::Renamed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn known(size: u64, mtime_ns: Option<i64>, sha1: &str) -> SyncedVersions {
        SyncedVersions(vec![KnownVersion {
            size,
            mtime_ns,
            sha1: Some(sha1.to_string()),
        }])
    }

    #[test]
    fn test_only_content_that_box_has_counts_as_synced() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("report.txt");
        let sha_of = |bytes: &[u8]| {
            fs::write(&file, bytes).unwrap();
            compute_sha1_hex_sync(&file).unwrap()
        };
        let old = sha_of(b"old text");
        let new = sha_of(b"new text");
        let mtime = metadata_mtime_ns(&fs::metadata(&file).unwrap());

        // The same size as the last synced version, but other content.
        assert_eq!(
            known(8, Some(1), &old).inspect(&file).unwrap(),
            LocalTarget::Edited
        );
        // The time is the same: nobody touched it since.
        assert_eq!(
            known(8, mtime, &old).inspect(&file).unwrap(),
            LocalTarget::Synced
        );
        // Only the time changed (copied back, touched).
        assert_eq!(
            known(8, Some(1), &new.to_uppercase())
                .inspect(&file)
                .unwrap(),
            LocalTarget::Synced
        );
        assert_eq!(
            SyncedVersions::default().inspect(&file).unwrap(),
            LocalTarget::Edited
        );
        assert_eq!(
            known(8, Some(1), &old)
                .inspect(&dir.path().join("gone/report.txt"))
                .unwrap(),
            LocalTarget::Missing
        );
        assert_eq!(
            known(8, Some(1), &old).inspect(dir.path()).unwrap(),
            LocalTarget::Folder
        );

        let decide = |path: &Path, policy| {
            known(8, Some(1), &old).must_keep_edit(path, "report.txt", &policy)
        };
        let copy = dir.path().join("copies/report (copy).txt");
        assert!(matches!(
            decide(&file, ReplacePolicy::OnlySyncedContent),
            Err(TransferError::LocalTargetChanged { .. })
        ));
        assert!(!decide(&file, ReplacePolicy::AnyFile).unwrap());
        assert!(decide(&file, ReplacePolicy::KeepEditAs(copy.clone())).unwrap());
        for policy in [
            ReplacePolicy::AnyFile,
            ReplacePolicy::KeepEditAs(copy.clone()),
        ] {
            assert!(matches!(
                decide(dir.path(), policy),
                Err(TransferError::Io(err)) if err.kind() == io::ErrorKind::IsADirectory
            ));
        }

        keep_under_second_name(&file, &copy).unwrap();
        assert_eq!(fs::read(&copy).unwrap(), b"new text");
        assert!(
            keep_under_second_name(&file, &copy).is_err(),
            "an earlier copy is never replaced"
        );
    }
}
