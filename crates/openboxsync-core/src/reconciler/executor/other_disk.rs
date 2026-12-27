//! A rename on Box can lead to another disk here: a drive mounted inside the synced folder, or a
//! part of the disk that counts as its own. Then the item is copied, and removed at its old place
//! once the copy is safely on the disk.

use crate::platform::to_os_fs_path;
use crate::platform::{copy_tree, sync_tree};
use crate::transfers::boxpart_path_for;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub(super) fn move_to_other_disk(src: &Path, dst: &Path) -> io::Result<()> {
    let half_done = to_os_fs_path(&boxpart_path_for(dst));
    remove_any(&half_done)?;
    let src = to_os_fs_path(src);
    let mut items = Vec::new();
    list_tree(&src, &mut items)?;
    let copied = copy_tree(&src, &half_done)
        .and_then(|()| sync_tree(&half_done))
        .and_then(|()| crate::platform::rename_with_lock_retry(&half_done, &to_os_fs_path(dst)));
    if let Err(err) = copied {
        let _ = remove_any(&half_done);
        return Err(err);
    }
    // Folders were listed before their content. What was saved there meanwhile stays.
    for (path, before) in items.iter().rev() {
        let is_same = fs::symlink_metadata(path).is_ok_and(|now| {
            now.is_dir()
                || (now.len() == before.len() && now.modified().ok() == before.modified().ok())
        });
        if is_same {
            let _ = remove_one(path);
        }
    }
    Ok(())
}

fn list_tree(path: &Path, items: &mut Vec<(PathBuf, fs::Metadata)>) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    let is_dir = meta.is_dir();
    items.push((path.to_path_buf(), meta));
    if is_dir {
        for entry in fs::read_dir(path)? {
            list_tree(&entry?.path(), items)?;
        }
    }
    Ok(())
}

fn remove_one(path: &Path) -> io::Result<()> {
    if fs::symlink_metadata(path)?.is_dir() {
        fs::remove_dir(path)
    } else {
        crate::platform::remove_file_with_lock_retry(path)
    }
}

fn remove_any(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => crate::platform::remove_dir_all_with_lock_retry(path),
        Ok(_) => crate::platform::remove_file_with_lock_retry(path),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_folder_moves_with_its_times_and_a_half_copy_left_by_a_kill_is_replaced() {
        let tmp = TempDir::new().unwrap();
        let (src, dst) = (tmp.path().join("old"), tmp.path().join("disk/new"));
        fs::create_dir_all(src.join("deep/empty")).unwrap();
        fs::create_dir_all(boxpart_path_for(&dst).join("stale")).unwrap();
        fs::write(src.join("deep/a.txt"), b"a").unwrap();
        let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
        fs::File::options()
            .write(true)
            .open(src.join("deep/a.txt"))
            .and_then(|f| f.set_modified(time))
            .unwrap();

        move_to_other_disk(&src, &dst).unwrap();
        assert!(!src.exists());
        assert!(!boxpart_path_for(&dst).exists());
        assert!(dst.join("deep/empty").is_dir());
        assert!(!dst.join("stale").exists());
        let copy = dst.join("deep/a.txt");
        assert_eq!(fs::read(&copy).unwrap(), b"a");
        assert_eq!(fs::metadata(&copy).unwrap().modified().unwrap(), time);

        // The same for a single file.
        let back = tmp.path().join("b.txt");
        move_to_other_disk(&copy, &back).unwrap();
        assert!(!copy.exists());
        assert_eq!(fs::metadata(&back).unwrap().modified().unwrap(), time);
    }
}
