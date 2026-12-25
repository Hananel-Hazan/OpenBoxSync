//! What happens after the program's own records were damaged and an older copy took their place.

#[path = "support/synced_computer.rs"]
mod synced_computer;

use openboxsync_core::db::safe_copy::restore_safe_copy;
use openboxsync_core::db::{DbError, SyncMode};
use openboxsync_core::reconciler::DeselectDirtyPolicy;
use std::fs;
use synced_computer::{tree, Computer, ROOT};

/// The copy knows nothing about what happened on this computer since. A folder that was taken off
/// this computer looks deleted then, and Box may hold the only copy of it.
#[tokio::test]
async fn test_what_left_this_computer_since_the_copy_stays_on_box() {
    for mode in [SyncMode::ActiveTwoWay, SyncMode::LowFreqClone] {
        let computer = Computer::new(mode).await;
        {
            let mut state = computer.state.lock().unwrap();
            let folder = state.seed_folder(ROOT, "photos");
            state.seed_file(&folder.id, "a.jpg", b"photo".to_vec());
            state.seed_file(ROOT, "notes.txt", b"notes".to_vec());
        }
        computer.sync().await;
        assert!(computer.dir.join("photos/a.jpg").exists());
        computer.store().set_initialized(true).unwrap();
        assert!(computer.store().make_safe_copy().unwrap());
        computer
            .engine()
            .deselect_subtree_strict(&computer.root, "photos", DeselectDirtyPolicy::AbortIfDirty)
            .await
            .unwrap();
        assert!(!computer.dir.join("photos").exists());

        assert!(restore_safe_copy(&computer.db).unwrap().is_some());
        computer.sync().await;
        let all = tree(&[("notes.txt", b"notes"), ("photos/a.jpg", b"photo")]);
        assert_eq!(computer.on_box(), all, "{mode:?}");
        assert_eq!(computer.on_disk(), all, "{mode:?}");

        // From now on the records are right again.
        fs::remove_file(computer.dir.join("notes.txt")).unwrap();
        computer.sync().await;
        assert_eq!(computer.on_box(), tree(&[("photos/a.jpg", b"photo")]));
    }
}

/// Records that are a day behind would bring a disconnected folder back.
#[tokio::test]
async fn test_a_change_of_folders_or_rules_is_copied_at_once() {
    let computer = Computer::new(SyncMode::ActiveTwoWay).await;
    let store = computer.store();
    store.set_initialized(true).unwrap();
    assert!(store.refresh_safe_copy().unwrap());
    assert!(!store.refresh_safe_copy().unwrap());
    computer.ignore("*.bak");
    assert!(store.refresh_safe_copy().unwrap());
    assert!(!store.refresh_safe_copy().unwrap());
    store
        .set_sync_root_enabled(computer.root.id, false)
        .unwrap();
    assert!(store.refresh_safe_copy().unwrap());
    assert!(!store.refresh_safe_copy().unwrap());
}

/// Healthy records must not be replaced by older ones because the disk was busy or full.
#[test]
fn test_only_lost_records_count_as_damaged() {
    use rusqlite::ffi;
    let is_damage = |code| {
        let error = rusqlite::Error::SqliteFailure(ffi::Error::new(code), None);
        DbError::from(error).is_damage()
    };
    for lost in [
        ffi::SQLITE_CORRUPT,
        ffi::SQLITE_NOTADB,
        ffi::SQLITE_IOERR_READ,
    ] {
        assert!(is_damage(lost), "{lost}");
    }
    for fine in [
        ffi::SQLITE_BUSY,
        ffi::SQLITE_FULL,
        ffi::SQLITE_CANTOPEN,
        ffi::SQLITE_NOMEM,
        ffi::SQLITE_IOERR_LOCK,
        ffi::SQLITE_IOERR_WRITE,
    ] {
        assert!(!is_damage(fine), "{fine}");
    }
}
