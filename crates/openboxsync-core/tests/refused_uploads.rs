//! What Box refuses stays on the list the user sees until it is solved, and holds up nothing else.
//! What it lost is sent again.

use openboxsync_core::db::SyncMode;
use std::collections::BTreeSet;

#[path = "support/synced_computer.rs"]
mod synced_computer;
use synced_computer::*;

/// The files of a large folder are sent in groups.
#[tokio::test]
async fn test_refused_files_of_a_large_folder_stay_on_the_list_and_are_not_sent_again() {
    let pc = Computer::new(SyncMode::BackupUploadOnly).await;
    let mut expected = BTreeSet::new();
    for folder in ["", "sub/"] {
        for n in 0..7 {
            let rel = format!("{folder}f{n}.bin");
            pc.save(&rel, &content(SMALL, 1));
            expected.insert(rel);
        }
    }
    let upload = ("POST".to_string(), "/api/2.0/files/content".to_string());
    pc.state.lock().unwrap().refused.insert(upload, 403);
    let attempts = async || {
        let requests = pc.server.received_requests().await.unwrap();
        let sent = |r: &&wiremock::Request| r.url.path() == "/api/2.0/files/content";
        requests.iter().filter(sent).count()
    };
    let engine = pc
        .engine()
        .with_backup_subtree_checkpoint_threshold(1)
        .with_backup_streaming_window_size(2);
    let mut attempts_before = 0;
    for pass in 1..=3 {
        engine
            .reconcile_local_full_disk_diff(&pc.root)
            .await
            .unwrap();
        let refused = pc.store().list_all_rejected_uploads().unwrap();
        let refused: BTreeSet<_> = refused.into_iter().map(|r| r.rel_path).collect();
        assert_eq!(refused, expected, "after pass {pass}");
        if pass > 1 {
            assert_eq!(attempts().await, attempts_before, "sent again");
        }
        attempts_before = attempts().await;
    }
}

/// A backup is not told about deletions on Box; it runs into them.
#[tokio::test]
async fn test_a_folder_deleted_on_box_is_backed_up_again() {
    let v1 = content(SMALL, 1);
    let v2 = content(SMALL, 2);
    for change in ["new file", "edited file", "new folder"] {
        let pc = Computer::new(SyncMode::BackupUploadOnly).await;
        pc.save("top.bin", &v1);
        pc.save("a/b/one.bin", &v1);
        pc.save("a/c/two.bin", &v1);
        pc.engine()
            .reconcile_local_full_disk_diff(&pc.root)
            .await
            .unwrap();
        pc.delete_on_box("a");
        let changed = match change {
            "new file" => "a/b/three.bin",
            "edited file" => "a/b/one.bin",
            _ => "a/b/d/three.bin",
        };
        pc.save(changed, &v2);

        let mut last = Ok(());
        for _ in 0..3 {
            let pass = pc.engine().reconcile_local_full_disk_diff(&pc.root).await;
            last = pass.map(|_| ());
        }
        last.unwrap_or_else(|err| panic!("{change}: {err}"));
        assert_eq!(pc.on_box(), pc.on_disk(), "{change}");
    }
}

/// When the news of the deletion was missed, a full comparison has to settle it.
#[tokio::test]
async fn test_a_missed_deletion_of_a_folder_on_box_does_not_block_a_two_way_folder() {
    let pc = Computer::new(SyncMode::ActiveTwoWay).await;
    pc.save("top.bin", &content(SMALL, 1));
    pc.save("a/b/one.bin", &content(SMALL, 1));
    pc.sync().await;
    pc.delete_on_box("a");
    pc.save("a/b/three.bin", &content(SMALL, 2));

    let first = pc.engine().reconcile_local_full_disk_diff(&pc.root).await;
    assert!(first.is_err(), "nothing told it that the folder is gone");
    let root = pc.store().get_sync_root(pc.root.id).unwrap().unwrap();
    assert_eq!(root.last_full_scan_at, None, "a full comparison is due");
    pc.sync().await;
    pc.sync().await;
    assert_eq!(pc.on_box(), pc.on_disk());
    assert!(pc.on_disk().contains_key("a/b/three.bin"));
}

/// Files from old disks and archives can have names that are no text at all.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_a_file_whose_name_is_no_text_is_on_the_list() {
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::OsStr::from_bytes(b"caf\xe9.txt");
    for (mode, threshold) in [
        (SyncMode::ActiveTwoWay, 1_000),
        (SyncMode::BackupUploadOnly, 1_000),
        (SyncMode::BackupUploadOnly, 1),
    ] {
        let pc = Computer::new(mode).await;
        pc.save("docs/good.txt", b"good");
        let bad = std::path::Path::new(&pc.root.local_path)
            .join("docs")
            .join(name);
        std::fs::write(&bad, b"text").unwrap();
        let sync = async || {
            pc.engine()
                .with_backup_subtree_checkpoint_threshold(threshold)
                .reconcile_local_full_disk_diff(&pc.root)
                .await
                .unwrap();
            let listed = pc
                .store()
                .list_rejected_uploads_for_root(pc.root.id)
                .unwrap();
            listed.into_iter().map(|r| r.rel_path).collect::<Vec<_>>()
        };
        for _ in 0..2 {
            assert_eq!(
                sync().await,
                ["docs/caf\u{fffd}.txt"],
                "{mode:?} {threshold}"
            );
        }
        assert!(pc.on_box().contains_key("docs/good.txt"));

        std::fs::rename(&bad, bad.with_file_name("cafe.txt")).unwrap();
        assert!(sync().await.is_empty(), "{mode:?} {threshold}");
        assert!(pc.on_box().contains_key("docs/cafe.txt"));
    }
}
