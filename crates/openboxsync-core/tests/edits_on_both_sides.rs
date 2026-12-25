//! People edit, rename and delete at any moment, on this computer and on Box, also while a sync
//! runs. Whatever Box does not have yet must survive, and nobody gets needless copies.

use openboxsync_core::db::SyncMode;
use std::fs;

#[path = "support/synced_computer.rs"]
mod synced_computer;
use synced_computer::*;

const MODES: [SyncMode; 2] = [SyncMode::ActiveTwoWay, SyncMode::LowFreqClone];

/// A synced folder with these files.
async fn synced(mode: SyncMode, files: &[(&str, &[u8])]) -> Computer {
    let pc = Computer::new(mode).await;
    for (rel, bytes) in files {
        pc.save(rel, bytes);
    }
    pc.sync().await;
    pc.assert_everywhere(files);
    pc
}

/// What the program does on news from Box in this kind of folder.
async fn news_from_box(pc: &Computer) {
    match pc.root.sync_mode {
        SyncMode::LowFreqClone => pc.sync_from_box().await,
        _ => pc.sync().await,
    }
}

/// Both sides have `rel` with the version from Box, and beside it one copy with the local edit.
#[track_caller]
fn assert_kept_both(pc: &Computer, rel: &str, from_box: &[u8], edited_here: &[u8]) {
    let disk = pc.on_disk();
    assert_eq!(pc.on_box(), disk);
    assert_eq!(disk.get(rel).map(Vec::as_slice), Some(from_box));
    let copies: Vec<_> = disk.iter().filter(|(name, _)| *name != rel).collect();
    assert_eq!(copies.len(), 1, "{:?}", disk.keys());
    assert!(copies[0].0.contains("conflicted copy"), "{}", copies[0].0);
    assert_eq!(copies[0].1, edited_here);
}

#[tokio::test]
async fn test_edit_during_the_download_of_a_newer_version_is_kept() {
    for mode in MODES {
        for size in [SMALL, CHUNKED] {
            let (v1, v2, v3) = (content(size, 1), content(size, 2), content(size, 3));
            let pc = synced(mode, &[("report.bin", &v1)]).await;
            pc.change_on_box(&pc.box_id("report.bin"), &v2);
            let (path, edit) = (pc.dir.join("report.bin"), v3.clone());
            pc.during_download(move || fs::write(path, edit).unwrap());
            news_from_box(&pc).await;
            pc.sync().await;
            assert_kept_both(&pc, "report.bin", &v2, &v3);
        }
    }
}

#[tokio::test]
async fn test_earlier_edit_and_newer_version_on_box_are_both_kept() {
    let (v1, v2, v3) = (content(SMALL, 1), content(SMALL, 2), content(SMALL, 3));
    for mode in MODES {
        let pc = synced(mode, &[("a/report.bin", &v1)]).await;
        pc.save("a/report.bin", &v3);
        pc.change_on_box(&pc.box_id("a/report.bin"), &v2);
        news_from_box(&pc).await;
        pc.sync().await;
        assert_kept_both(&pc, "a/report.bin", &v2, &v3);
    }
}

#[tokio::test]
async fn test_new_file_with_the_same_name_on_both_sides_is_kept_twice_only_if_it_differs() {
    let (mine, theirs) = (content(SMALL, 1), content(SMALL, 2));
    for mode in MODES {
        let pc = synced(mode, &[]).await;
        pc.save("plan.bin", &mine);
        pc.state
            .lock()
            .unwrap()
            .seed_file(ROOT, "plan.bin", theirs.clone());
        news_from_box(&pc).await;
        pc.sync().await;
        assert_kept_both(&pc, "plan.bin", &theirs, &mine);

        let pc = synced(mode, &[]).await;
        pc.save("plan.bin", &mine);
        pc.state
            .lock()
            .unwrap()
            .seed_file(ROOT, "plan.bin", mine.clone());
        news_from_box(&pc).await;
        pc.sync().await;
        pc.assert_everywhere(&[("plan.bin", &mine)]);
    }
}

#[tokio::test]
async fn test_same_edit_on_both_sides_makes_no_copy() {
    let (v1, v2) = (content(SMALL, 1), content(SMALL, 2));
    for mode in MODES {
        let pc = synced(mode, &[("report.bin", &v1)]).await;
        pc.save("report.bin", &v2);
        pc.change_on_box(&pc.box_id("report.bin"), &v2);
        news_from_box(&pc).await;
        pc.sync().await;
        pc.assert_everywhere(&[("report.bin", &v2)]);
    }
}

#[tokio::test]
async fn test_an_outage_during_a_conflict_leaves_the_edit_in_its_place() {
    let (v1, v2, v3) = (content(SMALL, 1), content(SMALL, 2), content(SMALL, 3));
    // Box is down, or the file is away for a moment.
    for (status, is_outage) in [(503, true), (404, false)] {
        let pc = synced(SyncMode::ActiveTwoWay, &[("report.bin", &v1)]).await;
        pc.save("report.bin", &v3);
        let id = pc.box_id("report.bin");
        pc.change_on_box(&id, &v2);
        let download = ("GET".to_string(), format!("/2.0/files/{id}/content"));
        pc.state.lock().unwrap().refused.insert(download, status);
        let result = pc.engine().reconcile_and_sync_root(&pc.root, true).await;
        assert_eq!(result.is_err(), is_outage, "{result:?}");
        assert_eq!(pc.on_disk(), tree(&[("report.bin", &v3)]));

        pc.state.lock().unwrap().refused.clear();
        pc.sync().await;
        assert_kept_both(&pc, "report.bin", &v2, &v3);
    }
}

#[tokio::test]
async fn test_edited_file_survives_its_deletion_on_box() {
    let (v1, v2) = (content(SMALL, 1), content(SMALL, 2));
    for mode in MODES {
        let files: [(&str, &[u8]); 3] = [("p/a.bin", &v1), ("p/b.bin", &v1), ("p/sub/c.bin", &v1)];
        let pc = synced(mode, &files).await;
        pc.save("p/a.bin", &v2);
        pc.delete_on_box("p");
        news_from_box(&pc).await;
        assert_eq!(pc.on_disk(), tree(&[("p/a.bin", &v2)]));
        pc.sync().await;
        pc.assert_everywhere(&[("p/a.bin", &v2)]);
        assert!(!pc.dir.join("p/sub").exists());
    }
}

#[tokio::test]
async fn test_deleted_folder_keeps_what_box_never_had_and_does_not_come_back_on_box() {
    let v1 = content(SMALL, 1);
    for mode in MODES {
        let pc = synced(mode, &[("p/a.bin", &v1), ("q/b.bin", &v1)]).await;
        pc.ignore("*.log");
        pc.save("p/logs/run.log", b"only here");
        pc.save("q/Thumbs.db", b"worthless");
        pc.sync().await;
        pc.delete_on_box("p");
        pc.delete_on_box("q");
        news_from_box(&pc).await;
        for _ in 0..2 {
            assert_eq!(pc.on_disk(), tree(&[("p/logs/run.log", b"only here")]));
            assert!(!pc.dir.join("q").exists());
            assert_eq!(pc.folders_on_box(), Vec::<String>::new());
            pc.sync().await;
        }

        // Work goes on in the folder that stayed.
        pc.save("p/new.bin", &v1);
        pc.sync().await;
        assert_eq!(pc.on_box(), tree(&[("p/new.bin", &v1)]));
        pc.sync().await;
        assert_eq!(pc.folders_on_box(), ["p"], "the logs are still nobody's");
    }
}

#[tokio::test]
async fn test_edit_follows_a_file_that_was_renamed_on_box() {
    let (v1, v2) = (content(SMALL, 1), content(SMALL, 2));
    for mode in MODES {
        for to in ["renamed.bin", "archive/report.bin"] {
            let pc = synced(mode, &[("report.bin", &v1), ("archive/old.bin", &v1)]).await;
            pc.save("report.bin", &v2);
            pc.move_on_box("report.bin", to);
            news_from_box(&pc).await;
            assert_eq!(pc.on_disk()[to], v2);
            pc.sync().await;
            pc.assert_everywhere(&[(to, &v2), ("archive/old.bin", &v1)]);
        }
    }
}

#[tokio::test]
async fn test_edits_follow_files_that_swapped_their_names_on_box() {
    let (a1, a2) = (content(SMALL, 1), content(SMALL, 2));
    let (b1, b2) = (content(SMALL, 3), content(SMALL, 4));
    let pc = synced(SyncMode::ActiveTwoWay, &[("a.bin", &a1), ("b.bin", &b1)]).await;
    pc.save("a.bin", &a2);
    pc.save("b.bin", &b2);
    pc.move_on_box("a.bin", "x.bin");
    pc.move_on_box("b.bin", "a.bin");
    pc.move_on_box("x.bin", "b.bin");
    pc.sync().await;
    pc.sync().await;
    pc.assert_everywhere(&[("a.bin", &b2), ("b.bin", &a2)]);
}

#[tokio::test]
async fn test_rename_on_one_side_and_edits_on_both_keep_both_versions_under_the_new_name() {
    let (v1, v2, v3) = (content(SMALL, 1), content(SMALL, 2), content(SMALL, 3));
    for mode in MODES {
        let pc = synced(mode, &[("report.bin", &v1)]).await;
        pc.save("report.bin", &v3);
        pc.change_on_box(&pc.box_id("report.bin"), &v2);
        pc.move_on_box("report.bin", "final.bin");
        news_from_box(&pc).await;
        pc.sync().await;
        assert_kept_both(&pc, "final.bin", &v2, &v3);
    }

    let pc = synced(SyncMode::ActiveTwoWay, &[("report.bin", &v1)]).await;
    pc.change_on_box(&pc.box_id("report.bin"), &v2);
    pc.rename("report.bin", "final.bin");
    pc.save("final.bin", &v3);
    pc.sync().await;
    pc.sync().await;
    assert_kept_both(&pc, "final.bin", &v2, &v3);
}

#[tokio::test]
async fn test_rename_here_and_edit_on_box_come_together() {
    let (v1, v2) = (content(SMALL, 1), content(SMALL, 2));
    let pc = synced(SyncMode::ActiveTwoWay, &[("report.bin", &v1)]).await;
    pc.rename("report.bin", "final.bin");
    pc.change_on_box(&pc.box_id("report.bin"), &v2);
    pc.sync().await;
    pc.assert_everywhere(&[("final.bin", &v2)]);
}

#[tokio::test]
async fn test_rename_on_box_never_replaces_a_file_that_appears_under_that_name() {
    let (v1, mine) = (content(SMALL, 1), content(SMALL, 2));
    let pc = synced(SyncMode::ActiveTwoWay, &[("report.bin", &v1)]).await;
    pc.move_on_box("report.bin", "final.bin");
    let (path, edit) = (pc.dir.join("final.bin"), mine.clone());
    let engine = pc
        .engine()
        .with_local_write_hook(std::sync::Arc::new(move |_, rel, _| {
            if rel == Some("final.bin") {
                let _ = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                    .and_then(|mut file| std::io::Write::write_all(&mut file, &edit));
            }
        }));
    let interrupted = engine.reconcile_and_sync_root(&pc.root, true).await;
    assert!(interrupted.is_err(), "the comparison was already outdated");
    pc.sync().await;
    pc.sync().await;
    assert_kept_both(&pc, "final.bin", &v1, &mine);
}

#[tokio::test]
async fn test_a_shared_link_or_description_moves_no_content() {
    let (v1, v2) = (content(SMALL, 1), content(SMALL, 2));
    for mode in MODES {
        let pc = synced(mode, &[("report.bin", &v1)]).await;
        let id = pc.box_id("report.bin");
        pc.state.lock().unwrap().files.get_mut(&id).unwrap().etag += 1;
        pc.during_download(|| panic!("nothing to download"));
        news_from_box(&pc).await;
        assert!(pc.at_download.lock().unwrap().take().is_some());

        pc.save("report.bin", &v2);
        pc.sync().await;
        pc.assert_everywhere(&[("report.bin", &v2)]);
    }
}
