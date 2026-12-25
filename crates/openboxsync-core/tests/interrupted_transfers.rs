//! The program can die after a transfer took effect and before it was recorded. The next start must
//! recognize that work as its own: no conflicted copies, no names that come back, nothing lost.

use openboxsync_core::db::{DirtyStagingState, SyncMode};
use openboxsync_core::hydration::{DirtyFlushOutcome, HydrationCacheManager, RemoteFileSpec};
use openboxsync_core::transfers::boxpart_path_for;
use std::fs;
use std::sync::Arc;

#[path = "support/synced_computer.rs"]
mod synced_computer;
use synced_computer::*;

#[tokio::test]
async fn test_new_file_renamed_after_unrecorded_upload_keeps_only_its_new_name() {
    for len in [SMALL, CHUNKED] {
        let mut pc = Computer::new(SyncMode::ActiveTwoWay).await;
        let v1 = content(len, 1);
        pc.save("sub/draft.bin", &v1);
        pc.sync().await;
        pc.save("sub/new.bin", &v1);
        pc.sync_killed_after_upload().await;
        let id = pc.box_id("sub/new.bin");

        pc.rename("sub/new.bin", "sub/final.bin");
        pc.sync().await;
        pc.assert_everywhere(&[("sub/draft.bin", &v1), ("sub/final.bin", &v1)]);
        assert_eq!(
            pc.box_id("sub/final.bin"),
            id,
            "sent again instead of renamed"
        );
        assert_eq!(pc.unconfirmed(), 0);
    }
}

#[tokio::test]
async fn test_edited_file_renamed_after_unrecorded_upload_keeps_only_its_new_name() {
    for len in [SMALL, CHUNKED] {
        let mut pc = Computer::new(SyncMode::ActiveTwoWay).await;
        pc.save("report.bin", &content(len, 1));
        pc.sync().await;
        let id = pc.box_id("report.bin");
        let v2 = content(len, 2);
        pc.save("report.bin", &v2);
        pc.sync_killed_after_upload().await;

        pc.rename("report.bin", "report final.bin");
        pc.sync().await;
        pc.assert_everywhere(&[("report final.bin", &v2)]);
        assert_eq!(pc.box_id("report final.bin"), id);
        assert_eq!(pc.unconfirmed(), 0);
    }
}

#[tokio::test]
async fn test_file_deleted_after_unrecorded_upload_stays_deleted() {
    let mut pc = Computer::new(SyncMode::ActiveTwoWay).await;
    let v1 = content(SMALL, 1);
    pc.save("kept.bin", &v1);
    pc.save("edited.bin", &v1);
    pc.sync().await;

    pc.save("edited.bin", &content(SMALL, 2));
    pc.sync_killed_after_upload().await;
    fs::remove_file(pc.dir.join("edited.bin")).unwrap();
    pc.sync().await;
    pc.assert_everywhere(&[("kept.bin", &v1)]);

    pc.save("new.bin", &v1);
    pc.sync_killed_after_upload().await;
    fs::remove_file(pc.dir.join("new.bin")).unwrap();
    pc.sync().await;
    pc.assert_everywhere(&[("kept.bin", &v1)]);
}

#[tokio::test]
async fn test_file_edited_again_after_unrecorded_upload_is_not_a_conflict() {
    for len in [SMALL, CHUNKED] {
        let mut pc = Computer::new(SyncMode::ActiveTwoWay).await;
        pc.save("a.bin", &content(len, 1));
        pc.sync().await;
        let id = pc.box_id("a.bin");
        pc.save("a.bin", &content(len, 2));
        pc.sync_killed_after_upload().await;
        let v3 = content(len, 3);
        pc.save("a.bin", &v3);
        pc.sync().await;
        pc.assert_everywhere(&[("a.bin", &v3)]);
        assert_eq!(pc.box_id("a.bin"), id);
    }
}

#[tokio::test]
async fn test_unrecorded_upload_is_settled_after_an_outage_not_guessed_during_it() {
    let mut pc = Computer::new(SyncMode::ActiveTwoWay).await;
    let v1 = content(SMALL, 1);
    pc.save("old name.bin", &v1);
    pc.sync_killed_after_upload().await;
    pc.rename("old name.bin", "new name.bin");

    pc.state.lock().unwrap().offline = true;
    let offline = pc.engine().reconcile_and_sync_root(&pc.root, true).await;
    assert!(
        offline.is_err(),
        "the pass must wait for an answer from Box"
    );
    assert_eq!(pc.unconfirmed(), 1);

    pc.state.lock().unwrap().offline = false;
    pc.sync().await;
    pc.assert_everywhere(&[("new name.bin", &v1)]);
}

#[tokio::test]
async fn test_someone_elses_change_over_an_unrecorded_upload_is_never_overwritten() {
    let mut pc = Computer::new(SyncMode::ActiveTwoWay).await;
    pc.save("shared.bin", &content(SMALL, 1));
    pc.sync().await;
    let id = pc.box_id("shared.bin");
    pc.save("shared.bin", &content(SMALL, 2));
    pc.sync_killed_after_upload().await;
    let theirs = content(SMALL, 9);
    pc.change_on_box(&id, &theirs);
    let mine = content(SMALL, 3);
    pc.save("shared.bin", &mine);
    pc.sync().await;

    let on_box = pc.on_box();
    assert_eq!(
        on_box.len(),
        2,
        "both versions are kept: {:?}",
        on_box.keys()
    );
    assert!(on_box["shared.bin"] == theirs);
    assert!(on_box.values().any(|bytes| *bytes == mine));
    assert!(pc.on_disk() == on_box);
}

#[tokio::test]
async fn test_unrecorded_download_changed_again_on_box_is_not_a_conflict() {
    let pc = Computer::new(SyncMode::ActiveTwoWay).await;
    pc.save("theirs.bin", &content(SMALL, 1));
    pc.sync().await;
    let id = pc.box_id("theirs.bin");
    pc.change_on_box(&id, &content(SMALL, 2));
    pc.download_killed_before_record("theirs.bin", &id);
    let v3 = content(SMALL, 3);
    pc.change_on_box(&id, &v3);
    pc.sync().await;
    pc.assert_everywhere(&[("theirs.bin", &v3)]);
    assert_eq!(pc.unconfirmed(), 0);
}

#[tokio::test]
async fn test_unrecorded_download_edited_renamed_or_kept_by_the_user() {
    let pc = Computer::new(SyncMode::ActiveTwoWay).await;
    let v1 = content(SMALL, 1);
    let mut ids = Vec::new();
    for name in ["edited.bin", "renamed.bin", "kept.bin"] {
        let file = pc.state.lock().unwrap().seed_file(ROOT, name, v1.clone());
        pc.download_killed_before_record(name, &file.id);
        ids.push(file.id);
    }
    let mine = content(SMALL, 5);
    pc.save("edited.bin", &mine);
    pc.rename("renamed.bin", "renamed by me.bin");
    pc.sync().await;
    pc.assert_everywhere(&[
        ("edited.bin", &mine),
        ("kept.bin", &v1),
        ("renamed by me.bin", &v1),
    ]);
    assert_eq!(pc.box_id("edited.bin"), ids[0]);
    assert_eq!(pc.box_id("renamed by me.bin"), ids[1]);
}

/// Killed before the rename: the finished `.boxpart` is still there. Nothing may be concluded from
/// it, above all not that the user deleted the file.
#[tokio::test]
async fn test_download_that_never_reached_its_place_is_simply_repeated() {
    let pc = Computer::new(SyncMode::ActiveTwoWay).await;
    pc.save("old.bin", &content(SMALL, 1));
    pc.sync().await;
    let old_id = pc.box_id("old.bin");
    let v2 = content(SMALL, 2);
    pc.change_on_box(&old_id, &v2);
    let new = pc
        .state
        .lock()
        .unwrap()
        .seed_file(ROOT, "new.bin", v2.clone());
    for (rel, id) in [("old.bin", &old_id), ("new.bin", &new.id)] {
        let partial = boxpart_path_for(&pc.dir.join(rel));
        fs::write(&partial, &v2).unwrap();
        pc.note_download(rel, id, &partial);
    }
    pc.sync().await;
    pc.assert_everywhere(&[("new.bin", &v2), ("old.bin", &v2)]);
    assert_eq!(pc.unconfirmed(), 0);
}

#[tokio::test]
async fn test_normal_transfers_leave_no_notes_and_backups_never_write_any() {
    let pc = Computer::new(SyncMode::ActiveTwoWay).await;
    for (name, len) in [("small.bin", SMALL), ("large.bin", CHUNKED)] {
        pc.save(name, &content(len, 1));
    }
    pc.state
        .lock()
        .unwrap()
        .seed_file(ROOT, "from box.bin", content(SMALL, 4));
    pc.sync().await;
    assert_eq!(pc.on_disk().len(), 3);
    assert_eq!(pc.unconfirmed(), 0);

    let mut backup = Computer::new(SyncMode::BackupUploadOnly).await;
    backup.save("a.bin", &content(SMALL, 1));
    let left_behind = backup.tmp.path().join("killed.db");
    *backup.kill_at_upload.lock().unwrap() = Some((backup.db.clone(), left_behind.clone()));
    let engine = backup.engine();
    engine
        .reconcile_local_full_disk_diff(&backup.root)
        .await
        .unwrap();
    backup.db = left_behind;
    assert_eq!(backup.unconfirmed(), 0);
    let engine = backup.engine();
    engine
        .reconcile_local_full_disk_diff(&backup.root)
        .await
        .unwrap();
    backup.assert_everywhere(&[("a.bin", &content(SMALL, 1))]);
}

async fn stage_online_edit(online: &Arc<HydrationCacheManager>, spec: &RemoteFileSpec, new: &[u8]) {
    let writer = online.open_writable_existing(spec, true).await.unwrap();
    writer.write_at(0, new).unwrap();
    writer.sync_and_close().unwrap();
}

fn assert_uploaded(outcome: &DirtyFlushOutcome) {
    assert!(
        matches!(outcome, DirtyFlushOutcome::Uploaded { .. }),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn test_online_edit_whose_upload_was_not_recorded_is_finished_without_a_copy() {
    let pc = Computer::new(SyncMode::OnlineOnly).await;
    let (v1, v2, v3) = (content(50, 1), content(60, 2), content(70, 3));
    for name in ["same.bin", "edited again.bin"] {
        let seeded = pc.state.lock().unwrap().seed_file(ROOT, name, v1.clone());
        let spec = pc.spec(name);
        // Box got the second version, and the program died before it could record that.
        pc.note_upload(name, Some(&seeded.id), &v2);
        pc.change_on_box(&seeded.id, &v2);
        let newest = if name == "same.bin" { &v2 } else { &v3 };
        let online = pc.online();
        stage_online_edit(&online, &spec, newest).await;
        assert_uploaded(&online.flush_dirty_file(pc.root.id, name).await.unwrap());
        assert_eq!(pc.box_id(name), seeded.id);
    }
    assert!(pc.on_box() == tree(&[("edited again.bin", &v3), ("same.bin", &v2)]));
    assert_eq!(pc.unconfirmed(), 0);
}

#[tokio::test]
async fn test_new_online_file_whose_upload_was_not_recorded_is_finished_without_a_copy() {
    let pc = Computer::new(SyncMode::OnlineOnly).await;
    let (v1, v2) = (content(50, 1), content(60, 2));
    pc.state
        .lock()
        .unwrap()
        .seed_file(ROOT, "new.bin", v1.clone());
    pc.note_upload("new.bin", None, &v1);
    let online = pc.online();
    let writer = online
        .open_writable_new(pc.root.id, ROOT, "new.bin", true)
        .await
        .unwrap();
    writer.write_at(0, &v2).unwrap();
    writer.sync_and_close().unwrap();
    assert_uploaded(
        &online
            .flush_dirty_file(pc.root.id, "new.bin")
            .await
            .unwrap(),
    );
    assert!(pc.on_box() == tree(&[("new.bin", &v2)]));
}

#[tokio::test]
async fn test_online_file_deleted_here_during_its_upload_stays_deleted() {
    let pc = Computer::new(SyncMode::OnlineOnly).await;
    let seeded = {
        let mut state = pc.state.lock().unwrap();
        state.seed_file(ROOT, "a.txt", content(50, 1))
    };
    let online = pc.online();
    stage_online_edit(&online, &pc.spec("a.txt"), &content(60, 2)).await;
    let (state, store, root_id) = (Arc::clone(&pc.state), pc.store(), pc.root.id);
    pc.during_upload(move || {
        state.lock().unwrap().files.remove(&seeded.id);
        store
            .delete_dirty_staging_by_rel_path(root_id, "a.txt")
            .unwrap();
    });
    assert!(online.flush_dirty_file(pc.root.id, "a.txt").await.is_err());
    online.flush_all_dirty_files().await.unwrap();
    assert!(pc.on_box().is_empty(), "{:?}", pc.on_box().keys());
}

/// Without a connection, a file is edited and renamed, and another one takes its name.
#[tokio::test]
async fn test_online_file_renamed_offline_makes_way_for_the_next_one() {
    let pc = Computer::new(SyncMode::OnlineOnly).await;
    let (v1, v2, other) = (content(50, 1), content(60, 2), content(70, 3));
    pc.state.lock().unwrap().seed_file(ROOT, "a.txt", v1);
    let id = pc.box_id("a.txt");
    let online = pc.online();
    stage_online_edit(&online, &pc.spec("a.txt"), &v2).await;
    online
        .rebind_dirty_staging_target(pc.root.id, "a.txt", "old.txt", ROOT, None)
        .await
        .unwrap();
    let writer = online
        .open_writable_new(pc.root.id, ROOT, "a.txt", true)
        .await
        .unwrap();
    writer.write_at(0, &other).unwrap();
    writer.sync_and_close().unwrap();
    for (rel, flushed) in online.flush_all_dirty_files().await.unwrap() {
        assert!(flushed.is_ok(), "{rel}: {flushed:?}");
    }
    assert!(pc.on_box() == tree(&[("a.txt", &other), ("old.txt", &v2)]));
    assert_eq!(pc.box_id("old.txt"), id);
}

/// While its new version is uploaded, a file is renamed and another one takes its name.
#[tokio::test(flavor = "multi_thread")]
async fn test_online_file_renamed_during_its_upload_stays_apart_from_the_next_one() {
    let pc = Computer::new(SyncMode::OnlineOnly).await;
    let (v1, v2, other) = (content(50, 1), content(60, 2), content(70, 3));
    pc.state.lock().unwrap().seed_file(ROOT, "a.txt", v1);
    let id = pc.box_id("a.txt");
    let online = pc.online();
    stage_online_edit(&online, &pc.spec("a.txt"), &v2).await;
    let (meanwhile, runtime) = (Arc::clone(&online), tokio::runtime::Handle::current());
    let (root_id, newer) = (pc.root.id, other.clone());
    pc.during_upload(move || {
        let rename_and_save = async move {
            meanwhile
                .rebind_dirty_staging_target(root_id, "a.txt", "old.txt", ROOT, None)
                .await
                .unwrap();
            let writer = meanwhile
                .open_writable_new(root_id, ROOT, "a.txt", true)
                .await
                .unwrap();
            writer.write_at(0, &newer).unwrap();
            writer.sync_and_close().unwrap();
        };
        std::thread::spawn(move || runtime.block_on(rename_and_save))
            .join()
            .unwrap();
    });
    online.flush_dirty_file(pc.root.id, "a.txt").await.unwrap();
    for _ in 0..2 {
        online.flush_all_dirty_files().await.unwrap();
    }
    assert!(pc.on_box() == tree(&[("a.txt", &other), ("old.txt", &v2)]));
    assert_eq!(pc.box_id("old.txt"), id);
}

/// A new file was being sent to Box as `draft.bin`, and nobody recorded that it arrived. The user
/// renames or deletes it, before the kill or after the start.
async fn withdraw_during_an_upload(pc: &Computer, is_renamed: bool, is_before_the_kill: bool) {
    let sent = content(50, 1);
    let online = pc.online();
    let writer = online
        .open_writable_new(pc.root.id, ROOT, "draft.bin", true)
        .await
        .unwrap();
    writer.write_at(0, &sent).unwrap();
    let row = writer.sync_and_close().unwrap();
    let online = if is_before_the_kill {
        let uploading = DirtyStagingState::Uploading;
        pc.store()
            .update_dirty_staging_state(row.id, uploading, None, None)
            .unwrap();
        online
    } else {
        pc.note_upload("draft.bin", None, &sent);
        pc.online()
    };
    if is_renamed {
        online
            .rebind_dirty_staging_target(pc.root.id, "draft.bin", "final.bin", ROOT, None)
            .await
            .unwrap();
    } else {
        online
            .discard_dirty_staging(pc.root.id, "draft.bin", None)
            .await
            .unwrap();
    }
    if is_before_the_kill {
        pc.note_upload("draft.bin", None, &sent);
    }
}

#[tokio::test]
async fn test_new_online_file_renamed_or_deleted_during_a_cut_off_upload_leaves_no_copy() {
    let sent = content(50, 1);
    for (is_renamed, is_before_the_kill) in
        [(true, true), (true, false), (false, true), (false, false)]
    {
        eprintln!("renamed: {is_renamed}, before the kill: {is_before_the_kill}");
        let pc = Computer::new(SyncMode::OnlineOnly).await;
        withdraw_during_an_upload(&pc, is_renamed, is_before_the_kill).await;
        let online = pc.online();
        let left = online.remove_withdrawn_uploads(pc.root.id).await.unwrap();
        assert_eq!(left, 1, "Box may still finish the request");
        pc.state
            .lock()
            .unwrap()
            .seed_file(ROOT, "draft.bin", sent.clone());
        let left = online.remove_withdrawn_uploads(pc.root.id).await.unwrap();
        assert_eq!(left, 0);
        for (_, flushed) in online.flush_all_dirty_files().await.unwrap() {
            assert_uploaded(&flushed.unwrap());
        }
        let wanted: &[(&str, &[u8])] = if is_renamed {
            &[("final.bin", &sent)]
        } else {
            &[]
        };
        assert!(pc.on_box() == tree(wanted), "{:?}", pc.on_box().keys());
        assert_eq!(pc.unconfirmed(), 0);
    }
}

#[tokio::test]
async fn test_only_the_very_file_that_was_withdrawn_is_taken_off_box() {
    // Someone else has put another file there.
    let pc = Computer::new(SyncMode::OnlineOnly).await;
    let theirs = content(70, 9);
    withdraw_during_an_upload(&pc, false, true).await;
    pc.state
        .lock()
        .unwrap()
        .seed_file(ROOT, "draft.bin", theirs.clone());
    let online = pc.online();
    online.remove_withdrawn_uploads(pc.root.id).await.unwrap();
    assert!(pc.on_box() == tree(&[("draft.bin", &theirs)]));

    // The user has saved a new file under the same name, which becomes the next version.
    let pc = Computer::new(SyncMode::OnlineOnly).await;
    let (sent, newest) = (content(50, 1), content(60, 2));
    withdraw_during_an_upload(&pc, false, true).await;
    let id = {
        let mut state = pc.state.lock().unwrap();
        state.seed_file(ROOT, "draft.bin", sent).id
    };
    let online = pc.online();
    let writer = online
        .open_writable_new(pc.root.id, ROOT, "draft.bin", true)
        .await
        .unwrap();
    writer.write_at(0, &newest).unwrap();
    writer.sync_and_close().unwrap();
    for _ in 0..2 {
        assert_eq!(
            online.remove_withdrawn_uploads(pc.root.id).await.unwrap(),
            0
        );
        for (_, flushed) in online.flush_all_dirty_files().await.unwrap() {
            assert_uploaded(&flushed.unwrap());
        }
        assert!(pc.on_box() == tree(&[("draft.bin", &newest)]));
        assert_eq!(pc.box_id("draft.bin"), id);
    }
}

#[tokio::test]
async fn test_online_edit_still_yields_to_someone_elses_change() {
    let pc = Computer::new(SyncMode::OnlineOnly).await;
    let (mine, theirs) = (content(60, 2), content(70, 9));
    let seeded = pc
        .state
        .lock()
        .unwrap()
        .seed_file(ROOT, "shared.bin", content(50, 1));
    let online = pc.online();
    stage_online_edit(&online, &pc.spec("shared.bin"), &mine).await;
    pc.change_on_box(&seeded.id, &theirs);
    let outcome = online
        .flush_dirty_file(pc.root.id, "shared.bin")
        .await
        .unwrap();
    assert!(
        matches!(outcome, DirtyFlushOutcome::Conflict { .. }),
        "{outcome:?}"
    );
    let on_box = pc.on_box();
    assert!(on_box["shared.bin"] == theirs);
    assert!(on_box.len() == 2 && on_box.values().any(|bytes| *bytes == mine));
}

/// The application still had the file open when the program was killed, so nothing recorded its
/// final size or queued it for upload.
#[tokio::test]
async fn test_online_file_open_at_the_kill_is_uploaded_after_the_start() {
    let pc = Computer::new(SyncMode::OnlineOnly).await;
    pc.state
        .lock()
        .unwrap()
        .seed_file(ROOT, "open.bin", content(50, 1));
    let saved = content(5000, 2);
    let writer = pc
        .online()
        .open_writable_existing(&pc.spec("open.bin"), true)
        .await
        .unwrap();
    writer.write_at(0, &saved).unwrap();
    // Killed: no close, no destructor.
    std::mem::forget(writer);

    let row = |pc: &Computer| {
        pc.store()
            .get_dirty_staging_by_rel_path(pc.root.id, "open.bin")
            .unwrap()
            .unwrap()
    };
    assert_ne!(row(&pc).size, 5000, "the kill came too late for this test");
    let online = pc.online();
    assert_eq!(row(&pc).size, 5000);
    assert_uploaded(
        &online
            .flush_dirty_file(pc.root.id, "open.bin")
            .await
            .unwrap(),
    );
    assert!(pc.on_box()["open.bin"] == saved);
}

/// The disk lost the saved copy of an edit. Going on from an empty file would replace the good
/// version on Box with nearly nothing.
#[tokio::test]
async fn test_edit_whose_saved_copy_is_gone_continues_from_the_version_on_box() {
    let pc = Computer::new(SyncMode::OnlineOnly).await;
    let v1 = content(5000, 1);
    pc.state
        .lock()
        .unwrap()
        .seed_file(ROOT, "doc.bin", v1.clone());
    let spec = pc.spec("doc.bin");
    let online = pc.online();
    stage_online_edit(&online, &spec, b"lost").await;
    let row = pc
        .store()
        .get_dirty_staging_by_rel_path(pc.root.id, "doc.bin")
        .unwrap()
        .unwrap();
    fs::remove_file(&row.staging_path).unwrap();
    drop(online);

    let online = pc.online();
    let writer = online.open_writable_existing(&spec, false).await.unwrap();
    writer.write_at(0, b"X").unwrap();
    writer.sync_and_close().unwrap();
    assert_uploaded(
        &online
            .flush_dirty_file(pc.root.id, "doc.bin")
            .await
            .unwrap(),
    );
    let mut expected = v1;
    expected[0] = b'X';
    assert!(pc.on_box()["doc.bin"] == expected);
}

#[derive(Clone, Copy, Debug)]
enum RenamedOn {
    ThisComputer,
    Box,
}

impl RenamedOn {
    /// An item back in its old place looks as if the rename on Box had never reached the disk,
    /// so there the name on Box counts.
    fn name_after_renaming_back<'a>(self, old: &'a str, new: &'a str) -> &'a str {
        match self {
            Self::ThisComputer => old,
            Self::Box => new,
        }
    }
}

/// `d/one`, `d/two` and `other/three` are synced. `from` was renamed to `to`, and the program was
/// killed when that had reached the other side but was not recorded yet.
async fn killed_in_a_rename(by: RenamedOn, from: &str, to: &str) -> Computer {
    let mut pc = Computer::new(SyncMode::ActiveTwoWay).await;
    for (rel, version) in [("d/one", 1), ("d/two", 2), ("other/three", 3)] {
        pc.save(rel, &content(SMALL, version));
    }
    pc.sync().await;
    match by {
        RenamedOn::ThisComputer => {
            pc.rename(from, to);
            pc.sync_killed_after_move_on_box().await;
        }
        RenamedOn::Box => {
            pc.move_on_box(from, to);
            pc.sync_killed_after_move_on_disk(to).await;
        }
    }
    pc
}

#[tokio::test]
async fn test_what_the_user_does_after_an_unrecorded_rename_of_a_file_counts() {
    let [one, two, three] = [1, 2, 3].map(|version| content(SMALL, version));
    let rest: [(&str, &[u8]); 2] = [("d/two", &two), ("other/three", &three)];
    for by in [RenamedOn::ThisComputer, RenamedOn::Box] {
        for then in ["nothing", "deleted", "renamed on", "renamed back", "edited"] {
            eprintln!("renamed on {by:?}, then {then}");
            let pc = killed_in_a_rename(by, "d/one", "other/uno").await;
            let edited = content(SMALL, 9);
            let left: Option<(&str, &[u8])> = match then {
                "nothing" => Some(("other/uno", &one)),
                "deleted" => {
                    fs::remove_file(pc.dir.join("other/uno")).unwrap();
                    None
                }
                "renamed on" => {
                    pc.rename("other/uno", "other/eins");
                    Some(("other/eins", &one))
                }
                "renamed back" => {
                    pc.rename("other/uno", "d/one");
                    Some((by.name_after_renaming_back("d/one", "other/uno"), &one))
                }
                _ => {
                    pc.save("other/uno", &edited);
                    Some(("other/uno", &edited))
                }
            };
            pc.sync().await;
            let expected: Vec<_> = rest.into_iter().chain(left).collect();
            pc.assert_everywhere(&expected);
            assert_eq!(pc.unconfirmed(), 0);
        }
    }
}

#[tokio::test]
async fn test_what_the_user_does_after_an_unrecorded_rename_of_a_folder_counts() {
    let [one, two, three] = [1, 2, 3].map(|version| content(SMALL, version));
    for by in [RenamedOn::ThisComputer, RenamedOn::Box] {
        for then in [
            "nothing",
            "deleted",
            "a file deleted",
            "renamed on",
            "renamed back",
        ] {
            eprintln!("renamed on {by:?}, then {then}");
            let pc = killed_in_a_rename(by, "d", "other/dd").await;
            let left: Vec<(&str, &[u8])> = match then {
                "nothing" => vec![("other/dd/one", &one), ("other/dd/two", &two)],
                "deleted" => {
                    fs::remove_dir_all(pc.dir.join("other/dd")).unwrap();
                    vec![]
                }
                "a file deleted" => {
                    fs::remove_file(pc.dir.join("other/dd/one")).unwrap();
                    vec![("other/dd/two", &two)]
                }
                "renamed on" => {
                    pc.rename("other/dd", "other/ddd");
                    vec![("other/ddd/one", &one), ("other/ddd/two", &two)]
                }
                _ => {
                    pc.rename("other/dd", "d");
                    vec![
                        (by.name_after_renaming_back("d/one", "other/dd/one"), &one),
                        (by.name_after_renaming_back("d/two", "other/dd/two"), &two),
                    ]
                }
            };
            pc.sync().await;
            let mut expected = left;
            expected.push(("other/three", &three));
            pc.assert_everywhere(&expected);
            assert_eq!(pc.unconfirmed(), 0);
        }
    }
}
