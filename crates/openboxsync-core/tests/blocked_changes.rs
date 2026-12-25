//! One file that Box does not hand out, or that this disk does not take, must not keep the rest of
//! the folder from being synced. It is tried again later, without anybody doing anything.

use openboxsync_core::adopt::{
    AdoptionExecuteRequest, AdoptionExecutor, AdoptionPlan, AdoptionPolicyPreset,
    AdoptionScanOptions, AdoptionScanner,
};
use openboxsync_core::alerts::AlertIncidentKind;
use openboxsync_core::db::{BackupDeletePolicy, StateStore, SyncMode, SyncRoot};
use openboxsync_core::ipc::load_circuit_breaker_report_for_root;
use openboxsync_core::paths::AppPaths;
use openboxsync_core::queue::{QueueConfig, TwoLaneExecutor};
use openboxsync_core::reconciler::ReconcilePolicy;
use openboxsync_core::startup::{MountTable, SharedMounts};
use openboxsync_core::transfers::TransferConfig;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[path = "support/synced_computer.rs"]
mod synced_computer;
use synced_computer::*;

const MODES: [SyncMode; 2] = [SyncMode::ActiveTwoWay, SyncMode::LowFreqClone];

/// Reads the news from Box and applies them.
async fn news_cycle(pc: &Computer) {
    let roots = [pc.store().get_sync_root(pc.root.id).unwrap().unwrap()];
    let outcome = pc.engine().consume_remote_events(&roots).await.unwrap();
    assert!(outcome.failed_roots.is_empty(), "{outcome:?}");
}

/// The first sync, after which the program only listens to news from Box.
async fn first_sync(pc: &Computer) {
    pc.state.lock().unwrap().full_service = true;
    news_cycle(pc).await;
    assert!(pc.store().event_stream_position().unwrap().is_some());
}

fn blocked(pc: &Computer) -> Vec<String> {
    let mut paths: Vec<String> = pc
        .store()
        .list_blocked_changes(pc.root.id)
        .unwrap()
        .into_iter()
        .map(|change| change.rel_path)
        .collect();
    paths.sort();
    paths
}

fn warnings(pc: &Computer) -> usize {
    let activity = pc.store().recent_activity(500).unwrap();
    let is_warning = |category: &str| category == "box_change_blocked";
    activity.iter().filter(|a| is_warning(&a.category)).count()
}

fn is_alert_open(pc: &Computer) -> bool {
    let alerts = pc.store().list_open_alert_incidents().unwrap();
    let is_ours = |kind| kind == AlertIncidentKind::BlockedBoxChanges;
    alerts.iter().any(|alert| is_ours(alert.kind))
}

fn allow(pc: &Computer) {
    pc.state.lock().unwrap().refused.clear();
}

fn refuse_download(pc: &Computer, box_id: &str, status: u16) {
    let call = ("GET".to_string(), format!("/2.0/files/{box_id}/content"));
    pc.state.lock().unwrap().refused.insert(call, status);
}

#[tokio::test]
async fn test_file_that_box_does_not_hand_out_is_skipped_and_arrives_once_it_is_allowed() {
    for mode in MODES {
        let pc = Computer::new(mode).await;
        let (secret, plain) = (content(SMALL, 1), content(SMALL, 2));
        let id = {
            let mut state = pc.state.lock().unwrap();
            let folder = state.seed_folder(ROOT, "Shared").id;
            state.seed_file(&folder, "plain.txt", plain.clone());
            state.seed_file(&folder, "secret.txt", secret.clone()).id
        };
        refuse_download(&pc, &id, 403);
        first_sync(&pc).await;
        pc.sync_from_box().await;
        assert_eq!(pc.on_disk(), tree(&[("Shared/plain.txt", &plain)]));
        assert_eq!(blocked(&pc), ["Shared/secret.txt"]);
        assert_eq!(warnings(&pc), 1);
        assert!(is_alert_open(&pc));

        // Not tried on every occasion, but when an hour has passed or somebody asks for it.
        allow(&pc);
        news_cycle(&pc).await;
        assert_eq!(blocked(&pc), ["Shared/secret.txt"]);
        pc.store().retry_blocked_changes_now().unwrap();
        news_cycle(&pc).await;
        pc.assert_everywhere(&[("Shared/plain.txt", &plain), ("Shared/secret.txt", &secret)]);
        assert!(blocked(&pc).is_empty());
        assert!(!is_alert_open(&pc));
    }
}

#[tokio::test]
async fn test_refused_file_that_leaves_box_is_forgotten() {
    let pc = Computer::new(SyncMode::ActiveTwoWay).await;
    let file = pc
        .state
        .lock()
        .unwrap()
        .seed_file(ROOT, "secret.txt", content(SMALL, 1));
    refuse_download(&pc, &file.id, 403);
    first_sync(&pc).await;
    assert_eq!(blocked(&pc), ["secret.txt"]);

    pc.state.lock().unwrap().files.remove(&file.id);
    pc.store().retry_blocked_changes_now().unwrap();
    news_cycle(&pc).await;
    assert!(blocked(&pc).is_empty());
    assert!(!is_alert_open(&pc));
}

#[tokio::test]
async fn test_file_that_disappears_from_box_during_the_download_is_no_problem() {
    let pc = Computer::new(SyncMode::ActiveTwoWay).await;
    let plain = content(SMALL, 2);
    let gone = {
        let mut state = pc.state.lock().unwrap();
        state.seed_file(ROOT, "plain.txt", plain.clone());
        state.seed_file(ROOT, "gone.txt", content(SMALL, 1)).id
    };
    refuse_download(&pc, &gone, 404);
    first_sync(&pc).await;
    assert_eq!(pc.on_disk(), tree(&[("plain.txt", &plain)]));
    assert!(blocked(&pc).is_empty());
    assert_eq!(warnings(&pc), 0);
}

#[tokio::test]
async fn test_newer_version_that_box_does_not_hand_out_leaves_the_file_as_it_is() {
    for mode in MODES {
        let pc = Computer::new(mode).await;
        let (v1, v2, other) = (content(SMALL, 1), content(SMALL, 2), content(SMALL, 3));
        pc.save("report.txt", &v1);
        pc.sync().await;
        first_sync(&pc).await;
        let id = pc.box_id("report.txt");
        pc.change_on_box(&id, &v2);
        pc.state
            .lock()
            .unwrap()
            .seed_file(ROOT, "other.txt", other.clone());
        refuse_download(&pc, &id, 403);
        news_cycle(&pc).await;
        assert_eq!(
            pc.on_disk(),
            tree(&[("other.txt", &other), ("report.txt", &v1)])
        );

        allow(&pc);
        pc.store().retry_blocked_changes_now().unwrap();
        news_cycle(&pc).await;
        pc.assert_everywhere(&[("other.txt", &other), ("report.txt", &v2)]);
        assert!(blocked(&pc).is_empty());
    }
}

/// Box counts characters, most Linux disks count bytes: 200 Hebrew letters are 400 bytes.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_names_too_long_for_this_disk_are_skipped_with_everything_inside() {
    for mode in MODES {
        let pc = Computer::new(mode).await;
        let long = "ש".repeat(200);
        let plain = content(SMALL, 2);
        {
            let mut state = pc.state.lock().unwrap();
            state.seed_file(ROOT, &format!("{long}.txt"), content(SMALL, 1));
            let folder = state.seed_folder(ROOT, &format!("{long} folder")).id;
            let inner = state.seed_folder(&folder, "inner").id;
            state.seed_file(&inner, "deep.txt", content(SMALL, 3));
            state.seed_file(ROOT, "plain.txt", plain.clone());
        }
        first_sync(&pc).await;
        assert_eq!(pc.on_disk(), tree(&[("plain.txt", &plain)]));
        let expected = [format!("{long} folder"), format!("{long}.txt")];
        assert_eq!(blocked(&pc), expected);
        assert_eq!(warnings(&pc), 2);

        // Shorter names on Box solve it.
        let files_on_box = pc.on_box().len();
        pc.move_on_box(&format!("{long}.txt"), "short.txt");
        pc.move_on_box(&format!("{long} folder"), "folder");
        news_cycle(&pc).await;
        assert_eq!(pc.on_disk(), pc.on_box());
        assert_eq!(pc.on_disk().len(), files_on_box);
        assert!(blocked(&pc).is_empty());
    }
}

#[cfg(unix)]
mod folder_without_write_permission {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    /// `Fixed` belongs to somebody else, so nothing in it can be added, renamed or removed.
    struct Fixed<'a>(&'a Computer);

    impl<'a> Fixed<'a> {
        fn new(pc: &'a Computer) -> Self {
            set_mode(pc, 0o555);
            Self(pc)
        }

        /// Not even its list of names can be read.
        fn closed(pc: &'a Computer) -> Self {
            set_mode(pc, 0o000);
            Self(pc)
        }
    }

    impl Drop for Fixed<'_> {
        fn drop(&mut self) {
            set_mode(self.0, 0o755);
        }
    }

    fn set_mode(pc: &Computer, mode: u32) {
        let _ = fs::set_permissions(pc.dir.join("Fixed"), fs::Permissions::from_mode(mode));
    }

    /// The administrator may write everywhere, so there is nothing to test then.
    fn is_administrator() -> bool {
        unsafe { libc::geteuid() == 0 }
    }

    async fn computer(mode: SyncMode) -> Computer {
        let pc = Computer::new(mode).await;
        pc.save("Fixed/a.txt", &content(SMALL, 1));
        pc.save("Fixed/b.txt", &content(SMALL, 2));
        pc.save("Free/c.txt", &content(SMALL, 3));
        pc.save("Fixed/Old/x.txt", &content(SMALL, 7));
        pc.sync().await;
        first_sync(&pc).await;
        pc
    }

    #[tokio::test]
    async fn test_new_and_renamed_and_deleted_items_wait_until_the_folder_can_be_changed() {
        if is_administrator() {
            return;
        }
        for mode in MODES {
            let pc = computer(mode).await;
            {
                let mut state = pc.state.lock().unwrap();
                let fixed = state
                    .find_child_folder_ci(ROOT, "Fixed")
                    .unwrap()
                    .id
                    .clone();
                let free = state.find_child_folder_ci(ROOT, "Free").unwrap().id.clone();
                state.seed_file(&fixed, "new.txt", content(SMALL, 4));
                let inner = state.seed_folder(&fixed, "inner").id;
                state.seed_file(&inner, "deep.txt", content(SMALL, 5));
                state.seed_file(&free, "free.txt", content(SMALL, 6));
            }
            pc.move_on_box("Fixed/a.txt", "Free/moved.txt");
            let deleted = pc.box_id("b.txt");
            pc.state.lock().unwrap().files.remove(&deleted);

            let fixed = Fixed::new(&pc);
            news_cycle(&pc).await;
            let here = pc.on_disk();
            let names: Vec<&str> = here.keys().map(String::as_str).collect();
            assert_eq!(
                names,
                [
                    "Fixed/Old/x.txt",
                    "Fixed/a.txt",
                    "Fixed/b.txt",
                    "Free/c.txt",
                    "Free/free.txt"
                ]
            );
            assert_eq!(
                blocked(&pc),
                [
                    "Fixed/b.txt",
                    "Fixed/inner",
                    "Fixed/new.txt",
                    "Free/moved.txt"
                ]
            );

            // A comparison of this computer's files must not undo on Box what waits here.
            pc.sync().await;
            assert_eq!(pc.on_box().len(), 6);

            drop(fixed);
            pc.store().retry_blocked_changes_now().unwrap();
            news_cycle(&pc).await;
            assert_eq!(pc.on_disk(), pc.on_box());
            assert_eq!(pc.on_disk().len(), 6);
            assert!(blocked(&pc).is_empty());
            assert!(!is_alert_open(&pc));
        }
    }

    /// Not being able to look into a folder must never count as "everything in it was deleted".
    #[tokio::test]
    async fn test_what_changes_on_box_in_a_folder_that_cannot_be_read_arrives_later() {
        if is_administrator() {
            return;
        }
        for mode in MODES {
            let pc = computer(mode).await;
            pc.save("Fixed/Old/mine.txt", &content(SMALL, 10));
            let edited = pc.box_id("a.txt");
            let deleted = pc.box_id("b.txt");
            pc.change_on_box(&edited, &content(SMALL, 11));
            {
                let mut state = pc.state.lock().unwrap();
                state.files.remove(&deleted);
                let fixed = state.find_child_folder_ci(ROOT, "Fixed").unwrap();
                let (fixed, free) = (fixed.id.clone(), ROOT.to_string());
                let inner = state.seed_folder(&fixed, "inner").id;
                state.seed_file(&inner, "deep.txt", content(SMALL, 5));
                state.seed_file(&free, "free.txt", content(SMALL, 6));
            }

            let closed = Fixed::closed(&pc);
            news_cycle(&pc).await;
            assert!(pc.dir.join("free.txt").exists());
            assert_eq!(
                blocked(&pc),
                ["Fixed/a.txt", "Fixed/b.txt", "Fixed/inner"],
                "{mode:?}"
            );
            assert!(is_alert_open(&pc));
            for _ in 0..2 {
                pc.sync().await;
            }
            assert_eq!(pc.on_box().len(), 5, "{:?}", pc.on_box().keys());

            drop(closed);
            pc.store().retry_blocked_changes_now().unwrap();
            news_cycle(&pc).await;
            pc.sync().await;
            assert_eq!(pc.on_disk(), pc.on_box());
            assert_eq!(pc.on_disk().len(), 6);
            assert_eq!(pc.on_disk()["Fixed/a.txt"], content(SMALL, 11));
            assert!(blocked(&pc).is_empty());
            assert!(!is_alert_open(&pc));
        }
    }

    #[tokio::test]
    async fn test_folder_that_cannot_be_renamed_stays_usable_under_its_old_name() {
        if is_administrator() {
            return;
        }
        for mode in MODES {
            let pc = computer(mode).await;
            pc.move_on_box("Fixed/Old", "Fixed/New");
            {
                let mut state = pc.state.lock().unwrap();
                let fixed = state
                    .find_child_folder_ci(ROOT, "Fixed")
                    .unwrap()
                    .id
                    .clone();
                let new = state
                    .find_child_folder_ci(&fixed, "New")
                    .unwrap()
                    .id
                    .clone();
                state.seed_file(&new, "y.txt", content(SMALL, 8));
            }
            let fixed = Fixed::new(&pc);
            news_cycle(&pc).await;
            assert_eq!(blocked(&pc), ["Fixed/New"]);
            assert!(!pc.dir.join("Fixed/New").exists());
            pc.save("Fixed/Old/x.txt", &content(SMALL, 9));
            let root = pc.store().get_sync_root(pc.root.id).unwrap().unwrap();
            let engine = pc.engine();
            let pass = engine.reconcile_whole_root_with_hooks(&root, None, None, None);
            assert!(pass.await.unwrap().comparison_error.is_none());
            assert_eq!(pc.on_box()["Fixed/New/x.txt"], content(SMALL, 9));

            drop(fixed);
            pc.store().retry_blocked_changes_now().unwrap();
            news_cycle(&pc).await;
            assert_eq!(pc.on_disk(), pc.on_box());
            assert!(pc.dir.join("Fixed/New/y.txt").exists());
            assert!(!pc.dir.join("Fixed/Old").exists());
            assert!(blocked(&pc).is_empty());
        }
    }
}

#[tokio::test]
async fn test_connecting_a_folder_leaves_out_only_what_box_or_the_disk_refuses() {
    let pc = Computer::new(SyncMode::ActiveTwoWay).await;
    let (plain, secret, newer) = (content(SMALL, 1), content(SMALL, 2), content(SMALL, 3));
    let long = "ש".repeat(200);
    let (secret_id, edited_id) = {
        let mut state = pc.state.lock().unwrap();
        let folder = state.seed_folder(ROOT, &long).id;
        state.seed_file(&folder, "deep.txt", content(SMALL, 4));
        state.seed_file(ROOT, &format!("{long}.txt"), content(SMALL, 5));
        state.seed_file(ROOT, "plain.txt", plain.clone());
        let edited = state.seed_file(ROOT, "edited.txt", newer.clone()).id;
        (
            state.seed_file(ROOT, "secret.txt", secret.clone()).id,
            edited,
        )
    };
    refuse_download(&pc, &secret_id, 403);
    refuse_download(&pc, &edited_id, 403);
    let mine = content(SMALL, 6);
    pc.save("edited.txt", &mine);

    let (root, store) = connect_again(&pc).await;
    assert!(root.enabled);
    assert!(root.must_compare_with_box());
    assert_eq!(
        pc.on_disk(),
        tree(&[("edited.txt", &mine), ("plain.txt", &plain)])
    );
    drop(store);
}

/// Forgets the folder and connects it as a person does who has the files already.
async fn connect_again(pc: &Computer) -> (SyncRoot, Arc<StateStore>) {
    let paths = AppPaths::from_root(pc.tmp.path().join("app"));
    paths.ensure_dirs().unwrap();
    let store = Arc::new(StateStore::open_in_app_paths(&paths).unwrap());
    let mounts = MountTable::from_mount_points(std::iter::empty::<PathBuf>());
    let options = AdoptionScanOptions::default();
    let preview = AdoptionScanner::scan(&pc.client(), &pc.dir, ROOT, &[], &mounts, options)
        .await
        .unwrap();
    let executor = AdoptionExecutor::new(
        pc.client(),
        Arc::clone(&store),
        paths,
        TwoLaneExecutor::new(QueueConfig::default()),
        TransferConfig::default(),
        ReconcilePolicy::default(),
        mounts,
    );
    let request = AdoptionExecuteRequest {
        box_folder_id: ROOT.to_string(),
        root_name: "Connected".to_string(),
        sync_mode: SyncMode::ActiveTwoWay,
        local_path: pc.dir.clone(),
        local_override_path: None,
        plan: AdoptionPlan::new(AdoptionPolicyPreset::CloudAuthoritative),
    };
    executor.execute(&preview, &request).await.unwrap();
    let root = store.list_sync_roots().unwrap().remove(0);
    (root, store)
}

/// The retry takes the same way as news from Box; both together must not disturb each other.
#[tokio::test]
async fn test_news_and_a_retry_in_the_same_cycle_are_both_applied() {
    let pc = Computer::new(SyncMode::ActiveTwoWay).await;
    let secret = pc
        .state
        .lock()
        .unwrap()
        .seed_file(ROOT, "secret.txt", content(SMALL, 1));
    refuse_download(&pc, &secret.id, 403);
    first_sync(&pc).await;
    allow(&pc);
    pc.store().retry_blocked_changes_now().unwrap();
    {
        let mut state = pc.state.lock().unwrap();
        let folder = state.seed_folder(ROOT, "News").id;
        state.seed_file(&folder, "today.txt", content(SMALL, 2));
    }
    news_cycle(&pc).await;
    assert_eq!(pc.on_disk(), pc.on_box());
    assert_eq!(pc.on_disk().len(), 2);
    assert!(blocked(&pc).is_empty());
}

fn note_disks(pc: &Computer) {
    let mounts = MountTable::from_mount_points(pc.disks.clone());
    pc.store().note_mounted_disks(&mounts).unwrap();
}

/// A disk that is mounted inside the folder may be missing after a restart, or be unplugged. What
/// is on it is not deleted.
#[tokio::test]
async fn test_the_files_of_a_disk_that_is_not_mounted_stay_on_box() {
    for mode in [MODES[0], MODES[1], SyncMode::BackupUploadOnly] {
        let mut pc = Computer::new(mode).await;
        let disk = pc.dir.join("lab/disk");
        pc.disks = vec![disk.clone()];
        note_disks(&pc);
        pc.save("lab/disk/a.txt", b"a");
        pc.save("lab/disk/deep/b.txt", b"b");
        pc.save("own.txt", b"1");
        pc.sync().await;
        let everything = pc.on_box();
        assert_eq!(everything.len(), 3);

        let unplugged = pc.tmp.path().join("unplugged");
        std::fs::rename(&disk, &unplugged).unwrap();
        pc.disks.clear();
        note_disks(&pc);
        for keeps_mount_point in [false, true] {
            if keeps_mount_point {
                std::fs::create_dir(&disk).unwrap();
            }
            pc.save("own.txt", &[b'2' + u8::from(keeps_mount_point)]);
            pc.sync().await;
            let mut expected = everything.clone();
            expected.insert("own.txt".into(), vec![b'2' + u8::from(keeps_mount_point)]);
            assert!(pc.on_box() == expected, "{mode:?} {keeps_mount_point}");
            let skipped = pc.store().list_skipped_paths(pc.root.id).unwrap();
            assert_eq!(skipped.len(), 1, "{mode:?}: {skipped:?}");
            assert_eq!(skipped[0].0, "lab/disk", "{mode:?}");
            assert!(skipped[0].1.contains("not connected"), "{skipped:?}");
        }
        // What is saved in the empty folder would be hidden once the disk is back, so it waits.
        pc.save("lab/disk/meanwhile.txt", b"m");
        pc.sync().await;
        assert_eq!(pc.on_box().len(), 3, "{mode:?}: {:?}", pc.on_box().keys());

        connect(&mut pc, &disk, &unplugged);
        std::fs::remove_file(disk.join("a.txt")).unwrap();
        pc.sync().await;
        assert!(pc.on_box() == pc.on_disk(), "{mode:?}");
        assert_eq!(pc.on_box().len(), 2, "{mode:?}");
        assert!(pc
            .store()
            .list_skipped_paths(pc.root.id)
            .unwrap()
            .is_empty());
    }
}

/// The disk of the whole folder is gone, and nobody has noticed yet. An empty folder is in its place.
#[tokio::test]
async fn test_an_empty_folder_in_place_of_a_drive_deletes_nothing() {
    for mode in [MODES[0], MODES[1], SyncMode::BackupUploadOnly] {
        let mut pc = Computer::new(mode).await;
        let drive = pc.dir.display().to_string();
        let uuid = pc.root.root_marker_uuid.clone();
        pc.store()
            .update_sync_root_marker(pc.root.id, &uuid, Some(&drive), None)
            .unwrap();
        pc.root = pc.store().get_sync_root(pc.root.id).unwrap().unwrap();
        pc.disks = vec![pc.dir.clone()];
        pc.save("a.txt", b"a");
        pc.save("deep/b.txt", b"b");
        pc.sync().await;
        assert_eq!(pc.on_box().len(), 2, "{mode:?}");

        let unplugged = pc.tmp.path().join("unplugged");
        std::fs::rename(&pc.dir, &unplugged).unwrap();
        std::fs::create_dir(&pc.dir).unwrap();
        pc.disks.clear();
        for looks_at_everything in [true, false] {
            let pass = pc.engine();
            let pass = pass.reconcile_and_sync_root(&pc.root, looks_at_everything);
            let refused = pass.await.unwrap_err().to_string();
            assert!(refused.contains("not connected"), "{mode:?}: {refused}");
            assert_eq!(pc.on_box().len(), 2, "{mode:?}");
        }
        assert_eq!(std::fs::read_dir(&pc.dir).unwrap().count(), 0, "{mode:?}");

        std::fs::remove_dir(&pc.dir).unwrap();
        std::fs::rename(&unplugged, &pc.dir).unwrap();
        pc.disks = vec![pc.dir.clone()];
        std::fs::remove_file(pc.dir.join("a.txt")).unwrap();
        pc.sync().await;
        assert_eq!(pc.on_box().len(), 1, "{mode:?}");
    }
}

/// The disk of a large backup vanishes when a pass over it is under way.
#[tokio::test]
async fn test_a_backup_drive_that_vanishes_during_a_pass_changes_nothing() {
    use BackupDeletePolicy::{KeepOnBox, MirrorUnlimited, MirrorWithLimit};
    for policy in [MirrorUnlimited, KeepOnBox, MirrorWithLimit(1)] {
        let mut pc = Computer::new(SyncMode::BackupUploadOnly).await;
        let drive = pc.dir.display().to_string();
        let uuid = pc.root.root_marker_uuid.clone();
        let store = pc.store();
        store
            .update_sync_root_marker(pc.root.id, &uuid, Some(&drive), None)
            .unwrap();
        store
            .set_root_backup_delete_policy(pc.root.id, policy)
            .unwrap();
        pc.root = store.get_sync_root(pc.root.id).unwrap().unwrap();
        pc.disks = vec![pc.dir.clone()];
        for n in 0..6 {
            pc.save(&format!("z/{n}.txt"), format!("{n}").as_bytes());
            pc.save(&format!("z/deep/{n}.txt"), format!("deep {n}").as_bytes());
        }
        pc.save("a/old.txt", b"old");
        pc.save("top.txt", b"top");
        let mounts = SharedMounts::default();
        let connected = MountTable::from_mount_points(pc.disks.clone());
        *mounts.lock().unwrap() = connected.clone();
        let pass = || async {
            pc.engine()
                .with_shared_mounts(Arc::clone(&mounts))
                .with_backup_subtree_checkpoint_threshold(1)
                .with_backup_streaming_window_size(3)
                .reconcile_local_full_disk_diff(&pc.root)
                .await
        };
        pass().await.unwrap();
        let everything = pc.on_box();
        assert_eq!(everything.len(), 14, "{policy:?}");
        let recorded = store.count_tracked_items().unwrap();

        pc.save("a/new.txt", b"new");
        let unplugged = pc.tmp.path().join("unplugged");
        pc.during_upload({
            let (dir, unplugged, mounts) = (pc.dir.clone(), unplugged.clone(), mounts.clone());
            move || {
                std::fs::rename(&dir, &unplugged).unwrap();
                std::fs::create_dir(&dir).unwrap();
                *mounts.lock().unwrap() = MountTable::from_mount_points(Vec::<PathBuf>::new());
            }
        });
        let refused = pass().await.unwrap_err().to_string();
        assert!(refused.contains("not connected"), "{policy:?}: {refused}");
        assert!(unplugged.exists(), "{policy:?}");
        let left = pc.on_box();
        assert!(
            everything.keys().all(|rel| left.contains_key(rel)),
            "{policy:?}: {left:?}"
        );
        let still_recorded = store.count_tracked_items().unwrap();
        assert!(
            still_recorded >= recorded,
            "{policy:?}: {still_recorded} of {recorded}"
        );
        let guard = load_circuit_breaker_report_for_root(&store, pc.root.id);
        assert!(guard.is_none(), "{policy:?}: {guard:?}");

        std::fs::remove_dir(&pc.dir).unwrap();
        std::fs::rename(&unplugged, &pc.dir).unwrap();
        *mounts.lock().unwrap() = connected;
        pass().await.unwrap();
        assert_eq!(pc.on_box().len(), 15, "{policy:?}");
    }
}

/// Mounts the disk over whatever is in its place now.
fn connect(pc: &mut Computer, disk: &Path, unplugged: &Path) {
    if disk.exists() {
        std::fs::rename(disk, pc.tmp.path().join("hidden below the disk")).unwrap();
    }
    std::fs::create_dir_all(disk.parent().unwrap()).unwrap();
    std::fs::rename(unplugged, disk).unwrap();
    pc.disks = vec![disk.to_path_buf()];
    note_disks(pc);
}

/// The first sync with a disk inside the folder, which is then unplugged. Returns where the disk
/// belongs and where its files are now.
async fn with_unplugged_disk(mode: SyncMode) -> (Computer, PathBuf, PathBuf) {
    let mut pc = Computer::new(mode).await;
    let disk = pc.dir.join("lab/disk");
    pc.disks = vec![disk.clone()];
    note_disks(&pc);
    pc.save("lab/disk/a.txt", b"a");
    pc.save("lab/disk/deep/b.txt", b"b");
    pc.save("lab/own.txt", b"1");
    pc.sync().await;
    first_sync(&pc).await;
    let unplugged = pc.tmp.path().join("unplugged");
    std::fs::rename(&disk, &unplugged).unwrap();
    std::fs::create_dir(&disk).unwrap();
    pc.disks.clear();
    note_disks(&pc);
    (pc, disk, unplugged)
}

fn edit_on_box(pc: &Computer, rel: &str, bytes: &[u8]) {
    let id = pc.box_id(rel);
    let mut state = pc.state.lock().unwrap();
    let file = state.files.get_mut(&id).unwrap();
    file.bytes = bytes.to_vec().into();
    file.sha1 = live_mock_box::sha1_hex(bytes);
    file.etag += 1;
}

/// What others do on Box with the files of a missing disk arrives once the disk is back.
#[tokio::test]
async fn test_changes_on_box_wait_for_the_disk_they_belong_to() {
    for mode in MODES {
        for looks_at_everything in [false, true] {
            let what = format!("{mode:?} {looks_at_everything}");
            let (mut pc, disk, unplugged) = with_unplugged_disk(mode).await;
            edit_on_box(&pc, "lab/disk/deep/b.txt", b"newer");
            {
                let mut state = pc.state.lock().unwrap();
                let deep = state.find_child_folder_ci(ROOT, "lab").unwrap().id.clone();
                let deep = state
                    .find_child_folder_ci(&deep, "disk")
                    .unwrap()
                    .id
                    .clone();
                let deep = state
                    .find_child_folder_ci(&deep, "deep")
                    .unwrap()
                    .id
                    .clone();
                state.seed_file(&deep, "new.txt", b"n".to_vec());
            }
            pc.move_on_box("lab/disk/a.txt", "lab/a.txt");
            let on_box = pc.on_box();
            news_cycle(&pc).await;
            if looks_at_everything {
                pc.sync().await;
                pc.sync_from_box().await;
            }
            assert!(pc.on_box() == on_box, "{what}: {:?}", pc.on_box().keys());
            assert!(std::fs::read_dir(&disk).unwrap().next().is_none(), "{what}");

            connect(&mut pc, &disk, &unplugged);
            news_cycle(&pc).await;
            assert!(pc.on_disk() == on_box, "{what}: {:?}", pc.on_disk().keys());
            pc.sync().await;
            assert!(pc.on_box() == on_box, "{what}: {:?}", pc.on_box().keys());
            assert!(blocked(&pc).is_empty(), "{what}: {:?}", blocked(&pc));
        }
    }
}

#[tokio::test]
async fn test_folder_deleted_on_box_goes_together_with_the_disk_in_it_once_that_is_back() {
    for mode in MODES {
        let (mut pc, disk, unplugged) = with_unplugged_disk(mode).await;
        pc.save("elsewhere.txt", b"e");
        pc.sync().await;
        pc.delete_on_box("lab");
        news_cycle(&pc).await;
        pc.sync_from_box().await;
        assert!(disk.exists(), "{mode:?}");

        connect(&mut pc, &disk, &unplugged);
        news_cycle(&pc).await;
        pc.sync().await;
        pc.assert_everywhere(&[("elsewhere.txt", b"e")]);
        assert!(blocked(&pc).is_empty(), "{mode:?}: {:?}", blocked(&pc));
    }
}

/// Somebody gives up the disk and puts its files into an ordinary folder.
#[tokio::test]
async fn test_files_put_back_without_the_disk_are_synced_again() {
    for mode in [MODES[0], SyncMode::BackupUploadOnly] {
        let (pc, disk, unplugged) = with_unplugged_disk(mode).await;
        std::fs::remove_dir(&disk).unwrap();
        std::fs::rename(&unplugged, &disk).unwrap();
        pc.save("lab/disk/new.txt", b"n");
        pc.sync().await;
        assert!(pc.on_box() == pc.on_disk(), "{mode:?}");
        assert_eq!(pc.on_box().len(), 4, "{mode:?}");
    }
}

/// A link is never synced, but it occupies its name.
#[cfg(unix)]
#[tokio::test]
async fn test_rename_on_box_to_a_name_that_a_link_has_here_stops_nothing_else() {
    let pc = Computer::new(SyncMode::ActiveTwoWay).await;
    let old = pc.tmp.path().join("target");
    std::os::unix::fs::symlink(&old, pc.dir.join("new.txt")).unwrap();
    pc.save("old.txt", b"o");
    pc.sync().await;
    first_sync(&pc).await;
    pc.move_on_box("old.txt", "new.txt");
    let _ = pc
        .engine()
        .reconcile_and_sync_root(&pc.root, true)
        .await
        .map(|_| ());
    pc.state
        .lock()
        .unwrap()
        .seed_file(ROOT, "other.txt", b"x".to_vec());
    pc.sync().await;
    assert!(pc.dir.join("other.txt").exists());
    assert_eq!(blocked(&pc), ["new.txt"]);

    std::fs::remove_file(pc.dir.join("new.txt")).unwrap();
    pc.sync().await;
    pc.assert_everywhere(&[("new.txt", b"o"), ("other.txt", b"x")]);
    assert!(blocked(&pc).is_empty());
}
