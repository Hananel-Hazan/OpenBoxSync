//! What happens to edits and folders of an online-only folder while Box is out of reach
//! or slow.

use super::super::protocol::FUSE_ROOT_ID;
use super::super::test_support::{mock_box, unmounted_folder, LiveMockBoxState, OnlineFolderParts};
use super::OnlineOnlyFs;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const NEW: &[u8] = b"edited while offline";

struct Desk {
    folder: Arc<OnlineOnlyFs>,
    on_box: Arc<Mutex<LiveMockBoxState>>,
    _keep: Box<dyn std::any::Any>,
}

/// An online-only folder with `papers/report.txt` in it.
async fn desk() -> Desk {
    let (server, on_box) = mock_box().await;
    {
        let mut on_box = on_box.lock().unwrap();
        let papers = on_box.seed_folder("1", "papers").id;
        on_box.seed_file(&papers, "report.txt", b"as it was".to_vec());
    }
    let tmp = tempfile::TempDir::new().unwrap();
    let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
    let (folder, running) = unmounted_folder(parts);
    let _keep = Box::new((server, tmp, running));
    Desk {
        folder,
        on_box,
        _keep,
    }
}

impl Desk {
    fn set_offline(&self, offline: bool) {
        self.on_box.lock().unwrap().offline = offline;
    }

    async fn ino(&self, rel_path: &str) -> u64 {
        let mut ino = FUSE_ROOT_ID;
        for name in rel_path.split('/') {
            ino = self.folder.op_lookup(ino, name).await.unwrap().nodeid;
            assert_ne!(ino, 0, "{name} in {rel_path} is not there");
        }
        ino
    }

    async fn edit_offline(&self, rel_path: &str) {
        let ino = self.ino(rel_path).await;
        self.set_offline(true);
        let flags = (libc::O_WRONLY | libc::O_TRUNC) as u32;
        let fh = self.folder.op_open(ino, flags, 0).await.unwrap().fh;
        self.folder.op_write(fh, 0, NEW).await.unwrap();
        self.folder.op_release(fh).await.unwrap();
    }

    async fn come_back_online(&self) {
        self.set_offline(false);
        for (name, sent) in self.folder.hydration.flush_all_dirty_files().await.unwrap() {
            sent.unwrap_or_else(|err| panic!("{name}: {err}"));
        }
        assert_eq!(self.folder.store.count_dirty_staging_files().unwrap(), 0);
        self.folder.apply_box_events(&[], true).await;
    }

    /// Path and content of all files on Box.
    fn files_on_box(&self) -> Vec<(String, Vec<u8>)> {
        let on_box = self.on_box.lock().unwrap();
        let mut files: Vec<_> = on_box
            .collect_rel_files("1")
            .into_iter()
            .map(|(path, (_, bytes))| (path, bytes))
            .collect();
        files.sort();
        files
    }
}

#[tokio::test]
async fn test_an_offline_edit_of_a_file_deleted_on_box_is_sent_as_a_new_file() {
    for deletes_folder in [false, true] {
        let desk = desk().await;
        desk.edit_offline("papers/report.txt").await;
        {
            let mut on_box = desk.on_box.lock().unwrap();
            on_box.files.clear();
            if deletes_folder {
                on_box.folders.retain(|id, _| id == "1");
            }
        }
        desk.come_back_online().await;

        let files = desk.files_on_box();
        assert_eq!(
            files.len(),
            1,
            "folder deleted: {deletes_folder}: {files:?}"
        );
        assert_eq!(files[0].0, "papers/report.txt");
        assert_eq!(files[0].1, NEW);
        desk.ino("papers/report.txt").await;
    }
}

#[tokio::test]
async fn test_a_new_name_given_to_an_edited_file_while_offline_reaches_box() {
    let desk = desk().await;
    let id_on_box = || desk.on_box.lock().unwrap().files.keys().next().cloned();
    let id = id_on_box();
    let papers = desk.ino("papers").await;
    desk.edit_offline("papers/report.txt").await;
    let folder = &desk.folder;
    folder
        .op_rename(papers, "report.txt", FUSE_ROOT_ID, "first name.txt", 0)
        .await
        .unwrap();
    folder
        .op_rename(FUSE_ROOT_ID, "first name.txt", FUSE_ROOT_ID, "final.txt", 0)
        .await
        .unwrap();
    desk.come_back_online().await;

    let expected = ("final.txt".to_string(), NEW.to_vec());
    assert_eq!(desk.files_on_box(), [expected]);
    assert_eq!(id_on_box(), id);
    desk.ino("final.txt").await;
}

/// Somebody renamed the file on Box; that is not undone by an edit made here.
#[tokio::test]
async fn test_an_offline_edit_leaves_a_new_name_given_on_box_alone() {
    let desk = desk().await;
    desk.edit_offline("papers/report.txt").await;
    for file in desk.on_box.lock().unwrap().files.values_mut() {
        file.name = "renamed on box.txt".to_string();
    }
    desk.come_back_online().await;

    let files = desk.files_on_box();
    assert_eq!(files.len(), 1, "{files:?}");
    assert_eq!(files[0].0, "papers/renamed on box.txt");
    assert_eq!(files[0].1, NEW);
}

#[tokio::test]
async fn test_known_folders_can_be_opened_while_box_is_out_of_reach() {
    let desk = desk().await;
    let papers = desk.ino("papers").await;
    desk.folder.op_opendir(papers).await.unwrap();
    desk.set_offline(true);
    desk.folder.apply_box_events(&[], true).await;

    desk.folder.op_opendir(FUSE_ROOT_ID).await.unwrap();
    desk.folder.op_opendir(papers).await.unwrap();
    desk.ino("papers/report.txt").await;

    desk.set_offline(false);
    desk.on_box
        .lock()
        .unwrap()
        .seed_file("1", "new.txt", vec![1]);
    desk.folder.apply_box_events(&[], true).await;
    desk.ino("new.txt").await;
}

/// The first change to a large file fetches it from Box, which can take minutes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_a_slow_download_does_not_block_the_other_files() {
    let desk = desk().await;
    {
        let mut on_box = desk.on_box.lock().unwrap();
        on_box.seed_folder("1", "other");
        on_box.seed_file("1", "note.txt", b"a note".to_vec());
    }
    let report = desk.ino("papers/report.txt").await;
    let note = desk.ino("note.txt").await;
    desk.ino("other").await;
    let read_only = libc::O_RDONLY as u32;
    let read_note = async || {
        let fh = desk.folder.op_open(note, read_only, 0).await.unwrap().fh;
        desk.folder.op_release(fh).await.unwrap();
    };
    read_note().await;

    let fh = desk.folder.op_open(report, libc::O_RDWR as u32, 0).await;
    let fh = fh.unwrap().fh;
    desk.on_box.lock().unwrap().download_delay = Duration::from_secs(6);
    let start = Instant::now();
    let folder = Arc::clone(&desk.folder);
    let change = tokio::spawn(async move { folder.op_write(fh, 0, b"AS").await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let folder = Arc::clone(&desk.folder);
    let rename = tokio::spawn(async move {
        let root = FUSE_ROOT_ID;
        folder
            .op_rename(root, "papers", root, "new papers", 0)
            .await
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    read_note().await;
    desk.folder.op_getattr(report).await.unwrap();
    assert!(start.elapsed() < Duration::from_secs(4), "had to wait");
    assert!(!change.is_finished());

    change.await.unwrap().unwrap();
    rename.await.unwrap().unwrap();
    desk.folder.op_release(fh).await.unwrap();
    desk.come_back_online().await;
    let expected = [
        ("new papers/report.txt".to_string(), b"AS it was".to_vec()),
        ("note.txt".to_string(), b"a note".to_vec()),
    ];
    assert_eq!(desk.files_on_box(), expected);
}
