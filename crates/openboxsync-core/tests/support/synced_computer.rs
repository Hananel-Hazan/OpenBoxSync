//! A computer with one synced folder and a stand-in Box: tests save, rename and delete on either side,
//! sync, and "kill" the program in between.
#![allow(dead_code)]

use async_trait::async_trait;
use openboxsync_core::auth::{AuthError, AuthProvider};
use openboxsync_core::box_api::{BoxApiClient, BoxApiConfig};
use openboxsync_core::db::{
    ExclusionRuleType, StateStore, SyncMode, SyncRoot, TransferDirection, UnconfirmedTransfer,
};
use openboxsync_core::hydration::{HydrationCacheManager, HydrationConfig, RemoteFileSpec};
use openboxsync_core::paths::AppPaths;
use openboxsync_core::platform::file_identity_for_path;
use openboxsync_core::queue::{QueueConfig, TwoLaneExecutor};
use openboxsync_core::reconciler::{ReconcilePolicy, SyncEngine};
use openboxsync_core::startup::{initialize_sync_root, MountTable, ROOT_MARKER_FILENAME};
use openboxsync_core::transfers::{boxpart_path_for, metadata_mtime_ns, TransferConfig};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tempfile::TempDir;
use wiremock::matchers::any;
use wiremock::{Mock, MockServer};

#[path = "live_mock_box.rs"]
pub mod live_mock_box;
use live_mock_box::{sha1_hex, LiveMockBoxResponder, LiveMockBoxState};

pub const ROOT: &str = "0";
pub const PART_SIZE: u64 = 32 * 1024;
pub const CHUNKED_FROM: u64 = 64 * 1024;
pub const SMALL: usize = 100;
pub const CHUNKED: usize = 200 * 1024;

pub type Tree = BTreeMap<String, Vec<u8>>;

pub struct StaticAuth;

#[async_trait]
impl AuthProvider for StaticAuth {
    fn provider_name(&self) -> &'static str {
        "InterruptedTransfersTestAuth"
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        Ok("token".to_string())
    }

    async fn force_refresh(&self) -> Result<String, AuthError> {
        Ok("token".to_string())
    }

    async fn is_authenticated(&self) -> bool {
        true
    }
}

pub fn content(len: usize, version: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i % 251) as u8 ^ version.wrapping_mul(37))
        .collect()
}

pub fn tree(files: &[(&str, &[u8])]) -> Tree {
    files
        .iter()
        .map(|(rel, bytes)| (rel.to_string(), bytes.to_vec()))
        .collect()
}

/// One synced folder whose program can be "killed": the next [`Computer::engine`] continues from the
/// database as it was at that moment.
pub struct Computer {
    pub tmp: TempDir,
    pub server: MockServer,
    pub state: Arc<Mutex<LiveMockBoxState>>,
    pub root: SyncRoot,
    pub dir: PathBuf,
    pub db: PathBuf,
    /// Where to copy the database when Box receives the next upload.
    pub kill_at_upload: KillAt,
    /// The same for the next rename or move.
    pub kill_at_move: KillAt,
    /// What to do before Box answers the next download.
    pub at_download: Arc<Mutex<Option<BeforeAnswer>>>,
    /// The same for the next upload.
    pub at_upload: Arc<Mutex<Option<BeforeAnswer>>>,
    /// Where other disks are mounted.
    pub disks: Vec<PathBuf>,
}

pub type KillAt = Arc<Mutex<Option<(PathBuf, PathBuf)>>>;
pub type BeforeAnswer = Box<dyn FnOnce() + Send>;

impl Computer {
    pub async fn new(mode: SyncMode) -> Self {
        let tmp = TempDir::new().unwrap();
        let server = MockServer::start().await;
        let state = Arc::new(Mutex::new(LiveMockBoxState::new(
            server.uri(),
            ROOT,
            PART_SIZE,
        )));
        let kill_at_upload = KillAt::default();
        let kill_at_move = KillAt::default();
        let (kill, move_kill) = (Arc::clone(&kill_at_upload), Arc::clone(&kill_at_move));
        let at_download = Arc::new(Mutex::new(None::<BeforeAnswer>));
        let before_download = Arc::clone(&at_download);
        let at_upload = Arc::new(Mutex::new(None::<BeforeAnswer>));
        let before_upload = Arc::clone(&at_upload);
        let responder = LiveMockBoxResponder::new(Arc::clone(&state)).with_hook(Arc::new(
            move |method, path, _| {
                if method == "POST" && (path.ends_with("/content") || path.ends_with("/commit")) {
                    if let Some(act) = before_upload.lock().unwrap().take() {
                        act();
                    }
                    if let Some((from, to)) = kill.lock().unwrap().take() {
                        copy_database(&from, &to);
                    }
                }
                if method == "GET" && path.ends_with("/content") {
                    if let Some(act) = before_download.lock().unwrap().take() {
                        act();
                    }
                }
                if method == "PUT" && !path.contains("upload_sessions") {
                    if let Some((from, to)) = move_kill.lock().unwrap().take() {
                        copy_database(&from, &to);
                    }
                }
            },
        ));
        Mock::given(any())
            .respond_with(responder)
            .mount(&server)
            .await;

        let dir = tmp.path().join("Box");
        fs::create_dir_all(&dir).unwrap();
        let db = tmp.path().join("0.db");
        let store = StateStore::open(&db).unwrap();
        let mounts = MountTable::from_mount_points(std::iter::empty::<PathBuf>());
        let root = initialize_sync_root(&store, &mounts, ROOT, "Box", mode, &dir, None).unwrap();
        Self {
            tmp,
            server,
            state,
            root,
            dir,
            db,
            kill_at_upload,
            kill_at_move,
            at_download,
            at_upload,
            disks: Vec::new(),
        }
    }

    pub fn store(&self) -> Arc<StateStore> {
        Arc::new(StateStore::open(&self.db).unwrap())
    }

    pub fn client(&self) -> BoxApiClient {
        BoxApiClient::new(
            Arc::new(StaticAuth),
            BoxApiConfig {
                api_base_url: self.server.uri(),
                upload_base_url: self.server.uri(),
                max_retries: 1,
                base_retry_delay: Duration::from_millis(1),
                ..BoxApiConfig::default()
            },
        )
        .unwrap()
    }

    pub fn engine(&self) -> SyncEngine {
        let executor = TwoLaneExecutor::new(QueueConfig {
            fast_lane_workers: 4,
            heavy_lane_workers: 2,
            heavy_threshold_bytes: CHUNKED_FROM,
        });
        let transfers = TransferConfig {
            chunked_threshold_bytes: CHUNKED_FROM,
            part_upload_concurrency: 2,
            hash_buffer_bytes: PART_SIZE as usize,
            enable_delta_plan: true,
        };
        let policy = ReconcilePolicy {
            hostname: "test-host".to_string(),
            ..ReconcilePolicy::default()
        };
        let mounts = MountTable::from_mount_points(self.disks.clone());
        SyncEngine::new(self.client(), self.store(), executor, transfers, policy)
            .with_mount_table(mounts)
    }

    pub async fn sync(&self) {
        let engine = self.engine();
        engine
            .reconcile_and_sync_root(&self.root, true)
            .await
            .unwrap();
    }

    /// What the program does when it hears from Box about a folder that it scans only once a day.
    pub async fn sync_from_box(&self) {
        let engine = self.engine();
        engine
            .reconcile_and_sync_root(&self.root, false)
            .await
            .unwrap();
    }

    /// Does something on this computer while the next download is on its way.
    pub fn during_download(&self, act: impl FnOnce() + Send + 'static) {
        *self.at_download.lock().unwrap() = Some(Box::new(act));
    }

    /// The same while the next upload is on its way.
    pub fn during_upload(&self, act: impl FnOnce() + Send + 'static) {
        *self.at_upload.lock().unwrap() = Some(Box::new(act));
    }

    /// Uploads what changed, and is killed after Box accepted the first upload.
    pub async fn sync_killed_after_upload(&mut self) {
        let left_behind = self.db.with_extension("killed.db");
        *self.kill_at_upload.lock().unwrap() = Some((self.db.clone(), left_behind.clone()));
        self.sync().await;
        assert!(self.kill_at_upload.lock().unwrap().is_none(), "no upload");
        self.db = left_behind;
    }

    /// Sends what was renamed, and is killed after Box accepted the first rename.
    pub async fn sync_killed_after_move_on_box(&mut self) {
        let left_behind = self.db.with_extension("killed.db");
        *self.kill_at_move.lock().unwrap() = Some((self.db.clone(), left_behind.clone()));
        self.sync().await;
        assert!(self.kill_at_move.lock().unwrap().is_none(), "no rename");
        self.db = left_behind;
    }

    /// Repeats on disk what was renamed on Box, and is killed after the first rename. A renamed
    /// file is also downloaded again, so there the kill comes before Box answers that.
    pub async fn sync_killed_after_move_on_disk(&mut self, to: &str) {
        let left_behind = self.db.with_extension("killed.db");
        let target = self.dir.join(to);
        let (reached_tx, reached) = tokio::sync::oneshot::channel();
        let (gone_tx, gone) = std::sync::mpsc::channel::<()>();
        *self.at_download.lock().unwrap() = Some({
            let (db, copy, target) = (self.db.clone(), left_behind.clone(), target.clone());
            Box::new(move || {
                assert!(target.exists(), "download before the rename");
                copy_database(&db, &copy);
                reached_tx.send(()).unwrap();
                let _ = gone.recv();
            })
        });
        let (db, copy) = (self.db.clone(), left_behind.clone());
        let engine = self
            .engine()
            .with_local_write_hook(Arc::new(move |_, _, _| {
                if target.exists() {
                    copy_database(&db, &copy);
                    panic!("killed");
                }
            }));
        let root = self.root.clone();
        let mut run =
            tokio::spawn(async move { engine.reconcile_and_sync_root(&root, true).await });
        tokio::select! {
            ended = &mut run => {
                assert!(ended.is_err_and(|e| e.is_panic()), "not killed");
            }
            Ok(()) = reached => {
                run.abort();
                assert!(run.await.is_err_and(|e| e.is_cancelled()), "not killed");
            }
        }
        drop(gone_tx);
        self.at_download.lock().unwrap().take();
        self.db = left_behind;
    }

    /// Someone else deletes a folder on Box.
    pub fn delete_on_box(&self, folder: &str) {
        let mut state = self.state.lock().unwrap();
        let id = folder_id(&state, folder);
        assert!(state.delete_folder_recursive(&id));
    }

    pub fn folders_on_box(&self) -> Vec<String> {
        self.state.lock().unwrap().collect_rel_folders(ROOT)
    }

    /// Adds an ignore rule for this folder.
    pub fn ignore(&self, pattern: &str) {
        self.store()
            .add_exclusion_rule(self.root.id, ExclusionRuleType::Glob, pattern)
            .unwrap();
    }

    /// Someone else renames or moves a file or folder on Box.
    pub fn move_on_box(&self, from: &str, to: &str) {
        let split = |rel: &str| {
            let (parent, name) = rel.rsplit_once('/').unwrap_or(("", rel));
            (parent.to_string(), name.to_string())
        };
        let mut state = self.state.lock().unwrap();
        let ((from_parent, from_name), (to_parent, to_name)) = (split(from), split(to));
        let from_parent = folder_id(&state, &from_parent);
        let to_parent = folder_id(&state, &to_parent);
        let file = state.find_child_file_ci(&from_parent, &from_name);
        if let Some(id) = file.map(|file| file.id.clone()) {
            let file = state.files.get_mut(&id).unwrap();
            (file.name, file.parent_id) = (to_name, to_parent);
            file.etag += 1;
        } else {
            let id = folder_id(&state, from);
            let folder = state.folders.get_mut(&id).unwrap();
            (folder.name, folder.parent_id) = (to_name, Some(to_parent));
            folder.etag += 1;
        }
    }

    /// Puts `bytes` in place as a download that was killed before it was recorded.
    pub fn download_killed_before_record(&self, rel: &str, box_id: &str) {
        let file = self.state.lock().unwrap().files[box_id].clone();
        let target = self.dir.join(rel);
        let partial = boxpart_path_for(&target);
        fs::write(&partial, file.bytes.as_slice()).unwrap();
        self.note_download(rel, box_id, &partial);
        fs::rename(&partial, &target).unwrap();
    }

    pub fn note_download(&self, rel: &str, box_id: &str, partial: &Path) {
        let file = self.state.lock().unwrap().files[box_id].clone();
        let meta = fs::metadata(partial).unwrap();
        let identity = file_identity_for_path(partial, Some(&meta));
        self.store()
            .note_unconfirmed_transfer(&UnconfirmedTransfer {
                direction: TransferDirection::Download,
                sync_root_id: self.root.id,
                rel_path: rel.to_string(),
                sha1: file.sha1.clone(),
                box_id: Some(box_id.to_string()),
                parent_box_id: None,
                etag: Some(file.etag.to_string()),
                remote_modified_at: Some(file.content_modified_at.clone()),
                size: file.bytes.len() as u64,
                local_mtime_ns: metadata_mtime_ns(&meta),
                local_dev: identity.map(|id| id.dev),
                local_ino: identity.map(|id| id.ino),
                noted_at: chrono::Utc::now(),
            })
            .unwrap();
    }

    /// The program answers for `sha1` having been sent to `rel` without knowing the outcome.
    pub fn note_upload(&self, rel: &str, box_id: Option<&str>, bytes: &[u8]) {
        self.store()
            .note_unconfirmed_transfer(&UnconfirmedTransfer {
                direction: TransferDirection::Upload,
                sync_root_id: self.root.id,
                rel_path: rel.to_string(),
                sha1: sha1_hex(bytes),
                box_id: box_id.map(str::to_string),
                parent_box_id: Some(ROOT.to_string()),
                etag: None,
                remote_modified_at: None,
                size: bytes.len() as u64,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                noted_at: chrono::Utc::now(),
            })
            .unwrap();
    }

    /// The part of the program that stages and sends edits of an online-only folder, as it is
    /// after a start.
    pub fn online(&self) -> Arc<HydrationCacheManager> {
        let paths = AppPaths::from_root(self.tmp.path().join("home"));
        paths.ensure_dirs().unwrap();
        HydrationCacheManager::open(
            paths,
            self.store(),
            Arc::new(self.client()),
            HydrationConfig::default(),
        )
        .unwrap()
    }

    pub fn spec(&self, rel: &str) -> RemoteFileSpec {
        let id = self.box_id(rel);
        let file = self.state.lock().unwrap().files[&id].clone();
        RemoteFileSpec {
            sync_root_id: self.root.id,
            box_file_id: file.id,
            parent_box_id: file.parent_id,
            rel_path: rel.to_string(),
            size: file.bytes.len() as u64,
            sha1: Some(file.sha1),
            etag: Some(file.etag.to_string()),
            content_modified_at: Some(file.content_modified_at),
        }
    }

    pub fn unconfirmed(&self) -> usize {
        let (store, root) = (self.store(), self.root.id);
        store.list_unconfirmed_transfers(root).unwrap().len()
            + store.list_unconfirmed_moves(root).unwrap().len()
    }

    /// Saves in place, with a modification time that differs from every earlier save.
    pub fn save(&self, rel: &str, bytes: &[u8]) {
        let path = self.dir.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let previous = fs::metadata(&path).and_then(|m| m.modified()).ok();
        fs::write(&path, bytes).unwrap();
        if let Some(previous) = previous {
            let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
            let next = previous.max(SystemTime::now()) + Duration::from_secs(1);
            file.set_modified(next).unwrap();
        }
    }

    pub fn rename(&self, from: &str, to: &str) {
        fs::rename(self.dir.join(from), self.dir.join(to)).unwrap();
    }

    /// Someone else saves a new version on Box.
    pub fn change_on_box(&self, box_id: &str, bytes: &[u8]) {
        let mut state = self.state.lock().unwrap();
        let file = state.files.get_mut(box_id).unwrap();
        file.bytes = Arc::new(bytes.to_vec());
        file.sha1 = sha1_hex(bytes);
        file.etag += 1;
        file.content_modified_at = format!("2026-07-01T12:00:{:02}Z", file.etag);
    }

    pub fn box_id(&self, rel: &str) -> String {
        let name = rel.rsplit('/').next().unwrap();
        let state = self.state.lock().unwrap();
        let mut same_name = state.files.values().filter(|file| file.name == name);
        let file = same_name
            .next()
            .unwrap_or_else(|| panic!("{rel} is not on Box"));
        assert!(same_name.next().is_none(), "{name} is on Box twice");
        file.id.clone()
    }

    pub fn on_box(&self) -> Tree {
        let files = self.state.lock().unwrap().collect_rel_files(ROOT);
        files.into_iter().map(|(rel, (_, b))| (rel, b)).collect()
    }

    pub fn on_disk(&self) -> Tree {
        let mut out = Tree::new();
        let mut folders = vec![self.dir.clone()];
        while let Some(folder) = folders.pop() {
            for entry in fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    folders.push(path);
                } else if path.file_name().unwrap() != ROOT_MARKER_FILENAME {
                    let rel = path.strip_prefix(&self.dir).unwrap().to_string_lossy();
                    out.insert(rel.replace('\\', "/"), fs::read(&path).unwrap());
                }
            }
        }
        out
    }

    #[track_caller]
    pub fn assert_everywhere(&self, expected: &[(&str, &[u8])]) {
        let expected = tree(expected);
        let names = |t: &Tree| t.keys().cloned().collect::<Vec<_>>();
        assert_eq!(names(&self.on_box()), names(&expected), "names on Box");
        assert_eq!(names(&self.on_disk()), names(&expected), "names on disk");
        assert!(self.on_box() == expected, "content on Box");
        assert!(self.on_disk() == expected, "content on disk");
    }
}

fn folder_id(state: &LiveMockBoxState, rel: &str) -> String {
    rel.split('/')
        .filter(|part| !part.is_empty())
        .fold(ROOT.to_string(), |parent, name| {
            let folder = state.find_child_folder_ci(&parent, name);
            folder.unwrap_or_else(|| panic!("no {rel}")).id.clone()
        })
}

pub fn copy_database(from: &Path, to: &Path) {
    let with_suffix = |path: &Path, suffix: &str| {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    };
    fs::copy(from, to).unwrap();
    let wal = with_suffix(from, "-wal");
    if wal.exists() {
        fs::copy(wal, with_suffix(to, "-wal")).unwrap();
    }
}
