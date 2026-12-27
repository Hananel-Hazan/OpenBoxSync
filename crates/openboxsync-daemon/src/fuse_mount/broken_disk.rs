//! Backing up a folder on a disk that fails. The disk is a small mounted file system that reports
//! read errors where a test wants them, or goes away altogether.

use super::manager::mount_via_fusermount;
use super::protocol::*;
use super::test_support::{box_client, mock_box, LiveMockBoxState};
use openboxsync_core::alerts::AlertIncidentKind;
use openboxsync_core::box_api::BoxApiClient;
use openboxsync_core::db::{StateStore, SyncMode, SyncRoot};
use openboxsync_core::paths::AppPaths;
use openboxsync_core::queue::{QueueConfig, TwoLaneExecutor};
use openboxsync_core::reconciler::{ReconcileError, ReconcilePolicy, SyncEngine, WholeRootPass};
use openboxsync_core::startup::{
    initialize_sync_root, require_or_probe_fuse_for_tests, unmount_fuse_mountpoint, MountTable,
};
use openboxsync_core::transfers::TransferConfig;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use tempfile::TempDir;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Broken {
    /// Not even its size and date can be read.
    Entry,
    /// What is in it cannot be read: the names in a folder, or the bytes of a file.
    Content,
}

#[derive(Default)]
struct Files {
    files: BTreeMap<String, Vec<u8>>,
    broken: HashMap<String, (Broken, i32)>,
    /// Every path that the system asked about; its place is its number.
    paths: Vec<String>,
}

impl Files {
    fn number_of(&mut self, path: &str) -> u64 {
        let known = self.paths.iter().position(|known| known == path);
        let at = known.unwrap_or_else(|| {
            self.paths.push(path.to_string());
            self.paths.len() - 1
        });
        at as u64 + FUSE_ROOT_ID
    }

    fn path_of(&self, number: u64) -> String {
        self.paths[(number - FUSE_ROOT_ID) as usize].clone()
    }

    fn fails(&self, path: &str, what: Broken) -> Result<(), i32> {
        match self.broken.get(path) {
            Some((broken, errno)) if *broken == what => Err(*errno),
            _ => Ok(()),
        }
    }

    fn attr(&mut self, path: &str) -> Result<FuseAttr, i32> {
        self.fails(path, Broken::Entry)?;
        let below = format!("{path}/");
        let file = self.files.get(path).map(|bytes| bytes.len() as u64);
        let is_folder = path.is_empty() || self.files.keys().any(|file| file.starts_with(&below));
        if file.is_none() && !is_folder {
            return Err(libc::ENOENT);
        }
        Ok(FuseAttr {
            ino: self.number_of(path),
            size: file.unwrap_or(0),
            mtime: 1_700_000_000,
            mode: file.map_or(libc::S_IFDIR | 0o755, |_| libc::S_IFREG | 0o644),
            nlink: 1,
            uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() },
            blksize: 4096,
            ..FuseAttr::default()
        })
    }

    fn list(&mut self, path: &str, from: u64, max_size: u32) -> Result<Vec<u8>, i32> {
        self.fails(path, Broken::Content)?;
        let below = if path.is_empty() {
            String::new()
        } else {
            format!("{path}/")
        };
        let names: BTreeSet<String> = self
            .files
            .keys()
            .filter_map(|file| file.strip_prefix(&below))
            .map(|rest| rest.split('/').next().unwrap().to_string())
            .collect();
        let mut out = Vec::new();
        for (at, name) in names.iter().enumerate().skip(from as usize) {
            let is_folder = !self.files.contains_key(&format!("{below}{name}"));
            let kind = if is_folder {
                libc::DT_DIR
            } else {
                libc::DT_REG
            };
            let number = self.number_of(&format!("{below}{name}"));
            let next = at as u64 + 1;
            if !append_fuse_dirent(
                &mut out,
                max_size as usize,
                number,
                next,
                kind.into(),
                name.as_bytes(),
            ) {
                break;
            }
        }
        Ok(out)
    }

    fn read(&self, path: &str, from: u64, size: u32) -> Result<Vec<u8>, i32> {
        self.fails(path, Broken::Content)?;
        let bytes = self.files.get(path).ok_or(libc::ENOENT)?;
        let from = (from as usize).min(bytes.len());
        let to = (from + size as usize).min(bytes.len());
        Ok(bytes[from..to].to_vec())
    }

    fn answer(&mut self, header: &FuseInHeader, body: &[u8]) -> Result<Vec<u8>, i32> {
        if header.opcode == FUSE_INIT {
            return Ok(pod_to_bytes(&FuseInitOut {
                major: FUSE_KERNEL_VERSION,
                minor: FUSE_SUPPORTED_MINOR_VERSION,
                max_readahead: 4096,
                max_write: 4096,
                ..FuseInitOut::default()
            }));
        }
        let path = self.path_of(header.nodeid.max(FUSE_ROOT_ID));
        match header.opcode {
            FUSE_LOOKUP => {
                let (name, _) = parse_cstr(body).ok_or(libc::EINVAL)?;
                let child = if path.is_empty() {
                    name.to_string()
                } else {
                    format!("{path}/{name}")
                };
                let attr = self.attr(&child)?;
                Ok(pod_to_bytes(&FuseEntryOut {
                    nodeid: attr.ino,
                    attr,
                    ..FuseEntryOut::default()
                }))
            }
            FUSE_GETATTR => Ok(pod_to_bytes(&FuseAttrOut {
                attr: self.attr(&path)?,
                ..FuseAttrOut::default()
            })),
            FUSE_OPEN | FUSE_OPENDIR => Ok(pod_to_bytes(&FuseOpenOut {
                // Every read reaches this program instead of the system's memory.
                open_flags: u32::from(header.opcode == FUSE_OPEN),
                ..FuseOpenOut::default()
            })),
            FUSE_READ | FUSE_READDIR => {
                let wanted = try_read_pod::<FuseReadIn>(body).ok_or(libc::EINVAL)?;
                if header.opcode == FUSE_READ {
                    self.read(&path, wanted.offset, wanted.size)
                } else {
                    self.list(&path, wanted.offset, wanted.size)
                }
            }
            FUSE_RELEASE | FUSE_RELEASEDIR | FUSE_FLUSH | FUSE_ACCESS => Ok(Vec::new()),
            FUSE_STATFS => Ok(pod_to_bytes(&FuseStatfsOut::default())),
            _ => Err(libc::ENOSYS),
        }
    }
}

struct BrokenDisk {
    dir: PathBuf,
    files: Arc<Mutex<Files>>,
    stop: Arc<AtomicBool>,
    server: Option<JoinHandle<()>>,
}

impl BrokenDisk {
    fn mount(dir: &Path, paths: &AppPaths, files: &[(&str, &[u8])]) -> Self {
        fs::create_dir_all(dir).unwrap();
        let device = mount_via_fusermount(dir, "brokendisk", paths).unwrap();
        let content = files.iter().map(|(p, b)| (p.to_string(), b.to_vec()));
        let files = Arc::new(Mutex::new(Files {
            files: content.collect(),
            paths: vec![String::new()],
            ..Files::default()
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let (served, stopped) = (Arc::clone(&files), Arc::clone(&stop));
        let server = std::thread::spawn(move || serve(&device, &served, &stopped));
        Self {
            dir: dir.to_path_buf(),
            files,
            stop,
            server: Some(server),
        }
    }

    fn save(&self, path: &str, bytes: &[u8]) {
        let mut files = self.files.lock().unwrap();
        files.files.insert(path.to_string(), bytes.to_vec());
    }

    fn breaks(&self, path: &str, what: Broken, errno: i32) {
        let mut files = self.files.lock().unwrap();
        files.broken.insert(path.to_string(), (what, errno));
    }

    fn heals(&self) {
        self.files.lock().unwrap().broken.clear();
    }

    /// The program or the server behind the mount dies. The mount stays, but every look at it
    /// fails.
    fn dies(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(server) = self.server.take() {
            server.join().unwrap();
        }
    }
}

impl Drop for BrokenDisk {
    fn drop(&mut self) {
        let _ = unmount_fuse_mountpoint(&self.dir);
        self.dies();
    }
}

fn serve(device: &OwnedFd, files: &Mutex<Files>, stop: &AtomicBool) {
    let mut buf = vec![0u8; FUSE_READ_BUF_BYTES];
    let raw_fd = device.as_raw_fd();
    while !stop.load(Ordering::Relaxed) {
        let mut pfd = libc::pollfd {
            fd: raw_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut pfd, 1, 25) };
        if ready <= 0 {
            continue;
        }
        let packet = match read_one_fuse_packet(raw_fd, &mut buf) {
            Ok(Some(packet)) => packet,
            Ok(None) => return,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(_) => continue,
        };
        let header: FuseInHeader = try_read_pod(&packet).unwrap();
        if matches!(
            header.opcode,
            FUSE_FORGET | FUSE_BATCH_FORGET | FUSE_INTERRUPT
        ) {
            continue;
        }
        let body = &packet[size_of::<FuseInHeader>()..];
        match files.lock().unwrap().answer(&header, body) {
            Ok(reply) => write_fuse_reply(raw_fd, header.unique, &reply),
            Err(errno) => write_fuse_error(raw_fd, header.unique, errno),
        }
    }
}

const MODES: [SyncMode; 2] = [SyncMode::BackupUploadOnly, SyncMode::ActiveTwoWay];

const ON_THE_DISK: [(&str, &[u8]); 5] = [
    ("a.txt", b"a"),
    ("b/1.txt", b"b1"),
    ("b/deep/2.txt", b"b2"),
    ("c/3.txt", b"c3"),
    ("c/4.txt", b"c4"),
];

/// A folder in which another disk is mounted.
struct Server {
    disk: BrokenDisk,
    state: Arc<Mutex<LiveMockBoxState>>,
    store: Arc<StateStore>,
    client: Arc<BoxApiClient>,
    root: SyncRoot,
    dir: PathBuf,
    _tmp: TempDir,
    _box: wiremock::MockServer,
}

impl Server {
    async fn new(mode: SyncMode) -> Self {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("Data");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("ok.txt"), b"ok").unwrap();
        let paths = AppPaths::from_root(tmp.path().join("state"));
        let store = Arc::new(StateStore::open_in_app_paths(&paths).unwrap());
        let disk = BrokenDisk::mount(&dir.join("disk"), &paths, &ON_THE_DISK);
        let mounts = MountTable::from_mount_points(std::iter::empty::<PathBuf>());
        let root = initialize_sync_root(&store, &mounts, "1", "Data", mode, &dir, None).unwrap();
        let (server, state) = mock_box().await;
        let client = Arc::new(box_client(&server.uri()));
        Self {
            disk,
            state,
            store,
            client,
            root,
            dir,
            _tmp: tmp,
            _box: server,
        }
    }

    /// A pass over the whole folder, in the way of a big or of a small one.
    async fn sync(&self, is_big: bool) -> Result<WholeRootPass, ReconcileError> {
        let mounts = MountTable::from_mount_points(std::iter::empty::<PathBuf>());
        let engine = SyncEngine::new(
            (*self.client).clone(),
            Arc::clone(&self.store),
            TwoLaneExecutor::new(QueueConfig::default()),
            TransferConfig::default(),
            ReconcilePolicy::default(),
        )
        .with_mount_table(mounts);
        let engine = if is_big {
            engine
                .with_backup_subtree_checkpoint_threshold(1)
                .with_backup_streaming_window_size(1)
        } else {
            engine
        };
        let root = self.store.get_sync_root(self.root.id).unwrap().unwrap();
        engine
            .reconcile_whole_root_with_hooks(&root, None, None, None)
            .await
    }

    fn on_box(&self) -> BTreeMap<String, Vec<u8>> {
        let files = self.state.lock().unwrap().collect_rel_files("1");
        files.into_iter().map(|(rel, (_, b))| (rel, b)).collect()
    }

    fn is_alert_open(&self) -> bool {
        let alerts = self.store.list_open_alert_incidents().unwrap();
        let is_ours = |kind| kind == AlertIncidentKind::UnreadableScanDirs;
        alerts.iter().any(|alert| is_ours(alert.kind))
    }
}

/// Nothing that cannot be looked at counts as deleted, and everything else is still backed up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_what_a_failing_disk_does_not_show_stays_on_box() {
    if !require_or_probe_fuse_for_tests() {
        return;
    }
    let faults = [
        ("", Broken::Content, libc::EIO),
        ("b", Broken::Entry, libc::EIO),
        ("b", Broken::Content, libc::EIO),
        ("b", Broken::Content, libc::EACCES),
        ("b/deep", Broken::Entry, libc::EUCLEAN),
        ("b/deep", Broken::Content, libc::EIO),
        ("c/3.txt", Broken::Entry, libc::EIO),
    ];
    for (mode, is_big) in [(MODES[0], false), (MODES[0], true), (MODES[1], false)] {
        let mut server = Server::new(mode).await;
        server.sync(is_big).await.unwrap();
        let before = server.on_box();
        assert_eq!(before.len(), 6);
        let mut expected = before.clone();
        for (at, (path, what, errno)) in faults.into_iter().enumerate() {
            let case = format!("{mode:?} big={is_big} {path:?} {what:?} {errno}");
            server.disk.breaks(path, what, errno);
            let new = format!("new-{at}.txt");
            fs::write(server.dir.join(&new), &new).unwrap();
            expected.insert(new.clone(), new.into_bytes());
            for _ in 0..2 {
                let pass = server.sync(is_big).await;
                assert!(pass.is_ok_and(|p| p.comparison_error.is_none()), "{case}");
            }
            assert_eq!(server.on_box(), expected, "{case}");
            assert!(server.is_alert_open(), "{case}");

            server.disk.heals();
            server.sync(is_big).await.unwrap();
            assert_eq!(server.on_box(), expected, "{case}");
            assert!(!server.is_alert_open(), "{case}");
        }
        server.disk.dies();
        server.sync(is_big).await.unwrap();
        assert_eq!(server.on_box(), expected, "{mode:?} big={is_big}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_a_damaged_file_does_not_stop_the_backup_of_the_others() {
    if !require_or_probe_fuse_for_tests() {
        return;
    }
    for (mode, is_big) in [(MODES[0], false), (MODES[0], true), (MODES[1], false)] {
        let server = Server::new(mode).await;
        server.disk.breaks("c/3.txt", Broken::Content, libc::EIO);
        for _ in 0..2 {
            let pass = server.sync(is_big).await;
            assert!(pass.is_ok_and(|p| p.comparison_error.is_none()));
        }
        let on_box = server.on_box();
        assert_eq!(on_box.len(), 5, "{on_box:?}");
        assert!(!on_box.contains_key("disk/c/3.txt"));
        assert!(server.is_alert_open());

        server.disk.heals();
        server.sync(is_big).await.unwrap();
        assert_eq!(server.on_box().len(), 6);
        assert!(!server.is_alert_open());

        // A damaged newer version keeps the version on Box.
        server.disk.save("c/3.txt", b"newer");
        server.disk.breaks("c/3.txt", Broken::Content, libc::EIO);
        server.sync(is_big).await.unwrap();
        assert_eq!(server.on_box()["disk/c/3.txt"], b"c3");
        server.disk.heals();
        server.sync(is_big).await.unwrap();
        assert_eq!(server.on_box()["disk/c/3.txt"], b"newer");
    }
}
