//! Core `OnlineOnlyFs` FUSE request dispatcher and POSIX filesystem operations.

mod events_inval;
mod file_read;
mod lookup_read;
#[cfg(test)]
mod offline_tests;
mod uncovered_saves;
mod write_io;
mod write_rename;
mod xattr_stat;

use super::protocol::{
    io_err_to_errno, parse_cstr, parse_two_cstrs, pod_to_bytes, read_pod_unaligned, try_read_pod,
    write_fuse_error, write_fuse_reply, FuseAccessIn, FuseBatchForgetIn, FuseCreateIn, FuseFlushIn,
    FuseForgetIn, FuseForgetOne, FuseFsyncIn, FuseGetxattrIn, FuseInHeader, FuseInitOut,
    FuseInitPrefixIn, FuseInterruptIn, FuseMkdirIn, FuseMknodIn, FuseOpenIn, FuseReadIn,
    FuseReleaseIn, FuseRename2In, FuseRenameIn, FuseSetattrIn, FuseSetxattrCompatIn, FuseWriteIn,
    FUSE_ACCESS, FUSE_ASYNC_READ, FUSE_ATOMIC_O_TRUNC, FUSE_AUTO_INVAL_DATA, FUSE_BATCH_FORGET,
    FUSE_BIG_WRITES, FUSE_CREATE, FUSE_DESTROY, FUSE_DO_READDIRPLUS, FUSE_FLUSH, FUSE_FORGET,
    FUSE_FSYNC, FUSE_FSYNCDIR, FUSE_GETATTR, FUSE_GETXATTR, FUSE_INIT, FUSE_INTERRUPT,
    FUSE_KERNEL_VERSION, FUSE_LISTXATTR, FUSE_LOOKUP, FUSE_MAX_PAGES, FUSE_MAX_WRITE_BYTES,
    FUSE_MKDIR, FUSE_MKNOD, FUSE_OPEN, FUSE_OPENDIR, FUSE_PARALLEL_DIROPS, FUSE_READ, FUSE_READDIR,
    FUSE_READDIRPLUS, FUSE_READDIRPLUS_AUTO, FUSE_RELEASE, FUSE_RELEASEDIR, FUSE_REMOVEXATTR,
    FUSE_RENAME, FUSE_RENAME2, FUSE_RMDIR, FUSE_SETATTR, FUSE_SETXATTR, FUSE_STATFS,
    FUSE_SUPPORTED_MINOR_VERSION, FUSE_SYNCFS, FUSE_UNLINK, FUSE_WRITE,
};
pub(super) use uncovered_saves::CoveredFolder;

use super::{read_proc_caller_comm, OnlineOnlyMountConfig};
use crate::notifications::Notifier;
use openboxsync_core::box_api::{BoxApiClient, BoxEntry};
use openboxsync_core::db::{StateStore, SyncRoot};
use openboxsync_core::hydration::{HydrationCacheManager, RemoteFileSpec, WritableStagingHandle};
use openboxsync_core::ignore::IgnoreFilter;
use openboxsync_core::transfers::metadata_mtime_ns;
use openboxsync_core::virtual_fs::{
    DeferredDeleteQueue, HydrationProgressTracker, MetadataTable, NodePinGuard, NodePins,
    OnlineOverlayIndex,
};
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::mem::size_of;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, OnceLock, RwLock as StdRwLock, Weak};
use std::time::Duration;
use tokio::io::unix::AsyncFd;
use tokio::sync::{watch, Mutex, Semaphore};

const MAX_CONCURRENT_WARM_ROOT_PREFETCHES: usize = 4;

pub(super) fn shared_warm_root_prefetch_sem() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_WARM_ROOT_PREFETCHES)))
}

/// Reuses a single compiled global [`IgnoreFilter`] across `OnlineOnly` mounts that have no
/// per-root exclusion rules and no local `.boxignore` file, eliminating duplicate glob DFAs when
/// 50+ mounts are active simultaneously.
pub(super) fn resolve_online_ignore_filter(
    store: &StateStore,
    root_id: i64,
    initial_root_boxignore: Option<&str>,
    shared_global_ignore: Option<Arc<IgnoreFilter>>,
) -> Arc<IgnoreFilter> {
    if initial_root_boxignore.is_none() {
        if let Some(shared) = shared_global_ignore {
            if store
                .list_exclusion_rules(root_id)
                .is_ok_and(|ex| ex.is_empty())
            {
                return shared;
            }
        }
    }
    Arc::new(
        store
            .load_online_root_ignore_filter(root_id, initial_root_boxignore)
            .unwrap_or_default(),
    )
}

pub(super) const POSITIVE_ENTRY_CACHE_TTL: Duration = Duration::from_secs(4);
pub(super) const POSITIVE_DIR_ATTR_TTL: Duration = Duration::from_secs(4);
pub(super) const POSITIVE_UNHYDRATED_FILE_ATTR_TTL: Duration = Duration::from_secs(2);
pub(super) const NEGATIVE_GENERAL_LOOKUP_TTL: Duration = Duration::from_secs(5);
pub(super) const NEGATIVE_TRASH_LOOKUP_TTL: Duration = Duration::from_secs(30);
/// How long a folder is shown as it was before Box is asked again after it could not be reached.
pub(super) const BOX_OUT_OF_REACH_WAIT: Duration = Duration::from_secs(5);
pub(super) const WRITER_WAIT: Duration = Duration::from_secs(1);
pub(super) const STALE_WHILE_REVALIDATE_MIN_TTL: Duration = Duration::from_secs(10);
pub(super) const FAST_INLINE_FLUSH_BUDGET: Duration = Duration::from_millis(250);
pub(super) const HYDRATION_ACTIVE_BADGE_IDLE_GRACE: Duration = Duration::from_secs(3);
pub(super) const FAILED_SAVE_NOTIFY_COOLDOWN: Duration = Duration::from_secs(30);
pub(super) const HYDRATION_NOTIFY_PER_FILE_COOLDOWN: Duration = Duration::from_secs(30);
pub(super) const HYDRATION_TRANSIENT_TIMEOUT_MS: i32 = 2500;

#[derive(Clone)]
pub(crate) enum OpenFileHandle {
    ReadOnlyVirtual {
        data: Arc<Vec<u8>>,
    },
    ReadOnlyCloud {
        ino: u64,
        spec: RemoteFileSpec,
        /// The `foreign_versions` of the node when it was opened.
        opened_version: u32,
    },
    /// Opened with `O_RDWR` / `O_WRONLY` without `O_TRUNC` (e.g. LibreOffice view-only open,
    /// `flock`, `touch`): avoids eagerly downloading or re-uploading unmodified cloud files,
    /// promoting lazily to `WritableStagingHandle` only on the first actual write/truncate.
    LazyReadWriteCloud {
        ino: u64,
        spec: RemoteFileSpec,
        /// The `foreign_versions` of the node when it was opened.
        opened_version: u32,
        promoted_writer: Arc<Mutex<Option<WritableStagingHandle>>>,
    },
    ReadOnlyLocalDirty {
        ino: u64,
        rel_path: Arc<StdRwLock<String>>,
        /// Open read-only handle on the local staging file so POSIX unlink-while-open readers keep
        /// draining bytes even after `op_unlink` discards the SQLite `dirty_staging_files` row.
        staging_file: Option<Arc<StdMutex<fs::File>>>,
    },
    WritableStaging {
        ino: u64,
        writer: Arc<Mutex<Option<WritableStagingHandle>>>,
        is_new_unlinked_box_id: bool,
    },
    LocalScratch {
        ino: u64,
        file: Arc<StdMutex<fs::File>>,
        writable: bool,
        flushed: Arc<AtomicBool>,
    },
}

impl OpenFileHandle {
    fn ino(&self) -> Option<u64> {
        match self {
            Self::ReadOnlyVirtual { .. } => None,
            Self::ReadOnlyCloud { ino, .. }
            | Self::LazyReadWriteCloud { ino, .. }
            | Self::ReadOnlyLocalDirty { ino, .. }
            | Self::WritableStaging { ino, .. }
            | Self::LocalScratch { ino, .. } => Some(*ino),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct DirEntrySnapshot {
    pub ino: u64,
    pub name: String,
    pub dt_type: u32,
}

/// An open directory: its entry snapshot plus a pin that keeps the folder resolvable for lookups
/// made relative to the open descriptor (`openat`, `find`, `rm -r`).
pub(crate) struct OpenDirHandle {
    pub entries: Arc<Vec<DirEntrySnapshot>>,
    pub _pin: NodePinGuard,
}

/// Returned for a node ID the kernel still remembers but the bounded metadata table has evicted.
/// `ESTALE` makes the VFS walk the path again and pick up the item's current node, whereas `ENOENT`
/// would report an item that exists on Box as missing.
pub(super) const EVICTED_NODE_ERRNO: i32 = libc::ESTALE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirFetchOutcome {
    Ready,
    Failed(i32),
    Cancelled,
}

/// A folder listing that was asked for and has not been taken over yet.
pub(crate) struct ListingInFlight {
    pub outcome: Arc<watch::Sender<Option<DirFetchOutcome>>>,
    /// By Box id, what this mount changed on Box since then and the listing may not know: the
    /// item as it is now, or `None` when it is not in this folder any more.
    pub changed_meanwhile: HashMap<String, Option<BoxEntry>>,
}

pub(crate) struct DirFetchGuard<'a> {
    pub fs: &'a OnlineOnlyFs,
    pub folder_box_id: String,
    pub tx: Arc<watch::Sender<Option<DirFetchOutcome>>>,
    pub completed: bool,
}

impl DirFetchGuard<'_> {
    pub(crate) fn finish(&mut self, outcome: DirFetchOutcome) {
        if !self.completed {
            self.completed = true;
            self.fs.lock_listings().remove(&self.folder_box_id);
            let _ = self.tx.send(Some(outcome));
        }
    }
}

impl Drop for DirFetchGuard<'_> {
    fn drop(&mut self) {
        self.finish(DirFetchOutcome::Cancelled);
    }
}

/// Initialization parameters for constructing a mounted [`OnlineOnlyFs`].
pub(crate) struct OnlineOnlyFsInit {
    pub(crate) root: SyncRoot,
    pub(crate) store: Arc<StateStore>,
    pub(crate) client: Arc<BoxApiClient>,
    pub(crate) hydration: Arc<HydrationCacheManager>,
    pub(crate) notifier: Arc<dyn Notifier>,
    pub(crate) config: OnlineOnlyMountConfig,
    pub(crate) root_marker_bytes: Vec<u8>,
    pub(crate) initial_root_boxignore: Option<String>,
    pub(crate) shared_global_ignore: Option<Arc<IgnoreFilter>>,
    pub(crate) shutdown_rx: watch::Receiver<bool>,
}

/// Core state for a single mounted `OnlineOnly` sync root.
pub(crate) struct OnlineOnlyFs {
    pub(crate) root: SyncRoot,
    pub(crate) store: Arc<StateStore>,
    pub(crate) client: Arc<BoxApiClient>,
    pub(crate) hydration: Arc<HydrationCacheManager>,
    pub(crate) notifier: Arc<dyn Notifier>,
    pub(crate) config: OnlineOnlyMountConfig,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) fuse_fd: StdRwLock<Option<Arc<AsyncFd<fs::File>>>>,
    pub(crate) root_marker_bytes: Arc<Vec<u8>>,
    pub(crate) initial_root_boxignore: Option<String>,
    pub(crate) cached_ignore: StdRwLock<Arc<IgnoreFilter>>,
    pub(crate) overlay: Arc<OnlineOverlayIndex>,
    pub(crate) meta: Mutex<MetadataTable>,
    /// Shares the pin registry of `meta` so operations can protect nodes without holding its lock.
    pub(crate) pins: NodePins,
    /// By the Box id of the folder.
    pub(crate) listings_in_flight: StdMutex<HashMap<String, ListingInFlight>>,
    pub(crate) deferred_deletes: DeferredDeleteQueue,
    pub(crate) next_fh: AtomicU64,
    pub(crate) file_handles: Mutex<HashMap<u64, OpenFileHandle>>,
    pub(crate) dir_handles: Mutex<HashMap<u64, OpenDirHandle>>,
    pub(crate) in_flight_requests: StdMutex<HashMap<u64, watch::Sender<bool>>>,
    pub(crate) hydration_progress: HydrationProgressTracker,
    pub(crate) pending_new_flushes: StdMutex<HashMap<String, u64>>,
    pub(crate) flush_seq: AtomicU64,
    pub(crate) shutdown_rx: watch::Receiver<bool>,
    pub(crate) background_flushes: StdMutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl OnlineOnlyFs {
    pub(crate) fn new(init: OnlineOnlyFsInit) -> Arc<Self> {
        let OnlineOnlyFsInit {
            root,
            store,
            client,
            hydration,
            notifier,
            config,
            root_marker_bytes,
            initial_root_boxignore,
            shared_global_ignore,
            shutdown_rx,
        } = init;
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let mut meta = MetadataTable::new(&root.box_folder_id, config.max_metadata_entries);
        let overlay = Arc::new(OnlineOverlayIndex::load_from_store(&store, root.id));
        meta.set_overlay(Arc::clone(&overlay));
        let initial_ignore = resolve_online_ignore_filter(
            &store,
            root.id,
            initial_root_boxignore.as_deref(),
            shared_global_ignore,
        );

        let root_id = root.id;
        let mounted = Arc::new(Self {
            root,
            store,
            client,
            hydration,
            notifier,
            config,
            uid,
            gid,
            fuse_fd: StdRwLock::new(None),
            root_marker_bytes: Arc::new(root_marker_bytes),
            initial_root_boxignore,
            cached_ignore: StdRwLock::new(initial_ignore),
            overlay,
            pins: meta.pins.clone(),
            meta: Mutex::new(meta),
            listings_in_flight: StdMutex::new(HashMap::new()),
            deferred_deletes: DeferredDeleteQueue::for_fuse(),
            next_fh: AtomicU64::new(1),
            file_handles: Mutex::new(HashMap::new()),
            dir_handles: Mutex::new(HashMap::new()),
            in_flight_requests: StdMutex::new(HashMap::new()),
            hydration_progress: HydrationProgressTracker::new(),
            pending_new_flushes: StdMutex::new(HashMap::new()),
            flush_seq: AtomicU64::new(1),
            shutdown_rx,
            background_flushes: StdMutex::new(Vec::new()),
        });
        let observer: Weak<Self> = Arc::downgrade(&mounted);
        mounted.hydration.observe_uploads(root_id, observer);
        mounted
    }

    /// Call this after every change that this mount makes on Box, before its own nodes follow:
    /// a listing that is on the wire may have been made before the change and must not undo it.
    /// `now` is the item as it is now, or `None` when it was deleted.
    pub(super) fn tell_listings_in_flight(&self, box_id: &str, now: Option<&BoxEntry>) {
        // When `now` is `Some` with `parent == None`, Box omitted the parent folder from the
        // response; never treat that as a deletion from every in-flight folder listing.
        if let Some(entry) = now {
            if entry.parent.is_none() {
                return;
            }
        }
        for (folder_box_id, listing) in self.lock_listings().iter_mut() {
            let here = now.filter(|e| e.parent.as_ref().is_some_and(|p| p.id == *folder_box_id));
            listing
                .changed_meanwhile
                .insert(box_id.to_string(), here.cloned());
        }
    }

    pub(super) fn lock_listings(&self) -> MutexGuard<'_, HashMap<String, ListingInFlight>> {
        self.listings_in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn set_fuse_fd(&self, fd: Arc<AsyncFd<fs::File>>) {
        *self.fuse_fd.write().unwrap_or_else(|e| e.into_inner()) = Some(fd);
    }

    pub(crate) fn clear_fuse_fd(&self) {
        *self.fuse_fd.write().unwrap_or_else(|e| e.into_inner()) = None;
    }

    pub(super) fn clone_fuse_fd(&self) -> Option<Arc<AsyncFd<fs::File>>> {
        self.fuse_fd
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(super) fn register_background_flush(&self, handle: tokio::task::JoinHandle<()>) {
        let mut guard = self
            .background_flushes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|h| !h.is_finished());
        guard.push(handle);
    }

    pub(super) fn alloc_fh(&self) -> u64 {
        self.next_fh.fetch_add(1, Ordering::Relaxed)
    }

    pub(super) fn resolve_caller_comm(&self, pid: u32) -> Option<String> {
        if let Some(ref custom) = self.config.caller_comm_resolver {
            return custom(pid);
        }
        read_proc_caller_comm(pid)
    }

    fn register_request_cancel(&self, unique: u64) -> watch::Receiver<bool> {
        let (tx, rx) = watch::channel(false);
        let mut map = self
            .in_flight_requests
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.insert(unique, tx);
        rx
    }

    fn unregister_request_cancel(&self, unique: u64) {
        let mut map = self
            .in_flight_requests
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.remove(&unique);
    }

    fn interrupt_request(&self, target_unique: u64) {
        let tx_opt = {
            let map = self
                .in_flight_requests
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.get(&target_unique).cloned()
        };
        if let Some(tx) = tx_opt {
            let _ = tx.send(true);
        }
    }

    pub(super) async fn read_std_file_slice_async(
        file: Arc<StdMutex<fs::File>>,
        offset: u64,
        want: usize,
    ) -> Result<Vec<u8>, i32> {
        tokio::task::spawn_blocking(move || Self::read_std_file_slice(&file, offset, want))
            .await
            .map_err(|_| libc::EIO)?
    }

    pub(super) fn read_std_file_slice(
        file: &Arc<StdMutex<fs::File>>,
        offset: u64,
        want: usize,
    ) -> Result<Vec<u8>, i32> {
        let mut f = file.lock().unwrap_or_else(|e| e.into_inner());
        let len = f.metadata().map_err(io_err_to_errno)?.len();
        if offset >= len {
            return Ok(Vec::new());
        }
        f.seek(SeekFrom::Start(offset)).map_err(io_err_to_errno)?;
        let mut buf = vec![0u8; want.min((len - offset) as usize)];
        let mut total = 0usize;
        while total < buf.len() {
            let n = f.read(&mut buf[total..]).map_err(io_err_to_errno)?;
            if n == 0 {
                break;
            }
            total += n;
        }
        buf.truncate(total);
        Ok(buf)
    }

    /// The open files of `ino`. Whoever waits for a writer, which can take as long as a download,
    /// must not hold the list of open files: every other request needs it.
    pub(super) async fn open_handles(&self, wanted: impl Fn(u64) -> bool) -> Vec<OpenFileHandle> {
        let handles = self.file_handles.lock().await;
        let matching = handles.values().filter(|h| h.ino().is_some_and(&wanted));
        matching.cloned().collect()
    }

    pub(super) async fn open_fd_metadata_for_ino(&self, target_ino: u64) -> Option<(u64, i64)> {
        for handle in self.open_handles(|ino| ino == target_ino).await {
            let meta = match handle {
                OpenFileHandle::ReadOnlyLocalDirty {
                    staging_file: Some(f),
                    ..
                } => tokio::task::spawn_blocking(move || {
                    let guard = f.lock().unwrap_or_else(|e| e.into_inner());
                    guard.metadata().ok()
                })
                .await
                .ok()
                .flatten(),
                OpenFileHandle::WritableStaging { writer, .. } => {
                    let guard = writer.lock().await;
                    match guard.as_ref() {
                        Some(w) => w.metadata_async().await.ok(),
                        None => None,
                    }
                }
                OpenFileHandle::LazyReadWriteCloud {
                    promoted_writer, ..
                } => {
                    // Before its first change the whole file is fetched, which can take minutes.
                    let guard = tokio::time::timeout(WRITER_WAIT, promoted_writer.lock()).await;
                    match guard.ok() {
                        Some(w_guard) => match w_guard.as_ref() {
                            Some(w) => w.metadata_async().await.ok(),
                            None => None,
                        },
                        None => None,
                    }
                }
                _ => None,
            };
            if let Some(meta) = meta {
                return Some((meta.len(), metadata_mtime_ns(&meta).unwrap_or(0)));
            }
        }
        None
    }

    async fn run_interruptible<T, F>(self: &Arc<Self>, unique: u64, fut: F) -> Result<T, i32>
    where
        F: std::future::Future<Output = Result<T, i32>>,
    {
        let mut cancel_rx = self.register_request_cancel(unique);
        let res = tokio::select! {
            biased;
            _ = cancel_rx.wait_for(|v| *v) => Err(libc::EINTR),
            out = fut => out,
        };
        self.unregister_request_cancel(unique);
        res
    }

    fn handle_fuse_init(body: &[u8]) -> Result<Vec<u8>, i32> {
        let Some(init_in) = try_read_pod::<FuseInitPrefixIn>(body) else {
            return Err(libc::EINVAL);
        };
        if init_in.major < FUSE_KERNEL_VERSION {
            return Err(libc::EPROTO);
        }
        let negotiated_minor = if init_in.major > FUSE_KERNEL_VERSION {
            FUSE_SUPPORTED_MINOR_VERSION
        } else {
            init_in.minor.min(FUSE_SUPPORTED_MINOR_VERSION)
        };
        let supported_flags = FUSE_ASYNC_READ
            | FUSE_ATOMIC_O_TRUNC
            | FUSE_BIG_WRITES
            | FUSE_AUTO_INVAL_DATA
            | FUSE_DO_READDIRPLUS
            | FUSE_READDIRPLUS_AUTO
            | FUSE_PARALLEL_DIROPS
            | FUSE_MAX_PAGES;
        let init_out = FuseInitOut {
            major: FUSE_KERNEL_VERSION,
            minor: negotiated_minor,
            max_readahead: init_in.max_readahead.max(1024 * 1024),
            flags: init_in.flags & supported_flags,
            max_background: 64,
            congestion_threshold: 48,
            max_write: FUSE_MAX_WRITE_BYTES,
            time_gran: 1,
            max_pages: (FUSE_MAX_WRITE_BYTES / 4096) as u16,
            map_alignment: 0,
            flags2: 0,
            max_stack_depth: 0,
            request_timeout: 0,
            unused: [0; 11],
        };
        Ok(pod_to_bytes(&init_out))
    }

    // --- Packet Dispatcher ---

    pub(crate) async fn dispatch_packet(self: &Arc<Self>, fuse_fd: RawFd, packet: Vec<u8>) {
        if packet.len() < size_of::<FuseInHeader>() {
            return;
        }
        let header: FuseInHeader = unsafe { read_pod_unaligned(&packet, 0) };
        let body = &packet[size_of::<FuseInHeader>()..];

        match header.opcode {
            FUSE_FORGET => {
                if let Some(arg) = try_read_pod::<FuseForgetIn>(body) {
                    let invals = self.meta.lock().await.forget(header.nodeid, arg.nlookup);
                    self.push_kernel_entry_invalidations(invals);
                }
                return;
            }
            FUSE_BATCH_FORGET => {
                if let Some(batch) = try_read_pod::<FuseBatchForgetIn>(body) {
                    let invals = {
                        let mut meta = self.meta.lock().await;
                        let mut off = size_of::<FuseBatchForgetIn>();
                        for _ in 0..batch.count {
                            if off + size_of::<FuseForgetOne>() > body.len() {
                                break;
                            }
                            let one: FuseForgetOne = unsafe { read_pod_unaligned(body, off) };
                            meta.forget_no_evict(one.nodeid, one.nlookup);
                            off += size_of::<FuseForgetOne>();
                        }
                        meta.evict_excess_if_needed()
                    };
                    if !invals.is_empty() {
                        self.push_kernel_entry_invalidations(invals);
                    }
                }
                return;
            }
            FUSE_INTERRUPT => {
                if let Some(intr) = try_read_pod::<FuseInterruptIn>(body) {
                    self.interrupt_request(intr.unique);
                }
                return;
            }
            _ => {}
        }

        let reply: Result<Vec<u8>, i32> = match header.opcode {
            FUSE_INIT => Self::handle_fuse_init(body),
            FUSE_DESTROY | FUSE_FSYNCDIR | FUSE_SYNCFS => Ok(Vec::new()),
            FUSE_ACCESS => match try_read_pod::<FuseAccessIn>(body) {
                Some(arg) => self
                    .op_access(header.nodeid, arg.mask)
                    .await
                    .map(|()| Vec::new()),
                None => Err(libc::EINVAL),
            },
            FUSE_LOOKUP => match parse_cstr(body) {
                Some((name, _)) => self
                    .run_interruptible(header.unique, self.op_lookup(header.nodeid, name))
                    .await
                    .map(|v| pod_to_bytes(&v)),
                None => Err(libc::EINVAL),
            },
            FUSE_GETATTR => self
                .op_getattr(header.nodeid)
                .await
                .map(|v| pod_to_bytes(&v)),
            FUSE_SETATTR => match try_read_pod::<FuseSetattrIn>(body) {
                Some(arg) => self
                    .op_setattr(header.nodeid, &arg)
                    .await
                    .map(|v| pod_to_bytes(&v)),
                None => Err(libc::EINVAL),
            },
            FUSE_STATFS => self.op_statfs().await.map(|v| pod_to_bytes(&v)),
            FUSE_OPENDIR => self
                .run_interruptible(header.unique, self.op_opendir(header.nodeid))
                .await
                .map(|v| pod_to_bytes(&v)),
            FUSE_READDIR => match try_read_pod::<FuseReadIn>(body) {
                Some(arg) => self.op_readdir(arg.fh, arg.offset, arg.size).await,
                None => Err(libc::EINVAL),
            },
            FUSE_READDIRPLUS => match try_read_pod::<FuseReadIn>(body) {
                Some(arg) => self.op_readdirplus(arg.fh, arg.offset, arg.size).await,
                None => Err(libc::EINVAL),
            },
            FUSE_RELEASEDIR => match try_read_pod::<FuseReleaseIn>(body) {
                Some(arg) => self.op_releasedir(arg.fh).await.map(|()| Vec::new()),
                None => Err(libc::EINVAL),
            },
            FUSE_OPEN => match try_read_pod::<FuseOpenIn>(body) {
                Some(arg) => self
                    .op_open(header.nodeid, arg.flags, header.pid)
                    .await
                    .map(|v| pod_to_bytes(&v)),
                None => Err(libc::EINVAL),
            },
            FUSE_CREATE => match try_read_pod::<FuseCreateIn>(body) {
                Some(arg) => match parse_cstr(&body[size_of::<FuseCreateIn>()..]) {
                    Some((name, _)) => self
                        .op_create(header.nodeid, name, arg.flags)
                        .await
                        .map(|v| pod_to_bytes(&v)),
                    None => Err(libc::EINVAL),
                },
                None => Err(libc::EINVAL),
            },
            FUSE_MKNOD => match try_read_pod::<FuseMknodIn>(body) {
                Some(arg) => {
                    if (arg.mode & libc::S_IFMT) != libc::S_IFREG && (arg.mode & libc::S_IFMT) != 0
                    {
                        Err(libc::EPERM)
                    } else if let Some((name, _)) = parse_cstr(&body[size_of::<FuseMknodIn>()..]) {
                        let mknod_flags = (libc::O_CREAT | libc::O_EXCL | libc::O_RDWR) as u32;
                        match self.op_create(header.nodeid, name, mknod_flags).await {
                            Ok(created) => {
                                let _ = self.op_release(created.open.fh).await;
                                Ok(pod_to_bytes(&created.entry))
                            }
                            Err(e) => Err(e),
                        }
                    } else {
                        Err(libc::EINVAL)
                    }
                }
                None => Err(libc::EINVAL),
            },
            FUSE_READ => match try_read_pod::<FuseReadIn>(body) {
                Some(arg) => {
                    let cancel_rx = self.register_request_cancel(header.unique);
                    let res = self
                        .op_read(arg.fh, arg.offset, arg.size, header.pid, cancel_rx)
                        .await;
                    self.unregister_request_cancel(header.unique);
                    res
                }
                None => Err(libc::EINVAL),
            },
            FUSE_WRITE => match try_read_pod::<FuseWriteIn>(body) {
                Some(arg) => {
                    let hdr_sz = size_of::<FuseWriteIn>();
                    let n = arg.size as usize;
                    if hdr_sz + n > body.len() {
                        Err(libc::EINVAL)
                    } else {
                        self.op_write(arg.fh, arg.offset, &body[hdr_sz..hdr_sz + n])
                            .await
                            .map(|v| pod_to_bytes(&v))
                    }
                }
                None => Err(libc::EINVAL),
            },
            FUSE_FLUSH => match try_read_pod::<FuseFlushIn>(body) {
                Some(arg) => self.op_flush(arg.fh).await.map(|()| Vec::new()),
                None => Err(libc::EINVAL),
            },
            FUSE_FSYNC => match try_read_pod::<FuseFsyncIn>(body) {
                Some(arg) => self.op_fsync(arg.fh).await.map(|()| Vec::new()),
                None => Err(libc::EINVAL),
            },
            FUSE_RELEASE => match try_read_pod::<FuseReleaseIn>(body) {
                Some(arg) => self.op_release(arg.fh).await.map(|()| Vec::new()),
                None => Err(libc::EINVAL),
            },
            FUSE_MKDIR => match try_read_pod::<FuseMkdirIn>(body) {
                Some(_arg) => match parse_cstr(&body[size_of::<FuseMkdirIn>()..]) {
                    Some((name, _)) => self
                        .op_mkdir(header.nodeid, name)
                        .await
                        .map(|v| pod_to_bytes(&v)),
                    None => Err(libc::EINVAL),
                },
                None => Err(libc::EINVAL),
            },
            FUSE_UNLINK => match parse_cstr(body) {
                Some((name, _)) => self
                    .op_unlink(header.nodeid, name)
                    .await
                    .map(|()| Vec::new()),
                None => Err(libc::EINVAL),
            },
            FUSE_RMDIR => match parse_cstr(body) {
                Some((name, _)) => self
                    .op_rmdir(header.nodeid, name)
                    .await
                    .map(|()| Vec::new()),
                None => Err(libc::EINVAL),
            },
            FUSE_RENAME => match try_read_pod::<FuseRenameIn>(body) {
                Some(arg) => {
                    let rest = &body[size_of::<FuseRenameIn>()..];
                    match parse_two_cstrs(rest) {
                        Some((old_name, new_name)) => self
                            .op_rename(header.nodeid, old_name, arg.newdir, new_name, 0)
                            .await
                            .map(|()| Vec::new()),
                        None => Err(libc::EINVAL),
                    }
                }
                None => Err(libc::EINVAL),
            },
            FUSE_RENAME2 => match try_read_pod::<FuseRename2In>(body) {
                Some(arg) => {
                    let rest = &body[size_of::<FuseRename2In>()..];
                    match parse_two_cstrs(rest) {
                        Some((old_name, new_name)) => self
                            .op_rename(header.nodeid, old_name, arg.newdir, new_name, arg.flags)
                            .await
                            .map(|()| Vec::new()),
                        None => Err(libc::EINVAL),
                    }
                }
                None => Err(libc::EINVAL),
            },
            FUSE_GETXATTR => match try_read_pod::<FuseGetxattrIn>(body) {
                Some(arg) => match parse_cstr(&body[size_of::<FuseGetxattrIn>()..]) {
                    Some((attr_name, _)) => {
                        self.op_getxattr(header.nodeid, attr_name, arg.size).await
                    }
                    None => Err(libc::EINVAL),
                },
                None => Err(libc::EINVAL),
            },
            FUSE_LISTXATTR => match try_read_pod::<FuseGetxattrIn>(body) {
                Some(arg) => self.op_listxattr(header.nodeid, arg.size).await,
                None => Err(libc::EINVAL),
            },
            FUSE_SETXATTR => match try_read_pod::<FuseSetxattrCompatIn>(body) {
                Some(arg) => {
                    let rest = &body[size_of::<FuseSetxattrCompatIn>()..];
                    match parse_cstr(rest) {
                        Some((attr_name, val_slice)) => {
                            let val_len = arg.size as usize;
                            if val_len > val_slice.len() {
                                Err(libc::EINVAL)
                            } else {
                                self.run_interruptible(
                                    header.unique,
                                    self.op_setxattr(
                                        header.nodeid,
                                        attr_name,
                                        &val_slice[..val_len],
                                        arg.flags,
                                    ),
                                )
                                .await
                                .map(|()| Vec::new())
                            }
                        }
                        None => Err(libc::EINVAL),
                    }
                }
                None => Err(libc::EINVAL),
            },
            FUSE_REMOVEXATTR => match parse_cstr(body) {
                Some((attr_name, _)) => self
                    .op_removexattr(header.nodeid, attr_name)
                    .await
                    .map(|()| Vec::new()),
                None => Err(libc::EINVAL),
            },
            _ => Err(libc::ENOSYS),
        };

        match reply {
            Ok(payload) => write_fuse_reply(fuse_fd, header.unique, &payload),
            Err(errno) => write_fuse_error(fuse_fd, header.unique, errno),
        }
    }
}
