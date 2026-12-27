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

/// RAII guard for a single `HydrationCacheManager::register_open_cloud_reader` lease.
/// Shared via `Arc` across temporary clones of [`OpenFileHandle`] during `op_read`/`op_write`/
/// `op_flush` so `unregister_open_cloud_reader` runs exactly once when the handle is closed,
/// demoted to local scratch, or drained on unmount.
pub(crate) struct CloudReaderGuard {
    hydration: Arc<HydrationCacheManager>,
    box_file_id: String,
}

impl CloudReaderGuard {
    pub(crate) fn acquire(hydration: Arc<HydrationCacheManager>, box_file_id: String) -> Arc<Self> {
        hydration.register_open_cloud_reader(&box_file_id);
        Arc::new(Self {
            hydration,
            box_file_id,
        })
    }
}

impl Drop for CloudReaderGuard {
    fn drop(&mut self) {
        self.hydration
            .unregister_open_cloud_reader(&self.box_file_id);
    }
}

/// RAII drop-guard ensuring every reply-expecting `/dev/fuse` request receives exactly one
/// kernel response. If a handler panics or is cancelled before replying, `Drop` sends `-EIO`
/// so kernel VFS callers never wedge waiting on an unanswered `unique` ID.
pub(crate) struct FuseReplyGuard {
    fuse_fd: RawFd,
    unique: u64,
    opcode: u32,
    replied: bool,
}

impl FuseReplyGuard {
    pub(crate) fn new(fuse_fd: RawFd, unique: u64, opcode: u32) -> Self {
        Self {
            fuse_fd,
            unique,
            opcode,
            replied: false,
        }
    }

    pub(crate) fn reply_ok(mut self, payload: &[u8]) {
        self.replied = true;
        write_fuse_reply(self.fuse_fd, self.unique, payload);
    }

    pub(crate) fn reply_err(mut self, errno: i32) {
        self.replied = true;
        write_fuse_error(self.fuse_fd, self.unique, errno);
    }
}

impl Drop for FuseReplyGuard {
    fn drop(&mut self) {
        if !self.replied {
            tracing::error!(
                unique = self.unique,
                opcode = self.opcode,
                "FUSE request handler terminated without replying; sending -EIO"
            );
            write_fuse_error(self.fuse_fd, self.unique, libc::EIO);
        }
    }
}

/// Catches unwinds across `Future::poll` without external crate dependencies so a panic inside
/// any FUSE request handler never crashes the mount loop or wedges kernel callers.
struct CatchUnwindFuture<F>(std::panic::AssertUnwindSafe<F>);

impl<F: std::future::Future> std::future::Future for CatchUnwindFuture<F> {
    type Output = Result<F::Output, Box<dyn std::any::Any + Send>>;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        // SAFETY: structural projection through `AssertUnwindSafe` preserves pinning invariants.
        let inner = unsafe { self.map_unchecked_mut(|s| &mut s.0 .0) };
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| inner.poll(cx)))
            .map_or_else(|err| std::task::Poll::Ready(Err(err)), |p| p.map(Ok))
    }
}

fn panic_payload_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

/// Resolves only once `rx` observes `true`. If the corresponding `watch::Sender` is dropped while
/// the value is still `false`, stays pending forever instead of spuriously waking callers.
pub(super) async fn wait_for_watch_true(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            if *rx.borrow() {
                return;
            }
            std::future::pending::<()>().await;
        }
    }
}

struct RequestCancelGuard<'a> {
    fs: &'a OnlineOnlyFs,
    unique: u64,
}

impl Drop for RequestCancelGuard<'_> {
    fn drop(&mut self) {
        self.fs.unregister_request_cancel(self.unique);
    }
}

/// Owned RAII guard paired with [`OnlineOnlyFs::pre_register_request_cancel`] so requests
/// pre-registered on the `/dev/fuse` reader loop before `tokio::spawn` always clean up their
/// `in_flight_requests` entry even on malformed packets (`EINVAL`), panics, or task cancellation.
pub(crate) struct OwnedRequestCancelGuard {
    fs: Arc<OnlineOnlyFs>,
    unique: u64,
}

impl Drop for OwnedRequestCancelGuard {
    fn drop(&mut self) {
        self.fs.unregister_request_cancel(self.unique);
    }
}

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
        _reader_guard: Arc<CloudReaderGuard>,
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
        _reader_guard: Arc<CloudReaderGuard>,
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
    pub(crate) scratch_io_locks: StdMutex<HashMap<u64, Arc<Mutex<()>>>>,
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
            scratch_io_locks: StdMutex::new(HashMap::new()),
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

    /// Returns `true` for FUSE opcodes whose handlers honor `FUSE_INTERRUPT` cancellation.
    pub(crate) fn is_interruptible_opcode(opcode: u32) -> bool {
        matches!(
            opcode,
            FUSE_LOOKUP | FUSE_OPENDIR | FUSE_READ | FUSE_SETXATTR
        )
    }

    /// Pre-registers an interruptible request's `unique` ID synchronously on the `/dev/fuse`
    /// reader loop before `tokio::spawn`, eliminating the race where a subsequent `FUSE_INTERRUPT`
    /// executes before the spawned worker task enters its handler.
    pub(crate) fn pre_register_request_cancel(
        self: &Arc<Self>,
        unique: u64,
    ) -> OwnedRequestCancelGuard {
        let mut map = self
            .in_flight_requests
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.entry(unique).or_insert_with(|| watch::channel(false).0);
        OwnedRequestCancelGuard {
            fs: Arc::clone(self),
            unique,
        }
    }

    /// Processes a raw `FUSE_INTERRUPT` packet synchronously on the `/dev/fuse` reader loop so
    /// kernel FIFO ordering between an interruptible request and its `FUSE_INTERRUPT` is preserved.
    pub(crate) fn handle_interrupt_packet(&self, packet: &[u8]) {
        if packet.len() < size_of::<FuseInHeader>() {
            return;
        }
        let body = &packet[size_of::<FuseInHeader>()..];
        if let Some(intr) = try_read_pod::<FuseInterruptIn>(body) {
            self.interrupt_request(intr.unique);
        }
    }

    fn subscribe_or_register_request_cancel(&self, unique: u64) -> watch::Receiver<bool> {
        let mut map = self
            .in_flight_requests
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(tx) = map.get(&unique) {
            return tx.subscribe();
        }
        let (tx, rx) = watch::channel(false);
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
            // Use `send_replace` rather than `send` so an inline `FUSE_INTERRUPT` that arrives
            // after `pre_register_request_cancel` but before the spawned worker calls `subscribe()`
            // still updates the stored value to `true` even while receiver count is 0.
            tx.send_replace(true);
        }
    }

    /// Returns the per-`fh` async serialization lock for `LocalScratch` writes/truncates so
    /// rename-to-synced can quiesce concurrent `op_write`/`op_setattr` across snapshot + promotion.
    pub(super) fn scratch_io_lock_for_fh(&self, fh: u64) -> Arc<Mutex<()>> {
        let mut map = self
            .scratch_io_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Arc::clone(map.entry(fh).or_insert_with(|| Arc::new(Mutex::new(()))))
    }

    pub(super) fn remove_scratch_io_lock(&self, fh: u64) {
        let mut map = self
            .scratch_io_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.remove(&fh);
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

    /// Drains any remaining open file and directory handles during unmount (when Linux will never
    /// deliver `FUSE_RELEASE` / `FUSE_RELEASEDIR`) so `CloudReaderGuard` releases
    /// `open_cloud_readers` counts and any open staging writers flush/decrement cleanly.
    pub(crate) async fn drain_open_handles_on_unmount(&self) {
        let drained_files: Vec<OpenFileHandle> = {
            let mut handles = self.file_handles.lock().await;
            handles.drain().map(|(_, h)| h).collect()
        };
        self.scratch_io_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        let drained_dirs: Vec<OpenDirHandle> = {
            let mut dirs = self.dir_handles.lock().await;
            dirs.drain().map(|(_, h)| h).collect()
        };
        drop(drained_dirs);
        if !drained_files.is_empty() {
            let _ = tokio::task::spawn_blocking(move || {
                drop(drained_files);
            })
            .await;
        }
    }

    /// Returns the live `LocalScratch` handle details for `fh` if a concurrent rename-to-ignored
    /// demoted `fh` while an I/O caller was waiting on the old staging writer lock.
    pub(super) async fn get_demoted_local_scratch(
        &self,
        fh: u64,
    ) -> Option<(u64, Arc<StdMutex<fs::File>>, bool, Arc<AtomicBool>)> {
        let handles = self.file_handles.lock().await;
        match handles.get(&fh) {
            Some(OpenFileHandle::LocalScratch {
                ino,
                file,
                writable,
                flushed,
            }) => Some((*ino, Arc::clone(file), *writable, Arc::clone(flushed))),
            _ => None,
        }
    }

    /// Returns the live `WritableStaging` writer for `fh` if a concurrent rename-to-synced
    /// promoted `fh` while a `LocalScratch` I/O caller was waiting on `scratch_io_locks`.
    pub(super) async fn get_promoted_writable_staging(
        &self,
        fh: u64,
    ) -> Option<(u64, Arc<Mutex<Option<WritableStagingHandle>>>)> {
        let handles = self.file_handles.lock().await;
        match handles.get(&fh) {
            Some(OpenFileHandle::WritableStaging { ino, writer, .. }) => {
                Some((*ino, Arc::clone(writer)))
            }
            _ => None,
        }
    }

    async fn run_interruptible<T, F>(self: &Arc<Self>, unique: u64, fut: F) -> Result<T, i32>
    where
        F: std::future::Future<Output = Result<T, i32>>,
    {
        let mut cancel_rx = self.subscribe_or_register_request_cancel(unique);
        let _cancel_guard = RequestCancelGuard { fs: self, unique };
        tokio::select! {
            biased;
            _ = wait_for_watch_true(&mut cancel_rx) => Err(libc::EINTR),
            out = fut => out,
        }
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
        let expects_reply = !matches!(
            header.opcode,
            FUSE_FORGET | FUSE_BATCH_FORGET | FUSE_INTERRUPT
        );
        let mut reply_guard =
            expects_reply.then(|| FuseReplyGuard::new(fuse_fd, header.unique, header.opcode));

        let result = CatchUnwindFuture(std::panic::AssertUnwindSafe(self.dispatch_packet_inner(
            header,
            &packet,
            &mut reply_guard,
        )))
        .await;
        if let Err(payload) = result {
            let panic_msg = panic_payload_message(&*payload);
            tracing::error!(
                unique = header.unique,
                opcode = header.opcode,
                nodeid = header.nodeid,
                panic = %panic_msg,
                "FUSE request handler panicked; sending -EIO to unblock kernel caller"
            );
            if let Some(guard) = reply_guard.take() {
                guard.reply_err(libc::EIO);
            }
        }
    }

    async fn dispatch_packet_inner(
        self: &Arc<Self>,
        header: FuseInHeader,
        packet: &[u8],
        reply_guard: &mut Option<FuseReplyGuard>,
    ) {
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
                    let cancel_rx = self.subscribe_or_register_request_cancel(header.unique);
                    let _cancel_guard = RequestCancelGuard {
                        fs: self,
                        unique: header.unique,
                    };
                    if *cancel_rx.borrow() {
                        Err(libc::EINTR)
                    } else {
                        self.op_read(arg.fh, arg.offset, arg.size, header.pid, cancel_rx)
                            .await
                    }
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

        if let Some(guard) = reply_guard.take() {
            match reply {
                Ok(payload) => guard.reply_ok(&payload),
                Err(errno) => guard.reply_err(errno),
            }
        }
    }
}

#[cfg(test)]
mod reply_guard_tests {
    use super::super::protocol::{
        pod_to_bytes, try_read_pod, FuseInHeader, FuseOpenIn, FuseOutHeader, FuseSetattrIn,
        FATTR_MTIME, FUSE_GETATTR, FUSE_OPEN, FUSE_ROOT_ID, FUSE_SETATTR,
    };
    use super::super::test_support::{mock_box, save_new, OnlineFolderParts};
    use super::*;
    use crate::notifications::NoopNotifier;
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    fn make_pipe() -> (fs::File, OwnedFd) {
        let mut fds = [-1i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let reader = unsafe { fs::File::from_raw_fd(fds[0]) };
        let writer = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        (reader, writer)
    }

    #[test]
    fn test_fuse_reply_guard_sends_eio_on_drop_and_single_reply_on_explicit_reply() {
        let (mut reader, writer) = make_pipe();
        {
            let _unreplied = FuseReplyGuard::new(writer.as_raw_fd(), 42, FUSE_SETATTR);
        }
        let mut hdr_buf = [0u8; size_of::<FuseOutHeader>()];
        reader.read_exact(&mut hdr_buf).unwrap();
        let hdr: FuseOutHeader = try_read_pod(&hdr_buf).unwrap();
        assert_eq!(hdr.unique, 42);
        assert_eq!(hdr.len as usize, size_of::<FuseOutHeader>());
        assert_eq!(hdr.error, -libc::EIO);

        FuseReplyGuard::new(writer.as_raw_fd(), 99, FUSE_GETATTR).reply_ok(b"ok");
        drop(writer);
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).unwrap();
        assert_eq!(rest.len(), size_of::<FuseOutHeader>() + 2);
        let ok_hdr: FuseOutHeader = try_read_pod(&rest).unwrap();
        assert_eq!(ok_hdr.unique, 99);
        assert_eq!(ok_hdr.error, 0);
        assert_eq!(&rest[size_of::<FuseOutHeader>()..], b"ok");
    }

    #[tokio::test]
    async fn test_dispatch_packet_catches_handler_panic_and_replies_with_eio() {
        let (server, _on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
        let (_keep_running, shutdown_rx) = watch::channel(false);
        let folder = OnlineOnlyFs::new(OnlineOnlyFsInit {
            root: parts.root,
            store: parts.store,
            client: parts.client,
            hydration: parts.hydration,
            notifier: Arc::new(NoopNotifier),
            config: OnlineOnlyMountConfig {
                new_file_flush_coalesce: Duration::from_secs(600),
                caller_comm_resolver: Some(Arc::new(|pid| {
                    if pid == 9999 {
                        panic!("simulated handler panic");
                    }
                    None
                })),
                ..OnlineOnlyMountConfig::default()
            },
            root_marker_bytes: Vec::new(),
            initial_root_boxignore: None,
            shared_global_ignore: None,
            shutdown_rx,
        });

        save_new(&folder, "boom.txt", b"payload").await;
        assert!(folder.flush_and_sync_inode_metadata("boom.txt").await);
        let ino = folder.meta.lock().await.by_rel_path["boom.txt"];

        // 1. Dispatching a FUSE_OPEN packet whose handler panics MUST NOT unwind and MUST send -EIO.
        let (mut reader, writer) = make_pipe();
        let open_in = FuseOpenIn {
            flags: libc::O_RDONLY as u32,
            open_flags: 0,
        };
        let mut packet = pod_to_bytes(&FuseInHeader {
            len: (size_of::<FuseInHeader>() + size_of::<FuseOpenIn>()) as u32,
            opcode: FUSE_OPEN,
            unique: 777,
            nodeid: ino,
            uid: 0,
            gid: 0,
            pid: 9999,
            total_extlen: 0,
            padding: 0,
        });
        packet.extend_from_slice(&pod_to_bytes(&open_in));
        folder.dispatch_packet(writer.as_raw_fd(), packet).await;

        let mut hdr_buf = [0u8; size_of::<FuseOutHeader>()];
        reader.read_exact(&mut hdr_buf).unwrap();
        let hdr: FuseOutHeader = try_read_pod(&hdr_buf).unwrap();
        assert_eq!(hdr.unique, 777);
        assert_eq!(hdr.len as usize, size_of::<FuseOutHeader>());
        assert_eq!(hdr.error, -libc::EIO);

        // 2. Dispatching a real FUSE_SETATTR wire packet with pre-1970 mtime succeeds cleanly (error == 0).
        let setattr_in = FuseSetattrIn {
            valid: FATTR_MTIME,
            mtime: (-100i64) as u64,
            mtimensec: 1_500_000_000,
            ..FuseSetattrIn::default()
        };
        let mut setattr_pkt = pod_to_bytes(&FuseInHeader {
            len: (size_of::<FuseInHeader>() + size_of::<FuseSetattrIn>()) as u32,
            opcode: FUSE_SETATTR,
            unique: 888,
            nodeid: FUSE_ROOT_ID,
            uid: 0,
            gid: 0,
            pid: 1,
            total_extlen: 0,
            padding: 0,
        });
        setattr_pkt.extend_from_slice(&pod_to_bytes(&setattr_in));
        folder
            .dispatch_packet(writer.as_raw_fd(), setattr_pkt)
            .await;
        drop(writer);

        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).unwrap();
        let ok_hdr: FuseOutHeader = try_read_pod(&rest).unwrap();
        assert_eq!(ok_hdr.unique, 888);
        assert_eq!(ok_hdr.error, 0);
    }

    #[tokio::test]
    async fn test_pre_registered_interruptible_request_honors_inline_interrupt_before_dispatch() {
        let (server, _on_box) = mock_box().await;
        let tmp = tempfile::TempDir::new().unwrap();
        let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
        let (_keep_running, shutdown_rx) = watch::channel(false);
        let folder = OnlineOnlyFs::new(OnlineOnlyFsInit {
            root: parts.root,
            store: parts.store,
            client: parts.client,
            hydration: parts.hydration,
            notifier: Arc::new(NoopNotifier),
            config: OnlineOnlyMountConfig::default(),
            root_marker_bytes: Vec::new(),
            initial_root_boxignore: None,
            shared_global_ignore: None,
            shutdown_rx,
        });

        assert!(OnlineOnlyFs::is_interruptible_opcode(FUSE_LOOKUP));
        assert!(OnlineOnlyFs::is_interruptible_opcode(FUSE_OPENDIR));
        assert!(OnlineOnlyFs::is_interruptible_opcode(FUSE_READ));
        assert!(OnlineOnlyFs::is_interruptible_opcode(FUSE_SETXATTR));
        assert!(!OnlineOnlyFs::is_interruptible_opcode(FUSE_GETATTR));

        let (mut reader, writer) = make_pipe();

        // 1. Pre-register FUSE_LOOKUP (unique = 1001), deliver FUSE_INTERRUPT(1001) inline
        //    BEFORE `dispatch_packet` ever runs, then dispatch -> must immediately return -EINTR.
        let lookup_guard = folder.pre_register_request_cancel(1001);
        let mut intr_pkt = pod_to_bytes(&FuseInHeader {
            len: (size_of::<FuseInHeader>() + size_of::<FuseInterruptIn>()) as u32,
            opcode: FUSE_INTERRUPT,
            unique: 1002,
            nodeid: 0,
            uid: 0,
            gid: 0,
            pid: 1,
            total_extlen: 0,
            padding: 0,
        });
        intr_pkt.extend_from_slice(&pod_to_bytes(&FuseInterruptIn { unique: 1001 }));
        folder.handle_interrupt_packet(&intr_pkt);

        let mut lookup_pkt = pod_to_bytes(&FuseInHeader {
            len: (size_of::<FuseInHeader>() + b"hello.txt\0".len()) as u32,
            opcode: FUSE_LOOKUP,
            unique: 1001,
            nodeid: FUSE_ROOT_ID,
            uid: 0,
            gid: 0,
            pid: 1,
            total_extlen: 0,
            padding: 0,
        });
        lookup_pkt.extend_from_slice(b"hello.txt\0");
        folder.dispatch_packet(writer.as_raw_fd(), lookup_pkt).await;
        drop(lookup_guard);

        let mut hdr_buf = [0u8; size_of::<FuseOutHeader>()];
        reader.read_exact(&mut hdr_buf).unwrap();
        let hdr: FuseOutHeader = try_read_pod(&hdr_buf).unwrap();
        assert_eq!(hdr.unique, 1001);
        assert_eq!(hdr.error, -libc::EINTR);

        // 2. Same pre-interrupt race for FUSE_READ (unique = 1003): must return -EINTR immediately.
        let read_guard = folder.pre_register_request_cancel(1003);
        let mut intr_read_pkt = pod_to_bytes(&FuseInHeader {
            len: (size_of::<FuseInHeader>() + size_of::<FuseInterruptIn>()) as u32,
            opcode: FUSE_INTERRUPT,
            unique: 1004,
            nodeid: 0,
            uid: 0,
            gid: 0,
            pid: 1,
            total_extlen: 0,
            padding: 0,
        });
        intr_read_pkt.extend_from_slice(&pod_to_bytes(&FuseInterruptIn { unique: 1003 }));
        folder.handle_interrupt_packet(&intr_read_pkt);

        let mut read_pkt = pod_to_bytes(&FuseInHeader {
            len: (size_of::<FuseInHeader>() + size_of::<FuseReadIn>()) as u32,
            opcode: FUSE_READ,
            unique: 1003,
            nodeid: FUSE_ROOT_ID,
            uid: 0,
            gid: 0,
            pid: 1,
            total_extlen: 0,
            padding: 0,
        });
        read_pkt.extend_from_slice(&pod_to_bytes(&FuseReadIn {
            fh: 999,
            offset: 0,
            size: 4096,
            read_flags: 0,
            lock_owner: 0,
            flags: 0,
            padding: 0,
        }));
        folder.dispatch_packet(writer.as_raw_fd(), read_pkt).await;
        drop(read_guard);

        reader.read_exact(&mut hdr_buf).unwrap();
        let read_hdr: FuseOutHeader = try_read_pod(&hdr_buf).unwrap();
        assert_eq!(read_hdr.unique, 1003);
        assert_eq!(read_hdr.error, -libc::EINTR);

        // 3. Truncated/malformed pre-registered FUSE_READ (unique = 1005) returns -EINVAL and
        //    OwnedRequestCancelGuard cleans up `in_flight_requests` with zero leaks.
        let bad_guard = folder.pre_register_request_cancel(1005);
        let bad_read_pkt = pod_to_bytes(&FuseInHeader {
            len: size_of::<FuseInHeader>() as u32,
            opcode: FUSE_READ,
            unique: 1005,
            nodeid: FUSE_ROOT_ID,
            uid: 0,
            gid: 0,
            pid: 1,
            total_extlen: 0,
            padding: 0,
        });
        folder
            .dispatch_packet(writer.as_raw_fd(), bad_read_pkt)
            .await;
        drop(bad_guard);
        drop(writer);

        reader.read_exact(&mut hdr_buf).unwrap();
        let bad_hdr: FuseOutHeader = try_read_pod(&hdr_buf).unwrap();
        assert_eq!(bad_hdr.unique, 1005);
        assert_eq!(bad_hdr.error, -libc::EINVAL);
        assert!(
            folder.in_flight_requests.lock().unwrap().is_empty(),
            "in_flight_requests must not leak after pre-registered requests complete"
        );
    }
}

#[cfg(test)]
mod dispatch_proptests {
    use super::super::protocol::{
        pod_to_bytes, try_read_pod, FuseAttrOut, FuseInHeader, FuseOutHeader, FuseSetattrIn,
        FATTR_MTIME, FATTR_MTIME_NOW, FATTR_SIZE, FUSE_ACCESS, FUSE_BATCH_FORGET, FUSE_CREATE,
        FUSE_DESTROY, FUSE_FLUSH, FUSE_FORGET, FUSE_FSYNC, FUSE_FSYNCDIR, FUSE_GETATTR,
        FUSE_GETXATTR, FUSE_INIT, FUSE_INTERRUPT, FUSE_LISTXATTR, FUSE_LOOKUP, FUSE_MKDIR,
        FUSE_MKNOD, FUSE_OPEN, FUSE_OPENDIR, FUSE_READ, FUSE_READDIR, FUSE_READDIRPLUS,
        FUSE_RELEASE, FUSE_RELEASEDIR, FUSE_REMOVEXATTR, FUSE_RENAME, FUSE_RENAME2, FUSE_RMDIR,
        FUSE_ROOT_ID, FUSE_SETATTR, FUSE_SETXATTR, FUSE_STATFS, FUSE_SYNCFS, FUSE_UNLINK,
        FUSE_WRITE,
    };
    use super::super::test_support::{mock_box, save_new, unmounted_folder, OnlineFolderParts};
    use super::write_io::decode_fuse_setattr_mtime;
    use super::*;
    use proptest::prelude::*;
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    fn make_nonblocking_pipe() -> (fs::File, OwnedFd) {
        let mut fds = [-1i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let flags = unsafe { libc::fcntl(fds[0], libc::F_GETFL) };
        assert!(flags >= 0);
        assert_eq!(
            unsafe { libc::fcntl(fds[0], libc::F_SETFL, flags | libc::O_NONBLOCK) },
            0
        );
        let reader = unsafe { fs::File::from_raw_fd(fds[0]) };
        let writer = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        (reader, writer)
    }

    fn drain_pipe(mut reader: &fs::File) -> Vec<u8> {
        let mut out = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => panic!("unexpected pipe read error: {e}"),
            }
        }
        out
    }

    fn known_or_arbitrary_opcode() -> impl Strategy<Value = u32> {
        prop_oneof![
            3 => prop::sample::select(vec![
                FUSE_LOOKUP,
                FUSE_FORGET,
                FUSE_GETATTR,
                FUSE_SETATTR,
                FUSE_MKNOD,
                FUSE_MKDIR,
                FUSE_UNLINK,
                FUSE_RMDIR,
                FUSE_RENAME,
                FUSE_OPEN,
                FUSE_READ,
                FUSE_WRITE,
                FUSE_STATFS,
                FUSE_RELEASE,
                FUSE_FSYNC,
                FUSE_SETXATTR,
                FUSE_GETXATTR,
                FUSE_LISTXATTR,
                FUSE_REMOVEXATTR,
                FUSE_FLUSH,
                FUSE_INIT,
                FUSE_OPENDIR,
                FUSE_READDIR,
                FUSE_RELEASEDIR,
                FUSE_FSYNCDIR,
                FUSE_ACCESS,
                FUSE_CREATE,
                FUSE_INTERRUPT,
                FUSE_DESTROY,
                FUSE_BATCH_FORGET,
                FUSE_READDIRPLUS,
                FUSE_RENAME2,
                FUSE_SYNCFS,
            ]),
            1 => any::<u32>(),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 512,
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn prop_decode_fuse_setattr_mtime_never_panics_and_preserves_bounds(
            mtime in prop_oneof![
                any::<u64>(),
                prop::sample::select(vec![
                    0u64,
                    1u64,
                    (-1i64) as u64,
                    (-3600i64) as u64,
                    i64::MIN as u64,
                    i64::MAX as u64,
                    10_000_000_000u64,
                    u64::MAX,
                ]),
            ],
            mtimensec in prop_oneof![
                any::<u32>(),
                prop::sample::select(vec![0u32, 999_999_999u32, 1_000_000_000u32, u32::MAX]),
            ],
        ) {
            let (sys_time, unix_ns) = decode_fuse_setattr_mtime(mtime, mtimensec);
            let secs = mtime as i64;
            let clamped_nsec = mtimensec.min(999_999_999);
            if secs < 0 {
                prop_assert!(unix_ns <= 0, "negative time64_t must never wrap positive");
                prop_assert!(sys_time <= std::time::UNIX_EPOCH);
            } else {
                prop_assert!(unix_ns >= 0, "non-negative time64_t must never wrap negative");
                prop_assert!(sys_time >= std::time::UNIX_EPOCH);
                if let Some(exact_ns) = (secs as i128)
                    .checked_mul(1_000_000_000)
                    .and_then(|s| s.checked_add(clamped_nsec as i128))
                    .and_then(|total| i64::try_from(total).ok())
                {
                    prop_assert_eq!(unix_ns, exact_ns);
                } else {
                    prop_assert_eq!(unix_ns, i64::MAX);
                }
            }
        }
    }

    #[test]
    fn prop_dispatch_packet_handles_arbitrary_raw_and_framed_packets_without_panic() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (_server, _tmp, folder, _running) = rt.block_on(async {
            let (server, _on_box) = mock_box().await;
            let tmp = tempfile::TempDir::new().unwrap();
            let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
            let (folder, running) = unmounted_folder(parts);
            save_new(&folder, ".fuzz_scratch.swp", b"scratch-seed").await;
            (server, tmp, folder, running)
        });
        let scratch_ino =
            rt.block_on(async { folder.meta.lock().await.by_rel_path[".fuzz_scratch.swp"] });

        let (reader, writer) = make_nonblocking_pipe();
        let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig {
            cases: 160,
            failure_persistence: None,
            ..ProptestConfig::default()
        });

        // 1. Completely arbitrary raw byte slices (0..=256 bytes), including truncated headers.
        let raw_strat = prop::collection::vec(any::<u8>(), 0..=256);
        runner
            .run(&raw_strat, |packet| {
                rt.block_on(async {
                    folder
                        .dispatch_packet(writer.as_raw_fd(), packet.clone())
                        .await;
                    // Keep each proptest case stateless & prevent huge random `FUSE_READ.size`
                    // from hitting an fd opened by an earlier fuzz iteration.
                    folder.file_handles.lock().await.clear();
                    folder.dir_handles.lock().await.clear();
                });
                let reply = drain_pipe(&reader);
                if packet.len() < size_of::<FuseInHeader>() {
                    prop_assert!(reply.is_empty());
                } else {
                    let hdr: FuseInHeader = try_read_pod(&packet).unwrap();
                    let expects_reply =
                        !matches!(hdr.opcode, FUSE_FORGET | FUSE_BATCH_FORGET | FUSE_INTERRUPT);
                    if expects_reply {
                        let out_hdr: FuseOutHeader = try_read_pod(&reply)
                            .expect("dispatch_packet must always emit a FuseOutHeader reply");
                        prop_assert_eq!(out_hdr.unique, hdr.unique);
                        prop_assert_eq!(out_hdr.len as usize, reply.len());
                    } else {
                        prop_assert!(reply.is_empty());
                    }
                }
                Ok(())
            })
            .unwrap();

        // 2. Structured headers with arbitrary opcodes, huge declared `len`, and arbitrary bodies.
        let framed_strat = (
            known_or_arbitrary_opcode(),
            any::<u32>(),
            any::<u64>(),
            prop_oneof![
                Just(0u64),
                Just(FUSE_ROOT_ID),
                Just(scratch_ino),
                any::<u64>()
            ],
            prop::collection::vec(any::<u8>(), 0..=160),
        );
        runner
            .run(
                &framed_strat,
                |(opcode, declared_len, unique, nodeid, body)| {
                    let mut packet = pod_to_bytes(&FuseInHeader {
                        len: declared_len,
                        opcode,
                        unique,
                        nodeid,
                        uid: 1000,
                        gid: 1000,
                        pid: 0,
                        total_extlen: 0,
                        padding: 0,
                    });
                    packet.extend_from_slice(&body);
                    rt.block_on(async {
                        folder.dispatch_packet(writer.as_raw_fd(), packet).await;
                        folder.file_handles.lock().await.clear();
                        folder.dir_handles.lock().await.clear();
                    });
                    let reply = drain_pipe(&reader);
                    let expects_reply =
                        !matches!(opcode, FUSE_FORGET | FUSE_BATCH_FORGET | FUSE_INTERRUPT);
                    if expects_reply {
                        let out_hdr: FuseOutHeader = try_read_pod(&reply).expect(
                            "framed dispatch_packet must always emit a FuseOutHeader reply",
                        );
                        prop_assert_eq!(out_hdr.unique, unique);
                        prop_assert_eq!(out_hdr.len as usize, reply.len());
                    } else {
                        prop_assert!(reply.is_empty());
                    }
                    Ok(())
                },
            )
            .unwrap();
    }

    #[test]
    fn prop_dispatch_setattr_handles_arbitrary_bitmasks_timestamps_modes_and_sizes_without_panic() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (_server, _tmp, folder, _running, scratch_ino, dirty_ino) = rt.block_on(async {
            let (server, _on_box) = mock_box().await;
            let tmp = tempfile::TempDir::new().unwrap();
            let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
            let (folder, running) = unmounted_folder(parts);
            save_new(&folder, ".setattr_fuzz.swp", b"scratch").await;
            save_new(&folder, "setattr_dirty.txt", b"dirty").await;
            let scratch_ino = folder.meta.lock().await.by_rel_path[".setattr_fuzz.swp"];
            let dirty_ino = folder.meta.lock().await.by_rel_path["setattr_dirty.txt"];
            (server, tmp, folder, running, scratch_ino, dirty_ino)
        });

        let (reader, writer) = make_nonblocking_pipe();
        let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig {
            cases: 160,
            failure_persistence: None,
            ..ProptestConfig::default()
        });
        let strat = (
            prop::sample::select(vec![FUSE_ROOT_ID, scratch_ino, dirty_ino, 999_999u64]),
            any::<u32>(),
            prop_oneof![
                0u64..=4096,
                prop::sample::select(vec![0u64, 1u64, i64::MAX as u64, u64::MAX]),
            ],
            any::<u64>(),
            any::<u32>(),
            any::<u32>(),
            any::<u64>(),
            any::<u32>(),
            any::<u32>(),
        );
        runner
            .run(
                &strat,
                |(nodeid, mut valid, size, mtime, mtimensec, mode, fh, uid, gid)| {
                    // Avoid writing multi-exabyte sparse dirty files that would spend time hashing;
                    // extreme size truncation is still exercised against `LocalScratchFile` and `FUSE_ROOT_ID`.
                    if nodeid == dirty_ino && size > 4096 {
                        valid &= !FATTR_SIZE;
                    }
                    // Ensure mtime/now/size flag combinations stay well exercised.
                    let setattr = FuseSetattrIn {
                        valid,
                        fh,
                        size,
                        mtime,
                        mtimensec,
                        mode,
                        uid,
                        gid,
                        ..FuseSetattrIn::default()
                    };
                    let mut pkt = pod_to_bytes(&FuseInHeader {
                        len: (size_of::<FuseInHeader>() + size_of::<FuseSetattrIn>()) as u32,
                        opcode: FUSE_SETATTR,
                        unique: 4242,
                        nodeid,
                        uid: 1000,
                        gid: 1000,
                        pid: 0,
                        total_extlen: 0,
                        padding: 0,
                    });
                    pkt.extend_from_slice(&pod_to_bytes(&setattr));
                    rt.block_on(folder.dispatch_packet(writer.as_raw_fd(), pkt));
                    let reply = drain_pipe(&reader);
                    let out_hdr: FuseOutHeader = try_read_pod(&reply)
                        .expect("FUSE_SETATTR must always emit a FuseOutHeader reply");
                    prop_assert_eq!(out_hdr.unique, 4242);
                    prop_assert_eq!(out_hdr.len as usize, reply.len());
                    if out_hdr.error == 0 {
                        prop_assert_eq!(
                            reply.len(),
                            size_of::<FuseOutHeader>() + size_of::<FuseAttrOut>()
                        );
                        if (valid & (FATTR_MTIME | FATTR_MTIME_NOW)) == FATTR_MTIME
                            && nodeid != 999_999
                        {
                            let attr_out: FuseAttrOut =
                                try_read_pod(&reply[size_of::<FuseOutHeader>()..]).unwrap();
                            prop_assert!(attr_out.attr.mtimensec < 1_000_000_000);
                        }
                    }
                    Ok(())
                },
            )
            .unwrap();
    }
}
