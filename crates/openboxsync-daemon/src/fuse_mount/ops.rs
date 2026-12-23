//! Core `OnlineOnlyFs` FUSE request dispatcher and POSIX filesystem operations.

use super::protocol::{
    append_fuse_dirent, append_fuse_dirent_plus, box_api_err_to_errno, encode_xattr_reply,
    hydration_err_to_errno, io_err_to_errno, parse_cstr, parse_two_cstrs, pod_to_bytes,
    read_pod_unaligned, statvfs_bytes, try_read_pod, write_fuse_error,
    write_fuse_notify_inval_entry, write_fuse_notify_inval_inode, write_fuse_reply, FuseAccessIn,
    FuseAttr, FuseAttrOut, FuseBatchForgetIn, FuseCreateIn, FuseCreateOut, FuseEntryOut,
    FuseFlushIn, FuseForgetIn, FuseForgetOne, FuseFsyncIn, FuseGetxattrIn, FuseInHeader,
    FuseInitOut, FuseInitPrefixIn, FuseInterruptIn, FuseKstatfs, FuseMkdirIn, FuseMknodIn,
    FuseOpenIn, FuseOpenOut, FuseReadIn, FuseReleaseIn, FuseRename2In, FuseRenameIn, FuseSetattrIn,
    FuseSetxattrCompatIn, FuseStatfsOut, FuseWriteIn, FuseWriteOut, FATTR_FH, FATTR_MTIME,
    FATTR_MTIME_NOW, FATTR_SIZE, FOPEN_CACHE_DIR, FUSE_ACCESS, FUSE_ASYNC_READ,
    FUSE_ATOMIC_O_TRUNC, FUSE_AUTO_INVAL_DATA, FUSE_BATCH_FORGET, FUSE_BIG_WRITES, FUSE_CREATE,
    FUSE_DESTROY, FUSE_DO_READDIRPLUS, FUSE_FLUSH, FUSE_FORGET, FUSE_FSYNC, FUSE_FSYNCDIR,
    FUSE_GETATTR, FUSE_GETXATTR, FUSE_INIT, FUSE_INTERRUPT, FUSE_KERNEL_VERSION, FUSE_LISTXATTR,
    FUSE_LOOKUP, FUSE_MAX_PAGES, FUSE_MAX_WRITE_BYTES, FUSE_MKDIR, FUSE_MKNOD, FUSE_OPEN,
    FUSE_OPENDIR, FUSE_PARALLEL_DIROPS, FUSE_READ, FUSE_READDIR, FUSE_READDIRPLUS,
    FUSE_READDIRPLUS_AUTO, FUSE_RELEASE, FUSE_RELEASEDIR, FUSE_REMOVEXATTR, FUSE_RENAME,
    FUSE_RENAME2, FUSE_RMDIR, FUSE_ROOT_ID, FUSE_SETATTR, FUSE_SETXATTR, FUSE_STATFS,
    FUSE_SUPPORTED_MINOR_VERSION, FUSE_SYNCFS, FUSE_UNLINK, FUSE_WRITE, RENAME_EXCHANGE,
    RENAME_NOREPLACE, VIRTUAL_NOINDEX_INO, VIRTUAL_ROOT_MARKER_INO,
};
use super::{
    read_proc_caller_comm, OnlineOnlyMountConfig, VIRTUAL_NOINDEX_FILENAME, XDG_ROBOTS_INDEX_XATTR,
};
use crate::notifications::{NotificationSpec, NotificationUrgency, Notifier};
use openboxsync_core::box_api::{BoxApiClient, BoxApiError, BoxEntry, BoxEvent};
use openboxsync_core::db::{DirtyStagingState, HydrationSettings, ItemType, StateStore, SyncRoot};
use openboxsync_core::hydration::{
    DirtyFlushOutcome, HydrationCacheManager, RemoteFileSpec, WritableStagingHandle,
};
use openboxsync_core::ignore::IgnoreFilter;
use openboxsync_core::ipc::{PathBadgeStatus, XATTR_OPENBOXSYNC_PIN, XATTR_OPENBOXSYNC_STATUS};
use openboxsync_core::startup::{LEGACY_ROOT_MARKER_FILENAME, ROOT_MARKER_FILENAME};
use openboxsync_core::transfers::{
    format_mtime_ns_rfc3339, metadata_mtime_ns, parse_rfc3339_to_system_time,
};
use openboxsync_core::virtual_fs::{
    current_unix_ns, eval_dir_rollup_in_meta, is_freedesktop_trash_probe_name, is_rel_at_or_under,
    join_rel, normalize_rel, split_ns, split_parent_and_name, CachedDirListing,
    HydrationNoticeEvent, HydrationProgressTracker, InodeRecord, MetadataTable, NodeBacking,
    OnlineOverlayIndex,
};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::mem::size_of;
use std::os::fd::{AsRawFd, RawFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, RwLock as StdRwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::unix::AsyncFd;
use tokio::sync::{watch, Mutex, Semaphore};

const MAX_CONCURRENT_WARM_ROOT_PREFETCHES: usize = 4;

fn shared_warm_root_prefetch_sem() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_WARM_ROOT_PREFETCHES)))
}

/// Reuses a single compiled global [`IgnoreFilter`] across `OnlineOnly` mounts that have no
/// per-root exclusion rules and no local `.boxignore` file, eliminating duplicate glob DFAs when
/// 50+ mounts are active simultaneously.
fn resolve_online_ignore_filter(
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

const POSITIVE_ENTRY_CACHE_TTL: Duration = Duration::from_secs(4);
const POSITIVE_DIR_ATTR_TTL: Duration = Duration::from_secs(4);
const POSITIVE_UNHYDRATED_FILE_ATTR_TTL: Duration = Duration::from_secs(2);
const NEGATIVE_GENERAL_LOOKUP_TTL: Duration = Duration::from_secs(5);
const NEGATIVE_TRASH_LOOKUP_TTL: Duration = Duration::from_secs(30);
const STALE_WHILE_REVALIDATE_MIN_TTL: Duration = Duration::from_secs(10);
const FAST_INLINE_FLUSH_BUDGET: Duration = Duration::from_millis(250);
const HYDRATION_ACTIVE_BADGE_IDLE_GRACE: Duration = Duration::from_secs(3);
const FAILED_SAVE_NOTIFY_COOLDOWN: Duration = Duration::from_secs(30);
const HYDRATION_NOTIFY_PER_FILE_COOLDOWN: Duration = Duration::from_secs(30);
const HYDRATION_TRANSIENT_TIMEOUT_MS: i32 = 2500;

#[derive(Clone)]
pub(crate) enum OpenFileHandle {
    ReadOnlyVirtual {
        data: Arc<Vec<u8>>,
    },
    ReadOnlyCloud {
        ino: u64,
        spec: RemoteFileSpec,
    },
    /// Opened with `O_RDWR` / `O_WRONLY` without `O_TRUNC` (e.g. LibreOffice view-only open,
    /// `flock`, `touch`): avoids eagerly downloading or re-uploading unmodified cloud files,
    /// promoting lazily to `WritableStagingHandle` only on the first actual write/truncate.
    LazyReadWriteCloud {
        ino: u64,
        spec: RemoteFileSpec,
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
        flushed: Arc<AtomicBool>,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct DirEntrySnapshot {
    pub ino: u64,
    pub name: String,
    pub dt_type: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirFetchOutcome {
    Ready,
    Failed(i32),
    Cancelled,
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
            {
                let mut inflight = self
                    .fs
                    .dir_fetch_inflight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                inflight.remove(&self.folder_box_id);
            }
            let _ = self.tx.send(Some(outcome));
        }
    }
}

impl Drop for DirFetchGuard<'_> {
    fn drop(&mut self) {
        self.finish(DirFetchOutcome::Cancelled);
    }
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
    pub(crate) overlay: OnlineOverlayIndex,
    pub(crate) meta: Mutex<MetadataTable>,
    pub(crate) dir_fetch_inflight:
        StdMutex<HashMap<String, Arc<watch::Sender<Option<DirFetchOutcome>>>>>,
    pub(crate) next_fh: AtomicU64,
    pub(crate) file_handles: Mutex<HashMap<u64, OpenFileHandle>>,
    pub(crate) dir_handles: Mutex<HashMap<u64, Arc<Vec<DirEntrySnapshot>>>>,
    pub(crate) in_flight_requests: StdMutex<HashMap<u64, watch::Sender<bool>>>,
    pub(crate) hydration_progress: HydrationProgressTracker,
    pub(crate) pending_new_flushes: StdMutex<HashMap<String, u64>>,
    pub(crate) flush_seq: AtomicU64,
    pub(crate) shutdown_rx: watch::Receiver<bool>,
    pub(crate) background_flushes: StdMutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl OnlineOnlyFs {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        root: SyncRoot,
        store: Arc<StateStore>,
        client: Arc<BoxApiClient>,
        hydration: Arc<HydrationCacheManager>,
        notifier: Arc<dyn Notifier>,
        config: OnlineOnlyMountConfig,
        root_marker_bytes: Vec<u8>,
        initial_root_boxignore: Option<String>,
        shared_global_ignore: Option<Arc<IgnoreFilter>>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Arc<Self> {
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let meta = MetadataTable::new(&root.box_folder_id, config.max_metadata_entries);
        let overlay = OnlineOverlayIndex::load_from_store(&store, root.id);
        let initial_ignore = resolve_online_ignore_filter(
            &store,
            root.id,
            initial_root_boxignore.as_deref(),
            shared_global_ignore,
        );

        Arc::new(Self {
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
            meta: Mutex::new(meta),
            dir_fetch_inflight: StdMutex::new(HashMap::new()),
            next_fh: AtomicU64::new(1),
            file_handles: Mutex::new(HashMap::new()),
            dir_handles: Mutex::new(HashMap::new()),
            in_flight_requests: StdMutex::new(HashMap::new()),
            hydration_progress: HydrationProgressTracker::new(),
            pending_new_flushes: StdMutex::new(HashMap::new()),
            flush_seq: AtomicU64::new(1),
            shutdown_rx,
            background_flushes: StdMutex::new(Vec::new()),
        })
    }

    pub(crate) fn set_fuse_fd(&self, fd: Arc<AsyncFd<fs::File>>) {
        *self.fuse_fd.write().unwrap_or_else(|e| e.into_inner()) = Some(fd);
    }

    pub(crate) fn clear_fuse_fd(&self) {
        *self.fuse_fd.write().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn clone_fuse_fd(&self) -> Option<Arc<AsyncFd<fs::File>>> {
        self.fuse_fd
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Asynchronously pushes kernel dcache entry invalidations off-lock so `write(/dev/fuse)`
    /// (`parent->i_rwsem`) can never invert against `OnlineOnlyFs::meta`.
    fn push_kernel_entry_invalidations(&self, entries: Vec<(u64, String)>) {
        if entries.is_empty() {
            return;
        }
        let Some(fd_keepalive) = self.clone_fuse_fd() else {
            return;
        };
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn_blocking(move || {
                let fd = fd_keepalive.get_ref().as_raw_fd();
                for (parent_ino, name) in entries {
                    write_fuse_notify_inval_entry(fd, parent_ino, &name);
                }
            });
        }
    }

    fn push_kernel_inode_attr_invalidation(&self, ino: u64) {
        if ino == 0 {
            return;
        }
        let Some(fd_keepalive) = self.clone_fuse_fd() else {
            return;
        };
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            // `off = -1` tells Linux `fuse_reverse_inval_inode` to invalidate attributes ONLY
            // without discarding clean kernel page-cache pages.
            rt.spawn_blocking(move || {
                let fd = fd_keepalive.get_ref().as_raw_fd();
                write_fuse_notify_inval_inode(fd, ino, -1, 0);
            });
        }
    }

    fn push_kernel_inode_full_invalidation(&self, ino: u64) {
        if ino == 0 {
            return;
        }
        let Some(fd_keepalive) = self.clone_fuse_fd() else {
            return;
        };
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn_blocking(move || {
                let fd = fd_keepalive.get_ref().as_raw_fd();
                write_fuse_notify_inval_inode(fd, ino, 0, 0);
            });
        }
    }

    /// Synchronously delivers kernel dcache/inode invalidations from external daemon tasks
    /// (such as `/2.0/events` or ignore-rule updates, always called AFTER dropping `self.meta`)
    /// so subsequent VFS lookups immediately observe remote additions/updates without race windows.
    async fn await_kernel_invalidations(&self, entries: Vec<(u64, String)>, inodes: Vec<u64>) {
        if entries.is_empty() && inodes.is_empty() {
            return;
        }
        let Some(fd_keepalive) = self.clone_fuse_fd() else {
            return;
        };
        let _ = tokio::task::spawn_blocking(move || {
            let fd = fd_keepalive.get_ref().as_raw_fd();
            for (parent_ino, name) in entries {
                write_fuse_notify_inval_entry(fd, parent_ino, &name);
            }
            for ino in inodes {
                if ino != 0 {
                    write_fuse_notify_inval_inode(fd, ino, 0, 0);
                }
            }
        })
        .await;
    }

    pub(crate) fn spawn_warm_root_prefetch(self: &Arc<Self>) {
        if self.client.active_rate_limit_cooldown_remaining().is_some() {
            return;
        }
        let fs_clone = Arc::clone(self);
        let mut shutdown = self.shutdown_rx.clone();
        let sem = Arc::clone(shared_warm_root_prefetch_sem());
        let handle = tokio::spawn(async move {
            if *shutdown.borrow() {
                return;
            }
            let permit = tokio::select! {
                biased;
                _ = shutdown.wait_for(|v| *v) => return,
                p = sem.acquire_owned() => match p {
                    Ok(permit) => permit,
                    Err(_) => return,
                },
            };
            if *shutdown.borrow()
                || fs_clone
                    .client
                    .active_rate_limit_cooldown_remaining()
                    .is_some()
            {
                drop(permit);
                return;
            }
            tokio::select! {
                biased;
                _ = shutdown.wait_for(|v| *v) => {}
                _ = fs_clone.ensure_folder_cached(FUSE_ROOT_ID) => {}
            }
            drop(permit);
        });
        self.register_background_flush(handle);
    }

    fn spawn_child_folder_prefetch(self: &Arc<Self>, child_dir_inos: Vec<u64>) {
        if child_dir_inos.is_empty() || self.client.active_rate_limit_cooldown_remaining().is_some()
        {
            return;
        }
        let capped: Vec<u64> = child_dir_inos.into_iter().take(6).collect();
        let fs_clone = Arc::clone(self);
        let mut shutdown = self.shutdown_rx.clone();
        let handle = tokio::spawn(async move {
            for dir_ino in capped {
                if *shutdown.borrow()
                    || fs_clone
                        .client
                        .active_rate_limit_cooldown_remaining()
                        .is_some()
                {
                    break;
                }
                let already_cached = fs_clone.meta.lock().await.dir_cache.contains_key(&dir_ino);
                if already_cached {
                    continue;
                }
                tokio::select! {
                    biased;
                    _ = shutdown.wait_for(|v| *v) => break,
                    _ = fs_clone.fetch_folder_into_cache(dir_ino) => {}
                }
            }
        });
        self.register_background_flush(handle);
    }

    pub(crate) fn refresh_overlay(&self) {
        self.overlay.refresh_from_store(&self.store);
    }

    fn current_ignore_filter(&self) -> Arc<IgnoreFilter> {
        Arc::clone(&*self.cached_ignore.read().unwrap_or_else(|e| e.into_inner()))
    }

    fn reload_ignore_filter_with_shared(
        &self,
        shared_global_ignore: Option<Arc<IgnoreFilter>>,
    ) -> Arc<IgnoreFilter> {
        let loaded = resolve_online_ignore_filter(
            &self.store,
            self.root.id,
            self.initial_root_boxignore.as_deref(),
            shared_global_ignore,
        );
        *self
            .cached_ignore
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Arc::clone(&loaded);
        loaded
    }

    pub(crate) async fn invalidate_for_ignore_change_and_notify_with_shared(
        &self,
        shared_global_ignore: Option<Arc<IgnoreFilter>>,
    ) {
        self.refresh_overlay();
        let ignore = self.reload_ignore_filter_with_shared(shared_global_ignore);
        let kernel_invals = {
            let mut meta = self.meta.lock().await;
            meta.invalidate_for_ignore_change(&ignore)
        };
        self.await_kernel_invalidations(kernel_invals, vec![FUSE_ROOT_ID])
            .await;
    }

    pub(crate) async fn update_max_metadata_entries(&self, max_entries: usize) {
        let kernel_invals = {
            let mut meta = self.meta.lock().await;
            meta.set_max_entries(max_entries)
        };
        self.push_kernel_entry_invalidations(kernel_invals);
    }

    fn register_background_flush(&self, handle: tokio::task::JoinHandle<()>) {
        let mut guard = self
            .background_flushes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|h| !h.is_finished());
        guard.push(handle);
    }

    fn alloc_fh(&self) -> u64 {
        self.next_fh.fetch_add(1, Ordering::Relaxed)
    }

    fn resolve_caller_comm(&self, pid: u32) -> Option<String> {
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

    pub(crate) async fn cancel_hydration(&self, box_file_id: &str) -> bool {
        if let Some(name) = self.hydration_progress.cancel_file(box_file_id) {
            self.notifier
                .notify(
                    "OpenBoxSync Hydration Cancelled",
                    &format!("Cancelled on-demand download of '{name}'."),
                    NotificationUrgency::Normal,
                )
                .await;
            true
        } else {
            false
        }
    }

    pub(crate) async fn apply_box_events(&self, events: &[BoxEvent], full_invalidation: bool) {
        if full_invalidation {
            self.refresh_overlay();
            let (neg_invals, dir_inos) = {
                let mut meta = self.meta.lock().await;
                let dir_inos: Vec<u64> = meta.dir_cache.keys().copied().collect();
                let neg = meta.invalidate_all_dirs();
                (neg, dir_inos)
            };
            self.await_kernel_invalidations(neg_invals, dir_inos).await;
            return;
        }

        let mut folders_to_invalidate: HashSet<String> = HashSet::new();
        let mut invalidate_all = false;
        let mut updated_files: Vec<(String, Option<String>)> = Vec::new();
        let mut deleted_box_ids: Vec<String> = Vec::new();
        let mut event_names_by_parent_box_id: Vec<(String, String)> = Vec::new();

        {
            let meta = self.meta.lock().await;
            for ev in events {
                let Some(ref src) = ev.source else {
                    invalidate_all = true;
                    break;
                };
                let is_remove_event = ev.event_type.contains("TRASH")
                    || ev.event_type.contains("DELETE")
                    || src.item_status.as_deref().is_some_and(|s| s != "active");
                if is_remove_event && !src.id.is_empty() {
                    deleted_box_ids.push(src.id.clone());
                }
                if let Some(ref p) = src.parent {
                    if !p.id.is_empty() {
                        folders_to_invalidate.insert(p.id.clone());
                        if !src.name.is_empty() {
                            event_names_by_parent_box_id.push((p.id.clone(), src.name.clone()));
                        }
                    }
                }
                if src.item_type == "folder" {
                    if !src.id.is_empty() {
                        folders_to_invalidate.insert(src.id.clone());
                        if let Some(&ino) = meta.by_box_id.get(&src.id) {
                            if let Some(rec) = meta.get(ino) {
                                if let Some(parent_rec) = meta.get(rec.parent_ino) {
                                    if let NodeBacking::RemoteFolder { ref box_id, .. } =
                                        parent_rec.backing
                                    {
                                        folders_to_invalidate.insert(box_id.clone());
                                    }
                                }
                            }
                        }
                    }
                } else if src.item_type == "file" && !src.id.is_empty() {
                    updated_files.push((src.id.clone(), src.etag.clone()));
                    if let Some(&ino) = meta.by_box_id.get(&src.id) {
                        if let Some(rec) = meta.get(ino) {
                            if let Some(parent_rec) = meta.get(rec.parent_ino) {
                                if let NodeBacking::RemoteFolder { ref box_id, .. } =
                                    parent_rec.backing
                                {
                                    folders_to_invalidate.insert(box_id.clone());
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut overlay_mutated = false;
        for (file_id, new_etag) in &updated_files {
            self.hydration
                .invalidate_file_blocks_except_etag(file_id, new_etag.as_deref());
            if let Some(pin) = self.overlay.get_pinned_by_box_id(file_id) {
                if pin.item_type == ItemType::File
                    && new_etag.is_some()
                    && pin.expected_etag != *new_etag
                    && self
                        .overlay
                        .get_file_overlay(file_id, &pin.rel_path)
                        .0
                        .is_none()
                {
                    let _ = self.store.update_pinned_item_hydration(
                        self.root.id,
                        file_id,
                        pin.pinned_path.as_deref(),
                        pin.expected_size.map(|v| v.max(0) as u64),
                        None,
                        new_etag.as_deref(),
                        false,
                    );
                    overlay_mutated = true;
                }
            }
        }
        if overlay_mutated {
            self.refresh_overlay();
        }

        let mut entry_invals: Vec<(u64, String)> = Vec::new();
        let mut inode_invals: Vec<u64> = Vec::new();
        {
            let mut meta = self.meta.lock().await;
            for bid in &deleted_box_ids {
                if let Some(&ino) = meta.by_box_id.get(bid) {
                    if let Some(rec) = meta.get(ino) {
                        if !rec.name.is_empty() {
                            entry_invals.push((rec.parent_ino, rec.name.clone()));
                        }
                    }
                    meta.remove_inode_if_safe(ino);
                }
            }
            for (file_id, _) in &updated_files {
                if let Some(&ino) = meta.by_box_id.get(file_id) {
                    inode_invals.push(ino);
                    if let Some(rec) = meta.get(ino) {
                        if !rec.name.is_empty() {
                            entry_invals.push((rec.parent_ino, rec.name.clone()));
                        }
                    }
                }
            }
            for (parent_bid, child_name) in event_names_by_parent_box_id {
                if let Some(&p_ino) = meta.by_box_id.get(&parent_bid) {
                    meta.negative_cache.remove(&(p_ino, child_name.clone()));
                    entry_invals.push((p_ino, child_name));
                }
            }
            if invalidate_all {
                inode_invals.extend(meta.dir_cache.keys().copied());
                entry_invals.extend(meta.invalidate_all_dirs());
            } else {
                for fid in folders_to_invalidate {
                    if let Some(&d_ino) = meta.by_box_id.get(&fid) {
                        inode_invals.push(d_ino);
                    }
                    entry_invals.extend(meta.invalidate_folder_by_box_id(&fid));
                }
            }
        }
        self.await_kernel_invalidations(entry_invals, inode_invals)
            .await;
    }

    // --- Kernel TTL & Attribute Construction (Zero SQLite Locks via `OnlineOverlayIndex`) ---

    fn bounded_ttl(&self, cap: Duration) -> (u64, u32) {
        let eff = cap.min(self.config.dir_cache_ttl);
        (eff.as_secs(), eff.subsec_nanos())
    }

    fn make_positive_entry_out(&self, attr: FuseAttr) -> FuseEntryOut {
        let (entry_sec, entry_nsec) = self.bounded_ttl(POSITIVE_ENTRY_CACHE_TTL);
        let is_dir = (attr.mode & libc::S_IFMT) == libc::S_IFDIR;
        let (attr_sec, attr_nsec) = if is_dir {
            self.bounded_ttl(POSITIVE_DIR_ATTR_TTL)
        } else if attr.blocks == 0 {
            self.bounded_ttl(POSITIVE_UNHYDRATED_FILE_ATTR_TTL)
        } else {
            // Hydrated clean blocks can return to `0 B` via idle sweeping at any moment.
            (0, 0)
        };
        FuseEntryOut {
            nodeid: attr.ino,
            generation: 1,
            entry_valid: entry_sec,
            attr_valid: attr_sec,
            entry_valid_nsec: entry_nsec,
            attr_valid_nsec: attr_nsec,
            attr,
        }
    }

    fn make_negative_entry_out(ttl: Duration) -> FuseEntryOut {
        FuseEntryOut {
            nodeid: 0,
            generation: 0,
            entry_valid: ttl.as_secs(),
            attr_valid: 0,
            entry_valid_nsec: ttl.subsec_nanos(),
            attr_valid_nsec: 0,
            attr: FuseAttr::default(),
        }
    }

    fn build_virtual_file_attr(&self, ino: u64, size: u64, mode_perm: u32) -> FuseAttr {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        FuseAttr {
            ino,
            size,
            blocks: 0,
            atime: now.as_secs(),
            mtime: now.as_secs(),
            ctime: now.as_secs(),
            atimensec: now.subsec_nanos(),
            mtimensec: now.subsec_nanos(),
            ctimensec: now.subsec_nanos(),
            mode: libc::S_IFREG | mode_perm,
            nlink: 1,
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }

    fn build_attr_for_record(&self, rec: &InodeRecord, subdir_count: u32) -> FuseAttr {
        let file_nlink = if rec.unlinked { 0 } else { 1 };
        match &rec.backing {
            NodeBacking::RemoteFolder { modified_ns, .. }
            | NodeBacking::LocalScratchFolder { modified_ns } => {
                let (sec, nsec) = split_ns(*modified_ns);
                FuseAttr {
                    ino: rec.ino,
                    size: 4096,
                    blocks: 0,
                    atime: sec,
                    mtime: sec,
                    ctime: sec,
                    atimensec: nsec,
                    mtimensec: nsec,
                    ctimensec: nsec,
                    mode: libc::S_IFDIR | 0o755,
                    nlink: if rec.unlinked {
                        0
                    } else {
                        2u32.saturating_add(subdir_count)
                    },
                    uid: self.uid,
                    gid: self.gid,
                    rdev: 0,
                    blksize: 4096,
                    flags: 0,
                }
            }
            NodeBacking::LocalScratchFile {
                scratch_path,
                size,
                modified_ns,
            } => {
                let (actual_size, actual_ns) = fs::metadata(scratch_path)
                    .ok()
                    .map(|m| {
                        let ns = m
                            .modified()
                            .ok()
                            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                            .map(|d| d.as_nanos() as i64)
                            .unwrap_or(*modified_ns);
                        (m.len(), ns)
                    })
                    .unwrap_or((*size, *modified_ns));
                let (sec, nsec) = split_ns(actual_ns);
                FuseAttr {
                    ino: rec.ino,
                    size: actual_size,
                    blocks: actual_size.div_ceil(512),
                    atime: sec,
                    mtime: sec,
                    ctime: sec,
                    atimensec: nsec,
                    mtimensec: nsec,
                    ctimensec: nsec,
                    mode: libc::S_IFREG | 0o644,
                    nlink: file_nlink,
                    uid: self.uid,
                    gid: self.gid,
                    rdev: 0,
                    blksize: 4096,
                    flags: 0,
                }
            }
            NodeBacking::LocalDirtyOnlyFile { .. } => {
                let dirty_opt = self.overlay.get_dirty_by_rel(&rec.rel_path);
                let (size, mtime_ns) = match dirty_opt {
                    Some(d) => {
                        let disk_len = fs::metadata(&d.staging_path)
                            .map(|m| m.len())
                            .unwrap_or(d.size.max(0) as u64);
                        (disk_len, d.local_mtime_ns)
                    }
                    None => (0, current_unix_ns()),
                };
                let (sec, nsec) = split_ns(mtime_ns);
                FuseAttr {
                    ino: rec.ino,
                    size,
                    blocks: size.div_ceil(512),
                    atime: sec,
                    mtime: sec,
                    ctime: sec,
                    atimensec: nsec,
                    mtimensec: nsec,
                    ctimensec: nsec,
                    mode: libc::S_IFREG | 0o644,
                    nlink: file_nlink,
                    uid: self.uid,
                    gid: self.gid,
                    rdev: 0,
                    blksize: 4096,
                    flags: 0,
                }
            }
            NodeBacking::RemoteFile {
                box_id,
                size,
                modified_ns,
                ..
            } => {
                let (dirty_override, pinned_override) =
                    self.overlay.get_file_overlay(box_id, &rec.rel_path);

                let (effective_size, effective_ns) = if let Some(ref d) = dirty_override {
                    let disk_len = fs::metadata(&d.staging_path)
                        .map(|m| m.len())
                        .unwrap_or(d.size.max(0) as u64);
                    (disk_len, d.local_mtime_ns)
                } else {
                    (*size, *modified_ns)
                };

                let resident_bytes = self.hydration.item_resident_bytes_from_overlay(
                    Some(box_id),
                    dirty_override.as_ref(),
                    pinned_override.as_ref(),
                );
                let blocks = if resident_bytes == 0 {
                    0
                } else {
                    resident_bytes.div_ceil(512)
                };
                let (sec, nsec) = split_ns(effective_ns);
                FuseAttr {
                    ino: rec.ino,
                    size: effective_size,
                    blocks,
                    atime: sec,
                    mtime: sec,
                    ctime: sec,
                    atimensec: nsec,
                    mtimensec: nsec,
                    ctimensec: nsec,
                    mode: libc::S_IFREG | 0o644,
                    nlink: file_nlink,
                    uid: self.uid,
                    gid: self.gid,
                    rdev: 0,
                    blksize: 4096,
                    flags: 0,
                }
            }
        }
    }

    // --- Lazy Directory Fetching, Stale-While-Revalidate & Overlay Merging ---

    async fn ensure_folder_cached(
        self: &Arc<Self>,
        folder_ino: u64,
    ) -> Result<(String, bool), i32> {
        let mut stale_hit = false;
        let rel_opt = {
            let mut meta = self.meta.lock().await;
            let Some(rec) = meta.get_mut(folder_ino).cloned() else {
                return Err(libc::ENOENT);
            };
            if !rec.is_dir() {
                return Err(libc::ENOTDIR);
            }
            if let NodeBacking::LocalScratchFolder { .. } = rec.backing {
                return Ok((rec.rel_path, true));
            }
            if let Some(cached) = meta.dir_cache.get(&folder_ino) {
                if cached.fetched_at.elapsed() < self.config.dir_cache_ttl {
                    Some(rec.rel_path)
                } else if self.config.dir_cache_ttl >= STALE_WHILE_REVALIDATE_MIN_TTL {
                    stale_hit = true;
                    Some(rec.rel_path)
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let Some(rel) = rel_opt {
            if stale_hit {
                let fs_bg = Arc::clone(self);
                let mut shutdown = self.shutdown_rx.clone();
                let handle = tokio::spawn(async move {
                    if *shutdown.borrow() {
                        return;
                    }
                    tokio::select! {
                        biased;
                        _ = shutdown.wait_for(|v| *v) => {}
                        _ = fs_bg.fetch_folder_into_cache(folder_ino) => {}
                    }
                });
                self.register_background_flush(handle);
            }
            return Ok((rel, false));
        }

        self.fetch_folder_into_cache(folder_ino).await
    }

    async fn fetch_folder_into_cache(&self, folder_ino: u64) -> Result<(String, bool), i32> {
        loop {
            let (folder_box_id, folder_rel_path) = {
                let mut meta = self.meta.lock().await;
                let Some(rec) = meta.get_mut(folder_ino).cloned() else {
                    return Err(libc::ENOENT);
                };
                if !rec.is_dir() {
                    return Err(libc::ENOTDIR);
                }
                if let NodeBacking::LocalScratchFolder { .. } = rec.backing {
                    return Ok((rec.rel_path, true));
                }
                let NodeBacking::RemoteFolder { box_id, .. } = rec.backing else {
                    return Err(libc::ENOTDIR);
                };
                (box_id, rec.rel_path)
            };

            enum Flight {
                Leader(Arc<watch::Sender<Option<DirFetchOutcome>>>),
                Follower(watch::Receiver<Option<DirFetchOutcome>>),
            }
            let flight = {
                let mut inflight = self
                    .dir_fetch_inflight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some(existing) = inflight.get(&folder_box_id) {
                    Flight::Follower(existing.subscribe())
                } else {
                    let (tx, _rx) = watch::channel(None);
                    let tx = Arc::new(tx);
                    inflight.insert(folder_box_id.clone(), Arc::clone(&tx));
                    Flight::Leader(tx)
                }
            };

            match flight {
                Flight::Follower(mut rx) => {
                    let outcome = rx.wait_for(|res| res.is_some()).await.ok().and_then(|v| *v);
                    match outcome {
                        Some(DirFetchOutcome::Ready) => {
                            let meta = self.meta.lock().await;
                            if meta.dir_cache.contains_key(&folder_ino) {
                                return Ok((folder_rel_path, false));
                            }
                            continue;
                        }
                        Some(DirFetchOutcome::Failed(errno)) => return Err(errno),
                        Some(DirFetchOutcome::Cancelled) | None => {
                            continue;
                        }
                    }
                }
                Flight::Leader(tx) => {
                    let mut dir_guard = DirFetchGuard {
                        fs: self,
                        folder_box_id: folder_box_id.clone(),
                        tx,
                        completed: false,
                    };

                    let remote_items = match self.client.list_all_folder_items(&folder_box_id).await
                    {
                        Ok(items) => items,
                        Err(err) => {
                            let errno = box_api_err_to_errno(err);
                            dir_guard.finish(DirFetchOutcome::Failed(errno));
                            return Err(errno);
                        }
                    };
                    let ignore = self.current_ignore_filter();

                    let mut stale_kernel_invals = Vec::new();
                    {
                        let mut meta = self.meta.lock().await;
                        let mut remote_child_inos = Vec::new();
                        let mut seen_remote_ids = HashSet::new();

                        for entry in remote_items {
                            if entry.item_status.as_deref().is_some_and(|s| s != "active") {
                                continue;
                            }
                            let child_rel = join_rel(&folder_rel_path, &entry.name);
                            if ignore.should_ignore_remote(
                                &entry.id,
                                &entry.item_type,
                                &child_rel,
                                &entry.name,
                            ) {
                                continue;
                            }
                            let mod_ns = entry
                                .effective_modified_at()
                                .and_then(parse_rfc3339_to_system_time)
                                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                                .map(|d| d.as_nanos() as i64)
                                .unwrap_or_else(current_unix_ns);

                            let backing = match entry.item_type.as_str() {
                                "folder" => NodeBacking::RemoteFolder {
                                    box_id: entry.id.clone(),
                                    etag: entry.etag.clone(),
                                    modified_ns: mod_ns,
                                },
                                "file" => NodeBacking::RemoteFile {
                                    box_id: entry.id.clone(),
                                    parent_box_id: folder_box_id.clone(),
                                    size: entry.size.unwrap_or(0),
                                    sha1: entry.sha1.clone(),
                                    etag: entry.etag.clone(),
                                    content_modified_at: entry
                                        .effective_modified_at()
                                        .map(str::to_string),
                                    modified_ns: mod_ns,
                                },
                                _ => continue,
                            };

                            if meta
                                .negative_cache
                                .remove(&(folder_ino, entry.name.clone()))
                                .is_some()
                            {
                                stale_kernel_invals.push((folder_ino, entry.name.clone()));
                            }
                            seen_remote_ids.insert(entry.id);
                            let (child_ino, ev_invals) = meta.upsert_node_with_invals(
                                folder_ino, entry.name, child_rel, backing,
                            );
                            stale_kernel_invals.extend(ev_invals);
                            remote_child_inos.push(child_ino);
                        }

                        let stale_inos: Vec<u64> = meta
                            .children_by_parent
                            .get(&folder_ino)
                            .into_iter()
                            .flat_map(|set| set.iter().copied())
                            .filter(|&c_ino| {
                                c_ino != folder_ino
                                    && meta.inodes.get(&c_ino).is_some_and(|r| match &r.backing {
                                        NodeBacking::RemoteFile { box_id, .. }
                                        | NodeBacking::RemoteFolder { box_id, .. } => {
                                            !seen_remote_ids.contains(box_id)
                                        }
                                        _ => false,
                                    })
                            })
                            .collect();
                        for s_ino in stale_inos {
                            if let Some(rec) = meta.get(s_ino) {
                                if !rec.name.is_empty() {
                                    stale_kernel_invals.push((folder_ino, rec.name.clone()));
                                }
                            }
                            meta.remove_inode_if_safe(s_ino);
                        }

                        meta.dir_cache.insert(
                            folder_ino,
                            CachedDirListing {
                                child_inos: remote_child_inos,
                                fetched_at: Instant::now(),
                            },
                        );
                        stale_kernel_invals.extend(meta.take_pending_eviction_invals());
                    }

                    if !stale_kernel_invals.is_empty() {
                        self.push_kernel_entry_invalidations(stale_kernel_invals);
                    }

                    dir_guard.finish(DirFetchOutcome::Ready);
                    return Ok((folder_rel_path, false));
                }
            }
        }
    }

    async fn ensure_folder_loaded(self: &Arc<Self>, folder_ino: u64) -> Result<Vec<u64>, i32> {
        let (folder_rel_path, is_scratch) = self.ensure_folder_cached(folder_ino).await?;
        let (children, ev_invals) = {
            let mut meta = self.meta.lock().await;
            let list = if is_scratch {
                meta.children_by_parent
                    .get(&folder_ino)
                    .into_iter()
                    .flat_map(|set| set.iter().copied())
                    .filter(|&c| c != folder_ino && meta.get(c).is_some_and(|r| !r.unlinked))
                    .collect()
            } else {
                self.collect_folder_children_with_local_overlays(
                    &mut meta,
                    folder_ino,
                    &folder_rel_path,
                )
            };
            let pending = meta.take_pending_eviction_invals();
            (list, pending)
        };
        if !ev_invals.is_empty() {
            self.push_kernel_entry_invalidations(ev_invals);
        }
        Ok(children)
    }

    fn collect_folder_children_with_local_overlays(
        &self,
        meta: &mut MetadataTable,
        folder_ino: u64,
        folder_rel_path: &str,
    ) -> Vec<u64> {
        let folder_box_id = match meta.get(folder_ino).map(|r| &r.backing) {
            Some(NodeBacking::RemoteFolder { box_id, .. }) => box_id.clone(),
            _ => String::new(),
        };

        for d in self
            .overlay
            .list_direct_unlinked_dirty_in_folder(folder_rel_path)
        {
            let (parent_part, base_name) = split_parent_and_name(&d.rel_path);
            if parent_part != folder_rel_path || base_name.is_empty() {
                continue;
            }
            if meta.by_rel_path.contains_key(&d.rel_path)
                || meta.has_pending_unlinked_rel(&d.rel_path)
            {
                continue;
            }
            let p_box = if d.parent_box_id.is_empty() {
                folder_box_id.clone()
            } else {
                d.parent_box_id
            };
            meta.upsert_node(
                folder_ino,
                base_name.to_string(),
                d.rel_path,
                NodeBacking::LocalDirtyOnlyFile {
                    parent_box_id: p_box,
                },
            );
        }

        let mut inos: Vec<u64> = meta
            .children_by_parent
            .get(&folder_ino)
            .into_iter()
            .flat_map(|set| set.iter().copied())
            .filter(|&c| c != folder_ino && meta.get(c).is_some_and(|r| !r.unlinked))
            .collect();
        inos.sort_by(|a, b| {
            let na = meta.get(*a).map(|r| r.name.as_str()).unwrap_or("");
            let nb = meta.get(*b).map(|r| r.name.as_str()).unwrap_or("");
            na.cmp(nb)
        });
        inos
    }

    // --- FUSE Operation Handlers ---

    async fn op_lookup(self: &Arc<Self>, parent_ino: u64, name: &str) -> Result<FuseEntryOut, i32> {
        if name.is_empty() || name.contains('/') {
            return Err(libc::EINVAL);
        }

        if parent_ino == FUSE_ROOT_ID {
            if name == VIRTUAL_NOINDEX_FILENAME {
                let attr = self.build_virtual_file_attr(VIRTUAL_NOINDEX_INO, 0, 0o444);
                return Ok(self.make_positive_entry_out(attr));
            }
            if name == ROOT_MARKER_FILENAME {
                let attr = self.build_virtual_file_attr(
                    VIRTUAL_ROOT_MARKER_INO,
                    self.root_marker_bytes.len() as u64,
                    0o600,
                );
                return Ok(self.make_positive_entry_out(attr));
            }
            if name == LEGACY_ROOT_MARKER_FILENAME {
                return Ok(Self::make_negative_entry_out(NEGATIVE_TRASH_LOOKUP_TTL));
            }
        }

        // Short-circuit freedesktop `.Trash` / `.Trash-<uid>` probes BEFORE any cold Box API fetch
        // (fixing Dolphin's 7.9s trash/delete stall across 54 mounts with 0 Box API calls).
        if is_freedesktop_trash_probe_name(name) {
            let mut meta = self.meta.lock().await;
            let Some(parent_rec) = meta.get(parent_ino) else {
                return Err(libc::ENOENT);
            };
            if !parent_rec.is_dir() {
                return Err(libc::ENOTDIR);
            }
            meta.record_negative_lookup(parent_ino, name, NEGATIVE_TRASH_LOOKUP_TTL);
            return Ok(Self::make_negative_entry_out(NEGATIVE_TRASH_LOOKUP_TTL));
        }

        let neg_ttl = NEGATIVE_GENERAL_LOOKUP_TTL.min(self.config.dir_cache_ttl);

        // Pre-fetch local fast path: check existing inode, negative cache, and remote-ignored names
        // absent from local scratch/dirty overlay before doing any cold folder network fetch.
        {
            let mut meta = self.meta.lock().await;
            let Some(parent_rec) = meta.get(parent_ino) else {
                return Err(libc::ENOENT);
            };
            if !parent_rec.is_dir() {
                return Err(libc::ENOTDIR);
            }
            let child_rel = join_rel(&parent_rec.rel_path, name);
            if let Some(&ino) = meta.by_rel_path.get(&child_rel) {
                let parent_dir_fresh = meta
                    .dir_cache
                    .get(&parent_ino)
                    .is_some_and(|c| c.fetched_at.elapsed() < self.config.dir_cache_ttl);
                let subdir_cnt = meta.count_direct_subdirs(ino);
                let can_short_circuit = meta.get(ino).is_some_and(|rec| {
                    let is_local_only = matches!(
                        rec.backing,
                        NodeBacking::LocalScratchFile { .. }
                            | NodeBacking::LocalScratchFolder { .. }
                            | NodeBacking::LocalDirtyOnlyFile { .. }
                    );
                    !rec.unlinked
                        && rec.parent_ino == parent_ino
                        && rec.name == name
                        && (is_local_only || parent_dir_fresh)
                });
                if can_short_circuit {
                    if let Some(rec) = meta.get_mut(ino) {
                        rec.nlookup = rec.nlookup.saturating_add(1);
                        let snap = rec.clone();
                        drop(meta);
                        return Ok(self.make_positive_entry_out(
                            self.build_attr_for_record(&snap, subdir_cnt),
                        ));
                    }
                }
            }
            if meta.is_negative_cached(parent_ino, name) {
                return Ok(Self::make_negative_entry_out(neg_ttl));
            }
            if self.overlay.get_dirty_by_rel(&child_rel).is_none() {
                let ignore = self.current_ignore_filter();
                if ignore.should_ignore_remote("", "file", &child_rel, name)
                    && ignore.should_ignore_remote("", "folder", &child_rel, name)
                {
                    meta.record_negative_lookup(parent_ino, name, neg_ttl);
                    return Ok(Self::make_negative_entry_out(neg_ttl));
                }
            }
        }

        let (parent_rel, is_scratch) = self.ensure_folder_cached(parent_ino).await?;
        let child_rel = join_rel(&parent_rel, name);
        let (snap, subdir_cnt, ev_invals) = {
            let mut meta = self.meta.lock().await;
            let mut ev_invals = Vec::new();
            let found_ino = if let Some(&ino) = meta.by_rel_path.get(&child_rel) {
                meta.get(ino)
                    .is_some_and(|r| !r.unlinked && r.parent_ino == parent_ino && r.name == name)
                    .then_some(ino)
            } else if !is_scratch && !meta.has_pending_unlinked_rel(&child_rel) {
                if let Some(d) = self.overlay.get_dirty_by_rel(&child_rel) {
                    if d.box_file_id.is_none() {
                        let p_box = if d.parent_box_id.is_empty() {
                            match meta.get(parent_ino).map(|r| &r.backing) {
                                Some(NodeBacking::RemoteFolder { box_id, .. }) => box_id.clone(),
                                _ => String::new(),
                            }
                        } else {
                            d.parent_box_id
                        };
                        let (ino, invals) = meta.upsert_node_with_invals(
                            parent_ino,
                            name.to_string(),
                            d.rel_path,
                            NodeBacking::LocalDirtyOnlyFile {
                                parent_box_id: p_box,
                            },
                        );
                        ev_invals.extend(invals);
                        Some(ino)
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let Some(c_ino) = found_ino else {
                meta.record_negative_lookup(parent_ino, name, neg_ttl);
                let pending = meta.take_pending_eviction_invals();
                drop(meta);
                if !pending.is_empty() {
                    self.push_kernel_entry_invalidations(pending);
                }
                return Ok(Self::make_negative_entry_out(neg_ttl));
            };
            let sub_cnt = meta.count_direct_subdirs(c_ino);
            let rec = meta.get_mut(c_ino).ok_or(libc::ENOENT)?;
            rec.nlookup = rec.nlookup.saturating_add(1);
            let snap = rec.clone();
            ev_invals.extend(meta.take_pending_eviction_invals());
            (snap, sub_cnt, ev_invals)
        };
        if !ev_invals.is_empty() {
            self.push_kernel_entry_invalidations(ev_invals);
        }
        let attr = self.build_attr_for_record(&snap, subdir_cnt);
        Ok(self.make_positive_entry_out(attr))
    }

    async fn op_getattr(&self, ino: u64) -> Result<FuseAttrOut, i32> {
        let (dir_ttl_s, dir_ttl_ns) = self.bounded_ttl(POSITIVE_DIR_ATTR_TTL);
        if ino == VIRTUAL_NOINDEX_INO {
            return Ok(FuseAttrOut {
                attr_valid: dir_ttl_s,
                attr_valid_nsec: dir_ttl_ns,
                dummy: 0,
                attr: self.build_virtual_file_attr(VIRTUAL_NOINDEX_INO, 0, 0o444),
            });
        }
        if ino == VIRTUAL_ROOT_MARKER_INO {
            return Ok(FuseAttrOut {
                attr_valid: dir_ttl_s,
                attr_valid_nsec: dir_ttl_ns,
                dummy: 0,
                attr: self.build_virtual_file_attr(
                    VIRTUAL_ROOT_MARKER_INO,
                    self.root_marker_bytes.len() as u64,
                    0o600,
                ),
            });
        }

        let (rec, sub_cnt) = {
            let mut meta = self.meta.lock().await;
            let sub = meta.count_direct_subdirs(ino);
            let r = meta.get_mut(ino).cloned().ok_or(libc::ENOENT)?;
            (r, sub)
        };
        let mut attr = self.build_attr_for_record(&rec, sub_cnt);
        if rec.unlinked
            && matches!(
                rec.backing,
                NodeBacking::LocalDirtyOnlyFile { .. } | NodeBacking::RemoteFile { .. }
            )
        {
            if let Some((open_size, open_mtime_ns)) = self.open_fd_metadata_for_ino(ino).await {
                attr.size = open_size;
                attr.blocks = open_size.div_ceil(512);
                if open_mtime_ns > 0 {
                    let (sec, nsec) = split_ns(open_mtime_ns);
                    attr.atime = sec;
                    attr.mtime = sec;
                    attr.ctime = sec;
                    attr.atimensec = nsec;
                    attr.mtimensec = nsec;
                    attr.ctimensec = nsec;
                }
            }
        }
        let (attr_s, attr_ns) = if rec.is_dir() {
            (dir_ttl_s, dir_ttl_ns)
        } else if attr.blocks == 0 {
            self.bounded_ttl(POSITIVE_UNHYDRATED_FILE_ATTR_TTL)
        } else {
            (0, 0)
        };
        Ok(FuseAttrOut {
            attr_valid: attr_s,
            attr_valid_nsec: attr_ns,
            dummy: 0,
            attr,
        })
    }

    async fn op_access(&self, ino: u64, mask: u32) -> Result<(), i32> {
        // `F_OK` (`0`) checks existence only.
        let mode = if ino == VIRTUAL_NOINDEX_INO {
            0o444u32
        } else if ino == VIRTUAL_ROOT_MARKER_INO {
            0o600u32
        } else {
            let meta = self.meta.lock().await;
            let rec = meta.get(ino).ok_or(libc::ENOENT)?;
            if rec.is_dir() {
                0o755u32
            } else {
                0o644u32
            }
        };
        if mask == 0 {
            return Ok(());
        }
        let owner_bits = (mode >> 6) & 0o7;
        let want = mask & 0o7;
        if (want & owner_bits) != want {
            return Err(libc::EACCES);
        }
        Ok(())
    }

    async fn op_statfs(&self) -> Result<FuseStatfsOut, i32> {
        // Report real underlying cache-filesystem capacity without SQLite full scans or artificial
        // `2 GiB - clean_cache_bytes` read-pool caps that abort `> 2 GiB` file copies in Dolphin.
        let HydrationSettings {
            cache_dir,
            max_cache_bytes,
            ..
        } = self.hydration.settings().await;
        let clean_bytes = self.hydration.clean_pool_bytes();

        let bsize: u64 = 4096;
        let (disk_total_bytes, disk_avail_bytes) = statvfs_bytes(&cache_dir).unwrap_or((
            max_cache_bytes.max(bsize),
            max_cache_bytes.saturating_sub(clean_bytes),
        ));

        let total_bytes = disk_total_bytes.max(max_cache_bytes).max(bsize);
        let avail_bytes = disk_avail_bytes.max(bsize);

        let total_blocks = total_bytes / bsize;
        let avail_blocks = avail_bytes / bsize;
        let used_inodes = self.meta.lock().await.inodes.len() as u64;
        let max_inodes = self.config.max_metadata_entries as u64;

        Ok(FuseStatfsOut {
            st: FuseKstatfs {
                blocks: total_blocks,
                bfree: avail_blocks,
                bavail: avail_blocks,
                files: max_inodes,
                ffree: max_inodes.saturating_sub(used_inodes),
                bsize: bsize as u32,
                namelen: 255,
                frsize: bsize as u32,
                padding: 0,
                spare: [0; 6],
            },
        })
    }

    async fn op_opendir(self: &Arc<Self>, ino: u64) -> Result<FuseOpenOut, i32> {
        let child_inos = self.ensure_folder_loaded(ino).await?;
        let mut entries = Vec::with_capacity(child_inos.len() + 3);
        let mut child_dir_inos = Vec::new();

        let (parent_ino, dir_rel) = {
            let meta = self.meta.lock().await;
            let rec = meta.get(ino).ok_or(libc::ENOENT)?;
            if !rec.is_dir() {
                return Err(libc::ENOTDIR);
            }
            (rec.parent_ino, rec.rel_path.clone())
        };

        entries.push(DirEntrySnapshot {
            ino,
            name: ".".to_string(),
            dt_type: libc::DT_DIR as u32,
        });
        entries.push(DirEntrySnapshot {
            ino: parent_ino,
            name: "..".to_string(),
            dt_type: libc::DT_DIR as u32,
        });
        if ino == FUSE_ROOT_ID {
            entries.push(DirEntrySnapshot {
                ino: VIRTUAL_NOINDEX_INO,
                name: VIRTUAL_NOINDEX_FILENAME.to_string(),
                dt_type: libc::DT_REG as u32,
            });
        }

        {
            let meta = self.meta.lock().await;
            for c_ino in child_inos {
                if let Some(c) = meta.get(c_ino) {
                    if c.unlinked {
                        continue;
                    }
                    let is_dir = c.is_dir();
                    if is_dir && ino == FUSE_ROOT_ID {
                        child_dir_inos.push(c.ino);
                    }
                    entries.push(DirEntrySnapshot {
                        ino: c.ino,
                        name: c.name.clone(),
                        dt_type: if is_dir {
                            libc::DT_DIR as u32
                        } else {
                            libc::DT_REG as u32
                        },
                    });
                }
            }
        }

        if !child_dir_inos.is_empty() {
            self.spawn_child_folder_prefetch(child_dir_inos);
        }

        let open_flags = if !self
            .hydration
            .has_open_writers_under_prefix(self.root.id, &dir_rel)
        {
            FOPEN_CACHE_DIR
        } else {
            0
        };

        let fh = self.alloc_fh();
        self.dir_handles.lock().await.insert(fh, Arc::new(entries));
        Ok(FuseOpenOut {
            fh,
            open_flags,
            backing_id: 0,
        })
    }

    async fn op_readdir(&self, fh: u64, offset: u64, max_bytes: u32) -> Result<Vec<u8>, i32> {
        let snapshot = {
            let guard = self.dir_handles.lock().await;
            guard.get(&fh).cloned().ok_or(libc::EBADF)?
        };

        let cap = max_bytes as usize;
        let mut out = Vec::with_capacity(cap.min(65_536));
        let start_idx = offset as usize;
        if start_idx >= snapshot.len() {
            return Ok(out);
        }

        for (idx, item) in snapshot.iter().enumerate().skip(start_idx) {
            let next_off = (idx + 1) as u64;
            if !append_fuse_dirent(
                &mut out,
                cap,
                item.ino,
                next_off,
                item.dt_type,
                item.name.as_bytes(),
            ) {
                if out.is_empty() {
                    return Err(libc::EINVAL);
                }
                break;
            }
        }
        Ok(out)
    }

    async fn op_readdirplus(&self, fh: u64, offset: u64, max_bytes: u32) -> Result<Vec<u8>, i32> {
        let snapshot = {
            let guard = self.dir_handles.lock().await;
            guard.get(&fh).cloned().ok_or(libc::EBADF)?
        };

        let cap = max_bytes as usize;
        let mut out = Vec::with_capacity(cap.min(65_536));
        let start_idx = offset as usize;
        if start_idx >= snapshot.len() {
            return Ok(out);
        }

        let mut linked_inos: Vec<u64> = Vec::new();
        {
            let meta = self.meta.lock().await;
            for (idx, item) in snapshot.iter().enumerate().skip(start_idx) {
                let next_off = (idx + 1) as u64;
                let (entry_out, count_nlookup) = if item.name == "." || item.name == ".." {
                    (FuseEntryOut::default(), false)
                } else if item.ino == VIRTUAL_NOINDEX_INO {
                    (
                        self.make_positive_entry_out(self.build_virtual_file_attr(
                            VIRTUAL_NOINDEX_INO,
                            0,
                            0o444,
                        )),
                        false,
                    )
                } else if let Some(rec) = meta.get(item.ino) {
                    if rec.unlinked {
                        continue;
                    }
                    let sub_cnt = meta.count_direct_subdirs(item.ino);
                    let attr = self.build_attr_for_record(rec, sub_cnt);
                    (self.make_positive_entry_out(attr), true)
                } else {
                    (FuseEntryOut::default(), false)
                };

                if !append_fuse_dirent_plus(
                    &mut out,
                    cap,
                    entry_out,
                    item.ino,
                    next_off,
                    item.dt_type,
                    item.name.as_bytes(),
                ) {
                    if out.is_empty() {
                        return Err(libc::EINVAL);
                    }
                    break;
                }
                if count_nlookup && entry_out.nodeid != 0 {
                    linked_inos.push(item.ino);
                }
            }
        }

        if !linked_inos.is_empty() {
            let mut meta = self.meta.lock().await;
            for ino in linked_inos {
                if let Some(rec) = meta.inodes.get_mut(&ino) {
                    rec.nlookup = rec.nlookup.saturating_add(1);
                }
            }
        }

        Ok(out)
    }

    async fn op_releasedir(&self, fh: u64) -> Result<(), i32> {
        self.dir_handles.lock().await.remove(&fh);
        Ok(())
    }

    async fn op_open(&self, ino: u64, flags: u32, caller_pid: u32) -> Result<FuseOpenOut, i32> {
        let acc = flags & (libc::O_ACCMODE as u32);
        let is_write = acc == (libc::O_WRONLY as u32)
            || acc == (libc::O_RDWR as u32)
            || (flags & (libc::O_TRUNC as u32)) != 0;
        let truncate = (flags & (libc::O_TRUNC as u32)) != 0;

        if ino == VIRTUAL_NOINDEX_INO {
            if is_write {
                return Err(libc::EACCES);
            }
            let fh = self.alloc_fh();
            self.file_handles.lock().await.insert(
                fh,
                OpenFileHandle::ReadOnlyVirtual {
                    data: Arc::new(Vec::new()),
                },
            );
            return Ok(FuseOpenOut {
                fh,
                open_flags: 0,
                backing_id: 0,
            });
        }
        if ino == VIRTUAL_ROOT_MARKER_INO {
            if is_write {
                return Err(libc::EACCES);
            }
            let fh = self.alloc_fh();
            self.file_handles.lock().await.insert(
                fh,
                OpenFileHandle::ReadOnlyVirtual {
                    data: Arc::clone(&self.root_marker_bytes),
                },
            );
            return Ok(FuseOpenOut {
                fh,
                open_flags: 0,
                backing_id: 0,
            });
        }

        let rec = {
            let mut meta = self.meta.lock().await;
            let r = meta.get_mut(ino).cloned().ok_or(libc::ENOENT)?;
            if r.is_dir() {
                return Err(libc::EISDIR);
            }
            r
        };

        let open_handle = match &rec.backing {
            NodeBacking::LocalScratchFile { scratch_path, .. } => {
                let mut opts = OpenOptions::new();
                opts.read(true).write(is_write);
                if truncate && is_write {
                    opts.truncate(true);
                }
                let f = opts.open(scratch_path).map_err(io_err_to_errno)?;
                OpenFileHandle::LocalScratch {
                    ino,
                    file: Arc::new(StdMutex::new(f)),
                    flushed: Arc::new(AtomicBool::new(false)),
                }
            }
            NodeBacking::LocalDirtyOnlyFile { parent_box_id } => {
                if is_write {
                    self.cancel_pending_new_flush(&rec.rel_path);
                    let w = self
                        .hydration
                        .open_writable_new(self.root.id, parent_box_id, &rec.rel_path, truncate)
                        .await
                        .map_err(hydration_err_to_errno)?;
                    self.refresh_overlay();
                    OpenFileHandle::WritableStaging {
                        ino,
                        writer: Arc::new(Mutex::new(Some(w))),
                        is_new_unlinked_box_id: true,
                    }
                } else {
                    let staging_file = self
                        .overlay
                        .get_dirty_by_rel(&rec.rel_path)
                        .or_else(|| {
                            self.store
                                .get_dirty_staging_by_rel_path(self.root.id, &rec.rel_path)
                                .ok()
                                .flatten()
                        })
                        .and_then(|d| fs::File::open(&d.staging_path).ok())
                        .map(|f| Arc::new(StdMutex::new(f)));
                    OpenFileHandle::ReadOnlyLocalDirty {
                        ino,
                        rel_path: Arc::new(StdRwLock::new(rec.rel_path.clone())),
                        staging_file,
                    }
                }
            }
            NodeBacking::RemoteFile { .. } => {
                let spec = rec.remote_file_spec(self.root.id).ok_or(libc::ENOENT)?;
                let already_dirty = self
                    .overlay
                    .get_file_overlay(&spec.box_file_id, &spec.rel_path)
                    .0
                    .is_some();
                if is_write && (truncate || already_dirty) {
                    let w = self
                        .hydration
                        .open_writable_existing(&spec, truncate)
                        .await
                        .map_err(hydration_err_to_errno)?;
                    self.refresh_overlay();
                    OpenFileHandle::WritableStaging {
                        ino,
                        writer: Arc::new(Mutex::new(Some(w))),
                        is_new_unlinked_box_id: false,
                    }
                } else if is_write {
                    // `O_RDWR` / `O_WRONLY` without `O_TRUNC` on a clean cloud file (LibreOffice
                    // view-only open, `flock`, `touch`): enforce caller guard and defer staging
                    // materialization until the first actual write/truncate so unmodified closes
                    // never download or re-upload duplicate Box file versions.
                    let caller_comm = self.resolve_caller_comm(caller_pid);
                    self.hydration
                        .check_caller_hydration_allowed(
                            caller_comm.as_deref(),
                            self.root.id,
                            Some(&spec.box_file_id),
                            &spec.rel_path,
                            spec.size,
                        )
                        .await
                        .map_err(hydration_err_to_errno)?;
                    OpenFileHandle::LazyReadWriteCloud {
                        ino,
                        spec,
                        promoted_writer: Arc::new(Mutex::new(None)),
                    }
                } else {
                    let caller_comm = self.resolve_caller_comm(caller_pid);
                    self.hydration
                        .check_caller_hydration_allowed(
                            caller_comm.as_deref(),
                            self.root.id,
                            Some(&spec.box_file_id),
                            &spec.rel_path,
                            spec.size,
                        )
                        .await
                        .map_err(hydration_err_to_errno)?;
                    OpenFileHandle::ReadOnlyCloud { ino, spec }
                }
            }
            _ => return Err(libc::EISDIR),
        };

        let cloud_reader_id = match &open_handle {
            OpenFileHandle::ReadOnlyCloud { spec, .. }
            | OpenFileHandle::LazyReadWriteCloud { spec, .. } => Some(spec.box_file_id.clone()),
            _ => None,
        };

        {
            let mut meta = self.meta.lock().await;
            let Some(r) = meta.get_mut(ino) else {
                drop(meta);
                if let OpenFileHandle::WritableStaging { writer, .. } = open_handle {
                    if let Some(w) = writer.lock().await.take() {
                        w.close_discarded();
                    }
                }
                return Err(libc::ENOENT);
            };
            r.open_handles += 1;
        }
        let fh = self.alloc_fh();
        self.file_handles.lock().await.insert(fh, open_handle);
        if let Some(ref bid) = cloud_reader_id {
            self.hydration.register_open_cloud_reader(bid);
        }
        Ok(FuseOpenOut {
            fh,
            open_flags: 0,
            backing_id: 0,
        })
    }

    async fn op_create(
        self: &Arc<Self>,
        parent_ino: u64,
        name: &str,
        flags: u32,
    ) -> Result<FuseCreateOut, i32> {
        if name.is_empty() || name.contains('/') {
            return Err(libc::EINVAL);
        }
        if parent_ino == FUSE_ROOT_ID
            && (name == VIRTUAL_NOINDEX_FILENAME
                || name == ROOT_MARKER_FILENAME
                || name == LEGACY_ROOT_MARKER_FILENAME)
        {
            return Err(libc::EACCES);
        }

        let _ = self.ensure_folder_loaded(parent_ino).await?;
        let (parent_rel, parent_box_id, existing_rec) = {
            let meta = self.meta.lock().await;
            let parent = meta.get(parent_ino).ok_or(libc::ENOENT)?;
            if !parent.is_dir() {
                return Err(libc::ENOTDIR);
            }
            let p_box = match &parent.backing {
                NodeBacking::RemoteFolder { box_id, .. } => box_id.clone(),
                NodeBacking::LocalScratchFolder { .. } => String::new(),
                _ => return Err(libc::ENOTDIR),
            };
            let child_rel = join_rel(&parent.rel_path, name);
            let existing = meta
                .by_rel_path
                .get(&child_rel)
                .and_then(|&ino| meta.get(ino))
                .filter(|r| !r.unlinked)
                .cloned();
            (parent.rel_path.clone(), p_box, existing)
        };

        if let Some(ref ex) = existing_rec {
            if ex.is_dir() {
                return Err(libc::EISDIR);
            }
            if (flags & (libc::O_EXCL as u32)) != 0 {
                return Err(libc::EEXIST);
            }
        }

        let child_rel = join_rel(&parent_rel, name);
        let ignore = self.current_ignore_filter();
        let truncate = existing_rec.is_none() || (flags & (libc::O_TRUNC as u32)) != 0;

        if parent_box_id.is_empty() || ignore.should_ignore_local(&child_rel, false) {
            let scr_path = match existing_rec.as_ref().map(|r| &r.backing) {
                Some(NodeBacking::LocalScratchFile { scratch_path, .. }) => scratch_path.clone(),
                _ => self
                    .hydration
                    .create_scratch_file(self.root.id)
                    .await
                    .map_err(hydration_err_to_errno)?,
            };
            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create(true);
            if truncate {
                opts.truncate(true);
            }
            let file = opts.open(&scr_path).map_err(io_err_to_errno)?;
            let now_ns = current_unix_ns();

            let (ino, attr, ev_invals) = {
                let mut meta = self.meta.lock().await;
                let (ino, mut ev_invals) = meta.upsert_node_with_invals(
                    parent_ino,
                    name.to_string(),
                    child_rel,
                    NodeBacking::LocalScratchFile {
                        scratch_path: scr_path.clone(),
                        size: 0,
                        modified_ns: now_ns,
                    },
                );
                let rec = meta.get_mut(ino).ok_or(libc::EIO)?;
                rec.nlookup = rec.nlookup.saturating_add(1);
                rec.open_handles += 1;
                let snap = rec.clone();
                ev_invals.extend(meta.take_pending_eviction_invals());
                (ino, self.build_attr_for_record(&snap, 0), ev_invals)
            };
            if !ev_invals.is_empty() {
                self.push_kernel_entry_invalidations(ev_invals);
            }

            let fh = self.alloc_fh();
            self.file_handles.lock().await.insert(
                fh,
                OpenFileHandle::LocalScratch {
                    ino,
                    file: Arc::new(StdMutex::new(file)),
                    flushed: Arc::new(AtomicBool::new(false)),
                },
            );

            return Ok(FuseCreateOut {
                entry: self.make_positive_entry_out(attr),
                open: FuseOpenOut {
                    fh,
                    open_flags: 0,
                    backing_id: 0,
                },
            });
        }

        self.cancel_pending_new_flush(&child_rel);

        let (writer_handle, is_new_unlinked, backing) = if let Some(spec) = existing_rec
            .as_ref()
            .and_then(|r| r.remote_file_spec(self.root.id))
        {
            let w = self
                .hydration
                .open_writable_existing(&spec, truncate)
                .await
                .map_err(hydration_err_to_errno)?;
            (w, false, existing_rec.unwrap().backing)
        } else {
            let w = self
                .hydration
                .open_writable_new(
                    self.root.id,
                    &parent_box_id,
                    &child_rel,
                    truncate || existing_rec.is_none(),
                )
                .await
                .map_err(hydration_err_to_errno)?;
            (
                w,
                true,
                NodeBacking::LocalDirtyOnlyFile {
                    parent_box_id: parent_box_id.clone(),
                },
            )
        };
        self.refresh_overlay();

        let (ino, attr, ev_invals) = {
            let mut meta = self.meta.lock().await;
            let (ino, mut ev_invals) =
                meta.upsert_node_with_invals(parent_ino, name.to_string(), child_rel, backing);
            let rec = meta.get_mut(ino).ok_or(libc::EIO)?;
            rec.nlookup = rec.nlookup.saturating_add(1);
            rec.open_handles += 1;
            let snap = rec.clone();
            ev_invals.extend(meta.take_pending_eviction_invals());
            (ino, self.build_attr_for_record(&snap, 0), ev_invals)
        };
        if !ev_invals.is_empty() {
            self.push_kernel_entry_invalidations(ev_invals);
        }

        let fh = self.alloc_fh();
        self.file_handles.lock().await.insert(
            fh,
            OpenFileHandle::WritableStaging {
                ino,
                writer: Arc::new(Mutex::new(Some(writer_handle))),
                is_new_unlinked_box_id: is_new_unlinked,
            },
        );

        Ok(FuseCreateOut {
            entry: self.make_positive_entry_out(attr),
            open: FuseOpenOut {
                fh,
                open_flags: 0,
                backing_id: 0,
            },
        })
    }

    async fn read_cloud_spec_with_progress(
        &self,
        ino: u64,
        spec: RemoteFileSpec,
        offset: u64,
        want: usize,
        caller_pid: u32,
        mut req_cancel_rx: watch::Receiver<bool>,
    ) -> Result<Vec<u8>, i32> {
        let caller_comm = self.resolve_caller_comm(caller_pid);
        let live_spec = {
            let meta = self.meta.lock().await;
            meta.by_box_id
                .get(&spec.box_file_id)
                .and_then(|&f_ino| meta.get(f_ino))
                .and_then(|r| r.remote_file_spec(self.root.id))
                .unwrap_or(spec)
        };

        let already_hydrating = self
            .hydration_progress
            .has_open_session(&live_spec.box_file_id);
        let is_local_cache_hit = !already_hydrating
            && (self
                .overlay
                .get_file_overlay(&live_spec.box_file_id, &live_spec.rel_path)
                .0
                .is_some()
                || self
                    .hydration
                    .is_range_cached_locally(&live_spec, offset, want));

        let track_notify = !is_local_cache_hit
            && live_spec.size >= self.config.hydration_notify_threshold_bytes
            && !self
                .overlay
                .is_item_pinned(Some(&live_spec.box_file_id), &live_spec.rel_path);

        let mut file_cancel_rx = if track_notify {
            Some(self.begin_or_get_hydration_progress(&live_spec).await?)
        } else {
            None
        };

        struct ActiveHydrationReadScope<'a> {
            fs: &'a OnlineOnlyFs,
            box_file_id: Option<String>,
        }
        impl Drop for ActiveHydrationReadScope<'_> {
            fn drop(&mut self) {
                if let Some(ref bid) = self.box_file_id {
                    self.fs.hydration_progress.finish_read_scope(bid);
                }
            }
        }
        let _hyd_read_scope = ActiveHydrationReadScope {
            fs: self,
            box_file_id: track_notify.then(|| live_spec.box_file_id.clone()),
        };

        let min_elapsed = self.config.hydration_notify_min_elapsed;
        let mut buf = vec![0u8; want];
        let download_fut = async {
            let read_fut = self.hydration.read_at_for_caller(
                &live_spec,
                offset,
                &mut buf,
                caller_comm.as_deref(),
            );
            if track_notify && !min_elapsed.is_zero() {
                let slow_notice_fut = async {
                    tokio::time::sleep(min_elapsed).await;
                    self.maybe_emit_delayed_hydration_notice(&live_spec).await;
                    std::future::pending::<()>().await;
                };
                tokio::select! {
                    res = read_fut => res,
                    _ = slow_notice_fut => unreachable!(),
                }
            } else {
                read_fut.await
            }
        };

        let read_res = tokio::select! {
            _ = req_cancel_rx.changed() => {
                if *req_cancel_rx.borrow() {
                    // Single-request FUSE_INTERRUPT cancels ONLY this read call (`EINTR`),
                    // never aborting other open readers or emitting global cancel popups.
                    return Err(libc::EINTR);
                }
                self.hydration
                    .read_at_for_caller(&live_spec, offset, &mut buf, caller_comm.as_deref())
                    .await
            }
            _ = async {
                if let Some(ref mut rx) = file_cancel_rx {
                    if *rx.borrow_and_update() {
                        return;
                    }
                    let _ = rx.changed().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                return Err(libc::ECANCELED);
            }
            res = download_fut => res,
        };

        let n = match read_res {
            Ok(n) => n,
            Err(err) => {
                let is_etag_mismatch = matches!(
                    &err,
                    openboxsync_core::hydration::HydrationError::Io(io_err)
                        if io_err.kind() == std::io::ErrorKind::InvalidData
                );
                if is_etag_mismatch {
                    let mut invals = Vec::new();
                    {
                        let mut meta = self.meta.lock().await;
                        if let Some(rec) = meta.get(ino).cloned() {
                            let p_ino = rec.parent_ino;
                            invals.extend(meta.invalidate_folder_by_ino(p_ino));
                            if !rec.name.is_empty() {
                                invals.push((p_ino, rec.name));
                            }
                        }
                    }
                    self.push_kernel_entry_invalidations(invals);
                    self.push_kernel_inode_full_invalidation(ino);
                }
                return Err(hydration_err_to_errno(err));
            }
        };
        buf.truncate(n);

        if n > 0 {
            self.push_kernel_inode_attr_invalidation(ino);
            if track_notify {
                self.advance_hydration_progress(&live_spec, n as u64).await;
            }
        }
        Ok(buf)
    }

    async fn op_read(
        &self,
        fh: u64,
        offset: u64,
        size: u32,
        caller_pid: u32,
        req_cancel_rx: watch::Receiver<bool>,
    ) -> Result<Vec<u8>, i32> {
        let handle = {
            let guard = self.file_handles.lock().await;
            guard.get(&fh).cloned().ok_or(libc::EBADF)?
        };
        let want = size as usize;
        if want == 0 {
            return Ok(Vec::new());
        }

        match handle {
            OpenFileHandle::ReadOnlyVirtual { data } => {
                if offset >= data.len() as u64 {
                    return Ok(Vec::new());
                }
                let start = offset as usize;
                let end = (start + want).min(data.len());
                Ok(data[start..end].to_vec())
            }
            OpenFileHandle::LocalScratch { file, .. } => {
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
            OpenFileHandle::WritableStaging { ino, writer, .. } => {
                let mut guard = writer.lock().await;
                if guard.is_none() {
                    let reopened = self.reopen_writable_staging_for_ino(ino).await?;
                    *guard = Some(reopened);
                }
                let Some(ref w) = *guard else {
                    return Err(libc::EBADF);
                };
                let mut buf = vec![0u8; want];
                let n = w
                    .read_at(offset, &mut buf)
                    .map_err(hydration_err_to_errno)?;
                buf.truncate(n);
                Ok(buf)
            }
            OpenFileHandle::LazyReadWriteCloud {
                ino,
                spec,
                promoted_writer,
            } => {
                {
                    let guard = promoted_writer.lock().await;
                    if let Some(ref w) = *guard {
                        let mut buf = vec![0u8; want];
                        let n = w
                            .read_at(offset, &mut buf)
                            .map_err(hydration_err_to_errno)?;
                        buf.truncate(n);
                        return Ok(buf);
                    }
                }
                self.read_cloud_spec_with_progress(
                    ino,
                    spec,
                    offset,
                    want,
                    caller_pid,
                    req_cancel_rx,
                )
                .await
            }
            OpenFileHandle::ReadOnlyLocalDirty {
                ino,
                rel_path,
                staging_file,
            } => {
                let is_unlinked = {
                    let meta = self.meta.lock().await;
                    meta.get(ino).is_some_and(|r| r.unlinked)
                };
                if is_unlinked {
                    if let Some(ref stg_f) = staging_file {
                        return Self::read_std_file_slice(stg_f, offset, want);
                    }
                    return Ok(Vec::new());
                }
                let cur_rel = rel_path.read().unwrap_or_else(|e| e.into_inner()).clone();
                let mut buf = vec![0u8; want];
                match self
                    .hydration
                    .read_local_or_dirty_at(self.root.id, &cur_rel, offset, &mut buf)
                    .map_err(hydration_err_to_errno)?
                {
                    Some(n) => {
                        buf.truncate(n);
                        Ok(buf)
                    }
                    None => {
                        // Coalesced background flush uploaded the new file to Box and removed its
                        // dirty staging row while this reader handle was open: seamlessly fall back
                        // to the promoted `RemoteFile` inode instead of returning a false 0-byte EOF!
                        let promoted_spec = {
                            let meta = self.meta.lock().await;
                            meta.get(ino)
                                .or_else(|| {
                                    meta.by_rel_path.get(&cur_rel).and_then(|&i| meta.get(i))
                                })
                                .and_then(|r| r.remote_file_spec(self.root.id))
                        };
                        if let Some(spec) = promoted_spec {
                            self.read_cloud_spec_with_progress(
                                ino,
                                spec,
                                offset,
                                want,
                                caller_pid,
                                req_cancel_rx,
                            )
                            .await
                        } else if let Some(ref stg_f) = staging_file {
                            Self::read_std_file_slice(stg_f, offset, want)
                        } else {
                            Ok(Vec::new())
                        }
                    }
                }
            }
            OpenFileHandle::ReadOnlyCloud { ino, spec } => {
                self.read_cloud_spec_with_progress(
                    ino,
                    spec,
                    offset,
                    want,
                    caller_pid,
                    req_cancel_rx,
                )
                .await
            }
        }
    }

    async fn begin_or_get_hydration_progress(
        &self,
        spec: &RemoteFileSpec,
    ) -> Result<watch::Receiver<bool>, i32> {
        let (rx, event) = self
            .hydration_progress
            .begin_or_join_read(spec, self.config.hydration_notify_min_elapsed)
            .map_err(|_| libc::ECANCELED)?;
        if let Some(HydrationNoticeEvent::StartImmediate {
            file_name,
            total_bytes,
        }) = event
        {
            self.notifier.notify_spec(
                NotificationSpec::replaceable(
                    "hydration:active",
                    "Hydrating Online-Only File",
                    format!(
                        "Downloading '{file_name}' (0% of {} MiB)...",
                        (total_bytes / (1024 * 1024)).max(1)
                    ),
                    NotificationUrgency::Low,
                    true,
                    Some(HYDRATION_TRANSIENT_TIMEOUT_MS),
                )
                .with_hydration_progress(true),
            );
        }
        Ok(rx)
    }

    async fn maybe_emit_delayed_hydration_notice(&self, spec: &RemoteFileSpec) {
        let Some(HydrationNoticeEvent::StartDelayed {
            file_name,
            total_bytes,
            active_total,
        }) = self
            .hydration_progress
            .poll_delayed_notice(&spec.box_file_id, self.config.hydration_notify_min_elapsed)
        else {
            return;
        };

        let body = if active_total > 1 {
            format!("Opening {active_total} Online-Only files (including '{file_name}')...")
        } else {
            format!(
                "Downloading '{file_name}' ({} MiB)...",
                (total_bytes / (1024 * 1024)).max(1)
            )
        };
        self.notifier.notify_spec(
            NotificationSpec::replaceable(
                "hydration:active",
                "Opening Online-Only File",
                body,
                NotificationUrgency::Low,
                true,
                Some(HYDRATION_TRANSIENT_TIMEOUT_MS),
            )
            .with_hydration_progress(true)
            .with_dedup(
                format!("hyd:{}:{}", self.root.id, spec.box_file_id),
                HYDRATION_NOTIFY_PER_FILE_COOLDOWN,
            ),
        );
    }

    async fn advance_hydration_progress(&self, spec: &RemoteFileSpec, delta_bytes: u64) {
        match self.hydration_progress.advance_bytes(
            &spec.box_file_id,
            delta_bytes,
            self.config.hydration_notify_min_elapsed,
        ) {
            Some(HydrationNoticeEvent::Half {
                file_name,
                immediate_legacy,
            }) => {
                self.notifier.notify_spec(
                    NotificationSpec::replaceable(
                        "hydration:active",
                        if immediate_legacy {
                            "Hydrating Online-Only File"
                        } else {
                            "Opening Online-Only File"
                        },
                        format!("Downloading '{file_name}' (50%)..."),
                        NotificationUrgency::Low,
                        true,
                        Some(HYDRATION_TRANSIENT_TIMEOUT_MS),
                    )
                    .with_hydration_progress(true),
                );
            }
            Some(HydrationNoticeEvent::Done { file_name }) => {
                self.notifier.notify_spec(
                    NotificationSpec::replaceable(
                        "hydration:active",
                        "Online-Only File Ready",
                        format!("Finished streaming '{file_name}'."),
                        NotificationUrgency::Low,
                        true,
                        Some(HYDRATION_TRANSIENT_TIMEOUT_MS),
                    )
                    .with_hydration_progress(true),
                );
            }
            _ => {}
        }
    }

    async fn reopen_writable_staging_for_ino(
        &self,
        ino: u64,
    ) -> Result<WritableStagingHandle, i32> {
        let rec = {
            let meta = self.meta.lock().await;
            meta.get(ino).cloned().ok_or(libc::EBADF)?
        };
        let res = match &rec.backing {
            NodeBacking::LocalDirtyOnlyFile { parent_box_id } => {
                self.cancel_pending_new_flush(&rec.rel_path);
                self.hydration
                    .open_writable_new(self.root.id, parent_box_id, &rec.rel_path, false)
                    .await
                    .map_err(hydration_err_to_errno)
            }
            NodeBacking::RemoteFile { .. } => {
                let spec = rec.remote_file_spec(self.root.id).ok_or(libc::EBADF)?;
                self.hydration
                    .open_writable_existing(&spec, false)
                    .await
                    .map_err(hydration_err_to_errno)
            }
            _ => Err(libc::EBADF),
        };
        if res.is_ok() {
            self.refresh_overlay();
        }
        res
    }

    async fn op_write(&self, fh: u64, offset: u64, data: &[u8]) -> Result<FuseWriteOut, i32> {
        let handle = {
            let guard = self.file_handles.lock().await;
            guard.get(&fh).cloned().ok_or(libc::EBADF)?
        };

        match handle {
            OpenFileHandle::WritableStaging { ino, writer, .. } => {
                let mut guard = writer.lock().await;
                if guard.is_none() {
                    let reopened = self.reopen_writable_staging_for_ino(ino).await?;
                    *guard = Some(reopened);
                }
                let Some(ref w) = *guard else {
                    return Err(libc::EBADF);
                };
                let written = w.write_at(offset, data).map_err(hydration_err_to_errno)?;
                let _ = self.meta.lock().await.get_mut(ino);
                Ok(FuseWriteOut {
                    size: written as u32,
                    padding: 0,
                })
            }
            OpenFileHandle::LazyReadWriteCloud {
                ino,
                spec,
                promoted_writer,
            } => {
                let mut guard = promoted_writer.lock().await;
                if guard.is_none() {
                    let live_spec = {
                        let meta = self.meta.lock().await;
                        meta.get(ino)
                            .and_then(|r| r.remote_file_spec(self.root.id))
                            .unwrap_or(spec)
                    };
                    let opened = self
                        .hydration
                        .open_writable_existing(&live_spec, false)
                        .await
                        .map_err(hydration_err_to_errno)?;
                    self.refresh_overlay();
                    *guard = Some(opened);
                }
                let Some(ref w) = *guard else {
                    return Err(libc::EBADF);
                };
                let written = w.write_at(offset, data).map_err(hydration_err_to_errno)?;
                let _ = self.meta.lock().await.get_mut(ino);
                Ok(FuseWriteOut {
                    size: written as u32,
                    padding: 0,
                })
            }
            OpenFileHandle::LocalScratch { ino, file, flushed } => {
                flushed.store(false, Ordering::SeqCst);
                let new_len = {
                    let mut f = file.lock().unwrap_or_else(|e| e.into_inner());
                    f.seek(SeekFrom::Start(offset)).map_err(io_err_to_errno)?;
                    f.write_all(data).map_err(io_err_to_errno)?;
                    f.metadata()
                        .map(|m| m.len())
                        .unwrap_or(offset + data.len() as u64)
                };
                let mut meta = self.meta.lock().await;
                if let Some(rec) = meta.get_mut(ino) {
                    if let NodeBacking::LocalScratchFile {
                        ref mut size,
                        ref mut modified_ns,
                        ..
                    } = rec.backing
                    {
                        *size = new_len;
                        *modified_ns = current_unix_ns();
                    }
                }
                Ok(FuseWriteOut {
                    size: data.len() as u32,
                    padding: 0,
                })
            }
            _ => Err(libc::EBADF),
        }
    }

    async fn op_setattr(
        self: &Arc<Self>,
        ino: u64,
        setattr: &FuseSetattrIn,
    ) -> Result<FuseAttrOut, i32> {
        if ino == VIRTUAL_NOINDEX_INO || ino == VIRTUAL_ROOT_MARKER_INO {
            return Err(libc::EACCES);
        }

        if (setattr.valid & FATTR_SIZE) != 0 {
            let new_size = setattr.size;
            let mut handled_via_fh = false;

            if (setattr.valid & FATTR_FH) != 0 {
                let fh_opt = self.file_handles.lock().await.get(&setattr.fh).cloned();
                match fh_opt {
                    Some(OpenFileHandle::WritableStaging {
                        ino: h_ino, writer, ..
                    }) => {
                        let mut guard = writer.lock().await;
                        if guard.is_none() {
                            if let Ok(reopened) = self.reopen_writable_staging_for_ino(h_ino).await
                            {
                                *guard = Some(reopened);
                            }
                        }
                        if let Some(ref w) = *guard {
                            w.set_len(new_size).map_err(hydration_err_to_errno)?;
                            handled_via_fh = true;
                        }
                    }
                    Some(OpenFileHandle::LazyReadWriteCloud {
                        ino: h_ino,
                        spec,
                        promoted_writer,
                    }) => {
                        let mut guard = promoted_writer.lock().await;
                        if guard.is_none() {
                            let live_spec = {
                                let meta = self.meta.lock().await;
                                meta.get(h_ino)
                                    .and_then(|r| r.remote_file_spec(self.root.id))
                                    .unwrap_or(spec)
                            };
                            let opened = self
                                .hydration
                                .open_writable_existing(&live_spec, new_size == 0)
                                .await
                                .map_err(hydration_err_to_errno)?;
                            self.refresh_overlay();
                            *guard = Some(opened);
                        }
                        if let Some(ref w) = *guard {
                            w.set_len(new_size).map_err(hydration_err_to_errno)?;
                            handled_via_fh = true;
                        }
                    }
                    Some(OpenFileHandle::LocalScratch { file, flushed, .. }) => {
                        flushed.store(false, Ordering::SeqCst);
                        let f = file.lock().unwrap_or_else(|e| e.into_inner());
                        f.set_len(new_size).map_err(io_err_to_errno)?;
                        handled_via_fh = true;
                    }
                    _ => {}
                }
            }

            if !handled_via_fh {
                let rec = {
                    let meta = self.meta.lock().await;
                    meta.get(ino).cloned().ok_or(libc::ENOENT)?
                };
                match &rec.backing {
                    NodeBacking::LocalScratchFile { scratch_path, .. } => {
                        let f = OpenOptions::new()
                            .write(true)
                            .open(scratch_path)
                            .map_err(io_err_to_errno)?;
                        f.set_len(new_size).map_err(io_err_to_errno)?;
                    }
                    NodeBacking::LocalDirtyOnlyFile { parent_box_id } => {
                        let w = self
                            .hydration
                            .open_writable_new(
                                self.root.id,
                                parent_box_id,
                                &rec.rel_path,
                                new_size == 0,
                            )
                            .await
                            .map_err(hydration_err_to_errno)?;
                        if new_size > 0 {
                            w.set_len(new_size).map_err(hydration_err_to_errno)?;
                        }
                        let _ = w.sync_and_close().map_err(hydration_err_to_errno)?;
                        self.refresh_overlay();
                    }
                    NodeBacking::RemoteFile { .. } => {
                        let spec = rec.remote_file_spec(self.root.id).ok_or(libc::ENOENT)?;
                        let w = self
                            .hydration
                            .open_writable_existing(&spec, new_size == 0)
                            .await
                            .map_err(hydration_err_to_errno)?;
                        if new_size > 0 {
                            w.set_len(new_size).map_err(hydration_err_to_errno)?;
                        }
                        let _ = w.sync_and_close().map_err(hydration_err_to_errno)?;
                        self.refresh_overlay();
                        let _ = self
                            .run_flush_with_fast_budget(&rec.rel_path, FAST_INLINE_FLUSH_BUDGET)
                            .await;
                    }
                    _ => return Err(libc::EISDIR),
                }
            }
        }

        if (setattr.valid & (FATTR_MTIME | FATTR_MTIME_NOW)) != 0 {
            let target_time = if (setattr.valid & FATTR_MTIME_NOW) != 0 {
                SystemTime::now()
            } else {
                UNIX_EPOCH + Duration::new(setattr.mtime, setattr.mtimensec)
            };
            let target_ns = target_time
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as i64)
                .unwrap_or(0);
            let rec = {
                let mut meta = self.meta.lock().await;
                if let Some(r) = meta.get_mut(ino) {
                    if let NodeBacking::LocalScratchFile {
                        ref mut modified_ns,
                        ..
                    } = r.backing
                    {
                        *modified_ns = target_ns;
                    }
                }
                meta.get(ino).cloned().ok_or(libc::ENOENT)?
            };
            if let NodeBacking::LocalScratchFile {
                ref scratch_path, ..
            } = rec.backing
            {
                if let Ok(f) = OpenOptions::new().write(true).open(scratch_path) {
                    let _ = f.set_modified(target_time);
                }
            } else if let Some(dirty) = self.overlay.get_dirty_by_rel(&rec.rel_path) {
                if let Ok(f) = OpenOptions::new().write(true).open(&dirty.staging_path) {
                    let _ = f.set_modified(target_time);
                }
                let disk_meta = fs::metadata(&dirty.staging_path).ok();
                let new_len = disk_meta
                    .as_ref()
                    .map(|m| m.len())
                    .unwrap_or(dirty.size.max(0) as u64);
                let new_ns = disk_meta
                    .as_ref()
                    .and_then(metadata_mtime_ns)
                    .unwrap_or(target_ns);
                let mtime_rfc = format_mtime_ns_rfc3339(new_ns);
                let _ = self.store.update_dirty_staging_metadata(
                    dirty.id,
                    new_len,
                    new_ns,
                    mtime_rfc.as_deref(),
                    dirty.dirty_state,
                );
                self.refresh_overlay();
            }
        }

        self.op_getattr(ino).await
    }

    async fn op_fsync(&self, fh: u64) -> Result<(), i32> {
        let handle = {
            let guard = self.file_handles.lock().await;
            guard.get(&fh).cloned().ok_or(libc::EBADF)?
        };
        match handle {
            OpenFileHandle::WritableStaging { writer, .. } => {
                let guard = writer.lock().await;
                if let Some(ref w) = *guard {
                    w.sync_data().map_err(hydration_err_to_errno)?;
                }
            }
            OpenFileHandle::LazyReadWriteCloud {
                promoted_writer, ..
            } => {
                let guard = promoted_writer.lock().await;
                if let Some(ref w) = *guard {
                    w.sync_data().map_err(hydration_err_to_errno)?;
                }
            }
            OpenFileHandle::LocalScratch { file, .. } => {
                let f = file.lock().unwrap_or_else(|e| e.into_inner());
                f.sync_all().map_err(io_err_to_errno)?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Spawns `flush_and_sync_inode_metadata` onto `background_flushes` so slow multi-second Box
    /// uploads never freeze desktop editors on `close()` / `rename()`, while awaiting up to
    /// `fast_budget` (`250 ms`) so fast small saves complete deterministically before returning.
    async fn run_flush_with_fast_budget(
        self: &Arc<Self>,
        rel_path: &str,
        fast_budget: Duration,
    ) -> Option<bool> {
        let norm = normalize_rel(rel_path);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<bool>();
        let fs_clone = Arc::clone(self);
        let mut shutdown = self.shutdown_rx.clone();
        let handle = tokio::spawn(async move {
            if *shutdown.borrow() {
                let _ = done_tx.send(false);
                return;
            }
            tokio::select! {
                biased;
                _ = shutdown.wait_for(|v| *v) => {
                    let _ = done_tx.send(false);
                }
                uploaded = fs_clone.flush_and_sync_inode_metadata(&norm) => {
                    let _ = done_tx.send(uploaded);
                }
            }
        });
        self.register_background_flush(handle);
        tokio::time::timeout(fast_budget, done_rx)
            .await
            .ok()
            .and_then(Result::ok)
    }

    async fn op_flush(self: &Arc<Self>, fh: u64) -> Result<(), i32> {
        let handle = {
            let guard = self.file_handles.lock().await;
            guard.get(&fh).cloned().ok_or(libc::EBADF)?
        };

        match handle {
            OpenFileHandle::WritableStaging {
                ino,
                writer,
                is_new_unlinked_box_id,
            } => {
                // `FUSE_FLUSH` fires synchronously on every `close(fd)` (whereas Linux VFS queues
                // `FUSE_RELEASE` asynchronously after `close(fd)` returns):
                // - When `open_cnt > 1` or `is_unlinked`, only `sync_data()` locally.
                // - On the final descriptor (`open_cnt <= 1`), seal the staging writer synchronously
                //   before `close(fd)` returns so an immediate `rename(tmp, target)` never races an
                //   in-flight `FUSE_RELEASE`: newly-created temp files enter the `120 ms` atomic
                //   rename coalescer, while existing files flush up to `FAST_INLINE_FLUSH_BUDGET`.
                let (open_cnt, is_unlinked) = {
                    let meta = self.meta.lock().await;
                    meta.get(ino)
                        .map(|r| (r.open_handles, r.unlinked))
                        .unwrap_or((0, true))
                };
                if open_cnt > 1 || is_unlinked {
                    let guard = writer.lock().await;
                    if let Some(ref w) = *guard {
                        w.sync_data().map_err(hydration_err_to_errno)?;
                    }
                } else {
                    let closed_rel = {
                        let mut guard = writer.lock().await;
                        if let Some(w) = guard.take() {
                            Some(w.sync_and_close().map_err(hydration_err_to_errno)?.rel_path)
                        } else {
                            None
                        }
                    };
                    if let Some(rel) = closed_rel {
                        self.refresh_overlay();
                        if is_new_unlinked_box_id {
                            self.schedule_coalesced_new_file_flush(rel);
                        } else {
                            let _ = self
                                .run_flush_with_fast_budget(&rel, FAST_INLINE_FLUSH_BUDGET)
                                .await;
                        }
                    }
                }
            }
            OpenFileHandle::LazyReadWriteCloud {
                ino,
                promoted_writer,
                ..
            } => {
                let (open_cnt, is_unlinked) = {
                    let meta = self.meta.lock().await;
                    meta.get(ino)
                        .map(|r| (r.open_handles, r.unlinked))
                        .unwrap_or((0, true))
                };
                if open_cnt > 1 || is_unlinked {
                    let guard = promoted_writer.lock().await;
                    if let Some(ref w) = *guard {
                        w.sync_data().map_err(hydration_err_to_errno)?;
                    }
                } else {
                    let closed_rel = {
                        let mut guard = promoted_writer.lock().await;
                        if let Some(w) = guard.take() {
                            Some(w.sync_and_close().map_err(hydration_err_to_errno)?.rel_path)
                        } else {
                            None
                        }
                    };
                    if let Some(rel) = closed_rel {
                        self.refresh_overlay();
                        let _ = self
                            .run_flush_with_fast_budget(&rel, FAST_INLINE_FLUSH_BUDGET)
                            .await;
                    }
                }
            }
            OpenFileHandle::LocalScratch { file, flushed, .. } => {
                let f = file.lock().unwrap_or_else(|e| e.into_inner());
                let _ = f.sync_data();
                flushed.store(true, Ordering::SeqCst);
            }
            _ => {}
        }
        Ok(())
    }

    async fn finalize_closed_inode_if_unlinked(&self, ino: u64) -> usize {
        let (remaining_open, cleanup_action) = {
            let mut meta = self.meta.lock().await;
            let Some(rec) = meta.get_mut(ino) else {
                return 0;
            };
            rec.open_handles = rec.open_handles.saturating_sub(1);
            let remaining = rec.open_handles;
            if remaining > 0 || !rec.unlinked {
                return remaining;
            }
            let backing = rec.backing.clone();
            let rel = rec.rel_path.clone();
            let nlookup = rec.nlookup;
            meta.clear_unlinked_ino_rel(ino, &rel);
            let rel_recreated = meta.by_rel_path.get(&rel).is_some_and(|&cur| cur != ino);
            let box_id_rebound = match &backing {
                NodeBacking::RemoteFile { box_id, .. } => {
                    meta.by_box_id.get(box_id).is_some_and(|&cur| cur != ino)
                }
                _ => false,
            };
            if nlookup == 0 {
                meta.remove_inode_completely(ino);
            }
            (
                remaining,
                Some((backing, rel, rel_recreated, box_id_rebound)),
            )
        };

        if let Some((backing, rel, rel_recreated, box_id_rebound)) = cleanup_action {
            match backing {
                NodeBacking::LocalScratchFile { scratch_path, .. } => {
                    let _ = fs::remove_file(scratch_path);
                }
                NodeBacking::LocalDirtyOnlyFile { .. } if !rel_recreated => {
                    let _ = self
                        .hydration
                        .discard_dirty_staging(self.root.id, &rel, None)
                        .await;
                    self.refresh_overlay();
                }
                NodeBacking::RemoteFile { box_id, .. } if !rel_recreated && !box_id_rebound => {
                    let _ = self
                        .hydration
                        .discard_dirty_staging(self.root.id, &rel, Some(&box_id))
                        .await;
                    self.hydration
                        .invalidate_file_blocks_except_etag(&box_id, None);
                    self.refresh_overlay();
                }
                _ => {}
            }
        }
        remaining_open
    }

    async fn op_release(self: &Arc<Self>, fh: u64) -> Result<(), i32> {
        let Some(handle) = self.file_handles.lock().await.remove(&fh) else {
            return Ok(());
        };

        match handle {
            OpenFileHandle::ReadOnlyVirtual { .. } => {}
            OpenFileHandle::ReadOnlyCloud { ino, spec } => {
                self.hydration
                    .unregister_open_cloud_reader(&spec.box_file_id);
                let remaining_open = self.finalize_closed_inode_if_unlinked(ino).await;
                if remaining_open == 0 {
                    self.hydration_progress.remove(&spec.box_file_id);
                }
            }
            OpenFileHandle::LazyReadWriteCloud {
                ino,
                spec,
                promoted_writer,
            } => {
                self.hydration
                    .unregister_open_cloud_reader(&spec.box_file_id);
                let is_unlinked = {
                    let meta = self.meta.lock().await;
                    meta.get(ino).is_some_and(|r| r.unlinked)
                };
                let closed_rel = {
                    let mut guard = promoted_writer.lock().await;
                    if let Some(w) = guard.take() {
                        if is_unlinked {
                            w.close_discarded();
                            None
                        } else {
                            match w.sync_and_close() {
                                Ok(dirty) => Some(dirty.rel_path),
                                Err(err) => {
                                    tracing::warn!(error = %err, "failed closing promoted writable staging handle");
                                    None
                                }
                            }
                        }
                    } else {
                        None
                    }
                };
                let remaining_open = self.finalize_closed_inode_if_unlinked(ino).await;
                if remaining_open == 0 {
                    self.hydration_progress.remove(&spec.box_file_id);
                }
                if let Some(rel) = closed_rel {
                    if !is_unlinked {
                        self.refresh_overlay();
                        let _ = self
                            .run_flush_with_fast_budget(&rel, FAST_INLINE_FLUSH_BUDGET)
                            .await;
                    }
                }
            }
            OpenFileHandle::ReadOnlyLocalDirty { ino, .. }
            | OpenFileHandle::LocalScratch { ino, .. } => {
                let _ = self.finalize_closed_inode_if_unlinked(ino).await;
            }
            OpenFileHandle::WritableStaging {
                ino,
                writer,
                is_new_unlinked_box_id,
            } => {
                let is_unlinked = {
                    let meta = self.meta.lock().await;
                    meta.get(ino).is_some_and(|r| r.unlinked)
                };
                let closed_rel = {
                    let mut guard = writer.lock().await;
                    if let Some(w) = guard.take() {
                        if is_unlinked {
                            w.close_discarded();
                            None
                        } else {
                            match w.sync_and_close() {
                                Ok(dirty) => Some(dirty.rel_path),
                                Err(err) => {
                                    tracing::warn!(error = %err, "failed closing writable staging handle");
                                    None
                                }
                            }
                        }
                    } else {
                        None
                    }
                };
                let _ = self.finalize_closed_inode_if_unlinked(ino).await;
                if let Some(rel) = closed_rel {
                    if !is_unlinked {
                        self.refresh_overlay();
                        if is_new_unlinked_box_id {
                            self.schedule_coalesced_new_file_flush(rel);
                        } else {
                            let _ = self
                                .run_flush_with_fast_budget(&rel, FAST_INLINE_FLUSH_BUDGET)
                                .await;
                        }
                    }
                }
            }
        }

        Ok(())
    }

    fn cancel_pending_new_flush(&self, rel_path: &str) {
        let norm = normalize_rel(rel_path);
        let mut map = self
            .pending_new_flushes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.remove(&norm);
    }

    fn schedule_coalesced_new_file_flush(self: &Arc<Self>, rel_path: String) {
        let norm = normalize_rel(&rel_path);
        let seq = self.flush_seq.fetch_add(1, Ordering::Relaxed);
        {
            let mut map = self
                .pending_new_flushes
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.insert(norm.clone(), seq);
        }
        let delay = self.config.new_file_flush_coalesce;
        let fs_clone = Arc::clone(self);
        let mut shutdown = self.shutdown_rx.clone();
        let handle = tokio::spawn(async move {
            if *shutdown.borrow() {
                return;
            }
            if !delay.is_zero() {
                tokio::select! {
                    biased;
                    _ = shutdown.wait_for(|v| *v) => return,
                    _ = tokio::time::sleep(delay) => {}
                }
            }
            let still_current = {
                let mut map = fs_clone
                    .pending_new_flushes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if map.get(&norm) == Some(&seq) {
                    map.remove(&norm);
                    true
                } else {
                    false
                }
            };
            if still_current && !*shutdown.borrow() {
                tokio::select! {
                    biased;
                    _ = shutdown.wait_for(|v| *v) => {}
                    _ = fs_clone.flush_and_sync_inode_metadata(&norm) => {}
                }
            }
        });
        self.register_background_flush(handle);
    }

    fn rewrite_pending_new_flushes_prefix(&self, old_prefix: &str, new_prefix: &str) {
        let old_norm = normalize_rel(old_prefix);
        let new_norm = normalize_rel(new_prefix);
        if old_norm.is_empty() || old_norm == new_norm {
            return;
        }
        let old_slash = format!("{old_norm}/");
        let mut map = self
            .pending_new_flushes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let updates: Vec<(String, String, u64)> = map
            .iter()
            .filter_map(|(rel, &seq)| {
                let updated = if rel == &old_norm {
                    new_norm.clone()
                } else {
                    let tail = rel.strip_prefix(&old_slash)?;
                    if new_norm.is_empty() {
                        tail.to_string()
                    } else {
                        format!("{new_norm}/{tail}")
                    }
                };
                Some((rel.clone(), updated, seq))
            })
            .collect();
        for (old_k, _, _) in &updates {
            map.remove(old_k);
        }
        for (_, new_k, seq) in updates {
            if !new_k.is_empty() {
                map.insert(new_k, seq);
            }
        }
    }

    pub(crate) async fn flush_and_sync_inode_metadata(&self, rel_path: &str) -> bool {
        let norm_rel = normalize_rel(rel_path);
        let res = self
            .hydration
            .flush_dirty_file(self.root.id, &norm_rel)
            .await;
        self.refresh_overlay();
        match res {
            Ok(DirtyFlushOutcome::Uploaded { entry, .. }) => {
                self.update_inode_from_uploaded_entry(&norm_rel, &entry)
                    .await;
                true
            }
            Ok(DirtyFlushOutcome::ReadOnlyPreserved {
                preserved_rel_path,
                remote_entry,
                ..
            }) => {
                let mut inval_dir_ino = None;
                let mut inval_file_ino = None;
                let mut entry_invals = Vec::new();
                {
                    let mut meta = self.meta.lock().await;
                    if let Some(ref rem) = remote_entry {
                        if let Some(&ino) = meta.by_box_id.get(&rem.id) {
                            inval_file_ino = Some(ino);
                            let parent_ino =
                                meta.get(ino).map(|r| r.parent_ino).unwrap_or(FUSE_ROOT_ID);
                            let p_box = rem
                                .parent
                                .as_ref()
                                .map(|p| p.id.clone())
                                .unwrap_or_else(|| self.root.box_folder_id.clone());
                            let mod_ns = rem
                                .effective_modified_at()
                                .and_then(parse_rfc3339_to_system_time)
                                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                                .map(|d| d.as_nanos() as i64)
                                .unwrap_or_else(current_unix_ns);
                            entry_invals.push((parent_ino, rem.name.clone()));
                            let (_, ev_invals) = meta.upsert_node_with_invals(
                                parent_ino,
                                rem.name.clone(),
                                norm_rel.clone(),
                                NodeBacking::RemoteFile {
                                    box_id: rem.id.clone(),
                                    parent_box_id: p_box,
                                    size: rem.size.unwrap_or(0),
                                    sha1: rem.sha1.clone(),
                                    etag: rem.etag.clone(),
                                    content_modified_at: rem
                                        .effective_modified_at()
                                        .map(str::to_string),
                                    modified_ns: mod_ns,
                                },
                            );
                            entry_invals.extend(ev_invals);
                        }
                    }
                    let (parent_rel, ro_name) = split_parent_and_name(&preserved_rel_path);
                    if let Some(&p_ino) = meta.by_rel_path.get(parent_rel) {
                        inval_dir_ino = Some(p_ino);
                        entry_invals.push((p_ino, ro_name.to_string()));
                        let p_box = match meta.get(p_ino).map(|r| &r.backing) {
                            Some(NodeBacking::RemoteFolder { box_id, .. }) => box_id.clone(),
                            _ => self.root.box_folder_id.clone(),
                        };
                        let (_, ev_invals) = meta.upsert_node_with_invals(
                            p_ino,
                            ro_name.to_string(),
                            preserved_rel_path.clone(),
                            NodeBacking::LocalDirtyOnlyFile {
                                parent_box_id: p_box,
                            },
                        );
                        entry_invals.extend(ev_invals);
                    }
                }
                self.push_kernel_entry_invalidations(entry_invals);
                if let Some(f_ino) = inval_file_ino {
                    self.push_kernel_inode_full_invalidation(f_ino);
                }
                if let Some(d_ino) = inval_dir_ino {
                    self.push_kernel_inode_full_invalidation(d_ino);
                }
                self.notifier.notify_dedup(
                    &format!("ro:{}:{norm_rel}", self.root.id),
                    FAILED_SAVE_NOTIFY_COOLDOWN,
                    "Saved Local Copy (Read-Only Box Folder)",
                    &format!(
                        "'{}' is read-only on Box; preserved your edits locally as '{}'.",
                        norm_rel, preserved_rel_path
                    ),
                    NotificationUrgency::Normal,
                );
                false
            }
            Ok(DirtyFlushOutcome::Conflict {
                conflicted_copy_entry,
                message,
            }) => {
                let mut neg_invals = Vec::new();
                let mut inval_dir_ino = None;
                {
                    let mut meta = self.meta.lock().await;
                    let (parent_rel, _) = split_parent_and_name(&norm_rel);
                    if let Some(&p_ino) = meta.by_rel_path.get(parent_rel) {
                        inval_dir_ino = Some(p_ino);
                        neg_invals = meta.invalidate_folder_by_ino(p_ino);
                        if let Some(conf) = conflicted_copy_entry {
                            let conf_rel = join_rel(parent_rel, &conf.name);
                            let p_box = conf
                                .parent
                                .as_ref()
                                .map(|p| p.id.clone())
                                .unwrap_or_else(|| self.root.box_folder_id.clone());
                            let (_, ev_invals) = meta.upsert_node_with_invals(
                                p_ino,
                                conf.name.clone(),
                                conf_rel,
                                NodeBacking::RemoteFile {
                                    box_id: conf.id.clone(),
                                    parent_box_id: p_box,
                                    size: conf.size.unwrap_or(0),
                                    sha1: conf.sha1.clone(),
                                    etag: conf.etag.clone(),
                                    content_modified_at: conf
                                        .effective_modified_at()
                                        .map(str::to_string),
                                    modified_ns: current_unix_ns(),
                                },
                            );
                            neg_invals.extend(ev_invals);
                        }
                    }
                }
                self.push_kernel_entry_invalidations(neg_invals);
                if let Some(d_ino) = inval_dir_ino {
                    self.push_kernel_inode_full_invalidation(d_ino);
                }
                self.notifier.notify_dedup(
                    &format!("conflict:{}:{norm_rel}", self.root.id),
                    FAILED_SAVE_NOTIFY_COOLDOWN,
                    "File Conflict Preserved",
                    &message,
                    NotificationUrgency::Normal,
                );
                false
            }
            Ok(DirtyFlushOutcome::Rejected { message, .. }) => {
                self.notifier.notify_dedup(
                    &format!("reject:{}:{norm_rel}", self.root.id),
                    FAILED_SAVE_NOTIFY_COOLDOWN,
                    "Could Not Upload Online-Only Edit",
                    &message,
                    NotificationUrgency::Normal,
                );
                false
            }
            Ok(DirtyFlushOutcome::SkippedOpenHandle) => false,
            Err(err) => {
                tracing::debug!(
                    rel_path = %norm_rel,
                    error = %err,
                    "deferred OnlineOnly dirty upload (staged copy stays locked on disk)"
                );
                false
            }
        }
    }

    async fn update_inode_from_uploaded_entry(&self, norm_rel: &str, entry: &BoxEntry) {
        let mut target_ino_opt = None;
        let mut neg_invals = Vec::new();
        {
            let mut meta = self.meta.lock().await;
            let mod_ns = entry
                .effective_modified_at()
                .and_then(parse_rfc3339_to_system_time)
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos() as i64)
                .unwrap_or_else(current_unix_ns);

            if let Some(&existing_ino) = meta.by_box_id.get(&entry.id) {
                if let Some(existing_rec) = meta.get(existing_ino).cloned() {
                    if !existing_rec.unlinked {
                        let parent_box_id = entry
                            .parent
                            .as_ref()
                            .map(|p| p.id.clone())
                            .filter(|s| !s.is_empty())
                            .or_else(|| {
                                match meta.get(existing_rec.parent_ino).map(|r| &r.backing) {
                                    Some(NodeBacking::RemoteFolder { box_id, .. }) => {
                                        Some(box_id.clone())
                                    }
                                    _ => None,
                                }
                            })
                            .unwrap_or_else(|| self.root.box_folder_id.clone());
                        let (ino, ev_invals) = meta.upsert_node_with_invals(
                            existing_rec.parent_ino,
                            existing_rec.name,
                            existing_rec.rel_path,
                            NodeBacking::RemoteFile {
                                box_id: entry.id.clone(),
                                parent_box_id,
                                size: entry.size.unwrap_or(0),
                                sha1: entry.sha1.clone(),
                                etag: entry.etag.clone(),
                                content_modified_at: entry
                                    .effective_modified_at()
                                    .map(str::to_string),
                                modified_ns: mod_ns,
                            },
                        );
                        neg_invals.extend(ev_invals);
                        target_ino_opt = Some(ino);
                    }
                }
            }

            if target_ino_opt.is_none() {
                let (parent_rel, base_name) = split_parent_and_name(norm_rel);
                let entry_parent_id = entry
                    .parent
                    .as_ref()
                    .map(|p| p.id.as_str())
                    .filter(|s| !s.is_empty());

                let parent_ino_opt = entry_parent_id
                    .and_then(|pid| meta.by_box_id.get(pid).copied())
                    .or_else(|| {
                        if parent_rel.is_empty() {
                            Some(FUSE_ROOT_ID)
                        } else {
                            meta.by_rel_path.get(parent_rel).copied()
                        }
                    });

                let Some(parent_ino) = parent_ino_opt else {
                    neg_invals = meta.invalidate_all_dirs();
                    drop(meta);
                    self.push_kernel_entry_invalidations(neg_invals);
                    return;
                };

                let live_parent_rel = meta
                    .get(parent_ino)
                    .map(|r| r.rel_path.clone())
                    .unwrap_or_default();
                let parent_box_id = entry_parent_id
                    .map(str::to_string)
                    .or_else(|| match meta.get(parent_ino).map(|r| &r.backing) {
                        Some(NodeBacking::RemoteFolder { box_id, .. }) => Some(box_id.clone()),
                        _ => None,
                    })
                    .unwrap_or_else(|| self.root.box_folder_id.clone());

                let child_name = if entry.name.is_empty() {
                    base_name.to_string()
                } else {
                    entry.name.clone()
                };
                let effective_rel = join_rel(&live_parent_rel, &child_name);

                if !meta.by_rel_path.contains_key(&effective_rel) {
                    neg_invals.extend(meta.invalidate_folder_by_ino(parent_ino));
                } else {
                    let (ino, ev_invals) = meta.upsert_node_with_invals(
                        parent_ino,
                        child_name,
                        effective_rel,
                        NodeBacking::RemoteFile {
                            box_id: entry.id.clone(),
                            parent_box_id,
                            size: entry.size.unwrap_or(0),
                            sha1: entry.sha1.clone(),
                            etag: entry.etag.clone(),
                            content_modified_at: entry.effective_modified_at().map(str::to_string),
                            modified_ns: mod_ns,
                        },
                    );
                    neg_invals.extend(ev_invals);
                    target_ino_opt = Some(ino);
                }
            }
        }

        if !neg_invals.is_empty() {
            self.push_kernel_entry_invalidations(neg_invals);
        }
        if let Some(ino) = target_ino_opt {
            self.push_kernel_inode_attr_invalidation(ino);
        }
    }

    async fn op_mkdir(self: &Arc<Self>, parent_ino: u64, name: &str) -> Result<FuseEntryOut, i32> {
        if name.is_empty() || name.contains('/') {
            return Err(libc::EINVAL);
        }
        if parent_ino == FUSE_ROOT_ID
            && (name == VIRTUAL_NOINDEX_FILENAME
                || name == ROOT_MARKER_FILENAME
                || name == LEGACY_ROOT_MARKER_FILENAME)
        {
            return Err(libc::EACCES);
        }

        let _ = self.ensure_folder_loaded(parent_ino).await?;
        let (parent_rel, parent_box_id) = {
            let meta = self.meta.lock().await;
            let parent = meta.get(parent_ino).ok_or(libc::ENOENT)?;
            if !parent.is_dir() {
                return Err(libc::ENOTDIR);
            }
            let child_rel = join_rel(&parent.rel_path, name);
            if meta.by_rel_path.contains_key(&child_rel) {
                return Err(libc::EEXIST);
            }
            let p_box = match &parent.backing {
                NodeBacking::RemoteFolder { box_id, .. } => box_id.clone(),
                NodeBacking::LocalScratchFolder { .. } => String::new(),
                _ => return Err(libc::ENOTDIR),
            };
            (parent.rel_path.clone(), p_box)
        };

        let child_rel = join_rel(&parent_rel, name);
        let ignore = self.current_ignore_filter();
        if parent_box_id.is_empty() || ignore.should_ignore_local(&child_rel, true) {
            let (snap, ev_invals) = {
                let mut meta = self.meta.lock().await;
                let (ino, mut ev_invals) = meta.upsert_node_with_invals(
                    parent_ino,
                    name.to_string(),
                    child_rel,
                    NodeBacking::LocalScratchFolder {
                        modified_ns: current_unix_ns(),
                    },
                );
                let rec = meta.get_mut(ino).ok_or(libc::EIO)?;
                rec.nlookup = rec.nlookup.saturating_add(1);
                let snap = rec.clone();
                ev_invals.extend(meta.take_pending_eviction_invals());
                (snap, ev_invals)
            };
            if !ev_invals.is_empty() {
                self.push_kernel_entry_invalidations(ev_invals);
            }
            return Ok(self.make_positive_entry_out(self.build_attr_for_record(&snap, 0)));
        }

        let created = self
            .client
            .create_folder(&parent_box_id, name)
            .await
            .map_err(box_api_err_to_errno)?;
        let mod_ns = created
            .effective_modified_at()
            .and_then(parse_rfc3339_to_system_time)
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as i64)
            .unwrap_or_else(current_unix_ns);

        let (snap, ev_invals) = {
            let mut meta = self.meta.lock().await;
            let (ino, mut ev_invals) = meta.upsert_node_with_invals(
                parent_ino,
                created.name,
                child_rel,
                NodeBacking::RemoteFolder {
                    box_id: created.id,
                    etag: created.etag,
                    modified_ns: mod_ns,
                },
            );
            let rec = meta.get_mut(ino).ok_or(libc::EIO)?;
            rec.nlookup = rec.nlookup.saturating_add(1);
            let snap = rec.clone();
            ev_invals.extend(meta.take_pending_eviction_invals());
            (snap, ev_invals)
        };
        if !ev_invals.is_empty() {
            self.push_kernel_entry_invalidations(ev_invals);
        }
        Ok(self.make_positive_entry_out(self.build_attr_for_record(&snap, 0)))
    }

    async fn op_unlink(self: &Arc<Self>, parent_ino: u64, name: &str) -> Result<(), i32> {
        if parent_ino == FUSE_ROOT_ID
            && (name == VIRTUAL_NOINDEX_FILENAME
                || name == ROOT_MARKER_FILENAME
                || name == LEGACY_ROOT_MARKER_FILENAME)
        {
            return Err(libc::EACCES);
        }

        let _ = self.ensure_folder_loaded(parent_ino).await?;
        let target_rec = {
            let meta = self.meta.lock().await;
            let parent = meta.get(parent_ino).ok_or(libc::ENOENT)?;
            let child_rel = join_rel(&parent.rel_path, name);
            let Some(&ino) = meta.by_rel_path.get(&child_rel) else {
                return Err(libc::ENOENT);
            };
            let rec = meta.get(ino).cloned().ok_or(libc::ENOENT)?;
            if rec.is_dir() {
                return Err(libc::EISDIR);
            }
            rec
        };

        self.cancel_pending_new_flush(&target_rec.rel_path);

        // If a remote file is unlinked, delete it on Box immediately regardless of open handles
        // (matching POSIX unlink-while-open semantics: directory entry disappears now, open FDs
        // keep reading/writing local backing until `op_release`).
        if let NodeBacking::RemoteFile {
            ref box_id,
            ref etag,
            ..
        } = target_rec.backing
        {
            match self.client.delete_file(box_id, etag.as_deref()).await {
                Ok(()) | Err(BoxApiError::NotFound(_)) => {}
                Err(err) => return Err(box_api_err_to_errno(err)),
            }
            let _ = self.hydration.unpin_item(self.root.id, box_id).await;
            self.refresh_overlay();
        }

        let neg_ttl = NEGATIVE_GENERAL_LOOKUP_TTL.min(self.config.dir_cache_ttl);
        let deferred_while_open = {
            let mut meta = self.meta.lock().await;
            let still_open = meta.get(target_rec.ino).is_some_and(|r| r.open_handles > 0);
            let deferred = if still_open {
                meta.mark_inode_unlinked_while_open(target_rec.ino);
                true
            } else {
                meta.remove_inode_completely(target_rec.ino);
                false
            };
            meta.record_negative_lookup(parent_ino, name, neg_ttl);
            deferred
        };

        // Discard SQLite dirty staging immediately even when open handles exist (both
        // `ReadOnlyLocalDirty` and `WritableStaging` hold their own open OS file descriptors to
        // preserve POSIX unlink-while-open I/O), ensuring periodic `flush_all_dirty_files` never
        // uploads an already-unlinked file.
        match &target_rec.backing {
            NodeBacking::LocalScratchFile { scratch_path, .. } => {
                if !deferred_while_open {
                    let _ = fs::remove_file(scratch_path);
                }
            }
            NodeBacking::LocalDirtyOnlyFile { .. } => {
                let _ = self
                    .hydration
                    .discard_dirty_staging(self.root.id, &target_rec.rel_path, None)
                    .await;
                self.refresh_overlay();
            }
            NodeBacking::RemoteFile { box_id, .. } => {
                let _ = self
                    .hydration
                    .discard_dirty_staging(self.root.id, &target_rec.rel_path, Some(box_id))
                    .await;
                if !deferred_while_open {
                    self.hydration
                        .invalidate_file_blocks_except_etag(box_id, None);
                }
                self.refresh_overlay();
            }
            _ => {}
        }

        Ok(())
    }

    async fn op_rmdir(self: &Arc<Self>, parent_ino: u64, name: &str) -> Result<(), i32> {
        let _ = self.ensure_folder_loaded(parent_ino).await?;
        let target_rec = {
            let meta = self.meta.lock().await;
            let parent = meta.get(parent_ino).ok_or(libc::ENOENT)?;
            let child_rel = join_rel(&parent.rel_path, name);
            let Some(&ino) = meta.by_rel_path.get(&child_rel) else {
                return Err(libc::ENOENT);
            };
            let rec = meta.get(ino).cloned().ok_or(libc::ENOENT)?;
            if !rec.is_dir() {
                return Err(libc::ENOTDIR);
            }
            rec
        };

        // Guard both scratch AND remote folders against deleting non-empty local scratch/dirty children.
        let has_local_children = {
            let meta = self.meta.lock().await;
            let has_local_inodes = meta.inodes.values().any(|r| {
                r.ino != target_rec.ino
                    && !r.unlinked
                    && r.parent_ino == target_rec.ino
                    && matches!(
                        r.backing,
                        NodeBacking::LocalScratchFile { .. }
                            | NodeBacking::LocalScratchFolder { .. }
                            | NodeBacking::LocalDirtyOnlyFile { .. }
                    )
            });
            has_local_inodes
                || self
                    .overlay
                    .snapshot_by_prefix(&target_rec.rel_path)
                    .0
                    .iter()
                    .any(|d| !meta.has_pending_unlinked_rel(&d.rel_path))
        };
        if has_local_children {
            return Err(libc::ENOTEMPTY);
        }

        match &target_rec.backing {
            NodeBacking::LocalScratchFolder { .. } => {
                let has_children = {
                    let meta = self.meta.lock().await;
                    meta.inodes.values().any(|r| {
                        r.ino != target_rec.ino && !r.unlinked && r.parent_ino == target_rec.ino
                    })
                };
                if has_children {
                    return Err(libc::ENOTEMPTY);
                }
            }
            NodeBacking::RemoteFolder { box_id, etag, .. } => {
                match self
                    .client
                    .delete_folder(box_id, false, etag.as_deref())
                    .await
                {
                    Ok(()) | Err(BoxApiError::NotFound(_)) => {}
                    Err(err) => return Err(box_api_err_to_errno(err)),
                }
                let _ = self
                    .store
                    .delete_pinned_items_by_prefix(self.root.id, &target_rec.rel_path);
                self.refresh_overlay();
            }
            _ => return Err(libc::ENOTDIR),
        }

        let neg_ttl = NEGATIVE_GENERAL_LOOKUP_TTL.min(self.config.dir_cache_ttl);
        let mut meta = self.meta.lock().await;
        meta.remove_inode_completely(target_rec.ino);
        meta.record_negative_lookup(parent_ino, name, neg_ttl);
        Ok(())
    }

    async fn op_rename(
        self: &Arc<Self>,
        old_parent_ino: u64,
        old_name: &str,
        new_parent_ino: u64,
        new_name: &str,
        flags: u32,
    ) -> Result<(), i32> {
        if (flags & RENAME_EXCHANGE) != 0 {
            return Err(libc::EINVAL);
        }
        if old_name.is_empty()
            || new_name.is_empty()
            || old_name.contains('/')
            || new_name.contains('/')
        {
            return Err(libc::EINVAL);
        }
        if (old_parent_ino == FUSE_ROOT_ID
            && (old_name == VIRTUAL_NOINDEX_FILENAME
                || old_name == ROOT_MARKER_FILENAME
                || old_name == LEGACY_ROOT_MARKER_FILENAME))
            || (new_parent_ino == FUSE_ROOT_ID
                && (new_name == VIRTUAL_NOINDEX_FILENAME
                    || new_name == ROOT_MARKER_FILENAME
                    || new_name == LEGACY_ROOT_MARKER_FILENAME))
        {
            return Err(libc::EACCES);
        }
        if old_parent_ino == new_parent_ino && old_name == new_name {
            return Ok(());
        }

        let _ = self.ensure_folder_loaded(old_parent_ino).await?;
        if new_parent_ino != old_parent_ino {
            let _ = self.ensure_folder_loaded(new_parent_ino).await?;
        }

        let (src_rec, dst_parent_rel, dst_parent_box_id, dst_rec_opt) = {
            let meta = self.meta.lock().await;
            let old_p = meta.get(old_parent_ino).ok_or(libc::ENOENT)?;
            let new_p = meta.get(new_parent_ino).ok_or(libc::ENOENT)?;
            if !old_p.is_dir() || !new_p.is_dir() {
                return Err(libc::ENOTDIR);
            }
            let src_rel = join_rel(&old_p.rel_path, old_name);
            let dst_rel = join_rel(&new_p.rel_path, new_name);
            let src_ino = meta
                .by_rel_path
                .get(&src_rel)
                .copied()
                .ok_or(libc::ENOENT)?;
            let src = meta
                .get(src_ino)
                .filter(|r| !r.unlinked)
                .cloned()
                .ok_or(libc::ENOENT)?;
            let dst = meta
                .by_rel_path
                .get(&dst_rel)
                .and_then(|&ino| meta.get(ino))
                .filter(|r| !r.unlinked)
                .cloned();
            let dst_p_box = match &new_p.backing {
                NodeBacking::RemoteFolder { box_id, .. } => box_id.clone(),
                NodeBacking::LocalScratchFolder { .. } => String::new(),
                _ => return Err(libc::ENOTDIR),
            };
            (src, new_p.rel_path.clone(), dst_p_box, dst)
        };

        if let Some(ref dst_rec) = dst_rec_opt {
            if (flags & RENAME_NOREPLACE) != 0 {
                return Err(libc::EEXIST);
            }
            if src_rec.is_dir() && !dst_rec.is_dir() {
                return Err(libc::ENOTDIR);
            }
            if !src_rec.is_dir() && dst_rec.is_dir() {
                return Err(libc::EISDIR);
            }
        }

        let dst_rel = join_rel(&dst_parent_rel, new_name);
        let ignore = self.current_ignore_filter();
        let dst_is_ignored =
            dst_parent_box_id.is_empty() || ignore.should_ignore_local(&dst_rel, src_rec.is_dir());

        self.cancel_pending_new_flush(&src_rec.rel_path);
        self.cancel_pending_new_flush(&dst_rel);

        let dst_target_spec = dst_rec_opt
            .as_ref()
            .and_then(|d| d.remote_file_spec(self.root.id))
            .or_else(|| {
                self.overlay.get_dirty_by_rel(&dst_rel).and_then(|d| {
                    d.box_file_id.map(|bid| RemoteFileSpec {
                        sync_root_id: self.root.id,
                        box_file_id: bid,
                        parent_box_id: d.parent_box_id,
                        rel_path: dst_rel.clone(),
                        size: d.size.max(0) as u64,
                        sha1: d.base_sha1,
                        etag: d.base_etag,
                        content_modified_at: d.content_modified_at,
                    })
                })
            });

        // Case 0: `LocalScratchFolder` rename (within scratch/ignored or promoted to remote)
        if let NodeBacking::LocalScratchFolder { modified_ns } = src_rec.backing {
            if dst_is_ignored {
                let mut meta = self.meta.lock().await;
                if let Some(ref dst) = dst_rec_opt {
                    let dst_has_children = meta
                        .inodes
                        .values()
                        .any(|r| r.ino != dst.ino && !r.unlinked && r.parent_ino == dst.ino);
                    if dst_has_children {
                        return Err(libc::ENOTEMPTY);
                    }
                }
                meta.rebind_inode_on_rename(
                    src_rec.ino,
                    new_parent_ino,
                    new_name.to_string(),
                    dst_rel.clone(),
                    NodeBacking::LocalScratchFolder { modified_ns },
                );
                meta.rewrite_descendant_paths(&src_rec.rel_path, &dst_rel);
                return Ok(());
            }

            let created = self
                .client
                .create_folder(&dst_parent_box_id, new_name)
                .await
                .map_err(box_api_err_to_errno)?;
            let mut meta = self.meta.lock().await;
            meta.rebind_inode_on_rename(
                src_rec.ino,
                new_parent_ino,
                created.name,
                dst_rel.clone(),
                NodeBacking::RemoteFolder {
                    box_id: created.id,
                    etag: created.etag,
                    modified_ns: current_unix_ns(),
                },
            );
            meta.rewrite_descendant_paths(&src_rec.rel_path, &dst_rel);
            return Ok(());
        }

        // Case 1: Source is a local-only editor scratch file (.swp, *~, .goutputstream-*, QSaveFile, etc.)
        if let NodeBacking::LocalScratchFile {
            ref scratch_path,
            size,
            modified_ns,
        } = src_rec.backing
        {
            if dst_is_ignored {
                let mut meta = self.meta.lock().await;
                if let Some(ref dst) = dst_rec_opt {
                    if let NodeBacking::LocalScratchFile {
                        scratch_path: ref old_scr,
                        ..
                    } = dst.backing
                    {
                        let _ = fs::remove_file(old_scr);
                    }
                }
                let new_ino = meta.rebind_inode_on_rename(
                    src_rec.ino,
                    new_parent_ino,
                    new_name.to_string(),
                    dst_rel.clone(),
                    NodeBacking::LocalScratchFile {
                        scratch_path: scratch_path.clone(),
                        size,
                        modified_ns,
                    },
                );
                drop(meta);
                self.retarget_open_handle_inos_and_paths(
                    src_rec.ino,
                    new_ino,
                    &src_rec.rel_path,
                    &dst_rel,
                )
                .await;
                return Ok(());
            }

            // Distinguish a still-open scratch handle (`QSaveFile`, which renames before `close()`)
            // from an already-`FUSE_FLUSH`ed handle whose asynchronous kernel `FUSE_RELEASE` is
            // merely still in flight after `close()` returned (`GIO` `.goutputstream-*`).
            let has_active_open_scratch = self.has_unflushed_open_scratch_handle(src_rec.ino).await;
            let adopt_src_path = if has_active_open_scratch {
                let copy_path = self
                    .hydration
                    .create_scratch_file(self.root.id)
                    .await
                    .map_err(hydration_err_to_errno)?;
                let src_for_copy = scratch_path.clone();
                let dst_for_copy = copy_path.clone();
                let copy_res =
                    tokio::task::spawn_blocking(move || fs::copy(&src_for_copy, &dst_for_copy))
                        .await
                        .map_err(|e| std::io::Error::other(e.to_string()))
                        .and_then(|r| r);
                if let Err(err) = copy_res {
                    let rm_copy = copy_path.clone();
                    let _ = tokio::task::spawn_blocking(move || fs::remove_file(&rm_copy)).await;
                    return Err(io_err_to_errno(err));
                }
                copy_path
            } else {
                scratch_path.clone()
            };

            let adopted = match self
                .hydration
                .adopt_scratch_into_dirty_staging(
                    self.root.id,
                    &dst_parent_box_id,
                    &dst_rel,
                    &adopt_src_path,
                    dst_target_spec.as_ref(),
                )
                .await
            {
                Ok(row) => row,
                Err(err) => {
                    if has_active_open_scratch {
                        let rm_copy = adopt_src_path.clone();
                        let _ =
                            tokio::task::spawn_blocking(move || fs::remove_file(&rm_copy)).await;
                    }
                    return Err(hydration_err_to_errno(err));
                }
            };
            self.refresh_overlay();

            let (new_ino, prev_open) = {
                let mut meta = self.meta.lock().await;
                let prev_open = meta.get(src_rec.ino).map(|r| r.open_handles).unwrap_or(0);
                let backing = if let Some(ref spec) = dst_target_spec {
                    NodeBacking::RemoteFile {
                        box_id: spec.box_file_id.clone(),
                        parent_box_id: dst_parent_box_id.clone(),
                        size: adopted.size.max(0) as u64,
                        sha1: spec.sha1.clone(),
                        etag: spec.etag.clone(),
                        content_modified_at: adopted.content_modified_at.clone(),
                        modified_ns: adopted.local_mtime_ns,
                    }
                } else {
                    NodeBacking::LocalDirtyOnlyFile {
                        parent_box_id: dst_parent_box_id.clone(),
                    }
                };
                let up_ino = meta.rebind_inode_on_rename(
                    src_rec.ino,
                    new_parent_ino,
                    new_name.to_string(),
                    dst_rel.clone(),
                    backing,
                );
                (up_ino, prev_open)
            };

            if has_active_open_scratch {
                let rm_path = scratch_path.clone();
                let _ = tokio::task::spawn_blocking(move || fs::remove_file(&rm_path)).await;
                self.promote_open_scratch_handles_to_staging(
                    src_rec.ino,
                    new_ino,
                    &dst_rel,
                    &dst_parent_box_id,
                    dst_target_spec.as_ref(),
                )
                .await;
            } else {
                if prev_open > 0 {
                    self.retarget_open_handle_inos_and_paths(
                        src_rec.ino,
                        new_ino,
                        &src_rec.rel_path,
                        &dst_rel,
                    )
                    .await;
                }
                let _ = self
                    .run_flush_with_fast_budget(&dst_rel, FAST_INLINE_FLUSH_BUDGET)
                    .await;
            }
            return Ok(());
        }

        // Case 2: Source file has uncommitted dirty staging
        if !src_rec.is_dir() && self.overlay.get_dirty_by_rel(&src_rec.rel_path).is_some() {
            if dst_is_ignored {
                let scr_path = self
                    .hydration
                    .create_scratch_file(self.root.id)
                    .await
                    .map_err(hydration_err_to_errno)?;
                let src_d = self
                    .overlay
                    .get_dirty_by_rel(&src_rec.rel_path)
                    .or_else(|| {
                        self.store
                            .get_dirty_staging_by_rel_path(self.root.id, &src_rec.rel_path)
                            .ok()
                            .flatten()
                    });
                let Some(src_d) = src_d else {
                    let rm_scr = scr_path.clone();
                    let _ = tokio::task::spawn_blocking(move || fs::remove_file(&rm_scr)).await;
                    return Err(libc::ENOENT);
                };
                let src_staging = src_d.staging_path.clone();
                let dst_scr = scr_path.clone();
                let copy_res =
                    tokio::task::spawn_blocking(move || fs::copy(&src_staging, &dst_scr))
                        .await
                        .map_err(|e| std::io::Error::other(e.to_string()))
                        .and_then(|r| r);
                if let Err(err) = copy_res {
                    let rm_scr = scr_path.clone();
                    let _ = tokio::task::spawn_blocking(move || fs::remove_file(&rm_scr)).await;
                    return Err(io_err_to_errno(err));
                }
                if let Err(errno) = self
                    .demote_open_handles_to_local_scratch(src_rec.ino, &scr_path)
                    .await
                {
                    let rm_scr = scr_path.clone();
                    let _ = tokio::task::spawn_blocking(move || fs::remove_file(&rm_scr)).await;
                    return Err(errno);
                }
                if let Ok(Some(discarded)) = self
                    .hydration
                    .discard_dirty_staging(self.root.id, &src_rec.rel_path, None)
                    .await
                {
                    if let Some(ref bid) = discarded.box_file_id {
                        let _ = self
                            .client
                            .delete_file(bid, discarded.base_etag.as_deref())
                            .await;
                    }
                }
                self.refresh_overlay();
                let meta_path = scr_path.clone();
                let scr_len = tokio::task::spawn_blocking(move || {
                    fs::metadata(&meta_path).map(|m| m.len()).unwrap_or(0)
                })
                .await
                .unwrap_or(0);
                let mut meta = self.meta.lock().await;
                meta.rebind_inode_on_rename(
                    src_rec.ino,
                    new_parent_ino,
                    new_name.to_string(),
                    dst_rel,
                    NodeBacking::LocalScratchFile {
                        scratch_path: scr_path,
                        size: scr_len,
                        modified_ns: current_unix_ns(),
                    },
                );
                return Ok(());
            }

            self.retarget_open_writers(src_rec.ino, &dst_rel, dst_target_spec.is_none())
                .await;

            let (rebound, superseded_remote_id) = self
                .hydration
                .rebind_dirty_staging_target(
                    self.root.id,
                    &src_rec.rel_path,
                    &dst_rel,
                    &dst_parent_box_id,
                    dst_target_spec.as_ref(),
                )
                .await
                .map_err(hydration_err_to_errno)?;
            self.refresh_overlay();

            if dst_target_spec.is_none() {
                if let Some(ref existing_bid) = rebound.box_file_id {
                    let _ = self
                        .client
                        .move_or_rename_file(
                            existing_bid,
                            Some(&dst_parent_box_id),
                            Some(new_name),
                            None,
                        )
                        .await;
                }
            }

            let new_ino = {
                let mut meta = self.meta.lock().await;
                let backing = if let Some(ref bid) = rebound.box_file_id {
                    NodeBacking::RemoteFile {
                        box_id: bid.clone(),
                        parent_box_id: dst_parent_box_id.clone(),
                        size: rebound.size.max(0) as u64,
                        sha1: rebound.base_sha1.clone(),
                        etag: rebound.base_etag.clone(),
                        content_modified_at: rebound.content_modified_at.clone(),
                        modified_ns: rebound.local_mtime_ns,
                    }
                } else {
                    NodeBacking::LocalDirtyOnlyFile {
                        parent_box_id: dst_parent_box_id.clone(),
                    }
                };
                meta.rebind_inode_on_rename(
                    src_rec.ino,
                    new_parent_ino,
                    new_name.to_string(),
                    dst_rel.clone(),
                    backing,
                )
            };
            self.retarget_open_handle_inos_and_paths(
                src_rec.ino,
                new_ino,
                &src_rec.rel_path,
                &dst_rel,
            )
            .await;

            if let Some(old_bid) = superseded_remote_id {
                let _ = self.client.delete_file(&old_bid, None).await;
            }
            if self.hydration.writer_count_for_path(self.root.id, &dst_rel) == 0 {
                let _ = self
                    .run_flush_with_fast_budget(&dst_rel, FAST_INLINE_FLUSH_BUDGET)
                    .await;
            }
            return Ok(());
        }

        // Case 3: Clean `RemoteFile` rename/move
        if let Some(src_spec) = src_rec.remote_file_spec(self.root.id) {
            if dst_is_ignored || dst_parent_box_id.is_empty() {
                return Err(libc::EXDEV);
            }
            if let Some(ref target_spec) = dst_target_spec {
                let dst_has_dirty = self.overlay.get_dirty_by_rel(&dst_rel).is_some()
                    || self
                        .store
                        .get_dirty_staging_by_rel_path(self.root.id, &dst_rel)
                        .ok()
                        .flatten()
                        .is_some();

                let w = self
                    .hydration
                    .open_writable_existing(&src_spec, false)
                    .await
                    .map_err(hydration_err_to_errno)?;
                let src_dirty = match w.sync_and_close() {
                    Ok(d) => d,
                    Err(err) => {
                        let _ = self
                            .hydration
                            .discard_dirty_staging(
                                self.root.id,
                                &src_rec.rel_path,
                                Some(&src_spec.box_file_id),
                            )
                            .await;
                        self.refresh_overlay();
                        return Err(hydration_err_to_errno(err));
                    }
                };

                if dst_has_dirty {
                    // Preserve `dst_rel`'s existing uncommitted dirty edits intact unless the
                    // remote overwrite of `target_spec.box_file_id` actually succeeds on Box!
                    let up_res = openboxsync_core::transfers::upload_file_smart(
                        &self.client,
                        &self.store,
                        &openboxsync_core::transfers::UploadRequest {
                            sync_root_id: self.root.id,
                            rel_path: &dst_rel,
                            parent_folder_id: &dst_parent_box_id,
                            existing_file_id: Some(&target_spec.box_file_id),
                            if_match_etag: target_spec.etag.as_deref(),
                            local_path: Path::new(&src_dirty.staging_path),
                            content_modified_at: src_dirty.content_modified_at.as_deref(),
                        },
                        &self.hydration.config().transfer_config,
                    )
                    .await;
                    let _ = self
                        .hydration
                        .discard_dirty_staging(
                            self.root.id,
                            &src_rec.rel_path,
                            Some(&src_spec.box_file_id),
                        )
                        .await;
                    let up = match up_res {
                        Ok(up) => up,
                        Err(_) => {
                            self.refresh_overlay();
                            return Err(libc::EIO);
                        }
                    };
                    let _ = self
                        .hydration
                        .discard_dirty_staging(
                            self.root.id,
                            &dst_rel,
                            Some(&target_spec.box_file_id),
                        )
                        .await;
                    self.hydration
                        .invalidate_file_blocks_except_etag(&up.entry.id, up.entry.etag.as_deref());
                    let _ = self.store.delete_rejected_upload(self.root.id, &dst_rel);
                    self.update_inode_from_uploaded_entry(&dst_rel, &up.entry)
                        .await;
                } else {
                    if let Err(err) = self
                        .hydration
                        .rebind_dirty_staging_target(
                            self.root.id,
                            &src_rec.rel_path,
                            &dst_rel,
                            &dst_parent_box_id,
                            Some(target_spec),
                        )
                        .await
                    {
                        let _ = self
                            .hydration
                            .discard_dirty_staging(
                                self.root.id,
                                &src_rec.rel_path,
                                Some(&src_spec.box_file_id),
                            )
                            .await;
                        self.refresh_overlay();
                        return Err(hydration_err_to_errno(err));
                    }
                    self.refresh_overlay();
                    // Upload overwrite to `target_spec.box_file_id` and delete `src_spec` atomically;
                    // if offline, discard temporary staging on `dst` and return EIO instead of leaving
                    // duplicate `src` + `dst` files (`mv` -> `cp` corruption).
                    if !self.flush_and_sync_inode_metadata(&dst_rel).await {
                        let _ = self
                            .hydration
                            .discard_dirty_staging(
                                self.root.id,
                                &dst_rel,
                                Some(&target_spec.box_file_id),
                            )
                            .await;
                        self.refresh_overlay();
                        return Err(libc::EIO);
                    }
                }
                let _ = self
                    .client
                    .delete_file(&src_spec.box_file_id, src_spec.etag.as_deref())
                    .await;
                let _ = self
                    .hydration
                    .unpin_item(self.root.id, &src_spec.box_file_id)
                    .await;
                self.refresh_overlay();
                let mut meta = self.meta.lock().await;
                let target_backing = meta
                    .by_box_id
                    .get(&target_spec.box_file_id)
                    .and_then(|&ino| meta.get(ino))
                    .map(|r| r.backing.clone())
                    .unwrap_or(NodeBacking::RemoteFile {
                        box_id: target_spec.box_file_id.clone(),
                        parent_box_id: dst_parent_box_id.clone(),
                        size: src_spec.size,
                        sha1: src_spec.sha1.clone(),
                        etag: None,
                        content_modified_at: src_spec.content_modified_at.clone(),
                        modified_ns: current_unix_ns(),
                    });
                meta.rebind_inode_on_rename(
                    src_rec.ino,
                    new_parent_ino,
                    new_name.to_string(),
                    dst_rel,
                    target_backing,
                );
                return Ok(());
            }

            let moved = self
                .client
                .move_or_rename_file(
                    &src_spec.box_file_id,
                    Some(&dst_parent_box_id),
                    Some(new_name),
                    src_spec.etag.as_deref(),
                )
                .await
                .map_err(box_api_err_to_errno)?;

            // Keep `pinned_items.rel_path` synchronized when a pinned clean RemoteFile is renamed/moved!
            if self
                .store
                .rebind_pinned_items_prefix(self.root.id, &src_rec.rel_path, &dst_rel)
                .is_ok_and(|cnt| cnt > 0)
            {
                self.refresh_overlay();
            }

            let mod_ns = moved
                .effective_modified_at()
                .and_then(parse_rfc3339_to_system_time)
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos() as i64)
                .unwrap_or_else(current_unix_ns);

            let moved_cmod = moved.effective_modified_at().map(str::to_string);
            let mut meta = self.meta.lock().await;
            meta.rebind_inode_on_rename(
                src_rec.ino,
                new_parent_ino,
                moved.name.clone(),
                dst_rel,
                NodeBacking::RemoteFile {
                    box_id: moved.id.clone(),
                    parent_box_id: dst_parent_box_id,
                    size: moved.size.unwrap_or(src_spec.size),
                    sha1: moved.sha1.or(src_spec.sha1),
                    etag: moved.etag,
                    content_modified_at: moved_cmod,
                    modified_ns: mod_ns,
                },
            );
            return Ok(());
        }

        // Case 4: `RemoteFolder` rename/move
        if let NodeBacking::RemoteFolder { box_id, etag, .. } = &src_rec.backing {
            if dst_is_ignored || dst_parent_box_id.is_empty() {
                return Err(libc::EXDEV);
            }
            let moved = self
                .client
                .move_or_rename_folder(
                    box_id,
                    Some(&dst_parent_box_id),
                    Some(new_name),
                    etag.as_deref(),
                )
                .await
                .map_err(box_api_err_to_errno)?;

            let _ = self
                .hydration
                .rebind_dirty_staging_prefix(self.root.id, &src_rec.rel_path, &dst_rel)
                .await;
            self.refresh_overlay();
            self.rewrite_pending_new_flushes_prefix(&src_rec.rel_path, &dst_rel);
            self.retarget_open_writers_under_prefix(&src_rec.rel_path, &dst_rel)
                .await;

            let neg_invals = {
                let mut meta = self.meta.lock().await;
                meta.rebind_inode_on_rename(
                    src_rec.ino,
                    new_parent_ino,
                    moved.name,
                    dst_rel.clone(),
                    NodeBacking::RemoteFolder {
                        box_id: moved.id,
                        etag: moved.etag,
                        modified_ns: current_unix_ns(),
                    },
                );
                meta.rewrite_descendant_paths(&src_rec.rel_path, &dst_rel);
                meta.invalidate_all_dirs()
            };
            self.push_kernel_entry_invalidations(neg_invals);
            return Ok(());
        }

        Err(libc::EINVAL)
    }

    fn read_std_file_slice(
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

    async fn open_fd_metadata_for_ino(&self, target_ino: u64) -> Option<(u64, i64)> {
        let handles = self.file_handles.lock().await;
        for handle in handles.values() {
            match handle {
                OpenFileHandle::ReadOnlyLocalDirty {
                    ino,
                    staging_file: Some(f),
                    ..
                } if *ino == target_ino => {
                    let guard = f.lock().unwrap_or_else(|e| e.into_inner());
                    if let Ok(meta) = guard.metadata() {
                        return Some((meta.len(), metadata_mtime_ns(&meta).unwrap_or(0)));
                    }
                }
                OpenFileHandle::WritableStaging { ino, writer, .. }
                | OpenFileHandle::LazyReadWriteCloud {
                    ino,
                    promoted_writer: writer,
                    ..
                } if *ino == target_ino => {
                    let w_guard = writer.lock().await;
                    if let Some(ref w) = *w_guard {
                        if let Ok(meta) = w.metadata() {
                            return Some((meta.len(), metadata_mtime_ns(&meta).unwrap_or(0)));
                        }
                    }
                }
                _ => {}
            }
        }
        None
    }

    async fn demote_open_handles_to_local_scratch(
        &self,
        target_ino: u64,
        scr_path: &Path,
    ) -> Result<(), i32> {
        let mut handles = self.file_handles.lock().await;
        let matching: Vec<(u64, bool)> = handles
            .iter()
            .filter_map(|(&fh, h)| match h {
                OpenFileHandle::WritableStaging { ino, .. }
                | OpenFileHandle::LazyReadWriteCloud { ino, .. }
                    if *ino == target_ino =>
                {
                    Some((fh, true))
                }
                OpenFileHandle::ReadOnlyLocalDirty { ino, .. } if *ino == target_ino => {
                    Some((fh, false))
                }
                _ => None,
            })
            .collect();

        if matching.is_empty() {
            return Ok(());
        }

        let mut reopened: Vec<(u64, fs::File)> = Vec::with_capacity(matching.len());
        for (fh, writable) in matching {
            let mut opts = OpenOptions::new();
            opts.read(true).write(writable);
            let f = opts.open(scr_path).map_err(io_err_to_errno)?;
            reopened.push((fh, f));
        }

        for (fh, file) in reopened {
            if let Some(handle) = handles.get_mut(&fh) {
                match handle {
                    OpenFileHandle::WritableStaging { writer, .. } => {
                        if let Some(w) = writer.lock().await.take() {
                            w.close_discarded();
                        }
                    }
                    OpenFileHandle::LazyReadWriteCloud {
                        spec,
                        promoted_writer,
                        ..
                    } => {
                        if let Some(w) = promoted_writer.lock().await.take() {
                            w.close_discarded();
                        }
                        self.hydration
                            .unregister_open_cloud_reader(&spec.box_file_id);
                    }
                    OpenFileHandle::ReadOnlyLocalDirty { .. } => {}
                    _ => continue,
                }
                *handle = OpenFileHandle::LocalScratch {
                    ino: target_ino,
                    file: Arc::new(StdMutex::new(file)),
                    flushed: Arc::new(AtomicBool::new(false)),
                };
            }
        }
        Ok(())
    }

    async fn has_unflushed_open_scratch_handle(&self, target_ino: u64) -> bool {
        let handles = self.file_handles.lock().await;
        handles.values().any(|h| {
            matches!(
                h,
                OpenFileHandle::LocalScratch { ino, flushed, .. }
                    if *ino == target_ino && !flushed.load(Ordering::SeqCst)
            )
        })
    }

    async fn promote_open_scratch_handles_to_staging(
        &self,
        old_ino: u64,
        new_ino: u64,
        dst_rel: &str,
        dst_parent_box_id: &str,
        dst_target_spec: Option<&RemoteFileSpec>,
    ) {
        let mut handles = self.file_handles.lock().await;
        for handle in handles.values_mut() {
            if let OpenFileHandle::LocalScratch { ino, .. } = handle {
                if *ino == old_ino {
                    let opened_res = if let Some(spec) = dst_target_spec {
                        self.hydration.open_writable_existing(spec, false).await
                    } else {
                        self.hydration
                            .open_writable_new(self.root.id, dst_parent_box_id, dst_rel, false)
                            .await
                    };
                    if let Ok(w) = opened_res {
                        *handle = OpenFileHandle::WritableStaging {
                            ino: new_ino,
                            writer: Arc::new(Mutex::new(Some(w))),
                            is_new_unlinked_box_id: dst_target_spec.is_none(),
                        };
                    }
                }
            }
        }
        self.refresh_overlay();
    }

    async fn retarget_open_writers_under_prefix(&self, old_prefix: &str, new_prefix: &str) {
        let old_norm = normalize_rel(old_prefix);
        let new_norm = normalize_rel(new_prefix);
        if old_norm.is_empty() || old_norm == new_norm {
            return;
        }
        let old_slash = format!("{old_norm}/");
        let mut handles = self.file_handles.lock().await;
        for handle in handles.values_mut() {
            match handle {
                OpenFileHandle::WritableStaging { writer, .. }
                | OpenFileHandle::LazyReadWriteCloud {
                    promoted_writer: writer,
                    ..
                } => {
                    let mut w_guard = writer.lock().await;
                    if let Some(ref mut w) = *w_guard {
                        let cur = w.rel_path().to_string();
                        if cur == old_norm {
                            w.update_rel_path(&new_norm);
                        } else if let Some(tail) = cur.strip_prefix(&old_slash) {
                            let updated = if new_norm.is_empty() {
                                tail.to_string()
                            } else {
                                format!("{new_norm}/{tail}")
                            };
                            w.update_rel_path(&updated);
                        }
                    }
                }
                OpenFileHandle::ReadOnlyLocalDirty { rel_path, .. } => {
                    let mut guard = rel_path.write().unwrap_or_else(|e| e.into_inner());
                    if *guard == old_norm {
                        *guard = new_norm.clone();
                    } else if let Some(tail) = guard.strip_prefix(&old_slash) {
                        *guard = if new_norm.is_empty() {
                            tail.to_string()
                        } else {
                            format!("{new_norm}/{tail}")
                        };
                    }
                }
                _ => {}
            }
        }
    }

    async fn retarget_open_handle_inos_and_paths(
        &self,
        old_ino: u64,
        new_ino: u64,
        old_rel: &str,
        new_rel: &str,
    ) {
        let old_norm = normalize_rel(old_rel);
        let new_norm = normalize_rel(new_rel);
        let mut handles = self.file_handles.lock().await;
        for handle in handles.values_mut() {
            match handle {
                OpenFileHandle::WritableStaging { ino, .. }
                | OpenFileHandle::ReadOnlyCloud { ino, .. }
                | OpenFileHandle::LazyReadWriteCloud { ino, .. }
                | OpenFileHandle::LocalScratch { ino, .. }
                    if *ino == old_ino =>
                {
                    *ino = new_ino;
                }
                OpenFileHandle::ReadOnlyLocalDirty { ino, rel_path, .. } => {
                    if *ino == old_ino {
                        *ino = new_ino;
                    }
                    let mut guard = rel_path.write().unwrap_or_else(|e| e.into_inner());
                    if *guard == old_norm {
                        *guard = new_norm.clone();
                    }
                }
                _ => {}
            }
        }
    }

    async fn retarget_open_writers(
        &self,
        src_ino: u64,
        new_rel_path: &str,
        still_unlinked_box_id: bool,
    ) {
        let mut handles = self.file_handles.lock().await;
        for handle in handles.values_mut() {
            match handle {
                OpenFileHandle::WritableStaging {
                    ino,
                    writer,
                    is_new_unlinked_box_id,
                } if *ino == src_ino => {
                    *is_new_unlinked_box_id = still_unlinked_box_id;
                    let mut w_guard = writer.lock().await;
                    if let Some(ref mut w) = *w_guard {
                        w.update_rel_path(new_rel_path);
                    }
                }
                OpenFileHandle::LazyReadWriteCloud {
                    ino,
                    promoted_writer,
                    ..
                } if *ino == src_ino => {
                    let mut w_guard = promoted_writer.lock().await;
                    if let Some(ref mut w) = *w_guard {
                        w.update_rel_path(new_rel_path);
                    }
                }
                _ => {}
            }
        }
    }

    pub(crate) async fn resolve_ino_for_rel_path(
        self: &Arc<Self>,
        rel_path: &str,
    ) -> Result<u64, i32> {
        let norm = normalize_rel(rel_path);
        if norm.is_empty() {
            return Ok(FUSE_ROOT_ID);
        }

        if let Some(&ino) = self.meta.lock().await.by_rel_path.get(&norm) {
            return Ok(ino);
        }

        let mut cur_ino = FUSE_ROOT_ID;
        for part in norm.split('/') {
            if part.is_empty() {
                continue;
            }
            let child_inos = self.ensure_folder_loaded(cur_ino).await?;
            let next_opt = {
                let meta = self.meta.lock().await;
                child_inos.into_iter().find(|&c_ino| {
                    meta.get(c_ino)
                        .is_some_and(|r| !r.unlinked && r.name == part)
                })
            };
            cur_ino = next_opt.ok_or(libc::ENOENT)?;
        }
        Ok(cur_ino)
    }

    /// Resolves a relative path inside this mounted `OnlineOnly` root to its remote Box item ID
    /// directly from in-memory `MetadataTable` (fetching only directory metadata if uncached,
    /// downloading **0 B** of file contents).
    pub(crate) async fn resolve_box_item_for_rel_path(
        self: &Arc<Self>,
        rel_path: &str,
    ) -> Result<openboxsync_core::virtual_fs::ResolvedVirtualBoxItem, i32> {
        let ino = self.resolve_ino_for_rel_path(rel_path).await?;
        if ino == VIRTUAL_NOINDEX_INO || ino == VIRTUAL_ROOT_MARKER_INO {
            return Err(libc::ENOENT);
        }
        let meta = self.meta.lock().await;
        let rec = meta.get(ino).filter(|r| !r.unlinked).ok_or(libc::ENOENT)?;
        let parent_box_id_from_parent = if rec.ino == FUSE_ROOT_ID {
            None
        } else {
            meta.get(rec.parent_ino).and_then(|p| match &p.backing {
                NodeBacking::RemoteFolder { box_id, .. } => Some(box_id.clone()),
                _ => None,
            })
        };
        let display_name = if rec.name.is_empty() {
            self.root.name.clone()
        } else {
            rec.name.clone()
        };
        match &rec.backing {
            NodeBacking::RemoteFolder { box_id, .. } => {
                Ok(openboxsync_core::virtual_fs::ResolvedVirtualBoxItem {
                    box_id: box_id.clone(),
                    parent_box_id: parent_box_id_from_parent,
                    name: display_name,
                    is_dir: true,
                    is_local_dirty_only: false,
                })
            }
            NodeBacking::RemoteFile {
                box_id,
                parent_box_id,
                ..
            } => Ok(openboxsync_core::virtual_fs::ResolvedVirtualBoxItem {
                box_id: box_id.clone(),
                parent_box_id: Some(parent_box_id.clone()),
                name: display_name,
                is_dir: false,
                is_local_dirty_only: false,
            }),
            NodeBacking::LocalDirtyOnlyFile { parent_box_id } => {
                Ok(openboxsync_core::virtual_fs::ResolvedVirtualBoxItem {
                    box_id: String::new(),
                    parent_box_id: Some(parent_box_id.clone()),
                    name: display_name,
                    is_dir: false,
                    is_local_dirty_only: true,
                })
            }
            NodeBacking::LocalScratchFile { .. } | NodeBacking::LocalScratchFolder { .. } => {
                Err(libc::ENOENT)
            }
        }
    }

    /// Computes badge status strictly from in-memory `MetadataTable`, `OnlineOverlayIndex`, and
    /// `HydrationCacheManager` in `< 1 ms` (zero Box API calls and zero SQLite mutex queries).
    pub(crate) async fn compute_inode_badge_info(
        &self,
        ino: u64,
    ) -> Result<(PathBadgeStatus, bool, bool, Option<String>), i32> {
        if ino == VIRTUAL_NOINDEX_INO || ino == VIRTUAL_ROOT_MARKER_INO {
            return Ok((PathBadgeStatus::Ignored, false, false, None));
        }

        let active_hyd_ids: HashSet<String> = self
            .hydration_progress
            .active_badge_box_ids(HYDRATION_ACTIVE_BADGE_IDLE_GRACE);

        let meta = self.meta.lock().await;
        let rec = meta.get(ino).filter(|r| !r.unlinked).ok_or(libc::ENOENT)?;

        match &rec.backing {
            NodeBacking::LocalScratchFile { .. } => {
                Ok((PathBadgeStatus::Ignored, false, false, None))
            }
            NodeBacking::LocalScratchFolder { .. } => {
                Ok((PathBadgeStatus::Ignored, false, true, None))
            }
            NodeBacking::LocalDirtyOnlyFile { .. } => {
                let has_writer = self
                    .hydration
                    .writer_count_for_path(self.root.id, &rec.rel_path)
                    > 0;
                if has_writer {
                    return Ok((PathBadgeStatus::Syncing, false, false, None));
                }
                if let Some(dirty) = self.overlay.get_dirty_by_rel(&rec.rel_path) {
                    match dirty.dirty_state {
                        DirtyStagingState::PendingUpload | DirtyStagingState::Uploading => {
                            return Ok((PathBadgeStatus::Syncing, false, false, None));
                        }
                        DirtyStagingState::Rejected | DirtyStagingState::Conflict => {
                            return Ok((PathBadgeStatus::Error, false, false, dirty.last_error));
                        }
                    }
                }
                if let Some(rej) = self.overlay.get_rejected_by_rel(&rec.rel_path) {
                    return Ok((PathBadgeStatus::Error, false, false, Some(rej.message)));
                }
                Ok((PathBadgeStatus::Syncing, false, false, None))
            }
            NodeBacking::RemoteFile { box_id, size, .. } => {
                let pinned = self.overlay.is_item_pinned(Some(box_id), &rec.rel_path);
                let (dirty_opt, pin_opt) = self.overlay.get_file_overlay(box_id, &rec.rel_path);

                if self
                    .hydration
                    .writer_count_for_path(self.root.id, &rec.rel_path)
                    > 0
                    || active_hyd_ids.contains(box_id)
                {
                    return Ok((PathBadgeStatus::Syncing, pinned, false, None));
                }
                if let Some(ref dirty) = dirty_opt {
                    match dirty.dirty_state {
                        DirtyStagingState::PendingUpload | DirtyStagingState::Uploading => {
                            return Ok((PathBadgeStatus::Syncing, pinned, false, None));
                        }
                        DirtyStagingState::Rejected | DirtyStagingState::Conflict => {
                            return Ok((
                                PathBadgeStatus::Error,
                                pinned,
                                false,
                                dirty.last_error.clone(),
                            ));
                        }
                    }
                }
                if let Some(rej) = self.overlay.get_rejected_by_rel(&rec.rel_path) {
                    return Ok((PathBadgeStatus::Error, pinned, false, Some(rej.message)));
                }

                let resident = self.hydration.item_resident_bytes_from_overlay(
                    Some(box_id),
                    dirty_opt.as_ref(),
                    pin_opt.as_ref(),
                );
                let pin_hydrated = pin_opt.is_some_and(|p| p.hydrated);

                let status = if (pinned && (pin_hydrated || *size == 0))
                    || (*size > 0 && resident >= *size)
                {
                    PathBadgeStatus::Offline
                } else if resident > 0 && resident < *size {
                    PathBadgeStatus::PartialOffline
                } else {
                    PathBadgeStatus::OnlineOnly
                };

                Ok((status, pinned, false, None))
            }
            NodeBacking::RemoteFolder { box_id, .. } => {
                let rel_pfx = rec.rel_path.clone();
                let pinned = self.overlay.is_item_pinned(Some(box_id), &rel_pfx);

                if self
                    .hydration
                    .has_open_writers_under_prefix(self.root.id, &rel_pfx)
                {
                    return Ok((PathBadgeStatus::Syncing, pinned, true, None));
                }

                let hyd_under_pfx = active_hyd_ids.iter().any(|bid| {
                    meta.by_box_id
                        .get(bid)
                        .and_then(|&f_ino| meta.get(f_ino))
                        .is_some_and(|f_rec| is_rel_at_or_under(&f_rec.rel_path, &rel_pfx))
                });
                if hyd_under_pfx {
                    return Ok((PathBadgeStatus::Syncing, pinned, true, None));
                }

                let (dirty_rows, rejected_rows, pinned_rows) =
                    self.overlay.snapshot_by_prefix(&rel_pfx);
                if dirty_rows.iter().any(|d| {
                    matches!(
                        d.dirty_state,
                        DirtyStagingState::PendingUpload | DirtyStagingState::Uploading
                    )
                }) {
                    return Ok((PathBadgeStatus::Syncing, pinned, true, None));
                }
                if let Some(err_dirty) = dirty_rows.iter().find(|d| {
                    matches!(
                        d.dirty_state,
                        DirtyStagingState::Rejected | DirtyStagingState::Conflict
                    )
                }) {
                    return Ok((
                        PathBadgeStatus::Error,
                        pinned,
                        true,
                        err_dirty.last_error.clone(),
                    ));
                }
                if let Some(first_rej) = rejected_rows.first() {
                    return Ok((
                        PathBadgeStatus::Error,
                        pinned,
                        true,
                        Some(first_rej.message.clone()),
                    ));
                }

                let resident_map = self.hydration.resident_clean_bytes_by_file_id();

                let rolled = eval_dir_rollup_in_meta(
                    &meta,
                    ino,
                    &rel_pfx,
                    pinned,
                    &pinned_rows,
                    &resident_map,
                );
                Ok((rolled, pinned, true, None))
            }
        }
    }

    pub(crate) async fn set_inode_pinned(
        self: &Arc<Self>,
        ino: u64,
        pinned: bool,
    ) -> Result<(PathBadgeStatus, bool, bool), i32> {
        if ino == VIRTUAL_NOINDEX_INO || ino == VIRTUAL_ROOT_MARKER_INO {
            return Err(libc::EOPNOTSUPP);
        }
        let rec = {
            let meta = self.meta.lock().await;
            meta.get(ino).cloned().ok_or(libc::ENOENT)?
        };

        match &rec.backing {
            NodeBacking::LocalScratchFile { .. } | NodeBacking::LocalScratchFolder { .. } => {
                return Err(libc::EOPNOTSUPP);
            }
            NodeBacking::LocalDirtyOnlyFile { .. } => {
                if !pinned {
                    return Err(libc::EBUSY);
                }
            }
            NodeBacking::RemoteFile { box_id, .. } => {
                if pinned {
                    let spec = rec.remote_file_spec(self.root.id).ok_or(libc::ENOENT)?;
                    self.hydration
                        .pin_file_offline(&spec)
                        .await
                        .map_err(hydration_err_to_errno)?;
                } else {
                    self.hydration
                        .unpin_item(self.root.id, box_id)
                        .await
                        .map_err(hydration_err_to_errno)?;
                }
                self.refresh_overlay();
                self.push_kernel_inode_attr_invalidation(ino);
            }
            NodeBacking::RemoteFolder { .. } => {
                if pinned {
                    let mut folder_stack = vec![ino];
                    while let Some(cur_dir_ino) = folder_stack.pop() {
                        let (dir_box_id, dir_rel) = {
                            let meta = self.meta.lock().await;
                            let Some(drec) = meta.get(cur_dir_ino) else {
                                continue;
                            };
                            match &drec.backing {
                                NodeBacking::RemoteFolder { box_id, .. } => {
                                    (box_id.clone(), drec.rel_path.clone())
                                }
                                _ => continue,
                            }
                        };
                        self.hydration
                            .pin_folder_offline(self.root.id, &dir_box_id, &dir_rel)
                            .map_err(hydration_err_to_errno)?;

                        let child_inos = self.ensure_folder_loaded(cur_dir_ino).await?;
                        let mut child_files = Vec::new();
                        {
                            let meta = self.meta.lock().await;
                            for c_ino in child_inos {
                                let Some(crec) = meta.get(c_ino) else {
                                    continue;
                                };
                                match &crec.backing {
                                    NodeBacking::RemoteFolder { .. } => {
                                        folder_stack.push(c_ino);
                                    }
                                    NodeBacking::RemoteFile { .. } => {
                                        if let Some(spec) = crec.remote_file_spec(self.root.id) {
                                            child_files.push(spec);
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        for spec in child_files {
                            self.hydration
                                .pin_file_offline(&spec)
                                .await
                                .map_err(hydration_err_to_errno)?;
                        }
                    }
                } else {
                    let rel_pfx = rec.rel_path.clone();
                    self.hydration
                        .unpin_subtree(self.root.id, &rel_pfx)
                        .await
                        .map_err(hydration_err_to_errno)?;

                    let file_ids_to_drop: Vec<(u64, String)> = {
                        let meta = self.meta.lock().await;
                        meta.inodes
                            .values()
                            .filter(|r| is_rel_at_or_under(&r.rel_path, &rel_pfx))
                            .filter_map(|r| match &r.backing {
                                NodeBacking::RemoteFile { box_id, .. } => {
                                    Some((r.ino, box_id.clone()))
                                }
                                _ => None,
                            })
                            .collect()
                    };
                    for (f_ino, bid) in file_ids_to_drop {
                        self.hydration
                            .invalidate_file_blocks_except_etag(&bid, None);
                        self.push_kernel_inode_attr_invalidation(f_ino);
                    }
                }
                self.refresh_overlay();
            }
        }

        let (st, next_pin, is_dir, _) = self.compute_inode_badge_info(ino).await?;
        Ok((st, next_pin, is_dir))
    }

    async fn op_getxattr(&self, ino: u64, attr_name: &str, max_size: u32) -> Result<Vec<u8>, i32> {
        if ino == VIRTUAL_NOINDEX_INO || ino == VIRTUAL_ROOT_MARKER_INO {
            return Err(libc::ENODATA);
        }

        if attr_name == XDG_ROBOTS_INDEX_XATTR {
            let is_dir = if ino == FUSE_ROOT_ID {
                true
            } else {
                let meta = self.meta.lock().await;
                meta.get(ino).ok_or(libc::ENOENT)?.is_dir()
            };
            if is_dir {
                return encode_xattr_reply(b"false", max_size);
            }
            return Err(libc::ENODATA);
        }

        if attr_name == XATTR_OPENBOXSYNC_STATUS {
            let (status, _, _, _) = self.compute_inode_badge_info(ino).await?;
            return encode_xattr_reply(status.as_str().as_bytes(), max_size);
        }

        if attr_name == XATTR_OPENBOXSYNC_PIN {
            let (_, pinned, _, _) = self.compute_inode_badge_info(ino).await?;
            let val: &[u8] = if pinned { b"1" } else { b"0" };
            return encode_xattr_reply(val, max_size);
        }

        Err(libc::ENODATA)
    }

    async fn op_listxattr(&self, ino: u64, max_size: u32) -> Result<Vec<u8>, i32> {
        if ino != VIRTUAL_NOINDEX_INO
            && ino != VIRTUAL_ROOT_MARKER_INO
            && ino != FUSE_ROOT_ID
            && !self.meta.lock().await.inodes.contains_key(&ino)
        {
            return Err(libc::ENOENT);
        }
        // Do not advertise virtual read-only `user.openboxsync.*` / `user.xdg.robots.index` xattrs
        // in `listxattr` so `cp -a`, cross-mount `mv`, and `rsync -X` succeed cleanly without
        // attempting `setxattr` on read-only virtual status attributes (explicit `getxattr` /
        // `setxattr("user.openboxsync.pin", ...)` continue working normally).
        encode_xattr_reply(b"", max_size)
    }

    async fn op_setxattr(
        self: &Arc<Self>,
        ino: u64,
        attr_name: &str,
        value: &[u8],
        flags: u32,
    ) -> Result<(), i32> {
        if attr_name == XATTR_OPENBOXSYNC_STATUS {
            return Err(libc::EACCES);
        }
        if attr_name != XATTR_OPENBOXSYNC_PIN {
            return Err(libc::EOPNOTSUPP);
        }
        if (flags & (libc::XATTR_CREATE as u32)) != 0 {
            return Err(libc::EEXIST);
        }
        let raw = std::str::from_utf8(value)
            .map_err(|_| libc::EINVAL)?
            .trim()
            .to_ascii_lowercase();
        let want_pinned = match raw.as_str() {
            "1" | "true" | "pinned" | "yes" | "on" => true,
            "0" | "false" | "unpinned" | "online_only" | "no" | "off" => false,
            _ => return Err(libc::EINVAL),
        };
        let _ = self.set_inode_pinned(ino, want_pinned).await?;
        Ok(())
    }

    async fn op_removexattr(self: &Arc<Self>, ino: u64, attr_name: &str) -> Result<(), i32> {
        if attr_name != XATTR_OPENBOXSYNC_PIN {
            return Err(libc::EOPNOTSUPP);
        }
        let _ = self.set_inode_pinned(ino, false).await?;
        Ok(())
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
                    let mut invals = Vec::new();
                    {
                        let mut meta = self.meta.lock().await;
                        let mut off = size_of::<FuseBatchForgetIn>();
                        for _ in 0..batch.count {
                            if off + size_of::<FuseForgetOne>() > body.len() {
                                break;
                            }
                            let one: FuseForgetOne = unsafe { read_pod_unaligned(body, off) };
                            invals.extend(meta.forget(one.nodeid, one.nlookup));
                            off += size_of::<FuseForgetOne>();
                        }
                    }
                    self.push_kernel_entry_invalidations(invals);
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
            FUSE_INIT => {
                let Some(init_in) = try_read_pod::<FuseInitPrefixIn>(body) else {
                    write_fuse_error(fuse_fd, header.unique, libc::EINVAL);
                    return;
                };
                if init_in.major < FUSE_KERNEL_VERSION {
                    write_fuse_error(fuse_fd, header.unique, libc::EPROTO);
                    return;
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
