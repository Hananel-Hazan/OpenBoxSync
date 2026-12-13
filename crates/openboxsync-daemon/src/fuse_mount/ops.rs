//! Core `OnlineOnlyFs` FUSE request dispatcher and POSIX filesystem operations.

use super::meta_cache::{
    current_unix_ns, eval_dir_rollup_in_meta, is_rel_at_or_under, join_rel, normalize_rel,
    split_ns, split_parent_and_name, CachedDirListing, InodeRecord, MetadataTable, NodeBacking,
};
use super::overlay_index::OnlineOverlayIndex;
use super::protocol::{
    append_fuse_dirent, box_api_err_to_errno, encode_xattr_reply, hydration_err_to_errno,
    io_err_to_errno, parse_cstr, parse_two_cstrs, pod_to_bytes, read_pod_unaligned, statvfs_bytes,
    try_read_pod, write_fuse_error, write_fuse_reply, FuseAttr, FuseAttrOut, FuseBatchForgetIn,
    FuseCreateIn, FuseCreateOut, FuseEntryOut, FuseFlushIn, FuseForgetIn, FuseForgetOne,
    FuseFsyncIn, FuseGetxattrIn, FuseInHeader, FuseInitOut, FuseInitPrefixIn, FuseInterruptIn,
    FuseKstatfs, FuseMkdirIn, FuseMknodIn, FuseOpenIn, FuseOpenOut, FuseReadIn, FuseReleaseIn,
    FuseRename2In, FuseRenameIn, FuseSetattrIn, FuseSetxattrCompatIn, FuseStatfsOut, FuseWriteIn,
    FuseWriteOut, FATTR_FH, FATTR_MTIME, FATTR_MTIME_NOW, FATTR_SIZE, FUSE_ACCESS, FUSE_ASYNC_READ,
    FUSE_ATOMIC_O_TRUNC, FUSE_AUTO_INVAL_DATA, FUSE_BATCH_FORGET, FUSE_BIG_WRITES, FUSE_CREATE,
    FUSE_DESTROY, FUSE_FLUSH, FUSE_FORGET, FUSE_FSYNC, FUSE_FSYNCDIR, FUSE_GETATTR, FUSE_GETXATTR,
    FUSE_INIT, FUSE_INTERRUPT, FUSE_KERNEL_VERSION, FUSE_LISTXATTR, FUSE_LOOKUP, FUSE_MAX_PAGES,
    FUSE_MAX_WRITE_BYTES, FUSE_MKDIR, FUSE_MKNOD, FUSE_OPEN, FUSE_OPENDIR, FUSE_PARALLEL_DIROPS,
    FUSE_READ, FUSE_READDIR, FUSE_RELEASE, FUSE_RELEASEDIR, FUSE_REMOVEXATTR, FUSE_RENAME,
    FUSE_RENAME2, FUSE_RMDIR, FUSE_ROOT_ID, FUSE_SETATTR, FUSE_SETXATTR, FUSE_STATFS,
    FUSE_SUPPORTED_MINOR_VERSION, FUSE_SYNCFS, FUSE_UNLINK, FUSE_WRITE, RENAME_EXCHANGE,
    RENAME_NOREPLACE, VIRTUAL_NOINDEX_INO, VIRTUAL_ROOT_MARKER_INO,
};
use super::{
    read_proc_caller_comm, OnlineOnlyMountConfig, VIRTUAL_NOINDEX_FILENAME, XDG_ROBOTS_INDEX_XATTR,
};
use crate::notifications::{NotificationUrgency, Notifier};
use chrono::Utc;
use openboxsync_core::box_api::{BoxApiClient, BoxApiError, BoxEntry, BoxEvent};
use openboxsync_core::db::{DirtyStagingState, HydrationSettings, ItemType, StateStore, SyncRoot};
use openboxsync_core::hydration::{
    DirtyFlushOutcome, HydrationCacheManager, RemoteFileSpec, WritableStagingHandle,
};
use openboxsync_core::ignore::IgnoreFilter;
use openboxsync_core::ipc::{PathBadgeStatus, XATTR_OPENBOXSYNC_PIN, XATTR_OPENBOXSYNC_STATUS};
use openboxsync_core::startup::{LEGACY_ROOT_MARKER_FILENAME, ROOT_MARKER_FILENAME};
use openboxsync_core::transfers::parse_rfc3339_to_system_time;
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::mem::size_of;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{watch, Mutex};

#[derive(Clone)]
pub(crate) enum OpenFileHandle {
    ReadOnlyVirtual {
        data: Arc<Vec<u8>>,
    },
    ReadOnlyCloud {
        ino: u64,
        spec: RemoteFileSpec,
    },
    ReadOnlyLocalDirty {
        ino: u64,
        rel_path: String,
    },
    WritableStaging {
        ino: u64,
        writer: Arc<Mutex<Option<WritableStagingHandle>>>,
        is_new_unlinked_box_id: bool,
    },
    LocalScratch {
        ino: u64,
        file: Arc<StdMutex<fs::File>>,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct DirEntrySnapshot {
    pub ino: u64,
    pub name: String,
    pub dt_type: u32,
}

pub(crate) struct ActiveHydrationProgress {
    pub file_name: String,
    pub total_bytes: u64,
    pub hydrated_bytes: u64,
    pub notified_half: bool,
    pub notified_done: bool,
    pub cancelled: bool,
    pub cancel_tx: watch::Sender<bool>,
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
    pub(crate) root_marker_bytes: Arc<Vec<u8>>,
    pub(crate) initial_root_boxignore: Option<String>,
    pub(crate) overlay: OnlineOverlayIndex,
    pub(crate) meta: Mutex<MetadataTable>,
    pub(crate) dir_fetch_inflight:
        StdMutex<HashMap<String, Arc<watch::Sender<Option<DirFetchOutcome>>>>>,
    pub(crate) next_fh: AtomicU64,
    pub(crate) file_handles: Mutex<HashMap<u64, OpenFileHandle>>,
    pub(crate) dir_handles: Mutex<HashMap<u64, Vec<DirEntrySnapshot>>>,
    pub(crate) in_flight_requests: StdMutex<HashMap<u64, watch::Sender<bool>>>,
    pub(crate) active_hydrations: Mutex<HashMap<String, ActiveHydrationProgress>>,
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
        shutdown_rx: watch::Receiver<bool>,
    ) -> Arc<Self> {
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let meta = MetadataTable::new(&root.box_folder_id, config.max_metadata_entries);
        let overlay = OnlineOverlayIndex::load_from_store(&store, root.id);

        Arc::new(Self {
            root,
            store,
            client,
            hydration,
            notifier,
            config,
            uid,
            gid,
            root_marker_bytes: Arc::new(root_marker_bytes),
            initial_root_boxignore,
            overlay,
            meta: Mutex::new(meta),
            dir_fetch_inflight: StdMutex::new(HashMap::new()),
            next_fh: AtomicU64::new(1),
            file_handles: Mutex::new(HashMap::new()),
            dir_handles: Mutex::new(HashMap::new()),
            in_flight_requests: StdMutex::new(HashMap::new()),
            active_hydrations: Mutex::new(HashMap::new()),
            pending_new_flushes: StdMutex::new(HashMap::new()),
            flush_seq: AtomicU64::new(1),
            shutdown_rx,
            background_flushes: StdMutex::new(Vec::new()),
        })
    }

    pub(crate) fn refresh_overlay(&self) {
        self.overlay.refresh_from_store(&self.store);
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

    fn load_ignore_filter(&self) -> IgnoreFilter {
        self.store
            .load_online_root_ignore_filter(self.root.id, self.initial_root_boxignore.as_deref())
            .unwrap_or_default()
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
        let cancelled_name = {
            let mut guard = self.active_hydrations.lock().await;
            if let Some(entry) = guard.get_mut(box_file_id) {
                entry.cancelled = true;
                let _ = entry.cancel_tx.send(true);
                Some(entry.file_name.clone())
            } else {
                None
            }
        };
        if let Some(name) = cancelled_name {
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
            let mut meta = self.meta.lock().await;
            meta.invalidate_all_dirs();
            return;
        }

        let mut folders_to_invalidate: HashSet<String> = HashSet::new();
        let mut invalidate_all = false;
        let mut updated_files: Vec<(String, Option<String>)> = Vec::new();

        {
            let meta = self.meta.lock().await;
            for ev in events {
                let Some(ref src) = ev.source else {
                    invalidate_all = true;
                    break;
                };
                if let Some(ref p) = src.parent {
                    if !p.id.is_empty() {
                        folders_to_invalidate.insert(p.id.clone());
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

        let mut meta = self.meta.lock().await;
        if invalidate_all {
            meta.invalidate_all_dirs();
        } else {
            for fid in folders_to_invalidate {
                meta.invalidate_folder_by_box_id(&fid);
            }
        }
    }

    // --- Attribute Construction (Zero SQLite Locks via `OnlineOverlayIndex`) ---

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

    fn build_attr_for_record(&self, rec: &InodeRecord) -> FuseAttr {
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
                    nlink: 2,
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
                    nlink: 1,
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
                    nlink: 1,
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
                    nlink: 1,
                    uid: self.uid,
                    gid: self.gid,
                    rdev: 0,
                    blksize: 4096,
                    flags: 0,
                }
            }
        }
    }

    fn make_entry_out(attr: FuseAttr) -> FuseEntryOut {
        FuseEntryOut {
            nodeid: attr.ino,
            generation: 1,
            entry_valid: 0,
            attr_valid: 0,
            entry_valid_nsec: 0,
            attr_valid_nsec: 0,
            attr,
        }
    }

    // --- Lazy Directory Fetching & Overlay Merging ---

    async fn ensure_folder_cached(&self, folder_ino: u64) -> Result<(String, bool), i32> {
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

                if let Some(cached) = meta.dir_cache.get(&folder_ino) {
                    if cached.fetched_at.elapsed() < self.config.dir_cache_ttl {
                        return Ok((rec.rel_path, false));
                    }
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
                            if let Some(cached) = meta.dir_cache.get(&folder_ino) {
                                if cached.fetched_at.elapsed() < self.config.dir_cache_ttl {
                                    return Ok((folder_rel_path, false));
                                }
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
                    let ignore = self.load_ignore_filter();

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

                            seen_remote_ids.insert(entry.id);
                            let child_ino =
                                meta.upsert_node(folder_ino, entry.name, child_rel, backing);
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
                            meta.remove_inode_if_safe(s_ino);
                        }

                        meta.dir_cache.insert(
                            folder_ino,
                            CachedDirListing {
                                child_inos: remote_child_inos,
                                fetched_at: Instant::now(),
                            },
                        );
                    }

                    dir_guard.finish(DirFetchOutcome::Ready);
                    return Ok((folder_rel_path, false));
                }
            }
        }
    }

    async fn ensure_folder_loaded(&self, folder_ino: u64) -> Result<Vec<u64>, i32> {
        let (folder_rel_path, is_scratch) = self.ensure_folder_cached(folder_ino).await?;
        let mut meta = self.meta.lock().await;
        if is_scratch {
            let children: Vec<u64> = meta
                .children_by_parent
                .get(&folder_ino)
                .into_iter()
                .flat_map(|set| set.iter().copied())
                .filter(|&c| c != folder_ino)
                .collect();
            return Ok(children);
        }
        Ok(self.collect_folder_children_with_local_overlays(
            &mut meta,
            folder_ino,
            &folder_rel_path,
        ))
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
            if meta.by_rel_path.contains_key(&d.rel_path) {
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
            .filter(|&c| c != folder_ino)
            .collect();
        inos.sort_by(|a, b| {
            let na = meta.get(*a).map(|r| r.name.as_str()).unwrap_or("");
            let nb = meta.get(*b).map(|r| r.name.as_str()).unwrap_or("");
            na.cmp(nb)
        });
        inos
    }

    // --- FUSE Operation Handlers ---

    async fn op_lookup(&self, parent_ino: u64, name: &str) -> Result<FuseEntryOut, i32> {
        if name.is_empty() || name.contains('/') {
            return Err(libc::EINVAL);
        }

        if parent_ino == FUSE_ROOT_ID {
            if name == VIRTUAL_NOINDEX_FILENAME {
                let attr = self.build_virtual_file_attr(VIRTUAL_NOINDEX_INO, 0, 0o444);
                return Ok(Self::make_entry_out(attr));
            }
            if name == ROOT_MARKER_FILENAME {
                let attr = self.build_virtual_file_attr(
                    VIRTUAL_ROOT_MARKER_INO,
                    self.root_marker_bytes.len() as u64,
                    0o600,
                );
                return Ok(Self::make_entry_out(attr));
            }
            if name == LEGACY_ROOT_MARKER_FILENAME {
                return Err(libc::ENOENT);
            }
        }

        let (parent_rel, is_scratch) = self.ensure_folder_cached(parent_ino).await?;
        let child_rel = join_rel(&parent_rel, name);
        let snap = {
            let mut meta = self.meta.lock().await;
            let found_ino = if let Some(&ino) = meta.by_rel_path.get(&child_rel) {
                meta.get(ino)
                    .is_some_and(|r| r.parent_ino == parent_ino && r.name == name)
                    .then_some(ino)
            } else if !is_scratch {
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
                        Some(meta.upsert_node(
                            parent_ino,
                            name.to_string(),
                            d.rel_path,
                            NodeBacking::LocalDirtyOnlyFile {
                                parent_box_id: p_box,
                            },
                        ))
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
                return Err(libc::ENOENT);
            };
            let rec = meta.get_mut(c_ino).ok_or(libc::ENOENT)?;
            rec.nlookup = rec.nlookup.saturating_add(1);
            rec.clone()
        };
        let attr = self.build_attr_for_record(&snap);
        Ok(Self::make_entry_out(attr))
    }

    async fn op_getattr(&self, ino: u64) -> Result<FuseAttrOut, i32> {
        if ino == VIRTUAL_NOINDEX_INO {
            return Ok(FuseAttrOut {
                attr_valid: 0,
                attr_valid_nsec: 0,
                dummy: 0,
                attr: self.build_virtual_file_attr(VIRTUAL_NOINDEX_INO, 0, 0o444),
            });
        }
        if ino == VIRTUAL_ROOT_MARKER_INO {
            return Ok(FuseAttrOut {
                attr_valid: 0,
                attr_valid_nsec: 0,
                dummy: 0,
                attr: self.build_virtual_file_attr(
                    VIRTUAL_ROOT_MARKER_INO,
                    self.root_marker_bytes.len() as u64,
                    0o600,
                ),
            });
        }

        let rec = {
            let mut meta = self.meta.lock().await;
            meta.get_mut(ino).cloned().ok_or(libc::ENOENT)?
        };
        Ok(FuseAttrOut {
            attr_valid: 0,
            attr_valid_nsec: 0,
            dummy: 0,
            attr: self.build_attr_for_record(&rec),
        })
    }

    async fn op_statfs(&self) -> Result<FuseStatfsOut, i32> {
        let stats = self.hydration.stats().await.map_err(|_| libc::EIO)?;
        let HydrationSettings {
            cache_dir,
            max_cache_bytes,
            ..
        } = self.hydration.settings().await;

        let bsize: u64 = 4096;
        let (disk_total_bytes, disk_avail_bytes) = statvfs_bytes(&cache_dir).unwrap_or((
            max_cache_bytes.max(bsize),
            max_cache_bytes.saturating_sub(stats.clean_cache_bytes),
        ));

        let budget_total_bytes = max_cache_bytes.min(disk_total_bytes).max(bsize);
        let budget_avail_bytes = max_cache_bytes
            .saturating_sub(stats.clean_cache_bytes)
            .min(disk_avail_bytes);

        let total_blocks = budget_total_bytes / bsize;
        let avail_blocks = budget_avail_bytes / bsize;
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

    async fn op_opendir(&self, ino: u64) -> Result<FuseOpenOut, i32> {
        let child_inos = self.ensure_folder_loaded(ino).await?;
        let mut entries = Vec::with_capacity(child_inos.len() + 3);

        let parent_ino = {
            let meta = self.meta.lock().await;
            let rec = meta.get(ino).ok_or(libc::ENOENT)?;
            if !rec.is_dir() {
                return Err(libc::ENOTDIR);
            }
            rec.parent_ino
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
                    entries.push(DirEntrySnapshot {
                        ino: c.ino,
                        name: c.name.clone(),
                        dt_type: if c.is_dir() {
                            libc::DT_DIR as u32
                        } else {
                            libc::DT_REG as u32
                        },
                    });
                }
            }
        }

        let fh = self.alloc_fh();
        self.dir_handles.lock().await.insert(fh, entries);
        Ok(FuseOpenOut {
            fh,
            open_flags: 0,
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
                    OpenFileHandle::ReadOnlyLocalDirty {
                        ino,
                        rel_path: rec.rel_path.clone(),
                    }
                }
            }
            NodeBacking::RemoteFile { .. } => {
                let spec = rec.remote_file_spec(self.root.id).ok_or(libc::ENOENT)?;
                if is_write {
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

        {
            let mut meta = self.meta.lock().await;
            if let Some(r) = meta.get_mut(ino) {
                r.open_handles += 1;
            }
        }
        let fh = self.alloc_fh();
        self.file_handles.lock().await.insert(fh, open_handle);
        Ok(FuseOpenOut {
            fh,
            open_flags: 0,
            backing_id: 0,
        })
    }

    async fn op_create(
        &self,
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
        let ignore = self.load_ignore_filter();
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

            let (ino, attr) = {
                let mut meta = self.meta.lock().await;
                let ino = meta.upsert_node(
                    parent_ino,
                    name.to_string(),
                    child_rel,
                    NodeBacking::LocalScratchFile {
                        scratch_path: scr_path.clone(),
                        size: 0,
                        modified_ns: now_ns,
                    },
                );
                let rec = meta.get_mut(ino).expect("inserted");
                rec.nlookup = rec.nlookup.saturating_add(1);
                rec.open_handles += 1;
                let snap = rec.clone();
                (ino, self.build_attr_for_record(&snap))
            };

            let fh = self.alloc_fh();
            self.file_handles.lock().await.insert(
                fh,
                OpenFileHandle::LocalScratch {
                    ino,
                    file: Arc::new(StdMutex::new(file)),
                },
            );

            return Ok(FuseCreateOut {
                entry: Self::make_entry_out(attr),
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
                .open_writable_new(self.root.id, &parent_box_id, &child_rel, truncate)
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

        let (ino, attr) = {
            let mut meta = self.meta.lock().await;
            let ino = meta.upsert_node(parent_ino, name.to_string(), child_rel, backing);
            let rec = meta.get_mut(ino).expect("inserted");
            rec.nlookup = rec.nlookup.saturating_add(1);
            rec.open_handles += 1;
            let snap = rec.clone();
            (ino, self.build_attr_for_record(&snap))
        };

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
            entry: Self::make_entry_out(attr),
            open: FuseOpenOut {
                fh,
                open_flags: 0,
                backing_id: 0,
            },
        })
    }

    async fn op_read(
        &self,
        fh: u64,
        offset: u64,
        size: u32,
        caller_pid: u32,
        mut req_cancel_rx: watch::Receiver<bool>,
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
            OpenFileHandle::ReadOnlyLocalDirty { rel_path, .. } => {
                let mut buf = vec![0u8; want];
                match self
                    .hydration
                    .read_local_or_dirty_at(self.root.id, &rel_path, offset, &mut buf)
                    .map_err(hydration_err_to_errno)?
                {
                    Some(n) => {
                        buf.truncate(n);
                        Ok(buf)
                    }
                    None => Ok(Vec::new()),
                }
            }
            OpenFileHandle::ReadOnlyCloud { spec, .. } => {
                let caller_comm = self.resolve_caller_comm(caller_pid);
                let live_spec = {
                    let meta = self.meta.lock().await;
                    meta.by_box_id
                        .get(&spec.box_file_id)
                        .and_then(|&ino| meta.get(ino))
                        .and_then(|r| r.remote_file_spec(self.root.id))
                        .unwrap_or(spec)
                };

                let track_notify = live_spec.size >= self.config.hydration_notify_threshold_bytes
                    && !self
                        .overlay
                        .is_item_pinned(Some(&live_spec.box_file_id), &live_spec.rel_path);

                let mut file_cancel_rx = if track_notify {
                    Some(self.begin_or_get_hydration_progress(&live_spec).await?)
                } else {
                    None
                };

                let mut buf = vec![0u8; want];
                let read_res = tokio::select! {
                    _ = req_cancel_rx.changed() => {
                        if *req_cancel_rx.borrow() {
                            if track_notify {
                                let _ = self.cancel_hydration(&live_spec.box_file_id).await;
                            }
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
                    res = self.hydration.read_at_for_caller(
                        &live_spec,
                        offset,
                        &mut buf,
                        caller_comm.as_deref(),
                    ) => res,
                };

                let n = read_res.map_err(hydration_err_to_errno)?;
                buf.truncate(n);

                if track_notify && n > 0 {
                    self.advance_hydration_progress(&live_spec, offset + n as u64, n as u64)
                        .await;
                }
                Ok(buf)
            }
        }
    }

    async fn begin_or_get_hydration_progress(
        &self,
        spec: &RemoteFileSpec,
    ) -> Result<watch::Receiver<bool>, i32> {
        let mut notify_start_name = None;
        let rx = {
            let mut guard = self.active_hydrations.lock().await;
            if let Some(existing) = guard.get(&spec.box_file_id) {
                if existing.cancelled {
                    return Err(libc::ECANCELED);
                }
                existing.cancel_tx.subscribe()
            } else {
                let (_, base_name) = split_parent_and_name(&spec.rel_path);
                let display_name = if base_name.is_empty() {
                    spec.rel_path.clone()
                } else {
                    base_name.to_string()
                };
                let (tx, rx) = watch::channel(false);
                notify_start_name = Some(display_name.clone());
                guard.insert(
                    spec.box_file_id.clone(),
                    ActiveHydrationProgress {
                        file_name: display_name,
                        total_bytes: spec.size,
                        hydrated_bytes: 0,
                        notified_half: false,
                        notified_done: false,
                        cancelled: false,
                        cancel_tx: tx,
                    },
                );
                rx
            }
        };

        if let Some(name) = notify_start_name {
            self.notifier
                .notify(
                    "Hydrating Online-Only File",
                    &format!(
                        "Downloading '{name}' (0% of {} MiB)...",
                        (spec.size / (1024 * 1024)).max(1)
                    ),
                    NotificationUrgency::Low,
                )
                .await;
        }
        Ok(rx)
    }

    async fn advance_hydration_progress(
        &self,
        spec: &RemoteFileSpec,
        end_offset: u64,
        delta_bytes: u64,
    ) {
        enum Milestone {
            None,
            Half(String),
            Done(String),
        }

        let milestone = {
            let mut guard = self.active_hydrations.lock().await;
            let Some(entry) = guard.get_mut(&spec.box_file_id) else {
                return;
            };
            entry.hydrated_bytes = entry
                .hydrated_bytes
                .saturating_add(delta_bytes)
                .min(entry.total_bytes);
            let name = entry.file_name.clone();
            if !entry.notified_done
                && (end_offset >= entry.total_bytes || entry.hydrated_bytes >= entry.total_bytes)
            {
                entry.notified_done = true;
                let out = Milestone::Done(name);
                guard.remove(&spec.box_file_id);
                out
            } else if !entry.notified_half && entry.hydrated_bytes * 2 >= entry.total_bytes {
                entry.notified_half = true;
                Milestone::Half(name)
            } else {
                Milestone::None
            }
        };

        match milestone {
            Milestone::Half(name) => {
                self.notifier
                    .notify(
                        "Hydrating Online-Only File",
                        &format!("Downloading '{name}' (50%)..."),
                        NotificationUrgency::Low,
                    )
                    .await;
            }
            Milestone::Done(name) => {
                self.notifier
                    .notify(
                        "Online-Only File Ready",
                        &format!("Finished streaming '{name}'."),
                        NotificationUrgency::Low,
                    )
                    .await;
            }
            Milestone::None => {}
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
            OpenFileHandle::LocalScratch { ino, file, .. } => {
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

    async fn op_setattr(&self, ino: u64, setattr: &FuseSetattrIn) -> Result<FuseAttrOut, i32> {
        if ino == VIRTUAL_NOINDEX_INO || ino == VIRTUAL_ROOT_MARKER_INO {
            return Err(libc::EACCES);
        }

        if (setattr.valid & FATTR_SIZE) != 0 {
            let new_size = setattr.size;
            let mut handled_via_fh = false;

            if (setattr.valid & FATTR_FH) != 0 {
                let fh_opt = self.file_handles.lock().await.get(&setattr.fh).cloned();
                if let Some(OpenFileHandle::WritableStaging {
                    ino: h_ino, writer, ..
                }) = fh_opt
                {
                    let mut guard = writer.lock().await;
                    if guard.is_none() {
                        if let Ok(reopened) = self.reopen_writable_staging_for_ino(h_ino).await {
                            *guard = Some(reopened);
                        }
                    }
                    if let Some(ref w) = *guard {
                        w.set_len(new_size).map_err(hydration_err_to_errno)?;
                        handled_via_fh = true;
                    }
                } else if let Some(OpenFileHandle::LocalScratch { file, .. }) = fh_opt {
                    let f = file.lock().unwrap_or_else(|e| e.into_inner());
                    f.set_len(new_size).map_err(io_err_to_errno)?;
                    handled_via_fh = true;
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
                        self.flush_and_sync_inode_metadata(&rec.rel_path).await;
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
            let rec = {
                let meta = self.meta.lock().await;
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
            OpenFileHandle::LocalScratch { file, .. } => {
                let f = file.lock().unwrap_or_else(|e| e.into_inner());
                f.sync_all().map_err(io_err_to_errno)?;
            }
            _ => {}
        }
        Ok(())
    }

    async fn op_flush(self: &Arc<Self>, fh: u64) -> Result<(), i32> {
        let handle = {
            let guard = self.file_handles.lock().await;
            guard.get(&fh).cloned().ok_or(libc::EBADF)?
        };

        if let OpenFileHandle::WritableStaging {
            ino,
            writer,
            is_new_unlinked_box_id,
        } = handle
        {
            let open_cnt = {
                let meta = self.meta.lock().await;
                meta.get(ino).map(|r| r.open_handles).unwrap_or(0)
            };
            if is_new_unlinked_box_id || open_cnt > 1 {
                let guard = writer.lock().await;
                if let Some(ref w) = *guard {
                    w.sync_data().map_err(hydration_err_to_errno)?;
                }
            } else {
                let closed_rel = {
                    let mut guard = writer.lock().await;
                    if let Some(w) = guard.take() {
                        let dirty = w.sync_and_close().map_err(hydration_err_to_errno)?;
                        Some(dirty.rel_path)
                    } else {
                        None
                    }
                };
                if let Some(rel) = closed_rel {
                    self.refresh_overlay();
                    self.flush_and_sync_inode_metadata(&rel).await;
                }
            }
        } else if let OpenFileHandle::LocalScratch { file, .. } = handle {
            let f = file.lock().unwrap_or_else(|e| e.into_inner());
            let _ = f.sync_data();
        }
        Ok(())
    }

    async fn op_release(self: &Arc<Self>, fh: u64) -> Result<(), i32> {
        let Some(handle) = self.file_handles.lock().await.remove(&fh) else {
            return Ok(());
        };

        match handle {
            OpenFileHandle::ReadOnlyVirtual { .. } => {}
            OpenFileHandle::ReadOnlyCloud { ino, spec } => {
                let remaining_open = {
                    let mut meta = self.meta.lock().await;
                    if let Some(rec) = meta.get_mut(ino) {
                        rec.open_handles = rec.open_handles.saturating_sub(1);
                        rec.open_handles
                    } else {
                        0
                    }
                };
                if remaining_open == 0 {
                    self.active_hydrations
                        .lock()
                        .await
                        .remove(&spec.box_file_id);
                }
            }
            OpenFileHandle::ReadOnlyLocalDirty { ino, .. }
            | OpenFileHandle::LocalScratch { ino, .. } => {
                let mut meta = self.meta.lock().await;
                if let Some(rec) = meta.get_mut(ino) {
                    rec.open_handles = rec.open_handles.saturating_sub(1);
                }
            }
            OpenFileHandle::WritableStaging {
                ino,
                writer,
                is_new_unlinked_box_id,
            } => {
                {
                    let mut meta = self.meta.lock().await;
                    if let Some(rec) = meta.get_mut(ino) {
                        rec.open_handles = rec.open_handles.saturating_sub(1);
                    }
                }
                let closed_rel = {
                    let mut guard = writer.lock().await;
                    if let Some(w) = guard.take() {
                        match w.sync_and_close() {
                            Ok(dirty) => Some(dirty.rel_path),
                            Err(err) => {
                                tracing::warn!(error = %err, "failed closing writable staging handle");
                                None
                            }
                        }
                    } else {
                        None
                    }
                };
                if let Some(rel) = closed_rel {
                    self.refresh_overlay();
                    if is_new_unlinked_box_id {
                        self.schedule_coalesced_new_file_flush(rel);
                    } else {
                        let fs_clone = Arc::clone(self);
                        let mut shutdown = self.shutdown_rx.clone();
                        let handle = tokio::spawn(async move {
                            if *shutdown.borrow() {
                                return;
                            }
                            tokio::select! {
                                biased;
                                _ = shutdown.wait_for(|v| *v) => {}
                                _ = fs_clone.flush_and_sync_inode_metadata(&rel) => {}
                            }
                        });
                        self.register_background_flush(handle);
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

    async fn flush_and_sync_inode_metadata(&self, rel_path: &str) -> bool {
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
                let mut meta = self.meta.lock().await;
                if let Some(ref rem) = remote_entry {
                    if let Some(&ino) = meta.by_box_id.get(&rem.id) {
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
                        meta.upsert_node(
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
                    }
                }
                let (parent_rel, ro_name) = split_parent_and_name(&preserved_rel_path);
                if let Some(&p_ino) = meta.by_rel_path.get(parent_rel) {
                    let p_box = match meta.get(p_ino).map(|r| &r.backing) {
                        Some(NodeBacking::RemoteFolder { box_id, .. }) => box_id.clone(),
                        _ => self.root.box_folder_id.clone(),
                    };
                    meta.upsert_node(
                        p_ino,
                        ro_name.to_string(),
                        preserved_rel_path,
                        NodeBacking::LocalDirtyOnlyFile {
                            parent_box_id: p_box,
                        },
                    );
                }
                false
            }
            Ok(DirtyFlushOutcome::Conflict {
                conflicted_copy_entry,
                ..
            }) => {
                let mut meta = self.meta.lock().await;
                let (parent_rel, _) = split_parent_and_name(&norm_rel);
                if let Some(&p_ino) = meta.by_rel_path.get(parent_rel) {
                    meta.invalidate_folder_by_ino(p_ino);
                    if let Some(conf) = conflicted_copy_entry {
                        let conf_rel = join_rel(parent_rel, &conf.name);
                        let p_box = conf
                            .parent
                            .as_ref()
                            .map(|p| p.id.clone())
                            .unwrap_or_else(|| self.root.box_folder_id.clone());
                        meta.upsert_node(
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
                    }
                }
                false
            }
            Ok(DirtyFlushOutcome::Rejected { .. } | DirtyFlushOutcome::SkippedOpenHandle) => false,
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
        let mut meta = self.meta.lock().await;
        let mod_ns = entry
            .effective_modified_at()
            .and_then(parse_rfc3339_to_system_time)
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as i64)
            .unwrap_or_else(current_unix_ns);

        if let Some(&existing_ino) = meta.by_box_id.get(&entry.id) {
            if let Some(existing_rec) = meta.get(existing_ino).cloned() {
                let parent_box_id = entry
                    .parent
                    .as_ref()
                    .map(|p| p.id.clone())
                    .filter(|s| !s.is_empty())
                    .or_else(
                        || match meta.get(existing_rec.parent_ino).map(|r| &r.backing) {
                            Some(NodeBacking::RemoteFolder { box_id, .. }) => Some(box_id.clone()),
                            _ => None,
                        },
                    )
                    .unwrap_or_else(|| self.root.box_folder_id.clone());
                meta.upsert_node(
                    existing_rec.parent_ino,
                    existing_rec.name,
                    existing_rec.rel_path,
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
                return;
            }
        }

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
            meta.invalidate_all_dirs();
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
            meta.invalidate_folder_by_ino(parent_ino);
            return;
        }

        meta.upsert_node(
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
    }

    async fn op_mkdir(&self, parent_ino: u64, name: &str) -> Result<FuseEntryOut, i32> {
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
        let ignore = self.load_ignore_filter();
        if parent_box_id.is_empty() || ignore.should_ignore_local(&child_rel, true) {
            let mut meta = self.meta.lock().await;
            let ino = meta.upsert_node(
                parent_ino,
                name.to_string(),
                child_rel,
                NodeBacking::LocalScratchFolder {
                    modified_ns: current_unix_ns(),
                },
            );
            let rec = meta.get_mut(ino).expect("inserted");
            rec.nlookup = rec.nlookup.saturating_add(1);
            let snap = rec.clone();
            return Ok(Self::make_entry_out(self.build_attr_for_record(&snap)));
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

        let mut meta = self.meta.lock().await;
        let ino = meta.upsert_node(
            parent_ino,
            created.name,
            child_rel,
            NodeBacking::RemoteFolder {
                box_id: created.id,
                etag: created.etag,
                modified_ns: mod_ns,
            },
        );
        let rec = meta.get_mut(ino).expect("inserted");
        rec.nlookup = rec.nlookup.saturating_add(1);
        let snap = rec.clone();
        Ok(Self::make_entry_out(self.build_attr_for_record(&snap)))
    }

    async fn op_unlink(&self, parent_ino: u64, name: &str) -> Result<(), i32> {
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

        match &target_rec.backing {
            NodeBacking::LocalScratchFile { scratch_path, .. } => {
                let _ = fs::remove_file(scratch_path);
            }
            NodeBacking::LocalDirtyOnlyFile { .. } => {
                let _ = self
                    .hydration
                    .discard_dirty_staging(self.root.id, &target_rec.rel_path, None)
                    .await;
                self.refresh_overlay();
            }
            NodeBacking::RemoteFile { box_id, etag, .. } => {
                match self.client.delete_file(box_id, etag.as_deref()).await {
                    Ok(()) | Err(BoxApiError::NotFound(_)) => {}
                    Err(err) => return Err(box_api_err_to_errno(err)),
                }
                let _ = self
                    .hydration
                    .discard_dirty_staging(self.root.id, &target_rec.rel_path, Some(box_id))
                    .await;
                let _ = self.hydration.unpin_item(self.root.id, box_id).await;
                self.hydration
                    .invalidate_file_blocks_except_etag(box_id, None);
                self.refresh_overlay();
            }
            _ => return Err(libc::EISDIR),
        }

        let mut meta = self.meta.lock().await;
        meta.remove_inode_completely(target_rec.ino);
        Ok(())
    }

    async fn op_rmdir(&self, parent_ino: u64, name: &str) -> Result<(), i32> {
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

        match &target_rec.backing {
            NodeBacking::LocalScratchFolder { .. } => {
                let has_children = {
                    let meta = self.meta.lock().await;
                    meta.inodes
                        .values()
                        .any(|r| r.ino != target_rec.ino && r.parent_ino == target_rec.ino)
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

        let mut meta = self.meta.lock().await;
        meta.remove_inode_completely(target_rec.ino);
        Ok(())
    }

    async fn op_rename(
        &self,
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
            let src = meta.get(src_ino).cloned().ok_or(libc::ENOENT)?;
            let dst = meta
                .by_rel_path
                .get(&dst_rel)
                .and_then(|&ino| meta.get(ino))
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
        let ignore = self.load_ignore_filter();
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

        // Case 1: Source is a local-only editor scratch file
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
                    meta.remove_inode_completely(dst.ino);
                }
                meta.remove_inode_completely(src_rec.ino);
                meta.upsert_node(
                    new_parent_ino,
                    new_name.to_string(),
                    dst_rel,
                    NodeBacking::LocalScratchFile {
                        scratch_path: scratch_path.clone(),
                        size,
                        modified_ns,
                    },
                );
                return Ok(());
            }

            let adopted = self
                .hydration
                .adopt_scratch_into_dirty_staging(
                    self.root.id,
                    &dst_parent_box_id,
                    &dst_rel,
                    scratch_path,
                    dst_target_spec.as_ref(),
                )
                .await
                .map_err(hydration_err_to_errno)?;
            self.refresh_overlay();

            {
                let mut meta = self.meta.lock().await;
                meta.remove_inode_completely(src_rec.ino);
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
                meta.upsert_node(
                    new_parent_ino,
                    new_name.to_string(),
                    dst_rel.clone(),
                    backing,
                );
            }

            self.flush_and_sync_inode_metadata(&dst_rel).await;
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
                if let Some(src_d) = self.overlay.get_dirty_by_rel(&src_rec.rel_path) {
                    let _ = fs::copy(&src_d.staging_path, &scr_path);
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
                let scr_len = fs::metadata(&scr_path).map(|m| m.len()).unwrap_or(0);
                let mut meta = self.meta.lock().await;
                meta.remove_inode_completely(src_rec.ino);
                meta.upsert_node(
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
                let prev_open_handles = meta
                    .remove_inode_completely(src_rec.ino)
                    .map(|r| r.open_handles)
                    .unwrap_or(0);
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
                let upserted_ino = meta.upsert_node(
                    new_parent_ino,
                    new_name.to_string(),
                    dst_rel.clone(),
                    backing,
                );
                if prev_open_handles > 0 {
                    if let Some(rec) = meta.inodes.get_mut(&upserted_ino) {
                        rec.open_handles = rec.open_handles.saturating_add(prev_open_handles);
                    }
                }
                upserted_ino
            };
            self.retarget_open_handle_inos(src_rec.ino, new_ino).await;

            if self.hydration.writer_count_for_path(self.root.id, &dst_rel) == 0 {
                let uploaded = self.flush_and_sync_inode_metadata(&dst_rel).await;
                if uploaded {
                    if let Some(old_bid) = superseded_remote_id {
                        let _ = self.client.delete_file(&old_bid, None).await;
                    }
                }
            }
            return Ok(());
        }

        // Case 3: Clean `RemoteFile` rename/move
        if let Some(src_spec) = src_rec.remote_file_spec(self.root.id) {
            if let Some(ref target_spec) = dst_target_spec {
                let w = self
                    .hydration
                    .open_writable_existing(&src_spec, false)
                    .await
                    .map_err(hydration_err_to_errno)?;
                let _ = w.sync_and_close().map_err(hydration_err_to_errno)?;
                let _ = self
                    .hydration
                    .rebind_dirty_staging_target(
                        self.root.id,
                        &src_rec.rel_path,
                        &dst_rel,
                        &dst_parent_box_id,
                        Some(target_spec),
                    )
                    .await
                    .map_err(hydration_err_to_errno)?;
                self.refresh_overlay();
                let uploaded = self.flush_and_sync_inode_metadata(&dst_rel).await;
                if uploaded {
                    let _ = self
                        .client
                        .delete_file(&src_spec.box_file_id, src_spec.etag.as_deref())
                        .await;
                    let mut meta = self.meta.lock().await;
                    meta.remove_inode_completely(src_rec.ino);
                }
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
            let mod_ns = moved
                .effective_modified_at()
                .and_then(parse_rfc3339_to_system_time)
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos() as i64)
                .unwrap_or_else(current_unix_ns);

            let moved_cmod = moved.effective_modified_at().map(str::to_string);
            let mut meta = self.meta.lock().await;
            meta.upsert_node(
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

            let mut meta = self.meta.lock().await;
            meta.upsert_node(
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
            meta.invalidate_all_dirs();
            return Ok(());
        }

        Err(libc::EINVAL)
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
            if let OpenFileHandle::WritableStaging { writer, .. } = handle {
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
        }
    }

    async fn retarget_open_handle_inos(&self, old_ino: u64, new_ino: u64) {
        if old_ino == new_ino {
            return;
        }
        let mut handles = self.file_handles.lock().await;
        for handle in handles.values_mut() {
            match handle {
                OpenFileHandle::WritableStaging { ino, .. }
                | OpenFileHandle::ReadOnlyCloud { ino, .. }
                | OpenFileHandle::ReadOnlyLocalDirty { ino, .. }
                | OpenFileHandle::LocalScratch { ino, .. }
                    if *ino == old_ino =>
                {
                    *ino = new_ino;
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
            if let OpenFileHandle::WritableStaging {
                ino,
                writer,
                is_new_unlinked_box_id,
            } = handle
            {
                if *ino == src_ino {
                    *is_new_unlinked_box_id = still_unlinked_box_id;
                    let mut w_guard = writer.lock().await;
                    if let Some(ref mut w) = *w_guard {
                        w.update_rel_path(new_rel_path);
                    }
                }
            }
        }
    }

    pub(crate) async fn resolve_ino_for_rel_path(&self, rel_path: &str) -> Result<u64, i32> {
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
                child_inos
                    .into_iter()
                    .find(|&c_ino| meta.get(c_ino).is_some_and(|r| r.name == part))
            };
            cur_ino = next_opt.ok_or(libc::ENOENT)?;
        }
        Ok(cur_ino)
    }

    pub(crate) async fn compute_inode_badge_info(
        &self,
        ino: u64,
    ) -> Result<(PathBadgeStatus, bool, bool, Option<String>), i32> {
        if ino == VIRTUAL_NOINDEX_INO || ino == VIRTUAL_ROOT_MARKER_INO {
            return Ok((PathBadgeStatus::Ignored, false, false, None));
        }

        let maybe_preload_rel = {
            let meta = self.meta.lock().await;
            match meta.get(ino) {
                Some(rec)
                    if matches!(rec.backing, NodeBacking::RemoteFolder { .. })
                        && !meta.dir_cache.contains_key(&ino) =>
                {
                    Some(rec.rel_path.clone())
                }
                _ => None,
            }
        };
        if let Some(rel_pfx) = maybe_preload_rel {
            let (_, _, pinned_under) = self.overlay.snapshot_by_prefix(&rel_pfx);
            if !pinned_under.is_empty() {
                let _ =
                    tokio::time::timeout(Duration::from_secs(2), self.ensure_folder_loaded(ino))
                        .await;
            }
        }

        let active_hyd_ids: HashSet<String> = {
            let guard = self.active_hydrations.lock().await;
            guard
                .iter()
                .filter(|(_, p)| !p.cancelled)
                .map(|(k, _)| k.clone())
                .collect()
        };

        let meta = self.meta.lock().await;
        let rec = meta.get(ino).ok_or(libc::ENOENT)?;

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
                if self
                    .store
                    .has_active_transfer_sessions_by_prefix(self.root.id, &rec.rel_path, Utc::now())
                    .unwrap_or(false)
                {
                    return Ok((PathBadgeStatus::Syncing, pinned, false, None));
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
        &self,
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

                    let file_ids_to_drop: Vec<String> = {
                        let meta = self.meta.lock().await;
                        meta.inodes
                            .values()
                            .filter(|r| is_rel_at_or_under(&r.rel_path, &rel_pfx))
                            .filter_map(|r| match &r.backing {
                                NodeBacking::RemoteFile { box_id, .. } => Some(box_id.clone()),
                                _ => None,
                            })
                            .collect()
                    };
                    for bid in file_ids_to_drop {
                        self.hydration
                            .invalidate_file_blocks_except_etag(&bid, None);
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
        if ino == VIRTUAL_NOINDEX_INO || ino == VIRTUAL_ROOT_MARKER_INO {
            return encode_xattr_reply(b"", max_size);
        }

        let is_dir = if ino == FUSE_ROOT_ID {
            true
        } else {
            let meta = self.meta.lock().await;
            meta.get(ino).ok_or(libc::ENOENT)?.is_dir()
        };

        let list_bytes: &[u8] = if is_dir {
            b"user.xdg.robots.index\0user.openboxsync.status\0user.openboxsync.pin\0"
        } else {
            b"user.openboxsync.status\0user.openboxsync.pin\0"
        };
        encode_xattr_reply(list_bytes, max_size)
    }

    async fn op_setxattr(
        &self,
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

    async fn op_removexattr(&self, ino: u64, attr_name: &str) -> Result<(), i32> {
        if attr_name != XATTR_OPENBOXSYNC_PIN {
            return Err(libc::EOPNOTSUPP);
        }
        let _ = self.set_inode_pinned(ino, false).await?;
        Ok(())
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
                    self.meta.lock().await.forget(header.nodeid, arg.nlookup);
                }
                return;
            }
            FUSE_BATCH_FORGET => {
                if let Some(batch) = try_read_pod::<FuseBatchForgetIn>(body) {
                    let mut meta = self.meta.lock().await;
                    let mut off = size_of::<FuseBatchForgetIn>();
                    for _ in 0..batch.count {
                        if off + size_of::<FuseForgetOne>() > body.len() {
                            break;
                        }
                        let one: FuseForgetOne = unsafe { read_pod_unaligned(body, off) };
                        meta.forget(one.nodeid, one.nlookup);
                        off += size_of::<FuseForgetOne>();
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
                    | FUSE_PARALLEL_DIROPS
                    | FUSE_MAX_PAGES;
                let init_out = FuseInitOut {
                    major: FUSE_KERNEL_VERSION,
                    minor: negotiated_minor,
                    max_readahead: init_in.max_readahead.max(128 * 1024),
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
            FUSE_DESTROY | FUSE_FSYNCDIR | FUSE_SYNCFS | FUSE_ACCESS => Ok(Vec::new()),
            FUSE_LOOKUP => match parse_cstr(body) {
                Some((name, _)) => self
                    .op_lookup(header.nodeid, name)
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
                .op_opendir(header.nodeid)
                .await
                .map(|v| pod_to_bytes(&v)),
            FUSE_READDIR => match try_read_pod::<FuseReadIn>(body) {
                Some(arg) => self.op_readdir(arg.fh, arg.offset, arg.size).await,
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
                        match self
                            .op_create(header.nodeid, name, libc::O_RDWR as u32)
                            .await
                        {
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
                                self.op_setxattr(
                                    header.nodeid,
                                    attr_name,
                                    &val_slice[..val_len],
                                    arg.flags,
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
