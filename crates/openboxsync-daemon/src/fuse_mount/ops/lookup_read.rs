//! Attribute construction, lazy directory caching, `LOOKUP`/`GETATTR`/`READDIR*`, and path resolution.

use super::super::protocol::{
    append_fuse_dirent, append_fuse_dirent_plus, box_api_err_to_errno, FuseAttr, FuseAttrOut,
    FuseEntryOut, FuseOpenOut, FOPEN_CACHE_DIR, FUSE_ROOT_ID, VIRTUAL_NOINDEX_INO,
    VIRTUAL_ROOT_MARKER_INO,
};
use super::super::VIRTUAL_NOINDEX_FILENAME;
use super::{
    DirEntrySnapshot, DirFetchGuard, DirFetchOutcome, ListingInFlight, OnlineOnlyFs, OpenDirHandle,
    BOX_OUT_OF_REACH_WAIT, EVICTED_NODE_ERRNO, NEGATIVE_GENERAL_LOOKUP_TTL,
    NEGATIVE_TRASH_LOOKUP_TTL, POSITIVE_DIR_ATTR_TTL, POSITIVE_ENTRY_CACHE_TTL,
    POSITIVE_UNHYDRATED_FILE_ATTR_TTL, STALE_WHILE_REVALIDATE_MIN_TTL,
};
use openboxsync_core::box_api::BoxEntry;
use openboxsync_core::db::{DirtyStagingFile, PinnedItem};
use openboxsync_core::startup::{LEGACY_ROOT_MARKER_FILENAME, ROOT_MARKER_FILENAME};
use openboxsync_core::transfers::parse_rfc3339_to_system_time;
use openboxsync_core::virtual_fs::{
    current_unix_ns, is_freedesktop_trash_probe_name, join_rel, normalize_rel, split_ns,
    split_parent_and_name, InodeRecord, MetadataTable, NodeBacking, NodePinGuard,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;

type DiskStatCache = HashMap<PathBuf, Option<(u64, Option<i64>)>>;

/// Consistent snapshot of an inode + its in-memory overlay captured while holding `self.meta`, so
/// any required `fs::metadata` syscall runs strictly after `self.meta` is dropped and off Tokio
/// worker threads without racing a concurrent `uploaded()` transition.
pub(super) struct AttrSnapshot {
    rec: InodeRecord,
    subdir_count: u32,
    dirty_opt: Option<DirtyStagingFile>,
    pin_opt: Option<PinnedItem>,
    disk_stat_path: Option<PathBuf>,
}

/// Box keeps whole seconds. If a file had a finer time until it is uploaded, editors would take the
/// new time for a change by somebody else and warn about it.
fn time_as_on_box(modified_ns: i64) -> (u64, u32) {
    (split_ns(modified_ns).0, 0)
}

impl OnlineOnlyFs {
    // --- Kernel TTL & Attribute Construction (Zero SQLite Locks via `OnlineOverlayIndex`) ---

    pub(super) fn bounded_ttl(&self, cap: Duration) -> (u64, u32) {
        let eff = cap.min(self.config.dir_cache_ttl);
        (eff.as_secs(), eff.subsec_nanos())
    }

    pub(super) fn make_positive_entry_out(&self, attr: FuseAttr) -> FuseEntryOut {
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

    pub(super) fn make_negative_entry_out(ttl: Duration) -> FuseEntryOut {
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

    pub(super) fn build_virtual_file_attr(&self, ino: u64, size: u64, mode_perm: u32) -> FuseAttr {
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

    /// Captures the inode and in-memory overlay while `self.meta` is held (zero disk I/O), paired
    /// with [`Self::finish_attr_snapshot`] after dropping `self.meta` so `fs::metadata` never
    /// runs under the metadata lock or on Tokio worker threads.
    pub(super) fn capture_attr_snapshot(
        &self,
        rec: InodeRecord,
        subdir_count: u32,
    ) -> AttrSnapshot {
        let (dirty_opt, pin_opt, disk_stat_path) = match &rec.backing {
            NodeBacking::LocalScratchFile { scratch_path, .. } => {
                (None, None, Some(scratch_path.clone()))
            }
            NodeBacking::LocalDirtyOnlyFile { .. } => {
                let d = self.overlay.get_dirty_by_rel(&rec.rel_path);
                let p = d.as_ref().map(|row| PathBuf::from(&row.staging_path));
                (d, None, p)
            }
            NodeBacking::RemoteFile { box_id, .. } => {
                let (d, pin) = self.overlay.get_file_overlay(box_id, &rec.rel_path);
                let p = if let Some(ref row) = d {
                    Some(PathBuf::from(&row.staging_path))
                } else if let Some(ref pinned) = pin {
                    if pinned.hydrated {
                        pinned.pinned_path.as_ref().map(PathBuf::from)
                    } else {
                        None
                    }
                } else {
                    None
                };
                (d, pin, p)
            }
            NodeBacking::RemoteFolder { .. } | NodeBacking::LocalScratchFolder { .. } => {
                (None, None, None)
            }
        };
        AttrSnapshot {
            rec,
            subdir_count,
            dirty_opt,
            pin_opt,
            disk_stat_path,
        }
    }

    pub(super) async fn finish_attr_snapshot(&self, snap: AttrSnapshot) -> FuseAttr {
        let disk_stat = match snap.disk_stat_path {
            Some(path) => tokio::task::spawn_blocking(move || {
                fs::metadata(&path).ok().map(|m| {
                    let m_ns = m
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_nanos() as i64);
                    (m.len(), m_ns)
                })
            })
            .await
            .ok()
            .flatten(),
            None => None,
        };
        self.build_attr_from_snapshot(
            &snap.rec,
            snap.subdir_count,
            snap.dirty_opt.as_ref(),
            snap.pin_opt.as_ref(),
            disk_stat,
        )
    }

    fn build_attr_from_snapshot(
        &self,
        rec: &InodeRecord,
        subdir_count: u32,
        dirty_opt: Option<&DirtyStagingFile>,
        pinned_opt: Option<&PinnedItem>,
        disk_stat: Option<(u64, Option<i64>)>,
    ) -> FuseAttr {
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
                size, modified_ns, ..
            } => {
                let (actual_size, actual_ns) = disk_stat
                    .map(|(len, m_ns)| (len, m_ns.unwrap_or(*modified_ns)))
                    .unwrap_or((*size, *modified_ns));
                let (sec, nsec) = time_as_on_box(actual_ns);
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
                let (size, mtime_ns) = match dirty_opt {
                    Some(d) => {
                        let fallback_len = d.size.max(0) as u64;
                        let disk_len = disk_stat.map(|(len, _)| len).unwrap_or(fallback_len);
                        (disk_len, d.local_mtime_ns)
                    }
                    None => (0, current_unix_ns()),
                };
                let (sec, nsec) = time_as_on_box(mtime_ns);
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
                let (effective_size, effective_ns) = if let Some(d) = dirty_opt {
                    let fallback_len = d.size.max(0) as u64;
                    let disk_len = disk_stat.map(|(len, _)| len).unwrap_or(fallback_len);
                    (disk_len, d.local_mtime_ns)
                } else {
                    (*size, *modified_ns)
                };

                let resident_bytes = if dirty_opt.is_some() {
                    effective_size
                } else if pinned_opt.is_some_and(|p| p.hydrated && p.pinned_path.is_some()) {
                    disk_stat
                        .map(|(len, _)| len)
                        .unwrap_or_else(|| self.hydration.cached_clean_bytes_for_file(box_id))
                } else {
                    self.hydration.cached_clean_bytes_for_file(box_id)
                };
                let blocks = if resident_bytes == 0 {
                    0
                } else {
                    resident_bytes.div_ceil(512)
                };
                let (sec, nsec) = time_as_on_box(effective_ns);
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

    /// Call this while the metadata table is locked: the size of a file that is not on Box yet
    /// comes from its unsent copy, and that copy goes away right after its node learns that the
    /// upload finished. An outdated `rec` would then look like an empty file.
    pub(super) fn build_attr_for_record(&self, rec: &InodeRecord, subdir_count: u32) -> FuseAttr {
        self.build_attr_for_record_with_stats(rec, subdir_count, None)
    }

    fn build_attr_for_record_with_stats(
        &self,
        rec: &InodeRecord,
        subdir_count: u32,
        disk_stats: Option<&DiskStatCache>,
    ) -> FuseAttr {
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
                let (actual_size, actual_ns) = match disk_stats {
                    Some(stats) => stats
                        .get(scratch_path)
                        .and_then(|opt| *opt)
                        .map(|(len, m_ns)| (len, m_ns.unwrap_or(*modified_ns)))
                        .unwrap_or((*size, *modified_ns)),
                    None => fs::metadata(scratch_path)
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
                        .unwrap_or((*size, *modified_ns)),
                };
                let (sec, nsec) = time_as_on_box(actual_ns);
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
                        let fallback_len = d.size.max(0) as u64;
                        let disk_len = match disk_stats {
                            Some(stats) => stats
                                .get(Path::new(&d.staging_path))
                                .and_then(|opt| *opt)
                                .map(|(len, _)| len)
                                .unwrap_or(fallback_len),
                            None => fs::metadata(&d.staging_path)
                                .map(|m| m.len())
                                .unwrap_or(fallback_len),
                        };
                        (disk_len, d.local_mtime_ns)
                    }
                    None => (0, current_unix_ns()),
                };
                let (sec, nsec) = time_as_on_box(mtime_ns);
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
                    let fallback_len = d.size.max(0) as u64;
                    let disk_len = match disk_stats {
                        Some(stats) => stats
                            .get(Path::new(&d.staging_path))
                            .and_then(|opt| *opt)
                            .map(|(len, _)| len)
                            .unwrap_or(fallback_len),
                        None => fs::metadata(&d.staging_path)
                            .map(|m| m.len())
                            .unwrap_or(fallback_len),
                    };
                    (disk_len, d.local_mtime_ns)
                } else {
                    (*size, *modified_ns)
                };

                let resident_bytes = if dirty_override.is_some() {
                    effective_size
                } else if let Some(ref pin) = pinned_override {
                    if pin.hydrated {
                        if let Some(ref p_str) = pin.pinned_path {
                            match disk_stats {
                                Some(stats) => stats
                                    .get(Path::new(p_str))
                                    .and_then(|opt| *opt)
                                    .map(|(len, _)| len)
                                    .unwrap_or_else(|| {
                                        self.hydration.cached_clean_bytes_for_file(box_id)
                                    }),
                                None => self.hydration.item_resident_bytes_from_overlay(
                                    Some(box_id),
                                    None,
                                    Some(pin),
                                ),
                            }
                        } else {
                            self.hydration.cached_clean_bytes_for_file(box_id)
                        }
                    } else {
                        self.hydration.cached_clean_bytes_for_file(box_id)
                    }
                } else {
                    self.hydration.cached_clean_bytes_for_file(box_id)
                };
                let blocks = if resident_bytes == 0 {
                    0
                } else {
                    resident_bytes.div_ceil(512)
                };
                let (sec, nsec) = time_as_on_box(effective_ns);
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

    fn disk_stat_path_for_record(&self, rec: &InodeRecord) -> Option<PathBuf> {
        match &rec.backing {
            NodeBacking::LocalScratchFile { scratch_path, .. } => Some(scratch_path.clone()),
            NodeBacking::LocalDirtyOnlyFile { .. } => self
                .overlay
                .get_dirty_by_rel(&rec.rel_path)
                .map(|d| PathBuf::from(d.staging_path)),
            NodeBacking::RemoteFile { box_id, .. } => {
                let (dirty_opt, pin_opt) = self.overlay.get_file_overlay(box_id, &rec.rel_path);
                if let Some(d) = dirty_opt {
                    return Some(PathBuf::from(d.staging_path));
                }
                if let Some(pin) = pin_opt {
                    if pin.hydrated {
                        return pin.pinned_path.map(PathBuf::from);
                    }
                }
                None
            }
            NodeBacking::RemoteFolder { .. } | NodeBacking::LocalScratchFolder { .. } => None,
        }
    }

    // --- Lazy Directory Fetching, Stale-While-Revalidate & Overlay Merging ---

    pub(super) async fn ensure_folder_cached(
        self: &Arc<Self>,
        folder_ino: u64,
    ) -> Result<(String, bool), i32> {
        let mut stale_hit = false;
        let rel_opt = {
            let mut meta = self.meta.lock().await;
            let Some(rec) = meta.get_mut(folder_ino).cloned() else {
                return Err(EVICTED_NODE_ERRNO);
            };
            if !rec.is_dir() {
                return Err(libc::ENOTDIR);
            }
            if let NodeBacking::LocalScratchFolder { .. } = rec.backing {
                return Ok((rec.rel_path, true));
            }
            if let Some(cached) = meta.dir_cache.get(&folder_ino) {
                if cached.is_waiting_for_box() {
                    Some(rec.rel_path)
                } else if !cached.is_current() {
                    None
                } else if cached.fetched_at.elapsed() < self.config.dir_cache_ttl {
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

        match self.fetch_folder_into_cache(folder_ino).await {
            Err(libc::EIO) => {
                let mut meta = self.meta.lock().await;
                let folder = meta.get(folder_ino).map(|r| r.rel_path.clone());
                match folder {
                    Some(rel) if meta.keep_old_listing_for(folder_ino, BOX_OUT_OF_REACH_WAIT) => {
                        Ok((rel, false))
                    }
                    _ => Err(libc::EIO),
                }
            }
            fetched => fetched,
        }
    }

    pub(super) async fn fetch_folder_into_cache(
        &self,
        folder_ino: u64,
    ) -> Result<(String, bool), i32> {
        // Keep the folder resolvable while its listing is on the wire.
        let _pin = self.pins.pin_listing(folder_ino);
        loop {
            let (folder_box_id, folder_rel_path) = {
                let mut meta = self.meta.lock().await;
                let Some(rec) = meta.get_mut(folder_ino).cloned() else {
                    return Err(EVICTED_NODE_ERRNO);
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
                let mut listings = self.lock_listings();
                if let Some(existing) = listings.get(&folder_box_id) {
                    Flight::Follower(existing.outcome.subscribe())
                } else {
                    let (tx, _rx) = watch::channel(None);
                    let tx = Arc::new(tx);
                    let listing = ListingInFlight {
                        outcome: Arc::clone(&tx),
                        changed_meanwhile: HashMap::new(),
                    };
                    listings.insert(folder_box_id.clone(), listing);
                    Flight::Leader(tx)
                }
            };

            match flight {
                Flight::Follower(mut rx) => {
                    let outcome = rx.wait_for(|res| res.is_some()).await.ok().and_then(|v| *v);
                    match outcome {
                        Some(DirFetchOutcome::Ready) => {
                            let meta = self.meta.lock().await;
                            if meta.has_current_listing(folder_ino)
                                || meta.is_waiting_for_box(folder_ino)
                            {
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

                    let mut from_box = true;
                    let mut remote_items =
                        match self.client.list_all_folder_items(&folder_box_id).await {
                            Ok(items) => {
                                self.remember_listing(&folder_box_id, &folder_rel_path, &items)
                                    .await;
                                items
                            }
                            Err(err) => {
                                let errno = box_api_err_to_errno(err);
                                let known = self.last_known_listing(folder_ino, &folder_box_id);
                                match known.await.filter(|_| errno == libc::EIO) {
                                    Some(items) => {
                                        from_box = false;
                                        items
                                    }
                                    None => {
                                        dir_guard.finish(DirFetchOutcome::Failed(errno));
                                        return Err(errno);
                                    }
                                }
                            }
                        };
                    let ignore = self.current_ignore_filter();

                    let mut stale_kernel_invals = Vec::new();
                    {
                        let mut meta = self.meta.lock().await;
                        if meta.get(folder_ino).is_none() {
                            // Deleted while its listing was on the wire.
                            dir_guard.finish(DirFetchOutcome::Failed(EVICTED_NODE_ERRNO));
                            return Err(EVICTED_NODE_ERRNO);
                        }
                        let changed_meanwhile = self
                            .lock_listings()
                            .get_mut(&folder_box_id)
                            .map(|l| std::mem::take(&mut l.changed_meanwhile))
                            .unwrap_or_default();
                        remote_items.retain(|listed| !changed_meanwhile.contains_key(&listed.id));
                        remote_items.extend(changed_meanwhile.into_values().flatten());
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

                            if meta.remove_negative_lookup(folder_ino, &entry.name) {
                                stale_kernel_invals.push((folder_ino, entry.name.clone()));
                            }
                            seen_remote_ids.insert(entry.id);
                            remote_child_inos.push(meta.upsert_node_deferring_eviction(
                                folder_ino, entry.name, child_rel, backing,
                            ));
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

                        stale_kernel_invals
                            .extend(meta.commit_folder_listing(folder_ino, remote_child_inos));
                        if !from_box {
                            meta.keep_old_listing_for(folder_ino, BOX_OUT_OF_REACH_WAIT);
                        }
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

    async fn remember_listing(&self, folder_box_id: &str, folder_rel: &str, items: &[BoxEntry]) {
        if self.overlay.leads_to_pinned(folder_rel) {
            let store = Arc::clone(&self.store);
            let root_id = self.root.id;
            let box_id = folder_box_id.to_string();
            let owned_items = items.to_vec();
            let saved = tokio::task::spawn_blocking(move || {
                store.save_folder_listing(root_id, &box_id, &owned_items)
            })
            .await;
            match saved {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    tracing::warn!(error = %err, "could not remember a folder that is kept offline");
                }
                Err(err) => {
                    tracing::warn!(error = %err, "could not remember a folder that is kept offline");
                }
            }
        }
    }

    /// The remembered contents of a folder that was not opened since the start.
    async fn last_known_listing(
        &self,
        folder_ino: u64,
        folder_box_id: &str,
    ) -> Option<Vec<BoxEntry>> {
        if self.meta.lock().await.dir_cache.contains_key(&folder_ino) {
            return None;
        }
        let store = Arc::clone(&self.store);
        let root_id = self.root.id;
        let box_id = folder_box_id.to_string();
        tokio::task::spawn_blocking(move || store.load_folder_listing(root_id, &box_id))
            .await
            .ok()
            .and_then(|res| res.ok().flatten())
    }

    /// Loads `folder_ino` and returns all of its visible children. Callers that read those children
    /// from `meta` afterwards hold [`NodePins::pin_listing`] so none can be evicted in between.
    pub(super) async fn ensure_folder_loaded(
        self: &Arc<Self>,
        folder_ino: u64,
    ) -> Result<Vec<u64>, i32> {
        let _pin = self.pins.pin_listing(folder_ino);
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

    // --- FUSE Lookup / Getattr / Directory Read Handlers ---

    pub(in crate::fuse_mount) async fn op_lookup(
        self: &Arc<Self>,
        parent_ino: u64,
        name: &str,
    ) -> Result<FuseEntryOut, i32> {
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
                return Err(EVICTED_NODE_ERRNO);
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
                return Err(EVICTED_NODE_ERRNO);
            };
            if !parent_rec.is_dir() {
                return Err(libc::ENOTDIR);
            }
            let child_rel = join_rel(&parent_rec.rel_path, name);
            if let Some(&ino) = meta.by_rel_path.get(&child_rel) {
                let parent_dir_fresh = meta.dir_cache.get(&parent_ino).is_some_and(|c| {
                    c.is_current() && c.fetched_at.elapsed() < self.config.dir_cache_ttl
                });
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
                        let attr_snap = self.capture_attr_snapshot(rec.clone(), subdir_cnt);
                        drop(meta);
                        let attr = self.finish_attr_snapshot(attr_snap).await;
                        return Ok(self.make_positive_entry_out(attr));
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

        // A name absent from the pinned, complete listing really is absent on Box.
        let _pin = self.pins.pin_listing(parent_ino);
        let (parent_rel, is_scratch) = self.ensure_folder_cached(parent_ino).await?;
        let child_rel = join_rel(&parent_rel, name);
        let (attr_snap, ev_invals) = {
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
            let attr_snap = self.capture_attr_snapshot(rec.clone(), sub_cnt);
            ev_invals.extend(meta.take_pending_eviction_invals());
            (attr_snap, ev_invals)
        };
        if !ev_invals.is_empty() {
            self.push_kernel_entry_invalidations(ev_invals);
        }
        let attr = self.finish_attr_snapshot(attr_snap).await;
        Ok(self.make_positive_entry_out(attr))
    }

    pub(super) async fn op_getattr(&self, ino: u64) -> Result<FuseAttrOut, i32> {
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

        let (rec, attr_snap) = {
            let mut meta = self.meta.lock().await;
            let sub_cnt = meta.count_direct_subdirs(ino);
            let rec = meta.get_mut(ino).cloned().ok_or(EVICTED_NODE_ERRNO)?;
            meta.take_size_news(ino);
            let attr_snap = self.capture_attr_snapshot(rec.clone(), sub_cnt);
            (rec, attr_snap)
        };
        let mut attr = self.finish_attr_snapshot(attr_snap).await;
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

    pub(super) async fn op_opendir(self: &Arc<Self>, ino: u64) -> Result<FuseOpenOut, i32> {
        let _pin = self.pins.pin_listing(ino);
        let child_inos = self.ensure_folder_loaded(ino).await?;
        let mut entries = Vec::with_capacity(child_inos.len() + 3);
        let mut child_dir_inos = Vec::new();

        let dir_rel = {
            let meta = self.meta.lock().await;
            let rec = meta.get(ino).ok_or(EVICTED_NODE_ERRNO)?;
            if !rec.is_dir() {
                return Err(libc::ENOTDIR);
            }
            let parent_ino = rec.parent_ino;
            let dir_rel = rec.rel_path.clone();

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
            dir_rel
        };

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
        self.dir_handles.lock().await.insert(
            fh,
            OpenDirHandle {
                entries: Arc::new(entries),
                _pin: self.pins.pin_node(ino),
            },
        );
        Ok(FuseOpenOut {
            fh,
            open_flags,
            backing_id: 0,
        })
    }

    pub(super) async fn op_readdir(
        &self,
        fh: u64,
        offset: u64,
        max_bytes: u32,
    ) -> Result<Vec<u8>, i32> {
        let snapshot = {
            let guard = self.dir_handles.lock().await;
            let handle = guard.get(&fh).ok_or(libc::EBADF)?;
            Arc::clone(&handle.entries)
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

    pub(super) async fn op_readdirplus(
        &self,
        fh: u64,
        offset: u64,
        max_bytes: u32,
    ) -> Result<Vec<u8>, i32> {
        let snapshot = {
            let guard = self.dir_handles.lock().await;
            let handle = guard.get(&fh).ok_or(libc::EBADF)?;
            Arc::clone(&handle.entries)
        };

        let cap = max_bytes as usize;
        let mut out = Vec::with_capacity(cap.min(65_536));
        let start_idx = offset as usize;
        if start_idx >= snapshot.len() {
            return Ok(out);
        }

        let mut cur_idx = start_idx;
        let mut disk_stats: DiskStatCache = HashMap::new();
        let batch_limit = (cap / 128).max(16);

        loop {
            let mut paths_to_stat: Vec<PathBuf> = Vec::new();
            {
                let mut meta = self.meta.lock().await;
                while cur_idx < snapshot.len() {
                    let item = &snapshot[cur_idx];
                    let next_off = (cur_idx + 1) as u64;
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
                            cur_idx += 1;
                            continue;
                        }
                        if let Some(p_cur) = self.disk_stat_path_for_record(rec) {
                            if !disk_stats.contains_key(&p_cur) {
                                // Gather up to `batch_limit` non-unlinked paths needing disk
                                // `fs::metadata` starting at `cur_idx` so we stat them off-lock
                                // instead of doing blocking disk I/O under `meta`.
                                let mut seen_in_batch = HashSet::new();
                                seen_in_batch.insert(p_cur.clone());
                                paths_to_stat.push(p_cur);
                                let mut non_unlinked_scanned = 1usize;
                                for cand in &snapshot[cur_idx + 1..] {
                                    if non_unlinked_scanned >= batch_limit {
                                        break;
                                    }
                                    if let Some(cand_rec) = meta.get(cand.ino) {
                                        if !cand_rec.unlinked {
                                            non_unlinked_scanned += 1;
                                            if let Some(p) =
                                                self.disk_stat_path_for_record(cand_rec)
                                            {
                                                if !disk_stats.contains_key(&p)
                                                    && seen_in_batch.insert(p.clone())
                                                {
                                                    paths_to_stat.push(p);
                                                }
                                            }
                                        }
                                    }
                                }
                                break;
                            }
                        }
                        let sub_cnt = meta.count_direct_subdirs(item.ino);
                        let attr =
                            self.build_attr_for_record_with_stats(rec, sub_cnt, Some(&disk_stats));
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
                        return Ok(out);
                    }
                    if count_nlookup && entry_out.nodeid != 0 {
                        if let Some(rec) = meta.inodes.get_mut(&item.ino) {
                            rec.nlookup = rec.nlookup.saturating_add(1);
                        }
                    }
                    cur_idx += 1;
                }
            }

            if paths_to_stat.is_empty() {
                break;
            }
            let fetched = tokio::task::spawn_blocking(move || {
                let mut out_map = HashMap::with_capacity(paths_to_stat.len());
                for p in paths_to_stat {
                    let stat_opt = fs::metadata(&p).ok().map(|m| {
                        let m_ns = m
                            .modified()
                            .ok()
                            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                            .map(|d| d.as_nanos() as i64);
                        (m.len(), m_ns)
                    });
                    out_map.insert(p, stat_opt);
                }
                out_map
            })
            .await
            .unwrap_or_default();
            disk_stats.extend(fetched);
        }

        Ok(out)
    }

    pub(super) async fn op_releasedir(&self, fh: u64) -> Result<(), i32> {
        self.dir_handles.lock().await.remove(&fh);
        Ok(())
    }

    /// Resolves `rel_path` to its node, loading ancestor listings as needed. The node stays in memory
    /// while the returned guard is alive.
    pub(crate) async fn resolve_ino_for_rel_path(
        self: &Arc<Self>,
        rel_path: &str,
    ) -> Result<(u64, NodePinGuard), i32> {
        let norm = normalize_rel(rel_path);
        let mut cur_ino = FUSE_ROOT_ID;
        let mut cur_pin = self.pins.pin_node(cur_ino);
        if norm.is_empty() {
            return Ok((cur_ino, cur_pin));
        }

        {
            // Pinning under the metadata lock leaves no gap for an eviction pass.
            let meta = self.meta.lock().await;
            if let Some(&ino) = meta.by_rel_path.get(&norm) {
                return Ok((ino, self.pins.pin_node(ino)));
            }
        }

        for part in norm.split('/') {
            if part.is_empty() {
                continue;
            }
            let _listing_pin = self.pins.pin_listing(cur_ino);
            let child_inos = self.ensure_folder_loaded(cur_ino).await?;
            let meta = self.meta.lock().await;
            cur_ino = child_inos
                .into_iter()
                .find(|&c_ino| {
                    meta.get(c_ino)
                        .is_some_and(|r| !r.unlinked && r.name == part)
                })
                .ok_or(libc::ENOENT)?;
            cur_pin = self.pins.pin_node(cur_ino);
        }
        Ok((cur_ino, cur_pin))
    }

    /// Resolves a relative path inside this mounted `OnlineOnly` root to its remote Box item ID
    /// directly from in-memory `MetadataTable` (fetching only directory metadata if uncached,
    /// downloading **0 B** of file contents).
    pub(crate) async fn resolve_box_item_for_rel_path(
        self: &Arc<Self>,
        rel_path: &str,
    ) -> Result<openboxsync_core::virtual_fs::ResolvedVirtualBoxItem, i32> {
        let (ino, _pin) = self.resolve_ino_for_rel_path(rel_path).await?;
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
}
