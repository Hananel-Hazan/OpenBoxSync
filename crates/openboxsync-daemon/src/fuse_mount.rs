use crate::notifications::{NotificationUrgency, Notifier};
use chrono::Utc;
use openboxsync_core::box_api::{BoxApiClient, BoxApiError, BoxEntry, BoxEvent};
use openboxsync_core::db::{
    DirtyStagingState, HydrationSettings, ItemType, PinnedItem, StateStore, SyncMode, SyncRoot,
};
use openboxsync_core::hydration::{
    DirtyFlushOutcome, HydrationCacheManager, HydrationError, RemoteFileSpec, WritableStagingHandle,
};
use openboxsync_core::ignore::{IgnoreFilter, BOXIGNORE_FILENAME};
use openboxsync_core::ipc::{PathBadgeStatus, XATTR_OPENBOXSYNC_PIN, XATTR_OPENBOXSYNC_STATUS};
use openboxsync_core::paths::{sanitize_host_command_env, AppPaths, RealUserHome};
use openboxsync_core::startup::{
    effective_sync_root_path, find_fusermount_binary, probe_fuse_available, read_root_marker,
    unmount_fuse_mountpoint, RootMarker, LEGACY_ROOT_MARKER_FILENAME, ROOT_MARKER_FILENAME,
};
use openboxsync_core::transfers::parse_rfc3339_to_system_time;
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::io::unix::AsyncFd;
use tokio::sync::{oneshot, watch, Mutex};
use tokio::task::JoinHandle;

/// Maximum metadata cache entries (`<= 50,000` inodes) held in RAM per `OnlineOnly` mount.
pub const DEFAULT_MAX_METADATA_ENTRIES: usize = 50_000;

/// Default TTL before a cached remote folder listing is lazily refreshed on `readdir`/`lookup`.
pub const DEFAULT_DIR_CACHE_TTL: Duration = Duration::from_secs(120);

/// Default coalesce window on newly created non-ignored files so editor `close(tmp)` + `rename(tmp, target)`
/// sequences coalesce cleanly into a single in-place version upload on `target`'s `box_file_id`.
pub const DEFAULT_NEW_FILE_FLUSH_COALESCE: Duration = Duration::from_millis(120);

/// Default file size (`20 MiB`) at or above which on-demand hydrations emit progress/cancel notifications.
pub const DEFAULT_HYDRATION_NOTIFY_THRESHOLD_BYTES: u64 = 20 * 1024 * 1024;

pub const VIRTUAL_NOINDEX_FILENAME: &str = ".noindex";
pub const XDG_ROBOTS_INDEX_XATTR: &str = "user.xdg.robots.index";

// --- Linux Kernel `/dev/fuse` UAPI Constants & `#[repr(C)]` Wire Structures (ABI 7.31) ---

const FUSE_KERNEL_VERSION: u32 = 7;
const FUSE_SUPPORTED_MINOR_VERSION: u32 = 31;
const FUSE_ROOT_ID: u64 = 1;
const VIRTUAL_NOINDEX_INO: u64 = 2;
const VIRTUAL_ROOT_MARKER_INO: u64 = 3;
const FIRST_DYNAMIC_INO: u64 = 10;

const FUSE_MAX_WRITE_BYTES: u32 = 1024 * 1024; // 1 MiB
const FUSE_READ_BUF_BYTES: usize = (FUSE_MAX_WRITE_BYTES as usize) + 8192;

// FUSE opcodes (`include/uapi/linux/fuse.h`)
const FUSE_LOOKUP: u32 = 1;
const FUSE_FORGET: u32 = 2;
const FUSE_GETATTR: u32 = 3;
const FUSE_SETATTR: u32 = 4;
const FUSE_MKNOD: u32 = 8;
const FUSE_MKDIR: u32 = 9;
const FUSE_UNLINK: u32 = 10;
const FUSE_RMDIR: u32 = 11;
const FUSE_RENAME: u32 = 12;
const FUSE_OPEN: u32 = 14;
const FUSE_READ: u32 = 15;
const FUSE_WRITE: u32 = 16;
const FUSE_STATFS: u32 = 17;
const FUSE_RELEASE: u32 = 18;
const FUSE_FSYNC: u32 = 20;
const FUSE_SETXATTR: u32 = 21;
const FUSE_GETXATTR: u32 = 22;
const FUSE_LISTXATTR: u32 = 23;
const FUSE_REMOVEXATTR: u32 = 24;
const FUSE_FLUSH: u32 = 25;
const FUSE_INIT: u32 = 26;
const FUSE_OPENDIR: u32 = 27;
const FUSE_READDIR: u32 = 28;
const FUSE_RELEASEDIR: u32 = 29;
const FUSE_FSYNCDIR: u32 = 30;
const FUSE_ACCESS: u32 = 34;
const FUSE_CREATE: u32 = 35;
const FUSE_INTERRUPT: u32 = 36;
const FUSE_DESTROY: u32 = 38;
const FUSE_BATCH_FORGET: u32 = 42;
const FUSE_RENAME2: u32 = 45;
const FUSE_SYNCFS: u32 = 50;

// FUSE INIT flags
const FUSE_ASYNC_READ: u32 = 1 << 0;
const FUSE_ATOMIC_O_TRUNC: u32 = 1 << 3;
const FUSE_BIG_WRITES: u32 = 1 << 5;
const FUSE_AUTO_INVAL_DATA: u32 = 1 << 12;
const FUSE_PARALLEL_DIROPS: u32 = 1 << 18;
const FUSE_MAX_PAGES: u32 = 1 << 22;

// FUSE SETATTR `valid` bitmasks
const FATTR_SIZE: u32 = 1 << 3;
const FATTR_MTIME: u32 = 1 << 5;
const FATTR_FH: u32 = 1 << 6;
const FATTR_MTIME_NOW: u32 = 1 << 8;

// Linux `renameat2` flags
const RENAME_NOREPLACE: u32 = 1 << 0;
const RENAME_EXCHANGE: u32 = 1 << 1;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FuseInHeader {
    len: u32,
    opcode: u32,
    unique: u64,
    nodeid: u64,
    uid: u32,
    gid: u32,
    pid: u32,
    total_extlen: u16,
    padding: u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FuseOutHeader {
    len: u32,
    error: i32,
    unique: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct FuseAttr {
    ino: u64,
    size: u64,
    blocks: u64,
    atime: u64,
    mtime: u64,
    ctime: u64,
    atimensec: u32,
    mtimensec: u32,
    ctimensec: u32,
    mode: u32,
    nlink: u32,
    uid: u32,
    gid: u32,
    rdev: u32,
    blksize: u32,
    flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct FuseEntryOut {
    nodeid: u64,
    generation: u64,
    entry_valid: u64,
    attr_valid: u64,
    entry_valid_nsec: u32,
    attr_valid_nsec: u32,
    attr: FuseAttr,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct FuseAttrOut {
    attr_valid: u64,
    attr_valid_nsec: u32,
    dummy: u32,
    attr: FuseAttr,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FuseForgetIn {
    nlookup: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FuseBatchForgetIn {
    count: u32,
    dummy: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FuseForgetOne {
    nodeid: u64,
    nlookup: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FuseSetattrIn {
    valid: u32,
    padding: u32,
    fh: u64,
    size: u64,
    lock_owner: u64,
    atime: u64,
    mtime: u64,
    ctime: u64,
    atimensec: u32,
    mtimensec: u32,
    ctimensec: u32,
    mode: u32,
    unused4: u32,
    uid: u32,
    gid: u32,
    unused5: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FuseMknodIn {
    mode: u32,
    rdev: u32,
    umask: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FuseMkdirIn {
    mode: u32,
    umask: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FuseRenameIn {
    newdir: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FuseRename2In {
    newdir: u64,
    flags: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FuseOpenIn {
    flags: u32,
    open_flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FuseCreateIn {
    flags: u32,
    mode: u32,
    umask: u32,
    open_flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct FuseOpenOut {
    fh: u64,
    open_flags: u32,
    backing_id: i32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct FuseCreateOut {
    entry: FuseEntryOut,
    open: FuseOpenOut,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FuseReadIn {
    fh: u64,
    offset: u64,
    size: u32,
    read_flags: u32,
    lock_owner: u64,
    flags: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FuseWriteIn {
    fh: u64,
    offset: u64,
    size: u32,
    write_flags: u32,
    lock_owner: u64,
    flags: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct FuseWriteOut {
    size: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FuseFlushIn {
    fh: u64,
    unused: u32,
    padding: u32,
    lock_owner: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FuseReleaseIn {
    fh: u64,
    flags: u32,
    release_flags: u32,
    lock_owner: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FuseFsyncIn {
    fh: u64,
    fsync_flags: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FuseSetxattrCompatIn {
    size: u32,
    flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FuseGetxattrIn {
    size: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct FuseGetxattrOut {
    size: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FuseInterruptIn {
    unique: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct FuseKstatfs {
    blocks: u64,
    bfree: u64,
    bavail: u64,
    files: u64,
    ffree: u64,
    bsize: u32,
    namelen: u32,
    frsize: u32,
    padding: u32,
    spare: [u32; 6],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct FuseStatfsOut {
    st: FuseKstatfs,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FuseInitPrefixIn {
    major: u32,
    minor: u32,
    max_readahead: u32,
    flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct FuseInitOut {
    major: u32,
    minor: u32,
    max_readahead: u32,
    flags: u32,
    max_background: u16,
    congestion_threshold: u16,
    max_write: u32,
    time_gran: u32,
    max_pages: u16,
    map_alignment: u16,
    flags2: u32,
    max_stack_depth: u32,
    request_timeout: u16,
    unused: [u16; 11],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FuseDirentHeader {
    ino: u64,
    off: u64,
    namelen: u32,
    typ: u32,
}

// --- Public Types & Configuration ---

pub type CallerCommResolver = Arc<dyn Fn(u32) -> Option<String> + Send + Sync>;

#[derive(Debug, Error)]
pub enum FuseMountError {
    #[error("FUSE (/dev/fuse + fusermount3) is not available on this host")]
    FuseUnavailable,

    #[error("failed mounting FUSE at {mountpoint}: {reason}")]
    MountFailed { mountpoint: String, reason: String },

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("database error: {0}")]
    Db(#[from] openboxsync_core::db::DbError),
}

#[derive(Clone)]
pub struct OnlineOnlyMountConfig {
    pub max_metadata_entries: usize,
    pub dir_cache_ttl: Duration,
    pub new_file_flush_coalesce: Duration,
    pub hydration_notify_threshold_bytes: u64,
    pub caller_comm_resolver: Option<CallerCommResolver>,
}

impl Default for OnlineOnlyMountConfig {
    fn default() -> Self {
        Self {
            max_metadata_entries: DEFAULT_MAX_METADATA_ENTRIES,
            dir_cache_ttl: DEFAULT_DIR_CACHE_TTL,
            new_file_flush_coalesce: DEFAULT_NEW_FILE_FLUSH_COALESCE,
            hydration_notify_threshold_bytes: DEFAULT_HYDRATION_NOTIFY_THRESHOLD_BYTES,
            caller_comm_resolver: None,
        }
    }
}

/// Resolves the Linux task `comm` name for `pid` from `/proc/<pid>/comm`.
pub fn read_proc_caller_comm(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    let path = format!("/proc/{pid}/comm");
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

// --- Bounded In-Memory Metadata Tree & Scratch State ---

#[derive(Debug, Clone)]
enum NodeBacking {
    RemoteFolder {
        box_id: String,
        etag: Option<String>,
        modified_ns: i64,
    },
    RemoteFile {
        box_id: String,
        parent_box_id: String,
        size: u64,
        sha1: Option<String>,
        etag: Option<String>,
        content_modified_at: Option<String>,
        modified_ns: i64,
    },
    LocalDirtyOnlyFile {
        parent_box_id: String,
    },
    LocalScratchFile {
        scratch_path: PathBuf,
        size: u64,
        modified_ns: i64,
    },
    LocalScratchFolder {
        modified_ns: i64,
    },
}

#[derive(Debug, Clone)]
struct InodeRecord {
    ino: u64,
    parent_ino: u64,
    name: String,
    rel_path: String,
    backing: NodeBacking,
    nlookup: u64,
    open_handles: usize,
    last_used_seq: u64,
}

impl InodeRecord {
    fn is_dir(&self) -> bool {
        matches!(
            self.backing,
            NodeBacking::RemoteFolder { .. } | NodeBacking::LocalScratchFolder { .. }
        )
    }

    fn remote_file_spec(&self, sync_root_id: i64) -> Option<RemoteFileSpec> {
        match &self.backing {
            NodeBacking::RemoteFile {
                box_id,
                parent_box_id,
                size,
                sha1,
                etag,
                content_modified_at,
                ..
            } => Some(RemoteFileSpec {
                sync_root_id,
                box_file_id: box_id.clone(),
                parent_box_id: parent_box_id.clone(),
                rel_path: self.rel_path.clone(),
                size: *size,
                sha1: sha1.clone(),
                etag: etag.clone(),
                content_modified_at: content_modified_at.clone(),
            }),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
struct CachedDirListing {
    child_inos: Vec<u64>,
    fetched_at: Instant,
}

struct MetadataTable {
    max_entries: usize,
    next_ino: u64,
    next_seq: u64,
    inodes: HashMap<u64, InodeRecord>,
    by_rel_path: HashMap<String, u64>,
    by_box_id: HashMap<String, u64>,
    children_by_parent: HashMap<u64, HashSet<u64>>,
    dir_cache: HashMap<u64, CachedDirListing>,
}

impl MetadataTable {
    fn new(root_box_folder_id: &str, max_entries: usize) -> Self {
        let now_ns = current_unix_ns();
        let mut inodes = HashMap::new();
        let mut by_rel_path = HashMap::new();
        let mut by_box_id = HashMap::new();

        inodes.insert(
            FUSE_ROOT_ID,
            InodeRecord {
                ino: FUSE_ROOT_ID,
                parent_ino: FUSE_ROOT_ID,
                name: String::new(),
                rel_path: String::new(),
                backing: NodeBacking::RemoteFolder {
                    box_id: root_box_folder_id.to_string(),
                    etag: None,
                    modified_ns: now_ns,
                },
                nlookup: 1,
                open_handles: 0,
                last_used_seq: 1,
            },
        );
        by_rel_path.insert(String::new(), FUSE_ROOT_ID);
        by_box_id.insert(root_box_folder_id.to_string(), FUSE_ROOT_ID);

        Self {
            max_entries: max_entries.max(16),
            next_ino: FIRST_DYNAMIC_INO,
            next_seq: 1,
            inodes,
            by_rel_path,
            by_box_id,
            children_by_parent: HashMap::new(),
            dir_cache: HashMap::new(),
        }
    }

    fn touch_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.next_seq
    }

    fn get(&self, ino: u64) -> Option<&InodeRecord> {
        self.inodes.get(&ino)
    }

    fn get_mut(&mut self, ino: u64) -> Option<&mut InodeRecord> {
        let seq = self.touch_seq();
        if let Some(rec) = self.inodes.get_mut(&ino) {
            rec.last_used_seq = seq;
            Some(rec)
        } else {
            None
        }
    }

    fn upsert_node(
        &mut self,
        parent_ino: u64,
        name: String,
        rel_path: String,
        backing: NodeBacking,
    ) -> u64 {
        let norm_rel = normalize_rel(&rel_path);
        let new_box_id = match &backing {
            NodeBacking::RemoteFolder { box_id, .. } | NodeBacking::RemoteFile { box_id, .. } => {
                Some(box_id.clone())
            }
            _ => None,
        };

        let existing_ino = new_box_id
            .as_ref()
            .and_then(|bid| self.by_box_id.get(bid).copied())
            .or_else(|| self.by_rel_path.get(&norm_rel).copied())
            .filter(|&ino| ino != FUSE_ROOT_ID && self.inodes.contains_key(&ino));

        let seq = self.touch_seq();

        if let Some(ino) = existing_ino {
            // Clean up old indexes if moved/renamed or box_id changed.
            let old_parent_ino = self.inodes.get(&ino).map(|old| old.parent_ino);
            if let Some(old) = self.inodes.get(&ino) {
                if old.rel_path != norm_rel && self.by_rel_path.get(&old.rel_path) == Some(&ino) {
                    self.by_rel_path.remove(&old.rel_path);
                }
                match &old.backing {
                    NodeBacking::RemoteFolder { box_id, .. }
                    | NodeBacking::RemoteFile { box_id, .. }
                        if new_box_id.as_deref() != Some(box_id.as_str())
                            && self.by_box_id.get(box_id) == Some(&ino) =>
                    {
                        self.by_box_id.remove(box_id);
                    }
                    _ => {}
                }
            }
            if let Some(old_p) = old_parent_ino {
                if old_p != parent_ino {
                    if let Some(set) = self.children_by_parent.get_mut(&old_p) {
                        set.remove(&ino);
                        if set.is_empty() {
                            self.children_by_parent.remove(&old_p);
                        }
                    }
                }
            }
            // If another stale inode sat at `norm_rel`, remove it if unreferenced.
            if let Some(prev_at_rel) = self.by_rel_path.insert(norm_rel.clone(), ino) {
                if prev_at_rel != ino {
                    self.remove_inode_if_safe(prev_at_rel);
                }
            }
            if let Some(ref bid) = new_box_id {
                self.by_box_id.insert(bid.clone(), ino);
            }
            self.children_by_parent
                .entry(parent_ino)
                .or_default()
                .insert(ino);
            if let Some(rec) = self.inodes.get_mut(&ino) {
                rec.parent_ino = parent_ino;
                rec.name = name;
                rec.rel_path = norm_rel;
                rec.backing = backing;
                rec.last_used_seq = seq;
            }
            return ino;
        }

        let ino = self.next_ino;
        self.next_ino += 1;

        if let Some(ref bid) = new_box_id {
            self.by_box_id.insert(bid.clone(), ino);
        }
        self.by_rel_path.insert(norm_rel.clone(), ino);
        self.children_by_parent
            .entry(parent_ino)
            .or_default()
            .insert(ino);
        self.inodes.insert(
            ino,
            InodeRecord {
                ino,
                parent_ino,
                name,
                rel_path: norm_rel,
                backing,
                nlookup: 0,
                open_handles: 0,
                last_used_seq: seq,
            },
        );

        self.evict_excess_if_needed();
        ino
    }

    fn remove_inode_completely(&mut self, ino: u64) -> Option<InodeRecord> {
        if ino == FUSE_ROOT_ID {
            return None;
        }
        let removed = self.inodes.remove(&ino)?;
        if self.by_rel_path.get(&removed.rel_path) == Some(&ino) {
            self.by_rel_path.remove(&removed.rel_path);
        }
        match &removed.backing {
            NodeBacking::RemoteFolder { box_id, .. } | NodeBacking::RemoteFile { box_id, .. }
                if self.by_box_id.get(box_id) == Some(&ino) =>
            {
                self.by_box_id.remove(box_id);
            }
            _ => {}
        }
        if let Some(set) = self.children_by_parent.get_mut(&removed.parent_ino) {
            set.remove(&ino);
            if set.is_empty() {
                self.children_by_parent.remove(&removed.parent_ino);
            }
        }
        self.dir_cache.remove(&ino);
        if let Some(parent_listing) = self.dir_cache.get_mut(&removed.parent_ino) {
            parent_listing.child_inos.retain(|&c| c != ino);
        }
        Some(removed)
    }

    /// Rewrites cached descendant `rel_path` and `by_rel_path` mappings when a folder is renamed or
    /// moved so subsequent child lookups and stats stay consistent with the folder's new prefix.
    fn rewrite_descendant_paths(&mut self, old_prefix: &str, new_prefix: &str) {
        let old_norm = normalize_rel(old_prefix);
        let new_norm = normalize_rel(new_prefix);
        if old_norm.is_empty() || old_norm == new_norm {
            return;
        }
        let old_slash = format!("{old_norm}/");
        let affected: Vec<(u64, String, String)> = self
            .inodes
            .values()
            .filter_map(|rec| {
                let tail = rec.rel_path.strip_prefix(&old_slash)?;
                let updated = if new_norm.is_empty() {
                    tail.to_string()
                } else {
                    format!("{new_norm}/{tail}")
                };
                Some((rec.ino, rec.rel_path.clone(), updated))
            })
            .collect();

        for (ino, old_rel, _) in &affected {
            if self.by_rel_path.get(old_rel) == Some(ino) {
                self.by_rel_path.remove(old_rel);
            }
        }
        for (ino, _, new_rel) in affected {
            self.by_rel_path.insert(new_rel.clone(), ino);
            if let Some(rec) = self.inodes.get_mut(&ino) {
                rec.rel_path = new_rel;
            }
        }
    }

    fn remove_inode_if_safe(&mut self, ino: u64) -> bool {
        let can_remove = self.inodes.get(&ino).is_some_and(|r| {
            ino != FUSE_ROOT_ID
                && r.open_handles == 0
                && !matches!(
                    r.backing,
                    NodeBacking::LocalScratchFile { .. }
                        | NodeBacking::LocalScratchFolder { .. }
                        | NodeBacking::LocalDirtyOnlyFile { .. }
                )
        });
        if can_remove {
            self.remove_inode_completely(ino);
            true
        } else {
            false
        }
    }

    fn forget(&mut self, ino: u64, nlookup: u64) {
        if ino == FUSE_ROOT_ID {
            return;
        }
        if let Some(rec) = self.inodes.get_mut(&ino) {
            rec.nlookup = rec.nlookup.saturating_sub(nlookup);
        }
        if self.inodes.len() > self.max_entries {
            self.evict_excess_if_needed();
        }
    }

    /// Bounds dynamic in-memory metadata entries strictly to `<= self.max_entries` (`50,000` default)
    /// without ever touching SQLite or evicting active open handles / local scratch / dirty files.
    fn evict_excess_if_needed(&mut self) {
        if self.inodes.len() <= self.max_entries {
            return;
        }

        let parent_inos_in_use: HashSet<u64> = self.inodes.values().map(|r| r.parent_ino).collect();

        // Pass 1: evict unreferenced (`nlookup == 0`) clean leaf nodes in LRU order.
        let mut candidates: Vec<(u64, u64, u64)> = self
            .inodes
            .values()
            .filter(|r| {
                r.ino != FUSE_ROOT_ID
                    && r.open_handles == 0
                    && !parent_inos_in_use.contains(&r.ino)
                    && matches!(
                        r.backing,
                        NodeBacking::RemoteFile { .. } | NodeBacking::RemoteFolder { .. }
                    )
            })
            .map(|r| (if r.nlookup == 0 { 0 } else { 1 }, r.last_used_seq, r.ino))
            .collect();

        candidates.sort_unstable();

        for (_, _, victim_ino) in candidates {
            if self.inodes.len() <= self.max_entries {
                break;
            }
            if let Some(parent_ino) = self.inodes.get(&victim_ino).map(|r| r.parent_ino) {
                self.dir_cache.remove(&parent_ino);
            }
            self.remove_inode_completely(victim_ino);
        }
    }

    fn invalidate_folder_by_ino(&mut self, folder_ino: u64) {
        self.dir_cache.remove(&folder_ino);
    }

    fn invalidate_folder_by_box_id(&mut self, folder_box_id: &str) {
        if let Some(&ino) = self.by_box_id.get(folder_box_id) {
            self.dir_cache.remove(&ino);
        }
    }

    fn invalidate_all_dirs(&mut self) {
        self.dir_cache.clear();
    }

    fn invalidate_for_ignore_change(&mut self, ignore: &IgnoreFilter) {
        self.dir_cache.clear();
        let to_evict: Vec<u64> = self
            .inodes
            .values()
            .filter_map(|r| {
                if r.ino == FUSE_ROOT_ID || r.open_handles > 0 {
                    return None;
                }
                let (is_dir, box_id) = match &r.backing {
                    NodeBacking::RemoteFolder { box_id, .. } => (true, box_id.as_str()),
                    NodeBacking::RemoteFile { box_id, .. } => (false, box_id.as_str()),
                    _ => return None,
                };
                let mut ignored = ignore.should_ignore_local(&r.rel_path, is_dir)
                    || ignore.is_box_id_excluded(box_id);
                if !ignored {
                    let mut scan = r.rel_path.as_str();
                    while let Some((anc, _)) = scan.rsplit_once('/') {
                        if !anc.is_empty() && ignore.should_ignore_local(anc, true) {
                            ignored = true;
                            break;
                        }
                        scan = anc;
                    }
                }
                if ignored {
                    Some(r.ino)
                } else {
                    None
                }
            })
            .collect();
        for ino in to_evict {
            self.remove_inode_completely(ino);
        }
    }
}

// --- Open Handles, Hydration Progress & Coalesced New-File Flushes ---

#[derive(Clone)]
enum OpenFileHandle {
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
struct DirEntrySnapshot {
    ino: u64,
    name: String,
    dt_type: u32,
}

struct ActiveHydrationProgress {
    file_name: String,
    total_bytes: u64,
    hydrated_bytes: u64,
    notified_half: bool,
    notified_done: bool,
    cancelled: bool,
    cancel_tx: watch::Sender<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirFetchOutcome {
    Ready,
    Failed(i32),
    Cancelled,
}

/// Core state for a single mounted `OnlineOnly` sync root.
struct OnlineOnlyFs {
    root: SyncRoot,
    store: Arc<StateStore>,
    client: Arc<BoxApiClient>,
    hydration: Arc<HydrationCacheManager>,
    notifier: Arc<dyn Notifier>,
    config: OnlineOnlyMountConfig,
    uid: u32,
    gid: u32,
    root_marker_bytes: Arc<Vec<u8>>,
    initial_root_boxignore: Option<String>,
    meta: Mutex<MetadataTable>,
    dir_fetch_inflight: StdMutex<HashMap<String, Arc<watch::Sender<Option<DirFetchOutcome>>>>>,
    next_fh: AtomicU64,
    file_handles: Mutex<HashMap<u64, OpenFileHandle>>,
    dir_handles: Mutex<HashMap<u64, Vec<DirEntrySnapshot>>>,
    in_flight_requests: StdMutex<HashMap<u64, watch::Sender<bool>>>,
    active_hydrations: Mutex<HashMap<String, ActiveHydrationProgress>>,
    pending_new_flushes: StdMutex<HashMap<String, u64>>,
    flush_seq: AtomicU64,
    shutdown_rx: watch::Receiver<bool>,
    background_flushes: StdMutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl OnlineOnlyFs {
    #[allow(clippy::too_many_arguments)]
    fn new(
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

    pub async fn cancel_hydration(&self, box_file_id: &str) -> bool {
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

    pub async fn apply_box_events(&self, events: &[BoxEvent], full_invalidation: bool) {
        if full_invalidation {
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

        for (file_id, new_etag) in &updated_files {
            self.hydration
                .invalidate_file_blocks_except_etag(file_id, new_etag.as_deref());
            // If this file is `PinnedOffline` and remote etag changed (and not dirty locally),
            // refresh its pinned copy or mark `hydrated = false` for lazy re-verification.
            if let Ok(Some(pin)) = self.store.get_pinned_item_by_box_id(self.root.id, file_id) {
                if pin.item_type == ItemType::File
                    && new_etag.is_some()
                    && pin.expected_etag != *new_etag
                    && self
                        .store
                        .get_dirty_staging_by_box_id(self.root.id, file_id)
                        .ok()
                        .flatten()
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
                }
            }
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

    // --- Attribute Construction ---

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
                let dirty_opt = self
                    .store
                    .get_dirty_staging_by_rel_path(self.root.id, &rec.rel_path)
                    .ok()
                    .flatten();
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
                // Load dirty staging + pin overlays under a single SQLite mutex acquisition
                // using cached prepared statements (multi-connection WAL-safe).
                let (dirty_override, pinned_override) = self
                    .store
                    .get_online_file_overlay(self.root.id, box_id, &rec.rel_path)
                    .unwrap_or((None, None));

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

    /// Ensures `folder_ino`'s directory cache is populated and fresh (with cancellation-safe
    /// single-flight deduplication), returning `(folder_rel_path, is_local_scratch)` without
    /// scanning or sorting all children (used by O(1) `op_lookup`).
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

            // Cancellation-safe single-flight deduplication per `folder_box_id`.
            // Subscribing to the `watch::Sender` while holding `dir_fetch_inflight` eliminates
            // lost wakeups, and `DirFetchGuard` broadcasts exact success/error/cancel outcomes
            // so offline errors fail fast across all waiters while cancelled leaders cleanly hand
            // off to a follower.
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
                            // Leader was interrupted/cancelled before finishing; elect a new leader.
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
                        // Retain local scratch children; replace clean remote snapshot for this folder.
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

                        // Prune stale remote children that disappeared from Box since an earlier listing.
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

                    // Wake followers ONLY after `meta.dir_cache` is populated and `meta` lock dropped.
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

        // Ensure any local-only dirty staging files (e.g. uncommitted new files or 403 preserved copies)
        // in this direct folder have active inodes (0 SQLite locks when `dirty_staging_files` is empty).
        if let Ok(dirty_rows) = self
            .store
            .list_dirty_staging_by_prefix(self.root.id, folder_rel_path)
        {
            for d in dirty_rows {
                let (parent_part, base_name) = split_parent_and_name(&d.rel_path);
                if parent_part != folder_rel_path || base_name.is_empty() {
                    continue;
                }
                if meta.by_rel_path.contains_key(&d.rel_path) {
                    continue;
                }
                if d.box_file_id.is_none() {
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
            }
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
                if let Ok(Some(d)) = self
                    .store
                    .get_dirty_staging_by_rel_path(self.root.id, &child_rel)
                {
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

        // Keep IgnoreFilter temp/lock files (.swp, *~, .~lock.*, .goutputstream-*, *.kate-swp, .boxignore matches)
        // strictly in local scratch storage with zero SQLite rows and zero Box API calls.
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
                // Re-resolve live spec from inode in case an earlier write updated its etag/size.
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
                        .store
                        .is_item_pinned(
                            self.root.id,
                            Some(&live_spec.box_file_id),
                            &live_spec.rel_path,
                        )
                        .unwrap_or(false);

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
                        // Return `ECANCELED` rather than `EINTR` for daemon-initiated hydration
                        // cancellation so userspace helpers (`std::fs::read`, `TEMP_FAILURE_RETRY`,
                        // Python PEP 475) do not spin retrying `EINTR` on Linux 5.15 page-cache reads.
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

    /// Lazily reopens a `WritableStagingHandle` when an earlier `dup()`'d fd copy triggered
    /// `FUSE_FLUSH` while the open file description (`fh`) remained alive for subsequent I/O.
    async fn reopen_writable_staging_for_ino(
        &self,
        ino: u64,
    ) -> Result<WritableStagingHandle, i32> {
        let rec = {
            let meta = self.meta.lock().await;
            meta.get(ino).cloned().ok_or(libc::EBADF)?
        };
        match &rec.backing {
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
        }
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
            } else if let Ok(Some(dirty)) = self
                .store
                .get_dirty_staging_by_rel_path(self.root.id, &rec.rel_path)
            {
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
                // In-place edit on an existing cloud file closing its last handle:
                // commit local staging and attempt immediate upload (preserving locked dirty state if offline).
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
        match self
            .hydration
            .flush_dirty_file(self.root.id, &norm_rel)
            .await
        {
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

        // If this Box file already has a tracked inode (including when its file or enclosing
        // folder was renamed while the upload was in flight), update it at its live path rather
        // than resurrecting a ghost inode at the pre-rename `norm_rel`.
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

        // Resolve the live parent folder by Box ID first (so an enclosing folder rename
        // `dirA -> dirB` during upload lands under `dirB` instead of ghosting `dirA` under root!).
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

        // If the local inode was already unlinked or renamed away while uploading, invalidate the
        // parent's directory cache instead of resurrecting a ghost inode at the old path.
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
            }
            _ => return Err(libc::ENOTDIR),
        }

        let mut meta = self.meta.lock().await;
        meta.remove_inode_completely(target_rec.ino);
        Ok(())
    }

    /// Translates `rename(tmp, existing_tracked_file)` (both `IgnoreFilter` scratch files like
    /// `.goutputstream-*`/`.swp`/`*~` and non-ignored atomic temp files) into an in-place version
    /// upload on the destination's `box_file_id` — never `DELETE` + new file `POST`.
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
                self.store
                    .get_dirty_staging_by_rel_path(self.root.id, &dst_rel)
                    .ok()
                    .flatten()
                    .and_then(|d| {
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

        // Case 1: Source is a local-only editor scratch file (.swp, *~, .goutputstream-*, etc.)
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

            // Promoting editor scratch file onto a tracked/non-ignored path!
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

        // Case 2: Source file has uncommitted dirty staging (e.g. non-ignored temp file renamed onto target)
        if !src_rec.is_dir()
            && self
                .store
                .get_dirty_staging_by_rel_path(self.root.id, &src_rec.rel_path)
                .map_err(|_| libc::EIO)?
                .is_some()
        {
            if dst_is_ignored {
                let scr_path = self
                    .hydration
                    .create_scratch_file(self.root.id)
                    .await
                    .map_err(hydration_err_to_errno)?;
                if let Ok(Some(src_d)) = self
                    .store
                    .get_dirty_staging_by_rel_path(self.root.id, &src_rec.rel_path)
                {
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

            // Update any open writer handles on `src_rec.ino` so their close path targets `dst_rel`.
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

            // If `dst` did not exist and `src` already had a remote `box_file_id`, server-side move/rename it too.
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
                // Overwriting existing `target_spec` with clean `src_spec`: preserve `target_spec.box_file_id`!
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

            // Atomically rebind all descendant SQLite `dirty_staging_files`, `rejected_uploads`,
            // `pinned_items`, pending coalesced flushes, and open writable handles so offline
            // edits and concurrent uploads inside the renamed folder stay consistent with `dst_rel`.
            let _ = self
                .hydration
                .rebind_dirty_staging_prefix(self.root.id, &src_rec.rel_path, &dst_rel)
                .await;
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

    async fn resolve_ino_for_rel_path(&self, rel_path: &str) -> Result<u64, i32> {
        let norm = normalize_rel(rel_path);
        if norm.is_empty() {
            return Ok(FUSE_ROOT_ID);
        }

        // Fast path if already cached in `MetadataTable`.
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

    async fn compute_inode_badge_info(
        &self,
        ino: u64,
    ) -> Result<(PathBadgeStatus, bool, bool, Option<String>), i32> {
        if ino == VIRTUAL_NOINDEX_INO || ino == VIRTUAL_ROOT_MARKER_INO {
            return Ok((PathBadgeStatus::Ignored, false, false, None));
        }

        // If `ino` is an un-cached folder that has pinned descendants beneath it, load its
        // immediate children once (bounded timeout so badge queries never stall Dolphin/UI on
        // slow Box API responses) so `Offline` vs `PartialOffline` roll-up is accurate.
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
            let has_pins = self
                .store
                .list_pinned_items_by_prefix(self.root.id, &rel_pfx)
                .map(|v| !v.is_empty())
                .unwrap_or(false);
            if has_pins {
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
                if let Ok(Some(dirty)) = self
                    .store
                    .get_dirty_staging_by_rel_path(self.root.id, &rec.rel_path)
                {
                    match dirty.dirty_state {
                        DirtyStagingState::PendingUpload | DirtyStagingState::Uploading => {
                            return Ok((PathBadgeStatus::Syncing, false, false, None));
                        }
                        DirtyStagingState::Rejected | DirtyStagingState::Conflict => {
                            return Ok((PathBadgeStatus::Error, false, false, dirty.last_error));
                        }
                    }
                }
                if let Ok(Some(rej)) = self.store.get_rejected_upload(self.root.id, &rec.rel_path) {
                    return Ok((PathBadgeStatus::Error, false, false, Some(rej.message)));
                }
                Ok((PathBadgeStatus::Syncing, false, false, None))
            }
            NodeBacking::RemoteFile { box_id, size, .. } => {
                let pinned = self
                    .store
                    .is_item_pinned(self.root.id, Some(box_id), &rec.rel_path)
                    .unwrap_or(false);

                if self
                    .hydration
                    .writer_count_for_path(self.root.id, &rec.rel_path)
                    > 0
                    || active_hyd_ids.contains(box_id)
                {
                    return Ok((PathBadgeStatus::Syncing, pinned, false, None));
                }
                if self
                    .store
                    .has_active_transfer_sessions_by_prefix(self.root.id, &rec.rel_path, Utc::now())
                    .unwrap_or(false)
                {
                    return Ok((PathBadgeStatus::Syncing, pinned, false, None));
                }
                if let Ok(Some(dirty)) = self
                    .store
                    .get_dirty_staging_by_rel_path(self.root.id, &rec.rel_path)
                    .or_else(|_| self.store.get_dirty_staging_by_box_id(self.root.id, box_id))
                {
                    match dirty.dirty_state {
                        DirtyStagingState::PendingUpload | DirtyStagingState::Uploading => {
                            return Ok((PathBadgeStatus::Syncing, pinned, false, None));
                        }
                        DirtyStagingState::Rejected | DirtyStagingState::Conflict => {
                            return Ok((PathBadgeStatus::Error, pinned, false, dirty.last_error));
                        }
                    }
                }
                if let Ok(Some(rej)) = self.store.get_rejected_upload(self.root.id, &rec.rel_path) {
                    return Ok((PathBadgeStatus::Error, pinned, false, Some(rej.message)));
                }

                let resident = self
                    .hydration
                    .item_resident_bytes(self.root.id, Some(box_id), &rec.rel_path)
                    .unwrap_or(0);
                let pin_hydrated = self
                    .store
                    .get_pinned_item_by_box_id(self.root.id, box_id)
                    .ok()
                    .flatten()
                    .is_some_and(|p| p.hydrated);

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
                let pinned = self
                    .store
                    .is_item_pinned(self.root.id, Some(box_id), &rel_pfx)
                    .unwrap_or(false);

                if self
                    .hydration
                    .has_open_writers_under_prefix(self.root.id, &rel_pfx)
                    || self
                        .store
                        .has_active_transfer_sessions_by_prefix(self.root.id, &rel_pfx, Utc::now())
                        .unwrap_or(false)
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

                let dirty_rows = self
                    .store
                    .list_dirty_staging_by_prefix(self.root.id, &rel_pfx)
                    .unwrap_or_default();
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

                let rejected_rows = self
                    .store
                    .list_rejected_uploads_by_prefix(self.root.id, &rel_pfx)
                    .unwrap_or_default();
                if let Some(first_rej) = rejected_rows.first() {
                    return Ok((
                        PathBadgeStatus::Error,
                        pinned,
                        true,
                        Some(first_rej.message.clone()),
                    ));
                }

                let pinned_rows = self
                    .store
                    .list_pinned_items_by_prefix(self.root.id, &rel_pfx)
                    .unwrap_or_default();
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

    async fn set_inode_pinned(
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
                // Uncommitted new file has no remote Box ID yet; once uploaded it can be pinned/unpinned.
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

    async fn dispatch_packet(self: &Arc<Self>, fuse_fd: RawFd, packet: Vec<u8>) {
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
                // Kernel expects NO reply to FUSE_FORGET!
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
                // Kernel expects NO reply to FUSE_BATCH_FORGET!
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

// --- Mount Handle & Multi-Root Mount Manager ---

pub struct OnlineOnlyMountHandle {
    root_id: i64,
    mountpoint: PathBuf,
    fs: Arc<OnlineOnlyFs>,
    shutdown_tx: watch::Sender<bool>,
    loop_task: JoinHandle<()>,
}

impl OnlineOnlyMountHandle {
    /// Mounts an `OnlineOnly` root onto `effective_sync_root_path(&root)` via `fusermount3`
    /// without dynamically linking `libfuse`, awaiting `FUSE_INIT` readiness before returning.
    pub async fn mount(
        root: SyncRoot,
        app_paths: AppPaths,
        store: Arc<StateStore>,
        client: Arc<BoxApiClient>,
        hydration: Arc<HydrationCacheManager>,
        notifier: Arc<dyn Notifier>,
        config: OnlineOnlyMountConfig,
    ) -> Result<Self, FuseMountError> {
        if !probe_fuse_available() {
            return Err(FuseMountError::FuseUnavailable);
        }

        let mountpoint = effective_sync_root_path(&root).to_path_buf();
        fs::create_dir_all(&mountpoint)?;

        // Capture underlying `.openboxsync-root` marker JSON and `.boxignore` rules BEFORE
        // mounting `fuse.openboxsync` over `mountpoint` so we never self-recurse through FUSE.
        let marker = read_root_marker(&mountpoint).unwrap_or(RootMarker {
            version: 1,
            uuid: root.root_marker_uuid.clone(),
            box_folder_id: root.box_folder_id.clone(),
            created_at: root.created_at.clone(),
        });
        let root_marker_bytes = serde_json::to_vec_pretty(&marker).unwrap_or_default();
        let initial_root_boxignore = fs::read_to_string(mountpoint.join(BOXIGNORE_FILENAME)).ok();

        let fuse_fd = mount_via_fusermount(&mountpoint, &app_paths)?;
        let fuse_file = fs::File::from(fuse_fd);
        // SAFETY: `fuse_file` owns the `/dev/fuse` descriptor exclusively for the entire
        // lifetime of `AsyncFd` and is never closed before `AsyncFd` is dropped.
        let async_fd = Arc::new(
            unsafe { AsyncFd::register(fuse_file) }.map_err(|e| FuseMountError::Io(e.into()))?,
        );

        let root_id = root.id;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let fs = OnlineOnlyFs::new(
            root,
            store,
            client,
            hydration,
            notifier,
            config,
            root_marker_bytes,
            initial_root_boxignore,
            shutdown_rx.clone(),
        );
        let (init_tx, init_rx) = oneshot::channel::<()>();

        let fs_for_loop = Arc::clone(&fs);
        let fd_for_loop = Arc::clone(&async_fd);
        let loop_task = tokio::spawn(async move {
            let mut init_tx_opt = Some(init_tx);
            let mut read_buf = vec![0u8; FUSE_READ_BUF_BYTES];

            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    ready = fd_for_loop.readable() => {
                        let Ok(mut guard) = ready else {
                            break;
                        };
                        let raw_fd = guard.get_inner().as_raw_fd();
                        match guard.try_io(|_| read_one_fuse_packet(raw_fd, &mut read_buf)) {
                            Ok(Ok(Some(packet))) => {
                                let is_init = packet.len() >= size_of::<FuseInHeader>() && {
                                    let hdr: FuseInHeader = unsafe { read_pod_unaligned(&packet, 0) };
                                    hdr.opcode == FUSE_INIT
                                };
                                if is_init {
                                    fs_for_loop.dispatch_packet(raw_fd, packet).await;
                                    if let Some(tx) = init_tx_opt.take() {
                                        let _ = tx.send(());
                                    }
                                } else {
                                    let fs_task = Arc::clone(&fs_for_loop);
                                    let fd_keepalive = Arc::clone(&fd_for_loop);
                                    tokio::spawn(async move {
                                        let fd = fd_keepalive.get_ref().as_raw_fd();
                                        fs_task.dispatch_packet(fd, packet).await;
                                    });
                                }
                            }
                            Ok(Ok(None)) => {
                                // `ENODEV`: kernel FUSE session closed cleanly after unmount.
                                break;
                            }
                            Ok(Err(err)) => {
                                tracing::warn!(error = %err, "FUSE device read error; stopping mount loop");
                                break;
                            }
                            Err(_would_block) => {
                                // Edge-triggered readiness cleared; wait for next kernel event.
                            }
                        }
                    }
                }
            }
        });

        let _ = tokio::time::timeout(Duration::from_secs(5), init_rx).await;

        tracing::info!(
            root_id,
            mountpoint = %mountpoint.display(),
            "mounted pure-Rust OnlineOnly FUSE filesystem"
        );

        Ok(Self {
            root_id,
            mountpoint,
            fs,
            shutdown_tx,
            loop_task,
        })
    }

    pub fn root_id(&self) -> i64 {
        self.root_id
    }

    pub fn mountpoint(&self) -> &Path {
        &self.mountpoint
    }

    pub async fn apply_box_events(&self, events: &[BoxEvent], full_invalidation: bool) {
        self.fs.apply_box_events(events, full_invalidation).await;
    }

    pub async fn invalidate_all_metadata(&self) {
        self.fs.apply_box_events(&[], true).await;
    }

    pub async fn invalidate_for_ignore_change(&self) {
        let ignore = self
            .fs
            .store
            .load_online_root_ignore_filter(self.root_id, self.fs.initial_root_boxignore.as_deref())
            .unwrap_or_default();
        let mut meta = self.fs.meta.lock().await;
        meta.invalidate_for_ignore_change(&ignore);
    }

    pub async fn cancel_hydration(&self, box_file_id: &str) -> bool {
        self.fs.cancel_hydration(box_file_id).await
    }

    pub async fn cached_inode_count(&self) -> usize {
        self.fs.meta.lock().await.inodes.len()
    }

    pub async fn query_rel_path_badge(
        &self,
        rel_path: &str,
    ) -> Result<(PathBadgeStatus, bool, bool, Option<String>), i32> {
        let ino = self.fs.resolve_ino_for_rel_path(rel_path).await?;
        self.fs.compute_inode_badge_info(ino).await
    }

    pub async fn set_rel_path_pinned(
        &self,
        rel_path: &str,
        pinned: bool,
    ) -> Result<(PathBadgeStatus, bool, bool), i32> {
        let ino = self.fs.resolve_ino_for_rel_path(rel_path).await?;
        self.fs.set_inode_pinned(ino, pinned).await
    }

    /// Cleanly unmounts this `OnlineOnly` mount via `fusermount3 -uz` and waits for the
    /// `/dev/fuse` loop task to exit (preventing any orphaned `ENOTCONN` mountpoint).
    pub async fn unmount(self) -> io::Result<()> {
        let _ = self.shutdown_tx.send(true);
        // Interrupt all active FUSE requests and hydrations before detaching so blocked readers
        // abort immediately instead of holding up unmount or daemon shutdown.
        {
            let inflight = self
                .fs
                .in_flight_requests
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for tx in inflight.values() {
                let _ = tx.send(true);
            }
        }
        {
            let mut active = self.fs.active_hydrations.lock().await;
            for prog in active.values_mut() {
                prog.cancelled = true;
                let _ = prog.cancel_tx.send(true);
            }
        }
        let mp = self.mountpoint.clone();
        let unmount_res = tokio::task::spawn_blocking(move || unmount_fuse_mountpoint(&mp))
            .await
            .unwrap_or_else(|e| Err(io::Error::other(e.to_string())));
        let _ = tokio::time::timeout(Duration::from_secs(5), self.loop_task).await;
        // Abort and join any pending coalesced/background FUSE flush tasks so no detached task
        // retains `Arc<OnlineOnlyFs>` / `Arc<StateStore>` or touches SQLite after unmount returns.
        let flushes = {
            let mut guard = self
                .fs
                .background_flushes
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        for handle in flushes {
            handle.abort();
            let _ = tokio::time::timeout(Duration::from_secs(1), handle).await;
        }
        unmount_res
    }
}

struct DirFetchGuard<'a> {
    fs: &'a OnlineOnlyFs,
    folder_box_id: String,
    tx: Arc<watch::Sender<Option<DirFetchOutcome>>>,
    completed: bool,
}

impl DirFetchGuard<'_> {
    fn finish(&mut self, outcome: DirFetchOutcome) {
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

/// Manages active `OnlineOnly` FUSE mounts across all configured sync roots in the daemon.
pub struct OnlineOnlyMountManager {
    app_paths: AppPaths,
    store: Arc<StateStore>,
    notifier: Arc<dyn Notifier>,
    config: OnlineOnlyMountConfig,
    lifecycle_lock: Mutex<()>,
    shutting_down: AtomicBool,
    initial_mounts_ready: AtomicBool,
    mounts: Mutex<HashMap<i64, OnlineOnlyMountHandle>>,
}

impl OnlineOnlyMountManager {
    pub fn new(
        app_paths: AppPaths,
        store: Arc<StateStore>,
        notifier: Arc<dyn Notifier>,
        config: OnlineOnlyMountConfig,
    ) -> Self {
        Self {
            app_paths,
            store,
            notifier,
            config,
            lifecycle_lock: Mutex::new(()),
            shutting_down: AtomicBool::new(false),
            initial_mounts_ready: AtomicBool::new(false),
            mounts: Mutex::new(HashMap::new()),
        }
    }

    pub fn mark_initial_mounts_ready(&self) {
        self.initial_mounts_ready.store(true, Ordering::SeqCst);
    }

    pub fn is_initial_mounts_ready(&self) -> bool {
        self.initial_mounts_ready.load(Ordering::SeqCst)
    }

    pub async fn mounted_root_ids(&self) -> Vec<i64> {
        let guard = self.mounts.lock().await;
        let mut ids: Vec<i64> = guard.keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    pub async fn is_mounted(&self, root_id: i64) -> bool {
        self.mounts.lock().await.contains_key(&root_id)
    }

    pub async fn cached_inode_count(&self, root_id: i64) -> Option<usize> {
        let guard = self.mounts.lock().await;
        match guard.get(&root_id) {
            Some(m) => Some(m.cached_inode_count().await),
            None => None,
        }
    }

    /// Reconciles active FUSE mounts against `roots`: unmounts removed/disabled/mode-switched/moved
    /// roots first, then mounts enabled `OnlineOnly` roots when `allow_mounts` is `true`.
    pub async fn sync_mounts(
        &self,
        roots: &[SyncRoot],
        allow_mounts: bool,
        client_and_hydration: Option<(Arc<BoxApiClient>, Arc<HydrationCacheManager>)>,
    ) -> Result<(), FuseMountError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        if self.shutting_down.load(Ordering::SeqCst) {
            self.initial_mounts_ready.store(true, Ordering::SeqCst);
            return Ok(());
        }

        let desired: HashMap<i64, SyncRoot> = if allow_mounts && client_and_hydration.is_some() {
            roots
                .iter()
                .filter(|r| r.enabled && r.sync_mode == SyncMode::OnlineOnly)
                .map(|r| (r.id, r.clone()))
                .collect()
        } else {
            HashMap::new()
        };

        let to_unmount: Vec<OnlineOnlyMountHandle> = {
            let mut guard = self.mounts.lock().await;
            let stale_ids: Vec<i64> = guard
                .iter()
                .filter(|(rid, handle)| match desired.get(rid) {
                    None => true,
                    Some(want) => effective_sync_root_path(want) != handle.mountpoint(),
                })
                .map(|(&rid, _)| rid)
                .collect();
            stale_ids
                .into_iter()
                .filter_map(|rid| guard.remove(&rid))
                .collect()
        };

        // Unmount nested child mounts deepest-first, running mounts at the same depth concurrently.
        unmount_handles_parallel_deepest_first(to_unmount).await;

        let Some((client, hydration)) = client_and_hydration else {
            self.initial_mounts_ready.store(true, Ordering::SeqCst);
            return Ok(());
        };
        if !allow_mounts || desired.is_empty() {
            self.initial_mounts_ready.store(true, Ordering::SeqCst);
            return Ok(());
        };
        if !probe_fuse_available() {
            tracing::warn!("skipping OnlineOnly mount: /dev/fuse or fusermount3 unavailable");
            self.initial_mounts_ready.store(true, Ordering::SeqCst);
            return Ok(());
        }

        // Mount shallowest-first by depth tier, mounting disjoint roots in the same tier concurrently.
        let already_mounted: HashSet<i64> = {
            let guard = self.mounts.lock().await;
            guard.keys().copied().collect()
        };
        let mut by_depth: std::collections::BTreeMap<usize, Vec<(i64, SyncRoot)>> =
            std::collections::BTreeMap::new();
        for (rid, root) in desired {
            if already_mounted.contains(&rid) {
                continue;
            }
            let depth = effective_sync_root_path(&root).components().count();
            by_depth.entry(depth).or_default().push((rid, root));
        }

        for (_depth, mut tier) in by_depth {
            tier.sort_by_key(|(rid, _)| *rid);
            let sem = Arc::new(tokio::sync::Semaphore::new(8));
            let mut join_set = tokio::task::JoinSet::new();
            for (rid, root) in tier {
                let app_paths = self.app_paths.clone();
                let store = Arc::clone(&self.store);
                let client = Arc::clone(&client);
                let hydration = Arc::clone(&hydration);
                let notifier = Arc::clone(&self.notifier);
                let config = self.config.clone();
                let sem_c = Arc::clone(&sem);
                join_set.spawn(async move {
                    let _permit = sem_c.acquire_owned().await;
                    let res = OnlineOnlyMountHandle::mount(
                        root, app_paths, store, client, hydration, notifier, config,
                    )
                    .await;
                    (rid, res)
                });
            }

            let mut first_err: Option<FuseMountError> = None;
            let mut mounted_batch = Vec::new();
            while let Some(joined) = join_set.join_next().await {
                match joined {
                    Ok((rid, Ok(handle))) => mounted_batch.push((rid, handle)),
                    Ok((_rid, Err(err))) => {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                    Err(join_err) => {
                        if first_err.is_none() {
                            first_err =
                                Some(FuseMountError::Io(io::Error::other(join_err.to_string())));
                        }
                    }
                }
            }
            if !mounted_batch.is_empty() {
                if self.shutting_down.load(Ordering::SeqCst) {
                    let handles: Vec<OnlineOnlyMountHandle> =
                        mounted_batch.into_iter().map(|(_, h)| h).collect();
                    unmount_handles_parallel_deepest_first(handles).await;
                    self.initial_mounts_ready.store(true, Ordering::SeqCst);
                    return Ok(());
                }
                let mut guard = self.mounts.lock().await;
                for (rid, handle) in mounted_batch {
                    guard.insert(rid, handle);
                }
            }
            if let Some(err) = first_err {
                self.initial_mounts_ready.store(true, Ordering::SeqCst);
                return Err(err);
            }
        }

        self.initial_mounts_ready.store(true, Ordering::SeqCst);
        Ok(())
    }

    pub async fn unmount_root(&self, root_id: i64) -> io::Result<bool> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let removed = self.mounts.lock().await.remove(&root_id);
        if let Some(h) = removed {
            h.unmount().await?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub async fn unmount_all(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
        let _lifecycle = self.lifecycle_lock.lock().await;
        let all: Vec<OnlineOnlyMountHandle> = {
            let mut guard = self.mounts.lock().await;
            guard.drain().map(|(_, h)| h).collect()
        };
        unmount_handles_parallel_deepest_first(all).await;
    }

    pub async fn invalidate_root(&self, root_id: i64) {
        let guard = self.mounts.lock().await;
        if let Some(h) = guard.get(&root_id) {
            h.invalidate_all_metadata().await;
        }
    }

    pub async fn invalidate_for_ignore_change(&self, target_root_id: Option<i64>) {
        let guard = self.mounts.lock().await;
        for (&rid, h) in guard.iter() {
            if target_root_id.is_none_or(|tid| tid == rid) {
                h.invalidate_for_ignore_change().await;
            }
        }
    }

    pub async fn apply_remote_events(&self, events: &[BoxEvent], full_invalidation: bool) {
        let guard = self.mounts.lock().await;
        for h in guard.values() {
            h.apply_box_events(events, full_invalidation).await;
        }
    }

    pub async fn cancel_hydration(&self, root_id: i64, box_file_id: &str) -> bool {
        let guard = self.mounts.lock().await;
        if let Some(h) = guard.get(&root_id) {
            h.cancel_hydration(box_file_id).await
        } else {
            false
        }
    }

    pub async fn query_rel_path_badge(
        &self,
        root_id: i64,
        rel_path: &str,
    ) -> Option<Result<(PathBadgeStatus, bool, bool, Option<String>), i32>> {
        let fs = {
            let guard = self.mounts.lock().await;
            guard.get(&root_id).map(|h| Arc::clone(&h.fs))
        }?;
        let res = match fs.resolve_ino_for_rel_path(rel_path).await {
            Ok(ino) => fs.compute_inode_badge_info(ino).await,
            Err(errno) => Err(errno),
        };
        Some(res)
    }

    pub async fn set_rel_path_pinned(
        &self,
        root_id: i64,
        rel_path: &str,
        pinned: bool,
    ) -> Option<Result<(PathBadgeStatus, bool, bool), i32>> {
        let fs = {
            let guard = self.mounts.lock().await;
            guard.get(&root_id).map(|h| Arc::clone(&h.fs))
        }?;
        let res = match fs.resolve_ino_for_rel_path(rel_path).await {
            Ok(ino) => fs.set_inode_pinned(ino, pinned).await,
            Err(errno) => Err(errno),
        };
        Some(res)
    }
}

async fn unmount_handles_parallel_deepest_first(handles: Vec<OnlineOnlyMountHandle>) {
    if handles.is_empty() {
        return;
    }
    let mut by_depth: std::collections::BTreeMap<usize, Vec<OnlineOnlyMountHandle>> =
        std::collections::BTreeMap::new();
    for h in handles {
        let depth = h.mountpoint().components().count();
        by_depth.entry(depth).or_default().push(h);
    }
    for (_depth, tier) in by_depth.into_iter().rev() {
        let mut join_set = tokio::task::JoinSet::new();
        for h in tier {
            join_set.spawn(async move {
                let _ = h.unmount().await;
            });
        }
        while join_set.join_next().await.is_some() {}
    }
}

// --- Low-Level `/dev/fuse` + `fusermount3` Helpers ---

fn mount_via_fusermount(
    mountpoint: &Path,
    app_paths: &AppPaths,
) -> Result<OwnedFd, FuseMountError> {
    let (fusermount_bin, is_fuse3) =
        find_fusermount_binary().ok_or(FuseMountError::FuseUnavailable)?;
    let real_home = RealUserHome::resolve()?;

    let mut sv = [-1i32; 2];
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) } != 0 {
        return Err(FuseMountError::Io(io::Error::last_os_error()));
    }
    let parent_sock = unsafe { OwnedFd::from_raw_fd(sv[0]) };
    let child_sock = unsafe { OwnedFd::from_raw_fd(sv[1]) };

    // Prevent `parent_sock` from leaking into `fusermount3`.
    unsafe {
        libc::fcntl(parent_sock.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
    }

    let child_raw_fd = child_sock.as_raw_fd();
    let mount_opts = if is_fuse3 {
        "rw,nosuid,nodev,fsname=openboxsync,subtype=openboxsync"
    } else {
        "rw,nosuid,nodev,nonempty,fsname=openboxsync,subtype=openboxsync"
    };

    let mut cmd = std::process::Command::new(&fusermount_bin);
    sanitize_host_command_env(&mut cmd, &real_home, Some(app_paths.root()));
    cmd.env("_FUSE_COMMFD", child_raw_fd.to_string())
        .arg("-o")
        .arg(mount_opts)
        .arg(mountpoint)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    unsafe {
        cmd.pre_exec(move || {
            if libc::fcntl(child_raw_fd, libc::F_SETFD, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let child = cmd.spawn().map_err(|e| FuseMountError::MountFailed {
        mountpoint: mountpoint.display().to_string(),
        reason: format!("failed spawning {}: {e}", fusermount_bin.display()),
    })?;
    drop(child_sock);

    let recv_res = recv_fd_from_socket(parent_sock.as_raw_fd());
    let output = child
        .wait_with_output()
        .map_err(|e| FuseMountError::MountFailed {
            mountpoint: mountpoint.display().to_string(),
            reason: e.to_string(),
        })?;

    match recv_res {
        Ok(fuse_fd) if output.status.success() => {
            unsafe {
                libc::fcntl(fuse_fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
                let cur_fl = libc::fcntl(fuse_fd.as_raw_fd(), libc::F_GETFL);
                if cur_fl >= 0 {
                    libc::fcntl(
                        fuse_fd.as_raw_fd(),
                        libc::F_SETFL,
                        cur_fl | libc::O_NONBLOCK,
                    );
                }
            }
            Ok(fuse_fd)
        }
        Ok(_fd) => {
            let _ = unmount_fuse_mountpoint(mountpoint);
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            Err(FuseMountError::MountFailed {
                mountpoint: mountpoint.display().to_string(),
                reason: format!("fusermount exited with {}: {stderr}", output.status),
            })
        }
        Err(recv_err) => {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let detail = if stderr.is_empty() {
                recv_err.to_string()
            } else {
                format!("{stderr} ({recv_err})")
            };
            Err(FuseMountError::MountFailed {
                mountpoint: mountpoint.display().to_string(),
                reason: detail,
            })
        }
    }
}

fn recv_fd_from_socket(sock_fd: RawFd) -> io::Result<OwnedFd> {
    let mut data_buf = [0u8; 16];
    let mut iov = libc::iovec {
        iov_base: data_buf.as_mut_ptr().cast(),
        iov_len: data_buf.len(),
    };

    let cmsg_space = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as u32) } as usize;
    let mut cmsg_buf = vec![0u8; cmsg_space];

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_space as _;

    loop {
        let rc = unsafe { libc::recvmsg(sock_fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "fusermount closed control socket without sending /dev/fuse descriptor",
            ));
        }
        break;
    }

    let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    if cmsg.is_null() {
        return Err(io::Error::other("missing SCM_RIGHTS control header"));
    }
    let hdr = unsafe { *cmsg };
    if hdr.cmsg_level != libc::SOL_SOCKET || hdr.cmsg_type != libc::SCM_RIGHTS {
        return Err(io::Error::other(
            "unexpected control message on _FUSE_COMMFD",
        ));
    }

    let fd_ptr = unsafe { libc::CMSG_DATA(cmsg) }.cast::<RawFd>();
    let raw_fd = unsafe { std::ptr::read_unaligned(fd_ptr) };
    if raw_fd < 0 {
        return Err(io::Error::other("invalid negative /dev/fuse descriptor"));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
}

/// Non-blocking single-packet read from `/dev/fuse`. Loops past `EINTR` and `ENOENT`
/// (kernel-interrupted FUSE requests) so edge-triggered `AsyncFd` never stalls; returns `Ok(None)`
/// on `ENODEV` (clean unmount) and `Err(WouldBlock)` on `EAGAIN`.
fn read_one_fuse_packet(fuse_fd: RawFd, buf: &mut [u8]) -> io::Result<Option<Vec<u8>>> {
    loop {
        let n = unsafe { libc::read(fuse_fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n > 0 {
            let len = n as usize;
            return Ok(Some(buf[..len].to_vec()));
        }
        if n == 0 {
            return Ok(None);
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) | Some(libc::ENOENT) => continue,
            Some(libc::ENODEV) => return Ok(None),
            _ => return Err(err),
        }
    }
}

fn write_fuse_reply(fuse_fd: RawFd, unique: u64, payload: &[u8]) {
    let hdr = FuseOutHeader {
        len: (size_of::<FuseOutHeader>() + payload.len()) as u32,
        error: 0,
        unique,
    };
    let hdr_bytes = pod_to_slice(&hdr);
    let iov = [
        libc::iovec {
            iov_base: hdr_bytes.as_ptr() as *mut libc::c_void,
            iov_len: hdr_bytes.len(),
        },
        libc::iovec {
            iov_base: payload.as_ptr() as *mut libc::c_void,
            iov_len: payload.len(),
        },
    ];
    let iovcnt = if payload.is_empty() { 1 } else { 2 };
    loop {
        let rc = unsafe { libc::writev(fuse_fd, iov.as_ptr(), iovcnt) };
        if rc >= 0 {
            break;
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            break;
        }
    }
}

fn write_fuse_error(fuse_fd: RawFd, unique: u64, pos_errno: i32) {
    let errno = pos_errno.abs().max(1);
    let hdr = FuseOutHeader {
        len: size_of::<FuseOutHeader>() as u32,
        error: -errno,
        unique,
    };
    let hdr_bytes = pod_to_slice(&hdr);
    loop {
        let rc = unsafe { libc::write(fuse_fd, hdr_bytes.as_ptr().cast(), hdr_bytes.len()) };
        if rc >= 0 {
            break;
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            break;
        }
    }
}

/// Appends an 8-byte-aligned `fuse_dirent` record into `out` if it fits within `max_cap`.
pub(crate) fn append_fuse_dirent(
    out: &mut Vec<u8>,
    max_cap: usize,
    ino: u64,
    next_offset: u64,
    dt_type: u32,
    name_bytes: &[u8],
) -> bool {
    let raw_len = size_of::<FuseDirentHeader>() + name_bytes.len();
    let aligned_len = (raw_len + 7) & !7;
    if out.len() + aligned_len > max_cap {
        return false;
    }

    let hdr = FuseDirentHeader {
        ino,
        off: next_offset,
        namelen: name_bytes.len() as u32,
        typ: dt_type,
    };
    out.extend_from_slice(pod_to_slice(&hdr));
    out.extend_from_slice(name_bytes);
    let pad = aligned_len - raw_len;
    if pad > 0 {
        out.extend(std::iter::repeat_n(0u8, pad));
    }
    true
}

fn encode_xattr_reply(value: &[u8], max_size: u32) -> Result<Vec<u8>, i32> {
    if max_size == 0 {
        let out = FuseGetxattrOut {
            size: value.len() as u32,
            padding: 0,
        };
        return Ok(pod_to_bytes(&out));
    }
    if (max_size as usize) < value.len() {
        return Err(libc::ERANGE);
    }
    Ok(value.to_vec())
}

fn statvfs_bytes(path: &Path) -> io::Result<(u64, u64)> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let unit = if st.f_frsize > 0 {
        st.f_frsize as u64
    } else {
        st.f_bsize as u64
    };
    Ok((
        (st.f_blocks as u64).saturating_mul(unit),
        (st.f_bavail as u64).saturating_mul(unit),
    ))
}

unsafe fn read_pod_unaligned<T: Copy>(bytes: &[u8], offset: usize) -> T {
    debug_assert!(offset + size_of::<T>() <= bytes.len());
    std::ptr::read_unaligned(bytes.as_ptr().add(offset).cast::<T>())
}

fn try_read_pod<T: Copy>(bytes: &[u8]) -> Option<T> {
    if bytes.len() < size_of::<T>() {
        None
    } else {
        Some(unsafe { read_pod_unaligned(bytes, 0) })
    }
}

fn pod_to_slice<T: Copy>(val: &T) -> &[u8] {
    unsafe { std::slice::from_raw_parts((val as *const T).cast::<u8>(), size_of::<T>()) }
}

fn pod_to_bytes<T: Copy>(val: &T) -> Vec<u8> {
    pod_to_slice(val).to_vec()
}

fn parse_cstr(bytes: &[u8]) -> Option<(&str, &[u8])> {
    let nul_pos = bytes.iter().position(|&b| b == 0)?;
    let s = std::str::from_utf8(&bytes[..nul_pos]).ok()?;
    Some((s, &bytes[nul_pos + 1..]))
}

fn parse_two_cstrs(bytes: &[u8]) -> Option<(&str, &str)> {
    let (first, rest) = parse_cstr(bytes)?;
    let (second, _) = parse_cstr(rest)?;
    Some((first, second))
}

fn normalize_rel(rel: &str) -> String {
    rel.trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect::<Vec<_>>()
        .join("/")
}

fn join_rel(parent_rel: &str, name: &str) -> String {
    let p = normalize_rel(parent_rel);
    let n = name.trim_matches('/');
    if p.is_empty() {
        n.to_string()
    } else {
        format!("{p}/{n}")
    }
}

fn split_parent_and_name(rel_path: &str) -> (&str, &str) {
    let trimmed = rel_path.trim_matches('/');
    match trimmed.rsplit_once('/') {
        Some((p, n)) => (p, n),
        None => ("", trimmed),
    }
}

fn current_unix_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

fn split_ns(ns: i64) -> (u64, u32) {
    if ns <= 0 {
        return (0, 0);
    }
    let u = ns as u64;
    (u / 1_000_000_000, (u % 1_000_000_000) as u32)
}

fn io_err_to_errno(err: io::Error) -> i32 {
    if let Some(raw) = err.raw_os_error() {
        return raw;
    }
    match err.kind() {
        io::ErrorKind::NotFound => libc::ENOENT,
        io::ErrorKind::PermissionDenied => libc::EACCES,
        io::ErrorKind::AlreadyExists => libc::EEXIST,
        io::ErrorKind::InvalidInput => libc::EINVAL,
        io::ErrorKind::WouldBlock => libc::EAGAIN,
        io::ErrorKind::Interrupted => libc::EINTR,
        _ => libc::EIO,
    }
}

fn box_api_err_to_errno(err: BoxApiError) -> i32 {
    match err {
        BoxApiError::NotFound(_) => libc::ENOENT,
        BoxApiError::Forbidden { .. } => libc::EACCES,
        BoxApiError::Conflict { .. } => libc::EEXIST,
        BoxApiError::StorageQuotaExceeded { .. } => libc::ENOSPC,
        BoxApiError::FileSizeLimitExceeded { .. } => libc::EFBIG,
        BoxApiError::Api {
            code: Some(ref c), ..
        } if c.contains("not_empty") => libc::ENOTEMPTY,
        BoxApiError::Io(io_err) => io_err_to_errno(io_err),
        _ => libc::EIO,
    }
}

fn hydration_err_to_errno(err: HydrationError) -> i32 {
    match err {
        HydrationError::ThumbnailerBlocked { .. } => libc::EACCES,
        HydrationError::Api(api_err) => box_api_err_to_errno(api_err),
        HydrationError::Io(io_err) => io_err_to_errno(io_err),
        HydrationError::Transfer(_)
        | HydrationError::Db(_)
        | HydrationError::InvalidCachePath(_) => libc::EIO,
    }
}

fn is_rel_at_or_under(candidate: &str, prefix: &str) -> bool {
    let norm_cand = candidate.trim_matches('/');
    let norm_pfx = prefix.trim_matches('/');
    if norm_pfx.is_empty() {
        return true;
    }
    norm_cand == norm_pfx
        || norm_cand
            .strip_prefix(norm_pfx)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn is_rel_strictly_under(candidate: &str, prefix: &str) -> bool {
    let norm_cand = candidate.trim_matches('/');
    let norm_pfx = prefix.trim_matches('/');
    if norm_cand.is_empty() {
        return false;
    }
    if norm_pfx.is_empty() {
        return true;
    }
    norm_cand
        .strip_prefix(norm_pfx)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn eval_dir_rollup_in_meta(
    meta: &MetadataTable,
    dir_ino: u64,
    dir_rel: &str,
    folder_pinned: bool,
    pinned_rows: &[PinnedItem],
    resident_map: &HashMap<String, u64>,
) -> PathBadgeStatus {
    if folder_pinned {
        let any_unhydrated_pin = pinned_rows.iter().any(|p| {
            p.item_type == ItemType::File && is_rel_at_or_under(&p.rel_path, dir_rel) && !p.hydrated
        });
        return if any_unhydrated_pin {
            PathBadgeStatus::PartialOffline
        } else {
            PathBadgeStatus::Offline
        };
    }

    if let Some(listing) = meta.dir_cache.get(&dir_ino) {
        let mut child_statuses = Vec::with_capacity(listing.child_inos.len());
        for &c_ino in &listing.child_inos {
            let Some(crec) = meta.get(c_ino) else {
                continue;
            };
            let st = match &crec.backing {
                NodeBacking::LocalScratchFile { .. } | NodeBacking::LocalScratchFolder { .. } => {
                    PathBadgeStatus::Ignored
                }
                NodeBacking::LocalDirtyOnlyFile { .. } => PathBadgeStatus::Syncing,
                NodeBacking::RemoteFile { box_id, size, .. } => {
                    let pin_entry = pinned_rows.iter().find(|p| p.box_id == *box_id);
                    let inherited_folder_pin = pinned_rows.iter().any(|p| {
                        p.item_type == ItemType::Folder
                            && is_rel_strictly_under(&crec.rel_path, &p.rel_path)
                    });
                    let is_pinned = pin_entry.is_some() || inherited_folder_pin;
                    let pin_hydrated = pin_entry.is_some_and(|p| p.hydrated);
                    let resident = resident_map.get(box_id).copied().unwrap_or(0);
                    if (is_pinned && (pin_hydrated || *size == 0))
                        || (*size > 0 && resident >= *size)
                    {
                        PathBadgeStatus::Offline
                    } else if resident > 0 && resident < *size {
                        PathBadgeStatus::PartialOffline
                    } else {
                        PathBadgeStatus::OnlineOnly
                    }
                }
                NodeBacking::RemoteFolder { box_id, .. } => {
                    let child_folder_pinned = pinned_rows.iter().any(|p| {
                        p.item_type == ItemType::Folder
                            && (p.box_id == *box_id || p.rel_path == crec.rel_path)
                    });
                    eval_dir_rollup_in_meta(
                        meta,
                        c_ino,
                        &crec.rel_path,
                        child_folder_pinned,
                        pinned_rows,
                        resident_map,
                    )
                }
            };
            child_statuses.push(st);
        }
        return PathBadgeStatus::combine_children(child_statuses, false);
    }

    // Cold folder whose directory listing has not been fetched yet:
    // if any pinned item or resident clean block lies strictly beneath `dir_rel`, roll up to `PartialOffline`.
    let has_pinned_descendant = pinned_rows
        .iter()
        .any(|p| is_rel_strictly_under(&p.rel_path, dir_rel));
    let has_cached_descendant = meta.inodes.values().any(|r| {
        is_rel_strictly_under(&r.rel_path, dir_rel)
            && match &r.backing {
                NodeBacking::RemoteFile { box_id, .. } => {
                    resident_map.get(box_id).copied().unwrap_or(0) > 0
                }
                _ => false,
            }
    });
    if has_pinned_descendant || has_cached_descendant {
        PathBadgeStatus::PartialOffline
    } else {
        PathBadgeStatus::OnlineOnly
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fuse_kernel_uapi_struct_sizes() {
        assert_eq!(size_of::<FuseInHeader>(), 40);
        assert_eq!(size_of::<FuseOutHeader>(), 16);
        assert_eq!(size_of::<FuseAttr>(), 88);
        assert_eq!(size_of::<FuseEntryOut>(), 128);
        assert_eq!(size_of::<FuseAttrOut>(), 104);
        assert_eq!(size_of::<FuseForgetIn>(), 8);
        assert_eq!(size_of::<FuseBatchForgetIn>(), 8);
        assert_eq!(size_of::<FuseForgetOne>(), 16);
        assert_eq!(size_of::<FuseSetattrIn>(), 88);
        assert_eq!(size_of::<FuseMknodIn>(), 16);
        assert_eq!(size_of::<FuseMkdirIn>(), 8);
        assert_eq!(size_of::<FuseRenameIn>(), 8);
        assert_eq!(size_of::<FuseRename2In>(), 16);
        assert_eq!(size_of::<FuseOpenIn>(), 8);
        assert_eq!(size_of::<FuseCreateIn>(), 16);
        assert_eq!(size_of::<FuseOpenOut>(), 16);
        assert_eq!(size_of::<FuseCreateOut>(), 144);
        assert_eq!(size_of::<FuseReadIn>(), 40);
        assert_eq!(size_of::<FuseWriteIn>(), 40);
        assert_eq!(size_of::<FuseWriteOut>(), 8);
        assert_eq!(size_of::<FuseFlushIn>(), 24);
        assert_eq!(size_of::<FuseReleaseIn>(), 24);
        assert_eq!(size_of::<FuseFsyncIn>(), 16);
        assert_eq!(size_of::<FuseSetxattrCompatIn>(), 8);
        assert_eq!(size_of::<FuseGetxattrIn>(), 8);
        assert_eq!(size_of::<FuseGetxattrOut>(), 8);
        assert_eq!(size_of::<FuseInterruptIn>(), 8);
        assert_eq!(size_of::<FuseKstatfs>(), 80);
        assert_eq!(size_of::<FuseStatfsOut>(), 80);
        assert_eq!(size_of::<FuseInitPrefixIn>(), 16);
        assert_eq!(size_of::<FuseInitOut>(), 64);
        assert_eq!(size_of::<FuseDirentHeader>(), 24);
    }

    #[test]
    fn test_dirent_8_byte_alignment_and_capacity_bound() {
        let mut buf = Vec::new();
        assert!(append_fuse_dirent(
            &mut buf,
            64,
            1,
            1,
            libc::DT_DIR as u32,
            b"."
        ));
        // 24 + 1 = 25 -> aligned to 32 bytes
        assert_eq!(buf.len(), 32);

        assert!(append_fuse_dirent(
            &mut buf,
            64,
            2,
            2,
            libc::DT_REG as u32,
            b"eightchr"
        ));
        // 24 + 8 = 32 -> total 64 bytes
        assert_eq!(buf.len(), 64);

        // Next record exceeds 64-byte cap and must be rejected cleanly without partial write.
        assert!(!append_fuse_dirent(
            &mut buf,
            64,
            10,
            3,
            libc::DT_REG as u32,
            b"extra.txt"
        ));
        assert_eq!(buf.len(), 64);
    }

    #[test]
    fn test_metadata_table_lru_bound_preserves_open_and_scratch() {
        let mut table = MetadataTable::new("0", 20);
        // Insert an open remote file and a scratch file that must never be evicted.
        let pinned_open_ino = table.upsert_node(
            FUSE_ROOT_ID,
            "open.txt".to_string(),
            "open.txt".to_string(),
            NodeBacking::RemoteFile {
                box_id: "f_open".to_string(),
                parent_box_id: "0".to_string(),
                size: 100,
                sha1: None,
                etag: Some("1".to_string()),
                content_modified_at: None,
                modified_ns: 0,
            },
        );
        table.get_mut(pinned_open_ino).unwrap().open_handles = 1;

        let scratch_ino = table.upsert_node(
            FUSE_ROOT_ID,
            ".goutputstream-1".to_string(),
            ".goutputstream-1".to_string(),
            NodeBacking::LocalScratchFile {
                scratch_path: PathBuf::from("/tmp/scr"),
                size: 12,
                modified_ns: 0,
            },
        );

        for i in 0..100 {
            table.upsert_node(
                FUSE_ROOT_ID,
                format!("file_{i}.bin"),
                format!("file_{i}.bin"),
                NodeBacking::RemoteFile {
                    box_id: format!("id_{i}"),
                    parent_box_id: "0".to_string(),
                    size: 4096,
                    sha1: None,
                    etag: Some("1".to_string()),
                    content_modified_at: None,
                    modified_ns: 0,
                },
            );
        }

        assert!(table.inodes.len() <= 20);
        assert!(table.get(pinned_open_ino).is_some());
        assert!(table.get(scratch_ino).is_some());
    }

    #[test]
    fn test_proc_caller_comm_and_xattr_encoding() {
        let self_comm = read_proc_caller_comm(std::process::id());
        assert!(self_comm.is_some());

        let size_query = encode_xattr_reply(b"false", 0).unwrap();
        assert_eq!(size_query.len(), size_of::<FuseGetxattrOut>());
        let out: FuseGetxattrOut = unsafe { read_pod_unaligned(&size_query, 0) };
        assert_eq!(out.size, 5);

        assert_eq!(encode_xattr_reply(b"false", 4), Err(libc::ERANGE));
        assert_eq!(encode_xattr_reply(b"false", 16).unwrap(), b"false");
    }
}
