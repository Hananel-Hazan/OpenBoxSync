//! Pure-Rust `/dev/fuse` virtual filesystem for `SyncMode::OnlineOnly` mounts (zero `libfuse` C links).
//!
//! Built atop the cross-platform [`openboxsync_core::virtual_fs`] orchestration seam (`MetadataTable`,
//! `OnlineOverlayIndex`, caller anti-storm classifiers, and `HydrationProgressTracker`), keeping only
//! Linux-specific `/dev/fuse` wire protocol, POSIX operation dispatch, and `fusermount3` lifecycle here:
//! - [`protocol`]: Linux `/dev/fuse` ABI 7.31 opcodes, wire structs (`READDIRPLUS`, negative `nodeid = 0`,
//!   `FUSE_NOTIFY_INVAL_*`), packet framing, and `errno` translation.
//! - [`ops`]: `OnlineOnlyFs` FUSE request dispatcher and POSIX filesystem operations.
//! - [`manager`]: `OnlineOnlyMountHandle`, `fusermount3` descriptor handoff, and multi-root lifecycle.

#[cfg(test)]
mod broken_disk;
mod manager;
mod ops;
mod protocol;
#[cfg(test)]
mod test_support;

pub use manager::{OnlineOnlyMountHandle, OnlineOnlyMountManager};
pub use openboxsync_core::virtual_fs::{
    classify_proc_caller_identity, CallerCommResolver, OnlineOnlyMountConfig, OnlineOverlayIndex,
    DEFAULT_DESKTOP_HYDRATION_NOTIFY_DELAY, DEFAULT_DIR_CACHE_TTL,
    DEFAULT_HYDRATION_NOTIFY_THRESHOLD_BYTES, DEFAULT_MAX_METADATA_ENTRIES,
    DEFAULT_NEW_FILE_FLUSH_COALESCE, VIRTUAL_NOINDEX_FILENAME, XDG_ROBOTS_INDEX_XATTR,
};

use std::collections::HashMap;
use std::fs;
use std::io;
use std::sync::{Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};
use thiserror::Error;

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

fn read_tgid_from_proc_status(pid: u32) -> Option<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Tgid:") {
            return rest.trim().parse::<u32>().ok().filter(|&v| v > 0);
        }
    }
    None
}

const CALLER_COMM_CACHE_TTL: Duration = Duration::from_secs(2);
const CALLER_COMM_CACHE_MAX_ENTRIES: usize = 256;

struct CallerCommCacheEntry {
    comm: String,
    expires_at: Instant,
    last_used_seq: u64,
}

#[derive(Default)]
struct CallerCommCache {
    entries: HashMap<u32, CallerCommCacheEntry>,
    next_seq: u64,
}

impl CallerCommCache {
    fn lookup(&mut self, pid: u32, now: Instant) -> Option<String> {
        let valid = self
            .entries
            .get(&pid)
            .is_some_and(|entry| entry.expires_at > now);
        if !valid {
            self.entries.remove(&pid);
            return None;
        }
        self.next_seq = self.next_seq.wrapping_add(1);
        let seq = self.next_seq;
        let entry = self.entries.get_mut(&pid)?;
        entry.last_used_seq = seq;
        Some(entry.comm.clone())
    }

    fn insert_with_cap(
        &mut self,
        pid: u32,
        comm: String,
        now: Instant,
        ttl: Duration,
        max_entries: usize,
    ) {
        if max_entries == 0 || ttl.is_zero() {
            return;
        }
        if self.entries.len() >= max_entries {
            self.entries.retain(|_, entry| entry.expires_at > now);
        }
        while self.entries.len() >= max_entries && !self.entries.contains_key(&pid) {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used_seq)
                .map(|(&k, _)| k);
            let Some(victim) = oldest else {
                break;
            };
            self.entries.remove(&victim);
        }
        self.next_seq = self.next_seq.wrapping_add(1);
        let seq = self.next_seq;
        self.entries.insert(
            pid,
            CallerCommCacheEntry {
                comm,
                expires_at: now + ttl,
                last_used_seq: seq,
            },
        );
    }

    fn lookup_or_resolve_with<F>(
        cache: &StdMutex<Self>,
        pid: u32,
        now: Instant,
        ttl: Duration,
        max_entries: usize,
        resolve: F,
    ) -> Option<String>
    where
        F: FnOnce(u32) -> Option<String>,
    {
        if pid == 0 {
            return None;
        }
        if let Some(hit) = cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .lookup(pid, now)
        {
            return Some(hit);
        }
        let resolved = resolve(pid)?;
        cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert_with_cap(pid, resolved.clone(), now, ttl, max_entries);
        Some(resolved)
    }
}

fn read_proc_caller_comm_uncached(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    let thread_comm = fs::read_to_string(format!("/proc/{pid}/comm")).ok();
    let tgid = read_tgid_from_proc_status(pid).unwrap_or(pid);
    let process_comm = if tgid == pid {
        thread_comm.clone()
    } else {
        fs::read_to_string(format!("/proc/{tgid}/comm")).ok()
    };
    let cmdline = fs::read(format!("/proc/{tgid}/cmdline")).ok();

    classify_proc_caller_identity(
        thread_comm.as_deref(),
        process_comm.as_deref(),
        cmdline.as_deref(),
    )
}

/// Resolves the Linux caller identity for `pid` across `/proc/<tid>/comm`, `/proc/<tgid>/comm`,
/// and `/proc/<tgid>/cmdline`, briefly caching positive resolutions in a bounded TTL cache so
/// repeated FUSE requests from the same process avoid per-call `/proc` reads.
pub fn read_proc_caller_comm(pid: u32) -> Option<String> {
    static CACHE: OnceLock<StdMutex<CallerCommCache>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| StdMutex::new(CallerCommCache::default()));
    CallerCommCache::lookup_or_resolve_with(
        cache,
        pid,
        Instant::now(),
        CALLER_COMM_CACHE_TTL,
        CALLER_COMM_CACHE_MAX_ENTRIES,
        read_proc_caller_comm_uncached,
    )
}

#[cfg(test)]
mod tests {
    use super::protocol::*;
    use super::*;
    use openboxsync_core::hydration::is_thumbnailer_or_indexer_comm;
    use openboxsync_core::virtual_fs::{MetadataTable, NodeBacking};
    use std::mem::size_of;
    use std::path::PathBuf;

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
        assert_eq!(size_of::<FuseAccessIn>(), 8);
        assert_eq!(size_of::<FuseKstatfs>(), 80);
        assert_eq!(size_of::<FuseStatfsOut>(), 80);
        assert_eq!(size_of::<FuseInitPrefixIn>(), 16);
        assert_eq!(size_of::<FuseInitOut>(), 64);
        assert_eq!(size_of::<FuseDirentHeader>(), 24);
        assert_eq!(size_of::<FuseDirentPlusHeader>(), 152);
        assert_eq!(size_of::<FuseNotifyInvalInodeOut>(), 24);
        assert_eq!(size_of::<FuseNotifyInvalEntryOut>(), 16);
    }

    #[test]
    fn test_classify_proc_caller_distinguishes_kioworker_file_vs_thumbnail_and_worker_threads() {
        // KDE Plasma 6 Dolphin file copy (`kio_file.so`) MUST be allowed!
        let kio_file_cmd = b"/usr/lib/x86_64-linux-gnu/libexec/kf6/kioworker\0/usr/lib/x86_64-linux-gnu/qt6/plugins/kf6/kio/kio_file.so\0file\0\0";
        let file_id =
            classify_proc_caller_identity(Some("kioworker"), Some("kioworker"), Some(kio_file_cmd))
                .unwrap();
        assert_eq!(file_id, "kioworker:file");
        assert!(!is_thumbnailer_or_indexer_comm(&file_id));

        // KDE Plasma 6 Dolphin thumbnail preview (`thumbnail.so`) MUST be blocked!
        let kio_thumb_cmd = b"/usr/lib/x86_64-linux-gnu/libexec/kf6/kioworker\0/usr/lib/x86_64-linux-gnu/qt6/plugins/kf6/kio/thumbnail.so\0thumbnail\0\0";
        let thumb_id = classify_proc_caller_identity(
            Some("kioworker"),
            Some("kioworker"),
            Some(kio_thumb_cmd),
        )
        .unwrap();
        assert_eq!(thumb_id, "kio_thumbnail");
        assert!(is_thumbnailer_or_indexer_comm(&thumb_id));

        // Worker thread inside `glycin-image-rs` with generic thread comm `"pool-glycin"` MUST be blocked via tgid comm!
        let glycin_id =
            classify_proc_caller_identity(Some("pool-glycin"), Some("glycin-image-rs"), None)
                .unwrap();
        assert_eq!(glycin_id, "glycin-image-rs");
        assert!(is_thumbnailer_or_indexer_comm(&glycin_id));
    }

    #[test]
    fn test_dirent_and_direntplus_8_byte_alignment_and_capacity_bound() {
        let mut buf = Vec::new();
        assert!(append_fuse_dirent(
            &mut buf,
            64,
            1,
            1,
            libc::DT_DIR as u32,
            b"."
        ));
        assert_eq!(buf.len(), 32);

        assert!(append_fuse_dirent(
            &mut buf,
            64,
            2,
            2,
            libc::DT_REG as u32,
            b"eightchr"
        ));
        assert_eq!(buf.len(), 64);

        assert!(!append_fuse_dirent(
            &mut buf,
            64,
            10,
            3,
            libc::DT_REG as u32,
            b"extra.txt"
        ));
        assert_eq!(buf.len(), 64);

        let mut plus_buf = Vec::new();
        assert!(append_fuse_dirent_plus(
            &mut plus_buf,
            200,
            FuseEntryOut::default(),
            10,
            1,
            libc::DT_REG as u32,
            b"doc.pdf"
        ));
        assert_eq!(plus_buf.len(), 160);
    }

    #[test]
    fn test_metadata_table_lru_bound_preserves_open_and_scratch() {
        let mut table = MetadataTable::new("0", 20);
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

    #[test]
    fn test_multi_mount_metadata_budget_scales_under_100k_cap_and_preserves_custom_caps() {
        assert_eq!(
            manager::effective_per_mount_metadata_budget(DEFAULT_MAX_METADATA_ENTRIES, 1),
            DEFAULT_MAX_METADATA_ENTRIES
        );
        assert_eq!(
            manager::effective_per_mount_metadata_budget(DEFAULT_MAX_METADATA_ENTRIES, 2),
            DEFAULT_MAX_METADATA_ENTRIES
        );
        assert_eq!(
            manager::effective_per_mount_metadata_budget(DEFAULT_MAX_METADATA_ENTRIES, 10),
            10_000
        );
        assert_eq!(
            manager::effective_per_mount_metadata_budget(DEFAULT_MAX_METADATA_ENTRIES, 50),
            2_000
        );
        // Never drops below minimum per-mount floor even at 100 mounts
        assert_eq!(
            manager::effective_per_mount_metadata_budget(DEFAULT_MAX_METADATA_ENTRIES, 100),
            manager::MIN_PER_MOUNT_METADATA_ENTRIES
        );
        // Explicit custom/test caps are respected verbatim
        assert_eq!(manager::effective_per_mount_metadata_budget(64, 50), 64);
    }

    #[test]
    fn test_caller_comm_cache_reuses_hits_expires_ttl_skips_none_and_bounds_capacity() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let cache = StdMutex::new(CallerCommCache::default());
        let calls = AtomicUsize::new(0);
        let t0 = Instant::now();
        let ttl = Duration::from_secs(2);

        // pid == 0 never invokes the resolver.
        assert_eq!(
            CallerCommCache::lookup_or_resolve_with(&cache, 0, t0, ttl, 4, |_| {
                calls.fetch_add(1, Ordering::SeqCst);
                Some("ignored".to_string())
            }),
            None
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // First lookup populates cache; repeat within TTL hits without calling resolver.
        assert_eq!(
            CallerCommCache::lookup_or_resolve_with(&cache, 100, t0, ttl, 4, |_| {
                calls.fetch_add(1, Ordering::SeqCst);
                Some("dolphin".to_string())
            })
            .as_deref(),
            Some("dolphin")
        );
        assert_eq!(
            CallerCommCache::lookup_or_resolve_with(
                &cache,
                100,
                t0 + Duration::from_millis(500),
                ttl,
                4,
                |_| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Some("stale".to_string())
                },
            )
            .as_deref(),
            Some("dolphin")
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // After TTL expiry, PID is re-resolved safely (handling PID reuse).
        assert_eq!(
            CallerCommCache::lookup_or_resolve_with(
                &cache,
                100,
                t0 + Duration::from_secs(3),
                ttl,
                4,
                |_| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Some("kio_thumbnail".to_string())
                },
            )
            .as_deref(),
            Some("kio_thumbnail")
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Negative (`None`) resolutions are never cached.
        let t1 = t0 + Duration::from_secs(3);
        assert_eq!(
            CallerCommCache::lookup_or_resolve_with(&cache, 200, t1, ttl, 4, |_| {
                calls.fetch_add(1, Ordering::SeqCst);
                None
            }),
            None
        );
        assert_eq!(
            CallerCommCache::lookup_or_resolve_with(&cache, 200, t1, ttl, 4, |_| {
                calls.fetch_add(1, Ordering::SeqCst);
                Some("revived".to_string())
            })
            .as_deref(),
            Some("revived")
        );
        assert_eq!(calls.load(Ordering::SeqCst), 4);

        // Bounded capacity evicts LRU entries and never grows past `max_entries`.
        for pid in 300u32..310 {
            let name = format!("proc-{pid}");
            let res = CallerCommCache::lookup_or_resolve_with(&cache, pid, t1, ttl, 4, |_| {
                Some(name.clone())
            });
            assert_eq!(res.as_deref(), Some(name.as_str()));
        }
        assert!(cache.lock().unwrap().entries.len() <= 4);
    }
}
