//! Pure-Rust `/dev/fuse` virtual filesystem for `SyncMode::OnlineOnly` mounts (zero `libfuse` C links).
//!
//! Decomposed into cohesive submodules:
//! - [`protocol`]: Linux `/dev/fuse` ABI 7.31 opcodes, wire structs (`READDIRPLUS`, negative `nodeid = 0`,
//!   `FUSE_NOTIFY_INVAL_*`), packet framing, and `errno` translation.
//! - [`meta_cache`]: Bounded (`<= 50,000` inodes) in-memory metadata tree, directory listing cache,
//!   negative-lookup cache slots, and recursive folder roll-up logic.
//! - [`overlay_index`]: Unified `RwLock` in-memory view of dirty staging, pinned items, and upload
//!   rejections so hot FUSE `lookup`/`getattr`/`readdirplus`/badge paths acquire zero SQLite locks.
//! - [`ops`]: `OnlineOnlyFs` FUSE request dispatcher and POSIX filesystem operations.
//! - [`manager`]: `OnlineOnlyMountHandle`, `fusermount3` descriptor handoff, and multi-root lifecycle.

mod manager;
mod meta_cache;
mod ops;
pub mod overlay_index;
mod protocol;

pub use manager::{OnlineOnlyMountHandle, OnlineOnlyMountManager};

use openboxsync_core::hydration::is_thumbnailer_or_indexer_comm;
use std::fs;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;

/// Maximum metadata cache entries (`<= 50,000` inodes) held in RAM per `OnlineOnly` mount.
pub const DEFAULT_MAX_METADATA_ENTRIES: usize = 50_000;

/// Default TTL (`10 min`) before a cached remote folder listing triggers background stale-while-revalidate
/// (while `/2.0/events` pushes active invalidations immediately).
pub const DEFAULT_DIR_CACHE_TTL: Duration = Duration::from_secs(600);

/// Default coalesce window on newly created non-ignored files so editor `close(tmp)` + `rename(tmp, target)`
/// sequences coalesce cleanly into a single in-place version upload on `target`'s `box_file_id`.
pub const DEFAULT_NEW_FILE_FLUSH_COALESCE: Duration = Duration::from_millis(120);

/// Default file size (`20 MiB`) at or above which on-demand hydrations emit progress/cancel notifications.
pub const DEFAULT_HYDRATION_NOTIFY_THRESHOLD_BYTES: u64 = 20 * 1024 * 1024;

/// Default minimum elapsed download duration (`1.8s`) before emitting a slow-download popup in desktop runs.
pub const DEFAULT_DESKTOP_HYDRATION_NOTIFY_DELAY: Duration = Duration::from_millis(1800);

pub const VIRTUAL_NOINDEX_FILENAME: &str = ".noindex";
pub const XDG_ROBOTS_INDEX_XATTR: &str = "user.xdg.robots.index";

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
    pub hydration_notify_min_elapsed: Duration,
    pub caller_comm_resolver: Option<CallerCommResolver>,
}

impl Default for OnlineOnlyMountConfig {
    fn default() -> Self {
        Self {
            max_metadata_entries: DEFAULT_MAX_METADATA_ENTRIES,
            dir_cache_ttl: DEFAULT_DIR_CACHE_TTL,
            new_file_flush_coalesce: DEFAULT_NEW_FILE_FLUSH_COALESCE,
            hydration_notify_threshold_bytes: DEFAULT_HYDRATION_NOTIFY_THRESHOLD_BYTES,
            hydration_notify_min_elapsed: Duration::ZERO,
            caller_comm_resolver: None,
        }
    }
}

/// Classifies a Linux FUSE caller from its thread `comm` (`/proc/<tid>/comm`), process leader
/// `comm` (`/proc/<tgid>/comm`), and NUL-delimited `/proc/<tgid>/cmdline`.
///
/// Key desktop accuracy rules:
/// - **KDE Plasma 6 `kioworker` / `kioslave5`:** All KIO plugins share the `"kioworker"` host
///   executable (`kio_file.so` for user Dolphin file copies/moves/drag-drop vs `thumbnail.so` /
///   `baloosearch.so` / `filenamesearch.so` for background previews & search). When `cmdline` is
///   available, ONLY thumbnail/search KIO plugins are classified as blocked (`"kio_thumbnail"`),
///   while user file operations (`kio_file.so`, `kio_trash.so`, `archive.so`, etc.) return
///   `"kioworker:file"` so Dolphin can copy/move unpinned `> 2 MiB` files freely.
/// - **Multi-threaded thumbnailers (`glycin-*`, `ffmpegthumbnailer`, `tracker-miner-fs-3`):**
///   Worker threads often set thread `comm` to `"pool-glycin"` or `"Thread (pooled)"`; checking
///   both `thread_comm` and `process_comm` catches background worker threads reliably.
pub fn classify_proc_caller_identity(
    thread_comm: Option<&str>,
    process_comm: Option<&str>,
    cmdline_nul_bytes: Option<&[u8]>,
) -> Option<String> {
    let t_clean = thread_comm.map(str::trim).filter(|s| !s.is_empty());
    let p_clean = process_comm.map(str::trim).filter(|s| !s.is_empty());

    let is_kio_host = [p_clean, t_clean].into_iter().flatten().any(|c| {
        c.eq_ignore_ascii_case("kioworker")
            || c.eq_ignore_ascii_case("kioslave5")
            || c.eq_ignore_ascii_case("kioslave")
    });

    if is_kio_host {
        if let Some(raw_cmd) = cmdline_nul_bytes.filter(|b| !b.is_empty()) {
            let joined_lower = raw_cmd
                .split(|&b| b == 0)
                .filter(|seg| !seg.is_empty())
                .map(|seg| String::from_utf8_lossy(seg).to_ascii_lowercase())
                .collect::<Vec<_>>();
            // Only disambiguate via `cmdline` when `cmdline` actually belongs to a real
            // `kioworker` / `kioslave` host process (so synthetic `prctl(PR_SET_NAME, "kioworker")`
            // threads inside non-KIO binaries remain treated as bare `"kioworker"`).
            let cmdline_is_kio = joined_lower
                .first()
                .is_some_and(|arg0| arg0.contains("kioworker") || arg0.contains("kioslave"));
            if cmdline_is_kio {
                let is_kio_crawler = joined_lower.iter().any(|arg| {
                    arg.contains("thumbnail")
                        || arg.contains("baloo")
                        || arg.contains("filenamesearch")
                        || arg.contains("recentlyused")
                        || arg.contains("activities")
                });
                if is_kio_crawler {
                    return Some("kio_thumbnail".to_string());
                }
                return Some("kioworker:file".to_string());
            }
        }
        return Some("kioworker".to_string());
    }

    if let Some(tc) = t_clean {
        if is_thumbnailer_or_indexer_comm(tc) {
            return Some(tc.to_string());
        }
    }
    if let Some(pc) = p_clean {
        if is_thumbnailer_or_indexer_comm(pc) {
            return Some(pc.to_string());
        }
    }

    p_clean.or(t_clean).map(str::to_string)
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

/// Resolves the Linux caller identity for `pid` across `/proc/<tid>/comm`, `/proc/<tgid>/comm`,
/// and `/proc/<tgid>/cmdline`.
pub fn read_proc_caller_comm(pid: u32) -> Option<String> {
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

#[cfg(test)]
mod tests {
    use super::meta_cache::{MetadataTable, NodeBacking};
    use super::protocol::*;
    use super::*;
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
}
