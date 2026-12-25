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

use std::fs;
use std::io;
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
}
