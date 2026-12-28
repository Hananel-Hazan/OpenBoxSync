//! Platform-neutral `VirtualFsCore` orchestration seam shared by Linux `/dev/fuse` and Windows
//! Cloud Files API (`CfApi`).
//!
//! Centralizes:
//! - [`meta_cache`]: Bounded (`<= 50,000` nodes) in-memory metadata tree, directory listing cache,
//!   negative-lookup cache slots, open-then-unlink resurrection guard, and recursive folder badge roll-up.
//! - [`overlay_index`]: Zero-SQLite `RwLock` in-memory view of dirty staging, pinned items, and
//!   rejected uploads.
//! - [`policy`]: Shared mount configuration, FreeDesktop Trash short-circuit predicate, and Linux
//!   (`/proc`) + Windows (`MsMpEng.exe` / `SearchProtocolHost.exe`) anti-hydration-storm classifiers.
//! - [`progress`]: Quiet, trailer-seek-safe hydration progress & per-file cancellation tracker.

pub mod cfapi_protocol;
pub mod deferred_delete;
pub mod meta_cache;
pub mod node_pins;
pub mod overlay_index;
pub mod policy;
pub mod progress;

pub use self::cfapi_protocol::{
    is_windows_atomic_temp_filename, plan_cfapi_transfer_slices, reconcile_placeholder_on_startup,
    rel_path_from_windows_normalized, should_reject_cfapi_fetch_for_caller,
    unix_ns_to_windows_filetime, windows_filetime_to_unix_ns, ActiveCfFetchRegistry,
    AtomicSaveTracker, CfFileIdentity, CfItemKind, CfPlaceholderPinState, PendingOfflineMove,
    PendingOfflineMoveQueue, PlaceholderDiskSnapshot, PlaceholderReconcileDecision,
    PreservedCloudIdentity, CF_IDENTITY_MAGIC, CF_MAX_FILE_IDENTITY_BYTES,
    CF_TRANSFER_ALIGNMENT_BYTES, DEFAULT_ATOMIC_SAVE_TTL,
};

pub use self::deferred_delete::{
    DeferredDeleteQueue, DisplacedCloudFile, DisplacedRemoteState, DEFAULT_FUSE_REPLACE_TTL,
};
pub use self::meta_cache::{
    current_unix_ns, eval_dir_rollup_in_meta, is_rel_at_or_under, is_rel_strictly_under, join_rel,
    normalize_rel, split_ns, split_parent_and_name, CachedDirListing, InodeRecord, MetadataTable,
    NegativeCacheEntry, NodeBacking, FIRST_DYNAMIC_NODE_ID, VIRTUAL_NOINDEX_NODE_ID,
    VIRTUAL_ROOT_MARKER_NODE_ID, VIRTUAL_ROOT_NODE_ID,
};
pub use self::node_pins::{NodePinGuard, NodePins};
pub use self::overlay_index::OnlineOverlayIndex;
pub use self::policy::{
    classify_proc_caller_identity, is_background_hydration_blocked_caller,
    is_freedesktop_trash_probe_name, is_windows_background_scanner_process, CallerCommResolver,
    OnlineOnlyMountConfig, DEFAULT_DESKTOP_HYDRATION_NOTIFY_DELAY, DEFAULT_DIR_CACHE_TTL,
    DEFAULT_HYDRATION_NOTIFY_THRESHOLD_BYTES, DEFAULT_MAX_METADATA_ENTRIES,
    DEFAULT_NEW_FILE_FLUSH_COALESCE, VIRTUAL_NOINDEX_FILENAME, WINDOWS_BACKGROUND_SCANNER_IMAGES,
    XDG_ROBOTS_INDEX_XATTR,
};
pub use self::progress::{HydrationCancelledError, HydrationNoticeEvent, HydrationProgressTracker};

use crate::db::StateStore;
use crate::ignore::IgnoreFilter;
use tokio::sync::Mutex;

/// Lightweight remote Box item identity resolved from a mounted `OnlineOnly` virtual root
/// without hydrating any file bytes (`0 B` download).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedVirtualBoxItem {
    pub box_id: String,
    pub parent_box_id: Option<String>,
    pub name: String,
    pub is_dir: bool,
    pub is_local_dirty_only: bool,
}

/// Shared platform-neutral state core for an `OnlineOnly` virtual root.
pub struct VirtualFsCore {
    pub sync_root_id: i64,
    pub root_box_folder_id: String,
    pub config: OnlineOnlyMountConfig,
    pub overlay: OnlineOverlayIndex,
    pub meta: Mutex<MetadataTable>,
    /// Shares the pin registry of [`Self::meta`] so operations can pin nodes against eviction
    /// without holding `meta`'s async lock across I/O.
    pub pins: NodePins,
    pub progress: HydrationProgressTracker,
}

impl VirtualFsCore {
    pub fn new(
        store: &StateStore,
        sync_root_id: i64,
        root_box_folder_id: impl Into<String>,
        config: OnlineOnlyMountConfig,
    ) -> Self {
        let folder_id = root_box_folder_id.into();
        let overlay = OnlineOverlayIndex::load_from_store(store, sync_root_id);
        let meta = MetadataTable::new(&folder_id, config.max_metadata_entries);
        let pins = meta.pins.clone();
        Self {
            sync_root_id,
            root_box_folder_id: folder_id,
            config,
            overlay,
            meta: Mutex::new(meta),
            pins,
            progress: HydrationProgressTracker::new(),
        }
    }

    pub fn refresh_overlay(&self, store: &StateStore) {
        self.overlay.refresh_from_store(store);
    }

    pub async fn invalidate_all_dirs(&self) -> Vec<(u64, String)> {
        self.meta.lock().await.invalidate_all_dirs()
    }

    pub async fn invalidate_folder_by_box_id(&self, folder_box_id: &str) -> Vec<(u64, String)> {
        self.meta
            .lock()
            .await
            .invalidate_folder_by_box_id(folder_box_id)
    }

    pub async fn invalidate_for_ignore_change(&self, ignore: &IgnoreFilter) -> Vec<(u64, String)> {
        self.meta.lock().await.invalidate_for_ignore_change(ignore)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::Duration;

    #[test]
    fn test_cross_platform_caller_anti_storm_and_trash_classifiers() {
        assert!(is_freedesktop_trash_probe_name(".Trash"));
        assert!(is_freedesktop_trash_probe_name(".Trash-1000"));
        assert!(!is_freedesktop_trash_probe_name(".Trash-abc"));
        assert!(!is_freedesktop_trash_probe_name("Trash"));

        // KDE Plasma 6 `kioworker`: user file copy allowed, thumbnailer blocked.
        let file_cmd = b"/usr/lib/kf6/kioworker\0/usr/lib/qt6/plugins/kf6/kio/kio_file.so\0file\0";
        let thumb_cmd =
            b"/usr/lib/kf6/kioworker\0/usr/lib/qt6/plugins/kf6/kio/thumbnail.so\0thumbnail\0";
        assert_eq!(
            classify_proc_caller_identity(Some("kioworker"), Some("kioworker"), Some(file_cmd))
                .as_deref(),
            Some("kioworker:file")
        );
        assert!(!is_background_hydration_blocked_caller("kioworker:file"));
        assert_eq!(
            classify_proc_caller_identity(Some("kioworker"), Some("kioworker"), Some(thumb_cmd))
                .as_deref(),
            Some("kio_thumbnail")
        );
        assert!(is_background_hydration_blocked_caller("kio_thumbnail"));

        // Windows Defender & Windows Search blocked; Explorer / Word allowed.
        assert!(is_windows_background_scanner_process(
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe"
        ));
        assert!(is_windows_background_scanner_process(
            r"C:\Windows\System32\SearchProtocolHost.exe"
        ));
        assert!(is_background_hydration_blocked_caller(
            r"C:\Windows\System32\SearchIndexer.exe"
        ));
        assert!(!is_windows_background_scanner_process(
            r"C:\Windows\explorer.exe"
        ));
        assert!(!is_windows_background_scanner_process(
            r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"
        ));
    }

    #[test]
    fn test_hydration_progress_tracker_trailer_seek_and_delayed_popup_gate() {
        use crate::hydration::RemoteFileSpec;

        let tracker = HydrationProgressTracker::new();
        let spec = RemoteFileSpec {
            sync_root_id: 1,
            box_file_id: "f-pdf".to_string(),
            parent_box_id: "0".to_string(),
            rel_path: "Docs/paper.pdf".to_string(),
            size: 40 * 1024 * 1024,
            sha1: None,
            etag: Some("1".to_string()),
            content_modified_at: None,
        };
        let delay = Duration::from_millis(50);

        let (_rx, immediate) = tracker.begin_or_join_read(&spec, delay).unwrap();
        assert!(
            immediate.is_none(),
            "desktop delay gate must suppress immediate popup on open"
        );
        assert!(
            tracker
                .poll_delayed_notice(&spec.box_file_id, delay)
                .is_none(),
            "fast downloads before min_elapsed must emit zero popups"
        );

        // Simulate 4 MiB header + 64 KiB PDF trailer read: must NOT mark file done or emit 50%.
        assert!(tracker
            .advance_bytes(&spec.box_file_id, 4 * 1024 * 1024 + 65_536, delay)
            .is_none());
        assert!(tracker.is_in_progress(&spec.box_file_id));

        tracker.finish_read_scope(&spec.box_file_id);
        assert!(
            tracker
                .active_badge_box_ids(Duration::from_secs(3))
                .contains("f-pdf"),
            "recent read within idle grace keeps badge responsive"
        );

        assert_eq!(tracker.cancel_file("f-pdf").as_deref(), Some("paper.pdf"));
        assert!(tracker.begin_or_join_read(&spec, delay).is_err());
        tracker.remove("f-pdf");
    }

    #[test]
    fn test_virtual_fs_core_metadata_unlinked_resurrection_guard_and_lru() {
        let store = StateStore::open_in_memory().unwrap();
        let cfg = OnlineOnlyMountConfig {
            max_metadata_entries: 20,
            ..Default::default()
        };
        let core = VirtualFsCore::new(&store, 1, "0", cfg);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut meta = core.meta.lock().await;
            let ino = meta.upsert_node(
                VIRTUAL_ROOT_NODE_ID,
                "draft.txt".to_string(),
                "draft.txt".to_string(),
                NodeBacking::LocalDirtyOnlyFile {
                    parent_box_id: "0".to_string(),
                },
            );
            // `VirtualFsCore::pins` must share the exact same pin registry as `meta.pins`.
            let _pin_guard = core.pins.pin_node(ino);
            assert!(meta.pins.lock().protects(ino, VIRTUAL_ROOT_NODE_ID));
            drop(_pin_guard);
            assert!(!meta.pins.lock().protects(ino, VIRTUAL_ROOT_NODE_ID));
            meta.get_mut(ino).unwrap().open_handles = 1;
            meta.mark_inode_unlinked_while_open(ino);
            assert!(meta.has_pending_unlinked_rel("draft.txt"));
            assert!(!meta.by_rel_path.contains_key("draft.txt"));

            meta.get_mut(ino).unwrap().open_handles = 0;
            meta.remove_inode_completely(ino);
            assert!(!meta.has_pending_unlinked_rel("draft.txt"));

            // Scratch files are never evicted even past `max_entries`.
            let scratch_ino = meta.upsert_node(
                VIRTUAL_ROOT_NODE_ID,
                ".draft.swp".to_string(),
                ".draft.swp".to_string(),
                NodeBacking::LocalScratchFile {
                    scratch_path: PathBuf::from("/tmp/.draft.swp"),
                    size: 16,
                    modified_ns: 1,
                },
            );
            for i in 0..30 {
                meta.upsert_node(
                    VIRTUAL_ROOT_NODE_ID,
                    format!("f_{i}.txt"),
                    format!("f_{i}.txt"),
                    NodeBacking::RemoteFile {
                        box_id: format!("b_{i}"),
                        parent_box_id: "0".to_string(),
                        size: 10,
                        sha1: None,
                        etag: None,
                        content_modified_at: None,
                        modified_ns: 1,
                    },
                );
            }
            assert!(meta.inodes.len() <= 20);
            assert!(meta.get(scratch_ino).is_some());
        });
    }
}
