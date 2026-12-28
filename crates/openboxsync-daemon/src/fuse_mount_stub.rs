//! Non-Linux placeholder for `OnlineOnlyMountManager` (Windows native Cloud Files API `CfApi`
//! will layer onto [`openboxsync_core::virtual_fs`] in the next milestone; Linux uses pure-Rust
//! `/dev/fuse` in `fuse_mount/`).

use crate::notifications::Notifier;
use openboxsync_core::box_api::{BoxApiClient, BoxEvent};
use openboxsync_core::db::{StateStore, SyncRoot};
use openboxsync_core::hydration::HydrationCacheManager;
use openboxsync_core::ipc::PathBadgeStatus;
use openboxsync_core::paths::AppPaths;
pub use openboxsync_core::virtual_fs::{
    classify_proc_caller_identity, CallerCommResolver, OnlineOnlyMountConfig, OnlineOverlayIndex,
    DEFAULT_DESKTOP_HYDRATION_NOTIFY_DELAY, DEFAULT_DIR_CACHE_TTL,
    DEFAULT_HYDRATION_NOTIFY_THRESHOLD_BYTES, DEFAULT_MAX_METADATA_ENTRIES,
    DEFAULT_NEW_FILE_FLUSH_COALESCE, VIRTUAL_NOINDEX_FILENAME, XDG_ROBOTS_INDEX_XATTR,
};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum FuseMountError {
    #[error("Online-Only virtual mounts are not yet available on this platform")]
    FuseUnavailable,

    #[error("failed mounting Online-Only root at {mountpoint}: {reason}")]
    MountFailed { mountpoint: String, reason: String },

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("database error: {0}")]
    Db(#[from] openboxsync_core::db::DbError),
}

pub fn read_proc_caller_comm(_pid: u32) -> Option<String> {
    None
}

pub struct OnlineOnlyMountManager {
    initial_mounts_ready: AtomicBool,
}

impl OnlineOnlyMountManager {
    pub fn new(
        _app_paths: AppPaths,
        _store: Arc<StateStore>,
        _notifier: Arc<dyn Notifier>,
        _config: OnlineOnlyMountConfig,
    ) -> Self {
        Self {
            initial_mounts_ready: AtomicBool::new(false),
        }
    }

    pub fn mark_initial_mounts_ready(&self) {
        self.initial_mounts_ready.store(true, Ordering::SeqCst);
    }

    pub fn is_initial_mounts_ready(&self) -> bool {
        self.initial_mounts_ready.load(Ordering::SeqCst)
    }

    pub async fn mounted_root_ids(&self) -> Vec<i64> {
        Vec::new()
    }

    pub async fn has_ended_mounts(&self) -> bool {
        false
    }

    pub async fn is_mounted(&self, _root_id: i64) -> bool {
        false
    }

    pub async fn cached_inode_count(&self, _root_id: i64) -> Option<usize> {
        None
    }

    pub async fn sync_mounts(
        &self,
        _roots: &[SyncRoot],
        _allow_mounts: bool,
        _client_and_hydration: Option<(Arc<BoxApiClient>, Arc<HydrationCacheManager>)>,
    ) -> Result<(), FuseMountError> {
        self.initial_mounts_ready.store(true, Ordering::SeqCst);
        Ok(())
    }

    pub async fn unmount_root(&self, _root_id: i64) -> io::Result<bool> {
        Ok(false)
    }

    pub async fn unmount_all_temporary(&self) {}

    pub async fn unmount_all(&self) {}

    pub async fn invalidate_root(&self, _root_id: i64) {}

    pub async fn refresh_all_overlays(&self) {}

    pub async fn invalidate_for_ignore_change(&self, _target_root_id: Option<i64>) {}

    pub async fn apply_remote_events(&self, _events: &[BoxEvent], _full_invalidation: bool) {}

    pub async fn cancel_hydration(&self, _root_id: i64, _box_file_id: &str) -> bool {
        false
    }

    pub async fn query_rel_path_badge(
        &self,
        _root_id: i64,
        _rel_path: &str,
    ) -> Option<Result<(PathBadgeStatus, bool, bool, Option<String>), i32>> {
        None
    }

    pub async fn query_rel_path_badges(
        &self,
        _root_id: i64,
        _rel_paths: &[&str],
    ) -> Option<Vec<Result<(PathBadgeStatus, bool, bool, Option<String>), i32>>> {
        None
    }

    pub async fn set_rel_path_pinned(
        &self,
        _root_id: i64,
        _rel_path: &str,
        _pinned: bool,
    ) -> Option<Result<(PathBadgeStatus, bool, bool), i32>> {
        None
    }

    pub async fn resolve_rel_path_box_item(
        &self,
        _root_id: i64,
        _rel_path: &str,
    ) -> Option<Result<openboxsync_core::virtual_fs::ResolvedVirtualBoxItem, i32>> {
        None
    }

    pub async fn flush_dirty_rel_path(&self, _root_id: i64, _rel_path: &str) -> Option<bool> {
        None
    }
}
