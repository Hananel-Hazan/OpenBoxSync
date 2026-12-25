mod cache;
mod dirty;
mod fetch;
mod flush;
mod migration;
mod pin;
mod types;
mod withdrawn;

#[cfg(test)]
mod tests;

pub use crate::startup::validate_cache_path_not_in_sync_roots;
pub use dirty::WritableStagingHandle;
pub use types::{
    is_thumbnailer_or_indexer_comm, DirtyFlushOutcome, EvictionReport, HydrationCacheStats,
    HydrationConfig, HydrationError, RemoteFileSpec, DEFAULT_HYDRATION_LARGE_CONFLICT_BYTES,
    THUMBNAILER_AND_INDEXER_COMMS,
};

use crate::box_api::{BoxApiClient, BoxEntry};
use crate::db::{HydrationSettings, StateStore};
use crate::paths::AppPaths;
use crate::startup::is_path_inside;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use tokio::sync::{Mutex as AsyncMutex, RwLock};

use cache::{ensure_cache_subdirs, normalize_lex, normalize_rel};
use types::{ActiveUploadPathGuard, ActiveUploads, BlockPoolState};

/// Whoever shows an online-only folder to the user, and so has to know which files are on Box.
#[async_trait::async_trait]
pub trait UploadObserver: Send + Sync {
    /// Box has stored `rel_path` as `entry`. The unsent copy is still there, so that nobody finds
    /// the file missing in both places.
    async fn uploaded(&self, rel_path: &str, entry: &BoxEntry);

    /// Follows on [`Self::uploaded`] when the unsent copy is gone, or is now an edit of `entry`.
    async fn upload_settled(&self, rel_path: &str, entry: &BoxEntry);

    /// `entry` is about to be removed from Box: the user renamed or deleted the file here while
    /// it was being sent. Returns `false`, and leaves it, while someone has it open.
    async fn hide_withdrawn(&self, entry: &BoxEntry) -> bool;
}

type StagingKeyLockMap = HashMap<(i64, String), Weak<AsyncMutex<()>>>;

/// Configurable zero-at-rest `OnlineOnly` hydration cache manager.
///
/// Enforces:
/// - Fixed-size (`4 MiB`) HTTP `Range` + `If-Range` read-block LRU caching bounded by `max_cache_bytes`.
/// - Copy-on-write writable staging locked in SQLite (`dirty_staging_files`) so dirty edits can
///   never be evicted by LRU pressure, idle sweeps, `empty_clean_cache()`, network drops, or restarts.
/// - Idle background sweeping that returns closed, clean, unpinned disk usage to `0 bytes`.
/// - Safe `403` read-only local-copy preservation, `413`/`507` rejection tracking, and `412` conflict handling.
pub struct HydrationCacheManager {
    pub(super) app_paths: AppPaths,
    pub(super) store: Arc<StateStore>,
    pub(super) client: Arc<BoxApiClient>,
    pub(super) config: HydrationConfig,
    pub(super) settings: RwLock<HydrationSettings>,
    pool: Arc<Mutex<BlockPoolState>>,
    pub(super) open_writers: Mutex<HashMap<(i64, String), usize>>,
    pub(super) open_cloud_readers: Mutex<HashMap<String, usize>>,
    pub(super) dirty_mutation_seq: Mutex<HashMap<(i64, String), u64>>,
    active_uploads: Mutex<ActiveUploads>,
    pub(super) upload_done_notify: tokio::sync::Notify,
    pub(super) next_dirty_seq: AtomicU64,
    /// Per-`(sync_root_id, rel_path)` async lock serializing slow disk materialization/copy/sync
    /// work for the same staging path so `write_staging_lock` stays metadata-only and unrelated
    /// files never serialize on each other's disk copies or hashing.
    pub(super) staging_key_locks: Mutex<StagingKeyLockMap>,
    pub(super) write_staging_lock: AsyncMutex<()>,
    pub(super) migration_lock: Arc<RwLock<()>>,
    /// Per-`box_file_id` async lock serializing `send_move_of_edit` calls so concurrent rename/flush
    /// tasks never issue duplicate moves or race `note_move_sent` on the same Box file.
    pub(super) edit_move_locks: Mutex<HashMap<String, Arc<AsyncMutex<()>>>>,
    upload_observers: Mutex<HashMap<i64, Weak<dyn UploadObserver>>>,
}

impl HydrationCacheManager {
    /// Opens and initializes the hydration cache manager using persisted [`HydrationSettings`]
    /// from `store` (defaulting to `<state_root>/hydration-cache/`), validating sync-root loop safety
    /// and recovering any interrupted `uploading` dirty rows back to `pending_upload`.
    pub fn open(
        app_paths: AppPaths,
        store: Arc<StateStore>,
        client: Arc<BoxApiClient>,
        config: HydrationConfig,
    ) -> Result<Arc<Self>, HydrationError> {
        let settings = store.load_hydration_settings(&app_paths)?;
        let roots = store.list_sync_roots()?;
        validate_cache_path_not_in_sync_roots(&settings.cache_dir, &app_paths, &roots)
            .map_err(|e| HydrationError::InvalidCachePath(e.to_string()))?;

        if config.block_size_bytes == 0 {
            return Err(HydrationError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "hydration block_size_bytes must be > 0",
            )));
        }

        let strict_perms = is_path_inside(&settings.cache_dir, app_paths.root());
        ensure_cache_subdirs(&settings.cache_dir, strict_perms)?;

        // Any upload interrupted by an earlier crash/power loss returns safely to `pending_upload`.
        let _ = store.reset_interrupted_dirty_uploads()?;

        let mgr = Arc::new(Self {
            app_paths,
            store,
            client,
            config,
            settings: RwLock::new(settings),
            pool: Arc::new(Mutex::new(BlockPoolState::default())),
            open_writers: Mutex::new(HashMap::new()),
            open_cloud_readers: Mutex::new(HashMap::new()),
            dirty_mutation_seq: Mutex::new(HashMap::new()),
            active_uploads: Mutex::new(ActiveUploads::default()),
            upload_done_notify: tokio::sync::Notify::new(),
            next_dirty_seq: AtomicU64::new(1),
            staging_key_locks: Mutex::new(HashMap::new()),
            write_staging_lock: AsyncMutex::new(()),
            migration_lock: Arc::new(RwLock::new(())),
            edit_move_locks: Mutex::new(HashMap::new()),
            upload_observers: Mutex::new(HashMap::new()),
        });

        mgr.reconcile_disk_state_on_startup()?;
        Ok(mgr)
    }

    /// From now on `observer` hears about every upload of `sync_root_id`, whoever started it.
    pub fn observe_uploads(&self, sync_root_id: i64, observer: Weak<dyn UploadObserver>) {
        self.upload_observers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(sync_root_id, observer);
    }

    pub(super) fn upload_observer(&self, sync_root_id: i64) -> Option<Arc<dyn UploadObserver>> {
        self.upload_observers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&sync_root_id)
            .and_then(Weak::upgrade)
    }

    pub(super) fn staging_key_lock(
        &self,
        sync_root_id: i64,
        norm_rel: &str,
    ) -> Arc<AsyncMutex<()>> {
        let mut map = self
            .staging_key_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if map.len() > 128 {
            map.retain(|_, weak| weak.strong_count() > 0);
        }
        let key = (sync_root_id, norm_rel.to_string());
        if let Some(existing) = map.get(&key).and_then(Weak::upgrade) {
            return existing;
        }
        let fresh = Arc::new(AsyncMutex::new(()));
        map.insert(key, Arc::downgrade(&fresh));
        fresh
    }

    pub(super) async fn run_store<T: Send + 'static>(
        &self,
        f: impl FnOnce(&StateStore) -> Result<T, crate::db::DbError> + Send + 'static,
    ) -> Result<T, HydrationError> {
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || f(&store))
            .await
            .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))?
            .map_err(HydrationError::Db)
    }

    pub(super) fn edit_move_lock(&self, box_file_id: &str) -> Arc<AsyncMutex<()>> {
        let mut map = self
            .edit_move_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if map.len() > 64 {
            map.retain(|_, lock| Arc::strong_count(lock) > 1);
        }
        Arc::clone(
            map.entry(box_file_id.to_string())
                .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
        )
    }

    pub fn config(&self) -> &HydrationConfig {
        &self.config
    }

    pub fn clean_pool_bytes(&self) -> u64 {
        self.lock_pool().clean_bytes
    }

    pub fn register_open_cloud_reader(&self, box_file_id: &str) {
        if box_file_id.is_empty() {
            return;
        }
        let mut map = self
            .open_cloud_readers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *map.entry(box_file_id.to_string()).or_insert(0) += 1;
    }

    pub fn unregister_open_cloud_reader(&self, box_file_id: &str) {
        if box_file_id.is_empty() {
            return;
        }
        let mut map = self
            .open_cloud_readers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(cnt) = map.get_mut(box_file_id) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                map.remove(box_file_id);
            }
        }
    }

    pub async fn settings(&self) -> HydrationSettings {
        self.settings.read().await.clone()
    }

    /// Checks whether a background process (`caller_comm` from `/proc/<pid>/comm` or Windows
    /// `CF_CALLBACK_INFO.ImagePath`) is permitted to trigger hydration of
    /// `(sync_root_id, box_file_id, rel_path)` of `file_size` bytes.
    pub async fn check_caller_hydration_allowed(
        &self,
        caller_comm: Option<&str>,
        sync_root_id: i64,
        box_file_id: Option<&str>,
        rel_path: &str,
        file_size: u64,
    ) -> Result<(), HydrationError> {
        let Some(comm) =
            caller_comm.filter(|c| crate::virtual_fs::is_background_hydration_blocked_caller(c))
        else {
            return Ok(());
        };
        let guard_bytes = self.settings.read().await.thumbnailer_guard_bytes;
        if file_size <= guard_bytes {
            return Ok(());
        }
        // Always allow if already dirty locally or explicitly pinned offline.
        if self
            .store
            .get_dirty_staging_by_rel_path(sync_root_id, rel_path)?
            .is_some()
        {
            return Ok(());
        }
        if self
            .store
            .is_item_pinned(sync_root_id, box_file_id, rel_path)?
        {
            return Ok(());
        }
        Err(HydrationError::ThumbnailerBlocked {
            caller_comm: comm.to_string(),
            rel_path: normalize_rel(rel_path),
            size: file_size,
            limit: guard_bytes,
        })
    }

    /// Updates `max_cache_bytes`, `idle_evict_secs`, and `thumbnailer_guard_bytes` live,
    /// immediately trimming LRU clean blocks if `max_cache_bytes` was lowered below current usage.
    pub async fn update_limits(
        &self,
        max_cache_bytes: u64,
        idle_evict_secs: u64,
        thumbnailer_guard_bytes: u64,
    ) -> Result<HydrationSettings, HydrationError> {
        if max_cache_bytes == 0 {
            return Err(HydrationError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max_cache_bytes must be greater than 0",
            )));
        }
        let _mig_guard = self.migration_lock.read().await;
        let updated = {
            let mut w = self.settings.write().await;
            let mut next = w.clone();
            next.max_cache_bytes = max_cache_bytes;
            next.idle_evict_secs = idle_evict_secs;
            next.thumbnailer_guard_bytes = thumbnailer_guard_bytes;
            self.store.save_hydration_settings(&self.app_paths, &next)?;
            *w = next.clone();
            next
        };

        self.trim_pool_to_max(max_cache_bytes);
        Ok(updated)
    }

    /// Returns the number of tracked per-path mutation counters currently retained in RAM
    /// (for leak-regression verification; cleaned to `0` once dirty files finish uploading).
    pub fn tracked_dirty_seq_entries(&self) -> usize {
        self.dirty_mutation_seq
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    fn lock_pool(&self) -> std::sync::MutexGuard<'_, BlockPoolState> {
        self.pool.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn increment_writer(&self, sync_root_id: i64, norm_rel: &str) {
        let mut map = self.open_writers.lock().unwrap_or_else(|e| e.into_inner());
        *map.entry((sync_root_id, norm_rel.to_string())).or_insert(0) += 1;
    }

    pub(super) fn decrement_writer(&self, sync_root_id: i64, norm_rel: &str) {
        let mut map = self.open_writers.lock().unwrap_or_else(|e| e.into_inner());
        let key = (sync_root_id, norm_rel.to_string());
        if let Some(cnt) = map.get_mut(&key) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                map.remove(&key);
            }
        }
    }

    pub(super) fn writer_count(&self, sync_root_id: i64, norm_rel: &str) -> usize {
        let map = self.open_writers.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&(sync_root_id, norm_rel.to_string()))
            .copied()
            .unwrap_or(0)
    }

    pub(super) fn total_open_writers(&self) -> usize {
        let map = self.open_writers.lock().unwrap_or_else(|e| e.into_inner());
        map.values().sum()
    }

    pub(super) fn bump_dirty_seq(&self, sync_root_id: i64, norm_rel: &str) -> u64 {
        let seq = self.next_dirty_seq.fetch_add(1, Ordering::Relaxed);
        let mut map = self
            .dirty_mutation_seq
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.insert((sync_root_id, norm_rel.to_string()), seq);
        seq
    }

    pub(super) fn dirty_seq(&self, sync_root_id: i64, norm_rel: &str) -> u64 {
        let map = self
            .dirty_mutation_seq
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.get(&(sync_root_id, norm_rel.to_string()))
            .copied()
            .unwrap_or(0)
    }

    pub(super) fn clear_dirty_seq_if_idle(&self, sync_root_id: i64, norm_rel: &str) {
        if self.writer_count(sync_root_id, norm_rel) == 0 {
            let mut map = self
                .dirty_mutation_seq
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.remove(&(sync_root_id, norm_rel.to_string()));
        }
    }

    pub(super) fn has_active_uploads(&self) -> bool {
        let active = self
            .active_uploads
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        !active.staging_paths.is_empty() || !active.targets.is_empty() || !active.box_ids.is_empty()
    }

    pub(super) fn is_staging_path_uploading(&self, path: &Path) -> bool {
        let norm = normalize_lex(path);
        let active = self
            .active_uploads
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        active.staging_paths.get(&norm).copied().unwrap_or(0) > 0
    }

    pub(super) fn is_upload_active_for(
        &self,
        path: &Path,
        sync_root_id: i64,
        norm_rel: &str,
        box_file_id: Option<&str>,
    ) -> bool {
        let norm_path = normalize_lex(path);
        let active = self
            .active_uploads
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if active.staging_paths.get(&norm_path).copied().unwrap_or(0) > 0 {
            return true;
        }
        if active
            .targets
            .get(&(sync_root_id, norm_rel.to_string()))
            .copied()
            .unwrap_or(0)
            > 0
        {
            return true;
        }
        if let Some(bid) = box_file_id.filter(|s| !s.is_empty()) {
            if active
                .box_ids
                .get(&(sync_root_id, bid.to_string()))
                .copied()
                .unwrap_or(0)
                > 0
            {
                return true;
            }
        }
        false
    }

    fn begin_staging_upload(
        &self,
        path: PathBuf,
        sync_root_id: i64,
        norm_rel: String,
        box_file_id: Option<String>,
    ) -> ActiveUploadPathGuard<'_> {
        let norm_path = normalize_lex(&path);
        let target_key = (sync_root_id, norm_rel);
        let box_key = box_file_id
            .filter(|s| !s.is_empty())
            .map(|bid| (sync_root_id, bid));
        let mut active = self
            .active_uploads
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *active.staging_paths.entry(norm_path.clone()).or_insert(0) += 1;
        *active.targets.entry(target_key.clone()).or_insert(0) += 1;
        if let Some(ref bk) = box_key {
            *active.box_ids.entry(bk.clone()).or_insert(0) += 1;
        }
        ActiveUploadPathGuard {
            manager: self,
            path: norm_path,
            target_key,
            box_key,
        }
    }

    pub(super) fn remove_staging_path_if_unreferenced(&self, staging_path: &str) {
        let p = Path::new(staging_path);
        if !p.exists() {
            return;
        }
        if !self
            .store
            .has_dirty_staging_with_path(staging_path)
            .unwrap_or(true)
        {
            let _ = fs::remove_file(p);
        }
    }
}
