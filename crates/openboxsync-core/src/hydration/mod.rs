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
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};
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

const RECLAIM_BATCH_OPS: u64 = 16;
const RECLAIM_MIN_INTERVAL: Duration = Duration::from_secs(30);
const RECLAIM_IDLE_DELAY: Duration = Duration::from_secs(2);
const MAX_RECENTLY_SETTLED_UPLOADS: usize = 256;

#[derive(Clone, Debug)]
pub(super) struct SettledUploadTarget {
    pub(super) box_file_id: String,
    pub(super) etag: Option<String>,
    pub(super) sha1: Option<String>,
}

#[derive(Default)]
struct SettledUploadRing {
    by_row: HashMap<(i64, i64), SettledUploadTarget>,
    order: VecDeque<(i64, i64)>,
}

impl SettledUploadRing {
    fn insert(&mut self, sync_root_id: i64, dirty_row_id: i64, target: SettledUploadTarget) {
        let key = (sync_root_id, dirty_row_id);
        if self.by_row.insert(key, target).is_none() {
            self.order.push_back(key);
            while self.order.len() > MAX_RECENTLY_SETTLED_UPLOADS {
                if let Some(evicted) = self.order.pop_front() {
                    self.by_row.remove(&evicted);
                }
            }
        }
    }

    fn get(&self, sync_root_id: i64, dirty_row_id: i64) -> Option<SettledUploadTarget> {
        self.by_row.get(&(sync_root_id, dirty_row_id)).cloned()
    }
}

#[derive(Debug)]
struct ReclaimDebouncerState {
    pending_ops: u64,
    last_reclaim_at: Instant,
    idle_timer_scheduled: bool,
    executed_reclaims: u64,
    #[cfg(test)]
    fail_next_reclaim: bool,
}

impl ReclaimDebouncerState {
    fn new(now: Instant) -> Self {
        Self {
            pending_ops: 0,
            last_reclaim_at: now,
            idle_timer_scheduled: false,
            executed_reclaims: 0,
            #[cfg(test)]
            fail_next_reclaim: false,
        }
    }
}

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
    thumbnailer_guard_bytes: AtomicU64,
    pool: Arc<Mutex<BlockPoolState>>,
    read_handles: Arc<Mutex<fetch::ReadHandleCache>>,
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
    recently_settled_uploads: Mutex<SettledUploadRing>,
    self_weak: OnceLock<Weak<Self>>,
    reclaim_debouncer: Mutex<ReclaimDebouncerState>,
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

        let initial_guard_bytes = settings.thumbnailer_guard_bytes;
        let mgr = Arc::new(Self {
            app_paths,
            store,
            client,
            config,
            settings: RwLock::new(settings),
            thumbnailer_guard_bytes: AtomicU64::new(initial_guard_bytes),
            pool: Arc::new(Mutex::new(BlockPoolState::default())),
            read_handles: Arc::new(Mutex::new(fetch::ReadHandleCache::default())),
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
            recently_settled_uploads: Mutex::new(SettledUploadRing::default()),
            self_weak: OnceLock::new(),
            reclaim_debouncer: Mutex::new(ReclaimDebouncerState::new(Instant::now())),
        });
        let _ = mgr.self_weak.set(Arc::downgrade(&mgr));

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

    pub(super) fn record_settled_upload_target(
        &self,
        sync_root_id: i64,
        dirty_row_id: i64,
        target: SettledUploadTarget,
    ) {
        self.recently_settled_uploads
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(sync_root_id, dirty_row_id, target);
    }

    pub(super) fn lookup_settled_upload_target(
        &self,
        sync_root_id: i64,
        dirty_row_id: i64,
    ) -> Option<SettledUploadTarget> {
        self.recently_settled_uploads
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(sync_root_id, dirty_row_id)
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
        let dropped_to_zero = {
            let mut map = self
                .open_cloud_readers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(cnt) = map.get_mut(box_file_id) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    map.remove(box_file_id);
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if dropped_to_zero {
            self.evict_read_handles_for_file(box_file_id);
        }
    }

    pub async fn settings(&self) -> HydrationSettings {
        self.settings.read().await.clone()
    }

    /// Lock-free atomic snapshot of `thumbnailer_guard_bytes` for hot FUSE open/read checks.
    pub fn thumbnailer_guard_bytes_fast(&self) -> u64 {
        self.thumbnailer_guard_bytes.load(Ordering::Acquire)
    }

    /// Returns true if a fresh read-only file handle is already cached for the exact pinned copy.
    pub fn has_cached_pin_read_handle(
        &self,
        path: &Path,
        expected_size: Option<i64>,
        expected_etag: Option<&str>,
        expected_sha1: Option<&str>,
    ) -> bool {
        let version_tag = fetch::pin_read_version_tag(expected_size, expected_etag, expected_sha1);
        let handles = self.read_handles.lock().unwrap_or_else(|e| e.into_inner());
        handles.has_fresh_handle(path, &version_tag, Instant::now())
    }

    /// Returns the number of cached read-only `.blk`/`.pin` file handles currently held.
    pub fn cached_read_handle_count(&self) -> usize {
        self.read_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    pub(super) fn evict_read_handle_for_path(&self, path: &Path) {
        self.read_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .evict_path(path);
    }

    pub(super) fn evict_read_handles_for_paths(&self, paths: &[PathBuf]) {
        if paths.is_empty() {
            return;
        }
        self.read_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .evict_paths(paths);
    }

    pub(super) fn evict_read_handles_for_file(&self, box_file_id: &str) {
        if box_file_id.is_empty() {
            return;
        }
        self.read_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .evict_box_file(box_file_id);
    }

    pub(super) fn prune_stale_block_read_handles(&self) {
        let live_paths: HashSet<PathBuf> = {
            let pool = self.lock_pool();
            pool.blocks.values().map(|e| e.path.clone()).collect()
        };
        self.read_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .prune_stale_blocks(&live_paths);
    }

    pub(super) fn read_handle_reaper_ctx(&self) -> Option<(Weak<Self>, tokio::runtime::Handle)> {
        let weak = self.self_weak.get()?.clone();
        let rt = tokio::runtime::Handle::try_current().ok()?;
        Some((weak, rt))
    }

    #[cfg(unix)]
    pub(super) fn active_cloud_reader_ids(&self) -> HashSet<String> {
        let map = self
            .open_cloud_readers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.iter()
            .filter(|(_, &cnt)| cnt > 0)
            .map(|(id, _)| id.clone())
            .collect()
    }

    #[cfg(unix)]
    pub(super) fn live_block_paths(&self) -> HashSet<PathBuf> {
        let pool = self.lock_pool();
        pool.blocks.values().map(|e| e.path.clone()).collect()
    }

    async fn run_reclaim_space_blocking(&self) -> bool {
        #[cfg(test)]
        let force_fail = {
            let mut st = self
                .reclaim_debouncer
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut st.fail_next_reclaim)
        };
        #[cfg(not(test))]
        let force_fail = false;

        let store = Arc::clone(&self.store);
        let res = tokio::task::spawn_blocking(move || {
            if force_fail {
                return Err(crate::db::DbError::Io(io::Error::other(
                    "simulated transient reclaim_space failure",
                )));
            }
            store.reclaim_space()
        })
        .await;
        match res {
            Ok(Ok(_)) => {
                let mut st = self
                    .reclaim_debouncer
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                st.executed_reclaims = st.executed_reclaims.saturating_add(1);
                true
            }
            Ok(Err(err)) => {
                tracing::warn!(
                    error = %err,
                    "debounced SQLite space reclaim failed; re-queuing pending reclaim"
                );
                let mut st = self
                    .reclaim_debouncer
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                st.pending_ops = st.pending_ops.max(1);
                false
            }
            Err(join_err) => {
                tracing::warn!(
                    error = %join_err,
                    "debounced SQLite space reclaim task did not complete; re-queuing pending reclaim"
                );
                let mut st = self
                    .reclaim_debouncer
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                st.pending_ops = st.pending_ops.max(1);
                false
            }
        }
    }

    /// Records a reclaimable SQLite deletion (dirty staging upload/discard), running
    /// `store.reclaim_space()` immediately once a batch or interval threshold is reached and
    /// otherwise scheduling a single coalesced idle flush so WAL/freelist size stays bounded
    /// without checkpointing on every individual file.
    pub(super) async fn note_reclaimable_db_change(&self) {
        let now = Instant::now();
        let (run_now, spawn_idle_timer) = {
            let mut st = self
                .reclaim_debouncer
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            st.pending_ops = st.pending_ops.saturating_add(1);
            let hit_batch = st.pending_ops >= RECLAIM_BATCH_OPS;
            let hit_interval =
                now.saturating_duration_since(st.last_reclaim_at) >= RECLAIM_MIN_INTERVAL;
            if hit_batch || hit_interval {
                st.pending_ops = 0;
                st.last_reclaim_at = now;
                (true, None)
            } else if !st.idle_timer_scheduled {
                if let (Some(weak), Ok(rt)) = (
                    self.self_weak.get().cloned(),
                    tokio::runtime::Handle::try_current(),
                ) {
                    st.idle_timer_scheduled = true;
                    (false, Some((weak, rt)))
                } else {
                    st.pending_ops = 0;
                    st.last_reclaim_at = now;
                    (true, None)
                }
            } else {
                (false, None)
            }
        };

        if let Some((weak, rt)) = spawn_idle_timer {
            rt.spawn(async move {
                tokio::time::sleep(RECLAIM_IDLE_DELAY).await;
                let Some(mgr) = weak.upgrade() else {
                    return;
                };
                let should_run = {
                    let mut st = mgr
                        .reclaim_debouncer
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    st.idle_timer_scheduled = false;
                    if st.pending_ops > 0 {
                        st.pending_ops = 0;
                        st.last_reclaim_at = Instant::now();
                        true
                    } else {
                        false
                    }
                };
                if should_run {
                    mgr.run_reclaim_space_blocking().await;
                }
            });
        }

        if run_now {
            self.run_reclaim_space_blocking().await;
        }
    }

    /// Runs a single batched SQLite `incremental_vacuum` + `wal_checkpoint(TRUNCATE)` if any
    /// debounced dirty-staging uploads or discards are still awaiting space reclamation.
    pub async fn reclaim_space_if_pending(&self) -> bool {
        let should_run = {
            let mut st = self
                .reclaim_debouncer
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if st.pending_ops > 0 {
                st.pending_ops = 0;
                st.last_reclaim_at = Instant::now();
                true
            } else {
                false
            }
        };
        if should_run {
            self.run_reclaim_space_blocking().await
        } else {
            false
        }
    }

    /// Returns `(executed_reclaims, pending_ops)` for batched SQLite space reclamation.
    pub fn debounced_reclaim_stats(&self) -> (u64, u64) {
        let st = self
            .reclaim_debouncer
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        (st.executed_reclaims, st.pending_ops)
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
        let guard_bytes = self.thumbnailer_guard_bytes_fast();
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
            self.thumbnailer_guard_bytes
                .store(thumbnailer_guard_bytes, Ordering::Release);
            next
        };

        self.trim_pool_to_max(max_cache_bytes);
        self.prune_stale_block_read_handles();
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

#[cfg(test)]
mod reclaim_debouncer_tests {
    use super::*;
    use crate::auth::{AuthError, AuthProvider};
    use crate::box_api::{BoxApiClient, BoxApiConfig};
    use crate::db::SyncMode;
    use crate::startup::{initialize_sync_root, MountTable};
    use async_trait::async_trait;
    use tempfile::TempDir;

    struct DummyAuth;

    #[async_trait]
    impl AuthProvider for DummyAuth {
        fn provider_name(&self) -> &'static str {
            "TestBearer"
        }

        async fn access_token(&self) -> Result<String, AuthError> {
            Ok("tok".to_string())
        }

        async fn force_refresh(&self) -> Result<String, AuthError> {
            Ok("tok".to_string())
        }

        async fn is_authenticated(&self) -> bool {
            true
        }
    }

    #[tokio::test]
    async fn test_reclaim_space_error_requeues_pending_ops_and_idle_sweeper_flushes_on_shutdown() {
        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
        app_paths.ensure_dirs().unwrap();
        let store = Arc::new(StateStore::open_in_app_paths(&app_paths).unwrap());
        let mount_dir = tmp.path().join("BoxMount");
        let root = initialize_sync_root(
            &store,
            &MountTable::default(),
            "0",
            "Box",
            SyncMode::OnlineOnly,
            &mount_dir,
            None,
        )
        .unwrap();
        let client = Arc::new(
            BoxApiClient::new(
                Arc::new(DummyAuth),
                BoxApiConfig {
                    api_base_url: "http://127.0.0.1:1".to_string(),
                    upload_base_url: "http://127.0.0.1:1".to_string(),
                    max_retries: 0,
                    base_retry_delay: Duration::from_millis(1),
                    request_timeout: Duration::from_secs(2),
                },
            )
            .unwrap(),
        );
        let mgr = HydrationCacheManager::open(
            app_paths,
            Arc::clone(&store),
            client,
            HydrationConfig::default(),
        )
        .unwrap();

        let w = mgr
            .open_writable_new(root.id, &root.box_folder_id, "reclaim_retry.txt", true)
            .await
            .unwrap();
        w.write_at(0, b"payload").unwrap();
        w.sync_and_close().unwrap();
        assert!(mgr
            .discard_dirty_staging(root.id, "reclaim_retry.txt", None)
            .await
            .unwrap()
            .is_some());
        assert_eq!(mgr.debounced_reclaim_stats(), (0, 1));

        // Simulate a transient SQLite failure (e.g., SQLITE_BUSY): must NOT increment
        // `executed_reclaims` and must restore `pending_ops >= 1` for retry.
        {
            let mut st = mgr
                .reclaim_debouncer
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            st.fail_next_reclaim = true;
        }
        assert!(
            !mgr.reclaim_space_if_pending().await,
            "failed reclaim_space must report false"
        );
        assert_eq!(
            mgr.debounced_reclaim_stats(),
            (0, 1),
            "failed reclaim_space must keep executed_reclaims=0 and re-queue pending_ops>=1"
        );

        // Shutting down `spawn_idle_sweeper` must flush the re-queued pending reclaim before exit.
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let sweeper = mgr.spawn_idle_sweeper(Duration::from_secs(60), shutdown_rx);
        shutdown_tx.send(true).unwrap();
        sweeper.await.unwrap();
        assert_eq!(
            mgr.debounced_reclaim_stats(),
            (1, 0),
            "idle sweeper shutdown exit must execute pending SQLite space reclaim"
        );
    }
}
