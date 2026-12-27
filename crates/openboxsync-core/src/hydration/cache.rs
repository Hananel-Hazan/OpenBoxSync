use crate::db::safe_copy::META_RESCUE_UNKNOWN_EDITS;
use crate::db::{
    ActivityLevel, DirtyStagingFile, DirtyStagingState, ItemType, NewActivityEntry, PinnedItem,
    StateStore,
};
#[cfg(unix)]
use crate::paths::apply_file_permissions_with;
use crate::paths::ensure_dir_0700_with_policy;
use crate::platform::{
    remove_file_with_lock_retry, rename_with_lock_retry, sync_dir, to_os_fs_path,
};
use crate::transfers::{
    format_mtime_ns_rfc3339, metadata_mtime_ns, parse_rfc3339_to_system_time, FastSha1,
};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio::sync::watch;
use tokio::time::Instant;
use uuid::Uuid;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use super::types::{
    BlockKey, BlockPoolState, CachedBlockEntry, EvictionReport, HydrationCacheStats,
    HydrationError, RemoteFileSpec, TempFileCleanupGuard,
};
use super::HydrationCacheManager;

impl HydrationCacheManager {
    /// Fast pool-only check returning `true` when `[offset .. offset + len)` of `spec` is already
    /// resident in the clean LRU block pool (zero SQLite queries, zero allocations when the pool
    /// has no cached blocks for `spec.box_file_id`).
    pub fn is_range_cached_in_pool(&self, spec: &RemoteFileSpec, offset: u64, len: usize) -> bool {
        if spec.size == 0 || offset >= spec.size || len == 0 {
            return true;
        }
        let end_excl = offset.saturating_add(len as u64).min(spec.size);
        let block_size = self.config.block_size_bytes.max(1);
        let first_block = offset / block_size;
        let last_block = (end_excl - 1) / block_size;
        let pool = self.lock_pool();
        if pool.blocks.is_empty() || !pool.file_clean_bytes.contains_key(&spec.box_file_id) {
            return false;
        }
        let etag_tag = sanitize_etag_tag(spec.etag.as_deref());
        let mut key = BlockKey {
            box_file_id: spec.box_file_id.clone(),
            etag_tag,
            block_idx: first_block,
        };
        for b_idx in first_block..=last_block {
            key.block_idx = b_idx;
            if pool.resolve_block0_hit_key(&key).is_none() {
                return false;
            }
        }
        true
    }

    /// Fast local check returning `true` when `[offset .. offset + len)` of `spec` is already
    /// resident on disk (in the clean LRU block pool, pinned offline copy, or dirty staging copy)
    /// so `FUSE_READ` suppresses hydration popups completely on local cache hits.
    pub fn is_range_cached_locally(&self, spec: &RemoteFileSpec, offset: u64, len: usize) -> bool {
        if self.is_range_cached_in_pool(spec, offset, len) {
            return true;
        }
        if let Ok(Some(dirty)) = self
            .store
            .get_dirty_staging_by_rel_path(spec.sync_root_id, &spec.rel_path)
        {
            if Path::new(&dirty.staging_path).is_file() {
                return true;
            }
        }
        if let Ok(Some(pin)) = self
            .store
            .get_pinned_item_by_box_id(spec.sync_root_id, &spec.box_file_id)
        {
            if pin.hydrated
                && pin
                    .pinned_path
                    .as_deref()
                    .is_some_and(|p| Path::new(p).is_file())
            {
                return true;
            }
        }
        false
    }

    /// Reserves `needed_bytes` inside `max_cache_bytes`, returning paths of evicted LRU blocks
    /// to unlink BEFORE writing the new block so disk usage never spikes above `max_cache_bytes`.
    pub(super) fn reserve_pool_bytes_evicting_lru(
        &self,
        needed_bytes: u64,
        max_cache_bytes: u64,
    ) -> Option<Vec<PathBuf>> {
        if needed_bytes > max_cache_bytes {
            return None;
        }
        let mut evicted_paths = Vec::new();
        let reserved = {
            let mut pool = self.lock_pool();
            let mut skipped_active = Vec::new();
            let mut fit = true;
            while pool.clean_bytes + pool.reserved_bytes + needed_bytes > max_cache_bytes {
                let Some((_, removed)) = pool.pop_lru_evictable_victim(&mut skipped_active) else {
                    // Every resident block currently has an active reader; serve in-memory without exceeding cap.
                    fit = false;
                    break;
                };
                evicted_paths.push(removed.path);
            }
            if !skipped_active.is_empty() {
                pool.lru_heap.extend(skipped_active);
            }
            if fit {
                pool.reserved_bytes += needed_bytes;
                true
            } else {
                false
            }
        };

        self.evict_read_handles_for_paths(&evicted_paths);
        if reserved {
            Some(evicted_paths)
        } else {
            for p in evicted_paths {
                let _ = fs::remove_file(p);
            }
            None
        }
    }

    pub(super) fn trim_pool_to_max(&self, max_cache_bytes: u64) {
        let mut evicted = Vec::new();
        {
            let mut pool = self.lock_pool();
            let mut skipped_active = Vec::new();
            while pool.clean_bytes + pool.reserved_bytes > max_cache_bytes {
                let Some((_, removed)) = pool.pop_lru_evictable_victim(&mut skipped_active) else {
                    break;
                };
                evicted.push(removed.path);
            }
            if !skipped_active.is_empty() {
                pool.lru_heap.extend(skipped_active);
            }
        }
        self.evict_read_handles_for_paths(&evicted);
        for p in evicted {
            let _ = fs::remove_file(p);
        }
    }

    /// Invalidates cached read blocks for `box_file_id` (optionally preserving `keep_etag`).
    pub fn invalidate_file_blocks_except_etag(
        &self,
        box_file_id: &str,
        keep_etag: Option<&str>,
    ) -> usize {
        let mut removed_paths = Vec::new();
        {
            let mut pool = self.lock_pool();
            let keep_tag = keep_etag.map(|e| sanitize_etag_tag(Some(e)));
            if !pool.observed_etags.is_empty() {
                pool.observed_etags.retain(|(fid, _), obs_tag| {
                    fid != box_file_id || keep_tag.as_deref() == Some(obs_tag.as_str())
                });
            }
            let Some(file_keys) = pool.by_file.get(box_file_id) else {
                return 0;
            };
            let matching_keys: Vec<BlockKey> = file_keys
                .iter()
                .filter(|k| {
                    keep_tag.as_deref() != Some(k.etag_tag.as_str())
                        && pool.blocks.get(*k).is_some_and(|e| e.active_readers == 0)
                })
                .cloned()
                .collect();
            for k in matching_keys {
                if let Some(entry) = pool.remove_block(&k) {
                    removed_paths.push(entry.path);
                }
            }
        }
        self.evict_read_handles_for_paths(&removed_paths);
        let count = removed_paths.len();
        for p in removed_paths {
            let _ = fs::remove_file(p);
        }
        count
    }

    /// Returns total resident clean read-cache bytes grouped by `box_file_id` for fast badge queries.
    pub fn resident_clean_bytes_by_file_id(&self) -> HashMap<String, u64> {
        let pool = self.lock_pool();
        if pool.file_clean_bytes.is_empty() {
            return HashMap::new();
        }
        pool.file_clean_bytes.clone()
    }

    /// O(1) lookup of resident clean read-cache bytes for a single `box_file_id` (zero block scans).
    pub fn cached_clean_bytes_for_file(&self, box_file_id: &str) -> u64 {
        self.lock_pool().clean_bytes_for_file(box_file_id)
    }

    // --- Idle Sweeper & Immediate Clean Cache Purge ---

    /// Fast lock-only check returning `true` when at least one clean read-cache block is resident.
    pub fn has_cached_clean_blocks(&self) -> bool {
        !self.lock_pool().blocks.is_empty()
    }

    /// Evicts closed, clean, unpinned read-cache blocks whose last access is older than
    /// `idle_evict_secs`, shrinking clean cache disk usage to `0 bytes` when idle.
    /// Never touches `dirty_staging_files`, `pinned_items`, or blocks with active readers.
    pub async fn evict_expired_clean_blocks(&self) -> Result<EvictionReport, HydrationError> {
        let _mig_guard = self.migration_lock.read().await;
        let idle_secs = self.settings.read().await.idle_evict_secs;
        self.evict_clean_blocks_older_than_async(Duration::from_secs(idle_secs))
            .await
    }

    /// Immediately purges all closed, clean, unpinned read-cache blocks regardless of age,
    /// draining any in-flight block writes first while leaving `dirty_staging_files`,
    /// `pinned_items`, and actively-reading blocks untouched.
    pub async fn empty_clean_cache(&self) -> Result<EvictionReport, HydrationError> {
        let _mig_guard = self.migration_lock.write().await;
        self.evict_clean_blocks_older_than_async(Duration::ZERO)
            .await
    }

    fn collect_expired_clean_blocks(&self, min_idle: Duration) -> (Vec<PathBuf>, u64, u64, usize) {
        let now = Instant::now();
        let mut to_unlink = Vec::new();
        let mut evicted_bytes = 0u64;
        let (remaining_clean_bytes, active_read_blocks) = {
            let mut pool = self.lock_pool();
            let open_readers = self
                .open_cloud_readers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let expired_keys: Vec<BlockKey> = pool
                .blocks
                .iter()
                .filter(|(k, e)| {
                    e.active_readers == 0
                        && !open_readers.contains_key(&k.box_file_id)
                        && e.idle_duration(now) >= min_idle
                })
                .map(|(k, _)| k.clone())
                .collect();

            for k in expired_keys {
                if let Some(removed) = pool.remove_block(&k) {
                    evicted_bytes += removed.size_bytes;
                    to_unlink.push(removed.path);
                }
            }

            let active = pool
                .blocks
                .values()
                .filter(|e| e.active_readers > 0)
                .count();
            (pool.clean_bytes, active)
        };
        (
            to_unlink,
            evicted_bytes,
            remaining_clean_bytes,
            active_read_blocks,
        )
    }

    async fn evict_clean_blocks_older_than_async(
        &self,
        min_idle: Duration,
    ) -> Result<EvictionReport, HydrationError> {
        let (to_unlink, evicted_bytes, remaining_clean_bytes, active_read_blocks) =
            self.collect_expired_clean_blocks(min_idle);
        self.evict_read_handles_for_paths(&to_unlink);
        let evicted_blocks = to_unlink.len();
        let store = Arc::clone(&self.store);
        let (dirty_locked_bytes, pinned_bytes) = tokio::task::spawn_blocking(move || {
            for p in to_unlink {
                let _ = fs::remove_file(p);
            }
            let (dirty_bytes, _) = compute_dirty_bytes_from_store(&store)?;
            let (pin_bytes, _) = compute_pinned_bytes_from_store(&store)?;
            Ok::<_, HydrationError>((dirty_bytes, pin_bytes))
        })
        .await
        .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;

        Ok(EvictionReport {
            evicted_blocks,
            evicted_bytes,
            remaining_clean_bytes,
            active_read_blocks,
            dirty_locked_bytes,
            pinned_bytes,
        })
    }

    pub fn evict_clean_blocks_older_than(
        &self,
        min_idle: Duration,
    ) -> Result<EvictionReport, HydrationError> {
        let (to_unlink, evicted_bytes, remaining_clean_bytes, active_read_blocks) =
            self.collect_expired_clean_blocks(min_idle);
        self.evict_read_handles_for_paths(&to_unlink);
        let evicted_blocks = to_unlink.len();
        for p in to_unlink {
            let _ = fs::remove_file(p);
        }

        let (dirty_locked_bytes, _) = self.compute_dirty_bytes()?;
        let (pinned_bytes, _) = self.compute_pinned_bytes()?;

        Ok(EvictionReport {
            evicted_blocks,
            evicted_bytes,
            remaining_clean_bytes,
            active_read_blocks,
            dirty_locked_bytes,
            pinned_bytes,
        })
    }

    /// Spawns the periodic background idle-eviction task that sweeps closed clean unpinned blocks
    /// older than `idle_evict_secs` back to `0 bytes` at rest until `shutdown_rx` signals `true`.
    pub fn spawn_idle_sweeper(
        self: &Arc<Self>,
        poll_interval: Duration,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let mgr = Arc::clone(self);
        let interval_dur = poll_interval.max(Duration::from_millis(25));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval_dur);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Skip immediate tick at t=0.
            ticker.tick().await;

            if !*shutdown_rx.borrow() {
                loop {
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        _ = ticker.tick() => {
                            if mgr.has_cached_clean_blocks() {
                                if let Err(err) = mgr.evict_expired_clean_blocks().await {
                                    tracing::warn!(error = %err, "hydration idle sweeper tick failed");
                                }
                            }
                        }
                    }
                }
            }
            let _ = mgr.reclaim_space_if_pending().await;
        })
    }

    // --- Resident Byte Accounting & Diagnostics ---

    /// Computes actual resident local disk bytes using pre-fetched `(dirty, pinned)` overlay rows
    /// to avoid redundant SQLite lookups on hot FUSE `getattr`/`lookup` paths.
    pub fn item_resident_bytes_from_overlay(
        &self,
        box_file_id: Option<&str>,
        dirty: Option<&DirtyStagingFile>,
        pinned: Option<&PinnedItem>,
    ) -> u64 {
        if let Some(d) = dirty {
            if let Ok(m) = fs::metadata(&d.staging_path) {
                return m.len();
            }
            return d.size.max(0) as u64;
        }
        if let Some(pin) = pinned {
            if pin.hydrated {
                if let Some(ref p_str) = pin.pinned_path {
                    if let Ok(m) = fs::metadata(p_str) {
                        return m.len();
                    }
                }
            }
        }
        if let Some(bid) = box_file_id {
            return self.lock_pool().clean_bytes_for_file(bid);
        }
        0
    }

    /// Returns actual local disk bytes currently allocated for an item (`0` when unhydrated
    /// `OnlineOnly`, so POSIX `getattr` can report `st_blocks = 0` and `du -sh` reports `0B`).
    pub fn item_resident_bytes(
        &self,
        sync_root_id: i64,
        box_file_id: Option<&str>,
        rel_path: &str,
    ) -> Result<u64, HydrationError> {
        let norm_rel = normalize_rel(rel_path);
        if let Some(bid) = box_file_id {
            let (dirty, pinned) =
                self.store
                    .get_online_file_overlay(sync_root_id, bid, &norm_rel)?;
            return Ok(self.item_resident_bytes_from_overlay(
                Some(bid),
                dirty.as_ref(),
                pinned.as_ref(),
            ));
        }
        let dirty = self
            .store
            .get_dirty_staging_by_rel_path(sync_root_id, &norm_rel)?;
        Ok(self.item_resident_bytes_from_overlay(None, dirty.as_ref(), None))
    }

    /// Returns a snapshot of current clean cache usage, active read blocks, locked dirty bytes,
    /// and hydrated pinned bytes.
    pub async fn stats(&self) -> Result<HydrationCacheStats, HydrationError> {
        let settings = self.settings.read().await.clone();
        let (clean_block_count, clean_cache_bytes, active_read_blocks) = {
            let pool = self.lock_pool();
            let active = pool
                .blocks
                .values()
                .filter(|e| e.active_readers > 0)
                .count();
            (pool.blocks.len(), pool.clean_bytes, active)
        };
        let store = Arc::clone(&self.store);
        let ((dirty_locked_bytes, dirty_file_count), (pinned_bytes, pinned_file_count)) =
            tokio::task::spawn_blocking(move || {
                let dirty = compute_dirty_bytes_from_store(&store)?;
                let pinned = compute_pinned_bytes_from_store(&store)?;
                Ok::<_, HydrationError>((dirty, pinned))
            })
            .await
            .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;

        Ok(HydrationCacheStats {
            cache_dir: settings.cache_dir,
            max_cache_bytes: settings.max_cache_bytes,
            idle_evict_secs: settings.idle_evict_secs,
            thumbnailer_guard_bytes: settings.thumbnailer_guard_bytes,
            clean_block_count,
            clean_cache_bytes,
            active_read_blocks,
            dirty_file_count,
            dirty_locked_bytes,
            pinned_file_count,
            pinned_bytes,
        })
    }

    /// Measures exact on-disk file bytes inside `<cache_dir>/blocks/` (useful in assertions
    /// verifying `0 bytes` on disk after idle sweeps and `<= max_cache_bytes` while streaming).
    pub async fn clean_blocks_disk_bytes(&self) -> io::Result<u64> {
        let dir = blocks_subdir(&self.settings.read().await.cache_dir);
        tokio::task::spawn_blocking(move || sum_regular_files_in_dir(&dir))
            .await
            .unwrap_or_else(|e| Err(io::Error::other(e.to_string())))
    }

    /// A file whose content may exist nowhere else. Its `name` is unknown if only the lost records
    /// had it.
    fn rescue_edit(&self, path: &Path, name: Option<&str>) -> Result<PathBuf, HydrationError> {
        let dir = self.app_paths.recovered_edits_dir();
        fs::create_dir_all(&dir)?;
        let saved = fs::metadata(path)?
            .modified()
            .unwrap_or(SystemTime::UNIX_EPOCH);
        let saved = chrono::DateTime::<chrono::Local>::from(saved)
            .format("%Y-%m-%d %H-%M-%S")
            .to_string();
        let id = path.file_stem().unwrap_or_default().to_string_lossy();
        let id: String = id.chars().rev().take(6).collect();
        let to = pick_rescued_edit_path(&dir, &saved, &id, name);
        tracing::warn!(to = %to.display(), "kept an edit of an online-only file");
        move_file_durable(path, &to, false)?;
        Ok(to)
    }

    /// Scratch files are left over from programs that did not finish saving, or were renamed to a
    /// name that is never synced.
    fn clear_scratch_files(&self, scr_dir: &Path) -> Result<(), HydrationError> {
        let mut failed_rescue_paths: HashSet<PathBuf> = HashSet::new();
        for entry_res in fs::read_dir(scr_dir)? {
            let Ok(entry) = entry_res else {
                continue;
            };
            let path = entry.path();
            let note = scratch_origin_note(&path);
            if note == path {
                continue;
            }
            let Ok(rel_path) = fs::read_to_string(&note) else {
                continue;
            };
            if !fs::metadata(&path).is_ok_and(|meta| meta.is_file() && meta.len() > 0) {
                continue;
            }
            match self.rescue_edit(&path, Some(rel_leaf_name(&rel_path))) {
                Ok(to) => {
                    let _ = self.store.log_activity(&NewActivityEntry {
                        level: ActivityLevel::Warn,
                        category: "edit_recovered".to_string(),
                        sync_root_id: None,
                        box_id: None,
                        message: format!(
                            "'{rel_path}' was being replaced or had a name that is not synced when \
                             OpenBoxSync ended. Its content is in {}",
                            to.display()
                        ),
                        rel_path: Some(rel_path),
                        details_json: None,
                    });
                }
                Err(err) => {
                    tracing::warn!(
                        path = %path.display(),
                        rel_path = %rel_path,
                        error = %err,
                        "failed to rescue leftover scratch edit on startup; keeping scratch file in place for next attempt"
                    );
                    failed_rescue_paths.insert(normalize_lex(&path));
                    failed_rescue_paths.insert(normalize_lex(&note));
                }
            }
        }
        for entry_res in fs::read_dir(scr_dir)? {
            let Ok(entry) = entry_res else {
                continue;
            };
            let path = entry.path();
            if failed_rescue_paths.contains(&normalize_lex(&path)) {
                continue;
            }
            if path.is_file() {
                let _ = fs::remove_file(&path);
            }
        }
        Ok(())
    }

    pub(super) fn reconcile_disk_state_on_startup(&self) -> Result<(), HydrationError> {
        let settings = self
            .settings
            .try_read()
            .expect("uncontended during open")
            .clone();

        // 1. Preserve valid, non-expired `<box_file_id>_<etag>_<block_idx>.blk` read-cache blocks
        //    across daemon restarts/upgrades using their disk `mtime`, sweeping only leftover
        //    `.tmp.` files, malformed/oversized files, expired blocks (`age >= idle_evict_secs`),
        //    and the oldest blocks exceeding `max_cache_bytes`.
        let blk_dir = blocks_subdir(&settings.cache_dir);
        if blk_dir.is_dir() {
            let now_wall = SystemTime::now();
            let now_mono = Instant::now();
            let idle_limit = Duration::from_secs(settings.idle_evict_secs);
            let max_block_bytes = self.config.block_size_bytes;

            struct SurvivingBlock {
                mtime: SystemTime,
                age: Duration,
                size: u64,
                key: BlockKey,
                path: PathBuf,
            }

            let mut candidates: Vec<SurvivingBlock> = Vec::new();
            for entry in fs::read_dir(&blk_dir)? {
                let entry = entry?;
                let path = entry.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if !meta.is_file() {
                    continue;
                }
                let file_name = entry.file_name();
                let Some(name_str) = file_name.to_str() else {
                    let _ = fs::remove_file(&path);
                    continue;
                };
                let Some(key) = parse_block_filename(name_str) else {
                    let _ = fs::remove_file(&path);
                    continue;
                };
                let size = meta.len();
                if size == 0 || size > max_block_bytes || size > settings.max_cache_bytes {
                    let _ = fs::remove_file(&path);
                    continue;
                }
                let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                let age = now_wall.duration_since(mtime).unwrap_or(Duration::ZERO);
                if age >= idle_limit {
                    let _ = fs::remove_file(&path);
                    continue;
                }
                candidates.push(SurvivingBlock {
                    mtime,
                    age,
                    size,
                    key,
                    path,
                });
            }

            // Oldest blocks first so LRU eviction removes oldest blocks when over `max_cache_bytes`
            // and assigns strictly ascending `lru_seq` to surviving blocks.
            candidates.sort_by(|a, b| a.mtime.cmp(&b.mtime).then_with(|| a.path.cmp(&b.path)));
            let mut total_bytes: u64 = candidates.iter().map(|c| c.size).sum();
            let mut start_idx = 0usize;
            while total_bytes > settings.max_cache_bytes && start_idx < candidates.len() {
                let evicted = &candidates[start_idx];
                let _ = fs::remove_file(&evicted.path);
                total_bytes = total_bytes.saturating_sub(evicted.size);
                start_idx += 1;
            }

            if start_idx < candidates.len() {
                let mut pool = self.lock_pool();
                for cand in candidates.into_iter().skip(start_idx) {
                    pool.next_seq = pool.next_seq.wrapping_add(1);
                    let seq = pool.next_seq;
                    if let Some(prev) = pool.insert_block(
                        cand.key,
                        CachedBlockEntry {
                            path: cand.path.clone(),
                            size_bytes: cand.size,
                            last_accessed: now_mono,
                            inherited_age: cand.age,
                            lru_seq: seq,
                            active_readers: 0,
                        },
                    ) {
                        if prev.path != cand.path {
                            let _ = fs::remove_file(prev.path);
                        }
                    }
                }
            }
        }

        // A file still open for writing when the program was killed never recorded its final size
        // and time. Its contents are on disk, so bring the record up to date and queue the upload,
        // preserving `Rejected`/`Conflict` states so startup never causes infinite re-upload loops.
        let mut locked_staging: HashSet<PathBuf> = HashSet::new();
        for row in self.store.list_all_dirty_staging_files()? {
            let path = Path::new(&row.staging_path);
            if let Ok(meta) = fs::metadata(path) {
                let mtime_ns = metadata_mtime_ns(&meta).unwrap_or(row.local_mtime_ns);
                if meta.len() as i64 != row.size || mtime_ns != row.local_mtime_ns {
                    let preserved_state = if matches!(
                        row.dirty_state,
                        DirtyStagingState::Rejected | DirtyStagingState::Conflict
                    ) {
                        row.dirty_state
                    } else {
                        DirtyStagingState::PendingUpload
                    };
                    self.store.update_dirty_staging_metadata(
                        row.id,
                        meta.len(),
                        mtime_ns,
                        format_mtime_ns_rfc3339(mtime_ns).as_deref(),
                        preserved_state,
                    )?;
                }
            } else {
                tracing::warn!(
                    rel_path = %row.rel_path,
                    staging_path = %row.staging_path,
                    "the saved copy of an unsent online-only edit is missing from disk"
                );
            }
            locked_staging.insert(normalize_lex(path));
        }

        // Usually such a file is on Box already. After the loss of the records nobody can tell.
        let must_rescue = !self.store.is_initialized()?
            || self.store.get_meta(META_RESCUE_UNKNOWN_EDITS)?.is_some();
        let mut had_rescue_error = false;
        let stg_dir = staging_subdir(&settings.cache_dir);
        if stg_dir.is_dir() {
            for entry_res in fs::read_dir(&stg_dir)? {
                let Ok(entry) = entry_res else {
                    continue;
                };
                let path = entry.path();
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if name_str.contains(".tmp.") || name_str.ends_with(".dl.stg") {
                    let _ = fs::remove_file(&path);
                } else if path.is_file() && !locked_staging.contains(&normalize_lex(&path)) {
                    let file_len = entry.metadata().map(|m| m.len()).unwrap_or(0);
                    if must_rescue && file_len > 0 {
                        if let Err(err) = self.rescue_edit(&path, None) {
                            had_rescue_error = true;
                            tracing::warn!(
                                path = %path.display(),
                                error = %err,
                                "failed to rescue orphaned staging file on startup; keeping file in place for next attempt"
                            );
                        }
                    } else {
                        let _ = fs::remove_file(&path);
                    }
                }
            }
        }
        if !had_rescue_error {
            self.store.delete_meta(META_RESCUE_UNKNOWN_EDITS)?;
        }

        let pinned_rows = self.store.list_all_pinned_items()?;
        let mut valid_pinned: HashSet<PathBuf> = HashSet::new();
        for pin in pinned_rows {
            if let Some(ref p_str) = pin.pinned_path {
                let p_path = PathBuf::from(p_str);
                if p_path.is_file() {
                    valid_pinned.insert(normalize_lex(&p_path));
                } else if pin.hydrated {
                    let _ = self.store.update_pinned_item_hydration(
                        pin.sync_root_id,
                        &pin.box_id,
                        Some(p_str),
                        pin.expected_size.map(|v| v.max(0) as u64),
                        pin.expected_sha1.as_deref(),
                        pin.expected_etag.as_deref(),
                        false,
                    );
                }
            }
        }

        let pin_dir = pinned_subdir(&settings.cache_dir);
        if pin_dir.is_dir() {
            for entry in fs::read_dir(&pin_dir)? {
                let entry = entry?;
                let path = entry.path();
                if path.is_file() && !valid_pinned.contains(&normalize_lex(&path)) {
                    let _ = fs::remove_file(&path);
                }
            }
        }

        let scr_dir = scratch_subdir(&settings.cache_dir);
        if scr_dir.is_dir() {
            self.clear_scratch_files(&scr_dir)?;
        }

        Ok(())
    }

    fn compute_dirty_bytes(&self) -> Result<(u64, usize), HydrationError> {
        compute_dirty_bytes_from_store(&self.store)
    }

    fn compute_pinned_bytes(&self) -> Result<(u64, usize), HydrationError> {
        compute_pinned_bytes_from_store(&self.store)
    }

    /// Attempts to assemble `spec` locally from warm read-cache `.blk` chunks off the async
    /// executor when every block of `[0..spec.size)` is already resident on disk, avoiding
    /// redundant network transfers and allowing `O_RDWR` saves even if Wi-Fi dropped after reading.
    pub(super) async fn try_materialize_from_cached_blocks(
        &self,
        spec: &RemoteFileSpec,
        dir: &Path,
        target_path: &Path,
        strict_perms: bool,
    ) -> Result<bool, HydrationError> {
        if spec.size == 0 {
            let dir_c = dir.to_path_buf();
            let target_c = target_path.to_path_buf();
            tokio::task::spawn_blocking(move || {
                write_cache_file_atomic(&dir_c, &target_c, &[], strict_perms)
            })
            .await
            .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
            return Ok(true);
        }

        let block_size = self.config.block_size_bytes;
        let num_blocks = spec.size.div_ceil(block_size);
        let etag_tag = sanitize_etag_tag(spec.etag.as_deref());

        let locked_blocks: Vec<(BlockKey, PathBuf)> = {
            let mut pool = self.lock_pool();
            let mut found = Vec::with_capacity(num_blocks as usize);
            for idx in 0..num_blocks {
                let k = BlockKey {
                    box_file_id: spec.box_file_id.clone(),
                    etag_tag: etag_tag.clone(),
                    block_idx: idx,
                };
                if let Some(entry) = pool.blocks.get(&k) {
                    found.push((k, entry.path.clone()));
                    continue;
                }
                return Ok(false);
            }
            for (k, _) in &found {
                if let Some(entry) = pool.blocks.get_mut(k) {
                    entry.active_readers += 1;
                }
            }
            found
        };

        struct MultiBlockReaderGuard {
            pool: Arc<Mutex<BlockPoolState>>,
            keys: Vec<BlockKey>,
        }
        impl Drop for MultiBlockReaderGuard {
            fn drop(&mut self) {
                let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
                let now = Instant::now();
                for k in &self.keys {
                    if let Some(entry) = pool.blocks.get_mut(k) {
                        entry.active_readers = entry.active_readers.saturating_sub(1);
                        entry.touch(now);
                    }
                }
            }
        }

        let block_paths: Vec<PathBuf> = locked_blocks.iter().map(|(_, p)| p.clone()).collect();
        let reader_guard = MultiBlockReaderGuard {
            pool: Arc::clone(&self.pool),
            keys: locked_blocks.into_iter().map(|(k, _)| k).collect(),
        };
        let dir_c = dir.to_path_buf();
        let target_c = target_path.to_path_buf();
        let expected_size = spec.size;
        let expected_sha1 = spec.sha1.clone();
        let content_modified_at = spec.content_modified_at.clone();

        let assemble_res = tokio::task::spawn_blocking(move || -> io::Result<bool> {
            let _guard = reader_guard;
            if !block_paths.iter().all(|p| p.is_file()) {
                return Ok(false);
            }
            ensure_dir_0700_with_policy(&dir_c, strict_perms)?;
            let tmp_path = dir_c.join(format!(
                ".{}.tmp.{}",
                target_c
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("assemble"),
                Uuid::new_v4()
            ));
            let mut tmp_guard = TempFileCleanupGuard::new(tmp_path.clone());
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            opts.mode(0o600);
            let mut out = opts.open(&tmp_path)?;
            let mut hasher = FastSha1::new();
            let mut total = 0u64;
            let mut buf = vec![0u8; 64 * 1024];

            for blk_path in &block_paths {
                let mut inp = fs::File::open(blk_path)?;
                loop {
                    let n = inp.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                    out.write_all(&buf[..n])?;
                    total += n as u64;
                }
            }

            if total != expected_size {
                return Ok(false);
            }
            let actual_sha1 = hex::encode(hasher.finalize().as_ref());
            if let Some(ref exp_sha1) = expected_sha1 {
                if !exp_sha1.eq_ignore_ascii_case(&actual_sha1) {
                    return Ok(false);
                }
            }

            if let Some(ts) = content_modified_at
                .as_deref()
                .and_then(parse_rfc3339_to_system_time)
            {
                let _ = out.set_modified(ts);
            }
            out.sync_all()?;
            drop(out);
            apply_staging_perms(&tmp_path, strict_perms)?;
            rename_with_lock_retry(&tmp_path, &target_c)?;
            let _ = tmp_guard.take();
            Ok(true)
        })
        .await
        .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))?;

        Ok(assemble_res.unwrap_or(false))
    }
}

// --- Pure filesystem & cache path helpers ---

pub(super) fn blocks_subdir(cache_dir: &Path) -> PathBuf {
    cache_dir.join("blocks")
}

pub(super) fn pinned_subdir(cache_dir: &Path) -> PathBuf {
    cache_dir.join("pinned")
}

pub(super) fn staging_subdir(cache_dir: &Path) -> PathBuf {
    cache_dir.join("staging")
}

/// Beside a scratch file: the path in the synced folder whose content it took over.
pub(super) fn scratch_origin_note(scratch_path: &Path) -> PathBuf {
    scratch_path.with_extension("origin")
}

pub(super) fn scratch_subdir(cache_dir: &Path) -> PathBuf {
    cache_dir.join("scratch")
}

pub(super) fn ensure_cache_subdirs(cache_dir: &Path, strict_perms: bool) -> io::Result<()> {
    ensure_dir_0700_with_policy(cache_dir, strict_perms)?;
    ensure_dir_0700_with_policy(&blocks_subdir(cache_dir), strict_perms)?;
    ensure_dir_0700_with_policy(&pinned_subdir(cache_dir), strict_perms)?;
    ensure_dir_0700_with_policy(&staging_subdir(cache_dir), strict_perms)?;
    ensure_dir_0700_with_policy(&scratch_subdir(cache_dir), strict_perms)?;
    Ok(())
}

pub(super) fn normalize_rel(rel_path: &str) -> String {
    rel_path
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect::<Vec<_>>()
        .join("/")
}

pub(super) fn normalize_lex(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub(super) fn paths_equal_lex_or_canon(a: &Path, b: &Path) -> bool {
    if normalize_lex(a) == normalize_lex(b) {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

pub(super) fn compute_dirty_bytes_from_store(
    store: &StateStore,
) -> Result<(u64, usize), HydrationError> {
    let rows = store.list_all_dirty_staging_files()?;
    let count = rows.len();
    let mut total = 0u64;
    for r in rows {
        let bytes = fs::metadata(&r.staging_path)
            .map(|m| m.len())
            .unwrap_or_else(|_| r.size.max(0) as u64);
        total += bytes;
    }
    Ok((total, count))
}

pub(super) fn compute_pinned_bytes_from_store(
    store: &StateStore,
) -> Result<(u64, usize), HydrationError> {
    let rows = store.list_all_pinned_items()?;
    let mut count = 0usize;
    let mut total = 0u64;
    for r in rows {
        if r.item_type == ItemType::File && r.hydrated {
            if let Some(ref p_str) = r.pinned_path {
                if let Ok(m) = fs::metadata(p_str) {
                    count += 1;
                    total += m.len();
                }
            }
        }
    }
    Ok((total, count))
}

fn encode_block_token(raw: &str) -> String {
    let sanitized = sanitize_id(raw);
    if !sanitized.contains('_') && !sanitized.contains('~') {
        return sanitized;
    }
    let mut out = String::with_capacity(sanitized.len() + 8);
    for ch in sanitized.chars() {
        match ch {
            '~' => out.push_str("~t~"),
            '_' => out.push_str("~u~"),
            other => out.push(other),
        }
    }
    out
}

fn decode_block_token(encoded: &str) -> Option<String> {
    if encoded.is_empty() {
        return None;
    }
    if !encoded.contains('~') {
        return Some(encoded.to_string());
    }
    let mut out = String::with_capacity(encoded.len());
    let bytes = encoded.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'~' {
            if i + 2 < bytes.len() && bytes[i + 2] == b'~' {
                match bytes[i + 1] {
                    b'u' => out.push('_'),
                    b't' => out.push('~'),
                    _ => return None,
                }
                i += 3;
                continue;
            }
            return None;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    (!out.is_empty()).then_some(out)
}

pub(super) fn format_block_filename(box_file_id: &str, etag_tag: &str, block_idx: u64) -> String {
    format!(
        "{}_{}_{}.blk",
        encode_block_token(box_file_id),
        encode_block_token(etag_tag),
        block_idx
    )
}

fn parse_block_filename(file_name: &str) -> Option<BlockKey> {
    if file_name.starts_with('.') || file_name.contains(".tmp.") {
        return None;
    }
    let stem = file_name.strip_suffix(".blk")?;
    let mut parts = stem.split('_');
    let raw_id = parts.next()?;
    let raw_etag = parts.next()?;
    let raw_idx = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let block_idx = raw_idx.parse::<u64>().ok()?;
    let box_file_id = decode_block_token(raw_id)?;
    let etag_tag = decode_block_token(raw_etag)?;
    Some(BlockKey {
        box_file_id,
        etag_tag,
        block_idx,
    })
}

pub(super) fn sanitize_id(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(80)
        .collect();
    if cleaned.is_empty() {
        "none".to_string()
    } else {
        cleaned
    }
}

pub(super) fn sanitize_etag_tag(etag: Option<&str>) -> String {
    match etag.map(str::trim).filter(|s| !s.is_empty()) {
        Some(e) => sanitize_id(e),
        None => "noetag".to_string(),
    }
}

pub(super) fn append_collision_index(tagged_filename: &str, idx: usize) -> String {
    if let Some((before_close, after_close)) = tagged_filename.rsplit_once(')') {
        format!("{before_close} {idx}){after_close}")
    } else {
        format!("{tagged_filename} {idx}")
    }
}

pub(super) fn apply_staging_perms(path: &Path, strict_perms: bool) -> io::Result<()> {
    #[cfg(unix)]
    apply_file_permissions_with(0o600, strict_perms, |m| {
        fs::set_permissions(path, fs::Permissions::from_mode(m))
    })?;
    #[cfg(not(unix))]
    let _ = (path, strict_perms);
    Ok(())
}

pub(super) fn rel_leaf_name(rel_path: &str) -> &str {
    let trimmed = rel_path.trim_matches('/');
    match trimmed.rsplit_once('/') {
        Some((_, name)) => name,
        None => trimmed,
    }
}

pub(super) fn copy_file_atomic(
    dir: &Path,
    src_path: &Path,
    target_path: &Path,
    strict_perms: bool,
) -> io::Result<()> {
    ensure_dir_0700_with_policy(dir, strict_perms)?;
    let tmp_path = dir.join(format!(
        ".{}.cp.tmp.{}",
        target_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("stg"),
        Uuid::new_v4()
    ));
    let res = (|| -> io::Result<()> {
        fs::copy(src_path, &tmp_path)?;
        let f = OpenOptions::new().write(true).open(&tmp_path)?;
        f.sync_data()?;
        drop(f);
        apply_staging_perms(&tmp_path, strict_perms)?;
        rename_with_lock_retry(&tmp_path, target_path)
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

pub(super) fn write_cache_file_atomic(
    dir: &Path,
    target_path: &Path,
    bytes: &[u8],
    strict_perms: bool,
) -> io::Result<()> {
    write_cache_file_atomic_with_sync(dir, target_path, bytes, strict_perms, true)
}

pub(super) fn write_cache_file_atomic_with_sync(
    dir: &Path,
    target_path: &Path,
    bytes: &[u8],
    strict_perms: bool,
    sync_data: bool,
) -> io::Result<()> {
    ensure_dir_0700_with_policy(dir, strict_perms)?;
    let tmp_path = dir.join(format!(
        ".{}.tmp.{}",
        target_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("blk"),
        Uuid::new_v4()
    ));

    let res = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let os_tmp = to_os_fs_path(&tmp_path);
        let mut f = opts.open(&os_tmp)?;
        f.write_all(bytes)?;
        if sync_data {
            f.sync_data()?;
        }
        drop(f);
        apply_staging_perms(&tmp_path, strict_perms)?;
        rename_with_lock_retry(&tmp_path, target_path)
    })();

    if res.is_err() {
        let _ = remove_file_with_lock_retry(&tmp_path);
    }
    res
}

pub(super) fn move_file_with_fallback(
    src: &Path,
    dst: &Path,
    strict_perms: bool,
) -> io::Result<()> {
    if let Some(parent) = dst.parent() {
        ensure_dir_0700_with_policy(parent, strict_perms)?;
    }
    match rename_with_lock_retry(src, dst) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::CrossesDevices => {
            let os_src = to_os_fs_path(src);
            let src_meta = fs::metadata(&os_src)?;
            let expected_len = src_meta.len();
            let tmp_dst = dst.with_extension(format!("tmp.{}", Uuid::new_v4()));
            let os_tmp_dst = to_os_fs_path(&tmp_dst);
            let copy_res = (|| -> io::Result<()> {
                fs::copy(&os_src, &os_tmp_dst)?;
                // `fs::copy` preserves read-only permissions from `src`; ensure `tmp_dst` is
                // writable so setting mtime / `sync_all` succeeds on read-only rescued edits.
                if let Ok(mut perms) = fs::metadata(&os_tmp_dst).map(|m| m.permissions()) {
                    if perms.readonly() {
                        #[allow(clippy::permissions_set_readonly_false)]
                        perms.set_readonly(false);
                        let _ = fs::set_permissions(&os_tmp_dst, perms);
                    }
                }
                let f = OpenOptions::new().write(true).open(&os_tmp_dst)?;
                if let Ok(mtime) = src_meta.modified() {
                    let _ = f.set_modified(mtime);
                }
                f.sync_all()?;
                let copied_len = f.metadata()?.len();
                drop(f);
                if copied_len != expected_len {
                    return Err(io::Error::other(format!(
                        "cross-device cache copy size mismatch ({copied_len} != {expected_len})"
                    )));
                }
                apply_staging_perms(&tmp_dst, strict_perms)?;
                rename_with_lock_retry(&tmp_dst, dst)?;
                Ok(())
            })();
            if copy_res.is_err() {
                let _ = remove_file_with_lock_retry(&tmp_dst);
                return copy_res;
            }
            if let Err(rm_err) = remove_file_with_lock_retry(src) {
                if rm_err.kind() == io::ErrorKind::PermissionDenied {
                    if let Ok(mut perms) = fs::metadata(&os_src).map(|m| m.permissions()) {
                        if perms.readonly() {
                            #[allow(clippy::permissions_set_readonly_false)]
                            perms.set_readonly(false);
                            let _ = fs::set_permissions(&os_src, perms);
                        }
                    }
                    remove_file_with_lock_retry(src)?;
                } else {
                    return Err(rm_err);
                }
            }
            Ok(())
        }
        Err(err) => Err(err),
    }
}

/// Gives a file holding unsent user edits a second location: `dst` is durable when this returns and
/// `src` is left in place, so the database can switch from one to the other without a moment in
/// which a crash loses the edit. The caller removes `src` afterwards.
pub(super) fn duplicate_file_durable(src: &Path, dst: &Path, strict_perms: bool) -> io::Result<()> {
    let dir = dst.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path has no parent directory: {}", dst.display()),
        )
    })?;
    ensure_dir_0700_with_policy(dir, strict_perms)?;
    let src_file = OpenOptions::new().read(true).write(true).open(src)?;
    src_file.sync_all()?;
    if fs::hard_link(src, dst).is_ok() {
        sync_dir(dir);
        return Ok(());
    }
    let mtime = src_file.metadata()?.modified().ok();
    drop(src_file);
    copy_file_atomic(dir, src, dst, strict_perms)?;
    if let Some(mtime) = mtime {
        let _ = OpenOptions::new()
            .write(true)
            .open(dst)
            .and_then(|f| f.set_modified(mtime));
    }
    Ok(())
}

fn sync_source_file_for_move(src: &Path) -> io::Result<()> {
    match OpenOptions::new().write(true).open(src) {
        Ok(f) => f.sync_all(),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            let f = fs::File::open(src)?;
            match f.sync_all() {
                Ok(()) => Ok(()),
                Err(sync_err) if sync_err.kind() == io::ErrorKind::PermissionDenied => {
                    let mut perms = fs::metadata(src)?.permissions();
                    if perms.readonly() {
                        #[allow(clippy::permissions_set_readonly_false)]
                        perms.set_readonly(false);
                        let _ = fs::set_permissions(src, perms);
                        if let Ok(wf) = OpenOptions::new().write(true).open(src) {
                            return wf.sync_all();
                        }
                    }
                    Err(sync_err)
                }
                Err(sync_err) => Err(sync_err),
            }
        }
        Err(err) => Err(err),
    }
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = 0;
    for (idx, ch) in s.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    &s[..end]
}

fn pick_rescued_edit_path(dir: &Path, saved: &str, id: &str, name: Option<&str>) -> PathBuf {
    // Keep total filename <= 200 bytes so even cross-device `.tmp.<uuid>` staging fits inside
    // 255-byte `NAME_MAX` on ext4/tmpfs/xfs.
    const MAX_FILENAME_BYTES: usize = 200;
    let prefix = format!("saved {saved} ({id})");
    let raw_name = name
        .unwrap_or_default()
        .trim()
        .replace(['/', '\\', '\0'], "_");
    let (stem, ext) = if raw_name.is_empty() {
        ("", "")
    } else if let Some((s, e)) = raw_name.rsplit_once('.') {
        if !s.is_empty() && !e.is_empty() && e.len() <= 16 {
            (s, &raw_name[s.len()..])
        } else {
            (raw_name.as_str(), "")
        }
    } else {
        (raw_name.as_str(), "")
    };

    for attempt in 0usize..1000 {
        let disambig = if attempt == 0 {
            String::new()
        } else {
            format!(" ({attempt})")
        };
        let candidate = if stem.is_empty() && ext.is_empty() {
            format!("{prefix}{disambig}")
        } else {
            let overhead = prefix.len() + 1 + disambig.len() + ext.len();
            let avail_stem = MAX_FILENAME_BYTES.saturating_sub(overhead);
            let kept_stem = truncate_utf8_bytes(stem, avail_stem).trim_end();
            if kept_stem.is_empty() && ext.is_empty() {
                format!("{prefix}{disambig}")
            } else {
                format!("{prefix} {kept_stem}{disambig}{ext}")
            }
        };
        let path = dir.join(&candidate);
        if !path.exists() {
            return path;
        }
    }
    dir.join(format!("{prefix} ({})", Uuid::new_v4()))
}

/// Moves a file holding unsent user edits: when this returns, its contents and its new name survive
/// a power cut, so the database may start pointing at `dst`.
pub(super) fn move_file_durable(src: &Path, dst: &Path, strict_perms: bool) -> io::Result<()> {
    sync_source_file_for_move(src)?;
    move_file_with_fallback(src, dst, strict_perms)?;
    if let Some(parent) = dst.parent() {
        sync_dir(parent);
    }
    Ok(())
}

pub(super) fn read_local_file_slice(path: &Path, offset: u64, dst: &mut [u8]) -> io::Result<usize> {
    if dst.is_empty() {
        return Ok(0);
    }
    let mut f = fs::File::open(path)?;
    let len = f.metadata()?.len();
    if offset >= len {
        return Ok(0);
    }
    f.seek(SeekFrom::Start(offset))?;
    let max_to_read = ((len - offset) as usize).min(dst.len());
    let mut total = 0usize;
    while total < max_to_read {
        let n = f.read(&mut dst[total..max_to_read])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

pub(super) fn sum_regular_files_in_dir(dir: &Path) -> io::Result<u64> {
    if !dir.exists() {
        return Ok(0);
    }
    let mut sum = 0u64;
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(err),
    };
    for entry_res in rd {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        let meta = match fs::symlink_metadata(entry.path()) {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        if meta.is_file() {
            sum += meta.len();
        }
    }
    Ok(sum)
}

#[cfg(test)]
mod cache_pool_tests {
    use super::*;

    fn make_entry(
        path: &str,
        size_bytes: u64,
        lru_seq: u64,
        active_readers: usize,
    ) -> CachedBlockEntry {
        CachedBlockEntry {
            path: PathBuf::from(path),
            size_bytes,
            last_accessed: Instant::now(),
            inherited_age: Duration::ZERO,
            lru_seq,
            active_readers,
        }
    }

    #[test]
    fn test_block_pool_by_file_index_and_lazy_lru_heap_eviction_order() {
        let mut pool = BlockPoolState::default();
        let k_a0 = BlockKey {
            box_file_id: "file_a".to_string(),
            etag_tag: "e1".to_string(),
            block_idx: 0,
        };
        let k_a1 = BlockKey {
            box_file_id: "file_a".to_string(),
            etag_tag: "e1".to_string(),
            block_idx: 1,
        };
        let k_a2_new = BlockKey {
            box_file_id: "file_a".to_string(),
            etag_tag: "e2".to_string(),
            block_idx: 0,
        };
        let k_b0 = BlockKey {
            box_file_id: "file_b".to_string(),
            etag_tag: "e1".to_string(),
            block_idx: 0,
        };
        let k_c0 = BlockKey {
            box_file_id: "file_c".to_string(),
            etag_tag: "e1".to_string(),
            block_idx: 0,
        };

        pool.insert_block(k_a0.clone(), make_entry("/tmp/a0.blk", 100, 1, 0));
        pool.insert_block(k_a1.clone(), make_entry("/tmp/a1.blk", 100, 2, 1)); // active reader!
        pool.insert_block(k_a2_new.clone(), make_entry("/tmp/a2.blk", 100, 3, 0));
        pool.insert_block(k_b0.clone(), make_entry("/tmp/b0.blk", 100, 4, 0));
        pool.insert_block(k_c0.clone(), make_entry("/tmp/c0.blk", 100, 5, 0));

        assert_eq!(pool.by_file.get("file_a").map(HashSet::len), Some(3));
        assert_eq!(pool.by_file.get("file_b").map(HashSet::len), Some(1));
        assert_eq!(pool.clean_bytes, 500);

        // Simulate cache hit in `fetch.rs` bumping `k_a0.lru_seq` directly without touching `lru_heap`.
        pool.blocks.get_mut(&k_a0).unwrap().lru_seq = 10;

        // First evictable victim must skip `k_a0` (re-queued at seq 10) and `k_a1` (active_readers=1),
        // picking `k_a2_new` (seq 3) next, then `k_b0` (seq 4), then `k_c0` (seq 5), then `k_a0` (seq 10).
        let mut skipped = Vec::new();
        let (v1, _) = pool.pop_lru_evictable_victim(&mut skipped).unwrap();
        assert_eq!(v1, k_a2_new);
        let (v2, _) = pool.pop_lru_evictable_victim(&mut skipped).unwrap();
        assert_eq!(v2, k_b0);
        let (v3, _) = pool.pop_lru_evictable_victim(&mut skipped).unwrap();
        assert_eq!(v3, k_c0);
        let (v4, _) = pool.pop_lru_evictable_victim(&mut skipped).unwrap();
        assert_eq!(v4, k_a0);
        assert!(pool.pop_lru_evictable_victim(&mut skipped).is_none());
        assert_eq!(
            skipped.len(),
            1,
            "active reader block must be deferred, not lost"
        );
        pool.lru_heap.extend(skipped);

        // `by_file` is cleaned up automatically when all blocks of a file are removed.
        assert!(!pool.by_file.contains_key("file_b"));
        assert!(!pool.by_file.contains_key("file_c"));
        assert_eq!(pool.by_file.get("file_a").map(HashSet::len), Some(1));

        // Once the active reader releases `k_a1`, it becomes evictable cleanly.
        pool.blocks.get_mut(&k_a1).unwrap().active_readers = 0;
        let mut skipped2 = Vec::new();
        let (v5, _) = pool.pop_lru_evictable_victim(&mut skipped2).unwrap();
        assert_eq!(v5, k_a1);
        assert!(pool.blocks.is_empty());
        assert!(pool.by_file.is_empty());
        assert_eq!(pool.clean_bytes, 0);
    }

    #[test]
    fn test_block_pool_per_file_invalidation_and_heap_compaction() {
        let mut pool = BlockPoolState::default();
        for f in 0..200u64 {
            for b in 0..2u64 {
                let k = BlockKey {
                    box_file_id: format!("f_{f}"),
                    etag_tag: if b == 0 {
                        "old".to_string()
                    } else {
                        "keep".to_string()
                    },
                    block_idx: b,
                };
                pool.insert_block(k, make_entry("/tmp/x.blk", 64, f * 2 + b + 1, 0));
            }
        }
        assert_eq!(pool.blocks.len(), 400);
        assert_eq!(pool.by_file.len(), 200);

        // Remove only non-`keep` blocks of `f_42` using `by_file` index.
        let victims: Vec<BlockKey> = pool
            .by_file
            .get("f_42")
            .unwrap()
            .iter()
            .filter(|k| k.etag_tag != "keep")
            .cloned()
            .collect();
        assert_eq!(victims.len(), 1);
        for k in victims {
            assert!(pool.remove_block(&k).is_some());
        }
        assert_eq!(pool.by_file.get("f_42").map(HashSet::len), Some(1));
        assert_eq!(pool.blocks.len(), 399);

        // Removing most blocks triggers automatic heap compaction so stale entries stay bounded.
        for f in 0..190u64 {
            let keys: Vec<BlockKey> = pool
                .by_file
                .get(&format!("f_{f}"))
                .into_iter()
                .flat_map(|s| s.iter().cloned())
                .collect();
            for k in keys {
                pool.remove_block(&k);
            }
        }
        assert!(
            pool.lru_heap.len() <= pool.blocks.len().saturating_mul(4).max(256),
            "lru_heap should compact stale entries"
        );
    }
}
