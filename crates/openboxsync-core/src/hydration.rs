use crate::box_api::{BoxApiClient, BoxApiError, BoxEntry};
use crate::db::{
    ActivityLevel, DbError, DirtyStagingFile, DirtyStagingState, HydrationSettings, ItemType,
    NewActivityEntry, NewDirtyStagingFile, NewPinnedItem, NewRejectedUpload, PinnedItem,
    StateStore, UploadRejectionReason, DEFAULT_HYDRATION_BLOCK_BYTES,
};
#[cfg(unix)]
use crate::paths::apply_file_permissions_with;
use crate::paths::{ensure_dir_0700_with_policy, AppPaths};
use crate::reconciler::{
    format_conflict_filename, format_readonly_copy_filename, CancelSignal, ReconcilePolicy,
    SyncProgressCallback, SyncProgressUpdate,
};
pub use crate::startup::validate_cache_path_not_in_sync_roots;
use crate::startup::{is_path_inside, paths_overlap};
use crate::transfers::{
    compute_file_sha1, format_mtime_ns_rfc3339, metadata_mtime_ns, parse_rfc3339_to_system_time,
    upload_file_smart, FastSha1, TransferConfig, TransferError, UploadRequest,
    DEFAULT_HASH_BUFFER_BYTES,
};
use bytes::{Bytes, BytesMut};
use chrono::{NaiveDate, Utc};
use futures_util::StreamExt;
use reqwest::header::ETAG;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use thiserror::Error;
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use tokio::sync::{watch, Mutex as AsyncMutex, RwLock};
use tokio::time::Instant;
use uuid::Uuid;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

/// Default threshold (`500 MiB`) above which `412` remote-vs-local conflicts remain paused locally.
pub const DEFAULT_HYDRATION_LARGE_CONFLICT_BYTES: u64 = 500 * 1024 * 1024;

/// Background process names (`comm` in `/proc/<pid>/comm`) blocked from auto-hydrating large
/// unpinned `OnlineOnly` files during desktop folder browsing or indexing.
pub const THUMBNAILER_AND_INDEXER_COMMS: &[&str] = &[
    "kioworker",
    "kio_thumbnail",
    "baloo_file_extractor",
    "baloo_file",
    "tumblerd",
    "tracker-extract-3",
    "tracker-extract",
    "tracker-miner-fs-3",
    "tracker-miner-fs",
    "localsearch-extractor",
    "localsearch-3",
    "glycin-image-rs",
    "glycin-svg",
    "glycin-heif",
    "glycin-jxl",
    "papers-thumbnailer",
    "recollindex",
    "ffmpegthumbnailer",
    "totem-video-thumbnailer",
    "gsf-office-thumbnailer",
    "evince-thumbnailer",
    "gdk-pixbuf-thumbnailer",
    "updatedb",
    "updatedb.plocate",
    "plocate",
];

#[derive(Debug, Error)]
pub enum HydrationError {
    #[error("Box API error: {0}")]
    Api(#[from] BoxApiError),

    #[error("transfer error: {0}")]
    Transfer(#[from] TransferError),

    #[error("database error: {0}")]
    Db(#[from] DbError),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("invalid hydration cache path: {0}")]
    InvalidCachePath(String),

    #[error(
        "blocked background thumbnailer/indexer '{caller_comm}' from hydrating unpinned file '{rel_path}' ({size} bytes > {limit} bytes)"
    )]
    ThumbnailerBlocked {
        caller_comm: String,
        rel_path: String,
        size: u64,
        limit: u64,
    },
}

#[derive(Debug, Clone)]
pub struct HydrationConfig {
    pub block_size_bytes: u64,
    pub transfer_config: TransferConfig,
    pub large_conflict_threshold_bytes: u64,
    pub hostname: String,
    pub fixed_date: Option<NaiveDate>,
}

impl Default for HydrationConfig {
    fn default() -> Self {
        let policy = ReconcilePolicy::default();
        Self {
            block_size_bytes: DEFAULT_HYDRATION_BLOCK_BYTES,
            transfer_config: TransferConfig::default(),
            large_conflict_threshold_bytes: DEFAULT_HYDRATION_LARGE_CONFLICT_BYTES,
            hostname: policy.hostname,
            fixed_date: None,
        }
    }
}

impl HydrationConfig {
    pub fn effective_date(&self) -> NaiveDate {
        self.fixed_date.unwrap_or_else(|| Utc::now().date_naive())
    }
}

/// Metadata describing a remote Box file accessed through `OnlineOnly` mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteFileSpec {
    pub sync_root_id: i64,
    pub box_file_id: String,
    pub parent_box_id: String,
    pub rel_path: String,
    pub size: u64,
    pub sha1: Option<String>,
    pub etag: Option<String>,
    pub content_modified_at: Option<String>,
}

impl RemoteFileSpec {
    pub fn from_box_entry(
        sync_root_id: i64,
        rel_path: impl Into<String>,
        parent_box_id: impl Into<String>,
        entry: &BoxEntry,
    ) -> Self {
        Self {
            sync_root_id,
            box_file_id: entry.id.clone(),
            parent_box_id: entry
                .parent
                .as_ref()
                .map(|p| p.id.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| parent_box_id.into()),
            rel_path: normalize_rel(&rel_path.into()),
            size: entry.size.unwrap_or(0),
            sha1: entry.sha1.clone(),
            etag: entry.etag.clone(),
            content_modified_at: entry.effective_modified_at().map(str::to_string),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HydrationCacheStats {
    pub cache_dir: PathBuf,
    pub max_cache_bytes: u64,
    pub idle_evict_secs: u64,
    pub thumbnailer_guard_bytes: u64,
    pub clean_block_count: usize,
    pub clean_cache_bytes: u64,
    pub active_read_blocks: usize,
    pub dirty_file_count: usize,
    pub dirty_locked_bytes: u64,
    pub pinned_file_count: usize,
    pub pinned_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvictionReport {
    pub evicted_blocks: usize,
    pub evicted_bytes: u64,
    pub remaining_clean_bytes: u64,
    pub active_read_blocks: usize,
    pub dirty_locked_bytes: u64,
    pub pinned_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirtyFlushOutcome {
    Uploaded {
        entry: BoxEntry,
        used_chunked: bool,
        parts_reused: usize,
        parts_uploaded: usize,
    },
    ReadOnlyPreserved {
        preserved_rel_path: String,
        preserved_staging_path: PathBuf,
        remote_entry: Option<BoxEntry>,
    },
    Rejected {
        reason: UploadRejectionReason,
        message: String,
    },
    Conflict {
        conflicted_copy_entry: Option<BoxEntry>,
        message: String,
    },
    SkippedOpenHandle,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BlockKey {
    box_file_id: String,
    etag_tag: String,
    block_idx: u64,
}

#[derive(Debug)]
struct CachedBlockEntry {
    path: PathBuf,
    size_bytes: u64,
    last_accessed: Instant,
    /// Pre-existing idle age inherited from disk `mtime` when re-indexing valid `.blk` files
    /// across a daemon restart/upgrade so expiry stays accurate even when `mtime` predates
    /// monotonic boot time. Reset to `Duration::ZERO` on every fresh access.
    inherited_age: Duration,
    lru_seq: u64,
    active_readers: usize,
}

impl CachedBlockEntry {
    #[inline]
    fn idle_duration(&self, now: Instant) -> Duration {
        now.duration_since(self.last_accessed)
            .saturating_add(self.inherited_age)
    }

    #[inline]
    fn touch(&mut self, now: Instant) -> Duration {
        let prev_idle = self.idle_duration(now);
        self.last_accessed = now;
        self.inherited_age = Duration::ZERO;
        prev_idle
    }
}

type InFlightBlockTx = Arc<watch::Sender<Option<Result<Bytes, ()>>>>;

#[derive(Debug, Default)]
struct BlockPoolState {
    blocks: HashMap<BlockKey, CachedBlockEntry>,
    file_clean_bytes: HashMap<String, u64>,
    clean_bytes: u64,
    reserved_bytes: u64,
    next_seq: u64,
    in_flight: HashMap<BlockKey, InFlightBlockTx>,
}

impl BlockPoolState {
    fn insert_block(&mut self, key: BlockKey, entry: CachedBlockEntry) -> Option<CachedBlockEntry> {
        let added = entry.size_bytes;
        let file_id = key.box_file_id.clone();
        let prev = self.blocks.insert(key, entry);
        if let Some(ref old) = prev {
            self.clean_bytes = self.clean_bytes.saturating_sub(old.size_bytes);
            if let Some(cur) = self.file_clean_bytes.get_mut(&file_id) {
                *cur = cur.saturating_sub(old.size_bytes);
            }
        }
        self.clean_bytes += added;
        *self.file_clean_bytes.entry(file_id).or_insert(0) += added;
        prev
    }

    fn remove_block(&mut self, key: &BlockKey) -> Option<CachedBlockEntry> {
        let removed = self.blocks.remove(key)?;
        self.clean_bytes = self.clean_bytes.saturating_sub(removed.size_bytes);
        let mut drop_entry = false;
        if let Some(cur) = self.file_clean_bytes.get_mut(&key.box_file_id) {
            *cur = cur.saturating_sub(removed.size_bytes);
            if *cur == 0 {
                drop_entry = true;
            }
        }
        if drop_entry {
            self.file_clean_bytes.remove(&key.box_file_id);
        }
        Some(removed)
    }

    #[inline]
    fn clean_bytes_for_file(&self, box_file_id: &str) -> u64 {
        self.file_clean_bytes.get(box_file_id).copied().unwrap_or(0)
    }
}

/// Returns `true` when `caller_comm` matches a known Linux desktop thumbnailer or file indexer.
/// Note: `/proc/<pid>/comm` truncates task names to 15 bytes (`TASK_COMM_LEN - 1`), so 15-byte
/// prefixes of known long binary names (e.g. `baloo_file_extr`, `localsearch-ext`) are matched too.
pub fn is_thumbnailer_or_indexer_comm(caller_comm: &str) -> bool {
    let trimmed = caller_comm.trim();
    if trimmed.is_empty() {
        return false;
    }
    THUMBNAILER_AND_INDEXER_COMMS.iter().any(|&known| {
        if trimmed.eq_ignore_ascii_case(known) {
            return true;
        }
        let truncated_15: String = known.chars().take(15).collect();
        trimmed.len() == 15 && trimmed.eq_ignore_ascii_case(&truncated_15)
    })
}

#[derive(Default)]
struct ActiveUploads {
    staging_paths: HashMap<PathBuf, usize>,
    targets: HashMap<(i64, String), usize>,
    box_ids: HashMap<(i64, String), usize>,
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
    app_paths: AppPaths,
    store: Arc<StateStore>,
    client: Arc<BoxApiClient>,
    config: HydrationConfig,
    settings: RwLock<HydrationSettings>,
    pool: Arc<Mutex<BlockPoolState>>,
    open_writers: Mutex<HashMap<(i64, String), usize>>,
    open_cloud_readers: Mutex<HashMap<String, usize>>,
    dirty_mutation_seq: Mutex<HashMap<(i64, String), u64>>,
    active_uploads: Mutex<ActiveUploads>,
    upload_done_notify: tokio::sync::Notify,
    next_dirty_seq: AtomicU64,
    write_staging_lock: AsyncMutex<()>,
    migration_lock: Arc<RwLock<()>>,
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
            write_staging_lock: AsyncMutex::new(()),
            migration_lock: Arc::new(RwLock::new(())),
        });

        mgr.reconcile_disk_state_on_startup()?;
        Ok(mgr)
    }

    pub fn config(&self) -> &HydrationConfig {
        &self.config
    }

    pub fn clean_pool_bytes(&self) -> u64 {
        self.lock_pool().clean_bytes
    }

    /// Fast local check returning `true` when `[offset .. offset + len)` of `spec` is already
    /// resident on disk (in the clean LRU block pool, pinned offline copy, or dirty staging copy)
    /// so `FUSE_READ` suppresses hydration popups completely on local cache hits.
    pub fn is_range_cached_locally(&self, spec: &RemoteFileSpec, offset: u64, len: usize) -> bool {
        if spec.size == 0 || offset >= spec.size || len == 0 {
            return true;
        }
        let end_excl = offset.saturating_add(len as u64).min(spec.size);
        let block_size = self.config.block_size_bytes.max(1);
        let first_block = offset / block_size;
        let last_block = (end_excl - 1) / block_size;
        let etag_tag = sanitize_etag_tag(spec.etag.as_deref());
        {
            let pool = self.lock_pool();
            let mut all_in_pool = true;
            for b_idx in first_block..=last_block {
                let key = BlockKey {
                    box_file_id: spec.box_file_id.clone(),
                    etag_tag: etag_tag.clone(),
                    block_idx: b_idx,
                };
                if !pool.blocks.contains_key(&key) {
                    all_in_pool = false;
                    break;
                }
            }
            if all_in_pool {
                return true;
            }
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

    /// Relocates the hydration cache directory live (moving any locked dirty staging files,
    /// pinned offline files, and warm read blocks, with cross-device copy+verify+unlink fallback),
    /// rejecting any path that overlaps a sync root or reserved state directory.
    pub async fn move_cache_dir(
        &self,
        new_cache_dir: &Path,
    ) -> Result<HydrationSettings, HydrationError> {
        let roots = self.store.list_sync_roots()?;
        validate_cache_path_not_in_sync_roots(new_cache_dir, &self.app_paths, &roots)
            .map_err(|e| HydrationError::InvalidCachePath(e.to_string()))?;

        let _mig_guard = self.migration_lock.write().await;
        let _stg_guard = self.write_staging_lock.lock().await;

        let current_settings = self.settings.read().await.clone();
        let old_cache_dir = current_settings.cache_dir.clone();
        if paths_equal_lex_or_canon(&old_cache_dir, new_cache_dir) {
            let strict_perms = is_path_inside(new_cache_dir, self.app_paths.root());
            ensure_cache_subdirs(new_cache_dir, strict_perms)?;
            return Ok(current_settings);
        }

        if paths_overlap(&old_cache_dir, new_cache_dir) {
            return Err(HydrationError::InvalidCachePath(format!(
                "new hydration cache path {} cannot be nested inside or enclose current cache directory {}",
                new_cache_dir.display(),
                old_cache_dir.display()
            )));
        }

        if self.total_open_writers() > 0 || self.has_active_uploads() {
            return Err(HydrationError::Io(io::Error::new(
                io::ErrorKind::WouldBlock,
                "cannot move hydration cache while files are actively open for writing or uploading",
            )));
        }

        if new_cache_dir.exists() {
            if !new_cache_dir.is_dir() {
                return Err(HydrationError::InvalidCachePath(format!(
                    "destination path {} is not a directory",
                    new_cache_dir.display()
                )));
            }
            if fs::read_dir(new_cache_dir)?.next().is_some() {
                return Err(HydrationError::InvalidCachePath(format!(
                    "destination directory {} already exists and is not empty",
                    new_cache_dir.display()
                )));
            }
        }

        let strict_new = is_path_inside(new_cache_dir, self.app_paths.root());
        ensure_cache_subdirs(new_cache_dir, strict_new)?;

        // 1. Move locked dirty staging files and update SQLite paths first (zero data loss).
        let dirty_rows = self.store.list_all_dirty_staging_files()?;
        for row in dirty_rows {
            let old_stg = PathBuf::from(&row.staging_path);
            let file_name = old_stg
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_string)
                .unwrap_or_else(|| format!("{}_{}.stg", row.sync_root_id, row.id));
            let new_stg = staging_subdir(new_cache_dir).join(file_name);
            let old_c = old_stg.clone();
            let new_c = new_stg.clone();
            tokio::task::spawn_blocking(move || -> io::Result<()> {
                if old_c.exists() {
                    move_file_with_fallback(&old_c, &new_c, strict_new)?;
                }
                Ok(())
            })
            .await
            .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
            self.store
                .update_dirty_staging_path(row.id, &new_stg.to_string_lossy())?;
        }

        // 2. Move hydrated pinned files and update SQLite paths.
        let pinned_rows = self.store.list_all_pinned_items()?;
        for pin in pinned_rows {
            let Some(ref old_pin_str) = pin.pinned_path else {
                continue;
            };
            let old_pin = PathBuf::from(old_pin_str);
            let file_name = old_pin
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_string)
                .unwrap_or_else(|| {
                    format!("{}_{}.pin", pin.sync_root_id, sanitize_id(&pin.box_id))
                });
            let new_pin = pinned_subdir(new_cache_dir).join(file_name);
            let old_c = old_pin.clone();
            let new_c = new_pin.clone();
            let pin_hydrated = pin.hydrated;
            let hydrated = tokio::task::spawn_blocking(move || -> io::Result<bool> {
                if old_c.exists() {
                    move_file_with_fallback(&old_c, &new_c, strict_new)?;
                    Ok(pin_hydrated)
                } else {
                    Ok(false)
                }
            })
            .await
            .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
            self.store.update_pinned_item_hydration(
                pin.sync_root_id,
                &pin.box_id,
                Some(&new_pin.to_string_lossy()),
                pin.expected_size.map(|v| v.max(0) as u64),
                pin.expected_sha1.as_deref(),
                pin.expected_etag.as_deref(),
                hydrated,
            )?;
        }

        // 3. Move clean unreferenced blocks off the async executor (dropping any block that fails).
        let block_moves: Vec<(BlockKey, PathBuf, PathBuf)> = {
            let pool = self.lock_pool();
            pool.blocks
                .iter()
                .filter_map(|(key, entry)| {
                    entry.path.file_name().map(|fname| {
                        (
                            key.clone(),
                            entry.path.clone(),
                            blocks_subdir(new_cache_dir).join(fname),
                        )
                    })
                })
                .collect()
        };
        let (moved_blocks, failed_keys) = tokio::task::spawn_blocking(move || {
            let mut moved = Vec::with_capacity(block_moves.len());
            let mut failed = Vec::new();
            for (key, src, dst) in block_moves {
                if src.exists() {
                    if move_file_with_fallback(&src, &dst, strict_new).is_ok() {
                        moved.push((key, dst));
                    } else {
                        let _ = fs::remove_file(&src);
                        failed.push(key);
                    }
                } else {
                    failed.push(key);
                }
            }
            (moved, failed)
        })
        .await
        .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))?;
        {
            let mut pool = self.lock_pool();
            for (k, dst) in moved_blocks {
                if let Some(entry) = pool.blocks.get_mut(&k) {
                    entry.path = dst;
                }
            }
            for k in failed_keys {
                let _ = pool.remove_block(&k);
            }
        }

        // 3b. Move any local scratch files preserving their `<root>_<uuid>.scr` basenames.
        let old_scr_dir = scratch_subdir(&old_cache_dir);
        let new_scr_dir = scratch_subdir(new_cache_dir);
        tokio::task::spawn_blocking(move || -> io::Result<()> {
            if old_scr_dir.is_dir() {
                for entry in fs::read_dir(&old_scr_dir)? {
                    let entry = entry?;
                    let src_p = entry.path();
                    if src_p.is_file() {
                        let dst_p = new_scr_dir.join(entry.file_name());
                        let _ = move_file_with_fallback(&src_p, &dst_p, strict_new);
                    }
                }
            }
            Ok(())
        })
        .await
        .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;

        // 4. Persist updated settings in SQLite and memory.
        let mut next_settings = current_settings;
        next_settings.cache_dir = new_cache_dir.to_path_buf();
        self.store
            .save_hydration_settings(&self.app_paths, &next_settings)?;
        *self.settings.write().await = next_settings.clone();

        // 5. Remove empty subdirectories from old_cache_dir (and old_cache_dir itself if empty).
        let old_dir_cleanup = old_cache_dir;
        let _ = tokio::task::spawn_blocking(move || {
            for sub in [
                blocks_subdir(&old_dir_cleanup),
                pinned_subdir(&old_dir_cleanup),
                staging_subdir(&old_dir_cleanup),
                scratch_subdir(&old_dir_cleanup),
            ] {
                let _ = fs::remove_dir(&sub);
            }
            let _ = fs::remove_dir(&old_dir_cleanup);
        })
        .await;

        Ok(next_settings)
    }

    /// Reads `[offset .. offset + buf.len())` from a local-only or uncommitted dirty staging file
    /// (such as a newly created file or a preserved `<stem> (read-only local copy ...).<ext>` file),
    /// returning `Ok(None)` when no dirty staging entry exists for `(sync_root_id, rel_path)`.
    pub fn read_local_or_dirty_at(
        &self,
        sync_root_id: i64,
        rel_path: &str,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<Option<usize>, HydrationError> {
        let norm_rel = normalize_rel(rel_path);
        let Some(dirty) = self
            .store
            .get_dirty_staging_by_rel_path(sync_root_id, &norm_rel)?
        else {
            return Ok(None);
        };
        let stg_path = PathBuf::from(&dirty.staging_path);
        if !stg_path.is_file() {
            return Ok(None);
        }
        let n = read_local_file_slice(&stg_path, offset, buf)?;
        Ok(Some(n))
    }

    /// Reads `[offset .. offset + buf.len())` of `spec`, serving seamlessly from:
    /// 1. A locked local `DirtyStagingFile` if the file has uncommitted local edits,
    /// 2. A verified local `PinnedOffline` file if pinned and hydrated, or
    /// 3. The `4 MiB` HTTP `Range` + `If-Range` read-block LRU pool bounded by `max_cache_bytes`.
    pub async fn read_at(
        self: &Arc<Self>,
        spec: &RemoteFileSpec,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, HydrationError> {
        self.read_at_for_caller(spec, offset, buf, None).await
    }

    /// Caller-aware variant of [`Self::read_at`] enforcing the thumbnailer/indexer anti-storm guard
    /// when `caller_comm` is provided.
    pub async fn read_at_for_caller(
        self: &Arc<Self>,
        spec: &RemoteFileSpec,
        offset: u64,
        buf: &mut [u8],
        caller_comm: Option<&str>,
    ) -> Result<usize, HydrationError> {
        if buf.is_empty() {
            return Ok(0);
        }

        let norm_rel = normalize_rel(&spec.rel_path);

        // 1. Dirty staging override (always authoritative for local uncommitted edits).
        if let Some(dirty) = self
            .store
            .get_dirty_staging_by_rel_path(spec.sync_root_id, &norm_rel)?
            .or_else(|| {
                self.store
                    .get_dirty_staging_by_box_id(spec.sync_root_id, &spec.box_file_id)
                    .ok()
                    .flatten()
            })
        {
            let stg_path = PathBuf::from(&dirty.staging_path);
            let want = buf.len();
            let read_opt = tokio::task::spawn_blocking(move || -> io::Result<Option<Vec<u8>>> {
                if !stg_path.is_file() {
                    return Ok(None);
                }
                let mut tmp = vec![0u8; want];
                let n = read_local_file_slice(&stg_path, offset, &mut tmp)?;
                tmp.truncate(n);
                Ok(Some(tmp))
            })
            .await
            .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
            if let Some(bytes) = read_opt {
                let n = bytes.len().min(buf.len());
                buf[..n].copy_from_slice(&bytes[..n]);
                return Ok(n);
            }
        }

        if offset >= spec.size || spec.size == 0 {
            return Ok(0);
        }

        // 2. Pinned offline copy (if already hydrated with matching etag, or if pinned folder/file).
        if let Some(pin) = self
            .store
            .get_pinned_item_by_box_id(spec.sync_root_id, &spec.box_file_id)?
        {
            if pin.hydrated {
                let etag_matches = match (&pin.expected_etag, &spec.etag) {
                    (Some(pe), Some(se)) => pe == se,
                    _ => true,
                };
                if etag_matches {
                    if let Some(ref p_str) = pin.pinned_path {
                        let p_path = PathBuf::from(p_str);
                        let want = buf.len();
                        let read_opt =
                            tokio::task::spawn_blocking(move || -> io::Result<Option<Vec<u8>>> {
                                if !p_path.is_file() {
                                    return Ok(None);
                                }
                                let mut tmp = vec![0u8; want];
                                let n = read_local_file_slice(&p_path, offset, &mut tmp)?;
                                tmp.truncate(n);
                                Ok(Some(tmp))
                            })
                            .await
                            .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
                        if let Some(bytes) = read_opt {
                            let n = bytes.len().min(buf.len());
                            buf[..n].copy_from_slice(&bytes[..n]);
                            return Ok(n);
                        }
                    }
                }
            }
        }

        // 3. Enforce caller-PID thumbnailer/indexer guard on unpinned files above threshold.
        self.check_caller_hydration_allowed(
            caller_comm,
            spec.sync_root_id,
            Some(&spec.box_file_id),
            &norm_rel,
            spec.size,
        )
        .await?;

        // 4. Stream across fixed-size 4 MiB blocks so arbitrarily large files (e.g. 24 MB or 8 GB)
        //    stream cleanly inside a smaller `max_cache_bytes` budget without ENOSPC.
        let max_readable = (spec.size - offset).min(buf.len() as u64) as usize;
        let block_size = self.config.block_size_bytes;
        let mut total_copied = 0usize;

        while total_copied < max_readable {
            let cur_offset = offset + total_copied as u64;
            let block_idx = cur_offset / block_size;
            let in_block_offset = (cur_offset % block_size) as usize;
            let block_start = block_idx * block_size;
            let expected_block_len = (spec.size - block_start).min(block_size) as usize;
            let want_from_block = (expected_block_len.saturating_sub(in_block_offset))
                .min(max_readable - total_copied);
            if want_from_block == 0 {
                break;
            }

            let copied = self
                .read_from_single_block(
                    spec,
                    block_idx,
                    in_block_offset,
                    &mut buf[total_copied..total_copied + want_from_block],
                )
                .await?;
            if copied == 0 {
                break;
            }
            if block_idx >= 1 || (in_block_offset + copied) as u64 * 2 >= block_size {
                self.maybe_prefetch_next_block(spec, block_idx + 1);
            }
            total_copied += copied;
            if copied < want_from_block {
                break;
            }
        }

        Ok(total_copied)
    }

    async fn read_from_single_block(
        &self,
        spec: &RemoteFileSpec,
        block_idx: u64,
        in_block_offset: usize,
        dst: &mut [u8],
    ) -> Result<usize, HydrationError> {
        let block_size = self.config.block_size_bytes;
        let block_start = block_idx * block_size;
        if block_start >= spec.size || dst.is_empty() {
            return Ok(0);
        }
        let block_end_inclusive = (block_start + block_size - 1).min(spec.size - 1);
        let expected_len = (block_end_inclusive - block_start + 1) as usize;
        let etag_tag = sanitize_etag_tag(spec.etag.as_deref());
        let key = BlockKey {
            box_file_id: spec.box_file_id.clone(),
            etag_tag: etag_tag.clone(),
            block_idx,
        };

        loop {
            // Fast path: check if block is already on disk in the LRU pool, or wait if in-flight.
            enum LookupAction {
                Hit { path: PathBuf, refresh_mtime: bool },
                Wait(watch::Receiver<Option<Result<Bytes, ()>>>),
                Fetch(InFlightBlockTx),
            }

            // Acquire `migration_lock.read_owned()` BEFORE reading `entry.path` from `pool` so
            // `move_cache_dir` cannot relocate the `.blk` file between lookup and read. Drop it
            // immediately on `Wait`/`Fetch` so slow network I/O never blocks cache migration.
            let mig_guard = Arc::clone(&self.migration_lock).read_owned().await;
            let action = {
                let mut pool = self.lock_pool();
                if let Some(existing_path) = pool.blocks.get(&key).map(|e| e.path.clone()) {
                    pool.next_seq = pool.next_seq.wrapping_add(1);
                    let seq = pool.next_seq;
                    let entry = pool.blocks.get_mut(&key).expect("checked above");
                    let prev_idle = entry.touch(Instant::now());
                    entry.lru_seq = seq;
                    entry.active_readers += 1;
                    LookupAction::Hit {
                        path: existing_path,
                        refresh_mtime: prev_idle >= Duration::from_secs(30),
                    }
                } else if let Some(existing_tx) = pool.in_flight.get(&key) {
                    LookupAction::Wait(existing_tx.subscribe())
                } else {
                    let (tx, _rx) = watch::channel(None);
                    let tx = Arc::new(tx);
                    pool.in_flight.insert(key.clone(), Arc::clone(&tx));
                    LookupAction::Fetch(tx)
                }
            };

            match action {
                LookupAction::Hit {
                    path,
                    refresh_mtime,
                } => {
                    let reader_guard = OwnedActiveBlockReaderGuard {
                        pool: Arc::clone(&self.pool),
                        key: key.clone(),
                    };
                    let failed_path = path.clone();
                    let want = dst.len();
                    let read_res = tokio::task::spawn_blocking(move || -> io::Result<Vec<u8>> {
                        let _mig = mig_guard;
                        let _reader = reader_guard;
                        let mut tmp = vec![0u8; want];
                        let n = read_local_file_slice(&path, in_block_offset as u64, &mut tmp)?;
                        tmp.truncate(n);
                        if refresh_mtime {
                            let _ = OpenOptions::new()
                                .write(true)
                                .open(&path)
                                .and_then(|f| f.set_modified(SystemTime::now()));
                        }
                        Ok(tmp)
                    })
                    .await
                    .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))?;
                    match read_res {
                        Ok(bytes) => {
                            let n = bytes.len().min(dst.len());
                            dst[..n].copy_from_slice(&bytes[..n]);
                            return Ok(n);
                        }
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {
                            // Backing `.blk` file was removed externally; drop stale pool entry
                            // only if it still points to `failed_path`, then re-fetch.
                            let mut pool = self.lock_pool();
                            if pool.blocks.get(&key).is_some_and(|e| e.path == failed_path) {
                                let _ = pool.remove_block(&key);
                            }
                            continue;
                        }
                        Err(err) => return Err(HydrationError::Io(err)),
                    }
                }
                LookupAction::Wait(mut rx) => {
                    drop(mig_guard);
                    let waited = rx.wait_for(|v| v.is_some()).await;
                    if let Ok(val) = waited {
                        if let Some(Ok(ref data)) = *val {
                            if in_block_offset >= data.len() {
                                return Ok(0);
                            }
                            let avail = (data.len() - in_block_offset).min(dst.len());
                            dst[..avail]
                                .copy_from_slice(&data[in_block_offset..in_block_offset + avail]);
                            return Ok(avail);
                        }
                    }
                    continue;
                }
                LookupAction::Fetch(tx) => {
                    drop(mig_guard);
                    let mut inflight_guard = InFlightBlockGuard {
                        manager: self,
                        key: key.clone(),
                        tx,
                        completed: false,
                    };
                    let fetch_res = self
                        .fetch_and_populate_block(
                            spec,
                            &key,
                            block_start,
                            block_end_inclusive,
                            expected_len,
                        )
                        .await;
                    match fetch_res {
                        Ok(data) => {
                            inflight_guard.complete(Some(data.clone()));
                            if in_block_offset >= data.len() {
                                return Ok(0);
                            }
                            let avail = (data.len() - in_block_offset).min(dst.len());
                            dst[..avail]
                                .copy_from_slice(&data[in_block_offset..in_block_offset + avail]);
                            return Ok(avail);
                        }
                        Err(err) => {
                            inflight_guard.complete(None);
                            return Err(err);
                        }
                    }
                }
            }
        }
    }

    fn maybe_prefetch_next_block(self: &Arc<Self>, spec: &RemoteFileSpec, next_block_idx: u64) {
        let block_size = self.config.block_size_bytes;
        let next_start = next_block_idx.saturating_mul(block_size);
        if block_size == 0 || next_start >= spec.size {
            return;
        }
        if self.client.active_rate_limit_cooldown_remaining().is_some() {
            return;
        }
        let Ok(settings_guard) = self.settings.try_read() else {
            return;
        };
        let max_cache = settings_guard.max_cache_bytes;
        drop(settings_guard);
        if max_cache < block_size.saturating_mul(3) {
            return;
        }

        let etag_tag = sanitize_etag_tag(spec.etag.as_deref());
        let next_key = BlockKey {
            box_file_id: spec.box_file_id.clone(),
            etag_tag,
            block_idx: next_block_idx,
        };

        let tx = {
            let mut pool = self.lock_pool();
            if pool.blocks.contains_key(&next_key) || pool.in_flight.contains_key(&next_key) {
                return;
            }
            let (tx, _rx) = watch::channel(None);
            let tx = Arc::new(tx);
            pool.in_flight.insert(next_key.clone(), Arc::clone(&tx));
            tx
        };

        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            let _ = self.lock_pool().in_flight.remove(&next_key);
            return;
        };

        let mgr = Arc::clone(self);
        let spec_cloned = spec.clone();
        let next_end = (next_start + block_size - 1).min(spec.size - 1);
        let expected_len = (next_end - next_start + 1) as usize;

        rt.spawn(async move {
            let mut guard = InFlightBlockGuard {
                manager: &mgr,
                key: next_key.clone(),
                tx,
                completed: false,
            };
            match mgr
                .fetch_and_populate_block(
                    &spec_cloned,
                    &next_key,
                    next_start,
                    next_end,
                    expected_len,
                )
                .await
            {
                Ok(data) => guard.complete(Some(data)),
                Err(_) => guard.complete(None),
            }
        });
    }

    async fn fetch_and_populate_block(
        &self,
        spec: &RemoteFileSpec,
        key: &BlockKey,
        block_start: u64,
        block_end_inclusive: u64,
        expected_len: usize,
    ) -> Result<Bytes, HydrationError> {
        let max_attempts = self
            .client
            .config()
            .max_retries
            .saturating_add(1)
            .clamp(1, 4);
        let mut attempt = 0usize;
        let mut effective_etag_tag = key.etag_tag.clone();
        let data = loop {
            let resp = self
                .client
                .download_file_byte_range(
                    &spec.box_file_id,
                    block_start,
                    block_end_inclusive,
                    spec.etag.as_deref(),
                )
                .await?;

            let status = resp.status();
            if status == StatusCode::RANGE_NOT_SATISFIABLE {
                return Ok(Bytes::new());
            }

            let resp_etag = resp
                .headers()
                .get(ETAG)
                .and_then(|v| v.to_str().ok())
                .map(|s| {
                    s.trim()
                        .trim_start_matches("W/")
                        .trim_matches('"')
                        .to_string()
                });

            let etag_changed_mid_read = match (&spec.etag, &resp_etag) {
                (Some(expected_etag), Some(actual_etag)) => {
                    actual_etag != expected_etag.trim().trim_matches('"')
                }
                (Some(_), None) => status == StatusCode::OK,
                (None, _) => false,
            };

            if etag_changed_mid_read {
                self.invalidate_file_blocks_except_etag(&spec.box_file_id, resp_etag.as_deref());
                if block_start > 0 {
                    // Never stitch block N of v2 onto blocks 0..N-1 of v1, and never re-download
                    // O(N^2) bytes from offset 0 on every chunk when a remote file changed mid-stream.
                    return Err(HydrationError::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "remote Box file '{}' changed version mid-read at offset {block_start}; reopen to read consistent version",
                            spec.rel_path
                        ),
                    )));
                }
                if let Some(ref actual) = resp_etag {
                    effective_etag_tag = sanitize_etag_tag(Some(actual));
                }
            }

            let stream_res: Result<Bytes, HydrationError> = if status == StatusCode::PARTIAL_CONTENT
            {
                let mut out = BytesMut::with_capacity(expected_len);
                let mut stream = resp.bytes_stream();
                let mut err_opt: Option<HydrationError> = None;
                while let Some(chunk_res) = stream.next().await {
                    let chunk = match chunk_res {
                        Ok(c) => c,
                        Err(e) => {
                            err_opt = Some(HydrationError::Api(BoxApiError::Http(
                                crate::box_api::sanitize_reqwest_error(&e, ""),
                            )));
                            break;
                        }
                    };
                    self.client
                        .bandwidth_limiter()
                        .acquire_download(chunk.len())
                        .await;
                    if out.len() < expected_len {
                        let take = (expected_len - out.len()).min(chunk.len());
                        out.extend_from_slice(&chunk[..take]);
                    }
                }
                match err_opt {
                    Some(e) => Err(e),
                    None => Ok(out.freeze()),
                }
            } else {
                extract_window_from_stream(
                    resp,
                    block_start,
                    expected_len,
                    self.client.bandwidth_limiter(),
                )
                .await
            };

            match stream_res {
                Ok(bytes) => break bytes,
                Err(HydrationError::Api(BoxApiError::Http(_))) if attempt + 1 < max_attempts => {
                    let delay = self
                        .client
                        .config()
                        .base_retry_delay
                        .saturating_mul(1u32 << attempt.min(4))
                        .min(Duration::from_secs(1));
                    attempt += 1;
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                }
                Err(err) => return Err(err),
            }
        };

        if data.is_empty() {
            return Ok(data);
        }

        // Persist the block into `<cache_dir>/blocks/` ONLY if it fits within `max_cache_bytes`
        // after evicting unreferenced LRU blocks first (so disk usage NEVER exceeds `max_cache_bytes`).
        let mig_guard = Arc::clone(&self.migration_lock).read_owned().await;
        let settings = self.settings.read().await.clone();
        let data_len = data.len() as u64;

        if data_len <= settings.max_cache_bytes {
            if let Some(evicted_paths) =
                self.reserve_pool_bytes_evicting_lru(data_len, settings.max_cache_bytes)
            {
                let mut res_guard = OwnedPoolReservationGuard {
                    pool: Arc::clone(&self.pool),
                    reserved_bytes: data_len,
                };

                let strict_perms = is_path_inside(&settings.cache_dir, self.app_paths.root());
                let blk_dir = blocks_subdir(&settings.cache_dir);
                let blk_path = blk_dir.join(format_block_filename(
                    &key.box_file_id,
                    &effective_etag_tag,
                    key.block_idx,
                ));

                // Clean read blocks are ephemeral and re-fetchable from Box, so skip fdatasync
                // and run disk eviction + write + pool commit atomically inside `spawn_blocking`
                // while holding `mig_guard` so aborting a reader task can never orphan an
                // untracked `.blk` file or race `empty_clean_cache()` / `move_cache_dir()`.
                struct CancelWriteOnDrop {
                    cancelled: Arc<AtomicBool>,
                    armed: bool,
                }
                impl Drop for CancelWriteOnDrop {
                    fn drop(&mut self) {
                        if self.armed {
                            self.cancelled.store(true, Ordering::Release);
                        }
                    }
                }
                let cancelled = Arc::new(AtomicBool::new(false));
                let mut cancel_guard = CancelWriteOnDrop {
                    cancelled: Arc::clone(&cancelled),
                    armed: true,
                };

                let pool_for_write = Arc::clone(&self.pool);
                let blk_dir_for_write = blk_dir.clone();
                let blk_path_for_write = blk_path.clone();
                let data_for_write = data.clone();
                let store_key = BlockKey {
                    box_file_id: key.box_file_id.clone(),
                    etag_tag: effective_etag_tag,
                    block_idx: key.block_idx,
                };

                let write_res = tokio::task::spawn_blocking(move || -> io::Result<()> {
                    let _mig = mig_guard;
                    for p in evicted_paths {
                        let _ = fs::remove_file(p);
                    }
                    if cancelled.load(Ordering::Acquire) {
                        return Ok(());
                    }
                    write_cache_file_atomic_with_sync(
                        &blk_dir_for_write,
                        &blk_path_for_write,
                        &data_for_write,
                        strict_perms,
                        false,
                    )?;
                    let mut prev_to_unlink = None;
                    let mut aborted_after_write = false;
                    {
                        let mut pool = pool_for_write.lock().unwrap_or_else(|e| e.into_inner());
                        if cancelled.load(Ordering::Acquire) {
                            aborted_after_write = true;
                        } else {
                            res_guard.defuse();
                            pool.reserved_bytes = pool.reserved_bytes.saturating_sub(data_len);
                            pool.next_seq = pool.next_seq.wrapping_add(1);
                            let seq = pool.next_seq;
                            if let Some(prev) = pool.insert_block(
                                store_key,
                                CachedBlockEntry {
                                    path: blk_path_for_write.clone(),
                                    size_bytes: data_len,
                                    last_accessed: Instant::now(),
                                    inherited_age: Duration::ZERO,
                                    lru_seq: seq,
                                    active_readers: 0,
                                },
                            ) {
                                if prev.path != blk_path_for_write {
                                    prev_to_unlink = Some(prev.path);
                                }
                            }
                        }
                    }
                    if aborted_after_write {
                        let _ = fs::remove_file(&blk_path_for_write);
                    } else if let Some(old_path) = prev_to_unlink {
                        let _ = fs::remove_file(old_path);
                    }
                    Ok(())
                })
                .await
                .unwrap_or_else(|e| Err(io::Error::other(e.to_string())));

                cancel_guard.armed = false;

                if let Err(err) = write_res {
                    tracing::warn!(
                        path = %blk_path.display(),
                        error = %err,
                        "failed persisting hydration block; serving read from memory"
                    );
                }
            }
        }

        Ok(data)
    }

    /// Reserves `needed_bytes` inside `max_cache_bytes`, returning paths of evicted LRU blocks
    /// to unlink BEFORE writing the new block so disk usage never spikes above `max_cache_bytes`.
    fn reserve_pool_bytes_evicting_lru(
        &self,
        needed_bytes: u64,
        max_cache_bytes: u64,
    ) -> Option<Vec<PathBuf>> {
        let mut pool = self.lock_pool();
        if needed_bytes > max_cache_bytes {
            return None;
        }

        let mut evicted_paths = Vec::new();
        while pool.clean_bytes + pool.reserved_bytes + needed_bytes > max_cache_bytes {
            let victim_key = pool
                .blocks
                .iter()
                .filter(|(_, e)| e.active_readers == 0)
                .min_by_key(|(_, e)| e.lru_seq)
                .map(|(k, _)| k.clone());

            let Some(vk) = victim_key else {
                // Every resident block currently has an active reader; serve in-memory without exceeding cap.
                return None;
            };
            if let Some(removed) = pool.remove_block(&vk) {
                evicted_paths.push(removed.path);
            }
        }

        pool.reserved_bytes += needed_bytes;
        Some(evicted_paths)
    }

    fn trim_pool_to_max(&self, max_cache_bytes: u64) {
        let mut evicted = Vec::new();
        {
            let mut pool = self.lock_pool();
            while pool.clean_bytes + pool.reserved_bytes > max_cache_bytes {
                let victim_key = pool
                    .blocks
                    .iter()
                    .filter(|(_, e)| e.active_readers == 0)
                    .min_by_key(|(_, e)| e.lru_seq)
                    .map(|(k, _)| k.clone());
                let Some(vk) = victim_key else {
                    break;
                };
                if let Some(removed) = pool.remove_block(&vk) {
                    evicted.push(removed.path);
                }
            }
        }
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
        let keep_tag = keep_etag.map(|e| sanitize_etag_tag(Some(e)));
        let mut removed_paths = Vec::new();
        {
            let mut pool = self.lock_pool();
            let matching_keys: Vec<BlockKey> = pool
                .blocks
                .iter()
                .filter(|(k, e)| {
                    k.box_file_id == box_file_id
                        && e.active_readers == 0
                        && keep_tag.as_deref() != Some(k.etag_tag.as_str())
                })
                .map(|(k, _)| k.clone())
                .collect();
            for k in matching_keys {
                if let Some(entry) = pool.remove_block(&k) {
                    removed_paths.push(entry.path);
                }
            }
        }
        let count = removed_paths.len();
        for p in removed_paths {
            let _ = fs::remove_file(p);
        }
        count
    }

    // --- PinnedOffline overrides ---

    /// Materializes `spec` offline inside `<cache_dir>/pinned/` (verifying size and SHA-1) and
    /// records a `PinnedOffline` override in SQLite. Never evicted by LRU or idle sweepers.
    pub async fn pin_file_offline(
        &self,
        spec: &RemoteFileSpec,
    ) -> Result<PinnedItem, HydrationError> {
        let need_download: Option<(PathBuf, bool)> = {
            let _mig_guard = self.migration_lock.read().await;
            let settings = self.settings.read().await.clone();
            let strict_perms = is_path_inside(&settings.cache_dir, self.app_paths.root());
            ensure_cache_subdirs(&settings.cache_dir, strict_perms)?;

            let pin_dir = pinned_subdir(&settings.cache_dir);
            let pin_path = pin_dir.join(format!(
                "{}_{}.pin",
                spec.sync_root_id,
                sanitize_id(&spec.box_file_id)
            ));

            // Reuse existing pinned file if already verified for the same size & sha1/etag.
            let already_valid = if pin_path.is_file() {
                if let Ok((sha1_hex, _, actual_size)) =
                    compute_file_sha1(&pin_path, DEFAULT_HASH_BUFFER_BYTES).await
                {
                    actual_size == spec.size
                        && spec
                            .sha1
                            .as_deref()
                            .is_none_or(|exp| exp.eq_ignore_ascii_case(&sha1_hex))
                } else {
                    false
                }
            } else {
                false
            };

            let materialized = already_valid
                || self
                    .try_materialize_from_cached_blocks(spec, &pin_dir, &pin_path, strict_perms)
                    .await?;

            if materialized {
                // Drop any duplicate read-pool blocks for this file now that it is fully pinned offline.
                self.invalidate_file_blocks_except_etag(&spec.box_file_id, None);

                let pinned = self.store.upsert_pinned_item(&NewPinnedItem {
                    sync_root_id: spec.sync_root_id,
                    box_id: spec.box_file_id.clone(),
                    item_type: ItemType::File,
                    rel_path: normalize_rel(&spec.rel_path),
                    pinned_path: Some(pin_path.to_string_lossy().into_owned()),
                    expected_size: Some(spec.size),
                    expected_sha1: spec.sha1.clone(),
                    expected_etag: spec.etag.clone(),
                    hydrated: true,
                })?;
                return Ok(pinned);
            }

            Some((pin_dir, strict_perms))
        };

        // Perform network download strictly outside `migration_lock` so large pins never block
        // concurrent `move_cache_dir` operations (matching `open_writable_existing`).
        let Some((dl_dir, dl_strict_perms)) = need_download else {
            unreachable!("materialized path always returns")
        };
        let dl_tmp = dl_dir.join(format!(".{}_{}.dl.pin", spec.sync_root_id, Uuid::new_v4()));
        let mut dl_guard = TempFileCleanupGuard::new(dl_tmp.clone());
        download_remote_to_local_verified(
            &self.client,
            &spec.box_file_id,
            &spec.rel_path,
            spec.size,
            spec.sha1.as_deref(),
            spec.etag.as_deref(),
            spec.content_modified_at.as_deref(),
            &dl_dir,
            &dl_tmp,
            dl_strict_perms,
        )
        .await?;

        let _mig_guard = self.migration_lock.read().await;
        let settings = self.settings.read().await.clone();
        let live_strict_perms = is_path_inside(&settings.cache_dir, self.app_paths.root());
        ensure_cache_subdirs(&settings.cache_dir, live_strict_perms)?;
        let live_pin_dir = pinned_subdir(&settings.cache_dir);
        let live_pin_path = live_pin_dir.join(format!(
            "{}_{}.pin",
            spec.sync_root_id,
            sanitize_id(&spec.box_file_id)
        ));
        if let Some(dl_path) = dl_guard.take() {
            let dst_c = live_pin_path.clone();
            let mv_res = tokio::task::spawn_blocking(move || {
                move_file_with_fallback(&dl_path, &dst_c, live_strict_perms)
            })
            .await
            .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))?;
            if let Err(err) = mv_res {
                let _ = fs::remove_file(&dl_tmp);
                return Err(HydrationError::Io(err));
            }
        }

        // Drop any duplicate read-pool blocks for this file now that it is fully pinned offline.
        self.invalidate_file_blocks_except_etag(&spec.box_file_id, None);

        let pinned = self.store.upsert_pinned_item(&NewPinnedItem {
            sync_root_id: spec.sync_root_id,
            box_id: spec.box_file_id.clone(),
            item_type: ItemType::File,
            rel_path: normalize_rel(&spec.rel_path),
            pinned_path: Some(live_pin_path.to_string_lossy().into_owned()),
            expected_size: Some(spec.size),
            expected_sha1: spec.sha1.clone(),
            expected_etag: spec.etag.clone(),
            hydrated: true,
        })?;
        Ok(pinned)
    }

    /// Marks an entire subfolder (`PinnedOffline` subtree override) as pinned in SQLite.
    pub fn pin_folder_offline(
        &self,
        sync_root_id: i64,
        box_folder_id: &str,
        rel_path: &str,
    ) -> Result<PinnedItem, HydrationError> {
        let pinned = self.store.upsert_pinned_item(&NewPinnedItem {
            sync_root_id,
            box_id: box_folder_id.to_string(),
            item_type: ItemType::Folder,
            rel_path: normalize_rel(rel_path),
            pinned_path: None,
            expected_size: None,
            expected_sha1: None,
            expected_etag: None,
            hydrated: true,
        })?;
        Ok(pinned)
    }

    /// Removes a `PinnedOffline` (*Make Online-Only*) override and deletes its clean pinned copy
    /// (plus any clean read-cache blocks) from disk so disk usage returns to `0 bytes`, while
    /// leaving any uncommitted dirty staging untouched.
    pub async fn unpin_item(
        &self,
        sync_root_id: i64,
        box_id: &str,
    ) -> Result<bool, HydrationError> {
        let _mig_guard = self.migration_lock.read().await;
        let existing = self.store.get_pinned_item_by_box_id(sync_root_id, box_id)?;
        let removed = self
            .store
            .delete_pinned_item_by_box_id(sync_root_id, box_id)?;
        let mut ancestor_removed = 0usize;
        if let Some(pin) = existing {
            if let Some(ref p_str) = pin.pinned_path {
                let p_path = Path::new(p_str);
                if p_path.exists() {
                    let _ = fs::remove_file(p_path);
                }
            }
            ancestor_removed = self
                .store
                .delete_ancestor_folder_pins(sync_root_id, &pin.rel_path)?;
        }
        self.invalidate_file_blocks_except_etag(box_id, None);
        if removed || ancestor_removed > 0 {
            let _ = self.store.reclaim_space();
        }
        Ok(removed || ancestor_removed > 0)
    }

    /// Removes all `PinnedOffline` overrides at or beneath `rel_path_prefix` (plus any enclosing
    /// ancestor folder pin rows), deletes clean `.pin` files and clean read-cache blocks from disk,
    /// and reclaims SQLite space — leaving uncommitted `dirty_staging_files` untouched.
    pub async fn unpin_subtree(
        &self,
        sync_root_id: i64,
        rel_path_prefix: &str,
    ) -> Result<usize, HydrationError> {
        let _mig_guard = self.migration_lock.read().await;
        let norm_pfx = normalize_rel(rel_path_prefix);
        let pins = self
            .store
            .list_pinned_items_by_prefix(sync_root_id, &norm_pfx)?;
        for pin in &pins {
            if let Some(ref p_str) = pin.pinned_path {
                let p_path = Path::new(p_str);
                if p_path.exists() {
                    let _ = fs::remove_file(p_path);
                }
            }
            self.invalidate_file_blocks_except_etag(&pin.box_id, None);
        }
        let deleted = self
            .store
            .delete_pinned_items_by_prefix(sync_root_id, &norm_pfx)?;
        let anc_deleted = self
            .store
            .delete_ancestor_folder_pins(sync_root_id, &norm_pfx)?;
        if deleted > 0 || anc_deleted > 0 {
            let _ = self.store.reclaim_space();
        }
        Ok(deleted + anc_deleted)
    }

    /// Returns total resident clean read-cache bytes grouped by `box_file_id` for fast badge queries.
    pub fn resident_clean_bytes_by_file_id(&self) -> HashMap<String, u64> {
        self.lock_pool().file_clean_bytes.clone()
    }

    /// O(1) lookup of resident clean read-cache bytes for a single `box_file_id` (zero block scans).
    pub fn cached_clean_bytes_for_file(&self, box_file_id: &str) -> u64 {
        self.lock_pool().clean_bytes_for_file(box_file_id)
    }

    // --- Copy-on-Write Writable Staging & Dirty Lock ---

    /// Opens an existing cloud file for writing (`O_WRONLY` / `O_RDWR` / `truncate`), materializing
    /// a copy-on-write staging file inside `<cache_dir>/staging/` and locking it in SQLite
    /// (`PendingUpload`) so it can never be evicted until Box confirms upload.
    pub async fn open_writable_existing(
        self: &Arc<Self>,
        spec: &RemoteFileSpec,
        truncate: bool,
    ) -> Result<WritableStagingHandle, HydrationError> {
        let norm_rel = normalize_rel(&spec.rel_path);

        // Phase 1: check under staging lock whether a dirty staging file already exists or can
        // be materialized locally without network I/O. If a network download is required, release
        // `write_staging_lock` and `migration_lock` during the download so concurrent opens,
        // renames, and atomic saves across other files are never blocked by a slow download.
        let mut downloaded_tmp: Option<TempFileCleanupGuard> = None;
        loop {
            let need_download: Option<(PathBuf, bool)> = {
                let _mig_guard = self.migration_lock.read().await;
                let _stg_guard = self.write_staging_lock.lock().await;

                let settings = self.settings.read().await.clone();
                let strict_perms = is_path_inside(&settings.cache_dir, self.app_paths.root());
                ensure_cache_subdirs(&settings.cache_dir, strict_perms)?;
                let stg_dir = staging_subdir(&settings.cache_dir);

                let existing_dirty = self
                    .store
                    .get_dirty_staging_by_rel_path(spec.sync_root_id, &norm_rel)?;

                if let Some(existing) = existing_dirty {
                    // Another writer already materialized a staging file; drop any speculative
                    // download temp file.
                    drop(downloaded_tmp.take());
                    let stg_path = PathBuf::from(&existing.staging_path);
                    let actively_uploading = existing.dirty_state == DirtyStagingState::Uploading
                        || self.is_staging_path_uploading(&stg_path);

                    let dirty_row = if actively_uploading {
                        // Copy-on-write fork to a fresh `.stg` file so an in-flight
                        // `flush_dirty_file()` upload continues reading an immutable snapshot
                        // (zero torn reads, SHA-1 mismatches, or Windows sharing violations).
                        let new_stg =
                            stg_dir.join(format!("{}_{}.stg", spec.sync_root_id, Uuid::new_v4()));
                        let mut new_guard = TempFileCleanupGuard::new(new_stg.clone());
                        if truncate || !stg_path.exists() {
                            write_cache_file_atomic(&stg_dir, &new_stg, &[], strict_perms)?;
                        } else {
                            copy_file_atomic(&stg_dir, &stg_path, &new_stg, strict_perms)?;
                        }
                        let meta = fs::metadata(&new_stg)?;
                        let mtime_ns = metadata_mtime_ns(&meta).unwrap_or(0);
                        let mtime_rfc = format_mtime_ns_rfc3339(mtime_ns);
                        let row = self.store.upsert_dirty_staging_file(&NewDirtyStagingFile {
                            sync_root_id: existing.sync_root_id,
                            rel_path: existing.rel_path,
                            parent_box_id: existing.parent_box_id,
                            box_file_id: existing
                                .box_file_id
                                .or_else(|| Some(spec.box_file_id.clone())),
                            base_etag: existing.base_etag.or_else(|| spec.etag.clone()),
                            base_sha1: existing.base_sha1.or_else(|| spec.sha1.clone()),
                            content_modified_at: mtime_rfc,
                            staging_path: new_stg.to_string_lossy().into_owned(),
                            size: meta.len(),
                            local_mtime_ns: mtime_ns,
                            dirty_state: DirtyStagingState::PendingUpload,
                            rejection_reason: None,
                            last_error: None,
                        })?;
                        let _ = new_guard.take();
                        row
                    } else {
                        if !stg_path.exists() {
                            write_cache_file_atomic(&stg_dir, &stg_path, &[], strict_perms)?;
                        } else if truncate {
                            // Truncate in place so any co-open `WritableStagingHandle` keeps pointing
                            // at the same inode instead of an unlinked orphan.
                            let f = OpenOptions::new()
                                .write(true)
                                .truncate(true)
                                .open(&stg_path)?;
                            f.sync_data()?;
                        }
                        let meta = fs::metadata(&stg_path)?;
                        let mtime_ns = metadata_mtime_ns(&meta).unwrap_or(0);
                        let mtime_rfc = format_mtime_ns_rfc3339(mtime_ns);
                        self.store.update_dirty_staging_metadata(
                            existing.id,
                            meta.len(),
                            mtime_ns,
                            mtime_rfc.as_deref(),
                            DirtyStagingState::PendingUpload,
                        )?
                    };
                    self.bump_dirty_seq(spec.sync_root_id, &norm_rel);
                    let file = OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(&dirty_row.staging_path)?;
                    self.increment_writer(spec.sync_root_id, &norm_rel);
                    return Ok(WritableStagingHandle {
                        manager: Arc::clone(self),
                        dirty_id: dirty_row.id,
                        sync_root_id: spec.sync_root_id,
                        rel_path: norm_rel,
                        staging_path: PathBuf::from(&dirty_row.staging_path),
                        file: Mutex::new(file),
                        closed: false,
                    });
                }

                let stg_path =
                    stg_dir.join(format!("{}_{}.stg", spec.sync_root_id, Uuid::new_v4()));
                let mut stg_cleanup_guard = TempFileCleanupGuard::new(stg_path.clone());
                let mut materialized = false;
                if truncate || spec.size == 0 {
                    write_cache_file_atomic(&stg_dir, &stg_path, &[], strict_perms)?;
                    materialized = true;
                } else if let Some(mut dl_guard) = downloaded_tmp.take() {
                    if let Some(dl_path) = dl_guard.take() {
                        move_file_with_fallback(&dl_path, &stg_path, strict_perms)?;
                        materialized = true;
                    }
                } else {
                    if let Some(pin) = self
                        .store
                        .get_pinned_item_by_box_id(spec.sync_root_id, &spec.box_file_id)?
                    {
                        if pin.hydrated && pin.expected_etag == spec.etag {
                            if let Some(ref p_str) = pin.pinned_path {
                                let p_path = Path::new(p_str);
                                if p_path.is_file() {
                                    copy_file_atomic(&stg_dir, p_path, &stg_path, strict_perms)?;
                                    materialized = true;
                                }
                            }
                        }
                    }

                    if !materialized
                        && self
                            .try_materialize_from_cached_blocks(
                                spec,
                                &stg_dir,
                                &stg_path,
                                strict_perms,
                            )
                            .await?
                    {
                        materialized = true;
                    }
                }

                if materialized {
                    let meta = fs::metadata(&stg_path)?;
                    let mtime_ns = metadata_mtime_ns(&meta).unwrap_or(0);
                    let mtime_rfc = format_mtime_ns_rfc3339(mtime_ns);
                    let dirty_row = self.store.upsert_dirty_staging_file(&NewDirtyStagingFile {
                        sync_root_id: spec.sync_root_id,
                        rel_path: norm_rel.clone(),
                        parent_box_id: spec.parent_box_id.clone(),
                        box_file_id: Some(spec.box_file_id.clone()),
                        base_etag: spec.etag.clone(),
                        base_sha1: spec.sha1.clone(),
                        content_modified_at: mtime_rfc,
                        staging_path: stg_path.to_string_lossy().into_owned(),
                        size: meta.len(),
                        local_mtime_ns: mtime_ns,
                        dirty_state: DirtyStagingState::PendingUpload,
                        rejection_reason: None,
                        last_error: None,
                    })?;
                    let _ = stg_cleanup_guard.take();
                    self.bump_dirty_seq(spec.sync_root_id, &norm_rel);
                    let file = OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(&dirty_row.staging_path)?;
                    self.increment_writer(spec.sync_root_id, &norm_rel);
                    return Ok(WritableStagingHandle {
                        manager: Arc::clone(self),
                        dirty_id: dirty_row.id,
                        sync_root_id: spec.sync_root_id,
                        rel_path: norm_rel,
                        staging_path: PathBuf::from(&dirty_row.staging_path),
                        file: Mutex::new(file),
                        closed: false,
                    });
                }
                let _ = stg_cleanup_guard.take();

                Some((stg_dir, strict_perms))
            };

            let Some((dl_dir, dl_strict_perms)) = need_download else {
                unreachable!("materialized path always returns")
            };
            let dl_tmp = dl_dir.join(format!(".{}_{}.dl.stg", spec.sync_root_id, Uuid::new_v4()));
            let dl_guard = TempFileCleanupGuard::new(dl_tmp.clone());
            download_remote_to_local_verified(
                &self.client,
                &spec.box_file_id,
                &norm_rel,
                spec.size,
                spec.sha1.as_deref(),
                spec.etag.as_deref(),
                spec.content_modified_at.as_deref(),
                &dl_dir,
                &dl_tmp,
                dl_strict_perms,
            )
            .await?;
            downloaded_tmp = Some(dl_guard);
        }
    }

    /// Creates or opens a brand-new writable file inside an `OnlineOnly` folder (`O_CREAT`),
    /// locking it immediately in SQLite (`PendingUpload`) until uploaded to `parent_box_id`.
    pub async fn open_writable_new(
        self: &Arc<Self>,
        sync_root_id: i64,
        parent_box_id: &str,
        rel_path: &str,
        truncate: bool,
    ) -> Result<WritableStagingHandle, HydrationError> {
        let _mig_guard = self.migration_lock.read().await;
        let _stg_guard = self.write_staging_lock.lock().await;

        let settings = self.settings.read().await.clone();
        let strict_perms = is_path_inside(&settings.cache_dir, self.app_paths.root());
        ensure_cache_subdirs(&settings.cache_dir, strict_perms)?;

        let norm_rel = normalize_rel(rel_path);
        let stg_dir = staging_subdir(&settings.cache_dir);

        let dirty_row = if let Some(existing) = self
            .store
            .get_dirty_staging_by_rel_path(sync_root_id, &norm_rel)?
        {
            let stg_path = PathBuf::from(&existing.staging_path);
            let actively_uploading = existing.dirty_state == DirtyStagingState::Uploading
                || self.is_staging_path_uploading(&stg_path);

            if actively_uploading {
                let new_stg = stg_dir.join(format!("{sync_root_id}_{}.stg", Uuid::new_v4()));
                let mut new_guard = TempFileCleanupGuard::new(new_stg.clone());
                if truncate || !stg_path.exists() {
                    write_cache_file_atomic(&stg_dir, &new_stg, &[], strict_perms)?;
                } else {
                    copy_file_atomic(&stg_dir, &stg_path, &new_stg, strict_perms)?;
                }
                let meta = fs::metadata(&new_stg)?;
                let mtime_ns = metadata_mtime_ns(&meta).unwrap_or(0);
                let mtime_rfc = format_mtime_ns_rfc3339(mtime_ns);
                let row = self.store.upsert_dirty_staging_file(&NewDirtyStagingFile {
                    sync_root_id: existing.sync_root_id,
                    rel_path: existing.rel_path,
                    parent_box_id: existing.parent_box_id,
                    box_file_id: existing.box_file_id,
                    base_etag: existing.base_etag,
                    base_sha1: existing.base_sha1,
                    content_modified_at: mtime_rfc,
                    staging_path: new_stg.to_string_lossy().into_owned(),
                    size: meta.len(),
                    local_mtime_ns: mtime_ns,
                    dirty_state: DirtyStagingState::PendingUpload,
                    rejection_reason: None,
                    last_error: None,
                })?;
                let _ = new_guard.take();
                row
            } else {
                if !stg_path.exists() {
                    write_cache_file_atomic(&stg_dir, &stg_path, &[], strict_perms)?;
                } else if truncate {
                    let f = OpenOptions::new()
                        .write(true)
                        .truncate(true)
                        .open(&stg_path)?;
                    f.sync_data()?;
                }
                let meta = fs::metadata(&stg_path)?;
                let mtime_ns = metadata_mtime_ns(&meta).unwrap_or(0);
                let mtime_rfc = format_mtime_ns_rfc3339(mtime_ns);
                self.store.update_dirty_staging_metadata(
                    existing.id,
                    meta.len(),
                    mtime_ns,
                    mtime_rfc.as_deref(),
                    DirtyStagingState::PendingUpload,
                )?
            }
        } else {
            let stg_path = stg_dir.join(format!("{sync_root_id}_{}.stg", Uuid::new_v4()));
            let mut stg_cleanup_guard = TempFileCleanupGuard::new(stg_path.clone());
            write_cache_file_atomic(&stg_dir, &stg_path, &[], strict_perms)?;
            let meta = fs::metadata(&stg_path)?;
            let mtime_ns = metadata_mtime_ns(&meta).unwrap_or(0);
            let mtime_rfc = format_mtime_ns_rfc3339(mtime_ns);
            let row = self.store.upsert_dirty_staging_file(&NewDirtyStagingFile {
                sync_root_id,
                rel_path: norm_rel.clone(),
                parent_box_id: parent_box_id.to_string(),
                box_file_id: None,
                base_etag: None,
                base_sha1: None,
                content_modified_at: mtime_rfc,
                staging_path: stg_path.to_string_lossy().into_owned(),
                size: 0,
                local_mtime_ns: mtime_ns,
                dirty_state: DirtyStagingState::PendingUpload,
                rejection_reason: None,
                last_error: None,
            })?;
            let _ = stg_cleanup_guard.take();
            row
        };
        self.bump_dirty_seq(sync_root_id, &norm_rel);

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&dirty_row.staging_path)?;
        self.increment_writer(sync_root_id, &norm_rel);

        Ok(WritableStagingHandle {
            manager: Arc::clone(self),
            dirty_id: dirty_row.id,
            sync_root_id,
            rel_path: norm_rel,
            staging_path: PathBuf::from(&dirty_row.staging_path),
            file: Mutex::new(file),
            closed: false,
        })
    }

    /// Allocates and creates an empty `0600` local scratch file inside `<cache_dir>/scratch/`
    /// for `IgnoreFilter`-ignored editor temporary/lock files (`.swp`, `.~lock.*`, `.goutputstream-*`, `*~`),
    /// writing zero rows to SQLite and making zero Box API calls.
    pub async fn create_scratch_file(&self, sync_root_id: i64) -> Result<PathBuf, HydrationError> {
        let _mig_guard = self.migration_lock.read().await;
        let settings = self.settings.read().await.clone();
        let strict_perms = is_path_inside(&settings.cache_dir, self.app_paths.root());
        ensure_cache_subdirs(&settings.cache_dir, strict_perms)?;

        let scr_dir = scratch_subdir(&settings.cache_dir);
        let scr_path = scr_dir.join(format!("{sync_root_id}_{}.scr", Uuid::new_v4()));
        write_cache_file_atomic(&scr_dir, &scr_path, &[], strict_perms)?;
        Ok(scr_path)
    }

    /// Promotes a local-only editor scratch file (`scratch_path`) into `<cache_dir>/staging/` and
    /// locks it in SQLite (`PendingUpload`) at `dst_rel_path`. When `target_spec` is `Some`, binds
    /// the staged file to the existing `target_spec.box_file_id` (and `etag`/`sha1`) so editor
    /// `rename(tmp, existing_file)` atomic saves upload as an in-place Box file version rather
    /// than `DELETE` + new file `POST`.
    pub async fn adopt_scratch_into_dirty_staging(
        &self,
        sync_root_id: i64,
        parent_box_id: &str,
        dst_rel_path: &str,
        scratch_path: &Path,
        target_spec: Option<&RemoteFileSpec>,
    ) -> Result<DirtyStagingFile, HydrationError> {
        let _mig_guard = self.migration_lock.read().await;
        let _stg_guard = self.write_staging_lock.lock().await;

        let settings = self.settings.read().await.clone();
        let strict_perms = is_path_inside(&settings.cache_dir, self.app_paths.root());
        ensure_cache_subdirs(&settings.cache_dir, strict_perms)?;

        let norm_dst = normalize_rel(dst_rel_path);
        let stg_dir = staging_subdir(&settings.cache_dir);
        let prev_existing = self
            .store
            .get_dirty_staging_by_rel_path(sync_root_id, &norm_dst)?;

        let new_stg_path = stg_dir.join(format!("{sync_root_id}_{}.stg", Uuid::new_v4()));
        move_file_with_fallback(scratch_path, &new_stg_path, strict_perms)?;

        let meta = match fs::metadata(&new_stg_path) {
            Ok(m) => m,
            Err(err) => {
                let _ = move_file_with_fallback(&new_stg_path, scratch_path, strict_perms);
                return Err(HydrationError::Io(err));
            }
        };
        let mtime_ns = metadata_mtime_ns(&meta).unwrap_or(0);
        let mtime_rfc = format_mtime_ns_rfc3339(mtime_ns);
        let row = match self.store.upsert_dirty_staging_file(&NewDirtyStagingFile {
            sync_root_id,
            rel_path: norm_dst.clone(),
            parent_box_id: parent_box_id.to_string(),
            box_file_id: target_spec.map(|s| s.box_file_id.clone()),
            base_etag: target_spec.and_then(|s| s.etag.clone()),
            base_sha1: target_spec.and_then(|s| s.sha1.clone()),
            content_modified_at: mtime_rfc,
            staging_path: new_stg_path.to_string_lossy().into_owned(),
            size: meta.len(),
            local_mtime_ns: mtime_ns,
            dirty_state: DirtyStagingState::PendingUpload,
            rejection_reason: None,
            last_error: None,
        }) {
            Ok(row) => row,
            Err(err) => {
                // Roll back the moved scratch file so neither the scratch nor the previous dirty
                // staging file is lost on SQLite/ENOSPC failure.
                if move_file_with_fallback(&new_stg_path, scratch_path, strict_perms).is_err() {
                    let _ = fs::remove_file(&new_stg_path);
                }
                return Err(HydrationError::Db(err));
            }
        };

        // Remove the superseded staging file strictly AFTER SQLite commits, and NEVER while
        // `flush_dirty_file()` is actively uploading it.
        if let Some(prev) = prev_existing {
            let prev_path = Path::new(&prev.staging_path);
            if prev.dirty_state != DirtyStagingState::Uploading
                && !self.is_staging_path_uploading(prev_path)
                && prev_path != new_stg_path
                && prev_path.exists()
            {
                let _ = fs::remove_file(prev_path);
            }
        }
        self.bump_dirty_seq(sync_root_id, &norm_dst);
        Ok(row)
    }

    /// Atomically rebinds an existing `DirtyStagingFile` at `from_rel_path` onto `to_rel_path`
    /// (and optional `target_spec`), returning `(updated_dirty_row, superseded_src_box_file_id)`.
    /// Used when an application writes a non-ignored temp file and `rename()`s it onto an existing
    /// cloud file so `target_spec.box_file_id` is preserved as a version upload.
    pub async fn rebind_dirty_staging_target(
        &self,
        sync_root_id: i64,
        from_rel_path: &str,
        to_rel_path: &str,
        to_parent_box_id: &str,
        target_spec: Option<&RemoteFileSpec>,
    ) -> Result<(DirtyStagingFile, Option<String>), HydrationError> {
        let _mig_guard = self.migration_lock.read().await;
        let _stg_guard = self.write_staging_lock.lock().await;

        let norm_from = normalize_rel(from_rel_path);
        let norm_to = normalize_rel(to_rel_path);

        let src_dirty = self
            .store
            .get_dirty_staging_by_rel_path(sync_root_id, &norm_from)?
            .ok_or_else(|| {
                HydrationError::Db(DbError::NotFound(format!(
                    "dirty_staging_file root={sync_root_id} rel_path={norm_from}"
                )))
            })?;

        let (new_box_id, new_etag, new_sha1, superseded_remote_id) = match target_spec {
            Some(spec) => {
                let superseded = src_dirty
                    .box_file_id
                    .clone()
                    .filter(|id| id != &spec.box_file_id);
                (
                    Some(spec.box_file_id.clone()),
                    spec.etag.clone(),
                    spec.sha1.clone(),
                    superseded,
                )
            }
            None => (
                src_dirty.box_file_id.clone(),
                src_dirty.base_etag.clone(),
                src_dirty.base_sha1.clone(),
                None,
            ),
        };

        let (updated, superseded_stg_path) = self.store.rebind_dirty_staging_row(
            src_dirty.id,
            &norm_to,
            to_parent_box_id,
            new_box_id.as_deref(),
            new_etag.as_deref(),
            new_sha1.as_deref(),
            DirtyStagingState::PendingUpload,
        )?;

        if let Some(old_stg) = superseded_stg_path {
            let p = Path::new(&old_stg);
            if !self.is_staging_path_uploading(p)
                && !self
                    .store
                    .has_dirty_staging_with_path(&old_stg)
                    .unwrap_or(true)
                && p.exists()
            {
                let _ = fs::remove_file(p);
            }
        }
        if norm_from != norm_to {
            self.clear_dirty_seq_if_idle(sync_root_id, &norm_from);
        }
        self.bump_dirty_seq(sync_root_id, &norm_to);

        Ok((updated, superseded_remote_id))
    }

    /// Atomically rebinds all descendant `dirty_staging_files`, `rejected_uploads`, `pinned_items`,
    /// and `dirty_mutation_seq` entries when a folder is renamed or moved inside an `OnlineOnly`
    /// root, returning `(old_rel, new_rel)` pairs for every rebound dirty staging row.
    pub async fn rebind_dirty_staging_prefix(
        &self,
        sync_root_id: i64,
        old_prefix: &str,
        new_prefix: &str,
    ) -> Result<Vec<(String, String)>, HydrationError> {
        let _mig_guard = self.migration_lock.read().await;
        let _stg_guard = self.write_staging_lock.lock().await;

        let rebound =
            self.store
                .rebind_dirty_staging_prefix(sync_root_id, old_prefix, new_prefix)?;
        let _ = self
            .store
            .rebind_pinned_items_prefix(sync_root_id, old_prefix, new_prefix)?;

        if !rebound.is_empty() {
            let mut seq_map = self
                .dirty_mutation_seq
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (old_rel, new_rel) in &rebound {
                let seq = seq_map
                    .remove(&(sync_root_id, old_rel.clone()))
                    .unwrap_or_else(|| self.next_dirty_seq.fetch_add(1, Ordering::Relaxed));
                seq_map.insert((sync_root_id, new_rel.clone()), seq);
            }
        }

        Ok(rebound)
    }

    /// Safely discards a dirty staging row (e.g. on `FUSE_UNLINK` or rename into an ignored scratch
    /// path) under `migration_lock -> write_staging_lock`, deferring disk unlink whenever an
    /// in-flight `flush_dirty_file()` upload is still reading that `.stg` file.
    pub async fn discard_dirty_staging(
        &self,
        sync_root_id: i64,
        rel_path: &str,
        box_file_id: Option<&str>,
    ) -> Result<Option<DirtyStagingFile>, HydrationError> {
        let _mig_guard = self.migration_lock.read().await;
        let _stg_guard = self.write_staging_lock.lock().await;

        let norm_rel = normalize_rel(rel_path);
        let found = match self
            .store
            .get_dirty_staging_by_rel_path(sync_root_id, &norm_rel)?
        {
            Some(row) => Some(row),
            None => match box_file_id {
                Some(bid) => self.store.get_dirty_staging_by_box_id(sync_root_id, bid)?,
                None => None,
            },
        };

        let Some(dirty) = found else {
            let _ = self.store.delete_rejected_upload(sync_root_id, &norm_rel);
            self.clear_dirty_seq_if_idle(sync_root_id, &norm_rel);
            return Ok(None);
        };

        self.store.delete_dirty_staging_file(dirty.id)?;
        let _ = self
            .store
            .delete_rejected_upload(sync_root_id, &dirty.rel_path);
        let _ = self.store.delete_rejected_upload(sync_root_id, &norm_rel);

        let stg_path = Path::new(&dirty.staging_path);
        if dirty.dirty_state != DirtyStagingState::Uploading
            && !self.is_staging_path_uploading(stg_path)
            && !self
                .store
                .has_dirty_staging_with_path(&dirty.staging_path)
                .unwrap_or(true)
            && stg_path.exists()
        {
            let _ = fs::remove_file(stg_path);
        }
        self.clear_dirty_seq_if_idle(sync_root_id, &dirty.rel_path);
        self.clear_dirty_seq_if_idle(sync_root_id, &norm_rel);
        let _ = self.store.reclaim_space();
        Ok(Some(dirty))
    }

    pub fn writer_count_for_path(&self, sync_root_id: i64, rel_path: &str) -> usize {
        self.writer_count(sync_root_id, &normalize_rel(rel_path))
    }

    pub fn has_open_writers_for_root(&self, sync_root_id: i64) -> bool {
        let map = self.open_writers.lock().unwrap_or_else(|e| e.into_inner());
        map.iter()
            .any(|((rid, _), &cnt)| *rid == sync_root_id && cnt > 0)
    }

    pub fn has_open_writers_under_prefix(&self, sync_root_id: i64, rel_path_prefix: &str) -> bool {
        let norm_pfx = normalize_rel(rel_path_prefix);
        if norm_pfx.is_empty() {
            return self.has_open_writers_for_root(sync_root_id);
        }
        let map = self.open_writers.lock().unwrap_or_else(|e| e.into_inner());
        map.iter().any(|((rid, rel), &cnt)| {
            *rid == sync_root_id
                && cnt > 0
                && (rel == &norm_pfx
                    || rel
                        .strip_prefix(&norm_pfx)
                        .is_some_and(|rest| rest.starts_with('/')))
        })
    }

    /// Uploads a closed dirty staging file to Box (`< 20 MiB` multipart or `>= 20 MiB` `/plan`
    /// chunked delta upload), keeping the staged bytes strictly locked on disk across transient
    /// network failures and preserving a `<stem> (read-only local copy YYYY-MM-DD <host>).<ext>`
    /// file on `403 Forbidden` read-only shared folders.
    pub async fn flush_dirty_file(
        &self,
        sync_root_id: i64,
        rel_path: &str,
    ) -> Result<DirtyFlushOutcome, HydrationError> {
        let norm_rel = normalize_rel(rel_path);

        // Snapshot staging row, metadata, and mutation generation atomically under the same
        // `migration_lock -> write_staging_lock` lock order used by all staging writers.
        let (dirty, stg_path, disk_size, disk_mtime_ns, mtime_rfc, start_seq, _upload_guard) = {
            let _mig_guard = self.migration_lock.read().await;
            let _stg_guard = self.write_staging_lock.lock().await;
            if self.writer_count(sync_root_id, &norm_rel) > 0 {
                return Ok(DirtyFlushOutcome::SkippedOpenHandle);
            }

            let Some(dirty) = self
                .store
                .get_dirty_staging_by_rel_path(sync_root_id, &norm_rel)?
            else {
                return Err(HydrationError::Db(DbError::NotFound(format!(
                    "dirty_staging_file root={sync_root_id} rel_path={norm_rel}"
                ))));
            };

            let stg_path = PathBuf::from(&dirty.staging_path);
            if dirty.dirty_state == DirtyStagingState::Uploading
                || self.is_upload_active_for(
                    &stg_path,
                    dirty.sync_root_id,
                    &norm_rel,
                    dirty.box_file_id.as_deref(),
                )
            {
                return Ok(DirtyFlushOutcome::SkippedOpenHandle);
            }

            let meta = fs::metadata(&stg_path)?;
            let disk_size = meta.len();
            let disk_mtime_ns = metadata_mtime_ns(&meta).unwrap_or(dirty.local_mtime_ns);
            let mtime_rfc = format_mtime_ns_rfc3339(disk_mtime_ns);
            let start_seq = self.dirty_seq(sync_root_id, &norm_rel);

            self.store.update_dirty_staging_state(
                dirty.id,
                DirtyStagingState::Uploading,
                None,
                None,
            )?;
            let upload_guard = self.begin_staging_upload(
                stg_path.clone(),
                dirty.sync_root_id,
                norm_rel.clone(),
                dirty.box_file_id.clone(),
            );
            (
                dirty,
                stg_path,
                disk_size,
                disk_mtime_ns,
                mtime_rfc,
                start_seq,
                upload_guard,
            )
        };

        let upload_res = upload_file_smart(
            &self.client,
            &self.store,
            &UploadRequest {
                sync_root_id: dirty.sync_root_id,
                rel_path: &dirty.rel_path,
                parent_folder_id: &dirty.parent_box_id,
                existing_file_id: dirty.box_file_id.as_deref(),
                if_match_etag: dirty.base_etag.as_deref(),
                local_path: &stg_path,
                content_modified_at: mtime_rfc.as_deref(),
            },
            &self.config.transfer_config,
        )
        .await;

        match upload_res {
            Ok(up) => {
                let _ = self
                    .store
                    .delete_rejected_upload(dirty.sync_root_id, &dirty.rel_path);
                self.invalidate_file_blocks_except_etag(&up.entry.id, up.entry.etag.as_deref());

                // Finalize strictly under `migration_lock -> write_staging_lock` so concurrent
                // opens, writes, renames, folder renames, or atomic-save replacements can NEVER
                // have their live staging file unlinked or SQLite dirty row deleted out from under them.
                let _mig_guard = self.migration_lock.read().await;
                let _stg_guard = self.write_staging_lock.lock().await;

                let current_by_rel = self
                    .store
                    .get_dirty_staging_by_rel_path(dirty.sync_root_id, &norm_rel)?;
                let current_by_id = self.store.get_dirty_staging_by_id(dirty.id)?;

                match current_by_rel {
                    Some(cur) if cur.id == dirty.id && cur.staging_path == dirty.staging_path => {
                        let cur_writers = self.writer_count(dirty.sync_root_id, &norm_rel);
                        let cur_seq = self.dirty_seq(dirty.sync_root_id, &norm_rel);
                        let cur_meta = fs::metadata(&stg_path).ok();
                        let mutated_during_upload = cur_writers > 0
                            || cur_seq != start_seq
                            || cur_meta.as_ref().is_none_or(|m| {
                                m.len() != disk_size
                                    || metadata_mtime_ns(m).unwrap_or(disk_mtime_ns)
                                        != disk_mtime_ns
                            });

                        if mutated_during_upload {
                            let new_size = cur_meta.as_ref().map(|m| m.len()).unwrap_or(disk_size);
                            let new_mtime = cur_meta
                                .as_ref()
                                .and_then(metadata_mtime_ns)
                                .unwrap_or(disk_mtime_ns);
                            self.store.upsert_dirty_staging_file(&NewDirtyStagingFile {
                                sync_root_id: dirty.sync_root_id,
                                rel_path: dirty.rel_path,
                                parent_box_id: dirty.parent_box_id,
                                box_file_id: Some(up.entry.id.clone()),
                                base_etag: up.entry.etag.clone(),
                                base_sha1: Some(up.file_sha1_hex.clone()),
                                content_modified_at: format_mtime_ns_rfc3339(new_mtime),
                                staging_path: dirty.staging_path,
                                size: new_size,
                                local_mtime_ns: new_mtime,
                                dirty_state: DirtyStagingState::PendingUpload,
                                rejection_reason: None,
                                last_error: None,
                            })?;
                        } else {
                            let settings = self.settings.read().await.clone();
                            let strict_perms =
                                is_path_inside(&settings.cache_dir, self.app_paths.root());

                            self.store.delete_dirty_staging_file(dirty.id)?;
                            if self
                                .store
                                .get_pinned_item_by_box_id(dirty.sync_root_id, &up.entry.id)?
                                .is_some()
                            {
                                let pin_path = pinned_subdir(&settings.cache_dir).join(format!(
                                    "{}_{}.pin",
                                    dirty.sync_root_id,
                                    sanitize_id(&up.entry.id)
                                ));
                                let _ = move_file_with_fallback(&stg_path, &pin_path, strict_perms);
                                let _ = self.store.update_pinned_item_hydration(
                                    dirty.sync_root_id,
                                    &up.entry.id,
                                    Some(&pin_path.to_string_lossy()),
                                    Some(disk_size),
                                    Some(&up.file_sha1_hex),
                                    up.entry.etag.as_deref(),
                                    pin_path.is_file(),
                                );
                            } else {
                                self.remove_staging_path_if_unreferenced(&dirty.staging_path);
                            }

                            self.clear_dirty_seq_if_idle(dirty.sync_root_id, &norm_rel);
                            let _ = self.store.reclaim_space();
                        }
                    }
                    Some(cur) => {
                        // An atomic save (`adopt_scratch_into_dirty_staging`), copy-on-write edit
                        // fork, or rename replaced the staging file at `norm_rel` while our upload
                        // was in flight. Preserve the newer staging file, update its Box target
                        // metadata so the next upload cleanly versions on top of `up.entry`, and
                        // only unlink our old `stg_path` if no SQLite row references it!
                        let cur_path = Path::new(&cur.staging_path);
                        let cur_meta = fs::metadata(cur_path).ok();
                        let new_size = cur_meta
                            .as_ref()
                            .map(|m| m.len())
                            .unwrap_or(cur.size.max(0) as u64);
                        let new_mtime = cur_meta
                            .as_ref()
                            .and_then(metadata_mtime_ns)
                            .unwrap_or(cur.local_mtime_ns);
                        self.store.upsert_dirty_staging_file(&NewDirtyStagingFile {
                            sync_root_id: cur.sync_root_id,
                            rel_path: cur.rel_path,
                            parent_box_id: cur.parent_box_id,
                            box_file_id: Some(up.entry.id.clone()),
                            base_etag: up.entry.etag.clone(),
                            base_sha1: Some(up.file_sha1_hex.clone()),
                            content_modified_at: format_mtime_ns_rfc3339(new_mtime),
                            staging_path: cur.staging_path,
                            size: new_size,
                            local_mtime_ns: new_mtime,
                            dirty_state: DirtyStagingState::PendingUpload,
                            rejection_reason: None,
                            last_error: None,
                        })?;
                        self.remove_staging_path_if_unreferenced(&dirty.staging_path);
                    }
                    None => {
                        if let Some(rebound) = current_by_id {
                            // Row `dirty.id` was rebound to another `rel_path` (file rename or
                            // enclosing folder rename) while our upload was in flight.
                            let same_box_destination = rebound.parent_box_id == dirty.parent_box_id
                                && rel_leaf_name(&rebound.rel_path)
                                    == rel_leaf_name(&dirty.rel_path);
                            if same_box_destination {
                                // Enclosing folder rename: Box kept the exact same `parent_box_id`
                                // and filename, so `up.entry` landed at the right remote path!
                                let _ = self.store.delete_rejected_upload(
                                    rebound.sync_root_id,
                                    &rebound.rel_path,
                                );
                                if rebound.staging_path == dirty.staging_path {
                                    let cur_writers =
                                        self.writer_count(rebound.sync_root_id, &rebound.rel_path);
                                    let cur_meta = fs::metadata(&stg_path).ok();
                                    let mutated = cur_writers > 0
                                        || rebound.dirty_state != DirtyStagingState::Uploading
                                        || cur_meta.as_ref().is_none_or(|m| {
                                            m.len() != disk_size
                                                || metadata_mtime_ns(m).unwrap_or(disk_mtime_ns)
                                                    != disk_mtime_ns
                                        });
                                    if mutated {
                                        let new_size =
                                            cur_meta.as_ref().map(|m| m.len()).unwrap_or(disk_size);
                                        let new_mtime = cur_meta
                                            .as_ref()
                                            .and_then(metadata_mtime_ns)
                                            .unwrap_or(disk_mtime_ns);
                                        self.store.upsert_dirty_staging_file(
                                            &NewDirtyStagingFile {
                                                sync_root_id: rebound.sync_root_id,
                                                rel_path: rebound.rel_path,
                                                parent_box_id: rebound.parent_box_id,
                                                box_file_id: Some(up.entry.id.clone()),
                                                base_etag: up.entry.etag.clone(),
                                                base_sha1: Some(up.file_sha1_hex.clone()),
                                                content_modified_at: format_mtime_ns_rfc3339(
                                                    new_mtime,
                                                ),
                                                staging_path: rebound.staging_path,
                                                size: new_size,
                                                local_mtime_ns: new_mtime,
                                                dirty_state: DirtyStagingState::PendingUpload,
                                                rejection_reason: None,
                                                last_error: None,
                                            },
                                        )?;
                                    } else {
                                        let settings = self.settings.read().await.clone();
                                        let strict_perms = is_path_inside(
                                            &settings.cache_dir,
                                            self.app_paths.root(),
                                        );
                                        self.store.delete_dirty_staging_file(rebound.id)?;
                                        if self
                                            .store
                                            .get_pinned_item_by_box_id(
                                                rebound.sync_root_id,
                                                &up.entry.id,
                                            )?
                                            .is_some()
                                        {
                                            let pin_path =
                                                pinned_subdir(&settings.cache_dir).join(format!(
                                                    "{}_{}.pin",
                                                    rebound.sync_root_id,
                                                    sanitize_id(&up.entry.id)
                                                ));
                                            let _ = move_file_with_fallback(
                                                &stg_path,
                                                &pin_path,
                                                strict_perms,
                                            );
                                            let _ = self.store.update_pinned_item_hydration(
                                                rebound.sync_root_id,
                                                &up.entry.id,
                                                Some(&pin_path.to_string_lossy()),
                                                Some(disk_size),
                                                Some(&up.file_sha1_hex),
                                                up.entry.etag.as_deref(),
                                                pin_path.is_file(),
                                            );
                                        } else {
                                            self.remove_staging_path_if_unreferenced(
                                                &dirty.staging_path,
                                            );
                                        }
                                        self.clear_dirty_seq_if_idle(
                                            rebound.sync_root_id,
                                            &rebound.rel_path,
                                        );
                                        let _ = self.store.reclaim_space();
                                    }
                                } else {
                                    // Rebound row already forked to a newer `.stg` file; update its
                                    // Box target metadata and drop only our superseded `stg_path`.
                                    let cur_path = Path::new(&rebound.staging_path);
                                    let cur_meta = fs::metadata(cur_path).ok();
                                    let new_size = cur_meta
                                        .as_ref()
                                        .map(|m| m.len())
                                        .unwrap_or(rebound.size.max(0) as u64);
                                    let new_mtime = cur_meta
                                        .as_ref()
                                        .and_then(metadata_mtime_ns)
                                        .unwrap_or(rebound.local_mtime_ns);
                                    self.store.upsert_dirty_staging_file(&NewDirtyStagingFile {
                                        sync_root_id: rebound.sync_root_id,
                                        rel_path: rebound.rel_path,
                                        parent_box_id: rebound.parent_box_id,
                                        box_file_id: Some(up.entry.id.clone()),
                                        base_etag: up.entry.etag.clone(),
                                        base_sha1: Some(up.file_sha1_hex.clone()),
                                        content_modified_at: format_mtime_ns_rfc3339(new_mtime),
                                        staging_path: rebound.staging_path,
                                        size: new_size,
                                        local_mtime_ns: new_mtime,
                                        dirty_state: DirtyStagingState::PendingUpload,
                                        rejection_reason: None,
                                        last_error: None,
                                    })?;
                                    self.remove_staging_path_if_unreferenced(&dirty.staging_path);
                                }
                            } else {
                                // File was renamed/moved to a different filename or folder while
                                // uploading: NEVER unlink `stg_path` if `rebound` still owns it!
                                if rebound.box_file_id.as_deref() == Some(up.entry.id.as_str()) {
                                    let cur_path = Path::new(&rebound.staging_path);
                                    let cur_meta = fs::metadata(cur_path).ok();
                                    let new_size = cur_meta
                                        .as_ref()
                                        .map(|m| m.len())
                                        .unwrap_or(rebound.size.max(0) as u64);
                                    let new_mtime = cur_meta
                                        .as_ref()
                                        .and_then(metadata_mtime_ns)
                                        .unwrap_or(rebound.local_mtime_ns);
                                    self.store.upsert_dirty_staging_file(&NewDirtyStagingFile {
                                        sync_root_id: rebound.sync_root_id,
                                        rel_path: rebound.rel_path,
                                        parent_box_id: rebound.parent_box_id,
                                        box_file_id: Some(up.entry.id.clone()),
                                        base_etag: up.entry.etag.clone(),
                                        base_sha1: Some(up.file_sha1_hex.clone()),
                                        content_modified_at: format_mtime_ns_rfc3339(new_mtime),
                                        staging_path: rebound.staging_path,
                                        size: new_size,
                                        local_mtime_ns: new_mtime,
                                        dirty_state: DirtyStagingState::PendingUpload,
                                        rejection_reason: None,
                                        last_error: None,
                                    })?;
                                }
                                self.remove_staging_path_if_unreferenced(&dirty.staging_path);
                            }
                        } else {
                            // Row was deleted/unlinked while uploading.
                            self.remove_staging_path_if_unreferenced(&dirty.staging_path);
                        }
                        self.clear_dirty_seq_if_idle(dirty.sync_root_id, &norm_rel);
                    }
                }

                Ok(DirtyFlushOutcome::Uploaded {
                    entry: up.entry,
                    used_chunked: up.used_chunked,
                    parts_reused: up.parts_reused,
                    parts_uploaded: up.parts_uploaded,
                })
            }
            Err(TransferError::Api(BoxApiError::Forbidden { message, .. })) => {
                self.handle_forbidden_dirty_upload(
                    dirty,
                    disk_size,
                    disk_mtime_ns,
                    start_seq,
                    &message,
                )
                .await
            }
            Err(TransferError::Api(BoxApiError::FileSizeLimitExceeded {
                status, message, ..
            })) => {
                let warn_msg = format!(
                    "Cannot upload '{}': exceeds Box account file size limit (HTTP {status}: {message}). Local staged edits remain locked against eviction.",
                    dirty.rel_path
                );
                self.record_dirty_rejection_checked(
                    &dirty,
                    disk_size,
                    disk_mtime_ns,
                    start_seq,
                    UploadRejectionReason::FileSizeLimitExceeded,
                    &warn_msg,
                )
                .await?;
                Ok(DirtyFlushOutcome::Rejected {
                    reason: UploadRejectionReason::FileSizeLimitExceeded,
                    message: warn_msg,
                })
            }
            Err(TransferError::Api(BoxApiError::StorageQuotaExceeded {
                status, message, ..
            })) => {
                let warn_msg = format!(
                    "Cannot upload '{}': Box storage quota is full (HTTP {status}: {message}). Local staged edits remain locked against eviction.",
                    dirty.rel_path
                );
                self.record_dirty_rejection_checked(
                    &dirty,
                    disk_size,
                    disk_mtime_ns,
                    start_seq,
                    UploadRejectionReason::StorageQuotaExceeded,
                    &warn_msg,
                )
                .await?;
                Ok(DirtyFlushOutcome::Rejected {
                    reason: UploadRejectionReason::StorageQuotaExceeded,
                    message: warn_msg,
                })
            }
            Err(TransferError::Api(ref api_err @ BoxApiError::Conflict { ref message, .. }))
                if api_err.is_item_name_in_use() =>
            {
                let warn_msg = format!(
                    "Cannot upload '{}': name conflict on Box (HTTP 409: {message}). Local staged edits remain locked against eviction.",
                    dirty.rel_path
                );
                self.record_dirty_rejection_checked(
                    &dirty,
                    disk_size,
                    disk_mtime_ns,
                    start_seq,
                    UploadRejectionReason::NameConflict,
                    &warn_msg,
                )
                .await?;
                Ok(DirtyFlushOutcome::Rejected {
                    reason: UploadRejectionReason::NameConflict,
                    message: warn_msg,
                })
            }
            Err(TransferError::Api(BoxApiError::Api {
                status: 400,
                code: Some(ref code),
                ref message,
                ..
            })) if matches!(code.as_str(), "item_name_too_long" | "item_name_invalid") => {
                let warn_msg = format!(
                    "Cannot upload '{}': Box rejected the file name (HTTP 400 {code}: {message}). Local staged edits remain locked against eviction until renamed.",
                    dirty.rel_path
                );
                self.record_dirty_rejection_checked(
                    &dirty,
                    disk_size,
                    disk_mtime_ns,
                    start_seq,
                    UploadRejectionReason::NameConflict,
                    &warn_msg,
                )
                .await?;
                Ok(DirtyFlushOutcome::Rejected {
                    reason: UploadRejectionReason::NameConflict,
                    message: warn_msg,
                })
            }
            Err(TransferError::Api(BoxApiError::PreconditionFailed { message, .. })) => {
                self.handle_precondition_conflict_dirty_upload(
                    dirty,
                    &stg_path,
                    disk_size,
                    disk_mtime_ns,
                    start_seq,
                    mtime_rfc.as_deref(),
                    &message,
                )
                .await
            }
            Err(err) => {
                let err_str = err.to_string();
                self.finalize_transient_dirty_error(&dirty, &norm_rel, &err_str)
                    .await;
                Err(HydrationError::Transfer(err))
            }
        }
    }

    /// Attempts to upload all closed `PendingUpload` dirty staging files across all roots.
    /// Already-`Rejected` or `Conflict` rows are skipped (remaining locked on disk) until modified again.
    pub async fn flush_all_dirty_files(
        &self,
    ) -> Result<Vec<(String, Result<DirtyFlushOutcome, HydrationError>)>, HydrationError> {
        let (results, _) = self.flush_all_dirty_files_with_hooks(None, None).await?;
        Ok(results)
    }

    /// Waits for any currently in-flight background dirty-staging upload tasks to finish
    /// (returning `false` if cancelled while waiting).
    pub async fn wait_for_active_uploads(&self, cancel: Option<&CancelSignal>) -> bool {
        while self.has_active_uploads() {
            if cancel.is_some_and(CancelSignal::is_cancelled) {
                return false;
            }
            let notified = self.upload_done_notify.notified();
            if !self.has_active_uploads() {
                break;
            }
            let _ = tokio::time::timeout(Duration::from_millis(100), notified).await;
        }
        true
    }

    /// Cooperative cancellable variant of `flush_all_dirty_files` used by the daemon operation
    /// coordinator so interactive user commands or shutdown can preempt multi-file FUSE uploads
    /// between files without losing progress. Returns `(completed_results, was_preempted)`.
    pub async fn flush_all_dirty_files_with_hooks(
        &self,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<
        (
            Vec<(String, Result<DirtyFlushOutcome, HydrationError>)>,
            bool,
        ),
        HydrationError,
    > {
        if !self.wait_for_active_uploads(cancel).await {
            return Ok((Vec::new(), true));
        }

        let rows: Vec<DirtyStagingFile> = self
            .store
            .list_all_dirty_staging_files()?
            .into_iter()
            .filter(|r| {
                r.dirty_state == DirtyStagingState::PendingUpload
                    && self.writer_count(r.sync_root_id, &r.rel_path) == 0
            })
            .collect();
        let total = rows.len();
        let mut results = Vec::new();
        for (idx, row) in rows.into_iter().enumerate() {
            if cancel.is_some_and(CancelSignal::is_cancelled) {
                return Ok((results, true));
            }
            if !self
                .client
                .wait_for_rate_limit_cooldown_cancellable(cancel)
                .await
            {
                return Ok((results, true));
            }
            if let Some(cb) = progress {
                cb(SyncProgressUpdate {
                    detail: format!(
                        "Uploading Online-Only edit ({}/{total}): {}",
                        idx + 1,
                        row.rel_path
                    ),
                    completed: Some(idx + 1),
                    total: Some(total),
                });
            }
            let key = format!("{}:{}", row.sync_root_id, row.rel_path);
            let res = self.flush_dirty_file(row.sync_root_id, &row.rel_path).await;
            results.push((key, res));
        }
        Ok((results, false))
    }

    async fn finalize_transient_dirty_error(
        &self,
        dirty: &DirtyStagingFile,
        norm_rel: &str,
        err_str: &str,
    ) {
        let _mig_guard = self.migration_lock.read().await;
        let _stg_guard = self.write_staging_lock.lock().await;
        match self.store.get_dirty_staging_by_id(dirty.id) {
            Ok(Some(cur)) if cur.staging_path == dirty.staging_path => {
                // Row still owns `stg_path` (at either the original path or a rebound path after
                // rename/folder-rename): NEVER unlink `stg_path`; reset to `PendingUpload` if
                // still marked `Uploading`.
                if cur.dirty_state == DirtyStagingState::Uploading || cur.rel_path == norm_rel {
                    let _ = self.store.update_dirty_staging_state(
                        cur.id,
                        DirtyStagingState::PendingUpload,
                        None,
                        Some(err_str),
                    );
                }
                if cur.rel_path != norm_rel {
                    self.clear_dirty_seq_if_idle(dirty.sync_root_id, norm_rel);
                }
            }
            Ok(_) => {
                // Row was superseded with a newer staging file or deleted while uploading; remove
                // only our old file if no SQLite row references it.
                self.remove_staging_path_if_unreferenced(&dirty.staging_path);
                if self
                    .store
                    .get_dirty_staging_by_rel_path(dirty.sync_root_id, norm_rel)
                    .ok()
                    .flatten()
                    .is_none()
                {
                    self.clear_dirty_seq_if_idle(dirty.sync_root_id, norm_rel);
                }
            }
            Err(_) => {
                let _ = self.store.update_dirty_staging_state(
                    dirty.id,
                    DirtyStagingState::PendingUpload,
                    None,
                    Some(err_str),
                );
            }
        }
    }

    fn dirty_row_unchanged_under_lock(
        &self,
        dirty: &DirtyStagingFile,
        cur: &DirtyStagingFile,
        disk_size: u64,
        disk_mtime_ns: i64,
        start_seq: u64,
    ) -> bool {
        if cur.id != dirty.id || cur.staging_path != dirty.staging_path {
            return false;
        }
        if cur.rel_path != dirty.rel_path {
            return false;
        }
        let cur_writers = self.writer_count(dirty.sync_root_id, &dirty.rel_path);
        let cur_seq = self.dirty_seq(dirty.sync_root_id, &dirty.rel_path);
        let cur_meta = fs::metadata(&dirty.staging_path).ok();
        cur_writers == 0
            && cur_seq == start_seq
            && cur_meta.as_ref().is_some_and(|m| {
                m.len() == disk_size
                    && metadata_mtime_ns(m).unwrap_or(disk_mtime_ns) == disk_mtime_ns
            })
    }

    async fn handle_forbidden_dirty_upload(
        &self,
        dirty: DirtyStagingFile,
        disk_size: u64,
        disk_mtime_ns: i64,
        start_seq: u64,
        message: &str,
    ) -> Result<DirtyFlushOutcome, HydrationError> {
        if let Some(ref box_id) = dirty.box_file_id {
            // Confirm Box is reachable before detaching the dirty override from the cloud file.
            let remote_entry = match self.client.get_file_info(box_id).await {
                Ok(entry) => Some(entry),
                Err(BoxApiError::NotFound(_)) => None,
                Err(err) => {
                    let err_str = err.to_string();
                    self.finalize_transient_dirty_error(&dirty, &dirty.rel_path, &err_str)
                        .await;
                    return Err(HydrationError::Api(err));
                }
            };

            let _mig_guard = self.migration_lock.read().await;
            let _stg_guard = self.write_staging_lock.lock().await;

            let still_current = self
                .store
                .get_dirty_staging_by_rel_path(dirty.sync_root_id, &dirty.rel_path)?
                .is_some_and(|cur| {
                    self.dirty_row_unchanged_under_lock(
                        &dirty,
                        &cur,
                        disk_size,
                        disk_mtime_ns,
                        start_seq,
                    )
                });
            if !still_current {
                // Concurrent edit, atomic save, or rename superseded this upload — preserve the
                // newer staging row untouched and drop only our superseded snapshot if unreferenced.
                if let Ok(Some(cur)) = self.store.get_dirty_staging_by_id(dirty.id) {
                    if cur.staging_path == dirty.staging_path
                        && cur.dirty_state == DirtyStagingState::Uploading
                    {
                        let _ = self.store.update_dirty_staging_state(
                            cur.id,
                            DirtyStagingState::PendingUpload,
                            None,
                            None,
                        );
                    }
                }
                self.remove_staging_path_if_unreferenced(&dirty.staging_path);
                return Ok(DirtyFlushOutcome::SkippedOpenHandle);
            }

            let readonly_rel =
                self.unique_hydration_readonly_rel_path(dirty.sync_root_id, &dirty.rel_path)?;
            let warn_msg = format!(
                "Box file '{}' is read-only (HTTP 403: {message}); preserved local edits as '{readonly_rel}' and restored Box's authoritative version",
                dirty.rel_path
            );

            let relocated = self.store.relocate_dirty_staging_as_local_copy(
                dirty.id,
                &readonly_rel,
                DirtyStagingState::Rejected,
                Some(UploadRejectionReason::Forbidden),
                Some(&warn_msg),
            )?;
            self.store.upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: dirty.sync_root_id,
                rel_path: readonly_rel.clone(),
                item_type: ItemType::File,
                size: disk_size,
                mtime_ns: disk_mtime_ns,
                reason: UploadRejectionReason::Forbidden,
                message: warn_msg.clone(),
            })?;
            let _ = self
                .store
                .delete_rejected_upload(dirty.sync_root_id, &dirty.rel_path);
            self.invalidate_file_blocks_except_etag(box_id, None);
            self.clear_dirty_seq_if_idle(dirty.sync_root_id, &dirty.rel_path);

            let _ = self.store.log_activity(&NewActivityEntry {
                level: ActivityLevel::Warn,
                category: "read_only_preserved".to_string(),
                sync_root_id: Some(dirty.sync_root_id),
                box_id: Some(box_id.clone()),
                rel_path: Some(dirty.rel_path),
                message: warn_msg,
                details_json: None,
            });

            Ok(DirtyFlushOutcome::ReadOnlyPreserved {
                preserved_rel_path: readonly_rel,
                preserved_staging_path: PathBuf::from(&relocated.staging_path),
                remote_entry,
            })
        } else {
            let warn_msg = format!(
                "Cannot create '{}' inside read-only Box folder (HTTP 403: {message}); preserved local file in staging.",
                dirty.rel_path
            );
            let applied = self
                .record_dirty_rejection_checked(
                    &dirty,
                    disk_size,
                    disk_mtime_ns,
                    start_seq,
                    UploadRejectionReason::Forbidden,
                    &warn_msg,
                )
                .await?;
            if !applied {
                return Ok(DirtyFlushOutcome::SkippedOpenHandle);
            }
            Ok(DirtyFlushOutcome::ReadOnlyPreserved {
                preserved_rel_path: dirty.rel_path,
                preserved_staging_path: PathBuf::from(&dirty.staging_path),
                remote_entry: None,
            })
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_precondition_conflict_dirty_upload(
        &self,
        dirty: DirtyStagingFile,
        stg_path: &Path,
        disk_size: u64,
        disk_mtime_ns: i64,
        start_seq: u64,
        mtime_rfc: Option<&str>,
        message: &str,
    ) -> Result<DirtyFlushOutcome, HydrationError> {
        if disk_size >= self.config.large_conflict_threshold_bytes {
            let warn_msg = format!(
                "Remote Box version changed while '{}' ({} bytes) was edited locally ({message}); paused as large conflict with local staging locked.",
                dirty.rel_path, disk_size
            );
            let _mig_guard = self.migration_lock.read().await;
            let _stg_guard = self.write_staging_lock.lock().await;
            let still_current = self
                .store
                .get_dirty_staging_by_rel_path(dirty.sync_root_id, &dirty.rel_path)?
                .is_some_and(|cur| {
                    self.dirty_row_unchanged_under_lock(
                        &dirty,
                        &cur,
                        disk_size,
                        disk_mtime_ns,
                        start_seq,
                    )
                });
            if still_current {
                self.store.update_dirty_staging_state(
                    dirty.id,
                    DirtyStagingState::Conflict,
                    None,
                    Some(&warn_msg),
                )?;
            } else {
                if let Ok(Some(cur)) = self.store.get_dirty_staging_by_id(dirty.id) {
                    if cur.staging_path == dirty.staging_path
                        && cur.dirty_state == DirtyStagingState::Uploading
                    {
                        let _ = self.store.update_dirty_staging_state(
                            cur.id,
                            DirtyStagingState::PendingUpload,
                            None,
                            None,
                        );
                    }
                }
                self.remove_staging_path_if_unreferenced(&dirty.staging_path);
            }
            return Ok(DirtyFlushOutcome::Conflict {
                conflicted_copy_entry: None,
                message: warn_msg,
            });
        }

        // Verify under `migration_lock -> write_staging_lock` that this dirty snapshot is still
        // current before creating any conflict copy on Box (never upload ghost conflict copies for
        // already-superseded, renamed, or unlinked edits).
        {
            let _mig_guard = self.migration_lock.read().await;
            let _stg_guard = self.write_staging_lock.lock().await;
            let still_current = self
                .store
                .get_dirty_staging_by_rel_path(dirty.sync_root_id, &dirty.rel_path)?
                .is_some_and(|cur| {
                    self.dirty_row_unchanged_under_lock(
                        &dirty,
                        &cur,
                        disk_size,
                        disk_mtime_ns,
                        start_seq,
                    )
                });
            if !still_current {
                if let Ok(Some(cur)) = self.store.get_dirty_staging_by_id(dirty.id) {
                    if cur.staging_path == dirty.staging_path
                        && cur.dirty_state == DirtyStagingState::Uploading
                    {
                        let _ = self.store.update_dirty_staging_state(
                            cur.id,
                            DirtyStagingState::PendingUpload,
                            None,
                            None,
                        );
                    }
                }
                self.remove_staging_path_if_unreferenced(&dirty.staging_path);
                return Ok(DirtyFlushOutcome::Conflict {
                    conflicted_copy_entry: None,
                    message: format!(
                        "Superseded local version of '{}' conflicted with remote Box change ({message}); skipped stale conflict copy while preserving newer local edits.",
                        dirty.rel_path
                    ),
                });
            }
        }

        let base_conflict_rel =
            self.unique_hydration_conflict_rel_path(dirty.sync_root_id, &dirty.rel_path)?;
        let mut conflict_rel = base_conflict_rel.clone();
        let mut last_up_res = Err(TransferError::Io(io::Error::other(
            "conflict upload not attempted",
        )));
        for collision_attempt in 1usize..=8 {
            if collision_attempt > 1 {
                conflict_rel = append_collision_index(&base_conflict_rel, collision_attempt);
            }
            let attempt_res = upload_file_smart(
                &self.client,
                &self.store,
                &UploadRequest {
                    sync_root_id: dirty.sync_root_id,
                    rel_path: &conflict_rel,
                    parent_folder_id: &dirty.parent_box_id,
                    existing_file_id: None,
                    if_match_etag: None,
                    local_path: stg_path,
                    content_modified_at: mtime_rfc,
                },
                &self.config.transfer_config,
            )
            .await;
            match attempt_res {
                Err(TransferError::Api(BoxApiError::Conflict { .. })) if collision_attempt < 8 => {
                    continue;
                }
                other => {
                    last_up_res = other;
                    break;
                }
            }
        }
        match last_up_res {
            Ok(conf_up) => {
                if let Some(ref bid) = dirty.box_file_id {
                    self.invalidate_file_blocks_except_etag(bid, None);
                }
                {
                    let _mig_guard = self.migration_lock.read().await;
                    let _stg_guard = self.write_staging_lock.lock().await;
                    let cur_opt = self
                        .store
                        .get_dirty_staging_by_rel_path(dirty.sync_root_id, &dirty.rel_path)?;
                    match cur_opt {
                        Some(cur)
                            if self.dirty_row_unchanged_under_lock(
                                &dirty,
                                &cur,
                                disk_size,
                                disk_mtime_ns,
                                start_seq,
                            ) =>
                        {
                            self.store.delete_dirty_staging_file(dirty.id)?;
                            self.remove_staging_path_if_unreferenced(&dirty.staging_path);
                            self.clear_dirty_seq_if_idle(dirty.sync_root_id, &dirty.rel_path);
                            let _ = self.store.reclaim_space();
                        }
                        Some(cur)
                            if cur.id == dirty.id && cur.staging_path == dirty.staging_path =>
                        {
                            // User made newer in-place edits while the conflict copy was uploading!
                            // Keep the staging file locked as `PendingUpload` so newer edits are never lost.
                            let _ = self.store.update_dirty_staging_state(
                                dirty.id,
                                DirtyStagingState::PendingUpload,
                                None,
                                None,
                            );
                        }
                        Some(_) => {
                            // Superseded by a newer atomic save or COW fork; drop only our old
                            // snapshot if no SQLite row references it.
                            self.remove_staging_path_if_unreferenced(&dirty.staging_path);
                        }
                        None => {
                            // Rebound to another path (rename / folder rename) or deleted.
                            // NEVER unlink `stg_path` if `dirty.id` still owns it at a new path!
                            if let Ok(Some(rebound)) = self.store.get_dirty_staging_by_id(dirty.id)
                            {
                                if rebound.staging_path == dirty.staging_path
                                    && rebound.dirty_state == DirtyStagingState::Uploading
                                {
                                    let _ = self.store.update_dirty_staging_state(
                                        rebound.id,
                                        DirtyStagingState::PendingUpload,
                                        None,
                                        None,
                                    );
                                }
                            }
                            self.remove_staging_path_if_unreferenced(&dirty.staging_path);
                            self.clear_dirty_seq_if_idle(dirty.sync_root_id, &dirty.rel_path);
                        }
                    }
                }
                let msg = format!(
                    "Remote version changed on Box; uploaded local edits as '{conflict_rel}' and refreshed '{}'",
                    dirty.rel_path
                );
                let _ = self.store.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Warn,
                    category: "conflict_resolved".to_string(),
                    sync_root_id: Some(dirty.sync_root_id),
                    box_id: dirty.box_file_id,
                    rel_path: Some(dirty.rel_path),
                    message: msg.clone(),
                    details_json: None,
                });
                Ok(DirtyFlushOutcome::Conflict {
                    conflicted_copy_entry: Some(conf_up.entry),
                    message: msg,
                })
            }
            Err(err) => {
                let err_str = err.to_string();
                self.finalize_transient_dirty_error(&dirty, &dirty.rel_path, &err_str)
                    .await;
                Err(HydrationError::Transfer(err))
            }
        }
    }

    async fn record_dirty_rejection_checked(
        &self,
        dirty: &DirtyStagingFile,
        disk_size: u64,
        disk_mtime_ns: i64,
        start_seq: u64,
        reason: UploadRejectionReason,
        warn_msg: &str,
    ) -> Result<bool, HydrationError> {
        let _mig_guard = self.migration_lock.read().await;
        let _stg_guard = self.write_staging_lock.lock().await;

        let still_current = self
            .store
            .get_dirty_staging_by_rel_path(dirty.sync_root_id, &dirty.rel_path)?
            .is_some_and(|cur| {
                self.dirty_row_unchanged_under_lock(
                    dirty,
                    &cur,
                    disk_size,
                    disk_mtime_ns,
                    start_seq,
                )
            });

        if !still_current {
            if let Ok(Some(cur)) = self.store.get_dirty_staging_by_id(dirty.id) {
                if cur.staging_path == dirty.staging_path
                    && cur.dirty_state == DirtyStagingState::Uploading
                {
                    let _ = self.store.update_dirty_staging_state(
                        cur.id,
                        DirtyStagingState::PendingUpload,
                        None,
                        None,
                    );
                }
            }
            self.remove_staging_path_if_unreferenced(&dirty.staging_path);
            return Ok(false);
        }

        self.store.update_dirty_staging_state(
            dirty.id,
            DirtyStagingState::Rejected,
            Some(reason),
            Some(warn_msg),
        )?;
        self.store.upsert_rejected_upload(&NewRejectedUpload {
            sync_root_id: dirty.sync_root_id,
            rel_path: dirty.rel_path.clone(),
            item_type: ItemType::File,
            size: disk_size,
            mtime_ns: disk_mtime_ns,
            reason,
            message: warn_msg.to_string(),
        })?;
        let _ = self.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Warn,
            category: "upload_rejected".to_string(),
            sync_root_id: Some(dirty.sync_root_id),
            box_id: dirty.box_file_id.clone(),
            rel_path: Some(dirty.rel_path.clone()),
            message: warn_msg.to_string(),
            details_json: None,
        });
        Ok(true)
    }

    fn unique_hydration_readonly_rel_path(
        &self,
        sync_root_id: i64,
        rel_path: &str,
    ) -> Result<String, HydrationError> {
        let norm = normalize_rel(rel_path);
        let (parent_opt, base_name) = match norm.rsplit_once('/') {
            Some((p, n)) => (Some(p), n),
            None => (None, norm.as_str()),
        };
        let date = self.config.effective_date();
        let host = &self.config.hostname;

        let base_ro = format_readonly_copy_filename(base_name, date, host);
        for idx in 1usize..=10_000 {
            let candidate_name = if idx == 1 {
                base_ro.clone()
            } else {
                append_collision_index(&base_ro, idx)
            };
            let candidate_rel = match parent_opt {
                Some(p) => format!("{p}/{candidate_name}"),
                None => candidate_name,
            };
            let in_dirty = self
                .store
                .get_dirty_staging_by_rel_path(sync_root_id, &candidate_rel)?
                .is_some();
            let in_rejected = self
                .store
                .get_rejected_upload(sync_root_id, &candidate_rel)?
                .is_some();
            if !in_dirty && !in_rejected {
                return Ok(candidate_rel);
            }
        }
        Ok(match parent_opt {
            Some(p) => format!("{p}/{base_ro}"),
            None => base_ro,
        })
    }

    fn unique_hydration_conflict_rel_path(
        &self,
        sync_root_id: i64,
        rel_path: &str,
    ) -> Result<String, HydrationError> {
        let norm = normalize_rel(rel_path);
        let (parent_opt, base_name) = match norm.rsplit_once('/') {
            Some((p, n)) => (Some(p), n),
            None => (None, norm.as_str()),
        };
        let date = self.config.effective_date();
        let host = &self.config.hostname;
        let base_conf = format_conflict_filename(base_name, date, host);

        for idx in 1usize..=10_000 {
            let candidate_name = if idx == 1 {
                base_conf.clone()
            } else {
                append_collision_index(&base_conf, idx)
            };
            let candidate_rel = match parent_opt {
                Some(p) => format!("{p}/{candidate_name}"),
                None => candidate_name,
            };
            if self
                .store
                .get_dirty_staging_by_rel_path(sync_root_id, &candidate_rel)?
                .is_none()
            {
                return Ok(candidate_rel);
            }
        }
        Ok(match parent_opt {
            Some(p) => format!("{p}/{base_conf}"),
            None => base_conf,
        })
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

    // --- Internal startup & refcount helpers ---

    fn reconcile_disk_state_on_startup(&self) -> Result<(), HydrationError> {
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

        let locked_staging: HashSet<PathBuf> = self
            .store
            .list_all_dirty_staging_files()?
            .into_iter()
            .map(|r| normalize_lex(Path::new(&r.staging_path)))
            .collect();

        let stg_dir = staging_subdir(&settings.cache_dir);
        if stg_dir.is_dir() {
            for entry in fs::read_dir(&stg_dir)? {
                let entry = entry?;
                let path = entry.path();
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if name_str.contains(".tmp.")
                    || (path.is_file() && !locked_staging.contains(&normalize_lex(&path)))
                {
                    let _ = fs::remove_file(&path);
                }
            }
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
            for entry in fs::read_dir(&scr_dir)? {
                let entry = entry?;
                let path = entry.path();
                if path.is_file() {
                    let _ = fs::remove_file(&path);
                }
            }
        }

        Ok(())
    }

    fn compute_dirty_bytes(&self) -> Result<(u64, usize), HydrationError> {
        compute_dirty_bytes_from_store(&self.store)
    }

    fn compute_pinned_bytes(&self) -> Result<(u64, usize), HydrationError> {
        compute_pinned_bytes_from_store(&self.store)
    }

    fn lock_pool(&self) -> std::sync::MutexGuard<'_, BlockPoolState> {
        self.pool.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn increment_writer(&self, sync_root_id: i64, norm_rel: &str) {
        let mut map = self.open_writers.lock().unwrap_or_else(|e| e.into_inner());
        *map.entry((sync_root_id, norm_rel.to_string())).or_insert(0) += 1;
    }

    fn decrement_writer(&self, sync_root_id: i64, norm_rel: &str) {
        let mut map = self.open_writers.lock().unwrap_or_else(|e| e.into_inner());
        let key = (sync_root_id, norm_rel.to_string());
        if let Some(cnt) = map.get_mut(&key) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                map.remove(&key);
            }
        }
    }

    fn writer_count(&self, sync_root_id: i64, norm_rel: &str) -> usize {
        let map = self.open_writers.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&(sync_root_id, norm_rel.to_string()))
            .copied()
            .unwrap_or(0)
    }

    fn total_open_writers(&self) -> usize {
        let map = self.open_writers.lock().unwrap_or_else(|e| e.into_inner());
        map.values().sum()
    }

    fn bump_dirty_seq(&self, sync_root_id: i64, norm_rel: &str) -> u64 {
        let seq = self.next_dirty_seq.fetch_add(1, Ordering::Relaxed);
        let mut map = self
            .dirty_mutation_seq
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.insert((sync_root_id, norm_rel.to_string()), seq);
        seq
    }

    fn dirty_seq(&self, sync_root_id: i64, norm_rel: &str) -> u64 {
        let map = self
            .dirty_mutation_seq
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.get(&(sync_root_id, norm_rel.to_string()))
            .copied()
            .unwrap_or(0)
    }

    fn clear_dirty_seq_if_idle(&self, sync_root_id: i64, norm_rel: &str) {
        if self.writer_count(sync_root_id, norm_rel) == 0 {
            let mut map = self
                .dirty_mutation_seq
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.remove(&(sync_root_id, norm_rel.to_string()));
        }
    }

    /// Returns the number of tracked per-path mutation counters currently retained in RAM
    /// (for leak-regression verification; cleaned to `0` once dirty files finish uploading).
    pub fn tracked_dirty_seq_entries(&self) -> usize {
        self.dirty_mutation_seq
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    fn has_active_uploads(&self) -> bool {
        let active = self
            .active_uploads
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        !active.staging_paths.is_empty() || !active.targets.is_empty() || !active.box_ids.is_empty()
    }

    fn is_staging_path_uploading(&self, path: &Path) -> bool {
        let norm = normalize_lex(path);
        let active = self
            .active_uploads
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        active.staging_paths.get(&norm).copied().unwrap_or(0) > 0
    }

    fn is_upload_active_for(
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

    fn remove_staging_path_if_unreferenced(&self, staging_path: &str) {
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

    /// Attempts to assemble `spec` locally from warm read-cache `.blk` chunks off the async
    /// executor when every block of `[0..spec.size)` is already resident on disk, avoiding
    /// redundant network transfers and allowing `O_RDWR` saves even if Wi-Fi dropped after reading.
    async fn try_materialize_from_cached_blocks(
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
            fs::rename(&tmp_path, &target_c)?;
            let _ = tmp_guard.take();
            Ok(true)
        })
        .await
        .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))?;

        Ok(assemble_res.unwrap_or(false))
    }
}

/// Active writable handle onto a locked copy-on-write staging file inside `<cache_dir>/staging/`.
/// While open, background upload passes defer uploading this file; dropping or calling
/// [`Self::sync_and_close`] releases the active writer guard while keeping `PendingUpload` locked in SQLite.
pub struct WritableStagingHandle {
    manager: Arc<HydrationCacheManager>,
    dirty_id: i64,
    sync_root_id: i64,
    rel_path: String,
    staging_path: PathBuf,
    file: Mutex<fs::File>,
    closed: bool,
}

impl WritableStagingHandle {
    pub fn dirty_id(&self) -> i64 {
        self.dirty_id
    }

    pub fn staging_path(&self) -> &Path {
        &self.staging_path
    }

    pub fn rel_path(&self) -> &str {
        &self.rel_path
    }

    pub fn update_rel_path(&mut self, new_rel_path: &str) {
        let norm_new = normalize_rel(new_rel_path);
        if norm_new != self.rel_path && !self.closed {
            self.manager.increment_writer(self.sync_root_id, &norm_new);
            self.manager
                .decrement_writer(self.sync_root_id, &self.rel_path);
        }
        self.rel_path = norm_new;
    }

    pub fn sync_data(&self) -> Result<(), HydrationError> {
        let f = self.file.lock().unwrap_or_else(|e| e.into_inner());
        f.sync_all()?;
        Ok(())
    }

    /// Queries metadata directly from the open staging file descriptor (POSIX-safe even after
    /// `unlink()` removed the staging path from disk while this handle remains open).
    pub fn metadata(&self) -> Result<fs::Metadata, HydrationError> {
        let f = self.file.lock().unwrap_or_else(|e| e.into_inner());
        Ok(f.metadata()?)
    }

    pub fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize, HydrationError> {
        let mut f = self.file.lock().unwrap_or_else(|e| e.into_inner());
        f.seek(SeekFrom::Start(offset))?;
        f.write_all(data)?;
        self.manager
            .bump_dirty_seq(self.sync_root_id, &self.rel_path);
        Ok(data.len())
    }

    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, HydrationError> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut f = self.file.lock().unwrap_or_else(|e| e.into_inner());
        let len = f.metadata()?.len();
        if offset >= len {
            return Ok(0);
        }
        f.seek(SeekFrom::Start(offset))?;
        let mut total = 0usize;
        while total < buf.len() {
            let n = f.read(&mut buf[total..])?;
            if n == 0 {
                break;
            }
            total += n;
        }
        Ok(total)
    }

    pub fn set_len(&self, new_len: u64) -> Result<(), HydrationError> {
        let f = self.file.lock().unwrap_or_else(|e| e.into_inner());
        f.set_len(new_len)?;
        self.manager
            .bump_dirty_seq(self.sync_root_id, &self.rel_path);
        Ok(())
    }

    /// Flushes data to disk, updates `(size, local_mtime_ns)` with `PendingUpload` in SQLite,
    /// and releases the open-writer guard so `flush_dirty_file` can upload to Box.
    pub fn sync_and_close(mut self) -> Result<DirtyStagingFile, HydrationError> {
        let (size, mtime_ns) = {
            let f = self.file.lock().unwrap_or_else(|e| e.into_inner());
            f.sync_all()?;
            let meta = f.metadata()?;
            (meta.len(), metadata_mtime_ns(&meta).unwrap_or(0))
        };
        let mtime_rfc = format_mtime_ns_rfc3339(mtime_ns);
        let updated = self.manager.store.update_dirty_staging_metadata(
            self.dirty_id,
            size,
            mtime_ns,
            mtime_rfc.as_deref(),
            DirtyStagingState::PendingUpload,
        )?;
        self.manager
            .bump_dirty_seq(self.sync_root_id, &self.rel_path);
        self.manager
            .decrement_writer(self.sync_root_id, &self.rel_path);
        self.closed = true;
        Ok(updated)
    }

    /// Releases the open-writer guard on an unlinked staging handle without writing updated
    /// metadata back into `dirty_staging_files` (preventing a stale handle closed after `unlink`
    /// from overwriting a newly recreated file at the same relative path).
    pub fn close_discarded(mut self) {
        self.manager
            .decrement_writer(self.sync_root_id, &self.rel_path);
        self.closed = true;
    }
}

impl Drop for WritableStagingHandle {
    fn drop(&mut self) {
        if !self.closed {
            if let Ok(f) = self.file.lock() {
                let _ = f.sync_data();
                if let Ok(meta) = f.metadata() {
                    let mtime_ns = metadata_mtime_ns(&meta).unwrap_or(0);
                    let mtime_rfc = format_mtime_ns_rfc3339(mtime_ns);
                    let _ = self.manager.store.update_dirty_staging_metadata(
                        self.dirty_id,
                        meta.len(),
                        mtime_ns,
                        mtime_rfc.as_deref(),
                        DirtyStagingState::PendingUpload,
                    );
                }
            }
            self.manager
                .bump_dirty_seq(self.sync_root_id, &self.rel_path);
            self.manager
                .decrement_writer(self.sync_root_id, &self.rel_path);
            self.closed = true;
        }
    }
}

struct OwnedActiveBlockReaderGuard {
    pool: Arc<Mutex<BlockPoolState>>,
    key: BlockKey,
}

impl Drop for OwnedActiveBlockReaderGuard {
    fn drop(&mut self) {
        let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = pool.blocks.get_mut(&self.key) {
            entry.active_readers = entry.active_readers.saturating_sub(1);
            entry.touch(Instant::now());
        }
    }
}

struct InFlightBlockGuard<'a> {
    manager: &'a HydrationCacheManager,
    key: BlockKey,
    tx: InFlightBlockTx,
    completed: bool,
}

impl InFlightBlockGuard<'_> {
    fn complete(&mut self, data: Option<Bytes>) {
        if !self.completed {
            self.completed = true;
            {
                let mut pool = self.manager.lock_pool();
                pool.in_flight.remove(&self.key);
            }
            let _ = self.tx.send(Some(data.ok_or(())));
        }
    }
}

impl Drop for InFlightBlockGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            {
                let mut pool = self.manager.lock_pool();
                pool.in_flight.remove(&self.key);
            }
            let _ = self.tx.send(Some(Err(())));
        }
    }
}

struct OwnedPoolReservationGuard {
    pool: Arc<Mutex<BlockPoolState>>,
    reserved_bytes: u64,
}

impl OwnedPoolReservationGuard {
    fn defuse(&mut self) {
        self.reserved_bytes = 0;
    }
}

impl Drop for OwnedPoolReservationGuard {
    fn drop(&mut self) {
        if self.reserved_bytes > 0 {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            pool.reserved_bytes = pool.reserved_bytes.saturating_sub(self.reserved_bytes);
        }
    }
}

struct ActiveUploadPathGuard<'a> {
    manager: &'a HydrationCacheManager,
    path: PathBuf,
    target_key: (i64, String),
    box_key: Option<(i64, String)>,
}

impl Drop for ActiveUploadPathGuard<'_> {
    fn drop(&mut self) {
        let mut active = self
            .manager
            .active_uploads
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(cnt) = active.staging_paths.get_mut(&self.path) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                active.staging_paths.remove(&self.path);
            }
        }
        if let Some(cnt) = active.targets.get_mut(&self.target_key) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                active.targets.remove(&self.target_key);
            }
        }
        if let Some(ref bk) = self.box_key {
            if let Some(cnt) = active.box_ids.get_mut(bk) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    active.box_ids.remove(bk);
                }
            }
        }
        drop(active);
        self.manager.upload_done_notify.notify_waiters();
    }
}

struct TempFileCleanupGuard {
    path: Option<PathBuf>,
}

impl TempFileCleanupGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn take(&mut self) -> Option<PathBuf> {
        self.path.take()
    }
}

impl Drop for TempFileCleanupGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

// --- Pure filesystem & streaming helpers ---

fn blocks_subdir(cache_dir: &Path) -> PathBuf {
    cache_dir.join("blocks")
}

fn pinned_subdir(cache_dir: &Path) -> PathBuf {
    cache_dir.join("pinned")
}

fn staging_subdir(cache_dir: &Path) -> PathBuf {
    cache_dir.join("staging")
}

fn scratch_subdir(cache_dir: &Path) -> PathBuf {
    cache_dir.join("scratch")
}

fn ensure_cache_subdirs(cache_dir: &Path, strict_perms: bool) -> io::Result<()> {
    ensure_dir_0700_with_policy(cache_dir, strict_perms)?;
    ensure_dir_0700_with_policy(&blocks_subdir(cache_dir), strict_perms)?;
    ensure_dir_0700_with_policy(&pinned_subdir(cache_dir), strict_perms)?;
    ensure_dir_0700_with_policy(&staging_subdir(cache_dir), strict_perms)?;
    ensure_dir_0700_with_policy(&scratch_subdir(cache_dir), strict_perms)?;
    Ok(())
}

fn normalize_rel(rel_path: &str) -> String {
    rel_path
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect::<Vec<_>>()
        .join("/")
}

fn normalize_lex(path: &Path) -> PathBuf {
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

fn paths_equal_lex_or_canon(a: &Path, b: &Path) -> bool {
    if normalize_lex(a) == normalize_lex(b) {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn compute_dirty_bytes_from_store(store: &StateStore) -> Result<(u64, usize), HydrationError> {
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

fn compute_pinned_bytes_from_store(store: &StateStore) -> Result<(u64, usize), HydrationError> {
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

fn format_block_filename(box_file_id: &str, etag_tag: &str, block_idx: u64) -> String {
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

fn sanitize_id(raw: &str) -> String {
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

fn sanitize_etag_tag(etag: Option<&str>) -> String {
    match etag.map(str::trim).filter(|s| !s.is_empty()) {
        Some(e) => sanitize_id(e),
        None => "noetag".to_string(),
    }
}

fn append_collision_index(tagged_filename: &str, idx: usize) -> String {
    if let Some((before_close, after_close)) = tagged_filename.rsplit_once(')') {
        format!("{before_close} {idx}){after_close}")
    } else {
        format!("{tagged_filename} {idx}")
    }
}

fn apply_staging_perms(path: &Path, strict_perms: bool) -> io::Result<()> {
    #[cfg(unix)]
    apply_file_permissions_with(0o600, strict_perms, |m| {
        fs::set_permissions(path, fs::Permissions::from_mode(m))
    })?;
    #[cfg(not(unix))]
    let _ = (path, strict_perms);
    Ok(())
}

fn rel_leaf_name(rel_path: &str) -> &str {
    let trimmed = rel_path.trim_matches('/');
    match trimmed.rsplit_once('/') {
        Some((_, name)) => name,
        None => trimmed,
    }
}

fn copy_file_atomic(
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
        fs::rename(&tmp_path, target_path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

fn write_cache_file_atomic(
    dir: &Path,
    target_path: &Path,
    bytes: &[u8],
    strict_perms: bool,
) -> io::Result<()> {
    write_cache_file_atomic_with_sync(dir, target_path, bytes, strict_perms, true)
}

fn write_cache_file_atomic_with_sync(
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
        let mut f = opts.open(&tmp_path)?;
        f.write_all(bytes)?;
        if sync_data {
            f.sync_data()?;
        }
        drop(f);
        apply_staging_perms(&tmp_path, strict_perms)?;
        fs::rename(&tmp_path, target_path)?;
        Ok(())
    })();

    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

fn move_file_with_fallback(src: &Path, dst: &Path, strict_perms: bool) -> io::Result<()> {
    if let Some(parent) = dst.parent() {
        ensure_dir_0700_with_policy(parent, strict_perms)?;
    }
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::CrossesDevices => {
            let src_meta = fs::metadata(src)?;
            let expected_len = src_meta.len();
            let tmp_dst = dst.with_extension(format!("tmp.{}", Uuid::new_v4()));
            let copy_res = (|| -> io::Result<()> {
                fs::copy(src, &tmp_dst)?;
                let f = OpenOptions::new().write(true).open(&tmp_dst)?;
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
                fs::rename(&tmp_dst, dst)?;
                Ok(())
            })();
            if copy_res.is_err() {
                let _ = fs::remove_file(&tmp_dst);
                return copy_res;
            }
            fs::remove_file(src)?;
            Ok(())
        }
        Err(err) => Err(err),
    }
}

fn read_local_file_slice(path: &Path, offset: u64, dst: &mut [u8]) -> io::Result<usize> {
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

fn sum_regular_files_in_dir(dir: &Path) -> io::Result<u64> {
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

async fn extract_window_from_stream(
    resp: reqwest::Response,
    window_start: u64,
    window_len: usize,
    limiter: &crate::box_api::BandwidthLimiter,
) -> Result<Bytes, HydrationError> {
    let mut out = BytesMut::with_capacity(window_len);
    let mut stream_pos = 0u64;
    let window_end = window_start.saturating_add(window_len as u64);
    let mut stream = resp.bytes_stream();

    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res
            .map_err(|e| BoxApiError::Http(crate::box_api::sanitize_reqwest_error(&e, "")))?;
        limiter.acquire_download(chunk.len()).await;
        let chunk_start = stream_pos;
        let chunk_end = stream_pos + chunk.len() as u64;
        stream_pos = chunk_end;

        if chunk_end <= window_start {
            continue;
        }
        let slice_start = window_start.saturating_sub(chunk_start) as usize;
        let slice_end = (window_end.min(chunk_end) - chunk_start) as usize;
        if slice_start < slice_end {
            out.extend_from_slice(&chunk[slice_start..slice_end]);
        }
        if stream_pos >= window_end {
            break;
        }
    }

    Ok(out.freeze())
}

#[allow(clippy::too_many_arguments)]
async fn download_remote_to_local_verified(
    client: &BoxApiClient,
    box_file_id: &str,
    rel_path: &str,
    expected_size: u64,
    expected_sha1: Option<&str>,
    expected_etag: Option<&str>,
    content_modified_at: Option<&str>,
    dir: &Path,
    target_path: &Path,
    strict_perms: bool,
) -> Result<(), HydrationError> {
    ensure_dir_0700_with_policy(dir, strict_perms)?;
    let tmp_path = dir.join(format!(
        ".{}.tmp.{}",
        target_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("hydrate"),
        Uuid::new_v4()
    ));
    // Declared BEFORE `file` so on cancellation or error `file` drops (closing its OS handle on
    // Windows) strictly before `TempFileCleanupGuard` unlinks `tmp_path`.
    let mut tmp_cleanup_guard = TempFileCleanupGuard::new(tmp_path.clone());

    let mut file = {
        let mut opts = tokio::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        opts.mode(0o600);
        opts.open(&tmp_path).await?
    };

    let mut hasher = FastSha1::new();
    let mut actual_size = 0u64;
    let max_attempts = client.config().max_retries.saturating_add(1).clamp(1, 6);
    let mut attempt = 0usize;

    let stream_res: Result<(), HydrationError> = loop {
        let range_start = (actual_size > 0).then_some(actual_size);
        let resp = match client
            .download_file_range(box_file_id, range_start, expected_etag)
            .await
        {
            Ok(r) => r,
            Err(err) => break Err(HydrationError::Api(err)),
        };

        let status = resp.status();
        if status == StatusCode::RANGE_NOT_SATISFIABLE
            && actual_size == expected_size
            && actual_size > 0
        {
            if let Err(e) = file.flush().await {
                break Err(HydrationError::Io(e));
            }
            if let Err(e) = file.sync_all().await {
                break Err(HydrationError::Io(e));
            }
            break Ok(());
        }

        if status != StatusCode::PARTIAL_CONTENT && actual_size > 0 {
            // Server returned full 200 OK instead of 206 Partial Content; reset temp file & hasher.
            if let Err(e) = file.set_len(0).await {
                break Err(HydrationError::Io(e));
            }
            if let Err(e) = file.seek(SeekFrom::Start(0)).await {
                break Err(HydrationError::Io(e));
            }
            hasher = FastSha1::new();
            actual_size = 0;
        }

        let mut stream = resp.bytes_stream();
        let mut chunk_err: Option<HydrationError> = None;
        while let Some(chunk_res) = stream.next().await {
            let chunk = match chunk_res {
                Ok(c) => c,
                Err(e) => {
                    let _ = file.flush().await;
                    chunk_err = Some(HydrationError::Api(BoxApiError::Http(
                        crate::box_api::sanitize_reqwest_error(&e, ""),
                    )));
                    break;
                }
            };
            client
                .bandwidth_limiter()
                .acquire_download(chunk.len())
                .await;
            hasher.update(&chunk);
            actual_size += chunk.len() as u64;
            if let Err(e) = file.write_all(&chunk).await {
                chunk_err = Some(HydrationError::Io(e));
                break;
            }
        }

        match chunk_err {
            None => {
                if let Err(e) = file.flush().await {
                    break Err(HydrationError::Io(e));
                }
                if let Err(e) = file.sync_all().await {
                    break Err(HydrationError::Io(e));
                }
                break Ok(());
            }
            Some(HydrationError::Api(BoxApiError::Http(_))) if attempt + 1 < max_attempts => {
                let delay = client
                    .config()
                    .base_retry_delay
                    .saturating_mul(1u32 << attempt.min(5))
                    .min(Duration::from_secs(2));
                attempt += 1;
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
            }
            Some(err) => break Err(err),
        }
    };

    drop(file);
    if let Err(err) = stream_res {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(err);
    }

    if actual_size != expected_size {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(HydrationError::Transfer(TransferError::SizeMismatch {
            rel_path: rel_path.to_string(),
            expected: expected_size,
            actual: actual_size,
        }));
    }

    let actual_sha1 = hex::encode(hasher.finalize().as_ref());
    if let Some(exp_sha1) = expected_sha1 {
        if !exp_sha1.eq_ignore_ascii_case(&actual_sha1) {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(HydrationError::Transfer(TransferError::ChecksumMismatch {
                rel_path: rel_path.to_string(),
                expected: exp_sha1.to_string(),
                actual: actual_sha1,
            }));
        }
    }

    if let Some(ts) = content_modified_at.and_then(parse_rfc3339_to_system_time) {
        if let Ok(std_f) = OpenOptions::new().write(true).open(&tmp_path) {
            let _ = std_f.set_modified(ts);
        }
    }
    apply_staging_perms(&tmp_path, strict_perms)?;
    tokio::fs::rename(&tmp_path, target_path).await?;
    let _ = tmp_cleanup_guard.take();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{NewSyncRoot, SyncMode};
    use tempfile::TempDir;

    #[test]
    fn test_thumbnailer_and_indexer_comm_detection_handles_full_and_15_char_truncated_names() {
        assert!(is_thumbnailer_or_indexer_comm("kioworker"));
        assert!(is_thumbnailer_or_indexer_comm("kio_thumbnail"));
        assert!(is_thumbnailer_or_indexer_comm("baloo_file_extractor"));
        // Linux `/proc/<pid>/comm` truncates to 15 chars (`TASK_COMM_LEN - 1`):
        assert!(is_thumbnailer_or_indexer_comm("baloo_file_extr"));
        assert!(is_thumbnailer_or_indexer_comm("localsearch-ext"));
        assert!(is_thumbnailer_or_indexer_comm("ffmpegthumbnail"));
        assert!(is_thumbnailer_or_indexer_comm("totem-video-thu"));
        assert!(is_thumbnailer_or_indexer_comm("tracker-extract-3"));
        assert!(is_thumbnailer_or_indexer_comm("tracker-extract"));
        assert!(is_thumbnailer_or_indexer_comm("tumblerd"));
        assert!(is_thumbnailer_or_indexer_comm("plocate"));
        assert!(is_thumbnailer_or_indexer_comm("updatedb"));

        // Interactive user apps and shells must never be blocked:
        assert!(!is_thumbnailer_or_indexer_comm("dolphin"));
        assert!(!is_thumbnailer_or_indexer_comm("nautilus"));
        assert!(!is_thumbnailer_or_indexer_comm("kate"));
        assert!(!is_thumbnailer_or_indexer_comm("soffice.bin"));
        assert!(!is_thumbnailer_or_indexer_comm("mpv"));
        assert!(!is_thumbnailer_or_indexer_comm("python3"));
        assert!(!is_thumbnailer_or_indexer_comm(""));
    }

    #[test]
    fn test_validate_cache_path_rejects_sync_roots_and_reserved_state_paths() {
        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
        app_paths.ensure_dirs().unwrap();
        let store = StateStore::open_in_app_paths(&app_paths).unwrap();

        let sync_dir = tmp.path().join("UserHome/Box");
        let ext_drive = tmp.path().join("mnt/ExternalDrive/Datasets");
        fs::create_dir_all(&sync_dir).unwrap();
        fs::create_dir_all(&ext_drive).unwrap();

        let r1 = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "0".to_string(),
                name: "Box".to_string(),
                sync_mode: SyncMode::OnlineOnly,
                local_path: sync_dir.to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "uuid-1".to_string(),
                expected_mount_point: Some("/".to_string()),
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        let r2 = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "99".to_string(),
                name: "Datasets".to_string(),
                sync_mode: SyncMode::LowFreqClone,
                local_path: tmp
                    .path()
                    .join("UserHome/DatasetsBase")
                    .to_string_lossy()
                    .into_owned(),
                local_override_path: Some(ext_drive.to_string_lossy().into_owned()),
                root_marker_uuid: "uuid-2".to_string(),
                expected_mount_point: Some("/".to_string()),
                expected_device_id: Some(1),
                enabled: true,
            })
            .unwrap();
        let roots = vec![r1, r2];

        // Default `<state_root>/hydration-cache` and external dedicated cache dirs succeed:
        assert!(validate_cache_path_not_in_sync_roots(
            &app_paths.default_hydration_cache_dir(),
            &app_paths,
            &roots
        )
        .is_ok());
        assert!(validate_cache_path_not_in_sync_roots(
            &tmp.path().join("FastScratch/openboxsync-cache"),
            &app_paths,
            &roots
        )
        .is_ok());

        // Reject relative paths, `<state_root>` itself, and reserved `<state_root>/{auth,logs,tmp}`:
        assert!(validate_cache_path_not_in_sync_roots(
            Path::new("relative/cache"),
            &app_paths,
            &roots
        )
        .is_err());
        assert!(
            validate_cache_path_not_in_sync_roots(app_paths.root(), &app_paths, &roots).is_err()
        );
        assert!(
            validate_cache_path_not_in_sync_roots(&app_paths.auth_dir(), &app_paths, &roots)
                .is_err()
        );
        assert!(validate_cache_path_not_in_sync_roots(
            &app_paths.logs_dir().join("nested"),
            &app_paths,
            &roots
        )
        .is_err());

        // Reject cache inside sync root, equal to sync root, enclosing sync root, or inside override path:
        assert!(validate_cache_path_not_in_sync_roots(&sync_dir, &app_paths, &roots).is_err());
        assert!(validate_cache_path_not_in_sync_roots(
            &sync_dir.join(".cache/hydration"),
            &app_paths,
            &roots
        )
        .is_err());
        assert!(validate_cache_path_not_in_sync_roots(
            &tmp.path().join("UserHome"),
            &app_paths,
            &roots
        )
        .is_err());
        assert!(validate_cache_path_not_in_sync_roots(
            &ext_drive.join("cache"),
            &app_paths,
            &roots
        )
        .is_err());
    }
}
