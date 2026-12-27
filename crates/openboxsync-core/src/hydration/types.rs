use crate::box_api::{BoxApiError, BoxEntry};
use crate::db::{DbError, UploadRejectionReason, DEFAULT_HYDRATION_BLOCK_BYTES};
use crate::reconciler::ReconcilePolicy;
use crate::transfers::{TransferConfig, TransferError};
use bytes::Bytes;
use chrono::{NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;
use tokio::sync::watch;
use tokio::time::Instant;

use super::cache::normalize_rel;
use super::HydrationCacheManager;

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

impl HydrationError {
    /// See [`BoxApiError::is_box_unreachable`].
    pub fn is_box_unreachable(&self) -> bool {
        match self {
            Self::Api(err) => err.is_box_unreachable(),
            Self::Transfer(err) => err.is_box_unreachable(),
            _ => false,
        }
    }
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

/// Returns `true` when `caller_comm` matches a known Linux desktop thumbnailer or file indexer.
/// Note: `/proc/<pid>/comm` truncates task names to 15 bytes (`TASK_COMM_LEN - 1`), so 15-byte
/// prefixes of known long binary names (e.g. `baloo_file_extr`, `localsearch-ext`) are matched too.
pub fn is_thumbnailer_or_indexer_comm(caller_comm: &str) -> bool {
    let trimmed = caller_comm.trim();
    if trimmed.is_empty() {
        return false;
    }
    let is_len_15 = trimmed.len() == 15;
    THUMBNAILER_AND_INDEXER_COMMS.iter().any(|&known| {
        debug_assert!(known.is_ascii());
        trimmed.eq_ignore_ascii_case(known)
            || (is_len_15 && known.len() >= 15 && trimmed.eq_ignore_ascii_case(&known[..15]))
    })
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct BlockKey {
    pub(super) box_file_id: String,
    pub(super) etag_tag: String,
    pub(super) block_idx: u64,
}

#[derive(Debug)]
pub(super) struct CachedBlockEntry {
    pub(super) path: PathBuf,
    pub(super) size_bytes: u64,
    pub(super) last_accessed: Instant,
    /// Pre-existing idle age inherited from disk `mtime` when re-indexing valid `.blk` files
    /// across a daemon restart/upgrade so expiry stays accurate even when `mtime` predates
    /// monotonic boot time. Reset to `Duration::ZERO` on every fresh access.
    pub(super) inherited_age: Duration,
    pub(super) lru_seq: u64,
    pub(super) active_readers: usize,
}

impl CachedBlockEntry {
    #[inline]
    pub(super) fn idle_duration(&self, now: Instant) -> Duration {
        now.duration_since(self.last_accessed)
            .saturating_add(self.inherited_age)
    }

    #[inline]
    pub(super) fn touch(&mut self, now: Instant) -> Duration {
        let prev_idle = self.idle_duration(now);
        self.last_accessed = now;
        self.inherited_age = Duration::ZERO;
        prev_idle
    }
}

pub(super) type InFlightBlockTx = Arc<watch::Sender<Option<Result<Bytes, ()>>>>;

#[derive(Debug, Default)]
pub(super) struct BlockPoolState {
    pub(super) blocks: HashMap<BlockKey, CachedBlockEntry>,
    /// Secondary index mapping `box_file_id` -> resident `BlockKey`s so per-file invalidation
    /// inspects only that file's blocks instead of scanning every block in the pool.
    pub(super) by_file: HashMap<String, HashSet<BlockKey>>,
    /// Lazy min-heap of `(lru_seq, BlockKey)` for `O(log N)` LRU victim selection without linear
    /// pool scans. Touched entries with a bumped `lru_seq` are re-queued lazily when popped;
    /// already-removed entries are discarded on pop and periodically compacted.
    pub(super) lru_heap: BinaryHeap<Reverse<(u64, BlockKey)>>,
    pub(super) file_clean_bytes: HashMap<String, u64>,
    /// Maps `(box_file_id, stale_spec_etag_tag)` -> `observed_etag_tag` when block 0 was served
    /// under a newer same-size remote ETag, so remaining 128 KiB FUSE slices of block 0 hit the
    /// cached block instead of triggering a 32x HTTP download storm.
    pub(super) observed_etags: HashMap<(String, String), String>,
    pub(super) clean_bytes: u64,
    pub(super) reserved_bytes: u64,
    pub(super) next_seq: u64,
    pub(super) in_flight: HashMap<BlockKey, InFlightBlockTx>,
}

impl BlockPoolState {
    pub(super) fn insert_block(
        &mut self,
        key: BlockKey,
        entry: CachedBlockEntry,
    ) -> Option<CachedBlockEntry> {
        let added = entry.size_bytes;
        let lru_seq = entry.lru_seq;
        let file_id = key.box_file_id.clone();
        self.lru_heap.push(Reverse((lru_seq, key.clone())));
        self.by_file
            .entry(file_id.clone())
            .or_default()
            .insert(key.clone());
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

    pub(super) fn remove_block(&mut self, key: &BlockKey) -> Option<CachedBlockEntry> {
        let removed = self.blocks.remove(key)?;
        self.clean_bytes = self.clean_bytes.saturating_sub(removed.size_bytes);
        let mut drop_file_set = false;
        if let Some(keys) = self.by_file.get_mut(&key.box_file_id) {
            keys.remove(key);
            drop_file_set = keys.is_empty();
        }
        if drop_file_set {
            self.by_file.remove(&key.box_file_id);
        }
        let mut drop_entry = false;
        if let Some(cur) = self.file_clean_bytes.get_mut(&key.box_file_id) {
            *cur = cur.saturating_sub(removed.size_bytes);
            if *cur == 0 {
                drop_entry = true;
            }
        }
        if drop_entry {
            self.file_clean_bytes.remove(&key.box_file_id);
            if !self.observed_etags.is_empty() {
                self.observed_etags
                    .retain(|(fid, _), _| fid != &key.box_file_id);
            }
        }
        if self.lru_heap.len() > self.blocks.len().saturating_mul(4).max(256) {
            self.compact_lru_heap();
        }
        Some(removed)
    }

    pub(super) fn compact_lru_heap(&mut self) {
        self.lru_heap = self
            .blocks
            .iter()
            .map(|(k, e)| Reverse((e.lru_seq, k.clone())))
            .collect();
    }

    /// Pops and removes the globally least-recently-used idle (`active_readers == 0`) block in
    /// amortized `O(log N)` time, deferring active-reader entries into `skipped_active` so callers
    /// performing multi-block evictions re-push them only once at the end of the loop.
    pub(super) fn pop_lru_evictable_victim(
        &mut self,
        skipped_active: &mut Vec<Reverse<(u64, BlockKey)>>,
    ) -> Option<(BlockKey, CachedBlockEntry)> {
        while let Some(Reverse((heap_seq, key))) = self.lru_heap.pop() {
            let Some(entry) = self.blocks.get(&key) else {
                continue;
            };
            if entry.lru_seq != heap_seq {
                self.lru_heap.push(Reverse((entry.lru_seq, key)));
                continue;
            }
            if entry.active_readers > 0 {
                skipped_active.push(Reverse((heap_seq, key)));
                continue;
            }
            if let Some(removed) = self.remove_block(&key) {
                return Some((key, removed));
            }
        }
        None
    }

    pub(super) fn resolve_block0_hit_key(&self, key: &BlockKey) -> Option<BlockKey> {
        if self.blocks.contains_key(key) {
            return Some(key.clone());
        }
        if key.block_idx == 0 {
            if let Some(obs_tag) = self
                .observed_etags
                .get(&(key.box_file_id.clone(), key.etag_tag.clone()))
            {
                let alias = BlockKey {
                    box_file_id: key.box_file_id.clone(),
                    etag_tag: obs_tag.clone(),
                    block_idx: 0,
                };
                if self.blocks.contains_key(&alias) {
                    return Some(alias);
                }
            }
        }
        None
    }

    #[inline]
    pub(super) fn clean_bytes_for_file(&self, box_file_id: &str) -> u64 {
        self.file_clean_bytes.get(box_file_id).copied().unwrap_or(0)
    }
}

#[derive(Default)]
pub(super) struct ActiveUploads {
    pub(super) staging_paths: HashMap<PathBuf, usize>,
    pub(super) targets: HashMap<(i64, String), usize>,
    pub(super) box_ids: HashMap<(i64, String), usize>,
}

pub(super) struct OwnedActiveBlockReaderGuard {
    pub(super) pool: Arc<Mutex<BlockPoolState>>,
    pub(super) key: BlockKey,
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

pub(super) struct InFlightBlockGuard<'a> {
    pub(super) manager: &'a HydrationCacheManager,
    pub(super) key: BlockKey,
    pub(super) tx: InFlightBlockTx,
    pub(super) completed: bool,
}

impl InFlightBlockGuard<'_> {
    pub(super) fn complete(&mut self, data: Option<Bytes>) {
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

pub(super) struct OwnedPoolReservationGuard {
    pub(super) pool: Arc<Mutex<BlockPoolState>>,
    pub(super) reserved_bytes: u64,
}

impl OwnedPoolReservationGuard {
    pub(super) fn defuse(&mut self) {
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

pub(super) struct ActiveUploadPathGuard<'a> {
    pub(super) manager: &'a HydrationCacheManager,
    pub(super) path: PathBuf,
    pub(super) target_key: (i64, String),
    pub(super) box_key: Option<(i64, String)>,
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

pub(super) struct TempFileCleanupGuard {
    path: Option<PathBuf>,
}

impl TempFileCleanupGuard {
    pub(super) fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    pub(super) fn take(&mut self) -> Option<PathBuf> {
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

#[cfg(test)]
mod types_tests {
    use super::*;

    #[test]
    fn test_thumbnailer_or_indexer_comm_zero_alloc_exact_and_15_byte_prefix() {
        for &known in THUMBNAILER_AND_INDEXER_COMMS {
            assert!(
                known.is_ascii(),
                "expected ASCII thumbnailer/indexer comm name: {known}"
            );
            assert!(is_thumbnailer_or_indexer_comm(known));
            if known.len() >= 15 {
                assert!(is_thumbnailer_or_indexer_comm(&known[..15]));
            }
        }
        assert!(is_thumbnailer_or_indexer_comm("baloo_file_extr"));
        assert!(is_thumbnailer_or_indexer_comm("BALOO_FILE_EXTR"));
        assert!(is_thumbnailer_or_indexer_comm("localsearch-ext"));
        assert!(is_thumbnailer_or_indexer_comm("ffmpegthumbnail"));
        assert!(!is_thumbnailer_or_indexer_comm(""));
        assert!(!is_thumbnailer_or_indexer_comm("   "));
        assert!(!is_thumbnailer_or_indexer_comm("mpv_player"));
        assert!(!is_thumbnailer_or_indexer_comm("baloo_file_ext"));
    }
}
