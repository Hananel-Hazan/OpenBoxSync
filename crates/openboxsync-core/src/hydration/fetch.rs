use crate::box_api::{BoxApiClient, BoxApiError};
use crate::db::{DirtyStagingFile, PinnedItem};
use crate::paths::ensure_dir_0700_with_policy;
use crate::platform::rename_with_lock_retry;
use crate::startup::is_path_inside;
use crate::transfers::{parse_rfc3339_to_system_time, FastSha1, TransferError};
use bytes::{Bytes, BytesMut};
use futures_util::StreamExt;
use reqwest::header::{CONTENT_RANGE, ETAG};
use reqwest::StatusCode;
#[cfg(unix)]
use std::collections::HashMap;
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio::time::Instant;
use uuid::Uuid;

use super::cache::{
    apply_staging_perms, blocks_subdir, format_block_filename, normalize_rel,
    read_local_file_slice, sanitize_etag_tag, write_cache_file_atomic_with_sync,
};
use super::types::{
    BlockKey, CachedBlockEntry, HydrationError, InFlightBlockGuard, InFlightBlockTx,
    OwnedActiveBlockReaderGuard, OwnedPoolReservationGuard, RemoteFileSpec, TempFileCleanupGuard,
};
use super::HydrationCacheManager;

/// Parameters for a verified full-file download into `<cache_dir>/pinned` or `<cache_dir>/staging`.
pub(super) struct VerifiedRemoteDownloadRequest<'a> {
    pub(super) box_file_id: &'a str,
    pub(super) rel_path: &'a str,
    pub(super) expected_size: u64,
    pub(super) expected_sha1: Option<&'a str>,
    pub(super) expected_etag: Option<&'a str>,
    pub(super) content_modified_at: Option<&'a str>,
    pub(super) dir: &'a Path,
    pub(super) target_path: &'a Path,
    pub(super) strict_perms: bool,
}

#[cfg(unix)]
const MAX_CACHED_READ_HANDLES: usize = 32;
#[cfg(unix)]
const READ_HANDLE_ACTIVE_TTL: Duration = Duration::from_secs(10);
#[cfg(unix)]
const READ_HANDLE_IDLE_REAP_TTL: Duration = Duration::from_secs(1);

#[cfg(unix)]
struct CachedReadHandle {
    file: Arc<fs::File>,
    box_file_id: String,
    version_tag: String,
    is_block: bool,
    last_used: std::time::Instant,
    lru_seq: u64,
}

/// Bounded read-only file-descriptor cache for immutable `.blk` and hydrated `.pin` files.
///
/// On Unix, reuses `Arc<fs::File>` with stateless `pread64` (`FileExt::read_at`) across
/// consecutive 128 KiB FUSE slices, avoiding per-slice `open`/`close` syscalls while dropping
/// handles immediately on close/eviction/invalidation and reaping unreferenced handles after idle.
/// On non-Unix platforms (Windows), remains an empty pass-through so cached open handles never
/// conflict with `remove_file`/`rename` sharing rules.
#[derive(Default)]
pub(super) struct ReadHandleCache {
    #[cfg(unix)]
    entries: HashMap<PathBuf, CachedReadHandle>,
    #[cfg(unix)]
    next_seq: u64,
    #[cfg(unix)]
    reaper_scheduled: bool,
}

impl ReadHandleCache {
    #[cfg(unix)]
    fn get_if_fresh(
        &mut self,
        path: &Path,
        expected_version: &str,
        now: std::time::Instant,
    ) -> Option<Arc<fs::File>> {
        let valid = self.entries.get(path).is_some_and(|e| {
            e.version_tag == expected_version
                && now.saturating_duration_since(e.last_used) <= READ_HANDLE_ACTIVE_TTL
        });
        if !valid {
            self.entries.remove(path);
            return None;
        }
        self.next_seq = self.next_seq.wrapping_add(1);
        let seq = self.next_seq;
        let entry = self.entries.get_mut(path)?;
        entry.last_used = now;
        entry.lru_seq = seq;
        Some(Arc::clone(&entry.file))
    }

    #[cfg(unix)]
    fn insert(
        &mut self,
        path: PathBuf,
        box_file_id: String,
        version_tag: String,
        is_block: bool,
        file: Arc<fs::File>,
        now: std::time::Instant,
    ) -> bool {
        self.entries
            .retain(|_, e| now.saturating_duration_since(e.last_used) <= READ_HANDLE_ACTIVE_TTL);
        while self.entries.len() >= MAX_CACHED_READ_HANDLES && !self.entries.contains_key(&path) {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.lru_seq)
                .map(|(k, _)| k.clone());
            let Some(victim) = oldest else {
                break;
            };
            self.entries.remove(&victim);
        }
        self.next_seq = self.next_seq.wrapping_add(1);
        let seq = self.next_seq;
        self.entries.insert(
            path,
            CachedReadHandle {
                file,
                box_file_id,
                version_tag,
                is_block,
                last_used: now,
                lru_seq: seq,
            },
        );
        if !self.reaper_scheduled {
            self.reaper_scheduled = true;
            true
        } else {
            false
        }
    }

    #[cfg(unix)]
    pub(super) fn has_fresh_handle(
        &self,
        path: &Path,
        expected_version: &str,
        now: std::time::Instant,
    ) -> bool {
        self.entries.get(path).is_some_and(|e| {
            e.version_tag == expected_version
                && now.saturating_duration_since(e.last_used) <= READ_HANDLE_ACTIVE_TTL
        })
    }

    #[cfg(not(unix))]
    pub(super) fn has_fresh_handle(
        &self,
        _path: &Path,
        _expected_version: &str,
        _now: std::time::Instant,
    ) -> bool {
        false
    }

    #[cfg(unix)]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(not(unix))]
    pub(super) fn len(&self) -> usize {
        0
    }

    #[cfg(unix)]
    pub(super) fn evict_path(&mut self, path: &Path) {
        self.entries.remove(path);
    }

    #[cfg(not(unix))]
    pub(super) fn evict_path(&mut self, _path: &Path) {}

    #[cfg(unix)]
    pub(super) fn evict_paths(&mut self, paths: &[PathBuf]) {
        for p in paths {
            self.entries.remove(p);
        }
    }

    #[cfg(not(unix))]
    pub(super) fn evict_paths(&mut self, _paths: &[PathBuf]) {}

    #[cfg(unix)]
    pub(super) fn evict_box_file(&mut self, box_file_id: &str) {
        self.entries.retain(|_, e| e.box_file_id != box_file_id);
    }

    #[cfg(not(unix))]
    pub(super) fn evict_box_file(&mut self, _box_file_id: &str) {}

    #[cfg(unix)]
    pub(super) fn prune_stale_blocks(&mut self, live_block_paths: &HashSet<PathBuf>) {
        self.entries
            .retain(|p, e| !e.is_block || live_block_paths.contains(p));
    }

    #[cfg(not(unix))]
    pub(super) fn prune_stale_blocks(&mut self, _live_block_paths: &HashSet<PathBuf>) {}

    #[cfg(unix)]
    fn reap_idle_and_stale(
        &mut self,
        active_readers: &HashSet<String>,
        live_block_paths: &HashSet<PathBuf>,
        now: std::time::Instant,
    ) -> bool {
        self.entries.retain(|path, entry| {
            if entry.is_block && !live_block_paths.contains(path) {
                return false;
            }
            let elapsed = now.saturating_duration_since(entry.last_used);
            if active_readers.contains(&entry.box_file_id) {
                elapsed <= READ_HANDLE_ACTIVE_TTL
            } else {
                elapsed < READ_HANDLE_IDLE_REAP_TTL
            }
        });
        if self.entries.is_empty() {
            self.reaper_scheduled = false;
            false
        } else {
            true
        }
    }
}

pub(super) fn pin_read_version_tag(
    expected_size: Option<i64>,
    expected_etag: Option<&str>,
    expected_sha1: Option<&str>,
) -> String {
    format!(
        "pin:{}:{}:{}",
        expected_size.unwrap_or(0),
        expected_etag.unwrap_or(""),
        expected_sha1.unwrap_or(""),
    )
}

#[cfg(unix)]
fn spawn_read_handle_reaper_if_needed(
    read_handles: &Arc<Mutex<ReadHandleCache>>,
    reaper_ctx: Option<(Weak<HydrationCacheManager>, tokio::runtime::Handle)>,
) {
    let Some((weak, rt)) = reaper_ctx else {
        read_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .reaper_scheduled = false;
        return;
    };
    rt.spawn(async move {
        loop {
            tokio::time::sleep(READ_HANDLE_IDLE_REAP_TTL).await;
            let Some(mgr) = weak.upgrade() else {
                return;
            };
            let active_readers = mgr.active_cloud_reader_ids();
            let live_blocks = mgr.live_block_paths();
            let keep_running = mgr
                .read_handles
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .reap_idle_and_stale(&active_readers, &live_blocks, std::time::Instant::now());
            if !keep_running {
                break;
            }
        }
    });
}

#[cfg(unix)]
fn read_file_slice_pread(file: &fs::File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    use std::os::unix::fs::FileExt;
    let mut total = 0usize;
    while total < buf.len() {
        match file.read_at(&mut buf[total..], offset + total as u64) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

#[cfg(unix)]
fn read_cached_block_slice(
    read_handles: &Arc<Mutex<ReadHandleCache>>,
    path: &Path,
    box_file_id: &str,
    version_tag: &str,
    offset: u64,
    want: usize,
    reaper_ctx: Option<(Weak<HydrationCacheManager>, tokio::runtime::Handle)>,
) -> io::Result<Vec<u8>> {
    let now = std::time::Instant::now();
    let cached = read_handles
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_if_fresh(path, version_tag, now);
    let file = match cached {
        Some(f) => f,
        None => {
            let opened = Arc::new(fs::File::open(path)?);
            let spawn_reaper = read_handles
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    path.to_path_buf(),
                    box_file_id.to_string(),
                    version_tag.to_string(),
                    true,
                    Arc::clone(&opened),
                    now,
                );
            if spawn_reaper {
                spawn_read_handle_reaper_if_needed(read_handles, reaper_ctx);
            }
            opened
        }
    };
    let mut tmp = vec![0u8; want];
    let n = read_file_slice_pread(&file, offset, &mut tmp)?;
    tmp.truncate(n);
    Ok(tmp)
}

#[cfg(not(unix))]
fn read_cached_block_slice(
    _read_handles: &Arc<Mutex<ReadHandleCache>>,
    path: &Path,
    _box_file_id: &str,
    _version_tag: &str,
    offset: u64,
    want: usize,
    _reaper_ctx: Option<(Weak<HydrationCacheManager>, tokio::runtime::Handle)>,
) -> io::Result<Vec<u8>> {
    let mut tmp = vec![0u8; want];
    let n = read_local_file_slice(path, offset, &mut tmp)?;
    tmp.truncate(n);
    Ok(tmp)
}

#[cfg(unix)]
fn read_cached_pin_slice(
    read_handles: &Arc<Mutex<ReadHandleCache>>,
    path: &Path,
    box_file_id: &str,
    version_tag: &str,
    offset: u64,
    want: usize,
    reaper_ctx: Option<(Weak<HydrationCacheManager>, tokio::runtime::Handle)>,
) -> io::Result<Option<Vec<u8>>> {
    let now = std::time::Instant::now();
    let cached = read_handles
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_if_fresh(path, version_tag, now);
    let file = match cached {
        Some(f) => f,
        None => {
            let f = match fs::File::open(path) {
                Ok(f) => f,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e),
            };
            if !f.metadata().map(|m| m.is_file()).unwrap_or(false) {
                return Ok(None);
            }
            let opened = Arc::new(f);
            let spawn_reaper = read_handles
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    path.to_path_buf(),
                    box_file_id.to_string(),
                    version_tag.to_string(),
                    false,
                    Arc::clone(&opened),
                    now,
                );
            if spawn_reaper {
                spawn_read_handle_reaper_if_needed(read_handles, reaper_ctx);
            }
            opened
        }
    };
    let mut tmp = vec![0u8; want];
    let n = read_file_slice_pread(&file, offset, &mut tmp)?;
    tmp.truncate(n);
    Ok(Some(tmp))
}

#[cfg(not(unix))]
fn read_cached_pin_slice(
    _read_handles: &Arc<Mutex<ReadHandleCache>>,
    path: &Path,
    _box_file_id: &str,
    _version_tag: &str,
    offset: u64,
    want: usize,
    _reaper_ctx: Option<(Weak<HydrationCacheManager>, tokio::runtime::Handle)>,
) -> io::Result<Option<Vec<u8>>> {
    if !path.is_file() {
        return Ok(None);
    }
    let mut tmp = vec![0u8; want];
    let n = read_local_file_slice(path, offset, &mut tmp)?;
    tmp.truncate(n);
    Ok(Some(tmp))
}

impl HydrationCacheManager {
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

    /// Async wrapper over [`Self::read_local_or_dirty_at`] that keeps SQLite + staging disk reads
    /// off Tokio worker threads.
    pub async fn read_local_or_dirty_at_async(
        self: &Arc<Self>,
        sync_root_id: i64,
        rel_path: String,
        offset: u64,
        want: usize,
    ) -> Result<Option<Vec<u8>>, HydrationError> {
        let mgr = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let mut buf = vec![0u8; want];
            match mgr.read_local_or_dirty_at(sync_root_id, &rel_path, offset, &mut buf)? {
                Some(n) => {
                    buf.truncate(n);
                    Ok(Some(buf))
                }
                None => Ok(None),
            }
        })
        .await
        .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))?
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
        let (dirty, pin) =
            self.store
                .get_online_file_overlay(spec.sync_root_id, &spec.box_file_id, &norm_rel)?;
        self.read_at_for_caller_with_overlay(
            spec,
            offset,
            buf,
            caller_comm,
            dirty.as_ref(),
            pin.as_ref(),
        )
        .await
    }

    /// Overlay-aware variant of [`Self::read_at_for_caller`] using pre-fetched `(dirty, pinned)`
    /// rows (e.g. from `OnlineOverlayIndex`) to avoid per-read SQLite queries on hot FUSE reads.
    pub async fn read_at_for_caller_with_overlay(
        self: &Arc<Self>,
        spec: &RemoteFileSpec,
        offset: u64,
        buf: &mut [u8],
        caller_comm: Option<&str>,
        dirty_override: Option<&DirtyStagingFile>,
        pinned_override: Option<&PinnedItem>,
    ) -> Result<usize, HydrationError> {
        if buf.is_empty() {
            return Ok(0);
        }
        let bytes = self
            .read_vec_for_caller_with_overlay(
                spec,
                offset,
                buf.len(),
                caller_comm,
                dirty_override,
                pinned_override,
            )
            .await?;
        let n = bytes.len().min(buf.len());
        buf[..n].copy_from_slice(&bytes[..n]);
        Ok(n)
    }

    /// Overlay-aware read returning an owned `Vec<u8>` directly (eliminating duplicate buffer
    /// allocation and `memcpy` on single-block FUSE cache hits while executing zero SQLite queries).
    pub async fn read_vec_for_caller_with_overlay(
        self: &Arc<Self>,
        spec: &RemoteFileSpec,
        offset: u64,
        want: usize,
        caller_comm: Option<&str>,
        dirty_override: Option<&DirtyStagingFile>,
        pinned_override: Option<&PinnedItem>,
    ) -> Result<Vec<u8>, HydrationError> {
        if want == 0 {
            return Ok(Vec::new());
        }

        let norm_rel = normalize_rel(&spec.rel_path);

        // 1. Dirty staging override (always authoritative for local uncommitted edits).
        if let Some(dirty) = dirty_override {
            let stg_path = PathBuf::from(&dirty.staging_path);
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
                return Ok(bytes);
            }
        }

        if offset >= spec.size || spec.size == 0 {
            return Ok(Vec::new());
        }

        // 2. Pinned offline copy (if already hydrated with matching etag).
        if let Some(pin) = pinned_override {
            if pin.hydrated {
                let etag_matches = match (&pin.expected_etag, &spec.etag) {
                    (Some(pe), Some(se)) => pe == se,
                    _ => true,
                };
                if etag_matches {
                    if let Some(ref p_str) = pin.pinned_path {
                        let p_path = PathBuf::from(p_str);
                        let read_handles = Arc::clone(&self.read_handles);
                        let box_id = spec.box_file_id.clone();
                        let version_tag = pin_read_version_tag(
                            pin.expected_size,
                            pin.expected_etag.as_deref(),
                            pin.expected_sha1.as_deref(),
                        );
                        let reaper_ctx = self.read_handle_reaper_ctx();
                        let read_opt =
                            tokio::task::spawn_blocking(move || -> io::Result<Option<Vec<u8>>> {
                                read_cached_pin_slice(
                                    &read_handles,
                                    &p_path,
                                    &box_id,
                                    &version_tag,
                                    offset,
                                    want,
                                    reaper_ctx,
                                )
                            })
                            .await
                            .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
                        if let Some(bytes) = read_opt {
                            return Ok(bytes);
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
        let max_readable = (spec.size - offset).min(want as u64) as usize;
        if max_readable == 0 {
            return Ok(Vec::new());
        }
        let block_size = self.config.block_size_bytes;
        let first_block_idx = offset / block_size;
        let last_block_idx =
            offset.saturating_add((max_readable as u64).saturating_sub(1)) / block_size;

        // Fast single-block path (99%+ of 128 KiB FUSE reads inside 4 MiB blocks): return the
        // `Vec<u8>` directly without allocating & copying through a second buffer.
        if first_block_idx == last_block_idx {
            let in_block_offset = (offset % block_size) as usize;
            let bytes = self
                .read_vec_from_single_block(spec, first_block_idx, in_block_offset, max_readable)
                .await?;
            let copied = bytes.len();
            if copied > 0
                && (first_block_idx >= 1
                    || (in_block_offset as u64)
                        .saturating_add(copied as u64)
                        .saturating_mul(2)
                        >= block_size)
            {
                self.maybe_prefetch_next_block(spec, first_block_idx.saturating_add(1));
            }
            return Ok(bytes);
        }

        let mut out = vec![0u8; max_readable];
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

            let chunk = self
                .read_vec_from_single_block(spec, block_idx, in_block_offset, want_from_block)
                .await?;
            let copied = chunk.len().min(want_from_block);
            if copied == 0 {
                break;
            }
            out[total_copied..total_copied + copied].copy_from_slice(&chunk[..copied]);
            if block_idx >= 1
                || (in_block_offset as u64)
                    .saturating_add(copied as u64)
                    .saturating_mul(2)
                    >= block_size
            {
                self.maybe_prefetch_next_block(spec, block_idx.saturating_add(1));
            }
            total_copied += copied;
            if copied < want_from_block {
                break;
            }
        }

        out.truncate(total_copied);
        Ok(out)
    }

    async fn read_vec_from_single_block(
        &self,
        spec: &RemoteFileSpec,
        block_idx: u64,
        in_block_offset: usize,
        want: usize,
    ) -> Result<Vec<u8>, HydrationError> {
        if want == 0 {
            return Ok(Vec::new());
        }
        let Some((block_start, block_end_inclusive, expected_len)) =
            single_block_byte_bounds(spec.size, self.config.block_size_bytes, block_idx)
        else {
            return Ok(Vec::new());
        };
        let etag_tag = sanitize_etag_tag(spec.etag.as_deref());
        let key = BlockKey {
            box_file_id: spec.box_file_id.clone(),
            etag_tag,
            block_idx,
        };

        loop {
            // Fast path: check if block is already on disk in the LRU pool, or wait if in-flight.
            enum LookupAction {
                Hit {
                    hit_key: BlockKey,
                    path: PathBuf,
                    refresh_mtime: bool,
                },
                Wait(watch::Receiver<Option<Result<Bytes, ()>>>),
                Fetch(InFlightBlockTx),
            }

            // Acquire `migration_lock.read_owned()` BEFORE reading `entry.path` from `pool` so
            // `move_cache_dir` cannot relocate the `.blk` file between lookup and read. Drop it
            // immediately on `Wait`/`Fetch` so slow network I/O never blocks cache migration.
            let mig_guard = Arc::clone(&self.migration_lock).read_owned().await;
            let action = {
                let mut pool = self.lock_pool();
                if let Some(hit_key) = pool.resolve_block0_hit_key(&key) {
                    let existing_path = pool.blocks.get(&hit_key).expect("resolved").path.clone();
                    pool.next_seq = pool.next_seq.wrapping_add(1);
                    let seq = pool.next_seq;
                    let entry = pool.blocks.get_mut(&hit_key).expect("checked above");
                    let prev_idle = entry.touch(Instant::now());
                    entry.lru_seq = seq;
                    entry.active_readers += 1;
                    LookupAction::Hit {
                        hit_key,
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
                    hit_key,
                    path,
                    refresh_mtime,
                } => {
                    let reader_guard = OwnedActiveBlockReaderGuard {
                        pool: Arc::clone(&self.pool),
                        key: hit_key.clone(),
                    };
                    let failed_path = path.clone();
                    let read_handles = Arc::clone(&self.read_handles);
                    let box_id = hit_key.box_file_id.clone();
                    let version_tag = format!("blk:{}:{}", hit_key.etag_tag, hit_key.block_idx);
                    let reaper_ctx = self.read_handle_reaper_ctx();
                    let read_res = tokio::task::spawn_blocking(move || -> io::Result<Vec<u8>> {
                        let _mig = mig_guard;
                        let _reader = reader_guard;
                        let bytes = read_cached_block_slice(
                            &read_handles,
                            &path,
                            &box_id,
                            &version_tag,
                            in_block_offset as u64,
                            want,
                            reaper_ctx,
                        )?;
                        if refresh_mtime {
                            let _ = OpenOptions::new()
                                .write(true)
                                .open(&path)
                                .and_then(|f| f.set_modified(SystemTime::now()));
                        }
                        Ok(bytes)
                    })
                    .await
                    .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))?;
                    match read_res {
                        Ok(bytes) => return Ok(bytes),
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {
                            self.evict_read_handle_for_path(&failed_path);
                            // Backing `.blk` file was removed externally; drop stale pool entry
                            // only if it still points to `failed_path`, then re-fetch.
                            let mut pool = self.lock_pool();
                            if pool
                                .blocks
                                .get(&hit_key)
                                .is_some_and(|e| e.path == failed_path)
                            {
                                let _ = pool.remove_block(&hit_key);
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
                                return Ok(Vec::new());
                            }
                            let avail = (data.len() - in_block_offset).min(want);
                            return Ok(data[in_block_offset..in_block_offset + avail].to_vec());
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
                                return Ok(Vec::new());
                            }
                            let avail = (data.len() - in_block_offset).min(want);
                            return Ok(data[in_block_offset..in_block_offset + avail].to_vec());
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
        let Some((next_start, next_end, expected_len)) =
            single_block_byte_bounds(spec.size, block_size, next_block_idx)
        else {
            return;
        };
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
            if status == StatusCode::RANGE_NOT_SATISFIABLE && block_start < spec.size {
                self.evict_read_handles_for_file(&spec.box_file_id);
                self.invalidate_file_blocks_except_etag(&spec.box_file_id, None);
                return Err(changed_while_reading(spec, block_start));
            }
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
                self.evict_read_handles_for_file(&spec.box_file_id);
                self.invalidate_file_blocks_except_etag(&spec.box_file_id, resp_etag.as_deref());
                // Never stitch block N of v2 onto blocks 0..N-1 of v1, and never re-download
                // O(N^2) bytes from offset 0 on every chunk when a remote file changed mid-stream.
                // The reader was told the old size, so a version of another size would arrive cut.
                if block_start > 0
                    || resp_etag.is_none()
                    || size_of_whole_file(&resp) != Some(spec.size)
                {
                    return Err(changed_while_reading(spec, block_start));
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
                let read_handles_for_write = Arc::clone(&self.read_handles);
                let blk_dir_for_write = blk_dir.clone();
                let blk_path_for_write = blk_path.clone();
                let data_for_write = data.clone();
                let store_key = BlockKey {
                    box_file_id: key.box_file_id.clone(),
                    etag_tag: effective_etag_tag,
                    block_idx: key.block_idx,
                };
                let stale_block0_etag = (store_key.block_idx == 0
                    && store_key.etag_tag != key.etag_tag)
                    .then(|| key.etag_tag.clone());

                let write_res = tokio::task::spawn_blocking(move || -> io::Result<()> {
                    let _mig = mig_guard;
                    if !evicted_paths.is_empty() {
                        read_handles_for_write
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .evict_paths(&evicted_paths);
                    }
                    for p in evicted_paths {
                        let _ = fs::remove_file(p);
                    }
                    if cancelled.load(Ordering::Acquire) {
                        return Ok(());
                    }
                    read_handles_for_write
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .evict_path(&blk_path_for_write);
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
                            if let Some(old_tag) = stale_block0_etag {
                                pool.observed_etags.insert(
                                    (store_key.box_file_id.clone(), old_tag),
                                    store_key.etag_tag.clone(),
                                );
                            }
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
                        read_handles_for_write
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .evict_path(&blk_path_for_write);
                        let _ = fs::remove_file(&blk_path_for_write);
                    } else if let Some(old_path) = prev_to_unlink {
                        read_handles_for_write
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .evict_path(&old_path);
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
}

fn changed_while_reading(spec: &RemoteFileSpec, offset: u64) -> HydrationError {
    HydrationError::Io(io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "remote Box file '{}' changed version mid-read at offset {offset}; reopen to read consistent version",
            spec.rel_path
        ),
    ))
}

/// Size of the file behind an answer that may hold only a part of it, when the answer tells.
fn size_of_whole_file(resp: &reqwest::Response) -> Option<u64> {
    if resp.status() != StatusCode::PARTIAL_CONTENT {
        return resp.content_length();
    }
    let range = resp.headers().get(CONTENT_RANGE)?.to_str().ok()?;
    range.rsplit_once('/')?.1.trim().parse().ok()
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

pub(super) async fn download_remote_to_local_verified(
    client: &BoxApiClient,
    req: &VerifiedRemoteDownloadRequest<'_>,
) -> Result<(), HydrationError> {
    ensure_dir_0700_with_policy(req.dir, req.strict_perms)?;
    let tmp_path = req.dir.join(format!(
        ".{}.tmp.{}",
        req.target_path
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
            .download_file_range(req.box_file_id, range_start, req.expected_etag)
            .await
        {
            Ok(r) => r,
            Err(err) => break Err(HydrationError::Api(err)),
        };

        let status = resp.status();
        if status == StatusCode::RANGE_NOT_SATISFIABLE
            && actual_size == req.expected_size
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

    if actual_size != req.expected_size {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(HydrationError::Transfer(TransferError::SizeMismatch {
            rel_path: req.rel_path.to_string(),
            expected: req.expected_size,
            actual: actual_size,
        }));
    }

    let actual_sha1 = hex::encode(hasher.finalize().as_ref());
    if let Some(exp_sha1) = req.expected_sha1 {
        if !exp_sha1.eq_ignore_ascii_case(&actual_sha1) {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(HydrationError::Transfer(TransferError::ChecksumMismatch {
                rel_path: req.rel_path.to_string(),
                expected: exp_sha1.to_string(),
                actual: actual_sha1,
            }));
        }
    }

    if let Some(ts) = req
        .content_modified_at
        .and_then(parse_rfc3339_to_system_time)
    {
        if let Ok(std_f) = OpenOptions::new().write(true).open(&tmp_path) {
            let _ = std_f.set_modified(ts);
        }
    }
    apply_staging_perms(&tmp_path, req.strict_perms)?;
    let target_path = req.target_path.to_path_buf();
    tokio::task::spawn_blocking(move || rename_with_lock_retry(&tmp_path, &target_path))
        .await
        .map_err(|e| HydrationError::Io(io::Error::other(e.to_string())))??;
    let _ = tmp_cleanup_guard.take();
    Ok(())
}

/// Computes `(block_start, block_end_inclusive, expected_len)` for `block_idx` inside a file of
/// `file_size` bytes without overflowing `u64` near `u64::MAX`.
fn single_block_byte_bounds(
    file_size: u64,
    block_size: u64,
    block_idx: u64,
) -> Option<(u64, u64, usize)> {
    if block_size == 0 {
        return None;
    }
    let block_start = block_idx.checked_mul(block_size)?;
    if block_start >= file_size {
        return None;
    }
    let block_end_inclusive = block_start
        .saturating_add(block_size.saturating_sub(1))
        .min(file_size - 1);
    let expected_len = usize::try_from(block_end_inclusive - block_start + 1).ok()?;
    Some((block_start, block_end_inclusive, expected_len))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthError, AuthProvider};
    use crate::box_api::BoxApiConfig;
    use crate::db::{StateStore, SyncMode};
    use crate::hydration::HydrationConfig;
    use crate::paths::AppPaths;
    use crate::startup::{initialize_sync_root, MountTable};
    use async_trait::async_trait;
    use tempfile::TempDir;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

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

    #[test]
    fn test_single_block_byte_bounds_saturates_near_u64_max() {
        // Power-of-two 4 MiB block right at the end of a `u64::MAX`-byte file.
        let blk_4m = 4 * 1024 * 1024u64;
        let last_idx = u64::MAX / blk_4m;
        let last_start = last_idx * blk_4m;
        assert_eq!(
            single_block_byte_bounds(u64::MAX, blk_4m, last_idx),
            Some((last_start, u64::MAX - 1, (blk_4m - 1) as usize))
        );

        // Non-power-of-two block size whose `block_start + block_size` overflows `u64`.
        let blk_10 = 10u64;
        let idx_10 = u64::MAX / blk_10;
        let start_10 = idx_10 * blk_10;
        assert_eq!(
            single_block_byte_bounds(u64::MAX, blk_10, idx_10),
            Some((start_10, u64::MAX - 1, 5))
        );

        // Out-of-bounds, zero-size, or overflowing block index return None cleanly.
        assert_eq!(
            single_block_byte_bounds(u64::MAX, blk_4m, last_idx + 1),
            None
        );
        assert_eq!(single_block_byte_bounds(100, 0, 0), None);
        assert_eq!(single_block_byte_bounds(0, blk_4m, 0), None);
    }

    #[tokio::test]
    async fn test_read_at_near_u64_max_does_not_overflow() {
        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
        app_paths.ensure_dirs().unwrap();
        let store = Arc::new(StateStore::open_in_app_paths(&app_paths).unwrap());
        let mount_dir = tmp.path().join("BoxMount");
        let mounts = MountTable::from_mount_points(["/"]);
        let root = initialize_sync_root(
            &store,
            &mounts,
            "1000",
            "CloudBox",
            SyncMode::OnlineOnly,
            &mount_dir,
            None,
        )
        .unwrap();

        let blk_size = 16u64;
        let file_size = u64::MAX;
        let last_idx = file_size / blk_size;
        let block_start = last_idx * blk_size;
        let block_end = file_size - 1;
        let tail_payload = b"0123456789abcde"; // 15 bytes: [0xffff..fff0 ..= 0xffff..fffe]
        assert_eq!(tail_payload.len() as u64, block_end - block_start + 1);

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/2.0/files/huge-max/content"))
            .respond_with(
                ResponseTemplate::new(206)
                    .insert_header("ETag", "\"etag-huge\"")
                    .insert_header(
                        "Content-Range",
                        format!("bytes {block_start}-{block_end}/{file_size}"),
                    )
                    .set_body_bytes(tail_payload.as_slice()),
            )
            .mount(&server)
            .await;

        let client = Arc::new(
            BoxApiClient::new(
                Arc::new(DummyAuth),
                BoxApiConfig {
                    api_base_url: server.uri(),
                    upload_base_url: server.uri(),
                    max_retries: 0,
                    base_retry_delay: Duration::from_millis(1),
                    request_timeout: Duration::from_secs(10),
                },
            )
            .unwrap(),
        );
        let cfg = HydrationConfig {
            block_size_bytes: blk_size,
            ..HydrationConfig::default()
        };
        let mgr = HydrationCacheManager::open(app_paths, store, client, cfg).unwrap();

        let spec = RemoteFileSpec {
            sync_root_id: root.id,
            box_file_id: "huge-max".to_string(),
            parent_box_id: root.box_folder_id.clone(),
            rel_path: "huge.bin".to_string(),
            size: file_size,
            sha1: None,
            etag: Some("etag-huge".to_string()),
            content_modified_at: None,
        };
        let mut buf = [0u8; 4];
        let n = mgr
            .read_at(&spec, block_start + 11, &mut buf)
            .await
            .unwrap();
        assert_eq!(n, 4);
        assert_eq!(&buf, b"bcde");
    }

    #[tokio::test]
    async fn test_read_handle_cache_reuses_evicts_on_close_and_invalidates_updated_pin() {
        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join(".AppImage.home"));
        app_paths.ensure_dirs().unwrap();
        let store = Arc::new(StateStore::open_in_app_paths(&app_paths).unwrap());
        let mount_dir = tmp.path().join("BoxMount");
        let mounts = MountTable::from_mount_points(["/"]);
        let root = initialize_sync_root(
            &store,
            &mounts,
            "1000",
            "CloudBox",
            SyncMode::OnlineOnly,
            &mount_dir,
            None,
        )
        .unwrap();

        let payload_v1: Vec<u8> = (0u8..=255).cycle().take(1024).collect();
        let payload_v2: Vec<u8> = (100u8..=255).cycle().take(1024).collect();
        let mut h1 = FastSha1::new();
        h1.update(&payload_v1);
        let sha1_v1 = hex::encode(h1.finalize().as_ref());
        let mut h2 = FastSha1::new();
        h2.update(&payload_v2);
        let sha1_v2 = hex::encode(h2.finalize().as_ref());

        let server = MockServer::start().await;
        let payload_v1_c = payload_v1.clone();
        Mock::given(method("GET"))
            .and(path("/2.0/files/f-blk-reuse/content"))
            .respond_with(
                ResponseTemplate::new(206)
                    .insert_header("ETag", "\"1\"")
                    .insert_header("Content-Range", "bytes 0-1023/1024")
                    .set_body_bytes(payload_v1_c),
            )
            .mount(&server)
            .await;

        let payload_v1_pin = payload_v1.clone();
        Mock::given(method("GET"))
            .and(path("/2.0/files/f-pin-reuse/content"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("ETag", "\"1\"")
                    .set_body_bytes(payload_v1_pin),
            )
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/api/2.0/files/f-pin-reuse/content"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "entries": [{
                    "type": "file",
                    "id": "f-pin-reuse",
                    "name": "pinned.bin",
                    "etag": "2",
                    "sha1": sha1_v2,
                    "size": payload_v2.len(),
                    "content_modified_at": "2026-01-02T00:00:00Z",
                    "parent": { "type": "folder", "id": root.box_folder_id }
                }]
            })))
            .mount(&server)
            .await;

        let client = Arc::new(
            BoxApiClient::new(
                Arc::new(DummyAuth),
                BoxApiConfig {
                    api_base_url: server.uri(),
                    upload_base_url: server.uri(),
                    max_retries: 0,
                    base_retry_delay: Duration::from_millis(1),
                    request_timeout: Duration::from_secs(10),
                },
            )
            .unwrap(),
        );
        let mgr = HydrationCacheManager::open(
            app_paths,
            Arc::clone(&store),
            client,
            HydrationConfig {
                block_size_bytes: 4096,
                ..HydrationConfig::default()
            },
        )
        .unwrap();

        // 1. Consecutive reads on a cached `.blk` file reuse 1 handle and drop it on reader close.
        let blk_spec = RemoteFileSpec {
            sync_root_id: root.id,
            box_file_id: "f-blk-reuse".to_string(),
            parent_box_id: root.box_folder_id.clone(),
            rel_path: "stream.bin".to_string(),
            size: payload_v1.len() as u64,
            sha1: Some(sha1_v1.clone()),
            etag: Some("1".to_string()),
            content_modified_at: None,
        };
        mgr.register_open_cloud_reader("f-blk-reuse");
        let mut slice = vec![0u8; 128];
        // First read populates block 0 from Box.
        assert_eq!(mgr.read_at(&blk_spec, 0, &mut slice).await.unwrap(), 128);
        assert_eq!(slice, &payload_v1[0..128]);
        // Subsequent reads hit disk block 0 and reuse a single cached handle on Unix.
        for chunk in 1..4usize {
            let off = (chunk * 128) as u64;
            assert_eq!(mgr.read_at(&blk_spec, off, &mut slice).await.unwrap(), 128);
            assert_eq!(slice, &payload_v1[chunk * 128..(chunk + 1) * 128]);
        }
        #[cfg(unix)]
        assert_eq!(
            mgr.cached_read_handle_count(),
            1,
            "consecutive reads from one .blk file must reuse a single cached handle"
        );
        mgr.unregister_open_cloud_reader("f-blk-reuse");
        assert_eq!(
            mgr.cached_read_handle_count(),
            0,
            "closing the last open cloud reader must immediately drop cached read handles"
        );

        // 2. Pinned `.pin` file reuses a cached read handle, and updating via MoveToPin
        //    invalidates the cached handle so updated v2 bytes are served immediately.
        let pin_spec_v1 = RemoteFileSpec {
            sync_root_id: root.id,
            box_file_id: "f-pin-reuse".to_string(),
            parent_box_id: root.box_folder_id.clone(),
            rel_path: "pinned.bin".to_string(),
            size: payload_v1.len() as u64,
            sha1: Some(sha1_v1),
            etag: Some("1".to_string()),
            content_modified_at: None,
        };
        let pinned = mgr.pin_file_offline(&pin_spec_v1).await.unwrap();
        assert!(pinned.hydrated);
        #[cfg(unix)]
        let pin_path = PathBuf::from(pinned.pinned_path.expect("pinned_path"));
        mgr.register_open_cloud_reader("f-pin-reuse");
        for chunk in 0..3usize {
            let off = (chunk * 128) as u64;
            assert_eq!(
                mgr.read_at(&pin_spec_v1, off, &mut slice).await.unwrap(),
                128
            );
            assert_eq!(slice, &payload_v1[chunk * 128..(chunk + 1) * 128]);
        }
        #[cfg(unix)]
        {
            assert_eq!(mgr.cached_read_handle_count(), 1);
            assert!(mgr.has_cached_pin_read_handle(
                &pin_path,
                pinned.expected_size,
                pinned.expected_etag.as_deref(),
                pinned.expected_sha1.as_deref(),
            ));
        }

        // Edit and flush the pinned file (MoveToPin overwrites `pin_path` with v2).
        let w = mgr
            .open_writable_existing(&pin_spec_v1, true)
            .await
            .unwrap();
        w.write_at(0, &payload_v2).unwrap();
        w.sync_and_close().unwrap();
        mgr.flush_dirty_file(root.id, "pinned.bin").await.unwrap();

        let pin_spec_v2 = RemoteFileSpec {
            size: payload_v2.len() as u64,
            sha1: Some(sha1_v2),
            etag: Some("2".to_string()),
            ..pin_spec_v1
        };
        assert_eq!(mgr.read_at(&pin_spec_v2, 0, &mut slice).await.unwrap(), 128);
        assert_eq!(
            slice,
            &payload_v2[0..128],
            "updated pinned file must never serve stale bytes from an invalidated handle"
        );
        mgr.unregister_open_cloud_reader("f-pin-reuse");
        assert_eq!(mgr.cached_read_handle_count(), 0);

        // 3. Unreferenced reads (no open cloud reader) still reap back to 0 handles on idle.
        assert_eq!(
            mgr.read_at(&pin_spec_v2, 128, &mut slice).await.unwrap(),
            128
        );
        assert_eq!(slice, &payload_v2[128..256]);
        #[cfg(unix)]
        {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
            while mgr.cached_read_handle_count() > 0 {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "unreferenced cached read handle did not reap after idle"
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}
