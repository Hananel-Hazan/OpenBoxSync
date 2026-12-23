pub use crate::box_api::BandwidthLimiter;
use crate::box_api::{
    BoxApiClient, BoxApiError, BoxEntry, PlanPartInput, UploadPlanResponse, UploadSession,
    UploadSessionEndpoints, UploadedPart,
};
use crate::db::{
    format_utc, ActivityLevel, DbError, NewActivityEntry, StateStore, TransferDirection,
    TransferSession,
};
use crate::platform::{file_identity_for_path, rename_with_lock_retry, to_os_fs_path};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bytes::Bytes;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use futures_util::stream::FuturesUnordered;
use futures_util::StreamExt;
use reqwest::StatusCode;
use ring::digest::{self as ring_digest, Context as RingDigestContext};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{self, Read as StdRead, Seek as StdSeek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub const DEFAULT_CHUNKED_THRESHOLD_BYTES: u64 = 20 * 1024 * 1024;
pub const DEFAULT_HASH_BUFFER_BYTES: usize = 256 * 1024;
pub const DEFAULT_PART_UPLOAD_CONCURRENCY: usize = 3;
pub const ACTIVITY_CATEGORY_FILE_UPLOADED: &str = "file_uploaded";
pub const ACTIVITY_CATEGORY_FILE_DOWNLOADED: &str = "file_downloaded";

const MIN_POOLED_CHUNK_BUFFER_BYTES: usize = 512 * 1024;
const MAX_POOLED_CHUNK_BUFFER_BYTES: usize = 32 * 1024 * 1024;
const MAX_POOLED_CHUNK_BUFFERS: usize = 12;
const MAX_POOLED_CHUNK_POOL_BYTES: usize = 96 * 1024 * 1024;

#[derive(Default)]
struct ChunkBufferPool {
    buffers: Vec<Vec<u8>>,
    total_capacity_bytes: usize,
    last_used_at: Option<std::time::Instant>,
}

static CHUNK_BUFFER_POOL: OnceLock<std::sync::Mutex<ChunkBufferPool>> = OnceLock::new();

fn chunk_buffer_pool() -> &'static std::sync::Mutex<ChunkBufferPool> {
    CHUNK_BUFFER_POOL.get_or_init(|| {
        std::sync::Mutex::new(ChunkBufferPool {
            buffers: Vec::with_capacity(MAX_POOLED_CHUNK_BUFFERS),
            total_capacity_bytes: 0,
            last_used_at: None,
        })
    })
}

fn take_chunk_buffer_from_pool(len: usize) -> Vec<u8> {
    if (MIN_POOLED_CHUNK_BUFFER_BYTES..=MAX_POOLED_CHUNK_BUFFER_BYTES).contains(&len) {
        let mut pool = chunk_buffer_pool()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        pool.last_used_at = Some(std::time::Instant::now());
        if let Some(idx) = pool
            .buffers
            .iter()
            .rposition(|b| b.capacity() >= len && b.capacity() <= len.saturating_mul(2))
        {
            let mut buf = pool.buffers.swap_remove(idx);
            pool.total_capacity_bytes = pool.total_capacity_bytes.saturating_sub(buf.capacity());
            buf.resize(len, 0);
            return buf;
        }
    }
    vec![0u8; len]
}

fn recycle_chunk_bytes_to_pool(bytes: Bytes) {
    let len = bytes.len();
    if !(MIN_POOLED_CHUNK_BUFFER_BYTES..=MAX_POOLED_CHUNK_BUFFER_BYTES).contains(&len) {
        return;
    }
    let Ok(bm) = bytes.try_into_mut() else {
        return;
    };
    let mut vec = Vec::<u8>::from(bm);
    let cap = vec.capacity();
    if !(MIN_POOLED_CHUNK_BUFFER_BYTES..=MAX_POOLED_CHUNK_BUFFER_BYTES).contains(&cap) {
        return;
    }
    vec.clear();
    let mut pool = chunk_buffer_pool()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    pool.last_used_at = Some(std::time::Instant::now());
    if pool.buffers.len() < MAX_POOLED_CHUNK_BUFFERS
        && pool.total_capacity_bytes.saturating_add(cap) <= MAX_POOLED_CHUNK_POOL_BYTES
    {
        pool.total_capacity_bytes = pool.total_capacity_bytes.saturating_add(cap);
        pool.buffers.push(vec);
    }
}

/// Releases all pooled large transfer buffers back to the global allocator (called when heavy
/// upload bursts drain idle or streaming backup units yield/finish so daemon RSS stays low).
pub fn clear_chunk_buffer_pool() -> usize {
    if let Some(lock) = CHUNK_BUFFER_POOL.get() {
        let mut pool = lock.lock().unwrap_or_else(|e| e.into_inner());
        let count = pool.buffers.len();
        if count > 0 {
            pool.buffers.clear();
            pool.buffers.shrink_to_fit();
            pool.total_capacity_bytes = 0;
        }
        return count;
    }
    0
}

/// Evicts pooled transfer buffers once the pool has sat unused for at least `max_idle`, returning
/// `true` if any buffers were released so callers can force cross-thread allocator purging.
pub fn evict_idle_chunk_buffer_pool(max_idle: Duration) -> bool {
    if let Some(lock) = CHUNK_BUFFER_POOL.get() {
        let mut pool = lock.lock().unwrap_or_else(|e| e.into_inner());
        if !pool.buffers.is_empty()
            && pool
                .last_used_at
                .is_none_or(|last| last.elapsed() >= max_idle)
        {
            pool.buffers.clear();
            pool.buffers.shrink_to_fit();
            pool.total_capacity_bytes = 0;
            return true;
        }
    }
    false
}

/// Returns `(pooled_buffer_count, total_pooled_capacity_bytes)` for diagnostics and tests.
pub fn chunk_buffer_pool_stats() -> (usize, usize) {
    if let Some(lock) = CHUNK_BUFFER_POOL.get() {
        let pool = lock.lock().unwrap_or_else(|e| e.into_inner());
        return (pool.buffers.len(), pool.total_capacity_bytes);
    }
    (0, 0)
}

/// Formats a byte count into a compact human-readable string (e.g. `52.3 KB`, `512.0 MiB`, `7.65 GiB`).
pub fn format_human_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Parses persisted upload session part state (`PersistedUploadState` or legacy `Vec<UploadedPart>`)
/// and returns `(completed_parts_count, completed_bytes)`.
pub fn summarize_persisted_upload_parts(raw: &str) -> (usize, u64) {
    let parts: Vec<UploadedPart> =
        if let Ok(state) = serde_json::from_str::<PersistedUploadState>(raw) {
            state.parts
        } else {
            serde_json::from_str::<Vec<UploadedPart>>(raw).unwrap_or_default()
        };
    let bytes: u64 = parts.iter().map(|p| p.size).sum();
    (parts.len(), bytes)
}
/// Cap per-file in-flight chunk upload bytes (`128 MiB`) so `8 MiB` / `16 MiB` parts keep full
/// `3`-stream concurrency while `64 MiB` parts on multi-GB (`20+ GiB`) files still drive `2`
/// parallel HTTP upload streams instead of collapsing to a single-stream TCP bottleneck.
pub const MAX_IN_FLIGHT_UPLOAD_PART_BYTES: u64 = 128 * 1024 * 1024;

/// Process-wide chunked upload RAM budget (`576 MiB` = `9 × 64 MiB`) shared across all concurrent
/// heavy-lane workers. Permits `8` simultaneous `64 MiB` chunk PUT streams (`4` workers × `2`) plus
/// `1` overlapped read+SHA-1 chunk without allowing 4 workers to accumulate `1+ GiB` of queued
/// `64 MiB` lookahead buffers.
pub const MAX_GLOBAL_CHUNK_UPLOAD_BUFFER_MIB: u32 = 576;

static GLOBAL_CHUNK_UPLOAD_MEM_SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();

fn global_chunk_upload_mem_semaphore() -> Arc<Semaphore> {
    Arc::clone(
        GLOBAL_CHUNK_UPLOAD_MEM_SEM
            .get_or_init(|| Arc::new(Semaphore::new(MAX_GLOBAL_CHUNK_UPLOAD_BUFFER_MIB as usize))),
    )
}

pub(crate) fn chunk_memory_permits_for_bytes(len: u64) -> u32 {
    len.div_ceil(1024 * 1024)
        .clamp(1, u64::from(MAX_GLOBAL_CHUNK_UPLOAD_BUFFER_MIB)) as u32
}

pub(crate) fn effective_part_upload_concurrency(configured: usize, part_size: u64) -> usize {
    let configured = configured.max(1);
    if part_size == 0 {
        return configured;
    }
    let budget_slots = (MAX_IN_FLIGHT_UPLOAD_PART_BYTES / part_size).max(1) as usize;
    configured.min(budget_slots)
}

/// Scales the single-pass chunk producer lookahead depth by `part_size`: `<= 8 MiB` parts keep a
/// 2-slot queue to saturate 3-stream uploads, while `>= 16 MiB` parts use a 1-slot queue so
/// multi-GB `64 MiB` uploads do not pin extra `64 MiB` buffers waiting behind network I/O.
pub(crate) fn effective_single_pass_lookahead(part_size: u64) -> usize {
    if part_size >= 16 * 1024 * 1024 {
        1
    } else {
        SINGLE_PASS_CHUNK_LOOKAHEAD
    }
}

#[derive(Debug, Error)]
pub enum TransferError {
    #[error("Box API error: {0}")]
    Api(#[from] BoxApiError),

    #[error("database error: {0}")]
    Db(#[from] DbError),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("checksum mismatch for {rel_path}: expected {expected}, got {actual}")]
    ChecksumMismatch {
        rel_path: String,
        expected: String,
        actual: String,
    },

    #[error("size mismatch for {rel_path}: expected {expected} bytes, got {actual} bytes")]
    SizeMismatch {
        rel_path: String,
        expected: u64,
        actual: u64,
    },

    #[error("invalid upload session assembly for {rel_path}: {detail}")]
    InvalidAssembly { rel_path: String, detail: String },

    #[error("local source file changed while uploading {rel_path}: {detail}")]
    LocalFileChangedDuringTransfer { rel_path: String, detail: String },
}

impl TransferError {
    /// Returns `true` when this error reflects a transient local source-file race (vanished,
    /// unreadable, replaced by a non-regular entry, or actively modified during read) that should
    /// skip this file cleanly and retry on the next scan without aborting the enclosing root sync.
    pub fn is_skippable_local_source_error(&self) -> bool {
        match self {
            Self::LocalFileChangedDuringTransfer { .. } => true,
            Self::Io(err) => matches!(
                err.kind(),
                io::ErrorKind::NotFound
                    | io::ErrorKind::PermissionDenied
                    | io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::InvalidInput
                    | io::ErrorKind::IsADirectory
                    | io::ErrorKind::NotADirectory
            ),
            _ => false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TransferConfig {
    pub chunked_threshold_bytes: u64,
    pub hash_buffer_bytes: usize,
    pub part_upload_concurrency: usize,
    pub enable_delta_plan: bool,
}

impl Default for TransferConfig {
    fn default() -> Self {
        Self {
            chunked_threshold_bytes: DEFAULT_CHUNKED_THRESHOLD_BYTES,
            hash_buffer_bytes: DEFAULT_HASH_BUFFER_BYTES,
            part_upload_concurrency: DEFAULT_PART_UPLOAD_CONCURRENCY,
            enable_delta_plan: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartHash {
    pub offset: u64,
    pub size: u64,
    pub sha1_base64: String,
    pub sha1_hex: String,
    pub sha512_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileHashManifest {
    pub total_size: u64,
    pub part_size: u64,
    pub file_sha1_base64: String,
    pub file_sha1_hex: String,
    pub parts: Vec<PartHash>,
}

#[derive(Debug, Clone)]
pub struct UploadRequest<'a> {
    pub sync_root_id: i64,
    pub rel_path: &'a str,
    pub parent_folder_id: &'a str,
    pub existing_file_id: Option<&'a str>,
    pub if_match_etag: Option<&'a str>,
    pub local_path: &'a Path,
    pub content_modified_at: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadOutcome {
    pub entry: BoxEntry,
    pub used_chunked: bool,
    pub resumed_session: bool,
    pub total_parts: usize,
    pub parts_reused: usize,
    pub parts_uploaded: usize,
    pub file_sha1_hex: String,
    /// Byte length captured from the opened local source file descriptor before uploading.
    pub source_size: u64,
    /// Nanosecond mtime captured from the opened local source file descriptor before uploading.
    pub source_mtime_ns: Option<i64>,
    /// Device ID captured from the local source file before uploading (when available).
    pub source_dev: Option<i64>,
    /// Inode / Windows file index captured from the local source file before uploading (when available).
    pub source_ino: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct RangeUploadRequest<'a> {
    pub sync_root_id: i64,
    /// Unique session key stored in `transfer_sessions.rel_path` (for resumable chunked parts).
    pub session_rel_path: &'a str,
    pub parent_folder_id: &'a str,
    pub box_file_name: &'a str,
    pub existing_file_id: Option<&'a str>,
    pub if_match_etag: Option<&'a str>,
    pub local_path: &'a Path,
    pub range_offset: u64,
    pub range_len: u64,
    pub expected_source_size: u64,
    pub expected_source_mtime_ns: Option<i64>,
    pub expected_source_dev: Option<i64>,
    pub expected_source_ino: Option<i64>,
    pub content_modified_at: Option<&'a str>,
}

pub struct RangeUploadOutcome {
    pub entry: BoxEntry,
    pub used_chunked: bool,
    pub resumed_session: bool,
    pub total_parts: usize,
    pub parts_reused: usize,
    pub parts_uploaded: usize,
    pub part_sha1_hex: String,
    pub part_sha256_hex: String,
    /// Advanced whole-file SHA-256 context when one was supplied and streamed sequentially in
    /// order; `None` if no context was supplied or if a non-sequential resumed/`/plan` path ran.
    pub whole_sha256_ctx: Option<RingDigestContext>,
}

impl std::fmt::Debug for RangeUploadOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RangeUploadOutcome")
            .field("entry", &self.entry)
            .field("used_chunked", &self.used_chunked)
            .field("resumed_session", &self.resumed_session)
            .field("total_parts", &self.total_parts)
            .field("parts_reused", &self.parts_reused)
            .field("parts_uploaded", &self.parts_uploaded)
            .field("part_sha1_hex", &self.part_sha1_hex)
            .field("part_sha256_hex", &self.part_sha256_hex)
            .field("whole_sha256_ctx_present", &self.whole_sha256_ctx.is_some())
            .finish()
    }
}

#[derive(Debug, Clone, Copy)]
struct ChunkedUploadTarget<'a> {
    sync_root_id: i64,
    session_rel_path: &'a str,
    parent_folder_id: &'a str,
    box_file_name: &'a str,
    existing_file_id: Option<&'a str>,
    if_match_etag: Option<&'a str>,
    local_path: &'a Path,
    range_offset: u64,
    range_len: u64,
    content_modified_at: Option<&'a str>,
    compute_sha256: bool,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct SourceFileSnapshot {
    pub(crate) size: u64,
    pub(crate) mtime_ns: Option<i64>,
    pub(crate) dev: Option<i64>,
    pub(crate) ino: Option<i64>,
}

fn verify_source_snapshot_matches(
    actual: SourceFileSnapshot,
    expected: SourceFileSnapshot,
    rel_path: &str,
    context: &str,
) -> Result<(), TransferError> {
    let unchanged = actual.size == expected.size
        && actual.mtime_ns == expected.mtime_ns
        && (expected.dev.is_none() || actual.dev == expected.dev)
        && (expected.ino.is_none() || actual.ino == expected.ino);
    if !unchanged {
        return Err(TransferError::LocalFileChangedDuringTransfer {
            rel_path: rel_path.to_string(),
            detail: format!(
                "{context} (before={}B/{:?}, after={}B/{:?})",
                expected.size, expected.mtime_ns, actual.size, actual.mtime_ns
            ),
        });
    }
    Ok(())
}

/// Minimum file size (`256 MiB`) above which coarse 25% chunk-progress lines are emitted at `INFO`
/// (smaller chunked files still log session start/completion at `INFO` and per-part progress at `DEBUG`).
const CHUNK_PROGRESS_INFO_THRESHOLD_BYTES: u64 = 256 * 1024 * 1024;
/// Persist chunked upload progress to SQLite lazily (only once a large session exceeds 16 parts /
/// 128 MiB or runs for >= 12s, or unconditionally whenever an upload with >= 1 completed part is
/// interrupted/errored) so short 5-second chunked files execute zero `transfer_sessions` SSD
/// writes while long and interrupted sessions retain full crash-resume and live UI progress.
const CHUNK_SESSION_PERSIST_PART_INTERVAL: usize = 16;
const CHUNK_SESSION_PERSIST_TIME_INTERVAL: Duration = Duration::from_secs(12);
const SINGLE_PASS_CHUNK_LOOKAHEAD: usize = 2;
const MAX_UPLOAD_PART_CONFLICT_RECOVERIES: u32 = 3;
const MAX_FRESH_SESSION_RETRIES_ON_PART_CONFLICT: u32 = 1;

struct StdFileDontNeedGuard(std::fs::File);

impl Drop for StdFileDontNeedGuard {
    fn drop(&mut self) {
        advise_std_file_dontneed(&self.0, 0, 0);
    }
}

struct RangeDontNeedGuard {
    file: std::fs::File,
    offset: u64,
    len: u64,
}

impl Drop for RangeDontNeedGuard {
    fn drop(&mut self) {
        advise_std_file_dontneed(&self.file, self.offset, self.len);
    }
}

/// Advises Linux that a read-only descriptor will be streamed sequentially so kernel readahead
/// stays optimal on spinning disks and NVMe drives.
#[inline]
pub(crate) fn advise_std_file_sequential(file: &std::fs::File) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        // SAFETY: `posix_fadvise` is a thread-safe advisory kernel hint on an open descriptor.
        let _ = unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_SEQUENTIAL) };
    }
    #[cfg(not(target_os = "linux"))]
    let _ = file;
}

/// Advises Linux to release clean page-cache pages for `[offset, offset + len)` (or the whole file
/// when `len == 0`) after reading backup/hash data so multi-terabyte backups never bloat kernel
/// file cache or push other workloads into swap.
#[inline]
pub(crate) fn advise_std_file_dontneed(file: &std::fs::File, offset: u64, len: u64) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        if let (Ok(off), Ok(l)) = (libc::off_t::try_from(offset), libc::off_t::try_from(len)) {
            // SAFETY: `posix_fadvise(POSIX_FADV_DONTNEED)` only advises the kernel to drop clean
            // cached pages for this open descriptor; it never alters file contents or dirty pages.
            let _ =
                unsafe { libc::posix_fadvise(file.as_raw_fd(), off, l, libc::POSIX_FADV_DONTNEED) };
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (file, offset, len);
}

#[inline]
fn advise_tokio_file_sequential(file: &tokio::fs::File) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let _ = unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_SEQUENTIAL) };
    }
    #[cfg(not(target_os = "linux"))]
    let _ = file;
}

#[inline]
fn advise_tokio_file_dontneed(file: &tokio::fs::File, offset: u64, len: u64) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        if let (Ok(off), Ok(l)) = (libc::off_t::try_from(offset), libc::off_t::try_from(len)) {
            let _ =
                unsafe { libc::posix_fadvise(file.as_raw_fd(), off, l, libc::POSIX_FADV_DONTNEED) };
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (file, offset, len);
}

/// Opens a regular local file synchronously without following symlinks (`O_NOFOLLOW` on Unix),
/// verifies the opened descriptor refers to a regular file, and captures its `SourceFileSnapshot`
/// in one `fstat` call.
pub(crate) fn open_regular_std_file_nofollow(
    path: &Path,
) -> io::Result<(std::fs::File, SourceFileSnapshot)> {
    let lmeta = fs::symlink_metadata(path)?;
    if !lmeta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("local path is not a regular file: {}", path.display()),
        ));
    }
    let file = {
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        match opts.open(path) {
            Ok(f) => f,
            Err(err) => {
                #[cfg(unix)]
                if err.raw_os_error() == Some(libc::ELOOP) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("local path is a symbolic link: {}", path.display()),
                    ));
                }
                return Err(err);
            }
        }
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("opened path is not a regular file: {}", path.display()),
        ));
    }
    let mtime_ns = metadata_mtime_ns(&meta);
    let (dev, ino) = file_identity_for_path(path, Some(&meta))
        .map(|id| (Some(id.dev), Some(id.ino)))
        .unwrap_or((None, None));
    let snap = SourceFileSnapshot {
        size: meta.len(),
        mtime_ns,
        dev,
        ino,
    };
    Ok((file, snap))
}

enum PreparedUploadSource {
    Small {
        pre_snap: SourceFileSnapshot,
        bytes: Bytes,
        file_sha1_hex: String,
    },
    Large {
        file: std::fs::File,
        pre_snap: SourceFileSnapshot,
    },
}

/// Opens, snapshots, and (for `< chunked_threshold_bytes` files) reads, page-cache-evicts, and
/// SHA-1 hashes the local source file in a single blocking thread call — eliminating per-chunk
/// `tokio::fs::File` blocking-pool round-trips, double buffering, `4 MiB -> 8 MiB` `Vec`
/// reallocations, and async-worker SHA-1 blocking.
fn prepare_upload_source_blocking(
    local_os_path: &Path,
    rel_path: &str,
    chunked_threshold_bytes: u64,
    max_upload_size_bytes: Option<u64>,
) -> Result<PreparedUploadSource, TransferError> {
    let (file, pre_snap) = open_regular_std_file_nofollow(local_os_path)?;
    let total_size = pre_snap.size;
    if let Some(limit) = max_upload_size_bytes.filter(|&l| l > 0) {
        if total_size > limit {
            return Err(TransferError::Api(BoxApiError::FileSizeLimitExceeded {
                status: 413,
                code: Some("file_size_limit_exceeded".to_string()),
                message: format!(
                    "File size ({}) exceeds Box account single-file upload limit ({})",
                    format_human_bytes(total_size),
                    format_human_bytes(limit)
                ),
                request_id: None,
            }));
        }
    }
    if total_size >= chunked_threshold_bytes {
        return Ok(PreparedUploadSource::Large { file, pre_snap });
    }

    let mut file_guard = StdFileDontNeedGuard(file);
    let std_file = &mut file_guard.0;
    if total_size >= 256 * 1024 {
        advise_std_file_sequential(std_file);
    }

    let mut raw = if total_size == 0 {
        Vec::new()
    } else if (total_size as usize) >= MIN_POOLED_CHUNK_BUFFER_BYTES {
        take_chunk_buffer_from_pool(total_size as usize)
    } else {
        vec![0u8; total_size as usize]
    };
    let mut filled = 0usize;
    while filled < raw.len() {
        match std_file.read(&mut raw[filled..])? {
            0 => {
                return Err(TransferError::LocalFileChangedDuringTransfer {
                    rel_path: rel_path.to_string(),
                    detail: format!(
                        "file size changed during read (expected {total_size} bytes, read {filled} bytes)"
                    ),
                });
            }
            n => filled += n,
        }
    }
    let mut extra = [0u8; 1];
    if std_file.read(&mut extra)? != 0 {
        return Err(TransferError::LocalFileChangedDuringTransfer {
            rel_path: rel_path.to_string(),
            detail: format!(
                "file size changed during read (expected {total_size} bytes, file grew past EOF)"
            ),
        });
    }
    check_std_file_unchanged(&file_guard.0, rel_path, pre_snap)?;
    drop(file_guard);

    let file_sha1_hex = hex::encode(FastSha1::digest(&raw).as_ref());
    Ok(PreparedUploadSource::Small {
        pre_snap,
        bytes: Bytes::from(raw),
        file_sha1_hex,
    })
}

async fn snapshot_open_file(file: &tokio::fs::File, path: &Path) -> io::Result<SourceFileSnapshot> {
    let meta = file.metadata().await?;
    let mtime_ns = metadata_mtime_ns(&meta);
    let (dev, ino) = file_identity_for_path(path, Some(&meta))
        .map(|id| (Some(id.dev), Some(id.ino)))
        .unwrap_or((None, None));
    Ok(SourceFileSnapshot {
        size: meta.len(),
        mtime_ns,
        dev,
        ino,
    })
}

pub(crate) async fn check_local_path_unchanged_before_commit(
    local_os_path: &Path,
    rel_path: &str,
    expected: SourceFileSnapshot,
) -> Result<(), TransferError> {
    let meta = match tokio::fs::symlink_metadata(local_os_path).await {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(TransferError::LocalFileChangedDuringTransfer {
                rel_path: rel_path.to_string(),
                detail: "file removed or replaced before commit".to_string(),
            });
        }
        Err(err) => return Err(TransferError::Io(err)),
    };
    if !meta.file_type().is_file() {
        return Err(TransferError::LocalFileChangedDuringTransfer {
            rel_path: rel_path.to_string(),
            detail: "path replaced by non-regular file before commit".to_string(),
        });
    }
    let post_size = meta.len();
    let post_mtime_ns = metadata_mtime_ns(&meta);
    if post_size != expected.size || post_mtime_ns != expected.mtime_ns {
        return Err(TransferError::LocalFileChangedDuringTransfer {
            rel_path: rel_path.to_string(),
            detail: format!(
                "size/mtime changed before commit (before={}B/{:?}, after={}B/{:?})",
                expected.size, expected.mtime_ns, post_size, post_mtime_ns
            ),
        });
    }
    if expected.dev.is_some() && expected.ino.is_some() {
        if let Some(id) = file_identity_for_path(local_os_path, Some(&meta)) {
            if Some(id.dev) != expected.dev || Some(id.ino) != expected.ino {
                return Err(TransferError::LocalFileChangedDuringTransfer {
                    rel_path: rel_path.to_string(),
                    detail: "file inode replaced before commit".to_string(),
                });
            }
        }
    }
    Ok(())
}

async fn check_open_file_unchanged(
    file: &tokio::fs::File,
    rel_path: &str,
    expected: SourceFileSnapshot,
) -> Result<(), TransferError> {
    let post = file.metadata().await?;
    let post_size = post.len();
    let post_mtime_ns = metadata_mtime_ns(&post);
    if post_size != expected.size || post_mtime_ns != expected.mtime_ns {
        return Err(TransferError::LocalFileChangedDuringTransfer {
            rel_path: rel_path.to_string(),
            detail: format!(
                "size/mtime changed during read (before={}B/{:?}, after={}B/{:?})",
                expected.size, expected.mtime_ns, post_size, post_mtime_ns
            ),
        });
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct DownloadRequest<'a> {
    pub sync_root_id: i64,
    pub box_file_id: &'a str,
    pub rel_path: &'a str,
    pub target_path: &'a Path,
    pub expected_etag: Option<&'a str>,
    pub expected_sha1: Option<&'a str>,
    pub expected_size: Option<u64>,
    /// Remote Box `content_modified_at` (fallback `modified_at`) RFC3339 timestamp to preserve on disk.
    pub content_modified_at: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadOutcome {
    pub size: u64,
    pub sha1_hex: String,
    pub resumed_from_bytes: u64,
    pub local_mtime_ns: Option<i64>,
    pub local_dev: Option<i64>,
    pub local_ino: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedUploadState {
    endpoints: UploadSessionEndpoints,
    parts: Vec<UploadedPart>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parent_folder_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    box_file_name: Option<String>,
}

struct DecodedPersistedUploadState {
    endpoints: UploadSessionEndpoints,
    parts: Vec<UploadedPart>,
    parent_folder_id: Option<String>,
    box_file_name: Option<String>,
}

/// Hardware-accelerated streaming SHA-1 hasher backed by BoringSSL (`ring::digest`: SHA-NI /
/// AVX2 on x86_64, ARMv8 Crypto on AArch64) with zero extra crate dependencies.
pub(crate) struct FastSha1(RingDigestContext);

impl FastSha1 {
    #[inline]
    pub(crate) fn new() -> Self {
        Self(RingDigestContext::new(
            &ring_digest::SHA1_FOR_LEGACY_USE_ONLY,
        ))
    }

    #[inline]
    pub(crate) fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    #[inline]
    pub(crate) fn finalize(self) -> ring_digest::Digest {
        self.0.finish()
    }

    #[inline]
    pub(crate) fn digest(data: &[u8]) -> ring_digest::Digest {
        ring_digest::digest(&ring_digest::SHA1_FOR_LEGACY_USE_ONLY, data)
    }
}

/// Hardware-accelerated streaming SHA-512 hasher backed by `ring::digest`.
struct FastSha512(RingDigestContext);

impl FastSha512 {
    #[inline]
    fn new() -> Self {
        Self(RingDigestContext::new(&ring_digest::SHA512))
    }

    #[inline]
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    #[inline]
    fn finalize(self) -> ring_digest::Digest {
        self.0.finish()
    }

    #[cfg(test)]
    #[inline]
    fn digest(data: &[u8]) -> ring_digest::Digest {
        ring_digest::digest(&ring_digest::SHA512, data)
    }
}

pub(crate) fn check_std_file_unchanged(
    file: &std::fs::File,
    rel_path: &str,
    expected: SourceFileSnapshot,
) -> Result<(), TransferError> {
    let post = file.metadata()?;
    let post_size = post.len();
    let post_mtime_ns = metadata_mtime_ns(&post);
    if post_size != expected.size || post_mtime_ns != expected.mtime_ns {
        return Err(TransferError::LocalFileChangedDuringTransfer {
            rel_path: rel_path.to_string(),
            detail: format!(
                "size/mtime changed during read (before={}B/{:?}, after={}B/{:?})",
                expected.size, expected.mtime_ns, post_size, post_mtime_ns
            ),
        });
    }
    Ok(())
}

/// Computes whole-file SHA-256 (`lowercase hex`) and byte length using bounded streaming reads,
/// `O_NOFOLLOW`, `to_os_fs_path`, and `POSIX_FADV_SEQUENTIAL | POSIX_FADV_DONTNEED` off the Tokio
/// async runtime thread pool.
pub async fn compute_file_sha256_streaming(
    path: &Path,
    buffer_bytes: usize,
) -> Result<(String, u64), TransferError> {
    let os_path = to_os_fs_path(path);
    let buf_len = buffer_bytes.max(4096);
    tokio::task::spawn_blocking(move || {
        let (file, _) = open_regular_std_file_nofollow(&os_path)?;
        let mut guard = StdFileDontNeedGuard(file);
        let std_file = &mut guard.0;
        advise_std_file_sequential(std_file);
        let mut buf = vec![0u8; buf_len];
        let mut hasher = RingDigestContext::new(&ring_digest::SHA256);
        let mut total = 0u64;
        loop {
            let n = std_file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            advise_std_file_dontneed(std_file, total, n as u64);
            total = total.saturating_add(n as u64);
        }
        drop(guard);
        let digest = hasher.finish();
        Ok((hex::encode(digest.as_ref()), total))
    })
    .await
    .map_err(|e| TransferError::Io(io::Error::other(e.to_string())))?
}

/// Computes whole-file SHA-1 (`hex`, `base64`) and size using bounded streaming reads.
pub async fn compute_file_sha1(
    path: &Path,
    buf_size: usize,
) -> Result<(String, String, u64), TransferError> {
    let os_path = to_os_fs_path(path);
    let mut file = tokio::fs::File::open(&os_path).await?;
    advise_tokio_file_sequential(&file);
    let mut buf = vec![0u8; buf_size.max(4096)];
    let mut hasher = FastSha1::new();
    let mut total = 0u64;

    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    advise_tokio_file_dontneed(&file, 0, 0);

    let digest = hasher.finalize();
    Ok((
        hex::encode(digest.as_ref()),
        BASE64.encode(digest.as_ref()),
        total,
    ))
}

/// Hashes a file into fixed `part_size` blocks in a single streaming pass with O(1) RAM.
pub async fn hash_file_parts_streaming(
    path: &Path,
    part_size: u64,
    buf_size: usize,
) -> Result<FileHashManifest, TransferError> {
    hash_file_parts_streaming_with_options(path, part_size, buf_size, true).await
}

async fn hash_file_parts_streaming_with_options(
    path: &Path,
    part_size: u64,
    buf_size: usize,
    compute_sha512: bool,
) -> Result<FileHashManifest, TransferError> {
    let os_path = to_os_fs_path(path);
    let mut file = tokio::fs::File::open(&os_path).await?;
    let snap = snapshot_open_file(&file, path).await?;
    let (manifest, _) = hash_open_file_parts_streaming_with_options(
        &mut file,
        &path.to_string_lossy(),
        snap,
        0,
        snap.size,
        part_size,
        buf_size,
        compute_sha512,
        false,
    )
    .await?;
    Ok(manifest)
}

#[allow(clippy::too_many_arguments)]
async fn hash_open_file_parts_streaming_with_options(
    file: &mut tokio::fs::File,
    rel_path: &str,
    expected: SourceFileSnapshot,
    range_offset: u64,
    range_len: u64,
    part_size: u64,
    buf_size: usize,
    compute_sha512: bool,
    compute_sha256: bool,
) -> Result<(FileHashManifest, Option<String>), TransferError> {
    if part_size == 0 {
        return Err(TransferError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "part_size must be > 0",
        )));
    }

    let is_full_file = range_offset == 0 && range_len == expected.size;
    file.seek(SeekFrom::Start(range_offset)).await?;
    check_open_file_unchanged(file, rel_path, expected).await?;
    advise_tokio_file_sequential(file);
    let total_size = range_len;
    let chunk_buf_len = buf_size.max(4096);
    let mut buf = vec![0u8; chunk_buf_len];

    let mut file_sha1 = FastSha1::new();
    let mut range_sha256 = compute_sha256.then(|| RingDigestContext::new(&ring_digest::SHA256));
    let mut parts = Vec::new();
    let mut offset = 0u64;

    while offset < total_size {
        let this_part_len = (total_size - offset).min(part_size);
        let mut part_sha1 = FastSha1::new();
        let mut part_sha512 = compute_sha512.then(FastSha512::new);
        let mut remaining = this_part_len;

        while remaining > 0 {
            let to_read = (remaining as usize).min(buf.len());
            let n = match file.read(&mut buf[..to_read]).await {
                Ok(n) => n,
                Err(err) => {
                    advise_tokio_file_dontneed(
                        file,
                        if is_full_file { 0 } else { range_offset },
                        if is_full_file { 0 } else { range_len },
                    );
                    return Err(TransferError::Io(err));
                }
            };
            if n == 0 {
                advise_tokio_file_dontneed(
                    file,
                    if is_full_file { 0 } else { range_offset },
                    if is_full_file { 0 } else { range_len },
                );
                return Err(TransferError::LocalFileChangedDuringTransfer {
                    rel_path: rel_path.to_string(),
                    detail: format!(
                        "file truncated while hashing at offset {} (expected {} bytes)",
                        range_offset + offset + (this_part_len - remaining),
                        expected.size
                    ),
                });
            }
            file_sha1.update(&buf[..n]);
            part_sha1.update(&buf[..n]);
            if let Some(ref mut sha512) = part_sha512 {
                sha512.update(&buf[..n]);
            }
            if let Some(ref mut sha256) = range_sha256 {
                sha256.update(&buf[..n]);
            }
            remaining -= n as u64;
        }
        advise_tokio_file_dontneed(file, range_offset + offset, this_part_len);

        let p_sha1 = part_sha1.finalize();
        let sha512_hex = part_sha512
            .map(|h| hex::encode(h.finalize().as_ref()))
            .unwrap_or_default();
        parts.push(PartHash {
            offset,
            size: this_part_len,
            sha1_base64: BASE64.encode(p_sha1.as_ref()),
            sha1_hex: hex::encode(p_sha1.as_ref()),
            sha512_hex,
        });
        offset += this_part_len;
    }

    // Drop any trailing unaligned or kernel-readahead pages before returning.
    advise_tokio_file_dontneed(
        file,
        if is_full_file { 0 } else { range_offset },
        if is_full_file { 0 } else { range_len },
    );
    check_open_file_unchanged(file, rel_path, expected).await?;

    let f_sha1 = file_sha1.finalize();
    let sha256_hex = range_sha256.map(|h| hex::encode(h.finish().as_ref()));
    Ok((
        FileHashManifest {
            total_size,
            part_size,
            file_sha1_base64: BASE64.encode(f_sha1.as_ref()),
            file_sha1_hex: hex::encode(f_sha1.as_ref()),
            parts,
        },
        sha256_hex,
    ))
}

/// Uploads a local file using direct upload (`< threshold`) or chunked `/plan` delta upload (`>= threshold`).
pub async fn upload_file_smart(
    client: &BoxApiClient,
    store: &StateStore,
    req: &UploadRequest<'_>,
    config: &TransferConfig,
) -> Result<UploadOutcome, TransferError> {
    let (outcome, _) =
        upload_file_smart_with_activity_mode(client, store, None, req, config, true).await?;
    Ok(outcome)
}

/// Uploads a local file and optionally returns its `NewActivityEntry` for callers that batch
/// `TrackedItem` + `activity_log` writes into a single SQLite WAL transaction. When `store_arc`
/// is provided, any SQLite `transfer_sessions` checkpoints run via `spawn_blocking` off Tokio's
/// async HTTP/2 worker threads.
pub(crate) async fn upload_file_smart_with_activity_mode(
    client: &BoxApiClient,
    store: &StateStore,
    store_arc: Option<&Arc<StateStore>>,
    req: &UploadRequest<'_>,
    config: &TransferConfig,
    log_activity_inline: bool,
) -> Result<(UploadOutcome, NewActivityEntry), TransferError> {
    upload_file_smart_with_box_name_and_activity_mode(
        client,
        store,
        store_arc,
        req,
        None,
        config,
        log_activity_inline,
    )
    .await
}

/// Variant of [`upload_file_smart_with_activity_mode`] accepting an optional Box-safe filename
/// override (used by opt-in `BackupUploadOnly` safe filename mapping so Box receives the safe
/// mapped name while `req.rel_path` stays the exact local Linux path in SQLite and activity logs).
pub(crate) async fn upload_file_smart_with_box_name_and_activity_mode(
    client: &BoxApiClient,
    store: &StateStore,
    store_arc: Option<&Arc<StateStore>>,
    req: &UploadRequest<'_>,
    box_file_name_override: Option<&str>,
    config: &TransferConfig,
    log_activity_inline: bool,
) -> Result<(UploadOutcome, NewActivityEntry), TransferError> {
    let file_name = match box_file_name_override {
        Some(name) if !name.is_empty() => name,
        _ => req
            .rel_path
            .rsplit('/')
            .next()
            .filter(|n| !n.is_empty())
            .ok_or_else(|| {
                TransferError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid relative path: {}", req.rel_path),
                ))
            })?,
    };

    let local_os_path = to_os_fs_path(req.local_path);
    let rel_path_owned = req.rel_path.to_string();
    let threshold_bytes = config.chunked_threshold_bytes;
    let cached_max_upload_size = client.cached_max_upload_size_bytes();
    let prepared = tokio::task::spawn_blocking(move || {
        prepare_upload_source_blocking(
            &local_os_path,
            &rel_path_owned,
            threshold_bytes,
            cached_max_upload_size,
        )
    })
    .await
    .map_err(|e| TransferError::Io(io::Error::other(e.to_string())))??;

    let (file, pre_snap) = match prepared {
        PreparedUploadSource::Small {
            pre_snap,
            bytes,
            file_sha1_hex,
        } => {
            let actual_size = bytes.len() as u64;
            let recycle_handle =
                (bytes.len() >= MIN_POOLED_CHUNK_BUFFER_BYTES).then(|| bytes.clone());
            let upload_res = match req.existing_file_id {
                Some(file_id) => {
                    client
                        .upload_file_version(
                            file_id,
                            file_name,
                            bytes,
                            req.if_match_etag,
                            req.content_modified_at,
                        )
                        .await
                }
                None => {
                    client
                        .upload_new_file(
                            req.parent_folder_id,
                            file_name,
                            bytes,
                            req.content_modified_at,
                        )
                        .await
                }
            };
            if let Some(handle) = recycle_handle {
                recycle_chunk_bytes_to_pool(handle);
            }
            let entry = upload_res?;
            let activity = NewActivityEntry {
                level: ActivityLevel::Info,
                category: ACTIVITY_CATEGORY_FILE_UPLOADED.to_string(),
                sync_root_id: Some(req.sync_root_id),
                box_id: Some(entry.id.clone()),
                rel_path: Some(req.rel_path.to_string()),
                message: format!(
                    "Uploaded '{}' ({})",
                    req.rel_path,
                    format_human_bytes(actual_size)
                ),
                details_json: Some(
                    serde_json::json!({
                        "size": actual_size,
                        "chunked": false,
                        "version_update": req.existing_file_id.is_some()
                    })
                    .to_string(),
                ),
            };
            if log_activity_inline {
                let _ = store.log_activity(&activity);
            }
            return Ok((
                UploadOutcome {
                    entry,
                    used_chunked: false,
                    resumed_session: false,
                    total_parts: 1,
                    parts_reused: 0,
                    parts_uploaded: 1,
                    file_sha1_hex,
                    source_size: pre_snap.size,
                    source_mtime_ns: pre_snap.mtime_ns,
                    source_dev: pre_snap.dev,
                    source_ino: pre_snap.ino,
                },
                activity,
            ));
        }
        PreparedUploadSource::Large { file, pre_snap } => {
            (tokio::fs::File::from_std(file), pre_snap)
        }
    };

    let target = ChunkedUploadTarget {
        sync_root_id: req.sync_root_id,
        session_rel_path: req.rel_path,
        parent_folder_id: req.parent_folder_id,
        box_file_name: file_name,
        existing_file_id: req.existing_file_id,
        if_match_etag: req.if_match_etag,
        local_path: req.local_path,
        range_offset: 0,
        range_len: pre_snap.size,
        content_modified_at: req.content_modified_at,
        compute_sha256: false,
    };
    let chunked = upload_target_chunked_delta(
        client, store, store_arc, &target, file, pre_snap, config, None, None,
    )
    .await?;

    let activity = NewActivityEntry {
        level: ActivityLevel::Info,
        category: ACTIVITY_CATEGORY_FILE_UPLOADED.to_string(),
        sync_root_id: Some(req.sync_root_id),
        box_id: Some(chunked.entry.id.clone()),
        rel_path: Some(req.rel_path.to_string()),
        message: format!(
            "Uploaded '{}' ({})",
            req.rel_path,
            format_human_bytes(pre_snap.size)
        ),
        details_json: Some(
            serde_json::json!({
                "size": pre_snap.size,
                "chunked": true,
                "version_update": req.existing_file_id.is_some()
            })
            .to_string(),
        ),
    };
    if log_activity_inline {
        let _ = store.log_activity(&activity);
    }
    Ok((
        UploadOutcome {
            entry: chunked.entry,
            used_chunked: true,
            resumed_session: chunked.resumed_session,
            total_parts: chunked.total_parts,
            parts_reused: chunked.parts_reused,
            parts_uploaded: chunked.parts_uploaded,
            file_sha1_hex: chunked.range_sha1_hex,
            source_size: pre_snap.size,
            source_mtime_ns: pre_snap.mtime_ns,
            source_dev: pre_snap.dev,
            source_ino: pre_snap.ino,
        },
        activity,
    ))
}

/// Streams strictly `[req.range_offset .. req.range_offset + req.range_len]` directly from an
/// open `O_NOFOLLOW` local file descriptor (`0 B` temporary disk files) into Box using either
/// single-shot multipart upload (`< chunked_threshold_bytes`) or a resumable Box Upload Session
/// (`>= chunked_threshold_bytes`).
///
/// Computes both SHA-1 and SHA-256 of the uploaded byte range inline in the same single disk pass,
/// continuously verifies `req`'s source snapshot against mid-transfer mutations, and optionally
/// threads a running `whole_sha256_ctx` across sequential ranges so uninterrupted multi-part
/// backups hash the whole file in `1.0x` read I/O.
pub async fn upload_file_range_smart(
    client: &BoxApiClient,
    store: &StateStore,
    store_arc: Option<&Arc<StateStore>>,
    req: &RangeUploadRequest<'_>,
    config: &TransferConfig,
    whole_sha256_ctx: Option<RingDigestContext>,
) -> Result<RangeUploadOutcome, TransferError> {
    let (outcome, _) = upload_file_range_smart_with_hashers(
        client,
        store,
        store_arc,
        req,
        config,
        whole_sha256_ctx,
        None,
    )
    .await?;
    Ok(outcome)
}

pub(crate) async fn upload_file_range_smart_with_hashers(
    client: &BoxApiClient,
    store: &StateStore,
    store_arc: Option<&Arc<StateStore>>,
    req: &RangeUploadRequest<'_>,
    config: &TransferConfig,
    whole_sha256_ctx: Option<RingDigestContext>,
    whole_sha1_ctx: Option<RingDigestContext>,
) -> Result<(RangeUploadOutcome, Option<RingDigestContext>), TransferError> {
    if req.range_len == 0 {
        return Err(TransferError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "range_len must be > 0",
        )));
    }
    let Some(range_end) = req.range_offset.checked_add(req.range_len) else {
        return Err(TransferError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "byte range overflow",
        )));
    };
    if range_end > req.expected_source_size {
        return Err(TransferError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "byte range {}..{} exceeds source file size {}",
                req.range_offset, range_end, req.expected_source_size
            ),
        )));
    }

    // Fast-fail strictly against `range_len` (NOT full source file size!) so oversized split
    // sources are never falsely rejected while parts exceeding the known account cap still fail
    // fast without burning API calls.
    if let Some(limit) = client.cached_max_upload_size_bytes().filter(|&l| l > 0) {
        if req.range_len > limit {
            return Err(TransferError::Api(BoxApiError::FileSizeLimitExceeded {
                status: 413,
                code: Some("file_size_limit_exceeded".to_string()),
                message: format!(
                    "Split part size ({}) exceeds Box account single-file upload limit ({})",
                    format_human_bytes(req.range_len),
                    format_human_bytes(limit)
                ),
                request_id: None,
            }));
        }
    }

    let pre_snap = SourceFileSnapshot {
        size: req.expected_source_size,
        mtime_ns: req.expected_source_mtime_ns,
        dev: req.expected_source_dev,
        ino: req.expected_source_ino,
    };
    let local_os_path = to_os_fs_path(req.local_path);
    let session_rel_owned = req.session_rel_path.to_string();
    let range_offset = req.range_offset;
    let range_len = req.range_len;

    if range_len < config.chunked_threshold_bytes {
        let len_usize = usize::try_from(range_len).map_err(|_| {
            TransferError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "single-shot range exceeds addressable memory",
            ))
        })?;
        let (bytes, part_sha1_hex, part_sha256_hex, next_w256, next_w1) =
            tokio::task::spawn_blocking(move || -> Result<_, TransferError> {
                let (file, opened_snap) = open_regular_std_file_nofollow(&local_os_path)?;
                verify_source_snapshot_matches(
                    opened_snap,
                    pre_snap,
                    &session_rel_owned,
                    "source file changed before range read",
                )?;
                let mut guard = RangeDontNeedGuard {
                    file,
                    offset: range_offset,
                    len: range_len,
                };
                let std_file = &mut guard.file;
                if range_len >= 256 * 1024 {
                    advise_std_file_sequential(std_file);
                }
                std_file.seek(SeekFrom::Start(range_offset))?;
                let mut raw = if len_usize >= MIN_POOLED_CHUNK_BUFFER_BYTES {
                    take_chunk_buffer_from_pool(len_usize)
                } else {
                    vec![0u8; len_usize]
                };
                let mut filled = 0usize;
                while filled < raw.len() {
                    match std_file.read(&mut raw[filled..])? {
                        0 => {
                            return Err(TransferError::LocalFileChangedDuringTransfer {
                                rel_path: session_rel_owned,
                                detail: format!(
                                    "file truncated while reading range at offset {} (expected {} bytes)",
                                    range_offset + filled as u64,
                                    pre_snap.size
                                ),
                            });
                        }
                        n => filled += n,
                    }
                }
                check_std_file_unchanged(std_file, &session_rel_owned, pre_snap)?;
                drop(guard);

                let part_sha1_hex = hex::encode(FastSha1::digest(&raw).as_ref());
                let part_sha256_hex =
                    hex::encode(ring_digest::digest(&ring_digest::SHA256, &raw).as_ref());
                let mut w256 = whole_sha256_ctx;
                if let Some(ref mut ctx) = w256 {
                    ctx.update(&raw);
                }
                let mut w1 = whole_sha1_ctx;
                if let Some(ref mut ctx) = w1 {
                    ctx.update(&raw);
                }
                Ok((Bytes::from(raw), part_sha1_hex, part_sha256_hex, w256, w1))
            })
            .await
            .map_err(|e| TransferError::Io(io::Error::other(e.to_string())))??;

        let recycle_handle = (bytes.len() >= MIN_POOLED_CHUNK_BUFFER_BYTES).then(|| bytes.clone());
        let upload_res = match req.existing_file_id {
            Some(file_id) => {
                client
                    .upload_file_version(
                        file_id,
                        req.box_file_name,
                        bytes,
                        req.if_match_etag,
                        req.content_modified_at,
                    )
                    .await
            }
            None => {
                client
                    .upload_new_file(
                        req.parent_folder_id,
                        req.box_file_name,
                        bytes,
                        req.content_modified_at,
                    )
                    .await
            }
        };
        if let Some(handle) = recycle_handle {
            recycle_chunk_bytes_to_pool(handle);
        }
        let entry = upload_res?;
        return Ok((
            RangeUploadOutcome {
                entry,
                used_chunked: false,
                resumed_session: false,
                total_parts: 1,
                parts_reused: 0,
                parts_uploaded: 1,
                part_sha1_hex,
                part_sha256_hex,
                whole_sha256_ctx: next_w256,
            },
            next_w1,
        ));
    }

    let std_file = tokio::task::spawn_blocking(move || -> Result<std::fs::File, TransferError> {
        let (file, opened_snap) = open_regular_std_file_nofollow(&local_os_path)?;
        verify_source_snapshot_matches(
            opened_snap,
            pre_snap,
            &session_rel_owned,
            "source file changed before chunked range upload",
        )?;
        Ok(file)
    })
    .await
    .map_err(|e| TransferError::Io(io::Error::other(e.to_string())))??;

    let target = ChunkedUploadTarget {
        sync_root_id: req.sync_root_id,
        session_rel_path: req.session_rel_path,
        parent_folder_id: req.parent_folder_id,
        box_file_name: req.box_file_name,
        existing_file_id: req.existing_file_id,
        if_match_etag: req.if_match_etag,
        local_path: req.local_path,
        range_offset,
        range_len,
        content_modified_at: req.content_modified_at,
        compute_sha256: true,
    };
    let chunked = upload_target_chunked_delta(
        client,
        store,
        store_arc,
        &target,
        tokio::fs::File::from_std(std_file),
        pre_snap,
        config,
        whole_sha256_ctx,
        whole_sha1_ctx,
    )
    .await?;

    let part_sha256_hex = chunked.range_sha256_hex.ok_or_else(|| {
        TransferError::Io(io::Error::other(
            "chunked range upload completed without producing part SHA-256",
        ))
    })?;
    Ok((
        RangeUploadOutcome {
            entry: chunked.entry,
            used_chunked: true,
            resumed_session: chunked.resumed_session,
            total_parts: chunked.total_parts,
            parts_reused: chunked.parts_reused,
            parts_uploaded: chunked.parts_uploaded,
            part_sha1_hex: chunked.range_sha1_hex,
            part_sha256_hex,
            whole_sha256_ctx: chunked.whole_sha256_ctx,
        },
        chunked.whole_sha1_ctx,
    ))
}

struct ChunkedDeltaResult {
    entry: BoxEntry,
    resumed_session: bool,
    total_parts: usize,
    parts_reused: usize,
    parts_uploaded: usize,
    range_sha1_hex: String,
    range_sha256_hex: Option<String>,
    whole_sha256_ctx: Option<RingDigestContext>,
    whole_sha1_ctx: Option<RingDigestContext>,
}

async fn delete_transfer_session_maybe_async(
    store: &StateStore,
    store_arc: Option<&Arc<StateStore>>,
    session_id: &str,
    persisted_in_db: bool,
) {
    if !persisted_in_db {
        return;
    }
    if let Some(arc) = store_arc {
        let st = Arc::clone(arc);
        let sid = session_id.to_string();
        let _ = tokio::task::spawn_blocking(move || st.delete_transfer_session(&sid)).await;
    } else {
        let _ = store.delete_transfer_session(session_id);
    }
}

#[allow(clippy::too_many_arguments)]
async fn persist_upload_session_maybe_async(
    store: &StateStore,
    store_arc: Option<&Arc<StateStore>>,
    target: &ChunkedUploadTarget<'_>,
    session_id: &str,
    total_size: u64,
    part_size: u64,
    endpoints: &UploadSessionEndpoints,
    part_map: &BTreeMap<u64, UploadedPart>,
    expires_at: &str,
    now: DateTime<Utc>,
) -> Result<(), TransferError> {
    let row = build_transfer_session_row(
        target, session_id, total_size, part_size, endpoints, part_map, expires_at, now,
    )?;
    if let Some(arc) = store_arc {
        let st = Arc::clone(arc);
        tokio::task::spawn_blocking(move || st.upsert_transfer_session(&row))
            .await
            .map_err(|e| TransferError::Io(io::Error::other(e.to_string())))??;
        Ok(())
    } else {
        store.upsert_transfer_session(&row)?;
        Ok(())
    }
}

async fn abort_and_cleanup_session(
    client: &BoxApiClient,
    store: &StateStore,
    store_arc: Option<&Arc<StateStore>>,
    abort_url: &str,
    session_id: &str,
    persisted_in_db: bool,
) {
    let _ = client.abort_upload_session_by_url(abort_url).await;
    delete_transfer_session_maybe_async(store, store_arc, session_id, persisted_in_db).await;
}

#[allow(clippy::too_many_arguments)]
async fn upload_target_chunked_delta(
    client: &BoxApiClient,
    store: &StateStore,
    store_arc: Option<&Arc<StateStore>>,
    target: &ChunkedUploadTarget<'_>,
    file: tokio::fs::File,
    pre_snap: SourceFileSnapshot,
    config: &TransferConfig,
    initial_whole_sha256_ctx: Option<RingDigestContext>,
    initial_whole_sha1_ctx: Option<RingDigestContext>,
) -> Result<ChunkedDeltaResult, TransferError> {
    let total_size = target.range_len;
    let is_full_file = target.range_offset == 0 && target.range_len == pre_snap.size;
    let mut initial_file_opt = Some(file);

    for fresh_attempt in 0..=MAX_FRESH_SESSION_RETRIES_ON_PART_CONFLICT {
        let mut file = match initial_file_opt.take() {
            Some(f) => f,
            None => {
                let reopen_path = to_os_fs_path(target.local_path);
                let rel_owned = target.session_rel_path.to_string();
                let (std_file, reopened_snap) = tokio::task::spawn_blocking(move || {
                    open_regular_std_file_nofollow(&reopen_path)
                })
                .await
                .map_err(|e| TransferError::Io(io::Error::other(e.to_string())))??;
                verify_source_snapshot_matches(
                    reopened_snap,
                    pre_snap,
                    &rel_owned,
                    "local file changed before fresh upload session retry",
                )?;
                tokio::fs::File::from_std(std_file)
            }
        };

        let now = Utc::now();
        let session_started = tokio::time::Instant::now();
        let (session_id, part_size, endpoints, expires_at, mut resumed_parts, resumed_session) =
            resolve_or_create_upload_session(client, store, target, total_size, now).await?;
        let mut persisted_in_db = resumed_session;

        let effective_concurrency =
            effective_part_upload_concurrency(config.part_upload_concurrency, part_size);
        // Box returns `session_endpoints.plan` even on brand-new file upload sessions where no
        // prior Box file version exists to delta-reuse. Restrict `/plan` strictly to existing-file
        // version updates so brand-new large files always stream in a single sequential pass.
        let plan_url = if config.enable_delta_plan && target.existing_file_id.is_some() {
            endpoints.plan.clone().or_else(|| {
                Some(format!(
                    "{}/api/2.0/files/upload_sessions/{session_id}/plan",
                    client.config().upload_base_url.trim_end_matches('/')
                ))
            })
        } else {
            None
        };

        let mut part_map: BTreeMap<u64, UploadedPart> = BTreeMap::new();
        let mut parts_reused = 0usize;
        let mut parts_uploaded: usize;
        let manifest: FileHashManifest;
        let range_sha256_hex: Option<String>;
        let advanced_whole_sha256: Option<RingDigestContext>;
        let advanced_whole_sha1: Option<RingDigestContext>;
        let total_parts: usize;

        if plan_url.is_none() && resumed_parts.is_empty() && total_size > 0 && part_size > 0 {
            // Single-pass streaming upload for brand-new large files / split parts: reads each
            // chunk sequentially once from the already-opened FD, updates whole-range SHA-1 (and
            // optional SHA-256 / running whole-file SHA-256) incrementally, verifies the source
            // file did not mutate in-place between chunks, and starts uploading part 0 immediately.
            total_parts = total_size.div_ceil(part_size) as usize;
            parts_uploaded = total_parts;
            tracing::info!(
                rel_path = target.session_rel_path,
                session_id = %session_id,
                total_size,
                part_size,
                total_parts,
                parts_reused = 0usize,
                parts_to_upload = parts_uploaded,
                concurrency = effective_concurrency,
                resumed_session,
                single_pass = true,
                "starting chunked Box upload session"
            );
            // Clone running whole-file contexts per fresh-session attempt so a retry never
            // double-feeds bytes into the caller's hasher.
            let attempt_w256 = initial_whole_sha256_ctx.clone();
            let attempt_w1 = initial_whole_sha1_ctx.clone();
            match upload_parts_single_pass_streaming(
                client,
                store,
                store_arc,
                target,
                file,
                pre_snap,
                &session_id,
                part_size,
                total_parts,
                &endpoints,
                &expires_at,
                effective_concurrency,
                session_started,
                &mut persisted_in_db,
                &mut part_map,
                attempt_w256,
                attempt_w1,
            )
            .await?
            {
                SinglePassLoopOutcome::Completed(completed) => {
                    manifest = completed.manifest;
                    range_sha256_hex = completed.range_sha256_hex;
                    advanced_whole_sha256 = completed.whole_sha256_ctx;
                    advanced_whole_sha1 = completed.whole_sha1_ctx;
                }
                SinglePassLoopOutcome::NeedsFreshSession(conflict_err) => {
                    if fresh_attempt < MAX_FRESH_SESSION_RETRIES_ON_PART_CONFLICT {
                        tracing::warn!(
                            rel_path = target.session_rel_path,
                            session_id = %session_id,
                            fresh_attempt = fresh_attempt + 1,
                            max_fresh_retries = MAX_FRESH_SESSION_RETRIES_ON_PART_CONFLICT,
                            error = %conflict_err,
                            "retrying chunked upload with a fresh Box upload session after unrecoverable part HTTP 409"
                        );
                        continue;
                    }
                    return Err(TransferError::Api(conflict_err));
                }
            }
        } else {
            let (m, s256) = match hash_open_file_parts_streaming_with_options(
                &mut file,
                target.session_rel_path,
                pre_snap,
                target.range_offset,
                total_size,
                part_size,
                config.hash_buffer_bytes,
                plan_url.is_some(),
                target.compute_sha256,
            )
            .await
            {
                Ok(pair) => pair,
                Err(err) if err.is_skippable_local_source_error() => {
                    abort_and_cleanup_session(
                        client,
                        store,
                        store_arc,
                        &endpoints.abort,
                        &session_id,
                        persisted_in_db,
                    )
                    .await;
                    return Err(err);
                }
                Err(err) => return Err(err),
            };
            manifest = m;
            range_sha256_hex = s256;
            // Non-sequential `/plan` or resumed path: return `None` so caller knows to hash whole
            // file if needed.
            advanced_whole_sha256 = None;
            advanced_whole_sha1 = None;
            #[cfg(not(target_os = "linux"))]
            drop(file);
            total_parts = manifest.parts.len();

            // Seed any parts already uploaded in an interrupted session if their size still matches.
            let part_index: HashMap<u64, &PartHash> =
                manifest.parts.iter().map(|p| (p.offset, p)).collect();
            for part in resumed_parts.drain(..) {
                if let Some(expected) = part_index.get(&part.offset) {
                    if uploaded_part_matches_expected(&part, expected.size, &expected.sha1_hex) {
                        part_map.insert(part.offset, part);
                        parts_reused += 1;
                    }
                }
            }

            let mut misses_to_upload: Vec<PartHash> = Vec::new();
            let mut planned = false;
            if let Some(url) = plan_url {
                let plan_inputs: Vec<PlanPartInput> = manifest
                    .parts
                    .iter()
                    .map(|p| PlanPartInput {
                        offset: p.offset,
                        size: p.size,
                        sha512: p.sha512_hex.clone(),
                    })
                    .collect();

                match client.plan_upload_session(&url, &plan_inputs).await {
                    Ok(plan_resp) => {
                        collect_plan_hits_and_misses(
                            plan_resp,
                            &part_index,
                            &mut part_map,
                            &mut parts_reused,
                            &mut misses_to_upload,
                        );
                        planned = true;
                    }
                    Err(BoxApiError::NotFound(_))
                    | Err(BoxApiError::Api {
                        status: 405 | 501, ..
                    }) => {}
                    Err(err) => return Err(TransferError::Api(err)),
                }
            }
            if !planned {
                for p in &manifest.parts {
                    if !part_map.contains_key(&p.offset) {
                        misses_to_upload.push(p.clone());
                    }
                }
            }

            // Upload only missed parts concurrently using seek+read per chunk, bounded by an in-flight
            // byte budget so large 32/64 MiB parts finish and checkpoint cleanly without uplink starvation.
            parts_uploaded = misses_to_upload.len();
            tracing::info!(
                rel_path = target.session_rel_path,
                session_id = %session_id,
                total_size,
                part_size,
                total_parts,
                parts_reused,
                parts_to_upload = parts_uploaded,
                concurrency = effective_concurrency,
                resumed_session,
                single_pass = false,
                "starting chunked Box upload session"
            );

            if !misses_to_upload.is_empty() {
                let res = upload_missing_parts_chunked(
                    client,
                    store,
                    store_arc,
                    target,
                    pre_snap,
                    &session_id,
                    total_size,
                    part_size,
                    total_parts,
                    &endpoints,
                    &expires_at,
                    effective_concurrency,
                    session_started,
                    &mut persisted_in_db,
                    &manifest.parts,
                    misses_to_upload,
                    &mut part_map,
                )
                .await;
                #[cfg(target_os = "linux")]
                {
                    // All concurrent part readers have finished; evict any kernel readahead or
                    // previously locked pages across the read range so multi-part uploads leave
                    // 0 B pinned in `inactive_file`.
                    advise_tokio_file_dontneed(
                        &file,
                        if is_full_file { 0 } else { target.range_offset },
                        if is_full_file { 0 } else { total_size },
                    );
                    drop(file);
                }
                match res? {
                    MissingPartsLoopOutcome::Completed => {}
                    MissingPartsLoopOutcome::NeedsFreshSession(conflict_err) => {
                        if fresh_attempt < MAX_FRESH_SESSION_RETRIES_ON_PART_CONFLICT {
                            tracing::warn!(
                                rel_path = target.session_rel_path,
                                session_id = %session_id,
                                fresh_attempt = fresh_attempt + 1,
                                max_fresh_retries = MAX_FRESH_SESSION_RETRIES_ON_PART_CONFLICT,
                                error = %conflict_err,
                                "retrying resumed/delta chunked upload with a fresh Box upload session after unrecoverable part HTTP 409"
                            );
                            continue;
                        }
                        return Err(TransferError::Api(conflict_err));
                    }
                }
            } else {
                #[cfg(target_os = "linux")]
                {
                    advise_tokio_file_dontneed(
                        &file,
                        if is_full_file { 0 } else { target.range_offset },
                        if is_full_file { 0 } else { total_size },
                    );
                    drop(file);
                }
            }
        }

        // Assemble ordered parts, validate byte coverage [0..total_size), and perform one final
        // pre-commit check against the local path so mutations or truncations occurring while the
        // final part HTTP PUTs were in flight abort the session instead of committing stale bytes.
        let ordered_parts: Vec<UploadedPart> = part_map.values().cloned().collect();
        validate_part_coverage(target.session_rel_path, total_size, &ordered_parts)?;
        let local_os_path = to_os_fs_path(target.local_path);
        if let Err(err) = check_local_path_unchanged_before_commit(
            &local_os_path,
            target.session_rel_path,
            pre_snap,
        )
        .await
        {
            if err.is_skippable_local_source_error() {
                abort_and_cleanup_session(
                    client,
                    store,
                    store_arc,
                    &endpoints.abort,
                    &session_id,
                    persisted_in_db,
                )
                .await;
            }
            return Err(err);
        }

        let entry = match client
            .commit_upload_session(
                &endpoints.commit,
                &ordered_parts,
                &manifest.file_sha1_base64,
                target.if_match_etag,
                target.content_modified_at,
            )
            .await
        {
            Ok(e) => e,
            Err(api_err) if is_commit_parts_mismatch_error(&api_err) => {
                let list_url = effective_list_parts_url(client, &endpoints, &session_id);
                tracing::warn!(
                    rel_path = target.session_rel_path,
                    session_id = %session_id,
                    error = %api_err,
                    "Box rejected upload commit due to mismatched part IDs; refreshing authoritative server parts list and retrying commit"
                );
                let server_parts = match client.list_upload_session_parts(&list_url).await {
                    Ok(p) => p,
                    Err(BoxApiError::NotFound(msg)) => {
                        delete_transfer_session_maybe_async(
                            store,
                            store_arc,
                            &session_id,
                            persisted_in_db,
                        )
                        .await;
                        return Err(TransferError::Api(BoxApiError::NotFound(msg)));
                    }
                    Err(err) => {
                        if !part_map.is_empty() {
                            let _ = persist_upload_session_maybe_async(
                                store,
                                store_arc,
                                target,
                                &session_id,
                                total_size,
                                part_size,
                                &endpoints,
                                &part_map,
                                &expires_at,
                                Utc::now(),
                            )
                            .await;
                        }
                        return Err(TransferError::Api(err));
                    }
                };

                let part_index: HashMap<u64, &PartHash> =
                    manifest.parts.iter().map(|p| (p.offset, p)).collect();
                part_map.clear();
                for sp in server_parts {
                    if let Some(expected) = part_index.get(&sp.offset) {
                        if uploaded_part_matches_expected(&sp, expected.size, &expected.sha1_hex) {
                            part_map.insert(sp.offset, sp);
                        }
                    }
                }
                persist_upload_session_maybe_async(
                    store,
                    store_arc,
                    target,
                    &session_id,
                    total_size,
                    part_size,
                    &endpoints,
                    &part_map,
                    &expires_at,
                    Utc::now(),
                )
                .await?;
                persisted_in_db = true;

                let missing_after_refresh: Vec<PartHash> = manifest
                    .parts
                    .iter()
                    .filter(|p| !part_map.contains_key(&p.offset))
                    .cloned()
                    .collect();
                if !missing_after_refresh.is_empty() {
                    parts_uploaded += missing_after_refresh.len();
                    match upload_missing_parts_chunked(
                        client,
                        store,
                        store_arc,
                        target,
                        pre_snap,
                        &session_id,
                        total_size,
                        part_size,
                        total_parts,
                        &endpoints,
                        &expires_at,
                        effective_concurrency,
                        session_started,
                        &mut persisted_in_db,
                        &manifest.parts,
                        missing_after_refresh,
                        &mut part_map,
                    )
                    .await?
                    {
                        MissingPartsLoopOutcome::Completed => {}
                        MissingPartsLoopOutcome::NeedsFreshSession(conflict_err) => {
                            if fresh_attempt < MAX_FRESH_SESSION_RETRIES_ON_PART_CONFLICT {
                                tracing::warn!(
                                    rel_path = target.session_rel_path,
                                    session_id = %session_id,
                                    fresh_attempt = fresh_attempt + 1,
                                    error = %conflict_err,
                                    "retrying chunked upload with a fresh Box session after commit-refresh part HTTP 409"
                                );
                                continue;
                            }
                            return Err(TransferError::Api(conflict_err));
                        }
                    }
                }

                let refreshed_ordered: Vec<UploadedPart> = part_map.values().cloned().collect();
                validate_part_coverage(target.session_rel_path, total_size, &refreshed_ordered)?;

                match client
                    .commit_upload_session(
                        &endpoints.commit,
                        &refreshed_ordered,
                        &manifest.file_sha1_base64,
                        target.if_match_etag,
                        target.content_modified_at,
                    )
                    .await
                {
                    Ok(e) => e,
                    Err(err) => {
                        handle_commit_upload_error(
                            client,
                            store,
                            store_arc,
                            target,
                            &session_id,
                            total_size,
                            part_size,
                            &manifest.file_sha1_hex,
                            &endpoints,
                            &part_map,
                            &expires_at,
                            persisted_in_db,
                            err,
                        )
                        .await?
                    }
                }
            }
            Err(api_err) => {
                handle_commit_upload_error(
                    client,
                    store,
                    store_arc,
                    target,
                    &session_id,
                    total_size,
                    part_size,
                    &manifest.file_sha1_hex,
                    &endpoints,
                    &part_map,
                    &expires_at,
                    persisted_in_db,
                    api_err,
                )
                .await?
            }
        };

        delete_transfer_session_maybe_async(store, store_arc, &session_id, persisted_in_db).await;
        tracing::info!(
            rel_path = target.session_rel_path,
            box_id = %entry.id,
            total_size,
            total_parts,
            parts_reused,
            parts_uploaded,
            "completed chunked Box upload"
        );

        return Ok(ChunkedDeltaResult {
            entry,
            resumed_session,
            total_parts,
            parts_reused,
            parts_uploaded,
            range_sha1_hex: manifest.file_sha1_hex,
            range_sha256_hex,
            whole_sha256_ctx: advanced_whole_sha256,
            whole_sha1_ctx: advanced_whole_sha1,
        });
    }

    unreachable!("chunked upload fresh-session loop always returns")
}

#[allow(clippy::too_many_arguments)]
async fn handle_commit_upload_error(
    client: &BoxApiClient,
    store: &StateStore,
    store_arc: Option<&Arc<StateStore>>,
    target: &ChunkedUploadTarget<'_>,
    session_id: &str,
    total_size: u64,
    part_size: u64,
    expected_sha1_hex: &str,
    endpoints: &UploadSessionEndpoints,
    part_map: &BTreeMap<u64, UploadedPart>,
    expires_at: &str,
    persisted_in_db: bool,
    api_err: BoxApiError,
) -> Result<BoxEntry, TransferError> {
    match api_err {
        err if matches!(
            err,
            BoxApiError::PreconditionFailed { .. } | BoxApiError::Conflict { .. }
        ) =>
        {
            if let Some(reconciled) =
                reconcile_committed_session_entry(client, target, total_size, expected_sha1_hex)
                    .await
            {
                Ok(reconciled)
            } else if err.is_non_retried_transfer_rejection() {
                abort_and_cleanup_session(
                    client,
                    store,
                    store_arc,
                    &endpoints.abort,
                    session_id,
                    persisted_in_db,
                )
                .await;
                Err(TransferError::Api(err))
            } else {
                if !part_map.is_empty() {
                    let _ = persist_upload_session_maybe_async(
                        store,
                        store_arc,
                        target,
                        session_id,
                        total_size,
                        part_size,
                        endpoints,
                        part_map,
                        expires_at,
                        Utc::now(),
                    )
                    .await;
                }
                Err(TransferError::Api(err))
            }
        }
        err if err.is_non_retried_transfer_rejection() => {
            abort_and_cleanup_session(
                client,
                store,
                store_arc,
                &endpoints.abort,
                session_id,
                persisted_in_db,
            )
            .await;
            Err(TransferError::Api(err))
        }
        BoxApiError::NotFound(msg) => {
            if let Some(reconciled) =
                reconcile_committed_session_entry(client, target, total_size, expected_sha1_hex)
                    .await
            {
                Ok(reconciled)
            } else {
                delete_transfer_session_maybe_async(store, store_arc, session_id, persisted_in_db)
                    .await;
                Err(TransferError::Api(BoxApiError::NotFound(msg)))
            }
        }
        err if matches!(
            err,
            BoxApiError::Http(_)
                | BoxApiError::Api {
                    status: 500..=599,
                    ..
                }
        ) =>
        {
            if let Some(reconciled) =
                reconcile_committed_session_entry(client, target, total_size, expected_sha1_hex)
                    .await
            {
                Ok(reconciled)
            } else {
                if !part_map.is_empty() {
                    let _ = persist_upload_session_maybe_async(
                        store,
                        store_arc,
                        target,
                        session_id,
                        total_size,
                        part_size,
                        endpoints,
                        part_map,
                        expires_at,
                        Utc::now(),
                    )
                    .await;
                }
                Err(TransferError::Api(err))
            }
        }
        err => {
            if !part_map.is_empty() {
                let _ = persist_upload_session_maybe_async(
                    store,
                    store_arc,
                    target,
                    session_id,
                    total_size,
                    part_size,
                    endpoints,
                    part_map,
                    expires_at,
                    Utc::now(),
                )
                .await;
            }
            Err(TransferError::Api(err))
        }
    }
}

async fn reconcile_committed_session_entry(
    client: &BoxApiClient,
    target: &ChunkedUploadTarget<'_>,
    expected_size: u64,
    expected_sha1_hex: &str,
) -> Option<BoxEntry> {
    if let Some(existing_id) = target.existing_file_id {
        if let Ok(entry) = client.get_file_info(existing_id).await {
            if entry.size == Some(expected_size)
                && entry
                    .sha1
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(expected_sha1_hex))
            {
                tracing::info!(
                    rel_path = target.session_rel_path,
                    box_id = %entry.id,
                    "reconciled version upload session already committed on Box"
                );
                return Some(entry);
            }
        }
    } else if let Ok(items) = client.list_all_folder_items(target.parent_folder_id).await {
        if let Some(found) = items.into_iter().find(|e| {
            e.item_type == "file"
                && e.name == target.box_file_name
                && e.size == Some(expected_size)
                && e.sha1
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(expected_sha1_hex))
        }) {
            tracing::info!(
                rel_path = target.session_rel_path,
                box_id = %found.id,
                "reconciled new chunked upload session already committed on Box"
            );
            return Some(found);
        }
    }
    None
}

fn is_commit_parts_mismatch_error(err: &BoxApiError) -> bool {
    match err {
        BoxApiError::Api {
            status: 400,
            message,
            ..
        } => {
            let lower = message.to_ascii_lowercase();
            lower.contains("partid")
                || lower.contains("server parts")
                || lower.contains("parts_mismatch")
                || lower.contains("part offset")
        }
        _ => false,
    }
}

#[derive(Debug, Clone)]
struct InFlightPartMeta {
    offset: u64,
    size: u64,
    sha1_base64: String,
    sha1_hex: String,
}

enum PartConflictRecoveryOutcome {
    Recovered(UploadedPart),
    NeedsFreshSession(BoxApiError),
}

struct SinglePassCompleted {
    manifest: FileHashManifest,
    range_sha256_hex: Option<String>,
    whole_sha256_ctx: Option<RingDigestContext>,
    whole_sha1_ctx: Option<RingDigestContext>,
}

enum SinglePassLoopOutcome {
    Completed(Box<SinglePassCompleted>),
    NeedsFreshSession(BoxApiError),
}

enum MissingPartsLoopOutcome {
    Completed,
    NeedsFreshSession(BoxApiError),
}

fn uploaded_part_matches_expected(
    part: &UploadedPart,
    expected_size: u64,
    expected_sha1_hex: &str,
) -> bool {
    part.size == expected_size
        && part
            .sha1
            .as_deref()
            .map(|s| s.eq_ignore_ascii_case(expected_sha1_hex))
            .unwrap_or(true)
}

fn effective_list_parts_url(
    client: &BoxApiClient,
    endpoints: &UploadSessionEndpoints,
    session_id: &str,
) -> String {
    let base = client.config().upload_base_url.trim_end_matches('/');
    if let Some(raw) = endpoints
        .list_parts
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if raw.starts_with("http://") || raw.starts_with("https://") {
            return raw.to_string();
        }
        if raw.starts_with('/') {
            return format!("{base}{raw}");
        }
    }
    format!("{base}/api/2.0/files/upload_sessions/{session_id}/parts")
}

#[allow(clippy::too_many_arguments)]
async fn recover_upload_part_conflict(
    client: &BoxApiClient,
    target: &ChunkedUploadTarget<'_>,
    pre_snap: SourceFileSnapshot,
    session_id: &str,
    total_size: u64,
    endpoints: &UploadSessionEndpoints,
    conflict_meta: &InFlightPartMeta,
    conflict_err: BoxApiError,
    part_conflict_recoveries: &mut u32,
    expected_parts: &[PartHash],
    part_map: &mut BTreeMap<u64, UploadedPart>,
) -> Result<PartConflictRecoveryOutcome, TransferError> {
    let local_os_path = to_os_fs_path(target.local_path);
    // 1. Verify local source file did not mutate before attempting any recovery.
    check_local_path_unchanged_before_commit(&local_os_path, target.session_rel_path, pre_snap)
        .await?;

    // Fast path: an earlier `list_parts` recovery in this session already adopted this offset.
    if let Some(existing) = part_map.get(&conflict_meta.offset) {
        if uploaded_part_matches_expected(existing, conflict_meta.size, &conflict_meta.sha1_hex) {
            return Ok(PartConflictRecoveryOutcome::Recovered(existing.clone()));
        }
    }

    // 2. Cap in-session recoveries before escalating to a bounded fresh-session retry.
    if *part_conflict_recoveries >= MAX_UPLOAD_PART_CONFLICT_RECOVERIES {
        return Ok(PartConflictRecoveryOutcome::NeedsFreshSession(conflict_err));
    }
    *part_conflict_recoveries += 1;
    let recovery_attempt = *part_conflict_recoveries;

    tracing::warn!(
        rel_path = target.session_rel_path,
        session_id,
        offset = conflict_meta.offset,
        part_len = conflict_meta.size,
        attempt = recovery_attempt,
        max_attempts = MAX_UPLOAD_PART_CONFLICT_RECOVERIES,
        error = %conflict_err,
        "chunk upload part returned HTTP 409; querying Box session parts list to preserve progress"
    );

    // 3. Query Box's authoritative parts list and adopt all valid stored parts.
    let list_url = effective_list_parts_url(client, endpoints, session_id);
    let remote_parts = match client.list_upload_session_parts(&list_url).await {
        Ok(parts) => parts,
        Err(BoxApiError::NotFound(_)) => {
            tracing::warn!(
                rel_path = target.session_rel_path,
                session_id,
                "upload session expired or invalidated (404) while recovering from part HTTP 409"
            );
            return Ok(PartConflictRecoveryOutcome::NeedsFreshSession(conflict_err));
        }
        Err(err) => return Err(TransferError::Api(err)),
    };

    for sp in remote_parts {
        if let Ok(idx) = expected_parts.binary_search_by_key(&sp.offset, |p| p.offset) {
            let exp = &expected_parts[idx];
            if uploaded_part_matches_expected(&sp, exp.size, &exp.sha1_hex) {
                part_map.insert(sp.offset, sp);
            }
        }
    }

    if let Some(adopted) = part_map.get(&conflict_meta.offset) {
        if uploaded_part_matches_expected(adopted, conflict_meta.size, &conflict_meta.sha1_hex) {
            tracing::info!(
                rel_path = target.session_rel_path,
                session_id,
                offset = conflict_meta.offset,
                part_id = %adopted.part_id,
                parts_adopted_total = part_map.len(),
                "adopted already-stored chunk part from Box after mid-upload HTTP 409"
            );
            return Ok(PartConflictRecoveryOutcome::Recovered(adopted.clone()));
        }
    }

    // 4. Conflicting offset is not stored on Box: brief bounded backoff, re-check local file,
    //    re-read strictly `[range_offset + offset .. range_offset + offset + len]` (zero extra
    //    peak RAM), and retry PUT once.
    let backoff = Duration::from_millis(250u64.saturating_mul(u64::from(recovery_attempt)));
    tokio::time::sleep(backoff).await;
    check_local_path_unchanged_before_commit(&local_os_path, target.session_rel_path, pre_snap)
        .await?;

    let mem_sem = global_chunk_upload_mem_semaphore();
    let _maybe_mem_permit = mem_sem
        .try_acquire_many_owned(chunk_memory_permits_for_bytes(conflict_meta.size))
        .ok();
    let disk_offset = target.range_offset + conflict_meta.offset;
    let chunk =
        match read_file_range(&local_os_path, disk_offset, conflict_meta.size as usize).await {
            Ok(c) => c,
            Err(io_err) if io_err.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(TransferError::LocalFileChangedDuringTransfer {
                    rel_path: target.session_rel_path.to_string(),
                    detail: format!(
                    "file truncated while re-reading part at offset {} ({} bytes) after HTTP 409",
                    disk_offset, conflict_meta.size
                ),
                });
            }
            Err(io_err) => return Err(TransferError::Io(io_err)),
        };

    let actual_b64 = BASE64.encode(FastSha1::digest(&chunk).as_ref());
    if actual_b64 != conflict_meta.sha1_base64 {
        recycle_chunk_bytes_to_pool(chunk);
        return Err(TransferError::LocalFileChangedDuringTransfer {
            rel_path: target.session_rel_path.to_string(),
            detail: format!(
                "part bytes at offset {} changed while recovering from HTTP 409",
                disk_offset
            ),
        });
    }

    let recycle_handle = chunk.clone();
    let retry_res = client
        .upload_session_part(
            &endpoints.upload_part,
            conflict_meta.offset,
            total_size,
            &conflict_meta.sha1_base64,
            chunk,
        )
        .await;
    recycle_chunk_bytes_to_pool(recycle_handle);

    match retry_res {
        Ok(uploaded) => {
            tracing::info!(
                rel_path = target.session_rel_path,
                session_id,
                offset = conflict_meta.offset,
                part_id = %uploaded.part_id,
                "re-uploaded chunk part cleanly after mid-upload HTTP 409"
            );
            Ok(PartConflictRecoveryOutcome::Recovered(uploaded))
        }
        Err(BoxApiError::UploadPartConflict {
            code,
            message,
            request_id,
        }) => {
            tracing::warn!(
                rel_path = target.session_rel_path,
                session_id,
                offset = conflict_meta.offset,
                "single-part retry after HTTP 409 conflicted again; requesting fresh upload session"
            );
            Ok(PartConflictRecoveryOutcome::NeedsFreshSession(
                BoxApiError::UploadPartConflict {
                    code,
                    message,
                    request_id,
                },
            ))
        }
        Err(BoxApiError::NotFound(_)) => {
            Ok(PartConflictRecoveryOutcome::NeedsFreshSession(conflict_err))
        }
        Err(err) => Err(TransferError::Api(err)),
    }
}

struct FinishedStreamHashes {
    file_sha1_base64: String,
    file_sha1_hex: String,
    range_sha256_hex: Option<String>,
    whole_sha256_ctx: Option<RingDigestContext>,
    whole_sha1_ctx: Option<RingDigestContext>,
}

enum StreamChunkMsg {
    Chunk {
        part: PartHash,
        bytes: Bytes,
        mem_permit: OwnedSemaphorePermit,
    },
    Finished(Box<FinishedStreamHashes>),
}

#[allow(clippy::too_many_arguments)]
async fn upload_parts_single_pass_streaming(
    client: &BoxApiClient,
    store: &StateStore,
    store_arc: Option<&Arc<StateStore>>,
    target: &ChunkedUploadTarget<'_>,
    file: tokio::fs::File,
    pre_snap: SourceFileSnapshot,
    session_id: &str,
    part_size: u64,
    total_parts: usize,
    endpoints: &UploadSessionEndpoints,
    expires_at: &str,
    effective_concurrency: usize,
    session_started: tokio::time::Instant,
    persisted_in_db: &mut bool,
    part_map: &mut BTreeMap<u64, UploadedPart>,
    mut whole_sha256_ctx: Option<RingDigestContext>,
    mut whole_sha1_ctx: Option<RingDigestContext>,
) -> Result<SinglePassLoopOutcome, TransferError> {
    let range_offset = target.range_offset;
    let total_size = target.range_len;
    let compute_sha256 = target.compute_sha256;
    let is_full_file = range_offset == 0 && total_size == pre_snap.size;
    let std_file = file.into_std().await;
    let rel_path_owned = target.session_rel_path.to_string();
    let lookahead_slots = effective_single_pass_lookahead(part_size);
    let mem_sem = global_chunk_upload_mem_semaphore();
    let rt_handle = tokio::runtime::Handle::current();

    // Bounded lookahead channel (2 slots for <= 8 MiB parts, 1 slot for >= 16 MiB parts) paired
    // with the process-wide chunk RAM semaphore overlaps sequential disk read + hardware hashing
    // with concurrent HTTPS uploads while bounding total daemon chunk RAM strictly.
    let (chunk_tx, mut chunk_rx) =
        tokio::sync::mpsc::channel::<Result<StreamChunkMsg, TransferError>>(lookahead_slots);
    let producer = tokio::task::spawn_blocking(move || {
        let mut std_file_guard = RangeDontNeedGuard {
            file: std_file,
            offset: if is_full_file { 0 } else { range_offset },
            len: if is_full_file { 0 } else { total_size },
        };
        let std_file = &mut std_file_guard.file;
        if let Err(err) = std_file.seek(SeekFrom::Start(range_offset)) {
            let _ = chunk_tx.blocking_send(Err(TransferError::Io(err)));
            return;
        }
        if let Err(err) = check_std_file_unchanged(std_file, &rel_path_owned, pre_snap) {
            let _ = chunk_tx.blocking_send(Err(err));
            return;
        }
        advise_std_file_sequential(std_file);

        let mut file_sha1 = FastSha1::new();
        let mut range_sha256 = compute_sha256.then(|| RingDigestContext::new(&ring_digest::SHA256));
        let mut offset = 0u64;
        while offset < total_size {
            let this_part_len = (total_size - offset).min(part_size);
            let permits = chunk_memory_permits_for_bytes(this_part_len);
            let Some(mem_permit) = rt_handle.block_on(async {
                tokio::select! {
                    biased;
                    _ = chunk_tx.closed() => None,
                    res = Arc::clone(&mem_sem).acquire_many_owned(permits) => res.ok(),
                }
            }) else {
                return;
            };
            let mut buf = take_chunk_buffer_from_pool(this_part_len as usize);
            let mut filled = 0usize;
            while filled < buf.len() {
                match std_file.read(&mut buf[filled..]) {
                    Ok(0) => {
                        let _ = chunk_tx.blocking_send(Err(
                            TransferError::LocalFileChangedDuringTransfer {
                                rel_path: rel_path_owned,
                                detail: format!(
                                    "file truncated while streaming at offset {} (expected {} bytes)",
                                    range_offset + offset + filled as u64,
                                    pre_snap.size
                                ),
                            },
                        ));
                        return;
                    }
                    Ok(n) => filled += n,
                    Err(io_err) => {
                        let _ = chunk_tx.blocking_send(Err(TransferError::Io(io_err)));
                        return;
                    }
                }
            }
            if let Err(err) = check_std_file_unchanged(std_file, &rel_path_owned, pre_snap) {
                let _ = chunk_tx.blocking_send(Err(err));
                return;
            }
            advise_std_file_dontneed(std_file, range_offset + offset, this_part_len);

            file_sha1.update(&buf);
            if let Some(ref mut s256) = range_sha256 {
                s256.update(&buf);
            }
            if let Some(ref mut w256) = whole_sha256_ctx {
                w256.update(&buf);
            }
            if let Some(ref mut w1) = whole_sha1_ctx {
                w1.update(&buf);
            }
            let p_sha1 = FastSha1::digest(&buf);
            let part = PartHash {
                offset,
                size: this_part_len,
                sha1_base64: BASE64.encode(p_sha1.as_ref()),
                sha1_hex: hex::encode(p_sha1.as_ref()),
                sha512_hex: String::new(),
            };
            if chunk_tx
                .blocking_send(Ok(StreamChunkMsg::Chunk {
                    part,
                    bytes: Bytes::from(buf),
                    mem_permit,
                }))
                .is_err()
            {
                return;
            }
            offset += this_part_len;
        }
        let f_sha1 = file_sha1.finalize();
        let range_sha256_hex = range_sha256.map(|h| hex::encode(h.finish().as_ref()));
        let _ = chunk_tx.blocking_send(Ok(StreamChunkMsg::Finished(Box::new(
            FinishedStreamHashes {
                file_sha1_base64: BASE64.encode(f_sha1.as_ref()),
                file_sha1_hex: hex::encode(f_sha1.as_ref()),
                range_sha256_hex,
                whole_sha256_ctx,
                whole_sha1_ctx,
            },
        ))));
    });

    let mut parts = Vec::with_capacity(total_parts);
    let mut in_flight = FuturesUnordered::new();
    let mut uploaded_so_far = 0usize;
    let max_in_flight = effective_concurrency.max(1);
    let info_log_every = (total_parts / 4).max(1);
    let log_info_milestones = total_size >= CHUNK_PROGRESS_INFO_THRESHOLD_BYTES && total_parts >= 4;
    let mut last_session_persist: Option<tokio::time::Instant> = None;
    let mut parts_since_persist = 0usize;
    let mut part_conflict_recoveries = 0u32;
    let mut producer_done = false;
    let mut finished_hashes: Option<Box<FinishedStreamHashes>> = None;

    while !producer_done || !in_flight.is_empty() {
        // Drive any already-queued HTTP PUT concurrently with receiving the next chunk so
        // waiting on the global chunk memory semaphore can never stall in-flight uploads that
        // will release permits upon completion (deadlock-free for any worker count).
        let mut completed_opt = None;
        let incoming_opt = if !producer_done && in_flight.len() < max_in_flight {
            if in_flight.is_empty() {
                Some(chunk_rx.recv().await)
            } else {
                tokio::select! {
                    msg = chunk_rx.recv() => Some(msg),
                    res = in_flight.next() => {
                        completed_opt = res;
                        None
                    }
                }
            }
        } else {
            completed_opt = in_flight.next().await;
            None
        };

        if let Some(incoming) = incoming_opt {
            match incoming {
                Some(Ok(StreamChunkMsg::Chunk {
                    part,
                    bytes,
                    mem_permit,
                })) => {
                    let part_meta = InFlightPartMeta {
                        offset: part.offset,
                        size: part.size,
                        sha1_base64: part.sha1_base64.clone(),
                        sha1_hex: part.sha1_hex.clone(),
                    };
                    parts.push(part);
                    let upload_url = endpoints.upload_part.clone();
                    in_flight.push(async move {
                        let recycle_handle = bytes.clone();
                        let res = client
                            .upload_session_part(
                                &upload_url,
                                part_meta.offset,
                                total_size,
                                &part_meta.sha1_base64,
                                bytes,
                            )
                            .await
                            .map_err(TransferError::Api);
                        recycle_chunk_bytes_to_pool(recycle_handle);
                        drop(mem_permit);
                        (part_meta, res)
                    });
                }
                Some(Ok(StreamChunkMsg::Finished(hashes))) => {
                    finished_hashes = Some(hashes);
                    producer_done = true;
                }
                Some(Err(err)) => {
                    drop(in_flight);
                    drop(chunk_rx);
                    let _ = producer.await;
                    if err.is_skippable_local_source_error() {
                        abort_and_cleanup_session(
                            client,
                            store,
                            store_arc,
                            &endpoints.abort,
                            session_id,
                            *persisted_in_db,
                        )
                        .await;
                    } else if !part_map.is_empty()
                        && (!*persisted_in_db || parts_since_persist > 0)
                        && persist_upload_session_maybe_async(
                            store,
                            store_arc,
                            target,
                            session_id,
                            total_size,
                            part_size,
                            endpoints,
                            part_map,
                            expires_at,
                            Utc::now(),
                        )
                        .await
                        .is_ok()
                    {
                        *persisted_in_db = true;
                    }
                    return Err(err);
                }
                None => {
                    producer_done = true;
                }
            }
        }

        if let Some((part_meta, raw_res)) = completed_opt {
            let resolved_res = match raw_res {
                Err(TransferError::Api(conflict_err @ BoxApiError::UploadPartConflict { .. })) => {
                    let prev_part_map_len = part_map.len();
                    let recovery_res = Box::pin(recover_upload_part_conflict(
                        client,
                        target,
                        pre_snap,
                        session_id,
                        total_size,
                        endpoints,
                        &part_meta,
                        conflict_err,
                        &mut part_conflict_recoveries,
                        &parts,
                        part_map,
                    ))
                    .await;
                    parts_since_persist += part_map.len().saturating_sub(prev_part_map_len);
                    match recovery_res {
                        Ok(PartConflictRecoveryOutcome::Recovered(u)) => Ok(u),
                        Ok(PartConflictRecoveryOutcome::NeedsFreshSession(conflict_err)) => {
                            drop(in_flight);
                            drop(chunk_rx);
                            let _ = producer.await;
                            abort_and_cleanup_session(
                                client,
                                store,
                                store_arc,
                                &endpoints.abort,
                                session_id,
                                *persisted_in_db,
                            )
                            .await;
                            *persisted_in_db = false;
                            return Ok(SinglePassLoopOutcome::NeedsFreshSession(conflict_err));
                        }
                        Err(err) => Err(err),
                    }
                }
                other => other,
            };

            let uploaded = match resolved_res {
                Ok(u) => u,
                Err(err) if err.is_skippable_local_source_error() => {
                    drop(in_flight);
                    drop(chunk_rx);
                    let _ = producer.await;
                    abort_and_cleanup_session(
                        client,
                        store,
                        store_arc,
                        &endpoints.abort,
                        session_id,
                        *persisted_in_db,
                    )
                    .await;
                    return Err(err);
                }
                Err(TransferError::Api(api_err)) if api_err.is_non_retried_transfer_rejection() => {
                    drop(in_flight);
                    drop(chunk_rx);
                    let _ = producer.await;
                    abort_and_cleanup_session(
                        client,
                        store,
                        store_arc,
                        &endpoints.abort,
                        session_id,
                        *persisted_in_db,
                    )
                    .await;
                    return Err(TransferError::Api(api_err));
                }
                Err(TransferError::Api(BoxApiError::NotFound(msg))) => {
                    drop(in_flight);
                    drop(chunk_rx);
                    let _ = producer.await;
                    delete_transfer_session_maybe_async(
                        store,
                        store_arc,
                        session_id,
                        *persisted_in_db,
                    )
                    .await;
                    return Err(TransferError::Api(BoxApiError::NotFound(msg)));
                }
                Err(err) => {
                    drop(in_flight);
                    drop(chunk_rx);
                    let _ = producer.await;
                    if !part_map.is_empty()
                        && (!*persisted_in_db || parts_since_persist > 0)
                        && persist_upload_session_maybe_async(
                            store,
                            store_arc,
                            target,
                            session_id,
                            total_size,
                            part_size,
                            endpoints,
                            part_map,
                            expires_at,
                            Utc::now(),
                        )
                        .await
                        .is_ok()
                    {
                        *persisted_in_db = true;
                    }
                    return Err(err);
                }
            };
            part_map.insert(uploaded.offset, uploaded);
            uploaded_so_far += 1;
            parts_since_persist += 1;
            let all_parts_done = uploaded_so_far >= total_parts;
            let elapsed_since_anchor = last_session_persist.unwrap_or(session_started).elapsed();
            let should_persist = !all_parts_done
                && (parts_since_persist >= CHUNK_SESSION_PERSIST_PART_INTERVAL
                    || elapsed_since_anchor >= CHUNK_SESSION_PERSIST_TIME_INTERVAL);
            if should_persist {
                persist_upload_session_maybe_async(
                    store,
                    store_arc,
                    target,
                    session_id,
                    total_size,
                    part_size,
                    endpoints,
                    part_map,
                    expires_at,
                    Utc::now(),
                )
                .await?;
                *persisted_in_db = true;
                last_session_persist = Some(tokio::time::Instant::now());
                parts_since_persist = 0;
            }
            if log_info_milestones
                && (uploaded_so_far == total_parts
                    || uploaded_so_far.is_multiple_of(info_log_every))
            {
                tracing::info!(
                    rel_path = target.session_rel_path,
                    session_id,
                    parts_completed = part_map.len(),
                    total_parts,
                    uploaded_this_run = uploaded_so_far,
                    "chunked upload progress"
                );
            } else {
                tracing::debug!(
                    rel_path = target.session_rel_path,
                    session_id,
                    parts_completed = part_map.len(),
                    total_parts,
                    uploaded_this_run = uploaded_so_far,
                    "chunked upload progress"
                );
            }
        }
    }

    drop(chunk_rx);
    let _ = producer.await;
    let hashes = finished_hashes.ok_or_else(|| {
        TransferError::Io(io::Error::other(
            "chunked upload reader exited before producing whole-file SHA-1",
        ))
    })?;
    Ok(SinglePassLoopOutcome::Completed(Box::new(
        SinglePassCompleted {
            manifest: FileHashManifest {
                total_size,
                part_size,
                file_sha1_base64: hashes.file_sha1_base64,
                file_sha1_hex: hashes.file_sha1_hex,
                parts,
            },
            range_sha256_hex: hashes.range_sha256_hex,
            whole_sha256_ctx: hashes.whole_sha256_ctx,
            whole_sha1_ctx: hashes.whole_sha1_ctx,
        },
    )))
}

#[allow(clippy::too_many_arguments)]
async fn upload_missing_parts_chunked(
    client: &BoxApiClient,
    store: &StateStore,
    store_arc: Option<&Arc<StateStore>>,
    target: &ChunkedUploadTarget<'_>,
    pre_snap: SourceFileSnapshot,
    session_id: &str,
    total_size: u64,
    part_size: u64,
    total_parts: usize,
    endpoints: &UploadSessionEndpoints,
    expires_at: &str,
    effective_concurrency: usize,
    session_started: tokio::time::Instant,
    persisted_in_db: &mut bool,
    expected_parts: &[PartHash],
    misses_to_upload: Vec<PartHash>,
    part_map: &mut BTreeMap<u64, UploadedPart>,
) -> Result<MissingPartsLoopOutcome, TransferError> {
    let parts_to_upload = misses_to_upload.len();
    let sem = Arc::new(Semaphore::new(effective_concurrency));
    let mem_sem = global_chunk_upload_mem_semaphore();
    let mut futs = FuturesUnordered::new();

    for part in misses_to_upload {
        let permit_sem = Arc::clone(&sem);
        let mem_permit_sem = Arc::clone(&mem_sem);
        let upload_url = endpoints.upload_part.clone();
        let local_path = to_os_fs_path(target.local_path);
        let rel_path_owned = target.session_rel_path.to_string();
        let disk_offset = target.range_offset + part.offset;

        futs.push(async move {
            let part_meta = InFlightPartMeta {
                offset: part.offset,
                size: part.size,
                sha1_base64: part.sha1_base64.clone(),
                sha1_hex: part.sha1_hex.clone(),
            };
            let res: Result<UploadedPart, TransferError> = async {
                let _permit = permit_sem
                    .acquire_owned()
                    .await
                    .map_err(|_| TransferError::Io(io::Error::other("semaphore closed")))?;
                let mem_permit = mem_permit_sem
                    .acquire_many_owned(chunk_memory_permits_for_bytes(part.size))
                    .await
                    .map_err(|_| TransferError::Io(io::Error::other("memory semaphore closed")))?;
                let chunk =
                    match read_file_range(&local_path, disk_offset, part.size as usize).await {
                        Ok(c) => c,
                        Err(io_err) if io_err.kind() == io::ErrorKind::UnexpectedEof => {
                            return Err(TransferError::LocalFileChangedDuringTransfer {
                                rel_path: rel_path_owned,
                                detail: format!(
                                    "file truncated before reading part at offset {} ({} bytes)",
                                    disk_offset, part.size
                                ),
                            });
                        }
                        Err(io_err) => return Err(TransferError::Io(io_err)),
                    };
                // Verify the part still matches the Pass-1 hash BEFORE uploading so in-place edits
                // never send mismatched bytes to Box or produce torn multi-part commits.
                let actual_b64 = BASE64.encode(FastSha1::digest(&chunk).as_ref());
                if actual_b64 != part.sha1_base64 {
                    recycle_chunk_bytes_to_pool(chunk);
                    return Err(TransferError::LocalFileChangedDuringTransfer {
                        rel_path: rel_path_owned,
                        detail: format!(
                            "part bytes at offset {} changed between hashing and upload",
                            disk_offset
                        ),
                    });
                }
                let recycle_handle = chunk.clone();
                let uploaded_res = client
                    .upload_session_part(
                        &upload_url,
                        part.offset,
                        total_size,
                        &part.sha1_base64,
                        chunk,
                    )
                    .await;
                recycle_chunk_bytes_to_pool(recycle_handle);
                drop(mem_permit);
                Ok(uploaded_res?)
            }
            .await;
            (part_meta, res)
        });
    }

    let mut uploaded_so_far = 0usize;
    let info_log_every = (parts_to_upload / 4).max(1);
    let log_info_milestones =
        total_size >= CHUNK_PROGRESS_INFO_THRESHOLD_BYTES && parts_to_upload >= 4;
    let mut last_session_persist: Option<tokio::time::Instant> = None;
    let mut parts_since_persist = 0usize;
    let mut part_conflict_recoveries = 0u32;
    while let Some((part_meta, raw_res)) = futs.next().await {
        let resolved_res = match raw_res {
            Err(TransferError::Api(conflict_err @ BoxApiError::UploadPartConflict { .. })) => {
                let prev_part_map_len = part_map.len();
                let recovery_res = Box::pin(recover_upload_part_conflict(
                    client,
                    target,
                    pre_snap,
                    session_id,
                    total_size,
                    endpoints,
                    &part_meta,
                    conflict_err,
                    &mut part_conflict_recoveries,
                    expected_parts,
                    part_map,
                ))
                .await;
                parts_since_persist += part_map.len().saturating_sub(prev_part_map_len);
                match recovery_res {
                    Ok(PartConflictRecoveryOutcome::Recovered(u)) => Ok(u),
                    Ok(PartConflictRecoveryOutcome::NeedsFreshSession(conflict_err)) => {
                        drop(futs);
                        abort_and_cleanup_session(
                            client,
                            store,
                            store_arc,
                            &endpoints.abort,
                            session_id,
                            *persisted_in_db,
                        )
                        .await;
                        *persisted_in_db = false;
                        return Ok(MissingPartsLoopOutcome::NeedsFreshSession(conflict_err));
                    }
                    Err(err) => Err(err),
                }
            }
            other => other,
        };

        let uploaded = match resolved_res {
            Ok(u) => u,
            Err(err) if err.is_skippable_local_source_error() => {
                drop(futs);
                abort_and_cleanup_session(
                    client,
                    store,
                    store_arc,
                    &endpoints.abort,
                    session_id,
                    *persisted_in_db,
                )
                .await;
                return Err(err);
            }
            Err(TransferError::Api(api_err)) if api_err.is_non_retried_transfer_rejection() => {
                drop(futs);
                abort_and_cleanup_session(
                    client,
                    store,
                    store_arc,
                    &endpoints.abort,
                    session_id,
                    *persisted_in_db,
                )
                .await;
                return Err(TransferError::Api(api_err));
            }
            Err(TransferError::Api(BoxApiError::NotFound(msg))) => {
                // Server-side upload session disappeared/expired; drop stale SQLite row so
                // the next retry creates a fresh session cleanly.
                drop(futs);
                delete_transfer_session_maybe_async(store, store_arc, session_id, *persisted_in_db)
                    .await;
                return Err(TransferError::Api(BoxApiError::NotFound(msg)));
            }
            Err(err) => {
                drop(futs);
                if !part_map.is_empty()
                    && (!*persisted_in_db || parts_since_persist > 0)
                    && persist_upload_session_maybe_async(
                        store,
                        store_arc,
                        target,
                        session_id,
                        total_size,
                        part_size,
                        endpoints,
                        part_map,
                        expires_at,
                        Utc::now(),
                    )
                    .await
                    .is_ok()
                {
                    *persisted_in_db = true;
                }
                return Err(err);
            }
        };
        part_map.insert(uploaded.offset, uploaded);
        uploaded_so_far += 1;
        parts_since_persist += 1;
        let all_parts_done = uploaded_so_far >= parts_to_upload;
        let elapsed_since_anchor = last_session_persist.unwrap_or(session_started).elapsed();
        let should_persist = !all_parts_done
            && (parts_since_persist >= CHUNK_SESSION_PERSIST_PART_INTERVAL
                || elapsed_since_anchor >= CHUNK_SESSION_PERSIST_TIME_INTERVAL);
        if should_persist {
            persist_upload_session_maybe_async(
                store,
                store_arc,
                target,
                session_id,
                total_size,
                part_size,
                endpoints,
                part_map,
                expires_at,
                Utc::now(),
            )
            .await?;
            *persisted_in_db = true;
            last_session_persist = Some(tokio::time::Instant::now());
            parts_since_persist = 0;
        }
        if log_info_milestones
            && (uploaded_so_far == parts_to_upload
                || uploaded_so_far.is_multiple_of(info_log_every))
        {
            tracing::info!(
                rel_path = target.session_rel_path,
                session_id,
                parts_completed = part_map.len(),
                total_parts,
                uploaded_this_run = uploaded_so_far,
                "chunked upload progress"
            );
        } else {
            tracing::debug!(
                rel_path = target.session_rel_path,
                session_id,
                parts_completed = part_map.len(),
                total_parts,
                uploaded_this_run = uploaded_so_far,
                "chunked upload progress"
            );
        }
    }
    Ok(MissingPartsLoopOutcome::Completed)
}

async fn resolve_or_create_upload_session(
    client: &BoxApiClient,
    store: &StateStore,
    target: &ChunkedUploadTarget<'_>,
    total_size: u64,
    now: DateTime<Utc>,
) -> Result<
    (
        String,
        u64,
        UploadSessionEndpoints,
        String,
        Vec<UploadedPart>,
        bool,
    ),
    TransferError,
> {
    if let Some(existing) = store.find_active_transfer_session(
        target.sync_root_id,
        target.session_rel_path,
        TransferDirection::Upload,
        now,
    )? {
        let decoded = decode_persisted_upload_state(
            &existing.completed_parts_json,
            &existing.session_id,
            client.config().upload_base_url.as_str(),
        );
        let target_metadata_matches = if target.existing_file_id.is_none() {
            decoded
                .parent_folder_id
                .as_deref()
                .is_none_or(|p| p == target.parent_folder_id)
                && decoded
                    .box_file_name
                    .as_deref()
                    .is_none_or(|n| n == target.box_file_name)
        } else {
            decoded
                .box_file_name
                .as_deref()
                .is_none_or(|n| n == target.box_file_name)
        };
        let same_target = existing.total_size == total_size as i64
            && existing.box_item_id.as_deref() == target.existing_file_id
            && existing.etag.as_deref() == target.if_match_etag
            && existing.part_size > 0
            && target_metadata_matches;

        if same_target {
            let endpoints = decoded.endpoints;
            let mut parts = decoded.parts;
            let mut session_valid = true;
            if let Some(ref list_url) = endpoints.list_parts {
                match client.list_upload_session_parts(list_url).await {
                    Ok(server_parts) => {
                        // Box's server-side parts list is the sole authoritative set of `part_id`s
                        // that `commit_upload_session` will accept; replace stale local SQLite
                        // entries rather than keeping outdated `part_id`s.
                        let mut by_offset: BTreeMap<u64, UploadedPart> = BTreeMap::new();
                        for sp in server_parts {
                            by_offset.insert(sp.offset, sp);
                        }
                        parts = by_offset.into_values().collect();
                    }
                    Err(BoxApiError::NotFound(_)) => {
                        tracing::info!(
                            rel_path = target.session_rel_path,
                            session_id = %existing.session_id,
                            "persisted Box upload session no longer exists on server (404); recreating"
                        );
                        let _ = store.delete_transfer_session(&existing.session_id);
                        session_valid = false;
                    }
                    Err(err) => {
                        tracing::warn!(
                            rel_path = target.session_rel_path,
                            session_id = %existing.session_id,
                            error = %err,
                            "failed to query server-side uploaded parts; resuming from local SQLite checkpoint"
                        );
                    }
                }
            }
            if session_valid {
                return Ok((
                    existing.session_id,
                    existing.part_size as u64,
                    endpoints,
                    existing.expires_at,
                    parts,
                    true,
                ));
            }
        } else {
            // File changed locally or remotely since interrupted session; clean it up.
            let _ = client
                .abort_upload_session_by_id(&existing.session_id)
                .await;
            let _ = store.delete_transfer_session(&existing.session_id);
        }
    }

    let session: UploadSession = match target.existing_file_id {
        Some(file_id) => {
            client
                .create_file_version_upload_session(file_id, Some(target.box_file_name), total_size)
                .await?
        }
        None => {
            client
                .create_upload_session(target.parent_folder_id, target.box_file_name, total_size)
                .await?
        }
    };

    Ok((
        session.id,
        session.part_size,
        session.session_endpoints,
        session.session_expires_at,
        Vec::new(),
        false,
    ))
}

#[allow(clippy::too_many_arguments)]
fn build_transfer_session_row(
    target: &ChunkedUploadTarget<'_>,
    session_id: &str,
    total_size: u64,
    part_size: u64,
    endpoints: &UploadSessionEndpoints,
    part_map: &BTreeMap<u64, UploadedPart>,
    expires_at: &str,
    now: DateTime<Utc>,
) -> Result<TransferSession, TransferError> {
    let persisted = PersistedUploadState {
        endpoints: endpoints.clone(),
        parts: part_map.values().cloned().collect(),
        parent_folder_id: Some(target.parent_folder_id.to_string()),
        box_file_name: Some(target.box_file_name.to_string()),
    };
    let json = serde_json::to_string(&persisted)
        .map_err(|e| TransferError::Io(io::Error::new(io::ErrorKind::InvalidData, e)))?;
    let now_str = format_utc(now);
    Ok(TransferSession {
        session_id: session_id.to_string(),
        sync_root_id: target.sync_root_id,
        box_item_id: target.existing_file_id.map(str::to_string),
        rel_path: target.session_rel_path.to_string(),
        direction: TransferDirection::Upload,
        local_temp_path: None,
        total_size: total_size as i64,
        part_size: part_size as i64,
        completed_parts_json: json,
        etag: target.if_match_etag.map(str::to_string),
        expires_at: expires_at.to_string(),
        created_at: now_str.clone(),
        updated_at: now_str,
    })
}

fn decode_persisted_upload_state(
    raw: &str,
    session_id: &str,
    upload_base_url: &str,
) -> DecodedPersistedUploadState {
    if let Ok(state) = serde_json::from_str::<PersistedUploadState>(raw) {
        return DecodedPersistedUploadState {
            endpoints: state.endpoints,
            parts: state.parts,
            parent_folder_id: state.parent_folder_id,
            box_file_name: state.box_file_name,
        };
    }
    let parts: Vec<UploadedPart> = serde_json::from_str(raw).unwrap_or_default();
    let base = upload_base_url.trim_end_matches('/');
    let session_url = format!("{base}/api/2.0/files/upload_sessions/{session_id}");
    let endpoints = UploadSessionEndpoints {
        upload_part: session_url.clone(),
        commit: format!("{session_url}/commit"),
        abort: session_url.clone(),
        list_parts: Some(format!("{session_url}/parts")),
        status: Some(session_url.clone()),
        log_event: None,
        plan: Some(format!("{session_url}/plan")),
    };
    DecodedPersistedUploadState {
        endpoints,
        parts,
        parent_folder_id: None,
        box_file_name: None,
    }
}

fn collect_plan_hits_and_misses(
    plan_resp: UploadPlanResponse,
    part_index: &HashMap<u64, &PartHash>,
    part_map: &mut BTreeMap<u64, UploadedPart>,
    parts_reused: &mut usize,
    misses_to_upload: &mut Vec<PartHash>,
) {
    for hit in plan_resp.hits {
        if let Some(expected) = part_index.get(&hit.offset) {
            if expected.size == hit.size && !part_map.contains_key(&hit.offset) {
                part_map.insert(
                    hit.offset,
                    UploadedPart {
                        part_id: hit.part_id,
                        offset: hit.offset,
                        size: hit.size,
                        sha1: hit.sha1.or_else(|| Some(expected.sha1_hex.clone())),
                        sha512: hit.sha512,
                    },
                );
                *parts_reused += 1;
            }
        }
    }

    for miss in plan_resp.misses {
        if !part_map.contains_key(&miss.offset) {
            if let Some(part) = part_index.get(&miss.offset) {
                misses_to_upload.push((*part).clone());
            }
        }
    }

    // Defensive check: ensure any part missing from both hits and misses is still uploaded.
    for (offset, part) in part_index {
        let already_covered =
            part_map.contains_key(offset) || misses_to_upload.iter().any(|m| m.offset == *offset);
        if !already_covered {
            misses_to_upload.push((*part).clone());
        }
    }
    misses_to_upload.sort_by_key(|p| p.offset);
}

fn validate_part_coverage(
    rel_path: &str,
    total_size: u64,
    parts: &[UploadedPart],
) -> Result<(), TransferError> {
    let mut cursor = 0u64;
    for part in parts {
        if part.offset != cursor {
            return Err(TransferError::InvalidAssembly {
                rel_path: rel_path.to_string(),
                detail: format!("expected part at offset {cursor}, found {}", part.offset),
            });
        }
        cursor = cursor.saturating_add(part.size);
    }
    if cursor != total_size {
        return Err(TransferError::InvalidAssembly {
            rel_path: rel_path.to_string(),
            detail: format!("assembled size {cursor} != expected {total_size}"),
        });
    }
    Ok(())
}

async fn read_file_range(path: &Path, offset: u64, len: usize) -> io::Result<Bytes> {
    let owned_path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let (file, _) = open_regular_std_file_nofollow(&owned_path)?;
        let mut guard = StdFileDontNeedGuard(file);
        guard.0.seek(SeekFrom::Start(offset))?;
        let mut buf = take_chunk_buffer_from_pool(len);
        guard.0.read_exact(&mut buf)?;
        if len > 0 {
            advise_std_file_dontneed(&guard.0, offset, len as u64);
        }
        Ok(Bytes::from(buf))
    })
    .await
    .map_err(|e| io::Error::other(e.to_string()))?
}

/// Computes the sibling `.boxpart` temporary path in the target file's parent directory
/// so atomic `rename()` stays on the same filesystem and large downloads stay out of `.AppImage.home`.
/// Falls back to a compact deterministic hash name (`.obs-part-<16hex>.boxpart`) when
/// `.{file_name}.boxpart` would exceed the 255-byte filesystem component limit.
pub fn boxpart_path_for(target_path: &Path) -> PathBuf {
    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("download");
    let candidate = format!(".{file_name}.boxpart");
    let part_name = if candidate.len() <= 250 {
        candidate
    } else {
        let digest = hex::encode(FastSha1::digest(file_name.as_bytes()).as_ref());
        format!(".obs-part-{}.boxpart", &digest[..16])
    };
    match target_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(part_name),
        _ => PathBuf::from(part_name),
    }
}

/// Streams a Box file download into `<target>.boxpart` with HTTP `Range` + `If-Range` resume,
/// verifies SHA-1 and size, and atomically `rename()`s into `target_path`.
pub async fn download_file_resumable(
    client: &BoxApiClient,
    store: &StateStore,
    req: &DownloadRequest<'_>,
) -> Result<DownloadOutcome, TransferError> {
    let target_os_path = to_os_fs_path(req.target_path);
    if let Some(parent) = target_os_path.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent).await?;
        }
    }

    let boxpart_path = to_os_fs_path(&boxpart_path_for(req.target_path));

    let now = Utc::now();
    let session_id = format!("dl:{}:{}", req.sync_root_id, req.box_file_id);
    let now_str = format_utc(now);
    store.upsert_transfer_session(&TransferSession {
        session_id: session_id.clone(),
        sync_root_id: req.sync_root_id,
        box_item_id: Some(req.box_file_id.to_string()),
        rel_path: req.rel_path.to_string(),
        direction: TransferDirection::Download,
        local_temp_path: Some(boxpart_path.to_string_lossy().into_owned()),
        total_size: req.expected_size.unwrap_or(0) as i64,
        part_size: 0,
        completed_parts_json: "[]".to_string(),
        etag: req.expected_etag.map(str::to_string),
        expires_at: format_utc(now + ChronoDuration::hours(24)),
        created_at: now_str.clone(),
        updated_at: now_str,
    })?;

    let mut resumed_from_bytes = 0u64;
    let max_stream_attempts = client.config().max_retries.saturating_add(1).clamp(1, 6);
    let mut attempt = 0usize;
    let inline_hash = loop {
        let existing_len = match tokio::fs::symlink_metadata(&boxpart_path).await {
            Ok(m) if m.is_file() => m.len(),
            Ok(_) => {
                let _ = tokio::fs::remove_file(&boxpart_path).await;
                0
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            Err(e) => return Err(TransferError::Io(e)),
        };

        let resp = client
            .download_file_range(
                req.box_file_id,
                if existing_len > 0 {
                    Some(existing_len)
                } else {
                    None
                },
                req.expected_etag,
            )
            .await?;

        let status = resp.status();
        let stream_res = if status == StatusCode::RANGE_NOT_SATISFIABLE {
            if req.expected_size == Some(existing_len) && existing_len > 0 {
                if resumed_from_bytes == 0 {
                    resumed_from_bytes = existing_len;
                }
                Ok(None)
            } else {
                let _ = tokio::fs::remove_file(&boxpart_path).await;
                let fresh_resp = client
                    .download_file_range(req.box_file_id, None, None)
                    .await?;
                stream_response_to_file(
                    fresh_resp,
                    &boxpart_path,
                    false,
                    client.bandwidth_limiter(),
                )
                .await
            }
        } else if status == StatusCode::PARTIAL_CONTENT && existing_len > 0 {
            if resumed_from_bytes == 0 {
                resumed_from_bytes = existing_len;
            }
            stream_response_to_file(resp, &boxpart_path, true, client.bandwidth_limiter()).await
        } else {
            stream_response_to_file(resp, &boxpart_path, false, client.bandwidth_limiter()).await
        };

        match stream_res {
            Ok(hash_opt) => break hash_opt,
            Err(TransferError::Api(BoxApiError::Http(msg)))
                if attempt + 1 < max_stream_attempts =>
            {
                let delay = client
                    .config()
                    .base_retry_delay
                    .saturating_mul(1u32 << attempt.min(5))
                    .min(Duration::from_secs(2));
                tracing::warn!(
                    rel_path = req.rel_path,
                    box_file_id = req.box_file_id,
                    attempt = attempt + 1,
                    max_attempts = max_stream_attempts,
                    error = %msg,
                    "download body stream interrupted mid-transfer; resuming via HTTP Range"
                );
                attempt += 1;
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
            }
            Err(err) => return Err(err),
        }
    };

    let (actual_sha1_hex, actual_size) = match inline_hash {
        Some((sha1_hex, written)) => (sha1_hex, written),
        None => {
            let (sha1_hex, _, size) =
                compute_file_sha1(&boxpart_path, DEFAULT_HASH_BUFFER_BYTES).await?;
            (sha1_hex, size)
        }
    };

    if let Some(expected_size) = req.expected_size {
        if actual_size != expected_size {
            let _ = tokio::fs::remove_file(&boxpart_path).await;
            let _ = store.delete_transfer_session(&session_id);
            return Err(TransferError::SizeMismatch {
                rel_path: req.rel_path.to_string(),
                expected: expected_size,
                actual: actual_size,
            });
        }
    }

    if let Some(expected_sha1) = req.expected_sha1 {
        if !actual_sha1_hex.eq_ignore_ascii_case(expected_sha1) {
            let _ = tokio::fs::remove_file(&boxpart_path).await;
            let _ = store.delete_transfer_session(&session_id);
            return Err(TransferError::ChecksumMismatch {
                rel_path: req.rel_path.to_string(),
                expected: expected_sha1.to_string(),
                actual: actual_sha1_hex,
            });
        }
    }

    let parsed_remote_mtime = if let Some(raw_ts) = req.content_modified_at {
        let parsed = parse_rfc3339_to_system_time(raw_ts);
        if parsed.is_none() {
            tracing::warn!(
                rel_path = req.rel_path,
                timestamp = raw_ts,
                "failed to parse remote content_modified_at RFC3339 timestamp"
            );
        }
        parsed.map(|ts| (ts, raw_ts.to_string()))
    } else {
        None
    };

    let src_for_finalize = boxpart_path.clone();
    let dst_for_finalize = target_os_path.clone();
    let (local_mtime_ns, local_dev, local_ino) = tokio::task::spawn_blocking(move || {
        if let Some((remote_mtime, raw_ts)) = parsed_remote_mtime {
            if let Err(err) = fs::OpenOptions::new()
                .write(true)
                .open(&src_for_finalize)
                .and_then(|f| f.set_modified(remote_mtime))
            {
                tracing::warn!(
                    path = %src_for_finalize.display(),
                    timestamp = %raw_ts,
                    error = %err,
                    "failed to apply remote content_modified_at mtime before rename"
                );
            }
        }
        rename_with_lock_retry(&src_for_finalize, &dst_for_finalize)?;
        let meta = fs::symlink_metadata(&dst_for_finalize)?;
        let mtime_ns = metadata_mtime_ns(&meta);
        let (dev, ino) = file_identity_for_path(&dst_for_finalize, Some(&meta))
            .map(|id| (Some(id.dev), Some(id.ino)))
            .unwrap_or((None, None));
        Ok::<_, io::Error>((mtime_ns, dev, ino))
    })
    .await
    .map_err(|e| TransferError::Io(io::Error::other(e.to_string())))??;

    let _ = store.delete_transfer_session(&session_id);
    let _ = store.log_activity(&NewActivityEntry {
        level: ActivityLevel::Info,
        category: ACTIVITY_CATEGORY_FILE_DOWNLOADED.to_string(),
        sync_root_id: Some(req.sync_root_id),
        box_id: Some(req.box_file_id.to_string()),
        rel_path: Some(req.rel_path.to_string()),
        message: format!(
            "Downloaded '{}' ({})",
            req.rel_path,
            format_human_bytes(actual_size)
        ),
        details_json: Some(serde_json::json!({ "size": actual_size }).to_string()),
    });

    Ok(DownloadOutcome {
        size: actual_size,
        sha1_hex: actual_sha1_hex,
        resumed_from_bytes,
        local_mtime_ns,
        local_dev,
        local_ino,
    })
}

/// Parses an RFC3339 timestamp (e.g. Box `content_modified_at` or `modified_at`) into a `SystemTime`.
pub fn parse_rfc3339_to_system_time(raw: &str) -> Option<SystemTime> {
    let dt = DateTime::parse_from_rfc3339(raw.trim())
        .ok()?
        .with_timezone(&Utc);
    let secs = dt.timestamp();
    let nanos = dt.timestamp_subsec_nanos();
    if secs >= 0 {
        UNIX_EPOCH.checked_add(Duration::new(secs as u64, nanos))
    } else {
        let abs_secs = secs.checked_neg()? as u64;
        if nanos == 0 {
            UNIX_EPOCH.checked_sub(Duration::from_secs(abs_secs))
        } else {
            UNIX_EPOCH.checked_sub(Duration::new(abs_secs - 1, 1_000_000_000 - nanos))
        }
    }
}

/// Formats a Unix nanosecond mtime into a whole-second RFC3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`)
/// suitable for Box `content_modified_at` (Box's upload API rejects fractional seconds with HTTP 400).
pub fn format_mtime_ns_rfc3339(mtime_ns: i64) -> Option<String> {
    if mtime_ns <= 0 {
        return None;
    }
    let dt = DateTime::<Utc>::from_timestamp_nanos(mtime_ns);
    Some(dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

async fn stream_response_to_file(
    resp: reqwest::Response,
    path: &Path,
    append: bool,
    limiter: &BandwidthLimiter,
) -> Result<Option<(String, u64)>, TransferError> {
    let mut file = if append {
        tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .await?
    } else {
        tokio::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)
            .await?
    };

    let mut hasher = (!append).then(FastSha1::new);
    let mut written: u64 = 0;
    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = match chunk_res {
            Ok(c) => c,
            Err(e) => {
                // Flush already-received bytes to `.boxpart` so an immediate HTTP Range retry
                // resumes cleanly from the last received byte rather than starting from 0.
                let _ = file.flush().await;
                return Err(TransferError::Api(BoxApiError::Http(
                    crate::box_api::sanitize_reqwest_error(&e, ""),
                )));
            }
        };
        limiter.acquire_download(chunk.len()).await;
        if let Some(ref mut h) = hasher {
            h.update(&chunk);
        }
        written = written.saturating_add(chunk.len() as u64);
        file.write_all(&chunk).await?;
    }
    file.flush().await?;
    file.sync_all().await?;
    Ok(hasher.map(|h| (hex::encode(h.finalize().as_ref()), written)))
}

pub fn metadata_mtime_ns(meta: &fs::Metadata) -> Option<i64> {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    #[tokio::test]
    async fn test_hash_file_parts_streaming_matches_full_sha1_and_part_hashes() {
        let tmp = TempDir::new().unwrap();
        let file_path = tmp.path().join("sample.bin");
        let payload: Vec<u8> = (0..(2 * 1024 * 1024 + 12345))
            .map(|i| ((i * 31) % 251) as u8)
            .collect();
        {
            let mut f = fs::File::create(&file_path).unwrap();
            f.write_all(&payload).unwrap();
        }

        let part_size = 512 * 1024;
        let manifest = hash_file_parts_streaming(&file_path, part_size, 64 * 1024)
            .await
            .unwrap();

        assert_eq!(manifest.total_size, payload.len() as u64);
        assert_eq!(manifest.parts.len(), 5);
        assert_eq!(manifest.parts[0].offset, 0);
        assert_eq!(manifest.parts[0].size, part_size);
        assert_eq!(manifest.parts[4].offset, 4 * part_size);
        assert_eq!(manifest.parts[4].size, 12345);

        let expected_full = hex::encode(FastSha1::digest(&payload).as_ref());
        assert_eq!(manifest.file_sha1_hex, expected_full);

        let expected_p4_sha512 =
            hex::encode(FastSha512::digest(&payload[(4 * part_size as usize)..]).as_ref());
        assert_eq!(manifest.parts[4].sha512_hex, expected_p4_sha512);
    }

    struct StaticTransferAuth;

    #[async_trait::async_trait]
    impl crate::auth::AuthProvider for StaticTransferAuth {
        fn provider_name(&self) -> &'static str {
            "Test"
        }

        async fn access_token(&self) -> Result<String, crate::auth::AuthError> {
            Ok("tok".to_string())
        }

        async fn force_refresh(&self) -> Result<String, crate::auth::AuthError> {
            Ok("tok".to_string())
        }

        async fn is_authenticated(&self) -> bool {
            true
        }
    }

    #[tokio::test]
    async fn test_part_coverage_validation_and_boxpart_416_recovery() {
        assert_eq!(
            boxpart_path_for(Path::new("/tmp/dir/file.bin")),
            PathBuf::from("/tmp/dir/.file.bin.boxpart")
        );

        let gap = vec![UploadedPart {
            part_id: "p1".to_string(),
            offset: 10,
            size: 10,
            sha1: None,
            sha512: None,
        }];
        assert!(matches!(
            validate_part_coverage("a.bin", 20, &gap),
            Err(TransferError::InvalidAssembly { .. })
        ));
        let short = vec![UploadedPart {
            part_id: "p0".to_string(),
            offset: 0,
            size: 5,
            sha1: None,
            sha512: None,
        }];
        assert!(matches!(
            validate_part_coverage("a.bin", 20, &short),
            Err(TransferError::InvalidAssembly { .. })
        ));
        assert!(validate_part_coverage("a.bin", 5, &short).is_ok());

        // 416 handling: (1) complete .boxpart matching expected_size finalizes cleanly
        let server = wiremock::MockServer::start().await;
        let tmp = TempDir::new().unwrap();
        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
        let sync_dir = tmp.path().join("Box");
        fs::create_dir_all(&sync_dir).unwrap();
        let root = crate::startup::initialize_sync_root(
            &store,
            &crate::startup::MountTable::from_mount_points(["/"]),
            "0",
            "Box",
            crate::db::SyncMode::ActiveTwoWay,
            &sync_dir,
            None,
        )
        .unwrap();

        let payload = b"complete-416-payload";
        let sha1 = hex::encode(FastSha1::digest(payload).as_ref());
        let target_ok = sync_dir.join("ok.bin");
        fs::write(boxpart_path_for(&target_ok), payload).unwrap();

        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/2.0/files/f416-ok/content"))
            .and(wiremock::matchers::header(
                "range",
                format!("bytes={}-", payload.len()).as_str(),
            ))
            .respond_with(wiremock::ResponseTemplate::new(416))
            .mount(&server)
            .await;

        let client = BoxApiClient::new(
            Arc::new(StaticTransferAuth),
            crate::box_api::BoxApiConfig {
                api_base_url: server.uri(),
                upload_base_url: server.uri(),
                max_retries: 1,
                base_retry_delay: std::time::Duration::from_millis(5),
                request_timeout: std::time::Duration::from_secs(5),
            },
        )
        .unwrap();

        let dl_ok = download_file_resumable(
            &client,
            &store,
            &DownloadRequest {
                sync_root_id: root.id,
                box_file_id: "f416-ok",
                rel_path: "ok.bin",
                target_path: &target_ok,
                expected_etag: Some("e1"),
                expected_sha1: Some(&sha1),
                expected_size: Some(payload.len() as u64),
                content_modified_at: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(dl_ok.resumed_from_bytes, payload.len() as u64);
        assert_eq!(fs::read(&target_ok).unwrap(), payload);

        // (2) Oversized stale .boxpart triggers 416 -> removes stale .boxpart and retries fresh GET
        let target_retry = sync_dir.join("retry.bin");
        fs::write(
            boxpart_path_for(&target_retry),
            vec![9u8; payload.len() + 10],
        )
        .unwrap();
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/2.0/files/f416-retry/content"))
            .and(wiremock::matchers::header(
                "range",
                format!("bytes={}-", payload.len() + 10).as_str(),
            ))
            .respond_with(wiremock::ResponseTemplate::new(416))
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/2.0/files/f416-retry/content"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(payload.as_slice()))
            .mount(&server)
            .await;

        let dl_retry = download_file_resumable(
            &client,
            &store,
            &DownloadRequest {
                sync_root_id: root.id,
                box_file_id: "f416-retry",
                rel_path: "retry.bin",
                target_path: &target_retry,
                expected_etag: Some("e1"),
                expected_sha1: Some(&sha1),
                expected_size: Some(payload.len() as u64),
                content_modified_at: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(dl_retry.resumed_from_bytes, 0);
        assert_eq!(fs::read(&target_retry).unwrap(), payload);
    }

    #[test]
    fn test_parse_rfc3339_to_system_time_edge_cases() {
        let utc = parse_rfc3339_to_system_time("2024-06-15T12:34:56Z").unwrap();
        assert_eq!(
            utc.duration_since(UNIX_EPOCH).unwrap().as_secs(),
            1_718_454_896
        );

        let with_offset = parse_rfc3339_to_system_time("2024-06-15T05:34:56-07:00").unwrap();
        assert_eq!(with_offset, utc);

        let with_nanos = parse_rfc3339_to_system_time("2024-06-15T12:34:56.125Z").unwrap();
        assert_eq!(
            with_nanos
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .subsec_nanos(),
            125_000_000
        );

        let pre_epoch = parse_rfc3339_to_system_time("1969-12-31T23:59:50Z").unwrap();
        assert_eq!(UNIX_EPOCH.duration_since(pre_epoch).unwrap().as_secs(), 10);

        assert!(parse_rfc3339_to_system_time("not-a-timestamp").is_none());
        assert!(parse_rfc3339_to_system_time("").is_none());

        // Box upload.box.com rejects fractional seconds in `content_modified_at` with HTTP 400;
        // verify `format_mtime_ns_rfc3339` always emits whole-second `YYYY-MM-DDTHH:MM:SSZ`.
        let formatted = format_mtime_ns_rfc3339(1_718_454_896_789_123_456).unwrap();
        assert_eq!(formatted, "2024-06-15T12:34:56Z");
        assert!(!formatted.contains('.'));
        assert!(format_mtime_ns_rfc3339(0).is_none());
        assert!(format_mtime_ns_rfc3339(-1).is_none());
    }

    #[tokio::test]
    async fn test_download_preserves_remote_content_modified_at_and_matches_disk_mtime() {
        let server = wiremock::MockServer::start().await;
        let tmp = TempDir::new().unwrap();
        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
        let sync_dir = tmp.path().join("Box");
        fs::create_dir_all(&sync_dir).unwrap();
        let root = crate::startup::initialize_sync_root(
            &store,
            &crate::startup::MountTable::from_mount_points(["/"]),
            "0",
            "Box",
            crate::db::SyncMode::LowFreqClone,
            &sync_dir,
            None,
        )
        .unwrap();

        let payload = b"timestamp-preserved-content";
        let sha1 = hex::encode(FastSha1::digest(payload).as_ref());
        let remote_ts = "2023-03-14T15:09:26-04:00"; // 2023-03-14T19:09:26Z = 1678820966
        let expected_secs = 1_678_820_966u64;

        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/2.0/files/f-mtime/content"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(payload.as_slice()))
            .mount(&server)
            .await;

        let client = BoxApiClient::new(
            Arc::new(StaticTransferAuth),
            crate::box_api::BoxApiConfig {
                api_base_url: server.uri(),
                upload_base_url: server.uri(),
                max_retries: 1,
                base_retry_delay: Duration::from_millis(5),
                request_timeout: Duration::from_secs(5),
            },
        )
        .unwrap();

        let target = sync_dir.join("preserved.txt");
        let dl = download_file_resumable(
            &client,
            &store,
            &DownloadRequest {
                sync_root_id: root.id,
                box_file_id: "f-mtime",
                rel_path: "preserved.txt",
                target_path: &target,
                expected_etag: Some("e1"),
                expected_sha1: Some(&sha1),
                expected_size: Some(payload.len() as u64),
                content_modified_at: Some(remote_ts),
            },
        )
        .await
        .unwrap();

        let disk_meta = fs::symlink_metadata(&target).unwrap();
        let disk_mtime = disk_meta.modified().unwrap();
        assert_eq!(
            disk_mtime.duration_since(UNIX_EPOCH).unwrap().as_secs(),
            expected_secs
        );
        assert_eq!(dl.local_mtime_ns, metadata_mtime_ns(&disk_meta));
        assert_eq!(
            dl.local_mtime_ns,
            Some((expected_secs as i64) * 1_000_000_000)
        );
    }

    #[test]
    fn test_effective_part_upload_concurrency_respects_in_flight_byte_budget() {
        // Small, 8 MiB, 16 MiB, and 32 MiB parts keep full configured concurrency (<= 128 MiB).
        assert_eq!(effective_part_upload_concurrency(3, 512 * 1024), 3);
        assert_eq!(effective_part_upload_concurrency(2, 512 * 1024), 2);
        assert_eq!(effective_part_upload_concurrency(3, 8 * 1024 * 1024), 3);
        assert_eq!(effective_part_upload_concurrency(3, 16 * 1024 * 1024), 3);
        assert_eq!(effective_part_upload_concurrency(3, 32 * 1024 * 1024), 3);
        // 64 MiB parts on multi-GB files drive 2 parallel PUT streams (128 MiB per file),
        // while >= 128 MiB parts run 1 stream at a time.
        assert_eq!(effective_part_upload_concurrency(3, 64 * 1024 * 1024), 2);
        assert_eq!(effective_part_upload_concurrency(3, 128 * 1024 * 1024), 1);
        // Never returns 0 even for invalid inputs.
        assert_eq!(effective_part_upload_concurrency(0, 64 * 1024 * 1024), 1);
        assert_eq!(effective_part_upload_concurrency(3, 0), 3);

        // Lookahead shrinks from 2 to 1 on >= 16 MiB parts to avoid piling up 64 MiB buffers.
        assert_eq!(effective_single_pass_lookahead(8 * 1024 * 1024), 2);
        assert_eq!(effective_single_pass_lookahead(16 * 1024 * 1024), 1);
        assert_eq!(effective_single_pass_lookahead(64 * 1024 * 1024), 1);

        // Global chunk RAM permits round up to 1 MiB and clamp cleanly to the process-wide cap.
        assert_eq!(chunk_memory_permits_for_bytes(1), 1);
        assert_eq!(chunk_memory_permits_for_bytes(8 * 1024 * 1024), 8);
        assert_eq!(chunk_memory_permits_for_bytes(64 * 1024 * 1024), 64);
        assert_eq!(
            chunk_memory_permits_for_bytes(1024 * 1024 * 1024),
            MAX_GLOBAL_CHUNK_UPLOAD_BUFFER_MIB
        );
    }

    #[test]
    fn test_boxpart_path_caps_long_filenames_within_filesystem_name_limit() {
        let dir = Path::new("/tmp/sync-root");
        // Short names preserve the readable hidden `.<name>.boxpart` convention.
        let short = boxpart_path_for(&dir.join("report.pdf"));
        assert_eq!(
            short.file_name().unwrap().to_str().unwrap(),
            ".report.pdf.boxpart"
        );

        // Filenames close to or at the 255-byte component limit must NEVER exceed 255 bytes
        // when `.boxpart` is appended, must remain deterministic, and must stay collision-free.
        for len in [245usize, 247, 250, 255] {
            let name_a = format!("{}a", "x".repeat(len - 1));
            let name_b = format!("{}b", "x".repeat(len - 1));
            let part_a = boxpart_path_for(&dir.join(&name_a));
            let part_a2 = boxpart_path_for(&dir.join(&name_a));
            let part_b = boxpart_path_for(&dir.join(&name_b));
            let fname_a = part_a.file_name().unwrap().to_str().unwrap();
            let fname_b = part_b.file_name().unwrap().to_str().unwrap();
            assert!(
                fname_a.len() <= 255,
                "len={len} produced oversized boxpart name ({} bytes): {fname_a}",
                fname_a.len()
            );
            assert!(fname_a.ends_with(".boxpart"));
            assert_eq!(part_a, part_a2);
            assert_ne!(
                fname_a, fname_b,
                "distinct {len}-byte filenames must map to distinct .boxpart names"
            );
        }
    }

    #[test]
    fn test_chunk_buffer_pool_recycles_enforces_byte_cap_and_evicts_when_idle() {
        let _ = clear_chunk_buffer_pool();
        let part_len = 8 * 1024 * 1024;
        let mut buf = take_chunk_buffer_from_pool(part_len);
        buf[0] = 0xAA;
        buf[part_len - 1] = 0x55;
        let orig_ptr = buf.as_ptr() as usize;

        let bytes = Bytes::from(buf);
        let recycle_handle = bytes.clone();
        // Simulate HTTP client dropping its request body clone before recycling.
        drop(bytes);
        recycle_chunk_bytes_to_pool(recycle_handle);

        let reused = take_chunk_buffer_from_pool(part_len);
        assert_eq!(reused.len(), part_len);
        assert_eq!(
            reused.as_ptr() as usize,
            orig_ptr,
            "recycled 8 MiB chunk buffer must reuse exact backing allocation without page-faulting a new Vec"
        );
        recycle_chunk_bytes_to_pool(Bytes::from(reused));

        // Pushing more than MAX_POOLED_CHUNK_BUFFERS / MAX_POOLED_CHUNK_POOL_BYTES must cap cleanly.
        for _ in 0..20 {
            recycle_chunk_bytes_to_pool(Bytes::from(vec![0u8; part_len]));
        }
        let (count, cap_bytes) = chunk_buffer_pool_stats();
        assert!(count <= MAX_POOLED_CHUNK_BUFFERS);
        assert!(cap_bytes <= MAX_POOLED_CHUNK_POOL_BYTES);
        assert!(count >= 1);

        // Not yet idle for 1 hour -> must not evict prematurely.
        assert!(!evict_idle_chunk_buffer_pool(Duration::from_secs(3600)));
        assert_eq!(chunk_buffer_pool_stats().0, count);

        // Idle for >= 0s -> must evict all pooled buffers and reset byte accounting to 0.
        assert!(evict_idle_chunk_buffer_pool(Duration::ZERO));
        assert_eq!(chunk_buffer_pool_stats(), (0, 0));

        // Repeated clear on empty pool is a clean no-op.
        assert_eq!(clear_chunk_buffer_pool(), 0);
    }

    #[tokio::test]
    async fn test_upload_fails_fast_against_cached_user_max_upload_size_without_api_calls() {
        let server = wiremock::MockServer::start().await;
        let tmp = TempDir::new().unwrap();
        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
        let sync_dir = tmp.path().join("Box");
        fs::create_dir_all(&sync_dir).unwrap();
        let root = crate::startup::initialize_sync_root(
            &store,
            &crate::startup::MountTable::from_mount_points(["/"]),
            "0",
            "Box",
            crate::db::SyncMode::ActiveTwoWay,
            &sync_dir,
            None,
        )
        .unwrap();

        let big_file = sync_dir.join("oversize.bin");
        fs::write(&big_file, vec![0xABu8; 2048]).unwrap();

        // Any HTTP call at all must fail this test — preflight must reject before session creation.
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;

        let client = BoxApiClient::new(
            Arc::new(StaticTransferAuth),
            crate::box_api::BoxApiConfig {
                api_base_url: server.uri(),
                upload_base_url: server.uri(),
                max_retries: 0,
                base_retry_delay: Duration::from_millis(1),
                request_timeout: Duration::from_secs(5),
            },
        )
        .unwrap();
        client.set_cached_max_upload_size_bytes(Some(1024));

        // Verify both direct (< threshold) and chunked (>= threshold) paths fail fast with 413.
        for threshold in [4096u64, 512u64] {
            let err = upload_file_smart(
                &client,
                &store,
                &UploadRequest {
                    sync_root_id: root.id,
                    rel_path: "oversize.bin",
                    parent_folder_id: "0",
                    existing_file_id: None,
                    if_match_etag: None,
                    local_path: &big_file,
                    content_modified_at: None,
                },
                &TransferConfig {
                    chunked_threshold_bytes: threshold,
                    ..TransferConfig::default()
                },
            )
            .await
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    TransferError::Api(BoxApiError::FileSizeLimitExceeded {
                        status: 413,
                        ref code,
                        ..
                    }) if code.as_deref() == Some("file_size_limit_exceeded")
                ),
                "expected fast-fail FileSizeLimitExceeded (413), got {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_chunked_upload_mid_stream_409_recovers_via_list_parts_reread_and_fresh_session() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let tmp = TempDir::new().unwrap();
        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
        let sync_dir = tmp.path().join("Box");
        fs::create_dir_all(&sync_dir).unwrap();
        let root = crate::startup::initialize_sync_root(
            &store,
            &crate::startup::MountTable::from_mount_points(["/"]),
            "0",
            "Box",
            crate::db::SyncMode::BackupUploadOnly,
            &sync_dir,
            None,
        )
        .unwrap();

        let part_size = 1024usize;
        let payload: Vec<u8> = (0..(part_size * 3))
            .map(|i| ((i * 17 + 3) % 251) as u8)
            .collect();
        let p0_sha1 = hex::encode(FastSha1::digest(&payload[0..part_size]).as_ref());
        let p1_sha1 = hex::encode(FastSha1::digest(&payload[part_size..part_size * 2]).as_ref());
        let p2_sha1 = hex::encode(FastSha1::digest(&payload[part_size * 2..]).as_ref());
        let full_sha1 = hex::encode(FastSha1::digest(&payload).as_ref());

        let file_path = sync_dir.join("archive.tar");
        fs::write(&file_path, &payload).unwrap();

        let make_client = |uri: String| {
            BoxApiClient::new(
                Arc::new(StaticTransferAuth),
                crate::box_api::BoxApiConfig {
                    api_base_url: uri.clone(),
                    upload_base_url: uri,
                    max_retries: 0,
                    base_retry_delay: Duration::from_millis(1),
                    request_timeout: Duration::from_secs(5),
                },
            )
            .unwrap()
        };
        let cfg = TransferConfig {
            chunked_threshold_bytes: 512,
            part_upload_concurrency: 1,
            enable_delta_plan: false,
            ..TransferConfig::default()
        };

        // Scenario A: Part 1 returns empty-body HTTP 409, and `list_parts` reveals Box already
        // persisted Part 1 -> adopts cleanly with zero abort and commits successfully.
        {
            let server = wiremock::MockServer::start().await;
            let uri = server.uri();
            let sess_url = format!("{uri}/api/2.0/files/upload_sessions/s-adopt");
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .and(wiremock::matchers::path("/api/2.0/files/upload_sessions"))
                .respond_with(wiremock::ResponseTemplate::new(201).set_body_json(
                    serde_json::json!({
                        "id": "s-adopt",
                        "part_size": part_size,
                        "total_parts": 3,
                        "session_expires_at": "2099-01-01T00:00:00Z",
                        "session_endpoints": {
                            "upload_part": sess_url,
                            "commit": format!("{sess_url}/commit"),
                            "abort": sess_url,
                            "list_parts": format!("{sess_url}/parts"),
                        }
                    }),
                ))
                .expect(1)
                .mount(&server)
                .await;
            wiremock::Mock::given(wiremock::matchers::method("PUT"))
                .and(wiremock::matchers::path(
                    "/api/2.0/files/upload_sessions/s-adopt",
                ))
                .and(wiremock::matchers::header(
                    "content-range",
                    format!("bytes 0-{}/{}", part_size - 1, payload.len()).as_str(),
                ))
                .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({
                        "part": { "part_id": "P0", "offset": 0, "size": part_size, "sha1": p0_sha1 }
                    }),
                ))
                .expect(1)
                .mount(&server)
                .await;
            wiremock::Mock::given(wiremock::matchers::method("PUT"))
                .and(wiremock::matchers::path(
                    "/api/2.0/files/upload_sessions/s-adopt",
                ))
                .and(wiremock::matchers::header(
                    "content-range",
                    format!(
                        "bytes {}-{}/{}",
                        part_size,
                        part_size * 2 - 1,
                        payload.len()
                    )
                    .as_str(),
                ))
                .respond_with(wiremock::ResponseTemplate::new(409).set_body_string(""))
                .expect(1)
                .mount(&server)
                .await;
            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .and(wiremock::matchers::path(
                    "/api/2.0/files/upload_sessions/s-adopt/parts",
                ))
                .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({
                        "entries": [
                            { "part_id": "P0", "offset": 0, "size": part_size, "sha1": p0_sha1 },
                            { "part_id": "P1-SERVER", "offset": part_size, "size": part_size, "sha1": p1_sha1 }
                        ],
                        "offset": 0,
                        "total_count": 2
                    }),
                ))
                .expect(1)
                .mount(&server)
                .await;
            wiremock::Mock::given(wiremock::matchers::method("PUT"))
                .and(wiremock::matchers::path(
                    "/api/2.0/files/upload_sessions/s-adopt",
                ))
                .and(wiremock::matchers::header(
                    "content-range",
                    format!(
                        "bytes {}-{}/{}",
                        part_size * 2,
                        payload.len() - 1,
                        payload.len()
                    )
                    .as_str(),
                ))
                .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({
                        "part": { "part_id": "P2", "offset": part_size * 2, "size": part_size, "sha1": p2_sha1 }
                    }),
                ))
                .expect(1)
                .mount(&server)
                .await;
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .and(wiremock::matchers::path(
                    "/api/2.0/files/upload_sessions/s-adopt/commit",
                ))
                .respond_with(wiremock::ResponseTemplate::new(201).set_body_json(
                    serde_json::json!({
                        "entries": [{
                            "id": "file-adopt-ok",
                            "type": "file",
                            "name": "archive.tar",
                            "size": payload.len(),
                            "sha1": full_sha1,
                            "etag": "e1"
                        }]
                    }),
                ))
                .expect(1)
                .mount(&server)
                .await;

            let client = make_client(uri);
            let out = upload_file_smart(
                &client,
                &store,
                &UploadRequest {
                    sync_root_id: root.id,
                    rel_path: "archive.tar",
                    parent_folder_id: "0",
                    existing_file_id: None,
                    if_match_etag: None,
                    local_path: &file_path,
                    content_modified_at: None,
                },
                &cfg,
            )
            .await
            .expect("mid-upload 409 must recover cleanly via list_parts adoption");
            assert_eq!(out.entry.id, "file-adopt-ok");
        }

        // Scenario B: Part 1 returns HTTP 409, `list_parts` shows Part 1 is NOT stored ->
        // re-reads only Part 1 from disk and retries PUT once -> commits cleanly!
        {
            let server = wiremock::MockServer::start().await;
            let uri = server.uri();
            let sess_url = format!("{uri}/api/2.0/files/upload_sessions/s-reread");
            let p1_hits = Arc::new(AtomicUsize::new(0));
            let p1_hits_c = Arc::clone(&p1_hits);
            let p1_sha1_c = p1_sha1.clone();
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .and(wiremock::matchers::path("/api/2.0/files/upload_sessions"))
                .respond_with(wiremock::ResponseTemplate::new(201).set_body_json(
                    serde_json::json!({
                        "id": "s-reread",
                        "part_size": part_size,
                        "total_parts": 3,
                        "session_expires_at": "2099-01-01T00:00:00Z",
                        "session_endpoints": {
                            "upload_part": sess_url,
                            "commit": format!("{sess_url}/commit"),
                            "abort": sess_url,
                            "list_parts": format!("{sess_url}/parts"),
                        }
                    }),
                ))
                .expect(1)
                .mount(&server)
                .await;
            wiremock::Mock::given(wiremock::matchers::method("PUT"))
                .and(wiremock::matchers::path(
                    "/api/2.0/files/upload_sessions/s-reread",
                ))
                .and(wiremock::matchers::header(
                    "content-range",
                    format!("bytes 0-{}/{}", part_size - 1, payload.len()).as_str(),
                ))
                .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({
                        "part": { "part_id": "P0", "offset": 0, "size": part_size, "sha1": p0_sha1 }
                    }),
                ))
                .expect(1)
                .mount(&server)
                .await;
            wiremock::Mock::given(wiremock::matchers::method("PUT"))
                .and(wiremock::matchers::path(
                    "/api/2.0/files/upload_sessions/s-reread",
                ))
                .and(wiremock::matchers::header(
                    "content-range",
                    format!("bytes {}-{}/{}", part_size, part_size * 2 - 1, payload.len()).as_str(),
                ))
                .respond_with(move |_req: &wiremock::Request| {
                    if p1_hits_c.fetch_add(1, Ordering::SeqCst) == 0 {
                        wiremock::ResponseTemplate::new(409).set_body_string("")
                    } else {
                        wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                            "part": { "part_id": "P1-RETRY", "offset": part_size, "size": part_size, "sha1": p1_sha1_c }
                        }))
                    }
                })
                .expect(2)
                .mount(&server)
                .await;
            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .and(wiremock::matchers::path(
                    "/api/2.0/files/upload_sessions/s-reread/parts",
                ))
                .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({
                        "entries": [
                            { "part_id": "P0", "offset": 0, "size": part_size, "sha1": p0_sha1 }
                        ],
                        "offset": 0,
                        "total_count": 1
                    }),
                ))
                .expect(1)
                .mount(&server)
                .await;
            wiremock::Mock::given(wiremock::matchers::method("PUT"))
                .and(wiremock::matchers::path(
                    "/api/2.0/files/upload_sessions/s-reread",
                ))
                .and(wiremock::matchers::header(
                    "content-range",
                    format!(
                        "bytes {}-{}/{}",
                        part_size * 2,
                        payload.len() - 1,
                        payload.len()
                    )
                    .as_str(),
                ))
                .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({
                        "part": { "part_id": "P2", "offset": part_size * 2, "size": part_size, "sha1": p2_sha1 }
                    }),
                ))
                .expect(1)
                .mount(&server)
                .await;
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .and(wiremock::matchers::path(
                    "/api/2.0/files/upload_sessions/s-reread/commit",
                ))
                .respond_with(wiremock::ResponseTemplate::new(201).set_body_json(
                    serde_json::json!({
                        "entries": [{
                            "id": "file-reread-ok",
                            "type": "file",
                            "name": "archive.tar",
                            "size": payload.len(),
                            "sha1": full_sha1,
                            "etag": "e2"
                        }]
                    }),
                ))
                .expect(1)
                .mount(&server)
                .await;

            let client = make_client(uri);
            let out = upload_file_smart(
                &client,
                &store,
                &UploadRequest {
                    sync_root_id: root.id,
                    rel_path: "archive.tar",
                    parent_folder_id: "0",
                    existing_file_id: None,
                    if_match_etag: None,
                    local_path: &file_path,
                    content_modified_at: None,
                },
                &cfg,
            )
            .await
            .expect("mid-upload 409 not in list_parts must re-read and retry cleanly");
            assert_eq!(out.entry.id, "file-reread-ok");
            assert_eq!(p1_hits.load(Ordering::SeqCst), 2);
        }

        // Scenario C: Session 1 returns part 409 and `list_parts` returns 404 (expired session) ->
        // aborts broken session, opens 1 fresh session, and succeeds cleanly.
        {
            let server = wiremock::MockServer::start().await;
            let uri = server.uri();
            let sess_creates = Arc::new(AtomicUsize::new(0));
            let sess_creates_c = Arc::clone(&sess_creates);
            let uri_c = uri.clone();
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .and(wiremock::matchers::path("/api/2.0/files/upload_sessions"))
                .respond_with(move |_req: &wiremock::Request| {
                    let n = sess_creates_c.fetch_add(1, Ordering::SeqCst);
                    let sid = if n == 0 { "s-broken" } else { "s-fresh" };
                    let base = format!("{uri_c}/api/2.0/files/upload_sessions/{sid}");
                    wiremock::ResponseTemplate::new(201).set_body_json(serde_json::json!({
                        "id": sid,
                        "part_size": part_size,
                        "total_parts": 3,
                        "session_expires_at": "2099-01-01T00:00:00Z",
                        "session_endpoints": {
                            "upload_part": base,
                            "commit": format!("{base}/commit"),
                            "abort": base,
                            "list_parts": format!("{base}/parts"),
                        }
                    }))
                })
                .expect(2)
                .mount(&server)
                .await;
            wiremock::Mock::given(wiremock::matchers::method("PUT"))
                .and(wiremock::matchers::path(
                    "/api/2.0/files/upload_sessions/s-broken",
                ))
                .respond_with(wiremock::ResponseTemplate::new(409).set_body_string(""))
                .mount(&server)
                .await;
            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .and(wiremock::matchers::path(
                    "/api/2.0/files/upload_sessions/s-broken/parts",
                ))
                .respond_with(wiremock::ResponseTemplate::new(404).set_body_string("expired"))
                .mount(&server)
                .await;
            wiremock::Mock::given(wiremock::matchers::method("DELETE"))
                .and(wiremock::matchers::path(
                    "/api/2.0/files/upload_sessions/s-broken",
                ))
                .respond_with(wiremock::ResponseTemplate::new(204))
                .mount(&server)
                .await;
            for (idx, sha) in [
                (0usize, p0_sha1.as_str()),
                (1usize, p1_sha1.as_str()),
                (2usize, p2_sha1.as_str()),
            ] {
                let start = idx * part_size;
                let end = start + part_size - 1;
                wiremock::Mock::given(wiremock::matchers::method("PUT"))
                    .and(wiremock::matchers::path(
                        "/api/2.0/files/upload_sessions/s-fresh",
                    ))
                    .and(wiremock::matchers::header(
                        "content-range",
                        format!("bytes {start}-{end}/{}", payload.len()).as_str(),
                    ))
                    .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(
                        serde_json::json!({
                            "part": { "part_id": format!("F{idx}"), "offset": start, "size": part_size, "sha1": sha }
                        }),
                    ))
                    .expect(1)
                    .mount(&server)
                    .await;
            }
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .and(wiremock::matchers::path(
                    "/api/2.0/files/upload_sessions/s-fresh/commit",
                ))
                .respond_with(wiremock::ResponseTemplate::new(201).set_body_json(
                    serde_json::json!({
                        "entries": [{
                            "id": "file-fresh-ok",
                            "type": "file",
                            "name": "archive.tar",
                            "size": payload.len(),
                            "sha1": full_sha1,
                            "etag": "e3"
                        }]
                    }),
                ))
                .expect(1)
                .mount(&server)
                .await;

            let client = make_client(uri);
            let out = upload_file_smart(
                &client,
                &store,
                &UploadRequest {
                    sync_root_id: root.id,
                    rel_path: "archive.tar",
                    parent_folder_id: "0",
                    existing_file_id: None,
                    if_match_etag: None,
                    local_path: &file_path,
                    content_modified_at: None,
                },
                &cfg,
            )
            .await
            .expect("broken session part 409 must fall back once to a fresh upload session");
            assert_eq!(out.entry.id, "file-fresh-ok");
            assert_eq!(sess_creates.load(Ordering::SeqCst), 2);
        }

        // Scenario D: Both initial session and the single fresh-session retry persistently return
        // HTTP 409 on part upload -> stops cleanly after <= 2 sessions and returns retryable
        // `BoxApiError::UploadPartConflict` (never `BoxApiError::Conflict`).
        {
            let server = wiremock::MockServer::start().await;
            let uri = server.uri();
            let sess_creates = Arc::new(AtomicUsize::new(0));
            let sess_creates_c = Arc::clone(&sess_creates);
            let uri_c = uri.clone();
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .and(wiremock::matchers::path("/api/2.0/files/upload_sessions"))
                .respond_with(move |_req: &wiremock::Request| {
                    let n = sess_creates_c.fetch_add(1, Ordering::SeqCst);
                    let sid = format!("s-fail-{n}");
                    let base = format!("{uri_c}/api/2.0/files/upload_sessions/{sid}");
                    wiremock::ResponseTemplate::new(201).set_body_json(serde_json::json!({
                        "id": sid,
                        "part_size": part_size,
                        "total_parts": 3,
                        "session_expires_at": "2099-01-01T00:00:00Z",
                        "session_endpoints": {
                            "upload_part": base,
                            "commit": format!("{base}/commit"),
                            "abort": base,
                            "list_parts": format!("{base}/parts"),
                        }
                    }))
                })
                .expect(2)
                .mount(&server)
                .await;
            wiremock::Mock::given(wiremock::matchers::method("PUT"))
                .respond_with(wiremock::ResponseTemplate::new(409).set_body_string(""))
                .mount(&server)
                .await;
            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({ "entries": [], "offset": 0, "total_count": 0 }),
                ))
                .mount(&server)
                .await;
            wiremock::Mock::given(wiremock::matchers::method("DELETE"))
                .respond_with(wiremock::ResponseTemplate::new(204))
                .mount(&server)
                .await;

            let client = make_client(uri);
            let err = upload_file_smart(
                &client,
                &store,
                &UploadRequest {
                    sync_root_id: root.id,
                    rel_path: "archive.tar",
                    parent_folder_id: "0",
                    existing_file_id: None,
                    if_match_etag: None,
                    local_path: &file_path,
                    content_modified_at: None,
                },
                &cfg,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    TransferError::Api(BoxApiError::UploadPartConflict { .. })
                ),
                "persistent part 409 must return UploadPartConflict, got {err:?}"
            );
            assert_eq!(sess_creates.load(Ordering::SeqCst), 2);
        }
    }

    #[tokio::test]
    async fn test_upload_file_range_smart_small_chunked_409_mutation_and_sha256_streaming() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let tmp = TempDir::new().unwrap();
        let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
        let sync_dir = tmp.path().join("Box");
        fs::create_dir_all(&sync_dir).unwrap();
        let root = crate::startup::initialize_sync_root(
            &store,
            &crate::startup::MountTable::from_mount_points(["/"]),
            "0",
            "Box",
            crate::db::SyncMode::BackupUploadOnly,
            &sync_dir,
            None,
        )
        .unwrap();

        // 5 KiB file split into two ranges:
        //   Range 0: [0..2048)       -> small single-shot upload (threshold 2500)
        //   Range 1: [2048..5120)    -> chunked 3-part upload (part_size = 1024)
        let payload: Vec<u8> = (0..5120usize).map(|i| ((i * 29 + 7) % 251) as u8).collect();
        let file_path = sync_dir.join("giant.bin");
        fs::write(&file_path, &payload).unwrap();

        let expected_whole_sha256 =
            hex::encode(ring_digest::digest(&ring_digest::SHA256, &payload).as_ref());
        let (streamed_sha256, streamed_len) = compute_file_sha256_streaming(&file_path, 4096)
            .await
            .unwrap();
        assert_eq!(streamed_len, payload.len() as u64);
        assert_eq!(streamed_sha256, expected_whole_sha256);

        #[cfg(unix)]
        {
            let sym = sync_dir.join("giant_link.bin");
            std::os::unix::fs::symlink(&file_path, &sym).unwrap();
            assert!(compute_file_sha256_streaming(&sym, 4096).await.is_err());
        }

        let (_, snap) = open_regular_std_file_nofollow(&to_os_fs_path(&file_path)).unwrap();
        let r0 = &payload[0..2048];
        let r1 = &payload[2048..5120];
        let r0_sha1 = hex::encode(FastSha1::digest(r0).as_ref());
        let r0_sha256 = hex::encode(ring_digest::digest(&ring_digest::SHA256, r0).as_ref());
        let r1_sha1 = hex::encode(FastSha1::digest(r1).as_ref());
        let r1_sha256 = hex::encode(ring_digest::digest(&ring_digest::SHA256, r1).as_ref());
        let r1_c0_sha1 = hex::encode(FastSha1::digest(&r1[0..1024]).as_ref());
        let r1_c1_sha1 = hex::encode(FastSha1::digest(&r1[1024..2048]).as_ref());
        let r1_c2_sha1 = hex::encode(FastSha1::digest(&r1[2048..3072]).as_ref());

        let server = wiremock::MockServer::start().await;
        let uri = server.uri();

        // Range 0 small upload mock.
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/api/2.0/files/content"))
            .respond_with(
                wiremock::ResponseTemplate::new(201).set_body_json(serde_json::json!({
                    "entries": [{
                        "id": "part-file-1",
                        "type": "file",
                        "name": "part_0001.bin",
                        "size": r0.len(),
                        "sha1": r0_sha1,
                        "etag": "e1"
                    }]
                })),
            )
            .expect(1)
            .mount(&server)
            .await;

        // Range 1 chunked upload with mid-upload 409 on chunk 1 (disk offset 2048+1024=3072,
        // Box Content-Range 1024-2047/3072) recovered via single-chunk re-read from disk_offset!
        let sess_url = format!("{uri}/api/2.0/files/upload_sessions/s-range-1");
        let c1_hits = Arc::new(AtomicUsize::new(0));
        let c1_hits_c = Arc::clone(&c1_hits);
        let r1_c1_expected = r1[1024..2048].to_vec();
        let r1_c1_sha1_c = r1_c1_sha1.clone();
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/api/2.0/files/upload_sessions"))
            .respond_with(
                wiremock::ResponseTemplate::new(201).set_body_json(serde_json::json!({
                    "id": "s-range-1",
                    "part_size": 1024,
                    "total_parts": 3,
                    "session_expires_at": "2099-01-01T00:00:00Z",
                    "session_endpoints": {
                        "upload_part": sess_url,
                        "commit": format!("{sess_url}/commit"),
                        "abort": sess_url,
                        "list_parts": format!("{sess_url}/parts"),
                    }
                })),
            )
            .expect(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .and(wiremock::matchers::path(
                "/api/2.0/files/upload_sessions/s-range-1",
            ))
            .and(wiremock::matchers::header(
                "content-range",
                "bytes 0-1023/3072",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "part": { "part_id": "R1C0", "offset": 0, "size": 1024, "sha1": r1_c0_sha1 }
                })),
            )
            .expect(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .and(wiremock::matchers::path(
                "/api/2.0/files/upload_sessions/s-range-1",
            ))
            .and(wiremock::matchers::header(
                "content-range",
                "bytes 1024-2047/3072",
            ))
            .respond_with(move |req: &wiremock::Request| {
                // Verify re-read chunk matches disk offset `range_offset + 1024` byte-for-byte!
                assert_eq!(req.body.as_slice(), r1_c1_expected.as_slice());
                if c1_hits_c.fetch_add(1, Ordering::SeqCst) == 0 {
                    wiremock::ResponseTemplate::new(409).set_body_string("")
                } else {
                    wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "part": { "part_id": "R1C1", "offset": 1024, "size": 1024, "sha1": r1_c1_sha1_c }
                    }))
                }
            })
            .expect(2)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(
                "/api/2.0/files/upload_sessions/s-range-1/parts",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "entries": [
                        { "part_id": "R1C0", "offset": 0, "size": 1024, "sha1": r1_c0_sha1 }
                    ],
                    "offset": 0,
                    "total_count": 1
                })),
            )
            .expect(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .and(wiremock::matchers::path(
                "/api/2.0/files/upload_sessions/s-range-1",
            ))
            .and(wiremock::matchers::header(
                "content-range",
                "bytes 2048-3071/3072",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "part": { "part_id": "R1C2", "offset": 2048, "size": 1024, "sha1": r1_c2_sha1 }
                })),
            )
            .expect(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path(
                "/api/2.0/files/upload_sessions/s-range-1/commit",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(201).set_body_json(serde_json::json!({
                    "entries": [{
                        "id": "part-file-2",
                        "type": "file",
                        "name": "part_0002.bin",
                        "size": r1.len(),
                        "sha1": r1_sha1,
                        "etag": "e2"
                    }]
                })),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = BoxApiClient::new(
            Arc::new(StaticTransferAuth),
            crate::box_api::BoxApiConfig {
                api_base_url: uri.clone(),
                upload_base_url: uri,
                max_retries: 0,
                base_retry_delay: Duration::from_millis(1),
                request_timeout: Duration::from_secs(5),
            },
        )
        .unwrap();
        // Set cached account cap to 4096 bytes (< 5120 full source file, >= 3072 range_len) to
        // verify range upload checks `range_len` rather than full file size.
        client.set_cached_max_upload_size_bytes(Some(4096));

        let cfg = TransferConfig {
            chunked_threshold_bytes: 2500,
            part_upload_concurrency: 1,
            enable_delta_plan: false,
            ..TransferConfig::default()
        };

        let ctx0 = RingDigestContext::new(&ring_digest::SHA256);
        let out0 = upload_file_range_smart(
            &client,
            store.as_ref(),
            Some(&store),
            &RangeUploadRequest {
                sync_root_id: root.id,
                session_rel_path: "giant.bin#split:part_0001.bin",
                parent_folder_id: "split-dir",
                box_file_name: "part_0001.bin",
                existing_file_id: None,
                if_match_etag: None,
                local_path: &file_path,
                range_offset: 0,
                range_len: 2048,
                expected_source_size: snap.size,
                expected_source_mtime_ns: snap.mtime_ns,
                expected_source_dev: snap.dev,
                expected_source_ino: snap.ino,
                content_modified_at: None,
            },
            &cfg,
            Some(ctx0),
        )
        .await
        .unwrap();
        assert!(!out0.used_chunked);
        assert_eq!(out0.part_sha1_hex, r0_sha1);
        assert_eq!(out0.part_sha256_hex, r0_sha256);
        assert!(out0.whole_sha256_ctx.is_some());

        let out1 = upload_file_range_smart(
            &client,
            store.as_ref(),
            Some(&store),
            &RangeUploadRequest {
                sync_root_id: root.id,
                session_rel_path: "giant.bin#split:part_0002.bin",
                parent_folder_id: "split-dir",
                box_file_name: "part_0002.bin",
                existing_file_id: None,
                if_match_etag: None,
                local_path: &file_path,
                range_offset: 2048,
                range_len: 3072,
                expected_source_size: snap.size,
                expected_source_mtime_ns: snap.mtime_ns,
                expected_source_dev: snap.dev,
                expected_source_ino: snap.ino,
                content_modified_at: None,
            },
            &cfg,
            out0.whole_sha256_ctx,
        )
        .await
        .unwrap();
        assert!(out1.used_chunked);
        assert_eq!(out1.part_sha1_hex, r1_sha1);
        assert_eq!(out1.part_sha256_hex, r1_sha256);
        assert_eq!(c1_hits.load(Ordering::SeqCst), 2);
        let final_whole_sha256 = hex::encode(out1.whole_sha256_ctx.unwrap().finish().as_ref());
        assert_eq!(final_whole_sha256, expected_whole_sha256);

        // Fast-reject if `range_len` itself exceeds cached account cap (0 API calls).
        client.set_cached_max_upload_size_bytes(Some(1024));
        let cap_err = upload_file_range_smart(
            &client,
            store.as_ref(),
            Some(&store),
            &RangeUploadRequest {
                sync_root_id: root.id,
                session_rel_path: "giant.bin#split:too_big",
                parent_folder_id: "split-dir",
                box_file_name: "part_0001.bin",
                existing_file_id: None,
                if_match_etag: None,
                local_path: &file_path,
                range_offset: 0,
                range_len: 2048,
                expected_source_size: snap.size,
                expected_source_mtime_ns: snap.mtime_ns,
                expected_source_dev: snap.dev,
                expected_source_ino: snap.ino,
                content_modified_at: None,
            },
            &cfg,
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            cap_err,
            TransferError::Api(BoxApiError::FileSizeLimitExceeded { .. })
        ));

        // Mutation detection: altering the source file causes `LocalFileChangedDuringTransfer`.
        client.set_cached_max_upload_size_bytes(Some(10_000));
        fs::write(&file_path, vec![0xFFu8; payload.len() + 17]).unwrap();
        let mut_err = upload_file_range_smart(
            &client,
            store.as_ref(),
            Some(&store),
            &RangeUploadRequest {
                sync_root_id: root.id,
                session_rel_path: "giant.bin#split:mutated",
                parent_folder_id: "split-dir",
                box_file_name: "part_0001.bin",
                existing_file_id: None,
                if_match_etag: None,
                local_path: &file_path,
                range_offset: 0,
                range_len: 1024,
                expected_source_size: snap.size,
                expected_source_mtime_ns: snap.mtime_ns,
                expected_source_dev: snap.dev,
                expected_source_ino: snap.ino,
                content_modified_at: None,
            },
            &cfg,
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            mut_err,
            TransferError::LocalFileChangedDuringTransfer { .. }
        ));
    }

    #[tokio::test]
    async fn test_persisted_upload_session_verifies_parent_folder_and_box_file_name_on_resume() {
        use crate::box_api::BoxApiConfig;
        use crate::db::{NewSyncRoot, SyncMode};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(StateStore::open_in_memory().unwrap());
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "0".to_string(),
                name: "Backup".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: tmp.path().to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "uuid-resume-target".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        let client = BoxApiClient::new(
            Arc::new(StaticTransferAuth),
            BoxApiConfig {
                api_base_url: server.uri(),
                upload_base_url: server.uri(),
                max_retries: 0,
                base_retry_delay: Duration::from_millis(1),
                request_timeout: Duration::from_secs(5),
            },
        )
        .unwrap();

        let old_endpoints = UploadSessionEndpoints {
            upload_part: format!("{}/api/2.0/files/upload_sessions/sess-old", server.uri()),
            commit: format!(
                "{}/api/2.0/files/upload_sessions/sess-old/commit",
                server.uri()
            ),
            abort: format!("{}/api/2.0/files/upload_sessions/sess-old", server.uri()),
            list_parts: Some(format!(
                "{}/api/2.0/files/upload_sessions/sess-old/parts",
                server.uri()
            )),
            status: None,
            log_event: None,
            plan: None,
        };
        let target_a = ChunkedUploadTarget {
            sync_root_id: root.id,
            session_rel_path: "sub/doc.bin",
            parent_folder_id: "fld-old",
            box_file_name: "doc_safe_a.bin",
            existing_file_id: None,
            if_match_etag: None,
            local_path: tmp.path(),
            range_offset: 0,
            range_len: 1024,
            content_modified_at: None,
            compute_sha256: false,
        };
        let row = build_transfer_session_row(
            &target_a,
            "sess-old",
            1024,
            512,
            &old_endpoints,
            &BTreeMap::new(),
            "2099-01-01T00:00:00Z",
            Utc::now(),
        )
        .unwrap();
        store.upsert_transfer_session(&row).unwrap();

        // Changing parent_folder_id or box_file_name for a new-file upload must NOT resume the
        // old session — it must abort the stale session and create a fresh one!
        Mock::given(method("DELETE"))
            .and(path("/api/2.0/files/upload_sessions/sess-old"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/2.0/files/upload_sessions"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "id": "sess-fresh-new-parent",
                "part_size": 512,
                "session_expires_at": "2099-01-01T00:00:00Z",
                "session_endpoints": {
                    "upload_part": format!("{}/api/2.0/files/upload_sessions/sess-fresh-new-parent", server.uri()),
                    "commit": format!("{}/api/2.0/files/upload_sessions/sess-fresh-new-parent/commit", server.uri()),
                    "abort": format!("{}/api/2.0/files/upload_sessions/sess-fresh-new-parent", server.uri()),
                    "list_parts": format!("{}/api/2.0/files/upload_sessions/sess-fresh-new-parent/parts", server.uri())
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let target_b = ChunkedUploadTarget {
            parent_folder_id: "fld-recreated",
            ..target_a
        };
        let (sid, _, _, _, _, resumed) =
            resolve_or_create_upload_session(&client, &store, &target_b, 1024, Utc::now())
                .await
                .unwrap();
        assert!(
            !resumed,
            "session targeting old parent_folder_id must not be resumed"
        );
        assert_eq!(sid, "sess-fresh-new-parent");

        // Legacy persisted JSON (without parent_folder_id/box_file_name) still decodes & resumes.
        let legacy_json = serde_json::json!({
            "endpoints": {
                "upload_part": format!("{}/api/2.0/files/upload_sessions/sess-legacy", server.uri()),
                "commit": format!("{}/api/2.0/files/upload_sessions/sess-legacy/commit", server.uri()),
                "abort": format!("{}/api/2.0/files/upload_sessions/sess-legacy", server.uri()),
                "list_parts": format!("{}/api/2.0/files/upload_sessions/sess-legacy/parts", server.uri())
            },
            "parts": []
        })
        .to_string();
        let decoded = decode_persisted_upload_state(&legacy_json, "sess-legacy", &server.uri());
        assert!(decoded.parent_folder_id.is_none());
        assert!(decoded.box_file_name.is_none());
    }

    #[tokio::test]
    async fn test_post_refresh_commit_5xx_reconciles_already_committed_entry() {
        use crate::box_api::BoxApiConfig;
        use crate::db::{NewSyncRoot, SyncMode};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(StateStore::open_in_memory().unwrap());
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "0".to_string(),
                name: "Sync".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: tmp.path().to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "uuid-commit-reconcile".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        let file_path = tmp.path().join("chunked.bin");
        let payload = vec![0x5Au8; 64];
        fs::write(&file_path, &payload).unwrap();
        let expected_sha1 = hex::encode(FastSha1::digest(&payload).as_ref());

        // Simulate commit returning 502 after Box actually committed the file in folder "0".
        Mock::given(method("GET"))
            .and(path("/2.0/folders/0/items"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "entries": [{
                    "id": "committed-5xx-1",
                    "type": "file",
                    "name": "chunked.bin",
                    "size": payload.len(),
                    "sha1": expected_sha1,
                    "etag": "0",
                    "item_status": "active",
                    "parent": { "id": "0", "type": "folder" }
                }]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = BoxApiClient::new(
            Arc::new(StaticTransferAuth),
            BoxApiConfig {
                api_base_url: server.uri(),
                upload_base_url: server.uri(),
                max_retries: 0,
                base_retry_delay: Duration::from_millis(1),
                request_timeout: Duration::from_secs(5),
            },
        )
        .unwrap();
        let target = ChunkedUploadTarget {
            sync_root_id: root.id,
            session_rel_path: "chunked.bin",
            parent_folder_id: "0",
            box_file_name: "chunked.bin",
            existing_file_id: None,
            if_match_etag: None,
            local_path: &file_path,
            range_offset: 0,
            range_len: payload.len() as u64,
            content_modified_at: None,
            compute_sha256: false,
        };
        let endpoints = UploadSessionEndpoints {
            upload_part: format!("{}/upload", server.uri()),
            commit: format!("{}/commit", server.uri()),
            abort: format!("{}/abort", server.uri()),
            list_parts: None,
            status: None,
            log_event: None,
            plan: None,
        };
        let reconciled = handle_commit_upload_error(
            &client,
            &store,
            Some(&store),
            &target,
            "sess-5xx",
            payload.len() as u64,
            32,
            &expected_sha1,
            &endpoints,
            &BTreeMap::new(),
            "2099-01-01T00:00:00Z",
            false,
            BoxApiError::Api {
                status: 502,
                code: None,
                message: "bad gateway".to_string(),
                request_id: None,
            },
        )
        .await
        .expect("5xx commit error must reconcile an already-committed Box file");
        assert_eq!(reconciled.id, "committed-5xx-1");
    }
}
