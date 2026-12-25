mod before_commit;
mod chunked;
mod download;
mod local_target;
mod pool;
mod range_stream;
mod recovery;
mod small;

#[cfg(test)]
mod tests;

pub use crate::box_api::BandwidthLimiter;
pub(crate) use download::download_file_resumable_with_activity_mode;
pub use download::{
    boxpart_path_for, download_file_resumable, format_mtime_ns_rfc3339, metadata_mtime_ns,
    parse_rfc3339_to_system_time,
};
pub use local_target::ReplacePolicy;
pub(crate) use local_target::{
    keep_under_second_name, KeptSecondNameKind, LocalTarget, SyncedVersions,
};
pub use pool::{
    chunk_buffer_pool_stats, clear_chunk_buffer_pool, effective_transfer_memory_budgets,
    evict_idle_chunk_buffer_pool, format_human_bytes, summarize_persisted_upload_parts,
    TransferMemoryBudgets, FAST_MEDIUM_UPLOAD_GUARD_MIN_BYTES, MAX_GLOBAL_CHUNK_UPLOAD_BUFFER_MIB,
    MAX_IN_FLIGHT_UPLOAD_PART_BYTES,
};
#[cfg(test)]
pub(crate) use pool::{lock_chunk_pool_for_test, recycle_chunk_bytes_to_pool};
pub use range_stream::upload_file_range_smart;
pub(crate) use range_stream::upload_file_range_smart_with_hashers;
pub use small::{
    compute_file_sha1, compute_file_sha256_streaming, hash_file_parts_streaming, upload_file_smart,
};
pub(crate) use small::{
    upload_file_smart_with_activity_mode, upload_file_smart_with_box_name_and_activity_mode,
};

use crate::box_api::{BoxApiError, BoxEntry};
use crate::db::DbError;
use crate::platform::{file_identity_for_path, is_disk_fault, is_transient_lock_error};
use ring::digest::{self as ring_digest, Context as RingDigestContext};
use std::fs;
use std::io;
use std::path::Path;
use thiserror::Error;

pub const DEFAULT_CHUNKED_THRESHOLD_BYTES: u64 = 20 * 1024 * 1024;
pub const DEFAULT_HASH_BUFFER_BYTES: usize = 256 * 1024;
pub const DEFAULT_PART_UPLOAD_CONCURRENCY: usize = 3;
pub const ACTIVITY_CATEGORY_FILE_UPLOADED: &str = "file_uploaded";
pub const ACTIVITY_CATEGORY_FILE_DOWNLOADED: &str = "file_downloaded";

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

    #[error("local file '{rel_path}' was edited meanwhile, so it was not replaced")]
    LocalTargetChanged { rel_path: String },
}

impl TransferError {
    /// Returns `true` when this error reflects a transient local source-file race (vanished,
    /// unreadable, replaced by a non-regular entry, or actively modified during read) that should
    /// skip this file cleanly and retry on the next scan without aborting the enclosing root sync.
    pub fn is_skippable_local_source_error(&self) -> bool {
        match self {
            Self::LocalFileChangedDuringTransfer { .. } => true,
            Self::Io(err) => {
                Self::is_unreadable_file(err)
                    || matches!(
                        err.kind(),
                        io::ErrorKind::NotFound
                            | io::ErrorKind::UnexpectedEof
                            | io::ErrorKind::InvalidInput
                            | io::ErrorKind::IsADirectory
                            | io::ErrorKind::NotADirectory
                    )
            }
            _ => false,
        }
    }

    /// The file is there, but its content cannot be read now.
    pub(crate) fn is_unreadable_file(err: &io::Error) -> bool {
        err.kind() == io::ErrorKind::PermissionDenied
            || is_transient_lock_error(err)
            || is_disk_fault(err)
    }
}

impl TransferError {
    /// See [`BoxApiError::is_box_unreachable`].
    pub fn is_box_unreachable(&self) -> bool {
        matches!(self, Self::Api(err) if err.is_box_unreachable())
    }

    /// Whether only this one local file stands in the way: it was edited, removed, is locked, or a
    /// folder has its name. Everything else can go on.
    pub fn is_single_local_file_problem(&self) -> bool {
        matches!(self, Self::LocalTargetChanged { .. }) || self.is_skippable_local_source_error()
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
    pub replace: ReplacePolicy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadOutcome {
    pub size: u64,
    pub sha1_hex: String,
    pub resumed_from_bytes: u64,
    pub local_mtime_ns: Option<i64>,
    pub local_dev: Option<i64>,
    pub local_ino: Option<i64>,
    /// The file that was in its place is kept as asked with [`ReplacePolicy::KeepEditAs`].
    pub kept_edit: bool,
}

/// Pre-commit disk durability policy for uploads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DurabilityMode {
    /// Sync recently-modified local files and durably record an `unconfirmed_transfers` row
    /// (`PRAGMA synchronous = FULL`) before Box can accept the uploaded bytes.
    #[default]
    Full,
    /// Skip pre-commit `fsync` and `unconfirmed_transfers` writes (used by `BackupUploadOnly`
    /// where local files always win and by temporary WAF gzip wrappers).
    None,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct ChunkedUploadTarget<'a> {
    pub(super) sync_root_id: i64,
    pub(super) session_rel_path: &'a str,
    pub(super) parent_folder_id: &'a str,
    pub(super) box_file_name: &'a str,
    pub(super) existing_file_id: Option<&'a str>,
    pub(super) if_match_etag: Option<&'a str>,
    pub(super) local_path: &'a Path,
    pub(super) range_offset: u64,
    pub(super) range_len: u64,
    pub(super) content_modified_at: Option<&'a str>,
    pub(super) compute_sha256: bool,
    pub(super) durability: DurabilityMode,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct SourceFileSnapshot {
    pub(crate) size: u64,
    pub(crate) mtime_ns: Option<i64>,
    pub(crate) dev: Option<i64>,
    pub(crate) ino: Option<i64>,
}

pub(super) fn verify_source_snapshot_matches(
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

pub(super) struct StdFileDontNeedGuard(pub(super) std::fs::File);

impl Drop for StdFileDontNeedGuard {
    fn drop(&mut self) {
        advise_std_file_dontneed(&self.0, 0, 0);
    }
}

pub(super) struct RangeDontNeedGuard {
    pub(super) file: std::fs::File,
    pub(super) offset: u64,
    pub(super) len: u64,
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
pub(super) fn advise_tokio_file_sequential(file: &tokio::fs::File) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let _ = unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_SEQUENTIAL) };
    }
    #[cfg(not(target_os = "linux"))]
    let _ = file;
}

#[inline]
pub(super) fn advise_tokio_file_dontneed(file: &tokio::fs::File, offset: u64, len: u64) {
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

pub(super) async fn snapshot_open_file(
    file: &tokio::fs::File,
    path: &Path,
) -> io::Result<SourceFileSnapshot> {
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

pub(super) async fn check_open_file_unchanged(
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
pub(super) struct FastSha512(RingDigestContext);

impl FastSha512 {
    #[inline]
    pub(super) fn new() -> Self {
        Self(RingDigestContext::new(&ring_digest::SHA512))
    }

    #[inline]
    pub(super) fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    #[inline]
    pub(super) fn finalize(self) -> ring_digest::Digest {
        self.0.finish()
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn digest(data: &[u8]) -> ring_digest::Digest {
        ring_digest::digest(&ring_digest::SHA512, data)
    }
}
