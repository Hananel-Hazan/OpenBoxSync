use crate::box_api::{BoxApiClient, BoxApiError, BoxEntry};
use crate::db::{NewSyncRoot, StateStore, SyncMode};
use crate::platform::{rel_path_to_local_path, rename_with_lock_retry, to_os_fs_path};
use crate::reconciler::CancelSignal;
use crate::safe_namemap::BackupContentEncoding;
use crate::split_backup::{
    download_and_parse_box_split_manifest, is_split_artifact_filename, is_split_backup_folder_name,
    restore_split_backup_from_box_manifest, split_folder_name_for, SplitBackupError,
    SplitBackupManifest, SPLIT_BACKUP_FOLDER_SUFFIX, SPLIT_BACKUP_MANIFEST_NAME,
};
use crate::transfers::{
    compute_file_sha1, compute_file_sha256_streaming, download_file_resumable,
    parse_rfc3339_to_system_time, DownloadRequest, FastSha1, ReplacePolicy, TransferError,
    DEFAULT_HASH_BUFFER_BYTES,
};
use flate2::write::GzDecoder as GzWriteDecoder;
use futures_util::stream::FuturesUnordered;
use futures_util::StreamExt;
use ring::digest as ring_digest;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::io::{self, BufWriter, Write as StdWrite};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Default concurrent file download workers for one-way disaster-recovery restores.
pub const DEFAULT_RESTORE_CONCURRENCY: usize = 4;
const MAX_RESTORE_CONCURRENCY: usize = 16;
const DEFAULT_RESTORE_CRAWL_CONCURRENCY: usize = 8;
const MAX_REPORTED_DIFF_PATHS: usize = 200;

/// Policy when a file already exists at the target restore path with different content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RestoreConflictPolicy {
    /// Preserve existing local files whose content differs from Box (never clobber unverified files).
    #[default]
    SkipExisting,
    /// Atomically overwrite existing local files whose size or SHA-1 differs from Box.
    Overwrite,
}

#[derive(Debug, Clone)]
pub struct RestoreOptions {
    pub box_folder_id: String,
    pub target_dir: PathBuf,
    /// Optional relative subfolder or single-file path inside `box_folder_id` (e.g. `"team/2026"`).
    /// Walks only the exact ancestor chain and skips crawling unrelated sibling folders.
    pub prefix: Option<String>,
    pub dry_run: bool,
    /// Read-only SHA-1 integrity audit comparing Box against `target_dir` with zero disk writes
    /// and zero file downloads.
    pub verify_only: bool,
    pub conflict_policy: RestoreConflictPolicy,
    pub concurrency: usize,
    /// Optional cooperative cancellation handle checked during crawl and download waves.
    pub cancel: Option<CancelSignal>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreFailure {
    pub rel_path: String,
    pub box_id: String,
    pub error: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreReport {
    pub box_folder_id: String,
    pub target_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    pub dry_run: bool,
    #[serde(default)]
    pub verify_only: bool,
    pub conflict_policy: RestoreConflictPolicy,
    pub folders_discovered: usize,
    pub files_discovered: usize,
    pub folders_created: usize,
    #[serde(default)]
    pub folders_skipped_vanished: usize,
    pub files_to_download: usize,
    pub files_downloaded: usize,
    pub files_skipped_verified: usize,
    pub files_skipped_different: usize,
    pub files_skipped_unsafe_path: usize,
    #[serde(default)]
    pub files_missing: usize,
    #[serde(default)]
    pub files_mismatched: usize,
    pub files_failed: usize,
    pub bytes_planned: u64,
    pub bytes_downloaded: u64,
    #[serde(default)]
    pub split_backups_restored: usize,
    #[serde(default)]
    pub wrapped_files_restored: usize,
    #[serde(default)]
    pub split_backups_skipped_incomplete: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mismatched_paths: Vec<String>,
    pub failures: Vec<RestoreFailure>,
}

/// Content-encoding metadata decoded from `.openboxsync-namemap.json` for a Box edge security
/// filter (WAF) wrapped backup file (e.g., standard `gzip`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedContentWrapper {
    pub encoding: BackupContentEncoding,
    pub original_size: Option<u64>,
    pub original_sha256: Option<String>,
    pub original_sha1: Option<String>,
}

/// A single active Box child item decoded by a [`BackupFolderNameDecoder`], carrying the logical
/// local filename to restore under, an optional fallback warning, and optional content-wrapper
/// metadata for transparent decompression on restore.
#[derive(Debug, Clone)]
pub struct DecodedFolderChild {
    pub box_entry: BoxEntry,
    pub logical_name: String,
    pub fallback_warning: Option<String>,
    pub content_wrapper: Option<DecodedContentWrapper>,
}

/// Extension point allowing backup-only folder name-mapping decoders to rewrite logical child
/// names during restore crawls and `--prefix` resolution without duplicating traversal,
/// split-backup reconstruction, or checksum verification.
#[async_trait::async_trait]
pub trait BackupFolderNameDecoder: Send + Sync {
    async fn decode_folder_children(
        &self,
        client: &BoxApiClient,
        folder_id: &str,
        raw_entries: Vec<BoxEntry>,
        cancel: Option<&CancelSignal>,
    ) -> Result<(Vec<DecodedFolderChild>, Vec<String>), TransferError>;
}

/// Default folder decoder that keeps active Box items and passes their Box names through unchanged.
#[derive(Debug, Clone, Copy, Default)]
pub struct PassthroughFolderNameDecoder;

#[async_trait::async_trait]
impl BackupFolderNameDecoder for PassthroughFolderNameDecoder {
    async fn decode_folder_children(
        &self,
        _client: &BoxApiClient,
        _folder_id: &str,
        raw_entries: Vec<BoxEntry>,
        cancel: Option<&CancelSignal>,
    ) -> Result<(Vec<DecodedFolderChild>, Vec<String>), TransferError> {
        check_restore_cancelled(cancel)?;
        let children = raw_entries
            .into_iter()
            .filter(|e| e.item_status.as_deref().is_none_or(|s| s == "active"))
            .map(|box_entry| {
                let logical_name = box_entry.name.clone();
                DecodedFolderChild {
                    box_entry,
                    logical_name,
                    fallback_warning: None,
                    content_wrapper: None,
                }
            })
            .collect();
        Ok((children, Vec::new()))
    }
}

#[derive(Debug, Clone)]
enum RestoreFileSource {
    DirectFile {
        sha1: Option<String>,
        etag: Option<String>,
        content_modified_at: Option<String>,
    },
    WrappedGzipFile {
        compressed_size: u64,
        compressed_sha1: Option<String>,
        etag: Option<String>,
        content_modified_at: Option<String>,
        original_size: Option<u64>,
        original_sha256: Option<String>,
        original_sha1: Option<String>,
    },
    SplitBackup {
        split_folder_id: String,
        manifest: Box<SplitBackupManifest>,
        part_box_ids: HashMap<String, String>,
    },
}

fn build_restore_file_spec(
    entry: BoxEntry,
    rel_path: String,
    content_wrapper: Option<DecodedContentWrapper>,
) -> RestoreFileSpec {
    let mtime = entry.content_modified_at.or(entry.modified_at);
    let box_size = entry.size.unwrap_or(0);
    if let Some(wrapper) = content_wrapper {
        match wrapper.encoding {
            BackupContentEncoding::Gzip => {
                return RestoreFileSpec {
                    box_id: entry.id,
                    rel_path,
                    size: wrapper.original_size.unwrap_or(box_size),
                    source: RestoreFileSource::WrappedGzipFile {
                        compressed_size: box_size,
                        compressed_sha1: entry.sha1,
                        etag: entry.etag,
                        content_modified_at: mtime,
                        original_size: wrapper.original_size,
                        original_sha256: wrapper.original_sha256,
                        original_sha1: wrapper.original_sha1,
                    },
                };
            }
        }
    }
    RestoreFileSpec {
        box_id: entry.id,
        rel_path,
        size: box_size,
        source: RestoreFileSource::DirectFile {
            sha1: entry.sha1,
            etag: entry.etag,
            content_modified_at: mtime,
        },
    }
}

struct RestoreTempFileGuard(Option<PathBuf>);

impl RestoreTempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn path(&self) -> &Path {
        self.0
            .as_deref()
            .expect("temp file guard path accessed after disarm")
    }

    fn disarm(&mut self) -> PathBuf {
        self.0
            .take()
            .expect("temp file guard disarmed more than once")
    }
}

impl Drop for RestoreTempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(to_os_fs_path(&p));
        }
    }
}

struct WrappedGzipRestoreParams<'a> {
    ephemeral_root_id: i64,
    box_file_id: &'a str,
    rel_path: &'a str,
    target_path: &'a Path,
    compressed_size: u64,
    compressed_sha1: Option<&'a str>,
    etag: Option<&'a str>,
    content_modified_at: Option<&'a str>,
    original_size: Option<u64>,
    original_sha256: Option<&'a str>,
    original_sha1: Option<&'a str>,
    cancel: Option<CancelSignal>,
}

struct HashingLimitWriter<W: StdWrite> {
    inner: W,
    sha256: ring_digest::Context,
    sha1: FastSha1,
    written: u64,
    max_allowed: u64,
}

impl<W: StdWrite> StdWrite for HashingLimitWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next_total = self.written.saturating_add(buf.len() as u64);
        if next_total > self.max_allowed {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "gzip backup payload expanded past allowed ceiling ({next_total} > {} bytes)",
                    self.max_allowed
                ),
            ));
        }
        self.inner.write_all(buf)?;
        self.sha256.update(buf);
        self.sha1.update(buf);
        self.written = next_total;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Streams a gzip-wrapped Box backup file directly through `flate2::write::GzDecoder` into the
/// destination temporary file (`1x` disk write, `0` intermediate `.gz` files on disk) while
/// verifying BOTH compressed `(size, sha1)` AND decompressed `(size, sha256, sha1)` + gzip bomb cap.
async fn restore_wrapped_gzip_file(
    client: &BoxApiClient,
    _store: &StateStore,
    params: WrappedGzipRestoreParams<'_>,
) -> Result<u64, TransferError> {
    let _ = params.ephemeral_root_id;
    check_restore_cancelled(params.cancel.as_ref())?;
    let parent = params
        .target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    tokio::fs::create_dir_all(to_os_fs_path(parent)).await?;

    let max_stream_attempts = client.config().max_retries.saturating_add(1).clamp(1, 6);
    let max_allowed = params.original_size.unwrap_or_else(|| {
        params
            .compressed_size
            .saturating_mul(1024)
            .max(256 * 1024 * 1024)
    });

    for attempt in 0..max_stream_attempts {
        check_restore_cancelled(params.cancel.as_ref())?;
        let resp = if let Some(ref sig) = params.cancel {
            tokio::select! {
                biased;
                _ = sig.cancelled() => {
                    return Err(TransferError::Io(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "restore cancelled",
                    )));
                }
                res = client.download_file_range(params.box_file_id, None, params.etag) => res?,
            }
        } else {
            client
                .download_file_range(params.box_file_id, None, params.etag)
                .await?
        };
        if !resp.status().is_success() {
            return Err(TransferError::Api(BoxApiError::Api {
                status: resp.status().as_u16(),
                code: None,
                message: format!(
                    "failed to download wrapped backup file '{}': HTTP {}",
                    params.rel_path,
                    resp.status().as_u16()
                ),
                request_id: None,
            }));
        }

        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let out_tmp_path = parent.join(format!(".openboxsync-restore-{nonce}.out.tmp"));
        let (chunk_tx, mut chunk_rx) = tokio::sync::mpsc::channel::<bytes::Bytes>(8);
        let mtime_owned = params.content_modified_at.map(str::to_string);
        let cancel_bg = params.cancel.clone();

        let writer_handle = tokio::task::spawn_blocking(
            move || -> Result<(RestoreTempFileGuard, u64, String, String), TransferError> {
                let out_guard = RestoreTempFileGuard::new(out_tmp_path);
                let dst_file = std::fs::File::create(to_os_fs_path(out_guard.path()))?;
                let hashing_writer = HashingLimitWriter {
                    inner: BufWriter::with_capacity(64 * 1024, dst_file),
                    sha256: ring_digest::Context::new(&ring_digest::SHA256),
                    sha1: FastSha1::new(),
                    written: 0,
                    max_allowed,
                };
                let mut decoder = GzWriteDecoder::new(hashing_writer);
                while let Some(chunk) = chunk_rx.blocking_recv() {
                    if cancel_bg.as_ref().is_some_and(CancelSignal::is_cancelled) {
                        return Err(TransferError::Io(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "restore cancelled",
                        )));
                    }
                    decoder.write_all(&chunk)?;
                }
                let mut hashing = decoder.finish()?;
                hashing.flush()?;
                let total_written = hashing.written;
                let sha256_hex = hex::encode(hashing.sha256.finish().as_ref());
                let sha1_hex = hex::encode(hashing.sha1.finalize().as_ref());
                let dst_file = hashing
                    .inner
                    .into_inner()
                    .map_err(|e| TransferError::Io(e.into_error()))?;
                if let Some(ref ts) = mtime_owned {
                    if let Some(sys_time) = parse_rfc3339_to_system_time(ts) {
                        let _ = dst_file.set_modified(sys_time);
                    }
                }
                dst_file.sync_all()?;
                // Drop `dst_file` before rename so Windows never hits ERROR_SHARING_VIOLATION.
                drop(dst_file);
                Ok((out_guard, total_written, sha256_hex, sha1_hex))
            },
        );

        let mut compressed_sha1 = FastSha1::new();
        let mut compressed_written: u64 = 0;
        let mut stream = resp.bytes_stream();
        let mut stream_err: Option<TransferError> = None;

        loop {
            let next_chunk = if let Some(ref sig) = params.cancel {
                tokio::select! {
                    biased;
                    _ = sig.cancelled() => {
                        stream_err = Some(TransferError::Io(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "restore cancelled",
                        )));
                        break;
                    }
                    item = stream.next() => item,
                }
            } else {
                stream.next().await
            };
            let Some(chunk_res) = next_chunk else {
                break;
            };
            let chunk = match chunk_res {
                Ok(c) => c,
                Err(e) => {
                    stream_err = Some(TransferError::Api(BoxApiError::Http(
                        crate::box_api::sanitize_reqwest_error(&e, ""),
                    )));
                    break;
                }
            };
            client
                .bandwidth_limiter()
                .acquire_download(chunk.len())
                .await;
            compressed_sha1.update(&chunk);
            compressed_written = compressed_written.saturating_add(chunk.len() as u64);
            if chunk_tx.send(chunk).await.is_err() {
                // Writer task exited early (e.g., gzip bomb cap or invalid gzip data).
                break;
            }
        }
        drop(chunk_tx);

        let writer_res = writer_handle.await.map_err(|e| {
            TransferError::Io(io::Error::other(format!("restore gunzip task failed: {e}")))
        })?;

        if let Some(err) = stream_err {
            if matches!(err, TransferError::Api(BoxApiError::Http(_)))
                && attempt + 1 < max_stream_attempts
            {
                let delay = client
                    .config()
                    .base_retry_delay
                    .saturating_mul(1u32 << attempt.min(5))
                    .min(std::time::Duration::from_secs(2));
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                continue;
            }
            return Err(err);
        }

        let (mut out_guard, total_written, actual_sha256, actual_sha1) = writer_res?;

        if compressed_written != params.compressed_size {
            return Err(TransferError::SizeMismatch {
                rel_path: params.rel_path.to_string(),
                expected: params.compressed_size,
                actual: compressed_written,
            });
        }
        if let Some(exp_comp_sha1) = params.compressed_sha1 {
            let actual_comp_sha1 = hex::encode(compressed_sha1.finalize().as_ref());
            if !actual_comp_sha1.eq_ignore_ascii_case(exp_comp_sha1) {
                return Err(TransferError::ChecksumMismatch {
                    rel_path: params.rel_path.to_string(),
                    expected: exp_comp_sha1.to_string(),
                    actual: actual_comp_sha1,
                });
            }
        }
        if let Some(exp_sz) = params.original_size {
            if total_written != exp_sz {
                return Err(TransferError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "decompressed backup size mismatch (got {total_written} bytes, expected {exp_sz})"
                    ),
                )));
            }
        }
        if let Some(exp_s256) = params.original_sha256 {
            if !actual_sha256.eq_ignore_ascii_case(exp_s256) {
                return Err(TransferError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "decompressed backup SHA-256 mismatch (got {actual_sha256}, expected {exp_s256})"
                    ),
                )));
            }
        }
        if let Some(exp_s1) = params.original_sha1 {
            if !actual_sha1.eq_ignore_ascii_case(exp_s1) {
                return Err(TransferError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "decompressed backup SHA-1 mismatch (got {actual_sha1}, expected {exp_s1})"
                    ),
                )));
            }
        }

        let target_owned = params.target_path.to_path_buf();
        tokio::task::spawn_blocking(move || -> Result<(), TransferError> {
            rename_with_lock_retry(out_guard.path(), &target_owned)?;
            if let Some(parent) = target_owned.parent() {
                crate::platform::sync_dir(parent);
            }
            let _ = out_guard.disarm();
            Ok(())
        })
        .await
        .map_err(|e| {
            TransferError::Io(io::Error::other(format!("restore rename task failed: {e}")))
        })??;

        return Ok(total_written);
    }

    unreachable!("bounded restore stream retry loop always returns")
}

#[derive(Debug, Clone)]
struct RestoreFileSpec {
    box_id: String,
    rel_path: String,
    size: u64,
    source: RestoreFileSource,
}

/// Validates a single Box child item name so remote entries can never escape `target_dir`.
pub fn is_safe_restore_component(name: &str) -> bool {
    if name.is_empty() || name == "." || name == ".." {
        return false;
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        return false;
    }
    #[cfg(windows)]
    {
        if crate::platform::validate_windows_component_name(name).is_err() {
            return false;
        }
    }
    true
}

/// Validates a decoded restore filename against path traversal (`""`, `.`, `..`, `/`, `\0`)
/// unconditionally, returning `Ok((original_name, None))` when safe on the current platform, or
/// falling back deterministically to `fallback_stem` with a clear warning when the original name
/// contains host-forbidden characters (e.g., `\` or Windows NTFS reserved characters).
pub fn resolve_safe_restore_filename(
    original_name: &str,
    fallback_stem: &str,
) -> Result<(String, Option<String>), String> {
    if original_name.is_empty()
        || original_name == "."
        || original_name == ".."
        || original_name.contains('/')
        || original_name.contains('\0')
    {
        return Err(format!("unsafe restore filename '{original_name}'"));
    }
    if is_safe_restore_component(original_name) {
        return Ok((original_name.to_string(), None));
    }
    if is_safe_restore_component(fallback_stem) {
        let display_orig: String = original_name
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        return Ok((
            fallback_stem.to_string(),
            Some(format!(
                "filename '{display_orig}' is not valid on this filesystem; restoring as '{fallback_stem}'"
            )),
        ));
    }
    Err(format!(
        "unsafe restore filename '{original_name}' and unsafe fallback '{fallback_stem}'"
    ))
}

enum CandidateSplitFolderOutcome {
    ValidSplit {
        manifest: Box<SplitBackupManifest>,
        part_box_ids: HashMap<String, String>,
    },
    IncompleteSplit {
        warning: String,
    },
    NormalFolder {
        entries: Vec<BoxEntry>,
    },
    Vanished,
}

async fn inspect_candidate_split_folder(
    client: &BoxApiClient,
    folder_entry: &BoxEntry,
    cancel: Option<&CancelSignal>,
) -> Result<CandidateSplitFolderOutcome, TransferError> {
    check_restore_cancelled(cancel)?;
    let list_res = if let Some(sig) = cancel {
        tokio::select! {
            biased;
            _ = sig.cancelled() => return Err(TransferError::Io(io::Error::new(
                io::ErrorKind::Interrupted,
                "restore cancelled",
            ))),
            res = client.list_all_folder_items(&folder_entry.id) => res,
        }
    } else {
        client.list_all_folder_items(&folder_entry.id).await
    };
    let entries = match list_res {
        Ok(list) => list,
        Err(BoxApiError::NotFound(_)) => return Ok(CandidateSplitFolderOutcome::Vanished),
        Err(err) => return Err(TransferError::Api(err)),
    };

    let active: Vec<&BoxEntry> = entries
        .iter()
        .filter(|e| e.item_status.as_deref().is_none_or(|s| s == "active"))
        .collect();

    if let Some(manifest_entry) = active
        .iter()
        .copied()
        .find(|e| e.item_type == "file" && e.name == SPLIT_BACKUP_MANIFEST_NAME)
    {
        match download_and_parse_box_split_manifest(client, manifest_entry, cancel).await {
            Ok(manifest) => {
                let part_box_ids: HashMap<String, String> = active
                    .iter()
                    .filter(|e| e.item_type == "file")
                    .map(|e| (e.name.clone(), e.id.clone()))
                    .collect();
                return Ok(CandidateSplitFolderOutcome::ValidSplit {
                    manifest: Box::new(manifest),
                    part_box_ids,
                });
            }
            Err(SplitBackupError::Cancelled) => {
                return Err(TransferError::Io(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "restore cancelled",
                )));
            }
            Err(err) => {
                return Ok(CandidateSplitFolderOutcome::IncompleteSplit {
                    warning: format!(
                        "skipping invalid split backup folder '{}': {err}",
                        folder_entry.name
                    ),
                });
            }
        }
    }

    let is_split_only_or_empty = active.is_empty()
        || active
            .iter()
            .all(|e| e.item_type == "file" && is_split_artifact_filename(&e.name));
    if is_split_only_or_empty {
        return Ok(CandidateSplitFolderOutcome::IncompleteSplit {
            warning: format!(
                "skipping incomplete/uncommitted split backup folder '{}' (missing {SPLIT_BACKUP_MANIFEST_NAME})",
                folder_entry.name
            ),
        });
    }

    Ok(CandidateSplitFolderOutcome::NormalFolder { entries })
}

fn split_folder_fallback_stem(child: &DecodedFolderChild) -> &str {
    // Prefer the Box-safe folder name stem first so Windows/host fallbacks always have a
    // portable target name even when `logical_name` decoded a host-incompatible name.
    child
        .box_entry
        .name
        .strip_suffix(SPLIT_BACKUP_FOLDER_SUFFIX)
        .or_else(|| child.logical_name.strip_suffix(SPLIT_BACKUP_FOLDER_SUFFIX))
        .unwrap_or(&child.box_entry.name)
}

fn join_rel_path(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}/{name}")
    }
}

fn rel_path_to_target(target_dir: &Path, rel_path: &str) -> PathBuf {
    rel_path_to_local_path(target_dir, rel_path)
}

fn check_restore_cancelled(cancel: Option<&CancelSignal>) -> Result<(), TransferError> {
    if cancel.is_some_and(CancelSignal::is_cancelled) {
        return Err(TransferError::Io(io::Error::new(
            io::ErrorKind::Interrupted,
            "restore cancelled",
        )));
    }
    Ok(())
}

fn normalize_restore_prefix(raw: &str) -> Result<Vec<String>, TransferError> {
    let trimmed = raw.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut segs = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." || seg.contains('\0') {
            return Err(TransferError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsafe restore prefix segment '{seg}' in '{raw}'"),
            )));
        }
        segs.push(seg.to_string());
    }
    Ok(segs)
}

/// Returns `true` if any existing path segment inside `target_dir` along `rel_path` (including
/// the leaf itself) is a symbolic link, preventing symlink-traversal writes or overwrites.
async fn has_symlink_component(target_dir: &Path, rel_path: &str) -> bool {
    let mut cur = target_dir.to_path_buf();
    for seg in rel_path.split('/').filter(|s| !s.is_empty()) {
        cur.push(seg);
        let os_cur = to_os_fs_path(&cur);
        match tokio::fs::symlink_metadata(&os_cur).await {
            Ok(meta) if meta.file_type().is_symlink() => return true,
            Ok(_) => {}
            Err(_) => return false,
        }
    }
    false
}

/// Performs a one-way, checksum-verified, resumable restore (or read-only `--verify-only`
/// integrity audit) from a Box folder (or targeted `--prefix` subpath) into `opts.target_dir`.
///
/// Automatically detects and streaming-rejoins `<name>.openboxsync-split/` split backups, never
/// modifies Box cloud data, and never touches any persistent OpenBoxSync sync-root database.
pub async fn execute_verified_restore(
    client: &BoxApiClient,
    opts: &RestoreOptions,
) -> Result<RestoreReport, TransferError> {
    execute_verified_restore_with_decoder(
        client,
        opts,
        &crate::safe_namemap::BackupNameMapFolderDecoder::for_current_platform(),
    )
    .await
}

/// Performs a verified restore using a caller-supplied [`BackupFolderNameDecoder`] hook.
pub async fn execute_verified_restore_with_decoder(
    client: &BoxApiClient,
    opts: &RestoreOptions,
    decoder: &dyn BackupFolderNameDecoder,
) -> Result<RestoreReport, TransferError> {
    check_restore_cancelled(opts.cancel.as_ref())?;
    let prefix_segments = match opts.prefix.as_deref() {
        Some(raw) => normalize_restore_prefix(raw)?,
        None => Vec::new(),
    };
    let normalized_prefix = if prefix_segments.is_empty() {
        None
    } else {
        Some(prefix_segments.join("/"))
    };

    let mut report = RestoreReport {
        box_folder_id: opts.box_folder_id.clone(),
        target_dir: opts.target_dir.to_string_lossy().into_owned(),
        prefix: normalized_prefix.clone(),
        dry_run: opts.dry_run,
        verify_only: opts.verify_only,
        conflict_policy: opts.conflict_policy,
        ..RestoreReport::default()
    };

    // 1. Resolve optional `--prefix` directly along its ancestor chain (0 sibling folder crawls),
    //    then crawl the targeted Box subtree concurrently.
    let mut folders: Vec<String> = Vec::new();
    let mut seen_folder_keys: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut files: Vec<RestoreFileSpec> = Vec::new();
    let mut queue: VecDeque<(String, String, Option<Vec<BoxEntry>>)> = VecDeque::new();
    let mut root_crawl_prefix = String::new();

    let restore_target_key = |rel: &str| -> String {
        if cfg!(windows) {
            rel.to_lowercase()
        } else {
            rel.to_string()
        }
    };

    if prefix_segments.is_empty() {
        queue.push_back((opts.box_folder_id.clone(), String::new(), None));
    } else {
        let mut cur_folder_id = opts.box_folder_id.clone();
        let mut cur_rel = String::new();
        for (idx, seg) in prefix_segments.iter().enumerate() {
            check_restore_cancelled(opts.cancel.as_ref())?;
            let raw_entries = if let Some(sig) = opts.cancel.as_ref() {
                tokio::select! {
                    biased;
                    _ = sig.cancelled() => return Err(TransferError::Io(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "restore cancelled",
                    ))),
                    res = client.list_all_folder_items(&cur_folder_id) => res?,
                }
            } else {
                client.list_all_folder_items(&cur_folder_id).await?
            };

            let (decoded_children, decode_warnings) = decoder
                .decode_folder_children(client, &cur_folder_id, raw_entries, opts.cancel.as_ref())
                .await?;
            report.warnings.extend(decode_warnings);

            let is_last = idx + 1 == prefix_segments.len();
            let mut matched = decoded_children
                .iter()
                .find(|c| c.logical_name == *seg)
                .or_else(|| decoded_children.iter().find(|c| c.box_entry.name == *seg))
                .or_else(|| {
                    decoded_children
                        .iter()
                        .find(|c| c.logical_name.eq_ignore_ascii_case(seg))
                })
                .or_else(|| {
                    decoded_children
                        .iter()
                        .find(|c| c.box_entry.name.eq_ignore_ascii_case(seg))
                })
                .cloned();

            if matched.is_none() && is_last {
                let split_target = split_folder_name_for(seg);
                matched = decoded_children
                    .iter()
                    .find(|c| c.box_entry.item_type == "folder" && c.logical_name == split_target)
                    .or_else(|| {
                        decoded_children.iter().find(|c| {
                            c.box_entry.item_type == "folder" && c.box_entry.name == split_target
                        })
                    })
                    .or_else(|| {
                        decoded_children.iter().find(|c| {
                            c.box_entry.item_type == "folder"
                                && (c.logical_name.eq_ignore_ascii_case(&split_target)
                                    || c.box_entry.name.eq_ignore_ascii_case(&split_target))
                        })
                    })
                    .cloned();
            }

            let Some(child) = matched else {
                return Err(TransferError::Io(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "prefix '{}' not found inside Box folder '{}'",
                        normalized_prefix.as_deref().unwrap_or(""),
                        opts.box_folder_id
                    ),
                )));
            };
            if let Some(w) = child.fallback_warning.as_ref() {
                report.warnings.push(w.clone());
            }
            if crate::safe_namemap::is_traversal_unsafe_name(&child.logical_name) {
                report.files_skipped_unsafe_path += 1;
                return Err(TransferError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "unsafe restore filename '{}' for Box item '{}'",
                        child.logical_name, child.box_entry.id
                    ),
                )));
            }

            if is_last
                && child.box_entry.item_type == "folder"
                && is_split_backup_folder_name(&child.box_entry.name)
            {
                match inspect_candidate_split_folder(client, &child.box_entry, opts.cancel.as_ref())
                    .await?
                {
                    CandidateSplitFolderOutcome::ValidSplit {
                        manifest,
                        part_box_ids,
                    } => {
                        let fallback_stem = split_folder_fallback_stem(&child);
                        let resolved = if child.fallback_warning.is_some()
                            && child.logical_name == child.box_entry.name
                        {
                            resolve_safe_restore_filename(fallback_stem, fallback_stem)
                        } else if child.logical_name != child.box_entry.name
                            && child.logical_name != manifest.original_name
                        {
                            report.warnings.push(format!(
                                "split backup '{}' MANIFEST.json original_name disagrees with .openboxsync-namemap.json; restoring under safe Box name '{fallback_stem}'",
                                child.box_entry.name
                            ));
                            resolve_safe_restore_filename(fallback_stem, fallback_stem)
                        } else {
                            resolve_safe_restore_filename(&manifest.original_name, fallback_stem)
                        };
                        match resolved {
                            Ok((safe_name, warn_opt)) => {
                                if let Some(w) = warn_opt {
                                    report.warnings.push(w);
                                }
                                let rel_path = join_rel_path(&cur_rel, &safe_name);
                                files.push(RestoreFileSpec {
                                    box_id: child.box_entry.id.clone(),
                                    rel_path,
                                    size: manifest.total_size,
                                    source: RestoreFileSource::SplitBackup {
                                        split_folder_id: child.box_entry.id,
                                        manifest,
                                        part_box_ids,
                                    },
                                });
                            }
                            Err(err_msg) => {
                                report.files_skipped_unsafe_path += 1;
                                report.warnings.push(err_msg);
                            }
                        }
                        break;
                    }
                    CandidateSplitFolderOutcome::IncompleteSplit { warning } => {
                        report.split_backups_skipped_incomplete += 1;
                        report.warnings.push(warning);
                        break;
                    }
                    CandidateSplitFolderOutcome::NormalFolder { entries } => {
                        let (safe_name, warn_opt) = resolve_safe_restore_filename(
                            &child.logical_name,
                            &child.box_entry.name,
                        )
                        .map_err(|msg| {
                            TransferError::Io(io::Error::new(io::ErrorKind::InvalidInput, msg))
                        })?;
                        if let Some(w) = warn_opt {
                            report.warnings.push(w);
                        }
                        let next_rel = join_rel_path(&cur_rel, &safe_name);
                        seen_folder_keys.insert(restore_target_key(&next_rel));
                        folders.push(next_rel.clone());
                        root_crawl_prefix = next_rel.clone();
                        queue.push_back((child.box_entry.id, next_rel, Some(entries)));
                        break;
                    }
                    CandidateSplitFolderOutcome::Vanished => {
                        return Err(TransferError::Io(io::Error::new(
                            io::ErrorKind::NotFound,
                            format!(
                                "prefix '{}' vanished inside Box folder '{}'",
                                normalized_prefix.as_deref().unwrap_or(""),
                                opts.box_folder_id
                            ),
                        )));
                    }
                }
            }

            let (safe_name, warn_opt) =
                resolve_safe_restore_filename(&child.logical_name, &child.box_entry.name).map_err(
                    |msg| TransferError::Io(io::Error::new(io::ErrorKind::InvalidInput, msg)),
                )?;
            if let Some(w) = warn_opt {
                report.warnings.push(w);
            }
            let next_rel = join_rel_path(&cur_rel, &safe_name);
            let entry = child.box_entry;
            match entry.item_type.as_str() {
                "folder" => {
                    seen_folder_keys.insert(restore_target_key(&next_rel));
                    folders.push(next_rel.clone());
                    if is_last {
                        root_crawl_prefix = next_rel.clone();
                        queue.push_back((entry.id, next_rel, None));
                    } else {
                        cur_folder_id = entry.id;
                        cur_rel = next_rel;
                    }
                }
                "file" if is_last => {
                    files.push(build_restore_file_spec(
                        entry,
                        next_rel,
                        child.content_wrapper,
                    ));
                }
                _ => {
                    return Err(TransferError::Io(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!(
                            "prefix segment '{seg}' in '{}' is not a folder on Box",
                            normalized_prefix.as_deref().unwrap_or("")
                        ),
                    )));
                }
            }
        }
    }

    let mut crawl_in_flight = FuturesUnordered::new();
    while !queue.is_empty() || !crawl_in_flight.is_empty() {
        check_restore_cancelled(opts.cancel.as_ref())?;
        let target_conc = client
            .effective_crawl_concurrency(DEFAULT_RESTORE_CRAWL_CONCURRENCY)
            .max(1);
        while crawl_in_flight.len() < target_conc {
            if opts.cancel.as_ref().is_some_and(CancelSignal::is_cancelled) {
                break;
            }
            let Some((fid, prefix, prefetched)) = queue.pop_front() else {
                break;
            };
            let client_c = client.clone();
            crawl_in_flight.push(async move {
                let res = match prefetched {
                    Some(entries) => Ok(entries),
                    None => client_c.list_all_folder_items(&fid).await,
                };
                (fid, prefix, res)
            });
        }

        if crawl_in_flight.is_empty() {
            break;
        }
        let next_crawl = if let Some(sig) = opts.cancel.as_ref() {
            tokio::select! {
                biased;
                _ = sig.cancelled() => return Err(TransferError::Io(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "restore cancelled",
                ))),
                item = crawl_in_flight.next() => item,
            }
        } else {
            crawl_in_flight.next().await
        };
        let Some((fid, prefix, res)) = next_crawl else {
            break;
        };
        let raw_entries = match res {
            Ok(list) => list,
            Err(BoxApiError::NotFound(_)) if prefix != root_crawl_prefix => {
                // A child Box subfolder disappeared mid-restore; record it and keep restoring siblings.
                report.folders_skipped_vanished += 1;
                continue;
            }
            Err(err) => return Err(TransferError::Api(err)),
        };

        let (decoded_children, decode_warnings) = decoder
            .decode_folder_children(client, &fid, raw_entries, opts.cancel.as_ref())
            .await?;
        report.warnings.extend(decode_warnings);

        for child in decoded_children {
            if let Some(w) = child.fallback_warning.as_ref() {
                report.warnings.push(w.clone());
            }
            if crate::safe_namemap::is_traversal_unsafe_name(&child.logical_name) {
                report.files_skipped_unsafe_path += 1;
                continue;
            }
            if child.box_entry.item_type == "folder"
                && is_split_backup_folder_name(&child.box_entry.name)
            {
                match inspect_candidate_split_folder(client, &child.box_entry, opts.cancel.as_ref())
                    .await?
                {
                    CandidateSplitFolderOutcome::ValidSplit {
                        manifest,
                        part_box_ids,
                    } => {
                        let fallback_stem = split_folder_fallback_stem(&child);
                        let resolved = if child.fallback_warning.is_some()
                            && child.logical_name == child.box_entry.name
                        {
                            resolve_safe_restore_filename(fallback_stem, fallback_stem)
                        } else if child.logical_name != child.box_entry.name
                            && child.logical_name != manifest.original_name
                        {
                            report.warnings.push(format!(
                                "split backup '{}' MANIFEST.json original_name disagrees with .openboxsync-namemap.json; restoring under safe Box name '{fallback_stem}'",
                                child.box_entry.name
                            ));
                            resolve_safe_restore_filename(fallback_stem, fallback_stem)
                        } else {
                            resolve_safe_restore_filename(&manifest.original_name, fallback_stem)
                        };
                        match resolved {
                            Ok((safe_name, warn_opt)) => {
                                if let Some(w) = warn_opt {
                                    report.warnings.push(w);
                                }
                                let rel_path = join_rel_path(&prefix, &safe_name);
                                files.push(RestoreFileSpec {
                                    box_id: child.box_entry.id.clone(),
                                    rel_path,
                                    size: manifest.total_size,
                                    source: RestoreFileSource::SplitBackup {
                                        split_folder_id: child.box_entry.id,
                                        manifest,
                                        part_box_ids,
                                    },
                                });
                            }
                            Err(err_msg) => {
                                report.files_skipped_unsafe_path += 1;
                                report.warnings.push(err_msg);
                            }
                        }
                        continue;
                    }
                    CandidateSplitFolderOutcome::IncompleteSplit { warning } => {
                        report.split_backups_skipped_incomplete += 1;
                        report.warnings.push(warning);
                        continue;
                    }
                    CandidateSplitFolderOutcome::Vanished => {
                        report.folders_skipped_vanished += 1;
                        continue;
                    }
                    CandidateSplitFolderOutcome::NormalFolder { entries } => {
                        match resolve_safe_restore_filename(
                            &child.logical_name,
                            &child.box_entry.name,
                        ) {
                            Ok((safe_name, warn_opt)) => {
                                if let Some(w) = warn_opt {
                                    report.warnings.push(w);
                                }
                                let rel_path = join_rel_path(&prefix, &safe_name);
                                let fkey = restore_target_key(&rel_path);
                                if !seen_folder_keys.insert(fkey) {
                                    report.files_skipped_unsafe_path += 1;
                                    report.warnings.push(format!(
                                        "skipping duplicate restore folder target '{}' (box folder {}) to avoid merging folders",
                                        rel_path, child.box_entry.id
                                    ));
                                } else {
                                    folders.push(rel_path.clone());
                                    queue.push_back((child.box_entry.id, rel_path, Some(entries)));
                                }
                            }
                            Err(_) => {
                                report.files_skipped_unsafe_path += 1;
                            }
                        }
                        continue;
                    }
                }
            }

            let safe_name =
                match resolve_safe_restore_filename(&child.logical_name, &child.box_entry.name) {
                    Ok((name, warn_opt)) => {
                        if let Some(w) = warn_opt {
                            report.warnings.push(w);
                        }
                        name
                    }
                    Err(_) => {
                        report.files_skipped_unsafe_path += 1;
                        continue;
                    }
                };
            let rel_path = join_rel_path(&prefix, &safe_name);
            let entry = child.box_entry;
            match entry.item_type.as_str() {
                "folder" => {
                    let fkey = restore_target_key(&rel_path);
                    if !seen_folder_keys.insert(fkey) {
                        report.files_skipped_unsafe_path += 1;
                        report.warnings.push(format!(
                            "skipping duplicate restore folder target '{}' (box folder {}) to avoid merging folders",
                            rel_path, entry.id
                        ));
                    } else {
                        folders.push(rel_path.clone());
                        queue.push_back((entry.id, rel_path, None));
                    }
                }
                "file" => {
                    files.push(build_restore_file_spec(
                        entry,
                        rel_path,
                        child.content_wrapper,
                    ));
                }
                _ => {}
            }
        }
    }

    folders.sort();
    folders.dedup();
    // Sort deterministically with DirectFile before SplitBackup on identical `rel_path` so a
    // colliding split manifest cannot displace a sibling normal file or race on the same `.boxpart`.
    files.sort_by(|a, b| {
        let a_is_split = matches!(a.source, RestoreFileSource::SplitBackup { .. });
        let b_is_split = matches!(b.source, RestoreFileSource::SplitBackup { .. });
        a.rel_path
            .cmp(&b.rel_path)
            .then_with(|| a_is_split.cmp(&b_is_split))
            .then_with(|| a.box_id.cmp(&b.box_id))
    });
    let mut deduped_files: Vec<RestoreFileSpec> = Vec::with_capacity(files.len());
    let mut seen_rel_paths: std::collections::HashSet<String> =
        std::collections::HashSet::with_capacity(files.len());
    for spec in files {
        let key = restore_target_key(&spec.rel_path);
        if seen_folder_keys.contains(&key) || !seen_rel_paths.insert(key) {
            report.files_skipped_unsafe_path += 1;
            report.warnings.push(format!(
                "skipping duplicate restore target '{}' (box item {}) to avoid colliding writes",
                spec.rel_path, spec.box_id
            ));
            continue;
        }
        deduped_files.push(spec);
    }
    let files = deduped_files;
    report.folders_discovered = folders.len();
    report.files_discovered = files.len();

    // 2. Ensure target directory tree (strictly skipped in dry-run and verify-only modes).
    if !opts.dry_run && !opts.verify_only {
        tokio::fs::create_dir_all(to_os_fs_path(&opts.target_dir)).await?;
        for rel_dir in &folders {
            check_restore_cancelled(opts.cancel.as_ref())?;
            if has_symlink_component(&opts.target_dir, rel_dir).await {
                report.files_skipped_unsafe_path += 1;
                continue;
            }
            let dir_path = rel_path_to_target(&opts.target_dir, rel_dir);
            let os_dir = to_os_fs_path(&dir_path);
            if tokio::fs::symlink_metadata(&os_dir).await.is_err() {
                tokio::fs::create_dir_all(&os_dir).await?;
                report.folders_created += 1;
            }
        }
    }

    // 3. Ephemeral in-memory StateStore solely to satisfy `download_file_resumable`'s session FK
    //    without writing a single byte to the daemon's real SQLite database.
    let ephemeral_store = Arc::new(StateStore::open_in_memory()?);
    let ephemeral_root = ephemeral_store.insert_sync_root(&NewSyncRoot {
        box_folder_id: opts.box_folder_id.clone(),
        name: "restore".to_string(),
        sync_mode: SyncMode::BackupUploadOnly,
        local_path: opts.target_dir.to_string_lossy().into_owned(),
        local_override_path: None,
        root_marker_uuid: "ephemeral-restore".to_string(),
        expected_mount_point: None,
        expected_device_id: None,
        enabled: true,
    })?;
    let ephemeral_root_id = ephemeral_root.id;

    // 4. Inspect existing files for verified resume / audit and download missing/overwritten files concurrently.
    enum FileRestoreResult {
        SkippedVerified,
        SkippedDifferent,
        VerifyMissing(String, u64),
        VerifyMismatched(String),
        PlannedDryRun(u64),
        Downloaded {
            bytes: u64,
            is_split: bool,
            is_wrapped: bool,
        },
        Cancelled,
        Failed(RestoreFailure),
    }

    let concurrency = opts.concurrency.clamp(1, MAX_RESTORE_CONCURRENCY);
    let mut file_iter = files.into_iter();
    let mut dl_in_flight = FuturesUnordered::new();

    while !dl_in_flight.is_empty() || file_iter.len() > 0 {
        check_restore_cancelled(opts.cancel.as_ref())?;
        while dl_in_flight.len() < concurrency {
            if opts.cancel.as_ref().is_some_and(CancelSignal::is_cancelled) {
                break;
            }
            let Some(spec) = file_iter.next() else {
                break;
            };
            let client_c = client.clone();
            let store_c = Arc::clone(&ephemeral_store);
            let target_dir_c = opts.target_dir.clone();
            let dry_run = opts.dry_run;
            let verify_only = opts.verify_only;
            let conflict_policy = opts.conflict_policy;
            let cancel_c = opts.cancel.clone();

            dl_in_flight.push(async move {
                if has_symlink_component(&target_dir_c, &spec.rel_path).await {
                    if verify_only {
                        return FileRestoreResult::VerifyMismatched(spec.rel_path);
                    }
                    return FileRestoreResult::Failed(RestoreFailure {
                        rel_path: spec.rel_path,
                        box_id: spec.box_id,
                        error: "refused to traverse or overwrite symbolic link at target path"
                            .to_string(),
                    });
                }

                let target_path = rel_path_to_target(&target_dir_c, &spec.rel_path);
                let mut existing_differs = false;
                let mut existing_non_regular = false;

                if let Ok(meta) = tokio::fs::symlink_metadata(to_os_fs_path(&target_path)).await {
                    if meta.file_type().is_file() {
                        if meta.len() == spec.size {
                            let hash_ok = match &spec.source {
                                RestoreFileSource::DirectFile { sha1, .. } => match sha1.as_deref()
                                {
                                    Some(expected_sha1) => {
                                        compute_file_sha1(&target_path, DEFAULT_HASH_BUFFER_BYTES)
                                            .await
                                            .map(|(hex_sha1, _, _)| {
                                                hex_sha1.eq_ignore_ascii_case(expected_sha1)
                                            })
                                            .unwrap_or(false)
                                    }
                                    None => true,
                                },
                                RestoreFileSource::WrappedGzipFile {
                                    original_size,
                                    original_sha256,
                                    original_sha1,
                                    ..
                                } => {
                                    if let Some(exp_sz) = original_size {
                                        if meta.len() != *exp_sz {
                                            false
                                        } else if let Some(exp_s256) = original_sha256.as_deref() {
                                            compute_file_sha256_streaming(
                                                &target_path,
                                                DEFAULT_HASH_BUFFER_BYTES,
                                            )
                                            .await
                                            .map(|(hex_sha256, sz)| {
                                                sz == *exp_sz
                                                    && hex_sha256.eq_ignore_ascii_case(exp_s256)
                                            })
                                            .unwrap_or(false)
                                        } else if let Some(exp_s1) = original_sha1.as_deref() {
                                            compute_file_sha1(
                                                &target_path,
                                                DEFAULT_HASH_BUFFER_BYTES,
                                            )
                                            .await
                                            .map(|(hex_sha1, _, _)| {
                                                hex_sha1.eq_ignore_ascii_case(exp_s1)
                                            })
                                            .unwrap_or(false)
                                        } else {
                                            true
                                        }
                                    } else {
                                        false
                                    }
                                }
                                RestoreFileSource::SplitBackup { manifest, .. } => {
                                    compute_file_sha256_streaming(
                                        &target_path,
                                        DEFAULT_HASH_BUFFER_BYTES,
                                    )
                                    .await
                                    .map(|(hex_sha256, sz)| {
                                        sz == manifest.total_size
                                            && hex_sha256
                                                .eq_ignore_ascii_case(&manifest.whole_file_sha256)
                                    })
                                    .unwrap_or(false)
                                }
                            };
                            if hash_ok {
                                return FileRestoreResult::SkippedVerified;
                            }
                        }
                        existing_differs = true;
                    } else {
                        existing_differs = true;
                        existing_non_regular = true;
                    }
                }

                if verify_only {
                    return if existing_differs {
                        FileRestoreResult::VerifyMismatched(spec.rel_path)
                    } else {
                        FileRestoreResult::VerifyMissing(spec.rel_path, spec.size)
                    };
                }

                if existing_differs && conflict_policy == RestoreConflictPolicy::SkipExisting {
                    return FileRestoreResult::SkippedDifferent;
                }

                if existing_non_regular {
                    return FileRestoreResult::Failed(RestoreFailure {
                        rel_path: spec.rel_path,
                        box_id: spec.box_id,
                        error: "target path exists as a directory or non-regular file".to_string(),
                    });
                }

                if dry_run {
                    return FileRestoreResult::PlannedDryRun(spec.size);
                }

                match spec.source {
                    RestoreFileSource::DirectFile {
                        sha1,
                        etag,
                        content_modified_at,
                    } => {
                        let req = DownloadRequest {
                            sync_root_id: ephemeral_root_id,
                            box_file_id: &spec.box_id,
                            rel_path: &spec.rel_path,
                            target_path: &target_path,
                            expected_etag: etag.as_deref(),
                            expected_sha1: sha1.as_deref(),
                            expected_size: Some(spec.size),
                            content_modified_at: content_modified_at.as_deref(),
                            replace: ReplacePolicy::AnyFile,
                        };
                        match download_file_resumable(&client_c, &store_c, &req).await {
                            Ok(dl) => FileRestoreResult::Downloaded {
                                bytes: dl.size,
                                is_split: false,
                                is_wrapped: false,
                            },
                            Err(err) => FileRestoreResult::Failed(RestoreFailure {
                                rel_path: spec.rel_path,
                                box_id: spec.box_id,
                                error: err.to_string(),
                            }),
                        }
                    }
                    RestoreFileSource::WrappedGzipFile {
                        compressed_size,
                        compressed_sha1,
                        etag,
                        content_modified_at,
                        original_size,
                        original_sha256,
                        original_sha1,
                    } => match restore_wrapped_gzip_file(
                        &client_c,
                        &store_c,
                        WrappedGzipRestoreParams {
                            ephemeral_root_id,
                            box_file_id: &spec.box_id,
                            rel_path: &spec.rel_path,
                            target_path: &target_path,
                            compressed_size,
                            compressed_sha1: compressed_sha1.as_deref(),
                            etag: etag.as_deref(),
                            content_modified_at: content_modified_at.as_deref(),
                            original_size,
                            original_sha256: original_sha256.as_deref(),
                            original_sha1: original_sha1.as_deref(),
                            cancel: cancel_c.clone(),
                        },
                    )
                    .await
                    {
                        Ok(restored_bytes) => FileRestoreResult::Downloaded {
                            bytes: restored_bytes,
                            is_split: false,
                            is_wrapped: true,
                        },
                        Err(TransferError::Io(ref e)) if e.kind() == io::ErrorKind::Interrupted => {
                            FileRestoreResult::Cancelled
                        }
                        Err(err) => FileRestoreResult::Failed(RestoreFailure {
                            rel_path: spec.rel_path,
                            box_id: spec.box_id,
                            error: err.to_string(),
                        }),
                    },
                    RestoreFileSource::SplitBackup {
                        split_folder_id,
                        manifest,
                        part_box_ids,
                    } => match restore_split_backup_from_box_manifest(
                        &client_c,
                        &split_folder_id,
                        &manifest,
                        &part_box_ids,
                        &target_path,
                        cancel_c.as_ref(),
                    )
                    .await
                    {
                        Ok(restored_bytes) => FileRestoreResult::Downloaded {
                            bytes: restored_bytes,
                            is_split: true,
                            is_wrapped: false,
                        },
                        Err(SplitBackupError::Cancelled) => FileRestoreResult::Cancelled,
                        Err(err) => FileRestoreResult::Failed(RestoreFailure {
                            rel_path: spec.rel_path,
                            box_id: spec.box_id,
                            error: err.to_string(),
                        }),
                    },
                }
            });
        }

        if dl_in_flight.is_empty() {
            break;
        }
        let next_dl = if let Some(sig) = opts.cancel.as_ref() {
            tokio::select! {
                biased;
                _ = sig.cancelled() => return Err(TransferError::Io(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "restore cancelled",
                ))),
                item = dl_in_flight.next() => item,
            }
        } else {
            dl_in_flight.next().await
        };
        let Some(outcome) = next_dl else {
            break;
        };
        match outcome {
            FileRestoreResult::SkippedVerified => {
                report.files_skipped_verified += 1;
            }
            FileRestoreResult::SkippedDifferent => {
                report.files_skipped_different += 1;
            }
            FileRestoreResult::VerifyMissing(rel, sz) => {
                report.files_missing += 1;
                report.bytes_planned = report.bytes_planned.saturating_add(sz);
                if report.missing_paths.len() < MAX_REPORTED_DIFF_PATHS {
                    report.missing_paths.push(rel);
                }
            }
            FileRestoreResult::VerifyMismatched(rel) => {
                report.files_mismatched += 1;
                if report.mismatched_paths.len() < MAX_REPORTED_DIFF_PATHS {
                    report.mismatched_paths.push(rel);
                }
            }
            FileRestoreResult::PlannedDryRun(sz) => {
                report.files_to_download += 1;
                report.bytes_planned = report.bytes_planned.saturating_add(sz);
            }
            FileRestoreResult::Downloaded {
                bytes,
                is_split,
                is_wrapped,
            } => {
                report.files_to_download += 1;
                report.files_downloaded += 1;
                if is_split {
                    report.split_backups_restored += 1;
                }
                if is_wrapped {
                    report.wrapped_files_restored += 1;
                }
                report.bytes_planned = report.bytes_planned.saturating_add(bytes);
                report.bytes_downloaded = report.bytes_downloaded.saturating_add(bytes);
            }
            FileRestoreResult::Cancelled => {
                return Err(TransferError::Io(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "restore cancelled",
                )));
            }
            FileRestoreResult::Failed(failure) => {
                report.files_to_download += 1;
                report.files_failed += 1;
                report.failures.push(failure);
            }
        }
    }

    report.missing_paths.sort();
    report.mismatched_paths.sort();
    report.failures.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(report)
}

#[cfg(test)]
mod tests;
