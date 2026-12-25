use crate::box_api::{BoxApiClient, BoxApiError};
use crate::db::{ActivityLevel, NewActivityEntry, StateStore};
use crate::platform::to_os_fs_path;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bytes::Bytes;
use ring::digest::{self as ring_digest, Context as RingDigestContext};
use std::io::{self, Read as StdRead, SeekFrom};
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use super::before_commit::{secure_upload_before_commit, UploadAboutToCommit};
use super::chunked::{upload_target_chunked_delta, ChunkedDeltaRequest};
use super::pool::{
    fast_medium_memory_permits_for_bytes, format_human_bytes,
    global_fast_medium_upload_mem_semaphore, recycle_chunk_bytes_to_pool,
    take_chunk_buffer_from_pool, FAST_MEDIUM_UPLOAD_GUARD_MIN_BYTES, MIN_POOLED_CHUNK_BUFFER_BYTES,
};
use super::{
    advise_std_file_dontneed, advise_std_file_sequential, advise_tokio_file_dontneed,
    advise_tokio_file_sequential, check_open_file_unchanged, check_std_file_unchanged,
    open_regular_std_file_nofollow, snapshot_open_file, ChunkedUploadTarget, DurabilityMode,
    FastSha1, FastSha512, FileHashManifest, PartHash, SourceFileSnapshot, StdFileDontNeedGuard,
    TransferConfig, TransferError, UploadOutcome, UploadRequest, ACTIVITY_CATEGORY_FILE_UPLOADED,
};

enum PreparedUploadSource {
    Small {
        pre_snap: SourceFileSnapshot,
        bytes: Bytes,
        file_sha1_hex: String,
    },
    /// Medium (`1 MiB .. chunked_threshold_bytes`) single-shot file opened `O_NOFOLLOW` with zero
    /// bytes allocated yet so async caller acquires a fast-lane memory-budget permit first.
    MediumPending {
        file: std::fs::File,
        pre_snap: SourceFileSnapshot,
    },
    Large {
        file: std::fs::File,
        pre_snap: SourceFileSnapshot,
    },
}

/// Parameters for single-pass streaming part hashing over an open local file range.
pub(super) struct HashOpenFilePartsOptions<'a> {
    pub(super) rel_path: &'a str,
    pub(super) expected: SourceFileSnapshot,
    pub(super) range_offset: u64,
    pub(super) range_len: u64,
    pub(super) part_size: u64,
    pub(super) buf_size: usize,
    pub(super) compute_sha512: bool,
    pub(super) compute_sha256: bool,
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
    if total_size >= FAST_MEDIUM_UPLOAD_GUARD_MIN_BYTES {
        return Ok(PreparedUploadSource::MediumPending { file, pre_snap });
    }

    let (bytes, file_sha1_hex) = read_and_hash_open_small_file(file, pre_snap, rel_path)?;
    Ok(PreparedUploadSource::Small {
        pre_snap,
        bytes,
        file_sha1_hex,
    })
}

fn read_and_hash_open_small_file(
    file: std::fs::File,
    pre_snap: SourceFileSnapshot,
    rel_path: &str,
) -> Result<(Bytes, String), TransferError> {
    let total_size = pre_snap.size;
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
    Ok((Bytes::from(raw), file_sha1_hex))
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
    let rel_display = path.to_string_lossy();
    let (manifest, _) = hash_open_file_parts_streaming_with_options(
        &mut file,
        &HashOpenFilePartsOptions {
            rel_path: &rel_display,
            expected: snap,
            range_offset: 0,
            range_len: snap.size,
            part_size,
            buf_size,
            compute_sha512,
            compute_sha256: false,
        },
    )
    .await?;
    Ok(manifest)
}

pub(super) async fn hash_open_file_parts_streaming_with_options(
    file: &mut tokio::fs::File,
    opts: &HashOpenFilePartsOptions<'_>,
) -> Result<(FileHashManifest, Option<String>), TransferError> {
    if opts.part_size == 0 {
        return Err(TransferError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "part_size must be > 0",
        )));
    }

    let is_full_file = opts.range_offset == 0 && opts.range_len == opts.expected.size;
    file.seek(SeekFrom::Start(opts.range_offset)).await?;
    check_open_file_unchanged(file, opts.rel_path, opts.expected).await?;
    advise_tokio_file_sequential(file);
    let total_size = opts.range_len;
    let chunk_buf_len = opts.buf_size.max(4096);
    let mut buf = vec![0u8; chunk_buf_len];

    let mut file_sha1 = FastSha1::new();
    let mut range_sha256 = opts
        .compute_sha256
        .then(|| RingDigestContext::new(&ring_digest::SHA256));
    let mut parts = Vec::new();
    let mut offset = 0u64;

    while offset < total_size {
        let this_part_len = (total_size - offset).min(opts.part_size);
        let mut part_sha1 = FastSha1::new();
        let mut part_sha512 = opts.compute_sha512.then(FastSha512::new);
        let mut remaining = this_part_len;

        while remaining > 0 {
            let to_read = (remaining as usize).min(buf.len());
            let n = match file.read(&mut buf[..to_read]).await {
                Ok(n) => n,
                Err(err) => {
                    advise_tokio_file_dontneed(
                        file,
                        if is_full_file { 0 } else { opts.range_offset },
                        if is_full_file { 0 } else { opts.range_len },
                    );
                    return Err(TransferError::Io(err));
                }
            };
            if n == 0 {
                advise_tokio_file_dontneed(
                    file,
                    if is_full_file { 0 } else { opts.range_offset },
                    if is_full_file { 0 } else { opts.range_len },
                );
                return Err(TransferError::LocalFileChangedDuringTransfer {
                    rel_path: opts.rel_path.to_string(),
                    detail: format!(
                        "file truncated while hashing at offset {} (expected {} bytes)",
                        opts.range_offset + offset + (this_part_len - remaining),
                        opts.expected.size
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
        advise_tokio_file_dontneed(file, opts.range_offset + offset, this_part_len);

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
        if is_full_file { 0 } else { opts.range_offset },
        if is_full_file { 0 } else { opts.range_len },
    );
    check_open_file_unchanged(file, opts.rel_path, opts.expected).await?;

    let f_sha1 = file_sha1.finalize();
    let sha256_hex = range_sha256.map(|h| hex::encode(h.finish().as_ref()));
    Ok((
        FileHashManifest {
            total_size,
            part_size: opts.part_size,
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
    let (outcome, _) = upload_file_smart_with_activity_mode(
        client,
        store,
        None,
        req,
        config,
        true,
        DurabilityMode::Full,
    )
    .await?;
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
    durability: DurabilityMode,
) -> Result<(UploadOutcome, NewActivityEntry), TransferError> {
    upload_file_smart_with_box_name_and_activity_mode(
        client,
        store,
        store_arc,
        req,
        None,
        config,
        log_activity_inline,
        durability,
    )
    .await
}

/// Variant of [`upload_file_smart_with_activity_mode`] accepting an optional Box-safe filename
/// override (used by opt-in `BackupUploadOnly` safe filename mapping so Box receives the safe
/// mapped name while `req.rel_path` stays the exact local Linux path in SQLite and activity logs).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn upload_file_smart_with_box_name_and_activity_mode(
    client: &BoxApiClient,
    store: &StateStore,
    store_arc: Option<&Arc<StateStore>>,
    req: &UploadRequest<'_>,
    box_file_name_override: Option<&str>,
    config: &TransferConfig,
    log_activity_inline: bool,
    durability: DurabilityMode,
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
            return finish_small_or_medium_upload(
                client,
                store,
                store_arc,
                req,
                file_name,
                log_activity_inline,
                durability,
                pre_snap,
                bytes,
                file_sha1_hex,
            )
            .await;
        }
        PreparedUploadSource::MediumPending { file, pre_snap } => {
            let permits = fast_medium_memory_permits_for_bytes(pre_snap.size);
            let _medium_mem_permit = global_fast_medium_upload_mem_semaphore()
                .acquire_many_owned(permits)
                .await
                .map_err(|_| TransferError::Api(BoxApiError::Cancelled))?;
            let rel_for_read = req.rel_path.to_string();
            let (bytes, file_sha1_hex) = tokio::task::spawn_blocking(move || {
                read_and_hash_open_small_file(file, pre_snap, &rel_for_read)
            })
            .await
            .map_err(|e| TransferError::Io(io::Error::other(e.to_string())))??;
            return finish_small_or_medium_upload(
                client,
                store,
                store_arc,
                req,
                file_name,
                log_activity_inline,
                durability,
                pre_snap,
                bytes,
                file_sha1_hex,
            )
            .await;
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
        durability,
    };
    let chunked = upload_target_chunked_delta(ChunkedDeltaRequest {
        client,
        store,
        store_arc,
        target: &target,
        file,
        pre_snap,
        config,
        initial_whole_sha256_ctx: None,
        initial_whole_sha1_ctx: None,
    })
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

#[allow(clippy::too_many_arguments)]
async fn finish_small_or_medium_upload(
    client: &BoxApiClient,
    store: &StateStore,
    store_arc: Option<&Arc<StateStore>>,
    req: &UploadRequest<'_>,
    file_name: &str,
    log_activity_inline: bool,
    durability: DurabilityMode,
    pre_snap: SourceFileSnapshot,
    bytes: Bytes,
    file_sha1_hex: String,
) -> Result<(UploadOutcome, NewActivityEntry), TransferError> {
    let actual_size = bytes.len() as u64;
    let recycle_handle = (bytes.len() >= MIN_POOLED_CHUNK_BUFFER_BYTES).then(|| bytes.clone());
    secure_upload_before_commit(
        store,
        store_arc,
        UploadAboutToCommit {
            sync_root_id: req.sync_root_id,
            rel_path: req.rel_path,
            parent_folder_id: req.parent_folder_id,
            existing_file_id: req.existing_file_id,
            local_path: req.local_path,
            source: pre_snap,
            sha1_hex: &file_sha1_hex,
            durability,
        },
    )
    .await?;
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
    Ok((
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
    ))
}
