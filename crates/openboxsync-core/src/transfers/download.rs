use crate::box_api::{BandwidthLimiter, BoxApiClient, BoxApiError};
use crate::db::{
    format_utc, ActivityLevel, NewActivityEntry, StateStore, TransferDirection, TransferSession,
};
use crate::platform::{file_identity_for_path, rename_with_lock_retry, to_os_fs_path};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use futures_util::StreamExt;
use reqwest::StatusCode;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;

use super::pool::format_human_bytes;
use super::small::compute_file_sha1;
use super::{
    DownloadOutcome, DownloadRequest, FastSha1, TransferError, ACTIVITY_CATEGORY_FILE_DOWNLOADED,
    DEFAULT_HASH_BUFFER_BYTES,
};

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
