use crate::box_api::{BandwidthLimiter, BoxApiClient, BoxApiError};
use crate::db::{
    format_utc, ActivityLevel, NewActivityEntry, StateStore, TransferDirection, TransferSession,
    UnconfirmedTransfer,
};
use crate::platform::{file_identity_for_path, rename_with_lock_retry, sync_dir, to_os_fs_path};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use futures_util::StreamExt;
use reqwest::StatusCode;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;

use super::pool::format_human_bytes;
use super::small::compute_file_sha1;
use super::{
    keep_under_second_name, DownloadOutcome, DownloadRequest, FastSha1, KeptSecondNameKind,
    ReplacePolicy, SyncedVersions, TransferError, ACTIVITY_CATEGORY_FILE_DOWNLOADED,
    DEFAULT_CHUNKED_THRESHOLD_BYTES, DEFAULT_HASH_BUFFER_BYTES,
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
/// verifies SHA-1 and size, and atomically `rename()`s into `target_path`. What stands there is
/// checked against `req.replace` before the download starts and again right before the rename.
pub async fn download_file_resumable(
    client: &BoxApiClient,
    store: &StateStore,
    req: &DownloadRequest<'_>,
) -> Result<DownloadOutcome, TransferError> {
    let (outcome, _) =
        download_file_resumable_with_activity_mode(client, store, None, req, true).await?;
    Ok(outcome)
}

/// Variant of [`download_file_resumable`] that runs SQLite state checks/commits off Tokio workers
/// when `store_arc` is provided and returns [`NewActivityEntry`] for batched `TrackedItem` +
/// `activity_log` commits when `log_activity_inline` is `false`.
pub(crate) async fn download_file_resumable_with_activity_mode(
    client: &BoxApiClient,
    store: &StateStore,
    store_arc: Option<&Arc<StateStore>>,
    req: &DownloadRequest<'_>,
    log_activity_inline: bool,
) -> Result<(DownloadOutcome, NewActivityEntry), TransferError> {
    let target_os_path = to_os_fs_path(req.target_path);
    if let Some(parent) = target_os_path.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent).await?;
        }
    }

    let replace = req.replace.clone();
    let expected_size = req.expected_size;
    let expected_sha1_owned = req.expected_sha1.map(str::to_string);
    let sync_root_id = req.sync_root_id;
    let rel_path_owned = req.rel_path.to_string();
    let box_file_id_owned = req.box_file_id.to_string();

    // Load `SyncedVersions` and perform the pre-download target inspection in ONE blocking task
    // off Tokio's async workers (skipping SQLite completely for `ReplacePolicy::AnyFile`).
    let (replaceable, initial_stamp) = if let Some(st_arc) = store_arc {
        let st = Arc::clone(st_arc);
        let target_check = target_os_path.clone();
        let rel_check = rel_path_owned.clone();
        let box_id_check = box_file_id_owned.clone();
        let policy_check = replace.clone();
        let sha1_check = expected_sha1_owned.clone();
        tokio::task::spawn_blocking(move || -> Result<_, TransferError> {
            let mut rv = if matches!(policy_check, ReplacePolicy::AnyFile) {
                SyncedVersions::default()
            } else {
                SyncedVersions::load(&st, sync_root_id, &rel_check, &box_id_check)?
            };
            if let (Some(size), Some(sha1)) = (expected_size, sha1_check.as_deref()) {
                rv.add_content(size, sha1);
            }
            let stamp = rv.must_keep_edit_with_stamp(&target_check, &rel_check, &policy_check)?;
            Ok((Arc::new(rv), stamp))
        })
        .await
        .map_err(|e| TransferError::Io(io::Error::other(e.to_string())))??
    } else {
        let mut rv = if matches!(replace, ReplacePolicy::AnyFile) {
            SyncedVersions::default()
        } else {
            SyncedVersions::load(store, sync_root_id, req.rel_path, req.box_file_id)?
        };
        if let (Some(size), Some(sha1)) = (req.expected_size, req.expected_sha1) {
            rv.add_content(size, sha1);
        }
        let rv = Arc::new(rv);
        let rv_c = Arc::clone(&rv);
        let target_check = target_os_path.clone();
        let rel_check = rel_path_owned.clone();
        let policy_check = replace.clone();
        let stamp = tokio::task::spawn_blocking(move || {
            rv_c.must_keep_edit_with_stamp(&target_check, &rel_check, &policy_check)
        })
        .await
        .map_err(|e| TransferError::Io(io::Error::other(e.to_string())))??;
        (rv, stamp)
    };

    let boxpart_path = to_os_fs_path(&boxpart_path_for(req.target_path));
    let session_id = format!("dl:{}:{}", req.sync_root_id, req.box_file_id);
    // Lazily persist `transfer_sessions` upfront only for large (`>= 20 MiB`) or unknown-size
    // downloads (or on mid-stream interruption) so clean small/medium downloads do 0 session writes.
    let should_persist_session_upfront = req
        .expected_size
        .is_none_or(|sz| sz >= DEFAULT_CHUNKED_THRESHOLD_BYTES);
    let mut persisted_session = false;
    let build_dl_session = || {
        let now = Utc::now();
        let now_str = format_utc(now);
        TransferSession {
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
        }
    };
    if should_persist_session_upfront {
        let row = build_dl_session();
        if let Some(st_arc) = store_arc {
            let st = Arc::clone(st_arc);
            tokio::task::spawn_blocking(move || st.upsert_transfer_session(&row))
                .await
                .map_err(|e| TransferError::Io(io::Error::other(e.to_string())))??;
        } else {
            store.upsert_transfer_session(&row)?;
        }
        persisted_session = true;
    }

    if req.expected_sha1.is_none() {
        // Nobody could tell whether a part that was left here belongs to this version.
        let _ = tokio::fs::remove_file(&boxpart_path).await;
    }
    let mut part = match download_to_part(client, req, &boxpart_path).await {
        Ok(p) => p,
        Err(err) => {
            if !persisted_session && boxpart_path.exists() {
                let row = build_dl_session();
                if let Some(st_arc) = store_arc {
                    let st = Arc::clone(st_arc);
                    let _ =
                        tokio::task::spawn_blocking(move || st.upsert_transfer_session(&row)).await;
                } else {
                    let _ = store.upsert_transfer_session(&row);
                }
            }
            return Err(err);
        }
    };
    if part.resumed_from_bytes > 0 && part.check_against(req).is_err() {
        // It was begun with an earlier version of the file, before the program was stopped.
        let _ = tokio::fs::remove_file(&boxpart_path).await;
        part = download_to_part(client, req, &boxpart_path).await?;
    }
    if let Err(err) = part.check_against(req) {
        let _ = tokio::fs::remove_file(&boxpart_path).await;
        if persisted_session {
            if let Some(st_arc) = store_arc {
                let st = Arc::clone(st_arc);
                let sid = session_id.clone();
                let _ = tokio::task::spawn_blocking(move || st.delete_transfer_session(&sid)).await;
            } else {
                let _ = store.delete_transfer_session(&session_id);
            }
        }
        return Err(err);
    }
    let DownloadedPart {
        sha1_hex: actual_sha1_hex,
        size: actual_size,
        resumed_from_bytes,
    } = part;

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

    struct PlacedDownload {
        mtime_ns: Option<i64>,
        dev: Option<i64>,
        ino: Option<i64>,
        kept_edit: bool,
    }

    let apply_mtime_and_place = |st: &StateStore,
                                 boxpart_path: &Path,
                                 target_os_path: &Path,
                                 parsed_remote_mtime: Option<(SystemTime, String)>,
                                 mut unconfirmed: UnconfirmedTransfer,
                                 replaceable: &SyncedVersions,
                                 rel_path: &str,
                                 replace: &ReplacePolicy,
                                 initial_stamp: super::local_target::VerifiedTargetStamp,
                                 delete_session_id: Option<&str>|
     -> Result<PlacedDownload, TransferError> {
        if let Some((remote_mtime, raw_ts)) = parsed_remote_mtime {
            if let Err(err) = fs::OpenOptions::new()
                .write(true)
                .open(boxpart_path)
                .and_then(|f| f.set_modified(remote_mtime))
            {
                tracing::warn!(
                    path = %boxpart_path.display(),
                    timestamp = %raw_ts,
                    error = %err,
                    "failed to apply remote content_modified_at mtime before rename"
                );
            }
        }
        let (mtime_ns, dev, ino) = mtime_and_identity(boxpart_path)?;
        unconfirmed.local_mtime_ns = mtime_ns;
        unconfirmed.local_dev = dev;
        unconfirmed.local_ino = ino;
        st.note_unconfirmed_transfer(&unconfirmed)?;

        let kept_edit = match replaceable.recheck_must_keep_edit(
            target_os_path,
            rel_path,
            replace,
            initial_stamp,
        ) {
            Ok(k) => k,
            Err(err) => {
                let _ = st.forget_unconfirmed_transfer(&unconfirmed);
                return Err(err);
            }
        };
        let mut hard_linked_copy: Option<PathBuf> = None;
        if let (true, ReplacePolicy::KeepEditAs(copy)) = (kept_edit, replace) {
            match keep_under_second_name(target_os_path, copy) {
                Ok(kind) => {
                    if kind == KeptSecondNameKind::HardLinked {
                        hard_linked_copy = Some(to_os_fs_path(copy));
                    }
                }
                Err(err) => {
                    let _ = st.forget_unconfirmed_transfer(&unconfirmed);
                    return Err(TransferError::Io(err));
                }
            }
        }
        if let Err(err) = rename_with_lock_retry(boxpart_path, target_os_path) {
            if let Some(copy_path) = hard_linked_copy {
                let _ = fs::remove_file(&copy_path);
            }
            let _ = st.forget_unconfirmed_transfer(&unconfirmed);
            return Err(TransferError::Io(err));
        }
        if let Some(parent) = target_os_path.parent() {
            sync_dir(parent);
        }
        if let (true, ReplacePolicy::KeepEditAs(copy)) = (kept_edit, replace) {
            if let Some(copy_parent) = copy.parent() {
                if target_os_path.parent() != Some(copy_parent) {
                    sync_dir(copy_parent);
                }
            }
        }
        let (local_mtime_ns, local_dev, local_ino) = mtime_and_identity(target_os_path)?;
        if let Some(sid) = delete_session_id {
            let _ = st.delete_transfer_session(sid);
        }
        Ok(PlacedDownload {
            mtime_ns: local_mtime_ns,
            dev: local_dev,
            ino: local_ino,
            kept_edit,
        })
    };

    let unconfirmed_template = UnconfirmedTransfer {
        direction: TransferDirection::Download,
        sync_root_id: req.sync_root_id,
        rel_path: req.rel_path.to_string(),
        sha1: actual_sha1_hex.clone(),
        box_id: Some(req.box_file_id.to_string()),
        parent_box_id: None,
        etag: req.expected_etag.map(str::to_string),
        remote_modified_at: req.content_modified_at.map(str::to_string),
        size: actual_size,
        local_mtime_ns: None,
        local_dev: None,
        local_ino: None,
        noted_at: Utc::now(),
    };
    let delete_sid = persisted_session.then(|| session_id.clone());

    let PlacedDownload {
        mtime_ns: local_mtime_ns,
        dev: local_dev,
        ino: local_ino,
        kept_edit,
    } = if let Some(st_arc) = store_arc {
        let st = Arc::clone(st_arc);
        let bp = boxpart_path.clone();
        let tp = target_os_path.clone();
        let rv = Arc::clone(&replaceable);
        let rel = rel_path_owned.clone();
        let pol = replace.clone();
        tokio::task::spawn_blocking(move || {
            apply_mtime_and_place(
                &st,
                &bp,
                &tp,
                parsed_remote_mtime,
                unconfirmed_template,
                &rv,
                &rel,
                &pol,
                initial_stamp,
                delete_sid.as_deref(),
            )
        })
        .await
        .map_err(|e| TransferError::Io(io::Error::other(e.to_string())))??
    } else {
        apply_mtime_and_place(
            store,
            &boxpart_path,
            &target_os_path,
            parsed_remote_mtime,
            unconfirmed_template,
            &replaceable,
            req.rel_path,
            &replace,
            initial_stamp,
            delete_sid.as_deref(),
        )?
    };

    let activity = NewActivityEntry {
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
    };
    if log_activity_inline {
        if let Some(st_arc) = store_arc {
            let st = Arc::clone(st_arc);
            let act = activity.clone();
            let _ = tokio::task::spawn_blocking(move || st.log_activity(&act)).await;
        } else {
            let _ = store.log_activity(&activity);
        }
    }

    Ok((
        DownloadOutcome {
            size: actual_size,
            sha1_hex: actual_sha1_hex,
            resumed_from_bytes,
            local_mtime_ns,
            local_dev,
            local_ino,
            kept_edit,
        },
        activity,
    ))
}

struct DownloadedPart {
    sha1_hex: String,
    size: u64,
    resumed_from_bytes: u64,
}

impl DownloadedPart {
    fn check_against(&self, req: &DownloadRequest<'_>) -> Result<(), TransferError> {
        if let Some(expected) = req.expected_size.filter(|size| *size != self.size) {
            return Err(TransferError::SizeMismatch {
                rel_path: req.rel_path.to_string(),
                expected,
                actual: self.size,
            });
        }
        match req.expected_sha1 {
            Some(expected) if !self.sha1_hex.eq_ignore_ascii_case(expected) => {
                Err(TransferError::ChecksumMismatch {
                    rel_path: req.rel_path.to_string(),
                    expected: expected.to_string(),
                    actual: self.sha1_hex.clone(),
                })
            }
            _ => Ok(()),
        }
    }
}

/// Continues the part at `boxpart_path`, or begins it.
async fn download_to_part(
    client: &BoxApiClient,
    req: &DownloadRequest<'_>,
    boxpart_path: &Path,
) -> Result<DownloadedPart, TransferError> {
    let mut resumed_from_bytes = 0u64;
    let max_stream_attempts = client.config().max_retries.saturating_add(1).clamp(1, 6);
    let mut attempt = 0usize;
    let inline_hash = loop {
        let existing_len = match tokio::fs::symlink_metadata(boxpart_path).await {
            Ok(m) if m.is_file() => m.len(),
            Ok(_) => {
                let _ = tokio::fs::remove_file(boxpart_path).await;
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
                let _ = tokio::fs::remove_file(boxpart_path).await;
                resumed_from_bytes = 0;
                let fresh_resp = client
                    .download_file_range(req.box_file_id, None, None)
                    .await?;
                stream_response_to_file(fresh_resp, boxpart_path, false, client.bandwidth_limiter())
                    .await
            }
        } else if status == StatusCode::PARTIAL_CONTENT && existing_len > 0 {
            if resumed_from_bytes == 0 {
                resumed_from_bytes = existing_len;
            }
            stream_response_to_file(resp, boxpart_path, true, client.bandwidth_limiter()).await
        } else {
            resumed_from_bytes = 0;
            stream_response_to_file(resp, boxpart_path, false, client.bandwidth_limiter()).await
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

    let (sha1_hex, size) = match inline_hash {
        Some((sha1_hex, written)) => (sha1_hex, written),
        None => {
            let (sha1_hex, _, size) =
                compute_file_sha1(boxpart_path, DEFAULT_HASH_BUFFER_BYTES).await?;
            (sha1_hex, size)
        }
    };
    Ok(DownloadedPart {
        sha1_hex,
        size,
        resumed_from_bytes,
    })
}

fn mtime_and_identity(path: &Path) -> io::Result<(Option<i64>, Option<i64>, Option<i64>)> {
    let meta = fs::symlink_metadata(path)?;
    let (dev, ino) = file_identity_for_path(path, Some(&meta))
        .map(|id| (id.dev, id.ino))
        .unzip();
    Ok((metadata_mtime_ns(&meta), dev, ino))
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
