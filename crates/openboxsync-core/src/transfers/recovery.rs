use crate::box_api::{BoxApiClient, BoxApiError, BoxEntry, UploadSessionEndpoints, UploadedPart};
use crate::platform::to_os_fs_path;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bytes::Bytes;
use chrono::Utc;
use std::collections::BTreeMap;
use std::io::{self, Read as StdRead, Seek as StdSeek, SeekFrom};
use std::path::Path;
use std::time::Duration;

use super::chunked::{
    abort_and_cleanup_session, delete_transfer_session_maybe_async,
    persist_upload_session_maybe_async, ChunkedSessionContext, InFlightPartMeta,
    PartConflictRecoveryOutcome, MAX_UPLOAD_PART_CONFLICT_RECOVERIES,
};
use super::pool::{
    chunk_memory_permits_for_bytes, global_chunk_upload_mem_semaphore, recycle_chunk_bytes_to_pool,
    take_chunk_buffer_from_pool,
};
use super::{
    advise_std_file_dontneed, check_local_path_unchanged_before_commit,
    open_regular_std_file_nofollow, ChunkedUploadTarget, FastSha1, PartHash, StdFileDontNeedGuard,
    TransferError,
};

pub(super) async fn handle_commit_upload_error(
    session: &ChunkedSessionContext<'_>,
    expected_sha1_hex: &str,
    part_map: &BTreeMap<u64, UploadedPart>,
    persisted_in_db: bool,
    api_err: BoxApiError,
) -> Result<BoxEntry, TransferError> {
    match api_err {
        err if matches!(
            err,
            BoxApiError::PreconditionFailed { .. } | BoxApiError::Conflict { .. }
        ) =>
        {
            if let Some(reconciled) = reconcile_committed_session_entry(
                session.client,
                session.target,
                session.total_size,
                expected_sha1_hex,
            )
            .await
            {
                Ok(reconciled)
            } else if err.is_non_retried_transfer_rejection() {
                abort_and_cleanup_session(
                    session.client,
                    session.store,
                    session.store_arc,
                    &session.endpoints.abort,
                    session.session_id,
                    persisted_in_db,
                )
                .await;
                Err(TransferError::Api(err))
            } else {
                if !part_map.is_empty() {
                    let _ = persist_upload_session_maybe_async(session, part_map, Utc::now()).await;
                }
                Err(TransferError::Api(err))
            }
        }
        err if err.is_non_retried_transfer_rejection() => {
            abort_and_cleanup_session(
                session.client,
                session.store,
                session.store_arc,
                &session.endpoints.abort,
                session.session_id,
                persisted_in_db,
            )
            .await;
            Err(TransferError::Api(err))
        }
        BoxApiError::NotFound(msg) => {
            if let Some(reconciled) = reconcile_committed_session_entry(
                session.client,
                session.target,
                session.total_size,
                expected_sha1_hex,
            )
            .await
            {
                Ok(reconciled)
            } else {
                delete_transfer_session_maybe_async(
                    session.store,
                    session.store_arc,
                    session.session_id,
                    persisted_in_db,
                )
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
            if let Some(reconciled) = reconcile_committed_session_entry(
                session.client,
                session.target,
                session.total_size,
                expected_sha1_hex,
            )
            .await
            {
                Ok(reconciled)
            } else {
                if !part_map.is_empty() {
                    let _ = persist_upload_session_maybe_async(session, part_map, Utc::now()).await;
                }
                Err(TransferError::Api(err))
            }
        }
        err => {
            if !part_map.is_empty() {
                let _ = persist_upload_session_maybe_async(session, part_map, Utc::now()).await;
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

pub(super) fn is_commit_parts_mismatch_error(err: &BoxApiError) -> bool {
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

pub(super) fn uploaded_part_matches_expected(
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

pub(super) fn effective_list_parts_url(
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

pub(super) async fn recover_upload_part_conflict(
    session: &ChunkedSessionContext<'_>,
    conflict_meta: &InFlightPartMeta,
    conflict_err: BoxApiError,
    part_conflict_recoveries: &mut u32,
    expected_parts: &[PartHash],
    part_map: &mut BTreeMap<u64, UploadedPart>,
) -> Result<PartConflictRecoveryOutcome, TransferError> {
    let target = session.target;
    let local_os_path = to_os_fs_path(target.local_path);
    // 1. Verify local source file did not mutate before attempting any recovery.
    check_local_path_unchanged_before_commit(
        &local_os_path,
        target.session_rel_path,
        session.pre_snap,
    )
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
        session_id = session.session_id,
        offset = conflict_meta.offset,
        part_len = conflict_meta.size,
        attempt = recovery_attempt,
        max_attempts = MAX_UPLOAD_PART_CONFLICT_RECOVERIES,
        error = %conflict_err,
        "chunk upload part returned HTTP 409; querying Box session parts list to preserve progress"
    );

    // 3. Query Box's authoritative parts list and adopt all valid stored parts.
    let list_url = effective_list_parts_url(session.client, session.endpoints, session.session_id);
    let remote_parts = match session.client.list_upload_session_parts(&list_url).await {
        Ok(parts) => parts,
        Err(BoxApiError::NotFound(_)) => {
            tracing::warn!(
                rel_path = target.session_rel_path,
                session_id = session.session_id,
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
                session_id = session.session_id,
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
    check_local_path_unchanged_before_commit(
        &local_os_path,
        target.session_rel_path,
        session.pre_snap,
    )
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
    let retry_res = session
        .client
        .upload_session_part(
            &session.endpoints.upload_part,
            conflict_meta.offset,
            session.total_size,
            &conflict_meta.sha1_base64,
            chunk,
        )
        .await;
    recycle_chunk_bytes_to_pool(recycle_handle);

    match retry_res {
        Ok(uploaded) => {
            tracing::info!(
                rel_path = target.session_rel_path,
                session_id = session.session_id,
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
                session_id = session.session_id,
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

pub(super) fn validate_part_coverage(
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

pub(super) async fn read_file_range(path: &Path, offset: u64, len: usize) -> io::Result<Bytes> {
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
