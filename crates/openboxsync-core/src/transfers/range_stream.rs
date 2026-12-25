use crate::box_api::{BoxApiClient, BoxApiError, UploadedPart};
use crate::db::StateStore;
use crate::platform::to_os_fs_path;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bytes::Bytes;
use chrono::Utc;
use futures_util::stream::FuturesUnordered;
use futures_util::StreamExt;
use ring::digest::{self as ring_digest, Context as RingDigestContext};
use std::collections::BTreeMap;
use std::io::{self, Read as StdRead, Seek as StdSeek, SeekFrom};
use std::sync::Arc;
use tokio::sync::OwnedSemaphorePermit;

use super::chunked::{
    abort_and_cleanup_session, delete_transfer_session_maybe_async,
    persist_upload_session_maybe_async, upload_target_chunked_delta, ChunkedDeltaRequest,
    ChunkedSessionContext, InFlightPartMeta, PartConflictRecoveryOutcome,
    CHUNK_PROGRESS_INFO_THRESHOLD_BYTES, CHUNK_SESSION_PERSIST_PART_INTERVAL,
    CHUNK_SESSION_PERSIST_TIME_INTERVAL,
};
use super::pool::{
    chunk_memory_permits_for_bytes, effective_single_pass_lookahead,
    fast_medium_memory_permits_for_bytes, format_human_bytes, global_chunk_upload_mem_semaphore,
    global_fast_medium_upload_mem_semaphore, recycle_chunk_bytes_to_pool,
    take_chunk_buffer_from_pool, FAST_MEDIUM_UPLOAD_GUARD_MIN_BYTES, MIN_POOLED_CHUNK_BUFFER_BYTES,
};
use super::recovery::recover_upload_part_conflict;
use super::{
    advise_std_file_dontneed, advise_std_file_sequential, check_std_file_unchanged,
    open_regular_std_file_nofollow, verify_source_snapshot_matches, ChunkedUploadTarget,
    DurabilityMode, FastSha1, FileHashManifest, PartHash, RangeDontNeedGuard, RangeUploadOutcome,
    RangeUploadRequest, SourceFileSnapshot, TransferConfig, TransferError,
};

pub(super) struct SinglePassCompleted {
    pub(super) manifest: FileHashManifest,
    pub(super) range_sha256_hex: Option<String>,
    pub(super) whole_sha256_ctx: Option<RingDigestContext>,
    pub(super) whole_sha1_ctx: Option<RingDigestContext>,
}

pub(super) enum SinglePassLoopOutcome {
    Completed(Box<SinglePassCompleted>),
    NeedsFreshSession(BoxApiError),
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
        // Meter medium `< chunked_threshold_bytes` split ranges under the fast-medium RAM budget
        // so concurrent `< 20 MiB` range uploads cannot bypass global memory caps.
        let _medium_mem_permit = if range_len >= FAST_MEDIUM_UPLOAD_GUARD_MIN_BYTES {
            let permits = fast_medium_memory_permits_for_bytes(range_len);
            Some(
                global_fast_medium_upload_mem_semaphore()
                    .acquire_many_owned(permits)
                    .await
                    .map_err(|_| TransferError::Api(BoxApiError::Cancelled))?,
            )
        } else {
            None
        };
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
        durability: DurabilityMode::None,
    };
    let chunked = upload_target_chunked_delta(ChunkedDeltaRequest {
        client,
        store,
        store_arc,
        target: &target,
        file: tokio::fs::File::from_std(std_file),
        pre_snap,
        config,
        initial_whole_sha256_ctx: whole_sha256_ctx,
        initial_whole_sha1_ctx: whole_sha1_ctx,
    })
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

pub(super) async fn upload_parts_single_pass_streaming(
    session: &ChunkedSessionContext<'_>,
    file: tokio::fs::File,
    persisted_in_db: &mut bool,
    part_map: &mut BTreeMap<u64, UploadedPart>,
    mut whole_sha256_ctx: Option<RingDigestContext>,
    mut whole_sha1_ctx: Option<RingDigestContext>,
) -> Result<SinglePassLoopOutcome, TransferError> {
    let target = session.target;
    let range_offset = target.range_offset;
    let total_size = target.range_len;
    let part_size = session.part_size;
    let total_parts = session.total_parts;
    let pre_snap = session.pre_snap;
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
    let max_in_flight = session.effective_concurrency.max(1);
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
                    let upload_url = session.endpoints.upload_part.clone();
                    let client = session.client;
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
                            session.client,
                            session.store,
                            session.store_arc,
                            &session.endpoints.abort,
                            session.session_id,
                            *persisted_in_db,
                        )
                        .await;
                    } else if !part_map.is_empty()
                        && (!*persisted_in_db || parts_since_persist > 0)
                        && persist_upload_session_maybe_async(session, part_map, Utc::now())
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
                        session,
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
                                session.client,
                                session.store,
                                session.store_arc,
                                &session.endpoints.abort,
                                session.session_id,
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
                        session.client,
                        session.store,
                        session.store_arc,
                        &session.endpoints.abort,
                        session.session_id,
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
                        session.client,
                        session.store,
                        session.store_arc,
                        &session.endpoints.abort,
                        session.session_id,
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
                        session.store,
                        session.store_arc,
                        session.session_id,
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
                        && persist_upload_session_maybe_async(session, part_map, Utc::now())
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
            let elapsed_since_anchor = last_session_persist
                .unwrap_or(session.session_started)
                .elapsed();
            let should_persist = !all_parts_done
                && (parts_since_persist >= CHUNK_SESSION_PERSIST_PART_INTERVAL
                    || elapsed_since_anchor >= CHUNK_SESSION_PERSIST_TIME_INTERVAL);
            if should_persist {
                persist_upload_session_maybe_async(session, part_map, Utc::now()).await?;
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
                    session_id = session.session_id,
                    parts_completed = part_map.len(),
                    total_parts,
                    uploaded_this_run = uploaded_so_far,
                    "chunked upload progress"
                );
            } else {
                tracing::debug!(
                    rel_path = target.session_rel_path,
                    session_id = session.session_id,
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
