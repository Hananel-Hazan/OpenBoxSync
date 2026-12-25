use crate::box_api::{
    BoxApiClient, BoxApiError, BoxEntry, PlanPartInput, UploadPlanResponse, UploadSession,
    UploadSessionEndpoints, UploadedPart,
};
use crate::db::{format_utc, StateStore, TransferDirection, TransferSession};
use crate::platform::to_os_fs_path;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::{DateTime, Utc};
use futures_util::stream::FuturesUnordered;
use futures_util::StreamExt;
use ring::digest::Context as RingDigestContext;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::sync::Arc;
use std::time::Duration;

#[cfg(target_os = "linux")]
use super::advise_tokio_file_dontneed;
use super::before_commit::{secure_upload_before_commit, UploadAboutToCommit};
use super::pool::{
    chunk_memory_permits_for_bytes, decode_persisted_upload_state,
    effective_part_upload_concurrency, global_chunk_upload_mem_semaphore,
    recycle_chunk_bytes_to_pool, PersistedUploadState,
};
use super::range_stream::{upload_parts_single_pass_streaming, SinglePassLoopOutcome};
use super::recovery::{
    effective_list_parts_url, handle_commit_upload_error, is_commit_parts_mismatch_error,
    read_file_range, recover_upload_part_conflict, uploaded_part_matches_expected,
    validate_part_coverage,
};
use super::small::{hash_open_file_parts_streaming_with_options, HashOpenFilePartsOptions};
use super::{
    check_local_path_unchanged_before_commit, open_regular_std_file_nofollow,
    verify_source_snapshot_matches, ChunkedUploadTarget, FastSha1, FileHashManifest, PartHash,
    SourceFileSnapshot, TransferConfig, TransferError,
};

/// Minimum file size (`256 MiB`) above which coarse 25% chunk-progress lines are emitted at `INFO`
/// (smaller chunked files still log session start/completion at `INFO` and per-part progress at `DEBUG`).
pub(super) const CHUNK_PROGRESS_INFO_THRESHOLD_BYTES: u64 = 256 * 1024 * 1024;
/// Minimum chunked upload wall time (`30s`) above which completion is always logged at `INFO`
/// even for files under `256 MiB` (slower links, retries, or large delta uploads).
const CHUNKED_SESSION_INFO_LOG_MIN_DURATION: Duration = Duration::from_secs(30);
/// Persist chunked upload progress to SQLite lazily (only once a large session exceeds 16 parts /
/// 128 MiB or runs for >= 12s, or unconditionally whenever an upload with >= 1 completed part is
/// interrupted/errored) so short 5-second chunked files execute zero `transfer_sessions` SSD
/// writes while long and interrupted sessions retain full crash-resume and live UI progress.
pub(super) const CHUNK_SESSION_PERSIST_PART_INTERVAL: usize = 16;
pub(super) const CHUNK_SESSION_PERSIST_TIME_INTERVAL: Duration = Duration::from_secs(12);
pub(super) const MAX_UPLOAD_PART_CONFLICT_RECOVERIES: u32 = 3;
const MAX_FRESH_SESSION_RETRIES_ON_PART_CONFLICT: u32 = 1;

pub(super) struct ChunkedDeltaRequest<'a> {
    pub(super) client: &'a BoxApiClient,
    pub(super) store: &'a StateStore,
    pub(super) store_arc: Option<&'a Arc<StateStore>>,
    pub(super) target: &'a ChunkedUploadTarget<'a>,
    pub(super) file: tokio::fs::File,
    pub(super) pre_snap: SourceFileSnapshot,
    pub(super) config: &'a TransferConfig,
    pub(super) initial_whole_sha256_ctx: Option<RingDigestContext>,
    pub(super) initial_whole_sha1_ctx: Option<RingDigestContext>,
}

pub(super) struct ChunkedDeltaResult {
    pub(super) entry: BoxEntry,
    pub(super) resumed_session: bool,
    pub(super) total_parts: usize,
    pub(super) parts_reused: usize,
    pub(super) parts_uploaded: usize,
    pub(super) range_sha1_hex: String,
    pub(super) range_sha256_hex: Option<String>,
    pub(super) whole_sha256_ctx: Option<RingDigestContext>,
    pub(super) whole_sha1_ctx: Option<RingDigestContext>,
}

/// Shared session state passed across chunked upload streaming, recovery, persistence, and commit helpers.
pub(super) struct ChunkedSessionContext<'a> {
    pub(super) client: &'a BoxApiClient,
    pub(super) store: &'a StateStore,
    pub(super) store_arc: Option<&'a Arc<StateStore>>,
    pub(super) target: &'a ChunkedUploadTarget<'a>,
    pub(super) pre_snap: SourceFileSnapshot,
    pub(super) session_id: &'a str,
    pub(super) total_size: u64,
    pub(super) part_size: u64,
    pub(super) total_parts: usize,
    pub(super) endpoints: &'a UploadSessionEndpoints,
    pub(super) expires_at: &'a str,
    pub(super) effective_concurrency: usize,
    pub(super) session_started: tokio::time::Instant,
}

#[derive(Debug, Clone)]
pub(super) struct InFlightPartMeta {
    pub(super) offset: u64,
    pub(super) size: u64,
    pub(super) sha1_base64: String,
    pub(super) sha1_hex: String,
}

pub(super) enum PartConflictRecoveryOutcome {
    Recovered(UploadedPart),
    NeedsFreshSession(BoxApiError),
}

enum MissingPartsLoopOutcome {
    Completed,
    NeedsFreshSession(BoxApiError),
}

enum CommitSessionOutcome {
    Committed(Box<BoxEntry>),
    NeedsFreshSession(BoxApiError),
}

pub(super) async fn delete_transfer_session_maybe_async(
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

pub(super) async fn persist_upload_session_maybe_async(
    session: &ChunkedSessionContext<'_>,
    part_map: &BTreeMap<u64, UploadedPart>,
    now: DateTime<Utc>,
) -> Result<(), TransferError> {
    let row = build_transfer_session_row(session, part_map, now)?;
    if let Some(arc) = session.store_arc {
        let st = Arc::clone(arc);
        tokio::task::spawn_blocking(move || st.upsert_transfer_session(&row))
            .await
            .map_err(|e| TransferError::Io(io::Error::other(e.to_string())))??;
        Ok(())
    } else {
        session.store.upsert_transfer_session(&row)?;
        Ok(())
    }
}

pub(super) async fn abort_and_cleanup_session(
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

pub(super) async fn upload_target_chunked_delta(
    req: ChunkedDeltaRequest<'_>,
) -> Result<ChunkedDeltaResult, TransferError> {
    let ChunkedDeltaRequest {
        client,
        store,
        store_arc,
        target,
        file,
        pre_snap,
        config,
        initial_whole_sha256_ctx,
        initial_whole_sha1_ctx,
    } = req;
    let total_size = target.range_len;
    #[cfg(target_os = "linux")]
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
            if total_size >= CHUNK_PROGRESS_INFO_THRESHOLD_BYTES || resumed_session {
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
            } else {
                tracing::debug!(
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
            }
            let session_ctx = ChunkedSessionContext {
                client,
                store,
                store_arc,
                target,
                pre_snap,
                session_id: &session_id,
                total_size,
                part_size,
                total_parts,
                endpoints: &endpoints,
                expires_at: &expires_at,
                effective_concurrency,
                session_started,
            };
            // Clone running whole-file contexts per fresh-session attempt so a retry never
            // double-feeds bytes into the caller's hasher.
            let attempt_w256 = initial_whole_sha256_ctx.clone();
            let attempt_w1 = initial_whole_sha1_ctx.clone();
            match upload_parts_single_pass_streaming(
                &session_ctx,
                file,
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
                &HashOpenFilePartsOptions {
                    rel_path: target.session_rel_path,
                    expected: pre_snap,
                    range_offset: target.range_offset,
                    range_len: total_size,
                    part_size,
                    buf_size: config.hash_buffer_bytes,
                    compute_sha512: plan_url.is_some(),
                    compute_sha256: target.compute_sha256,
                },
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
            if total_size >= CHUNK_PROGRESS_INFO_THRESHOLD_BYTES || resumed_session {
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
            } else {
                tracing::debug!(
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
            }

            if !misses_to_upload.is_empty() {
                let session_ctx = ChunkedSessionContext {
                    client,
                    store,
                    store_arc,
                    target,
                    pre_snap,
                    session_id: &session_id,
                    total_size,
                    part_size,
                    total_parts,
                    endpoints: &endpoints,
                    expires_at: &expires_at,
                    effective_concurrency,
                    session_started,
                };
                let res = upload_missing_parts_chunked(
                    &session_ctx,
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

        let session_ctx = ChunkedSessionContext {
            client,
            store,
            store_arc,
            target,
            pre_snap,
            session_id: &session_id,
            total_size,
            part_size,
            total_parts,
            endpoints: &endpoints,
            expires_at: &expires_at,
            effective_concurrency,
            session_started,
        };

        let entry = match commit_chunked_session_with_refresh(
            &session_ctx,
            &manifest,
            &mut part_map,
            &mut persisted_in_db,
            &mut parts_uploaded,
        )
        .await?
        {
            CommitSessionOutcome::Committed(e) => *e,
            CommitSessionOutcome::NeedsFreshSession(conflict_err) => {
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
        };

        delete_transfer_session_maybe_async(store, store_arc, &session_id, persisted_in_db).await;
        let elapsed = session_started.elapsed();
        let elapsed_ms = elapsed.as_millis() as u64;
        let mib_per_sec =
            (total_size as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64().max(0.001);
        if total_size >= CHUNK_PROGRESS_INFO_THRESHOLD_BYTES
            || resumed_session
            || parts_reused > 0
            || elapsed >= CHUNKED_SESSION_INFO_LOG_MIN_DURATION
        {
            tracing::info!(
                rel_path = target.session_rel_path,
                box_id = %entry.id,
                total_size,
                total_parts,
                parts_reused,
                parts_uploaded,
                elapsed_ms,
                mib_per_sec = format_args!("{mib_per_sec:.2}"),
                "completed chunked Box upload"
            );
        } else {
            tracing::debug!(
                rel_path = target.session_rel_path,
                box_id = %entry.id,
                total_size,
                total_parts,
                parts_reused,
                parts_uploaded,
                elapsed_ms,
                mib_per_sec = format_args!("{mib_per_sec:.2}"),
                "completed chunked Box upload"
            );
        }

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

async fn commit_chunked_session_with_refresh(
    session: &ChunkedSessionContext<'_>,
    manifest: &FileHashManifest,
    part_map: &mut BTreeMap<u64, UploadedPart>,
    persisted_in_db: &mut bool,
    parts_uploaded: &mut usize,
) -> Result<CommitSessionOutcome, TransferError> {
    // Assemble ordered parts, validate byte coverage [0..total_size), and perform one final
    // pre-commit check against the local path so mutations or truncations occurring while the
    // final part HTTP PUTs were in flight abort the session instead of committing stale bytes.
    let ordered_parts: Vec<UploadedPart> = part_map.values().cloned().collect();
    validate_part_coverage(
        session.target.session_rel_path,
        session.total_size,
        &ordered_parts,
    )?;
    let local_os_path = to_os_fs_path(session.target.local_path);
    if let Err(err) = check_local_path_unchanged_before_commit(
        &local_os_path,
        session.target.session_rel_path,
        session.pre_snap,
    )
    .await
    {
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
        }
        return Err(err);
    }

    secure_upload_before_commit(
        session.store,
        session.store_arc,
        UploadAboutToCommit {
            sync_root_id: session.target.sync_root_id,
            rel_path: session.target.session_rel_path,
            parent_folder_id: session.target.parent_folder_id,
            existing_file_id: session.target.existing_file_id,
            local_path: session.target.local_path,
            source: session.pre_snap,
            sha1_hex: &manifest.file_sha1_hex,
            durability: session.target.durability,
        },
    )
    .await?;
    let entry = match session
        .client
        .commit_upload_session(
            &session.endpoints.commit,
            &ordered_parts,
            &manifest.file_sha1_base64,
            session.target.if_match_etag,
            session.target.content_modified_at,
        )
        .await
    {
        Ok(e) => e,
        Err(api_err) if is_commit_parts_mismatch_error(&api_err) => {
            let list_url =
                effective_list_parts_url(session.client, session.endpoints, session.session_id);
            tracing::warn!(
                rel_path = session.target.session_rel_path,
                session_id = session.session_id,
                error = %api_err,
                "Box rejected upload commit due to mismatched part IDs; refreshing authoritative server parts list and retrying commit"
            );
            let server_parts = match session.client.list_upload_session_parts(&list_url).await {
                Ok(p) => p,
                Err(BoxApiError::NotFound(msg)) => {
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
                    if !part_map.is_empty() {
                        let _ =
                            persist_upload_session_maybe_async(session, part_map, Utc::now()).await;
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
            persist_upload_session_maybe_async(session, part_map, Utc::now()).await?;
            *persisted_in_db = true;

            let missing_after_refresh: Vec<PartHash> = manifest
                .parts
                .iter()
                .filter(|p| !part_map.contains_key(&p.offset))
                .cloned()
                .collect();
            if !missing_after_refresh.is_empty() {
                *parts_uploaded += missing_after_refresh.len();
                match upload_missing_parts_chunked(
                    session,
                    persisted_in_db,
                    &manifest.parts,
                    missing_after_refresh,
                    part_map,
                )
                .await?
                {
                    MissingPartsLoopOutcome::Completed => {}
                    MissingPartsLoopOutcome::NeedsFreshSession(conflict_err) => {
                        return Ok(CommitSessionOutcome::NeedsFreshSession(conflict_err));
                    }
                }
            }

            let refreshed_ordered: Vec<UploadedPart> = part_map.values().cloned().collect();
            validate_part_coverage(
                session.target.session_rel_path,
                session.total_size,
                &refreshed_ordered,
            )?;

            match session
                .client
                .commit_upload_session(
                    &session.endpoints.commit,
                    &refreshed_ordered,
                    &manifest.file_sha1_base64,
                    session.target.if_match_etag,
                    session.target.content_modified_at,
                )
                .await
            {
                Ok(e) => e,
                Err(err) => {
                    handle_commit_upload_error(
                        session,
                        &manifest.file_sha1_hex,
                        part_map,
                        *persisted_in_db,
                        err,
                    )
                    .await?
                }
            }
        }
        Err(api_err) => {
            handle_commit_upload_error(
                session,
                &manifest.file_sha1_hex,
                part_map,
                *persisted_in_db,
                api_err,
            )
            .await?
        }
    };
    Ok(CommitSessionOutcome::Committed(Box::new(entry)))
}

async fn upload_missing_parts_chunked(
    session: &ChunkedSessionContext<'_>,
    persisted_in_db: &mut bool,
    expected_parts: &[PartHash],
    misses_to_upload: Vec<PartHash>,
    part_map: &mut BTreeMap<u64, UploadedPart>,
) -> Result<MissingPartsLoopOutcome, TransferError> {
    let target = session.target;
    let total_size = session.total_size;
    let total_parts = session.total_parts;
    let parts_to_upload = misses_to_upload.len();
    let max_in_flight = session.effective_concurrency.max(1);
    let mem_sem = global_chunk_upload_mem_semaphore();
    let local_os_path = Arc::new(to_os_fs_path(target.local_path));
    let upload_url = Arc::new(session.endpoints.upload_part.clone());
    let rel_path_shared: Arc<str> = Arc::from(target.session_rel_path);
    let range_offset = target.range_offset;
    let client = session.client;

    let make_part_fut = |part: PartHash| {
        let mem_permit_sem = Arc::clone(&mem_sem);
        let upload_url = Arc::clone(&upload_url);
        let local_path = Arc::clone(&local_os_path);
        let rel_path = Arc::clone(&rel_path_shared);
        let disk_offset = range_offset + part.offset;
        async move {
            let part_meta = InFlightPartMeta {
                offset: part.offset,
                size: part.size,
                sha1_base64: part.sha1_base64.clone(),
                sha1_hex: part.sha1_hex.clone(),
            };
            let res: Result<UploadedPart, TransferError> = async {
                let mem_permit = mem_permit_sem
                    .acquire_many_owned(chunk_memory_permits_for_bytes(part.size))
                    .await
                    .map_err(|_| TransferError::Io(io::Error::other("memory semaphore closed")))?;
                let chunk =
                    match read_file_range(&local_path, disk_offset, part.size as usize).await {
                        Ok(c) => c,
                        Err(io_err) if io_err.kind() == io::ErrorKind::UnexpectedEof => {
                            return Err(TransferError::LocalFileChangedDuringTransfer {
                                rel_path: rel_path.to_string(),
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
                        rel_path: rel_path.to_string(),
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
        }
    };

    // Lazy-feed `FuturesUnordered` with at most `max_in_flight` futures so multi-thousand-part
    // resumed/delta files stay O(concurrency) in memory instead of allocating all P futures upfront.
    let mut pending_parts = misses_to_upload.into_iter();
    let mut futs = FuturesUnordered::new();
    for _ in 0..max_in_flight {
        if let Some(part) = pending_parts.next() {
            futs.push(make_part_fut(part));
        } else {
            break;
        }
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
                    session,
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
                            session.client,
                            session.store,
                            session.store_arc,
                            &session.endpoints.abort,
                            session.session_id,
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
                drop(futs);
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
                // Server-side upload session disappeared/expired; drop stale SQLite row so
                // the next retry creates a fresh session cleanly.
                drop(futs);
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
                drop(futs);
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
        if let Some(next_part) = pending_parts.next() {
            futs.push(make_part_fut(next_part));
        }
        let all_parts_done = uploaded_so_far >= parts_to_upload;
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
            && (uploaded_so_far == parts_to_upload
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
    Ok(MissingPartsLoopOutcome::Completed)
}

pub(super) async fn resolve_or_create_upload_session(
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

pub(super) fn build_transfer_session_row(
    session: &ChunkedSessionContext<'_>,
    part_map: &BTreeMap<u64, UploadedPart>,
    now: DateTime<Utc>,
) -> Result<TransferSession, TransferError> {
    let target = session.target;
    let persisted = PersistedUploadState {
        endpoints: session.endpoints.clone(),
        parts: part_map.values().cloned().collect(),
        parent_folder_id: Some(target.parent_folder_id.to_string()),
        box_file_name: Some(target.box_file_name.to_string()),
    };
    let json = serde_json::to_string(&persisted)
        .map_err(|e| TransferError::Io(io::Error::new(io::ErrorKind::InvalidData, e)))?;
    let now_str = format_utc(now);
    Ok(TransferSession {
        session_id: session.session_id.to_string(),
        sync_root_id: target.sync_root_id,
        box_item_id: target.existing_file_id.map(str::to_string),
        rel_path: target.session_rel_path.to_string(),
        direction: TransferDirection::Upload,
        local_temp_path: None,
        total_size: session.total_size as i64,
        part_size: session.part_size as i64,
        completed_parts_json: json,
        etag: target.if_match_etag.map(str::to_string),
        expires_at: session.expires_at.to_string(),
        created_at: now_str.clone(),
        updated_at: now_str,
    })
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

    let mut miss_offsets: HashSet<u64> = HashSet::with_capacity(plan_resp.misses.len());
    for miss in plan_resp.misses {
        if !part_map.contains_key(&miss.offset) && miss_offsets.insert(miss.offset) {
            if let Some(part) = part_index.get(&miss.offset) {
                misses_to_upload.push((*part).clone());
            }
        }
    }

    // Defensive check: ensure any part missing from both hits and misses is still uploaded.
    for (offset, part) in part_index {
        if !part_map.contains_key(offset) && !miss_offsets.contains(offset) {
            misses_to_upload.push((*part).clone());
        }
    }
    misses_to_upload.sort_by_key(|p| p.offset);
}
