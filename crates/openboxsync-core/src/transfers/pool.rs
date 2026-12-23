use crate::box_api::{UploadSessionEndpoints, UploadedPart};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::Semaphore;

pub(super) const MIN_POOLED_CHUNK_BUFFER_BYTES: usize = 512 * 1024;
const MAX_POOLED_CHUNK_BUFFER_BYTES: usize = 32 * 1024 * 1024;
pub(super) const MAX_POOLED_CHUNK_BUFFERS: usize = 12;
pub(super) const MAX_POOLED_CHUNK_POOL_BYTES: usize = 96 * 1024 * 1024;
pub(super) const SINGLE_PASS_CHUNK_LOOKAHEAD: usize = 2;

/// Cap per-file in-flight chunk upload bytes (`128 MiB`) so `8 MiB` / `16 MiB` parts keep full
/// `3`-stream concurrency while `64 MiB` parts on multi-GB (`20+ GiB`) files still drive `2`
/// parallel HTTP upload streams instead of collapsing to a single-stream TCP bottleneck.
pub const MAX_IN_FLIGHT_UPLOAD_PART_BYTES: u64 = 128 * 1024 * 1024;

/// Process-wide chunked upload RAM budget (`576 MiB` = `9 × 64 MiB`) shared across all concurrent
/// heavy-lane workers. Permits `8` simultaneous `64 MiB` chunk PUT streams (`4` workers × `2`) plus
/// `1` overlapped read+SHA-1 chunk without allowing 4 workers to accumulate `1+ GiB` of queued
/// `64 MiB` lookahead buffers.
pub const MAX_GLOBAL_CHUNK_UPLOAD_BUFFER_MIB: u32 = 576;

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

pub(super) fn take_chunk_buffer_from_pool(len: usize) -> Vec<u8> {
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

pub(super) fn recycle_chunk_bytes_to_pool(bytes: Bytes) {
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct PersistedUploadState {
    pub(super) endpoints: UploadSessionEndpoints,
    pub(super) parts: Vec<UploadedPart>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) parent_folder_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) box_file_name: Option<String>,
}

pub(super) struct DecodedPersistedUploadState {
    pub(super) endpoints: UploadSessionEndpoints,
    pub(super) parts: Vec<UploadedPart>,
    pub(super) parent_folder_id: Option<String>,
    pub(super) box_file_name: Option<String>,
}

pub(super) fn decode_persisted_upload_state(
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

static GLOBAL_CHUNK_UPLOAD_MEM_SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();

pub(super) fn global_chunk_upload_mem_semaphore() -> Arc<Semaphore> {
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
