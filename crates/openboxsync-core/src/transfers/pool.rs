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

/// Minimum single-shot (`< 20 MiB`) upload size (`1 MiB`) gated by the process-wide fast-lane
/// medium-file memory budget so concurrent 10–19 MiB fast-lane uploads cannot stack unboundedly on
/// top of heavy chunked uploads, while `< 1 MiB` small files stay completely lock-free.
pub const FAST_MEDIUM_UPLOAD_GUARD_MIN_BYTES: u64 = 1024 * 1024;

/// Cap per-file in-flight chunk upload bytes (`128 MiB`) so `8 MiB` / `16 MiB` parts keep full
/// `3`-stream concurrency while `64 MiB` parts on multi-GB (`20+ GiB`) files still drive `2`
/// parallel HTTP upload streams instead of collapsing to a single-stream TCP bottleneck.
pub const MAX_IN_FLIGHT_UPLOAD_PART_BYTES: u64 = 128 * 1024 * 1024;

/// Upper bound (`576 MiB` = `9 × 64 MiB`) for the process-wide chunked upload RAM budget on
/// high-RAM (`>= 24 GiB`) machines. On smaller laptops, VMs, or cgroup-constrained containers,
/// [`TransferMemoryBudgets::for_host_memory_bytes`] scales all transfer budgets down automatically.
pub const MAX_GLOBAL_CHUNK_UPLOAD_BUFFER_MIB: u32 = 576;
const MIN_GLOBAL_CHUNK_UPLOAD_BUFFER_MIB: u32 = 128;
const MIN_FAST_MEDIUM_UPLOAD_BUFFER_MIB: u32 = 32;
const MAX_FAST_MEDIUM_UPLOAD_BUFFER_MIB: u32 = 96;
const MIN_POOLED_CHUNK_POOL_MIB: u32 = 24;
const FALLBACK_HOST_MEMORY_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Coordinated, host-RAM-adaptive transfer memory budgets shared across heavy chunked uploads,
/// fast-lane medium (`1 MiB..20 MiB`) uploads, and the reusable chunk buffer pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferMemoryBudgets {
    pub heavy_chunk_budget_mib: u32,
    pub fast_medium_budget_mib: u32,
    pub chunk_pool_max_bytes: usize,
}

impl TransferMemoryBudgets {
    /// Computes deadlock-free transfer buffer budgets from effective host/cgroup memory:
    /// - `<= 4 GiB` RAM (SBCs, small VMs, tight containers): `128 MiB` heavy + `32 MiB` fast-medium + `24 MiB` pool
    /// - `8 GiB` desktop/laptop: `256 MiB` heavy + `42 MiB` fast-medium + `42 MiB` pool
    /// - `16 GiB` workstation: `512 MiB` heavy + `85 MiB` fast-medium + `85 MiB` pool
    /// - `>= 24 GiB` servers/workstations: full `576 MiB` heavy + `96 MiB` fast-medium + `96 MiB` pool
    pub fn for_host_memory_bytes(total_ram_bytes: Option<u64>) -> Self {
        let effective_bytes = total_ram_bytes
            .filter(|&b| b > 0)
            .unwrap_or(FALLBACK_HOST_MEMORY_BYTES);
        let ram_mib = effective_bytes / (1024 * 1024);
        let heavy_chunk_budget_mib = (ram_mib / 32).clamp(
            u64::from(MIN_GLOBAL_CHUNK_UPLOAD_BUFFER_MIB),
            u64::from(MAX_GLOBAL_CHUNK_UPLOAD_BUFFER_MIB),
        ) as u32;
        let fast_medium_budget_mib = (heavy_chunk_budget_mib / 6).clamp(
            MIN_FAST_MEDIUM_UPLOAD_BUFFER_MIB,
            MAX_FAST_MEDIUM_UPLOAD_BUFFER_MIB,
        );
        let pool_mib = (heavy_chunk_budget_mib / 6).clamp(
            MIN_POOLED_CHUNK_POOL_MIB,
            (MAX_POOLED_CHUNK_POOL_BYTES / (1024 * 1024)) as u32,
        );
        Self {
            heavy_chunk_budget_mib,
            fast_medium_budget_mib,
            chunk_pool_max_bytes: (pool_mib as usize) * 1024 * 1024,
        }
    }
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn parse_linux_meminfo_total_bytes(contents: &str) -> Option<u64> {
    for line in contents.lines() {
        let Some(rest) = line.strip_prefix("MemTotal:") else {
            continue;
        };
        let kib = rest.split_whitespace().next()?.parse::<u64>().ok()?;
        if kib > 0 {
            return Some(kib.saturating_mul(1024));
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn parse_cgroup_memory_limit_bytes(contents: &str) -> Option<u64> {
    let trimmed = contents.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("max") {
        return None;
    }
    let bytes = trimmed.parse::<u64>().ok()?;
    // Ignore sentinel "unlimited" values (~8 EiB on cgroup v1) and implausibly tiny junk (< 16 MiB).
    if !(16 * 1024 * 1024..(1u64 << 56)).contains(&bytes) {
        return None;
    }
    Some(bytes)
}

#[cfg(target_os = "linux")]
fn detect_effective_host_memory_bytes() -> Option<u64> {
    let host_bytes = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|raw| parse_linux_meminfo_total_bytes(&raw));
    let cgroup_bytes = std::fs::read_to_string("/sys/fs/cgroup/memory.max")
        .ok()
        .and_then(|raw| parse_cgroup_memory_limit_bytes(&raw))
        .or_else(|| {
            std::fs::read_to_string("/sys/fs/cgroup/memory/memory.limit_in_bytes")
                .ok()
                .and_then(|raw| parse_cgroup_memory_limit_bytes(&raw))
        });
    match (host_bytes, cgroup_bytes) {
        (Some(h), Some(c)) => Some(h.min(c)),
        (Some(h), None) => Some(h),
        (None, Some(c)) => Some(c),
        (None, None) => None,
    }
}

#[cfg(windows)]
fn detect_effective_host_memory_bytes() -> Option<u64> {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    let mut status: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    status.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
    // SAFETY: `status` is initialized with `dwLength` set to `size_of::<MEMORYSTATUSEX>()`.
    let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
    (ok != 0 && status.ullTotalPhys > 0).then_some(status.ullTotalPhys)
}

#[cfg(not(any(target_os = "linux", windows)))]
fn detect_effective_host_memory_bytes() -> Option<u64> {
    None
}

static EFFECTIVE_TRANSFER_BUDGETS: OnceLock<TransferMemoryBudgets> = OnceLock::new();

/// Returns the cached host-RAM-adaptive transfer memory budgets for this process.
pub fn effective_transfer_memory_budgets() -> TransferMemoryBudgets {
    *EFFECTIVE_TRANSFER_BUDGETS.get_or_init(|| {
        TransferMemoryBudgets::for_host_memory_bytes(detect_effective_host_memory_bytes())
    })
}

struct PooledChunkBuffer {
    buf: Vec<u8>,
    recycled_at: std::time::Instant,
}

#[derive(Default)]
struct ChunkBufferPool {
    buffers: Vec<PooledChunkBuffer>,
    total_capacity_bytes: usize,
}

static CHUNK_BUFFER_POOL: OnceLock<std::sync::Mutex<ChunkBufferPool>> = OnceLock::new();

#[cfg(test)]
static CHUNK_BUFFER_POOL_TEST_LOCK: OnceLock<std::sync::RwLock<()>> = OnceLock::new();

#[cfg(test)]
thread_local! {
    static TEST_OWNS_CHUNK_POOL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) struct ChunkPoolTestGuard {
    _guard: std::sync::RwLockWriteGuard<'static, ()>,
}

#[cfg(test)]
impl Drop for ChunkPoolTestGuard {
    fn drop(&mut self) {
        TEST_OWNS_CHUNK_POOL.with(|c| c.set(false));
    }
}

#[cfg(test)]
pub(crate) fn lock_chunk_pool_for_test() -> ChunkPoolTestGuard {
    let guard = CHUNK_BUFFER_POOL_TEST_LOCK
        .get_or_init(|| std::sync::RwLock::new(()))
        .write()
        .unwrap_or_else(|e| e.into_inner());
    TEST_OWNS_CHUNK_POOL.with(|c| c.set(true));
    ChunkPoolTestGuard { _guard: guard }
}

#[cfg(test)]
fn acquire_chunk_pool_shared_test_lock() -> Option<std::sync::RwLockReadGuard<'static, ()>> {
    if TEST_OWNS_CHUNK_POOL.with(std::cell::Cell::get) {
        None
    } else {
        Some(
            CHUNK_BUFFER_POOL_TEST_LOCK
                .get_or_init(|| std::sync::RwLock::new(()))
                .read()
                .unwrap_or_else(|e| e.into_inner()),
        )
    }
}

fn chunk_buffer_pool() -> &'static std::sync::Mutex<ChunkBufferPool> {
    CHUNK_BUFFER_POOL.get_or_init(|| {
        std::sync::Mutex::new(ChunkBufferPool {
            buffers: Vec::with_capacity(MAX_POOLED_CHUNK_BUFFERS),
            total_capacity_bytes: 0,
        })
    })
}

pub(super) fn take_chunk_buffer_from_pool(len: usize) -> Vec<u8> {
    if (MIN_POOLED_CHUNK_BUFFER_BYTES..=MAX_POOLED_CHUNK_BUFFER_BYTES).contains(&len) {
        let mut pool = chunk_buffer_pool()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(idx) = pool
            .buffers
            .iter()
            .rposition(|e| e.buf.capacity() >= len && e.buf.capacity() <= len.saturating_mul(2))
        {
            let mut buf = pool.buffers.swap_remove(idx).buf;
            pool.total_capacity_bytes = pool.total_capacity_bytes.saturating_sub(buf.capacity());
            drop(pool);
            // Recycled buffers retain initialized bytes from prior transfers; avoid zero-filling
            // up to 32 MiB when `buf.len() >= len` since every caller overwrites `[0..len]` from
            // disk before exposing the slice.
            if buf.len() >= len {
                buf.truncate(len);
            } else {
                buf.resize(len, 0);
            }
            return buf;
        }
    }
    vec![0u8; len]
}

pub(crate) fn recycle_chunk_bytes_to_pool(bytes: Bytes) {
    let len = bytes.len();
    if !(MIN_POOLED_CHUNK_BUFFER_BYTES..=MAX_POOLED_CHUNK_BUFFER_BYTES).contains(&len) {
        return;
    }
    let Ok(bm) = bytes.try_into_mut() else {
        return;
    };
    let vec = Vec::<u8>::from(bm);
    let cap = vec.capacity();
    if !(MIN_POOLED_CHUNK_BUFFER_BYTES..=MAX_POOLED_CHUNK_BUFFER_BYTES).contains(&cap) {
        return;
    }
    let max_pool_bytes = effective_transfer_memory_budgets().chunk_pool_max_bytes;
    let mut pool = chunk_buffer_pool()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if pool.buffers.len() < MAX_POOLED_CHUNK_BUFFERS
        && pool.total_capacity_bytes.saturating_add(cap) <= max_pool_bytes
    {
        pool.total_capacity_bytes = pool.total_capacity_bytes.saturating_add(cap);
        pool.buffers.push(PooledChunkBuffer {
            buf: vec,
            recycled_at: std::time::Instant::now(),
        });
    }
}

/// Releases all pooled large transfer buffers back to the global allocator (called when heavy
/// upload bursts drain idle or streaming backup units yield/finish so daemon RSS stays low).
pub fn clear_chunk_buffer_pool() -> usize {
    #[cfg(test)]
    let _shared_guard = acquire_chunk_pool_shared_test_lock();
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

impl ChunkBufferPool {
    fn evict_idle(&mut self, max_idle: Duration) -> bool {
        if self.buffers.is_empty() {
            return false;
        }
        let before = self.buffers.len();
        self.buffers.retain(|e| e.recycled_at.elapsed() < max_idle);
        let evicted = before.saturating_sub(self.buffers.len());
        if evicted > 0 {
            self.total_capacity_bytes = self.buffers.iter().map(|e| e.buf.capacity()).sum();
            if self.buffers.is_empty() {
                self.buffers.shrink_to_fit();
            }
            return true;
        }
        false
    }
}

/// Evicts individual pooled transfer buffers that have sat unused for at least `max_idle` (so stale
/// size classes such as 8 MiB chunk buffers drain cleanly even while different-sized fast-lane
/// buffers remain hot), returning `true` if any buffers were released so callers can purge heaps.
pub fn evict_idle_chunk_buffer_pool(max_idle: Duration) -> bool {
    #[cfg(test)]
    let _shared_guard = acquire_chunk_pool_shared_test_lock();
    if let Some(lock) = CHUNK_BUFFER_POOL.get() {
        let mut pool = lock.lock().unwrap_or_else(|e| e.into_inner());
        return pool.evict_idle(max_idle);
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
static GLOBAL_FAST_MEDIUM_UPLOAD_MEM_SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();

pub(super) fn global_chunk_upload_mem_semaphore() -> Arc<Semaphore> {
    Arc::clone(GLOBAL_CHUNK_UPLOAD_MEM_SEM.get_or_init(|| {
        let budget_mib = effective_transfer_memory_budgets().heavy_chunk_budget_mib as usize;
        Arc::new(Semaphore::new(budget_mib))
    }))
}

pub(crate) fn chunk_memory_permits_for_bytes(len: u64) -> u32 {
    let budget_mib = effective_transfer_memory_budgets().heavy_chunk_budget_mib;
    len.div_ceil(1024 * 1024).clamp(1, u64::from(budget_mib)) as u32
}

pub(super) fn global_fast_medium_upload_mem_semaphore() -> Arc<Semaphore> {
    Arc::clone(GLOBAL_FAST_MEDIUM_UPLOAD_MEM_SEM.get_or_init(|| {
        let budget_mib = effective_transfer_memory_budgets().fast_medium_budget_mib as usize;
        Arc::new(Semaphore::new(budget_mib))
    }))
}

pub(crate) fn fast_medium_memory_permits_for_bytes(len: u64) -> u32 {
    let budget_mib = effective_transfer_memory_budgets().fast_medium_budget_mib;
    len.div_ceil(1024 * 1024).clamp(1, u64::from(budget_mib)) as u32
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

#[cfg(test)]
mod pool_unit_tests {
    use super::*;

    #[test]
    fn test_chunk_buffer_pool_per_entry_idle_eviction_drains_stale_size_class() {
        let now = std::time::Instant::now();
        let stale_at = now.checked_sub(Duration::from_secs(60)).unwrap_or(now);
        let mut stale_buf = Vec::with_capacity(8 * 1024 * 1024);
        stale_buf.clear();
        let mut hot_buf = Vec::with_capacity(12 * 1024 * 1024);
        hot_buf.clear();
        let stale_cap = stale_buf.capacity();
        let hot_cap = hot_buf.capacity();

        let mut pool = ChunkBufferPool {
            buffers: vec![
                PooledChunkBuffer {
                    buf: stale_buf,
                    recycled_at: stale_at,
                },
                PooledChunkBuffer {
                    buf: hot_buf,
                    recycled_at: now,
                },
            ],
            total_capacity_bytes: stale_cap + hot_cap,
        };

        // Evict entries idle >= 30s: only the stale 8 MiB chunked buffer drains while the hot
        // 12 MiB buffer remains pooled!
        assert!(pool.evict_idle(Duration::from_secs(30)));
        assert_eq!(pool.buffers.len(), 1);
        assert_eq!(pool.total_capacity_bytes, hot_cap);
        assert!(!pool.evict_idle(Duration::from_secs(30)));
        assert!(pool.evict_idle(Duration::ZERO));
        assert!(pool.buffers.is_empty());
        assert_eq!(pool.total_capacity_bytes, 0);
    }

    #[test]
    fn test_chunk_buffer_pool_recycles_without_zero_fill_and_resizes_safely() {
        let _lock = lock_chunk_pool_for_test();
        clear_chunk_buffer_pool();
        let mut a = take_chunk_buffer_from_pool(1024 * 1024);
        assert_eq!(a.len(), 1024 * 1024);
        a.fill(0x5A);
        let ptr_before = a.as_ptr();
        recycle_chunk_bytes_to_pool(Bytes::from(a));

        // Smaller request reuses the exact same allocation via truncate without reallocating.
        let b = take_chunk_buffer_from_pool(512 * 1024);
        assert_eq!(b.len(), 512 * 1024);
        assert_eq!(b.as_ptr(), ptr_before);
        recycle_chunk_bytes_to_pool(Bytes::from(b));

        // Requesting the original size back grows cleanly back to 1 MiB.
        let c = take_chunk_buffer_from_pool(1024 * 1024);
        assert_eq!(c.len(), 1024 * 1024);
        assert_eq!(c.as_ptr(), ptr_before);
        clear_chunk_buffer_pool();
    }
}
