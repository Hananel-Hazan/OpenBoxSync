pub mod backup_chunked;
pub mod events;
pub mod executor;
pub(crate) mod local_diff_shared;
pub mod planner;
mod restored_records;
pub mod scanner;
mod unfinished_moves;
mod unfinished_transfers;

pub use self::backup_chunked::{
    backup_checkpoint_meta_key, clear_backup_scan_checkpoint,
    invalidate_backup_checkpoint_for_prefixes, read_backup_checkpoint_progress,
    read_backup_checkpoint_unit_progress, BackupCheckpointProgress,
};
pub use self::events::{RemoteEventsCycleOutcome, RemoteEventsFetch};
pub use self::executor::unlink_local_path;
pub(crate) use self::executor::{
    ensure_remote_parents_exist, path_depth, problem_of_one_path, problem_of_one_transfer,
    record_upload_rejection, remote_snapshot_from_entry, resolve_parent_box_id,
    tracked_from_box_entry, tracked_from_download, tracked_from_remote_and_local,
    tracked_from_remote_and_path, verify_root_marker,
};
pub use self::planner::{reconcile_three_way, reconcile_three_way_with_inode_policy};
pub(crate) use self::scanner::{
    compute_sha1_hex_async, compute_sha1_hex_sync, fetch_remote_subtree,
    fetch_remote_subtrees_concurrent, fetch_remote_subtrees_concurrent_with_folder_filter,
    scan_local_subtree_checked_with_context_and_progress, scan_local_subtree_checked_with_progress,
    snapshot_single_local_with_inodes,
};
pub use self::scanner::{
    compute_sha1_hex_cancellable, fetch_remote_tree, find_newly_unignored_local_prefixes,
    find_newly_unignored_local_prefixes_with_old_boxignores, scan_local_subtree,
    scan_local_subtree_checked, scan_local_subtree_checked_with_context, scan_local_tree,
    scan_local_tree_checked, scan_local_tree_checked_with_context, ScanContext,
};
use self::scanner::{fetch_remote_subtrees_with_options, RemoteCrawlOptions};
pub(crate) use self::unfinished_transfers::MAY_STILL_ARRIVE;

use crate::box_api::{BoxApiClient, BoxApiError, BoxEntry, BoxEvent};
use crate::db::disks_below::{is_same_or_below, missing_disks_at};
use crate::db::retry_issues::SkipProblem;
use crate::db::{
    format_utc, ActivityLevel, BackupDeletePolicy, DbError, DeselectReport, ExclusionRuleType,
    FolderSubtreeRelocation, ItemType, NewActivityEntry, NewRejectedUpload, RejectedUpload,
    StateStore, SyncMode, SyncRoot, SyncState, TrackedItem, UntrackIgnoredReport,
    UploadRejectionReason,
};
use crate::ignore::{
    is_builtin_local_ignored_name, normalize_rel_path, GlobalIgnoreConfig, IgnoreFilter,
    BOXIGNORE_FILENAME, CURRENT_IGNORE_PRESET_GENERATION,
};
use crate::ipc::{save_circuit_breaker_report, CircuitBreakerFolderSummary, CircuitBreakerReport};
use crate::platform::{
    file_identity_for_path, is_disk_fault, is_transient_lock_error, means_nothing_is_there,
    metadata_device_id, rel_path_to_local_path, remove_file_with_lock_retry,
    rename_with_lock_retry, to_os_fs_path, validate_box_item_name, validate_windows_rel_path,
    ACTIVITY_CATEGORY_WINDOWS_NAME_INCOMPATIBLE,
};
pub use crate::queue::CancelSignal;
use crate::queue::{TransferLane, TwoLaneExecutor};
#[cfg(unix)]
use crate::startup::is_virtual_fuse_fstype;
use crate::startup::{
    effective_sync_root_path, nested_online_only_children, read_root_marker,
    read_root_marker_for_root, relative_subpath_str, remove_detached_backup_marker, MarkerError,
    MountTable,
};
use crate::startup::{is_root_mount_missing, SharedMounts};
use crate::transfers::{
    advise_std_file_dontneed, advise_std_file_sequential, download_file_resumable,
    download_file_resumable_with_activity_mode, format_mtime_ns_rfc3339, metadata_mtime_ns,
    upload_file_smart, upload_file_smart_with_activity_mode, DownloadRequest, DurabilityMode,
    FastSha1, ReplacePolicy, TransferConfig, TransferError, UploadOutcome, UploadRequest,
    DEFAULT_HASH_BUFFER_BYTES,
};
use chrono::{DateTime, Duration as ChronoDuration, NaiveDate, Utc};
use futures_util::stream::{FuturesUnordered, StreamExt};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, UNIX_EPOCH};
use thiserror::Error;

pub const DEFAULT_LARGE_CONFLICT_BYTES: u64 = 500 * 1024 * 1024;
pub const DEFAULT_MAX_LOCAL_DELETES_PER_BATCH: usize = 50;
pub const DEFAULT_LOW_FREQ_SCAN_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
pub const DEFAULT_REMOTE_CRAWL_CONCURRENCY: usize = 8;
pub const DEFAULT_REMOTE_FOLDER_CREATE_CONCURRENCY: usize = 8;
pub const DEFAULT_BACKUP_SUBTREE_CHECKPOINT_THRESHOLD: usize = 2_000;
/// Maximum entries reconciled in a single memory slice during huge `BackupUploadOnly` runs.
/// Subtrees exceeding this bound are split recursively into smaller subtrees and flat-directory
/// rolling windows so RAM stays strictly `O(window)` even on multi-million-file / flat directories.
pub const DEFAULT_BACKUP_STREAMING_WINDOW_SIZE: usize = 4_096;
/// Default cooperative fair time-slice (`45` minutes) after which a multi-terabyte background
/// backup pass yields cleanly at its next durable checkpoint boundary whenever another runnable
/// sync root is waiting in `pending_operations`.
pub const DEFAULT_BACKUP_FAIR_TIME_SLICE: Duration = Duration::from_secs(45 * 60);
pub(super) const FOLDER_CREATE_DB_BATCH_SIZE: usize = 64;

/// Cooperative checkpoint-boundary yield signal allowing multi-day `BackupUploadOnly` passes to
/// rotate fairly across queued sibling roots without interrupting in-flight HTTP chunk uploads.
#[derive(Clone)]
pub struct BackupYieldProbe {
    check: Arc<dyn Fn() -> bool + Send + Sync>,
    yielded: Arc<AtomicBool>,
}

impl std::fmt::Debug for BackupYieldProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupYieldProbe")
            .field("yielded", &self.yielded.load(Ordering::Relaxed))
            .finish()
    }
}

impl BackupYieldProbe {
    pub fn new<F>(f: F) -> Self
    where
        F: Fn() -> bool + Send + Sync + 'static,
    {
        Self {
            check: Arc::new(f),
            yielded: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn should_yield(&self) -> bool {
        self.yielded.load(Ordering::Acquire) || (self.check)()
    }

    pub fn mark_yielded(&self) {
        self.yielded.store(true, Ordering::Release);
    }

    pub fn did_yield(&self) -> bool {
        self.yielded.load(Ordering::Acquire)
    }
}

#[derive(Debug, Default)]
pub(super) struct SyncRunTotals {
    pub(super) actions_executed: usize,
    pub(super) uploads: usize,
    pub(super) downloads: usize,
    pub(super) remote_moves: usize,
    pub(super) local_moves: usize,
    pub(super) remote_deletes: usize,
    pub(super) local_deletes: usize,
    pub(super) small_conflicts_resolved: usize,
    pub(super) large_conflicts_flagged: usize,
    pub(super) read_only_preserved: usize,
    pub(super) read_only_restored: usize,
    pub(super) uploads_rejected: usize,
    pub(super) case_collisions_skipped: usize,
}

impl SyncRunTotals {
    pub(super) fn merge_from(&mut self, other: SyncRunTotals) {
        self.actions_executed += other.actions_executed;
        self.uploads += other.uploads;
        self.downloads += other.downloads;
        self.remote_moves += other.remote_moves;
        self.local_moves += other.local_moves;
        self.remote_deletes += other.remote_deletes;
        self.local_deletes += other.local_deletes;
        self.small_conflicts_resolved += other.small_conflicts_resolved;
        self.large_conflicts_flagged += other.large_conflicts_flagged;
        self.read_only_preserved += other.read_only_preserved;
        self.read_only_restored += other.read_only_restored;
        self.uploads_rejected += other.uploads_rejected;
        self.case_collisions_skipped += other.case_collisions_skipped;
    }

    pub(super) fn add_completed(&mut self, report: SyncRunReport) -> Option<SyncRunReport> {
        match report {
            SyncRunReport::CircuitBreakerTripped { .. } => Some(report),
            SyncRunReport::Completed {
                actions_executed,
                uploads,
                downloads,
                remote_moves,
                local_moves,
                remote_deletes,
                local_deletes,
                small_conflicts_resolved,
                large_conflicts_flagged,
                read_only_preserved,
                read_only_restored,
                uploads_rejected,
                case_collisions_skipped,
            } => {
                self.actions_executed += actions_executed;
                self.uploads += uploads;
                self.downloads += downloads;
                self.remote_moves += remote_moves;
                self.local_moves += local_moves;
                self.remote_deletes += remote_deletes;
                self.local_deletes += local_deletes;
                self.small_conflicts_resolved += small_conflicts_resolved;
                self.large_conflicts_flagged += large_conflicts_flagged;
                self.read_only_preserved += read_only_preserved;
                self.read_only_restored += read_only_restored;
                self.uploads_rejected += uploads_rejected;
                self.case_collisions_skipped += case_collisions_skipped;
                None
            }
        }
    }

    pub(super) fn into_report(self) -> SyncRunReport {
        SyncRunReport::Completed {
            actions_executed: self.actions_executed,
            uploads: self.uploads,
            downloads: self.downloads,
            remote_moves: self.remote_moves,
            local_moves: self.local_moves,
            remote_deletes: self.remote_deletes,
            local_deletes: self.local_deletes,
            small_conflicts_resolved: self.small_conflicts_resolved,
            large_conflicts_flagged: self.large_conflicts_flagged,
            read_only_preserved: self.read_only_preserved,
            read_only_restored: self.read_only_restored,
            uploads_rejected: self.uploads_rejected,
            case_collisions_skipped: self.case_collisions_skipped,
        }
    }
}

static EXTRA_ALLOCATOR_TRIM_HOOK: OnceLock<fn(bool)> = OnceLock::new();
const IDLE_CHUNK_POOL_EVICT_AFTER: Duration = Duration::from_secs(30);
/// Steady interval (`10` minutes) for forced cross-thread allocator collection (`mi_collect(true)`
/// across all Tokio worker threads) and SQLite `PRAGMA shrink_memory` during continuous multi-day
/// backups where transfer pools stay hot and never sit idle for 30s.
pub const PERIODIC_ACTIVE_HEAP_TRIM_INTERVAL: Duration = Duration::from_secs(10 * 60);
static HEAP_TRIM_CLOCK_ORIGIN: OnceLock<std::time::Instant> = OnceLock::new();
static LAST_FORCED_HEAP_TRIM_SECS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

#[inline]
fn monotonic_trim_clock_secs() -> u64 {
    HEAP_TRIM_CLOCK_ORIGIN
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_secs()
        .saturating_add(1)
}

/// Atomically claims a periodic forced-trim slot when at least `interval_secs` have elapsed since
/// `last_forced_secs`. On first observation (`0`), records `now_secs` without firing immediately.
pub(super) fn claim_periodic_forced_trim_slot(
    now_secs: u64,
    interval_secs: u64,
    last_forced_secs: &std::sync::atomic::AtomicU64,
) -> bool {
    let now = now_secs.max(1);
    let interval = interval_secs.max(1);
    loop {
        let prev = last_forced_secs.load(Ordering::Acquire);
        if prev == 0 {
            if last_forced_secs
                .compare_exchange(0, now, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return false;
            }
            continue;
        }
        if now.saturating_sub(prev) < interval {
            return false;
        }
        if last_forced_secs
            .compare_exchange(prev, now, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return true;
        }
    }
}

#[inline]
fn invoke_os_malloc_trim() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        extern "C" {
            fn malloc_trim(pad: usize) -> std::ffi::c_int;
        }
        // SAFETY: `malloc_trim(0)` is a thread-safe glibc advisory call that only releases unused
        // free pages back to the kernel without affecting any live allocations.
        let _ = unsafe { malloc_trim(0) };
    }
}

/// Registers an optional global-allocator collection hook (such as `mimalloc`'s `mi_collect`) so
/// daemon heap-trim points return both Rust allocator segments and C SQLite/glibc arenas to the OS.
pub fn register_allocator_trim_hook(hook: fn(bool)) {
    let _ = EXTRA_ALLOCATOR_TRIM_HOOK.set(hook);
}

/// Advises the registered Rust global allocator and GNU libc on Linux to return unused free
/// pages/arenas back to the OS after large tree scans or multi-thousand-item batches, also
/// evicting any pooled transfer buffers that have sat idle for `>= 30s` and triggering a forced
/// cross-thread `mi_collect(true)` + optional SQLite `PRAGMA shrink_memory` every
/// [`PERIODIC_ACTIVE_HEAP_TRIM_INTERVAL`] even during continuous multi-day uploads.
#[inline]
pub(super) fn trim_allocator_heap_with_store(store: Option<&StateStore>) -> bool {
    let now_secs = monotonic_trim_clock_secs();
    let evicted_idle_pool =
        crate::transfers::evict_idle_chunk_buffer_pool(IDLE_CHUNK_POOL_EVICT_AFTER);
    let periodic_due = claim_periodic_forced_trim_slot(
        now_secs,
        PERIODIC_ACTIVE_HEAP_TRIM_INTERVAL.as_secs(),
        &LAST_FORCED_HEAP_TRIM_SECS,
    );
    let force = evicted_idle_pool || periodic_due;
    if evicted_idle_pool && !periodic_due {
        LAST_FORCED_HEAP_TRIM_SECS.store(now_secs, Ordering::Release);
    }
    if force {
        if let Some(s) = store {
            s.shrink_memory();
        }
    }
    if let Some(hook) = EXTRA_ALLOCATOR_TRIM_HOOK.get() {
        hook(force);
    }
    invoke_os_malloc_trim();
    force
}

/// Advises the registered Rust global allocator and GNU libc on Linux to return unused free
/// pages/arenas back to the OS after large tree scans or multi-thousand-item batches, also
/// evicting any pooled transfer buffers that have sat idle for `>= 30s`.
#[inline]
pub(super) fn trim_allocator_heap() {
    let _ = trim_allocator_heap_with_store(None);
}

/// Performs a steady timed cross-thread allocator (`mi_collect(true)`), idle chunk buffer
/// eviction (`>= 30s` idle pooled transfer buffers), and SQLite page-cache
/// (`PRAGMA shrink_memory`) purge during long-running active backups without evicting hot
/// in-use transfer buffers. Returns `true` when either idle transfer buffers were reclaimed or
/// the periodic forced-trim interval fired.
pub fn maybe_periodic_active_memory_trim(store: &StateStore) -> bool {
    maybe_periodic_active_memory_trim_with_idle_window(store, IDLE_CHUNK_POOL_EVICT_AFTER)
}

fn maybe_periodic_active_memory_trim_with_idle_window(
    store: &StateStore,
    idle_evict_after: Duration,
) -> bool {
    let now_secs = monotonic_trim_clock_secs();
    let evicted_idle_pool = crate::transfers::evict_idle_chunk_buffer_pool(idle_evict_after);
    let periodic_due = claim_periodic_forced_trim_slot(
        now_secs,
        PERIODIC_ACTIVE_HEAP_TRIM_INTERVAL.as_secs(),
        &LAST_FORCED_HEAP_TRIM_SECS,
    );
    if !evicted_idle_pool && !periodic_due {
        return false;
    }
    if evicted_idle_pool && !periodic_due {
        LAST_FORCED_HEAP_TRIM_SECS.store(now_secs, Ordering::Release);
    }
    store.shrink_memory();
    if let Some(hook) = EXTRA_ALLOCATOR_TRIM_HOOK.get() {
        hook(true);
    }
    invoke_os_malloc_trim();
    true
}

/// Clears idle pooled transfer buffers immediately and forces both the Rust global allocator
/// (across all Tokio worker threads via `mi_collect(true)`) and glibc `malloc_trim(0)` to purge
/// unused segments/arenas back to the OS.
#[inline]
pub fn release_idle_transfer_pools_and_trim_heap() {
    LAST_FORCED_HEAP_TRIM_SECS.store(monotonic_trim_clock_secs(), Ordering::Release);
    let _ = crate::transfers::clear_chunk_buffer_pool();
    if let Some(hook) = EXTRA_ALLOCATOR_TRIM_HOOK.get() {
        hook(true);
    }
    invoke_os_malloc_trim();
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalScanProgress {
    pub dirs_scanned: usize,
    pub entries_found: usize,
    pub total_bytes: u64,
    pub current_path: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemoteCrawlProgress {
    pub folders_completed: usize,
    pub folders_queued: usize,
    pub items_discovered: usize,
    pub current_path: Option<String>,
}

/// Live progress update reported by long-running sync operations to the daemon coordinator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncProgressUpdate {
    pub detail: String,
    pub completed: Option<usize>,
    pub total: Option<usize>,
}

pub type SyncProgressCallback = Arc<dyn Fn(SyncProgressUpdate) + Send + Sync>;

pub(super) fn emit_progress(
    cb: Option<&SyncProgressCallback>,
    detail: impl Into<String>,
    completed: Option<usize>,
    total: Option<usize>,
) {
    if let Some(f) = cb {
        f(SyncProgressUpdate {
            detail: detail.into(),
            completed,
            total,
        });
    }
}

pub(super) fn check_cancelled(cancel: Option<&CancelSignal>) -> Result<(), ReconcileError> {
    if cancel.is_some_and(CancelSignal::is_cancelled) {
        Err(ReconcileError::Cancelled)
    } else {
        Ok(())
    }
}

pub(super) async fn await_cancellable_api<T, F>(
    cancel: Option<&CancelSignal>,
    fut: F,
) -> Result<T, ReconcileError>
where
    F: std::future::Future<Output = Result<T, BoxApiError>>,
{
    let map_api_err = |err: BoxApiError| match err {
        BoxApiError::Cancelled => ReconcileError::Cancelled,
        other => ReconcileError::Api(other),
    };
    if let Some(sig) = cancel {
        tokio::select! {
            biased;
            _ = sig.cancelled() => Err(ReconcileError::Cancelled),
            res = fut => res.map_err(map_api_err),
        }
    } else {
        fut.await.map_err(map_api_err)
    }
}

pub(super) const CONSECUTIVE_OUTAGE_ERRORS_ABORT_THRESHOLD: usize = 5;

pub(super) struct AbortHandleOnDrop(pub(super) Option<tokio::task::JoinHandle<()>>);

impl Drop for AbortHandleOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

pub(super) fn is_api_cancelled_error(err: &ReconcileError) -> bool {
    matches!(
        err,
        ReconcileError::Cancelled
            | ReconcileError::Api(BoxApiError::Cancelled)
            | ReconcileError::Transfer(TransferError::Api(BoxApiError::Cancelled))
    )
}

pub(super) fn is_immediate_batch_abort_error(err: &ReconcileError) -> bool {
    match err {
        ReconcileError::Api(BoxApiError::Auth(auth_err))
        | ReconcileError::Transfer(TransferError::Api(BoxApiError::Auth(auth_err))) => {
            !auth_err.is_transient()
        }
        ReconcileError::Api(BoxApiError::Api { status: 401, .. })
        | ReconcileError::Transfer(TransferError::Api(BoxApiError::Api { status: 401, .. }))
        | ReconcileError::Db(_)
        | ReconcileError::Transfer(TransferError::Db(_))
        | ReconcileError::RootSafetyFailed { .. } => true,
        _ => false,
    }
}

#[derive(Debug, Error)]
pub enum ReconcileError {
    #[error("Box API error: {0}")]
    Api(#[from] BoxApiError),

    #[error("transfer error: {0}")]
    Transfer(#[from] TransferError),

    #[error("database error: {0}")]
    Db(#[from] DbError),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("sync root safety lock failed at {path}: {detail}")]
    RootSafetyFailed { path: PathBuf, detail: String },

    #[error("cannot deselect `{}` with unsynced local edits: {}", rel_path_prefix, dirty_paths.join(", "))]
    DirtyLocalEdits {
        rel_path_prefix: String,
        dirty_paths: Vec<String>,
    },

    #[error("parent Box folder missing for `{0}`")]
    MissingParentFolder(String),

    #[error("tracked item `{0}` not found")]
    TrackedItemNotFound(String),

    #[error("operation cancelled")]
    Cancelled,
}

impl ReconcileError {
    /// See [`BoxApiError::is_box_unreachable`].
    pub fn is_box_unreachable(&self) -> bool {
        match self {
            Self::Api(err) => err.is_box_unreachable(),
            Self::Transfer(err) => err.is_box_unreachable(),
            _ => false,
        }
    }

    /// The error comes from the connection, the sign-in, the database or a stop request, so
    /// trying the next folder would end the same way.
    pub fn concerns_every_folder(&self) -> bool {
        is_api_cancelled_error(self)
            || self.is_box_unreachable()
            || (is_immediate_batch_abort_error(self)
                && !matches!(self, Self::RootSafetyFailed { .. }))
    }
}

#[derive(Debug, Clone)]
pub struct ReconcilePolicy {
    pub large_conflict_threshold_bytes: u64,
    pub max_local_deletes_per_batch: usize,
    pub low_freq_scan_interval: Duration,
    pub hostname: String,
    pub today: Option<NaiveDate>,
}

impl Default for ReconcilePolicy {
    fn default() -> Self {
        Self {
            large_conflict_threshold_bytes: DEFAULT_LARGE_CONFLICT_BYTES,
            max_local_deletes_per_batch: DEFAULT_MAX_LOCAL_DELETES_PER_BATCH,
            low_freq_scan_interval: DEFAULT_LOW_FREQ_SCAN_INTERVAL,
            hostname: detect_hostname(),
            today: None,
        }
    }
}

impl ReconcilePolicy {
    pub fn effective_date(&self) -> NaiveDate {
        self.today.unwrap_or_else(|| Utc::now().date_naive())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSnapshotEntry {
    pub rel_path: String,
    pub name: String,
    pub item_type: ItemType,
    pub size: u64,
    pub mtime_ns: i64,
    pub dev: Option<i64>,
    pub ino: Option<i64>,
    pub sha1: Option<String>,
    /// Optional Box-safe mapped filename for opt-in `BackupUploadOnly` `IncompatibleNamePolicy::SafeMap`
    /// items (`None` for 99.999% of normal items).
    pub remote_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteSnapshotEntry {
    pub box_id: String,
    pub parent_box_id: Option<String>,
    pub rel_path: String,
    pub name: String,
    pub item_type: ItemType,
    pub size: u64,
    pub sha1: Option<String>,
    pub etag: Option<String>,
    pub modified_at: Option<String>,
    pub content_modified_at: Option<String>,
}

impl RemoteSnapshotEntry {
    /// Returns Box's `content_modified_at` if present and non-empty, falling back to `modified_at`.
    pub fn effective_modified_at(&self) -> Option<&str> {
        self.content_modified_at
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| self.modified_at.as_deref().filter(|s| !s.trim().is_empty()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncAction {
    UntrackItem {
        box_id: String,
    },
    CreateLocalFolder {
        remote: Box<RemoteSnapshotEntry>,
    },
    CreateRemoteFolder {
        local: Box<LocalSnapshotEntry>,
    },
    LocalMoveRename {
        box_id: String,
        from_rel_path: String,
        to_rel_path: String,
        item_type: ItemType,
        remote: Box<RemoteSnapshotEntry>,
        also_download: bool,
    },
    RemoteMoveRename {
        box_id: String,
        from_rel_path: String,
        to_rel_path: String,
        new_name: String,
        item_type: ItemType,
        etag: Option<String>,
    },
    UploadNewFile {
        local: Box<LocalSnapshotEntry>,
    },
    UploadFileVersion {
        box_id: String,
        etag: Option<String>,
        local: Box<LocalSnapshotEntry>,
    },
    DownloadFile {
        remote: Box<RemoteSnapshotEntry>,
    },
    DeleteLocal {
        box_id: String,
        rel_path: String,
        item_type: ItemType,
    },
    DeleteRemote {
        box_id: String,
        rel_path: String,
        item_type: ItemType,
        etag: Option<String>,
    },
    ResolveSmallConflict {
        box_id: String,
        rel_path: String,
        conflict_rel_path: String,
        remote: Box<RemoteSnapshotEntry>,
    },
    /// Large file whose newer remote version appears to be this computer's own earlier upload:
    /// settle in-place if it still matches, otherwise flag as a large conflict (never silently
    /// duplicating a `>= 500 MB` file).
    SettleOwnUpload {
        box_id: String,
        rel_path: String,
        remote: Box<RemoteSnapshotEntry>,
        local_size: u64,
    },
    FlagLargeConflict {
        box_id: String,
        rel_path: String,
        remote: Box<RemoteSnapshotEntry>,
        local_size: u64,
    },
    AdoptExisting {
        remote: Box<RemoteSnapshotEntry>,
        local: Box<LocalSnapshotEntry>,
    },
}

const _: () = {
    // Guard against regressing `SyncAction` back to 350+ bytes by keeping large snapshot
    // payloads boxed and deduplicating `rel_path`/`name` on high-volume upload variants.
    assert!(std::mem::size_of::<SyncAction>() <= 136);
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconcileOutcome {
    Planned {
        actions: Vec<SyncAction>,
    },
    CircuitBreakerTripped {
        sync_root_id: i64,
        detected_file_deletes: usize,
        total_bytes: u64,
        limit: usize,
        topmost_missing_prefixes: Vec<String>,
        folder_summaries: Vec<CircuitBreakerFolderSummary>,
        sample_paths: Vec<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictResolutionChoice {
    KeepLocal,
    KeepBox,
    KeepBoth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeselectDirtyPolicy {
    AbortIfDirty,
    UploadDirtyThenRemove,
    DiscardLocalEdits,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncRunReport {
    Completed {
        actions_executed: usize,
        uploads: usize,
        downloads: usize,
        remote_moves: usize,
        local_moves: usize,
        remote_deletes: usize,
        local_deletes: usize,
        small_conflicts_resolved: usize,
        large_conflicts_flagged: usize,
        read_only_preserved: usize,
        read_only_restored: usize,
        uploads_rejected: usize,
        case_collisions_skipped: usize,
    },
    CircuitBreakerTripped {
        sync_root_id: i64,
        detected_file_deletes: usize,
        limit: usize,
        sample_paths: Vec<String>,
    },
}

/// Result of a pass over a whole folder.
#[derive(Debug)]
pub struct WholeRootPass {
    pub report: SyncRunReport,
    /// Why the folder could not be compared with Box; the comparison is still due.
    pub comparison_error: Option<ReconcileError>,
}

impl From<SyncRunReport> for WholeRootPass {
    fn from(report: SyncRunReport) -> Self {
        Self {
            report,
            comparison_error: None,
        }
    }
}

impl SyncRunReport {
    pub fn empty_completed() -> Self {
        Self::Completed {
            actions_executed: 0,
            uploads: 0,
            downloads: 0,
            remote_moves: 0,
            local_moves: 0,
            remote_deletes: 0,
            local_deletes: 0,
            small_conflicts_resolved: 0,
            large_conflicts_flagged: 0,
            read_only_preserved: 0,
            read_only_restored: 0,
            uploads_rejected: 0,
            case_collisions_skipped: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseCollisionWarning {
    pub skipped_rel_path: String,
    pub skipped_name: String,
    pub kept_rel_path: String,
    pub kept_name: String,
    pub item_type: ItemType,
    pub size: u64,
    pub mtime_ns: i64,
}

/// A local file or folder whose name violates Box's universal API naming rules (for example,
/// literal backslashes `\` on Linux such as `systemd` unit files `snap-*\x2d*.mount`, ASCII
/// control characters, trailing spaces, or > 255 characters). Skipped cleanly without failing the root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidNameWarning {
    pub skipped_rel_path: String,
    pub skipped_name: String,
    pub reason: String,
    pub item_type: ItemType,
    pub size: u64,
    pub mtime_ns: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalScanOutput {
    pub entries: Vec<LocalSnapshotEntry>,
    pub case_collisions: Vec<CaseCollisionWarning>,
    pub invalid_names: Vec<InvalidNameWarning>,
    /// Files and folders below the root that could not be looked at or read.
    /// Callers MUST preserve baseline items under these prefixes so unreadable directories are
    /// never mistaken for local deletions (`DeleteRemote`).
    pub unreadable_prefixes: Vec<String>,
}

/// Records what a scan could not read in one SQLite transaction + one alert rebuild. The user hears of each once.
pub(super) fn log_unreadable_scan_prefixes(store: &StateStore, root_id: i64, prefixes: &[String]) {
    const MAX_LOGGED: usize = 16;
    if prefixes.is_empty() {
        return;
    }
    let Ok(Some(root)) = store.get_sync_root(root_id) else {
        return;
    };
    let root_dir = effective_sync_root_path(&root);
    let missing_disks = store.missing_disks(root_id).unwrap_or_default();
    let classified: Vec<(&str, SkipProblem, String)> = prefixes
        .iter()
        .map(|prefix| {
            let error = if missing_disks.contains(prefix) {
                Some(io::Error::other(
                    "the disk that belongs there is not connected",
                ))
            } else {
                look_again(&rel_path_to_local_path(root_dir, prefix))
            };
            let (problem, reason) = match &error {
                Some(err) => (SkipProblem::of(err), why_not_readable(err)),
                None => (
                    SkipProblem::NotReadable,
                    "it could not be read for a moment".to_string(),
                ),
            };
            (prefix.as_str(), problem, reason)
        })
        .collect();
    let batch_refs: Vec<(&str, SkipProblem, &str)> = classified
        .iter()
        .map(|(p, prob, r)| (*p, *prob, r.as_str()))
        .collect();
    let is_new_flags = store
        .note_skipped_paths_batch(root_id, &batch_refs, Utc::now())
        .unwrap_or_else(|_| vec![false; classified.len()]);
    for (at, ((prefix, _, reason), is_new)) in classified.iter().zip(is_new_flags).enumerate() {
        if !is_new || at >= MAX_LOGGED {
            continue;
        }
        let message = format!(
            "'{prefix}' cannot be read: {reason}. Box keeps what it already has of it, and it is tried again"
        );
        tracing::warn!(root_id, rel_path = %prefix, "{message}");
        let _ = store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Warn,
            category: "scan_skipped_unreadable".to_string(),
            sync_root_id: Some(root_id),
            box_id: None,
            rel_path: Some((*prefix).to_string()),
            message,
            details_json: None,
        });
    }
}

/// Reads the entry at `path` once more, and the list of names if it is a folder.
fn look_again(path: &Path) -> Option<io::Error> {
    let path = to_os_fs_path(path);
    let is_folder = match fs::symlink_metadata(&path) {
        Ok(meta) => meta.is_dir(),
        Err(err) => return Some(err),
    };
    if !is_folder {
        return None;
    }
    match fs::read_dir(&path) {
        Ok(mut names) => names.find_map(Result::err),
        Err(err) => Some(err),
    }
}

/// The error if nobody can say what stands at `rel_path` now. Then it does not count as deleted.
pub(super) fn unknown_state(root_dir: &Path, rel_path: &str) -> Option<io::Error> {
    fs::symlink_metadata(to_os_fs_path(&rel_path_to_local_path(root_dir, rel_path)))
        .err()
        .filter(|err| !means_nothing_is_there(err))
}

/// In words for the user.
pub(super) fn why_not_readable(err: &io::Error) -> String {
    if is_transient_lock_error(err) {
        "another program is using it".to_string()
    } else if is_disk_fault(err) {
        format!("the disk reports a fault ({err})")
    } else if err.kind() == io::ErrorKind::PermissionDenied {
        "OpenBoxSync has no permission to read it".to_string()
    } else {
        err.to_string()
    }
}

pub(super) fn format_tagged_filename(
    name: &str,
    copy_kind: &str,
    date: NaiveDate,
    host: &str,
    index: Option<usize>,
) -> String {
    let clean_host: String = host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let host_label = if clean_host.is_empty() {
        "linux"
    } else {
        clean_host.as_str()
    };
    let suffix_num = match index {
        Some(n) if n >= 2 => format!(" {n}"),
        _ => String::new(),
    };
    let tag = format!(
        " ({copy_kind} {} {host_label}{suffix_num})",
        date.format("%Y-%m-%d")
    );

    if let Some((stem, ext)) = name.rsplit_once('.') {
        if !stem.is_empty() && !ext.is_empty() {
            return format!("{stem}{tag}.{ext}");
        }
    }
    format!("{name}{tag}")
}

/// Formats `<stem> (conflicted copy YYYY-MM-DD <host>).<ext>` for automatic `< 500 MB` conflict resolution.
pub fn format_conflict_filename(name: &str, date: NaiveDate, host: &str) -> String {
    format_tagged_filename(name, "conflicted copy", date, host, None)
}

/// The names a conflicted copy of `name` may take, in the order they are tried.
pub fn conflict_filename_candidates<'a>(
    name: &'a str,
    date: NaiveDate,
    host: &'a str,
) -> impl Iterator<Item = String> + 'a {
    std::iter::once(None)
        .chain((2usize..=10_000).map(Some))
        .map(move |index| format_tagged_filename(name, "conflicted copy", date, host, index))
}

/// Formats a conflict relative path inside the same parent directory.
pub fn format_conflict_rel_path(rel_path: &str, date: NaiveDate, host: &str) -> String {
    let norm = normalize_rel_path(rel_path);
    match norm.rsplit_once('/') {
        Some((parent, name)) => format!("{parent}/{}", format_conflict_filename(name, date, host)),
        None => format_conflict_filename(&norm, date, host),
    }
}

/// Computes a non-colliding `<stem> (conflicted copy YYYY-MM-DD <host>[ N]).<ext>` relative path
/// so repeated conflicts on the same day never overwrite an earlier conflicted copy on disk or Box.
pub fn unique_conflict_rel_path(
    root_dir: &Path,
    store: &StateStore,
    sync_root_id: i64,
    rel_path: &str,
    date: NaiveDate,
    host: &str,
) -> String {
    let norm = normalize_rel_path(rel_path);
    let (parent_opt, base_name) = match norm.rsplit_once('/') {
        Some((parent, name)) => (Some(parent), name),
        None => (None, norm.as_str()),
    };

    for candidate_name in conflict_filename_candidates(base_name, date, host) {
        let candidate_rel = match parent_opt {
            Some(parent) => format!("{parent}/{candidate_name}"),
            None => candidate_name,
        };
        let exists_on_disk =
            fs::symlink_metadata(rel_path_to_local_path(root_dir, &candidate_rel)).is_ok();
        let exists_in_db = store
            .get_tracked_item_by_rel_path(sync_root_id, &candidate_rel)
            .ok()
            .flatten()
            .is_some();
        if !exists_on_disk && !exists_in_db {
            return candidate_rel;
        }
    }

    format_conflict_rel_path(rel_path, date, host)
}

/// Formats `<stem> (read-only local copy YYYY-MM-DD <host>).<ext>` to preserve local edits inside
/// `403 Forbidden` read-only shared Box folders before restoring Box's authoritative version.
pub fn format_readonly_copy_filename(name: &str, date: NaiveDate, host: &str) -> String {
    format_tagged_filename(name, "read-only local copy", date, host, None)
}

/// Formats a read-only local copy relative path inside the same parent directory.
pub fn format_readonly_copy_rel_path(rel_path: &str, date: NaiveDate, host: &str) -> String {
    let norm = normalize_rel_path(rel_path);
    match norm.rsplit_once('/') {
        Some((parent, name)) => {
            format!(
                "{parent}/{}",
                format_readonly_copy_filename(name, date, host)
            )
        }
        None => format_readonly_copy_filename(&norm, date, host),
    }
}

/// Computes a non-colliding `<stem> (read-only local copy YYYY-MM-DD <host>[ N]).<ext>` relative path
/// so repeated edits on the same day never overwrite an earlier preserved read-only copy on disk.
pub fn unique_readonly_copy_rel_path(
    root_dir: &Path,
    rel_path: &str,
    date: NaiveDate,
    host: &str,
) -> String {
    let norm = normalize_rel_path(rel_path);
    let (parent_opt, base_name) = match norm.rsplit_once('/') {
        Some((parent, name)) => (Some(parent), name),
        None => (None, norm.as_str()),
    };

    for idx in std::iter::once(None).chain((2usize..=10_000).map(Some)) {
        let candidate_name =
            format_tagged_filename(base_name, "read-only local copy", date, host, idx);
        let candidate_rel = match parent_opt {
            Some(parent) => format!("{parent}/{candidate_name}"),
            None => candidate_name,
        };
        if fs::symlink_metadata(rel_path_to_local_path(root_dir, &candidate_rel)).is_err() {
            return candidate_rel;
        }
    }

    format_readonly_copy_rel_path(rel_path, date, host)
}

/// Returns true when a `LowFreqClone` sync root is due for its periodic local disk scan.
pub fn is_low_freq_scan_due(root: &SyncRoot, now: DateTime<Utc>, policy: &ReconcilePolicy) -> bool {
    if root.sync_mode == SyncMode::OnlineOnly {
        return false;
    }
    if root.sync_mode == SyncMode::ActiveTwoWay {
        return true;
    }
    let Some(raw) = root.last_full_scan_at.as_deref() else {
        return true;
    };
    let Ok(last) = DateTime::parse_from_rfc3339(raw) else {
        return true;
    };
    match now.signed_duration_since(last.with_timezone(&Utc)).to_std() {
        Ok(elapsed) => elapsed >= policy.low_freq_scan_interval,
        // The clock was wrong during the last scan or is wrong now. Waiting for that moment to
        // pass could mean no scan for years; one scan too many sets the record straight.
        Err(_) => last.signed_duration_since(now) > ChronoDuration::hours(1),
    }
}

/// Hook invoked synchronously around local disk mutations made by the sync engine inside
/// `sync_root_id` (passing `Some(rel_path)` for targeted file/folder writes and `Duration` for
/// the suppression TTL) so `ActiveFolderWatcher` suppresses self-echo `inotify` events strictly
/// on that path without blinding sibling files in the same `ActiveTwoWay` root.
pub type LocalWriteHook = Arc<dyn Fn(i64, Option<&str>, Duration) + Send + Sync>;

/// Orchestrates 3-way reconciliation, two-lane transfer execution, event-stream updates,
/// conflict resolution, and strict Dropbox-style deselect cleanup.
pub struct SyncEngine {
    pub client: BoxApiClient,
    pub store: Arc<StateStore>,
    pub executor: TwoLaneExecutor,
    pub transfer_config: TransferConfig,
    pub policy: ReconcilePolicy,
    pub mount_table_override: Option<SharedMounts>,
    pub local_write_hook: Option<LocalWriteHook>,
    pub enforce_windows_filename_rules: bool,
    pub backup_subtree_checkpoint_threshold: usize,
    pub backup_streaming_window_size: usize,
    pub backup_fair_time_slice: Duration,
}

impl SyncEngine {
    pub fn new(
        client: BoxApiClient,
        store: Arc<StateStore>,
        executor: TwoLaneExecutor,
        transfer_config: TransferConfig,
        policy: ReconcilePolicy,
    ) -> Self {
        Self {
            client,
            store,
            executor,
            transfer_config,
            policy,
            mount_table_override: None,
            local_write_hook: None,
            enforce_windows_filename_rules: cfg!(windows),
            backup_subtree_checkpoint_threshold: DEFAULT_BACKUP_SUBTREE_CHECKPOINT_THRESHOLD,
            backup_streaming_window_size: DEFAULT_BACKUP_STREAMING_WINDOW_SIZE,
            backup_fair_time_slice: DEFAULT_BACKUP_FAIR_TIME_SLICE,
        }
    }

    pub fn with_windows_filename_rules(mut self, enforce: bool) -> Self {
        self.enforce_windows_filename_rules = enforce;
        self
    }

    pub fn with_backup_subtree_checkpoint_threshold(mut self, threshold: usize) -> Self {
        self.backup_subtree_checkpoint_threshold = threshold;
        self
    }

    pub fn with_backup_streaming_window_size(mut self, window: usize) -> Self {
        self.backup_streaming_window_size = window.max(1);
        self
    }

    pub fn with_backup_fair_time_slice(mut self, time_slice: Duration) -> Self {
        self.backup_fair_time_slice = time_slice;
        self
    }

    pub fn with_mount_table(self, mount_table: MountTable) -> Self {
        self.with_shared_mounts(Arc::new(Mutex::new(mount_table)))
    }

    pub fn with_shared_mounts(mut self, mounts: SharedMounts) -> Self {
        self.mount_table_override = Some(mounts);
        self
    }

    pub fn with_local_write_hook(mut self, hook: LocalWriteHook) -> Self {
        self.local_write_hook = Some(hook);
        self
    }

    pub fn set_local_write_hook(&mut self, hook: Option<LocalWriteHook>) {
        self.local_write_hook = hook;
    }

    pub(super) fn notify_local_write_path(&self, root_id: i64, rel_path: &str, duration: Duration) {
        if let Some(ref hook) = self.local_write_hook {
            hook(root_id, Some(rel_path), duration);
        }
    }

    /// Returns a lightweight cloned engine handle with a custom one-shot `ReconcilePolicy`
    /// (for example, after explicit user confirmation of a >50 bulk deletion batch) without
    /// altering this engine's persistent safety policy.
    pub fn with_policy_override(&self, policy: ReconcilePolicy) -> Self {
        Self {
            client: self.client.clone(),
            store: Arc::clone(&self.store),
            executor: self.executor.clone(),
            transfer_config: self.transfer_config.clone(),
            policy,
            mount_table_override: self.mount_table_override.clone(),
            local_write_hook: self.local_write_hook.clone(),
            enforce_windows_filename_rules: self.enforce_windows_filename_rules,
            backup_subtree_checkpoint_threshold: self.backup_subtree_checkpoint_threshold,
            backup_streaming_window_size: self.backup_streaming_window_size,
            backup_fair_time_slice: self.backup_fair_time_slice,
        }
    }

    pub fn policy(&self) -> &ReconcilePolicy {
        &self.policy
    }

    /// The mounts are looked at again, because nothing may be deleted for a disk that just went
    /// away. An error if that is the disk of the folder itself.
    pub(in crate::reconciler) fn missing_disks_now(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
    ) -> Result<Vec<String>, ReconcileError> {
        self.verify_sync_root_marker(root, root_dir)?;
        if let Ok(mounts) = self.mounts_now() {
            self.store.note_mounted_disks(&mounts)?;
        }
        Ok(self.store.missing_disks(root.id)?)
    }

    pub(in crate::reconciler) fn mounts_now(&self) -> io::Result<MountTable> {
        match &self.mount_table_override {
            Some(mounts) => Ok(mounts.lock().unwrap_or_else(|e| e.into_inner()).clone()),
            None => MountTable::from_proc_mountinfo(),
        }
    }

    /// Computes the effective per-scan mass-deletion limit for `root`, honoring one-shot
    /// confirmed-delete overrides (`usize::MAX`) and per-root [`BackupDeletePolicy`] (including
    /// size-aware [`BackupDeletePolicy::MirrorWithSmartGuard`] using an `O(1)` tracked count).
    pub(super) fn resolve_root_delete_limit(&self, root: &SyncRoot) -> usize {
        if self.policy.max_local_deletes_per_batch == usize::MAX {
            return usize::MAX;
        }
        if root.sync_mode == SyncMode::BackupUploadOnly {
            let policy = self
                .store
                .get_root_backup_delete_policy(root.id)
                .unwrap_or_default();
            let tracked = if matches!(policy, BackupDeletePolicy::MirrorWithSmartGuard { .. }) {
                self.store
                    .count_tracked_items_for_root(root.id)
                    .unwrap_or(0) as usize
            } else {
                0
            };
            return policy
                .effective_delete_limit(self.policy.max_local_deletes_per_batch, tracked)
                .unwrap_or(self.policy.max_local_deletes_per_batch.max(1));
        }
        self.policy.max_local_deletes_per_batch.max(1)
    }

    pub(super) fn root_supports_posix_inodes(&self, root_dir: &Path) -> bool {
        self.mounts_now()
            .ok()
            .is_none_or(|mt| mt.supports_reliable_posix_inodes(root_dir))
    }
}

const MAX_STREAMING_BUDGET_PRIOR_FOLDERS: usize = 256;
const STREAMING_BUDGET_OTHER_FOLDERS_LABEL: &str = "<other folders>";

/// Captures a scan's initial configured mass-delete limit, tracks remaining budget across
/// streaming backup windows so `configured_limit` stays invariant as slices delete items, and
/// retains a bounded per-folder summary of prior-slice deletes so any later circuit-breaker trip
/// reports every affected folder across the whole scan (not only the final tripping slice).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StreamingDeleteBudget {
    pub configured_limit: usize,
    pub remaining: usize,
    prior_folders: HashMap<String, (usize, u64)>,
    prior_deleted_bytes: u64,
}

impl StreamingDeleteBudget {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            configured_limit: limit,
            remaining: limit,
            prior_folders: HashMap::new(),
            prior_deleted_bytes: 0,
        }
    }

    pub(super) fn is_unlimited(&self) -> bool {
        self.configured_limit == usize::MAX || self.remaining == usize::MAX
    }

    pub(super) fn consumed(&self) -> usize {
        if self.is_unlimited() {
            0
        } else {
            self.configured_limit.saturating_sub(self.remaining)
        }
    }

    fn add_prior_folder_stats(&mut self, folder_key: String, files: usize, bytes: u64) {
        if files == 0 {
            return;
        }
        self.prior_deleted_bytes = self.prior_deleted_bytes.saturating_add(bytes);
        if let Some(entry) = self.prior_folders.get_mut(&folder_key) {
            entry.0 = entry.0.saturating_add(files);
            entry.1 = entry.1.saturating_add(bytes);
        } else if self.prior_folders.len() < MAX_STREAMING_BUDGET_PRIOR_FOLDERS {
            self.prior_folders.insert(folder_key, (files, bytes));
        } else {
            let entry = self
                .prior_folders
                .entry(STREAMING_BUDGET_OTHER_FOLDERS_LABEL.to_string())
                .or_insert((0, 0));
            entry.0 = entry.0.saturating_add(files);
            entry.1 = entry.1.saturating_add(bytes);
        }
    }

    pub(super) fn record_deleted_folder(
        &mut self,
        folder_rel: &str,
        deleted_files: usize,
        deleted_bytes: u64,
    ) {
        if self.is_unlimited() || deleted_files == 0 {
            return;
        }
        self.remaining = self.remaining.saturating_sub(deleted_files);
        let key = planner::circuit_breaker_folder_group_key_for_dir(folder_rel);
        self.add_prior_folder_stats(key, deleted_files, deleted_bytes);
    }

    pub(super) fn record_deleted_files(&mut self, deleted_files: &[(String, u64)]) {
        if self.is_unlimited() || deleted_files.is_empty() {
            return;
        }
        self.remaining = self.remaining.saturating_sub(deleted_files.len());
        for (rel_path, bytes) in deleted_files {
            let key = planner::circuit_breaker_folder_group_key(rel_path);
            self.add_prior_folder_stats(key, 1, *bytes);
        }
    }

    pub(super) fn merge_into_trip_summary(
        &self,
        slice_total_bytes: u64,
        slice_summaries: Vec<CircuitBreakerFolderSummary>,
    ) -> (u64, Vec<CircuitBreakerFolderSummary>) {
        if self.prior_folders.is_empty() {
            return (slice_total_bytes, slice_summaries);
        }
        let mut merged: HashMap<String, (usize, u64)> = self.prior_folders.clone();
        for grp in slice_summaries {
            let entry = merged.entry(grp.folder_path).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(grp.file_count);
            entry.1 = entry.1.saturating_add(grp.total_bytes);
        }
        let mut summaries: Vec<CircuitBreakerFolderSummary> = merged
            .into_iter()
            .map(
                |(folder_path, (file_count, total_bytes))| CircuitBreakerFolderSummary {
                    folder_path,
                    file_count,
                    total_bytes,
                },
            )
            .collect();
        summaries.sort_by(|a, b| {
            b.file_count
                .cmp(&a.file_count)
                .then_with(|| b.total_bytes.cmp(&a.total_bytes))
                .then_with(|| a.folder_path.cmp(&b.folder_path))
        });
        summaries.truncate(50);
        (
            self.prior_deleted_bytes.saturating_add(slice_total_bytes),
            summaries,
        )
    }
}

pub(super) fn detect_hostname() -> String {
    fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok().filter(|s| !s.is_empty()))
        .or_else(|| std::env::var("COMPUTERNAME").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| {
            #[cfg(windows)]
            {
                "windows".to_string()
            }
            #[cfg(not(windows))]
            {
                "linux".to_string()
            }
        })
}

#[cfg(test)]
mod memory_trim_tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    #[test]
    fn test_claim_periodic_forced_trim_slot_fires_steadily_without_idle_pool() {
        let last = AtomicU64::new(0);
        let interval = PERIODIC_ACTIVE_HEAP_TRIM_INTERVAL.as_secs();
        assert_eq!(interval, 600);

        // First call initializes clock without firing right on startup.
        assert!(!claim_periodic_forced_trim_slot(10, interval, &last));
        assert_eq!(last.load(Ordering::Acquire), 10);

        // Within interval: never fires.
        assert!(!claim_periodic_forced_trim_slot(609, interval, &last));
        assert_eq!(last.load(Ordering::Acquire), 10);

        // At interval boundary: fires exactly once and advances timestamp.
        assert!(claim_periodic_forced_trim_slot(610, interval, &last));
        assert_eq!(last.load(Ordering::Acquire), 610);

        // Immediate repeat at same timestamp: suppressed cleanly (no thundering herd).
        assert!(!claim_periodic_forced_trim_slot(610, interval, &last));
        assert!(!claim_periodic_forced_trim_slot(1209, interval, &last));

        // Next 10-minute boundary: fires cleanly again.
        assert!(claim_periodic_forced_trim_slot(1210, interval, &last));
        assert_eq!(last.load(Ordering::Acquire), 1210);

        // Smoke-check `maybe_periodic_active_memory_trim` against a live SQLite store.
        let store = StateStore::open_in_memory().unwrap();
        let _ = maybe_periodic_active_memory_trim(&store);
    }

    #[test]
    fn test_maybe_periodic_active_memory_trim_evicts_idle_chunk_buffers_immediately() {
        let _pool_guard = crate::transfers::lock_chunk_pool_for_test();
        let _ = crate::transfers::clear_chunk_buffer_pool();
        let store = StateStore::open_in_memory().unwrap();
        // Prime the forced-trim clock so `periodic_due` is false during this assertion.
        let _ =
            maybe_periodic_active_memory_trim_with_idle_window(&store, Duration::from_secs(3600));
        // Recycle a pooled chunk buffer (`>= MIN_POOLED_CHUNK_BUFFER_BYTES`) and verify periodic
        // active memory trim reclaims it once idle without waiting for the 10-minute forced-trim interval.
        crate::transfers::recycle_chunk_bytes_to_pool(bytes::Bytes::from(vec![0u8; 512 * 1024]));
        assert!(crate::transfers::chunk_buffer_pool_stats().0 >= 1);
        assert!(
            maybe_periodic_active_memory_trim_with_idle_window(&store, Duration::ZERO),
            "periodic active memory trim must reclaim idle pooled chunk buffers and run trim"
        );
        assert_eq!(crate::transfers::chunk_buffer_pool_stats(), (0, 0));
    }
}

#[cfg(test)]
mod tests;
