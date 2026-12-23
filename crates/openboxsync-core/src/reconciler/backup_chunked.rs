use super::executor::{
    execute_single_transfer_action, is_folder_not_empty_error, DeferredHeavySliceSink,
    DeferredHeavyUploadTask, DirtyNameMapTracker, FolderMapScope, RejectedScope,
    TransferOutcomeKind, UPLOAD_DB_BATCH_FLUSH_INTERVAL, UPLOAD_DB_BATCH_MAX_ITEMS,
    UPLOAD_HEARTBEAT_LOG_INTERVAL, UPLOAD_HEARTBEAT_LOG_ITEMS,
};
use super::planner::{
    coalesce_rel_prefixes, is_equal_or_under_any_prefix, normalize_local_rel_path, parent_rel_of,
    remote_snapshot_from_tracked,
};
use super::scanner::{
    extract_dev_ino, ignore_for_rel_prefix, probe_or_scan_small_subtree_with_parent_ignore,
    probe_subtree_exceeds_limit, scan_local_direct_children_checked_with_policy_lookup,
    scan_local_direct_children_with_parent_ignore_and_policy,
    scan_local_subtree_checked_with_policy_and_lookup_and_progress, SubtreeProbeResult,
};
use super::*;
use crate::safe_namemap::{is_reserved_namemap_filename, IncompatibleNamePolicy};
use crate::split_backup::OversizedFilePolicy;
use std::collections::VecDeque;
use tokio::task::JoinSet;

pub(super) const BACKUP_CHECKPOINT_ROOT_FILES_UNIT: &str = "__root_files__";

/// Persistent SQLite `meta` key storing incremental top-level subtree completion progress
/// for large `BackupUploadOnly` roots so restarts skip already-completed subtrees cleanly.
pub fn backup_checkpoint_meta_key(sync_root_id: i64) -> String {
    format!("backup_scan_checkpoint:{sync_root_id}")
}

/// Clears any persisted incremental backup checkpoint for `sync_root_id` (used when a root's
/// local directory changes, sync mode switches, or a root-wide ignore relaxation occurs).
pub fn clear_backup_scan_checkpoint(store: &StateStore, sync_root_id: i64) {
    let _ = store.delete_meta(&backup_checkpoint_meta_key(sync_root_id));
}

/// Selectively invalidates only the top-level checkpoint units touched by `affected_prefixes`
/// (e.g. after relaxing an ignore rule), preserving progress on unrelated sibling folders while
/// guaranteeing newly un-ignored paths are scanned on the next backup pass.
///
/// When `affected_prefixes` is empty or contains `""`, clears the entire checkpoint.
pub fn invalidate_backup_checkpoint_for_prefixes(
    store: &StateStore,
    sync_root_id: i64,
    affected_prefixes: &[String],
) {
    let key = backup_checkpoint_meta_key(sync_root_id);
    if affected_prefixes.is_empty()
        || affected_prefixes
            .iter()
            .any(|p| normalize_local_rel_path(p).is_empty())
    {
        let _ = store.delete_meta(&key);
        return;
    }
    let Ok(Some(raw)) = store.get_meta(&key) else {
        return;
    };
    let Ok(mut ckpt) = serde_json::from_str::<BackupScanCheckpoint>(&raw) else {
        let _ = store.delete_meta(&key);
        return;
    };
    let mut touched_units: HashSet<String> = HashSet::new();
    let mut touched_root_files = false;
    for raw_pfx in affected_prefixes {
        let norm = normalize_local_rel_path(raw_pfx);
        if norm.is_empty() {
            let _ = store.delete_meta(&key);
            return;
        }
        match norm.split_once('/') {
            Some((top, _)) => {
                touched_units.insert(top.to_string());
            }
            None => {
                // Single-segment prefix could be either a top-level folder or a root-level file.
                touched_units.insert(norm);
                touched_units.insert(BACKUP_CHECKPOINT_ROOT_FILES_UNIT.to_string());
                touched_root_files = true;
            }
        }
    }
    let prev_len = ckpt.completed_units.len();
    ckpt.completed_units.retain(|u| !touched_units.contains(u));
    let mut changed = ckpt.completed_units.len() != prev_len;
    if ckpt
        .active_unit
        .as_deref()
        .is_some_and(|u| touched_units.contains(u))
    {
        ckpt.active_unit = None;
        ckpt.active_unit_dir_cursor = None;
        ckpt.active_unit_cursor_children_pending = false;
        ckpt.active_flat_dir = None;
        ckpt.active_flat_file_cursor = None;
        ckpt.active_unit_uploads = 0;
        changed = true;
    }
    if touched_root_files && ckpt.active_flat_dir.as_deref() == Some("") {
        ckpt.active_flat_dir = None;
        ckpt.active_flat_file_cursor = None;
        changed = true;
    }
    if changed {
        if ckpt.completed_units.is_empty()
            && ckpt.active_unit.is_none()
            && ckpt.active_flat_dir.is_none()
        {
            let _ = store.delete_meta(&key);
        } else if let Ok(json) = serde_json::to_string(&ckpt) {
            let _ = store.set_meta(&key, &json);
        }
    }
}

/// Compact progress summary read from a root's persisted incremental backup scan checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BackupCheckpointProgress {
    pub completed_units: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_units: Option<usize>,
    /// Currently streaming top-level folder (or `"root files"` for top-level files).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_unit: Option<String>,
    /// Cumulative files uploaded inside `active_unit` so far during this scan pass.
    #[serde(default)]
    pub active_unit_uploads: usize,
}

/// Reads incremental backup scan checkpoint progress (including active large-folder name and
/// uploaded file count) for `sync_root_id`, if a checkpoint is currently active.
pub fn read_backup_checkpoint_progress(
    store: &StateStore,
    sync_root_id: i64,
) -> Option<BackupCheckpointProgress> {
    let raw = store
        .get_meta(&backup_checkpoint_meta_key(sync_root_id))
        .ok()??;
    let ckpt = serde_json::from_str::<BackupScanCheckpoint>(&raw).ok()?;
    let completed_units = ckpt.completed_units.len();
    let total_units = ckpt.total_units.map(|t| t.max(completed_units));
    let active_unit = ckpt.active_unit.and_then(|u| {
        let trimmed = u.trim();
        if trimmed.is_empty() {
            None
        } else if trimmed == BACKUP_CHECKPOINT_ROOT_FILES_UNIT {
            Some("root files".to_string())
        } else {
            Some(trimmed.to_string())
        }
    });
    Some(BackupCheckpointProgress {
        completed_units,
        total_units,
        active_unit,
        active_unit_uploads: ckpt.active_unit_uploads,
    })
}

/// Reads path-free `(completed_units, total_units)` progress from a root's persisted
/// incremental backup scan checkpoint, if one is currently active.
pub fn read_backup_checkpoint_unit_progress(
    store: &StateStore,
    sync_root_id: i64,
) -> Option<(usize, Option<usize>)> {
    let prog = read_backup_checkpoint_progress(store, sync_root_id)?;
    Some((prog.completed_units, prog.total_units))
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub(super) struct BackupScanCheckpoint {
    pub(super) completed_units: Vec<String>,
    pub(super) started_at: String,
    /// Total top-level units (`__root_files__` + top-level folders) known for this pass.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) total_units: Option<usize>,
    /// Currently streaming top-level unit (only set while a large top-level folder is split
    /// across multiple subtrees / rolling windows so restarts resume mid-unit cleanly).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) active_unit: Option<String>,
    /// Last completed directory path (in component-sorted DFS order) inside `active_unit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) active_unit_dir_cursor: Option<String>,
    /// When `true`, `active_unit_dir_cursor`'s own direct files & missing direct subfolders
    /// have completed, while its child subdirectories still remain to be visited.
    #[serde(default, skip_serializing_if = "is_false")]
    pub(super) active_unit_cursor_children_pending: bool,
    /// Directory currently streaming direct files in rolling windows (`""` = root files).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) active_flat_dir: Option<String>,
    /// Last completed direct file `name` (basename) inside `active_flat_dir`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) active_flat_file_cursor: Option<String>,
    /// Cumulative uploads completed so far inside `active_unit` (preserved across cooperative
    /// time-slice yields and restarts so heartbeat telemetry stays monotonic).
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub(super) active_unit_uploads: usize,
}

pub(super) fn is_false(v: &bool) -> bool {
    !*v
}

pub(super) fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

/// Compares two normalized relative paths segment-by-segment so pre-order DFS with sorted
/// directory names visits folders in strictly monotonic order (avoiding byte-order inversions
/// such as `"a-2" < "a/x"` because `'-' < '/'`).
pub(super) fn cmp_rel_path_components(a: &str, b: &str) -> std::cmp::Ordering {
    let mut ia = a.split('/').filter(|s| !s.is_empty());
    let mut ib = b.split('/').filter(|s| !s.is_empty());
    loop {
        match (ia.next(), ib.next()) {
            (Some(sa), Some(sb)) => {
                let ord = sa.cmp(sb);
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
            (None, None) => return std::cmp::Ordering::Equal,
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
        }
    }
}

pub(super) fn is_strict_ancestor_rel(ancestor: &str, descendant: &str) -> bool {
    if ancestor.is_empty() {
        return !descendant.is_empty();
    }
    descendant
        .strip_prefix(ancestor)
        .is_some_and(|rest| rest.starts_with('/'))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BackupResumeDirAction {
    SkipAll,
    DescendChildrenOnly,
    ProcessNormally,
}

pub(super) fn classify_backup_resume_dir(
    dir_rel: &str,
    cursor: Option<&str>,
    children_pending: bool,
) -> BackupResumeDirAction {
    let Some(cur) = cursor else {
        return BackupResumeDirAction::ProcessNormally;
    };
    if is_strict_ancestor_rel(dir_rel, cur) {
        return BackupResumeDirAction::DescendChildrenOnly;
    }
    if dir_rel == cur {
        return if children_pending {
            BackupResumeDirAction::DescendChildrenOnly
        } else {
            BackupResumeDirAction::SkipAll
        };
    }
    if cmp_rel_path_components(dir_rel, cur) == std::cmp::Ordering::Less {
        BackupResumeDirAction::SkipAll
    } else {
        BackupResumeDirAction::ProcessNormally
    }
}

pub(super) const MAX_COALESCED_SMALL_PREFIXES: usize = 128;
pub(super) const MAX_COALESCED_SMALL_BATCH_ENTRIES: usize = 1_024;
pub(super) const MAX_COALESCED_SMALL_BATCH_BYTES: u64 = 512 * 1024 * 1024;
pub(super) const MAX_BACKUP_FLAT_DIR_WINDOW_ENTRIES: usize = 1_024;
pub(super) const MAX_QUEUED_HEAVY_TRANSFERS: usize = 512;
pub(super) const BACKUP_CHECKPOINT_SAVE_INTERVAL: Duration = Duration::from_secs(5);
pub(super) const BACKUP_CHECKPOINT_SAVE_ACTION_THRESHOLD: usize = 64;
pub(super) const BACKUP_UNCHANGED_TOP_UNIT_CHECKPOINT_BATCH: usize = 64;
pub(super) const LAST_SYNC_CHECKPOINT_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
const MIN_FLAT_DIR_QUEUE_SHRINK_CAPACITY: usize = 4_096;

/// Returns `true` when enough new uploads (`>= UPLOAD_HEARTBEAT_LOG_ITEMS`) or wall-clock time
/// (`>= UPLOAD_HEARTBEAT_LOG_INTERVAL` with at least one upload) have elapsed since the previous
/// `INFO` progress heartbeat.
#[inline]
fn should_emit_upload_heartbeat(uploads_since_hb: usize, elapsed: Duration) -> bool {
    uploads_since_hb >= UPLOAD_HEARTBEAT_LOG_ITEMS
        || (uploads_since_hb > 0 && elapsed >= UPLOAD_HEARTBEAT_LOG_INTERVAL)
}

/// Converts a sorted directory file list into a streaming `VecDeque`, dropping any already-
/// checkpointed `<= prev_name_bound` prefix immediately on resume so processed entries do not
/// linger in memory while the rest of a huge flat directory uploads.
fn take_remaining_windowed_dir_files(
    mut dir_files: Vec<LocalSnapshotEntry>,
    prev_name_bound: Option<&str>,
) -> (VecDeque<LocalSnapshotEntry>, usize) {
    dir_files.sort_by(|a, b| a.name.cmp(&b.name));
    let resume_skip = match prev_name_bound {
        Some(cur) => dir_files.partition_point(|e| e.name.as_str() <= cur),
        None => 0,
    };
    if resume_skip == 0 {
        (VecDeque::from(dir_files), 0)
    } else {
        let mut remaining = VecDeque::with_capacity(dir_files.len().saturating_sub(resume_skip));
        remaining.extend(dir_files.drain(resume_skip..));
        drop(dir_files);
        (remaining, resume_skip)
    }
}

/// Reclaims excess backing-array capacity from the remaining flat-directory queue once at least
/// half of a large (`>= 4,096` slots) buffer has been drained, giving `O(N)` amortized total work
/// while releasing heap memory steadily across multi-hour directories.
fn maybe_shrink_remaining_dir_files(remaining: &mut VecDeque<LocalSnapshotEntry>) {
    let cap = remaining.capacity();
    if cap >= MIN_FLAT_DIR_QUEUE_SHRINK_CAPACITY && remaining.len().saturating_mul(2) <= cap {
        remaining.shrink_to_fit();
    }
}

#[derive(Default)]
pub(super) struct SmallSubtreeCoalesceBatch {
    pub(super) prefixes: Vec<String>,
    pub(super) baseline: Vec<TrackedItem>,
    pub(super) entries: Vec<LocalSnapshotEntry>,
    pub(super) case_collisions: Vec<CaseCollisionWarning>,
    pub(super) invalid_names: Vec<InvalidNameWarning>,
    pub(super) unreadable_prefixes: Vec<String>,
    pub(super) total_cost: usize,
    pub(super) total_bytes: u64,
    pub(super) pre_untracked: usize,
    pub(super) last_dir_rel: Option<String>,
}

struct PendingCheckpointSlice {
    slice_id: u64,
    cursor_after: BackupScanCheckpoint,
    remaining_heavy: usize,
}

/// Cross-slice heavy-lane (`>= 20 MiB`) upload pipeline for streaming `BackupUploadOnly` runs.
///
/// Decouples multi-gigabyte chunked uploads from fast-lane (`< 20 MiB`) batches and directory scans
/// so all 4 fast-lane workers and 4 heavy-lane workers stay saturated concurrently, while advancing
/// the persisted SQLite `BackupScanCheckpoint` strictly in contiguous FIFO slice completion order.
pub(super) struct BackupHeavyTransferPipeline {
    root_id: i64,
    root_name: String,
    root_sync_mode: SyncMode,
    oversized_policy: OversizedFilePolicy,
    name_policy: IncompatibleNamePolicy,
    guard_reserved_namemap: bool,
    yield_probe: Option<BackupYieldProbe>,
    root_box_folder_id: Arc<str>,
    root_dir: Arc<Path>,
    trust_inodes: bool,
    next_slice_id: u64,
    durable_ckpt: BackupScanCheckpoint,
    pending_slices: VecDeque<PendingCheckpointSlice>,
    queued_heavy: VecDeque<(u64, DeferredHeavyUploadTask)>,
    in_flight: JoinSet<(u64, Result<TransferOutcomeKind, ReconcileError>)>,
    pipeline_cancel: CancelSignal,
    _cancel_forwarder: Option<AbortHandleOnDrop>,
    max_heavy_spawned: usize,
    heavy_enqueued: Arc<AtomicUsize>,
    heavy_completed: Arc<AtomicUsize>,
    had_active_heavy_since_pool_trim: bool,
    pending_upload_items: Vec<TrackedItem>,
    pending_upload_activities: Vec<NewActivityEntry>,
    pending_clear_rejected: Vec<String>,
    dirty_namemap_parents: DirtyNameMapTracker,
    last_upload_flush: std::time::Instant,
    last_ckpt_save: std::time::Instant,
    ckpt_dirty: bool,
    actions_since_ckpt: usize,
    total_actions_observed: usize,
    actions_at_last_sync_refresh: usize,
    last_sync_meta_refresh: Option<std::time::Instant>,
    consecutive_outage_errors: usize,
    saw_external_cancel: bool,
    db_flush_failed: bool,
    first_fatal_err: Option<ReconcileError>,
    completed_totals: SyncRunTotals,
    saw_rejected: bool,
}

impl BackupHeavyTransferPipeline {
    pub(super) fn new(
        engine: &SyncEngine,
        root: &SyncRoot,
        root_dir: &Path,
        trust_inodes: bool,
        initial_ckpt: BackupScanCheckpoint,
        yield_probe: Option<&BackupYieldProbe>,
        ext_cancel: Option<&CancelSignal>,
    ) -> Self {
        let oversized_policy = if root.sync_mode == SyncMode::BackupUploadOnly {
            engine
                .store
                .get_root_oversized_file_policy(root.id)
                .unwrap_or_default()
        } else {
            OversizedFilePolicy::Skip
        };
        let name_policy = if root.sync_mode == SyncMode::BackupUploadOnly {
            engine
                .store
                .get_root_incompatible_name_policy(root.id)
                .unwrap_or_default()
        } else {
            IncompatibleNamePolicy::Skip
        };
        let guard_reserved_namemap = root.sync_mode == SyncMode::BackupUploadOnly
            && (name_policy.is_safe_map()
                || engine
                    .store
                    .has_mapped_names_for_root(root.id)
                    .unwrap_or(false));
        let pipeline_cancel = CancelSignal::new();
        let cancel_forwarder = ext_cancel.map(|ext| {
            if ext.is_cancelled() {
                pipeline_cancel.cancel();
                AbortHandleOnDrop(None)
            } else {
                let ext_c = ext.clone();
                let pc_c = pipeline_cancel.clone();
                AbortHandleOnDrop(Some(tokio::spawn(async move {
                    ext_c.cancelled().await;
                    pc_c.cancel();
                })))
            }
        });
        let now = std::time::Instant::now();
        let max_heavy_spawned = engine
            .executor
            .config()
            .heavy_lane_workers
            .max(1)
            .saturating_mul(2);
        Self {
            root_id: root.id,
            root_name: root.name.clone(),
            root_sync_mode: root.sync_mode,
            oversized_policy,
            name_policy,
            guard_reserved_namemap,
            yield_probe: yield_probe.cloned(),
            root_box_folder_id: Arc::from(root.box_folder_id.as_str()),
            root_dir: Arc::from(root_dir),
            trust_inodes,
            next_slice_id: 1,
            durable_ckpt: initial_ckpt,
            pending_slices: VecDeque::new(),
            queued_heavy: VecDeque::new(),
            in_flight: JoinSet::new(),
            pipeline_cancel,
            _cancel_forwarder: cancel_forwarder,
            max_heavy_spawned,
            heavy_enqueued: Arc::new(AtomicUsize::new(0)),
            heavy_completed: Arc::new(AtomicUsize::new(0)),
            had_active_heavy_since_pool_trim: false,
            pending_upload_items: Vec::with_capacity(UPLOAD_DB_BATCH_MAX_ITEMS),
            pending_upload_activities: Vec::with_capacity(UPLOAD_DB_BATCH_MAX_ITEMS),
            pending_clear_rejected: Vec::new(),
            dirty_namemap_parents: DirtyNameMapTracker::new(root.id),
            last_upload_flush: now,
            last_ckpt_save: now,
            ckpt_dirty: false,
            actions_since_ckpt: 0,
            total_actions_observed: 0,
            actions_at_last_sync_refresh: 0,
            last_sync_meta_refresh: None,
            consecutive_outage_errors: 0,
            saw_external_cancel: false,
            db_flush_failed: false,
            first_fatal_err: None,
            completed_totals: SyncRunTotals::default(),
            saw_rejected: false,
        }
    }

    pub(super) fn durable_ckpt(&self) -> &BackupScanCheckpoint {
        &self.durable_ckpt
    }

    pub(super) fn take_totals_into(
        &mut self,
        dst: &mut SyncRunTotals,
        root_may_have_rejected: &mut bool,
    ) {
        let taken = std::mem::take(&mut self.completed_totals);
        dst.actions_executed += taken.actions_executed;
        dst.uploads += taken.uploads;
        dst.downloads += taken.downloads;
        dst.remote_moves += taken.remote_moves;
        dst.local_moves += taken.local_moves;
        dst.remote_deletes += taken.remote_deletes;
        dst.local_deletes += taken.local_deletes;
        dst.small_conflicts_resolved += taken.small_conflicts_resolved;
        dst.large_conflicts_flagged += taken.large_conflicts_flagged;
        dst.read_only_preserved += taken.read_only_preserved;
        dst.read_only_restored += taken.read_only_restored;
        dst.uploads_rejected += taken.uploads_rejected;
        dst.case_collisions_skipped += taken.case_collisions_skipped;
        if self.saw_rejected {
            *root_may_have_rejected = true;
        }
    }

    fn clear_unstarted_queued_heavy(&mut self) {
        let dropped = self.queued_heavy.len();
        if dropped > 0 {
            self.queued_heavy.clear();
            self.heavy_enqueued.fetch_sub(dropped, Ordering::Relaxed);
        }
    }

    fn did_yield(&self) -> bool {
        self.yield_probe
            .as_ref()
            .is_some_and(BackupYieldProbe::did_yield)
    }

    fn pump_spawns(&mut self, engine: &SyncEngine, progress: Option<&SyncProgressCallback>) {
        if self.pipeline_cancel.is_cancelled()
            || self.first_fatal_err.is_some()
            || self.saw_external_cancel
            || self.did_yield()
        {
            return;
        }
        while self.in_flight.len() < self.max_heavy_spawned {
            let Some((slice_id, task)) = self.queued_heavy.pop_front() else {
                break;
            };
            self.had_active_heavy_since_pool_trim = true;
            let action_label = match &task.action {
                SyncAction::UploadNewFile { local }
                | SyncAction::UploadFileVersion { local, .. } => {
                    format!("Uploading {}", local.rel_path)
                }
                _ => "Uploading large file".to_string(),
            };
            let exec = engine.executor.clone();
            let client = engine.client.clone();
            let store = Arc::clone(&engine.store);
            let transfer_cfg = engine.transfer_config.clone();
            let policy = engine.policy.clone();
            let root_id = self.root_id;
            let root_sync_mode = self.root_sync_mode;
            let oversized_policy = self.oversized_policy;
            let name_policy = self.name_policy;
            let guard_reserved_namemap = self.guard_reserved_namemap;
            let yield_probe_c = self.yield_probe.clone();
            let root_box_folder_id = Arc::clone(&self.root_box_folder_id);
            let root_dir = Arc::clone(&self.root_dir);
            let trust_inodes = self.trust_inodes;
            let local_write_hook = engine.local_write_hook.clone();
            let cancel_c = self.pipeline_cancel.clone();
            let progress_c = progress.cloned();
            let heavy_enq_c = Arc::clone(&self.heavy_enqueued);
            let heavy_done_c = Arc::clone(&self.heavy_completed);

            self.in_flight.spawn(async move {
                let cancel_for_lane = cancel_c.clone();
                let res = exec
                    .run_in_lane_cancellable(
                        TransferLane::Heavy,
                        Some(&cancel_for_lane),
                        || ReconcileError::Cancelled,
                        async move {
                            if cancel_c.is_cancelled() {
                                return Err(ReconcileError::Cancelled);
                            }
                            if yield_probe_c
                                .as_ref()
                                .is_some_and(BackupYieldProbe::did_yield)
                            {
                                return Ok(TransferOutcomeKind::YieldedSplitBackup);
                            }
                            let done_start = heavy_done_c.load(Ordering::Relaxed);
                            let tot_start = heavy_enq_c.load(Ordering::Relaxed).max(done_start + 1);
                            emit_progress(
                                progress_c.as_ref(),
                                action_label.clone(),
                                Some(done_start),
                                Some(tot_start),
                            );
                            let out = execute_single_transfer_action(
                                &client,
                                &store,
                                &transfer_cfg,
                                &policy,
                                root_id,
                                root_sync_mode,
                                &root_box_folder_id,
                                &root_dir,
                                &task.folder_map,
                                &task.rejected_file_rels,
                                trust_inodes,
                                local_write_hook.as_ref(),
                                oversized_policy,
                                name_policy,
                                guard_reserved_namemap,
                                Some(&cancel_c),
                                yield_probe_c.as_ref(),
                                task.action,
                            )
                            .await;
                            let done_after = heavy_done_c.fetch_add(1, Ordering::Relaxed) + 1;
                            let tot_after = heavy_enq_c.load(Ordering::Relaxed).max(done_after);
                            emit_progress(
                                progress_c.as_ref(),
                                action_label,
                                Some(done_after),
                                Some(tot_after),
                            );
                            out
                        },
                    )
                    .await;
                (slice_id, res)
            });
        }
    }

    fn flush_pending_db(&mut self, engine: &SyncEngine) -> Result<(), DbError> {
        if !self.pending_upload_items.is_empty() || !self.pending_upload_activities.is_empty() {
            let should_refresh_last_sync = self
                .last_sync_meta_refresh
                .is_none_or(|t| t.elapsed() >= LAST_SYNC_CHECKPOINT_REFRESH_INTERVAL);
            let refresh_ts = should_refresh_last_sync
                .then(|| Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
            match engine.store.bulk_record_uploaded_items_with_last_sync(
                &self.pending_upload_items,
                &self.pending_upload_activities,
                refresh_ts.as_deref(),
            ) {
                Ok(()) => {
                    if should_refresh_last_sync {
                        self.actions_at_last_sync_refresh = self.total_actions_observed;
                        self.last_sync_meta_refresh = Some(std::time::Instant::now());
                    }
                    self.pending_upload_items.clear();
                    self.pending_upload_activities.clear();
                    self.last_upload_flush = std::time::Instant::now();
                }
                Err(db_err) => {
                    // Never clear `pending_upload_items` on DB failure, and prevent any
                    // subsequent checkpoint advance or persistence past unflushed rows.
                    self.db_flush_failed = true;
                    self.pipeline_cancel.cancel();
                    return Err(db_err);
                }
            }
        }
        if !self.pending_clear_rejected.is_empty() {
            let _ = engine
                .store
                .bulk_delete_rejected_uploads(self.root_id, &self.pending_clear_rejected);
            self.pending_clear_rejected.clear();
        }
        Ok(())
    }

    fn handle_join_error(&mut self, join_err: tokio::task::JoinError) {
        let err = if join_err.is_panic() {
            tracing::error!(
                root = %self.root_name,
                error = %join_err,
                "heavy backup transfer worker task panicked; aborting pipeline"
            );
            ReconcileError::Io(io::Error::other(format!(
                "heavy backup transfer worker task panicked: {join_err}"
            )))
        } else {
            tracing::warn!(
                root = %self.root_name,
                error = %join_err,
                "heavy backup transfer worker task aborted unexpectedly; cancelling pipeline"
            );
            ReconcileError::Io(io::Error::other(format!(
                "heavy backup transfer worker task aborted: {join_err}"
            )))
        };
        if self.first_fatal_err.is_none() {
            self.first_fatal_err = Some(err);
        }
        self.pipeline_cancel.cancel();
        self.clear_unstarted_queued_heavy();
    }

    /// Releases recycled `8 MiB` chunk upload buffers and triggers cross-thread mimalloc purging
    /// the moment a heavy-lane burst finishes draining to zero active/queued tasks — preventing
    /// pooled buffers from remaining pinned in RSS during subsequent hours of small-file syncing.
    fn release_pools_if_heavy_drained_idle(&mut self) {
        if self.had_active_heavy_since_pool_trim
            && self.in_flight.is_empty()
            && self.queued_heavy.is_empty()
        {
            self.had_active_heavy_since_pool_trim = false;
            release_idle_transfer_pools_and_trim_heap();
        }
    }

    fn handle_joined_result(
        &mut self,
        engine: &SyncEngine,
        slice_id: u64,
        res: Result<TransferOutcomeKind, ReconcileError>,
        ext_cancel: Option<&CancelSignal>,
    ) {
        match res {
            Err(err) if is_api_cancelled_error(&err) => {
                if !matches!(err, ReconcileError::Cancelled)
                    || ext_cancel.is_some_and(CancelSignal::is_cancelled)
                {
                    self.saw_external_cancel = true;
                    self.pipeline_cancel.cancel();
                }
            }
            Err(err) => {
                if is_immediate_batch_abort_error(&err) {
                    tracing::warn!(
                        root = %self.root_name,
                        error = %err,
                        "aborting heavy backup pipeline after non-recoverable auth/database/safety error"
                    );
                    self.pipeline_cancel.cancel();
                } else if is_outage_streak_error(&err) {
                    self.consecutive_outage_errors += 1;
                    if self.consecutive_outage_errors >= CONSECUTIVE_OUTAGE_ERRORS_ABORT_THRESHOLD {
                        tracing::warn!(
                            root = %self.root_name,
                            consecutive_errors = self.consecutive_outage_errors,
                            error = %err,
                            "aborting heavy backup pipeline after consecutive network/server failures"
                        );
                        self.pipeline_cancel.cancel();
                    }
                }
                if self.first_fatal_err.is_none() {
                    self.first_fatal_err = Some(err);
                }
            }
            Ok(kind) => {
                self.consecutive_outage_errors = 0;
                if !matches!(kind, TransferOutcomeKind::YieldedSplitBackup) {
                    if let Ok(idx) = self
                        .pending_slices
                        .binary_search_by_key(&slice_id, |s| s.slice_id)
                    {
                        self.pending_slices[idx].remaining_heavy =
                            self.pending_slices[idx].remaining_heavy.saturating_sub(1);
                    }
                }
                match kind {
                    TransferOutcomeKind::Uploaded {
                        namemap_dirty_parent,
                    } => {
                        self.completed_totals.uploads += 1;
                        self.completed_totals.actions_executed += 1;
                        self.actions_since_ckpt += 1;
                        self.total_actions_observed += 1;
                        if let Some((pid, prel)) = namemap_dirty_parent {
                            self.dirty_namemap_parents.mark(&engine.store, pid, prel);
                        }
                    }
                    TransferOutcomeKind::UploadedBatched {
                        tracked,
                        activity,
                        clear_rejected_rel,
                        namemap_dirty_parent,
                    } => {
                        self.completed_totals.uploads += 1;
                        self.completed_totals.actions_executed += 1;
                        self.actions_since_ckpt += 1;
                        self.total_actions_observed += 1;
                        if let Some((pid, prel)) = namemap_dirty_parent {
                            self.dirty_namemap_parents.mark(&engine.store, pid, prel);
                        }
                        self.pending_upload_items.push(*tracked);
                        self.pending_upload_activities.push(*activity);
                        if let Some(rej_rel) = clear_rejected_rel {
                            self.pending_clear_rejected.push(rej_rel);
                        }
                        if self.pending_upload_items.len() >= UPLOAD_DB_BATCH_MAX_ITEMS
                            || self.last_upload_flush.elapsed() >= UPLOAD_DB_BATCH_FLUSH_INTERVAL
                        {
                            if let Err(db_err) = self.flush_pending_db(engine) {
                                if self.first_fatal_err.is_none() {
                                    self.first_fatal_err = Some(ReconcileError::Db(db_err));
                                }
                            }
                        }
                    }
                    TransferOutcomeKind::UploadRejected => {
                        self.completed_totals.uploads_rejected += 1;
                        self.saw_rejected = true;
                    }
                    TransferOutcomeKind::AdoptedExisting {
                        namemap_dirty_parent,
                    } => {
                        self.completed_totals.actions_executed += 1;
                        self.actions_since_ckpt += 1;
                        self.total_actions_observed += 1;
                        if let Some((pid, prel)) = namemap_dirty_parent {
                            self.dirty_namemap_parents.mark(&engine.store, pid, prel);
                        }
                    }
                    TransferOutcomeKind::SkippedTransientLocal => {}
                    TransferOutcomeKind::YieldedSplitBackup => {
                        self.clear_unstarted_queued_heavy();
                        if let Some(ref p) = self.yield_probe {
                            p.mark_yielded();
                        }
                    }
                    TransferOutcomeKind::Downloaded
                    | TransferOutcomeKind::SmallConflictResolved { .. }
                    | TransferOutcomeKind::LargeConflictFlagged
                    | TransferOutcomeKind::ReadOnlyPreserved => {
                        self.completed_totals.actions_executed += 1;
                        self.total_actions_observed += 1;
                    }
                }
            }
        }
    }

    fn persist_dirty_namemap_parents_best_effort(&mut self, engine: &SyncEngine) {
        self.dirty_namemap_parents
            .persist_all_best_effort(&engine.store);
    }

    async fn flush_dirty_namemap_parents_now(
        &mut self,
        engine: &SyncEngine,
        ext_cancel: Option<&CancelSignal>,
    ) -> Result<(), ReconcileError> {
        if self.dirty_namemap_parents.is_empty() {
            return Ok(());
        }
        if self.pipeline_cancel.is_cancelled()
            || self.saw_external_cancel
            || ext_cancel.is_some_and(CancelSignal::is_cancelled)
        {
            self.persist_dirty_namemap_parents_best_effort(engine);
            return Ok(());
        }
        let dirty = self.dirty_namemap_parents.take_all();
        let rej = engine
            .flush_dirty_namemap_parents(self.root_id, &self.root_dir, dirty, ext_cancel)
            .await?;
        if rej > 0 {
            self.completed_totals.uploads_rejected += rej;
            self.saw_rejected = true;
        }
        Ok(())
    }

    async fn advance_contiguous_cursor(
        &mut self,
        engine: &SyncEngine,
        ckpt_key: Option<&str>,
        force_save: bool,
        ext_cancel: Option<&CancelSignal>,
    ) -> Result<(), ReconcileError> {
        if self.db_flush_failed {
            return Ok(());
        }
        let has_ready_slices = self
            .pending_slices
            .front()
            .is_some_and(|front| front.remaining_heavy == 0);
        let save_due = (self.ckpt_dirty || has_ready_slices)
            && (force_save
                || self.actions_since_ckpt >= BACKUP_CHECKPOINT_SAVE_ACTION_THRESHOLD
                || self.last_ckpt_save.elapsed() >= BACKUP_CHECKPOINT_SAVE_INTERVAL);

        // Flush pending `tracked_items` rows BEFORE advancing `durable_ckpt` or persisting any
        // checkpoint so SQLite and the durable scan cursor can never drift on DB flush failure.
        if force_save || save_due || (has_ready_slices && !self.pending_upload_items.is_empty()) {
            if let Err(db_err) = self.flush_pending_db(engine) {
                if self.first_fatal_err.is_none() {
                    self.first_fatal_err = Some(ReconcileError::Db(db_err));
                }
                return Ok(());
            }
        }

        let mut advanced = false;
        while self
            .pending_slices
            .front()
            .is_some_and(|front| front.remaining_heavy == 0)
        {
            if let Some(done) = self.pending_slices.pop_front() {
                self.durable_ckpt = done.cursor_after;
                advanced = true;
            }
        }
        if advanced {
            self.ckpt_dirty = true;
        }
        if self.ckpt_dirty
            && (force_save
                || self.actions_since_ckpt >= BACKUP_CHECKPOINT_SAVE_ACTION_THRESHOLD
                || self.last_ckpt_save.elapsed() >= BACKUP_CHECKPOINT_SAVE_INTERVAL)
        {
            self.flush_dirty_namemap_parents_now(engine, ext_cancel)
                .await?;
            engine.save_backup_checkpoint(ckpt_key, &self.durable_ckpt)?;
            self.maybe_refresh_persisted_last_sync(engine, force_save);
            self.ckpt_dirty = false;
            self.actions_since_ckpt = 0;
            self.last_ckpt_save = std::time::Instant::now();
        } else if force_save {
            self.flush_dirty_namemap_parents_now(engine, ext_cancel)
                .await?;
            self.maybe_refresh_persisted_last_sync(engine, true);
        }
        Ok(())
    }

    fn maybe_refresh_persisted_last_sync(&mut self, engine: &SyncEngine, force: bool) {
        if self.total_actions_observed > self.actions_at_last_sync_refresh
            && (force
                || self
                    .last_sync_meta_refresh
                    .is_none_or(|t| t.elapsed() >= LAST_SYNC_CHECKPOINT_REFRESH_INTERVAL))
        {
            let now_ts = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            let _ = engine.store.set_persisted_last_sync_at(&now_ts);
            self.actions_at_last_sync_refresh = self.total_actions_observed;
            self.last_sync_meta_refresh = Some(std::time::Instant::now());
        }
    }

    async fn poll_completed_nonblocking(
        &mut self,
        engine: &SyncEngine,
        ckpt_key: Option<&str>,
        ext_cancel: Option<&CancelSignal>,
    ) -> Result<(), ReconcileError> {
        while let Some(joined) = self.in_flight.try_join_next() {
            match joined {
                Ok((slice_id, res)) => {
                    self.handle_joined_result(engine, slice_id, res, ext_cancel);
                }
                Err(join_err) => {
                    self.handle_join_error(join_err);
                }
            }
        }
        self.advance_contiguous_cursor(engine, ckpt_key, false, ext_cancel)
            .await?;
        self.release_pools_if_heavy_drained_idle();
        Ok(())
    }

    async fn check_error_and_unwind_if_needed(
        &mut self,
        engine: &SyncEngine,
        ckpt_key: Option<&str>,
        ext_cancel: Option<&CancelSignal>,
    ) -> Result<(), ReconcileError> {
        if !self.saw_external_cancel
            && self.first_fatal_err.is_none()
            && !ext_cancel.is_some_and(CancelSignal::is_cancelled)
        {
            return Ok(());
        }
        self.pipeline_cancel.cancel();
        self.clear_unstarted_queued_heavy();
        while let Some(joined) = self.in_flight.join_next().await {
            match joined {
                Ok((slice_id, res)) => {
                    self.handle_joined_result(engine, slice_id, res, ext_cancel);
                }
                Err(join_err) => {
                    self.handle_join_error(join_err);
                }
            }
        }
        if let Err(db_err) = self.flush_pending_db(engine) {
            if self.first_fatal_err.is_none() {
                self.first_fatal_err = Some(ReconcileError::Db(db_err));
            }
        }
        self.persist_dirty_namemap_parents_best_effort(engine);
        if !self.db_flush_failed {
            let _ = self
                .advance_contiguous_cursor(engine, ckpt_key, true, ext_cancel)
                .await;
        }
        self.had_active_heavy_since_pool_trim = false;
        release_idle_transfer_pools_and_trim_heap();
        if self.saw_external_cancel || ext_cancel.is_some_and(CancelSignal::is_cancelled) {
            return Err(ReconcileError::Cancelled);
        }
        if let Some(err) = self.first_fatal_err.take() {
            return Err(err);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn enqueue_slice(
        &mut self,
        engine: &SyncEngine,
        ckpt_key: Option<&str>,
        tasks: Vec<DeferredHeavyUploadTask>,
        cursor_after: Option<BackupScanCheckpoint>,
        fast_actions_in_slice: usize,
        force_save: bool,
        ext_cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<(), ReconcileError> {
        self.actions_since_ckpt += fast_actions_in_slice;
        self.total_actions_observed += fast_actions_in_slice;
        self.poll_completed_nonblocking(engine, ckpt_key, ext_cancel)
            .await?;
        self.check_error_and_unwind_if_needed(engine, ckpt_key, ext_cancel)
            .await?;

        let slice_id = self.next_slice_id;
        self.next_slice_id += 1;
        let heavy_count = tasks.len();
        if heavy_count > 0 {
            self.heavy_enqueued
                .fetch_add(heavy_count, Ordering::Relaxed);
        }
        for task in tasks {
            self.queued_heavy.push_back((slice_id, task));
        }
        if let Some(cursor) = cursor_after {
            self.pending_slices.push_back(PendingCheckpointSlice {
                slice_id,
                cursor_after: cursor,
                remaining_heavy: heavy_count,
            });
            self.advance_contiguous_cursor(engine, ckpt_key, force_save, ext_cancel)
                .await?;
        }
        self.pump_spawns(engine, progress);

        while self.queued_heavy.len() >= MAX_QUEUED_HEAVY_TRANSFERS
            && self.first_fatal_err.is_none()
            && !self.saw_external_cancel
            && !ext_cancel.is_some_and(CancelSignal::is_cancelled)
            && !self.did_yield()
        {
            let Some(joined) = self.in_flight.join_next().await else {
                break;
            };
            match joined {
                Ok((done_slice_id, res)) => {
                    self.handle_joined_result(engine, done_slice_id, res, ext_cancel);
                }
                Err(join_err) => {
                    self.handle_join_error(join_err);
                }
            }
            self.advance_contiguous_cursor(engine, ckpt_key, false, ext_cancel)
                .await?;
            self.pump_spawns(engine, progress);
        }

        self.check_error_and_unwind_if_needed(engine, ckpt_key, ext_cancel)
            .await
    }

    pub(super) async fn drain_all(
        &mut self,
        engine: &SyncEngine,
        ckpt_key: Option<&str>,
        ext_cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<(), ReconcileError> {
        loop {
            if ext_cancel.is_some_and(CancelSignal::is_cancelled) {
                self.saw_external_cancel = true;
                self.pipeline_cancel.cancel();
            }
            if !self.pipeline_cancel.is_cancelled()
                && self.first_fatal_err.is_none()
                && !self.saw_external_cancel
                && !self.did_yield()
            {
                self.pump_spawns(engine, progress);
            } else {
                self.clear_unstarted_queued_heavy();
            }
            let Some(joined) = self.in_flight.join_next().await else {
                break;
            };
            match joined {
                Ok((slice_id, res)) => {
                    self.handle_joined_result(engine, slice_id, res, ext_cancel);
                }
                Err(join_err) => {
                    self.handle_join_error(join_err);
                }
            }
            self.advance_contiguous_cursor(engine, ckpt_key, false, ext_cancel)
                .await?;
        }
        if let Err(db_err) = self.flush_pending_db(engine) {
            if self.first_fatal_err.is_none() {
                self.first_fatal_err = Some(ReconcileError::Db(db_err));
            }
        }
        if !self.db_flush_failed {
            self.advance_contiguous_cursor(engine, ckpt_key, true, ext_cancel)
                .await?;
        }
        self.had_active_heavy_since_pool_trim = false;
        release_idle_transfer_pools_and_trim_heap();
        if self.saw_external_cancel || ext_cancel.is_some_and(CancelSignal::is_cancelled) {
            return Err(ReconcileError::Cancelled);
        }
        if let Some(err) = self.first_fatal_err.take() {
            return Err(err);
        }
        Ok(())
    }

    /// Drops unstarted queued heavy uploads, finishes ONLY the `<= max_heavy_spawned` currently
    /// spawned uploads so zero uploaded bytes are wasted, flushes `tracked_items`, and persists
    /// the highest contiguous `BackupScanCheckpoint` for cooperative root rotation.
    pub(super) async fn yield_and_drain_in_flight(
        &mut self,
        engine: &SyncEngine,
        ckpt_key: Option<&str>,
        ext_cancel: Option<&CancelSignal>,
    ) -> Result<(), ReconcileError> {
        self.clear_unstarted_queued_heavy();
        let mut drained_heavy_uploads = 0usize;
        while let Some(joined) = self.in_flight.join_next().await {
            if ext_cancel.is_some_and(CancelSignal::is_cancelled) {
                self.saw_external_cancel = true;
                self.pipeline_cancel.cancel();
            }
            match joined {
                Ok((slice_id, res)) => {
                    let prev_uploads = self.completed_totals.uploads;
                    self.handle_joined_result(engine, slice_id, res, ext_cancel);
                    drained_heavy_uploads +=
                        self.completed_totals.uploads.saturating_sub(prev_uploads);
                }
                Err(join_err) => {
                    self.handle_join_error(join_err);
                }
            }
        }
        if let Err(db_err) = self.flush_pending_db(engine) {
            if self.first_fatal_err.is_none() {
                self.first_fatal_err = Some(ReconcileError::Db(db_err));
            }
        }
        if !self.db_flush_failed {
            self.advance_contiguous_cursor(engine, ckpt_key, true, ext_cancel)
                .await?;
            if !self.db_flush_failed {
                if drained_heavy_uploads > 0 {
                    self.durable_ckpt.active_unit_uploads = self
                        .durable_ckpt
                        .active_unit_uploads
                        .saturating_add(drained_heavy_uploads);
                }
                engine.save_backup_checkpoint(ckpt_key, &self.durable_ckpt)?;
                self.ckpt_dirty = false;
            }
        }
        self.had_active_heavy_since_pool_trim = false;
        release_idle_transfer_pools_and_trim_heap();
        if self.saw_external_cancel || ext_cancel.is_some_and(CancelSignal::is_cancelled) {
            return Err(ReconcileError::Cancelled);
        }
        if let Some(err) = self.first_fatal_err.take() {
            return Err(err);
        }
        Ok(())
    }

    pub(super) async fn abort_and_flush_best_effort(
        &mut self,
        engine: &SyncEngine,
        ckpt_key: Option<&str>,
        ext_cancel: Option<&CancelSignal>,
    ) {
        self.pipeline_cancel.cancel();
        self.clear_unstarted_queued_heavy();
        while let Some(joined) = self.in_flight.join_next().await {
            match joined {
                Ok((slice_id, res)) => {
                    self.handle_joined_result(engine, slice_id, res, ext_cancel);
                }
                Err(join_err) => {
                    self.handle_join_error(join_err);
                }
            }
        }
        if let Err(db_err) = self.flush_pending_db(engine) {
            if self.first_fatal_err.is_none() {
                self.first_fatal_err = Some(ReconcileError::Db(db_err));
            }
        }
        self.persist_dirty_namemap_parents_best_effort(engine);
        if !self.db_flush_failed {
            let _ = self
                .advance_contiguous_cursor(engine, ckpt_key, true, ext_cancel)
                .await;
        }
        self.had_active_heavy_since_pool_trim = false;
        release_idle_transfer_pools_and_trim_heap();
    }
}

pub(super) struct StreamingUnitProgressState {
    pub(super) totals: SyncRunTotals,
    pub(super) unit_uploads_base: usize,
    pub(super) root_may_have_rejected: bool,
    pub(super) pending_small: SmallSubtreeCoalesceBatch,
    pub(super) last_unit_heartbeat: std::time::Instant,
    pub(super) uploads_at_last_unit_hb: usize,
}

impl StreamingUnitProgressState {
    pub(super) fn cumulative_unit_uploads(&self) -> usize {
        self.unit_uploads_base.saturating_add(self.totals.uploads)
    }
}

impl SyncEngine {
    /// Runs an initial (or checkpoint-resumed) `BackupUploadOnly` pass one top-level subtree at a
    /// time, persisting completed units in `meta` (`backup_scan_checkpoint:<root_id>`) and
    /// trimming heap arenas between subtrees so multi-terabyte backups stay bounded in memory and
    /// skip finished top-level folders immediately after restarts.
    pub(super) fn save_backup_checkpoint(
        &self,
        ckpt_key: Option<&str>,
        checkpoint: &BackupScanCheckpoint,
    ) -> Result<(), ReconcileError> {
        if let Some(key) = ckpt_key {
            if let Ok(json) = serde_json::to_string(checkpoint) {
                self.store.set_meta(key, &json)?;
            }
        }
        Ok(())
    }

    async fn scan_backup_direct_children_async(
        &self,
        root_id: i64,
        root_dir: &Path,
        dir_rel: &str,
        base_ignore: &IgnoreFilter,
        name_cfg: super::scanner::LocalScanNameConfig,
        trust_inodes: bool,
    ) -> Result<(Arc<IgnoreFilter>, LocalScanOutput), ReconcileError> {
        let store_for_lookup = Arc::clone(&self.store);
        let mapped_rel_names = self.store.list_mapped_rel_paths_for_root(root_id)?;
        let root_dir_owned = root_dir.to_path_buf();
        let dir_rel_owned = dir_rel.to_string();
        let base_ignore_owned = base_ignore.clone();
        tokio::task::spawn_blocking(move || {
            scan_local_direct_children_checked_with_policy_lookup(
                &root_dir_owned,
                &dir_rel_owned,
                &base_ignore_owned,
                &|rel| {
                    store_for_lookup
                        .get_tracked_item_by_rel_path(root_id, rel)
                        .ok()
                        .flatten()
                        .is_some()
                },
                &|rel| mapped_rel_names.get(rel).cloned(),
                name_cfg,
                trust_inodes,
            )
        })
        .await
        .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))?
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn reconcile_backup_upload_only_chunked_with_hooks(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        trust_inodes: bool,
        pre_untracked_actions: usize,
        base_ignore: &IgnoreFilter,
        existing_ckpt: Option<BackupScanCheckpoint>,
        yield_probe: Option<&BackupYieldProbe>,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        Box::pin(async move {
        check_cancelled(cancel)?;
        let ckpt_key = backup_checkpoint_meta_key(root.id);
        let name_cfg = self.backup_scan_name_config(root);
        let recovery_namemap_rejections = self
            .flush_pending_namemap_parents_if_any(root, root_dir, cancel)
            .await?;
        let mut checkpoint = existing_ckpt.unwrap_or_else(|| BackupScanCheckpoint {
            completed_units: Vec::new(),
            started_at: format_utc(Utc::now()),
            ..Default::default()
        });
        let mut completed_set: HashSet<String> =
            checkpoint.completed_units.iter().cloned().collect();

        // Query ONLY direct top-level tracked folders (via `idx_tracked_items_root_folders`) so
        // roots with 1M+ loose files at root level never preload all root files into RAM.
        let direct_tracked_folders = self.store.list_direct_tracked_subfolders(root.id, "")?;
        let (_, direct_scan) = self
            .scan_backup_direct_children_async(
                root.id,
                root_dir,
                "",
                base_ignore,
                name_cfg,
                trust_inodes,
            )
            .await?;
        let root_existing_rejected: Vec<RejectedUpload> = self
            .store
            .list_rejected_uploads_for_root(root.id)?
            .into_iter()
            .filter(|r| parent_rel_of(&r.rel_path).is_empty())
            .collect();
        let root_case_collisions = self.sync_scan_warnings(
            root.id,
            &root_existing_rejected,
            &direct_scan.case_collisions,
            &direct_scan.invalid_names,
        )?;
        drop(root_existing_rejected);

        let mut root_files: Vec<LocalSnapshotEntry> = Vec::new();
        let mut top_dirs: Vec<String> = Vec::new();
        let mut top_dir_remote_names: HashMap<String, String> = HashMap::new();
        for entry in direct_scan.entries {
            match entry.item_type {
                ItemType::File => root_files.push(entry),
                ItemType::Folder => {
                    if let Some(rn) = entry.remote_name {
                        top_dir_remote_names.insert(entry.rel_path.clone(), rn);
                    }
                    top_dirs.push(entry.rel_path);
                }
            }
        }
        let root_file_names: HashSet<String> =
            root_files.iter().map(|f| f.rel_path.clone()).collect();
        let mut top_dir_set: HashSet<String> = top_dirs.iter().cloned().collect();
        let mut ignored_top_dirs: Vec<String> = Vec::new();
        let mut swapped_root_folder_to_file: Vec<String> = Vec::new();
        for base in direct_tracked_folders {
            if base_ignore.is_box_id_excluded(&base.box_id)
                || base_ignore.should_ignore_local_dir_on_disk(
                    &base.rel_path,
                    &rel_path_to_local_path(root_dir, &base.rel_path),
                )
            {
                ignored_top_dirs.push(base.rel_path);
            } else if !top_dir_set.contains(&base.rel_path) {
                if root_file_names.contains(&base.rel_path) {
                    // Folder -> File type-swap at root level: remove the old tracked Box folder
                    // BEFORE uploading the replacement root file so Box never rejects with 409.
                    swapped_root_folder_to_file.push(base.rel_path);
                } else {
                    top_dir_set.insert(base.rel_path.clone());
                    top_dirs.push(base.rel_path);
                }
            }
        }
        top_dirs.sort();
        swapped_root_folder_to_file.sort();
        drop(top_dir_set);
        drop(root_file_names);

        let mut totals = SyncRunTotals {
            actions_executed: pre_untracked_actions,
            uploads_rejected: recovery_namemap_rejections,
            case_collisions_skipped: root_case_collisions,
            ..Default::default()
        };
        let mut actions_at_last_unit_sync_refresh = pre_untracked_actions;
        let mut last_unit_sync_refresh: Option<std::time::Instant> = None;
        let mut remaining_delete_budget =
            StreamingDeleteBudget::new(self.resolve_root_delete_limit(root));

        for ignored_dir in ignored_top_dirs {
            check_cancelled(cancel)?;
            let rep = self
                .untrack_ignored_async(root.id, root_dir, Some(&ignored_dir), &[])
                .await?;
            totals.actions_executed += rep.untracked_files + rep.untracked_folders;
        }

        let total_units = 1 + top_dirs.len();
        if checkpoint.total_units != Some(total_units) {
            checkpoint.total_units = Some(total_units);
            self.save_backup_checkpoint(Some(&ckpt_key), &checkpoint)?;
        }
        tracing::info!(
            root = %root.name,
            total_top_folders = top_dirs.len(),
            already_completed = completed_set.len(),
            streaming_window = self.backup_streaming_window_size,
            "running incremental streaming subtree-checkpointed backup pass"
        );

        // 0. Resolve any root-level Folder -> File type-swaps before uploading root files.
        for swapped_dir in swapped_root_folder_to_file {
            check_cancelled(cancel)?;
            let rep = self
                .reconcile_missing_backup_folder(
                    root,
                    root_dir,
                    trust_inodes,
                    base_ignore,
                    &swapped_dir,
                    &mut remaining_delete_budget,
                    cancel,
                    progress,
                )
                .await?;
            if let Some(breaker) = totals.add_completed(rep) {
                return Ok(breaker);
            }
        }

        // 1. Root-level regular files unit (streamed in rolling windows of `backup_streaming_window_size`
        //    so even flat roots with hundreds of thousands of loose files stay O(window) in RAM).
        if !completed_set.contains(BACKUP_CHECKPOINT_ROOT_FILES_UNIT) {
            check_cancelled(cancel)?;
            emit_progress(
                progress,
                format!("Checking local changes in '{}' (root files)", root.name),
                None,
                None,
            );
            let mut root_pipeline = BackupHeavyTransferPipeline::new(
                self,
                root,
                root_dir,
                trust_inodes,
                checkpoint.clone(),
                yield_probe,
                cancel,
            );
            let rep_res = self
                .reconcile_backup_dir_files_windowed(
                    root,
                    root_dir,
                    "",
                    &root.box_folder_id,
                    trust_inodes,
                    base_ignore,
                    base_ignore,
                    root_files,
                    &direct_scan.unreadable_prefixes,
                    0,
                    &mut checkpoint,
                    Some(&ckpt_key),
                    &mut root_pipeline,
                    None,
                    &mut remaining_delete_budget,
                    yield_probe,
                    cancel,
                    progress,
                )
                .await;
            let rep = match rep_res {
                Ok(r) => r,
                Err(err) => {
                    root_pipeline
                        .abort_and_flush_best_effort(self, Some(&ckpt_key), cancel)
                        .await;
                    return Err(err);
                }
            };
            if yield_probe.is_some_and(BackupYieldProbe::did_yield) {
                let mut ignored_flag = false;
                root_pipeline.take_totals_into(&mut totals, &mut ignored_flag);
                if let Some(breaker) = totals.add_completed(rep) {
                    return Ok(breaker);
                }
                trim_allocator_heap_with_store(Some(&self.store));
                return Ok(totals.into_report());
            }
            root_pipeline
                .drain_all(self, Some(&ckpt_key), cancel, progress)
                .await?;
            let mut ignored_flag = false;
            root_pipeline.take_totals_into(&mut totals, &mut ignored_flag);
            checkpoint = root_pipeline.durable_ckpt().clone();
            if let Some(breaker) = totals.add_completed(rep) {
                return Ok(breaker);
            }
            if yield_probe.is_some_and(BackupYieldProbe::did_yield) {
                trim_allocator_heap_with_store(Some(&self.store));
                return Ok(totals.into_report());
            }
            completed_set.insert(BACKUP_CHECKPOINT_ROOT_FILES_UNIT.to_string());
            checkpoint
                .completed_units
                .push(BACKUP_CHECKPOINT_ROOT_FILES_UNIT.to_string());
            if checkpoint.active_flat_dir.as_deref() == Some("") {
                checkpoint.active_flat_dir = None;
                checkpoint.active_flat_file_cursor = None;
            }
            self.save_backup_checkpoint(Some(&ckpt_key), &checkpoint)?;
            if totals.actions_executed > actions_at_last_unit_sync_refresh {
                let now_ts = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                let _ = self.store.set_persisted_last_sync_at(&now_ts);
                actions_at_last_unit_sync_refresh = totals.actions_executed;
                last_unit_sync_refresh = Some(std::time::Instant::now());
            }
            trim_allocator_heap_with_store(Some(&self.store));
            if top_dirs.iter().any(|d| !completed_set.contains(d))
                && yield_probe.is_some_and(BackupYieldProbe::should_yield)
            {
                if let Some(p) = yield_probe {
                    p.mark_yielded();
                }
                tracing::info!(
                    root = %root.name,
                    completed_units = checkpoint.completed_units.len(),
                    total_units,
                    "yielding backup time-slice after root-files checkpoint so queued sibling roots can sync"
                );
                return Ok(totals.into_report());
            }
        } else {
            drop(root_files);
        }

        // 2. Top-level folder subtrees, one by one with persistent checkpointing + adaptive
        //    recursive splitting for huge subtrees, plus bounded catch-up passes for any new
        //    top-level folders created while earlier units uploaded.
        let mut pending_top_dirs = top_dirs;
        let mut unsaved_unchanged_units = 0usize;
        let mut last_top_ckpt_save = std::time::Instant::now();
        for catchup_round in 0..3usize {
            let total_top_dirs = pending_top_dirs.len();
            for (idx, top_dir) in pending_top_dirs.iter().enumerate() {
                if let Err(err) = check_cancelled(cancel) {
                    if unsaved_unchanged_units > 0 {
                        let _ = self.save_backup_checkpoint(Some(&ckpt_key), &checkpoint);
                    }
                    return Err(err);
                }
                if completed_set.contains(top_dir) {
                    continue;
                }

                let eff_total_units = total_units.max(checkpoint.completed_units.len() + 1);
                emit_progress(
                    progress,
                    format!(
                        "Checking local changes in '{}' ({}/{}: {})",
                        root.name,
                        idx + 1,
                        total_top_dirs,
                        top_dir
                    ),
                    Some(checkpoint.completed_units.len()),
                    Some(eff_total_units),
                );

                let top_exists_as_dir =
                    to_os_fs_path(&rel_path_to_local_path(root_dir, top_dir)).is_dir();
                let resuming_this_unit =
                    checkpoint.active_unit.as_deref() == Some(top_dir.as_str());
                let window_limit = self.backup_streaming_window_size.max(1);

                let unit_report = if !top_exists_as_dir {
                    self.reconcile_missing_backup_folder(
                        root,
                        root_dir,
                        trust_inodes,
                        base_ignore,
                        top_dir,
                        &mut remaining_delete_budget,
                        cancel,
                        progress,
                    )
                    .await?
                } else {
                    let exceeds_window = if resuming_this_unit {
                        true
                    } else {
                        let db_exceeds = self.store.count_tracked_items_under_prefix_capped(
                            root.id,
                            top_dir,
                            window_limit + 1,
                        )? > window_limit;
                        if db_exceeds {
                            true
                        } else {
                            let probe_root = root_dir.to_path_buf();
                            let probe_dir = top_dir.clone();
                            let probe_ignore = base_ignore.clone();
                            let probe_name_cfg = self.backup_scan_name_config(root);
                            let probe_cancel = cancel.cloned();
                            let probe_res = tokio::task::spawn_blocking(move || {
                                probe_subtree_exceeds_limit(
                                    &probe_root,
                                    &probe_dir,
                                    &probe_ignore,
                                    probe_name_cfg,
                                    window_limit,
                                    probe_cancel.as_ref(),
                                )
                            })
                            .await
                            .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))?;
                            match probe_res {
                                Ok(exceeds) => exceeds,
                                Err(ReconcileError::Io(ref io_err))
                                    if matches!(
                                        io_err.kind(),
                                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                                    ) =>
                                {
                                    tracing::info!(
                                        root = %root.name,
                                        unit = %top_dir,
                                        "backup unit vanished during size probe; skipping transient churn"
                                    );
                                    false
                                }
                                Err(err) => return Err(err),
                            }
                        }
                    };

                    if exceeds_window {
                        self.reconcile_backup_large_unit_streaming(
                            root,
                            root_dir,
                            top_dir,
                            top_dir_remote_names.get(top_dir).cloned(),
                            trust_inodes,
                            base_ignore,
                            &mut checkpoint,
                            Some(&ckpt_key),
                            &mut remaining_delete_budget,
                            yield_probe,
                            cancel,
                            progress,
                        )
                        .await?
                    } else {
                        self.reconcile_backup_small_subtree_oneshot(
                            root,
                            root_dir,
                            top_dir,
                            trust_inodes,
                            base_ignore,
                            &mut remaining_delete_budget,
                            yield_probe,
                            cancel,
                            progress,
                        )
                        .await?
                    }
                };

                let unit_actions = match &unit_report {
                    SyncRunReport::Completed {
                        actions_executed,
                        uploads_rejected,
                        case_collisions_skipped,
                        ..
                    } => *actions_executed + *uploads_rejected + *case_collisions_skipped,
                    SyncRunReport::CircuitBreakerTripped { .. } => 0,
                };
                if let Some(breaker) = totals.add_completed(unit_report) {
                    if unsaved_unchanged_units > 0 {
                        let _ = self.save_backup_checkpoint(Some(&ckpt_key), &checkpoint);
                    }
                    return Ok(breaker);
                }

                if yield_probe.is_some_and(BackupYieldProbe::did_yield) {
                    trim_allocator_heap_with_store(Some(&self.store));
                    return Ok(totals.into_report());
                }

                if checkpoint.active_unit.as_deref() == Some(top_dir.as_str()) {
                    checkpoint.active_unit = None;
                    checkpoint.active_unit_dir_cursor = None;
                    checkpoint.active_unit_cursor_children_pending = false;
                    checkpoint.active_flat_dir = None;
                    checkpoint.active_flat_file_cursor = None;
                    checkpoint.active_unit_uploads = 0;
                }
                completed_set.insert(top_dir.clone());
                checkpoint.completed_units.push(top_dir.clone());

                let more_units_in_round = pending_top_dirs[idx + 1..]
                    .iter()
                    .any(|d| !completed_set.contains(d));
                let should_yield_now =
                    more_units_in_round && yield_probe.is_some_and(BackupYieldProbe::should_yield);
                let should_persist_now = unit_actions > 0
                    || resuming_this_unit
                    || should_yield_now
                    || !more_units_in_round
                    || unsaved_unchanged_units + 1 >= BACKUP_UNCHANGED_TOP_UNIT_CHECKPOINT_BATCH
                    || last_top_ckpt_save.elapsed() >= BACKUP_CHECKPOINT_SAVE_INTERVAL;

                if should_persist_now {
                    self.save_backup_checkpoint(Some(&ckpt_key), &checkpoint)?;
                    let batched_unchanged = if unit_actions == 0 && !resuming_this_unit {
                        unsaved_unchanged_units + 1
                    } else {
                        unsaved_unchanged_units
                    };
                    unsaved_unchanged_units = 0;
                    last_top_ckpt_save = std::time::Instant::now();
                    if totals.actions_executed > actions_at_last_unit_sync_refresh
                        && last_unit_sync_refresh
                            .is_none_or(|t| t.elapsed() >= LAST_SYNC_CHECKPOINT_REFRESH_INTERVAL)
                    {
                        let now_ts = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                        let _ = self.store.set_persisted_last_sync_at(&now_ts);
                        actions_at_last_unit_sync_refresh = totals.actions_executed;
                        last_unit_sync_refresh = Some(std::time::Instant::now());
                    }
                    if batched_unchanged > 1 && unit_actions == 0 {
                        tracing::info!(
                            root = %root.name,
                            unit = %top_dir,
                            unchanged_units_batched = batched_unchanged,
                            completed_units = checkpoint.completed_units.len(),
                            total_units,
                            "checkpointed unchanged backup subtrees"
                        );
                    } else {
                        tracing::info!(
                            root = %root.name,
                            unit = %top_dir,
                            completed_units = checkpoint.completed_units.len(),
                            total_units,
                            "checkpointed completed backup subtree"
                        );
                    }
                    trim_allocator_heap_with_store(Some(&self.store));
                } else {
                    unsaved_unchanged_units += 1;
                    tracing::debug!(
                        root = %root.name,
                        unit = %top_dir,
                        completed_units = checkpoint.completed_units.len(),
                        total_units,
                        "verified unchanged backup subtree"
                    );
                }

                if should_yield_now {
                    if let Some(p) = yield_probe {
                        p.mark_yielded();
                    }
                    tracing::info!(
                        root = %root.name,
                        unit = %top_dir,
                        completed_units = checkpoint.completed_units.len(),
                        total_units,
                        "yielding backup time-slice after completed subtree so queued sibling roots can sync"
                    );
                    return Ok(totals.into_report());
                }
            }

            if catchup_round == 2 {
                break;
            }
            // Fast `< 1 ms` top-level re-check to catch any brand-new top-level folders created
            // while earlier subtrees were uploading before finalizing the pass.
            check_cancelled(cancel)?;
            let refresh_name_cfg = self.backup_scan_name_config(root);
            let (_, refreshed) = self
                .scan_backup_direct_children_async(
                    root.id,
                    root_dir,
                    "",
                    base_ignore,
                    refresh_name_cfg,
                    trust_inodes,
                )
                .await?;
            let mut newly_appeared: Vec<String> = Vec::new();
            for entry in refreshed.entries {
                if entry.item_type == ItemType::Folder && !completed_set.contains(&entry.rel_path) {
                    if let Some(rn) = entry.remote_name {
                        top_dir_remote_names.insert(entry.rel_path.clone(), rn);
                    }
                    newly_appeared.push(entry.rel_path);
                }
            }
            if newly_appeared.is_empty() {
                break;
            }
            newly_appeared.sort();
            tracing::info!(
                root = %root.name,
                newly_appeared_top_folders = newly_appeared.len(),
                round = catchup_round + 1,
                "detected new top-level folder(s) created during checkpointed backup; backing up before finalizing"
            );
            pending_top_dirs = newly_appeared;
        }

        let _ = self.store.delete_meta(&ckpt_key)?;
        self.store
            .update_sync_root_last_full_scan(root.id, Utc::now())?;
        tracing::info!(
            root = %root.name,
            total_units = checkpoint.completed_units.len(),
            "completed all backup subtrees and cleared scan checkpoint"
        );
        trim_allocator_heap_with_store(Some(&self.store));

        Ok(totals.into_report())
        })
        .await
    }

    /// Reconciles a small (`<= backup_streaming_window_size`) local subtree in one atomic pass,
    /// preserving full intra-subtree move/rename detection while keeping RAM bounded to one window.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn reconcile_backup_small_subtree_oneshot(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        dir_rel: &str,
        trust_inodes: bool,
        base_ignore: &IgnoreFilter,
        remaining_delete_budget: &mut StreamingDeleteBudget,
        yield_probe: Option<&BackupYieldProbe>,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        Box::pin(async move {
            check_cancelled(cancel)?;
            let untrack_rep = self
                .untrack_ignored_async(root.id, root_dir, Some(dir_rel), &[])
                .await?;
            let pre_untracked = untrack_rep.untracked_files + untrack_rep.untracked_folders;

            let name_cfg = self.backup_scan_name_config(root);
            let unit_baseline = self.store.list_tracked_items_by_prefix(root.id, dir_rel)?;
            let unit_tracked_rels: HashSet<String> =
                unit_baseline.iter().map(|b| b.rel_path.clone()).collect();
            let unit_remote_names: Option<HashMap<String, String>> =
                if name_cfg.preserve_tracked_invalid_names {
                    Some(
                        unit_baseline
                            .iter()
                            .filter_map(|b| {
                                b.remote_name
                                    .as_ref()
                                    .map(|rn| (b.rel_path.clone(), rn.clone()))
                            })
                            .collect(),
                    )
                } else {
                    None
                };

            let scan_root_dir = root_dir.to_path_buf();
            let scan_dir = dir_rel.to_string();
            let scan_ignore = base_ignore.clone();
            let scan_store = Arc::clone(&self.store);
            let scan_root_id = root.id;
            let scan_cancel = cancel.cloned();
            let scan_progress = progress.cloned();
            let scan_root_name = root.name.clone();
            let scan_res = tokio::task::spawn_blocking(move || {
                let is_in_unit = |rel: &str| {
                    rel == scan_dir
                        || (rel.len() > scan_dir.len()
                            && rel.starts_with(&scan_dir)
                            && rel.as_bytes()[scan_dir.len()] == b'/')
                };
                let is_tracked = |rel: &str| {
                    if is_in_unit(rel) {
                        unit_tracked_rels.contains(rel)
                    } else {
                        scan_store
                            .get_tracked_item_by_rel_path(scan_root_id, rel)
                            .ok()
                            .flatten()
                            .is_some()
                    }
                };
                let existing_remote_name = |rel: &str| {
                    let map = unit_remote_names.as_ref()?;
                    if is_in_unit(rel) {
                        map.get(rel).cloned()
                    } else {
                        scan_store
                            .get_tracked_item_remote_name_by_rel_path(scan_root_id, rel)
                            .ok()
                            .flatten()
                    }
                };
                scan_local_subtree_checked_with_policy_and_lookup_and_progress(
                    &scan_root_dir,
                    &scan_dir,
                    &scan_ignore,
                    &is_tracked,
                    &existing_remote_name,
                    name_cfg,
                    trust_inodes,
                    scan_cancel.as_ref(),
                    |p| {
                        if p.dirs_scanned > 0 && p.dirs_scanned % 250 == 0 {
                            emit_progress(
                                scan_progress.as_ref(),
                                format!(
                                    "Checking local changes in '{}/{}' ({} folders)",
                                    scan_root_name, scan_dir, p.dirs_scanned
                                ),
                                Some(p.dirs_scanned),
                                None,
                            );
                        }
                    },
                )
            })
            .await
            .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))?;
            let scan_out = match scan_res {
                Ok(out) => out,
                Err(ReconcileError::Io(ref io_err))
                    if matches!(
                        io_err.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    tracing::info!(
                        root = %root.name,
                        dir_rel,
                        "local subtree vanished during backup scan; treating as empty for this pass"
                    );
                    LocalScanOutput::default()
                }
                Err(err) => return Err(err),
            };
            check_cancelled(cancel)?;

            if !scan_out.unreadable_prefixes.is_empty() {
                log_unreadable_scan_prefixes(&self.store, root.id, &scan_out.unreadable_prefixes);
            }
            let unit_existing_rejected = self
                .store
                .list_rejected_uploads_by_prefix(root.id, dir_rel)?;
            let unit_case_collisions = self.sync_scan_warnings(
                root.id,
                &unit_existing_rejected,
                &scan_out.case_collisions,
                &scan_out.invalid_names,
            )?;
            drop(unit_existing_rejected);

            let mut totals = SyncRunTotals {
                actions_executed: pre_untracked,
                ..Default::default()
            };
            let rep = self
                .reconcile_backup_unit_slice_with_scope_inner(
                    root,
                    root_dir,
                    trust_inodes,
                    base_ignore,
                    None,
                    unit_baseline,
                    scan_out.entries,
                    &scan_out.unreadable_prefixes,
                    FolderMapScope::PrefixAndAncestors(dir_rel),
                    RejectedScope::Prefix(dir_rel),
                    unit_case_collisions,
                    remaining_delete_budget,
                    None,
                    yield_probe,
                    cancel,
                    progress,
                )
                .await?;
            if let Some(breaker) = totals.add_completed(rep) {
                return Ok(breaker);
            }
            Ok(totals.into_report())
        })
        .await
    }

    /// Ensures every strict ancestor folder of `rel_path` (e.g. `a`, `a/b` for `a/b/c`) exists on
    /// Box and in SQLite before reconciling a scoped `BackupUploadOnly` prefix directly.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn ensure_backup_ancestors_tracked(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        rel_path: &str,
        trust_inodes: bool,
        base_ignore: &IgnoreFilter,
        remaining_delete_budget: &mut StreamingDeleteBudget,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<(bool, SyncRunReport), ReconcileError> {
        let norm = normalize_local_rel_path(rel_path);
        let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() <= 1 {
            return Ok((true, SyncRunReport::empty_completed()));
        }
        let mut totals = SyncRunTotals::default();
        let mut accum = String::new();
        for seg in &parts[..parts.len() - 1] {
            if !accum.is_empty() {
                accum.push('/');
            }
            accum.push_str(seg);
            let (id_opt, rep) = self
                .ensure_backup_split_dir_tracked(
                    root,
                    root_dir,
                    &accum,
                    None,
                    trust_inodes,
                    base_ignore,
                    remaining_delete_budget,
                    cancel,
                    progress,
                )
                .await?;
            if let Some(breaker) = totals.add_completed(rep) {
                return Ok((false, breaker));
            }
            if id_opt.is_none() {
                return Ok((false, totals.into_report()));
            }
        }
        Ok((true, totals.into_report()))
    }

    /// Scoped, strictly one-way local->Box reconciliation for `BackupUploadOnly` roots (used by
    /// confirmed bulk-delete approval, relaxed-ignore targeted rescans, and subtree re-inclusion).
    ///
    /// Guarantees:
    /// - Zero remote Box full-tree crawls and zero writes/deletes to local disk.
    /// - Enforces per-root `BackupDeletePolicy` (`KeepOnBox`, `MirrorWithLimit`, `MirrorWithGuard`)
    ///   and one-shot confirmed-delete overrides (`max_local_deletes_per_batch == usize::MAX`).
    /// - Streams huge subtrees in `O(window_size)` RAM without disturbing the root's main
    ///   `backup_scan_checkpoint:<root_id>`.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn reconcile_backup_upload_only_scoped_with_hooks(
        &self,
        root: &SyncRoot,
        dirty_prefixes: &[String],
        shallow_dirs: &[String],
        shallow_root_scan: bool,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        Box::pin(async move {
        check_cancelled(cancel)?;
        let mut combined: Vec<String> =
            Vec::with_capacity(dirty_prefixes.len() + shallow_dirs.len());
        combined.extend(dirty_prefixes.iter().cloned());
        combined.extend(shallow_dirs.iter().cloned());

        if shallow_root_scan
            || combined.is_empty()
            || combined
                .iter()
                .any(|p| normalize_local_rel_path(p).is_empty())
        {
            return self
                .reconcile_local_full_disk_diff_with_hooks(root, cancel, progress)
                .await;
        }
        let Some(prefixes) = coalesce_rel_prefixes(&combined) else {
            return Ok(SyncRunReport::empty_completed());
        };

        let root_dir = effective_sync_root_path(root).to_path_buf();
        self.verify_sync_root_marker(root, &root_dir)?;
        let trust_inodes = self.root_supports_posix_inodes(&root_dir);
        let base_ignore = self.store.load_root_ignore_filter(root.id, &root_dir)?;
        let name_cfg = self.backup_scan_name_config(root);
        let recovery_namemap_rejections = self
            .flush_pending_namemap_parents_if_any(root, &root_dir, cancel)
            .await?;
        let backup_delete_policy = self
            .store
            .get_root_backup_delete_policy(root.id)
            .unwrap_or_default();
        let keep_deleted_on_box = backup_delete_policy == BackupDeletePolicy::KeepOnBox;
        let mut remaining_delete_budget =
            StreamingDeleteBudget::new(self.resolve_root_delete_limit(root));
        let window_limit = self.backup_streaming_window_size.max(1);
        let mut totals = SyncRunTotals {
            uploads_rejected: recovery_namemap_rejections,
            ..Default::default()
        };

        for pfx in prefixes {
            check_cancelled(cancel)?;
            let full_path = rel_path_to_local_path(&root_dir, &pfx);
            let os_path = to_os_fs_path(&full_path);

            match fs::symlink_metadata(&os_path) {
                Err(_) => {
                    // Missing on disk: reconcile tracked folder/file/descendants strictly one-way.
                    if let Some(tracked) = self.store.get_tracked_item_by_rel_path(root.id, &pfx)? {
                        let rep = match tracked.item_type {
                            ItemType::Folder => {
                                self.reconcile_missing_backup_folder(
                                    root,
                                    &root_dir,
                                    trust_inodes,
                                    &base_ignore,
                                    &pfx,
                                    &mut remaining_delete_budget,
                                    cancel,
                                    progress,
                                )
                                .await?
                            }
                            ItemType::File => {
                                if keep_deleted_on_box {
                                    let removed =
                                        self.store.delete_tracked_items_by_prefix(root.id, &pfx)?;
                                    SyncRunReport::Completed {
                                        actions_executed: removed,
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
                                } else {
                                    let parent_rel = parent_rel_of(&pfx);
                                    let folder_scope = if parent_rel.is_empty() {
                                        FolderMapScope::None
                                    } else {
                                        FolderMapScope::AncestorsOnly(parent_rel)
                                    };
                                    self.reconcile_backup_unit_slice_with_scope(
                                        root,
                                        &root_dir,
                                        trust_inodes,
                                        &base_ignore,
                                        None,
                                        vec![tracked],
                                        Vec::new(),
                                        &[],
                                        folder_scope,
                                        RejectedScope::Prefix(&pfx),
                                        0,
                                        &mut remaining_delete_budget,
                                        cancel,
                                        progress,
                                    )
                                    .await?
                                }
                            }
                        };
                        if let Some(breaker) = totals.add_completed(rep) {
                            return Ok(breaker);
                        }
                    } else if keep_deleted_on_box {
                        let removed = self.store.delete_tracked_items_by_prefix(root.id, &pfx)?;
                        totals.actions_executed += removed;
                    } else {
                        let tracked_under =
                            self.store.list_tracked_items_by_prefix(root.id, &pfx)?;
                        if !tracked_under.is_empty() {
                            let rep = self
                                .reconcile_backup_unit_slice_with_scope(
                                    root,
                                    &root_dir,
                                    trust_inodes,
                                    &base_ignore,
                                    None,
                                    tracked_under,
                                    Vec::new(),
                                    &[],
                                    FolderMapScope::PrefixAndAncestors(&pfx),
                                    RejectedScope::Prefix(&pfx),
                                    0,
                                    &mut remaining_delete_budget,
                                    cancel,
                                    progress,
                                )
                                .await?;
                            if let Some(breaker) = totals.add_completed(rep) {
                                return Ok(breaker);
                            }
                        }
                    }
                }
                Ok(meta) if meta.file_type().is_symlink() => {
                    continue;
                }
                Ok(meta) if meta.is_dir() => {
                    let (anc_ok, anc_rep) = self
                        .ensure_backup_ancestors_tracked(
                            root,
                            &root_dir,
                            &pfx,
                            trust_inodes,
                            &base_ignore,
                            &mut remaining_delete_budget,
                            cancel,
                            progress,
                        )
                        .await?;
                    if let Some(breaker) = totals.add_completed(anc_rep) {
                        return Ok(breaker);
                    }
                    if !anc_ok {
                        continue;
                    }

                    let db_exceeds = self.store.count_tracked_items_under_prefix_capped(
                        root.id,
                        &pfx,
                        window_limit + 1,
                    )? > window_limit;
                    let exceeds_window = if db_exceeds {
                        true
                    } else {
                        let probe_root = root_dir.clone();
                        let probe_dir = pfx.clone();
                        let probe_ignore = base_ignore.clone();
                        let probe_name_cfg = self.backup_scan_name_config(root);
                        let probe_cancel = cancel.cloned();
                        let probe_res = tokio::task::spawn_blocking(move || {
                            probe_subtree_exceeds_limit(
                                &probe_root,
                                &probe_dir,
                                &probe_ignore,
                                probe_name_cfg,
                                window_limit,
                                probe_cancel.as_ref(),
                            )
                        })
                        .await
                        .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))?;
                        match probe_res {
                            Ok(exceeds) => exceeds,
                            Err(ReconcileError::Io(ref io_err))
                                if matches!(
                                    io_err.kind(),
                                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                                ) =>
                            {
                                tracing::info!(
                                    root = %root.name,
                                    prefix = %pfx,
                                    "scoped backup directory vanished during size probe; skipping transient churn"
                                );
                                false
                            }
                            Err(err) => return Err(err),
                        }
                    };

                    let rep = if exceeds_window {
                        let mut ephemeral_ckpt = BackupScanCheckpoint::default();
                        self.reconcile_backup_large_unit_streaming(
                            root,
                            &root_dir,
                            &pfx,
                            None,
                            trust_inodes,
                            &base_ignore,
                            &mut ephemeral_ckpt,
                            None,
                            &mut remaining_delete_budget,
                            None,
                            cancel,
                            progress,
                        )
                        .await?
                    } else {
                        self.reconcile_backup_small_subtree_oneshot(
                            root,
                            &root_dir,
                            &pfx,
                            trust_inodes,
                            &base_ignore,
                            &mut remaining_delete_budget,
                            None,
                            cancel,
                            progress,
                        )
                        .await?
                    };
                    if let Some(breaker) = totals.add_completed(rep) {
                        return Ok(breaker);
                    }
                }
                Ok(meta) if meta.is_file() => {
                    let eff_ignore = ignore_for_rel_prefix(&root_dir, &pfx, &base_ignore);
                    if eff_ignore.should_ignore_local_with_disk_root(&root_dir, &pfx, false) {
                        let untrack_rep = self
                            .untrack_ignored_async(root.id, &root_dir, Some(&pfx), &[])
                            .await?;
                        totals.actions_executed +=
                            untrack_rep.untracked_files + untrack_rep.untracked_folders;
                        continue;
                    }
                    let name = pfx.rsplit_once('/').map(|(_, n)| n).unwrap_or(pfx.as_str());
                    let parent_rel = parent_rel_of(&pfx);
                    let snap = if name_cfg.is_zero_overhead_skip() {
                        if validate_box_item_name(name).is_err() {
                            continue;
                        }
                        let mtime_ns = metadata_mtime_ns(&meta).unwrap_or(0);
                        let (dev, ino) = extract_dev_ino(&full_path, &meta, trust_inodes);
                        LocalSnapshotEntry {
                            rel_path: pfx.clone(),
                            name: name.to_string(),
                            item_type: ItemType::File,
                            size: meta.len(),
                            mtime_ns,
                            dev,
                            ino,
                            sha1: None,
                            remote_name: None,
                        }
                    } else {
                        let (_, parent_scan) = self
                            .scan_backup_direct_children_async(
                                root.id,
                                &root_dir,
                                parent_rel,
                                &base_ignore,
                                name_cfg,
                                trust_inodes,
                            )
                            .await?;
                        if let Some(found) = parent_scan
                            .entries
                            .into_iter()
                            .find(|e| e.rel_path == pfx && e.item_type == ItemType::File)
                        {
                            found
                        } else {
                            let existing_rej: Vec<RejectedUpload> = self
                                .store
                                .get_rejected_upload(root.id, &pfx)?
                                .into_iter()
                                .collect();
                            let pfx_collisions: Vec<CaseCollisionWarning> = parent_scan
                                .case_collisions
                                .into_iter()
                                .filter(|c| c.skipped_rel_path == pfx)
                                .collect();
                            let pfx_invalids: Vec<InvalidNameWarning> = parent_scan
                                .invalid_names
                                .into_iter()
                                .filter(|i| i.skipped_rel_path == pfx)
                                .collect();
                            totals.case_collisions_skipped += self.sync_scan_warnings(
                                root.id,
                                &existing_rej,
                                &pfx_collisions,
                                &pfx_invalids,
                            )?;
                            continue;
                        }
                    };
                    let (anc_ok, anc_rep) = self
                        .ensure_backup_ancestors_tracked(
                            root,
                            &root_dir,
                            &pfx,
                            trust_inodes,
                            &base_ignore,
                            &mut remaining_delete_budget,
                            cancel,
                            progress,
                        )
                        .await?;
                    if let Some(breaker) = totals.add_completed(anc_rep) {
                        return Ok(breaker);
                    }
                    if !anc_ok {
                        continue;
                    }
                    let unit_baseline: Vec<TrackedItem> = self
                        .store
                        .get_tracked_item_by_rel_path(root.id, &pfx)?
                        .into_iter()
                        .collect();
                    let folder_scope = if parent_rel.is_empty() {
                        FolderMapScope::None
                    } else {
                        FolderMapScope::AncestorsOnly(parent_rel)
                    };
                    let rep = self
                        .reconcile_backup_unit_slice_with_scope(
                            root,
                            &root_dir,
                            trust_inodes,
                            &base_ignore,
                            Some(&eff_ignore),
                            unit_baseline,
                            vec![snap],
                            &[],
                            folder_scope,
                            RejectedScope::Prefix(&pfx),
                            0,
                            &mut remaining_delete_budget,
                            cancel,
                            progress,
                        )
                        .await?;
                    if let Some(breaker) = totals.add_completed(rep) {
                        return Ok(breaker);
                    }
                }
                Ok(_) => {}
            }
        }

        trim_allocator_heap_with_store(Some(&self.store));
        Ok(totals.into_report())
        })
        .await
    }

    /// Streams a huge (`> backup_streaming_window_size`) top-level `BackupUploadOnly` directory
    /// using an iterative component-ordered DFS stack:
    /// - Small child subdirectories (`<= window_size` on disk AND in SQLite) run in one atomic slice.
    /// - Huge or flat subdirectories split into direct-file rolling windows (`O(window_size)` RAM)
    ///   with durable mid-directory and per-directory cursor checkpointing.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn reconcile_backup_large_unit_streaming(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        top_dir: &str,
        top_dir_remote_name: Option<String>,
        trust_inodes: bool,
        base_ignore: &IgnoreFilter,
        checkpoint: &mut BackupScanCheckpoint,
        ckpt_key: Option<&str>,
        remaining_delete_budget: &mut StreamingDeleteBudget,
        yield_probe: Option<&BackupYieldProbe>,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        Box::pin(async move {
        check_cancelled(cancel)?;
        let window_limit = self.backup_streaming_window_size.max(1);
        let name_cfg = self.backup_scan_name_config(root);
        let resolved_top_dir_remote_name =
            if top_dir_remote_name.is_some() || name_cfg.is_zero_overhead_skip() {
                top_dir_remote_name
            } else {
                let parent_rel = parent_rel_of(top_dir);
                self.scan_backup_direct_children_async(
                    root.id,
                    root_dir,
                    parent_rel,
                    base_ignore,
                    name_cfg,
                    trust_inodes,
                )
                .await
                .ok()
                .and_then(|(_, scan)| {
                    scan.entries
                        .into_iter()
                        .find(|e| e.rel_path == top_dir && e.item_type == ItemType::Folder)
                        .and_then(|e| e.remote_name)
                })
            };
        if checkpoint.active_unit.as_deref() != Some(top_dir) {
            checkpoint.active_unit = Some(top_dir.to_string());
            checkpoint.active_unit_dir_cursor = None;
            checkpoint.active_unit_cursor_children_pending = false;
            checkpoint.active_flat_dir = None;
            checkpoint.active_flat_file_cursor = None;
            checkpoint.active_unit_uploads = 0;
            self.save_backup_checkpoint(ckpt_key, checkpoint)?;
        }

        tracing::info!(
            root = %root.name,
            unit = %top_dir,
            window_size = window_limit,
            resume_dir_cursor = ?checkpoint.active_unit_dir_cursor,
            resume_flat_dir = ?checkpoint.active_flat_dir,
            resume_unit_uploads = checkpoint.active_unit_uploads,
            "streaming large backup unit with pipelined lanes & recursive subtree splitting"
        );

        let mut planned_ckpt = checkpoint.clone();
        let mut pipeline = BackupHeavyTransferPipeline::new(
            self,
            root,
            root_dir,
            trust_inodes,
            checkpoint.clone(),
            yield_probe,
            cancel,
        );
        let mut stream_state = StreamingUnitProgressState {
            totals: SyncRunTotals::default(),
            unit_uploads_base: checkpoint.active_unit_uploads,
            root_may_have_rejected: self.store.has_rejected_uploads_for_root(root.id)?,
            pending_small: SmallSubtreeCoalesceBatch::default(),
            last_unit_heartbeat: std::time::Instant::now(),
            uploads_at_last_unit_hb: 0,
        };
        let top_parent_ignore = Arc::new(ignore_for_rel_prefix(root_dir, top_dir, base_ignore));
        let mut dir_stack: Vec<(String, Option<String>, Arc<IgnoreFilter>)> = vec![(
            top_dir.to_string(),
            resolved_top_dir_remote_name,
            top_parent_ignore,
        )];

        while let Some((dir_rel, dir_remote_name, parent_ignore)) = dir_stack.pop() {
            if let Err(err) = check_cancelled(cancel) {
                pipeline
                    .abort_and_flush_best_effort(self, ckpt_key, cancel)
                    .await;
                *checkpoint = pipeline.durable_ckpt().clone();
                return Err(err);
            }
            let resume_action = classify_backup_resume_dir(
                &dir_rel,
                planned_ckpt.active_unit_dir_cursor.as_deref(),
                planned_ckpt.active_unit_cursor_children_pending,
            );
            if resume_action == BackupResumeDirAction::SkipAll {
                continue;
            }

            if !to_os_fs_path(&rel_path_to_local_path(root_dir, &dir_rel)).is_dir() {
                if let Some(breaker) = self
                    .flush_coalesced_small_subtrees(
                        root,
                        root_dir,
                        top_dir,
                        trust_inodes,
                        base_ignore,
                        &mut planned_ckpt,
                        ckpt_key,
                        &mut stream_state,
                        &mut pipeline,
                        remaining_delete_budget,
                        true,
                        cancel,
                        progress,
                    )
                    .await?
                {
                    *checkpoint = pipeline.durable_ckpt().clone();
                    return Ok(breaker);
                }
                if let Err(err) = pipeline.drain_all(self, ckpt_key, cancel, progress).await {
                    *checkpoint = pipeline.durable_ckpt().clone();
                    return Err(err);
                }
                pipeline.take_totals_into(
                    &mut stream_state.totals,
                    &mut stream_state.root_may_have_rejected,
                );
                if yield_probe.is_some_and(BackupYieldProbe::did_yield) {
                    *checkpoint = pipeline.durable_ckpt().clone();
                    return Ok(stream_state.totals.into_report());
                }
                // Directory vanished concurrently (or was removed between crash and resume).
                if resume_action == BackupResumeDirAction::ProcessNormally {
                    let rep = self
                        .reconcile_missing_backup_folder(
                            root,
                            root_dir,
                            trust_inodes,
                            base_ignore,
                            &dir_rel,
                            remaining_delete_budget,
                            cancel,
                            progress,
                        )
                        .await?;
                    if let Some(breaker) = stream_state.totals.add_completed(rep) {
                        *checkpoint = pipeline.durable_ckpt().clone();
                        return Ok(breaker);
                    }
                    planned_ckpt.active_unit_dir_cursor = Some(dir_rel);
                    planned_ckpt.active_unit_cursor_children_pending = false;
                    planned_ckpt.active_flat_dir = None;
                    planned_ckpt.active_flat_file_cursor = None;
                    pipeline
                        .enqueue_slice(
                            self,
                            ckpt_key,
                            Vec::new(),
                            Some(planned_ckpt.clone()),
                            0,
                            true,
                            cancel,
                            progress,
                        )
                        .await?;
                }
                continue;
            }

            // When not mid-flat-dir and not descending through an ancestor of a deeper cursor,
            // single-pass probe+scan nested directories that fit inside `small_subtree_cap`
            // (`<= 1,024` entries), coalescing consecutive small sibling subtrees into byte- and
            // entry-bounded slices while larger nested subfolders split recursively.
            let small_subtree_cap = window_limit.clamp(1, MAX_COALESCED_SMALL_BATCH_ENTRIES);
            let resuming_flat_here =
                planned_ckpt.active_flat_dir.as_deref() == Some(dir_rel.as_str());
            if resume_action == BackupResumeDirAction::ProcessNormally && !resuming_flat_here {
                let db_count = match self.store.count_tracked_items_under_prefix_capped(
                    root.id,
                    &dir_rel,
                    small_subtree_cap + 1,
                ) {
                    Ok(c) => c,
                    Err(err) => {
                        pipeline
                            .abort_and_flush_best_effort(self, ckpt_key, cancel)
                            .await;
                        *checkpoint = pipeline.durable_ckpt().clone();
                        return Err(err.into());
                    }
                };
                let probe_res = if db_count > small_subtree_cap {
                    SubtreeProbeResult::ExceedsLimit
                } else {
                    let store_for_lookup = Arc::clone(&self.store);
                    let mapped_rel_names =
                        Arc::new(self.store.list_mapped_rel_paths_for_root(root.id)?);
                    let root_id_for_lookup = root.id;
                    let probe_root = root_dir.to_path_buf();
                    let probe_dir = dir_rel.clone();
                    let probe_dir_rn = dir_remote_name.clone();
                    let probe_ignore = Arc::clone(&parent_ignore);
                    let probe_cancel = cancel.cloned();
                    match tokio::task::spawn_blocking(move || {
                        probe_or_scan_small_subtree_with_parent_ignore(
                            &probe_root,
                            &probe_dir,
                            probe_dir_rn,
                            probe_ignore,
                            &|rel| {
                                store_for_lookup
                                    .get_tracked_item_by_rel_path(root_id_for_lookup, rel)
                                    .ok()
                                    .flatten()
                                    .is_some()
                            },
                            &|rel| mapped_rel_names.get(rel).cloned(),
                            name_cfg,
                            trust_inodes,
                            small_subtree_cap,
                            probe_cancel.as_ref(),
                        )
                    })
                    .await
                    {
                        Ok(Ok(res)) => res,
                        Ok(Err(ReconcileError::Io(ref io_err)))
                            if matches!(
                                io_err.kind(),
                                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                            ) =>
                        {
                            tracing::info!(
                                root = %root.name,
                                dir_rel = %dir_rel,
                                "streaming backup subtree vanished during probe; skipping transient churn"
                            );
                            SubtreeProbeResult::Small(LocalScanOutput::default())
                        }
                        Ok(Err(err)) => {
                            pipeline
                                .abort_and_flush_best_effort(self, ckpt_key, cancel)
                                .await;
                            *checkpoint = pipeline.durable_ckpt().clone();
                            return Err(err);
                        }
                        Err(e) => {
                            pipeline
                                .abort_and_flush_best_effort(self, ckpt_key, cancel)
                                .await;
                            *checkpoint = pipeline.durable_ckpt().clone();
                            return Err(ReconcileError::Io(io::Error::other(e.to_string())));
                        }
                    }
                };

                if let SubtreeProbeResult::Small(scan_out) = probe_res {
                    let subtree_cost = scan_out.entries.len().max(db_count);
                    let subtree_bytes: u64 = scan_out.entries.iter().map(|e| e.size).sum();
                    let entry_cap = small_subtree_cap;
                    if !stream_state.pending_small.prefixes.is_empty()
                        && (stream_state
                            .pending_small
                            .total_cost
                            .saturating_add(subtree_cost)
                            > entry_cap
                            || stream_state
                                .pending_small
                                .total_bytes
                                .saturating_add(subtree_bytes)
                                > MAX_COALESCED_SMALL_BATCH_BYTES
                            || stream_state.pending_small.prefixes.len()
                                >= MAX_COALESCED_SMALL_PREFIXES)
                    {
                        if let Some(breaker) = self
                            .flush_coalesced_small_subtrees(
                                root,
                                root_dir,
                                top_dir,
                                trust_inodes,
                                base_ignore,
                                &mut planned_ckpt,
                                ckpt_key,
                                &mut stream_state,
                                &mut pipeline,
                                remaining_delete_budget,
                                false,
                                cancel,
                                progress,
                            )
                            .await?
                        {
                            *checkpoint = pipeline.durable_ckpt().clone();
                            return Ok(breaker);
                        }
                        if yield_probe.is_some_and(|p| p.did_yield() || p.should_yield()) {
                            pipeline
                                .yield_and_drain_in_flight(self, ckpt_key, cancel)
                                .await?;
                            pipeline.take_totals_into(
                                &mut stream_state.totals,
                                &mut stream_state.root_may_have_rejected,
                            );
                            *checkpoint = pipeline.durable_ckpt().clone();
                            if let Some(p) = yield_probe {
                                p.mark_yielded();
                            }
                            tracing::info!(
                                root = %root.name,
                                unit = %top_dir,
                                dir_cursor = ?checkpoint.active_unit_dir_cursor,
                                "yielding backup time-slice at streaming subtree checkpoint so queued sibling roots can sync"
                            );
                            return Ok(stream_state.totals.into_report());
                        }
                    }
                    let pre_untracked = if db_count > 0 || stream_state.root_may_have_rejected {
                        let untrack_rep = match self
                            .untrack_ignored_async(root.id, root_dir, Some(&dir_rel), &[])
                            .await
                        {
                            Ok(r) => r,
                            Err(err) => {
                                pipeline
                                    .abort_and_flush_best_effort(self, ckpt_key, cancel)
                                    .await;
                                *checkpoint = pipeline.durable_ckpt().clone();
                                return Err(err);
                            }
                        };
                        untrack_rep.untracked_files + untrack_rep.untracked_folders
                    } else {
                        0
                    };
                    if db_count > 0 {
                        let baseline =
                            match self.store.list_tracked_items_by_prefix(root.id, &dir_rel) {
                                Ok(b) => b,
                                Err(err) => {
                                    pipeline
                                        .abort_and_flush_best_effort(self, ckpt_key, cancel)
                                        .await;
                                    *checkpoint = pipeline.durable_ckpt().clone();
                                    return Err(err.into());
                                }
                            };
                        stream_state.pending_small.baseline.extend(baseline);
                    }
                    stream_state.pending_small.prefixes.push(dir_rel.clone());
                    stream_state.pending_small.entries.extend(scan_out.entries);
                    stream_state
                        .pending_small
                        .case_collisions
                        .extend(scan_out.case_collisions);
                    stream_state
                        .pending_small
                        .invalid_names
                        .extend(scan_out.invalid_names);
                    stream_state
                        .pending_small
                        .unreadable_prefixes
                        .extend(scan_out.unreadable_prefixes);
                    stream_state.pending_small.total_cost = stream_state
                        .pending_small
                        .total_cost
                        .saturating_add(subtree_cost);
                    stream_state.pending_small.total_bytes = stream_state
                        .pending_small
                        .total_bytes
                        .saturating_add(subtree_bytes);
                    stream_state.pending_small.pre_untracked += pre_untracked;
                    stream_state.pending_small.last_dir_rel = Some(dir_rel);
                    continue;
                }
            }

            // Flush any coalesced small subtrees before splitting a large directory or descending.
            if let Some(breaker) = self
                .flush_coalesced_small_subtrees(
                    root,
                    root_dir,
                    top_dir,
                    trust_inodes,
                    base_ignore,
                    &mut planned_ckpt,
                    ckpt_key,
                    &mut stream_state,
                    &mut pipeline,
                    remaining_delete_budget,
                    true,
                    cancel,
                    progress,
                )
                .await?
            {
                *checkpoint = pipeline.durable_ckpt().clone();
                return Ok(breaker);
            }
            if yield_probe.is_some_and(|p| p.did_yield() || p.should_yield()) {
                pipeline
                    .yield_and_drain_in_flight(self, ckpt_key, cancel)
                    .await?;
                pipeline.take_totals_into(
                    &mut stream_state.totals,
                    &mut stream_state.root_may_have_rejected,
                );
                *checkpoint = pipeline.durable_ckpt().clone();
                if let Some(p) = yield_probe {
                    p.mark_yielded();
                }
                tracing::info!(
                    root = %root.name,
                    unit = %top_dir,
                    dir_cursor = ?checkpoint.active_unit_dir_cursor,
                    "yielding backup time-slice at streaming directory boundary so queued sibling roots can sync"
                );
                return Ok(stream_state.totals.into_report());
            }

            // Split directory `dir_rel`: scan ONLY its immediate children (zero-extra-syscall
            // `.boxignore` detection reusing `parent_ignore` + lazy SQLite case-collision lookup).
            let store_for_lookup = Arc::clone(&self.store);
            let mapped_rel_names = Arc::new(self.store.list_mapped_rel_paths_for_root(root.id)?);
            let root_id_for_lookup = root.id;
            let scan_root_dir = root_dir.to_path_buf();
            let scan_dir_rel = dir_rel.clone();
            let scan_parent_ignore = Arc::clone(&parent_ignore);
            let (dir_ignore, direct_scan) = match tokio::task::spawn_blocking(move || {
                scan_local_direct_children_with_parent_ignore_and_policy(
                    &scan_root_dir,
                    &scan_dir_rel,
                    scan_parent_ignore,
                    &|rel| {
                        store_for_lookup
                            .get_tracked_item_by_rel_path(root_id_for_lookup, rel)
                            .ok()
                            .flatten()
                            .is_some()
                    },
                    &|rel| mapped_rel_names.get(rel).cloned(),
                    name_cfg,
                    trust_inodes,
                )
            })
            .await
            {
                Ok(Ok(res)) => res,
                Ok(Err(ReconcileError::Io(ref io_err)))
                    if matches!(
                        io_err.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    tracing::info!(
                        root = %root.name,
                        dir_rel = %dir_rel,
                        "streaming backup directory vanished during direct-child scan; skipping transient churn"
                    );
                    (Arc::clone(&parent_ignore), LocalScanOutput::default())
                }
                Ok(Err(err)) => {
                    pipeline
                        .abort_and_flush_best_effort(self, ckpt_key, cancel)
                        .await;
                    *checkpoint = pipeline.durable_ckpt().clone();
                    return Err(err);
                }
                Err(e) => {
                    pipeline
                        .abort_and_flush_best_effort(self, ckpt_key, cancel)
                        .await;
                    *checkpoint = pipeline.durable_ckpt().clone();
                    return Err(ReconcileError::Io(io::Error::other(e.to_string())));
                }
            };
            if let Err(err) = check_cancelled(cancel) {
                pipeline
                    .abort_and_flush_best_effort(self, ckpt_key, cancel)
                    .await;
                *checkpoint = pipeline.durable_ckpt().clone();
                return Err(err);
            }

            if !direct_scan.unreadable_prefixes.is_empty() {
                log_unreadable_scan_prefixes(
                    &self.store,
                    root.id,
                    &direct_scan.unreadable_prefixes,
                );
                if direct_scan
                    .unreadable_prefixes
                    .iter()
                    .any(|p| p == &dir_rel)
                {
                    // Directory itself is unreadable: preserve tracked items inside it and move on.
                    planned_ckpt.active_unit_dir_cursor = Some(dir_rel);
                    planned_ckpt.active_unit_cursor_children_pending = false;
                    planned_ckpt.active_flat_dir = None;
                    planned_ckpt.active_flat_file_cursor = None;
                    pipeline
                        .enqueue_slice(
                            self,
                            ckpt_key,
                            Vec::new(),
                            Some(planned_ckpt.clone()),
                            0,
                            true,
                            cancel,
                            progress,
                        )
                        .await?;
                    continue;
                }
            }

            let mut dir_files: Vec<LocalSnapshotEntry> = Vec::new();
            let mut local_subdirs: Vec<(String, Option<String>)> = Vec::new();
            for entry in direct_scan.entries {
                match entry.item_type {
                    ItemType::File => dir_files.push(entry),
                    ItemType::Folder => local_subdirs.push((entry.rel_path, entry.remote_name)),
                }
            }
            dir_files.sort_by(|a, b| a.name.cmp(&b.name));
            local_subdirs.sort_by(|a, b| cmp_rel_path_components(&a.0, &b.0));

            if resume_action == BackupResumeDirAction::ProcessNormally {
                // If `dir_rel` was previously tracked as a File (File -> Folder swap), drain
                // in-flight heavy uploads first before replacing the remote file with a folder.
                if let Ok(Some(existing_item)) =
                    self.store.get_tracked_item_by_rel_path(root.id, &dir_rel)
                {
                    if existing_item.item_type == ItemType::File {
                        if let Err(err) = pipeline.drain_all(self, ckpt_key, cancel, progress).await
                        {
                            *checkpoint = pipeline.durable_ckpt().clone();
                            return Err(err);
                        }
                        if yield_probe.is_some_and(BackupYieldProbe::did_yield) {
                            pipeline.take_totals_into(
                                &mut stream_state.totals,
                                &mut stream_state.root_may_have_rejected,
                            );
                            *checkpoint = pipeline.durable_ckpt().clone();
                            return Ok(stream_state.totals.into_report());
                        }
                    }
                }
                // 1. Ensure `dir_rel` itself exists on Box & in SQLite before uploading children.
                let (dir_box_id_opt, ensure_rep) = match self
                    .ensure_backup_split_dir_tracked(
                        root,
                        root_dir,
                        &dir_rel,
                        dir_remote_name.as_deref(),
                        trust_inodes,
                        base_ignore,
                        remaining_delete_budget,
                        cancel,
                        progress,
                    )
                    .await
                {
                    Ok(res) => res,
                    Err(err) => {
                        pipeline
                            .abort_and_flush_best_effort(self, ckpt_key, cancel)
                            .await;
                        *checkpoint = pipeline.durable_ckpt().clone();
                        return Err(err);
                    }
                };
                if let Some(breaker) = stream_state.totals.add_completed(ensure_rep) {
                    pipeline
                        .abort_and_flush_best_effort(self, ckpt_key, cancel)
                        .await;
                    *checkpoint = pipeline.durable_ckpt().clone();
                    return Ok(breaker);
                }
                let Some(dir_box_id) = dir_box_id_opt else {
                    // Folder creation rejected (e.g. 403 read-only parent) or folder vanished:
                    // do not descend into its files or child subdirectories.
                    stream_state.root_may_have_rejected = true;
                    planned_ckpt.active_unit_dir_cursor = Some(dir_rel);
                    planned_ckpt.active_unit_cursor_children_pending = false;
                    planned_ckpt.active_flat_dir = None;
                    planned_ckpt.active_flat_file_cursor = None;
                    pipeline
                        .enqueue_slice(
                            self,
                            ckpt_key,
                            Vec::new(),
                            Some(planned_ckpt.clone()),
                            0,
                            true,
                            cancel,
                            progress,
                        )
                        .await?;
                    continue;
                };

                // 2. Sync direct-child scan warnings for `dir_rel` (skipping SQLite range query
                //    completely when the root has zero rejected rows and zero new scan warnings).
                let dir_case_collisions = if stream_state.root_may_have_rejected
                    || !direct_scan.case_collisions.is_empty()
                    || !direct_scan.invalid_names.is_empty()
                {
                    if !direct_scan.case_collisions.is_empty()
                        || !direct_scan.invalid_names.is_empty()
                    {
                        stream_state.root_may_have_rejected = true;
                    }
                    let existing_dir_rejected: Vec<RejectedUpload> = self
                        .store
                        .list_rejected_uploads_by_prefix(root.id, &dir_rel)?
                        .into_iter()
                        .filter(|r| parent_rel_of(&r.rel_path) == dir_rel.as_str())
                        .collect();
                    self.sync_scan_warnings(
                        root.id,
                        &existing_dir_rejected,
                        &direct_scan.case_collisions,
                        &direct_scan.invalid_names,
                    )?
                } else {
                    0
                };

                // 3. Reconcile ignored or missing direct tracked subfolders BEFORE direct files
                //    so Folder -> File type-swaps clear the remote Box folder before upload.
                let local_subdir_set: HashSet<&str> =
                    local_subdirs.iter().map(|(p, _)| p.as_str()).collect();
                let direct_tracked_subfolders = self
                    .store
                    .list_direct_tracked_subfolders(root.id, &dir_rel)?;
                for sub in direct_tracked_subfolders {
                    if let Err(err) = check_cancelled(cancel) {
                        pipeline
                            .abort_and_flush_best_effort(self, ckpt_key, cancel)
                            .await;
                        *checkpoint = pipeline.durable_ckpt().clone();
                        return Err(err);
                    }
                    if dir_ignore.is_box_id_excluded(&sub.box_id)
                        || dir_ignore.should_ignore_local_dir_on_disk(
                            &sub.rel_path,
                            &rel_path_to_local_path(root_dir, &sub.rel_path),
                        )
                    {
                        let rep = match self
                            .untrack_ignored_async(root.id, root_dir, Some(&sub.rel_path), &[])
                            .await
                        {
                            Ok(r) => r,
                            Err(err) => {
                                pipeline
                                    .abort_and_flush_best_effort(self, ckpt_key, cancel)
                                    .await;
                                *checkpoint = pipeline.durable_ckpt().clone();
                                return Err(err);
                            }
                        };
                        stream_state.totals.actions_executed +=
                            rep.untracked_files + rep.untracked_folders;
                    } else if !local_subdir_set.contains(sub.rel_path.as_str()) {
                        if let Err(err) = pipeline.drain_all(self, ckpt_key, cancel, progress).await
                        {
                            *checkpoint = pipeline.durable_ckpt().clone();
                            return Err(err);
                        }
                        if yield_probe.is_some_and(BackupYieldProbe::did_yield) {
                            pipeline.take_totals_into(
                                &mut stream_state.totals,
                                &mut stream_state.root_may_have_rejected,
                            );
                            *checkpoint = pipeline.durable_ckpt().clone();
                            return Ok(stream_state.totals.into_report());
                        }
                        let rep = match self
                            .reconcile_missing_backup_folder(
                                root,
                                root_dir,
                                trust_inodes,
                                base_ignore,
                                &sub.rel_path,
                                remaining_delete_budget,
                                cancel,
                                progress,
                            )
                            .await
                        {
                            Ok(r) => r,
                            Err(err) => {
                                pipeline
                                    .abort_and_flush_best_effort(self, ckpt_key, cancel)
                                    .await;
                                *checkpoint = pipeline.durable_ckpt().clone();
                                return Err(err);
                            }
                        };
                        if let Some(breaker) = stream_state.totals.add_completed(rep) {
                            *checkpoint = pipeline.durable_ckpt().clone();
                            return Ok(breaker);
                        }
                    }
                }

                // 4. Stream direct files of `dir_rel` in rolling `O(window_size)` windows,
                //    attaching Step 5's post-directory-files checkpoint cursor directly to the
                //    final window so heavy uploads continue in the background while child subdirs
                //    scan and upload small files concurrently.
                let mut post_dir_files_ckpt = planned_ckpt.clone();
                post_dir_files_ckpt.active_unit_dir_cursor = Some(dir_rel);
                post_dir_files_ckpt.active_unit_cursor_children_pending = !local_subdirs.is_empty();
                post_dir_files_ckpt.active_flat_dir = None;
                post_dir_files_ckpt.active_flat_file_cursor = None;

                let files_rep = match self
                    .reconcile_backup_dir_files_windowed(
                        root,
                        root_dir,
                        post_dir_files_ckpt
                            .active_unit_dir_cursor
                            .as_deref()
                            .unwrap_or(""),
                        &dir_box_id,
                        trust_inodes,
                        base_ignore,
                        &dir_ignore,
                        dir_files,
                        &direct_scan.unreadable_prefixes,
                        dir_case_collisions,
                        &mut planned_ckpt,
                        ckpt_key,
                        &mut pipeline,
                        Some(post_dir_files_ckpt.clone()),
                        remaining_delete_budget,
                        yield_probe,
                        cancel,
                        progress,
                    )
                    .await
                {
                    Ok(r) => r,
                    Err(err) => {
                        pipeline
                            .abort_and_flush_best_effort(self, ckpt_key, cancel)
                            .await;
                        *checkpoint = pipeline.durable_ckpt().clone();
                        return Err(err);
                    }
                };
                pipeline.take_totals_into(
                    &mut stream_state.totals,
                    &mut stream_state.root_may_have_rejected,
                );
                if matches!(
                    &files_rep,
                    SyncRunReport::Completed {
                        uploads_rejected,
                        ..
                    } if *uploads_rejected > 0
                ) {
                    stream_state.root_may_have_rejected = true;
                }
                if let Some(breaker) = stream_state.totals.add_completed(files_rep) {
                    pipeline
                        .abort_and_flush_best_effort(self, ckpt_key, cancel)
                        .await;
                    *checkpoint = pipeline.durable_ckpt().clone();
                    return Ok(breaker);
                }
                if yield_probe.is_some_and(BackupYieldProbe::did_yield) {
                    *checkpoint = pipeline.durable_ckpt().clone();
                    return Ok(stream_state.totals.into_report());
                }

                planned_ckpt = post_dir_files_ckpt;
                planned_ckpt.active_unit_uploads = stream_state.cumulative_unit_uploads();
                trim_allocator_heap_with_store(Some(&self.store));

                if yield_probe.is_some_and(|p| p.did_yield() || p.should_yield()) {
                    pipeline
                        .yield_and_drain_in_flight(self, ckpt_key, cancel)
                        .await?;
                    pipeline.take_totals_into(
                        &mut stream_state.totals,
                        &mut stream_state.root_may_have_rejected,
                    );
                    *checkpoint = pipeline.durable_ckpt().clone();
                    if let Some(p) = yield_probe {
                        p.mark_yielded();
                    }
                    tracing::info!(
                        root = %root.name,
                        unit = %top_dir,
                        dir_cursor = ?checkpoint.active_unit_dir_cursor,
                        "yielding backup time-slice after split-directory files checkpoint so queued sibling roots can sync"
                    );
                    return Ok(stream_state.totals.into_report());
                }
            } else {
                drop(dir_files);
            }

            // Push child subdirectories in reverse sorted order so `pop()` visits them in
            // strictly ascending component order, sharing `Arc<IgnoreFilter>` at O(1) cost.
            for (sub_rel, sub_rn) in local_subdirs.into_iter().rev() {
                dir_stack.push((sub_rel, sub_rn, Arc::clone(&dir_ignore)));
            }
        }

        if let Some(breaker) = self
            .flush_coalesced_small_subtrees(
                root,
                root_dir,
                top_dir,
                trust_inodes,
                base_ignore,
                &mut planned_ckpt,
                ckpt_key,
                &mut stream_state,
                &mut pipeline,
                remaining_delete_budget,
                true,
                cancel,
                progress,
            )
            .await?
        {
            pipeline
                .abort_and_flush_best_effort(self, ckpt_key, cancel)
                .await;
            *checkpoint = pipeline.durable_ckpt().clone();
            return Ok(breaker);
        }
        if let Err(err) = pipeline.drain_all(self, ckpt_key, cancel, progress).await {
            *checkpoint = pipeline.durable_ckpt().clone();
            return Err(err);
        }
        pipeline.take_totals_into(
            &mut stream_state.totals,
            &mut stream_state.root_may_have_rejected,
        );
        *checkpoint = pipeline.durable_ckpt().clone();
        Ok(stream_state.totals.into_report())
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn flush_coalesced_small_subtrees(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        top_dir: &str,
        trust_inodes: bool,
        base_ignore: &IgnoreFilter,
        planned_ckpt: &mut BackupScanCheckpoint,
        ckpt_key: Option<&str>,
        stream_state: &mut StreamingUnitProgressState,
        pipeline: &mut BackupHeavyTransferPipeline,
        remaining_delete_budget: &mut StreamingDeleteBudget,
        force_save: bool,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<Option<SyncRunReport>, ReconcileError> {
        Box::pin(async move {
            if stream_state.pending_small.prefixes.is_empty() {
                if force_save {
                    pipeline
                        .advance_contiguous_cursor(self, ckpt_key, true, cancel)
                        .await?;
                }
                return Ok(None);
            }

            let batch = std::mem::take(&mut stream_state.pending_small);
            if !batch.unreadable_prefixes.is_empty() {
                log_unreadable_scan_prefixes(&self.store, root.id, &batch.unreadable_prefixes);
            }
            let batch_case_collisions = if stream_state.root_may_have_rejected
                || !batch.case_collisions.is_empty()
                || !batch.invalid_names.is_empty()
            {
                if !batch.case_collisions.is_empty() || !batch.invalid_names.is_empty() {
                    stream_state.root_may_have_rejected = true;
                }
                let mut existing_rejected = Vec::new();
                if stream_state.root_may_have_rejected {
                    for pfx in &batch.prefixes {
                        match self.store.list_rejected_uploads_by_prefix(root.id, pfx) {
                            Ok(rows) => existing_rejected.extend(rows),
                            Err(err) => {
                                pipeline
                                    .abort_and_flush_best_effort(self, ckpt_key, cancel)
                                    .await;
                                return Err(err.into());
                            }
                        }
                    }
                }
                match self.sync_scan_warnings(
                    root.id,
                    &existing_rejected,
                    &batch.case_collisions,
                    &batch.invalid_names,
                ) {
                    Ok(n) => n,
                    Err(err) => {
                        pipeline
                            .abort_and_flush_best_effort(self, ckpt_key, cancel)
                            .await;
                        return Err(err);
                    }
                }
            } else {
                0
            };

            let flush_yield_probe = pipeline.yield_probe.clone();
            let mut heavy_sink = DeferredHeavySliceSink::default();
            let rep = match self
                .reconcile_backup_unit_slice_with_scope_inner(
                    root,
                    root_dir,
                    trust_inodes,
                    base_ignore,
                    None,
                    batch.baseline,
                    batch.entries,
                    &batch.unreadable_prefixes,
                    FolderMapScope::MultiplePrefixes(&batch.prefixes),
                    RejectedScope::MultiplePrefixes(&batch.prefixes),
                    batch_case_collisions,
                    remaining_delete_budget,
                    Some(&mut heavy_sink),
                    flush_yield_probe.as_ref(),
                    cancel,
                    progress,
                )
                .await
            {
                Ok(r) => r,
                Err(err) => {
                    pipeline
                        .abort_and_flush_best_effort(self, ckpt_key, cancel)
                        .await;
                    return Err(err);
                }
            };

            let batch_actions = match &rep {
                SyncRunReport::Completed {
                    actions_executed,
                    uploads_rejected,
                    case_collisions_skipped,
                    ..
                } => {
                    if *uploads_rejected > 0 || *case_collisions_skipped > 0 {
                        stream_state.root_may_have_rejected = true;
                    }
                    *actions_executed + batch.pre_untracked
                }
                SyncRunReport::CircuitBreakerTripped { .. } => 0,
            };
            stream_state.totals.actions_executed += batch.pre_untracked;
            if let Some(breaker) = stream_state.totals.add_completed(rep) {
                pipeline
                    .abort_and_flush_best_effort(self, ckpt_key, cancel)
                    .await;
                return Ok(Some(breaker));
            }

            if flush_yield_probe
                .as_ref()
                .is_some_and(BackupYieldProbe::did_yield)
            {
                pipeline
                    .yield_and_drain_in_flight(self, ckpt_key, cancel)
                    .await?;
                pipeline.take_totals_into(
                    &mut stream_state.totals,
                    &mut stream_state.root_may_have_rejected,
                );
                return Ok(None);
            }

            planned_ckpt.active_unit_dir_cursor = batch.last_dir_rel;
            planned_ckpt.active_unit_cursor_children_pending = false;
            planned_ckpt.active_flat_dir = None;
            planned_ckpt.active_flat_file_cursor = None;
            planned_ckpt.active_unit_uploads = stream_state.cumulative_unit_uploads();

            if let Err(err) = pipeline
                .enqueue_slice(
                    self,
                    ckpt_key,
                    heavy_sink.tasks,
                    Some(planned_ckpt.clone()),
                    batch_actions,
                    force_save,
                    cancel,
                    progress,
                )
                .await
            {
                pipeline
                    .abort_and_flush_best_effort(self, ckpt_key, cancel)
                    .await;
                return Err(err);
            }
            pipeline.take_totals_into(
                &mut stream_state.totals,
                &mut stream_state.root_may_have_rejected,
            );
            planned_ckpt.active_unit_uploads = stream_state.cumulative_unit_uploads();
            if batch_actions > 0 && force_save {
                trim_allocator_heap_with_store(Some(&self.store));
            }

            let unit_uploads_since_hb = stream_state
                .totals
                .uploads
                .saturating_sub(stream_state.uploads_at_last_unit_hb);
            let unit_hb_elapsed = stream_state.last_unit_heartbeat.elapsed();
            if should_emit_upload_heartbeat(unit_uploads_since_hb, unit_hb_elapsed) {
                let elapsed_secs = unit_hb_elapsed.as_secs_f64().max(0.001);
                let rate = unit_uploads_since_hb as f64 / elapsed_secs;
                tracing::info!(
                    root = %root.name,
                    unit = %top_dir,
                    unit_uploads = stream_state.cumulative_unit_uploads(),
                    files_per_sec = format_args!("{rate:.2}"),
                    "streaming backup unit progress heartbeat"
                );
                stream_state.last_unit_heartbeat = std::time::Instant::now();
                stream_state.uploads_at_last_unit_hb = stream_state.totals.uploads;
            }

            Ok(None)
        })
        .await
    }

    /// Ensures a split directory `dir_rel` exists on Box and in SQLite `tracked_items` before
    /// its direct files or child subdirectories are streamed. Returns `(Some(box_id), report)`
    /// when ready, or `(None, report)` when creation was rejected (e.g. `403`) or skipped.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn ensure_backup_split_dir_tracked(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        dir_rel: &str,
        known_remote_name: Option<&str>,
        trust_inodes: bool,
        base_ignore: &IgnoreFilter,
        remaining_delete_budget: &mut StreamingDeleteBudget,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<(Option<String>, SyncRunReport), ReconcileError> {
        check_cancelled(cancel)?;
        let existing = self.store.get_tracked_item_by_rel_path(root.id, dir_rel)?;
        if let Some(ref item) = existing {
            if item.item_type == ItemType::Folder {
                return Ok((Some(item.box_id.clone()), SyncRunReport::empty_completed()));
            }
        }

        let full_path = rel_path_to_local_path(root_dir, dir_rel);
        let os_path = to_os_fs_path(&full_path);
        let meta = match fs::symlink_metadata(&os_path) {
            Ok(m) if m.is_dir() => m,
            _ => return Ok((None, SyncRunReport::empty_completed())),
        };
        let resolved_remote_name = if let Some(rn) = known_remote_name {
            Some(rn.to_string())
        } else {
            let name_cfg = self.backup_scan_name_config(root);
            if name_cfg.is_zero_overhead_skip() {
                None
            } else {
                let parent_rel = parent_rel_of(dir_rel);
                let (_, parent_scan) = self
                    .scan_backup_direct_children_async(
                        root.id,
                        root_dir,
                        parent_rel,
                        base_ignore,
                        name_cfg,
                        trust_inodes,
                    )
                    .await?;
                let Some(found) = parent_scan
                    .entries
                    .into_iter()
                    .find(|e| e.rel_path == dir_rel && e.item_type == ItemType::Folder)
                else {
                    let existing_rej: Vec<RejectedUpload> = self
                        .store
                        .get_rejected_upload(root.id, dir_rel)?
                        .into_iter()
                        .collect();
                    let dir_collisions: Vec<CaseCollisionWarning> = parent_scan
                        .case_collisions
                        .into_iter()
                        .filter(|c| c.skipped_rel_path == dir_rel)
                        .collect();
                    let dir_invalids: Vec<InvalidNameWarning> = parent_scan
                        .invalid_names
                        .into_iter()
                        .filter(|i| i.skipped_rel_path == dir_rel)
                        .collect();
                    let skipped = self.sync_scan_warnings(
                        root.id,
                        &existing_rej,
                        &dir_collisions,
                        &dir_invalids,
                    )?;
                    return Ok((
                        None,
                        SyncRunReport::Completed {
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
                            case_collisions_skipped: skipped,
                        },
                    ));
                };
                found.remote_name
            }
        };
        let name = dir_rel
            .rsplit_once('/')
            .map(|(_, n)| n)
            .unwrap_or(dir_rel)
            .to_string();
        let mtime_ns = metadata_mtime_ns(&meta).unwrap_or(0);
        let (dev, ino) = extract_dev_ino(&full_path, &meta, trust_inodes);
        let dir_snap = LocalSnapshotEntry {
            rel_path: dir_rel.to_string(),
            name,
            item_type: ItemType::Folder,
            size: 0,
            mtime_ns,
            dev,
            ino,
            sha1: None,
            remote_name: resolved_remote_name,
        };

        // Defensive File -> Folder type-swap: delete old tracked File before creating Folder.
        if let Some(old_file) = existing {
            let parent_rel = parent_rel_of(dir_rel);
            let folder_scope = if parent_rel.is_empty() {
                FolderMapScope::None
            } else {
                FolderMapScope::AncestorsOnly(parent_rel)
            };
            let rep = self
                .reconcile_backup_unit_slice_with_scope(
                    root,
                    root_dir,
                    trust_inodes,
                    base_ignore,
                    None,
                    vec![old_file],
                    vec![dir_snap],
                    &[],
                    folder_scope,
                    RejectedScope::DirectChildrenOf(parent_rel),
                    0,
                    remaining_delete_budget,
                    cancel,
                    progress,
                )
                .await?;
            if matches!(rep, SyncRunReport::CircuitBreakerTripped { .. }) {
                return Ok((None, rep));
            }
            let after = self.store.get_tracked_item_by_rel_path(root.id, dir_rel)?;
            let id = after.and_then(|i| (i.item_type == ItemType::Folder).then_some(i.box_id));
            return Ok((id, rep));
        }

        // Skip unchanged previously rejected folder creations (e.g. 403 read-only parent).
        let existing_rej: Vec<RejectedUpload> = self
            .store
            .get_rejected_upload(root.id, dir_rel)?
            .into_iter()
            .collect();
        let actions = self.filter_unchanged_rejected_actions(
            root.id,
            std::slice::from_ref(&dir_snap),
            &existing_rej,
            vec![SyncAction::CreateRemoteFolder {
                local: Box::new(dir_snap.clone()),
            }],
        )?;
        if actions.is_empty() {
            return Ok((None, SyncRunReport::empty_completed()));
        }

        let parent_rel = parent_rel_of(dir_rel);
        let folder_scope = if parent_rel.is_empty() {
            FolderMapScope::None
        } else {
            FolderMapScope::AncestorsOnly(parent_rel)
        };
        let rep = self
            .execute_plan_with_hooks_scoped(
                root,
                root_dir,
                trust_inodes,
                0,
                actions,
                folder_scope,
                cancel,
                progress,
            )
            .await?;
        let after = self.store.get_tracked_item_by_rel_path(root.id, dir_rel)?;
        let id = after.and_then(|i| (i.item_type == ItemType::Folder).then_some(i.box_id));
        Ok((id, rep))
    }

    /// Reconciles a locally missing tracked folder `dir_rel` in `BackupUploadOnly` mode.
    /// For small subtrees (`<= window_size`) reuses `reconcile_backup_unit_slice_with_scope`;
    /// for huge missing subtrees (`> window_size`) checks Box with a single `get_folder_info`
    /// call and indexed SQLite summary so mass-delete circuit breakers trip in milliseconds
    /// without loading 100K+ rows or crawling remote Box trees.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn reconcile_missing_backup_folder(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        trust_inodes: bool,
        base_ignore: &IgnoreFilter,
        dir_rel: &str,
        remaining_delete_budget: &mut StreamingDeleteBudget,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        check_cancelled(cancel)?;
        let Some(tracked_folder) = self.store.get_tracked_item_by_rel_path(root.id, dir_rel)?
        else {
            return Ok(SyncRunReport::empty_completed());
        };
        let backup_delete_policy = self
            .store
            .get_root_backup_delete_policy(root.id)
            .unwrap_or_default();
        if root.sync_mode == SyncMode::BackupUploadOnly
            && backup_delete_policy == BackupDeletePolicy::KeepOnBox
        {
            // Append-only archival backup: keep backed-up folder & files safely on Box forever
            // and untrack locally in SQLite with zero Box DELETE calls and zero circuit-breaker pauses.
            let removed = self
                .store
                .delete_tracked_items_by_prefix(root.id, dir_rel)?;
            return Ok(SyncRunReport::Completed {
                actions_executed: removed,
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
            });
        }
        let window_limit = self.backup_streaming_window_size.max(1);
        let tracked_count = self.store.count_tracked_items_under_prefix_capped(
            root.id,
            dir_rel,
            window_limit + 1,
        )?;
        if tracked_count <= window_limit {
            let unit_baseline = self.store.list_tracked_items_by_prefix(root.id, dir_rel)?;
            if unit_baseline.is_empty() {
                return Ok(SyncRunReport::empty_completed());
            }
            return self
                .reconcile_backup_unit_slice_with_scope(
                    root,
                    root_dir,
                    trust_inodes,
                    base_ignore,
                    None,
                    unit_baseline,
                    Vec::new(),
                    &[],
                    FolderMapScope::PrefixAndAncestors(dir_rel),
                    RejectedScope::Prefix(dir_rel),
                    0,
                    remaining_delete_budget,
                    cancel,
                    progress,
                )
                .await;
        }

        // Large locally missing tracked folder (> window_limit rows): probe single Box folder first.
        match await_cancellable_api(cancel, self.client.get_folder_info(&tracked_folder.box_id))
            .await
        {
            Ok(entry) => {
                let is_active = entry.item_status.as_deref().is_none_or(|s| s == "active");
                if !is_active {
                    let removed = self
                        .store
                        .delete_tracked_items_by_prefix(root.id, dir_rel)?;
                    let namemap_rejections = if root.sync_mode == SyncMode::BackupUploadOnly
                        && tracked_folder.remote_name.is_some()
                    {
                        let parent_id = tracked_folder
                            .parent_box_id
                            .clone()
                            .unwrap_or_else(|| root.box_folder_id.clone());
                        let parent_rel = parent_rel_of(dir_rel).to_string();
                        self.flush_dirty_namemap_parents(
                            root.id,
                            root_dir,
                            BTreeMap::from([(parent_id, parent_rel)]),
                            cancel,
                        )
                        .await?
                    } else {
                        0
                    };
                    return Ok(SyncRunReport::Completed {
                        actions_executed: removed,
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
                        uploads_rejected: namemap_rejections,
                        case_collisions_skipped: 0,
                    });
                }
                let (file_count, total_bytes, sample_paths) = self
                    .store
                    .summarize_tracked_files_under_prefix(root.id, dir_rel, 25)?;
                if !remaining_delete_budget.is_unlimited()
                    && file_count > remaining_delete_budget.remaining
                {
                    let configured_limit = remaining_delete_budget.configured_limit;
                    let cumulative_so_far = remaining_delete_budget.consumed();
                    let slice_summaries = vec![CircuitBreakerFolderSummary {
                        folder_path: planner::circuit_breaker_folder_group_key_for_dir(dir_rel),
                        file_count,
                        total_bytes,
                    }];
                    let (merged_bytes, folder_summaries) = remaining_delete_budget
                        .merge_into_trip_summary(total_bytes, slice_summaries);
                    return Ok(self.record_circuit_breaker(
                        root,
                        cumulative_so_far + file_count,
                        cumulative_so_far,
                        merged_bytes,
                        configured_limit,
                        vec![dir_rel.to_string()],
                        folder_summaries,
                        sample_paths,
                    ));
                }
                // Verify protected exclusions (`RelPath`, `BoxItemId`, `Glob`, nested Online-Only)
                // BEFORE allowing recursive deletion of the missing folder.
                let protected_delete_rules = self.collect_protected_delete_rules(root, root_dir)?;
                if protected_delete_rules
                    .blocks_recursive_delete_for(dir_rel, &tracked_folder.box_id)
                {
                    let mut tracked_items =
                        self.store.list_tracked_items_by_prefix(root.id, dir_rel)?;
                    tracked_items.sort_by(|a, b| {
                        path_depth(&b.rel_path)
                            .cmp(&path_depth(&a.rel_path))
                            .then_with(|| b.rel_path.cmp(&a.rel_path))
                    });
                    let mut actions_executed = 0usize;
                    let mut remote_deletes = 0usize;
                    let mut uploads_rejected = 0usize;
                    let mut deleted_files_budget: Vec<(String, u64)> = Vec::new();
                    let mut dirty_namemaps: BTreeMap<String, String> = BTreeMap::new();
                    let has_mapped_names = root.sync_mode == SyncMode::BackupUploadOnly
                        && self
                            .store
                            .has_mapped_names_for_root(root.id)
                            .unwrap_or(false);
                    for item in tracked_items {
                        check_cancelled(cancel)?;
                        if item.item_type == ItemType::Folder
                            && protected_delete_rules
                                .encloses_or_matches(&item.rel_path, &item.box_id)
                        {
                            self.store.delete_tracked_item(&item.box_id)?;
                            tracing::info!(
                                root = %root.name,
                                rel_path = %item.rel_path,
                                box_id = %item.box_id,
                                "preserved Box folder enclosing excluded or Online-Only items; untracked locally"
                            );
                            actions_executed += 1;
                            continue;
                        }
                        let del_res = if let Some(sig) = cancel {
                            tokio::select! {
                                biased;
                                _ = sig.cancelled() => return Err(ReconcileError::Cancelled),
                                res = self.delete_remote_item_or_split_backup(
                                    root,
                                    &item.box_id,
                                    item.item_type,
                                    item.etag.as_deref(),
                                ) => res?,
                            }
                        } else {
                            self.delete_remote_item_or_split_backup(
                                root,
                                &item.box_id,
                                item.item_type,
                                item.etag.as_deref(),
                            )
                            .await?
                        };
                        match del_res {
                            Ok(()) | Err(BoxApiError::NotFound(_)) => {
                                if has_mapped_names && item.remote_name.is_some() {
                                    let pid = item
                                        .parent_box_id
                                        .clone()
                                        .unwrap_or_else(|| root.box_folder_id.clone());
                                    dirty_namemaps
                                        .insert(pid, parent_rel_of(&item.rel_path).to_string());
                                }
                                if item.item_type == ItemType::Folder {
                                    dirty_namemaps.remove(&item.box_id);
                                } else {
                                    deleted_files_budget
                                        .push((item.rel_path.clone(), item.size.max(0) as u64));
                                }
                                self.store.delete_tracked_item(&item.box_id)?;
                                remote_deletes += 1;
                                actions_executed += 1;
                            }
                            Err(ref err)
                                if item.item_type == ItemType::Folder
                                    && is_folder_not_empty_error(err) =>
                            {
                                self.store.delete_tracked_item(&item.box_id)?;
                                tracing::info!(
                                    root = %root.name,
                                    rel_path = %item.rel_path,
                                    box_id = %item.box_id,
                                    "Box folder still contains excluded or remote-only items (400 folder_not_empty); untracked locally and preserved on Box"
                                );
                                actions_executed += 1;
                            }
                            Err(BoxApiError::Forbidden { message, .. }) => {
                                self.store.delete_tracked_item(&item.box_id)?;
                                let _ = self.store.log_activity(&NewActivityEntry {
                                    level: ActivityLevel::Warn,
                                    category: "upload_rejected".to_string(),
                                    sync_root_id: Some(root.id),
                                    box_id: Some(item.box_id),
                                    rel_path: Some(item.rel_path.clone()),
                                    message: format!(
                                        "Cannot delete '{}' in read-only Box folder (HTTP 403: {message}); local backup directory left untouched",
                                        item.rel_path
                                    ),
                                    details_json: None,
                                });
                                uploads_rejected += 1;
                            }
                            Err(api_err) => return Err(ReconcileError::Api(api_err)),
                        }
                    }
                    remaining_delete_budget.record_deleted_files(&deleted_files_budget);
                    let namemap_rejections = if !dirty_namemaps.is_empty() {
                        self.flush_dirty_namemap_parents(root.id, root_dir, dirty_namemaps, cancel)
                            .await?
                    } else {
                        0
                    };
                    return Ok(SyncRunReport::Completed {
                        actions_executed,
                        uploads: 0,
                        downloads: 0,
                        remote_moves: 0,
                        local_moves: 0,
                        remote_deletes,
                        local_deletes: 0,
                        small_conflicts_resolved: 0,
                        large_conflicts_flagged: 0,
                        read_only_preserved: 0,
                        read_only_restored: 0,
                        uploads_rejected: uploads_rejected + namemap_rejections,
                        case_collisions_skipped: 0,
                    });
                }

                // Within delete budget (or user explicitly confirmed bulk delete) with zero
                // exclusions under this subtree: recursively trash the single Box folder and clean
                // SQLite in one indexed transaction.
                match await_cancellable_api(
                    cancel,
                    self.client
                        .delete_folder(&tracked_folder.box_id, true, None),
                )
                .await
                {
                    Ok(()) | Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {
                        let _ = self
                            .store
                            .delete_tracked_items_by_prefix(root.id, dir_rel)?;
                        let namemap_rejections = if root.sync_mode == SyncMode::BackupUploadOnly
                            && tracked_folder.remote_name.is_some()
                        {
                            let parent_id = tracked_folder
                                .parent_box_id
                                .clone()
                                .unwrap_or_else(|| root.box_folder_id.clone());
                            let parent_rel = parent_rel_of(dir_rel).to_string();
                            self.flush_dirty_namemap_parents(
                                root.id,
                                root_dir,
                                BTreeMap::from([(parent_id, parent_rel)]),
                                cancel,
                            )
                            .await?
                        } else {
                            0
                        };
                        remaining_delete_budget.record_deleted_folder(
                            dir_rel,
                            file_count,
                            total_bytes,
                        );
                        tracing::info!(
                            root = %root.name,
                            rel_path = %dir_rel,
                            box_id = %tracked_folder.box_id,
                            file_count,
                            total_bytes,
                            "moved locally deleted folder to Box Trash"
                        );
                        let _ = self.store.log_activity(&NewActivityEntry {
                            level: ActivityLevel::Info,
                            category: "delete".to_string(),
                            sync_root_id: Some(root.id),
                            box_id: Some(tracked_folder.box_id),
                            rel_path: Some(dir_rel.to_string()),
                            message: format!(
                                "Moved locally deleted folder '{dir_rel}' ({file_count} file(s)) to Box Trash"
                            ),
                            details_json: None,
                        });
                        Ok(SyncRunReport::Completed {
                            actions_executed: 1,
                            uploads: 0,
                            downloads: 0,
                            remote_moves: 0,
                            local_moves: 0,
                            remote_deletes: 1,
                            local_deletes: 0,
                            small_conflicts_resolved: 0,
                            large_conflicts_flagged: 0,
                            read_only_preserved: 0,
                            read_only_restored: 0,
                            uploads_rejected: namemap_rejections,
                            case_collisions_skipped: 0,
                        })
                    }
                    Err(ReconcileError::Api(BoxApiError::Forbidden { message, .. })) => {
                        let _ = self
                            .store
                            .delete_tracked_items_by_prefix(root.id, dir_rel)?;
                        let _ = self.store.log_activity(&NewActivityEntry {
                            level: ActivityLevel::Warn,
                            category: "upload_rejected".to_string(),
                            sync_root_id: Some(root.id),
                            box_id: Some(tracked_folder.box_id),
                            rel_path: Some(dir_rel.to_string()),
                            message: format!(
                                "Cannot delete '{dir_rel}' in read-only Box folder (HTTP 403: {message}); local backup directory left untouched"
                            ),
                            details_json: None,
                        });
                        Ok(SyncRunReport::Completed {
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
                            uploads_rejected: 1,
                            case_collisions_skipped: 0,
                        })
                    }
                    Err(err) => Err(err),
                }
            }
            Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {
                let removed = self
                    .store
                    .delete_tracked_items_by_prefix(root.id, dir_rel)?;
                let namemap_rejections = if root.sync_mode == SyncMode::BackupUploadOnly
                    && tracked_folder.remote_name.is_some()
                {
                    let parent_id = tracked_folder
                        .parent_box_id
                        .clone()
                        .unwrap_or_else(|| root.box_folder_id.clone());
                    let parent_rel = parent_rel_of(dir_rel).to_string();
                    self.flush_dirty_namemap_parents(
                        root.id,
                        root_dir,
                        BTreeMap::from([(parent_id, parent_rel)]),
                        cancel,
                    )
                    .await?
                } else {
                    0
                };
                Ok(SyncRunReport::Completed {
                    actions_executed: removed,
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
                    uploads_rejected: namemap_rejections,
                    case_collisions_skipped: 0,
                })
            }
            Err(err) => Err(err),
        }
    }

    /// Streams direct files of a single directory (`dir_rel == ""` for root files, or a nested
    /// split directory) in rolling windows of at most `backup_streaming_window_size` items,
    /// querying SQLite ONLY for each window's keyset `(prev_name, upper_name]` slice and
    /// checkpointing mid-directory cursor progress after every multi-window slice.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn reconcile_backup_dir_files_windowed(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        dir_rel: &str,
        dir_box_id: &str,
        trust_inodes: bool,
        base_ignore: &IgnoreFilter,
        dir_ignore: &IgnoreFilter,
        dir_files: Vec<LocalSnapshotEntry>,
        unreadable_prefixes: &[String],
        initial_case_collisions: usize,
        planned_ckpt: &mut BackupScanCheckpoint,
        ckpt_key: Option<&str>,
        pipeline: &mut BackupHeavyTransferPipeline,
        final_dir_cursor: Option<BackupScanCheckpoint>,
        remaining_delete_budget: &mut StreamingDeleteBudget,
        yield_probe: Option<&BackupYieldProbe>,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        Box::pin(async move {
        check_cancelled(cancel)?;
        let window_size = self
            .backup_streaming_window_size
            .clamp(1, MAX_BACKUP_FLAT_DIR_WINDOW_ENTRIES);

        let resuming_here = planned_ckpt.active_flat_dir.as_deref() == Some(dir_rel);
        let mut prev_name_bound: Option<String> = if resuming_here {
            planned_ckpt.active_flat_file_cursor.clone()
        } else {
            None
        };

        let (mut remaining_files, resumed_skipped) =
            take_remaining_windowed_dir_files(dir_files, prev_name_bound.as_deref());
        if resumed_skipped > 0 {
            trim_allocator_heap_with_store(Some(&self.store));
        }

        let folder_scope = if dir_rel.is_empty() {
            FolderMapScope::None
        } else {
            FolderMapScope::AncestorsOnly(dir_rel)
        };
        let rejected_scope = RejectedScope::DirectChildrenOf(dir_rel);

        let mut totals = SyncRunTotals::default();
        let mut first_window = true;
        let mut flat_last_hb = std::time::Instant::now();
        let mut flat_uploads_at_hb: usize = 0;
        loop {
            check_cancelled(cancel)?;
            let local_end = window_size.min(remaining_files.len());
            let has_more_local = local_end < remaining_files.len();
            let tentative_upper: Option<&str> = if has_more_local {
                Some(remaining_files[local_end - 1].name.as_str())
            } else {
                None
            };

            let mut window_baseline = self.store.list_direct_tracked_files_in_name_range(
                root.id,
                dir_box_id,
                dir_rel,
                prev_name_bound.as_deref(),
                tentative_upper,
                Some(window_size + 1),
            )?;
            let baseline_truncated = window_baseline.len() > window_size;
            if baseline_truncated {
                window_baseline.truncate(window_size);
            }

            let (actual_upper, actual_local_count, is_final_window) = if baseline_truncated {
                let cap_name = window_baseline.last().unwrap().name.clone();
                let mut count = 0;
                while count < local_end && remaining_files[count].name.as_str() <= cap_name.as_str()
                {
                    count += 1;
                }
                (Some(cap_name), count, false)
            } else {
                (
                    tentative_upper.map(str::to_string),
                    local_end,
                    !has_more_local,
                )
            };

            // Move this window out of `remaining_files` (zero cloning) so processed entries and
            // their `String` paths are freed immediately once each slice finishes uploading.
            let window_local: Vec<LocalSnapshotEntry> =
                remaining_files.drain(..actual_local_count).collect();

            let window_case_collisions = if first_window {
                initial_case_collisions
            } else {
                0
            };

            let mut heavy_sink = DeferredHeavySliceSink::default();
            let mut fast_actions = 0usize;
            if !window_local.is_empty() || !window_baseline.is_empty() || window_case_collisions > 0
            {
                let rep = self
                    .reconcile_backup_unit_slice_with_scope_inner(
                        root,
                        root_dir,
                        trust_inodes,
                        base_ignore,
                        Some(dir_ignore),
                        window_baseline,
                        window_local,
                        unreadable_prefixes,
                        folder_scope,
                        rejected_scope,
                        window_case_collisions,
                        remaining_delete_budget,
                        Some(&mut heavy_sink),
                        yield_probe,
                        cancel,
                        progress,
                    )
                    .await?;
                if let SyncRunReport::Completed {
                    actions_executed,
                    uploads,
                    ..
                } = &rep
                {
                    fast_actions = *actions_executed;
                    planned_ckpt.active_unit_uploads =
                        planned_ckpt.active_unit_uploads.saturating_add(*uploads);
                }
                if let Some(breaker) = totals.add_completed(rep) {
                    return Ok(breaker);
                }
                if yield_probe.is_some_and(BackupYieldProbe::did_yield) {
                    pipeline
                        .yield_and_drain_in_flight(self, ckpt_key, cancel)
                        .await?;
                    return Ok(totals.into_report());
                }
            }

            if is_final_window {
                drop(remaining_files);
                if planned_ckpt.active_flat_dir.as_deref() == Some(dir_rel) {
                    planned_ckpt.active_flat_dir = None;
                    planned_ckpt.active_flat_file_cursor = None;
                }
                let final_cursor_with_uploads = final_dir_cursor.clone().map(|mut c| {
                    c.active_unit_uploads = planned_ckpt.active_unit_uploads;
                    c
                });
                pipeline
                    .enqueue_slice(
                        self,
                        ckpt_key,
                        heavy_sink.tasks,
                        final_cursor_with_uploads,
                        fast_actions,
                        final_dir_cursor.is_some(),
                        cancel,
                        progress,
                    )
                    .await?;
                if yield_probe.is_some_and(BackupYieldProbe::did_yield) {
                    pipeline
                        .yield_and_drain_in_flight(self, ckpt_key, cancel)
                        .await?;
                    return Ok(totals.into_report());
                }
                break;
            }

            prev_name_bound = actual_upper;
            planned_ckpt.active_flat_dir = Some(dir_rel.to_string());
            planned_ckpt.active_flat_file_cursor = prev_name_bound.clone();
            pipeline
                .enqueue_slice(
                    self,
                    ckpt_key,
                    heavy_sink.tasks,
                    Some(planned_ckpt.clone()),
                    fast_actions,
                    true,
                    cancel,
                    progress,
                )
                .await?;
            maybe_shrink_remaining_dir_files(&mut remaining_files);
            trim_allocator_heap_with_store(Some(&self.store));
            first_window = false;

            let uploads_since_hb = totals.uploads.saturating_sub(flat_uploads_at_hb);
            let hb_elapsed = flat_last_hb.elapsed();
            if should_emit_upload_heartbeat(uploads_since_hb, hb_elapsed) {
                let elapsed_secs = hb_elapsed.as_secs_f64().max(0.001);
                let rate = uploads_since_hb as f64 / elapsed_secs;
                tracing::info!(
                    root = %root.name,
                    flat_dir = if dir_rel.is_empty() { "<root>" } else { dir_rel },
                    dir_uploads = totals.uploads,
                    remaining_local_files = remaining_files.len(),
                    unit_uploads = planned_ckpt.active_unit_uploads,
                    files_per_sec = format_args!("{rate:.2}"),
                    "streaming flat-directory backup progress heartbeat"
                );
                flat_last_hb = std::time::Instant::now();
                flat_uploads_at_hb = totals.uploads;
            }

            if yield_probe.is_some_and(|p| p.did_yield() || p.should_yield()) {
                pipeline
                    .yield_and_drain_in_flight(self, ckpt_key, cancel)
                    .await?;
                if let Some(p) = yield_probe {
                    p.mark_yielded();
                }
                tracing::info!(
                    root = %root.name,
                    flat_dir = %dir_rel,
                    flat_cursor = ?pipeline.durable_ckpt().active_flat_file_cursor,
                    "yielding backup time-slice at mid-directory window checkpoint so queued sibling roots can sync"
                );
                return Ok(totals.into_report());
            }
        }

        Ok(totals.into_report())
        })
        .await
    }

    /// Reconciles and executes a single bounded unit or rolling-window slice for a
    /// `BackupUploadOnly` root without loading sibling subtrees into memory, enforcing a
    /// cumulative `remaining_delete_budget` across slices.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn reconcile_backup_unit_slice_with_scope(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        trust_inodes: bool,
        base_ignore: &IgnoreFilter,
        known_dir_ignore: Option<&IgnoreFilter>,
        unit_baseline: Vec<TrackedItem>,
        unit_local: Vec<LocalSnapshotEntry>,
        unreadable_prefixes: &[String],
        folder_scope: FolderMapScope<'_>,
        rejected_scope: RejectedScope<'_>,
        case_collisions_skipped: usize,
        remaining_delete_budget: &mut StreamingDeleteBudget,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        self.reconcile_backup_unit_slice_with_scope_inner(
            root,
            root_dir,
            trust_inodes,
            base_ignore,
            known_dir_ignore,
            unit_baseline,
            unit_local,
            unreadable_prefixes,
            folder_scope,
            rejected_scope,
            case_collisions_skipped,
            remaining_delete_budget,
            None,
            None,
            cancel,
            progress,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn reconcile_backup_unit_slice_with_scope_inner(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        trust_inodes: bool,
        base_ignore: &IgnoreFilter,
        known_dir_ignore: Option<&IgnoreFilter>,
        unit_baseline: Vec<TrackedItem>,
        unit_local: Vec<LocalSnapshotEntry>,
        unreadable_prefixes: &[String],
        folder_scope: FolderMapScope<'_>,
        rejected_scope: RejectedScope<'_>,
        case_collisions_skipped: usize,
        remaining_delete_budget: &mut StreamingDeleteBudget,
        deferred_heavy_sink: Option<&mut DeferredHeavySliceSink>,
        yield_probe: Option<&BackupYieldProbe>,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        Box::pin(async move {
            let backup_delete_policy = if root.sync_mode == SyncMode::BackupUploadOnly {
                self.store
                    .get_root_backup_delete_policy(root.id)
                    .unwrap_or_default()
            } else {
                BackupDeletePolicy::MirrorWithGuard
            };
            let keep_deleted_on_box = root.sync_mode == SyncMode::BackupUploadOnly
                && backup_delete_policy == BackupDeletePolicy::KeepOnBox;

            let local_by_rel: HashMap<&str, &LocalSnapshotEntry> = unit_local
                .iter()
                .map(|e| (e.rel_path.as_str(), e))
                .collect();
            let baseline_by_rel: HashMap<&str, &TrackedItem> = unit_baseline
                .iter()
                .map(|b| (b.rel_path.as_str(), b))
                .collect();

            let mut scoped_baseline_by_id: HashMap<String, TrackedItem> = HashMap::new();
            let mut scoped_local_by_rel: HashMap<String, LocalSnapshotEntry> = HashMap::new();
            let mut missing_folders: Vec<&TrackedItem> = Vec::new();
            let mut missing_or_modified_files: Vec<&TrackedItem> = Vec::new();

            let mut sub_ignore_cache: HashMap<String, IgnoreFilter> = HashMap::new();
            for base in &unit_baseline {
                if !unreadable_prefixes.is_empty()
                    && is_equal_or_under_any_prefix(&base.rel_path, unreadable_prefixes)
                {
                    continue;
                }
                let eff_ignore = if let Some(known) = known_dir_ignore {
                    known
                } else {
                    let parent_rel = base.rel_path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                    if parent_rel.is_empty() {
                        base_ignore
                    } else {
                        sub_ignore_cache
                            .entry(parent_rel.to_string())
                            .or_insert_with(|| {
                                ignore_for_rel_prefix(root_dir, &base.rel_path, base_ignore)
                            })
                    }
                };
                let is_dir_item = base.item_type == ItemType::Folder;
                if eff_ignore.is_box_id_excluded(&base.box_id)
                    || eff_ignore.should_ignore_local(&base.rel_path, is_dir_item)
                    || (!local_by_rel.contains_key(base.rel_path.as_str())
                        && eff_ignore.skips_detected_python_conda_envs()
                        && eff_ignore.should_ignore_local_with_disk_root(
                            root_dir,
                            &base.rel_path,
                            is_dir_item,
                        ))
                {
                    scoped_baseline_by_id.insert(base.box_id.clone(), base.clone());
                    continue;
                }
                if let Some(loc) = local_by_rel.get(base.rel_path.as_str()) {
                    let unchanged_locally = base.item_type == loc.item_type
                        && matches!(
                            base.sync_state,
                            SyncState::Synced | SyncState::ConflictPendingUser
                        )
                        && (base.item_type == ItemType::Folder
                            || (base.size == loc.size as i64
                                && base.local_mtime_ns == Some(loc.mtime_ns)));
                    if !unchanged_locally {
                        scoped_baseline_by_id.insert(base.box_id.clone(), base.clone());
                        scoped_local_by_rel.insert(loc.rel_path.clone(), (*loc).clone());
                        if base.item_type == ItemType::File {
                            missing_or_modified_files.push(base);
                        } else {
                            missing_folders.push(base);
                        }
                    }
                } else {
                    scoped_baseline_by_id.insert(base.box_id.clone(), base.clone());
                    if !keep_deleted_on_box {
                        match base.item_type {
                            ItemType::Folder => missing_folders.push(base),
                            ItemType::File => missing_or_modified_files.push(base),
                        }
                    }
                }
            }
            drop(local_by_rel);
            drop(sub_ignore_cache);

            for loc in unit_local {
                if !baseline_by_rel.contains_key(loc.rel_path.as_str()) {
                    scoped_local_by_rel.insert(loc.rel_path.clone(), loc);
                }
            }

            if scoped_baseline_by_id.is_empty() && scoped_local_by_rel.is_empty() {
                return Ok(SyncRunReport::Completed {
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
                    case_collisions_skipped,
                });
            }

            let shared_sha1_cache: HashMap<String, Option<String>> = HashMap::new();
            let mut scoped_baseline: Vec<TrackedItem> =
                scoped_baseline_by_id.into_values().collect();
            scoped_baseline.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
            let mut scoped_local: Vec<LocalSnapshotEntry> =
                scoped_local_by_rel.into_values().collect();
            scoped_local.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

            let (pre_folder_moves, scoped_baseline, scoped_local, shared_sha1_cache) = self
                .detect_folder_moves_blocking(
                    root_dir,
                    base_ignore,
                    trust_inodes,
                    scoped_baseline,
                    scoped_local,
                    shared_sha1_cache,
                    cancel,
                )
                .await?;
            let mut pre_moved_box_ids: HashSet<String> = HashSet::new();
            for mv in &pre_folder_moves {
                pre_moved_box_ids.insert(mv.folder_box_id.clone());
                for (child_box_id, _) in &mv.matched_descendants {
                    pre_moved_box_ids.insert(child_box_id.clone());
                }
            }

            let mut remote_by_id: HashMap<String, RemoteSnapshotEntry> = HashMap::new();
            let mut parent_listing_cache: HashMap<String, Vec<BoxEntry>> = HashMap::new();

            if !pre_moved_box_ids.is_empty() {
                for b in &scoped_baseline {
                    if pre_moved_box_ids.contains(&b.box_id) {
                        remote_by_id.insert(b.box_id.clone(), remote_snapshot_from_tracked(b));
                    }
                }
            }

            let unmatched_missing_folder_rels: Vec<String> = missing_folders
                .iter()
                .filter(|f| !pre_moved_box_ids.contains(&f.box_id))
                .map(|f| f.rel_path.clone())
                .collect();
            let topmost_missing_folder_rels: Vec<String> =
                coalesce_rel_prefixes(&unmatched_missing_folder_rels).unwrap_or_default();
            let mut covered_folder_prefixes: Vec<String> = Vec::new();

            for (idx, rel) in topmost_missing_folder_rels.iter().enumerate() {
                check_cancelled(cancel)?;
                let Some(tracked) = baseline_by_rel.get(rel.as_str()).copied() else {
                    continue;
                };
                emit_progress(
                    progress,
                    format!(
                        "Checking removed folder ({}/{}): {rel}",
                        idx + 1,
                        topmost_missing_folder_rels.len()
                    ),
                    Some(idx + 1),
                    Some(topmost_missing_folder_rels.len()),
                );
                match await_cancellable_api(cancel, self.client.get_folder_info(&tracked.box_id))
                    .await
                {
                    Ok(entry) => {
                        let is_active = entry.item_status.as_deref().is_none_or(|s| s == "active");
                        if is_active {
                            let pfx_ignore = ignore_for_rel_prefix(root_dir, rel, base_ignore);
                            remote_by_id.insert(
                                entry.id.clone(),
                                RemoteSnapshotEntry {
                                    box_id: entry.id.clone(),
                                    parent_box_id: entry
                                        .parent
                                        .as_ref()
                                        .map(|p| p.id.clone())
                                        .or_else(|| tracked.parent_box_id.clone()),
                                    rel_path: rel.clone(),
                                    name: if tracked.remote_name.is_some() {
                                        tracked.name.clone()
                                    } else {
                                        entry.name.clone()
                                    },
                                    item_type: ItemType::Folder,
                                    size: 0,
                                    sha1: None,
                                    etag: entry.etag.clone(),
                                    modified_at: entry.modified_at.clone(),
                                    content_modified_at: entry.content_modified_at.clone(),
                                },
                            );
                            let sub_entries = fetch_remote_subtrees_concurrent(
                                &self.client,
                                vec![(tracked.box_id.clone(), rel.clone())],
                                &pfx_ignore,
                                DEFAULT_REMOTE_CRAWL_CONCURRENCY,
                                cancel,
                                |_| {},
                            )
                            .await?;
                            let remap_backup_entries = root.sync_mode == SyncMode::BackupUploadOnly
                                && !self.backup_scan_name_config(root).is_zero_overhead_skip();
                            let base_by_id: HashMap<&str, &TrackedItem> = if remap_backup_entries {
                                scoped_baseline
                                    .iter()
                                    .map(|b| (b.box_id.as_str(), b))
                                    .collect()
                            } else {
                                HashMap::new()
                            };
                            for mut sub in sub_entries {
                                if remap_backup_entries {
                                    if sub.item_type == ItemType::File
                                        && is_reserved_namemap_filename(&sub.name)
                                    {
                                        continue;
                                    }
                                    if let Some(b) = base_by_id.get(sub.box_id.as_str()) {
                                        if sub.rel_path != b.rel_path {
                                            sub.rel_path = b.rel_path.clone();
                                            sub.name = b.name.clone();
                                        }
                                    }
                                }
                                remote_by_id.insert(sub.box_id.clone(), sub);
                            }
                        }
                        covered_folder_prefixes.push(rel.clone());
                    }
                    Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {
                        covered_folder_prefixes.push(rel.clone());
                    }
                    Err(err) => return Err(err),
                }
            }

            let remaining_files: Vec<&TrackedItem> = missing_or_modified_files
                .into_iter()
                .filter(|f| {
                    !pre_moved_box_ids.contains(&f.box_id)
                        && !is_equal_or_under_any_prefix(&f.rel_path, &covered_folder_prefixes)
                })
                .collect();
            let _ = self
                .verify_changed_tracked_files_step3b(
                    root,
                    remaining_files,
                    &baseline_by_rel,
                    &scoped_local,
                    &mut parent_listing_cache,
                    &mut remote_by_id,
                    false,
                    cancel,
                    progress,
                )
                .await?;

            check_cancelled(cancel)?;
            drop(missing_folders);
            drop(baseline_by_rel);
            drop(unit_baseline);
            drop(parent_listing_cache);
            drop(pre_folder_moves);
            drop(pre_moved_box_ids);

            let mut remote_entries: Vec<RemoteSnapshotEntry> = remote_by_id.into_values().collect();
            remote_entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

            let mut effective_policy = self.policy.clone();
            effective_policy.max_local_deletes_per_batch = remaining_delete_budget.remaining;

            let (outcome, scoped_baseline, scoped_local_opt, remote_entries) = self
                .reconcile_three_way_blocking_with_policy(
                    root.id,
                    root_dir,
                    trust_inodes,
                    scoped_baseline,
                    Some(scoped_local),
                    remote_entries,
                    shared_sha1_cache,
                    effective_policy,
                    cancel,
                )
                .await?;
            let scoped_local = scoped_local_opt.unwrap_or_default();
            let planned_delete_size_map: HashMap<String, u64> =
                if !remaining_delete_budget.is_unlimited() {
                    if let ReconcileOutcome::Planned { ref actions } = outcome {
                        let has_file_deletes = actions.iter().any(|a| {
                            matches!(
                                a,
                                SyncAction::DeleteRemote {
                                    item_type: ItemType::File,
                                    ..
                                }
                            )
                        });
                        if has_file_deletes {
                            let mut sizes: HashMap<String, u64> = remote_entries
                                .iter()
                                .filter(|r| r.item_type == ItemType::File)
                                .map(|r| (r.rel_path.clone(), r.size))
                                .collect();
                            for b in &scoped_baseline {
                                if b.item_type == ItemType::File {
                                    sizes.insert(b.rel_path.clone(), b.size.max(0) as u64);
                                }
                            }
                            sizes
                        } else {
                            HashMap::new()
                        }
                    } else {
                        HashMap::new()
                    }
                } else {
                    HashMap::new()
                };
            drop(scoped_baseline);
            drop(remote_entries);

            match outcome {
                ReconcileOutcome::CircuitBreakerTripped {
                    sync_root_id: _,
                    detected_file_deletes,
                    total_bytes,
                    limit: _,
                    topmost_missing_prefixes,
                    folder_summaries,
                    sample_paths,
                } => {
                    let configured_limit = remaining_delete_budget.configured_limit;
                    let cumulative_so_far = remaining_delete_budget.consumed();
                    let (merged_bytes, merged_summaries) = remaining_delete_budget
                        .merge_into_trip_summary(total_bytes, folder_summaries);
                    Ok(self.record_circuit_breaker(
                        root,
                        cumulative_so_far + detected_file_deletes,
                        cumulative_so_far,
                        merged_bytes,
                        configured_limit,
                        topmost_missing_prefixes,
                        merged_summaries,
                        sample_paths,
                    ))
                }
                ReconcileOutcome::Planned { actions } => {
                    let rejected = if self.store.has_rejected_uploads_for_root(root.id)? {
                        match rejected_scope {
                            RejectedScope::Prefix(prefix) => self
                                .store
                                .list_rejected_uploads_by_prefix(root.id, prefix)?,
                            RejectedScope::MultiplePrefixes(prefixes) => {
                                let mut out = Vec::new();
                                for prefix in prefixes {
                                    out.extend(
                                        self.store
                                            .list_rejected_uploads_by_prefix(root.id, prefix)?,
                                    );
                                }
                                out
                            }
                            RejectedScope::DirectChildrenOf("") => self
                                .store
                                .list_rejected_uploads_for_root(root.id)?
                                .into_iter()
                                .filter(|r| parent_rel_of(&r.rel_path).is_empty())
                                .collect(),
                            RejectedScope::DirectChildrenOf(dir_rel) => self
                                .store
                                .list_rejected_uploads_by_prefix(root.id, dir_rel)?
                                .into_iter()
                                .filter(|r| parent_rel_of(&r.rel_path) == dir_rel)
                                .collect(),
                        }
                    } else {
                        Vec::new()
                    };
                    let filtered_actions = self.filter_unchanged_rejected_actions(
                        root.id,
                        &scoped_local,
                        &rejected,
                        actions,
                    )?;
                    drop(scoped_local);
                    drop(rejected);
                    if filtered_actions.is_empty() {
                        return Ok(SyncRunReport::Completed {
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
                            case_collisions_skipped,
                        });
                    }
                    let planned_deleted_files: Vec<(String, u64)> =
                        if remaining_delete_budget.is_unlimited() {
                            Vec::new()
                        } else {
                            filtered_actions
                                .iter()
                                .filter_map(|a| match a {
                                    SyncAction::DeleteRemote {
                                        rel_path,
                                        item_type: ItemType::File,
                                        ..
                                    } => Some((
                                        rel_path.clone(),
                                        planned_delete_size_map.get(rel_path).copied().unwrap_or(0),
                                    )),
                                    _ => None,
                                })
                                .collect()
                        };
                    drop(planned_delete_size_map);
                    trim_allocator_heap_with_store(Some(&self.store));
                    let report = self
                        .execute_plan_with_hooks_scoped_and_heavy_sink(
                            root,
                            root_dir,
                            trust_inodes,
                            case_collisions_skipped,
                            filtered_actions,
                            folder_scope,
                            deferred_heavy_sink,
                            yield_probe,
                            cancel,
                            progress,
                        )
                        .await?;
                    if !yield_probe.is_some_and(BackupYieldProbe::did_yield) {
                        remaining_delete_budget.record_deleted_files(&planned_deleted_files);
                    }
                    trim_allocator_heap_with_store(Some(&self.store));
                    Ok(report)
                }
            }
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_local_file(name: &str) -> LocalSnapshotEntry {
        LocalSnapshotEntry {
            rel_path: format!("huge_dir/{name}"),
            name: name.to_string(),
            item_type: ItemType::File,
            size: 1024,
            mtime_ns: 1_700_000_000_000_000_000,
            dev: None,
            ino: None,
            sha1: None,
            remote_name: None,
        }
    }

    #[test]
    fn test_should_emit_upload_heartbeat_thresholds() {
        assert!(!should_emit_upload_heartbeat(0, Duration::from_secs(600)));
        assert!(!should_emit_upload_heartbeat(1, Duration::from_secs(299)));
        assert!(should_emit_upload_heartbeat(1, Duration::from_secs(300)));
        assert!(should_emit_upload_heartbeat(
            UPLOAD_HEARTBEAT_LOG_ITEMS,
            Duration::from_secs(1)
        ));
    }

    #[test]
    fn test_windowed_dir_files_drain_frees_resume_prefix_and_shrinks_capacity() {
        // Build 10,000 unsorted entries and resume halfway at `file_04999.tif`.
        let entries: Vec<LocalSnapshotEntry> = (0..10_000)
            .rev()
            .map(|i| fake_local_file(&format!("file_{i:05}.tif")))
            .collect();
        let (remaining, skipped) =
            take_remaining_windowed_dir_files(entries, Some("file_04999.tif"));
        assert_eq!(skipped, 5_000);
        assert_eq!(remaining.len(), 5_000);
        assert_eq!(remaining.front().unwrap().name, "file_05000.tif");
        assert_eq!(remaining.back().unwrap().name, "file_09999.tif");

        // Fresh start (`prev_name_bound = None`) keeps all 10,000 sorted entries and shrinks
        // backing capacity steadily as 1,024-file windows drain.
        let fresh_entries: Vec<LocalSnapshotEntry> = (0..10_000)
            .map(|i| fake_local_file(&format!("img_{i:05}.tif")))
            .collect();
        let (mut queue, fresh_skipped) = take_remaining_windowed_dir_files(fresh_entries, None);
        assert_eq!(fresh_skipped, 0);
        let initial_cap = queue.capacity();
        assert!(initial_cap >= 10_000);

        let mut drained_total = 0usize;
        let mut saw_shrink = false;
        while !queue.is_empty() {
            let take = MAX_BACKUP_FLAT_DIR_WINDOW_ENTRIES.min(queue.len());
            let slice: Vec<_> = queue.drain(..take).collect();
            assert_eq!(slice.len(), take);
            drained_total += slice.len();
            maybe_shrink_remaining_dir_files(&mut queue);
            if queue.capacity() < initial_cap {
                saw_shrink = true;
            }
        }
        assert_eq!(drained_total, 10_000);
        assert!(
            saw_shrink,
            "backing queue capacity must shrink as large flat-dir windows finish"
        );
    }

    #[test]
    fn test_streaming_delete_budget_merges_prior_and_tripping_folders_with_bounded_cap() {
        let mut budget = StreamingDeleteBudget::new(80);
        assert!(!budget.is_unlimited());
        assert_eq!(budget.consumed(), 0);

        // Slice 1: 40 individual file deletes across two subdirs of `alice/old_build`.
        let slice1: Vec<(String, u64)> = (0..40)
            .map(|i| (format!("alice/old_build/sub/f_{i:02}.dat"), 1_000))
            .collect();
        budget.record_deleted_files(&slice1);
        assert_eq!(budget.consumed(), 40);
        assert_eq!(budget.remaining, 40);

        // Slice 2: whole-folder delete of `bob/.claude/plugins/.trash/run1` (25 files, 25 KiB).
        budget.record_deleted_folder("bob/.claude/plugins/.trash/run1", 25, 25_000);
        assert_eq!(budget.consumed(), 65);
        assert_eq!(budget.remaining, 15);

        // Slice 3 trips with 30 more files in `bob/.claude` (10 KiB) + 5 files in `carol/tmp`.
        let slice3 = vec![
            CircuitBreakerFolderSummary {
                folder_path: "bob/.claude".to_string(),
                file_count: 30,
                total_bytes: 10_000,
            },
            CircuitBreakerFolderSummary {
                folder_path: "carol/tmp".to_string(),
                file_count: 5,
                total_bytes: 500,
            },
        ];
        let (merged_bytes, merged) = budget.merge_into_trip_summary(10_500, slice3);
        assert_eq!(merged_bytes, 40_000 + 25_000 + 10_500);
        assert_eq!(merged.len(), 3);
        // `bob/.claude` combines prior 25 + tripping 30 = 55 files (ranked #1).
        assert_eq!(merged[0].folder_path, "bob/.claude");
        assert_eq!(merged[0].file_count, 55);
        assert_eq!(merged[0].total_bytes, 35_000);
        assert_eq!(merged[1].folder_path, "alice/old_build");
        assert_eq!(merged[1].file_count, 40);
        assert_eq!(merged[1].total_bytes, 40_000);
        assert_eq!(merged[2].folder_path, "carol/tmp");
        assert_eq!(merged[2].file_count, 5);

        // Bounded-memory invariant: > MAX_STREAMING_BUDGET_PRIOR_FOLDERS rolls overflow into
        // `<other folders>` instead of growing unboundedly.
        let mut bounded = StreamingDeleteBudget::new(10_000);
        for i in 0..(MAX_STREAMING_BUDGET_PRIOR_FOLDERS + 20) {
            bounded.record_deleted_folder(&format!("user_{i:03}/dir"), 1, 10);
        }
        let (tot_bytes, summaries) = bounded.merge_into_trip_summary(0, Vec::new());
        assert_eq!(
            tot_bytes,
            (MAX_STREAMING_BUDGET_PRIOR_FOLDERS + 20) as u64 * 10
        );
        assert_eq!(
            summaries[0].folder_path,
            STREAMING_BUDGET_OTHER_FOLDERS_LABEL
        );
        assert_eq!(summaries[0].file_count, 20);

        // Unlimited budget stays unlimited and performs zero prior-folder tracking.
        let mut unlim = StreamingDeleteBudget::new(usize::MAX);
        assert!(unlim.is_unlimited());
        unlim.record_deleted_folder("alice/huge", 50_000, 999_999);
        assert_eq!(unlim.consumed(), 0);
        let (u_bytes, u_summaries) = unlim.merge_into_trip_summary(0, Vec::new());
        assert_eq!(u_bytes, 0);
        assert!(u_summaries.is_empty());
    }

    #[tokio::test]
    async fn test_backup_heavy_pipeline_db_flush_failure_never_advances_or_saves_checkpoint() {
        use crate::auth::{AuthError, AuthProvider};
        use crate::box_api::BoxApiConfig;
        use crate::db::NewSyncRoot;
        use crate::queue::QueueConfig;
        use async_trait::async_trait;
        use tempfile::TempDir;

        struct NoopAuth;
        #[async_trait]
        impl AuthProvider for NoopAuth {
            fn provider_name(&self) -> &'static str {
                "Noop"
            }
            async fn access_token(&self) -> Result<String, AuthError> {
                Ok("tok".to_string())
            }
            async fn force_refresh(&self) -> Result<String, AuthError> {
                Ok("tok".to_string())
            }
            async fn is_authenticated(&self) -> bool {
                true
            }
        }

        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("state.sqlite");
        let root_dir = tmp.path().join("backup_src");
        fs::create_dir_all(&root_dir).unwrap();
        let store = Arc::new(StateStore::open(&db_path).unwrap());
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "0".to_string(),
                name: "Backup".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: root_dir.to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "uuid-ckpt-flush".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        let client = BoxApiClient::new(Arc::new(NoopAuth), BoxApiConfig::default()).unwrap();
        let engine = SyncEngine::new(
            client,
            Arc::clone(&store),
            TwoLaneExecutor::new(QueueConfig::default()),
            TransferConfig::default(),
            ReconcilePolicy::default(),
        );

        let initial_ckpt = BackupScanCheckpoint {
            completed_units: vec!["alpha".to_string()],
            started_at: "2026-12-01T00:00:00Z".to_string(),
            ..Default::default()
        };
        let ckpt_key = backup_checkpoint_meta_key(root.id);
        engine
            .save_backup_checkpoint(Some(&ckpt_key), &initial_ckpt)
            .unwrap();

        // Inject a SQLite trigger that fails INSERT into `tracked_items` while keeping `meta`
        // fully writable — proving `save_backup_checkpoint` is genuinely skipped on DB flush error.
        {
            let raw_conn = rusqlite::Connection::open(&db_path).unwrap();
            raw_conn
                .execute_batch(
                    "CREATE TRIGGER fail_tracked_insert BEFORE INSERT ON tracked_items \
                     BEGIN SELECT RAISE(ABORT, 'injected tracked_items flush error'); END;",
                )
                .unwrap();
        }

        let mut pipeline = BackupHeavyTransferPipeline::new(
            &engine,
            &root,
            &root_dir,
            true,
            initial_ckpt.clone(),
            None,
            None,
        );
        let advanced_ckpt = BackupScanCheckpoint {
            completed_units: vec!["alpha".to_string(), "beta".to_string()],
            started_at: "2026-12-01T00:00:00Z".to_string(),
            ..Default::default()
        };
        pipeline.pending_slices.push_back(PendingCheckpointSlice {
            slice_id: 1,
            cursor_after: advanced_ckpt,
            remaining_heavy: 1,
        });
        let tracked = TrackedItem {
            box_id: "file-unflushed-1".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::File,
            rel_path: "beta/big.bin".to_string(),
            name: "big.bin".to_string(),
            size: 1024,
            sha1: Some("a".repeat(40)),
            etag: Some("0".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(123),
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some("2026-12-01T00:00:01Z".to_string()),
            updated_at: "2026-12-01T00:00:01Z".to_string(),
            remote_name: None,
        };
        let activity = NewActivityEntry {
            level: ActivityLevel::Info,
            category: "file_uploaded".to_string(),
            sync_root_id: Some(root.id),
            box_id: Some("file-unflushed-1".to_string()),
            rel_path: Some("beta/big.bin".to_string()),
            message: "Uploaded beta/big.bin".to_string(),
            details_json: None,
        };
        pipeline.handle_joined_result(
            &engine,
            1,
            Ok(TransferOutcomeKind::UploadedBatched {
                tracked: Box::new(tracked),
                activity: Box::new(activity),
                clear_rejected_rel: None,
                namemap_dirty_parent: None,
            }),
            None,
        );

        let drain_err = pipeline
            .drain_all(&engine, Some(&ckpt_key), None, None)
            .await
            .expect_err("DB flush failure must return Err from drain_all");
        assert!(matches!(drain_err, ReconcileError::Db(_)));
        assert!(
            !pipeline.pending_upload_items.is_empty(),
            "pending_upload_items must NOT be cleared after a failed SQLite flush"
        );
        assert_eq!(
            pipeline.durable_ckpt().completed_units,
            vec!["alpha".to_string()],
            "durable_ckpt must NOT advance past a slice whose tracked_items failed to flush"
        );
        let persisted_raw = store.get_meta(&ckpt_key).unwrap().unwrap();
        let persisted: BackupScanCheckpoint = serde_json::from_str(&persisted_raw).unwrap();
        assert_eq!(
            persisted.completed_units,
            vec!["alpha".to_string()],
            "meta checkpoint must NOT be overwritten past a failed tracked_items flush"
        );
    }

    #[tokio::test]
    async fn test_heavy_pipeline_worker_panic_records_fatal_error_without_hanging() {
        use crate::auth::{AuthError, AuthProvider};
        use crate::box_api::BoxApiConfig;
        use crate::db::NewSyncRoot;
        use crate::queue::QueueConfig;
        use async_trait::async_trait;
        use tempfile::TempDir;

        struct NoopAuth;
        #[async_trait]
        impl AuthProvider for NoopAuth {
            fn provider_name(&self) -> &'static str {
                "Noop"
            }
            async fn access_token(&self) -> Result<String, AuthError> {
                Ok("tok".to_string())
            }
            async fn force_refresh(&self) -> Result<String, AuthError> {
                Ok("tok".to_string())
            }
            async fn is_authenticated(&self) -> bool {
                true
            }
        }

        let tmp = TempDir::new().unwrap();
        let root_dir = tmp.path().join("backup_src");
        fs::create_dir_all(&root_dir).unwrap();
        let store = Arc::new(StateStore::open_in_memory().unwrap());
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "0".to_string(),
                name: "Backup".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: root_dir.to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "uuid-heavy-panic".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        let client = BoxApiClient::new(Arc::new(NoopAuth), BoxApiConfig::default()).unwrap();
        let engine = SyncEngine::new(
            client,
            Arc::clone(&store),
            TwoLaneExecutor::new(QueueConfig::default()),
            TransferConfig::default(),
            ReconcilePolicy::default(),
        );

        let initial_ckpt = BackupScanCheckpoint {
            completed_units: vec!["alpha".to_string()],
            started_at: "2026-12-01T00:00:00Z".to_string(),
            ..Default::default()
        };
        let mut pipeline = BackupHeavyTransferPipeline::new(
            &engine,
            &root,
            &root_dir,
            true,
            initial_ckpt.clone(),
            None,
            None,
        );
        pipeline.pending_slices.push_back(PendingCheckpointSlice {
            slice_id: 1,
            cursor_after: BackupScanCheckpoint {
                completed_units: vec!["alpha".to_string(), "beta".to_string()],
                started_at: "2026-12-01T00:00:00Z".to_string(),
                ..Default::default()
            },
            remaining_heavy: 1,
        });
        pipeline.in_flight.spawn(async move {
            panic!("simulated heavy upload worker panic");
        });

        let err = tokio::time::timeout(
            Duration::from_secs(5),
            pipeline.drain_all(&engine, None, None, None),
        )
        .await
        .expect("panicking heavy worker must not hang drain_all")
        .expect_err("panicking heavy worker must return Err");
        assert!(matches!(err, ReconcileError::Io(_)));
        assert_eq!(
            pipeline.durable_ckpt().completed_units,
            vec!["alpha".to_string()],
            "durable_ckpt must NOT advance past a panicked heavy slice"
        );
    }
}
