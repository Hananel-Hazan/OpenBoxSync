use crate::reconciler::executor::{UPLOAD_HEARTBEAT_LOG_INTERVAL, UPLOAD_HEARTBEAT_LOG_ITEMS};
use crate::reconciler::planner::normalize_local_rel_path;
use crate::reconciler::*;
use std::collections::VecDeque;

pub(in crate::reconciler) const BACKUP_CHECKPOINT_ROOT_FILES_UNIT: &str = "__root_files__";
/// Minimum heavy upload size (`100 MiB`) that stays overlapped across top-level backup units when
/// a cooperative `BackupYieldProbe` is active. Smaller heavy files (`20–99 MiB`) drain cleanly in
/// seconds at unit boundaries so per-unit checkpoints and time-slice yields stay exact, while
/// multi-hundred-MB / multi-GB files keep running in the background so fast-lane small files in
/// the next folder never sit idle for tens of minutes.
pub(in crate::reconciler) const CROSS_UNIT_LONG_HEAVY_OVERLAP_MIN_BYTES: u64 = 100 * 1024 * 1024;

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
pub(in crate::reconciler) struct BackupScanCheckpoint {
    pub(in crate::reconciler) completed_units: Vec<String>,
    pub(in crate::reconciler) started_at: String,
    /// Total top-level units (`__root_files__` + top-level folders) known for this pass.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::reconciler) total_units: Option<usize>,
    /// Currently streaming top-level unit (only set while a large top-level folder is split
    /// across multiple subtrees / rolling windows so restarts resume mid-unit cleanly).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::reconciler) active_unit: Option<String>,
    /// Last completed directory path (in component-sorted DFS order) inside `active_unit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::reconciler) active_unit_dir_cursor: Option<String>,
    /// When `true`, `active_unit_dir_cursor`'s own direct files & missing direct subfolders
    /// have completed, while its child subdirectories still remain to be visited.
    #[serde(default, skip_serializing_if = "is_false")]
    pub(in crate::reconciler) active_unit_cursor_children_pending: bool,
    /// Directory currently streaming direct files in rolling windows (`""` = root files).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::reconciler) active_flat_dir: Option<String>,
    /// Last completed direct file `name` (basename) inside `active_flat_dir`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::reconciler) active_flat_file_cursor: Option<String>,
    /// Cumulative uploads completed so far inside `active_unit` (preserved across cooperative
    /// time-slice yields and restarts so heartbeat telemetry stays monotonic).
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub(in crate::reconciler) active_unit_uploads: usize,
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
/// Maximum deferred heavy (`>= 20 MiB`) upload tasks buffered ahead of the durable backup
/// checkpoint (`8x` the default 4 heavy-lane workers). Keeps heavy workers continuously saturated
/// across mixed large/small workloads without pinning hundreds of queued tasks in RAM or letting
/// durable checkpoints lag hours behind fast-lane progress.
pub(super) const MAX_QUEUED_HEAVY_TRANSFERS: usize = 32;
pub(super) const BACKUP_CHECKPOINT_SAVE_INTERVAL: Duration = Duration::from_secs(5);
pub(super) const BACKUP_CHECKPOINT_SAVE_ACTION_THRESHOLD: usize = 64;
pub(super) const BACKUP_UNCHANGED_TOP_UNIT_CHECKPOINT_BATCH: usize = 64;
pub(super) const LAST_SYNC_CHECKPOINT_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
const MIN_FLAT_DIR_QUEUE_SHRINK_CAPACITY: usize = 4_096;

/// Returns `true` when enough new uploads (`>= UPLOAD_HEARTBEAT_LOG_ITEMS`) or wall-clock time
/// (`>= UPLOAD_HEARTBEAT_LOG_INTERVAL` with at least one upload) have elapsed since the previous
/// `INFO` progress heartbeat.
#[inline]
pub(super) fn should_emit_upload_heartbeat(uploads_since_hb: usize, elapsed: Duration) -> bool {
    uploads_since_hb >= UPLOAD_HEARTBEAT_LOG_ITEMS
        || (uploads_since_hb > 0 && elapsed >= UPLOAD_HEARTBEAT_LOG_INTERVAL)
}

/// Converts a sorted directory file list into a streaming `VecDeque`, dropping any already-
/// checkpointed `<= prev_name_bound` prefix immediately on resume so processed entries do not
/// linger in memory while the rest of a huge flat directory uploads.
pub(super) fn take_remaining_windowed_dir_files(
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
pub(super) fn maybe_shrink_remaining_dir_files(remaining: &mut VecDeque<LocalSnapshotEntry>) {
    let cap = remaining.capacity();
    if cap >= MIN_FLAT_DIR_QUEUE_SHRINK_CAPACITY && remaining.len().saturating_mul(2) <= cap {
        remaining.shrink_to_fit();
    }
}

pub(super) fn save_backup_checkpoint_with_store(
    store: &StateStore,
    ckpt_key: Option<&str>,
    checkpoint: &BackupScanCheckpoint,
) -> Result<(), ReconcileError> {
    if let Some(key) = ckpt_key {
        if let Ok(json) = serde_json::to_string(checkpoint) {
            store.set_meta(key, &json)?;
        }
    }
    Ok(())
}

impl SyncEngine {
    pub(super) fn save_backup_checkpoint(
        &self,
        ckpt_key: Option<&str>,
        checkpoint: &BackupScanCheckpoint,
    ) -> Result<(), ReconcileError> {
        save_backup_checkpoint_with_store(&self.store, ckpt_key, checkpoint)
    }
}
