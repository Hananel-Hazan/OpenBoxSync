use crate::box_api::{BoxApiClient, BoxApiError, BoxEntry, BoxEvent};
use crate::db::{
    format_utc, ActivityLevel, DbError, DeselectReport, ExclusionRuleType, FolderSubtreeRelocation,
    ItemType, NewActivityEntry, NewRejectedUpload, RejectedUpload, StateStore, SyncMode, SyncRoot,
    SyncState, TrackedItem, UntrackIgnoredReport, UploadRejectionReason,
};
use crate::ignore::{
    is_builtin_local_ignored_name, normalize_rel_path, GlobalIgnoreConfig, IgnoreFilter,
    BOXIGNORE_FILENAME,
};
use crate::ipc::{save_circuit_breaker_report, CircuitBreakerFolderSummary, CircuitBreakerReport};
use crate::platform::{
    file_identity_for_path, metadata_device_id, rel_path_to_local_path,
    remove_file_with_lock_retry, rename_with_lock_retry, to_os_fs_path, validate_windows_rel_path,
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
use crate::transfers::{
    download_file_resumable, format_mtime_ns_rfc3339, metadata_mtime_ns, upload_file_smart,
    DownloadRequest, TransferConfig, TransferError, UploadRequest, DEFAULT_HASH_BUFFER_BYTES,
};
use chrono::{DateTime, NaiveDate, Utc};
use futures_util::stream::{FuturesUnordered, StreamExt};
use sha1::{Digest as _, Sha1};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};
use thiserror::Error;

pub const DEFAULT_LARGE_CONFLICT_BYTES: u64 = 500 * 1024 * 1024;
pub const DEFAULT_MAX_LOCAL_DELETES_PER_BATCH: usize = 50;
pub const DEFAULT_LOW_FREQ_SCAN_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
pub const DEFAULT_REMOTE_CRAWL_CONCURRENCY: usize = 8;
pub const DEFAULT_REMOTE_FOLDER_CREATE_CONCURRENCY: usize = 8;
pub const DEFAULT_BACKUP_SUBTREE_CHECKPOINT_THRESHOLD: usize = 2_000;
const FOLDER_CREATE_DB_BATCH_SIZE: usize = 64;
const BACKUP_CHECKPOINT_ROOT_FILES_UNIT: &str = "__root_files__";

/// Persistent SQLite `meta` key storing incremental top-level subtree completion progress
/// for large `BackupUploadOnly` roots so restarts skip already-completed subtrees cleanly.
pub fn backup_checkpoint_meta_key(sync_root_id: i64) -> String {
    format!("backup_scan_checkpoint:{sync_root_id}")
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
struct BackupScanCheckpoint {
    completed_units: Vec<String>,
    started_at: String,
}

/// Advises GNU libc on Linux to return freed heap arenas back to the OS after large local tree
/// scans or multi-thousand-item reconciliation plans so steady-state daemon RSS stays low.
#[inline]
fn trim_allocator_heap() {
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

fn emit_progress(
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

fn check_cancelled(cancel: Option<&CancelSignal>) -> Result<(), ReconcileError> {
    if cancel.is_some_and(CancelSignal::is_cancelled) {
        Err(ReconcileError::Cancelled)
    } else {
        Ok(())
    }
}

async fn await_cancellable_api<T, F>(
    cancel: Option<&CancelSignal>,
    fut: F,
) -> Result<T, ReconcileError>
where
    F: std::future::Future<Output = Result<T, BoxApiError>>,
{
    if let Some(sig) = cancel {
        tokio::select! {
            biased;
            _ = sig.cancelled() => Err(ReconcileError::Cancelled),
            res = fut => res.map_err(ReconcileError::Api),
        }
    } else {
        fut.await.map_err(ReconcileError::Api)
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
        remote: RemoteSnapshotEntry,
    },
    CreateRemoteFolder {
        rel_path: String,
        name: String,
        local: LocalSnapshotEntry,
    },
    LocalMoveRename {
        box_id: String,
        from_rel_path: String,
        to_rel_path: String,
        item_type: ItemType,
        remote: RemoteSnapshotEntry,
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
        rel_path: String,
        name: String,
        local: LocalSnapshotEntry,
    },
    UploadFileVersion {
        box_id: String,
        rel_path: String,
        etag: Option<String>,
        local: LocalSnapshotEntry,
    },
    DownloadFile {
        remote: RemoteSnapshotEntry,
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
        remote: RemoteSnapshotEntry,
    },
    FlagLargeConflict {
        box_id: String,
        rel_path: String,
        remote: RemoteSnapshotEntry,
        local_size: u64,
    },
    AdoptExisting {
        remote: RemoteSnapshotEntry,
        local: LocalSnapshotEntry,
    },
}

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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalScanOutput {
    pub entries: Vec<LocalSnapshotEntry>,
    pub case_collisions: Vec<CaseCollisionWarning>,
}

fn format_tagged_filename(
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

    for idx in std::iter::once(None).chain((2usize..=10_000).map(Some)) {
        let candidate_name = format_tagged_filename(base_name, "conflicted copy", date, host, idx);
        let candidate_rel = match parent_opt {
            Some(parent) => format!("{parent}/{candidate_name}"),
            None => candidate_name,
        };
        let exists_on_disk = fs::symlink_metadata(root_dir.join(&candidate_rel)).is_ok();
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
        if fs::symlink_metadata(root_dir.join(&candidate_rel)).is_err() {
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
    let elapsed = now.signed_duration_since(last.with_timezone(&Utc));
    elapsed.to_std().unwrap_or(Duration::ZERO) >= policy.low_freq_scan_interval
}

/// Scans a local sync root directory without hashing unchanged files and without following symlinks,
/// skipping sibling case-only filename collision newcomers.
pub fn scan_local_tree(
    root_dir: &Path,
    base_ignore: &IgnoreFilter,
) -> Result<Vec<LocalSnapshotEntry>, ReconcileError> {
    Ok(scan_local_tree_checked(root_dir, base_ignore, None, true)?.entries)
}

/// Scans a local sync root directory with sibling case-only collision reporting and optional
/// tracked-item preference + POSIX-inode policy.
pub fn scan_local_tree_checked(
    root_dir: &Path,
    base_ignore: &IgnoreFilter,
    tracked_rel_paths: Option<&HashSet<String>>,
    trust_posix_inodes: bool,
) -> Result<LocalScanOutput, ReconcileError> {
    scan_local_subtree_checked(
        root_dir,
        "",
        base_ignore,
        tracked_rel_paths,
        trust_posix_inodes,
    )
}

/// Scans a single relative subtree (`""` for whole root, a folder rel_path, or a file rel_path)
/// without hashing unchanged files and without following symlinks.
pub fn scan_local_subtree(
    root_dir: &Path,
    start_rel: &str,
    base_ignore: &IgnoreFilter,
) -> Result<Vec<LocalSnapshotEntry>, ReconcileError> {
    Ok(scan_local_subtree_checked(root_dir, start_rel, base_ignore, None, true)?.entries)
}

/// Scans a single relative subtree (`""` for whole root, a folder rel_path, or a file rel_path),
/// detecting sibling case-only filename collisions so case-colliding newcomers are skipped before upload.
pub fn scan_local_subtree_checked(
    root_dir: &Path,
    start_rel: &str,
    base_ignore: &IgnoreFilter,
    tracked_rel_paths: Option<&HashSet<String>>,
    trust_posix_inodes: bool,
) -> Result<LocalScanOutput, ReconcileError> {
    scan_local_subtree_checked_with_progress(
        root_dir,
        start_rel,
        base_ignore,
        tracked_rel_paths,
        trust_posix_inodes,
        None,
        |_| {},
    )
}

/// Scans a single relative subtree with optional cooperative cancellation and live directory progress.
pub(crate) fn scan_local_subtree_checked_with_progress<F>(
    root_dir: &Path,
    start_rel: &str,
    base_ignore: &IgnoreFilter,
    tracked_rel_paths: Option<&HashSet<String>>,
    trust_posix_inodes: bool,
    cancel: Option<&CancelSignal>,
    mut on_progress: F,
) -> Result<LocalScanOutput, ReconcileError>
where
    F: FnMut(LocalScanProgress),
{
    if cancel.is_some_and(CancelSignal::is_cancelled) {
        return Err(ReconcileError::Cancelled);
    }
    let norm_start = normalize_rel_path(start_rel);
    let mut entries = Vec::new();
    let mut case_collisions = Vec::new();
    let mut stack: Vec<(PathBuf, String, Arc<IgnoreFilter>)> = Vec::new();
    let mut dirs_scanned = 0usize;
    let mut total_bytes = 0u64;

    if norm_start.is_empty() {
        stack.push((
            root_dir.to_path_buf(),
            String::new(),
            Arc::new(base_ignore.clone()),
        ));
    } else {
        let start_ignore = ignore_for_rel_prefix(root_dir, &norm_start, base_ignore);
        if start_ignore.matches_builtin_or_db_exclusion_local(&norm_start) {
            return Ok(LocalScanOutput {
                entries,
                case_collisions,
            });
        }
        let full_start = root_dir.join(&norm_start);
        let meta = match fs::symlink_metadata(&full_start) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(LocalScanOutput {
                    entries,
                    case_collisions,
                });
            }
            Err(e) => return Err(ReconcileError::Io(e)),
        };
        if meta.file_type().is_symlink() {
            return Ok(LocalScanOutput {
                entries,
                case_collisions,
            });
        }
        let is_dir = meta.is_dir();
        if !is_dir && !meta.is_file() {
            return Ok(LocalScanOutput {
                entries,
                case_collisions,
            });
        }
        if start_ignore.should_ignore_local(&norm_start, is_dir) {
            return Ok(LocalScanOutput {
                entries,
                case_collisions,
            });
        }

        // Check immediate parent directory siblings so a scoped single-file/folder watch trigger
        // (e.g. creating `Report.pdf` next to `report.pdf`) still catches sibling case collisions.
        let parent_rel = parent_rel_of(&norm_start);
        let sibling_scan = scan_local_direct_children_checked(
            root_dir,
            parent_rel,
            base_ignore,
            tracked_rel_paths,
            trust_posix_inodes,
        )?;
        if let Some(col) = sibling_scan
            .case_collisions
            .into_iter()
            .find(|c| c.skipped_rel_path == norm_start)
        {
            case_collisions.push(col);
            return Ok(LocalScanOutput {
                entries,
                case_collisions,
            });
        }

        let name = norm_start
            .rsplit('/')
            .next()
            .unwrap_or(&norm_start)
            .to_string();
        let mtime_ns = metadata_mtime_ns(&meta).unwrap_or(0);
        let (dev, ino) = extract_dev_ino(&full_start, &meta, trust_posix_inodes);

        entries.push(LocalSnapshotEntry {
            rel_path: norm_start.clone(),
            name,
            item_type: if is_dir {
                ItemType::Folder
            } else {
                ItemType::File
            },
            size: if is_dir { 0 } else { meta.len() },
            mtime_ns,
            dev,
            ino,
            sha1: None,
        });

        if is_dir {
            stack.push((full_start, norm_start, Arc::new(start_ignore)));
        }
    }

    while let Some((dir_path, dir_rel, mut dir_ignore)) = stack.pop() {
        if cancel.is_some_and(CancelSignal::is_cancelled) {
            return Err(ReconcileError::Cancelled);
        }
        if !dir_rel.is_empty() {
            let local_boxignore = dir_path.join(BOXIGNORE_FILENAME);
            if let Ok(content) = fs::read_to_string(&local_boxignore) {
                Arc::make_mut(&mut dir_ignore).add_boxignore_file(&dir_rel, &content);
            }
        }

        let (kept_children, dir_collisions) = read_and_filter_dir_children(
            &dir_path,
            &dir_rel,
            &dir_ignore,
            tracked_rel_paths,
            trust_posix_inodes,
        )?;
        case_collisions.extend(dir_collisions);

        for (full_path, snap) in kept_children {
            let is_dir = snap.item_type == ItemType::Folder;
            if !is_dir {
                total_bytes = total_bytes.saturating_add(snap.size);
            }
            if is_dir {
                let rel_path = snap.rel_path.clone();
                entries.push(snap);
                stack.push((full_path, rel_path, Arc::clone(&dir_ignore)));
            } else {
                entries.push(snap);
            }
        }

        dirs_scanned += 1;
        on_progress(LocalScanProgress {
            dirs_scanned,
            entries_found: entries.len(),
            total_bytes,
            current_path: (!dir_rel.is_empty()).then_some(dir_rel),
        });
    }

    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    case_collisions.sort_by(|a, b| a.skipped_rel_path.cmp(&b.skipped_rel_path));
    Ok(LocalScanOutput {
        entries,
        case_collisions,
    })
}

/// Non-recursively scans only the immediate children of `dir_rel` inside `root_dir`,
/// detecting and skipping sibling case-only filename collision newcomers.
fn scan_local_direct_children_checked(
    root_dir: &Path,
    dir_rel: &str,
    base_ignore: &IgnoreFilter,
    tracked_rel_paths: Option<&HashSet<String>>,
    trust_posix_inodes: bool,
) -> Result<LocalScanOutput, ReconcileError> {
    let norm_dir = normalize_rel_path(dir_rel);
    let mut dir_ignore = ignore_for_rel_prefix(root_dir, &norm_dir, base_ignore);
    let dir_path = if norm_dir.is_empty() {
        root_dir.to_path_buf()
    } else {
        root_dir.join(&norm_dir)
    };
    if !norm_dir.is_empty() {
        if let Ok(content) = fs::read_to_string(to_os_fs_path(&dir_path.join(BOXIGNORE_FILENAME))) {
            dir_ignore.add_boxignore_file(&norm_dir, &content);
        }
    }

    if !to_os_fs_path(&dir_path).exists() {
        return Ok(LocalScanOutput::default());
    }

    let (kept_children, mut case_collisions) = read_and_filter_dir_children(
        &dir_path,
        &norm_dir,
        &dir_ignore,
        tracked_rel_paths,
        trust_posix_inodes,
    )?;
    let mut entries: Vec<LocalSnapshotEntry> = kept_children.into_iter().map(|(_, s)| s).collect();
    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    case_collisions.sort_by(|a, b| a.skipped_rel_path.cmp(&b.skipped_rel_path));
    Ok(LocalScanOutput {
        entries,
        case_collisions,
    })
}

/// Fast bounded probe deciding whether a `BackupUploadOnly` root should use incremental top-level
/// subtree checkpointing (`>= 2` non-ignored top-level folders AND either an existing checkpoint
/// or at least `threshold` non-ignored entries). Exits in milliseconds once `threshold` is reached.
fn probe_backup_top_level_units(
    root_dir: &Path,
    base_ignore: &IgnoreFilter,
    trust_posix_inodes: bool,
    threshold: usize,
    has_existing_ckpt: bool,
    cancel: Option<&CancelSignal>,
) -> Result<bool, ReconcileError> {
    check_cancelled(cancel)?;
    let direct =
        scan_local_direct_children_checked(root_dir, "", base_ignore, None, trust_posix_inodes)?;
    let top_dirs: Vec<String> = direct
        .entries
        .iter()
        .filter(|e| e.item_type == ItemType::Folder)
        .map(|e| e.rel_path.clone())
        .collect();
    if top_dirs.len() < 2 {
        return Ok(false);
    }
    if has_existing_ckpt {
        return Ok(true);
    }

    let mut counted = direct.entries.len();
    if counted >= threshold {
        return Ok(true);
    }

    let mut queue: VecDeque<(PathBuf, String)> = top_dirs
        .into_iter()
        .map(|d| (root_dir.join(&d), d))
        .collect();
    while let Some((dir_path, dir_rel)) = queue.pop_front() {
        check_cancelled(cancel)?;
        let Ok(read_dir) = fs::read_dir(to_os_fs_path(&dir_path)) else {
            continue;
        };
        for entry in read_dir.flatten() {
            let file_name_os = entry.file_name();
            let Some(name) = file_name_os.to_str() else {
                continue;
            };
            let rel = format!("{dir_rel}/{name}");
            if base_ignore.matches_builtin_or_db_exclusion_local(&rel) {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let is_dir = ft.is_dir();
            if !is_dir && !ft.is_file() {
                continue;
            }
            if base_ignore.should_ignore_local(&rel, is_dir) {
                continue;
            }
            counted += 1;
            if counted >= threshold {
                return Ok(true);
            }
            if is_dir {
                queue.push_back((entry.path(), rel));
            }
        }
    }

    Ok(false)
}

struct RawDirChild {
    full_path: PathBuf,
    snap: LocalSnapshotEntry,
}

type FilteredDirChildren = (
    Vec<(PathBuf, LocalSnapshotEntry)>,
    Vec<CaseCollisionWarning>,
);

fn read_and_filter_dir_children(
    dir_path: &Path,
    dir_rel: &str,
    dir_ignore: &IgnoreFilter,
    tracked_rel_paths: Option<&HashSet<String>>,
    trust_posix_inodes: bool,
) -> Result<FilteredDirChildren, ReconcileError> {
    let dir_os_path = to_os_fs_path(dir_path);
    let read_dir = match fs::read_dir(&dir_os_path) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((Vec::new(), Vec::new())),
        Err(e) => return Err(ReconcileError::Io(e)),
    };
    let mut children: Vec<_> = read_dir.collect::<Result<Vec<_>, _>>()?;
    children.sort_by_key(|e| e.file_name());

    let mut by_case_key: BTreeMap<String, Vec<RawDirChild>> = BTreeMap::new();

    for child in children {
        let file_name_os = child.file_name();
        let Some(name) = file_name_os.to_str().map(str::to_string) else {
            continue;
        };
        let rel_path = if dir_rel.is_empty() {
            name.clone()
        } else {
            format!("{dir_rel}/{name}")
        };
        // Skip built-in ignored names and SQLite DB exclusions BEFORE calling `symlink_metadata`
        // so live nested `fuse.openboxsync` carve-outs never receive synchronous `lstat` calls.
        if dir_ignore.matches_builtin_or_db_exclusion_local(&rel_path) {
            continue;
        }
        let full_path = child.path();

        // Fast `d_type` pre-filter from `readdir`: skips symlinks, special files, and `.boxignore`d
        // items (and avoids `lstat` on non-POSIX-inode directories like NTFS-3G / VeraCrypt).
        if let Ok(ft) = child.file_type() {
            if ft.is_symlink() {
                continue;
            }
            let is_dir = ft.is_dir();
            if !is_dir && !ft.is_file() {
                continue;
            }
            if dir_ignore.should_ignore_local(&rel_path, is_dir) {
                continue;
            }
            if is_dir && !trust_posix_inodes {
                let case_key = name.to_lowercase();
                by_case_key.entry(case_key).or_default().push(RawDirChild {
                    full_path,
                    snap: LocalSnapshotEntry {
                        rel_path,
                        name,
                        item_type: ItemType::Folder,
                        size: 0,
                        mtime_ns: 0,
                        dev: None,
                        ino: None,
                        sha1: None,
                    },
                });
                continue;
            }
        }

        let meta = match fs::symlink_metadata(to_os_fs_path(&full_path)) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(ReconcileError::Io(e)),
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let is_dir = meta.is_dir();
        if !is_dir && !meta.is_file() {
            continue;
        }
        if dir_ignore.should_ignore_local(&rel_path, is_dir) {
            continue;
        }

        let mtime_ns = metadata_mtime_ns(&meta).unwrap_or(0);
        let (dev, ino) = extract_dev_ino(&full_path, &meta, trust_posix_inodes);
        let case_key = name.to_lowercase();

        by_case_key.entry(case_key).or_default().push(RawDirChild {
            full_path,
            snap: LocalSnapshotEntry {
                rel_path,
                name,
                item_type: if is_dir {
                    ItemType::Folder
                } else {
                    ItemType::File
                },
                size: if is_dir { 0 } else { meta.len() },
                mtime_ns,
                dev,
                ino,
                sha1: None,
            },
        });
    }

    let mut kept = Vec::new();
    let mut collisions = Vec::new();

    for (_case_key, mut group) in by_case_key {
        if group.len() == 1 {
            let single = group.pop().unwrap();
            kept.push((single.full_path, single.snap));
            continue;
        }

        // Only fetch extra `statx` `created()` / raw `ino` tie-breaker metadata on rare case collisions!
        let mut decorated: Vec<(RawDirChild, Option<i64>, Option<i64>)> = group
            .into_iter()
            .map(|mut c| {
                let meta_opt = fs::symlink_metadata(&c.full_path).ok();
                if c.snap.mtime_ns == 0 {
                    if let Some(ref m) = meta_opt {
                        c.snap.mtime_ns = metadata_mtime_ns(m).unwrap_or(0);
                    }
                }
                let created_ns = meta_opt
                    .as_ref()
                    .and_then(|m| m.created().ok())
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos().min(i64::MAX as u128) as i64);
                let raw_ino = file_identity_for_path(&c.full_path, meta_opt.as_ref())
                    .map(|id| id.ino)
                    .filter(|&i| i > 0);
                (c, created_ns, raw_ino)
            })
            .collect();

        // Order candidates so already-tracked items ALWAYS win over untracked newcomers;
        // among untracked items, earlier creation/modification time (then inode, then name) wins.
        decorated.sort_by(|(a, a_created, a_ino), (b, b_created, b_ino)| {
            let a_tracked = tracked_rel_paths.is_some_and(|set| set.contains(&a.snap.rel_path));
            let b_tracked = tracked_rel_paths.is_some_and(|set| set.contains(&b.snap.rel_path));
            (!a_tracked)
                .cmp(&(!b_tracked))
                .then_with(|| {
                    a_created
                        .unwrap_or(a.snap.mtime_ns)
                        .cmp(&b_created.unwrap_or(b.snap.mtime_ns))
                })
                .then_with(|| a.snap.mtime_ns.cmp(&b.snap.mtime_ns))
                .then_with(|| a_ino.unwrap_or(i64::MAX).cmp(&b_ino.unwrap_or(i64::MAX)))
                .then_with(|| a.snap.name.cmp(&b.snap.name))
        });

        let mut iter = decorated.into_iter().map(|(c, _, _)| c);
        let winner = iter.next().unwrap();
        let kept_rel_path = winner.snap.rel_path.clone();
        let kept_name = winner.snap.name.clone();
        kept.push((winner.full_path, winner.snap));

        for newcomer in iter {
            let newcomer_tracked =
                tracked_rel_paths.is_some_and(|set| set.contains(&newcomer.snap.rel_path));
            if newcomer_tracked {
                // Defensive safety: never hide an already-tracked item from 3-way reconciliation.
                kept.push((newcomer.full_path, newcomer.snap));
            } else {
                collisions.push(CaseCollisionWarning {
                    skipped_rel_path: newcomer.snap.rel_path,
                    skipped_name: newcomer.snap.name,
                    kept_rel_path: kept_rel_path.clone(),
                    kept_name: kept_name.clone(),
                    item_type: newcomer.snap.item_type,
                    size: newcomer.snap.size,
                    mtime_ns: newcomer.snap.mtime_ns,
                });
            }
        }
    }

    Ok((kept, collisions))
}

fn extract_dev_ino(
    path: &Path,
    meta: &fs::Metadata,
    trust_posix_inodes: bool,
) -> (Option<i64>, Option<i64>) {
    if !trust_posix_inodes {
        return (None, None);
    }
    file_identity_for_path(path, Some(meta))
        .map(|id| (Some(id.dev), Some(id.ino)))
        .unwrap_or((None, None))
}

fn check_windows_incompatible_remote_path(
    store: &StateStore,
    root_id: i64,
    box_id: &str,
    rel_path: &str,
    enforce_windows_rules: bool,
) -> bool {
    if !enforce_windows_rules {
        return false;
    }
    let Err(violation) = validate_windows_rel_path(rel_path) else {
        return false;
    };
    let msg = format!(
        "Skipped remote Box item '{rel_path}' on Windows: {violation}. Rename this item on Box to sync it on Windows."
    );
    tracing::warn!(root_id, box_id, rel_path, reason = %violation, "skipping Windows-incompatible Box filename");
    let _ = store.log_activity(&NewActivityEntry {
        level: ActivityLevel::Warn,
        category: ACTIVITY_CATEGORY_WINDOWS_NAME_INCOMPATIBLE.to_string(),
        sync_root_id: Some(root_id),
        box_id: Some(box_id.to_string()),
        rel_path: Some(rel_path.to_string()),
        message: msg,
        details_json: Some(
            serde_json::json!({
                "reason": violation.to_string(),
            })
            .to_string(),
        ),
    });
    true
}

/// Loads ancestor `.boxignore` files along `rel_prefix` on top of `base_ignore`.
fn ignore_for_rel_prefix(
    root_dir: &Path,
    rel_prefix: &str,
    base_ignore: &IgnoreFilter,
) -> IgnoreFilter {
    let mut filter = base_ignore.clone();
    let norm = normalize_rel_path(rel_prefix);
    if norm.is_empty() {
        return filter;
    }
    let parts: Vec<&str> = norm.split('/').collect();
    let mut accum = String::new();
    // Walk ancestor directories strictly above `rel_prefix` (for `rel_prefix` itself, caller loads if dir).
    for segment in &parts[..parts.len().saturating_sub(1)] {
        accum = if accum.is_empty() {
            (*segment).to_string()
        } else {
            format!("{accum}/{segment}")
        };
        if let Ok(content) = fs::read_to_string(root_dir.join(&accum).join(BOXIGNORE_FILENAME)) {
            filter.add_boxignore_file(&accum, &content);
        }
    }
    filter
}

/// Lazily fetches the active remote Box subtree starting at `root_box_folder_id`.
/// Excluded folders and virtual items (`web_link`, `.boxnote`) are never traversed or returned.
pub async fn fetch_remote_tree(
    client: &BoxApiClient,
    root_box_folder_id: &str,
    ignore: &IgnoreFilter,
) -> Result<Vec<RemoteSnapshotEntry>, ReconcileError> {
    fetch_remote_subtree(client, root_box_folder_id, "", ignore).await
}

/// Lazily fetches active remote Box descendants starting at `(start_folder_id, start_rel)`
/// using bounded HTTP/2 concurrency.
pub(crate) async fn fetch_remote_subtree(
    client: &BoxApiClient,
    start_folder_id: &str,
    start_rel: &str,
    ignore: &IgnoreFilter,
) -> Result<Vec<RemoteSnapshotEntry>, ReconcileError> {
    fetch_remote_subtrees_concurrent(
        client,
        vec![(start_folder_id.to_string(), normalize_rel_path(start_rel))],
        ignore,
        DEFAULT_REMOTE_CRAWL_CONCURRENCY,
        None,
        |_| {},
    )
    .await
}

/// Crawls one or more remote Box folder seeds with bounded HTTP/2 concurrency, optional
/// cooperative cancellation, and live folder/item discovery progress.
pub(crate) async fn fetch_remote_subtrees_concurrent<F>(
    client: &BoxApiClient,
    seeds: Vec<(String, String)>,
    ignore: &IgnoreFilter,
    concurrency: usize,
    cancel: Option<&CancelSignal>,
    on_progress: F,
) -> Result<Vec<RemoteSnapshotEntry>, ReconcileError>
where
    F: FnMut(RemoteCrawlProgress),
{
    fetch_remote_subtrees_concurrent_with_folder_filter(
        client,
        seeds,
        ignore,
        concurrency,
        cancel,
        |_, _| true,
        on_progress,
    )
    .await
}

/// Crawls one or more remote Box folder seeds with bounded HTTP/2 concurrency, optional
/// cooperative cancellation, live progress, and a per-folder inclusion predicate invoked before
/// recording or recursing into each discovered subfolder.
pub(crate) async fn fetch_remote_subtrees_concurrent_with_folder_filter<F, P>(
    client: &BoxApiClient,
    seeds: Vec<(String, String)>,
    ignore: &IgnoreFilter,
    concurrency: usize,
    cancel: Option<&CancelSignal>,
    include_folder: P,
    on_progress: F,
) -> Result<Vec<RemoteSnapshotEntry>, ReconcileError>
where
    F: FnMut(RemoteCrawlProgress),
    P: FnMut(&BoxEntry, &str) -> bool,
{
    fetch_remote_subtrees_concurrent_with_local_boxignores(
        client,
        seeds,
        ignore,
        None,
        concurrency,
        cancel,
        include_folder,
        on_progress,
    )
    .await
}

/// Variant of [`fetch_remote_subtrees_concurrent_with_folder_filter`] that also dynamically loads
/// nested `<local_root>/<subfolder>/.boxignore` files (including `!negation` overrides) when
/// crawling Box folders that exist on local disk.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn fetch_remote_subtrees_concurrent_with_local_boxignores<F, P>(
    client: &BoxApiClient,
    seeds: Vec<(String, String)>,
    ignore: &IgnoreFilter,
    local_root_for_sub_boxignore: Option<&Path>,
    concurrency: usize,
    cancel: Option<&CancelSignal>,
    mut include_folder: P,
    mut on_progress: F,
) -> Result<Vec<RemoteSnapshotEntry>, ReconcileError>
where
    F: FnMut(RemoteCrawlProgress),
    P: FnMut(&BoxEntry, &str) -> bool,
{
    let max_concurrency = concurrency.max(1);
    let mut out = Vec::new();
    let mut pending: VecDeque<(String, String, IgnoreFilter)> = seeds
        .into_iter()
        .map(|(fid, rel)| {
            let norm = normalize_rel_path(&rel);
            let mut f = match local_root_for_sub_boxignore {
                Some(rd) if !norm.is_empty() => ignore_for_rel_prefix(rd, &norm, ignore),
                _ => ignore.clone(),
            };
            if let Some(rd) = local_root_for_sub_boxignore {
                if !norm.is_empty() {
                    if let Ok(txt) = fs::read_to_string(rd.join(&norm).join(BOXIGNORE_FILENAME)) {
                        f.add_boxignore_file(&norm, &txt);
                    }
                }
            }
            (fid, norm, f)
        })
        .collect();
    let mut in_flight = FuturesUnordered::new();
    let mut folders_completed = 0usize;

    if !pending.is_empty() {
        on_progress(RemoteCrawlProgress {
            folders_completed: 0,
            folders_queued: pending.len(),
            items_discovered: 0,
            current_path: pending
                .front()
                .and_then(|(_, p, _)| (!p.is_empty()).then(|| p.clone())),
        });
    }

    while !pending.is_empty() || !in_flight.is_empty() {
        if cancel.is_some_and(CancelSignal::is_cancelled) {
            return Err(ReconcileError::Cancelled);
        }

        let target_concurrency = client.effective_crawl_concurrency(max_concurrency);
        while in_flight.len() < target_concurrency {
            let Some((folder_id, prefix, dir_ignore)) = pending.pop_front() else {
                break;
            };
            let cli = client.clone();
            in_flight.push(async move {
                let res = cli.list_all_folder_items(&folder_id).await;
                (folder_id, prefix, dir_ignore, res)
            });
        }

        let next = if let Some(sig) = cancel {
            tokio::select! {
                biased;
                _ = sig.cancelled() => return Err(ReconcileError::Cancelled),
                item = in_flight.next() => item,
            }
        } else {
            in_flight.next().await
        };

        let Some((folder_id, prefix, dir_ignore, res)) = next else {
            break;
        };
        let items = res?;

        for entry in items {
            if entry.item_status.as_deref().is_some_and(|s| s != "active") {
                continue;
            }
            let rel_path = if prefix.is_empty() {
                entry.name.clone()
            } else {
                format!("{prefix}/{}", entry.name)
            };

            if dir_ignore.should_ignore_remote(&entry.id, &entry.item_type, &rel_path, &entry.name)
            {
                continue;
            }

            let item_type = match entry.item_type.as_str() {
                "folder" => ItemType::Folder,
                "file" => ItemType::File,
                _ => continue,
            };

            if item_type == ItemType::Folder && !include_folder(&entry, &rel_path) {
                continue;
            }

            let box_id = entry.id.clone();
            out.push(RemoteSnapshotEntry {
                box_id: entry.id,
                parent_box_id: entry
                    .parent
                    .as_ref()
                    .map(|p| p.id.clone())
                    .or_else(|| Some(folder_id.clone())),
                rel_path: rel_path.clone(),
                name: entry.name,
                item_type,
                size: entry.size.unwrap_or(0),
                sha1: entry.sha1,
                etag: entry.etag,
                modified_at: entry.modified_at,
                content_modified_at: entry.content_modified_at,
            });

            if item_type == ItemType::Folder {
                let mut child_ignore = dir_ignore.clone();
                if let Some(rd) = local_root_for_sub_boxignore {
                    if let Ok(txt) = fs::read_to_string(rd.join(&rel_path).join(BOXIGNORE_FILENAME))
                    {
                        child_ignore.add_boxignore_file(&rel_path, &txt);
                    }
                }
                pending.push_back((box_id, rel_path, child_ignore));
            }
        }

        folders_completed += 1;
        on_progress(RemoteCrawlProgress {
            folders_completed,
            folders_queued: pending.len() + in_flight.len(),
            items_discovered: out.len(),
            current_path: (!prefix.is_empty()).then_some(prefix),
        });
    }

    out.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(out)
}

/// Computes a pure 3-way reconciliation plan between SQLite `baseline`, optional `local` disk snapshot,
/// and `remote` Box snapshot. Enforces move detection, `<500 MB` vs `>=500 MB` conflict handling,
/// and the `>50` local delete circuit breaker.
pub fn reconcile_three_way<F>(
    sync_root_id: i64,
    baseline: &[TrackedItem],
    local: Option<&[LocalSnapshotEntry]>,
    remote: &[RemoteSnapshotEntry],
    policy: &ReconcilePolicy,
    local_sha1_lookup: F,
) -> ReconcileOutcome
where
    F: FnMut(&str) -> Option<String>,
{
    reconcile_three_way_with_inode_policy(
        sync_root_id,
        baseline,
        local,
        remote,
        policy,
        true,
        local_sha1_lookup,
    )
}

/// Pure 3-way reconciliation variant allowing callers to disable `(dev, ino)` move inference
/// (`trust_posix_inodes = false`) on non-POSIX-inode filesystems (`exFAT`, `NTFS`, `FUSE`, `CIFS`),
/// where synthetic inode numbers may change or be recycled across files.
pub fn reconcile_three_way_with_inode_policy<F>(
    sync_root_id: i64,
    baseline: &[TrackedItem],
    local: Option<&[LocalSnapshotEntry]>,
    remote: &[RemoteSnapshotEntry],
    policy: &ReconcilePolicy,
    trust_posix_inodes: bool,
    mut local_sha1_lookup: F,
) -> ReconcileOutcome
where
    F: FnMut(&str) -> Option<String>,
{
    let base_by_box_id: HashMap<&str, &TrackedItem> =
        baseline.iter().map(|b| (b.box_id.as_str(), b)).collect();
    let base_by_rel: HashMap<&str, &TrackedItem> =
        baseline.iter().map(|b| (b.rel_path.as_str(), b)).collect();
    let remote_by_box_id: HashMap<&str, &RemoteSnapshotEntry> =
        remote.iter().map(|r| (r.box_id.as_str(), r)).collect();
    let remote_by_rel: HashMap<&str, &RemoteSnapshotEntry> =
        remote.iter().map(|r| (r.rel_path.as_str(), r)).collect();

    let mut actions = Vec::new();
    let today = policy.effective_date();

    // Remote-only pass (used by LowFreqClone outside its 24h local scan).
    let Some(local_entries) = local else {
        for b in baseline {
            if b.sync_state == SyncState::ConflictPendingUser {
                continue;
            }
            match remote_by_box_id.get(b.box_id.as_str()) {
                None => {
                    actions.push(SyncAction::DeleteLocal {
                        box_id: b.box_id.clone(),
                        rel_path: b.rel_path.clone(),
                        item_type: b.item_type,
                    });
                }
                Some(r) => {
                    if r.rel_path != b.rel_path {
                        let also_download = r.item_type == ItemType::File && remote_changed(b, r);
                        actions.push(SyncAction::LocalMoveRename {
                            box_id: b.box_id.clone(),
                            from_rel_path: b.rel_path.clone(),
                            to_rel_path: r.rel_path.clone(),
                            item_type: r.item_type,
                            remote: (*r).clone(),
                            also_download,
                        });
                    } else if r.item_type == ItemType::File && remote_changed(b, r) {
                        actions.push(SyncAction::DownloadFile {
                            remote: (*r).clone(),
                        });
                    }
                }
            }
        }
        for r in remote {
            if !base_by_box_id.contains_key(r.box_id.as_str()) {
                match r.item_type {
                    ItemType::Folder => {
                        actions.push(SyncAction::CreateLocalFolder { remote: r.clone() })
                    }
                    ItemType::File => actions.push(SyncAction::DownloadFile { remote: r.clone() }),
                }
            }
        }
        return ReconcileOutcome::Planned { actions };
    };

    let local_by_rel: HashMap<&str, &LocalSnapshotEntry> = local_entries
        .iter()
        .map(|l| (l.rel_path.as_str(), l))
        .collect();

    let mut sha1_cache: HashMap<String, Option<String>> = HashMap::new();
    let mut get_local_sha1 = |l: &LocalSnapshotEntry| -> Option<String> {
        if let Some(ref s) = l.sha1 {
            return Some(s.clone());
        }
        sha1_cache
            .entry(l.rel_path.clone())
            .or_insert_with(|| local_sha1_lookup(&l.rel_path))
            .clone()
    };

    let mut handled_box_ids: HashSet<String> = HashSet::new();
    let mut handled_local_rels: HashSet<String> = HashSet::new();
    let mut handled_remote_rels: HashSet<String> = HashSet::new();

    // 1. Detect Remote Move/Rename (same box_id, remote rel_path changed).
    for b in baseline {
        if b.sync_state == SyncState::ConflictPendingUser {
            handled_box_ids.insert(b.box_id.clone());
            handled_local_rels.insert(b.rel_path.clone());
            continue;
        }
        let Some(r) = remote_by_box_id.get(b.box_id.as_str()) else {
            continue;
        };
        if r.rel_path == b.rel_path {
            continue;
        }

        // Only treat as simple local move if old rel_path exists locally and new rel_path does not.
        if let Some(l_old) = local_by_rel.get(b.rel_path.as_str()) {
            if !local_by_rel.contains_key(r.rel_path.as_str()) {
                let l_dirty = is_local_dirty(b, l_old, &mut get_local_sha1);
                let r_dirty = remote_changed(b, r);
                if l_dirty && b.item_type == ItemType::File {
                    let size_max = l_old.size.max(r.size);
                    if size_max >= policy.large_conflict_threshold_bytes {
                        actions.push(SyncAction::FlagLargeConflict {
                            box_id: b.box_id.clone(),
                            rel_path: b.rel_path.clone(),
                            remote: (*r).clone(),
                            local_size: l_old.size,
                        });
                    } else {
                        actions.push(SyncAction::ResolveSmallConflict {
                            box_id: b.box_id.clone(),
                            rel_path: b.rel_path.clone(),
                            conflict_rel_path: format_conflict_rel_path(
                                &b.rel_path,
                                today,
                                &policy.hostname,
                            ),
                            remote: (*r).clone(),
                        });
                    }
                } else {
                    actions.push(SyncAction::LocalMoveRename {
                        box_id: b.box_id.clone(),
                        from_rel_path: b.rel_path.clone(),
                        to_rel_path: r.rel_path.clone(),
                        item_type: r.item_type,
                        remote: (*r).clone(),
                        also_download: r.item_type == ItemType::File && r_dirty,
                    });
                }
                handled_box_ids.insert(b.box_id.clone());
                handled_local_rels.insert(b.rel_path.clone());
                handled_remote_rels.insert(r.rel_path.clone());
            }
        }
    }

    // 2. Detect Local Move/Rename via (dev, ino) first, then fallback (size, sha1).
    let missing_baseline: Vec<&TrackedItem> = baseline
        .iter()
        .filter(|b| {
            !handled_box_ids.contains(&b.box_id)
                && !local_by_rel.contains_key(b.rel_path.as_str())
                && remote_by_box_id
                    .get(b.box_id.as_str())
                    .is_some_and(|r| r.rel_path == b.rel_path)
        })
        .collect();

    let new_local_candidates: Vec<&LocalSnapshotEntry> = local_entries
        .iter()
        .filter(|l| {
            !handled_local_rels.contains(&l.rel_path)
                && !base_by_rel.contains_key(l.rel_path.as_str())
                && !remote_by_rel.contains_key(l.rel_path.as_str())
        })
        .collect();

    let mut used_new_local: HashSet<String> = HashSet::new();

    // Pass 2a-folders: Folder subtree move/rename match (works on both POSIX `(dev, ino)` mounts
    // and non-POSIX `fuseblk`/NTFS/exFAT/VeraCrypt mounts where `(dev, ino)` is disabled).
    // Matches missing tracked folders shallowest-first against new local folders via `(dev, ino)`
    // (when trusted) or relative descendant paths + byte sizes + sampled local SHA-1 verification,
    // and pairs all matched descendant folders and files by exact relative path first so duplicate
    // template files in sibling subfolders keep their exact Box IDs.
    let detected_folder_moves = detect_local_folder_subtree_moves(
        baseline,
        local_entries,
        &handled_box_ids,
        &used_new_local,
        |b| {
            remote_by_box_id
                .get(b.box_id.as_str())
                .is_some_and(|r| r.rel_path == b.rel_path)
        },
        |l| {
            !handled_local_rels.contains(&l.rel_path)
                && !remote_by_rel.contains_key(l.rel_path.as_str())
        },
        trust_posix_inodes,
        &mut get_local_sha1,
    );
    if !detected_folder_moves.is_empty() {
        let base_by_id_lookup: HashMap<&str, &TrackedItem> =
            baseline.iter().map(|b| (b.box_id.as_str(), b)).collect();
        for mv in detected_folder_moves {
            let (Some(&b_folder), Some(&l_folder), Some(&r_folder)) = (
                base_by_id_lookup.get(mv.folder_box_id.as_str()),
                local_by_rel.get(mv.to_rel_path.as_str()),
                remote_by_box_id.get(mv.folder_box_id.as_str()),
            ) else {
                continue;
            };
            emit_local_move_actions(
                b_folder,
                l_folder,
                r_folder,
                policy,
                today,
                &mut get_local_sha1,
                &mut actions,
            );
            handled_box_ids.insert(b_folder.box_id.clone());
            handled_local_rels.insert(l_folder.rel_path.clone());
            handled_remote_rels.insert(b_folder.rel_path.clone());
            used_new_local.insert(l_folder.rel_path.clone());

            for (child_box_id, child_local_rel) in mv.matched_descendants {
                let (Some(&b_child), Some(&l_child), Some(&r_child)) = (
                    base_by_id_lookup.get(child_box_id.as_str()),
                    local_by_rel.get(child_local_rel.as_str()),
                    remote_by_box_id.get(child_box_id.as_str()),
                ) else {
                    continue;
                };
                if handled_box_ids.contains(&b_child.box_id)
                    || used_new_local.contains(&l_child.rel_path)
                {
                    continue;
                }
                emit_local_move_actions(
                    b_child,
                    l_child,
                    r_child,
                    policy,
                    today,
                    &mut get_local_sha1,
                    &mut actions,
                );
                handled_box_ids.insert(b_child.box_id.clone());
                handled_local_rels.insert(l_child.rel_path.clone());
                handled_remote_rels.insert(b_child.rel_path.clone());
                used_new_local.insert(l_child.rel_path.clone());
            }
        }
    }

    // Pass 2a: Exact (local_dev, local_ino) match (strictly skipped on non-POSIX-inode mounts
    // such as exFAT/NTFS/FUSE and for invalid `ino <= 0`). Pre-indexed by `(dev, ino)` so large
    // scans with hundreds of thousands of new local entries remain O(1) per missing baseline item.
    if trust_posix_inodes && !missing_baseline.is_empty() {
        let mut new_local_by_dev_ino: HashMap<(i64, i64), Vec<&LocalSnapshotEntry>> =
            HashMap::new();
        for &cand in &new_local_candidates {
            if let (Some(c_dev), Some(c_ino)) = (cand.dev, cand.ino) {
                if c_ino > 0 {
                    new_local_by_dev_ino
                        .entry((c_dev, c_ino))
                        .or_default()
                        .push(cand);
                }
            }
        }
        for b in &missing_baseline {
            if handled_box_ids.contains(&b.box_id) {
                continue;
            }
            let (Some(b_dev), Some(b_ino)) = (b.local_dev, b.local_ino) else {
                continue;
            };
            if b_ino <= 0 {
                continue;
            }
            let Some(bucket) = new_local_by_dev_ino.get(&(b_dev, b_ino)) else {
                continue;
            };
            if let Some(&l) = bucket.iter().find(|cand| {
                !used_new_local.contains(&cand.rel_path) && cand.item_type == b.item_type
            }) {
                emit_local_move_actions(
                    b,
                    l,
                    remote_by_box_id[b.box_id.as_str()],
                    policy,
                    today,
                    &mut get_local_sha1,
                    &mut actions,
                );
                handled_box_ids.insert(b.box_id.clone());
                handled_local_rels.insert(l.rel_path.clone());
                handled_remote_rels.insert(b.rel_path.clone());
                used_new_local.insert(l.rel_path.clone());
            }
        }
    }

    // Pass 2b: Fallback (size, sha1) match for non-empty files whose inode changed.
    // Empty (`0-byte`) files all share the identical empty SHA-1 (`da39a3ee...`), so never pair
    // arbitrary `0-byte` files across unrelated folders by hash alone.
    let mut new_local_files_by_size: HashMap<i64, Vec<&LocalSnapshotEntry>> = HashMap::new();
    for &cand in &new_local_candidates {
        if cand.item_type == ItemType::File && cand.size > 0 {
            new_local_files_by_size
                .entry(cand.size as i64)
                .or_default()
                .push(cand);
        }
    }
    for b in &missing_baseline {
        if handled_box_ids.contains(&b.box_id) || b.item_type != ItemType::File || b.size <= 0 {
            continue;
        }
        let Some(ref b_sha1) = b.sha1 else {
            continue;
        };
        let Some(size_bucket) = new_local_files_by_size.get(&b.size) else {
            continue;
        };
        if let Some(&l) = size_bucket.iter().find(|cand| {
            !used_new_local.contains(&cand.rel_path)
                && get_local_sha1(cand)
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(b_sha1))
        }) {
            emit_local_move_actions(
                b,
                l,
                remote_by_box_id[b.box_id.as_str()],
                policy,
                today,
                &mut get_local_sha1,
                &mut actions,
            );
            handled_box_ids.insert(b.box_id.clone());
            handled_local_rels.insert(l.rel_path.clone());
            handled_remote_rels.insert(b.rel_path.clone());
            used_new_local.insert(l.rel_path.clone());
        }
    }

    // 3. Reconcile remaining baseline entries.
    for b in baseline {
        if handled_box_ids.contains(&b.box_id) {
            continue;
        }
        let r_opt = remote_by_box_id.get(b.box_id.as_str()).copied();
        let l_opt = if handled_local_rels.contains(&b.rel_path) {
            None
        } else {
            local_by_rel.get(b.rel_path.as_str()).copied()
        };

        match (l_opt, r_opt) {
            (None, None) => {
                actions.push(SyncAction::UntrackItem {
                    box_id: b.box_id.clone(),
                });
            }
            (Some(l), None) => {
                handled_local_rels.insert(l.rel_path.clone());
                if b.item_type == ItemType::File && is_local_dirty(b, l, &mut get_local_sha1) {
                    // Untrack the vanished remote Box ID before uploading a fresh copy so
                    // `UNIQUE(sync_root_id, rel_path)` never collides with the deleted Box ID.
                    actions.push(SyncAction::UntrackItem {
                        box_id: b.box_id.clone(),
                    });
                    actions.push(SyncAction::UploadNewFile {
                        rel_path: l.rel_path.clone(),
                        name: l.name.clone(),
                        local: l.clone(),
                    });
                } else {
                    actions.push(SyncAction::DeleteLocal {
                        box_id: b.box_id.clone(),
                        rel_path: b.rel_path.clone(),
                        item_type: b.item_type,
                    });
                }
            }
            (None, Some(r)) => {
                handled_remote_rels.insert(r.rel_path.clone());
                if r.item_type == ItemType::File && remote_changed(b, r) {
                    actions.push(SyncAction::DownloadFile { remote: r.clone() });
                } else {
                    actions.push(SyncAction::DeleteRemote {
                        box_id: b.box_id.clone(),
                        rel_path: b.rel_path.clone(),
                        item_type: b.item_type,
                        etag: r.etag.clone(),
                    });
                }
            }
            (Some(l), Some(r)) => {
                handled_local_rels.insert(l.rel_path.clone());
                handled_remote_rels.insert(r.rel_path.clone());

                if b.item_type == ItemType::Folder {
                    continue;
                }

                let l_dirty = is_local_dirty(b, l, &mut get_local_sha1);
                let r_dirty = remote_changed(b, r);
                match (l_dirty, r_dirty) {
                    (false, false) => {}
                    (true, false) => {
                        actions.push(SyncAction::UploadFileVersion {
                            box_id: b.box_id.clone(),
                            rel_path: l.rel_path.clone(),
                            etag: r.etag.clone(),
                            local: l.clone(),
                        });
                    }
                    (false, true) => {
                        actions.push(SyncAction::DownloadFile { remote: r.clone() });
                    }
                    (true, true) => {
                        let size_max = l.size.max(r.size);
                        if size_max >= policy.large_conflict_threshold_bytes {
                            actions.push(SyncAction::FlagLargeConflict {
                                box_id: b.box_id.clone(),
                                rel_path: l.rel_path.clone(),
                                remote: r.clone(),
                                local_size: l.size,
                            });
                        } else {
                            actions.push(SyncAction::ResolveSmallConflict {
                                box_id: b.box_id.clone(),
                                rel_path: l.rel_path.clone(),
                                conflict_rel_path: format_conflict_rel_path(
                                    &l.rel_path,
                                    today,
                                    &policy.hostname,
                                ),
                                remote: r.clone(),
                            });
                        }
                    }
                }
            }
        }
    }

    // 4. Reconcile newly created items (present locally and/or remotely, absent from baseline).
    for r in remote {
        if handled_box_ids.contains(&r.box_id)
            || handled_remote_rels.contains(&r.rel_path)
            || base_by_box_id.contains_key(r.box_id.as_str())
        {
            continue;
        }
        if let Some(l) = local_by_rel.get(r.rel_path.as_str()) {
            if handled_local_rels.contains(&l.rel_path) {
                continue;
            }
            handled_local_rels.insert(l.rel_path.clone());
            handled_remote_rels.insert(r.rel_path.clone());

            if r.item_type == ItemType::Folder && l.item_type == ItemType::Folder {
                actions.push(SyncAction::AdoptExisting {
                    remote: r.clone(),
                    local: (*l).clone(),
                });
            } else if r.item_type == ItemType::File && l.item_type == ItemType::File {
                let same_content = r.size == l.size
                    && r.sha1.as_deref().is_some_and(|rs| {
                        get_local_sha1(l)
                            .as_deref()
                            .is_some_and(|ls| ls.eq_ignore_ascii_case(rs))
                    });
                if same_content {
                    actions.push(SyncAction::AdoptExisting {
                        remote: r.clone(),
                        local: (*l).clone(),
                    });
                } else if l.size.max(r.size) >= policy.large_conflict_threshold_bytes {
                    actions.push(SyncAction::FlagLargeConflict {
                        box_id: r.box_id.clone(),
                        rel_path: l.rel_path.clone(),
                        remote: r.clone(),
                        local_size: l.size,
                    });
                } else {
                    actions.push(SyncAction::ResolveSmallConflict {
                        box_id: r.box_id.clone(),
                        rel_path: l.rel_path.clone(),
                        conflict_rel_path: format_conflict_rel_path(
                            &l.rel_path,
                            today,
                            &policy.hostname,
                        ),
                        remote: r.clone(),
                    });
                }
            } else {
                actions.push(SyncAction::FlagLargeConflict {
                    box_id: r.box_id.clone(),
                    rel_path: l.rel_path.clone(),
                    remote: r.clone(),
                    local_size: l.size,
                });
            }
        } else {
            handled_remote_rels.insert(r.rel_path.clone());
            match r.item_type {
                ItemType::Folder => {
                    actions.push(SyncAction::CreateLocalFolder { remote: r.clone() })
                }
                ItemType::File => actions.push(SyncAction::DownloadFile { remote: r.clone() }),
            }
        }
    }

    for l in local_entries {
        if handled_local_rels.contains(&l.rel_path) || base_by_rel.contains_key(l.rel_path.as_str())
        {
            continue;
        }
        match l.item_type {
            ItemType::Folder => actions.push(SyncAction::CreateRemoteFolder {
                rel_path: l.rel_path.clone(),
                name: l.name.clone(),
                local: l.clone(),
            }),
            ItemType::File => actions.push(SyncAction::UploadNewFile {
                rel_path: l.rel_path.clone(),
                name: l.name.clone(),
                local: l.clone(),
            }),
        }
    }

    // 5. Mass-delete circuit breaker (`> 50` local file deletions in one batch).
    let deleted_files: Vec<(String, u64)> = actions
        .iter()
        .filter_map(|a| match a {
            SyncAction::DeleteRemote {
                rel_path,
                item_type: ItemType::File,
                ..
            } => {
                let bytes = base_by_rel
                    .get(rel_path.as_str())
                    .map(|b| b.size.max(0) as u64)
                    .or_else(|| remote_by_rel.get(rel_path.as_str()).map(|r| r.size))
                    .unwrap_or(0);
                Some((rel_path.clone(), bytes))
            }
            _ => None,
        })
        .collect();

    if deleted_files.len() > policy.max_local_deletes_per_batch {
        let mut all_deleted_paths: Vec<String> = actions
            .iter()
            .filter_map(|a| match a {
                SyncAction::DeleteRemote { rel_path, .. } => Some(rel_path.clone()),
                _ => None,
            })
            .collect();
        all_deleted_paths.sort();
        let topmost_missing_prefixes =
            coalesce_rel_prefixes(&all_deleted_paths).unwrap_or_default();

        let mut total_bytes = 0u64;
        let mut by_folder: HashMap<String, (usize, u64)> = HashMap::new();
        for (rel_path, sz) in &deleted_files {
            total_bytes = total_bytes.saturating_add(*sz);
            let folder_key = circuit_breaker_folder_group_key(rel_path);
            let entry = by_folder.entry(folder_key).or_insert((0, 0));
            entry.0 += 1;
            entry.1 = entry.1.saturating_add(*sz);
        }
        let mut folder_summaries: Vec<CircuitBreakerFolderSummary> = by_folder
            .into_iter()
            .map(
                |(folder_path, (file_count, folder_bytes))| CircuitBreakerFolderSummary {
                    folder_path,
                    file_count,
                    total_bytes: folder_bytes,
                },
            )
            .collect();
        folder_summaries.sort_by(|a, b| {
            b.file_count
                .cmp(&a.file_count)
                .then_with(|| b.total_bytes.cmp(&a.total_bytes))
                .then_with(|| a.folder_path.cmp(&b.folder_path))
        });
        folder_summaries.truncate(50);

        let sample_paths = deleted_files
            .iter()
            .take(50)
            .map(|(p, _)| p.clone())
            .collect();
        return ReconcileOutcome::CircuitBreakerTripped {
            sync_root_id,
            detected_file_deletes: deleted_files.len(),
            total_bytes,
            limit: policy.max_local_deletes_per_batch,
            topmost_missing_prefixes,
            folder_summaries,
            sample_paths,
        };
    }

    ReconcileOutcome::Planned { actions }
}

fn circuit_breaker_folder_group_key(rel_path: &str) -> String {
    let trimmed = rel_path.trim_matches('/');
    let Some((parent, _)) = trimmed.rsplit_once('/') else {
        return "<root>".to_string();
    };
    let mut parts = parent.split('/').filter(|s| !s.is_empty());
    match (parts.next(), parts.next()) {
        (Some(p1), Some(p2)) => format!("{p1}/{p2}"),
        (Some(p1), None) => p1.to_string(),
        _ => "<root>".to_string(),
    }
}

#[derive(Debug, Clone)]
struct DetectedFolderSubtreeMove {
    folder_box_id: String,
    from_rel_path: String,
    to_rel_path: String,
    /// `(baseline_child_box_id, local_child_rel_path)` pairs for matched descendants.
    matched_descendants: Vec<(String, String)>,
}

#[allow(clippy::too_many_arguments)]
fn detect_local_folder_subtree_moves<RF, LF, SF>(
    baseline: &[TrackedItem],
    local_entries: &[LocalSnapshotEntry],
    already_handled_box_ids: &HashSet<String>,
    already_used_local_rels: &HashSet<String>,
    remote_filter: RF,
    local_candidate_filter: LF,
    trust_posix_inodes: bool,
    get_local_sha1: &mut SF,
) -> Vec<DetectedFolderSubtreeMove>
where
    RF: Fn(&TrackedItem) -> bool,
    LF: Fn(&LocalSnapshotEntry) -> bool,
    SF: FnMut(&LocalSnapshotEntry) -> Option<String>,
{
    let base_by_rel: HashMap<&str, &TrackedItem> =
        baseline.iter().map(|b| (b.rel_path.as_str(), b)).collect();
    let local_by_rel: HashMap<&str, &LocalSnapshotEntry> = local_entries
        .iter()
        .map(|l| (l.rel_path.as_str(), l))
        .collect();

    let mut missing_folders: Vec<&TrackedItem> = baseline
        .iter()
        .filter(|b| {
            b.item_type == ItemType::Folder
                && b.sync_state != SyncState::ConflictPendingUser
                && !already_handled_box_ids.contains(&b.box_id)
                && !local_by_rel.contains_key(b.rel_path.as_str())
                && remote_filter(b)
        })
        .collect();
    if missing_folders.is_empty() {
        return Vec::new();
    }
    missing_folders.sort_by(|a, b| {
        path_depth(&a.rel_path)
            .cmp(&path_depth(&b.rel_path))
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });

    let new_folders: Vec<&LocalSnapshotEntry> = local_entries
        .iter()
        .filter(|l| {
            l.item_type == ItemType::Folder
                && !already_used_local_rels.contains(&l.rel_path)
                && !base_by_rel.contains_key(l.rel_path.as_str())
                && local_candidate_filter(l)
        })
        .collect();
    if new_folders.is_empty() {
        return Vec::new();
    }

    let mut sorted_baseline: Vec<&TrackedItem> = baseline.iter().collect();
    sorted_baseline.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let mut claimed_box_ids: HashSet<String> = HashSet::new();
    let mut claimed_local_rels: HashSet<String> = HashSet::new();
    let mut detected = Vec::new();

    for b_folder in missing_folders {
        if claimed_box_ids.contains(&b_folder.box_id) {
            continue;
        }
        let from_prefix_slash = format!("{}/", b_folder.rel_path);
        let from_prefix_upper = format!("{}0", b_folder.rel_path);
        let desc_start =
            sorted_baseline.partition_point(|b| b.rel_path.as_str() < from_prefix_slash.as_str());
        let desc_end = desc_start
            + sorted_baseline[desc_start..]
                .partition_point(|b| b.rel_path.as_str() < from_prefix_upper.as_str());
        let mut b_descendants: Vec<&TrackedItem> = sorted_baseline[desc_start..desc_end]
            .iter()
            .copied()
            .filter(|b| {
                !already_handled_box_ids.contains(&b.box_id) && !claimed_box_ids.contains(&b.box_id)
            })
            .collect();
        b_descendants.sort_by(|a, b| {
            path_depth(&a.rel_path)
                .cmp(&path_depth(&b.rel_path))
                .then_with(|| a.rel_path.cmp(&b.rel_path))
        });

        let b_files: Vec<&TrackedItem> = b_descendants
            .iter()
            .copied()
            .filter(|b| b.item_type == ItemType::File)
            .collect();
        let b_subfolders: Vec<&TrackedItem> = b_descendants
            .iter()
            .copied()
            .filter(|b| b.item_type == ItemType::Folder)
            .collect();

        // `(inode_exact, matched_files, matched_subfolders, same_basename)`
        type FolderMoveScore = (bool, usize, usize, bool);
        let mut best_match: Option<(&LocalSnapshotEntry, FolderMoveScore)> = None;

        for &l_folder in &new_folders {
            if claimed_local_rels.contains(&l_folder.rel_path) {
                continue;
            }
            let same_basename = l_folder.name == b_folder.name;

            if trust_posix_inodes {
                if let (Some(b_dev), Some(b_ino)) = (b_folder.local_dev, b_folder.local_ino) {
                    if b_ino != 0 && l_folder.dev == Some(b_dev) && l_folder.ino == Some(b_ino) {
                        best_match =
                            Some((l_folder, (true, usize::MAX, usize::MAX, same_basename)));
                        break;
                    }
                }
            }

            let matched_subfolders = b_subfolders
                .iter()
                .filter(|bf| {
                    let tail = &bf.rel_path[from_prefix_slash.len()..];
                    let cand_rel = format!("{}/{tail}", l_folder.rel_path);
                    !claimed_local_rels.contains(&cand_rel)
                        && local_by_rel
                            .get(cand_rel.as_str())
                            .is_some_and(|lf| lf.item_type == ItemType::Folder)
                })
                .count();

            let candidate_score = if !b_files.is_empty() {
                let mut size_matched: Vec<(&TrackedItem, &LocalSnapshotEntry)> = Vec::new();
                for &bf in &b_files {
                    let tail = &bf.rel_path[from_prefix_slash.len()..];
                    let cand_rel = format!("{}/{tail}", l_folder.rel_path);
                    if claimed_local_rels.contains(&cand_rel) {
                        continue;
                    }
                    if let Some(&lf) = local_by_rel.get(cand_rel.as_str()) {
                        if lf.item_type == ItemType::File && lf.size as i64 == bf.size {
                            size_matched.push((bf, lf));
                        }
                    }
                }
                if size_matched.is_empty() || size_matched.len() * 2 < b_files.len() {
                    continue;
                }

                // Sample up to 3 matched files with recorded SHA-1 (preferring non-empty files)
                // to verify cryptographic content identity without hashing all files in huge trees.
                let non_empty_with_sha: Vec<(&TrackedItem, &LocalSnapshotEntry)> = size_matched
                    .iter()
                    .copied()
                    .filter(|(bf, _)| bf.size > 0 && bf.sha1.is_some())
                    .collect();
                let sha_pool: Vec<(&TrackedItem, &LocalSnapshotEntry)> =
                    if !non_empty_with_sha.is_empty() {
                        non_empty_with_sha
                    } else {
                        size_matched
                            .iter()
                            .copied()
                            .filter(|(bf, _)| bf.sha1.is_some())
                            .collect()
                    };

                if !sha_pool.is_empty() {
                    let len = sha_pool.len();
                    let mut sample_indices = vec![0usize];
                    if len >= 3 {
                        sample_indices.push(len / 2);
                    }
                    if len >= 2 {
                        sample_indices.push(len - 1);
                    }
                    sample_indices.dedup();

                    let mut sha_ok = 0usize;
                    for idx in &sample_indices {
                        let (bf, lf) = sha_pool[*idx];
                        if let (Some(b_sha), Some(l_sha)) =
                            (bf.sha1.as_deref(), get_local_sha1(lf).as_deref())
                        {
                            if l_sha.eq_ignore_ascii_case(b_sha) {
                                sha_ok += 1;
                            }
                        }
                    }
                    let required = if sample_indices.len() <= 2 {
                        sample_indices.len()
                    } else {
                        sample_indices.len() - 1
                    };
                    if sha_ok < required {
                        continue;
                    }
                    if b_files.iter().all(|bf| bf.size == 0)
                        && size_matched.len() < 2
                        && matched_subfolders == 0
                    {
                        continue;
                    }
                } else if size_matched.len() < 2 && matched_subfolders == 0 {
                    continue;
                }

                (false, size_matched.len(), matched_subfolders, same_basename)
            } else if b_subfolders.len() >= 2
                && matched_subfolders >= 2
                && matched_subfolders * 2 >= b_subfolders.len()
            {
                (false, 0, matched_subfolders, same_basename)
            } else {
                continue;
            };

            if best_match
                .as_ref()
                .is_none_or(|(_, best_score)| candidate_score > *best_score)
            {
                best_match = Some((l_folder, candidate_score));
            }
        }

        let Some((chosen_l_folder, _)) = best_match else {
            continue;
        };

        claimed_box_ids.insert(b_folder.box_id.clone());
        claimed_local_rels.insert(chosen_l_folder.rel_path.clone());

        let mut matched_descendants = Vec::new();
        for b_child in b_descendants {
            if !remote_filter(b_child) || b_child.sync_state == SyncState::ConflictPendingUser {
                continue;
            }
            let tail = &b_child.rel_path[from_prefix_slash.len()..];
            let l_child_rel = format!("{}/{tail}", chosen_l_folder.rel_path);
            if claimed_local_rels.contains(&l_child_rel) {
                continue;
            }
            if let Some(&l_child) = local_by_rel.get(l_child_rel.as_str()) {
                if l_child.item_type == b_child.item_type && local_candidate_filter(l_child) {
                    claimed_box_ids.insert(b_child.box_id.clone());
                    claimed_local_rels.insert(l_child_rel.clone());
                    matched_descendants.push((b_child.box_id.clone(), l_child_rel));
                }
            }
        }

        detected.push(DetectedFolderSubtreeMove {
            folder_box_id: b_folder.box_id.clone(),
            from_rel_path: b_folder.rel_path.clone(),
            to_rel_path: chosen_l_folder.rel_path.clone(),
            matched_descendants,
        });
    }

    detected
}

fn remote_snapshot_from_tracked(item: &TrackedItem) -> RemoteSnapshotEntry {
    RemoteSnapshotEntry {
        box_id: item.box_id.clone(),
        parent_box_id: item.parent_box_id.clone(),
        rel_path: item.rel_path.clone(),
        name: item.name.clone(),
        item_type: item.item_type,
        size: item.size.max(0) as u64,
        sha1: item.sha1.clone(),
        etag: item.etag.clone(),
        modified_at: item.remote_modified_at.clone(),
        content_modified_at: item.remote_modified_at.clone(),
    }
}

fn emit_local_move_actions<F>(
    b: &TrackedItem,
    l: &LocalSnapshotEntry,
    r: &RemoteSnapshotEntry,
    policy: &ReconcilePolicy,
    today: NaiveDate,
    get_local_sha1: &mut F,
    actions: &mut Vec<SyncAction>,
) where
    F: FnMut(&LocalSnapshotEntry) -> Option<String>,
{
    let l_dirty = is_local_dirty(b, l, get_local_sha1);
    let r_dirty = remote_changed(b, r);
    if l_dirty && r_dirty && b.item_type == ItemType::File {
        if l.size.max(r.size) >= policy.large_conflict_threshold_bytes {
            actions.push(SyncAction::FlagLargeConflict {
                box_id: b.box_id.clone(),
                rel_path: l.rel_path.clone(),
                remote: r.clone(),
                local_size: l.size,
            });
        } else {
            actions.push(SyncAction::ResolveSmallConflict {
                box_id: b.box_id.clone(),
                rel_path: l.rel_path.clone(),
                conflict_rel_path: format_conflict_rel_path(&l.rel_path, today, &policy.hostname),
                remote: r.clone(),
            });
        }
        return;
    }

    actions.push(SyncAction::RemoteMoveRename {
        box_id: b.box_id.clone(),
        from_rel_path: b.rel_path.clone(),
        to_rel_path: l.rel_path.clone(),
        new_name: l.name.clone(),
        item_type: b.item_type,
        etag: r.etag.clone(),
    });

    if l_dirty && b.item_type == ItemType::File {
        actions.push(SyncAction::UploadFileVersion {
            box_id: b.box_id.clone(),
            rel_path: l.rel_path.clone(),
            etag: r.etag.clone(),
            local: l.clone(),
        });
    }
}

fn is_local_dirty<F>(b: &TrackedItem, l: &LocalSnapshotEntry, get_local_sha1: &mut F) -> bool
where
    F: FnMut(&LocalSnapshotEntry) -> Option<String>,
{
    if b.item_type == ItemType::Folder {
        return false;
    }
    if b.size != l.size as i64 {
        return true;
    }
    if b.local_mtime_ns == Some(l.mtime_ns) {
        return false;
    }
    if let (Some(base_sha1), Some(local_sha1)) = (b.sha1.as_deref(), get_local_sha1(l)) {
        return !base_sha1.eq_ignore_ascii_case(&local_sha1);
    }
    true
}

fn remote_changed(b: &TrackedItem, r: &RemoteSnapshotEntry) -> bool {
    if b.item_type == ItemType::Folder {
        return b.rel_path != r.rel_path;
    }
    if b.size != r.size as i64 {
        return true;
    }
    if let (Some(be), Some(re)) = (b.etag.as_deref(), r.etag.as_deref()) {
        if be != re {
            return true;
        }
    }
    if let (Some(bs), Some(rs)) = (b.sha1.as_deref(), r.sha1.as_deref()) {
        if !bs.eq_ignore_ascii_case(rs) {
            return true;
        }
    }
    false
}

/// Raw `/2.0/events` batch fetched prior to mutating local disk roots.
#[derive(Debug, Clone, Default)]
pub struct RemoteEventsFetch {
    pub initial_pos: Option<String>,
    pub next_cursor: String,
    pub events: Vec<BoxEvent>,
    pub hit_page_cap: bool,
}

/// Result of polling `/2.0/events` across both disk-synced roots (`ActiveTwoWay`/`LowFreqClone`)
/// and virtual `OnlineOnly` mounts.
#[derive(Debug, Clone, Default)]
pub struct RemoteEventsCycleOutcome {
    pub reports: Vec<(i64, SyncRunReport)>,
    pub events: Vec<BoxEvent>,
    pub full_invalidation: bool,
    /// `true` when pagination stopped at the per-batch cap and successfully advanced
    /// `event_stream_position`, signalling the caller to schedule another incremental batch.
    pub has_more_pages: bool,
}

/// Hook invoked synchronously immediately before the sync engine mutates local disk paths inside
/// `sync_root_id` (e.g., `403` local move rollbacks, downloads, local moves/deletes, conflict
/// renames) so `ActiveFolderWatcher` suppresses self-echo `inotify` events before the VFS call.
pub type LocalWriteHook = Arc<dyn Fn(i64) + Send + Sync>;

/// Orchestrates 3-way reconciliation, two-lane transfer execution, event-stream updates,
/// conflict resolution, and strict Dropbox-style deselect cleanup.
pub struct SyncEngine {
    pub client: BoxApiClient,
    pub store: Arc<StateStore>,
    pub executor: TwoLaneExecutor,
    pub transfer_config: TransferConfig,
    pub policy: ReconcilePolicy,
    pub mount_table_override: Option<MountTable>,
    pub local_write_hook: Option<LocalWriteHook>,
    pub enforce_windows_filename_rules: bool,
    pub backup_subtree_checkpoint_threshold: usize,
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

    pub fn with_mount_table(mut self, mount_table: MountTable) -> Self {
        self.mount_table_override = Some(mount_table);
        self
    }

    pub fn with_local_write_hook(mut self, hook: LocalWriteHook) -> Self {
        self.local_write_hook = Some(hook);
        self
    }

    pub fn set_local_write_hook(&mut self, hook: Option<LocalWriteHook>) {
        self.local_write_hook = hook;
    }

    fn notify_local_write(&self, root_id: i64) {
        if let Some(ref hook) = self.local_write_hook {
            hook(root_id);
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
        }
    }

    pub fn policy(&self) -> &ReconcilePolicy {
        &self.policy
    }

    pub fn set_mount_table_override(&mut self, mount_table: Option<MountTable>) {
        self.mount_table_override = mount_table;
    }

    fn root_supports_posix_inodes(&self, root_dir: &Path) -> bool {
        if let Some(ref mt) = self.mount_table_override {
            return mt.supports_reliable_posix_inodes(root_dir);
        }
        MountTable::from_proc_mountinfo()
            .ok()
            .is_none_or(|mt| mt.supports_reliable_posix_inodes(root_dir))
    }

    /// Runs a reconcile + execute pass for `root`.
    /// When `scan_local` is `false` (e.g., `LowFreqClone` outside its 24h local scan),
    /// remote updates are still applied live without scanning local disk.
    pub async fn reconcile_and_sync_root(
        &self,
        root: &SyncRoot,
        scan_local: bool,
    ) -> Result<SyncRunReport, ReconcileError> {
        self.reconcile_and_sync_root_with_hooks(root, scan_local, None, None)
            .await
    }

    /// Runs a full remote + optional local reconcile pass with cooperative cancellation and live
    /// progress reporting so interactive user operations can preempt long background scans.
    pub async fn reconcile_and_sync_root_with_hooks(
        &self,
        root: &SyncRoot,
        scan_local: bool,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        if root.sync_mode == SyncMode::OnlineOnly {
            return Ok(SyncRunReport::empty_completed());
        }
        check_cancelled(cancel)?;
        let root_dir = effective_sync_root_path(root).to_path_buf();
        self.verify_sync_root_marker(root, &root_dir)?;
        let trust_inodes = self.root_supports_posix_inodes(&root_dir);

        // Untrack any baseline items newly matched by ignore rules / `.boxignore` BEFORE 3-way
        // reconciliation so `LowFreqClone` (`scan_local == false`) never emits `DeleteLocal` on
        // newly-ignored files.
        let _ = self
            .store
            .untrack_ignored_items_for_root(root.id, &root_dir, &[])?;

        let ignore = self.store.load_root_ignore_filter(root.id, &root_dir)?;

        emit_progress(
            progress,
            format!("Scanning Box folders in '{}'", root.name),
            Some(0),
            None,
        );
        let root_name_for_cb = root.name.clone();
        let remote = fetch_remote_subtrees_concurrent_with_local_boxignores(
            &self.client,
            vec![(root.box_folder_id.clone(), String::new())],
            &ignore,
            Some(&root_dir),
            DEFAULT_REMOTE_CRAWL_CONCURRENCY,
            cancel,
            |_, _| true,
            |p| {
                if p.folders_completed == 0 || p.folders_completed % 5 == 0 {
                    let detail = match p.current_path.as_deref() {
                        Some(cur) if !cur.is_empty() => {
                            format!("Scanning Box ({} folders): {cur}", p.folders_completed)
                        }
                        _ => format!(
                            "Scanning Box folders in '{}' ({} folders)",
                            root_name_for_cb, p.folders_completed
                        ),
                    };
                    emit_progress(
                        progress,
                        detail,
                        Some(p.folders_completed),
                        Some(p.folders_completed + p.folders_queued),
                    );
                }
            },
        )
        .await?;
        check_cancelled(cancel)?;

        let baseline = self.store.list_tracked_items_for_root(root.id)?;
        let tracked_rels: HashSet<String> = baseline.iter().map(|b| b.rel_path.clone()).collect();

        let (local, case_collisions_skipped) = if scan_local {
            emit_progress(
                progress,
                format!("Scanning local disk in '{}'", root.name),
                None,
                None,
            );
            let scan_root_dir = root_dir.clone();
            let scan_ignore = ignore.clone();
            let scan_cancel = cancel.cloned();
            let scan_progress = progress.cloned();
            let scan_root_name = root.name.clone();
            let scan_out = tokio::task::spawn_blocking(move || {
                scan_local_subtree_checked_with_progress(
                    &scan_root_dir,
                    "",
                    &scan_ignore,
                    Some(&tracked_rels),
                    trust_inodes,
                    scan_cancel.as_ref(),
                    |p| {
                        if p.dirs_scanned > 0 && p.dirs_scanned % 200 == 0 {
                            emit_progress(
                                scan_progress.as_ref(),
                                format!(
                                    "Scanning local disk in '{}' ({} folders)",
                                    scan_root_name, p.dirs_scanned
                                ),
                                Some(p.dirs_scanned),
                                None,
                            );
                        }
                    },
                )
            })
            .await
            .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))??;
            let existing_rejected = self.store.list_rejected_uploads_for_root(root.id)?;
            let skipped =
                self.sync_case_collisions(root.id, &existing_rejected, &scan_out.case_collisions)?;
            (Some(scan_out.entries), skipped)
        } else {
            (None, 0)
        };
        check_cancelled(cancel)?;

        let outcome = reconcile_three_way_with_inode_policy(
            root.id,
            &baseline,
            local.as_deref(),
            &remote,
            &self.policy,
            trust_inodes,
            |rel_path| {
                let path = root_dir.join(rel_path);
                compute_sha1_hex_sync(&path).ok()
            },
        );

        match outcome {
            ReconcileOutcome::CircuitBreakerTripped {
                sync_root_id: _,
                detected_file_deletes,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            } => Ok(self.record_circuit_breaker(
                root,
                detected_file_deletes,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            )),
            ReconcileOutcome::Planned { actions } => {
                let filtered_actions = if let Some(ref local_entries) = local {
                    let rejected = self.store.list_rejected_uploads_for_root(root.id)?;
                    self.filter_unchanged_rejected_actions(
                        root.id,
                        local_entries,
                        &rejected,
                        actions,
                    )?
                } else {
                    actions
                };
                drop(baseline);
                drop(local);
                drop(remote);
                trim_allocator_heap();
                let report = self
                    .execute_plan_with_hooks(
                        root,
                        &root_dir,
                        trust_inodes,
                        case_collisions_skipped,
                        filtered_actions,
                        cancel,
                        progress,
                    )
                    .await?;
                trim_allocator_heap();
                if scan_local {
                    self.store
                        .update_sync_root_last_full_scan(root.id, Utc::now())?;
                }
                Ok(report)
            }
        }
    }

    /// Reconciles local disk changes across `root` by diffing the full local tree against SQLite
    /// `tracked_items` first and querying Box API ONLY for locally added, modified, moved, or
    /// deleted items (never crawling untouched remote Box folders).
    pub async fn reconcile_local_full_disk_diff(
        &self,
        root: &SyncRoot,
    ) -> Result<SyncRunReport, ReconcileError> {
        self.reconcile_local_full_disk_diff_with_hooks(root, None, None)
            .await
    }

    /// Local-first full-disk delta reconciliation with cooperative cancellation and live progress.
    /// Safe on non-POSIX-inode volumes (`fuseblk` / VeraCrypt / exFAT / NTFS): detects moves via
    /// local size + SHA-1 matching and enforces the `>50` mass-delete circuit breaker without ever
    /// issuing a full remote Box folder crawl.
    pub async fn reconcile_local_full_disk_diff_with_hooks(
        &self,
        root: &SyncRoot,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        if root.sync_mode == SyncMode::OnlineOnly {
            return Ok(SyncRunReport::empty_completed());
        }
        check_cancelled(cancel)?;

        let root_dir = effective_sync_root_path(root).to_path_buf();
        self.verify_sync_root_marker(root, &root_dir)?;
        let trust_inodes = self.root_supports_posix_inodes(&root_dir);

        // Untrack newly-ignored rows (honoring nested `sub/.boxignore` `!negation` overrides)
        // before diffing SQLite baseline against disk so newly-ignored files never trigger
        // `DeleteRemote` and `!negated` files in `sub/.boxignore` stay tracked.
        let untrack_rep = self
            .store
            .untrack_ignored_items_for_root(root.id, &root_dir, &[])?;
        let pre_untracked_actions = untrack_rep.untracked_files + untrack_rep.untracked_folders;

        let base_ignore = self.store.load_root_ignore_filter(root.id, &root_dir)?;

        // For large uncompleted (or mid-checkpoint) `BackupUploadOnly` roots with >= 2 top-level
        // folders, process and checkpoint one top-level subtree at a time so multi-terabyte initial
        // backups stay bounded in RAM and resume cleanly without rescanning finished subtrees.
        if root.sync_mode == SyncMode::BackupUploadOnly
            && self.backup_subtree_checkpoint_threshold > 0
        {
            let ckpt_key = backup_checkpoint_meta_key(root.id);
            let existing_ckpt: Option<BackupScanCheckpoint> = self
                .store
                .get_meta(&ckpt_key)?
                .and_then(|raw| serde_json::from_str(&raw).ok());
            if root.last_full_scan_at.is_none() || existing_ckpt.is_some() {
                let probe_root_dir = root_dir.clone();
                let probe_ignore = base_ignore.clone();
                let probe_cancel = cancel.cloned();
                let threshold = self.backup_subtree_checkpoint_threshold;
                let has_ckpt = existing_ckpt.is_some();
                let should_chunk = tokio::task::spawn_blocking(move || {
                    probe_backup_top_level_units(
                        &probe_root_dir,
                        &probe_ignore,
                        trust_inodes,
                        threshold,
                        has_ckpt,
                        probe_cancel.as_ref(),
                    )
                })
                .await
                .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))??;

                if should_chunk {
                    return self
                        .reconcile_backup_upload_only_chunked_with_hooks(
                            root,
                            &root_dir,
                            trust_inodes,
                            pre_untracked_actions,
                            &base_ignore,
                            existing_ckpt,
                            cancel,
                            progress,
                        )
                        .await;
                }
            }
        }

        let all_baseline = self.store.list_tracked_items_for_root(root.id)?;
        let tracked_rels: HashSet<String> =
            all_baseline.iter().map(|b| b.rel_path.clone()).collect();

        emit_progress(
            progress,
            format!("Checking local changes in '{}'", root.name),
            None,
            None,
        );

        // 1. Scan local disk off Tokio async workers (metadata-only, zero Box API calls).
        let scan_root_dir = root_dir.clone();
        let scan_ignore = base_ignore.clone();
        let scan_cancel = cancel.cloned();
        let scan_progress = progress.cloned();
        let scan_root_name = root.name.clone();
        let scan_out = tokio::task::spawn_blocking(move || {
            scan_local_subtree_checked_with_progress(
                &scan_root_dir,
                "",
                &scan_ignore,
                Some(&tracked_rels),
                trust_inodes,
                scan_cancel.as_ref(),
                |p| {
                    if p.dirs_scanned > 0 && p.dirs_scanned % 250 == 0 {
                        emit_progress(
                            scan_progress.as_ref(),
                            format!(
                                "Checking local changes in '{}' ({} folders)",
                                scan_root_name, p.dirs_scanned
                            ),
                            Some(p.dirs_scanned),
                            None,
                        );
                    }
                },
            )
        })
        .await
        .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))??;
        check_cancelled(cancel)?;

        let existing_rejected = self.store.list_rejected_uploads_for_root(root.id)?;
        let case_collisions_skipped =
            self.sync_case_collisions(root.id, &existing_rejected, &scan_out.case_collisions)?;
        drop(existing_rejected);

        let local_entries_all = scan_out.entries;
        let local_by_rel: HashMap<&str, &LocalSnapshotEntry> = local_entries_all
            .iter()
            .map(|e| (e.rel_path.as_str(), e))
            .collect();
        let baseline_by_rel: HashMap<&str, &TrackedItem> = all_baseline
            .iter()
            .map(|b| (b.rel_path.as_str(), b))
            .collect();

        // 2. Compute exact local-vs-baseline diff in memory (0 Box API calls for unchanged files).
        let mut scoped_baseline_by_id: HashMap<String, TrackedItem> = HashMap::new();
        let mut scoped_local_by_rel: HashMap<String, LocalSnapshotEntry> = HashMap::new();
        let mut missing_folders: Vec<&TrackedItem> = Vec::new();
        let mut missing_or_modified_files: Vec<&TrackedItem> = Vec::new();
        let mut added_local_rels: Vec<String> = Vec::new();

        let mut sub_ignore_cache: HashMap<String, IgnoreFilter> = HashMap::new();
        for base in &all_baseline {
            let parent_rel = base.rel_path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
            let eff_ignore = if parent_rel.is_empty() {
                &base_ignore
            } else {
                sub_ignore_cache
                    .entry(parent_rel.to_string())
                    .or_insert_with(|| {
                        ignore_for_rel_prefix(&root_dir, &base.rel_path, &base_ignore)
                    })
            };
            if eff_ignore.is_box_id_excluded(&base.box_id)
                || eff_ignore
                    .should_ignore_local(&base.rel_path, base.item_type == ItemType::Folder)
            {
                // Newly ignored by `.boxignore` or exclusion rule: untrack cleanly without
                // fetching remotely (never emit DeleteRemote for ignored items).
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
                // Present in SQLite baseline, missing on local disk (deleted or moved locally).
                scoped_baseline_by_id.insert(base.box_id.clone(), base.clone());
                match base.item_type {
                    ItemType::Folder => missing_folders.push(base),
                    ItemType::File => missing_or_modified_files.push(base),
                }
            }
        }
        // Release borrows into `local_entries_all` so new local entries can be moved by value
        // without duplicating millions of `LocalSnapshotEntry` records during initial backups.
        drop(local_by_rel);
        drop(sub_ignore_cache);

        for loc in local_entries_all {
            if !baseline_by_rel.contains_key(loc.rel_path.as_str()) {
                added_local_rels.push(loc.rel_path.clone());
                scoped_local_by_rel.insert(loc.rel_path.clone(), loc);
            }
        }

        if scoped_baseline_by_id.is_empty() && scoped_local_by_rel.is_empty() {
            let _ = self.store.delete_meta(&backup_checkpoint_meta_key(root.id));
            self.store
                .update_sync_root_last_full_scan(root.id, Utc::now())?;
            return Ok(SyncRunReport::Completed {
                actions_executed: pre_untracked_actions,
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

        // 2b. Pre-detect moved/renamed tracked folder subtrees before querying Box API so
        //     renaming or moving a folder with M subfolders + N files never crawls M remote
        //     subfolders or paginates the destination parent folder on Box.
        let mut shared_sha1_cache: HashMap<String, Option<String>> = HashMap::new();
        let mut scoped_baseline: Vec<TrackedItem> = scoped_baseline_by_id.into_values().collect();
        scoped_baseline.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        let mut scoped_local: Vec<LocalSnapshotEntry> = scoped_local_by_rel.into_values().collect();
        scoped_local.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

        let empty_set: HashSet<String> = HashSet::new();
        let pre_folder_moves = detect_local_folder_subtree_moves(
            &scoped_baseline,
            &scoped_local,
            &empty_set,
            &empty_set,
            |b| !base_ignore.should_ignore_local(&b.rel_path, b.item_type == ItemType::Folder),
            |_| true,
            trust_inodes,
            &mut |l: &LocalSnapshotEntry| {
                if let Some(ref s) = l.sha1 {
                    return Some(s.clone());
                }
                shared_sha1_cache
                    .entry(l.rel_path.clone())
                    .or_insert_with(|| compute_sha1_hex_sync(&root_dir.join(&l.rel_path)).ok())
                    .clone()
            },
        );
        let mut pre_moved_box_ids: HashSet<String> = HashSet::new();
        let mut pre_moved_local_rels: HashSet<String> = HashSet::new();
        for mv in &pre_folder_moves {
            pre_moved_box_ids.insert(mv.folder_box_id.clone());
            pre_moved_local_rels.insert(mv.to_rel_path.clone());
            for (child_box_id, child_local_rel) in &mv.matched_descendants {
                pre_moved_box_ids.insert(child_box_id.clone());
                pre_moved_local_rels.insert(child_local_rel.clone());
            }
        }

        // 3. Verify ONLY the affected items against Box API (O(changed), zero untouched siblings).
        let mut remote_by_id: HashMap<String, RemoteSnapshotEntry> = HashMap::new();
        let mut parent_listing_cache: HashMap<String, Vec<BoxEntry>> = HashMap::new();

        if !pre_moved_box_ids.is_empty() {
            for b in &scoped_baseline {
                if pre_moved_box_ids.contains(&b.box_id) {
                    remote_by_id.insert(b.box_id.clone(), remote_snapshot_from_tracked(b));
                }
            }
        }

        // 3a. Topmost missing/type-changed folders (excluding pre-matched moved folders):
        //     verify folder & fetch strictly that deleted subtree.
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
            match await_cancellable_api(cancel, self.client.get_folder_info(&tracked.box_id)).await
            {
                Ok(entry) => {
                    let is_active = entry.item_status.as_deref().is_none_or(|s| s == "active");
                    if is_active {
                        let pfx_ignore = ignore_for_rel_prefix(&root_dir, rel, &base_ignore);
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
                                name: entry.name.clone(),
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
                        for sub in sub_entries {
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

        // 3b. Missing or modified tracked files NOT already covered by a fetched missing folder.
        // Group by parent folder: if >= 2 changed files share a tracked parent (or that parent
        // was already listed), verify them all in 1 `list_all_folder_items` call instead of N
        // `get_file_info` calls; for a single changed file in an unlisted parent (such as a huge
        // Box root "0"), issue a single `get_file_info` call so we never paginate untouched siblings.
        let remaining_files: Vec<&TrackedItem> = missing_or_modified_files
            .into_iter()
            .filter(|f| {
                !pre_moved_box_ids.contains(&f.box_id)
                    && !is_equal_or_under_any_prefix(&f.rel_path, &covered_folder_prefixes)
            })
            .collect();
        let total_files_to_check = remaining_files.len();
        let mut parent_counts: HashMap<String, usize> = HashMap::new();
        let mut resolved_parents: Vec<(&TrackedItem, Option<String>)> =
            Vec::with_capacity(remaining_files.len());
        for tracked in remaining_files {
            let parent_box_id = tracked.parent_box_id.clone().or_else(|| {
                let p_rel = parent_rel_of(&tracked.rel_path);
                if p_rel.is_empty() {
                    Some(root.box_folder_id.clone())
                } else {
                    baseline_by_rel.get(p_rel).map(|b| b.box_id.clone())
                }
            });
            if let Some(ref pid) = parent_box_id {
                *parent_counts.entry(pid.clone()).or_insert(0) += 1;
            }
            resolved_parents.push((tracked, parent_box_id));
        }

        for (idx, (tracked, parent_box_id_opt)) in resolved_parents.into_iter().enumerate() {
            check_cancelled(cancel)?;
            if total_files_to_check > 1 && (idx == 0 || (idx + 1) % 5 == 0) {
                emit_progress(
                    progress,
                    format!(
                        "Verifying changed file ({}/{}): {}",
                        idx + 1,
                        total_files_to_check,
                        tracked.name
                    ),
                    Some(idx + 1),
                    Some(total_files_to_check),
                );
            }

            let mut resolved_via_parent = false;
            if let Some(ref pid) = parent_box_id_opt {
                let batch_this_parent = parent_listing_cache.contains_key(pid)
                    || parent_counts.get(pid).copied().unwrap_or(0) >= 2;
                if batch_this_parent {
                    if !parent_listing_cache.contains_key(pid) {
                        let entries = match await_cancellable_api(
                            cancel,
                            self.client.list_all_folder_items(pid),
                        )
                        .await
                        {
                            Ok(list) => list,
                            Err(ReconcileError::Api(BoxApiError::NotFound(_))) => Vec::new(),
                            Err(err) => return Err(err),
                        };
                        parent_listing_cache.insert(pid.clone(), entries);
                    }
                    if let Some(entry) = parent_listing_cache
                        .get(pid)
                        .and_then(|list| list.iter().find(|e| e.id == tracked.box_id))
                        .cloned()
                    {
                        resolved_via_parent = true;
                        let is_active = entry.item_status.as_deref().is_none_or(|s| s == "active");
                        if is_active {
                            if entry.name != tracked.name {
                                return self
                                    .reconcile_and_sync_root_with_hooks(
                                        root, true, cancel, progress,
                                    )
                                    .await;
                            }
                            remote_by_id.insert(
                                entry.id.clone(),
                                remote_snapshot_from_entry(
                                    &entry,
                                    &tracked.rel_path,
                                    entry.size.unwrap_or(0),
                                    entry.sha1.clone(),
                                ),
                            );
                        }
                    }
                }
            }

            if resolved_via_parent {
                continue;
            }

            match await_cancellable_api(cancel, self.client.get_file_info(&tracked.box_id)).await {
                Ok(entry) => {
                    let is_active = entry.item_status.as_deref().is_none_or(|s| s == "active");
                    if is_active {
                        let same_name = entry.name == tracked.name;
                        let same_parent = match (
                            entry.parent.as_ref().map(|p| p.id.as_str()),
                            tracked.parent_box_id.as_deref(),
                        ) {
                            (Some(ep), Some(tp)) => ep == tp,
                            _ => true,
                        };
                        if !same_name || !same_parent {
                            return self
                                .reconcile_and_sync_root_with_hooks(root, true, cancel, progress)
                                .await;
                        }
                        remote_by_id.insert(
                            entry.id.clone(),
                            remote_snapshot_from_entry(
                                &entry,
                                &tracked.rel_path,
                                entry.size.unwrap_or(0),
                                entry.sha1.clone(),
                            ),
                        );
                    }
                }
                Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {}
                Err(err) => return Err(err),
            }
        }

        // 3c. Topmost newly added local items (excluding pre-matched moved folder subtrees):
        //     check their tracked Box parent folder once (fetched concurrently in adaptive waves
        //     and indexed by lowercase name so large resumes stay O(N)).
        //     Skipped for `BackupUploadOnly` roots: one-way backups never download remote siblings,
        //     and both `create_remote_folders` and `UploadNewFile` already adopt or version-update
        //     any pre-existing Box item on HTTP 409 — avoiding 100,000+ redundant `GET /items`
        //     listings and multi-hour stalls when resuming million-file server backups.
        if root.sync_mode != SyncMode::BackupUploadOnly {
            added_local_rels.retain(|rel| !pre_moved_local_rels.contains(rel));
            added_local_rels.sort();
            let topmost_added_rels: Vec<String> =
                coalesce_rel_prefixes(&added_local_rels).unwrap_or_default();
            drop(added_local_rels);

            let mut added_with_tracked_parent: Vec<(String, String, String, String)> = Vec::new();
            let mut missing_parent_ids_set: HashSet<String> = HashSet::new();
            let mut missing_parent_ids: Vec<String> = Vec::new();
            for rel in topmost_added_rels {
                let (parent_rel, base_name) = match rel.rsplit_once('/') {
                    Some((p, n)) => (p, n),
                    None => ("", rel.as_str()),
                };
                let parent_box_id = if parent_rel.is_empty() {
                    root.box_folder_id.clone()
                } else if let Some(parent_tracked) = baseline_by_rel.get(parent_rel).copied() {
                    parent_tracked.box_id.clone()
                } else {
                    continue;
                };
                if !parent_listing_cache.contains_key(&parent_box_id)
                    && missing_parent_ids_set.insert(parent_box_id.clone())
                {
                    missing_parent_ids.push(parent_box_id.clone());
                }
                added_with_tracked_parent.push((
                    parent_rel.to_string(),
                    base_name.to_string(),
                    parent_box_id,
                    rel,
                ));
            }
            drop(missing_parent_ids_set);

            if !missing_parent_ids.is_empty() {
                let total_parents = missing_parent_ids.len();
                let mut fetched_parents = 0usize;
                let mut parent_iter = missing_parent_ids.into_iter();
                let mut in_flight = FuturesUnordered::new();

                loop {
                    let target_conc = self
                        .client
                        .effective_crawl_concurrency(DEFAULT_REMOTE_CRAWL_CONCURRENCY);
                    while in_flight.len() < target_conc {
                        if cancel.is_some_and(CancelSignal::is_cancelled) {
                            break;
                        }
                        let Some(pid) = parent_iter.next() else {
                            break;
                        };
                        let client = self.client.clone();
                        in_flight.push(async move {
                            let res = client.list_all_folder_items(&pid).await;
                            (pid, res)
                        });
                    }
                    if in_flight.is_empty() {
                        break;
                    }
                    let next_parent = if let Some(sig) = cancel {
                        tokio::select! {
                            biased;
                            _ = sig.cancelled() => return Err(ReconcileError::Cancelled),
                            item = in_flight.next() => item,
                        }
                    } else {
                        in_flight.next().await
                    };
                    let Some((pid, res)) = next_parent else {
                        break;
                    };
                    let entries = res?;
                    parent_listing_cache.insert(pid, entries);
                    fetched_parents += 1;
                    if total_parents > 1
                        && (total_parents <= 25
                            || fetched_parents == 1
                            || fetched_parents.is_multiple_of(25)
                            || fetched_parents == total_parents)
                    {
                        emit_progress(
                            progress,
                            format!(
                                "Checking Box parent folders in '{}' ({fetched_parents}/{total_parents})",
                                root.name
                            ),
                            Some(fetched_parents),
                            Some(total_parents),
                        );
                    }
                }
            }

            // Index active entries per cached parent folder by lowercase name for O(1) lookup.
            let mut parent_active_by_lower: HashMap<&str, HashMap<String, &BoxEntry>> =
                HashMap::with_capacity(parent_listing_cache.len());
            for (pid, entries) in &parent_listing_cache {
                let mut by_name = HashMap::with_capacity(entries.len());
                for e in entries {
                    if e.item_status.as_deref().is_none_or(|s| s == "active") {
                        by_name.entry(e.name.to_ascii_lowercase()).or_insert(e);
                    }
                }
                parent_active_by_lower.insert(pid.as_str(), by_name);
            }

            for (parent_rel, base_name, parent_box_id, rel) in &added_with_tracked_parent {
                check_cancelled(cancel)?;
                if let Some(matched) = parent_active_by_lower
                    .get(parent_box_id.as_str())
                    .and_then(|by_name| by_name.get(&base_name.to_ascii_lowercase()))
                    .copied()
                    .cloned()
                {
                    let pfx_ignore = ignore_for_rel_prefix(&root_dir, rel, &base_ignore);
                    let matched_rel = if parent_rel.is_empty() {
                        matched.name.clone()
                    } else {
                        format!("{parent_rel}/{}", matched.name)
                    };
                    if !pfx_ignore.should_ignore_remote(
                        &matched.id,
                        &matched.item_type,
                        &matched_rel,
                        &matched.name,
                    ) && !remote_by_id.contains_key(&matched.id)
                    {
                        match matched.item_type.as_str() {
                            "file" => {
                                remote_by_id.insert(
                                    matched.id.clone(),
                                    remote_snapshot_from_entry(
                                        &matched,
                                        &matched_rel,
                                        matched.size.unwrap_or(0),
                                        matched.sha1.clone(),
                                    ),
                                );
                            }
                            "folder" => {
                                let matched_id = matched.id.clone();
                                remote_by_id.insert(
                                    matched.id.clone(),
                                    RemoteSnapshotEntry {
                                        box_id: matched.id,
                                        parent_box_id: matched
                                            .parent
                                            .as_ref()
                                            .map(|p| p.id.clone())
                                            .or_else(|| Some(parent_box_id.clone())),
                                        rel_path: matched_rel.clone(),
                                        name: matched.name,
                                        item_type: ItemType::Folder,
                                        size: 0,
                                        sha1: None,
                                        etag: matched.etag,
                                        modified_at: matched.modified_at,
                                        content_modified_at: matched.content_modified_at,
                                    },
                                );
                                let sub_entries = fetch_remote_subtrees_concurrent(
                                    &self.client,
                                    vec![(matched_id, matched_rel)],
                                    &pfx_ignore,
                                    DEFAULT_REMOTE_CRAWL_CONCURRENCY,
                                    cancel,
                                    |_| {},
                                )
                                .await?;
                                for sub in sub_entries {
                                    remote_by_id.insert(sub.box_id.clone(), sub);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            drop(parent_active_by_lower);
            drop(added_with_tracked_parent);
        } else {
            drop(added_local_rels);
        }
        check_cancelled(cancel)?;
        drop(missing_folders);
        drop(baseline_by_rel);
        drop(all_baseline);
        drop(parent_listing_cache);
        drop(pre_folder_moves);
        drop(pre_moved_box_ids);
        drop(pre_moved_local_rels);

        let mut remote_entries: Vec<RemoteSnapshotEntry> = remote_by_id.into_values().collect();
        remote_entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

        // 4. Run 3-way reconcile on the exact changed set (preserving move matching & >50 breaker).
        let outcome = reconcile_three_way_with_inode_policy(
            root.id,
            &scoped_baseline,
            Some(&scoped_local),
            &remote_entries,
            &self.policy,
            trust_inodes,
            |rel_path| {
                shared_sha1_cache
                    .entry(rel_path.to_string())
                    .or_insert_with(|| compute_sha1_hex_sync(&root_dir.join(rel_path)).ok())
                    .clone()
            },
        );
        drop(scoped_baseline);
        drop(remote_entries);
        drop(shared_sha1_cache);

        match outcome {
            ReconcileOutcome::CircuitBreakerTripped {
                sync_root_id: _,
                detected_file_deletes,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            } => Ok(self.record_circuit_breaker(
                root,
                detected_file_deletes,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            )),
            ReconcileOutcome::Planned { actions } => {
                let rejected = self.store.list_rejected_uploads_for_root(root.id)?;
                let filtered_actions = self.filter_unchanged_rejected_actions(
                    root.id,
                    &scoped_local,
                    &rejected,
                    actions,
                )?;
                drop(scoped_local);
                drop(rejected);
                trim_allocator_heap();
                let report = self
                    .execute_plan_with_hooks(
                        root,
                        &root_dir,
                        trust_inodes,
                        case_collisions_skipped,
                        filtered_actions,
                        cancel,
                        progress,
                    )
                    .await?;
                trim_allocator_heap();
                let _ = self.store.delete_meta(&backup_checkpoint_meta_key(root.id));
                self.store
                    .update_sync_root_last_full_scan(root.id, Utc::now())?;
                Ok(report)
            }
        }
    }

    /// Runs an initial (or checkpoint-resumed) `BackupUploadOnly` pass one top-level subtree at a
    /// time, persisting completed units in `meta` (`backup_scan_checkpoint:<root_id>`) and
    /// trimming heap arenas between subtrees so multi-terabyte backups stay bounded in memory and
    /// skip finished top-level folders immediately after restarts.
    #[allow(clippy::too_many_arguments)]
    async fn reconcile_backup_upload_only_chunked_with_hooks(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        trust_inodes: bool,
        pre_untracked_actions: usize,
        base_ignore: &IgnoreFilter,
        existing_ckpt: Option<BackupScanCheckpoint>,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        check_cancelled(cancel)?;
        let ckpt_key = backup_checkpoint_meta_key(root.id);
        let mut checkpoint = existing_ckpt.unwrap_or_else(|| BackupScanCheckpoint {
            completed_units: Vec::new(),
            started_at: format_utc(Utc::now()),
        });
        let mut completed_set: HashSet<String> =
            checkpoint.completed_units.iter().cloned().collect();

        let direct_baseline =
            self.store
                .list_direct_tracked_children(root.id, &root.box_folder_id, "")?;
        let direct_tracked_rels: HashSet<String> =
            direct_baseline.iter().map(|b| b.rel_path.clone()).collect();

        let direct_scan = scan_local_direct_children_checked(
            root_dir,
            "",
            base_ignore,
            Some(&direct_tracked_rels),
            trust_inodes,
        )?;
        let root_existing_rejected: Vec<RejectedUpload> = self
            .store
            .list_rejected_uploads_for_root(root.id)?
            .into_iter()
            .filter(|r| parent_rel_of(&r.rel_path).is_empty())
            .collect();
        let root_case_collisions = self.sync_case_collisions(
            root.id,
            &root_existing_rejected,
            &direct_scan.case_collisions,
        )?;
        drop(root_existing_rejected);

        let mut root_files: Vec<LocalSnapshotEntry> = Vec::new();
        let mut top_dirs: Vec<String> = Vec::new();
        for entry in direct_scan.entries {
            match entry.item_type {
                ItemType::File => root_files.push(entry),
                ItemType::Folder => top_dirs.push(entry.rel_path),
            }
        }
        let mut top_dir_set: HashSet<String> = top_dirs.iter().cloned().collect();
        let mut root_file_baseline: Vec<TrackedItem> = Vec::new();
        for base in direct_baseline {
            match base.item_type {
                ItemType::File => root_file_baseline.push(base),
                ItemType::Folder => {
                    if !top_dir_set.contains(&base.rel_path)
                        && !base_ignore.is_box_id_excluded(&base.box_id)
                        && !base_ignore.should_ignore_local(&base.rel_path, true)
                    {
                        top_dir_set.insert(base.rel_path.clone());
                        top_dirs.push(base.rel_path);
                    }
                }
            }
        }
        top_dirs.sort();
        drop(top_dir_set);
        drop(direct_tracked_rels);

        let total_units = 1 + top_dirs.len();
        tracing::info!(
            root = %root.name,
            total_top_folders = top_dirs.len(),
            already_completed = completed_set.len(),
            "running incremental subtree-checkpointed backup pass"
        );

        let mut actions_executed = pre_untracked_actions;
        let mut uploads = 0usize;
        let mut downloads = 0usize;
        let mut remote_moves = 0usize;
        let mut local_moves = 0usize;
        let mut remote_deletes = 0usize;
        let mut local_deletes = 0usize;
        let mut small_conflicts_resolved = 0usize;
        let mut large_conflicts_flagged = 0usize;
        let mut read_only_preserved = 0usize;
        let mut read_only_restored = 0usize;
        let mut uploads_rejected = 0usize;
        let mut case_collisions_skipped = root_case_collisions;

        // 1. Root-level regular files unit.
        if !completed_set.contains(BACKUP_CHECKPOINT_ROOT_FILES_UNIT) {
            check_cancelled(cancel)?;
            if !root_files.is_empty() || !root_file_baseline.is_empty() {
                emit_progress(
                    progress,
                    format!("Checking local changes in '{}' (root files)", root.name),
                    None,
                    None,
                );
                let rep = self
                    .reconcile_backup_unit_slice(
                        root,
                        root_dir,
                        trust_inodes,
                        base_ignore,
                        root_file_baseline,
                        root_files,
                        None,
                        0,
                        cancel,
                        progress,
                    )
                    .await?;
                match rep {
                    SyncRunReport::CircuitBreakerTripped { .. } => return Ok(rep),
                    SyncRunReport::Completed {
                        actions_executed: a,
                        uploads: u,
                        downloads: d,
                        remote_moves: rm,
                        local_moves: lm,
                        remote_deletes: rd,
                        local_deletes: ld,
                        small_conflicts_resolved: scr,
                        large_conflicts_flagged: lcf,
                        read_only_preserved: rop,
                        read_only_restored: ror,
                        uploads_rejected: ur,
                        case_collisions_skipped: ccs,
                    } => {
                        actions_executed += a;
                        uploads += u;
                        downloads += d;
                        remote_moves += rm;
                        local_moves += lm;
                        remote_deletes += rd;
                        local_deletes += ld;
                        small_conflicts_resolved += scr;
                        large_conflicts_flagged += lcf;
                        read_only_preserved += rop;
                        read_only_restored += ror;
                        uploads_rejected += ur;
                        case_collisions_skipped += ccs;
                    }
                }
            }
            completed_set.insert(BACKUP_CHECKPOINT_ROOT_FILES_UNIT.to_string());
            checkpoint
                .completed_units
                .push(BACKUP_CHECKPOINT_ROOT_FILES_UNIT.to_string());
            if let Ok(json) = serde_json::to_string(&checkpoint) {
                self.store.set_meta(&ckpt_key, &json)?;
            }
            trim_allocator_heap();
        } else {
            drop(root_file_baseline);
            drop(root_files);
        }

        // 2. Top-level folder subtrees, one by one with persistent checkpointing.
        let total_top_dirs = top_dirs.len();
        for (idx, top_dir) in top_dirs.iter().enumerate() {
            check_cancelled(cancel)?;
            if completed_set.contains(top_dir) {
                continue;
            }

            emit_progress(
                progress,
                format!(
                    "Checking local changes in '{}' ({}/{}: {})",
                    root.name,
                    idx + 1,
                    total_top_dirs,
                    top_dir
                ),
                Some(idx),
                Some(total_top_dirs),
            );

            let unit_baseline = self.store.list_tracked_items_by_prefix(root.id, top_dir)?;
            let unit_tracked_rels: HashSet<String> =
                unit_baseline.iter().map(|b| b.rel_path.clone()).collect();

            let scan_root_dir = root_dir.to_path_buf();
            let scan_top_dir = top_dir.clone();
            let scan_ignore = base_ignore.clone();
            let scan_cancel = cancel.cloned();
            let scan_progress = progress.cloned();
            let scan_root_name = root.name.clone();
            let scan_out = tokio::task::spawn_blocking(move || {
                scan_local_subtree_checked_with_progress(
                    &scan_root_dir,
                    &scan_top_dir,
                    &scan_ignore,
                    Some(&unit_tracked_rels),
                    trust_inodes,
                    scan_cancel.as_ref(),
                    |p| {
                        if p.dirs_scanned > 0 && p.dirs_scanned % 250 == 0 {
                            emit_progress(
                                scan_progress.as_ref(),
                                format!(
                                    "Checking local changes in '{}/{}' ({} folders)",
                                    scan_root_name, scan_top_dir, p.dirs_scanned
                                ),
                                Some(p.dirs_scanned),
                                None,
                            );
                        }
                    },
                )
            })
            .await
            .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))??;
            check_cancelled(cancel)?;

            let unit_existing_rejected = self
                .store
                .list_rejected_uploads_by_prefix(root.id, top_dir)?;
            let unit_case_collisions = self.sync_case_collisions(
                root.id,
                &unit_existing_rejected,
                &scan_out.case_collisions,
            )?;
            drop(unit_existing_rejected);

            let rep = self
                .reconcile_backup_unit_slice(
                    root,
                    root_dir,
                    trust_inodes,
                    base_ignore,
                    unit_baseline,
                    scan_out.entries,
                    Some(top_dir.as_str()),
                    unit_case_collisions,
                    cancel,
                    progress,
                )
                .await?;
            match rep {
                SyncRunReport::CircuitBreakerTripped { .. } => return Ok(rep),
                SyncRunReport::Completed {
                    actions_executed: a,
                    uploads: u,
                    downloads: d,
                    remote_moves: rm,
                    local_moves: lm,
                    remote_deletes: rd,
                    local_deletes: ld,
                    small_conflicts_resolved: scr,
                    large_conflicts_flagged: lcf,
                    read_only_preserved: rop,
                    read_only_restored: ror,
                    uploads_rejected: ur,
                    case_collisions_skipped: ccs,
                } => {
                    actions_executed += a;
                    uploads += u;
                    downloads += d;
                    remote_moves += rm;
                    local_moves += lm;
                    remote_deletes += rd;
                    local_deletes += ld;
                    small_conflicts_resolved += scr;
                    large_conflicts_flagged += lcf;
                    read_only_preserved += rop;
                    read_only_restored += ror;
                    uploads_rejected += ur;
                    case_collisions_skipped += ccs;
                }
            }

            completed_set.insert(top_dir.clone());
            checkpoint.completed_units.push(top_dir.clone());
            if let Ok(json) = serde_json::to_string(&checkpoint) {
                self.store.set_meta(&ckpt_key, &json)?;
            }
            tracing::info!(
                root = %root.name,
                unit = %top_dir,
                completed_units = checkpoint.completed_units.len(),
                total_units,
                "checkpointed completed backup subtree"
            );
            trim_allocator_heap();
        }

        let _ = self.store.delete_meta(&ckpt_key)?;
        self.store
            .update_sync_root_last_full_scan(root.id, Utc::now())?;
        tracing::info!(
            root = %root.name,
            total_units,
            "completed all backup subtrees and cleared scan checkpoint"
        );
        trim_allocator_heap();

        Ok(SyncRunReport::Completed {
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
        })
    }

    /// Reconciles and executes a single top-level unit slice (root files or one top-level folder)
    /// for a `BackupUploadOnly` root without loading sibling subtrees into memory.
    #[allow(clippy::too_many_arguments)]
    async fn reconcile_backup_unit_slice(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        trust_inodes: bool,
        base_ignore: &IgnoreFilter,
        unit_baseline: Vec<TrackedItem>,
        unit_local: Vec<LocalSnapshotEntry>,
        unit_rejected_prefix: Option<&str>,
        case_collisions_skipped: usize,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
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
            let parent_rel = base.rel_path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
            let eff_ignore = if parent_rel.is_empty() {
                base_ignore
            } else {
                sub_ignore_cache
                    .entry(parent_rel.to_string())
                    .or_insert_with(|| ignore_for_rel_prefix(root_dir, &base.rel_path, base_ignore))
            };
            if eff_ignore.is_box_id_excluded(&base.box_id)
                || eff_ignore
                    .should_ignore_local(&base.rel_path, base.item_type == ItemType::Folder)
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
                match base.item_type {
                    ItemType::Folder => missing_folders.push(base),
                    ItemType::File => missing_or_modified_files.push(base),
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

        let mut shared_sha1_cache: HashMap<String, Option<String>> = HashMap::new();
        let mut scoped_baseline: Vec<TrackedItem> = scoped_baseline_by_id.into_values().collect();
        scoped_baseline.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        let mut scoped_local: Vec<LocalSnapshotEntry> = scoped_local_by_rel.into_values().collect();
        scoped_local.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

        let empty_set: HashSet<String> = HashSet::new();
        let pre_folder_moves = detect_local_folder_subtree_moves(
            &scoped_baseline,
            &scoped_local,
            &empty_set,
            &empty_set,
            |b| !base_ignore.should_ignore_local(&b.rel_path, b.item_type == ItemType::Folder),
            |_| true,
            trust_inodes,
            &mut |l: &LocalSnapshotEntry| {
                if let Some(ref s) = l.sha1 {
                    return Some(s.clone());
                }
                shared_sha1_cache
                    .entry(l.rel_path.clone())
                    .or_insert_with(|| compute_sha1_hex_sync(&root_dir.join(&l.rel_path)).ok())
                    .clone()
            },
        );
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
            match await_cancellable_api(cancel, self.client.get_folder_info(&tracked.box_id)).await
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
                                name: entry.name.clone(),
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
                        for sub in sub_entries {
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
        let total_files_to_check = remaining_files.len();
        let mut parent_counts: HashMap<String, usize> = HashMap::new();
        let mut resolved_parents: Vec<(&TrackedItem, Option<String>)> =
            Vec::with_capacity(remaining_files.len());
        for tracked in remaining_files {
            let parent_box_id = tracked.parent_box_id.clone().or_else(|| {
                let p_rel = parent_rel_of(&tracked.rel_path);
                if p_rel.is_empty() {
                    Some(root.box_folder_id.clone())
                } else {
                    baseline_by_rel.get(p_rel).map(|b| b.box_id.clone())
                }
            });
            if let Some(ref pid) = parent_box_id {
                *parent_counts.entry(pid.clone()).or_insert(0) += 1;
            }
            resolved_parents.push((tracked, parent_box_id));
        }

        for (idx, (tracked, parent_box_id_opt)) in resolved_parents.into_iter().enumerate() {
            check_cancelled(cancel)?;
            if total_files_to_check > 1 && (idx == 0 || (idx + 1) % 5 == 0) {
                emit_progress(
                    progress,
                    format!(
                        "Verifying changed file ({}/{}): {}",
                        idx + 1,
                        total_files_to_check,
                        tracked.name
                    ),
                    Some(idx + 1),
                    Some(total_files_to_check),
                );
            }

            let mut resolved_via_parent = false;
            if let Some(ref pid) = parent_box_id_opt {
                let batch_this_parent = parent_listing_cache.contains_key(pid)
                    || parent_counts.get(pid).copied().unwrap_or(0) >= 2;
                if batch_this_parent {
                    if !parent_listing_cache.contains_key(pid) {
                        let entries = match await_cancellable_api(
                            cancel,
                            self.client.list_all_folder_items(pid),
                        )
                        .await
                        {
                            Ok(list) => list,
                            Err(ReconcileError::Api(BoxApiError::NotFound(_))) => Vec::new(),
                            Err(err) => return Err(err),
                        };
                        parent_listing_cache.insert(pid.clone(), entries);
                    }
                    if let Some(entry) = parent_listing_cache
                        .get(pid)
                        .and_then(|list| list.iter().find(|e| e.id == tracked.box_id))
                        .cloned()
                    {
                        resolved_via_parent = true;
                        let is_active = entry.item_status.as_deref().is_none_or(|s| s == "active");
                        if is_active && entry.name == tracked.name {
                            remote_by_id.insert(
                                entry.id.clone(),
                                remote_snapshot_from_entry(
                                    &entry,
                                    &tracked.rel_path,
                                    entry.size.unwrap_or(0),
                                    entry.sha1.clone(),
                                ),
                            );
                        }
                    }
                }
            }

            if resolved_via_parent {
                continue;
            }

            match await_cancellable_api(cancel, self.client.get_file_info(&tracked.box_id)).await {
                Ok(entry) => {
                    let is_active = entry.item_status.as_deref().is_none_or(|s| s == "active");
                    if is_active {
                        let same_name = entry.name == tracked.name;
                        let same_parent = match (
                            entry.parent.as_ref().map(|p| p.id.as_str()),
                            tracked.parent_box_id.as_deref(),
                        ) {
                            (Some(ep), Some(tp)) => ep == tp,
                            _ => true,
                        };
                        if same_name && same_parent {
                            remote_by_id.insert(
                                entry.id.clone(),
                                remote_snapshot_from_entry(
                                    &entry,
                                    &tracked.rel_path,
                                    entry.size.unwrap_or(0),
                                    entry.sha1.clone(),
                                ),
                            );
                        }
                    }
                }
                Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {}
                Err(err) => return Err(err),
            }
        }

        check_cancelled(cancel)?;
        drop(missing_folders);
        drop(baseline_by_rel);
        drop(unit_baseline);
        drop(parent_listing_cache);
        drop(pre_folder_moves);
        drop(pre_moved_box_ids);

        let mut remote_entries: Vec<RemoteSnapshotEntry> = remote_by_id.into_values().collect();
        remote_entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

        let outcome = reconcile_three_way_with_inode_policy(
            root.id,
            &scoped_baseline,
            Some(&scoped_local),
            &remote_entries,
            &self.policy,
            trust_inodes,
            |rel_path| {
                shared_sha1_cache
                    .entry(rel_path.to_string())
                    .or_insert_with(|| compute_sha1_hex_sync(&root_dir.join(rel_path)).ok())
                    .clone()
            },
        );
        drop(scoped_baseline);
        drop(remote_entries);
        drop(shared_sha1_cache);

        match outcome {
            ReconcileOutcome::CircuitBreakerTripped {
                sync_root_id: _,
                detected_file_deletes,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            } => Ok(self.record_circuit_breaker(
                root,
                detected_file_deletes,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            )),
            ReconcileOutcome::Planned { actions } => {
                let rejected = match unit_rejected_prefix {
                    Some(prefix) => self
                        .store
                        .list_rejected_uploads_by_prefix(root.id, prefix)?,
                    None => self
                        .store
                        .list_rejected_uploads_for_root(root.id)?
                        .into_iter()
                        .filter(|r| parent_rel_of(&r.rel_path).is_empty())
                        .collect(),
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
                trim_allocator_heap();
                let report = self
                    .execute_plan_with_hooks(
                        root,
                        root_dir,
                        trust_inodes,
                        case_collisions_skipped,
                        filtered_actions,
                        cancel,
                        progress,
                    )
                    .await?;
                trim_allocator_heap();
                Ok(report)
            }
        }
    }

    /// Handles a strictly tightened `.boxignore` edit (or rule addition) with `0` Box folder-listing
    /// API calls (`GET /folders/*/items`) and `0` local/remote file deletions:
    ///   1. Non-destructively untracks newly ignored rows from SQLite (`PRAGMA incremental_vacuum`).
    ///   2. Syncs ONLY the modified or newly created `.boxignore` file(s) themselves (`GET /files/{id}`
    ///      + `POST /files/{id}/content` if already tracked, or `POST /files/content` if newly created).
    pub async fn sync_boxignore_tightened_only(
        &self,
        root: &SyncRoot,
        boxignore_dirs: &[String],
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<(UntrackIgnoredReport, SyncRunReport), ReconcileError> {
        if root.sync_mode == SyncMode::OnlineOnly {
            return Ok((
                UntrackIgnoredReport {
                    sync_root_id: root.id,
                    ..Default::default()
                },
                SyncRunReport::empty_completed(),
            ));
        }
        check_cancelled(cancel)?;

        let root_dir = effective_sync_root_path(root).to_path_buf();
        self.verify_sync_root_marker(root, &root_dir)?;
        let trust_inodes = self.root_supports_posix_inodes(&root_dir);

        emit_progress(
            progress,
            format!("Applying updated ignore rules in '{}'", root.name),
            None,
            None,
        );

        let store_for_untrack = std::sync::Arc::clone(&self.store);
        let root_id = root.id;
        let untrack_root_dir = root_dir.clone();
        let extra_dirs: Vec<String> = boxignore_dirs.to_vec();
        let untrack_report = tokio::task::spawn_blocking(move || {
            store_for_untrack.untrack_ignored_items_for_root(
                root_id,
                &untrack_root_dir,
                &extra_dirs,
            )
        })
        .await
        .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))??;
        check_cancelled(cancel)?;

        let base_ignore = self.store.load_root_ignore_filter(root.id, &root_dir)?;
        let mut scoped_baseline: Vec<TrackedItem> = Vec::new();
        let mut scoped_local: Vec<LocalSnapshotEntry> = Vec::new();
        let mut remote_entries: Vec<RemoteSnapshotEntry> = Vec::new();
        let mut direct_new_uploads: Vec<SyncAction> = Vec::new();

        let mut unique_dirs: Vec<String> = boxignore_dirs
            .iter()
            .map(|d| normalize_rel_path(d))
            .collect();
        unique_dirs.sort();
        unique_dirs.dedup();

        for dir_rel in &unique_dirs {
            check_cancelled(cancel)?;
            let bi_rel = if dir_rel.is_empty() {
                BOXIGNORE_FILENAME.to_string()
            } else {
                format!("{dir_rel}/{BOXIGNORE_FILENAME}")
            };

            let dir_ignore = ignore_for_rel_prefix(&root_dir, dir_rel, &base_ignore);
            if dir_ignore.should_ignore_local(&bi_rel, false) {
                continue;
            }

            let full_bi_path = root_dir.join(&bi_rel);
            let local_snap_opt = if let Ok(meta) = fs::symlink_metadata(&full_bi_path) {
                if meta.is_file() && !meta.file_type().is_symlink() {
                    snapshot_single_local_with_inodes(&full_bi_path, &bi_rel, trust_inodes).ok()
                } else {
                    None
                }
            } else {
                None
            };

            match (
                self.store.get_tracked_item_by_rel_path(root.id, &bi_rel)?,
                local_snap_opt,
            ) {
                (Some(tracked), Some(loc)) => {
                    let unchanged = tracked.item_type == ItemType::File
                        && matches!(
                            tracked.sync_state,
                            SyncState::Synced | SyncState::ConflictPendingUser
                        )
                        && tracked.size == loc.size as i64
                        && tracked.local_mtime_ns == Some(loc.mtime_ns);
                    if unchanged {
                        continue;
                    }
                    scoped_baseline.push(tracked.clone());
                    scoped_local.push(loc);
                    match await_cancellable_api(cancel, self.client.get_file_info(&tracked.box_id))
                        .await
                    {
                        Ok(entry) => {
                            if entry.item_status.as_deref().is_none_or(|s| s == "active") {
                                remote_entries.push(remote_snapshot_from_entry(
                                    &entry,
                                    &bi_rel,
                                    entry.size.unwrap_or(0),
                                    entry.sha1.clone(),
                                ));
                            }
                        }
                        Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {}
                        Err(err) => return Err(err),
                    }
                }
                (None, Some(loc)) => {
                    // Brand-new `.boxignore` file: upload directly via `POST /files/content`
                    // (`execute_plan_with_hooks` already handles `409 Conflict` if `.boxignore`
                    // already existed remotely, issuing `0` `GET /folders/*/items` calls).
                    direct_new_uploads.push(SyncAction::UploadNewFile {
                        rel_path: bi_rel,
                        name: BOXIGNORE_FILENAME.to_string(),
                        local: loc,
                    });
                }
                (Some(tracked), None) => {
                    scoped_baseline.push(tracked.clone());
                    match await_cancellable_api(cancel, self.client.get_file_info(&tracked.box_id))
                        .await
                    {
                        Ok(entry) => {
                            if entry.item_status.as_deref().is_none_or(|s| s == "active") {
                                remote_entries.push(remote_snapshot_from_entry(
                                    &entry,
                                    &bi_rel,
                                    entry.size.unwrap_or(0),
                                    entry.sha1.clone(),
                                ));
                            }
                        }
                        Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {}
                        Err(err) => return Err(err),
                    }
                }
                (None, None) => {}
            }
        }

        if scoped_baseline.is_empty() && direct_new_uploads.is_empty() {
            return Ok((untrack_report, SyncRunReport::empty_completed()));
        }

        let mut planned_actions = direct_new_uploads;
        let mut all_local_for_filter = scoped_local.clone();
        for a in &planned_actions {
            if let SyncAction::UploadNewFile { local, .. } = a {
                all_local_for_filter.push(local.clone());
            }
        }

        if !scoped_baseline.is_empty() {
            let mut sha1_cache: HashMap<String, Option<String>> = HashMap::new();
            let outcome = reconcile_three_way_with_inode_policy(
                root.id,
                &scoped_baseline,
                Some(&scoped_local),
                &remote_entries,
                &self.policy,
                trust_inodes,
                |rel_path| {
                    sha1_cache
                        .entry(rel_path.to_string())
                        .or_insert_with(|| compute_sha1_hex_sync(&root_dir.join(rel_path)).ok())
                        .clone()
                },
            );
            if let ReconcileOutcome::Planned { actions } = outcome {
                planned_actions.extend(actions);
            }
        }

        let rejected = self.store.list_rejected_uploads_for_root(root.id)?;
        let filtered_actions = self.filter_unchanged_rejected_actions(
            root.id,
            &all_local_for_filter,
            &rejected,
            planned_actions,
        )?;
        let sync_report = self
            .execute_plan_with_hooks(
                root,
                &root_dir,
                trust_inodes,
                0,
                filtered_actions,
                cancel,
                progress,
            )
            .await?;
        Ok((untrack_report, sync_report))
    }

    /// Incrementally reconciles ONLY the specified dirty local relative prefixes inside `root`
    /// without listing or scanning untouched sibling subfolders.
    ///
    /// Enforces a cross-folder move safety guard:
    /// - If a new local item's `(dev, ino)` (or byte size on non-POSIX-inode mounts) matches a
    ///   tracked item outside `dirty_prefixes` whose old path vanished, falls back to full-root
    ///   reconciliation so moves never duplicate-upload.
    /// - Before emitting any `DeleteRemote` for an item missing from a scoped subtree, verifies
    ///   the path does not exist on disk and checks whether its `(dev, ino)` moved anywhere else
    ///   inside `root` (falling back to full-root reconciliation so `mv A/big.bin B/big.bin`
    ///   never triggers a false remote delete).
    pub async fn reconcile_local_subtrees(
        &self,
        root: &SyncRoot,
        dirty_prefixes: &[String],
    ) -> Result<SyncRunReport, ReconcileError> {
        self.reconcile_local_subtrees_with_hooks(root, dirty_prefixes, None, None)
            .await
    }

    /// Scoped local subtree reconciliation with cooperative cancellation and live progress.
    pub async fn reconcile_local_subtrees_with_hooks(
        &self,
        root: &SyncRoot,
        dirty_prefixes: &[String],
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        self.reconcile_local_scoped_with_hooks(root, dirty_prefixes, false, cancel, progress)
            .await
    }

    /// Scoped local reconciliation supporting an optional non-recursive top-level `<sync_root>/`
    /// diff (`shallow_root_scan`) alongside `dirty_prefixes`, so moving files out of `<sync_root>/`
    /// into `<sync_root>/Subfolder` or renaming top-level folders never walks untouched sibling
    /// directory trees.
    pub async fn reconcile_local_scoped_with_hooks(
        &self,
        root: &SyncRoot,
        dirty_prefixes: &[String],
        shallow_root_scan: bool,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        self.reconcile_local_scoped_with_shallow_dirs(
            root,
            dirty_prefixes,
            &[],
            shallow_root_scan,
            cancel,
            progress,
        )
        .await
    }

    /// Scoped local reconciliation supporting non-recursive single-directory checks (`shallow_dirs`
    /// and `shallow_root_scan`) alongside subtree `dirty_prefixes`, offloading all disk walks onto
    /// `spawn_blocking` and pruning unchanged child folder subtrees before querying Box API.
    pub async fn reconcile_local_scoped_with_shallow_dirs(
        &self,
        root: &SyncRoot,
        dirty_prefixes: &[String],
        shallow_dirs: &[String],
        shallow_root_scan: bool,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        if root.sync_mode == SyncMode::OnlineOnly {
            return Ok(SyncRunReport::empty_completed());
        }
        check_cancelled(cancel)?;
        if dirty_prefixes
            .iter()
            .any(|raw| normalize_rel_path(raw).is_empty())
        {
            return self
                .reconcile_local_full_disk_diff_with_hooks(root, cancel, progress)
                .await;
        }

        let mut do_shallow_root = shallow_root_scan;
        let mut norm_shallow_dirs: Vec<String> = Vec::new();
        for raw_dir in shallow_dirs {
            let norm = normalize_rel_path(raw_dir);
            if norm.is_empty() {
                do_shallow_root = true;
            } else {
                norm_shallow_dirs.push(norm);
            }
        }
        norm_shallow_dirs.sort();
        norm_shallow_dirs.dedup();

        if !do_shallow_root && norm_shallow_dirs.is_empty() && dirty_prefixes.is_empty() {
            return self
                .reconcile_local_full_disk_diff_with_hooks(root, cancel, progress)
                .await;
        }

        let root_dir = effective_sync_root_path(root).to_path_buf();
        self.verify_sync_root_marker(root, &root_dir)?;
        let trust_inodes = self.root_supports_posix_inodes(&root_dir);

        let base_ignore = self.store.load_root_ignore_filter(root.id, &root_dir)?;

        emit_progress(
            progress,
            format!("Checking local changes in '{}'", root.name),
            None,
            None,
        );

        let mut scoped_collisions: HashMap<String, CaseCollisionWarning> = HashMap::new();
        let mut scoped_rejected_map: HashMap<String, RejectedUpload> = HashMap::new();
        let mut combined_prefixes: Vec<String> = dirty_prefixes.to_vec();

        // Collect shallow directory targets (`""` for root, plus any non-empty `shallow_dirs` whose
        // folder row is already tracked in SQLite; untracked folders fall back to subtree scan).
        let mut shallow_targets: Vec<(String, Vec<TrackedItem>)> = Vec::new();
        if do_shallow_root {
            let direct_root_baseline =
                self.store
                    .list_direct_tracked_children(root.id, &root.box_folder_id, "")?;
            for rej in self.store.list_rejected_uploads_for_root(root.id)? {
                if parent_rel_of(&rej.rel_path).is_empty() {
                    scoped_rejected_map.insert(rej.rel_path.clone(), rej);
                }
            }
            shallow_targets.push((String::new(), direct_root_baseline));
        }
        for sdir in norm_shallow_dirs {
            match self.store.get_tracked_item_by_rel_path(root.id, &sdir)? {
                Some(tracked_dir) if tracked_dir.item_type == ItemType::Folder => {
                    let direct_base = self.store.list_direct_tracked_children(
                        root.id,
                        &tracked_dir.box_id,
                        &sdir,
                    )?;
                    for rej in self.store.list_rejected_uploads_by_prefix(root.id, &sdir)? {
                        if parent_rel_of(&rej.rel_path) == sdir {
                            scoped_rejected_map.insert(rej.rel_path.clone(), rej);
                        }
                    }
                    shallow_targets.push((sdir, direct_base));
                }
                _ => {
                    combined_prefixes.push(sdir);
                }
            }
        }

        if !shallow_targets.is_empty() {
            let shallow_root_dir = root_dir.clone();
            let shallow_base_ignore = base_ignore.clone();
            let (shallow_discovered_prefixes, shallow_cols) = tokio::task::spawn_blocking(
                move || -> Result<(Vec<String>, Vec<CaseCollisionWarning>), ReconcileError> {
                    let mut out_prefixes = Vec::new();
                    let mut out_cols = Vec::new();
                    for (dir_rel, direct_baseline) in shallow_targets {
                        if !dir_rel.is_empty()
                            && fs::symlink_metadata(shallow_root_dir.join(&dir_rel)).is_err()
                        {
                            out_prefixes.push(dir_rel);
                            continue;
                        }
                        let mut dir_ignore = ignore_for_rel_prefix(
                            &shallow_root_dir,
                            &dir_rel,
                            &shallow_base_ignore,
                        );
                        if !dir_rel.is_empty() {
                            if let Ok(content) = fs::read_to_string(
                                shallow_root_dir.join(&dir_rel).join(BOXIGNORE_FILENAME),
                            ) {
                                dir_ignore.add_boxignore_file(&dir_rel, &content);
                            }
                        }
                        let direct_tracked_rels: HashSet<String> =
                            direct_baseline.iter().map(|b| b.rel_path.clone()).collect();
                        let direct_scan = scan_local_direct_children_checked(
                            &shallow_root_dir,
                            &dir_rel,
                            &dir_ignore,
                            Some(&direct_tracked_rels),
                            trust_inodes,
                        )?;
                        out_cols.extend(direct_scan.case_collisions);

                        let direct_local_by_rel: HashMap<&str, &LocalSnapshotEntry> = direct_scan
                            .entries
                            .iter()
                            .map(|l| (l.rel_path.as_str(), l))
                            .collect();
                        let direct_base_by_rel: HashMap<&str, &TrackedItem> = direct_baseline
                            .iter()
                            .map(|b| (b.rel_path.as_str(), b))
                            .collect();

                        for base in &direct_baseline {
                            if dir_ignore.should_ignore_local(
                                &base.rel_path,
                                base.item_type == ItemType::Folder,
                            ) {
                                out_prefixes.push(base.rel_path.clone());
                                continue;
                            }
                            match direct_local_by_rel.get(base.rel_path.as_str()) {
                                None => {
                                    out_prefixes.push(base.rel_path.clone());
                                }
                                Some(loc) => {
                                    let unchanged_item = base.item_type == loc.item_type
                                        && matches!(
                                            base.sync_state,
                                            SyncState::Synced | SyncState::ConflictPendingUser
                                        )
                                        && (base.item_type == ItemType::Folder
                                            || (base.size == loc.size as i64
                                                && base.local_mtime_ns == Some(loc.mtime_ns)));
                                    if !unchanged_item {
                                        out_prefixes.push(base.rel_path.clone());
                                    }
                                }
                            }
                        }
                        for loc in &direct_scan.entries {
                            if !direct_base_by_rel.contains_key(loc.rel_path.as_str()) {
                                out_prefixes.push(loc.rel_path.clone());
                            }
                        }
                    }
                    Ok((out_prefixes, out_cols))
                },
            )
            .await
            .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))??;
            check_cancelled(cancel)?;
            combined_prefixes.extend(shallow_discovered_prefixes);
            for col in shallow_cols {
                scoped_collisions.insert(col.skipped_rel_path.clone(), col);
            }
        }

        let Some(prefixes) = coalesce_rel_prefixes(&combined_prefixes) else {
            let scoped_existing_rejected: Vec<RejectedUpload> =
                scoped_rejected_map.into_values().collect();
            let scoped_collision_vec: Vec<CaseCollisionWarning> =
                scoped_collisions.into_values().collect();
            let case_collisions_skipped = self.sync_case_collisions(
                root.id,
                &scoped_existing_rejected,
                &scoped_collision_vec,
            )?;
            let mut empty = SyncRunReport::empty_completed();
            if let SyncRunReport::Completed {
                case_collisions_skipped: ref mut skipped_out,
                ..
            } = empty
            {
                *skipped_out = case_collisions_skipped;
            }
            return Ok(empty);
        };

        // 1. Query SQLite baseline ONLY for dirty prefixes (plus direct parent siblings for file prefixes
        //    so tracked-file preference in case-collision checks always knows existing tracked siblings).
        let mut baseline_by_id: HashMap<String, TrackedItem> = HashMap::new();
        let mut known_tracked_rels: HashSet<String> = HashSet::new();
        for pfx in &prefixes {
            for item in self.store.list_tracked_items_by_prefix(root.id, pfx)? {
                known_tracked_rels.insert(item.rel_path.clone());
                baseline_by_id.insert(item.box_id.clone(), item);
            }
            let parent_rel = parent_rel_of(pfx);
            let parent_box_id = if parent_rel.is_empty() {
                Some(root.box_folder_id.clone())
            } else {
                self.store
                    .get_tracked_item_by_rel_path(root.id, parent_rel)?
                    .map(|t| t.box_id)
            };
            if let Some(pid) = parent_box_id {
                for sib in self
                    .store
                    .list_direct_tracked_children(root.id, &pid, parent_rel)?
                {
                    known_tracked_rels.insert(sib.rel_path);
                }
            }
            for rej in self.store.list_rejected_uploads_by_prefix(root.id, pfx)? {
                scoped_rejected_map.insert(rej.rel_path.clone(), rej);
            }
        }

        // 2. Scan ONLY dirty local prefixes off Tokio async workers (with sibling case-collision detection).
        let scan_root_dir = root_dir.clone();
        let scan_ignore = base_ignore.clone();
        let scan_prefixes = prefixes.clone();
        let scan_cancel = cancel.cloned();
        let (mut local_entries, subtree_cols) = tokio::task::spawn_blocking(
            move || -> Result<(Vec<LocalSnapshotEntry>, Vec<CaseCollisionWarning>), ReconcileError> {
                let mut local_by_rel: HashMap<String, LocalSnapshotEntry> = HashMap::new();
                let mut cols: Vec<CaseCollisionWarning> = Vec::new();
                for pfx in &scan_prefixes {
                    check_cancelled(scan_cancel.as_ref())?;
                    let scan_out = scan_local_subtree_checked_with_progress(
                        &scan_root_dir,
                        pfx,
                        &scan_ignore,
                        Some(&known_tracked_rels),
                        trust_inodes,
                        scan_cancel.as_ref(),
                        |_| {},
                    )?;
                    for entry in scan_out.entries {
                        local_by_rel.insert(entry.rel_path.clone(), entry);
                    }
                    cols.extend(scan_out.case_collisions);
                }
                let mut entries: Vec<LocalSnapshotEntry> = local_by_rel.into_values().collect();
                entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
                Ok((entries, cols))
            },
        )
        .await
        .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))??;
        check_cancelled(cancel)?;
        for col in subtree_cols {
            scoped_collisions.insert(col.skipped_rel_path.clone(), col);
        }

        // Cross-folder move guard (direction 1): if a new local item inside `dirty_prefixes` has
        // an inode (or, on non-POSIX-inode mounts, non-zero byte size + SHA-1) matching a vanished
        // tracked file outside our scanned prefixes, pull that vanished baseline file directly into
        // the scoped batch so it pairs in O(1) without walking unrelated folders on disk.
        let mut shared_sha1_cache: HashMap<String, Option<String>> = HashMap::new();
        let mut extra_source_files: Vec<TrackedItem> = Vec::new();
        {
            let baseline_rels: HashSet<String> = baseline_by_id
                .values()
                .map(|b| b.rel_path.clone())
                .collect();
            for l in &local_entries {
                if baseline_rels.contains(l.rel_path.as_str()) {
                    continue;
                }
                if trust_inodes {
                    if let (Some(dev), Some(ino)) = (l.dev, l.ino) {
                        if let Some(existing) =
                            self.store.find_tracked_item_by_dev_ino(root.id, dev, ino)?
                        {
                            if !baseline_by_id.contains_key(&existing.box_id)
                                && fs::symlink_metadata(root_dir.join(&existing.rel_path)).is_err()
                            {
                                if existing.item_type == ItemType::File
                                    && existing.item_type == l.item_type
                                {
                                    baseline_by_id
                                        .insert(existing.box_id.clone(), existing.clone());
                                    extra_source_files.push(existing);
                                } else {
                                    return self
                                        .reconcile_local_full_disk_diff_with_hooks(
                                            root, cancel, progress,
                                        )
                                        .await;
                                }
                            }
                        }
                    }
                } else if l.item_type == ItemType::File && l.size > 0 {
                    for existing in self
                        .store
                        .list_tracked_files_by_size(root.id, l.size as i64)?
                    {
                        if !baseline_by_id.contains_key(&existing.box_id)
                            && fs::symlink_metadata(root_dir.join(&existing.rel_path)).is_err()
                        {
                            let Some(ref ex_sha) = existing.sha1 else {
                                return self
                                    .reconcile_local_full_disk_diff_with_hooks(
                                        root, cancel, progress,
                                    )
                                    .await;
                            };
                            let l_sha_opt = shared_sha1_cache
                                .entry(l.rel_path.clone())
                                .or_insert_with(|| {
                                    compute_sha1_hex_sync(&root_dir.join(&l.rel_path)).ok()
                                })
                                .clone();
                            if l_sha_opt
                                .as_deref()
                                .is_some_and(|ls| ls.eq_ignore_ascii_case(ex_sha))
                            {
                                baseline_by_id.insert(existing.box_id.clone(), existing.clone());
                                extra_source_files.push(existing);
                                break;
                            }
                        }
                    }
                }
            }
        }

        let scoped_existing_rejected: Vec<RejectedUpload> =
            scoped_rejected_map.into_values().collect();
        let scoped_collision_vec: Vec<CaseCollisionWarning> =
            scoped_collisions.values().cloned().collect();
        let case_collisions_skipped =
            self.sync_case_collisions(root.id, &scoped_existing_rejected, &scoped_collision_vec)?;

        let mut baseline: Vec<TrackedItem> = baseline_by_id.into_values().collect();
        baseline.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

        // 2a. Prune 100%-unchanged tracked subfolders under `prefixes` BEFORE crawling Box API so
        //     editing a single file inside a large directory never crawls its untouched child trees.
        let mut dirty_ancestor_folders: HashSet<String> = HashSet::new();
        {
            let mark_ancestors = |rel: &str, is_folder: bool, set: &mut HashSet<String>| {
                if is_folder && !rel.is_empty() {
                    set.insert(rel.to_string());
                }
                let mut cur = rel;
                while let Some((parent, _)) = cur.rsplit_once('/') {
                    if parent.is_empty() || !set.insert(parent.to_string()) {
                        break;
                    }
                    cur = parent;
                }
            };

            let local_ref_by_rel: HashMap<&str, &LocalSnapshotEntry> = local_entries
                .iter()
                .map(|l| (l.rel_path.as_str(), l))
                .collect();
            let base_ref_by_rel: HashMap<&str, &TrackedItem> =
                baseline.iter().map(|b| (b.rel_path.as_str(), b)).collect();

            for b in &baseline {
                let is_dirty = base_ignore
                    .should_ignore_local(&b.rel_path, b.item_type == ItemType::Folder)
                    || match local_ref_by_rel.get(b.rel_path.as_str()) {
                        None => true,
                        Some(loc) => {
                            !(b.item_type == loc.item_type
                                && matches!(
                                    b.sync_state,
                                    SyncState::Synced | SyncState::ConflictPendingUser
                                )
                                && (b.item_type == ItemType::Folder
                                    || (b.size == loc.size as i64
                                        && b.local_mtime_ns == Some(loc.mtime_ns))))
                        }
                    };
                if is_dirty {
                    mark_ancestors(
                        &b.rel_path,
                        b.item_type == ItemType::Folder,
                        &mut dirty_ancestor_folders,
                    );
                }
            }
            for l in &local_entries {
                if !base_ref_by_rel.contains_key(l.rel_path.as_str()) {
                    mark_ancestors(
                        &l.rel_path,
                        l.item_type == ItemType::Folder,
                        &mut dirty_ancestor_folders,
                    );
                }
            }
            for col_rel in scoped_collisions.keys() {
                mark_ancestors(col_rel, false, &mut dirty_ancestor_folders);
            }
        }

        let mut clean_unchanged_folder_ids: HashSet<String> = HashSet::new();
        let mut clean_unchanged_folder_rels_raw: Vec<String> = Vec::new();
        for b in &baseline {
            if b.item_type == ItemType::Folder && !dirty_ancestor_folders.contains(&b.rel_path) {
                clean_unchanged_folder_ids.insert(b.box_id.clone());
                clean_unchanged_folder_rels_raw.push(b.rel_path.clone());
            }
        }
        let clean_unchanged_prefixes: Vec<String> =
            coalesce_rel_prefixes(&clean_unchanged_folder_rels_raw).unwrap_or_default();
        if !clean_unchanged_prefixes.is_empty() {
            baseline
                .retain(|b| !is_equal_or_under_any_prefix(&b.rel_path, &clean_unchanged_prefixes));
            local_entries
                .retain(|l| !is_equal_or_under_any_prefix(&l.rel_path, &clean_unchanged_prefixes));
        }
        let clean_unchanged_prefix_set: HashSet<String> =
            clean_unchanged_folder_rels_raw.into_iter().collect();

        // 2b. Pre-detect vanished -> new folder subtree moves before querying Box API so renaming
        //     or moving a folder with M subfolders + N files executes 0 subfolder crawls.
        let empty_set: HashSet<String> = HashSet::new();
        let pre_folder_moves = detect_local_folder_subtree_moves(
            &baseline,
            &local_entries,
            &empty_set,
            &empty_set,
            |b| !base_ignore.should_ignore_local(&b.rel_path, b.item_type == ItemType::Folder),
            |_| true,
            trust_inodes,
            &mut |l: &LocalSnapshotEntry| {
                if let Some(ref s) = l.sha1 {
                    return Some(s.clone());
                }
                shared_sha1_cache
                    .entry(l.rel_path.clone())
                    .or_insert_with(|| compute_sha1_hex_sync(&root_dir.join(&l.rel_path)).ok())
                    .clone()
            },
        );
        let mut pre_moved_box_ids: HashSet<String> = HashSet::new();
        let mut pre_moved_local_rels: HashSet<String> = HashSet::new();
        let mut pre_moved_from_prefixes: Vec<String> = Vec::new();
        for mv in &pre_folder_moves {
            pre_moved_box_ids.insert(mv.folder_box_id.clone());
            pre_moved_local_rels.insert(mv.to_rel_path.clone());
            pre_moved_from_prefixes.push(mv.from_rel_path.clone());
            for (child_box_id, child_local_rel) in &mv.matched_descendants {
                pre_moved_box_ids.insert(child_box_id.clone());
                pre_moved_local_rels.insert(child_local_rel.clone());
            }
        }

        // 3. Fetch remote Box metadata ONLY for the dirty prefixes (never listing siblings or
        //    clean unchanged child folder subtrees).
        let mut remote_by_id: HashMap<String, RemoteSnapshotEntry> = HashMap::new();
        let mut parent_listing_cache: HashMap<String, Vec<BoxEntry>> = HashMap::new();

        if !pre_moved_box_ids.is_empty() {
            for b in &baseline {
                if pre_moved_box_ids.contains(&b.box_id) {
                    remote_by_id.insert(b.box_id.clone(), remote_snapshot_from_tracked(b));
                }
            }
            // If any tracked item under a moved folder was NOT matched (e.g. deleted before/after
            // the folder rename), verify just that unmatched item individually.
            for b in &baseline {
                if !pre_moved_box_ids.contains(&b.box_id)
                    && is_equal_or_under_any_prefix(&b.rel_path, &pre_moved_from_prefixes)
                {
                    check_cancelled(cancel)?;
                    match b.item_type {
                        ItemType::File => {
                            if let Ok(entry) =
                                await_cancellable_api(cancel, self.client.get_file_info(&b.box_id))
                                    .await
                            {
                                if entry.item_status.as_deref().is_none_or(|s| s == "active") {
                                    remote_by_id.insert(
                                        entry.id.clone(),
                                        remote_snapshot_from_entry(
                                            &entry,
                                            &b.rel_path,
                                            entry.size.unwrap_or(0),
                                            entry.sha1.clone(),
                                        ),
                                    );
                                }
                            }
                        }
                        ItemType::Folder => {
                            if let Ok(entry) = await_cancellable_api(
                                cancel,
                                self.client.get_folder_info(&b.box_id),
                            )
                            .await
                            {
                                if entry.item_status.as_deref().is_none_or(|s| s == "active") {
                                    remote_by_id.insert(
                                        entry.id.clone(),
                                        RemoteSnapshotEntry {
                                            box_id: entry.id,
                                            parent_box_id: entry
                                                .parent
                                                .as_ref()
                                                .map(|p| p.id.clone())
                                                .or_else(|| b.parent_box_id.clone()),
                                            rel_path: b.rel_path.clone(),
                                            name: entry.name,
                                            item_type: ItemType::Folder,
                                            size: 0,
                                            sha1: None,
                                            etag: entry.etag,
                                            modified_at: entry.modified_at,
                                            content_modified_at: entry.content_modified_at,
                                        },
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        for extra_file in &extra_source_files {
            if remote_by_id.contains_key(&extra_file.box_id) {
                continue;
            }
            check_cancelled(cancel)?;
            match await_cancellable_api(cancel, self.client.get_file_info(&extra_file.box_id)).await
            {
                Ok(entry) => {
                    if entry.item_status.as_deref().is_none_or(|s| s == "active") {
                        remote_by_id.insert(
                            entry.id.clone(),
                            remote_snapshot_from_entry(
                                &entry,
                                &extra_file.rel_path,
                                entry.size.unwrap_or(0),
                                entry.sha1.clone(),
                            ),
                        );
                    }
                }
                Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {}
                Err(err) => return Err(err),
            }
        }

        for pfx in &prefixes {
            check_cancelled(cancel)?;
            if pre_moved_local_rels.contains(pfx) || clean_unchanged_prefix_set.contains(pfx) {
                continue;
            }
            let pfx_ignore = ignore_for_rel_prefix(&root_dir, pfx, &base_ignore);
            if let Some(tracked) = self.store.get_tracked_item_by_rel_path(root.id, pfx)? {
                if pre_moved_box_ids.contains(&tracked.box_id)
                    || clean_unchanged_folder_ids.contains(&tracked.box_id)
                {
                    continue;
                }
                if pfx_ignore.is_box_id_excluded(&tracked.box_id)
                    || pfx_ignore.should_ignore_local(pfx, tracked.item_type == ItemType::Folder)
                {
                    // Newly ignored item at `pfx`: omit from `remote_by_id` so 3-way reconciliation
                    // emits `UntrackItem` rather than `DeleteRemote`.
                    continue;
                }
                match tracked.item_type {
                    ItemType::Folder => {
                        let children = match fetch_remote_subtrees_concurrent_with_local_boxignores(
                            &self.client,
                            vec![(tracked.box_id.clone(), pfx.clone())],
                            &pfx_ignore,
                            Some(&root_dir),
                            DEFAULT_REMOTE_CRAWL_CONCURRENCY,
                            cancel,
                            |entry, child_rel| {
                                !(clean_unchanged_folder_ids.contains(&entry.id)
                                    && is_equal_or_under_any_prefix(
                                        child_rel,
                                        &clean_unchanged_prefixes,
                                    ))
                            },
                            |_| {},
                        )
                        .await
                        {
                            Ok(c) => c,
                            Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {
                                return self
                                    .reconcile_and_sync_root_with_hooks(
                                        root, true, cancel, progress,
                                    )
                                    .await;
                            }
                            Err(err) => return Err(err),
                        };
                        // If a locally-unchanged pruned subfolder (`clean_unchanged_folder_ids`)
                        // appeared at a renamed/relocated path on Box inside `children`, fall back
                        // to full root reconciliation so `LocalMoveRename` executes cleanly without
                        // downloading a duplicate copy!
                        if children
                            .iter()
                            .any(|c| clean_unchanged_folder_ids.contains(&c.box_id))
                        {
                            return self
                                .reconcile_and_sync_root_with_hooks(root, true, cancel, progress)
                                .await;
                        }
                        remote_by_id.insert(
                            tracked.box_id.clone(),
                            RemoteSnapshotEntry {
                                box_id: tracked.box_id.clone(),
                                parent_box_id: tracked.parent_box_id.clone(),
                                rel_path: tracked.rel_path.clone(),
                                name: tracked.name.clone(),
                                item_type: ItemType::Folder,
                                size: 0,
                                sha1: None,
                                etag: tracked.etag.clone(),
                                modified_at: tracked.remote_modified_at.clone(),
                                content_modified_at: tracked.remote_modified_at.clone(),
                            },
                        );
                        for child in children {
                            remote_by_id.insert(child.box_id.clone(), child);
                        }
                    }
                    ItemType::File => {
                        match await_cancellable_api(
                            cancel,
                            self.client.get_file_info(&tracked.box_id),
                        )
                        .await
                        {
                            Ok(entry) => {
                                let is_active =
                                    entry.item_status.as_deref().is_none_or(|s| s == "active");
                                if is_active {
                                    let same_name = entry.name == tracked.name;
                                    let same_parent = match (
                                        entry.parent.as_ref().map(|p| p.id.as_str()),
                                        tracked.parent_box_id.as_deref(),
                                    ) {
                                        (Some(ep), Some(tp)) => ep == tp,
                                        _ => true,
                                    };
                                    if !same_name || !same_parent {
                                        return self
                                            .reconcile_and_sync_root_with_hooks(
                                                root, true, cancel, progress,
                                            )
                                            .await;
                                    }
                                    remote_by_id.insert(
                                        entry.id.clone(),
                                        remote_snapshot_from_entry(
                                            &entry,
                                            pfx,
                                            entry.size.unwrap_or(0),
                                            entry.sha1.clone(),
                                        ),
                                    );
                                }
                            }
                            Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {}
                            Err(err) => return Err(err),
                        }
                    }
                }
            } else {
                // Brand-new local file or folder at `pfx` (not yet tracked in SQLite).
                let (parent_rel, base_name) = match pfx.rsplit_once('/') {
                    Some((p, n)) => (p, n),
                    None => ("", pfx.as_str()),
                };
                let parent_box_id = if parent_rel.is_empty() {
                    root.box_folder_id.clone()
                } else if let Some(parent_tracked) = self
                    .store
                    .get_tracked_item_by_rel_path(root.id, parent_rel)?
                {
                    parent_tracked.box_id
                } else {
                    // Ancestor folder itself is untracked locally; fall back to local-first diff
                    // so parents are created cleanly without crawling untouched Box folders.
                    return self
                        .reconcile_local_full_disk_diff_with_hooks(root, cancel, progress)
                        .await;
                };

                if !parent_listing_cache.contains_key(&parent_box_id) {
                    let entries = await_cancellable_api(
                        cancel,
                        self.client.list_all_folder_items(&parent_box_id),
                    )
                    .await?;
                    parent_listing_cache.insert(parent_box_id.clone(), entries);
                }
                if let Some(matched) = parent_listing_cache
                    .get(&parent_box_id)
                    .and_then(|list| {
                        list.iter().find(|e| {
                            e.name == base_name
                                && e.item_status.as_deref().is_none_or(|s| s == "active")
                        })
                    })
                    .cloned()
                {
                    if !pfx_ignore.should_ignore_remote(
                        &matched.id,
                        &matched.item_type,
                        pfx,
                        &matched.name,
                    ) {
                        match matched.item_type.as_str() {
                            "file" => {
                                remote_by_id.insert(
                                    matched.id.clone(),
                                    remote_snapshot_from_entry(
                                        &matched,
                                        pfx,
                                        matched.size.unwrap_or(0),
                                        matched.sha1.clone(),
                                    ),
                                );
                            }
                            "folder" => {
                                let matched_id = matched.id.clone();
                                remote_by_id.insert(
                                    matched.id.clone(),
                                    RemoteSnapshotEntry {
                                        box_id: matched.id,
                                        parent_box_id: matched
                                            .parent
                                            .as_ref()
                                            .map(|p| p.id.clone())
                                            .or(Some(parent_box_id)),
                                        rel_path: pfx.clone(),
                                        name: matched.name,
                                        item_type: ItemType::Folder,
                                        size: 0,
                                        sha1: None,
                                        etag: matched.etag,
                                        modified_at: matched.modified_at,
                                        content_modified_at: matched.content_modified_at,
                                    },
                                );
                                let sub_entries = fetch_remote_subtrees_concurrent(
                                    &self.client,
                                    vec![(matched_id, pfx.clone())],
                                    &pfx_ignore,
                                    DEFAULT_REMOTE_CRAWL_CONCURRENCY,
                                    cancel,
                                    |_| {},
                                )
                                .await?;
                                for sub in sub_entries {
                                    remote_by_id.insert(sub.box_id.clone(), sub);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        check_cancelled(cancel)?;

        let mut remote_entries: Vec<RemoteSnapshotEntry> = remote_by_id.into_values().collect();
        remote_entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

        // 4. Run pure 3-way reconcile on the scoped snapshots.
        let outcome = reconcile_three_way_with_inode_policy(
            root.id,
            &baseline,
            Some(&local_entries),
            &remote_entries,
            &self.policy,
            trust_inodes,
            |rel_path| {
                shared_sha1_cache
                    .entry(rel_path.to_string())
                    .or_insert_with(|| compute_sha1_hex_sync(&root_dir.join(rel_path)).ok())
                    .clone()
            },
        );

        match outcome {
            ReconcileOutcome::CircuitBreakerTripped {
                sync_root_id: _,
                detected_file_deletes,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            } => Ok(self.record_circuit_breaker(
                root,
                detected_file_deletes,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            )),
            ReconcileOutcome::Planned { actions } => {
                // Cross-folder move guard (direction 2): before emitting any DeleteRemote in a
                // scoped pass, check if the path still exists or its `(dev, ino)` moved anywhere
                // else inside `root_dir` (or if on a non-POSIX-inode volume like `fuseblk`/exFAT).
                // Fall back to local-first full-disk delta reconciliation instead of crawling Box!
                if should_fallback_for_scoped_deletes(
                    &root_dir,
                    &base_ignore,
                    &baseline,
                    &actions,
                    trust_inodes,
                ) {
                    return self
                        .reconcile_local_full_disk_diff_with_hooks(root, cancel, progress)
                        .await;
                }
                let mut refreshed_rejected = Vec::new();
                for pfx in &prefixes {
                    refreshed_rejected
                        .extend(self.store.list_rejected_uploads_by_prefix(root.id, pfx)?);
                }
                let filtered_actions = self.filter_unchanged_rejected_actions(
                    root.id,
                    &local_entries,
                    &refreshed_rejected,
                    actions,
                )?;
                self.execute_plan_with_hooks(
                    root,
                    &root_dir,
                    trust_inodes,
                    case_collisions_skipped,
                    filtered_actions,
                    cancel,
                    progress,
                )
                .await
            }
        }
    }

    /// Reconciles ONLY a single relative file or folder subtree (`rel_path`) inside `root`
    /// against Box without listing or scanning untouched sibling folders (used when re-including
    /// an excluded file/subfolder or restoring a carved-out `OnlineOnly` subfolder locally).
    pub async fn reconcile_subtree_from_box(
        &self,
        root: &SyncRoot,
        rel_path: &str,
        scan_local: bool,
    ) -> Result<SyncRunReport, ReconcileError> {
        if root.sync_mode == SyncMode::OnlineOnly {
            return Ok(SyncRunReport::empty_completed());
        }
        let trimmed = normalize_rel_path(rel_path);
        if trimmed.is_empty() {
            return self.reconcile_and_sync_root(root, scan_local).await;
        }

        let root_dir = effective_sync_root_path(root).to_path_buf();
        self.verify_sync_root_marker(root, &root_dir)?;
        let trust_inodes = self.root_supports_posix_inodes(&root_dir);

        // Untrack newly-ignored baseline items first so `LowFreqClone` (`scan_local == false`)
        // never emits `DeleteLocal` when `.boxignore` or exclusion rules exclude tracked rows.
        let _ = self
            .store
            .untrack_ignored_items_for_root(root.id, &root_dir, &[])?;

        let base_ignore = self.store.load_root_ignore_filter(root.id, &root_dir)?;
        let pfx_ignore = ignore_for_rel_prefix(&root_dir, &trimmed, &base_ignore);

        // 1. Load SQLite baseline strictly under `trimmed`.
        let mut baseline_by_id: HashMap<String, TrackedItem> = HashMap::new();
        let mut known_tracked_rels: HashSet<String> = HashSet::new();
        for item in self.store.list_tracked_items_by_prefix(root.id, &trimmed)? {
            known_tracked_rels.insert(item.rel_path.clone());
            baseline_by_id.insert(item.box_id.clone(), item);
        }

        let (parent_rel, base_name) = match trimmed.rsplit_once('/') {
            Some((p, n)) => (p, n),
            None => ("", trimmed.as_str()),
        };
        if let Some(pid) = if parent_rel.is_empty() {
            Some(root.box_folder_id.clone())
        } else {
            self.store
                .get_tracked_item_by_rel_path(root.id, parent_rel)?
                .map(|t| t.box_id)
        } {
            for sib in self
                .store
                .list_direct_tracked_children(root.id, &pid, parent_rel)?
            {
                known_tracked_rels.insert(sib.rel_path);
            }
        }

        // 2. Optionally scan local disk strictly under `trimmed`.
        let (local_opt, case_collisions_skipped) = if scan_local {
            let scan_out = scan_local_subtree_checked(
                &root_dir,
                &trimmed,
                &base_ignore,
                Some(&known_tracked_rels),
                trust_inodes,
            )?;
            let existing_rejected = self
                .store
                .list_rejected_uploads_by_prefix(root.id, &trimmed)?;
            let skipped =
                self.sync_case_collisions(root.id, &existing_rejected, &scan_out.case_collisions)?;
            let mut entries = scan_out.entries;
            entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
            (Some(entries), skipped)
        } else {
            (None, 0)
        };

        // 3. Resolve parent folder ID along `parent_rel` (listing only untracked ancestors, never siblings).
        let mut remote_by_id: HashMap<String, RemoteSnapshotEntry> = HashMap::new();
        let mut cur_parent_id = root.box_folder_id.clone();
        let mut cur_rel = String::new();
        let mut parent_found = true;

        if !parent_rel.is_empty() {
            for seg in parent_rel.split('/').filter(|s| !s.is_empty()) {
                let next_rel = if cur_rel.is_empty() {
                    seg.to_string()
                } else {
                    format!("{cur_rel}/{seg}")
                };
                if let Some(tracked_anc) = self
                    .store
                    .get_tracked_item_by_rel_path(root.id, &next_rel)?
                {
                    if tracked_anc.item_type != ItemType::Folder {
                        parent_found = false;
                        break;
                    }
                    cur_parent_id = tracked_anc.box_id;
                    cur_rel = next_rel;
                    continue;
                }

                let entries = match self.client.list_all_folder_items(&cur_parent_id).await {
                    Ok(list) => list,
                    Err(BoxApiError::NotFound(_)) => {
                        parent_found = false;
                        break;
                    }
                    Err(err) => return Err(ReconcileError::Api(err)),
                };
                let Some(anc_entry) = entries.into_iter().find(|e| {
                    e.item_type == "folder"
                        && e.name == seg
                        && e.item_status.as_deref().is_none_or(|s| s == "active")
                }) else {
                    parent_found = false;
                    break;
                };
                let anc_id = anc_entry.id.clone();
                remote_by_id.insert(
                    anc_id.clone(),
                    RemoteSnapshotEntry {
                        box_id: anc_entry.id,
                        parent_box_id: anc_entry
                            .parent
                            .as_ref()
                            .map(|p| p.id.clone())
                            .or_else(|| Some(cur_parent_id.clone())),
                        rel_path: next_rel.clone(),
                        name: anc_entry.name,
                        item_type: ItemType::Folder,
                        size: 0,
                        sha1: None,
                        etag: anc_entry.etag,
                        modified_at: anc_entry.modified_at,
                        content_modified_at: anc_entry.content_modified_at,
                    },
                );
                cur_parent_id = anc_id;
                cur_rel = next_rel;
            }
        }

        // 4. Fetch remote Box metadata strictly for `trimmed` (1 listing on parent + subtree if folder).
        if parent_found {
            let parent_items = match self.client.list_all_folder_items(&cur_parent_id).await {
                Ok(list) => list,
                Err(BoxApiError::NotFound(_)) => Vec::new(),
                Err(err) => return Err(ReconcileError::Api(err)),
            };
            if let Some(matched) = parent_items.into_iter().find(|e| {
                e.name == base_name && e.item_status.as_deref().is_none_or(|s| s == "active")
            }) {
                if !pfx_ignore.should_ignore_remote(
                    &matched.id,
                    &matched.item_type,
                    &trimmed,
                    &matched.name,
                ) {
                    match matched.item_type.as_str() {
                        "file" => {
                            remote_by_id.insert(
                                matched.id.clone(),
                                remote_snapshot_from_entry(
                                    &matched,
                                    &trimmed,
                                    matched.size.unwrap_or(0),
                                    matched.sha1.clone(),
                                ),
                            );
                        }
                        "folder" => {
                            let matched_id = matched.id.clone();
                            remote_by_id.insert(
                                matched_id.clone(),
                                RemoteSnapshotEntry {
                                    box_id: matched.id,
                                    parent_box_id: matched
                                        .parent
                                        .as_ref()
                                        .map(|p| p.id.clone())
                                        .or_else(|| Some(cur_parent_id.clone())),
                                    rel_path: trimmed.clone(),
                                    name: matched.name,
                                    item_type: ItemType::Folder,
                                    size: 0,
                                    sha1: None,
                                    etag: matched.etag,
                                    modified_at: matched.modified_at,
                                    content_modified_at: matched.content_modified_at,
                                },
                            );
                            let sub_entries = fetch_remote_subtree(
                                &self.client,
                                &matched_id,
                                &trimmed,
                                &pfx_ignore,
                            )
                            .await?;
                            for sub in sub_entries {
                                remote_by_id.insert(sub.box_id.clone(), sub);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        if !parent_found && local_opt.as_ref().is_some_and(|v| !v.is_empty()) {
            // Local files exist under an untracked parent folder missing on Box; let full-root
            // reconciliation create ancestor folders cleanly before uploading.
            return self.reconcile_and_sync_root(root, scan_local).await;
        }

        let mut baseline: Vec<TrackedItem> = baseline_by_id.into_values().collect();
        baseline.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        let mut remote_entries: Vec<RemoteSnapshotEntry> = remote_by_id.into_values().collect();
        remote_entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

        if baseline.is_empty()
            && remote_entries.is_empty()
            && local_opt.as_ref().is_none_or(Vec::is_empty)
        {
            return Ok(SyncRunReport::empty_completed());
        }

        // 5. Reconcile & execute strictly for this subtree.
        let outcome = reconcile_three_way_with_inode_policy(
            root.id,
            &baseline,
            local_opt.as_deref(),
            &remote_entries,
            &self.policy,
            trust_inodes,
            |rel| {
                let path = root_dir.join(rel);
                compute_sha1_hex_sync(&path).ok()
            },
        );

        match outcome {
            ReconcileOutcome::CircuitBreakerTripped {
                sync_root_id: _,
                detected_file_deletes,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            } => Ok(self.record_circuit_breaker(
                root,
                detected_file_deletes,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            )),
            ReconcileOutcome::Planned { actions } => {
                let filtered_actions = if let Some(ref local_entries) = local_opt {
                    let scoped_rej = self
                        .store
                        .list_rejected_uploads_by_prefix(root.id, &trimmed)?;
                    self.filter_unchanged_rejected_actions(
                        root.id,
                        local_entries,
                        &scoped_rej,
                        actions,
                    )?
                } else {
                    actions
                };
                self.execute_plan(
                    root,
                    &root_dir,
                    trust_inodes,
                    case_collisions_skipped,
                    filtered_actions,
                )
                .await
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_circuit_breaker(
        &self,
        root: &SyncRoot,
        detected_file_deletes: usize,
        total_bytes: u64,
        limit: usize,
        topmost_missing_prefixes: Vec<String>,
        folder_summaries: Vec<CircuitBreakerFolderSummary>,
        sample_paths: Vec<String>,
    ) -> SyncRunReport {
        let report = CircuitBreakerReport {
            sync_root_id: root.id,
            root_name: root.name.clone(),
            local_root_path: effective_sync_root_path(root).display().to_string(),
            detected_file_deletes,
            total_bytes,
            limit,
            tripped_at: format_utc(Utc::now()),
            topmost_missing_prefixes,
            folder_summaries,
            sample_paths: sample_paths.clone(),
        };
        let _ = save_circuit_breaker_report(&self.store, &report);
        let _ = self.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Error,
            category: "circuit_breaker".to_string(),
            sync_root_id: Some(root.id),
            box_id: None,
            rel_path: sample_paths.first().cloned(),
            message: format!(
                "Mass local deletion circuit breaker tripped: {detected_file_deletes} file deletes > limit {limit}"
            ),
            details_json: serde_json::to_string(&report).ok(),
        });
        SyncRunReport::CircuitBreakerTripped {
            sync_root_id: root.id,
            detected_file_deletes,
            limit,
            sample_paths,
        }
    }

    /// Consumes Box User Event Stream updates since the persisted cursor and applies changes live
    /// for both `ActiveTwoWay` and `LowFreqClone` roots.
    pub async fn apply_remote_events(
        &self,
        root: &SyncRoot,
    ) -> Result<SyncRunReport, ReconcileError> {
        let reports = self
            .apply_remote_events_for_roots(std::slice::from_ref(root))
            .await?;
        Ok(reports
            .into_iter()
            .next()
            .map(|(_, rep)| rep)
            .unwrap_or_else(SyncRunReport::empty_completed))
    }

    /// Consumes Box User Event Stream updates once for all enabled `roots`, inspecting
    /// `BoxEvent { event_type, source }` so:
    /// - Enabled roots untouched by the event batch are skipped with zero folder listings.
    /// - Affected selected parent folders are reconciled incrementally without listing siblings.
    /// - Folder-tree structural events (move/rename/trash/restore/copy), missing event sources,
    ///   page-cap truncation, or missing stream cursors fall back cleanly to full `fetch_remote_tree`.
    pub async fn apply_remote_events_for_roots(
        &self,
        roots: &[SyncRoot],
    ) -> Result<Vec<(i64, SyncRunReport)>, ReconcileError> {
        let disk_only: Vec<SyncRoot> = roots
            .iter()
            .filter(|r| r.sync_mode != SyncMode::OnlineOnly)
            .cloned()
            .collect();
        if disk_only.is_empty() {
            return Ok(Vec::new());
        }
        Ok(self.consume_remote_events(&disk_only).await?.reports)
    }

    /// Fetches pending Box User Event Stream pages without mutating disk roots yet, enabling
    /// callers (such as `openboxsync-daemon`) to safely unmount affected nested `OnlineOnly`
    /// carve-outs before local folder deletes or renames run.
    pub async fn fetch_remote_events_batch(&self) -> Result<RemoteEventsFetch, ReconcileError> {
        self.fetch_remote_events_batch_cancellable(None).await
    }

    /// Cancellable variant of `fetch_remote_events_batch` so interactive operations or shutdown
    /// can preempt event pagination immediately.
    pub async fn fetch_remote_events_batch_cancellable(
        &self,
        cancel: Option<&CancelSignal>,
    ) -> Result<RemoteEventsFetch, ReconcileError> {
        check_cancelled(cancel)?;
        let Some(initial_pos) = self.store.event_stream_position()? else {
            let now_pos =
                await_cancellable_api(cancel, self.client.get_current_stream_position()).await?;
            return Ok(RemoteEventsFetch {
                initial_pos: None,
                next_cursor: now_pos,
                events: Vec::new(),
                hit_page_cap: false,
            });
        };

        const MAX_EVENT_PAGES: usize = 50;
        const MAX_BATCH_EVENTS: usize = 2_000;
        let mut cursor = initial_pos.clone();
        let mut all_events: Vec<BoxEvent> = Vec::new();
        let mut hit_page_cap = false;

        for page_idx in 0..MAX_EVENT_PAGES {
            check_cancelled(cancel)?;
            let events =
                await_cancellable_api(cancel, self.client.get_events(&cursor, 500)).await?;
            let has_entries = !events.entries.is_empty();
            all_events.extend(events.entries);
            let next_pos = events.next_stream_position;
            let unchanged = next_pos == cursor;
            cursor = next_pos;
            if !has_entries || unchanged {
                break;
            }
            if page_idx + 1 == MAX_EVENT_PAGES || all_events.len() >= MAX_BATCH_EVENTS {
                hit_page_cap = true;
                break;
            }
        }

        Ok(RemoteEventsFetch {
            initial_pos: Some(initial_pos),
            next_cursor: cursor,
            events: all_events,
            hit_page_cap,
        })
    }

    /// Applies a previously fetched Box event batch across `roots` and advances
    /// `event_stream_position` when no circuit breaker trips and `advance_cursor` is `true`.
    pub async fn apply_fetched_remote_events(
        &self,
        roots: &[SyncRoot],
        fetched: RemoteEventsFetch,
        advance_cursor: bool,
    ) -> Result<RemoteEventsCycleOutcome, ReconcileError> {
        self.apply_fetched_remote_events_with_hooks(roots, fetched, advance_cursor, None, None)
            .await
    }

    /// Applies a previously fetched Box event batch across `roots` with cooperative cancellation
    /// and live progress reporting. When cancelled, `event_stream_position` is NOT advanced so
    /// unapplied events replay cleanly on resume or after a daemon restart.
    pub async fn apply_fetched_remote_events_with_hooks(
        &self,
        roots: &[SyncRoot],
        fetched: RemoteEventsFetch,
        advance_cursor: bool,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<RemoteEventsCycleOutcome, ReconcileError> {
        check_cancelled(cancel)?;
        if roots.is_empty() {
            return Ok(RemoteEventsCycleOutcome::default());
        }
        let disk_roots: Vec<SyncRoot> = roots
            .iter()
            .filter(|r| {
                !matches!(
                    r.sync_mode,
                    SyncMode::OnlineOnly | SyncMode::BackupUploadOnly
                )
            })
            .cloned()
            .collect();

        if fetched.initial_pos.is_none() {
            let mut reports = Vec::with_capacity(disk_roots.len());
            for root in &disk_roots {
                check_cancelled(cancel)?;
                let scan_local = root.sync_mode.uses_inotify();
                let report = self
                    .reconcile_and_sync_root_with_hooks(root, scan_local, cancel, progress)
                    .await?;
                reports.push((root.id, report));
            }
            if advance_cursor
                && !reports
                    .iter()
                    .any(|(_, rep)| matches!(rep, SyncRunReport::CircuitBreakerTripped { .. }))
            {
                self.store.set_event_stream_position(&fetched.next_cursor)?;
            }
            return Ok(RemoteEventsCycleOutcome {
                reports,
                events: Vec::new(),
                full_invalidation: true,
                has_more_pages: false,
            });
        }

        let initial_pos = fetched.initial_pos.as_deref().unwrap_or_default();
        let mut reports = Vec::new();
        if !disk_roots.is_empty() {
            if fetched.hit_page_cap {
                tracing::info!(
                    events_count = fetched.events.len(),
                    "applying bounded remote Box event batch before continuing pagination"
                );
            }
            // Box's `next_stream_position` cursor is lossless across pages, so even when we pause
            // at the per-batch page/event cap we classify and apply the fetched batch incrementally
            // (avoiding unnecessary 30K-folder full-root crawls) and continue draining the stream
            // from `next_cursor` on the follow-up cycle.
            let scopes = if fetched.events.is_empty() {
                vec![RootEventScope::Untouched; disk_roots.len()]
            } else {
                self.classify_events_for_roots(&disk_roots, &fetched.events)?
            };

            for (root, scope) in disk_roots.iter().zip(scopes) {
                check_cancelled(cancel)?;
                let scan_local = root.sync_mode.uses_inotify();
                match scope {
                    RootEventScope::Untouched => {}
                    RootEventScope::FullRoot => {
                        tracing::info!(
                            root_id = root.id,
                            root_name = %root.name,
                            events_count = fetched.events.len(),
                            hit_page_cap = fetched.hit_page_cap,
                            "remote Box events triggered full-root reconciliation"
                        );
                        let report = self
                            .reconcile_and_sync_root_with_hooks(root, scan_local, cancel, progress)
                            .await?;
                        reports.push((root.id, report));
                    }
                    RootEventScope::Folders(affected_folders) => {
                        tracing::info!(
                            root_id = root.id,
                            root_name = %root.name,
                            affected_folder_count = affected_folders.len(),
                            "remote Box events triggered scoped folder reconciliation"
                        );
                        let report = self
                            .reconcile_remote_folders_with_hooks(
                                root,
                                &affected_folders,
                                scan_local,
                                cancel,
                                progress,
                            )
                            .await?;
                        reports.push((root.id, report));
                    }
                }
            }
        }

        let mut cursor_advanced = false;
        if advance_cursor
            && !reports
                .iter()
                .any(|(_, rep)| matches!(rep, SyncRunReport::CircuitBreakerTripped { .. }))
            && fetched.next_cursor != initial_pos
        {
            self.store.set_event_stream_position(&fetched.next_cursor)?;
            cursor_advanced = true;
        }

        Ok(RemoteEventsCycleOutcome {
            reports,
            events: fetched.events,
            full_invalidation: false,
            has_more_pages: fetched.hit_page_cap && cursor_advanced,
        })
    }

    /// Consumes Box User Event Stream updates across both disk-synced roots (`ActiveTwoWay` /
    /// `LowFreqClone`) and virtual `OnlineOnly` roots, advancing `event_stream_position` once and
    /// returning the raw `BoxEvent` batch + `full_invalidation` flag so mounted `OnlineOnly` FUSE
    /// filesystems invalidate stale directory and block caches live.
    pub async fn consume_remote_events(
        &self,
        roots: &[SyncRoot],
    ) -> Result<RemoteEventsCycleOutcome, ReconcileError> {
        if roots.is_empty() {
            return Ok(RemoteEventsCycleOutcome::default());
        }
        let fetched = self.fetch_remote_events_batch().await?;
        self.apply_fetched_remote_events(roots, fetched, true).await
    }

    fn classify_events_for_roots(
        &self,
        roots: &[SyncRoot],
        events: &[BoxEvent],
    ) -> Result<Vec<RootEventScope>, ReconcileError> {
        let mut scopes = vec![RootEventScope::Untouched; roots.len()];
        let root_idx_by_id: HashMap<i64, usize> =
            roots.iter().enumerate().map(|(i, r)| (r.id, i)).collect();
        let root_idx_by_box_folder_id: HashMap<&str, usize> = roots
            .iter()
            .enumerate()
            .map(|(i, r)| (r.box_folder_id.as_str(), i))
            .collect();

        // Pre-load per-root IgnoreFilters (including SQLite selective-sync exclusion rules)
        // so remote events inside excluded/skipped folders NEVER trigger full-root crawls.
        let mut root_ignores: Vec<IgnoreFilter> = Vec::with_capacity(roots.len());
        for root in roots {
            let root_dir = effective_sync_root_path(root);
            root_ignores.push(self.store.load_root_ignore_filter(root.id, root_dir)?);
        }

        for ev in events {
            if !is_sync_relevant_event_type(&ev.event_type) {
                continue;
            }
            let Some(src) = ev.source.as_ref() else {
                scopes.fill(RootEventScope::FullRoot);
                break;
            };

            if src.item_type != "file" && src.item_type != "folder" {
                continue;
            }

            let src_tracked = if !src.id.is_empty() {
                self.store.get_tracked_item_by_box_id(&src.id)?
            } else {
                None
            };
            let parent_id = src
                .parent
                .as_ref()
                .map(|p| p.id.as_str())
                .filter(|id| !id.is_empty());

            let parent_match: Option<(usize, String, String)> = match parent_id {
                Some(pid) => {
                    if let Some(&r_idx) = root_idx_by_box_folder_id.get(pid) {
                        Some((r_idx, pid.to_string(), String::new()))
                    } else if let Some(pf) = self.store.get_tracked_item_by_box_id(pid)? {
                        if pf.item_type == ItemType::Folder {
                            root_idx_by_id
                                .get(&pf.sync_root_id)
                                .map(|&r_idx| (r_idx, pf.box_id, pf.rel_path))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
                None => None,
            };

            let is_ignored_under_parent = |r_idx: usize, parent_rel: &str| -> bool {
                let rel = if parent_rel.is_empty() {
                    src.name.clone()
                } else {
                    format!("{parent_rel}/{}", src.name)
                };
                root_ignores[r_idx].should_ignore_remote(&src.id, &src.item_type, &rel, &src.name)
            };

            if src.item_type == "folder" {
                let mut matched_any = false;
                if let Some(&r_idx) = root_idx_by_box_folder_id.get(src.id.as_str()) {
                    matched_any = true;
                    if is_folder_tree_structural_event(&ev.event_type) {
                        tracing::info!(
                            root_id = roots[r_idx].id,
                            event_type = %ev.event_type,
                            box_id = %src.id,
                            name = %src.name,
                            "escalating remote event to full-root reconciliation (structural event on root folder)"
                        );
                        scopes[r_idx] = RootEventScope::FullRoot;
                    } else {
                        scopes[r_idx].add_folder(src.id.clone(), String::new());
                    }
                }
                if let Some(ref st) = src_tracked {
                    if let Some(&r_idx) = root_idx_by_id.get(&st.sync_root_id) {
                        matched_any = true;
                        if is_folder_tree_structural_event(&ev.event_type) {
                            tracing::info!(
                                root_id = roots[r_idx].id,
                                event_type = %ev.event_type,
                                box_id = %src.id,
                                rel_path = %st.rel_path,
                                "escalating remote event to full-root reconciliation (structural event on tracked folder)"
                            );
                            scopes[r_idx] = RootEventScope::FullRoot;
                        } else {
                            scopes[r_idx].add_folder(st.box_id.clone(), st.rel_path.clone());
                        }
                    }
                }
                if let Some((r_idx, pid, prel)) = parent_match {
                    let already_scoped_tracked_folder = src_tracked
                        .as_ref()
                        .is_some_and(|st| st.sync_root_id == roots[r_idx].id);
                    matched_any = true;
                    if !already_scoped_tracked_folder && !is_ignored_under_parent(r_idx, &prel) {
                        // Tracked folder structural events are already handled via `src_tracked`
                        // above; newly created/copied/moved-in folders under `pid` are discovered
                        // and fetched strictly by `reconcile_remote_folders` (which also falls back
                        // to full-root if any tracked child folder vanished or changed name).
                        scopes[r_idx].add_folder(pid, prel);
                    }
                }
                if !matched_any {
                    let has_path_collection = src
                        .path_collection
                        .as_ref()
                        .is_some_and(|pc| !pc.entries.is_empty());
                    if has_path_collection {
                        self.mark_roots_from_path_collection(
                            src,
                            &root_ignores,
                            &root_idx_by_id,
                            &root_idx_by_box_folder_id,
                            &mut scopes,
                        )?;
                    } else if parent_id.is_none() {
                        // Box strips `parent` and `path_collection` from `ITEM_TRASH`/`ITEM_DELETE`
                        // events inside deleted folders. If `src.id` is neither a sync root nor
                        // present in SQLite `tracked_items`, it is already absent locally and
                        // deleting it is a no-op — never escalate to a full-root Box crawl!
                        if is_remote_delete_event_type(&ev.event_type) {
                            continue;
                        }
                        for (r_idx, scope) in scopes.iter_mut().enumerate() {
                            if !matches!(*scope, RootEventScope::FullRoot)
                                && !root_ignores[r_idx].should_ignore_remote(
                                    &src.id,
                                    &src.item_type,
                                    &src.name,
                                    &src.name,
                                )
                            {
                                tracing::info!(
                                    root_id = roots[r_idx].id,
                                    event_type = %ev.event_type,
                                    box_id = %src.id,
                                    name = %src.name,
                                    "escalating remote folder event without parent/path_collection to full-root reconciliation"
                                );
                                *scope = RootEventScope::FullRoot;
                            }
                        }
                    }
                }
                continue;
            }

            // File event
            let mut matched_any = false;
            if let Some(ref st) = src_tracked {
                if let Some(&r_idx) = root_idx_by_id.get(&st.sync_root_id) {
                    matched_any = true;
                    let old_parent_rel = parent_rel_of(&st.rel_path).to_string();
                    let old_parent_id = if let Some(ref pid) = st.parent_box_id {
                        Some(pid.clone())
                    } else if old_parent_rel.is_empty() {
                        Some(roots[r_idx].box_folder_id.clone())
                    } else {
                        self.store
                            .get_tracked_item_by_rel_path(roots[r_idx].id, &old_parent_rel)?
                            .map(|f| f.box_id)
                    };
                    if let Some(pid) = old_parent_id {
                        scopes[r_idx].add_folder(pid, old_parent_rel);
                    } else {
                        tracing::info!(
                            root_id = roots[r_idx].id,
                            event_type = %ev.event_type,
                            box_id = %src.id,
                            rel_path = %st.rel_path,
                            "escalating remote file event to full-root reconciliation (missing tracked parent folder)"
                        );
                        scopes[r_idx] = RootEventScope::FullRoot;
                    }
                }
            }
            if let Some((r_idx, pid, prel)) = parent_match {
                matched_any = true;
                if !is_ignored_under_parent(r_idx, &prel) {
                    scopes[r_idx].add_folder(pid, prel);
                }
            }

            if !matched_any {
                let has_path_collection = src
                    .path_collection
                    .as_ref()
                    .is_some_and(|pc| !pc.entries.is_empty());
                if has_path_collection {
                    self.mark_roots_from_path_collection(
                        src,
                        &root_ignores,
                        &root_idx_by_id,
                        &root_idx_by_box_folder_id,
                        &mut scopes,
                    )?;
                } else if parent_id.is_none() {
                    if is_remote_delete_event_type(&ev.event_type) {
                        continue;
                    }
                    for (r_idx, scope) in scopes.iter_mut().enumerate() {
                        if !matches!(*scope, RootEventScope::FullRoot)
                            && !root_ignores[r_idx].should_ignore_remote(
                                &src.id,
                                &src.item_type,
                                &src.name,
                                &src.name,
                            )
                        {
                            tracing::info!(
                                root_id = roots[r_idx].id,
                                event_type = %ev.event_type,
                                box_id = %src.id,
                                name = %src.name,
                                "escalating remote file event without parent/path_collection to full-root reconciliation"
                            );
                            *scope = RootEventScope::FullRoot;
                        }
                    }
                }
            }
        }

        Ok(scopes)
    }

    fn mark_roots_from_path_collection(
        &self,
        src: &BoxEntry,
        root_ignores: &[IgnoreFilter],
        root_idx_by_id: &HashMap<i64, usize>,
        root_idx_by_box_folder_id: &HashMap<&str, usize>,
        scopes: &mut [RootEventScope],
    ) -> Result<(), ReconcileError> {
        let Some(ref pc) = src.path_collection else {
            return Ok(());
        };
        let entries = &pc.entries;

        // Track which roots match somewhere in `path_collection`, remembering the anchor index
        // and the deepest already-tracked ancestor folder inside that root so we can:
        //   1. Check exclusion rules along the exact relative path under that root (skipping
        //      events inside excluded subfolders with 0 API calls!), and
        //   2. Reconcile ONLY the deepest tracked ancestor folder (letting `reconcile_remote_folders`
        //      discover any newly-created child subfolder) instead of crawling the entire root.
        let mut root_anchors: HashMap<usize, (usize, String, String)> = HashMap::new();
        for (idx, anc) in entries.iter().enumerate() {
            if anc.id.is_empty() {
                continue;
            }
            if let Some(&r_idx) = root_idx_by_box_folder_id.get(anc.id.as_str()) {
                root_anchors.insert(r_idx, (idx, anc.id.clone(), String::new()));
            } else if let Some(tracked) = self.store.get_tracked_item_by_box_id(&anc.id)? {
                if tracked.item_type == ItemType::Folder {
                    if let Some(&r_idx) = root_idx_by_id.get(&tracked.sync_root_id) {
                        root_anchors.insert(r_idx, (idx, tracked.box_id, tracked.rel_path));
                    }
                }
            }
        }

        for (r_idx, (anchor_idx, anchor_box_id, anchor_rel)) in root_anchors {
            let ignore = &root_ignores[r_idx];
            let mut rel = anchor_rel.clone();
            let mut excluded = false;

            // Walk all intermediate path_collection folders below the anchor and check exclusions.
            for anc in &entries[(anchor_idx + 1)..] {
                if anc.id.is_empty() {
                    continue;
                }
                let anc_name = anc.name.as_deref().unwrap_or("");
                if !anc_name.is_empty() {
                    if rel.is_empty() {
                        rel = anc_name.to_string();
                    } else {
                        rel = format!("{rel}/{anc_name}");
                    }
                }
                if ignore.should_ignore_remote(&anc.id, "folder", &rel, anc_name) {
                    excluded = true;
                    break;
                }
            }
            if excluded {
                continue;
            }

            // Also handle abbreviated `path_collection` payloads where `src.parent` is omitted
            // from the tail of `path_collection.entries`.
            if let Some(ref parent) = src.parent {
                if !parent.id.is_empty()
                    && parent.id != anchor_box_id
                    && entries.last().map(|e| e.id.as_str()) != Some(parent.id.as_str())
                {
                    let parent_name = parent.name.as_deref().unwrap_or("");
                    if !parent_name.is_empty() {
                        if rel.is_empty() {
                            rel = parent_name.to_string();
                        } else {
                            rel = format!("{rel}/{parent_name}");
                        }
                    }
                    if ignore.should_ignore_remote(&parent.id, "folder", &rel, parent_name) {
                        continue;
                    }
                }
            }

            // Check `src` itself against exclusions under this root.
            let src_rel = if rel.is_empty() {
                src.name.clone()
            } else if !src.name.is_empty() {
                format!("{rel}/{}", src.name)
            } else {
                rel.clone()
            };
            if ignore.should_ignore_remote(&src.id, &src.item_type, &src_rel, &src.name) {
                continue;
            }

            // Scoping to the deepest tracked ancestor folder causes `reconcile_remote_folders`
            // to list only that folder and recurse strictly into newly-created subfolders —
            // avoiding a full-root crawl of untouched sibling folders.
            scopes[r_idx].add_folder(anchor_box_id, anchor_rel);
        }
        Ok(())
    }

    /// Reconciles ONLY the specified affected parent folders inside `root` without listing
    /// untouched sibling or descendant folders.
    async fn reconcile_remote_folders_with_hooks(
        &self,
        root: &SyncRoot,
        affected_folders: &HashMap<String, String>,
        scan_local: bool,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        check_cancelled(cancel)?;
        if affected_folders.is_empty() {
            return Ok(SyncRunReport::empty_completed());
        }

        let root_dir = effective_sync_root_path(root).to_path_buf();
        self.verify_sync_root_marker(root, &root_dir)?;
        let trust_inodes = self.root_supports_posix_inodes(&root_dir);

        // Untrack newly-ignored baseline items first so `LowFreqClone` (`scan_local == false`)
        // never emits `DeleteLocal` when `.boxignore` or exclusion rules exclude tracked rows.
        let _ = self
            .store
            .untrack_ignored_items_for_root(root.id, &root_dir, &[])?;

        let base_ignore = self.store.load_root_ignore_filter(root.id, &root_dir)?;

        let mut baseline_by_id: HashMap<String, TrackedItem> = HashMap::new();
        let mut remote_by_id: HashMap<String, RemoteSnapshotEntry> = HashMap::new();
        let mut local_by_rel: HashMap<String, LocalSnapshotEntry> = HashMap::new();
        let mut direct_collisions: HashMap<String, CaseCollisionWarning> = HashMap::new();
        let mut direct_existing_rejected: HashMap<String, RejectedUpload> = HashMap::new();

        let total_folders = affected_folders.len();
        for (idx, (folder_box_id, folder_rel)) in affected_folders.iter().enumerate() {
            check_cancelled(cancel)?;
            emit_progress(
                progress,
                format!(
                    "Checking remote folder ({}/{total_folders}) in '{}'",
                    idx + 1,
                    root.name
                ),
                Some(idx + 1),
                Some(total_folders),
            );
            let norm_folder_rel = normalize_rel_path(folder_rel);
            let mut folder_ignore =
                ignore_for_rel_prefix(&root_dir, &norm_folder_rel, &base_ignore);
            if !norm_folder_rel.is_empty() {
                if let Ok(content) =
                    fs::read_to_string(root_dir.join(&norm_folder_rel).join(BOXIGNORE_FILENAME))
                {
                    folder_ignore.add_boxignore_file(&norm_folder_rel, &content);
                }
            }

            // 1. Direct tracked children of this affected folder.
            let direct_baseline = self.store.list_direct_tracked_children(
                root.id,
                folder_box_id,
                &norm_folder_rel,
            )?;
            let tracked_child_folders: HashSet<String> = direct_baseline
                .iter()
                .filter(|b| b.item_type == ItemType::Folder)
                .map(|b| b.box_id.clone())
                .collect();
            let direct_tracked_rels: HashSet<String> =
                direct_baseline.iter().map(|b| b.rel_path.clone()).collect();
            for item in direct_baseline {
                baseline_by_id.insert(item.box_id.clone(), item);
            }

            // 2. Direct remote items of this affected folder (single GET /folders/{id}/items).
            let items = match await_cancellable_api(
                cancel,
                self.client.list_all_folder_items(folder_box_id),
            )
            .await
            {
                Ok(it) => it,
                Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {
                    return self
                        .reconcile_and_sync_root_with_hooks(root, scan_local, cancel, progress)
                        .await;
                }
                Err(err) => return Err(err),
            };

            let mut seen_remote_folder_ids: HashSet<String> = HashSet::new();
            for entry in items {
                if entry.item_status.as_deref().is_some_and(|s| s != "active") {
                    continue;
                }
                let rel_path = if norm_folder_rel.is_empty() {
                    entry.name.clone()
                } else {
                    format!("{norm_folder_rel}/{}", entry.name)
                };
                if folder_ignore.should_ignore_remote(
                    &entry.id,
                    &entry.item_type,
                    &rel_path,
                    &entry.name,
                ) {
                    continue;
                }
                let item_type = match entry.item_type.as_str() {
                    "folder" => ItemType::Folder,
                    "file" => ItemType::File,
                    _ => continue,
                };
                let box_id = entry.id.clone();
                remote_by_id.insert(
                    box_id.clone(),
                    RemoteSnapshotEntry {
                        box_id: entry.id,
                        parent_box_id: entry
                            .parent
                            .as_ref()
                            .map(|p| p.id.clone())
                            .or_else(|| Some(folder_box_id.clone())),
                        rel_path: rel_path.clone(),
                        name: entry.name,
                        item_type,
                        size: entry.size.unwrap_or(0),
                        sha1: entry.sha1,
                        etag: entry.etag,
                        modified_at: entry.modified_at,
                        content_modified_at: entry.content_modified_at,
                    },
                );

                if item_type == ItemType::Folder {
                    seen_remote_folder_ids.insert(box_id.clone());
                    // Only recurse into newly-discovered remote folders; leave already-tracked
                    // untouched child subfolders unqueried!
                    if !tracked_child_folders.contains(&box_id) {
                        let sub_items = fetch_remote_subtrees_concurrent_with_local_boxignores(
                            &self.client,
                            vec![(box_id, rel_path)],
                            &folder_ignore,
                            Some(&root_dir),
                            DEFAULT_REMOTE_CRAWL_CONCURRENCY,
                            cancel,
                            |_, _| true,
                            |_| {},
                        )
                        .await?;
                        for sub in sub_items {
                            remote_by_id.insert(sub.box_id.clone(), sub);
                        }
                    }
                }
            }

            // If any previously-tracked child folder vanished or changed name/location here,
            // fall back to full tree reconciliation so its descendants stay consistent.
            for old_folder_id in &tracked_child_folders {
                let vanished = !seen_remote_folder_ids.contains(old_folder_id);
                let renamed = remote_by_id
                    .get(old_folder_id)
                    .zip(baseline_by_id.get(old_folder_id))
                    .is_some_and(|(r, b)| r.rel_path != b.rel_path);
                if vanished || renamed {
                    return self
                        .reconcile_and_sync_root_with_hooks(root, scan_local, cancel, progress)
                        .await;
                }
            }

            // 3. Direct local children (only for ActiveTwoWay).
            if scan_local {
                let direct_scan = scan_local_direct_children_checked(
                    &root_dir,
                    &norm_folder_rel,
                    &base_ignore,
                    Some(&direct_tracked_rels),
                    trust_inodes,
                )?;
                for l in direct_scan.entries {
                    local_by_rel.insert(l.rel_path.clone(), l);
                }
                for col in direct_scan.case_collisions {
                    direct_collisions.insert(col.skipped_rel_path.clone(), col);
                }
                for rej in self.store.list_rejected_uploads_for_root(root.id)? {
                    if parent_rel_of(&rej.rel_path) == norm_folder_rel {
                        direct_existing_rejected.insert(rej.rel_path.clone(), rej);
                    }
                }
            }
        }

        let case_collisions_skipped = if scan_local {
            let existing_vec: Vec<RejectedUpload> =
                direct_existing_rejected.into_values().collect();
            let col_vec: Vec<CaseCollisionWarning> = direct_collisions.into_values().collect();
            self.sync_case_collisions(root.id, &existing_vec, &col_vec)?
        } else {
            0
        };

        let mut baseline: Vec<TrackedItem> = baseline_by_id.into_values().collect();
        baseline.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        let mut remote_entries: Vec<RemoteSnapshotEntry> = remote_by_id.into_values().collect();
        remote_entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        let local_opt = if scan_local {
            let mut v: Vec<LocalSnapshotEntry> = local_by_rel.into_values().collect();
            v.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
            Some(v)
        } else {
            None
        };

        let outcome = reconcile_three_way_with_inode_policy(
            root.id,
            &baseline,
            local_opt.as_deref(),
            &remote_entries,
            &self.policy,
            trust_inodes,
            |rel_path| {
                let path = root_dir.join(rel_path);
                compute_sha1_hex_sync(&path).ok()
            },
        );

        match outcome {
            ReconcileOutcome::CircuitBreakerTripped {
                sync_root_id: _,
                detected_file_deletes,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            } => Ok(self.record_circuit_breaker(
                root,
                detected_file_deletes,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            )),
            ReconcileOutcome::Planned { actions } => {
                if scan_local
                    && should_fallback_for_scoped_deletes(
                        &root_dir,
                        &base_ignore,
                        &baseline,
                        &actions,
                        trust_inodes,
                    )
                {
                    return self
                        .reconcile_local_full_disk_diff_with_hooks(root, cancel, progress)
                        .await;
                }
                let filtered_actions = if let Some(ref local_entries) = local_opt {
                    let affected_parent_rels: HashSet<String> = affected_folders
                        .values()
                        .map(|r| normalize_rel_path(r))
                        .collect();
                    let scoped_rej: Vec<RejectedUpload> = self
                        .store
                        .list_rejected_uploads_for_root(root.id)?
                        .into_iter()
                        .filter(|r| affected_parent_rels.contains(parent_rel_of(&r.rel_path)))
                        .collect();
                    self.filter_unchanged_rejected_actions(
                        root.id,
                        local_entries,
                        &scoped_rej,
                        actions,
                    )?
                } else {
                    actions
                };
                self.execute_plan_with_hooks(
                    root,
                    &root_dir,
                    trust_inodes,
                    case_collisions_skipped,
                    filtered_actions,
                    cancel,
                    progress,
                )
                .await
            }
        }
    }

    fn sync_case_collisions(
        &self,
        sync_root_id: i64,
        existing_rejected: &[RejectedUpload],
        collisions: &[CaseCollisionWarning],
    ) -> Result<usize, ReconcileError> {
        let active_paths: HashSet<&str> = collisions
            .iter()
            .map(|c| c.skipped_rel_path.as_str())
            .collect();

        for rej in existing_rejected {
            if rej.reason == UploadRejectionReason::CaseCollision
                && !active_paths.contains(rej.rel_path.as_str())
            {
                let _ = self
                    .store
                    .delete_rejected_upload(sync_root_id, &rej.rel_path);
            }
        }

        for col in collisions {
            let already_logged = existing_rejected.iter().any(|r| {
                r.rel_path == col.skipped_rel_path
                    && r.reason == UploadRejectionReason::CaseCollision
                    && r.matches_local(col.item_type, col.size, col.mtime_ns)
            });
            if already_logged {
                continue;
            }
            let msg = format!(
                "Skipped '{}' because sibling '{}' differs only in letter case (Box folders are case-insensitive)",
                col.skipped_rel_path, col.kept_rel_path
            );
            self.store.upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id,
                rel_path: col.skipped_rel_path.clone(),
                item_type: col.item_type,
                size: col.size,
                mtime_ns: col.mtime_ns,
                reason: UploadRejectionReason::CaseCollision,
                message: msg.clone(),
            })?;
            let _ = self.store.log_activity(&NewActivityEntry {
                level: ActivityLevel::Warn,
                category: "case_collision".to_string(),
                sync_root_id: Some(sync_root_id),
                box_id: None,
                rel_path: Some(col.skipped_rel_path.clone()),
                message: msg,
                details_json: None,
            });
        }

        Ok(collisions.len())
    }

    fn filter_unchanged_rejected_actions(
        &self,
        sync_root_id: i64,
        local_entries: &[LocalSnapshotEntry],
        existing_rejected: &[RejectedUpload],
        actions: Vec<SyncAction>,
    ) -> Result<Vec<SyncAction>, ReconcileError> {
        if existing_rejected.is_empty() {
            return Ok(actions);
        }

        let local_by_rel: HashMap<&str, &LocalSnapshotEntry> = local_entries
            .iter()
            .map(|l| (l.rel_path.as_str(), l))
            .collect();

        let mut suppressed_files: HashSet<String> = HashSet::new();
        let mut suppressed_folder_prefixes: Vec<String> = Vec::new();

        for rej in existing_rejected {
            if rej.reason == UploadRejectionReason::CaseCollision {
                continue;
            }
            match local_by_rel.get(rej.rel_path.as_str()) {
                None => {
                    self.store
                        .delete_rejected_upload(sync_root_id, &rej.rel_path)?;
                }
                Some(local) if rej.matches_local(local.item_type, local.size, local.mtime_ns) => {
                    if rej.item_type == ItemType::Folder {
                        suppressed_folder_prefixes.push(rej.rel_path.clone());
                    } else {
                        suppressed_files.insert(rej.rel_path.clone());
                    }
                }
                Some(_) => {
                    // Local file changed size or mtime since rejection: clear rejection and allow retry!
                    self.store
                        .delete_rejected_upload(sync_root_id, &rej.rel_path)?;
                }
            }
        }

        if suppressed_files.is_empty() && suppressed_folder_prefixes.is_empty() {
            return Ok(actions);
        }

        let filtered = actions
            .into_iter()
            .filter(|action| match action {
                SyncAction::CreateRemoteFolder { rel_path, .. } => {
                    !is_equal_or_under_any_prefix(rel_path, &suppressed_folder_prefixes)
                }
                SyncAction::UploadNewFile { rel_path, .. } => {
                    !suppressed_files.contains(rel_path)
                        && !is_equal_or_under_any_prefix(rel_path, &suppressed_folder_prefixes)
                }
                SyncAction::UploadFileVersion { rel_path, .. } => {
                    !suppressed_files.contains(rel_path)
                }
                _ => true,
            })
            .collect();

        Ok(filtered)
    }

    async fn execute_plan(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        trust_inodes: bool,
        case_collisions_skipped: usize,
        actions: Vec<SyncAction>,
    ) -> Result<SyncRunReport, ReconcileError> {
        self.execute_plan_with_hooks(
            root,
            root_dir,
            trust_inodes,
            case_collisions_skipped,
            actions,
            None,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_plan_with_hooks(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        trust_inodes: bool,
        case_collisions_skipped: usize,
        actions: Vec<SyncAction>,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        check_cancelled(cancel)?;
        let actions = if root.sync_mode == SyncMode::BackupUploadOnly {
            transform_actions_for_backup_upload_only(root_dir, trust_inodes, actions)
        } else {
            actions
        };
        let mut folder_id_map: HashMap<String, String> = HashMap::new();
        for item in self.store.list_tracked_folders_for_root(root.id)? {
            folder_id_map.insert(item.rel_path, item.box_id);
        }

        let mut untracks = Vec::new();
        let mut create_local_folders = Vec::new();
        let mut local_moves = Vec::new();
        let mut create_remote_folders = Vec::new();
        let mut remote_moves = Vec::new();
        let mut adopts = Vec::new();
        let mut large_conflicts = Vec::new();
        let mut transfers = Vec::new();
        let mut delete_locals = Vec::new();
        let mut delete_remotes = Vec::new();

        let mut non_delete_rel_paths: Vec<String> = Vec::new();
        for action in actions {
            match action {
                SyncAction::UntrackItem { box_id } => untracks.push(box_id),
                SyncAction::CreateLocalFolder { remote } => {
                    non_delete_rel_paths.push(remote.rel_path.clone());
                    create_local_folders.push(remote);
                }
                a @ SyncAction::LocalMoveRename { .. } => {
                    if let SyncAction::LocalMoveRename {
                        ref from_rel_path,
                        ref to_rel_path,
                        ..
                    } = a
                    {
                        non_delete_rel_paths.push(from_rel_path.clone());
                        non_delete_rel_paths.push(to_rel_path.clone());
                    }
                    local_moves.push(a);
                }
                a @ SyncAction::CreateRemoteFolder { .. } => {
                    if let SyncAction::CreateRemoteFolder { ref rel_path, .. } = a {
                        non_delete_rel_paths.push(rel_path.clone());
                    }
                    create_remote_folders.push(a);
                }
                a @ SyncAction::RemoteMoveRename { .. } => {
                    if let SyncAction::RemoteMoveRename {
                        ref from_rel_path,
                        ref to_rel_path,
                        ..
                    } = a
                    {
                        non_delete_rel_paths.push(from_rel_path.clone());
                        non_delete_rel_paths.push(to_rel_path.clone());
                    }
                    remote_moves.push(a);
                }
                a @ SyncAction::AdoptExisting { .. } => {
                    if let SyncAction::AdoptExisting { ref local, .. } = a {
                        non_delete_rel_paths.push(local.rel_path.clone());
                    }
                    adopts.push(a);
                }
                a @ SyncAction::FlagLargeConflict { .. } => {
                    if let SyncAction::FlagLargeConflict { ref rel_path, .. } = a {
                        non_delete_rel_paths.push(rel_path.clone());
                    }
                    large_conflicts.push(a);
                }
                a @ (SyncAction::UploadNewFile { .. }
                | SyncAction::UploadFileVersion { .. }
                | SyncAction::DownloadFile { .. }
                | SyncAction::ResolveSmallConflict { .. }) => {
                    match &a {
                        SyncAction::UploadNewFile { rel_path, .. }
                        | SyncAction::UploadFileVersion { rel_path, .. }
                        | SyncAction::ResolveSmallConflict { rel_path, .. } => {
                            non_delete_rel_paths.push(rel_path.clone());
                        }
                        SyncAction::DownloadFile { remote, .. } => {
                            non_delete_rel_paths.push(remote.rel_path.clone());
                        }
                        _ => {}
                    }
                    transfers.push(a);
                }
                a @ SyncAction::DeleteLocal { .. } => {
                    if let SyncAction::DeleteLocal { ref rel_path, .. } = a {
                        non_delete_rel_paths.push(rel_path.clone());
                    }
                    delete_locals.push(a);
                }
                a @ SyncAction::DeleteRemote { .. } => delete_remotes.push(a),
            }
        }

        let mut actions_executed = 0usize;
        let mut uploads = 0usize;
        let mut downloads = 0usize;
        let mut remote_move_count = 0usize;
        let mut local_move_count = 0usize;
        let mut remote_delete_count = 0usize;
        let mut local_delete_count = 0usize;
        let mut small_conflicts_resolved = 0usize;
        let mut large_conflicts_flagged = 0usize;
        let mut read_only_preserved = 0usize;
        let mut read_only_restored = 0usize;
        let mut uploads_rejected = 0usize;

        for box_id in untracks {
            folder_id_map.retain(|_, fid| fid != &box_id);
            if self.store.delete_tracked_item(&box_id)? {
                actions_executed += 1;
            }
        }

        create_local_folders.sort_by_key(|r| path_depth(&r.rel_path));
        if !create_local_folders.is_empty() {
            self.notify_local_write(root.id);
        }
        for remote in create_local_folders {
            check_cancelled(cancel)?;
            if check_windows_incompatible_remote_path(
                &self.store,
                root.id,
                &remote.box_id,
                &remote.rel_path,
                self.enforce_windows_filename_rules,
            ) {
                continue;
            }
            let local_path = rel_path_to_local_path(root_dir, &remote.rel_path);
            fs::create_dir_all(&local_path)?;
            folder_id_map.insert(remote.rel_path.clone(), remote.box_id.clone());
            self.store
                .upsert_tracked_item(&tracked_from_remote_and_path(
                    &remote,
                    root.id,
                    &local_path,
                    trust_inodes,
                )?)?;
            actions_executed += 1;
        }

        local_moves.sort_by_key(|a| match a {
            SyncAction::LocalMoveRename { from_rel_path, .. } => path_depth(from_rel_path),
            _ => 0,
        });
        if !local_moves.is_empty() {
            self.notify_local_write(root.id);
        }
        for mv in local_moves {
            check_cancelled(cancel)?;
            if let SyncAction::LocalMoveRename {
                box_id,
                from_rel_path,
                to_rel_path,
                item_type,
                remote,
                also_download,
            } = mv
            {
                if check_windows_incompatible_remote_path(
                    &self.store,
                    root.id,
                    &box_id,
                    &to_rel_path,
                    self.enforce_windows_filename_rules,
                ) {
                    continue;
                }
                let src = rel_path_to_local_path(root_dir, &from_rel_path);
                let dst = rel_path_to_local_path(root_dir, &to_rel_path);
                let mut effective_also_download = also_download;
                if src.exists() {
                    if let Some(parent) = dst.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    rename_with_lock_retry(&src, &dst)?;
                    local_move_count += 1;
                } else if !dst.exists() {
                    if item_type == ItemType::Folder {
                        fs::create_dir_all(&dst)?;
                    } else {
                        effective_also_download = true;
                    }
                }
                if item_type == ItemType::Folder {
                    folder_id_map.remove(&from_rel_path);
                    folder_id_map.insert(to_rel_path.clone(), box_id.clone());
                }
                if effective_also_download && item_type == ItemType::File {
                    let dl = download_file_resumable(
                        &self.client,
                        &self.store,
                        &DownloadRequest {
                            sync_root_id: root.id,
                            box_file_id: &remote.box_id,
                            rel_path: &to_rel_path,
                            target_path: &dst,
                            expected_etag: remote.etag.as_deref(),
                            expected_sha1: remote.sha1.as_deref(),
                            expected_size: Some(remote.size),
                            content_modified_at: remote.effective_modified_at(),
                        },
                    )
                    .await?;
                    self.store.upsert_tracked_item(&tracked_from_download(
                        root.id,
                        &remote,
                        &dl,
                        trust_inodes,
                    ))?;
                    downloads += 1;
                } else {
                    self.store
                        .upsert_tracked_item(&tracked_from_remote_and_path(
                            &remote,
                            root.id,
                            &dst,
                            trust_inodes,
                        )?)?;
                }
                actions_executed += 1;
            }
        }

        let total_create_remote = create_remote_folders.len();
        let mut rejected_folder_prefixes: Vec<(String, UploadRejectionReason, String)> = Vec::new();
        if total_create_remote > 0 {
            let mut existing_rejected_folder_rels: HashSet<String> = self
                .store
                .list_rejected_uploads_for_root(root.id)?
                .into_iter()
                .filter(|r| r.item_type == ItemType::Folder)
                .map(|r| r.rel_path)
                .collect();

            let mut folders_by_depth: BTreeMap<usize, Vec<(String, String, LocalSnapshotEntry)>> =
                BTreeMap::new();
            for action in create_remote_folders {
                if let SyncAction::CreateRemoteFolder {
                    rel_path,
                    name,
                    local,
                } = action
                {
                    let depth = path_depth(&rel_path);
                    folders_by_depth
                        .entry(depth)
                        .or_default()
                        .push((rel_path, name, local));
                }
            }

            let mut completed_create_remote = 0usize;
            for (_depth, level_items) in folders_by_depth {
                check_cancelled(cancel)?;
                let mut ready_items = Vec::with_capacity(level_items.len());
                for (rel_path, name, local) in level_items {
                    if let Some((anc_pfx, anc_reason, _)) = rejected_folder_prefixes
                        .iter()
                        .find(|(pfx, _, _)| is_strict_descendant_of(&rel_path, pfx))
                    {
                        let msg = format!(
                            "Skipped creating folder '{rel_path}' because parent folder '{anc_pfx}' was rejected ({})",
                            anc_reason.short_label()
                        );
                        self.store.upsert_rejected_upload(&NewRejectedUpload {
                            sync_root_id: root.id,
                            rel_path,
                            item_type: ItemType::Folder,
                            size: 0,
                            mtime_ns: local.mtime_ns,
                            reason: *anc_reason,
                            message: msg,
                        })?;
                        completed_create_remote += 1;
                        continue;
                    }
                    let parent_id =
                        resolve_parent_box_id(&rel_path, &root.box_folder_id, &folder_id_map)?;
                    ready_items.push((rel_path, name, local, parent_id));
                }

                let mut pending_iter = ready_items.into_iter();
                let mut in_flight = FuturesUnordered::new();
                let mut pending_tracked_batch: Vec<TrackedItem> =
                    Vec::with_capacity(FOLDER_CREATE_DB_BATCH_SIZE);

                loop {
                    let target_conc = self
                        .client
                        .effective_crawl_concurrency(DEFAULT_REMOTE_FOLDER_CREATE_CONCURRENCY);
                    while in_flight.len() < target_conc {
                        if cancel.is_some_and(CancelSignal::is_cancelled) {
                            break;
                        }
                        let Some((rel_path, name, local, parent_id)) = pending_iter.next() else {
                            break;
                        };
                        let client = self.client.clone();
                        in_flight.push(async move {
                            let res = match client.create_folder(&parent_id, &name).await {
                                Ok(entry) => Ok(entry),
                                Err(BoxApiError::Conflict {
                                    code,
                                    message,
                                    conflicts,
                                    request_id,
                                }) => {
                                    if let Some(exact_folder) = conflicts.iter().find(|c| {
                                        c.item_type == "folder"
                                            && !c.id.is_empty()
                                            && c.name.as_deref() == Some(name.as_str())
                                    }) {
                                        client.get_folder_info(&exact_folder.id).await
                                    } else {
                                        Err(BoxApiError::Conflict {
                                            code,
                                            message,
                                            conflicts,
                                            request_id,
                                        })
                                    }
                                }
                                Err(err) => Err(err),
                            };
                            (rel_path, local, parent_id, res)
                        });
                    }

                    if in_flight.is_empty() {
                        break;
                    }

                    let next_item = if let Some(sig) = cancel {
                        tokio::select! {
                            biased;
                            _ = sig.cancelled() => {
                                if !pending_tracked_batch.is_empty() {
                                    self.store.bulk_upsert_tracked_items(&pending_tracked_batch)?;
                                }
                                return Err(ReconcileError::Cancelled);
                            }
                            item = in_flight.next() => item,
                        }
                    } else {
                        in_flight.next().await
                    };

                    let Some((rel_path, local, parent_id, res)) = next_item else {
                        break;
                    };

                    completed_create_remote += 1;
                    if total_create_remote > 1
                        && (total_create_remote <= 50
                            || completed_create_remote == 1
                            || completed_create_remote.is_multiple_of(10)
                            || completed_create_remote == total_create_remote)
                    {
                        emit_progress(
                            progress,
                            format!(
                                "Creating folders on Box ({completed_create_remote}/{total_create_remote}): {rel_path}"
                            ),
                            Some(completed_create_remote),
                            Some(total_create_remote),
                        );
                    }

                    match res {
                        Ok(entry) => {
                            if existing_rejected_folder_rels.remove(&rel_path) {
                                let _ = self.store.delete_rejected_upload(root.id, &rel_path);
                            }
                            folder_id_map.insert(rel_path.clone(), entry.id.clone());
                            pending_tracked_batch.push(tracked_from_box_entry(
                                root.id,
                                &entry,
                                &rel_path,
                                Some(&local),
                                None,
                                Some(&parent_id),
                            ));
                            actions_executed += 1;
                            if pending_tracked_batch.len() >= FOLDER_CREATE_DB_BATCH_SIZE {
                                self.store
                                    .bulk_upsert_tracked_items(&pending_tracked_batch)?;
                                pending_tracked_batch.clear();
                            }
                        }
                        Err(BoxApiError::Forbidden { message, .. }) => {
                            let warn_msg = format!(
                                "Cannot create folder '{rel_path}': Box parent folder is read-only (HTTP 403: {message}). Local folder kept untouched."
                            );
                            record_upload_rejection(
                                &self.store,
                                root.id,
                                &rel_path,
                                ItemType::Folder,
                                0,
                                local.mtime_ns,
                                UploadRejectionReason::Forbidden,
                                "upload_rejected",
                                &warn_msg,
                            )?;
                            rejected_folder_prefixes.push((
                                rel_path,
                                UploadRejectionReason::Forbidden,
                                warn_msg,
                            ));
                            uploads_rejected += 1;
                        }
                        Err(BoxApiError::StorageQuotaExceeded {
                            status, message, ..
                        }) => {
                            let warn_msg = format!(
                                "Cannot create folder '{rel_path}': Box storage quota is full (HTTP {status}: {message}). Local folder kept untouched."
                            );
                            record_upload_rejection(
                                &self.store,
                                root.id,
                                &rel_path,
                                ItemType::Folder,
                                0,
                                local.mtime_ns,
                                UploadRejectionReason::StorageQuotaExceeded,
                                "upload_rejected",
                                &warn_msg,
                            )?;
                            rejected_folder_prefixes.push((
                                rel_path,
                                UploadRejectionReason::StorageQuotaExceeded,
                                warn_msg,
                            ));
                            uploads_rejected += 1;
                        }
                        Err(BoxApiError::Conflict { message, .. }) => {
                            let warn_msg = format!(
                                "Cannot create folder '{rel_path}': name conflicts with an existing item on Box (HTTP 409: {message}). Rename the local folder to sync."
                            );
                            record_upload_rejection(
                                &self.store,
                                root.id,
                                &rel_path,
                                ItemType::Folder,
                                0,
                                local.mtime_ns,
                                UploadRejectionReason::NameConflict,
                                "name_conflict",
                                &warn_msg,
                            )?;
                            rejected_folder_prefixes.push((
                                rel_path,
                                UploadRejectionReason::NameConflict,
                                warn_msg,
                            ));
                            uploads_rejected += 1;
                        }
                        Err(BoxApiError::Api {
                            status: 400,
                            code: Some(ref code),
                            ref message,
                            ..
                        }) if matches!(
                            code.as_str(),
                            "item_name_too_long" | "item_name_invalid"
                        ) =>
                        {
                            let warn_msg = format!(
                                "Cannot create folder '{rel_path}': Box rejected the folder name (HTTP 400 {code}: {message}). Rename the local folder to sync."
                            );
                            record_upload_rejection(
                                &self.store,
                                root.id,
                                &rel_path,
                                ItemType::Folder,
                                0,
                                local.mtime_ns,
                                UploadRejectionReason::NameConflict,
                                "name_conflict",
                                &warn_msg,
                            )?;
                            rejected_folder_prefixes.push((
                                rel_path,
                                UploadRejectionReason::NameConflict,
                                warn_msg,
                            ));
                            uploads_rejected += 1;
                        }
                        Err(err) => {
                            if !pending_tracked_batch.is_empty() {
                                self.store
                                    .bulk_upsert_tracked_items(&pending_tracked_batch)?;
                            }
                            return Err(ReconcileError::Api(err));
                        }
                    }
                }

                if !pending_tracked_batch.is_empty() {
                    self.store
                        .bulk_upsert_tracked_items(&pending_tracked_batch)?;
                    pending_tracked_batch.clear();
                }
            }
        }

        order_remote_moves(&mut remote_moves);
        let mut moved_folder_prefixes: Vec<(String, String)> = Vec::new();
        let mut batch_relocated_prefixes: Vec<(String, String)> = Vec::new();
        let mut reverted_403_folder_prefixes: Vec<(String, String)> = Vec::new();
        let mut recovered_403_box_ids: HashSet<String> = HashSet::new();

        let total_remote_moves = remote_moves.len();
        for (idx, action) in remote_moves.into_iter().enumerate() {
            check_cancelled(cancel)?;
            if let SyncAction::RemoteMoveRename {
                box_id,
                from_rel_path,
                to_rel_path,
                new_name,
                item_type,
                etag,
            } = action
            {
                emit_progress(
                    progress,
                    format!(
                        "Moving on Box ({}/{total_remote_moves}): {to_rel_path}",
                        idx + 1
                    ),
                    Some(idx + 1),
                    Some(total_remote_moves),
                );
                let reverted_with_ancestor =
                    reverted_403_folder_prefixes
                        .iter()
                        .any(|(from_pfx, to_pfx)| {
                            from_rel_path
                                .strip_prefix(from_pfx)
                                .and_then(|s| s.strip_prefix('/'))
                                .is_some_and(|tail| to_rel_path == format!("{to_pfx}/{tail}"))
                        });
                if reverted_with_ancestor {
                    let restored_path = root_dir.join(&from_rel_path);
                    let snap = snapshot_single_local_with_inodes(
                        &restored_path,
                        &from_rel_path,
                        trust_inodes,
                    )
                    .ok();
                    if let Some(mut existing) = self.store.get_tracked_item_by_box_id(&box_id)? {
                        let now = format_utc(Utc::now());
                        existing.rel_path = from_rel_path.clone();
                        if let Some(ref s) = snap {
                            existing.local_mtime_ns = Some(s.mtime_ns);
                            existing.local_dev = s.dev;
                            existing.local_ino = s.ino;
                        }
                        existing.sync_state = SyncState::Synced;
                        existing.last_synced_at = Some(now.clone());
                        existing.updated_at = now;
                        self.store.upsert_tracked_item(&existing)?;
                    }
                    continue;
                }

                let moved_with_ancestor = moved_folder_prefixes.iter().any(|(from_pfx, to_pfx)| {
                    from_rel_path
                        .strip_prefix(from_pfx)
                        .and_then(|s| s.strip_prefix('/'))
                        .is_some_and(|tail| to_rel_path == format!("{to_pfx}/{tail}"))
                });

                if moved_with_ancestor {
                    let already_batch_relocated =
                        batch_relocated_prefixes.iter().any(|(from_pfx, to_pfx)| {
                            from_rel_path
                                .strip_prefix(from_pfx)
                                .and_then(|s| s.strip_prefix('/'))
                                .is_some_and(|tail| to_rel_path == format!("{to_pfx}/{tail}"))
                        });
                    if item_type == ItemType::Folder {
                        folder_id_map.remove(&from_rel_path);
                        folder_id_map.insert(to_rel_path.clone(), box_id.clone());
                        moved_folder_prefixes.push((from_rel_path.clone(), to_rel_path.clone()));
                    }
                    if !already_batch_relocated {
                        let dst = root_dir.join(&to_rel_path);
                        let local_snap =
                            snapshot_single_local_with_inodes(&dst, &to_rel_path, trust_inodes)
                                .ok();
                        if let Some(mut existing) =
                            self.store.get_tracked_item_by_box_id(&box_id)?
                        {
                            let now = format_utc(Utc::now());
                            existing.rel_path = to_rel_path;
                            existing.name = new_name;
                            if let Some(ref snap) = local_snap {
                                existing.local_mtime_ns = Some(snap.mtime_ns);
                                existing.local_dev = snap.dev;
                                existing.local_ino = snap.ino;
                            }
                            existing.sync_state = SyncState::Synced;
                            existing.last_synced_at = Some(now.clone());
                            existing.updated_at = now;
                            self.store.upsert_tracked_item(&existing)?;
                        }
                    }
                    actions_executed += 1;
                    continue;
                }

                let dst = root_dir.join(&to_rel_path);
                let local_snap =
                    snapshot_single_local_with_inodes(&dst, &to_rel_path, trust_inodes).ok();

                // If destination parent was itself a newly created local folder that got rejected,
                // revert/restore on 403 read-only instead of failing with MissingParentFolder.
                let new_parent_res =
                    resolve_parent_box_id(&to_rel_path, &root.box_folder_id, &folder_id_map);
                let mut move_res = match new_parent_res {
                    Ok(ref new_parent_id) => match item_type {
                        ItemType::File => {
                            self.client
                                .move_or_rename_file(
                                    &box_id,
                                    Some(new_parent_id),
                                    Some(&new_name),
                                    etag.as_deref(),
                                )
                                .await
                        }
                        ItemType::Folder => {
                            self.client
                                .move_or_rename_folder(
                                    &box_id,
                                    Some(new_parent_id),
                                    Some(&new_name),
                                    etag.as_deref(),
                                )
                                .await
                        }
                    },
                    Err(ReconcileError::MissingParentFolder(_))
                        if rejected_folder_prefixes
                            .iter()
                            .any(|(pfx, _, _)| is_strict_descendant_of(&to_rel_path, pfx)) =>
                    {
                        Err(BoxApiError::Forbidden {
                            code: Some("parent_folder_rejected".to_string()),
                            message: "destination parent folder is read-only or rejected on Box"
                                .to_string(),
                            request_id: None,
                        })
                    }
                    Err(err) => return Err(err),
                };

                // Box increments a parent folder's `etag` whenever child files are uploaded into
                // it. If `move_or_rename_folder` gets `412 Precondition Failed`, check `get_folder_info`:
                // if the folder's name and parent on Box still match our baseline, retry once with
                // the refreshed `etag`.
                if item_type == ItemType::Folder
                    && matches!(move_res, Err(BoxApiError::PreconditionFailed { .. }))
                {
                    if let Ok(ref new_parent_id) = new_parent_res {
                        if let Ok(remote_folder) = self.client.get_folder_info(&box_id).await {
                            let is_active = remote_folder
                                .item_status
                                .as_deref()
                                .is_none_or(|s| s == "active");
                            let expected_old_name = Path::new(&from_rel_path)
                                .file_name()
                                .and_then(|s| s.to_str())
                                .unwrap_or(&from_rel_path);
                            let expected_old_parent = resolve_parent_box_id(
                                &from_rel_path,
                                &root.box_folder_id,
                                &folder_id_map,
                            )
                            .ok();
                            let same_remote_loc = is_active
                                && remote_folder.name == expected_old_name
                                && expected_old_parent.as_deref().is_none_or(|ep| {
                                    remote_folder.parent.as_ref().is_none_or(|rp| rp.id == ep)
                                });
                            if same_remote_loc {
                                move_res = self
                                    .client
                                    .move_or_rename_folder(
                                        &box_id,
                                        Some(new_parent_id),
                                        Some(&new_name),
                                        remote_folder.etag.as_deref(),
                                    )
                                    .await;
                            }
                        }
                    }
                }

                match move_res {
                    Ok(entry) => {
                        let new_parent_id = new_parent_res.unwrap();
                        if item_type == ItemType::Folder {
                            // If an ancestor folder already moved earlier in this pass (`A -> X`),
                            // `folder_id_map` already remapped `"A/B"` to `"X/B"`; resolve the
                            // folder's current key in `folder_id_map` (falling back to `from_rel_path`)
                            // so extracted nested folder moves (`A/B -> P/Q/B`) remap `"X/B/*"` too!
                            let effective_from_rel = folder_id_map
                                .iter()
                                .find_map(|(k, v)| (v == &box_id).then(|| k.clone()))
                                .unwrap_or_else(|| from_rel_path.clone());
                            let from_slash = format!("{effective_from_rel}/");
                            let remapped_descendant_folders: Vec<(String, String, String)> =
                                folder_id_map
                                    .iter()
                                    .filter_map(|(k, v)| {
                                        k.strip_prefix(&from_slash).map(|tail| {
                                            (k.clone(), format!("{to_rel_path}/{tail}"), v.clone())
                                        })
                                    })
                                    .collect();
                            for (old_k, _, _) in &remapped_descendant_folders {
                                folder_id_map.remove(old_k);
                            }
                            for (_, new_k, fid) in remapped_descendant_folders {
                                folder_id_map.insert(new_k, fid);
                            }
                            folder_id_map.remove(&effective_from_rel);
                            folder_id_map.remove(&from_rel_path);
                            folder_id_map.insert(to_rel_path.clone(), box_id.clone());

                            let mapped_entry = tracked_from_box_entry(
                                root.id,
                                &entry,
                                &to_rel_path,
                                local_snap.as_ref(),
                                None,
                                Some(&new_parent_id),
                            );
                            if self
                                .store
                                .relocate_tracked_folder_subtree(&FolderSubtreeRelocation {
                                    sync_root_id: root.id,
                                    folder_box_id: &box_id,
                                    from_rel_path: &from_rel_path,
                                    to_rel_path: &to_rel_path,
                                    new_name: &mapped_entry.name,
                                    new_parent_box_id: &new_parent_id,
                                    etag: mapped_entry.etag.as_deref(),
                                    remote_modified_at: mapped_entry.remote_modified_at.as_deref(),
                                    local_mtime_ns: mapped_entry.local_mtime_ns,
                                    local_dev: mapped_entry.local_dev,
                                    local_ino: mapped_entry.local_ino,
                                })
                                .is_ok()
                            {
                                batch_relocated_prefixes
                                    .push((from_rel_path.clone(), to_rel_path.clone()));
                            } else {
                                self.store.upsert_tracked_item(&mapped_entry)?;
                            }
                            moved_folder_prefixes.push((from_rel_path, to_rel_path.clone()));
                        } else {
                            self.store.upsert_tracked_item(&tracked_from_box_entry(
                                root.id,
                                &entry,
                                &to_rel_path,
                                local_snap.as_ref(),
                                None,
                                Some(&new_parent_id),
                            ))?;
                        }
                        remote_move_count += 1;
                        actions_executed += 1;
                    }
                    Err(BoxApiError::Forbidden { message, .. }) => {
                        if root.sync_mode == SyncMode::BackupUploadOnly {
                            let (sz, mt) = local_snap
                                .as_ref()
                                .map(|s| (s.size, s.mtime_ns))
                                .unwrap_or((0, 0));
                            let warn_msg = format!(
                                "Cannot move/rename '{from_rel_path}' -> '{to_rel_path}' inside read-only Box folder (HTTP 403: {message}). Local backup directory kept untouched."
                            );
                            record_upload_rejection(
                                &self.store,
                                root.id,
                                &to_rel_path,
                                item_type,
                                sz,
                                mt,
                                UploadRejectionReason::Forbidden,
                                "upload_rejected",
                                &warn_msg,
                            )?;
                            uploads_rejected += 1;
                            continue;
                        }
                        self.notify_local_write(root.id);
                        let src = rel_path_to_local_path(root_dir, &from_rel_path);
                        match item_type {
                            ItemType::Folder => {
                                if dst.exists() && !src.exists() {
                                    if let Some(parent) = src.parent() {
                                        fs::create_dir_all(parent)?;
                                    }
                                    rename_with_lock_retry(&dst, &src)?;
                                } else if !src.exists() {
                                    fs::create_dir_all(&src)?;
                                }
                                folder_id_map.insert(from_rel_path.clone(), box_id.clone());
                                reverted_403_folder_prefixes
                                    .push((from_rel_path.clone(), to_rel_path.clone()));
                                let restored_snap = snapshot_single_local_with_inodes(
                                    &src,
                                    &from_rel_path,
                                    trust_inodes,
                                )
                                .ok();
                                if let Ok(remote_folder) =
                                    self.client.get_folder_info(&box_id).await
                                {
                                    let fallback_parent = resolve_parent_box_id(
                                        &from_rel_path,
                                        &root.box_folder_id,
                                        &folder_id_map,
                                    )
                                    .ok();
                                    self.store.upsert_tracked_item(&tracked_from_box_entry(
                                        root.id,
                                        &remote_folder,
                                        &from_rel_path,
                                        restored_snap.as_ref(),
                                        None,
                                        fallback_parent.as_deref(),
                                    ))?;
                                } else if let Some(mut existing) =
                                    self.store.get_tracked_item_by_box_id(&box_id)?
                                {
                                    let now = format_utc(Utc::now());
                                    existing.rel_path = from_rel_path.clone();
                                    if let Some(ref s) = restored_snap {
                                        existing.local_mtime_ns = Some(s.mtime_ns);
                                        existing.local_dev = s.dev;
                                        existing.local_ino = s.ino;
                                    }
                                    existing.sync_state = SyncState::Synced;
                                    existing.last_synced_at = Some(now.clone());
                                    existing.updated_at = now;
                                    self.store.upsert_tracked_item(&existing)?;
                                }
                                let details = serde_json::json!({
                                    "kind": "move_rejected_403",
                                    "sync_root_id": root.id,
                                    "box_id": box_id,
                                    "item_type": "folder",
                                    "from_rel_path": from_rel_path,
                                    "to_rel_path": to_rel_path,
                                    "box_message": message,
                                })
                                .to_string();
                                let _ = self.store.log_activity(&NewActivityEntry {
                                    level: ActivityLevel::Warn,
                                    category: "read_only_restored".to_string(),
                                    sync_root_id: Some(root.id),
                                    box_id: Some(box_id),
                                    rel_path: Some(from_rel_path.clone()),
                                    message: format!(
                                        "Cannot move/rename read-only Box folder '{from_rel_path}' -> '{to_rel_path}' (HTTP 403: {message}); restored folder at '{from_rel_path}'"
                                    ),
                                    details_json: Some(details),
                                });
                                local_move_count += 1;
                                read_only_restored += 1;
                                actions_executed += 1;
                            }
                            ItemType::File => {
                                let remote_entry = self.client.get_file_info(&box_id).await?;
                                let dst_unmodified = dst.exists() && {
                                    let size_ok = local_snap
                                        .as_ref()
                                        .is_some_and(|s| Some(s.size) == remote_entry.size);
                                    let sha_ok = match remote_entry.sha1.as_deref() {
                                        Some(r_sha) => compute_sha1_hex_sync(&dst)
                                            .ok()
                                            .is_some_and(|l_sha| l_sha.eq_ignore_ascii_case(r_sha)),
                                        None => size_ok,
                                    };
                                    size_ok && sha_ok
                                };

                                self.notify_local_write(root.id);
                                if dst_unmodified && !src.exists() {
                                    if let Some(parent) = src.parent() {
                                        fs::create_dir_all(parent)?;
                                    }
                                    rename_with_lock_retry(&dst, &src)?;
                                    let restored_snap = snapshot_single_local_with_inodes(
                                        &src,
                                        &from_rel_path,
                                        trust_inodes,
                                    )
                                    .ok();
                                    let fallback_parent = resolve_parent_box_id(
                                        &from_rel_path,
                                        &root.box_folder_id,
                                        &folder_id_map,
                                    )
                                    .ok();
                                    self.store.upsert_tracked_item(&tracked_from_box_entry(
                                        root.id,
                                        &remote_entry,
                                        &from_rel_path,
                                        restored_snap.as_ref(),
                                        None,
                                        fallback_parent.as_deref(),
                                    ))?;
                                    local_move_count += 1;
                                } else {
                                    // Preserve any modified file at `dst` (and suppress retry if in same 403 dir),
                                    // preserve any newly created file at `src`, and re-download Box's copy to `src`.
                                    if dst.exists()
                                        && to_rel_path != from_rel_path
                                        && parent_rel_of(&to_rel_path)
                                            == parent_rel_of(&from_rel_path)
                                    {
                                        if let Some(ref snap) = local_snap {
                                            let _ = self.store.upsert_rejected_upload(
                                                &NewRejectedUpload {
                                                    sync_root_id: root.id,
                                                    rel_path: to_rel_path.clone(),
                                                    item_type: ItemType::File,
                                                    size: snap.size,
                                                    mtime_ns: snap.mtime_ns,
                                                    reason: UploadRejectionReason::Forbidden,
                                                    message: format!(
                                                        "Local copy '{to_rel_path}' kept untouched after read-only move/rename rejection from '{from_rel_path}'"
                                                    ),
                                                },
                                            );
                                        }
                                    }
                                    if src.exists() {
                                        let ro_rel = unique_readonly_copy_rel_path(
                                            root_dir,
                                            &from_rel_path,
                                            self.policy.effective_date(),
                                            &self.policy.hostname,
                                        );
                                        let ro_path = rel_path_to_local_path(root_dir, &ro_rel);
                                        if let Some(p) = ro_path.parent() {
                                            fs::create_dir_all(p)?;
                                        }
                                        rename_with_lock_retry(&src, &ro_path)?;
                                        if let Ok(ro_snap) = snapshot_single_local_with_inodes(
                                            &ro_path,
                                            &ro_rel,
                                            trust_inodes,
                                        ) {
                                            let _ = self.store.upsert_rejected_upload(
                                                &NewRejectedUpload {
                                                    sync_root_id: root.id,
                                                    rel_path: ro_rel,
                                                    item_type: ItemType::File,
                                                    size: ro_snap.size,
                                                    mtime_ns: ro_snap.mtime_ns,
                                                    reason: UploadRejectionReason::Forbidden,
                                                    message: format!(
                                                        "Preserved local copy inside read-only Box folder for '{from_rel_path}'"
                                                    ),
                                                },
                                            );
                                        }
                                        read_only_preserved += 1;
                                    }

                                    let dl = download_file_resumable(
                                        &self.client,
                                        &self.store,
                                        &DownloadRequest {
                                            sync_root_id: root.id,
                                            box_file_id: &box_id,
                                            rel_path: &from_rel_path,
                                            target_path: &src,
                                            expected_etag: remote_entry.etag.as_deref(),
                                            expected_sha1: remote_entry.sha1.as_deref(),
                                            expected_size: remote_entry.size,
                                            content_modified_at: remote_entry
                                                .effective_modified_at(),
                                        },
                                    )
                                    .await?;
                                    let remote_snap = remote_snapshot_from_entry(
                                        &remote_entry,
                                        &from_rel_path,
                                        dl.size,
                                        Some(dl.sha1_hex.clone()),
                                    );
                                    self.store.upsert_tracked_item(&tracked_from_download(
                                        root.id,
                                        &remote_snap,
                                        &dl,
                                        trust_inodes,
                                    ))?;
                                    downloads += 1;
                                    local_move_count += 1;
                                }

                                recovered_403_box_ids.insert(box_id.clone());
                                let details = serde_json::json!({
                                    "kind": "move_rejected_403",
                                    "sync_root_id": root.id,
                                    "box_id": box_id,
                                    "item_type": "file",
                                    "from_rel_path": from_rel_path,
                                    "to_rel_path": to_rel_path,
                                    "box_message": message,
                                })
                                .to_string();
                                let _ = self.store.log_activity(&NewActivityEntry {
                                    level: ActivityLevel::Warn,
                                    category: "read_only_restored".to_string(),
                                    sync_root_id: Some(root.id),
                                    box_id: Some(box_id),
                                    rel_path: Some(from_rel_path.clone()),
                                    message: format!(
                                        "Cannot move/rename read-only Box file '{from_rel_path}' -> '{to_rel_path}' (HTTP 403: {message}); restored Box version at '{from_rel_path}'"
                                    ),
                                    details_json: Some(details),
                                });
                                read_only_restored += 1;
                                actions_executed += 1;
                            }
                        }
                    }
                    Err(err) => return Err(ReconcileError::Api(err)),
                }
            }
        }

        for action in adopts {
            if let SyncAction::AdoptExisting { remote, local } = action {
                if remote.item_type == ItemType::Folder {
                    folder_id_map.insert(remote.rel_path.clone(), remote.box_id.clone());
                }
                self.store
                    .upsert_tracked_item(&tracked_from_remote_and_local(
                        root.id, &remote, &local,
                    ))?;
                actions_executed += 1;
            }
        }

        for action in large_conflicts {
            if let SyncAction::FlagLargeConflict {
                box_id,
                rel_path,
                remote,
                local_size,
            } = action
            {
                let existing = self.store.get_tracked_item_by_box_id(&box_id)?;
                let mut item = existing.unwrap_or_else(|| TrackedItem {
                    box_id: box_id.clone(),
                    sync_root_id: root.id,
                    parent_box_id: remote.parent_box_id.clone(),
                    item_type: remote.item_type,
                    rel_path: rel_path.clone(),
                    name: remote.name.clone(),
                    size: remote.size as i64,
                    sha1: remote.sha1.clone(),
                    etag: remote.etag.clone(),
                    remote_modified_at: remote.effective_modified_at().map(str::to_string),
                    local_mtime_ns: None,
                    local_dev: None,
                    local_ino: None,
                    sync_state: SyncState::ConflictPendingUser,
                    last_synced_at: None,
                    updated_at: format_utc(Utc::now()),
                });
                item.sync_state = SyncState::ConflictPendingUser;
                item.etag = remote.etag.clone().or(item.etag);
                item.sha1 = remote.sha1.clone().or(item.sha1);
                item.updated_at = format_utc(Utc::now());
                self.store.upsert_tracked_item(&item)?;
                let _ = self.store.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Warn,
                    category: "conflict_pending_user".to_string(),
                    sync_root_id: Some(root.id),
                    box_id: Some(box_id),
                    rel_path: Some(rel_path),
                    message: format!(
                        "Paused large file conflict (local={local_size} B, remote={} B) for user choice",
                        remote.size
                    ),
                    details_json: None,
                });
                large_conflicts_flagged += 1;
                actions_executed += 1;
            }
        }

        // Reconcile queued file transfers with any 403 folder-move reverts or rejected parent folders.
        let mut runnable_transfers = Vec::with_capacity(transfers.len());
        for mut action in transfers {
            match &mut action {
                SyncAction::UploadFileVersion {
                    box_id,
                    rel_path,
                    local,
                    ..
                } => {
                    if recovered_403_box_ids.contains(box_id) {
                        continue;
                    }
                    if let Some((from_pfx, to_pfx)) = reverted_403_folder_prefixes
                        .iter()
                        .find(|(_, to_pfx)| is_strict_descendant_of(rel_path, to_pfx))
                    {
                        if let Some(tail) = rel_path
                            .strip_prefix(to_pfx)
                            .and_then(|s| s.strip_prefix('/'))
                        {
                            let remapped = format!("{from_pfx}/{tail}");
                            *rel_path = remapped.clone();
                            local.rel_path = remapped;
                        }
                    }
                }
                SyncAction::UploadNewFile {
                    rel_path, local, ..
                } => {
                    if let Some((from_pfx, to_pfx)) = reverted_403_folder_prefixes
                        .iter()
                        .find(|(_, to_pfx)| is_strict_descendant_of(rel_path, to_pfx))
                    {
                        if let Some(tail) = rel_path
                            .strip_prefix(to_pfx)
                            .and_then(|s| s.strip_prefix('/'))
                        {
                            let remapped = format!("{from_pfx}/{tail}");
                            *rel_path = remapped.clone();
                            local.rel_path = remapped;
                        }
                    }
                    if let Some((anc_pfx, anc_reason, _)) = rejected_folder_prefixes
                        .iter()
                        .find(|(pfx, _, _)| is_strict_descendant_of(rel_path, pfx))
                    {
                        let msg = format!(
                            "Skipped uploading '{rel_path}' because parent folder '{anc_pfx}' was rejected ({})",
                            anc_reason.short_label()
                        );
                        self.store.upsert_rejected_upload(&NewRejectedUpload {
                            sync_root_id: root.id,
                            rel_path: rel_path.clone(),
                            item_type: ItemType::File,
                            size: local.size,
                            mtime_ns: local.mtime_ns,
                            reason: *anc_reason,
                            message: msg,
                        })?;
                        uploads_rejected += 1;
                        continue;
                    }
                }
                SyncAction::DownloadFile { ref remote }
                    if check_windows_incompatible_remote_path(
                        &self.store,
                        root.id,
                        &remote.box_id,
                        &remote.rel_path,
                        self.enforce_windows_filename_rules,
                    ) =>
                {
                    continue;
                }
                _ => {}
            }
            runnable_transfers.push(action);
        }

        // Execute file transfers via Two-Lane Executor using lazy on-demand future construction
        // and streaming result tallying so multi-million-file syncs keep at most O(workers)
        // futures in RAM instead of pre-allocating gigabytes of unpolled async state machines.
        let total_transfers = runnable_transfers.len();
        let completed_transfers = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let shared_folder_map = Arc::new(folder_id_map);
        let shared_root_box_folder_id: Arc<str> = Arc::from(root.box_folder_id.as_str());
        let shared_root_dir: Arc<Path> = Arc::from(root_dir);
        let shared_transfer_cfg = Arc::new(self.transfer_config.clone());
        let shared_policy = Arc::new(self.policy.clone());
        let root_id = root.id;
        let root_sync_mode = root.sync_mode;

        let lane_items = runnable_transfers.into_iter().map(|action| {
            let lane = match &action {
                SyncAction::UploadNewFile { local, .. }
                | SyncAction::UploadFileVersion { local, .. } => {
                    self.executor.lane_for_size(local.size)
                }
                SyncAction::DownloadFile { remote } => self.executor.lane_for_size(remote.size),
                SyncAction::ResolveSmallConflict { remote, .. } => {
                    self.executor.lane_for_size(remote.size)
                }
                _ => TransferLane::Fast,
            };
            (lane, action)
        });

        let mut saw_cancelled = false;
        let mut first_fatal_err: Option<ReconcileError> = None;
        self.executor
            .execute_all_lazy_streaming_cancellable(
                lane_items,
                |action| {
                    let action_label = match &action {
                        SyncAction::UploadNewFile { rel_path, .. }
                        | SyncAction::UploadFileVersion { rel_path, .. } => {
                            format!("Uploading {rel_path}")
                        }
                        SyncAction::DownloadFile { remote } => {
                            format!("Downloading {}", remote.rel_path)
                        }
                        SyncAction::ResolveSmallConflict { rel_path, .. } => {
                            format!("Resolving {rel_path}")
                        }
                        _ => "Syncing file".to_string(),
                    };

                    let client = self.client.clone();
                    let store = Arc::clone(&self.store);
                    let transfer_cfg = Arc::clone(&shared_transfer_cfg);
                    let policy = Arc::clone(&shared_policy);
                    let root_box_folder_id = Arc::clone(&shared_root_box_folder_id);
                    let root_dir_c = Arc::clone(&shared_root_dir);
                    let folder_map_snapshot = Arc::clone(&shared_folder_map);
                    let cancel_c = cancel.cloned();
                    let progress_c = progress.cloned();
                    let done_ctr = Arc::clone(&completed_transfers);
                    let local_write_hook = self.local_write_hook.clone();

                    async move {
                        if cancel_c.as_ref().is_some_and(CancelSignal::is_cancelled) {
                            return Err(ReconcileError::Cancelled);
                        }
                        let out = execute_single_transfer_action(
                            &client,
                            &store,
                            &transfer_cfg,
                            &policy,
                            root_id,
                            root_sync_mode,
                            &root_box_folder_id,
                            &root_dir_c,
                            &folder_map_snapshot,
                            trust_inodes,
                            local_write_hook.as_ref(),
                            action,
                        )
                        .await;
                        let done_now = done_ctr.fetch_add(1, Ordering::Relaxed) + 1;
                        emit_progress(
                            progress_c.as_ref(),
                            format!("{action_label} ({done_now}/{total_transfers})"),
                            Some(done_now),
                            Some(total_transfers),
                        );
                        out
                    }
                },
                cancel,
                || ReconcileError::Cancelled,
                |res| match res {
                    Err(ReconcileError::Cancelled) => {
                        saw_cancelled = true;
                    }
                    Err(err) => {
                        if first_fatal_err.is_none() {
                            first_fatal_err = Some(err);
                        }
                    }
                    Ok(TransferOutcomeKind::Uploaded) => {
                        uploads += 1;
                        actions_executed += 1;
                    }
                    Ok(TransferOutcomeKind::Downloaded) => {
                        downloads += 1;
                        actions_executed += 1;
                    }
                    Ok(TransferOutcomeKind::SmallConflictResolved { uploaded_copy }) => {
                        small_conflicts_resolved += 1;
                        downloads += 1;
                        if uploaded_copy {
                            uploads += 1;
                        } else {
                            uploads_rejected += 1;
                        }
                        actions_executed += 1;
                    }
                    Ok(TransferOutcomeKind::LargeConflictFlagged) => {
                        large_conflicts_flagged += 1;
                        actions_executed += 1;
                    }
                    Ok(TransferOutcomeKind::ReadOnlyPreserved) => {
                        read_only_preserved += 1;
                        downloads += 1;
                        actions_executed += 1;
                    }
                    Ok(TransferOutcomeKind::UploadRejected) => {
                        uploads_rejected += 1;
                    }
                    Ok(TransferOutcomeKind::AdoptedExisting) => {
                        actions_executed += 1;
                    }
                    Ok(TransferOutcomeKind::SkippedTransientLocal) => {}
                },
            )
            .await;
        if saw_cancelled || cancel.is_some_and(CancelSignal::is_cancelled) {
            return Err(ReconcileError::Cancelled);
        }
        if let Some(err) = first_fatal_err {
            return Err(err);
        }

        // Deletions: deepest paths first so child deletions precede parent folder deletions.
        delete_locals.sort_by(|a, b| match (a, b) {
            (
                SyncAction::DeleteLocal { rel_path: pa, .. },
                SyncAction::DeleteLocal { rel_path: pb, .. },
            ) => path_depth(pb).cmp(&path_depth(pa)).then_with(|| pb.cmp(pa)),
            _ => std::cmp::Ordering::Equal,
        });
        let total_local_deletes = delete_locals.len();
        if total_local_deletes > 0 {
            self.notify_local_write(root.id);
        }
        for (idx, action) in delete_locals.into_iter().enumerate() {
            check_cancelled(cancel)?;
            if let SyncAction::DeleteLocal {
                box_id, rel_path, ..
            } = action
            {
                if total_local_deletes > 1 {
                    emit_progress(
                        progress,
                        format!(
                            "Removing local item ({}/{total_local_deletes}): {rel_path}",
                            idx + 1
                        ),
                        Some(idx + 1),
                        Some(total_local_deletes),
                    );
                }
                let target = rel_path_to_local_path(root_dir, &rel_path);
                unlink_local_path(&target)?;
                self.store.delete_tracked_item(&box_id)?;
                local_delete_count += 1;
                actions_executed += 1;
            }
        }

        if !delete_remotes.is_empty() {
            check_cancelled(cancel)?;
            // Re-verify .openboxsync-root (or detached backup marker) UUID immediately before propagating any deletions to Box.
            self.verify_sync_root_marker(root, root_dir)?;

            // Recursive folder-delete fast path: when an entire folder tree (`>= 2` descendant
            // items in `delete_remotes`) has zero non-delete actions, zero exclusion rules, zero
            // nested OnlineOnly carve-outs, and 100% of its tracked items are being deleted,
            // send ONE `DELETE /2.0/folders/{id}?recursive=true` call (moving the whole folder
            // cleanly to Box Trash in a single API request instead of N per-file deletes).
            // If Box returns `403 Forbidden`, fall back cleanly to the per-item loop so read-only
            // folder & file restoration runs unchanged.
            let mut protected_prefixes: Vec<String> = Vec::new();
            if let Ok(excls) = self.store.list_exclusion_rules(root.id) {
                for ex in excls {
                    if ex.rule_type == ExclusionRuleType::RelPath {
                        let norm = normalize_rel_path(&ex.pattern);
                        if !norm.is_empty() {
                            protected_prefixes.push(norm);
                        }
                    }
                }
            }
            if let Ok(nested) = self.collect_nested_online_only_rel_prefixes(root, root_dir) {
                protected_prefixes.extend(nested);
            }
            let delete_remote_ids: HashSet<String> = delete_remotes
                .iter()
                .filter_map(|a| match a {
                    SyncAction::DeleteRemote { box_id, .. } => Some(box_id.clone()),
                    _ => None,
                })
                .collect();

            // Collect candidate folder deletes shallowest-first.
            let mut folder_candidates: Vec<(String, String, Option<String>)> = delete_remotes
                .iter()
                .filter_map(|a| match a {
                    SyncAction::DeleteRemote {
                        box_id,
                        rel_path,
                        item_type: ItemType::Folder,
                        etag,
                    } => Some((box_id.clone(), rel_path.clone(), etag.clone())),
                    _ => None,
                })
                .collect();
            folder_candidates.sort_by(|a, b| {
                path_depth(&a.1)
                    .cmp(&path_depth(&b.1))
                    .then_with(|| a.1.cmp(&b.1))
            });

            let mut recursively_deleted_prefixes: Vec<String> = Vec::new();
            for (folder_box_id, folder_rel, folder_etag) in folder_candidates {
                check_cancelled(cancel)?;
                if is_equal_or_under_any_prefix(&folder_rel, &recursively_deleted_prefixes) {
                    continue;
                }
                let prefix_slash = format!("{folder_rel}/");
                let descendant_count = delete_remotes
                    .iter()
                    .filter(|a| match a {
                        SyncAction::DeleteRemote { rel_path, .. } => {
                            rel_path.starts_with(&prefix_slash)
                        }
                        _ => false,
                    })
                    .count();
                if descendant_count < 2 {
                    continue;
                }
                let has_non_delete_under = non_delete_rel_paths
                    .iter()
                    .any(|p| p == &folder_rel || p.starts_with(&prefix_slash));
                if has_non_delete_under {
                    continue;
                }
                let has_protected_under = protected_prefixes
                    .iter()
                    .any(|p| p == &folder_rel || p.starts_with(&prefix_slash));
                if has_protected_under {
                    continue;
                }
                let tracked_under = self
                    .store
                    .list_tracked_items_under_prefix(root.id, &folder_rel)
                    .unwrap_or_default();
                let all_tracked_deleted = tracked_under
                    .iter()
                    .all(|t| delete_remote_ids.contains(&t.box_id));
                if !all_tracked_deleted {
                    continue;
                }

                emit_progress(
                    progress,
                    format!(
                        "Deleting folder on Box ({} items): {folder_rel}",
                        descendant_count + 1
                    ),
                    None,
                    None,
                );
                match self
                    .client
                    .delete_folder(&folder_box_id, true, folder_etag.as_deref())
                    .await
                {
                    Ok(()) | Err(BoxApiError::NotFound(_)) => {
                        let _ = self.store.deselect_subtree(root.id, &folder_rel)?;
                        let _ = self.store.delete_tracked_item(&folder_box_id)?;
                        remote_delete_count += descendant_count + 1;
                        actions_executed += descendant_count + 1;
                        recursively_deleted_prefixes.push(folder_rel);
                    }
                    Err(BoxApiError::Forbidden { .. }) => {
                        // Fall through to the per-item loop below so read-only restoration runs cleanly.
                    }
                    Err(err) => return Err(ReconcileError::Api(err)),
                }
            }

            if !recursively_deleted_prefixes.is_empty() {
                delete_remotes.retain(|a| match a {
                    SyncAction::DeleteRemote { rel_path, .. } => {
                        !is_equal_or_under_any_prefix(rel_path, &recursively_deleted_prefixes)
                    }
                    _ => true,
                });
            }

            delete_remotes.sort_by(|a, b| match (a, b) {
                (
                    SyncAction::DeleteRemote { rel_path: pa, .. },
                    SyncAction::DeleteRemote { rel_path: pb, .. },
                ) => path_depth(pb).cmp(&path_depth(pa)).then_with(|| pb.cmp(pa)),
                _ => std::cmp::Ordering::Equal,
            });
            let total_remote_deletes = delete_remotes.len();
            for (idx, action) in delete_remotes.into_iter().enumerate() {
                check_cancelled(cancel)?;
                if let SyncAction::DeleteRemote {
                    box_id,
                    rel_path,
                    item_type,
                    etag,
                } = action
                {
                    emit_progress(
                        progress,
                        format!(
                            "Deleting on Box ({}/{total_remote_deletes}): {rel_path}",
                            idx + 1
                        ),
                        Some(idx + 1),
                        Some(total_remote_deletes),
                    );
                    let res = match item_type {
                        ItemType::File => self.client.delete_file(&box_id, etag.as_deref()).await,
                        ItemType::Folder => {
                            self.client
                                .delete_folder(&box_id, true, etag.as_deref())
                                .await
                        }
                    };
                    match res {
                        Ok(()) | Err(BoxApiError::NotFound(_)) => {
                            self.store.delete_tracked_item(&box_id)?;
                            remote_delete_count += 1;
                            actions_executed += 1;
                        }
                        Err(BoxApiError::Forbidden { message, .. }) => {
                            if root.sync_mode == SyncMode::BackupUploadOnly {
                                self.store.delete_tracked_item(&box_id)?;
                                let _ = self.store.log_activity(&NewActivityEntry {
                                    level: ActivityLevel::Warn,
                                    category: "upload_rejected".to_string(),
                                    sync_root_id: Some(root.id),
                                    box_id: Some(box_id),
                                    rel_path: Some(rel_path.clone()),
                                    message: format!(
                                        "Cannot delete '{rel_path}' in read-only Box folder (HTTP 403: {message}); local backup directory left untouched"
                                    ),
                                    details_json: None,
                                });
                                uploads_rejected += 1;
                                continue;
                            }
                            self.notify_local_write(root.id);
                            match item_type {
                                ItemType::File => {
                                    let remote_entry = self.client.get_file_info(&box_id).await?;
                                    let target_path = rel_path_to_local_path(root_dir, &rel_path);
                                    if target_path.exists() {
                                        let ro_rel = unique_readonly_copy_rel_path(
                                            root_dir,
                                            &rel_path,
                                            self.policy.effective_date(),
                                            &self.policy.hostname,
                                        );
                                        let ro_path = rel_path_to_local_path(root_dir, &ro_rel);
                                        if let Some(p) = ro_path.parent() {
                                            fs::create_dir_all(p)?;
                                        }
                                        rename_with_lock_retry(&target_path, &ro_path)?;
                                        if let Ok(ro_snap) = snapshot_single_local_with_inodes(
                                            &ro_path,
                                            &ro_rel,
                                            trust_inodes,
                                        ) {
                                            let _ =
                                            self.store.upsert_rejected_upload(&NewRejectedUpload {
                                                sync_root_id: root.id,
                                                rel_path: ro_rel,
                                                item_type: ItemType::File,
                                                size: ro_snap.size,
                                                mtime_ns: ro_snap.mtime_ns,
                                                reason: UploadRejectionReason::Forbidden,
                                                message: format!(
                                                    "Preserved local file before restoring read-only Box file '{rel_path}'"
                                                ),
                                            });
                                        }
                                        read_only_preserved += 1;
                                    }

                                    let dl = download_file_resumable(
                                        &self.client,
                                        &self.store,
                                        &DownloadRequest {
                                            sync_root_id: root.id,
                                            box_file_id: &box_id,
                                            rel_path: &rel_path,
                                            target_path: &target_path,
                                            expected_etag: remote_entry.etag.as_deref(),
                                            expected_sha1: remote_entry.sha1.as_deref(),
                                            expected_size: remote_entry.size,
                                            content_modified_at: remote_entry
                                                .effective_modified_at(),
                                        },
                                    )
                                    .await?;
                                    let remote_snap = remote_snapshot_from_entry(
                                        &remote_entry,
                                        &rel_path,
                                        dl.size,
                                        Some(dl.sha1_hex.clone()),
                                    );
                                    self.store.upsert_tracked_item(&tracked_from_download(
                                        root.id,
                                        &remote_snap,
                                        &dl,
                                        trust_inodes,
                                    ))?;
                                    let _ = self.store.log_activity(&NewActivityEntry {
                                    level: ActivityLevel::Warn,
                                    category: "read_only_restored".to_string(),
                                    sync_root_id: Some(root.id),
                                    box_id: Some(box_id),
                                    rel_path: Some(rel_path.clone()),
                                    message: format!(
                                        "Cannot delete '{rel_path}' in read-only Box folder (HTTP 403: {message}); restored file from Box"
                                    ),
                                    details_json: None,
                                });
                                    downloads += 1;
                                    read_only_restored += 1;
                                    actions_executed += 1;
                                }
                                ItemType::Folder => {
                                    let target_path = rel_path_to_local_path(root_dir, &rel_path);
                                    fs::create_dir_all(&target_path)?;
                                    let snap = snapshot_single_local_with_inodes(
                                        &target_path,
                                        &rel_path,
                                        trust_inodes,
                                    )
                                    .ok();
                                    match self.client.get_folder_info(&box_id).await {
                                        Ok(remote_folder) => {
                                            let fallback_parent = resolve_parent_box_id(
                                                &rel_path,
                                                &root.box_folder_id,
                                                &shared_folder_map,
                                            )
                                            .ok();
                                            self.store.upsert_tracked_item(
                                                &tracked_from_box_entry(
                                                    root.id,
                                                    &remote_folder,
                                                    &rel_path,
                                                    snap.as_ref(),
                                                    None,
                                                    fallback_parent.as_deref(),
                                                ),
                                            )?;
                                        }
                                        Err(BoxApiError::NotFound(_)) => {
                                            self.store.delete_tracked_item(&box_id)?;
                                        }
                                        Err(_) => {
                                            if let Some(mut existing) =
                                                self.store.get_tracked_item_by_box_id(&box_id)?
                                            {
                                                let now = format_utc(Utc::now());
                                                if let Some(ref s) = snap {
                                                    existing.local_mtime_ns = Some(s.mtime_ns);
                                                    existing.local_dev = s.dev;
                                                    existing.local_ino = s.ino;
                                                }
                                                existing.sync_state = SyncState::Synced;
                                                existing.last_synced_at = Some(now.clone());
                                                existing.updated_at = now;
                                                self.store.upsert_tracked_item(&existing)?;
                                            }
                                        }
                                    }
                                    let _ = self.store.log_activity(&NewActivityEntry {
                                    level: ActivityLevel::Warn,
                                    category: "read_only_restored".to_string(),
                                    sync_root_id: Some(root.id),
                                    box_id: Some(box_id),
                                    rel_path: Some(rel_path.clone()),
                                    message: format!(
                                        "Cannot delete folder '{rel_path}' in read-only Box folder (HTTP 403: {message}); restored folder locally"
                                    ),
                                    details_json: None,
                                });
                                    local_move_count += 1;
                                    read_only_restored += 1;
                                    actions_executed += 1;
                                }
                            }
                        }
                        Err(e) => return Err(ReconcileError::Api(e)),
                    }
                }
            }
        }

        Ok(SyncRunReport::Completed {
            actions_executed,
            uploads,
            downloads,
            remote_moves: remote_move_count,
            local_moves: local_move_count,
            remote_deletes: remote_delete_count,
            local_deletes: local_delete_count,
            small_conflicts_resolved,
            large_conflicts_flagged,
            read_only_preserved,
            read_only_restored,
            uploads_rejected,
            case_collisions_skipped,
        })
    }

    /// Resolves a `ConflictPendingUser` (`>= 500 MB`) item according to the user's decision.
    pub async fn resolve_large_conflict(
        &self,
        root: &SyncRoot,
        box_id: &str,
        choice: ConflictResolutionChoice,
    ) -> Result<TrackedItem, ReconcileError> {
        if root.sync_mode == SyncMode::BackupUploadOnly
            && choice != ConflictResolutionChoice::KeepLocal
        {
            return Err(ReconcileError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "read-only backup roots only allow KeepLocal conflict resolution so local files are never modified",
            )));
        }
        let root_dir = effective_sync_root_path(root).to_path_buf();
        self.verify_sync_root_marker(root, &root_dir)?;
        let trust_inodes = self.root_supports_posix_inodes(&root_dir);

        let item = self
            .store
            .get_tracked_item_by_box_id(box_id)?
            .ok_or_else(|| ReconcileError::TrackedItemNotFound(box_id.to_string()))?;

        let local_path = root_dir.join(&item.rel_path);
        let remote_entry = self.client.get_file_info(box_id).await?;
        let parent_id = remote_entry
            .parent
            .as_ref()
            .map(|p| p.id.clone())
            .or_else(|| item.parent_box_id.clone())
            .unwrap_or_else(|| root.box_folder_id.clone());

        let updated = match choice {
            ConflictResolutionChoice::KeepLocal => {
                let mtime_rfc = local_mtime_rfc3339(&local_path);
                let up = upload_file_smart(
                    &self.client,
                    &self.store,
                    &UploadRequest {
                        sync_root_id: root.id,
                        rel_path: &item.rel_path,
                        parent_folder_id: &parent_id,
                        existing_file_id: Some(box_id),
                        if_match_etag: remote_entry.etag.as_deref(),
                        local_path: &local_path,
                        content_modified_at: mtime_rfc.as_deref(),
                    },
                    &self.transfer_config,
                )
                .await?;
                let _ = self.store.delete_rejected_upload(root.id, &item.rel_path);
                let local_snap =
                    snapshot_single_local_with_inodes(&local_path, &item.rel_path, trust_inodes)
                        .ok();
                tracked_from_box_entry(
                    root.id,
                    &up.entry,
                    &item.rel_path,
                    local_snap.as_ref(),
                    Some(up.file_sha1_hex),
                    Some(&parent_id),
                )
            }
            ConflictResolutionChoice::KeepBox => {
                self.notify_local_write(root.id);
                let dl = download_file_resumable(
                    &self.client,
                    &self.store,
                    &DownloadRequest {
                        sync_root_id: root.id,
                        box_file_id: box_id,
                        rel_path: &item.rel_path,
                        target_path: &local_path,
                        expected_etag: remote_entry.etag.as_deref(),
                        expected_sha1: remote_entry.sha1.as_deref(),
                        expected_size: remote_entry.size,
                        content_modified_at: remote_entry.effective_modified_at(),
                    },
                )
                .await?;
                let _ = self.store.delete_rejected_upload(root.id, &item.rel_path);
                let remote_snap = remote_snapshot_from_entry(
                    &remote_entry,
                    &item.rel_path,
                    dl.size,
                    Some(dl.sha1_hex.clone()),
                );
                tracked_from_download(root.id, &remote_snap, &dl, trust_inodes)
            }
            ConflictResolutionChoice::KeepBoth => {
                self.notify_local_write(root.id);
                let conflict_rel = unique_conflict_rel_path(
                    &root_dir,
                    &self.store,
                    root.id,
                    &item.rel_path,
                    self.policy.effective_date(),
                    &self.policy.hostname,
                );
                let conflict_path = root_dir.join(&conflict_rel);
                if local_path.exists() {
                    rename_with_lock_retry(&local_path, &conflict_path)?;
                }

                let dl = download_file_resumable(
                    &self.client,
                    &self.store,
                    &DownloadRequest {
                        sync_root_id: root.id,
                        box_file_id: box_id,
                        rel_path: &item.rel_path,
                        target_path: &local_path,
                        expected_etag: remote_entry.etag.as_deref(),
                        expected_sha1: remote_entry.sha1.as_deref(),
                        expected_size: remote_entry.size,
                        content_modified_at: remote_entry.effective_modified_at(),
                    },
                )
                .await?;

                if conflict_path.exists() {
                    let conflict_mtime_rfc = local_mtime_rfc3339(&conflict_path);
                    let up_res = upload_file_smart(
                        &self.client,
                        &self.store,
                        &UploadRequest {
                            sync_root_id: root.id,
                            rel_path: &conflict_rel,
                            parent_folder_id: &parent_id,
                            existing_file_id: None,
                            if_match_etag: None,
                            local_path: &conflict_path,
                            content_modified_at: conflict_mtime_rfc.as_deref(),
                        },
                        &self.transfer_config,
                    )
                    .await;
                    let c_snap = snapshot_single_local_with_inodes(
                        &conflict_path,
                        &conflict_rel,
                        trust_inodes,
                    )
                    .ok();
                    match up_res {
                        Ok(up) => {
                            let _ = self.store.delete_rejected_upload(root.id, &conflict_rel);
                            self.store.upsert_tracked_item(&tracked_from_box_entry(
                                root.id,
                                &up.entry,
                                &conflict_rel,
                                c_snap.as_ref(),
                                Some(up.file_sha1_hex),
                                Some(&parent_id),
                            ))?;
                        }
                        Err(TransferError::Api(BoxApiError::Forbidden { message, .. })) => {
                            let (sz, mt) = c_snap
                                .as_ref()
                                .map(|s| (s.size, s.mtime_ns))
                                .unwrap_or((0, 0));
                            let warn_msg = format!(
                                "Saved local conflicted copy '{conflict_rel}' locally, but Box folder is read-only (HTTP 403: {message})"
                            );
                            record_upload_rejection(
                                &self.store,
                                root.id,
                                &conflict_rel,
                                ItemType::File,
                                sz,
                                mt,
                                UploadRejectionReason::Forbidden,
                                "upload_rejected",
                                &warn_msg,
                            )?;
                        }
                        Err(TransferError::Api(BoxApiError::FileSizeLimitExceeded {
                            status,
                            message,
                            ..
                        })) => {
                            let (sz, mt) = c_snap
                                .as_ref()
                                .map(|s| (s.size, s.mtime_ns))
                                .unwrap_or((0, 0));
                            let warn_msg = format!(
                                "Saved local conflicted copy '{conflict_rel}' locally, but it exceeds Box file size limit (HTTP {status}: {message})"
                            );
                            record_upload_rejection(
                                &self.store,
                                root.id,
                                &conflict_rel,
                                ItemType::File,
                                sz,
                                mt,
                                UploadRejectionReason::FileSizeLimitExceeded,
                                "upload_rejected",
                                &warn_msg,
                            )?;
                        }
                        Err(TransferError::Api(BoxApiError::StorageQuotaExceeded {
                            status,
                            message,
                            ..
                        })) => {
                            let (sz, mt) = c_snap
                                .as_ref()
                                .map(|s| (s.size, s.mtime_ns))
                                .unwrap_or((0, 0));
                            let warn_msg = format!(
                                "Saved local conflicted copy '{conflict_rel}' locally, but Box storage quota is full (HTTP {status}: {message})"
                            );
                            record_upload_rejection(
                                &self.store,
                                root.id,
                                &conflict_rel,
                                ItemType::File,
                                sz,
                                mt,
                                UploadRejectionReason::StorageQuotaExceeded,
                                "upload_rejected",
                                &warn_msg,
                            )?;
                        }
                        Err(TransferError::Api(BoxApiError::Conflict { message, .. })) => {
                            let (sz, mt) = c_snap
                                .as_ref()
                                .map(|s| (s.size, s.mtime_ns))
                                .unwrap_or((0, 0));
                            let warn_msg = format!(
                                "Saved local conflicted copy '{conflict_rel}' locally, but name conflicts on Box (HTTP 409: {message})"
                            );
                            record_upload_rejection(
                                &self.store,
                                root.id,
                                &conflict_rel,
                                ItemType::File,
                                sz,
                                mt,
                                UploadRejectionReason::NameConflict,
                                "name_conflict",
                                &warn_msg,
                            )?;
                        }
                        Err(err) => return Err(ReconcileError::Transfer(err)),
                    }
                }

                let remote_snap = remote_snapshot_from_entry(
                    &remote_entry,
                    &item.rel_path,
                    dl.size,
                    Some(dl.sha1_hex.clone()),
                );
                tracked_from_download(root.id, &remote_snap, &dl, trust_inodes)
            }
        };

        self.store.upsert_tracked_item(&updated)?;
        Ok(updated)
    }

    /// Strict Dropbox-style folder/file deselect:
    /// checks for unsynced local edits first (`AbortIfDirty` / `UploadDirtyThenRemove` / `DiscardLocalEdits`),
    /// deletes clean local copies directly from Linux disk (never Trash and never touching Box),
    /// records an exclusion rule, removes SQLite rows, and reclaims DB pages via `incremental_vacuum`.
    pub async fn deselect_subtree_strict(
        &self,
        root: &SyncRoot,
        rel_path_prefix: &str,
        dirty_policy: DeselectDirtyPolicy,
    ) -> Result<DeselectReport, ReconcileError> {
        let trimmed = normalize_rel_path(rel_path_prefix);
        if trimmed.is_empty() {
            return Err(ReconcileError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot deselect empty subtree prefix; use deselect_root_strict",
            )));
        }

        let root_dir = effective_sync_root_path(root).to_path_buf();
        self.verify_sync_root_marker(root, &root_dir)?;

        let tracked = self
            .store
            .list_tracked_items_under_prefix(root.id, &trimmed)?;
        let tracked_by_rel: HashMap<&str, &TrackedItem> =
            tracked.iter().map(|t| (t.rel_path.as_str(), t)).collect();
        let mut known_tracked_rels: HashSet<String> =
            tracked.iter().map(|t| t.rel_path.clone()).collect();
        let parent_rel = parent_rel_of(&trimmed);
        let parent_box_id = if parent_rel.is_empty() {
            Some(root.box_folder_id.clone())
        } else {
            self.store
                .get_tracked_item_by_rel_path(root.id, parent_rel)?
                .map(|t| t.box_id)
        };
        if let Some(pid) = parent_box_id {
            for sib in self
                .store
                .list_direct_tracked_children(root.id, &pid, parent_rel)?
            {
                known_tracked_rels.insert(sib.rel_path);
            }
        }

        let target_path = root_dir.join(&trimmed);
        let mut dirty_files: Vec<(String, Option<&TrackedItem>)> = Vec::new();

        if let Ok(meta) = fs::symlink_metadata(&target_path) {
            if meta.is_file() {
                if is_path_dirty_for_deselect(
                    &target_path,
                    &meta,
                    tracked_by_rel.get(trimmed.as_str()).copied(),
                ) {
                    dirty_files.push((
                        trimmed.clone(),
                        tracked_by_rel.get(trimmed.as_str()).copied(),
                    ));
                }
            } else if meta.is_dir() {
                let global_ignore = self.store.load_global_ignore_config()?;
                let exclusions: Vec<_> = self
                    .store
                    .list_exclusion_rules(root.id)?
                    .into_iter()
                    .filter(|r| {
                        !(r.rule_type == ExclusionRuleType::RelPath
                            && normalize_rel_path(&r.pattern) == trimmed)
                    })
                    .collect();
                let ignore = IgnoreFilter::load_from_root_with_global(
                    &root_dir,
                    &global_ignore,
                    &exclusions,
                );
                let scan_out = scan_local_subtree_checked(
                    &root_dir,
                    &trimmed,
                    &ignore,
                    Some(&known_tracked_rels),
                    true,
                )?;
                let mut seen_dirty: HashSet<String> = HashSet::new();
                for l in scan_out.entries {
                    if l.item_type != ItemType::File {
                        continue;
                    }
                    let full_path = root_dir.join(&l.rel_path);
                    let base_opt = tracked_by_rel.get(l.rel_path.as_str()).copied();
                    if is_snapshot_dirty_for_deselect(
                        &full_path,
                        l.size,
                        Some(l.mtime_ns),
                        base_opt,
                    ) && seen_dirty.insert(l.rel_path.clone())
                    {
                        dirty_files.push((l.rel_path, base_opt));
                    }
                }
                for col_rel in collect_case_collision_dirty_files(
                    &root_dir,
                    &ignore,
                    &scan_out.case_collisions,
                )? {
                    if seen_dirty.insert(col_rel.clone()) {
                        let base_opt = tracked_by_rel.get(col_rel.as_str()).copied();
                        dirty_files.push((col_rel, base_opt));
                    }
                }
            }
        }

        if !dirty_files.is_empty() {
            match dirty_policy {
                DeselectDirtyPolicy::AbortIfDirty => {
                    return Err(ReconcileError::DirtyLocalEdits {
                        rel_path_prefix: trimmed,
                        dirty_paths: dirty_files.into_iter().map(|(p, _)| p).collect(),
                    });
                }
                DeselectDirtyPolicy::UploadDirtyThenRemove => {
                    let all_tracked = self.store.list_tracked_items_for_root(root.id)?;
                    self.upload_dirty_files_before_deselect(
                        root,
                        &root_dir,
                        &all_tracked,
                        dirty_files,
                    )
                    .await?;
                }
                DeselectDirtyPolicy::DiscardLocalEdits => {}
            }
        }

        // Record exclusion rule BEFORE unlinking so any concurrent watcher event ignores the path
        // immediately (rolling back only if a newly-added rule fails before unlink).
        let already_had_rel_rule = self.store.list_exclusion_rules(root.id)?.iter().any(|r| {
            r.rule_type == ExclusionRuleType::RelPath && normalize_rel_path(&r.pattern) == trimmed
        });
        if !already_had_rel_rule {
            self.store
                .add_exclusion_rule(root.id, ExclusionRuleType::RelPath, &trimmed)?;
        }

        // Unlink clean local copies directly (never Trash, never Box DELETE, never crossing FUSE mounts,
        // and NEVER unlinking inside read-only BackupUploadOnly roots).
        if root.sync_mode != SyncMode::BackupUploadOnly {
            if let Err(err) = unlink_local_path(&target_path) {
                if !already_had_rel_rule {
                    let _ = self.store.remove_exclusion_rule_by_key(
                        root.id,
                        ExclusionRuleType::RelPath,
                        &trimmed,
                    );
                }
                return Err(err.into());
            }
        }

        let report = self.store.deselect_subtree(root.id, &trimmed)?;
        Ok(report)
    }

    /// Strict Dropbox-style full sync root deselect:
    /// checks for unsynced local edits first (`AbortIfDirty` / `UploadDirtyThenRemove` / `DiscardLocalEdits`),
    /// optionally deletes clean local files directly from Linux disk (never Trash, never touching Box),
    /// removes the `sync_roots` row (cascading `tracked_items`), and runs `PRAGMA incremental_vacuum`.
    pub async fn deselect_root_strict(
        &self,
        root: &SyncRoot,
        dirty_policy: DeselectDirtyPolicy,
        delete_local_files: bool,
    ) -> Result<DeselectReport, ReconcileError> {
        let effective_delete_local =
            delete_local_files && root.sync_mode != SyncMode::BackupUploadOnly;
        let root_dir = effective_sync_root_path(root).to_path_buf();
        if effective_delete_local && root_dir.is_dir() {
            self.verify_sync_root_marker(root, &root_dir)?;

            let tracked = self.store.list_tracked_items_for_root(root.id)?;
            let tracked_by_rel: HashMap<&str, &TrackedItem> =
                tracked.iter().map(|t| (t.rel_path.as_str(), t)).collect();
            let known_tracked_rels: HashSet<String> =
                tracked.iter().map(|t| t.rel_path.clone()).collect();

            let ignore = self.store.load_root_ignore_filter(root.id, &root_dir)?;
            let scan_out =
                scan_local_tree_checked(&root_dir, &ignore, Some(&known_tracked_rels), true)?;
            let mut dirty_files: Vec<(String, Option<&TrackedItem>)> = Vec::new();
            let mut seen_dirty: HashSet<String> = HashSet::new();
            for l in scan_out.entries {
                if l.item_type != ItemType::File {
                    continue;
                }
                let full_path = root_dir.join(&l.rel_path);
                let base_opt = tracked_by_rel.get(l.rel_path.as_str()).copied();
                if is_snapshot_dirty_for_deselect(&full_path, l.size, Some(l.mtime_ns), base_opt)
                    && seen_dirty.insert(l.rel_path.clone())
                {
                    dirty_files.push((l.rel_path, base_opt));
                }
            }
            for col_rel in
                collect_case_collision_dirty_files(&root_dir, &ignore, &scan_out.case_collisions)?
            {
                if seen_dirty.insert(col_rel.clone()) {
                    let base_opt = tracked_by_rel.get(col_rel.as_str()).copied();
                    dirty_files.push((col_rel, base_opt));
                }
            }

            if !dirty_files.is_empty() {
                match dirty_policy {
                    DeselectDirtyPolicy::AbortIfDirty => {
                        return Err(ReconcileError::DirtyLocalEdits {
                            rel_path_prefix: root.name.clone(),
                            dirty_paths: dirty_files.into_iter().map(|(p, _)| p).collect(),
                        });
                    }
                    DeselectDirtyPolicy::UploadDirtyThenRemove => {
                        self.upload_dirty_files_before_deselect(
                            root,
                            &root_dir,
                            &tracked,
                            dirty_files,
                        )
                        .await?;
                    }
                    DeselectDirtyPolicy::DiscardLocalEdits => {}
                }
            }

            if let Ok(meta) = fs::symlink_metadata(&root_dir) {
                if !meta.file_type().is_symlink() && meta.is_dir() {
                    unlink_local_path(&root_dir)?;
                }
            }
        }

        if let Some(sr) = self.store.state_root_dir() {
            remove_detached_backup_marker(&sr, &root.root_marker_uuid);
        }
        Ok(self.store.deselect_sync_root(root.id)?)
    }

    fn collect_nested_online_only_rel_prefixes(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
    ) -> Result<Vec<String>, ReconcileError> {
        let mut prefixes = Vec::new();
        let mut seen = HashSet::new();
        let all_roots = self.store.list_sync_roots()?;
        for child in nested_online_only_children(&all_roots, root) {
            if let Some(rel) = relative_subpath_str(root_dir, effective_sync_root_path(&child)) {
                let norm = normalize_rel_path(&rel);
                if !norm.is_empty() && seen.insert(norm.clone()) {
                    prefixes.push(norm);
                }
            }
        }
        if let Ok(mt) = MountTable::from_proc_mountinfo() {
            for mp in mt.virtual_fuse_mount_points() {
                if let Some(rel) = relative_subpath_str(root_dir, &mp) {
                    let norm = normalize_rel_path(&rel);
                    if !norm.is_empty() && seen.insert(norm.clone()) {
                        prefixes.push(norm);
                    }
                }
            }
        }
        Ok(prefixes)
    }

    /// Scans a disk-synced (`ActiveTwoWay` or `LowFreqClone`) root and returns any unsynced local
    /// file paths (non-`Synced` tracked items, modified tracked files, untracked non-ignored files,
    /// `rejected_uploads`, case-colliding files, `LeaveAlone` local items, or non-builtin ignored /
    /// symlink local files that dehydration would otherwise destroy). Active nested `OnlineOnly`
    /// carve-outs are skipped lexically without touching their FUSE mounts.
    pub fn find_dirty_local_paths_for_root(
        &self,
        root: &SyncRoot,
    ) -> Result<Vec<String>, ReconcileError> {
        self.find_dirty_local_paths_for_root_inner(root, true)
    }

    /// Pre-deselect dirty scan for an enclosing disk root (`deselect_sync_root(..., AbortIfDirty)`):
    /// skips active nested `OnlineOnly` mounts lexically while honoring `.boxignore` build rules.
    pub fn find_dirty_local_paths_for_deselect_root(
        &self,
        root: &SyncRoot,
    ) -> Result<Vec<String>, ReconcileError> {
        self.find_dirty_local_paths_for_root_inner(root, false)
    }

    fn find_dirty_local_paths_for_root_inner(
        &self,
        root: &SyncRoot,
        protect_non_builtin_ignored: bool,
    ) -> Result<Vec<String>, ReconcileError> {
        let root_dir = effective_sync_root_path(root).to_path_buf();
        if !root_dir.is_dir() {
            return Ok(Vec::new());
        }
        self.verify_sync_root_marker(root, &root_dir)?;

        let nested_online_rels = self.collect_nested_online_only_rel_prefixes(root, &root_dir)?;
        let is_under_nested_online = |rel: &str| -> bool {
            nested_online_rels.iter().any(|p| {
                rel == p.as_str()
                    || rel
                        .strip_prefix(p.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
            })
        };

        let tracked = self.store.list_tracked_items_for_root(root.id)?;
        let tracked_by_rel: HashMap<&str, &TrackedItem> =
            tracked.iter().map(|t| (t.rel_path.as_str(), t)).collect();
        let known_tracked_rels: HashSet<String> =
            tracked.iter().map(|t| t.rel_path.clone()).collect();

        let mut dirty_paths: Vec<String> = Vec::new();
        let mut seen_dirty: HashSet<String> = HashSet::new();

        for t in &tracked {
            if t.sync_state != SyncState::Synced
                && !is_under_nested_online(&t.rel_path)
                && seen_dirty.insert(t.rel_path.clone())
            {
                dirty_paths.push(t.rel_path.clone());
            }
        }

        if protect_non_builtin_ignored {
            for rej in self.store.list_rejected_uploads_by_prefix(root.id, "")? {
                if !is_under_nested_online(&rej.rel_path) && seen_dirty.insert(rej.rel_path.clone())
                {
                    dirty_paths.push(rej.rel_path);
                }
            }
        }

        let mut exclusions = self.store.list_exclusion_rules(root.id)?;
        if protect_non_builtin_ignored {
            for ex in &exclusions {
                if ex.rule_type == ExclusionRuleType::RelPath {
                    let ex_norm = normalize_rel_path(&ex.pattern);
                    if !ex_norm.is_empty()
                        && !is_under_nested_online(&ex_norm)
                        && fs::symlink_metadata(root_dir.join(&ex_norm)).is_ok()
                        && seen_dirty.insert(ex_norm.clone())
                    {
                        dirty_paths.push(ex_norm);
                    }
                }
            }
        }
        // Always ensure active nested OnlineOnly carve-outs are excluded lexically during local scans.
        for nested in &nested_online_rels {
            exclusions.push(crate::db::ExclusionRule {
                id: 0,
                sync_root_id: root.id,
                rule_type: ExclusionRuleType::RelPath,
                pattern: nested.clone(),
                created_at: String::new(),
            });
        }

        let global_ignore = self.store.load_global_ignore_config()?;
        let ignore =
            IgnoreFilter::load_from_root_with_global(&root_dir, &global_ignore, &exclusions);
        let scan_out =
            scan_local_tree_checked(&root_dir, &ignore, Some(&known_tracked_rels), true)?;
        for l in scan_out.entries {
            if l.item_type != ItemType::File {
                continue;
            }
            let full_path = root_dir.join(&l.rel_path);
            let base_opt = tracked_by_rel.get(l.rel_path.as_str()).copied();
            if is_snapshot_dirty_for_deselect(&full_path, l.size, Some(l.mtime_ns), base_opt)
                && seen_dirty.insert(l.rel_path.clone())
            {
                dirty_paths.push(l.rel_path);
            }
        }
        for col_rel in
            collect_case_collision_dirty_files(&root_dir, &ignore, &scan_out.case_collisions)?
        {
            if seen_dirty.insert(col_rel.clone()) {
                dirty_paths.push(col_rel);
            }
        }
        if protect_non_builtin_ignored {
            let glob_exclusions: Vec<_> = exclusions
                .iter()
                .filter(|r| r.rule_type == ExclusionRuleType::Glob)
                .cloned()
                .collect();
            for ignored_rel in collect_non_builtin_ignored_local_paths(
                &root_dir,
                "",
                &nested_online_rels,
                &global_ignore,
                &glob_exclusions,
                true,
            )? {
                if seen_dirty.insert(ignored_rel.clone()) {
                    dirty_paths.push(ignored_rel);
                }
            }
        }

        dirty_paths.sort();
        Ok(dirty_paths)
    }

    /// Dehydrates a clean `ActiveTwoWay` or `LowFreqClone` sync root prior to mounting it as
    /// `OnlineOnly`: verifies `.openboxsync-root` and zero dirty local files, unlinks clean local
    /// files/folders directly from disk (preserving `.openboxsync-root`, `.boxsync-root`, and root
    /// `.boxignore`), and clears `tracked_items` + `transfer_sessions` with `PRAGMA incremental_vacuum`.
    pub fn dehydrate_clean_root_for_online_only(
        &self,
        root: &SyncRoot,
    ) -> Result<DeselectReport, ReconcileError> {
        if root.sync_mode == SyncMode::BackupUploadOnly {
            return Err(ReconcileError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot dehydrate read-only backup source directory to Online-Only",
            )));
        }
        let dirty_paths = self.find_dirty_local_paths_for_root(root)?;
        if !dirty_paths.is_empty() {
            return Err(ReconcileError::DirtyLocalEdits {
                rel_path_prefix: root.name.clone(),
                dirty_paths,
            });
        }

        let root_dir = effective_sync_root_path(root).to_path_buf();
        if root_dir.is_dir() {
            self.verify_sync_root_marker(root, &root_dir)?;
            for entry in fs::read_dir(&root_dir)? {
                let entry = entry?;
                let fname = entry.file_name();
                let fname_str = fname.to_string_lossy();
                if fname_str == crate::startup::ROOT_MARKER_FILENAME
                    || fname_str == crate::startup::LEGACY_ROOT_MARKER_FILENAME
                    || fname_str == BOXIGNORE_FILENAME
                {
                    continue;
                }
                unlink_local_path(&entry.path())?;
            }
        }

        Ok(self.store.clear_tracked_and_sessions_for_root(root.id)?)
    }

    /// Scans a subfolder (`rel_path_prefix`) inside an `ActiveTwoWay` or `LowFreqClone` root and
    /// returns any unsynced local file paths (non-`Synced` tracked items, modified tracked files,
    /// untracked non-ignored files, `rejected_uploads`, case-colliding newcomers, nested
    /// `LeaveAlone` `RelPath`-excluded local items, or non-builtin ignored/symlink files still
    /// present on disk). Active nested `OnlineOnly` carve-outs are skipped lexically without
    /// touching their FUSE mounts.
    pub fn find_dirty_local_paths_for_subtree(
        &self,
        root: &SyncRoot,
        rel_path_prefix: &str,
    ) -> Result<Vec<String>, ReconcileError> {
        self.find_dirty_local_paths_for_subtree_inner(root, rel_path_prefix, true)
    }

    /// Pre-deselect dirty scan for a subtree (`deselect_subtree(..., AbortIfDirty)`): skips active
    /// nested `OnlineOnly` mounts lexically (and returns empty if `rel_path_prefix` itself is an
    /// active `OnlineOnly` mount) while honoring `.boxignore` build rules.
    pub fn find_dirty_local_paths_for_deselect_subtree(
        &self,
        root: &SyncRoot,
        rel_path_prefix: &str,
    ) -> Result<Vec<String>, ReconcileError> {
        self.find_dirty_local_paths_for_subtree_inner(root, rel_path_prefix, false)
    }

    fn find_dirty_local_paths_for_subtree_inner(
        &self,
        root: &SyncRoot,
        rel_path_prefix: &str,
        protect_non_builtin_ignored: bool,
    ) -> Result<Vec<String>, ReconcileError> {
        let trimmed = normalize_rel_path(rel_path_prefix);
        if trimmed.is_empty() {
            return Err(ReconcileError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "subtree prefix cannot be empty",
            )));
        }
        let root_dir = effective_sync_root_path(root).to_path_buf();
        if !root_dir.is_dir() {
            return Ok(Vec::new());
        }
        self.verify_sync_root_marker(root, &root_dir)?;

        let nested_online_rels = self.collect_nested_online_only_rel_prefixes(root, &root_dir)?;
        let is_under_nested_online = |rel: &str| -> bool {
            nested_online_rels.iter().any(|p| {
                rel == p.as_str()
                    || rel
                        .strip_prefix(p.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
            })
        };
        // Never issue synchronous VFS calls into an active OnlineOnly FUSE mountpoint itself.
        if is_under_nested_online(&trimmed) {
            return Ok(Vec::new());
        }

        let tracked = self
            .store
            .list_tracked_items_under_prefix(root.id, &trimmed)?;
        let tracked_by_rel: HashMap<&str, &TrackedItem> =
            tracked.iter().map(|t| (t.rel_path.as_str(), t)).collect();
        let mut known_tracked_rels: HashSet<String> =
            tracked.iter().map(|t| t.rel_path.clone()).collect();
        let parent_rel = parent_rel_of(&trimmed);
        let parent_box_id = if parent_rel.is_empty() {
            Some(root.box_folder_id.clone())
        } else {
            self.store
                .get_tracked_item_by_rel_path(root.id, parent_rel)?
                .map(|t| t.box_id)
        };
        if let Some(pid) = parent_box_id {
            for sib in self
                .store
                .list_direct_tracked_children(root.id, &pid, parent_rel)?
            {
                known_tracked_rels.insert(sib.rel_path);
            }
        }

        let mut dirty_paths: Vec<String> = Vec::new();
        let mut seen_dirty: HashSet<String> = HashSet::new();

        for t in &tracked {
            if t.sync_state != SyncState::Synced
                && !is_under_nested_online(&t.rel_path)
                && seen_dirty.insert(t.rel_path.clone())
            {
                dirty_paths.push(t.rel_path.clone());
            }
        }

        if protect_non_builtin_ignored {
            for rej in self
                .store
                .list_rejected_uploads_by_prefix(root.id, &trimmed)?
            {
                if !is_under_nested_online(&rej.rel_path) && seen_dirty.insert(rej.rel_path.clone())
                {
                    dirty_paths.push(rej.rel_path);
                }
            }
        }

        let all_exclusions = self.store.list_exclusion_rules(root.id)?;
        // Any user `LeaveAlone` / `RelPath`-excluded local file strictly inside `trimmed` that
        // still exists on disk (and is NOT an active nested OnlineOnly FUSE mountpoint!) is NOT
        // synced to Box and would be destroyed by dehydration.
        if protect_non_builtin_ignored {
            for ex in &all_exclusions {
                if ex.rule_type == ExclusionRuleType::RelPath {
                    let ex_norm = normalize_rel_path(&ex.pattern);
                    if !is_under_nested_online(&ex_norm)
                        && ex_norm
                            .strip_prefix(&trimmed)
                            .is_some_and(|rest| rest.starts_with('/'))
                        && fs::symlink_metadata(root_dir.join(&ex_norm)).is_ok()
                        && seen_dirty.insert(ex_norm.clone())
                    {
                        dirty_paths.push(ex_norm);
                    }
                }
            }
        }

        let target_path = root_dir.join(&trimmed);
        if let Ok(meta) = fs::symlink_metadata(&target_path) {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                let mut exclusions: Vec<_> = all_exclusions
                    .into_iter()
                    .filter(|r| {
                        !(r.rule_type == ExclusionRuleType::RelPath
                            && normalize_rel_path(&r.pattern) == trimmed)
                    })
                    .collect();
                for nested in &nested_online_rels {
                    exclusions.push(crate::db::ExclusionRule {
                        id: 0,
                        sync_root_id: root.id,
                        rule_type: ExclusionRuleType::RelPath,
                        pattern: nested.clone(),
                        created_at: String::new(),
                    });
                }
                let global_ignore = self.store.load_global_ignore_config()?;
                let ignore = IgnoreFilter::load_from_root_with_global(
                    &root_dir,
                    &global_ignore,
                    &exclusions,
                );
                let scan_out = scan_local_subtree_checked(
                    &root_dir,
                    &trimmed,
                    &ignore,
                    Some(&known_tracked_rels),
                    true,
                )?;
                for l in scan_out.entries {
                    if l.item_type != ItemType::File {
                        continue;
                    }
                    let full_path = root_dir.join(&l.rel_path);
                    let base_opt = tracked_by_rel.get(l.rel_path.as_str()).copied();
                    if is_snapshot_dirty_for_deselect(
                        &full_path,
                        l.size,
                        Some(l.mtime_ns),
                        base_opt,
                    ) && seen_dirty.insert(l.rel_path.clone())
                    {
                        dirty_paths.push(l.rel_path);
                    }
                }
                for col_rel in collect_case_collision_dirty_files(
                    &root_dir,
                    &ignore,
                    &scan_out.case_collisions,
                )? {
                    if seen_dirty.insert(col_rel.clone()) {
                        dirty_paths.push(col_rel);
                    }
                }
                if protect_non_builtin_ignored {
                    let glob_exclusions: Vec<_> = exclusions
                        .iter()
                        .filter(|r| r.rule_type == ExclusionRuleType::Glob)
                        .cloned()
                        .collect();
                    for ignored_rel in collect_non_builtin_ignored_local_paths(
                        &root_dir,
                        &trimmed,
                        &nested_online_rels,
                        &global_ignore,
                        &glob_exclusions,
                        false,
                    )? {
                        if seen_dirty.insert(ignored_rel.clone()) {
                            dirty_paths.push(ignored_rel);
                        }
                    }
                }
            }
        }

        dirty_paths.sort();
        Ok(dirty_paths)
    }

    /// Dehydrates a clean subfolder (`rel_path_prefix`) inside an `ActiveTwoWay` or `LowFreqClone`
    /// parent root prior to mounting a carved-out nested `OnlineOnly` FUSE root at that path:
    /// 1. Re-verifies `.openboxsync-root` and zero dirty local files in `rel_path_prefix`.
    /// 2. Directly unlinks all clean local files/subdirectories inside `root_dir/rel_path_prefix`
    ///    (never Trash, never touching Box, never crossing FUSE mounts), keeping the empty
    ///    directory itself as mountpoint.
    /// 3. Removes `tracked_items`, `transfer_sessions`, and `rejected_uploads` under `rel_path_prefix`
    ///    and reclaims SQLite pages via `PRAGMA incremental_vacuum`.
    pub fn dehydrate_clean_subtree_for_online_only(
        &self,
        root: &SyncRoot,
        rel_path_prefix: &str,
    ) -> Result<DeselectReport, ReconcileError> {
        let trimmed = normalize_rel_path(rel_path_prefix);
        let dirty_paths = self.find_dirty_local_paths_for_subtree(root, &trimmed)?;
        if !dirty_paths.is_empty() {
            return Err(ReconcileError::DirtyLocalEdits {
                rel_path_prefix: trimmed,
                dirty_paths,
            });
        }

        self.dehydrate_verified_clean_subtree_for_online_only(root, &trimmed)
    }

    /// Dehydrates a subtree that the caller has ALREADY verified clean under `sync_lock`
    /// (avoiding a redundant second full-subtree disk scan while still verifying the root marker
    /// and mount-safe unlinking).
    pub fn dehydrate_verified_clean_subtree_for_online_only(
        &self,
        root: &SyncRoot,
        rel_path_prefix: &str,
    ) -> Result<DeselectReport, ReconcileError> {
        if root.sync_mode == SyncMode::BackupUploadOnly {
            return Err(ReconcileError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot dehydrate subfolder inside read-only backup source directory",
            )));
        }
        let trimmed = normalize_rel_path(rel_path_prefix);
        let root_dir = effective_sync_root_path(root).to_path_buf();
        self.verify_sync_root_marker(root, &root_dir)?;
        let target_dir = root_dir.join(&trimmed);
        if target_dir.is_dir() {
            for entry in fs::read_dir(&target_dir)? {
                let entry = entry?;
                unlink_local_path(&entry.path())?;
            }
        } else {
            fs::create_dir_all(&target_dir)?;
        }

        Ok(self.store.deselect_subtree(root.id, &trimmed)?)
    }

    async fn upload_dirty_files_before_deselect(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
        tracked: &[TrackedItem],
        dirty_files: Vec<(String, Option<&TrackedItem>)>,
    ) -> Result<(), ReconcileError> {
        let trust_inodes = self.root_supports_posix_inodes(root_dir);
        let mut folder_id_map: HashMap<String, String> = HashMap::new();
        for item in tracked {
            if item.item_type == ItemType::Folder {
                folder_id_map.insert(item.rel_path.clone(), item.box_id.clone());
            }
        }
        for (rel, base_opt) in dirty_files {
            let parent_id = ensure_remote_parents_exist(
                &self.client,
                &self.store,
                root.id,
                &root.box_folder_id,
                root_dir,
                &rel,
                trust_inodes,
                &mut folder_id_map,
            )
            .await?;
            let full_path = root_dir.join(&rel);
            let mtime_rfc = local_mtime_rfc3339(&full_path);
            upload_file_smart(
                &self.client,
                &self.store,
                &UploadRequest {
                    sync_root_id: root.id,
                    rel_path: &rel,
                    parent_folder_id: &parent_id,
                    existing_file_id: base_opt.map(|b| b.box_id.as_str()),
                    if_match_etag: base_opt.and_then(|b| b.etag.as_deref()),
                    local_path: &full_path,
                    content_modified_at: mtime_rfc.as_deref(),
                },
                &self.transfer_config,
            )
            .await?;
        }
        Ok(())
    }

    fn verify_sync_root_marker(
        &self,
        root: &SyncRoot,
        root_dir: &Path,
    ) -> Result<(), ReconcileError> {
        let state_root = self.store.state_root_dir();
        verify_root_marker_for_sync_root(root, root_dir, state_root.as_deref())
    }
}

fn transform_actions_for_backup_upload_only(
    root_dir: &Path,
    trust_inodes: bool,
    actions: Vec<SyncAction>,
) -> Vec<SyncAction> {
    let mut out = Vec::with_capacity(actions.len());
    for action in actions {
        match action {
            SyncAction::CreateLocalFolder { .. } => {
                // One-way local -> Box backup never creates remote-only folders on local disk.
            }
            SyncAction::LocalMoveRename {
                box_id,
                from_rel_path,
                item_type,
                ..
            } => {
                out.push(SyncAction::UntrackItem { box_id });
                let local_path = root_dir.join(&from_rel_path);
                if let Ok(snap) =
                    snapshot_single_local_with_inodes(&local_path, &from_rel_path, trust_inodes)
                {
                    let name = Path::new(&from_rel_path)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or(&from_rel_path)
                        .to_string();
                    match snap.item_type {
                        ItemType::Folder if item_type == ItemType::Folder => {
                            out.push(SyncAction::CreateRemoteFolder {
                                rel_path: from_rel_path,
                                name,
                                local: snap,
                            });
                        }
                        ItemType::File if item_type == ItemType::File => {
                            out.push(SyncAction::UploadNewFile {
                                rel_path: from_rel_path,
                                name,
                                local: snap,
                            });
                        }
                        _ => {}
                    }
                }
            }
            SyncAction::DownloadFile { remote } => {
                let local_path = root_dir.join(&remote.rel_path);
                if let Ok(snap) =
                    snapshot_single_local_with_inodes(&local_path, &remote.rel_path, trust_inodes)
                {
                    if snap.item_type == ItemType::File {
                        out.push(SyncAction::UploadFileVersion {
                            box_id: remote.box_id,
                            rel_path: remote.rel_path,
                            etag: remote.etag,
                            local: snap,
                        });
                    }
                }
            }
            SyncAction::ResolveSmallConflict {
                box_id,
                rel_path,
                remote,
                ..
            }
            | SyncAction::FlagLargeConflict {
                box_id,
                rel_path,
                remote,
                ..
            } => {
                let local_path = root_dir.join(&rel_path);
                if let Ok(snap) =
                    snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                {
                    if snap.item_type == ItemType::File {
                        out.push(SyncAction::UploadFileVersion {
                            box_id,
                            rel_path,
                            etag: remote.etag,
                            local: snap,
                        });
                    }
                } else {
                    out.push(SyncAction::UntrackItem { box_id });
                }
            }
            SyncAction::DeleteLocal {
                box_id, rel_path, ..
            } => {
                out.push(SyncAction::UntrackItem { box_id });
                let local_path = root_dir.join(&rel_path);
                if let Ok(snap) =
                    snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                {
                    let name = Path::new(&rel_path)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or(&rel_path)
                        .to_string();
                    match snap.item_type {
                        ItemType::Folder => out.push(SyncAction::CreateRemoteFolder {
                            rel_path,
                            name,
                            local: snap,
                        }),
                        ItemType::File => out.push(SyncAction::UploadNewFile {
                            rel_path,
                            name,
                            local: snap,
                        }),
                    }
                }
            }
            other => out.push(other),
        }
    }
    out
}

enum TransferOutcomeKind {
    Uploaded,
    Downloaded,
    SmallConflictResolved { uploaded_copy: bool },
    LargeConflictFlagged,
    ReadOnlyPreserved,
    UploadRejected,
    AdoptedExisting,
    SkippedTransientLocal,
}

fn is_skippable_local_source_io_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::NotFound
            | io::ErrorKind::PermissionDenied
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::InvalidInput
            | io::ErrorKind::IsADirectory
    )
}

fn log_skipped_transient_upload_source(
    store: &StateStore,
    root_id: i64,
    rel_path: &str,
    io_err: &io::Error,
) {
    let (level, reason_desc) = match io_err.kind() {
        io::ErrorKind::NotFound => (
            ActivityLevel::Info,
            "removed or moved before upload started",
        ),
        io::ErrorKind::PermissionDenied => (
            ActivityLevel::Warn,
            "unreadable due to local file permissions",
        ),
        io::ErrorKind::UnexpectedEof => (
            ActivityLevel::Warn,
            "modified or truncated while reading; will retry on next scan",
        ),
        _ => (ActivityLevel::Warn, "no longer a regular readable file"),
    };
    let msg = format!("Skipped uploading '{rel_path}': {reason_desc} ({io_err})");
    if level == ActivityLevel::Warn {
        tracing::warn!(root_id, rel_path, error = %io_err, "{msg}");
    } else {
        tracing::info!(root_id, rel_path, error = %io_err, "{msg}");
    }
    let _ = store.log_activity(&NewActivityEntry {
        level,
        category: "upload_skipped_local".to_string(),
        sync_root_id: Some(root_id),
        box_id: None,
        rel_path: Some(rel_path.to_string()),
        message: msg,
        details_json: None,
    });
}

fn notify_local_write_hook(hook: Option<&LocalWriteHook>, root_id: i64) {
    if let Some(cb) = hook {
        cb(root_id);
    }
}

/// Orders `SyncAction::RemoteMoveRename` actions so ancestor folders always precede descendants
/// and moves vacating an occupied path (`mv B C`) precede moves entering that path (`mv A B`).
fn order_remote_moves(remote_moves: &mut [SyncAction]) {
    remote_moves.sort_by(|a, b| match (a, b) {
        (
            SyncAction::RemoteMoveRename {
                to_rel_path: ta,
                from_rel_path: fa,
                item_type: ia,
                ..
            },
            SyncAction::RemoteMoveRename {
                to_rel_path: tb,
                from_rel_path: fb,
                item_type: ib,
                ..
            },
        ) => path_depth(ta)
            .cmp(&path_depth(tb))
            .then_with(|| matches!(ia, ItemType::File).cmp(&matches!(ib, ItemType::File)))
            .then_with(|| fa.cmp(fb)),
        _ => std::cmp::Ordering::Equal,
    });

    // Resolve non-cyclic vacancy chains at the same depth (e.g., `B -> C` before `A -> B`).
    let len = remote_moves.len();
    if len <= 1 || len > 512 {
        return;
    }
    for _pass in 0..4 {
        let mut swapped_any = false;
        for i in 0..len {
            let (Some(i_to), Some(i_depth)) = (
                match &remote_moves[i] {
                    SyncAction::RemoteMoveRename { to_rel_path, .. } => Some(to_rel_path.clone()),
                    _ => None,
                },
                match &remote_moves[i] {
                    SyncAction::RemoteMoveRename { to_rel_path, .. } => {
                        Some(path_depth(to_rel_path))
                    }
                    _ => None,
                },
            ) else {
                continue;
            };
            for j in (i + 1)..len {
                let (j_from, j_to, j_depth) = match &remote_moves[j] {
                    SyncAction::RemoteMoveRename {
                        from_rel_path,
                        to_rel_path,
                        ..
                    } => (from_rel_path, to_rel_path, path_depth(to_rel_path)),
                    _ => continue,
                };
                if j_depth != i_depth {
                    break;
                }
                let j_vacates_i_target = i_to == *j_from || is_strict_descendant_of(&i_to, j_from);
                let cycle = *j_to == i_to || is_strict_descendant_of(j_to, &i_to);
                if j_vacates_i_target && !cycle {
                    remote_moves.swap(i, j);
                    swapped_any = true;
                    break;
                }
            }
        }
        if !swapped_any {
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_single_transfer_action(
    client: &BoxApiClient,
    store: &StateStore,
    transfer_cfg: &TransferConfig,
    policy: &ReconcilePolicy,
    root_id: i64,
    sync_mode: SyncMode,
    root_box_folder_id: &str,
    root_dir: &Path,
    folder_id_map: &HashMap<String, String>,
    trust_inodes: bool,
    local_write_hook: Option<&LocalWriteHook>,
    action: SyncAction,
) -> Result<TransferOutcomeKind, ReconcileError> {
    match action {
        SyncAction::UploadNewFile {
            rel_path, local, ..
        } => {
            let parent_id = resolve_parent_box_id(&rel_path, root_box_folder_id, folder_id_map)?;
            let local_path = rel_path_to_local_path(root_dir, &rel_path);
            let mtime_rfc = format_mtime_ns_rfc3339(local.mtime_ns);
            let res = upload_file_smart(
                client,
                store,
                &UploadRequest {
                    sync_root_id: root_id,
                    rel_path: &rel_path,
                    parent_folder_id: &parent_id,
                    existing_file_id: None,
                    if_match_etag: None,
                    local_path: &local_path,
                    content_modified_at: mtime_rfc.as_deref(),
                },
                transfer_cfg,
            )
            .await;

            match res {
                Ok(up) => {
                    let _ = store.delete_rejected_upload(root_id, &rel_path);
                    let fresh_local =
                        snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                            .unwrap_or(local);
                    store.upsert_tracked_item(&tracked_from_box_entry(
                        root_id,
                        &up.entry,
                        &rel_path,
                        Some(&fresh_local),
                        Some(up.file_sha1_hex),
                        Some(&parent_id),
                    ))?;
                    Ok(TransferOutcomeKind::Uploaded)
                }
                Err(TransferError::Api(BoxApiError::Forbidden { message, .. })) => {
                    let snap =
                        snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                            .unwrap_or(local);
                    let warn_msg = format!(
                        "Cannot upload '{rel_path}': Box folder is read-only (HTTP 403: {message}). Local file kept untouched."
                    );
                    record_upload_rejection(
                        store,
                        root_id,
                        &rel_path,
                        ItemType::File,
                        snap.size,
                        snap.mtime_ns,
                        UploadRejectionReason::Forbidden,
                        "upload_rejected",
                        &warn_msg,
                    )?;
                    Ok(TransferOutcomeKind::UploadRejected)
                }
                Err(TransferError::Api(BoxApiError::FileSizeLimitExceeded {
                    status,
                    message,
                    ..
                })) => {
                    let snap =
                        snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                            .unwrap_or(local);
                    let warn_msg = format!(
                        "Cannot upload '{rel_path}' ({} bytes): exceeds Box account file size limit (HTTP {status}: {message}). Local file kept untouched.",
                        snap.size
                    );
                    record_upload_rejection(
                        store,
                        root_id,
                        &rel_path,
                        ItemType::File,
                        snap.size,
                        snap.mtime_ns,
                        UploadRejectionReason::FileSizeLimitExceeded,
                        "upload_rejected",
                        &warn_msg,
                    )?;
                    Ok(TransferOutcomeKind::UploadRejected)
                }
                Err(TransferError::Api(BoxApiError::StorageQuotaExceeded {
                    status,
                    message,
                    ..
                })) => {
                    let snap =
                        snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                            .unwrap_or(local);
                    let warn_msg = format!(
                        "Cannot upload '{rel_path}': Box account storage quota is full (HTTP {status}: {message}). Local file kept untouched."
                    );
                    record_upload_rejection(
                        store,
                        root_id,
                        &rel_path,
                        ItemType::File,
                        snap.size,
                        snap.mtime_ns,
                        UploadRejectionReason::StorageQuotaExceeded,
                        "upload_rejected",
                        &warn_msg,
                    )?;
                    Ok(TransferOutcomeKind::UploadRejected)
                }
                Err(TransferError::Api(BoxApiError::Conflict {
                    conflicts, message, ..
                })) => {
                    // Check whether an exact-name file raced onto Box vs. a case-only / folder collision.
                    if let Some(conflict_file) = conflicts
                        .iter()
                        .find(|c| c.item_type == "file" && !c.id.is_empty())
                    {
                        let remote_entry = client.get_file_info(&conflict_file.id).await?;
                        if remote_entry.name == local.name {
                            let remote_size = remote_entry.size.unwrap_or(0);
                            let same_content = remote_size == local.size
                                && match remote_entry.sha1.as_deref() {
                                    Some(r_sha) => compute_sha1_hex_sync(&local_path)
                                        .ok()
                                        .is_some_and(|l_sha| l_sha.eq_ignore_ascii_case(r_sha)),
                                    None => false,
                                };
                            if same_content {
                                let _ = store.delete_rejected_upload(root_id, &rel_path);
                                let fresh_local = snapshot_single_local_with_inodes(
                                    &local_path,
                                    &rel_path,
                                    trust_inodes,
                                )
                                .unwrap_or(local);
                                store.upsert_tracked_item(&tracked_from_box_entry(
                                    root_id,
                                    &remote_entry,
                                    &rel_path,
                                    Some(&fresh_local),
                                    remote_entry.sha1.clone(),
                                    Some(&parent_id),
                                ))?;
                                return Ok(TransferOutcomeKind::AdoptedExisting);
                            }

                            if sync_mode == SyncMode::BackupUploadOnly {
                                let retry_res = upload_file_smart(
                                    client,
                                    store,
                                    &UploadRequest {
                                        sync_root_id: root_id,
                                        rel_path: &rel_path,
                                        parent_folder_id: &parent_id,
                                        existing_file_id: Some(&remote_entry.id),
                                        if_match_etag: remote_entry.etag.as_deref(),
                                        local_path: &local_path,
                                        content_modified_at: mtime_rfc.as_deref(),
                                    },
                                    transfer_cfg,
                                )
                                .await;
                                return match retry_res {
                                    Ok(up) => {
                                        let _ = store.delete_rejected_upload(root_id, &rel_path);
                                        let fresh_local = snapshot_single_local_with_inodes(
                                            &local_path,
                                            &rel_path,
                                            trust_inodes,
                                        )
                                        .unwrap_or(local);
                                        store.upsert_tracked_item(&tracked_from_box_entry(
                                            root_id,
                                            &up.entry,
                                            &rel_path,
                                            Some(&fresh_local),
                                            Some(up.file_sha1_hex),
                                            Some(&parent_id),
                                        ))?;
                                        Ok(TransferOutcomeKind::Uploaded)
                                    }
                                    Err(TransferError::Api(BoxApiError::Forbidden {
                                        message,
                                        ..
                                    })) => {
                                        let snap = snapshot_single_local_with_inodes(
                                            &local_path,
                                            &rel_path,
                                            trust_inodes,
                                        )
                                        .unwrap_or(local);
                                        let warn_msg = format!(
                                            "Cannot upload new version of '{rel_path}': Box file is read-only (HTTP 403: {message}). Local backup file kept untouched."
                                        );
                                        record_upload_rejection(
                                            store,
                                            root_id,
                                            &rel_path,
                                            ItemType::File,
                                            snap.size,
                                            snap.mtime_ns,
                                            UploadRejectionReason::Forbidden,
                                            "upload_rejected",
                                            &warn_msg,
                                        )?;
                                        Ok(TransferOutcomeKind::UploadRejected)
                                    }
                                    Err(TransferError::Io(ref io_err))
                                        if is_skippable_local_source_io_error(io_err) =>
                                    {
                                        log_skipped_transient_upload_source(
                                            store, root_id, &rel_path, io_err,
                                        );
                                        Ok(TransferOutcomeKind::SkippedTransientLocal)
                                    }
                                    Err(err) => Err(ReconcileError::Transfer(err)),
                                };
                            }

                            let max_size = local.size.max(remote_size);
                            if max_size >= policy.large_conflict_threshold_bytes {
                                let item = TrackedItem {
                                    box_id: remote_entry.id.clone(),
                                    sync_root_id: root_id,
                                    parent_box_id: remote_entry
                                        .parent
                                        .as_ref()
                                        .map(|p| p.id.clone())
                                        .or_else(|| Some(parent_id.clone())),
                                    item_type: ItemType::File,
                                    rel_path: rel_path.clone(),
                                    name: remote_entry.name.clone(),
                                    size: remote_size as i64,
                                    sha1: remote_entry.sha1.clone(),
                                    etag: remote_entry.etag.clone(),
                                    remote_modified_at: remote_entry
                                        .effective_modified_at()
                                        .map(str::to_string),
                                    local_mtime_ns: Some(local.mtime_ns),
                                    local_dev: local.dev,
                                    local_ino: local.ino,
                                    sync_state: SyncState::ConflictPendingUser,
                                    last_synced_at: None,
                                    updated_at: format_utc(Utc::now()),
                                };
                                store.upsert_tracked_item(&item)?;
                                return Ok(TransferOutcomeKind::LargeConflictFlagged);
                            }

                            let conflict_rel = format_conflict_rel_path(
                                &rel_path,
                                policy.effective_date(),
                                &policy.hostname,
                            );
                            let remote_snap = remote_snapshot_from_entry(
                                &remote_entry,
                                &rel_path,
                                remote_size,
                                remote_entry.sha1.clone(),
                            );
                            let uploaded_copy = resolve_small_conflict_transfer(
                                client,
                                store,
                                transfer_cfg,
                                policy,
                                root_id,
                                root_box_folder_id,
                                root_dir,
                                folder_id_map,
                                trust_inodes,
                                local_write_hook,
                                &rel_path,
                                &conflict_rel,
                                &remote_snap,
                            )
                            .await?;
                            return Ok(TransferOutcomeKind::SmallConflictResolved {
                                uploaded_copy,
                            });
                        }
                    }

                    let snap =
                        snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                            .unwrap_or(local);
                    let warn_msg = format!(
                        "Cannot upload '{rel_path}': name conflicts with an existing Box item (HTTP 409: {message}). Rename the local file to sync."
                    );
                    record_upload_rejection(
                        store,
                        root_id,
                        &rel_path,
                        ItemType::File,
                        snap.size,
                        snap.mtime_ns,
                        UploadRejectionReason::NameConflict,
                        "name_conflict",
                        &warn_msg,
                    )?;
                    Ok(TransferOutcomeKind::UploadRejected)
                }
                Err(TransferError::Api(BoxApiError::Api {
                    status: 400,
                    code: Some(ref code),
                    ref message,
                    ..
                })) if matches!(code.as_str(), "item_name_too_long" | "item_name_invalid") => {
                    let snap =
                        snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                            .unwrap_or(local);
                    let warn_msg = format!(
                        "Cannot upload '{rel_path}': Box rejected the file name (HTTP 400 {code}: {message}). Rename the local file to sync."
                    );
                    record_upload_rejection(
                        store,
                        root_id,
                        &rel_path,
                        ItemType::File,
                        snap.size,
                        snap.mtime_ns,
                        UploadRejectionReason::NameConflict,
                        "name_conflict",
                        &warn_msg,
                    )?;
                    Ok(TransferOutcomeKind::UploadRejected)
                }
                Err(TransferError::Io(ref io_err))
                    if is_skippable_local_source_io_error(io_err) =>
                {
                    log_skipped_transient_upload_source(store, root_id, &rel_path, io_err);
                    Ok(TransferOutcomeKind::SkippedTransientLocal)
                }
                Err(err) => Err(ReconcileError::Transfer(err)),
            }
        }
        SyncAction::UploadFileVersion {
            box_id,
            rel_path,
            etag,
            local,
        } => {
            let parent_id = resolve_parent_box_id(&rel_path, root_box_folder_id, folder_id_map)?;
            let local_path = rel_path_to_local_path(root_dir, &rel_path);
            let mtime_rfc = format_mtime_ns_rfc3339(local.mtime_ns);
            let res = upload_file_smart(
                client,
                store,
                &UploadRequest {
                    sync_root_id: root_id,
                    rel_path: &rel_path,
                    parent_folder_id: &parent_id,
                    existing_file_id: Some(&box_id),
                    if_match_etag: etag.as_deref(),
                    local_path: &local_path,
                    content_modified_at: mtime_rfc.as_deref(),
                },
                transfer_cfg,
            )
            .await;

            match res {
                Ok(up) => {
                    let _ = store.delete_rejected_upload(root_id, &rel_path);
                    let fresh_local =
                        snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                            .unwrap_or(local);
                    store.upsert_tracked_item(&tracked_from_box_entry(
                        root_id,
                        &up.entry,
                        &rel_path,
                        Some(&fresh_local),
                        Some(up.file_sha1_hex),
                        Some(&parent_id),
                    ))?;
                    Ok(TransferOutcomeKind::Uploaded)
                }
                Err(TransferError::Api(BoxApiError::Forbidden { message, .. })) => {
                    if sync_mode == SyncMode::BackupUploadOnly {
                        let snap =
                            snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                                .unwrap_or(local);
                        let warn_msg = format!(
                            "Cannot upload new version of '{rel_path}': Box file is read-only (HTTP 403: {message}). Local backup file kept untouched."
                        );
                        record_upload_rejection(
                            store,
                            root_id,
                            &rel_path,
                            ItemType::File,
                            snap.size,
                            snap.mtime_ns,
                            UploadRejectionReason::Forbidden,
                            "upload_rejected",
                            &warn_msg,
                        )?;
                        return Ok(TransferOutcomeKind::UploadRejected);
                    }
                    // Non-destructive 403 read-only preservation:
                    // 1. Fetch authoritative Box metadata first so local_path isn't moved unless Box is reachable.
                    // 2. Rename locally edited file -> `<stem> (read-only local copy YYYY-MM-DD <host>).<ext>`
                    //    and record a Forbidden upload rejection on the saved copy so future scans do not try
                    //    to upload it back into the read-only folder.
                    // 3. Re-download Box's authoritative version to `local_path` and mark tracked item Synced.
                    let remote_entry = client.get_file_info(&box_id).await?;
                    notify_local_write_hook(local_write_hook, root_id);
                    let readonly_rel = unique_readonly_copy_rel_path(
                        root_dir,
                        &rel_path,
                        policy.effective_date(),
                        &policy.hostname,
                    );
                    let readonly_path = rel_path_to_local_path(root_dir, &readonly_rel);
                    if local_path.exists() {
                        if let Some(parent) = readonly_path.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        rename_with_lock_retry(&local_path, &readonly_path)?;
                        if let Ok(ro_snap) = snapshot_single_local_with_inodes(
                            &readonly_path,
                            &readonly_rel,
                            trust_inodes,
                        ) {
                            store.upsert_rejected_upload(&NewRejectedUpload {
                                sync_root_id: root_id,
                                rel_path: readonly_rel.clone(),
                                item_type: ItemType::File,
                                size: ro_snap.size,
                                mtime_ns: ro_snap.mtime_ns,
                                reason: UploadRejectionReason::Forbidden,
                                message: format!(
                                    "Saved local edits from read-only Box file '{rel_path}' (HTTP 403: {message})"
                                ),
                            })?;
                        }
                    }

                    let dl = download_file_resumable(
                        client,
                        store,
                        &DownloadRequest {
                            sync_root_id: root_id,
                            box_file_id: &box_id,
                            rel_path: &rel_path,
                            target_path: &local_path,
                            expected_etag: remote_entry.etag.as_deref(),
                            expected_sha1: remote_entry.sha1.as_deref(),
                            expected_size: remote_entry.size,
                            content_modified_at: remote_entry.effective_modified_at(),
                        },
                    )
                    .await?;
                    let remote_snap = remote_snapshot_from_entry(
                        &remote_entry,
                        &rel_path,
                        dl.size,
                        Some(dl.sha1_hex.clone()),
                    );
                    store.upsert_tracked_item(&tracked_from_download(
                        root_id,
                        &remote_snap,
                        &dl,
                        trust_inodes,
                    ))?;
                    let _ = store.delete_rejected_upload(root_id, &rel_path);

                    let _ = store.log_activity(&NewActivityEntry {
                        level: ActivityLevel::Warn,
                        category: "read_only_preserved".to_string(),
                        sync_root_id: Some(root_id),
                        box_id: Some(box_id),
                        rel_path: Some(rel_path.clone()),
                        message: format!(
                            "Box file '{rel_path}' is read-only (HTTP 403: {message}); saved local edits as '{readonly_rel}' and restored Box's version"
                        ),
                        details_json: None,
                    });
                    Ok(TransferOutcomeKind::ReadOnlyPreserved)
                }
                Err(TransferError::Api(BoxApiError::FileSizeLimitExceeded {
                    status,
                    message,
                    ..
                })) => {
                    let snap =
                        snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                            .unwrap_or(local);
                    let warn_msg = format!(
                        "Cannot upload new version of '{rel_path}' ({} bytes): exceeds Box account file size limit (HTTP {status}: {message}). Local edits kept untouched.",
                        snap.size
                    );
                    record_upload_rejection(
                        store,
                        root_id,
                        &rel_path,
                        ItemType::File,
                        snap.size,
                        snap.mtime_ns,
                        UploadRejectionReason::FileSizeLimitExceeded,
                        "upload_rejected",
                        &warn_msg,
                    )?;
                    Ok(TransferOutcomeKind::UploadRejected)
                }
                Err(TransferError::Api(BoxApiError::StorageQuotaExceeded {
                    status,
                    message,
                    ..
                })) => {
                    let snap =
                        snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                            .unwrap_or(local);
                    let warn_msg = format!(
                        "Cannot upload new version of '{rel_path}': Box account storage quota is full (HTTP {status}: {message}). Local edits kept untouched."
                    );
                    record_upload_rejection(
                        store,
                        root_id,
                        &rel_path,
                        ItemType::File,
                        snap.size,
                        snap.mtime_ns,
                        UploadRejectionReason::StorageQuotaExceeded,
                        "upload_rejected",
                        &warn_msg,
                    )?;
                    Ok(TransferOutcomeKind::UploadRejected)
                }
                Err(TransferError::Api(BoxApiError::Api {
                    status: 400,
                    code: Some(ref code),
                    ref message,
                    ..
                })) if matches!(code.as_str(), "item_name_too_long" | "item_name_invalid") => {
                    let snap =
                        snapshot_single_local_with_inodes(&local_path, &rel_path, trust_inodes)
                            .unwrap_or(local);
                    let warn_msg = format!(
                        "Cannot upload new version of '{rel_path}': Box rejected the file name (HTTP 400 {code}: {message}). Local edits kept untouched."
                    );
                    record_upload_rejection(
                        store,
                        root_id,
                        &rel_path,
                        ItemType::File,
                        snap.size,
                        snap.mtime_ns,
                        UploadRejectionReason::NameConflict,
                        "name_conflict",
                        &warn_msg,
                    )?;
                    Ok(TransferOutcomeKind::UploadRejected)
                }
                Err(TransferError::Api(BoxApiError::PreconditionFailed { .. })) => {
                    // Remote etag raced with our upload: split by 500 MB conflict policy
                    // (or overwrite cleanly with authoritative local version in BackupUploadOnly mode).
                    let remote_entry = client.get_file_info(&box_id).await?;
                    if sync_mode == SyncMode::BackupUploadOnly {
                        let retry_res = upload_file_smart(
                            client,
                            store,
                            &UploadRequest {
                                sync_root_id: root_id,
                                rel_path: &rel_path,
                                parent_folder_id: &parent_id,
                                existing_file_id: Some(&box_id),
                                if_match_etag: remote_entry.etag.as_deref(),
                                local_path: &local_path,
                                content_modified_at: mtime_rfc.as_deref(),
                            },
                            transfer_cfg,
                        )
                        .await;
                        return match retry_res {
                            Ok(up) => {
                                let _ = store.delete_rejected_upload(root_id, &rel_path);
                                let fresh_local = snapshot_single_local_with_inodes(
                                    &local_path,
                                    &rel_path,
                                    trust_inodes,
                                )
                                .unwrap_or(local);
                                store.upsert_tracked_item(&tracked_from_box_entry(
                                    root_id,
                                    &up.entry,
                                    &rel_path,
                                    Some(&fresh_local),
                                    Some(up.file_sha1_hex),
                                    Some(&parent_id),
                                ))?;
                                Ok(TransferOutcomeKind::Uploaded)
                            }
                            Err(TransferError::Api(BoxApiError::Forbidden { message, .. })) => {
                                let snap = snapshot_single_local_with_inodes(
                                    &local_path,
                                    &rel_path,
                                    trust_inodes,
                                )
                                .unwrap_or(local);
                                let warn_msg = format!(
                                    "Cannot upload new version of '{rel_path}': Box file is read-only (HTTP 403: {message}). Local backup file kept untouched."
                                );
                                record_upload_rejection(
                                    store,
                                    root_id,
                                    &rel_path,
                                    ItemType::File,
                                    snap.size,
                                    snap.mtime_ns,
                                    UploadRejectionReason::Forbidden,
                                    "upload_rejected",
                                    &warn_msg,
                                )?;
                                Ok(TransferOutcomeKind::UploadRejected)
                            }
                            Err(TransferError::Io(ref io_err))
                                if is_skippable_local_source_io_error(io_err) =>
                            {
                                log_skipped_transient_upload_source(
                                    store, root_id, &rel_path, io_err,
                                );
                                Ok(TransferOutcomeKind::SkippedTransientLocal)
                            }
                            Err(err) => Err(ReconcileError::Transfer(err)),
                        };
                    }
                    let remote_size = remote_entry.size.unwrap_or(0);
                    let max_size = local.size.max(remote_size);
                    if max_size >= policy.large_conflict_threshold_bytes {
                        let item = TrackedItem {
                            box_id: box_id.clone(),
                            sync_root_id: root_id,
                            parent_box_id: remote_entry.parent.as_ref().map(|p| p.id.clone()),
                            item_type: ItemType::File,
                            rel_path: rel_path.clone(),
                            name: remote_entry.name.clone(),
                            size: remote_size as i64,
                            sha1: remote_entry.sha1.clone(),
                            etag: remote_entry.etag.clone(),
                            remote_modified_at: remote_entry
                                .effective_modified_at()
                                .map(str::to_string),
                            local_mtime_ns: Some(local.mtime_ns),
                            local_dev: local.dev,
                            local_ino: local.ino,
                            sync_state: SyncState::ConflictPendingUser,
                            last_synced_at: None,
                            updated_at: format_utc(Utc::now()),
                        };
                        store.upsert_tracked_item(&item)?;
                        Ok(TransferOutcomeKind::LargeConflictFlagged)
                    } else {
                        let conflict_rel = format_conflict_rel_path(
                            &rel_path,
                            policy.effective_date(),
                            &policy.hostname,
                        );
                        let remote_snap = remote_snapshot_from_entry(
                            &remote_entry,
                            &rel_path,
                            remote_size,
                            remote_entry.sha1.clone(),
                        );
                        let uploaded_copy = resolve_small_conflict_transfer(
                            client,
                            store,
                            transfer_cfg,
                            policy,
                            root_id,
                            root_box_folder_id,
                            root_dir,
                            folder_id_map,
                            trust_inodes,
                            local_write_hook,
                            &rel_path,
                            &conflict_rel,
                            &remote_snap,
                        )
                        .await?;
                        Ok(TransferOutcomeKind::SmallConflictResolved { uploaded_copy })
                    }
                }
                Err(TransferError::Io(ref io_err))
                    if is_skippable_local_source_io_error(io_err) =>
                {
                    log_skipped_transient_upload_source(store, root_id, &rel_path, io_err);
                    Ok(TransferOutcomeKind::SkippedTransientLocal)
                }
                Err(err) => Err(ReconcileError::Transfer(err)),
            }
        }
        SyncAction::DownloadFile { remote } => {
            notify_local_write_hook(local_write_hook, root_id);
            let target_path = root_dir.join(&remote.rel_path);
            let dl = download_file_resumable(
                client,
                store,
                &DownloadRequest {
                    sync_root_id: root_id,
                    box_file_id: &remote.box_id,
                    rel_path: &remote.rel_path,
                    target_path: &target_path,
                    expected_etag: remote.etag.as_deref(),
                    expected_sha1: remote.sha1.as_deref(),
                    expected_size: Some(remote.size),
                    content_modified_at: remote.effective_modified_at(),
                },
            )
            .await?;
            store.upsert_tracked_item(&tracked_from_download(
                root_id,
                &remote,
                &dl,
                trust_inodes,
            ))?;
            Ok(TransferOutcomeKind::Downloaded)
        }
        SyncAction::ResolveSmallConflict {
            rel_path,
            conflict_rel_path,
            remote,
            ..
        } => {
            let uploaded_copy = resolve_small_conflict_transfer(
                client,
                store,
                transfer_cfg,
                policy,
                root_id,
                root_box_folder_id,
                root_dir,
                folder_id_map,
                trust_inodes,
                local_write_hook,
                &rel_path,
                &conflict_rel_path,
                &remote,
            )
            .await?;
            Ok(TransferOutcomeKind::SmallConflictResolved { uploaded_copy })
        }
        _ => unreachable!("non-transfer action dispatched to transfer lane"),
    }
}

#[allow(clippy::too_many_arguments)]
async fn resolve_small_conflict_transfer(
    client: &BoxApiClient,
    store: &StateStore,
    transfer_cfg: &TransferConfig,
    policy: &ReconcilePolicy,
    root_id: i64,
    root_box_folder_id: &str,
    root_dir: &Path,
    folder_id_map: &HashMap<String, String>,
    trust_inodes: bool,
    local_write_hook: Option<&LocalWriteHook>,
    rel_path: &str,
    proposed_conflict_rel_path: &str,
    remote: &RemoteSnapshotEntry,
) -> Result<bool, ReconcileError> {
    notify_local_write_hook(local_write_hook, root_id);
    let conflict_rel_owned = if fs::symlink_metadata(root_dir.join(proposed_conflict_rel_path))
        .is_err()
        && store
            .get_tracked_item_by_rel_path(root_id, proposed_conflict_rel_path)
            .ok()
            .flatten()
            .is_none()
    {
        proposed_conflict_rel_path.to_string()
    } else {
        unique_conflict_rel_path(
            root_dir,
            store,
            root_id,
            rel_path,
            policy.effective_date(),
            &policy.hostname,
        )
    };
    let conflict_rel_path = conflict_rel_owned.as_str();
    let local_path = root_dir.join(rel_path);
    let conflict_path = root_dir.join(conflict_rel_path);
    if let Some(parent) = conflict_path.parent() {
        fs::create_dir_all(parent)?;
    }
    rename_with_lock_retry(&local_path, &conflict_path)?;

    let dl = download_file_resumable(
        client,
        store,
        &DownloadRequest {
            sync_root_id: root_id,
            box_file_id: &remote.box_id,
            rel_path,
            target_path: &local_path,
            expected_etag: remote.etag.as_deref(),
            expected_sha1: remote.sha1.as_deref(),
            expected_size: Some(remote.size),
            content_modified_at: remote.effective_modified_at(),
        },
    )
    .await?;
    store.upsert_tracked_item(&tracked_from_download(root_id, remote, &dl, trust_inodes))?;
    let _ = store.delete_rejected_upload(root_id, rel_path);

    let parent_id = remote.parent_box_id.clone().unwrap_or_else(|| {
        resolve_parent_box_id(conflict_rel_path, root_box_folder_id, folder_id_map)
            .unwrap_or_else(|_| root_box_folder_id.to_string())
    });
    let conflict_mtime_rfc = local_mtime_rfc3339(&conflict_path);
    let up_res = upload_file_smart(
        client,
        store,
        &UploadRequest {
            sync_root_id: root_id,
            rel_path: conflict_rel_path,
            parent_folder_id: &parent_id,
            existing_file_id: None,
            if_match_etag: None,
            local_path: &conflict_path,
            content_modified_at: conflict_mtime_rfc.as_deref(),
        },
        transfer_cfg,
    )
    .await;
    let conflict_snap =
        snapshot_single_local_with_inodes(&conflict_path, conflict_rel_path, trust_inodes).ok();

    match up_res {
        Ok(up) => {
            let _ = store.delete_rejected_upload(root_id, conflict_rel_path);
            store.upsert_tracked_item(&tracked_from_box_entry(
                root_id,
                &up.entry,
                conflict_rel_path,
                conflict_snap.as_ref(),
                Some(up.file_sha1_hex),
                Some(&parent_id),
            ))?;

            let _ = store.log_activity(&NewActivityEntry {
                level: ActivityLevel::Info,
                category: "conflict_auto_copy".to_string(),
                sync_root_id: Some(root_id),
                box_id: Some(remote.box_id.clone()),
                rel_path: Some(rel_path.to_string()),
                message: format!("Created conflicted copy `{conflict_rel_path}`"),
                details_json: None,
            });
            Ok(true)
        }
        Err(TransferError::Api(BoxApiError::Forbidden { message, .. })) => {
            let (sz, mt) = conflict_snap
                .as_ref()
                .map(|s| (s.size, s.mtime_ns))
                .unwrap_or((0, 0));
            let warn_msg = format!(
                "Saved conflicted copy '{conflict_rel_path}' locally and restored Box's '{rel_path}', but parent Box folder is read-only (HTTP 403: {message})"
            );
            record_upload_rejection(
                store,
                root_id,
                conflict_rel_path,
                ItemType::File,
                sz,
                mt,
                UploadRejectionReason::Forbidden,
                "read_only_preserved",
                &warn_msg,
            )?;
            Ok(false)
        }
        Err(TransferError::Api(BoxApiError::FileSizeLimitExceeded {
            status, message, ..
        })) => {
            let (sz, mt) = conflict_snap
                .as_ref()
                .map(|s| (s.size, s.mtime_ns))
                .unwrap_or((0, 0));
            let warn_msg = format!(
                "Saved conflicted copy '{conflict_rel_path}' locally, but it exceeds Box file size limit (HTTP {status}: {message})"
            );
            record_upload_rejection(
                store,
                root_id,
                conflict_rel_path,
                ItemType::File,
                sz,
                mt,
                UploadRejectionReason::FileSizeLimitExceeded,
                "upload_rejected",
                &warn_msg,
            )?;
            Ok(false)
        }
        Err(TransferError::Api(BoxApiError::StorageQuotaExceeded {
            status, message, ..
        })) => {
            let (sz, mt) = conflict_snap
                .as_ref()
                .map(|s| (s.size, s.mtime_ns))
                .unwrap_or((0, 0));
            let warn_msg = format!(
                "Saved conflicted copy '{conflict_rel_path}' locally, but Box storage quota is full (HTTP {status}: {message})"
            );
            record_upload_rejection(
                store,
                root_id,
                conflict_rel_path,
                ItemType::File,
                sz,
                mt,
                UploadRejectionReason::StorageQuotaExceeded,
                "upload_rejected",
                &warn_msg,
            )?;
            Ok(false)
        }
        Err(TransferError::Api(BoxApiError::Conflict { message, .. })) => {
            let (sz, mt) = conflict_snap
                .as_ref()
                .map(|s| (s.size, s.mtime_ns))
                .unwrap_or((0, 0));
            let warn_msg = format!(
                "Saved conflicted copy '{conflict_rel_path}' locally, but name conflicts on Box (HTTP 409: {message})"
            );
            record_upload_rejection(
                store,
                root_id,
                conflict_rel_path,
                ItemType::File,
                sz,
                mt,
                UploadRejectionReason::NameConflict,
                "name_conflict",
                &warn_msg,
            )?;
            Ok(false)
        }
        Err(err) => Err(ReconcileError::Transfer(err)),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn ensure_remote_parents_exist(
    client: &BoxApiClient,
    store: &StateStore,
    root_id: i64,
    root_box_folder_id: &str,
    root_dir: &Path,
    rel_path: &str,
    trust_inodes: bool,
    folder_id_map: &mut HashMap<String, String>,
) -> Result<String, ReconcileError> {
    let parts: Vec<&str> = rel_path.split('/').collect();
    if parts.len() <= 1 {
        return Ok(root_box_folder_id.to_string());
    }
    let mut current_parent = root_box_folder_id.to_string();
    let mut accum = String::new();
    for segment in &parts[..parts.len() - 1] {
        accum = if accum.is_empty() {
            (*segment).to_string()
        } else {
            format!("{accum}/{segment}")
        };
        if let Some(existing_id) = folder_id_map.get(&accum) {
            current_parent = existing_id.clone();
            continue;
        }
        let created = match client.create_folder(&current_parent, segment).await {
            Ok(entry) => entry,
            Err(BoxApiError::Conflict { conflicts, .. }) => {
                if let Some(exact) = conflicts.iter().find(|c| {
                    c.item_type == "folder"
                        && !c.id.is_empty()
                        && c.name.as_deref() == Some(*segment)
                }) {
                    client.get_folder_info(&exact.id).await?
                } else {
                    return Err(ReconcileError::Api(BoxApiError::Conflict {
                        code: Some("item_name_in_use".to_string()),
                        message: format!("Item '{segment}' already exists on Box"),
                        conflicts,
                        request_id: None,
                    }));
                }
            }
            Err(err) => return Err(ReconcileError::Api(err)),
        };
        let local_snap =
            snapshot_single_local_with_inodes(&root_dir.join(&accum), &accum, trust_inodes).ok();
        store.upsert_tracked_item(&tracked_from_box_entry(
            root_id,
            &created,
            &accum,
            local_snap.as_ref(),
            None,
            Some(&current_parent),
        ))?;
        folder_id_map.insert(accum.clone(), created.id.clone());
        current_parent = created.id;
    }
    Ok(current_parent)
}

pub(crate) fn verify_root_marker(
    root_dir: &Path,
    expected_uuid: &str,
) -> Result<(), ReconcileError> {
    if !root_dir.is_dir() {
        return Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: "sync root directory does not exist".to_string(),
        });
    }
    match read_root_marker(root_dir) {
        Ok(marker) if marker.uuid == expected_uuid => Ok(()),
        Ok(marker) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: format!(
                "root marker UUID mismatch (expected {expected_uuid}, found {})",
                marker.uuid
            ),
        }),
        Err(MarkerError::Missing) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: "root marker (.openboxsync-root / .boxsync-root) is missing".to_string(),
        }),
        Err(MarkerError::Invalid(d)) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: format!("root marker invalid: {d}"),
        }),
        Err(MarkerError::Io(e)) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: e.to_string(),
        }),
    }
}

pub(crate) fn verify_root_marker_for_sync_root(
    root: &SyncRoot,
    root_dir: &Path,
    state_root: Option<&Path>,
) -> Result<(), ReconcileError> {
    if !root_dir.is_dir() {
        return Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: "sync root directory does not exist".to_string(),
        });
    }
    match read_root_marker_for_root(root, root_dir, state_root) {
        Ok(marker) if marker.uuid == root.root_marker_uuid => Ok(()),
        Ok(marker) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: format!(
                "root marker UUID mismatch (expected {}, found {})",
                root.root_marker_uuid, marker.uuid
            ),
        }),
        Err(MarkerError::Missing) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: "root marker (.openboxsync-root or detached backup marker) is missing"
                .to_string(),
        }),
        Err(MarkerError::Invalid(d)) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: format!("root marker invalid: {d}"),
        }),
        Err(MarkerError::Io(e)) => Err(ReconcileError::RootSafetyFailed {
            path: root_dir.to_path_buf(),
            detail: e.to_string(),
        }),
    }
}

pub(crate) fn resolve_parent_box_id(
    rel_path: &str,
    root_box_folder_id: &str,
    folder_id_map: &HashMap<String, String>,
) -> Result<String, ReconcileError> {
    let norm = normalize_rel_path(rel_path);
    match norm.rsplit_once('/') {
        None => Ok(root_box_folder_id.to_string()),
        Some((parent_rel, _)) => folder_id_map
            .get(parent_rel)
            .cloned()
            .ok_or_else(|| ReconcileError::MissingParentFolder(parent_rel.to_string())),
    }
}

pub(crate) fn path_depth(rel_path: &str) -> usize {
    rel_path.split('/').filter(|s| !s.is_empty()).count()
}

/// Directly unlinks a file or folder from Linux disk (NEVER moves to `$HOME/.local/share/Trash`),
/// strictly refusing to cross into any active virtual FUSE mountpoint (`fuse`, `fuse.*`, `fusectl`)
/// so remote folder deletes/moves can never invoke FUSE `op_unlink` -> Box `DELETE`.
pub fn unlink_local_path(target: &Path) -> io::Result<()> {
    let live_mounts = MountTable::from_proc_mountinfo().ok();
    if live_mounts
        .as_ref()
        .is_some_and(|mt| mt.is_under_virtual_fuse_mount_lexical(target))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to unlink path inside active virtual FUSE mount: {}",
                target.display()
            ),
        ));
    }
    let os_target = to_os_fs_path(target);
    let meta = match fs::symlink_metadata(&os_target) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if meta.is_dir() && !meta.file_type().is_symlink() {
        let root_dev = metadata_device_id(&os_target, &meta);
        remove_dir_mount_safe(&os_target, root_dev, live_mounts.as_ref())
    } else {
        remove_file_with_lock_retry(&os_target)
    }
}

fn remove_dir_mount_safe(
    dir: &Path,
    expected_dev: Option<i64>,
    live_mounts: Option<&MountTable>,
) -> io::Result<()> {
    if live_mounts.is_some_and(|mt| mt.is_under_virtual_fuse_mount_lexical(dir)) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to recurse into active virtual FUSE mount during delete: {}",
                dir.display()
            ),
        ));
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let child = to_os_fs_path(&entry.path());
        if live_mounts.is_some_and(|mt| mt.is_under_virtual_fuse_mount_lexical(&child)) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to unlink active virtual FUSE mountpoint: {}",
                    child.display()
                ),
            ));
        }
        let meta = match fs::symlink_metadata(&child) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if meta.is_dir() && !meta.file_type().is_symlink() {
            #[cfg(not(unix))]
            let _ = expected_dev;
            #[cfg(unix)]
            if let Some(root_dev) = expected_dev {
                if metadata_device_id(&child, &meta).is_some_and(|d| d != root_dev) {
                    let fresh_mt = MountTable::from_proc_mountinfo().ok();
                    let mt_ref = fresh_mt.as_ref().or(live_mounts);
                    let is_virtual_fuse_or_unknown = match mt_ref {
                        Some(mt) => {
                            mt.is_under_virtual_fuse_mount_lexical(&child)
                                || mt.fstype_for(&child).is_none_or(is_virtual_fuse_fstype)
                        }
                        None => true,
                    };
                    if is_virtual_fuse_or_unknown {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!(
                                "refusing to cross mount boundary into FUSE mount during delete: {}",
                                child.display()
                            ),
                        ));
                    }
                }
            }
            remove_dir_mount_safe(&child, expected_dev, live_mounts)?;
        } else {
            remove_file_with_lock_retry(&child)?;
        }
    }
    crate::platform::retry_on_lock_io(|| fs::remove_dir(dir))
}

/// Scans `root_dir/rel_prefix` for any local symlinks or non-built-in ignored files (e.g.,
/// `.boxignore`d user files like `.env`, `ExclusionRuleType::Glob` files, or non-UTF-8 files)
/// that would be silently destroyed by `dehydrate_clean_*_for_online_only`. Active nested
/// `OnlineOnly` mountpoints and built-in junk (`desktop.ini`, `thumbs.db`, `.DS_Store`, `~$*`,
/// `.openboxsync-root`, `.boxsync-root`, `*.boxpart`, `.noindex`) are skipped safely.
fn collect_non_builtin_ignored_local_paths(
    root_dir: &Path,
    rel_prefix: &str,
    nested_online_rels: &[String],
    global_ignore: &GlobalIgnoreConfig,
    glob_exclusions: &[crate::db::ExclusionRule],
    preserve_root_boxignore: bool,
) -> io::Result<Vec<String>> {
    let start_dir = if rel_prefix.is_empty() {
        root_dir.to_path_buf()
    } else {
        root_dir.join(rel_prefix)
    };
    if !start_dir.is_dir() {
        return Ok(Vec::new());
    }

    // Load global presets/rules, per-root `Glob` exclusion rules, and `.boxignore` from root and any ancestor directories above `rel_prefix`.
    let mut boxignore_only =
        IgnoreFilter::load_from_root_with_global(root_dir, global_ignore, glob_exclusions);
    if !rel_prefix.is_empty() {
        let mut cur_rel = String::new();
        for seg in rel_prefix.split('/').filter(|s| !s.is_empty()) {
            if !cur_rel.is_empty() {
                cur_rel.push('/');
            }
            cur_rel.push_str(seg);
            let sub_bi = root_dir.join(&cur_rel).join(BOXIGNORE_FILENAME);
            if let Ok(content) = fs::read_to_string(&sub_bi) {
                boxignore_only.add_boxignore_file(&cur_rel, &content);
            }
        }
    }

    let is_under_nested_online = |rel: &str| -> bool {
        nested_online_rels.iter().any(|p| {
            rel == p.as_str()
                || rel
                    .strip_prefix(p.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    };

    let mut found = Vec::new();
    let mut stack = vec![(start_dir, rel_prefix.to_string(), boxignore_only)];

    while let Some((dir, cur_rel, mut filter)) = stack.pop() {
        if !cur_rel.is_empty() {
            let sub_bi = dir.join(BOXIGNORE_FILENAME);
            if let Ok(content) = fs::read_to_string(&sub_bi) {
                filter.add_boxignore_file(&cur_rel, &content);
            }
        }
        let rd = match fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => continue,
        };
        for entry in rd {
            let entry = entry?;
            let fname_os = entry.file_name();
            let Some(fname) = fname_os.to_str() else {
                let display_rel = if cur_rel.is_empty() {
                    fname_os.to_string_lossy().into_owned()
                } else {
                    format!("{cur_rel}/{}", fname_os.to_string_lossy())
                };
                found.push(display_rel);
                continue;
            };
            let child_rel = if cur_rel.is_empty() {
                fname.to_string()
            } else {
                format!("{cur_rel}/{fname}")
            };
            if is_under_nested_online(&child_rel) {
                continue;
            }
            if is_builtin_local_ignored_name(fname) {
                continue;
            }
            if preserve_root_boxignore && cur_rel.is_empty() && fname == BOXIGNORE_FILENAME {
                continue;
            }
            let child_path = entry.path();
            let (is_symlink, is_dir) = match entry.file_type() {
                Ok(ft) => (ft.is_symlink(), ft.is_dir()),
                Err(_) => match fs::symlink_metadata(&child_path) {
                    Ok(m) => (m.file_type().is_symlink(), m.is_dir()),
                    Err(_) => continue,
                },
            };
            if is_symlink {
                found.push(child_rel);
                continue;
            }
            if filter.should_ignore_local(&child_rel, is_dir) {
                // Non-builtin ignored file or directory (e.g. `.boxignore`d `.env` or user folder).
                found.push(child_rel);
                continue;
            }
            if is_dir {
                stack.push((child_path, child_rel, filter.clone()));
            }
        }
    }

    Ok(found)
}

/// Discovers coalesced local relative prefixes inside `scope_dir_rel` (`""` for root) that were
/// previously ignored by `old_base_ignore` and are now included by `new_base_ignore`, skipping
/// symlinks, built-in junk, nested `OnlineOnly` mounts, and directories still ignored by `new_base_ignore`.
pub fn find_newly_unignored_local_prefixes(
    root_dir: &Path,
    scope_dir_rel: &str,
    old_base_ignore: &IgnoreFilter,
    new_base_ignore: &IgnoreFilter,
    nested_online_rels: &[String],
) -> io::Result<(Vec<String>, bool)> {
    find_newly_unignored_local_prefixes_with_old_boxignores(
        root_dir,
        scope_dir_rel,
        old_base_ignore,
        new_base_ignore,
        &HashMap::new(),
        nested_online_rels,
    )
}

/// Variant of [`find_newly_unignored_local_prefixes`] that honors pre-edit subdirectory `.boxignore`
/// contents (`old_boxignore_overrides`, mapping `dir_rel -> Option<old_content>`) so relaxing a
/// subdirectory `sub/.boxignore` (e.g. adding `!important.tmp` or removing a rule) compares against
/// the previous `sub/.boxignore` rather than overwriting `old_f` with the newly edited file on disk.
pub fn find_newly_unignored_local_prefixes_with_old_boxignores(
    root_dir: &Path,
    scope_dir_rel: &str,
    old_base_ignore: &IgnoreFilter,
    new_base_ignore: &IgnoreFilter,
    old_boxignore_overrides: &HashMap<String, Option<String>>,
    nested_online_rels: &[String],
) -> io::Result<(Vec<String>, bool)> {
    let norm_scope = normalize_rel_path(scope_dir_rel);
    let start_dir = if norm_scope.is_empty() {
        root_dir.to_path_buf()
    } else {
        root_dir.join(&norm_scope)
    };
    if !start_dir.is_dir() {
        return Ok((Vec::new(), false));
    }

    let is_under_nested_online = |rel: &str| -> bool {
        nested_online_rels.iter().any(|p| {
            rel == p.as_str()
                || rel
                    .strip_prefix(p.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    };

    let build_ancestors = |base: &IgnoreFilter, use_overrides: bool| -> IgnoreFilter {
        let mut f = base.clone();
        if norm_scope.is_empty() {
            return f;
        }
        let parts: Vec<&str> = norm_scope.split('/').collect();
        let mut accum = String::new();
        for segment in &parts[..parts.len().saturating_sub(1)] {
            accum = if accum.is_empty() {
                (*segment).to_string()
            } else {
                format!("{accum}/{segment}")
            };
            if use_overrides {
                if let Some(ov) = old_boxignore_overrides.get(&accum) {
                    if let Some(ref txt) = ov {
                        f.add_boxignore_file(&accum, txt);
                    }
                    continue;
                }
            }
            if let Ok(content) = fs::read_to_string(root_dir.join(&accum).join(BOXIGNORE_FILENAME))
            {
                f.add_boxignore_file(&accum, &content);
            }
        }
        f
    };

    let old_start = build_ancestors(old_base_ignore, true);
    let new_start = build_ancestors(new_base_ignore, false);

    let mut newly_included: Vec<String> = Vec::new();
    let mut shallow_root = false;
    let mut stack = vec![(start_dir, norm_scope, old_start, new_start)];

    while let Some((dir, cur_rel, mut old_f, mut new_f)) = stack.pop() {
        if !cur_rel.is_empty() {
            let sub_bi = dir.join(BOXIGNORE_FILENAME);
            match old_boxignore_overrides.get(&cur_rel) {
                Some(Some(old_txt)) => old_f.add_boxignore_file(&cur_rel, old_txt),
                Some(None) => {}
                None => {
                    if let Ok(content) = fs::read_to_string(&sub_bi) {
                        old_f.add_boxignore_file(&cur_rel, &content);
                    }
                }
            }
            if let Ok(content) = fs::read_to_string(&sub_bi) {
                new_f.add_boxignore_file(&cur_rel, &content);
            }
        }
        let rd = match fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => continue,
        };
        for entry in rd {
            let entry = entry?;
            let fname_os = entry.file_name();
            let Some(fname) = fname_os.to_str() else {
                continue;
            };
            if is_builtin_local_ignored_name(fname) {
                continue;
            }
            let child_rel = if cur_rel.is_empty() {
                fname.to_string()
            } else {
                format!("{cur_rel}/{fname}")
            };
            if is_under_nested_online(&child_rel) {
                continue;
            }
            let (is_symlink, is_dir, is_file) = match entry.file_type() {
                Ok(ft) => (ft.is_symlink(), ft.is_dir(), ft.is_file()),
                Err(_) => match fs::symlink_metadata(entry.path()) {
                    Ok(m) => (m.file_type().is_symlink(), m.is_dir(), m.is_file()),
                    Err(_) => continue,
                },
            };
            if is_symlink || (!is_dir && !is_file) {
                continue;
            }
            if new_f.should_ignore_local(&child_rel, is_dir) {
                continue;
            }
            if old_f.should_ignore_local(&child_rel, is_dir) {
                if cur_rel.is_empty() && !is_dir {
                    shallow_root = true;
                }
                newly_included.push(child_rel);
                continue;
            }
            if is_dir {
                stack.push((entry.path(), child_rel, old_f.clone(), new_f.clone()));
            }
        }
    }

    let coalesced = coalesce_rel_prefixes(&newly_included).unwrap_or_default();
    Ok((coalesced, shallow_root))
}

pub(crate) fn remote_snapshot_from_entry(
    entry: &BoxEntry,
    rel_path: &str,
    fallback_size: u64,
    fallback_sha1: Option<String>,
) -> RemoteSnapshotEntry {
    RemoteSnapshotEntry {
        box_id: entry.id.clone(),
        parent_box_id: entry.parent.as_ref().map(|p| p.id.clone()),
        rel_path: rel_path.to_string(),
        name: entry.name.clone(),
        item_type: ItemType::File,
        size: entry.size.unwrap_or(fallback_size),
        sha1: entry.sha1.clone().or(fallback_sha1),
        etag: entry.etag.clone(),
        modified_at: entry.modified_at.clone(),
        content_modified_at: entry.content_modified_at.clone(),
    }
}

fn local_mtime_rfc3339(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    let mtime_ns = metadata_mtime_ns(&meta)?;
    format_mtime_ns_rfc3339(mtime_ns)
}

fn is_path_dirty_for_deselect(
    full_path: &Path,
    meta: &fs::Metadata,
    baseline: Option<&TrackedItem>,
) -> bool {
    is_snapshot_dirty_for_deselect(full_path, meta.len(), metadata_mtime_ns(meta), baseline)
}

fn is_snapshot_dirty_for_deselect(
    full_path: &Path,
    size: u64,
    mtime_ns: Option<i64>,
    baseline: Option<&TrackedItem>,
) -> bool {
    let Some(b) = baseline else {
        return true;
    };
    if b.sync_state != SyncState::Synced {
        return true;
    };
    if size as i64 != b.size {
        return true;
    }
    if b.local_mtime_ns == mtime_ns {
        return false;
    }
    if let (Some(b_sha1), Ok(actual_sha1)) = (b.sha1.as_deref(), compute_sha1_hex_sync(full_path)) {
        return !b_sha1.eq_ignore_ascii_case(&actual_sha1);
    }
    true
}

/// Collects all unsynced local files belonging to skipped sibling case-collision entries
/// (both direct colliding files and files nested inside colliding folders) so strict deselect
/// never silently deletes untracked case-colliding newcomers under `AbortIfDirty`.
fn collect_case_collision_dirty_files(
    root_dir: &Path,
    base_ignore: &IgnoreFilter,
    collisions: &[CaseCollisionWarning],
) -> Result<Vec<String>, ReconcileError> {
    let mut out = Vec::new();
    for col in collisions {
        match col.item_type {
            ItemType::File => {
                let p = root_dir.join(&col.skipped_rel_path);
                if let Ok(meta) = fs::symlink_metadata(&p) {
                    if !meta.file_type().is_symlink() && meta.is_file() {
                        out.push(col.skipped_rel_path.clone());
                    }
                }
            }
            ItemType::Folder => {
                let start_path = root_dir.join(&col.skipped_rel_path);
                let start_ignore =
                    ignore_for_rel_prefix(root_dir, &col.skipped_rel_path, base_ignore);
                let mut stack = vec![(start_path, col.skipped_rel_path.clone(), start_ignore)];
                while let Some((dir_path, dir_rel, mut dir_ignore)) = stack.pop() {
                    if !dir_rel.is_empty() {
                        if let Ok(content) = fs::read_to_string(dir_path.join(BOXIGNORE_FILENAME)) {
                            dir_ignore.add_boxignore_file(&dir_rel, &content);
                        }
                    }
                    let rd = match fs::read_dir(&dir_path) {
                        Ok(r) => r,
                        Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                        Err(e) => return Err(ReconcileError::Io(e)),
                    };
                    for child_res in rd {
                        let child = child_res?;
                        let file_name = child.file_name();
                        let Some(name) = file_name.to_str() else {
                            continue;
                        };
                        let full = child.path();
                        let meta = match fs::symlink_metadata(&full) {
                            Ok(m) => m,
                            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                            Err(e) => return Err(ReconcileError::Io(e)),
                        };
                        if meta.file_type().is_symlink() {
                            continue;
                        }
                        let is_dir = meta.is_dir();
                        if !is_dir && !meta.is_file() {
                            continue;
                        }
                        let rel = format!("{dir_rel}/{name}");
                        if dir_ignore.should_ignore_local(&rel, is_dir) {
                            continue;
                        }
                        if is_dir {
                            stack.push((full, rel, dir_ignore.clone()));
                        } else {
                            out.push(rel);
                        }
                    }
                }
            }
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

#[allow(dead_code)]
fn snapshot_single_local(path: &Path, rel_path: &str) -> io::Result<LocalSnapshotEntry> {
    snapshot_single_local_with_inodes(path, rel_path, true)
}

pub(crate) fn snapshot_single_local_with_inodes(
    path: &Path,
    rel_path: &str,
    trust_inodes: bool,
) -> io::Result<LocalSnapshotEntry> {
    let meta = fs::symlink_metadata(path)?;
    let name = Path::new(rel_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(rel_path)
        .to_string();
    let is_dir = meta.is_dir();
    let (dev, ino) = extract_dev_ino(path, &meta, trust_inodes);
    Ok(LocalSnapshotEntry {
        rel_path: rel_path.to_string(),
        name,
        item_type: if is_dir {
            ItemType::Folder
        } else {
            ItemType::File
        },
        size: if is_dir { 0 } else { meta.len() },
        mtime_ns: metadata_mtime_ns(&meta).unwrap_or(0),
        dev,
        ino,
        sha1: None,
    })
}

pub(crate) fn tracked_from_remote_and_path(
    remote: &RemoteSnapshotEntry,
    sync_root_id: i64,
    local_path: &Path,
    trust_inodes: bool,
) -> io::Result<TrackedItem> {
    let snap = snapshot_single_local_with_inodes(local_path, &remote.rel_path, trust_inodes).ok();
    Ok(TrackedItem {
        box_id: remote.box_id.clone(),
        sync_root_id,
        parent_box_id: remote.parent_box_id.clone(),
        item_type: remote.item_type,
        rel_path: remote.rel_path.clone(),
        name: remote.name.clone(),
        size: remote.size as i64,
        sha1: remote.sha1.clone(),
        etag: remote.etag.clone(),
        remote_modified_at: remote.effective_modified_at().map(str::to_string),
        local_mtime_ns: snap.as_ref().map(|s| s.mtime_ns),
        local_dev: snap.as_ref().and_then(|s| s.dev),
        local_ino: snap.as_ref().and_then(|s| s.ino),
        sync_state: SyncState::Synced,
        last_synced_at: Some(format_utc(Utc::now())),
        updated_at: format_utc(Utc::now()),
    })
}

pub(crate) fn tracked_from_remote_and_local(
    sync_root_id: i64,
    remote: &RemoteSnapshotEntry,
    local: &LocalSnapshotEntry,
) -> TrackedItem {
    let now = format_utc(Utc::now());
    TrackedItem {
        box_id: remote.box_id.clone(),
        sync_root_id,
        parent_box_id: remote.parent_box_id.clone(),
        item_type: remote.item_type,
        rel_path: remote.rel_path.clone(),
        name: remote.name.clone(),
        size: remote.size as i64,
        sha1: remote.sha1.clone().or_else(|| local.sha1.clone()),
        etag: remote.etag.clone(),
        remote_modified_at: remote.effective_modified_at().map(str::to_string),
        local_mtime_ns: Some(local.mtime_ns),
        local_dev: local.dev,
        local_ino: local.ino,
        sync_state: SyncState::Synced,
        last_synced_at: Some(now.clone()),
        updated_at: now,
    }
}

pub(crate) fn tracked_from_download(
    sync_root_id: i64,
    remote: &RemoteSnapshotEntry,
    dl: &crate::transfers::DownloadOutcome,
    trust_inodes: bool,
) -> TrackedItem {
    let now = format_utc(Utc::now());
    let (local_dev, local_ino) = match (trust_inodes, dl.local_dev, dl.local_ino) {
        (true, Some(d), Some(i)) if i > 0 => (Some(d), Some(i)),
        _ => (None, None),
    };
    TrackedItem {
        box_id: remote.box_id.clone(),
        sync_root_id,
        parent_box_id: remote.parent_box_id.clone(),
        item_type: ItemType::File,
        rel_path: remote.rel_path.clone(),
        name: remote.name.clone(),
        size: dl.size as i64,
        sha1: Some(dl.sha1_hex.clone()),
        etag: remote.etag.clone(),
        remote_modified_at: remote.effective_modified_at().map(str::to_string),
        local_mtime_ns: dl.local_mtime_ns,
        local_dev,
        local_ino,
        sync_state: SyncState::Synced,
        last_synced_at: Some(now.clone()),
        updated_at: now,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn record_upload_rejection(
    store: &StateStore,
    sync_root_id: i64,
    rel_path: &str,
    item_type: ItemType,
    size: u64,
    mtime_ns: i64,
    reason: UploadRejectionReason,
    activity_category: &str,
    message: &str,
) -> Result<(), ReconcileError> {
    store.upsert_rejected_upload(&NewRejectedUpload {
        sync_root_id,
        rel_path: rel_path.to_string(),
        item_type,
        size,
        mtime_ns,
        reason,
        message: message.to_string(),
    })?;
    let _ = store.log_activity(&NewActivityEntry {
        level: ActivityLevel::Warn,
        category: activity_category.to_string(),
        sync_root_id: Some(sync_root_id),
        box_id: None,
        rel_path: Some(rel_path.to_string()),
        message: message.to_string(),
        details_json: None,
    });
    Ok(())
}

fn is_equal_or_under_any_prefix(rel_path: &str, prefixes: &[String]) -> bool {
    prefixes
        .iter()
        .any(|pfx| rel_path == pfx || is_strict_descendant_of(rel_path, pfx))
}

fn is_strict_descendant_of(rel_path: &str, prefix: &str) -> bool {
    rel_path
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

pub(crate) fn tracked_from_box_entry(
    sync_root_id: i64,
    entry: &BoxEntry,
    rel_path: &str,
    local: Option<&LocalSnapshotEntry>,
    computed_sha1: Option<String>,
    fallback_parent_box_id: Option<&str>,
) -> TrackedItem {
    let now = format_utc(Utc::now());
    let item_type = if entry.item_type == "folder" {
        ItemType::Folder
    } else {
        ItemType::File
    };
    TrackedItem {
        box_id: entry.id.clone(),
        sync_root_id,
        parent_box_id: entry
            .parent
            .as_ref()
            .map(|p| p.id.clone())
            .filter(|id| !id.is_empty())
            .or_else(|| fallback_parent_box_id.map(str::to_string)),
        item_type,
        rel_path: rel_path.to_string(),
        name: entry.name.clone(),
        size: entry.size.or_else(|| local.map(|l| l.size)).unwrap_or(0) as i64,
        sha1: entry
            .sha1
            .clone()
            .or(computed_sha1)
            .or_else(|| local.and_then(|l| l.sha1.clone())),
        etag: entry.etag.clone(),
        remote_modified_at: entry.effective_modified_at().map(str::to_string),
        local_mtime_ns: local.map(|l| l.mtime_ns),
        local_dev: local.and_then(|l| l.dev),
        local_ino: local.and_then(|l| l.ino),
        sync_state: SyncState::Synced,
        last_synced_at: Some(now.clone()),
        updated_at: now,
    }
}

#[derive(Debug, Clone)]
enum RootEventScope {
    Untouched,
    Folders(HashMap<String, String>),
    FullRoot,
}

impl RootEventScope {
    fn add_folder(&mut self, folder_box_id: String, rel_path: String) {
        match self {
            Self::Untouched => {
                let mut map = HashMap::new();
                map.insert(folder_box_id, rel_path);
                *self = Self::Folders(map);
            }
            Self::Folders(map) => {
                map.entry(folder_box_id).or_insert(rel_path);
            }
            Self::FullRoot => {}
        }
    }
}

fn is_sync_relevant_event_type(event_type: &str) -> bool {
    matches!(
        event_type,
        "ITEM_CREATE"
            | "ITEM_UPLOAD"
            | "ITEM_MOVE"
            | "ITEM_RENAME"
            | "ITEM_COPY"
            | "ITEM_TRASH"
            | "ITEM_UNDELETE_VIA_TRASH"
            | "ITEM_MAKE_CURRENT_VERSION"
            | "ITEM_MODIFY"
            | "ITEM_SYNC"
            | "ITEM_UNSYNC"
    )
}

fn is_remote_delete_event_type(event_type: &str) -> bool {
    matches!(event_type, "ITEM_TRASH" | "ITEM_DELETE" | "ITEM_PURGE")
}

fn is_folder_tree_structural_event(event_type: &str) -> bool {
    matches!(
        event_type,
        "ITEM_MOVE"
            | "ITEM_RENAME"
            | "ITEM_TRASH"
            | "ITEM_UNDELETE_VIA_TRASH"
            | "ITEM_COPY"
            | "ITEM_SYNC"
            | "ITEM_UNSYNC"
    )
}

fn parent_rel_of(rel_path: &str) -> &str {
    let norm = rel_path.trim_matches('/');
    match norm.rsplit_once('/') {
        Some((parent, _)) => parent,
        None => "",
    }
}

fn coalesce_rel_prefixes(prefixes: &[String]) -> Option<Vec<String>> {
    if prefixes.is_empty() {
        return None;
    }
    let mut cleaned = Vec::with_capacity(prefixes.len());
    for raw in prefixes {
        let norm = normalize_rel_path(raw);
        if norm.is_empty() {
            return None;
        }
        cleaned.push(norm);
    }
    cleaned.sort();
    cleaned.dedup();
    // Because `cleaned` is lexicographically sorted, every `/`-delimited ancestor prefix `p` of
    // `cand` strictly precedes `cand` (`p < cand`). Checking ancestor prefixes in a `HashSet`
    // runs in O(N * depth) instead of O(N * M), avoiding multi-minute stalls when resuming
    // million-file trees with tens of thousands of topmost untracked children.
    let mut out_set: HashSet<String> = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    for cand in cleaned {
        let mut covered = out_set.contains(cand.as_str());
        if !covered {
            let mut end = cand.len();
            while let Some(slash_idx) = cand[..end].rfind('/') {
                if out_set.contains(&cand[..slash_idx]) {
                    covered = true;
                    break;
                }
                end = slash_idx;
            }
        }
        if !covered {
            out_set.insert(cand.clone());
            out.push(cand);
        }
    }
    Some(out)
}

/// Cross-folder move safety guard for scoped subtree reconciliation.
/// Returns `true` when the engine must fall back to a full-root scan before allowing
/// any `DeleteRemote` action (non-POSIX-inode mount, path reappeared, missing inode metadata,
/// or `(dev, ino)` found elsewhere inside `root_dir`).
fn should_fallback_for_scoped_deletes(
    root_dir: &Path,
    base_ignore: &IgnoreFilter,
    baseline: &[TrackedItem],
    actions: &[SyncAction],
    trust_inodes: bool,
) -> bool {
    let deletes: Vec<(&str, &str)> = actions
        .iter()
        .filter_map(|a| match a {
            SyncAction::DeleteRemote {
                box_id, rel_path, ..
            } => Some((box_id.as_str(), rel_path.as_str())),
            _ => None,
        })
        .collect();
    if deletes.is_empty() {
        return false;
    }

    let base_by_id: HashMap<&str, &TrackedItem> =
        baseline.iter().map(|b| (b.box_id.as_str(), b)).collect();

    if !trust_inodes {
        for (box_id, rel_path) in &deletes {
            if fs::symlink_metadata(root_dir.join(rel_path)).is_ok() {
                return true;
            }
            let Some(base) = base_by_id.get(box_id) else {
                return true;
            };
            // On non-POSIX-inode mounts, 0-byte files are never paired as moves, so deleting
            // 0-byte lock/marker files never requires falling back to a full-root disk scan.
            if base.item_type == ItemType::Folder || base.size > 0 {
                return true;
            }
        }
        return false;
    }

    let mut missing_inodes: HashSet<(i64, i64)> = HashSet::new();

    for (box_id, rel_path) in deletes {
        // 1. Re-stat last known path: if it still exists on disk, do not delete remotely.
        if fs::symlink_metadata(root_dir.join(rel_path)).is_ok() {
            return true;
        }
        // 2. Collect recorded `(dev, ino)` to check whether it moved outside the scanned prefixes.
        let Some(base) = base_by_id.get(box_id) else {
            return true;
        };
        match (base.local_dev, base.local_ino) {
            (Some(dev), Some(ino)) if ino != 0 => {
                missing_inodes.insert((dev, ino));
            }
            _ => return true,
        }
    }

    any_inode_present_in_root(root_dir, base_ignore, &missing_inodes)
}

/// Metadata-only walk (zero hashing, zero Box API calls) checking whether any `(dev, ino)`
/// in `needles` still exists anywhere inside `root_dir`.
fn any_inode_present_in_root(
    root_dir: &Path,
    base_ignore: &IgnoreFilter,
    needles: &HashSet<(i64, i64)>,
) -> bool {
    if needles.is_empty() {
        return false;
    }
    let mut stack: Vec<(PathBuf, String, IgnoreFilter)> =
        vec![(root_dir.to_path_buf(), String::new(), base_ignore.clone())];
    while let Some((dir_path, dir_rel, mut dir_ignore)) = stack.pop() {
        if !dir_rel.is_empty() {
            if let Ok(content) = fs::read_to_string(dir_path.join(BOXIGNORE_FILENAME)) {
                dir_ignore.add_boxignore_file(&dir_rel, &content);
            }
        }
        let Ok(rd) = fs::read_dir(&dir_path) else {
            continue;
        };
        for child_res in rd {
            let Ok(child) = child_res else {
                continue;
            };
            let file_name_os = child.file_name();
            let Some(name) = file_name_os.to_str() else {
                continue;
            };
            let full_path = child.path();
            let Ok(meta) = fs::symlink_metadata(&full_path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let is_dir = meta.is_dir();
            if !is_dir && !meta.is_file() {
                continue;
            }
            let rel_path = if dir_rel.is_empty() {
                name.to_string()
            } else {
                format!("{dir_rel}/{name}")
            };
            if dir_ignore.should_ignore_local(&rel_path, is_dir) {
                continue;
            }
            if let Some(id) = file_identity_for_path(&full_path, Some(&meta)) {
                if needles.contains(&(id.dev, id.ino)) {
                    return true;
                }
            }
            if is_dir {
                stack.push((full_path, rel_path, dir_ignore.clone()));
            }
        }
    }
    false
}

pub(crate) fn compute_sha1_hex_sync(path: &Path) -> io::Result<String> {
    compute_sha1_hex_cancellable(path, || false, |_| {})?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Interrupted,
            "SHA-1 computation unexpectedly cancelled",
        )
    })
}

pub(crate) fn compute_sha1_hex_cancellable<C, F>(
    path: &Path,
    is_cancelled: C,
    mut on_bytes: F,
) -> io::Result<Option<String>>
where
    C: Fn() -> bool,
    F: FnMut(u64),
{
    let mut file = File::open(path)?;
    let mut hasher = Sha1::new();
    let mut buf = vec![0u8; DEFAULT_HASH_BUFFER_BYTES];
    loop {
        if is_cancelled() {
            return Ok(None);
        }
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        on_bytes(n as u64);
    }
    Ok(Some(hex::encode(hasher.finalize())))
}

fn detect_hostname() -> String {
    fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "linux".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_policy() -> ReconcilePolicy {
        ReconcilePolicy {
            large_conflict_threshold_bytes: DEFAULT_LARGE_CONFLICT_BYTES,
            max_local_deletes_per_batch: 50,
            low_freq_scan_interval: DEFAULT_LOW_FREQ_SCAN_INTERVAL,
            hostname: "thinkpad".to_string(),
            today: NaiveDate::from_ymd_opt(2026, 11, 26),
        }
    }

    fn base_item(id: &str, rel: &str, size: i64, dev: i64, ino: i64) -> TrackedItem {
        TrackedItem {
            box_id: id.to_string(),
            sync_root_id: 1,
            parent_box_id: Some("0".to_string()),
            item_type: ItemType::File,
            rel_path: rel.to_string(),
            name: Path::new(rel)
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .to_string(),
            size,
            sha1: Some(format!("{id:0>40}")),
            etag: Some("e1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: Some(1_000),
            local_dev: Some(dev),
            local_ino: Some(ino),
            sync_state: SyncState::Synced,
            last_synced_at: None,
            updated_at: String::new(),
        }
    }

    #[test]
    fn test_format_conflict_filename_with_and_without_extension() {
        let d = NaiveDate::from_ymd_opt(2026, 11, 26).unwrap();
        assert_eq!(
            format_conflict_filename("report.pdf", d, "linux-box"),
            "report (conflicted copy 2026-11-26 linux-box).pdf"
        );
        assert_eq!(
            format_conflict_filename("Makefile", d, "linux box"),
            "Makefile (conflicted copy 2026-11-26 linux-box)"
        );
        assert_eq!(
            format_conflict_rel_path("sub/data.tar.gz", d, "host1"),
            "sub/data.tar (conflicted copy 2026-11-26 host1).gz"
        );
    }

    #[test]
    fn test_conflict_threshold_500mb_split() {
        let policy = sample_policy();
        let small_base = base_item("f1", "small.bin", 100, 1, 10);
        let small_local = LocalSnapshotEntry {
            rel_path: "small.bin".to_string(),
            name: "small.bin".to_string(),
            item_type: ItemType::File,
            size: 120,
            mtime_ns: 2_000,
            dev: Some(1),
            ino: Some(10),
            sha1: None,
        };
        let small_remote = RemoteSnapshotEntry {
            box_id: "f1".to_string(),
            parent_box_id: Some("0".to_string()),
            rel_path: "small.bin".to_string(),
            name: "small.bin".to_string(),
            item_type: ItemType::File,
            size: 130,
            sha1: Some("b".repeat(40)),
            etag: Some("e2".to_string()),
            modified_at: None,
            content_modified_at: None,
        };

        let out_small = reconcile_three_way(
            1,
            &[small_base],
            Some(&[small_local]),
            &[small_remote],
            &policy,
            |_| None,
        );
        assert!(matches!(
            out_small,
            ReconcileOutcome::Planned { ref actions }
            if matches!(actions.as_slice(), [SyncAction::ResolveSmallConflict { conflict_rel_path, .. }] if conflict_rel_path == "small (conflicted copy 2026-11-26 thinkpad).bin")
        ));

        let large_base = base_item("f2", "huge.tar", 500 * 1024 * 1024, 1, 20);
        let large_local = LocalSnapshotEntry {
            rel_path: "huge.tar".to_string(),
            name: "huge.tar".to_string(),
            item_type: ItemType::File,
            size: 500 * 1024 * 1024 + 1,
            mtime_ns: 2_000,
            dev: Some(1),
            ino: Some(20),
            sha1: None,
        };
        let large_remote = RemoteSnapshotEntry {
            box_id: "f2".to_string(),
            parent_box_id: Some("0".to_string()),
            rel_path: "huge.tar".to_string(),
            name: "huge.tar".to_string(),
            item_type: ItemType::File,
            size: 500 * 1024 * 1024 + 2,
            sha1: Some("c".repeat(40)),
            etag: Some("e2".to_string()),
            modified_at: None,
            content_modified_at: None,
        };

        let out_large = reconcile_three_way(
            1,
            &[large_base],
            Some(&[large_local]),
            &[large_remote],
            &policy,
            |_| None,
        );
        assert!(matches!(
            out_large,
            ReconcileOutcome::Planned { ref actions }
            if matches!(actions.as_slice(), [SyncAction::FlagLargeConflict { box_id, .. }] if box_id == "f2")
        ));
    }

    #[test]
    fn test_mass_delete_circuit_breaker_at_50_vs_51() {
        let policy = sample_policy();
        let make_pair = |n: usize| {
            let base: Vec<_> = (0..n)
                .map(|i| {
                    base_item(
                        &format!("f{i}"),
                        &format!("doc_{i}.txt"),
                        10,
                        1,
                        i as i64 + 1,
                    )
                })
                .collect();
            let remote: Vec<_> = (0..n)
                .map(|i| RemoteSnapshotEntry {
                    box_id: format!("f{i}"),
                    parent_box_id: Some("0".to_string()),
                    rel_path: format!("doc_{i}.txt"),
                    name: format!("doc_{i}.txt"),
                    item_type: ItemType::File,
                    size: 10,
                    sha1: base[i].sha1.clone(),
                    etag: Some("e1".to_string()),
                    modified_at: None,
                    content_modified_at: None,
                })
                .collect();
            (base, remote)
        };

        let (base50, remote50) = make_pair(50);
        let ok50 = reconcile_three_way(1, &base50, Some(&[]), &remote50, &policy, |_| None);
        assert!(matches!(ok50, ReconcileOutcome::Planned { ref actions } if actions.len() == 50));

        let (base51, remote51) = make_pair(51);
        let tripped = reconcile_three_way(1, &base51, Some(&[]), &remote51, &policy, |_| None);
        assert!(matches!(
            tripped,
            ReconcileOutcome::CircuitBreakerTripped {
                detected_file_deletes: 51,
                limit: 50,
                ..
            }
        ));
    }

    #[test]
    fn test_format_readonly_copy_filename_and_unique_collision_suffix() {
        let d = NaiveDate::from_ymd_opt(2026, 11, 29).unwrap();
        assert_eq!(
            format_readonly_copy_filename("budget.xlsx", d, "thinkpad"),
            "budget (read-only local copy 2026-11-29 thinkpad).xlsx"
        );
        assert_eq!(
            format_readonly_copy_filename("README", d, "lab ws"),
            "README (read-only local copy 2026-11-29 lab-ws)"
        );

        let tmp = tempfile::TempDir::new().unwrap();
        let sub = tmp.path().join("shared");
        fs::create_dir_all(&sub).unwrap();
        let first = unique_readonly_copy_rel_path(tmp.path(), "shared/spec.pdf", d, "host1");
        assert_eq!(
            first,
            "shared/spec (read-only local copy 2026-11-29 host1).pdf"
        );
        fs::write(tmp.path().join(&first), b"v1").unwrap();
        let second = unique_readonly_copy_rel_path(tmp.path(), "shared/spec.pdf", d, "host1");
        assert_eq!(
            second,
            "shared/spec (read-only local copy 2026-11-29 host1 2).pdf"
        );
    }

    #[test]
    fn test_reconcile_three_way_disables_dev_ino_move_on_non_posix_fs_but_keeps_sha1_move() {
        let policy = sample_policy();

        // Scenario:
        // - `alpha.txt` (10 B, sha1 = "a"*40, synthetic dev=42, ino=777) was deleted locally on exFAT,
        //   and exFAT recycled synthetic `(dev=42, ino=777)` onto brand-new `beta.txt` (99 B, sha1 = "b"*40).
        // - `gamma.txt` (25 B, sha1 = "c"*40, synthetic dev=42, ino=100) was moved locally to
        //   `archive/gamma.txt` where exFAT assigned a brand-new synthetic inode `9999`!
        let mut base_alpha = base_item("f-alpha", "alpha.txt", 10, 42, 777);
        base_alpha.sha1 = Some("a".repeat(40));
        let mut base_gamma = base_item("f-gamma", "gamma.txt", 25, 42, 100);
        base_gamma.sha1 = Some("c".repeat(40));

        let remotes = vec![
            RemoteSnapshotEntry {
                box_id: "f-alpha".to_string(),
                parent_box_id: Some("0".to_string()),
                rel_path: "alpha.txt".to_string(),
                name: "alpha.txt".to_string(),
                item_type: ItemType::File,
                size: 10,
                sha1: Some("a".repeat(40)),
                etag: Some("e1".to_string()),
                modified_at: None,
                content_modified_at: None,
            },
            RemoteSnapshotEntry {
                box_id: "f-gamma".to_string(),
                parent_box_id: Some("0".to_string()),
                rel_path: "gamma.txt".to_string(),
                name: "gamma.txt".to_string(),
                item_type: ItemType::File,
                size: 25,
                sha1: Some("c".repeat(40)),
                etag: Some("e1".to_string()),
                modified_at: None,
                content_modified_at: None,
            },
            RemoteSnapshotEntry {
                box_id: "fld-arch".to_string(),
                parent_box_id: Some("0".to_string()),
                rel_path: "archive".to_string(),
                name: "archive".to_string(),
                item_type: ItemType::Folder,
                size: 0,
                sha1: None,
                etag: Some("e1".to_string()),
                modified_at: None,
                content_modified_at: None,
            },
        ];
        let mut base_arch = base_item("fld-arch", "archive", 0, 42, 50);
        base_arch.item_type = ItemType::Folder;
        base_arch.sha1 = None;

        let locals = vec![
            LocalSnapshotEntry {
                rel_path: "archive".to_string(),
                name: "archive".to_string(),
                item_type: ItemType::Folder,
                size: 0,
                mtime_ns: 1_000,
                dev: Some(42),
                ino: Some(50),
                sha1: None,
            },
            LocalSnapshotEntry {
                rel_path: "beta.txt".to_string(),
                name: "beta.txt".to_string(),
                item_type: ItemType::File,
                size: 99,
                mtime_ns: 5_000,
                dev: Some(42),
                ino: Some(777), // Recycled synthetic inode!
                sha1: None,
            },
            LocalSnapshotEntry {
                rel_path: "archive/gamma.txt".to_string(),
                name: "gamma.txt".to_string(),
                item_type: ItemType::File,
                size: 25,
                mtime_ns: 1_000,
                dev: Some(42),
                ino: Some(9999), // Changed synthetic inode on exFAT move!
                sha1: None,
            },
        ];

        let outcome = reconcile_three_way_with_inode_policy(
            1,
            &[base_arch, base_alpha, base_gamma],
            Some(&locals),
            &remotes,
            &policy,
            false, // trust_local_inodes = false (exFAT/NTFS/FUSE)
            |rel| match rel {
                "beta.txt" => Some("b".repeat(40)),
                "archive/gamma.txt" => Some("c".repeat(40)),
                _ => None,
            },
        );

        let ReconcileOutcome::Planned { actions } = outcome else {
            panic!("expected Planned outcome");
        };

        // Must NOT emit a false RemoteMoveRename for `f-alpha` -> `beta.txt`!
        assert!(!actions.iter().any(|a| matches!(
            a,
            SyncAction::RemoteMoveRename { box_id, .. } if box_id == "f-alpha"
        )));
        // Must emit DeleteRemote for `f-alpha` and UploadNewFile for `beta.txt`:
        assert!(actions.iter().any(|a| matches!(
            a,
            SyncAction::DeleteRemote { box_id, rel_path, .. }
                if box_id == "f-alpha" && rel_path == "alpha.txt"
        )));
        assert!(actions.iter().any(|a| matches!(
            a,
            SyncAction::UploadNewFile { rel_path, .. } if rel_path == "beta.txt"
        )));
        // And MUST still infer `gamma.txt` -> `archive/gamma.txt` via `(size, sha1)` without re-upload!
        assert!(actions.iter().any(|a| matches!(
            a,
            SyncAction::RemoteMoveRename {
                box_id,
                from_rel_path,
                to_rel_path,
                ..
            } if box_id == "f-gamma" && from_rel_path == "gamma.txt" && to_rel_path == "archive/gamma.txt"
        )));
    }

    #[test]
    fn test_coalesce_rel_prefixes_handles_dash_slash_ordering_and_scales_linearly() {
        // '-' (0x2D) sorts before '/' (0x2F), so `"a-b"` sits between `"a"` and `"a/c"`.
        let tricky = vec![
            "a/c/d.txt".to_string(),
            "a-b/x.txt".to_string(),
            "a".to_string(),
            "a-b".to_string(),
            "a.bak".to_string(),
        ];
        assert_eq!(
            coalesce_rel_prefixes(&tricky),
            Some(vec![
                "a".to_string(),
                "a-b".to_string(),
                "a.bak".to_string()
            ])
        );

        // 50,000 distinct topmost prefixes + 50,000 descendants: old O(N*M) took minutes;
        // HashSet ancestor lookup finishes in well under 2 seconds even in debug builds.
        let mut big = Vec::with_capacity(100_000);
        for i in 0..50_000usize {
            big.push(format!("user/dir_{i:05}"));
            big.push(format!("user/dir_{i:05}/nested/file.dat"));
        }
        let started = std::time::Instant::now();
        let out = coalesce_rel_prefixes(&big).unwrap();
        let elapsed = started.elapsed();
        assert_eq!(out.len(), 50_000);
        assert!(
            elapsed < Duration::from_secs(3),
            "coalesce_rel_prefixes regressed to O(N^2): took {elapsed:?} for 100k paths"
        );
    }
}
