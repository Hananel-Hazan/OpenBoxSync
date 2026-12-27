use super::planner::{coalesce_rel_prefixes, normalize_local_rel_path, parent_rel_of};
use super::*;
use crate::platform::is_lack_of_resources;
use crate::safe_namemap::{
    encode_safe_box_name, is_reserved_namemap_filename, IncompatibleNamePolicy,
};
use std::borrow::Cow;

/// Filename compatibility configuration passed into local disk scanners.
///
/// Defaults to [`IncompatibleNamePolicy::Skip`] with `preserve_tracked_invalid_names = false`,
/// which executes the exact `O(1)` zero-allocation fast path on all `ActiveTwoWay`, `LowFreqClone`,
/// and default `BackupUploadOnly` roots.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct LocalScanNameConfig {
    pub(super) policy: IncompatibleNamePolicy,
    /// Set when a `BackupUploadOnly` root currently has `>= 1` tracked item with a mapped
    /// `remote_name` (either still in `SafeMap` mode for winner-deletion stability, or after
    /// toggling `SafeMap -> Skip` so previously backed-up mapped items are never treated as
    /// local deletions).
    pub(super) preserve_tracked_invalid_names: bool,
}

impl LocalScanNameConfig {
    #[inline]
    pub(super) const fn skip_default() -> Self {
        Self {
            policy: IncompatibleNamePolicy::Skip,
            preserve_tracked_invalid_names: false,
        }
    }

    #[inline]
    pub(super) const fn is_zero_overhead_skip(self) -> bool {
        !self.policy.is_safe_map() && !self.preserve_tracked_invalid_names
    }
}

/// Scan-time environment passed to local directory scanners, keeping transient mount state
/// (`missing_disks`) cleanly separate from pure [`IgnoreFilter`] rules.
#[derive(Clone, Copy)]
pub struct ScanContext<'a> {
    pub ignore: &'a IgnoreFilter,
    pub missing_disks: &'a [String],
}

impl<'a> ScanContext<'a> {
    #[inline]
    pub const fn new(ignore: &'a IgnoreFilter, missing_disks: &'a [String]) -> Self {
        Self {
            ignore,
            missing_disks,
        }
    }

    #[inline]
    pub const fn ignore_only(ignore: &'a IgnoreFilter) -> Self {
        Self {
            ignore,
            missing_disks: &[],
        }
    }
}

/// Shared lookup closures and policy flags threaded through local directory scanners.
pub(super) struct LocalScanPolicy<'a, T, R> {
    pub(super) is_tracked: &'a T,
    pub(super) existing_remote_name: &'a R,
    pub(super) name_cfg: LocalScanNameConfig,
    pub(super) trust_posix_inodes: bool,
    pub(super) missing_disks: &'a [String],
}

impl<T, R> Clone for LocalScanPolicy<'_, T, R> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T, R> Copy for LocalScanPolicy<'_, T, R> {}

/// Bounded single-pass subtree probe/scan request starting at a directory whose parent was
/// already scanned.
pub(super) struct SubtreeProbeSpec<'a> {
    pub(super) norm_start: &'a str,
    pub(super) start_remote_name: Option<String>,
    pub(super) start_ignore: Arc<IgnoreFilter>,
    pub(super) limit: usize,
}

/// Options controlling bounded concurrent remote Box subtree crawls.
pub(in crate::reconciler) struct RemoteCrawlOptions<'a> {
    pub(in crate::reconciler) ignore: &'a IgnoreFilter,
    pub(in crate::reconciler) local_root_for_sub_boxignore: Option<&'a Path>,
    pub(in crate::reconciler) concurrency: usize,
    pub(in crate::reconciler) cancel: Option<&'a CancelSignal>,
}

/// Scans a local sync root directory without hashing unchanged files and without following symlinks,
/// skipping sibling case-only filename collision newcomers.
pub fn scan_local_tree(
    root_dir: &Path,
    base_ignore: &IgnoreFilter,
) -> Result<Vec<LocalSnapshotEntry>, ReconcileError> {
    Ok(scan_local_tree_checked(root_dir, base_ignore, None, true)?.entries)
}

/// Scans a local sync root directory with sibling case-only collision reporting, explicit
/// missing-disk awareness, and optional tracked-item preference + POSIX-inode policy.
pub fn scan_local_tree_checked_with_context(
    root_dir: &Path,
    ctx: ScanContext<'_>,
    tracked_rel_paths: Option<&HashSet<String>>,
    trust_posix_inodes: bool,
) -> Result<LocalScanOutput, ReconcileError> {
    scan_local_subtree_checked_with_context(
        root_dir,
        "",
        ctx,
        tracked_rel_paths,
        trust_posix_inodes,
    )
}

/// Scans a local sync root directory with sibling case-only collision reporting and optional
/// tracked-item preference + POSIX-inode policy.
pub fn scan_local_tree_checked(
    root_dir: &Path,
    base_ignore: &IgnoreFilter,
    tracked_rel_paths: Option<&HashSet<String>>,
    trust_posix_inodes: bool,
) -> Result<LocalScanOutput, ReconcileError> {
    scan_local_tree_checked_with_context(
        root_dir,
        ScanContext::ignore_only(base_ignore),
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

/// Scans a single relative subtree with explicit missing-disk context.
pub fn scan_local_subtree_checked_with_context(
    root_dir: &Path,
    start_rel: &str,
    ctx: ScanContext<'_>,
    tracked_rel_paths: Option<&HashSet<String>>,
    trust_posix_inodes: bool,
) -> Result<LocalScanOutput, ReconcileError> {
    scan_local_subtree_checked_with_context_and_progress(
        root_dir,
        start_rel,
        ctx,
        tracked_rel_paths,
        trust_posix_inodes,
        None,
        |_| {},
    )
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
    scan_local_subtree_checked_with_context(
        root_dir,
        start_rel,
        ScanContext::ignore_only(base_ignore),
        tracked_rel_paths,
        trust_posix_inodes,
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
    on_progress: F,
) -> Result<LocalScanOutput, ReconcileError>
where
    F: FnMut(LocalScanProgress) + Send,
{
    scan_local_subtree_checked_with_context_and_progress(
        root_dir,
        start_rel,
        ScanContext::ignore_only(base_ignore),
        tracked_rel_paths,
        trust_posix_inodes,
        cancel,
        on_progress,
    )
}

#[derive(Default)]
struct ParentSiblingScanEntry {
    case_collisions: HashMap<String, CaseCollisionWarning>,
    invalid_names: HashMap<String, InvalidNameWarning>,
    remote_names: HashMap<String, String>,
}

/// Deduplicates direct-child parent directory scans across multiple scoped prefixes that share
/// the same parent directory (avoiding repeated `read_dir` + sibling `lstat` walks).
#[derive(Default)]
pub(crate) struct ParentSiblingScanCache {
    by_parent: HashMap<String, ParentSiblingScanEntry>,
    #[cfg(test)]
    parent_dir_scans: usize,
}

impl ParentSiblingScanCache {
    #[cfg(test)]
    pub(crate) fn parent_dir_scans(&self) -> usize {
        self.parent_dir_scans
    }

    fn lookup_or_scan<T, R>(
        &mut self,
        root_dir: &Path,
        parent_rel: &str,
        base_ignore: &IgnoreFilter,
        policy: LocalScanPolicy<'_, T, R>,
    ) -> Result<&ParentSiblingScanEntry, ReconcileError>
    where
        T: Fn(&str) -> bool + Sync,
        R: Fn(&str) -> Option<String> + Sync,
    {
        if !self.by_parent.contains_key(parent_rel) {
            let (_, sibling_scan) = scan_local_direct_children_checked_with_policy_lookup(
                root_dir,
                parent_rel,
                base_ignore,
                policy,
            )?;
            #[cfg(test)]
            {
                self.parent_dir_scans += 1;
            }
            let mut entry = ParentSiblingScanEntry::default();
            for col in sibling_scan.case_collisions {
                entry
                    .case_collisions
                    .entry(col.skipped_rel_path.clone())
                    .or_insert(col);
            }
            for inv in sibling_scan.invalid_names {
                entry
                    .invalid_names
                    .entry(inv.skipped_rel_path.clone())
                    .or_insert(inv);
            }
            for snap in sibling_scan.entries {
                if let Some(remote_name) = snap.remote_name {
                    entry
                        .remote_names
                        .entry(snap.rel_path)
                        .or_insert(remote_name);
                }
            }
            self.by_parent.insert(parent_rel.to_string(), entry);
        }
        Ok(&self.by_parent[parent_rel])
    }
}

/// Scans a single relative subtree with explicit missing-disk context, cooperative cancellation,
/// and live directory progress.
pub(crate) fn scan_local_subtree_checked_with_context_and_progress<F>(
    root_dir: &Path,
    start_rel: &str,
    ctx: ScanContext<'_>,
    tracked_rel_paths: Option<&HashSet<String>>,
    trust_posix_inodes: bool,
    cancel: Option<&CancelSignal>,
    on_progress: F,
) -> Result<LocalScanOutput, ReconcileError>
where
    F: FnMut(LocalScanProgress) + Send,
{
    scan_local_subtree_checked_with_context_and_parent_cache(
        root_dir,
        start_rel,
        ctx,
        tracked_rel_paths,
        trust_posix_inodes,
        cancel,
        None,
        on_progress,
    )
}

/// Variant of [`scan_local_subtree_checked_with_context_and_progress`] that reuses a caller-owned
/// [`ParentSiblingScanCache`] so scanning many sibling prefixes under the same parent directory
/// performs at most one direct-child scan per unique parent directory.
#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_local_subtree_checked_with_context_and_parent_cache<F>(
    root_dir: &Path,
    start_rel: &str,
    ctx: ScanContext<'_>,
    tracked_rel_paths: Option<&HashSet<String>>,
    trust_posix_inodes: bool,
    cancel: Option<&CancelSignal>,
    parent_cache: Option<&mut ParentSiblingScanCache>,
    on_progress: F,
) -> Result<LocalScanOutput, ReconcileError>
where
    F: FnMut(LocalScanProgress) + Send,
{
    let is_tracked = |rel: &str| tracked_rel_paths.is_some_and(|set| set.contains(rel));
    let no_remote = |_: &str| None;
    let policy = LocalScanPolicy {
        is_tracked: &is_tracked,
        existing_remote_name: &no_remote,
        name_cfg: LocalScanNameConfig::skip_default(),
        trust_posix_inodes,
        missing_disks: ctx.missing_disks,
    };
    scan_local_subtree_checked_with_policy_and_lookup_and_cache(
        root_dir,
        start_rel,
        ctx.ignore,
        policy,
        cancel,
        parent_cache,
        on_progress,
    )
}

struct PendingScanDir {
    dir_path: PathBuf,
    dir_rel: String,
    dir_ignore: Arc<IgnoreFilter>,
    /// Present when this directory's snapshot was deferred until its own single `read_dir`
    /// verifies it is not an auto-detected environment or cache directory.
    deferred_snap: Option<LocalSnapshotEntry>,
}

struct ParallelScanContext<'a, F> {
    initial_dirs: Vec<PendingScanDir>,
    initial_dirs_scanned: usize,
    initial_entries_len: usize,
    initial_total_bytes: u64,
    cancel: Option<&'a CancelSignal>,
    on_progress: &'a mut F,
}

struct ParallelWorkerOutput {
    entries: Vec<LocalSnapshotEntry>,
    collisions: Vec<CaseCollisionWarning>,
    invalid_names: Vec<InvalidNameWarning>,
    unreadable: Vec<String>,
}

fn run_parallel_local_scan_workers<T, R, F>(
    ctx: ParallelScanContext<'_, F>,
    policy: LocalScanPolicy<'_, T, R>,
) -> Result<Vec<ParallelWorkerOutput>, ReconcileError>
where
    T: Fn(&str) -> bool + Sync,
    R: Fn(&str) -> Option<String> + Sync,
    F: FnMut(LocalScanProgress) + Send,
{
    let worker_count = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .clamp(2, 4)
        .min(ctx.initial_dirs.len());
    struct ParallelScanQueue {
        pending: VecDeque<PendingScanDir>,
        active_workers: usize,
        aborted: bool,
    }
    let queue_lock = std::sync::Mutex::new(ParallelScanQueue {
        pending: ctx.initial_dirs.into_iter().collect(),
        active_workers: 0,
        aborted: false,
    });
    let queue_cv = std::sync::Condvar::new();
    let fatal_err: std::sync::Mutex<Option<ReconcileError>> = std::sync::Mutex::new(None);
    let shared_dirs = std::sync::atomic::AtomicUsize::new(ctx.initial_dirs_scanned);
    let shared_entries = std::sync::atomic::AtomicUsize::new(ctx.initial_entries_len);
    let shared_bytes = std::sync::atomic::AtomicU64::new(ctx.initial_total_bytes);
    let progress_lock = std::sync::Mutex::new(ctx.on_progress);
    let cancel = ctx.cancel;

    struct ActiveWorkerGuard<'a> {
        queue: &'a std::sync::Mutex<ParallelScanQueue>,
        cv: &'a std::sync::Condvar,
        armed: bool,
    }

    impl Drop for ActiveWorkerGuard<'_> {
        fn drop(&mut self) {
            if self.armed {
                let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
                q.active_workers = q.active_workers.saturating_sub(1);
                if std::thread::panicking() {
                    q.aborted = true;
                }
                self.cv.notify_all();
            }
        }
    }

    let worker_results: Result<Vec<ParallelWorkerOutput>, ReconcileError> =
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(worker_count);
            for _ in 0..worker_count {
                let q_ref = &queue_lock;
                let cv_ref = &queue_cv;
                let err_ref = &fatal_err;
                let dirs_ref = &shared_dirs;
                let entries_ref = &shared_entries;
                let bytes_ref = &shared_bytes;
                let prog_ref = &progress_lock;
                handles.push(scope.spawn(move || {
                    let mut out = ParallelWorkerOutput {
                        entries: Vec::new(),
                        collisions: Vec::new(),
                        invalid_names: Vec::new(),
                        unreadable: Vec::new(),
                    };
                    loop {
                        let work = {
                            let mut q = q_ref.lock().unwrap_or_else(|e| e.into_inner());
                            loop {
                                if q.aborted || cancel.is_some_and(CancelSignal::is_cancelled) {
                                    q.aborted = true;
                                    cv_ref.notify_all();
                                    return out;
                                }
                                if let Some(item) = q.pending.pop_front() {
                                    q.active_workers += 1;
                                    break Some(item);
                                }
                                if q.active_workers == 0 {
                                    cv_ref.notify_all();
                                    break None;
                                }
                                q = cv_ref.wait(q).unwrap_or_else(|e| e.into_inner());
                            }
                        };
                        let Some(PendingScanDir {
                            dir_path,
                            dir_rel,
                            dir_ignore,
                            deferred_snap,
                        }) = work
                        else {
                            break;
                        };
                        let mut active_guard = ActiveWorkerGuard {
                            queue: q_ref,
                            cv: cv_ref,
                            armed: true,
                        };
                        let check_self_as_env = deferred_snap.is_some();
                        let scan_res = read_and_filter_dir_children_with_boxignore_policy_lookup(
                            &dir_path,
                            &dir_rel,
                            dir_ignore,
                            policy,
                            check_self_as_env,
                            DirEnvCheckMode::DeferToChildVisit,
                        );
                        match scan_res {
                            Ok(ReadDirBatchOutcome::SkippedEnv) => {
                                let mut q = q_ref.lock().unwrap_or_else(|e| e.into_inner());
                                q.active_workers = q.active_workers.saturating_sub(1);
                                active_guard.armed = false;
                                if q.pending.is_empty() && q.active_workers == 0 {
                                    cv_ref.notify_all();
                                }
                            }
                            Ok(ReadDirBatchOutcome::Scanned(eff_ignore, batch)) => {
                                out.collisions.extend(batch.collisions);
                                out.invalid_names.extend(batch.invalid_names);
                                out.unreadable.extend(batch.unreadable);
                                let mut new_dirs = Vec::new();
                                let mut added_entries = 0usize;
                                let mut added_bytes = 0u64;
                                if let Some(self_snap) = deferred_snap {
                                    out.entries.push(self_snap);
                                    added_entries += 1;
                                }
                                let defer_child_dirs = eff_ignore.skips_detected_envs();
                                for snap in batch.kept {
                                    let is_dir = snap.item_type == ItemType::Folder;
                                    if is_dir {
                                        let child_path = dir_path.join(&snap.name);
                                        let rel_path = snap.rel_path.clone();
                                        if defer_child_dirs {
                                            new_dirs.push(PendingScanDir {
                                                dir_path: child_path,
                                                dir_rel: rel_path,
                                                dir_ignore: Arc::clone(&eff_ignore),
                                                deferred_snap: Some(snap),
                                            });
                                        } else {
                                            out.entries.push(snap);
                                            added_entries += 1;
                                            new_dirs.push(PendingScanDir {
                                                dir_path: child_path,
                                                dir_rel: rel_path,
                                                dir_ignore: Arc::clone(&eff_ignore),
                                                deferred_snap: None,
                                            });
                                        }
                                    } else {
                                        added_bytes = added_bytes.saturating_add(snap.size);
                                        out.entries.push(snap);
                                        added_entries += 1;
                                    }
                                }
                                {
                                    let mut q = q_ref.lock().unwrap_or_else(|e| e.into_inner());
                                    q.active_workers = q.active_workers.saturating_sub(1);
                                    active_guard.armed = false;
                                    if !new_dirs.is_empty() && !q.aborted {
                                        q.pending.extend(new_dirs);
                                        cv_ref.notify_all();
                                    } else if q.pending.is_empty() && q.active_workers == 0 {
                                        cv_ref.notify_all();
                                    }
                                }
                                let d_now = dirs_ref.fetch_add(1, Ordering::Relaxed) + 1;
                                let e_now = entries_ref.fetch_add(added_entries, Ordering::Relaxed)
                                    + added_entries;
                                let b_now = bytes_ref.fetch_add(added_bytes, Ordering::Relaxed)
                                    + added_bytes;
                                if d_now.is_multiple_of(250) {
                                    if let Ok(mut cb) = prog_ref.try_lock() {
                                        (*cb)(LocalScanProgress {
                                            dirs_scanned: d_now,
                                            entries_found: e_now,
                                            total_bytes: b_now,
                                            current_path: (!dir_rel.is_empty()).then_some(dir_rel),
                                        });
                                    }
                                }
                            }
                            Err(err) => {
                                {
                                    let mut guard =
                                        err_ref.lock().unwrap_or_else(|e| e.into_inner());
                                    if guard.is_none() {
                                        *guard = Some(err);
                                    }
                                }
                                let mut q = q_ref.lock().unwrap_or_else(|e| e.into_inner());
                                q.active_workers = q.active_workers.saturating_sub(1);
                                active_guard.armed = false;
                                q.aborted = true;
                                cv_ref.notify_all();
                                return out;
                            }
                        }
                    }
                    out
                }));
            }
            let mut outputs = Vec::with_capacity(handles.len());
            let mut panic_err: Option<ReconcileError> = None;
            for h in handles {
                match h.join() {
                    Ok(out) => outputs.push(out),
                    Err(_) => {
                        if panic_err.is_none() {
                            panic_err = Some(ReconcileError::Io(io::Error::other(
                                "local scan worker thread panicked",
                            )));
                        }
                    }
                }
            }
            if let Some(err) = panic_err {
                Err(err)
            } else {
                Ok(outputs)
            }
        });
    let worker_outputs = worker_results?;

    if let Some(err) = fatal_err.into_inner().unwrap_or_else(|e| e.into_inner()) {
        return Err(err);
    }
    if cancel.is_some_and(CancelSignal::is_cancelled) {
        return Err(ReconcileError::Cancelled);
    }
    Ok(worker_outputs)
}

/// Policy-aware local subtree scanner supporting opt-in `BackupUploadOnly` safe filename mapping
/// (`IncompatibleNamePolicy::SafeMap`) and `SafeMap -> Skip` tracked-item preservation with lazy
/// `Sync` lookup closures (zero extra allocations or DB calls on default `Skip` roots).
pub(super) fn scan_local_subtree_checked_with_policy_and_lookup_and_progress<T, R, F>(
    root_dir: &Path,
    start_rel: &str,
    base_ignore: &IgnoreFilter,
    policy: LocalScanPolicy<'_, T, R>,
    cancel: Option<&CancelSignal>,
    on_progress: F,
) -> Result<LocalScanOutput, ReconcileError>
where
    T: Fn(&str) -> bool + Sync,
    R: Fn(&str) -> Option<String> + Sync,
    F: FnMut(LocalScanProgress) + Send,
{
    scan_local_subtree_checked_with_policy_and_lookup_and_cache(
        root_dir,
        start_rel,
        base_ignore,
        policy,
        cancel,
        None,
        on_progress,
    )
}

#[allow(clippy::too_many_arguments)]
fn scan_local_subtree_checked_with_policy_and_lookup_and_cache<T, R, F>(
    root_dir: &Path,
    start_rel: &str,
    base_ignore: &IgnoreFilter,
    policy: LocalScanPolicy<'_, T, R>,
    cancel: Option<&CancelSignal>,
    parent_cache: Option<&mut ParentSiblingScanCache>,
    mut on_progress: F,
) -> Result<LocalScanOutput, ReconcileError>
where
    T: Fn(&str) -> bool + Sync,
    R: Fn(&str) -> Option<String> + Sync,
    F: FnMut(LocalScanProgress) + Send,
{
    if cancel.is_some_and(CancelSignal::is_cancelled) {
        return Err(ReconcileError::Cancelled);
    }
    let norm_start = normalize_local_rel_path(start_rel);
    let mut entries = Vec::new();
    let mut case_collisions = Vec::new();
    let mut invalid_names = Vec::new();
    let mut unreadable_prefixes = Vec::new();
    let mut stack: Vec<PendingScanDir> = Vec::new();
    let mut dirs_scanned = 0usize;
    let mut total_bytes = 0u64;

    if norm_start.is_empty() {
        stack.push(PendingScanDir {
            dir_path: root_dir.to_path_buf(),
            dir_rel: String::new(),
            dir_ignore: Arc::new(base_ignore.clone()),
            deferred_snap: None,
        });
    } else {
        let start_ignore = ignore_for_rel_prefix(root_dir, &norm_start, base_ignore);
        if start_ignore.matches_builtin_or_db_exclusion_local(&norm_start) {
            return Ok(LocalScanOutput::default());
        }
        let out_of_sight = LocalScanOutput {
            unreadable_prefixes: missing_disks_around(policy.missing_disks, &norm_start),
            ..Default::default()
        };
        if is_on_missing_disk(policy.missing_disks, &norm_start) {
            return Ok(out_of_sight);
        }
        let full_start = rel_path_to_local_path(root_dir, &norm_start);
        let meta = match fs::symlink_metadata(&full_start) {
            Ok(m) => m,
            Err(e) if means_nothing_is_there(&e) => {
                return Ok(out_of_sight);
            }
            Err(e) if !is_lack_of_resources(&e) => {
                unreadable_prefixes.push(norm_start);
                return Ok(LocalScanOutput {
                    entries,
                    case_collisions,
                    invalid_names,
                    unreadable_prefixes,
                });
            }
            Err(e) => return Err(ReconcileError::Io(e)),
        };
        if meta.file_type().is_symlink() {
            return Ok(LocalScanOutput::default());
        }
        let is_dir = meta.is_dir();
        if !is_dir && !meta.is_file() {
            return Ok(LocalScanOutput::default());
        }
        if start_ignore.should_ignore_local_with_disk_root(root_dir, &norm_start, is_dir) {
            return Ok(LocalScanOutput::default());
        }

        // Check immediate parent directory siblings so a scoped single-file/folder watch trigger
        // (e.g. creating `Report.pdf` next to `report.pdf`) still catches sibling case collisions
        // and computes safe-mapped names consistently with full-directory scans.
        let parent_rel = parent_rel_of(&norm_start);
        let start_remote_name = if let Some(cache) = parent_cache {
            let entry = cache.lookup_or_scan(root_dir, parent_rel, base_ignore, policy)?;
            if let Some(col) = entry.case_collisions.get(&norm_start) {
                case_collisions.push(col.clone());
                return Ok(LocalScanOutput {
                    entries,
                    case_collisions,
                    invalid_names,
                    unreadable_prefixes,
                });
            }
            if let Some(inv) = entry.invalid_names.get(&norm_start) {
                invalid_names.push(inv.clone());
                return Ok(LocalScanOutput {
                    entries,
                    case_collisions,
                    invalid_names,
                    unreadable_prefixes,
                });
            }
            entry.remote_names.get(&norm_start).cloned()
        } else {
            let (_, sibling_scan) = scan_local_direct_children_checked_with_policy_lookup(
                root_dir,
                parent_rel,
                base_ignore,
                policy,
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
                    invalid_names,
                    unreadable_prefixes,
                });
            }
            if let Some(inv) = sibling_scan
                .invalid_names
                .into_iter()
                .find(|c| c.skipped_rel_path == norm_start)
            {
                invalid_names.push(inv);
                return Ok(LocalScanOutput {
                    entries,
                    case_collisions,
                    invalid_names,
                    unreadable_prefixes,
                });
            }

            sibling_scan
                .entries
                .into_iter()
                .find(|e| e.rel_path == norm_start)
                .and_then(|e| e.remote_name)
        };

        let name = norm_start
            .rsplit('/')
            .next()
            .unwrap_or(&norm_start)
            .to_string();
        let mtime_ns = metadata_mtime_ns(&meta).unwrap_or(0);
        let (dev, ino) = extract_dev_ino(&full_start, &meta, policy.trust_posix_inodes);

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
            remote_name: start_remote_name,
        });

        if is_dir {
            stack.push(PendingScanDir {
                dir_path: full_start,
                dir_rel: norm_start,
                dir_ignore: Arc::new(start_ignore),
                deferred_snap: None,
            });
        }
    }

    // Expand the initial directory inline first so tiny 1-dir scans avoid spawning worker threads;
    // once multiple subdirectories are queued, fan out gently across 2..=4 scoped OS threads to
    // accelerate metadata walks on NVMe/RAID volumes while keeping peak CPU and memory tiny.
    if let Some(PendingScanDir {
        dir_path,
        dir_rel,
        dir_ignore,
        deferred_snap,
    }) = stack.pop()
    {
        if cancel.is_some_and(CancelSignal::is_cancelled) {
            return Err(ReconcileError::Cancelled);
        }
        if let ReadDirBatchOutcome::Scanned(eff_ignore, batch) =
            read_and_filter_dir_children_with_boxignore_policy_lookup(
                &dir_path,
                &dir_rel,
                dir_ignore,
                policy,
                deferred_snap.is_some(),
                DirEnvCheckMode::DeferToChildVisit,
            )?
        {
            if let Some(self_snap) = deferred_snap {
                entries.push(self_snap);
            }
            case_collisions.extend(batch.collisions);
            invalid_names.extend(batch.invalid_names);
            unreadable_prefixes.extend(batch.unreadable);

            let defer_child_dirs = eff_ignore.skips_detected_envs();
            for snap in batch.kept {
                let is_dir = snap.item_type == ItemType::Folder;
                if is_dir {
                    let child_path = dir_path.join(&snap.name);
                    let rel_path = snap.rel_path.clone();
                    if defer_child_dirs {
                        stack.push(PendingScanDir {
                            dir_path: child_path,
                            dir_rel: rel_path,
                            dir_ignore: Arc::clone(&eff_ignore),
                            deferred_snap: Some(snap),
                        });
                    } else {
                        entries.push(snap);
                        stack.push(PendingScanDir {
                            dir_path: child_path,
                            dir_rel: rel_path,
                            dir_ignore: Arc::clone(&eff_ignore),
                            deferred_snap: None,
                        });
                    }
                } else {
                    total_bytes = total_bytes.saturating_add(snap.size);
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
    }

    if stack.len() >= 2 {
        let worker_outputs = run_parallel_local_scan_workers(
            ParallelScanContext {
                initial_dirs: stack,
                initial_dirs_scanned: dirs_scanned,
                initial_entries_len: entries.len(),
                initial_total_bytes: total_bytes,
                cancel,
                on_progress: &mut on_progress,
            },
            policy,
        )?;
        for w in worker_outputs {
            entries.extend(w.entries);
            case_collisions.extend(w.collisions);
            invalid_names.extend(w.invalid_names);
            unreadable_prefixes.extend(w.unreadable);
        }
    } else {
        while let Some(PendingScanDir {
            dir_path,
            dir_rel,
            dir_ignore,
            deferred_snap,
        }) = stack.pop()
        {
            if cancel.is_some_and(CancelSignal::is_cancelled) {
                return Err(ReconcileError::Cancelled);
            }
            let ReadDirBatchOutcome::Scanned(eff_ignore, batch) =
                read_and_filter_dir_children_with_boxignore_policy_lookup(
                    &dir_path,
                    &dir_rel,
                    dir_ignore,
                    policy,
                    deferred_snap.is_some(),
                    DirEnvCheckMode::DeferToChildVisit,
                )?
            else {
                continue;
            };
            if let Some(self_snap) = deferred_snap {
                entries.push(self_snap);
            }
            case_collisions.extend(batch.collisions);
            invalid_names.extend(batch.invalid_names);
            unreadable_prefixes.extend(batch.unreadable);

            let defer_child_dirs = eff_ignore.skips_detected_envs();
            for snap in batch.kept {
                let is_dir = snap.item_type == ItemType::Folder;
                if is_dir {
                    let child_path = dir_path.join(&snap.name);
                    let rel_path = snap.rel_path.clone();
                    if defer_child_dirs {
                        stack.push(PendingScanDir {
                            dir_path: child_path,
                            dir_rel: rel_path,
                            dir_ignore: Arc::clone(&eff_ignore),
                            deferred_snap: Some(snap),
                        });
                    } else {
                        entries.push(snap);
                        stack.push(PendingScanDir {
                            dir_path: child_path,
                            dir_rel: rel_path,
                            dir_ignore: Arc::clone(&eff_ignore),
                            deferred_snap: None,
                        });
                    }
                } else {
                    total_bytes = total_bytes.saturating_add(snap.size);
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
    }

    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    case_collisions.sort_by(|a, b| a.skipped_rel_path.cmp(&b.skipped_rel_path));
    invalid_names.sort_by(|a, b| a.skipped_rel_path.cmp(&b.skipped_rel_path));
    unreadable_prefixes.sort();
    unreadable_prefixes.dedup();
    Ok(LocalScanOutput {
        entries,
        case_collisions,
        invalid_names,
        unreadable_prefixes,
    })
}

/// Non-recursively scans only the immediate children of `dir_rel` inside `root_dir`,
/// detecting and skipping sibling case-only filename collision newcomers.
pub(super) fn scan_local_direct_children_checked_with_context(
    root_dir: &Path,
    dir_rel: &str,
    ctx: ScanContext<'_>,
    tracked_rel_paths: Option<&HashSet<String>>,
    trust_posix_inodes: bool,
) -> Result<LocalScanOutput, ReconcileError> {
    let lookup = |rel: &str| tracked_rel_paths.is_some_and(|set| set.contains(rel));
    let no_remote = |_: &str| None;
    let policy = LocalScanPolicy {
        is_tracked: &lookup,
        existing_remote_name: &no_remote,
        name_cfg: LocalScanNameConfig::skip_default(),
        trust_posix_inodes,
        missing_disks: ctx.missing_disks,
    };
    scan_local_direct_children_checked_with_policy_lookup(root_dir, dir_rel, ctx.ignore, policy)
        .map(|(_, out)| out)
}

/// Non-recursively scans only the immediate children of `dir_rel` inside `root_dir`,
/// detecting and skipping sibling case-only filename collision newcomers.
#[cfg(test)]
#[allow(dead_code)]
pub(super) fn scan_local_direct_children_checked(
    root_dir: &Path,
    dir_rel: &str,
    base_ignore: &IgnoreFilter,
    tracked_rel_paths: Option<&HashSet<String>>,
    trust_posix_inodes: bool,
) -> Result<LocalScanOutput, ReconcileError> {
    scan_local_direct_children_checked_with_context(
        root_dir,
        dir_rel,
        ScanContext::ignore_only(base_ignore),
        tracked_rel_paths,
        trust_posix_inodes,
    )
}

/// Policy-aware variant of direct-children local scanning.
pub(super) fn scan_local_direct_children_checked_with_policy_lookup<F, R>(
    root_dir: &Path,
    dir_rel: &str,
    base_ignore: &IgnoreFilter,
    policy: LocalScanPolicy<'_, F, R>,
) -> Result<(Arc<IgnoreFilter>, LocalScanOutput), ReconcileError>
where
    F: Fn(&str) -> bool,
    R: Fn(&str) -> Option<String>,
{
    let norm_dir = normalize_local_rel_path(dir_rel);
    let parent_ignore = Arc::new(ignore_for_rel_prefix(root_dir, &norm_dir, base_ignore));
    scan_local_direct_children_with_parent_ignore_and_policy(
        root_dir,
        &norm_dir,
        parent_ignore,
        policy,
    )
}

/// Fast variant of [`scan_local_direct_children_checked_with_policy_lookup`] accepting an
/// already-layered `parent_ignore` from the enclosing DFS traversal (zero redundant ancestor
/// `.boxignore` syscalls and zero `IgnoreFilter` DFA clones unless `dir_rel/.boxignore` exists).
pub(super) fn scan_local_direct_children_with_parent_ignore_and_policy<F, R>(
    root_dir: &Path,
    norm_dir: &str,
    parent_ignore: Arc<IgnoreFilter>,
    policy: LocalScanPolicy<'_, F, R>,
) -> Result<(Arc<IgnoreFilter>, LocalScanOutput), ReconcileError>
where
    F: Fn(&str) -> bool,
    R: Fn(&str) -> Option<String>,
{
    let dir_path = if norm_dir.is_empty() {
        root_dir.to_path_buf()
    } else {
        rel_path_to_local_path(root_dir, norm_dir)
    };

    let ReadDirBatchOutcome::Scanned(eff_ignore, mut batch) =
        read_and_filter_dir_children_with_boxignore_policy_lookup(
            &dir_path,
            norm_dir,
            parent_ignore,
            policy,
            false,
            DirEnvCheckMode::InlineChildFolders,
        )?
    else {
        unreachable!("check_self_as_env is false");
    };
    let mut entries = batch.kept;
    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    batch
        .collisions
        .sort_by(|a, b| a.skipped_rel_path.cmp(&b.skipped_rel_path));
    batch
        .invalid_names
        .sort_by(|a, b| a.skipped_rel_path.cmp(&b.skipped_rel_path));
    batch.unreadable.sort();
    batch.unreadable.dedup();
    Ok((
        eff_ignore,
        LocalScanOutput {
            entries,
            case_collisions: batch.collisions,
            invalid_names: batch.invalid_names,
            unreadable_prefixes: batch.unreadable,
        },
    ))
}

/// Fast bounded probe deciding whether a `BackupUploadOnly` root should use incremental
/// subtree-checkpointed / rolling-window streaming mode (either an existing checkpoint / large
/// tracked baseline OR at least `threshold` non-ignored local entries, including single-folder
/// and flat-root trees). Exits in milliseconds once `threshold` is reached.
pub(super) fn probe_backup_top_level_units(
    root_dir: &Path,
    ctx: ScanContext<'_>,
    name_cfg: LocalScanNameConfig,
    trust_posix_inodes: bool,
    threshold: usize,
    has_existing_ckpt_or_large_baseline: bool,
    cancel: Option<&CancelSignal>,
) -> Result<bool, ReconcileError> {
    check_cancelled(cancel)?;
    if has_existing_ckpt_or_large_baseline {
        return Ok(true);
    }
    let base_ignore = ctx.ignore;
    let no_tracked = |_: &str| false;
    let no_remote = |_: &str| None;
    let (_, direct) = scan_local_direct_children_checked_with_policy_lookup(
        root_dir,
        "",
        base_ignore,
        LocalScanPolicy {
            is_tracked: &no_tracked,
            existing_remote_name: &no_remote,
            name_cfg,
            trust_posix_inodes,
            missing_disks: ctx.missing_disks,
        },
    )?;
    let mut counted = direct.entries.len();
    if counted >= threshold {
        return Ok(true);
    }
    let top_dirs: Vec<String> = direct
        .entries
        .iter()
        .filter(|e| e.item_type == ItemType::Folder)
        .map(|e| e.rel_path.clone())
        .collect();
    if top_dirs.is_empty() {
        return Ok(false);
    }

    let allow_invalid_names =
        name_cfg.policy.is_safe_map() || name_cfg.preserve_tracked_invalid_names;
    let mut queue: VecDeque<(PathBuf, String, Arc<IgnoreFilter>, bool)> = top_dirs
        .into_iter()
        .map(|d| {
            (
                rel_path_to_local_path(root_dir, &d),
                d,
                Arc::new(base_ignore.clone()),
                false,
            )
        })
        .collect();
    while let Some((dir_path, dir_rel, mut dir_ignore, check_self_as_env)) = queue.pop_front() {
        check_cancelled(cancel)?;
        let Ok(read_dir) = fs::read_dir(to_os_fs_path(&dir_path)) else {
            continue;
        };
        let mut raw_entries = Vec::new();
        let mut saw_boxignore = false;
        for entry in read_dir.flatten() {
            if !saw_boxignore && entry.file_name() == BOXIGNORE_FILENAME {
                saw_boxignore = true;
            }
            raw_entries.push(entry);
        }
        if check_self_as_env && dir_ignore.skips_detected_envs() {
            let dir_name = dir_rel.rsplit('/').next().unwrap_or(&dir_rel);
            if dir_ignore.is_skipped_env_with_dir_entries(
                &dir_rel,
                dir_name,
                &dir_path,
                &raw_entries,
            ) {
                continue;
            }
            counted += 1;
            if counted >= threshold {
                return Ok(true);
            }
        }
        if saw_boxignore {
            if let Ok(content) =
                fs::read_to_string(to_os_fs_path(&dir_path.join(BOXIGNORE_FILENAME)))
            {
                Arc::make_mut(&mut dir_ignore).add_boxignore_file(&dir_rel, &content);
            }
        }
        let defer_child_env = dir_ignore.skips_detected_envs();
        for entry in raw_entries {
            let file_name_os = entry.file_name();
            let Some(name) = file_name_os.to_str() else {
                continue;
            };
            if !allow_invalid_names && validate_box_item_name(name).is_err() {
                continue;
            }
            let rel = format!("{dir_rel}/{name}");
            if dir_ignore.matches_fast_unconditional_direct_child(&rel, name) {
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
            if dir_ignore.should_ignore_direct_child(&rel, name, is_dir) {
                continue;
            }
            if is_dir && defer_child_env {
                queue.push_back((dir_path.join(name), rel, Arc::clone(&dir_ignore), true));
            } else {
                counted += 1;
                if counted >= threshold {
                    return Ok(true);
                }
                if is_dir {
                    queue.push_back((dir_path.join(name), rel, Arc::clone(&dir_ignore), false));
                }
            }
        }
    }

    Ok(false)
}

/// Fast bounded BFS checking whether local directory `start_rel` contains strictly more than
/// `limit` non-ignored entries (files + subdirs), honoring nested `.boxignore` files without
/// extra `openat(ENOENT)` syscalls. Stops immediately at `limit + 1`.
pub(super) fn probe_subtree_exceeds_limit(
    root_dir: &Path,
    start_rel: &str,
    base_ignore: &IgnoreFilter,
    name_cfg: LocalScanNameConfig,
    limit: usize,
    cancel: Option<&CancelSignal>,
) -> Result<bool, ReconcileError> {
    let norm_start = normalize_local_rel_path(start_rel);
    let start_ignore = Arc::new(ignore_for_rel_prefix(root_dir, &norm_start, base_ignore));
    probe_subtree_exceeds_limit_with_parent_ignore(
        root_dir,
        &norm_start,
        start_ignore,
        name_cfg,
        limit,
        cancel,
    )
}

/// Fast variant of [`probe_subtree_exceeds_limit`] reusing an already-layered `start_ignore`
/// from the enclosing streaming DFS traversal (zero ancestor `.boxignore` syscalls or clones).
pub(super) fn probe_subtree_exceeds_limit_with_parent_ignore(
    root_dir: &Path,
    norm_start: &str,
    start_ignore: Arc<IgnoreFilter>,
    name_cfg: LocalScanNameConfig,
    limit: usize,
    cancel: Option<&CancelSignal>,
) -> Result<bool, ReconcileError> {
    check_cancelled(cancel)?;
    let start_path = if norm_start.is_empty() {
        root_dir.to_path_buf()
    } else {
        rel_path_to_local_path(root_dir, norm_start)
    };
    if !to_os_fs_path(&start_path).is_dir() {
        return Ok(false);
    }
    let allow_invalid_names =
        name_cfg.policy.is_safe_map() || name_cfg.preserve_tracked_invalid_names;
    let mut counted = 0usize;
    let mut queue: VecDeque<(PathBuf, String, Arc<IgnoreFilter>, bool)> = VecDeque::new();
    queue.push_back((start_path, norm_start.to_string(), start_ignore, false));

    while let Some((dir_path, dir_rel, mut dir_ignore, check_self_as_env)) = queue.pop_front() {
        check_cancelled(cancel)?;
        let Ok(read_dir) = fs::read_dir(to_os_fs_path(&dir_path)) else {
            continue;
        };
        let mut raw_entries = Vec::new();
        let mut saw_boxignore = false;
        for entry in read_dir.flatten() {
            if !dir_rel.is_empty() && !saw_boxignore && entry.file_name() == BOXIGNORE_FILENAME {
                saw_boxignore = true;
            }
            raw_entries.push(entry);
        }
        if check_self_as_env && dir_ignore.skips_detected_envs() {
            let dir_name = dir_rel.rsplit('/').next().unwrap_or(&dir_rel);
            if dir_ignore.is_skipped_env_with_dir_entries(
                &dir_rel,
                dir_name,
                &dir_path,
                &raw_entries,
            ) {
                continue;
            }
            counted += 1;
            if counted > limit {
                return Ok(true);
            }
        }
        if saw_boxignore {
            if let Ok(content) =
                fs::read_to_string(to_os_fs_path(&dir_path.join(BOXIGNORE_FILENAME)))
            {
                Arc::make_mut(&mut dir_ignore).add_boxignore_file(&dir_rel, &content);
            }
        }
        let defer_child_env = dir_ignore.skips_detected_envs();
        for entry in raw_entries {
            let file_name_os = entry.file_name();
            let Some(name) = file_name_os.to_str() else {
                continue;
            };
            if !allow_invalid_names && validate_box_item_name(name).is_err() {
                continue;
            }
            let rel = if dir_rel.is_empty() {
                name.to_string()
            } else {
                format!("{dir_rel}/{name}")
            };
            if dir_ignore.matches_fast_unconditional_direct_child(&rel, name) {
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
            if dir_ignore.should_ignore_direct_child(&rel, name, is_dir) {
                continue;
            }
            if is_dir && defer_child_env {
                queue.push_back((dir_path.join(name), rel, Arc::clone(&dir_ignore), true));
            } else {
                counted += 1;
                if counted > limit {
                    return Ok(true);
                }
                if is_dir {
                    queue.push_back((dir_path.join(name), rel, Arc::clone(&dir_ignore), false));
                }
            }
        }
    }
    Ok(false)
}

pub(super) enum SubtreeProbeResult {
    ExceedsLimit,
    Small(LocalScanOutput),
}

/// Single-pass bounded subtree scanner for streaming `BackupUploadOnly` directories whose parent
/// was already scanned (so sibling case collisions and ignore rules at the parent level were
/// already resolved). Collects the full `LocalScanOutput` in one disk walk if `<= limit` entries,
/// or bails out immediately with `ExceedsLimit` as soon as more than `limit` entries are seen.
pub(super) fn probe_or_scan_small_subtree_with_parent_ignore<F, R>(
    root_dir: &Path,
    spec: SubtreeProbeSpec<'_>,
    policy: LocalScanPolicy<'_, F, R>,
    cancel: Option<&CancelSignal>,
) -> Result<SubtreeProbeResult, ReconcileError>
where
    F: Fn(&str) -> bool,
    R: Fn(&str) -> Option<String>,
{
    let SubtreeProbeSpec {
        norm_start,
        start_remote_name,
        start_ignore,
        limit,
    } = spec;
    check_cancelled(cancel)?;
    if start_ignore.matches_builtin_or_db_exclusion_local(norm_start) {
        return Ok(SubtreeProbeResult::Small(LocalScanOutput::default()));
    }
    let out_of_sight = LocalScanOutput {
        unreadable_prefixes: missing_disks_around(policy.missing_disks, norm_start),
        ..Default::default()
    };
    if is_on_missing_disk(policy.missing_disks, norm_start) {
        return Ok(SubtreeProbeResult::Small(out_of_sight));
    }
    let full_start = rel_path_to_local_path(root_dir, norm_start);
    let meta = match fs::symlink_metadata(to_os_fs_path(&full_start)) {
        Ok(m) => m,
        Err(e) if means_nothing_is_there(&e) => {
            return Ok(SubtreeProbeResult::Small(out_of_sight));
        }
        Err(e) if !is_lack_of_resources(&e) => {
            return Ok(SubtreeProbeResult::Small(LocalScanOutput {
                unreadable_prefixes: vec![norm_start.to_string()],
                ..Default::default()
            }));
        }
        Err(e) => return Err(ReconcileError::Io(e)),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Ok(SubtreeProbeResult::Small(LocalScanOutput::default()));
    }
    if start_ignore.should_ignore_local_dir_on_disk(norm_start, &full_start) {
        return Ok(SubtreeProbeResult::Small(LocalScanOutput::default()));
    }

    let name = norm_start
        .rsplit('/')
        .next()
        .unwrap_or(norm_start)
        .to_string();
    let mtime_ns = metadata_mtime_ns(&meta).unwrap_or(0);
    let (dev, ino) = extract_dev_ino(&full_start, &meta, policy.trust_posix_inodes);

    let mut entries = Vec::new();
    entries.push(LocalSnapshotEntry {
        rel_path: norm_start.to_string(),
        name,
        item_type: ItemType::Folder,
        size: 0,
        mtime_ns,
        dev,
        ino,
        sha1: None,
        remote_name: start_remote_name,
    });
    let mut case_collisions = Vec::new();
    let mut invalid_names = Vec::new();
    let mut unreadable_prefixes = Vec::new();
    let mut stack: Vec<PendingScanDir> = vec![PendingScanDir {
        dir_path: full_start,
        dir_rel: norm_start.to_string(),
        dir_ignore: start_ignore,
        deferred_snap: None,
    }];

    while let Some(PendingScanDir {
        dir_path,
        dir_rel,
        dir_ignore,
        deferred_snap,
    }) = stack.pop()
    {
        check_cancelled(cancel)?;
        let ReadDirBatchOutcome::Scanned(child_ignore, batch) =
            read_and_filter_dir_children_with_boxignore_policy_lookup(
                &dir_path,
                &dir_rel,
                dir_ignore,
                policy,
                deferred_snap.is_some(),
                DirEnvCheckMode::DeferToChildVisit,
            )?
        else {
            continue;
        };
        if let Some(self_snap) = deferred_snap {
            entries.push(self_snap);
            if entries.len() > limit {
                return Ok(SubtreeProbeResult::ExceedsLimit);
            }
        }
        case_collisions.extend(batch.collisions);
        invalid_names.extend(batch.invalid_names);
        unreadable_prefixes.extend(batch.unreadable);
        let defer_child_dirs = child_ignore.skips_detected_envs();
        for snap in batch.kept {
            if snap.item_type == ItemType::Folder {
                let child_path = dir_path.join(&snap.name);
                let child_rel = snap.rel_path.clone();
                if defer_child_dirs {
                    stack.push(PendingScanDir {
                        dir_path: child_path,
                        dir_rel: child_rel,
                        dir_ignore: Arc::clone(&child_ignore),
                        deferred_snap: Some(snap),
                    });
                } else {
                    entries.push(snap);
                    if entries.len() > limit {
                        return Ok(SubtreeProbeResult::ExceedsLimit);
                    }
                    stack.push(PendingScanDir {
                        dir_path: child_path,
                        dir_rel: child_rel,
                        dir_ignore: Arc::clone(&child_ignore),
                        deferred_snap: None,
                    });
                }
            } else {
                entries.push(snap);
                if entries.len() > limit {
                    return Ok(SubtreeProbeResult::ExceedsLimit);
                }
            }
        }
    }

    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    case_collisions.sort_by(|a, b| a.skipped_rel_path.cmp(&b.skipped_rel_path));
    invalid_names.sort_by(|a, b| a.skipped_rel_path.cmp(&b.skipped_rel_path));
    unreadable_prefixes.sort();
    unreadable_prefixes.dedup();
    Ok(SubtreeProbeResult::Small(LocalScanOutput {
        entries,
        case_collisions,
        invalid_names,
        unreadable_prefixes,
    }))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DirEnvCheckMode {
    /// Non-recursive scan: evaluate `is_skipped_env_on_disk` inline on child directories.
    InlineChildFolders,
    /// Recursive scan: defer env/cache marker checks to the child's single `read_dir` pass.
    DeferToChildVisit,
}

enum ReadDirBatchOutcome {
    SkippedEnv,
    Scanned(Arc<IgnoreFilter>, FilteredDirBatch),
}

#[derive(Default)]
pub(super) struct FilteredDirBatch {
    pub(super) kept: Vec<LocalSnapshotEntry>,
    pub(super) collisions: Vec<CaseCollisionWarning>,
    pub(super) invalid_names: Vec<InvalidNameWarning>,
    pub(super) unreadable: Vec<String>,
}

/// The disks missing at, above or below `dir_rel`: their files cannot be seen now, so nothing may be
/// concluded about them.
fn missing_disks_around(missing_disks: &[String], dir_rel: &str) -> Vec<String> {
    if missing_disks.is_empty() {
        return Vec::new();
    }
    let is_root = dir_rel.is_empty();
    missing_disks
        .iter()
        .filter(|disk| {
            is_root || is_same_or_below(dir_rel, disk) || is_same_or_below(disk, dir_rel)
        })
        .cloned()
        .collect()
}

#[inline]
fn is_on_missing_disk(missing_disks: &[String], rel_path: &str) -> bool {
    !missing_disks.is_empty()
        && missing_disks
            .iter()
            .any(|disk| is_same_or_below(rel_path, disk))
}

/// Reads and filters a directory's immediate children in ONE `fs::read_dir` call while loading any
/// nested `.boxignore` only when present and checking environment/cache markers from the same
/// directory listing (eliminating the second `read_dir` per directory).
fn read_and_filter_dir_children_with_boxignore_policy_lookup<F, R>(
    dir_path: &Path,
    dir_rel: &str,
    mut dir_ignore: Arc<IgnoreFilter>,
    policy: LocalScanPolicy<'_, F, R>,
    check_self_as_env: bool,
    child_env_mode: DirEnvCheckMode,
) -> Result<ReadDirBatchOutcome, ReconcileError>
where
    F: Fn(&str) -> bool,
    R: Fn(&str) -> Option<String>,
{
    let dir_os_path = to_os_fs_path(dir_path);
    let is_root = dir_rel.is_empty();
    let out_of_sight = FilteredDirBatch {
        unreadable: missing_disks_around(policy.missing_disks, dir_rel),
        ..Default::default()
    };
    if is_on_missing_disk(policy.missing_disks, dir_rel) {
        return Ok(ReadDirBatchOutcome::Scanned(dir_ignore, out_of_sight));
    }
    let read_dir = match fs::read_dir(&dir_os_path) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(ReadDirBatchOutcome::Scanned(dir_ignore, out_of_sight));
        }
        Err(e) if !is_root && e.kind() == io::ErrorKind::NotADirectory => {
            return Ok(ReadDirBatchOutcome::Scanned(dir_ignore, out_of_sight));
        }
        Err(e) if !is_root && !is_lack_of_resources(&e) => {
            return Ok(ReadDirBatchOutcome::Scanned(
                dir_ignore,
                FilteredDirBatch {
                    unreadable: vec![dir_rel.to_string()],
                    ..Default::default()
                },
            ));
        }
        Err(e) => return Err(ReconcileError::Io(e)),
    };
    let mut children = Vec::new();
    let mut unreadable = out_of_sight.unreadable;
    let mut saw_boxignore = false;
    for entry_res in read_dir {
        match entry_res {
            Ok(entry) => {
                if !is_root && !saw_boxignore && entry.file_name() == BOXIGNORE_FILENAME {
                    saw_boxignore = true;
                }
                children.push(entry);
            }
            // Also when the folder is just being deleted: what was read is not all of it.
            Err(e) if !is_root && !is_lack_of_resources(&e) => {
                unreadable.push(dir_rel.to_string());
                break;
            }
            Err(e) => return Err(ReconcileError::Io(e)),
        }
    }
    if check_self_as_env && !is_root && dir_ignore.skips_detected_envs() {
        let dir_name = dir_rel.rsplit('/').next().unwrap_or(dir_rel);
        if dir_ignore.is_skipped_env_with_dir_entries(dir_rel, dir_name, dir_path, &children) {
            return Ok(ReadDirBatchOutcome::SkippedEnv);
        }
    }
    if saw_boxignore {
        let local_boxignore = to_os_fs_path(&dir_path.join(BOXIGNORE_FILENAME));
        if let Ok(content) = fs::read_to_string(&local_boxignore) {
            Arc::make_mut(&mut dir_ignore).add_boxignore_file(dir_rel, &content);
        }
    }
    let mut batch = filter_read_dir_entries_with_lookup_and_policy(
        dir_path,
        children,
        dir_rel,
        &dir_ignore,
        policy,
        child_env_mode,
    )?;
    if !policy.missing_disks.is_empty() {
        batch
            .kept
            .retain(|snap| !is_on_missing_disk(policy.missing_disks, &snap.rel_path));
    }
    if !unreadable.is_empty() {
        unreadable.extend(batch.unreadable);
        batch.unreadable = unreadable;
    }
    Ok(ReadDirBatchOutcome::Scanned(dir_ignore, batch))
}

#[derive(Clone, Copy)]
struct InspectChildOpts<'a> {
    dir_ignore: &'a IgnoreFilter,
    trust_posix_inodes: bool,
    check_dir_env_inline: bool,
}

fn inspect_raw_dir_child(
    child: &fs::DirEntry,
    full_path: &Path,
    rel_path: String,
    name: String,
    opts: InspectChildOpts<'_>,
    unreadable: &mut Vec<String>,
) -> Result<Option<LocalSnapshotEntry>, ReconcileError> {
    let InspectChildOpts {
        dir_ignore,
        trust_posix_inodes,
        check_dir_env_inline,
    } = opts;
    // Fast `d_type` pre-filter from `readdir`: skips symlinks, special files, and `.boxignore`d
    // items (and avoids `lstat` on non-POSIX-inode directories like NTFS-3G / VeraCrypt).
    // Remember which `is_dir` branch was already evaluated so we never re-run ignore rules
    // after `symlink_metadata`.
    let mut checked_ignore_is_dir: Option<bool> = None;
    if let Ok(ft) = child.file_type() {
        if ft.is_symlink() {
            return Ok(None);
        }
        let is_dir = ft.is_dir();
        if !is_dir && !ft.is_file() {
            return Ok(None);
        }
        if dir_ignore.should_ignore_direct_child(&rel_path, &name, is_dir)
            || (is_dir
                && check_dir_env_inline
                && dir_ignore.is_skipped_env_on_disk(&rel_path, full_path))
        {
            return Ok(None);
        }
        checked_ignore_is_dir = Some(is_dir);
        if is_dir && !trust_posix_inodes {
            return Ok(Some(LocalSnapshotEntry {
                rel_path,
                name,
                item_type: ItemType::Folder,
                size: 0,
                mtime_ns: 0,
                dev: None,
                ino: None,
                sha1: None,
                remote_name: None,
            }));
        }
    } else if dir_ignore.matches_builtin_or_db_exclusion_local(&rel_path) {
        // Rare `DT_UNKNOWN` fallback: still skip unconditional glob rules before `lstat`.
        return Ok(None);
    }

    let meta = match fs::symlink_metadata(to_os_fs_path(full_path)) {
        Ok(m) => m,
        Err(e) if means_nothing_is_there(&e) => {
            return Ok(None);
        }
        Err(e) if !is_lack_of_resources(&e) => {
            unreadable.push(rel_path);
            return Ok(None);
        }
        Err(e) => return Err(ReconcileError::Io(e)),
    };
    if meta.file_type().is_symlink() {
        return Ok(None);
    }
    let is_dir = meta.is_dir();
    if !is_dir && !meta.is_file() {
        return Ok(None);
    }
    if checked_ignore_is_dir != Some(is_dir)
        && (dir_ignore.should_ignore_direct_child(&rel_path, &name, is_dir)
            || (is_dir
                && check_dir_env_inline
                && dir_ignore.is_skipped_env_on_disk(&rel_path, full_path)))
    {
        return Ok(None);
    }

    let mtime_ns = metadata_mtime_ns(&meta).unwrap_or(0);
    let (dev, ino) = extract_dev_ino(full_path, &meta, trust_posix_inodes);

    Ok(Some(LocalSnapshotEntry {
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
        remote_name: None,
    }))
}

#[inline]
fn case_fold_key(name: &str) -> Cow<'_, str> {
    if name
        .bytes()
        .all(|b| b.is_ascii() && !b.is_ascii_uppercase())
    {
        Cow::Borrowed(name)
    } else if name.is_ascii() {
        Cow::Owned(name.to_ascii_lowercase())
    } else {
        Cow::Owned(name.to_lowercase())
    }
}

fn filter_read_dir_entries_with_lookup_and_policy<F, R>(
    dir_path: &Path,
    children: Vec<fs::DirEntry>,
    dir_rel: &str,
    dir_ignore: &IgnoreFilter,
    policy: LocalScanPolicy<'_, F, R>,
    child_env_mode: DirEnvCheckMode,
) -> Result<FilteredDirBatch, ReconcileError>
where
    F: Fn(&str) -> bool,
    R: Fn(&str) -> Option<String>,
{
    let LocalScanPolicy {
        is_tracked,
        existing_remote_name,
        name_cfg,
        trust_posix_inodes,
        missing_disks: _,
    } = policy;
    let check_dir_env_inline = child_env_mode == DirEnvCheckMode::InlineChildFolders;
    let mut unreadable = Vec::new();
    let mut invalid_names = Vec::new();

    let mut candidates: Vec<LocalSnapshotEntry> = Vec::with_capacity(children.len());
    let mut invalid_safe_map_candidates: Vec<LocalSnapshotEntry> = Vec::new();
    let mut preserved_invalid_kept: Vec<LocalSnapshotEntry> = Vec::new();
    let mut scratch_path = dir_path.to_path_buf();

    for child in children {
        let file_name_os = child.file_name();
        let (name, readable_name, raw_os_fallback) = match file_name_os.into_string() {
            Ok(s) => (s, true, None),
            Err(os) => {
                let lossy = os.to_string_lossy().into_owned();
                (lossy, false, Some(os))
            }
        };
        let rel_path = if dir_rel.is_empty() {
            name.clone()
        } else {
            let mut s = String::with_capacity(dir_rel.len() + 1 + name.len());
            s.push_str(dir_rel);
            s.push('/');
            s.push_str(&name);
            s
        };
        // Skip built-in ignored names, `.boxnote`, and exact SQLite `RelPath` exclusions (such as
        // nested `fuse.openboxsync` carve-outs) BEFORE calling `file_type()` / `symlink_metadata`.
        if dir_ignore.matches_fast_unconditional_direct_child(&rel_path, &name) {
            continue;
        }

        if let Some(ref raw_os) = raw_os_fallback {
            scratch_path.push(raw_os);
        } else {
            scratch_path.push(&name);
        }

        let problem = if readable_name {
            validate_box_item_name(&name).err().map(|e| e.to_string())
        } else {
            Some("it is not valid UTF-8 text, please rename it".to_string())
        };
        if let Some(problem) = problem {
            if readable_name && name_cfg.policy.is_safe_map() {
                let res = inspect_raw_dir_child(
                    &child,
                    &scratch_path,
                    rel_path,
                    name,
                    InspectChildOpts {
                        dir_ignore,
                        trust_posix_inodes,
                        check_dir_env_inline: true,
                    },
                    &mut unreadable,
                );
                scratch_path.pop();
                if let Some(snap) = res? {
                    invalid_safe_map_candidates.push(snap);
                }
                continue;
            }
            if readable_name && name_cfg.preserve_tracked_invalid_names && is_tracked(&rel_path) {
                let res = inspect_raw_dir_child(
                    &child,
                    &scratch_path,
                    rel_path,
                    name,
                    InspectChildOpts {
                        dir_ignore,
                        trust_posix_inodes,
                        check_dir_env_inline: true,
                    },
                    &mut unreadable,
                );
                scratch_path.pop();
                if let Some(mut snap) = res? {
                    snap.remote_name = existing_remote_name(&snap.rel_path);
                    preserved_invalid_kept.push(snap);
                }
                continue;
            }
            // Reject names forbidden by Box's REST API (such as literal POSIX backslashes `\` in
            // Ubuntu `/etc/systemd/system/snap-*\x2d*.mount` files) BEFORE entering sync planning so
            // `\` is never split into a fake folder or fails the root with MissingParentFolder / 400.
            if let Ok(ft) = child.file_type() {
                if !ft.is_symlink() && (ft.is_dir() || ft.is_file()) {
                    let is_dir = ft.is_dir();
                    let ignored = dir_ignore.should_ignore_direct_child(&rel_path, &name, is_dir)
                        || (is_dir && dir_ignore.is_skipped_env_on_disk(&rel_path, &scratch_path));
                    if !ignored {
                        let (size, mtime_ns) = fs::symlink_metadata(to_os_fs_path(&scratch_path))
                            .ok()
                            .map(|m| {
                                (
                                    if is_dir { 0 } else { m.len() },
                                    metadata_mtime_ns(&m).unwrap_or(0),
                                )
                            })
                            .unwrap_or((0, 0));
                        invalid_names.push(InvalidNameWarning {
                            skipped_rel_path: rel_path,
                            skipped_name: name,
                            reason: problem,
                            item_type: if is_dir {
                                ItemType::Folder
                            } else {
                                ItemType::File
                            },
                            size,
                            mtime_ns,
                        });
                    }
                }
            }
            scratch_path.pop();
            continue;
        }

        let res = inspect_raw_dir_child(
            &child,
            &scratch_path,
            rel_path,
            name,
            InspectChildOpts {
                dir_ignore,
                trust_posix_inodes,
                check_dir_env_inline,
            },
            &mut unreadable,
        );
        scratch_path.pop();
        if let Some(snap) = res? {
            candidates.push(snap);
        }
    }

    let mut collisions = Vec::new();
    let mut deferred_safe_map_losers: Vec<(LocalSnapshotEntry, Option<String>)> = Vec::new();

    // Detect sibling case-only collisions with zero `String` allocations on lowercase ASCII names,
    // and zero `Vec` re-copying on the 99.99% collision-free directory fast path.
    let mut kept = if candidates.len() <= 1 {
        if name_cfg.preserve_tracked_invalid_names {
            for snap in &mut candidates {
                snap.remote_name = existing_remote_name(&snap.rel_path);
            }
        }
        candidates
    } else {
        enum CaseIdx {
            One(usize),
            Many(Vec<usize>),
        }
        let mut has_collision = false;
        let colliding_groups: Vec<Vec<usize>> = {
            let mut by_case_key: HashMap<Cow<'_, str>, CaseIdx> =
                HashMap::with_capacity(candidates.len());
            for (idx, snap) in candidates.iter().enumerate() {
                let key = case_fold_key(&snap.name);
                match by_case_key.entry(key) {
                    std::collections::hash_map::Entry::Vacant(v) => {
                        v.insert(CaseIdx::One(idx));
                    }
                    std::collections::hash_map::Entry::Occupied(mut o) => {
                        has_collision = true;
                        let bucket = o.get_mut();
                        if let CaseIdx::Many(vec) = bucket {
                            vec.push(idx);
                        } else if let CaseIdx::One(first) = *bucket {
                            *bucket = CaseIdx::Many(vec![first, idx]);
                        }
                    }
                }
            }
            if has_collision {
                by_case_key
                    .into_values()
                    .filter_map(|b| match b {
                        CaseIdx::Many(v) => Some(v),
                        CaseIdx::One(_) => None,
                    })
                    .collect()
            } else {
                Vec::new()
            }
        };

        if !has_collision {
            if name_cfg.preserve_tracked_invalid_names {
                for snap in &mut candidates {
                    snap.remote_name = existing_remote_name(&snap.rel_path);
                }
            }
            candidates
        } else {
            let mut slots: Vec<Option<LocalSnapshotEntry>> =
                candidates.into_iter().map(Some).collect();
            let mut out = Vec::with_capacity(slots.len());

            for group_idxs in colliding_groups {
                let mut group: Vec<LocalSnapshotEntry> = group_idxs
                    .into_iter()
                    .filter_map(|i| slots[i].take())
                    .collect();
                // If env detection was deferred for child folders, drop any auto-detected env/cache
                // folders in the colliding bucket BEFORE deciding whether a real collision exists.
                if !check_dir_env_inline && dir_ignore.skips_detected_envs() {
                    group.retain(|c| {
                        c.item_type != ItemType::Folder
                            || !dir_ignore
                                .is_skipped_env_on_disk(&c.rel_path, &dir_path.join(&c.name))
                    });
                }
                if group.is_empty() {
                    continue;
                }
                if group.len() == 1 {
                    let mut single = group.into_iter().next().expect("len == 1");
                    if name_cfg.preserve_tracked_invalid_names {
                        single.remote_name = existing_remote_name(&single.rel_path);
                    }
                    out.push(single);
                    continue;
                }

                struct CaseCollisionCandidate {
                    snap: LocalSnapshotEntry,
                    tracked: bool,
                    prev_remote_name: Option<String>,
                    created_ns: Option<i64>,
                    raw_ino: Option<i64>,
                }

                // Only fetch extra `statx` `created()` / raw `ino` tie-breaker metadata on rare case collisions!
                let mut decorated: Vec<CaseCollisionCandidate> = group
                    .into_iter()
                    .map(|mut c| {
                        let full_path = dir_path.join(&c.name);
                        let meta_opt = fs::symlink_metadata(to_os_fs_path(&full_path)).ok();
                        if c.mtime_ns == 0 {
                            if let Some(ref m) = meta_opt {
                                c.mtime_ns = metadata_mtime_ns(m).unwrap_or(0);
                            }
                        }
                        let tracked = is_tracked(&c.rel_path);
                        let prev_remote_name = if tracked && name_cfg.preserve_tracked_invalid_names
                        {
                            existing_remote_name(&c.rel_path)
                        } else {
                            None
                        };
                        let created_ns = meta_opt
                            .as_ref()
                            .and_then(|m| m.created().ok())
                            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                            .map(|d| d.as_nanos().min(i64::MAX as u128) as i64);
                        let raw_ino = file_identity_for_path(&full_path, meta_opt.as_ref())
                            .map(|id| id.ino)
                            .filter(|&i| i > 0);
                        CaseCollisionCandidate {
                            snap: c,
                            tracked,
                            prev_remote_name,
                            created_ns,
                            raw_ino,
                        }
                    })
                    .collect();

                // Order candidates so:
                //   0: already-tracked clean items (`remote_name == None`) ALWAYS win first,
                //   1: already-tracked mapped items (`remote_name.is_some()`) win over untracked items,
                //   2: among untracked items, earlier creation/mtime (then inode, then name) wins.
                let priority_rank = |c: &CaseCollisionCandidate| -> u8 {
                    match (c.tracked, c.prev_remote_name.is_some()) {
                        (true, false) => 0,
                        (true, true) => 1,
                        (false, _) => 2,
                    }
                };
                decorated.sort_by(|a, b| {
                    priority_rank(a)
                        .cmp(&priority_rank(b))
                        .then_with(|| {
                            a.created_ns
                                .unwrap_or(a.snap.mtime_ns)
                                .cmp(&b.created_ns.unwrap_or(b.snap.mtime_ns))
                        })
                        .then_with(|| a.snap.mtime_ns.cmp(&b.snap.mtime_ns))
                        .then_with(|| {
                            a.raw_ino
                                .unwrap_or(i64::MAX)
                                .cmp(&b.raw_ino.unwrap_or(i64::MAX))
                        })
                        .then_with(|| a.snap.name.cmp(&b.snap.name))
                });

                let mut iter = decorated.into_iter();
                let Some(mut winner) = iter.next() else {
                    continue;
                };
                winner.snap.remote_name = winner.prev_remote_name;
                let kept_rel_path = winner.snap.rel_path.clone();
                let kept_name = winner.snap.name.clone();
                out.push(winner.snap);

                for mut newcomer in iter {
                    if name_cfg.policy.is_safe_map() {
                        deferred_safe_map_losers.push((newcomer.snap, newcomer.prev_remote_name));
                    } else if newcomer.tracked {
                        // Defensive safety: never hide an already-tracked item from 3-way reconciliation.
                        newcomer.snap.remote_name = newcomer.prev_remote_name;
                        out.push(newcomer.snap);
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

            // Append all remaining non-colliding singletons.
            for mut single in slots.into_iter().flatten() {
                if name_cfg.preserve_tracked_invalid_names {
                    single.remote_name = existing_remote_name(&single.rel_path);
                }
                out.push(single);
            }
            out
        }
    };

    if !preserved_invalid_kept.is_empty() {
        kept.extend(preserved_invalid_kept);
    }

    if !deferred_safe_map_losers.is_empty() || !invalid_safe_map_candidates.is_empty() {
        if deferred_safe_map_losers.len() > 1 {
            deferred_safe_map_losers.sort_by(|a, b| {
                a.0.name
                    .to_lowercase()
                    .cmp(&b.0.name.to_lowercase())
                    .then_with(|| a.0.name.cmp(&b.0.name))
            });
        }
        if invalid_safe_map_candidates.len() > 1 {
            invalid_safe_map_candidates.sort_by(|a, b| a.name.cmp(&b.name));
        }
        // Pre-seed all effective Box names already claimed by clean singletons and case winners so
        // mapped names never collide with any real sibling in this directory.
        let mut sibling_box_names_lower: HashSet<String> = HashSet::with_capacity(
            kept.len() + deferred_safe_map_losers.len() + invalid_safe_map_candidates.len(),
        );
        for snap in &kept {
            let eff = snap.remote_name.as_deref().unwrap_or(&snap.name);
            sibling_box_names_lower.insert(eff.to_lowercase());
        }

        let mut to_map: Vec<(LocalSnapshotEntry, Option<String>)> =
            Vec::with_capacity(deferred_safe_map_losers.len() + invalid_safe_map_candidates.len());
        to_map.extend(deferred_safe_map_losers);
        for inv_child in invalid_safe_map_candidates {
            let prev_rn = if name_cfg.preserve_tracked_invalid_names {
                existing_remote_name(&inv_child.rel_path)
            } else {
                None
            };
            to_map.push((inv_child, prev_rn));
        }

        // First claim all valid, non-colliding previously-tracked mapped names so existing backups
        // stay 100% stable across rescans even when new siblings appear.
        let mut need_fresh_encode: Vec<LocalSnapshotEntry> = Vec::new();
        for (mut snap, prev_rn_opt) in to_map {
            if let Some(prev_rn) = prev_rn_opt {
                let prev_lower = prev_rn.to_lowercase();
                if validate_box_item_name(&prev_rn).is_ok()
                    && !is_reserved_namemap_filename(&prev_rn)
                    && !sibling_box_names_lower.contains(&prev_lower)
                {
                    sibling_box_names_lower.insert(prev_lower);
                    snap.remote_name = Some(prev_rn);
                    kept.push(snap);
                    continue;
                }
            }
            need_fresh_encode.push(snap);
        }

        // Deterministically encode remaining untracked case losers and Box-invalid names.
        for mut snap in need_fresh_encode {
            let encoded =
                encode_safe_box_name(&snap.name, snap.item_type, &sibling_box_names_lower);
            sibling_box_names_lower.insert(encoded.to_lowercase());
            snap.remote_name = Some(encoded);
            kept.push(snap);
        }
    }

    if collisions.len() > 1 {
        collisions.sort_by(|a, b| a.skipped_rel_path.cmp(&b.skipped_rel_path));
    }

    Ok(FilteredDirBatch {
        kept,
        collisions,
        invalid_names,
        unreadable,
    })
}

pub(super) fn extract_dev_ino(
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

pub(super) fn check_windows_incompatible_remote_path(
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
pub(super) fn ignore_for_rel_prefix(
    root_dir: &Path,
    rel_prefix: &str,
    base_ignore: &IgnoreFilter,
) -> IgnoreFilter {
    let mut filter = base_ignore.clone();
    let norm = normalize_local_rel_path(rel_prefix);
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
        if let Ok(content) =
            fs::read_to_string(rel_path_to_local_path(root_dir, &accum).join(BOXIGNORE_FILENAME))
        {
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
        vec![(
            start_folder_id.to_string(),
            normalize_local_rel_path(start_rel),
        )],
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
    fetch_remote_subtrees_with_options(
        client,
        seeds,
        RemoteCrawlOptions {
            ignore,
            local_root_for_sub_boxignore: None,
            concurrency,
            cancel,
        },
        include_folder,
        on_progress,
    )
    .await
}

pub(in crate::reconciler) async fn fetch_remote_subtrees_with_options<F, P>(
    client: &BoxApiClient,
    seeds: Vec<(String, String)>,
    options: RemoteCrawlOptions<'_>,
    mut include_folder: P,
    mut on_progress: F,
) -> Result<Vec<RemoteSnapshotEntry>, ReconcileError>
where
    F: FnMut(RemoteCrawlProgress),
    P: FnMut(&BoxEntry, &str) -> bool,
{
    let RemoteCrawlOptions {
        ignore,
        local_root_for_sub_boxignore,
        concurrency,
        cancel,
    } = options;
    let max_concurrency = concurrency.max(1);
    let mut out = Vec::new();
    let base_ignore = Arc::new(ignore.clone());
    let mut pending: VecDeque<(String, String, Arc<IgnoreFilter>)> =
        VecDeque::with_capacity(seeds.len());
    if let Some(rd) = local_root_for_sub_boxignore {
        let normalized_seeds: Vec<(String, String)> = seeds
            .into_iter()
            .map(|(fid, rel)| (fid, normalize_local_rel_path(&rel)))
            .collect();
        if normalized_seeds.iter().any(|(_, norm)| !norm.is_empty()) {
            let rd_owned = rd.to_path_buf();
            let base_for_seeds = Arc::clone(&base_ignore);
            let loaded_seeds = tokio::task::spawn_blocking(move || {
                let mut loaded = Vec::with_capacity(normalized_seeds.len());
                for (fid, norm) in normalized_seeds {
                    let dir_ignore = if norm.is_empty() {
                        Arc::clone(&base_for_seeds)
                    } else {
                        let mut f = ignore_for_rel_prefix(&rd_owned, &norm, &base_for_seeds);
                        let local_bi = to_os_fs_path(
                            &rel_path_to_local_path(&rd_owned, &norm).join(BOXIGNORE_FILENAME),
                        );
                        if let Ok(txt) = fs::read_to_string(&local_bi) {
                            f.add_boxignore_file(&norm, &txt);
                        }
                        Arc::new(f)
                    };
                    loaded.push((fid, norm, dir_ignore));
                }
                loaded
            })
            .await
            .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))?;
            pending.extend(loaded_seeds);
        } else {
            for (fid, norm) in normalized_seeds {
                pending.push_back((fid, norm, Arc::clone(&base_ignore)));
            }
        }
    } else {
        for (fid, rel) in seeds {
            pending.push_back((
                fid,
                normalize_local_rel_path(&rel),
                Arc::clone(&base_ignore),
            ));
        }
    }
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

        let mut discovered_subfolders: Vec<(String, String)> = Vec::new();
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
                discovered_subfolders.push((box_id, rel_path));
            }
        }

        if !discovered_subfolders.is_empty() {
            if let Some(rd) = local_root_for_sub_boxignore {
                let rd_owned = rd.to_path_buf();
                let (discovered_subfolders, mut child_boxignores) =
                    tokio::task::spawn_blocking(move || {
                        let mut found = HashMap::new();
                        for (idx, (_, rel)) in discovered_subfolders.iter().enumerate() {
                            let local_bi = to_os_fs_path(
                                &rel_path_to_local_path(&rd_owned, rel).join(BOXIGNORE_FILENAME),
                            );
                            if let Ok(txt) = fs::read_to_string(&local_bi) {
                                found.insert(idx, txt);
                            }
                        }
                        (discovered_subfolders, found)
                    })
                    .await
                    .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))?;
                for (idx, (box_id, rel_path)) in discovered_subfolders.into_iter().enumerate() {
                    let mut child_ignore = Arc::clone(&dir_ignore);
                    if let Some(txt) = child_boxignores.remove(&idx) {
                        Arc::make_mut(&mut child_ignore).add_boxignore_file(&rel_path, &txt);
                    }
                    pending.push_back((box_id, rel_path, child_ignore));
                }
            } else {
                for (box_id, rel_path) in discovered_subfolders {
                    pending.push_back((box_id, rel_path, Arc::clone(&dir_ignore)));
                }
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
    let norm_scope = normalize_local_rel_path(scope_dir_rel);
    let start_dir = if norm_scope.is_empty() {
        root_dir.to_path_buf()
    } else {
        rel_path_to_local_path(root_dir, &norm_scope)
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

    let old_start = Arc::new(build_ancestors(old_base_ignore, true));
    let new_start = Arc::new(build_ancestors(new_base_ignore, false));

    let mut newly_included: Vec<String> = Vec::new();
    let mut shallow_root = false;
    let mut stack: Vec<(PathBuf, String, Arc<IgnoreFilter>, Arc<IgnoreFilter>)> =
        vec![(start_dir, norm_scope, old_start, new_start)];

    while let Some((dir, cur_rel, mut old_f, mut new_f)) = stack.pop() {
        let rd = match fs::read_dir(to_os_fs_path(&dir)) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let mut dir_entries = Vec::new();
        let mut saw_boxignore = false;
        for entry in rd {
            let entry = entry?;
            if !cur_rel.is_empty() && !saw_boxignore && entry.file_name() == BOXIGNORE_FILENAME {
                saw_boxignore = true;
            }
            dir_entries.push(entry);
        }
        if !cur_rel.is_empty() {
            let current_boxignore = if saw_boxignore {
                fs::read_to_string(to_os_fs_path(&dir.join(BOXIGNORE_FILENAME))).ok()
            } else {
                None
            };
            match old_boxignore_overrides.get(&cur_rel) {
                Some(Some(old_txt)) => {
                    Arc::make_mut(&mut old_f).add_boxignore_file(&cur_rel, old_txt);
                }
                Some(None) => {}
                None => {
                    if let Some(ref content) = current_boxignore {
                        Arc::make_mut(&mut old_f).add_boxignore_file(&cur_rel, content);
                    }
                }
            }
            if let Some(ref content) = current_boxignore {
                Arc::make_mut(&mut new_f).add_boxignore_file(&cur_rel, content);
            }
        }
        for entry in dir_entries {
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
            let entry_path = entry.path();
            if if is_dir {
                new_f.should_ignore_local_dir_on_disk(&child_rel, &entry_path)
            } else {
                new_f.should_ignore_local(&child_rel, false)
            } {
                continue;
            }
            if if is_dir {
                old_f.should_ignore_local_dir_on_disk(&child_rel, &entry_path)
            } else {
                old_f.should_ignore_local(&child_rel, false)
            } {
                if cur_rel.is_empty() && !is_dir {
                    shallow_root = true;
                }
                newly_included.push(child_rel);
                continue;
            }
            if is_dir {
                stack.push((
                    entry_path,
                    child_rel,
                    Arc::clone(&old_f),
                    Arc::clone(&new_f),
                ));
            }
        }
    }

    let coalesced = coalesce_rel_prefixes(&newly_included).unwrap_or_default();
    Ok((coalesced, shallow_root))
}

pub(crate) fn snapshot_single_local_with_inodes(
    path: &Path,
    rel_path: &str,
    trust_inodes: bool,
) -> io::Result<LocalSnapshotEntry> {
    let meta = fs::symlink_metadata(path)?;
    let name = rel_path
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .filter(|n| !n.is_empty())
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
        remote_name: None,
    })
}

/// Cross-folder move safety guard for scoped subtree reconciliation.
/// Returns `Ok(true)` when the engine must fall back to a full-root scan before allowing
/// any `DeleteRemote` action (non-POSIX-inode mount, path reappeared, missing inode metadata,
/// or `(dev, ino)` found elsewhere inside `root_dir`), or `Err(ReconcileError::Cancelled)`
/// if `cancel` is triggered.
pub(super) fn should_fallback_for_scoped_deletes_cancellable(
    root_dir: &Path,
    base_ignore: &IgnoreFilter,
    baseline: &[TrackedItem],
    actions: &[SyncAction],
    trust_inodes: bool,
    cancel: Option<&CancelSignal>,
) -> Result<bool, ReconcileError> {
    check_cancelled(cancel)?;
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
        return Ok(false);
    }

    let base_by_id: HashMap<&str, &TrackedItem> =
        baseline.iter().map(|b| (b.box_id.as_str(), b)).collect();

    if !trust_inodes {
        for (box_id, rel_path) in &deletes {
            check_cancelled(cancel)?;
            if fs::symlink_metadata(rel_path_to_local_path(root_dir, rel_path)).is_ok() {
                return Ok(true);
            }
            let Some(base) = base_by_id.get(box_id) else {
                return Ok(true);
            };
            // On non-POSIX-inode mounts, 0-byte files are never paired as moves, so deleting
            // 0-byte lock/marker files never requires falling back to a full-root disk scan.
            if base.item_type == ItemType::Folder || base.size > 0 {
                return Ok(true);
            }
        }
        return Ok(false);
    }

    let mut missing_inodes: HashSet<(i64, i64)> = HashSet::new();

    for (box_id, rel_path) in deletes {
        check_cancelled(cancel)?;
        // 1. Re-stat last known path: if it still exists on disk, do not delete remotely.
        if fs::symlink_metadata(rel_path_to_local_path(root_dir, rel_path)).is_ok() {
            return Ok(true);
        }
        // 2. Collect recorded `(dev, ino)` to check whether it moved outside the scanned prefixes.
        let Some(base) = base_by_id.get(box_id) else {
            return Ok(true);
        };
        match (base.local_dev, base.local_ino) {
            (Some(dev), Some(ino)) if ino != 0 => {
                missing_inodes.insert((dev, ino));
            }
            _ => return Ok(true),
        }
    }

    any_inode_present_in_root_cancellable(root_dir, base_ignore, &missing_inodes, cancel)
}

/// Non-cancellable async wrapper around [`should_fallback_for_scoped_deletes_cancellable_async`]
/// that short-circuits with zero thread hops when no `DeleteRemote` actions exist and offloads
/// the disk/inode walk to `tokio::task::spawn_blocking` otherwise.
pub(super) async fn should_fallback_for_scoped_deletes_async(
    root_dir: &Path,
    base_ignore: &IgnoreFilter,
    baseline: &[TrackedItem],
    actions: &[SyncAction],
    trust_inodes: bool,
) -> bool {
    should_fallback_for_scoped_deletes_cancellable_async(
        root_dir,
        base_ignore,
        baseline,
        actions,
        trust_inodes,
        None,
    )
    .await
    .unwrap_or(true)
}

/// Cancellable async wrapper around [`should_fallback_for_scoped_deletes_cancellable`] that
/// short-circuits with zero thread hops when no `DeleteRemote` actions exist and propagates
/// [`ReconcileError::Cancelled`] immediately if cancelled during the metadata walk.
pub(super) async fn should_fallback_for_scoped_deletes_cancellable_async(
    root_dir: &Path,
    base_ignore: &IgnoreFilter,
    baseline: &[TrackedItem],
    actions: &[SyncAction],
    trust_inodes: bool,
    cancel: Option<&CancelSignal>,
) -> Result<bool, ReconcileError> {
    check_cancelled(cancel)?;
    let delete_targets: Vec<(String, String)> = actions
        .iter()
        .filter_map(|a| match a {
            SyncAction::DeleteRemote {
                box_id, rel_path, ..
            } => Some((box_id.clone(), rel_path.clone())),
            _ => None,
        })
        .collect();
    if delete_targets.is_empty() {
        return Ok(false);
    }
    let needed_ids: HashSet<&str> = delete_targets.iter().map(|(id, _)| id.as_str()).collect();
    let needed_baseline: Vec<TrackedItem> = baseline
        .iter()
        .filter(|b| needed_ids.contains(b.box_id.as_str()))
        .cloned()
        .collect();
    let delete_actions: Vec<SyncAction> = delete_targets
        .into_iter()
        .map(|(box_id, rel_path)| SyncAction::DeleteRemote {
            box_id,
            rel_path,
            item_type: ItemType::File,
            etag: None,
        })
        .collect();
    let root_dir_owned = root_dir.to_path_buf();
    let ignore_owned = base_ignore.clone();
    let cancel_owned = cancel.cloned();
    tokio::task::spawn_blocking(move || {
        should_fallback_for_scoped_deletes_cancellable(
            &root_dir_owned,
            &ignore_owned,
            &needed_baseline,
            &delete_actions,
            trust_inodes,
            cancel_owned.as_ref(),
        )
    })
    .await
    .unwrap_or(Ok(true))
}

/// Metadata-only walk (zero hashing, zero Box API calls) checking whether any `(dev, ino)`
/// in `needles` still exists anywhere inside `root_dir`.
#[cfg(test)]
pub(super) fn any_inode_present_in_root(
    root_dir: &Path,
    base_ignore: &IgnoreFilter,
    needles: &HashSet<(i64, i64)>,
) -> bool {
    any_inode_present_in_root_cancellable(root_dir, base_ignore, needles, None).unwrap_or(true)
}

/// Cancellable metadata-only walk checking whether any `(dev, ino)` in `needles` still exists
/// anywhere inside `root_dir`.
///
/// On Unix, uses `DirEntryExt::ino()` and `d_type` (`DirEntry::file_type()`) to skip `lstat`
/// syscalls and glob evaluation for non-matching regular files and symlinks while evaluating
/// ignore rules at most once per directory/entry.
pub(super) fn any_inode_present_in_root_cancellable(
    root_dir: &Path,
    base_ignore: &IgnoreFilter,
    needles: &HashSet<(i64, i64)>,
    cancel: Option<&CancelSignal>,
) -> Result<bool, ReconcileError> {
    check_cancelled(cancel)?;
    if needles.is_empty() {
        return Ok(false);
    }

    #[cfg(unix)]
    let needle_inos: HashSet<i64> = needles.iter().map(|&(_, ino)| ino).collect();
    #[cfg(unix)]
    let all_needles_on_root_dev = {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(to_os_fs_path(root_dir))
            .ok()
            .map(|m| m.dev() as i64)
            .is_some_and(|rdev| needles.iter().all(|&(dev, _)| dev == rdev))
    };

    let mut stack: Vec<(PathBuf, String, Arc<IgnoreFilter>, bool)> = vec![(
        root_dir.to_path_buf(),
        String::new(),
        Arc::new(base_ignore.clone()),
        false,
    )];
    let mut visited_entries: usize = 0;

    while let Some((dir_path, dir_rel, mut dir_ignore, check_dir_identity)) = stack.pop() {
        check_cancelled(cancel)?;
        let os_dir = to_os_fs_path(&dir_path);
        let Ok(rd) = fs::read_dir(&os_dir) else {
            if check_dir_identity {
                if let Ok(m) = fs::symlink_metadata(&os_dir) {
                    if !m.file_type().is_symlink() {
                        if let Some(id) = file_identity_for_path(&os_dir, Some(&m)) {
                            if needles.contains(&(id.dev, id.ino)) {
                                return Ok(true);
                            }
                        }
                    }
                }
            }
            continue;
        };
        let mut children = Vec::new();
        let mut saw_boxignore = false;
        for child_res in rd {
            visited_entries = visited_entries.wrapping_add(1);
            if visited_entries & 63 == 0 {
                check_cancelled(cancel)?;
            }
            let Ok(child) = child_res else {
                continue;
            };
            if !dir_rel.is_empty() && !saw_boxignore && child.file_name() == BOXIGNORE_FILENAME {
                saw_boxignore = true;
            }
            children.push(child);
        }
        if !dir_rel.is_empty() {
            let dir_name = dir_rel.rsplit('/').next().unwrap_or(&dir_rel);
            if dir_ignore.is_skipped_env_with_dir_entries(&dir_rel, dir_name, &os_dir, &children) {
                continue;
            }
            if check_dir_identity {
                let Ok(m) = fs::symlink_metadata(&os_dir) else {
                    continue;
                };
                if m.file_type().is_symlink() {
                    continue;
                }
                if let Some(id) = file_identity_for_path(&os_dir, Some(&m)) {
                    if needles.contains(&(id.dev, id.ino)) {
                        return Ok(true);
                    }
                }
            }
        }
        if saw_boxignore {
            if let Ok(content) =
                fs::read_to_string(to_os_fs_path(&dir_path.join(BOXIGNORE_FILENAME)))
            {
                Arc::make_mut(&mut dir_ignore).add_boxignore_file(&dir_rel, &content);
            }
        }
        let mut rel_buf = String::with_capacity(dir_rel.len() + 64);
        if !dir_rel.is_empty() {
            rel_buf.push_str(&dir_rel);
            rel_buf.push('/');
        }
        let prefix_len = rel_buf.len();

        for child in children {
            visited_entries = visited_entries.wrapping_add(1);
            if visited_entries & 63 == 0 {
                check_cancelled(cancel)?;
            }
            let file_name_os = child.file_name();
            let Some(name) = file_name_os.to_str() else {
                continue;
            };
            rel_buf.truncate(prefix_len);
            rel_buf.push_str(name);

            // Check built-in ignored names and exact DB `RelPath` exclusions (such as nested
            // `OnlineOnly` FUSE mounts) lexically BEFORE `file_type()` / `symlink_metadata()`
            // so excluded subtrees never trigger VFS `lstat`.
            if dir_ignore.matches_fast_unconditional_direct_child(&rel_buf, name) {
                continue;
            }

            let mut full_path_opt: Option<PathBuf> = None;
            let mut meta_opt: Option<fs::Metadata> = None;
            let is_dir = match child.file_type() {
                Ok(ft) => {
                    if ft.is_symlink() {
                        continue;
                    }
                    if ft.is_dir() {
                        true
                    } else if ft.is_file() {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::DirEntryExt;
                            let d_ino = child.ino() as i64;
                            if d_ino > 0 && !needle_inos.contains(&d_ino) {
                                // Fast path: non-matching regular file needs neither `lstat`
                                // nor glob ignore evaluation.
                                continue;
                            }
                        }
                        false
                    } else {
                        continue;
                    }
                }
                Err(_) => {
                    // Rare `DT_UNKNOWN` / `file_type` failure fallback: check unconditional
                    // glob rules before falling back to `lstat`.
                    if dir_ignore.matches_builtin_or_db_exclusion_local(&rel_buf) {
                        continue;
                    }
                    let full_path = child.path();
                    let os_full = to_os_fs_path(&full_path);
                    let Ok(meta) = fs::symlink_metadata(&os_full) else {
                        continue;
                    };
                    if meta.file_type().is_symlink() {
                        continue;
                    }
                    let is_dir = meta.is_dir();
                    if !is_dir && !meta.is_file() {
                        continue;
                    }
                    full_path_opt = Some(full_path);
                    meta_opt = Some(meta);
                    is_dir
                }
            };

            // Evaluate ignore rules once for the resolved entry type.
            if dir_ignore.should_ignore_direct_child(&rel_buf, name, is_dir) {
                continue;
            }

            let full_path = full_path_opt.unwrap_or_else(|| child.path());
            if is_dir {
                let child_check_identity = {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::DirEntryExt;
                        let d_ino = child.ino() as i64;
                        d_ino <= 0 || !all_needles_on_root_dev || needle_inos.contains(&d_ino)
                    }
                    #[cfg(not(unix))]
                    {
                        true
                    }
                };
                stack.push((
                    full_path,
                    rel_buf.clone(),
                    Arc::clone(&dir_ignore),
                    child_check_identity,
                ));
                continue;
            }

            let os_full = to_os_fs_path(&full_path);
            let meta = match meta_opt {
                Some(m) => m,
                None => {
                    let Ok(m) = fs::symlink_metadata(&os_full) else {
                        continue;
                    };
                    if m.file_type().is_symlink() {
                        continue;
                    }
                    m
                }
            };
            if let Some(id) = file_identity_for_path(&os_full, Some(&meta)) {
                if needles.contains(&(id.dev, id.ino)) {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

pub(crate) async fn compute_sha1_hex_async(path: &Path) -> io::Result<String> {
    let os_path = to_os_fs_path(path);
    tokio::task::spawn_blocking(move || compute_sha1_hex_sync(&os_path))
        .await
        .map_err(|e| io::Error::other(e.to_string()))?
}

pub(crate) fn compute_sha1_hex_sync(path: &Path) -> io::Result<String> {
    compute_sha1_hex_cancellable(path, || false, |_| {})?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Interrupted,
            "SHA-1 computation unexpectedly cancelled",
        )
    })
}

/// Returns `None` when `is_cancelled` ends the read early.
pub fn compute_sha1_hex_cancellable<C, F>(
    path: &Path,
    is_cancelled: C,
    mut on_bytes: F,
) -> io::Result<Option<String>>
where
    C: Fn() -> bool,
    F: FnMut(u64),
{
    let os_path = to_os_fs_path(path);
    let mut file = File::open(&os_path)?;
    advise_std_file_sequential(&file);
    let mut hasher = FastSha1::new();
    let mut buf = vec![0u8; DEFAULT_HASH_BUFFER_BYTES];
    loop {
        if is_cancelled() {
            advise_std_file_dontneed(&file, 0, 0);
            return Ok(None);
        }
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        on_bytes(n as u64);
    }
    advise_std_file_dontneed(&file, 0, 0);
    Ok(Some(hex::encode(hasher.finalize().as_ref())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_local_scan_name_config_zero_overhead_skip_flags() {
        let def = LocalScanNameConfig::skip_default();
        assert!(def.is_zero_overhead_skip());
        assert!(!def.policy.is_safe_map());
        assert!(!def.preserve_tracked_invalid_names);

        let toggled = LocalScanNameConfig {
            policy: IncompatibleNamePolicy::Skip,
            preserve_tracked_invalid_names: true,
        };
        assert!(!toggled.is_zero_overhead_skip());

        let mapped = LocalScanNameConfig {
            policy: IncompatibleNamePolicy::SafeMap,
            preserve_tracked_invalid_names: false,
        };
        assert!(!mapped.is_zero_overhead_skip());
    }

    #[test]
    fn test_any_inode_present_in_root_cancellable_honors_cancel() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join("Sub")).unwrap();
        let target = root.join("Sub/moved.txt");
        fs::write(&target, b"hello").unwrap();
        let meta = fs::symlink_metadata(&target).unwrap();
        let Some(id) = file_identity_for_path(&target, Some(&meta)) else {
            return;
        };
        let mut needles = HashSet::new();
        needles.insert((id.dev, id.ino));
        let ignore = IgnoreFilter::empty();

        // Pre-cancelled signal must return Err(ReconcileError::Cancelled), never false/true.
        let cancel = CancelSignal::new();
        cancel.cancel();
        let res = any_inode_present_in_root_cancellable(root, &ignore, &needles, Some(&cancel));
        assert!(
            matches!(res, Err(ReconcileError::Cancelled)),
            "expected Cancelled, got {res:?}"
        );

        let action = SyncAction::DeleteRemote {
            box_id: "b1".to_string(),
            rel_path: "Original/moved.txt".to_string(),
            item_type: ItemType::File,
            etag: None,
        };
        let base_item = TrackedItem {
            box_id: "b1".to_string(),
            sync_root_id: 1,
            parent_box_id: None,
            item_type: ItemType::File,
            rel_path: "Original/moved.txt".to_string(),
            name: "moved.txt".to_string(),
            size: 5,
            sha1: None,
            etag: None,
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: Some(id.dev),
            local_ino: Some(id.ino),
            sync_state: SyncState::Synced,
            last_synced_at: None,
            updated_at: String::new(),
            remote_name: None,
        };
        let fallback_res = should_fallback_for_scoped_deletes_cancellable(
            root,
            &ignore,
            &[base_item],
            &[action],
            true,
            Some(&cancel),
        );
        assert!(
            matches!(fallback_res, Err(ReconcileError::Cancelled)),
            "expected Cancelled from scoped delete check, got {fallback_res:?}"
        );

        // Live (uncancelled) signal finds the moved file cleanly.
        let live_cancel = CancelSignal::new();
        assert!(
            any_inode_present_in_root_cancellable(root, &ignore, &needles, Some(&live_cancel))
                .unwrap()
        );
    }

    #[test]
    fn test_parent_sibling_scan_cache_deduplicates_parent_scans_and_matches_uncached() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join("Photos/2026")).unwrap();
        fs::create_dir_all(root.join("Docs")).unwrap();

        let mut prefixes = Vec::new();
        for i in 0..12 {
            let rel = format!("Photos/2026/img_{i:02}.jpg");
            fs::write(root.join(&rel), format!("img-{i}")).unwrap();
            prefixes.push(rel);
        }
        #[cfg(not(windows))]
        {
            // Include a case-collision pair in Photos/2026 on case-sensitive filesystems.
            fs::write(root.join("Photos/2026/Report.pdf"), b"upper").unwrap();
            fs::write(root.join("Photos/2026/report.pdf"), b"lower").unwrap();
            prefixes.push("Photos/2026/Report.pdf".to_string());
            prefixes.push("Photos/2026/report.pdf".to_string());
        }

        for i in 0..4 {
            let rel = format!("Docs/doc_{i}.txt");
            fs::write(root.join(&rel), format!("doc-{i}")).unwrap();
            prefixes.push(rel);
        }

        let ignore = IgnoreFilter::empty();
        let tracked: HashSet<String> = ["Photos/2026/report.pdf".to_string()].into();

        // Scan WITH parent cache.
        let mut cache = ParentSiblingScanCache::default();
        let mut cached_entries = Vec::new();
        let mut cached_cols = Vec::new();
        let mut cached_invs = Vec::new();
        for pfx in &prefixes {
            let out = scan_local_subtree_checked_with_context_and_parent_cache(
                root,
                pfx,
                ScanContext::ignore_only(&ignore),
                Some(&tracked),
                true,
                None,
                Some(&mut cache),
                |_| {},
            )
            .unwrap();
            cached_entries.extend(out.entries);
            cached_cols.extend(out.case_collisions);
            cached_invs.extend(out.invalid_names);
        }
        assert_eq!(
            cache.parent_dir_scans(),
            2,
            "all prefixes across 2 unique parent dirs must trigger exactly 2 parent scans"
        );

        // Scan WITHOUT parent cache and compare results for bit-for-bit equality.
        let mut uncached_entries = Vec::new();
        let mut uncached_cols = Vec::new();
        let mut uncached_invs = Vec::new();
        for pfx in &prefixes {
            let out = scan_local_subtree_checked_with_context_and_progress(
                root,
                pfx,
                ScanContext::ignore_only(&ignore),
                Some(&tracked),
                true,
                None,
                |_| {},
            )
            .unwrap();
            uncached_entries.extend(out.entries);
            uncached_cols.extend(out.case_collisions);
            uncached_invs.extend(out.invalid_names);
        }

        assert_eq!(cached_entries, uncached_entries);
        assert_eq!(cached_cols, uncached_cols);
        assert_eq!(cached_invs, uncached_invs);
        #[cfg(not(windows))]
        {
            assert_eq!(
                cached_cols.len(),
                1,
                "case-collision pair in Photos/2026 must still be detected with parent cache"
            );
            assert_eq!(cached_cols[0].skipped_rel_path, "Photos/2026/Report.pdf");
        }
    }
}

#[cfg(all(test, not(windows)))]
mod safe_namemap_scanner_tests {
    use super::*;
    use crate::safe_namemap::BACKUP_NAMEMAP_FILENAME;
    use std::collections::HashMap;
    use tempfile::TempDir;

    #[test]
    fn test_safe_map_scan_invalid_names_nested_descent_and_reserved_sidecar_kept() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        // Box-invalid folder (trailing space) containing a clean file and a backslash file.
        let bad_dir = root.join("Image Series Stitched ");
        fs::create_dir_all(&bad_dir).unwrap();
        fs::write(bad_dir.join("img_001.tif"), b"tiff-data").unwrap();
        fs::write(bad_dir.join("a\\b.txt"), b"backslash").unwrap();
        // Trailing-space file at root + local reserved sidecar file (must be kept for executor rejection).
        fs::write(root.join("note_1 "), b"trailing-space").unwrap();
        fs::write(root.join(BACKUP_NAMEMAP_FILENAME), b"user-json").unwrap();

        let ignore = IgnoreFilter::empty();
        let safe_cfg = LocalScanNameConfig {
            policy: IncompatibleNamePolicy::SafeMap,
            preserve_tracked_invalid_names: false,
        };
        let no_tracked = |_: &str| false;
        let no_remote = |_: &str| None;

        let out = scan_local_subtree_checked_with_policy_and_lookup_and_progress(
            root,
            "",
            &ignore,
            LocalScanPolicy {
                is_tracked: &no_tracked,
                existing_remote_name: &no_remote,
                name_cfg: safe_cfg,
                trust_posix_inodes: true,
                missing_disks: &[],
            },
            None,
            |_| {},
        )
        .unwrap();

        assert!(out.invalid_names.is_empty());
        assert!(out.case_collisions.is_empty());

        let by_rel: HashMap<&str, &LocalSnapshotEntry> = out
            .entries
            .iter()
            .map(|e| (e.rel_path.as_str(), e))
            .collect();

        // Trailing-space folder mapped, and scanner descended into it.
        let dir_ent = by_rel
            .get("Image Series Stitched ")
            .expect("trailing-space folder must be included under SafeMap");
        assert_eq!(dir_ent.item_type, ItemType::Folder);
        assert!(
            dir_ent.remote_name.is_some(),
            "trailing-space folder must receive mapped remote_name"
        );
        assert!(validate_box_item_name(dir_ent.remote_name.as_deref().unwrap()).is_ok());

        // Clean child inside mapped folder keeps remote_name = None.
        let clean_child = by_rel
            .get("Image Series Stitched /img_001.tif")
            .expect("clean child inside mapped folder must be scanned");
        assert_eq!(clean_child.remote_name, None);

        // Literal backslash child inside mapped folder keeps exact rel_path and gets mapped name.
        let bs_child = by_rel
            .get("Image Series Stitched /a\\b.txt")
            .expect("literal backslash child must keep exact POSIX rel_path");
        assert_eq!(bs_child.name, "a\\b.txt");
        assert!(bs_child.remote_name.is_some());
        assert!(validate_box_item_name(bs_child.remote_name.as_deref().unwrap()).is_ok());

        // Root trailing-space file mapped; local `.openboxsync-namemap.json` kept with remote_name = None.
        assert!(by_rel
            .get("note_1 ")
            .and_then(|e| e.remote_name.as_ref())
            .is_some());
        let sidecar = by_rel
            .get(BACKUP_NAMEMAP_FILENAME)
            .expect("local reserved sidecar file must be surfaced for executor NameConflict guard");
        assert_eq!(sidecar.remote_name, None);

        // Subtree size probe under SafeMap counts the invalid-named folder and its children.
        assert!(
            probe_subtree_exceeds_limit(root, "Image Series Stitched ", &ignore, safe_cfg, 1, None)
                .unwrap(),
            "SafeMap subtree probe must traverse into trailing-space folder"
        );
        assert!(
            !probe_subtree_exceeds_limit(
                root,
                "Image Series Stitched ",
                &ignore,
                LocalScanNameConfig::skip_default(),
                1,
                None,
            )
            .unwrap(),
            "Skip subtree probe ignores Box-invalid files like a\\b.txt inside dir"
        );
    }

    #[test]
    fn test_safe_map_case_collision_and_winner_deletion_stability() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        fs::write(root.join("svd_v11_V1.mat"), b"upper").unwrap();
        fs::write(root.join("svd_v11_v1.mat"), b"lower").unwrap();

        let ignore = IgnoreFilter::empty();
        let safe_cfg = LocalScanNameConfig {
            policy: IncompatibleNamePolicy::SafeMap,
            preserve_tracked_invalid_names: true,
        };

        // Mark `svd_v11_V1.mat` already tracked cleanly so it deterministically wins.
        let tracked_initial: HashSet<String> = ["svd_v11_V1.mat".to_string()].into_iter().collect();
        let is_tracked_initial = |rel: &str| tracked_initial.contains(rel);
        let no_remote = |_: &str| None;
        let out1 = scan_local_subtree_checked_with_policy_and_lookup_and_progress(
            root,
            "",
            &ignore,
            LocalScanPolicy {
                is_tracked: &is_tracked_initial,
                existing_remote_name: &no_remote,
                name_cfg: safe_cfg,
                trust_posix_inodes: true,
                missing_disks: &[],
            },
            None,
            |_| {},
        )
        .unwrap();

        assert!(out1.case_collisions.is_empty());
        let winner = out1
            .entries
            .iter()
            .find(|e| e.rel_path == "svd_v11_V1.mat")
            .unwrap();
        let loser = out1
            .entries
            .iter()
            .find(|e| e.rel_path == "svd_v11_v1.mat")
            .unwrap();
        assert_eq!(winner.remote_name, None);
        let loser_rn = loser
            .remote_name
            .clone()
            .expect("case-collision loser must be mapped under SafeMap");
        assert!(loser_rn.ends_with(".mat"));
        assert!(!loser_rn.eq_ignore_ascii_case("svd_v11_V1.mat"));

        // Now delete the clean winner `svd_v11_V1.mat`. The surviving previously-mapped loser
        // MUST retain its existing `remote_name` (winner-deletion stability: 0 renames/re-uploads).
        fs::remove_file(root.join("svd_v11_V1.mat")).unwrap();
        let tracked_both: HashSet<String> =
            ["svd_v11_V1.mat".to_string(), "svd_v11_v1.mat".to_string()]
                .into_iter()
                .collect();
        let remote_map: HashMap<String, String> =
            [("svd_v11_v1.mat".to_string(), loser_rn.clone())]
                .into_iter()
                .collect();

        let is_tracked_both = |rel: &str| tracked_both.contains(rel);
        let get_remote = |rel: &str| remote_map.get(rel).cloned();
        let out2 = scan_local_subtree_checked_with_policy_and_lookup_and_progress(
            root,
            "",
            &ignore,
            LocalScanPolicy {
                is_tracked: &is_tracked_both,
                existing_remote_name: &get_remote,
                name_cfg: safe_cfg,
                trust_posix_inodes: true,
                missing_disks: &[],
            },
            None,
            |_| {},
        )
        .unwrap();

        assert_eq!(out2.entries.len(), 1);
        assert_eq!(out2.entries[0].rel_path, "svd_v11_v1.mat");
        assert_eq!(
            out2.entries[0].remote_name.as_deref(),
            Some(loser_rn.as_str()),
            "surviving mapped loser must keep its existing remote_name after winner deletion"
        );
    }

    #[test]
    fn test_safe_map_to_skip_toggle_preserves_tracked_mapped_items_and_skips_new_invalid() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        fs::write(root.join("a\\b.txt"), b"already-tracked").unwrap();
        fs::write(root.join("svd_v11_V1.mat"), b"winner").unwrap();
        fs::write(root.join("svd_v11_v1.mat"), b"tracked-loser").unwrap();
        fs::write(root.join("new\\bad.txt"), b"untracked-invalid").unwrap();

        let ignore = IgnoreFilter::empty();
        let tracked: HashSet<String> = [
            "a\\b.txt".to_string(),
            "svd_v11_V1.mat".to_string(),
            "svd_v11_v1.mat".to_string(),
        ]
        .into_iter()
        .collect();
        let remote_map: HashMap<String, String> = [
            ("a\\b.txt".to_string(), "a_b__obx_11111111.txt".to_string()),
            (
                "svd_v11_v1.mat".to_string(),
                "svd_v11_v1__obx_22222222.mat".to_string(),
            ),
        ]
        .into_iter()
        .collect();

        let toggled_cfg = LocalScanNameConfig {
            policy: IncompatibleNamePolicy::Skip,
            preserve_tracked_invalid_names: true,
        };
        let is_tracked = |rel: &str| tracked.contains(rel);
        let get_remote = |rel: &str| remote_map.get(rel).cloned();
        let out = scan_local_subtree_checked_with_policy_and_lookup_and_progress(
            root,
            "",
            &ignore,
            LocalScanPolicy {
                is_tracked: &is_tracked,
                existing_remote_name: &get_remote,
                name_cfg: toggled_cfg,
                trust_posix_inodes: true,
                missing_disks: &[],
            },
            None,
            |_| {},
        )
        .unwrap();

        let by_rel: HashMap<&str, &LocalSnapshotEntry> = out
            .entries
            .iter()
            .map(|e| (e.rel_path.as_str(), e))
            .collect();
        assert_eq!(
            by_rel
                .get("a\\b.txt")
                .and_then(|e| e.remote_name.as_deref()),
            Some("a_b__obx_11111111.txt"),
            "already-tracked mapped invalid file must stay in scan under SafeMap -> Skip"
        );
        assert_eq!(
            by_rel
                .get("svd_v11_v1.mat")
                .and_then(|e| e.remote_name.as_deref()),
            Some("svd_v11_v1__obx_22222222.mat"),
            "already-tracked mapped case-collision loser must stay in scan under SafeMap -> Skip"
        );
        assert!(!by_rel.contains_key("new\\bad.txt"));
        assert_eq!(out.invalid_names.len(), 1);
        assert_eq!(out.invalid_names[0].skipped_rel_path, "new\\bad.txt");
    }
}

#[cfg(test)]
mod worker_safety_tests {
    use super::*;
    use crate::db::{ExclusionRule, ExclusionRuleType};
    use crate::ignore::GlobalIgnoreConfig;
    use tempfile::TempDir;

    #[test]
    fn test_parallel_scan_worker_panic_unblocks_siblings_and_returns_io_error() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        // Create enough top-level directories (>= PARALLEL_LOCAL_SCAN_MIN_TOP_DIRS) to engage
        // the parallel Condvar worker pool.
        for i in 0..8usize {
            let sub = root.join(format!("dir_{i:02}"));
            fs::create_dir_all(&sub).unwrap();
            fs::write(sub.join("file.txt"), b"hello").unwrap();
        }

        let ignore = IgnoreFilter::empty();
        let panic_once = std::sync::atomic::AtomicBool::new(false);
        let (tx, rx) = std::sync::mpsc::channel();
        let root_owned = root.to_path_buf();

        std::thread::spawn(move || {
            let no_tracked = |_: &str| false;
            let panic_remote = |rel: &str| {
                if rel == "dir_03/file.txt"
                    && !panic_once.swap(true, std::sync::atomic::Ordering::SeqCst)
                {
                    panic!("simulated local scan worker panic");
                }
                None
            };
            let res = scan_local_subtree_checked_with_policy_and_lookup_and_progress(
                &root_owned,
                "",
                &ignore,
                LocalScanPolicy {
                    is_tracked: &no_tracked,
                    existing_remote_name: &panic_remote,
                    name_cfg: LocalScanNameConfig {
                        policy: IncompatibleNamePolicy::Skip,
                        preserve_tracked_invalid_names: true,
                    },
                    trust_posix_inodes: true,
                    missing_disks: &[],
                },
                None,
                |_| {},
            );
            let _ = tx.send(res);
        });

        let res = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("parallel local scan must not deadlock when a worker thread panics");
        assert!(
            matches!(res, Err(ReconcileError::Io(_))),
            "worker thread panic must return ReconcileError::Io, got {res:?}"
        );
    }

    #[test]
    fn test_any_inode_present_in_root_skips_excluded_relpath_lexically() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join("OnlineOnlyCarveOut")).unwrap();
        let carved_file = root.join("OnlineOnlyCarveOut/remote.bin");
        fs::write(&carved_file, b"carved-out-data").unwrap();
        let meta = fs::symlink_metadata(&carved_file).unwrap();
        let Some(id) = file_identity_for_path(&carved_file, Some(&meta)) else {
            return;
        };

        let ignore = IgnoreFilter::from_global_and_exclusion_rules(
            &GlobalIgnoreConfig::default(),
            &[ExclusionRule {
                id: 1,
                sync_root_id: 1,
                rule_type: ExclusionRuleType::RelPath,
                pattern: "OnlineOnlyCarveOut".to_string(),
                created_at: String::new(),
            }],
        );
        let mut needles = HashSet::new();
        needles.insert((id.dev, id.ino));
        assert!(
            !any_inode_present_in_root(root, &ignore, &needles),
            "excluded/OnlineOnly carve-out prefix must be skipped lexically before touching children"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_any_inode_present_in_root_unix_symlinks_subdirs_dev_check_and_ignores() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("Box");
        let outside = tmp.path().join("Outside");
        fs::create_dir_all(root.join("Deep/Nested")).unwrap();
        fs::create_dir_all(root.join("IgnoredByBoxignore")).unwrap();
        fs::create_dir_all(root.join("MyVenv")).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let moved_file = root.join("Deep/Nested/found.bin");
        fs::write(&moved_file, b"payload").unwrap();
        // Add unrelated regular files so the d_ino fast path skips them without matching.
        for i in 0..20 {
            fs::write(root.join(format!("Deep/noise_{i}.txt")), b"noise").unwrap();
        }
        let outside_file = outside.join("external.bin");
        fs::write(&outside_file, b"external").unwrap();
        symlink(&outside_file, root.join("Deep/link_to_external.bin")).unwrap();

        fs::write(root.join("IgnoredByBoxignore/.boxignore"), "*.bak\n").unwrap();
        let ignored_file = root.join("IgnoredByBoxignore/skip.bak");
        fs::write(&ignored_file, b"ignored").unwrap();

        fs::write(root.join("MyVenv/pyvenv.cfg"), "home = /usr/bin\n").unwrap();
        let venv_file = root.join("MyVenv/inside_venv.py");
        fs::write(&venv_file, b"print(1)").unwrap();

        let id_of = |p: &Path| {
            let meta = fs::symlink_metadata(p).unwrap();
            let id = file_identity_for_path(p, Some(&meta)).unwrap();
            (id.dev, id.ino)
        };
        let file_id = id_of(&moved_file);
        let subdir_id = id_of(&root.join("Deep/Nested"));
        let outside_id = id_of(&outside_file);
        let ignored_id = id_of(&ignored_file);
        let venv_dir_id = id_of(&root.join("MyVenv"));
        let venv_file_id = id_of(&venv_file);

        let mut global_cfg = GlobalIgnoreConfig::default();
        global_cfg
            .enabled_presets
            .push(crate::ignore::IgnorePresetId::EnvAndSystemCaches);
        let ignore = IgnoreFilter::load_from_root_with_global(&root, &global_cfg, &[]);

        // 1. Matching regular file inode + matching dev -> true.
        assert!(any_inode_present_in_root_cancellable(
            &root,
            &ignore,
            &HashSet::from([file_id]),
            None
        )
        .unwrap());

        // 2. Same ino on a DIFFERENT dev -> must verify dev via lstat and return false.
        assert!(!any_inode_present_in_root_cancellable(
            &root,
            &ignore,
            &HashSet::from([(file_id.0.wrapping_add(999), file_id.1)]),
            None
        )
        .unwrap());

        // 3. Matching subdirectory (dev, ino) -> true.
        assert!(any_inode_present_in_root_cancellable(
            &root,
            &ignore,
            &HashSet::from([subdir_id]),
            None
        )
        .unwrap());

        // 4. Symlink pointing to needle outside root -> skipped (never followed) -> false.
        assert!(!any_inode_present_in_root_cancellable(
            &root,
            &ignore,
            &HashSet::from([outside_id]),
            None
        )
        .unwrap());

        // 5. Needle matching local `.boxignore` rule -> skipped -> false.
        assert!(!any_inode_present_in_root_cancellable(
            &root,
            &ignore,
            &HashSet::from([ignored_id]),
            None
        )
        .unwrap());

        // 6. Both the auto-detected Python venv directory (`pyvenv.cfg`) and files inside it
        // must be skipped via single-pass `is_skipped_env_with_dir_entries` -> false.
        assert!(!any_inode_present_in_root_cancellable(
            &root,
            &ignore,
            &HashSet::from([venv_dir_id, venv_file_id]),
            None
        )
        .unwrap());
    }
}
