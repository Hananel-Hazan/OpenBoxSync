use super::planner::{coalesce_rel_prefixes, parent_rel_of};
use super::*;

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
    F: FnMut(LocalScanProgress) + Send,
{
    if cancel.is_some_and(CancelSignal::is_cancelled) {
        return Err(ReconcileError::Cancelled);
    }
    let norm_start = normalize_rel_path(start_rel);
    let mut entries = Vec::new();
    let mut case_collisions = Vec::new();
    let mut invalid_names = Vec::new();
    let mut unreadable_prefixes = Vec::new();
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
            return Ok(LocalScanOutput::default());
        }
        let full_start = root_dir.join(&norm_start);
        let meta = match fs::symlink_metadata(&full_start) {
            Ok(m) => m,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(LocalScanOutput::default());
            }
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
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

    // Expand the initial directory inline first so tiny 1-dir scans avoid spawning worker threads;
    // once multiple subdirectories are queued, fan out gently across 2..=4 scoped OS threads to
    // accelerate metadata walks on NVMe/RAID volumes while keeping peak CPU and memory tiny.
    if let Some((dir_path, dir_rel, dir_ignore)) = stack.pop() {
        if cancel.is_some_and(CancelSignal::is_cancelled) {
            return Err(ReconcileError::Cancelled);
        }
        let (eff_ignore, batch) = read_and_filter_dir_children_with_boxignore(
            &dir_path,
            &dir_rel,
            dir_ignore,
            tracked_rel_paths,
            trust_posix_inodes,
        )?;
        case_collisions.extend(batch.collisions);
        invalid_names.extend(batch.invalid_names);
        unreadable_prefixes.extend(batch.unreadable);

        for (full_path, snap) in batch.kept {
            let is_dir = snap.item_type == ItemType::Folder;
            if !is_dir {
                total_bytes = total_bytes.saturating_add(snap.size);
            }
            if is_dir {
                let rel_path = snap.rel_path.clone();
                entries.push(snap);
                stack.push((full_path, rel_path, Arc::clone(&eff_ignore)));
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

    if stack.len() >= 2 {
        let worker_count = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2)
            .clamp(2, 4)
            .min(stack.len());
        struct ParallelScanQueue {
            pending: VecDeque<(PathBuf, String, Arc<IgnoreFilter>)>,
            active_workers: usize,
            aborted: bool,
        }
        let queue_lock = std::sync::Mutex::new(ParallelScanQueue {
            pending: stack.into_iter().collect(),
            active_workers: 0,
            aborted: false,
        });
        let queue_cv = std::sync::Condvar::new();
        let fatal_err: std::sync::Mutex<Option<ReconcileError>> = std::sync::Mutex::new(None);
        let shared_dirs = std::sync::atomic::AtomicUsize::new(dirs_scanned);
        let shared_entries = std::sync::atomic::AtomicUsize::new(entries.len());
        let shared_bytes = std::sync::atomic::AtomicU64::new(total_bytes);
        let progress_lock = std::sync::Mutex::new(&mut on_progress);

        struct ParallelWorkerOutput {
            entries: Vec<LocalSnapshotEntry>,
            collisions: Vec<CaseCollisionWarning>,
            invalid_names: Vec<InvalidNameWarning>,
            unreadable: Vec<String>,
        }

        let worker_outputs: Vec<ParallelWorkerOutput> = std::thread::scope(|scope| {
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
                        let Some((dir_path, dir_rel, dir_ignore)) = work else {
                            break;
                        };
                        let scan_res = read_and_filter_dir_children_with_boxignore(
                            &dir_path,
                            &dir_rel,
                            dir_ignore,
                            tracked_rel_paths,
                            trust_posix_inodes,
                        );
                        match scan_res {
                            Ok((eff_ignore, batch)) => {
                                out.collisions.extend(batch.collisions);
                                out.invalid_names.extend(batch.invalid_names);
                                out.unreadable.extend(batch.unreadable);
                                let mut new_dirs = Vec::new();
                                let mut added_entries = 0usize;
                                let mut added_bytes = 0u64;
                                for (full_path, snap) in batch.kept {
                                    let is_dir = snap.item_type == ItemType::Folder;
                                    if !is_dir {
                                        added_bytes = added_bytes.saturating_add(snap.size);
                                    }
                                    if is_dir {
                                        let rel_path = snap.rel_path.clone();
                                        out.entries.push(snap);
                                        new_dirs.push((
                                            full_path,
                                            rel_path,
                                            Arc::clone(&eff_ignore),
                                        ));
                                    } else {
                                        out.entries.push(snap);
                                    }
                                    added_entries += 1;
                                }
                                {
                                    let mut q = q_ref.lock().unwrap_or_else(|e| e.into_inner());
                                    q.active_workers = q.active_workers.saturating_sub(1);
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
                                q.aborted = true;
                                cv_ref.notify_all();
                                return out;
                            }
                        }
                    }
                    out
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("local scan worker thread panicked"))
                .collect()
        });

        if let Some(err) = fatal_err.into_inner().unwrap_or_else(|e| e.into_inner()) {
            return Err(err);
        }
        if cancel.is_some_and(CancelSignal::is_cancelled) {
            return Err(ReconcileError::Cancelled);
        }
        for w in worker_outputs {
            entries.extend(w.entries);
            case_collisions.extend(w.collisions);
            invalid_names.extend(w.invalid_names);
            unreadable_prefixes.extend(w.unreadable);
        }
    } else {
        while let Some((dir_path, dir_rel, dir_ignore)) = stack.pop() {
            if cancel.is_some_and(CancelSignal::is_cancelled) {
                return Err(ReconcileError::Cancelled);
            }
            let (eff_ignore, batch) = read_and_filter_dir_children_with_boxignore(
                &dir_path,
                &dir_rel,
                dir_ignore,
                tracked_rel_paths,
                trust_posix_inodes,
            )?;
            case_collisions.extend(batch.collisions);
            invalid_names.extend(batch.invalid_names);
            unreadable_prefixes.extend(batch.unreadable);

            for (full_path, snap) in batch.kept {
                let is_dir = snap.item_type == ItemType::Folder;
                if !is_dir {
                    total_bytes = total_bytes.saturating_add(snap.size);
                }
                if is_dir {
                    let rel_path = snap.rel_path.clone();
                    entries.push(snap);
                    stack.push((full_path, rel_path, Arc::clone(&eff_ignore)));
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
pub(super) fn scan_local_direct_children_checked(
    root_dir: &Path,
    dir_rel: &str,
    base_ignore: &IgnoreFilter,
    tracked_rel_paths: Option<&HashSet<String>>,
    trust_posix_inodes: bool,
) -> Result<LocalScanOutput, ReconcileError> {
    let lookup = |rel: &str| tracked_rel_paths.is_some_and(|set| set.contains(rel));
    scan_local_direct_children_checked_with_lookup(
        root_dir,
        dir_rel,
        base_ignore,
        &lookup,
        trust_posix_inodes,
    )
    .map(|(_, out)| out)
}

/// Non-recursively scans immediate children of `dir_rel` using zero-extra-syscall `.boxignore`
/// detection and a lazy `is_tracked` callback (invoked ONLY when two siblings collide in letter
/// case, avoiding preloading 1M+ tracked paths into a `HashSet`). Returns the effective
/// directory `IgnoreFilter` alongside the scan output.
pub(super) fn scan_local_direct_children_checked_with_lookup<F>(
    root_dir: &Path,
    dir_rel: &str,
    base_ignore: &IgnoreFilter,
    is_tracked: &F,
    trust_posix_inodes: bool,
) -> Result<(Arc<IgnoreFilter>, LocalScanOutput), ReconcileError>
where
    F: Fn(&str) -> bool,
{
    let norm_dir = normalize_rel_path(dir_rel);
    let parent_ignore = Arc::new(ignore_for_rel_prefix(root_dir, &norm_dir, base_ignore));
    scan_local_direct_children_with_parent_ignore(
        root_dir,
        &norm_dir,
        parent_ignore,
        is_tracked,
        trust_posix_inodes,
    )
}

/// Fast variant of [`scan_local_direct_children_checked_with_lookup`] accepting an already-layered
/// `parent_ignore` from the enclosing DFS traversal (zero redundant ancestor `.boxignore` syscalls
/// and zero `IgnoreFilter` DFA clones unless `dir_rel/.boxignore` actually exists).
pub(super) fn scan_local_direct_children_with_parent_ignore<F>(
    root_dir: &Path,
    norm_dir: &str,
    parent_ignore: Arc<IgnoreFilter>,
    is_tracked: &F,
    trust_posix_inodes: bool,
) -> Result<(Arc<IgnoreFilter>, LocalScanOutput), ReconcileError>
where
    F: Fn(&str) -> bool,
{
    let dir_path = if norm_dir.is_empty() {
        root_dir.to_path_buf()
    } else {
        root_dir.join(norm_dir)
    };

    if !to_os_fs_path(&dir_path).exists() {
        return Ok((parent_ignore, LocalScanOutput::default()));
    }

    let (eff_ignore, mut batch) = read_and_filter_dir_children_with_boxignore_lookup(
        &dir_path,
        norm_dir,
        parent_ignore,
        is_tracked,
        trust_posix_inodes,
    )?;
    let mut entries: Vec<LocalSnapshotEntry> = batch.kept.into_iter().map(|(_, s)| s).collect();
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
    base_ignore: &IgnoreFilter,
    trust_posix_inodes: bool,
    threshold: usize,
    has_existing_ckpt_or_large_baseline: bool,
    cancel: Option<&CancelSignal>,
) -> Result<bool, ReconcileError> {
    check_cancelled(cancel)?;
    if has_existing_ckpt_or_large_baseline {
        return Ok(true);
    }
    let direct =
        scan_local_direct_children_checked(root_dir, "", base_ignore, None, trust_posix_inodes)?;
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

    let mut queue: VecDeque<(PathBuf, String, Arc<IgnoreFilter>)> = top_dirs
        .into_iter()
        .map(|d| (root_dir.join(&d), d, Arc::new(base_ignore.clone())))
        .collect();
    while let Some((dir_path, dir_rel, mut dir_ignore)) = queue.pop_front() {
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
        if saw_boxignore {
            if let Ok(content) =
                fs::read_to_string(to_os_fs_path(&dir_path.join(BOXIGNORE_FILENAME)))
            {
                Arc::make_mut(&mut dir_ignore).add_boxignore_file(&dir_rel, &content);
            }
        }
        for entry in raw_entries {
            let file_name_os = entry.file_name();
            let Some(name) = file_name_os.to_str() else {
                continue;
            };
            if validate_box_item_name(name).is_err() {
                continue;
            }
            let rel = format!("{dir_rel}/{name}");
            if dir_ignore.matches_builtin_or_db_exclusion_local(&rel) {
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
            let entry_path = entry.path();
            if if is_dir {
                dir_ignore.should_ignore_local_dir_on_disk(&rel, &entry_path)
            } else {
                dir_ignore.should_ignore_local(&rel, false)
            } {
                continue;
            }
            counted += 1;
            if counted >= threshold {
                return Ok(true);
            }
            if is_dir {
                queue.push_back((entry_path, rel, Arc::clone(&dir_ignore)));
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
    limit: usize,
    cancel: Option<&CancelSignal>,
) -> Result<bool, ReconcileError> {
    let norm_start = normalize_rel_path(start_rel);
    let start_ignore = Arc::new(ignore_for_rel_prefix(root_dir, &norm_start, base_ignore));
    probe_subtree_exceeds_limit_with_parent_ignore(
        root_dir,
        &norm_start,
        start_ignore,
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
    limit: usize,
    cancel: Option<&CancelSignal>,
) -> Result<bool, ReconcileError> {
    check_cancelled(cancel)?;
    let start_path = if norm_start.is_empty() {
        root_dir.to_path_buf()
    } else {
        root_dir.join(norm_start)
    };
    if !to_os_fs_path(&start_path).is_dir() {
        return Ok(false);
    }
    let mut counted = 0usize;
    let mut queue: VecDeque<(PathBuf, String, Arc<IgnoreFilter>)> = VecDeque::new();
    queue.push_back((start_path, norm_start.to_string(), start_ignore));

    while let Some((dir_path, dir_rel, mut dir_ignore)) = queue.pop_front() {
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
        if saw_boxignore {
            if let Ok(content) =
                fs::read_to_string(to_os_fs_path(&dir_path.join(BOXIGNORE_FILENAME)))
            {
                Arc::make_mut(&mut dir_ignore).add_boxignore_file(&dir_rel, &content);
            }
        }
        for entry in raw_entries {
            let file_name_os = entry.file_name();
            let Some(name) = file_name_os.to_str() else {
                continue;
            };
            if validate_box_item_name(name).is_err() {
                continue;
            }
            let rel = if dir_rel.is_empty() {
                name.to_string()
            } else {
                format!("{dir_rel}/{name}")
            };
            if dir_ignore.matches_builtin_or_db_exclusion_local(&rel) {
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
            let entry_path = entry.path();
            if if is_dir {
                dir_ignore.should_ignore_local_dir_on_disk(&rel, &entry_path)
            } else {
                dir_ignore.should_ignore_local(&rel, false)
            } {
                continue;
            }
            counted += 1;
            if counted > limit {
                return Ok(true);
            }
            if is_dir {
                queue.push_back((entry_path, rel, Arc::clone(&dir_ignore)));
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
pub(super) fn probe_or_scan_small_subtree_with_parent_ignore<F>(
    root_dir: &Path,
    norm_start: &str,
    start_ignore: Arc<IgnoreFilter>,
    is_tracked: &F,
    trust_posix_inodes: bool,
    limit: usize,
    cancel: Option<&CancelSignal>,
) -> Result<SubtreeProbeResult, ReconcileError>
where
    F: Fn(&str) -> bool,
{
    check_cancelled(cancel)?;
    if start_ignore.matches_builtin_or_db_exclusion_local(norm_start) {
        return Ok(SubtreeProbeResult::Small(LocalScanOutput::default()));
    }
    let full_start = root_dir.join(norm_start);
    let meta = match fs::symlink_metadata(to_os_fs_path(&full_start)) {
        Ok(m) => m,
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(SubtreeProbeResult::Small(LocalScanOutput::default()));
        }
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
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
    let (dev, ino) = extract_dev_ino(&full_start, &meta, trust_posix_inodes);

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
    });
    let mut case_collisions = Vec::new();
    let mut invalid_names = Vec::new();
    let mut unreadable_prefixes = Vec::new();
    let mut stack: Vec<(PathBuf, String, Arc<IgnoreFilter>)> =
        vec![(full_start, norm_start.to_string(), start_ignore)];

    while let Some((dir_path, dir_rel, dir_ignore)) = stack.pop() {
        check_cancelled(cancel)?;
        let (child_ignore, batch) = read_and_filter_dir_children_with_boxignore_lookup(
            &dir_path,
            &dir_rel,
            dir_ignore,
            is_tracked,
            trust_posix_inodes,
        )?;
        case_collisions.extend(batch.collisions);
        invalid_names.extend(batch.invalid_names);
        unreadable_prefixes.extend(batch.unreadable);
        if entries.len().saturating_add(batch.kept.len()) > limit {
            return Ok(SubtreeProbeResult::ExceedsLimit);
        }
        for (child_path, snap) in batch.kept {
            if snap.item_type == ItemType::Folder {
                stack.push((child_path, snap.rel_path.clone(), Arc::clone(&child_ignore)));
            }
            entries.push(snap);
        }
    }

    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(SubtreeProbeResult::Small(LocalScanOutput {
        entries,
        case_collisions,
        invalid_names,
        unreadable_prefixes,
    }))
}

pub(super) struct RawDirChild {
    pub(super) full_path: PathBuf,
    pub(super) snap: LocalSnapshotEntry,
}

#[derive(Default)]
pub(super) struct FilteredDirBatch {
    pub(super) kept: Vec<(PathBuf, LocalSnapshotEntry)>,
    pub(super) collisions: Vec<CaseCollisionWarning>,
    pub(super) invalid_names: Vec<InvalidNameWarning>,
    pub(super) unreadable: Vec<String>,
}

/// Reads and filters a directory's immediate children while loading any nested `.boxignore`
/// **only** when `.boxignore` actually appears in the `read_dir` entries (eliminating 188K+
/// redundant `openat(ENOENT)` syscalls on directories without a `.boxignore` file).
pub(super) fn read_and_filter_dir_children_with_boxignore(
    dir_path: &Path,
    dir_rel: &str,
    dir_ignore: Arc<IgnoreFilter>,
    tracked_rel_paths: Option<&HashSet<String>>,
    trust_posix_inodes: bool,
) -> Result<(Arc<IgnoreFilter>, FilteredDirBatch), ReconcileError> {
    let lookup = |rel: &str| tracked_rel_paths.is_some_and(|set| set.contains(rel));
    read_and_filter_dir_children_with_boxignore_lookup(
        dir_path,
        dir_rel,
        dir_ignore,
        &lookup,
        trust_posix_inodes,
    )
}

pub(super) fn read_and_filter_dir_children_with_boxignore_lookup<F>(
    dir_path: &Path,
    dir_rel: &str,
    mut dir_ignore: Arc<IgnoreFilter>,
    is_tracked: &F,
    trust_posix_inodes: bool,
) -> Result<(Arc<IgnoreFilter>, FilteredDirBatch), ReconcileError>
where
    F: Fn(&str) -> bool,
{
    let dir_os_path = to_os_fs_path(dir_path);
    let is_root = dir_rel.is_empty();
    let read_dir = match fs::read_dir(&dir_os_path) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok((dir_ignore, FilteredDirBatch::default()));
        }
        Err(e) if !is_root && e.kind() == io::ErrorKind::NotADirectory => {
            return Ok((dir_ignore, FilteredDirBatch::default()));
        }
        Err(e) if !is_root && e.kind() == io::ErrorKind::PermissionDenied => {
            return Ok((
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
    let mut unreadable = Vec::new();
    let mut saw_boxignore = false;
    for entry_res in read_dir {
        match entry_res {
            Ok(entry) => {
                if !is_root && !saw_boxignore && entry.file_name() == BOXIGNORE_FILENAME {
                    saw_boxignore = true;
                }
                children.push(entry);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                continue;
            }
            Err(e) if !is_root && e.kind() == io::ErrorKind::PermissionDenied => {
                unreadable.push(dir_rel.to_string());
                break;
            }
            Err(e) => return Err(ReconcileError::Io(e)),
        }
    }
    if saw_boxignore {
        let local_boxignore = to_os_fs_path(&dir_path.join(BOXIGNORE_FILENAME));
        if let Ok(content) = fs::read_to_string(&local_boxignore) {
            Arc::make_mut(&mut dir_ignore).add_boxignore_file(dir_rel, &content);
        }
    }
    let mut batch = filter_read_dir_entries_with_lookup(
        children,
        dir_rel,
        &dir_ignore,
        is_tracked,
        trust_posix_inodes,
    )?;
    if !unreadable.is_empty() {
        unreadable.extend(batch.unreadable);
        batch.unreadable = unreadable;
    }
    Ok((dir_ignore, batch))
}

pub(super) fn filter_read_dir_entries_with_lookup<F>(
    mut children: Vec<fs::DirEntry>,
    dir_rel: &str,
    dir_ignore: &IgnoreFilter,
    is_tracked: &F,
    trust_posix_inodes: bool,
) -> Result<FilteredDirBatch, ReconcileError>
where
    F: Fn(&str) -> bool,
{
    let mut unreadable = Vec::new();
    let mut invalid_names = Vec::new();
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

        // Reject names forbidden by Box's REST API (such as literal POSIX backslashes `\` in
        // Ubuntu `/etc/systemd/system/snap-*\x2d*.mount` files) BEFORE entering sync planning so
        // `\` is never split into a fake folder or fails the root with MissingParentFolder / 400.
        if let Err(invalid_reason) = validate_box_item_name(&name) {
            if let Ok(ft) = child.file_type() {
                if ft.is_symlink() || (!ft.is_dir() && !ft.is_file()) {
                    continue;
                }
                if if ft.is_dir() {
                    dir_ignore.should_ignore_local_dir_on_disk(&rel_path, &full_path)
                } else {
                    dir_ignore.should_ignore_local(&rel_path, false)
                } {
                    continue;
                }
                let (size, mtime_ns) = fs::symlink_metadata(to_os_fs_path(&full_path))
                    .ok()
                    .map(|m| {
                        (
                            if ft.is_dir() { 0 } else { m.len() },
                            metadata_mtime_ns(&m).unwrap_or(0),
                        )
                    })
                    .unwrap_or((0, 0));
                invalid_names.push(InvalidNameWarning {
                    skipped_rel_path: rel_path,
                    skipped_name: name,
                    reason: invalid_reason.to_string(),
                    item_type: if ft.is_dir() {
                        ItemType::Folder
                    } else {
                        ItemType::File
                    },
                    size,
                    mtime_ns,
                });
            }
            continue;
        }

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
            if if is_dir {
                dir_ignore.should_ignore_local_dir_on_disk(&rel_path, &full_path)
            } else {
                dir_ignore.should_ignore_local(&rel_path, false)
            } {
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
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                continue;
            }
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                unreadable.push(rel_path);
                continue;
            }
            Err(e) => return Err(ReconcileError::Io(e)),
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let is_dir = meta.is_dir();
        if !is_dir && !meta.is_file() {
            continue;
        }
        if if is_dir {
            dir_ignore.should_ignore_local_dir_on_disk(&rel_path, &full_path)
        } else {
            dir_ignore.should_ignore_local(&rel_path, false)
        } {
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
        let mut decorated: Vec<(RawDirChild, bool, Option<i64>, Option<i64>)> = group
            .into_iter()
            .map(|mut c| {
                let meta_opt = fs::symlink_metadata(&c.full_path).ok();
                if c.snap.mtime_ns == 0 {
                    if let Some(ref m) = meta_opt {
                        c.snap.mtime_ns = metadata_mtime_ns(m).unwrap_or(0);
                    }
                }
                let tracked = is_tracked(&c.snap.rel_path);
                let created_ns = meta_opt
                    .as_ref()
                    .and_then(|m| m.created().ok())
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos().min(i64::MAX as u128) as i64);
                let raw_ino = file_identity_for_path(&c.full_path, meta_opt.as_ref())
                    .map(|id| id.ino)
                    .filter(|&i| i > 0);
                (c, tracked, created_ns, raw_ino)
            })
            .collect();

        // Order candidates so already-tracked items ALWAYS win over untracked newcomers;
        // among untracked items, earlier creation/modification time (then inode, then name) wins.
        decorated.sort_by(
            |(a, a_tracked, a_created, a_ino), (b, b_tracked, b_created, b_ino)| {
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
            },
        );

        let mut iter = decorated.into_iter();
        let (winner, _, _, _) = iter.next().unwrap();
        let kept_rel_path = winner.snap.rel_path.clone();
        let kept_name = winner.snap.name.clone();
        kept.push((winner.full_path, winner.snap));

        for (newcomer, newcomer_tracked, _, _) in iter {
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
                stack.push((entry_path, child_rel, old_f.clone(), new_f.clone()));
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

/// Cross-folder move safety guard for scoped subtree reconciliation.
/// Returns `true` when the engine must fall back to a full-root scan before allowing
/// any `DeleteRemote` action (non-POSIX-inode mount, path reappeared, missing inode metadata,
/// or `(dev, ino)` found elsewhere inside `root_dir`).
pub(super) fn should_fallback_for_scoped_deletes(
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
pub(super) fn any_inode_present_in_root(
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
            if if is_dir {
                dir_ignore.should_ignore_local_dir_on_disk(&rel_path, &full_path)
            } else {
                dir_ignore.should_ignore_local(&rel_path, false)
            } {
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
