use super::super::*;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

impl DaemonController {
    pub(in crate::daemon) async fn reprioritize_queued_low_freq_scans_on_startup(&self) {
        let Ok(roots) = self.store.list_sync_roots() else {
            return;
        };
        let bg_roots: Vec<SyncRoot> = roots
            .into_iter()
            .filter(|r| {
                r.enabled
                    && matches!(
                        r.sync_mode,
                        SyncMode::LowFreqClone | SyncMode::BackupUploadOnly
                    )
            })
            .collect();
        if bg_roots.is_empty() {
            return;
        }
        let store_c = Arc::clone(&self.store);
        let ordered = tokio::task::spawn_blocking(move || {
            order_due_low_freq_roots_for_enqueue(&store_c, bg_roots)
        })
        .await
        .unwrap_or_default();
        let ordered_keys: Vec<(String, i32)> = ordered
            .into_iter()
            .map(|(root, op_priority)| (crate::ops::low_freq_scan_key(root.id), op_priority))
            .collect();
        let _ = self
            .store
            .resequence_queued_operations_in_order(&ordered_keys);
    }

    pub(in crate::daemon) async fn run_due_low_freq_scans(&self) {
        if self.ensure_sync_allowed().await.is_err() {
            return;
        }
        self.queue_owed_comparisons().await;
        let Ok(roots) = self.store.list_sync_roots() else {
            return;
        };
        let mut dyn_policy = self.reconcile_policy.clone();
        dyn_policy.low_freq_scan_interval = Duration::from_millis(
            self.low_freq_scan_interval_ms
                .load(Ordering::Acquire)
                .max(1),
        );
        let (watched_ids, watch_limit_exhausted) = {
            let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            (guard.watched_root_ids(), guard.watch_limit_exhausted())
        };
        let mut fallback_two_way_policy = dyn_policy.clone();
        fallback_two_way_policy.low_freq_scan_interval = dyn_policy
            .low_freq_scan_interval
            .min(Duration::from_secs(300));
        let held_ids = self.held_folder_ids();
        let now = Utc::now();
        let due_roots: Vec<SyncRoot> = roots
            .into_iter()
            .filter(|r| {
                if !r.enabled || held_ids.contains(&r.id) || self.ops.is_low_freq_scan_active(r.id)
                {
                    return false;
                }
                match r.sync_mode {
                    SyncMode::LowFreqClone | SyncMode::BackupUploadOnly => {
                        is_low_freq_scan_due(r, now, &dyn_policy)
                    }
                    SyncMode::ActiveTwoWay
                        if watch_limit_exhausted || !watched_ids.contains(&r.id) =>
                    {
                        is_low_freq_scan_due(r, now, &fallback_two_way_policy)
                    }
                    _ => false,
                }
            })
            .collect();
        if due_roots.is_empty() {
            return;
        }
        let store_c = Arc::clone(&self.store);
        let ordered = tokio::task::spawn_blocking(move || {
            order_due_low_freq_roots_for_enqueue(&store_c, due_roots)
        })
        .await
        .unwrap_or_default();
        for (root, op_priority) in ordered {
            let _ = self
                .ops
                .enqueue_low_freq_scan_with_priority(root.id, &root.name, op_priority);
        }
    }

    pub(in crate::daemon) async fn execute_low_freq_scan(
        &self,
        op_id: i64,
        op_priority: i32,
        root_id: i64,
        cancel: &CancelSignal,
        progress: &SyncProgressCallback,
    ) -> CoordinatedOutcome {
        let Ok(engine) = self.ensure_sync_allowed().await else {
            return CoordinatedOutcome::PreemptedOrCancelled;
        };
        let Ok(Some(root)) = self.store.get_sync_root(root_id) else {
            return CoordinatedOutcome::BackgroundCompleted;
        };
        let allow_fallback_active = root.sync_mode == SyncMode::ActiveTwoWay && {
            let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            guard.watch_limit_exhausted() || !guard.watched_root_ids().contains(&root.id)
        };
        if !root.enabled
            || self.is_folder_held(root_id)
            || (!matches!(
                root.sync_mode,
                SyncMode::LowFreqClone | SyncMode::BackupUploadOnly
            ) && !allow_fallback_active)
        {
            return CoordinatedOutcome::BackgroundCompleted;
        }
        self.set_syncing_phase(true).await;
        tracing::info!(
            root_id = root.id,
            name = %root.name,
            sync_mode = %root.sync_mode.as_str(),
            "running scheduled local scan"
        );
        let ckpt_key = openboxsync_core::reconciler::backup_checkpoint_meta_key(root.id);
        let before_tracked = self
            .store
            .count_tracked_items_for_root(root.id)
            .unwrap_or(0);
        let before_ckpt = self.store.get_meta(&ckpt_key).ok().flatten();

        let store_for_yield = Arc::clone(&self.store);
        let started = std::time::Instant::now();
        let time_slice = engine.backup_fair_time_slice;
        let (is_fair_turn, lower_tier_slices_needed) = {
            let fs = self
                .fair_backup_scheduler
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            (
                fs.active_op_is_fair_turn,
                fs.remaining_slices_before_lower_tier_yield(),
            )
        };
        let is_auto_promoted_normal = op_priority == OP_PRIORITY_HEAVY_BACKGROUND
            && self
                .store
                .get_root_scan_priority(root.id)
                .unwrap_or(RootScanPriority::Normal)
                == RootScanPriority::Normal;
        let yielded_for_lower_tier = Arc::new(AtomicBool::new(false));
        let yielded_for_lower_tier_cb = Arc::clone(&yielded_for_lower_tier);
        let yield_probe = BackupYieldProbe::new(move || {
            should_yield_low_freq_scan_at_checkpoint(
                &store_for_yield,
                op_id,
                op_priority,
                is_auto_promoted_normal,
                started.elapsed(),
                time_slice,
                is_fair_turn,
                lower_tier_slices_needed,
                &yielded_for_lower_tier_cb,
                Utc::now(),
            )
        });

        match self
            .whole_root_pass(
                &engine,
                &root,
                Some(&yield_probe),
                Some(cancel),
                Some(progress),
            )
            .await
        {
            Ok(rep) => {
                self.process_sync_report(root.id, rep).await;
                self.finish_sync_cycle().await;
                if yield_probe.did_yield() {
                    if yielded_for_lower_tier.load(Ordering::Acquire) {
                        tracing::info!(
                            root_id = root.id,
                            name = %root.name,
                            op_priority,
                            next_min_priority = op_priority + 1,
                            "yielding higher-priority backup root after fair slice streak so queued lower-priority root receives a turn"
                        );
                        CoordinatedOutcome::BackgroundYieldedForLowerTier {
                            min_priority: op_priority + 1,
                        }
                    } else {
                        CoordinatedOutcome::BackgroundYieldedAtCheckpoint
                    }
                } else {
                    CoordinatedOutcome::BackgroundCompleted
                }
            }
            Err(ReconcileError::Cancelled) => {
                self.clear_syncing_phase_without_error().await;
                CoordinatedOutcome::PreemptedOrCancelled
            }
            Err(err) => {
                tracing::error!(root_id = root.id, error = %err, "scheduled LowFreqClone scan failed");
                let after_tracked = self
                    .store
                    .count_tracked_items_for_root(root.id)
                    .unwrap_or(0);
                let after_ckpt = self.store.get_meta(&ckpt_key).ok().flatten();
                let made_progress = after_tracked != before_tracked || after_ckpt != before_ckpt;
                if made_progress {
                    CoordinatedOutcome::BackgroundTransientErrorWithProgress((&err).into())
                } else {
                    CoordinatedOutcome::BackgroundTransientError((&err).into())
                }
            }
        }
    }
}

/// Entry cap for fast bounded directory-scale probing used to prioritize small critical initial
/// backup roots (such as `/etc`) ahead of multi-terabyte volumes in milliseconds.
pub(in crate::daemon) const QUICK_ROOT_PROBE_ENTRY_CAP: usize = 10_000;
pub(in crate::daemon) const QUICK_ROOT_PROBE_TIME_CAP: Duration = Duration::from_millis(150);

fn compute_nested_root_skip_paths(root: &SyncRoot, all_roots: &[SyncRoot]) -> Vec<PathBuf> {
    let raw_dir = effective_sync_root_path(root);
    let norm_raw = normalize_lexical_path(raw_dir);
    let canon_dir = std::fs::canonicalize(raw_dir)
        .map(|p| openboxsync_core::platform::strip_windows_extended_prefix_path(&p))
        .unwrap_or_else(|_| norm_raw.clone());
    let mut skip_paths: Vec<PathBuf> = Vec::new();
    for other in all_roots {
        if other.id == root.id {
            continue;
        }
        let other_eff = effective_sync_root_path(other);
        if openboxsync_core::startup::is_strict_subpath(other_eff, raw_dir)
            || openboxsync_core::startup::is_strict_subpath(other_eff, &canon_dir)
        {
            let norm_other = normalize_lexical_path(other_eff);
            if !skip_paths.contains(&norm_other) {
                skip_paths.push(norm_other);
            }
            if let Some(rel) = relative_subpath_str(raw_dir, other_eff) {
                let mapped = normalize_lexical_path(&canon_dir.join(&rel));
                if !skip_paths.contains(&mapped) {
                    skip_paths.push(mapped);
                }
            }
        }
    }
    skip_paths
}

/// Walks at most `entry_cap` entries or `time_cap` inside `root_dir` (skipping symlinks,
/// unreadable entries, nested sync roots in `skip_paths`, and virtual/FUSE mount boundaries)
/// and returns `(hit_cap, counted_entries)`.
pub(in crate::daemon) fn quick_estimate_root_entries(
    root_dir: &Path,
    entry_cap: usize,
    time_cap: Duration,
    live_mounts: Option<&MountTable>,
    skip_paths: &[PathBuf],
) -> (bool, usize) {
    let started = std::time::Instant::now();
    let norm_root = normalize_lexical_path(root_dir);
    if live_mounts.is_some_and(|mt| {
        mt.is_under_virtual_fuse_mount_lexical(&norm_root)
            || mt
                .fstype_for(&norm_root)
                .is_some_and(openboxsync_core::startup::is_virtual_fuse_fstype)
    }) {
        return (false, 0);
    }

    #[cfg(unix)]
    let root_dev = std::fs::symlink_metadata(&norm_root).ok().map(|m| m.dev());
    #[cfg(not(unix))]
    let root_dev: Option<u64> = None;
    #[cfg(not(unix))]
    let _ = root_dev;

    let norm_skips: Vec<PathBuf> = skip_paths
        .iter()
        .map(|p| normalize_lexical_path(p))
        .collect();

    let mut stack = vec![norm_root];
    let mut count = 0usize;

    while let Some(dir) = stack.pop() {
        if count >= entry_cap || started.elapsed() >= time_cap {
            return (true, count);
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let child_path = normalize_lexical_path(&entry.path());
            // Zero-syscall lexical checks BEFORE `entry.file_type()` or `symlink_metadata` so we
            // never crawl nested sync roots (such as carved-out OnlineOnly mounts) or FUSE mounts.
            if norm_skips
                .iter()
                .any(|sk| child_path == *sk || child_path.starts_with(sk))
            {
                continue;
            }
            if live_mounts.is_some_and(|mt| mt.is_under_virtual_fuse_mount_lexical(&child_path)) {
                continue;
            }
            count += 1;
            if count >= entry_cap || started.elapsed() >= time_cap {
                return (true, count);
            }
            if let Ok(ft) = entry.file_type() {
                if ft.is_dir() && !ft.is_symlink() {
                    #[cfg(unix)]
                    if let Some(expected_dev) = root_dev {
                        let Ok(meta) = std::fs::symlink_metadata(&child_path) else {
                            continue;
                        };
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            continue;
                        }
                        if meta.dev() != expected_dev {
                            let fresh_mt = MountTable::from_proc_mountinfo().ok();
                            let mt_ref = fresh_mt.as_ref().or(live_mounts);
                            let is_fuse_or_unknown = match mt_ref {
                                Some(mt) => {
                                    mt.is_under_virtual_fuse_mount_lexical(&child_path)
                                        || mt.fstype_for(&child_path).is_none_or(
                                            openboxsync_core::startup::is_virtual_fuse_fstype,
                                        )
                                }
                                None => true,
                            };
                            if is_fuse_or_unknown {
                                continue;
                            }
                        }
                    }
                    stack.push(child_path);
                }
            }
        }
    }
    (false, count)
}

/// Orders due `LowFreqClone` / `BackupUploadOnly` roots so explicit `High` priority roots and
/// fast small uncompleted initial backups (e.g., `/etc` with `< 10,000` entries) finish within
/// minutes before multi-terabyte volumes, while already-started large backups resume ahead of
/// untouched large volumes.
pub(crate) fn order_due_low_freq_roots_for_enqueue(
    store: &StateStore,
    roots: Vec<SyncRoot>,
) -> Vec<(SyncRoot, i32)> {
    order_due_low_freq_roots_for_enqueue_with_caps(
        store,
        roots,
        QUICK_ROOT_PROBE_ENTRY_CAP,
        QUICK_ROOT_PROBE_TIME_CAP,
    )
}

pub(crate) fn demoted_yield_priority_for_op(
    store: &StateStore,
    op: &openboxsync_core::db::PendingOperation,
) -> Option<i32> {
    if op.op_kind != "low_freq_scan" || op.priority >= OP_PRIORITY_HEAVY_BACKGROUND_LOW {
        return None;
    }
    let root_id = op.sync_root_id?;
    let user_prio = store
        .get_root_scan_priority(root_id)
        .unwrap_or(RootScanPriority::Normal);
    match user_prio {
        RootScanPriority::High => None,
        RootScanPriority::Low => Some(OP_PRIORITY_HEAVY_BACKGROUND_LOW),
        RootScanPriority::Normal => {
            if op.priority != OP_PRIORITY_HEAVY_BACKGROUND {
                return None;
            }
            let ckpt_key = openboxsync_core::reconciler::backup_checkpoint_meta_key(root_id);
            if store.get_meta(&ckpt_key).ok().flatten().is_some() {
                Some(OP_PRIORITY_HEAVY_BACKGROUND_NORMAL)
            } else {
                None
            }
        }
    }
}

pub(crate) fn order_due_low_freq_roots_for_enqueue_with_caps(
    store: &StateStore,
    roots: Vec<SyncRoot>,
    entry_cap: usize,
    time_cap: Duration,
) -> Vec<(SyncRoot, i32)> {
    struct RankedRoot {
        root: SyncRoot,
        op_priority: i32,
        is_small_uncompleted: bool,
        is_caught_up_daily_refresh: bool,
        estimated_entries: usize,
        tracked_items: i64,
        last_scan_sort: String,
    }

    let all_roots = store.list_sync_roots().unwrap_or_default();
    let live_mounts = MountTable::from_proc_mountinfo().ok();

    let mut ranked = Vec::with_capacity(roots.len());
    for root in roots {
        let user_prio = store
            .get_root_scan_priority(root.id)
            .unwrap_or(RootScanPriority::Normal);
        let tracked_items = store.count_tracked_items_for_root(root.id).unwrap_or(0);
        let uncompleted = root.last_full_scan_at.is_none();
        let has_active_checkpoint = if user_prio == RootScanPriority::Normal {
            let ckpt_key = openboxsync_core::reconciler::backup_checkpoint_meta_key(root.id);
            store.get_meta(&ckpt_key).ok().flatten().is_some()
        } else {
            false
        };
        let (hit_cap, estimated_entries) = if uncompleted && !has_active_checkpoint {
            let eff_path = effective_sync_root_path(&root);
            let skip_paths = compute_nested_root_skip_paths(&root, &all_roots);
            quick_estimate_root_entries(
                eff_path,
                entry_cap,
                time_cap,
                live_mounts.as_ref(),
                &skip_paths,
            )
        } else {
            (true, usize::MAX)
        };
        let is_small_uncompleted = uncompleted && !has_active_checkpoint && !hit_cap;
        let sort_estimated_entries = if is_small_uncompleted {
            estimated_entries
        } else {
            usize::MAX
        };
        // Only auto-promote caught-up `BackupUploadOnly` roots (which support mid-scan checkpoint
        // yields and automatic self-demotion if a large new delta arrives).
        let is_caught_up_daily_refresh = user_prio == RootScanPriority::Normal
            && root.sync_mode == SyncMode::BackupUploadOnly
            && !uncompleted
            && !has_active_checkpoint;
        let op_priority = match user_prio {
            RootScanPriority::High => OP_PRIORITY_HEAVY_BACKGROUND,
            RootScanPriority::Low => OP_PRIORITY_HEAVY_BACKGROUND_LOW,
            RootScanPriority::Normal => {
                if is_small_uncompleted || is_caught_up_daily_refresh {
                    OP_PRIORITY_HEAVY_BACKGROUND
                } else {
                    OP_PRIORITY_HEAVY_BACKGROUND_NORMAL
                }
            }
        };
        let last_scan_sort = root.last_full_scan_at.clone().unwrap_or_default();
        ranked.push(RankedRoot {
            root,
            op_priority,
            is_small_uncompleted,
            is_caught_up_daily_refresh,
            estimated_entries: sort_estimated_entries,
            tracked_items,
            last_scan_sort,
        });
    }

    ranked.sort_by(|a, b| {
        a.op_priority
            .cmp(&b.op_priority)
            .then_with(|| b.is_small_uncompleted.cmp(&a.is_small_uncompleted))
            .then_with(|| {
                a.is_caught_up_daily_refresh
                    .cmp(&b.is_caught_up_daily_refresh)
            })
            .then_with(|| a.estimated_entries.cmp(&b.estimated_entries))
            .then_with(|| {
                if a.is_caught_up_daily_refresh && b.is_caught_up_daily_refresh {
                    // For caught-up daily refreshes, finish smaller roots (e.g. `/etc`) before
                    // larger roots (e.g. `/home` or archive drives).
                    a.tracked_items.cmp(&b.tracked_items)
                } else {
                    // For unfinished bulk drives, prefer resuming a partially-synced root before
                    // starting an untouched root.
                    b.tracked_items.cmp(&a.tracked_items)
                }
            })
            .then_with(|| a.last_scan_sort.cmp(&b.last_scan_sort))
            .then_with(|| a.root.id.cmp(&b.root.id))
    });

    ranked
        .into_iter()
        .map(|r| (r.root, r.op_priority))
        .collect()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn should_yield_low_freq_scan_at_checkpoint(
    store: &StateStore,
    op_id: i64,
    op_priority: i32,
    is_auto_promoted_normal: bool,
    elapsed: Duration,
    time_slice: Duration,
    is_fair_turn: bool,
    lower_tier_slices_needed: u32,
    yielded_for_lower_tier: &AtomicBool,
    now: chrono::DateTime<Utc>,
) -> bool {
    // 0. Yield cleanly at the next checkpoint whenever strictly higher-priority incremental work
    //    (watched-folder edits, remote Box events, FUSE dirty flushes, or targeted rejection
    //    retries at `priority <= OP_PRIORITY_INCREMENTAL_SYNC`) is runnable, so lightweight
    //    updates never wait behind a 45-minute bulk backup slice.
    if op_priority > openboxsync_core::db::OP_PRIORITY_INCREMENTAL_SYNC
        && store
            .has_other_runnable_pending_operation(
                op_id,
                openboxsync_core::db::OP_PRIORITY_INCREMENTAL_SYNC,
                now,
            )
            .unwrap_or(false)
    {
        return true;
    }
    if elapsed < time_slice {
        return false;
    }
    // 1. Always yield after 1 time-slice when another equal- or higher-priority runnable op
    //    (`priority <= op_priority`) is waiting (also cleanly ends a lower-tier fairness turn
    //    after 1 slice when higher-priority work is waiting). For auto-promoted `Normal` roots
    //    running in tier 3, also yield after 1 slice whenever another `Normal` (`priority <= 4`)
    //    root is waiting so a huge unexpected delta self-demotes into fair round-robin at 45m
    //    instead of holding 3 slices (`2h15m`).
    let peer_yield_max_priority = if is_auto_promoted_normal {
        op_priority.max(OP_PRIORITY_HEAVY_BACKGROUND_NORMAL)
    } else {
        op_priority
    };
    if store
        .has_other_runnable_pending_operation(op_id, peer_yield_max_priority, now)
        .unwrap_or(false)
    {
        return true;
    }
    // 2. Weighted cross-tier fairness: when running a higher-priority backup root with no
    //    equal/higher peer waiting, do NOT self-yield at 1 slice; run uninterrupted until the
    //    tier's bounded streak (`BACKUP_FAIR_STREAK_LIMIT_SLICES` slices) is reached, then yield
    //    1 slice directly to any waiting strictly lower-priority backup root so lower-priority
    //    drives never starve indefinitely.
    if !is_fair_turn && op_priority < OP_PRIORITY_BACKGROUND_MAX {
        let lower_yield_after = time_slice.saturating_mul(lower_tier_slices_needed);
        if elapsed >= lower_yield_after
            && store
                .has_other_runnable_pending_operation_in_range(
                    op_id,
                    op_priority + 1,
                    OP_PRIORITY_BACKGROUND_MAX,
                    now,
                )
                .unwrap_or(false)
        {
            yielded_for_lower_tier.store(true, Ordering::Release);
            return true;
        }
    }
    false
}
