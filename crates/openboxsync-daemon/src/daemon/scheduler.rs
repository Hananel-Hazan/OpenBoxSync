use super::events::root_needs_remote_events;
use super::ipc_handlers::{DeselectIpcOutcome, SubtreeRootOutcome};
use super::*;

impl DaemonController {
    pub(super) async fn sync_now(
        &self,
        root_id: Option<i64>,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<String, SyncOpError> {
        let engine = self
            .ensure_sync_allowed()
            .await
            .map_err(|(c, m)| SyncOpError::User(c, m))?;

        let all_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| SyncOpError::User("db_error", e.to_string()))?;
        let cb_paused_ids: std::collections::HashSet<i64> =
            load_circuit_breaker_reports(&self.store)
                .into_iter()
                .map(|r| r.sync_root_id)
                .collect();
        if let Some(explicit_id) = root_id {
            if let Some(cb) = load_circuit_breaker_report_for_root(&self.store, explicit_id) {
                return Err(SyncOpError::User(
                    "circuit_breaker_active",
                    format!(
                        "Sync folder '{}' is safety-paused by mass-deletion guard ({} missing files > limit {}). Review with `openboxsync circuit-breaker status`.",
                        cb.root_name, cb.detected_file_deletes, cb.limit
                    ),
                ));
            }
        }
        let targets: Vec<SyncRoot> = all_roots
            .into_iter()
            .filter(|r| {
                r.enabled && !cb_paused_ids.contains(&r.id) && root_id.is_none_or(|id| r.id == id)
            })
            .collect();
        if targets.is_empty() {
            return Ok("No enabled sync roots to sync".to_string());
        }

        self.set_syncing_phase(true).await;
        let mut total_actions = 0usize;

        // Flush any pending dirty OnlineOnly staged files across target OnlineOnly roots.
        if let Some(hyd) = self.current_hydration().await {
            if !hyd.wait_for_active_uploads(cancel).await {
                self.clear_syncing_phase_without_error().await;
                return Err(SyncOpError::Cancelled);
            }
            for root in targets
                .iter()
                .filter(|r| r.sync_mode == SyncMode::OnlineOnly)
            {
                if cancel.is_some_and(CancelSignal::is_cancelled) {
                    self.clear_syncing_phase_without_error().await;
                    return Err(SyncOpError::Cancelled);
                }
                if let Ok(dirty_rows) = self.store.list_dirty_staging_for_root(root.id) {
                    for d in dirty_rows
                        .into_iter()
                        .filter(|d| d.dirty_state == DirtyStagingState::PendingUpload)
                    {
                        if cancel.is_some_and(CancelSignal::is_cancelled) {
                            self.clear_syncing_phase_without_error().await;
                            return Err(SyncOpError::Cancelled);
                        }
                        if hyd.flush_dirty_file(root.id, &d.rel_path).await.is_ok() {
                            total_actions += 1;
                        }
                    }
                }
                self.mount_manager.invalidate_root(root.id).await;
            }
        }

        let has_cursor = self.store.event_stream_position().ok().flatten().is_some();

        if root_id.is_none() {
            let remote_targets: Vec<SyncRoot> = targets
                .iter()
                .filter(|r| root_needs_remote_events(r))
                .cloned()
                .collect();
            let backup_targets: Vec<SyncRoot> = targets
                .iter()
                .filter(|r| r.sync_mode == SyncMode::BackupUploadOnly)
                .cloned()
                .collect();

            if !remote_targets.is_empty() {
                match self
                    .consume_remote_events_with_fuse_safety(
                        &engine,
                        &remote_targets,
                        cancel,
                        progress,
                    )
                    .await
                {
                    Ok((outcome, healed_count)) => {
                        total_actions += healed_count;
                        let has_more_pages = outcome.has_more_pages;
                        if !outcome.reports.is_empty() {
                            for (rid, rep) in outcome.reports {
                                total_actions += self.process_sync_report(rid, rep).await;
                            }
                            if has_more_pages {
                                let _ = self.ops.enqueue_remote_events_sync();
                            }
                        } else if has_more_pages {
                            let _ = self.ops.enqueue_remote_events_sync();
                        } else {
                            for root in remote_targets
                                .iter()
                                .filter(|r| r.sync_mode != SyncMode::OnlineOnly)
                            {
                                let sync_res = if has_cursor && root.last_full_scan_at.is_some() {
                                    engine
                                        .reconcile_local_full_disk_diff_with_hooks(
                                            root, cancel, progress,
                                        )
                                        .await
                                } else {
                                    engine
                                        .reconcile_and_sync_root_with_hooks(
                                            root, true, cancel, progress,
                                        )
                                        .await
                                };
                                match sync_res {
                                    Ok(rep) => {
                                        total_actions +=
                                            self.process_sync_report(root.id, rep).await
                                    }
                                    Err(ReconcileError::Cancelled) => {
                                        self.clear_syncing_phase_without_error().await;
                                        return Err(SyncOpError::Cancelled);
                                    }
                                    Err(err) => {
                                        self.record_sync_error(err.to_string()).await;
                                        return Err(SyncOpError::User(
                                            "sync_failed",
                                            err.to_string(),
                                        ));
                                    }
                                }
                            }
                        }
                    }
                    Err(ReconcileError::Cancelled) => {
                        self.clear_syncing_phase_without_error().await;
                        return Err(SyncOpError::Cancelled);
                    }
                    Err(err) => {
                        self.record_sync_error(err.to_string()).await;
                        return Err(SyncOpError::User("sync_failed", err.to_string()));
                    }
                }
            }

            for root in &backup_targets {
                match engine
                    .reconcile_local_full_disk_diff_with_hooks(root, cancel, progress)
                    .await
                {
                    Ok(rep) => total_actions += self.process_sync_report(root.id, rep).await,
                    Err(ReconcileError::Cancelled) => {
                        self.clear_syncing_phase_without_error().await;
                        return Err(SyncOpError::Cancelled);
                    }
                    Err(err) => {
                        self.record_sync_error(err.to_string()).await;
                        return Err(SyncOpError::User("sync_failed", err.to_string()));
                    }
                }
            }
        } else {
            for root in &targets {
                let sync_res = if root.sync_mode == SyncMode::BackupUploadOnly {
                    engine
                        .reconcile_local_full_disk_diff_with_hooks(root, cancel, progress)
                        .await
                } else {
                    let scan_local = root.sync_mode != SyncMode::OnlineOnly;
                    engine
                        .reconcile_and_sync_root_with_hooks(root, scan_local, cancel, progress)
                        .await
                };
                match sync_res {
                    Ok(rep) => total_actions += self.process_sync_report(root.id, rep).await,
                    Err(ReconcileError::Cancelled) => {
                        self.clear_syncing_phase_without_error().await;
                        return Err(SyncOpError::Cancelled);
                    }
                    Err(err) => {
                        self.record_sync_error(err.to_string()).await;
                        return Err(SyncOpError::User("sync_failed", err.to_string()));
                    }
                }
            }
        }

        self.finish_sync_cycle().await;
        Ok(format!("Sync completed ({total_actions} action(s))"))
    }

    pub(super) async fn scan_local_now(
        &self,
        root_id: Option<i64>,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<String, SyncOpError> {
        let engine = self
            .ensure_sync_allowed()
            .await
            .map_err(|(c, m)| SyncOpError::User(c, m))?;

        let all_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| SyncOpError::User("db_error", e.to_string()))?;
        let cb_paused_ids: std::collections::HashSet<i64> =
            load_circuit_breaker_reports(&self.store)
                .into_iter()
                .map(|r| r.sync_root_id)
                .collect();
        if let Some(explicit_id) = root_id {
            if let Some(cb) = load_circuit_breaker_report_for_root(&self.store, explicit_id) {
                return Err(SyncOpError::User(
                    "circuit_breaker_active",
                    format!(
                        "Sync folder '{}' is safety-paused by mass-deletion guard ({} missing files > limit {}). Review with `openboxsync circuit-breaker status`.",
                        cb.root_name, cb.detected_file_deletes, cb.limit
                    ),
                ));
            }
        }
        let targets: Vec<SyncRoot> = all_roots
            .into_iter()
            .filter(|r| {
                r.enabled && !cb_paused_ids.contains(&r.id) && root_id.is_none_or(|id| r.id == id)
            })
            .collect();
        if targets.is_empty() {
            return Ok("No enabled sync roots to scan".to_string());
        }

        self.set_syncing_phase(true).await;
        let mut total_actions = 0usize;
        for root in &targets {
            match engine
                .reconcile_and_sync_root_with_hooks(root, true, cancel, progress)
                .await
            {
                Ok(rep) => total_actions += self.process_sync_report(root.id, rep).await,
                Err(ReconcileError::Cancelled) => {
                    self.clear_syncing_phase_without_error().await;
                    return Err(SyncOpError::Cancelled);
                }
                Err(err) => {
                    self.record_sync_error(err.to_string()).await;
                    return Err(SyncOpError::User("scan_failed", err.to_string()));
                }
            }
        }

        self.finish_sync_cycle().await;
        Ok(format!(
            "Local scan completed across {} root(s) ({total_actions} action(s))",
            targets.len()
        ))
    }

    pub(super) async fn enqueue_watch_trigger(&self, trigger: WatchTrigger) {
        if self.ensure_sync_allowed().await.is_err() {
            return;
        }
        let Ok(Some(root)) = self.store.get_sync_root(trigger.root_id) else {
            return;
        };
        if !root.enabled || !root.sync_mode.uses_inotify() {
            return;
        }
        tracing::info!(
            root_id = root.id,
            sample_count = trigger.sample_paths.len(),
            dirty_prefixes = ?trigger.dirty_prefixes,
            shallow_dirs = ?trigger.shallow_dirs,
            boxignore_dirs = ?trigger.boxignore_dirs,
            shallow_root_scan = trigger.shallow_root_scan,
            full_root_scan = trigger.full_root_scan,
            "debounced inotify change detected; queuing durable LocalWatchSync"
        );
        if let Err(err) = self.ops.enqueue_local_watch_sync_with_boxignore(
            root.id,
            trigger.dirty_prefixes,
            trigger.shallow_dirs,
            trigger.boxignore_dirs,
            trigger.shallow_root_scan,
            trigger.full_root_scan,
            Some(&root.name),
        ) {
            tracing::warn!(root_id = root.id, error = %err, "failed to enqueue LocalWatchSync");
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn execute_local_watch_sync(
        &self,
        root_id: i64,
        dirty_prefixes: &[String],
        shallow_dirs: &[String],
        boxignore_dirs: &[String],
        shallow_root_scan: bool,
        full_root_scan: bool,
        cancel: &CancelSignal,
        progress: &SyncProgressCallback,
    ) -> CoordinatedOutcome {
        let Ok(engine) = self.ensure_sync_allowed().await else {
            return CoordinatedOutcome::PreemptedOrCancelled;
        };
        let Ok(Some(root)) = self.store.get_sync_root(root_id) else {
            return CoordinatedOutcome::BackgroundCompleted;
        };
        if !root.enabled
            || root.sync_mode == SyncMode::OnlineOnly
            || load_circuit_breaker_report_for_root(&self.store, root_id).is_some()
        {
            return CoordinatedOutcome::BackgroundCompleted;
        }

        self.set_syncing_phase(true).await;

        let mut merged_dirty_prefixes: Vec<String> = dirty_prefixes.to_vec();
        let merged_shallow_dirs: Vec<String> = shallow_dirs.to_vec();
        let mut merged_shallow_root = shallow_root_scan;
        let mut pending_bi_cache_updates: HashMap<String, Option<String>> = HashMap::new();

        // Zero-crawl `.boxignore` handling: when `.boxignore` is edited without `full_root_scan`,
        // compare old vs new rules in `ActiveFolderWatcher`:
        // - If strictly tightened (or only comments changed), untrack newly ignored SQLite rows,
        //   detach inotify watches on newly ignored directories, and upload `.boxignore` itself
        //   with `0` `GET /folders/*/items` calls and `0` disk folder crawls!
        // - If relaxed, discover ONLY newly un-ignored local prefixes and scope reconciliation
        //   strictly to them without crawling unrelated synced folders.
        if !boxignore_dirs.is_empty() && !full_root_scan {
            let store_bi = Arc::clone(&self.store);
            let watcher_bi = Arc::clone(&self.watcher);
            let bi_dirs_vec = boxignore_dirs.to_vec();
            let root_for_bi = root.clone();
            let bi_watch_outcome = tokio::task::spawn_blocking(move || {
                let roots = store_bi.list_sync_roots().unwrap_or_default();
                let global = store_bi.load_global_ignore_config().unwrap_or_default();
                let exclusions = store_bi.list_exclusion_rules(root_id).unwrap_or_default();
                let outcome = {
                    let mut guard = watcher_bi.lock().unwrap_or_else(|e| e.into_inner());
                    guard.apply_boxignore_changes(
                        root_id,
                        &roots,
                        &global,
                        &exclusions,
                        &bi_dirs_vec,
                    )
                };

                let mut relaxed_local_prefixes = Vec::new();
                let mut relaxed_shallow_root = false;
                if !outcome.relaxed_dirs.is_empty() {
                    if let (Some(ref old_f), Some(ref new_f)) =
                        (&outcome.old_root_filter, &outcome.new_root_filter)
                    {
                        let root_dir = effective_sync_root_path(&root_for_bi);
                        let nested_online: Vec<String> =
                            nested_online_only_children(&roots, &root_for_bi)
                                .into_iter()
                                .filter_map(|c| {
                                    relative_subpath_str(root_dir, effective_sync_root_path(&c))
                                })
                                .collect();
                        for r_dir in &outcome.relaxed_dirs {
                            if let Ok((pfxs, sr)) =
                                find_newly_unignored_local_prefixes_with_old_boxignores(
                                    root_dir,
                                    r_dir,
                                    old_f,
                                    new_f,
                                    &outcome.old_boxignore_overrides,
                                    &nested_online,
                                )
                            {
                                relaxed_local_prefixes.extend(pfxs);
                                relaxed_shallow_root |= sr;
                            }
                        }
                    }
                }
                (outcome, relaxed_local_prefixes, relaxed_shallow_root)
            })
            .await;

            if let Ok((outcome, relaxed_prefixes, relaxed_sr)) = bi_watch_outcome {
                if outcome.relaxed_dirs.is_empty() {
                    // Pure tightening or comment-only edit: run zero-folder-crawl `.boxignore` sync!
                    match engine
                        .sync_boxignore_tightened_only(
                            &root,
                            boxignore_dirs,
                            Some(cancel),
                            Some(progress),
                        )
                        .await
                    {
                        Ok((untrack_rep, bi_rep)) => {
                            {
                                let mut guard =
                                    self.watcher.lock().unwrap_or_else(|e| e.into_inner());
                                guard.commit_boxignore_cache_updates(
                                    root.id,
                                    &outcome.pending_cache_updates,
                                );
                            }
                            if untrack_rep.untracked_files + untrack_rep.untracked_folders > 0 {
                                let _ = self.store.log_activity(&NewActivityEntry {
                                    level: ActivityLevel::Info,
                                    category: "ignore_rules_updated".to_string(),
                                    sync_root_id: Some(root.id),
                                    box_id: None,
                                    rel_path: Some(BOXIGNORE_FILENAME.to_string()),
                                    message: format!(
                                        "Updated .boxignore in '{}': untracked {} file(s) and {} folder(s) locally (kept all files on disk and Box)",
                                        root.name, untrack_rep.untracked_files, untrack_rep.untracked_folders
                                    ),
                                    details_json: None,
                                });
                            }
                            self.process_sync_report(root.id, bi_rep).await;
                        }
                        Err(ReconcileError::Cancelled) => {
                            self.clear_syncing_phase_without_error().await;
                            return CoordinatedOutcome::PreemptedOrCancelled;
                        }
                        Err(err) => {
                            tracing::error!(root_id = root.id, error = %err, "tightened .boxignore sync failed");
                            return CoordinatedOutcome::BackgroundTransientError(err.to_string());
                        }
                    }

                    if merged_dirty_prefixes.is_empty() && !merged_shallow_root {
                        self.finish_sync_cycle().await;
                        return CoordinatedOutcome::BackgroundCompleted;
                    }
                } else {
                    pending_bi_cache_updates = outcome.pending_cache_updates;
                    // `.boxignore` was relaxed: untrack any newly-added rules first, then reconcile
                    // ONLY `.boxignore` itself + newly un-ignored prefixes!
                    let store_ut = Arc::clone(&self.store);
                    let r_dir_ut = effective_sync_root_path(&root).to_path_buf();
                    let bi_ut = boxignore_dirs.to_vec();
                    let _ = tokio::task::spawn_blocking(move || {
                        store_ut.untrack_ignored_items_for_root(root_id, &r_dir_ut, &bi_ut)
                    })
                    .await;

                    for bd in boxignore_dirs {
                        if bd.is_empty() {
                            merged_shallow_root = true;
                        } else {
                            merged_dirty_prefixes.push(format!("{bd}/{BOXIGNORE_FILENAME}"));
                        }
                    }
                    merged_dirty_prefixes.extend(relaxed_prefixes);
                    merged_shallow_root |= relaxed_sr;

                    if merged_dirty_prefixes.is_empty() && !merged_shallow_root {
                        {
                            let mut guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
                            guard
                                .commit_boxignore_cache_updates(root.id, &pending_bi_cache_updates);
                        }
                        self.finish_sync_cycle().await;
                        return CoordinatedOutcome::BackgroundCompleted;
                    }
                }
            }
        }

        let reconcile_res =
            if full_root_scan || (merged_dirty_prefixes.is_empty() && !merged_shallow_root) {
                self.sync_watcher_from_store_async().await;
                engine
                    .reconcile_local_full_disk_diff_with_hooks(&root, Some(cancel), Some(progress))
                    .await
            } else {
                let shallow_set: std::collections::HashSet<&str> =
                    merged_shallow_dirs.iter().map(String::as_str).collect();
                let deep_prefixes: Vec<String> = merged_dirty_prefixes
                    .iter()
                    .filter(|p| !shallow_set.contains(p.as_str()))
                    .cloned()
                    .collect();
                engine
                    .reconcile_local_scoped_with_shallow_dirs(
                        &root,
                        &deep_prefixes,
                        &merged_shallow_dirs,
                        merged_shallow_root,
                        Some(cancel),
                        Some(progress),
                    )
                    .await
            };
        match reconcile_res {
            Ok(rep) => {
                if !pending_bi_cache_updates.is_empty() {
                    let mut guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
                    guard.commit_boxignore_cache_updates(root.id, &pending_bi_cache_updates);
                }
                self.process_sync_report(root.id, rep).await;
                self.finish_sync_cycle().await;
                CoordinatedOutcome::BackgroundCompleted
            }
            Err(ReconcileError::Cancelled) => {
                self.clear_syncing_phase_without_error().await;
                CoordinatedOutcome::PreemptedOrCancelled
            }
            Err(err) => {
                tracing::error!(root_id = root.id, error = %err, "watched root sync failed");
                CoordinatedOutcome::BackgroundTransientError(err.to_string())
            }
        }
    }

    pub(super) async fn reprioritize_queued_low_freq_scans_on_startup(&self) {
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
            .map(|(root, op_priority)| (format!("low_freq_scan:root={}", root.id), op_priority))
            .collect();
        let _ = self
            .store
            .resequence_queued_operations_in_order(&ordered_keys);
    }

    pub(super) async fn run_due_low_freq_scans(&self) {
        if self.ensure_sync_allowed().await.is_err() {
            return;
        }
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
        let cb_paused_ids: std::collections::HashSet<i64> =
            load_circuit_breaker_reports(&self.store)
                .into_iter()
                .map(|r| r.sync_root_id)
                .collect();
        let now = Utc::now();
        let due_roots: Vec<SyncRoot> = roots
            .into_iter()
            .filter(|r| {
                if !r.enabled
                    || cb_paused_ids.contains(&r.id)
                    || self.ops.is_low_freq_scan_active(r.id)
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

    pub(super) async fn execute_low_freq_scan(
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
            || load_circuit_breaker_report_for_root(&self.store, root_id).is_some()
            || (!matches!(
                root.sync_mode,
                SyncMode::LowFreqClone | SyncMode::BackupUploadOnly
            ) && !allow_fallback_active)
        {
            return CoordinatedOutcome::BackgroundCompleted;
        }
        self.set_syncing_phase(true).await;
        tracing::info!(root_id = root.id, name = %root.name, "running scheduled LowFreqClone local scan");
        let ckpt_key = openboxsync_core::reconciler::backup_checkpoint_meta_key(root.id);
        let before_tracked = self
            .store
            .count_tracked_items_for_root(root.id)
            .unwrap_or(0);
        let before_ckpt = self.store.get_meta(&ckpt_key).ok().flatten();

        let store_for_yield = Arc::clone(&self.store);
        let started = std::time::Instant::now();
        let time_slice = engine.backup_fair_time_slice;
        let yield_probe = openboxsync_core::reconciler::BackupYieldProbe::new(move || {
            if started.elapsed() < time_slice {
                return false;
            }
            // Only yield cooperatively when another runnable operation of equal or higher priority
            // (`priority <= op_priority`) is waiting. Checking `OP_PRIORITY_BACKGROUND_MAX` caused
            // higher-priority roots to yield every time-slice for lower-priority roots only to be
            // immediately re-claimed by `ORDER BY priority ASC`, wasting checkpoint/rescan cycles.
            store_for_yield
                .has_other_runnable_pending_operation(op_id, op_priority, Utc::now())
                .unwrap_or(false)
        });

        match engine
            .reconcile_local_full_disk_diff_with_yield_hooks(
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
                    CoordinatedOutcome::BackgroundYieldedAtCheckpoint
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
                    CoordinatedOutcome::BackgroundTransientErrorWithProgress(err.to_string())
                } else {
                    CoordinatedOutcome::BackgroundTransientError(err.to_string())
                }
            }
        }
    }

    pub(super) async fn execute_flush_online_dirty(
        &self,
        cancel: &CancelSignal,
        progress: &SyncProgressCallback,
    ) -> CoordinatedOutcome {
        if self.ensure_sync_allowed().await.is_err() {
            return CoordinatedOutcome::PreemptedOrCancelled;
        }
        let Some(hyd) = self.current_hydration().await else {
            return CoordinatedOutcome::BackgroundCompleted;
        };
        self.set_syncing_phase(true).await;
        match hyd
            .flush_all_dirty_files_with_hooks(Some(cancel), Some(progress))
            .await
        {
            Ok((results, was_preempted)) => {
                if !results.is_empty() {
                    let roots = self.store.list_sync_roots().unwrap_or_default();
                    for r in roots.iter().filter(|r| r.sync_mode == SyncMode::OnlineOnly) {
                        self.mount_manager.invalidate_root(r.id).await;
                    }
                }
                if was_preempted {
                    self.clear_syncing_phase_without_error().await;
                    return CoordinatedOutcome::PreemptedOrCancelled;
                }
                let first_err = results.iter().find_map(|(_, r)| r.as_ref().err());
                if let Some(err) = first_err {
                    CoordinatedOutcome::BackgroundTransientError(err.to_string())
                } else {
                    self.finish_sync_cycle().await;
                    CoordinatedOutcome::BackgroundCompleted
                }
            }
            Err(err) => CoordinatedOutcome::BackgroundTransientError(err.to_string()),
        }
    }

    pub(super) async fn run_operation_coordinator_loop(
        self: Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let mut ran_operation_since_idle = false;
        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            let max_priority = {
                let st = self.state.lock().await;
                if st.paused
                    || matches!(
                        st.phase,
                        DaemonPhase::WaitingForDrive
                            | DaemonPhase::PausedNeedsRecovery
                            | DaemonPhase::NeedsFirstRunSetup
                            | DaemonPhase::AuthRequired
                    )
                {
                    OP_PRIORITY_INTERACTIVE
                } else {
                    OP_PRIORITY_BACKGROUND_MAX
                }
            };

            let claimed = match self
                .store
                .claim_next_pending_operation(max_priority, Utc::now())
            {
                Ok(opt) => opt,
                Err(err) => {
                    tracing::error!(error = %err, "failed to claim pending operation from SQLite");
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        _ = tokio::time::sleep(Duration::from_secs(1)) => continue,
                    }
                }
            };

            let Some(op) = claimed else {
                if ran_operation_since_idle {
                    ran_operation_since_idle = false;
                    self.reclaim_idle_memory().await;
                }
                let next_nb = self
                    .store
                    .next_pending_operation_not_before(max_priority)
                    .ok()
                    .flatten()
                    .and_then(|s| chrono::DateTime::parse_from_rfc3339(&s).ok())
                    .map(|dt| dt.with_timezone(&Utc));

                if let Some(nb) = next_nb {
                    let wait_dur = (nb - Utc::now())
                        .to_std()
                        .unwrap_or_else(|_| Duration::from_millis(200))
                        .min(Duration::from_secs(60));
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        _ = self.ops.wait_for_wake() => {}
                        _ = tokio::time::sleep(wait_dur) => {}
                    }
                } else {
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        _ = self.ops.wait_for_wake() => {}
                    }
                }
                continue;
            };

            // Acquire `sync_lock` cleanly (respecting shutdown if an adoption is holding it).
            let sync_guard = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        let _ = self.store.mark_pending_operation_preempted(op.id);
                        break;
                    }
                    self.sync_lock.lock().await
                }
                guard = self.sync_lock.lock() => guard,
            };

            if *shutdown_rx.borrow() {
                drop(sync_guard);
                let _ = self.store.mark_pending_operation_preempted(op.id);
                break;
            }

            let (cancel, progress) = self.ops.begin_active(&op);
            ran_operation_since_idle = true;
            let outcome = self
                .execute_coordinated_operation(&op, &cancel, &progress)
                .await;
            drop(sync_guard);

            match outcome {
                CoordinatedOutcome::InteractiveAck(message) => {
                    let _ = self.store.complete_pending_operation(op.id);
                    let _ = self.ops.finish_active(op.id);
                    if self.ops.has_live_waiter(op.id) {
                        let status = self.build_status().await;
                        self.ops.resolve_waiter(
                            op.id,
                            IpcResponse::Ok(IpcPayload::Ack { message, status }),
                        );
                    }
                }
                CoordinatedOutcome::InteractiveRootUpdated(root) => {
                    let _ = self.store.complete_pending_operation(op.id);
                    let _ = self.ops.finish_active(op.id);
                    if self.ops.has_live_waiter(op.id) {
                        let status = self.build_status().await;
                        self.ops.resolve_waiter(
                            op.id,
                            IpcResponse::Ok(IpcPayload::RootUpdated { root, status }),
                        );
                    }
                }
                CoordinatedOutcome::InteractiveDirtyBlocked {
                    rel_path_prefix,
                    dirty_paths,
                } => {
                    let _ = self.store.complete_pending_operation(op.id);
                    let _ = self.ops.finish_active(op.id);
                    if self.ops.has_live_waiter(op.id) {
                        self.ops.resolve_waiter(
                            op.id,
                            IpcResponse::Ok(IpcPayload::DirtyFilesBlocked {
                                rel_path_prefix,
                                dirty_paths,
                            }),
                        );
                    } else {
                        let _ = self.store.log_activity(&NewActivityEntry {
                            level: ActivityLevel::Warn,
                            category: "operation_blocked".to_string(),
                            sync_root_id: op.sync_root_id,
                            box_id: None,
                            rel_path: Some(rel_path_prefix),
                            message: format!(
                                "Skipped resumed operation '{}' due to {} unsynced local file(s)",
                                op.label,
                                dirty_paths.len()
                            ),
                            details_json: None,
                        });
                    }
                }
                CoordinatedOutcome::InteractivePathPinUpdated { entry, message } => {
                    let _ = self.store.complete_pending_operation(op.id);
                    let _ = self.ops.finish_active(op.id);
                    if self.ops.has_live_waiter(op.id) {
                        self.ops.resolve_waiter(
                            op.id,
                            IpcResponse::Ok(IpcPayload::PathPinUpdated { entry, message }),
                        );
                    }
                }
                CoordinatedOutcome::InteractiveIgnoreRulesUpdated(dto) => {
                    let _ = self.store.complete_pending_operation(op.id);
                    let _ = self.ops.finish_active(op.id);
                    if self.ops.has_live_waiter(op.id) {
                        self.ops.resolve_waiter(
                            op.id,
                            IpcResponse::Ok(IpcPayload::IgnoreRulesUpdated(dto)),
                        );
                    }
                }
                CoordinatedOutcome::InteractiveError { code, message } => {
                    let _ = self.store.complete_pending_operation(op.id);
                    let _ = self.ops.finish_active(op.id);
                    if self.ops.has_live_waiter(op.id) {
                        self.ops
                            .resolve_waiter(op.id, IpcResponse::Error { code, message });
                    } else {
                        tracing::warn!(
                            op_id = op.id,
                            op_kind = %op.op_kind,
                            code = %code,
                            error = %message,
                            "resumed durable operation failed"
                        );
                    }
                }
                CoordinatedOutcome::BackgroundCompleted => {
                    let _ = self.store.complete_pending_operation(op.id);
                    let _ = self.ops.finish_active(op.id);
                    self.clear_persistent_sync_failure(op.sync_root_id).await;
                    self.reconcile_alert_incidents().await;
                }
                CoordinatedOutcome::BackgroundYieldedAtCheckpoint => {
                    let _ = self.store.rotate_pending_operation_to_tail(op.id);
                    let _ = self.ops.finish_active(op.id);
                    self.reconcile_alert_incidents().await;
                }
                CoordinatedOutcome::PreemptedOrCancelled => {
                    let reason = self.ops.finish_active(op.id);
                    if *shutdown_rx.borrow() || reason == Some(PreemptReason::Shutdown) {
                        let _ = self.store.mark_pending_operation_preempted(op.id);
                        break;
                    } else if reason == Some(PreemptReason::Paused) {
                        if self.ops.has_live_waiter(op.id) {
                            let _ = self.store.complete_pending_operation(op.id);
                            self.ops.resolve_waiter(
                                op.id,
                                IpcResponse::Error {
                                    code: "sync_paused".to_string(),
                                    message: "Sync was paused before completion".to_string(),
                                },
                            );
                        } else {
                            let _ = self.store.mark_pending_operation_preempted(op.id);
                        }
                    } else {
                        // Cooperatively preempted by a higher-priority interactive op: preserve
                        // row + any live waiter so this op automatically resumes right afterward!
                        let _ = self.store.mark_pending_operation_preempted(op.id);
                    }
                }
                CoordinatedOutcome::BackgroundTransientError(err_msg) => {
                    let _ = self.ops.finish_active(op.id);
                    self.record_sync_error(err_msg.clone()).await;
                    if op.attempts >= 3 {
                        self.record_persistent_sync_failure(
                            op.sync_root_id,
                            &op.label,
                            op.attempts,
                            &err_msg,
                        )
                        .await;
                    }
                    if op.attempts < MAX_BACKGROUND_OP_ATTEMPTS {
                        let nb = OperationCoordinator::compute_retry_not_before(op.attempts);
                        let _ = self
                            .store
                            .requeue_pending_operation_with_backoff(op.id, &err_msg, nb);
                    } else {
                        let _ = self.store.log_activity(&NewActivityEntry {
                            level: ActivityLevel::Error,
                            category: "operation_failed".to_string(),
                            sync_root_id: op.sync_root_id,
                            box_id: None,
                            rel_path: None,
                            message: format!(
                                "Operation '{}' failed after {} attempts: {err_msg}",
                                op.label, op.attempts
                            ),
                            details_json: None,
                        });
                        let _ = self.store.complete_pending_operation(op.id);
                    }
                }
                CoordinatedOutcome::BackgroundTransientErrorWithProgress(err_msg) => {
                    let _ = self.ops.finish_active(op.id);
                    self.record_sync_error(err_msg.clone()).await;
                    // Reset consecutive failure count because the scan made real forward progress
                    // before hitting a transient interruption.
                    let nb = OperationCoordinator::compute_retry_not_before(1);
                    let _ = self
                        .store
                        .requeue_pending_operation_with_backoff_options(op.id, &err_msg, nb, true);
                }
            }
        }

        self.ops.drop_all_waiters_on_shutdown();
    }

    pub(super) async fn execute_coordinated_operation(
        &self,
        op: &PendingOperation,
        cancel: &CancelSignal,
        progress: &SyncProgressCallback,
    ) -> CoordinatedOutcome {
        let payload = match DurableOpPayload::from_json(&op.payload_json) {
            Ok(p) => p,
            Err(err) => {
                return CoordinatedOutcome::InteractiveError {
                    code: "invalid_operation".to_string(),
                    message: format!("Corrupt durable operation payload: {err}"),
                };
            }
        };

        match payload {
            DurableOpPayload::LocalWatchSync {
                root_id,
                dirty_prefixes,
                shallow_dirs,
                boxignore_dirs,
                shallow_root_scan,
                full_root_scan,
            } => {
                self.execute_local_watch_sync(
                    root_id,
                    &dirty_prefixes,
                    &shallow_dirs,
                    &boxignore_dirs,
                    shallow_root_scan,
                    full_root_scan,
                    cancel,
                    progress,
                )
                .await
            }
            DurableOpPayload::RemoteEventsSync => {
                self.execute_remote_events_sync(cancel, progress).await
            }
            DurableOpPayload::FlushOnlineDirty => {
                self.execute_flush_online_dirty(cancel, progress).await
            }
            DurableOpPayload::LowFreqScan { root_id } => {
                self.execute_low_freq_scan(op.id, op.priority, root_id, cancel, progress)
                    .await
            }
            DurableOpPayload::SyncNow { root_id } => {
                match self.sync_now(root_id, Some(cancel), Some(progress)).await {
                    Ok(msg) => CoordinatedOutcome::InteractiveAck(msg),
                    Err(SyncOpError::Cancelled) => CoordinatedOutcome::PreemptedOrCancelled,
                    Err(SyncOpError::User(code, message)) => {
                        if self.ops.has_live_waiter(op.id) {
                            CoordinatedOutcome::InteractiveError {
                                code: code.to_string(),
                                message,
                            }
                        } else {
                            CoordinatedOutcome::BackgroundTransientError(message)
                        }
                    }
                }
            }
            DurableOpPayload::ScanLocalNow { root_id } => {
                match self
                    .scan_local_now(root_id, Some(cancel), Some(progress))
                    .await
                {
                    Ok(msg) => CoordinatedOutcome::InteractiveAck(msg),
                    Err(SyncOpError::Cancelled) => CoordinatedOutcome::PreemptedOrCancelled,
                    Err(SyncOpError::User(code, message)) => CoordinatedOutcome::InteractiveError {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            DurableOpPayload::MakeSubtreeOnlineOnly { path } => {
                self.ops
                    .update_active_detail(op.id, format!("Switching '{path}' to Online-Only..."));
                match self.make_subtree_online_only(&path).await {
                    Ok(SubtreeRootOutcome::Updated(root)) => {
                        CoordinatedOutcome::InteractiveRootUpdated(root)
                    }
                    Ok(SubtreeRootOutcome::DirtyBlocked {
                        rel_path_prefix,
                        dirty_paths,
                    }) => CoordinatedOutcome::InteractiveDirtyBlocked {
                        rel_path_prefix,
                        dirty_paths,
                    },
                    Err((code, message)) => CoordinatedOutcome::InteractiveError {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            DurableOpPayload::RestoreSubtreeLocal { path } => {
                self.ops
                    .update_active_detail(op.id, format!("Restoring '{path}' to local sync..."));
                match self.restore_subtree_local(&path).await {
                    Ok(SubtreeRootOutcome::Updated(root)) => {
                        CoordinatedOutcome::InteractiveRootUpdated(root)
                    }
                    Ok(SubtreeRootOutcome::DirtyBlocked {
                        rel_path_prefix,
                        dirty_paths,
                    }) => CoordinatedOutcome::InteractiveDirtyBlocked {
                        rel_path_prefix,
                        dirty_paths,
                    },
                    Err((code, message)) => CoordinatedOutcome::InteractiveError {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            DurableOpPayload::DeselectSubtree {
                root_id,
                rel_path_prefix,
                dirty_policy,
            } => {
                self.ops
                    .update_active_detail(op.id, format!("Skipping '{rel_path_prefix}'..."));
                match self
                    .deselect_subtree(root_id, &rel_path_prefix, dirty_policy.into())
                    .await
                {
                    Ok(DeselectIpcOutcome::Done(msg)) => CoordinatedOutcome::InteractiveAck(msg),
                    Ok(DeselectIpcOutcome::DirtyBlocked {
                        rel_path_prefix,
                        dirty_paths,
                    }) => CoordinatedOutcome::InteractiveDirtyBlocked {
                        rel_path_prefix,
                        dirty_paths,
                    },
                    Err((code, message)) => CoordinatedOutcome::InteractiveError {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            DurableOpPayload::IncludeSubtree {
                root_id,
                rel_path_prefix,
                box_item_id,
                hydrate,
            } => {
                self.ops
                    .update_active_detail(op.id, format!("Syncing '{rel_path_prefix}' locally..."));
                match self
                    .include_subtree(root_id, &rel_path_prefix, box_item_id.as_deref(), hydrate)
                    .await
                {
                    Ok(msg) => CoordinatedOutcome::InteractiveAck(msg),
                    Err((code, message)) => CoordinatedOutcome::InteractiveError {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            DurableOpPayload::UpsertSyncRoot {
                box_folder_id,
                name,
                sync_mode,
                local_path,
                local_override_path,
            } => {
                self.ops
                    .update_active_detail(op.id, format!("Updating '{name}'..."));
                match self
                    .upsert_sync_root(
                        &box_folder_id,
                        &name,
                        sync_mode,
                        &local_path,
                        local_override_path.as_deref(),
                    )
                    .await
                {
                    Ok(root) => CoordinatedOutcome::InteractiveRootUpdated(root),
                    Err((code, message)) => CoordinatedOutcome::InteractiveError {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            DurableOpPayload::MoveSyncRoot {
                root_id,
                new_path,
                as_override,
                move_existing_files,
            } => {
                self.ops
                    .update_active_detail(op.id, format!("Moving folder to '{new_path}'..."));
                match self
                    .move_sync_root(root_id, &new_path, as_override, move_existing_files)
                    .await
                {
                    Ok(root) => CoordinatedOutcome::InteractiveRootUpdated(root),
                    Err((code, message)) => CoordinatedOutcome::InteractiveError {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            DurableOpPayload::DeselectSyncRoot {
                root_id,
                dirty_policy,
                delete_local_files,
            } => {
                self.ops
                    .update_active_detail(op.id, "Stopping sync and cleaning up...");
                match self
                    .deselect_sync_root(root_id, dirty_policy.into(), delete_local_files)
                    .await
                {
                    Ok(DeselectIpcOutcome::Done(msg)) => {
                        let _ = self
                            .store
                            .delete_pending_background_operations_for_root(root_id);
                        CoordinatedOutcome::InteractiveAck(msg)
                    }
                    Ok(DeselectIpcOutcome::DirtyBlocked {
                        rel_path_prefix,
                        dirty_paths,
                    }) => CoordinatedOutcome::InteractiveDirtyBlocked {
                        rel_path_prefix,
                        dirty_paths,
                    },
                    Err((code, message)) => CoordinatedOutcome::InteractiveError {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            DurableOpPayload::RenameOnlineOnlyRoot {
                root_or_path,
                new_name,
                new_parent_path,
            } => {
                self.ops
                    .update_active_detail(op.id, format!("Renaming to '{new_name}'..."));
                match self
                    .rename_online_only_root(&root_or_path, &new_name, new_parent_path.as_deref())
                    .await
                {
                    Ok(root) => CoordinatedOutcome::InteractiveRootUpdated(root),
                    Err((code, message)) => CoordinatedOutcome::InteractiveError {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            DurableOpPayload::SetPathPinned { path, pinned } => {
                self.ops.update_active_detail(
                    op.id,
                    if pinned {
                        format!("Keeping '{path}' offline...")
                    } else {
                        format!("Unpinning '{path}'...")
                    },
                );
                match self.set_path_pinned(&path, pinned).await {
                    Ok((entry, message)) => {
                        CoordinatedOutcome::InteractivePathPinUpdated { entry, message }
                    }
                    Err((code, message)) => CoordinatedOutcome::InteractiveError {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            DurableOpPayload::ResolveConflict { box_id, choice } => {
                match self.resolve_conflict(&box_id, choice.into()).await {
                    Ok(msg) => CoordinatedOutcome::InteractiveAck(msg),
                    Err((code, message)) => CoordinatedOutcome::InteractiveError {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            DurableOpPayload::ApplyRecovery { action } => {
                match self.apply_recovery(action, cancel, progress).await {
                    Ok(msg) => CoordinatedOutcome::InteractiveAck(msg),
                    Err((code, message)) => CoordinatedOutcome::InteractiveError {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            DurableOpPayload::UpdateIgnoreRules { mutation } => {
                self.ops
                    .update_active_detail(op.id, "Updating ignore rules...");
                match self.update_ignore_rules(mutation).await {
                    Ok(dto) => CoordinatedOutcome::InteractiveIgnoreRulesUpdated(Box::new(dto)),
                    Err((code, message)) => CoordinatedOutcome::InteractiveError {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            DurableOpPayload::ApplyIgnoreRuleEffects {
                target_root_id,
                is_relaxing,
                concrete_prefix,
            } => {
                self.ops
                    .update_active_detail(op.id, "Applying ignore rules to tracked items...");
                match self
                    .apply_deferred_ignore_rule_effects(
                        target_root_id,
                        is_relaxing,
                        concrete_prefix,
                    )
                    .await
                {
                    Ok(()) => CoordinatedOutcome::BackgroundCompleted,
                    Err(err) => CoordinatedOutcome::BackgroundTransientError(err),
                }
            }
        }
    }

    pub(super) async fn clear_syncing_phase_without_error(&self) {
        {
            let mut st = self.state.lock().await;
            if !st.paused && st.recovery_issues.is_empty() && st.phase == DaemonPhase::Syncing {
                st.phase = DaemonPhase::Idle;
            }
        }
        self.refresh_tray().await;
    }

    pub(super) async fn set_syncing_phase(&self, syncing: bool) {
        {
            let mut st = self.state.lock().await;
            if syncing && !st.paused && st.recovery_issues.is_empty() {
                st.phase = DaemonPhase::Syncing;
            }
        }
        self.refresh_tray().await;
    }

    pub(super) async fn finish_sync_cycle(&self) {
        let mut persisted_ts: Option<String> = None;
        {
            let mut st = self.state.lock().await;
            if !st.paused {
                let now_ts = format_utc(Utc::now());
                st.last_sync_at = Some(now_ts.clone());
                persisted_ts = Some(now_ts);
                if st.recovery_issues.is_empty() && st.phase == DaemonPhase::Syncing {
                    st.phase = DaemonPhase::Idle;
                    st.last_error = None;
                }
            }
        }
        if let Some(ts) = persisted_ts {
            let store = Arc::clone(&self.store);
            let _ =
                tokio::task::spawn_blocking(move || store.set_persisted_last_sync_at(&ts)).await;
        }
        self.refresh_tray().await;
    }
}

/// Entry cap for fast bounded directory-scale probing used to prioritize small critical initial
/// backup roots (such as `/etc`) ahead of multi-terabyte volumes in milliseconds.
pub(super) const QUICK_ROOT_PROBE_ENTRY_CAP: usize = 10_000;
pub(super) const QUICK_ROOT_PROBE_TIME_CAP: Duration = Duration::from_millis(150);

/// Walks at most `entry_cap` entries or `time_cap` inside `root_dir` (non-recursively skipping
/// symlinks and unreadable entries) and returns `(hit_cap, counted_entries)`.
pub(super) fn quick_estimate_root_entries(
    root_dir: &Path,
    entry_cap: usize,
    time_cap: Duration,
) -> (bool, usize) {
    let started = std::time::Instant::now();
    let mut stack = vec![root_dir.to_path_buf()];
    let mut count = 0usize;

    while let Some(dir) = stack.pop() {
        if count >= entry_cap || started.elapsed() >= time_cap {
            return (true, count);
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            count += 1;
            if count >= entry_cap || started.elapsed() >= time_cap {
                return (true, count);
            }
            if let Ok(ft) = entry.file_type() {
                if ft.is_dir() && !ft.is_symlink() {
                    stack.push(entry.path());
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
        estimated_entries: usize,
        tracked_items: i64,
        last_scan_sort: String,
    }

    let mut ranked = Vec::with_capacity(roots.len());
    for root in roots {
        let user_prio = store
            .get_root_scan_priority(root.id)
            .unwrap_or(RootScanPriority::Normal);
        let tracked_items = store.count_tracked_items_for_root(root.id).unwrap_or(0);
        let uncompleted = root.last_full_scan_at.is_none();
        let (hit_cap, estimated_entries) = if uncompleted {
            let eff_path = effective_sync_root_path(&root);
            quick_estimate_root_entries(eff_path, entry_cap, time_cap)
        } else {
            (true, usize::MAX)
        };
        let is_small_uncompleted = uncompleted && !hit_cap;
        let op_priority = match user_prio {
            RootScanPriority::High => OP_PRIORITY_HEAVY_BACKGROUND,
            RootScanPriority::Low => OP_PRIORITY_HEAVY_BACKGROUND_LOW,
            RootScanPriority::Normal => {
                if is_small_uncompleted {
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
            estimated_entries,
            tracked_items,
            last_scan_sort,
        });
    }

    ranked.sort_by(|a, b| {
        a.op_priority
            .cmp(&b.op_priority)
            .then_with(|| b.is_small_uncompleted.cmp(&a.is_small_uncompleted))
            .then_with(|| a.estimated_entries.cmp(&b.estimated_entries))
            .then_with(|| b.tracked_items.cmp(&a.tracked_items))
            .then_with(|| a.last_scan_sort.cmp(&b.last_scan_sort))
            .then_with(|| a.root.id.cmp(&b.root.id))
    });

    ranked
        .into_iter()
        .map(|r| (r.root, r.op_priority))
        .collect()
}

#[cfg(test)]
mod fast_root_priority_tests {
    use super::*;
    use openboxsync_core::db::{ItemType, NewSyncRoot, SyncState, TrackedItem};
    use tempfile::TempDir;

    #[test]
    fn test_order_due_low_freq_roots_prioritizes_small_initial_and_explicit_priority() {
        let tmp = TempDir::new().unwrap();
        let store = StateStore::open_in_memory().unwrap();

        let big_home = tmp.path().join("home");
        let big_disk = tmp.path().join("data1");
        let small_etc = tmp.path().join("etc");
        let low_archive = tmp.path().join("archive");
        std::fs::create_dir_all(&big_home).unwrap();
        std::fs::create_dir_all(&big_disk).unwrap();
        std::fs::create_dir_all(&small_etc).unwrap();
        std::fs::create_dir_all(&low_archive).unwrap();

        // Populate `home` and `data1` past a 2,000-entry probe cap while `etc` and `archive`
        // stay small (< 20 entries). Also verify that the default 10,000-entry cap classifies a
        // realistic ~3,600-entry `/etc` root as fast and that startup re-ranking updates stale
        // queued priorities cleanly.
        for idx in 0..2_050usize {
            std::fs::write(big_home.join(format!("h_{idx}.txt")), b"x").unwrap();
            std::fs::write(big_disk.join(format!("d_{idx}.txt")), b"y").unwrap();
        }
        for idx in 0..10usize {
            std::fs::write(small_etc.join(format!("cfg_{idx}.conf")), b"z").unwrap();
            std::fs::write(low_archive.join(format!("old_{idx}.dat")), b"a").unwrap();
        }

        let r_home = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "b-home".to_string(),
                name: "home".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: big_home.to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "u-home".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        let r_disk = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "b-disk".to_string(),
                name: "data1".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: big_disk.to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "u-disk".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        let r_etc = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "b-etc".to_string(),
                name: "etc".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: small_etc.to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "u-etc".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        let r_archive = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "b-arch".to_string(),
                name: "archive".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: low_archive.to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "u-arch".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        // Mark `home` as already partially synced (resuming) and `archive` as explicit Low priority.
        let now = format_utc(Utc::now());
        store
            .upsert_tracked_item(&TrackedItem {
                box_id: "f-1".to_string(),
                sync_root_id: r_home.id,
                parent_box_id: Some("b-home".to_string()),
                item_type: ItemType::File,
                rel_path: "h_0.txt".to_string(),
                name: "h_0.txt".to_string(),
                size: 1,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: Some(now.clone()),
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now.clone()),
                updated_at: now,
            })
            .unwrap();
        store
            .set_root_scan_priority(r_archive.id, RootScanPriority::Low)
            .unwrap();

        let ordered = order_due_low_freq_roots_for_enqueue_with_caps(
            &store,
            vec![
                r_disk.clone(),
                r_home.clone(),
                r_archive.clone(),
                r_etc.clone(),
            ],
            2_000,
            Duration::from_secs(5),
        );
        let summary: Vec<(String, i32)> = ordered
            .iter()
            .map(|(r, prio)| (r.name.clone(), *prio))
            .collect();
        // Expected order:
        // 1. `etc` (small uncompleted initial root -> priority 3)
        // 2. `home` (large resuming root with tracked_items=1 -> priority 4)
        // 3. `data1` (large untouched root -> priority 4)
        // 4. `archive` (explicit Low priority -> priority 5)
        assert_eq!(
            summary,
            vec![
                ("etc".to_string(), OP_PRIORITY_HEAVY_BACKGROUND),
                ("home".to_string(), OP_PRIORITY_HEAVY_BACKGROUND_NORMAL),
                ("data1".to_string(), OP_PRIORITY_HEAVY_BACKGROUND_NORMAL),
                ("archive".to_string(), OP_PRIORITY_HEAVY_BACKGROUND_LOW),
            ]
        );

        // Realistic Linux `/etc` (~3,600 entries) is below the default 10,000-entry cap, so
        // `order_due_low_freq_roots_for_enqueue` classifies the 2,050-entry root as fast too.
        const { assert!(QUICK_ROOT_PROBE_ENTRY_CAP >= 10_000) };
        let default_ranked = order_due_low_freq_roots_for_enqueue(&store, vec![r_disk.clone()]);
        assert_eq!(default_ranked[0].1, OP_PRIORITY_HEAVY_BACKGROUND);

        // Simulate stale pre-upgrade / interrupted queued ops where `data1` was preempted first,
        // `home` was queued at priority 3, and `etc` was queued last; `resequence_queued_operations_in_order`
        // must claim `etc` first, then `home` (more tracked items), then `data1`!
        let store_arc = Arc::new(store);
        let ops = OperationCoordinator::new(Arc::clone(&store_arc));
        let disk_op = ops
            .enqueue_low_freq_scan_with_priority(
                r_disk.id,
                "data1",
                OP_PRIORITY_HEAVY_BACKGROUND_NORMAL,
            )
            .unwrap();
        store_arc
            .mark_pending_operation_preempted(disk_op.id)
            .unwrap();
        ops.enqueue_low_freq_scan_with_priority(r_home.id, "home", OP_PRIORITY_HEAVY_BACKGROUND)
            .unwrap();
        ops.enqueue_low_freq_scan_with_priority(r_etc.id, "etc", OP_PRIORITY_HEAVY_BACKGROUND)
            .unwrap();
        let ordered_keys: Vec<(String, i32)> = ordered
            .into_iter()
            .map(|(root, prio)| (format!("low_freq_scan:root={}", root.id), prio))
            .collect();
        store_arc
            .resequence_queued_operations_in_order(&ordered_keys)
            .unwrap();

        let claimed_1 = store_arc
            .claim_next_pending_operation(OP_PRIORITY_BACKGROUND_MAX, Utc::now())
            .unwrap()
            .expect("expected etc");
        assert_eq!(claimed_1.sync_root_id, Some(r_etc.id));
        store_arc.complete_pending_operation(claimed_1.id).unwrap();

        let claimed_2 = store_arc
            .claim_next_pending_operation(OP_PRIORITY_BACKGROUND_MAX, Utc::now())
            .unwrap()
            .expect("expected home before data1");
        assert_eq!(claimed_2.sync_root_id, Some(r_home.id));
        store_arc.complete_pending_operation(claimed_2.id).unwrap();

        let claimed_3 = store_arc
            .claim_next_pending_operation(OP_PRIORITY_BACKGROUND_MAX, Utc::now())
            .unwrap()
            .expect("expected data1");
        assert_eq!(claimed_3.sync_root_id, Some(r_disk.id));
        store_arc.complete_pending_operation(claimed_3.id).unwrap();

        // Priority-aware cooperative yielding check:
        // - A High-priority scan (`OP_PRIORITY_HEAVY_BACKGROUND = 3`) must NOT yield for strictly
        //   lower-priority queued siblings (`Normal = 4` / `Low = 5`), avoiding self-yield churn.
        // - Equal-priority siblings (`Normal = 4` vs `Normal = 4`) MUST detect each other and
        //   rotate cleanly round-robin, and a High-priority arrival (`3`) MUST be seen by `4`.
        let op_high = ops
            .enqueue_low_freq_scan_with_priority(r_home.id, "home", OP_PRIORITY_HEAVY_BACKGROUND)
            .unwrap();
        let _op_norm = ops
            .enqueue_low_freq_scan_with_priority(
                r_disk.id,
                "data1",
                OP_PRIORITY_HEAVY_BACKGROUND_NORMAL,
            )
            .unwrap();
        let _op_low = ops
            .enqueue_low_freq_scan_with_priority(
                r_archive.id,
                "archive",
                OP_PRIORITY_HEAVY_BACKGROUND_LOW,
            )
            .unwrap();
        let now = Utc::now();
        let active_high = store_arc
            .claim_next_pending_operation(OP_PRIORITY_BACKGROUND_MAX, now)
            .unwrap()
            .unwrap();
        assert_eq!(active_high.id, op_high.id);
        assert!(
            !store_arc
                .has_other_runnable_pending_operation(active_high.id, active_high.priority, now)
                .unwrap(),
            "High-priority root must not self-yield when only lower-priority siblings are queued"
        );
        // Once another High-priority scan (`etc`) arrives, the running High-priority root yields.
        let op_etc_high = ops
            .enqueue_low_freq_scan_with_priority(r_etc.id, "etc", OP_PRIORITY_HEAVY_BACKGROUND)
            .unwrap();
        assert!(store_arc
            .has_other_runnable_pending_operation(active_high.id, active_high.priority, now)
            .unwrap());
        assert!(store_arc
            .rotate_pending_operation_to_tail(active_high.id)
            .unwrap());
        let next_after_yield = store_arc
            .claim_next_pending_operation(OP_PRIORITY_BACKGROUND_MAX, now)
            .unwrap()
            .unwrap();
        assert_eq!(next_after_yield.id, op_etc_high.id);
    }
}
