use super::super::events::root_needs_remote_events;
use super::super::*;

impl DaemonController {
    pub(in crate::daemon) async fn sync_now(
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
        let held_ids = self.held_folder_ids();
        if let Some(explicit_id) = root_id {
            self.ensure_folder_not_waiting(explicit_id)
                .map_err(|(code, message)| SyncOpError::User(code, message))?;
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
                r.enabled && !held_ids.contains(&r.id) && root_id.is_none_or(|id| r.id == id)
            })
            .collect();
        if targets.is_empty() {
            return Ok("No enabled sync roots to sync".to_string());
        }

        self.set_syncing_phase(true).await;
        let _ = self.store.retry_blocked_changes_now();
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
                            let disk_targets: Vec<SyncRoot> = remote_targets
                                .into_iter()
                                .filter(|r| r.sync_mode != SyncMode::OnlineOnly)
                                .collect();
                            total_actions += self
                                .sync_roots_one_by_one(
                                    &engine,
                                    &disk_targets,
                                    if has_cursor { |_| false } else { |_| true },
                                    "sync_failed",
                                    cancel,
                                    progress,
                                )
                                .await?;
                        }
                        self.report_failed_event_roots(&outcome.failed_roots).await;
                    }
                    Err(ReconcileError::Cancelled) => {
                        self.clear_syncing_phase_without_error().await;
                        return Err(SyncOpError::Cancelled);
                    }
                    Err(err) => return Err(self.failed_sync("sync_failed", &err).await),
                }
            }

            total_actions += self
                .sync_roots_one_by_one(
                    &engine,
                    &backup_targets,
                    |_| false,
                    "sync_failed",
                    cancel,
                    progress,
                )
                .await?;
        } else {
            total_actions += self
                .sync_roots_one_by_one(
                    &engine,
                    &targets,
                    |r| r.sync_mode.brings_box_changes(),
                    "sync_failed",
                    cancel,
                    progress,
                )
                .await?;
        }

        self.finish_sync_cycle().await;
        Ok(format!("Sync completed ({total_actions} action(s))"))
    }

    pub(in crate::daemon) async fn scan_local_now(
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
        let held_ids = self.held_folder_ids();
        if let Some(explicit_id) = root_id {
            self.ensure_folder_not_waiting(explicit_id)
                .map_err(|(code, message)| SyncOpError::User(code, message))?;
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
                r.enabled && !held_ids.contains(&r.id) && root_id.is_none_or(|id| r.id == id)
            })
            .collect();
        if targets.is_empty() {
            return Ok("No enabled sync roots to scan".to_string());
        }

        self.set_syncing_phase(true).await;
        let total_actions = self
            .sync_roots_one_by_one(&engine, &targets, |_| true, "scan_failed", cancel, progress)
            .await?;

        self.finish_sync_cycle().await;
        Ok(format!(
            "Local scan completed across {} root(s) ({total_actions} action(s))",
            targets.len()
        ))
    }

    /// Runs a whole pass over each folder in turn and returns the number of actions. A folder that
    /// fails does not keep the next ones from being synced; the first such error is returned at
    /// the end. `compare_with_box` names the folders to compare with Box even if nothing suggests
    /// that a change there was missed.
    async fn sync_roots_one_by_one(
        &self,
        engine: &SyncEngine,
        roots: &[SyncRoot],
        compare_with_box: fn(&SyncRoot) -> bool,
        error_code: &'static str,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<usize, SyncOpError> {
        let mut total_actions = 0usize;
        let mut first_error: Option<ReconcileError> = None;
        for root in roots {
            let result = if compare_with_box(root) {
                engine
                    .reconcile_and_sync_root_with_hooks(root, true, cancel, progress)
                    .await
            } else {
                self.whole_root_pass(engine, root, None, cancel, progress)
                    .await
            };
            match result {
                Ok(rep) => total_actions += self.process_sync_report(root.id, rep).await,
                Err(ReconcileError::Cancelled) => {
                    self.clear_syncing_phase_without_error().await;
                    return Err(SyncOpError::Cancelled);
                }
                Err(err) => {
                    tracing::warn!(root_id = root.id, error = %err, "folder could not be synced");
                    let stop = err.concerns_every_folder();
                    first_error.get_or_insert(err);
                    if stop {
                        break;
                    }
                }
            }
        }
        match first_error {
            Some(err) => Err(self.failed_sync(error_code, &err).await),
            None => Ok(total_actions),
        }
    }

    /// One pass over a whole folder. If it could not be compared with Box, what the pass did with
    /// the local changes is reported first and the error is returned.
    pub(super) async fn whole_root_pass(
        &self,
        engine: &SyncEngine,
        root: &SyncRoot,
        yield_probe: Option<&BackupYieldProbe>,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        let pass = engine
            .reconcile_whole_root_with_hooks(root, yield_probe, cancel, progress)
            .await?;
        match (pass.report, pass.comparison_error) {
            (report @ SyncRunReport::Completed { .. }, Some(err)) => {
                self.process_sync_report(root.id, report).await;
                Err(err)
            }
            (report, _) => Ok(report),
        }
    }

    async fn failed_sync(&self, code: &'static str, err: &ReconcileError) -> SyncOpError {
        let failure = WorkFailure::from(err);
        self.record_sync_error(&failure).await;
        SyncOpError::Failed(code, failure)
    }

    /// Shows the folders that a round of changes from Box could not update, and compares them in
    /// full next.
    pub(in crate::daemon) async fn report_failed_event_roots(
        &self,
        failed_roots: &[(i64, String)],
    ) {
        if let Some((_, message)) = failed_roots.first() {
            self.record_sync_error(&WorkFailure::from(message.clone()))
                .await;
            self.queue_owed_comparisons().await;
        }
    }

    /// Queues a whole pass over every watched folder whose changes on Box may have been missed,
    /// and over those whose own changes could not be queued earlier. Folders without a watch are
    /// found by [`Self::run_due_low_freq_scans`].
    pub(in crate::daemon) async fn queue_owed_comparisons(&self) {
        if self.ensure_sync_allowed().await.is_err() {
            return;
        }
        self.queue_unqueued_changes();
        let Ok(roots) = self.store.list_sync_roots() else {
            return;
        };
        let watched_ids = self.watched_root_ids();
        for root in roots.iter().filter(|r| {
            r.enabled
                && r.sync_mode.uses_inotify()
                && r.must_compare_with_box()
                && watched_ids.contains(&r.id)
        }) {
            if self.is_folder_held(root.id) {
                continue;
            }
            if let Err(err) = self.ops.enqueue_whole_folder_pass_once(root.id, &root.name) {
                tracing::warn!(root_id = root.id, error = %err, "failed to queue the comparison of a folder with Box");
            }
        }
    }

    /// Tries again to queue changes that could not be stored when they were reported.
    fn queue_unqueued_changes(&self) {
        let mut waiting = self
            .folders_with_unqueued_changes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        waiting.retain(|root_id| match self.store.get_sync_root(*root_id) {
            Ok(Some(root)) => self
                .ops
                .enqueue_local_watch_sync(root.id, Vec::new(), false, true, Some(&root.name))
                .is_err(),
            Ok(None) => false,
            Err(_) => true,
        });
    }

    /// Queues the change even while syncing is paused, waiting for a drive or signed out. The
    /// coordinator leaves it alone until then; dropping it would lose the change for good, since
    /// nothing reports it a second time.
    pub(in crate::daemon) async fn enqueue_watch_trigger(&self, trigger: WatchTrigger) {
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
            tracing::warn!(root_id = root.id, error = %err, "failed to enqueue LocalWatchSync; the whole folder will be compared later");
            self.folders_with_unqueued_changes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(root.id);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::daemon) async fn execute_local_watch_sync(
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
        if !root.enabled || root.sync_mode == SyncMode::OnlineOnly || self.is_folder_held(root_id) {
            // The change is found again by the comparison that follows when the folder is back.
            if root.sync_mode.brings_box_changes() {
                if let Err(err) = self.store.request_full_comparison(root_id) {
                    return CoordinatedOutcome::BackgroundTransientError(err.to_string().into());
                }
            }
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
                            return CoordinatedOutcome::BackgroundTransientError((&err).into());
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
                self.whole_root_pass(&engine, &root, None, Some(cancel), Some(progress))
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
                CoordinatedOutcome::BackgroundTransientError((&err).into())
            }
        }
    }
}
