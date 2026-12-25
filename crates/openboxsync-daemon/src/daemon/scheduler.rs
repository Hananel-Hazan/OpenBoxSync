use super::events::{root_needs_remote_events, RemoteEventsExecResult};
use super::ipc_handlers::{DeselectIpcOutcome, SubtreeRootOutcome};
use super::*;

enum CoordinatorDispatchOutcome {
    Coordinated(Box<CoordinatedOutcome>),
    BackgroundNoOp,
}

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

/// Number of consecutive backup time-slices (`3 × 45m = 2h15m`) a higher-priority backup tier may
/// run while a strictly lower-priority backup root is queued before granting `1` fairness slice
/// (`45m`) to the waiting lower-priority tier (`3:1` weighted fairness).
pub(crate) const BACKUP_FAIR_STREAK_LIMIT_SLICES: u32 = 3;

/// In-memory weighted-fairness state for multi-tier `LowFreqScan` scheduling (`High`/`Normal`/`Low`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct FairBackupSchedulerState {
    pub(crate) higher_tier_slices_since_lower_turn: u32,
    pub(crate) pending_lower_tier_min_priority: Option<i32>,
    pub(crate) active_op_is_fair_turn: bool,
}

impl FairBackupSchedulerState {
    /// Returns how many consecutive time-slices the current higher-priority op should run before
    /// yielding directly to a waiting strictly lower-priority backup root when no equal/higher
    /// peer is waiting.
    pub(crate) fn remaining_slices_before_lower_tier_yield(&self) -> u32 {
        BACKUP_FAIR_STREAK_LIMIT_SLICES
            .saturating_sub(self.higher_tier_slices_since_lower_turn)
            .max(1)
    }

    /// Claims the next runnable pending operation from `store`, honoring a pending one-shot
    /// lower-priority fairness turn while still letting urgent interactive/watch/event ops
    /// (`priority < OP_PRIORITY_HEAVY_BACKGROUND`) run immediately.
    pub(crate) fn claim_next(
        &mut self,
        store: &StateStore,
        max_priority: i32,
        now: chrono::DateTime<Utc>,
    ) -> Result<Option<PendingOperation>, openboxsync_core::db::DbError> {
        if max_priority >= OP_PRIORITY_HEAVY_BACKGROUND {
            if let Some(min_prio) = self.pending_lower_tier_min_priority {
                // Always prioritize interactive, local-watch, and remote-event ops first without
                // dropping the pending lower-tier fairness turn.
                if let Some(urgent) =
                    store.claim_next_pending_operation(OP_PRIORITY_HEAVY_BACKGROUND - 1, now)?
                {
                    self.active_op_is_fair_turn = false;
                    return Ok(Some(urgent));
                }
                self.pending_lower_tier_min_priority = None;
                if let Some(fair_op) = store.claim_next_pending_operation_in_priority_range(
                    min_prio,
                    max_priority,
                    now,
                )? {
                    self.active_op_is_fair_turn = true;
                    self.higher_tier_slices_since_lower_turn = 0;
                    return Ok(Some(fair_op));
                }
            }
        }
        self.active_op_is_fair_turn = false;
        store.claim_next_pending_operation(max_priority, now)
    }

    pub(crate) fn on_queue_idle(&mut self) {
        *self = Self::default();
    }

    pub(crate) fn on_op_completed(&mut self) {
        if self.active_op_is_fair_turn {
            self.active_op_is_fair_turn = false;
            self.higher_tier_slices_since_lower_turn = 0;
        }
    }

    pub(crate) fn on_yielded_for_lower_tier(&mut self, min_priority: i32) {
        self.active_op_is_fair_turn = false;
        self.higher_tier_slices_since_lower_turn = 0;
        self.pending_lower_tier_min_priority = Some(min_priority);
    }

    pub(crate) fn on_yielded_at_checkpoint(
        &mut self,
        op_kind: &str,
        op_priority: i32,
        has_waiting_lower_tier: bool,
    ) {
        if self.active_op_is_fair_turn {
            self.active_op_is_fair_turn = false;
            self.higher_tier_slices_since_lower_turn = 0;
            return;
        }
        if op_kind == "low_freq_scan" && op_priority < OP_PRIORITY_BACKGROUND_MAX {
            if has_waiting_lower_tier {
                self.higher_tier_slices_since_lower_turn =
                    self.higher_tier_slices_since_lower_turn.saturating_add(1);
                if self.higher_tier_slices_since_lower_turn >= BACKUP_FAIR_STREAK_LIMIT_SLICES {
                    self.higher_tier_slices_since_lower_turn = 0;
                    self.pending_lower_tier_min_priority = Some(op_priority + 1);
                }
            } else {
                self.higher_tier_slices_since_lower_turn = 0;
            }
        }
    }
}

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
    async fn whole_root_pass(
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
    pub(super) async fn report_failed_event_roots(&self, failed_roots: &[(i64, String)]) {
        if let Some((_, message)) = failed_roots.first() {
            self.record_sync_error(&WorkFailure::from(message.clone()))
                .await;
            self.queue_owed_comparisons().await;
        }
    }

    /// Queues a whole pass over every watched folder whose changes on Box may have been missed,
    /// and over those whose own changes could not be queued earlier. Folders without a watch are
    /// found by [`Self::run_due_low_freq_scans`].
    pub(super) async fn queue_owed_comparisons(&self) {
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
    pub(super) async fn enqueue_watch_trigger(&self, trigger: WatchTrigger) {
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
            .map(|(root, op_priority)| (crate::ops::low_freq_scan_key(root.id), op_priority))
            .collect();
        let _ = self
            .store
            .resequence_queued_operations_in_order(&ordered_keys);
    }

    pub(super) async fn run_due_low_freq_scans(&self) {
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
                if results.iter().any(|(_, sent)| sent.is_ok()) {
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
                    CoordinatedOutcome::BackgroundTransientError(err.into())
                } else {
                    self.finish_sync_cycle().await;
                    CoordinatedOutcome::BackgroundCompleted
                }
            }
            Err(err) => CoordinatedOutcome::BackgroundTransientError((&err).into()),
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

            // The same rule as everywhere else, so that work queued while syncing is not allowed
            // waits here instead of being claimed and handed back over and over.
            let not_allowed = match self.ensure_sync_allowed().await {
                Err(reason) => Some(reason),
                Ok(_) if self.state.lock().await.phase == DaemonPhase::AuthRequired => {
                    Some(("auth_required", "Box sign-in is required".to_string()))
                }
                Ok(_) => None,
            };
            let max_priority = if not_allowed.is_none() {
                OP_PRIORITY_BACKGROUND_MAX
            } else {
                OP_PRIORITY_INTERACTIVE
            };

            let claimed = {
                let mut fs = self
                    .fair_backup_scheduler
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                fs.claim_next(&self.store, max_priority, Utc::now())
            };
            let claimed = match claimed {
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
                if let Some((code, message)) = not_allowed {
                    self.ops
                        .refuse_waiting_requests(max_priority, code, &message);
                }
                {
                    let mut fs = self
                        .fair_backup_scheduler
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    fs.on_queue_idle();
                }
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
            let dispatch_outcome = self
                .execute_coordinated_operation(&op, &cancel, &progress)
                .await;
            drop(sync_guard);

            let outcome = match dispatch_outcome {
                CoordinatorDispatchOutcome::BackgroundNoOp => {
                    let _ = self.store.complete_pending_operation(op.id);
                    let _ = self.ops.finish_active(op.id);
                    self.end_waits_if_box_is_back(&op);
                    {
                        let mut fs = self
                            .fair_backup_scheduler
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        fs.on_op_completed();
                    }
                    // Fast O(1) atomic check (`0` SQLite queries when clean); still resolves a
                    // prior persistent global sync failure if one was open.
                    self.clear_persistent_sync_failure(op.sync_root_id).await;
                    continue;
                }
                CoordinatorDispatchOutcome::Coordinated(outcome) => {
                    ran_operation_since_idle = true;
                    *outcome
                }
            };

            match outcome {
                CoordinatedOutcome::InteractiveAck(message) => {
                    let _ = self.store.complete_pending_operation(op.id);
                    let _ = self.ops.finish_active(op.id);
                    if matches!(op.op_kind.as_str(), "sync_now" | "scan_local_now") {
                        let affected_ids: Vec<i64> = if let Some(rid) = op.sync_root_id {
                            vec![rid]
                        } else {
                            let held_ids = self.held_folder_ids();
                            self.store
                                .list_sync_roots()
                                .unwrap_or_default()
                                .into_iter()
                                .filter(|r| r.enabled && !held_ids.contains(&r.id))
                                .map(|r| r.id)
                                .collect()
                        };
                        {
                            let mut guard = self
                                .consecutive_root_failures
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            for rid in &affected_ids {
                                guard.remove(rid);
                            }
                        }
                        if op.sync_root_id.is_none() {
                            self.clear_persistent_sync_failure(None).await;
                        }
                        for rid in affected_ids {
                            self.clear_persistent_sync_failure(Some(rid)).await;
                        }
                        self.reconcile_alert_incidents().await;
                    }
                    if self.ops.has_live_waiter(&op.dedup_key) {
                        let status = self.build_status().await;
                        self.ops.resolve_waiter(
                            &op.dedup_key,
                            IpcResponse::Ok(IpcPayload::Ack { message, status }),
                        );
                    }
                }
                CoordinatedOutcome::InteractiveRootUpdated(root) => {
                    let _ = self.store.complete_pending_operation(op.id);
                    let _ = self.ops.finish_active(op.id);
                    if self.ops.has_live_waiter(&op.dedup_key) {
                        let status = self.build_status().await;
                        self.ops.resolve_waiter(
                            &op.dedup_key,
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
                    if self.ops.has_live_waiter(&op.dedup_key) {
                        self.ops.resolve_waiter(
                            &op.dedup_key,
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
                    if self.ops.has_live_waiter(&op.dedup_key) {
                        self.ops.resolve_waiter(
                            &op.dedup_key,
                            IpcResponse::Ok(IpcPayload::PathPinUpdated { entry, message }),
                        );
                    }
                }
                CoordinatedOutcome::InteractiveIgnoreRulesUpdated(dto) => {
                    let _ = self.store.complete_pending_operation(op.id);
                    let _ = self.ops.finish_active(op.id);
                    if self.ops.has_live_waiter(&op.dedup_key) {
                        self.ops.resolve_waiter(
                            &op.dedup_key,
                            IpcResponse::Ok(IpcPayload::IgnoreRulesUpdated(dto)),
                        );
                    }
                }
                CoordinatedOutcome::InteractiveError { code, message } => {
                    let _ = self.store.complete_pending_operation(op.id);
                    let _ = self.ops.finish_active(op.id);
                    if self.ops.has_live_waiter(&op.dedup_key) {
                        self.ops
                            .resolve_waiter(&op.dedup_key, IpcResponse::Error { code, message });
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
                    self.end_waits_if_box_is_back(&op);
                    if let Some(rid) = op.sync_root_id {
                        let mut guard = self
                            .consecutive_root_failures
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        guard.remove(&rid);
                        self.clear_pending_rejection_retry_hold(rid);
                    }
                    {
                        let mut fs = self
                            .fair_backup_scheduler
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        fs.on_op_completed();
                    }
                    self.clear_persistent_sync_failure(op.sync_root_id).await;
                    self.reconcile_alert_incidents().await;
                }
                CoordinatedOutcome::BackgroundYieldedAtCheckpoint => {
                    let demoted_prio = demoted_yield_priority_for_op(&self.store, &op);
                    if let Some(new_prio) = demoted_prio {
                        tracing::info!(
                            op_id = op.id,
                            root_id = ?op.sync_root_id,
                            from_priority = op.priority,
                            to_priority = new_prio,
                            "demoting yielded backup root back to configured bulk priority tier"
                        );
                    }
                    let _ = self
                        .store
                        .rotate_pending_operation_to_tail_with_priority(op.id, demoted_prio);
                    let _ = self.ops.finish_active(op.id);
                    if let Some(rid) = op.sync_root_id {
                        {
                            let mut guard = self
                                .consecutive_root_failures
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            guard.remove(&rid);
                        }
                        self.clear_persistent_sync_failure(Some(rid)).await;
                    }
                    // Always account fairness streaks against `op.priority` (the tier at which
                    // this slice actually executed), never the post-yield demoted priority.
                    let has_waiting_lower = op.op_kind == "low_freq_scan"
                        && op.priority < OP_PRIORITY_BACKGROUND_MAX
                        && self
                            .store
                            .has_other_runnable_pending_operation_in_range(
                                op.id,
                                op.priority + 1,
                                OP_PRIORITY_BACKGROUND_MAX,
                                Utc::now(),
                            )
                            .unwrap_or(false);
                    {
                        let mut fs = self
                            .fair_backup_scheduler
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        fs.on_yielded_at_checkpoint(&op.op_kind, op.priority, has_waiting_lower);
                    }
                    self.reconcile_alert_incidents().await;
                }
                CoordinatedOutcome::BackgroundYieldedForLowerTier { min_priority } => {
                    let demoted_prio = demoted_yield_priority_for_op(&self.store, &op);
                    let _ = self
                        .store
                        .rotate_pending_operation_to_tail_with_priority(op.id, demoted_prio);
                    let _ = self.ops.finish_active(op.id);
                    if let Some(rid) = op.sync_root_id {
                        {
                            let mut guard = self
                                .consecutive_root_failures
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            guard.remove(&rid);
                        }
                        self.clear_persistent_sync_failure(Some(rid)).await;
                    }
                    {
                        let mut fs = self
                            .fair_backup_scheduler
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        fs.on_yielded_for_lower_tier(min_priority);
                    }
                    self.reconcile_alert_incidents().await;
                }
                CoordinatedOutcome::PreemptedOrCancelled => {
                    let reason = self.ops.finish_active(op.id);
                    if *shutdown_rx.borrow() || reason == Some(PreemptReason::Shutdown) {
                        let _ = self.store.mark_pending_operation_preempted(op.id);
                        break;
                    } else if reason == Some(PreemptReason::Paused) {
                        if self.ops.has_live_waiter(&op.dedup_key) {
                            let _ = self.store.complete_pending_operation(op.id);
                            self.ops.resolve_waiter(
                                &op.dedup_key,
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
                CoordinatedOutcome::BackgroundTransientError(failure) => {
                    let _ = self.ops.finish_active(op.id);
                    self.note_failure(&failure);
                    let err_msg = failure.message.clone();
                    if let Some(rid) = op.sync_root_id {
                        // Per-root failure: record `last_error` without flipping global
                        // `DaemonPhase::Error` (preventing sibling roots from flapping global
                        // `daemon_error` open/resolved on every scheduled turn).
                        {
                            let mut st = self.state.lock().await;
                            st.last_error = Some(failure.for_display());
                            if !st.paused
                                && st.recovery_issues.is_empty()
                                && st.phase == DaemonPhase::Syncing
                            {
                                st.phase = DaemonPhase::Idle;
                            }
                        }
                        let sanitized_err =
                            openboxsync_core::alerts::sanitize_single_line_display(&err_msg);
                        let consecutive = {
                            let mut guard = self
                                .consecutive_root_failures
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            let entry = guard.entry(rid).or_insert((0, None));
                            entry.0 = entry.0.saturating_add(1);
                            entry.1 = Some(sanitized_err);
                            entry.0
                        };
                        let effective_attempts = i64::from(consecutive).max(op.attempts);
                        if consecutive >= 3 || op.attempts >= 3 {
                            self.record_persistent_sync_failure(
                                Some(rid),
                                &op.label,
                                effective_attempts,
                                &err_msg,
                            )
                            .await;
                        }
                        self.refresh_tray().await;
                    } else {
                        self.record_sync_error(&failure).await;
                        if op.attempts >= 3 {
                            self.record_persistent_sync_failure(
                                None,
                                &op.label,
                                op.attempts,
                                &err_msg,
                            )
                            .await;
                        }
                    }
                    let nb = OperationCoordinator::compute_retry_not_before(
                        op.attempts,
                        op.sync_root_id.is_some(),
                    );
                    let _ = self
                        .store
                        .requeue_pending_operation_with_backoff(op.id, &err_msg, nb);
                    if op.attempts == QUICK_BACKGROUND_OP_TRIES {
                        let _ = self.store.log_activity(&NewActivityEntry {
                            level: ActivityLevel::Error,
                            category: "operation_failed".to_string(),
                            sync_root_id: op.sync_root_id,
                            box_id: None,
                            rel_path: None,
                            message: format!(
                                "Operation '{}' failed {} times in a row and is tried again less often: {err_msg}",
                                op.label, op.attempts
                            ),
                            details_json: None,
                        });
                        if let Some(rid) = op.sync_root_id {
                            self.clear_pending_rejection_retry_hold(rid);
                        }
                        self.reconcile_alert_incidents().await;
                    }
                }
                CoordinatedOutcome::BackgroundTransientErrorWithProgress(failure) => {
                    let _ = self.ops.finish_active(op.id);
                    self.note_failure(&failure);
                    let err_msg = failure.message.clone();
                    if let Some(rid) = op.sync_root_id {
                        let sanitized_err =
                            openboxsync_core::alerts::sanitize_single_line_display(&err_msg);
                        // Keep counting when the EXACT same error recurs across partial-progress
                        // passes (e.g. 1 churn file uploaded before hitting a deterministic crash)
                        // so persistent failures still escalate after 3+ consecutive occurrences.
                        let repeated_same_err_count = {
                            let mut guard = self
                                .consecutive_root_failures
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            let entry = guard.entry(rid).or_insert((0, None));
                            if entry.1.as_deref() == Some(sanitized_err.as_str()) {
                                entry.0 = entry.0.saturating_add(1);
                            } else {
                                entry.0 = 1;
                                entry.1 = Some(sanitized_err);
                            }
                            entry.0
                        };
                        {
                            let mut st = self.state.lock().await;
                            st.last_error = Some(failure.for_display());
                            if !st.paused
                                && st.recovery_issues.is_empty()
                                && st.phase == DaemonPhase::Syncing
                            {
                                st.phase = DaemonPhase::Idle;
                            }
                        }
                        if repeated_same_err_count >= 3 {
                            self.record_persistent_sync_failure(
                                Some(rid),
                                &op.label,
                                i64::from(repeated_same_err_count),
                                &err_msg,
                            )
                            .await;
                        }
                        self.refresh_tray().await;
                    } else {
                        self.record_sync_error(&failure).await;
                    }
                    // Reset consecutive failure count because the scan made real forward progress
                    // before hitting a transient interruption.
                    let nb = OperationCoordinator::compute_retry_not_before(1, true);
                    let _ = self
                        .store
                        .requeue_pending_operation_with_backoff_options(op.id, &err_msg, nb, true);
                }
            }
        }

        self.ops.drop_all_waiters_on_shutdown();
    }

    fn note_failure(&self, failure: &WorkFailure) {
        if failure.box_unreachable {
            self.box_was_unreachable.store(true, Ordering::Release);
        }
    }

    /// `op` succeeded. If it needed Box for that and Box was unreachable before, whatever still
    /// waits for its next try may run now.
    fn end_waits_if_box_is_back(&self, op: &PendingOperation) {
        let asked_box = op.op_kind == "remote_events_sync" || op.attempts > 1;
        if asked_box && self.box_was_unreachable.swap(false, Ordering::AcqRel) {
            match self.store.end_waits_of_pending_operations() {
                Ok(0) => {}
                Ok(count) => {
                    tracing::info!(count, "Box is reachable again; trying the waiting work now")
                }
                Err(err) => {
                    tracing::warn!(error = %err, "failed to end the waits of queued work")
                }
            }
        }
    }

    async fn execute_coordinated_operation(
        &self,
        op: &PendingOperation,
        cancel: &CancelSignal,
        progress: &SyncProgressCallback,
    ) -> CoordinatorDispatchOutcome {
        let payload = match DurableOpPayload::from_json(&op.payload_json) {
            Ok(p) => p,
            Err(err) => {
                return CoordinatorDispatchOutcome::Coordinated(Box::new(
                    CoordinatedOutcome::InteractiveError {
                        code: "invalid_operation".to_string(),
                        message: format!("Corrupt durable operation payload: {err}"),
                    },
                ));
            }
        };

        if let DurableOpPayload::RemoteEventsSync = payload {
            let outcome = match self.execute_remote_events_sync(cancel, progress).await {
                RemoteEventsExecResult::BackgroundNoOp => {
                    CoordinatorDispatchOutcome::BackgroundNoOp
                }
                RemoteEventsExecResult::BackgroundCompleted => {
                    CoordinatorDispatchOutcome::Coordinated(Box::new(
                        CoordinatedOutcome::BackgroundCompleted,
                    ))
                }
                RemoteEventsExecResult::PreemptedOrCancelled => {
                    CoordinatorDispatchOutcome::Coordinated(Box::new(
                        CoordinatedOutcome::PreemptedOrCancelled,
                    ))
                }
                RemoteEventsExecResult::BackgroundTransientError(msg) => {
                    CoordinatorDispatchOutcome::Coordinated(Box::new(
                        CoordinatedOutcome::BackgroundTransientError(msg),
                    ))
                }
            };
            self.events_wake.notify_one();
            return outcome;
        }

        let changes_a_folder = matches!(
            payload,
            DurableOpPayload::UpsertSyncRoot { .. }
                | DurableOpPayload::MoveSyncRoot { .. }
                | DurableOpPayload::DeselectSyncRoot { .. }
        );
        let outcome = match payload {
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
            DurableOpPayload::RemoteEventsSync => unreachable!("handled above"),
            DurableOpPayload::FlushOnlineDirty => {
                self.execute_flush_online_dirty(cancel, progress).await
            }
            DurableOpPayload::LowFreqScan { root_id } => {
                self.execute_low_freq_scan(op.id, op.priority, root_id, cancel, progress)
                    .await
            }
            DurableOpPayload::SyncNow { root_id: Some(id) }
                if self.waiting_folder_ids().contains(&id)
                    && !self.ops.has_live_waiter(&op.dedup_key) =>
            {
                // Asked for before a restart. It is synced anyway when it is back.
                return CoordinatorDispatchOutcome::BackgroundNoOp;
            }
            DurableOpPayload::SyncNow { root_id } => {
                match self.sync_now(root_id, Some(cancel), Some(progress)).await {
                    Ok(msg) => CoordinatedOutcome::InteractiveAck(msg),
                    Err(SyncOpError::Cancelled) => CoordinatedOutcome::PreemptedOrCancelled,
                    Err(err) if self.ops.has_live_waiter(&op.dedup_key) => err.for_the_caller(),
                    Err(SyncOpError::User(_, message)) => {
                        CoordinatedOutcome::BackgroundTransientError(message.into())
                    }
                    Err(SyncOpError::Failed(_, failure)) => {
                        CoordinatedOutcome::BackgroundTransientError(failure)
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
                    Err(err) => err.for_the_caller(),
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
                match self.update_ignore_rules(mutation, None).await {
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
                    Err(err) => CoordinatedOutcome::BackgroundTransientError(err.into()),
                }
            }
        };
        if changes_a_folder {
            self.recheck_waiting_folders().await;
        }
        CoordinatorDispatchOutcome::Coordinated(Box::new(outcome))
    }

    pub(super) async fn clear_syncing_phase_without_error(&self) {
        let changed = {
            let mut st = self.state.lock().await;
            if !st.paused && st.recovery_issues.is_empty() && st.phase == DaemonPhase::Syncing {
                st.phase = DaemonPhase::Idle;
                true
            } else {
                false
            }
        };
        if changed {
            self.refresh_tray().await;
        }
    }

    pub(super) async fn set_syncing_phase(&self, syncing: bool) {
        {
            let mut st = self.state.lock().await;
            if syncing
                && !st.paused
                && st.recovery_issues.is_empty()
                && st.phase != DaemonPhase::AuthRequired
            {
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
pub(super) fn quick_estimate_root_entries(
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
fn should_yield_low_freq_scan_at_checkpoint(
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
                remote_name: None,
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
        // the 2,050-entry root counts as fast too. The real time cap would make this depend on how
        // busy the test machine is.
        const { assert!(QUICK_ROOT_PROBE_ENTRY_CAP >= 10_000) };
        let default_ranked = order_due_low_freq_roots_for_enqueue_with_caps(
            &store,
            vec![r_disk.clone()],
            QUICK_ROOT_PROBE_ENTRY_CAP,
            Duration::from_secs(5),
        );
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

    #[test]
    fn test_weighted_fair_backup_scheduler_prevents_low_starvation_and_preserves_urgent_ops() {
        let tmp = TempDir::new().unwrap();
        let store_arc = Arc::new(StateStore::open_in_memory().unwrap());
        let insert_root = |name: &str, box_id: &str| {
            let dir = tmp.path().join(name);
            std::fs::create_dir_all(&dir).unwrap();
            store_arc
                .insert_sync_root(&NewSyncRoot {
                    box_folder_id: box_id.to_string(),
                    name: name.to_string(),
                    sync_mode: SyncMode::BackupUploadOnly,
                    local_path: dir.to_string_lossy().into_owned(),
                    local_override_path: None,
                    root_marker_uuid: format!("u-{name}"),
                    expected_mount_point: None,
                    expected_device_id: None,
                    enabled: true,
                })
                .unwrap()
        };
        let r_norm_a = insert_root("data0", "b-ex0");
        let r_norm_b = insert_root("data2", "b-ex2");
        let r_low = insert_root("data1", "b-ex1");

        let ops = OperationCoordinator::new(Arc::clone(&store_arc));
        let now = Utc::now();

        let op_norm_a = ops
            .enqueue_low_freq_scan_with_priority(
                r_norm_a.id,
                "data0",
                OP_PRIORITY_HEAVY_BACKGROUND_NORMAL,
            )
            .unwrap();
        let op_norm_b = ops
            .enqueue_low_freq_scan_with_priority(
                r_norm_b.id,
                "data2",
                OP_PRIORITY_HEAVY_BACKGROUND_NORMAL,
            )
            .unwrap();
        let op_low = ops
            .enqueue_low_freq_scan_with_priority(
                r_low.id,
                "data1",
                OP_PRIORITY_HEAVY_BACKGROUND_LOW,
            )
            .unwrap();

        let mut fair = FairBackupSchedulerState::default();
        assert_eq!(
            fair.remaining_slices_before_lower_tier_yield(),
            BACKUP_FAIR_STREAK_LIMIT_SLICES
        );

        // 1. Two Normal roots take 3 alternating slices while Low is waiting:
        //    Normal-A (slice 1), Normal-B (slice 2), Normal-A (slice 3) -> grants fair turn to Low!
        let expected_norm_ids = [op_norm_a.id, op_norm_b.id, op_norm_a.id];
        for (idx, expected_id) in expected_norm_ids.into_iter().enumerate() {
            let claimed = fair
                .claim_next(&store_arc, OP_PRIORITY_BACKGROUND_MAX, now)
                .unwrap()
                .expect("expected normal op");
            assert_eq!(
                claimed.sync_root_id,
                Some(if expected_id == op_norm_a.id {
                    r_norm_a.id
                } else {
                    r_norm_b.id
                })
            );
            assert!(!fair.active_op_is_fair_turn);
            assert!(store_arc
                .rotate_pending_operation_to_tail(claimed.id)
                .unwrap());
            let has_lower = store_arc
                .has_other_runnable_pending_operation_in_range(
                    claimed.id,
                    claimed.priority + 1,
                    OP_PRIORITY_BACKGROUND_MAX,
                    now,
                )
                .unwrap();
            assert!(has_lower);
            fair.on_yielded_at_checkpoint(&claimed.op_kind, claimed.priority, has_lower);
            if idx + 1 < BACKUP_FAIR_STREAK_LIMIT_SLICES as usize {
                assert!(fair.pending_lower_tier_min_priority.is_none());
            } else {
                assert_eq!(
                    fair.pending_lower_tier_min_priority,
                    Some(OP_PRIORITY_HEAVY_BACKGROUND_LOW)
                );
            }
        }

        // 2. If an urgent non-heavy op (`RemoteEventsSync`, priority 2) arrives right before the
        //    fair turn, it runs FIRST without dropping the pending fair turn for `Low`!
        let urgent = ops.enqueue_remote_events_sync().unwrap();
        let claimed_urgent = fair
            .claim_next(&store_arc, OP_PRIORITY_BACKGROUND_MAX, now)
            .unwrap()
            .expect("expected urgent remote_events_sync");
        assert_eq!(claimed_urgent.id, urgent.id);
        assert!(!fair.active_op_is_fair_turn);
        assert_eq!(
            fair.pending_lower_tier_min_priority,
            Some(OP_PRIORITY_HEAVY_BACKGROUND_LOW)
        );
        store_arc
            .complete_pending_operation(claimed_urgent.id)
            .unwrap();
        fair.on_op_completed();

        // 3. Next claim grants the bounded 1-slice fairness turn to `Low` (`data1`)!
        let claimed_low = fair
            .claim_next(&store_arc, OP_PRIORITY_BACKGROUND_MAX, now)
            .unwrap()
            .expect("expected Low-priority data1 fair turn");
        assert_eq!(claimed_low.id, op_low.id);
        assert!(fair.active_op_is_fair_turn);
        assert!(fair.pending_lower_tier_min_priority.is_none());
        // After 1 slice, `Low` sees higher-priority `Normal` ops waiting (`priority <= 5`) and
        // yields back cleanly, resetting the streak so `Normal` resumes for another 3 slices.
        assert!(store_arc
            .has_other_runnable_pending_operation(claimed_low.id, claimed_low.priority, now)
            .unwrap());
        assert!(store_arc
            .rotate_pending_operation_to_tail(claimed_low.id)
            .unwrap());
        fair.on_yielded_at_checkpoint(&claimed_low.op_kind, claimed_low.priority, false);
        assert!(!fair.active_op_is_fair_turn);
        assert_eq!(fair.higher_tier_slices_since_lower_turn, 0);

        let resumed_norm = fair
            .claim_next(&store_arc, OP_PRIORITY_BACKGROUND_MAX, now)
            .unwrap()
            .expect("expected Normal root to resume after Low fair slice");
        assert_eq!(resumed_norm.priority, OP_PRIORITY_HEAVY_BACKGROUND_NORMAL);
        store_arc
            .complete_pending_operation(resumed_norm.id)
            .unwrap();

        // 4. Direct solo-tier yield (`on_yielded_for_lower_tier`) also hands next claim to `Low`.
        fair.on_yielded_for_lower_tier(OP_PRIORITY_HEAVY_BACKGROUND_LOW);
        let direct_low = fair
            .claim_next(&store_arc, OP_PRIORITY_BACKGROUND_MAX, now)
            .unwrap()
            .expect("expected direct lower-tier claim");
        assert_eq!(direct_low.sync_root_id, Some(r_low.id));
        assert!(fair.active_op_is_fair_turn);
    }

    #[test]
    fn test_quick_estimate_root_entries_skips_nested_roots_and_fuse_mounts() {
        let tmp = TempDir::new().unwrap();
        let root_dir = tmp.path().join("ParentRoot");
        let regular_sub = root_dir.join("docs");
        let nested_online = root_dir.join("OnlineCarveOut");
        let fuse_sub = root_dir.join("MountedFuse");
        std::fs::create_dir_all(&regular_sub).unwrap();
        std::fs::create_dir_all(&nested_online).unwrap();
        std::fs::create_dir_all(&fuse_sub).unwrap();

        for i in 0..3usize {
            std::fs::write(regular_sub.join(format!("doc_{i}.txt")), b"ok").unwrap();
        }
        // Populate nested root and virtual FUSE mount with many entries that MUST NOT be crawled.
        for i in 0..200usize {
            std::fs::write(nested_online.join(format!("cloud_{i}.bin")), b"c").unwrap();
            std::fs::write(fuse_sub.join(format!("fuse_{i}.bin")), b"f").unwrap();
        }

        let synthetic_mounts = MountTable::from_entries([(
            normalize_lexical_path(&fuse_sub),
            Some("fuse.openboxsync"),
        )]);
        let (hit_cap, count) = quick_estimate_root_entries(
            &root_dir,
            50,
            Duration::from_secs(5),
            Some(&synthetic_mounts),
            std::slice::from_ref(&nested_online),
        );
        assert!(
            !hit_cap,
            "nested sync roots and virtual FUSE mounts must be skipped before counting"
        );
        // Only `docs` directory + 3 files inside `docs` = 4 entries.
        assert_eq!(count, 4);

        // Also verify `order_due_low_freq_roots_for_enqueue_with_caps` automatically skips nested
        // sync roots recorded in SQLite so a small parent root isn't misclassified as large.
        let store = StateStore::open_in_memory().unwrap();
        let parent_root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "b-parent".to_string(),
                name: "ParentRoot".to_string(),
                sync_mode: SyncMode::LowFreqClone,
                local_path: root_dir.to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "u-parent".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        let _child_root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "b-child".to_string(),
                name: "OnlineCarveOut".to_string(),
                sync_mode: SyncMode::OnlineOnly,
                local_path: nested_online.to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "u-child".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        // Remove the synthetic non-root `fuse_sub` files for the store-driven check.
        std::fs::remove_dir_all(&fuse_sub).unwrap();
        let ranked = order_due_low_freq_roots_for_enqueue_with_caps(
            &store,
            vec![parent_root],
            50,
            Duration::from_secs(5),
        );
        assert_eq!(ranked.len(), 1);
        assert_eq!(
            ranked[0].1, OP_PRIORITY_HEAVY_BACKGROUND,
            "small parent root with large nested OnlineOnly child must stay prioritized as small"
        );
    }

    #[test]
    fn test_low_freq_scan_yields_early_at_checkpoint_for_incremental_op_only() {
        let store = StateStore::open_in_memory().unwrap();
        let now = Utc::now();
        let make_root = |name: &str| {
            store
                .insert_sync_root(&NewSyncRoot {
                    box_folder_id: format!("box-{name}"),
                    name: name.to_string(),
                    sync_mode: SyncMode::BackupUploadOnly,
                    local_path: format!("/tmp/{name}"),
                    local_override_path: None,
                    root_marker_uuid: format!("uuid-{name}"),
                    expected_mount_point: None,
                    expected_device_id: None,
                    enabled: true,
                })
                .unwrap()
        };
        let r_big = make_root("big_drive");
        let r_sibling = make_root("sibling_drive");
        let r_home = make_root("home");

        let store_arc = Arc::new(store);
        let ops = OperationCoordinator::new(Arc::clone(&store_arc));
        let op_big = ops
            .enqueue_low_freq_scan_with_priority(
                r_big.id,
                &r_big.name,
                OP_PRIORITY_HEAVY_BACKGROUND_NORMAL,
            )
            .unwrap();
        let _op_sib = ops
            .enqueue_low_freq_scan_with_priority(
                r_sibling.id,
                &r_sibling.name,
                OP_PRIORITY_HEAVY_BACKGROUND_NORMAL,
            )
            .unwrap();
        let yielded_lower = AtomicBool::new(false);
        let slice = Duration::from_secs(45 * 60);

        // Before 45m slice elapses, another equal-tier `LowFreqScan` MUST NOT trigger an early yield.
        assert!(!should_yield_low_freq_scan_at_checkpoint(
            &store_arc,
            op_big.id,
            op_big.priority,
            false,
            Duration::from_secs(60),
            slice,
            false,
            3,
            &yielded_lower,
            now,
        ));

        // Enqueuing a priority-2 deferred targeted retry / incremental `LocalWatchSync` MUST cause
        // the next clean checkpoint boundary to yield immediately even at elapsed=60s!
        let _op_retry = ops
            .enqueue_local_watch_sync_deferred(
                r_home.id,
                vec!["docs/fixed.go".to_string()],
                false,
                Some(&r_home.name),
            )
            .unwrap();
        assert!(should_yield_low_freq_scan_at_checkpoint(
            &store_arc,
            op_big.id,
            op_big.priority,
            false,
            Duration::from_secs(60),
            slice,
            false,
            3,
            &yielded_lower,
            now,
        ));
        assert!(!yielded_lower.load(Ordering::Acquire));
    }

    #[test]
    fn test_caught_up_normal_roots_auto_prioritize_and_self_demote_on_checkpoint_yield() {
        let tmp = TempDir::new().unwrap();
        let store = StateStore::open_in_memory().unwrap();

        let mk_root = |name: &str, file_count: usize| -> SyncRoot {
            let dir = tmp.path().join(name);
            std::fs::create_dir_all(&dir).unwrap();
            for i in 0..file_count {
                std::fs::write(dir.join(format!("f_{i}.dat")), b"x").unwrap();
            }
            store
                .insert_sync_root(&NewSyncRoot {
                    box_folder_id: format!("box-{name}"),
                    name: name.to_string(),
                    sync_mode: SyncMode::BackupUploadOnly,
                    local_path: dir.to_string_lossy().into_owned(),
                    local_override_path: None,
                    root_marker_uuid: format!("uuid-{name}"),
                    expected_mount_point: None,
                    expected_device_id: None,
                    enabled: true,
                })
                .unwrap()
        };

        let r_high = mk_root("pinned_high", 20);
        let r_etc_caught_up = mk_root("etc", 20);
        let r_home_caught_up = mk_root("home", 20);
        let r_home_with_ckpt = mk_root("home_huge_delta", 20);
        let r_big_initial = mk_root("data1", 20);
        let r_low_caught_up = mk_root("archive_low", 20);

        store
            .set_root_scan_priority(r_high.id, RootScanPriority::High)
            .unwrap();
        store
            .set_root_scan_priority(r_low_caught_up.id, RootScanPriority::Low)
            .unwrap();

        let past = Utc::now() - chrono::Duration::days(1);
        for rid in [
            r_high.id,
            r_etc_caught_up.id,
            r_home_caught_up.id,
            r_home_with_ckpt.id,
            r_low_caught_up.id,
        ] {
            store.update_sync_root_last_full_scan(rid, past).unwrap();
        }
        // Seed tracked_items so `etc` (1 tracked) < `home` (3 tracked).
        let now = format_utc(Utc::now());
        let seed_tracked = |root_id: i64, n: usize| {
            for i in 0..n {
                store
                    .upsert_tracked_item(&TrackedItem {
                        box_id: format!("f-{root_id}-{i}"),
                        sync_root_id: root_id,
                        parent_box_id: Some("0".to_string()),
                        item_type: ItemType::File,
                        rel_path: format!("f_{i}.dat"),
                        name: format!("f_{i}.dat"),
                        size: 1,
                        sha1: None,
                        etag: Some("1".to_string()),
                        remote_modified_at: Some(now.clone()),
                        local_mtime_ns: None,
                        local_dev: None,
                        local_ino: None,
                        sync_state: SyncState::Synced,
                        last_synced_at: Some(now.clone()),
                        updated_at: now.clone(),
                        remote_name: None,
                    })
                    .unwrap();
            }
        };
        seed_tracked(r_etc_caught_up.id, 1);
        seed_tracked(r_home_caught_up.id, 3);
        seed_tracked(r_home_with_ckpt.id, 2);
        // Active backup checkpoint on `home_huge_delta` keeps it in the normal bulk tier (4).
        store
            .set_meta(
                &openboxsync_core::reconciler::backup_checkpoint_meta_key(r_home_with_ckpt.id),
                r#"{"completed_units":["a"]}"#,
            )
            .unwrap();

        let refreshed: Vec<SyncRoot> = [
            r_low_caught_up.id,
            r_big_initial.id,
            r_home_with_ckpt.id,
            r_home_caught_up.id,
            r_etc_caught_up.id,
            r_high.id,
        ]
        .into_iter()
        .map(|id| store.get_sync_root(id).unwrap().unwrap())
        .collect();

        // Use entry_cap=5 so `data1` (20 files) is treated as a large unfinished initial drive.
        let ordered = order_due_low_freq_roots_for_enqueue_with_caps(
            &store,
            refreshed,
            5,
            Duration::from_secs(5),
        );
        let summary: Vec<(String, i32)> = ordered
            .iter()
            .map(|(r, prio)| (r.name.clone(), *prio))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("pinned_high".to_string(), OP_PRIORITY_HEAVY_BACKGROUND),
                ("etc".to_string(), OP_PRIORITY_HEAVY_BACKGROUND),
                ("home".to_string(), OP_PRIORITY_HEAVY_BACKGROUND),
                (
                    "home_huge_delta".to_string(),
                    OP_PRIORITY_HEAVY_BACKGROUND_NORMAL
                ),
                ("data1".to_string(), OP_PRIORITY_HEAVY_BACKGROUND_NORMAL),
                ("archive_low".to_string(), OP_PRIORITY_HEAVY_BACKGROUND_LOW),
            ]
        );

        // Self-demotion check: if a promoted `Normal` root (`home`) hits a checkpoint yield and
        // now has an active backup checkpoint, `demoted_yield_priority_for_op` demotes it to
        // `OP_PRIORITY_HEAVY_BACKGROUND_NORMAL` (4) and `rotate_pending_operation_to_tail_with_priority`
        // persists the demotion atomically, while explicit `High` stays at `3`.
        let store_arc = Arc::new(store);
        let ops = OperationCoordinator::new(Arc::clone(&store_arc));
        let op_home = ops
            .enqueue_low_freq_scan_with_priority(
                r_home_caught_up.id,
                "home",
                OP_PRIORITY_HEAVY_BACKGROUND,
            )
            .unwrap();
        let op_high = ops
            .enqueue_low_freq_scan_with_priority(
                r_high.id,
                "pinned_high",
                OP_PRIORITY_HEAVY_BACKGROUND,
            )
            .unwrap();

        // Without checkpoint, neither demotes.
        assert_eq!(demoted_yield_priority_for_op(&store_arc, &op_home), None);
        assert_eq!(demoted_yield_priority_for_op(&store_arc, &op_high), None);

        // Save checkpoints on both -> only the Normal root self-demotes!
        store_arc
            .set_meta(
                &openboxsync_core::reconciler::backup_checkpoint_meta_key(r_home_caught_up.id),
                r#"{"completed_units":["u1"]}"#,
            )
            .unwrap();
        store_arc
            .set_meta(
                &openboxsync_core::reconciler::backup_checkpoint_meta_key(r_high.id),
                r#"{"completed_units":["u1"]}"#,
            )
            .unwrap();
        assert_eq!(
            demoted_yield_priority_for_op(&store_arc, &op_home),
            Some(OP_PRIORITY_HEAVY_BACKGROUND_NORMAL)
        );
        assert_eq!(demoted_yield_priority_for_op(&store_arc, &op_high), None);

        // Atomically rotate `op_home` with demoted priority and verify claimed priority is 4.
        let claimed_home = store_arc
            .claim_next_pending_operation(OP_PRIORITY_BACKGROUND_MAX, Utc::now())
            .unwrap()
            .unwrap();
        assert_eq!(claimed_home.sync_root_id, Some(r_home_caught_up.id));
        assert!(store_arc
            .rotate_pending_operation_to_tail_with_priority(
                claimed_home.id,
                Some(OP_PRIORITY_HEAVY_BACKGROUND_NORMAL),
            )
            .unwrap());

        // `pinned_high` (priority 3) must now be claimed ahead of demoted `home` (priority 4).
        let next_1 = store_arc
            .claim_next_pending_operation(OP_PRIORITY_BACKGROUND_MAX, Utc::now())
            .unwrap()
            .unwrap();
        assert_eq!(next_1.sync_root_id, Some(r_high.id));
        assert_eq!(next_1.priority, OP_PRIORITY_HEAVY_BACKGROUND);
        let next_2 = store_arc
            .claim_next_pending_operation(OP_PRIORITY_BACKGROUND_MAX, Utc::now())
            .unwrap()
            .unwrap();
        assert_eq!(next_2.sync_root_id, Some(r_home_caught_up.id));
        assert_eq!(next_2.priority, OP_PRIORITY_HEAVY_BACKGROUND_NORMAL);

        // Uncompleted small-entry-count drive with an active checkpoint must NOT ping-pong back to
        // priority 3; caught-up `LowFreqClone` stays at priority 4; and an auto-promoted Normal
        // root yields at 1 time-slice (45m) when a priority-4 drive is waiting.
        let small_videos_dir = tmp.path().join("small_videos");
        std::fs::create_dir_all(&small_videos_dir).unwrap();
        std::fs::write(small_videos_dir.join("big.mkv"), b"v").unwrap();
        let r_small_ckpt = store_arc
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "box-small-ckpt".to_string(),
                name: "small_videos".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: small_videos_dir.to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "uuid-small-ckpt".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        store_arc
            .set_meta(
                &openboxsync_core::reconciler::backup_checkpoint_meta_key(r_small_ckpt.id),
                r#"{"completed_units":[]}"#,
            )
            .unwrap();
        let lfc_dir = tmp.path().join("lfc_caught_up");
        std::fs::create_dir_all(&lfc_dir).unwrap();
        let r_lfc = store_arc
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "box-lfc".to_string(),
                name: "lfc_caught_up".to_string(),
                sync_mode: SyncMode::LowFreqClone,
                local_path: lfc_dir.to_string_lossy().into_owned(),
                local_override_path: None,
                root_marker_uuid: "uuid-lfc".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        store_arc
            .update_sync_root_last_full_scan(r_lfc.id, past)
            .unwrap();
        let r_lfc_ref = store_arc.get_sync_root(r_lfc.id).unwrap().unwrap();
        let extra_ranked = order_due_low_freq_roots_for_enqueue_with_caps(
            &store_arc,
            vec![r_small_ckpt.clone(), r_lfc_ref],
            100,
            Duration::from_secs(5),
        );
        for (_, prio) in &extra_ranked {
            assert_eq!(*prio, OP_PRIORITY_HEAVY_BACKGROUND_NORMAL);
        }

        // Mid-run user downgrade to `Low` demotes cleanly on yield.
        let op_downgraded = ops
            .enqueue_low_freq_scan_with_priority(
                r_small_ckpt.id,
                "small_videos",
                OP_PRIORITY_HEAVY_BACKGROUND,
            )
            .unwrap();
        store_arc
            .set_root_scan_priority(r_small_ckpt.id, RootScanPriority::Low)
            .unwrap();
        assert_eq!(
            demoted_yield_priority_for_op(&store_arc, &op_downgraded),
            Some(OP_PRIORITY_HEAVY_BACKGROUND_LOW)
        );

        // Auto-promoted Normal root in tier 3 yields after 1 time-slice when a priority-4 op waits,
        // whereas explicit High does not yield until the lower-tier streak fires.
        let op_waiting_norm = ops
            .enqueue_low_freq_scan_with_priority(
                r_big_initial.id,
                "data1",
                OP_PRIORITY_HEAVY_BACKGROUND_NORMAL,
            )
            .unwrap();
        let _ = op_waiting_norm;
        let yielded_lower = AtomicBool::new(false);
        let slice = Duration::from_secs(45 * 60);
        assert!(should_yield_low_freq_scan_at_checkpoint(
            &store_arc,
            op_downgraded.id,
            OP_PRIORITY_HEAVY_BACKGROUND,
            true,
            slice,
            slice,
            false,
            3,
            &yielded_lower,
            Utc::now(),
        ));
        assert!(!should_yield_low_freq_scan_at_checkpoint(
            &store_arc,
            op_downgraded.id,
            OP_PRIORITY_HEAVY_BACKGROUND,
            false,
            slice,
            slice,
            false,
            3,
            &yielded_lower,
            Utc::now(),
        ));
    }
}
