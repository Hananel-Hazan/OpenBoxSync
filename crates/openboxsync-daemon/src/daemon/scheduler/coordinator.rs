use super::super::events::RemoteEventsExecResult;
use super::super::ipc_handlers::{DeselectIpcOutcome, IgnoreSyncLock, SubtreeRootOutcome};
use super::super::*;
use super::{demoted_yield_priority_for_op, CoordinatorDispatchOutcome};

impl DaemonController {
    pub(in crate::daemon) async fn execute_flush_online_dirty(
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

    pub(in crate::daemon) async fn run_operation_coordinator_loop(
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
                        _ = shutdown_rx.wait_for(|v| *v) => break,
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
                        _ = shutdown_rx.wait_for(|v| *v) => break,
                        _ = self.ops.wait_for_wake() => {}
                        _ = tokio::time::sleep(wait_dur) => {}
                    }
                } else {
                    tokio::select! {
                        _ = shutdown_rx.wait_for(|v| *v) => break,
                        _ = self.ops.wait_for_wake() => {}
                    }
                }
                continue;
            };

            // Acquire `sync_lock` cleanly (respecting shutdown if an adoption is holding it).
            let sync_guard = tokio::select! {
                biased;
                _ = shutdown_rx.wait_for(|v| *v) => {
                    let _ = self.store.mark_pending_operation_preempted(op.id);
                    break;
                }
                guard = self.sync_lock.lock() => guard,
            };

            if *shutdown_rx.borrow() {
                drop(sync_guard);
                let _ = self.store.mark_pending_operation_preempted(op.id);
                break;
            }

            let (cancel, progress) = self.ops.begin_active(&op);
            let box_responses_before = self.current_box_responses_total().await;
            let dispatch_outcome = self
                .execute_coordinated_operation(&op, &cancel, &progress)
                .await;
            let reached_box = self.current_box_responses_total().await > box_responses_before;
            drop(sync_guard);

            let outcome = match dispatch_outcome {
                CoordinatorDispatchOutcome::BackgroundNoOp => {
                    let _ = self.store.complete_pending_operation(op.id);
                    let _ = self.ops.finish_active(op.id);
                    self.end_waits_if_box_is_back(reached_box);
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
                    self.end_waits_if_box_is_back(reached_box);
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
                            self.clear_pending_rejection_retry_hold(rid);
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
                    self.end_waits_if_box_is_back(reached_box);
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
                    self.end_waits_if_box_is_back(reached_box);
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
                    self.end_waits_if_box_is_back(reached_box);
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
                    }
                    if op.attempts >= QUICK_BACKGROUND_OP_TRIES {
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
                    let retry_attempt = if let Some(rid) = op.sync_root_id {
                        let sanitized_err =
                            openboxsync_core::alerts::sanitize_single_line_display(&err_msg);
                        // Keep counting when the EXACT same error recurs across partial-progress
                        // passes (e.g. 1 churn file uploaded before hitting a deterministic crash)
                        // so persistent failures escalate AND back off instead of spinning at 5s.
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
                            self.clear_pending_rejection_retry_hold(rid);
                            self.record_persistent_sync_failure(
                                Some(rid),
                                &op.label,
                                i64::from(repeated_same_err_count),
                                &err_msg,
                            )
                            .await;
                        }
                        self.refresh_tray().await;
                        i64::from(repeated_same_err_count).max(1)
                    } else {
                        self.record_sync_error(&failure).await;
                        op.attempts.max(1)
                    };
                    // Use quick retry (attempt=1) only on a fresh error after real progress;
                    // back off exponentially when the EXACT same error repeats across passes.
                    let nb = OperationCoordinator::compute_retry_not_before(retry_attempt, true);
                    let reset_attempts = retry_attempt <= 1;
                    let _ = self
                        .store
                        .requeue_pending_operation_with_backoff_options(
                            op.id,
                            &err_msg,
                            nb,
                            reset_attempts,
                        );
                }
            }
        }

        self.ops.drop_all_waiters_on_shutdown();
    }

    async fn current_box_responses_total(&self) -> u64 {
        self.current_engine()
            .await
            .map(|eng| eng.client.box_responses_total())
            .unwrap_or(0)
    }

    fn note_failure(&self, failure: &WorkFailure) {
        if failure.box_unreachable {
            self.box_was_unreachable.store(true, Ordering::Release);
        }
    }

    /// `reached_box` is `true` only when the operation actually observed a response from Box.
    /// If Box was previously unreachable, immediately wake waiting background operations.
    pub(super) fn end_waits_if_box_is_back(&self, reached_box: bool) {
        if reached_box && self.box_was_unreachable.swap(false, Ordering::AcqRel) {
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
                    Err(err @ SyncOpError::User(_, _)) => err.for_the_caller(),
                    Err(err) if self.ops.has_live_waiter(&op.dedup_key) => err.for_the_caller(),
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
                        self.clear_pending_rejection_retry_hold(root_id);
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
                match self
                    .update_ignore_rules(mutation, IgnoreSyncLock::AlreadyHeldByCaller)
                    .await
                {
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
}
