use super::lifecycle::compute_active_phase;
use super::*;
use openboxsync_core::startup::{concerns_a_single_folder, recovery_issue_root_ids};
use std::collections::HashSet;

impl DaemonController {
    pub(super) async fn notify_new_move_rejections(&self) {
        let Ok(roots) = self.store.list_sync_roots() else {
            return;
        };
        let notices = collect_undismissed_move_rejections(&self.store, &roots, 10);
        if notices.is_empty() {
            return;
        }
        let prev = self.last_notified_move_rejection_id.load(Ordering::Relaxed);
        let fresh: Vec<_> = notices
            .into_iter()
            .filter(|n| n.activity_id > prev)
            .collect();
        if fresh.is_empty() {
            return;
        }
        if let Some(max_id) = fresh.iter().map(|n| n.activity_id).max() {
            self.last_notified_move_rejection_id
                .fetch_max(max_id, Ordering::Relaxed);
        }

        let body = if fresh.len() == 1 {
            let n = &fresh[0];
            let leaf = Path::new(&n.from_rel_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&n.from_rel_path);
            format!(
                "Box did not allow moving shared {} '{}' to '{}' (collaborator/read-only permission). Kept safely at '{}'.",
                n.item_type, leaf, n.to_rel_path, n.from_rel_path
            )
        } else {
            let first_leaf = Path::new(&fresh[0].from_rel_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&fresh[0].from_rel_path);
            format!(
                "Box did not allow moving {} shared/read-only items (including '{}'). Kept safely at their original locations.",
                fresh.len(),
                first_leaf
            )
        };

        self.notifier
            .notify(
                "OpenBoxSync — Shared Item Kept in Original Folder",
                &body,
                NotificationUrgency::Normal,
            )
            .await;
    }

    pub(super) async fn copy_rejected_move_target(
        &self,
        activity_id: i64,
    ) -> Result<String, (&'static str, String)> {
        let roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;
        let Some(notice) = find_move_rejection_by_activity_id(&self.store, &roots, activity_id)
        else {
            return Err((
                "not_found",
                format!("Move rejection notice #{activity_id} is no longer active."),
            ));
        };
        if notice.item_type != "file" {
            return Err((
                "unsupported_item_type",
                "1-click target copy is supported for individual shared files.".to_string(),
            ));
        }
        let Some(root) = roots.iter().find(|r| r.id == notice.sync_root_id) else {
            return Err(("root_not_found", "Sync root no longer exists.".to_string()));
        };
        if root.sync_mode == SyncMode::OnlineOnly {
            return Err((
                "invalid_root_mode",
                "Target sync root is Online-Only.".to_string(),
            ));
        }

        let root_dir = effective_sync_root_path(root).to_path_buf();
        let root_id = root.id;
        let from_rel = notice.from_rel_path.clone();
        let to_rel = notice.to_rel_path.clone();
        let watcher = Arc::clone(&self.watcher);
        let chosen_rel =
            tokio::task::spawn_blocking(move || -> Result<String, (&'static str, String)> {
                let src_path = root_dir.join(&from_rel);
                if !src_path.is_file() {
                    return Err((
                        "source_missing",
                        format!(
                            "Original file '{}' is no longer present on disk.",
                            src_path.display()
                        ),
                    ));
                }

                let chosen_rel = pick_non_colliding_copy_rel_path(&root_dir, &to_rel);
                let dst_path = root_dir.join(&chosen_rel);
                {
                    let guard = watcher.lock().unwrap_or_else(|e| e.into_inner());
                    guard.suppress_root(root_id, Duration::from_millis(600));
                }
                if let Some(parent) = dst_path.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| ("io_error", e.to_string()))?;
                }
                std::fs::copy(&src_path, &dst_path).map_err(|e| ("io_error", e.to_string()))?;
                Ok(chosen_rel)
            })
            .await
            .map_err(|e| ("internal_error", e.to_string()))??;

        let _ = dismiss_move_rejection(&self.store, Some(activity_id));
        let _ = self.ops.enqueue_local_watch_sync(
            root.id,
            vec![chosen_rel.clone()],
            false,
            false,
            Some(&root.name),
        );

        Ok(format!(
            "Created a separate copy at '{chosen_rel}' while keeping shared original at '{}'.",
            notice.from_rel_path
        ))
    }

    pub(super) async fn evaluate_all_circuit_breakers_async(&self) -> Vec<CircuitBreakerValidity> {
        let store = Arc::clone(&self.store);
        let default_limit = self.reconcile_policy.max_local_deletes_per_batch;
        tokio::task::spawn_blocking(move || {
            evaluate_all_persisted_circuit_breakers(&store, default_limit)
        })
        .await
        .unwrap_or_default()
    }

    /// Evaluates all persisted circuit breakers, clears stale ones in SQLite + activity log, and
    /// returns `(active_reports_with_effective_limit, cleared_reasons)`.
    pub(super) async fn sweep_and_partition_circuit_breakers(
        &self,
        log_context: &str,
    ) -> (Vec<(CircuitBreakerReport, usize, usize)>, Vec<String>) {
        let all = self.evaluate_all_circuit_breakers_async().await;
        let mut active = Vec::new();
        let mut cleared_reasons = Vec::new();
        for validity in all {
            match validity {
                CircuitBreakerValidity::StillActive {
                    report,
                    remaining_missing_files,
                    effective_limit,
                } => {
                    active.push((report, remaining_missing_files, effective_limit));
                }
                CircuitBreakerValidity::Stale { report, reason } => {
                    let _ = clear_circuit_breaker_report_for_root(&self.store, report.sync_root_id);
                    tracing::info!(
                        root_id = report.sync_root_id,
                        root = %report.root_name,
                        reason = %reason,
                        context = log_context,
                        "automatically cleared outdated mass-deletion safety pause"
                    );
                    let _ = self.store.log_activity(&NewActivityEntry {
                        level: ActivityLevel::Info,
                        category: "circuit_breaker_auto_cleared".to_string(),
                        sync_root_id: Some(report.sync_root_id),
                        box_id: None,
                        rel_path: None,
                        message: format!("Cleared outdated safety pause ({log_context}): {reason}"),
                        details_json: None,
                    });
                    cleared_reasons.push(reason);
                }
                CircuitBreakerValidity::None => {}
            }
        }
        (active, cleared_reasons)
    }

    /// Re-evaluates all persisted mass-deletion circuit breakers against current roots, deletion
    /// policies, ignore rules, and disk state. Automatically clears outdated pauses and resumes
    /// syncing whenever the daemon was globally paused solely for cleared/non-global pauses.
    pub(super) async fn reconcile_circuit_breaker_state(&self) -> Option<String> {
        let (active, cleared_reasons) = self
            .sweep_and_partition_circuit_breakers("policy/state change")
            .await;
        if cleared_reasons.is_empty() {
            return None;
        }
        let active_ids: Vec<i64> = active.iter().map(|(r, _, _)| r.sync_root_id).collect();
        let globally_paused = should_globally_pause_for_circuit_breakers(&self.store, &active_ids);
        let unpaused = {
            let mut st = self.state.lock().await;
            if !globally_paused
                && !st.user_paused
                && !st.pacing_paused
                && st.recovery_issues.is_empty()
                && st.paused
                && st.phase == DaemonPhase::Error
            {
                st.paused = false;
                st.last_error = None;
                st.phase = compute_active_phase(
                    &st.auth_health,
                    self.store.is_initialized().unwrap_or(false),
                    false,
                );
                true
            } else {
                false
            }
        };
        if unpaused {
            self.executor.resume();
            self.ensure_active_roots_watched_if_missing().await;
            let _ = self.sync_online_only_mounts().await;
            self.pacing_wake.notify_one();
        }
        if !globally_paused {
            self.queue_owed_comparisons().await;
            self.ops.wake();
        }
        self.reconcile_alert_incidents().await;
        self.refresh_tray().await;
        Some(cleared_reasons.join("; "))
    }

    /// Shows why the last sync did not finish. Syncing goes on and tries again by itself, so this
    /// is not [`DaemonPhase::Error`], which means that it stopped until a person decides.
    pub(super) async fn record_sync_error(&self, failure: &WorkFailure) {
        {
            let mut st = self.state.lock().await;
            st.last_error = Some(failure.for_display());
            if !st.paused && st.recovery_issues.is_empty() && st.phase == DaemonPhase::Syncing {
                st.phase = DaemonPhase::Idle;
            }
        }
        self.refresh_tray().await;
        self.reconcile_alert_incidents().await;
    }

    pub(super) async fn process_sync_report(&self, root_id: i64, report: SyncRunReport) -> usize {
        match report {
            SyncRunReport::Completed {
                actions_executed,
                downloads,
                local_moves,
                local_deletes,
                large_conflicts_flagged,
                read_only_preserved,
                read_only_restored,
                uploads_rejected,
                ..
            } => {
                if downloads > 0
                    || local_moves > 0
                    || local_deletes > 0
                    || read_only_preserved > 0
                    || read_only_restored > 0
                {
                    let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
                    guard.expect_echoes(root_id, Duration::from_secs(2));
                }
                if read_only_restored > 0 {
                    self.notify_new_move_rejections().await;
                }
                if large_conflicts_flagged > 0 {
                    self.notifier
                        .notify(
                            "OpenBoxSync Large File Conflict",
                            &format!(
                                "{large_conflicts_flagged} file(s) >= 500 MB conflicted and are paused for your choice."
                            ),
                            NotificationUrgency::Critical,
                        )
                        .await;
                }
                if uploads_rejected > 0 || large_conflicts_flagged > 0 {
                    self.reconcile_alert_incidents().await;
                }
                actions_executed
            }
            SyncRunReport::CircuitBreakerTripped {
                detected_file_deletes,
                limit,
                ..
            } => {
                let root_name = self
                    .store
                    .get_sync_root(root_id)
                    .ok()
                    .flatten()
                    .map(|r| r.name)
                    .unwrap_or_else(|| format!("root #{root_id}"));
                let active_ids: Vec<i64> = load_circuit_breaker_reports(&self.store)
                    .into_iter()
                    .map(|r| r.sync_root_id)
                    .collect();
                let pause_globally =
                    should_globally_pause_for_circuit_breakers(&self.store, &active_ids);
                if pause_globally {
                    tracing::error!(
                        root_id,
                        root = %root_name,
                        detected_file_deletes,
                        limit,
                        "mass deletion circuit breaker tripped; pausing sync pending user review"
                    );
                    self.executor.pause();
                    {
                        let mut st = self.state.lock().await;
                        st.paused = true;
                        st.phase = DaemonPhase::Error;
                        st.last_error = Some(format!(
                            "Mass deletion circuit breaker tripped ({detected_file_deletes} deletes > limit {limit})"
                        ));
                    }
                    self.notifier
                        .notify(
                            "OpenBoxSync Paused — Mass Deletion Blocked",
                            &format!(
                                "Blocked {detected_file_deletes} local deletions in '{root_name}' (limit {limit}). Review before resuming."
                            ),
                            NotificationUrgency::Critical,
                        )
                        .await;
                    self.reconcile_alert_incidents().await;
                    self.reclaim_idle_memory().await;
                } else {
                    tracing::error!(
                        root_id,
                        root = %root_name,
                        detected_file_deletes,
                        limit,
                        "mass deletion circuit breaker tripped; pausing ONLY affected root while healthy sibling roots continue syncing"
                    );
                    self.notifier
                        .notify(
                            &format!("OpenBoxSync — '{root_name}' Paused (Mass Deletion Blocked)"),
                            &format!(
                                "Blocked {detected_file_deletes} local deletions in '{root_name}' (limit {limit}). Other synced folders continue running normally."
                            ),
                            NotificationUrgency::Critical,
                        )
                        .await;
                    self.reconcile_alert_incidents().await;
                }
                self.refresh_tray().await;
                0
            }
        }
    }

    /// Releases idle pooled transfer buffers, SQLite page caches, and allocator arenas back to the
    /// OS whenever syncing pauses or transitions to completely idle.
    pub(super) async fn reclaim_idle_memory(&self) {
        let store = Arc::clone(&self.store);
        let _ = tokio::task::spawn_blocking(move || {
            store.shrink_memory();
            openboxsync_core::reconciler::release_idle_transfer_pools_and_trim_heap();
        })
        .await;
    }

    pub(super) fn wake_alert_dispatcher(&self) {
        self.alert_wake.notify_one();
    }

    pub(super) fn suggested_alert_recipient_email(&self) -> Option<String> {
        self.last_box_user_login
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Records a persistent multi-retry sync failure (`attempts >= 3`) in `alert_incidents`.
    pub(super) async fn record_persistent_sync_failure(
        &self,
        sync_root_id: Option<i64>,
        op_label: &str,
        attempts: i64,
        err_msg: &str,
    ) {
        let store = Arc::clone(&self.store);
        let key = match sync_root_id {
            Some(rid) => AlertIncidentKind::SyncFailurePersistent.root_key(rid),
            None => AlertIncidentKind::SyncFailurePersistent.global_key(),
        };
        let clean_label = sanitize_single_line_display(op_label);
        let clean_err = sanitize_single_line_display(err_msg);
        let fp = compute_alert_fingerprint(&[key.clone(), clean_err.clone()]);
        let summary =
            format!("Sync operation '{clean_label}' failed {attempts} consecutive time(s)");
        let _ = tokio::task::spawn_blocking(move || {
            let update = AlertIncidentUpdate::new(
                key,
                AlertIncidentKind::SyncFailurePersistent,
                sync_root_id,
                summary,
                clean_err,
            )
            .with_fingerprint(fp);
            let _ = store.upsert_open_alert_incident(&update, Utc::now());
        })
        .await;
        self.wake_alert_dispatcher();
    }

    /// Resolves any open `SyncFailurePersistent` incident for `sync_root_id` once syncing succeeds.
    pub(super) async fn clear_persistent_sync_failure(&self, sync_root_id: Option<i64>) {
        if !self.store.may_have_pending_alert_work() {
            return;
        }
        let store = Arc::clone(&self.store);
        let key = match sync_root_id {
            Some(rid) => AlertIncidentKind::SyncFailurePersistent.root_key(rid),
            None => AlertIncidentKind::SyncFailurePersistent.global_key(),
        };
        let _ = tokio::task::spawn_blocking(move || {
            let _ = store.resolve_alert_incident(&key, Utc::now());
        })
        .await;
        self.wake_alert_dispatcher();
    }

    /// Records a bounded verify-before-all-clear hold for `root_id` while a targeted retry of
    /// cleared `rejected_uploads` is queued or in flight.
    pub(super) fn hold_pending_rejection_retry(&self, root_id: i64) {
        const PENDING_REJECTION_RETRY_HOLD_MAX: Duration = Duration::from_secs(60 * 60);
        let mut guard = self
            .pending_rejection_retry_roots
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.insert(root_id, Instant::now() + PENDING_REJECTION_RETRY_HOLD_MAX);
    }

    /// Releases any pending verify-before-all-clear hold for `root_id` once its sync/retry pass
    /// completes (or exhausts retries) so `reconcile_alert_incidents` settles truthfully.
    pub(super) fn clear_pending_rejection_retry_hold(&self, root_id: i64) {
        let mut guard = self
            .pending_rejection_retry_roots
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.remove(&root_id);
    }

    /// Returns currently active (non-expired) roots holding `rejected_uploads` resolution until
    /// their targeted retry finishes verifying on Box.
    pub(super) fn active_pending_rejection_retry_roots(&self) -> HashSet<i64> {
        let now = Instant::now();
        let mut guard = self
            .pending_rejection_retry_roots
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, deadline| *deadline > now);
        guard.keys().copied().collect()
    }

    /// Unified helper invoked whenever rejected uploads are cleared because the underlying error
    /// may now be solvable (upgrade migration, `safe-map` / `split` opt-in, or local modification
    /// detected by the stale-rejection sweeper): invalidates affected backup checkpoints, queues a
    /// high-priority targeted `LocalWatchSync`, and holds any open `rejected_uploads` alert until
    /// that targeted retry finishes verifying the upload on Box.
    pub(super) async fn schedule_cleared_rejection_retries(
        &self,
        cleared_by_root: Vec<(i64, Vec<String>)>,
        reason: &str,
        preempt_active_background: bool,
    ) -> usize {
        if cleared_by_root.is_empty() {
            return 0;
        }
        let auth_configured = self.state.lock().await.auth_configured;
        let mut roots_queued = 0usize;
        for (root_id, raw_paths) in cleared_by_root {
            let mut seen = HashSet::with_capacity(raw_paths.len());
            let rel_paths: Vec<String> = raw_paths
                .into_iter()
                .map(|p| p.trim_start_matches('/').to_string())
                .filter(|p| !p.is_empty() && seen.insert(p.clone()))
                .collect();
            if rel_paths.is_empty() {
                continue;
            }
            let Ok(Some(root)) = self.store.get_sync_root(root_id) else {
                continue;
            };
            if !root.enabled || root.sync_mode == SyncMode::OnlineOnly {
                continue;
            }
            if root.sync_mode == SyncMode::BackupUploadOnly {
                openboxsync_core::reconciler::invalidate_backup_checkpoint_for_prefixes(
                    &self.store,
                    root_id,
                    &rel_paths,
                );
            }
            let path_count = rel_paths.len();
            let enqueue_res = if preempt_active_background {
                self.ops.enqueue_local_watch_sync(
                    root_id,
                    rel_paths,
                    false,
                    false,
                    Some(&root.name),
                )
            } else {
                self.ops.enqueue_local_watch_sync_deferred(
                    root_id,
                    rel_paths,
                    false,
                    Some(&root.name),
                )
            };
            match enqueue_res {
                Ok(_) => {
                    if auth_configured {
                        self.hold_pending_rejection_retry(root_id);
                    }
                    roots_queued += 1;
                    tracing::info!(
                        root_id,
                        root = %root.name,
                        paths = path_count,
                        reason,
                        preempt = preempt_active_background,
                        "queued targeted retry for cleared rejected upload(s)"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        root_id,
                        root = %root.name,
                        reason,
                        error = %err,
                        "failed to enqueue targeted retry for cleared rejected upload(s)"
                    );
                }
            }
        }
        roots_queued
    }

    /// Reconciles daemon health, auth, recovery, drive, circuit breaker, large conflicts,
    /// rejected uploads, and Online-Only dirty staging failures into bounded SQLite `alert_incidents`.
    /// Runs off the Tokio worker pool via `spawn_blocking` and wakes the alert email dispatcher.
    pub(super) async fn reconcile_alert_incidents(&self) {
        let (phase, auth_health, recovery_issues, last_error) = {
            let st = self.state.lock().await;
            (
                st.phase,
                st.auth_health.clone(),
                if st.recovery_issues.is_empty() {
                    self.waiting_folders()
                } else {
                    st.recovery_issues.clone()
                },
                st.last_error.clone(),
            )
        };
        let store = Arc::clone(&self.store);
        let default_limit = self.reconcile_policy.max_local_deletes_per_batch;
        let low_freq_secs = (self.low_freq_scan_interval_ms.load(Ordering::Relaxed) / 1000).max(60);
        let active_op_label = self.ops.status_snapshot().0.map(|o| o.label);
        let system_mode = self.system_mode;
        let held_rejection_retry_roots = self.active_pending_rejection_retry_roots();

        let had_changes = tokio::task::spawn_blocking(move || {
            reconcile_alert_incidents_sync_with_holds(
                &store,
                phase,
                &auth_health,
                &recovery_issues,
                last_error.as_deref(),
                default_limit,
                low_freq_secs,
                active_op_label.as_deref(),
                system_mode,
                Utc::now(),
                &held_rejection_retry_roots,
            )
        })
        .await
        .unwrap_or(false);

        if had_changes {
            self.wake_alert_dispatcher();
        }
    }

    /// Checks backup/clone SLA overdue thresholds across enabled roots (called periodically).
    pub(super) async fn check_backup_sla_overdue(&self) {
        let store = Arc::clone(&self.store);
        // Reported as a missing drive.
        let waiting = self.waiting_folder_ids();
        let low_freq_secs = (self.low_freq_scan_interval_ms.load(Ordering::Relaxed) / 1000).max(60);
        let active_op_label = self.ops.status_snapshot().0.map(|o| o.label);
        let system_mode = self.system_mode;
        let changed = tokio::task::spawn_blocking(move || {
            let mut roots = store.list_sync_roots().unwrap_or_default();
            roots.retain(|root| !waiting.contains(&root.id));
            reconcile_backup_sla_overdue_with_roots(
                &store,
                &roots,
                low_freq_secs,
                active_op_label.as_deref(),
                system_mode,
                Utc::now(),
            )
        })
        .await
        .unwrap_or(false);
        if changed {
            self.wake_alert_dispatcher();
        }
    }

    pub(super) fn reset_weekly_report_schedule_cache(&self) {
        self.next_weekly_report_check_epoch
            .store(0, Ordering::Relaxed);
        self.wake_alert_dispatcher();
    }

    /// Mails the user when the program's own records cannot be written any more.
    pub(super) async fn check_own_records(&self) {
        let now = Utc::now();
        let mut watch = self.own_records_watch.lock().await;
        if !watch.is_due(now) {
            return;
        }
        let paths = self.paths.clone();
        let config =
            tokio::task::spawn_blocking(move || load_alert_email_config(&paths).map_err(|_| ()))
                .await
                .unwrap_or(Err(()));
        let host = local_hostname_label();
        let transport = self.alert_transport_override.clone();
        let outcome = watch
            .check(&self.store, config, &host, self.system_mode, transport, now)
            .await;
        if let Err(err) = outcome {
            tracing::warn!(error = %err.friendly_summary(), "alert email was not sent");
        }
    }

    /// Runs one alert email + weekly backup report dispatch cycle. Fast-paths with `0` SQLite
    /// queries and `0.0%` CPU whenever no operational alert work is pending and the cached
    /// next weekly-report timestamp has not elapsed.
    pub(super) async fn run_alert_dispatch_tick(&self) {
        if self.store.may_have_pending_alert_work() {
            let paths = self.paths.clone();
            let cfg_opt =
                tokio::task::spawn_blocking(move || load_alert_email_config(&paths).ok().flatten())
                    .await
                    .ok()
                    .flatten();
            if let Some(cfg) = cfg_opt {
                if cfg.is_verified_and_active() {
                    let host = local_hostname_label();
                    let transport_override = self.alert_transport_override.clone();
                    match dispatch_due_alert_emails_with_mode(
                        &self.store,
                        &cfg,
                        &host,
                        self.system_mode,
                        transport_override,
                        Utc::now(),
                    )
                    .await
                    {
                        Ok(openboxsync_core::alerts::AlertDispatchOutcome::SentOpenDigest {
                            incident_keys,
                            is_reminder,
                        }) => {
                            tracing::info!(
                                count = incident_keys.len(),
                                is_reminder,
                                "sent verified alert email digest"
                            );
                        }
                        Ok(
                            openboxsync_core::alerts::AlertDispatchOutcome::SentResolvedAllClear {
                                incident_keys,
                            },
                        ) => {
                            tracing::info!(
                                count = incident_keys.len(),
                                "sent resolved/all-clear alert email"
                            );
                        }
                        Ok(openboxsync_core::alerts::AlertDispatchOutcome::DeliveryFailed {
                            incident_keys,
                            error,
                        }) => {
                            tracing::warn!(
                                count = incident_keys.len(),
                                error = %error,
                                "alert email delivery failed; scheduled durable retry backoff"
                            );
                        }
                        Ok(_) => {}
                        Err(err) => {
                            tracing::warn!(
                                error = %err.friendly_summary(),
                                "alert email was not sent"
                            );
                        }
                    }
                }
            }
        }

        let now_local = Local::now();
        let next_epoch = self.next_weekly_report_check_epoch.load(Ordering::Relaxed);
        if now_local.timestamp() >= next_epoch {
            let _ = self.run_weekly_report_tick_at(&now_local).await;
        }
    }

    /// Evaluates and dispatches any due scheduled weekly backup status report for `now_local`,
    /// updating the zero-CPU cached wake epoch afterward.
    pub async fn run_weekly_report_tick_at<Tz: chrono::TimeZone>(
        &self,
        now_local: &chrono::DateTime<Tz>,
    ) -> Option<WeeklyReportDispatchOutcome>
    where
        Tz::Offset: std::fmt::Display,
    {
        let paths = self.paths.clone();
        let cfg_opt =
            tokio::task::spawn_blocking(move || load_alert_email_config(&paths).ok().flatten())
                .await
                .ok()
                .flatten();
        let Some(cfg) = cfg_opt else {
            self.next_weekly_report_check_epoch
                .store(i64::MAX, Ordering::Relaxed);
            return Some(WeeklyReportDispatchOutcome::NotConfiguredOrUnverified);
        };
        if !cfg.is_verified_and_active() {
            self.next_weekly_report_check_epoch
                .store(i64::MAX, Ordering::Relaxed);
            return Some(WeeklyReportDispatchOutcome::NotConfiguredOrUnverified);
        }
        if !cfg.weekly_report.enabled {
            self.next_weekly_report_check_epoch
                .store(i64::MAX, Ordering::Relaxed);
            return Some(WeeklyReportDispatchOutcome::Disabled);
        }

        let host = local_hostname_label();
        let outcome = dispatch_due_weekly_report(
            &self.store,
            &cfg,
            &host,
            self.system_mode,
            self.alert_transport_override.clone(),
            now_local,
        )
        .await;

        match outcome {
            Ok(ref out) => {
                let next_epoch = match out {
                    WeeklyReportDispatchOutcome::NotConfiguredOrUnverified
                    | WeeklyReportDispatchOutcome::Disabled => i64::MAX,
                    WeeklyReportDispatchOutcome::BaselineSeeded => {
                        let last_sent = load_weekly_report_last_sent_at(&self.store);
                        let seeded = load_weekly_report_baseline(&self.store).and_then(|b| {
                            chrono::DateTime::parse_from_rfc3339(&b.captured_at)
                                .ok()
                                .map(|dt| dt.with_timezone(&Utc))
                        });
                        next_weekly_report_at(now_local, &cfg.weekly_report, last_sent, seeded)
                            .map_or(i64::MAX, |dt| dt.timestamp())
                    }
                    WeeklyReportDispatchOutcome::NotDue { next_due_at } => {
                        next_due_at.map_or(i64::MAX, |dt| dt.timestamp())
                    }
                    WeeklyReportDispatchOutcome::Sent {
                        recipients,
                        next_due_at,
                    } => {
                        tracing::info!(
                            recipient_count = recipients.len(),
                            schedule = %cfg.weekly_report.format_summary(),
                            "sent scheduled weekly backup status report"
                        );
                        next_due_at.map_or(i64::MAX, |dt| dt.timestamp())
                    }
                    WeeklyReportDispatchOutcome::RetryBackoff { next_retry_at } => {
                        next_retry_at.timestamp()
                    }
                    WeeklyReportDispatchOutcome::DeliveryFailed {
                        error,
                        next_retry_at,
                    } => {
                        tracing::warn!(
                            error = %error,
                            next_retry_at = %format_utc(*next_retry_at),
                            "weekly backup status report delivery failed; scheduled retry backoff"
                        );
                        next_retry_at.timestamp()
                    }
                };
                self.next_weekly_report_check_epoch
                    .store(next_epoch, Ordering::Relaxed);
                Some(out.clone())
            }
            Err(err) => {
                tracing::warn!(
                    error = %err.friendly_message(),
                    "failed to evaluate weekly backup status report"
                );
                let retry = now_local.timestamp().saturating_add(300);
                self.next_weekly_report_check_epoch
                    .store(retry, Ordering::Relaxed);
                None
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn reconcile_alert_incidents_sync(
    store: &StateStore,
    phase: DaemonPhase,
    auth_health: &AuthHealth,
    recovery_issues: &[RecoveryIssue],
    last_error: Option<&str>,
    default_cb_limit: usize,
    low_freq_scan_interval_secs: u64,
    active_op_label: Option<&str>,
    system_mode: bool,
    now: chrono::DateTime<Utc>,
) -> bool {
    reconcile_alert_incidents_sync_with_holds(
        store,
        phase,
        auth_health,
        recovery_issues,
        last_error,
        default_cb_limit,
        low_freq_scan_interval_secs,
        active_op_label,
        system_mode,
        now,
        &HashSet::new(),
    )
}

#[allow(clippy::too_many_arguments)]
fn reconcile_alert_incidents_sync_with_holds(
    store: &StateStore,
    phase: DaemonPhase,
    auth_health: &AuthHealth,
    recovery_issues: &[RecoveryIssue],
    last_error: Option<&str>,
    default_cb_limit: usize,
    low_freq_scan_interval_secs: u64,
    active_op_label: Option<&str>,
    system_mode: bool,
    now: chrono::DateTime<Utc>,
    held_rejection_retry_roots: &HashSet<i64>,
) -> bool {
    let mut touched = false;
    let admin_cmd = if system_mode {
        "sudo openboxsync --system"
    } else {
        "openboxsync"
    };
    let status_cmd = if system_mode {
        "openboxsync --system status"
    } else {
        "openboxsync status"
    };

    // 1. AuthRequired — strictly permanent `NeedsReauth` (never transient token refresh blips!).
    let auth_key = AlertIncidentKind::AuthRequired.global_key();
    if phase == DaemonPhase::AuthRequired || matches!(auth_health, AuthHealth::NeedsReauth(_)) {
        let detail = match auth_health {
            AuthHealth::NeedsReauth(msg) => msg.clone(),
            _ => "Box credentials expired or revoked; re-authentication required.".to_string(),
        };
        let update = AlertIncidentUpdate::new(
            auth_key,
            AlertIncidentKind::AuthRequired,
            None,
            "Box authentication expired or revoked — syncing is paused until you sign in again",
            detail,
        );
        if store.upsert_open_alert_incident(&update, now).is_ok() {
            touched = true;
        }
    } else if store
        .resolve_alert_incident(&auth_key, now)
        .unwrap_or(false)
    {
        touched = true;
    }

    // 2. WaitingForDrive vs PausedNeedsRecovery
    let drive_key = AlertIncidentKind::WaitingForDrive.global_key();
    let rec_key = AlertIncidentKind::PausedNeedsRecovery.global_key();
    let only_some_wait = !matches!(
        phase,
        DaemonPhase::WaitingForDrive | DaemonPhase::PausedNeedsRecovery
    ) && !recovery_issues.is_empty()
        && recovery_issues.iter().all(concerns_a_single_folder);
    if phase == DaemonPhase::WaitingForDrive || only_some_wait {
        let detail = if only_some_wait {
            tell_about_waiting(recovery_issues).text
        } else if is_other_drive_connected(recovery_issues) {
            "Another drive is connected in place of the one that was backed up. Nothing was changed on Box. Connect the old drive, or relink the folder to go on with the new one.".to_string()
        } else {
            format!(
                "Waiting for disconnected/unmounted drive ({} issue(s)). Syncing will resume automatically once mounted.",
                recovery_issues.len().max(1)
            )
        };
        let update = AlertIncidentUpdate::new(
            drive_key,
            AlertIncidentKind::WaitingForDrive,
            None,
            if only_some_wait {
                "Some folders are not synced for now; the others are synced as usual"
            } else {
                "One or more sync folders are waiting for a missing or unmounted drive"
            },
            detail,
        );
        if store.upsert_open_alert_incident(&update, now).is_ok() {
            touched = true;
        }
        if store.resolve_alert_incident(&rec_key, now).unwrap_or(false) {
            touched = true;
        }
    } else if phase == DaemonPhase::PausedNeedsRecovery || !recovery_issues.is_empty() {
        let summary = format!(
            "Syncing is paused for safety recovery ({} issue(s))",
            recovery_issues.len().max(1)
        );
        let details = last_error
            .map(str::to_string)
            .unwrap_or_else(|| format!("Inspect with `{admin_cmd} recovery status`."));
        let update = AlertIncidentUpdate::new(
            rec_key,
            AlertIncidentKind::PausedNeedsRecovery,
            None,
            summary,
            details,
        );
        if store.upsert_open_alert_incident(&update, now).is_ok() {
            touched = true;
        }
        if store
            .resolve_alert_incident(&drive_key, now)
            .unwrap_or(false)
        {
            touched = true;
        }
    } else {
        if store
            .resolve_alert_incident(&drive_key, now)
            .unwrap_or(false)
        {
            touched = true;
        }
        if store.resolve_alert_incident(&rec_key, now).unwrap_or(false) {
            touched = true;
        }
    }

    // 3. CircuitBreakerTripped (per-root isolated safety pauses)
    let legacy_cb_key = AlertIncidentKind::CircuitBreakerTripped.global_key();
    if store
        .resolve_alert_incident(&legacy_cb_key, now)
        .unwrap_or(false)
    {
        touched = true;
    }
    let roots = store.list_sync_roots().unwrap_or_default();
    let mut active_cb_keys: std::collections::HashSet<String> = std::collections::HashSet::new();
    let all_cb_validities = evaluate_all_persisted_circuit_breakers(store, default_cb_limit);
    let enabled_sync_roots_count = roots
        .iter()
        .filter(|r| r.enabled && r.sync_mode != SyncMode::OnlineOnly)
        .count();
    let active_cb_count = all_cb_validities
        .iter()
        .filter(|v| matches!(v, CircuitBreakerValidity::StillActive { .. }))
        .count();
    let siblings_still_syncing = active_cb_count > 0 && active_cb_count < enabled_sync_roots_count;

    for validity in all_cb_validities {
        if let CircuitBreakerValidity::StillActive {
            report,
            effective_limit,
            ..
        } = validity
        {
            let cb_key = AlertIncidentKind::CircuitBreakerTripped.root_key(report.sync_root_id);
            active_cb_keys.insert(cb_key.clone());
            let folder_summary_text = if report.folder_summaries.is_empty() {
                String::new()
            } else {
                let top: Vec<String> = report
                    .folder_summaries
                    .iter()
                    .take(5)
                    .map(|f| {
                        format!(
                            "{} ({} file(s))",
                            sanitize_single_line_display(&f.folder_path),
                            f.file_count
                        )
                    })
                    .collect();
                format!("Affected folders: {}. ", top.join("; "))
            };
            let sibling_note = if siblings_still_syncing {
                "Other folders are still syncing normally. "
            } else {
                ""
            };
            let is_backup_root = roots
                .iter()
                .find(|r| r.id == report.sync_root_id)
                .is_some_and(|r| r.sync_mode == SyncMode::BackupUploadOnly);
            let backup_hint = if is_backup_root {
                format!(
                    " Or adjust this backup root's delete guard with `{admin_cmd} roots set-delete-policy {} smart` (or `limit:<N>` / `unlimited` / `keep-on-box`).",
                    report.sync_root_id
                )
            } else {
                String::new()
            };
            let cb_fp = format!(
                "cb:root={}:deletes={}:limit={}",
                report.sync_root_id, report.detected_file_deletes, effective_limit
            );
            let update = AlertIncidentUpdate::new(
                cb_key,
                AlertIncidentKind::CircuitBreakerTripped,
                Some(report.sync_root_id),
                format!(
                    "Mass deletion guard paused '{}' ({} missing files > limit {})",
                    sanitize_single_line_display(&report.root_name),
                    report.detected_file_deletes,
                    effective_limit
                ),
                format!(
                    "{sibling_note}{folder_summary_text}Review with `{admin_cmd} circuit-breaker status` and choose approve, restore, or skip.{backup_hint}"
                ),
            )
            .with_fingerprint(cb_fp);
            if store.upsert_open_alert_incident(&update, now).is_ok() {
                touched = true;
            }
        }
    }
    if let Ok(open_incs) = store.list_open_alert_incidents() {
        for inc in open_incs {
            if inc.kind == AlertIncidentKind::CircuitBreakerTripped
                && !active_cb_keys.contains(&inc.incident_key)
                && store
                    .resolve_alert_incident(&inc.incident_key, now)
                    .unwrap_or(false)
            {
                touched = true;
            }
        }
    }
    let cb_active = !active_cb_keys.is_empty();

    // 4. DaemonError (only when phase == Error and NOT solely caused by circuit breaker).
    //    Flapping guard: do NOT resolve an already-open `daemon_error` merely because a sync
    //    operation started (`phase == Syncing`) while `last_error` is still populated; wait until
    //    a sync completes cleanly (clearing `last_error`) or the daemon leaves `Syncing`.
    let err_key = AlertIncidentKind::DaemonError.global_key();
    if phase == DaemonPhase::Error && !cb_active {
        let detail = last_error
            .map(sanitize_single_line_display)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                format!("Sync daemon entered Error state; inspect logs or `{status_cmd}`.")
            });
        let fp = compute_alert_fingerprint(&["daemon_error".to_string(), detail.clone()]);
        let update = AlertIncidentUpdate::new(
            err_key,
            AlertIncidentKind::DaemonError,
            None,
            "OpenBoxSync encountered an error state",
            detail,
        )
        .with_fingerprint(fp);
        if store.upsert_open_alert_incident(&update, now).is_ok() {
            touched = true;
        }
    } else if (cb_active || phase != DaemonPhase::Syncing || last_error.is_none())
        && store.resolve_alert_incident(&err_key, now).unwrap_or(false)
    {
        touched = true;
    }

    // 5. ConflictPendingUser (>= 500 MB large conflicts)
    let conf_key = AlertIncidentKind::ConflictPendingUser.global_key();
    let pending_conflicts = store
        .count_tracked_items_by_state(SyncState::ConflictPendingUser)
        .unwrap_or(0)
        .max(0) as usize;
    if pending_conflicts > 0 {
        let update = AlertIncidentUpdate::new(
            conf_key,
            AlertIncidentKind::ConflictPendingUser,
            None,
            format!(
                "{pending_conflicts} large file conflict(s) (>= 500 MB) waiting for your choice"
            ),
            format!(
                "Run `{admin_cmd} conflicts list` or open Conflicts in the UI to choose Keep Local, Keep Box, or Keep Both."
            ),
        )
        .with_fingerprint(format!("conflicts:count={pending_conflicts}"));
        if store.upsert_open_alert_incident(&update, now).is_ok() {
            touched = true;
        }
    } else if store
        .resolve_alert_incident(&conf_key, now)
        .unwrap_or(false)
    {
        touched = true;
    }

    // 6. Persistent rejected_uploads (coalesced per sync root)
    let mut active_rej_keys = std::collections::HashSet::new();
    let mut active_dirty_keys = std::collections::HashSet::new();
    let has_any_rejected_uploads = store.count_rejected_uploads().unwrap_or(0) > 0;
    let mut failed_dirty_by_root: HashMap<i64, Vec<openboxsync_core::db::DirtyStagingFile>> =
        HashMap::new();
    if let Ok(all_dirty) = store.list_all_dirty_staging_files() {
        for d in all_dirty {
            if matches!(
                d.dirty_state,
                DirtyStagingState::Rejected | DirtyStagingState::Conflict
            ) || d
                .last_error
                .as_deref()
                .is_some_and(|e| !e.trim().is_empty())
            {
                failed_dirty_by_root
                    .entry(d.sync_root_id)
                    .or_default()
                    .push(d);
            }
        }
    }

    for root in &roots {
        if has_any_rejected_uploads {
            if let Ok(mut rejs) = store.list_rejected_uploads_for_root(root.id) {
                if !rejs.is_empty() {
                    rejs.sort_by(|a, b| {
                        a.reason
                            .as_str()
                            .cmp(b.reason.as_str())
                            .then_with(|| a.rel_path.cmp(&b.rel_path))
                    });
                    let key = AlertIncidentKind::RejectedUploads.root_key(root.id);
                    let fp_parts: Vec<String> = rejs
                        .iter()
                        .map(|r| format!("{}:{}", r.reason.as_str(), r.rel_path))
                        .collect();
                    let fingerprint = compute_alert_fingerprint(&fp_parts);
                    let mut reason_counts: std::collections::BTreeMap<&'static str, usize> =
                        std::collections::BTreeMap::new();
                    for r in &rejs {
                        *reason_counts.entry(r.display_short_label()).or_insert(0) += 1;
                    }
                    let mut reason_pairs: Vec<(&'static str, usize)> =
                        reason_counts.into_iter().collect();
                    reason_pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
                    let reason_breakdown: Vec<String> = reason_pairs
                        .into_iter()
                        .map(|(label, count)| format!("{label} ({count})"))
                        .collect();
                    let samples: Vec<String> = rejs
                        .iter()
                        .take(5)
                        .map(|r| {
                            format!(
                                "[{}] {}",
                                r.display_short_label(),
                                sanitize_single_line_display(&r.rel_path)
                            )
                        })
                        .collect();
                    let update = AlertIncidentUpdate::new(
                        key.clone(),
                        AlertIncidentKind::RejectedUploads,
                        Some(root.id),
                        format!(
                            "{} file(s) rejected by Box in '{}'",
                            rejs.len(),
                            sanitize_single_line_display(&root.name)
                        ),
                        format!(
                            "Reasons: {} | Examples: {}",
                            reason_breakdown.join(", "),
                            samples.join("; ")
                        ),
                    )
                    .with_fingerprint(fingerprint);
                    if store.upsert_open_alert_incident(&update, now).is_ok() {
                        touched = true;
                    }
                    active_rej_keys.insert(key);
                }
            }
        }

        // 7. OnlineOnly FUSE dirty-staging upload failures (`Rejected` or `Conflict` or persistent error)
        if let Some(failed_dirty) = failed_dirty_by_root.get(&root.id) {
            if !failed_dirty.is_empty() {
                let key = AlertIncidentKind::OnlineOnlyDirtyUploadFailed.root_key(root.id);
                let mut fp_parts: Vec<String> = failed_dirty
                    .iter()
                    .map(|d| format!("{}:{}", d.dirty_state.as_str(), d.rel_path))
                    .collect();
                fp_parts.sort();
                let fingerprint = compute_alert_fingerprint(&fp_parts);
                let samples: Vec<String> = failed_dirty
                    .iter()
                    .take(5)
                    .map(|d| {
                        let reason = sanitize_single_line_display(
                            d.last_error
                                .as_deref()
                                .unwrap_or("upload rejected or conflicted"),
                        );
                        format!("{} ({reason})", sanitize_single_line_display(&d.rel_path))
                    })
                    .collect();
                let update = AlertIncidentUpdate::new(
                    key.clone(),
                    AlertIncidentKind::OnlineOnlyDirtyUploadFailed,
                    Some(root.id),
                    format!(
                        "{} Online-Only local edit(s) failed to upload in '{}'",
                        failed_dirty.len(),
                        sanitize_single_line_display(&root.name)
                    ),
                    format!(
                        "Your local edits are kept safely in staging and will not be evicted until uploaded. Affected: {}",
                        samples.join("; ")
                    ),
                )
                .with_fingerprint(fingerprint);
                if store.upsert_open_alert_incident(&update, now).is_ok() {
                    touched = true;
                }
                active_dirty_keys.insert(key);
            }
        }
    }
    // Verify-before-all-clear guard: keep any already-open `rejected_uploads:root:<id>` incident
    // open (without creating a new incident if none existed) while a targeted retry for cleared
    // rejections is still queued or running on that root.
    for &held_root_id in held_rejection_retry_roots {
        active_rej_keys.insert(AlertIncidentKind::RejectedUploads.root_key(held_root_id));
    }
    if store
        .resolve_alert_incidents_by_prefix_except("rejected_uploads:", &active_rej_keys, now)
        .unwrap_or(0)
        > 0
    {
        touched = true;
    }
    if store
        .resolve_alert_incidents_by_prefix_except(
            "online_only_dirty_upload_failed:",
            &active_dirty_keys,
            now,
        )
        .unwrap_or(0)
        > 0
    {
        touched = true;
    }

    let waiting = recovery_issue_root_ids(recovery_issues);
    let mut connected = roots;
    connected.retain(|root| !waiting.contains(&root.id));
    if reconcile_backup_sla_overdue_with_roots(
        store,
        &connected,
        low_freq_scan_interval_secs,
        active_op_label,
        system_mode,
        now,
    ) {
        touched = true;
    }

    touched
}

fn parse_rfc3339_utc(ts: &str) -> Option<chrono::DateTime<Utc>> {
    chrono::DateTime::parse_from_rfc3339(ts)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

#[cfg(test)]
fn reconcile_backup_sla_overdue_sync(
    store: &StateStore,
    low_freq_scan_interval_secs: u64,
    active_op_label: Option<&str>,
    system_mode: bool,
    now: chrono::DateTime<Utc>,
) -> bool {
    let roots = store.list_sync_roots().unwrap_or_default();
    reconcile_backup_sla_overdue_with_roots(
        store,
        &roots,
        low_freq_scan_interval_secs,
        active_op_label,
        system_mode,
        now,
    )
}

fn reconcile_backup_sla_overdue_with_roots(
    store: &StateStore,
    roots: &[SyncRoot],
    low_freq_scan_interval_secs: u64,
    active_op_label: Option<&str>,
    system_mode: bool,
    now: chrono::DateTime<Utc>,
) -> bool {
    let mut touched = false;
    let threshold_secs = low_freq_scan_interval_secs.saturating_mul(2).max(120) as i64;
    let mut active_sla_keys = std::collections::HashSet::new();
    let admin_cmd = if system_mode {
        "sudo openboxsync --system"
    } else {
        "openboxsync"
    };
    let status_cmd = if system_mode {
        "openboxsync --system status"
    } else {
        "openboxsync status"
    };

    // Precompute which enabled backup/low-freq roots are actively running or advancing a fresh
    // checkpoint right now so sibling drives waiting cleanly in the single-worker backup queue
    // behind a multi-day initial upload never trigger false-positive "backup overdue" emails.
    let mut busy_backup_root_ids: std::collections::HashSet<i64> = std::collections::HashSet::new();
    let mut ckpt_updated_by_root: std::collections::HashMap<i64, Option<chrono::DateTime<Utc>>> =
        std::collections::HashMap::new();
    for root in roots {
        if !root.enabled
            || !matches!(
                root.sync_mode,
                SyncMode::BackupUploadOnly | SyncMode::LowFreqClone
            )
        {
            continue;
        }
        let ckpt_updated = store
            .get_meta_updated_at(&openboxsync_core::reconciler::backup_checkpoint_meta_key(
                root.id,
            ))
            .ok()
            .flatten()
            .and_then(|s| parse_rfc3339_utc(&s));
        let actively_running =
            active_op_label.is_some_and(|lbl| lbl.contains(&format!("'{}'", root.name)));
        let fresh_checkpoint = ckpt_updated
            .is_some_and(|ts| now.signed_duration_since(ts).num_seconds() <= threshold_secs);
        if actively_running || fresh_checkpoint {
            busy_backup_root_ids.insert(root.id);
        }
        ckpt_updated_by_root.insert(root.id, ckpt_updated);
    }

    for root in roots {
        if !root.enabled
            || !matches!(
                root.sync_mode,
                SyncMode::BackupUploadOnly | SyncMode::LowFreqClone
            )
        {
            continue;
        }
        // Skip roots already paused by a critical mass-deletion circuit breaker (avoid piling a
        // secondary overdue alert on top of the active safety-pause alert).
        if load_circuit_breaker_report_for_root(store, root.id).is_some() {
            continue;
        }
        // Don't falsely mark a root overdue while it is actively syncing/scanning right now.
        let actively_running =
            active_op_label.is_some_and(|lbl| lbl.contains(&format!("'{}'", root.name)));
        if actively_running {
            continue;
        }
        // Don't falsely mark a queued sibling root overdue while another enabled backup root on
        // the same host is actively running or advancing its multi-day checkpoint.
        let queued_for_scan = store
            .has_pending_operation_with_dedup_key(&crate::ops::low_freq_scan_key(root.id))
            .unwrap_or(false);
        let sibling_backup_busy = busy_backup_root_ids.iter().any(|&other| other != root.id);
        if queued_for_scan && sibling_backup_busy {
            continue;
        }

        // Treat multi-day initial/resumed backups that are actively advancing their persisted
        // `backup_scan_checkpoint:<root_id>` as healthy progress even while briefly yielded so a
        // sibling root can run its scheduled scan.
        let ckpt_updated = ckpt_updated_by_root.get(&root.id).copied().flatten();
        let full_scan_at = root
            .last_full_scan_at
            .as_deref()
            .and_then(parse_rfc3339_utc);
        let latest_progress = match (full_scan_at, ckpt_updated) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => parse_rfc3339_utc(&root.created_at),
        };
        if let Some(parsed) = latest_progress {
            let age_secs = now.signed_duration_since(parsed).num_seconds();
            if age_secs > threshold_secs {
                let key = AlertIncidentKind::BackupSlaOverdue.root_key(root.id);
                let age_txt = openboxsync_core::alerts::format_duration_brief(age_secs);
                let progress_phrase = if full_scan_at.is_some() {
                    format!("last completed {age_txt} ago")
                } else if ckpt_updated.is_some() {
                    format!("last checkpoint {age_txt} ago")
                } else {
                    format!("never completed yet, added {age_txt} ago")
                };
                let update = AlertIncidentUpdate::new(
                    key.clone(),
                    AlertIncidentKind::BackupSlaOverdue,
                    Some(root.id),
                    format!(
                        "Scheduled backup/scan overdue for '{}' ({progress_phrase}; threshold > 2x interval)",
                        root.name
                    ),
                    format!(
                        "Configured scan interval is {}. Run `{status_cmd}` or `{admin_cmd} scan --root-id {}` to investigate.",
                        openboxsync_core::alerts::format_duration_brief(low_freq_scan_interval_secs as i64),
                        root.id
                    ),
                );
                if store.upsert_open_alert_incident(&update, now).is_ok() {
                    touched = true;
                }
                active_sla_keys.insert(key);
            }
        }
    }

    if store
        .resolve_alert_incidents_by_prefix_except("backup_sla_overdue:", &active_sla_keys, now)
        .unwrap_or(0)
        > 0
    {
        touched = true;
    }

    touched
}

/// Upper bound on filesystem `symlink_metadata` probes per stale-rejection sweep tick so large
/// rejection tables never spike disk I/O during idle or active sync ticks.
pub const STALE_REJECTED_UPLOAD_SWEEP_MAX_STATS_PER_TICK: usize = 200;

/// Round-robin sweep cursor so large rejection lists on an early root never starve later roots
/// when the per-tick `stat()` cap (`STALE_REJECTED_UPLOAD_SWEEP_MAX_STATS_PER_TICK`) is reached.
static STALE_REJECTED_SWEEP_CURSOR: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// 2-second mtime tolerance matching `exFAT`/`FAT32`/SMB on-disk timestamp granularity so kernel
/// cache eviction never falsely clears valid rejected-upload rows.
const STALE_REJECTED_MTIME_TOLERANCE_NS: u64 = 2_000_000_000;

/// Probes persisted `rejected_uploads` entries against local disk and clears stale records whose
/// local item was deleted, moved away, changed type, or modified (`size` / `mtime_ns` changed).
///
/// Detailed outcome of a bounded stale `rejected_uploads` sweep distinguishing locally deleted
/// files (which need no upload and can immediately clear alerts) from locally modified files
/// (which should enqueue a targeted retry and verify before sending an All Clear alert).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StaleRejectedSweepReport {
    pub cleared_deleted: usize,
    pub cleared_modified_by_root: Vec<(i64, Vec<String>)>,
}

impl StaleRejectedSweepReport {
    pub fn total_modified(&self) -> usize {
        self.cleared_modified_by_root
            .iter()
            .map(|(_, paths)| paths.len())
            .sum()
    }

    pub fn total_cleared(&self) -> usize {
        self.cleared_deleted + self.total_modified()
    }
}

/// Safety invariants:
/// - `O(1)` fast-path (`0` filesystem syscalls) whenever `rejected_uploads` is empty.
/// - Mandatory mount-marker verification before touching any root's records (unmounted drives or
///   missing/mismatched `.openboxsync-root` markers skip the entire root without deleting rows).
/// - Uses a process-wide round-robin cursor across all eligible roots so early roots with
///   `>= max_stats` rejections never starve sibling roots.
/// - Never deletes rows on transient I/O errors (`EACCES`, `EIO`, etc.); only confirmed
///   `NotFound`/`NotADirectory` or verified metadata/type changes remove a row.
pub fn sweep_stale_rejected_uploads_sync(
    store: &StateStore,
    state_root: &Path,
    max_stats: usize,
) -> usize {
    sweep_stale_rejected_uploads_detailed_sync(store, state_root, max_stats).total_cleared()
}

pub fn sweep_stale_rejected_uploads_detailed_sync(
    store: &StateStore,
    state_root: &Path,
    max_stats: usize,
) -> StaleRejectedSweepReport {
    sweep_stale_rejected_uploads_detailed_sync_with_cursor(
        store,
        state_root,
        max_stats,
        &STALE_REJECTED_SWEEP_CURSOR,
    )
}

pub fn sweep_stale_rejected_uploads_sync_with_cursor(
    store: &StateStore,
    state_root: &Path,
    max_stats: usize,
    cursor: &std::sync::atomic::AtomicUsize,
) -> usize {
    sweep_stale_rejected_uploads_detailed_sync_with_cursor(store, state_root, max_stats, cursor)
        .total_cleared()
}

pub fn sweep_stale_rejected_uploads_detailed_sync_with_cursor(
    store: &StateStore,
    state_root: &Path,
    max_stats: usize,
    cursor: &std::sync::atomic::AtomicUsize,
) -> StaleRejectedSweepReport {
    if max_stats == 0 || store.count_rejected_uploads().unwrap_or(0) == 0 {
        return StaleRejectedSweepReport::default();
    }
    let Ok(roots) = store.list_sync_roots() else {
        return StaleRejectedSweepReport::default();
    };

    // Collect eligible `(root_id, root_dir, rejected_row)` items across roots whose mount/marker
    // passes safety verification (skipping unmounted/invalid roots completely).
    let mut eligible: Vec<(i64, PathBuf, openboxsync_core::db::RejectedUpload)> = Vec::new();
    for root in roots {
        if !root.enabled || root.sync_mode == SyncMode::OnlineOnly {
            continue;
        }
        let Ok(rejs) = store.list_rejected_uploads_for_root(root.id) else {
            continue;
        };
        if rejs.is_empty() {
            continue;
        }

        let root_dir = effective_sync_root_path(&root);
        if !root_dir.is_dir() {
            continue;
        }
        match read_root_marker_for_root(&root, root_dir, Some(state_root)) {
            Ok(marker) if marker.uuid == root.root_marker_uuid => {}
            _ => continue,
        }
        // Extra mount-safety guard for detached-marker `BackupUploadOnly` roots (where the marker
        // lives in `state_root` rather than on the mounted drive): if the root directory has no
        // on-drive `.openboxsync-root` and an `expected_device_id` was recorded, verify the
        // directory still resides on the expected volume before clearing any `NotFound` rows.
        if root.sync_mode == SyncMode::BackupUploadOnly && read_root_marker(root_dir).is_err() {
            if let Some(expected_dev) = root.expected_device_id {
                let actual_dev = std::fs::metadata(root_dir).ok().and_then(|meta| {
                    openboxsync_core::platform::file_identity_for_path(root_dir, Some(&meta))
                        .map(|id| id.dev)
                });
                if actual_dev != Some(expected_dev) {
                    continue;
                }
            }
        }

        let root_dir_buf = root_dir.to_path_buf();
        for row in rejs {
            eligible.push((root.id, root_dir_buf.clone(), row));
        }
    }

    let total = eligible.len();
    if total == 0 {
        return StaleRejectedSweepReport::default();
    }

    let start = cursor.load(Ordering::Relaxed) % total;
    let to_visit = total.min(max_stats);
    let mut cleared_deleted = 0usize;
    let mut modified_by_root: std::collections::BTreeMap<i64, Vec<String>> =
        std::collections::BTreeMap::new();

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum StaleKind {
        Unchanged,
        DeletedLocally,
        ModifiedLocally,
    }

    for offset in 0..to_visit {
        let (root_id, ref root_dir, ref row) = eligible[(start + offset) % total];
        let local_path =
            openboxsync_core::platform::fs_safety::rel_path_to_local_path(root_dir, &row.rel_path);
        let os_path = openboxsync_core::platform::fs_safety::to_os_fs_path(&local_path);
        let is_remote_reserved_sidecar_conflict = row.reason
            == openboxsync_core::db::UploadRejectionReason::NameConflict
            && row.size == 0
            && row.mtime_ns == 0
            && row
                .rel_path
                .rsplit('/')
                .next()
                .is_some_and(openboxsync_core::safe_namemap::is_reserved_namemap_filename);
        let stale_kind = match std::fs::symlink_metadata(&os_path) {
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                if !is_remote_reserved_sidecar_conflict {
                    StaleKind::DeletedLocally
                } else {
                    StaleKind::Unchanged
                }
            }
            Err(_) => StaleKind::Unchanged,
            Ok(meta) => match row.item_type {
                ItemType::File => {
                    if !meta.is_file() {
                        if meta.is_dir() {
                            StaleKind::ModifiedLocally
                        } else {
                            StaleKind::DeletedLocally
                        }
                    } else if row.size > 0 || row.mtime_ns != 0 {
                        let size_changed = (meta.len() as i64) != row.size;
                        let mtime_changed = row.mtime_ns != 0
                            && metadata_mtime_ns(&meta).is_some_and(|m| {
                                m != 0
                                    && m.abs_diff(row.mtime_ns) > STALE_REJECTED_MTIME_TOLERANCE_NS
                            });
                        if size_changed || mtime_changed {
                            StaleKind::ModifiedLocally
                        } else {
                            StaleKind::Unchanged
                        }
                    } else {
                        StaleKind::Unchanged
                    }
                }
                ItemType::Folder => {
                    if !meta.is_dir() {
                        if meta.is_file() {
                            StaleKind::ModifiedLocally
                        } else {
                            StaleKind::DeletedLocally
                        }
                    } else {
                        StaleKind::Unchanged
                    }
                }
            },
        };
        if stale_kind != StaleKind::Unchanged
            && store
                .delete_rejected_upload(root_id, &row.rel_path)
                .unwrap_or(false)
        {
            match stale_kind {
                StaleKind::DeletedLocally => cleared_deleted += 1,
                StaleKind::ModifiedLocally => {
                    modified_by_root
                        .entry(root_id)
                        .or_default()
                        .push(row.rel_path.clone());
                }
                StaleKind::Unchanged => {}
            }
        }
    }

    let report = StaleRejectedSweepReport {
        cleared_deleted,
        cleared_modified_by_root: modified_by_root.into_iter().collect(),
    };
    let cleared = report.total_cleared();
    let remaining = total.saturating_sub(cleared);
    if remaining == 0 {
        cursor.store(0, Ordering::Relaxed);
    } else {
        cursor.store(
            (start + to_visit).saturating_sub(cleared) % remaining,
            Ordering::Relaxed,
        );
    }

    report
}

pub(super) fn pick_non_colliding_copy_rel_path(root_dir: &Path, desired_rel_path: &str) -> String {
    let norm = normalize_rel_path(desired_rel_path);
    if std::fs::symlink_metadata(root_dir.join(&norm)).is_err() {
        return norm;
    }
    let (parent_opt, base_name) = match norm.rsplit_once('/') {
        Some((p, n)) => (Some(p), n),
        None => (None, norm.as_str()),
    };
    let (stem, ext_opt) = match base_name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() => (s, Some(e)),
        _ => (base_name, None),
    };
    for idx in 1usize..=10_000 {
        let suffix = if idx == 1 {
            " (copy)".to_string()
        } else {
            format!(" (copy {idx})")
        };
        let cand_name = match ext_opt {
            Some(ext) => format!("{stem}{suffix}.{ext}"),
            None => format!("{stem}{suffix}"),
        };
        let cand_rel = match parent_opt {
            Some(p) => format!("{p}/{cand_name}"),
            None => cand_name,
        };
        if std::fs::symlink_metadata(root_dir.join(&cand_rel)).is_err() {
            return cand_rel;
        }
    }
    norm
}

/// Returns `true` when every enabled non-`OnlineOnly` sync root is blocked by an active
/// mass-deletion circuit breaker (including single-root setups), so the daemon should enter
/// global `Error`/paused mode. When at least one healthy sibling sync root remains, only the
/// tripped root(s) stay safety-paused so unrelated backup/sync roots keep running normally.
pub(super) fn should_globally_pause_for_circuit_breakers(
    store: &StateStore,
    active_cb_root_ids: &[i64],
) -> bool {
    if active_cb_root_ids.is_empty() {
        return false;
    }
    let Ok(roots) = store.list_sync_roots() else {
        return true;
    };
    let enabled_sync_roots: Vec<i64> = roots
        .into_iter()
        .filter(|r| r.enabled && r.sync_mode != SyncMode::OnlineOnly)
        .map(|r| r.id)
        .collect();
    if enabled_sync_roots.is_empty() {
        return true;
    }
    enabled_sync_roots
        .iter()
        .all(|id| active_cb_root_ids.contains(id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use openboxsync_core::alerts::{
        AlertIncidentKind, AlertIncidentUpdate, ALERT_SNOOZE_UNTIL_CHANGED,
    };
    use openboxsync_core::db::{
        ItemType, NewRejectedUpload, NewSyncRoot, StateStore, SyncMode, UploadRejectionReason,
    };
    use openboxsync_core::ignore::IgnorePresetId;
    use openboxsync_core::reconciler::backup_checkpoint_meta_key;

    #[test]
    fn test_backup_sla_overdue_respects_active_checkpoint_and_until_changed_ack_wakes_on_diff() {
        let tmp = tempfile::tempdir().unwrap();
        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
        let root_dir = tmp.path().join("data1");
        std::fs::create_dir_all(&root_dir).unwrap();

        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "100".to_string(),
                name: "data1".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: root_dir.display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-data1".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        // Simulate a multi-day initial backup root created 5 days ago (`last_full_scan_at = NULL`)
        // whose `backup_scan_checkpoint` is fresh right now: even when another root is active
        // (or `active_op_label = None`), it must NOT fire `BackupSlaOverdue`.
        let five_days_ago = Utc::now() - chrono::Duration::days(5);
        let ckpt_key = backup_checkpoint_meta_key(root.id);
        store
            .set_meta(&ckpt_key, r#"{"active_unit":"CalciumSignaling"}"#)
            .unwrap();
        let now_plus_10m = Utc::now() + chrono::Duration::minutes(10);
        reconcile_backup_sla_overdue_sync(
            &store,
            86_400,
            Some("scan 'data0'"),
            false,
            now_plus_10m,
        );
        assert!(
            store.list_open_alert_incidents().unwrap().is_empty(),
            "fresh checkpoint progress must prevent false BackupSlaOverdue alerts while yielded"
        );

        // If the checkpoint stops advancing for > 2x scan interval (> 48h), BackupSlaOverdue fires.
        let three_days_later = Utc::now() + chrono::Duration::days(3);
        reconcile_backup_sla_overdue_sync(&store, 86_400, None, false, three_days_later);
        let open_after_stall = store.list_open_alert_incidents().unwrap();
        assert_eq!(open_after_stall.len(), 1);
        assert_eq!(
            open_after_stall[0].kind,
            AlertIncidentKind::BackupSlaOverdue
        );

        // Active syncing label resolves it cleanly.
        reconcile_backup_sla_overdue_sync(
            &store,
            86_400,
            Some("Scheduled local scan of 'data1'"),
            false,
            three_days_later,
        );
        assert!(store.list_open_alert_incidents().unwrap().is_empty());

        // Verify `acknowledge_alert_incident_until_changed` suppresses unchanged updates and
        // wakes immediately when the incident summary/details change.
        let rej_key = AlertIncidentKind::RejectedUploads.root_key(root.id);
        let initial = AlertIncidentUpdate::new(
            rej_key.clone(),
            AlertIncidentKind::RejectedUploads,
            Some(root.id),
            "3 file(s) rejected by Box in 'data1'".to_string(),
            "Examples: [Case Collision] a; b; c".to_string(),
        );
        store
            .upsert_open_alert_incident(&initial, five_days_ago)
            .unwrap();
        let acked = store
            .acknowledge_alert_incident_until_changed(&rej_key, Utc::now())
            .unwrap();
        assert_eq!(
            acked.snoozed_until.as_deref(),
            Some(ALERT_SNOOZE_UNTIL_CHANGED)
        );
        assert!(acked.is_snoozed_at(Utc::now() + chrono::Duration::days(365)));

        // Identical upsert stays acknowledged.
        let still_acked = store
            .upsert_open_alert_incident(&initial, Utc::now())
            .unwrap();
        assert_eq!(
            still_acked.snoozed_until.as_deref(),
            Some(ALERT_SNOOZE_UNTIL_CHANGED)
        );

        // Changed count/examples automatically wakes the incident.
        let changed = AlertIncidentUpdate::new(
            rej_key.clone(),
            AlertIncidentKind::RejectedUploads,
            Some(root.id),
            "4 file(s) rejected by Box in 'data1'".to_string(),
            "Examples: [Case Collision] a; b; c; d".to_string(),
        );
        let woke = store
            .upsert_open_alert_incident(&changed, Utc::now())
            .unwrap();
        assert_eq!(woke.snoozed_until, None);
        assert!(!woke.is_snoozed_at(Utc::now()));

        // Verify `prune_ignored_rejected_uploads_all_roots` drops newly-ignored systemd snap mount
        // units while keeping non-ignored case collisions.
        store
            .set_ignore_preset_enabled(IgnorePresetId::EnvAndSystemCaches, true)
            .unwrap();
        store
            .upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: root.id,
                rel_path: "systemd/system/snap-canonical\\x2dlivepatch-425.mount".to_string(),
                item_type: ItemType::File,
                size: 128,
                mtime_ns: 1,
                reason: UploadRejectionReason::InvalidName,
                message: "invalid name".to_string(),
            })
            .unwrap();
        store
            .upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: root.id,
                rel_path: "alice/videos".to_string(),
                item_type: ItemType::Folder,
                size: 0,
                mtime_ns: 1,
                reason: UploadRejectionReason::CaseCollision,
                message: "case collision".to_string(),
            })
            .unwrap();
        let pruned = store.prune_ignored_rejected_uploads_all_roots().unwrap();
        assert_eq!(pruned, 1);
        let remaining = store.list_rejected_uploads_for_root(root.id).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].rel_path, "alice/videos");
    }

    #[test]
    fn test_cumulative_streaming_circuit_breaker_stays_active_and_emits_system_mode_alert() {
        use openboxsync_core::alerts::{
            compose_alert_email_message_with_mode, AlertEmailConfig, AlertTransportConfig,
            HttpEmailConfig, HttpEmailProvider,
        };
        use openboxsync_core::db::{BackupDeletePolicy, SyncState, TrackedItem};
        use openboxsync_core::ipc::{
            evaluate_persisted_circuit_breaker, save_circuit_breaker_report,
            CircuitBreakerFolderSummary, CircuitBreakerReport, CircuitBreakerValidity,
        };
        use openboxsync_core::startup::{initialize_sync_root, MountTable};

        let tmp = tempfile::tempdir().unwrap();
        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
        let root_dir = tmp.path().join("home");
        std::fs::create_dir_all(&root_dir).unwrap();
        let mounts = MountTable::from_mount_points(["/"]);
        let root = initialize_sync_root(
            &store,
            &mounts,
            "box-home",
            "home",
            SyncMode::BackupUploadOnly,
            &root_dir,
            None,
        )
        .unwrap();

        // Seed 11 missing tracked files under `researcher_a/` simulating a cumulative streaming
        // backup where 45 deletes already succeeded in earlier slices and 11 more tripped `> 50`.
        let now_str = format_utc(Utc::now());
        let mut tracked = Vec::new();
        for i in 0..11usize {
            tracked.push(TrackedItem {
                box_id: format!("f-dh-{i}"),
                sync_root_id: root.id,
                parent_box_id: Some("box-home".to_string()),
                item_type: ItemType::File,
                rel_path: format!("researcher_a/exp_{i:02}.dat"),
                name: format!("exp_{i:02}.dat"),
                size: 1024,
                sha1: None,
                etag: Some("1".to_string()),
                remote_modified_at: None,
                local_mtime_ns: None,
                local_dev: None,
                local_ino: None,
                sync_state: SyncState::Synced,
                last_synced_at: Some(now_str.clone()),
                updated_at: now_str.clone(),
                remote_name: None,
            });
        }
        store.bulk_upsert_tracked_items(&tracked).unwrap();

        let report = CircuitBreakerReport {
            sync_root_id: root.id,
            root_name: "home".to_string(),
            local_root_path: root_dir.display().to_string(),
            detected_file_deletes: 56,
            already_deleted_before_trip: 45,
            total_bytes: 56 * 1024,
            limit: 50,
            tripped_at: now_str.clone(),
            topmost_missing_prefixes: vec!["researcher_a".to_string()],
            folder_summaries: vec![CircuitBreakerFolderSummary {
                folder_path: "researcher_a".to_string(),
                file_count: 11,
                total_bytes: 11 * 1024,
            }],
            sample_paths: vec!["researcher_a/exp_00.dat".to_string()],
        };
        save_circuit_breaker_report(&store, &report).unwrap();

        // 1. Cumulative report MUST stay `StillActive` (never falsely `Stale` because 11 <= 50).
        assert!(matches!(
            evaluate_persisted_circuit_breaker(&store, 50),
            CircuitBreakerValidity::StillActive {
                remaining_missing_files: 6,
                effective_limit: 50,
                ..
            }
        ));

        // 2. Alert reconciliation in `--system` mode MUST open `CircuitBreakerTripped` (NOT
        //    `DaemonError`!) with affected folder names and `--system` recovery guidance.
        let now = Utc::now();
        reconcile_alert_incidents_sync(
            &store,
            DaemonPhase::Error,
            &AuthHealth::Healthy,
            &[],
            Some("Mass deletion circuit breaker tripped (56 deletes > limit 50)"),
            50,
            86_400,
            None,
            true,
            now,
        );
        let open = store.list_open_alert_incidents().unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].kind, AlertIncidentKind::CircuitBreakerTripped);
        assert!(open[0].summary.contains("'home'"));
        assert!(open[0].details.contains("researcher_a"));
        assert!(open[0]
            .details
            .contains("sudo openboxsync --system circuit-breaker status"));
        assert!(open[0]
            .details
            .contains("sudo openboxsync --system roots set-delete-policy"));
        assert!(open[0].details.contains("keep-on-box"));

        // 3. System-mode email body must use `--system` CLI instructions and circuit-breaker hints.
        let cfg = AlertEmailConfig {
            enabled: true,
            recipients: vec!["admin@example.com".to_string()],
            from_address: "alerts@example.com".to_string(),
            from_name: Some("OpenBoxSync".to_string()),
            transport: AlertTransportConfig::HttpApi(HttpEmailConfig {
                provider: HttpEmailProvider::Resend,
                endpoint_url: Some("https://api.resend.com/emails".to_string()),
                api_key: Some("re_test".to_string()),
                auth_header_name: None,
                auth_header_value: None,
            }),
            reminder_interval_secs: 86_400,
            preferred_digest_hour_local: None,
            send_resolved_emails: true,
            weekly_report: openboxsync_core::alerts::WeeklyReportSchedule::default(),
            verified: true,
            verified_at: Some(now_str),
            verified_transport_fingerprint: None,
            recipient_verifications: std::collections::BTreeMap::new(),
            pending_challenges: std::collections::BTreeMap::new(),
        };
        let msg =
            compose_alert_email_message_with_mode(&cfg, "backup-srv-01", &open, false, None, true, now);
        assert!(msg.subject.contains("Mass Deletion Safety Guard Triggered"));
        assert!(msg.body_text.contains("openboxsync --system status"));
        assert!(msg
            .body_text
            .contains("sudo openboxsync --system circuit-breaker status"));
        assert!(msg
            .body_text
            .contains("sudo openboxsync --system alerts incidents"));

        // 4. Raising the root limit past 56 (e.g. `MirrorWithLimit(100)`) or switching to
        //    `KeepOnBox` cleanly marks the cumulative report `Stale`!
        store
            .set_root_backup_delete_policy(root.id, BackupDeletePolicy::MirrorWithLimit(100))
            .unwrap();
        assert!(matches!(
            evaluate_persisted_circuit_breaker(&store, 50),
            CircuitBreakerValidity::Stale { .. }
        ));
        store
            .set_root_backup_delete_policy(root.id, BackupDeletePolicy::KeepOnBox)
            .unwrap();
        assert!(matches!(
            evaluate_persisted_circuit_breaker(&store, 50),
            CircuitBreakerValidity::Stale { .. }
        ));
        store
            .set_root_backup_delete_policy(root.id, BackupDeletePolicy::MirrorUnlimited)
            .unwrap();
        match evaluate_persisted_circuit_breaker(&store, 50) {
            CircuitBreakerValidity::Stale { reason, .. } => {
                assert!(
                    reason.contains("unlimited") && !reason.contains("18446744073709551615"),
                    "unexpected unlimited stale reason: {reason}"
                );
            }
            other => panic!("expected Stale for MirrorUnlimited, got {other:?}"),
        }

        // 5. `StateStore::shrink_memory` completes cleanly across writer + read WAL pool.
        store.shrink_memory();
    }

    #[test]
    fn test_queued_sibling_suppresses_false_overdue_alert_and_system_hints_render() {
        let tmp = tempfile::tempdir().unwrap();
        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
        let d0 = tmp.path().join("data0");
        let d1 = tmp.path().join("data1");
        std::fs::create_dir_all(&d0).unwrap();
        std::fs::create_dir_all(&d1).unwrap();

        let r0 = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "100".to_string(),
                name: "data0".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: d0.display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-d0".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        let r1 = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "101".to_string(),
                name: "data1".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: d1.display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-d1".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        // Queue `data1` behind `data0`.
        store
            .enqueue_or_coalesce_pending_operation(
                &openboxsync_core::db::NewPendingOperation {
                    priority: OP_PRIORITY_HEAVY_BACKGROUND_LOW,
                    op_kind: "low_freq_scan".to_string(),
                    dedup_key: format!("low_freq_scan:root={}", r1.id),
                    sync_root_id: Some(r1.id),
                    label: "Scheduled local scan of 'data1'".to_string(),
                    payload_json: "{}".to_string(),
                },
                |_, inc| {
                    (
                        inc.to_string(),
                        "Scheduled local scan of 'data1'".to_string(),
                    )
                },
            )
            .unwrap();

        // 3 days later (> 2x 24h interval): while `data0` is actively syncing, queued `data1`
        // must NOT trigger a false-positive `BackupSlaOverdue` alert!
        let three_days_later = Utc::now() + chrono::Duration::days(3);
        reconcile_backup_sla_overdue_sync(
            &store,
            86_400,
            Some("Scheduled local scan of 'data0'"),
            true,
            three_days_later,
        );
        assert!(
            store.list_open_alert_incidents().unwrap().is_empty(),
            "queued sibling drive behind an actively syncing root must not fire BackupSlaOverdue"
        );
        let _ = r0.id;

        // If NO sibling backup is active/fresh (genuine stall), `data1` fires with accurate
        // "never completed yet" wording and `--system` recovery command hints.
        reconcile_backup_sla_overdue_sync(&store, 86_400, None, true, three_days_later);
        let open = store.list_open_alert_incidents().unwrap();
        assert!(open.iter().any(|i| {
            i.incident_key == AlertIncidentKind::BackupSlaOverdue.root_key(r1.id)
                && i.summary.contains("never completed yet")
                && i.details.contains("openboxsync --system status")
                && i.details
                    .contains("sudo openboxsync --system scan --root-id")
        }));
    }

    #[test]
    fn test_alert_fingerprint_survives_wording_upgrades_and_repeats_daily_until_acked() {
        use openboxsync_core::alerts::{
            compose_alert_email_message_with_mode, AlertEmailConfig, AlertTransportConfig,
            HttpEmailConfig, HttpEmailProvider,
        };

        let tmp = tempfile::tempdir().unwrap();
        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
        let home_dir = tmp.path().join("home");
        std::fs::create_dir_all(&home_dir).unwrap();
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "200".to_string(),
                name: "home".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: home_dir.display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-home-fp".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        // 1. Insert 2 permanent Linux case-collision skips (including one with an embedded newline).
        for path in [
            "alice/.config/gnome-xdg-terminals.list",
            "alice/.config/rstudio/dict\nionaries",
        ] {
            store
                .upsert_rejected_upload(&NewRejectedUpload {
                    sync_root_id: root.id,
                    rel_path: path.to_string(),
                    item_type: ItemType::File,
                    size: 27,
                    mtime_ns: 1,
                    reason: UploadRejectionReason::CaseCollision,
                    message: "case collision".to_string(),
                })
                .unwrap();
        }
        let t0 = Utc::now();
        reconcile_alert_incidents_sync(
            &store,
            DaemonPhase::Idle,
            &AuthHealth::Healthy,
            &[],
            None,
            50,
            86_400,
            None,
            true,
            t0,
        );
        let open = store.list_open_alert_incidents().unwrap();
        assert_eq!(open.len(), 1);
        assert!(!open[0].auto_quiet_after_initial);
        assert!(open[0].fingerprint.is_some());
        assert_eq!(open[0].snoozed_until, None);
        assert!(
            !open[0].details.contains('\n'),
            "alert incident details must sanitize embedded newlines: {:?}",
            open[0].details
        );

        // Verify email formatting alignment (`Details:` not indented with extra spaces) and
        // always-daily-until-resolved-or-acknowledged footer copy.
        let cfg = AlertEmailConfig {
            enabled: true,
            recipients: vec!["admin@example.com".to_string()],
            from_address: "alerts@example.com".to_string(),
            from_name: Some("OpenBoxSync".to_string()),
            transport: AlertTransportConfig::HttpApi(HttpEmailConfig {
                provider: HttpEmailProvider::Resend,
                endpoint_url: Some("https://api.resend.com/emails".to_string()),
                api_key: Some("re_test".to_string()),
                auth_header_name: None,
                auth_header_value: None,
            }),
            reminder_interval_secs: 86_400,
            preferred_digest_hour_local: None,
            send_resolved_emails: true,
            weekly_report: openboxsync_core::alerts::WeeklyReportSchedule::default(),
            verified: true,
            verified_at: Some(format_utc(t0)),
            verified_transport_fingerprint: None,
            recipient_verifications: std::collections::BTreeMap::new(),
            pending_challenges: std::collections::BTreeMap::new(),
        };
        let msg =
            compose_alert_email_message_with_mode(&cfg, "lab-server", &open, false, None, true, t0);
        assert!(msg
            .body_text
            .contains("\nDetails:     Reasons: Case Collision (2) | Examples:"));
        assert!(!msg.body_text.contains("\n   Details:"));
        assert!(msg
            .body_text
            .contains("until all open issues are resolved or explicitly acknowledged"));
        assert!(!msg.body_text.contains("will not repeat daily"));

        // 2. Delivering the initial alert does NOT auto-quiet; daily reminders continue until
        //    resolved or explicitly acknowledged by the administrator.
        let key = open[0].incident_key.clone();
        let fp = open[0].fingerprint.clone().unwrap();
        store
            .mark_alert_incidents_delivered(
                std::slice::from_ref(&key),
                t0 + chrono::Duration::hours(24),
                t0 + chrono::Duration::minutes(2),
            )
            .unwrap();
        let after_send = store.list_open_alert_incidents().unwrap();
        assert_eq!(
            after_send[0].snoozed_until, None,
            "permanent-skip incident must NOT auto-quiet after initial alert succeeds"
        );

        // 3. Explicit user `--until-changed` acknowledgement survives wording upgrades with the
        //    SAME semantic fingerprint.
        store
            .acknowledge_alert_incident_until_changed(&key, t0 + chrono::Duration::minutes(5))
            .unwrap();
        let reworded = AlertIncidentUpdate::new(
            key.clone(),
            AlertIncidentKind::RejectedUploads,
            Some(root.id),
            "2 skipped file(s) on Box in 'home' (new prose)",
            "Different formatting/order wording",
        )
        .with_fingerprint(fp.clone());
        let stayed_quiet = store
            .upsert_open_alert_incident(&reworded, t0 + chrono::Duration::hours(1))
            .unwrap();
        assert_eq!(
            stayed_quiet.snoozed_until.as_deref(),
            Some(ALERT_SNOOZE_UNTIL_CHANGED),
            "same semantic fingerprint must stay acknowledged across prose/wording upgrades"
        );

        // 4. Adding a 3rd rejected file changes the semantic fingerprint -> wakes immediately!
        store
            .upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: root.id,
                rel_path: "alice/Documents/NewCaseClash.txt".to_string(),
                item_type: ItemType::File,
                size: 100,
                mtime_ns: 2,
                reason: UploadRejectionReason::CaseCollision,
                message: "case collision".to_string(),
            })
            .unwrap();
        reconcile_alert_incidents_sync(
            &store,
            DaemonPhase::Idle,
            &AuthHealth::Healthy,
            &[],
            None,
            50,
            86_400,
            None,
            true,
            t0 + chrono::Duration::hours(2),
        );
        let woke = store.list_open_alert_incidents().unwrap();
        assert_eq!(
            woke[0].snoozed_until, None,
            "adding a new skipped file must change fingerprint and wake incident immediately"
        );
        assert_ne!(woke[0].fingerprint.as_deref(), Some(fp.as_str()));

        // 5. A second reconcile tick during the coalesce window BEFORE the wake-up email is
        //    delivered keeps the incident unsnoozed.
        reconcile_alert_incidents_sync(
            &store,
            DaemonPhase::Idle,
            &AuthHealth::Healthy,
            &[],
            None,
            50,
            86_400,
            None,
            true,
            t0 + chrono::Duration::hours(2) + chrono::Duration::seconds(30),
        );
        let still_unsnoozed = store.list_open_alert_incidents().unwrap();
        assert_eq!(
            still_unsnoozed[0].snoozed_until, None,
            "reconciling again during coalesce window must not swallow the wake-up email"
        );
    }

    #[test]
    fn test_sweep_stale_rejected_uploads_marker_safety_and_daemon_error_flapping_guard() {
        use openboxsync_core::startup::{initialize_sync_root, MountTable};

        let tmp = tempfile::tempdir().unwrap();
        let state_root = tmp.path().join("state");
        std::fs::create_dir_all(&state_root).unwrap();
        let store = StateStore::open(&state_root.join("state.sqlite")).unwrap();

        // Fast-path: 0 rows returns 0 immediately.
        assert_eq!(
            sweep_stale_rejected_uploads_sync(&store, &state_root, 200),
            0
        );

        let root_ok_dir = tmp.path().join("root_ok");
        let root_unmounted_dir = tmp.path().join("root_unmounted");
        std::fs::create_dir_all(&root_ok_dir).unwrap();
        std::fs::create_dir_all(&root_unmounted_dir).unwrap();

        let mounts = MountTable::from_mount_points(["/"]);
        let root_ok = initialize_sync_root(
            &store,
            &mounts,
            "box-ok",
            "ok",
            SyncMode::ActiveTwoWay,
            &root_ok_dir,
            None,
        )
        .unwrap();
        let root_unmounted = initialize_sync_root(
            &store,
            &mounts,
            "box-unmounted",
            "unmounted",
            SyncMode::ActiveTwoWay,
            &root_unmounted_dir,
            None,
        )
        .unwrap();
        // Remove `.openboxsync-root` on `root_unmounted` to simulate an unmounted drive mountpoint.
        std::fs::remove_file(root_unmounted_dir.join(ROOT_MARKER_FILENAME)).unwrap();

        // Seed files in `root_ok`:
        // 1. deleted_file.txt (does not exist on disk -> stale)
        // 2. modified_file.txt (size changed on disk -> stale)
        // 3. unchanged_file.txt (exact same size & mtime -> kept)
        // 4. folder_now_file (was Folder, replaced by File -> stale)
        let mod_path = root_ok_dir.join("modified_file.txt");
        let unch_path = root_ok_dir.join("unchanged_file.txt");
        let f2f_path = root_ok_dir.join("folder_now_file");
        std::fs::write(&mod_path, b"new longer content").unwrap();
        std::fs::write(&unch_path, b"same").unwrap();
        std::fs::write(&f2f_path, b"now a file").unwrap();
        let unch_meta = std::fs::symlink_metadata(&unch_path).unwrap();
        let unch_mtime = metadata_mtime_ns(&unch_meta).unwrap_or(0);

        for entry in [
            NewRejectedUpload {
                sync_root_id: root_ok.id,
                rel_path: "deleted_file.txt".to_string(),
                item_type: ItemType::File,
                size: 10,
                mtime_ns: 1,
                reason: UploadRejectionReason::InvalidName,
                message: "invalid".to_string(),
            },
            NewRejectedUpload {
                sync_root_id: root_ok.id,
                rel_path: "modified_file.txt".to_string(),
                item_type: ItemType::File,
                size: 3,
                mtime_ns: 1,
                reason: UploadRejectionReason::FileSizeLimitExceeded,
                message: "too big".to_string(),
            },
            NewRejectedUpload {
                sync_root_id: root_ok.id,
                rel_path: "unchanged_file.txt".to_string(),
                item_type: ItemType::File,
                size: unch_meta.len(),
                mtime_ns: unch_mtime,
                reason: UploadRejectionReason::CaseCollision,
                message: "case collision".to_string(),
            },
            NewRejectedUpload {
                sync_root_id: root_ok.id,
                rel_path: "folder_now_file".to_string(),
                item_type: ItemType::Folder,
                size: 0,
                mtime_ns: 0,
                reason: UploadRejectionReason::CaseCollision,
                message: "folder collision".to_string(),
            },
            NewRejectedUpload {
                sync_root_id: root_unmounted.id,
                rel_path: "missing_on_unmounted.txt".to_string(),
                item_type: ItemType::File,
                size: 50,
                mtime_ns: 1,
                reason: UploadRejectionReason::CaseCollision,
                message: "must NOT be cleared when marker is missing".to_string(),
            },
        ] {
            store.upsert_rejected_upload(&entry).unwrap();
        }

        let cleared = sweep_stale_rejected_uploads_sync(&store, &state_root, 200);
        assert_eq!(cleared, 3);
        let ok_remaining = store.list_rejected_uploads_for_root(root_ok.id).unwrap();
        assert_eq!(ok_remaining.len(), 1);
        assert_eq!(ok_remaining[0].rel_path, "unchanged_file.txt");

        // Remote non-sidecar collision guard: a `NameConflict` row on `.openboxsync-namemap.json`
        // with `size == 0 && mtime_ns == 0` represents a Box-side user file collision (not a local file),
        // so `sweep_stale_rejected_uploads_sync` must NOT clear it on local `NotFound`, whereas a local
        // case-variant `.OPENBOXSYNC-NAMEMAP.JSON` row with non-zero size/mtime DOES clear once removed!
        store
            .upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: root_ok.id,
                rel_path: "sub/.openboxsync-namemap.json".to_string(),
                item_type: ItemType::File,
                size: 0,
                mtime_ns: 0,
                reason: UploadRejectionReason::NameConflict,
                message: "remote Box folder already has non-OpenBoxSync .openboxsync-namemap.json"
                    .to_string(),
            })
            .unwrap();
        store
            .upsert_rejected_upload(&NewRejectedUpload {
                sync_root_id: root_ok.id,
                rel_path: "sub/.OPENBOXSYNC-NAMEMAP.JSON".to_string(),
                item_type: ItemType::File,
                size: 16,
                mtime_ns: 42,
                reason: UploadRejectionReason::NameConflict,
                message: "local folder already contains .OPENBOXSYNC-NAMEMAP.JSON".to_string(),
            })
            .unwrap();
        let cleared_sidecar = sweep_stale_rejected_uploads_sync(&store, &state_root, 200);
        assert_eq!(cleared_sidecar, 1);
        let ok_after_sidecar = store.list_rejected_uploads_for_root(root_ok.id).unwrap();
        assert!(ok_after_sidecar
            .iter()
            .any(|r| r.rel_path == "sub/.openboxsync-namemap.json"));
        assert!(!ok_after_sidecar
            .iter()
            .any(|r| r.rel_path == "sub/.OPENBOXSYNC-NAMEMAP.JSON"));
        let unmounted_remaining = store
            .list_rejected_uploads_for_root(root_unmounted.id)
            .unwrap();
        assert_eq!(
            unmounted_remaining.len(),
            1,
            "missing root marker must protect all rejected_uploads rows on unmounted drive"
        );

        // DaemonError flapping guard: starting a sync while `last_error` is still set must NOT
        // resolve an open `daemon_error` incident; completing cleanly (`Idle` or `last_error=None`)
        // resolves it.
        let t0 = Utc::now();
        reconcile_alert_incidents_sync(
            &store,
            DaemonPhase::Error,
            &AuthHealth::Healthy,
            &[],
            Some("upstream 503\nservice unavailable"),
            50,
            86_400,
            None,
            false,
            t0,
        );
        let open_err = store
            .list_open_alert_incidents()
            .unwrap()
            .into_iter()
            .find(|i| i.kind == AlertIncidentKind::DaemonError)
            .expect("daemon_error should open");
        assert!(open_err.fingerprint.is_some());
        assert!(!open_err.details.contains('\n'));

        reconcile_alert_incidents_sync(
            &store,
            DaemonPhase::Syncing,
            &AuthHealth::Healthy,
            &[],
            Some("upstream 503\nservice unavailable"),
            50,
            86_400,
            Some("sync"),
            false,
            t0 + chrono::Duration::seconds(5),
        );
        assert!(
            store
                .list_open_alert_incidents()
                .unwrap()
                .iter()
                .any(|i| i.kind == AlertIncidentKind::DaemonError),
            "starting a sync while last_error is still set must not flap daemon_error resolved"
        );

        reconcile_alert_incidents_sync(
            &store,
            DaemonPhase::Idle,
            &AuthHealth::Healthy,
            &[],
            None,
            50,
            86_400,
            None,
            false,
            t0 + chrono::Duration::seconds(10),
        );
        assert!(
            !store
                .list_open_alert_incidents()
                .unwrap()
                .iter()
                .any(|i| i.kind == AlertIncidentKind::DaemonError),
            "returning to Idle cleanly must resolve daemon_error"
        );
    }

    #[test]
    fn test_stale_rejected_sweep_distinguishes_deleted_vs_modified_and_holds_premature_all_clear() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = tmp.path().join("state");
        let root_a_dir = tmp.path().join("backup_a");
        let root_clean_dir = tmp.path().join("backup_clean");
        std::fs::create_dir_all(&state_root).unwrap();
        std::fs::create_dir_all(&root_a_dir).unwrap();
        std::fs::create_dir_all(&root_clean_dir).unwrap();

        let store = StateStore::open(&state_root.join("state.sqlite")).unwrap();
        let mounts = openboxsync_core::startup::MountTable::from_mount_points(["/"]);
        let root_a = openboxsync_core::startup::initialize_sync_root(
            &store,
            &mounts,
            "box-a",
            "backup_a",
            SyncMode::ActiveTwoWay,
            &root_a_dir,
            None,
        )
        .unwrap();
        let root_clean = openboxsync_core::startup::initialize_sync_root(
            &store,
            &mounts,
            "box-clean",
            "backup_clean",
            SyncMode::ActiveTwoWay,
            &root_clean_dir,
            None,
        )
        .unwrap();

        let del_path = root_a_dir.join("deleted.bin");
        let mod_path = root_a_dir.join("fixed.bin");
        std::fs::write(&del_path, b"old-delete").unwrap();
        std::fs::write(&mod_path, b"old-content-before-fix").unwrap();

        for (rel, sz) in [
            ("deleted.bin", b"old-delete".len() as u64),
            ("fixed.bin", b"old-content-before-fix".len() as u64),
        ] {
            store
                .upsert_rejected_upload(&openboxsync_core::db::NewRejectedUpload {
                    sync_root_id: root_a.id,
                    rel_path: rel.to_string(),
                    item_type: ItemType::File,
                    size: sz,
                    mtime_ns: 1,
                    reason: openboxsync_core::db::UploadRejectionReason::Forbidden,
                    message: "Box upload security filter blocked file (HTTP 403)".to_string(),
                })
                .unwrap();
        }

        let t0 = Utc::now();
        reconcile_alert_incidents_sync(
            &store,
            DaemonPhase::Idle,
            &AuthHealth::Healthy,
            &[],
            None,
            50,
            86_400,
            None,
            true,
            t0,
        );
        let rej_key = AlertIncidentKind::RejectedUploads.root_key(root_a.id);
        assert!(store
            .list_open_alert_incidents()
            .unwrap()
            .iter()
            .any(|i| i.incident_key == rej_key));

        // Delete one rejected file and modify/shrink the other on disk.
        std::fs::remove_file(&del_path).unwrap();
        std::fs::write(&mod_path, b"fixed-short").unwrap();

        let cursor = std::sync::atomic::AtomicUsize::new(0);
        let sweep = sweep_stale_rejected_uploads_detailed_sync_with_cursor(
            &store,
            &state_root,
            200,
            &cursor,
        );
        assert_eq!(sweep.cleared_deleted, 1);
        assert_eq!(
            sweep.cleared_modified_by_root,
            vec![(root_a.id, vec!["fixed.bin".to_string()])]
        );
        assert_eq!(store.count_rejected_uploads().unwrap(), 0);

        // Verify-before-all-clear hold: while targeted retry is pending for `root_a`, its open
        // incident MUST stay open (no premature All Clear), while `root_clean` (which had no open
        // incident) must NOT open a spurious incident even if held.
        let held = HashSet::from([root_a.id, root_clean.id]);
        reconcile_alert_incidents_sync_with_holds(
            &store,
            DaemonPhase::Idle,
            &AuthHealth::Healthy,
            &[],
            None,
            50,
            86_400,
            None,
            true,
            t0 + chrono::Duration::seconds(5),
            &held,
        );
        let open_while_held = store.list_open_alert_incidents().unwrap();
        assert_eq!(open_while_held.len(), 1);
        assert_eq!(open_while_held[0].incident_key, rej_key);

        // Once the targeted retry completes cleanly and releases the hold, the incident resolves!
        reconcile_alert_incidents_sync_with_holds(
            &store,
            DaemonPhase::Idle,
            &AuthHealth::Healthy,
            &[],
            None,
            50,
            86_400,
            None,
            true,
            t0 + chrono::Duration::seconds(10),
            &HashSet::new(),
        );
        assert!(
            store.list_open_alert_incidents().unwrap().is_empty(),
            "releasing the verify-before-all-clear hold with 0 rejections must resolve the incident"
        );
    }
}
