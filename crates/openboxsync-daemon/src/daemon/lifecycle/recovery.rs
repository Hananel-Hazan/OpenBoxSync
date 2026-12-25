use super::compute_active_phase;
use crate::daemon::*;

impl DaemonController {
    async fn apply_clear_circuit_breaker_and_resume(
        &self,
    ) -> Result<String, (&'static str, String)> {
        {
            let mut st = self.state.lock().await;
            if !st.recovery_issues.is_empty() {
                return Err((
                    "recovery_required",
                    format!(
                        "Cannot clear circuit breaker while {} recovery issue(s) remain",
                        st.recovery_issues.len()
                    ),
                ));
            }
            st.last_error = None;
            st.paused = false;
            st.user_paused = false;
            st.phase = compute_active_phase(
                &st.auth_health,
                self.store.is_initialized().unwrap_or(false),
                false,
            );
        }
        let _ = clear_circuit_breaker_report(&self.store);
        self.executor.resume();
        self.ensure_active_roots_watched_if_missing().await;
        let _ = self.sync_online_only_mounts().await;
        self.queue_owed_comparisons().await;
        self.ops.wake();
        self.refresh_tray().await;
        Ok("Cleared circuit breaker and resumed syncing".to_string())
    }

    async fn apply_approve_circuit_breaker_deletes(
        &self,
        sync_root_id: i64,
        cancel: &CancelSignal,
        progress: &SyncProgressCallback,
    ) -> Result<String, (&'static str, String)> {
        {
            let st = self.state.lock().await;
            if !st.recovery_issues.is_empty() {
                return Err((
                    "recovery_required",
                    format!(
                        "Cannot approve bulk delete while {} recovery issue(s) remain",
                        st.recovery_issues.len()
                    ),
                ));
            }
        }
        self.ensure_folder_not_waiting(sync_root_id)?;
        let root = self
            .store
            .get_sync_root(sync_root_id)
            .map_err(|e| ("db_error", e.to_string()))?
            .ok_or(("not_found", format!("Sync root {sync_root_id} not found")))?;
        let engine = self.current_engine().await.ok_or((
            "auth_required",
            "Authentication is required before deleting files on Box".to_string(),
        ))?;

        let mut one_shot_policy = engine.policy().clone();
        one_shot_policy.max_local_deletes_per_batch = usize::MAX;
        let approved_engine = engine.with_policy_override(one_shot_policy);

        {
            let mut st = self.state.lock().await;
            st.last_error = None;
            st.paused = false;
            st.user_paused = false;
            st.phase = DaemonPhase::Syncing;
        }
        self.executor.resume();
        self.refresh_tray().await;

        let existing_cb = load_circuit_breaker_report_for_root(&self.store, sync_root_id);
        let scoped_prefixes: Option<Vec<String>> = existing_cb
            .as_ref()
            .map(|cb| &cb.topmost_missing_prefixes)
            .filter(|pfxs| !pfxs.is_empty() && pfxs.iter().all(|p| !p.trim_matches('/').is_empty()))
            .cloned();

        let run_res = if let Some(prefixes) = scoped_prefixes {
            approved_engine
                .reconcile_local_subtrees_with_hooks(&root, &prefixes, Some(cancel), Some(progress))
                .await
        } else {
            approved_engine
                .reconcile_whole_root_with_hooks(&root, None, Some(cancel), Some(progress))
                .await
                .map(|pass| pass.report)
        };

        match run_res {
            Ok(report) => {
                let _ = clear_circuit_breaker_report_for_root(&self.store, sync_root_id);
                let deleted_count = match &report {
                    SyncRunReport::Completed { remote_deletes, .. } => *remote_deletes,
                    SyncRunReport::CircuitBreakerTripped { .. } => 0,
                };
                let _ = self.store.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Info,
                    category: "circuit_breaker_approved".to_string(),
                    sync_root_id: Some(sync_root_id),
                    box_id: None,
                    rel_path: None,
                    message: format!(
                        "Confirmed bulk deletion on '{}': deleted {deleted_count} item(s) on Box (normal safety guard remains active)",
                        root.name
                    ),
                    details_json: None,
                });
                self.process_sync_report(root.id, report).await;
                let remaining_ids: Vec<i64> = load_circuit_breaker_reports(&self.store)
                    .into_iter()
                    .map(|r| r.sync_root_id)
                    .collect();
                let still_global_pause =
                    crate::daemon::alerts::should_globally_pause_for_circuit_breakers(
                        &self.store,
                        &remaining_ids,
                    );
                {
                    let now_ts = format_utc(Utc::now());
                    let _ = self.store.set_persisted_last_sync_at(&now_ts);
                    let mut st = self.state.lock().await;
                    st.last_sync_at = Some(now_ts);
                    if !st.paused && !still_global_pause {
                        st.phase = compute_active_phase(&st.auth_health, true, false);
                    }
                }
                self.ensure_active_roots_watched_if_missing().await;
                let _ = self.sync_online_only_mounts().await;
                self.reconcile_alert_incidents().await;
                self.queue_owed_comparisons().await;
                self.ops.wake();
                self.refresh_tray().await;
                Ok(format!(
                    "Confirmed bulk deletion completed: moved {deleted_count} item(s) to Box Trash. Normal safety guard remains active."
                ))
            }
            Err(ReconcileError::Cancelled) => {
                if let Some(reason) = self.reconcile_circuit_breaker_state().await {
                    return Ok(format!(
                        "Confirmed bulk deletion interrupted after resolving missing items ({reason}); syncing resumed."
                    ));
                }
                let active_ids: Vec<i64> = load_circuit_breaker_reports(&self.store)
                    .into_iter()
                    .map(|r| r.sync_root_id)
                    .collect();
                let global_pause =
                    crate::daemon::alerts::should_globally_pause_for_circuit_breakers(
                        &self.store,
                        &active_ids,
                    );
                {
                    let mut st = self.state.lock().await;
                    if global_pause {
                        st.phase = DaemonPhase::Error;
                        st.paused = true;
                        if let Some(cb) =
                            load_circuit_breaker_report_for_root(&self.store, sync_root_id)
                        {
                            st.last_error = Some(format!(
                                "Mass deletion circuit breaker tripped ({} deletes > limit {})",
                                cb.detected_file_deletes, cb.limit
                            ));
                        }
                    } else {
                        st.phase = compute_active_phase(&st.auth_health, true, false);
                    }
                }
                if global_pause {
                    self.executor.pause();
                }
                self.refresh_tray().await;
                Err((
                    "cancelled",
                    "Confirmed bulk deletion was interrupted before completion".to_string(),
                ))
            }
            Err(err) => {
                {
                    let mut st = self.state.lock().await;
                    st.phase = DaemonPhase::Error;
                    st.paused = true;
                    st.last_error = Some(format!("Confirmed bulk delete failed: {err}"));
                }
                self.executor.pause();
                self.refresh_tray().await;
                Err(("bulk_delete_failed", err.to_string()))
            }
        }
    }

    async fn apply_restore_circuit_breaker_files(
        &self,
        sync_root_id: i64,
        cancel: &CancelSignal,
        progress: &SyncProgressCallback,
    ) -> Result<String, (&'static str, String)> {
        {
            let st = self.state.lock().await;
            if !st.recovery_issues.is_empty() {
                return Err((
                    "recovery_required",
                    format!(
                        "Cannot restore missing files while {} recovery issue(s) remain",
                        st.recovery_issues.len()
                    ),
                ));
            }
        }
        self.ensure_folder_not_waiting(sync_root_id)?;
        let root = self
            .store
            .get_sync_root(sync_root_id)
            .map_err(|e| ("db_error", e.to_string()))?
            .ok_or(("not_found", format!("Sync root {sync_root_id} not found")))?;
        if root.sync_mode == SyncMode::BackupUploadOnly {
            return Err((
                "unsupported_mode",
                format!(
                    "One-Way Backup folder '{}' never writes to local disk. Use `openboxsync restore --root {} --to <DEST>` to recover files safely, or choose approve/skip.",
                    root.name, root.id
                ),
            ));
        }
        let engine = self.current_engine().await.ok_or((
            "auth_required",
            "Authentication is required before restoring files from Box".to_string(),
        ))?;
        let root_dir = effective_sync_root_path(&root).to_path_buf();
        let mut prefixes: Vec<String> =
            load_circuit_breaker_report_for_root(&self.store, sync_root_id)
                .map(|cb| cb.topmost_missing_prefixes)
                .unwrap_or_default();
        if prefixes.is_empty() {
            // Fallback: discover currently missing tracked paths on disk for this root.
            let store_c = Arc::clone(&self.store);
            let rd_c = root_dir.clone();
            prefixes = tokio::task::spawn_blocking(move || {
                let items = store_c
                    .list_tracked_items_for_root(sync_root_id)
                    .unwrap_or_default();
                let missing: Vec<String> = items
                    .into_iter()
                    .filter(|t| std::fs::symlink_metadata(rd_c.join(&t.rel_path)).is_err())
                    .map(|t| t.rel_path)
                    .collect();
                missing
            })
            .await
            .unwrap_or_default();
        }

        {
            let mut st = self.state.lock().await;
            st.last_error = None;
            st.paused = false;
            st.user_paused = false;
            st.phase = DaemonPhase::Syncing;
        }
        self.executor.resume();
        self.refresh_tray().await;

        // Remove baseline rows ONLY for items missing on disk under each affected prefix so
        // `reconcile_subtree_from_box` treats them as remote-only items to re-download
        // without deleting anything on Box or overwriting surviving local files.
        let mut restored_total = 0usize;
        let mut cancelled = false;
        let mut incomplete_prefix_deselected = false;
        for (idx, prefix) in prefixes.iter().enumerate() {
            if cancel.is_cancelled() {
                cancelled = true;
                break;
            }
            progress(openboxsync_core::reconciler::SyncProgressUpdate {
                detail: format!(
                    "Restoring missing files from Box ({}/{}): {prefix}",
                    idx + 1,
                    prefixes.len()
                ),
                completed: Some(idx + 1),
                total: Some(prefixes.len()),
            });
            incomplete_prefix_deselected = true;
            let store_c = Arc::clone(&self.store);
            let rd_c = root_dir.clone();
            let pfx_c = prefix.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let target_disk = rd_c.join(&pfx_c);
                if std::fs::symlink_metadata(&target_disk).is_err() {
                    let _ = store_c.deselect_subtree(sync_root_id, &pfx_c);
                } else {
                    let tracked_under = store_c
                        .list_tracked_items_under_prefix(sync_root_id, &pfx_c)
                        .unwrap_or_default();
                    for t in tracked_under {
                        if std::fs::symlink_metadata(rd_c.join(&t.rel_path)).is_err() {
                            let _ = store_c.delete_tracked_item(&t.box_id);
                        }
                    }
                }
            })
            .await;
            if cancel.is_cancelled() {
                cancelled = true;
                break;
            }
            match engine.reconcile_subtree_from_box(&root, prefix, true).await {
                Ok(SyncRunReport::Completed { downloads, .. }) => {
                    restored_total += downloads;
                    if cancel.is_cancelled() {
                        cancelled = true;
                        break;
                    }
                    incomplete_prefix_deselected = false;
                }
                Ok(SyncRunReport::CircuitBreakerTripped { .. }) => {
                    if cancel.is_cancelled() {
                        cancelled = true;
                        break;
                    }
                }
                Err(ReconcileError::Cancelled) => {
                    cancelled = true;
                    break;
                }
                Err(err) => {
                    {
                        let mut st = self.state.lock().await;
                        st.phase = DaemonPhase::Error;
                        st.paused = true;
                        st.last_error = Some(format!("Restore from Box failed: {err}"));
                    }
                    self.executor.pause();
                    self.refresh_tray().await;
                    return Err(("restore_failed", err.to_string()));
                }
            }
        }

        if cancelled {
            // Never auto-clear this root's circuit breaker while any missing tracked file
            // still remains un-restored (even if remaining missing count <= limit, because
            // the user requested RESTORE, not Box deletion!). Only reconcile stale state
            // when zero missing tracked files remain for this root.
            let store_chk = Arc::clone(&self.store);
            let root_id_chk = root.id;
            let rd_chk = root_dir.clone();
            let pfxs_chk = prefixes.clone();
            let has_remaining_missing = tokio::task::spawn_blocking(move || {
                let Ok(base_ignore) = store_chk.load_root_ignore_filter(root_id_chk, &rd_chk)
                else {
                    return true;
                };
                store_chk
                    .count_missing_non_ignored_tracked_files_capped(
                        root_id_chk,
                        &rd_chk,
                        &pfxs_chk,
                        &base_ignore,
                        1,
                    )
                    .map(|c| c > 0)
                    .unwrap_or(true)
            })
            .await
            .unwrap_or(true);

            if !incomplete_prefix_deselected && !has_remaining_missing {
                if let Some(reason) = self.reconcile_circuit_breaker_state().await {
                    return Ok(format!(
                        "Restore from Box interrupted after resolving missing items ({reason}); syncing resumed."
                    ));
                }
            }
            let active_ids: Vec<i64> = load_circuit_breaker_reports(&self.store)
                .into_iter()
                .map(|r| r.sync_root_id)
                .collect();
            let global_pause = crate::daemon::alerts::should_globally_pause_for_circuit_breakers(
                &self.store,
                &active_ids,
            );
            {
                let mut st = self.state.lock().await;
                if global_pause {
                    st.phase = DaemonPhase::Error;
                    st.paused = true;
                    if let Some(cb) =
                        load_circuit_breaker_report_for_root(&self.store, sync_root_id)
                    {
                        st.last_error = Some(format!(
                            "Mass deletion circuit breaker tripped ({} deletes > limit {})",
                            cb.detected_file_deletes, cb.limit
                        ));
                    }
                } else {
                    st.phase = compute_active_phase(&st.auth_health, true, false);
                }
            }
            if global_pause {
                self.executor.pause();
            }
            self.refresh_tray().await;
            return Err((
                "cancelled",
                "Restore from Box was interrupted before completion".to_string(),
            ));
        }

        let _ = clear_circuit_breaker_report_for_root(&self.store, sync_root_id);
        let _ = self.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Info,
            category: "circuit_breaker_restored".to_string(),
            sync_root_id: Some(sync_root_id),
            box_id: None,
            rel_path: prefixes.first().cloned(),
            message: format!(
                "Restored {restored_total} missing file(s) from Box into '{}'; nothing was deleted on Box",
                root.name
            ),
            details_json: None,
        });
        let remaining_ids: Vec<i64> = load_circuit_breaker_reports(&self.store)
            .into_iter()
            .map(|r| r.sync_root_id)
            .collect();
        let still_global_pause = crate::daemon::alerts::should_globally_pause_for_circuit_breakers(
            &self.store,
            &remaining_ids,
        );
        {
            let now_ts = format_utc(Utc::now());
            let _ = self.store.set_persisted_last_sync_at(&now_ts);
            let mut st = self.state.lock().await;
            st.last_sync_at = Some(now_ts);
            if still_global_pause {
                st.paused = true;
                st.phase = DaemonPhase::Error;
                if let Some(first_cb) = load_circuit_breaker_reports(&self.store).into_iter().next()
                {
                    st.last_error = Some(format!(
                        "Mass deletion circuit breaker tripped ({} deletes > limit {})",
                        first_cb.detected_file_deletes, first_cb.limit
                    ));
                }
            } else if !st.paused {
                st.phase = compute_active_phase(&st.auth_health, true, false);
            }
        }
        if still_global_pause {
            self.executor.pause();
        }
        for prefix in &prefixes {
            self.sync_watcher_root_watch_subtree_async(sync_root_id, prefix)
                .await;
        }
        let _ = self.sync_online_only_mounts().await;
        self.reconcile_alert_incidents().await;
        if !still_global_pause {
            self.queue_owed_comparisons().await;
            self.ops.wake();
        }
        self.refresh_tray().await;
        Ok(format!(
            "Restored {restored_total} missing file(s) from Box; nothing was deleted on Box."
        ))
    }

    async fn apply_skip_circuit_breaker_paths(
        &self,
        sync_root_id: i64,
    ) -> Result<String, (&'static str, String)> {
        {
            let st = self.state.lock().await;
            if !st.recovery_issues.is_empty() {
                return Err((
                    "recovery_required",
                    format!(
                        "Cannot skip missing folders while {} recovery issue(s) remain",
                        st.recovery_issues.len()
                    ),
                ));
            }
        }
        self.ensure_folder_not_waiting(sync_root_id)?;
        let root = self
            .store
            .get_sync_root(sync_root_id)
            .map_err(|e| ("db_error", e.to_string()))?
            .ok_or(("not_found", format!("Sync root {sync_root_id} not found")))?;
        let prefixes: Vec<String> = load_circuit_breaker_report_for_root(&self.store, sync_root_id)
            .map(|cb| cb.topmost_missing_prefixes)
            .unwrap_or_default();
        if prefixes.is_empty() {
            return Err((
                "no_circuit_breaker_paths",
                "No pending bulk-deletion paths found to skip".to_string(),
            ));
        }

        let mut skipped_items_total = 0usize;
        for prefix in &prefixes {
            let norm = normalize_rel_path(prefix);
            if norm.is_empty() {
                continue;
            }
            if let Ok(Some(tracked)) = self.store.get_tracked_item_by_rel_path(sync_root_id, &norm)
            {
                let _ = self.store.add_exclusion_rule(
                    sync_root_id,
                    ExclusionRuleType::BoxItemId,
                    &tracked.box_id,
                );
            }
            let _ = self
                .store
                .add_exclusion_rule(sync_root_id, ExclusionRuleType::RelPath, &norm);
            if let Ok(rep) = self.store.deselect_subtree(sync_root_id, &norm) {
                skipped_items_total += rep.deleted_items;
            }
        }

        let _ = clear_circuit_breaker_report_for_root(&self.store, sync_root_id);
        let remaining_ids: Vec<i64> = load_circuit_breaker_reports(&self.store)
            .into_iter()
            .map(|r| r.sync_root_id)
            .collect();
        let still_global_pause = crate::daemon::alerts::should_globally_pause_for_circuit_breakers(
            &self.store,
            &remaining_ids,
        );
        {
            let mut st = self.state.lock().await;
            if !still_global_pause {
                st.last_error = None;
                st.paused = false;
                st.user_paused = false;
                st.phase = compute_active_phase(
                    &st.auth_health,
                    self.store.is_initialized().unwrap_or(false),
                    false,
                );
            }
        }
        let _ = self.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Info,
            category: "circuit_breaker_skipped".to_string(),
            sync_root_id: Some(sync_root_id),
            box_id: None,
            rel_path: prefixes.first().cloned(),
            message: format!(
                "Kept {} missing path(s) safe on Box and excluded them locally in '{}' ({skipped_items_total} tracked row(s) cleared)",
                prefixes.len(),
                root.name
            ),
            details_json: None,
        });
        if !still_global_pause {
            self.executor.resume();
        }
        self.sync_watcher_root_unwatch_async(sync_root_id).await;
        let _ = self.sync_online_only_mounts().await;
        self.reconcile_alert_incidents().await;
        self.queue_owed_comparisons().await;
        self.ops.wake();
        self.refresh_tray().await;
        Ok(format!(
            "Kept {} folder(s)/file(s) safe on Box and skipped them on this PC.",
            prefixes.len()
        ))
    }

    async fn revalidate_after_recovery_action(
        &self,
        mount_table: MountTable,
    ) -> Result<String, (&'static str, String)> {
        let _one_at_a_time = self.folder_check.lock().await;
        let mut fresh_env = self.env.clone();
        fresh_env.mount_table = mount_table;
        fresh_env.now = Utc::now();
        fresh_env.now_system = std::time::SystemTime::now();

        let auth_opt = self.current_auth().await;
        let engine_opt = self.current_engine().await;
        let aborter_ref = engine_opt
            .as_ref()
            .map(|e| &e.client as &dyn openboxsync_core::startup::UploadSessionAborter);
        let report =
            StartupValidator::validate(&self.store, &fresh_env, auth_opt.as_deref(), aborter_ref)
                .await
                .map_err(|e| ("validation_failed", e.to_string()))?;

        // Empty unless the others can go on.
        let still_waiting = tell_about_waiting(&report.waiting_folders).text;
        let all_connected = report.waiting_folders.is_empty();
        self.hold_folders(report.waiting_folders, &fresh_env.mount_table)
            .await;

        let msg = match report.mode {
            StartupMode::Ready => {
                let (active_cbs, _) = self
                    .sweep_and_partition_circuit_breakers("recovery check")
                    .await;
                let active_ids: Vec<i64> = active_cbs
                    .iter()
                    .map(|(cb, _, _)| cb.sync_root_id)
                    .collect();
                let global_cb_pause =
                    crate::daemon::alerts::should_globally_pause_for_circuit_breakers(
                        &self.store,
                        &active_ids,
                    );
                let user_paused = {
                    let mut st = self.state.lock().await;
                    st.recovery_issues.clear();
                    st.auth_health = report.auth_health.clone();
                    if global_cb_pause {
                        if let Some((cb, _, eff_limit)) = active_cbs.first() {
                            st.paused = true;
                            st.phase = DaemonPhase::Error;
                            st.last_error = Some(format!(
                                "Mass deletion circuit breaker tripped ({} deletes > limit {})",
                                cb.detected_file_deletes, eff_limit
                            ));
                        }
                    } else {
                        st.paused = st.user_paused;
                        st.last_error = None;
                        st.phase = compute_active_phase(&report.auth_health, true, st.paused);
                    }
                    st.user_paused
                };
                if !global_cb_pause && !user_paused {
                    self.executor.resume();
                } else {
                    self.executor.pause();
                }
                self.sync_watcher_from_store_async().await;
                let _ = self.sync_online_only_mounts().await;
                self.reconcile_alert_incidents().await;
                if !global_cb_pause {
                    self.queue_owed_comparisons().await;
                    self.ops.wake();
                    if user_paused {
                        "All recovery checks passed; syncing stays paused until you resume it"
                            .to_string()
                    } else if !all_connected {
                        still_waiting
                    } else if active_cbs.is_empty() {
                        "All recovery checks passed; syncing resumed".to_string()
                    } else {
                        format!(
                            "Drive checks passed; healthy folders resumed while {} folder(s) remain paused for mass-deletion review",
                            active_cbs.len()
                        )
                    }
                } else {
                    "Drive checks passed, but syncing remains paused for pending mass-deletion review".to_string()
                }
            }
            StartupMode::PausedNeedsRecovery(issues) => {
                let waiting_only = is_waiting_for_drive_only(&issues);
                let waiting_mounts = format_waiting_mount_points(&issues);
                let count = issues.len();
                {
                    let mut st = self.state.lock().await;
                    st.recovery_issues = issues;
                    st.paused = true;
                    st.phase = if waiting_only {
                        DaemonPhase::WaitingForDrive
                    } else {
                        DaemonPhase::PausedNeedsRecovery
                    };
                }
                self.mount_manager.unmount_all_temporary().await;
                if waiting_only {
                    let label = if waiting_mounts.is_empty() {
                        "sync drive".to_string()
                    } else {
                        waiting_mounts.join(", ")
                    };
                    format!("Still waiting for {label} to be mounted; syncing will resume automatically once connected")
                } else {
                    format!("Recovery action applied; {count} issue(s) still require attention")
                }
            }
            StartupMode::NeedsFirstRunSetup => {
                {
                    let mut st = self.state.lock().await;
                    st.recovery_issues.clear();
                    st.paused = false;
                    st.user_paused = false;
                    st.phase = DaemonPhase::NeedsFirstRunSetup;
                }
                "First-run setup is required".to_string()
            }
        };

        self.refresh_tray().await;
        Ok(msg)
    }

    pub(in crate::daemon) async fn apply_recovery(
        &self,
        action: RecoveryAction,
        cancel: &CancelSignal,
        progress: &SyncProgressCallback,
    ) -> Result<String, (&'static str, String)> {
        let mount_table = self.current_mount_table();

        match action {
            RecoveryAction::AcceptNewMachineId => {
                self.store
                    .set_machine_id(&self.env.machine_id)
                    .map_err(|e| ("db_error", e.to_string()))?;
                refresh_healthy_roots_for_new_machine(&self.store, &mount_table)
                    .map_err(|e| ("recovery_failed", e.to_string()))?;
            }
            RecoveryAction::RelinkRoot { root_id, new_path } => {
                relink_or_recreate_root_marker(
                    &self.store,
                    &mount_table,
                    &self.paths,
                    root_id,
                    Some(Path::new(new_path.trim())),
                )
                .map_err(|e| ("relink_failed", e.to_string()))?;
            }
            RecoveryAction::RecreateRootMarker { root_id } => {
                relink_or_recreate_root_marker(
                    &self.store,
                    &mount_table,
                    &self.paths,
                    root_id,
                    None,
                )
                .map_err(|e| ("recreate_marker_failed", e.to_string()))?;
            }
            RecoveryAction::DisableRoot { root_id } => {
                let _ = self.mount_manager.unmount_root(root_id).await;
                self.store
                    .set_sync_root_enabled(root_id, false)
                    .map_err(|e| ("db_error", e.to_string()))?;
            }
            RecoveryAction::Revalidate => {}
            RecoveryAction::ClearCircuitBreakerAndResume => {
                return self.apply_clear_circuit_breaker_and_resume().await;
            }
            RecoveryAction::ApproveCircuitBreakerDeletes { sync_root_id } => {
                return self
                    .apply_approve_circuit_breaker_deletes(sync_root_id, cancel, progress)
                    .await;
            }
            RecoveryAction::RestoreCircuitBreakerFiles { sync_root_id } => {
                return self
                    .apply_restore_circuit_breaker_files(sync_root_id, cancel, progress)
                    .await;
            }
            RecoveryAction::SkipCircuitBreakerPaths { sync_root_id } => {
                return self.apply_skip_circuit_breaker_paths(sync_root_id).await;
            }
        }

        self.revalidate_after_recovery_action(mount_table).await
    }

    pub(in crate::daemon) fn allow_standalone_self_update(&self) -> bool {
        self.system_mode || cfg!(windows) || !self.enable_tray
    }

    pub(in crate::daemon) fn effective_update_install_kind(
        &self,
        explicit_override: Option<&Path>,
    ) -> UpdateInstallKind {
        let override_path = explicit_override.or(self.appimage_path_override.as_deref());
        resolve_self_update_target(override_path, self.allow_standalone_self_update())
            .map(|(_, kind)| kind)
            .unwrap_or_else(|| UpdateInstallKind::for_target_path(override_path))
    }

    pub(in crate::daemon) async fn run_periodic_update_check_if_due(&self) {
        if !is_periodic_update_check_due(
            &self.store,
            Utc::now(),
            self.updater_config.check_interval,
        ) {
            return;
        }
        let install_kind = self.effective_update_install_kind(None);
        match check_for_updates_for_kind(
            &self.store,
            &self.updater_config,
            &self.current_version,
            self.appimage_path_override.as_deref(),
            install_kind,
            false,
        )
        .await
        {
            Ok(dto) => {
                self.refresh_tray().await;
                if dto.update_available {
                    if let Some(ref rel) = dto.available_release {
                        let already_notified = self
                            .store
                            .get_meta(META_UPDATE_LAST_NOTIFIED_VERSION)
                            .ok()
                            .flatten()
                            .is_some_and(|v| v == rel.version);
                        if !already_notified {
                            let _ = self
                                .store
                                .set_meta(META_UPDATE_LAST_NOTIFIED_VERSION, &rel.version);
                            self.notifier
                                .notify(
                                    &format!("OpenBoxSync v{} Available", rel.version),
                                    "Open OpenBoxSync to review release highlights and upgrade when ready.",
                                    NotificationUrgency::Normal,
                                )
                                .await;
                        }
                    }
                }
            }
            Err(err) => {
                tracing::debug!(error = %err, "periodic GitHub release check skipped/failed");
            }
        }
    }

    pub(in crate::daemon) async fn apply_self_update(
        &self,
        relaunch_ui: bool,
        appimage_override_arg: Option<&str>,
    ) -> Result<IpcPayload, (&'static str, String)> {
        let explicit_override = appimage_override_arg
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| self.appimage_path_override.clone());
        let Some((target_binary, install_kind)) = resolve_self_update_target(
            explicit_override.as_deref(),
            self.allow_standalone_self_update(),
        ) else {
            return Err((
                "appimage_not_found",
                "Could not locate an installed OpenBoxSync binary to update in place. Launch from an AppImage/portable install or pass --binary-path <FILE>.".to_string(),
            ));
        };

        if self
            .self_update_in_progress
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err((
                "update_in_progress",
                "An OpenBoxSync upgrade is already in progress.".to_string(),
            ));
        }

        struct SelfUpdateGuard {
            flag: Arc<AtomicBool>,
            exec: TwoLaneExecutor,
            resume_on_drop: bool,
        }
        impl Drop for SelfUpdateGuard {
            fn drop(&mut self) {
                self.flag.store(false, Ordering::Release);
                if self.resume_on_drop {
                    self.exec.resume();
                }
            }
        }
        let was_paused = {
            let st = self.state.lock().await;
            st.user_paused || st.pacing_paused
        };
        self.executor.pause();
        let mut update_guard = SelfUpdateGuard {
            flag: Arc::clone(&self.self_update_in_progress),
            exec: self.executor.clone(),
            resume_on_drop: !was_paused,
        };

        // Ensure no active OnlineOnly staging file is currently mid-upload or active transfer in flight.
        if let Some(hyd) = self.current_hydration().await {
            if tokio::time::timeout(
                Duration::from_secs(5),
                hyd.wait_for_active_uploads(Some(&self.shutdown_cancel)),
            )
            .await
            .is_err()
            {
                return Err((
                    "transfers_in_flight",
                    "Please wait for active Online-Only file uploads to finish before upgrading."
                        .to_string(),
                ));
            }
        }
        let metrics = self.executor.metrics();
        if metrics.fast_in_flight + metrics.heavy_in_flight > 0 {
            return Err((
                "transfers_in_flight",
                "Please wait for active file transfers to finish before restarting for an upgrade."
                    .to_string(),
            ));
        }

        let status = check_for_updates_for_kind(
            &self.store,
            &self.updater_config,
            &self.current_version,
            Some(&target_binary),
            install_kind,
            true,
        )
        .await
        .map_err(|e| ("update_check_failed", e.to_string()))?;

        let Some(release) = status.available_release.filter(|_| status.update_available) else {
            return Err((
                "already_up_to_date",
                format!(
                    "OpenBoxSync v{} is already up to date.",
                    status.current_version
                ),
            ));
        };

        let recheck_metrics = self.executor.metrics();
        if recheck_metrics.fast_in_flight + recheck_metrics.heavy_in_flight > 0 {
            return Err((
                "transfers_in_flight",
                "A file transfer started while checking for updates — please retry once transfers finish."
                    .to_string(),
            ));
        }

        let outcome = download_verify_and_swap_binary(
            &self.updater_config,
            &release,
            &self.current_version,
            &target_binary,
            install_kind,
        )
        .await
        .map_err(|e| ("update_failed", e.to_string()))?;

        update_guard.resume_on_drop = false;
        let _ = self.store.set_meta(
            META_PENDING_UPGRADE_COMPLETE_NOTICE,
            &format!("{}->{}", outcome.old_version, outcome.new_version),
        );

        if skipped_update_version(&self.store)
            .ok()
            .flatten()
            .is_some_and(|v| v == outcome.new_version)
        {
            let _ = set_skipped_update_version(&self.store, None);
        }

        let _ = self.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Info,
            category: "self_update_applied".to_string(),
            sync_root_id: None,
            box_id: None,
            rel_path: None,
            message: format!(
                "Verified SHA-256 ({}) and upgraded AppImage in place: v{} -> v{} ({})",
                &outcome.sha256_hex[..12],
                outcome.old_version,
                outcome.new_version,
                outcome.appimage_path.display()
            ),
            details_json: None,
        });

        let ui_currently_open = is_ui_instance_running(self.paths.root());
        let effective_relaunch_ui = (relaunch_ui || ui_currently_open) && !self.system_mode;
        if effective_relaunch_ui {
            let _ = self.store.set_meta(META_PENDING_UPGRADE_RELAUNCH_UI, "1");
        }
        if ui_currently_open && !relaunch_ui {
            let _ = send_ui_activation_signal(
                self.paths.root(),
                &UiActivationSignal {
                    quit_for_upgrade: true,
                    ..Default::default()
                },
            );
        }

        {
            let mut guard = self
                .pending_self_update_relaunch
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *guard = Some(PendingSelfUpdateRelaunch {
                appimage_path: outcome.appimage_path.clone(),
                install_kind,
                relaunch_ui: effective_relaunch_ui,
            });
        }

        // Trigger graceful shutdown on a short post-response delay so the IPC response flushes
        // over `run.sock` before the listener closes and FUSE mounts unmount cleanly.
        let shutdown_tx = self.shutdown_tx.clone();
        let ops = Arc::clone(&self.ops);
        let exec = self.executor.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(75)).await;
            ops.cancel_active_for_shutdown();
            exec.resume();
            let _ = shutdown_tx.send(true);
        });

        Ok(IpcPayload::SelfUpdateApplied {
            old_version: outcome.old_version,
            new_version: outcome.new_version,
            appimage_path: outcome.appimage_path.display().to_string(),
            restarting_daemon: true,
        })
    }
}
