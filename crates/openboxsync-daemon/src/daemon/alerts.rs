use super::lifecycle::compute_active_phase;
use super::*;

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
        let src_path = root_dir.join(&notice.from_rel_path);
        if !src_path.is_file() {
            return Err((
                "source_missing",
                format!(
                    "Original file '{}' is no longer present on disk.",
                    src_path.display()
                ),
            ));
        }

        let chosen_rel = pick_non_colliding_copy_rel_path(&root_dir, &notice.to_rel_path);
        let dst_path = root_dir.join(&chosen_rel);
        {
            let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            guard.suppress_root(root.id, Duration::from_millis(600));
        }
        if let Some(parent) = dst_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| ("io_error", e.to_string()))?;
        }
        std::fs::copy(&src_path, &dst_path).map_err(|e| ("io_error", e.to_string()))?;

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

    pub(super) async fn evaluate_circuit_breaker_async(&self) -> CircuitBreakerValidity {
        let store = Arc::clone(&self.store);
        let default_limit = self.reconcile_policy.max_local_deletes_per_batch;
        tokio::task::spawn_blocking(move || {
            evaluate_persisted_circuit_breaker(&store, default_limit)
        })
        .await
        .unwrap_or(CircuitBreakerValidity::None)
    }

    /// Re-evaluates any persisted mass-deletion circuit breaker against current roots, deletion
    /// policies, ignore rules, and disk state. Automatically clears outdated pauses and resumes
    /// syncing when the daemon was paused solely for that stale safety stop.
    pub(super) async fn reconcile_circuit_breaker_state(&self) -> Option<String> {
        let CircuitBreakerValidity::Stale { report, reason } =
            self.evaluate_circuit_breaker_async().await
        else {
            return None;
        };
        let _ = clear_circuit_breaker_report(&self.store);
        tracing::info!(
            root_id = report.sync_root_id,
            root = %report.root_name,
            reason = %reason,
            "automatically cleared outdated mass-deletion safety pause"
        );
        let _ = self.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Info,
            category: "circuit_breaker_auto_cleared".to_string(),
            sync_root_id: Some(report.sync_root_id),
            box_id: None,
            rel_path: None,
            message: format!("Cleared outdated safety pause: {reason}"),
            details_json: None,
        });
        let unpaused = {
            let mut st = self.state.lock().await;
            if !st.user_paused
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
            self.ops.wake();
            self.refresh_tray().await;
        }
        Some(reason)
    }

    pub(super) async fn record_sync_error(&self, err_msg: String) {
        {
            let mut st = self.state.lock().await;
            st.last_error = Some(err_msg);
            if !st.paused && st.recovery_issues.is_empty() {
                st.phase = DaemonPhase::Error;
            }
        }
        self.refresh_tray().await;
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
                ..
            } => {
                if downloads > 0
                    || local_moves > 0
                    || local_deletes > 0
                    || read_only_preserved > 0
                    || read_only_restored > 0
                {
                    let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
                    guard.suppress_root(root_id, Duration::from_secs(2));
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
                actions_executed
            }
            SyncRunReport::CircuitBreakerTripped {
                detected_file_deletes,
                limit,
                ..
            } => {
                tracing::error!(
                    root_id,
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
                            "Blocked {detected_file_deletes} local deletions (limit {limit}). Review before resuming."
                        ),
                        NotificationUrgency::Critical,
                    )
                    .await;
                0
            }
        }
    }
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
