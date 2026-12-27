use crate::daemon::*;
use openboxsync_core::paths::DaemonLaunch;

const DAEMON_SHUTDOWN_TASK_GRACE_TIMEOUT: Duration = Duration::from_secs(15);
const DAEMON_SHUTDOWN_UNMOUNT_TIMEOUT: Duration = Duration::from_secs(10);
const DAEMON_SHUTDOWN_RECLAIM_TIMEOUT: Duration = Duration::from_secs(5);
const DAEMON_SHUTDOWN_TRAY_TIMEOUT: Duration = Duration::from_secs(2);
const DAEMON_SHUTDOWN_TOKEN_RENEWAL_TIMEOUT: Duration = Duration::from_secs(5);

async fn await_background_tasks_with_grace(
    mut tasks: Vec<JoinHandle<()>>,
    grace: Duration,
) -> usize {
    if tasks.is_empty() {
        return 0;
    }
    let deadline = tokio::time::Instant::now() + grace;
    let mut idx = 0usize;
    while idx < tasks.len() {
        if tasks[idx].is_finished() {
            let _ = (&mut tasks[idx]).await;
            idx += 1;
            continue;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, &mut tasks[idx]).await {
            Ok(_) => {
                idx += 1;
            }
            Err(_) => break,
        }
    }
    let mut aborted = 0usize;
    for handle in &tasks[idx..] {
        if !handle.is_finished() {
            handle.abort();
            aborted += 1;
        }
    }
    let reap_deadline = tokio::time::Instant::now() + Duration::from_millis(500);
    for handle in tasks.into_iter().skip(idx) {
        let rem = reap_deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        let _ = tokio::time::timeout(rem, handle).await;
    }
    aborted
}

impl DaemonHandle {
    /// Injects a synthetic mount-table update (primarily for deterministic tests running with
    /// `use_live_mount_table = false`) to exercise automatic drive mount/unmount transitions.
    pub fn notify_mount_table_changed(&self, table: MountTable) {
        {
            let mut guard = self
                .controller
                .given_mounts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *guard = table.clone();
        }
        let _ = self.mount_event_tx.send(table);
    }

    pub fn watched_root_ids(&self) -> Vec<i64> {
        self.controller.watched_root_ids()
    }

    pub fn watched_dir_paths(&self, root_id: i64) -> Vec<PathBuf> {
        self.controller.watched_dir_paths(root_id)
    }

    pub async fn mounted_fuse_root_ids(&self) -> Vec<i64> {
        self.controller.mounted_fuse_root_ids().await
    }

    pub async fn status(&self) -> DaemonStatus {
        self.controller.build_status().await
    }

    /// Forces an immediate adaptive pacing re-evaluation (useful in deterministic tests after
    /// mutating synthetic power/network or clock overrides).
    pub async fn evaluate_pacing_now(&self) {
        let _ = self.controller.evaluate_and_apply_pacing().await;
    }

    /// Returns the live effective `(upload_kbps, download_kbps)` currently configured on the GCRA
    /// `BandwidthLimiter`.
    pub fn effective_bandwidth_limits_kbps(&self) -> (u64, u64) {
        (
            self.controller.bandwidth_limiter.max_upload_bytes_per_sec() / 1024,
            self.controller
                .bandwidth_limiter
                .max_download_bytes_per_sec()
                / 1024,
        )
    }

    pub fn shutdown(&self) {
        self.controller.shutdown_cancel.cancel();
        self.controller.ops.cancel_active_for_shutdown();
        self.controller.executor.resume();
        let _ = self.shutdown_tx.send(true);
    }

    pub fn shutdown_sender(&self) -> watch::Sender<bool> {
        self.shutdown_tx.clone()
    }

    /// Returns `(appimage_path, relaunch_ui)` if an in-place self-upgrade is scheduled to relaunch
    /// upon daemon shutdown.
    pub fn pending_self_update_relaunch(&self) -> Option<(PathBuf, bool)> {
        self.controller
            .pending_self_update_relaunch
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|r| (r.appimage_path.clone(), r.relaunch_ui))
    }

    async fn handle_post_shutdown_self_update_relaunch(&self, relaunch: PendingSelfUpdateRelaunch) {
        let target = DaemonLaunchExecutable {
            program: relaunch.appimage_path.clone(),
            is_appimage: relaunch.install_kind == UpdateInstallKind::LinuxAppImage,
        };
        let launch = DetachedDaemonLaunch {
            state_root: self.controller.paths.root().to_path_buf(),
            api_base_url: self.controller.api_base_url.clone(),
            upload_base_url: self.controller.upload_base_url.clone(),
            no_tray: !self.controller.enable_tray,
            no_notifications: !self.controller.enable_notifications,
        };
        let mut needs_rollback = false;
        let mut failure_reason = String::new();
        match spawn_detached_daemon_with_options(
            &target,
            &launch,
            relaunch.relaunch_ui,
            &self.controller.relaunch_extra_cli_args,
        ) {
            Ok(DaemonLaunch::ByServiceManager) => {
                tracing::info!("the service manager starts the upgraded OpenBoxSync");
            }
            Ok(DaemonLaunch::Process(new_pid)) => {
                // Post-start health check: confirm the upgraded binary binds IPC without crashing.
                // If it exits early or never binds, roll back automatically to `.prev` and
                // relaunch the known-good binary. The first start reads the whole new package,
                // which takes long on a slow or busy disk.
                let mut healthy = false;
                #[cfg_attr(not(unix), allow(unused_variables))]
                for attempt in 0..600u32 {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    if is_socket_alive(&self.socket_path).await {
                        healthy = true;
                        break;
                    }
                    #[cfg(unix)]
                    if attempt >= 2 && !openboxsync_core::updater::is_pid_currently_alive(new_pid) {
                        failure_reason = format!(
                            "upgraded daemon (pid {new_pid}) exited immediately before binding IPC"
                        );
                        break;
                    }
                }
                if healthy {
                    tracing::info!(
                        new_pid,
                        target = %relaunch.appimage_path.display(),
                        install_kind = ?relaunch.install_kind,
                        relaunch_ui = relaunch.relaunch_ui,
                        "relaunched upgraded OpenBoxSync daemon and verified post-start IPC health"
                    );
                } else {
                    needs_rollback = true;
                    // Stop the unhealthy upgraded process and WAIT for it to exit so the rolled-back
                    // daemon never races with it on `run.lock`, `run.sock`, or SQLite.
                    #[cfg(unix)]
                    {
                        openboxsync_core::platform::ask_process_to_end(new_pid);
                        let kill_deadline = Instant::now() + Duration::from_secs(5);
                        let mut sent_sigkill = false;
                        while openboxsync_core::updater::is_pid_currently_alive(new_pid) {
                            if Instant::now() >= kill_deadline {
                                break;
                            }
                            if !sent_sigkill
                                && Instant::now() + Duration::from_secs(2) >= kill_deadline
                            {
                                sent_sigkill = true;
                                // SAFETY: `new_pid` is the unhealthy child process we just launched.
                                unsafe {
                                    libc::kill(new_pid as libc::pid_t, libc::SIGKILL);
                                }
                            }
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                    if failure_reason.is_empty() {
                        failure_reason = format!(
                            "upgraded daemon (pid {new_pid}) did not answer IPC health check within a minute"
                        );
                    }
                }
            }
            Err(err) => {
                needs_rollback = true;
                failure_reason = err.to_string();
            }
        }

        if needs_rollback {
            let rolled_back = rollback_from_prev_binary(&relaunch.appimage_path).unwrap_or(false);
            // Re-acquire `run.lock` while logging the rollback outcome to SQLite, then release
            // BEFORE spawning the rolled-back daemon so SQLite is never written unlocked.
            {
                let _reacquired_lock =
                    openboxsync_core::platform::AdvisoryFileLock::try_acquire_exclusive(
                        &self.controller.paths.run_lock_path(),
                    )
                    .ok()
                    .flatten();
                let _ = self.controller.store.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Warn,
                    category: "self_update_rolled_back".to_string(),
                    sync_root_id: None,
                    box_id: None,
                    rel_path: None,
                    message: format!(
                        "Upgraded binary failed post-start health check ({failure_reason}); {}",
                        if rolled_back {
                            "automatically rolled back to previous working binary"
                        } else {
                            "rollback backup was unavailable"
                        }
                    ),
                    details_json: None,
                });
            }
            tracing::error!(
                reason = %failure_reason,
                target = %relaunch.appimage_path.display(),
                rolled_back,
                "upgraded OpenBoxSync binary failed post-start check"
            );
            if rolled_back {
                let _ = spawn_detached_daemon_with_options(
                    &target,
                    &launch,
                    relaunch.relaunch_ui,
                    &self.controller.relaunch_extra_cli_args,
                );
            }
        }
    }

    pub async fn wait(mut self) {
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let _ = shutdown_rx.wait_for(|v| *v).await;
        self.controller.shutdown_cancel.cancel();
        self.controller.ops.cancel_active_for_shutdown();
        self.controller.executor.resume();
        if let Some(mut monitor) = self.mount_monitor.take() {
            monitor.shutdown();
        }
        let mut wait_for_adoption_cancel = false;
        {
            let guard = self.controller.adoption_job.lock().await;
            if let Some(ref job) = *guard {
                if job.kind == AdoptionJobKind::Scan
                    || !job.mutations_started.load(Ordering::SeqCst)
                {
                    job.cancel.cancel();
                }
                wait_for_adoption_cancel = matches!(job.outcome, AdoptionJobOutcome::Running);
            }
        }
        if wait_for_adoption_cancel {
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                let still_running = {
                    let guard = self.controller.adoption_job.lock().await;
                    guard
                        .as_ref()
                        .is_some_and(|job| matches!(job.outcome, AdoptionJobOutcome::Running))
                };
                if !still_running {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
        let tasks = std::mem::take(&mut self.tasks);
        let aborted_tasks =
            await_background_tasks_with_grace(tasks, DAEMON_SHUTDOWN_TASK_GRACE_TIMEOUT).await;
        if aborted_tasks > 0 {
            tracing::warn!(
                aborted_tasks,
                grace_secs = DAEMON_SHUTDOWN_TASK_GRACE_TIMEOUT.as_secs(),
                "aborted stuck background task(s) after shutdown grace deadline to complete clean unmount and SQLite shutdown"
            );
        }
        if tokio::time::timeout(
            DAEMON_SHUTDOWN_UNMOUNT_TIMEOUT,
            self.controller.mount_manager.unmount_all(),
        )
        .await
        .is_err()
        {
            tracing::warn!(
                timeout_secs = DAEMON_SHUTDOWN_UNMOUNT_TIMEOUT.as_secs(),
                "OnlineOnly FUSE unmount exceeded shutdown timeout; proceeding with clean SQLite shutdown"
            );
        }
        if let Some(hyd) = self.controller.current_hydration().await {
            if tokio::time::timeout(
                DAEMON_SHUTDOWN_RECLAIM_TIMEOUT,
                hyd.reclaim_space_if_pending(),
            )
            .await
            .is_err()
            {
                tracing::warn!(
                    timeout_secs = DAEMON_SHUTDOWN_RECLAIM_TIMEOUT.as_secs(),
                    "pending SQLite space reclaim exceeded shutdown timeout; proceeding with shutdown"
                );
            }
        }
        let tray = {
            let mut guard = self.controller.tray_handle.lock().await;
            guard.take()
        };
        if let Some(handle) = tray {
            let _ = tokio::time::timeout(DAEMON_SHUTDOWN_TRAY_TIMEOUT, handle.shutdown()).await;
        }
        self.controller
            .persist_upload_write_pacing_state(true)
            .await;
        // Flush any rotated OAuth2 tokens that were buffered in memory after a transient disk
        // write error before checking the token-renewal lock and closing SQLite.
        if let Some(auth) = self.controller.current_auth().await {
            let _ = tokio::time::timeout(
                DAEMON_SHUTDOWN_TOKEN_RENEWAL_TIMEOUT,
                auth.flush_unsaved_tokens(),
            )
            .await;
        }
        if !openboxsync_core::auth::oauth2::wait_for_token_renewal(
            &self.controller.paths.oauth_tokens_path(),
            DAEMON_SHUTDOWN_TOKEN_RENEWAL_TIMEOUT,
        )
        .await
        {
            tracing::warn!("stopping while a Box sign-in renewal is still running");
        }
        if self.controller.system_mode {
            if let Ok(metrics_cfg) = self.controller.store.prometheus_metrics_settings() {
                if metrics_cfg.enabled {
                    let target_path = resolve_prometheus_metrics_path(
                        &self.controller.paths,
                        metrics_cfg.output_path.as_deref(),
                    );
                    if let Some(pub_status) = SystemBackupPublicStatus::load_from_path(
                        &self.controller.paths.public_status_path(),
                    ) {
                        let stopped_metrics = render_prometheus_metrics(
                            &pub_status,
                            PrometheusMetricsSnapshotOptions {
                                service_up: false,
                                started_at_unix_secs: Some(self.controller.started_at_unix_secs),
                                recorded_at_unix_secs: Utc::now().timestamp().max(0) as u64,
                            },
                        );
                        let _ = write_prometheus_metrics_atomic(&target_path, &stopped_metrics);
                    }
                }
            }
        }
        if let Err(err) = self
            .controller
            .store
            .mark_daemon_clean_shutdown("graceful_shutdown")
        {
            tracing::warn!(error = %err, "failed to record clean daemon shutdown state");
        }
        openboxsync_core::platform::IpcServerListener::cleanup_endpoint_file(&self.socket_path);
        drop(self.run_lock.take());

        let pending_relaunch = self
            .controller
            .pending_self_update_relaunch
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if self.controller.spawn_relaunch_after_shutdown {
            if let Some(relaunch) = pending_relaunch {
                self.handle_post_shutdown_self_update_relaunch(relaunch)
                    .await;
            }
        }
    }
}

#[cfg(test)]
mod shutdown_grace_tests {
    use super::*;

    #[tokio::test]
    async fn test_await_background_tasks_with_grace_aborts_hung_task_cleanly() {
        let fast_done = Arc::new(AtomicBool::new(false));
        let fast_flag = Arc::clone(&fast_done);
        let fast = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            fast_flag.store(true, Ordering::SeqCst);
        });
        let hung = tokio::spawn(async move {
            std::future::pending::<()>().await;
        });

        let started = Instant::now();
        let aborted =
            await_background_tasks_with_grace(vec![hung, fast], Duration::from_millis(120)).await;
        assert_eq!(aborted, 1, "expected only the hung task to be aborted");
        assert!(
            fast_done.load(Ordering::SeqCst),
            "healthy sibling task should finish cleanly within grace window"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "grace shutdown should complete promptly, took {:?}",
            started.elapsed()
        );
    }
}
