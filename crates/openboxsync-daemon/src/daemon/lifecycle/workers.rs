use super::boot::resolve_ui_binary_path;
use super::{compute_active_phase, load_exclusions_by_root};
use crate::daemon::ipc_handlers::ADOPTION_PREVIEW_CACHE_TTL;
use crate::daemon::*;

/// The folders are looked at once a minute.
const TICKS_BETWEEN_FOLDER_CHECKS: u32 = 12;

/// Not in the busy first minutes.
const FIRST_SAFE_COPY_CHECK: Duration = Duration::from_secs(5 * 60);
const SAFE_COPY_CHECK_INTERVAL: Duration = Duration::from_secs(10 * 60);

pub(super) struct WorkerSpawnInputs {
    pub(super) shutdown_rx: watch::Receiver<bool>,
    pub(super) trigger_rx: mpsc::UnboundedReceiver<WatchTrigger>,
}

async fn spawn_tray_worker(
    controller: &Arc<DaemonController>,
    enable_tray: bool,
    mut tray_shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    let (tray_cmd_tx, mut tray_cmd_rx) = mpsc::unbounded_channel::<TrayCommand>();
    if enable_tray {
        let initial_snap = controller.build_tray_snapshot().await;
        if let Some(handle) = spawn_tray(initial_snap, tray_cmd_tx, None).await {
            let mut guard = controller.tray_handle.lock().await;
            *guard = Some(handle);
        }
    }

    let ctrl_for_tray = Arc::clone(controller);
    tokio::spawn(async move {
        let mut progress_tick = tokio::time::interval(Duration::from_secs(3));
        progress_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        progress_tick.tick().await; // consume immediate first tick
        loop {
            tokio::select! {
                _ = tray_shutdown.changed() => {
                    if *tray_shutdown.borrow() {
                        break;
                    }
                }
                _ = progress_tick.tick() => {
                    let metrics = ctrl_for_tray.executor.metrics();
                    if metrics.fast_in_flight > 0 || metrics.heavy_in_flight > 0 {
                        ctrl_for_tray.refresh_tray().await;
                    }
                }
                maybe_cmd = tray_cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else {
                        break;
                    };
                    ctrl_for_tray.handle_tray_command(cmd).await;
                }
            }
        }
    })
}

fn spawn_update_checker_worker(
    controller: &Arc<DaemonController>,
    config: &DaemonConfig,
    mut updates_shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    let ctrl_for_updates = Arc::clone(controller);
    let initial_delay = config.initial_update_check_delay;
    let wake_tick = config
        .updater_config
        .check_interval
        .min(Duration::from_secs(1800))
        .max(Duration::from_millis(200));
    tokio::spawn(async move {
        tokio::select! {
            _ = updates_shutdown.changed() => {
                if *updates_shutdown.borrow() {
                    return;
                }
            }
            _ = tokio::time::sleep(initial_delay) => {}
        }
        tokio::select! {
            _ = updates_shutdown.wait_for(|v| *v) => return,
            _ = ctrl_for_updates.run_periodic_update_check_if_due() => {}
        }

        let mut interval = tokio::time::interval(wake_tick);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        loop {
            tokio::select! {
                _ = updates_shutdown.changed() => {
                    if *updates_shutdown.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    tokio::select! {
                        _ = updates_shutdown.wait_for(|v| *v) => break,
                        _ = ctrl_for_updates.run_periodic_update_check_if_due() => {}
                    }
                }
            }
        }
    })
}

async fn run_startup_alert_and_rejection_hygiene(controller: &Arc<DaemonController>) {
    // Resolve any prior `daemon_unreachable` watchdog incident on clean boot and reconcile startup
    // rejection state before the operation coordinator claims its first job.
    let store_boot = Arc::clone(&controller.store);
    let cleared_waf_roots = tokio::task::spawn_blocking(move || {
        let now = Utc::now();
        let _ = store_boot.resolve_alert_incident(
            &AlertIncidentKind::DaemonUnreachable.global_key(),
            now,
        );
        if let Ok(pruned) = store_boot.prune_ignored_rejected_uploads_all_roots() {
            if pruned > 0 {
                tracing::info!(
                    pruned,
                    "pruned stale rejected upload record(s) matched by active ignore rules on startup"
                );
            }
        }
        if let Ok(sanitized) = store_boot.sanitize_legacy_html_rejected_uploads() {
            if sanitized > 0 {
                tracing::info!(
                    sanitized,
                    "sanitized legacy raw-HTML 403 WAF message(s) in rejected_uploads on startup"
                );
            }
        }
        let cleared_waf = store_boot
            .clear_legacy_waf_rejections_for_safemap_roots()
            .unwrap_or_default();
        if let Ok(cleared_quiet) = store_boot.clear_legacy_auto_quiet_incidents(now) {
            if cleared_quiet > 0 {
                tracing::info!(
                    cleared_quiet,
                    "cleared legacy auto-quiet flag on open alert incident(s) so daily reminders resume until resolved or acknowledged"
                );
            }
        }
        cleared_waf
    })
    .await
    .unwrap_or_default();

    if !cleared_waf_roots.is_empty() {
        for (root_id, rel_paths) in &cleared_waf_roots {
            tracing::info!(
                root_id,
                cleared = rel_paths.len(),
                "cleared pre-existing unwrapped Box security-filter skip(s) on SafeMap backup root; queueing immediate targeted retry"
            );
        }
        controller
            .schedule_cleared_rejection_retries(
                cleared_waf_roots,
                "startup_waf_safemap_upgrade",
                false,
            )
            .await;
    }
}

async fn spawn_alert_dispatcher_worker(
    controller: &Arc<DaemonController>,
    config: &DaemonConfig,
    mut alerts_shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    controller.reconcile_alert_incidents().await;

    let ctrl_for_alerts = Arc::clone(controller);
    let dispatch_tick = config
        .alert_dispatch_interval
        .max(Duration::from_millis(25));
    let sla_check_every = if dispatch_tick < Duration::from_secs(2) {
        dispatch_tick
    } else {
        Duration::from_secs(300)
    };
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(dispatch_tick);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        let mut last_sla_check = Instant::now();
        loop {
            tokio::select! {
                _ = alerts_shutdown.changed() => {
                    if *alerts_shutdown.borrow() {
                        break;
                    }
                }
                _ = ctrl_for_alerts.alert_wake.notified() => {
                    ctrl_for_alerts.run_alert_dispatch_tick().await;
                }
                _ = interval.tick() => {
                    if last_sla_check.elapsed() >= sla_check_every {
                        last_sla_check = Instant::now();
                        // Bounded mount-marker-safe stale rejection sweep (`O(1)` no-op with 0
                        // filesystem syscalls when `rejected_uploads` is empty) so deleted or
                        // fixed files auto-resolve stale alerts without waiting for a full scan.
                        let store_sweep = Arc::clone(&ctrl_for_alerts.store);
                        let state_root_sweep = ctrl_for_alerts.paths.root().to_path_buf();
                        let sweep_report = tokio::task::spawn_blocking(move || {
                            crate::daemon::alerts::sweep_stale_rejected_uploads_detailed_sync(
                                &store_sweep,
                                &state_root_sweep,
                                crate::daemon::alerts::STALE_REJECTED_UPLOAD_SWEEP_MAX_STATS_PER_TICK,
                            )
                        })
                        .await
                        .unwrap_or_default();
                        let to_retry = ctrl_for_alerts
                            .store
                            .take_skipped_paths_to_retry(Utc::now())
                            .unwrap_or_default();
                        ctrl_for_alerts
                            .schedule_cleared_rejection_retries(to_retry, "could_not_be_read", false)
                            .await;
                        let swept_rejected = sweep_report.total_cleared();
                        if !sweep_report.cleared_modified_by_root.is_empty() {
                            ctrl_for_alerts
                                .schedule_cleared_rejection_retries(
                                    sweep_report.cleared_modified_by_root,
                                    "modified_rejected_file_detected",
                                    false,
                                )
                                .await;
                        }
                        if swept_rejected > 0 {
                            tracing::info!(
                                swept_rejected,
                                cleared_deleted = sweep_report.cleared_deleted,
                                "cleared stale rejected upload record(s) on periodic sweep"
                            );
                        }
                        // When a multi-hour or multi-day backup is actively running (or when
                        // stale rejected uploads were just swept), reconcile full alert
                        // incidents on the 5-minute SLA cadence so admins are alerted/cleared
                        // promptly instead of waiting days for the full root scan to finish.
                        if ctrl_for_alerts.ops.status_snapshot().0.is_some() {
                            ctrl_for_alerts.reconcile_alert_incidents().await;
                            let store_trim = Arc::clone(&ctrl_for_alerts.store);
                            let _ = tokio::task::spawn_blocking(move || {
                                openboxsync_core::reconciler::maybe_periodic_active_memory_trim(
                                    &store_trim,
                                );
                            })
                            .await;
                        } else if swept_rejected > 0 {
                            ctrl_for_alerts.reconcile_alert_incidents().await;
                        } else {
                            ctrl_for_alerts.check_backup_sla_overdue().await;
                        }
                        // Periodically check the 24h Box account limits cache (at most once
                        // per hour in-memory; `ensure_user_limits_cached` makes 0 API calls
                        // while fresh) so long-running or initially-offline daemons stay current.
                        ctrl_for_alerts.maybe_periodic_user_limits_refresh();
                        ctrl_for_alerts.check_own_records().await;
                    }
                    ctrl_for_alerts.run_alert_dispatch_tick().await;
                }
            }
        }
    })
}

pub(super) async fn spawn_background_workers(
    controller: &Arc<DaemonController>,
    config: &DaemonConfig,
    inputs: WorkerSpawnInputs,
) -> (
    Vec<JoinHandle<()>>,
    mpsc::UnboundedSender<MountTable>,
    Option<MountTableMonitor>,
) {
    let WorkerSpawnInputs {
        shutdown_rx,
        mut trigger_rx,
    } = inputs;
    let mut tasks = Vec::new();

    // 2. StatusNotifierItem system tray (never pass SQLite `store` into live D-Bus `AboutToShow`;
    //    skip spawning the 3s progress ticker task completely when `!enable_tray` / headless).
    if config.enable_tray {
        tasks.push(spawn_tray_worker(controller, true, shutdown_rx.clone()).await);
    }

    // 3. Debounced inotify watcher consumer (persists & coalesces durable LocalWatchSync ops)
    let ctrl_for_watch = Arc::clone(controller);
    let mut watch_shutdown = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = watch_shutdown.changed() => {
                    if *watch_shutdown.borrow() {
                        break;
                    }
                }
                maybe_trig = trigger_rx.recv() => {
                    let Some(trigger) = maybe_trig else {
                        break;
                    };
                    ctrl_for_watch.enqueue_watch_trigger(trigger).await;
                }
            }
        }
    }));

    // 4. LowFreqClone periodic scan scheduler (24h default, no inotify watches)
    let ctrl_for_lowfreq = Arc::clone(controller);
    let mut lowfreq_shutdown = shutdown_rx.clone();
    let lowfreq_tick = config
        .low_freq_check_interval
        .max(Duration::from_millis(200));
    tasks.push(tokio::spawn(async move {
        let mut interval = tokio::time::interval(lowfreq_tick);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Skip immediate startup tick; wait until first interval or let startup/events drive.
        interval.tick().await;
        loop {
            tokio::select! {
                _ = lowfreq_shutdown.changed() => {
                    if *lowfreq_shutdown.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    ctrl_for_lowfreq.run_due_low_freq_scans().await;
                }
            }
        }
    }));

    // 5. Box Event Stream long-poll loop (live remote updates across ActiveTwoWay, LowFreqClone & OnlineOnly)
    let ctrl_for_events = Arc::clone(controller);
    let mut events_shutdown = shutdown_rx.clone();
    let poll_fallback = config
        .event_poll_fallback_interval
        .max(Duration::from_secs(1));
    tasks.push(tokio::spawn(async move {
        ctrl_for_events
            .run_remote_event_loop(&mut events_shutdown, poll_fallback)
            .await;
    }));

    // 6. Hydration cache idle eviction sweeper (returns clean unpinned blocks to 0 bytes) &
    //    background retry of deferred dirty OnlineOnly uploads + clean FUSE unmount on shutdown.
    //    Parks on `hydration_wake` with 0 timer wakeups whenever no OnlineOnly roots, cached
    //    adoption previews/jobs, or unpersisted upload pacing are active.
    let ctrl_for_hydration = Arc::clone(controller);
    let mut hyd_shutdown = shutdown_rx.clone();
    let hyd_tick = config
        .hydration_sweep_interval
        .max(Duration::from_millis(25));
    tasks.push(tokio::spawn(async move {
        loop {
            if *hyd_shutdown.borrow() {
                break;
            }
            if !ctrl_for_hydration
                .has_active_hydration_maintenance_work()
                .await
            {
                tokio::select! {
                    _ = hyd_shutdown.wait_for(|v| *v) => break,
                    _ = ctrl_for_hydration.hydration_wake.notified() => continue,
                }
            }
            tokio::select! {
                _ = hyd_shutdown.wait_for(|v| *v) => break,
                _ = ctrl_for_hydration.hydration_wake.notified() => {}
                _ = tokio::time::sleep(hyd_tick) => {}
            }
            if *hyd_shutdown.borrow() {
                break;
            }
            ctrl_for_hydration.run_hydration_maintenance_tick().await;
            #[cfg(target_os = "linux")]
            ctrl_for_hydration.refresh_kept_offline().await;
        }
    }));

    let ctrl_for_folders = Arc::clone(controller);
    let mut folders_shutdown = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
        let mut interval = tokio::time::interval(hyd_tick * TICKS_BETWEEN_FOLDER_CHECKS);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await;
        while !*folders_shutdown.borrow() {
            tokio::select! {
                _ = folders_shutdown.changed() => {}
                _ = interval.tick() => {
                    let mut stopping = folders_shutdown.clone();
                    tokio::select! {
                        _ = stopping.wait_for(|stop| *stop) => {}
                        () = ctrl_for_folders.look_after_folders(&mut folders_shutdown) => {}
                    }
                }
            }
        }
    }));

    // 7. Periodic sanitized `public-status.json` refresh for headless `--system` backup services
    //    so multi-hour initial scans/uploads keep live counters current without requiring sudo.
    if config.system_mode {
        let ctrl_for_pub = Arc::clone(controller);
        let mut pub_shutdown = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(30));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = pub_shutdown.changed() => {
                        if *pub_shutdown.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        let _ = ctrl_for_pub.build_status().await;
                    }
                }
            }
        }));
    }

    // 7b. Zero-CPU kernel mount-table monitor (`/proc/self/mountinfo` POLLPRI) for automatic
    //     drive-mount resume (`WaitingForDrive -> Idle`) and graceful runtime unmount protection.
    let (mount_event_tx, mount_event_rx) = mpsc::unbounded_channel::<MountTable>();
    let mount_monitor = if config.use_live_mount_table {
        match MountTableMonitor::start(mount_event_tx.clone()) {
            Ok(monitor) => {
                tracing::info!("started /proc/self/mountinfo POLLPRI mount monitor");
                Some(monitor)
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "failed to start /proc/self/mountinfo POLLPRI monitor; manual Re-check Drives remains available"
                );
                None
            }
        }
    } else {
        None
    };
    let ctrl_for_mounts = Arc::clone(controller);
    let mut mounts_shutdown = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
        ctrl_for_mounts
            .run_mount_monitor_loop(mount_event_rx, &mut mounts_shutdown)
            .await;
    }));

    // 8. Startup rejection & alert hygiene (runs BEFORE the coordinator claims its first job so
    //    priority-2 targeted retries for cleared rejections execute ahead of multi-hour background
    //    scans and hold premature All Clear emails until verified), followed by the Durable
    //    Operation Coordinator.
    controller.ops.recover_on_startup();
    run_startup_alert_and_rejection_hygiene(controller).await;
    controller
        .reprioritize_queued_low_freq_scans_on_startup()
        .await;
    let ops_for_shutdown = Arc::clone(&controller.ops);
    let exec_for_shutdown = controller.executor.clone();
    let api_cancel_for_shutdown = controller.shutdown_cancel.clone();
    let mut cancel_on_shutdown = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
        let _ = cancel_on_shutdown.wait_for(|v| *v).await;
        api_cancel_for_shutdown.cancel();
        ops_for_shutdown.cancel_active_for_shutdown();
        exec_for_shutdown.resume();
    }));
    let ctrl_for_ops = Arc::clone(controller);
    let ops_shutdown = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
        ctrl_for_ops
            .run_operation_coordinator_loop(ops_shutdown)
            .await;
    }));

    // 9. Low-frequency background GitHub Release checker (48h default, never blocks startup,
    //    never downloads or replaces binaries without explicit user approval).
    if config.enable_background_update_checks {
        tasks.push(spawn_update_checker_worker(
            controller,
            config,
            shutdown_rx.clone(),
        ));
    }

    let ctrl_for_sign_in = Arc::clone(controller);
    let sign_in_shutdown = shutdown_rx.clone();
    let sign_in_check_interval = config.sign_in_check_interval;
    tasks.push(tokio::spawn(async move {
        ctrl_for_sign_in
            .follow_sign_in(sign_in_shutdown, sign_in_check_interval)
            .await;
    }));

    // 10. Verified Alert Email & Daily Error Reminder Dispatcher (`0.0%` idle CPU via lock-free
    //     `store.may_have_pending_alert_work()` fast-path).
    tasks.push(spawn_alert_dispatcher_worker(controller, config, shutdown_rx.clone()).await);

    // 11. Event-driven adaptive bandwidth schedule, metered-network, and battery pacing monitor
    //     (parks with 0 timer wakeups when no schedules or power/network rules are active).
    let _ = controller.evaluate_and_apply_pacing().await;
    {
        let ctrl_for_pacing = Arc::clone(controller);
        let pacing_shutdown = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            ctrl_for_pacing
                .run_pacing_monitor_loop(pacing_shutdown)
                .await;
        }));
    }

    // A good copy of the records, in case a power cut or a failing disk damages them.
    let store = Arc::clone(&controller.store);
    let mut copy_shutdown = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
        let mut wait = FIRST_SAFE_COPY_CHECK;
        let mut last_problem = String::new();
        loop {
            tokio::select! {
                _ = copy_shutdown.wait_for(|stop| *stop) => return,
                () = tokio::time::sleep(wait) => wait = SAFE_COPY_CHECK_INTERVAL,
            }
            let store_for_task = Arc::clone(&store);
            match tokio::task::spawn_blocking(move || {
                let res = store_for_task.refresh_safe_copy();
                let now = Utc::now();
                match &res {
                    Ok(made) => {
                        let _ = store_for_task.record_safe_copy_outcome(Ok(*made), now);
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        let _ = store_for_task.record_safe_copy_outcome(Err(&msg), now);
                    }
                }
                res
            })
            .await
            {
                Ok(Ok(true)) => {
                    last_problem.clear();
                    tracing::debug!("made a safe copy of the records");
                }
                Ok(Ok(false)) => {
                    last_problem.clear();
                }
                Ok(Err(err)) => {
                    let problem = err.to_string();
                    if problem != last_problem {
                        tracing::warn!(error = %err, "could not make a safe copy of the records");
                        last_problem = problem;
                    }
                }
                _ => {}
            }
        }
    }));

    (tasks, mount_event_tx, mount_monitor)
}

impl DaemonController {
    pub(in crate::daemon) fn maybe_periodic_user_limits_refresh(self: &Arc<Self>) {
        const USER_LIMITS_CHECK_COOLDOWN_SECS: i64 = 3600;
        let now_epoch = Utc::now().timestamp();
        let prev = self.last_user_limits_check_epoch.load(Ordering::Relaxed);
        if now_epoch.saturating_sub(prev) < USER_LIMITS_CHECK_COOLDOWN_SECS {
            return;
        }
        if self
            .last_user_limits_check_epoch
            .compare_exchange(prev, now_epoch, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            self.spawn_background_user_limits_refresh();
        }
    }

    pub(in crate::daemon) fn spawn_background_user_limits_refresh(self: &Arc<Self>) {
        if self.shutdown_cancel.is_cancelled() {
            return;
        }
        let ctrl = Arc::clone(self);
        tokio::spawn(async move {
            if ctrl.shutdown_cancel.is_cancelled() {
                return;
            }
            let is_paused = { ctrl.state.lock().await.paused };
            if is_paused {
                return;
            }
            let Some(engine) = ctrl.current_engine().await else {
                return;
            };
            ctrl.retry_refusals_that_fit(&engine).await;
            if let Some(limits) = engine.client.ensure_user_limits_cached(&ctrl.store).await {
                tracing::debug!(
                    max_upload_size_bytes = ?limits.max_upload_size_bytes,
                    "refreshed cached Box account upload limits"
                );
            }
        });
    }

    /// Sends what Box refused because the account was full or the file too large, once there is
    /// room. Called about once an hour.
    async fn retry_refusals_that_fit(&self, engine: &SyncEngine) {
        /// Another account may own the folder, and ours cannot tell whether that one has room.
        const LONGEST_WAIT_HOURS: u32 = 23;

        let mut wait = *self.refusal_retry_wait.lock().unwrap();
        if !self.store.has_refusals_by_account_limits().unwrap_or(false) {
            wait = RefusalRetryWait::default();
        } else if wait.hours_left > 0 {
            wait.hours_left -= 1;
        } else if let Ok(limits) = engine.client.get_current_user_limits().await {
            let _ =
                openboxsync_core::box_api::save_cached_user_account_limits(&self.store, &limits);
            let to_send = self
                .store
                .take_refusals_that_fit(&limits)
                .unwrap_or_default();
            if !to_send.is_empty() {
                wait.hours = (wait.hours * 2 + 1).min(LONGEST_WAIT_HOURS);
                wait.hours_left = wait.hours;
                if self.store.may_have_dirty_staging() {
                    let _ = self.ops.enqueue_flush_online_dirty();
                }
                self.schedule_cleared_rejection_retries(to_send, "account_has_room", false)
                    .await;
            }
        }
        *self.refusal_retry_wait.lock().unwrap() = wait;
    }

    pub(in crate::daemon) async fn current_engine(&self) -> Option<Arc<SyncEngine>> {
        self.engine.lock().await.clone()
    }

    pub(in crate::daemon) async fn current_hydration(&self) -> Option<Arc<HydrationCacheManager>> {
        self.hydration.lock().await.clone()
    }

    pub async fn hydration_manager(&self) -> Option<Arc<HydrationCacheManager>> {
        self.current_hydration().await
    }

    pub async fn mounted_fuse_root_ids(&self) -> Vec<i64> {
        self.mount_manager.mounted_root_ids().await
    }

    pub async fn cancel_hydration(&self, root_id: i64, box_file_id: &str) -> bool {
        self.mount_manager
            .cancel_hydration(root_id, box_file_id)
            .await
    }

    pub(in crate::daemon) async fn sync_online_only_mounts(&self) -> Result<(), FuseMountError> {
        let allow_mounts = {
            let st = self.state.lock().await;
            st.recovery_issues.is_empty() && st.phase != DaemonPhase::NeedsFirstRunSetup
        };
        let waiting = self.waiting_folder_ids();
        let mut roots = self.store.list_sync_roots()?;
        roots.retain(|root| !waiting.contains(&root.id));
        if allow_mounts
            && roots
                .iter()
                .any(|r| r.enabled && r.sync_mode == SyncMode::OnlineOnly)
            && !probe_fuse_available()
        {
            tracing::warn!(
                "skipping OnlineOnly FUSE mount(s): /dev/fuse + fusermount3 are unavailable on this host; disk-synced roots continue normally"
            );
            self.mount_manager.mark_initial_mounts_ready();
            return Ok(());
        }
        let deps = match (self.current_engine().await, self.current_hydration().await) {
            (Some(eng), Some(hyd)) => Some((Arc::new(eng.client.clone()), hyd)),
            _ => None,
        };
        let res = self
            .mount_manager
            .sync_mounts(&roots, allow_mounts, deps)
            .await;
        self.events_wake.notify_one();
        self.hydration_wake.notify_one();
        res
    }

    async fn has_active_hydration_maintenance_work(&self) -> bool {
        if self.current_hydration().await.is_some() {
            return true;
        }
        if self.store.list_sync_roots().ok().is_some_and(|roots| {
            roots
                .iter()
                .any(|r| r.enabled && r.sync_mode == SyncMode::OnlineOnly)
        }) {
            return true;
        }
        if self.last_adoption_preview.lock().await.is_some()
            || self.adoption_job.lock().await.is_some()
        {
            return true;
        }
        if let Some(eng) = self.current_engine().await {
            let current_floor = eng
                .client
                .export_upload_write_pacing_snapshot(Utc::now().timestamp())
                .map(|s| s.learned_floor_ms)
                .unwrap_or(0);
            let last_floor = self.last_persisted_upload_floor_ms.load(Ordering::Relaxed);
            if current_floor != last_floor {
                return true;
            }
        }
        false
    }

    pub(in crate::daemon) async fn run_hydration_maintenance_tick(&self) {
        #[cfg(target_os = "linux")]
        if self.mount_manager.has_ended_mounts().await {
            tracing::warn!("an online-only folder was unmounted; mounting it again");
            if let Err(err) = self.sync_online_only_mounts().await {
                tracing::warn!(error = %err, "could not mount the online-only folder again");
            }
        }
        // Sweep any stale cached adoption preview or completed adoption job so multi-MB dry-run
        // tables never pin daemon RAM indefinitely.
        {
            let mut guard = self.last_adoption_preview.lock().await;
            if guard
                .as_ref()
                .is_some_and(|(ts, _)| ts.elapsed() > ADOPTION_PREVIEW_CACHE_TTL)
            {
                *guard = None;
            }
        }
        {
            let mut guard = self.adoption_job.lock().await;
            if guard.as_ref().is_some_and(|job| {
                job.finished_at
                    .is_some_and(|ts| ts.elapsed() > ADOPTION_PREVIEW_CACHE_TTL)
            }) {
                *guard = None;
            }
        }
        self.persist_upload_write_pacing_state(false).await;
        let was_open = self.current_hydration().await.is_some();
        if !was_open && self.ensure_online_cache().await {
            if let Err(err) = self.sync_online_only_mounts().await {
                tracing::warn!(error = %err, "failed to connect the online-only folders");
            }
        }
        let Some(hyd) = self.current_hydration().await else {
            return;
        };
        if hyd.has_cached_clean_blocks() {
            if let Err(err) = hyd.evict_expired_clean_blocks().await {
                tracing::warn!(error = %err, "hydration idle sweeper tick failed");
            }
        }
        if self.store.may_have_dirty_staging() && self.ensure_sync_allowed().await.is_ok() {
            if let Ok(dirty_rows) = self.store.list_all_dirty_staging_files() {
                let has_ready_dirty = dirty_rows.iter().any(|r| {
                    r.dirty_state == DirtyStagingState::PendingUpload
                        && hyd.writer_count_for_path(r.sync_root_id, &r.rel_path) == 0
                });
                if has_ready_dirty {
                    let _ = self.ops.enqueue_flush_online_dirty();
                }
            }
        }
    }

    pub(in crate::daemon) async fn ensure_unmounted_root(
        &self,
        root_id: i64,
        mountpoint: &Path,
    ) -> Result<(), (&'static str, String)> {
        if let Err(err) = self.mount_manager.unmount_root(root_id).await {
            tracing::warn!(
                root_id,
                mountpoint = %mountpoint.display(),
                error = %err,
                "mount_manager.unmount_root returned error; verifying mount table"
            );
        }
        let mp_owned = mountpoint.to_path_buf();
        tokio::task::spawn_blocking(move || -> Result<(), (&'static str, String)> {
            if let Ok(mt) = MountTable::from_proc_mountinfo() {
                if mt.has_openboxsync_fuse_mount_at(&mp_owned) {
                    if let Err(err) = unmount_fuse_mountpoint(&mp_owned) {
                        return Err((
                            "unmount_failed",
                            format!(
                                "Failed to detach FUSE mount at '{}': {err}",
                                mp_owned.display()
                            ),
                        ));
                    }
                    if MountTable::from_proc_mountinfo()
                        .is_ok_and(|mt2| mt2.has_openboxsync_fuse_mount_at(&mp_owned))
                    {
                        return Err((
                            "unmount_failed",
                            format!(
                                "FUSE mount at '{}' is still active after unmount; close open files and retry",
                                mp_owned.display()
                            ),
                        ));
                    }
                }
            }
            Ok(())
        })
        .await
        .map_err(|e| ("unmount_failed", e.to_string()))?
    }

    pub(in crate::daemon) async fn current_auth(&self) -> Option<Arc<dyn AuthProvider>> {
        let auth = self.auth.lock().await.clone();
        auth.map(|a| a as _)
    }

    pub(in crate::daemon) fn current_mount_table(&self) -> MountTable {
        if self.use_live_mount_table {
            MountTable::from_proc_mountinfo().unwrap_or_else(|_| self.env.mount_table.clone())
        } else {
            let given = self.given_mounts.lock();
            given.unwrap_or_else(|e| e.into_inner()).clone()
        }
    }

    /// Brings the folder watches in line with the configured roots. A root that was not watched
    /// until now (program start, drive reconnected, folder enabled again) is then compared with
    /// disk once: nobody reported what changed in it meanwhile.
    pub(in crate::daemon) async fn sync_watcher_from_store_async(&self) {
        self.events_wake.notify_one();
        self.hydration_wake.notify_one();
        *self
            .last_disks_below_snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        let mut excluded_recovery_roots = {
            let st = self.state.lock().await;
            openboxsync_core::startup::recovery_issue_root_ids(&st.recovery_issues)
        };
        excluded_recovery_roots.extend(self.waiting_folder_ids());
        let store = Arc::clone(&self.store);
        let watcher = Arc::clone(&self.watcher);
        let newly_watched = tokio::task::spawn_blocking(move || {
            let Ok(mut roots) = store.list_sync_roots() else {
                return Vec::new();
            };
            for root in &mut roots {
                if excluded_recovery_roots.contains(&root.id) {
                    root.enabled = false;
                }
            }
            let global_ignore = store.load_global_ignore_config().unwrap_or_default();
            let exclusions_by_root = load_exclusions_by_root(&store, &roots);
            let mut guard = watcher.lock().unwrap_or_else(|e| e.into_inner());
            let before = guard.watched_root_dirs();
            if let Err(err) = guard.sync_roots_with_global_and_exclusions(
                &roots,
                &global_ignore,
                &exclusions_by_root,
            ) {
                tracing::warn!(error = %err, "failed to update inotify folder watches");
            }
            let after = guard.watched_root_dirs();
            roots.retain(|r| after.contains_key(&r.id) && after.get(&r.id) != before.get(&r.id));
            roots
        })
        .await
        .unwrap_or_default();
        for root in newly_watched {
            if let Err(err) = self.ops.enqueue_local_watch_sync(
                root.id,
                Vec::new(),
                false,
                true,
                Some(&root.name),
            ) {
                tracing::warn!(root_id = root.id, error = %err, "failed to queue the first comparison of a watched folder");
            }
        }
    }

    pub(in crate::daemon) async fn sync_watcher_root_unwatch_async(&self, root_id: i64) {
        let store = Arc::clone(&self.store);
        let watcher = Arc::clone(&self.watcher);
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(roots) = store.list_sync_roots() {
                let global_ignore = store.load_global_ignore_config().unwrap_or_default();
                let exclusions = store.list_exclusion_rules(root_id).unwrap_or_default();
                let mut guard = watcher.lock().unwrap_or_else(|e| e.into_inner());
                let _ = guard.update_root_exclusions_and_unwatch_with_global(
                    root_id,
                    &roots,
                    &global_ignore,
                    &exclusions,
                );
            }
        })
        .await;
    }

    pub(in crate::daemon) async fn sync_watcher_root_watch_subtree_async(
        &self,
        root_id: i64,
        subtree_rel: &str,
    ) {
        let store = Arc::clone(&self.store);
        let watcher = Arc::clone(&self.watcher);
        let subtree_owned = subtree_rel.to_string();
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(roots) = store.list_sync_roots() {
                let global_ignore = store.load_global_ignore_config().unwrap_or_default();
                let exclusions = store.list_exclusion_rules(root_id).unwrap_or_default();
                let mut guard = watcher.lock().unwrap_or_else(|e| e.into_inner());
                let _ = guard.update_root_exclusions_and_watch_subtree_with_global(
                    root_id,
                    &roots,
                    &global_ignore,
                    &exclusions,
                    &subtree_owned,
                );
            }
        })
        .await;
    }

    pub(in crate::daemon) async fn run_mount_monitor_loop(
        &self,
        mut mount_rx: mpsc::UnboundedReceiver<MountTable>,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) {
        const LIVE_MOUNT_SETTLE_DELAY: Duration = Duration::from_millis(350);

        loop {
            let first = tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                maybe_mt = mount_rx.recv() => match maybe_mt {
                    Some(mt) => mt,
                    None => break,
                }
            };

            let mut latest = first;
            if self.use_live_mount_table {
                // Coalesce burst mount events (e.g., VeraCrypt aux FUSE + block mount) before
                // validating roots so we check the settled mount table once.
                let settle = tokio::time::sleep(LIVE_MOUNT_SETTLE_DELAY);
                tokio::pin!(settle);
                loop {
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                return;
                            }
                        }
                        _ = &mut settle => break,
                        maybe_next = mount_rx.recv() => match maybe_next {
                            Some(mt) => latest = mt,
                            None => return,
                        }
                    }
                }
            } else {
                while let Ok(next) = mount_rx.try_recv() {
                    latest = next;
                }
            }

            if *shutdown_rx.borrow() {
                break;
            }
            self.check_folders(latest, false, shutdown_rx).await;
        }
    }

    /// Looks at the drives of all folders again after one came or went.
    async fn check_drives_again(
        &self,
        current_mt: MountTable,
        everything_waited: bool,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) {
        let _one_at_a_time = self.folder_check.lock().await;
        let mut mounts = current_mt;
        let Some(mut val) = self.look_at_folders(&mounts).await else {
            return;
        };

        // Guard against a brief FUSE/VeraCrypt race where `/proc/self/mountinfo` lists the
        // new mount a fraction of a second before the directory tree becomes readable.
        let found = [&val.issues[..], &val.waiting_folders].concat();
        if !found.is_empty() && !is_waiting_for_drive_only(&found) && self.use_live_mount_table {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        return;
                    }
                }
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
            mounts = self.current_mount_table();
            if let Some(recheck) = self.look_at_folders(&mounts).await {
                val = recheck;
            }
        }

        let waiting = val.waiting_folders;
        if val.issues.is_empty() && !everything_waited {
            self.go_on_without_waiting_folders(waiting, &mounts).await;
        } else if val.issues.is_empty() {
            let still_waiting = tell_about_waiting(&waiting).text;
            let all_connected = waiting.is_empty();
            self.hold_folders(waiting, &mounts).await;
            let (active_cbs, _) = self
                .sweep_and_partition_circuit_breakers("drive reconnect")
                .await;
            let active_ids: Vec<i64> = active_cbs
                .iter()
                .map(|(cb, _, _)| cb.sync_root_id)
                .collect();
            let global_cb_pause = crate::daemon::alerts::should_globally_pause_for_circuit_breakers(
                &self.store,
                &active_ids,
            );
            let (next_phase, user_paused) = {
                let mut st = self.state.lock().await;
                let user_paused = st.user_paused;
                st.recovery_issues.clear();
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
                    st.last_error = None;
                    st.paused = user_paused;
                    st.phase = if user_paused {
                        DaemonPhase::Paused
                    } else {
                        compute_active_phase(&st.auth_health, true, false)
                    };
                }
                (st.phase, user_paused)
            };
            if !global_cb_pause && !user_paused {
                self.executor.resume();
                self.ops.wake();
            }
            self.sync_watcher_from_store_async().await;
            let _ = self.sync_online_only_mounts().await;
            let _ = self.evaluate_and_apply_pacing().await;
            self.refresh_tray().await;
            tracing::info!(
                phase = ?next_phase,
                healthy_roots = val.healthy_roots.len(),
                "the synced folders are there again"
            );
            self.notifier
                .notify(
                    "OpenBoxSync — Folders Connected",
                    if global_cb_pause {
                        "The synced folders are there again, but syncing remains paused for pending mass-deletion review."
                    } else if !active_cbs.is_empty() {
                        "The synced folders are there again; healthy folders resumed while affected folder(s) remain paused for mass-deletion review."
                    } else if user_paused {
                        "The synced folders are there again. Syncing remains paused at your request."
                    } else if all_connected {
                        "The synced folders are there again. Syncing has resumed automatically."
                    } else {
                        &still_waiting
                    },
                    NotificationUrgency::Normal,
                )
                .await;
        } else if is_waiting_for_drive_only(&val.issues) && !everything_waited {
            self.wait_for_drives(val.issues, &mounts).await;
        } else {
            let is_drive_only = is_waiting_for_drive_only(&val.issues);
            let issue_count = val.issues.len();
            if !everything_waited {
                self.executor.pause();
                self.mount_manager.unmount_all_temporary().await;
                self.hold_folders(Vec::new(), &mounts).await;
            }
            let phase = if is_drive_only {
                DaemonPhase::WaitingForDrive
            } else {
                DaemonPhase::PausedNeedsRecovery
            };
            let (is_news, is_worse) = {
                let mut st = self.state.lock().await;
                let is_news = st.recovery_issues != val.issues;
                let is_worse = st.phase != phase && !is_drive_only;
                st.recovery_issues = val.issues;
                st.paused = true;
                st.phase = phase;
                (is_news, is_worse)
            };
            if !everything_waited {
                self.sync_watcher_from_store_async().await;
            }
            if is_news || is_worse {
                self.refresh_tray().await;
            }
            if !is_worse {
                return;
            }
            tracing::warn!(
                issue_count,
                "safety verification of the folders failed; escalated to PausedNeedsRecovery"
            );
            self.notifier
                .notify(
                    "OpenBoxSync Paused — Recovery Needed",
                    &format!(
                        "{issue_count} safety check(s) failed, for example because a folder is missing or is not the one that was synced. Syncing is paused to protect Box data, and goes on by itself when they are in order again."
                    ),
                    NotificationUrgency::Critical,
                )
                .await;
        }
    }

    /// Only these folders wait. What is paused for another reason stays paused.
    pub(in crate::daemon) async fn go_on_without_waiting_folders(
        &self,
        waiting: Vec<RecoveryIssue>,
        mounts: &MountTable,
    ) {
        let before = self.waiting_folder_ids();
        if !self.hold_folders(waiting, mounts).await {
            return;
        }
        let now = self.waiting_folder_ids();
        let mut back = Vec::new();
        for root_id in before.difference(&now) {
            if let Ok(Some(root)) = self.store.get_sync_root(*root_id) {
                back.extend(root.enabled.then_some(root.name));
            }
        }
        if !back.is_empty() {
            // Files that were only out of sight with their drive may count as deleted.
            self.reconcile_circuit_breaker_state().await;
        }
        self.sync_watcher_from_store_async().await;
        let _ = self.sync_online_only_mounts().await;
        self.queue_owed_comparisons().await;
        self.ops.wake();
        self.reconcile_alert_incidents().await;
        self.refresh_tray().await;
        tracing::info!(
            waiting = now.len(),
            "a synced folder or its drive came or went"
        );
        if before == now || now.difference(&before).next().is_some() {
            self.notify_about_waiting_folders().await;
        } else if !back.is_empty() {
            let user_paused = self.state.lock().await.user_paused;
            let names = back.join(", ");
            self.notifier
                .notify(
                    "OpenBoxSync — Folder Connected",
                    &if user_paused {
                        format!("{names}: there again. Syncing stays paused at your request.")
                    } else {
                        format!("{names}: there again, and synced as before.")
                    },
                    NotificationUrgency::Normal,
                )
                .await;
        }
    }

    pub(in crate::daemon) async fn notify_about_waiting_folders(&self) {
        let notice = tell_about_waiting(&self.waiting_folders());
        let urgency = if notice.needs_a_person {
            NotificationUrgency::Critical
        } else {
            NotificationUrgency::Low
        };
        self.notifier
            .notify(notice.title, &notice.text, urgency)
            .await;
    }

    /// No folder is left that could be synced.
    async fn wait_for_drives(&self, issues: Vec<RecoveryIssue>, mounts: &MountTable) {
        let missing = name_missing_drives(&issues);
        self.executor.pause();
        self.mount_manager.unmount_all_temporary().await;
        self.hold_folders(Vec::new(), mounts).await;
        {
            let mut st = self.state.lock().await;
            st.recovery_issues = issues;
            st.paused = true;
            st.phase = DaemonPhase::WaitingForDrive;
        }
        self.sync_watcher_from_store_async().await;
        self.refresh_tray().await;
        tracing::info!(
            drives = %missing,
            "sync drive unmounted; paused cleanly until drive reconnects"
        );
        self.notifier
            .notify(
                "OpenBoxSync — Drive Disconnected",
                &format!(
                    "Drive {missing} was unmounted. Syncing is paused and will resume automatically when mounted."
                ),
                NotificationUrgency::Low,
            )
            .await;
    }

    /// Finds out which folders can be synced now. `a_folder_is_gone`: also when the drives are the
    /// same as before.
    pub(in crate::daemon) async fn check_folders(
        &self,
        observed_mt: MountTable,
        a_folder_is_gone: bool,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) {
        let initial_mt = if self.use_live_mount_table {
            self.current_mount_table()
        } else {
            observed_mt.clone()
        };
        // Diff `mounts.disks_below` in memory first so unrelated host mount events (AppImages,
        // Flatpaks, USB drives outside sync roots) skip `note_mounted_disks` SQLite work cleanly.
        let disks_changed = self
            .store
            .list_sync_roots()
            .ok()
            .map(|roots| {
                let mut cur = std::collections::BTreeMap::new();
                for root in &roots {
                    if root.sync_mode != SyncMode::OnlineOnly {
                        cur.insert(
                            root.id,
                            initial_mt.disks_below(effective_sync_root_path(root)),
                        );
                    }
                }
                let mut guard = self
                    .last_disks_below_snapshot
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let changed = guard.as_ref() != Some(&cur);
                if changed {
                    *guard = Some(cur);
                }
                changed
            })
            .unwrap_or(true);
        if disks_changed {
            if let Err(err) = self.store.note_mounted_disks(&initial_mt) {
                tracing::warn!(error = %err, "could not record which disks are mounted");
            }
        }

        let (initial_phase, initial_folders_only) = {
            let st = self.state.lock().await;
            (st.phase, concern_single_folders(&st.recovery_issues))
        };

        // Fast non-preempting filter: `/proc/self/mountinfo` fires POLLPRI whenever ANY mount on
        // the system changes — including our own `fuse.openboxsync` mounts/unmounts, AppImages,
        // Flatpaks, or unrelated USB drives. Only preempt active sync and acquire `sync_lock`
        // when everything waits for a folder or its drive, OR a real sync root's underlying drive
        // vanished!
        match initial_phase {
            DaemonPhase::WaitingForDrive => {}
            DaemonPhase::PausedNeedsRecovery if initial_folders_only => {}
            DaemonPhase::Idle
            | DaemonPhase::Syncing
            | DaemonPhase::Paused
            | DaemonPhase::Error
            | DaemonPhase::AuthRequired => {
                let unmounted_probe = match detect_unmounted_roots(&self.store, &initial_mt) {
                    Ok(u) => u,
                    Err(err) => {
                        tracing::warn!(error = %err, "failed to inspect mount table for unmounted roots");
                        return;
                    }
                };
                if !a_folder_is_gone && self.drives_are_as_before(&unmounted_probe) {
                    return;
                }
            }
            _ => return,
        }

        if self.is_a_drive_hanging().await {
            return;
        }
        self.ops.preempt_if_lower_priority_active(
            OP_PRIORITY_INTERACTIVE,
            PreemptReason::HigherPriority,
        );
        let _sync_guard = tokio::select! {
            _ = shutdown_rx.wait_for(|v| *v) => return,
            guard = self.sync_lock.lock() => guard,
        };
        let current_mt = if self.use_live_mount_table {
            self.current_mount_table()
        } else {
            observed_mt
        };

        let (phase, folders_only) = {
            let st = self.state.lock().await;
            (st.phase, concern_single_folders(&st.recovery_issues))
        };

        match phase {
            DaemonPhase::WaitingForDrive | DaemonPhase::PausedNeedsRecovery
                if folders_only || phase == DaemonPhase::WaitingForDrive =>
            {
                self.check_drives_again(current_mt, true, shutdown_rx).await;
            }
            DaemonPhase::Idle
            | DaemonPhase::Syncing
            | DaemonPhase::Paused
            | DaemonPhase::Error
            | DaemonPhase::AuthRequired => {
                match detect_unmounted_roots(&self.store, &current_mt) {
                    Ok(unmounted) if !a_folder_is_gone && self.drives_are_as_before(&unmounted) => {
                        return;
                    }
                    Ok(_) => {}
                    Err(err) => {
                        tracing::warn!(error = %err, "failed to inspect mount table for unmounted roots");
                        return;
                    }
                }
                self.check_drives_again(current_mt, false, shutdown_rx)
                    .await;
            }
            DaemonPhase::Starting
            | DaemonPhase::NeedsFirstRunSetup
            | DaemonPhase::WaitingForDrive
            | DaemonPhase::PausedNeedsRecovery => {}
        }
    }

    pub(in crate::daemon) async fn handle_tray_command(self: &Arc<Self>, cmd: TrayCommand) {
        match cmd {
            TrayCommand::SyncNow => {
                let ctrl = Arc::clone(self);
                tokio::spawn(async move {
                    if ctrl.ensure_sync_allowed().await.is_ok() {
                        if let IpcResponse::Error { message, .. } = ctrl
                            .ops
                            .submit_and_wait(DurableOpPayload::SyncNow { root_id: None }, None)
                            .await
                        {
                            tracing::warn!(error = %message, "tray Sync Now skipped/failed");
                        }
                    }
                });
            }
            TrayCommand::TogglePause => {
                let ctrl = Arc::clone(self);
                tokio::spawn(async move {
                    let is_paused = { ctrl.state.lock().await.paused };
                    if is_paused {
                        if let Err((_code, msg)) = ctrl.resume_sync().await {
                            tracing::warn!(error = %msg, "tray Resume blocked");
                            ctrl.refresh_tray().await;
                        }
                    } else {
                        ctrl.pause_sync().await;
                    }
                });
            }
            TrayCommand::SetAutostart(enabled) => {
                if let Err((_code, msg)) = self.set_autostart(enabled).await {
                    tracing::warn!(error = %msg, "tray SetAutostart failed");
                    self.refresh_tray().await;
                }
            }
            TrayCommand::SetDesktopShortcut(enabled) => {
                if let Err((_code, msg)) = self.set_desktop_shortcut(enabled).await {
                    tracing::warn!(error = %msg, "tray SetDesktopShortcut failed");
                    self.refresh_tray().await;
                }
            }
            TrayCommand::SetPinTrayIcon(enabled) => {
                let store = Arc::clone(&self.store);
                let res =
                    tokio::task::spawn_blocking(move || store.set_pin_tray_icon_meta(enabled))
                        .await;
                if let Ok(Err(err)) = res {
                    tracing::warn!(error = %err, "tray SetPinTrayIcon failed");
                }
                self.refresh_tray().await;
            }
            TrayCommand::OpenUi(flag) => {
                self.spawn_ui_helper(flag);
            }
            TrayCommand::OpenPath(path) => {
                let target = path.to_string_lossy().into_owned();
                if let Err(err) = open_url_on_host(&target, Some(self.paths.root())) {
                    tracing::warn!(path = %path.display(), error = %err, "failed to open folder on host desktop");
                }
            }
            TrayCommand::RevalidateMounts => {
                let ctrl = Arc::clone(self);
                tokio::spawn(async move {
                    if let IpcResponse::Error { message, .. } = ctrl
                        .ops
                        .submit_and_wait(
                            DurableOpPayload::ApplyRecovery {
                                action: RecoveryAction::Revalidate,
                            },
                            None,
                        )
                        .await
                    {
                        tracing::warn!(error = %message, "tray Check Drives Now failed");
                    }
                });
            }
            TrayCommand::RefreshSnapshot => {
                self.refresh_tray().await;
            }
            TrayCommand::Quit => {
                let _ = self.shutdown_tx.send(true);
            }
        }
    }

    pub(in crate::daemon) fn spawn_ui_helper(&self, flag: &'static str) {
        let ui_bin = resolve_ui_binary_path();
        let mut cmd = tokio::process::Command::new(&ui_bin);
        cmd.arg("--home").arg(self.paths.root());
        let trimmed_flag = flag.trim();
        if !trimmed_flag.is_empty() && trimmed_flag != "--ui" {
            cmd.arg(trimmed_flag);
        }
        cmd.arg("--api-base-url")
            .arg(&self.api_base_url)
            .arg("--upload-base-url")
            .arg(&self.upload_base_url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for token_var in ["XDG_ACTIVATION_TOKEN", "DESKTOP_STARTUP_ID"] {
            if let Some(val) = std::env::var_os(token_var).filter(|v| !v.is_empty()) {
                cmd.env(token_var, val);
            }
        }
        match cmd.spawn() {
            Ok(mut child) => {
                tokio::spawn(async move {
                    let _ = child.wait().await;
                });
            }
            Err(err) => {
                tracing::warn!(
                    bin = %ui_bin.display(),
                    flag,
                    error = %err,
                    "failed to spawn openboxsync-ui helper"
                );
            }
        }
    }
}
