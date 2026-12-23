use super::ipc_handlers::ADOPTION_PREVIEW_CACHE_TTL;
use super::*;

/// Resolves the on-demand `openboxsync-ui` helper binary path:
/// `$APPDIR/usr/bin/openboxsync-ui`, sibling `openboxsync-ui` next to `current_exe`, or `PATH` fallback.
pub fn resolve_ui_binary_path() -> PathBuf {
    if let Some(appdir) = std::env::var_os("APPDIR").filter(|v| !v.is_empty()) {
        let candidate = PathBuf::from(appdir).join("usr/bin/openboxsync-ui");
        if candidate.is_file() {
            return candidate;
        }
    }
    let ui_name = openboxsync_core::platform::ui_binary_name();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for candidate in [ui_name, "openboxsync-ui"] {
                let sibling = dir.join(candidate);
                if sibling.is_file() {
                    return sibling;
                }
            }
        }
    }
    PathBuf::from(ui_name)
}

const DAEMON_SHUTDOWN_TASK_GRACE_TIMEOUT: Duration = Duration::from_secs(15);
const DAEMON_SHUTDOWN_UNMOUNT_TIMEOUT: Duration = Duration::from_secs(10);
const DAEMON_SHUTDOWN_TRAY_TIMEOUT: Duration = Duration::from_secs(2);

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
                .mount_table_override
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *guard = Some(table.clone());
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

    pub async fn wait(mut self) {
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        while !*shutdown_rx.borrow() {
            if shutdown_rx.changed().await.is_err() {
                break;
            }
        }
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
        let aborted_tasks =
            await_background_tasks_with_grace(self.tasks, DAEMON_SHUTDOWN_TASK_GRACE_TIMEOUT).await;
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
        if let Err(err) = self
            .controller
            .store
            .mark_daemon_clean_shutdown("graceful_shutdown")
        {
            tracing::warn!(error = %err, "failed to record clean daemon shutdown state");
        }
        openboxsync_core::platform::IpcServerListener::cleanup_endpoint_file(&self.socket_path);

        let pending_relaunch = self
            .controller
            .pending_self_update_relaunch
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if self.controller.spawn_relaunch_after_shutdown {
            if let Some(relaunch) = pending_relaunch {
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
                    Ok(new_pid) => {
                        // Brief post-start health check: confirm the upgraded binary binds IPC
                        // without crashing immediately. If it exits early or never binds, roll
                        // back automatically to `.prev` and relaunch the known-good binary.
                        let mut healthy = false;
                        #[cfg_attr(not(unix), allow(unused_variables))]
                        for attempt in 0..40u32 {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            if is_socket_alive(&self.socket_path).await {
                                healthy = true;
                                break;
                            }
                            #[cfg(unix)]
                            if attempt >= 2
                                && !openboxsync_core::updater::is_pid_currently_alive(new_pid)
                            {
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
                            if failure_reason.is_empty() {
                                failure_reason = format!(
                                    "upgraded daemon (pid {new_pid}) did not answer IPC health check within 4s"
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
                    let rolled_back =
                        rollback_from_prev_binary(&relaunch.appimage_path).unwrap_or(false);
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
        }
    }
}

pub async fn start_daemon(mut config: DaemonConfig) -> Result<DaemonHandle, DaemonError> {
    config.paths.ensure_dirs_for_mode(config.system_mode)?;

    // Bind exclusive `run.sock` FIRST so duplicate invocations never disturb a live daemon's FUSE mounts.
    let socket_path = config.paths.socket_path();
    let listener = bind_ipc_listener(&socket_path).await?;

    // Publish an immediate boot `public-status.json` snapshot carrying the new PID as soon as we
    // hold the exclusive daemon socket so non-root `openboxsync status` calls right after
    // `systemctl restart` never observe the previous exited PID while SQLite & Box auth initialize.
    if config.system_mode {
        let boot_ver = config
            .current_version_override
            .clone()
            .unwrap_or_else(|| openboxsync_core::APP_VERSION.to_string());
        let prev_pub = SystemBackupPublicStatus::load_from_path(&config.paths.public_status_path());
        let boot_pub = SystemBackupPublicStatus {
            version: Some(boot_ver),
            pid: std::process::id(),
            uptime_secs: 0,
            phase: DaemonPhase::Idle,
            paused: false,
            roots: prev_pub
                .as_ref()
                .map(|p| p.roots.clone())
                .unwrap_or_default(),
            fast_in_flight: 0,
            heavy_in_flight: 0,
            pending_conflicts: prev_pub.as_ref().map_or(0, |p| p.pending_conflicts),
            rejected_uploads_count: prev_pub.as_ref().map_or(0, |p| p.rejected_uploads_count),
            warnings_count: 0,
            active_root: None,
            active_stage: Some("starting".to_string()),
            progress_done: None,
            progress_total: None,
            active_unit_completed: None,
            active_unit_total: None,
            active_unit_name: None,
            active_unit_uploads: None,
            rejected_uploads_by_reason: prev_pub
                .as_ref()
                .and_then(|p| p.rejected_uploads_by_reason.clone()),
            queued_operations_count: 0,
            api_requests_total: Some(0),
            api_rate_limited_total: Some(0),
            api_retries_total: Some(0),
            upload_bytes_total: Some(0),
            upload_bytes_per_sec: None,
            warning_categories: None,
            open_alert_incidents_by_kind: prev_pub
                .as_ref()
                .and_then(|p| p.open_alert_incidents_by_kind.clone()),
            circuit_breaker_root: None,
            circuit_breaker_deletes: None,
            circuit_breaker_limit: None,
            circuit_breaker_paused_roots: Vec::new(),
            pause_reason: None,
            alert_email_verified: prev_pub.as_ref().and_then(|p| p.alert_email_verified),
            open_alert_incidents: prev_pub.as_ref().map_or(0, |p| p.open_alert_incidents),
            unsnoozed_alert_incidents: prev_pub.as_ref().and_then(|p| p.unsnoozed_alert_incidents),
            max_upload_size_bytes: prev_pub.as_ref().and_then(|p| p.max_upload_size_bytes),
            last_sync_at: prev_pub.and_then(|p| p.last_sync_at),
            updated_at: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        };
        let _ = boot_pub.write_to_app_paths(&config.paths);
    }

    let store = Arc::new(StateStore::open_in_app_paths_for_mode(
        &config.paths,
        config.system_mode,
    )?);

    if config.initial_max_upload_kbps.is_some()
        || config.initial_max_download_kbps.is_some()
        || config.initial_low_freq_scan_interval_secs.is_some()
    {
        let mut cur = store.transfer_runtime_settings().unwrap_or_default();
        if let Some(up) = config.initial_max_upload_kbps {
            cur.max_upload_kbps = up;
        }
        if let Some(down) = config.initial_max_download_kbps {
            cur.max_download_kbps = down;
        }
        if let Some(secs) = config.initial_low_freq_scan_interval_secs {
            cur.low_freq_scan_interval_secs = secs;
        }
        let _ = store.set_transfer_runtime_settings(&cur)?;
    }
    let persisted_transfer_settings = store.transfer_runtime_settings().unwrap_or_default();
    let has_persisted_low_freq = store
        .get_meta("low_freq_scan_interval_secs")
        .ok()
        .flatten()
        .is_some();
    if has_persisted_low_freq {
        config.reconcile_policy.low_freq_scan_interval = Duration::from_secs(
            persisted_transfer_settings
                .low_freq_scan_interval_secs
                .max(1),
        );
    }
    let initial_low_freq_ms = config
        .reconcile_policy
        .low_freq_scan_interval
        .as_millis()
        .clamp(1, u64::MAX as u128) as u64;
    let bandwidth_limiter = Arc::new(BandwidthLimiter::new(
        persisted_transfer_settings.max_upload_kbps,
        persisted_transfer_settings.max_download_kbps,
    ));

    // Cleanly recover any orphaned/leftover `fuse.openboxsync` mounts from an earlier crash before
    // `StartupValidator` inspects sync root directories and `.openboxsync-root` markers.
    if let Ok(existing_roots) = store.list_sync_roots() {
        let swept = sweep_orphaned_fuse_mounts(&existing_roots, true);
        if !swept.is_empty() {
            tracing::info!(
                count = swept.len(),
                "recovered leftover fuse.openboxsync mount(s) prior to startup validation"
            );
            if config.use_live_mount_table {
                if let Ok(fresh_mt) = MountTable::from_proc_mountinfo() {
                    config.startup_env.mount_table = fresh_mt;
                }
            }
        }
    }

    let auth: Option<Arc<dyn AuthProvider>> = match config.auth_override.clone() {
        Some(a) => Some(a),
        None => resolve_auth_provider(&config.paths),
    };

    let executor = TwoLaneExecutor::new(QueueConfig::default());
    let shutdown_cancel = CancelSignal::new();
    let (effective_api_url, effective_upload_url) =
        resolve_configured_api_urls(&config.paths, &config.api_base_url, &config.upload_base_url);
    let (mut engine, hydration) = match auth.as_ref() {
        Some(provider) => {
            let api_cfg = BoxApiConfig {
                api_base_url: effective_api_url,
                upload_base_url: effective_upload_url,
                ..BoxApiConfig::default()
            };
            let client = BoxApiClient::new(Arc::clone(provider), api_cfg)?
                .with_bandwidth_limiter(Arc::clone(&bandwidth_limiter))
                .with_shutdown_cancel(shutdown_cancel.clone());
            restore_upload_write_pacing_from_store(&store, &client);
            client.set_cached_max_upload_size_bytes(
                openboxsync_core::box_api::load_cached_user_account_limits(&store)
                    .and_then(|l| l.max_upload_size_bytes),
            );
            let hyd = HydrationCacheManager::open(
                config.paths.clone(),
                Arc::clone(&store),
                Arc::new(client.clone()),
                config.hydration_config.clone(),
            )?;
            let mut eng = SyncEngine::new(
                client,
                Arc::clone(&store),
                executor.clone(),
                TransferConfig::default(),
                config.reconcile_policy.clone(),
            );
            if !config.use_live_mount_table {
                eng = eng.with_mount_table(config.startup_env.mount_table.clone());
            }
            (Some(Arc::new(eng)), Some(hyd))
        }
        None => (None, None),
    };

    let aborter_ref: Option<&dyn openboxsync_core::startup::UploadSessionAborter> = engine
        .as_ref()
        .map(|e| &e.client as &dyn openboxsync_core::startup::UploadSessionAborter);
    let auth_ref = auth.as_deref();

    let report =
        StartupValidator::validate(&store, &config.startup_env, auth_ref, aborter_ref).await?;
    if report.previous_run_unclean {
        tracing::warn!(
            deep_integrity_check = report.deep_integrity_check_ran,
            db_integrity_ok = report.db_integrity_ok,
            "previous OpenBoxSync daemon stopped unexpectedly; completed startup integrity reassessment"
        );
    }
    if let Err(err) = store.mark_daemon_started(std::process::id()) {
        tracing::warn!(error = %err, "failed to record daemon running state in SQLite");
    }

    let persisted_notification_mode = store.notification_mode().unwrap_or_default();
    let using_custom_notifier = config.notifier_override.is_some();
    let notifier: Arc<dyn Notifier> = match config.notifier_override.clone() {
        Some(n) => n,
        None if config.enable_notifications => {
            Arc::new(DesktopNotifier::with_mode(persisted_notification_mode))
        }
        None => Arc::new(NoopNotifier),
    };
    if !using_custom_notifier && config.mount_config.hydration_notify_min_elapsed.is_zero() {
        config.mount_config.hydration_notify_min_elapsed = DEFAULT_DESKTOP_HYDRATION_NOTIFY_DELAY;
    }
    if config.enable_tray || config.enable_notifications {
        let _ = heal_file_manager_badges_with_cache_refresh(
            Some(&store),
            &config.paths,
            &config.startup_env.real_user_home,
            store.file_manager_badges_enabled().unwrap_or(false),
            config.startup_env.current_exec.as_deref(),
            true,
        );
    }

    let (trigger_tx, mut trigger_rx) = mpsc::unbounded_channel::<WatchTrigger>();
    let watcher = ActiveFolderWatcher::start(config.settle_debounce, trigger_tx)?;

    let (mut initial_phase, mut initial_paused, recovery_issues) = match report.mode {
        StartupMode::NeedsFirstRunSetup => (DaemonPhase::NeedsFirstRunSetup, false, Vec::new()),
        StartupMode::PausedNeedsRecovery(issues) => {
            executor.pause();
            let phase = if is_waiting_for_drive_only(&issues) {
                DaemonPhase::WaitingForDrive
            } else {
                DaemonPhase::PausedNeedsRecovery
            };
            (phase, true, issues)
        }
        StartupMode::Ready => match &report.auth_health {
            AuthHealth::NeedsReauth(_) => (DaemonPhase::AuthRequired, false, Vec::new()),
            _ => (DaemonPhase::Idle, false, Vec::new()),
        },
    };
    let mut initial_last_error: Option<String> = None;
    if initial_phase == DaemonPhase::Idle {
        let mut active_cbs: Vec<(CircuitBreakerReport, usize)> = Vec::new();
        for validity in evaluate_all_persisted_circuit_breakers(
            &store,
            config.reconcile_policy.max_local_deletes_per_batch,
        ) {
            match validity {
                CircuitBreakerValidity::StillActive {
                    report: cb,
                    effective_limit,
                    ..
                } => active_cbs.push((cb, effective_limit)),
                CircuitBreakerValidity::Stale { report: cb, reason } => {
                    let _ = clear_circuit_breaker_report_for_root(&store, cb.sync_root_id);
                    tracing::info!(
                        root_id = cb.sync_root_id,
                        root = %cb.root_name,
                        reason = %reason,
                        "cleared outdated persisted mass-deletion safety pause on startup"
                    );
                    let _ = store.log_activity(&NewActivityEntry {
                        level: ActivityLevel::Info,
                        category: "circuit_breaker_auto_cleared".to_string(),
                        sync_root_id: Some(cb.sync_root_id),
                        box_id: None,
                        rel_path: None,
                        message: format!("Cleared outdated safety pause on startup: {reason}"),
                        details_json: None,
                    });
                }
                CircuitBreakerValidity::None => {}
            }
        }
        let active_ids: Vec<i64> = active_cbs.iter().map(|(cb, _)| cb.sync_root_id).collect();
        if let Some((cb, effective_limit)) = active_cbs.first() {
            if super::alerts::should_globally_pause_for_circuit_breakers(&store, &active_ids) {
                executor.pause();
                initial_phase = DaemonPhase::Error;
                initial_paused = true;
                initial_last_error = Some(format!(
                    "Mass deletion circuit breaker tripped ({} deletes > limit {})",
                    cb.detected_file_deletes, effective_limit
                ));
            } else {
                tracing::warn!(
                    paused_roots = active_cbs.len(),
                    first_root = %cb.root_name,
                    "persisted mass-deletion safety pause kept active ONLY for affected root(s); healthy sibling roots will continue syncing"
                );
            }
        }
    }

    let mount_manager = Arc::new(OnlineOnlyMountManager::new(
        config.paths.clone(),
        Arc::clone(&store),
        Arc::clone(&notifier),
        config.mount_config.clone(),
    ));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let watcher_arc = Arc::new(StdMutex::new(watcher));
    if let Some(ref mut eng_arc) = engine {
        let watcher_for_hook = Arc::clone(&watcher_arc);
        let write_hook: openboxsync_core::reconciler::LocalWriteHook =
            Arc::new(move |root_id: i64, rel_path: Option<&str>, ttl: Duration| {
                let guard = watcher_for_hook.lock().unwrap_or_else(|e| e.into_inner());
                match rel_path {
                    Some(rel) => guard.suppress_rel_path(root_id, rel, ttl),
                    None => guard.suppress_root(root_id, ttl),
                }
            });
        if let Some(eng_mut) = Arc::get_mut(eng_arc) {
            eng_mut.set_local_write_hook(Some(write_hook));
        }
    }

    let initial_activity_watermark = store
        .recent_activity(1)
        .ok()
        .and_then(|v| v.first().map(|e| e.id))
        .unwrap_or(0);
    let effective_current_version = config
        .current_version_override
        .clone()
        .unwrap_or_else(|| openboxsync_core::APP_VERSION.to_string());

    let initial_last_sync_at = store.load_persisted_last_sync_at().ok().flatten();
    let ops = Arc::new(OperationCoordinator::new(Arc::clone(&store)));
    let enforce_headless_alert_email_on_setup = config
        .enforce_headless_alert_email_on_setup
        .unwrap_or(config.headless_mode || config.system_mode);
    let controller = Arc::new(DaemonController {
        paths: config.paths.clone(),
        env: config.startup_env.clone(),
        store,
        auth: Arc::new(Mutex::new(auth.clone())),
        engine: Arc::new(Mutex::new(engine)),
        hydration: Arc::new(Mutex::new(hydration)),
        mount_manager: Arc::clone(&mount_manager),
        auth_override: config.auth_override.clone(),
        api_base_url: config.api_base_url.clone(),
        upload_base_url: config.upload_base_url.clone(),
        use_live_mount_table: config.use_live_mount_table,
        mount_table_override: Arc::new(StdMutex::new(None)),
        executor,
        watcher: watcher_arc,
        notifier: Arc::clone(&notifier),
        tray_handle: Arc::new(Mutex::new(None)),
        state: Arc::new(Mutex::new(RuntimeState {
            phase: initial_phase,
            paused: initial_paused,
            user_paused: false,
            pacing_paused: false,
            pacing_pause_condition_active: false,
            pacing_override_until_clear: false,
            pacing_active_reason: None,
            pacing_env: openboxsync_core::pacing::SystemPacingEnvironment::default(),
            transfer_settings: persisted_transfer_settings.clone(),
            auth_configured: auth.is_some(),
            auth_health: report.auth_health.clone(),
            recovery_issues: recovery_issues.clone(),
            last_sync_at: initial_last_sync_at,
            last_error: initial_last_error,
        })),
        sync_lock: Arc::new(Mutex::new(())),
        ops,
        shutdown_tx: shutdown_tx.clone(),
        shutdown_cancel: shutdown_cancel.clone(),
        started_at: Instant::now(),
        reconcile_policy: config.reconcile_policy.clone(),
        hydration_config: config.hydration_config.clone(),
        updater_config: config.updater_config.clone(),
        current_version: effective_current_version,
        appimage_path_override: config.appimage_path_override.clone(),
        enable_tray: config.enable_tray,
        enable_notifications: config.enable_notifications,
        headless_mode: config.headless_mode
            || (!config.enable_tray && !config.enable_notifications),
        system_mode: config.system_mode,
        bandwidth_limiter: Arc::clone(&bandwidth_limiter),
        low_freq_scan_interval_ms: AtomicU64::new(initial_low_freq_ms),
        spawn_relaunch_after_shutdown: config.spawn_relaunch_after_shutdown,
        relaunch_extra_cli_args: config.relaunch_extra_cli_args.clone(),
        self_update_in_progress: Arc::new(AtomicBool::new(false)),
        last_notified_move_rejection_id: AtomicI64::new(initial_activity_watermark),
        pending_self_update_relaunch: StdMutex::new(None),
        last_adoption_preview: Arc::new(Mutex::new(None)),
        adoption_job: Arc::new(Mutex::new(None)),
        adoption_job_seq: AtomicU64::new(0),
        badge_query_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_BADGE_QUERIES)),
        ignore_mutation_lock: Arc::new(Mutex::new(())),
        alert_wake: Arc::new(Notify::new()),
        next_weekly_report_check_epoch: AtomicI64::new(0),
        alert_transport_override: config.alert_transport_override.clone(),
        enforce_headless_alert_email_on_setup,
        last_box_user_login: Arc::new(StdMutex::new(None)),
        last_public_upload_sample: Arc::new(StdMutex::new(None)),
        pacing_wake: Arc::new(Notify::new()),
        nm_unavailable: Arc::new(AtomicBool::new(false)),
        pacing_env_override: config.pacing_env_override.clone(),
        pacing_clock_override: config.pacing_clock_override.clone(),
        pacing_poll_interval: config.pacing_poll_interval,
        last_persisted_upload_floor_ms: AtomicU64::new(0),
        last_persisted_upload_pacing_epoch: AtomicI64::new(0),
        consecutive_untouched_remote_event_cycles: AtomicU32::new(0),
        share_capabilities: Arc::new(StdMutex::new(sharing::ShareCapabilityCache::default())),
        fair_backup_scheduler: StdMutex::new(scheduler::FairBackupSchedulerState::default()),
        consecutive_root_failures: StdMutex::new(HashMap::new()),
        last_user_limits_check_epoch: AtomicI64::new(0),
    });

    let mut tasks = Vec::new();

    // 1. Unix Socket IPC Server — start accepting IPC immediately so `--ui`, CLI, and file-manager
    //    badge plugins never wait behind multi-thousand-folder `inotify` setup or parallel FUSE mounts.
    let ctrl_for_ipc = Arc::clone(&controller);
    tasks.push(spawn_ipc_server(
        listener,
        socket_path.clone(),
        shutdown_rx.clone(),
        move |req| {
            let ctrl = Arc::clone(&ctrl_for_ipc);
            async move { ctrl.handle_ipc_request(req).await }
        },
    ));

    if let Some(mut ext_rx) = config.external_shutdown_rx.take() {
        if *ext_rx.borrow() {
            controller.ops.cancel_active_for_shutdown();
            controller.executor.resume();
            let _ = shutdown_tx.send(true);
        } else {
            let tx_ext = shutdown_tx.clone();
            let ops_ext = Arc::clone(&controller.ops);
            let exec_ext = controller.executor.clone();
            let mut int_rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                tokio::select! {
                    _ = ext_rx.wait_for(|v| *v) => {
                        ops_ext.cancel_active_for_shutdown();
                        exec_ext.resume();
                        let _ = tx_ext.send(true);
                    }
                    _ = int_rx.wait_for(|v| *v) => {}
                }
            }));
        }
    }

    if !*shutdown_rx.borrow()
        && !matches!(
            initial_phase,
            DaemonPhase::WaitingForDrive
                | DaemonPhase::PausedNeedsRecovery
                | DaemonPhase::NeedsFirstRunSetup
        )
    {
        tokio::join!(controller.sync_watcher_from_store_async(), async {
            if let Err(err) = controller.sync_online_only_mounts().await {
                tracing::error!(
                    error = %err,
                    "failed to mount OnlineOnly FUSE root(s) at startup"
                );
            }
        });
        controller.spawn_background_share_capability_probe();
        if initial_phase != DaemonPhase::AuthRequired && !initial_paused {
            controller.spawn_background_user_limits_refresh();
        }
    } else {
        controller.mount_manager.mark_initial_mounts_ready();
    }

    let pending_upgrade_relaunch_ui = controller
        .store
        .get_meta(META_PENDING_UPGRADE_RELAUNCH_UI)
        .ok()
        .flatten()
        .is_some_and(|v| v == "1");
    if pending_upgrade_relaunch_ui {
        let _ = controller
            .store
            .delete_meta(META_PENDING_UPGRADE_RELAUNCH_UI);
    }
    let should_relaunch_upgraded_ui = config.force_spawn_ui_on_startup
        || (pending_upgrade_relaunch_ui && config.spawn_ui_on_startup);

    if initial_phase == DaemonPhase::WaitingForDrive {
        let mounts = format_waiting_mount_points(&recovery_issues);
        let mount_list = if mounts.is_empty() {
            "sync drive".to_string()
        } else {
            mounts.join(", ")
        };
        tracing::info!(
            mounts = ?mounts,
            "sync root drive(s) not mounted yet; waiting automatically for mount"
        );
        notifier
            .notify(
                "OpenBoxSync — Waiting for Drive",
                &format!(
                    "Waiting for {mount_list} to be mounted. Syncing will resume automatically once connected."
                ),
                NotificationUrgency::Low,
            )
            .await;
        if should_relaunch_upgraded_ui {
            controller.spawn_ui_helper("");
        }
    } else if initial_phase == DaemonPhase::PausedNeedsRecovery {
        notifier
            .notify(
                "OpenBoxSync Paused — Recovery Needed",
                &format!(
                    "{} startup safety check(s) failed. Syncing is paused to protect Box data.",
                    recovery_issues.len()
                ),
                NotificationUrgency::Critical,
            )
            .await;
        if config.spawn_ui_on_startup || should_relaunch_upgraded_ui {
            controller.spawn_ui_helper("--recovery");
        }
    } else if initial_phase == DaemonPhase::AuthRequired {
        notifier
            .notify(
                "OpenBoxSync Authentication Required",
                "Box credentials need re-authentication before syncing can continue.",
                NotificationUrgency::Critical,
            )
            .await;
        if should_relaunch_upgraded_ui {
            controller.spawn_ui_helper("");
        }
    } else if initial_phase == DaemonPhase::NeedsFirstRunSetup
        && (config.spawn_ui_on_startup || should_relaunch_upgraded_ui)
    {
        controller.spawn_ui_helper("--setup");
    } else if should_relaunch_upgraded_ui {
        controller.spawn_ui_helper("");
    }

    // Sweep any leftover `.prev` rollback backup or dead `.new.<pid>` staging artifacts now that
    // the upgraded daemon has passed startup validation, and emit any pending upgrade-complete notice.
    if let Some((binary_file, _)) =
        resolve_self_update_target(controller.appimage_path_override.as_deref(), true)
    {
        sweep_stale_appimage_update_artifacts(&binary_file);
    }
    if let Ok(Some(pending_notice)) = controller
        .store
        .get_meta(META_PENDING_UPGRADE_COMPLETE_NOTICE)
    {
        let target_ver = pending_notice
            .split_once("->")
            .map(|(_, rhs)| rhs.trim())
            .unwrap_or(pending_notice.trim());
        let matches_current = match (
            SemVer::parse(&controller.current_version),
            SemVer::parse(target_ver),
        ) {
            (Ok(cur), Ok(tgt)) => cur >= tgt,
            _ => controller.current_version == target_ver,
        };
        let _ = controller
            .store
            .delete_meta(META_PENDING_UPGRADE_COMPLETE_NOTICE);
        if matches_current {
            notifier
                .notify(
                    &format!("OpenBoxSync Upgraded to v{}", controller.current_version),
                    "All settings and sync folders preserved.",
                    NotificationUrgency::Normal,
                )
                .await;
        }
    }

    // 2. StatusNotifierItem system tray (never pass SQLite `store` into live D-Bus `AboutToShow`)
    let (tray_cmd_tx, mut tray_cmd_rx) = mpsc::unbounded_channel::<TrayCommand>();
    if config.enable_tray {
        let initial_snap = controller.build_tray_snapshot().await;
        if let Some(handle) = spawn_tray(initial_snap, tray_cmd_tx, None).await {
            let mut guard = controller.tray_handle.lock().await;
            *guard = Some(handle);
        }
    }

    let ctrl_for_tray = Arc::clone(&controller);
    let mut tray_shutdown = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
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
    }));

    // 3. Debounced inotify watcher consumer (persists & coalesces durable LocalWatchSync ops)
    let ctrl_for_watch = Arc::clone(&controller);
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
    let ctrl_for_lowfreq = Arc::clone(&controller);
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
    let ctrl_for_events = Arc::clone(&controller);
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
    let ctrl_for_hydration = Arc::clone(&controller);
    let mut hyd_shutdown = shutdown_rx.clone();
    let hyd_tick = config
        .hydration_sweep_interval
        .max(Duration::from_millis(25));
    tasks.push(tokio::spawn(async move {
        let mut interval = tokio::time::interval(hyd_tick);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await;
        loop {
            tokio::select! {
                _ = hyd_shutdown.changed() => {
                    if *hyd_shutdown.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    ctrl_for_hydration.run_hydration_maintenance_tick().await;
                }
            }
        }
    }));

    // 7. Periodic sanitized `public-status.json` refresh for headless `--system` backup services
    //    so multi-hour initial scans/uploads keep live counters current without requiring sudo.
    if config.system_mode {
        let ctrl_for_pub = Arc::clone(&controller);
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

    // 7. Zero-CPU kernel mount-table monitor (`/proc/self/mountinfo` POLLPRI) for automatic
    //    drive-mount resume (`WaitingForDrive -> Idle`) and graceful runtime unmount protection.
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
    let ctrl_for_mounts = Arc::clone(&controller);
    let mut mounts_shutdown = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
        ctrl_for_mounts
            .run_mount_monitor_loop(mount_event_rx, &mut mounts_shutdown)
            .await;
    }));

    // 8. Durable Operation Coordinator (recovers interrupted SQLite ops + dirty OnlineOnly uploads,
    //    re-ranks any queued LowFreqClone/BackupUploadOnly scans so small/High roots overtake huge
    //    multi-terabyte volumes across restarts, and coordinates Priority 1 interactive ops vs
    //    Priority 2/3+ sync with cooperative preemption).
    controller.ops.recover_on_startup();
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
    let ctrl_for_ops = Arc::clone(&controller);
    let ops_shutdown = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
        ctrl_for_ops
            .run_operation_coordinator_loop(ops_shutdown)
            .await;
    }));

    // 9. Low-frequency background GitHub Release checker (48h default, never blocks startup,
    //    never downloads or replaces binaries without explicit user approval).
    if config.enable_background_update_checks {
        let ctrl_for_updates = Arc::clone(&controller);
        let mut updates_shutdown = shutdown_rx.clone();
        let initial_delay = config.initial_update_check_delay;
        let wake_tick = config
            .updater_config
            .check_interval
            .min(Duration::from_secs(1800))
            .max(Duration::from_millis(200));
        tasks.push(tokio::spawn(async move {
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
        }));
    }

    // 10. Verified Alert Email & Daily Error Reminder Dispatcher (`0.0%` idle CPU via lock-free
    //     `store.may_have_pending_alert_work()` fast-path). Resolve any prior `daemon_unreachable`
    //     watchdog incident on clean boot and reconcile startup health state.
    {
        let store_boot = Arc::clone(&controller.store);
        let _ = tokio::task::spawn_blocking(move || {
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
            if let Ok(cleared_quiet) = store_boot.clear_legacy_auto_quiet_incidents(now) {
                if cleared_quiet > 0 {
                    tracing::info!(
                        cleared_quiet,
                        "cleared legacy auto-quiet flag on open alert incident(s) so daily reminders resume until resolved or acknowledged"
                    );
                }
            }
        })
        .await;
    }
    controller.reconcile_alert_incidents().await;
    {
        let ctrl_for_alerts = Arc::clone(&controller);
        let mut alerts_shutdown = shutdown_rx.clone();
        let dispatch_tick = config
            .alert_dispatch_interval
            .max(Duration::from_millis(25));
        let sla_check_every = if dispatch_tick < Duration::from_secs(2) {
            dispatch_tick
        } else {
            Duration::from_secs(300)
        };
        tasks.push(tokio::spawn(async move {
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
                            let swept_rejected = tokio::task::spawn_blocking(move || {
                                super::alerts::sweep_stale_rejected_uploads_sync(
                                    &store_sweep,
                                    &state_root_sweep,
                                    super::alerts::STALE_REJECTED_UPLOAD_SWEEP_MAX_STATS_PER_TICK,
                                )
                            })
                            .await
                            .unwrap_or(0);
                            if swept_rejected > 0 {
                                tracing::info!(
                                    swept_rejected,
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
                        }
                        ctrl_for_alerts.run_alert_dispatch_tick().await;
                    }
                }
            }
        }));
    }

    // 11. Event-driven adaptive bandwidth schedule, metered-network, and battery pacing monitor
    //     (parks with 0 timer wakeups when no schedules or power/network rules are active).
    let _ = controller.evaluate_and_apply_pacing().await;
    {
        let ctrl_for_pacing = Arc::clone(&controller);
        let pacing_shutdown = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            ctrl_for_pacing
                .run_pacing_monitor_loop(pacing_shutdown)
                .await;
        }));
    }

    if controller.system_mode {
        let _ = controller.build_status().await;
    }

    tracing::info!(
        pid = std::process::id(),
        version = openboxsync_core::APP_VERSION,
        socket = %socket_path.display(),
        phase = ?initial_phase,
        "OpenBoxSync headless daemon started"
    );

    Ok(DaemonHandle {
        controller,
        socket_path,
        shutdown_tx,
        mount_event_tx,
        mount_monitor,
        tasks,
    })
}

impl DaemonController {
    pub(super) fn maybe_periodic_user_limits_refresh(self: &Arc<Self>) {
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

    pub(super) fn spawn_background_user_limits_refresh(self: &Arc<Self>) {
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
            if let Some(limits) = engine.client.ensure_user_limits_cached(&ctrl.store).await {
                tracing::debug!(
                    max_upload_size_bytes = ?limits.max_upload_size_bytes,
                    "refreshed cached Box account upload limits"
                );
            }
        });
    }

    pub(super) async fn current_engine(&self) -> Option<Arc<SyncEngine>> {
        self.engine.lock().await.clone()
    }

    pub(super) async fn current_hydration(&self) -> Option<Arc<HydrationCacheManager>> {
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

    pub(super) async fn sync_online_only_mounts(&self) -> Result<(), FuseMountError> {
        let allow_mounts = {
            let st = self.state.lock().await;
            st.recovery_issues.is_empty() && st.phase != DaemonPhase::NeedsFirstRunSetup
        };
        let roots = self.store.list_sync_roots()?;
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
        self.mount_manager
            .sync_mounts(&roots, allow_mounts, deps)
            .await
    }

    pub(super) async fn run_hydration_maintenance_tick(&self) {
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

    pub(super) async fn ensure_unmounted_root(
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

    pub(super) async fn current_auth(&self) -> Option<Arc<dyn AuthProvider>> {
        self.auth.lock().await.clone()
    }

    pub(super) fn current_mount_table(&self) -> MountTable {
        if self.use_live_mount_table {
            MountTable::from_proc_mountinfo().unwrap_or_else(|_| self.env.mount_table.clone())
        } else if let Some(overridden) = self
            .mount_table_override
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            overridden
        } else {
            self.env.mount_table.clone()
        }
    }

    pub(super) async fn sync_watcher_from_store_async(&self) {
        let excluded_recovery_roots = {
            let st = self.state.lock().await;
            openboxsync_core::startup::recovery_issue_root_ids(&st.recovery_issues)
        };
        let store = Arc::clone(&self.store);
        let watcher = Arc::clone(&self.watcher);
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(mut roots) = store.list_sync_roots() {
                if !excluded_recovery_roots.is_empty() {
                    for root in &mut roots {
                        if excluded_recovery_roots.contains(&root.id) {
                            root.enabled = false;
                        }
                    }
                }
                let global_ignore = store.load_global_ignore_config().unwrap_or_default();
                let exclusions_by_root = load_exclusions_by_root(&store, &roots);
                let mut guard = watcher.lock().unwrap_or_else(|e| e.into_inner());
                if let Err(err) = guard.sync_roots_with_global_and_exclusions(
                    &roots,
                    &global_ignore,
                    &exclusions_by_root,
                ) {
                    tracing::warn!(error = %err, "failed to update inotify folder watches");
                }
            }
        })
        .await;
    }

    pub(super) async fn sync_watcher_root_unwatch_async(&self, root_id: i64) {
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

    pub(super) async fn sync_watcher_root_watch_subtree_async(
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

    pub(super) async fn run_mount_monitor_loop(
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
            self.handle_mount_table_changed(latest, shutdown_rx).await;
        }
    }

    pub(super) async fn handle_mount_table_changed(
        &self,
        observed_mt: MountTable,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) {
        let initial_mt = if self.use_live_mount_table {
            self.current_mount_table()
        } else {
            observed_mt.clone()
        };

        let (initial_phase, initial_recoverable_on_mount) = {
            let st = self.state.lock().await;
            (
                st.phase,
                openboxsync_core::startup::is_recoverable_on_mount_change(&st.recovery_issues),
            )
        };

        // Fast non-preempting filter: `/proc/self/mountinfo` fires POLLPRI whenever ANY mount on
        // the system changes — including our own `fuse.openboxsync` mounts/unmounts, AppImages,
        // Flatpaks, or unrelated USB drives. Only preempt active sync and acquire `sync_lock`
        // when we are actually `WaitingForDrive` (or transiently in `PausedNeedsRecovery` after a
        // slow encrypted volume mount) OR a real sync root's underlying drive vanished!
        match initial_phase {
            DaemonPhase::WaitingForDrive => {}
            DaemonPhase::PausedNeedsRecovery if initial_recoverable_on_mount => {}
            DaemonPhase::Idle
            | DaemonPhase::Syncing
            | DaemonPhase::Paused
            | DaemonPhase::AuthRequired => {
                let unmounted_probe = match detect_unmounted_roots(&self.store, &initial_mt) {
                    Ok(u) => u,
                    Err(err) => {
                        tracing::warn!(error = %err, "failed to inspect mount table for unmounted roots");
                        return;
                    }
                };
                if unmounted_probe.is_empty() {
                    return;
                }
            }
            _ => return,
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

        let (phase, user_paused, recoverable_on_mount) = {
            let st = self.state.lock().await;
            (
                st.phase,
                st.user_paused,
                openboxsync_core::startup::is_recoverable_on_mount_change(&st.recovery_issues),
            )
        };

        match phase {
            DaemonPhase::WaitingForDrive => {
                let mut fresh_env = self.env.clone();
                fresh_env.mount_table = current_mt;
                fresh_env.now = Utc::now();
                fresh_env.now_system = std::time::SystemTime::now();

                let mut val = match StartupValidator::validate_roots_and_machine(
                    &self.store,
                    &fresh_env,
                ) {
                    Ok(v) => v,
                    Err(err) => {
                        tracing::warn!(error = %err, "mount re-validation failed while waiting for drive");
                        return;
                    }
                };

                // Guard against a brief FUSE/VeraCrypt race where `/proc/self/mountinfo` lists the
                // new mount a fraction of a second before the directory tree becomes readable.
                if !val.issues.is_empty()
                    && !is_waiting_for_drive_only(&val.issues)
                    && self.use_live_mount_table
                {
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                return;
                            }
                        }
                        _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                    }
                    fresh_env.mount_table = self.current_mount_table();
                    if let Ok(recheck) =
                        StartupValidator::validate_roots_and_machine(&self.store, &fresh_env)
                    {
                        val = recheck;
                    }
                }

                if val.issues.is_empty() {
                    let (active_cbs, _) = self
                        .sweep_and_partition_circuit_breakers("drive reconnect")
                        .await;
                    let active_ids: Vec<i64> = active_cbs
                        .iter()
                        .map(|(cb, _, _)| cb.sync_root_id)
                        .collect();
                    let global_cb_pause = super::alerts::should_globally_pause_for_circuit_breakers(
                        &self.store,
                        &active_ids,
                    );
                    let next_phase = {
                        let mut st = self.state.lock().await;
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
                        st.phase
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
                        "sync drive mounted and verified"
                    );
                    self.notifier
                        .notify(
                            "OpenBoxSync — Drive Connected",
                            if global_cb_pause {
                                "Sync drive connected, but syncing remains paused for pending mass-deletion review."
                            } else if !active_cbs.is_empty() {
                                "Sync drive connected; healthy folders resumed while affected folder(s) remain paused for mass-deletion review."
                            } else if user_paused {
                                "Sync drive connected and verified. Syncing remains paused at your request."
                            } else {
                                "Sync drive connected and verified. Syncing has resumed automatically."
                            },
                            NotificationUrgency::Normal,
                        )
                        .await;
                } else if is_waiting_for_drive_only(&val.issues) {
                    let changed = {
                        let mut st = self.state.lock().await;
                        let diff = st.recovery_issues != val.issues;
                        st.recovery_issues = val.issues;
                        diff
                    };
                    if changed {
                        self.refresh_tray().await;
                    }
                } else {
                    let issue_count = val.issues.len();
                    {
                        let mut st = self.state.lock().await;
                        st.recovery_issues = val.issues;
                        st.paused = true;
                        st.phase = DaemonPhase::PausedNeedsRecovery;
                    }
                    self.refresh_tray().await;
                    tracing::warn!(
                        issue_count,
                        "drive mounted but safety verification failed; escalated to PausedNeedsRecovery"
                    );
                    self.notifier
                        .notify(
                            "OpenBoxSync Paused — Recovery Needed",
                            &format!(
                                "Drive mounted, but {issue_count} safety check(s) failed (e.g., missing or mismatched folder marker). Syncing remains paused to protect Box data."
                            ),
                            NotificationUrgency::Critical,
                        )
                        .await;
                }
            }
            DaemonPhase::Idle
            | DaemonPhase::Syncing
            | DaemonPhase::Paused
            | DaemonPhase::AuthRequired => {
                let unmounted = match detect_unmounted_roots(&self.store, &current_mt) {
                    Ok(u) => u,
                    Err(err) => {
                        tracing::warn!(error = %err, "failed to inspect mount table for unmounted roots");
                        return;
                    }
                };
                if unmounted.is_empty() {
                    return;
                }
                let mounts = format_waiting_mount_points(&unmounted);
                let mount_list = if mounts.is_empty() {
                    "sync drive".to_string()
                } else {
                    mounts.join(", ")
                };
                self.executor.pause();
                self.mount_manager.unmount_all_temporary().await;
                {
                    let mut st = self.state.lock().await;
                    st.recovery_issues = unmounted;
                    st.paused = true;
                    st.phase = DaemonPhase::WaitingForDrive;
                }
                self.sync_watcher_from_store_async().await;
                self.refresh_tray().await;
                tracing::info!(
                    mounts = ?mounts,
                    "sync drive unmounted; paused cleanly until drive reconnects"
                );
                self.notifier
                    .notify(
                        "OpenBoxSync — Drive Disconnected",
                        &format!(
                            "Drive {mount_list} was unmounted. Syncing is paused and will resume automatically when mounted."
                        ),
                        NotificationUrgency::Low,
                    )
                    .await;
            }
            DaemonPhase::PausedNeedsRecovery if recoverable_on_mount => {
                let mut fresh_env = self.env.clone();
                fresh_env.mount_table = current_mt;
                fresh_env.now = Utc::now();
                fresh_env.now_system = std::time::SystemTime::now();
                let Ok(val) = StartupValidator::validate_roots_and_machine(&self.store, &fresh_env)
                else {
                    return;
                };
                if val.issues.is_empty() {
                    let (active_cbs, _) = self
                        .sweep_and_partition_circuit_breakers("mount recovery")
                        .await;
                    let active_ids: Vec<i64> = active_cbs
                        .iter()
                        .map(|(cb, _, _)| cb.sync_root_id)
                        .collect();
                    let global_cb_pause = super::alerts::should_globally_pause_for_circuit_breakers(
                        &self.store,
                        &active_ids,
                    );
                    {
                        let mut st = self.state.lock().await;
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
                    }
                    if !global_cb_pause && !user_paused {
                        self.executor.resume();
                        self.ops.wake();
                    }
                    self.sync_watcher_from_store_async().await;
                    let _ = self.sync_online_only_mounts().await;
                    let _ = self.evaluate_and_apply_pacing().await;
                    self.refresh_tray().await;
                }
            }
            DaemonPhase::Starting
            | DaemonPhase::NeedsFirstRunSetup
            | DaemonPhase::PausedNeedsRecovery
            | DaemonPhase::Error => {}
        }
    }

    pub(super) fn root_summary_for(&self, r: &SyncRoot, watched_ids: &[i64]) -> RootStatusSummary {
        let all_roots = self.store.list_sync_roots().unwrap_or_default();
        self.root_summary_for_with_roots(r, watched_ids, &all_roots)
    }

    pub(super) fn root_summary_for_with_roots(
        &self,
        r: &SyncRoot,
        watched_ids: &[i64],
        all_roots: &[SyncRoot],
    ) -> RootStatusSummary {
        build_root_summary_from_store(&self.store, r, watched_ids, all_roots)
    }

    pub fn watched_root_ids(&self) -> Vec<i64> {
        let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
        guard.watched_root_ids()
    }

    pub fn watched_dir_paths(&self, root_id: i64) -> Vec<PathBuf> {
        let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
        guard.watched_dir_paths(root_id)
    }

    pub async fn build_status(&self) -> DaemonStatus {
        let (
            phase,
            paused,
            auth_configured,
            auth_health,
            recovery_issues,
            last_sync_at,
            last_error,
        ) = {
            let st = self.state.lock().await;
            (
                st.phase,
                st.paused,
                st.auth_configured,
                st.auth_health.clone(),
                st.recovery_issues.clone(),
                st.last_sync_at.clone(),
                st.last_error.clone(),
            )
        };
        let (api_telemetry, engine_max_upload_size_bytes) = {
            let eng_guard = self.engine.lock().await;
            (
                eng_guard.as_ref().map(|e| e.client.telemetry_snapshot()),
                eng_guard
                    .as_ref()
                    .and_then(|e| e.client.cached_max_upload_size_bytes()),
            )
        };
        let (active_operation, queued_operations, queued_operations_total) =
            self.ops.status_snapshot();
        let queue_dto = QueueMetricsDto::from(self.executor.metrics());
        let transfer_settings = Some(self.current_transfer_settings_dto().await);

        let store = Arc::clone(&self.store);
        let watcher = Arc::clone(&self.watcher);
        let paths = self.paths.clone();
        let current_version = self.current_version.clone();
        let appimage_override = self.appimage_path_override.clone();
        let fallback_notif_mode = self.notifier.mode();
        let allowed_shared_link_access_levels = self.cached_share_allowed_levels();
        let system_mode = self.system_mode;
        let headless_mode = self.headless_mode;
        let allow_standalone = self.allow_standalone_self_update();
        let enforce_headless_alert = self.enforce_headless_alert_email_on_setup;
        let uptime_secs = self.started_at.elapsed().as_secs();
        let upload_bytes_per_sec = if system_mode {
            api_telemetry
                .map(|t| t.upload_bytes_total)
                .and_then(|cur_bytes| {
                    let now_inst = Instant::now();
                    let mut guard = self
                        .last_public_upload_sample
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    match *guard {
                        Some((prev_at, prev_bytes)) => {
                            let dt = now_inst.saturating_duration_since(prev_at).as_secs_f64();
                            if dt >= 2.0 {
                                let delta = cur_bytes.saturating_sub(prev_bytes);
                                *guard = Some((now_inst, cur_bytes));
                                Some((delta as f64 / dt).round() as u64)
                            } else if uptime_secs > 0 && cur_bytes > 0 {
                                Some(cur_bytes / uptime_secs)
                            } else {
                                None
                            }
                        }
                        None => {
                            *guard = Some((now_inst, cur_bytes));
                            (uptime_secs > 0 && cur_bytes > 0).then(|| cur_bytes / uptime_secs)
                        }
                    }
                })
        } else {
            None
        };

        if let Ok(status) = tokio::task::spawn_blocking(move || {
            let roots = store.list_sync_roots().unwrap_or_default();
            let autostart_enabled = store.autostart_enabled().unwrap_or(false);
            let desktop_shortcut_enabled = store.desktop_shortcut_enabled().unwrap_or(false);
            let badges_enabled = store.file_manager_badges_enabled().unwrap_or(false);
            let notification_mode = store
                .notification_mode()
                .unwrap_or(fallback_notif_mode);
            let default_shared_link_access = store
                .default_shared_link_access()
                .unwrap_or_default();
            let pending_conflicts = store
                .count_tracked_items_by_state(SyncState::ConflictPendingUser)
                .unwrap_or(0)
                .max(0) as usize;

            let (watched_ids, watch_limit_exhausted) = {
                let guard = watcher.lock().unwrap_or_else(|e| e.into_inner());
                (guard.watched_root_ids(), guard.watch_limit_exhausted())
            };

            let root_summaries: Vec<RootStatusSummary> = roots
                .iter()
                .map(|r| build_root_summary_from_store(&store, r, &watched_ids, &roots))
                .collect();

            let rejected_uploads_count =
                store.count_rejected_uploads().unwrap_or(0).max(0) as usize;
            let rejected = store.list_recent_rejected_uploads(10).unwrap_or_default();
            let mut warnings: Vec<String> = Vec::new();
            if watch_limit_exhausted {
                warnings.push(
                    "[inotify Limit] Kernel inotify watch limit (fs.inotify.max_user_watches) reached; falling back to periodic folder scans so no local changes are missed."
                        .to_string(),
                );
            }
            if roots
                .iter()
                .any(|r| r.enabled && r.sync_mode == SyncMode::OnlineOnly)
                && !probe_fuse_available()
            {
                warnings.push(
                    "[FUSE Unavailable] Online-Only mount point(s) are skipped because /dev/fuse + fusermount3 are unavailable on this host. Disk-synced folders continue syncing normally."
                        .to_string(),
                );
            }
            if let Ok(recent) = store.recent_activity_by_categories(
                &["read_only_preserved", "read_only_restored"],
                25,
            ) {
                let mut read_only_added = 0usize;
                for entry in recent {
                    if read_only_added >= 5 {
                        break;
                    }
                    if is_move_rejection_activity_entry(&entry) {
                        continue;
                    }
                    let clean_msg = sanitize_single_line_display(&entry.message);
                    if entry.level == ActivityLevel::Warn
                        && !warnings.iter().any(|w| w.contains(&clean_msg))
                    {
                        warnings.push(format!("[read-only] {clean_msg}"));
                        read_only_added += 1;
                    }
                }
            }
            for r in rejected.iter().take(10) {
                warnings.push(format!(
                    "[{}] {}: {}",
                    r.display_short_label(),
                    sanitize_single_line_display(&r.rel_path),
                    sanitize_single_line_display(&r.message)
                ));
            }

            let (active_transfers, recent_transfers) =
                collect_active_and_recent_transfers(&store, &roots, Utc::now(), 15);
            let move_rejections = collect_undismissed_move_rejections(&store, &roots, 10);
            let update_status = Some(load_cached_update_status_for_target(
                &store,
                &current_version,
                appimage_override.as_deref(),
                allow_standalone,
            ));
            let circuit_breakers = load_circuit_breaker_reports(&store);
            let circuit_breaker = circuit_breakers.first().cloned();

            let effective_last_sync_at = match (
                store.load_persisted_last_sync_at().ok().flatten(),
                last_sync_at,
            ) {
                (Some(db_ts), Some(mem_ts)) => Some(db_ts.max(mem_ts)),
                (Some(db_ts), None) => Some(db_ts),
                (None, mem_opt) => mem_opt,
            };

            let (open_alert_incidents, unsnoozed_alert_incidents) = store
                .count_open_alert_incidents(Utc::now())
                .unwrap_or((0, 0));
            let alert_email_summary = match load_alert_email_config(&paths).ok().flatten() {
                Some(cfg) => Some(cfg.to_summary_dto(open_alert_incidents)),
                None => Some(openboxsync_core::alerts::AlertEmailSummaryDto {
                    configured: false,
                    enabled: false,
                    verified: false,
                    recipient_count: 0,
                    transport_kind: None,
                    open_incidents_count: open_alert_incidents,
                }),
            };
            if enforce_headless_alert
                && store.is_initialized().unwrap_or(false)
                && !alert_email_summary
                    .as_ref()
                    .is_some_and(|a| a.enabled && a.verified)
            {
                warnings.push(
                    "[Alert Email] Headless/server error alert email is not verified yet. Run `openboxsync alerts setup` and `openboxsync alerts verify <CODE>` so unresolved errors email you daily."
                        .to_string(),
                );
            }
            let max_upload_size_bytes = engine_max_upload_size_bytes.or_else(|| {
                openboxsync_core::box_api::load_cached_user_account_limits(&store)
                    .and_then(|l| l.max_upload_size_bytes)
            });
            let status = DaemonStatus {
                pid: std::process::id(),
                version: Some(current_version),
                uptime_secs,
                state_root: paths.root().display().to_string(),
                phase,
                paused,
                headless_mode,
                system_mode,
                autostart_enabled,
                desktop_shortcut_enabled,
                badges_enabled,
                notification_mode,
                default_shared_link_access,
                allowed_shared_link_access_levels,
                auth_configured,
                auth_health,
                watched_roots_count: watched_ids.len(),
                roots: root_summaries,
                queue: queue_dto,
                active_transfers,
                recent_transfers,
                active_operation,
                queued_operations,
                queued_operations_total,
                pending_conflicts,
                rejected_uploads_count,
                warnings,
                recovery_issues,
                circuit_breaker,
                circuit_breakers,
                move_rejections,
                update_status,
                transfer_settings,
                api_telemetry,
                alert_email: alert_email_summary,
                max_upload_size_bytes,
                last_sync_at: effective_last_sync_at,
                last_error,
            };
            if system_mode {
                let mut pub_status = SystemBackupPublicStatus::from_daemon_status(&status);
                let active_ckpt_progress =
                    pub_status.active_root.as_deref().and_then(|active_name| {
                        roots.iter().find(|r| r.name == active_name).and_then(|r| {
                            openboxsync_core::reconciler::read_backup_checkpoint_progress(
                                &store, r.id,
                            )
                        })
                    });
                let rejected_by_reason = if status.rejected_uploads_count > 0 {
                    store.count_rejected_uploads_by_reason().unwrap_or_default()
                } else {
                    std::collections::BTreeMap::new()
                };
                let mut open_incidents_by_kind = std::collections::BTreeMap::new();
                if open_alert_incidents > 0 {
                    if let Ok(open_incs) = store.list_open_alert_incidents() {
                        for inc in open_incs {
                            *open_incidents_by_kind
                                .entry(inc.kind.as_str().to_string())
                                .or_insert(0) += 1;
                        }
                    }
                }
                pub_status = pub_status
                    .with_backup_telemetry(None, rejected_by_reason)
                    .with_active_unit_progress(active_ckpt_progress)
                    .with_public_observability(upload_bytes_per_sec, open_incidents_by_kind)
                    .with_unsnoozed_alert_incidents(unsnoozed_alert_incidents);
                let _ = pub_status.write_to_app_paths(&paths);
            }
            status
        })
        .await
        {
            return status;
        }

        DaemonStatus {
            pid: std::process::id(),
            version: Some(self.current_version.clone()),
            uptime_secs: self.started_at.elapsed().as_secs(),
            state_root: self.paths.root().display().to_string(),
            phase: DaemonPhase::Error,
            paused: true,
            headless_mode: self.headless_mode,
            system_mode: self.system_mode,
            autostart_enabled: false,
            desktop_shortcut_enabled: false,
            badges_enabled: false,
            notification_mode: self.notifier.mode(),
            default_shared_link_access: openboxsync_core::sharing::SharedLinkAccess::default(),
            allowed_shared_link_access_levels: self.cached_share_allowed_levels(),
            auth_configured: false,
            auth_health: AuthHealth::NotChecked,
            watched_roots_count: 0,
            roots: Vec::new(),
            queue: QueueMetricsDto::default(),
            active_transfers: Vec::new(),
            recent_transfers: Vec::new(),
            active_operation: None,
            queued_operations: Vec::new(),
            queued_operations_total: 0,
            pending_conflicts: 0,
            rejected_uploads_count: 0,
            warnings: Vec::new(),
            recovery_issues: Vec::new(),
            circuit_breaker: None,
            circuit_breakers: Vec::new(),
            move_rejections: Vec::new(),
            update_status: None,
            transfer_settings: None,
            api_telemetry: None,
            alert_email: None,
            max_upload_size_bytes: None,
            last_sync_at: None,
            last_error: Some("status worker interrupted".to_string()),
        }
    }

    pub(super) async fn build_tray_snapshot(&self) -> TraySnapshot {
        let status = self.build_status().await;
        let mut snap = TraySnapshot::from(&status);
        let store = Arc::clone(&self.store);
        snap.pin_tray_icon = tokio::task::spawn_blocking(move || store.pin_tray_icon())
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(false);
        snap
    }

    pub(super) async fn refresh_tray(&self) {
        let tray_opt = {
            let guard = self.tray_handle.lock().await;
            guard.clone()
        };
        let Some(handle) = tray_opt else {
            if self.system_mode {
                let _ = self.build_status().await;
            }
            return;
        };
        let next_snap = self.build_tray_snapshot().await;
        handle.update_snapshot(next_snap).await;
    }

    pub(super) async fn handle_tray_command(self: &Arc<Self>, cmd: TrayCommand) {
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

    pub(super) async fn reload_auth(
        &self,
    ) -> Result<
        (Option<String>, Option<String>, Option<String>, DaemonStatus),
        (&'static str, String),
    > {
        {
            let mut preview_guard = self.last_adoption_preview.lock().await;
            *preview_guard = None;
        }
        let auth_opt: Option<Arc<dyn AuthProvider>> = self
            .auth_override
            .clone()
            .or_else(|| resolve_auth_provider(&self.paths));

        let Some(provider) = auth_opt else {
            {
                let mut a_guard = self.auth.lock().await;
                *a_guard = None;
            }
            {
                let mut e_guard = self.engine.lock().await;
                *e_guard = None;
            }
            {
                let mut h_guard = self.hydration.lock().await;
                *h_guard = None;
            }
            self.mount_manager.unmount_all_temporary().await;
            {
                let mut st = self.state.lock().await;
                st.auth_configured = false;
                st.auth_health = AuthHealth::NotChecked;
            }
            self.refresh_tray().await;
            return Err((
                "auth_missing",
                "No Box OAuth2 or CLI credentials found in state directory".to_string(),
            ));
        };

        let (effective_api_url, effective_upload_url) =
            resolve_configured_api_urls(&self.paths, &self.api_base_url, &self.upload_base_url);
        let api_cfg = BoxApiConfig {
            api_base_url: effective_api_url.clone(),
            upload_base_url: effective_upload_url,
            ..BoxApiConfig::default()
        };
        let client = BoxApiClient::new(Arc::clone(&provider), api_cfg)
            .map_err(|e| ("http_client_error", e.to_string()))?
            .with_bandwidth_limiter(Arc::clone(&self.bandwidth_limiter))
            .with_shutdown_cancel(self.shutdown_cancel.clone());
        restore_upload_write_pacing_from_store(&self.store, &client);
        client.set_cached_max_upload_size_bytes(
            openboxsync_core::box_api::load_cached_user_account_limits(&self.store)
                .and_then(|l| l.max_upload_size_bytes),
        );
        let new_hydration = HydrationCacheManager::open(
            self.paths.clone(),
            Arc::clone(&self.store),
            Arc::new(client.clone()),
            self.hydration_config.clone(),
        )
        .map_err(|e| ("hydration_init_failed", e.to_string()))?;
        let mut eng = SyncEngine::new(
            client,
            Arc::clone(&self.store),
            self.executor.clone(),
            TransferConfig::default(),
            self.reconcile_policy.clone(),
        );
        if !self.use_live_mount_table {
            eng = eng.with_mount_table(self.env.mount_table.clone());
        }
        {
            let watcher_for_hook = Arc::clone(&self.watcher);
            eng = eng.with_local_write_hook(Arc::new(
                move |root_id: i64, rel_path: Option<&str>, ttl: Duration| {
                    let guard = watcher_for_hook.lock().unwrap_or_else(|e| e.into_inner());
                    match rel_path {
                        Some(rel) => guard.suppress_rel_path(root_id, rel, ttl),
                        None => guard.suppress_root(root_id, ttl),
                    }
                },
            ));
        }
        let new_engine = Arc::new(eng);

        {
            let mut a_guard = self.auth.lock().await;
            *a_guard = Some(Arc::clone(&provider));
        }
        {
            let mut e_guard = self.engine.lock().await;
            *e_guard = Some(new_engine);
        }
        {
            let mut h_guard = self.hydration.lock().await;
            *h_guard = Some(new_hydration);
        }

        let token = match provider.access_token().await {
            Ok(t) => t,
            Err(err) => {
                if !err.is_transient() {
                    let mut st = self.state.lock().await;
                    st.auth_configured = true;
                    st.auth_health = AuthHealth::NeedsReauth(err.to_string());
                    if st.recovery_issues.is_empty()
                        && st.phase != DaemonPhase::NeedsFirstRunSetup
                        && !st.paused
                    {
                        st.phase = DaemonPhase::AuthRequired;
                    }
                } else {
                    let mut st = self.state.lock().await;
                    st.auth_configured = true;
                    st.last_error = Some(err.to_string());
                }
                self.refresh_tray().await;
                return Err(("auth_failed", err.to_string()));
            }
        };

        let probe_res =
            probe_box_api_with_as_user(&effective_api_url, &token, provider.as_user_id()).await;
        let (user_name, user_login, enterprise, auth_health) = match probe_res {
            Ok(rep) => {
                if !rep.user.login.trim().is_empty() {
                    let mut login_guard = self
                        .last_box_user_login
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    *login_guard = Some(rep.user.login.clone());
                }
                let valid_max_upload = rep.user.max_upload_size.filter(|&v| v > 0);
                if valid_max_upload.is_some()
                    || rep.user.space_amount.is_some()
                    || rep.user.space_used.is_some()
                {
                    let limits = openboxsync_core::box_api::BoxUserAccountLimits {
                        user_id: rep.user.id.clone(),
                        max_upload_size_bytes: valid_max_upload,
                        space_amount_bytes: rep.user.space_amount,
                        space_used_bytes: rep.user.space_used,
                        fetched_at: format_utc(Utc::now()),
                    };
                    let _ = openboxsync_core::box_api::save_cached_user_account_limits(
                        &self.store,
                        &limits,
                    );
                    if let Some(eng) = self.current_engine().await {
                        eng.client
                            .set_cached_max_upload_size_bytes(limits.max_upload_size_bytes);
                    }
                }
                (
                    Some(rep.user.name),
                    Some(rep.user.login),
                    rep.user.enterprise.map(|e| e.name),
                    AuthHealth::Healthy,
                )
            }
            Err(err) => (None, None, None, AuthHealth::NeedsReauth(err.to_string())),
        };

        {
            let mut st = self.state.lock().await;
            st.auth_configured = true;
            st.auth_health = auth_health.clone();
            if st.recovery_issues.is_empty() && st.phase != DaemonPhase::NeedsFirstRunSetup {
                match (&auth_health, st.paused) {
                    (AuthHealth::NeedsReauth(_), false) => st.phase = DaemonPhase::AuthRequired,
                    (AuthHealth::Healthy, false)
                        if matches!(st.phase, DaemonPhase::AuthRequired | DaemonPhase::Error) =>
                    {
                        st.phase = DaemonPhase::Idle;
                        st.last_error = None;
                    }
                    _ => {}
                }
            }
        }
        if let Err(err) = self.sync_online_only_mounts().await {
            tracing::warn!(error = %err, "failed syncing OnlineOnly mounts after auth reload");
        }
        self.refresh_tray().await;
        self.reconcile_alert_incidents().await;
        let status = self.build_status().await;

        if let AuthHealth::NeedsReauth(msg) = auth_health {
            return Err(("auth_probe_failed", msg));
        }

        Ok((user_name, user_login, enterprise, status))
    }

    pub(super) async fn complete_setup(
        &self,
        default_root_path: &str,
        enable_autostart: bool,
        enable_desktop_shortcut: bool,
    ) -> Result<String, (&'static str, String)> {
        let trimmed = default_root_path.trim();
        if trimmed.is_empty() {
            return Err((
                "invalid_path",
                "Default sync folder path cannot be empty".to_string(),
            ));
        }
        let target = Path::new(trimmed);
        if is_path_inside(target, self.paths.root()) {
            return Err((
                "invalid_path",
                format!(
                    "Sync folder {} cannot be inside state directory {}",
                    target.display(),
                    self.paths.root().display()
                ),
            ));
        }

        if self.enforce_headless_alert_email_on_setup
            && !is_alert_email_verified_in_paths(&self.paths)
        {
            let suggestion = self
                .suggested_alert_recipient_email()
                .map(|email| format!(" Suggested recipient from your Box account: {email}."))
                .unwrap_or_default();
            return Err((
                "alert_email_required",
                format!(
                    "Headless/server setup requires a verified alert email before initializing syncing so unattended errors never go unnoticed.{suggestion} Configure and verify one first with `openboxsync alerts setup ... --send-code` followed by `openboxsync alerts verify <6-DIGIT-CODE>`."
                ),
            ));
        }

        std::fs::create_dir_all(target).map_err(|e| ("io_error", e.to_string()))?;
        self.store
            .set_machine_id(&self.env.machine_id)
            .map_err(|e| ("db_error", e.to_string()))?;
        self.store
            .set_meta("default_sync_root", trimmed)
            .map_err(|e| ("db_error", e.to_string()))?;
        self.store
            .set_initialized(true)
            .map_err(|e| ("db_error", e.to_string()))?;

        if enable_autostart {
            if let Some(exec_path) = self.env.current_exec.as_deref() {
                set_autostart_enabled(&self.store, &self.env.real_user_home, exec_path, true)
                    .map_err(|e| ("autostart_failed", e.to_string()))?;
            } else {
                self.store
                    .set_autostart_enabled_meta(true)
                    .map_err(|e| ("db_error", e.to_string()))?;
            }
        } else if let Some(exec_path) = self.env.current_exec.as_deref() {
            set_autostart_enabled(&self.store, &self.env.real_user_home, exec_path, false)
                .map_err(|e| ("autostart_failed", e.to_string()))?;
        } else {
            self.store
                .set_autostart_enabled_meta(false)
                .map_err(|e| ("db_error", e.to_string()))?;
        }

        if enable_desktop_shortcut {
            if let Some(exec_path) = self.env.current_exec.as_deref() {
                set_desktop_shortcut_enabled(
                    &self.store,
                    &self.env.real_user_home,
                    exec_path,
                    true,
                )
                .map_err(|e| ("desktop_shortcut_failed", e.to_string()))?;
            } else {
                self.store
                    .set_desktop_shortcut_enabled_meta(true)
                    .map_err(|e| ("db_error", e.to_string()))?;
            }
        } else if let Some(exec_path) = self.env.current_exec.as_deref() {
            set_desktop_shortcut_enabled(&self.store, &self.env.real_user_home, exec_path, false)
                .map_err(|e| ("desktop_shortcut_failed", e.to_string()))?;
        } else {
            self.store
                .set_desktop_shortcut_enabled_meta(false)
                .map_err(|e| ("db_error", e.to_string()))?;
        }

        {
            let mut st = self.state.lock().await;
            st.recovery_issues.clear();
            st.last_error = None;
            st.phase = compute_active_phase(&st.auth_health, true, st.paused);
        }
        self.sync_watcher_from_store_async().await;
        if let Err(err) = self.sync_online_only_mounts().await {
            tracing::warn!(error = %err, "failed syncing OnlineOnly mounts after setup");
        }
        self.refresh_tray().await;
        Ok("Setup completed".to_string())
    }

    pub(super) async fn apply_recovery(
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
                self.ops.wake();
                self.refresh_tray().await;
                return Ok("Cleared circuit breaker and resumed syncing".to_string());
            }
            RecoveryAction::ApproveCircuitBreakerDeletes { sync_root_id } => {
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
                    st.phase = DaemonPhase::Syncing;
                }
                self.executor.resume();
                self.refresh_tray().await;

                let existing_cb = load_circuit_breaker_report_for_root(&self.store, sync_root_id);
                let scoped_prefixes: Option<Vec<String>> = existing_cb
                    .as_ref()
                    .map(|cb| &cb.topmost_missing_prefixes)
                    .filter(|pfxs| {
                        !pfxs.is_empty() && pfxs.iter().all(|p| !p.trim_matches('/').is_empty())
                    })
                    .cloned();

                let run_res = if let Some(prefixes) = scoped_prefixes {
                    approved_engine
                        .reconcile_local_subtrees_with_hooks(
                            &root,
                            &prefixes,
                            Some(cancel),
                            Some(progress),
                        )
                        .await
                } else {
                    approved_engine
                        .reconcile_local_full_disk_diff_with_hooks(
                            &root,
                            Some(cancel),
                            Some(progress),
                        )
                        .await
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
                            super::alerts::should_globally_pause_for_circuit_breakers(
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
                        self.ops.wake();
                        self.refresh_tray().await;
                        return Ok(format!(
                            "Confirmed bulk deletion completed: moved {deleted_count} item(s) to Box Trash. Normal safety guard remains active."
                        ));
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
                            super::alerts::should_globally_pause_for_circuit_breakers(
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
                            "Confirmed bulk deletion was interrupted before completion".to_string(),
                        ));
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
                        return Err(("bulk_delete_failed", err.to_string()));
                    }
                }
            }
            RecoveryAction::RestoreCircuitBreakerFiles { sync_root_id } => {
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
                        let Ok(base_ignore) =
                            store_chk.load_root_ignore_filter(root_id_chk, &rd_chk)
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
                    let global_pause = super::alerts::should_globally_pause_for_circuit_breakers(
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
                let still_global_pause = super::alerts::should_globally_pause_for_circuit_breakers(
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
                        if let Some(first_cb) =
                            load_circuit_breaker_reports(&self.store).into_iter().next()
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
                    self.ops.wake();
                }
                self.refresh_tray().await;
                return Ok(format!(
                    "Restored {restored_total} missing file(s) from Box; nothing was deleted on Box."
                ));
            }
            RecoveryAction::SkipCircuitBreakerPaths { sync_root_id } => {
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
                let root = self
                    .store
                    .get_sync_root(sync_root_id)
                    .map_err(|e| ("db_error", e.to_string()))?
                    .ok_or(("not_found", format!("Sync root {sync_root_id} not found")))?;
                let prefixes: Vec<String> =
                    load_circuit_breaker_report_for_root(&self.store, sync_root_id)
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
                    if let Ok(Some(tracked)) =
                        self.store.get_tracked_item_by_rel_path(sync_root_id, &norm)
                    {
                        let _ = self.store.add_exclusion_rule(
                            sync_root_id,
                            ExclusionRuleType::BoxItemId,
                            &tracked.box_id,
                        );
                    }
                    let _ = self.store.add_exclusion_rule(
                        sync_root_id,
                        ExclusionRuleType::RelPath,
                        &norm,
                    );
                    if let Ok(rep) = self.store.deselect_subtree(sync_root_id, &norm) {
                        skipped_items_total += rep.deleted_items;
                    }
                }

                let _ = clear_circuit_breaker_report_for_root(&self.store, sync_root_id);
                let remaining_ids: Vec<i64> = load_circuit_breaker_reports(&self.store)
                    .into_iter()
                    .map(|r| r.sync_root_id)
                    .collect();
                let still_global_pause = super::alerts::should_globally_pause_for_circuit_breakers(
                    &self.store,
                    &remaining_ids,
                );
                {
                    let mut st = self.state.lock().await;
                    if !still_global_pause {
                        st.last_error = None;
                        st.paused = false;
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
                self.ops.wake();
                self.refresh_tray().await;
                return Ok(format!(
                    "Kept {} folder(s)/file(s) safe on Box and skipped them on this PC.",
                    prefixes.len()
                ));
            }
        }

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

        let msg = match report.mode {
            StartupMode::Ready => {
                let (active_cbs, _) = self
                    .sweep_and_partition_circuit_breakers("recovery check")
                    .await;
                let active_ids: Vec<i64> = active_cbs
                    .iter()
                    .map(|(cb, _, _)| cb.sync_root_id)
                    .collect();
                let global_cb_pause = super::alerts::should_globally_pause_for_circuit_breakers(
                    &self.store,
                    &active_ids,
                );
                {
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
                        st.paused = false;
                        st.user_paused = false;
                        st.last_error = None;
                        st.phase = compute_active_phase(&report.auth_health, true, false);
                    }
                }
                if !global_cb_pause {
                    self.executor.resume();
                } else {
                    self.executor.pause();
                }
                self.sync_watcher_from_store_async().await;
                let _ = self.sync_online_only_mounts().await;
                self.reconcile_alert_incidents().await;
                if !global_cb_pause {
                    self.ops.wake();
                    if active_cbs.is_empty() {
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

    pub(super) fn allow_standalone_self_update(&self) -> bool {
        self.system_mode || cfg!(windows) || !self.enable_tray
    }

    pub(super) fn effective_update_install_kind(
        &self,
        explicit_override: Option<&Path>,
    ) -> UpdateInstallKind {
        let override_path = explicit_override.or(self.appimage_path_override.as_deref());
        resolve_self_update_target(override_path, self.allow_standalone_self_update())
            .map(|(_, kind)| kind)
            .unwrap_or_else(|| UpdateInstallKind::for_target_path(override_path))
    }

    pub(super) async fn run_periodic_update_check_if_due(&self) {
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

    pub(super) async fn apply_self_update(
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

    pub(super) fn spawn_ui_helper(&self, flag: &'static str) {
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

pub(super) fn build_root_summary_from_store(
    store: &StateStore,
    r: &SyncRoot,
    watched_ids: &[i64],
    all_roots: &[SyncRoot],
) -> RootStatusSummary {
    let other_root_box_ids: std::collections::HashSet<&str> = all_roots
        .iter()
        .filter(|other| other.id != r.id)
        .map(|other| other.box_folder_id.as_str())
        .collect();
    let parent_eff = effective_sync_root_path(r);
    let nested_online_rels: std::collections::HashSet<String> =
        nested_online_only_children(all_roots, r)
            .into_iter()
            .filter_map(|child| {
                effective_sync_root_path(&child)
                    .strip_prefix(parent_eff)
                    .ok()
                    .and_then(|rel| rel.to_str())
                    .map(normalize_rel_path)
                    .filter(|s| !s.is_empty())
            })
            .collect();

    let mut excluded_rel_paths = Vec::new();
    let mut excluded_box_ids = Vec::new();
    if let Ok(rules) = store.list_exclusion_rules(r.id) {
        for rule in rules {
            match rule.rule_type {
                ExclusionRuleType::RelPath => {
                    let norm = normalize_rel_path(&rule.pattern);
                    if !norm.is_empty() && !nested_online_rels.contains(&norm) {
                        excluded_rel_paths.push(norm);
                    }
                }
                ExclusionRuleType::BoxItemId => {
                    let id = rule.pattern.trim();
                    if !id.is_empty() && !other_root_box_ids.contains(id) {
                        excluded_box_ids.push(id.to_string());
                    }
                }
                ExclusionRuleType::Glob => {}
            }
        }
    }
    excluded_rel_paths.sort();
    excluded_rel_paths.dedup();
    excluded_box_ids.sort();
    excluded_box_ids.dedup();

    let scan_priority = store
        .get_root_scan_priority(r.id)
        .unwrap_or(RootScanPriority::Normal);
    let backup_delete_policy = if r.sync_mode == SyncMode::BackupUploadOnly {
        Some(
            store
                .get_root_backup_delete_policy(r.id)
                .unwrap_or(openboxsync_core::db::BackupDeletePolicy::MirrorWithGuard)
                .as_meta_string(),
        )
    } else {
        None
    };
    let oversized_file_policy = if r.sync_mode == SyncMode::BackupUploadOnly {
        Some(
            store
                .get_root_oversized_file_policy(r.id)
                .unwrap_or_default()
                .as_meta_string(),
        )
    } else {
        None
    };
    let incompatible_name_policy = if r.sync_mode == SyncMode::BackupUploadOnly {
        Some(
            store
                .get_root_incompatible_name_policy(r.id)
                .unwrap_or_default()
                .as_meta_string()
                .to_string(),
        )
    } else {
        None
    };
    let backup_progress = if matches!(
        r.sync_mode,
        SyncMode::BackupUploadOnly | SyncMode::LowFreqClone
    ) {
        openboxsync_core::reconciler::read_backup_checkpoint_progress(store, r.id)
    } else {
        None
    };

    RootStatusSummary {
        id: r.id,
        box_folder_id: r.box_folder_id.clone(),
        name: r.name.clone(),
        sync_mode: r.sync_mode,
        effective_path: parent_eff.display().to_string(),
        enabled: r.enabled,
        watched_by_inotify: watched_ids.contains(&r.id),
        tracked_items: store.count_tracked_items_for_root(r.id).unwrap_or(0),
        last_full_scan_at: r.last_full_scan_at.clone(),
        scan_priority,
        backup_delete_policy,
        oversized_file_policy,
        incompatible_name_policy,
        backup_progress,
        excluded_rel_paths,
        excluded_box_ids,
    }
}

pub(super) fn load_exclusions_by_root(
    store: &StateStore,
    roots: &[SyncRoot],
) -> HashMap<i64, Vec<ExclusionRule>> {
    let mut map = HashMap::with_capacity(roots.len());
    for root in roots {
        if root.enabled && root.sync_mode.uses_inotify() {
            if let Ok(rules) = store.list_exclusion_rules(root.id) {
                map.insert(root.id, rules);
            }
        }
    }
    map
}

pub(super) fn compute_active_phase(
    auth_health: &AuthHealth,
    initialized: bool,
    paused: bool,
) -> DaemonPhase {
    if !initialized {
        DaemonPhase::NeedsFirstRunSetup
    } else if paused {
        DaemonPhase::Paused
    } else if matches!(auth_health, AuthHealth::NeedsReauth(_)) {
        DaemonPhase::AuthRequired
    } else {
        DaemonPhase::Idle
    }
}

pub fn resolve_auth_provider(paths: &AppPaths) -> Option<Arc<dyn AuthProvider>> {
    let mode_path = paths.auth_mode_path();
    if let Ok(Some(parsed)) = AuthModeConfig::load(&mode_path) {
        if parsed.mode.eq_ignore_ascii_case("cli") {
            let mut cfg = BoxCliConfig::new(paths.root());
            if let Some(bin) = parsed.cli_bin {
                cfg.bin_path = bin;
            }
            return Some(Arc::new(BoxCliBridgeProvider::new(cfg)));
        }
        if parsed.mode.eq_ignore_ascii_case("ccg") {
            match CcgConfig::load(&paths.ccg_config_path())
                .and_then(|cfg| CcgAuthProvider::new(cfg, paths.ccg_tokens_path()))
            {
                Ok(provider) => return Some(Arc::new(provider)),
                Err(err) => {
                    tracing::warn!(error = %err, "failed to load saved CCG auth provider config");
                    return None;
                }
            }
        }
        if parsed.mode.eq_ignore_ascii_case("jwt") {
            match JwtServerConfig::load(&paths.jwt_config_path())
                .and_then(|cfg| JwtAuthProvider::new(cfg, paths.jwt_tokens_path()))
            {
                Ok(provider) => return Some(Arc::new(provider)),
                Err(err) => {
                    tracing::warn!(error = %err, "failed to load saved JWT server auth provider config");
                    return None;
                }
            }
        }
    }

    if paths.ccg_config_path().exists() && !paths.oauth_tokens_path().exists() {
        if let Ok(provider) = CcgConfig::load(&paths.ccg_config_path())
            .and_then(|cfg| CcgAuthProvider::new(cfg, paths.ccg_tokens_path()))
        {
            return Some(Arc::new(provider));
        }
    }
    if paths.jwt_config_path().exists() && !paths.oauth_tokens_path().exists() {
        if let Ok(provider) = JwtServerConfig::load(&paths.jwt_config_path())
            .and_then(|cfg| JwtAuthProvider::new(cfg, paths.jwt_tokens_path()))
        {
            return Some(Arc::new(provider));
        }
    }

    let client_path = paths.oauth_client_path();
    let has_compile_defaults = resolve_compile_time_default_credentials().is_some();
    if !client_path.exists() && !(has_compile_defaults && paths.oauth_tokens_path().exists()) {
        return None;
    }
    match OAuth2ClientConfig::load_or_compile_time_default(&client_path)
        .and_then(|cfg| NativeOAuth2Provider::new(cfg, paths.oauth_tokens_path()))
    {
        Ok(provider) => Some(Arc::new(provider)),
        Err(err) => {
            tracing::warn!(error = %err, "failed to load saved OAuth2 provider config");
            None
        }
    }
}

fn restore_upload_write_pacing_from_store(store: &StateStore, client: &BoxApiClient) {
    let Ok(Some(raw)) = store.get_meta(UPLOAD_WRITE_PACING_STATE_META_KEY) else {
        return;
    };
    let Ok(snap) = serde_json::from_str::<UploadWritePacingSnapshot>(&raw) else {
        let _ = store.delete_meta(UPLOAD_WRITE_PACING_STATE_META_KEY);
        return;
    };
    let now_secs = Utc::now().timestamp();
    if client.restore_upload_write_pacing_snapshot(&snap, now_secs) {
        tracing::info!(
            learned_floor_ms = snap.learned_floor_ms,
            min_interval_ms = snap.min_interval_ms,
            probe_backoff_mult = snap.probe_backoff_mult,
            "restored warm-start Box upload pacing state from previous run"
        );
    } else {
        let _ = store.delete_meta(UPLOAD_WRITE_PACING_STATE_META_KEY);
    }
}

impl DaemonController {
    pub(super) async fn persist_upload_write_pacing_state(&self, force: bool) {
        let now_secs = Utc::now().timestamp();
        let last_epoch = self
            .last_persisted_upload_pacing_epoch
            .load(Ordering::Relaxed);
        if !force && last_epoch > 0 && now_secs.saturating_sub(last_epoch) < 60 {
            return;
        }
        let client_opt = self.engine.lock().await.as_ref().map(|e| e.client.clone());
        let Some(client) = client_opt else {
            return;
        };
        let prev_floor = self.last_persisted_upload_floor_ms.load(Ordering::Relaxed);
        match client.export_upload_write_pacing_snapshot(now_secs) {
            Some(snap) => {
                let floor_changed = snap.learned_floor_ms.abs_diff(prev_floor) >= 10;
                let refresh_due = last_epoch == 0 || now_secs.saturating_sub(last_epoch) >= 600;
                if force || floor_changed || refresh_due {
                    if let Ok(json) = serde_json::to_string(&snap) {
                        if self
                            .store
                            .set_meta(UPLOAD_WRITE_PACING_STATE_META_KEY, &json)
                            .is_ok()
                        {
                            self.last_persisted_upload_floor_ms
                                .store(snap.learned_floor_ms, Ordering::Relaxed);
                            self.last_persisted_upload_pacing_epoch
                                .store(now_secs, Ordering::Relaxed);
                        }
                    }
                }
            }
            None => {
                if force || prev_floor > 0 {
                    let _ = self.store.delete_meta(UPLOAD_WRITE_PACING_STATE_META_KEY);
                    self.last_persisted_upload_floor_ms
                        .store(0, Ordering::Relaxed);
                    self.last_persisted_upload_pacing_epoch
                        .store(now_secs, Ordering::Relaxed);
                }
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
