use super::compute_active_phase;
use super::connection::{local_write_hook, open_online_cache, EngineParts};
use super::workers::{spawn_background_workers, WorkerSpawnInputs};
use crate::daemon::*;
use openboxsync_core::db::safe_copy::{restore_safe_copy, META_RECORDS_RESTORED};
use openboxsync_core::db::DbError;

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

fn publish_system_boot_status(config: &DaemonConfig) {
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
        upload_pacing_interval_ms: None,
        upload_pacing_multi_host: None,
        warning_categories: None,
        open_alert_incidents_by_kind: prev_pub
            .as_ref()
            .and_then(|p| p.open_alert_incidents_by_kind.clone()),
        circuit_breaker_root: None,
        circuit_breaker_deletes: None,
        circuit_breaker_limit: None,
        circuit_breaker_paused_roots: Vec::new(),
        waiting_folders: 0,
        pause_reason: None,
        alert_email_verified: prev_pub.as_ref().and_then(|p| p.alert_email_verified),
        open_alert_incidents: prev_pub.as_ref().map_or(0, |p| p.open_alert_incidents),
        unsnoozed_alert_incidents: prev_pub.as_ref().and_then(|p| p.unsnoozed_alert_incidents),
        disk_health: prev_pub.as_ref().and_then(|p| p.disk_health.clone()),
        max_upload_size_bytes: prev_pub.as_ref().and_then(|p| p.max_upload_size_bytes),
        backed_up_files_total: prev_pub.as_ref().and_then(|p| p.backed_up_files_total),
        backed_up_bytes_total: prev_pub.as_ref().and_then(|p| p.backed_up_bytes_total),
        pending_items_by_state: prev_pub
            .as_ref()
            .and_then(|p| p.pending_items_by_state.clone()),
        last_sync_at: prev_pub.and_then(|p| p.last_sync_at),
        updated_at: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    };
    let _ = boot_pub.write_to_app_paths(&config.paths);
}

fn init_transfer_settings_and_limiter(
    store: &StateStore,
    config: &mut DaemonConfig,
) -> Result<(TransferRuntimeSettings, u64, Arc<BandwidthLimiter>), DaemonError> {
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
    Ok((
        persisted_transfer_settings,
        initial_low_freq_ms,
        bandwidth_limiter,
    ))
}

struct InitialStartupState {
    phase: DaemonPhase,
    paused: bool,
    recovery_issues: Vec<RecoveryIssue>,
    last_error: Option<String>,
}

fn evaluate_initial_phase_and_circuit_breakers(
    store: &StateStore,
    config: &DaemonConfig,
    executor: &TwoLaneExecutor,
    mode: StartupMode,
    auth_health: &AuthHealth,
) -> InitialStartupState {
    let (mut initial_phase, mut initial_paused, recovery_issues) = match mode {
        StartupMode::NeedsFirstRunSetup => (DaemonPhase::NeedsFirstRunSetup, false, Vec::new()),
        StartupMode::PausedNeedsRecovery(issues) => {
            executor.pause();
            let phase = FolderHealthController::phase_for_issues(&issues);
            (phase, true, issues)
        }
        StartupMode::Ready => match auth_health {
            AuthHealth::NeedsReauth(_) => (DaemonPhase::AuthRequired, false, Vec::new()),
            _ => (DaemonPhase::Idle, false, Vec::new()),
        },
    };
    let mut initial_last_error: Option<String> = None;
    if initial_phase == DaemonPhase::Idle {
        let mut active_cbs: Vec<(CircuitBreakerReport, usize)> = Vec::new();
        for validity in evaluate_all_persisted_circuit_breakers(
            store,
            config.reconcile_policy.max_local_deletes_per_batch,
        ) {
            match validity {
                CircuitBreakerValidity::StillActive {
                    report: cb,
                    effective_limit,
                    ..
                } => active_cbs.push((cb, effective_limit)),
                CircuitBreakerValidity::Stale { report: cb, reason } => {
                    let _ = clear_circuit_breaker_report_for_root(store, cb.sync_root_id);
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
            if crate::daemon::alerts::should_globally_pause_for_circuit_breakers(store, &active_ids)
            {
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
    InitialStartupState {
        phase: initial_phase,
        paused: initial_paused,
        recovery_issues,
        last_error: initial_last_error,
    }
}

async fn notify_startup_state_and_upgrade_notice(
    controller: &Arc<DaemonController>,
    notifier: &Arc<dyn Notifier>,
    config: &DaemonConfig,
    initial_phase: DaemonPhase,
    recovery_issues: &[RecoveryIssue],
) {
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
        let mounts = format_waiting_mount_points(recovery_issues);
        let mount_list = if mounts.is_empty() {
            "sync drive".to_string()
        } else {
            mounts.join(", ")
        };
        tracing::info!(
            mounts = ?mounts,
            "sync root drive(s) not mounted yet; waiting automatically for mount"
        );
        if is_other_drive_connected(recovery_issues) {
            notifier
                .notify(
                    "OpenBoxSync — A Different Drive Is Connected",
                    &format!(
                        "The drive at {mount_list} is not the one that was backed up. Connect the old drive, or open OpenBoxSync to go on with the new one."
                    ),
                    NotificationUrgency::Critical,
                )
                .await;
        } else {
            notifier
                .notify(
                    "OpenBoxSync — Waiting for Drive",
                    &format!(
                        "Waiting for {mount_list} to be mounted. Syncing will resume automatically once connected."
                    ),
                    NotificationUrgency::Low,
                )
                .await;
        }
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

    if let Ok(Some(made)) = controller.store.get_meta(META_RECORDS_RESTORED) {
        let _ = controller.store.delete_meta(META_RECORDS_RESTORED);
        let edits = config.paths.recovered_edits_dir();
        let mut message = format!(
            "The program's own records were damaged, for example by a power cut. It goes on with \
             the copy from {made} and compares all folders with Box."
        );
        if edits.is_dir() {
            message.push_str(&format!(
                " Edits of online-only files that may not be on Box are in {}.",
                edits.display()
            ));
        }
        tracing::warn!("{message}");
        let _ = controller.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Warn,
            category: "records_restored".to_string(),
            sync_root_id: None,
            box_id: None,
            rel_path: None,
            message: message.clone(),
            details_json: None,
        });
        notifier
            .notify(
                "OpenBoxSync Repaired Its Records",
                &message,
                NotificationUrgency::Critical,
            )
            .await;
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
}

/// Starts the program. Records damaged by a power cut or a failing disk are replaced by their last
/// good copy, so that nobody has to set everything up again.
pub async fn start_daemon(mut config: DaemonConfig) -> Result<DaemonHandle, DaemonError> {
    config.paths.ensure_dirs_for_mode(config.system_mode)?;
    let run_lock = become_the_only_run(&config.paths, config.external_shutdown_rx.as_mut()).await?;
    let mut daemon = Box::pin(start_as_the_only_run(config)).await?;
    daemon.run_lock = run_lock;
    Ok(daemon)
}

async fn start_as_the_only_run(config: DaemonConfig) -> Result<DaemonHandle, DaemonError> {
    match Box::pin(start_with_records(config.clone(), true)).await {
        Err(err) if err.is_damaged_records() => {
            tracing::error!(error = %err, "the program's own records are damaged");
        }
        other => return other,
    }
    match restore_safe_copy(&config.paths.db_path())? {
        Some(made) => tracing::warn!(%made, "restored the records from their last good copy"),
        None => tracing::error!("there is no good copy of the records"),
    }
    Box::pin(start_with_records(config, false)).await
}

async fn start_with_records(
    mut config: DaemonConfig,
    may_restore: bool,
) -> Result<DaemonHandle, DaemonError> {
    // Bind `run.sock` FIRST: earlier versions know a running program only by its socket.
    let socket_path = config.paths.socket_path();
    let listener = bind_ipc_listener(&socket_path).await?;

    // Publish an immediate boot `public-status.json` snapshot carrying the new PID as soon as we
    // hold the exclusive daemon socket so non-root `openboxsync status` calls right after
    // `systemctl restart` never observe the previous exited PID while SQLite & Box auth initialize.
    if config.system_mode {
        publish_system_boot_status(&config);
    }

    #[cfg(target_os = "linux")]
    {
        let paths_for_release = config.paths.clone();
        let _ = tokio::task::spawn_blocking(move || {
            openboxsync_core::startup::release_online_folders_of_killed_run(&paths_for_release);
        })
        .await;
    }

    let store = Arc::new(StateStore::open_in_app_paths_for_mode(
        &config.paths,
        config.system_mode,
    )?);

    let (persisted_transfer_settings, initial_low_freq_ms, bandwidth_limiter) =
        init_transfer_settings_and_limiter(&store, &mut config)?;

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

    store.note_mounted_disks(&config.startup_env.mount_table)?;
    let given_mounts = Arc::new(StdMutex::new(config.startup_env.mount_table.clone()));

    let sign_in = watch::Sender::new(SignIn::default());
    let auth = config
        .auth_override
        .clone()
        .or_else(|| resolve_auth_provider(&config.paths))
        .map(|provider| Arc::new(WatchedAuthProvider::new(provider, sign_in.clone())));

    let executor = TwoLaneExecutor::new(QueueConfig::default());
    let shutdown_cancel = CancelSignal::new();
    let mut engine = None;
    let mut hydration = None;
    if let Some(auth) = &auth {
        let (api_url, upload_url) = resolve_configured_api_urls(
            &config.paths,
            &config.api_base_url,
            &config.upload_base_url,
        );
        let parts = EngineParts {
            api_url,
            upload_url,
            store: &store,
            executor: &executor,
            bandwidth_limiter: &bandwidth_limiter,
            shutdown_cancel: &shutdown_cancel,
            policy: &config.reconcile_policy,
            mounts: (!config.use_live_mount_table).then(|| Arc::clone(&given_mounts)),
        };
        let built = parts.build(Arc::clone(auth))?;
        // If this fails it is tried again and reported once the program is up.
        hydration = open_online_cache(&config.paths, &store, &built, &config.hydration_config).ok();
        engine = Some(Arc::new(built));
    }

    let aborter_ref: Option<&dyn openboxsync_core::startup::UploadSessionAborter> = engine
        .as_ref()
        .map(|e| &e.client as &dyn openboxsync_core::startup::UploadSessionAborter);
    let auth_ref = auth.as_deref().map(|a| a as &dyn AuthProvider);

    let report =
        StartupValidator::validate(&store, &config.startup_env, auth_ref, aborter_ref).await?;
    if let StartupMode::PausedNeedsRecovery(issues) = &report.mode {
        for issue in issues {
            if let (RecoveryIssue::DbIntegrityFailed(lines), true) = (issue, may_restore) {
                return Err(DbError::IntegrityFailed(lines.clone()).into());
            }
        }
    }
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
        if report.badges_healed {
            tracing::info!(
                "healed opt-in file manager badges on startup; refreshing desktop icon and menu caches"
            );
            refresh_file_manager_badge_caches(
                Some(&store),
                &config.paths,
                &config.startup_env.real_user_home,
            );
        } else {
            match heal_file_manager_badges_with_cache_refresh(
                Some(&store),
                &config.paths,
                &config.startup_env.real_user_home,
                store.file_manager_badges_enabled().unwrap_or(false),
                config.startup_env.current_exec.as_deref(),
                true,
            ) {
                Ok(true) => tracing::info!(
                    "healed opt-in file manager badges during desktop boot and refreshed caches"
                ),
                Ok(false) => {}
                Err(err) => tracing::warn!(
                    error = %err,
                    "failed healing opt-in file manager badges during desktop boot"
                ),
            }
        }
    }

    let (trigger_tx, trigger_rx) = mpsc::unbounded_channel::<WatchTrigger>();
    let watcher =
        ActiveFolderWatcher::start(config.settle_debounce, trigger_tx, Arc::clone(&store))?;

    let init_state = evaluate_initial_phase_and_circuit_breakers(
        &store,
        &config,
        &executor,
        report.mode,
        &report.auth_health,
    );

    let mount_manager = Arc::new(OnlineOnlyMountManager::new(
        config.paths.clone(),
        Arc::clone(&store),
        Arc::clone(&notifier),
        config.mount_config.clone(),
    ));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let watcher_arc = Arc::new(StdMutex::new(watcher));
    if let Some(ref mut eng_arc) = engine {
        if let Some(eng_mut) = Arc::get_mut(eng_arc) {
            eng_mut.set_local_write_hook(Some(local_write_hook(Arc::clone(&watcher_arc))));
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
        sign_in,
        engine: Arc::new(Mutex::new(engine)),
        hydration: Arc::new(Mutex::new(hydration)),
        mount_manager: Arc::clone(&mount_manager),
        auth_override: config.auth_override.clone(),
        api_base_url: config.api_base_url.clone(),
        upload_base_url: config.upload_base_url.clone(),
        use_live_mount_table: config.use_live_mount_table,
        given_mounts,
        waiting_folders: StdMutex::default(),
        folder_check: Mutex::default(),
        looking_at_folders: Arc::default(),
        executor,
        watcher: watcher_arc,
        notifier: Arc::clone(&notifier),
        tray_handle: Arc::new(Mutex::new(None)),
        state: Arc::new(Mutex::new(RuntimeState {
            phase: init_state.phase,
            paused: init_state.paused,
            user_paused: false,
            pacing_paused: false,
            pacing_pause_condition_active: false,
            pacing_override_until_clear: false,
            pacing_active_reason: None,
            pacing_env: openboxsync_core::pacing::SystemPacingEnvironment::default(),
            transfer_settings: persisted_transfer_settings,
            auth_configured: auth.is_some(),
            auth_health: report.auth_health,
            recovery_issues: init_state.recovery_issues.clone(),
            last_sync_at: initial_last_sync_at,
            last_error: init_state.last_error,
        })),
        sync_lock: Arc::new(Mutex::new(())),
        ops,
        shutdown_tx: shutdown_tx.clone(),
        shutdown_cancel,
        started_at: Instant::now(),
        started_at_unix_secs: Utc::now().timestamp().max(0) as u64,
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
        bandwidth_limiter,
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
        events_wake: Arc::new(Notify::new()),
        hydration_wake: Arc::new(Notify::new()),
        last_public_status_fingerprint: Arc::new(StdMutex::new(None)),
        public_metrics_cache: Arc::new(StdMutex::new(PublicMetricsRuntimeCache::default())),
        metrics_heartbeat_interval: config.metrics_heartbeat_interval,
        last_disks_below_snapshot: StdMutex::new(None),
        next_weekly_report_check_epoch: AtomicI64::new(0),
        alert_transport_override: config.alert_transport_override.clone(),
        own_records_watch: Default::default(),
        online_cache_reported: AtomicBool::new(false),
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
        box_was_unreachable: AtomicBool::new(false),
        folders_with_unqueued_changes: StdMutex::new(HashSet::new()),
        pending_rejection_retry_roots: StdMutex::new(HashMap::new()),
        last_user_limits_check_epoch: AtomicI64::new(0),
        refusal_retry_wait: StdMutex::default(),
        disk_health_state: Arc::new(Mutex::new(
            crate::disk_health::DiskHealthMonitorState::default(),
        )),
        #[cfg(target_os = "linux")]
        kept_offline: Default::default(),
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
            controller.shutdown_cancel.cancel();
            controller.ops.cancel_active_for_shutdown();
            controller.executor.resume();
            let _ = shutdown_tx.send(true);
        } else {
            let tx_ext = shutdown_tx.clone();
            let cancel_ext = controller.shutdown_cancel.clone();
            let ops_ext = Arc::clone(&controller.ops);
            let exec_ext = controller.executor.clone();
            let mut int_rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                tokio::select! {
                    _ = ext_rx.wait_for(|v| *v) => {
                        cancel_ext.cancel();
                        ops_ext.cancel_active_for_shutdown();
                        exec_ext.resume();
                        let _ = tx_ext.send(true);
                    }
                    _ = int_rx.wait_for(|v| *v) => {}
                }
            }));
        }
    }

    controller
        .folder_health()
        .apply_boot_waiting_folders(report.waiting_folders, &config.startup_env.mount_table)
        .await;

    if !*shutdown_rx.borrow()
        && !matches!(
            init_state.phase,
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
        if init_state.phase != DaemonPhase::AuthRequired && !init_state.paused {
            controller.spawn_background_user_limits_refresh();
        }
    } else {
        controller.mount_manager.mark_initial_mounts_ready();
    }

    if !controller.waiting_folders().is_empty() {
        controller.notify_about_waiting_folders().await;
    }
    notify_startup_state_and_upgrade_notice(
        &controller,
        &notifier,
        &config,
        init_state.phase,
        &init_state.recovery_issues,
    )
    .await;

    let (worker_tasks, mount_event_tx, mount_monitor) = spawn_background_workers(
        &controller,
        &config,
        WorkerSpawnInputs {
            shutdown_rx,
            trigger_rx,
        },
    )
    .await;
    tasks.extend(worker_tasks);

    if controller.system_mode {
        let _ = controller.build_status().await;
    }

    tracing::info!(
        pid = std::process::id(),
        version = openboxsync_core::APP_VERSION,
        socket = %socket_path.display(),
        phase = ?init_state.phase,
        "OpenBoxSync headless daemon started"
    );

    Ok(DaemonHandle {
        controller,
        socket_path,
        shutdown_tx,
        mount_event_tx,
        mount_monitor,
        tasks,
        run_lock: None,
    })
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

pub(super) fn restore_upload_write_pacing_from_store(store: &StateStore, client: &BoxApiClient) {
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
    pub(in crate::daemon) async fn reload_auth(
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
        let provider = self
            .use_sign_in(provider, &effective_api_url, effective_upload_url)
            .await
            .map_err(|e| ("http_client_error", e.to_string()))?;
        self.ensure_online_cache().await;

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

        let mut probe_failure = None;
        let probe_res = probe_box_api_with_as_user(
            &effective_api_url,
            &token,
            provider.as_user_id().as_deref(),
        )
        .await;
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
            Err(err) => {
                probe_failure = Some(err.to_string());
                // Without an answer from Box, the token it has just accepted counts.
                let auth_health = if err.is_transient() {
                    AuthHealth::Healthy
                } else {
                    // Makes `follow_sign_in` ask again later, so that this does not last for ever.
                    self.sign_in.send_replace(SignIn::Refused(err.to_string()));
                    AuthHealth::NeedsReauth(err.to_string())
                };
                (None, None, None, auth_health)
            }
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
        self.ops.wake();
        self.refresh_tray().await;
        self.reconcile_alert_incidents().await;
        let status = self.build_status().await;

        if let Some(msg) = probe_failure {
            return Err(("auth_probe_failed", msg));
        }

        Ok((user_name, user_login, enterprise, status))
    }

    pub(in crate::daemon) async fn complete_setup(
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
        self.ops.wake();
        self.refresh_tray().await;
        Ok("Setup completed".to_string())
    }

    pub(in crate::daemon) async fn persist_upload_write_pacing_state(&self, force: bool) {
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
