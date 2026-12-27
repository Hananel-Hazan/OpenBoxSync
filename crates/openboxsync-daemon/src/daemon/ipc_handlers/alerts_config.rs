use super::{ipc_err, ipc_err_owned};
use crate::daemon::*;

impl DaemonController {
    pub(in crate::daemon) async fn current_transfer_settings_dto(&self) -> TransferSettingsDto {
        let low_freq_secs = (self.low_freq_scan_interval_ms.load(Ordering::Acquire) / 1000).max(1);
        let eff_up_kbps = self.bandwidth_limiter.max_upload_bytes_per_sec() / 1024;
        let eff_down_kbps = self.bandwidth_limiter.max_download_bytes_per_sec() / 1024;
        let st = self.state.lock().await;
        TransferSettingsDto {
            max_upload_kbps: st.transfer_settings.max_upload_kbps,
            max_download_kbps: st.transfer_settings.max_download_kbps,
            low_freq_scan_interval_secs: low_freq_secs,
            pacing: st.transfer_settings.pacing.clone(),
            effective_upload_kbps: eff_up_kbps,
            effective_download_kbps: eff_down_kbps,
            pacing_auto_paused: st.pacing_paused,
            pacing_active_reason: st.pacing_active_reason.clone(),
            environment: st.pacing_env,
        }
    }

    pub(in crate::daemon) async fn update_transfer_settings(
        &self,
        max_upload_kbps: Option<u64>,
        max_download_kbps: Option<u64>,
        low_freq_scan_interval_secs: Option<u64>,
        pacing: Option<openboxsync_core::pacing::AdaptivePacingPolicy>,
    ) -> Result<TransferSettingsDto, (&'static str, String)> {
        let normalized_pacing = match pacing {
            Some(pol) => Some(
                pol.normalized()
                    .map_err(|msg| ("invalid_pacing_policy", msg))?,
            ),
            None => None,
        };
        let store = Arc::clone(&self.store);
        let updated = tokio::task::spawn_blocking(move || {
            let mut cur = store
                .transfer_runtime_settings()
                .map_err(|e| ("db_error", e.to_string()))?;
            if let Some(up) = max_upload_kbps {
                cur.max_upload_kbps = up;
            }
            if let Some(down) = max_download_kbps {
                cur.max_download_kbps = down;
            }
            if let Some(secs) = low_freq_scan_interval_secs {
                cur.low_freq_scan_interval_secs = secs;
            }
            if let Some(pol) = normalized_pacing {
                cur.pacing = pol;
            }
            store
                .set_transfer_runtime_settings(&cur)
                .map_err(|e| ("db_error", e.to_string()))
        })
        .await
        .map_err(|e| ("internal_error", e.to_string()))??;

        if low_freq_scan_interval_secs.is_some() {
            self.low_freq_scan_interval_ms.store(
                updated
                    .low_freq_scan_interval_secs
                    .max(1)
                    .saturating_mul(1000),
                Ordering::Release,
            );
        }
        {
            let mut st = self.state.lock().await;
            st.transfer_settings = updated;
            // New explicit transfer/pacing settings take immediate effect without stale Resume override.
            st.pacing_override_until_clear = false;
        }
        self.nm_unavailable.store(false, Ordering::Relaxed);
        let _ = self.evaluate_and_apply_pacing().await;
        self.pacing_wake.notify_one();
        Ok(self.current_transfer_settings_dto().await)
    }

    pub(super) async fn ipc_update_transfer_settings(
        &self,
        max_upload_kbps: Option<u64>,
        max_download_kbps: Option<u64>,
        low_freq_scan_interval_secs: Option<u64>,
        pacing: Option<openboxsync_core::pacing::AdaptivePacingPolicy>,
    ) -> IpcResponse {
        match self
            .update_transfer_settings(
                max_upload_kbps,
                max_download_kbps,
                low_freq_scan_interval_secs,
                pacing,
            )
            .await
        {
            Ok(dto) => {
                self.refresh_tray().await;
                IpcResponse::Ok(IpcPayload::TransferSettings(dto))
            }
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_set_autostart(&self, enabled: bool) -> IpcResponse {
        match self.set_autostart(enabled).await {
            Ok(msg) => {
                let status = self.build_status().await;
                IpcResponse::Ok(IpcPayload::Ack {
                    message: msg,
                    status,
                })
            }
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_set_desktop_shortcut(&self, enabled: bool) -> IpcResponse {
        match self.set_desktop_shortcut(enabled).await {
            Ok(msg) => {
                let status = self.build_status().await;
                IpcResponse::Ok(IpcPayload::Ack {
                    message: msg,
                    status,
                })
            }
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_set_notification_mode(
        &self,
        mode: openboxsync_core::ipc::NotificationMode,
    ) -> IpcResponse {
        let store = Arc::clone(&self.store);
        match tokio::task::spawn_blocking(move || {
            store
                .set_notification_mode_meta(mode)
                .map_err(|e| e.to_string())
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()))
        {
            Ok(()) => {
                self.notifier.set_mode(mode);
                let status = self.build_status().await;
                IpcResponse::Ok(IpcPayload::Ack {
                    message: format!("Notification mode set to '{}'", mode.label()),
                    status,
                })
            }
            Err(message) => ipc_err_owned("db_error", message),
        }
    }

    pub(super) async fn ipc_check_for_updates(&self, ignore_skipped: bool) -> IpcResponse {
        let install_kind = self.effective_update_install_kind(None);
        match check_for_updates_for_kind(
            &self.store,
            &self.updater_config,
            &self.current_version,
            self.appimage_path_override.as_deref(),
            install_kind,
            ignore_skipped,
        )
        .await
        {
            Ok(dto) => {
                self.refresh_tray().await;
                IpcResponse::Ok(IpcPayload::UpdateStatus(dto))
            }
            Err(err) => ipc_err_owned("update_check_failed", err.to_string()),
        }
    }

    pub(super) async fn ipc_set_update_preferences(
        &self,
        auto_check_enabled: Option<bool>,
        skip_version: Option<Option<String>>,
    ) -> IpcResponse {
        if let Some(enabled) = auto_check_enabled {
            if let Err(err) = set_auto_update_check_enabled(&self.store, enabled) {
                return ipc_err_owned("db_error", err.to_string());
            }
        }
        if let Some(skip_opt) = skip_version {
            if let Err(err) = set_skipped_update_version(&self.store, skip_opt.as_deref()) {
                return ipc_err_owned("db_error", err.to_string());
            }
        }
        self.refresh_tray().await;
        let dto = load_cached_update_status_for_target(
            &self.store,
            &self.current_version,
            self.appimage_path_override.as_deref(),
            self.allow_standalone_self_update(),
        );
        IpcResponse::Ok(IpcPayload::UpdateStatus(dto))
    }

    pub(super) async fn ipc_apply_self_update(
        &self,
        relaunch_ui: bool,
        appimage_path: Option<&str>,
    ) -> IpcResponse {
        match self.apply_self_update(relaunch_ui, appimage_path).await {
            Ok(payload) => IpcResponse::Ok(payload),
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_get_alert_email_status(&self) -> IpcResponse {
        let paths = self.paths.clone();
        let store = Arc::clone(&self.store);
        let required = self.enforce_headless_alert_email_on_setup;
        let suggested = self.suggested_alert_recipient_email();
        match tokio::task::spawn_blocking(move || {
            build_alert_email_status_dto(&paths, &store, required, suggested, Utc::now())
        })
        .await
        {
            Ok(dto) => IpcResponse::Ok(IpcPayload::AlertEmailStatus(Box::new(dto))),
            Err(e) => ipc_err_owned("internal_error", e.to_string()),
        }
    }

    pub(super) async fn ipc_configure_alert_email(
        &self,
        config: openboxsync_core::alerts::AlertEmailConfigureRequest,
    ) -> IpcResponse {
        let paths = self.paths.clone();
        let store = Arc::clone(&self.store);
        let required = self.enforce_headless_alert_email_on_setup;
        let suggested = self.suggested_alert_recipient_email();
        match tokio::task::spawn_blocking(move || {
            configure_alert_email_in_paths(&paths, &store, config, required, suggested, Utc::now())
        })
        .await
        {
            Ok(Ok(dto)) => {
                self.reset_weekly_report_schedule_cache();
                self.refresh_tray().await;
                IpcResponse::Ok(IpcPayload::AlertEmailStatus(Box::new(dto)))
            }
            Ok(Err(err)) => ipc_err_owned(err.error_code(), err.friendly_message()),
            Err(e) => ipc_err_owned("internal_error", e.to_string()),
        }
    }

    pub(super) async fn ipc_send_alert_verification_code(
        &self,
        recipient: Option<&str>,
    ) -> IpcResponse {
        match send_alert_verification_codes_in_paths(
            &self.paths,
            &self.store,
            recipient,
            self.alert_transport_override.clone(),
            Utc::now(),
        )
        .await
        {
            Ok((recipients, expires_in_secs, message)) => {
                IpcResponse::Ok(IpcPayload::AlertVerificationSent {
                    recipients,
                    expires_in_secs,
                    message,
                })
            }
            Err(err) => ipc_err_owned(err.error_code(), err.friendly_message()),
        }
    }

    pub(super) async fn ipc_verify_alert_email_code(
        &self,
        recipient: Option<&str>,
        code: String,
    ) -> IpcResponse {
        let paths = self.paths.clone();
        let store = Arc::clone(&self.store);
        let required = self.enforce_headless_alert_email_on_setup;
        let suggested = self.suggested_alert_recipient_email();
        let recipient_owned = recipient.map(str::to_string);
        match tokio::task::spawn_blocking(move || {
            verify_alert_email_code_in_paths(
                &paths,
                &store,
                recipient_owned.as_deref(),
                &code,
                required,
                suggested,
                Utc::now(),
            )
        })
        .await
        {
            Ok(Ok((_verified_recip, dto))) => {
                self.reset_weekly_report_schedule_cache();
                self.refresh_tray().await;
                IpcResponse::Ok(IpcPayload::AlertEmailStatus(Box::new(dto)))
            }
            Ok(Err(err)) => ipc_err_owned(err.error_code(), err.friendly_message()),
            Err(e) => ipc_err_owned("internal_error", e.to_string()),
        }
    }

    pub(super) async fn ipc_send_test_alert_email(&self) -> IpcResponse {
        match send_test_alert_email_in_paths(
            &self.paths,
            &self.store,
            self.alert_transport_override.clone(),
            Utc::now(),
        )
        .await
        {
            Ok(message) => {
                let status = self.build_status().await;
                IpcResponse::Ok(IpcPayload::Ack { message, status })
            }
            Err(err) => ipc_err_owned(err.error_code(), err.friendly_message()),
        }
    }

    pub(super) async fn ipc_list_alert_incidents(
        &self,
        include_resolved: bool,
        limit: usize,
    ) -> IpcResponse {
        let store = Arc::clone(&self.store);
        match tokio::task::spawn_blocking(move || {
            list_alert_incidents_dto(&store, include_resolved, limit, Utc::now())
        })
        .await
        {
            Ok(Ok(incidents)) => IpcResponse::Ok(IpcPayload::AlertIncidents(incidents)),
            Ok(Err(e)) => ipc_err_owned("db_error", e.to_string()),
            Err(e) => ipc_err_owned("internal_error", e.to_string()),
        }
    }

    pub(super) async fn ipc_ack_alert_incident(
        &self,
        incident_key: String,
        snooze_secs: Option<u64>,
        until_changed: bool,
    ) -> IpcResponse {
        let store = Arc::clone(&self.store);
        let dur_secs = snooze_secs
            .unwrap_or(DEFAULT_ALERT_REMINDER_INTERVAL_SECS)
            .clamp(60, 365 * 24 * 3600);
        match tokio::task::spawn_blocking(move || {
            let now = Utc::now();
            let inc = if until_changed {
                store.acknowledge_alert_incident_until_changed(&incident_key, now)?
            } else {
                store.snooze_alert_incident(&incident_key, dur_secs, now)?
            };
            Ok::<_, openboxsync_core::db::DbError>(AlertIncidentDto::from_incident(inc, now))
        })
        .await
        {
            Ok(Ok(dto)) => {
                let msg = if until_changed {
                    format!(
                        "Acknowledged alert incident '{}' until its details change.",
                        dto.incident_key
                    )
                } else {
                    format!(
                        "Snoozed alert incident '{}' until {}.",
                        dto.incident_key,
                        dto.snoozed_until.as_deref().unwrap_or("later")
                    )
                };
                self.refresh_tray().await;
                if self.system_mode {
                    let _ = self.build_status().await;
                }
                IpcResponse::Ok(IpcPayload::AlertIncidentUpdated {
                    incident: dto,
                    message: msg,
                })
            }
            Ok(Err(e)) => ipc_err_owned("not_found", e.to_string()),
            Err(e) => ipc_err_owned("internal_error", e.to_string()),
        }
    }

    pub(in crate::daemon) async fn run_disk_health_check_pass(
        &self,
    ) -> openboxsync_core::disk_health::DiskHealthSnapshotDto {
        let store_for_cfg = Arc::clone(&self.store);
        let paths_for_cfg = self.paths.clone();
        let cache_dir = tokio::task::spawn_blocking(move || {
            store_for_cfg
                .load_hydration_settings(&paths_for_cfg)
                .map(|s| s.cache_dir)
                .unwrap_or_else(|_| paths_for_cfg.default_hydration_cache_dir())
        })
        .await
        .unwrap_or_else(|_| self.paths.default_hydration_cache_dir());

        let mut mon = self.disk_health_state.lock().await;
        let (inputs, present_mounts, configured_roles) =
            crate::disk_health::probe_monitored_local_disks(
                &self.paths,
                &self.store,
                &cache_dir,
                &mut mon,
            )
            .await;

        // Offload synchronous SQLite reconciliation onto the blocking pool so write-lock
        // contention during heavy backup scans never stalls Tokio async worker threads.
        // Clone the tiny monitor state so cancellation mid-await never loses prior anchors.
        let store_for_rec = Arc::clone(&self.store);
        let mut mon_copy = mon.clone();
        let (mon_back, snapshot, desktop_alerts, alerts_changed) =
            tokio::task::spawn_blocking(move || {
                let (snap, alerts, changed) = crate::disk_health::reconcile_disk_health_pass(
                    &store_for_rec,
                    &inputs,
                    &present_mounts,
                    &configured_roles,
                    Utc::now(),
                    &mut mon_copy,
                );
                (mon_copy, snap, alerts, changed)
            })
            .await
            .unwrap_or_else(|_| {
                (
                    mon.clone(),
                    openboxsync_core::disk_health::DiskHealthSnapshotDto::default(),
                    Vec::new(),
                    false,
                )
            });
        *mon = mon_back;
        drop(mon);

        for alert in desktop_alerts {
            let urgency = if alert.state == openboxsync_core::disk_health::DiskHealthState::Failing
            {
                NotificationUrgency::Critical
            } else {
                NotificationUrgency::Normal
            };
            let spec = crate::notifications::NotificationSpec::replaceable(
                format!("disk_health:{}", alert.disk_id),
                alert.title,
                alert.body,
                urgency,
                false,
                None,
            );
            self.notifier.notify_spec(spec);
        }
        if alerts_changed {
            self.wake_alert_dispatcher();
        }
        self.refresh_tray().await;
        if self.system_mode {
            let _ = self.build_status().await;
        }
        snapshot
    }

    pub(super) async fn ipc_get_disk_health(&self, refresh: bool) -> IpcResponse {
        if refresh {
            let snap = self.run_disk_health_check_pass().await;
            return IpcResponse::Ok(IpcPayload::DiskHealth(snap));
        }
        let store = Arc::clone(&self.store);
        match tokio::task::spawn_blocking(move || store.build_disk_health_snapshot(Utc::now()))
            .await
        {
            Ok(Ok(snap)) if !snap.disks.is_empty() => IpcResponse::Ok(IpcPayload::DiskHealth(snap)),
            Ok(Ok(_)) => {
                // First inspection before initial background probe: run one immediate check.
                let snap = self.run_disk_health_check_pass().await;
                IpcResponse::Ok(IpcPayload::DiskHealth(snap))
            }
            Ok(Err(e)) => ipc_err_owned("db_error", e.to_string()),
            Err(e) => ipc_err_owned("internal_error", e.to_string()),
        }
    }

    pub(super) async fn ipc_get_backup_report(&self) -> IpcResponse {
        let paths = self.paths.clone();
        let store = Arc::clone(&self.store);
        let system_mode = self.system_mode;
        match tokio::task::spawn_blocking(move || {
            let schedule = load_alert_email_config(&paths)
                .ok()
                .flatten()
                .map(|c| c.weekly_report)
                .unwrap_or_default();
            let host = local_hostname_label();
            let now_local = Local::now();
            build_backup_status_report(&store, &host, &schedule, false, system_mode, &now_local)
        })
        .await
        {
            Ok(Ok(report)) => IpcResponse::Ok(IpcPayload::BackupReport(Box::new(report))),
            Ok(Err(e)) => ipc_err_owned("db_error", e.to_string()),
            Err(e) => ipc_err_owned("internal_error", e.to_string()),
        }
    }

    pub(super) async fn ipc_send_backup_report(&self) -> IpcResponse {
        match send_backup_status_report_now(
            &self.paths,
            &self.store,
            self.system_mode,
            self.alert_transport_override.clone(),
        )
        .await
        {
            Ok((report, recipients)) => {
                let message = format!(
                    "Backup status report sent to {} verified recipient(s).",
                    recipients.len()
                );
                IpcResponse::Ok(IpcPayload::BackupReportSent {
                    report: Box::new(report),
                    recipients,
                    message,
                })
            }
            Err(err) => ipc_err_owned(err.error_code(), err.friendly_message()),
        }
    }

    pub(super) async fn ipc_update_weekly_report_schedule(
        &self,
        schedule: openboxsync_core::alerts::WeeklyReportSchedule,
    ) -> IpcResponse {
        let paths = self.paths.clone();
        let store = Arc::clone(&self.store);
        let required = self.enforce_headless_alert_email_on_setup;
        let suggested = self.suggested_alert_recipient_email();
        match tokio::task::spawn_blocking(move || {
            update_weekly_report_schedule_in_paths(&paths, schedule)?;
            Ok::<_, openboxsync_core::alerts::AlertOperationError>(build_alert_email_status_dto(
                &paths,
                &store,
                required,
                suggested,
                Utc::now(),
            ))
        })
        .await
        {
            Ok(Ok(dto)) => {
                self.reset_weekly_report_schedule_cache();
                IpcResponse::Ok(IpcPayload::AlertEmailStatus(Box::new(dto)))
            }
            Ok(Err(err)) => ipc_err_owned(err.error_code(), err.friendly_message()),
            Err(e) => ipc_err_owned("internal_error", e.to_string()),
        }
    }

    pub(in crate::daemon) async fn set_autostart(
        &self,
        enabled: bool,
    ) -> Result<String, (&'static str, String)> {
        let Some(exec_path) = self.env.current_exec.as_deref() else {
            return Err((
                "no_exec_path",
                "Cannot configure autostart without executable path".to_string(),
            ));
        };
        let action =
            set_autostart_enabled(&self.store, &self.env.real_user_home, exec_path, enabled)
                .map_err(|e| ("autostart_failed", e.to_string()))?;
        self.refresh_tray().await;
        Ok(match action {
            AutostartAction::Created(p)
            | AutostartAction::Updated { path: p, .. }
            | AutostartAction::UpToDate(p) => {
                format!("Enabled Start on Login ({})", p.display())
            }
            AutostartAction::Removed(p) => {
                format!("Disabled Start on Login (removed {})", p.display())
            }
            AutostartAction::DisabledNoOp => "Start on Login is disabled".to_string(),
            AutostartAction::SkippedNoExecPath => {
                "Skipped Start on Login update (no executable path)".to_string()
            }
        })
    }

    pub(in crate::daemon) async fn set_desktop_shortcut(
        &self,
        enabled: bool,
    ) -> Result<String, (&'static str, String)> {
        let Some(exec_path) = self.env.current_exec.as_deref() else {
            return Err((
                "no_exec_path",
                "Cannot configure desktop shortcut without executable path".to_string(),
            ));
        };
        let action =
            set_desktop_shortcut_enabled(&self.store, &self.env.real_user_home, exec_path, enabled)
                .map_err(|e| ("desktop_shortcut_failed", e.to_string()))?;
        self.refresh_tray().await;
        Ok(match action {
            AutostartAction::Created(p)
            | AutostartAction::Updated { path: p, .. }
            | AutostartAction::UpToDate(p) => {
                format!("Added OpenBoxSync icon to Start Menu ({})", p.display())
            }
            AutostartAction::Removed(p) => {
                format!("Removed OpenBoxSync from Start Menu ({})", p.display())
            }
            AutostartAction::DisabledNoOp => "OpenBoxSync Start Menu icon is removed".to_string(),
            AutostartAction::SkippedNoExecPath => {
                "Skipped Start Menu shortcut update (no executable path)".to_string()
            }
        })
    }

    pub(in crate::daemon) async fn system_info(&self) -> SystemCheckInfo {
        let (inotify_max_user_watches, fuse_available) = tokio::task::spawn_blocking(|| {
            #[cfg(target_os = "linux")]
            let inotify_max = std::fs::read_to_string("/proc/sys/fs/inotify/max_user_watches")
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok());
            #[cfg(not(target_os = "linux"))]
            let inotify_max: Option<u64> = None;
            (inotify_max, probe_fuse_available())
        })
        .await
        .unwrap_or((None, false));
        let appimage_path = std::env::var_os("APPIMAGE")
            .filter(|v| !v.is_empty())
            .map(|v| PathBuf::from(v).display().to_string());
        let non_portable = self.env.real_user_home.default_non_portable_state_root();
        let is_portable_appimage = appimage_path.is_some() && self.paths.root() != non_portable;
        let tray_watcher_available = crate::tray::probe_tray_watcher_available().await;

        SystemCheckInfo {
            state_root: self.paths.root().display().to_string(),
            real_user_home: self.env.real_user_home.path().display().to_string(),
            default_sync_root: self
                .env
                .real_user_home
                .default_sync_root()
                .display()
                .to_string(),
            machine_id: self.env.machine_id.clone(),
            inotify_max_user_watches,
            is_portable_appimage,
            appimage_path,
            tray_watcher_available,
            fuse_available,
        }
    }

    pub(super) async fn ipc_get_metrics_settings(&self) -> IpcResponse {
        let store = Arc::clone(&self.store);
        let paths = self.paths.clone();
        match tokio::task::spawn_blocking(move || {
            let settings = store
                .prometheus_metrics_settings()
                .map_err(|e| ("db_error", e.to_string()))?;
            let effective =
                resolve_prometheus_metrics_path(&paths, settings.output_path.as_deref());
            Ok::<_, (&'static str, String)>(openboxsync_core::ipc::MetricsSettingsDto {
                enabled: settings.enabled,
                effective_path: effective.display().to_string(),
                custom_output_path: settings.output_path,
                file_exists: effective.is_file(),
                heartbeat_interval_secs: PROMETHEUS_METRICS_HEARTBEAT_SECS,
            })
        })
        .await
        {
            Ok(Ok(dto)) => IpcResponse::Ok(IpcPayload::MetricsSettings(dto)),
            Ok(Err(err)) => ipc_err(err),
            Err(err) => ipc_err_owned("internal_error", err.to_string()),
        }
    }

    pub(super) async fn ipc_set_metrics_settings(
        &self,
        enabled: bool,
        output_path: Option<String>,
        clear_output_path: bool,
    ) -> IpcResponse {
        let store = Arc::clone(&self.store);
        let paths = self.paths.clone();
        let metrics_cache = Arc::clone(&self.public_metrics_cache);
        let updated = tokio::task::spawn_blocking(move || {
            let mut settings = store
                .prometheus_metrics_settings()
                .map_err(|e| ("db_error", e.to_string()))?;
            let prev_effective =
                resolve_prometheus_metrics_path(&paths, settings.output_path.as_deref());
            if clear_output_path {
                settings.output_path = None;
            } else if let Some(raw) = output_path {
                let validated = validate_prometheus_metrics_path(&paths, &raw)
                    .map_err(|msg| ("invalid_metrics_path", msg))?;
                settings.output_path = Some(validated.to_string_lossy().into_owned());
            }
            settings.enabled = enabled;
            store
                .set_prometheus_metrics_settings(&settings)
                .map_err(|e| ("db_error", e.to_string()))?;
            let next_effective =
                resolve_prometheus_metrics_path(&paths, settings.output_path.as_deref());
            if !settings.enabled {
                let _ = remove_prometheus_metrics_file(&prev_effective);
                let _ = remove_prometheus_metrics_file(&next_effective);
            } else if prev_effective != next_effective {
                let _ = remove_prometheus_metrics_file(&prev_effective);
            }
            {
                let mut guard = metrics_cache.lock().unwrap_or_else(|e| e.into_inner());
                guard.last_written_at = None;
                guard.last_written_fingerprint = None;
                if !settings.enabled {
                    guard.last_written_path = None;
                }
            }
            Ok::<_, (&'static str, String)>((settings, next_effective))
        })
        .await;

        let (settings, effective) = match updated {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) => return ipc_err(err),
            Err(err) => return ipc_err_owned("internal_error", err.to_string()),
        };

        if settings.enabled && self.system_mode {
            let _ = self.build_status().await;
        }
        IpcResponse::Ok(IpcPayload::MetricsSettings(
            openboxsync_core::ipc::MetricsSettingsDto {
                enabled: settings.enabled,
                effective_path: effective.display().to_string(),
                custom_output_path: settings.output_path,
                file_exists: effective.is_file(),
                heartbeat_interval_secs: PROMETHEUS_METRICS_HEARTBEAT_SECS,
            },
        ))
    }
}
