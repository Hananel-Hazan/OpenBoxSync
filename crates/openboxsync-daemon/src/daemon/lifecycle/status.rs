use crate::daemon::*;

const FUSE_PROBE_CACHE_TTL: Duration = Duration::from_secs(30);

fn cached_probe_fuse_available() -> bool {
    static CACHE: StdMutex<Option<(Instant, bool)>> = StdMutex::new(None);
    let now = Instant::now();
    {
        let guard = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((checked_at, available)) = *guard {
            if now.saturating_duration_since(checked_at) < FUSE_PROBE_CACHE_TTL {
                return available;
            }
        }
    }
    let available = probe_fuse_available();
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = Some((now, available));
    available
}

impl DaemonController {
    pub(in crate::daemon) fn root_summary_for(
        &self,
        r: &SyncRoot,
        watched_ids: &[i64],
    ) -> RootStatusSummary {
        let all_roots = self.store.list_sync_roots().unwrap_or_default();
        self.root_summary_for_with_roots(r, watched_ids, &all_roots)
    }

    pub(in crate::daemon) fn root_summary_for_with_roots(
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
        self.build_status_and_pin_tray_icon().await.0
    }

    async fn build_status_and_pin_tray_icon(&self) -> (DaemonStatus, bool) {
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

        let waiting_folders = self.waiting_folders();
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

        let last_public_fp = Arc::clone(&self.last_public_status_fingerprint);
        let public_metrics_cache = Arc::clone(&self.public_metrics_cache);
        let started_at_unix_secs = self.started_at_unix_secs;
        let metrics_heartbeat_interval = self.metrics_heartbeat_interval;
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
            let rejected = if rejected_uploads_count > 0 {
                store.list_recent_rejected_uploads(10).unwrap_or_default()
            } else {
                Vec::new()
            };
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
                && !cached_probe_fuse_available()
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
            if !waiting_folders.is_empty() {
                let notice = tell_about_waiting(&waiting_folders);
                warnings.push(format!("[Waiting] {}", notice.text));
            }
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
            let disk_health = store.build_disk_health_summary(Utc::now()).ok().flatten();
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
                waiting_folders,
                circuit_breaker,
                circuit_breakers,
                move_rejections,
                update_status,
                transfer_settings,
                api_telemetry,
                alert_email: alert_email_summary,
                disk_health,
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
                let metrics_settings = store.prometheus_metrics_settings().unwrap_or_default();
                let pending_items_by_state = store
                    .count_non_synced_tracked_items_by_state()
                    .unwrap_or_default();
                let tracked_items_sum: u64 = pub_status
                    .roots
                    .iter()
                    .map(|r| r.tracked_items.max(0) as u64)
                    .sum();
                let upload_bytes_now = pub_status.upload_bytes_total.unwrap_or(0);
                let totals_cache_key = (tracked_items_sum, upload_bytes_now);
                let (backed_up_files, backed_up_bytes) = {
                    let cached = public_metrics_cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .backed_up_totals_cache
                        .filter(|(k, _)| *k == totals_cache_key)
                        .map(|(_, v)| v);
                    if let Some(hit) = cached {
                        hit
                    } else {
                        let fresh = store
                            .summarize_backed_up_file_totals()
                            .unwrap_or((0, 0));
                        public_metrics_cache
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .backed_up_totals_cache = Some((totals_cache_key, fresh));
                        fresh
                    }
                };
                pub_status = pub_status
                    .with_backup_telemetry(None, rejected_by_reason)
                    .with_active_unit_progress(active_ckpt_progress)
                    .with_public_observability(upload_bytes_per_sec, open_incidents_by_kind)
                    .with_unsnoozed_alert_incidents(unsnoozed_alert_incidents)
                    .with_backed_up_totals(
                        Some(backed_up_files),
                        Some(backed_up_bytes),
                        pending_items_by_state,
                    );
                // Write `public-status.json` ONLY when its semantic content changed (ignoring
                // ticking `uptime_secs` / `updated_at`) or the file does not exist yet so idle
                // `--system` daemons make zero periodic disk writes.
                let mut normalized = pub_status.clone();
                normalized.uptime_secs = 0;
                normalized.updated_at.clear();
                let fp_opt = serde_json::to_string(&normalized).ok();
                let needs_write = match &fp_opt {
                    Some(fp) => {
                        let guard = last_public_fp.lock().unwrap_or_else(|e| e.into_inner());
                        guard.as_deref() != Some(fp.as_str())
                            || !paths.public_status_path().exists()
                    }
                    None => true,
                };
                if needs_write && pub_status.write_to_app_paths(&paths).is_ok() {
                    if let Some(ref fp) = fp_opt {
                        *last_public_fp.lock().unwrap_or_else(|e| e.into_inner()) = Some(fp.clone());
                    }
                }

                // Opt-in Prometheus/OpenMetrics textfile export (`public-metrics.prom`):
                // write immediately on semantic change or target path change, plus refresh on the
                // configured heartbeat interval (5m default) so freshness alerts stay accurate.
                if metrics_settings.enabled {
                    let target_path = resolve_prometheus_metrics_path(
                        &paths,
                        metrics_settings.output_path.as_deref(),
                    );
                    let now_inst = Instant::now();
                    let (should_write_metrics, prev_path_to_clean) = {
                        let guard = public_metrics_cache
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        let path_changed = guard.last_written_path.as_deref()
                            != Some(target_path.as_path());
                        let fp_changed = match &fp_opt {
                            Some(fp) => {
                                guard.last_written_fingerprint.as_deref() != Some(fp.as_str())
                            }
                            None => true,
                        };
                        let heartbeat_due = guard
                            .last_written_at
                            .is_none_or(|ts| now_inst.saturating_duration_since(ts) >= metrics_heartbeat_interval);
                        let stale_prev = if path_changed {
                            guard.last_written_path.clone()
                        } else {
                            None
                        };
                        (
                            path_changed || fp_changed || heartbeat_due || !target_path.exists(),
                            stale_prev,
                        )
                    };
                    if should_write_metrics {
                        let rendered = render_prometheus_metrics(
                            &pub_status,
                            PrometheusMetricsSnapshotOptions::running_now(Some(
                                started_at_unix_secs,
                            )),
                        );
                        if write_prometheus_metrics_atomic(&target_path, &rendered).is_ok() {
                            if let Some(old_path) = prev_path_to_clean {
                                let _ = remove_prometheus_metrics_file(&old_path);
                            }
                            let mut guard = public_metrics_cache
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            guard.last_written_at = Some(now_inst);
                            guard.last_written_path = Some(target_path);
                            guard.last_written_fingerprint = fp_opt;
                        }
                    }
                } else {
                    let prev_path = {
                        let mut guard = public_metrics_cache
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        guard.last_written_at = None;
                        guard.last_written_fingerprint = None;
                        guard.last_written_path.take()
                    };
                    if let Some(old_path) = prev_path {
                        let _ = remove_prometheus_metrics_file(&old_path);
                    }
                }
            }
            let pin_tray_icon = store.pin_tray_icon().unwrap_or(false);
            (status, pin_tray_icon)
        })
        .await
        {
            return status;
        }

        (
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
                waiting_folders: Vec::new(),
                circuit_breakers: Vec::new(),
                move_rejections: Vec::new(),
                update_status: None,
                transfer_settings: None,
                api_telemetry: None,
                alert_email: None,
                disk_health: None,
                max_upload_size_bytes: None,
                last_sync_at: None,
                last_error: Some("status worker interrupted".to_string()),
            },
            false,
        )
    }

    pub(in crate::daemon) async fn build_tray_snapshot(&self) -> TraySnapshot {
        let (status, pin_tray_icon) = self.build_status_and_pin_tray_icon().await;
        let mut snap = TraySnapshot::from(&status);
        snap.pin_tray_icon = pin_tray_icon;
        snap
    }

    pub(in crate::daemon) async fn refresh_tray(&self) {
        self.events_wake.notify_one();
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
}

pub(in crate::daemon) fn build_root_summary_from_store(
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

pub(in crate::daemon) fn load_exclusions_by_root(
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

pub(in crate::daemon) fn compute_active_phase(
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
