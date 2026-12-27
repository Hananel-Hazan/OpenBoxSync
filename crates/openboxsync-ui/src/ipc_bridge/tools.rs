//! Ignore rules, local background probes, alert email, config profile, diagnostics, and activity history IPC.

use super::{IpcBridge, UiEvent, MAX_SYNC_BUSY_RETRIES};
use openboxsync_core::db::StateStore;
use openboxsync_core::ipc::{
    apply_offline_ignore_mutation, build_ignore_rules_snapshot, evaluate_ignore_path_test,
    ActivityHistoryFilter, AppConfigSnapshot, IgnoreRuleMutation, IgnoreRulesUpdateResultDto,
    IpcClient, IpcPayload, IpcRequest, IpcResponse, NoisyFolderAdvisorDto,
};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

impl IpcBridge {
    pub fn refresh_ignore_rules(&self) {
        let sock = self.paths.socket_path();
        let paths = self.paths.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res = match IpcClient::send(&sock, &IpcRequest::GetIgnoreRules).await {
                Ok(IpcResponse::Ok(IpcPayload::IgnoreRules(snap))) => Ok(snap),
                Ok(IpcResponse::Ok(other)) => {
                    Err(format!("unexpected ignore_rules payload: {other:?}"))
                }
                Ok(IpcResponse::Error { code, message }) => Err(format!("[{code}] {message}")),
                Err(err) => {
                    let err_str = err.to_string();
                    if crate::state::is_daemon_socket_down_error(&err_str) {
                        tokio::task::spawn_blocking(move || {
                            paths.ensure_dirs().map_err(|e| e.to_string())?;
                            let store =
                                StateStore::open_in_app_paths(&paths).map_err(|e| e.to_string())?;
                            build_ignore_rules_snapshot(&store).map_err(|e| e.to_string())
                        })
                        .await
                        .map_err(|e| format!("offline ignore load task failed: {e}"))
                        .and_then(|r| r)
                    } else {
                        Err(err_str)
                    }
                }
            };
            let _ = tx.send(UiEvent::IgnoreRulesLoaded(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn update_ignore_rules(&self, mutation: IgnoreRuleMutation) {
        let clear_draft = matches!(
            mutation,
            IgnoreRuleMutation::AddGlobalRule { .. } | IgnoreRuleMutation::AddRootRule { .. }
        );
        let sock = self.paths.socket_path();
        let paths = self.paths.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        let base_retry_delay = (self.sync_busy_retry_delay / 5)
            .clamp(Duration::from_millis(20), Duration::from_millis(350));
        self.rt.spawn(async move {
            let mut result: Option<Result<Box<IgnoreRulesUpdateResultDto>, String>> = None;
            let mut socket_down_seen = false;
            for attempt in 0..=MAX_SYNC_BUSY_RETRIES {
                let req = IpcRequest::UpdateIgnoreRules {
                    mutation: mutation.clone(),
                };
                match IpcClient::send(&sock, &req).await {
                    Ok(IpcResponse::Ok(IpcPayload::IgnoreRulesUpdated(out))) => {
                        result = Some(Ok(out));
                        break;
                    }
                    Ok(IpcResponse::Ok(other)) => {
                        result = Some(Err(format!(
                            "unexpected ignore_rules_updated payload: {other:?}"
                        )));
                        break;
                    }
                    Ok(IpcResponse::Error { code, message }) => {
                        if code == "sync_busy" && attempt < MAX_SYNC_BUSY_RETRIES {
                            tokio::time::sleep(base_retry_delay * ((attempt as u32) + 1)).await;
                            continue;
                        }
                        result = Some(Err(format!("[{code}] {message}")));
                        break;
                    }
                    Err(err) => {
                        let err_str = err.to_string();
                        if crate::state::is_daemon_socket_down_error(&err_str) {
                            socket_down_seen = true;
                            if attempt < MAX_SYNC_BUSY_RETRIES {
                                tokio::time::sleep(base_retry_delay * ((attempt as u32) + 1)).await;
                                continue;
                            }
                            break;
                        }
                        result = Some(Err(err_str));
                        break;
                    }
                }
            }

            let final_res = match result {
                Some(r) => r,
                None if socket_down_seen => tokio::task::spawn_blocking(move || {
                    paths.ensure_dirs().map_err(|e| e.to_string())?;
                    let store = StateStore::open_in_app_paths(&paths).map_err(|e| e.to_string())?;
                    let mut out = apply_offline_ignore_mutation(&store, mutation)?;
                    out.message.push_str(
                        " (saved directly — background sync will pick up changes automatically)",
                    );
                    Ok(Box::new(out))
                })
                .await
                .map_err(|e| format!("offline ignore update task failed: {e}"))
                .and_then(|r| r),
                None => Err("Could not reach background sync service.".to_string()),
            };

            let _ = tx.send(UiEvent::IgnoreRulesUpdated {
                clear_draft,
                result: final_res,
            });
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn preview_ignore_draft(&self, scope_root_id: Option<i64>, draft_pattern: String) {
        let seq = self.ignore_draft_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let gen_arc = Arc::clone(&self.ignore_draft_gen);
        let sock = self.paths.socket_path();
        let paths = self.paths.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        let req = IpcRequest::TestIgnorePath {
            root_id: scope_root_id,
            sample_path: String::new(),
            is_dir: false,
            draft_pattern: Some(draft_pattern.clone()),
            draft_root_id: scope_root_id,
        };
        self.rt.spawn(async move {
            let res = match IpcClient::send(&sock, &req).await {
                Ok(IpcResponse::Ok(IpcPayload::IgnorePathTested(out))) => Ok(out),
                Ok(IpcResponse::Ok(other)) => {
                    Err(format!("unexpected ignore_path_tested payload: {other:?}"))
                }
                Ok(IpcResponse::Error { code, message }) => Err(format!("[{code}] {message}")),
                Err(err) => {
                    let err_str = err.to_string();
                    if crate::state::is_daemon_socket_down_error(&err_str) {
                        tokio::task::spawn_blocking(move || {
                            paths.ensure_dirs().map_err(|e| e.to_string())?;
                            let store =
                                StateStore::open_in_app_paths(&paths).map_err(|e| e.to_string())?;
                            evaluate_ignore_path_test(
                                &store,
                                scope_root_id,
                                "",
                                false,
                                Some(&draft_pattern),
                                scope_root_id,
                            )
                            .map(Box::new)
                        })
                        .await
                        .map_err(|e| format!("offline ignore preview task failed: {e}"))
                        .and_then(|r| r)
                    } else {
                        Err(err_str)
                    }
                }
            };
            if gen_arc.load(Ordering::SeqCst) == seq {
                let _ = tx.send(UiEvent::IgnoreDraftPreviewed(res));
                if let Some(ctx) = ctx_cell.get() {
                    ctx.request_repaint();
                }
            }
        });
    }

    pub fn test_ignore_path(
        &self,
        root_id: Option<i64>,
        sample_path: String,
        is_dir: bool,
        draft_pattern: Option<String>,
        draft_root_id: Option<i64>,
    ) {
        let seq = self.ignore_test_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let gen_arc = Arc::clone(&self.ignore_test_gen);
        let sock = self.paths.socket_path();
        let paths = self.paths.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        let req = IpcRequest::TestIgnorePath {
            root_id,
            sample_path: sample_path.clone(),
            is_dir,
            draft_pattern: draft_pattern.clone(),
            draft_root_id,
        };
        self.rt.spawn(async move {
            let res = match IpcClient::send(&sock, &req).await {
                Ok(IpcResponse::Ok(IpcPayload::IgnorePathTested(out))) => Ok(out),
                Ok(IpcResponse::Ok(other)) => {
                    Err(format!("unexpected ignore_path_tested payload: {other:?}"))
                }
                Ok(IpcResponse::Error { code, message }) => Err(format!("[{code}] {message}")),
                Err(err) => {
                    let err_str = err.to_string();
                    if crate::state::is_daemon_socket_down_error(&err_str) {
                        tokio::task::spawn_blocking(move || {
                            paths.ensure_dirs().map_err(|e| e.to_string())?;
                            let store =
                                StateStore::open_in_app_paths(&paths).map_err(|e| e.to_string())?;
                            evaluate_ignore_path_test(
                                &store,
                                root_id,
                                &sample_path,
                                is_dir,
                                draft_pattern.as_deref(),
                                draft_root_id,
                            )
                            .map(Box::new)
                        })
                        .await
                        .map_err(|e| format!("offline ignore test task failed: {e}"))
                        .and_then(|r| r)
                    } else {
                        Err(err_str)
                    }
                }
            };
            if gen_arc.load(Ordering::SeqCst) == seq {
                let _ = tx.send(UiEvent::IgnorePathTested(res));
                if let Some(ctx) = ctx_cell.get() {
                    ctx.request_repaint();
                }
            }
        });
    }

    pub fn analyze_noisy_folders(&self, root_id: Option<i64>, limit: usize) {
        let sock = self.paths.socket_path();
        let paths = self.paths.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res =
                match IpcClient::send(&sock, &IpcRequest::AnalyzeNoisyFolders { root_id, limit })
                    .await
                {
                    Ok(IpcResponse::Ok(IpcPayload::NoisyFolders(dto))) => Ok(dto),
                    Ok(IpcResponse::Ok(other)) => {
                        Err(format!("unexpected noisy_folders payload: {other:?}"))
                    }
                    Ok(IpcResponse::Error { code, message }) => Err(format!("[{code}] {message}")),
                    Err(err) => {
                        let err_str = err.to_string();
                        if crate::state::is_daemon_socket_down_error(&err_str) {
                            let capped = limit.clamp(1, 100);
                            tokio::task::spawn_blocking(move || {
                                paths.ensure_dirs().map_err(|e| e.to_string())?;
                                let store = StateStore::open_in_app_paths(&paths)
                                    .map_err(|e| e.to_string())?;
                                let candidates = store
                                    .analyze_noisy_folders(root_id, capped)
                                    .map_err(|e| e.to_string())?;
                                Ok(NoisyFolderAdvisorDto {
                                    target_root_id: root_id,
                                    candidates,
                                })
                            })
                            .await
                            .map_err(|e| format!("offline noisy folder analysis failed: {e}"))
                            .and_then(|r| r)
                        } else {
                            Err(err_str)
                        }
                    }
                };
            let _ = tx.send(UiEvent::NoisyFoldersAnalyzed(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    /// Loads the host CJK fallback font on a background thread once CJK text is observed in the UI.
    pub fn load_cjk_font_async(&self) {
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn_blocking(move || {
            let bytes = crate::fonts::load_cjk_fallback_font();
            let _ = tx.send(UiEvent::CjkFontLoaded(bytes));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    /// Probes whether `path` exists as a directory and contains non-ignored user files/folders off
    /// the UI thread so render frames never invoke synchronous `std::fs` metadata or `read_dir`.
    pub fn probe_dir_non_empty(&self, path: PathBuf) {
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn_blocking(move || {
            let exists_dir = path.is_dir();
            let non_empty = if exists_dir {
                crate::state::dir_has_non_ignored_entries(&path)
            } else {
                false
            };
            let _ = tx.send(UiEvent::DirNonEmptyProbed {
                path,
                exists_dir,
                non_empty,
            });
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    /// Loads optional `/var/lib/openboxsync/public-status.json` off the UI thread so Settings
    /// never performs synchronous disk I/O during frame rendering.
    pub fn refresh_system_backup_status(&self) {
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn_blocking(move || {
            let status_path = std::env::var_os("OPENBOXSYNC_SYSTEM_STATUS_PATH")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    PathBuf::from(openboxsync_core::paths::DEFAULT_SYSTEM_STATE_ROOT)
                        .join(openboxsync_core::paths::PUBLIC_SYSTEM_STATUS_FILENAME)
                });
            let fresh =
                openboxsync_core::service::SystemBackupPublicStatus::load_from_path(&status_path);
            let _ = tx.send(UiEvent::SystemBackupStatusLoaded(fresh));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn refresh_alert_email_status(&self) {
        let sock = self.paths.socket_path();
        let paths = self.paths.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res = match IpcClient::send(&sock, &IpcRequest::GetAlertEmailStatus).await {
                Ok(IpcResponse::Ok(IpcPayload::AlertEmailStatus(dto))) => Ok(dto),
                Ok(IpcResponse::Error { message, .. }) => Err(message),
                Ok(other) => Err(format!("Unexpected response: {other:?}")),
                Err(_) => {
                    // Offline fallback when daemon is briefly restarting.
                    tokio::task::spawn_blocking(move || {
                        let store = openboxsync_core::db::StateStore::open_in_app_paths(&paths)
                            .map_err(|e| e.to_string())?;
                        Ok(Box::new(
                            openboxsync_core::alerts::build_alert_email_status_dto(
                                &paths,
                                &store,
                                false,
                                None,
                                chrono::Utc::now(),
                            ),
                        ))
                    })
                    .await
                    .unwrap_or_else(|e| Err(e.to_string()))
                }
            };
            let _ = tx.send(UiEvent::AlertEmailStatusLoaded(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn configure_alert_email(
        &self,
        config: openboxsync_core::alerts::AlertEmailConfigureRequest,
        send_code_after: bool,
    ) {
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res = match IpcClient::send(
                &sock,
                &IpcRequest::ConfigureAlertEmail {
                    config: Box::new(config),
                },
            )
            .await
            {
                Ok(IpcResponse::Ok(IpcPayload::AlertEmailStatus(dto))) => Ok(dto),
                Ok(IpcResponse::Error { message, .. }) => Err(message),
                Ok(other) => Err(format!("Unexpected response: {other:?}")),
                Err(e) => Err(e.to_string()),
            };
            let _ = tx.send(UiEvent::AlertEmailConfigured {
                send_code_after,
                result: res,
            });
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn send_alert_verification_code(&self, recipient: Option<String>) {
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res =
                match IpcClient::send(&sock, &IpcRequest::SendAlertVerificationCode { recipient })
                    .await
                {
                    Ok(IpcResponse::Ok(IpcPayload::AlertVerificationSent { message, .. })) => {
                        Ok(message)
                    }
                    Ok(IpcResponse::Error { message, .. }) => Err(message),
                    Ok(other) => Err(format!("Unexpected response: {other:?}")),
                    Err(e) => Err(e.to_string()),
                };
            let _ = tx.send(UiEvent::AlertVerificationSent(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn verify_alert_email_code(&self, recipient: Option<String>, code: String) {
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res =
                match IpcClient::send(&sock, &IpcRequest::VerifyAlertEmailCode { recipient, code })
                    .await
                {
                    Ok(IpcResponse::Ok(IpcPayload::AlertEmailStatus(dto))) => Ok(dto),
                    Ok(IpcResponse::Error { message, .. }) => Err(message),
                    Ok(other) => Err(format!("Unexpected response: {other:?}")),
                    Err(e) => Err(e.to_string()),
                };
            let _ = tx.send(UiEvent::AlertCodeVerified(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn send_test_alert_email(&self) {
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res = match IpcClient::send(&sock, &IpcRequest::SendTestAlertEmail).await {
                Ok(IpcResponse::Ok(IpcPayload::Ack { message, .. })) => Ok(message),
                Ok(IpcResponse::Error { message, .. }) => Err(message),
                Ok(other) => Err(format!("Unexpected response: {other:?}")),
                Err(e) => Err(e.to_string()),
            };
            let _ = tx.send(UiEvent::AlertTestEmailSent(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn send_backup_report_now(&self) {
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res = match IpcClient::send(&sock, &IpcRequest::SendBackupReport).await {
                Ok(IpcResponse::Ok(IpcPayload::BackupReportSent { message, .. })) => Ok(message),
                Ok(IpcResponse::Error { message, .. }) => Err(message),
                Ok(other) => Err(format!("Unexpected response: {other:?}")),
                Err(e) => Err(e.to_string()),
            };
            let _ = tx.send(UiEvent::AlertTestEmailSent(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn update_weekly_report_schedule(
        &self,
        schedule: openboxsync_core::alerts::WeeklyReportSchedule,
    ) {
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res =
                match IpcClient::send(&sock, &IpcRequest::UpdateWeeklyReportSchedule { schedule })
                    .await
                {
                    Ok(IpcResponse::Ok(IpcPayload::AlertEmailStatus(dto))) => Ok(dto),
                    Ok(IpcResponse::Error { message, .. }) => Err(message),
                    Ok(other) => Err(format!("Unexpected response: {other:?}")),
                    Err(e) => Err(e.to_string()),
                };
            let _ = tx.send(UiEvent::AlertEmailConfigured {
                send_code_after: false,
                result: res,
            });
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn list_alert_incidents(&self, include_resolved: bool, limit: usize) {
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res = match IpcClient::send(
                &sock,
                &IpcRequest::ListAlertIncidents {
                    include_resolved,
                    limit,
                },
            )
            .await
            {
                Ok(IpcResponse::Ok(IpcPayload::AlertIncidents(list))) => Ok(list),
                Ok(IpcResponse::Error { message, .. }) => Err(message),
                Ok(other) => Err(format!("Unexpected response: {other:?}")),
                Err(e) => Err(e.to_string()),
            };
            let _ = tx.send(UiEvent::AlertIncidentsLoaded(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn ack_alert_incident(&self, incident_key: String, snooze_secs: u64) {
        self.send_ack_alert_incident(incident_key, Some(snooze_secs), false);
    }

    pub fn acknowledge_alert_incident_until_changed(&self, incident_key: String) {
        self.send_ack_alert_incident(incident_key, None, true);
    }

    pub fn refresh_disk_health(&self, refresh: bool) {
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res = match IpcClient::send(&sock, &IpcRequest::GetDiskHealth { refresh }).await {
                Ok(IpcResponse::Ok(IpcPayload::DiskHealth(snap))) => Ok(snap),
                Ok(IpcResponse::Ok(other)) => {
                    Err(format!("unexpected disk_health payload: {other:?}"))
                }
                Ok(IpcResponse::Error { code, message }) => Err(format!("[{code}] {message}")),
                Err(e) => Err(e.to_string()),
            };
            let _ = tx.send(UiEvent::DiskHealthLoaded(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    fn send_ack_alert_incident(
        &self,
        incident_key: String,
        snooze_secs: Option<u64>,
        until_changed: bool,
    ) {
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res = match IpcClient::send(
                &sock,
                &IpcRequest::AckAlertIncident {
                    incident_key,
                    snooze_secs,
                    until_changed,
                },
            )
            .await
            {
                Ok(IpcResponse::Ok(IpcPayload::AlertIncidentUpdated { incident, message })) => {
                    Ok((incident, message))
                }
                Ok(IpcResponse::Error { message, .. }) => Err(message),
                Ok(other) => Err(format!("Unexpected response: {other:?}")),
                Err(e) => Err(e.to_string()),
            };
            let _ = tx.send(UiEvent::AlertIncidentAcked(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn export_config_profile(&self, dest_path: PathBuf) {
        let sock = self.paths.socket_path();
        let paths = self.paths.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let snap_res: Result<AppConfigSnapshot, String> =
                match IpcClient::send(&sock, &IpcRequest::ExportConfigSnapshot).await {
                    Ok(IpcResponse::Ok(IpcPayload::ConfigSnapshot(snap))) => Ok(*snap),
                    Ok(IpcResponse::Error { message, .. }) => Err(message),
                    Ok(other) => Err(format!("Unexpected response: {other:?}")),
                    Err(_) => tokio::task::spawn_blocking(move || {
                        let store =
                            StateStore::open_in_app_paths(&paths).map_err(|e| e.to_string())?;
                        store
                            .export_config_snapshot(&paths)
                            .map_err(|e| e.to_string())
                    })
                    .await
                    .unwrap_or_else(|e| Err(e.to_string())),
                };
            let res = match snap_res {
                Ok(snap) => {
                    let dest_clone = dest_path.clone();
                    tokio::task::spawn_blocking(move || {
                        let json = serde_json::to_vec_pretty(&snap).map_err(|e| e.to_string())?;
                        openboxsync_core::paths::write_file_atomic_preserve_dir(
                            &dest_clone,
                            &json,
                            0o600,
                        )
                        .map_err(|e| e.to_string())?;
                        Ok::<_, String>(format!(
                            "Exported non-secret profile ({} folder(s)) to {}",
                            snap.roots.len(),
                            dest_clone.display()
                        ))
                    })
                    .await
                    .unwrap_or_else(|e| Err(e.to_string()))
                }
                Err(e) => Err(e),
            };
            let _ = tx.send(UiEvent::ConfigProfileExported(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn dry_run_import_config_profile(&self, source_path: PathBuf, include_roots: bool) {
        let sock = self.paths.socket_path();
        let paths = self.paths.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        let src_str = source_path.display().to_string();
        self.rt.spawn(async move {
            let parsed = tokio::task::spawn_blocking(move || {
                let raw = std::fs::read_to_string(&source_path)
                    .map_err(|e| format!("Could not read profile file: {e}"))?;
                serde_json::from_str::<AppConfigSnapshot>(&raw)
                    .map_err(|e| format!("Invalid profile JSON: {e}"))
            })
            .await
            .unwrap_or_else(|e| Err(e.to_string()));

            let result = match parsed {
                Ok(snap) => {
                    let req_snap = snap.clone();
                    let rep_res = match IpcClient::send(
                        &sock,
                        &IpcRequest::ImportConfigSnapshot {
                            snapshot: Box::new(req_snap),
                            dry_run: true,
                            include_roots,
                        },
                    )
                    .await
                    {
                        Ok(IpcResponse::Ok(IpcPayload::ConfigImportReport(rep))) => Ok(rep),
                        Ok(IpcResponse::Error { message, .. }) => Err(message),
                        Ok(other) => Err(format!("Unexpected response: {other:?}")),
                        Err(_) => {
                            let snap_off = snap.clone();
                            tokio::task::spawn_blocking(move || {
                                let store = StateStore::open_in_app_paths(&paths)
                                    .map_err(|e| e.to_string())?;
                                store
                                    .validate_and_import_config_snapshot(
                                        &paths,
                                        &snap_off,
                                        true,
                                        include_roots,
                                    )
                                    .map(Box::new)
                                    .map_err(|e| e.to_string())
                            })
                            .await
                            .unwrap_or_else(|e| Err(e.to_string()))
                        }
                    };
                    rep_res.map(|rep| (Box::new(snap), rep))
                }
                Err(e) => Err(e),
            };
            let _ = tx.send(UiEvent::ConfigProfileDryRunReady {
                source_path: src_str,
                result,
            });
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn apply_imported_config_profile(&self, snapshot: AppConfigSnapshot, include_roots: bool) {
        let sock = self.paths.socket_path();
        let paths = self.paths.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res = match IpcClient::send(
                &sock,
                &IpcRequest::ImportConfigSnapshot {
                    snapshot: Box::new(snapshot.clone()),
                    dry_run: false,
                    include_roots,
                },
            )
            .await
            {
                Ok(IpcResponse::Ok(IpcPayload::ConfigImportReport(rep))) => Ok(rep),
                Ok(IpcResponse::Error { message, .. }) => Err(message),
                Ok(other) => Err(format!("Unexpected response: {other:?}")),
                Err(_) => tokio::task::spawn_blocking(move || {
                    let store = StateStore::open_in_app_paths(&paths).map_err(|e| e.to_string())?;
                    store
                        .validate_and_import_config_snapshot(
                            &paths,
                            &snapshot,
                            false,
                            include_roots,
                        )
                        .map(Box::new)
                        .map_err(|e| e.to_string())
                })
                .await
                .unwrap_or_else(|e| Err(e.to_string())),
            };
            let _ = tx.send(UiEvent::ConfigProfileImported(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn export_diagnostic_bundle(&self, output_path: PathBuf, include_perf: bool) {
        let sock = self.paths.socket_path();
        let paths = self.paths.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res = match IpcClient::send(
                &sock,
                &IpcRequest::ExportDiagnosticBundle {
                    output_path: output_path.display().to_string(),
                    include_perf,
                },
            )
            .await
            {
                Ok(IpcResponse::Ok(IpcPayload::DiagnosticBundleExported(rep))) => Ok(rep),
                Ok(IpcResponse::Error { message, .. }) => Err(message),
                Ok(other) => Err(format!("Unexpected response: {other:?}")),
                Err(_) => tokio::task::spawn_blocking(move || {
                    let store = StateStore::open_in_app_paths(&paths).map_err(|e| e.to_string())?;
                    openboxsync_core::diagnostics::export_diagnostic_bundle_zip(
                        &paths,
                        &store,
                        None,
                        &output_path,
                        &openboxsync_core::diagnostics::DiagnosticBundleOptions { include_perf },
                    )
                    .map_err(|e| e.to_string())
                })
                .await
                .unwrap_or_else(|e| Err(e.to_string())),
            };
            let _ = tx.send(UiEvent::DiagnosticBundleExported(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn query_activity_history(
        &self,
        filter: ActivityHistoryFilter,
        search: Option<String>,
        limit: usize,
    ) {
        let sock = self.paths.socket_path();
        let paths = self.paths.clone();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res = match IpcClient::send(
                &sock,
                &IpcRequest::QueryActivityHistory {
                    filter,
                    search: search.clone(),
                    limit,
                },
            )
            .await
            {
                Ok(IpcResponse::Ok(IpcPayload::ActivityHistory(snap))) => Ok(snap),
                Ok(IpcResponse::Error { message, .. }) => Err(message),
                Ok(other) => Err(format!("Unexpected response: {other:?}")),
                Err(_) => tokio::task::spawn_blocking(move || {
                    let store = StateStore::open_in_app_paths(&paths).map_err(|e| e.to_string())?;
                    store
                        .query_activity_history(filter, search.as_deref(), limit)
                        .map(Box::new)
                        .map_err(|e| e.to_string())
                })
                .await
                .unwrap_or_else(|e| Err(e.to_string())),
            };
            let _ = tx.send(UiEvent::ActivityHistoryLoaded(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }

    pub fn retry_failed_items(&self, root_id: Option<i64>, rel_paths: Vec<String>) {
        let sock = self.paths.socket_path();
        let tx = self.tx.clone();
        let ctx_cell = Arc::clone(&self.egui_ctx);
        self.rt.spawn(async move {
            let res =
                match IpcClient::send(&sock, &IpcRequest::RetryFailedItems { root_id, rel_paths })
                    .await
                {
                    Ok(IpcResponse::Ok(IpcPayload::RetryFailedItemsResult {
                        retried_items,
                        roots_queued,
                        message,
                    })) => Ok((retried_items, roots_queued, message)),
                    Ok(IpcResponse::Error { message, .. }) => Err(message),
                    Ok(other) => Err(format!("Unexpected response: {other:?}")),
                    Err(e) => Err(e.to_string()),
                };
            let _ = tx.send(UiEvent::RetryFailedItemsCompleted(res));
            if let Some(ctx) = ctx_cell.get() {
                ctx.request_repaint();
            }
        });
    }
}
