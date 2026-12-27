//! Operational resilience daemon handlers:
//! - Versioned non-secret settings profile export & dry-run validated import,
//! - One-click privacy-safe diagnostic `.zip` bundle export,
//! - Unified searchable activity & error history queries,
//! - Targeted scoped retry for failed/rejected items (without full-root recrawls).

use super::DaemonController;
use openboxsync_core::db::{
    ActivityHistoryFilter, ActivityLevel, DirtyStagingState, NewActivityEntry, SyncMode,
};
use openboxsync_core::diagnostics::{export_diagnostic_bundle_zip, DiagnosticBundleOptions};
use openboxsync_core::ipc::{AppConfigSnapshot, IpcPayload, IpcResponse};
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;

impl DaemonController {
    pub(super) async fn handle_export_config_snapshot(&self) -> IpcResponse {
        let store = Arc::clone(&self.store);
        let paths = self.paths.clone();
        match tokio::task::spawn_blocking(move || store.export_config_snapshot(&paths)).await {
            Ok(Ok(snap)) => IpcResponse::Ok(IpcPayload::ConfigSnapshot(Box::new(snap))),
            Ok(Err(err)) => IpcResponse::Error {
                code: "db_error".to_string(),
                message: err.to_string(),
            },
            Err(err) => IpcResponse::Error {
                code: "internal_error".to_string(),
                message: err.to_string(),
            },
        }
    }

    pub(super) async fn handle_import_config_snapshot(
        &self,
        snapshot: Box<AppConfigSnapshot>,
        dry_run: bool,
        include_roots: bool,
    ) -> IpcResponse {
        let store = Arc::clone(&self.store);
        let paths = self.paths.clone();
        let snap_for_live = (*snapshot).clone();
        match tokio::task::spawn_blocking(move || {
            store.validate_and_import_config_snapshot(&paths, &snapshot, dry_run, include_roots)
        })
        .await
        {
            Ok(Ok(report)) => {
                if !dry_run && report.applied {
                    self.notifier.set_mode(snap_for_live.notification_mode);
                    self.low_freq_scan_interval_ms.store(
                        snap_for_live
                            .transfer_settings
                            .low_freq_scan_interval_secs
                            .max(1)
                            .saturating_mul(1000),
                        Ordering::Release,
                    );
                    {
                        let mut st = self.state.lock().await;
                        st.transfer_settings = openboxsync_core::db::TransferRuntimeSettings {
                            max_upload_kbps: snap_for_live.transfer_settings.max_upload_kbps,
                            max_download_kbps: snap_for_live.transfer_settings.max_download_kbps,
                            low_freq_scan_interval_secs: snap_for_live
                                .transfer_settings
                                .low_freq_scan_interval_secs,
                            pacing: snap_for_live
                                .transfer_settings
                                .pacing
                                .clone()
                                .normalized()
                                .unwrap_or_else(|_| snap_for_live.transfer_settings.pacing.clone()),
                        };
                        st.pacing_override_until_clear = false;
                    }
                    self.nm_unavailable.store(false, Ordering::Relaxed);
                    let _ = self.evaluate_and_apply_pacing().await;
                    self.pacing_wake.notify_one();
                    self.refresh_tray().await;
                }
                IpcResponse::Ok(IpcPayload::ConfigImportReport(Box::new(report)))
            }
            Ok(Err(err)) => IpcResponse::Error {
                code: "db_error".to_string(),
                message: err.to_string(),
            },
            Err(err) => IpcResponse::Error {
                code: "internal_error".to_string(),
                message: err.to_string(),
            },
        }
    }

    pub(super) async fn handle_export_diagnostic_bundle(
        &self,
        output_path: String,
        include_perf: bool,
    ) -> IpcResponse {
        let trimmed = output_path.trim().to_string();
        if trimmed.is_empty() {
            return IpcResponse::Error {
                code: "invalid_argument".to_string(),
                message: "Diagnostic bundle output path must not be empty.".to_string(),
            };
        }
        let live_status = self.build_status().await;
        let paths = self.paths.clone();
        let store = Arc::clone(&self.store);
        let out_pb = PathBuf::from(trimmed);
        let opts = DiagnosticBundleOptions { include_perf };
        match tokio::task::spawn_blocking(move || {
            export_diagnostic_bundle_zip(&paths, &store, Some(&live_status), &out_pb, &opts)
        })
        .await
        {
            Ok(Ok(report)) => IpcResponse::Ok(IpcPayload::DiagnosticBundleExported(report)),
            Ok(Err(err)) => IpcResponse::Error {
                code: "io_error".to_string(),
                message: err.to_string(),
            },
            Err(err) => IpcResponse::Error {
                code: "internal_error".to_string(),
                message: err.to_string(),
            },
        }
    }

    pub(super) async fn handle_query_activity_history(
        &self,
        filter: ActivityHistoryFilter,
        search: Option<String>,
        limit: usize,
    ) -> IpcResponse {
        let store = Arc::clone(&self.store);
        match tokio::task::spawn_blocking(move || {
            store.query_activity_history(filter, search.as_deref(), limit)
        })
        .await
        {
            Ok(Ok(snapshot)) => IpcResponse::Ok(IpcPayload::ActivityHistory(Box::new(snapshot))),
            Ok(Err(err)) => IpcResponse::Error {
                code: "db_error".to_string(),
                message: err.to_string(),
            },
            Err(err) => IpcResponse::Error {
                code: "internal_error".to_string(),
                message: err.to_string(),
            },
        }
    }

    /// Clears selected (or all) failed/rejected upload records and enqueues strictly scoped
    /// targeted retries (`LocalWatchSync` for affected relative paths, or `FlushOnlineDirty` for
    /// `OnlineOnly` roots) — never triggering a full-root recrawl.
    pub(super) async fn handle_retry_failed_items(
        &self,
        root_id: Option<i64>,
        rel_paths: Vec<String>,
    ) -> IpcResponse {
        let store = Arc::clone(&self.store);
        let prep = tokio::task::spawn_blocking(move || {
            let db_err = |e: openboxsync_core::db::DbError| ("db_error", e.to_string());
            let roots = store.list_sync_roots().map_err(db_err)?;
            let mut by_root: BTreeMap<i64, Vec<String>> = BTreeMap::new();
            let mut online_only_dirty_reset = 0usize;

            let explicit_paths: Vec<String> = rel_paths
                .into_iter()
                .map(|p| p.trim().trim_start_matches('/').to_string())
                .filter(|p| !p.is_empty())
                .collect();

            if !explicit_paths.is_empty() {
                let Some(rid) = root_id else {
                    return Err((
                        "invalid_argument",
                        "root_id is required when specifying explicit rel_paths to retry."
                            .to_string(),
                    ));
                };
                for rel in &explicit_paths {
                    let _ = store.delete_rejected_upload(rid, rel).map_err(db_err)?;
                    if let Ok(Some(df)) = store.get_dirty_staging_by_rel_path(rid, rel) {
                        if df.last_error.is_some() || df.dirty_state == DirtyStagingState::Rejected
                        {
                            let _ = store
                                .update_dirty_staging_state(
                                    df.id,
                                    DirtyStagingState::PendingUpload,
                                    None,
                                    None,
                                )
                                .map_err(db_err)?;
                            online_only_dirty_reset += 1;
                        }
                    }
                    by_root.entry(rid).or_default().push(rel.clone());
                }
            } else {
                let rejected = store.list_all_rejected_uploads().map_err(db_err)?;
                for r in rejected {
                    if root_id.is_some_and(|want| want != r.sync_root_id) {
                        continue;
                    }
                    // Skip deterministic Box naming incompatibilities (`InvalidName` and
                    // `CaseCollision`) and Box edge WAF security-filter blocks during bulk retry;
                    // users can still retry an explicit path after renaming or modifying the file.
                    if r.is_non_retryable_permanent_skip() {
                        continue;
                    }
                    by_root.entry(r.sync_root_id).or_default().push(r.rel_path);
                }
                for (&rid, paths) in &by_root {
                    store
                        .bulk_delete_rejected_uploads(rid, paths)
                        .map_err(db_err)?;
                }

                for root in &roots {
                    if root_id.is_some_and(|want| want != root.id) {
                        continue;
                    }
                    if let Ok(dirty_files) = store.list_dirty_staging_for_root(root.id) {
                        for df in dirty_files {
                            if df.last_error.is_some()
                                || df.dirty_state == DirtyStagingState::Rejected
                            {
                                let _ = store
                                    .update_dirty_staging_state(
                                        df.id,
                                        DirtyStagingState::PendingUpload,
                                        None,
                                        None,
                                    )
                                    .map_err(db_err)?;
                                online_only_dirty_reset += 1;
                                by_root.entry(root.id).or_default().push(df.rel_path);
                            }
                        }
                    }
                }
            }

            // Deduplicate per root while preserving order.
            let mut plan: Vec<(i64, String, SyncMode, Vec<String>)> = Vec::new();
            for (rid, paths) in by_root {
                let Some(root) = roots.iter().find(|r| r.id == rid && r.enabled) else {
                    continue;
                };
                let mut seen = HashSet::new();
                let deduped: Vec<String> = paths
                    .into_iter()
                    .filter(|p| seen.insert(p.clone()))
                    .collect();
                if !deduped.is_empty() {
                    plan.push((root.id, root.name.clone(), root.sync_mode, deduped));
                }
            }
            Ok::<_, (&'static str, String)>((plan, online_only_dirty_reset))
        })
        .await;

        let (plan, online_dirty_reset) = match prep {
            Ok(Ok(v)) => v,
            Ok(Err((code, msg))) => {
                return IpcResponse::Error {
                    code: code.to_string(),
                    message: msg,
                };
            }
            Err(err) => {
                return IpcResponse::Error {
                    code: "internal_error".to_string(),
                    message: err.to_string(),
                };
            }
        };

        if plan.is_empty() && online_dirty_reset == 0 {
            return IpcResponse::Ok(IpcPayload::RetryFailedItemsResult {
                retried_items: 0,
                roots_queued: 0,
                message: "No failed or rejected items to retry.".to_string(),
            });
        }

        let mut retried_items = 0usize;
        let mut online_roots_queued = 0usize;
        let mut need_online_flush = online_dirty_reset > 0;
        let mut disk_retries: Vec<(i64, Vec<String>)> = Vec::new();

        for (rid, _rname, mode, rel_paths) in plan {
            retried_items += rel_paths.len();
            if mode == SyncMode::OnlineOnly {
                need_online_flush = true;
                online_roots_queued += 1;
            } else {
                disk_retries.push((rid, rel_paths));
            }
        }
        let disk_roots_queued = self
            .schedule_cleared_rejection_retries(disk_retries, "manual_retry", true)
            .await;
        let roots_queued = online_roots_queued + disk_roots_queued;
        if need_online_flush {
            let _ = self.ops.enqueue_flush_online_dirty();
        }

        let message = format!(
            "Queued targeted retry for {retried_items} failed item(s) across {roots_queued} sync folder(s)."
        );
        let _ = self.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Info,
            category: "retry_failed_items_queued".to_string(),
            sync_root_id: root_id,
            box_id: None,
            rel_path: None,
            message: message.clone(),
            details_json: None,
        });

        IpcResponse::Ok(IpcPayload::RetryFailedItemsResult {
            retried_items,
            roots_queued,
            message,
        })
    }
}
