use super::badges::{
    match_path_to_sync_root, paths_equal_canon_or_lex, resolve_remote_entry_by_rel_path,
};
use super::events::root_needs_remote_events;
use super::lifecycle::{compute_active_phase, load_exclusions_by_root};
use super::*;

pub(super) const ADOPTION_PREVIEW_CACHE_TTL: Duration = Duration::from_secs(1800);
pub(super) const MAX_IPC_ADOPTION_PREVIEW_ITEMS: usize = 8_000;
pub(super) const MAX_IPC_ADOPTION_DIFF_ITEMS: usize = 8_000;
pub(super) const MAX_IPC_ADOPTION_PAYLOAD_BYTES: usize = MAX_IPC_MESSAGE_BYTES - 1024 * 1024;

pub(super) fn compact_preview_within_ipc_limit(preview: &AdoptionPreview) -> AdoptionPreview {
    let mut cap = MAX_IPC_ADOPTION_DIFF_ITEMS;
    loop {
        let candidate = preview.compact_for_ipc_bounded(MAX_IPC_ADOPTION_PREVIEW_ITEMS, cap);
        let serialized_len = serde_json::to_vec(&candidate).map(|v| v.len()).unwrap_or(0);
        if serialized_len <= MAX_IPC_ADOPTION_PAYLOAD_BYTES || cap <= 128 {
            return candidate;
        }
        cap /= 2;
    }
}

impl DaemonController {
    pub(super) async fn current_transfer_settings_dto(&self) -> TransferSettingsDto {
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

    pub(super) async fn update_transfer_settings(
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

    pub async fn handle_ipc_request(self: &Arc<Self>, req: IpcRequest) -> IpcResponse {
        match req {
            IpcRequest::Ping => IpcResponse::Ok(IpcPayload::Pong {
                pid: std::process::id(),
            }),
            IpcRequest::Status => IpcResponse::Ok(IpcPayload::Status(self.build_status().await)),
            IpcRequest::SystemInfo => {
                IpcResponse::Ok(IpcPayload::SystemInfo(self.system_info().await))
            }
            IpcRequest::ReloadAuth => match self.reload_auth().await {
                Ok((user_name, user_login, enterprise, status)) => {
                    self.share_capabilities
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clear();
                    self.spawn_background_share_capability_probe();
                    IpcResponse::Ok(IpcPayload::AuthReloaded {
                        user_name,
                        user_login,
                        enterprise,
                        status,
                    })
                }
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::CompleteSetup {
                default_root_path,
                enable_autostart,
                enable_desktop_shortcut,
            } => match self
                .complete_setup(
                    &default_root_path,
                    enable_autostart,
                    enable_desktop_shortcut,
                )
                .await
            {
                Ok(msg) => {
                    let status = self.build_status().await;
                    IpcResponse::Ok(IpcPayload::Ack {
                        message: msg,
                        status,
                    })
                }
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::ListBoxFolder {
                folder_id,
                marker,
                limit,
            } => match self
                .list_box_folder(&folder_id, marker.as_deref(), limit)
                .await
            {
                Ok(listing) => IpcResponse::Ok(IpcPayload::FolderListing(listing)),
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::UpsertSyncRoot {
                box_folder_id,
                name,
                sync_mode,
                local_path,
                local_override_path,
            } => {
                let resp = self
                    .ops
                    .submit_and_wait(
                        DurableOpPayload::UpsertSyncRoot {
                            box_folder_id,
                            name,
                            sync_mode,
                            local_path,
                            local_override_path,
                        },
                        None,
                    )
                    .await;
                if matches!(resp, IpcResponse::Ok(_)) {
                    self.spawn_background_share_capability_probe();
                }
                resp
            }
            IpcRequest::MoveSyncRoot {
                root_id,
                new_path,
                as_override,
                move_existing_files,
            } => {
                let label = self
                    .store
                    .get_sync_root(root_id)
                    .ok()
                    .flatten()
                    .map(|r| format!("Change location of '{}'", r.name));
                self.ops
                    .submit_and_wait(
                        DurableOpPayload::MoveSyncRoot {
                            root_id,
                            new_path,
                            as_override,
                            move_existing_files,
                        },
                        label,
                    )
                    .await
            }
            IpcRequest::DeselectSyncRoot {
                root_id,
                dirty_policy,
                delete_local_files,
            } => {
                let label = self
                    .store
                    .get_sync_root(root_id)
                    .ok()
                    .flatten()
                    .map(|r| format!("Stop syncing '{}'", r.name));
                self.ops
                    .submit_and_wait(
                        DurableOpPayload::DeselectSyncRoot {
                            root_id,
                            dirty_policy,
                            delete_local_files,
                        },
                        label,
                    )
                    .await
            }
            IpcRequest::DeselectSubtree {
                root_id,
                rel_path_prefix,
                dirty_policy,
            } => {
                self.ops
                    .submit_and_wait(
                        DurableOpPayload::DeselectSubtree {
                            root_id,
                            rel_path_prefix,
                            dirty_policy,
                        },
                        None,
                    )
                    .await
            }
            IpcRequest::IncludeSubtree {
                root_id,
                rel_path_prefix,
                box_item_id,
                hydrate,
            } => {
                self.ops
                    .submit_and_wait(
                        DurableOpPayload::IncludeSubtree {
                            root_id,
                            rel_path_prefix,
                            box_item_id,
                            hydrate,
                        },
                        None,
                    )
                    .await
            }
            IpcRequest::ResolveConflict { box_id, choice } => {
                self.ops
                    .submit_and_wait(DurableOpPayload::ResolveConflict { box_id, choice }, None)
                    .await
            }
            IpcRequest::ApplyRecovery { action } => {
                self.ops
                    .submit_and_wait(DurableOpPayload::ApplyRecovery { action }, None)
                    .await
            }
            IpcRequest::Pause => {
                self.pause_sync().await;
                let status = self.build_status().await;
                IpcResponse::Ok(IpcPayload::Ack {
                    message: "Sync paused".to_string(),
                    status,
                })
            }
            IpcRequest::Resume => match self.resume_sync().await {
                Ok(msg) => {
                    self.spawn_background_user_limits_refresh();
                    let status = self.build_status().await;
                    IpcResponse::Ok(IpcPayload::Ack {
                        message: msg,
                        status,
                    })
                }
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::SyncNow { root_id } => {
                if let Err((code, message)) = self.ensure_sync_allowed().await {
                    return IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    };
                }
                let label = root_id
                    .and_then(|rid| self.store.get_sync_root(rid).ok().flatten())
                    .map(|r| format!("Sync '{}'", r.name));
                self.ops
                    .submit_and_wait(DurableOpPayload::SyncNow { root_id }, label)
                    .await
            }
            IpcRequest::Scan { root_id } => {
                if let Err((code, message)) = self.ensure_sync_allowed().await {
                    return IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    };
                }
                let label = root_id
                    .and_then(|rid| self.store.get_sync_root(rid).ok().flatten())
                    .map(|r| format!("Scan '{}'", r.name));
                self.ops
                    .submit_and_wait(DurableOpPayload::ScanLocalNow { root_id }, label)
                    .await
            }
            IpcRequest::SetAutostart { enabled } => match self.set_autostart(enabled).await {
                Ok(msg) => {
                    let status = self.build_status().await;
                    IpcResponse::Ok(IpcPayload::Ack {
                        message: msg,
                        status,
                    })
                }
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::SetDesktopShortcut { enabled } => {
                match self.set_desktop_shortcut(enabled).await {
                    Ok(msg) => {
                        let status = self.build_status().await;
                        IpcResponse::Ok(IpcPayload::Ack {
                            message: msg,
                            status,
                        })
                    }
                    Err((code, message)) => IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            IpcRequest::GetHydrationStatus => match self.get_hydration_status().await {
                Ok(dto) => IpcResponse::Ok(IpcPayload::HydrationStatus(dto)),
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::UpdateHydrationSettings {
                max_cache_bytes,
                idle_evict_secs,
                thumbnailer_guard_bytes,
            } => match self
                .update_hydration_settings(
                    max_cache_bytes,
                    idle_evict_secs,
                    thumbnailer_guard_bytes,
                )
                .await
            {
                Ok(dto) => IpcResponse::Ok(IpcPayload::HydrationStatus(dto)),
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::MoveHydrationCache { new_cache_dir } => {
                match self.move_hydration_cache(&new_cache_dir).await {
                    Ok(dto) => IpcResponse::Ok(IpcPayload::HydrationStatus(dto)),
                    Err((code, message)) => IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            IpcRequest::EmptyHydrationCache => match self.empty_hydration_cache().await {
                Ok((evicted_blocks, evicted_bytes, hydration)) => {
                    IpcResponse::Ok(IpcPayload::HydrationCacheEmptied {
                        evicted_blocks,
                        evicted_bytes,
                        hydration,
                    })
                }
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::SetPathPinned { path, pinned } => {
                self.ops
                    .submit_and_wait(DurableOpPayload::SetPathPinned { path, pinned }, None)
                    .await
            }
            IpcRequest::QueryPathBadges { paths } => match self.query_path_badges(&paths).await {
                Ok(entries) => IpcResponse::Ok(IpcPayload::PathBadges(entries)),
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::GetBadgesStatus => {
                IpcResponse::Ok(IpcPayload::BadgesStatus(self.get_badges_status()))
            }
            IpcRequest::SetFileManagerBadges { enabled } => {
                match self.set_file_manager_badges(enabled).await {
                    Ok(dto) => IpcResponse::Ok(IpcPayload::BadgesStatus(dto)),
                    Err((code, message)) => IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            IpcRequest::SetNotificationMode { mode } => {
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
                    Err(message) => IpcResponse::Error {
                        code: "db_error".to_string(),
                        message,
                    },
                }
            }
            IpcRequest::UnsyncPaths {
                paths,
                confirm_entire_root,
            } => match self.unsync_paths(&paths, confirm_entire_root).await {
                Ok((results, message)) => {
                    let status = self.build_status().await;
                    IpcResponse::Ok(IpcPayload::PathsUnsynced {
                        results,
                        message,
                        status,
                    })
                }
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::ListUnsyncedRemoteFolders { path } => {
                match self.list_unsynced_remote_folders(&path).await {
                    Ok(dto) => IpcResponse::Ok(IpcPayload::UnsyncedRemoteFolders(dto)),
                    Err((code, message)) => IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            IpcRequest::RefreshPaths { paths } => match self.refresh_paths(&paths).await {
                Ok(message) => {
                    let status = self.build_status().await;
                    IpcResponse::Ok(IpcPayload::Ack { message, status })
                }
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::CopyBoxLinks {
                paths,
                access_override,
            } => match self.copy_box_links(&paths, access_override).await {
                Ok(result) => IpcResponse::Ok(IpcPayload::BoxLinksResolved(result)),
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::CopyBoxItemLink {
                box_item_id,
                is_dir,
                name,
                parent_box_folder_id,
                access_override,
            } => match self
                .copy_box_item_link(
                    &box_item_id,
                    is_dir,
                    name.as_deref(),
                    parent_box_folder_id.as_deref(),
                    access_override,
                )
                .await
            {
                Ok(result) => IpcResponse::Ok(IpcPayload::BoxLinksResolved(result)),
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::ResolveBoxWebUrls { paths } => {
                match self.resolve_box_web_urls(&paths).await {
                    Ok(result) => IpcResponse::Ok(IpcPayload::BoxWebUrlsResolved(result)),
                    Err((code, message)) => IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            IpcRequest::GetShareSettings => match self.get_share_settings() {
                Ok(dto) => IpcResponse::Ok(IpcPayload::ShareSettings(dto)),
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::SetDefaultSharedLinkAccess { access } => {
                match self.set_default_shared_link_access(access).await {
                    Ok(dto) => IpcResponse::Ok(IpcPayload::ShareSettings(dto)),
                    Err((code, message)) => IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            IpcRequest::ScanAdoption {
                local_dir,
                box_folder_id,
                options,
            } => match self
                .scan_adoption(&local_dir, &box_folder_id, options)
                .await
            {
                Ok(preview) => IpcResponse::Ok(IpcPayload::AdoptionPreview(Box::new(preview))),
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::StartAdoptionScan {
                local_dir,
                box_folder_id,
                options,
            } => match self
                .start_adoption_scan(&local_dir, &box_folder_id, options)
                .await
            {
                Ok(job_state) => IpcResponse::Ok(IpcPayload::AdoptionJob(Box::new(job_state))),
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::ExecuteAdoption {
                local_dir,
                box_folder_id,
                root_name,
                sync_mode,
                local_override_path,
                options,
                plan,
                reuse_cached_preview,
            } => match self
                .execute_adoption(
                    &local_dir,
                    &box_folder_id,
                    root_name.as_deref(),
                    sync_mode,
                    local_override_path.as_deref(),
                    options,
                    plan,
                    reuse_cached_preview,
                )
                .await
            {
                Ok(report) => {
                    let status = self.build_status().await;
                    IpcResponse::Ok(IpcPayload::AdoptionCompleted {
                        report: Box::new(report),
                        status,
                    })
                }
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::StartAdoptionExecute {
                local_dir,
                box_folder_id,
                root_name,
                sync_mode,
                local_override_path,
                options,
                plan,
                reuse_cached_preview,
            } => match self
                .start_adoption_execute(
                    &local_dir,
                    &box_folder_id,
                    root_name.as_deref(),
                    sync_mode,
                    local_override_path.as_deref(),
                    options,
                    plan,
                    reuse_cached_preview,
                )
                .await
            {
                Ok(job_state) => IpcResponse::Ok(IpcPayload::AdoptionJob(Box::new(job_state))),
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::GetAdoptionJob { job_id } => {
                match self.get_adoption_job(job_id.as_deref()).await {
                    Ok(job_state) => IpcResponse::Ok(IpcPayload::AdoptionJob(Box::new(job_state))),
                    Err((code, message)) => IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            IpcRequest::CancelAdoptionJob { job_id } => {
                match self.cancel_adoption_job(&job_id).await {
                    Ok(job_state) => IpcResponse::Ok(IpcPayload::AdoptionJob(Box::new(job_state))),
                    Err((code, message)) => IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            IpcRequest::MakeSubtreeOnlineOnly { path } => {
                self.ops
                    .submit_and_wait(DurableOpPayload::MakeSubtreeOnlineOnly { path }, None)
                    .await
            }
            IpcRequest::RestoreSubtreeLocal { path } => {
                self.ops
                    .submit_and_wait(DurableOpPayload::RestoreSubtreeLocal { path }, None)
                    .await
            }
            IpcRequest::RenameOnlineOnlyRoot {
                root_or_path,
                new_name,
                new_parent_path,
            } => {
                self.ops
                    .submit_and_wait(
                        DurableOpPayload::RenameOnlineOnlyRoot {
                            root_or_path,
                            new_name,
                            new_parent_path,
                        },
                        None,
                    )
                    .await
            }
            IpcRequest::ListConflicts => {
                let store = Arc::clone(&self.store);
                match tokio::task::spawn_blocking(move || {
                    store
                        .list_all_tracked_items_by_state(SyncState::ConflictPendingUser)
                        .map_err(|e| e.to_string())
                })
                .await
                .unwrap_or_else(|e| Err(e.to_string()))
                {
                    Ok(items) => {
                        let list = items
                            .into_iter()
                            .map(|item| ConflictSummary {
                                box_id: item.box_id,
                                sync_root_id: item.sync_root_id,
                                rel_path: item.rel_path,
                                size: item.size,
                                etag: item.etag,
                            })
                            .collect();
                        IpcResponse::Ok(IpcPayload::Conflicts(list))
                    }
                    Err(message) => IpcResponse::Error {
                        code: "db_error".to_string(),
                        message,
                    },
                }
            }
            IpcRequest::RecentActivity { limit } => {
                let store = Arc::clone(&self.store);
                let capped = limit.clamp(1, 1000);
                match tokio::task::spawn_blocking(move || {
                    store.recent_activity(capped).map_err(|e| e.to_string())
                })
                .await
                .unwrap_or_else(|e| Err(e.to_string()))
                {
                    Ok(entries) => IpcResponse::Ok(IpcPayload::Activity(entries)),
                    Err(message) => IpcResponse::Error {
                        code: "db_error".to_string(),
                        message,
                    },
                }
            }
            IpcRequest::DismissMoveRejection { activity_id } => {
                let store = Arc::clone(&self.store);
                match tokio::task::spawn_blocking(move || {
                    dismiss_move_rejection(&store, activity_id).map_err(|e| e.to_string())
                })
                .await
                .unwrap_or_else(|e| Err(e.to_string()))
                {
                    Ok(()) => {
                        let status = self.build_status().await;
                        IpcResponse::Ok(IpcPayload::Ack {
                            message: "Dismissed shared-item move notice.".to_string(),
                            status,
                        })
                    }
                    Err(message) => IpcResponse::Error {
                        code: "db_error".to_string(),
                        message,
                    },
                }
            }
            IpcRequest::CopyRejectedMoveTarget { activity_id } => {
                match self.copy_rejected_move_target(activity_id).await {
                    Ok(msg) => {
                        let status = self.build_status().await;
                        IpcResponse::Ok(IpcPayload::Ack {
                            message: msg,
                            status,
                        })
                    }
                    Err((code, message)) => IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            IpcRequest::CheckForUpdates { ignore_skipped } => {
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
                    Err(err) => IpcResponse::Error {
                        code: "update_check_failed".to_string(),
                        message: err.to_string(),
                    },
                }
            }
            IpcRequest::SetUpdatePreferences {
                auto_check_enabled,
                skip_version,
            } => {
                if let Some(enabled) = auto_check_enabled {
                    if let Err(err) = set_auto_update_check_enabled(&self.store, enabled) {
                        return IpcResponse::Error {
                            code: "db_error".to_string(),
                            message: err.to_string(),
                        };
                    }
                }
                if let Some(skip_opt) = skip_version {
                    if let Err(err) = set_skipped_update_version(&self.store, skip_opt.as_deref()) {
                        return IpcResponse::Error {
                            code: "db_error".to_string(),
                            message: err.to_string(),
                        };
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
            IpcRequest::ApplySelfUpdate {
                relaunch_ui,
                appimage_path,
            } => match self
                .apply_self_update(relaunch_ui, appimage_path.as_deref())
                .await
            {
                Ok(payload) => IpcResponse::Ok(payload),
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::GetIgnoreRules => match self.get_ignore_rules().await {
                Ok(snap) => IpcResponse::Ok(IpcPayload::IgnoreRules(snap)),
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            // Fast metadata mutation: execute immediately under `ignore_mutation_lock` instead of
            // queuing behind in-flight `RemoteEventsSync`/`LowFreqScan` operations.
            IpcRequest::UpdateIgnoreRules { mutation } => {
                match self.update_ignore_rules(mutation).await {
                    Ok(dto) => IpcResponse::Ok(IpcPayload::IgnoreRulesUpdated(Box::new(dto))),
                    Err((code, message)) => IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            IpcRequest::TestIgnorePath {
                root_id,
                sample_path,
                is_dir,
                draft_pattern,
                draft_root_id,
            } => match self
                .test_ignore_path(
                    root_id,
                    &sample_path,
                    is_dir,
                    draft_pattern.as_deref(),
                    draft_root_id,
                )
                .await
            {
                Ok(res) => IpcResponse::Ok(IpcPayload::IgnorePathTested(Box::new(res))),
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::AnalyzeNoisyFolders { root_id, limit } => {
                match self.analyze_noisy_folders(root_id, limit).await {
                    Ok(dto) => IpcResponse::Ok(IpcPayload::NoisyFolders(dto)),
                    Err((code, message)) => IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            IpcRequest::SetSyncRootMode { root_id, sync_mode } => {
                let store = Arc::clone(&self.store);
                let existing = match tokio::task::spawn_blocking(move || {
                    store.get_sync_root(root_id).map_err(|e| e.to_string())
                })
                .await
                .unwrap_or_else(|e| Err(e.to_string()))
                {
                    Ok(Some(r)) => r,
                    Ok(None) => {
                        return IpcResponse::Error {
                            code: "not_found".to_string(),
                            message: format!("Sync root #{root_id} not found"),
                        };
                    }
                    Err(message) => {
                        return IpcResponse::Error {
                            code: "db_error".to_string(),
                            message,
                        };
                    }
                };
                self.ops
                    .submit_and_wait(
                        DurableOpPayload::UpsertSyncRoot {
                            box_folder_id: existing.box_folder_id,
                            name: existing.name.clone(),
                            sync_mode,
                            local_path: existing.local_path,
                            local_override_path: existing.local_override_path,
                        },
                        Some(format!("Set mode of '{}'", existing.name)),
                    )
                    .await
            }
            IpcRequest::SetBackupDeletePolicy { root_id, policy } => {
                match self.set_backup_delete_policy(root_id, policy).await {
                    Ok(message) => {
                        let status = self.build_status().await;
                        IpcResponse::Ok(IpcPayload::Ack { message, status })
                    }
                    Err((code, message)) => IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            IpcRequest::SetOversizedFilePolicy { root_id, policy } => {
                match self.set_oversized_file_policy(root_id, policy).await {
                    Ok(message) => {
                        let status = self.build_status().await;
                        IpcResponse::Ok(IpcPayload::Ack { message, status })
                    }
                    Err((code, message)) => IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            IpcRequest::SetIncompatibleNamePolicy { root_id, policy } => {
                match self.set_incompatible_name_policy(root_id, policy).await {
                    Ok(message) => {
                        let status = self.build_status().await;
                        IpcResponse::Ok(IpcPayload::Ack { message, status })
                    }
                    Err((code, message)) => IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            IpcRequest::SetRootScanPriority { root_id, priority } => {
                match self.set_root_scan_priority(root_id, priority).await {
                    Ok(message) => {
                        let status = self.build_status().await;
                        IpcResponse::Ok(IpcPayload::Ack { message, status })
                    }
                    Err((code, message)) => IpcResponse::Error {
                        code: code.to_string(),
                        message,
                    },
                }
            }
            IpcRequest::GetTransferSettings => IpcResponse::Ok(IpcPayload::TransferSettings(
                self.current_transfer_settings_dto().await,
            )),
            IpcRequest::UpdateTransferSettings {
                max_upload_kbps,
                max_download_kbps,
                low_freq_scan_interval_secs,
                pacing,
            } => match self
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
                Err((code, message)) => IpcResponse::Error {
                    code: code.to_string(),
                    message,
                },
            },
            IpcRequest::GetAlertEmailStatus => {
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
                    Err(e) => IpcResponse::Error {
                        code: "internal_error".to_string(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::ConfigureAlertEmail { config } => {
                let paths = self.paths.clone();
                let store = Arc::clone(&self.store);
                let required = self.enforce_headless_alert_email_on_setup;
                let suggested = self.suggested_alert_recipient_email();
                match tokio::task::spawn_blocking(move || {
                    configure_alert_email_in_paths(
                        &paths,
                        &store,
                        *config,
                        required,
                        suggested,
                        Utc::now(),
                    )
                })
                .await
                {
                    Ok(Ok(dto)) => {
                        self.reset_weekly_report_schedule_cache();
                        self.refresh_tray().await;
                        IpcResponse::Ok(IpcPayload::AlertEmailStatus(Box::new(dto)))
                    }
                    Ok(Err(err)) => IpcResponse::Error {
                        code: err.error_code().to_string(),
                        message: err.friendly_message(),
                    },
                    Err(e) => IpcResponse::Error {
                        code: "internal_error".to_string(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::SendAlertVerificationCode { recipient } => {
                match send_alert_verification_codes_in_paths(
                    &self.paths,
                    &self.store,
                    recipient.as_deref(),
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
                    Err(err) => IpcResponse::Error {
                        code: err.error_code().to_string(),
                        message: err.friendly_message(),
                    },
                }
            }
            IpcRequest::VerifyAlertEmailCode { recipient, code } => {
                let paths = self.paths.clone();
                let store = Arc::clone(&self.store);
                let required = self.enforce_headless_alert_email_on_setup;
                let suggested = self.suggested_alert_recipient_email();
                match tokio::task::spawn_blocking(move || {
                    verify_alert_email_code_in_paths(
                        &paths,
                        &store,
                        recipient.as_deref(),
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
                    Ok(Err(err)) => IpcResponse::Error {
                        code: err.error_code().to_string(),
                        message: err.friendly_message(),
                    },
                    Err(e) => IpcResponse::Error {
                        code: "internal_error".to_string(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::SendTestAlertEmail => {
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
                    Err(err) => IpcResponse::Error {
                        code: err.error_code().to_string(),
                        message: err.friendly_message(),
                    },
                }
            }
            IpcRequest::ListAlertIncidents {
                include_resolved,
                limit,
            } => {
                let store = Arc::clone(&self.store);
                match tokio::task::spawn_blocking(move || {
                    list_alert_incidents_dto(&store, include_resolved, limit, Utc::now())
                })
                .await
                {
                    Ok(Ok(incidents)) => IpcResponse::Ok(IpcPayload::AlertIncidents(incidents)),
                    Ok(Err(e)) => IpcResponse::Error {
                        code: "db_error".to_string(),
                        message: e.to_string(),
                    },
                    Err(e) => IpcResponse::Error {
                        code: "internal_error".to_string(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::AckAlertIncident {
                incident_key,
                snooze_secs,
                until_changed,
            } => {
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
                    Ok::<_, openboxsync_core::db::DbError>(AlertIncidentDto::from_incident(
                        inc, now,
                    ))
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
                        IpcResponse::Ok(IpcPayload::AlertIncidentUpdated {
                            incident: dto,
                            message: msg,
                        })
                    }
                    Ok(Err(e)) => IpcResponse::Error {
                        code: "not_found".to_string(),
                        message: e.to_string(),
                    },
                    Err(e) => IpcResponse::Error {
                        code: "internal_error".to_string(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::GetBackupReport => {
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
                    build_backup_status_report(
                        &store,
                        &host,
                        &schedule,
                        false,
                        system_mode,
                        &now_local,
                    )
                })
                .await
                {
                    Ok(Ok(report)) => IpcResponse::Ok(IpcPayload::BackupReport(Box::new(report))),
                    Ok(Err(e)) => IpcResponse::Error {
                        code: "db_error".to_string(),
                        message: e.to_string(),
                    },
                    Err(e) => IpcResponse::Error {
                        code: "internal_error".to_string(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::SendBackupReport => {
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
                    Err(err) => IpcResponse::Error {
                        code: err.error_code().to_string(),
                        message: err.friendly_message(),
                    },
                }
            }
            IpcRequest::UpdateWeeklyReportSchedule { schedule } => {
                let paths = self.paths.clone();
                let store = Arc::clone(&self.store);
                let required = self.enforce_headless_alert_email_on_setup;
                let suggested = self.suggested_alert_recipient_email();
                match tokio::task::spawn_blocking(move || {
                    update_weekly_report_schedule_in_paths(&paths, schedule)?;
                    Ok::<_, openboxsync_core::alerts::AlertOperationError>(
                        build_alert_email_status_dto(
                            &paths,
                            &store,
                            required,
                            suggested,
                            Utc::now(),
                        ),
                    )
                })
                .await
                {
                    Ok(Ok(dto)) => {
                        self.reset_weekly_report_schedule_cache();
                        IpcResponse::Ok(IpcPayload::AlertEmailStatus(Box::new(dto)))
                    }
                    Ok(Err(err)) => IpcResponse::Error {
                        code: err.error_code().to_string(),
                        message: err.friendly_message(),
                    },
                    Err(e) => IpcResponse::Error {
                        code: "internal_error".to_string(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::ExportConfigSnapshot => self.handle_export_config_snapshot().await,
            IpcRequest::ImportConfigSnapshot {
                snapshot,
                dry_run,
                include_roots,
            } => {
                self.handle_import_config_snapshot(snapshot, dry_run, include_roots)
                    .await
            }
            IpcRequest::ExportDiagnosticBundle {
                output_path,
                include_perf,
            } => {
                self.handle_export_diagnostic_bundle(output_path, include_perf)
                    .await
            }
            IpcRequest::QueryActivityHistory {
                filter,
                search,
                limit,
            } => {
                self.handle_query_activity_history(filter, search, limit)
                    .await
            }
            IpcRequest::RetryFailedItems { root_id, rel_paths } => {
                self.handle_retry_failed_items(root_id, rel_paths).await
            }
            IpcRequest::Quit => {
                let status = self.build_status().await;
                self.ops.cancel_active_for_shutdown();
                let _ = self.shutdown_tx.send(true);
                IpcResponse::Ok(IpcPayload::Ack {
                    message: "Daemon shutting down".to_string(),
                    status,
                })
            }
        }
    }

    pub(super) async fn pause_sync(&self) {
        self.ops
            .preempt_if_lower_priority_active(OP_PRIORITY_INTERACTIVE, PreemptReason::Paused);
        self.executor.pause();
        {
            let mut st = self.state.lock().await;
            st.paused = true;
            st.user_paused = true;
            st.pacing_paused = false;
            st.pacing_override_until_clear = false;
            if st.recovery_issues.is_empty()
                && !matches!(
                    st.phase,
                    DaemonPhase::NeedsFirstRunSetup
                        | DaemonPhase::AuthRequired
                        | DaemonPhase::Error
                )
            {
                st.phase = DaemonPhase::Paused;
            }
        }
        self.refresh_tray().await;
        self.reclaim_idle_memory().await;
    }

    pub(super) async fn resume_sync(&self) -> Result<String, (&'static str, String)> {
        let is_waiting = { self.state.lock().await.phase == DaemonPhase::WaitingForDrive };
        if is_waiting {
            {
                let mut st = self.state.lock().await;
                st.user_paused = false;
            }
            let msg = match self
                .ops
                .submit_and_wait(
                    DurableOpPayload::ApplyRecovery {
                        action: RecoveryAction::Revalidate,
                    },
                    None,
                )
                .await
            {
                IpcResponse::Ok(IpcPayload::Ack { message, .. }) => message,
                IpcResponse::Error { message, .. } => {
                    return Err(("recovery_failed", message));
                }
                _ => "Recovery check completed".to_string(),
            };
            let still_waiting = { self.state.lock().await.phase == DaemonPhase::WaitingForDrive };
            if still_waiting {
                return Err(("waiting_for_drive", msg));
            }
            self.ops.wake();
            return Ok(msg);
        }
        let (active_cbs, _) = self.sweep_and_partition_circuit_breakers("resume").await;
        let active_ids: Vec<i64> = active_cbs.iter().map(|(r, _, _)| r.sync_root_id).collect();
        if super::alerts::should_globally_pause_for_circuit_breakers(&self.store, &active_ids) {
            if let Some((report, remaining_missing_files, effective_limit)) = active_cbs.first() {
                return Err((
                    "circuit_breaker_active",
                    format!(
                        "Mass deletion safety guard is still active on '{}' ({remaining_missing_files} missing file(s) > limit {effective_limit}). Review with `openboxsync circuit-breaker status` and choose approve, restore, or skip (or `openboxsync recovery apply clear-circuit-breaker`).",
                        report.root_name
                    ),
                ));
            }
        }
        {
            let mut st = self.state.lock().await;
            if !st.recovery_issues.is_empty() {
                return Err((
                    "recovery_required",
                    format!(
                        "Cannot resume while {} recovery issue(s) remain unresolved",
                        st.recovery_issues.len()
                    ),
                ));
            }
            let was_pacing_condition = st.pacing_paused || st.pacing_pause_condition_active;
            st.paused = false;
            st.user_paused = false;
            st.pacing_paused = false;
            if was_pacing_condition {
                st.pacing_override_until_clear = true;
            }
            st.last_error = None;
            st.phase = compute_active_phase(
                &st.auth_health,
                self.store.is_initialized().unwrap_or(false),
                false,
            );
        }
        self.executor.resume();
        self.sync_watcher_from_store_async().await;
        self.ops.wake();
        let _ = self.evaluate_and_apply_pacing().await;
        self.refresh_tray().await;
        Ok("Sync resumed".to_string())
    }

    pub(super) async fn set_autostart(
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

    pub(super) async fn set_desktop_shortcut(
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

    pub(super) async fn ensure_sync_allowed(
        &self,
    ) -> Result<Arc<SyncEngine>, (&'static str, String)> {
        let st = self.state.lock().await;
        if st.phase == DaemonPhase::WaitingForDrive {
            let mounts = format_waiting_mount_points(&st.recovery_issues);
            let label = if mounts.is_empty() {
                "sync drive".to_string()
            } else {
                mounts.join(", ")
            };
            return Err((
                "waiting_for_drive",
                format!("Waiting for {label} to be mounted"),
            ));
        }
        if !st.recovery_issues.is_empty() {
            return Err((
                "recovery_required",
                "Sync paused due to startup recovery issues".to_string(),
            ));
        }
        if st.paused {
            return Err(("paused", "Sync is currently paused".to_string()));
        }
        if st.phase == DaemonPhase::NeedsFirstRunSetup {
            return Err((
                "setup_required",
                "First-run setup is required before syncing".to_string(),
            ));
        }
        drop(st);

        self.current_engine().await.ok_or((
            "auth_missing",
            "Box authentication is not configured yet".to_string(),
        ))
    }

    pub(super) async fn system_info(&self) -> SystemCheckInfo {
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

    pub(super) async fn list_box_folder(
        &self,
        folder_id: &str,
        marker: Option<&str>,
        limit: u64,
    ) -> Result<BoxFolderListing, (&'static str, String)> {
        let engine = self.current_engine().await.ok_or((
            "auth_missing",
            "Box authentication is not configured yet".to_string(),
        ))?;

        let page = engine
            .client
            .list_folder_items_page(folder_id, marker, None, limit.clamp(1, 500))
            .await
            .map_err(|e| ("box_api_error", e.to_string()))?;

        let roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;

        let entries = page
            .entries
            .into_iter()
            .map(|e| {
                let matched = roots.iter().find(|r| r.box_folder_id == e.id);
                BoxFolderItemDto {
                    id: e.id,
                    name: e.name,
                    item_type: e.item_type,
                    size: e.size.map(|v| v as i64),
                    modified_at: e.content_modified_at.or(e.modified_at),
                    selected_root_id: matched.map(|r| r.id),
                    sync_mode: matched.map(|r| r.sync_mode),
                }
            })
            .collect();

        Ok(BoxFolderListing {
            folder_id: folder_id.to_string(),
            entries,
            next_marker: page.next_marker,
            total_count: page.total_count,
        })
    }

    pub(super) async fn upsert_sync_root(
        &self,
        box_folder_id: &str,
        name: &str,
        sync_mode: SyncMode,
        local_path: &str,
        local_override_path: Option<&str>,
    ) -> Result<RootStatusSummary, (&'static str, String)> {
        let local_p = Path::new(local_path.trim());
        if local_path.trim().is_empty() || is_path_inside(local_p, self.paths.root()) {
            return Err((
                "invalid_path",
                format!(
                    "Local sync path {} cannot be empty or inside {}",
                    local_p.display(),
                    self.paths.root().display()
                ),
            ));
        }
        if let Some(ov) = local_override_path {
            let ov_p = Path::new(ov.trim());
            if ov.trim().is_empty() || is_path_inside(ov_p, self.paths.root()) {
                return Err((
                    "invalid_path",
                    format!(
                        "Override sync path {} cannot be empty or inside {}",
                        ov_p.display(),
                        self.paths.root().display()
                    ),
                ));
            }
        }

        let desired_eff = local_override_path
            .map(str::trim)
            .map(Path::new)
            .unwrap_or(local_p);
        let existing_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;
        let existing_same = existing_roots
            .iter()
            .find(|r| r.box_folder_id == box_folder_id);
        let own_nested_child_ids: std::collections::HashSet<i64> = existing_same
            .map(|ex| {
                nested_online_only_children(&existing_roots, ex)
                    .into_iter()
                    .map(|c| c.id)
                    .collect()
            })
            .unwrap_or_default();

        if let Some(other) = existing_roots.iter().find(|other| {
            other.box_folder_id != box_folder_id
                && !own_nested_child_ids.contains(&other.id)
                && sync_root_paths_conflict(
                    sync_mode,
                    desired_eff,
                    other.sync_mode,
                    effective_sync_root_path(other),
                )
        }) {
            return Err((
                "invalid_path",
                format!(
                    "Local sync directory {} overlaps existing sync root '{}' ({})",
                    desired_eff.display(),
                    other.name,
                    effective_sync_root_path(other).display()
                ),
            ));
        }

        // Creating a NEW carved-out OnlineOnly subfolder strictly inside a local disk root MUST
        // go through `MakeSubtreeOnlineOnly` so dirty checks, dehydration, and parent exclusions run.
        if existing_same.is_none() && sync_mode == SyncMode::OnlineOnly {
            if let Some(enc) = find_enclosing_disk_root(&existing_roots, desired_eff) {
                return Err((
                    "use_make_online_only",
                    format!(
                        "Path {} is inside local sync root '{}' ({}); use Make Online-Only (0 B) (`make-online-only`) to safely dehydrate and carve out subfolders",
                        desired_eff.display(),
                        enc.name,
                        effective_sync_root_path(&enc).display()
                    ),
                ));
            }
        }

        if sync_mode == SyncMode::OnlineOnly && !probe_fuse_available() {
            return Err((
                "fuse_unavailable",
                openboxsync_core::startup::online_only_unavailable_message().to_string(),
            ));
        }

        let mount_table = self.current_mount_table();
        let mut hydrate_after_switch_to_disk = false;

        let root = if let Some(existing) = self
            .store
            .get_sync_root_by_box_folder_id(box_folder_id)
            .map_err(|e| ("db_error", e.to_string()))?
        {
            let new_eff = local_override_path
                .map(str::trim)
                .unwrap_or_else(|| local_path.trim());
            let old_mode = existing.sync_mode;

            // Transition A: `ActiveTwoWay` / `LowFreqClone` -> `OnlineOnly` (verify 0 dirty files, dehydrate, clear DB)
            if old_mode == SyncMode::BackupUploadOnly && sync_mode == SyncMode::OnlineOnly {
                return Err((
                    "unsupported_mode",
                    format!(
                        "Cannot dehydrate read-only One-Way Backup folder '{}' directly to Online-Only; switch to Always Synced or Daily Archive first if you intend to replace local copies",
                        existing.name
                    ),
                ));
            }
            if old_mode != SyncMode::OnlineOnly && sync_mode == SyncMode::OnlineOnly {
                let engine = self.current_engine().await.ok_or((
                    "auth_missing",
                    "Box authentication is required before switching to Online-Only mode"
                        .to_string(),
                ))?;
                // Pre-check zero dirty local files BEFORE detaching watches or modifying disk.
                let dirty_paths = {
                    let engine_c = Arc::clone(&engine);
                    let existing_c = existing.clone();
                    tokio::task::spawn_blocking(move || {
                        engine_c.find_dirty_local_paths_for_root(&existing_c)
                    })
                    .await
                    .map_err(|e| ("mode_switch_failed", e.to_string()))?
                    .map_err(|e| ("mode_switch_failed", e.to_string()))?
                };
                if !dirty_paths.is_empty() {
                    return Err((
                        "dirty_local_edits",
                        format!(
                            "Cannot switch '{}' to Online-Only while {} unsynced local file(s) exist: {}",
                            existing.name,
                            dirty_paths.len(),
                            dirty_paths.join(", ")
                        ),
                    ));
                }

                // Also verify zero open writers or dirty staging files inside any nested carved-out
                // OnlineOnly children before collapsing them into the parent OnlineOnly mount.
                let nested_children = nested_online_only_children(&existing_roots, &existing);
                for child in &nested_children {
                    if let Some(hyd) = self.current_hydration().await {
                        if hyd.has_open_writers_for_root(child.id) {
                            return Err((
                                "dirty_local_edits",
                                format!(
                                    "Cannot switch '{}' to Online-Only while files in '{}' are open for writing",
                                    existing.name, child.name
                                ),
                            ));
                        }
                    }
                    let child_dirty = self
                        .store
                        .list_dirty_staging_for_root(child.id)
                        .map_err(|e| ("db_error", e.to_string()))?;
                    if !child_dirty.is_empty() {
                        let paths: Vec<String> =
                            child_dirty.into_iter().map(|r| r.rel_path).collect();
                        return Err((
                            "dirty_local_edits",
                            format!(
                                "Cannot switch '{}' to Online-Only while '{}' has {} unsynced staged file(s): {}",
                                existing.name,
                                child.name,
                                paths.len(),
                                paths.join(", ")
                            ),
                        ));
                    }
                }

                // Detach `inotify` watch on this root before dehydrating local disk while
                // preserving global ignore rules on all other watched roots.
                {
                    let store_w = Arc::clone(&self.store);
                    let watcher_w = Arc::clone(&self.watcher);
                    let skip_id = existing.id;
                    let _ = tokio::task::spawn_blocking(move || {
                        if let Ok(all_roots) = store_w.list_sync_roots() {
                            let filtered: Vec<SyncRoot> =
                                all_roots.into_iter().filter(|r| r.id != skip_id).collect();
                            let global_ignore =
                                store_w.load_global_ignore_config().unwrap_or_default();
                            let ex_map = load_exclusions_by_root(&store_w, &filtered);
                            let mut w_guard = watcher_w.lock().unwrap_or_else(|e| e.into_inner());
                            let _ = w_guard.sync_roots_with_global_and_exclusions(
                                &filtered,
                                &global_ignore,
                                &ex_map,
                            );
                        }
                    })
                    .await;
                }

                // Unmount & remove now-redundant nested carved-out OnlineOnly children deepest-first.
                let parent_eff = effective_sync_root_path(&existing).to_path_buf();
                for child in &nested_children {
                    if let Err(err) = self
                        .ensure_unmounted_root(child.id, effective_sync_root_path(child))
                        .await
                    {
                        self.sync_watcher_from_store_async().await;
                        let _ = self.sync_online_only_mounts().await;
                        return Err(err);
                    }
                    self.cleanup_pinned_disk_files_for_root(child.id, None)
                        .await;
                    self.cleanup_staging_disk_files_for_root(child.id, None)
                        .await;
                    if let Some(rel) =
                        relative_subpath_str(&parent_eff, effective_sync_root_path(child))
                    {
                        let _ = self.store.remove_exclusion_rule_by_key(
                            existing.id,
                            ExclusionRuleType::RelPath,
                            &rel,
                        );
                    }
                    let _ = self.store.remove_exclusion_rule_by_key(
                        existing.id,
                        ExclusionRuleType::BoxItemId,
                        &child.box_folder_id,
                    );
                    let _ = self.store.deselect_sync_root(child.id);
                }

                let dehydrate_res = {
                    let engine_c = Arc::clone(&engine);
                    let existing_c = existing.clone();
                    tokio::task::spawn_blocking(move || {
                        engine_c.dehydrate_clean_root_for_online_only(&existing_c)
                    })
                    .await
                    .map_err(|e| ("mode_switch_failed", e.to_string()))
                    .and_then(|r| r.map_err(|e| ("mode_switch_failed", e.to_string())))
                };
                if let Err(err) = dehydrate_res {
                    self.sync_watcher_from_store_async().await;
                    let _ = self.sync_online_only_mounts().await;
                    return Err(err);
                }
            }

            // Transition B: `OnlineOnly` -> `ActiveTwoWay` / `LowFreqClone` (verify 0 dirty staging files, unmount FUSE, hydrate)
            if old_mode == SyncMode::OnlineOnly && sync_mode != SyncMode::OnlineOnly {
                if let Some(hyd) = self.current_hydration().await {
                    if hyd.has_open_writers_for_root(existing.id) {
                        return Err((
                            "dirty_local_edits",
                            format!(
                                "Cannot switch '{}' from Online-Only while files are open for writing",
                                existing.name
                            ),
                        ));
                    }
                }
                let dirty_rows = self
                    .store
                    .list_dirty_staging_for_root(existing.id)
                    .map_err(|e| ("db_error", e.to_string()))?;
                if !dirty_rows.is_empty() {
                    let dirty_paths: Vec<String> =
                        dirty_rows.into_iter().map(|r| r.rel_path).collect();
                    return Err((
                        "dirty_local_edits",
                        format!(
                            "Cannot switch '{}' from Online-Only while {} unsynced staged file(s) exist: {}",
                            existing.name,
                            dirty_paths.len(),
                            dirty_paths.join(", ")
                        ),
                    ));
                }

                self.ensure_unmounted_root(existing.id, effective_sync_root_path(&existing))
                    .await?;
                self.cleanup_pinned_disk_files_for_root(existing.id, None)
                    .await;
                let _ = self.store.delete_pinned_items_by_prefix(existing.id, "");
                let _ = self.store.reclaim_space();
                hydrate_after_switch_to_disk = true;
            } else if old_mode == SyncMode::OnlineOnly
                && sync_mode == SyncMode::OnlineOnly
                && effective_sync_root_path(&existing) != Path::new(new_eff)
            {
                if let Some(hyd) = self.current_hydration().await {
                    if hyd.has_open_writers_for_root(existing.id) {
                        return Err((
                            "busy",
                            "Cannot move Online-Only folder while files are open for writing"
                                .to_string(),
                        ));
                    }
                }
                self.ensure_unmounted_root(existing.id, effective_sync_root_path(&existing))
                    .await?;
            }

            // If relocating a disk root via UpsertSyncRoot, verify zero open writers and unmount
            // any nested carved-out OnlineOnly children deepest-first BEFORE moving local files!
            let moving_disk_root = old_mode != SyncMode::OnlineOnly
                && sync_mode != SyncMode::OnlineOnly
                && normalize_lexical_path(effective_sync_root_path(&existing))
                    != normalize_lexical_path(Path::new(new_eff));
            if moving_disk_root {
                let nested_children = nested_online_only_children(&existing_roots, &existing);
                if let Some(hyd) = self.current_hydration().await {
                    for child in &nested_children {
                        if hyd.has_open_writers_for_root(child.id) {
                            return Err((
                                "busy",
                                format!(
                                    "Cannot move '{}' while Online-Only subfolder '{}' has files open for writing",
                                    existing.name, child.name
                                ),
                            ));
                        }
                    }
                }
                for child in &nested_children {
                    self.ensure_unmounted_root(child.id, effective_sync_root_path(child))
                        .await?;
                }
            }

            if !existing.enabled {
                self.store
                    .set_sync_root_enabled(existing.id, true)
                    .map_err(|e| ("db_error", e.to_string()))?;
            }
            let updated_mode = self
                .store
                .update_sync_root_mode(existing.id, sync_mode)
                .map_err(|e| ("db_error", e.to_string()))?;
            if sync_mode == SyncMode::BackupUploadOnly {
                let marker = RootMarker {
                    version: 1,
                    uuid: updated_mode.root_marker_uuid.clone(),
                    box_folder_id: updated_mode.box_folder_id.clone(),
                    created_at: format_utc(Utc::now()),
                };
                write_detached_backup_marker(self.paths.root(), Path::new(new_eff), &marker)
                    .map_err(|e| ("root_update_failed", e.to_string()))?;
            }
            let path_changed = effective_sync_root_path(&updated_mode) != Path::new(new_eff);
            if old_mode == SyncMode::BackupUploadOnly && sync_mode != SyncMode::BackupUploadOnly {
                let _ = self.store.set_root_oversized_file_policy(
                    updated_mode.id,
                    openboxsync_core::split_backup::OversizedFilePolicy::Skip,
                );
                let _ = self.store.set_root_incompatible_name_policy(
                    updated_mode.id,
                    openboxsync_core::safe_namemap::IncompatibleNamePolicy::Skip,
                );
            }
            if old_mode != sync_mode || path_changed {
                clear_backup_scan_checkpoint(&self.store, updated_mode.id);
            }
            if path_changed {
                let store_m = Arc::clone(&self.store);
                let mt_m = mount_table.clone();
                let paths_m = self.paths.clone();
                let root_id_m = updated_mode.id;
                let new_eff_owned = PathBuf::from(new_eff);
                let as_override = local_override_path.is_some();
                let move_files =
                    !matches!(old_mode, SyncMode::OnlineOnly | SyncMode::BackupUploadOnly)
                        && sync_mode != SyncMode::BackupUploadOnly;
                let move_res = tokio::task::spawn_blocking(move || {
                    move_sync_root_local_dir(
                        &store_m,
                        &mt_m,
                        &paths_m,
                        root_id_m,
                        &new_eff_owned,
                        as_override,
                        move_files,
                    )
                })
                .await
                .map_err(|e| ("root_update_failed", e.to_string()))
                .and_then(|r| r.map_err(|e| ("root_update_failed", e.to_string())));
                match move_res {
                    Ok(moved) => moved,
                    Err(e) => {
                        let _ = self.sync_online_only_mounts().await;
                        return Err(e);
                    }
                }
            } else {
                updated_mode
            }
        } else {
            openboxsync_core::startup::initialize_sync_root(
                &self.store,
                &mount_table,
                box_folder_id,
                name,
                sync_mode,
                local_p,
                local_override_path.map(|s| PathBuf::from(s.trim())),
            )
            .map_err(|e| ("root_init_failed", e.to_string()))?
        };

        // Keep multi-root Box subtrees mutually disjoint so an ancestor root (such as Box Root "0")
        // and a separately mapped child root (e.g., on an external drive) never compete over `box_id`s:
        if box_folder_id == "0" {
            for other in &existing_roots {
                if other.id != root.id && other.box_folder_id != "0" {
                    let _ = self.store.add_exclusion_rule(
                        root.id,
                        ExclusionRuleType::BoxItemId,
                        &other.box_folder_id,
                    );
                }
            }
        } else {
            let tracked_in_ancestor = self
                .store
                .get_tracked_item_by_box_id(box_folder_id)
                .ok()
                .flatten();
            for other in &existing_roots {
                if other.id == root.id {
                    continue;
                }
                let is_box_root = other.box_folder_id == "0";
                let tracked_rel_in_other = tracked_in_ancestor
                    .as_ref()
                    .filter(|t| t.sync_root_id == other.id)
                    .map(|t| t.rel_path.as_str());
                if is_box_root || tracked_rel_in_other.is_some() {
                    let _ = self.store.add_exclusion_rule(
                        other.id,
                        ExclusionRuleType::BoxItemId,
                        box_folder_id,
                    );
                    if let Some(rel_pfx) = tracked_rel_in_other {
                        let _ = self.store.add_exclusion_rule(
                            other.id,
                            ExclusionRuleType::RelPath,
                            rel_pfx,
                        );
                        let _ = self.store.deselect_subtree(other.id, rel_pfx);
                    }
                }
            }
        }

        // If the user already authenticated with Box and adds a sync folder directly from the
        // `Folders` tab before clicking "Finish Setup", auto-complete initialization so syncing
        // activates immediately instead of remaining stuck in `NeedsFirstRunSetup`.
        if !self.store.is_initialized().unwrap_or(false) && self.current_auth().await.is_some() {
            if self.store.machine_id().ok().flatten().is_none() {
                let _ = self.store.set_machine_id(&self.env.machine_id);
            }
            if self.store.set_initialized(true).is_ok() {
                let mut st = self.state.lock().await;
                if st.recovery_issues.is_empty() && st.phase == DaemonPhase::NeedsFirstRunSetup {
                    st.phase = compute_active_phase(&st.auth_health, true, st.paused);
                }
            }
        }

        if hydrate_after_switch_to_disk {
            if let Ok(engine) = self.ensure_sync_allowed().await {
                let rep = engine
                    .reconcile_and_sync_root(&root, false)
                    .await
                    .map_err(|e| ("hydrate_failed", e.to_string()))?;
                self.process_sync_report(root.id, rep).await;
            }
        }

        self.sync_watcher_from_store_async().await;
        self.sync_online_only_mounts()
            .await
            .map_err(|e| ("fuse_mount_failed", e.to_string()))?;
        let _ = self.reconcile_circuit_breaker_state().await;
        self.refresh_tray().await;
        let current_root = self
            .store
            .get_sync_root(root.id)
            .ok()
            .flatten()
            .unwrap_or(root);
        let watched_ids = self.watched_root_ids();
        Ok(self.root_summary_for(&current_root, &watched_ids))
    }

    pub(super) async fn move_sync_root(
        &self,
        root_id: i64,
        new_path: &str,
        as_override: bool,
        move_existing_files: bool,
    ) -> Result<RootStatusSummary, (&'static str, String)> {
        let trimmed = new_path.trim();
        if trimmed.is_empty() {
            return Err((
                "invalid_path",
                "Destination path cannot be empty".to_string(),
            ));
        }

        let existing = self
            .store
            .get_sync_root(root_id)
            .map_err(|e| ("db_error", e.to_string()))?
            .ok_or(("not_found", format!("Sync root {root_id} not found")))?;
        let all_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;
        let nested_children = nested_online_only_children(&all_roots, &existing);

        // Verify zero open writers on this root (if OnlineOnly) and ALL nested carved-out children
        // BEFORE unmounting anything.
        if let Some(hyd) = self.current_hydration().await {
            if existing.sync_mode == SyncMode::OnlineOnly && hyd.has_open_writers_for_root(root_id)
            {
                return Err((
                    "busy",
                    "Cannot move Online-Only folder while files are open for writing".to_string(),
                ));
            }
            for child in &nested_children {
                if hyd.has_open_writers_for_root(child.id) {
                    return Err((
                        "busy",
                        format!(
                            "Cannot move '{}' while Online-Only subfolder '{}' has files open for writing",
                            existing.name, child.name
                        ),
                    ));
                }
            }
        }

        // Unmount nested carved-out OnlineOnly child roots deepest-first, then `existing` if OnlineOnly.
        for child in &nested_children {
            if let Err(err) = self
                .ensure_unmounted_root(child.id, effective_sync_root_path(child))
                .await
            {
                let _ = self.sync_online_only_mounts().await;
                return Err(err);
            }
        }
        if existing.sync_mode == SyncMode::OnlineOnly {
            if let Err(err) = self
                .ensure_unmounted_root(root_id, effective_sync_root_path(&existing))
                .await
            {
                let _ = self.sync_online_only_mounts().await;
                return Err(err);
            }
        }

        let mount_table = self.current_mount_table();
        let updated = {
            let store_m = Arc::clone(&self.store);
            let paths_m = self.paths.clone();
            let target_m = PathBuf::from(trimmed);
            let move_res = tokio::task::spawn_blocking(move || {
                move_sync_root_local_dir(
                    &store_m,
                    &mount_table,
                    &paths_m,
                    root_id,
                    &target_m,
                    as_override,
                    move_existing_files,
                )
            })
            .await
            .map_err(|e| ("move_root_failed", e.to_string()))
            .and_then(|r| r.map_err(|e| ("move_root_failed", e.to_string())));
            match move_res {
                Ok(updated) => updated,
                Err(e) => {
                    // Rollback: re-mount any OnlineOnly mounts at their original paths on failure.
                    let _ = self.sync_online_only_mounts().await;
                    return Err(e);
                }
            }
        };

        clear_backup_scan_checkpoint(&self.store, updated.id);
        self.sync_watcher_from_store_async().await;
        if let Err(err) = self.sync_online_only_mounts().await {
            return Err(("fuse_mount_failed", err.to_string()));
        }
        let _ = self.reconcile_circuit_breaker_state().await;
        self.refresh_tray().await;
        let watched_ids = self.watched_root_ids();
        Ok(self.root_summary_for(&updated, &watched_ids))
    }

    pub(super) async fn deselect_sync_root(
        &self,
        root_id: i64,
        dirty_policy: DeselectDirtyPolicy,
        delete_local_files: bool,
    ) -> Result<DeselectIpcOutcome, (&'static str, String)> {
        let root = self
            .store
            .get_sync_root(root_id)
            .map_err(|e| ("db_error", e.to_string()))?
            .ok_or(("not_found", format!("Sync root {root_id} not found")))?;

        if root.sync_mode == SyncMode::OnlineOnly {
            if let Some(hyd) = self.current_hydration().await {
                if hyd.has_open_writers_for_root(root_id) {
                    return Err((
                        "busy",
                        format!(
                            "Cannot deselect Online-Only folder '{}' while files are open for writing",
                            root.name
                        ),
                    ));
                }
            }
            if let Some(outcome) = self
                .handle_online_only_dirty_before_deselect(root.id, &root.name, "", dirty_policy)
                .await?
            {
                return Ok(outcome);
            }
            self.ensure_unmounted_root(root_id, effective_sync_root_path(&root))
                .await?;
            self.cleanup_pinned_disk_files_for_root(root_id, None).await;
            self.cleanup_staging_disk_files_for_root(root_id, None)
                .await;

            if delete_local_files {
                let root_dir = effective_sync_root_path(&root).to_path_buf();
                tokio::task::spawn_blocking(move || -> Result<(), (&'static str, String)> {
                    if root_dir.is_dir() {
                        if let Ok(meta) = std::fs::symlink_metadata(&root_dir) {
                            if !meta.file_type().is_symlink() {
                                unlink_local_path(&root_dir)
                                    .map_err(|e| ("io_error", e.to_string()))?;
                            }
                        }
                    }
                    Ok(())
                })
                .await
                .map_err(|e| ("io_error", e.to_string()))??;
            }
            let report = self
                .store
                .deselect_sync_root(root_id)
                .map_err(|e| ("db_error", e.to_string()))?;
            self.sync_watcher_from_store_async().await;
            let _ = self.reconcile_circuit_breaker_state().await;
            self.refresh_tray().await;
            return Ok(DeselectIpcOutcome::Done(format!(
                "Deselected '{}' ({} item(s) removed, {} DB page(s) reclaimed)",
                root.name, report.deleted_items, report.reclaimed_pages
            )));
        }

        // Check nested carved-out OnlineOnly child roots BEFORE unmounting or deleting parent disk files.
        let all_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;
        let nested_children = nested_online_only_children(&all_roots, &root);

        if let Some(hyd) = self.current_hydration().await {
            for child in &nested_children {
                if hyd.has_open_writers_for_root(child.id) {
                    return Err((
                        "busy",
                        format!(
                            "Cannot deselect '{}' while Online-Only subfolder '{}' has files open for writing",
                            root.name, child.name
                        ),
                    ));
                }
            }
        }
        for child in &nested_children {
            if let Some(outcome) = self
                .handle_online_only_dirty_before_deselect(child.id, &child.name, "", dirty_policy)
                .await?
            {
                return Ok(outcome);
            }
        }

        // If `AbortIfDirty` and deleting local files, check the parent's local dirty edits BEFORE
        // tearing down nested OnlineOnly child mounts so an abort leaves children intact.
        if delete_local_files && dirty_policy == DeselectDirtyPolicy::AbortIfDirty {
            if let Some(engine) = self.current_engine().await {
                let engine_c = Arc::clone(&engine);
                let root_c = root.clone();
                let dirty_parent = tokio::task::spawn_blocking(move || {
                    engine_c.find_dirty_local_paths_for_deselect_root(&root_c)
                })
                .await
                .map_err(|e| ("deselect_failed", e.to_string()))?
                .map_err(|e| ("deselect_failed", e.to_string()))?;
                if !dirty_parent.is_empty() {
                    return Ok(DeselectIpcOutcome::DirtyBlocked {
                        rel_path_prefix: root.name.clone(),
                        dirty_paths: dirty_parent,
                    });
                }
            }
        }

        // Unmount nested carved-out OnlineOnly children deepest-first BEFORE `deselect_root_strict`
        // deletes the parent directory — but keep their SQLite rows intact until parent deselect
        // succeeds so any upload/marker failure can cleanly remount them!
        for child in &nested_children {
            if let Err(err) = self
                .ensure_unmounted_root(child.id, effective_sync_root_path(child))
                .await
            {
                let _ = self.sync_online_only_mounts().await;
                return Err(err);
            }
        }

        let report = if let Some(engine) = self.current_engine().await {
            match engine
                .deselect_root_strict(&root, dirty_policy, delete_local_files)
                .await
            {
                Ok(rep) => rep,
                Err(ReconcileError::DirtyLocalEdits {
                    rel_path_prefix,
                    dirty_paths,
                }) => {
                    let _ = self.sync_online_only_mounts().await;
                    return Ok(DeselectIpcOutcome::DirtyBlocked {
                        rel_path_prefix,
                        dirty_paths,
                    });
                }
                Err(err) => {
                    let _ = self.sync_online_only_mounts().await;
                    return Err(("deselect_failed", err.to_string()));
                }
            }
        } else {
            if delete_local_files {
                let root_dir = effective_sync_root_path(&root).to_path_buf();
                let unlink_res = tokio::task::spawn_blocking(move || -> Result<(), String> {
                    if root_dir.is_dir() {
                        if let Ok(meta) = std::fs::symlink_metadata(&root_dir) {
                            if !meta.file_type().is_symlink() {
                                unlink_local_path(&root_dir).map_err(|e| e.to_string())?;
                            }
                        }
                    }
                    Ok(())
                })
                .await
                .map_err(|e| e.to_string())
                .and_then(|r| r);
                if let Err(e) = unlink_res {
                    let _ = self.sync_online_only_mounts().await;
                    return Err(("io_error", e));
                }
            }
            match self.store.deselect_sync_root(root_id) {
                Ok(rep) => rep,
                Err(e) => {
                    let _ = self.sync_online_only_mounts().await;
                    return Err(("db_error", e.to_string()));
                }
            }
        };

        // Now that the parent root deselect succeeded, remove nested child SQLite rows & cache files.
        for child in &nested_children {
            self.cleanup_pinned_disk_files_for_root(child.id, None)
                .await;
            self.cleanup_staging_disk_files_for_root(child.id, None)
                .await;
            let _ = self.store.deselect_sync_root(child.id);
        }

        self.sync_watcher_from_store_async().await;
        let _ = self.sync_online_only_mounts().await;
        let _ = self.reconcile_circuit_breaker_state().await;
        self.refresh_tray().await;
        Ok(DeselectIpcOutcome::Done(format!(
            "Deselected '{}' ({} item(s) removed, {} DB page(s) reclaimed)",
            root.name, report.deleted_items, report.reclaimed_pages
        )))
    }

    pub(super) async fn deselect_subtree(
        &self,
        root_id: i64,
        rel_path_prefix: &str,
        dirty_policy: DeselectDirtyPolicy,
    ) -> Result<DeselectIpcOutcome, (&'static str, String)> {
        let engine = self.current_engine().await.ok_or((
            "auth_missing",
            "Box authentication is not configured yet".to_string(),
        ))?;
        let root = self
            .store
            .get_sync_root(root_id)
            .map_err(|e| ("db_error", e.to_string()))?
            .ok_or(("not_found", format!("Sync root {root_id} not found")))?;

        if root.sync_mode == SyncMode::OnlineOnly {
            let trimmed = rel_path_prefix.trim_matches('/');
            if trimmed.is_empty() {
                return Err((
                    "invalid_prefix",
                    "Subtree prefix cannot be empty".to_string(),
                ));
            }
            if let Some(outcome) = self
                .handle_online_only_dirty_before_deselect(root.id, trimmed, trimmed, dirty_policy)
                .await?
            {
                return Ok(outcome);
            }
            self.cleanup_pinned_disk_files_for_root(root.id, Some(trimmed))
                .await;
            self.cleanup_staging_disk_files_for_root(root.id, Some(trimmed))
                .await;
            if let Some(engine) = self.current_engine().await {
                if let Ok((entry, _)) =
                    resolve_remote_entry_by_rel_path(&engine.client, &root.box_folder_id, trimmed)
                        .await
                {
                    let _ = self.store.add_exclusion_rule(
                        root.id,
                        ExclusionRuleType::BoxItemId,
                        &entry.id,
                    );
                }
            }
            self.store
                .add_exclusion_rule(root.id, ExclusionRuleType::RelPath, trimmed)
                .map_err(|e| ("db_error", e.to_string()))?;
            let rep = self
                .store
                .deselect_subtree(root.id, trimmed)
                .map_err(|e| ("db_error", e.to_string()))?;
            let _ = self.store.reclaim_space();
            let _ = self.store.log_activity(&NewActivityEntry {
                level: ActivityLevel::Info,
                category: "subtree_deselected".to_string(),
                sync_root_id: Some(root.id),
                box_id: None,
                rel_path: Some(trimmed.to_string()),
                message: format!(
                    "Skipped '{}' inside '{}' ({} item(s) cleared, {} DB page(s) reclaimed)",
                    trimmed, root.name, rep.deleted_items, rep.reclaimed_pages
                ),
                details_json: None,
            });
            self.mount_manager
                .invalidate_for_ignore_change(Some(root.id))
                .await;
            self.notify_badge_epoch_for_paths(&[effective_sync_root_path(&root).join(trimmed)]);
            let _ = self.reconcile_circuit_breaker_state().await;
            self.refresh_tray().await;
            return Ok(DeselectIpcOutcome::Done(format!(
                "Skipped '{}' ({} item(s) removed, {} DB page(s) reclaimed)",
                trimmed, rep.deleted_items, rep.reclaimed_pages
            )));
        }

        // Unmount & remove any nested carved-out OnlineOnly roots inside `rel_path_prefix` deepest-first.
        let trimmed = normalize_rel_path(rel_path_prefix);
        let mut nested_under_subtree: Vec<SyncRoot> = Vec::new();
        if !trimmed.is_empty() {
            let target_dir = effective_sync_root_path(&root).join(&trimmed);
            let all_roots = self
                .store
                .list_sync_roots()
                .map_err(|e| ("db_error", e.to_string()))?;
            nested_under_subtree = nested_online_only_children(&all_roots, &root)
                .into_iter()
                .filter(|child| is_path_inside(effective_sync_root_path(child), &target_dir))
                .collect();

            if !nested_under_subtree.is_empty() {
                if let Some(hyd) = self.current_hydration().await {
                    for child in &nested_under_subtree {
                        if hyd.has_open_writers_for_root(child.id) {
                            return Err((
                                "busy",
                                format!(
                                    "Cannot deselect '{}' while Online-Only subfolder '{}' has files open for writing",
                                    trimmed, child.name
                                ),
                            ));
                        }
                    }
                }
                for child in &nested_under_subtree {
                    if let Some(outcome) = self
                        .handle_online_only_dirty_before_deselect(
                            child.id,
                            &child.name,
                            "",
                            dirty_policy,
                        )
                        .await?
                    {
                        return Ok(outcome);
                    }
                }
                if dirty_policy == DeselectDirtyPolicy::AbortIfDirty {
                    let engine_c = Arc::clone(&engine);
                    let root_c = root.clone();
                    let trimmed_c = trimmed.clone();
                    let dirty_sub = tokio::task::spawn_blocking(move || {
                        engine_c.find_dirty_local_paths_for_deselect_subtree(&root_c, &trimmed_c)
                    })
                    .await
                    .map_err(|e| ("deselect_failed", e.to_string()))?
                    .map_err(|e| ("deselect_failed", e.to_string()))?;
                    if !dirty_sub.is_empty() {
                        return Ok(DeselectIpcOutcome::DirtyBlocked {
                            rel_path_prefix: trimmed,
                            dirty_paths: dirty_sub,
                        });
                    }
                }
                for child in &nested_under_subtree {
                    if let Err(err) = self
                        .ensure_unmounted_root(child.id, effective_sync_root_path(child))
                        .await
                    {
                        let _ = self.sync_online_only_mounts().await;
                        return Err(err);
                    }
                }
            }
        }

        let parent_eff = effective_sync_root_path(&root).to_path_buf();
        // Suppress parent `inotify` briefly BEFORE unlinking so removing clean local copies never
        // triggers a spurious debounced reconcile pass on the skipped file/folder.
        {
            let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            guard.suppress_root(root.id, Duration::from_secs(3));
        }
        match engine
            .deselect_subtree_strict(&root, rel_path_prefix, dirty_policy)
            .await
        {
            Ok(rep) => {
                // Clean up nested child OnlineOnly SQLite rows, cache files, and stale child exclusions.
                for child in &nested_under_subtree {
                    self.cleanup_pinned_disk_files_for_root(child.id, None)
                        .await;
                    self.cleanup_staging_disk_files_for_root(child.id, None)
                        .await;
                    if let Some(child_rel) =
                        relative_subpath_str(&parent_eff, effective_sync_root_path(child))
                    {
                        let child_rel_norm = normalize_rel_path(&child_rel);
                        if child_rel_norm != trimmed {
                            let _ = self.store.remove_exclusion_rule_by_key(
                                root.id,
                                ExclusionRuleType::RelPath,
                                &child_rel_norm,
                            );
                        }
                    }
                    let _ = self.store.remove_exclusion_rule_by_key(
                        root.id,
                        ExclusionRuleType::BoxItemId,
                        &child.box_folder_id,
                    );
                    let _ = self.store.deselect_sync_root(child.id);
                }
                self.sync_watcher_root_unwatch_async(root.id).await;
                let _ = self.store.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Info,
                    category: "subtree_deselected".to_string(),
                    sync_root_id: Some(root.id),
                    box_id: None,
                    rel_path: (!trimmed.is_empty()).then_some(trimmed.clone()),
                    message: format!(
                        "Skipped '{}' inside '{}' ({} item(s) cleared, {} DB page(s) reclaimed)",
                        rel_path_prefix, root.name, rep.deleted_items, rep.reclaimed_pages
                    ),
                    details_json: None,
                });
                let _ = self.reconcile_circuit_breaker_state().await;
                self.refresh_tray().await;
                Ok(DeselectIpcOutcome::Done(format!(
                    "Skipped '{}' ({} item(s) removed, {} DB page(s) reclaimed)",
                    rel_path_prefix, rep.deleted_items, rep.reclaimed_pages
                )))
            }
            Err(ReconcileError::DirtyLocalEdits {
                rel_path_prefix,
                dirty_paths,
            }) => {
                let _ = self.sync_online_only_mounts().await;
                Ok(DeselectIpcOutcome::DirtyBlocked {
                    rel_path_prefix,
                    dirty_paths,
                })
            }
            Err(err) => {
                let _ = self.sync_online_only_mounts().await;
                Err(("deselect_failed", err.to_string()))
            }
        }
    }

    pub(super) async fn include_subtree(
        &self,
        root_id: i64,
        rel_path_prefix: &str,
        box_item_id: Option<&str>,
        hydrate: bool,
    ) -> Result<String, (&'static str, String)> {
        let root = self
            .store
            .get_sync_root(root_id)
            .map_err(|e| ("db_error", e.to_string()))?
            .ok_or(("not_found", format!("Sync root {root_id} not found")))?;

        let trimmed = normalize_rel_path(rel_path_prefix);
        let explicit_box_id = box_item_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if trimmed.is_empty() && explicit_box_id.is_none() {
            return Err((
                "invalid_prefix",
                "Subtree path or Box item ID is required to re-include an excluded folder"
                    .to_string(),
            ));
        }

        let all_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;

        // Never remove parent exclusions belonging to an active nested carved-out OnlineOnly mount
        // (those must go through `RestoreSubtreeLocal` so unmount & marker cleanup happen cleanly).
        if !trimmed.is_empty() {
            let parent_eff = effective_sync_root_path(&root);
            for child in nested_online_only_children(&all_roots, &root) {
                if let Some(child_rel) =
                    relative_subpath_str(parent_eff, effective_sync_root_path(&child))
                {
                    if normalize_rel_path(&child_rel) == trimmed {
                        return Err((
                            "use_restore_local",
                            format!(
                                "'{}' is mounted as an Online-Only carve-out; use 'Restore Local Sync' instead.",
                                trimmed
                            ),
                        ));
                    }
                }
            }
        }

        let existing_rules = self
            .store
            .list_exclusion_rules(root.id)
            .map_err(|e| ("db_error", e.to_string()))?;
        let has_any_box_id_rules = existing_rules
            .iter()
            .any(|r| r.rule_type == ExclusionRuleType::BoxItemId);

        let mut resolved_box_id = explicit_box_id;
        if resolved_box_id.is_none() && !trimmed.is_empty() && has_any_box_id_rules {
            if let Some(engine) = self.current_engine().await {
                if let Ok((entry, _)) =
                    resolve_remote_entry_by_rel_path(&engine.client, &root.box_folder_id, &trimmed)
                        .await
                {
                    resolved_box_id = Some(entry.id);
                }
            }
        }

        if let Some(ref bid) = resolved_box_id {
            if let Some(other) = all_roots
                .iter()
                .find(|other| other.id != root.id && other.box_folder_id == *bid)
            {
                return Err((
                    "already_separate_root",
                    format!(
                        "Box folder '{}' is already synced as separate root '{}' ({}); deselect or restore it there instead.",
                        if trimmed.is_empty() { bid.as_str() } else { trimmed.as_str() },
                        other.name,
                        effective_sync_root_path(other).display()
                    ),
                ));
            }
        }

        let mut removed = 0usize;
        for rule in &existing_rules {
            let matches = match rule.rule_type {
                ExclusionRuleType::RelPath => {
                    !trimmed.is_empty() && normalize_rel_path(&rule.pattern) == trimmed
                }
                ExclusionRuleType::BoxItemId => {
                    resolved_box_id.as_deref() == Some(rule.pattern.trim())
                }
                ExclusionRuleType::Glob => false,
            };
            if matches
                && self
                    .store
                    .remove_exclusion_rule(rule.id)
                    .map_err(|e| ("db_error", e.to_string()))?
            {
                removed += 1;
            }
        }

        // Fallback: if `BoxItemId` matched and `RelPath` differed only by letter case, clear it too.
        if removed > 0 && !trimmed.is_empty() && resolved_box_id.is_some() {
            let trimmed_lower = trimmed.to_lowercase();
            for rule in &existing_rules {
                if rule.rule_type == ExclusionRuleType::RelPath {
                    let norm = normalize_rel_path(&rule.pattern);
                    if norm != trimmed && norm.to_lowercase() == trimmed_lower {
                        if let Ok(true) = self.store.remove_exclusion_rule(rule.id) {
                            removed += 1;
                        }
                    }
                }
            }
        }

        self.sync_watcher_root_watch_subtree_async(root.id, &trimmed)
            .await;
        if root.sync_mode == SyncMode::OnlineOnly {
            self.mount_manager
                .invalidate_for_ignore_change(Some(root.id))
                .await;
        }
        self.notify_badge_epoch_for_paths(&[effective_sync_root_path(&root).join(&trimmed)]);
        let label = if trimmed.is_empty() {
            resolved_box_id
                .clone()
                .unwrap_or_else(|| "folder".to_string())
        } else {
            trimmed.clone()
        };

        let mut hydrate_suffix = String::new();
        if hydrate && root.sync_mode != SyncMode::OnlineOnly && !trimmed.is_empty() {
            match self.ensure_sync_allowed().await {
                Ok(engine) => {
                    self.set_syncing_phase(true).await;
                    {
                        let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
                        guard.suppress_root(root.id, Duration::from_secs(3));
                    }
                    let scan_local = root.sync_mode.uses_inotify();
                    let hydrate_res = engine
                        .reconcile_subtree_from_box(&root, &trimmed, scan_local)
                        .await;
                    match hydrate_res {
                        Ok(rep) => {
                            let actions = self.process_sync_report(root.id, rep).await;
                            self.sync_watcher_root_watch_subtree_async(root.id, &trimmed)
                                .await;
                            self.finish_sync_cycle().await;
                            hydrate_suffix = if actions == 0 {
                                " and verified up to date".to_string()
                            } else {
                                format!(
                                    " and synced {actions} item{}",
                                    if actions == 1 { "" } else { "s" }
                                )
                            };
                        }
                        Err(err) => {
                            self.record_sync_error(err.to_string()).await;
                            self.finish_sync_cycle().await;
                            return Err(("hydrate_failed", err.to_string()));
                        }
                    }
                }
                Err(_) => {
                    hydrate_suffix =
                        " (sync paused — will download automatically when resumed)".to_string();
                }
            }
        }

        let _ = self.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Info,
            category: "subtree_included".to_string(),
            sync_root_id: Some(root.id),
            box_id: resolved_box_id,
            rel_path: (!trimmed.is_empty()).then_some(trimmed.clone()),
            message: format!(
                "Re-included '{}' inside '{}' ({removed} exclusion rule(s) removed){hydrate_suffix}",
                label, root.name
            ),
            details_json: None,
        });
        self.refresh_tray().await;
        Ok(format!(
            "Re-included '{}' in '{}' ({removed} exclusion rule(s) removed){hydrate_suffix}",
            label, root.name
        ))
    }

    pub(super) async fn handle_online_only_dirty_before_deselect(
        &self,
        root_id: i64,
        label: &str,
        prefix: &str,
        dirty_policy: DeselectDirtyPolicy,
    ) -> Result<Option<DeselectIpcOutcome>, (&'static str, String)> {
        let dirty_rows = self
            .store
            .list_dirty_staging_by_prefix(root_id, prefix)
            .map_err(|e| ("db_error", e.to_string()))?;
        if dirty_rows.is_empty() {
            return Ok(None);
        }

        match dirty_policy {
            DeselectDirtyPolicy::AbortIfDirty => Ok(Some(DeselectIpcOutcome::DirtyBlocked {
                rel_path_prefix: label.to_string(),
                dirty_paths: dirty_rows.into_iter().map(|r| r.rel_path).collect(),
            })),
            DeselectDirtyPolicy::UploadDirtyThenRemove => {
                let hyd = self.current_hydration().await.ok_or((
                    "auth_missing",
                    "Box authentication is required to upload dirty edits before deselect"
                        .to_string(),
                ))?;
                for d in &dirty_rows {
                    hyd.flush_dirty_file(root_id, &d.rel_path)
                        .await
                        .map_err(|e| ("deselect_upload_failed", e.to_string()))?;
                }
                self.mount_manager.invalidate_root(root_id).await;
                let remaining = self
                    .store
                    .list_dirty_staging_by_prefix(root_id, prefix)
                    .map_err(|e| ("db_error", e.to_string()))?;
                if !remaining.is_empty() {
                    return Ok(Some(DeselectIpcOutcome::DirtyBlocked {
                        rel_path_prefix: label.to_string(),
                        dirty_paths: remaining.into_iter().map(|r| r.rel_path).collect(),
                    }));
                }
                Ok(None)
            }
            DeselectDirtyPolicy::DiscardLocalEdits => Ok(None),
        }
    }

    pub(super) async fn cleanup_pinned_disk_files_for_root(
        &self,
        root_id: i64,
        prefix: Option<&str>,
    ) {
        let store = Arc::clone(&self.store);
        let prefix_owned = prefix.map(str::to_string);
        let _ = tokio::task::spawn_blocking(move || {
            let Ok(pins) = store.list_pinned_items_for_root(root_id) else {
                return;
            };
            for pin in pins {
                let matches = match prefix_owned.as_deref() {
                    None => true,
                    Some(pfx) => {
                        pin.rel_path == pfx
                            || pin
                                .rel_path
                                .strip_prefix(pfx)
                                .is_some_and(|rest| rest.starts_with('/'))
                    }
                };
                if matches {
                    if let Some(ref p_str) = pin.pinned_path {
                        let _ = std::fs::remove_file(p_str);
                    }
                }
            }
        })
        .await;
    }

    pub(super) async fn cleanup_staging_disk_files_for_root(
        &self,
        root_id: i64,
        prefix: Option<&str>,
    ) {
        let store = Arc::clone(&self.store);
        let prefix_owned = prefix.map(str::to_string);
        let _ = tokio::task::spawn_blocking(move || {
            let rows = match prefix_owned.as_deref() {
                Some(pfx) => store.list_dirty_staging_by_prefix(root_id, pfx),
                None => store.list_dirty_staging_for_root(root_id),
            };
            if let Ok(list) = rows {
                for r in list {
                    let _ = std::fs::remove_file(&r.staging_path);
                }
            }
        })
        .await;
    }

    pub(super) async fn resolve_conflict(
        &self,
        box_id: &str,
        choice: openboxsync_core::reconciler::ConflictResolutionChoice,
    ) -> Result<String, (&'static str, String)> {
        let engine = self.current_engine().await.ok_or((
            "auth_missing",
            "Box authentication is not configured yet".to_string(),
        ))?;
        let item = self
            .store
            .get_tracked_item_by_box_id(box_id)
            .map_err(|e| ("db_error", e.to_string()))?
            .ok_or(("not_found", format!("Conflict item {box_id} not found")))?;
        let root = self
            .store
            .get_sync_root(item.sync_root_id)
            .map_err(|e| ("db_error", e.to_string()))?
            .ok_or((
                "not_found",
                format!("Sync root {} not found", item.sync_root_id),
            ))?;

        let updated = engine
            .resolve_large_conflict(&root, box_id, choice)
            .await
            .map_err(|e| ("conflict_resolve_failed", e.to_string()))?;
        self.refresh_tray().await;
        Ok(format!(
            "Resolved conflict for '{}' ({choice:?})",
            updated.rel_path
        ))
    }

    pub(super) async fn ensure_active_roots_watched_if_missing(&self) {
        let needs_sync = {
            let watched: std::collections::HashSet<i64> =
                self.watched_root_ids().into_iter().collect();
            self.store
                .list_sync_roots()
                .map(|roots| {
                    roots.iter().any(|r| {
                        r.enabled && r.sync_mode.uses_inotify() && !watched.contains(&r.id)
                    })
                })
                .unwrap_or(true)
        };
        if needs_sync {
            self.sync_watcher_from_store_async().await;
        }
    }

    pub(super) async fn set_backup_delete_policy(
        &self,
        root_id: i64,
        policy: BackupDeletePolicy,
    ) -> Result<String, (&'static str, String)> {
        let root = self
            .store
            .get_sync_root(root_id)
            .map_err(|e| ("db_error", e.to_string()))?
            .ok_or(("not_found", format!("Sync root #{root_id} not found")))?;
        if root.sync_mode != SyncMode::BackupUploadOnly {
            return Err((
                "unsupported_mode",
                format!(
                    "Root #{} '{}' is in {} mode; delete policy applies only to `backup-upload-only` roots.",
                    root.id,
                    root.name,
                    root.sync_mode.as_str()
                ),
            ));
        }
        self.store
            .set_root_backup_delete_policy(root.id, policy)
            .map_err(|e| ("db_error", e.to_string()))?;
        let cleared_reason = self.reconcile_circuit_breaker_state().await;
        self.refresh_tray().await;
        let mut msg = format!(
            "Updated backup root #{} '{}' -> delete policy {}",
            root.id,
            root.name,
            policy.short_label()
        );
        if let Some(reason) = cleared_reason {
            msg.push_str(&format!(" (cleared outdated safety pause: {reason})"));
        }
        Ok(msg)
    }

    pub(super) async fn set_oversized_file_policy(
        &self,
        root_id: i64,
        policy: openboxsync_core::split_backup::OversizedFilePolicy,
    ) -> Result<String, (&'static str, String)> {
        let root = self
            .store
            .get_sync_root(root_id)
            .map_err(|e| ("db_error", e.to_string()))?
            .ok_or(("not_found", format!("Sync root #{root_id} not found")))?;
        if root.sync_mode != SyncMode::BackupUploadOnly {
            return Err((
                "unsupported_mode",
                format!(
                    "Root #{} '{}' is in {} mode; oversized-file splitting applies strictly to `backup-upload-only` roots.",
                    root.id,
                    root.name,
                    root.sync_mode.as_str()
                ),
            ));
        }
        if let Some(bytes) = policy.override_part_size_bytes() {
            if bytes < openboxsync_core::split_backup::MIN_USER_SPLIT_PART_SIZE_BYTES {
                return Err((
                    "invalid_argument",
                    format!(
                        "Part size must be at least 1 MiB ({} bytes).",
                        openboxsync_core::split_backup::MIN_USER_SPLIT_PART_SIZE_BYTES
                    ),
                ));
            }
        }
        let prev = self
            .store
            .get_root_oversized_file_policy(root.id)
            .unwrap_or_default();
        self.store
            .set_root_oversized_file_policy(root.id, policy)
            .map_err(|e| ("db_error", e.to_string()))?;

        let mut cleared_count = 0usize;
        if policy.is_split() {
            let cleared = self
                .store
                .delete_rejected_uploads_by_reason(
                    root.id,
                    openboxsync_core::db::UploadRejectionReason::FileSizeLimitExceeded,
                )
                .map_err(|e| ("db_error", e.to_string()))?;
            cleared_count = cleared.len();
            if !cleared.is_empty() {
                invalidate_backup_checkpoint_for_prefixes(&self.store, root.id, &cleared);
            }
            self.reconcile_alert_incidents().await;
        } else if prev.is_split() {
            self.reconcile_alert_incidents().await;
        }

        self.refresh_tray().await;
        let sizing_note = match policy {
            openboxsync_core::split_backup::OversizedFilePolicy::Skip => String::new(),
            openboxsync_core::split_backup::OversizedFilePolicy::Split {
                part_size_bytes: None,
            } => " (adaptive part size from Box account upload limit)".to_string(),
            openboxsync_core::split_backup::OversizedFilePolicy::Split {
                part_size_bytes: Some(bytes),
            } => format!(
                " (custom {} part size, clamped to <= 80% of Box upload cap)",
                openboxsync_core::transfers::format_human_bytes(bytes)
            ),
        };
        let cleared_note = if cleared_count > 0 {
            format!(
                "; cleared {cleared_count} previous file-size-limit skip(s) for re-upload on next scan"
            )
        } else {
            String::new()
        };
        Ok(format!(
            "Updated backup root #{} '{}' -> oversized-file policy {}{sizing_note}{cleared_note}",
            root.id,
            root.name,
            policy.short_label()
        ))
    }

    pub(super) async fn set_incompatible_name_policy(
        &self,
        root_id: i64,
        policy: openboxsync_core::safe_namemap::IncompatibleNamePolicy,
    ) -> Result<String, (&'static str, String)> {
        let root = self
            .store
            .get_sync_root(root_id)
            .map_err(|e| ("db_error", e.to_string()))?
            .ok_or(("not_found", format!("Sync root #{root_id} not found")))?;
        if root.sync_mode != SyncMode::BackupUploadOnly {
            return Err((
                "unsupported_mode",
                format!(
                    "Root #{} '{}' is in {} mode; Box-incompatible filename safe mapping applies strictly to `backup-upload-only` roots.",
                    root.id,
                    root.name,
                    root.sync_mode.as_str()
                ),
            ));
        }
        let prev = self
            .store
            .get_root_incompatible_name_policy(root.id)
            .unwrap_or_default();
        self.store
            .set_root_incompatible_name_policy(root.id, policy)
            .map_err(|e| ("db_error", e.to_string()))?;

        let mut cleared_count = 0usize;
        if policy.is_safe_map() {
            let mut cleared = self
                .store
                .delete_rejected_uploads_by_reason(
                    root.id,
                    openboxsync_core::db::UploadRejectionReason::InvalidName,
                )
                .map_err(|e| ("db_error", e.to_string()))?;
            let cleared_case = self
                .store
                .delete_rejected_uploads_by_reason(
                    root.id,
                    openboxsync_core::db::UploadRejectionReason::CaseCollision,
                )
                .map_err(|e| ("db_error", e.to_string()))?;
            cleared.extend(cleared_case);
            cleared_count = cleared.len();
            if !cleared.is_empty() {
                invalidate_backup_checkpoint_for_prefixes(&self.store, root.id, &cleared);
            }
            self.reconcile_alert_incidents().await;
        } else if prev.is_safe_map() {
            // Keep existing tracked/mapped Box items untouched; reconcile alert state.
            self.reconcile_alert_incidents().await;
        }

        self.refresh_tray().await;
        let cleared_note = if cleared_count > 0 {
            format!(
                "; cleared {cleared_count} previous filename/case-collision skip(s) for re-upload on next scan"
            )
        } else {
            String::new()
        };
        Ok(format!(
            "Updated backup root #{} '{}' -> Box-incompatible filename policy {}{cleared_note}",
            root.id,
            root.name,
            policy.short_label()
        ))
    }

    pub(super) async fn set_root_scan_priority(
        &self,
        root_id: i64,
        priority: RootScanPriority,
    ) -> Result<String, (&'static str, String)> {
        let root = self
            .store
            .get_sync_root(root_id)
            .map_err(|e| ("db_error", e.to_string()))?
            .ok_or(("not_found", format!("Sync root #{root_id} not found")))?;
        self.store
            .set_root_scan_priority(root.id, priority)
            .map_err(|e| ("db_error", e.to_string()))?;
        let dedup_key = format!("low_freq_scan:root={}", root.id);
        let _ = self.store.update_queued_pending_operation_priority(
            &dedup_key,
            priority.to_background_op_priority(),
        );
        self.ops.wake();
        self.refresh_tray().await;
        Ok(format!(
            "Updated sync root #{} '{}' -> scan priority {}",
            root.id,
            root.name,
            priority.as_str()
        ))
    }

    // --- Hydration Cache, Pinning, Recursive Badge Roll-Up & File Manager Badges IPC ---

    pub(super) async fn get_hydration_status(
        &self,
    ) -> Result<HydrationStatusDto, (&'static str, String)> {
        let default_dir = self.paths.default_hydration_cache_dir();
        let mounted_online_only_roots = self.mount_manager.mounted_root_ids().await.len();

        if let Some(hyd) = self.current_hydration().await {
            let stats = hyd
                .stats()
                .await
                .map_err(|e| ("hydration_error", e.to_string()))?;
            let is_default = paths_equal_canon_or_lex(&stats.cache_dir, &default_dir);
            return Ok(HydrationStatusDto {
                cache_dir: stats.cache_dir.display().to_string(),
                default_cache_dir: default_dir.display().to_string(),
                is_default_cache_dir: is_default,
                max_cache_bytes: stats.max_cache_bytes,
                idle_evict_secs: stats.idle_evict_secs,
                thumbnailer_guard_bytes: stats.thumbnailer_guard_bytes,
                clean_block_count: stats.clean_block_count,
                clean_cache_bytes: stats.clean_cache_bytes,
                active_read_blocks: stats.active_read_blocks,
                dirty_file_count: stats.dirty_file_count,
                dirty_locked_bytes: stats.dirty_locked_bytes,
                pinned_file_count: stats.pinned_file_count,
                pinned_bytes: stats.pinned_bytes,
                mounted_online_only_roots,
            });
        }

        let store_c = Arc::clone(&self.store);
        let paths_c = self.paths.clone();
        let (settings, dirty_file_count, dirty_locked_bytes, pinned_file_count, pinned_bytes) =
            tokio::task::spawn_blocking(move || -> Result<_, (&'static str, String)> {
                let settings = store_c
                    .load_hydration_settings(&paths_c)
                    .map_err(|e| ("db_error", e.to_string()))?;
                let dirty_rows = store_c.list_all_dirty_staging_files().unwrap_or_default();
                let dirty_file_count = dirty_rows.len();
                let dirty_locked_bytes: u64 = dirty_rows
                    .iter()
                    .map(|r| {
                        std::fs::metadata(&r.staging_path)
                            .map(|m| m.len())
                            .unwrap_or(r.size.max(0) as u64)
                    })
                    .sum();
                let pinned_rows = store_c.list_all_pinned_items().unwrap_or_default();
                let mut pinned_file_count = 0usize;
                let mut pinned_bytes = 0u64;
                for p in pinned_rows {
                    if p.item_type == ItemType::File && p.hydrated {
                        if let Some(ref p_str) = p.pinned_path {
                            if let Ok(m) = std::fs::metadata(p_str) {
                                pinned_file_count += 1;
                                pinned_bytes += m.len();
                            }
                        }
                    }
                }
                Ok((
                    settings,
                    dirty_file_count,
                    dirty_locked_bytes,
                    pinned_file_count,
                    pinned_bytes,
                ))
            })
            .await
            .map_err(|e| ("internal_error", e.to_string()))??;
        let is_default = paths_equal_canon_or_lex(&settings.cache_dir, &default_dir);

        Ok(HydrationStatusDto {
            cache_dir: settings.cache_dir.display().to_string(),
            default_cache_dir: default_dir.display().to_string(),
            is_default_cache_dir: is_default,
            max_cache_bytes: settings.max_cache_bytes,
            idle_evict_secs: settings.idle_evict_secs,
            thumbnailer_guard_bytes: settings.thumbnailer_guard_bytes,
            clean_block_count: 0,
            clean_cache_bytes: 0,
            active_read_blocks: 0,
            dirty_file_count,
            dirty_locked_bytes,
            pinned_file_count,
            pinned_bytes,
            mounted_online_only_roots,
        })
    }

    pub(super) async fn update_hydration_settings(
        &self,
        max_cache_bytes: u64,
        idle_evict_secs: u64,
        thumbnailer_guard_bytes: Option<u64>,
    ) -> Result<HydrationStatusDto, (&'static str, String)> {
        if max_cache_bytes == 0 {
            return Err((
                "invalid_settings",
                "Max cache size must be greater than 0 bytes".to_string(),
            ));
        }

        if let Some(hyd) = self.current_hydration().await {
            let cur = hyd.settings().await;
            let next_guard = thumbnailer_guard_bytes.unwrap_or(cur.thumbnailer_guard_bytes);
            hyd.update_limits(max_cache_bytes, idle_evict_secs, next_guard)
                .await
                .map_err(|e| ("hydration_error", e.to_string()))?;
        } else {
            let mut next = self
                .store
                .load_hydration_settings(&self.paths)
                .map_err(|e| ("db_error", e.to_string()))?;
            next.max_cache_bytes = max_cache_bytes;
            next.idle_evict_secs = idle_evict_secs;
            if let Some(gb) = thumbnailer_guard_bytes {
                next.thumbnailer_guard_bytes = gb;
            }
            self.store
                .save_hydration_settings(&self.paths, &next)
                .map_err(|e| ("db_error", e.to_string()))?;
        }

        self.get_hydration_status().await
    }

    pub(super) async fn move_hydration_cache(
        &self,
        new_cache_dir: &str,
    ) -> Result<HydrationStatusDto, (&'static str, String)> {
        let trimmed = new_cache_dir.trim();
        if trimmed.is_empty() {
            return Err((
                "invalid_path",
                "Hydration cache directory path cannot be empty".to_string(),
            ));
        }
        let dst = Path::new(trimmed);
        let roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;
        validate_cache_path_not_in_sync_roots(dst, &self.paths, &roots)
            .map_err(|e| ("invalid_cache_path", e.to_string()))?;

        if let Some(hyd) = self.current_hydration().await {
            hyd.move_cache_dir(dst)
                .await
                .map_err(|e| ("move_cache_failed", e.to_string()))?;
            self.mount_manager.refresh_all_overlays().await;
        } else {
            let mut next = self
                .store
                .load_hydration_settings(&self.paths)
                .map_err(|e| ("db_error", e.to_string()))?;
            if dst.exists() {
                if !dst.is_dir() {
                    return Err((
                        "invalid_cache_path",
                        format!("Destination path {} is not a directory", dst.display()),
                    ));
                }
                if dst != next.cache_dir
                    && std::fs::read_dir(dst)
                        .map_err(|e| ("io_error", e.to_string()))?
                        .next()
                        .is_some()
                {
                    return Err((
                        "invalid_cache_path",
                        format!(
                            "Destination directory {} already exists and is not empty",
                            dst.display()
                        ),
                    ));
                }
            }
            std::fs::create_dir_all(dst).map_err(|e| ("io_error", e.to_string()))?;
            next.cache_dir = dst.to_path_buf();
            self.store
                .save_hydration_settings(&self.paths, &next)
                .map_err(|e| ("db_error", e.to_string()))?;
        }

        self.get_hydration_status().await
    }

    pub(super) async fn empty_hydration_cache(
        &self,
    ) -> Result<(usize, u64, HydrationStatusDto), (&'static str, String)> {
        let (evicted_blocks, evicted_bytes) = if let Some(hyd) = self.current_hydration().await {
            let rep = hyd
                .empty_clean_cache()
                .await
                .map_err(|e| ("hydration_error", e.to_string()))?;
            (rep.evicted_blocks, rep.evicted_bytes)
        } else {
            (0, 0)
        };
        let status = self.get_hydration_status().await?;
        Ok((evicted_blocks, evicted_bytes, status))
    }

    pub(super) async fn unsync_paths(
        &self,
        raw_paths: &[String],
        confirm_entire_root: bool,
    ) -> Result<(Vec<UnsyncPathResultDto>, String), (&'static str, String)> {
        if raw_paths.is_empty() {
            return Err(("invalid_path", "At least one path is required".to_string()));
        }

        // Preempt any lower-priority background sync and serialize against `sync_lock` so
        // concurrent reconcilers cannot race while local copies are unlinked or roots deselected.
        self.ops.preempt_if_lower_priority_active(
            OP_PRIORITY_INTERACTIVE,
            PreemptReason::HigherPriority,
        );
        let _sync_guard = tokio::select! {
            biased;
            _ = self.shutdown_cancel.cancelled() => {
                return Err(("daemon_shutting_down", "Daemon is shutting down".to_string()));
            }
            guard = self.sync_lock.lock() => guard,
        };

        let mut results = Vec::with_capacity(raw_paths.len());
        let mut touched_paths = Vec::with_capacity(raw_paths.len());

        for raw in raw_paths {
            if raw.is_empty() {
                return Err(("invalid_path", "Target path cannot be empty".to_string()));
            }
            let target_path = Path::new(raw);
            let all_roots = self
                .store
                .list_sync_roots()
                .map_err(|e| ("db_error", e.to_string()))?;
            let Some((root, rel_path)) = match_path_to_sync_root(target_path, &all_roots) else {
                return Err((
                    "not_in_sync_root",
                    format!(
                        "Path '{}' is not inside any configured OpenBoxSync folder",
                        target_path.display()
                    ),
                ));
            };

            if root.sync_mode == SyncMode::BackupUploadOnly {
                return Err((
                    "unsupported_mode",
                    format!(
                        "Folder '{}' uses read-only Server Backup (Upload-Only) mode and cannot be unsynced from the right-click menu.",
                        root.name
                    ),
                ));
            }

            let norm_rel = rel_path.trim_matches('/').to_string();
            if norm_rel.is_empty() {
                let root_eff = effective_sync_root_path(&root).to_path_buf();
                if root.sync_mode == SyncMode::OnlineOnly {
                    if let Some(parent_root) = find_enclosing_disk_root(&all_roots, &root_eff) {
                        // Carved-out Online-Only child folder inside a local sync root: check zero
                        // dirty edits, unmount & remove the child mountpoint, and ensure the
                        // parent root keeps its exclusion rules so it stays unsynced on this PC!
                        if let Some(hyd) = self.current_hydration().await {
                            if hyd.has_open_writers_for_root(root.id) {
                                return Err((
                                    "dirty_local_edits",
                                    format!(
                                        "Cannot unsync '{}' while files are open for writing",
                                        root.name
                                    ),
                                ));
                            }
                        }
                        let dirty_rows = self
                            .store
                            .list_dirty_staging_for_root(root.id)
                            .map_err(|e| ("db_error", e.to_string()))?;
                        if !dirty_rows.is_empty() {
                            return Err((
                                "dirty_local_edits",
                                format!(
                                    "Cannot unsync '{}' while {} unsynced file(s) exist (including '{}')",
                                    root.name,
                                    dirty_rows.len(),
                                    dirty_rows[0].rel_path
                                ),
                            ));
                        }
                        let rel_in_parent =
                            relative_subpath_str(effective_sync_root_path(&parent_root), &root_eff)
                                .unwrap_or_else(|| root.name.clone());
                        {
                            let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
                            guard.suppress_root(parent_root.id, Duration::from_secs(3));
                        }
                        self.ensure_unmounted_root(root.id, &root_eff).await?;
                        self.cleanup_pinned_disk_files_for_root(root.id, None).await;
                        self.cleanup_staging_disk_files_for_root(root.id, None)
                            .await;
                        let _ = self.store.add_exclusion_rule(
                            parent_root.id,
                            ExclusionRuleType::BoxItemId,
                            &root.box_folder_id,
                        );
                        let _ = self.store.add_exclusion_rule(
                            parent_root.id,
                            ExclusionRuleType::RelPath,
                            &normalize_rel_path(&rel_in_parent),
                        );
                        let root_eff_rm = root_eff.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = std::fs::remove_file(root_eff_rm.join(ROOT_MARKER_FILENAME));
                            let _ =
                                std::fs::remove_file(root_eff_rm.join(LEGACY_ROOT_MARKER_FILENAME));
                            let _ = std::fs::remove_dir(&root_eff_rm);
                        })
                        .await;
                        self.store
                            .deselect_sync_root(root.id)
                            .map_err(|e| ("db_error", e.to_string()))?;
                        let _ = self.store.reclaim_space();
                        self.sync_watcher_root_unwatch_async(parent_root.id).await;
                        self.refresh_tray().await;
                        let msg =
                            format!("Unsynced '{}' from this PC (kept safe on Box)", root.name);
                        touched_paths.push(root_eff);
                        results.push(UnsyncPathResultDto {
                            path: raw.clone(),
                            sync_root_id: parent_root.id,
                            rel_path: normalize_rel_path(&rel_in_parent),
                            removed_entire_root: true,
                            message: msg,
                        });
                        continue;
                    }
                }

                if !confirm_entire_root {
                    return Err((
                        "confirmation_required",
                        format!(
                            "'{}' is an entire top-level sync folder ({}). Pass --yes (or use OpenBoxSync -> My Folders -> Stop Syncing) to confirm unsyncing the entire folder.",
                            root.name,
                            root_eff.display()
                        ),
                    ));
                }

                match self
                    .deselect_sync_root(root.id, DeselectDirtyPolicy::AbortIfDirty, true)
                    .await?
                {
                    DeselectIpcOutcome::Done(msg) => {
                        touched_paths.push(root_eff);
                        results.push(UnsyncPathResultDto {
                            path: raw.clone(),
                            sync_root_id: root.id,
                            rel_path: String::new(),
                            removed_entire_root: true,
                            message: msg,
                        });
                    }
                    DeselectIpcOutcome::DirtyBlocked { dirty_paths, .. } => {
                        return Err((
                            "dirty_local_edits",
                            format!(
                                "Cannot unsync '{}' while {} unsynced file(s) exist (including '{}')",
                                root.name,
                                dirty_paths.len(),
                                dirty_paths.first().map(String::as_str).unwrap_or("")
                            ),
                        ));
                    }
                }
                continue;
            }

            match self
                .deselect_subtree(root.id, &norm_rel, DeselectDirtyPolicy::AbortIfDirty)
                .await?
            {
                DeselectIpcOutcome::Done(msg) => {
                    touched_paths.push(target_path.to_path_buf());
                    results.push(UnsyncPathResultDto {
                        path: raw.clone(),
                        sync_root_id: root.id,
                        rel_path: norm_rel,
                        removed_entire_root: false,
                        message: msg,
                    });
                }
                DeselectIpcOutcome::DirtyBlocked { dirty_paths, .. } => {
                    return Err((
                        "dirty_local_edits",
                        format!(
                            "Cannot unsync '{}' while {} unsynced file(s) exist (including '{}')",
                            norm_rel,
                            dirty_paths.len(),
                            dirty_paths.first().map(String::as_str).unwrap_or("")
                        ),
                    ));
                }
            }
        }

        self.notify_badge_epoch_for_paths(&touched_paths);
        let summary = if results.len() == 1 {
            results[0].message.clone()
        } else {
            format!(
                "Unsynced {} items from this PC (kept safe on Box)",
                results.len()
            )
        };
        Ok((results, summary))
    }

    pub(super) async fn list_unsynced_remote_folders(
        &self,
        raw_path: &str,
    ) -> Result<UnsyncedRemoteFoldersDto, (&'static str, String)> {
        if raw_path.is_empty() {
            return Err((
                "invalid_path",
                "Target directory path cannot be empty".to_string(),
            ));
        }
        let engine = self.current_engine().await.ok_or((
            "auth_missing",
            "Sign into Box first to browse unsynced cloud folders".to_string(),
        ))?;

        let input_path = Path::new(raw_path);
        let all_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;

        // Match `input_path` lexically BEFORE any `std::fs` call so we NEVER issue VFS syscalls
        // into our own mounted `/dev/fuse` Online-Only tree from a Tokio worker thread.
        let Some((matched_root, matched_rel)) = match_path_to_sync_root(input_path, &all_roots)
        else {
            return Err((
                "not_in_sync_root",
                format!(
                    "Directory '{}' is not inside any configured OpenBoxSync folder",
                    input_path.display()
                ),
            ));
        };

        let (root, mut target_dir, mut norm_rel) = if matched_root.sync_mode == SyncMode::OnlineOnly
        {
            (
                matched_root,
                input_path.to_path_buf(),
                matched_rel.trim_matches('/').to_string(),
            )
        } else {
            let input_owned = input_path.to_path_buf();
            let is_non_dir = tokio::task::spawn_blocking(move || {
                std::fs::symlink_metadata(&input_owned).is_ok_and(|m| !m.is_dir())
            })
            .await
            .unwrap_or(false);
            if is_non_dir {
                let parent_dir = input_path.parent().unwrap_or(input_path).to_path_buf();
                let Some((r, rel)) = match_path_to_sync_root(&parent_dir, &all_roots) else {
                    return Err((
                        "not_in_sync_root",
                        format!(
                            "Directory '{}' is not inside any configured OpenBoxSync folder",
                            parent_dir.display()
                        ),
                    ));
                };
                (r, parent_dir, rel.trim_matches('/').to_string())
            } else {
                (
                    matched_root,
                    input_path.to_path_buf(),
                    matched_rel.trim_matches('/').to_string(),
                )
            }
        };

        let box_folder_id = if norm_rel.is_empty() {
            root.box_folder_id.clone()
        } else if root.sync_mode == SyncMode::OnlineOnly {
            // Resolve purely via in-memory FUSE metadata cache or Box API (zero VFS syscalls).
            if let Some(Ok(item)) = self
                .mount_manager
                .resolve_rel_path_box_item(root.id, &norm_rel)
                .await
            {
                if item.is_dir && !item.box_id.is_empty() {
                    item.box_id
                } else if !item.is_dir {
                    if let Some(pid) = item.parent_box_id.filter(|s| !s.is_empty()) {
                        target_dir = target_dir.parent().unwrap_or(&target_dir).to_path_buf();
                        norm_rel = norm_rel
                            .rsplit_once('/')
                            .map(|(p, _)| p.to_string())
                            .unwrap_or_default();
                        pid
                    } else {
                        return Err((
                            "not_a_directory",
                            format!("'{}' is a file, not a folder", target_dir.display()),
                        ));
                    }
                } else {
                    let (entry, parent_id) = resolve_remote_entry_by_rel_path(
                        &engine.client,
                        &root.box_folder_id,
                        &norm_rel,
                    )
                    .await
                    .map_err(|e| ("not_found", e))?;
                    if entry.item_type == "folder" {
                        entry.id
                    } else {
                        target_dir = target_dir.parent().unwrap_or(&target_dir).to_path_buf();
                        norm_rel = norm_rel
                            .rsplit_once('/')
                            .map(|(p, _)| p.to_string())
                            .unwrap_or_default();
                        parent_id
                    }
                }
            } else {
                let (entry, parent_id) = resolve_remote_entry_by_rel_path(
                    &engine.client,
                    &root.box_folder_id,
                    &norm_rel,
                )
                .await
                .map_err(|e| ("not_found", e))?;
                if entry.item_type == "folder" {
                    entry.id
                } else {
                    target_dir = target_dir.parent().unwrap_or(&target_dir).to_path_buf();
                    norm_rel = norm_rel
                        .rsplit_once('/')
                        .map(|(p, _)| p.to_string())
                        .unwrap_or_default();
                    parent_id
                }
            }
        } else if let Ok(Some(tracked)) =
            self.store.get_tracked_item_by_rel_path(root.id, &norm_rel)
        {
            if tracked.item_type != ItemType::Folder {
                return Err((
                    "not_a_directory",
                    format!("'{}' is a file, not a folder", target_dir.display()),
                ));
            }
            tracked.box_id
        } else {
            let (entry, _) =
                resolve_remote_entry_by_rel_path(&engine.client, &root.box_folder_id, &norm_rel)
                    .await
                    .map_err(|e| ("not_found", e))?;
            if entry.item_type != "folder" {
                return Err((
                    "not_a_directory",
                    format!("'{}' is not a folder on Box", target_dir.display()),
                ));
            }
            entry.id
        };

        let remote_entries = engine
            .client
            .list_all_folder_items(&box_folder_id)
            .await
            .map_err(|e| ("box_api_error", e.to_string()))?;

        let active_separate_box_ids: std::collections::HashSet<&str> = all_roots
            .iter()
            .filter(|r| r.enabled && r.id != root.id)
            .map(|r| r.box_folder_id.as_str())
            .collect();
        let ignore = self.load_root_ignore_filter(&root);
        let root_eff = effective_sync_root_path(&root).to_path_buf();

        let mut candidates: Vec<(openboxsync_core::box_api::BoxEntry, String, bool)> = Vec::new();
        let mut disk_probe_rels: Vec<String> = Vec::new();
        for item in remote_entries {
            if item.item_type != "folder" {
                continue;
            }
            if active_separate_box_ids.contains(item.id.as_str()) {
                continue;
            }
            let child_rel = if norm_rel.is_empty() {
                item.name.clone()
            } else {
                format!("{norm_rel}/{}", item.name)
            };
            let norm_child_rel = normalize_rel_path(&child_rel);
            let excluded_by_ignore =
                ignore.should_ignore_remote(&item.id, "folder", &norm_child_rel, &item.name);
            if root.sync_mode != SyncMode::OnlineOnly && !excluded_by_ignore {
                disk_probe_rels.push(norm_child_rel.clone());
            }
            candidates.push((item, norm_child_rel, excluded_by_ignore));
        }

        let missing_on_disk_set: std::collections::HashSet<String> = if disk_probe_rels.is_empty() {
            std::collections::HashSet::new()
        } else {
            tokio::task::spawn_blocking(move || {
                disk_probe_rels
                    .into_iter()
                    .filter(|rel| !root_eff.join(rel).exists())
                    .collect()
            })
            .await
            .unwrap_or_default()
        };

        let mut unsynced_folders = Vec::new();
        for (item, norm_child_rel, excluded_by_ignore) in candidates {
            let missing_on_disk = missing_on_disk_set.contains(&norm_child_rel);
            if excluded_by_ignore || missing_on_disk {
                let modified_at = item.effective_modified_at().map(str::to_string);
                unsynced_folders.push(UnsyncedRemoteFolderEntryDto {
                    web_url: self.box_web_item_url(true, &item.id),
                    box_id: item.id,
                    name: item.name,
                    rel_path_in_root: norm_child_rel,
                    modified_at,
                });
            }
        }
        unsynced_folders.sort_by(|a, b| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
                .then_with(|| a.name.cmp(&b.name))
        });

        Ok(UnsyncedRemoteFoldersDto {
            target_dir: target_dir.display().to_string(),
            sync_root_id: root.id,
            root_name: root.name,
            sync_mode: root.sync_mode,
            box_folder_id,
            rel_path: norm_rel,
            unsynced_folders,
        })
    }

    pub(super) async fn refresh_paths(
        &self,
        raw_paths: &[String],
    ) -> Result<String, (&'static str, String)> {
        if raw_paths.is_empty() {
            return Err(("invalid_path", "At least one path is required".to_string()));
        }

        // Preempt any lower-priority background sync and serialize against `sync_lock` so
        // concurrent reconcilers cannot race on `/2.0/events` cursor advancement or `tracked_items`.
        self.ops.preempt_if_lower_priority_active(
            OP_PRIORITY_INTERACTIVE,
            PreemptReason::HigherPriority,
        );
        let _sync_guard = tokio::select! {
            biased;
            _ = self.shutdown_cancel.cancelled() => {
                return Err(("daemon_shutting_down", "Daemon is shutting down".to_string()));
            }
            guard = self.sync_lock.lock() => guard,
        };

        let engine = self.ensure_sync_allowed().await?;
        let all_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;

        let mut targets: Vec<(SyncRoot, String, PathBuf)> = Vec::new();
        for raw in raw_paths {
            if raw.is_empty() {
                continue;
            }
            let p = Path::new(raw);
            let Some((root, rel)) = match_path_to_sync_root(p, &all_roots) else {
                return Err((
                    "not_in_sync_root",
                    format!(
                        "Path '{}' is not inside any configured OpenBoxSync folder",
                        p.display()
                    ),
                ));
            };
            let norm_rel = rel.trim_matches('/').to_string();
            if !targets
                .iter()
                .any(|(r, existing_rel, _)| r.id == root.id && existing_rel == &norm_rel)
            {
                targets.push((root, norm_rel, p.to_path_buf()));
            }
        }
        if targets.is_empty() {
            return Err(("invalid_path", "No valid target paths provided".to_string()));
        }

        self.set_syncing_phase(true).await;
        let mut total_actions = 0usize;

        // Pull incremental remote `/2.0/events` once if a stream cursor is active.
        if self.store.event_stream_position().ok().flatten().is_some() {
            let remote_roots: Vec<SyncRoot> = all_roots
                .iter()
                .filter(|r| r.enabled && root_needs_remote_events(r))
                .cloned()
                .collect();
            if let Ok((_outcome, ev_actions)) = self
                .consume_remote_events_with_fuse_safety(&engine, &remote_roots, None, None)
                .await
            {
                total_actions += ev_actions;
            }
        }

        let hyd_opt = self.current_hydration().await;
        let mut touched_paths = Vec::with_capacity(targets.len());

        for (root, norm_rel, orig_path) in targets {
            touched_paths.push(orig_path);
            if !root.enabled {
                continue;
            }
            match root.sync_mode {
                SyncMode::OnlineOnly => {
                    if let Some(ref hyd) = hyd_opt {
                        let _ = hyd.wait_for_active_uploads(None).await;
                        if let Ok(dirty_rows) = self.store.list_dirty_staging_for_root(root.id) {
                            let prefix_slash = format!("{norm_rel}/");
                            for d in dirty_rows.into_iter().filter(|d| {
                                d.dirty_state == DirtyStagingState::PendingUpload
                                    && (norm_rel.is_empty()
                                        || d.rel_path == norm_rel
                                        || d.rel_path.starts_with(&prefix_slash))
                            }) {
                                if hyd.flush_dirty_file(root.id, &d.rel_path).await.is_ok() {
                                    total_actions += 1;
                                }
                            }
                        }
                    }
                    self.mount_manager.invalidate_root(root.id).await;
                }
                SyncMode::ActiveTwoWay | SyncMode::LowFreqClone => {
                    {
                        let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
                        guard.suppress_root(root.id, Duration::from_secs(2));
                    }
                    let rep_res = if norm_rel.is_empty() {
                        engine
                            .reconcile_and_sync_root(&root, root.sync_mode.uses_inotify())
                            .await
                    } else {
                        engine
                            .reconcile_subtree_from_box(&root, &norm_rel, true)
                            .await
                    };
                    let rep = match rep_res {
                        Ok(r) => r,
                        Err(e) => {
                            self.clear_syncing_phase_without_error().await;
                            return Err(("sync_failed", e.to_string()));
                        }
                    };
                    total_actions += self.process_sync_report(root.id, rep).await;
                    if norm_rel.is_empty() {
                        self.sync_watcher_from_store_async().await;
                    } else {
                        self.sync_watcher_root_watch_subtree_async(root.id, &norm_rel)
                            .await;
                    }
                }
                SyncMode::BackupUploadOnly => {
                    let rep_res = if norm_rel.is_empty() {
                        engine
                            .reconcile_local_full_disk_diff_with_hooks(&root, None, None)
                            .await
                    } else {
                        let prefixes = vec![norm_rel.clone()];
                        engine
                            .reconcile_local_subtrees_with_hooks(&root, &prefixes, None, None)
                            .await
                    };
                    let rep = match rep_res {
                        Ok(r) => r,
                        Err(e) => {
                            self.clear_syncing_phase_without_error().await;
                            return Err(("sync_failed", e.to_string()));
                        }
                    };
                    total_actions += self.process_sync_report(root.id, rep).await;
                }
            }
        }

        self.finish_sync_cycle().await;
        self.notify_badge_epoch_for_paths(&touched_paths);
        Ok(format!(
            "Refreshed {} path(s) from Box ({total_actions} transfer action(s))",
            touched_paths.len()
        ))
    }

    // --- In-Place Adoption, Subfolder Online-Only Carve-Outs & Smart Rename ---

    #[allow(clippy::type_complexity)]
    pub(super) fn validate_adoption_target_and_exclusions(
        &self,
        target_dir: &Path,
        box_folder_id: &str,
        sync_mode: SyncMode,
        mount_table: &MountTable,
    ) -> Result<(Vec<SyncRoot>, Vec<ExclusionRule>), (&'static str, String)> {
        if is_path_inside(target_dir, self.paths.root()) {
            return Err((
                "invalid_path",
                format!(
                    "Target directory '{}' cannot be inside OpenBoxSync state directory '{}'",
                    target_dir.display(),
                    self.paths.root().display()
                ),
            ));
        }
        if let Ok(Some(custom_cache)) = self.store.custom_hydration_cache_dir() {
            if openboxsync_core::startup::paths_overlap(target_dir, &custom_cache) {
                return Err((
                    "invalid_path",
                    format!(
                        "Target directory '{}' cannot overlap hydration cache directory '{}'",
                        target_dir.display(),
                        custom_cache.display()
                    ),
                ));
            }
        }
        if mount_table.is_under_virtual_fuse_mount_lexical(target_dir) {
            return Err((
                "invalid_path",
                format!(
                    "Target directory '{}' is inside an active FUSE virtual mount and cannot be adopted",
                    target_dir.display()
                ),
            ));
        }
        if let Some(mp) = mount_table
            .virtual_fuse_mount_points()
            .into_iter()
            .find(|mp| is_path_inside(mp, target_dir))
        {
            return Err((
                "invalid_path",
                format!(
                    "Target directory '{}' encloses active FUSE virtual mount '{}'; unmount or move it before adopting",
                    target_dir.display(),
                    mp.display()
                ),
            ));
        }

        let existing_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;

        if let Some(existing) = existing_roots
            .iter()
            .find(|r| r.box_folder_id == box_folder_id)
        {
            if existing.sync_mode == SyncMode::OnlineOnly {
                return Err((
                    "already_online_only",
                    format!(
                        "Box folder '{}' ({box_folder_id}) is already registered as an Online-Only mount at '{}'; switch its mode or restore it locally instead of adopting",
                        existing.name,
                        effective_sync_root_path(existing).display()
                    ),
                ));
            }
            if existing.enabled
                && self
                    .store
                    .count_tracked_items_for_root(existing.id)
                    .unwrap_or(0)
                    > 0
            {
                return Err((
                    "already_synced",
                    format!(
                        "Box folder '{}' ({box_folder_id}) is already actively synced at '{}'",
                        existing.name,
                        effective_sync_root_path(existing).display()
                    ),
                ));
            }
        }

        if let Some(other) = existing_roots.iter().find(|other| {
            other.box_folder_id != box_folder_id
                && sync_root_paths_conflict(
                    sync_mode,
                    target_dir,
                    other.sync_mode,
                    effective_sync_root_path(other),
                )
        }) {
            return Err((
                "invalid_path",
                format!(
                    "Target directory '{}' overlaps existing sync root '{}' ({})",
                    target_dir.display(),
                    other.name,
                    effective_sync_root_path(other).display()
                ),
            ));
        }

        let mut exclusions: Vec<ExclusionRule> = Vec::new();
        if let Some(existing) = existing_roots
            .iter()
            .find(|r| r.box_folder_id == box_folder_id)
        {
            if let Ok(rules) = self.store.list_exclusion_rules(existing.id) {
                exclusions.extend(rules);
            }
        }
        if box_folder_id == "0" {
            for other in &existing_roots {
                if other.box_folder_id != "0" {
                    exclusions.push(ExclusionRule {
                        id: 0,
                        sync_root_id: 0,
                        rule_type: ExclusionRuleType::BoxItemId,
                        pattern: other.box_folder_id.clone(),
                        created_at: String::new(),
                    });
                }
            }
        }

        Ok((existing_roots, exclusions))
    }

    pub(super) fn next_adoption_job_id(&self) -> String {
        let seq = self.adoption_job_seq.fetch_add(1, Ordering::Relaxed) + 1;
        format!("adopt-{}-{seq}", std::process::id())
    }

    pub(super) async fn start_adoption_scan(
        self: &Arc<Self>,
        local_dir: &str,
        box_folder_id: &str,
        options: AdoptionScanOptions,
    ) -> Result<AdoptionJobState, (&'static str, String)> {
        let trimmed_dir = local_dir.trim();
        let trimmed_fid = box_folder_id.trim();
        if trimmed_dir.is_empty() || trimmed_fid.is_empty() {
            return Err((
                "invalid_request",
                "Both local_dir and box_folder_id are required".to_string(),
            ));
        }
        let engine = self.current_engine().await.ok_or((
            "auth_missing",
            "Box authentication is required before scanning a folder for adoption".to_string(),
        ))?;
        let mount_table = self.current_mount_table();
        let target_dir = PathBuf::from(trimmed_dir);
        let (_existing_roots, scan_exclusions) = self.validate_adoption_target_and_exclusions(
            &target_dir,
            trimmed_fid,
            SyncMode::ActiveTwoWay,
            &mount_table,
        )?;

        let job_id = self.next_adoption_job_id();
        let cancel = CancelSignal::new();
        let progress = Arc::new(StdMutex::new(AdoptionJobProgress {
            phase: AdoptionJobPhase::ScanningLocal,
            message: "Starting pre-flight adoption scan...".to_string(),
            ..AdoptionJobProgress::default()
        }));

        let initial_state = {
            let mut guard = self.adoption_job.lock().await;
            if let Some(ref existing) = *guard {
                if matches!(existing.outcome, AdoptionJobOutcome::Running) {
                    if existing.kind == AdoptionJobKind::Execute {
                        return Err((
                            "adoption_busy",
                            "An adoption execution is currently in progress; wait for it to finish before scanning again."
                                .to_string(),
                        ));
                    }
                    existing.cancel.cancel();
                }
            }
            let job = ActiveAdoptionJob {
                job_id: job_id.clone(),
                kind: AdoptionJobKind::Scan,
                started_at: Instant::now(),
                cancel: cancel.clone(),
                mutations_started: Arc::new(AtomicBool::new(false)),
                progress: Arc::clone(&progress),
                outcome: AdoptionJobOutcome::Running,
                finished_at: None,
            };
            let state = job.to_state();
            *guard = Some(job);
            state
        };

        tracing::info!(
            job_id = %job_id,
            local_dir = %target_dir.display(),
            box_folder_id = trimmed_fid,
            exclude_absent_top_folders = options.exclude_absent_top_folders,
            "starting background adoption dry-run scan"
        );

        let global_ignore = self.store.load_global_ignore_config().unwrap_or_default();
        let ctrl = Arc::clone(self);
        let job_id_bg = job_id.clone();
        let fid_bg = trimmed_fid.to_string();
        let progress_bg = Arc::clone(&progress);
        let cancel_bg = cancel.clone();
        tokio::spawn(async move {
            let started = Instant::now();
            let progress_cb = Arc::clone(&progress_bg);
            let res = AdoptionScanner::scan_with_progress_and_global(
                &engine.client,
                &target_dir,
                &fid_bg,
                &global_ignore,
                &scan_exclusions,
                &mount_table,
                options,
                Some(cancel_bg.clone()),
                move |prog| {
                    let mut p = progress_cb.lock().unwrap_or_else(|e| e.into_inner());
                    *p = prog;
                },
            )
            .await;

            match res {
                Ok(preview) => {
                    if cancel_bg.is_cancelled() {
                        tracing::info!(
                            job_id = %job_id_bg,
                            elapsed_secs = started.elapsed().as_secs(),
                            "adoption dry-run scan cancelled"
                        );
                        let mut guard = ctrl.adoption_job.lock().await;
                        if let Some(ref mut job) = *guard {
                            if job.job_id == job_id_bg {
                                job.outcome = AdoptionJobOutcome::Cancelled;
                                job.finished_at = Some(Instant::now());
                            }
                        }
                        return;
                    }
                    tracing::info!(
                        job_id = %job_id_bg,
                        elapsed_secs = started.elapsed().as_secs(),
                        exact_matches = preview.summary.exact_matches,
                        case_renames = preview.summary.case_rename_matches,
                        moved = preview.summary.moved_matches,
                        modified = preview.summary.modified_items,
                        local_only = preview.summary.local_only_items,
                        cloud_only = preview.summary.cloud_only_items,
                        files_hashed = preview.summary.local_files_hashed,
                        "adoption dry-run scan completed"
                    );
                    let compacted = compact_preview_within_ipc_limit(&preview);
                    let mut guard = ctrl.adoption_job.lock().await;
                    let is_current = guard.as_ref().is_some_and(|job| {
                        job.job_id == job_id_bg
                            && matches!(job.outcome, AdoptionJobOutcome::Running)
                    });
                    if is_current {
                        {
                            let mut cache = ctrl.last_adoption_preview.lock().await;
                            *cache = Some((Instant::now(), preview));
                        }
                        if let Some(ref mut job) = *guard {
                            job.outcome = AdoptionJobOutcome::ScanCompleted(Box::new(compacted));
                            job.finished_at = Some(Instant::now());
                        }
                    }
                }
                Err(AdoptionError::Cancelled) => {
                    tracing::info!(
                        job_id = %job_id_bg,
                        elapsed_secs = started.elapsed().as_secs(),
                        "adoption dry-run scan cancelled"
                    );
                    let mut guard = ctrl.adoption_job.lock().await;
                    if let Some(ref mut job) = *guard {
                        if job.job_id == job_id_bg {
                            job.outcome = AdoptionJobOutcome::Cancelled;
                            job.finished_at = Some(Instant::now());
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        job_id = %job_id_bg,
                        elapsed_secs = started.elapsed().as_secs(),
                        error = %err,
                        "adoption dry-run scan failed"
                    );
                    let mut guard = ctrl.adoption_job.lock().await;
                    if let Some(ref mut job) = *guard {
                        if job.job_id == job_id_bg
                            && matches!(job.outcome, AdoptionJobOutcome::Running)
                        {
                            job.outcome = AdoptionJobOutcome::Failed {
                                code: "adoption_scan_failed".to_string(),
                                message: err.to_string(),
                            };
                            job.finished_at = Some(Instant::now());
                        }
                    }
                }
            }
        });

        Ok(initial_state)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn start_adoption_execute(
        self: &Arc<Self>,
        local_dir: &str,
        box_folder_id: &str,
        root_name: Option<&str>,
        sync_mode: SyncMode,
        local_override_path: Option<&str>,
        options: AdoptionScanOptions,
        plan: AdoptionPlan,
        reuse_cached_preview: bool,
    ) -> Result<AdoptionJobState, (&'static str, String)> {
        {
            let st = self.state.lock().await;
            if !st.recovery_issues.is_empty() {
                return Err((
                    "recovery_required",
                    "Resolve startup recovery issues before adopting a folder".to_string(),
                ));
            }
            if st.paused {
                return Err((
                    "paused",
                    "Sync is currently paused; resume before adopting a folder".to_string(),
                ));
            }
        }
        if sync_mode == SyncMode::OnlineOnly {
            return Err((
                "unsupported_mode",
                "In-place folder adoption requires ActiveTwoWay or LowFreqClone mode".to_string(),
            ));
        }
        let trimmed_dir = local_dir.trim();
        let trimmed_fid = box_folder_id.trim();
        if trimmed_dir.is_empty() || trimmed_fid.is_empty() {
            return Err((
                "invalid_request",
                "Both local_dir and box_folder_id are required".to_string(),
            ));
        }
        let effective_path = local_override_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(trimmed_dir));

        let _engine = self.current_engine().await.ok_or((
            "auth_missing",
            "Box authentication is required before adopting a folder".to_string(),
        ))?;
        let mount_table = self.current_mount_table();
        let _ = self.validate_adoption_target_and_exclusions(
            &effective_path,
            trimmed_fid,
            sync_mode,
            &mount_table,
        )?;

        let job_id = self.next_adoption_job_id();
        let cancel = CancelSignal::new();
        let mutations_started = Arc::new(AtomicBool::new(false));
        let progress = Arc::new(StdMutex::new(AdoptionJobProgress {
            phase: AdoptionJobPhase::WaitingForSyncLock,
            message: "Preparing folder adoption execution...".to_string(),
            ..AdoptionJobProgress::default()
        }));

        let initial_state = {
            let mut guard = self.adoption_job.lock().await;
            if let Some(ref existing) = *guard {
                if matches!(existing.outcome, AdoptionJobOutcome::Running) {
                    if existing.kind == AdoptionJobKind::Execute {
                        return Err((
                            "adoption_busy",
                            "An adoption execution is already in progress.".to_string(),
                        ));
                    }
                    existing.cancel.cancel();
                }
            }
            let job = ActiveAdoptionJob {
                job_id: job_id.clone(),
                kind: AdoptionJobKind::Execute,
                started_at: Instant::now(),
                cancel: cancel.clone(),
                mutations_started: Arc::clone(&mutations_started),
                progress: Arc::clone(&progress),
                outcome: AdoptionJobOutcome::Running,
                finished_at: None,
            };
            let state = job.to_state();
            *guard = Some(job);
            state
        };

        tracing::info!(
            job_id = %job_id,
            local_dir = %trimmed_dir,
            box_folder_id = trimmed_fid,
            sync_mode = ?sync_mode,
            reuse_cached_preview,
            "starting background folder adoption execution"
        );

        let ctrl = Arc::clone(self);
        let job_id_bg = job_id.clone();
        let local_dir_bg = trimmed_dir.to_string();
        let fid_bg = trimmed_fid.to_string();
        let root_name_bg = root_name.map(str::to_string);
        let override_bg = local_override_path.map(str::to_string);
        let progress_bg = Arc::clone(&progress);
        let cancel_bg = cancel.clone();
        let mutations_bg = Arc::clone(&mutations_started);

        tokio::spawn(async move {
            let started = Instant::now();
            let res = ctrl
                .execute_adoption_inner(
                    &local_dir_bg,
                    &fid_bg,
                    root_name_bg.as_deref(),
                    sync_mode,
                    override_bg.as_deref(),
                    options,
                    plan,
                    reuse_cached_preview,
                    Some(cancel_bg.clone()),
                    Some(Arc::clone(&mutations_bg)),
                    Some(Arc::clone(&progress_bg)),
                )
                .await;

            match res {
                Ok(report) => {
                    tracing::info!(
                        job_id = %job_id_bg,
                        elapsed_secs = started.elapsed().as_secs(),
                        root_id = report.sync_root.id,
                        adopted_matched = report.adopted_matched,
                        uploads = report.uploads,
                        downloads = report.downloads,
                        "folder adoption execution completed"
                    );
                    let status = ctrl.build_status().await;
                    let mut guard = ctrl.adoption_job.lock().await;
                    if let Some(ref mut job) = *guard {
                        if job.job_id == job_id_bg {
                            job.outcome = AdoptionJobOutcome::ExecuteCompleted(
                                Box::new(report),
                                Box::new(status),
                            );
                            job.finished_at = Some(Instant::now());
                        }
                    }
                }
                Err(("cancelled", _)) => {
                    tracing::info!(
                        job_id = %job_id_bg,
                        elapsed_secs = started.elapsed().as_secs(),
                        "folder adoption execution cancelled before mutations"
                    );
                    let mut guard = ctrl.adoption_job.lock().await;
                    if let Some(ref mut job) = *guard {
                        if job.job_id == job_id_bg {
                            job.outcome = AdoptionJobOutcome::Cancelled;
                            job.finished_at = Some(Instant::now());
                        }
                    }
                }
                Err((code, message)) => {
                    tracing::warn!(
                        job_id = %job_id_bg,
                        elapsed_secs = started.elapsed().as_secs(),
                        code,
                        error = %message,
                        "folder adoption execution failed"
                    );
                    let mut guard = ctrl.adoption_job.lock().await;
                    if let Some(ref mut job) = *guard {
                        if job.job_id == job_id_bg {
                            job.outcome = AdoptionJobOutcome::Failed {
                                code: code.to_string(),
                                message,
                            };
                            job.finished_at = Some(Instant::now());
                        }
                    }
                }
            }
        });

        Ok(initial_state)
    }

    pub(super) async fn get_adoption_job(
        &self,
        job_id: Option<&str>,
    ) -> Result<AdoptionJobState, (&'static str, String)> {
        let guard = self.adoption_job.lock().await;
        let Some(ref job) = *guard else {
            return Err((
                "job_not_found",
                "No adoption job is currently tracked by the daemon".to_string(),
            ));
        };
        if let Some(expected) = job_id {
            if job.job_id != expected {
                return Err((
                    "job_not_found",
                    format!("Adoption job `{expected}` is no longer active"),
                ));
            }
        }
        Ok(job.to_state())
    }

    pub(super) async fn cancel_adoption_job(
        &self,
        job_id: &str,
    ) -> Result<AdoptionJobState, (&'static str, String)> {
        let mut guard = self.adoption_job.lock().await;
        let Some(ref mut job) = *guard else {
            return Err((
                "job_not_found",
                format!("Adoption job `{job_id}` was not found"),
            ));
        };
        if job.job_id != job_id {
            return Err((
                "job_not_found",
                format!("Adoption job `{job_id}` is no longer active"),
            ));
        }

        match job.outcome {
            AdoptionJobOutcome::Running => {
                if job.kind == AdoptionJobKind::Execute
                    && job.mutations_started.load(Ordering::SeqCst)
                {
                    return Err((
                        "cannot_cancel",
                        "Adoption is already applying changes to disk and Box; wait for safe completion."
                            .to_string(),
                    ));
                }
                job.cancel.cancel();
                job.outcome = AdoptionJobOutcome::Cancelled;
                job.finished_at = Some(Instant::now());
                Ok(job.to_state())
            }
            AdoptionJobOutcome::ScanCompleted(_) => {
                {
                    let mut cache = self.last_adoption_preview.lock().await;
                    *cache = None;
                }
                job.outcome = AdoptionJobOutcome::Cancelled;
                job.finished_at = Some(Instant::now());
                Ok(job.to_state())
            }
            AdoptionJobOutcome::ExecuteCompleted(_, _)
            | AdoptionJobOutcome::Failed { .. }
            | AdoptionJobOutcome::Cancelled => Ok(job.to_state()),
        }
    }

    pub(super) async fn scan_adoption(
        &self,
        local_dir: &str,
        box_folder_id: &str,
        options: AdoptionScanOptions,
    ) -> Result<AdoptionPreview, (&'static str, String)> {
        let trimmed_dir = local_dir.trim();
        let trimmed_fid = box_folder_id.trim();
        if trimmed_dir.is_empty() || trimmed_fid.is_empty() {
            return Err((
                "invalid_request",
                "Both local_dir and box_folder_id are required".to_string(),
            ));
        }
        let engine = self.current_engine().await.ok_or((
            "auth_missing",
            "Box authentication is required before scanning a folder for adoption".to_string(),
        ))?;
        let mount_table = self.current_mount_table();
        let target_dir = Path::new(trimmed_dir);
        let (_existing_roots, scan_exclusions) = self.validate_adoption_target_and_exclusions(
            target_dir,
            trimmed_fid,
            SyncMode::ActiveTwoWay,
            &mount_table,
        )?;
        let started = Instant::now();
        tracing::info!(
            local_dir = %target_dir.display(),
            box_folder_id = trimmed_fid,
            exclude_absent_top_folders = options.exclude_absent_top_folders,
            "starting adoption dry-run scan"
        );
        let global_ignore = self.store.load_global_ignore_config().unwrap_or_default();
        let preview = AdoptionScanner::scan_with_global(
            &engine.client,
            target_dir,
            trimmed_fid,
            &global_ignore,
            &scan_exclusions,
            &mount_table,
            options,
        )
        .await
        .map_err(|e| ("adoption_scan_failed", e.to_string()))?;

        tracing::info!(
            elapsed_secs = started.elapsed().as_secs(),
            exact_matches = preview.summary.exact_matches,
            modified = preview.summary.modified_items,
            local_only = preview.summary.local_only_items,
            cloud_only = preview.summary.cloud_only_items,
            files_hashed = preview.summary.local_files_hashed,
            "adoption dry-run scan completed"
        );

        let compacted = compact_preview_within_ipc_limit(&preview);
        {
            let mut guard = self.last_adoption_preview.lock().await;
            *guard = Some((Instant::now(), preview));
        }
        Ok(compacted)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn execute_adoption(
        &self,
        local_dir: &str,
        box_folder_id: &str,
        root_name: Option<&str>,
        sync_mode: SyncMode,
        local_override_path: Option<&str>,
        options: AdoptionScanOptions,
        plan: AdoptionPlan,
        reuse_cached_preview: bool,
    ) -> Result<AdoptionReport, (&'static str, String)> {
        self.execute_adoption_inner(
            local_dir,
            box_folder_id,
            root_name,
            sync_mode,
            local_override_path,
            options,
            plan,
            reuse_cached_preview,
            None,
            None,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn execute_adoption_inner(
        &self,
        local_dir: &str,
        box_folder_id: &str,
        root_name: Option<&str>,
        sync_mode: SyncMode,
        local_override_path: Option<&str>,
        options: AdoptionScanOptions,
        plan: AdoptionPlan,
        reuse_cached_preview: bool,
        cancel: Option<CancelSignal>,
        mutations_started: Option<Arc<AtomicBool>>,
        progress_slot: Option<Arc<StdMutex<AdoptionJobProgress>>>,
    ) -> Result<AdoptionReport, (&'static str, String)> {
        let update_prog = |prog: AdoptionJobProgress| {
            if let Some(ref slot) = progress_slot {
                let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
                *guard = prog;
            }
        };

        update_prog(AdoptionJobProgress {
            phase: AdoptionJobPhase::WaitingForSyncLock,
            message: "Waiting for active sync cycle to finish...".to_string(),
            ..AdoptionJobProgress::default()
        });

        self.ops.preempt_if_lower_priority_active(
            OP_PRIORITY_INTERACTIVE,
            PreemptReason::HigherPriority,
        );
        let _sync_guard = if let Some(ref sig) = cancel {
            tokio::select! {
                biased;
                _ = sig.cancelled() => return Err(("cancelled", "Adoption execution cancelled".to_string())),
                guard = self.sync_lock.lock() => guard,
            }
        } else {
            self.sync_lock.lock().await
        };

        if cancel.as_ref().is_some_and(CancelSignal::is_cancelled) {
            return Err(("cancelled", "Adoption execution cancelled".to_string()));
        }

        {
            let st = self.state.lock().await;
            if !st.recovery_issues.is_empty() {
                return Err((
                    "recovery_required",
                    "Resolve startup recovery issues before adopting a folder".to_string(),
                ));
            }
            if st.paused {
                return Err((
                    "paused",
                    "Sync is currently paused; resume before adopting a folder".to_string(),
                ));
            }
        }
        if sync_mode == SyncMode::OnlineOnly {
            return Err((
                "unsupported_mode",
                "In-place folder adoption requires ActiveTwoWay or LowFreqClone mode".to_string(),
            ));
        }
        let trimmed_dir = local_dir.trim();
        let trimmed_fid = box_folder_id.trim();
        if trimmed_dir.is_empty() || trimmed_fid.is_empty() {
            return Err((
                "invalid_request",
                "Both local_dir and box_folder_id are required".to_string(),
            ));
        }
        let effective_path = local_override_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(trimmed_dir));

        let engine = self.current_engine().await.ok_or((
            "auth_missing",
            "Box authentication is required before adopting a folder".to_string(),
        ))?;
        let mount_table = self.current_mount_table();
        let (existing_roots, scan_exclusions) = self.validate_adoption_target_and_exclusions(
            &effective_path,
            trimmed_fid,
            sync_mode,
            &mount_table,
        )?;

        let preview = {
            let cached = if reuse_cached_preview {
                let guard = self.last_adoption_preview.lock().await;
                guard
                    .as_ref()
                    .filter(|(ts, p)| {
                        ts.elapsed() <= ADOPTION_PREVIEW_CACHE_TTL
                            && p.box_folder_id == trimmed_fid
                            && normalize_lexical_path(&p.local_dir)
                                == normalize_lexical_path(&effective_path)
                            && p.options == options
                    })
                    .map(|(_, p)| p.clone())
            } else {
                None
            };
            match cached {
                Some(p) => p,
                None => {
                    let global_ignore = self.store.load_global_ignore_config().unwrap_or_default();
                    let slot_scan = progress_slot.clone();
                    AdoptionScanner::scan_with_progress_and_global(
                        &engine.client,
                        &effective_path,
                        trimmed_fid,
                        &global_ignore,
                        &scan_exclusions,
                        &mount_table,
                        options,
                        cancel.clone(),
                        move |prog| {
                            if let Some(ref slot) = slot_scan {
                                let mut g = slot.lock().unwrap_or_else(|e| e.into_inner());
                                *g = prog;
                            }
                        },
                    )
                    .await
                    .map_err(|e| match e {
                        AdoptionError::Cancelled => {
                            ("cancelled", "Adoption execution cancelled".to_string())
                        }
                        other => ("adoption_scan_failed", other.to_string()),
                    })?
                }
            }
        };

        if cancel.as_ref().is_some_and(CancelSignal::is_cancelled) {
            return Err(("cancelled", "Adoption execution cancelled".to_string()));
        }

        let resolved_name = match root_name.map(str::trim).filter(|s| !s.is_empty()) {
            Some(explicit) => explicit.to_string(),
            None if trimmed_fid == "0" => "Box".to_string(),
            None => match engine.client.get_folder_info(trimmed_fid).await {
                Ok(entry) if !entry.name.trim().is_empty() => entry.name,
                _ => effective_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Box")
                    .to_string(),
            },
        };

        if let Some(ref flag) = mutations_started {
            flag.store(true, Ordering::SeqCst);
        }

        let executor = AdoptionExecutor::new(
            engine.client.clone(),
            Arc::clone(&self.store),
            self.paths.clone(),
            self.executor.clone(),
            TransferConfig::default(),
            self.reconcile_policy.clone(),
            mount_table,
        );
        let exec_req = AdoptionExecuteRequest {
            box_folder_id: trimmed_fid.to_string(),
            root_name: resolved_name,
            sync_mode,
            local_path: PathBuf::from(trimmed_dir),
            local_override_path: local_override_path
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
            plan,
        };

        let slot_exec = progress_slot.clone();
        let report = executor
            .execute_with_progress(&preview, &exec_req, move |prog| {
                if let Some(ref slot) = slot_exec {
                    let mut g = slot.lock().unwrap_or_else(|e| e.into_inner());
                    *g = prog;
                }
            })
            .await
            .map_err(|e| ("adoption_failed", e.to_string()))?;

        {
            let mut guard = self.last_adoption_preview.lock().await;
            *guard = None;
        }

        // Keep multi-root Box subtrees mutually disjoint when adopting alongside Root "0".
        if trimmed_fid == "0" {
            for other in &existing_roots {
                if other.id != report.sync_root.id && other.box_folder_id != "0" {
                    let _ = self.store.add_exclusion_rule(
                        report.sync_root.id,
                        ExclusionRuleType::BoxItemId,
                        &other.box_folder_id,
                    );
                }
            }
        } else {
            let tracked_in_ancestor = self
                .store
                .get_tracked_item_by_box_id(trimmed_fid)
                .ok()
                .flatten();
            for other in &existing_roots {
                if other.id == report.sync_root.id {
                    continue;
                }
                let is_box_root = other.box_folder_id == "0";
                let tracked_rel_in_other = tracked_in_ancestor
                    .as_ref()
                    .filter(|t| t.sync_root_id == other.id)
                    .map(|t| t.rel_path.as_str());
                if is_box_root || tracked_rel_in_other.is_some() {
                    let _ = self.store.add_exclusion_rule(
                        other.id,
                        ExclusionRuleType::BoxItemId,
                        trimmed_fid,
                    );
                    if let Some(rel_pfx) = tracked_rel_in_other {
                        let _ = self.store.add_exclusion_rule(
                            other.id,
                            ExclusionRuleType::RelPath,
                            rel_pfx,
                        );
                        let _ = self.store.deselect_subtree(other.id, rel_pfx);
                    }
                }
            }
        }

        // Auto-complete first-run initialization if authenticated.
        if !self.store.is_initialized().unwrap_or(false) && self.current_auth().await.is_some() {
            if self.store.machine_id().ok().flatten().is_none() {
                let _ = self.store.set_machine_id(&self.env.machine_id);
            }
            if self.store.set_initialized(true).is_ok() {
                let mut st = self.state.lock().await;
                if st.recovery_issues.is_empty() && st.phase == DaemonPhase::NeedsFirstRunSetup {
                    st.phase = compute_active_phase(&st.auth_health, true, st.paused);
                }
            }
        }

        self.sync_watcher_from_store_async().await;
        {
            let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            guard.suppress_root(report.sync_root.id, Duration::from_secs(2));
        }
        let _ = self.sync_online_only_mounts().await;
        self.refresh_tray().await;
        Ok(report)
    }

    pub(super) async fn make_subtree_online_only(
        &self,
        raw_path: &str,
    ) -> Result<SubtreeRootOutcome, (&'static str, String)> {
        if raw_path.trim().is_empty() {
            return Err((
                "invalid_path",
                "Target subfolder path cannot be empty".to_string(),
            ));
        }
        if !probe_fuse_available() {
            return Err((
                "fuse_unavailable",
                openboxsync_core::startup::online_only_unavailable_message().to_string(),
            ));
        }
        let engine = self.ensure_sync_allowed().await?;
        if self.current_hydration().await.is_none() {
            return Err((
                "auth_missing",
                "Hydration cache is not initialized yet".to_string(),
            ));
        }

        let target_path = Path::new(raw_path);
        let all_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;
        let Some((parent_root, rel_raw)) = match_path_to_sync_root(target_path, &all_roots) else {
            return Err((
                "not_in_sync_root",
                format!(
                    "Path '{}' is not inside any configured OpenBoxSync folder",
                    target_path.display()
                ),
            ));
        };

        let rel_path = normalize_rel_path(&rel_raw);
        if parent_root.sync_mode == SyncMode::BackupUploadOnly {
            return Err((
                "unsupported_mode",
                format!(
                    "Cannot carve out Online-Only subfolders inside read-only One-Way Backup folder '{}'",
                    parent_root.name
                ),
            ));
        }
        if parent_root.sync_mode == SyncMode::OnlineOnly {
            if rel_path.is_empty() {
                return Err((
                    "already_online_only",
                    format!(
                        "Folder '{}' is already in Online-Only mode",
                        parent_root.name
                    ),
                ));
            }
            return Err((
                "unsupported_mode",
                format!(
                    "Path '{}' is already inside Online-Only folder '{}'; use `unpin` to free cached bytes",
                    target_path.display(),
                    parent_root.name
                ),
            ));
        }
        if rel_path.is_empty() {
            return Err((
                "invalid_path",
                format!(
                    "Path '{}' is a top-level sync root; specify a subfolder inside it to carve out as Online-Only, or change the root's sync mode",
                    target_path.display()
                ),
            ));
        }

        let target_dir = effective_sync_root_path(&parent_root).join(&rel_path);
        if is_path_inside(&target_dir, self.paths.root()) {
            return Err((
                "invalid_path",
                format!(
                    "Target '{}' cannot be inside OpenBoxSync state directory '{}'",
                    target_dir.display(),
                    self.paths.root().display()
                ),
            ));
        }
        if let Ok(Some(custom_cache)) = self.store.custom_hydration_cache_dir() {
            if openboxsync_core::startup::paths_overlap(&target_dir, &custom_cache) {
                return Err((
                    "invalid_path",
                    format!(
                        "Target '{}' cannot overlap hydration cache directory '{}'",
                        target_dir.display(),
                        custom_cache.display()
                    ),
                ));
            }
        }
        if let Ok(meta) = std::fs::symlink_metadata(&target_dir) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err((
                    "invalid_path",
                    format!(
                        "Target '{}' must be a non-symlink subfolder directory",
                        target_dir.display()
                    ),
                ));
            }
        }

        if let Some(other) = all_roots.iter().find(|other| {
            sync_root_paths_conflict(
                SyncMode::OnlineOnly,
                &target_dir,
                other.sync_mode,
                effective_sync_root_path(other),
            )
        }) {
            return Err((
                "invalid_path",
                format!(
                    "Cannot convert '{}' to Online-Only because it overlaps existing sync root '{}' ({})",
                    target_dir.display(),
                    other.name,
                    effective_sync_root_path(other).display()
                ),
            ));
        }

        // Resolve the subfolder's Box folder ID from SQLite first, falling back to Box API lookup.
        let (box_folder_id, folder_name) = match self
            .store
            .get_tracked_item_by_rel_path(parent_root.id, &rel_path)
            .map_err(|e| ("db_error", e.to_string()))?
        {
            Some(tracked) if tracked.item_type == ItemType::Folder => {
                (tracked.box_id, tracked.name)
            }
            Some(_) => {
                return Err((
                    "invalid_path",
                    format!("'{}' is a file, not a folder", target_dir.display()),
                ));
            }
            None => {
                let (entry, _) = resolve_remote_entry_by_rel_path(
                    &engine.client,
                    &parent_root.box_folder_id,
                    &rel_path,
                )
                .await
                .map_err(|e| {
                    (
                        "not_on_box",
                        format!(
                            "Folder '{}' is not yet synced on Box ({e}); sync it first before converting to Online-Only",
                            rel_path
                        ),
                    )
                })?;
                if entry.item_type != "folder" {
                    return Err((
                        "invalid_path",
                        format!("Box item '{}' is not a folder", rel_path),
                    ));
                }
                (entry.id, entry.name)
            }
        };

        if let Some(dup) = self
            .store
            .get_sync_root_by_box_folder_id(&box_folder_id)
            .map_err(|e| ("db_error", e.to_string()))?
        {
            return Err((
                "already_exists",
                format!(
                    "Box folder '{}' ({box_folder_id}) is already registered as sync root '{}' ({})",
                    folder_name,
                    dup.name,
                    effective_sync_root_path(&dup).display()
                ),
            ));
        }

        // 1. Pre-check zero dirty local edits BEFORE modifying exclusions, watcher, or disk
        //    (offloaded onto `spawn_blocking` so Tokio worker threads stay responsive to IPC polls).
        let engine_for_dirty = Arc::clone(&engine);
        let parent_for_dirty = parent_root.clone();
        let rel_for_dirty = rel_path.clone();
        let dirty_paths = tokio::task::spawn_blocking(move || {
            engine_for_dirty.find_dirty_local_paths_for_subtree(&parent_for_dirty, &rel_for_dirty)
        })
        .await
        .map_err(|e| ("make_online_only_failed", e.to_string()))?
        .map_err(|e| ("make_online_only_failed", e.to_string()))?;
        if !dirty_paths.is_empty() {
            return Ok(SubtreeRootOutcome::DirtyBlocked {
                rel_path_prefix: rel_path,
                dirty_paths,
            });
        }

        // 2. Register parent `ExclusionRule` (`BoxItemId` + `RelPath`) BEFORE touching disk.
        let existing_parent_rules = self
            .store
            .list_exclusion_rules(parent_root.id)
            .map_err(|e| ("db_error", e.to_string()))?;
        let had_box_id_rule = existing_parent_rules
            .iter()
            .any(|r| r.rule_type == ExclusionRuleType::BoxItemId && r.pattern == box_folder_id);
        let had_rel_path_rule = existing_parent_rules.iter().any(|r| {
            r.rule_type == ExclusionRuleType::RelPath && normalize_rel_path(&r.pattern) == rel_path
        });
        if !had_box_id_rule {
            self.store
                .add_exclusion_rule(parent_root.id, ExclusionRuleType::BoxItemId, &box_folder_id)
                .map_err(|e| ("db_error", e.to_string()))?;
        }
        if !had_rel_path_rule {
            if let Err(e) =
                self.store
                    .add_exclusion_rule(parent_root.id, ExclusionRuleType::RelPath, &rel_path)
            {
                if !had_box_id_rule {
                    let _ = self.store.remove_exclusion_rule_by_key(
                        parent_root.id,
                        ExclusionRuleType::BoxItemId,
                        &box_folder_id,
                    );
                }
                return Err(("db_error", e.to_string()));
            }
        }

        // 3. Incrementally detach parent `inotify` watches from the subtree & suppress parent briefly
        //    (O(in-memory watched dirs), zero full-root disk walk).
        self.sync_watcher_root_unwatch_async(parent_root.id).await;
        {
            let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            guard.suppress_root(parent_root.id, Duration::from_secs(2));
        }

        // 4. Unlink clean local copies directly + remove SQLite rows + `PRAGMA incremental_vacuum`
        //    (offloaded onto `spawn_blocking`, reusing Step 1's verified clean scan under `sync_lock`).
        //    Note: if this fails mid-way, keep parent exclusions intact so partial unlinks can never
        //    propagate accidental deletions to Box.
        let engine_for_dehydrate = Arc::clone(&engine);
        let parent_for_dehydrate = parent_root.clone();
        let rel_for_dehydrate = rel_path.clone();
        let dehydrate_report = tokio::task::spawn_blocking(move || {
            engine_for_dehydrate.dehydrate_verified_clean_subtree_for_online_only(
                &parent_for_dehydrate,
                &rel_for_dehydrate,
            )
        })
        .await
        .map_err(|e| ("make_online_only_failed", e.to_string()))?
        .map_err(|e| ("make_online_only_failed", e.to_string()))?;

        // 5. Register carved-out nested `OnlineOnly` `SyncRoot` and mount `fuse.openboxsync`.
        //    Step 4 already removed SQLite tracked rows for the subtree, so rolling back newly added
        //    exclusions on Step 5 failure is safe (parent will simply re-hydrate on next sync).
        let mount_table = self.current_mount_table();
        let child_root = match openboxsync_core::startup::initialize_sync_root(
            &self.store,
            &mount_table,
            &box_folder_id,
            &folder_name,
            SyncMode::OnlineOnly,
            &target_dir,
            None,
        ) {
            Ok(root) => root,
            Err(e) => {
                if !had_rel_path_rule {
                    let _ = self.store.remove_exclusion_rule_by_key(
                        parent_root.id,
                        ExclusionRuleType::RelPath,
                        &rel_path,
                    );
                }
                if !had_box_id_rule {
                    let _ = self.store.remove_exclusion_rule_by_key(
                        parent_root.id,
                        ExclusionRuleType::BoxItemId,
                        &box_folder_id,
                    );
                }
                self.sync_watcher_root_watch_subtree_async(parent_root.id, &rel_path)
                    .await;
                return Err(("root_init_failed", e.to_string()));
            }
        };

        // Record the new carved-out OnlineOnly path in parent's lexical `skip_paths` (zero disk walk).
        self.sync_watcher_root_unwatch_async(parent_root.id).await;
        if let Err(e) = self.sync_online_only_mounts().await {
            let _ = self.mount_manager.unmount_root(child_root.id).await;
            let _ = self.store.deselect_sync_root(child_root.id);
            let _ = std::fs::remove_file(target_dir.join(ROOT_MARKER_FILENAME));
            let _ = std::fs::remove_file(target_dir.join(LEGACY_ROOT_MARKER_FILENAME));
            if !had_rel_path_rule {
                let _ = self.store.remove_exclusion_rule_by_key(
                    parent_root.id,
                    ExclusionRuleType::RelPath,
                    &rel_path,
                );
            }
            if !had_box_id_rule {
                let _ = self.store.remove_exclusion_rule_by_key(
                    parent_root.id,
                    ExclusionRuleType::BoxItemId,
                    &box_folder_id,
                );
            }
            self.sync_watcher_root_watch_subtree_async(parent_root.id, &rel_path)
                .await;
            return Err(("fuse_mount_failed", e.to_string()));
        }

        let _ = self.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Info,
            category: "make_online_only".to_string(),
            sync_root_id: Some(child_root.id),
            box_id: Some(box_folder_id),
            rel_path: Some(rel_path),
            message: format!(
                "Converted '{}' to Online-Only (0 B) ({} tracked item(s) cleared, {} DB page(s) reclaimed)",
                target_dir.display(),
                dehydrate_report.deleted_items,
                dehydrate_report.reclaimed_pages
            ),
            details_json: None,
        });

        self.notify_badge_epoch_for_paths(&[
            target_dir.clone(),
            effective_sync_root_path(&parent_root).to_path_buf(),
        ]);
        self.refresh_tray().await;
        let watched_ids = self.watched_root_ids();
        Ok(SubtreeRootOutcome::Updated(
            self.root_summary_for(&child_root, &watched_ids),
        ))
    }

    pub(super) async fn restore_subtree_local(
        &self,
        raw_path: &str,
    ) -> Result<SubtreeRootOutcome, (&'static str, String)> {
        if raw_path.trim().is_empty() {
            return Err((
                "invalid_path",
                "Target subfolder path cannot be empty".to_string(),
            ));
        }
        let engine = self.ensure_sync_allowed().await?;

        let target_path = Path::new(raw_path);
        let all_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;
        let Some((child_root, rel_in_child)) = match_path_to_sync_root(target_path, &all_roots)
        else {
            return Err((
                "not_in_sync_root",
                format!(
                    "Path '{}' is not an Online-Only subfolder inside a configured OpenBoxSync root",
                    target_path.display()
                ),
            ));
        };

        if child_root.sync_mode != SyncMode::OnlineOnly {
            return Err((
                "unsupported_mode",
                format!(
                    "Folder '{}' is already synced locally ({:?})",
                    child_root.name, child_root.sync_mode
                ),
            ));
        }
        if !rel_in_child.is_empty() {
            return Err((
                "not_carve_out_root",
                format!(
                    "Path '{}' is inside Online-Only folder '{}'; target '{}' to restore the entire folder locally or use `pin` for individual files",
                    target_path.display(),
                    child_root.name,
                    effective_sync_root_path(&child_root).display()
                ),
            ));
        }

        let child_eff = effective_sync_root_path(&child_root).to_path_buf();
        let Some(parent_root) = find_enclosing_disk_root(&all_roots, &child_eff) else {
            return Err((
                "no_enclosing_parent_root",
                format!(
                    "Online-Only folder '{}' is a standalone sync root (not carved out inside a local sync root). Switch its sync mode to ActiveTwoWay or LowFreqClone instead.",
                    child_root.name
                ),
            ));
        };
        let parent_eff = effective_sync_root_path(&parent_root).to_path_buf();
        let rel_in_parent = relative_subpath_str(&parent_eff, &child_eff).ok_or((
            "invalid_path",
            format!(
                "Cannot compute relative path of '{}' inside '{}'",
                child_eff.display(),
                parent_eff.display()
            ),
        ))?;

        // 1. Dirty staging & open-writer pre-check BEFORE unmounting or modifying SQLite.
        if let Some(hyd) = self.current_hydration().await {
            if hyd.has_open_writers_for_root(child_root.id) {
                return Err((
                    "dirty_local_edits",
                    format!(
                        "Cannot restore '{}' to local sync while files are open for writing",
                        child_root.name
                    ),
                ));
            }
        }
        let dirty_rows = self
            .store
            .list_dirty_staging_for_root(child_root.id)
            .map_err(|e| ("db_error", e.to_string()))?;
        if !dirty_rows.is_empty() {
            let dirty_paths = dirty_rows.into_iter().map(|r| r.rel_path).collect();
            return Ok(SubtreeRootOutcome::DirtyBlocked {
                rel_path_prefix: rel_in_parent,
                dirty_paths,
            });
        }

        // 2. Suppress parent watcher briefly & verify FUSE unmount succeeded before touching markers/DB.
        {
            let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            guard.suppress_root(parent_root.id, Duration::from_secs(3));
        }
        self.ensure_unmounted_root(child_root.id, &child_eff)
            .await?;

        // 3. Clean up child's pinned disk copies and remove child's `.openboxsync-root` marker.
        self.cleanup_pinned_disk_files_for_root(child_root.id, None)
            .await;
        self.cleanup_staging_disk_files_for_root(child_root.id, None)
            .await;
        let child_eff_rm = child_eff.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let _ = std::fs::remove_file(child_eff_rm.join(ROOT_MARKER_FILENAME));
            let _ = std::fs::remove_file(child_eff_rm.join(LEGACY_ROOT_MARKER_FILENAME));
        })
        .await;

        // 4. Remove carved-out child `SyncRoot` row + remove parent `ExclusionRule`s.
        self.store
            .deselect_sync_root(child_root.id)
            .map_err(|e| ("db_error", e.to_string()))?;

        let parent_exclusions = self
            .store
            .list_exclusion_rules(parent_root.id)
            .map_err(|e| ("db_error", e.to_string()))?;
        for ex in parent_exclusions {
            let matches_id = ex.rule_type == ExclusionRuleType::BoxItemId
                && ex.pattern == child_root.box_folder_id;
            let matches_rel = ex.rule_type == ExclusionRuleType::RelPath
                && normalize_rel_path(&ex.pattern) == rel_in_parent;
            if matches_id || matches_rel {
                let _ = self.store.remove_exclusion_rule(ex.id);
            }
        }

        // Sync watcher incrementally so even if hydration below fails transiently, the parent watch
        // state already reflects the removed child root and exclusions (zero sibling disk walk).
        self.sync_watcher_root_watch_subtree_async(parent_root.id, &rel_in_parent)
            .await;

        // 5. Hydrate ONLY the restored subfolder back into the enclosing parent root (never
        //    crawling untouched sibling folders across the parent root).
        {
            let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            guard.suppress_root(parent_root.id, Duration::from_secs(3));
        }
        let scan_local = parent_root.sync_mode.uses_inotify();
        let rep = engine
            .reconcile_subtree_from_box(&parent_root, &rel_in_parent, scan_local)
            .await
            .map_err(|e| ("hydrate_failed", e.to_string()))?;
        self.process_sync_report(parent_root.id, rep).await;

        // 6. Incrementally attach `inotify` watches to the restored folder & its newly hydrated subdirectories.
        self.sync_watcher_root_watch_subtree_async(parent_root.id, &rel_in_parent)
            .await;
        let _ = self.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Info,
            category: "restore_local".to_string(),
            sync_root_id: Some(parent_root.id),
            box_id: Some(child_root.box_folder_id),
            rel_path: Some(rel_in_parent),
            message: format!(
                "Restored '{}' to local sync inside '{}'",
                child_eff.display(),
                parent_root.name
            ),
            details_json: None,
        });
        self.notify_badge_epoch_for_paths(&[child_eff.clone(), parent_eff.clone()]);
        self.refresh_tray().await;

        let current_parent = self
            .store
            .get_sync_root(parent_root.id)
            .ok()
            .flatten()
            .unwrap_or(parent_root);
        let watched_ids = self.watched_root_ids();
        Ok(SubtreeRootOutcome::Updated(
            self.root_summary_for(&current_parent, &watched_ids),
        ))
    }

    pub(super) async fn rename_online_only_root(
        &self,
        root_or_path: &str,
        new_name: &str,
        new_parent_path: Option<&str>,
    ) -> Result<RootStatusSummary, (&'static str, String)> {
        let clean_name = validate_folder_basename(new_name)?;
        let engine = self.ensure_sync_allowed().await?;

        let all_roots = self
            .store
            .list_sync_roots()
            .map_err(|e| ("db_error", e.to_string()))?;
        let root = resolve_sync_root_by_id_or_path(&all_roots, root_or_path)?;

        if root.sync_mode != SyncMode::OnlineOnly {
            return Err((
                "unsupported_mode",
                format!(
                    "Root '{}' uses {:?} mode; rename-root is for Online-Only FUSE mounts (regular local folders can be renamed directly on disk)",
                    root.name, root.sync_mode
                ),
            ));
        }
        if root.box_folder_id == "0" {
            return Err((
                "invalid_target",
                "Cannot rename Box top-level root folder (id 0)".to_string(),
            ));
        }

        let old_dir = effective_sync_root_path(&root).to_path_buf();
        let old_parent_root = find_enclosing_disk_root(&all_roots, &old_dir);

        let (new_dir, new_parent_root, new_parent_box_id) = match new_parent_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            None => {
                let parent_dir = old_dir.parent().ok_or((
                    "invalid_path",
                    format!(
                        "Cannot determine parent directory of '{}'",
                        old_dir.display()
                    ),
                ))?;
                (parent_dir.join(&clean_name), old_parent_root.clone(), None)
            }
            Some(parent_str) => {
                let target_parent_dir = PathBuf::from(parent_str);
                let target_dir = target_parent_dir.join(&clean_name);
                let target_enclosing = find_enclosing_disk_root(&all_roots, &target_dir);
                let same_parent_dir = old_dir
                    .parent()
                    .is_some_and(|op| paths_equal_canon_or_lex(op, &target_parent_dir));
                let remote_parent_id = if same_parent_dir {
                    None
                } else if let Some(ref enc) = target_enclosing {
                    let enc_eff = effective_sync_root_path(enc);
                    if paths_equal_canon_or_lex(&target_parent_dir, enc_eff) {
                        Some(enc.box_folder_id.clone())
                    } else if let Some(rel_parent) =
                        relative_subpath_str(enc_eff, &target_parent_dir)
                    {
                        if let Some(tracked) = self
                            .store
                            .get_tracked_item_by_rel_path(enc.id, &rel_parent)
                            .map_err(|e| ("db_error", e.to_string()))?
                        {
                            if tracked.item_type != ItemType::Folder {
                                return Err((
                                    "invalid_path",
                                    format!("Destination parent '{}' is not a folder", parent_str),
                                ));
                            }
                            Some(tracked.box_id)
                        } else {
                            let (entry, _) = resolve_remote_entry_by_rel_path(
                                &engine.client,
                                &enc.box_folder_id,
                                &rel_parent,
                            )
                            .await
                            .map_err(|e| ("not_on_box", e))?;
                            if entry.item_type != "folder" {
                                return Err((
                                    "invalid_path",
                                    format!("Destination parent '{}' is not a folder", parent_str),
                                ));
                            }
                            Some(entry.id)
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                (target_dir, target_enclosing, remote_parent_id)
            }
        };

        if normalize_lexical_path(&old_dir) == normalize_lexical_path(&new_dir)
            && root.name == clean_name
        {
            let watched_ids = self.watched_root_ids();
            return Ok(self.root_summary_for(&root, &watched_ids));
        }

        self.validate_online_only_rename_destination(&all_roots, &root, &old_dir, &new_dir)?;

        if let Some(hyd) = self.current_hydration().await {
            if hyd.has_open_writers_for_root(root.id) {
                return Err((
                    "busy",
                    format!(
                        "Cannot rename Online-Only folder '{}' while files are open for writing",
                        root.name
                    ),
                ));
            }
        }

        // 1. Suppress enclosing parent watcher(s) & verify FUSE unmount cleanly.
        for p in old_parent_root.iter().chain(new_parent_root.iter()) {
            let guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
            guard.suppress_root(p.id, Duration::from_secs(3));
        }
        self.ensure_unmounted_root(root.id, &old_dir).await?;

        // 2. Rename/move remotely on Box FIRST; rollback by remounting at old_dir on API error.
        if let Err(err) = engine
            .client
            .move_or_rename_folder(
                &root.box_folder_id,
                new_parent_box_id.as_deref(),
                Some(&clean_name),
                None,
            )
            .await
        {
            let _ = self.sync_online_only_mounts().await;
            return Err(("box_api_error", err.to_string()));
        }

        // Only remove `BoxItemId` exclusion from `old_parent_root` when the folder actually moved
        // to a different Box parent subtree AND `old_parent_root` is NOT Box Root `"0"`.
        let moved_out_of_old_box_subtree = new_parent_box_id.is_some()
            && old_parent_root.as_ref().is_some_and(|op| {
                op.box_folder_id != "0" && new_parent_root.as_ref().is_none_or(|np| np.id != op.id)
            });

        // 3. Rename local mountpoint, update parent `ExclusionRule` + SQLite, and remount.
        let updated = match self
            .relocate_unmounted_online_only_root(
                &root,
                &clean_name,
                &new_dir,
                old_parent_root.as_ref(),
                new_parent_root.as_ref(),
                moved_out_of_old_box_subtree,
            )
            .await
        {
            Ok(u) => u,
            Err(err) => {
                let _ = self.sync_online_only_mounts().await;
                return Err(err);
            }
        };

        let _ = self.store.log_activity(&NewActivityEntry {
            level: ActivityLevel::Info,
            category: "rename_online_only_root".to_string(),
            sync_root_id: Some(updated.id),
            box_id: Some(updated.box_folder_id.clone()),
            rel_path: None,
            message: format!(
                "Renamed Online-Only root '{}' -> '{}' ({})",
                root.name,
                clean_name,
                new_dir.display()
            ),
            details_json: None,
        });
        self.refresh_tray().await;
        let watched_ids = self.watched_root_ids();
        Ok(self.root_summary_for(&updated, &watched_ids))
    }

    pub(super) fn validate_online_only_rename_destination(
        &self,
        all_roots: &[SyncRoot],
        root: &SyncRoot,
        old_dir: &Path,
        new_dir: &Path,
    ) -> Result<(), (&'static str, String)> {
        if is_path_inside(new_dir, self.paths.root()) {
            return Err((
                "invalid_path",
                format!(
                    "Destination '{}' cannot be inside state directory '{}'",
                    new_dir.display(),
                    self.paths.root().display()
                ),
            ));
        }
        if let Ok(Some(custom_cache)) = self.store.custom_hydration_cache_dir() {
            if openboxsync_core::startup::paths_overlap(new_dir, &custom_cache) {
                return Err((
                    "invalid_path",
                    format!(
                        "Destination '{}' cannot overlap hydration cache directory '{}'",
                        new_dir.display(),
                        custom_cache.display()
                    ),
                ));
            }
        }
        if let Some(other) = all_roots.iter().find(|other| {
            other.id != root.id
                && sync_root_paths_conflict(
                    SyncMode::OnlineOnly,
                    new_dir,
                    other.sync_mode,
                    effective_sync_root_path(other),
                )
        }) {
            return Err((
                "invalid_path",
                format!(
                    "Destination '{}' overlaps existing sync root '{}' ({})",
                    new_dir.display(),
                    other.name,
                    effective_sync_root_path(other).display()
                ),
            ));
        }

        let is_case_only_same_parent = old_dir.parent() == new_dir.parent()
            && old_dir
                .file_name()
                .and_then(|n| n.to_str())
                .zip(new_dir.file_name().and_then(|n| n.to_str()))
                .is_some_and(|(a, b)| a != b && a.to_lowercase() == b.to_lowercase());
        if !is_case_only_same_parent
            && normalize_lexical_path(old_dir) != normalize_lexical_path(new_dir)
            && new_dir.exists()
        {
            return Err((
                "already_exists",
                format!("Destination path '{}' already exists", new_dir.display()),
            ));
        }
        Ok(())
    }

    pub(super) fn load_root_ignore_filter(&self, root: &SyncRoot) -> IgnoreFilter {
        if root.sync_mode == SyncMode::OnlineOnly {
            self.store
                .load_online_root_ignore_filter(root.id, None)
                .unwrap_or_default()
        } else {
            let root_dir = effective_sync_root_path(root);
            self.store
                .load_root_ignore_filter(root.id, root_dir)
                .unwrap_or_default()
        }
    }

    pub(super) async fn get_ignore_rules(
        &self,
    ) -> Result<IgnoreRulesSnapshotDto, (&'static str, String)> {
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || build_ignore_rules_snapshot(&store))
            .await
            .map_err(|e| ("internal_error", e.to_string()))?
            .map_err(|e| ("db_error", e.to_string()))
    }

    pub(super) async fn test_ignore_path(
        &self,
        root_id: Option<i64>,
        sample_path: &str,
        is_dir: bool,
        draft_pattern: Option<&str>,
        draft_root_id: Option<i64>,
    ) -> Result<IgnorePathTestResultDto, (&'static str, String)> {
        let store = Arc::clone(&self.store);
        let sample = sample_path.to_string();
        let draft = draft_pattern.map(str::to_string);
        tokio::task::spawn_blocking(move || {
            evaluate_ignore_path_test(
                &store,
                root_id,
                &sample,
                is_dir,
                draft.as_deref(),
                draft_root_id,
            )
        })
        .await
        .map_err(|e| ("internal_error", e.to_string()))?
        .map_err(|msg| ("invalid_pattern", msg))
    }

    pub(super) async fn analyze_noisy_folders(
        &self,
        root_id: Option<i64>,
        limit: usize,
    ) -> Result<NoisyFolderAdvisorDto, (&'static str, String)> {
        let store = Arc::clone(&self.store);
        let capped = limit.clamp(1, 100);
        let candidates =
            tokio::task::spawn_blocking(move || store.analyze_noisy_folders(root_id, capped))
                .await
                .map_err(|e| ("internal_error", e.to_string()))?
                .map_err(|e| ("db_error", e.to_string()))?;
        Ok(NoisyFolderAdvisorDto {
            target_root_id: root_id,
            candidates,
        })
    }

    pub(super) async fn update_ignore_rules(
        &self,
        mutation: IgnoreRuleMutation,
    ) -> Result<IgnoreRulesUpdateResultDto, (&'static str, String)> {
        /// Above this affected tracked-item threshold, untrack & relaxation crawls are scheduled
        /// asynchronously via `DurableOpPayload::ApplyIgnoreRuleEffects` so UI ignore edits
        /// always return immediately even on 200K+ item roots.
        const INLINE_IGNORE_UNTRACK_ITEM_LIMIT: usize = 50_000;

        let _ignore_guard = self.ignore_mutation_lock.lock().await;

        struct IgnoreMutationWork {
            snapshot: IgnoreRulesSnapshotDto,
            target_root_id: Option<i64>,
            untracked_files: usize,
            untracked_folders: usize,
            untracked_bytes: u64,
            unwatched_dirs: usize,
            rescans_to_enqueue: Vec<(i64, String, Vec<String>, bool)>,
            cloud_syncs_to_enqueue: Vec<(i64, String)>,
            boxignore_upload_root: Option<(i64, String)>,
            deferred_effects: Option<(Option<i64>, bool, Option<String>)>,
            action_summary: String,
        }

        let store = Arc::clone(&self.store);
        let watcher = Arc::clone(&self.watcher);

        let IgnoreMutationWork {
            snapshot,
            target_root_id,
            untracked_files,
            untracked_folders,
            untracked_bytes,
            unwatched_dirs,
            rescans_to_enqueue,
            cloud_syncs_to_enqueue,
            boxignore_upload_root,
            deferred_effects,
            action_summary,
        } = tokio::task::spawn_blocking(
            move || -> Result<IgnoreMutationWork, (&'static str, String)> {
                let all_roots = store
                    .list_sync_roots()
                    .map_err(|e| ("db_error", e.to_string()))?;

                let target_root_id: Option<i64> = match &mutation {
                    IgnoreRuleMutation::AddRootRule { root_id, .. }
                    | IgnoreRuleMutation::RemoveRootRule { root_id, .. }
                    | IgnoreRuleMutation::SaveRootBoxignore { root_id, .. } => Some(*root_id),
                    _ => None,
                };
                if let Some(rid) = target_root_id {
                    if !all_roots.iter().any(|r| r.id == rid) {
                        return Err(("not_found", format!("Sync root #{rid} not found")));
                    }
                }

                let total_affected_tracked: usize = all_roots
                    .iter()
                    .filter(|r| {
                        r.sync_mode != SyncMode::OnlineOnly
                            && target_root_id.is_none_or(|tid| tid == r.id)
                    })
                    .map(|r| {
                        store
                            .count_tracked_items_for_root(r.id)
                            .unwrap_or(0)
                            .max(0) as usize
                    })
                    .sum();
                let defer_heavy_untrack = total_affected_tracked > INLINE_IGNORE_UNTRACK_ITEM_LIMIT;

                // Snapshot pre-mutation filters for affected mounted disk roots so relaxing rules can
                // pinpoint newly un-ignored local paths without crawling unrelated subtrees.
                let mut old_filters: HashMap<i64, IgnoreFilter> = HashMap::new();
                if !defer_heavy_untrack {
                    for r in &all_roots {
                        if r.enabled
                            && r.sync_mode != SyncMode::OnlineOnly
                            && target_root_id.is_none_or(|tid| tid == r.id)
                        {
                            let r_dir = effective_sync_root_path(r);
                            if read_root_marker_for_root(
                                r,
                                r_dir,
                                store.state_root_dir().as_deref(),
                            )
                            .is_ok_and(|m| m.uuid == r.root_marker_uuid)
                            {
                                if let Ok(f) = store.load_root_ignore_filter(r.id, r_dir) {
                                    old_filters.insert(r.id, f);
                                }
                            }
                        }
                    }
                }

                let mut is_relaxing = false;
                let mut added_negation_pattern: Option<String> = None;
                let mut concrete_prefix: Option<String> = None;
                let mut boxignore_upload_root: Option<(i64, String)> = None;
                let mut old_boxignore_by_root: HashMap<i64, HashMap<String, Option<String>>> =
                    HashMap::new();

                let action_summary = match mutation {
                    IgnoreRuleMutation::SetPreset { preset, enabled } => {
                        store
                            .set_ignore_preset_enabled(preset, enabled)
                            .map_err(|e| ("db_error", e.to_string()))?;
                        is_relaxing = !enabled;
                        format!(
                            "{} ignore preset '{}'",
                            if enabled { "Enabled" } else { "Disabled" },
                            preset.label()
                        )
                    }
                    IgnoreRuleMutation::ApplyProfileBundle { bundle } => {
                        for &preset in bundle.presets() {
                            store
                                .set_ignore_preset_enabled(preset, true)
                                .map_err(|e| ("db_error", e.to_string()))?;
                        }
                        format!(
                            "Applied ignore profile bundle '{}' ({} presets)",
                            bundle.label(),
                            bundle.presets().len()
                        )
                    }
                    IgnoreRuleMutation::AddGlobalRule { pattern } => {
                        let clean = validate_user_ignore_pattern(&pattern)
                            .map_err(|e| ("invalid_pattern", e.to_string()))?;
                        store
                            .add_global_ignore_rule(&clean)
                            .map_err(|e| ("db_error", e.to_string()))?;
                        if clean.starts_with('!') {
                            is_relaxing = true;
                            added_negation_pattern = Some(clean.clone());
                            concrete_prefix = extract_concrete_pattern_prefix(&clean);
                        }
                        format!("Added global ignore rule '{clean}'")
                    }
                    IgnoreRuleMutation::RemoveGlobalRule { id_or_pattern } => {
                        let existing = store
                            .list_global_ignore_rules()
                            .map_err(|e| ("db_error", e.to_string()))?;
                        let trimmed = id_or_pattern.trim();
                        let matched = existing
                            .iter()
                            .find(|r| {
                                trimmed.parse::<i64>().ok() == Some(r.id) || r.pattern == trimmed
                            })
                            .cloned()
                            .ok_or_else(|| {
                                (
                                    "not_found",
                                    format!("Global ignore rule '{trimmed}' not found"),
                                )
                            })?;
                        store
                            .remove_global_ignore_rule(matched.id)
                            .map_err(|e| ("db_error", e.to_string()))?;
                        if !matched.pattern.starts_with('!') {
                            is_relaxing = true;
                            concrete_prefix = extract_concrete_pattern_prefix(&matched.pattern);
                        }
                        format!("Removed global ignore rule '{}'", matched.pattern)
                    }
                    IgnoreRuleMutation::ReplaceGlobalRules { patterns } => {
                        let mut cleaned = Vec::with_capacity(patterns.len());
                        for pat in &patterns {
                            let trimmed = pat.trim();
                            if trimmed.is_empty() || trimmed.starts_with('#') {
                                continue;
                            }
                            let v = validate_user_ignore_pattern(trimmed)
                                .map_err(|e| ("invalid_pattern", e.to_string()))?;
                            cleaned.push(v);
                        }
                        store
                            .replace_global_ignore_rules(&cleaned)
                            .map_err(|e| ("db_error", e.to_string()))?;
                        is_relaxing = true;
                        format!("Updated {} global ignore rule(s)", cleaned.len())
                    }
                    IgnoreRuleMutation::AddRootRule { root_id, pattern } => {
                        let clean = validate_user_ignore_pattern(&pattern)
                            .map_err(|e| ("invalid_pattern", e.to_string()))?;
                        store
                            .add_exclusion_rule(root_id, ExclusionRuleType::Glob, &clean)
                            .map_err(|e| ("db_error", e.to_string()))?;
                        if clean.starts_with('!') {
                            is_relaxing = true;
                            added_negation_pattern = Some(clean.clone());
                            concrete_prefix = extract_concrete_pattern_prefix(&clean);
                        }
                        let r_name = all_roots
                            .iter()
                            .find(|r| r.id == root_id)
                            .map(|r| r.name.as_str())
                            .unwrap_or("folder");
                        format!("Added ignore rule '{clean}' to '{r_name}'")
                    }
                    IgnoreRuleMutation::RemoveRootRule {
                        root_id,
                        id_or_pattern,
                    } => {
                        let existing = store
                            .list_exclusion_rules(root_id)
                            .map_err(|e| ("db_error", e.to_string()))?;
                        let trimmed = id_or_pattern.trim();
                        let matched = existing
                            .into_iter()
                            .filter(|r| r.rule_type == ExclusionRuleType::Glob)
                            .find(|r| {
                                trimmed.parse::<i64>().ok() == Some(r.id) || r.pattern == trimmed
                            })
                            .ok_or_else(|| {
                                (
                                    "not_found",
                                    format!(
                                        "Folder ignore rule '{trimmed}' not found on root #{root_id}"
                                    ),
                                )
                            })?;
                        store
                            .remove_exclusion_rule(matched.id)
                            .map_err(|e| ("db_error", e.to_string()))?;
                        if !matched.pattern.starts_with('!') {
                            is_relaxing = true;
                            concrete_prefix = extract_concrete_pattern_prefix(&matched.pattern);
                        }
                        let r_name = all_roots
                            .iter()
                            .find(|r| r.id == root_id)
                            .map(|r| r.name.as_str())
                            .unwrap_or("folder");
                        format!("Removed ignore rule '{}' from '{r_name}'", matched.pattern)
                    }
                    IgnoreRuleMutation::SaveRootBoxignore { root_id, content } => {
                        let root = all_roots
                            .iter()
                            .find(|r| r.id == root_id)
                            .ok_or(("not_found", format!("Sync root #{root_id} not found")))?;
                        if matches!(
                            root.sync_mode,
                            SyncMode::OnlineOnly | SyncMode::BackupUploadOnly
                        ) {
                            return Err((
                                "unsupported_mode",
                                "Online-Only and One-Way Backup folders use global or per-folder ignore rules instead of writing a local .boxignore file".to_string(),
                            ));
                        }
                        for raw_line in content.lines() {
                            let trimmed = raw_line.trim();
                            if trimmed.is_empty() || trimmed.starts_with('#') {
                                continue;
                            }
                            validate_user_ignore_pattern(trimmed)
                                .map_err(|e| ("invalid_pattern", e.to_string()))?;
                        }
                        let root_dir = effective_sync_root_path(root);
                        let bi_path = root_dir.join(BOXIGNORE_FILENAME);
                        let old_txt = std::fs::read_to_string(&bi_path).ok();
                        let diff =
                            classify_boxignore_diff("", old_txt.as_deref(), Some(content.as_str()));
                        is_relaxing = matches!(diff, BoxignoreDiffKind::RelaxedOrReordered);
                        let mut ov = HashMap::new();
                        ov.insert(String::new(), old_txt);
                        old_boxignore_by_root.insert(root.id, ov);

                        {
                            let guard = watcher.lock().unwrap_or_else(|e| e.into_inner());
                            guard.suppress_root(root_id, Duration::from_millis(800));
                        }
                        write_file_atomic_preserve_dir(&bi_path, content.as_bytes(), 0o644)
                            .map_err(|e| ("io_error", e.to_string()))?;
                        boxignore_upload_root = Some((root.id, root.name.clone()));
                        format!("Saved .boxignore in '{}'", root.name)
                    }
                };

                let new_global = store
                    .load_global_ignore_config()
                    .map_err(|e| ("db_error", e.to_string()))?;
                let mut total_untracked_files = 0usize;
                let mut total_untracked_folders = 0usize;
                let mut total_untracked_bytes = 0u64;
                let mut total_unwatched_dirs = 0usize;
                let mut rescans: Vec<(i64, String, Vec<String>, bool)> = Vec::new();
                let mut cloud_syncs: Vec<(i64, String)> = Vec::new();

                for r in &all_roots {
                    if r.sync_mode == SyncMode::OnlineOnly
                        || target_root_id.is_some_and(|tid| tid != r.id)
                    {
                        continue;
                    }
                    let root_dir = effective_sync_root_path(r);
                    let marker_ok = read_root_marker_for_root(
                        r,
                        root_dir,
                        store.state_root_dir().as_deref(),
                    )
                    .is_ok_and(|m| m.uuid == r.root_marker_uuid);
                    if !marker_ok {
                        // Skip unmounted external drives so `sub/.boxignore` `!negation` overrides
                        // on the unmounted filesystem are never mis-evaluated.
                        continue;
                    }
                    if !defer_heavy_untrack {
                        let rep = store
                            .untrack_ignored_items_for_root(r.id, root_dir, &[])
                            .map_err(|e| ("db_error", e.to_string()))?;
                        total_untracked_files += rep.untracked_files;
                        total_untracked_folders += rep.untracked_folders;
                        total_untracked_bytes =
                            total_untracked_bytes.saturating_add(rep.untracked_bytes);
                    }

                    if !r.enabled {
                        continue;
                    }

                    let exclusions = store
                        .list_exclusion_rules(r.id)
                        .map_err(|e| ("db_error", e.to_string()))?;

                    if r.sync_mode.uses_inotify() {
                        let mut guard = watcher.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some((bi_rid, _)) = &boxignore_upload_root {
                            if *bi_rid == r.id {
                                let bi_out = guard.apply_boxignore_changes(
                                    r.id,
                                    &all_roots,
                                    &new_global,
                                    &exclusions,
                                    &[String::new()],
                                );
                                guard.commit_boxignore_cache_updates(
                                    r.id,
                                    &bi_out.pending_cache_updates,
                                );
                                total_unwatched_dirs += bi_out.unwatched_dirs;
                            } else {
                                total_unwatched_dirs += guard
                                    .update_root_exclusions_and_unwatch_with_global(
                                        r.id,
                                        &all_roots,
                                        &new_global,
                                        &exclusions,
                                    );
                            }
                        } else {
                            total_unwatched_dirs += guard
                                .update_root_exclusions_and_unwatch_with_global(
                                    r.id,
                                    &all_roots,
                                    &new_global,
                                    &exclusions,
                                );
                        }
                    }

                    if is_relaxing && !defer_heavy_untrack {
                        let new_filter = IgnoreFilter::load_from_root_with_global(
                            root_dir,
                            &new_global,
                            &exclusions,
                        );
                        let mut affected_prefixes: Vec<String> = Vec::new();
                        let mut shallow_root = false;
                        if let Some(ref cpfx) = concrete_prefix {
                            affected_prefixes.push(cpfx.clone());
                        }
                        if let Some(old_filter) = old_filters.get(&r.id) {
                            let nested_online: Vec<String> =
                                nested_online_only_children(&all_roots, r)
                                    .into_iter()
                                    .filter_map(|c| {
                                        relative_subpath_str(
                                            root_dir,
                                            effective_sync_root_path(&c),
                                        )
                                    })
                                    .collect();
                            let empty_ov = HashMap::new();
                            let bi_ov = old_boxignore_by_root.get(&r.id).unwrap_or(&empty_ov);
                            if let Ok((pfxs, sr)) =
                                find_newly_unignored_local_prefixes_with_old_boxignores(
                                    root_dir,
                                    "",
                                    old_filter,
                                    &new_filter,
                                    bi_ov,
                                    &nested_online,
                                )
                            {
                                affected_prefixes.extend(pfxs);
                                shallow_root |= sr;
                            }
                        }
                        affected_prefixes.sort();
                        affected_prefixes.dedup();

                        if r.sync_mode == SyncMode::BackupUploadOnly {
                            if shallow_root {
                                clear_backup_scan_checkpoint(&store, r.id);
                            } else {
                                invalidate_backup_checkpoint_for_prefixes(
                                    &store,
                                    r.id,
                                    &affected_prefixes,
                                );
                            }
                        }

                        if r.sync_mode.uses_inotify() {
                            let mut guard = watcher.lock().unwrap_or_else(|e| e.into_inner());
                            if affected_prefixes.is_empty() {
                                let _ = guard.update_root_exclusions_and_watch_subtree_with_global(
                                    r.id,
                                    &all_roots,
                                    &new_global,
                                    &exclusions,
                                    "",
                                );
                            } else {
                                for pfx in &affected_prefixes {
                                    let _ = guard
                                        .update_root_exclusions_and_watch_subtree_with_global(
                                            r.id,
                                            &all_roots,
                                            &new_global,
                                            &exclusions,
                                            pfx,
                                        );
                                }
                            }
                        }

                        if !affected_prefixes.is_empty() || shallow_root {
                            rescans.push((r.id, r.name.clone(), affected_prefixes, shallow_root));
                        } else {
                            // Only queue a cloud sync when `old_filter` could actually have ignored
                            // matching remote items (skipping preventive `!keep.ext` additions made
                            // before any broader ignore rule exists).
                            let could_unignore_remote = match (
                                added_negation_pattern.as_deref(),
                                old_filters.get(&r.id),
                            ) {
                                (Some(neg_pat), Some(old_f)) => {
                                    let rest = neg_pat.trim_start_matches('!');
                                    let is_dir = rest.ends_with('/');
                                    let body = rest.trim_matches('/');
                                    if body.is_empty() || body.contains(['*', '?', '[']) {
                                        true
                                    } else {
                                        old_f.should_ignore_local(body, is_dir)
                                            || old_f.should_ignore_local(
                                                &format!("__probe_dir__/{body}"),
                                                is_dir,
                                            )
                                    }
                                }
                                _ => true,
                            };
                            if could_unignore_remote {
                                cloud_syncs.push((r.id, r.name.clone()));
                            }
                        }
                    }
                }

                let snap =
                    build_ignore_rules_snapshot(&store).map_err(|e| ("db_error", e.to_string()))?;
                let deferred_effects = if defer_heavy_untrack {
                    Some((target_root_id, is_relaxing, concrete_prefix))
                } else {
                    None
                };
                Ok(IgnoreMutationWork {
                    snapshot: snap,
                    target_root_id,
                    untracked_files: total_untracked_files,
                    untracked_folders: total_untracked_folders,
                    untracked_bytes: total_untracked_bytes,
                    unwatched_dirs: total_unwatched_dirs,
                    rescans_to_enqueue: rescans,
                    cloud_syncs_to_enqueue: cloud_syncs,
                    boxignore_upload_root,
                    deferred_effects,
                    action_summary,
                })
            },
        )
        .await
        .map_err(|e| ("internal_error", e.to_string()))??;

        self.mount_manager
            .invalidate_for_ignore_change(target_root_id)
            .await;

        let cb_cleared_reason = if deferred_effects.is_none() {
            self.reconcile_circuit_breaker_state().await
        } else {
            None
        };

        let mut queued_rescans = 0usize;
        if let Some((def_root, def_relax, def_pfx)) = deferred_effects {
            if self
                .ops
                .enqueue_apply_ignore_rule_effects(def_root, def_relax, def_pfx)
                .is_ok()
            {
                queued_rescans += 1;
            }
        }
        if self.ensure_sync_allowed().await.is_ok() {
            if let Some((bi_rid, bi_rname)) = boxignore_upload_root {
                if self
                    .ops
                    .enqueue_local_watch_sync_with_boxignore(
                        bi_rid,
                        Vec::new(),
                        Vec::new(),
                        vec![String::new()],
                        false,
                        false,
                        Some(&bi_rname),
                    )
                    .is_ok()
                {
                    queued_rescans += 1;
                }
            }
            for (rid, rname, prefixes, shallow_root) in rescans_to_enqueue {
                if self
                    .ops
                    .enqueue_local_watch_sync_with_shallow(
                        rid,
                        prefixes,
                        Vec::new(),
                        shallow_root,
                        false,
                        Some(&rname),
                    )
                    .is_ok()
                {
                    queued_rescans += 1;
                }
            }
            for (rid, rname) in cloud_syncs_to_enqueue {
                if self.ops.enqueue_background_sync_now(rid, &rname).is_ok() {
                    queued_rescans += 1;
                }
            }
        }

        let mut message = action_summary;
        if untracked_files + untracked_folders > 0 {
            message.push_str(&format!(
                " — untracked {} file(s) and {} folder(s) locally (no files deleted)",
                untracked_files, untracked_folders
            ));
        }
        if let Some(reason) = cb_cleared_reason {
            message.push_str(&format!(" (cleared outdated safety pause: {reason})"));
        }

        let store_log = Arc::clone(&self.store);
        let log_msg = message.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let _ = store_log.log_activity(&NewActivityEntry {
                level: ActivityLevel::Info,
                category: "ignore_rules_updated".to_string(),
                sync_root_id: None,
                box_id: None,
                rel_path: None,
                message: log_msg,
                details_json: None,
            });
        })
        .await;

        let status = self.build_status().await;
        Ok(IgnoreRulesUpdateResultDto {
            snapshot,
            untracked_files,
            untracked_folders,
            untracked_bytes,
            unwatched_dirs,
            queued_rescans,
            message,
            status: Some(status),
        })
    }

    pub(super) async fn apply_deferred_ignore_rule_effects(
        &self,
        target_root_id: Option<i64>,
        is_relaxing: bool,
        concrete_prefix: Option<String>,
    ) -> Result<(), String> {
        struct DeferredIgnoreEffects {
            untracked_files: usize,
            untracked_folders: usize,
            rescans_to_enqueue: Vec<(i64, String, Vec<String>, bool)>,
        }
        let store = Arc::clone(&self.store);
        let watcher = Arc::clone(&self.watcher);
        let DeferredIgnoreEffects {
            untracked_files,
            untracked_folders,
            rescans_to_enqueue,
        } = tokio::task::spawn_blocking(move || -> Result<DeferredIgnoreEffects, String> {
            let all_roots = store.list_sync_roots().map_err(|e| e.to_string())?;
            let new_global = store
                .load_global_ignore_config()
                .map_err(|e| e.to_string())?;
            let mut total_files = 0usize;
            let mut total_folders = 0usize;
            let mut rescans = Vec::new();
            for r in &all_roots {
                if r.sync_mode == SyncMode::OnlineOnly
                    || target_root_id.is_some_and(|tid| tid != r.id)
                {
                    continue;
                }
                let root_dir = effective_sync_root_path(r);
                let marker_ok =
                    read_root_marker_for_root(r, root_dir, store.state_root_dir().as_deref())
                        .is_ok_and(|m| m.uuid == r.root_marker_uuid);
                if !marker_ok {
                    continue;
                }
                let rep = store
                    .untrack_ignored_items_for_root(r.id, root_dir, &[])
                    .map_err(|e| e.to_string())?;
                total_files += rep.untracked_files;
                total_folders += rep.untracked_folders;

                if is_relaxing && r.enabled {
                    let exclusions = store
                        .list_exclusion_rules(r.id)
                        .map_err(|e| e.to_string())?;
                    let prefixes: Vec<String> = concrete_prefix.iter().cloned().collect();
                    if r.sync_mode == SyncMode::BackupUploadOnly {
                        if prefixes.is_empty() {
                            clear_backup_scan_checkpoint(&store, r.id);
                        } else {
                            invalidate_backup_checkpoint_for_prefixes(&store, r.id, &prefixes);
                        }
                    }
                    if r.sync_mode.uses_inotify() {
                        let mut guard = watcher.lock().unwrap_or_else(|e| e.into_inner());
                        if prefixes.is_empty() {
                            let _ = guard.update_root_exclusions_and_watch_subtree_with_global(
                                r.id,
                                &all_roots,
                                &new_global,
                                &exclusions,
                                "",
                            );
                        } else {
                            for pfx in &prefixes {
                                let _ = guard.update_root_exclusions_and_watch_subtree_with_global(
                                    r.id,
                                    &all_roots,
                                    &new_global,
                                    &exclusions,
                                    pfx,
                                );
                            }
                        }
                    }
                    rescans.push((r.id, r.name.clone(), prefixes, false));
                }
            }
            Ok(DeferredIgnoreEffects {
                untracked_files: total_files,
                untracked_folders: total_folders,
                rescans_to_enqueue: rescans,
            })
        })
        .await
        .map_err(|e| e.to_string())??;

        let _ = self.reconcile_circuit_breaker_state().await;
        if self.ensure_sync_allowed().await.is_ok() {
            for (rid, rname, prefixes, shallow_root) in rescans_to_enqueue {
                if prefixes.is_empty() {
                    let _ = self.ops.enqueue_background_sync_now(rid, &rname);
                } else {
                    let _ = self.ops.enqueue_local_watch_sync_with_shallow(
                        rid,
                        prefixes,
                        Vec::new(),
                        shallow_root,
                        false,
                        Some(&rname),
                    );
                }
            }
        }
        if untracked_files + untracked_folders > 0 {
            let store_log = Arc::clone(&self.store);
            let _ = tokio::task::spawn_blocking(move || {
                let _ = store_log.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Info,
                    category: "ignore_rules_updated".to_string(),
                    sync_root_id: target_root_id,
                    box_id: None,
                    rel_path: None,
                    message: format!(
                        "Background ignore cleanup untracked {untracked_files} file(s) and {untracked_folders} folder(s) locally (no files deleted)"
                    ),
                    details_json: None,
                });
            })
            .await;
        }
        Ok(())
    }
}

pub(super) fn validate_folder_basename(raw: &str) -> Result<String, (&'static str, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || is_builtin_local_ignored_name(trimmed)
    {
        return Err(("invalid_name", format!("Invalid folder name '{raw}'")));
    }
    Ok(trimmed.to_string())
}

pub(super) fn resolve_sync_root_by_id_or_path(
    all_roots: &[SyncRoot],
    root_or_path: &str,
) -> Result<SyncRoot, (&'static str, String)> {
    let trimmed = root_or_path.trim();
    if trimmed.is_empty() {
        return Err((
            "invalid_target",
            "Target sync root ID or path cannot be empty".to_string(),
        ));
    }
    if let Ok(root_id) = trimmed.parse::<i64>() {
        if let Some(found) = all_roots.iter().find(|r| r.id == root_id) {
            return Ok(found.clone());
        }
    }
    let target_path = Path::new(trimmed);
    if let Some(found) = all_roots
        .iter()
        .find(|r| paths_equal_canon_or_lex(effective_sync_root_path(r), target_path))
    {
        return Ok(found.clone());
    }
    Err((
        "not_found",
        format!("No configured sync root matches '{trimmed}'"),
    ))
}

#[allow(clippy::large_enum_variant)]
pub(super) enum SubtreeRootOutcome {
    Updated(RootStatusSummary),
    DirtyBlocked {
        rel_path_prefix: String,
        dirty_paths: Vec<String>,
    },
}

pub(super) enum DeselectIpcOutcome {
    Done(String),
    DirtyBlocked {
        rel_path_prefix: String,
        dirty_paths: Vec<String>,
    },
}
