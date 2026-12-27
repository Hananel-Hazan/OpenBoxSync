mod adopt;
mod alerts_config;
mod ignore;
mod online_only;
mod roots;
mod sharing_badges;
mod subtrees;
mod sync_ops;

use super::*;

pub(super) use self::adopt::ADOPTION_PREVIEW_CACHE_TTL;
pub(super) use self::ignore::IgnoreSyncLock;
pub(super) use self::online_only::validate_folder_basename;
pub(super) use self::roots::{DeselectIpcOutcome, SubtreeRootOutcome};

fn ipc_err((code, message): (&'static str, String)) -> IpcResponse {
    IpcResponse::Error {
        code: code.to_string(),
        message,
    }
}

fn ipc_err_owned(code: &str, message: String) -> IpcResponse {
    IpcResponse::Error {
        code: code.to_string(),
        message,
    }
}

impl DaemonController {
    pub async fn handle_ipc_request(self: &Arc<Self>, req: IpcRequest) -> IpcResponse {
        match req {
            IpcRequest::Ping => IpcResponse::Ok(IpcPayload::Pong {
                pid: std::process::id(),
            }),
            IpcRequest::Status => IpcResponse::Ok(IpcPayload::Status(self.build_status().await)),
            IpcRequest::SystemInfo => {
                IpcResponse::Ok(IpcPayload::SystemInfo(self.system_info().await))
            }
            IpcRequest::ReloadAuth => self.ipc_reload_auth().await,
            IpcRequest::CompleteSetup {
                default_root_path,
                enable_autostart,
                enable_desktop_shortcut,
            } => {
                self.ipc_complete_setup(
                    &default_root_path,
                    enable_autostart,
                    enable_desktop_shortcut,
                )
                .await
            }
            IpcRequest::ListBoxFolder {
                folder_id,
                marker,
                limit,
            } => {
                self.ipc_list_box_folder(&folder_id, marker.as_deref(), limit)
                    .await
            }
            IpcRequest::UpsertSyncRoot {
                box_folder_id,
                name,
                sync_mode,
                local_path,
                local_override_path,
            } => {
                self.ipc_upsert_sync_root(
                    box_folder_id,
                    name,
                    sync_mode,
                    local_path,
                    local_override_path,
                )
                .await
            }
            IpcRequest::MoveSyncRoot {
                root_id,
                new_path,
                as_override,
                move_existing_files,
            } => {
                self.ipc_move_sync_root(root_id, new_path, as_override, move_existing_files)
                    .await
            }
            IpcRequest::DeselectSyncRoot {
                root_id,
                dirty_policy,
                delete_local_files,
            } => {
                self.ipc_deselect_sync_root(root_id, dirty_policy, delete_local_files)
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
            IpcRequest::Pause => self.ipc_pause().await,
            IpcRequest::Resume => self.ipc_resume().await,
            IpcRequest::SyncNow { root_id } => self.ipc_sync_now(root_id).await,
            IpcRequest::Scan { root_id } => self.ipc_scan(root_id).await,
            IpcRequest::SetAutostart { enabled } => self.ipc_set_autostart(enabled).await,
            IpcRequest::SetDesktopShortcut { enabled } => {
                self.ipc_set_desktop_shortcut(enabled).await
            }
            IpcRequest::GetHydrationStatus => self.ipc_get_hydration_status().await,
            IpcRequest::UpdateHydrationSettings {
                max_cache_bytes,
                idle_evict_secs,
                thumbnailer_guard_bytes,
            } => {
                self.ipc_update_hydration_settings(
                    max_cache_bytes,
                    idle_evict_secs,
                    thumbnailer_guard_bytes,
                )
                .await
            }
            IpcRequest::MoveHydrationCache { new_cache_dir } => {
                self.ipc_move_hydration_cache(&new_cache_dir).await
            }
            IpcRequest::EmptyHydrationCache => self.ipc_empty_hydration_cache().await,
            IpcRequest::SetPathPinned { path, pinned } => {
                self.ops
                    .submit_and_wait(DurableOpPayload::SetPathPinned { path, pinned }, None)
                    .await
            }
            IpcRequest::QueryPathBadges { paths } => self.ipc_query_path_badges(&paths).await,
            IpcRequest::GetBadgesStatus => {
                IpcResponse::Ok(IpcPayload::BadgesStatus(self.get_badges_status()))
            }
            IpcRequest::SetFileManagerBadges { enabled } => {
                self.ipc_set_file_manager_badges(enabled).await
            }
            IpcRequest::SetNotificationMode { mode } => self.ipc_set_notification_mode(mode).await,
            IpcRequest::UnsyncPaths {
                paths,
                confirm_entire_root,
            } => self.ipc_unsync_paths(&paths, confirm_entire_root).await,
            IpcRequest::ListUnsyncedRemoteFolders { path } => {
                self.ipc_list_unsynced_remote_folders(&path).await
            }
            IpcRequest::RefreshPaths { paths } => self.ipc_refresh_paths(&paths).await,
            IpcRequest::CopyBoxLinks {
                paths,
                access_override,
            } => self.ipc_copy_box_links(&paths, access_override).await,
            IpcRequest::CopyBoxItemLink {
                box_item_id,
                is_dir,
                name,
                parent_box_folder_id,
                access_override,
            } => {
                self.ipc_copy_box_item_link(
                    &box_item_id,
                    is_dir,
                    name.as_deref(),
                    parent_box_folder_id.as_deref(),
                    access_override,
                )
                .await
            }
            IpcRequest::ResolveBoxWebUrls { paths } => self.ipc_resolve_box_web_urls(&paths).await,
            IpcRequest::GetShareSettings => self.ipc_get_share_settings(),
            IpcRequest::SetDefaultSharedLinkAccess { access } => {
                self.ipc_set_default_shared_link_access(access).await
            }
            IpcRequest::ScanAdoption {
                local_dir,
                box_folder_id,
                options,
            } => {
                self.ipc_scan_adoption(&local_dir, &box_folder_id, options)
                    .await
            }
            IpcRequest::StartAdoptionScan {
                local_dir,
                box_folder_id,
                options,
            } => {
                self.ipc_start_adoption_scan(&local_dir, &box_folder_id, options)
                    .await
            }
            IpcRequest::ExecuteAdoption {
                local_dir,
                box_folder_id,
                root_name,
                sync_mode,
                local_override_path,
                options,
                plan,
                reuse_cached_preview,
            } => {
                self.ipc_execute_adoption(adopt::AdoptionExecuteParams {
                    local_dir,
                    box_folder_id,
                    root_name,
                    sync_mode,
                    local_override_path,
                    options,
                    plan,
                    reuse_cached_preview,
                })
                .await
            }
            IpcRequest::StartAdoptionExecute {
                local_dir,
                box_folder_id,
                root_name,
                sync_mode,
                local_override_path,
                options,
                plan,
                reuse_cached_preview,
            } => {
                self.ipc_start_adoption_execute(adopt::AdoptionExecuteParams {
                    local_dir,
                    box_folder_id,
                    root_name,
                    sync_mode,
                    local_override_path,
                    options,
                    plan,
                    reuse_cached_preview,
                })
                .await
            }
            IpcRequest::GetAdoptionJob { job_id } => {
                self.ipc_get_adoption_job(job_id.as_deref()).await
            }
            IpcRequest::CancelAdoptionJob { job_id } => self.ipc_cancel_adoption_job(&job_id).await,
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
            IpcRequest::ListConflicts => self.ipc_list_conflicts().await,
            IpcRequest::RecentActivity { limit } => self.ipc_recent_activity(limit).await,
            IpcRequest::DismissMoveRejection { activity_id } => {
                self.ipc_dismiss_move_rejection(activity_id).await
            }
            IpcRequest::CopyRejectedMoveTarget { activity_id } => {
                self.ipc_copy_rejected_move_target(activity_id).await
            }
            IpcRequest::CheckForUpdates { ignore_skipped } => {
                self.ipc_check_for_updates(ignore_skipped).await
            }
            IpcRequest::SetUpdatePreferences {
                auto_check_enabled,
                skip_version,
            } => {
                self.ipc_set_update_preferences(auto_check_enabled, skip_version)
                    .await
            }
            IpcRequest::ApplySelfUpdate {
                relaunch_ui,
                appimage_path,
            } => {
                self.ipc_apply_self_update(relaunch_ui, appimage_path.as_deref())
                    .await
            }
            IpcRequest::GetIgnoreRules => self.ipc_get_ignore_rules().await,
            // Fast metadata mutation: execute immediately under `ignore_mutation_lock` instead of
            // queuing behind in-flight `RemoteEventsSync`/`LowFreqScan` operations.
            IpcRequest::UpdateIgnoreRules { mutation } => {
                self.ipc_update_ignore_rules(mutation).await
            }
            IpcRequest::TestIgnorePath {
                root_id,
                sample_path,
                is_dir,
                draft_pattern,
                draft_root_id,
            } => {
                self.ipc_test_ignore_path(
                    root_id,
                    &sample_path,
                    is_dir,
                    draft_pattern.as_deref(),
                    draft_root_id,
                )
                .await
            }
            IpcRequest::AnalyzeNoisyFolders { root_id, limit } => {
                self.ipc_analyze_noisy_folders(root_id, limit).await
            }
            IpcRequest::SetSyncRootMode { root_id, sync_mode } => {
                self.ipc_set_sync_root_mode(root_id, sync_mode).await
            }
            IpcRequest::SetBackupDeletePolicy { root_id, policy } => {
                self.ipc_set_backup_delete_policy(root_id, policy).await
            }
            IpcRequest::SetOversizedFilePolicy { root_id, policy } => {
                self.ipc_set_oversized_file_policy(root_id, policy).await
            }
            IpcRequest::SetIncompatibleNamePolicy { root_id, policy } => {
                self.ipc_set_incompatible_name_policy(root_id, policy).await
            }
            IpcRequest::SetRootScanPriority { root_id, priority } => {
                self.ipc_set_root_scan_priority(root_id, priority).await
            }
            IpcRequest::GetTransferSettings => IpcResponse::Ok(IpcPayload::TransferSettings(
                self.current_transfer_settings_dto().await,
            )),
            IpcRequest::UpdateTransferSettings {
                max_upload_kbps,
                max_download_kbps,
                low_freq_scan_interval_secs,
                pacing,
            } => {
                self.ipc_update_transfer_settings(
                    max_upload_kbps,
                    max_download_kbps,
                    low_freq_scan_interval_secs,
                    pacing,
                )
                .await
            }
            IpcRequest::GetAlertEmailStatus => self.ipc_get_alert_email_status().await,
            IpcRequest::ConfigureAlertEmail { config } => {
                self.ipc_configure_alert_email(*config).await
            }
            IpcRequest::SendAlertVerificationCode { recipient } => {
                self.ipc_send_alert_verification_code(recipient.as_deref())
                    .await
            }
            IpcRequest::VerifyAlertEmailCode { recipient, code } => {
                self.ipc_verify_alert_email_code(recipient.as_deref(), code)
                    .await
            }
            IpcRequest::SendTestAlertEmail => self.ipc_send_test_alert_email().await,
            IpcRequest::ListAlertIncidents {
                include_resolved,
                limit,
            } => self.ipc_list_alert_incidents(include_resolved, limit).await,
            IpcRequest::AckAlertIncident {
                incident_key,
                snooze_secs,
                until_changed,
            } => {
                self.ipc_ack_alert_incident(incident_key, snooze_secs, until_changed)
                    .await
            }
            IpcRequest::GetBackupReport => self.ipc_get_backup_report().await,
            IpcRequest::SendBackupReport => self.ipc_send_backup_report().await,
            IpcRequest::UpdateWeeklyReportSchedule { schedule } => {
                self.ipc_update_weekly_report_schedule(schedule).await
            }
            IpcRequest::GetDiskHealth { refresh } => self.ipc_get_disk_health(refresh).await,
            IpcRequest::GetMetricsSettings => self.ipc_get_metrics_settings().await,
            IpcRequest::SetMetricsSettings {
                enabled,
                output_path,
                clear_output_path,
            } => {
                self.ipc_set_metrics_settings(enabled, output_path, clear_output_path)
                    .await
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
            IpcRequest::Quit => self.ipc_quit().await,
        }
    }
}
