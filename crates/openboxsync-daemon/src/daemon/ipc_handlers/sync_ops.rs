use super::{ipc_err, ipc_err_owned};
use crate::daemon::badges::{match_path_to_sync_root, resolve_remote_entry_by_rel_path};
use crate::daemon::events::root_needs_remote_events;
use crate::daemon::lifecycle::compute_active_phase;
use crate::daemon::*;

impl DaemonController {
    pub(super) async fn ipc_reload_auth(self: &Arc<Self>) -> IpcResponse {
        match self.reload_auth().await {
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
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_complete_setup(
        &self,
        default_root_path: &str,
        enable_autostart: bool,
        enable_desktop_shortcut: bool,
    ) -> IpcResponse {
        match self
            .complete_setup(default_root_path, enable_autostart, enable_desktop_shortcut)
            .await
        {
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

    pub(super) async fn ipc_pause(&self) -> IpcResponse {
        self.pause_sync().await;
        let status = self.build_status().await;
        IpcResponse::Ok(IpcPayload::Ack {
            message: "Sync paused".to_string(),
            status,
        })
    }

    pub(super) async fn ipc_resume(self: &Arc<Self>) -> IpcResponse {
        match self.resume_sync().await {
            Ok(msg) => {
                self.spawn_background_user_limits_refresh();
                let status = self.build_status().await;
                IpcResponse::Ok(IpcPayload::Ack {
                    message: msg,
                    status,
                })
            }
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_sync_now(&self, root_id: Option<i64>) -> IpcResponse {
        if let Err(err) = self.ensure_sync_allowed().await {
            return ipc_err(err);
        }
        let label = root_id
            .and_then(|rid| self.store.get_sync_root(rid).ok().flatten())
            .map(|r| format!("Sync '{}'", r.name));
        self.ops
            .submit_and_wait(DurableOpPayload::SyncNow { root_id }, label)
            .await
    }

    pub(super) async fn ipc_scan(&self, root_id: Option<i64>) -> IpcResponse {
        if let Err(err) = self.ensure_sync_allowed().await {
            return ipc_err(err);
        }
        let label = root_id
            .and_then(|rid| self.store.get_sync_root(rid).ok().flatten())
            .map(|r| format!("Scan '{}'", r.name));
        self.ops
            .submit_and_wait(DurableOpPayload::ScanLocalNow { root_id }, label)
            .await
    }

    pub(super) async fn ipc_list_unsynced_remote_folders(&self, path: &str) -> IpcResponse {
        match self.list_unsynced_remote_folders(path).await {
            Ok(dto) => IpcResponse::Ok(IpcPayload::UnsyncedRemoteFolders(dto)),
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_refresh_paths(&self, paths: &[String]) -> IpcResponse {
        match self.refresh_paths(paths).await {
            Ok(message) => {
                let status = self.build_status().await;
                IpcResponse::Ok(IpcPayload::Ack { message, status })
            }
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_list_conflicts(&self) -> IpcResponse {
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
            Err(message) => ipc_err_owned("db_error", message),
        }
    }

    pub(super) async fn ipc_recent_activity(&self, limit: usize) -> IpcResponse {
        let store = Arc::clone(&self.store);
        let capped = limit.clamp(1, 1000);
        match tokio::task::spawn_blocking(move || {
            store.recent_activity(capped).map_err(|e| e.to_string())
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()))
        {
            Ok(entries) => IpcResponse::Ok(IpcPayload::Activity(entries)),
            Err(message) => ipc_err_owned("db_error", message),
        }
    }

    pub(super) async fn ipc_dismiss_move_rejection(&self, activity_id: Option<i64>) -> IpcResponse {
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
            Err(message) => ipc_err_owned("db_error", message),
        }
    }

    pub(super) async fn ipc_copy_rejected_move_target(&self, activity_id: i64) -> IpcResponse {
        match self.copy_rejected_move_target(activity_id).await {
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

    pub(super) async fn ipc_quit(&self) -> IpcResponse {
        let status = self.build_status().await;
        self.ops.cancel_active_for_shutdown();
        let _ = self.shutdown_tx.send(true);
        IpcResponse::Ok(IpcPayload::Ack {
            message: "Daemon shutting down".to_string(),
            status,
        })
    }

    pub(in crate::daemon) async fn pause_sync(&self) {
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

    pub(in crate::daemon) async fn resume_sync(&self) -> Result<String, (&'static str, String)> {
        let everything_waits = {
            let mut st = self.state.lock().await;
            let waits = st.phase == DaemonPhase::WaitingForDrive
                || (st.phase == DaemonPhase::PausedNeedsRecovery
                    && concern_single_folders(&st.recovery_issues));
            if waits {
                // Syncing goes on by itself when the folders are there again.
                st.user_paused = false;
            }
            waits
        };
        if everything_waits {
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
            match self.state.lock().await.phase {
                DaemonPhase::WaitingForDrive => return Err(("waiting_for_drive", msg)),
                DaemonPhase::PausedNeedsRecovery => return Err(("recovery_required", msg)),
                _ => {}
            }
            self.ops.wake();
            return Ok(msg);
        }
        let (active_cbs, _) = self.sweep_and_partition_circuit_breakers("resume").await;
        let active_ids: Vec<i64> = active_cbs.iter().map(|(r, _, _)| r.sync_root_id).collect();
        if crate::daemon::alerts::should_globally_pause_for_circuit_breakers(
            &self.store,
            &active_ids,
        ) {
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
        self.queue_owed_comparisons().await;
        self.ops.wake();
        let _ = self.evaluate_and_apply_pacing().await;
        self.refresh_tray().await;
        Ok("Sync resumed".to_string())
    }

    pub(in crate::daemon) async fn ensure_sync_allowed(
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
        if st.phase == DaemonPhase::AuthRequired {
            return Err((
                "auth_required",
                "Box sign-in is required before syncing can continue".to_string(),
            ));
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

    pub(in crate::daemon) async fn resolve_conflict(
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

    pub(in crate::daemon) async fn ensure_active_roots_watched_if_missing(&self) {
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

    pub(in crate::daemon) async fn list_unsynced_remote_folders(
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

    pub(in crate::daemon) async fn refresh_paths(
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
            self.ensure_folder_not_waiting(root.id)?;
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
            let held_ids = self.held_folder_ids();
            let remote_roots: Vec<SyncRoot> = all_roots
                .iter()
                .filter(|r| root_needs_remote_events(r) && !held_ids.contains(&r.id))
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
}
