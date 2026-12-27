use super::{ipc_err, DeselectIpcOutcome};
use crate::daemon::badges::{match_path_to_sync_root, resolve_remote_entry_by_rel_path};
use crate::daemon::*;

impl DaemonController {
    pub(super) async fn ipc_deselect_sync_root(
        &self,
        root_id: i64,
        dirty_policy: openboxsync_core::ipc::DeselectDirtyPolicyDto,
        delete_local_files: bool,
    ) -> IpcResponse {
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

    pub(super) async fn ipc_unsync_paths(
        &self,
        paths: &[String],
        confirm_entire_root: bool,
    ) -> IpcResponse {
        match self.unsync_paths(paths, confirm_entire_root).await {
            Ok((results, message)) => {
                let status = self.build_status().await;
                IpcResponse::Ok(IpcPayload::PathsUnsynced {
                    results,
                    message,
                    status,
                })
            }
            Err(err) => ipc_err(err),
        }
    }

    pub(in crate::daemon) async fn deselect_sync_root(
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
            let store_c = Arc::clone(&self.store);
            let deselect_res =
                tokio::task::spawn_blocking(move || store_c.deselect_sync_root(root_id))
                    .await
                    .map_err(|e| ("db_error", e.to_string()))?;
            match deselect_res {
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
            let store_c = Arc::clone(&self.store);
            let child_id = child.id;
            let _ = tokio::task::spawn_blocking(move || {
                let _ = store_c.deselect_sync_root(child_id);
            })
            .await;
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

    pub(in crate::daemon) async fn deselect_subtree(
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
            let resolved_box_id = if let Some(engine) = self.current_engine().await {
                resolve_remote_entry_by_rel_path(&engine.client, &root.box_folder_id, trimmed)
                    .await
                    .ok()
                    .map(|(entry, _)| entry.id)
            } else {
                None
            };
            let store_c = Arc::clone(&self.store);
            let root_id_c = root.id;
            let root_name_c = root.name.clone();
            let trimmed_owned = trimmed.to_string();
            let rep = tokio::task::spawn_blocking(move || {
                if let Some(ref box_id) = resolved_box_id {
                    let _ =
                        store_c.add_exclusion_rule(root_id_c, ExclusionRuleType::BoxItemId, box_id);
                }
                store_c
                    .add_exclusion_rule(root_id_c, ExclusionRuleType::RelPath, &trimmed_owned)
                    .map_err(|e| ("db_error", e.to_string()))?;
                let rep = store_c
                    .deselect_subtree(root_id_c, &trimmed_owned)
                    .map_err(|e| ("db_error", e.to_string()))?;
                let _ = store_c.reclaim_space();
                let _ = store_c.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Info,
                    category: "subtree_deselected".to_string(),
                    sync_root_id: Some(root_id_c),
                    box_id: None,
                    rel_path: Some(trimmed_owned.clone()),
                    message: format!(
                        "Skipped '{}' inside '{}' ({} item(s) cleared, {} DB page(s) reclaimed)",
                        trimmed_owned, root_name_c, rep.deleted_items, rep.reclaimed_pages
                    ),
                    details_json: None,
                });
                Ok::<_, (&'static str, String)>(rep)
            })
            .await
            .map_err(|e| ("db_error", e.to_string()))??;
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
                    let child_rel_norm =
                        relative_subpath_str(&parent_eff, effective_sync_root_path(child))
                            .map(|r| normalize_rel_path(&r))
                            .filter(|r| *r != trimmed);
                    let store_c = Arc::clone(&self.store);
                    let parent_id = root.id;
                    let child_id = child.id;
                    let child_box_id = child.box_folder_id.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        if let Some(rel_norm) = child_rel_norm {
                            let _ = store_c.remove_exclusion_rule_by_key(
                                parent_id,
                                ExclusionRuleType::RelPath,
                                &rel_norm,
                            );
                        }
                        let _ = store_c.remove_exclusion_rule_by_key(
                            parent_id,
                            ExclusionRuleType::BoxItemId,
                            &child_box_id,
                        );
                        let _ = store_c.deselect_sync_root(child_id);
                    })
                    .await;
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

    pub(in crate::daemon) async fn include_subtree(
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
            let allowed = match self.ensure_folder_not_waiting(root.id) {
                Ok(()) => self.ensure_sync_allowed().await,
                Err(err) => Err(err),
            };
            match allowed {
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
                            self.record_sync_error(&WorkFailure::from(&err)).await;
                            self.finish_sync_cycle().await;
                            let _ = self.ops.enqueue_background_sync_now(root.id, &root.name);
                            return Err(("hydrate_failed", err.to_string()));
                        }
                    }
                }
                Err(_) => {
                    let _ = self.ops.enqueue_background_sync_now(root.id, &root.name);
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

    pub(in crate::daemon) async fn handle_online_only_dirty_before_deselect(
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

    pub(in crate::daemon) async fn cleanup_pinned_disk_files_for_root(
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

    pub(in crate::daemon) async fn cleanup_staging_disk_files_for_root(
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

    pub(in crate::daemon) async fn unsync_paths(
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
                        let store_c = Arc::clone(&self.store);
                        let parent_id = parent_root.id;
                        let child_id = root.id;
                        let child_box_id = root.box_folder_id.clone();
                        let norm_rel_in_parent = normalize_rel_path(&rel_in_parent);
                        let root_eff_rm = root_eff.clone();
                        tokio::task::spawn_blocking(move || {
                            let _ = store_c.add_exclusion_rule(
                                parent_id,
                                ExclusionRuleType::BoxItemId,
                                &child_box_id,
                            );
                            let _ = store_c.add_exclusion_rule(
                                parent_id,
                                ExclusionRuleType::RelPath,
                                &norm_rel_in_parent,
                            );
                            let _ = std::fs::remove_file(root_eff_rm.join(ROOT_MARKER_FILENAME));
                            let _ =
                                std::fs::remove_file(root_eff_rm.join(LEGACY_ROOT_MARKER_FILENAME));
                            let _ = std::fs::remove_dir(&root_eff_rm);
                            store_c
                                .deselect_sync_root(child_id)
                                .map_err(|e| ("db_error", e.to_string()))?;
                            let _ = store_c.reclaim_space();
                            Ok::<(), (&'static str, String)>(())
                        })
                        .await
                        .map_err(|e| ("db_error", e.to_string()))??;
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
}
