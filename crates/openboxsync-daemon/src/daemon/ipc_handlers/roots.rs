use super::{ipc_err, ipc_err_owned};
use crate::daemon::lifecycle::{compute_active_phase, load_exclusions_by_root};
use crate::daemon::*;

#[allow(clippy::large_enum_variant)]
pub(in crate::daemon) enum SubtreeRootOutcome {
    Updated(RootStatusSummary),
    DirtyBlocked {
        rel_path_prefix: String,
        dirty_paths: Vec<String>,
    },
}

pub(in crate::daemon) enum DeselectIpcOutcome {
    Done(String),
    DirtyBlocked {
        rel_path_prefix: String,
        dirty_paths: Vec<String>,
    },
}

impl DaemonController {
    pub(super) async fn ipc_list_box_folder(
        &self,
        folder_id: &str,
        marker: Option<&str>,
        limit: u64,
    ) -> IpcResponse {
        match self.list_box_folder(folder_id, marker, limit).await {
            Ok(listing) => IpcResponse::Ok(IpcPayload::FolderListing(listing)),
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_upsert_sync_root(
        self: &Arc<Self>,
        box_folder_id: String,
        name: String,
        sync_mode: SyncMode,
        local_path: String,
        local_override_path: Option<String>,
    ) -> IpcResponse {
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

    pub(super) async fn ipc_move_sync_root(
        &self,
        root_id: i64,
        new_path: String,
        as_override: bool,
        move_existing_files: bool,
    ) -> IpcResponse {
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

    pub(super) async fn ipc_set_sync_root_mode(
        &self,
        root_id: i64,
        sync_mode: SyncMode,
    ) -> IpcResponse {
        let store = Arc::clone(&self.store);
        let existing = match tokio::task::spawn_blocking(move || {
            store.get_sync_root(root_id).map_err(|e| e.to_string())
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()))
        {
            Ok(Some(r)) => r,
            Ok(None) => {
                return ipc_err_owned("not_found", format!("Sync root #{root_id} not found"));
            }
            Err(message) => {
                return ipc_err_owned("db_error", message);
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

    pub(super) async fn ipc_set_backup_delete_policy(
        &self,
        root_id: i64,
        policy: BackupDeletePolicy,
    ) -> IpcResponse {
        match self.set_backup_delete_policy(root_id, policy).await {
            Ok(message) => {
                let status = self.build_status().await;
                IpcResponse::Ok(IpcPayload::Ack { message, status })
            }
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_set_oversized_file_policy(
        &self,
        root_id: i64,
        policy: openboxsync_core::split_backup::OversizedFilePolicy,
    ) -> IpcResponse {
        match self.set_oversized_file_policy(root_id, policy).await {
            Ok(message) => {
                let status = self.build_status().await;
                IpcResponse::Ok(IpcPayload::Ack { message, status })
            }
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_set_incompatible_name_policy(
        &self,
        root_id: i64,
        policy: openboxsync_core::safe_namemap::IncompatibleNamePolicy,
    ) -> IpcResponse {
        match self.set_incompatible_name_policy(root_id, policy).await {
            Ok(message) => {
                let status = self.build_status().await;
                IpcResponse::Ok(IpcPayload::Ack { message, status })
            }
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_set_root_scan_priority(
        &self,
        root_id: i64,
        priority: RootScanPriority,
    ) -> IpcResponse {
        match self.set_root_scan_priority(root_id, priority).await {
            Ok(message) => {
                let status = self.build_status().await;
                IpcResponse::Ok(IpcPayload::Ack { message, status })
            }
            Err(err) => ipc_err(err),
        }
    }

    pub(in crate::daemon) async fn list_box_folder(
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

    fn validate_upsert_root_paths(
        &self,
        box_folder_id: &str,
        sync_mode: SyncMode,
        local_path: &str,
        local_override_path: Option<&str>,
    ) -> Result<Vec<SyncRoot>, (&'static str, String)> {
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

        Ok(existing_roots)
    }

    async fn transition_existing_disk_root_to_online_only(
        &self,
        existing: &SyncRoot,
        existing_roots: &[SyncRoot],
    ) -> Result<(), (&'static str, String)> {
        self.transition_existing_disk_root_to_online_only_with(
            existing,
            existing_roots,
            |child_id, mountpoint| async move {
                self.ensure_unmounted_root(child_id, &mountpoint).await
            },
        )
        .await
    }

    async fn transition_existing_disk_root_to_online_only_with<F, Fut>(
        &self,
        existing: &SyncRoot,
        existing_roots: &[SyncRoot],
        mut unmount_child: F,
    ) -> Result<(), (&'static str, String)>
    where
        F: FnMut(i64, PathBuf) -> Fut,
        Fut: std::future::Future<Output = Result<(), (&'static str, String)>>,
    {
        let engine = self.current_engine().await.ok_or((
            "auth_missing",
            "Box authentication is required before switching to Online-Only mode".to_string(),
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
        let nested_children = nested_online_only_children(existing_roots, existing);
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
                let paths: Vec<String> = child_dirty.into_iter().map(|r| r.rel_path).collect();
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
                    let global_ignore = store_w.load_global_ignore_config().unwrap_or_default();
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

        // Step 1: Unmount ALL nested carved-out OnlineOnly children deepest-first BEFORE
        // deleting any child DB rows, parent exclusion rules, pinned files, or local files.
        for child in &nested_children {
            if let Err(err) =
                unmount_child(child.id, effective_sync_root_path(child).to_path_buf()).await
            {
                self.sync_watcher_from_store_async().await;
                let _ = self.sync_online_only_mounts().await;
                return Err(err);
            }
        }

        // Step 2: Dehydrate the parent disk root while nested children are unmounted AND their
        // DB rows, parent exclusions, and pinned files remain intact so any dehydration failure
        // rolls back cleanly and remounts every nested child without partial loss.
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

        // Step 3: Only after every nested child is unmounted AND parent dehydration succeeded,
        // clean up the now-redundant nested child pinned/staging files, exclusions, and DB rows.
        self.remove_collapsed_nested_online_only_children(existing, &nested_children)
            .await;
        Ok(())
    }

    async fn remove_collapsed_nested_online_only_children(
        &self,
        existing: &SyncRoot,
        nested_children: &[SyncRoot],
    ) {
        let parent_eff = effective_sync_root_path(existing).to_path_buf();
        for child in nested_children {
            self.cleanup_pinned_disk_files_for_root(child.id, None)
                .await;
            self.cleanup_staging_disk_files_for_root(child.id, None)
                .await;
            let rel_opt = relative_subpath_str(&parent_eff, effective_sync_root_path(child));
            let store_c = Arc::clone(&self.store);
            let existing_id = existing.id;
            let child_id = child.id;
            let child_box_id = child.box_folder_id.clone();
            let _ = tokio::task::spawn_blocking(move || {
                if let Some(rel) = rel_opt {
                    let _ = store_c.remove_exclusion_rule_by_key(
                        existing_id,
                        ExclusionRuleType::RelPath,
                        &rel,
                    );
                }
                let _ = store_c.remove_exclusion_rule_by_key(
                    existing_id,
                    ExclusionRuleType::BoxItemId,
                    &child_box_id,
                );
                let _ = store_c.deselect_sync_root(child_id);
            })
            .await;
        }
    }

    async fn prepare_existing_root_mode_or_move(
        &self,
        existing: &SyncRoot,
        existing_roots: &[SyncRoot],
        sync_mode: SyncMode,
        new_eff: &str,
    ) -> Result<bool, (&'static str, String)> {
        let old_mode = existing.sync_mode;
        let mut hydrate_after_switch_to_disk = false;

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
            self.transition_existing_disk_root_to_online_only(existing, existing_roots)
                .await?;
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
                let dirty_paths: Vec<String> = dirty_rows.into_iter().map(|r| r.rel_path).collect();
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

            self.ensure_unmounted_root(existing.id, effective_sync_root_path(existing))
                .await?;
            self.cleanup_pinned_disk_files_for_root(existing.id, None)
                .await;
            let store_c = Arc::clone(&self.store);
            let existing_id = existing.id;
            let _ = tokio::task::spawn_blocking(move || {
                let _ = store_c.delete_pinned_items_by_prefix(existing_id, "");
                let _ = store_c.reclaim_space();
            })
            .await;
            hydrate_after_switch_to_disk = true;
        } else if old_mode == SyncMode::OnlineOnly
            && sync_mode == SyncMode::OnlineOnly
            && effective_sync_root_path(existing) != Path::new(new_eff)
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
            self.ensure_unmounted_root(existing.id, effective_sync_root_path(existing))
                .await?;
        }

        // If relocating a disk root via UpsertSyncRoot, verify zero open writers and unmount
        // any nested carved-out OnlineOnly children deepest-first BEFORE moving local files!
        let moving_disk_root = old_mode != SyncMode::OnlineOnly
            && sync_mode != SyncMode::OnlineOnly
            && normalize_lexical_path(effective_sync_root_path(existing))
                != normalize_lexical_path(Path::new(new_eff));
        if moving_disk_root {
            let nested_children = nested_online_only_children(existing_roots, existing);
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
                if let Err(err) = self
                    .ensure_unmounted_root(child.id, effective_sync_root_path(child))
                    .await
                {
                    let _ = self.sync_online_only_mounts().await;
                    return Err(err);
                }
            }
        }

        Ok(hydrate_after_switch_to_disk)
    }

    /// Keep multi-root Box subtrees mutually disjoint so an ancestor root (such as Box Root `"0"`)
    /// and a separately mapped child root (e.g., on an external drive) never compete over `box_id`s.
    pub(super) async fn ensure_disjoint_multi_root_exclusions(
        &self,
        new_root_id: i64,
        box_folder_id: &str,
        existing_roots: &[SyncRoot],
    ) {
        let store_c = Arc::clone(&self.store);
        let box_folder_id_owned = box_folder_id.to_string();
        let existing_owned = existing_roots.to_vec();
        let _ = tokio::task::spawn_blocking(move || {
            if box_folder_id_owned == "0" {
                for other in &existing_owned {
                    if other.id != new_root_id && other.box_folder_id != "0" {
                        let _ = store_c.add_exclusion_rule(
                            new_root_id,
                            ExclusionRuleType::BoxItemId,
                            &other.box_folder_id,
                        );
                    }
                }
            } else {
                let tracked_in_ancestor = store_c
                    .get_tracked_item_by_box_id(&box_folder_id_owned)
                    .ok()
                    .flatten();
                for other in &existing_owned {
                    if other.id == new_root_id {
                        continue;
                    }
                    let is_box_root = other.box_folder_id == "0";
                    let tracked_rel_in_other = tracked_in_ancestor
                        .as_ref()
                        .filter(|t| t.sync_root_id == other.id)
                        .map(|t| t.rel_path.as_str());
                    if is_box_root || tracked_rel_in_other.is_some() {
                        let _ = store_c.add_exclusion_rule(
                            other.id,
                            ExclusionRuleType::BoxItemId,
                            &box_folder_id_owned,
                        );
                        if let Some(rel_pfx) = tracked_rel_in_other {
                            let _ = store_c.add_exclusion_rule(
                                other.id,
                                ExclusionRuleType::RelPath,
                                rel_pfx,
                            );
                            let _ = store_c.deselect_subtree(other.id, rel_pfx);
                        }
                    }
                }
            }
        })
        .await;
    }

    /// If the user already authenticated with Box and adds/adopts a sync folder before clicking
    /// "Finish Setup", auto-complete initialization so syncing activates immediately.
    pub(super) async fn auto_complete_first_run_if_authenticated(&self) {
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
    }

    pub(in crate::daemon) async fn upsert_sync_root(
        &self,
        box_folder_id: &str,
        name: &str,
        sync_mode: SyncMode,
        local_path: &str,
        local_override_path: Option<&str>,
    ) -> Result<RootStatusSummary, (&'static str, String)> {
        let local_p = Path::new(local_path.trim());
        let existing_roots = self.validate_upsert_root_paths(
            box_folder_id,
            sync_mode,
            local_path,
            local_override_path,
        )?;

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

            hydrate_after_switch_to_disk = self
                .prepare_existing_root_mode_or_move(&existing, &existing_roots, sync_mode, new_eff)
                .await?;

            bring_marker_into_folder(
                &self.store,
                &existing,
                sync_mode,
                self.paths.root(),
                &mount_table,
            )
            .map_err(|e| ("root_update_failed", e.to_string()))?;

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
                let marker = RootMarker::of(&updated_mode);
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
            let store_c = Arc::clone(&self.store);
            let mt_c = mount_table.clone();
            let fid_c = box_folder_id.to_string();
            let name_c = name.to_string();
            let local_c = local_p.to_path_buf();
            let override_c = local_override_path.map(|s| PathBuf::from(s.trim()));
            tokio::task::spawn_blocking(move || {
                openboxsync_core::startup::initialize_sync_root(
                    &store_c, &mt_c, &fid_c, &name_c, sync_mode, &local_c, override_c,
                )
            })
            .await
            .map_err(|e| ("root_init_failed", e.to_string()))?
            .map_err(|e| ("root_init_failed", e.to_string()))?
        };

        let current_roots = self.store.list_sync_roots().unwrap_or(existing_roots);
        self.ensure_disjoint_multi_root_exclusions(root.id, box_folder_id, &current_roots)
            .await;
        self.auto_complete_first_run_if_authenticated().await;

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

    pub(in crate::daemon) async fn move_sync_root(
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

    pub(in crate::daemon) async fn set_backup_delete_policy(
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

    pub(in crate::daemon) async fn set_oversized_file_policy(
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
                self.schedule_cleared_rejection_retries(
                    vec![(root.id, cleared)],
                    "oversized_split_enabled",
                    true,
                )
                .await;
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

    pub(in crate::daemon) async fn set_incompatible_name_policy(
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
            let cleared_waf = self
                .store
                .delete_retryable_waf_rejected_uploads_for_root(root.id)
                .map_err(|e| ("db_error", e.to_string()))?;
            cleared.extend(cleared_case);
            cleared.extend(cleared_waf);
            cleared_count = cleared.len();
            if !cleared.is_empty() {
                self.schedule_cleared_rejection_retries(
                    vec![(root.id, cleared)],
                    "safe_map_enabled",
                    true,
                )
                .await;
            }
            self.reconcile_alert_incidents().await;
        } else if prev.is_safe_map() {
            // Keep existing tracked/mapped Box items untouched; reconcile alert state.
            self.reconcile_alert_incidents().await;
        }

        self.refresh_tray().await;
        let cleared_note = if cleared_count > 0 {
            format!(
                "; cleared {cleared_count} previous filename/case-collision/security-filter skip(s) for re-upload on next scan"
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

    pub(in crate::daemon) async fn set_root_scan_priority(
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
        let dedup_key = crate::ops::low_freq_scan_key(root.id);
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
}

#[cfg(test)]
mod transition_rollback_tests {
    use super::*;
    use openboxsync_core::db::{ItemType, NewPinnedItem, StateStore, SyncState, TrackedItem};
    use openboxsync_core::startup::{initialize_sync_root, MountTable, StartupEnvironment};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    struct DummyRootsAuth;

    #[async_trait::async_trait]
    impl openboxsync_core::auth::AuthProvider for DummyRootsAuth {
        fn provider_name(&self) -> &'static str {
            "dummy-roots"
        }
        async fn access_token(&self) -> Result<String, openboxsync_core::auth::AuthError> {
            Ok("test-token".to_string())
        }
        async fn force_refresh(&self) -> Result<String, openboxsync_core::auth::AuthError> {
            Ok("test-token".to_string())
        }
        async fn is_authenticated(&self) -> bool {
            true
        }
    }

    struct RollbackFixture {
        _server: MockServer,
        _dir: tempfile::TempDir,
        paths: openboxsync_core::paths::AppPaths,
        box_dir: PathBuf,
        parent_root: SyncRoot,
        deep_root: SyncRoot,
        archive_root: SyncRoot,
        pinned_disk_path: PathBuf,
        handle: DaemonHandle,
    }

    async fn setup_two_nested_children_fixture() -> RollbackFixture {
        let server = MockServer::start().await;
        Mock::given(method("OPTIONS"))
            .and(path("/2.0/events"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/2.0/events"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "chunk_size": 0,
                "next_stream_position": "1",
                "entries": []
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/2.0/folders/200/items"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": 0,
                "entries": []
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/2.0/folders/301/items"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": 1,
                "entries": [{
                    "type": "file",
                    "id": "302",
                    "name": "video.bin",
                    "size": 26,
                    "etag": "1",
                    "parent": { "type": "folder", "id": "301", "name": "DeepMedia" }
                }]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/2.0/files/302"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "type": "file",
                "id": "302",
                "name": "video.bin",
                "size": 26,
                "etag": "1",
                "item_status": "active",
                "parent": { "type": "folder", "id": "301", "name": "DeepMedia" }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/2.0/files/302/content"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("etag", "1")
                    .set_body_bytes(b"pinned offline media payload".to_vec()),
            )
            .mount(&server)
            .await;

        let dir = tempfile::tempdir().unwrap();
        let paths = openboxsync_core::paths::AppPaths::from_root(dir.path().join("state"));
        paths.ensure_dirs().unwrap();
        let mounts = MountTable::from_mount_points(["/"]);
        let box_dir = dir.path().join("Box");
        let work_dir = box_dir.join("Work");
        let archive_dir = box_dir.join("Archive");
        let deep_dir = box_dir.join("Projects/DeepMedia");
        let pinned_dir = paths.root().join("hydration-cache/pinned");
        std::fs::create_dir_all(&pinned_dir).unwrap();
        let pinned_disk_path = pinned_dir.join("deep_video.pin");
        std::fs::write(&pinned_disk_path, b"pinned offline media payload").unwrap();

        let (parent_root, deep_root, archive_root) = {
            let store = StateStore::open_in_app_paths(&paths).unwrap();
            store.set_initialized(true).unwrap();
            store.set_machine_id("roots-rollback-test").unwrap();
            let parent_root = initialize_sync_root(
                &store,
                &mounts,
                "0",
                "Box",
                SyncMode::ActiveTwoWay,
                &box_dir,
                None,
            )
            .unwrap();
            std::fs::create_dir_all(&work_dir).unwrap();
            let notes_path = work_dir.join("notes.txt");
            let notes_bytes = b"clean synced work notes";
            std::fs::write(&notes_path, notes_bytes).unwrap();
            let meta = std::fs::metadata(&notes_path).unwrap();
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos() as i64);
            let now_s = openboxsync_core::db::format_utc(Utc::now());
            for item in [
                TrackedItem {
                    box_id: "100".to_string(),
                    sync_root_id: parent_root.id,
                    parent_box_id: Some("0".to_string()),
                    item_type: ItemType::Folder,
                    rel_path: "Work".to_string(),
                    name: "Work".to_string(),
                    size: 0,
                    sha1: None,
                    etag: Some("1".to_string()),
                    remote_modified_at: None,
                    local_mtime_ns: None,
                    local_dev: None,
                    local_ino: None,
                    sync_state: SyncState::Synced,
                    last_synced_at: Some(now_s.clone()),
                    updated_at: now_s.clone(),
                    remote_name: None,
                },
                TrackedItem {
                    box_id: "101".to_string(),
                    sync_root_id: parent_root.id,
                    parent_box_id: Some("100".to_string()),
                    item_type: ItemType::File,
                    rel_path: "Work/notes.txt".to_string(),
                    name: "notes.txt".to_string(),
                    size: notes_bytes.len() as i64,
                    sha1: None,
                    etag: Some("1".to_string()),
                    remote_modified_at: None,
                    local_mtime_ns: mtime_ns,
                    local_dev: None,
                    local_ino: None,
                    sync_state: SyncState::Synced,
                    last_synced_at: Some(now_s.clone()),
                    updated_at: now_s.clone(),
                    remote_name: None,
                },
                TrackedItem {
                    box_id: "300".to_string(),
                    sync_root_id: parent_root.id,
                    parent_box_id: Some("0".to_string()),
                    item_type: ItemType::Folder,
                    rel_path: "Projects".to_string(),
                    name: "Projects".to_string(),
                    size: 0,
                    sha1: None,
                    etag: Some("1".to_string()),
                    remote_modified_at: None,
                    local_mtime_ns: None,
                    local_dev: None,
                    local_ino: None,
                    sync_state: SyncState::Synced,
                    last_synced_at: Some(now_s.clone()),
                    updated_at: now_s,
                    remote_name: None,
                },
            ] {
                store.upsert_tracked_item(&item).unwrap();
            }

            let archive_root = initialize_sync_root(
                &store,
                &mounts,
                "200",
                "Archive",
                SyncMode::OnlineOnly,
                &archive_dir,
                None,
            )
            .unwrap();
            let deep_root = initialize_sync_root(
                &store,
                &mounts,
                "301",
                "DeepMedia",
                SyncMode::OnlineOnly,
                &deep_dir,
                None,
            )
            .unwrap();
            for (bid, rel) in [("200", "Archive"), ("301", "Projects/DeepMedia")] {
                store
                    .add_exclusion_rule(parent_root.id, ExclusionRuleType::BoxItemId, bid)
                    .unwrap();
                store
                    .add_exclusion_rule(parent_root.id, ExclusionRuleType::RelPath, rel)
                    .unwrap();
            }
            store
                .upsert_pinned_item(&NewPinnedItem {
                    sync_root_id: deep_root.id,
                    box_id: "302".to_string(),
                    item_type: ItemType::File,
                    rel_path: "video.bin".to_string(),
                    pinned_path: Some(pinned_disk_path.to_string_lossy().into_owned()),
                    expected_size: Some(26),
                    expected_sha1: None,
                    expected_etag: Some("1".to_string()),
                    hydrated: true,
                })
                .unwrap();
            (parent_root, deep_root, archive_root)
        };

        let mut env = StartupEnvironment::from_host(paths.clone()).unwrap();
        env.real_user_home =
            openboxsync_core::paths::RealUserHome::from_path(dir.path().join("real-home"));
        env.mount_table = mounts;
        env.machine_id = "roots-rollback-test".to_string();
        let mut cfg = DaemonConfig::new(paths.clone(), env);
        cfg.enable_tray = false;
        cfg.enable_notifications = false;
        cfg.enable_background_update_checks = false;
        cfg.use_live_mount_table = false;
        cfg.low_freq_check_interval = Duration::from_secs(3600);
        cfg.event_poll_fallback_interval = Duration::from_secs(3600);
        cfg.api_base_url = server.uri();
        cfg.upload_base_url = server.uri();
        cfg.auth_override = Some(Arc::new(DummyRootsAuth));

        let handle = start_daemon(cfg).await.unwrap();
        RollbackFixture {
            _server: server,
            _dir: dir,
            paths,
            box_dir,
            parent_root,
            deep_root,
            archive_root,
            pinned_disk_path,
            handle,
        }
    }

    fn assert_nested_children_fully_preserved(fx: &RollbackFixture) {
        let store = StateStore::open_in_app_paths(&fx.paths).unwrap();
        assert!(
            store.get_sync_root(fx.deep_root.id).unwrap().is_some(),
            "first nested child DeepMedia SyncRoot row must survive rollback"
        );
        assert!(
            store.get_sync_root(fx.archive_root.id).unwrap().is_some(),
            "second nested child Archive SyncRoot row must survive rollback"
        );
        let rules = store.list_exclusion_rules(fx.parent_root.id).unwrap();
        for (bid, rel) in [("200", "Archive"), ("301", "Projects/DeepMedia")] {
            assert!(
                rules
                    .iter()
                    .any(|r| r.rule_type == ExclusionRuleType::BoxItemId && r.pattern == bid),
                "parent BoxItemId exclusion '{bid}' must survive rollback"
            );
            assert!(
                rules
                    .iter()
                    .any(|r| r.rule_type == ExclusionRuleType::RelPath && r.pattern == rel),
                "parent RelPath exclusion '{rel}' must survive rollback"
            );
        }
        let pins = store.list_pinned_items_for_root(fx.deep_root.id).unwrap();
        assert_eq!(
            pins.len(),
            1,
            "first nested child pinned_items DB row must survive rollback"
        );
        assert!(
            fx.pinned_disk_path.exists(),
            "first nested child pinned disk payload must survive rollback"
        );
        assert!(
            fx.box_dir.join("Work/notes.txt").exists(),
            "parent local file must remain intact on rollback"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_disk_to_online_only_rollback_preserves_all_nested_children_on_second_unmount_failure(
    ) {
        let fx = setup_two_nested_children_fixture().await;
        let ctrl = Arc::clone(&fx.handle.controller);
        let all_roots = fx.handle.controller.store.list_sync_roots().unwrap();

        let calls = Arc::new(std::sync::Mutex::new(Vec::<i64>::new()));
        let calls_c = Arc::clone(&calls);
        let archive_id = fx.archive_root.id;

        let res = ctrl
            .transition_existing_disk_root_to_online_only_with(
                &fx.parent_root,
                &all_roots,
                move |child_id, _mp| {
                    let calls_inner = Arc::clone(&calls_c);
                    async move {
                        calls_inner.lock().unwrap().push(child_id);
                        if child_id == archive_id {
                            Err((
                                "unmount_failed",
                                "simulated EBUSY on second nested child".to_string(),
                            ))
                        } else {
                            Ok(())
                        }
                    }
                },
            )
            .await;

        assert!(
            matches!(res, Err(("unmount_failed", _))),
            "expected unmount_failed on second nested child, got {res:?}"
        );
        assert_eq!(
            *calls.lock().unwrap(),
            vec![fx.deep_root.id, fx.archive_root.id],
            "unmount pass must visit deepest child first, then shallower child"
        );
        assert_nested_children_fully_preserved(&fx);

        fx.handle.shutdown();
        fx.handle.wait().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_disk_to_online_only_rollback_preserves_all_nested_children_on_dehydrate_failure()
    {
        let fx = setup_two_nested_children_fixture().await;
        let ctrl = Arc::clone(&fx.handle.controller);
        let all_roots = fx.handle.controller.store.list_sync_roots().unwrap();

        let unmount_count = Arc::new(AtomicUsize::new(0));
        let unmount_count_c = Arc::clone(&unmount_count);
        let concurrent_dirty = fx.box_dir.join("Work/concurrent_unsynced.txt");
        let concurrent_dirty_c = concurrent_dirty.clone();

        let res = ctrl
            .transition_existing_disk_root_to_online_only_with(
                &fx.parent_root,
                &all_roots,
                move |_child_id, _mp| {
                    let count_inner = Arc::clone(&unmount_count_c);
                    let dirty_path = concurrent_dirty_c.clone();
                    async move {
                        let n = count_inner.fetch_add(1, Ordering::SeqCst) + 1;
                        if n == 2 {
                            // Simulate a concurrent local edit landing after the initial pre-check
                            // and after nested unmounts complete, forcing dehydration to abort.
                            std::fs::write(&dirty_path, b"do not lose nested children").unwrap();
                        }
                        Ok(())
                    }
                },
            )
            .await;

        assert!(
            matches!(res, Err(("mode_switch_failed", ref msg)) if msg.contains("concurrent_unsynced.txt")),
            "expected dehydration failure naming concurrent dirty file, got {res:?}"
        );
        assert_eq!(unmount_count.load(Ordering::SeqCst), 2);
        assert!(concurrent_dirty.exists());
        assert_nested_children_fully_preserved(&fx);

        fx.handle.shutdown();
        fx.handle.wait().await;
    }
}
