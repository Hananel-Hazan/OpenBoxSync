use super::{ipc_err, SubtreeRootOutcome};
use crate::daemon::badges::{
    match_path_to_sync_root, paths_equal_canon_or_lex, resolve_remote_entry_by_rel_path,
};
use crate::daemon::*;

impl DaemonController {
    pub(super) async fn ipc_get_hydration_status(&self) -> IpcResponse {
        match self.get_hydration_status().await {
            Ok(dto) => IpcResponse::Ok(IpcPayload::HydrationStatus(dto)),
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_update_hydration_settings(
        &self,
        max_cache_bytes: u64,
        idle_evict_secs: u64,
        thumbnailer_guard_bytes: Option<u64>,
    ) -> IpcResponse {
        match self
            .update_hydration_settings(max_cache_bytes, idle_evict_secs, thumbnailer_guard_bytes)
            .await
        {
            Ok(dto) => IpcResponse::Ok(IpcPayload::HydrationStatus(dto)),
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_move_hydration_cache(&self, new_cache_dir: &str) -> IpcResponse {
        match self.move_hydration_cache(new_cache_dir).await {
            Ok(dto) => IpcResponse::Ok(IpcPayload::HydrationStatus(dto)),
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_empty_hydration_cache(&self) -> IpcResponse {
        match self.empty_hydration_cache().await {
            Ok((evicted_blocks, evicted_bytes, hydration)) => {
                IpcResponse::Ok(IpcPayload::HydrationCacheEmptied {
                    evicted_blocks,
                    evicted_bytes,
                    hydration,
                })
            }
            Err(err) => ipc_err(err),
        }
    }

    pub(in crate::daemon) async fn get_hydration_status(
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

    pub(in crate::daemon) async fn update_hydration_settings(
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

    pub(in crate::daemon) async fn move_hydration_cache(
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

    pub(in crate::daemon) async fn empty_hydration_cache(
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

    pub(in crate::daemon) async fn make_subtree_online_only(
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

        self.ensure_folder_not_waiting(parent_root.id)?;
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
        let store_c = Arc::clone(&self.store);
        let fid_c = box_folder_id.clone();
        let name_c = folder_name.clone();
        let target_c = target_dir.clone();
        let init_res = tokio::task::spawn_blocking(move || {
            openboxsync_core::startup::initialize_sync_root(
                &store_c,
                &mount_table,
                &fid_c,
                &name_c,
                SyncMode::OnlineOnly,
                &target_c,
                None,
            )
        })
        .await
        .map_err(|e| ("root_init_failed", e.to_string()))?;
        let child_root = match init_res {
            Ok(root) => root,
            Err(e) => {
                let store_rb = Arc::clone(&self.store);
                let parent_id = parent_root.id;
                let rel_rb = rel_path.clone();
                let fid_rb = box_folder_id.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    if !had_rel_path_rule {
                        let _ = store_rb.remove_exclusion_rule_by_key(
                            parent_id,
                            ExclusionRuleType::RelPath,
                            &rel_rb,
                        );
                    }
                    if !had_box_id_rule {
                        let _ = store_rb.remove_exclusion_rule_by_key(
                            parent_id,
                            ExclusionRuleType::BoxItemId,
                            &fid_rb,
                        );
                    }
                })
                .await;
                self.sync_watcher_root_watch_subtree_async(parent_root.id, &rel_path)
                    .await;
                return Err(("root_init_failed", e.to_string()));
            }
        };

        // Record the new carved-out OnlineOnly path in parent's lexical `skip_paths` (zero disk walk).
        self.sync_watcher_root_unwatch_async(parent_root.id).await;
        if let Err(e) = self.sync_online_only_mounts().await {
            let _ = self.mount_manager.unmount_root(child_root.id).await;
            let store_rb = Arc::clone(&self.store);
            let child_id = child_root.id;
            let parent_id = parent_root.id;
            let target_rb = target_dir.clone();
            let rel_rb = rel_path.clone();
            let fid_rb = box_folder_id.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = store_rb.deselect_sync_root(child_id);
                let _ = openboxsync_core::platform::remove_file_with_lock_retry(
                    &target_rb.join(ROOT_MARKER_FILENAME),
                );
                let _ = openboxsync_core::platform::remove_file_with_lock_retry(
                    &target_rb.join(LEGACY_ROOT_MARKER_FILENAME),
                );
                if !had_rel_path_rule {
                    let _ = store_rb.remove_exclusion_rule_by_key(
                        parent_id,
                        ExclusionRuleType::RelPath,
                        &rel_rb,
                    );
                }
                if !had_box_id_rule {
                    let _ = store_rb.remove_exclusion_rule_by_key(
                        parent_id,
                        ExclusionRuleType::BoxItemId,
                        &fid_rb,
                    );
                }
            })
            .await;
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

    pub(in crate::daemon) async fn restore_subtree_local(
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

        self.ensure_folder_not_waiting(child_root.id)?;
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
            let _ = openboxsync_core::platform::remove_file_with_lock_retry(
                &child_eff_rm.join(ROOT_MARKER_FILENAME),
            );
            let _ = openboxsync_core::platform::remove_file_with_lock_retry(
                &child_eff_rm.join(LEGACY_ROOT_MARKER_FILENAME),
            );
        })
        .await;

        // 4. Remove carved-out child `SyncRoot` row + remove parent `ExclusionRule`s.
        let store_c = Arc::clone(&self.store);
        let child_id = child_root.id;
        let parent_id = parent_root.id;
        let child_box_id = child_root.box_folder_id.clone();
        let rel_in_parent_c = rel_in_parent.clone();
        tokio::task::spawn_blocking(move || {
            store_c
                .deselect_sync_root(child_id)
                .map_err(|e| ("db_error", e.to_string()))?;
            let parent_exclusions = store_c
                .list_exclusion_rules(parent_id)
                .map_err(|e| ("db_error", e.to_string()))?;
            for ex in parent_exclusions {
                let matches_id =
                    ex.rule_type == ExclusionRuleType::BoxItemId && ex.pattern == child_box_id;
                let matches_rel = ex.rule_type == ExclusionRuleType::RelPath
                    && normalize_rel_path(&ex.pattern) == rel_in_parent_c;
                if matches_id || matches_rel {
                    let _ = store_c.remove_exclusion_rule(ex.id);
                }
            }
            Ok::<(), (&'static str, String)>(())
        })
        .await
        .map_err(|e| ("db_error", e.to_string()))??;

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

    pub(in crate::daemon) async fn rename_online_only_root(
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
        self.ensure_folder_not_waiting(root.id)?;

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

    pub(in crate::daemon) fn validate_online_only_rename_destination(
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
}

pub(in crate::daemon) fn validate_folder_basename(
    raw: &str,
) -> Result<String, (&'static str, String)> {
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
