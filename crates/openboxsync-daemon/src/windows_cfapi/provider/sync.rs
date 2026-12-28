//! Placeholder population, startup/idle reconciliation, remote event sync, ignore-rule refresh,
//! and offline-move replay for [`CfApiSyncRootProvider`].

#![cfg(windows)]

use super::super::ffi::{self, CfPlaceholderEntrySpec};
use super::{
    box_entry_modified_ns, is_internal_root_control_file, is_rel_pinned_in_sets,
    CfApiSyncRootProvider,
};
use openboxsync_core::box_api::{BoxApiError, BoxEvent};
use openboxsync_core::db::ItemType;
use openboxsync_core::ignore::{IgnoreFilter, BOXIGNORE_FILENAME};
use openboxsync_core::platform::to_os_fs_path;
use openboxsync_core::virtual_fs::{
    is_windows_atomic_temp_filename, join_rel, normalize_rel, reconcile_placeholder_on_startup,
    split_parent_and_name, CfFileIdentity, CfItemKind, CfPlaceholderPinState, NodeBacking,
    PlaceholderReconcileDecision, VIRTUAL_ROOT_NODE_ID,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

impl CfApiSyncRootProvider {
    /// Replays clean placeholder renames/moves recorded while Box was unreachable.
    pub async fn replay_pending_offline_moves(&self) {
        let queued = self.pending_offline_moves.take_all();
        if queued.is_empty() {
            return;
        }
        let mut retry_later = Vec::new();
        for mv in queued {
            let parent_arg = mv.move_parent.then_some(mv.target_parent_box_id.as_str());
            let res = match mv.kind {
                CfItemKind::File => {
                    self.client
                        .move_or_rename_file(
                            &mv.box_id,
                            parent_arg,
                            Some(&mv.target_name),
                            mv.etag.as_deref(),
                        )
                        .await
                }
                CfItemKind::Folder => {
                    self.client
                        .move_or_rename_folder(
                            &mv.box_id,
                            parent_arg,
                            Some(&mv.target_name),
                            mv.etag.as_deref(),
                        )
                        .await
                }
            };
            match res {
                Ok(updated) => {
                    let mod_ns = box_entry_modified_ns(&updated);
                    let sz = updated.size.unwrap_or(mv.size);
                    let content_modified_at = updated
                        .effective_modified_at()
                        .map(str::to_string)
                        .or_else(|| mv.content_modified_at.clone());
                    let ident = CfFileIdentity {
                        sync_root_id: self.root.id,
                        kind: mv.kind,
                        box_id: updated.id.clone(),
                        parent_box_id: mv.target_parent_box_id.clone(),
                        rel_path: mv.target_rel.clone(),
                        size: sz,
                        etag: updated.etag.clone(),
                        sha1: updated.sha1.clone().or_else(|| mv.sha1.clone()),
                        content_modified_at: content_modified_at.clone(),
                    };
                    let encoded = ident.encode();
                    let full = self.local_path_for_rel(&mv.target_rel);
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = ffi::update_placeholder_metadata(&full, &encoded, sz, mod_ns, true);
                    })
                    .await;
                    let (dst_parent_rel, leaf_name) = split_parent_and_name(&mv.target_rel);
                    let mut meta = self.core.meta.lock().await;
                    let parent_ino = meta
                        .by_box_id
                        .get(&mv.target_parent_box_id)
                        .copied()
                        .or_else(|| {
                            meta.by_rel_path
                                .get(&normalize_rel(dst_parent_rel))
                                .copied()
                        })
                        .unwrap_or(VIRTUAL_ROOT_NODE_ID);
                    let backing = match mv.kind {
                        CfItemKind::File => NodeBacking::RemoteFile {
                            box_id: updated.id.clone(),
                            parent_box_id: mv.target_parent_box_id.clone(),
                            size: sz,
                            sha1: ident.sha1,
                            etag: updated.etag,
                            content_modified_at,
                            modified_ns: mod_ns,
                        },
                        CfItemKind::Folder => NodeBacking::RemoteFolder {
                            box_id: updated.id.clone(),
                            etag: updated.etag,
                            modified_ns: mod_ns,
                        },
                    };
                    if let Some(src_ino) = meta.by_box_id.get(&mv.box_id).copied() {
                        let prev_rel = meta
                            .get(src_ino)
                            .map(|n| n.rel_path.clone())
                            .unwrap_or_default();
                        meta.rebind_inode_on_rename(
                            src_ino,
                            parent_ino,
                            leaf_name.to_string(),
                            mv.target_rel.clone(),
                            backing,
                        );
                        if mv.kind == CfItemKind::Folder
                            && !prev_rel.is_empty()
                            && prev_rel != mv.target_rel
                        {
                            meta.rewrite_descendant_paths(&prev_rel, &mv.target_rel);
                        }
                    } else {
                        meta.upsert_node(
                            parent_ino,
                            leaf_name.to_string(),
                            mv.target_rel.clone(),
                            backing,
                        );
                    }
                    drop(meta);
                    self.refresh_overlay();
                }
                Err(BoxApiError::NotFound(_) | BoxApiError::Forbidden { .. }) => {
                    tracing::warn!(
                        root_id = self.root.id,
                        box_id = %mv.box_id,
                        target = %mv.target_rel,
                        "dropping permanently rejected Windows CfApi offline move"
                    );
                }
                Err(err) => {
                    tracing::debug!(
                        root_id = self.root.id,
                        box_id = %mv.box_id,
                        target = %mv.target_rel,
                        error = %err,
                        "Windows CfApi offline move still waiting for Box"
                    );
                    retry_later.push(mv);
                }
            }
        }
        self.pending_offline_moves.requeue_front(retry_later);
    }

    /// Populates top-level `0 B` placeholders directly inside the sync root directory and populates
    /// [`VirtualFsCore::meta`] so Explorer and `read_dir` see cloud items immediately without
    /// downloading any file bodies.
    pub async fn populate_root_placeholders(&self) {
        match self
            .fetch_and_cache_folder_specs("", &self.root.box_folder_id)
            .await
        {
            Ok(specs) => {
                let base_dir = self.mountpoint.clone();
                let res = tokio::task::spawn_blocking(move || {
                    ffi::create_placeholders(&base_dir, &specs)
                })
                .await;
                if let Ok(Err(err)) = res {
                    tracing::debug!(
                        root_id = self.root.id,
                        error = %err,
                        "initial CfCreatePlaceholders on sync root reported error"
                    );
                }
            }
            Err(err) => {
                tracing::debug!(
                    root_id = self.root.id,
                    error = %err,
                    "initial remote folder listing for CfApi root skipped"
                );
            }
        }
    }

    /// Reconciles on-disk placeholders against SQLite `dirty_staging_files` and `pinned_online_items`
    /// on daemon startup (recovering safely from crashes or unclean reboots without ever dehydrating
    /// or dropping unsynced local edits).
    pub async fn reconcile_startup_placeholders(self: &Arc<Self>) {
        let mountpoint = self.mountpoint.clone();
        let store = Arc::clone(&self.store);
        let root_id = self.root.id;
        let idle_evict_secs = self.hydration.settings().await.idle_evict_secs;
        let ignore = self.current_ignore_filter();
        let provider_for_check = Arc::clone(self);

        let (new_local_dirs, to_stage_and_upload) = tokio::task::spawn_blocking(move || {
            let dirty_rows = store
                .list_dirty_staging_for_root(root_id)
                .unwrap_or_default();
            let dirty_rels: HashSet<String> = dirty_rows
                .iter()
                .map(|r| normalize_rel(&r.rel_path).to_lowercase())
                .collect();
            let pinned_rows = store
                .list_pinned_items_for_root(root_id)
                .unwrap_or_default();
            let pinned_rels: HashSet<String> = pinned_rows
                .iter()
                .map(|r| normalize_rel(&r.rel_path).to_lowercase())
                .collect();
            let pinned_folder_prefixes: Vec<String> = pinned_rows
                .iter()
                .filter(|r| r.item_type == ItemType::Folder)
                .map(|r| normalize_rel(&r.rel_path).to_lowercase())
                .collect();

            let mut local_dirs: Vec<String> = Vec::new();
            let mut dirty_candidates: Vec<(PathBuf, String, Option<CfFileIdentity>)> = Vec::new();
            let mut stack: Vec<(PathBuf, String)> = vec![(mountpoint, String::new())];
            let now = SystemTime::now();

            while let Some((dir, dir_rel)) = stack.pop() {
                let Ok(rd) = fs::read_dir(to_os_fs_path(&dir)) else {
                    continue;
                };
                for entry in rd.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let full = entry.path();
                    let rel = join_rel(&dir_rel, &name);
                    if is_internal_root_control_file(&rel) || is_windows_atomic_temp_filename(&name)
                    {
                        continue;
                    }
                    let Ok(snap) = ffi::query_placeholder_snapshot(&full, &rel) else {
                        continue;
                    };
                    if snap.is_dir {
                        if ignore.should_ignore_local(&rel, true) {
                            continue;
                        }
                        if !snap.is_placeholder {
                            local_dirs.push(rel.clone());
                            stack.push((full, rel));
                        } else if ffi::is_dir_placeholder_populated(&full).unwrap_or(false) {
                            stack.push((full, rel));
                        }
                        continue;
                    }
                    if ignore.should_ignore_local(&rel, false) {
                        continue;
                    }

                    let rel_lc = normalize_rel(&rel).to_lowercase();
                    let has_dirty = dirty_rels.contains(&rel_lc);
                    let is_pinned =
                        is_rel_pinned_in_sets(&rel_lc, &pinned_rels, &pinned_folder_prefixes);
                    let file_meta = fs::metadata(to_os_fs_path(&full)).ok();
                    let file_len = file_meta.as_ref().map(|m| m.len()).unwrap_or(0);
                    let idle_expired = idle_evict_secs > 0
                        && file_meta
                            .as_ref()
                            .and_then(|m| m.accessed().or_else(|_| m.modified()).ok())
                            .and_then(|t| now.duration_since(t).ok())
                            .is_some_and(|age| age.as_secs() >= idle_evict_secs);

                    match reconcile_placeholder_on_startup(
                        &snap,
                        has_dirty,
                        is_pinned,
                        idle_expired,
                    ) {
                        PlaceholderReconcileDecision::PreserveAndQueueDirtyUpload => {
                            let is_dehydrated_unmodified = snap.is_placeholder
                                && snap.on_disk_data_size == 0
                                && snap.modified_data_size == 0
                                && file_len > 0;
                            let is_offline_mv = snap.is_placeholder
                                && snap.modified_data_size == 0
                                && provider_for_check
                                    .is_pending_offline_move_for(&rel, snap.identity.as_ref());
                            if !has_dirty && !is_dehydrated_unmodified && !is_offline_mv {
                                dirty_candidates.push((full, rel, snap.identity));
                            }
                        }
                        PlaceholderReconcileDecision::EnsurePinnedHydrated => {
                            if snap.is_placeholder && snap.on_disk_data_size == 0 {
                                if let Err(err) = ffi::set_pin_state(&full, true, false) {
                                    tracing::warn!(
                                        root_id,
                                        rel_path = %rel,
                                        error = %err,
                                        "CfSetPinState(Pinned) failed during startup reconciliation"
                                    );
                                }
                            }
                        }
                        PlaceholderReconcileDecision::EligibleForIdleDehydration => {
                            if let Err(err) = ffi::dehydrate_placeholder(&full) {
                                tracing::debug!(
                                    root_id,
                                    rel_path = %rel,
                                    error = %err,
                                    "CfDehydratePlaceholder skipped during startup reconciliation"
                                );
                            }
                        }
                        PlaceholderReconcileDecision::HealthyInSync => {}
                    }
                }
            }
            local_dirs.sort_by_key(|d| d.matches('/').count());
            (local_dirs, dirty_candidates)
        })
        .await
        .unwrap_or_default();

        for dir_rel in new_local_dirs {
            let _ = self.ensure_remote_folder_chain(&dir_rel).await;
        }
        for (full_path, rel_path, identity_opt) in to_stage_and_upload {
            self.stage_local_file_for_upload(&full_path, &rel_path, identity_opt, None)
                .await;
        }
    }

    /// Retries syncing any non-placeholder local folders/files created while offline (walking
    /// strictly already-populated directories so unpopulated folders never trigger
    /// `FETCH_PLACEHOLDERS`).
    pub async fn retry_untracked_local_entries(self: &Arc<Self>) {
        let mountpoint = self.mountpoint.clone();
        let store = Arc::clone(&self.store);
        let root_id = self.root.id;
        let ignore = self.current_ignore_filter();

        let (local_dirs, local_files) = tokio::task::spawn_blocking(move || {
            let dirty_rels: HashSet<String> = store
                .list_dirty_staging_for_root(root_id)
                .unwrap_or_default()
                .into_iter()
                .map(|r| normalize_rel(&r.rel_path).to_lowercase())
                .collect();

            let mut dirs_out = Vec::new();
            let mut files_out = Vec::new();
            let mut stack = vec![(mountpoint, String::new())];
            while let Some((dir, dir_rel)) = stack.pop() {
                let Ok(rd) = fs::read_dir(to_os_fs_path(&dir)) else {
                    continue;
                };
                for entry in rd.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let full = entry.path();
                    let rel = join_rel(&dir_rel, &name);
                    if is_internal_root_control_file(&rel) || is_windows_atomic_temp_filename(&name)
                    {
                        continue;
                    }
                    let Ok(snap) = ffi::query_placeholder_snapshot(&full, &rel) else {
                        continue;
                    };
                    if snap.is_dir {
                        if ignore.should_ignore_local(&rel, true) {
                            continue;
                        }
                        if !snap.is_placeholder {
                            dirs_out.push(rel.clone());
                            stack.push((full, rel));
                        } else if ffi::is_dir_placeholder_populated(&full).unwrap_or(false) {
                            stack.push((full, rel));
                        }
                    } else if !snap.is_placeholder
                        && !ignore.should_ignore_local(&rel, false)
                        && !dirty_rels.contains(&normalize_rel(&rel).to_lowercase())
                    {
                        files_out.push((full, rel));
                    }
                }
            }
            dirs_out.sort_by_key(|d| d.matches('/').count());
            (dirs_out, files_out)
        })
        .await
        .unwrap_or_default();

        for dir_rel in local_dirs {
            let _ = self.ensure_remote_folder_chain(&dir_rel).await;
        }
        for (full, rel) in local_files {
            self.stage_local_file_for_upload(&full, &rel, None, None)
                .await;
        }
    }

    /// Periodic idle dehydration pass aligned with `HydrationSettings.idle_evict_secs` returning
    /// closed, clean, unpinned, in-sync hydrated placeholders back to `0 B` on disk.
    pub async fn dehydrate_idle_clean_placeholders(&self) {
        let idle_secs = self.hydration.settings().await.idle_evict_secs;
        if idle_secs == 0 {
            return;
        }
        let mountpoint = self.mountpoint.clone();
        let store = Arc::clone(&self.store);
        let root_id = self.root.id;

        let _ = tokio::task::spawn_blocking(move || {
            let dirty_rels: HashSet<String> = store
                .list_dirty_staging_for_root(root_id)
                .unwrap_or_default()
                .into_iter()
                .map(|r| normalize_rel(&r.rel_path).to_lowercase())
                .collect();
            let pinned_rows = store
                .list_pinned_items_for_root(root_id)
                .unwrap_or_default();
            let pinned_rels: HashSet<String> = pinned_rows
                .iter()
                .map(|r| normalize_rel(&r.rel_path).to_lowercase())
                .collect();
            let pinned_folder_prefixes: Vec<String> = pinned_rows
                .iter()
                .filter(|r| r.item_type == ItemType::Folder)
                .map(|r| normalize_rel(&r.rel_path).to_lowercase())
                .collect();

            let now = SystemTime::now();
            let mut stack = vec![(mountpoint, String::new())];
            while let Some((dir, dir_rel)) = stack.pop() {
                let Ok(rd) = fs::read_dir(to_os_fs_path(&dir)) else {
                    continue;
                };
                for entry in rd.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let full = entry.path();
                    let rel = join_rel(&dir_rel, &name);
                    if is_internal_root_control_file(&rel) || is_windows_atomic_temp_filename(&name)
                    {
                        continue;
                    }
                    let Ok(snap) = ffi::query_placeholder_snapshot(&full, &rel) else {
                        continue;
                    };
                    if snap.is_dir {
                        if !snap.is_placeholder
                            || ffi::is_dir_placeholder_populated(&full).unwrap_or(false)
                        {
                            stack.push((full, rel));
                        }
                        continue;
                    }
                    let rel_lc = normalize_rel(&rel).to_lowercase();
                    let has_dirty = dirty_rels.contains(&rel_lc);
                    let is_pinned =
                        is_rel_pinned_in_sets(&rel_lc, &pinned_rels, &pinned_folder_prefixes);
                    let idle_expired = fs::metadata(to_os_fs_path(&full))
                        .and_then(|m| m.accessed().or_else(|_| m.modified()))
                        .ok()
                        .and_then(|t| now.duration_since(t).ok())
                        .is_some_and(|age| age.as_secs() >= idle_secs);
                    if reconcile_placeholder_on_startup(&snap, has_dirty, is_pinned, idle_expired)
                        == PlaceholderReconcileDecision::EligibleForIdleDehydration
                    {
                        match ffi::dehydrate_placeholder(&full) {
                            Ok(()) => ffi::notify_explorer_path_changed(&full, false),
                            Err(err) => {
                                tracing::debug!(
                                    root_id,
                                    rel_path = %rel,
                                    error = %err,
                                    "CfDehydratePlaceholder skipped during idle sweep"
                                );
                            }
                        }
                    }
                }
            }
        })
        .await;
    }

    pub(crate) async fn fetch_and_cache_folder_specs(
        &self,
        folder_rel: &str,
        box_folder_id: &str,
    ) -> Result<Vec<CfPlaceholderEntrySpec>, String> {
        let entries = self
            .client
            .list_all_folder_items(box_folder_id)
            .await
            .map_err(|e| e.to_string())?;
        let ignore = self.current_ignore_filter();
        let norm_folder_rel = normalize_rel(folder_rel);

        let mut meta = self.core.meta.lock().await;
        let parent_ino = meta
            .by_box_id
            .get(box_folder_id)
            .copied()
            .or_else(|| meta.by_rel_path.get(&norm_folder_rel).copied())
            .unwrap_or(VIRTUAL_ROOT_NODE_ID);

        let mut child_inos = Vec::new();
        let mut specs = Vec::new();

        for entry in entries {
            let is_dir = entry.item_type == "folder";
            let child_rel = join_rel(&norm_folder_rel, &entry.name);
            if ignore.should_ignore_remote(&entry.id, &entry.item_type, &child_rel, &entry.name) {
                continue;
            }
            let modified_ns = box_entry_modified_ns(&entry);
            let (backing, identity) = if is_dir {
                let backing = NodeBacking::RemoteFolder {
                    box_id: entry.id.clone(),
                    etag: entry.etag.clone(),
                    modified_ns,
                };
                let ident = CfFileIdentity::folder(
                    self.root.id,
                    &entry.id,
                    box_folder_id,
                    &child_rel,
                    entry.etag.clone(),
                );
                (backing, ident)
            } else {
                let size = entry.size.unwrap_or(0);
                let content_mod = entry.effective_modified_at().map(str::to_string);
                let backing = NodeBacking::RemoteFile {
                    box_id: entry.id.clone(),
                    parent_box_id: box_folder_id.to_string(),
                    size,
                    sha1: entry.sha1.clone(),
                    etag: entry.etag.clone(),
                    content_modified_at: content_mod.clone(),
                    modified_ns,
                };
                let ident = CfFileIdentity::file(
                    self.root.id,
                    &entry.id,
                    box_folder_id,
                    &child_rel,
                    size,
                    entry.etag.clone(),
                    entry.sha1.clone(),
                    content_mod,
                );
                (backing, ident)
            };

            child_inos.push(meta.upsert_node_deferring_eviction(
                parent_ino,
                entry.name.clone(),
                child_rel,
                backing,
            ));
            specs.push(CfPlaceholderEntrySpec {
                relative_name: entry.name,
                is_dir,
                size: if is_dir { 0 } else { entry.size.unwrap_or(0) },
                modified_ns,
                identity_bytes: identity.encode(),
            });
        }

        let _ = meta.commit_folder_listing(parent_ino, child_inos);
        Ok(specs)
    }

    async fn sync_folder_placeholders_on_disk(
        self: &Arc<Self>,
        folder_rel: &str,
        box_folder_id: &str,
    ) {
        let norm_folder = normalize_rel(folder_rel);
        let folder_disk = self.local_path_for_rel(&norm_folder);
        if !norm_folder.is_empty() {
            let disk_check = folder_disk.clone();
            let rel_check = norm_folder.clone();
            let populated = tokio::task::spawn_blocking(move || {
                ffi::query_placeholder_snapshot(&disk_check, &rel_check)
                    .map(|s| {
                        s.is_dir
                            && (!s.is_placeholder
                                || ffi::is_dir_placeholder_populated(&disk_check).unwrap_or(false))
                    })
                    .unwrap_or(false)
            })
            .await
            .unwrap_or(false);
            if !populated {
                return;
            }
        }

        let specs = match self
            .fetch_and_cache_folder_specs(&norm_folder, box_folder_id)
            .await
        {
            Ok(s) => s,
            Err(err) => {
                tracing::debug!(
                    root_id = self.root.id,
                    folder_id = %box_folder_id,
                    error = %err,
                    "CfApi folder placeholder sync skipped after listing error"
                );
                return;
            }
        };

        let store = Arc::clone(&self.store);
        let provider_c = Arc::clone(self);
        let root_id = self.root.id;
        let _ = tokio::task::spawn_blocking(move || {
            let dirty_rels: HashSet<String> = store
                .list_dirty_staging_for_root(root_id)
                .unwrap_or_default()
                .into_iter()
                .map(|r| normalize_rel(&r.rel_path).to_lowercase())
                .collect();

            let mut remote_by_name_lc: HashMap<String, &CfPlaceholderEntrySpec> =
                HashMap::with_capacity(specs.len());
            for spec in &specs {
                remote_by_name_lc.insert(spec.relative_name.to_lowercase(), spec);
            }

            let mut existing_names_lc: HashSet<String> = HashSet::new();
            if let Ok(rd) = fs::read_dir(to_os_fs_path(&folder_disk)) {
                for entry in rd.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let name_lc = name.to_lowercase();
                    let full = entry.path();
                    let rel = join_rel(&norm_folder, &name);
                    if is_internal_root_control_file(&rel) || is_windows_atomic_temp_filename(&name)
                    {
                        continue;
                    }
                    existing_names_lc.insert(name_lc.clone());
                    let rel_lc = normalize_rel(&rel).to_lowercase();
                    if dirty_rels.contains(&rel_lc) {
                        continue;
                    }
                    let Ok(snap) = ffi::query_placeholder_snapshot(&full, &rel) else {
                        continue;
                    };
                    if !snap.is_placeholder || !snap.in_sync || snap.modified_data_size > 0 {
                        continue;
                    }
                    match remote_by_name_lc.get(&name_lc) {
                        None => {
                            // Suppress `NOTIFY_DELETE` / `NOTIFY_DELETE_COMPLETION` so mirroring a
                            // remote Box deletion never echoes back a duplicate Box delete.
                            let bid = snap.identity.as_ref().map(|i| i.box_id.as_str());
                            provider_c.suppress_internal_delete(&rel, bid);
                            let rm_res = if snap.is_dir {
                                fs::remove_dir(to_os_fs_path(&full))
                            } else {
                                fs::remove_file(to_os_fs_path(&full))
                            };
                            if let Err(err) = rm_res {
                                tracing::debug!(
                                    root_id,
                                    rel_path = %rel,
                                    error = %err,
                                    "could not remove remotely-deleted CfApi placeholder"
                                );
                            } else {
                                ffi::notify_explorer_path_changed(&folder_disk, true);
                            }
                        }
                        Some(spec) => {
                            let new_ident = CfFileIdentity::decode(&spec.identity_bytes);
                            let metadata_changed = snap.identity != new_ident;
                            if metadata_changed {
                                let was_pinned_file =
                                    !spec.is_dir && snap.pin_state == CfPlaceholderPinState::Pinned;
                                if was_pinned_file {
                                    // Unpin before superseding so stale hydrated bytes are replaced
                                    // rather than marked IN_SYNC with old content on disk, then
                                    // restore the pin and re-hydrate the updated remote version.
                                    if let Err(err) = ffi::set_pin_state(&full, false, false) {
                                        tracing::warn!(
                                            root_id,
                                            rel_path = %rel,
                                            error = %err,
                                            "CfSetPinState(Unpinned) failed before remote pinned update"
                                        );
                                    } else if let Err(err) = ffi::create_or_supersede_placeholders(
                                        &folder_disk,
                                        std::slice::from_ref(*spec),
                                    ) {
                                        tracing::warn!(
                                            root_id,
                                            rel_path = %rel,
                                            error = %err,
                                            "CfCreatePlaceholders(SUPERSEDE) failed during remote pinned update"
                                        );
                                        let _ = ffi::set_pin_state(&full, true, false);
                                    } else {
                                        if let Err(err) = ffi::set_pin_state(&full, true, false) {
                                            tracing::warn!(
                                                root_id,
                                                rel_path = %rel,
                                                error = %err,
                                                "CfSetPinState(Pinned) failed after remote pinned update"
                                            );
                                        }
                                        if let Err(err) = ffi::hydrate_placeholder(&full) {
                                            tracing::warn!(
                                                root_id,
                                                rel_path = %rel,
                                                error = %err,
                                                "CfHydratePlaceholder failed after remote pinned update"
                                            );
                                        }
                                        ffi::notify_explorer_path_changed(&full, false);
                                    }
                                    continue;
                                }
                                let should_supersede = !spec.is_dir || snap.is_dir != spec.is_dir;
                                let superseded = should_supersede
                                    && ffi::create_or_supersede_placeholders(
                                        &folder_disk,
                                        std::slice::from_ref(*spec),
                                    )
                                    .is_ok();
                                if superseded {
                                    ffi::notify_explorer_path_changed(&full, spec.is_dir);
                                } else if !spec.is_dir && snap.on_disk_data_size > 0 {
                                    // Never stamp `MARK_IN_SYNC` onto stale hydrated bytes!
                                    // Atomically dehydrate + update under an exclusive oplock, or
                                    // defer until the file is closed.
                                    match ffi::update_and_dehydrate_placeholder(
                                        &full,
                                        &spec.identity_bytes,
                                        spec.size,
                                        spec.modified_ns,
                                    ) {
                                        Ok(()) => {
                                            ffi::notify_explorer_path_changed(&full, false);
                                        }
                                        Err(err) => {
                                            tracing::debug!(
                                                root_id,
                                                rel_path = %rel,
                                                error = %err,
                                                "deferring remote update of hydrated in-use placeholder to avoid marking stale bytes IN_SYNC"
                                            );
                                        }
                                    }
                                } else if let Err(err) = ffi::update_placeholder_metadata(
                                    &full,
                                    &spec.identity_bytes,
                                    spec.size,
                                    spec.modified_ns,
                                    true,
                                ) {
                                    tracing::warn!(
                                        root_id,
                                        rel_path = %rel,
                                        error = %err,
                                        "CfUpdatePlaceholder failed during remote event sync"
                                    );
                                } else {
                                    ffi::notify_explorer_path_changed(&full, spec.is_dir);
                                }
                            }
                        }
                    }
                }
            }

            let to_create: Vec<CfPlaceholderEntrySpec> = specs
                .iter()
                .filter(|spec| {
                    let name_lc = spec.relative_name.to_lowercase();
                    let rel = join_rel(&norm_folder, &spec.relative_name);
                    let rel_lc = normalize_rel(&rel).to_lowercase();
                    !existing_names_lc.contains(&name_lc) && !dirty_rels.contains(&rel_lc)
                })
                .cloned()
                .collect();
            if !to_create.is_empty() {
                if let Err(err) = ffi::create_placeholders(&folder_disk, &to_create) {
                    tracing::warn!(
                        root_id,
                        folder = %norm_folder,
                        error = %err,
                        "CfCreatePlaceholders failed during remote event sync"
                    );
                } else {
                    ffi::notify_explorer_path_changed(&folder_disk, true);
                }
            }
        })
        .await;
    }

    pub async fn apply_box_events(self: &Arc<Self>, events: &[BoxEvent], full_invalidation: bool) {
        if full_invalidation {
            let known_folders: Vec<(String, String)> = {
                let meta = self.core.meta.lock().await;
                meta.inodes
                    .values()
                    .filter_map(|r| match &r.backing {
                        NodeBacking::RemoteFolder { box_id, .. }
                            if !r.unlinked && !r.rel_path.is_empty() =>
                        {
                            Some((r.rel_path.clone(), box_id.clone()))
                        }
                        _ => None,
                    })
                    .collect()
            };
            let _ = self.core.invalidate_all_dirs().await;
            self.sync_folder_placeholders_on_disk("", &self.root.box_folder_id)
                .await;
            for (rel, box_id) in known_folders {
                self.sync_folder_placeholders_on_disk(&rel, &box_id).await;
            }
            return;
        }

        let mut affected_parents: HashSet<String> = HashSet::new();
        for ev in events {
            if let Some(ref src) = ev.source {
                if let Some(ref parent) = src.parent {
                    affected_parents.insert(parent.id.clone());
                }
                if src.item_type == "file" {
                    self.hydration
                        .invalidate_file_blocks_except_etag(&src.id, src.etag.as_deref());
                }
            }
        }

        let folders_to_sync: Vec<(String, String)> = {
            let meta = self.core.meta.lock().await;
            let mut out = Vec::new();
            for pid in &affected_parents {
                if pid == &self.root.box_folder_id {
                    out.push((String::new(), pid.clone()));
                } else if let Some(&ino) = meta.by_box_id.get(pid) {
                    if let Some(rec) = meta.get(ino).filter(|r| !r.unlinked && r.is_dir()) {
                        out.push((rec.rel_path.clone(), pid.clone()));
                    }
                }
            }
            out
        };

        for pid in &affected_parents {
            let _ = self.core.invalidate_folder_by_box_id(pid).await;
        }
        for (folder_rel, box_id) in folders_to_sync {
            self.sync_folder_placeholders_on_disk(&folder_rel, &box_id)
                .await;
        }
    }

    pub async fn invalidate_for_ignore_change_with_shared(
        self: &Arc<Self>,
        shared_global_ignore: Option<Arc<IgnoreFilter>>,
    ) {
        let boxignore = fs::read_to_string(self.mountpoint.join(BOXIGNORE_FILENAME)).ok();
        let next = self
            .store
            .load_online_root_ignore_filter(self.root.id, boxignore.as_deref())
            .map(Arc::new)
            .ok()
            .or(shared_global_ignore)
            .unwrap_or_else(|| Arc::new(IgnoreFilter::empty()));
        *self
            .ignore_filter
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Arc::clone(&next);

        let _ = self.core.invalidate_for_ignore_change(&next).await;
        let _ = self.core.invalidate_all_dirs().await;

        // Hide clean unpinned placeholders on disk that are now matched by updated ignore rules
        // WITHOUT ever propagating a deletion to Box (suppressed in `suppressed_internal_deletes`
        // AND guarded by `ignore_filter` in `cf_on_notify_delete_completion`).
        let mountpoint = self.mountpoint.clone();
        let ignore_for_sweep = Arc::clone(&next);
        let store = Arc::clone(&self.store);
        let provider_c = Arc::clone(self);
        let root_id = self.root.id;
        let _ = tokio::task::spawn_blocking(move || {
            let dirty_rels: HashSet<String> = store
                .list_dirty_staging_for_root(root_id)
                .unwrap_or_default()
                .into_iter()
                .map(|r| normalize_rel(&r.rel_path).to_lowercase())
                .collect();
            let mut stack = vec![(mountpoint, String::new())];
            while let Some((dir, dir_rel)) = stack.pop() {
                let Ok(rd) = fs::read_dir(to_os_fs_path(&dir)) else {
                    continue;
                };
                for entry in rd.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let full = entry.path();
                    let rel = join_rel(&dir_rel, &name);
                    if is_internal_root_control_file(&rel) {
                        continue;
                    }
                    let Ok(snap) = ffi::query_placeholder_snapshot(&full, &rel) else {
                        continue;
                    };
                    if !ignore_for_sweep.should_ignore_local(&rel, snap.is_dir) {
                        if snap.is_dir
                            && (!snap.is_placeholder
                                || ffi::is_dir_placeholder_populated(&full).unwrap_or(false))
                        {
                            stack.push((full, rel));
                        }
                        continue;
                    }
                    if dirty_rels.contains(&rel.to_lowercase()) {
                        continue;
                    }
                    if snap.is_placeholder
                        && snap.in_sync
                        && snap.modified_data_size == 0
                        && snap.pin_state != CfPlaceholderPinState::Pinned
                    {
                        let bid = snap.identity.as_ref().map(|i| i.box_id.as_str());
                        provider_c.suppress_internal_delete(&rel, bid);
                        if snap.is_dir {
                            let _ = fs::remove_dir(to_os_fs_path(&full));
                        } else {
                            let _ = fs::remove_file(to_os_fs_path(&full));
                        }
                    }
                }
            }
        })
        .await;

        self.populate_root_placeholders().await;
    }
}
