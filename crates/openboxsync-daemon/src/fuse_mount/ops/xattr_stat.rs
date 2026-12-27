//! `ACCESS`, `STATFS`, inode badge computation, offline pinning, and extended attributes (`*XATTR`).

use super::super::protocol::{
    encode_xattr_reply, hydration_err_to_errno, statvfs_bytes, FuseKstatfs, FuseStatfsOut,
    FUSE_ROOT_ID, VIRTUAL_NOINDEX_INO, VIRTUAL_ROOT_MARKER_INO,
};
use super::super::XDG_ROBOTS_INDEX_XATTR;
use super::{OnlineOnlyFs, EVICTED_NODE_ERRNO, HYDRATION_ACTIVE_BADGE_IDLE_GRACE};
use openboxsync_core::db::{DirtyStagingState, HydrationSettings};
use openboxsync_core::ipc::{PathBadgeStatus, XATTR_OPENBOXSYNC_PIN, XATTR_OPENBOXSYNC_STATUS};
use openboxsync_core::virtual_fs::meta_cache::{
    eval_dir_rollup_with_index, normalize_rel, DirRollupIndex,
};
use openboxsync_core::virtual_fs::{
    eval_dir_rollup_in_meta, is_rel_at_or_under, NodeBacking, NodePinGuard,
};
use std::collections::HashSet;
use std::sync::Arc;

type InodeBadgeResult = Result<(PathBadgeStatus, bool, bool, Option<String>), i32>;

impl OnlineOnlyFs {
    pub(super) async fn op_access(&self, ino: u64, mask: u32) -> Result<(), i32> {
        // `F_OK` (`0`) checks existence only.
        let mode = if ino == VIRTUAL_NOINDEX_INO {
            0o444u32
        } else if ino == VIRTUAL_ROOT_MARKER_INO {
            0o600u32
        } else {
            let meta = self.meta.lock().await;
            let rec = meta.get(ino).ok_or(EVICTED_NODE_ERRNO)?;
            if rec.is_dir() {
                0o755u32
            } else {
                0o644u32
            }
        };
        if mask == 0 {
            return Ok(());
        }
        let owner_bits = (mode >> 6) & 0o7;
        let want = mask & 0o7;
        if (want & owner_bits) != want {
            return Err(libc::EACCES);
        }
        Ok(())
    }

    pub(super) async fn op_statfs(&self) -> Result<FuseStatfsOut, i32> {
        // Report real underlying cache-filesystem capacity without SQLite full scans or artificial
        // `2 GiB - clean_cache_bytes` read-pool caps that abort `> 2 GiB` file copies in Dolphin.
        let HydrationSettings {
            cache_dir,
            max_cache_bytes,
            ..
        } = self.hydration.settings().await;
        let clean_bytes = self.hydration.clean_pool_bytes();

        let bsize: u64 = 4096;
        let (disk_total_bytes, disk_avail_bytes) = statvfs_bytes(&cache_dir).unwrap_or((
            max_cache_bytes.max(bsize),
            max_cache_bytes.saturating_sub(clean_bytes),
        ));

        let total_bytes = disk_total_bytes.max(max_cache_bytes).max(bsize);
        let avail_bytes = disk_avail_bytes.max(bsize);

        let total_blocks = total_bytes / bsize;
        let avail_blocks = avail_bytes / bsize;
        let used_inodes = self.meta.lock().await.inodes.len() as u64;
        let max_inodes = self.config.max_metadata_entries as u64;

        Ok(FuseStatfsOut {
            st: FuseKstatfs {
                blocks: total_blocks,
                bfree: avail_blocks,
                bavail: avail_blocks,
                files: max_inodes,
                ffree: max_inodes.saturating_sub(used_inodes),
                bsize: bsize as u32,
                namelen: 255,
                frsize: bsize as u32,
                padding: 0,
                spare: [0; 6],
            },
        })
    }

    /// Computes badge status strictly from in-memory `MetadataTable`, `OnlineOverlayIndex`, and
    /// `HydrationCacheManager` in `< 1 ms` (zero Box API calls and zero SQLite mutex queries).
    pub(crate) async fn compute_inode_badge_info(
        &self,
        ino: u64,
    ) -> Result<(PathBadgeStatus, bool, bool, Option<String>), i32> {
        if ino == VIRTUAL_NOINDEX_INO || ino == VIRTUAL_ROOT_MARKER_INO {
            return Ok((PathBadgeStatus::Ignored, false, false, None));
        }

        let active_hyd_ids: HashSet<String> = self
            .hydration_progress
            .active_badge_box_ids(HYDRATION_ACTIVE_BADGE_IDLE_GRACE);

        let _pin = self.pins.pin_node(ino);
        let meta = self.meta.lock().await;
        let rec = meta.get(ino).ok_or(EVICTED_NODE_ERRNO).and_then(|r| {
            if r.unlinked {
                Err(libc::ENOENT)
            } else {
                Ok(r)
            }
        })?;

        match &rec.backing {
            NodeBacking::LocalScratchFile { .. } => {
                Ok((PathBadgeStatus::Ignored, false, false, None))
            }
            NodeBacking::LocalScratchFolder { .. } => {
                Ok((PathBadgeStatus::Ignored, false, true, None))
            }
            NodeBacking::LocalDirtyOnlyFile { .. } => {
                let has_writer = self
                    .hydration
                    .writer_count_for_path(self.root.id, &rec.rel_path)
                    > 0;
                if has_writer {
                    return Ok((PathBadgeStatus::Syncing, false, false, None));
                }
                if let Some(dirty) = self.overlay.get_dirty_by_rel(&rec.rel_path) {
                    match dirty.dirty_state {
                        DirtyStagingState::PendingUpload | DirtyStagingState::Uploading => {
                            return Ok((PathBadgeStatus::Syncing, false, false, None));
                        }
                        DirtyStagingState::Rejected | DirtyStagingState::Conflict => {
                            return Ok((PathBadgeStatus::Error, false, false, dirty.last_error));
                        }
                    }
                }
                if let Some(rej) = self.overlay.get_rejected_by_rel(&rec.rel_path) {
                    return Ok((PathBadgeStatus::Error, false, false, Some(rej.message)));
                }
                Ok((PathBadgeStatus::Syncing, false, false, None))
            }
            NodeBacking::RemoteFile { box_id, size, .. } => {
                let box_id = box_id.clone();
                let size = *size;
                let pinned = self.overlay.is_item_pinned(Some(&box_id), &rec.rel_path);
                let (dirty_opt, pin_opt) = self.overlay.get_file_overlay(&box_id, &rec.rel_path);

                if self
                    .hydration
                    .writer_count_for_path(self.root.id, &rec.rel_path)
                    > 0
                    || active_hyd_ids.contains(&box_id)
                {
                    return Ok((PathBadgeStatus::Syncing, pinned, false, None));
                }
                if let Some(ref dirty) = dirty_opt {
                    match dirty.dirty_state {
                        DirtyStagingState::PendingUpload | DirtyStagingState::Uploading => {
                            return Ok((PathBadgeStatus::Syncing, pinned, false, None));
                        }
                        DirtyStagingState::Rejected | DirtyStagingState::Conflict => {
                            return Ok((
                                PathBadgeStatus::Error,
                                pinned,
                                false,
                                dirty.last_error.clone(),
                            ));
                        }
                    }
                }
                if let Some(rej) = self.overlay.get_rejected_by_rel(&rec.rel_path) {
                    return Ok((PathBadgeStatus::Error, pinned, false, Some(rej.message)));
                }

                // Release `self.meta` before any `fs::metadata` disk stat on hydrated pinned files.
                drop(meta);
                let pin_hydrated = pin_opt.as_ref().is_some_and(|p| p.hydrated);
                let pin_disk_path = pin_opt
                    .as_ref()
                    .filter(|p| p.hydrated)
                    .and_then(|p| p.pinned_path.clone());
                let resident = if let Some(p_str) = pin_disk_path {
                    let disk_len = tokio::task::spawn_blocking(move || {
                        std::fs::metadata(p_str).ok().map(|m| m.len())
                    })
                    .await
                    .ok()
                    .flatten();
                    disk_len.unwrap_or_else(|| self.hydration.cached_clean_bytes_for_file(&box_id))
                } else {
                    self.hydration.cached_clean_bytes_for_file(&box_id)
                };

                let status =
                    if (pinned && (pin_hydrated || size == 0)) || (size > 0 && resident >= size) {
                        PathBadgeStatus::Offline
                    } else if resident > 0 && resident < size {
                        PathBadgeStatus::PartialOffline
                    } else {
                        PathBadgeStatus::OnlineOnly
                    };

                Ok((status, pinned, false, None))
            }
            NodeBacking::RemoteFolder { box_id, .. } => {
                let rel_pfx = rec.rel_path.clone();
                let pinned = self.overlay.is_item_pinned(Some(box_id), &rel_pfx);

                if self
                    .hydration
                    .has_open_writers_under_prefix(self.root.id, &rel_pfx)
                {
                    return Ok((PathBadgeStatus::Syncing, pinned, true, None));
                }

                let hyd_under_pfx = active_hyd_ids.iter().any(|bid| {
                    meta.by_box_id
                        .get(bid)
                        .and_then(|&f_ino| meta.get(f_ino))
                        .is_some_and(|f_rec| is_rel_at_or_under(&f_rec.rel_path, &rel_pfx))
                });
                if hyd_under_pfx {
                    return Ok((PathBadgeStatus::Syncing, pinned, true, None));
                }

                let (dirty_rows, rejected_rows, pinned_rows) =
                    self.overlay.snapshot_by_prefix(&rel_pfx);
                if dirty_rows.iter().any(|d| {
                    matches!(
                        d.dirty_state,
                        DirtyStagingState::PendingUpload | DirtyStagingState::Uploading
                    )
                }) {
                    return Ok((PathBadgeStatus::Syncing, pinned, true, None));
                }
                if let Some(err_dirty) = dirty_rows.iter().find(|d| {
                    matches!(
                        d.dirty_state,
                        DirtyStagingState::Rejected | DirtyStagingState::Conflict
                    )
                }) {
                    return Ok((
                        PathBadgeStatus::Error,
                        pinned,
                        true,
                        err_dirty.last_error.clone(),
                    ));
                }
                if let Some(first_rej) = rejected_rows.first() {
                    return Ok((
                        PathBadgeStatus::Error,
                        pinned,
                        true,
                        Some(first_rej.message.clone()),
                    ));
                }

                if pinned {
                    let empty_resident = std::collections::HashMap::new();
                    let rolled = eval_dir_rollup_in_meta(
                        &meta,
                        ino,
                        &rel_pfx,
                        true,
                        &pinned_rows,
                        &empty_resident,
                    );
                    return Ok((rolled, true, true, None));
                }

                // Never hold `self.meta` while cloning the global hydration cache map.
                drop(meta);
                let resident_map = self.hydration.resident_clean_bytes_by_file_id();
                let meta = self.meta.lock().await;
                let cur_rel = meta
                    .get(ino)
                    .filter(|r| !r.unlinked)
                    .map(|r| r.rel_path.clone())
                    .ok_or(libc::ENOENT)?;
                let rolled = eval_dir_rollup_in_meta(
                    &meta,
                    ino,
                    &cur_rel,
                    false,
                    &pinned_rows,
                    &resident_map,
                );
                Ok((rolled, false, true, None))
            }
        }
    }

    /// Computes badge info for a batch of relative paths inside this mounted `OnlineOnly` root,
    /// computing `active_hyd_ids`, `resident_map`, root-wide overlay snapshots, and
    /// `DirRollupIndex` ONCE per batch (plus batching hydrated pinned file stats into a single
    /// `spawn_blocking` call) instead of repeating those scans per path.
    pub(crate) async fn query_rel_path_badges(
        self: &Arc<Self>,
        rel_paths: &[&str],
    ) -> Vec<Result<(PathBadgeStatus, bool, bool, Option<String>), i32>> {
        if rel_paths.is_empty() {
            return Vec::new();
        }

        // 1. Resolve all relative paths into pinned inode IDs (fast single-lock hit pass first,
        //    falling back to `resolve_ino_for_rel_path` only for uncached paths).
        let mut resolved: Vec<Option<Result<(u64, NodePinGuard), i32>>> =
            (0..rel_paths.len()).map(|_| None).collect();
        let mut misses: Vec<(usize, &str)> = Vec::new();
        {
            let meta = self.meta.lock().await;
            for (idx, &raw_rel) in rel_paths.iter().enumerate() {
                let norm = normalize_rel(raw_rel);
                if norm.is_empty() {
                    resolved[idx] = Some(Ok((FUSE_ROOT_ID, self.pins.pin_node(FUSE_ROOT_ID))));
                } else if let Some(&ino) = meta.by_rel_path.get(&norm) {
                    if meta.get(ino).is_some_and(|r| !r.unlinked) {
                        resolved[idx] = Some(Ok((ino, self.pins.pin_node(ino))));
                    } else {
                        misses.push((idx, raw_rel));
                    }
                } else {
                    misses.push((idx, raw_rel));
                }
            }
        }
        for (idx, raw_rel) in misses {
            resolved[idx] = Some(self.resolve_ino_for_rel_path(raw_rel).await);
        }

        // 2. Snapshot shared per-batch state ONCE off the `self.meta` lock.
        let active_hyd_ids: HashSet<String> = self
            .hydration_progress
            .active_badge_box_ids(HYDRATION_ACTIVE_BADGE_IDLE_GRACE);
        let resident_map = self.hydration.resident_clean_bytes_by_file_id();
        let (all_dirty, all_rejected, all_pinned) = self.overlay.snapshot_by_prefix("");

        let mut results: Vec<Option<InodeBadgeResult>> =
            (0..rel_paths.len()).map(|_| None).collect();
        let mut pending_pin_stats: Vec<(usize, String, u64, bool, String)> = Vec::new();

        // 3. Evaluate every resolved inode under ONE `self.meta` lock, building `DirRollupIndex`
        //    at most ONCE across all `RemoteFolder` items in the batch.
        {
            let meta = self.meta.lock().await;
            let mut rollup_idx: Option<DirRollupIndex<'_>> = None;

            for (idx, res_opt) in resolved.iter().enumerate() {
                let ino = match res_opt.as_ref() {
                    Some(Ok((ino, _))) => *ino,
                    Some(Err(errno)) => {
                        results[idx] = Some(Err(*errno));
                        continue;
                    }
                    None => {
                        results[idx] = Some(Err(libc::ENOENT));
                        continue;
                    }
                };

                if ino == VIRTUAL_NOINDEX_INO || ino == VIRTUAL_ROOT_MARKER_INO {
                    results[idx] = Some(Ok((PathBadgeStatus::Ignored, false, false, None)));
                    continue;
                }

                let rec = match meta.get(ino) {
                    Some(r) if !r.unlinked => r,
                    Some(_) => {
                        results[idx] = Some(Err(libc::ENOENT));
                        continue;
                    }
                    None => {
                        results[idx] = Some(Err(EVICTED_NODE_ERRNO));
                        continue;
                    }
                };

                match &rec.backing {
                    NodeBacking::LocalScratchFile { .. } => {
                        results[idx] = Some(Ok((PathBadgeStatus::Ignored, false, false, None)));
                    }
                    NodeBacking::LocalScratchFolder { .. } => {
                        results[idx] = Some(Ok((PathBadgeStatus::Ignored, false, true, None)));
                    }
                    NodeBacking::LocalDirtyOnlyFile { .. } => {
                        let has_writer = self
                            .hydration
                            .writer_count_for_path(self.root.id, &rec.rel_path)
                            > 0;
                        if has_writer {
                            results[idx] = Some(Ok((PathBadgeStatus::Syncing, false, false, None)));
                            continue;
                        }
                        if let Some(dirty) = self.overlay.get_dirty_by_rel(&rec.rel_path) {
                            match dirty.dirty_state {
                                DirtyStagingState::PendingUpload | DirtyStagingState::Uploading => {
                                    results[idx] =
                                        Some(Ok((PathBadgeStatus::Syncing, false, false, None)));
                                }
                                DirtyStagingState::Rejected | DirtyStagingState::Conflict => {
                                    results[idx] = Some(Ok((
                                        PathBadgeStatus::Error,
                                        false,
                                        false,
                                        dirty.last_error,
                                    )));
                                }
                            }
                            continue;
                        }
                        if let Some(rej) = self.overlay.get_rejected_by_rel(&rec.rel_path) {
                            results[idx] = Some(Ok((
                                PathBadgeStatus::Error,
                                false,
                                false,
                                Some(rej.message),
                            )));
                            continue;
                        }
                        results[idx] = Some(Ok((PathBadgeStatus::Syncing, false, false, None)));
                    }
                    NodeBacking::RemoteFile { box_id, size, .. } => {
                        let size = *size;
                        let pinned = self.overlay.is_item_pinned(Some(box_id), &rec.rel_path);
                        let (dirty_opt, pin_opt) =
                            self.overlay.get_file_overlay(box_id, &rec.rel_path);

                        if self
                            .hydration
                            .writer_count_for_path(self.root.id, &rec.rel_path)
                            > 0
                            || active_hyd_ids.contains(box_id.as_str())
                        {
                            results[idx] =
                                Some(Ok((PathBadgeStatus::Syncing, pinned, false, None)));
                            continue;
                        }
                        if let Some(ref dirty) = dirty_opt {
                            match dirty.dirty_state {
                                DirtyStagingState::PendingUpload | DirtyStagingState::Uploading => {
                                    results[idx] =
                                        Some(Ok((PathBadgeStatus::Syncing, pinned, false, None)));
                                }
                                DirtyStagingState::Rejected | DirtyStagingState::Conflict => {
                                    results[idx] = Some(Ok((
                                        PathBadgeStatus::Error,
                                        pinned,
                                        false,
                                        dirty.last_error.clone(),
                                    )));
                                }
                            }
                            continue;
                        }
                        if let Some(rej) = self.overlay.get_rejected_by_rel(&rec.rel_path) {
                            results[idx] = Some(Ok((
                                PathBadgeStatus::Error,
                                pinned,
                                false,
                                Some(rej.message),
                            )));
                            continue;
                        }

                        let pin_hydrated = pin_opt.as_ref().is_some_and(|p| p.hydrated);
                        if let Some(p_str) = pin_opt
                            .as_ref()
                            .filter(|p| p.hydrated)
                            .and_then(|p| p.pinned_path.clone())
                        {
                            pending_pin_stats.push((idx, box_id.clone(), size, pinned, p_str));
                            continue;
                        }

                        let resident = resident_map.get(box_id.as_str()).copied().unwrap_or(0);
                        let status = if (pinned && (pin_hydrated || size == 0))
                            || (size > 0 && resident >= size)
                        {
                            PathBadgeStatus::Offline
                        } else if resident > 0 && resident < size {
                            PathBadgeStatus::PartialOffline
                        } else {
                            PathBadgeStatus::OnlineOnly
                        };
                        results[idx] = Some(Ok((status, pinned, false, None)));
                    }
                    NodeBacking::RemoteFolder { box_id, .. } => {
                        let rel_pfx = rec.rel_path.as_str();
                        let pinned = self.overlay.is_item_pinned(Some(box_id), rel_pfx);

                        if self
                            .hydration
                            .has_open_writers_under_prefix(self.root.id, rel_pfx)
                        {
                            results[idx] = Some(Ok((PathBadgeStatus::Syncing, pinned, true, None)));
                            continue;
                        }

                        let hyd_under_pfx = active_hyd_ids.iter().any(|bid| {
                            meta.by_box_id
                                .get(bid)
                                .and_then(|&f_ino| meta.get(f_ino))
                                .is_some_and(|f_rec| is_rel_at_or_under(&f_rec.rel_path, rel_pfx))
                        });
                        if hyd_under_pfx {
                            results[idx] = Some(Ok((PathBadgeStatus::Syncing, pinned, true, None)));
                            continue;
                        }

                        if all_dirty.iter().any(|d| {
                            is_rel_at_or_under(&d.rel_path, rel_pfx)
                                && matches!(
                                    d.dirty_state,
                                    DirtyStagingState::PendingUpload | DirtyStagingState::Uploading
                                )
                        }) {
                            results[idx] = Some(Ok((PathBadgeStatus::Syncing, pinned, true, None)));
                            continue;
                        }
                        if let Some(err_dirty) = all_dirty.iter().find(|d| {
                            is_rel_at_or_under(&d.rel_path, rel_pfx)
                                && matches!(
                                    d.dirty_state,
                                    DirtyStagingState::Rejected | DirtyStagingState::Conflict
                                )
                        }) {
                            results[idx] = Some(Ok((
                                PathBadgeStatus::Error,
                                pinned,
                                true,
                                err_dirty.last_error.clone(),
                            )));
                            continue;
                        }
                        if let Some(first_rej) = all_rejected
                            .iter()
                            .find(|r| is_rel_at_or_under(&r.rel_path, rel_pfx))
                        {
                            results[idx] = Some(Ok((
                                PathBadgeStatus::Error,
                                pinned,
                                true,
                                Some(first_rej.message.clone()),
                            )));
                            continue;
                        }

                        let idx_ref = rollup_idx.get_or_insert_with(|| {
                            DirRollupIndex::build(&meta, &all_pinned, &resident_map)
                        });
                        let rolled = eval_dir_rollup_with_index(
                            &meta,
                            ino,
                            rel_pfx,
                            pinned,
                            idx_ref,
                            &resident_map,
                        );
                        results[idx] = Some(Ok((rolled, pinned, true, None)));
                    }
                }
            }
        }

        // 4. Stat all hydrated pinned files off-lock in ONE `spawn_blocking` task.
        if !pending_pin_stats.is_empty() {
            let paths_to_stat: Vec<String> = pending_pin_stats
                .iter()
                .map(|(_, _, _, _, p)| p.clone())
                .collect();
            let disk_lens: Vec<Option<u64>> = tokio::task::spawn_blocking(move || {
                paths_to_stat
                    .into_iter()
                    .map(|p| std::fs::metadata(p).ok().map(|m| m.len()))
                    .collect()
            })
            .await
            .unwrap_or_else(|_| vec![None; pending_pin_stats.len()]);

            for ((idx, box_id, size, pinned, _), disk_len) in
                pending_pin_stats.into_iter().zip(disk_lens)
            {
                let resident =
                    disk_len.unwrap_or_else(|| resident_map.get(&box_id).copied().unwrap_or(0));
                let status = if pinned || (size > 0 && resident >= size) {
                    PathBadgeStatus::Offline
                } else if resident > 0 && resident < size {
                    PathBadgeStatus::PartialOffline
                } else {
                    PathBadgeStatus::OnlineOnly
                };
                results[idx] = Some(Ok((status, pinned, false, None)));
            }
        }

        drop(resolved);
        results
            .into_iter()
            .map(|opt| opt.unwrap_or(Err(libc::ENOENT)))
            .collect()
    }

    pub(crate) async fn set_inode_pinned(
        self: &Arc<Self>,
        ino: u64,
        pinned: bool,
    ) -> Result<(PathBadgeStatus, bool, bool), i32> {
        if ino == VIRTUAL_NOINDEX_INO || ino == VIRTUAL_ROOT_MARKER_INO {
            return Err(libc::EOPNOTSUPP);
        }
        // Keeping a large folder offline lists its whole subtree; the folder itself must survive that.
        let _pin = self.pins.pin_node(ino);
        let rec = {
            let meta = self.meta.lock().await;
            meta.get(ino).cloned().ok_or(EVICTED_NODE_ERRNO)?
        };

        match &rec.backing {
            NodeBacking::LocalScratchFile { .. } | NodeBacking::LocalScratchFolder { .. } => {
                return Err(libc::EOPNOTSUPP);
            }
            NodeBacking::LocalDirtyOnlyFile { .. } => {
                if !pinned {
                    return Err(libc::EBUSY);
                }
            }
            NodeBacking::RemoteFile { box_id, .. } => {
                if pinned {
                    let spec = rec.remote_file_spec(self.root.id).ok_or(libc::ENOENT)?;
                    self.hydration
                        .pin_file_offline(&spec)
                        .await
                        .map_err(hydration_err_to_errno)?;
                } else {
                    self.hydration
                        .unpin_item(self.root.id, box_id)
                        .await
                        .map_err(hydration_err_to_errno)?;
                }
                self.refresh_overlay_async().await;
                self.push_kernel_inode_attr_invalidation(ino);
            }
            NodeBacking::RemoteFolder { .. } => {
                if pinned {
                    // Pending subfolders are kept by path: a node ID noted earlier may be evicted
                    // while its siblings are being downloaded.
                    let mut folder_stack = vec![rec.rel_path.clone()];
                    while let Some(dir_rel) = folder_stack.pop() {
                        let (cur_dir_ino, _dir_pin) =
                            match self.resolve_ino_for_rel_path(&dir_rel).await {
                                Ok(found) => found,
                                Err(libc::ENOENT) => continue, // Removed from Box meanwhile.
                                Err(errno) => return Err(errno),
                            };
                        let _listing_pin = self.pins.pin_listing(cur_dir_ino);
                        let dir_box_id = {
                            let meta = self.meta.lock().await;
                            match meta.get(cur_dir_ino).map(|r| &r.backing) {
                                Some(NodeBacking::RemoteFolder { box_id, .. }) => box_id.clone(),
                                _ => continue,
                            }
                        };
                        self.hydration
                            .pin_folder_offline(self.root.id, &dir_box_id, &dir_rel)
                            .map_err(hydration_err_to_errno)?;

                        let child_inos = self.ensure_folder_loaded(cur_dir_ino).await?;
                        let mut child_files = Vec::new();
                        {
                            let meta = self.meta.lock().await;
                            for c_ino in child_inos {
                                let Some(crec) = meta.get(c_ino) else {
                                    continue;
                                };
                                match &crec.backing {
                                    NodeBacking::RemoteFolder { .. } => {
                                        folder_stack.push(crec.rel_path.clone());
                                    }
                                    NodeBacking::RemoteFile { .. } => {
                                        if let Some(spec) = crec.remote_file_spec(self.root.id) {
                                            child_files.push(spec);
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        for spec in child_files {
                            self.hydration
                                .pin_file_offline(&spec)
                                .await
                                .map_err(hydration_err_to_errno)?;
                        }
                    }
                } else {
                    let rel_pfx = rec.rel_path.clone();
                    self.hydration
                        .unpin_subtree(self.root.id, &rel_pfx)
                        .await
                        .map_err(hydration_err_to_errno)?;

                    let file_ids_to_drop: Vec<(u64, String)> = {
                        let meta = self.meta.lock().await;
                        meta.inodes
                            .values()
                            .filter(|r| is_rel_at_or_under(&r.rel_path, &rel_pfx))
                            .filter_map(|r| match &r.backing {
                                NodeBacking::RemoteFile { box_id, .. } => {
                                    Some((r.ino, box_id.clone()))
                                }
                                _ => None,
                            })
                            .collect()
                    };
                    for (f_ino, bid) in file_ids_to_drop {
                        self.hydration
                            .invalidate_file_blocks_except_etag(&bid, None);
                        self.push_kernel_inode_attr_invalidation(f_ino);
                    }
                }
                self.refresh_overlay_async().await;
            }
        }

        let (st, next_pin, is_dir, _) = self.compute_inode_badge_info(ino).await?;
        Ok((st, next_pin, is_dir))
    }

    pub(super) async fn op_getxattr(
        &self,
        ino: u64,
        attr_name: &str,
        max_size: u32,
    ) -> Result<Vec<u8>, i32> {
        if ino == VIRTUAL_NOINDEX_INO || ino == VIRTUAL_ROOT_MARKER_INO {
            return Err(libc::ENODATA);
        }

        if attr_name == XDG_ROBOTS_INDEX_XATTR {
            let is_dir = if ino == FUSE_ROOT_ID {
                true
            } else {
                let meta = self.meta.lock().await;
                meta.get(ino).ok_or(EVICTED_NODE_ERRNO)?.is_dir()
            };
            if is_dir {
                return encode_xattr_reply(b"false", max_size);
            }
            return Err(libc::ENODATA);
        }

        if attr_name == XATTR_OPENBOXSYNC_STATUS {
            let (status, _, _, _) = self.compute_inode_badge_info(ino).await?;
            return encode_xattr_reply(status.as_str().as_bytes(), max_size);
        }

        if attr_name == XATTR_OPENBOXSYNC_PIN {
            let (_, pinned, _, _) = self.compute_inode_badge_info(ino).await?;
            let val: &[u8] = if pinned { b"1" } else { b"0" };
            return encode_xattr_reply(val, max_size);
        }

        Err(libc::ENODATA)
    }

    pub(super) async fn op_listxattr(&self, ino: u64, max_size: u32) -> Result<Vec<u8>, i32> {
        if ino != VIRTUAL_NOINDEX_INO
            && ino != VIRTUAL_ROOT_MARKER_INO
            && ino != FUSE_ROOT_ID
            && !self.meta.lock().await.inodes.contains_key(&ino)
        {
            return Err(EVICTED_NODE_ERRNO);
        }
        // Do not advertise virtual read-only `user.openboxsync.*` / `user.xdg.robots.index` xattrs
        // in `listxattr` so `cp -a`, cross-mount `mv`, and `rsync -X` succeed cleanly without
        // attempting `setxattr` on read-only virtual status attributes (explicit `getxattr` /
        // `setxattr("user.openboxsync.pin", ...)` continue working normally).
        encode_xattr_reply(b"", max_size)
    }

    pub(super) async fn op_setxattr(
        self: &Arc<Self>,
        ino: u64,
        attr_name: &str,
        value: &[u8],
        flags: u32,
    ) -> Result<(), i32> {
        if attr_name == XATTR_OPENBOXSYNC_STATUS {
            return Err(libc::EACCES);
        }
        if attr_name != XATTR_OPENBOXSYNC_PIN {
            return Err(libc::EOPNOTSUPP);
        }
        if (flags & (libc::XATTR_CREATE as u32)) != 0 {
            return Err(libc::EEXIST);
        }
        let raw = std::str::from_utf8(value)
            .map_err(|_| libc::EINVAL)?
            .trim()
            .to_ascii_lowercase();
        let want_pinned = match raw.as_str() {
            "1" | "true" | "pinned" | "yes" | "on" => true,
            "0" | "false" | "unpinned" | "online_only" | "no" | "off" => false,
            _ => return Err(libc::EINVAL),
        };
        let _ = self.set_inode_pinned(ino, want_pinned).await?;
        Ok(())
    }

    pub(super) async fn op_removexattr(
        self: &Arc<Self>,
        ino: u64,
        attr_name: &str,
    ) -> Result<(), i32> {
        if attr_name != XATTR_OPENBOXSYNC_PIN {
            return Err(libc::EOPNOTSUPP);
        }
        let _ = self.set_inode_pinned(ino, false).await?;
        Ok(())
    }
}

#[cfg(test)]
mod xattr_stat_batch_tests {
    use super::super::super::test_support::{mock_box, unmounted_folder, OnlineFolderParts};
    use super::*;
    use openboxsync_core::db::{ItemType, NewPinnedItem};
    use openboxsync_core::virtual_fs::NodeBacking;

    #[tokio::test]
    async fn test_query_rel_path_badges_batch_matches_single_across_files_and_folders() {
        let tmp = tempfile::TempDir::new().unwrap();
        let (server, _state) = mock_box().await;
        let parts = OnlineFolderParts::new(tmp.path(), &server.uri());
        let store = Arc::clone(&parts.store);
        let root_id = parts.root.id;
        let (fs, _keep_running) = unmounted_folder(parts);

        let alpha_ino;
        let beta_ino;
        let a_file_ino;
        let b_file_ino;
        {
            let mut meta = fs.meta.lock().await;
            alpha_ino = meta.upsert_node(
                FUSE_ROOT_ID,
                "Alpha".to_string(),
                "Alpha".to_string(),
                NodeBacking::RemoteFolder {
                    box_id: "d_alpha".to_string(),
                    etag: Some("1".to_string()),
                    modified_ns: 1,
                },
            );
            beta_ino = meta.upsert_node(
                FUSE_ROOT_ID,
                "Beta".to_string(),
                "Beta".to_string(),
                NodeBacking::RemoteFolder {
                    box_id: "d_beta".to_string(),
                    etag: Some("1".to_string()),
                    modified_ns: 1,
                },
            );
            a_file_ino = meta.upsert_node(
                alpha_ino,
                "pinned.txt".to_string(),
                "Alpha/pinned.txt".to_string(),
                NodeBacking::RemoteFile {
                    box_id: "f_pin".to_string(),
                    parent_box_id: "d_alpha".to_string(),
                    size: 16,
                    sha1: None,
                    etag: Some("1".to_string()),
                    content_modified_at: None,
                    modified_ns: 1,
                },
            );
            b_file_ino = meta.upsert_node(
                beta_ino,
                "cloud.txt".to_string(),
                "Beta/cloud.txt".to_string(),
                NodeBacking::RemoteFile {
                    box_id: "f_cloud".to_string(),
                    parent_box_id: "d_beta".to_string(),
                    size: 32,
                    sha1: None,
                    etag: Some("1".to_string()),
                    content_modified_at: None,
                    modified_ns: 1,
                },
            );
            let _ = meta.commit_folder_listing(FUSE_ROOT_ID, vec![alpha_ino, beta_ino]);
            let _ = meta.commit_folder_listing(alpha_ino, vec![a_file_ino]);
            let _ = meta.commit_folder_listing(beta_ino, vec![b_file_ino]);
        }

        // Hydrated pinned file inside Alpha so Alpha rolls up to Offline, Beta stays OnlineOnly,
        // and root rolls up to PartialOffline.
        let pin_file = tmp.path().join("pinned_copy.dat");
        std::fs::write(&pin_file, vec![0x61u8; 16]).unwrap();
        store
            .upsert_pinned_item(&NewPinnedItem {
                sync_root_id: root_id,
                box_id: "f_pin".to_string(),
                item_type: ItemType::File,
                rel_path: "Alpha/pinned.txt".to_string(),
                pinned_path: Some(pin_file.to_string_lossy().into_owned()),
                expected_size: Some(16),
                expected_sha1: None,
                expected_etag: Some("1".to_string()),
                hydrated: true,
            })
            .unwrap();
        fs.refresh_overlay_async().await;

        let rels = [
            "",
            "Alpha",
            "Alpha/pinned.txt",
            "Beta",
            "Beta/cloud.txt",
            "missing.txt",
        ];
        let batched = fs.query_rel_path_badges(&rels).await;
        assert_eq!(batched.len(), rels.len());

        // Compare every single batched entry against single-path resolution.
        for (i, &rel) in rels.iter().enumerate() {
            let single = match fs.resolve_ino_for_rel_path(rel).await {
                Ok((ino, _pin)) => fs.compute_inode_badge_info(ino).await,
                Err(e) => Err(e),
            };
            assert_eq!(batched[i], single, "batch/single mismatch for '{rel}'");
        }

        assert_eq!(
            batched[0].as_ref().unwrap().0,
            PathBadgeStatus::PartialOffline
        );
        assert_eq!(batched[1].as_ref().unwrap().0, PathBadgeStatus::Offline);
        assert_eq!(batched[2].as_ref().unwrap().0, PathBadgeStatus::Offline);
        assert_eq!(batched[3].as_ref().unwrap().0, PathBadgeStatus::OnlineOnly);
        assert_eq!(batched[4].as_ref().unwrap().0, PathBadgeStatus::OnlineOnly);
        assert_eq!(batched[5], Err(libc::ENOENT));
    }
}
