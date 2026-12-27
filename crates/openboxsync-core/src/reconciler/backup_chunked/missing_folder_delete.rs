use super::context::{BackupPassContext, BackupSliceRequest};
use crate::reconciler::executor::{
    is_folder_not_empty_error, DirtyNameMapTracker, FolderMapScope, ProtectedDeleteRules,
    RejectedScope, REMOTE_DELETE_WAVE_SIZE, UPLOAD_HEARTBEAT_LOG_INTERVAL,
    UPLOAD_HEARTBEAT_LOG_ITEMS,
};
use crate::reconciler::local_diff_shared::keep_deleted_on_box_for_root;
use crate::reconciler::planner::{
    circuit_breaker_folder_group_key_for_dir, parent_rel_of, CircuitBreakerTripInput,
};
use crate::reconciler::*;
use futures_util::stream::{self, StreamExt};

/// Minimum tracked direct files inside a leaf folder before doing a 1-call Box listing check to
/// safely collapse `N+1` file+folder deletes into a single `DELETE /folders/{id}?recursive=true`.
const LEAF_RECURSIVE_MIN_FILES: usize = 4;
/// Upper bound on tracked direct children for leaf-folder listing verification (at most 10 pages
/// of 1,000 items) so probes stay fast and bounded in RAM.
const LEAF_RECURSIVE_MAX_FILES: usize = 10_000;
/// Bounded wave size for concurrent leaf-folder probe + recursive delete operations.
const LEAF_PROBE_WAVE_SIZE: usize = 16;
/// Upper bounds for bounded Box subtree verification before single-call top-level recursive delete.
const TOP_LEVEL_VERIFY_MAX_FOLDERS: usize = 64;
const TOP_LEVEL_VERIFY_MAX_PAGES: usize = 64;

struct MissingFolderRecursiveDelete<'a> {
    pass: BackupPassContext<'a>,
    tracked_folder: TrackedItem,
    dir_rel: &'a str,
    file_count: usize,
    total_bytes: u64,
    remaining_delete_budget: &'a mut StreamingDeleteBudget,
}

enum LeafVerifyOutcome {
    SafeRecursiveDelete,
    AlreadyMissing,
    Forbidden(String),
    HasUntrackedRemoteItems,
}

struct LeafCandidate {
    folder: TrackedItem,
    children: Vec<TrackedItem>,
}

enum LeafWaveResult {
    DeletedAll {
        folder: TrackedItem,
        children: Vec<TrackedItem>,
        /// Number of Box items removed (0 when already missing on Box).
        box_deletes: usize,
    },
    Forbidden {
        folder: TrackedItem,
        children: Vec<TrackedItem>,
        message: String,
    },
    FallbackPerItem {
        folder: TrackedItem,
        children: Vec<TrackedItem>,
    },
    Err(ReconcileError),
}

struct ProtectedDeleteTotals {
    actions_executed: usize,
    remote_deletes: usize,
    uploads_rejected: usize,
    processed_items: usize,
    total_items: usize,
    last_hb_at: std::time::Instant,
    hb_processed_at_last: usize,
}

impl ProtectedDeleteTotals {
    fn new(total_items: usize) -> Self {
        Self {
            actions_executed: 0,
            remote_deletes: 0,
            uploads_rejected: 0,
            processed_items: 0,
            total_items,
            last_hb_at: std::time::Instant::now(),
            hb_processed_at_last: 0,
        }
    }

    fn emit_progress_and_heartbeat(
        &mut self,
        pass: BackupPassContext<'_>,
        dir_rel: &str,
        sample_rel: &str,
    ) {
        emit_progress(
            pass.progress,
            format!(
                "Deleting on Box ({}/{}): {sample_rel}",
                self.processed_items, self.total_items
            ),
            Some(self.processed_items),
            Some(self.total_items),
        );
        let items_since_hb = self
            .processed_items
            .saturating_sub(self.hb_processed_at_last);
        let hb_elapsed = self.last_hb_at.elapsed();
        if items_since_hb > 0
            && (items_since_hb >= UPLOAD_HEARTBEAT_LOG_ITEMS
                || hb_elapsed >= UPLOAD_HEARTBEAT_LOG_INTERVAL)
        {
            let rate = items_since_hb as f64 / hb_elapsed.as_secs_f64().max(0.001);
            tracing::info!(
                root = %pass.root.name,
                dir_rel = %dir_rel,
                deleted_items = self.processed_items,
                total_items = self.total_items,
                remaining_items = self.total_items.saturating_sub(self.processed_items),
                items_per_sec = format_args!("{rate:.2}"),
                "missing backup folder delete progress heartbeat"
            );
            self.last_hb_at = std::time::Instant::now();
            self.hb_processed_at_last = self.processed_items;
        }
    }

    fn into_report(self, namemap_rejections: usize) -> SyncRunReport {
        SyncRunReport::Completed {
            actions_executed: self.actions_executed,
            uploads: 0,
            downloads: 0,
            remote_moves: 0,
            local_moves: 0,
            remote_deletes: self.remote_deletes,
            local_deletes: 0,
            small_conflicts_resolved: 0,
            large_conflicts_flagged: 0,
            read_only_preserved: 0,
            read_only_restored: 0,
            uploads_rejected: self.uploads_rejected + namemap_rejections,
            case_collisions_skipped: 0,
        }
    }
}

impl SyncEngine {
    fn resolve_mapped_parent_for_tracked_item(
        &self,
        root: &SyncRoot,
        item: &TrackedItem,
    ) -> (String, String) {
        let parent_rel = parent_rel_of(&item.rel_path).to_string();
        let parent_box_id = item
            .parent_box_id
            .clone()
            .or_else(|| {
                if parent_rel.is_empty() {
                    Some(root.box_folder_id.clone())
                } else {
                    self.store
                        .get_tracked_item_by_rel_path(root.id, &parent_rel)
                        .ok()
                        .flatten()
                        .map(|p| p.box_id)
                }
            })
            .unwrap_or_else(|| root.box_folder_id.clone());
        (parent_box_id, parent_rel)
    }

    fn persist_deleted_folder_namemap_parent_before_untrack(
        &self,
        root: &SyncRoot,
        tracked_folder: &TrackedItem,
        dir_rel: &str,
    ) {
        if root.sync_mode != SyncMode::BackupUploadOnly {
            return;
        }
        let _ = crate::safe_namemap::clear_pending_namemap_parents(
            &self.store,
            root.id,
            std::slice::from_ref(&tracked_folder.box_id),
        );
        if tracked_folder.remote_name.is_some() {
            let (parent_id, _) = self.resolve_mapped_parent_for_tracked_item(root, tracked_folder);
            let parent_rel = parent_rel_of(dir_rel).to_string();
            let mut tracker = DirtyNameMapTracker::new(root.id);
            tracker.mark(&self.store, parent_id, parent_rel);
        }
    }

    async fn flush_deleted_folder_namemap_if_mapped(
        &self,
        pass: BackupPassContext<'_>,
        tracked_folder: &TrackedItem,
        dir_rel: &str,
    ) -> Result<usize, ReconcileError> {
        if pass.root.sync_mode == SyncMode::BackupUploadOnly && tracked_folder.remote_name.is_some()
        {
            let mut tracker = DirtyNameMapTracker::new(pass.root.id);
            let (parent_id, _) =
                self.resolve_mapped_parent_for_tracked_item(pass.root, tracked_folder);
            let parent_rel = parent_rel_of(dir_rel).to_string();
            tracker.mark(&self.store, parent_id, parent_rel);
            self.flush_dirty_namemap_parents(
                pass.root.id,
                pass.root_dir,
                tracker.take_all(),
                pass.cancel,
            )
            .await
        } else {
            Ok(0)
        }
    }

    async fn verify_leaf_folder_has_only_tracked_files(
        &self,
        folder_box_id: &str,
        tracked_child_ids: &HashSet<&str>,
        protected_box_ids: &HashSet<String>,
        cancel: Option<&CancelSignal>,
    ) -> Result<LeafVerifyOutcome, ReconcileError> {
        const PAGE_LIMIT: u64 = 1000;
        const MAX_PAGES: usize = 12;

        let mut marker: Option<String> = None;
        let mut offset: Option<u64> = None;
        let mut pages_fetched = 0usize;

        loop {
            pages_fetched += 1;
            if pages_fetched > MAX_PAGES {
                return Ok(LeafVerifyOutcome::HasUntrackedRemoteItems);
            }
            let page = match await_cancellable_api(
                cancel,
                self.client.list_folder_items_page(
                    folder_box_id,
                    marker.as_deref(),
                    offset,
                    PAGE_LIMIT,
                ),
            )
            .await
            {
                Ok(p) => p,
                Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {
                    return Ok(LeafVerifyOutcome::AlreadyMissing);
                }
                Err(ReconcileError::Api(BoxApiError::Forbidden { message, .. })) => {
                    return Ok(LeafVerifyOutcome::Forbidden(message));
                }
                Err(err) => return Err(err),
            };

            if page
                .total_count
                .is_some_and(|total| total > tracked_child_ids.len() as u64)
            {
                return Ok(LeafVerifyOutcome::HasUntrackedRemoteItems);
            }

            let fetched = page.entries.len() as u64;
            for entry in &page.entries {
                if entry.item_type != "file"
                    || !tracked_child_ids.contains(entry.id.as_str())
                    || protected_box_ids.contains(entry.id.as_str())
                {
                    return Ok(LeafVerifyOutcome::HasUntrackedRemoteItems);
                }
            }

            if let Some(next) = page.next_marker.filter(|m| !m.is_empty()) {
                marker = Some(next);
                offset = None;
                continue;
            }
            if let Some(total) = page.total_count {
                let current_offset = page.offset.unwrap_or(0) + fetched;
                if current_offset < total && fetched > 0 {
                    offset = Some(current_offset);
                    marker = None;
                    continue;
                }
            }
            return Ok(LeafVerifyOutcome::SafeRecursiveDelete);
        }
    }

    async fn try_delete_verified_leaf_folder(
        &self,
        candidate: LeafCandidate,
        protected_box_ids: &HashSet<String>,
        cancel: Option<&CancelSignal>,
    ) -> LeafWaveResult {
        let tracked_child_ids: HashSet<&str> = candidate
            .children
            .iter()
            .map(|c| c.box_id.as_str())
            .collect();
        match self
            .verify_leaf_folder_has_only_tracked_files(
                &candidate.folder.box_id,
                &tracked_child_ids,
                protected_box_ids,
                cancel,
            )
            .await
        {
            Ok(LeafVerifyOutcome::AlreadyMissing) => LeafWaveResult::DeletedAll {
                folder: candidate.folder,
                children: candidate.children,
                box_deletes: 0,
            },
            Ok(LeafVerifyOutcome::Forbidden(message)) => LeafWaveResult::Forbidden {
                folder: candidate.folder,
                children: candidate.children,
                message,
            },
            Ok(LeafVerifyOutcome::HasUntrackedRemoteItems) => LeafWaveResult::FallbackPerItem {
                folder: candidate.folder,
                children: candidate.children,
            },
            Ok(LeafVerifyOutcome::SafeRecursiveDelete) => {
                match await_cancellable_api(
                    cancel,
                    self.client
                        .delete_folder(&candidate.folder.box_id, true, None),
                )
                .await
                {
                    Ok(()) | Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {
                        let box_deletes = candidate.children.len() + 1;
                        LeafWaveResult::DeletedAll {
                            folder: candidate.folder,
                            children: candidate.children,
                            box_deletes,
                        }
                    }
                    Err(ReconcileError::Api(BoxApiError::Forbidden { message, .. })) => {
                        LeafWaveResult::Forbidden {
                            folder: candidate.folder,
                            children: candidate.children,
                            message,
                        }
                    }
                    Err(err) => LeafWaveResult::Err(err),
                }
            }
            Err(err) => LeafWaveResult::Err(err),
        }
    }

    fn partition_protected_missing_items(
        &self,
        root: &SyncRoot,
        tracked_items: Vec<TrackedItem>,
        effective_ignore: &IgnoreFilter,
        protected_delete_rules: &ProtectedDeleteRules,
        protected_ancestor_rels: &HashSet<String>,
        split_folder_ids: &HashSet<String>,
    ) -> (
        Vec<LeafCandidate>,
        Vec<TrackedItem>,
        BTreeMap<usize, Vec<TrackedItem>>,
    ) {
        let mut folders_by_rel: HashMap<String, TrackedItem> = HashMap::new();
        let mut files_by_parent_rel: HashMap<String, Vec<TrackedItem>> = HashMap::new();
        let mut has_tracked_subfolder: HashSet<String> = HashSet::new();

        for item in tracked_items {
            match item.item_type {
                ItemType::Folder => {
                    let parent = parent_rel_of(&item.rel_path);
                    if !parent.is_empty() {
                        has_tracked_subfolder.insert(parent.to_string());
                    }
                    folders_by_rel.insert(item.rel_path.clone(), item);
                }
                ItemType::File => {
                    let parent = parent_rel_of(&item.rel_path).to_string();
                    files_by_parent_rel.entry(parent).or_default().push(item);
                }
            }
        }

        let mut leaf_candidates: Vec<LeafCandidate> = Vec::new();
        let mut remaining_folders_by_depth: BTreeMap<usize, Vec<TrackedItem>> = BTreeMap::new();
        let mut remaining_files: Vec<TrackedItem> = Vec::new();

        let mut folder_rels: Vec<String> = folders_by_rel.keys().cloned().collect();
        folder_rels.sort();

        for rel in folder_rels {
            let folder = folders_by_rel.remove(&rel).unwrap();
            let direct_files = files_by_parent_rel.remove(&rel).unwrap_or_default();
            let can_probe_leaf = !has_tracked_subfolder.contains(&rel)
                && !protected_ancestor_rels.contains(&rel)
                && !Self::is_item_protected_from_remote_delete(
                    &folder.rel_path,
                    &folder.box_id,
                    ItemType::Folder,
                    effective_ignore,
                    protected_delete_rules,
                )
                && !direct_files.iter().any(|f| {
                    Self::is_item_protected_from_remote_delete(
                        &f.rel_path,
                        &f.box_id,
                        ItemType::File,
                        effective_ignore,
                        protected_delete_rules,
                    )
                })
                && direct_files.len() >= LEAF_RECURSIVE_MIN_FILES
                && direct_files.len() <= LEAF_RECURSIVE_MAX_FILES
                && (split_folder_ids.is_empty()
                    || !direct_files
                        .iter()
                        .any(|f| split_folder_ids.contains(&f.box_id)));

            if can_probe_leaf {
                leaf_candidates.push(LeafCandidate {
                    folder,
                    children: direct_files,
                });
            } else {
                remaining_files.extend(direct_files);
                let depth = path_depth(&folder.rel_path);
                remaining_folders_by_depth
                    .entry(depth)
                    .or_default()
                    .push(folder);
            }
        }

        // Any tracked files whose parent folder wasn't tracked under `dir_rel`.
        for (_, orphan_files) in files_by_parent_rel {
            remaining_files.extend(orphan_files);
        }

        let _ = root;
        (leaf_candidates, remaining_files, remaining_folders_by_depth)
    }

    async fn delete_protected_missing_backup_folder_items(
        &self,
        pass: BackupPassContext<'_>,
        dir_rel: &str,
        protected_delete_rules: &ProtectedDeleteRules,
        preloaded_tracked_items: Option<Vec<TrackedItem>>,
        preloaded_split_folder_ids: Option<HashSet<String>>,
        remaining_delete_budget: &mut StreamingDeleteBudget,
    ) -> Result<SyncRunReport, ReconcileError> {
        let root = pass.root;
        let tracked_items = match preloaded_tracked_items {
            Some(items) => items,
            None => self.store.list_tracked_items_by_prefix(root.id, dir_rel)?,
        };
        if tracked_items.is_empty() {
            return Ok(SyncRunReport::empty_completed());
        }

        let effective_ignore =
            Self::layer_ancestor_boxignores(pass.base_ignore, pass.root_dir, dir_rel);
        let mut totals = ProtectedDeleteTotals::new(tracked_items.len());
        let mut dirty_namemaps = DirtyNameMapTracker::new(root.id);
        if root.sync_mode == SyncMode::BackupUploadOnly {
            dirty_namemaps.absorb_persisted(&self.store);
        }
        let split_folder_ids: HashSet<String> = match preloaded_split_folder_ids {
            Some(ids) => ids,
            None if root.sync_mode == SyncMode::BackupUploadOnly => self
                .store
                .list_split_folder_box_ids_for_root(root.id)
                .unwrap_or_default(),
            None => HashSet::new(),
        };

        // Filter tracked items against `base_ignore` (plus ancestor `.boxignore`s) and exclusion
        // rules BEFORE partitioning so ignored/excluded tracked items are never included in a
        // verified leaf recursive delete or sent to Box `DELETE`.
        let mut deletable_items: Vec<TrackedItem> = Vec::with_capacity(tracked_items.len());
        let mut pre_protected_untrack_ids: Vec<String> = Vec::new();
        let mut protected_ancestor_rels: HashSet<String> = HashSet::new();
        for item in tracked_items {
            if Self::is_item_protected_from_remote_delete(
                &item.rel_path,
                &item.box_id,
                item.item_type,
                effective_ignore.as_ref(),
                protected_delete_rules,
            ) {
                let mut anc = parent_rel_of(&item.rel_path);
                while !anc.is_empty() {
                    if !protected_ancestor_rels.insert(anc.to_string()) {
                        break;
                    }
                    anc = parent_rel_of(anc);
                }
                tracing::info!(
                    root = %root.name,
                    rel_path = %item.rel_path,
                    box_id = %item.box_id,
                    item_type = ?item.item_type,
                    "preserved ignored/excluded Box item before missing folder cleanup; untracked locally"
                );
                pre_protected_untrack_ids.push(item.box_id);
                totals.actions_executed += 1;
                totals.processed_items += 1;
            } else {
                deletable_items.push(item);
            }
        }
        if !pre_protected_untrack_ids.is_empty() {
            self.store
                .bulk_delete_tracked_items(&pre_protected_untrack_ids)?;
        }

        let (mut leaf_candidates, mut remaining_files, mut remaining_folders_by_depth) = self
            .partition_protected_missing_items(
                root,
                deletable_items,
                effective_ignore.as_ref(),
                protected_delete_rules,
                &protected_ancestor_rels,
                &split_folder_ids,
            );

        // Phase A: Verified leaf-folder recursive fast path. For any tracked leaf folder whose
        // live Box listing contains ONLY our tracked files (zero excluded/remote-only items), a
        // single `DELETE /folders/{id}?recursive=true` replaces `N+1` item deletes safely.
        while !leaf_candidates.is_empty() {
            check_cancelled(pass.cancel)?;
            if !self.executor.wait_if_paused_cancellable(pass.cancel).await {
                return Err(ReconcileError::Cancelled);
            }
            if pass.yield_probe.is_some_and(BackupYieldProbe::should_yield) {
                if let Some(p) = pass.yield_probe {
                    p.mark_yielded();
                }
                tracing::info!(
                    root = %root.name,
                    dir_rel = %dir_rel,
                    deleted_items = totals.processed_items,
                    remaining_items = totals.total_items.saturating_sub(totals.processed_items),
                    "yielding backup time-slice mid-folder deletion (leaf phase) so queued sibling roots can sync"
                );
                let namemap_rejections = if !dirty_namemaps.is_empty() {
                    self.flush_dirty_namemap_parents(
                        root.id,
                        pass.root_dir,
                        dirty_namemaps.take_all(),
                        pass.cancel,
                    )
                    .await?
                } else {
                    0
                };
                return Ok(totals.into_report(namemap_rejections));
            }

            let wave_len = leaf_candidates.len().min(LEAF_PROBE_WAVE_SIZE);
            let wave: Vec<LeafCandidate> = leaf_candidates.drain(..wave_len).collect();
            let concurrency = self.effective_remote_delete_concurrency();
            let protected_box_ids = &protected_delete_rules.box_item_ids;
            let cancel_ref = pass.cancel;

            let results: Vec<LeafWaveResult> = stream::iter(wave.into_iter().map(|cand| {
                self.try_delete_verified_leaf_folder(cand, protected_box_ids, cancel_ref)
            }))
            .buffer_unordered(concurrency)
            .collect()
            .await;

            let mut wave_untrack_ids: Vec<String> = Vec::new();
            let mut wave_deleted_budget: Vec<(String, u64)> = Vec::new();
            let mut last_sample_rel: Option<String> = None;
            let mut first_err: Option<ReconcileError> = None;

            for res in results {
                match res {
                    LeafWaveResult::DeletedAll {
                        folder,
                        children,
                        box_deletes,
                    } => {
                        last_sample_rel = Some(folder.rel_path.clone());
                        if root.sync_mode == SyncMode::BackupUploadOnly
                            && folder.remote_name.is_some()
                        {
                            let (pid, prel) =
                                self.resolve_mapped_parent_for_tracked_item(root, &folder);
                            dirty_namemaps.mark(&self.store, pid, prel);
                        }
                        dirty_namemaps.remove_deleted_folder(&self.store, &folder.box_id);
                        let item_count = children.len() + 1;
                        for child in children {
                            wave_deleted_budget.push((child.rel_path, child.size.max(0) as u64));
                            wave_untrack_ids.push(child.box_id);
                        }
                        wave_untrack_ids.push(folder.box_id);
                        totals.remote_deletes += box_deletes;
                        totals.actions_executed += item_count;
                        totals.processed_items += item_count;
                    }
                    LeafWaveResult::Forbidden {
                        folder,
                        children,
                        message,
                    } => {
                        last_sample_rel = Some(folder.rel_path.clone());
                        let item_count = children.len() + 1;
                        for child in children {
                            wave_untrack_ids.push(child.box_id);
                        }
                        wave_untrack_ids.push(folder.box_id.clone());
                        let _ = self.store.log_activity(&NewActivityEntry {
                            level: ActivityLevel::Warn,
                            category: "upload_rejected".to_string(),
                            sync_root_id: Some(root.id),
                            box_id: Some(folder.box_id),
                            rel_path: Some(folder.rel_path.clone()),
                            message: format!(
                                "Cannot delete '{}' in read-only Box folder (HTTP 403: {message}); local backup directory left untouched",
                                folder.rel_path
                            ),
                            details_json: None,
                        });
                        totals.uploads_rejected += 1;
                        totals.processed_items += item_count;
                    }
                    LeafWaveResult::FallbackPerItem { folder, children } => {
                        remaining_files.extend(children);
                        let depth = path_depth(&folder.rel_path);
                        remaining_folders_by_depth
                            .entry(depth)
                            .or_default()
                            .push(folder);
                    }
                    LeafWaveResult::Err(err) => {
                        if first_err.is_none() || matches!(err, ReconcileError::Cancelled) {
                            first_err = Some(err);
                        }
                    }
                }
            }

            if !wave_untrack_ids.is_empty() {
                self.store.bulk_delete_tracked_items(&wave_untrack_ids)?;
            }
            if !wave_deleted_budget.is_empty() {
                remaining_delete_budget.record_deleted_files(&wave_deleted_budget);
            }
            if let Some(err) = first_err {
                return Err(err);
            }
            if let Some(ref sample) = last_sample_rel {
                totals.emit_progress_and_heartbeat(pass, dir_rel, sample);
            }
        }

        // Phase B & C: Remaining files (concurrent waves), followed by remaining folders strictly
        // deepest-first level by level (concurrent waves within each depth).
        remaining_files.sort_by(|a, b| {
            path_depth(&b.rel_path)
                .cmp(&path_depth(&a.rel_path))
                .then_with(|| b.rel_path.cmp(&a.rel_path))
        });
        for level in remaining_folders_by_depth.values_mut() {
            level.sort_by(|a, b| b.rel_path.cmp(&a.rel_path));
        }
        let mut ordered_levels: Vec<Vec<TrackedItem>> = Vec::new();
        if !remaining_files.is_empty() {
            ordered_levels.push(remaining_files);
        }
        for (_, level) in remaining_folders_by_depth.into_iter().rev() {
            if !level.is_empty() {
                ordered_levels.push(level);
            }
        }

        for mut level_items in ordered_levels {
            let is_folder_level = level_items
                .first()
                .is_some_and(|i| i.item_type == ItemType::Folder);
            while !level_items.is_empty() {
                check_cancelled(pass.cancel)?;
                if !self.executor.wait_if_paused_cancellable(pass.cancel).await {
                    return Err(ReconcileError::Cancelled);
                }
                if pass.yield_probe.is_some_and(BackupYieldProbe::should_yield) {
                    if let Some(p) = pass.yield_probe {
                        p.mark_yielded();
                    }
                    tracing::info!(
                        root = %root.name,
                        dir_rel = %dir_rel,
                        deleted_items = totals.processed_items,
                        remaining_items = totals.total_items.saturating_sub(totals.processed_items),
                        "yielding backup time-slice mid-folder deletion so queued sibling roots can sync"
                    );
                    let namemap_rejections = if !dirty_namemaps.is_empty() {
                        self.flush_dirty_namemap_parents(
                            root.id,
                            pass.root_dir,
                            dirty_namemaps.take_all(),
                            pass.cancel,
                        )
                        .await?
                    } else {
                        0
                    };
                    return Ok(totals.into_report(namemap_rejections));
                }

                let wave_len = level_items.len().min(REMOTE_DELETE_WAVE_SIZE);
                let wave: Vec<TrackedItem> = level_items.drain(..wave_len).collect();
                let mut api_wave: Vec<TrackedItem> = Vec::with_capacity(wave.len());
                let mut protected_untrack_ids: Vec<String> = Vec::new();
                let mut last_sample_rel: Option<String> = None;

                for item in wave {
                    last_sample_rel = Some(item.rel_path.clone());
                    let is_protected = Self::is_item_protected_from_remote_delete(
                        &item.rel_path,
                        &item.box_id,
                        item.item_type,
                        effective_ignore.as_ref(),
                        protected_delete_rules,
                    ) || (item.item_type == ItemType::Folder
                        && protected_ancestor_rels.contains(&item.rel_path));
                    if is_protected {
                        protected_untrack_ids.push(item.box_id.clone());
                        tracing::info!(
                            root = %root.name,
                            rel_path = %item.rel_path,
                            box_id = %item.box_id,
                            item_type = ?item.item_type,
                            "preserved protected/ignored Box item; untracked locally"
                        );
                        totals.actions_executed += 1;
                        totals.processed_items += 1;
                    } else {
                        api_wave.push(item);
                    }
                }
                if !protected_untrack_ids.is_empty() {
                    self.store
                        .bulk_delete_tracked_items(&protected_untrack_ids)?;
                }

                if is_folder_level && !api_wave.is_empty() && !dirty_namemaps.is_empty() {
                    let wave_folder_ids: HashSet<&str> =
                        api_wave.iter().map(|i| i.box_id.as_str()).collect();
                    let to_flush = dirty_namemaps.take_matching_ids(&wave_folder_ids);
                    if !to_flush.is_empty() {
                        totals.uploads_rejected += self
                            .flush_dirty_namemap_parents(
                                root.id,
                                pass.root_dir,
                                to_flush,
                                pass.cancel,
                            )
                            .await?;
                    }
                }

                if !api_wave.is_empty() {
                    let concurrency = self.effective_remote_delete_concurrency();
                    let cancel_ref = pass.cancel;
                    let split_folder_ids_ref = &split_folder_ids;
                    let outcomes: Vec<_> =
                        stream::iter(api_wave.into_iter().map(|item| async move {
                            let res = self
                                .delete_remote_item_cancellable(
                                    root,
                                    split_folder_ids_ref,
                                    &item.box_id,
                                    item.item_type,
                                    item.etag.as_deref(),
                                    cancel_ref,
                                )
                                .await;
                            (item, res)
                        }))
                        .buffer_unordered(concurrency)
                        .collect()
                        .await;

                    let mut wave_untrack_ids: Vec<String> = Vec::new();
                    let mut wave_deleted_budget: Vec<(String, u64)> = Vec::new();
                    let mut first_err: Option<ReconcileError> = None;

                    for (item, call_res) in outcomes {
                        match call_res {
                            Err(err) => {
                                if first_err.is_none() || matches!(err, ReconcileError::Cancelled) {
                                    first_err = Some(err);
                                }
                            }
                            Ok(Ok(())) | Ok(Err(BoxApiError::NotFound(_))) => {
                                if root.sync_mode == SyncMode::BackupUploadOnly
                                    && item.remote_name.is_some()
                                {
                                    let (pid, prel) =
                                        self.resolve_mapped_parent_for_tracked_item(root, &item);
                                    dirty_namemaps.mark(&self.store, pid, prel);
                                }
                                if item.item_type == ItemType::Folder {
                                    dirty_namemaps.remove_deleted_folder(&self.store, &item.box_id);
                                } else {
                                    wave_deleted_budget
                                        .push((item.rel_path.clone(), item.size.max(0) as u64));
                                }
                                wave_untrack_ids.push(item.box_id);
                                totals.remote_deletes += 1;
                                totals.actions_executed += 1;
                                totals.processed_items += 1;
                            }
                            Ok(Err(ref err))
                                if item.item_type == ItemType::Folder
                                    && is_folder_not_empty_error(err) =>
                            {
                                wave_untrack_ids.push(item.box_id.clone());
                                tracing::info!(
                                    root = %root.name,
                                    rel_path = %item.rel_path,
                                    box_id = %item.box_id,
                                    "Box folder still contains excluded or remote-only items (400 folder_not_empty); untracked locally and preserved on Box"
                                );
                                totals.actions_executed += 1;
                                totals.processed_items += 1;
                            }
                            Ok(Err(BoxApiError::Forbidden { message, .. })) => {
                                wave_untrack_ids.push(item.box_id.clone());
                                let _ = self.store.log_activity(&NewActivityEntry {
                                    level: ActivityLevel::Warn,
                                    category: "upload_rejected".to_string(),
                                    sync_root_id: Some(root.id),
                                    box_id: Some(item.box_id),
                                    rel_path: Some(item.rel_path.clone()),
                                    message: format!(
                                        "Cannot delete '{}' in read-only Box folder (HTTP 403: {message}); local backup directory left untouched",
                                        item.rel_path
                                    ),
                                    details_json: None,
                                });
                                totals.uploads_rejected += 1;
                                totals.processed_items += 1;
                            }
                            Ok(Err(api_err)) => {
                                if first_err.is_none() {
                                    first_err = Some(ReconcileError::Api(api_err));
                                }
                            }
                        }
                    }

                    if !wave_untrack_ids.is_empty() {
                        self.store.bulk_delete_tracked_items(&wave_untrack_ids)?;
                    }
                    if !wave_deleted_budget.is_empty() {
                        remaining_delete_budget.record_deleted_files(&wave_deleted_budget);
                    }
                    if let Some(err) = first_err {
                        return Err(err);
                    }
                }

                if let Some(ref sample) = last_sample_rel {
                    totals.emit_progress_and_heartbeat(pass, dir_rel, sample);
                }
            }
        }

        let namemap_rejections = if !dirty_namemaps.is_empty() {
            self.flush_dirty_namemap_parents(
                root.id,
                pass.root_dir,
                dirty_namemaps.take_all(),
                pass.cancel,
            )
            .await?
        } else {
            0
        };
        Ok(totals.into_report(namemap_rejections))
    }

    async fn delete_unprotected_missing_backup_folder_recursive(
        &self,
        req: MissingFolderRecursiveDelete<'_>,
    ) -> Result<SyncRunReport, ReconcileError> {
        let MissingFolderRecursiveDelete {
            pass,
            tracked_folder,
            dir_rel,
            file_count,
            total_bytes,
            remaining_delete_budget,
        } = req;
        let root = pass.root;
        match await_cancellable_api(
            pass.cancel,
            self.client
                .delete_folder(&tracked_folder.box_id, true, None),
        )
        .await
        {
            Ok(()) | Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {
                self.persist_deleted_folder_namemap_parent_before_untrack(
                    root,
                    &tracked_folder,
                    dir_rel,
                );
                let _ = self
                    .store
                    .delete_tracked_items_by_prefix(root.id, dir_rel)?;
                let namemap_rejections = self
                    .flush_deleted_folder_namemap_if_mapped(pass, &tracked_folder, dir_rel)
                    .await?;
                remaining_delete_budget.record_deleted_folder(dir_rel, file_count, total_bytes);
                tracing::info!(
                    root = %root.name,
                    rel_path = %dir_rel,
                    box_id = %tracked_folder.box_id,
                    file_count,
                    total_bytes,
                    "moved locally deleted folder to Box Trash"
                );
                let _ = self.store.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Info,
                    category: "delete".to_string(),
                    sync_root_id: Some(root.id),
                    box_id: Some(tracked_folder.box_id),
                    rel_path: Some(dir_rel.to_string()),
                    message: format!(
                        "Moved locally deleted folder '{dir_rel}' ({file_count} file(s)) to Box Trash"
                    ),
                    details_json: None,
                });
                Ok(SyncRunReport::Completed {
                    actions_executed: 1,
                    uploads: 0,
                    downloads: 0,
                    remote_moves: 0,
                    local_moves: 0,
                    remote_deletes: 1,
                    local_deletes: 0,
                    small_conflicts_resolved: 0,
                    large_conflicts_flagged: 0,
                    read_only_preserved: 0,
                    read_only_restored: 0,
                    uploads_rejected: namemap_rejections,
                    case_collisions_skipped: 0,
                })
            }
            Err(ReconcileError::Api(BoxApiError::Forbidden { message, .. })) => {
                let _ = self
                    .store
                    .delete_tracked_items_by_prefix(root.id, dir_rel)?;
                let _ = self.store.log_activity(&NewActivityEntry {
                    level: ActivityLevel::Warn,
                    category: "upload_rejected".to_string(),
                    sync_root_id: Some(root.id),
                    box_id: Some(tracked_folder.box_id),
                    rel_path: Some(dir_rel.to_string()),
                    message: format!(
                        "Cannot delete '{dir_rel}' in read-only Box folder (HTTP 403: {message}); local backup directory left untouched"
                    ),
                    details_json: None,
                });
                Ok(SyncRunReport::Completed {
                    actions_executed: 0,
                    uploads: 0,
                    downloads: 0,
                    remote_moves: 0,
                    local_moves: 0,
                    remote_deletes: 0,
                    local_deletes: 0,
                    small_conflicts_resolved: 0,
                    large_conflicts_flagged: 0,
                    read_only_preserved: 0,
                    read_only_restored: 0,
                    uploads_rejected: 1,
                    case_collisions_skipped: 0,
                })
            }
            Err(err) => Err(err),
        }
    }

    /// Reconciles a locally missing tracked folder `dir_rel` in `BackupUploadOnly` mode.
    /// For small subtrees (`<= window_size`) reuses `reconcile_backup_unit_slice` (honoring
    /// `yield_probe` and concurrent delete waves); for huge missing subtrees (`> window_size`)
    /// checks Box with a single `get_folder_info` call and indexed SQLite summary so mass-delete
    /// circuit breakers trip in milliseconds without loading 100K+ rows or crawling remote Box
    /// trees, then executes either a single recursive folder delete or a verified-leaf +
    /// concurrent-wave protected cleanup that yields cooperatively between backup time-slices.
    pub(super) async fn reconcile_missing_backup_folder(
        &self,
        pass: BackupPassContext<'_>,
        dir_rel: &str,
        remaining_delete_budget: &mut StreamingDeleteBudget,
    ) -> Result<SyncRunReport, ReconcileError> {
        let root = pass.root;
        check_cancelled(pass.cancel)?;
        let Some(tracked_folder) = self.store.get_tracked_item_by_rel_path(root.id, dir_rel)?
        else {
            return Ok(SyncRunReport::empty_completed());
        };
        let missing_disks = self.missing_disks_now(root, pass.root_dir)?;
        if let Some(disk) = missing_disks_at(&missing_disks, dir_rel).next() {
            log_unreadable_scan_prefixes(&self.store, root.id, std::slice::from_ref(disk));
            return Ok(SyncRunReport::empty_completed());
        }
        if unknown_state(pass.root_dir, dir_rel).is_some() {
            log_unreadable_scan_prefixes(&self.store, root.id, &[dir_rel.to_string()]);
            return Ok(SyncRunReport::empty_completed());
        }
        if keep_deleted_on_box_for_root(&self.store, root) {
            // Append-only archival backup: keep backed-up folder & files safely on Box forever
            // and untrack locally in SQLite with zero Box DELETE calls and zero circuit-breaker pauses.
            let removed = self
                .store
                .delete_tracked_items_by_prefix(root.id, dir_rel)?;
            return Ok(SyncRunReport::Completed {
                actions_executed: removed,
                uploads: 0,
                downloads: 0,
                remote_moves: 0,
                local_moves: 0,
                remote_deletes: 0,
                local_deletes: 0,
                small_conflicts_resolved: 0,
                large_conflicts_flagged: 0,
                read_only_preserved: 0,
                read_only_restored: 0,
                uploads_rejected: 0,
                case_collisions_skipped: 0,
            });
        }
        let window_limit = self.backup_streaming_window_size.max(1);
        let tracked_count = self.store.count_tracked_items_under_prefix_capped(
            root.id,
            dir_rel,
            window_limit + 1,
        )?;
        if tracked_count <= window_limit {
            let unit_baseline = self.store.list_tracked_items_by_prefix(root.id, dir_rel)?;
            if unit_baseline.is_empty() {
                return Ok(SyncRunReport::empty_completed());
            }
            return self
                .reconcile_backup_unit_slice(BackupSliceRequest {
                    pass,
                    known_dir_ignore: None,
                    unit_baseline,
                    unit_local: Vec::new(),
                    unreadable_prefixes: &[],
                    folder_scope: FolderMapScope::PrefixAndAncestors(dir_rel),
                    rejected_scope: RejectedScope::Prefix(dir_rel),
                    case_collisions_skipped: 0,
                    remaining_delete_budget,
                    deferred_heavy_sink: None,
                })
                .await;
        }

        // Large locally missing tracked folder (> window_limit rows): probe single Box folder first.
        match await_cancellable_api(
            pass.cancel,
            self.client.get_folder_info(&tracked_folder.box_id),
        )
        .await
        {
            Ok(entry) => {
                let is_active = entry.item_status.as_deref().is_none_or(|s| s == "active");
                if !is_active {
                    self.persist_deleted_folder_namemap_parent_before_untrack(
                        root,
                        &tracked_folder,
                        dir_rel,
                    );
                    let removed = self
                        .store
                        .delete_tracked_items_by_prefix(root.id, dir_rel)?;
                    let namemap_rejections = self
                        .flush_deleted_folder_namemap_if_mapped(pass, &tracked_folder, dir_rel)
                        .await?;
                    return Ok(SyncRunReport::Completed {
                        actions_executed: removed,
                        uploads: 0,
                        downloads: 0,
                        remote_moves: 0,
                        local_moves: 0,
                        remote_deletes: 0,
                        local_deletes: 0,
                        small_conflicts_resolved: 0,
                        large_conflicts_flagged: 0,
                        read_only_preserved: 0,
                        read_only_restored: 0,
                        uploads_rejected: namemap_rejections,
                        case_collisions_skipped: 0,
                    });
                }
                let (file_count, total_bytes, sample_paths) = self
                    .store
                    .summarize_tracked_files_under_prefix(root.id, dir_rel, 25)?;
                if !remaining_delete_budget.is_unlimited()
                    && file_count > remaining_delete_budget.remaining
                {
                    let configured_limit = remaining_delete_budget.configured_limit;
                    let cumulative_so_far = remaining_delete_budget.consumed();
                    let slice_summaries = vec![CircuitBreakerFolderSummary {
                        folder_path: circuit_breaker_folder_group_key_for_dir(dir_rel),
                        file_count,
                        total_bytes,
                    }];
                    let (merged_bytes, folder_summaries) = remaining_delete_budget
                        .merge_into_trip_summary(total_bytes, slice_summaries);
                    return self.record_circuit_breaker_trip(CircuitBreakerTripInput {
                        root,
                        detected_file_deletes: cumulative_so_far + file_count,
                        already_deleted_before_trip: cumulative_so_far,
                        total_bytes: merged_bytes,
                        limit: configured_limit,
                        topmost_missing_prefixes: vec![dir_rel.to_string()],
                        folder_summaries,
                        sample_paths,
                    });
                }
                self.verify_sync_root_marker(root, pass.root_dir)?;
                // Verify protected exclusions (`RelPath`, `BoxItemId`, `Glob`, global ignore rules
                // & presets, Linux `/etc` secret guards, root & ancestor `.boxignore`, and nested
                // `OnlineOnly` carve-outs) BEFORE allowing recursive deletion of the missing folder.
                let protected_delete_rules =
                    self.collect_protected_delete_rules_for_prefix(root, pass.root_dir, dir_rel)?;
                let effective_ignore =
                    Self::layer_ancestor_boxignores(pass.base_ignore, pass.root_dir, dir_rel);
                let blocked_by_rules = protected_delete_rules
                    .blocks_recursive_delete_for(dir_rel, &tracked_folder.box_id)
                    || Self::is_item_protected_from_remote_delete(
                        dir_rel,
                        &tracked_folder.box_id,
                        ItemType::Folder,
                        effective_ignore.as_ref(),
                        &protected_delete_rules,
                    );
                if blocked_by_rules || file_count > LEAF_RECURSIVE_MAX_FILES {
                    return self
                        .delete_protected_missing_backup_folder_items(
                            pass,
                            dir_rel,
                            &protected_delete_rules,
                            None,
                            None,
                            remaining_delete_budget,
                        )
                        .await;
                }

                // Even with no overlapping ignore/exclusion rules, verify live Box contents inside
                // bounded folder/page caps before issuing `recursive = true` so untracked remote
                // items (`.boxnote`, `web_link`, remote-only files, `.openboxsync-namemap.json`,
                // or previously ignored items) are never silently wiped.
                let tracked_items = self.store.list_tracked_items_by_prefix(root.id, dir_rel)?;
                let split_folder_ids = if root.sync_mode == SyncMode::BackupUploadOnly {
                    self.store
                        .list_split_folder_box_ids_for_root(root.id)
                        .unwrap_or_default()
                } else {
                    HashSet::new()
                };
                let has_local_blocker = tracked_items.iter().any(|t| {
                    t.name == BOXIGNORE_FILENAME
                        || Self::is_item_protected_from_remote_delete(
                            &t.rel_path,
                            &t.box_id,
                            t.item_type,
                            effective_ignore.as_ref(),
                            &protected_delete_rules,
                        )
                        || (t.item_type == ItemType::File && split_folder_ids.contains(&t.box_id))
                });
                if has_local_blocker {
                    return self
                        .delete_protected_missing_backup_folder_items(
                            pass,
                            dir_rel,
                            &protected_delete_rules,
                            Some(tracked_items),
                            Some(split_folder_ids),
                            remaining_delete_budget,
                        )
                        .await;
                }
                let expected_file_ids: HashSet<&str> = tracked_items
                    .iter()
                    .filter(|t| t.item_type == ItemType::File)
                    .map(|t| t.box_id.as_str())
                    .collect();
                let expected_folder_ids: HashSet<&str> = tracked_items
                    .iter()
                    .filter(|t| {
                        t.item_type == ItemType::Folder && t.box_id != tracked_folder.box_id
                    })
                    .map(|t| t.box_id.as_str())
                    .collect();
                match self
                    .verify_box_subtree_deletable_recursively(
                        &tracked_folder.box_id,
                        &expected_file_ids,
                        &expected_folder_ids,
                        &protected_delete_rules.box_item_ids,
                        pass.cancel,
                        TOP_LEVEL_VERIFY_MAX_FOLDERS,
                        TOP_LEVEL_VERIFY_MAX_PAGES,
                    )
                    .await
                {
                    Ok(Some(true)) => {}
                    Ok(None) => {
                        self.persist_deleted_folder_namemap_parent_before_untrack(
                            root,
                            &tracked_folder,
                            dir_rel,
                        );
                        let removed = self
                            .store
                            .delete_tracked_items_by_prefix(root.id, dir_rel)?;
                        let namemap_rejections = self
                            .flush_deleted_folder_namemap_if_mapped(pass, &tracked_folder, dir_rel)
                            .await?;
                        return Ok(SyncRunReport::Completed {
                            actions_executed: removed,
                            uploads: 0,
                            downloads: 0,
                            remote_moves: 0,
                            local_moves: 0,
                            remote_deletes: 0,
                            local_deletes: 0,
                            small_conflicts_resolved: 0,
                            large_conflicts_flagged: 0,
                            read_only_preserved: 0,
                            read_only_restored: 0,
                            uploads_rejected: namemap_rejections,
                            case_collisions_skipped: 0,
                        });
                    }
                    Ok(Some(false)) => {
                        return self
                            .delete_protected_missing_backup_folder_items(
                                pass,
                                dir_rel,
                                &protected_delete_rules,
                                Some(tracked_items),
                                Some(split_folder_ids),
                                remaining_delete_budget,
                            )
                            .await;
                    }
                    Err(ReconcileError::Api(BoxApiError::Forbidden { message, .. })) => {
                        let _ = self
                            .store
                            .delete_tracked_items_by_prefix(root.id, dir_rel)?;
                        let _ = self.store.log_activity(&NewActivityEntry {
                            level: ActivityLevel::Warn,
                            category: "upload_rejected".to_string(),
                            sync_root_id: Some(root.id),
                            box_id: Some(tracked_folder.box_id),
                            rel_path: Some(dir_rel.to_string()),
                            message: format!(
                                "Cannot delete '{dir_rel}' in read-only Box folder (HTTP 403: {message}); local backup directory left untouched"
                            ),
                            details_json: None,
                        });
                        return Ok(SyncRunReport::Completed {
                            actions_executed: 0,
                            uploads: 0,
                            downloads: 0,
                            remote_moves: 0,
                            local_moves: 0,
                            remote_deletes: 0,
                            local_deletes: 0,
                            small_conflicts_resolved: 0,
                            large_conflicts_flagged: 0,
                            read_only_preserved: 0,
                            read_only_restored: 0,
                            uploads_rejected: 1,
                            case_collisions_skipped: 0,
                        });
                    }
                    Err(err) => return Err(err),
                }

                // Within delete budget (or user explicitly confirmed bulk delete) with zero
                // exclusions overlapping this subtree and verified Box contents: recursively trash
                // the single Box folder and clean SQLite in one indexed transaction.
                self.delete_unprotected_missing_backup_folder_recursive(
                    MissingFolderRecursiveDelete {
                        pass,
                        tracked_folder,
                        dir_rel,
                        file_count,
                        total_bytes,
                        remaining_delete_budget,
                    },
                )
                .await
            }
            Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {
                self.persist_deleted_folder_namemap_parent_before_untrack(
                    root,
                    &tracked_folder,
                    dir_rel,
                );
                let removed = self
                    .store
                    .delete_tracked_items_by_prefix(root.id, dir_rel)?;
                let namemap_rejections = self
                    .flush_deleted_folder_namemap_if_mapped(pass, &tracked_folder, dir_rel)
                    .await?;
                Ok(SyncRunReport::Completed {
                    actions_executed: removed,
                    uploads: 0,
                    downloads: 0,
                    remote_moves: 0,
                    local_moves: 0,
                    remote_deletes: 0,
                    local_deletes: 0,
                    small_conflicts_resolved: 0,
                    large_conflicts_flagged: 0,
                    read_only_preserved: 0,
                    read_only_restored: 0,
                    uploads_rejected: namemap_rejections,
                    case_collisions_skipped: 0,
                })
            }
            Err(err) => Err(err),
        }
    }
}
