use super::{parent_rel_of, remote_snapshot_from_tracked};
use crate::reconciler::*;

pub(in crate::reconciler) struct ChangedFilesVerifyContext<'a, 'b> {
    pub(in crate::reconciler) root: &'a SyncRoot,
    pub(in crate::reconciler) remaining_files: Vec<&'b TrackedItem>,
    pub(in crate::reconciler) baseline_by_rel: &'a HashMap<&'b str, &'b TrackedItem>,
    pub(in crate::reconciler) scoped_local: &'a [LocalSnapshotEntry],
    pub(in crate::reconciler) parent_listing_cache: &'a mut HashMap<String, Vec<BoxEntry>>,
    pub(in crate::reconciler) remote_by_id: &'a mut HashMap<String, RemoteSnapshotEntry>,
    pub(in crate::reconciler) allow_full_fallback: bool,
    pub(in crate::reconciler) cancel: Option<&'a CancelSignal>,
    pub(in crate::reconciler) progress: Option<&'a SyncProgressCallback>,
}

pub(super) struct ParentListingFetchRequest<'a> {
    pub(super) root_name: &'a str,
    pub(super) parents_to_fetch: Vec<String>,
    pub(super) parent_listing_cache: &'a mut HashMap<String, Vec<BoxEntry>>,
    pub(super) progress_verb: &'a str,
    pub(super) progress_stride: usize,
    pub(super) cancel: Option<&'a CancelSignal>,
    pub(super) progress: Option<&'a SyncProgressCallback>,
}

pub(super) fn remote_snapshot_for_verified_tracked_file(
    store: &StateStore,
    root_has_wrapped: bool,
    entry: &BoxEntry,
    tracked: &TrackedItem,
) -> Result<RemoteSnapshotEntry, ReconcileError> {
    if root_has_wrapped
        && store
            .get_wrapped_backup_by_box_id(&tracked.box_id)?
            .is_some()
    {
        let mut snap = remote_snapshot_from_entry(
            entry,
            &tracked.rel_path,
            tracked.size.max(0) as u64,
            tracked.sha1.clone(),
        );
        snap.name = tracked.name.clone();
        snap.size = tracked.size.max(0) as u64;
        snap.sha1 = tracked.sha1.clone();
        return Ok(snap);
    }
    Ok(remote_snapshot_from_entry(
        entry,
        &tracked.rel_path,
        entry.size.unwrap_or(0),
        entry.sha1.clone(),
    ))
}

impl SyncEngine {
    async fn probe_split_files_step3b(
        &self,
        split_files_to_probe: Vec<(&TrackedItem, String)>,
        remote_by_id: &mut HashMap<String, RemoteSnapshotEntry>,
        cancel: Option<&CancelSignal>,
    ) -> Result<(), ReconcileError> {
        let mut iter = split_files_to_probe.into_iter();
        let mut in_flight = FuturesUnordered::new();

        loop {
            let target_conc = self
                .client
                .effective_crawl_concurrency(DEFAULT_REMOTE_CRAWL_CONCURRENCY);
            while in_flight.len() < target_conc {
                if cancel.is_some_and(CancelSignal::is_cancelled) {
                    break;
                }
                let Some((tracked, split_folder_box_id)) = iter.next() else {
                    break;
                };
                let client = self.client.clone();
                in_flight.push(async move {
                    let res = client.get_folder_info(&split_folder_box_id).await;
                    (tracked, res)
                });
            }
            if in_flight.is_empty() {
                break;
            }
            let next_split = if let Some(sig) = cancel {
                tokio::select! {
                    biased;
                    _ = sig.cancelled() => return Err(ReconcileError::Cancelled),
                    item = in_flight.next() => item,
                }
            } else {
                in_flight.next().await
            };
            let Some((tracked, res)) = next_split else {
                break;
            };
            match res {
                Ok(entry) => {
                    let is_active = entry.item_status.as_deref().is_none_or(|s| s == "active");
                    if is_active {
                        remote_by_id.insert(
                            tracked.box_id.clone(),
                            RemoteSnapshotEntry {
                                box_id: tracked.box_id.clone(),
                                parent_box_id: tracked.parent_box_id.clone(),
                                rel_path: tracked.rel_path.clone(),
                                name: tracked.name.clone(),
                                item_type: ItemType::File,
                                size: tracked.size.max(0) as u64,
                                sha1: tracked.sha1.clone(),
                                etag: tracked.etag.clone(),
                                modified_at: entry
                                    .modified_at
                                    .or_else(|| tracked.remote_modified_at.clone()),
                                content_modified_at: entry
                                    .content_modified_at
                                    .or_else(|| tracked.remote_modified_at.clone()),
                            },
                        );
                    }
                }
                Err(BoxApiError::NotFound(_)) => {}
                Err(err) => return Err(ReconcileError::Api(err)),
            }
        }
        Ok(())
    }

    pub(super) async fn fetch_parent_listings_into_cache(
        &self,
        req: ParentListingFetchRequest<'_>,
    ) -> Result<(), ReconcileError> {
        let ParentListingFetchRequest {
            root_name,
            parents_to_fetch,
            parent_listing_cache,
            progress_verb,
            progress_stride,
            cancel,
            progress,
        } = req;
        let total_parents = parents_to_fetch.len();
        let mut fetched = 0usize;
        let mut iter = parents_to_fetch.into_iter();
        let mut in_flight = FuturesUnordered::new();

        loop {
            let target_conc = self
                .client
                .effective_crawl_concurrency(DEFAULT_REMOTE_CRAWL_CONCURRENCY);
            while in_flight.len() < target_conc {
                if cancel.is_some_and(CancelSignal::is_cancelled) {
                    break;
                }
                let Some(pid) = iter.next() else {
                    break;
                };
                let client = self.client.clone();
                in_flight.push(async move {
                    let res = client.list_all_folder_items(&pid).await;
                    (pid, res)
                });
            }
            if in_flight.is_empty() {
                break;
            }
            let next_parent = if let Some(sig) = cancel {
                tokio::select! {
                    biased;
                    _ = sig.cancelled() => return Err(ReconcileError::Cancelled),
                    item = in_flight.next() => item,
                }
            } else {
                in_flight.next().await
            };
            let Some((pid, res)) = next_parent else {
                break;
            };
            let entries = match res {
                Ok(list) => list,
                Err(BoxApiError::NotFound(_)) => Vec::new(),
                Err(err) => return Err(ReconcileError::Api(err)),
            };
            parent_listing_cache.insert(pid, entries);
            fetched += 1;
            if total_parents > 1
                && (total_parents <= 25
                    || fetched == 1
                    || fetched.is_multiple_of(progress_stride)
                    || fetched == total_parents)
            {
                emit_progress(
                    progress,
                    format!("{progress_verb} '{root_name}' ({fetched}/{total_parents})"),
                    Some(fetched),
                    Some(total_parents),
                );
            }
        }
        Ok(())
    }

    async fn verify_singleton_files_step3b(
        &self,
        singleton_files: Vec<&TrackedItem>,
        remote_by_id: &mut HashMap<String, RemoteSnapshotEntry>,
        root_has_wrapped: bool,
        allow_full_fallback: bool,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<bool, ReconcileError> {
        let total_singletons = singleton_files.len();
        let mut completed = 0usize;
        let mut iter = singleton_files.into_iter();
        let mut in_flight = FuturesUnordered::new();

        loop {
            let target_conc = self
                .client
                .effective_crawl_concurrency(DEFAULT_REMOTE_CRAWL_CONCURRENCY);
            while in_flight.len() < target_conc {
                if cancel.is_some_and(CancelSignal::is_cancelled) {
                    break;
                }
                let Some(tracked) = iter.next() else {
                    break;
                };
                let client = self.client.clone();
                let box_id = tracked.box_id.clone();
                in_flight.push(async move {
                    let res = client.get_file_info(&box_id).await;
                    (tracked, res)
                });
            }
            if in_flight.is_empty() {
                break;
            }
            let next_file = if let Some(sig) = cancel {
                tokio::select! {
                    biased;
                    _ = sig.cancelled() => return Err(ReconcileError::Cancelled),
                    item = in_flight.next() => item,
                }
            } else {
                in_flight.next().await
            };
            let Some((tracked, res)) = next_file else {
                break;
            };
            completed += 1;
            if total_singletons > 1
                && (completed == 1 || completed.is_multiple_of(5) || completed == total_singletons)
            {
                emit_progress(
                    progress,
                    format!(
                        "Verifying changed file ({completed}/{total_singletons}): {}",
                        tracked.name
                    ),
                    Some(completed),
                    Some(total_singletons),
                );
            }
            match res {
                Ok(entry) => {
                    let is_active = entry.item_status.as_deref().is_none_or(|s| s == "active");
                    if is_active {
                        let expected_box_name =
                            tracked.remote_name.as_deref().unwrap_or(&tracked.name);
                        let same_name = entry.name == expected_box_name;
                        let same_parent = match (
                            entry.parent.as_ref().map(|p| p.id.as_str()),
                            tracked.parent_box_id.as_deref(),
                        ) {
                            (Some(ep), Some(tp)) => ep == tp,
                            _ => true,
                        };
                        if !same_name || !same_parent {
                            if allow_full_fallback {
                                return Ok(true);
                            }
                        } else {
                            let snap = remote_snapshot_for_verified_tracked_file(
                                &self.store,
                                root_has_wrapped,
                                &entry,
                                tracked,
                            )?;
                            remote_by_id.insert(entry.id.clone(), snap);
                        }
                    }
                }
                Err(BoxApiError::NotFound(_)) => {}
                Err(err) => return Err(ReconcileError::Api(err)),
            }
        }
        Ok(false)
    }

    /// Step 3b shared verifier for missing or locally modified tracked files:
    /// - In `BackupUploadOnly`, skips redundant pre-flight `GET /2.0/files/{id}` for locally
    ///   present regular files that already have a tracked `etag` (`UploadFileVersion` enforces
    ///   `If-Match` and self-heals both `412` and `404` without doubling API calls).
    /// - Fetches batched parent folders (`>= 2` changed files per parent) concurrently with
    ///   `O(1)` lookup by `box_id`, then fetches remaining singleton files concurrently.
    /// - Returns `Ok(true)` when `allow_full_fallback` is true and a tracked file was renamed or
    ///   moved remotely on Box (signalling the caller to run full-root reconciliation).
    pub(in crate::reconciler) async fn verify_changed_tracked_files_step3b<'a, 'b>(
        &self,
        ctx: ChangedFilesVerifyContext<'a, 'b>,
    ) -> Result<bool, ReconcileError> {
        let ChangedFilesVerifyContext {
            root,
            remaining_files,
            baseline_by_rel,
            scoped_local,
            parent_listing_cache,
            remote_by_id,
            allow_full_fallback,
            cancel,
            progress,
        } = ctx;
        if remaining_files.is_empty() {
            return Ok(false);
        }

        let root_has_splits = root.sync_mode == SyncMode::BackupUploadOnly
            && self
                .store
                .has_split_backups_for_root(root.id)
                .unwrap_or(false);
        let root_has_wrapped = root.sync_mode == SyncMode::BackupUploadOnly
            && self
                .store
                .has_wrapped_backups_for_root(root.id)
                .unwrap_or(false);

        let present_local_file_rels: HashSet<&str> = if root.sync_mode == SyncMode::BackupUploadOnly
        {
            scoped_local
                .iter()
                .filter(|l| l.item_type == ItemType::File)
                .map(|l| l.rel_path.as_str())
                .collect()
        } else {
            HashSet::new()
        };

        let mut split_files_to_probe: Vec<(&TrackedItem, String)> = Vec::new();
        let mut parent_counts: HashMap<String, usize> = HashMap::new();
        let mut resolved_parents: Vec<(&TrackedItem, Option<String>)> =
            Vec::with_capacity(remaining_files.len());
        for tracked in remaining_files {
            if root.sync_mode == SyncMode::BackupUploadOnly
                && tracked.etag.is_some()
                && tracked.sync_state == SyncState::Synced
                && present_local_file_rels.contains(tracked.rel_path.as_str())
            {
                remote_by_id.insert(
                    tracked.box_id.clone(),
                    remote_snapshot_from_tracked(tracked),
                );
                continue;
            }
            if root_has_splits {
                if let Some(split_rec) =
                    self.store.get_split_backup_by_folder_id(&tracked.box_id)?
                {
                    split_files_to_probe.push((tracked, split_rec.split_folder_box_id));
                    continue;
                }
            }
            let parent_box_id = tracked.parent_box_id.clone().or_else(|| {
                let p_rel = parent_rel_of(&tracked.rel_path);
                if p_rel.is_empty() {
                    Some(root.box_folder_id.clone())
                } else {
                    baseline_by_rel
                        .get(p_rel)
                        .filter(|b| b.item_type == ItemType::Folder)
                        .map(|b| b.box_id.clone())
                }
            });
            if let Some(ref pid) = parent_box_id {
                *parent_counts.entry(pid.clone()).or_insert(0) += 1;
            }
            resolved_parents.push((tracked, parent_box_id));
        }

        if !split_files_to_probe.is_empty() {
            self.probe_split_files_step3b(split_files_to_probe, remote_by_id, cancel)
                .await?;
        }

        if resolved_parents.is_empty() {
            return Ok(false);
        }

        // 1. Fetch uncached batched parent folders concurrently (2+ changed files in same parent).
        let mut parents_to_fetch: Vec<String> = Vec::new();
        let mut seen_fetch_parents: HashSet<String> = HashSet::new();
        for (_, pid_opt) in &resolved_parents {
            if let Some(pid) = pid_opt {
                if !parent_listing_cache.contains_key(pid)
                    && parent_counts.get(pid).copied().unwrap_or(0) >= 2
                    && seen_fetch_parents.insert(pid.clone())
                {
                    parents_to_fetch.push(pid.clone());
                }
            }
        }
        drop(seen_fetch_parents);

        if !parents_to_fetch.is_empty() {
            self.fetch_parent_listings_into_cache(ParentListingFetchRequest {
                root_name: &root.name,
                parents_to_fetch,
                parent_listing_cache,
                progress_verb: "Verifying changed folders in",
                progress_stride: 10,
                cancel,
                progress,
            })
            .await?;
        }

        // 2. Index cached parent listings by `box_id` for O(1) resolution.
        let mut cached_by_parent_and_id: HashMap<&str, HashMap<&str, &BoxEntry>> = HashMap::new();
        for (_, pid_opt) in &resolved_parents {
            if let Some(pid) = pid_opt.as_deref() {
                if !cached_by_parent_and_id.contains_key(pid) {
                    if let Some((cached_pid, entries)) = parent_listing_cache.get_key_value(pid) {
                        let mut by_id = HashMap::with_capacity(entries.len());
                        for e in entries {
                            by_id.insert(e.id.as_str(), e);
                        }
                        cached_by_parent_and_id.insert(cached_pid.as_str(), by_id);
                    }
                }
            }
        }

        let mut singleton_files: Vec<&TrackedItem> = Vec::new();
        for (tracked, parent_box_id_opt) in resolved_parents {
            if let Some(entry) = parent_box_id_opt
                .as_deref()
                .and_then(|pid| cached_by_parent_and_id.get(pid))
                .and_then(|by_id| by_id.get(tracked.box_id.as_str()))
                .copied()
            {
                let is_active = entry.item_status.as_deref().is_none_or(|s| s == "active");
                if is_active {
                    let expected_box_name = tracked.remote_name.as_deref().unwrap_or(&tracked.name);
                    if entry.name != expected_box_name {
                        if allow_full_fallback {
                            return Ok(true);
                        }
                    } else {
                        let snap = remote_snapshot_for_verified_tracked_file(
                            &self.store,
                            root_has_wrapped,
                            entry,
                            tracked,
                        )?;
                        remote_by_id.insert(entry.id.clone(), snap);
                    }
                }
                continue;
            }
            singleton_files.push(tracked);
        }
        drop(cached_by_parent_and_id);

        // 3. Verify remaining singleton files concurrently via `GET /2.0/files/{id}`.
        if !singleton_files.is_empty() {
            return self
                .verify_singleton_files_step3b(
                    singleton_files,
                    remote_by_id,
                    root_has_wrapped,
                    allow_full_fallback,
                    cancel,
                    progress,
                )
                .await;
        }

        Ok(false)
    }
}
