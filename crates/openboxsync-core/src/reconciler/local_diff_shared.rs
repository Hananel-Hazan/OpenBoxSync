use super::planner::{
    coalesce_rel_prefixes, is_equal_or_under_any_prefix, remote_snapshot_from_tracked,
    ChangedFilesVerifyContext, FolderMoveBlockingRequest,
};
use super::scanner::{ignore_for_rel_prefix, LocalScanNameConfig};
use super::*;
use crate::safe_namemap::is_reserved_namemap_filename;

/// Returns `true` when `root` is a `BackupUploadOnly` root configured with
/// [`BackupDeletePolicy::KeepOnBox`].
pub(super) fn keep_deleted_on_box_for_root(store: &StateStore, root: &SyncRoot) -> bool {
    if root.sync_mode != SyncMode::BackupUploadOnly {
        return false;
    }
    store
        .get_root_backup_delete_policy(root.id)
        .unwrap_or_default()
        == BackupDeletePolicy::KeepOnBox
}

pub(super) struct LocalBaselineDiffOptions<'a> {
    pub(super) root_dir: &'a Path,
    pub(super) base_ignore: &'a IgnoreFilter,
    pub(super) known_dir_ignore: Option<&'a IgnoreFilter>,
    pub(super) unreadable_prefixes: &'a [String],
    pub(super) keep_deleted_on_box: bool,
    pub(super) collect_added_rels: bool,
}

pub(super) struct LocalBaselineDiff<'a> {
    pub(super) baseline_by_rel: HashMap<&'a str, &'a TrackedItem>,
    pub(super) scoped_baseline: Vec<TrackedItem>,
    pub(super) scoped_local: Vec<LocalSnapshotEntry>,
    pub(super) missing_folders: Vec<&'a TrackedItem>,
    pub(super) missing_or_modified_files: Vec<&'a TrackedItem>,
    pub(super) added_local_rels: Vec<String>,
}

impl LocalBaselineDiff<'_> {
    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.scoped_baseline.is_empty() && self.scoped_local.is_empty()
    }
}

/// Computes the exact in-memory diff between SQLite `baseline` and a local disk snapshot
/// (`0` Box API calls for unchanged files), moving newly added `LocalSnapshotEntry` values
/// by ownership to avoid duplicating large snapshots during initial backups.
pub(super) fn compute_local_vs_baseline_diff<'a>(
    baseline: &'a [TrackedItem],
    local_entries: Vec<LocalSnapshotEntry>,
    opts: LocalBaselineDiffOptions<'_>,
) -> LocalBaselineDiff<'a> {
    let baseline_by_rel: HashMap<&'a str, &'a TrackedItem> =
        baseline.iter().map(|b| (b.rel_path.as_str(), b)).collect();
    let local_by_rel: HashMap<&str, &LocalSnapshotEntry> = local_entries
        .iter()
        .map(|e| (e.rel_path.as_str(), e))
        .collect();

    let mut scoped_baseline_by_id: HashMap<String, TrackedItem> = HashMap::new();
    let mut scoped_local_by_rel: HashMap<String, LocalSnapshotEntry> = HashMap::new();
    let mut missing_folders: Vec<&'a TrackedItem> = Vec::new();
    let mut missing_or_modified_files: Vec<&'a TrackedItem> = Vec::new();
    let mut added_local_rels: Vec<String> = Vec::new();

    let mut sub_ignore_cache: HashMap<String, IgnoreFilter> = HashMap::new();
    for base in baseline {
        if !opts.unreadable_prefixes.is_empty()
            && is_equal_or_under_any_prefix(&base.rel_path, opts.unreadable_prefixes)
        {
            // Preserve tracked items inside unreadable directories (never treat EACCES as delete).
            continue;
        }
        let eff_ignore = if let Some(known) = opts.known_dir_ignore {
            known
        } else {
            let parent_rel = base.rel_path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
            if parent_rel.is_empty() {
                opts.base_ignore
            } else {
                sub_ignore_cache
                    .entry(parent_rel.to_string())
                    .or_insert_with(|| {
                        ignore_for_rel_prefix(opts.root_dir, &base.rel_path, opts.base_ignore)
                    })
            }
        };
        let is_dir_item = base.item_type == ItemType::Folder;
        if eff_ignore.is_box_id_excluded(&base.box_id)
            || eff_ignore.should_ignore_local(&base.rel_path, is_dir_item)
            || (!local_by_rel.contains_key(base.rel_path.as_str())
                && eff_ignore.skips_detected_python_conda_envs()
                && eff_ignore.should_ignore_local_with_disk_root(
                    opts.root_dir,
                    &base.rel_path,
                    is_dir_item,
                ))
        {
            // Newly ignored by `.boxignore` or exclusion rule: untrack cleanly without
            // fetching remotely (never emit DeleteRemote for ignored items).
            scoped_baseline_by_id.insert(base.box_id.clone(), base.clone());
            continue;
        }
        if let Some(loc) = local_by_rel.get(base.rel_path.as_str()) {
            let unchanged_locally = base.item_type == loc.item_type
                && matches!(
                    base.sync_state,
                    SyncState::Synced | SyncState::ConflictPendingUser
                )
                && (base.item_type == ItemType::Folder
                    || (base.size == loc.size as i64 && base.local_mtime_ns == Some(loc.mtime_ns)));
            if !unchanged_locally {
                scoped_baseline_by_id.insert(base.box_id.clone(), base.clone());
                scoped_local_by_rel.insert(loc.rel_path.clone(), (*loc).clone());
                if base.item_type == ItemType::File {
                    missing_or_modified_files.push(base);
                } else {
                    missing_folders.push(base);
                }
            }
        } else {
            // Present in SQLite baseline, missing on local disk (deleted or moved locally).
            scoped_baseline_by_id.insert(base.box_id.clone(), base.clone());
            if !opts.keep_deleted_on_box {
                match base.item_type {
                    ItemType::Folder => missing_folders.push(base),
                    ItemType::File => missing_or_modified_files.push(base),
                }
            }
        }
    }
    // Release borrows into `local_entries` so new local entries can be moved by value
    // without duplicating millions of `LocalSnapshotEntry` records during initial backups.
    drop(local_by_rel);
    drop(sub_ignore_cache);

    for loc in local_entries {
        if !baseline_by_rel.contains_key(loc.rel_path.as_str()) {
            if opts.collect_added_rels {
                added_local_rels.push(loc.rel_path.clone());
            }
            scoped_local_by_rel.insert(loc.rel_path.clone(), loc);
        }
    }

    let mut scoped_baseline: Vec<TrackedItem> = scoped_baseline_by_id.into_values().collect();
    scoped_baseline.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    let mut scoped_local: Vec<LocalSnapshotEntry> = scoped_local_by_rel.into_values().collect();
    scoped_local.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    LocalBaselineDiff {
        baseline_by_rel,
        scoped_baseline,
        scoped_local,
        missing_folders,
        missing_or_modified_files,
        added_local_rels,
    }
}

pub(super) struct LocalDiffRemoteProbeRequest<'a, 'b> {
    pub(super) root: &'a SyncRoot,
    pub(super) root_dir: &'a Path,
    pub(super) trust_inodes: bool,
    pub(super) base_ignore: &'a IgnoreFilter,
    pub(super) name_cfg: LocalScanNameConfig,
    pub(super) allow_full_fallback: bool,
    pub(super) baseline_by_rel: &'a HashMap<&'b str, &'b TrackedItem>,
    pub(super) missing_folders: &'a [&'b TrackedItem],
    pub(super) missing_or_modified_files: Vec<&'b TrackedItem>,
    pub(super) scoped_baseline: Vec<TrackedItem>,
    pub(super) scoped_local: Vec<LocalSnapshotEntry>,
    pub(super) cancel: Option<&'a CancelSignal>,
    pub(super) progress: Option<&'a SyncProgressCallback>,
}

pub(super) struct LocalDiffRemoteState {
    pub(super) scoped_baseline: Vec<TrackedItem>,
    pub(super) scoped_local: Vec<LocalSnapshotEntry>,
    pub(super) shared_sha1_cache: HashMap<String, Option<String>>,
    pub(super) remote_by_id: HashMap<String, RemoteSnapshotEntry>,
    pub(super) parent_listing_cache: HashMap<String, Vec<BoxEntry>>,
    pub(super) pre_moved_local_rels: HashSet<String>,
}

pub(super) enum LocalDiffRemoteProbeOutcome {
    FallbackFullRoot,
    Ready(Box<LocalDiffRemoteState>),
}

impl SyncEngine {
    /// Shared local-diff remote verification pipeline (Steps 2b, 3a, and 3b):
    /// 1. Pre-detects moved/renamed tracked folder subtrees before querying Box API.
    /// 2. Probes coalesced topmost missing/type-changed folders and fetches strictly those subtrees.
    /// 3. Verifies remaining missing/modified tracked files via batched parent listings / `GET /files/{id}`.
    pub(super) async fn probe_local_diff_remote_state<'a, 'b>(
        &self,
        req: LocalDiffRemoteProbeRequest<'a, 'b>,
    ) -> Result<LocalDiffRemoteProbeOutcome, ReconcileError> {
        let LocalDiffRemoteProbeRequest {
            root,
            root_dir,
            trust_inodes,
            base_ignore,
            name_cfg,
            allow_full_fallback,
            baseline_by_rel,
            missing_folders,
            missing_or_modified_files,
            scoped_baseline,
            scoped_local,
            cancel,
            progress,
        } = req;

        let shared_sha1_cache: HashMap<String, Option<String>> = HashMap::new();
        let (pre_folder_moves, scoped_baseline, scoped_local, shared_sha1_cache) = self
            .detect_folder_moves_blocking(FolderMoveBlockingRequest {
                root_dir,
                base_ignore,
                trust_inodes,
                baseline: scoped_baseline,
                local_entries: scoped_local,
                shared_sha1_cache,
                cancel,
            })
            .await?;

        let mut pre_moved_box_ids: HashSet<String> = HashSet::new();
        let mut pre_moved_local_rels: HashSet<String> = HashSet::new();
        for mv in &pre_folder_moves {
            pre_moved_box_ids.insert(mv.folder_box_id.clone());
            pre_moved_local_rels.insert(mv.to_rel_path.clone());
            for (child_box_id, child_local_rel) in &mv.matched_descendants {
                pre_moved_box_ids.insert(child_box_id.clone());
                pre_moved_local_rels.insert(child_local_rel.clone());
            }
        }
        drop(pre_folder_moves);

        let mut remote_by_id: HashMap<String, RemoteSnapshotEntry> = HashMap::new();
        let mut parent_listing_cache: HashMap<String, Vec<BoxEntry>> = HashMap::new();

        if !pre_moved_box_ids.is_empty() {
            for b in &scoped_baseline {
                if pre_moved_box_ids.contains(&b.box_id) {
                    remote_by_id.insert(b.box_id.clone(), remote_snapshot_from_tracked(b));
                }
            }
        }

        // Step 3a: Topmost missing/type-changed folders (excluding pre-matched moved folders).
        let unmatched_missing_folder_rels: Vec<String> = missing_folders
            .iter()
            .filter(|f| !pre_moved_box_ids.contains(&f.box_id))
            .map(|f| f.rel_path.clone())
            .collect();
        let topmost_missing_folder_rels: Vec<String> =
            coalesce_rel_prefixes(&unmatched_missing_folder_rels).unwrap_or_default();
        let mut covered_folder_prefixes: Vec<String> = Vec::new();
        let root_has_wrapped = root.sync_mode == SyncMode::BackupUploadOnly
            && self
                .store
                .has_wrapped_backups_for_root(root.id)
                .unwrap_or(false);
        let remap_backup_entries = (root.sync_mode == SyncMode::BackupUploadOnly
            && !name_cfg.is_zero_overhead_skip())
            || root_has_wrapped;

        for (idx, rel) in topmost_missing_folder_rels.iter().enumerate() {
            check_cancelled(cancel)?;
            let Some(tracked) = baseline_by_rel.get(rel.as_str()).copied() else {
                continue;
            };
            emit_progress(
                progress,
                format!(
                    "Checking removed folder ({}/{}): {rel}",
                    idx + 1,
                    topmost_missing_folder_rels.len()
                ),
                Some(idx + 1),
                Some(topmost_missing_folder_rels.len()),
            );
            match await_cancellable_api(cancel, self.client.get_folder_info(&tracked.box_id)).await
            {
                Ok(entry) => {
                    let is_active = entry.item_status.as_deref().is_none_or(|s| s == "active");
                    if is_active {
                        let pfx_ignore = ignore_for_rel_prefix(root_dir, rel, base_ignore);
                        remote_by_id.insert(
                            entry.id.clone(),
                            RemoteSnapshotEntry {
                                box_id: entry.id.clone(),
                                parent_box_id: entry
                                    .parent
                                    .as_ref()
                                    .map(|p| p.id.clone())
                                    .or_else(|| tracked.parent_box_id.clone()),
                                rel_path: rel.clone(),
                                name: if tracked.remote_name.is_some() {
                                    tracked.name.clone()
                                } else {
                                    entry.name.clone()
                                },
                                item_type: ItemType::Folder,
                                size: 0,
                                sha1: None,
                                etag: entry.etag.clone(),
                                modified_at: entry.modified_at.clone(),
                                content_modified_at: entry.content_modified_at.clone(),
                            },
                        );
                        let sub_entries = fetch_remote_subtrees_concurrent(
                            &self.client,
                            vec![(tracked.box_id.clone(), rel.clone())],
                            &pfx_ignore,
                            DEFAULT_REMOTE_CRAWL_CONCURRENCY,
                            cancel,
                            |_| {},
                        )
                        .await?;
                        let base_by_id: HashMap<&str, &TrackedItem> = if remap_backup_entries {
                            scoped_baseline
                                .iter()
                                .map(|b| (b.box_id.as_str(), b))
                                .collect()
                        } else {
                            HashMap::new()
                        };
                        for mut sub in sub_entries {
                            if remap_backup_entries {
                                if sub.item_type == ItemType::File
                                    && is_reserved_namemap_filename(&sub.name)
                                {
                                    continue;
                                }
                                if let Some(b) = base_by_id.get(sub.box_id.as_str()) {
                                    if sub.rel_path != b.rel_path {
                                        sub.rel_path = b.rel_path.clone();
                                        sub.name = b.name.clone();
                                    }
                                    if root_has_wrapped
                                        && sub.item_type == ItemType::File
                                        && self
                                            .store
                                            .get_wrapped_backup_by_box_id(&b.box_id)?
                                            .is_some()
                                    {
                                        // Box stores the gzip-wrapped payload while SQLite tracks
                                        // uncompressed size/sha1; normalize so deleted folders
                                        // emit `DeleteRemote` rather than a false remote edit.
                                        sub.name = b.name.clone();
                                        sub.size = b.size.max(0) as u64;
                                        sub.sha1 = b.sha1.clone();
                                    }
                                }
                            }
                            remote_by_id.insert(sub.box_id.clone(), sub);
                        }
                    }
                    covered_folder_prefixes.push(rel.clone());
                }
                Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {
                    covered_folder_prefixes.push(rel.clone());
                }
                Err(err) => return Err(err),
            }
        }

        // Step 3b: Missing or modified tracked files NOT already covered by a fetched missing folder.
        let remaining_files: Vec<&TrackedItem> = missing_or_modified_files
            .into_iter()
            .filter(|f| {
                !pre_moved_box_ids.contains(&f.box_id)
                    && !is_equal_or_under_any_prefix(&f.rel_path, &covered_folder_prefixes)
            })
            .collect();
        if self
            .verify_changed_tracked_files_step3b(ChangedFilesVerifyContext {
                root,
                remaining_files,
                baseline_by_rel,
                scoped_local: &scoped_local,
                parent_listing_cache: &mut parent_listing_cache,
                remote_by_id: &mut remote_by_id,
                allow_full_fallback,
                cancel,
                progress,
            })
            .await?
        {
            return Ok(LocalDiffRemoteProbeOutcome::FallbackFullRoot);
        }

        Ok(LocalDiffRemoteProbeOutcome::Ready(Box::new(
            LocalDiffRemoteState {
                scoped_baseline,
                scoped_local,
                shared_sha1_cache,
                remote_by_id,
                parent_listing_cache,
                pre_moved_local_rels,
            },
        )))
    }
}
