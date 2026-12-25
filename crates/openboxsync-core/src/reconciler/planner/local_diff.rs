use super::step3b_verify::ParentListingFetchRequest;
use super::{
    coalesce_rel_prefixes, normalize_local_rel_path, reconcile_three_way_with_inode_policy,
    CircuitBreakerTripInput, ThreeWayBlockingRequest,
};
use crate::reconciler::backup_chunked::{BackupChunkedRunRequest, BackupScanCheckpoint};
use crate::reconciler::executor::{leave_out_unreadable, ExecutePlanRequest, FolderMapScope};
use crate::reconciler::local_diff_shared::{
    compute_local_vs_baseline_diff, keep_deleted_on_box_for_root, LocalBaselineDiffOptions,
    LocalDiffRemoteProbeOutcome, LocalDiffRemoteProbeRequest,
};
use crate::reconciler::scanner::{
    ignore_for_rel_prefix, probe_backup_top_level_units,
    scan_local_subtree_checked_with_policy_and_lookup_and_progress, LocalScanNameConfig,
    LocalScanPolicy,
};
use crate::reconciler::*;
use crate::safe_namemap::is_reserved_namemap_filename;

struct AddedLocalParentsContext<'a, 'b> {
    root: &'a SyncRoot,
    root_dir: &'a Path,
    base_ignore: &'a IgnoreFilter,
    baseline_by_rel: &'a HashMap<&'b str, &'b TrackedItem>,
    pre_moved_local_rels: &'a HashSet<String>,
    parent_listing_cache: &'a mut HashMap<String, Vec<BoxEntry>>,
    remote_by_id: &'a mut HashMap<String, RemoteSnapshotEntry>,
    cancel: Option<&'a CancelSignal>,
    progress: Option<&'a SyncProgressCallback>,
}

struct ChunkedBackupProbeRequest<'a> {
    root: &'a SyncRoot,
    root_dir: &'a Path,
    trust_inodes: bool,
    base_ignore: &'a IgnoreFilter,
    name_cfg: LocalScanNameConfig,
    yield_probe: Option<&'a BackupYieldProbe>,
    cancel: Option<&'a CancelSignal>,
    progress: Option<&'a SyncProgressCallback>,
}

impl SyncEngine {
    /// Runs a reconcile + execute pass for `root`.
    /// When `scan_local` is `false` (e.g., `LowFreqClone` outside its 24h local scan),
    /// remote updates are still applied live without scanning local disk.
    pub async fn reconcile_and_sync_root(
        &self,
        root: &SyncRoot,
        scan_local: bool,
    ) -> Result<SyncRunReport, ReconcileError> {
        self.reconcile_and_sync_root_with_hooks(root, scan_local, None, None)
            .await
    }

    /// Runs a full remote + optional local reconcile pass with cooperative cancellation and live
    /// progress reporting so interactive user operations can preempt long background scans.
    pub async fn reconcile_and_sync_root_with_hooks(
        &self,
        root: &SyncRoot,
        scan_local: bool,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        if root.sync_mode == SyncMode::OnlineOnly {
            return Ok(SyncRunReport::empty_completed());
        }
        self.store.retry_blocked_changes_of(root.id)?;
        let started_at = format_utc(Utc::now());
        let report = self
            .compare_with_box_and_sync(root, scan_local, cancel, progress)
            .await?;
        if matches!(report, SyncRunReport::Completed { .. }) {
            self.store.forget_solved_blocked_changes(root.id)?;
            if scan_local {
                self.store
                    .forget_solved_skipped_paths(root.id, &[], &started_at)?;
            }
        }
        Ok(report)
    }

    async fn compare_with_box_and_sync(
        &self,
        root: &SyncRoot,
        scan_local: bool,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        check_cancelled(cancel)?;
        let root_dir = effective_sync_root_path(root).to_path_buf();
        self.verify_sync_root_marker(root, &root_dir)?;
        let trust_inodes = self.root_supports_posix_inodes(&root_dir);
        self.settle_unfinished_work(root, &root_dir, trust_inodes, cancel)
            .await?;

        // Untrack any baseline items newly matched by ignore rules / `.boxignore` BEFORE 3-way
        // reconciliation so `LowFreqClone` (`scan_local == false`) never emits `DeleteLocal` on
        // newly-ignored files.
        let _ = self
            .untrack_ignored_async(root.id, &root_dir, None, &[])
            .await?;

        let ignore = self.store.load_root_ignore_filter(root.id, &root_dir)?;

        emit_progress(
            progress,
            format!("Scanning Box folders in '{}'", root.name),
            Some(0),
            None,
        );
        let root_name_for_cb = root.name.clone();
        let remote = fetch_remote_subtrees_with_options(
            &self.client,
            vec![(root.box_folder_id.clone(), String::new())],
            RemoteCrawlOptions {
                ignore: &ignore,
                local_root_for_sub_boxignore: Some(&root_dir),
                concurrency: DEFAULT_REMOTE_CRAWL_CONCURRENCY,
                cancel,
            },
            |_, _| true,
            |p| {
                if p.folders_completed == 0 || p.folders_completed % 5 == 0 {
                    let detail = match p.current_path.as_deref() {
                        Some(cur) if !cur.is_empty() => {
                            format!("Scanning Box ({} folders): {cur}", p.folders_completed)
                        }
                        _ => format!(
                            "Scanning Box folders in '{}' ({} folders)",
                            root_name_for_cb, p.folders_completed
                        ),
                    };
                    emit_progress(
                        progress,
                        detail,
                        Some(p.folders_completed),
                        Some(p.folders_completed + p.folders_queued),
                    );
                }
            },
        )
        .await?;
        check_cancelled(cancel)?;

        let mut baseline = self.store.list_tracked_items_for_root(root.id)?;
        let name_cfg = self.backup_scan_name_config(root);
        let recovery_namemap_rejections = self
            .flush_pending_namemap_parents_if_any(root, &root_dir, cancel)
            .await?;

        let (local, case_collisions_skipped, unreadable_prefixes) = if scan_local {
            emit_progress(
                progress,
                format!("Scanning local disk in '{}'", root.name),
                None,
                None,
            );
            let scan_root_dir = root_dir.clone();
            let scan_ignore = ignore.clone();
            let scan_missing_disks = self.store.missing_disks(root.id)?;
            let scan_cancel = cancel.cloned();
            let scan_progress = progress.cloned();
            let scan_root_name = root.name.clone();
            let (scan_out, returned_baseline) = tokio::task::spawn_blocking(move || {
                // `list_tracked_items_for_root` returns rows sorted by `rel_path ASC`; verify
                // before binary-searching so we avoid cloning `baseline.len()` `String` paths
                // into a `HashSet<String>` upfront.
                if !baseline.windows(2).all(|w| w[0].rel_path <= w[1].rel_path) {
                    baseline.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
                }
                let scan_res = {
                    let tracked_remote_names: Option<HashMap<&str, &str>> =
                        if name_cfg.preserve_tracked_invalid_names {
                            Some(
                                baseline
                                    .iter()
                                    .filter_map(|b| {
                                        b.remote_name.as_deref().map(|rn| (b.rel_path.as_str(), rn))
                                    })
                                    .collect(),
                            )
                        } else {
                            None
                        };
                    let is_tracked = |rel: &str| {
                        baseline
                            .binary_search_by(|b| b.rel_path.as_str().cmp(rel))
                            .is_ok()
                    };
                    let existing_remote = |rel: &str| {
                        tracked_remote_names
                            .as_ref()
                            .and_then(|m| m.get(rel).map(|rn| (*rn).to_string()))
                    };
                    scan_local_subtree_checked_with_policy_and_lookup_and_progress(
                        &scan_root_dir,
                        "",
                        &scan_ignore,
                        LocalScanPolicy {
                            is_tracked: &is_tracked,
                            existing_remote_name: &existing_remote,
                            name_cfg,
                            trust_posix_inodes: trust_inodes,
                            missing_disks: &scan_missing_disks,
                        },
                        scan_cancel.as_ref(),
                        |p| {
                            if p.dirs_scanned > 0 && p.dirs_scanned % 200 == 0 {
                                emit_progress(
                                    scan_progress.as_ref(),
                                    format!(
                                        "Scanning local disk in '{}' ({} folders)",
                                        scan_root_name, p.dirs_scanned
                                    ),
                                    Some(p.dirs_scanned),
                                    None,
                                );
                            }
                        },
                    )
                };
                scan_res.map(|out| (out, baseline))
            })
            .await
            .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))??;
            baseline = returned_baseline;
            if !scan_out.unreadable_prefixes.is_empty() {
                log_unreadable_scan_prefixes(&self.store, root.id, &scan_out.unreadable_prefixes);
            }
            let existing_rejected = self.store.list_rejected_uploads_for_root(root.id)?;
            let skipped = self.sync_scan_warnings(
                root.id,
                &existing_rejected,
                &scan_out.case_collisions,
                &scan_out.invalid_names,
            )?;
            (
                Some(scan_out.entries),
                skipped,
                scan_out.unreadable_prefixes,
            )
        } else {
            (None, 0, Vec::new())
        };
        check_cancelled(cancel)?;

        let mut remote =
            if root.sync_mode == SyncMode::BackupUploadOnly && !name_cfg.is_zero_overhead_skip() {
                let base_by_id: HashMap<&str, &TrackedItem> =
                    baseline.iter().map(|b| (b.box_id.as_str(), b)).collect();
                remote
                    .into_iter()
                    .filter(|r| {
                        !(r.item_type == ItemType::File && is_reserved_namemap_filename(&r.name))
                    })
                    .map(|mut r| {
                        if let Some(b) = base_by_id.get(r.box_id.as_str()) {
                            if r.rel_path != b.rel_path {
                                r.rel_path = b.rel_path.clone();
                                r.name = b.name.clone();
                            }
                        }
                        r
                    })
                    .collect()
            } else {
                remote
            };

        leave_out_unreadable(
            &self.store,
            root.id,
            &mut baseline,
            &mut remote,
            &unreadable_prefixes,
        )?;

        let remote = if keep_deleted_on_box_for_root(&self.store, root) {
            if let Some(ref local_entries) = local {
                let local_rels: HashSet<&str> =
                    local_entries.iter().map(|l| l.rel_path.as_str()).collect();
                let missing_tracked_ids: HashSet<&str> = baseline
                    .iter()
                    .filter(|b| !local_rels.contains(b.rel_path.as_str()))
                    .map(|b| b.box_id.as_str())
                    .collect();
                remote
                    .into_iter()
                    .filter(|r| !missing_tracked_ids.contains(r.box_id.as_str()))
                    .collect()
            } else {
                remote
            }
        } else {
            remote
        };

        let mut effective_policy = self.policy.clone();
        effective_policy.max_local_deletes_per_batch = self.resolve_root_delete_limit(root);

        let (outcome, baseline, local, remote) = self
            .reconcile_three_way_blocking_with_request(ThreeWayBlockingRequest {
                root_id: root.id,
                root_dir: &root_dir,
                trust_inodes,
                baseline,
                local_entries: local,
                remote_entries: remote,
                shared_sha1_cache: HashMap::new(),
                policy: effective_policy,
                cancel,
            })
            .await?;

        match outcome {
            ReconcileOutcome::CircuitBreakerTripped {
                sync_root_id: _,
                detected_file_deletes,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            } => self.record_circuit_breaker_trip(CircuitBreakerTripInput {
                root,
                detected_file_deletes,
                already_deleted_before_trip: 0,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            }),
            ReconcileOutcome::Planned { actions } => {
                let filtered_actions = if let Some(ref local_entries) = local {
                    let rejected = self.store.list_rejected_uploads_for_root(root.id)?;
                    self.filter_unchanged_rejected_actions(
                        root.id,
                        local_entries,
                        &rejected,
                        actions,
                    )?
                } else {
                    actions
                };
                drop(baseline);
                drop(local);
                drop(remote);
                trim_allocator_heap();
                let mut report = self
                    .execute_plan_with_request(ExecutePlanRequest {
                        root,
                        root_dir: &root_dir,
                        trust_inodes,
                        case_collisions_skipped,
                        actions: filtered_actions,
                        folder_map_scope: FolderMapScope::AllForRoot,
                        deferred_heavy_sink: None,
                        yield_probe: None,
                        cancel,
                        progress,
                    })
                    .await?;
                if recovery_namemap_rejections > 0 {
                    if let SyncRunReport::Completed {
                        ref mut uploads_rejected,
                        ..
                    } = report
                    {
                        *uploads_rejected += recovery_namemap_rejections;
                    }
                }
                trim_allocator_heap();
                if scan_local {
                    self.store
                        .update_sync_root_last_full_scan(root.id, Utc::now())?;
                }
                Ok(report)
            }
        }
    }

    /// Brings all of `root` up to date: compared with Box when changes there may have been missed
    /// ([`SyncRoot::must_compare_with_box`]), otherwise only this computer's files with what is
    /// recorded about them, which asks Box about changed items alone.
    ///
    /// When something in this folder on Box cannot be read, the comparison stays due
    /// ([`WholeRootPass::comparison_error`]), but the changes made on this computer are synced all
    /// the same.
    pub async fn reconcile_whole_root_with_hooks(
        &self,
        root: &SyncRoot,
        yield_probe: Option<&BackupYieldProbe>,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<WholeRootPass, ReconcileError> {
        if root.must_compare_with_box() {
            let compared = self
                .reconcile_and_sync_root_with_hooks(root, true, cancel, progress)
                .await;
            match compared {
                Err(err) if !err.concerns_every_folder() => {
                    tracing::warn!(
                        root_id = root.id,
                        error = %err,
                        "folder could not be compared with Box; syncing only the local changes"
                    );
                    let report = self
                        .reconcile_local_full_disk_diff_with_hooks(root, cancel, progress)
                        .await?;
                    return Ok(WholeRootPass {
                        report,
                        comparison_error: Some(err),
                    });
                }
                other => return other.map(WholeRootPass::from),
            }
        }
        self.reconcile_local_full_disk_diff_with_yield_hooks(root, yield_probe, cancel, progress)
            .await
            .map(WholeRootPass::from)
    }

    /// Records that a pass over this computer's side of `root` is complete. It does not replace a
    /// comparison with Box that is still due.
    fn record_full_local_pass(
        &self,
        root: &SyncRoot,
        started_at: &str,
    ) -> Result<(), ReconcileError> {
        self.store
            .forget_solved_skipped_paths(root.id, &[], started_at)?;
        if !root.must_compare_with_box() {
            self.store
                .update_sync_root_last_full_scan(root.id, Utc::now())?;
        }
        Ok(())
    }

    /// Reconciles local disk changes across `root` by diffing the full local tree against SQLite
    /// `tracked_items` first and querying Box API ONLY for locally added, modified, moved, or
    /// deleted items (never crawling untouched remote Box folders).
    pub async fn reconcile_local_full_disk_diff(
        &self,
        root: &SyncRoot,
    ) -> Result<SyncRunReport, ReconcileError> {
        self.reconcile_local_full_disk_diff_with_hooks(root, None, None)
            .await
    }

    /// Local-first full-disk delta reconciliation with cooperative cancellation and live progress.
    /// Safe on non-POSIX-inode volumes (`fuseblk` / VeraCrypt / exFAT / NTFS): detects moves via
    /// local size + SHA-1 matching and enforces the `>50` mass-delete circuit breaker without ever
    /// issuing a full remote Box folder crawl.
    pub async fn reconcile_local_full_disk_diff_with_hooks(
        &self,
        root: &SyncRoot,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        self.reconcile_local_full_disk_diff_with_yield_hooks(root, None, cancel, progress)
            .await
    }

    async fn maybe_run_chunked_backup_for_root(
        &self,
        req: ChunkedBackupProbeRequest<'_>,
    ) -> Result<Option<SyncRunReport>, ReconcileError> {
        let ChunkedBackupProbeRequest {
            root,
            root_dir,
            trust_inodes,
            base_ignore,
            name_cfg,
            yield_probe,
            cancel,
            progress,
        } = req;
        if root.sync_mode != SyncMode::BackupUploadOnly
            || self.backup_subtree_checkpoint_threshold == 0
        {
            return Ok(None);
        }
        let ckpt_key = backup_checkpoint_meta_key(root.id);
        let existing_ckpt: Option<BackupScanCheckpoint> = self
            .store
            .get_meta(&ckpt_key)?
            .and_then(|raw| serde_json::from_str(&raw).ok());
        let has_large_tracked_baseline = self
            .store
            .count_tracked_items_for_root(root.id)
            .unwrap_or(0)
            >= self.backup_subtree_checkpoint_threshold as i64;
        let skip_count_probe = existing_ckpt.is_some() || has_large_tracked_baseline;
        let should_chunk = if skip_count_probe {
            true
        } else {
            let probe_root_dir = root_dir.to_path_buf();
            let probe_ignore = base_ignore.clone();
            let probe_missing_disks = self.store.missing_disks(root.id)?;
            let probe_cancel = cancel.cloned();
            let threshold = self.backup_subtree_checkpoint_threshold;
            tokio::task::spawn_blocking(move || {
                probe_backup_top_level_units(
                    &probe_root_dir,
                    ScanContext::new(&probe_ignore, &probe_missing_disks),
                    name_cfg,
                    trust_inodes,
                    threshold,
                    false,
                    probe_cancel.as_ref(),
                )
            })
            .await
            .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))??
        };

        if !should_chunk {
            return Ok(None);
        }

        let preset_gen_key = format!("ignore_preset_gen:{}", root.id);
        let saved_gen = self.store.get_meta(&preset_gen_key)?;
        let mut pre_untracked_actions = 0usize;
        if saved_gen.as_deref() != Some(CURRENT_IGNORE_PRESET_GENERATION) {
            if self
                .store
                .count_tracked_items_for_root(root.id)
                .unwrap_or(0)
                > 0
            {
                let untrack_rep = self
                    .untrack_ignored_async(root.id, root_dir, None, &[])
                    .await?;
                pre_untracked_actions = untrack_rep.untracked_files + untrack_rep.untracked_folders;
            }
            let _ = self
                .store
                .set_meta(&preset_gen_key, CURRENT_IGNORE_PRESET_GENERATION);
        }
        let report = self
            .reconcile_backup_upload_only_chunked_with_hooks(BackupChunkedRunRequest {
                root,
                root_dir,
                trust_inodes,
                pre_untracked_actions,
                base_ignore,
                existing_ckpt,
                yield_probe,
                cancel,
                progress,
            })
            .await?;
        Ok(Some(report))
    }

    /// Step 3c: Checks Box parent folders for topmost newly added local items on non-backup roots.
    async fn check_added_local_parents_step3c<'a, 'b>(
        &self,
        mut added_local_rels: Vec<String>,
        ctx: AddedLocalParentsContext<'a, 'b>,
    ) -> Result<(), ReconcileError> {
        let AddedLocalParentsContext {
            root,
            root_dir,
            base_ignore,
            baseline_by_rel,
            pre_moved_local_rels,
            parent_listing_cache,
            remote_by_id,
            cancel,
            progress,
        } = ctx;

        added_local_rels.retain(|rel| !pre_moved_local_rels.contains(rel));
        added_local_rels.sort();
        let topmost_added_rels: Vec<String> =
            coalesce_rel_prefixes(&added_local_rels).unwrap_or_default();
        drop(added_local_rels);

        let mut added_with_tracked_parent: Vec<(String, String, String, String)> = Vec::new();
        let mut missing_parent_ids_set: HashSet<String> = HashSet::new();
        let mut missing_parent_ids: Vec<String> = Vec::new();
        for rel in topmost_added_rels {
            let (parent_rel, base_name) = match rel.rsplit_once('/') {
                Some((p, n)) => (p, n),
                None => ("", rel.as_str()),
            };
            let parent_box_id = if parent_rel.is_empty() {
                root.box_folder_id.clone()
            } else if let Some(parent_tracked) = baseline_by_rel
                .get(parent_rel)
                .copied()
                .filter(|b| b.item_type == ItemType::Folder)
            {
                parent_tracked.box_id.clone()
            } else {
                continue;
            };
            if !parent_listing_cache.contains_key(&parent_box_id)
                && missing_parent_ids_set.insert(parent_box_id.clone())
            {
                missing_parent_ids.push(parent_box_id.clone());
            }
            added_with_tracked_parent.push((
                parent_rel.to_string(),
                base_name.to_string(),
                parent_box_id,
                rel,
            ));
        }
        drop(missing_parent_ids_set);

        if !missing_parent_ids.is_empty() {
            self.fetch_parent_listings_into_cache(ParentListingFetchRequest {
                root_name: &root.name,
                parents_to_fetch: missing_parent_ids,
                parent_listing_cache,
                progress_verb: "Checking Box parent folders in",
                progress_stride: 25,
                cancel,
                progress,
            })
            .await?;
        }

        // Index active entries per cached parent folder by lowercase name for O(1) lookup.
        let mut parent_active_by_lower: HashMap<&str, HashMap<String, &BoxEntry>> =
            HashMap::with_capacity(parent_listing_cache.len());
        for (pid, entries) in parent_listing_cache.iter() {
            let mut by_name = HashMap::with_capacity(entries.len());
            for e in entries {
                if e.item_status.as_deref().is_none_or(|s| s == "active") {
                    by_name.entry(e.name.to_ascii_lowercase()).or_insert(e);
                }
            }
            parent_active_by_lower.insert(pid.as_str(), by_name);
        }

        for (parent_rel, base_name, parent_box_id, rel) in &added_with_tracked_parent {
            check_cancelled(cancel)?;
            if let Some(matched) = parent_active_by_lower
                .get(parent_box_id.as_str())
                .and_then(|by_name| by_name.get(&base_name.to_ascii_lowercase()))
                .copied()
                .cloned()
            {
                let pfx_ignore = ignore_for_rel_prefix(root_dir, rel, base_ignore);
                let matched_rel = if parent_rel.is_empty() {
                    matched.name.clone()
                } else {
                    format!("{parent_rel}/{}", matched.name)
                };
                if !pfx_ignore.should_ignore_remote(
                    &matched.id,
                    &matched.item_type,
                    &matched_rel,
                    &matched.name,
                ) && !remote_by_id.contains_key(&matched.id)
                {
                    match matched.item_type.as_str() {
                        "file" => {
                            remote_by_id.insert(
                                matched.id.clone(),
                                remote_snapshot_from_entry(
                                    &matched,
                                    &matched_rel,
                                    matched.size.unwrap_or(0),
                                    matched.sha1.clone(),
                                ),
                            );
                        }
                        "folder" => {
                            let matched_id = matched.id.clone();
                            remote_by_id.insert(
                                matched.id.clone(),
                                RemoteSnapshotEntry {
                                    box_id: matched.id,
                                    parent_box_id: matched
                                        .parent
                                        .as_ref()
                                        .map(|p| p.id.clone())
                                        .or_else(|| Some(parent_box_id.clone())),
                                    rel_path: matched_rel.clone(),
                                    name: matched.name,
                                    item_type: ItemType::Folder,
                                    size: 0,
                                    sha1: None,
                                    etag: matched.etag,
                                    modified_at: matched.modified_at,
                                    content_modified_at: matched.content_modified_at,
                                },
                            );
                            let sub_entries = fetch_remote_subtrees_concurrent(
                                &self.client,
                                vec![(matched_id, matched_rel)],
                                &pfx_ignore,
                                DEFAULT_REMOTE_CRAWL_CONCURRENCY,
                                cancel,
                                |_| {},
                            )
                            .await?;
                            for sub in sub_entries {
                                remote_by_id.insert(sub.box_id.clone(), sub);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        Ok(())
    }

    pub async fn reconcile_local_full_disk_diff_with_yield_hooks(
        &self,
        root: &SyncRoot,
        yield_probe: Option<&BackupYieldProbe>,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        if root.sync_mode == SyncMode::OnlineOnly {
            return Ok(SyncRunReport::empty_completed());
        }
        check_cancelled(cancel)?;
        let started_at = format_utc(Utc::now());

        let root_dir = effective_sync_root_path(root).to_path_buf();
        self.verify_sync_root_marker(root, &root_dir)?;
        let trust_inodes = self.root_supports_posix_inodes(&root_dir);
        self.settle_unfinished_work(root, &root_dir, trust_inodes, cancel)
            .await?;

        let base_ignore = self.store.load_root_ignore_filter(root.id, &root_dir)?;
        let name_cfg = self.backup_scan_name_config(root);

        if let Some(chunked_report) = self
            .maybe_run_chunked_backup_for_root(ChunkedBackupProbeRequest {
                root,
                root_dir: &root_dir,
                trust_inodes,
                base_ignore: &base_ignore,
                name_cfg,
                yield_probe,
                cancel,
                progress,
            })
            .await?
        {
            return Ok(chunked_report);
        }

        // Untrack newly-ignored rows (honoring nested `sub/.boxignore` `!negation` overrides)
        // before diffing SQLite baseline against disk so newly-ignored files never trigger
        // `DeleteRemote` and `!negated` files in `sub/.boxignore` stay tracked.
        let untrack_rep = self
            .untrack_ignored_async(root.id, &root_dir, None, &[])
            .await?;
        let pre_untracked_actions = untrack_rep.untracked_files + untrack_rep.untracked_folders;

        let recovery_namemap_rejections = self
            .flush_pending_namemap_parents_if_any(root, &root_dir, cancel)
            .await?;

        let mut all_baseline = self.store.list_tracked_items_for_root(root.id)?;

        emit_progress(
            progress,
            format!("Checking local changes in '{}'", root.name),
            None,
            None,
        );

        // 1. Scan local disk off Tokio async workers (metadata-only, zero Box API calls).
        // Move `all_baseline` into the blocking task and return it untouched so we never clone
        // all `rel_path` strings into a separate `HashSet<String>`.
        let scan_root_dir = root_dir.clone();
        let scan_ignore = base_ignore.clone();
        let scan_missing_disks = self.store.missing_disks(root.id)?;
        let scan_cancel = cancel.cloned();
        let scan_progress = progress.cloned();
        let scan_root_name = root.name.clone();
        let (scan_out, all_baseline) = tokio::task::spawn_blocking(move || {
            if !all_baseline
                .windows(2)
                .all(|w| w[0].rel_path <= w[1].rel_path)
            {
                all_baseline.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
            }
            let scan_res = {
                let tracked_remote_names: Option<HashMap<&str, &str>> =
                    if name_cfg.preserve_tracked_invalid_names {
                        Some(
                            all_baseline
                                .iter()
                                .filter_map(|b| {
                                    b.remote_name.as_deref().map(|rn| (b.rel_path.as_str(), rn))
                                })
                                .collect(),
                        )
                    } else {
                        None
                    };
                let is_tracked = |rel: &str| {
                    all_baseline
                        .binary_search_by(|b| b.rel_path.as_str().cmp(rel))
                        .is_ok()
                };
                let existing_remote = |rel: &str| {
                    tracked_remote_names
                        .as_ref()
                        .and_then(|m| m.get(rel).map(|rn| (*rn).to_string()))
                };
                scan_local_subtree_checked_with_policy_and_lookup_and_progress(
                    &scan_root_dir,
                    "",
                    &scan_ignore,
                    LocalScanPolicy {
                        is_tracked: &is_tracked,
                        existing_remote_name: &existing_remote,
                        name_cfg,
                        trust_posix_inodes: trust_inodes,
                        missing_disks: &scan_missing_disks,
                    },
                    scan_cancel.as_ref(),
                    |p| {
                        if p.dirs_scanned > 0 && p.dirs_scanned % 250 == 0 {
                            emit_progress(
                                scan_progress.as_ref(),
                                format!(
                                    "Checking local changes in '{}' ({} folders)",
                                    scan_root_name, p.dirs_scanned
                                ),
                                Some(p.dirs_scanned),
                                None,
                            );
                        }
                    },
                )
            };
            scan_res.map(|out| (out, all_baseline))
        })
        .await
        .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))??;
        check_cancelled(cancel)?;

        let existing_rejected = self.store.list_rejected_uploads_for_root(root.id)?;
        let case_collisions_skipped = self.sync_scan_warnings(
            root.id,
            &existing_rejected,
            &scan_out.case_collisions,
            &scan_out.invalid_names,
        )?;
        drop(existing_rejected);
        let unreadable_prefixes = scan_out.unreadable_prefixes;
        if !unreadable_prefixes.is_empty() {
            log_unreadable_scan_prefixes(&self.store, root.id, &unreadable_prefixes);
        }

        // 2. Compute exact local-vs-baseline diff in memory (0 Box API calls for unchanged files).
        let keep_deleted_on_box = keep_deleted_on_box_for_root(&self.store, root);
        let diff = compute_local_vs_baseline_diff(
            &all_baseline,
            scan_out.entries,
            LocalBaselineDiffOptions {
                root_dir: &root_dir,
                base_ignore: &base_ignore,
                known_dir_ignore: None,
                unreadable_prefixes: &unreadable_prefixes,
                keep_deleted_on_box,
                collect_added_rels: root.sync_mode != SyncMode::BackupUploadOnly,
            },
        );

        if diff.is_empty() {
            let _ = self.store.delete_meta(&backup_checkpoint_meta_key(root.id));
            self.record_full_local_pass(root, &started_at)?;
            return Ok(SyncRunReport::Completed {
                actions_executed: pre_untracked_actions,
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
                uploads_rejected: recovery_namemap_rejections,
                case_collisions_skipped,
            });
        }

        // 2b, 3a, 3b: Pre-detect moved folder subtrees and verify missing/modified items on Box.
        let allow_full_fallback = root.sync_mode != SyncMode::BackupUploadOnly;
        let probe_state = match self
            .probe_local_diff_remote_state(LocalDiffRemoteProbeRequest {
                root,
                root_dir: &root_dir,
                trust_inodes,
                base_ignore: &base_ignore,
                name_cfg,
                allow_full_fallback,
                baseline_by_rel: &diff.baseline_by_rel,
                missing_folders: &diff.missing_folders,
                missing_or_modified_files: diff.missing_or_modified_files,
                scoped_baseline: diff.scoped_baseline,
                scoped_local: diff.scoped_local,
                cancel,
                progress,
            })
            .await?
        {
            LocalDiffRemoteProbeOutcome::FallbackFullRoot => {
                return self
                    .reconcile_and_sync_root_with_hooks(root, true, cancel, progress)
                    .await;
            }
            LocalDiffRemoteProbeOutcome::Ready(state) => *state,
        };

        let mut remote_by_id = probe_state.remote_by_id;
        let mut parent_listing_cache = probe_state.parent_listing_cache;
        let scoped_baseline = probe_state.scoped_baseline;
        let scoped_local = probe_state.scoped_local;
        let shared_sha1_cache = probe_state.shared_sha1_cache;
        let pre_moved_local_rels = probe_state.pre_moved_local_rels;

        // 3c. Topmost newly added local items (skipped for `BackupUploadOnly` roots).
        if root.sync_mode != SyncMode::BackupUploadOnly {
            self.check_added_local_parents_step3c(
                diff.added_local_rels,
                AddedLocalParentsContext {
                    root,
                    root_dir: &root_dir,
                    base_ignore: &base_ignore,
                    baseline_by_rel: &diff.baseline_by_rel,
                    pre_moved_local_rels: &pre_moved_local_rels,
                    parent_listing_cache: &mut parent_listing_cache,
                    remote_by_id: &mut remote_by_id,
                    cancel,
                    progress,
                },
            )
            .await?;
        }
        check_cancelled(cancel)?;
        drop(diff.missing_folders);
        drop(diff.baseline_by_rel);
        drop(all_baseline);
        drop(parent_listing_cache);
        drop(pre_moved_local_rels);

        let mut remote_entries: Vec<RemoteSnapshotEntry> = remote_by_id.into_values().collect();
        remote_entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

        // 4. Run 3-way reconcile on the exact changed set (preserving move matching & delete guard).
        let mut effective_policy = self.policy.clone();
        effective_policy.max_local_deletes_per_batch = self.resolve_root_delete_limit(root);
        let (outcome, scoped_baseline, scoped_local_opt, remote_entries) = self
            .reconcile_three_way_blocking_with_request(ThreeWayBlockingRequest {
                root_id: root.id,
                root_dir: &root_dir,
                trust_inodes,
                baseline: scoped_baseline,
                local_entries: Some(scoped_local),
                remote_entries,
                shared_sha1_cache,
                policy: effective_policy,
                cancel,
            })
            .await?;
        let scoped_local = scoped_local_opt.unwrap_or_default();
        drop(scoped_baseline);
        drop(remote_entries);

        match outcome {
            ReconcileOutcome::CircuitBreakerTripped {
                sync_root_id: _,
                detected_file_deletes,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            } => self.record_circuit_breaker_trip(CircuitBreakerTripInput {
                root,
                detected_file_deletes,
                already_deleted_before_trip: 0,
                total_bytes,
                limit,
                topmost_missing_prefixes,
                folder_summaries,
                sample_paths,
            }),
            ReconcileOutcome::Planned { actions } => {
                let rejected = self.store.list_rejected_uploads_for_root(root.id)?;
                let filtered_actions = self.filter_unchanged_rejected_actions(
                    root.id,
                    &scoped_local,
                    &rejected,
                    actions,
                )?;
                drop(scoped_local);
                drop(rejected);
                trim_allocator_heap();
                let mut report = self
                    .execute_plan_with_request(ExecutePlanRequest {
                        root,
                        root_dir: &root_dir,
                        trust_inodes,
                        case_collisions_skipped,
                        actions: filtered_actions,
                        folder_map_scope: FolderMapScope::AllForRoot,
                        deferred_heavy_sink: None,
                        yield_probe,
                        cancel,
                        progress,
                    })
                    .await?;
                if recovery_namemap_rejections > 0 {
                    if let SyncRunReport::Completed {
                        ref mut uploads_rejected,
                        ..
                    } = report
                    {
                        *uploads_rejected += recovery_namemap_rejections;
                    }
                }
                trim_allocator_heap();
                if !yield_probe.is_some_and(BackupYieldProbe::did_yield) {
                    let _ = self.store.delete_meta(&backup_checkpoint_meta_key(root.id));
                    self.record_full_local_pass(root, &started_at)?;
                }
                Ok(report)
            }
        }
    }

    /// Handles a strictly tightened `.boxignore` edit (or rule addition) with `0` Box folder-listing
    /// API calls (`GET /folders/*/items`) and `0` local/remote file deletions:
    ///   1. Non-destructively untracks newly ignored rows from SQLite (`PRAGMA incremental_vacuum`).
    ///   2. Syncs ONLY the modified or newly created `.boxignore` file(s) themselves (`GET /files/{id}`
    ///      + `POST /files/{id}/content` if already tracked, or `POST /files/content` if newly created).
    pub async fn sync_boxignore_tightened_only(
        &self,
        root: &SyncRoot,
        boxignore_dirs: &[String],
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<(UntrackIgnoredReport, SyncRunReport), ReconcileError> {
        if root.sync_mode == SyncMode::OnlineOnly {
            return Ok((
                UntrackIgnoredReport {
                    sync_root_id: root.id,
                    ..Default::default()
                },
                SyncRunReport::empty_completed(),
            ));
        }
        check_cancelled(cancel)?;

        let root_dir = effective_sync_root_path(root).to_path_buf();
        self.verify_sync_root_marker(root, &root_dir)?;
        let trust_inodes = self.root_supports_posix_inodes(&root_dir);
        self.settle_unfinished_work(root, &root_dir, trust_inodes, cancel)
            .await?;

        emit_progress(
            progress,
            format!("Applying updated ignore rules in '{}'", root.name),
            None,
            None,
        );

        let store_for_untrack = std::sync::Arc::clone(&self.store);
        let root_id = root.id;
        let untrack_root_dir = root_dir.clone();
        let extra_dirs: Vec<String> = boxignore_dirs.to_vec();
        let untrack_report = tokio::task::spawn_blocking(move || {
            store_for_untrack.untrack_ignored_items_for_root(
                root_id,
                &untrack_root_dir,
                &extra_dirs,
            )
        })
        .await
        .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))??;
        check_cancelled(cancel)?;

        let base_ignore = self.store.load_root_ignore_filter(root.id, &root_dir)?;
        let root_has_wrapped = root.sync_mode == SyncMode::BackupUploadOnly
            && self
                .store
                .has_wrapped_backups_for_root(root.id)
                .unwrap_or(false);
        let mut scoped_baseline: Vec<TrackedItem> = Vec::new();
        let mut scoped_local: Vec<LocalSnapshotEntry> = Vec::new();
        let mut remote_entries: Vec<RemoteSnapshotEntry> = Vec::new();
        let mut direct_new_uploads: Vec<SyncAction> = Vec::new();

        let mut unique_dirs: Vec<String> = boxignore_dirs
            .iter()
            .map(|d| normalize_local_rel_path(d))
            .collect();
        unique_dirs.sort();
        unique_dirs.dedup();

        for dir_rel in &unique_dirs {
            check_cancelled(cancel)?;
            let bi_rel = if dir_rel.is_empty() {
                BOXIGNORE_FILENAME.to_string()
            } else {
                format!("{dir_rel}/{BOXIGNORE_FILENAME}")
            };

            let dir_ignore = ignore_for_rel_prefix(&root_dir, dir_rel, &base_ignore);
            if dir_ignore.should_ignore_local(&bi_rel, false) {
                continue;
            }

            let full_bi_path = rel_path_to_local_path(&root_dir, &bi_rel);
            let local_snap_opt = if let Ok(meta) = fs::symlink_metadata(&full_bi_path) {
                if meta.is_file() && !meta.file_type().is_symlink() {
                    snapshot_single_local_with_inodes(&full_bi_path, &bi_rel, trust_inodes).ok()
                } else {
                    None
                }
            } else {
                None
            };

            match (
                self.store.get_tracked_item_by_rel_path(root.id, &bi_rel)?,
                local_snap_opt,
            ) {
                (Some(tracked), Some(loc)) => {
                    let unchanged = tracked.item_type == ItemType::File
                        && matches!(
                            tracked.sync_state,
                            SyncState::Synced | SyncState::ConflictPendingUser
                        )
                        && tracked.size == loc.size as i64
                        && tracked.local_mtime_ns == Some(loc.mtime_ns);
                    if unchanged {
                        continue;
                    }
                    scoped_baseline.push(tracked.clone());
                    scoped_local.push(loc);
                    match await_cancellable_api(cancel, self.client.get_file_info(&tracked.box_id))
                        .await
                    {
                        Ok(entry) => {
                            if entry.item_status.as_deref().is_none_or(|s| s == "active") {
                                remote_entries.push(
                                    super::step3b_verify::remote_snapshot_for_verified_tracked_file(
                                        &self.store,
                                        root_has_wrapped,
                                        &entry,
                                        &tracked,
                                    )?,
                                );
                            }
                        }
                        Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {}
                        Err(err) => return Err(err),
                    }
                }
                (None, Some(loc)) => {
                    direct_new_uploads.push(SyncAction::UploadNewFile {
                        local: Box::new(loc),
                    });
                }
                (Some(tracked), None) => {
                    scoped_baseline.push(tracked.clone());
                    match await_cancellable_api(cancel, self.client.get_file_info(&tracked.box_id))
                        .await
                    {
                        Ok(entry) => {
                            if entry.item_status.as_deref().is_none_or(|s| s == "active") {
                                remote_entries.push(
                                    super::step3b_verify::remote_snapshot_for_verified_tracked_file(
                                        &self.store,
                                        root_has_wrapped,
                                        &entry,
                                        &tracked,
                                    )?,
                                );
                            }
                        }
                        Err(ReconcileError::Api(BoxApiError::NotFound(_))) => {}
                        Err(err) => return Err(err),
                    }
                }
                (None, None) => {}
            }
        }

        if scoped_baseline.is_empty() && direct_new_uploads.is_empty() {
            return Ok((untrack_report, SyncRunReport::empty_completed()));
        }

        let mut planned_actions = direct_new_uploads;
        let mut all_local_for_filter = scoped_local.clone();
        for a in &planned_actions {
            if let SyncAction::UploadNewFile { local } = a {
                all_local_for_filter.push((**local).clone());
            }
        }

        if !scoped_baseline.is_empty() {
            let mut sha1_cache: HashMap<String, Option<String>> = HashMap::new();
            let outcome = reconcile_three_way_with_inode_policy(
                root.id,
                &scoped_baseline,
                &scoped_local,
                &remote_entries,
                &self.policy,
                trust_inodes,
                |rel_path| {
                    sha1_cache
                        .entry(rel_path.to_string())
                        .or_insert_with(|| compute_sha1_hex_sync(&root_dir.join(rel_path)).ok())
                        .clone()
                },
            );
            if let ReconcileOutcome::Planned { actions } = outcome {
                planned_actions.extend(actions);
            }
        }

        let rejected = self.store.list_rejected_uploads_for_root(root.id)?;
        let filtered_actions = self.filter_unchanged_rejected_actions(
            root.id,
            &all_local_for_filter,
            &rejected,
            planned_actions,
        )?;
        let sync_report = self
            .execute_plan_with_request(ExecutePlanRequest {
                root,
                root_dir: &root_dir,
                trust_inodes,
                case_collisions_skipped: 0,
                actions: filtered_actions,
                folder_map_scope: FolderMapScope::AllForRoot,
                deferred_heavy_sink: None,
                yield_probe: None,
                cancel,
                progress,
            })
            .await?;
        Ok((untrack_report, sync_report))
    }
}
