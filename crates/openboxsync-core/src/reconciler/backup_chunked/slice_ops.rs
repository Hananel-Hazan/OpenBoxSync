use super::context::{BackupPassContext, BackupSliceRequest};
use crate::reconciler::executor::{ExecutePlanRequest, FolderMapScope, RejectedScope};
use crate::reconciler::local_diff_shared::{
    compute_local_vs_baseline_diff, keep_deleted_on_box_for_root, LocalBaselineDiffOptions,
    LocalDiffRemoteProbeOutcome, LocalDiffRemoteProbeRequest,
};
use crate::reconciler::planner::{parent_rel_of, CircuitBreakerTripInput, ThreeWayBlockingRequest};
use crate::reconciler::scanner::extract_dev_ino;
use crate::reconciler::*;

impl SyncEngine {
    /// Filters and untracks ignored rows from an already-loaded `baseline` slice using the
    /// already-compiled ancestor [`IgnoreFilter`] without recompiling global/ancestor `GlobSet`
    /// DFAs or rescanning `tracked_items`.
    pub(super) async fn untrack_ignored_in_loaded_baseline_async(
        &self,
        root_id: i64,
        root_dir: &Path,
        dir_rel: &str,
        compiled_parent_ignore: Arc<IgnoreFilter>,
        baseline: Vec<TrackedItem>,
        root_may_have_rejected: bool,
    ) -> Result<(Vec<TrackedItem>, UntrackIgnoredReport), ReconcileError> {
        if baseline.is_empty()
            && !root_may_have_rejected
            && !self.store.has_split_backups_for_root(root_id)?
        {
            return Ok((
                baseline,
                UntrackIgnoredReport {
                    sync_root_id: root_id,
                    ..Default::default()
                },
            ));
        }
        let store = Arc::clone(&self.store);
        let root_dir_owned = root_dir.to_path_buf();
        let dir_rel_owned = dir_rel.to_string();
        tokio::task::spawn_blocking(move || {
            store.untrack_ignored_in_loaded_baseline(
                root_id,
                &root_dir_owned,
                &dir_rel_owned,
                compiled_parent_ignore.as_ref(),
                baseline,
                root_may_have_rejected,
            )
        })
        .await
        .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))?
        .map_err(ReconcileError::from)
    }

    /// Ensures a split directory `dir_rel` exists on Box and in SQLite `tracked_items` before
    /// its direct files or child subdirectories are streamed. Returns `(Some(box_id), report)`
    /// when ready, or `(None, report)` when creation was rejected (e.g. `403`) or skipped.
    pub(super) async fn ensure_backup_split_dir_tracked(
        &self,
        pass: BackupPassContext<'_>,
        dir_rel: &str,
        known_remote_name: Option<&str>,
        remaining_delete_budget: &mut StreamingDeleteBudget,
    ) -> Result<(Option<String>, SyncRunReport), ReconcileError> {
        let root = pass.root;
        let root_dir = pass.root_dir;
        check_cancelled(pass.cancel)?;
        let existing = self.store.get_tracked_item_by_rel_path(root.id, dir_rel)?;
        if let Some(ref item) = existing {
            if item.item_type == ItemType::Folder {
                return Ok((Some(item.box_id.clone()), SyncRunReport::empty_completed()));
            }
        }

        let full_path = rel_path_to_local_path(root_dir, dir_rel);
        let os_path = to_os_fs_path(&full_path);
        let meta = match fs::symlink_metadata(&os_path) {
            Ok(m) if m.is_dir() => m,
            _ => return Ok((None, SyncRunReport::empty_completed())),
        };
        let resolved_remote_name = if let Some(rn) = known_remote_name {
            Some(rn.to_string())
        } else {
            let name_cfg = self.backup_scan_name_config(root);
            if name_cfg.is_zero_overhead_skip() {
                None
            } else {
                let parent_rel = parent_rel_of(dir_rel);
                let (_, parent_scan) = self
                    .scan_backup_direct_children_async(pass, parent_rel, name_cfg)
                    .await?;
                let Some(found) = parent_scan
                    .entries
                    .into_iter()
                    .find(|e| e.rel_path == dir_rel && e.item_type == ItemType::Folder)
                else {
                    let existing_rej: Vec<RejectedUpload> = self
                        .store
                        .get_rejected_upload(root.id, dir_rel)?
                        .into_iter()
                        .collect();
                    let dir_collisions: Vec<CaseCollisionWarning> = parent_scan
                        .case_collisions
                        .into_iter()
                        .filter(|c| c.skipped_rel_path == dir_rel)
                        .collect();
                    let dir_invalids: Vec<InvalidNameWarning> = parent_scan
                        .invalid_names
                        .into_iter()
                        .filter(|i| i.skipped_rel_path == dir_rel)
                        .collect();
                    let skipped = self.sync_scan_warnings(
                        root.id,
                        &existing_rej,
                        &dir_collisions,
                        &dir_invalids,
                    )?;
                    return Ok((
                        None,
                        SyncRunReport::Completed {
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
                            uploads_rejected: 0,
                            case_collisions_skipped: skipped,
                        },
                    ));
                };
                found.remote_name
            }
        };
        let name = dir_rel
            .rsplit_once('/')
            .map(|(_, n)| n)
            .unwrap_or(dir_rel)
            .to_string();
        let mtime_ns = metadata_mtime_ns(&meta).unwrap_or(0);
        let (dev, ino) = extract_dev_ino(&full_path, &meta, pass.trust_inodes);
        let dir_snap = LocalSnapshotEntry {
            rel_path: dir_rel.to_string(),
            name,
            item_type: ItemType::Folder,
            size: 0,
            mtime_ns,
            dev,
            ino,
            sha1: None,
            remote_name: resolved_remote_name,
        };

        // Defensive File -> Folder type-swap: delete old tracked File before creating Folder.
        if let Some(old_file) = existing {
            let parent_rel = parent_rel_of(dir_rel);
            let folder_scope = if parent_rel.is_empty() {
                FolderMapScope::None
            } else {
                FolderMapScope::AncestorsOnly(parent_rel)
            };
            let rep = self
                .reconcile_backup_unit_slice(BackupSliceRequest {
                    pass: pass.without_yield(),
                    known_dir_ignore: None,
                    unit_baseline: vec![old_file],
                    unit_local: vec![dir_snap],
                    unreadable_prefixes: &[],
                    folder_scope,
                    rejected_scope: RejectedScope::Prefix(dir_rel),
                    case_collisions_skipped: 0,
                    remaining_delete_budget,
                    deferred_heavy_sink: None,
                })
                .await?;
            if matches!(rep, SyncRunReport::CircuitBreakerTripped { .. }) {
                return Ok((None, rep));
            }
            let after = self.store.get_tracked_item_by_rel_path(root.id, dir_rel)?;
            let id = after.and_then(|i| (i.item_type == ItemType::Folder).then_some(i.box_id));
            return Ok((id, rep));
        }

        // Skip unchanged previously rejected folder creations (e.g. 403 read-only parent).
        let existing_rej: Vec<RejectedUpload> = self
            .store
            .get_rejected_upload(root.id, dir_rel)?
            .into_iter()
            .collect();
        let actions = self.filter_unchanged_rejected_actions(
            root.id,
            std::slice::from_ref(&dir_snap),
            &existing_rej,
            vec![SyncAction::CreateRemoteFolder {
                local: Box::new(dir_snap.clone()),
            }],
        )?;
        if actions.is_empty() {
            return Ok((None, SyncRunReport::empty_completed()));
        }

        let parent_rel = parent_rel_of(dir_rel);
        let folder_scope = if parent_rel.is_empty() {
            FolderMapScope::None
        } else {
            FolderMapScope::AncestorsOnly(parent_rel)
        };
        let rep = self
            .execute_plan_with_request(ExecutePlanRequest {
                root,
                root_dir,
                trust_inodes: pass.trust_inodes,
                case_collisions_skipped: 0,
                actions,
                folder_map_scope: folder_scope,
                deferred_heavy_sink: None,
                yield_probe: None,
                cancel: pass.cancel,
                progress: pass.progress,
            })
            .await?;
        let after = self.store.get_tracked_item_by_rel_path(root.id, dir_rel)?;
        let id = after.and_then(|i| (i.item_type == ItemType::Folder).then_some(i.box_id));
        Ok((id, rep))
    }

    /// Reconciles and executes a single bounded unit or rolling-window slice for a
    /// `BackupUploadOnly` root without loading sibling subtrees into memory, enforcing a
    /// cumulative `remaining_delete_budget` across slices.
    pub(super) async fn reconcile_backup_unit_slice(
        &self,
        req: BackupSliceRequest<'_>,
    ) -> Result<SyncRunReport, ReconcileError> {
        Box::pin(async move {
            let BackupSliceRequest {
                pass,
                known_dir_ignore,
                unit_baseline,
                unit_local,
                unreadable_prefixes,
                folder_scope,
                rejected_scope,
                case_collisions_skipped,
                remaining_delete_budget,
                deferred_heavy_sink,
            } = req;
            let root = pass.root;
            let root_dir = pass.root_dir;
            let keep_deleted_on_box = keep_deleted_on_box_for_root(&self.store, root);

            let diff = compute_local_vs_baseline_diff(
                &unit_baseline,
                unit_local,
                LocalBaselineDiffOptions {
                    root_dir,
                    base_ignore: pass.base_ignore,
                    known_dir_ignore,
                    unreadable_prefixes,
                    keep_deleted_on_box,
                    collect_added_rels: false,
                },
            );

            if diff.is_empty() {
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
                    uploads_rejected: 0,
                    case_collisions_skipped,
                });
            }

            let name_cfg = self.backup_scan_name_config(root);
            let probe_state = match self
                .probe_local_diff_remote_state(LocalDiffRemoteProbeRequest {
                    root,
                    root_dir,
                    trust_inodes: pass.trust_inodes,
                    base_ignore: pass.base_ignore,
                    name_cfg,
                    allow_full_fallback: false,
                    baseline_by_rel: &diff.baseline_by_rel,
                    missing_folders: &diff.missing_folders,
                    missing_or_modified_files: diff.missing_or_modified_files,
                    scoped_baseline: diff.scoped_baseline,
                    scoped_local: diff.scoped_local,
                    cancel: pass.cancel,
                    progress: pass.progress,
                })
                .await?
            {
                LocalDiffRemoteProbeOutcome::Ready(state) => *state,
                LocalDiffRemoteProbeOutcome::FallbackFullRoot => unreachable!(
                    "allow_full_fallback is false for backup unit slice remote verification"
                ),
            };

            check_cancelled(pass.cancel)?;
            drop(diff.missing_folders);
            drop(diff.baseline_by_rel);
            drop(unit_baseline);
            drop(probe_state.parent_listing_cache);
            drop(probe_state.pre_moved_local_rels);

            let mut remote_entries: Vec<RemoteSnapshotEntry> =
                probe_state.remote_by_id.into_values().collect();
            remote_entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

            let mut effective_policy = self.policy.clone();
            effective_policy.max_local_deletes_per_batch = remaining_delete_budget.remaining;

            let (outcome, scoped_baseline, scoped_local_opt, remote_entries) = self
                .reconcile_three_way_blocking_with_request(ThreeWayBlockingRequest {
                    root_id: root.id,
                    root_dir,
                    trust_inodes: pass.trust_inodes,
                    baseline: probe_state.scoped_baseline,
                    local_entries: Some(probe_state.scoped_local),
                    remote_entries,
                    shared_sha1_cache: probe_state.shared_sha1_cache,
                    policy: effective_policy,
                    cancel: pass.cancel,
                })
                .await?;
            let scoped_local = scoped_local_opt.unwrap_or_default();
            let planned_delete_size_map: HashMap<String, u64> =
                if !remaining_delete_budget.is_unlimited() {
                    if let ReconcileOutcome::Planned { ref actions } = outcome {
                        let has_file_deletes = actions.iter().any(|a| {
                            matches!(
                                a,
                                SyncAction::DeleteRemote {
                                    item_type: ItemType::File,
                                    ..
                                }
                            )
                        });
                        if has_file_deletes {
                            let mut sizes: HashMap<String, u64> = remote_entries
                                .iter()
                                .filter(|r| r.item_type == ItemType::File)
                                .map(|r| (r.rel_path.clone(), r.size))
                                .collect();
                            for b in &scoped_baseline {
                                if b.item_type == ItemType::File {
                                    sizes.insert(b.rel_path.clone(), b.size.max(0) as u64);
                                }
                            }
                            sizes
                        } else {
                            HashMap::new()
                        }
                    } else {
                        HashMap::new()
                    }
                } else {
                    HashMap::new()
                };
            drop(scoped_baseline);
            drop(remote_entries);

            match outcome {
                ReconcileOutcome::CircuitBreakerTripped {
                    sync_root_id: _,
                    detected_file_deletes,
                    total_bytes,
                    limit: _,
                    topmost_missing_prefixes,
                    folder_summaries,
                    sample_paths,
                } => {
                    let configured_limit = remaining_delete_budget.configured_limit;
                    let cumulative_so_far = remaining_delete_budget.consumed();
                    let (merged_bytes, merged_summaries) = remaining_delete_budget
                        .merge_into_trip_summary(total_bytes, folder_summaries);
                    self.record_circuit_breaker_trip(CircuitBreakerTripInput {
                        root,
                        detected_file_deletes: cumulative_so_far + detected_file_deletes,
                        already_deleted_before_trip: cumulative_so_far,
                        total_bytes: merged_bytes,
                        limit: configured_limit,
                        topmost_missing_prefixes,
                        folder_summaries: merged_summaries,
                        sample_paths,
                    })
                }
                ReconcileOutcome::Planned { actions } => {
                    let rejected = match rejected_scope {
                        RejectedScope::Prefix(prefix) => self
                            .store
                            .list_rejected_uploads_by_prefix(root.id, prefix)?,
                        RejectedScope::MultiplePrefixes(prefixes) => {
                            if self.store.has_rejected_uploads_for_root(root.id)? {
                                let mut out = Vec::new();
                                for prefix in prefixes {
                                    out.extend(
                                        self.store
                                            .list_rejected_uploads_by_prefix(root.id, prefix)?,
                                    );
                                }
                                out
                            } else {
                                Vec::new()
                            }
                        }
                        RejectedScope::FilesInWindow {
                            dir_rel,
                            after,
                            up_to,
                        } => self.store.list_direct_rejected_files_in_name_range(
                            root.id, dir_rel, after, up_to,
                        )?,
                    };
                    let filtered_actions = self.filter_unchanged_rejected_actions(
                        root.id,
                        &scoped_local,
                        &rejected,
                        actions,
                    )?;
                    drop(scoped_local);
                    drop(rejected);
                    if filtered_actions.is_empty() {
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
                            uploads_rejected: 0,
                            case_collisions_skipped,
                        });
                    }
                    let planned_deleted_files: Vec<(String, u64)> =
                        if remaining_delete_budget.is_unlimited() {
                            Vec::new()
                        } else {
                            filtered_actions
                                .iter()
                                .filter_map(|a| match a {
                                    SyncAction::DeleteRemote {
                                        rel_path,
                                        item_type: ItemType::File,
                                        ..
                                    } => Some((
                                        rel_path.clone(),
                                        planned_delete_size_map.get(rel_path).copied().unwrap_or(0),
                                    )),
                                    _ => None,
                                })
                                .collect()
                        };
                    drop(planned_delete_size_map);
                    trim_allocator_heap_with_store(Some(&self.store));
                    let report = self
                        .execute_plan_with_request(ExecutePlanRequest {
                            root,
                            root_dir,
                            trust_inodes: pass.trust_inodes,
                            case_collisions_skipped,
                            actions: filtered_actions,
                            folder_map_scope: folder_scope,
                            deferred_heavy_sink,
                            yield_probe: pass.yield_probe,
                            cancel: pass.cancel,
                            progress: pass.progress,
                        })
                        .await?;
                    if !pass.yield_probe.is_some_and(BackupYieldProbe::did_yield) {
                        remaining_delete_budget.record_deleted_files(&planned_deleted_files);
                    }
                    trim_allocator_heap_with_store(Some(&self.store));
                    Ok(report)
                }
            }
        })
        .await
    }
}
