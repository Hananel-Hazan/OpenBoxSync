use super::context::{BackupPassContext, BackupSliceRequest};
use crate::reconciler::executor::{
    is_folder_not_empty_error, ExecutePlanRequest, FolderMapScope, ProtectedDeleteRules,
    RejectedScope,
};
use crate::reconciler::local_diff_shared::{
    compute_local_vs_baseline_diff, keep_deleted_on_box_for_root, LocalBaselineDiffOptions,
    LocalDiffRemoteProbeOutcome, LocalDiffRemoteProbeRequest,
};
use crate::reconciler::planner::{
    circuit_breaker_folder_group_key_for_dir, parent_rel_of, CircuitBreakerTripInput,
    ThreeWayBlockingRequest,
};
use crate::reconciler::scanner::extract_dev_ino;
use crate::reconciler::*;

struct MissingFolderRecursiveDelete<'a> {
    pass: BackupPassContext<'a>,
    tracked_folder: TrackedItem,
    dir_rel: &'a str,
    file_count: usize,
    total_bytes: u64,
    remaining_delete_budget: &'a mut StreamingDeleteBudget,
}

impl SyncEngine {
    async fn flush_deleted_folder_namemap_if_mapped(
        &self,
        pass: BackupPassContext<'_>,
        tracked_folder: &TrackedItem,
        dir_rel: &str,
    ) -> Result<usize, ReconcileError> {
        if pass.root.sync_mode == SyncMode::BackupUploadOnly && tracked_folder.remote_name.is_some()
        {
            let parent_id = tracked_folder
                .parent_box_id
                .clone()
                .unwrap_or_else(|| pass.root.box_folder_id.clone());
            let parent_rel = parent_rel_of(dir_rel).to_string();
            self.flush_dirty_namemap_parents(
                pass.root.id,
                pass.root_dir,
                BTreeMap::from([(parent_id, parent_rel)]),
                pass.cancel,
            )
            .await
        } else {
            Ok(0)
        }
    }

    async fn delete_protected_missing_backup_folder_items(
        &self,
        pass: BackupPassContext<'_>,
        dir_rel: &str,
        protected_delete_rules: &ProtectedDeleteRules,
        remaining_delete_budget: &mut StreamingDeleteBudget,
    ) -> Result<SyncRunReport, ReconcileError> {
        let root = pass.root;
        let mut tracked_items = self.store.list_tracked_items_by_prefix(root.id, dir_rel)?;
        tracked_items.sort_by(|a, b| {
            path_depth(&b.rel_path)
                .cmp(&path_depth(&a.rel_path))
                .then_with(|| b.rel_path.cmp(&a.rel_path))
        });
        let mut actions_executed = 0usize;
        let mut remote_deletes = 0usize;
        let mut uploads_rejected = 0usize;
        let mut deleted_files_budget: Vec<(String, u64)> = Vec::new();
        let mut dirty_namemaps: BTreeMap<String, String> = BTreeMap::new();
        let has_mapped_names = root.sync_mode == SyncMode::BackupUploadOnly
            && self
                .store
                .has_mapped_names_for_root(root.id)
                .unwrap_or(false);
        for item in tracked_items {
            check_cancelled(pass.cancel)?;
            if item.item_type == ItemType::Folder
                && protected_delete_rules.encloses_or_matches(&item.rel_path, &item.box_id)
            {
                self.store.delete_tracked_item(&item.box_id)?;
                tracing::info!(
                    root = %root.name,
                    rel_path = %item.rel_path,
                    box_id = %item.box_id,
                    "preserved Box folder enclosing excluded or Online-Only items; untracked locally"
                );
                actions_executed += 1;
                continue;
            }
            let del_res = if let Some(sig) = pass.cancel {
                tokio::select! {
                    biased;
                    _ = sig.cancelled() => return Err(ReconcileError::Cancelled),
                    res = self.delete_remote_item_or_split_backup(
                        root,
                        &item.box_id,
                        item.item_type,
                        item.etag.as_deref(),
                    ) => res?,
                }
            } else {
                self.delete_remote_item_or_split_backup(
                    root,
                    &item.box_id,
                    item.item_type,
                    item.etag.as_deref(),
                )
                .await?
            };
            match del_res {
                Ok(()) | Err(BoxApiError::NotFound(_)) => {
                    if has_mapped_names && item.remote_name.is_some() {
                        let pid = item
                            .parent_box_id
                            .clone()
                            .unwrap_or_else(|| root.box_folder_id.clone());
                        dirty_namemaps.insert(pid, parent_rel_of(&item.rel_path).to_string());
                    }
                    if item.item_type == ItemType::Folder {
                        dirty_namemaps.remove(&item.box_id);
                    } else {
                        deleted_files_budget.push((item.rel_path.clone(), item.size.max(0) as u64));
                    }
                    self.store.delete_tracked_item(&item.box_id)?;
                    remote_deletes += 1;
                    actions_executed += 1;
                }
                Err(ref err)
                    if item.item_type == ItemType::Folder && is_folder_not_empty_error(err) =>
                {
                    self.store.delete_tracked_item(&item.box_id)?;
                    tracing::info!(
                        root = %root.name,
                        rel_path = %item.rel_path,
                        box_id = %item.box_id,
                        "Box folder still contains excluded or remote-only items (400 folder_not_empty); untracked locally and preserved on Box"
                    );
                    actions_executed += 1;
                }
                Err(BoxApiError::Forbidden { message, .. }) => {
                    self.store.delete_tracked_item(&item.box_id)?;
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
                    uploads_rejected += 1;
                }
                Err(api_err) => return Err(ReconcileError::Api(api_err)),
            }
        }
        remaining_delete_budget.record_deleted_files(&deleted_files_budget);
        let namemap_rejections = if !dirty_namemaps.is_empty() {
            self.flush_dirty_namemap_parents(root.id, pass.root_dir, dirty_namemaps, pass.cancel)
                .await?
        } else {
            0
        };
        Ok(SyncRunReport::Completed {
            actions_executed,
            uploads: 0,
            downloads: 0,
            remote_moves: 0,
            local_moves: 0,
            remote_deletes,
            local_deletes: 0,
            small_conflicts_resolved: 0,
            large_conflicts_flagged: 0,
            read_only_preserved: 0,
            read_only_restored: 0,
            uploads_rejected: uploads_rejected + namemap_rejections,
            case_collisions_skipped: 0,
        })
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
                    .scan_backup_direct_children_async(
                        root.id,
                        root_dir,
                        parent_rel,
                        pass.base_ignore,
                        name_cfg,
                        pass.trust_inodes,
                    )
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

    /// Reconciles a locally missing tracked folder `dir_rel` in `BackupUploadOnly` mode.
    /// For small subtrees (`<= window_size`) reuses `reconcile_backup_unit_slice`;
    /// for huge missing subtrees (`> window_size`) checks Box with a single `get_folder_info`
    /// call and indexed SQLite summary so mass-delete circuit breakers trip in milliseconds
    /// without loading 100K+ rows or crawling remote Box trees.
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
                    pass: pass.without_yield(),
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
                // Verify protected exclusions (`RelPath`, `BoxItemId`, `Glob`, nested Online-Only)
                // BEFORE allowing recursive deletion of the missing folder.
                let protected_delete_rules =
                    self.collect_protected_delete_rules(root, pass.root_dir)?;
                if protected_delete_rules
                    .blocks_recursive_delete_for(dir_rel, &tracked_folder.box_id)
                {
                    return self
                        .delete_protected_missing_backup_folder_items(
                            pass,
                            dir_rel,
                            &protected_delete_rules,
                            remaining_delete_budget,
                        )
                        .await;
                }

                // Within delete budget (or user explicitly confirmed bulk delete) with zero
                // exclusions under this subtree: recursively trash the single Box folder and clean
                // SQLite in one indexed transaction.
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
                    let rejected = if self.store.has_rejected_uploads_for_root(root.id)? {
                        match rejected_scope {
                            RejectedScope::Prefix(prefix) => self
                                .store
                                .list_rejected_uploads_by_prefix(root.id, prefix)?,
                            RejectedScope::MultiplePrefixes(prefixes) => {
                                let mut out = Vec::new();
                                for prefix in prefixes {
                                    out.extend(
                                        self.store
                                            .list_rejected_uploads_by_prefix(root.id, prefix)?,
                                    );
                                }
                                out
                            }
                            RejectedScope::FilesInWindow {
                                dir_rel,
                                after,
                                up_to,
                            } => self
                                .store
                                .list_rejected_uploads_by_prefix(root.id, dir_rel)?
                                .into_iter()
                                .filter(|r| {
                                    let name = r.rel_path.rsplit('/').next().unwrap_or("");
                                    r.item_type == ItemType::File
                                        && parent_rel_of(&r.rel_path) == dir_rel
                                        && after.is_none_or(|after| name > after)
                                        && up_to.is_none_or(|up_to| name <= up_to)
                                })
                                .collect(),
                        }
                    } else {
                        Vec::new()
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
