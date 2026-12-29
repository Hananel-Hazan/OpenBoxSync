use super::checkpoint::{
    backup_checkpoint_meta_key, BackupScanCheckpoint, BACKUP_CHECKPOINT_ROOT_FILES_UNIT,
    BACKUP_CHECKPOINT_SAVE_INTERVAL, BACKUP_UNCHANGED_TOP_UNIT_CHECKPOINT_BATCH,
    LAST_SYNC_CHECKPOINT_REFRESH_INTERVAL,
};
use super::context::{
    BackupChunkedRunRequest, BackupPassContext, BackupSliceRequest, PipelineEnqueueSlice,
    WindowedDirFilesRequest,
};
use super::pipeline::BackupHeavyTransferPipeline;
use super::streaming::LargeUnitStreamRequest;
use crate::reconciler::executor::{DeferredHeavySliceSink, FolderMapScope, RejectedScope};
use crate::reconciler::planner::{coalesce_rel_prefixes, normalize_local_rel_path, parent_rel_of};
use crate::reconciler::scanner::{
    extract_dev_ino, ignore_for_rel_prefix, probe_subtree_exceeds_limit,
    scan_local_subtree_checked_with_policy_and_lookup_and_progress, LocalScanNameConfig,
    LocalScanPolicy,
};
use crate::reconciler::*;

struct RootFilesUnitRun<'a> {
    pass: BackupPassContext<'a>,
    root_files: Vec<LocalSnapshotEntry>,
    unreadable_prefixes: &'a [String],
    ckpt_key: &'a str,
    checkpoint: &'a mut BackupScanCheckpoint,
    completed_set: &'a mut HashSet<String>,
    remaining_delete_budget: &'a mut StreamingDeleteBudget,
    totals: &'a mut SyncRunTotals,
    actions_at_last_unit_sync_refresh: &'a mut usize,
    last_unit_sync_refresh: &'a mut Option<std::time::Instant>,
    has_pending_top_dirs: bool,
    total_units: usize,
    pipeline: &'a mut BackupHeavyTransferPipeline,
}

impl SyncEngine {
    async fn probe_backup_dir_exceeds_window(
        &self,
        pass: BackupPassContext<'_>,
        dir_rel: &str,
        window_limit: usize,
        vanished_log_msg: &str,
    ) -> Result<bool, ReconcileError> {
        let db_exceeds = self.store.count_tracked_items_under_prefix_capped(
            pass.root.id,
            dir_rel,
            window_limit + 1,
        )? > window_limit;
        if db_exceeds {
            return Ok(true);
        }
        let probe_root = pass.root_dir.to_path_buf();
        let probe_dir = dir_rel.to_string();
        let probe_ignore = pass.base_ignore.clone();
        let probe_name_cfg = self.backup_scan_name_config(pass.root);
        let probe_cancel = pass.cancel.cloned();
        let probe_res = tokio::task::spawn_blocking(move || {
            probe_subtree_exceeds_limit(
                &probe_root,
                &probe_dir,
                &probe_ignore,
                probe_name_cfg,
                window_limit,
                probe_cancel.as_ref(),
            )
        })
        .await
        .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))?;
        match probe_res {
            Ok(exceeds) => Ok(exceeds),
            Err(ReconcileError::Io(ref io_err))
                if matches!(
                    io_err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                tracing::info!(
                    root = %pass.root.name,
                    dir_rel = %dir_rel,
                    "{vanished_log_msg}"
                );
                Ok(false)
            }
            Err(err) => Err(err),
        }
    }

    async fn reconcile_backup_root_files_unit(
        &self,
        run: RootFilesUnitRun<'_>,
    ) -> Result<Option<SyncRunReport>, ReconcileError> {
        let RootFilesUnitRun {
            pass,
            root_files,
            unreadable_prefixes,
            ckpt_key,
            checkpoint,
            completed_set,
            remaining_delete_budget,
            totals,
            actions_at_last_unit_sync_refresh,
            last_unit_sync_refresh,
            has_pending_top_dirs,
            total_units,
            pipeline,
        } = run;
        check_cancelled(pass.cancel)?;
        emit_progress(
            pass.progress,
            format!(
                "Checking local changes in '{}' (root files)",
                pass.root.name
            ),
            None,
            None,
        );
        let rep_res = self
            .reconcile_backup_dir_files_windowed(WindowedDirFilesRequest {
                pass,
                dir_rel: "",
                dir_box_id: &pass.root.box_folder_id,
                dir_ignore: pass.base_ignore,
                dir_files: root_files,
                unreadable_prefixes,
                initial_case_collisions: 0,
                planned_ckpt: checkpoint,
                ckpt_key: Some(ckpt_key),
                pipeline,
                final_dir_cursor: None,
                remaining_delete_budget,
            })
            .await;
        let rep = match rep_res {
            Ok(r) => r,
            Err(err) => {
                pipeline
                    .abort_and_flush_best_effort(self, Some(ckpt_key), pass.cancel)
                    .await;
                return Err(err);
            }
        };
        if pass.yield_probe.is_some_and(BackupYieldProbe::did_yield) {
            let mut ignored_flag = false;
            pipeline.take_totals_into(totals, &mut ignored_flag);
            if let Some(breaker) = totals.add_completed(rep) {
                return Ok(Some(breaker));
            }
            trim_allocator_heap_with_store(Some(&self.store));
            return Ok(Some(std::mem::take(totals).into_report()));
        }
        let mut ignored_flag = false;
        pipeline.take_totals_into(totals, &mut ignored_flag);
        if let Some(breaker) = totals.add_completed(rep) {
            pipeline
                .abort_and_flush_best_effort(self, Some(ckpt_key), pass.cancel)
                .await;
            return Ok(Some(breaker));
        }
        if pass.yield_probe.is_some_and(BackupYieldProbe::did_yield) {
            pipeline
                .yield_and_drain_in_flight(self, Some(ckpt_key), pass.cancel)
                .await?;
            pipeline.take_totals_into(totals, &mut ignored_flag);
            trim_allocator_heap_with_store(Some(&self.store));
            return Ok(Some(std::mem::take(totals).into_report()));
        }
        completed_set.insert(BACKUP_CHECKPOINT_ROOT_FILES_UNIT.to_string());
        checkpoint
            .completed_units
            .push(BACKUP_CHECKPOINT_ROOT_FILES_UNIT.to_string());
        if checkpoint.active_flat_dir.as_deref() == Some("") {
            checkpoint.active_flat_dir = None;
            checkpoint.active_flat_file_cursor = None;
        }
        if checkpoint.active_unit.is_none() {
            checkpoint.active_unit_uploads = 0;
        }
        if let Err(err) = pipeline
            .enqueue_slice(
                self,
                Some(ckpt_key),
                PipelineEnqueueSlice {
                    tasks: Vec::new(),
                    cursor_after: Some(checkpoint.clone()),
                    fast_actions_in_slice: 0,
                    fast_uploads_in_slice: 0,
                    force_save: true,
                },
                pass.cancel,
                pass.progress,
            )
            .await
        {
            pipeline
                .abort_and_flush_best_effort(self, Some(ckpt_key), pass.cancel)
                .await;
            return Err(err);
        }
        pipeline.take_totals_into(totals, &mut ignored_flag);
        if totals.actions_executed > *actions_at_last_unit_sync_refresh {
            let now_ts = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            let _ = self.store.set_persisted_last_sync_at(&now_ts);
            *actions_at_last_unit_sync_refresh = totals.actions_executed;
            *last_unit_sync_refresh = Some(std::time::Instant::now());
        }
        trim_allocator_heap_with_store(Some(&self.store));
        if has_pending_top_dirs && pass.yield_probe.is_some_and(BackupYieldProbe::should_yield) {
            pipeline
                .yield_and_drain_in_flight(self, Some(ckpt_key), pass.cancel)
                .await?;
            pipeline.take_totals_into(totals, &mut ignored_flag);
            if let Some(p) = pass.yield_probe {
                p.mark_yielded();
            }
            tracing::info!(
                root = %pass.root.name,
                completed_units = checkpoint.completed_units.len(),
                total_units,
                "yielding backup time-slice after root-files checkpoint so queued sibling roots can sync"
            );
            return Ok(Some(std::mem::take(totals).into_report()));
        }
        if pipeline.has_pending_work()
            && pass.yield_probe.is_some()
            && !pipeline.has_long_heavy_pending()
        {
            pipeline
                .drain_all(self, Some(ckpt_key), pass.cancel, pass.progress)
                .await?;
            pipeline.take_totals_into(totals, &mut ignored_flag);
            if pass.yield_probe.is_some_and(BackupYieldProbe::did_yield) {
                trim_allocator_heap_with_store(Some(&self.store));
                return Ok(Some(std::mem::take(totals).into_report()));
            }
        }
        Ok(None)
    }

    /// Runs an initial (or checkpoint-resumed) `BackupUploadOnly` pass one top-level subtree at a
    /// time, persisting completed units in `meta` (`backup_scan_checkpoint:<root_id>`) and
    /// trimming heap arenas between subtrees so multi-terabyte backups stay bounded in memory and
    /// skip finished top-level folders immediately after restarts.
    pub(in crate::reconciler) async fn reconcile_backup_upload_only_chunked_with_hooks(
        &self,
        req: BackupChunkedRunRequest<'_>,
    ) -> Result<SyncRunReport, ReconcileError> {
        Box::pin(async move {
            let BackupChunkedRunRequest {
                root,
                root_dir,
                trust_inodes,
                pre_untracked_actions,
                base_ignore,
                existing_ckpt,
                yield_probe,
                cancel,
                progress,
            } = req;
            let preloaded_mapped_rel_names =
                Arc::new(self.store.list_mapped_rel_paths_for_root(root.id)?);
            let missing_disks = self.store.missing_disks(root.id)?;
            let pass = BackupPassContext {
                root,
                root_dir,
                trust_inodes,
                base_ignore,
                missing_disks: &missing_disks,
                mapped_rel_names: Some(&preloaded_mapped_rel_names),
                yield_probe,
                cancel,
                progress,
            };
            check_cancelled(cancel)?;
            let ckpt_key = backup_checkpoint_meta_key(root.id);
            let name_cfg = self.backup_scan_name_config(root);
            let recovery_namemap_rejections = self
                .flush_pending_namemap_parents_if_any(root, root_dir, cancel)
                .await?;
            let mut checkpoint = existing_ckpt.unwrap_or_else(|| BackupScanCheckpoint {
                completed_units: Vec::new(),
                started_at: format_utc(Utc::now()),
                ..Default::default()
            });
            let mut completed_set: HashSet<String> =
                checkpoint.completed_units.iter().cloned().collect();

            // Query ONLY direct top-level tracked folders via `idx_tracked_items_parent_v3`
            // (`O(top_level_children)` instead of scanning all descendant folders across the root).
            let direct_tracked_folders = if root.box_folder_id.is_empty() {
                self.store.list_direct_tracked_subfolders(root.id, "")?
            } else {
                self.store.list_direct_tracked_subfolders_by_parent(
                    root.id,
                    &root.box_folder_id,
                    "",
                )?
            };
            let (_, direct_scan) = self
                .scan_backup_direct_children_async(pass, "", name_cfg)
                .await?;
            if !direct_scan.unreadable_prefixes.is_empty() {
                log_unreadable_scan_prefixes(
                    &self.store,
                    root.id,
                    &direct_scan.unreadable_prefixes,
                );
            }
            let root_has_rejected = self.store.has_rejected_uploads_for_root(root.id)?;
            let root_case_collisions = if root_has_rejected
                || !direct_scan.case_collisions.is_empty()
                || !direct_scan.invalid_names.is_empty()
            {
                let root_existing_rejected: Vec<RejectedUpload> = if root_has_rejected {
                    self.store
                        .list_rejected_uploads_for_root(root.id)?
                        .into_iter()
                        .filter(|r| parent_rel_of(&r.rel_path).is_empty())
                        .collect()
                } else {
                    Vec::new()
                };
                self.sync_scan_warnings(
                    root.id,
                    &root_existing_rejected,
                    &direct_scan.case_collisions,
                    &direct_scan.invalid_names,
                )?
            } else {
                0
            };

            let mut root_files: Vec<LocalSnapshotEntry> = Vec::new();
            let mut top_dirs: Vec<String> = Vec::new();
            let mut top_dir_remote_names: HashMap<String, String> = HashMap::new();
            for entry in direct_scan.entries {
                match entry.item_type {
                    ItemType::File => root_files.push(entry),
                    ItemType::Folder => {
                        if let Some(rn) = entry.remote_name {
                            top_dir_remote_names.insert(entry.rel_path.clone(), rn);
                        }
                        top_dirs.push(entry.rel_path);
                    }
                }
            }
            let root_file_names: HashSet<String> =
                root_files.iter().map(|f| f.rel_path.clone()).collect();
            let mut top_dir_set: HashSet<String> = top_dirs.iter().cloned().collect();
            let mut ignored_top_dirs: Vec<String> = Vec::new();
            let mut swapped_root_folder_to_file: Vec<String> = Vec::new();
            for base in direct_tracked_folders {
                if base_ignore.is_box_id_excluded(&base.box_id)
                    || base_ignore.should_ignore_local_dir_on_disk(
                        &base.rel_path,
                        &rel_path_to_local_path(root_dir, &base.rel_path),
                    )
                {
                    ignored_top_dirs.push(base.rel_path);
                } else if !top_dir_set.contains(&base.rel_path) {
                    if root_file_names.contains(&base.rel_path) {
                        // Folder -> File type-swap at root level: remove the old tracked Box folder
                        // BEFORE uploading the replacement root file so Box never rejects with 409.
                        swapped_root_folder_to_file.push(base.rel_path);
                    } else {
                        top_dir_set.insert(base.rel_path.clone());
                        top_dirs.push(base.rel_path);
                    }
                }
            }
            top_dirs.sort();
            swapped_root_folder_to_file.sort();
            drop(top_dir_set);
            drop(root_file_names);

            let mut totals = SyncRunTotals {
                actions_executed: pre_untracked_actions,
                uploads_rejected: recovery_namemap_rejections,
                case_collisions_skipped: root_case_collisions,
                ..Default::default()
            };
            let mut actions_at_last_unit_sync_refresh = pre_untracked_actions;
            let mut last_unit_sync_refresh: Option<std::time::Instant> = None;
            let mut remaining_delete_budget =
                StreamingDeleteBudget::new(self.resolve_root_delete_limit(root));

            for ignored_dir in ignored_top_dirs {
                check_cancelled(cancel)?;
                let rep = self
                    .untrack_ignored_async(root.id, root_dir, Some(&ignored_dir), &[])
                    .await?;
                totals.actions_executed += rep.untracked_files + rep.untracked_folders;
            }

            let total_units = 1 + top_dirs.len();
            if checkpoint.total_units != Some(total_units) {
                checkpoint.total_units = Some(total_units);
                self.save_backup_checkpoint(Some(&ckpt_key), &checkpoint)?;
            }
            tracing::info!(
                root = %root.name,
                total_top_folders = top_dirs.len(),
                already_completed = completed_set.len(),
                streaming_window = self.backup_streaming_window_size,
                "running incremental streaming subtree-checkpointed backup pass"
            );

            // 0. Resolve any root-level Folder -> File type-swaps before uploading root files.
            for swapped_dir in swapped_root_folder_to_file {
                check_cancelled(cancel)?;
                let rep = self
                    .reconcile_missing_backup_folder(pass, &swapped_dir, &mut remaining_delete_budget)
                    .await?;
                if let Some(breaker) = totals.add_completed(rep) {
                    return Ok(breaker);
                }
                if yield_probe.is_some_and(BackupYieldProbe::did_yield) {
                    trim_allocator_heap_with_store(Some(&self.store));
                    return Ok(totals.into_report());
                }
            }

            // Pass-wide heavy-lane upload pipeline shared across root files and all top-level
            // folder units so tail multi-gigabyte uploads in one unit never leave fast-lane small
            // file uploads idle while advancing into the next unit, while keeping SQLite
            // checkpoints strictly FIFO-ordered behind every in-flight heavy transfer.
            let mut shared_pipeline =
                BackupHeavyTransferPipeline::new(self, pass, checkpoint.clone());
            let mut shared_pipeline_saw_rejected = false;
            let root_oversized_split = self
                .store
                .get_root_oversized_file_policy(root.id)
                .unwrap_or_default()
                .is_split();

            // 1. Root-level regular files unit (streamed in rolling windows of `backup_streaming_window_size`
            //    so even flat roots with hundreds of thousands of loose files stay O(window) in RAM).
            if !completed_set.contains(BACKUP_CHECKPOINT_ROOT_FILES_UNIT) {
                let has_pending_top_dirs = top_dirs.iter().any(|d| !completed_set.contains(d));
                if let Some(early_report) = self
                    .reconcile_backup_root_files_unit(RootFilesUnitRun {
                        pass,
                        root_files,
                        unreadable_prefixes: &direct_scan.unreadable_prefixes,
                        ckpt_key: &ckpt_key,
                        checkpoint: &mut checkpoint,
                        completed_set: &mut completed_set,
                        remaining_delete_budget: &mut remaining_delete_budget,
                        totals: &mut totals,
                        actions_at_last_unit_sync_refresh: &mut actions_at_last_unit_sync_refresh,
                        last_unit_sync_refresh: &mut last_unit_sync_refresh,
                        has_pending_top_dirs,
                        total_units,
                        pipeline: &mut shared_pipeline,
                    })
                    .await?
                {
                    return Ok(early_report);
                }
            } else {
                drop(root_files);
            }

            // 2. Top-level folder subtrees, one by one with persistent checkpointing + adaptive
            //    recursive splitting for huge subtrees, plus bounded catch-up passes for any new
            //    top-level folders created while earlier units uploaded.
            let mut pending_top_dirs = top_dirs;
            let mut unsaved_unchanged_units = 0usize;
            let mut last_top_ckpt_save = std::time::Instant::now();
            for catchup_round in 0..3usize {
                let total_top_dirs = pending_top_dirs.len();
                for (idx, top_dir) in pending_top_dirs.iter().enumerate() {
                    if let Err(err) = check_cancelled(cancel) {
                        shared_pipeline
                            .abort_and_flush_best_effort(self, Some(&ckpt_key), cancel)
                            .await;
                        if unsaved_unchanged_units > 0 && !shared_pipeline.has_pending_work() {
                            let _ = self.save_backup_checkpoint(Some(&ckpt_key), &checkpoint);
                        }
                        return Err(err);
                    }
                    if completed_set.contains(top_dir) {
                        continue;
                    }

                    let eff_total_units = total_units.max(checkpoint.completed_units.len() + 1);
                    emit_progress(
                        progress,
                        format!(
                            "Checking local changes in '{}' ({}/{}: {})",
                            root.name,
                            idx + 1,
                            total_top_dirs,
                            top_dir
                        ),
                        Some(checkpoint.completed_units.len()),
                        Some(eff_total_units),
                    );

                    let top_exists_as_dir =
                        to_os_fs_path(&rel_path_to_local_path(root_dir, top_dir)).is_dir();
                    let resuming_this_unit =
                        checkpoint.active_unit.as_deref() == Some(top_dir.as_str());
                    let window_limit = self.backup_streaming_window_size.max(1);
                    let mut small_unit_heavy_sink = DeferredHeavySliceSink::default();

                    let unit_report_res = if !top_exists_as_dir {
                        if shared_pipeline.has_pending_work() {
                            shared_pipeline
                                .drain_all(self, Some(&ckpt_key), cancel, progress)
                                .await?;
                            shared_pipeline
                                .take_totals_into(&mut totals, &mut shared_pipeline_saw_rejected);
                            if yield_probe.is_some_and(BackupYieldProbe::did_yield) {
                                trim_allocator_heap_with_store(Some(&self.store));
                                return Ok(totals.into_report());
                            }
                        }
                        self.reconcile_missing_backup_folder(
                            pass,
                            top_dir,
                            &mut remaining_delete_budget,
                        )
                        .await
                    } else {
                        let exceeds_window = if resuming_this_unit {
                            true
                        } else {
                            match self
                                .probe_backup_dir_exceeds_window(
                                    pass,
                                    top_dir,
                                    window_limit,
                                    "backup unit vanished during size probe; skipping transient churn",
                                )
                                .await
                            {
                                Ok(v) => v,
                                Err(err) => {
                                    shared_pipeline
                                        .abort_and_flush_best_effort(self, Some(&ckpt_key), cancel)
                                        .await;
                                    return Err(err);
                                }
                            }
                        };

                        if exceeds_window {
                            self.reconcile_backup_large_unit_streaming(LargeUnitStreamRequest {
                                pass,
                                top_dir,
                                top_dir_remote_name: top_dir_remote_names.get(top_dir).cloned(),
                                checkpoint: &mut checkpoint,
                                ckpt_key: Some(&ckpt_key),
                                remaining_delete_budget: &mut remaining_delete_budget,
                                shared_pipeline: Some(&mut shared_pipeline),
                            })
                            .await
                        } else {
                            // Keep small oneshot units synchronous when split-backup mode is
                            // enabled so between-part cooperative yields pause strictly before
                            // later top-level units start.
                            let small_sink = (!root_oversized_split)
                                .then_some(&mut small_unit_heavy_sink);
                            self.reconcile_backup_small_subtree_oneshot(
                                pass,
                                top_dir,
                                &mut remaining_delete_budget,
                                small_sink,
                            )
                            .await
                        }
                    };
                    let unit_report = match unit_report_res {
                        Ok(r) => r,
                        Err(err) => {
                            shared_pipeline
                                .abort_and_flush_best_effort(self, Some(&ckpt_key), cancel)
                                .await;
                            return Err(err);
                        }
                    };

                    let unit_has_heavy = !small_unit_heavy_sink.tasks.is_empty();
                    let unit_actions = match &unit_report {
                        SyncRunReport::Completed {
                            actions_executed,
                            uploads_rejected,
                            case_collisions_skipped,
                            ..
                        } => *actions_executed + *uploads_rejected + *case_collisions_skipped,
                        SyncRunReport::CircuitBreakerTripped { .. } => 0,
                    };
                    if let Some(breaker) = totals.add_completed(unit_report) {
                        shared_pipeline
                            .abort_and_flush_best_effort(self, Some(&ckpt_key), cancel)
                            .await;
                        if unsaved_unchanged_units > 0 && !shared_pipeline.has_pending_work() {
                            let _ = self.save_backup_checkpoint(Some(&ckpt_key), &checkpoint);
                        }
                        return Ok(breaker);
                    }

                    if yield_probe.is_some_and(BackupYieldProbe::did_yield) {
                        shared_pipeline
                            .yield_and_drain_in_flight(self, Some(&ckpt_key), cancel)
                            .await?;
                        shared_pipeline
                            .take_totals_into(&mut totals, &mut shared_pipeline_saw_rejected);
                        if unsaved_unchanged_units > 0 && !shared_pipeline.has_pending_work() {
                            let _ = self.save_backup_checkpoint(Some(&ckpt_key), &checkpoint);
                        }
                        trim_allocator_heap_with_store(Some(&self.store));
                        return Ok(totals.into_report());
                    }

                    if checkpoint.active_unit.as_deref() == Some(top_dir.as_str()) {
                        checkpoint.active_unit = None;
                        checkpoint.active_unit_dir_cursor = None;
                        checkpoint.active_unit_cursor_children_pending = false;
                        checkpoint.active_flat_dir = None;
                        checkpoint.active_flat_file_cursor = None;
                        checkpoint.active_unit_uploads = 0;
                    }
                    completed_set.insert(top_dir.clone());
                    checkpoint.completed_units.push(top_dir.clone());

                    let more_units_in_round = pending_top_dirs[idx + 1..]
                        .iter()
                        .any(|d| !completed_set.contains(d));
                    let pre_drain_should_yield = more_units_in_round
                        && yield_probe.is_some_and(BackupYieldProbe::should_yield);
                    let should_persist_now = unit_actions > 0
                        || unit_has_heavy
                        || resuming_this_unit
                        || pre_drain_should_yield
                        || !more_units_in_round
                        || unsaved_unchanged_units + 1 >= BACKUP_UNCHANGED_TOP_UNIT_CHECKPOINT_BATCH
                        || last_top_ckpt_save.elapsed() >= BACKUP_CHECKPOINT_SAVE_INTERVAL;

                    if should_persist_now {
                        if let Err(err) = shared_pipeline
                            .enqueue_slice(
                                self,
                                Some(&ckpt_key),
                                PipelineEnqueueSlice {
                                    tasks: small_unit_heavy_sink.tasks,
                                    cursor_after: Some(checkpoint.clone()),
                                    fast_actions_in_slice: 0,
                                    fast_uploads_in_slice: 0,
                                    force_save: true,
                                },
                                cancel,
                                progress,
                            )
                            .await
                        {
                            shared_pipeline
                                .abort_and_flush_best_effort(self, Some(&ckpt_key), cancel)
                                .await;
                            return Err(err);
                        }
                        shared_pipeline
                            .take_totals_into(&mut totals, &mut shared_pipeline_saw_rejected);
                        let batched_unchanged =
                            if unit_actions == 0 && !unit_has_heavy && !resuming_this_unit {
                                unsaved_unchanged_units + 1
                            } else {
                                unsaved_unchanged_units
                            };
                        unsaved_unchanged_units = 0;
                        last_top_ckpt_save = std::time::Instant::now();
                        if totals.actions_executed > actions_at_last_unit_sync_refresh
                            && last_unit_sync_refresh.is_none_or(|t| {
                                t.elapsed() >= LAST_SYNC_CHECKPOINT_REFRESH_INTERVAL
                            })
                        {
                            let now_ts =
                                Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                            let _ = self.store.set_persisted_last_sync_at(&now_ts);
                            actions_at_last_unit_sync_refresh = totals.actions_executed;
                            last_unit_sync_refresh = Some(std::time::Instant::now());
                        }
                        if batched_unchanged > 1 && unit_actions == 0 && !unit_has_heavy {
                            tracing::info!(
                                root = %root.name,
                                unit = %top_dir,
                                unchanged_units_batched = batched_unchanged,
                                completed_units = checkpoint.completed_units.len(),
                                total_units,
                                "checkpointed unchanged backup subtrees"
                            );
                        } else {
                            tracing::info!(
                                root = %root.name,
                                unit = %top_dir,
                                completed_units = checkpoint.completed_units.len(),
                                total_units,
                                "checkpointed completed backup subtree"
                            );
                        }
                        trim_allocator_heap_with_store(Some(&self.store));
                    } else {
                        unsaved_unchanged_units += 1;
                        tracing::debug!(
                            root = %root.name,
                            unit = %top_dir,
                            completed_units = checkpoint.completed_units.len(),
                            total_units,
                            "verified unchanged backup subtree"
                        );
                    }

                    // Carry heavy transfers across top-level unit boundaries ONLY when no yield
                    // is due and either no yield probe is active or at least one long-running
                    // (`>= 100 MiB`) transfer is still running; shorter heavy transfers drain
                    // cleanly right here so per-unit checkpoints and cooperative yields stay exact.
                    let keep_overlapping_heavy = !pre_drain_should_yield
                        && more_units_in_round
                        && (yield_probe.is_none() || shared_pipeline.has_long_heavy_pending());
                    if shared_pipeline.has_pending_work() && !keep_overlapping_heavy {
                        shared_pipeline
                            .drain_all(self, Some(&ckpt_key), cancel, progress)
                            .await?;
                        shared_pipeline
                            .take_totals_into(&mut totals, &mut shared_pipeline_saw_rejected);
                        if yield_probe.is_some_and(BackupYieldProbe::did_yield) {
                            trim_allocator_heap_with_store(Some(&self.store));
                            return Ok(totals.into_report());
                        }
                    }

                    let should_yield_now = pre_drain_should_yield
                        || (more_units_in_round
                            && yield_probe.is_some_and(BackupYieldProbe::should_yield));
                    if should_yield_now {
                        shared_pipeline
                            .yield_and_drain_in_flight(self, Some(&ckpt_key), cancel)
                            .await?;
                        shared_pipeline
                            .take_totals_into(&mut totals, &mut shared_pipeline_saw_rejected);
                        if let Some(p) = yield_probe {
                            p.mark_yielded();
                        }
                        tracing::info!(
                            root = %root.name,
                            unit = %top_dir,
                            completed_units = checkpoint.completed_units.len(),
                            total_units,
                            "yielding backup time-slice after completed subtree so queued sibling roots can sync"
                        );
                        return Ok(totals.into_report());
                    }
                }

                if catchup_round == 2 {
                    break;
                }
                // Fast `< 1 ms` top-level re-check to catch any brand-new top-level folders created
                // while earlier subtrees were uploading before finalizing the pass.
                if let Err(err) = check_cancelled(cancel) {
                    shared_pipeline
                        .abort_and_flush_best_effort(self, Some(&ckpt_key), cancel)
                        .await;
                    return Err(err);
                }
                let refresh_name_cfg = self.backup_scan_name_config(root);
                let (_, refreshed) = match self
                    .scan_backup_direct_children_async(pass, "", refresh_name_cfg)
                    .await
                {
                    Ok(v) => v,
                    Err(err) => {
                        shared_pipeline
                            .abort_and_flush_best_effort(self, Some(&ckpt_key), cancel)
                            .await;
                        return Err(err);
                    }
                };
                let mut newly_appeared: Vec<String> = Vec::new();
                for entry in refreshed.entries {
                    if entry.item_type == ItemType::Folder
                        && !completed_set.contains(&entry.rel_path)
                    {
                        if let Some(rn) = entry.remote_name {
                            top_dir_remote_names.insert(entry.rel_path.clone(), rn);
                        }
                        newly_appeared.push(entry.rel_path);
                    }
                }
                if newly_appeared.is_empty() {
                    break;
                }
                newly_appeared.sort();
                tracing::info!(
                    root = %root.name,
                    newly_appeared_top_folders = newly_appeared.len(),
                    round = catchup_round + 1,
                    "detected new top-level folder(s) created during checkpointed backup; backing up before finalizing"
                );
                pending_top_dirs = newly_appeared;
            }

            // Drain any remaining pass-wide background heavy uploads before finalizing the full
            // backup pass and clearing the persisted checkpoint.
            shared_pipeline
                .drain_all(self, Some(&ckpt_key), cancel, progress)
                .await?;
            shared_pipeline.take_totals_into(&mut totals, &mut shared_pipeline_saw_rejected);
            if yield_probe.is_some_and(BackupYieldProbe::did_yield) {
                trim_allocator_heap_with_store(Some(&self.store));
                return Ok(totals.into_report());
            }

            let _ = self.store.delete_meta(&ckpt_key)?;
            self.store
                .update_sync_root_last_full_scan(root.id, Utc::now())?;
            self.store
                .forget_solved_skipped_paths(root.id, &[], &checkpoint.started_at)?;
            tracing::info!(
                root = %root.name,
                total_units = checkpoint.completed_units.len(),
                "completed all backup subtrees and cleared scan checkpoint"
            );
            trim_allocator_heap_with_store(Some(&self.store));

            Ok(totals.into_report())
        })
        .await
    }

    /// Reconciles a small (`<= backup_streaming_window_size`) local subtree in one atomic pass,
    /// preserving full intra-subtree move/rename detection while keeping RAM bounded to one window.
    pub(super) async fn reconcile_backup_small_subtree_oneshot(
        &self,
        pass: BackupPassContext<'_>,
        dir_rel: &str,
        remaining_delete_budget: &mut StreamingDeleteBudget,
        deferred_heavy_sink: Option<&mut DeferredHeavySliceSink>,
    ) -> Result<SyncRunReport, ReconcileError> {
        Box::pin(async move {
            let root = pass.root;
            let root_dir = pass.root_dir;
            check_cancelled(pass.cancel)?;
            let loaded_baseline = self.store.list_tracked_items_by_prefix(root.id, dir_rel)?;
            let root_may_have_rejected = self.store.has_rejected_uploads_for_root(root.id)?;
            let dir_parent_ignore =
                Arc::new(ignore_for_rel_prefix(root_dir, dir_rel, pass.base_ignore));
            let (unit_baseline, untrack_rep) = self
                .untrack_ignored_in_loaded_baseline_async(
                    root.id,
                    root_dir,
                    dir_rel,
                    dir_parent_ignore,
                    loaded_baseline,
                    root_may_have_rejected,
                )
                .await?;
            let pre_untracked = untrack_rep.untracked_files + untrack_rep.untracked_folders;

            let name_cfg = self.backup_scan_name_config(root);
            let unit_tracked_rels: HashSet<String> =
                unit_baseline.iter().map(|b| b.rel_path.clone()).collect();
            let unit_remote_names: Option<HashMap<String, String>> =
                if name_cfg.preserve_tracked_invalid_names {
                    Some(
                        unit_baseline
                            .iter()
                            .filter_map(|b| {
                                b.remote_name
                                    .as_ref()
                                    .map(|rn| (b.rel_path.clone(), rn.clone()))
                            })
                            .collect(),
                    )
                } else {
                    None
                };

            let scan_root_dir = root_dir.to_path_buf();
            let scan_dir = dir_rel.to_string();
            let scan_ignore = pass.base_ignore.clone();
            let scan_store = Arc::clone(&self.store);
            let scan_root_id = root.id;
            let scan_cancel = pass.cancel.cloned();
            let scan_progress = pass.progress.cloned();
            let scan_root_name = root.name.clone();
            let trust_inodes = pass.trust_inodes;
            let scan_missing_disks: Vec<String> = pass.missing_disks.to_vec();
            let scan_res = tokio::task::spawn_blocking(move || {
                let is_in_unit = |rel: &str| {
                    rel == scan_dir
                        || (rel.len() > scan_dir.len()
                            && rel.starts_with(&scan_dir)
                            && rel.as_bytes()[scan_dir.len()] == b'/')
                };
                let is_tracked = |rel: &str| {
                    if is_in_unit(rel) {
                        unit_tracked_rels.contains(rel)
                    } else {
                        scan_store
                            .get_tracked_item_by_rel_path(scan_root_id, rel)
                            .ok()
                            .flatten()
                            .is_some()
                    }
                };
                let existing_remote_name = |rel: &str| {
                    let map = unit_remote_names.as_ref()?;
                    if is_in_unit(rel) {
                        map.get(rel).cloned()
                    } else {
                        scan_store
                            .get_tracked_item_remote_name_by_rel_path(scan_root_id, rel)
                            .ok()
                            .flatten()
                    }
                };
                scan_local_subtree_checked_with_policy_and_lookup_and_progress(
                    &scan_root_dir,
                    &scan_dir,
                    &scan_ignore,
                    LocalScanPolicy {
                        is_tracked: &is_tracked,
                        existing_remote_name: &existing_remote_name,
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
                                    "Checking local changes in '{}/{}' ({} folders)",
                                    scan_root_name, scan_dir, p.dirs_scanned
                                ),
                                Some(p.dirs_scanned),
                                None,
                            );
                        }
                    },
                )
            })
            .await
            .map_err(|e| ReconcileError::Io(io::Error::other(e.to_string())))?;
            let scan_out = match scan_res {
                Ok(out) => out,
                Err(ReconcileError::Io(ref io_err))
                    if matches!(
                        io_err.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    tracing::info!(
                        root = %root.name,
                        dir_rel,
                        "local subtree vanished during backup scan; treating as empty for this pass"
                    );
                    LocalScanOutput::default()
                }
                Err(err) => return Err(err),
            };
            check_cancelled(pass.cancel)?;

            if !scan_out.unreadable_prefixes.is_empty() {
                log_unreadable_scan_prefixes(&self.store, root.id, &scan_out.unreadable_prefixes);
            }
            let unit_case_collisions = if root_may_have_rejected
                || !scan_out.case_collisions.is_empty()
                || !scan_out.invalid_names.is_empty()
            {
                let unit_existing_rejected = if root_may_have_rejected {
                    self.store
                        .list_rejected_uploads_by_prefix(root.id, dir_rel)?
                } else {
                    Vec::new()
                };
                self.sync_scan_warnings(
                    root.id,
                    &unit_existing_rejected,
                    &scan_out.case_collisions,
                    &scan_out.invalid_names,
                )?
            } else {
                0
            };

            let mut totals = SyncRunTotals {
                actions_executed: pre_untracked,
                ..Default::default()
            };
            let rep = self
                .reconcile_backup_unit_slice(BackupSliceRequest {
                    pass,
                    known_dir_ignore: None,
                    unit_baseline,
                    unit_local: scan_out.entries,
                    unreadable_prefixes: &scan_out.unreadable_prefixes,
                    folder_scope: FolderMapScope::PrefixAndAncestors(dir_rel),
                    rejected_scope: RejectedScope::Prefix(dir_rel),
                    case_collisions_skipped: unit_case_collisions,
                    remaining_delete_budget,
                    deferred_heavy_sink,
                })
                .await?;
            if let Some(breaker) = totals.add_completed(rep) {
                return Ok(breaker);
            }
            Ok(totals.into_report())
        })
        .await
    }

    /// Ensures every strict ancestor folder of `rel_path` (e.g. `a`, `a/b` for `a/b/c`) exists on
    /// Box and in SQLite before reconciling a scoped `BackupUploadOnly` prefix directly.
    pub(super) async fn ensure_backup_ancestors_tracked(
        &self,
        pass: BackupPassContext<'_>,
        rel_path: &str,
        remaining_delete_budget: &mut StreamingDeleteBudget,
    ) -> Result<(bool, SyncRunReport), ReconcileError> {
        let norm = normalize_local_rel_path(rel_path);
        let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() <= 1 {
            return Ok((true, SyncRunReport::empty_completed()));
        }
        let mut totals = SyncRunTotals::default();
        let mut accum = String::new();
        for seg in &parts[..parts.len() - 1] {
            if !accum.is_empty() {
                accum.push('/');
            }
            accum.push_str(seg);
            let (id_opt, rep) = self
                .ensure_backup_split_dir_tracked(pass, &accum, None, remaining_delete_budget)
                .await?;
            if let Some(breaker) = totals.add_completed(rep) {
                return Ok((false, breaker));
            }
            if id_opt.is_none() {
                return Ok((false, totals.into_report()));
            }
        }
        Ok((true, totals.into_report()))
    }

    async fn reconcile_scoped_missing_backup_prefix(
        &self,
        pass: BackupPassContext<'_>,
        pfx: &str,
        keep_deleted_on_box: bool,
        remaining_delete_budget: &mut StreamingDeleteBudget,
    ) -> Result<SyncRunReport, ReconcileError> {
        self.verify_sync_root_marker(pass.root, pass.root_dir)?;
        if let Some(tracked) = self.store.get_tracked_item_by_rel_path(pass.root.id, pfx)? {
            match tracked.item_type {
                ItemType::Folder => {
                    self.reconcile_missing_backup_folder(pass, pfx, remaining_delete_budget)
                        .await
                }
                ItemType::File => {
                    if keep_deleted_on_box {
                        let removed = self
                            .store
                            .delete_tracked_items_by_prefix(pass.root.id, pfx)?;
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
                            uploads_rejected: 0,
                            case_collisions_skipped: 0,
                        })
                    } else {
                        let parent_rel = parent_rel_of(pfx);
                        let folder_scope = if parent_rel.is_empty() {
                            FolderMapScope::None
                        } else {
                            FolderMapScope::AncestorsOnly(parent_rel)
                        };
                        self.reconcile_backup_unit_slice(BackupSliceRequest {
                            pass: pass.without_yield(),
                            known_dir_ignore: None,
                            unit_baseline: vec![tracked],
                            unit_local: Vec::new(),
                            unreadable_prefixes: &[],
                            folder_scope,
                            rejected_scope: RejectedScope::Prefix(pfx),
                            case_collisions_skipped: 0,
                            remaining_delete_budget,
                            deferred_heavy_sink: None,
                        })
                        .await
                    }
                }
            }
        } else if keep_deleted_on_box {
            let removed = self
                .store
                .delete_tracked_items_by_prefix(pass.root.id, pfx)?;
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
                uploads_rejected: 0,
                case_collisions_skipped: 0,
            })
        } else {
            let tracked_under = self.store.list_tracked_items_by_prefix(pass.root.id, pfx)?;
            if tracked_under.is_empty() {
                return Ok(SyncRunReport::empty_completed());
            }
            self.reconcile_backup_unit_slice(BackupSliceRequest {
                pass: pass.without_yield(),
                known_dir_ignore: None,
                unit_baseline: tracked_under,
                unit_local: Vec::new(),
                unreadable_prefixes: &[],
                folder_scope: FolderMapScope::PrefixAndAncestors(pfx),
                rejected_scope: RejectedScope::Prefix(pfx),
                case_collisions_skipped: 0,
                remaining_delete_budget,
                deferred_heavy_sink: None,
            })
            .await
        }
    }

    async fn reconcile_scoped_backup_dir_prefix(
        &self,
        pass: BackupPassContext<'_>,
        pfx: &str,
        window_limit: usize,
        remaining_delete_budget: &mut StreamingDeleteBudget,
        totals: &mut SyncRunTotals,
    ) -> Result<Option<SyncRunReport>, ReconcileError> {
        let (anc_ok, anc_rep) = self
            .ensure_backup_ancestors_tracked(pass, pfx, remaining_delete_budget)
            .await?;
        if let Some(breaker) = totals.add_completed(anc_rep) {
            return Ok(Some(breaker));
        }
        if !anc_ok {
            return Ok(None);
        }

        let exceeds_window = self
            .probe_backup_dir_exceeds_window(
                pass,
                pfx,
                window_limit,
                "scoped backup directory vanished during size probe; skipping transient churn",
            )
            .await?;

        let rep = if exceeds_window {
            let mut ephemeral_ckpt = BackupScanCheckpoint::default();
            self.reconcile_backup_large_unit_streaming(LargeUnitStreamRequest {
                pass: pass.without_yield(),
                top_dir: pfx,
                top_dir_remote_name: None,
                checkpoint: &mut ephemeral_ckpt,
                ckpt_key: None,
                remaining_delete_budget,
                shared_pipeline: None,
            })
            .await?
        } else {
            self.reconcile_backup_small_subtree_oneshot(
                pass.without_yield(),
                pfx,
                remaining_delete_budget,
                None,
            )
            .await?
        };
        Ok(totals.add_completed(rep))
    }

    async fn reconcile_scoped_backup_file_prefix(
        &self,
        pass: BackupPassContext<'_>,
        pfx: &str,
        meta: &fs::Metadata,
        name_cfg: LocalScanNameConfig,
        remaining_delete_budget: &mut StreamingDeleteBudget,
        totals: &mut SyncRunTotals,
    ) -> Result<Option<SyncRunReport>, ReconcileError> {
        let root = pass.root;
        let root_dir = pass.root_dir;
        let full_path = rel_path_to_local_path(root_dir, pfx);
        let eff_ignore = ignore_for_rel_prefix(root_dir, pfx, pass.base_ignore);
        if eff_ignore.should_ignore_local_with_disk_root(root_dir, pfx, false) {
            let untrack_rep = self
                .untrack_ignored_async(root.id, root_dir, Some(pfx), &[])
                .await?;
            totals.actions_executed += untrack_rep.untracked_files + untrack_rep.untracked_folders;
            return Ok(None);
        }
        let name = pfx.rsplit_once('/').map(|(_, n)| n).unwrap_or(pfx);
        let parent_rel = parent_rel_of(pfx);
        let snap = if name_cfg.is_zero_overhead_skip() {
            if validate_box_item_name(name).is_err() {
                return Ok(None);
            }
            let mtime_ns = metadata_mtime_ns(meta).unwrap_or(0);
            let (dev, ino) = extract_dev_ino(&full_path, meta, pass.trust_inodes);
            LocalSnapshotEntry {
                rel_path: pfx.to_string(),
                name: name.to_string(),
                item_type: ItemType::File,
                size: meta.len(),
                mtime_ns,
                dev,
                ino,
                sha1: None,
                remote_name: None,
            }
        } else {
            let (_, parent_scan) = self
                .scan_backup_direct_children_async(pass, parent_rel, name_cfg)
                .await?;
            if let Some(found) = parent_scan
                .entries
                .into_iter()
                .find(|e| e.rel_path == pfx && e.item_type == ItemType::File)
            {
                found
            } else {
                let existing_rej: Vec<RejectedUpload> = self
                    .store
                    .get_rejected_upload(root.id, pfx)?
                    .into_iter()
                    .collect();
                let pfx_collisions: Vec<CaseCollisionWarning> = parent_scan
                    .case_collisions
                    .into_iter()
                    .filter(|c| c.skipped_rel_path == pfx)
                    .collect();
                let pfx_invalids: Vec<InvalidNameWarning> = parent_scan
                    .invalid_names
                    .into_iter()
                    .filter(|i| i.skipped_rel_path == pfx)
                    .collect();
                totals.case_collisions_skipped += self.sync_scan_warnings(
                    root.id,
                    &existing_rej,
                    &pfx_collisions,
                    &pfx_invalids,
                )?;
                return Ok(None);
            }
        };
        let (anc_ok, anc_rep) = self
            .ensure_backup_ancestors_tracked(pass, pfx, remaining_delete_budget)
            .await?;
        if let Some(breaker) = totals.add_completed(anc_rep) {
            return Ok(Some(breaker));
        }
        if !anc_ok {
            return Ok(None);
        }
        let unit_baseline: Vec<TrackedItem> = self
            .store
            .get_tracked_item_by_rel_path(root.id, pfx)?
            .into_iter()
            .collect();
        let folder_scope = if parent_rel.is_empty() {
            FolderMapScope::None
        } else {
            FolderMapScope::AncestorsOnly(parent_rel)
        };
        let rep = self
            .reconcile_backup_unit_slice(BackupSliceRequest {
                pass: pass.without_yield(),
                known_dir_ignore: Some(&eff_ignore),
                unit_baseline,
                unit_local: vec![snap],
                unreadable_prefixes: &[],
                folder_scope,
                rejected_scope: RejectedScope::Prefix(pfx),
                case_collisions_skipped: 0,
                remaining_delete_budget,
                deferred_heavy_sink: None,
            })
            .await?;
        Ok(totals.add_completed(rep))
    }

    /// Scoped, strictly one-way local->Box reconciliation for `BackupUploadOnly` roots (used by
    /// confirmed bulk-delete approval, relaxed-ignore targeted rescans, and subtree re-inclusion).
    ///
    /// Guarantees:
    /// - Zero remote Box full-tree crawls and zero writes/deletes to local disk.
    /// - Enforces per-root `BackupDeletePolicy` (`KeepOnBox`, `MirrorWithLimit`, `MirrorWithGuard`)
    ///   and one-shot confirmed-delete overrides (`max_local_deletes_per_batch == usize::MAX`).
    /// - Streams huge subtrees in `O(window_size)` RAM without disturbing the root's main
    ///   `backup_scan_checkpoint:<root_id>`.
    pub(in crate::reconciler) async fn reconcile_backup_upload_only_scoped_with_hooks(
        &self,
        root: &SyncRoot,
        dirty_prefixes: &[String],
        shallow_dirs: &[String],
        shallow_root_scan: bool,
        cancel: Option<&CancelSignal>,
        progress: Option<&SyncProgressCallback>,
    ) -> Result<SyncRunReport, ReconcileError> {
        Box::pin(async move {
            check_cancelled(cancel)?;
            let mut combined: Vec<String> =
                Vec::with_capacity(dirty_prefixes.len() + shallow_dirs.len());
            combined.extend(dirty_prefixes.iter().cloned());
            combined.extend(shallow_dirs.iter().cloned());

            if shallow_root_scan
                || combined.is_empty()
                || combined
                    .iter()
                    .any(|p| normalize_local_rel_path(p).is_empty())
            {
                return self
                    .reconcile_local_full_disk_diff_with_hooks(root, cancel, progress)
                    .await;
            }
            let Some(prefixes) = coalesce_rel_prefixes(&combined) else {
                return Ok(SyncRunReport::empty_completed());
            };

            let root_dir = effective_sync_root_path(root).to_path_buf();
            self.verify_sync_root_marker(root, &root_dir)?;
            let trust_inodes = self.root_supports_posix_inodes(&root_dir);
            let base_ignore = self.store.load_root_ignore_filter(root.id, &root_dir)?;
            let name_cfg = self.backup_scan_name_config(root);
            let recovery_namemap_rejections = self
                .flush_pending_namemap_parents_if_any(root, &root_dir, cancel)
                .await?;
            let backup_delete_policy = self
                .store
                .get_root_backup_delete_policy(root.id)
                .unwrap_or_default();
            let keep_deleted_on_box = backup_delete_policy == BackupDeletePolicy::KeepOnBox;
            let mut remaining_delete_budget =
                StreamingDeleteBudget::new(self.resolve_root_delete_limit(root));
            let window_limit = self.backup_streaming_window_size.max(1);
            let mut totals = SyncRunTotals {
                uploads_rejected: recovery_namemap_rejections,
                ..Default::default()
            };
            let preloaded_mapped_rel_names =
                Arc::new(self.store.list_mapped_rel_paths_for_root(root.id)?);
            let missing_disks = self.store.missing_disks(root.id)?;
            let pass = BackupPassContext {
                root,
                root_dir: &root_dir,
                trust_inodes,
                base_ignore: &base_ignore,
                missing_disks: &missing_disks,
                mapped_rel_names: Some(&preloaded_mapped_rel_names),
                yield_probe: None,
                cancel,
                progress,
            };

            for pfx in prefixes {
                check_cancelled(cancel)?;
                let full_path = rel_path_to_local_path(&root_dir, &pfx);
                let os_path = to_os_fs_path(&full_path);

                match fs::symlink_metadata(&os_path) {
                    Err(err) if !means_nothing_is_there(&err) => {
                        log_unreadable_scan_prefixes(&self.store, root.id, &[pfx]);
                    }
                    Err(_) => {
                        let rep = self
                            .reconcile_scoped_missing_backup_prefix(
                                pass,
                                &pfx,
                                keep_deleted_on_box,
                                &mut remaining_delete_budget,
                            )
                            .await?;
                        if let Some(breaker) = totals.add_completed(rep) {
                            return Ok(breaker);
                        }
                    }
                    Ok(meta) if meta.file_type().is_symlink() => {
                        continue;
                    }
                    Ok(meta) if meta.is_dir() => {
                        if let Some(breaker) = self
                            .reconcile_scoped_backup_dir_prefix(
                                pass,
                                &pfx,
                                window_limit,
                                &mut remaining_delete_budget,
                                &mut totals,
                            )
                            .await?
                        {
                            return Ok(breaker);
                        }
                    }
                    Ok(meta) if meta.is_file() => {
                        if let Some(breaker) = self
                            .reconcile_scoped_backup_file_prefix(
                                pass,
                                &pfx,
                                &meta,
                                name_cfg,
                                &mut remaining_delete_budget,
                                &mut totals,
                            )
                            .await?
                        {
                            return Ok(breaker);
                        }
                    }
                    Ok(_) => {}
                }
            }

            trim_allocator_heap_with_store(Some(&self.store));
            Ok(totals.into_report())
        })
        .await
    }
}
